#!/usr/bin/env bash
#
# hostcare-package-test.sh <distro> <image> <packages dir> — packages.yml job
# `distros`: the portcullis-hostcare packages (hostcare-package-build.sh's
# output: new/, old/, versions.env) in a container of <image> (tag@sha256,
# pulled with pull-retry.sh) on this runner's architecture. <distro> names
# the family: debian-* / ubuntu-* → .deb with apt, anything else → .rpm with
# dnf. The container runs this script again as `inner`, as root; nothing is
# changed on the runner.
#
# Inside, each step fatal (fail closed):
#   1. the version order: old < new < X.Y.Z (edge below its release) in the
#      distro's own dpkg / rpm;
#   2. install old: the exact file list with owners and modes, the binary =
#      the image's, nothing new in /etc or /var/lib (no unit enabled, no
#      config, no user), every unit disabled (the .service static), and still
#      after `systemctl preset` with a later-sorting site preset asking to
#      enable them (the package's 90- preset comes first; a control unit the
#      same site preset must enable proves the preset ran);
#   3. the maintainer scripts ran `systemctl --system daemon-reload` only
#      (a logging systemctl; /run/systemd/system made so they call it);
#   4. upgrade old → new while a process runs the old binary (blocked on a
#      full stderr pipe): the file is replaced by a new inode, the process
#      keeps the old one, then finishes normally (exit 2, its usage);
#   5. downgrade new → old, upgrade old → new again;
#   6. the guard: with /etc/portcullis-hostcare/config.json (a file, then a
#      dangling symlink) a removal is refused and everything stays; an
#      upgrade and a downgrade still pass;
#   7. config gone: remove (apt purge / dnf remove) passes and leaves none of
#      the package's paths, and /etc and /var/lib as they were before step 2.
set -euo pipefail

fail() { echo "FAIL: hostcare package ($DISTRO): $*" >&2; exit 1; }

if [ "${1:-}" != inner ]; then
  distro="${1:?usage: hostcare-package-test.sh <distro> <image> <packages dir>}"
  image="${2:?usage: hostcare-package-test.sh <distro> <image> <packages dir>}"
  dir="${3:?usage: hostcare-package-test.sh <distro> <image> <packages dir>}"
  here="$(cd "$(dirname "$0")" && pwd)"
  [[ "$image" =~ ^[a-z0-9.-]+(/[a-z0-9._-]+)+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$ ]] || { echo "image must be <repo>:<tag>@sha256:<digest> (got $image)" >&2; exit 2; }
  arch="$(docker version --format '{{.Server.Arch}}')"
  case "$arch" in amd64|arm64) ;; *) echo "unsupported engine architecture '$arch'" >&2; exit 1 ;; esac
  bash "$here/pull-retry.sh" "$image"
  exec docker run --rm --network bridge \
    -v "$(cd "$dir" && pwd):/pkgs:ro" -v "$here/hostcare-package-test.sh:/t.sh:ro" \
    -e "DISTRO=$distro" -e "ARCH=$arch" "$image" bash /t.sh inner
fi

: "${DISTRO:?}" "${ARCH:?}"
# shellcheck disable=SC1091  # versions.env is the build job's
. /pkgs/versions.env
: "${NEW:?}" "${OLD:?}" "${CARGO:?}"
case "$DISTRO" in debian-*|ubuntu-*) fam=deb ;; *) fam=rpm ;; esac
case "$ARCH" in amd64) rarch=x86_64 ;; arm64) rarch=aarch64 ;; esac
[ "$(uname -m)" = "$rarch" ] || fail "the container runs $(uname -m), the packages are $rarch"
if [ "$fam" = deb ]; then
  pkg_new="/pkgs/new/portcullis-hostcare_${NEW}-1_$ARCH.deb" pkg_old="/pkgs/old/portcullis-hostcare_${OLD}-1_$ARCH.deb"
else
  pkg_new="/pkgs/new/portcullis-hostcare-$NEW-1.$rarch.rpm" pkg_old="/pkgs/old/portcullis-hostcare-$OLD-1.$rarch.rpm"
fi
[ -f "$pkg_new" ] && [ -f "$pkg_old" ] || fail "no packages for $ARCH in /pkgs"
BIN=/usr/libexec/portcullis/hostcare
UNITS="portcullis-host.service portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service"
CONFIG=/etc/portcullis-hostcare/config.json
work="$(mktemp -d)"

step() { echo "== $DISTRO/$ARCH: $*"; }

# --- the tools: systemd's systemctl (the unit state), then the logging shim.
step "setup"
if [ "$fam" = deb ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends systemd >/dev/null
else
  # coreutils(-single) is already there: naming one would conflict.
  dnf -y -q install systemd findutils diffutils >/dev/null
fi
real="$(command -v systemctl)"
[ -n "$real" ] && [ -x "$real" ] || fail "no systemctl after installing systemd"
# The real one, for the test's own offline queries (--root=/: no manager
# runs here, and /run/systemd/system below would make it look for one).
mkdir -p /usr/local/sbin
mv "$real" /usr/local/sbin/systemctl.real
sctl() { /usr/local/sbin/systemctl.real --root=/ "$@"; }
cat > "$real" <<'EOF'
#!/bin/sh
# The test's systemctl: every call logged, nothing run. A call from one of
# portcullis-hostcare's own scripts (dpkg runs them by path, rpm as a temp
# file with the script's text) is "ours"; the rest (systemd's own rpm file
# triggers, apt's hooks) is "other".
who=other
parent="$(tr '\0' ' ' < "/proc/$PPID/cmdline" 2>/dev/null)"
case "$parent" in *portcullis-hostcare*) who=ours ;; esac
for f in $parent; do
  if [ -f "$f" ] && grep -q '^# portcullis-hostcare: ' "$f" 2>/dev/null; then who=ours; fi
done
echo "$who $*" >> /var/tmp/hostcare-systemctl.log
exit 0
EOF
chmod 0755 "$real"
: > /var/tmp/hostcare-systemctl.log
# Container images leave docs out (dpkg path-exclude, dnf tsflags=nodocs);
# a host installs them, so the test does too.
if [ "$fam" = deb ]; then
  for f in /etc/dpkg/dpkg.cfg.d/*; do
    if [ -f "$f" ]; then sed -i '\|^path-exclude[= ]*/usr/share/doc|d' "$f"; fi
  done
fi
# The maintainer scripts call systemctl only when systemd runs.
mkdir -p /run/systemd/system

pm_install() { # pm_install <file> [downgrade]
  if [ "$fam" = deb ]; then
    apt-get install -y -qq --no-install-recommends ${2:+--allow-downgrades} "$1" >/dev/null
  elif [ -n "${2:-}" ]; then
    dnf -y -q --nogpgcheck --setopt=tsflags= downgrade "$1" >/dev/null
  else
    dnf -y -q --nogpgcheck --setopt=tsflags= install "$1" >/dev/null
  fi
}
pm_remove() {
  if [ "$fam" = deb ]; then apt-get purge -y -qq portcullis-hostcare >"$work/rm.err" 2>&1
  else dnf -y remove portcullis-hostcare >"$work/rm.err" 2>&1; fi
}
installed_version() {
  if [ "$fam" = deb ]; then dpkg-query -W -f '${Status} ${Version}' portcullis-hostcare 2>/dev/null
  else rpm -q --qf 'install ok installed %{VERSION}-%{RELEASE}' portcullis-hostcare 2>/dev/null || echo "not installed"; fi
}
want_version() { # want_version <version without revision>
  local got
  got="$(installed_version || true)"
  [ "$got" = "install ok installed $1-1" ] || fail "installed: '$got', want '$1-1'"
}
vercmp_lt() { # vercmp_lt <a> <b>: a sorts strictly below b
  if [ "$fam" = deb ]; then dpkg --compare-versions "$1-1" lt "$2-1"
  else [ "$(rpm --eval "%{lua: print(rpm.vercmp('$1-1', '$2-1'))}")" = -1 ]; fi
}
# Every path under /etc and /var/lib but the package manager's own data.
snapshot() {
  find /etc /var/lib -xdev \( -path /var/lib/dpkg -o -path /var/lib/apt -o -path /var/lib/rpm \
    -o -path /var/lib/dnf -o -path /var/lib/systemd/deb-systemd-helper-enabled -o -path /etc/ld.so.cache \) -prune -o -print | sort
}
pkg_paths() {
  if [ "$fam" = deb ]; then dpkg-query -L portcullis-hostcare | grep -v '^/\.$' | sort
  else rpm -ql portcullis-hostcare | sort; fi
}
only_daemon_reload() { # the shim's log: our scripts only daemon-reload (at
  # least once), and no call of anyone names one of our units
  local bad
  [ "${1:-}" = any ] || grep -qx -- 'ours --system daemon-reload' /var/tmp/hostcare-systemctl.log || fail "no daemon-reload from the package's scripts after $1"
  bad="$(grep '^ours ' /var/tmp/hostcare-systemctl.log | grep -vx -- 'ours --system daemon-reload' || true)"
  [ -z "$bad" ] || fail "a maintainer script ran systemctl ${bad#ours }"
  bad="$(grep 'portcullis-host' /var/tmp/hostcare-systemctl.log || true)"
  [ -z "$bad" ] || fail "systemctl was called on a host-care unit: $bad"
  : > /var/tmp/hostcare-systemctl.log
}

step "1. version order: $OLD < $NEW < $CARGO"
vercmp_lt "$OLD" "$NEW" || fail "$OLD doesn't sort below $NEW"
vercmp_lt "$NEW" "$CARGO" || fail "the edge $NEW doesn't sort below its release $CARGO"
vercmp_lt "$NEW" "$NEW+testhooks" || fail "$NEW+testhooks doesn't sort above $NEW"

step "2. install $OLD"
snapshot > "$work/before"
[ ! -e "$BIN" ] || fail "$BIN exists before the install"
pm_install "$pkg_old"
want_version "$OLD"
if [ "$fam" = deb ]; then
  want_paths="/usr
/usr/lib
/usr/lib/systemd
/usr/lib/systemd/system
/usr/lib/systemd/system-preset
/usr/lib/systemd/system-preset/90-portcullis-hostcare.preset
/usr/lib/systemd/system/portcullis-host-boot.service
/usr/lib/systemd/system/portcullis-host-request.path
/usr/lib/systemd/system/portcullis-host.service
/usr/lib/systemd/system/portcullis-host.timer
/usr/libexec
/usr/libexec/portcullis
/usr/libexec/portcullis/hostcare
/usr/share
/usr/share/doc
/usr/share/doc/portcullis-hostcare
/usr/share/doc/portcullis-hostcare/SECURITY.md
/usr/share/doc/portcullis-hostcare/changelog.Debian.gz
/usr/share/doc/portcullis-hostcare/copyright"
else
  want_paths="/usr/lib/systemd/system-preset/90-portcullis-hostcare.preset
/usr/lib/systemd/system/portcullis-host-boot.service
/usr/lib/systemd/system/portcullis-host-request.path
/usr/lib/systemd/system/portcullis-host.service
/usr/lib/systemd/system/portcullis-host.timer
/usr/libexec/portcullis
/usr/libexec/portcullis/hostcare
/usr/share/doc/portcullis-hostcare
/usr/share/doc/portcullis-hostcare/SECURITY.md
/usr/share/doc/portcullis-hostcare/changelog.gz
/usr/share/doc/portcullis-hostcare/copyright"
fi
got_paths="$(pkg_paths)"
[ "$got_paths" = "$(sort <<<"$want_paths")" ] || fail "the file list differs:
$(diff <(sort <<<"$want_paths") <(echo "$got_paths") || true)"
# Owners and modes of the package's own paths (no symlink anywhere).
while IFS= read -r p; do
  case "$p" in
    "$BIN") want="0:0 755 regular file" ;;
    /usr/libexec/portcullis|/usr/share/doc/portcullis-hostcare) want="0:0 755 directory" ;;
    /usr/lib/systemd/*.preset|/usr/lib/systemd/system/portcullis-*|/usr/share/doc/portcullis-hostcare/*) want="0:0 644 regular file" ;;
    *) continue ;;
  esac
  got="$(stat -c '%u:%g %a %F' "$p")"
  [ "$got" = "$want" ] || [ "$got" = "${want/regular file/regular empty file}" ] || fail "$p is '$got', want '$want'"
done <<<"$got_paths"
cmp -s "$BIN" "/pkgs/old/hostcare-linux-$ARCH" || fail "$BIN isn't the image's /hostcare-linux-$ARCH"
out="$("$BIN" version)" || fail "$BIN version failed"
[ "$out" = "hostcare $CARGO" ] || fail "$BIN version printed '$out', want 'hostcare $CARGO'"
for u in $UNITS; do
  got="$(sctl is-enabled "$u" 2>/dev/null || true)"
  case "$u" in portcullis-host.service) want=static ;; *) want=disabled ;; esac
  [ "$got" = "$want" ] || fail "$u is '$got' after the install, want '$want'"
done
# A later site preset asking to enable them loses to the package's 90- one.
# The control unit proves the preset was applied: the same site preset
# enables it, so a `systemctl preset` that did nothing can't read green.
made_dir=no made_wants=no
[ -d /etc/systemd/system-preset ] || { mkdir /etc/systemd/system-preset; made_dir=yes; }
[ -d /etc/systemd/system/multi-user.target.wants ] || made_wants=yes
ctl=pc-preset-control.service
printf '[Unit]\nDescription=preset control\n[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' \
  > "/etc/systemd/system/$ctl"
printf 'enable portcullis-host*\nenable %s\n' "$ctl" > /etc/systemd/system-preset/95-hostcare-test.preset
[ "$(sctl is-enabled "$ctl" 2>/dev/null || true)" = disabled ] || fail "the control unit is enabled before the preset"
# shellcheck disable=SC2086  # the unit list
sctl preset $UNITS "$ctl" >"$work/preset.out" 2>&1 || fail "systemctl preset failed: $(cat "$work/preset.out")"
[ "$(sctl is-enabled "$ctl" 2>/dev/null || true)" = enabled ] \
  || fail "the site preset didn't enable the control unit: the preset test tested nothing"
for u in portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service; do
  got="$(sctl is-enabled "$u" 2>/dev/null || true)"
  [ "$got" = disabled ] || fail "$u is '$got' after systemctl preset, want disabled"
done
sctl disable "$ctl" >/dev/null 2>&1 || fail "disabling the control unit failed"
rm -f "/etc/systemd/system/$ctl" /etc/systemd/system-preset/95-hostcare-test.preset
[ "$made_dir" = no ] || rmdir /etc/systemd/system-preset
[ "$made_wants" = no ] || rmdir /etc/systemd/system/multi-user.target.wants
snapshot > "$work/after"
diff "$work/before" "$work/after" >"$work/etc.diff" || fail "the install changed /etc or /var/lib:
$(cat "$work/etc.diff")"
only_daemon_reload "the install"

step "4. upgrade to $NEW while the old binary runs"
mkfifo "$work/pipe"
exec 3<>"$work/pipe"
# Fill the pipe (non-blocking writes until it refuses): the process's first
# write to stderr then blocks, so it is still running the old file.
dd if=/dev/zero of="$work/pipe" bs=4096 count=1048576 oflag=nonblock 2>/dev/null || true
"$BIN" 2>&3 >/dev/null &
pid=$!
sleep 1
kill -0 "$pid" 2>/dev/null || fail "the old binary didn't stay running"
ino_old="$(stat -c %i "$BIN")"
[ "$(readlink "/proc/$pid/exe")" = "$BIN" ] || fail "the process isn't running $BIN ($(readlink "/proc/$pid/exe"))"
pm_install "$pkg_new"
want_version "$NEW"
kill -0 "$pid" 2>/dev/null || fail "the upgrade ended the running process"
ino_new="$(stat -c %i "$BIN")"
[ "$ino_new" != "$ino_old" ] || fail "the upgrade rewrote $BIN in place (inode $ino_old kept)"
case "$(readlink "/proc/$pid/exe")" in "$BIN (deleted)") ;; *) fail "the running process's file is '$(readlink "/proc/$pid/exe")', want '$BIN (deleted)'" ;; esac
cmp -s "$BIN" "/pkgs/new/hostcare-linux-$ARCH" || fail "$BIN isn't the new image's /hostcare-linux-$ARCH"
# Drain the pipe: the old process finishes as it would have.
for _ in $(seq 1 100); do
  dd if="$work/pipe" of=/dev/null bs=65536 count=64 iflag=nonblock 2>/dev/null || true
  kill -0 "$pid" 2>/dev/null || break
  sleep 0.1
done
rc=0
wait "$pid" || rc=$?
[ "$rc" = 2 ] || fail "the old process ended $rc after the swap, want 2 (no subcommand)"
exec 3>&-
only_daemon_reload "the upgrade"
for u in $UNITS; do
  got="$(sctl is-enabled "$u" 2>/dev/null || true)"
  case "$got" in disabled|static) ;; *) fail "$u is '$got' after the upgrade" ;; esac
done

step "5. downgrade to $OLD, upgrade to $NEW"
pm_install "$pkg_old" downgrade
want_version "$OLD"
cmp -s "$BIN" "/pkgs/old/hostcare-linux-$ARCH" || fail "the downgrade left another $BIN"
pm_install "$pkg_new"
want_version "$NEW"
only_daemon_reload "the downgrade and upgrade"

step "6. the removal guard"
mkdir -p /etc/portcullis-hostcare
echo '{}' > "$CONFIG"
for shape in file symlink; do
  if [ "$shape" = symlink ]; then rm -f "$CONFIG"; ln -s /nonexistent/config.json "$CONFIG"; fi
  if pm_remove; then fail "the removal passed with config.json ($shape) present"; fi
  grep -q 'host care is on: run ./portcullis host disable first' "$work/rm.err" || fail "the refusal didn't say why: $(cat "$work/rm.err")"
  want_version "$NEW"
  [ -x "$BIN" ] || fail "$BIN is gone after a refused removal"
  [ "$(pkg_paths)" = "$got_paths" ] || fail "a refused removal changed the file list"
done
# Only a removal is refused: a downgrade and an upgrade pass.
pm_install "$pkg_old" downgrade
want_version "$OLD"
pm_install "$pkg_new"
want_version "$NEW"
only_daemon_reload any

step "7. config gone: remove"
rm -f "$CONFIG"
rmdir /etc/portcullis-hostcare
pm_remove || fail "the removal failed without config.json: $(cat "$work/rm.err")"
if [ "$fam" = deb ]; then
  st="$(dpkg-query -W -f '${Status}' portcullis-hostcare 2>/dev/null || true)"
  case "$st" in ""|"unknown ok not-installed") ;; *) fail "dpkg still has the package after the purge: '$st'" ;; esac
elif rpm -q portcullis-hostcare >/dev/null 2>&1; then
  fail "rpm still has the package after the removal"
fi
while IFS= read -r p; do
  case "$p" in /usr|/usr/lib|/usr/lib/systemd|/usr/lib/systemd/system|/usr/lib/systemd/system-preset|/usr/libexec|/usr/share|/usr/share/doc) continue ;; esac
  [ ! -e "$p" ] && [ ! -L "$p" ] || fail "$p is left after the removal"
done <<<"$got_paths"
snapshot > "$work/removed"
diff "$work/before" "$work/removed" >"$work/etc.diff" || fail "/etc or /var/lib differ after the removal:
$(cat "$work/etc.diff")"
only_daemon_reload "the removal"
echo "PASS: hostcare package on $DISTRO/$ARCH: install, exact files, nothing enabled, preset, daemon-reload only, swap while running, upgrade, downgrade, the guard, removal"
