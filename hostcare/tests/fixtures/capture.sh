#!/usr/bin/env bash
#
# Test tool (not part of the CLI): records the package-manager and systemd
# outputs that hostcare's adapter tests parse, one directory per supported
# distribution. On the host it only runs `docker run --rm` of the pinned
# official images; everything else happens inside the throwaway container.
# See README.md for what is captured and what is synthetic.
#
# usage: capture.sh OUTDIR [distro...]
#
# It writes OUTDIR/<distro>/<name>.txt (stdout of one command), <name>.exit
# (only when the command's exit code is not 0) and OUTDIR/<distro>.log.
set -euo pipefail

DISTROS="debian-12 debian-13 ubuntu-24.04 ubuntu-26.04 fedora-44 fedora-45 almalinux-9 almalinux-10"

image_of() {
  case "$1" in
    debian-12) echo docker.io/library/debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6 ;;
    debian-13) echo docker.io/library/debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c ;;
    ubuntu-24.04) echo docker.io/library/ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 ;;
    ubuntu-26.04) echo docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd ;;
    fedora-44) echo docker.io/library/fedora:44@sha256:15da97ed9aa94dd3d92c3925eb89520f6c80e07ea7ee24cba848d1f8b6912b3e ;;
    fedora-45) echo docker.io/library/fedora:45@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c ;;
    almalinux-9) echo docker.io/library/almalinux:9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047 ;;
    almalinux-10) echo docker.io/library/almalinux:10@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375 ;;
    *) echo "unknown distro: $1" >&2; return 1 ;;
  esac
}

# --- in the container --------------------------------------------------------

# run NAME CMD...: CMD with hostcare's command environment (exec.rs FIXED_ENV).
run() {
  local name="$1" rc=0
  shift
  env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C DEBIAN_FRONTEND=noninteractive \
    "$@" > "/out/$name.txt" || rc=$?
  rm -f "/out/$name.exit"
  if [ "$rc" -ne 0 ]; then echo "$rc" > "/out/$name.exit"; fi
  echo "== $name: exit $rc, $(wc -l < "/out/$name.txt") lines"
}

# synth NAME [EXIT]: a synthetic fixture from stdin (needs no real system).
synth() {
  cat > "/out/$1.txt"
  rm -f "/out/$1.exit"
  if [ "${2:-0}" -ne 0 ]; then echo "$2" > "/out/$1.exit"; fi
}

# synthetic_common AUTO_UNIT TIMER: outputs that need systemd as PID 1 or a
# running chronyd (README.md names each one's source).
synthetic_common() {
  local unit="$1" timer="$2"
  synth systemctl-show-auto <<'EOF'
Result=success
ExecMainExitTimestamp=Sun 2026-12-27 06:12:44 UTC
EOF
  synth systemctl-show-auto-failed <<'EOF'
Result=exit-code
ExecMainExitTimestamp=Sun 2026-12-27 06:12:44 UTC
EOF
  synth systemctl-show-auto-never <<'EOF'
Result=success
ExecMainExitTimestamp=
EOF
  # The UNIT column is padded to the longest name, as systemctl prints it.
  printf '%-*s loaded failed failed %s\n' \
    "${#unit}" logrotate.service 'Rotate log files' \
    "${#unit}" "$unit" 'Automatic package updates' | synth systemctl-failed
  synth timedatectl-show-synced <<'EOF'
NTPSynchronized=yes
EOF
  synth timedatectl-show-unsynced <<'EOF'
NTPSynchronized=no
EOF
  synth chronyc-tracking <<'EOF'
Reference ID    : C0000201 (192.0.2.1)
Stratum         : 3
Ref time (UTC)  : Mon Dec 28 09:14:02 2026
System time     : 0.000021345 seconds fast of NTP time
Last offset     : +0.000012811 seconds
RMS offset      : 0.000034917 seconds
Frequency       : 12.482 ppm slow
Residual freq   : +0.001 ppm
Skew            : 0.052 ppm
Root delay      : 0.012841003 seconds
Root dispersion : 0.000912440 seconds
Update interval : 1032.4 seconds
Leap status     : Normal
EOF
  synth chronyc-tracking-unsynced <<'EOF'
Reference ID    : 00000000 ()
Stratum         : 0
Ref time (UTC)  : Thu Jan 01 00:00:00 1970
System time     : 0.000000000 seconds fast of NTP time
Last offset     : +0.000000000 seconds
RMS offset      : 0.000000000 seconds
Frequency       : 0.000 ppm slow
Residual freq   : +0.000 ppm
Skew            : 0.000 ppm
Root delay      : 1.000000000 seconds
Root dispersion : 1.000000000 seconds
Update interval : 0.0 seconds
Leap status     : Not synchronised
EOF
  synth chronyc-tracking-no-daemon 1 <<'EOF'
506 Cannot talk to daemon
EOF
  synth journalctl-k-p-err <<'EOF'
{"__CURSOR":"s=00000000000000000000000000000000;i=1a01;b=00000000000000000000000000000000;m=1;t=1;x=1","__REALTIME_TIMESTAMP":"1798441200000000","PRIORITY":"3","_TRANSPORT":"kernel","SYSLOG_IDENTIFIER":"kernel","MESSAGE":"I/O error, dev nvme0n1, sector 52428800 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2"}
{"__CURSOR":"s=00000000000000000000000000000000;i=1a02;b=00000000000000000000000000000000;m=2;t=2;x=2","__REALTIME_TIMESTAMP":"1798441260000000","PRIORITY":"3","_TRANSPORT":"kernel","SYSLOG_IDENTIFIER":"kernel","MESSAGE":"Out of memory: Killed process 4211 (postgres) total-vm:2201232kB, anon-rss:1803004kB, file-rss:0kB, shmem-rss:0kB, UID:999 pgtables:3912kB oom_score_adj:0"}
{"__CURSOR":"s=00000000000000000000000000000000;i=1a03;b=00000000000000000000000000000000;m=3;t=3;x=3","__REALTIME_TIMESTAMP":"1798441320000000","PRIORITY":"3","_TRANSPORT":"kernel","SYSLOG_IDENTIFIER":"kernel","MESSAGE":"EXT4-fs error (device sda1): ext4_find_entry:1682: inode #2: comm ls: reading directory lblock 0"}
EOF
  run systemctl-is-enabled systemctl is-enabled "$timer"
}

# needrestart_synthetic RUNNING EXPECTED VERSION: kernel lines need a booted host.
needrestart_synthetic() {
  synth needrestart-b <<EOF
NEEDRESTART-VER: $3
NEEDRESTART-KCUR: $1
NEEDRESTART-KEXP: $2
NEEDRESTART-KSTA: 3
NEEDRESTART-SVC: cron.service
NEEDRESTART-SVC: ssh.service
NEEDRESTART-SVC: systemd-journald.service
EOF
  synth needrestart-b-clean <<EOF
NEEDRESTART-VER: $3
NEEDRESTART-KCUR: $2
NEEDRESTART-KEXP: $2
NEEDRESTART-KSTA: 1
EOF
}

apt_install() {
  apt-get install -y -q --no-install-recommends -o Dpkg::Options::=--force-confold "$@"
}

# kernel_versions REGEX: the matching package names apt can see, oldest first.
kernel_versions() {
  apt-cache pkgnames linux-image- | grep -E "$1" | sort -V
}

apt_capture() {
  # shellcheck disable=SC1091
  . /etc/os-release
  export DEBIAN_FRONTEND=noninteractive
  local arch src snap old_dates kernel_re
  arch="$(dpkg --print-architecture)"
  echo "arch=$arch"
  # Debian and Ubuntu images never run an initramfs for these throwaway kernels.
  mkdir -p /etc/initramfs-tools
  echo 'update_initramfs=no' > /etc/initramfs-tools/update-initramfs.conf
  cp -a /etc/apt/sources.list.d /root/sources.orig

  # 1. Install a set of packages as they were at the release, so that today's
  #    repositories have real pending updates for them.
  if [ "$ID" = debian ]; then
    case "$VERSION_ID" in
      12) snap=20230611T000000Z; old_dates="20240101T000000Z 20250301T000000Z 20260101T000000Z" ;;
      13) snap=20250810T000000Z; old_dates="20251001T000000Z 20260201T000000Z 20260601T000000Z" ;;
    esac
    src=/etc/apt/sources.list.d/debian.sources
    printf 'Types: deb\nURIs: http://snapshot.debian.org/archive/debian/%s/\nSuites: %s\nComponents: main\nCheck-Valid-Until: no\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n' \
      "$snap" "$VERSION_CODENAME" > "$src"
    kernel_re="^linux-image-[0-9]+\.[0-9]+\.[0-9]+(\+deb[0-9]+)?(-[0-9]+)?-$arch\$"
  else
    src=/etc/apt/sources.list.d/ubuntu.sources
    sed -i "s/^Suites: .*/Suites: $VERSION_CODENAME/" "$src"
    kernel_re='^linux-image-[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-generic$'
  fi
  apt-get update -q
  apt_install ca-certificates curl less openssh-client rsync sudo vim python3-minimal wget
  if [ "$ID" = debian ]; then
    apt_install "linux-image-$arch"
  else
    apt_install linux-image-generic
  fi

  # 2. Today's repositories plus Docker's, with an older engine installed.
  cp -a /root/sources.orig/. /etc/apt/sources.list.d/
  install -d /etc/apt/keyrings
  curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
  printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n' \
    "$arch" "$ID" "$VERSION_CODENAME" > /etc/apt/sources.list.d/docker.list
  apt-get update -q
  local p v pins=""
  for p in docker-ce docker-ce-cli containerd.io docker-ce-rootless-extras docker-compose-plugin; do
    # madison lists newest first; take the third newest (or the oldest there is).
    v="$(apt-cache madison "$p" | awk 'NR <= 3 { v = $3 } END { print v }')"
    pins="$pins $p=$v"
  done
  # shellcheck disable=SC2086
  apt_install $pins

  # 3. The tooling: what is installed before and after.
  apt_install unattended-upgrades
  # shellcheck disable=SC2016
  run dpkg-query-tooling-partial dpkg-query -W -f='${Package}\t${Version}\t${Status}\n' unattended-upgrades needrestart
  apt_install needrestart
  # shellcheck disable=SC2016
  run dpkg-query-tooling dpkg-query -W -f='${Package}\t${Version}\t${Status}\n' unattended-upgrades needrestart
  apt-get update -q

  run apt-get-s-dist-upgrade apt-get -s -o Debug::NoLocking=1 dist-upgrade
  for p in docker-ce containerd.io podman; do
    run "apt-cache-policy-$p" apt-cache policy "$p"
  done

  # 4. Several installed kernels, and one removed with its config left behind.
  if [ "$ID" = debian ]; then
    # The newest kernel of two later snapshots, each with no other source (else
    # apt would offer today's), then today's newest.
    local d
    mv /etc/apt/sources.list.d /root/sources.current
    for d in $old_dates; do
      mkdir /etc/apt/sources.list.d
      printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s/ %s main\n' \
        "$d" "$VERSION_CODENAME" > /etc/apt/sources.list.d/snapshot.list
      apt-get update -q
      apt_install "$(kernel_versions "$kernel_re" | tail -n 1)"
      rm -r /etc/apt/sources.list.d
    done
    mv /root/sources.current /etc/apt/sources.list.d
    apt-get update -q
    apt_install "$(kernel_versions "$kernel_re" | tail -n 1)"
  else
    local all
    all="$(kernel_versions "$kernel_re")"
    # The four newest and the oldest.
    # shellcheck disable=SC2046
    apt_install $(echo "$all" | tail -n 4)
    apt_install "$(echo "$all" | head -n 1)"
  fi
  local installed gone
  installed="$(dpkg-query -W -f='${Package} ${Status}\n' 'linux-image-[0-9]*' | awk '$4 == "installed" { print $1 }' | sort -V)"
  echo "installed kernels: $installed"
  # The second oldest: the meta package depends on the oldest.
  gone="$(echo "$installed" | sed -n 2p)"
  dpkg --remove --force-depends "$gone"
  # shellcheck disable=SC2016
  run dpkg-query-linux-image dpkg-query -W -f='${Package}\t${Version}\t${Status}\n' 'linux-image-*'

  # The running kernel is synthetic: the second newest installed one, so that a
  # newer kernel waits for a reboot.
  local running newest
  installed="$(echo "$installed" | grep -vxF "$gone" | sed 's/^linux-image-//')"
  newest="$(echo "$installed" | tail -n 1)"
  running="$(echo "$installed" | tail -n 2 | head -n 1)"
  echo "$running" | synth uname-r
  run needrestart-b-container needrestart -b -r l
  needrestart_synthetic "$running" "$newest" \
    "$(sed -n 's/^NEEDRESTART-VER: //p' /out/needrestart-b-container.txt)"
  synthetic_common apt-daily-upgrade.service apt-daily-upgrade.timer
}

dnf_install() {
  dnf -y -q --setopt=install_weak_deps=False "$@"
}

# kernel_evrs [REPO OPTIONS]: every kernel-core the repositories have, oldest first.
kernel_evrs() {
  dnf -q "$@" repoquery --arch "$(uname -m)" --qf '%{version}-%{release}\n' kernel-core 2>/dev/null |
    sed '/^$/d' | sort -V -u
}

dnf_capture() {
  # shellcheck disable=SC1091
  . /etc/os-release
  local arch major old=()
  arch="$(uname -m)"
  major="${VERSION_ID%%.*}"
  echo "arch=$arch"

  # 1. A clean container: nothing to reboot for, no kernel, no automatic tool.
  if [ "$ID" = fedora ]; then
    dnf_install install dnf5-plugins fedora-repos-archive
  else
    dnf_install install dnf-plugins-core
  fi
  run dnf-needs-restarting-r-clean dnf needs-restarting -r
  run rpm-q-kernel-core-none rpm -q kernel-core --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n'
  local tool=dnf-automatic timer=dnf-automatic.timer unit=dnf-automatic.service
  if [ "$ID" = fedora ]; then
    tool=dnf5-plugin-automatic timer=dnf5-automatic.timer unit=dnf5-automatic.service
  fi
  run rpm-q-automatic-missing rpm -q "$tool"
  dnf_install install "$tool"
  run rpm-q-automatic rpm -q "$tool"
  run rpm-ql-automatic rpm -ql "$tool"

  # 2. Packages as they were at the release, so that the updates repositories
  #    have real pending updates for them.
  local names="git-core rsync openssh-clients bind-utils sudo vim-minimal less openssl"
  if [ "$ID" = fedora ]; then
    old=(--repo=fedora)
    # shellcheck disable=SC2086
    dnf_install "${old[@]}" install $names
    local p
    for p in openssl-libs expat libcurl-minimal curl glib2 sqlite-libs libxml2 gnutls; do
      dnf_install "${old[@]}" downgrade "$p" || echo "no downgrade: $p"
    done
  else
    local p evr
    for p in $names openssl-libs expat libcurl-minimal curl-minimal glib2 sqlite-libs libxml2 gnutls; do
      evr="$(dnf -q repoquery --arch "$arch,noarch" --qf '%{name}-%{evr}\n' "$p" | sed '/^$/d' | sort -V | head -n 1)"
      [ -n "$evr" ] || continue
      if rpm -q "$p" >/dev/null 2>&1; then
        dnf_install downgrade "$evr" || echo "no downgrade: $evr"
      else
        dnf_install install "$evr" || echo "no install: $evr"
      fi
    done
  fi

  # 3. An older container engine: Docker's repository, or the distribution's
  #    containerd and runc where Docker has none for this release.
  local repo_url=https://download.docker.com/linux/fedora/docker-ce.repo
  [ "$ID" = fedora ] || repo_url=https://download.docker.com/linux/centos/docker-ce.repo
  curl -fsSL "$repo_url" -o /etc/yum.repos.d/docker-ce.repo
  local pins="" v
  for p in docker-ce docker-ce-cli containerd.io docker-ce-rootless-extras; do
    v="$(dnf -q repoquery --arch "$arch,noarch" --qf '%{name}-%{evr}\n' "$p" | sed '/^$/d' | sort -V | tail -n 3 | head -n 1)" || v=""
    [ -n "$v" ] && pins="$pins $v"
  done
  # shellcheck disable=SC2086
  if [ -z "$pins" ] || ! dnf_install --setopt=tsflags=noscripts install $pins; then
    echo "no Docker packages for this release; using the distribution's"
    rm -f /etc/yum.repos.d/docker-ce.repo
    dnf_install "${old[@]}" --setopt=tsflags=noscripts install containerd runc podman
  fi

  # 4. Several kernels (no scripts: no initramfs in a container).
  local extra=() evrs
  if [ "$ID" = fedora ]; then
    extra=(--enablerepo=updates-archive)
  fi
  evrs="$(kernel_evrs "${extra[@]}")"
  if [ "$ID" != fedora ] && [ "$(echo "$evrs" | wc -l)" -lt 4 ]; then
    local minor="${VERSION_ID#*.}"
    extra=(--repofrompath="vault,https://vault.almalinux.org/$major.$((minor - 1))/BaseOS/$arch/os/"
      --setopt=vault.gpgcheck=0 --enablerepo=vault)
    evrs="$(kernel_evrs "${extra[@]}")"
  fi
  echo "kernel-core available: $evrs"
  local want=() e
  # Oldest, then the three newest.
  for e in $( (echo "$evrs" | head -n 1; echo "$evrs" | tail -n 3) | sort -V -u); do
    want+=("kernel-core-$e.$arch")
  done
  dnf_install "${extra[@]}" --setopt=installonly_limit=0 --setopt=tsflags=noscripts install "${want[@]}"

  # 5. The captures, with the repositories a host has (the archive was for kernels).
  # (Fedora 45 keeps its repository files under /usr/share/dnf5/repos.d.)
  rm -f /etc/yum.repos.d/fedora-updates-archive.repo /usr/share/dnf5/repos.d/fedora-updates-archive.repo
  if grep -q '^updates-archive ' <<< "$(dnf -q repolist --enabled)"; then
    echo "updates-archive is still enabled" >&2
    exit 1
  fi
  dnf -q makecache
  run dnf-check-update dnf -q check-update
  if [ "$ID" = fedora ]; then
    run dnf-advisory-list-security dnf -q advisory list --updates --security
  else
    run dnf-updateinfo-list-security dnf -q updateinfo list --updates --security
  fi
  run rpm-q-kernel-core rpm -q kernel-core --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n'
  run dnf-needs-restarting-r dnf needs-restarting -r

  # The running kernel is synthetic: the second newest installed one.
  rpm -q kernel-core --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n' | sort -V | tail -n 2 | head -n 1 | synth uname-r
  synthetic_common "$unit" "$timer"
  if [ "$ID" != fedora ] && [ "$major" = 9 ]; then
    dnf4_check_update_extra
  fi
}

# dnf4_check_update_extra: what a booted host's `dnf -q check-update` adds after
# the pending packages, neither of which is one more pending update: the
# obsoletes section and the running-kernel notice.
dnf4_check_update_extra() {
  local newest running
  newest="$(rpm -q kernel-core --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n' | sort -V | tail -n 1)"
  running="$(cat /out/uname-r.txt)"
  synth dnf-check-update-extra 100 <<EOF

curl-minimal.aarch64                  7.76.1-44.el9_9.1         baseos
expat.aarch64                         2.5.0-9.el9_9.11          baseos
Obsoleting Packages
grub2-tools.aarch64                   1:2.06-118.el9_9          baseos
    grub2-tools.aarch64               1:2.06-92.el9             @baseos
Security: kernel-core-$newest is an installed security update
Security: kernel-core-$running is the currently running version
EOF
}

# --- on the host -------------------------------------------------------------

main() {
  [ $# -ge 1 ] || { echo "usage: capture.sh OUTDIR [distro...]" >&2; exit 2; }
  local out="$1" d image entry
  shift
  mkdir -p "$out"
  out="$(cd "$out" && pwd)"
  [ $# -gt 0 ] || { read -r -a list <<< "$DISTROS"; set -- "${list[@]}"; }
  for d in "$@"; do
    image="$(image_of "$d")"
    mkdir -p "$out/$d"
    case "$d" in
      debian-*|ubuntu-*) entry=apt_capture ;;
      *) entry=dnf_capture ;;
    esac
    echo "$d: capturing (log: $out/$d.log)"
    if ! {
      echo 'set -euo pipefail'
      declare -f run synth synthetic_common needrestart_synthetic \
        apt_install kernel_versions apt_capture dnf_install kernel_evrs dnf4_check_update_extra dnf_capture
      echo "$entry < /dev/null"
    } | docker run --rm -i -v "$out/$d:/out" "$image" bash -s > "$out/$d.log" 2>&1; then
      echo "$d: FAILED, see $out/$d.log" >&2
      exit 1
    fi
    grep '^== ' "$out/$d.log"
  done
}

main "$@"
