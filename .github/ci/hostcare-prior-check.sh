#!/usr/bin/env bash
# What a host-care run may change, recorded and compared (the host-care VM
# e2e: a test VM is put back exactly, or it is marked dirty).
#
#   snapshot <target> <name>            into <target>'s ~/e2e-hostcare/<name>/
#   compare  <target> <a> <b> [--ignore-package <name>]…
#
# <target>: a VM of e2e-ha-vm's inventory (through e2e-ha-vm-setup.sh's ssh)
# or `local`, this host (the root reads via sudo). Both run the same body
# below with `bash -s`, so they can't drift.
#
# One sorted file per kind: files (path, type, mode, owner, sha256 or link
# target), units (is-enabled / is-active words), packages, kernel. The files
# include nodeagent's host-care tree and markers (plan 05: a Kubernetes
# node), the units nodeagent's transient hostcare unit.
#
# compare prints a unified diff per kind. Exit 0: identical; 1: different;
# 2: anything else (a missing snapshot is never "identical"). snapshot: 0, or
# 2 and no snapshot of that name.
set -euo pipefail
SETUP="$(cd "$(dirname "$0")" && pwd)/e2e-ha-vm-setup.sh"

usage() {
  echo "usage: $0 snapshot <vm|local> <name> | compare <vm|local> <a> <b> [--ignore-package <name>]…" >&2
  exit 2
}
name_ok() { [[ "$1" =~ ^[A-Za-z0-9_][A-Za-z0-9_-]*$ ]] || { echo "bad snapshot name" >&2; exit 2; }; }

# body — the script run on the target: `snapshot <name>` or
# `compare <a> <b> [<ignored package>…]`; compare exits 3 on a difference
# (so no other failure reads as one). One brace group: bash has read all of
# it before anything that could read stdin runs.
body() {
  cat <<'BODY'
{
set -euo pipefail
export LC_ALL=C
R=''
base="$HOME/e2e-hostcare"

# walk <root> (as root): one line per entry at or under the watched paths.
walk() {
  set -euo pipefail
  export LC_ALL=C
  local r="$1" p f meta data
  for p in /etc/apt/apt.conf.d /etc/apt/preferences.d /etc/apt/sources.list.d /etc/needrestart /etc/systemd/system \
           /etc/portcullis-hostcare /var/lib/portcullis-hostcare /usr/local/lib/portcullis/hostcare \
           /var/lib/portcullis/nodeagent/hostcare /var/lib/portcullis/nodeagent/hostcare-disabling \
           /var/lib/portcullis/nodeagent/hostcare-off-pending; do
    if [ -e "$r$p" ] || [ -L "$r$p" ]; then find "$r$p" -print0; fi
  done | while IFS= read -r -d '' f; do
    meta="$(stat -c '%F|%a|%u:%g' -- "$f")"
    data=-
    if [ -L "$f" ]; then
      data="$(readlink -- "$f")"
    elif [ -f "$f" ]; then
      data="$(sha256sum < "$f")"; data="${data%% *}"
    fi
    printf '%q|%s|%s\n' "${f#"$r"}" "$meta" "$data"
  done | sort
}

# word <is-enabled|is-active> <unit> — systemctl's word; no answer fails.
word() {
  local out
  out="$(systemctl "$1" "$2" 2>&1 </dev/null)" || true
  # Only the answer about a missing unit: "Failed to connect to bus: No such
  # file or directory" and the like stay errors.
  case "$out" in "Failed to get unit file state for "*"No such file or directory") out=not-found ;; esac
  [[ "$out" =~ ^[a-z-]+$ ]] || { echo "systemctl $1 $2: $out" >&2; return 1; }
  printf '%s\n' "$out"
}

units() {
  local all u en ac
  all="$(systemctl list-unit-files --no-legend --no-pager </dev/null)"
  { printf '%s\n' apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service \
      portcullis-host.service portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service \
      portcullis-nodeagent-hostcare.service
    awk '$1 ~ /^portcullis-host/ { print $1 }' <<<"$all"
  } | sort -u | while IFS= read -r u; do
    en="$(word is-enabled "$u")"
    ac="$(word is-active "$u")"
    printf '%s %s %s\n' "$u" "$en" "$ac"
  done
}

snapshot() {
  local d="$base/$1"
  umask 077
  # An older snapshot of this name goes first: a failure leaves none.
  rm -rf -- "$d" "$d.tmp"
  mkdir -p "$d.tmp"
  sudo bash -c "$(declare -f walk); walk \"\$1\"" walk "$R" </dev/null > "$d.tmp/files"
  units > "$d.tmp/units"
  dpkg-query -W -f '${Package} ${Version}\n' </dev/null | sort > "$d.tmp/packages"
  uname -r > "$d.tmp/kernel"
  mv -- "$d.tmp" "$d"
  echo "snapshot $1 taken"
}

compare() {
  local a="$1" b="$2" s k rc differ=0; shift 2
  local ignore="$*"
  for s in "$a" "$b"; do
    for k in files units packages kernel; do
      [ -s "$base/$s/$k" ] || { echo "no snapshot $s ($k is missing or empty)" >&2; exit 2; }
    done
  done
  # kind <snapshot> — its lines, the ignored packages left out.
  kind() {
    if [ "$k" = packages ]; then
      awk -v ig="$ignore" 'BEGIN { n = split(ig, x, " "); for (i = 1; i <= n; i++) skip[x[i]] = 1 } !($1 in skip)' "$base/$1/$k"
    else
      cat "$base/$1/$k"
    fi
  }
  # Through files, so a failed read is seen: two of them are not "identical".
  tmp="$(mktemp -d)" || exit 2
  trap 'rm -rf -- "$tmp"' EXIT
  for k in files units packages kernel; do
    kind "$a" > "$tmp/a" || exit 2
    kind "$b" > "$tmp/b" || exit 2
    rc=0
    diff -u --label "$a/$k" --label "$b/$k" "$tmp/a" "$tmp/b" || rc=$?
    case "$rc" in 0) ;; 1) differ=1 ;; *) exit 2 ;; esac
  done
  [ "$differ" = 0 ] || exit 3
  echo "$a and $b are identical"
}

"$@"
exit 0
}
BODY
}

# on <target> <args…> — the body on the target (args already checked: no
# spaces or shell characters).
on() {
  local t="$1"; shift
  if [ "$t" = local ]; then
    body | bash -s -- "$@"
  else
    body | bash "$SETUP" ssh "$t" "bash -s -- $*"
  fi
}

cmd="${1:-}"
[ $# -ge 3 ] || usage
target="$2"
[[ "$target" =~ ^(local|vm[0-9]+)$ ]] || usage
rc=0
case "$cmd" in
  snapshot)
    [ $# = 3 ] || usage
    name_ok "$3"
    on "$target" snapshot "$3" || rc=2
    exit "$rc" ;;
  compare)
    [ $# -ge 4 ] || usage
    a="$3" b="$4" ignored=(); shift 4
    name_ok "$a"; name_ok "$b"
    while [ $# -gt 0 ]; do
      [ "$1" = --ignore-package ] && [[ "${2:-}" =~ ^[a-z0-9][a-z0-9+.-]*$ ]] || usage
      ignored+=("$2"); shift 2
    done
    on "$target" compare "$a" "$b" ${ignored[@]+"${ignored[@]}"} || rc=$?
    case "$rc" in 0) exit 0 ;; 3) exit 1 ;; *) exit 2 ;; esac ;;
  *) usage ;;
esac
