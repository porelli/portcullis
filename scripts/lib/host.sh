# shellcheck shell=bash
#
# `portcullis host …` — host care (contract §21, §21.15): OS updates, the
# reboot policy and host health checks, run by the root-owned `hostcare`
# binary (hostcare/). The CLI runs as the operator; root steps go through
# sudo.
#
#   host enable [--mode A|B|C] [--window SPEC] [--grace DAYS] [--all-updates | --security-only]
#   host disable [--node ID | --all-nodes]
#   host disable --hub-only
#   host status [--json]
#   host run
#   host reboot [--at window|now]
#   host clear-hold

HOST_NODE_ENABLE_MSG="host care is turned on on the node itself: ./portcullis host enable on the install host, sudo /usr/local/lib/portcullis/nodeagent hostcare enable on another node, or the join command's --hostcare"

# The installed paths (§21.1). Plain globals (never read from the
# environment): the tests point them at a scratch tree after sourcing.
HOST_BIN=/usr/local/lib/portcullis/hostcare
HOST_LIB_DIR=/usr/local/lib/portcullis
HOST_ETC_DIR=/etc/portcullis-hostcare
HOST_UNIT_DIR=/etc/systemd/system
HOST_SYSTEMD_RUN=/run/systemd/system
HOST_STATE_DIR=/var/lib/portcullis-hostcare
HOST_PRIOR=/var/lib/portcullis-hostcare/prior.json
HOST_MOUNTINFO=/proc/self/mountinfo
HOST_IMAGE=portcullis-hostcare:local
HOST_UNITS="portcullis-host.service portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service"
HOST_STAYS_ON_MSG="host care stays on with its previous settings: fix the cause and run ./portcullis host enable again"

# What cmd_host parsed, read by the host_<sub> functions. The initial values
# are the settings defaults (§21.3).
# shellcheck disable=SC2034  # read by the host_<sub> functions
_host_defaults() {
  HOST_MODE=C
  HOST_WINDOW='{"days":["sun"],"start":"03:00","minutes":120}'
  HOST_GRACE=14
  HOST_UPDATES=security
  HOST_NODE=""
  HOST_ALL_NODES=false
  HOST_HUB_ONLY=false
  HOST_AT=window
  HOST_JSON=false
  HOST_SETTINGS_GIVEN=false   # a settings option was given (R32)
  # Which ones (R43: on Kubernetes only these are laid over the cluster's).
  HOST_GIVEN_MODE=false HOST_GIVEN_WINDOW=false HOST_GIVEN_GRACE=false HOST_GIVEN_UPDATES=false
}

# host_window_parse <spec> — "<days>@<HH:MM>[+<minutes>]" (§21.15) as the
# §21.3 window object; a bad spec exits 2.
host_window_parse() {
  local LC_ALL=C spec="$1" days rest start minutes=120 d out=""
  local day='(mon|tue|wed|thu|fri|sat|sun)'
  [[ "$spec" == *@* ]] || usage_error host "--window: expected <days>@<HH:MM>[+<minutes>]"
  days="${spec%%@*}" rest="${spec#*@}"
  [[ "$days" =~ ^(daily|$day(,$day)*)$ ]] \
    || usage_error host "--window: days must be daily or a comma list of mon, tue, wed, thu, fri, sat, sun"
  [ "$days" != daily ] || days=mon,tue,wed,thu,fri,sat,sun
  start="${rest%%+*}"
  [[ "$start" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] \
    || usage_error host "--window: the start time must be HH:MM, 00:00 to 23:59"
  if [ "$rest" != "$start" ]; then
    minutes="${rest#*+}"
    [[ "$minutes" =~ ^[1-9][0-9]{1,2}$ ]] && [ "$minutes" -ge 60 ] && [ "$minutes" -le 360 ] \
      || usage_error host "--window: the length must be 60 to 360 minutes"
  fi
  local seen=" "
  for d in ${days//,/ }; do
    case "$seen" in *" $d "*) usage_error host "--window: $d is listed twice" ;; esac
    seen="$seen$d "
  done
  for d in mon tue wed thu fri sat sun; do
    case "$seen" in *" $d "*) out="$out $d" ;; esac
  done
  jq -cn --arg days "${out# }" --arg start "$start" --argjson minutes "$minutes" \
    '{days: ($days | split(" ")), start: $start, minutes: $minutes}'
}

# host_settings_json <mode> <window-json> <grace> <updates> <seq> <actor> —
# the §21.3 settings document the CLI writes; the actor is cli:<user>.
host_settings_json() {
  local LC_ALL=C now
  [[ "$6" =~ ^cli:[a-z_][a-z0-9_-]{0,31}$ ]] || {
    echo "host care: the settings actor must be cli:<user> (a lower-case user name of at most 32 characters)" >&2
    return 1
  }
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)" || return 1
  jq -cn --arg mode "$1" --argjson window "$2" --argjson grace "$3" --arg updates "$4" \
    --argjson seq "$5" --arg written_at "$now" --arg actor "$6" \
    '{v: 1, seq: $seq, mode: $mode, window: $window, grace_days: $grace, updates: $updates,
      written_at: $written_at, actor: $actor}'
}

# _host_kube — this checkout is a Kubernetes install host (no engine asked).
_host_kube() {
  local rt="${CONTAINER_RUNTIME:-}"
  [ -n "$rt" ] || rt="$(env_get CONTAINER_RUNTIME 2>/dev/null)" || rt=""
  [ "$rt" = kubernetes ]
}

# _host_carrier — this host's carrier (§21): worker on a worker server
# (.env's PORTCULLIS_ROLE), else primary.
_host_carrier() { if [ "$(worker_role)" = worker ]; then echo worker; else echo primary; fi; }

# _host_worker_not_kube — enable / disable on a worker refuse a
# CONTAINER_RUNTIME=kubernetes (the shell's wins over .env): the Kubernetes
# branch would judge the wrong host care (disable: "already off").
_host_worker_not_kube() {
  if [ "$(worker_role)" = worker ] && _host_kube; then
    fail "a worker runs Docker or rootless Podman, not CONTAINER_RUNTIME=kubernetes: nothing was changed"
  fi
}

# _host_tree_top <root> — the tree enable makes and disable removes whole
# (§21.1): a primary's <root>/hostcare-data (<in> and <out> under it), a
# worker's <root>/worker-data/hostcare (<in> = <out>; worker-data stays).
_host_tree_top() {
  if [ "$(_host_carrier)" = worker ]; then printf '%s\n' "$1/worker-data/hostcare"; else printf '%s\n' "$1/hostcare-data"; fi
}

help_host() {
  cat <<'EOF'
Usage: portcullis host <command> [options]

Host care (opt-in): OS updates, the reboot policy and health checks of this
server. Off until enabled; disable removes it again.

  ./portcullis host enable [--mode A|B|C] [--window SPEC] [--grace DAYS] [--all-updates | --security-only]
  ./portcullis host disable [--node ID | --all-nodes]
  ./portcullis host disable --hub-only
  ./portcullis host status [--json]
  ./portcullis host run
  ./portcullis host reboot [--at window|now]
  ./portcullis host clear-hold

'portcullis host <command> --help' describes one.
EOF
}

help_host_enable() {
  cat <<'EOF'
Usage: portcullis host enable [--mode A|B|C] [--window SPEC] [--grace DAYS] [--all-updates | --security-only]

Turn host care on for this host (root steps through sudo): automatic OS
updates, the reboot policy and the health checks.

  --mode A|B|C      A: reboot in the window. B: never on its own, remind.
                    C (default): remind, then reboot in the first window
                    after the grace period.
  --window SPEC     <days>@<HH:MM>[+<minutes>], in the server's time zone.
                    <days>: daily or a comma list of mon … sun; minutes
                    60–360 (default 120). Default: sun@03:00+120. Examples:
                    daily@04:30, sat,sun@02:00+180
  --grace DAYS      1–90 (default 14)
  --security-only   install security updates only (default)
  --all-updates     install all updates

Another Kubernetes node is turned on on that node itself.
EOF
}

help_host_disable() {
  cat <<'EOF'
Usage: portcullis host disable [--node ID | --all-nodes]
       portcullis host disable --hub-only

Turn host care off and restore the package-manager configuration exactly.
A host-care run that is going is never stopped: disable waits for it (at
most an hour), and past that refuses with nothing changed.

  --node ID     Kubernetes install host: turn it off on that node
  --all-nodes   Kubernetes install host: turn it off on every node
  --hub-only    Primary only, no root: recreate the Hub without host care.
                The operator's step when sudo fails and the root commands are
                printed; only while host care is being turned off or is off.
EOF
}

help_host_status() {
  cat <<'EOF'
Usage: portcullis host status [--json]

Host care: updates, a pending or scheduled reboot, kernel errors and checks.
On a worker the status is in the agent's worker-data/hostcare, so it is read
as root (directly or sudo -n, never a prompt) through the installed hostcare.

  --json   for machines
EOF
}

help_host_run() {
  cat <<'EOF'
Usage: portcullis host run

Run host care's hourly check now (root through sudo).
EOF
}

help_host_reboot() {
  cat <<'EOF'
Usage: portcullis host reboot [--at window|now]

Ask for a reboot in the next window (default) or now (root through sudo).

A reboot asked here is never held by host care's own 24 h limit, and every
other safety step applies. It counts as the last reboot, so a later automatic
or Hub-requested one waits 24 h. On a Kubernetes install host it still waits
for nodeadm's maintenance window and its once-per-24 h cap.
EOF
}

help_host_clear_hold() {
  cat <<'EOF'
Usage: portcullis host clear-hold

Clear a boot-loop hold after an unhealthy reboot (root through sudo).
EOF
}

# ── Building, extracting and installing hostcare ──────────

# _host_clean_abs <path> — absolute, clean (no empty, . or .. component, no
# trailing /), no control character, at most 256 bytes (§21.2).
_host_clean_abs() {
  local LC_ALL=C p="$1"
  [ "${#p}" -le 256 ] || return 1
  case "$p" in /) return 0 ;; /*) ;; *) return 1 ;; esac
  case "$p" in *//*|*/./*|*/../*|*/.|*/..|*/) return 1 ;; esac
  [[ "$p" != *[[:cntrl:]]* ]]
}

# _host_checkout — the physical path of PORTCULLIS_ROOT (ruling R2), which
# must be the checkout's own (hostcare runs ./portcullis in it), with only
# characters a unit file takes literally (no %, space or quote).
_host_checkout() {
  local root home
  root="$(cd -P "$PORTCULLIS_ROOT" 2>/dev/null && pwd)" || { echo "host care: can't resolve $PORTCULLIS_ROOT" >&2; return 1; }
  home="$(cd -P "$PORTCULLIS_HOME" 2>/dev/null && pwd)" || { echo "host care: can't resolve $PORTCULLIS_HOME" >&2; return 1; }
  [ "$root" = "$home" ] || {
    echo "host care: PORTCULLIS_ROOT ($root) isn't this checkout ($home): host care runs ./portcullis in the checkout, so the data root must be the checkout itself" >&2
    return 1
  }
  [[ "$root" =~ ^/[A-Za-z0-9._/@+-]*$ ]] && [ "$root" != / ] && _host_clean_abs "$root/hostcare-data/host" || {
    echo "host care: the checkout path $root must be at most 237 bytes of letters, digits and . _ - @ + only" >&2
    return 1
  }
  printf '%s\n' "$root"
}

# _host_runtime — docker | podman | kubernetes from CONTAINER_RUNTIME (the
# environment, else .env; no need_env, so it works on a worker).
_host_runtime() {
  local rt="${CONTAINER_RUNTIME:-}"
  [ -n "$rt" ] || rt="$(env_get CONTAINER_RUNTIME 2>/dev/null)" || rt=""
  case "$rt" in
    docker|podman|kubernetes) printf '%s\n' "$rt" ;;
    *) echo "host care: CONTAINER_RUNTIME must be docker, podman or kubernetes (.env), not '${rt}'" >&2; return 1 ;;
  esac
}

# _host_user — the operator's user name (`id -un`), checked against §21.2's
# operator.user rule (ruling R5).
_host_user() {
  local user
  user="$(id -un)" || return 1
  [[ "$user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || {
    echo "host care: the user name '$user' isn't a lower-case Unix name of at most 32 characters ([a-z_][a-z0-9_-]*): run ./portcullis as such an account" >&2
    return 1
  }
  printf '%s\n' "$user"
}

# _host_arch — the hostcare binary's arch for this CPU.
_host_arch() {
  local m
  m="$(uname -m)" || return 1
  case "$m" in
    x86_64) echo amd64 ;;
    aarch64) echo arm64 ;;
    *) echo "host care: no hostcare binary for this CPU ($m): x86_64 and aarch64 only" >&2; return 1 ;;
  esac
}

# _host_build_image — build portcullis-hostcare:local from the checkout's
# hostcare/ (docker build; podman build --format docker, never the compat
# /build). Kubernetes is refused (plan 05).
_host_build_image() {
  _rt_docker_only
  local ctx="$PORTCULLIS_HOME/hostcare"
  [ -f "$ctx/Dockerfile" ] || { echo "host care: $ctx/Dockerfile is missing" >&2; return 1; }
  info "Building $HOST_IMAGE (the hostcare binary)..." >&2
  if _rt_is_podman; then
    podman build --format docker -t "$HOST_IMAGE" -f "$ctx/Dockerfile" "$ctx" >&2
  else
    docker build -t "$HOST_IMAGE" -f "$ctx/Dockerfile" "$ctx" >&2
  fi
}

# _host_extract <out-file> — copy this CPU's binary out of the image (a
# created, never started, container), 0755.
_host_extract() {
  _rt_docker_only
  local out="$1" arch id rc=0
  arch="$(_host_arch)" || return 1
  id="$(docker create --entrypoint "/hostcare-linux-$arch" "$HOST_IMAGE")" || return 1
  [[ "$id" =~ ^[0-9a-f]+$ ]] || { echo "host care: docker create answered '$id'" >&2; return 1; }
  docker cp "$id:/hostcare-linux-$arch" "$out" >/dev/null || rc=1
  docker rm "$id" >/dev/null || warn "could not remove the container $id (docker rm $id)"
  [ "$rc" = 0 ] && [ -f "$out" ] && [ ! -L "$out" ] || { echo "host care: could not copy /hostcare-linux-$arch out of $HOST_IMAGE" >&2; return 1; }
  chmod 0755 "$out"
}

# _host_root_probe — how root steps run: _HOST_ROOT=direct (root), sudo
# (sudo -n works) or tty (interactive sudo, stdin and stderr terminals).
# Returns 1 when none works: the caller prints the commands instead.
_host_root_probe() {
  if [ "$(id -u)" = 0 ]; then _HOST_ROOT=direct; return 0; fi
  command -v sudo >/dev/null 2>&1 || return 1
  if sudo -n true 2>/dev/null; then
    _HOST_ROOT=sudo
  elif [ -t 0 ] && [ -t 2 ] && sudo -v; then
    _HOST_ROOT="tty"
  else
    return 1
  fi
}

# _host_root <cmd…> — the command as root (directly, `sudo -n`, or an
# interactive sudo, whose prompt is on the terminal). Its stdin is the
# caller's: a payload goes there, never on argv. Returns the command's exit
# code, or 1 (never retried) when no way to root works.
_host_root() {
  [ -n "${_HOST_ROOT:-}" ] || _host_root_probe || return 1
  case "$_HOST_ROOT" in
    direct) "$@" ;;
    sudo) sudo -n "$@" ;;
    tty) sudo "$@" ;;
    *) return 1 ;;
  esac
}

HOST_BIN_CAP=67108864    # 64 MiB: the hostcare binary root installs
HOST_FILE_CAP=65536      # 64 KiB: config.json and each unit root installs

# _host_put_sh — the POSIX sh function `put <dir> <name> <dst> <mode> <cap>`
# that every root step installing a staged file runs (enable, its print
# mode, the R4b config restore, disable's script). <dir> is the staging
# directory as the CLI built it from PORTCULLIS_ROOT's physical path
# (_host_root_phys: the stage, or the physical _HOST_TMP), <name> one file
# in it. The staged files sit in operator-owned dirs, so root never reads
# them by path after a check: a symlink or anything but a regular file is
# refused; then, in a child under `timeout` (a FIFO swapped in can't hang
# root), it `cd -P`s into <dir> and requires `pwd -P` = <dir> (no symlink
# anywhere in it: a symlinked staging dir or parent would make root read
# another directory's file — the cwd then pins the directory inode), opens
# ./<name> ONCE, and requires the descriptor to be a regular file with ONE
# link (a hard link to another file is refused) whose dev:inode is
# ./<name>'s own lstat (a link or another file swapped in before the open is
# refused). The destination is written FROM THAT DESCRIPTOR into a
# root-made temporary file next to it (at most <cap> bytes, one more
# refuses), chowned 0:0, chmodded and renamed into place (mv -T). A failure
# removes the temporary file and installs nothing. GNU coreutils (stat -c,
# head -c, timeout, mv -T).
_host_put_sh() {
  cat <<'SH'
put() {
  dir=$1 name=$2 dst=$3 mode=$4 cap=$5 src=$1/$2
  case "$dir:$name" in
    /*:?*) case "$name" in */*|.|..) echo "host care: $src isn't a file name in its staging directory: refused" >&2; return 1 ;; esac ;;
    *) echo "host care: $src isn't a file name in an absolute staging directory: refused" >&2; return 1 ;;
  esac
  # A first look (nothing made yet); the child below checks again on the
  # directory it then reads from.
  if ! ( cd -P -- "$dir" 2>/dev/null && [ "$(pwd -P)" = "$dir" ] ); then
    echo "host care: the staging directory $dir isn't that directory (a symlink in its path?): refused, nothing was installed from it" >&2
    return 1
  fi
  if [ -L "$src" ] || [ ! -f "$src" ]; then
    echo "host care: $src is a symlink or not a regular file: refused, nothing was installed from it" >&2
    return 1
  fi
  tmp=$(mktemp "${dst%/*}/.hostcare-put.XXXXXX") || { echo "host care: can't make a temporary file next to $dst" >&2; return 1; }
  rc=0
  timeout -k 2 10 sh -c 'cd -P -- "$1" 2>/dev/null && [ "$(pwd -P)" = "$1" ] || exit 5
    exec 3<"./$2" || exit 3
    [ -f /dev/fd/3 ] || exit 4
    fd=$(stat -L -c %d:%i /dev/fd/3) && at=$(stat -c %d:%i -- "./$2") && [ "$fd" = "$at" ] || exit 4
    [ "$(stat -L -c %h /dev/fd/3)" = 1 ] || exit 6
    exec head -c "$4" <&3 >"$3"' sh "$dir" "$name" "$tmp" "$((cap + 1))" </dev/null || rc=$?
  if [ "$rc" = 0 ]; then
    n=$(wc -c <"$tmp") || rc=1
    if [ "$rc" = 0 ] && [ "$n" -gt "$cap" ]; then
      rm -f -- "$tmp"
      echo "host care: $src is larger than $cap bytes: refused, nothing was installed from it" >&2
      return 1
    fi
  fi
  case "$rc" in
    0) ;;
    4|124|137) rm -f -- "$tmp"; echo "host care: $src was replaced by a symlink or not a regular file while it was read: refused, nothing was installed from it" >&2; return 1 ;;
    5) rm -f -- "$tmp"; echo "host care: the staging directory $dir isn't that directory (a symlink in its path?): refused, nothing was installed from it" >&2; return 1 ;;
    6) rm -f -- "$tmp"; echo "host care: $src has more than one hard link: refused, nothing was installed from it" >&2; return 1 ;;
    *) rm -f -- "$tmp"; echo "host care: $src can't be read: nothing was installed from it" >&2; return 1 ;;
  esac
  if ! { chown 0:0 "$tmp" && chmod "$mode" "$tmp" && mv -fT -- "$tmp" "$dst"; }; then
    rm -f -- "$tmp"
    echo "host care: could not install $dst" >&2
    return 1
  fi
}
SH
}

# _host_root_put <dir> <name> <dst> <mode> <cap> — one staged file installed
# as root by _host_put_sh's put (<dir> physical, as put requires).
_host_root_put() {
  # shellcheck disable=SC2016  # "$@" is the inner shell's
  _host_root sh -eu -c "$(_host_put_sh)"$'\nput "$@"' sh "$@" </dev/null
}

# _host_install_script <src> <unit src> <out_dir to chown 0:0 | "">
#   [primary <checkout> <operator uid> <operator gid> <hub uid> <hub gid>
#    | worker <tree> <agent uid> <agent gid>]
# — the root steps of enable's step 6 as one POSIX sh script: the dirs, the
# config, the binary and the four units through put, a primary's out_dir's
# owner (a worker's <out> is its <in>, the agent's: ""), daemon-reload.
# With a tree (print mode) the tree's dirs too, right after the config: a
# primary's hostcare-data/{,hub,host}, a worker's worker-data/hostcare 0750
# owned by the agent (what _host_worker_tree makes). Root-owned results: the
# binary 0755 (the operator runs `hostcare version` in status, R6),
# config.json and the units 0644 (the operator reads config.json in status;
# it holds no secret, see host_config_json). The body is one brace group,
# so sh has parsed all of it before anything runs (a heredoc on stdin stays
# intact).
_host_install_script() {
  local src="$1" usrc="$2" out="$3" tree="${4:-no}"
  printf '%s\n' "SRC=$(_sq "$src")" "USRC=$(_sq "$usrc")" "BIN=$(_sq "$HOST_BIN")" "LIB=$(_sq "$HOST_LIB_DIR")" \
    "ETC=$(_sq "$HOST_ETC_DIR")" "UD=$(_sq "$HOST_UNIT_DIR")" "UNITS=$(_sq "$HOST_UNITS")" \
    "OUT=$(_sq "$out")" "BINCAP=$HOST_BIN_CAP" "CAP=$HOST_FILE_CAP"
  case "$tree" in
    primary) [ $# -eq 9 ] || return 1; printf '%s\n' "T=$(_sq "$5")" "OU=$6" "OG=$7" "HU=$8" "HG=$9" ;;
    worker) [ $# -eq 7 ] || return 1; printf '%s\n' "T=$(_sq "$5")" "HU=$6" "HG=$7" ;;
    no) [ $# -eq 3 ] || return 1 ;;
    *) return 1 ;;
  esac
  echo "TREE=$tree"
  echo '{'
  echo '  set -eu'
  _host_put_sh | sed 's/^/  /'
  cat <<'SCRIPT'
  # tdir <dir> <uid> <gid> <mode> — one tree dir in the operator's checkout:
  # a symlink or a non-directory there is refused (install -d / chown by
  # path would follow it and hand its target to the owner); a new one is
  # made with mkdir, then owner and mode are set on "." from inside it,
  # after cd -P and pwd -P = <dir> (no symlink in its path).
  tdir() {
    if [ -L "$1" ] || { [ -e "$1" ] && [ ! -d "$1" ]; }; then
      echo "host care: $1 is a symlink or not a directory: refused; remove it, then run ./portcullis host enable again" >&2
      exit 1
    fi
    [ -d "$1" ] || mkdir -m "$4" -- "$1"
    ( cd -P -- "$1" && [ "$(pwd -P)" = "$1" ] && chown "$2:$3" . && chmod "$4" . ) || {
      echo "host care: $1 isn't that directory (a symlink in its path?) or can't be set to $2:$3 $4: refused" >&2
      exit 1
    }
  }
  install -d -m 0755 "$ETC"
  put "$SRC" config.json "$ETC/config.json" 0644 "$CAP"
  case "$TREE" in
    primary)
      tdir "$T" "$OU" "$OG" 0755
      tdir "$T/hub" "$HU" "$HG" 0750
      tdir "$T/host" 0 0 0755 ;;
    worker) tdir "$T" "$HU" "$HG" 0750 ;;
  esac
  install -d -m 0755 "$LIB"
  put "$SRC" hostcare "$BIN" 0755 "$BINCAP"
  for u in $UNITS; do put "$USRC" "$u" "$UD/$u" 0644 "$CAP"; done
  [ -z "$OUT" ] || chown -h 0:0 "$OUT"
  systemctl daemon-reload
}
SCRIPT
}

# _host_worker_server — the worker's server id from its agent (ready only).
_host_worker_server() {
  local st state id
  st="$(_worker_agent status 2>/dev/null)" || st=""
  state="$(printf '%s' "$st" | jq -r 'if type == "object" then (.state // "") else "" end' 2>/dev/null)" || state=""
  [ "$state" = ready ] || { echo "the worker's agent isn't ready: ./portcullis worker status" >&2; return 1; }
  id="$(printf '%s' "$st" | jq -r '.server_id // "" | strings')" || id=""
  [[ "$id" =~ ^[a-z][a-z0-9-]{0,30}$ ]] && [[ "$id" != *- ]] && [ "$id" != primary ] \
    || { echo "host care: the worker's agent reports an invalid server id '$id'" >&2; return 1; }
  printf '%s\n' "$id"
}

# host_config_json <primary|worker|kubernetes> [<node>] — config.json
# (§21.2) for this host; kubernetes: the install host's (holds_core, this
# node's id as nodeagent's state.json holds it), which nodeagent writes.
host_config_json() {
  local carrier="$1" checkout rt user uid gid pw home rtdir="" server holds in out tf="" writer p
  checkout="$(_host_checkout)" || return 1
  rt="$(_host_runtime)" || return 1
  case "$carrier:$rt" in
    kubernetes:kubernetes|primary:docker|primary:podman|worker:docker|worker:podman) ;;
    *) echo "host care: the $carrier carrier doesn't go with CONTAINER_RUNTIME=$rt" >&2; return 1 ;;
  esac
  local CONTAINER_RUNTIME="$rt"
  user="$(_host_user)" || return 1
  uid="$(id -u)" && gid="$(id -g)" || return 1
  [[ "$uid" =~ ^[1-9][0-9]*$ ]] && [[ "$gid" =~ ^[1-9][0-9]*$ ]] || {
    echo "host care: run ./portcullis host enable as the operator (the account that runs ./portcullis), not as root: host care runs ./portcullis as that account" >&2
    return 1
  }
  pw="$(getent passwd "$user")" || { echo "host care: getent passwd $user found no account" >&2; return 1; }
  home="$(printf '%s\n' "$pw" | head -n1 | cut -d: -f6)"
  _host_clean_abs "$home" || { echo "host care: $user's home '$home' must be a clean absolute path of at most 256 bytes" >&2; return 1; }
  if [ "$rt" = podman ]; then
    rtdir="${XDG_RUNTIME_DIR:-}"
    _host_clean_abs "$rtdir" && [ -d "$rtdir" ] || { echo "host care: XDG_RUNTIME_DIR ('$rtdir') must be an existing absolute directory under rootless Podman" >&2; return 1; }
  fi
  case "$carrier" in
    primary)
      server=primary holds=true in="$checkout/hostcare-data/hub" out="$checkout/hostcare-data/host" tf="$checkout/monitoring/textfile"
      writer="$(ct_host_id "$CT_UID_HUB")" || return 1 ;;
    worker)
      server="$(_host_worker_server)" || return 1
      holds=false in="$checkout/worker-data/hostcare" out="$checkout/worker-data/hostcare"
      writer="$(ct_host_id "$CT_UID_AGENT")" || return 1 ;;
    kubernetes)
      server="${2:-}"
      [[ "$server" =~ $NODE_ID_RE ]] || { echo "host care: '$server' isn't a node id" >&2; return 1; }
      holds=true in="$HOST_KUBE_DIR" out="$HOST_KUBE_DIR" writer=0 ;;
    *) echo "host_config_json: unknown carrier '$carrier'" >&2; return 1 ;;
  esac
  for p in "$in" "$out" ${tf:+"$tf"}; do
    _host_clean_abs "$p" || { echo "host care: $p must be a clean absolute path of at most 256 bytes" >&2; return 1; }
  done
  jq -cn --arg carrier "$carrier" --arg server "$server" --argjson holds "$holds" \
    --arg in "$in" --arg out "$out" --arg tf "$tf" --argjson writer "$writer" \
    --arg user "$user" --argjson uid "$uid" --argjson gid "$gid" --arg home "$home" --arg rtdir "$rtdir" \
    --arg checkout "$checkout" --arg rt "$rt" '
    {v: 1, carrier: $carrier, server: $server, holds_core: $holds,
     in_dir: $in, out_dir: $out, textfile_dir: (if $tf == "" then null else $tf end),
     writer_uid: $writer,
     operator: {user: $user, uid: $uid, gid: $gid, home: $home, runtime_dir: (if $rtdir == "" then null else $rtdir end)},
     checkout: $checkout, lock_file: ($checkout + "/.portcullis.lock"), runtime: $rt}
    | if (keys == ["carrier","checkout","holds_core","in_dir","lock_file","operator","out_dir","runtime","server","textfile_dir","v","writer_uid"])
         and (.operator | keys) == ["gid","home","runtime_dir","uid","user"]
      then . else error("config.json keys") end'
}

# host_units <dir> <primary|worker> — the four systemd units into <dir>.
host_units() {
  local dir="$1" carrier="$2" checkout rt in after
  checkout="$(_host_checkout)" || return 1
  rt="$(_host_runtime)" || return 1
  case "$carrier" in
    primary) in="$checkout/hostcare-data/hub" ;;
    worker) in="$checkout/worker-data/hostcare" ;;
    *) echo "host_units: unknown carrier '$carrier'" >&2; return 1 ;;
  esac
  if [ "$rt" = podman ]; then after="user@$(id -u).service"; else after=docker.service; fi
  mkdir -p "$dir" || return 1
  cat > "$dir/portcullis-host.service" <<UNIT
# portcullis-host.service — generated by ./portcullis host enable
[Unit]
Description=Portcullis host care (updates, reboot policy, checks)
Wants=network-online.target
After=network-online.target $after
[Service]
Type=oneshot
ExecStart=$HOST_BIN run
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=3h
UNIT
  cat > "$dir/portcullis-host.timer" <<'UNIT'
# portcullis-host.timer
[Unit]
Description=Hourly Portcullis host care
[Timer]
OnCalendar=hourly
Persistent=true
AccuracySec=1min
[Install]
WantedBy=timers.target
UNIT
  cat > "$dir/portcullis-host-request.path" <<UNIT
# portcullis-host-request.path — a Hub or CLI reboot request starts a run at once
[Unit]
Description=Portcullis host care: act on a reboot request
[Path]
PathModified=$in/request.json
Unit=portcullis-host.service
[Install]
WantedBy=paths.target
UNIT
  cat > "$dir/portcullis-host-boot.service" <<UNIT
# portcullis-host-boot.service
[Unit]
Description=Portcullis host care: health check after a host-care reboot
After=multi-user.target $after
[Service]
Type=oneshot
ExecStart=$HOST_BIN post-boot
TimeoutStartSec=20min
[Install]
WantedBy=multi-user.target
UNIT
}

HOST_STATUS_CAP=65536    # §21.6: status.json; config.json is read under it too
HOST_READ_TIMEOUT=10     # seconds

# _host_read_capped <file> <cap> — the one way a document is read. Returns 0
# with the file's exact bytes in _HOST_READ, or 1 with the reason in
# _HOST_READ_WHY (and _HOST_READ empty). The file is opened once and both the
# checks and the bytes come from that descriptor, so a swap after a check
# can't change what is read: the caller hands _HOST_READ to jq on stdin,
# never the path. Refused: a symlink or anything but a regular file (also when
# swapped in before the open: the descriptor must be the object the path
# itself names, not one a link there points to), more than <cap> bytes, a NUL
# byte. The open and the read are in a child under `timeout`: opening a FIFO
# swapped in after the tests would otherwise block forever. The bytes travel
# as base64, which keeps NULs (a shell variable would drop them silently).
# Call it directly, not in $(…). GNU coreutils.
_host_read_capped() {
  local f="$1" cap="$2" b64 rc=0 try
  _HOST_READ="" _HOST_READ_WHY=""
  if [ ! -e "$f" ] && [ ! -L "$f" ]; then _HOST_READ_WHY="it is missing"; return 1; fi
  if [ -L "$f" ] || [ ! -f "$f" ]; then _HOST_READ_WHY="it isn't a regular file"; return 1; fi
  if [ ! -r "$f" ]; then _HOST_READ_WHY="it can't be read (permissions)"; return 1; fi
  # R39: hostcare replaces status.json by an atomic rename, which can land
  # between the open and the identity check (exit 4). Only that outcome is
  # tried again, 3 attempts in all, 0.1 s apart; the last one's answer
  # stands (fail closed). A timeout or a read failure is never retried.
  for try in 1 2 3; do
    rc=0
    # shellcheck disable=SC2016  # $1, $2 are the inner shell's
    b64="$(set -o pipefail
      timeout -k 2 "$HOST_READ_TIMEOUT" bash -c '
        exec 3<"$1" || exit 3
        [ -f /dev/fd/3 ] || exit 4
        fd=$(stat -L -c %d:%i /dev/fd/3) && at=$(stat -c %d:%i -- "$1") && [ "$fd" = "$at" ] || exit 4
        exec head -c "$2" <&3
      ' bash "$f" "$((cap + 1))" 2>/dev/null | base64 -w0)" || rc=$?
    [ "$rc" = 4 ] && [ "$try" -lt 3 ] || break
    sleep 0.1
  done
  case "$rc" in
    0) ;;
    4|124|137) _HOST_READ_WHY="it isn't a regular file"; return 1 ;;
    *) _HOST_READ_WHY="it can't be read (permissions)"; return 1 ;;
  esac
  _host_read_b64 "$b64" "$cap"
}

# _host_read_b64 <base64> <cap> — _host_read_capped's checks on bytes read
# (base64, at most <cap> + 1 bytes): more than <cap> bytes or a NUL refused;
# else the bytes in _HOST_READ.
_host_read_b64() {
  local b64="$1" cap="$2" n m
  n="$(printf '%s' "$b64" | base64 -d | wc -c)" && m="$(printf '%s' "$b64" | base64 -d | tr -d '\0' | wc -c)" \
    || { _HOST_READ_WHY="it can't be read (permissions)"; return 1; }
  if [ "$n" -gt "$cap" ]; then _HOST_READ_WHY="it is larger than 64 KiB"; return 1; fi
  if [ "$n" != "$m" ]; then _HOST_READ_WHY="it isn't a valid status document"; return 1; fi
  # The x keeps trailing newlines through $(…).
  _HOST_READ="$(printf '%s' "$b64" | base64 -d && echo x)" || { _HOST_READ="" _HOST_READ_WHY="it can't be read (permissions)"; return 1; }
  _HOST_READ="${_HOST_READ%x}"
}

# _host_worker_read <quiet|any> — a worker's status.json (ruling R23). The
# tree is the agent's (0750, 10008:10001): the operator can't traverse it, so
# the root-owned binary reads it as root: `hostcare status --json` opens
# out_dir component by component without following a link, reads a regular
# file under §21.6's 64 KiB cap, decodes it strictly and prints its exact
# bytes. Those bytes get _host_read_capped's checks again (at most 64 KiB, no
# NUL). quiet: root only directly or by `sudo -n` (status never prompts);
# any: _host_root (an interactive sudo too). Returns 0 with the bytes in
# _HOST_READ, or 1 with _HOST_READ_WHY; _HOST_READ_NOROOT=true when root
# couldn't be had (nothing was read: not "missing"). Call it directly.
_host_worker_read() {
  local how="$1" b64 errf err rc=0
  _HOST_READ="" _HOST_READ_WHY="" _HOST_READ_NOROOT=false
  if [ -z "${_HOST_ROOT:-}" ]; then
    if [ "$how" = any ]; then
      _host_root_probe || _HOST_READ_NOROOT=true
    elif [ "$(id -u)" = 0 ]; then
      _HOST_ROOT=direct
    elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
      _HOST_ROOT=sudo
    else
      _HOST_READ_NOROOT=true
    fi
  fi
  if [ "$_HOST_READ_NOROOT" = true ]; then
    _HOST_READ_WHY="it can't be read without root (worker-data/hostcare is the agent's; this needs sudo -n or root)"
    return 1
  fi
  errf="$(mktemp)" || { _HOST_READ_WHY="it can't be read (no temporary file for hostcare's errors)"; return 1; }
  b64="$(set -o pipefail
    _host_root timeout -k 2 "$HOST_READ_TIMEOUT" "$HOST_BIN" status --json --config "$HOST_ETC_DIR/config.json" \
      </dev/null 2>"$errf" | head -c "$((HOST_STATUS_CAP + 1))" | base64 -w0)" || rc=$?
  err="$(head -c 512 -- "$errf" | head -n1)" || err=""
  rm -f -- "$errf"
  err="${err#hostcare: }"
  case "$rc:$err" in
    0:*) ;;
    *:"no status yet ("*) _HOST_READ_WHY="it is missing"; return 1 ;;
    124:*|137:*) _HOST_READ_WHY="it can't be read (hostcare status timed out)"; return 1 ;;
    # Neither is hostcare's answer: timeout couldn't run the binary (126 /
    # 127), or sudo failed after its probe (a password needed meanwhile).
    126:*|127:*|*:"timeout: "*) _HOST_READ_WHY="it can't be read (the hostcare binary $HOST_BIN is missing or can't be run)"; return 1 ;;
    *:"sudo: "*) _HOST_READ_WHY="it can't be read (sudo failed: ${err#sudo: })"; _HOST_READ_WHY="${_HOST_READ_WHY//[[:cntrl:]]/?}"; return 1 ;;
    *:?*) _HOST_READ_WHY="hostcare status refused it: ${err//[[:cntrl:]]/?}"; return 1 ;;
    *) _HOST_READ_WHY="it can't be read (hostcare status failed, exit $rc)"; return 1 ;;
  esac
  _host_read_b64 "$b64" "$HOST_STATUS_CAP"
}

# _host_status_seq <status.json>|--worker — its settings.seq (a strict
# integer from 1 to 2^53 − 2, so seq + 1 stays valid); exit 1 for a missing,
# unreadable, oversized or malformed file. --worker: read as root
# (_host_worker_read any).
_host_status_seq() {
  local seq
  if [ "$1" = --worker ]; then
    _host_worker_read any || return 1
  else
    _host_read_capped "$1" "$HOST_STATUS_CAP" || return 1
  fi
  seq="$(printf '%s' "$_HOST_READ" | jq -er '.settings.seq | if type == "number" and . == floor and . >= 1 and . < 9007199254740991 then . else error("bad seq") end' 2>/dev/null)" || return 1
  [[ "$seq" =~ ^[1-9][0-9]{0,15}$ ]] || return 1
  printf '%s\n' "$seq"
}

# _host_window_text <window-json> — the window as --window's SPEC.
_host_window_text() {
  printf '%s' "$1" | jq -r '(if (.days | length) == 7 then "daily" else (.days | join(",")) end) + "@" + .start + "+" + (.minutes | tostring)'
}

# The staging dir of print mode (operator 0700): only these names in it.
# The stage is built from PORTCULLIS_ROOT's physical path: root's put
# requires its `pwd -P` to be exactly this path.
_host_stage() {
  local r
  r="$(_host_root_phys)" || return 1
  printf '%s\n' "$r/tmp/hostcare-install"
}
_host_stage_clear() {
  local stage f
  stage="$(_host_stage)" || return 1
  [ -e "$stage" ] || [ -L "$stage" ] || return 0
  [ -d "$stage" ] && [ ! -L "$stage" ] || { echo "host care: $stage isn't a directory: remove it by hand" >&2; return 1; }
  for f in hostcare config.json settings.json $HOST_UNITS; do rm -f -- "${stage:?}/$f"; done
  rmdir -- "$stage" || { echo "host care: $stage holds other files: remove it by hand" >&2; return 1; }
}

# The run's scratch: _HOST_TMP (under $PORTCULLIS_ROOT/tmp) and the tree
# dirs this run made (_HOST_TREE as the operator, _HOST_TREE_ROOT as root:
# a worker's, inside the agent's worker-data), removed again by the EXIT
# trap unless _HOST_KEEP_TREE=true.
_HOST_TMP=""
_HOST_TREE=""
_HOST_TREE_ROOT=""
_HOST_KEEP_TREE=false
_host_cleanup() {
  local d
  if [ "$_HOST_KEEP_TREE" != true ] && [ -n "$_HOST_TREE" ]; then
    for d in $_HOST_TREE; do   # newest first
      rmdir -- "$d" 2>/dev/null || warn "left behind: $d (remove it by hand)"
    done
    _HOST_TREE=""
  fi
  if [ "$_HOST_KEEP_TREE" != true ] && [ -n "$_HOST_TREE_ROOT" ]; then
    _host_root rmdir -- "$_HOST_TREE_ROOT" </dev/null 2>/dev/null || warn "left behind: $_HOST_TREE_ROOT (remove it by hand, as root)"
    _HOST_TREE_ROOT=""
  fi
  case "$_HOST_TMP" in
    "$_HOST_TMP_ROOT"/tmp/hostcare.?*) [ -n "$_HOST_TMP_ROOT" ] && rm -rf -- "$_HOST_TMP" ;;
  esac
  _HOST_TMP=""
}
# _HOST_TMP is built from PORTCULLIS_ROOT's physical path (_HOST_TMP_ROOT):
# root's put requires its `pwd -P` to be exactly that path.
_HOST_TMP_ROOT=""
_host_tmp_make() {
  _HOST_TMP_ROOT="$(_host_root_phys)" || return 1
  [ -d "$_HOST_TMP_ROOT/tmp" ] || mkdir -m 0700 "$_HOST_TMP_ROOT/tmp" || return 1
  _HOST_TMP="$(mktemp -d "$_HOST_TMP_ROOT/tmp/hostcare.XXXXXX")" || return 1
  trap _host_cleanup EXIT
}

# _host_tree_dir <path> <mode> — make one tree dir (recorded for the
# cleanup) or keep an existing real directory; anything else refuses.
_host_tree_dir() {
  if [ -L "$1" ] || { [ -e "$1" ] && [ ! -d "$1" ]; }; then
    fail "$1 exists and isn't a directory: remove it by hand, then run ./portcullis host enable again"
  fi
  [ ! -d "$1" ] || return 0
  mkdir -m "$2" -- "$1" || fail "could not make $1"
  _HOST_TREE="$1 $_HOST_TREE"
}

# _host_worker_tree <path> <host uid> <host gid> — a worker's tree,
# <root>/worker-data/hostcare, 0750 owned by the agent's host ids (what
# ct_own 10008:10001 gives), made as root: worker-data is the agent's (0751
# 10008:10001), so the operator can't make anything in it. The agent can
# change entries there, so root follows no symlink: mkdir makes a new
# entry only and `chown -h` changes the entry itself, never a link's
# target (not ct_own: its bind mount would follow one). An existing real
# directory is kept, its owner set the same way; anything else refuses.
_host_worker_tree() {
  if [ -L "$1" ] || { [ -e "$1" ] && [ ! -d "$1" ]; }; then
    fail "$1 exists and isn't a directory: remove it by hand, then run ./portcullis host enable again"
  fi
  [ -d "${1%/*}" ] && [ ! -L "${1%/*}" ] || fail "${1%/*} isn't a directory: is this worker joined (./portcullis worker status)?"
  if [ ! -d "$1" ]; then
    _host_root mkdir -m 0750 -- "$1" </dev/null || fail "could not make $1"
    _HOST_TREE_ROOT="$1"
  fi
  _host_root chown -h "$2:$3" -- "$1" </dev/null || fail "could not give $1 to the agent ($2:$3)"
}

# _host_print_install <checkout> <writer uid> <writer gid> <user> <carrier>
# — print mode: the root commands in order, the files staged in
# tmp/hostcare-install. The writer is the Hub (primary) or the agent (worker).
_host_print_install() {
  local c="$1" hu="$2" hg="$3" user="$4" carrier="$5" stage u script
  stage="$(_host_stage)" || exit 1
  _host_stage_clear || exit 1
  mkdir -m 0700 "$stage" || fail "could not make $stage"
  cp "$_HOST_TMP/hostcare" "$_HOST_TMP/config.json" "$_HOST_TMP/settings.json" "$stage/" || fail "could not stage the files in $stage"
  for u in $HOST_UNITS; do
    cp "$_HOST_TMP/units/$u" "$stage/$u" || fail "could not stage the files in $stage"
  done
  if [ "$carrier" = worker ]; then
    script="$(_host_install_script "$stage" "$stage" "" worker "$c/worker-data/hostcare" "$hu" "$hg")" || exit 1
  else
    script="$(_host_install_script "$stage" "$stage" "$c/hostcare-data/host" primary "$c/hostcare-data" "$(id -u)" "$(id -g)" "$hu" "$hg")" || exit 1
  fi
  # The staged files are installed by the script's put (one open each, no
  # symlink followed); the settings redirect is read as the operator (the
  # stage is theirs). The same sudo prefix as disable / run / reboot /
  # clear-hold print.
  warn "No root here (not root, sudo -n refused, no terminal for a password): nothing was changed. Run these, in this order:"
  echo "sudo sh -eu <<'EOF'"
  printf '%s\n' "$script"
  echo "EOF"
  printf 'sudo %s\n' \
    "$(_sq "$HOST_BIN") enable --settings-stdin < $(_sq "$stage/settings.json")" \
    "systemctl enable --now portcullis-host.timer portcullis-host-request.path" \
    "systemctl enable portcullis-host-boot.service"
  # A worker has no Hub (and so no overlay): nothing more.
  [ "$carrier" = worker ] || printf 'Then, as %s (not root), recreate the Hub with host care:\n  cd %s && ./portcullis up\n' "$user" "$(_sq "$c")"
  exit 1
}

# _host_install <out_dir to chown 0:0 | ""> — step 6: binary, config,
# units, a primary's out_dir 0:0 (a worker's <out> is its <in>, the
# agent's), daemon-reload; stops at the first failure.
_host_install() {
  local script
  script="$(_host_install_script "$_HOST_TMP" "$_HOST_TMP/units" "$1")" || return 1
  _host_root sh -eu -c "$script" sh </dev/null
}

# _host_uninstall <lib made> <etc made> — a failed first enable (ruling R4):
# remove what step 6 installed; the dirs only when this run made them and
# they are empty.
_host_uninstall() {
  local u left=""
  local -a files=("$HOST_BIN" "$HOST_ETC_DIR/config.json")
  for u in $HOST_UNITS; do files+=("$HOST_UNIT_DIR/$u"); done
  _host_root rm -f -- "${files[@]}" || left="the binary, config.json and units"
  [ "$1" != true ] || _host_root rmdir -- "$HOST_LIB_DIR" 2>/dev/null || true
  [ "$2" != true ] || _host_root rmdir -- "$HOST_ETC_DIR" 2>/dev/null || true
  _host_root systemctl daemon-reload || true
  [ -z "$left" ] || warn "could not remove $left: remove ${files[*]} by hand"
}

# host_enable — turn host care on for this primary or worker (§21.15
# "enable"). A worker has no Hub: its tree is worker-data/hostcare (the
# agent's files, §17.4), and there is no overlay and no Hub to recreate.
host_enable() {
  local checkout user first=true seq hu hg lib_made=false etc_made=false rc=0 msg err prev carrier out status
  _host_worker_not_kube
  # A Kubernetes install host: nodeagent carries host care (plan 05).
  if _host_kube; then _host_kube_enable; return 0; fi
  carrier="$(_host_carrier)"
  # A worker loads its .env as the worker's commands do (worker.sh).
  [ "$carrier" != worker ] || export _PORTCULLIS_WORKER_CMD=1
  need_env
  _host_runtime >/dev/null || exit 1
  user="$(_host_user)" || exit 1
  [ "$(id -u)" != 0 ] || fail "run ./portcullis host enable as the operator (the account that runs ./portcullis), not as root: host care runs ./portcullis as that account; root steps go through sudo"
  checkout="$(_host_checkout)" || exit 1
  [ -d "$HOST_SYSTEMD_RUN" ] || fail "host care needs systemd"
  # A worker's server id comes from its agent, ready (§21.2): asked first.
  [ "$carrier" != worker ] || _host_worker_server >/dev/null || exit 1
  if [ "$carrier" = worker ]; then out="$checkout/worker-data/hostcare"; else out="$checkout/hostcare-data/host"; fi
  status="$out/status.json"
  [ ! -e "$HOST_ETC_DIR/config.json" ] && [ ! -L "$HOST_ETC_DIR/config.json" ] || first=false
  if [ "$first" = true ]; then
    # No config.json: `hostcare status` can't run, and a worker's tree only
    # exists while host care is on, so the operator's read (missing → 1).
    seq="$(_host_status_seq "$status")" && seq=$((seq + 1)) || seq=1
  elif [ "$carrier" = worker ]; then
    # The agent's tree: only root reads it (ruling R23), so no print mode.
    _host_root_probe \
      || fail "host care is on: its settings seq is in $status, which only root can read (worker-data/hostcare is the agent's), and neither root, sudo -n nor an interactive sudo works here: nothing was changed; run ./portcullis host enable where sudo works"
    seq="$(_host_status_seq --worker)" \
      || fail "can't read the settings seq from $status as root ($HOST_BIN status --json; host care is on): nothing was changed; run ./portcullis host run, then enable again"
    seq=$((seq + 1))
  else
    seq="$(_host_status_seq "$status")" \
      || fail "can't read the settings seq from $status (host care is on): nothing was changed; run ./portcullis host run, then enable again"
    seq=$((seq + 1))
  fi

  # Steps 2–4: the checkout's binary, checked, and the files, in scratch.
  _host_tmp_make || fail "could not make a scratch directory under $PORTCULLIS_ROOT/tmp"
  _host_build_image || fail "could not build $HOST_IMAGE from $PORTCULLIS_HOME/hostcare"
  _host_extract "$_HOST_TMP/hostcare" || exit 1
  msg="$("$_HOST_TMP/hostcare" check-host)" || rc=$?
  case "$rc" in
    0) info "This host: ${msg#supported }" ;;
    3) fail "host care can't run on this host: ${msg#unsupported }" ;;
    *) fail "hostcare check-host failed (exit $rc)" ;;
  esac
  host_settings_json "$HOST_MODE" "$HOST_WINDOW" "$HOST_GRACE" "$HOST_UPDATES" "$seq" "cli:$user" > "$_HOST_TMP/settings.json" || exit 1
  host_config_json "$carrier" > "$_HOST_TMP/config.json" || exit 1
  host_units "$_HOST_TMP/units" "$carrier" || exit 1
  # The writer's host ids: the Hub's 10001:10001, or the agent's 10008:10001.
  if [ "$carrier" = worker ]; then
    # 10001 (CT_UID_HUB's number) is also the shared group: the agent runs
    # as 10008 with group 10001 (docker-compose.worker.yml), like the Hub.
    hu="$(ct_host_id "$CT_UID_AGENT")" && hg="$(ct_host_gid "$CT_UID_HUB")" || exit 1
  else
    hu="$(ct_host_id "$CT_UID_HUB")" && hg="$(ct_host_gid "$CT_UID_HUB")" || exit 1
  fi

  # No root: print every root step, change nothing (U3: no tree).
  _host_root_probe || _host_print_install "$checkout" "$hu" "$hg" "$user" "$carrier"

  # Step 5: the tree (an existing one is kept).
  if [ "$carrier" = worker ]; then
    _host_worker_tree "$out" "$hu" "$hg"
  else
    _host_tree_dir "$checkout/hostcare-data" 0755
    _host_tree_dir "$checkout/hostcare-data/hub" 0750
    ct_own "$CT_UID_HUB:$CT_UID_HUB" "$checkout/hostcare-data/hub"
    _host_tree_dir "$checkout/hostcare-data/host" 0755
  fi

  # Steps 6–7, as root.
  [ -d "$HOST_LIB_DIR" ] || lib_made=true
  [ -d "$HOST_ETC_DIR" ] || etc_made=true
  # A second enable keeps a copy of the config step 6 replaces (ruling R4b).
  prev=""
  if [ "$first" = false ] && cp -- "$HOST_ETC_DIR/config.json" "$_HOST_TMP/config.prev" 2>/dev/null; then
    prev="$_HOST_TMP/config.prev"
  fi
  rc=0 err="$_HOST_TMP/enable.err"
  local root_out=""   # a primary's <out> is root's; a worker's is the agent's
  [ "$carrier" = worker ] || root_out="$out"
  if ! _host_install "$root_out"; then
    rc=-1 msg="installing hostcare's files failed"
  else
    _host_root "$HOST_BIN" enable --settings-stdin < "$_HOST_TMP/settings.json" 2> "$err" || rc=$?
    case "$rc" in
      0) [ ! -s "$err" ] || cat "$err" >&2 ;;
      5) msg="hostcare refused config.json: $(cat "$err")" ;;
      6) cat "$err" >&2; msg="a host care run is already going: try again in a few minutes" ;;
      *) cat "$err" >&2; msg="hostcare enable failed (exit $rc)" ;;
    esac
  fi
  if [ "$rc" != 0 ]; then
    if [ "$first" = false ]; then
      [ "$rc" = 5 ] || fail "$msg. $HOST_STAYS_ON_MSG"
      # hostcare refused the new config: the previous one goes back.
      if [ -n "$prev" ] && _host_root_put "$_HOST_TMP" config.prev "$HOST_ETC_DIR/config.json" 0644 "$HOST_FILE_CAP"; then
        fail "$msg. The previous config.json was put back. $HOST_STAYS_ON_MSG"
      fi
      fail "$msg. The previous config.json couldn't be put back: $HOST_ETC_DIR/config.json is the refused one, so host care's runs stop until it is fixed; run ./portcullis host enable again"
    fi
    # A failure that may have left host changes behind keeps every file,
    # so `host disable` can put the host back (ruling R4b): only a
    # prior.json confirmed absent lets the CLI uninstall.
    if [ "$rc" != 5 ] && [ "$rc" != 6 ] && ! _host_root test ! -e "$HOST_PRIOR" -a ! -L "$HOST_PRIOR"; then
      _HOST_KEEP_TREE=true
      fail "$msg. host care's enable didn't finish: run ./portcullis host disable to put the host back"
    fi
    _host_uninstall "$lib_made" "$etc_made"
    fail "$msg: nothing of host care was left installed"
  fi
  _HOST_KEEP_TREE=true

  # Step 8: the units on before the Hub (its overlay needs the timer enabled).
  if ! { _host_root systemctl enable --now portcullis-host.timer portcullis-host-request.path \
         && _host_root systemctl enable portcullis-host-boot.service; }; then
    [ "$first" = true ] || fail "could not enable the host care units. $HOST_STAYS_ON_MSG"
    fail "host care is on, but its units couldn't be enabled: fix the cause and run ./portcullis host enable again (or ./portcullis host disable)"
  fi
  _host_stage_clear || warn "the old staged install files are still in $(_host_stage)"

  # Step 9: the Hub with the host-care overlay (a worker has no Hub: the
  # agent finds worker-data/hostcare on its own, §17.4).
  if [ "$carrier" = primary ]; then
    runtime_export
    case ":${COMPOSE_FILE:-}:" in
      *"/docker-compose.hostcare.yml:"*) ;;
      *) fail "host care is on, but the Hub's host-care overlay isn't active (is portcullis-host.timer enabled?): fix it, then run ./portcullis up" ;;
    esac
    rt_up_service hub || fail "host care is on, but the Hub wasn't recreated with it: run ./portcullis up"
  fi

  # Step 10.
  ok "Host care is on: mode $HOST_MODE, window $(_host_window_text "$HOST_WINDOW"), grace $HOST_GRACE days, $HOST_UPDATES updates"
  host_status_lines || true
}

# ── upgrade: this checkout's binary (§21.15 "upgrade") ────
# `./portcullis upgrade` on a primary and `./portcullis worker upgrade` on a
# worker put this checkout's hostcare binary in place of the installed one
# while host care is on: built, extracted and check-host'ed as enable does,
# installed root-owned through put (root directly, sudo -n, an interactive
# sudo, else the commands printed and exit 1 with nothing changed as root),
# under R58's quiesce (never while a run goes). Only the binary, and a unit
# whose text this checkout changes: config.json, the settings, the tree and
# the units' enablement are kept exactly (no option goes back to its
# default). Off: nothing is built or created. On Kubernetes nodeagent's
# upgrade replaces it (§20.3).

# _host_upgrade_print <again> <changed units> <unit…> — no root: the new
# files staged in tmp/hostcare-install, the one root script printed, exit 1.
_host_upgrade_print() {
  local again="$1" changed="$2" stage u script
  shift 2
  stage="$(_host_stage)" || exit 1
  _host_stage_clear || exit 1
  mkdir -m 0700 "$stage" || fail "could not make $stage"
  cp "$_HOST_TMP/hostcare" "$stage/" || fail "could not stage the files in $stage"
  for u in $changed; do cp "$_HOST_TMP/units/$u" "$stage/$u" || fail "could not stage the files in $stage"; done
  script="$(_host_quiesce_script --swap "$stage" "$stage" "$again" "$changed" "$@")" || exit 1
  warn "No root here (not root, sudo -n refused, no terminal for a password): nothing was changed. Host care is on and still runs its installed binary; put this checkout's in place with:"
  echo "sudo sh -eu <<'EOF'"
  printf '%s\n' "$script"
  echo "EOF"
  printf 'Then run %s again.\n' "$again"
  exit 1
}

# host_upgrade_binary <again> — the step above; <again> is the command its
# refusals name. Runs in a subshell of the caller (its scratch and EXIT
# trap end with it); a refusal exits 1.
host_upgrade_binary() {
  local again="$1" carrier u changed="" msg rc=0 script
  local -a units=()
  ! _host_kube || return 0
  # Off (status's test, §21.15): nothing is built or created.
  _host_there "$HOST_ETC_DIR/config.json" || return 0
  carrier="$(_host_carrier)"
  # On is also runtime_export's test: hostcare-data/hub (a primary's) and
  # portcullis-host.timer enabled. Anything between is an enable or
  # disable that didn't finish: the installed files are left alone.
  if { [ "$carrier" = primary ] && ! _runtime_hostcare_on; } \
     || [ "$(timeout 10 systemctl is-enabled portcullis-host.timer </dev/null 2>/dev/null)" != enabled ]; then
    warn "host care isn't fully on here (config.json is there, but portcullis-host.timer isn't enabled$([ "$carrier" = worker ] || echo " or hostcare-data/hub is missing"): an enable or disable didn't finish): its installed binary was left as it is; finish it with ./portcullis host disable, or ./portcullis host enable again"
    return 0
  fi
  info "Host care is on: building this checkout's hostcare binary..."
  _host_tmp_make || fail "could not make a scratch directory under $PORTCULLIS_ROOT/tmp: host care keeps its installed binary"
  _host_build_image || fail "could not build $HOST_IMAGE from $PORTCULLIS_HOME/hostcare: host care keeps its installed binary; fix it and run $again again"
  _host_extract "$_HOST_TMP/hostcare" || fail "host care keeps its installed binary; fix it and run $again again"
  msg="$("$_HOST_TMP/hostcare" check-host)" || rc=$?
  case "$rc" in
    0) ;;
    3) fail "this checkout's hostcare says host care can't run on this host: ${msg#unsupported }; host care keeps its installed binary (./portcullis host disable turns it off)" ;;
    *) fail "this checkout's hostcare check-host failed (exit $rc): host care keeps its installed binary; fix it and run $again again" ;;
  esac
  host_units "$_HOST_TMP/units" "$carrier" || fail "host care keeps its installed binary; fix it and run $again again"
  for u in $HOST_UNITS; do cmp -s "$_HOST_TMP/units/$u" "$HOST_UNIT_DIR/$u" || changed="$changed $u"; done
  changed="${changed# }"
  if cmp -s "$_HOST_TMP/hostcare" "$HOST_BIN" && [ -z "$changed" ]; then
    # (Also after the printed script ran: its staged copy goes.)
    _host_stage_clear || warn "the old staged files are still in $(_host_stage)"
    ok "Host care already runs this checkout's hostcare binary"
    return 0
  fi
  for u in $HOST_UNITS_STOP; do if _host_there "$HOST_UNIT_DIR/$u"; then units+=("$u"); fi; done
  _host_root_probe || _host_upgrade_print "$again" "$changed" "${units[@]}"
  script="$(_host_quiesce_script --swap "$_HOST_TMP" "$_HOST_TMP/units" "$again" "$changed" "${units[@]}")" \
    || fail "bad HOST_DISABLE_WAIT / HOST_DISABLE_POLL"
  _host_root sh -eu -c "$script" sh </dev/null || exit 1
  _host_stage_clear || warn "the old staged files are still in $(_host_stage)"
  ok "Host care runs this checkout's hostcare binary now${changed:+ (units updated: $changed)}; its settings and config.json are kept"
}

# ── host disable (§21.15) ─────────────────────────────────

# Step 1's order (the timer and the request path first: nothing starts a
# run while the services are stopped).
HOST_UNITS_STOP="portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service portcullis-host.service"
HOST_STILL_ON_MSG="host care is still on: run ./portcullis host disable (step 1 first)"
# R58: step 1 never stops a running host-care run (its apt-get / dnf /
# dpkg would get the unit's SIGTERM mid package step). It waits at most
# HOST_DISABLE_WAIT seconds for both services to be idle, polling every
# HOST_DISABLE_POLL seconds (plain globals: the tests set them).
HOST_DISABLE_WAIT=3600
HOST_DISABLE_POLL=5

# _host_quiesce_script <unit…> — step 1 (§21.15, R58) as one POSIX sh
# script for root; <unit…> are the host-care unit files still installed.
# (a) the timer and the request path stopped (that ends no run), each one
# that was active remembered; (b) a bounded wait until
# portcullis-host.service and portcullis-host-boot.service are both idle
# (ActiveState inactive or failed; an uninstalled unit reads inactive;
# active, activating, deactivating, reloading, refreshing, maintenance are
# busy; anything else, an empty answer included, refuses at once with the
# timer and path back); an interrupt (INT, TERM, HUP) before (d) puts
# them back too and exits 1; (c) past the
# bound the timer and path that were active are started again and the
# script refuses, exit 1, nothing else changed; (d) only then every unit
# is disabled (also a runtime enablement). (d) stops nothing: the timer and
# path are stopped already, and the services are never stopped — a run
# that started in between (an explicit `systemctl start`) runs on, and the
# script says so and exits 1 with the units disabled, so a re-run waits
# for it.
#
# _host_quiesce_script --swap <src> <unit src> <again> <changed units> <unit…>
# — the same (a)–(c) for an upgrade (§21.15 "upgrade"), whose (d) replaces
# the binary instead: while no run goes and none can start, put installs
# <src>/hostcare at HOST_BIN and each changed unit from <unit src> (then a
# daemon-reload), and the timer and path that were active are started
# again. An interrupt from (d) on is only noted until the puts return (put
# renames into place: the old binary or the new one, never half of it),
# then the timer and path are back and the script exits 1. A refusal in
# (a)–(c) changes nothing: the installed binary is kept. <again> is the
# command the messages name (./portcullis upgrade, ./portcullis worker
# upgrade).
_host_quiesce_script() {
  local mode=disable again="./portcullis host disable" kept="" src="" usrc="" new=""
  if [ "${1:-}" = --swap ]; then
    [ $# -ge 5 ] || return 1
    mode=swap src="$2" usrc="$3" again="$4" new="$5" kept=" (host care keeps its installed binary)"
    shift 5
  fi
  [[ "$HOST_DISABLE_WAIT" =~ ^[0-9]{1,6}$ ]] && [[ "$HOST_DISABLE_POLL" =~ ^[0-9]{1,3}$ ]] || return 1
  printf '%s\n' "W=$HOST_DISABLE_WAIT" "I=$HOST_DISABLE_POLL" "UNITS=$(_sq "$*")" \
    "MODE=$mode" "AGAIN=$(_sq "$again")" "KEPT=$(_sq "$kept")"
  if [ "$mode" = swap ]; then
    printf '%s\n' "SRC=$(_sq "$src")" "USRC=$(_sq "$usrc")" "NEW=$(_sq "$new")" "BIN=$(_sq "$HOST_BIN")" \
      "UD=$(_sq "$HOST_UNIT_DIR")" "BINCAP=$HOST_BIN_CAP" "CAP=$HOST_FILE_CAP"
  fi
  echo '{'
  echo '  set -eu'
  [ "$mode" != swap ] || _host_put_sh | sed 's/^/  /'
  cat <<'SCRIPT'
  # st <unit> — its ActiveState ("" when systemctl gives no answer).
  st() { systemctl show --property=ActiveState --value "$1" </dev/null 2>/dev/null || true; }
  # (a) nothing starts a new run.
  tp="" was=""
  for u in portcullis-host.timer portcullis-host-request.path; do
    case " $UNITS " in *" $u "*) ;; *) continue ;; esac
    tp="$tp $u"
    case "$(st "$u")" in
      active|activating|reloading) was="$was $u" ;;
      inactive|failed|deactivating) ;;
      *) echo "host care: the state of $u can't be read: nothing was changed$KEPT; run $AGAIN again" >&2; exit 1 ;;
    esac
  done
  # back — the timer and path that were active started again.
  back() {
    [ -n "$was" ] || return 0
    systemctl start $was </dev/null && return 0
    echo "host care: couldn't start$was again: start it by hand (sudo systemctl start$was)" >&2
    return 1
  }
  # Interrupted (Ctrl-C, a dropped ssh, a CI timeout) before (d): the
  # timer and path back as they were.
  if [ "$MODE" = swap ]; then WHAT=upgrade; else WHAT=disable; fi
  trap 'trap - INT TERM HUP; back || true; echo "host care: $WHAT interrupted: the timer and path unit are back as before; nothing else was changed$KEPT" >&2; exit 1' INT TERM HUP
  if [ -n "$tp" ]; then
    if ! systemctl stop $tp </dev/null; then
      back || true
      echo "host care: couldn't stop$tp: nothing else was changed$KEPT; fix it and run $AGAIN again" >&2
      exit 1
    fi
  fi
  # (b) a running host-care run is waited for, never stopped. busy: 0 =
  # a service runs (named in $b), 1 = both idle, 2 = a state can't be read
  # (named in $x; never taken for idle or for a run).
  busy() {
    b="" x=""
    for u in portcullis-host.service portcullis-host-boot.service; do
      case "$(st "$u")" in
        inactive|failed) ;;
        active|activating|deactivating|reloading|refreshing|maintenance) b="$b $u" ;;
        *) x="$x $u" ;;
      esac
    done
    if [ -n "$x" ]; then return 2; fi
    [ -n "$b" ]
  }
  unreadable() {
    echo "host care: can't read the state of$x: $1; run $AGAIN again" >&2
    exit 1
  }
  end=$(( $(date +%s) + W )) said=no
  while :; do
    r=0; busy || r=$?
    if [ "$r" = 2 ]; then
      if back; then unreadable "nothing was changed$KEPT"; else unreadable "nothing else was changed$KEPT"; fi
    fi
    [ "$r" = 0 ] || break
    if [ "$(date +%s)" -ge "$end" ]; then
      # (c) refused: the timer and path as they were.
      if back; then
        echo "host care: a host-care run is still going ($b ) after $W s: nothing was changed$KEPT; wait for it to finish (journalctl -u portcullis-host*) and run $AGAIN again" >&2
      else
        echo "host care: a host-care run is still going ($b ) after $W s: nothing else was changed$KEPT; start the timer and path again as said above, or wait for the run to finish and run $AGAIN again" >&2
      fi
      exit 1
    fi
    if [ "$said" = no ]; then
      echo "host care: waiting for the running$b to finish (at most $W s; a run is never stopped mid-way)"
      said=yes
    fi
    sleep "$I"
  done
  if [ "$MODE" = swap ]; then
    # (d) upgrade: no run goes and none can start (the timer and path are
    # stopped): the binary, then each changed unit, put in place; an
    # interrupt is only noted until the puts return. Then the timer and
    # path back as they were.
    intr=no pb=0 pu=0
    trap 'intr=yes' INT TERM HUP
    put "$SRC" hostcare "$BIN" 0755 "$BINCAP" || pb=1
    if [ "$pb" = 0 ] && [ -n "$NEW" ]; then
      for u in $NEW; do put "$USRC" "$u" "$UD/$u" 0644 "$CAP" || { pu=1; break; }; done
      [ "$pu" != 0 ] || systemctl daemon-reload </dev/null || pu=1
    fi
    trap - INT TERM HUP
    bk=yes; back || bk=no
    if [ "$pb" != 0 ]; then
      echo "host care: this checkout's hostcare binary couldn't be installed: host care keeps its installed binary; fix it and run $AGAIN again" >&2
      exit 1
    fi
    if [ "$pu" != 0 ]; then
      echo "host care: this checkout's hostcare binary is installed, but its changed units ($NEW ) couldn't all be: fix it and run $AGAIN again" >&2
      exit 1
    fi
    if [ "$bk" = no ]; then
      echo "host care: this checkout's hostcare binary is installed, but the timer and path unit couldn't be started again: start them as said above" >&2
      exit 1
    fi
    if [ "$intr" = yes ]; then
      echo "host care: upgrade interrupted: this checkout's hostcare binary is installed and the timer and path unit are back as before" >&2
      exit 1
    fi
    exit 0
  fi
  # (d) every unit disabled; nothing is stopped. From here the timer and
  # path stay stopped: they are being turned off.
  trap - INT TERM HUP
  if [ -n "$UNITS" ]; then
    if ! { systemctl disable $UNITS </dev/null && systemctl disable --runtime $UNITS </dev/null; }; then
      echo "host care: could not disable the host care units ($UNITS): nothing else was changed; fix it and run ./portcullis host disable again" >&2
      exit 1
    fi
  fi
  r=0; busy || r=$?
  [ "$r" != 2 ] || unreadable "the units are disabled, nothing else was changed"
  if [ "$r" = 0 ]; then
    echo "host care: a host-care run started meanwhile ($b ): the units are disabled, nothing else was changed; run ./portcullis host disable again (it waits for the run)" >&2
    exit 1
  fi
}
SCRIPT
}

_host_there() { [ -e "$1" ] || [ -L "$1" ]; }

# _host_root_there <path> — the path exists (-e or -L), checked as root
# (the state dir is 0700 root). No answer refuses (fail closed).
_host_root_there() {
  local a
  # shellcheck disable=SC2016  # $1 is the inner shell's
  a="$(_host_root sh -c 'if [ -e "$1" ] || [ -L "$1" ]; then echo present; else echo absent; fi' sh "$1" </dev/null)" || a=""
  case "$a" in
    present) return 0 ;;
    absent) return 1 ;;
    *) fail "host care: can't check $1 as root" ;;
  esac
}

# _host_root_phys — PORTCULLIS_ROOT's physical path (what config.json's
# checkout and the tree are built from, ruling R2): absolute, not /, no
# control character. Every removal path starts with it or a constant.
_host_root_phys() {
  local r
  r="$(cd -P "${PORTCULLIS_ROOT:-}" 2>/dev/null && pwd)" || r=""
  case "$r" in
    /?*) [[ "$r" != *[[:cntrl:]]* ]] && [[ "$r" != *'%'* ]] && printf '%s\n' "$r" && return 0 ;;
  esac
  echo "host care: PORTCULLIS_ROOT ('${PORTCULLIS_ROOT:-}') must be an existing absolute directory other than /" >&2
  return 1
}

# _host_leftover <root|plain> — something of host care is left (judged from
# files on disk only, never the engine): sets _HOST_LEFT to the first one
# found and returns 0; returns 1 when nothing is left. root: the state dir
# is checked as root; plain: as the caller.
_HOST_LEFT=""
_host_leftover() {
  local how="$1" u p r
  _HOST_LEFT=""
  r="$(_host_root_phys)" || exit 1
  for u in $HOST_UNITS; do
    _host_there "$HOST_UNIT_DIR/$u" && { _HOST_LEFT="$HOST_UNIT_DIR/$u"; return 0; }
  done
  for p in "$HOST_ETC_DIR/config.json" "$HOST_BIN" "$(_host_tree_top "$r")" "$r/monitoring/textfile/host.prom"; do
    _host_there "$p" && { _HOST_LEFT="$p"; return 0; }
  done
  # The overlay in the compose file list runtime_export would export (a
  # primary's: a worker has no Hub).
  if [ "$(_host_carrier)" = primary ] && _runtime_hostcare_on; then _HOST_LEFT="the Hub's host-care overlay"; return 0; fi
  if [ "$how" = root ]; then
    _host_root_there "$HOST_STATE_DIR" && { _HOST_LEFT="$HOST_STATE_DIR"; return 0; }
  else
    _host_there "$HOST_STATE_DIR" && { _HOST_LEFT="$HOST_STATE_DIR"; return 0; }
  fi
  return 1
}

# _host_can_see <path> — the caller can tell whether <path> exists: its
# nearest existing ancestor is searchable (a missing one under a searchable
# parent is truly missing; under an unsearchable one, unknown).
_host_can_see() {
  local d="${1%/*}"
  d="${d:-/}"
  while [ ! -e "$d" ]; do d="${d%/*}"; d="${d:-/}"; done
  [ -x "$d" ]
}

# _host_unit_off <unit> — the unit is neither enabled nor running, read as
# the operator (bounded, stdin closed). Off: is-enabled disabled, static,
# masked or not found; is-active inactive or failed. Any other answer, or
# none, is on.
_host_unit_off() {
  local out
  out="$(timeout 10 systemctl is-enabled "$1" </dev/null 2>&1)" || true
  case "$out" in
    disabled|static|masked|not-found) ;;
    *"No such file or directory"|*"not found"*) [[ "$out" != *$'\n'* ]] || return 1 ;;
    *) return 1 ;;
  esac
  out="$(timeout 10 systemctl is-active "$1" </dev/null 2>&1)" || true
  case "$out" in inactive|failed) return 0 ;; *) return 1 ;; esac
}

# host_disable_hub_only — step 2 on its own (§21.15): the Hub recreated
# without the host-care overlay, as the operator; only while every unit is
# off. It never adds the overlay and touches nothing else.
host_disable_hub_only() {
  local u
  for u in $HOST_UNITS_STOP; do
    _host_unit_off "$u" || fail "$HOST_STILL_ON_MSG"
  done
  need_env
  runtime_export --hostcare-overlay off
  rt_up_service hub || fail "the Hub couldn't be recreated without host care: fix the cause and run ./portcullis host disable --hub-only again"
  ok "The Hub runs without host care"
}

# _host_disable_script <src dir> <cli|print> — steps 3–6 (§21.15) as one
# POSIX sh script for root. It decides the branch itself from S and P; a
# missing binary / config.json (P present) is installed from <src dir>.
# The paths are the HOST_* constants and PORTCULLIS_ROOT's physical path;
# T is this carrier's tree (_host_tree_top). The body is one brace group,
# so sh has parsed all of it before anything runs (a heredoc on stdin stays
# intact). Removing the tree retries a "Directory not empty" (a file its
# writer added meanwhile: a worker's agent keeps running, §21.15) up to 5
# tries, 1 s apart; then the gone-check fails.
_host_disable_script() {
  local r
  r="$(_host_root_phys)" || return 1
  printf '%s\n' "R=$(_sq "$r")" "T=$(_sq "$(_host_tree_top "$r")")" "S=$(_sq "$HOST_STATE_DIR")" "P=$(_sq "$HOST_PRIOR")" \
    "BIN=$(_sq "$HOST_BIN")" "LIB=$(_sq "$HOST_LIB_DIR")" "ETC=$(_sq "$HOST_ETC_DIR")" \
    "UD=$(_sq "$HOST_UNIT_DIR")" "MI=$(_sq "$HOST_MOUNTINFO")" "SRC=$(_sq "$1")" "MODE=$2" \
    "UNITS=$(_sq "$HOST_UNITS")" "BINCAP=$HOST_BIN_CAP" "CAP=$HOST_FILE_CAP"
  echo '{'
  echo '  set -eu'
  _host_put_sh | sed 's/^/  /'
  cat <<'SCRIPT'
  there() { [ -e "$1" ] || [ -L "$1" ]; }
  PROM="$R/monitoring/textfile/host.prom"; CFG="$ETC/config.json"; STAGE="$R/tmp/hostcare-install"
  case "$R" in /?*) ;; *) echo "host care: the checkout path '$R' isn't absolute: nothing was changed" >&2; exit 1 ;; esac
  case "$T" in "$R"/?*) ;; *) echo "host care: the tree '$T' isn't under the checkout: nothing was changed" >&2; exit 1 ;; esac
  # Already off: nothing of host care is left.
  left=no
  for u in $UNITS; do if there "$UD/$u"; then left=yes; fi; done
  for p in "$CFG" "$BIN" "$T" "$S" "$PROM"; do if there "$p"; then left=yes; fi; done
  if [ "$left" = no ]; then
    echo "host care is already off"
    exit 0
  fi
  # Step 3: hostcare disable, only with prior.json (a dangling or
  # other-type entry is hostcare's to refuse).
  warn=no prior=no
  if there "$P"; then
    prior=yes bin=no cfg=no
    # The staged files are the operator's: refused unless regular files,
    # and installed through put (one open, no symlink followed).
    if [ ! -e "$BIN" ]; then
      bin=yes
      if ! there "$SRC/hostcare"; then
        echo "prior.json is kept; the hostcare binary is missing and nothing was staged: run ./portcullis host disable again as the operator" >&2
        exit 1
      fi
    fi
    if [ ! -e "$CFG" ]; then
      cfg=yes
      if ! there "$SRC/config.json"; then
        echo "prior.json is kept; config.json is missing and nothing was staged: run ./portcullis host disable again as the operator" >&2
        exit 1
      fi
    fi
    for f in hostcare config.json; do
      case "$f:$bin:$cfg" in hostcare:yes:*|config.json:*:yes) ;; *) continue ;; esac
      if [ -L "$SRC/$f" ] || [ ! -f "$SRC/$f" ]; then
        echo "prior.json is kept; the staged $SRC/$f is a symlink or not a regular file: refused, nothing was installed; run ./portcullis host disable again as the operator" >&2
        exit 1
      fi
    done
    if [ "$bin" = yes ]; then
      install -d -m 0755 "$LIB"
      put "$SRC" hostcare "$BIN" 0755 "$BINCAP" || { echo "prior.json is kept; run ./portcullis host disable again as the operator" >&2; exit 1; }
    fi
    if [ "$cfg" = yes ]; then
      install -d -m 0755 "$ETC"
      put "$SRC" config.json "$CFG" 0644 "$CAP" || { echo "prior.json is kept; run ./portcullis host disable again as the operator" >&2; exit 1; }
    fi
    rc=0 intr=no
    # R76: an interrupt while hostcare disable runs only marks it (sh runs
    # the trap once the call returns, and hostcare may have finished by
    # then); prior.json decides what is said. Either way exit 1, the units
    # left disabled (nothing restarted), and a re-run continues.
    trap 'intr=yes' INT TERM HUP
    "$BIN" disable </dev/null || rc=$?
    trap - INT TERM HUP
    if [ "$intr" = yes ]; then
      if there "$P"; then
        echo "host care: disable interrupted while hostcare disable ran: prior.json and the package-manager configuration are kept, the host-care units stay disabled; run ./portcullis host disable again" >&2
      else
        echo "host care: disable interrupted after hostcare disable finished: the package-manager configuration is back as before enable, the host-care units stay disabled; run ./portcullis host disable again to remove what's left" >&2
      fi
      exit 1
    fi
    if [ "$rc" != 0 ]; then
      echo "hostcare disable failed (exit $rc): prior.json is kept; fix what it says above and run ./portcullis host disable again" >&2
      exit 1
    fi
  elif there "$S"; then
    warn=yes
  fi
  # Step 4: without prior.json the leftovers go here: no mount at or under
  # them, a symlinked top unlinked only, never followed.
  if [ "$prior" = no ]; then
    if [ ! -r "$MI" ]; then echo "host care: can't read $MI: nothing was removed" >&2; exit 1; fi
    rT=$(realpath -m -- "$T"); rP=$(realpath -m -- "$PROM"); rS=$(realpath -m -- "$S")
    hit=$(awk '{ print $5 }' "$MI" | while IFS= read -r mp; do
      mp=$(printf '%b' "$(printf '%s' "$mp" | sed 's/\\\([0-7][0-7][0-7]\)/\\0\1/g')")
      mp=$(realpath -m -- "$mp")
      for t in "$rT" "$rP" "$rS"; do
        case "$mp" in "$t"|"$t"/*) printf '%s\n' "$mp"; exit 0 ;; esac
      done
    done)
    if [ -n "$hit" ]; then
      echo "a mount is at or under host care's files: $hit (unmount it, then run ./portcullis host disable again): nothing was removed" >&2
      exit 1
    fi
    for top in "$T" "$S"; do
      if [ -L "$top" ]; then
        # The target is whoever made the link's (a worker's agent): its
        # control characters are replaced before it is printed.
        tg=$(readlink -- "$top" || true)
        tg=$(printf '%s' "$tg" | LC_ALL=C tr '[:cntrl:]' '?')
        rm -f -- "$top"
        echo "$top was a symlink to $tg: removed the link only, $tg was left as it is"
      elif [ -e "$top" ]; then
        # The retry is for the tree ($T) only: on a worker the running agent
        # can write a file (a request) there between rm's walk and its rmdir.
        # $S is root's alone and the units are stopped: one try, no retry.
        n=1
        while :; do
          if err=$(LC_ALL=C rm -r --one-file-system -- "$top" 2>&1 </dev/null); then break; fi
          case "$top:$err" in
            "$T:"*"Directory not empty"*) if [ "$n" -lt 5 ] && there "$top"; then n=$((n + 1)); sleep 1; continue; fi ;;
          esac
          printf '%s\n' "$err" >&2
          break
        done
      fi
    done
    if there "$PROM"; then rm -f -- "$PROM"; fi
  fi
  # Step 5: the gone-check.
  for p in "$T" "$S"; do
    if there "$p"; then
      echo "$p is still there: the units, config.json and the binary were kept; remove it (or fix the cause), then run ./portcullis host disable again" >&2
      exit 1
    fi
  done
  # Step 6: the units, config.json, the binary, the staged files.
  for u in $UNITS; do if there "$UD/$u"; then rm -f -- "$UD/$u"; fi; done
  systemctl daemon-reload || echo "host care: systemctl daemon-reload failed: run it by hand" >&2
  if there "$CFG"; then rm -f -- "$CFG"; fi
  if [ -d "$ETC" ] && [ ! -L "$ETC" ]; then rmdir -- "$ETC"; fi
  if there "$BIN"; then rm -f -- "$BIN"; fi
  if [ -d "$LIB" ] && [ ! -L "$LIB" ]; then rmdir -- "$LIB" 2>/dev/null || true; fi
  if [ -d "$STAGE" ] && [ ! -L "$STAGE" ]; then
    for f in hostcare config.json settings.json $UNITS; do rm -f -- "$STAGE/$f"; done
    rmdir -- "$STAGE" 2>/dev/null || echo "host care: $STAGE holds other files: remove it by hand" >&2
  fi
  if [ "$warn" = yes ]; then
    echo "no prior.json: the package-manager configuration was not restored; check it by hand" >&2
    exit 1
  fi
  if [ "$MODE" = print ]; then echo "Host care is off; the package-manager configuration is as it was before enable"; fi
}
SCRIPT
}

# _host_disable_print — no root (S-round): change nothing, print the steps
# with who runs them. A missing binary / config.json is staged for the
# script's P branch (the operator can read both paths); the state dir is
# root-only, so the script itself judges "already off" and the branch.
_host_disable_print() {
  local stage u script quiesce
  local -a units=()
  for u in $HOST_UNITS_STOP; do if _host_there "$HOST_UNIT_DIR/$u"; then units+=("$u"); fi; done
  stage="$(_host_stage)" || exit 1
  if [ ! -e "$HOST_BIN" ] || [ ! -e "$HOST_ETC_DIR/config.json" ]; then
    _host_stage_clear || exit 1
    [ -d "$PORTCULLIS_ROOT/tmp" ] || mkdir -m 0700 "$PORTCULLIS_ROOT/tmp" || fail "could not make $PORTCULLIS_ROOT/tmp"
    mkdir -m 0700 "$stage" || fail "could not make $stage"
    if [ ! -e "$HOST_BIN" ] && ! ( need_env >&2 && _host_build_image && _host_extract "$stage/hostcare" ); then
      rm -f -- "$stage/hostcare"
      warn "the hostcare binary couldn't be built to stage it: the script stops if prior.json needs it"
    fi
    if [ ! -e "$HOST_ETC_DIR/config.json" ] && ! ( need_env >&2 && host_config_json "$(_host_carrier)" ) > "$stage/config.json"; then
      rm -f -- "$stage/config.json"
      warn "config.json couldn't be written to stage it: the script stops if prior.json needs it"
    fi
  fi
  quiesce="$(_host_quiesce_script "${units[@]}")" || exit 1
  script="$(_host_disable_script "$stage" print)" || exit 1
  warn "No root here (not root, sudo -n refused, no terminal for a password): nothing was changed. Run these in this order:"
  echo "# step 1 (root)"
  echo "#   no new run, a running one waited for (at most $HOST_DISABLE_WAIT s, never stopped), then the units disabled"
  [ "${#units[@]}" -gt 0 ] || echo "#   no unit file is left: nothing to disable"
  echo "sudo sh -eu <<'EOF'"
  printf '%s\n' "$quiesce"
  echo "EOF"
  # A worker has no Hub: no step 2.
  if [ "$(_host_carrier)" = primary ]; then
    echo "# step 2 (operator)"
    echo "cd $(_sq "$PORTCULLIS_HOME") && ./portcullis host disable --hub-only"
  fi
  echo "# steps 3–6 (root)"
  echo "sudo sh -eu <<'EOF'"
  printf '%s\n' "$script"
  echo "EOF"
  exit 1
}

# host_disable — turn host care off on this primary or worker (§21.15
# "disable"; a worker's is the same without step 2): from whatever is left,
# in order, never half-off; a re-run finishes.
host_disable() {
  local u script rc=0 what="" carrier
  local -a units=()
  _host_worker_not_kube
  [ "$HOST_HUB_ONLY" != true ] || { host_disable_hub_only; return 0; }
  if _host_kube; then _host_kube_disable; return 0; fi
  carrier="$(_host_carrier)"
  # A worker loads its .env as the worker's commands do (worker.sh).
  [ "$carrier" != worker ] || export _PORTCULLIS_WORKER_CMD=1
  # Off already (U3: off means nothing is created): judged as the caller
  # first, so print mode on an off host neither builds nor stages anything.
  # Only when the caller can see the state dir's place at all: an
  # unsearchable parent decides nothing (then root, or the printed script,
  # judges it).
  if _host_can_see "$HOST_STATE_DIR" && ! _host_leftover plain; then
    ok "host care is already off"
    return 0
  fi
  _host_root_probe || _host_disable_print
  if ! _host_leftover root; then
    ok "host care is already off"
    return 0
  fi
  need_env

  # Step 1 (R58): no new run, a running one waited for (never stopped: its
  # package step would get the SIGTERM), then every unit disabled (a
  # runtime enablement too). A refusal changed nothing; it says why.
  for u in $HOST_UNITS_STOP; do if _host_there "$HOST_UNIT_DIR/$u"; then units+=("$u"); fi; done
  script="$(_host_quiesce_script "${units[@]}")" || fail "bad HOST_DISABLE_WAIT / HOST_DISABLE_POLL"
  _host_root sh -eu -c "$script" sh </dev/null || exit 1

  # Step 2: the Hub stops writing hostcare-data/hub first. A worker has no
  # Hub; its agent keeps running (it runs the worker's apps) and writes into
  # worker-data/hostcare until the tree is gone: the removals retry
  # ENOTEMPTY (hostcare's and step 4's), after which the agent's writes
  # answer 409 off and create nothing (§17.4).
  if [ "$carrier" = primary ]; then
    runtime_export --hostcare-overlay off
    rt_up_service hub || fail "the Hub couldn't be recreated without host care: nothing else was changed (the units are stopped and disabled); fix it and run ./portcullis host disable again"
  fi

  # Step 3's restore: with prior.json, a missing binary / config.json is
  # put back first; nothing else changes when either can't be.
  _host_tmp_make || fail "could not make a scratch directory under $PORTCULLIS_ROOT/tmp"
  if _host_root_there "$HOST_PRIOR"; then
    if [ ! -e "$HOST_BIN" ] && ! { _host_build_image && _host_extract "$_HOST_TMP/hostcare"; }; then
      what="the hostcare binary (it couldn't be built from $PORTCULLIS_HOME/hostcare)"
    elif [ ! -e "$HOST_ETC_DIR/config.json" ] && ! host_config_json "$carrier" > "$_HOST_TMP/config.json"; then
      what="config.json (it couldn't be written again)"
    fi
    [ -z "$what" ] || fail "prior.json is kept; host care can only be turned off with it: fix $what and run ./portcullis host disable again"
  fi

  # Steps 3–6 as root, in one script (the same one print mode shows).
  script="$(_host_disable_script "$_HOST_TMP" cli)" || exit 1
  _host_root sh -eu -c "$script" sh </dev/null || rc=$?
  [ "$rc" = 0 ] || exit 1

  # Step 7: the tree is gone, so no overlay.
  runtime_export
  ok "Host care is off; the package-manager configuration is as it was before enable"
}

# ── host run / reboot / clear-hold ────────────────────────
# The installed binary as root, from the files on disk only (no .env, no
# engine, no CLI lock: rulings R14, R15).

_host_require_on() {
  _host_there "$HOST_ETC_DIR/config.json" || fail "host care is off (./portcullis host enable)"
}

# _host_root_or_print <cmd…> [&& <cmd…>] — root available, or the exact
# command line printed and exit 1.
_host_root_or_print() {
  local a line="sudo"
  _host_root_probe && return 0
  for a in "$@"; do
    if [ "$a" = "&&" ]; then line="$line && sudo"; else line="$line $(_sq "$a")"; fi
  done
  warn "No root here (not root, sudo -n refused, no terminal for a password): nothing was changed. Run this:"
  printf '  %s\n' "$line"
  exit 1
}

host_run() {
  local rc=0
  _host_require_on
  _host_root_or_print "$HOST_BIN" run
  _host_root "$HOST_BIN" run || rc=$?
  [ "$rc" != 6 ] || echo "a host care run is already going" >&2
  exit "$rc"
}

host_reboot() {
  local user kind=reboot_window
  user="$(_host_user)" || exit 1
  _host_require_on
  [ "$HOST_AT" != now ] || kind=reboot_now
  # Kubernetes (P3): no units, nodeagent runs hostcare and asks nodeadm for
  # the maintenance window; the CLI request is stored for its next round.
  if _host_kube; then
    _host_root_or_print "$HOST_BIN" request --kind "$kind" --actor "cli:$user"
    _host_root "$HOST_BIN" request --kind "$kind" --actor "cli:$user" || exit 1
    info "on Kubernetes the reboot waits for this node's host-care window and nodeadm's once-per-24 h limit: nodeagent acts on the request at its next round"
    return 0
  fi
  _host_root_or_print "$HOST_BIN" request --kind "$kind" --actor "cli:$user" "&&" systemctl start --no-block portcullis-host.service
  _host_root "$HOST_BIN" request --kind "$kind" --actor "cli:$user" || exit 1
  _host_root systemctl start --no-block portcullis-host.service \
    || fail "the request is stored, but portcullis-host.service didn't start: the next hourly run acts on it"
}

host_clear_hold() {
  local user
  user="$(_host_user)" || exit 1
  _host_require_on
  _host_root_or_print "$HOST_BIN" clear-hold --actor "cli:$user"
  _host_root "$HOST_BIN" clear-hold --actor "cli:$user" || exit 1
}

# ── the Kubernetes install host (contract §20.3, §21.15; plan 05) ──
# nodeagent carries host care on a node: `nodeagent hostcare state | enable
# --config-stdin | disable` as root, this node only (U2). The cluster's
# settings, the offs and the nodes' status go through the Hub's control
# socket (`hub hostcare …`, kubectl exec into its pod). The CLI never writes
# a host-care file itself: nodeagent writes config.json and installs the
# binary (P5). KUBE_NODEAGENT_BIN / KUBE_NODEAGENT_STATE are node.sh's.

HOST_KUBE_DIR=/var/lib/portcullis/nodeagent/hostcare   # <in> = <out> (§21.1)
HOST_KUBE_READ_TIMEOUT=30   # seconds: a read of the Hub's host-care status
HOST_KUBE_OFF_TIMEOUT=60    # seconds: the Hub's off (R44: a timeout warns, the local disable still runs)
HOST_KUBE_NOT_NODE_MSG="host care on Kubernetes runs on the cluster's own nodes: run this on the install host"

# _host_kube_is_node — this host is a node of the cluster (k3s's unit).
_host_kube_is_node() { timeout 10 systemctl cat k3s.service </dev/null >/dev/null 2>&1; }

# _host_kube_self_name — the node name k3s's unit gives this host (as the
# operator; only to put this node's block first in `host status`).
_host_kube_self_name() {
  timeout 10 systemctl cat k3s.service </dev/null 2>/dev/null \
    | sed -n "s/^[[:space:]]*'--node-name=\([a-z][a-z0-9-]*\)'.*/\1/p" | head -n1 || true
}

# _host_kube_self [any] — this node's id from nodeagent's state.json (root
# 0600; the id nodeagent pins config.json's server to) in _HK_ID, and that
# it is the adopted first node (holds_core; not checked with "any": a
# disable needs only the id). Returns 1 with the reason in _HK_WHY.
_host_kube_self() {
  local st
  _HK_ID="" _HK_WHY=""
  st="$(_host_root head -c 65537 -- "$KUBE_NODEAGENT_STATE/state.json" </dev/null 2>/dev/null)" \
    || { _HK_WHY="nodeagent's state.json can't be read (is this node joined?)"; return 1; }
  [ "${#st}" -le 65536 ] || { _HK_WHY="nodeagent's state.json is larger than 64 KiB"; return 1; }
  _HK_ID="$(printf '%s' "$st" | jq -er 'if type == "object" and .v == 1 and (.id | type == "string") then .id else error("bad") end' 2>/dev/null)" \
    && [[ "$_HK_ID" =~ $NODE_ID_RE ]] || { _HK_ID="" _HK_WHY="nodeagent's state.json holds no valid node id"; return 1; }
  [ "${1:-}" != any ] || return 0
  printf '%s' "$st" | jq -e '.adopted == true' >/dev/null 2>&1 \
    || { _HK_WHY="this node ($_HK_ID) isn't the cluster's first node, which holds the core: run ./portcullis host enable on the install host"; return 1; }
}

# _host_kube_hub <args…> — `hub hostcare <args…>` in the Hub pod (stdin
# passed through, its stdout on stdout). Returns its exit code (0 done, 1
# refused, 2 usage, 3 not answered; kubectl's own failures as theirs) with
# its stderr, minus kubectl's "command terminated" line, in _HK_ERR. In a
# subshell, so a missing context fails the call, not the command (off never
# depends on the Hub). Call it directly, not in $(…). --read: a read,
# bounded to HOST_KUBE_READ_TIMEOUT seconds; --off: an off, bounded to
# HOST_KUBE_OFF_TIMEOUT (R44; kubectl under timeout, 124 = no answer).
_host_kube_hub() {
  local ef rc=0 t=""
  _HK_ERR=""
  case "${1:-}" in
    --read) t="$HOST_KUBE_READ_TIMEOUT"; shift ;;
    --off) t="$HOST_KUBE_OFF_TIMEOUT"; shift ;;
  esac
  ef="$(mktemp)" || { _HK_ERR="no scratch file for the Hub's answer"; return 1; }
  # shellcheck disable=SC2030,SC2031  # the subshell's own ref
  ( kube_ctx
    ref="$(_node_hub_ref)"
    if [ -n "$t" ]; then
      timeout -k 5 "$t" kubectl --context "$PORTCULLIS_KUBE_CONTEXT" -n "$(kube_ns)" exec -i "$ref" -c hub -- hub hostcare "$@"
    else
      kube_ctl -n "$(kube_ns)" exec -i "$ref" -c hub -- hub hostcare "$@"
    fi ) 2>"$ef" || rc=$?
  _HK_ERR="$(grep -v '^command terminated with exit code [0-9]*$' "$ef" | tr '\n' ' ' | tr -d '[:cntrl:]')" || true
  _HK_ERR="${_HK_ERR% }"
  rm -f -- "$ef"
  [ "$rc" != 124 ] || [ -z "$t" ] || _HK_ERR="no answer within $t s${_HK_ERR:+ ($_HK_ERR)}"
  [ "$rc" = 0 ] || [ -n "$_HK_ERR" ] || _HK_ERR="no answer (exit $rc)"
  return "$rc"
}

# _host_kube_off <node <id>|cluster> <user> — the Hub's off (nodeadm's
# POST /v1/hostcare/off, §20.2), actor cli:<user> (R24). 1 with _HK_ERR.
_host_kube_off() {
  if [ "$1" = node ]; then
    _host_kube_hub --off node "$2" off --actor "cli:$3" </dev/null >/dev/null
  else
    _host_kube_hub --off cluster off --actor "cli:$2" </dev/null >/dev/null
  fi
}

# _HK_NODES_JQ — the Hub's `status --json` answer, checked, as §21.15's
# {"nodes": [{"node", "enabled", "status", "last_off"}]} (nothing else).
# shellcheck disable=SC2016  # jq's variables
_HK_NODES_JQ='
  if type == "object" and (.nodes | type == "array")
     and all(.nodes[]; type == "object" and (.node | type == "string") and (.enabled | type == "boolean")
                       and (.status == null or (.status | type == "object"))
                       and (.last_off == null or (.last_off | type == "object" and (.actor | type == "string") and (.at | type == "string"))))
  then {nodes: [.nodes[] | {node, enabled, status, last_off}]}
  else error("the Hub'"'"'s nodes answer isn'"'"'t valid") end'

# _host_kube_nodes_json — the nodes' host care from the Hub (one line).
_host_kube_nodes_json() {
  local f rc=0
  env_load 2>/dev/null || true
  f="$(mktemp)" || return 1
  _host_kube_hub --read status --json </dev/null >"$f" || rc=$?
  if [ "$rc" != 0 ]; then
    rm -f -- "$f"
    echo "host care: the Hub's node status can't be read (hub hostcare status): $_HK_ERR" >&2
    return 1
  fi
  jq -ce "$_HK_NODES_JQ" <"$f" 2>/dev/null || rc=1
  rm -f -- "$f"
  [ "$rc" = 0 ] || echo "host care: the Hub's node status isn't a valid answer" >&2
  return "$rc"
}

# _HK_CONTENT_JQ — the Hub's `status --json` .settings content (§21.3:
# mode, window, grace_days, updates), one per line, the window as compact
# JSON; an error when any of them breaks §21.3's rules.
# shellcheck disable=SC2016  # jq's variables
_HK_CONTENT_JQ='
  def int: type == "number" and . == floor;
  def days: ["mon","tue","wed","thu","fri","sat","sun"];
  .settings as $s
  | if ($s | type) == "object"
       and ($s.mode | IN("A","B","C"))
       and ($s.window | type == "object")
       and ($s.window.days | type == "array" and length >= 1 and length <= 7
            and all(.[]; type == "string" and IN(days[])) and (unique | length) == length)
       and ($s.window.start | type == "string" and test("^([01][0-9]|2[0-3]):[0-5][0-9]$"))
       and ($s.window.minutes | int and . >= 60 and . <= 360)
       and ($s.grace_days | int and . >= 1 and . <= 90)
       and ($s.updates | IN("security","all"))
    then $s.mode, ($s.window | {days, start, minutes} | tojson), ($s.grace_days | tostring), $s.updates
    else error("bad") end'

# _host_kube_has_settings — whether the cluster holds settings yet, from the
# Hub's `status --json` "settings" (R34: the §21.3 document nodeadm stores,
# or null): 0 yes, 1 none yet, 2 unknown (the answer unreadable, missing
# the key, or not one of the two; _HK_ERR says why). _HK_STORED: their
# content (_HK_CONTENT_JQ's four lines), empty when it isn't valid.
_host_kube_has_settings() {
  local f rc=0 a
  _HK_STORED=""
  f="$(mktemp)" || { _HK_ERR="no scratch file for the Hub's answer"; return 2; }
  _host_kube_hub --read status --json </dev/null >"$f" || rc=$?
  if [ "$rc" != 0 ]; then rm -f -- "$f"; return 2; fi
  # The stored content as four lines (R43: mode, window, grace_days,
  # updates under §21.3's rules), or nothing when it breaks one.
  _HK_STORED="$(jq -r "$_HK_CONTENT_JQ" "$f" 2>/dev/null)" || _HK_STORED=""
  a="$(jq -r '
    def int: type == "number" and . == floor and . >= 1;
    if type == "object" and has("settings") and has("nodes") then
      .settings | if . == null then "none"
        elif type == "object" and .v == 1 and (.seq | int) and (.mode | type == "string") and (.actor | type == "string") then "some"
        else "bad" end
    else "bad" end' "$f" 2>/dev/null)" || a=bad
  rm -f -- "$f"
  case "$a" in
    some) return 0 ;;
    none) return 1 ;;
    *) _HK_ERR="the Hub's answer doesn't say whether the cluster holds settings"; return 2 ;;
  esac
}

# _host_kube_status_lines <all> — one Host block per node, this node first.
_host_kube_status_lines() {
  local all="$1" doc self n
  if ! doc="$(_host_kube_nodes_json 2>/dev/null)"; then
    _st_line warn "host care: the nodes' status can't be read from the Hub (hub hostcare status)"
    return 0
  fi
  self="$(_host_kube_self_name)"
  if [ "$(printf '%s' "$doc" | jq '.nodes | length')" = 0 ]; then
    _st_line note "host care: the Hub lists no cluster node"
    return 0
  fi
  while IFS= read -r n; do
    _host_kube_node_lines "$(printf '%s' "$doc" | jq -c --argjson i "$n" '.nodes[$i]')" "$self" "$all"
  done < <(printf '%s' "$doc" | jq -r --arg s "$self" '.nodes | to_entries | (map(select(.value.node == $s)) + map(select(.value.node != $s)))[] | .key')
}

# _host_kube_node_lines <node entry> <self> <all> — one node's Host block.
_host_kube_node_lines() {
  local e="$1" name on st age
  name="$(printf '%s' "$e" | jq -r '.node | gsub("[[:cntrl:]]"; "?")')"
  on="$(printf '%s' "$e" | jq -r .enabled)"
  printf '\n%sHost %s%s%s\n' "${C_CYAN:-}" "$name" "$([ "$name" != "$2" ] || echo ' (this node)')" "${C_NC:-}"
  if [ "$on" != true ]; then
    _st_line note "$(printf '%s' "$e" | jq -r '"host care is off" + (if .last_off == null then "" else " (turned off by \(.last_off.actor) at \(.last_off.at))" end) | gsub("[[:cntrl:]]"; "?")')"
    return 0
  fi
  st="$(printf '%s' "$e" | jq -c "$HOST_STATUS_JQ_DEFS"' .status | if . != null and valid then . else null end')" || st=null
  if [ "$st" = null ]; then
    _st_line warn "host care is on, but its report can't be read"
    return 0
  fi
  age="$(printf '%s\n' "$st" | TZ=UTC jq -r --argjson max "$HOST_STATUS_STALE" '
    .written_at as $w
    | (if ($w | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"))
       then (try ($w | fromdateiso8601) catch null) else null end) as $t
    | if $t == null or ($t | todateiso8601) != $w then "bad" elif now - $t > $max then "stale" else "fresh" end')" || age=bad
  case "$age" in
    fresh) ;;
    stale) _st_line warn "its last report is from $(printf '%s' "$st" | jq -r .written_at) (more than 2 hours)" ;;
    *) _st_line warn "its report has an unreadable written_at" ;;
  esac
  _host_doc_lines "$st" "$3"
}

HOST_KUBE_KEPT_MSG="the cluster's settings are kept (change them on the Hub; they apply to every node)"
_HK_SEND=true
HOST_KUBE_ON_HUB_MSG="the settings options weren't applied: on Kubernetes the settings are the cluster's; change them on the Hub (they apply to every node)"

# _host_kube_settings_plan — whether `host enable` sends the settings (R32):
# _HK_SEND=true when a settings option was given or the cluster holds none
# yet; false keeps the cluster's. The options given are laid over the
# cluster's stored settings (R43: HOST_MODE / _WINDOW / _GRACE / _UPDATES
# take the stored value of every option not given), or over the defaults
# when it holds none. An unreadable answer, or stored settings that aren't
# valid while an option was given, refuses (exit 1, nothing sent).
_host_kube_settings_plan() {
  local rc=0 m w g u
  _HK_SEND=true
  _host_kube_has_settings || rc=$?
  case "$rc" in
    0) ;;
    1) return 0 ;;
    *) fail "can't tell whether the cluster holds host-care settings yet (hub hostcare status): $_HK_ERR. Nothing was sent or changed" ;;
  esac
  if [ "$HOST_SETTINGS_GIVEN" = false ]; then _HK_SEND=false; return 0; fi
  { IFS= read -r m && IFS= read -r w && IFS= read -r g && IFS= read -r u; } <<<"$_HK_STORED" \
    && [ -n "$u" ] \
    || fail "the cluster's host-care settings (hub hostcare status) aren't valid, so the options can't be laid over them. Nothing was sent or changed"
  [ "$HOST_GIVEN_MODE" = true ] || HOST_MODE="$m"
  [ "$HOST_GIVEN_WINDOW" = true ] || HOST_WINDOW="$w"
  [ "$HOST_GIVEN_GRACE" = true ] || HOST_GRACE="$g"
  [ "$HOST_GIVEN_UPDATES" = true ] || HOST_UPDATES="$u"
}

# _host_kube_enable — `host enable` on the install host (§21.15): step 0
# nodeagent's state; only an off node goes on: the settings to the cluster
# when R32 says so (hub hostcare settings), then `nodeagent hostcare enable
# --config-stdin` with this host's config (holds_core). A failed enable
# removes config.json only when it is byte-equal to the config handed in
# (the node was off: U3); the cluster's settings stay. R65: never while a
# run may be going — nodeagent's 6, or its hostcare unit busy or
# unreadable, keeps everything and exits 6.
_host_kube_enable() {
  local user out rc=0 err state
  need_env
  user="$(_host_user)" || exit 1
  [ "$(id -u)" != 0 ] || fail "run ./portcullis host enable as the operator (the account that runs ./portcullis), not as root: host care runs ./portcullis as that account; root steps go through sudo"
  _host_checkout >/dev/null || exit 1
  _host_kube_is_node || fail "$HOST_KUBE_NOT_NODE_MSG"
  _host_root_probe || _host_kube_enable_print "$user"

  # Step 0: this node's state (nodeagent re-checks it under its lock).
  out="$(_host_root "$KUBE_NODEAGENT_BIN" hostcare state </dev/null)" || fail "this node's host-care state can't be read (sudo /usr/local/lib/portcullis/nodeagent hostcare state): nothing was changed"
  case "$out" in
    on)
      ok "host care is already on"
      [ "$HOST_SETTINGS_GIVEN" = false ] || info "$HOST_KUBE_ON_HUB_MSG"
      return 0 ;;
    incomplete) fail "an earlier enable or disable didn't finish; run sudo /usr/local/lib/portcullis/nodeagent hostcare disable" ;;
    off) ;;
    *) fail "nodeagent hostcare state answered '${out//[[:cntrl:]]/?}': nothing was changed" ;;
  esac
  _host_kube_self || fail "host care: $_HK_WHY: nothing was changed"
  _host_kube_settings_plan

  _host_tmp_make || fail "could not make a scratch directory under $PORTCULLIS_ROOT/tmp"
  host_config_json kubernetes "$_HK_ID" > "$_HOST_TMP/config.json" || exit 1

  # Step 1: the cluster's settings (R32), the Hub picking seq and
  # written_at itself (§21.16: the 1 is a placeholder).
  if [ "$_HK_SEND" = true ]; then
    host_settings_json "$HOST_MODE" "$HOST_WINDOW" "$HOST_GRACE" "$HOST_UPDATES" 1 "cli:$user" > "$_HOST_TMP/settings.json" || exit 1
    _host_kube_hub settings < "$_HOST_TMP/settings.json" >/dev/null \
      || fail "the Hub didn't take the settings (hub hostcare settings): $_HK_ERR. Nothing was changed on this node"
  else
    info "$HOST_KUBE_KEPT_MSG"
  fi

  # Step 2: nodeagent writes config.json, installs hostcare and turns it on.
  err="$_HOST_TMP/enable.err"
  out="$(_host_root "$KUBE_NODEAGENT_BIN" hostcare enable --config-stdin < "$_HOST_TMP/config.json" 2>"$err")" || rc=$?
  if [ "$rc" != 0 ]; then
    # nodeagent's own lines first: its stderr (progress), then its stdout
    # (the outcome: it says which 6 it is).
    [ ! -s "$err" ] || sed 's/[[:cntrl:]]/?/g' "$err" >&2
    [ -z "$out" ] || printf '%s\n' "$out" | sed 's/[[:cntrl:]]/?/g' >&2
    # R65: 6 is busy (another enable / disable holds the lock, a unit
    # still runs; nodeagent may have cleaned up itself) or the wait ended
    # while `hostcare enable` / the first run goes on: this command
    # removes nothing, exit 6. The state says which: on = host care is on
    # and its enable or first run continues in the background.
    if [ "$rc" = 6 ]; then
      state="$(_host_root "$KUBE_NODEAGENT_BIN" hostcare state </dev/null 2>/dev/null)" || state=unknown
      if [ "$state" = on ]; then
        _host_stage_clear || warn "the old staged install files are still in $(_host_stage)"
        printf '%sERROR:%s %s\n' "$C_RED" "$C_NC" "host care is on; its enable or first run continues in the background; check with sudo /usr/local/lib/portcullis/nodeagent hostcare state" >&2
        exit 6
      fi
      _host_kube_busy "nodeagent hostcare enable is busy (exit 6)" "this command removed nothing"
    fi
    # Any other failure: nothing is removed while nodeagent's hostcare
    # unit may still run (busy or unreadable: exit 6).
    _host_kube_unit_idle || _host_kube_busy "nodeagent hostcare enable failed (exit $rc) and $HOST_KUBE_UNIT $_HK_UNIT_WHY"
    # The node's own state first (R45 M4): one that reads on keeps its
    # config.json; else the byte-equal leftover goes and the state is read
    # again for what is left (M1).
    state="$(_host_root "$KUBE_NODEAGENT_BIN" hostcare state </dev/null 2>/dev/null)" || state=unknown
    [ "$state" != on ] || fail "host care reads on although enable exited $rc; check sudo $KUBE_NODEAGENT_BIN hostcare state"
    _host_kube_drop_config "$_HOST_TMP/config.json" \
      || _host_kube_busy "nodeagent hostcare enable failed (exit $rc) and $HOST_KUBE_UNIT $_HK_UNIT_WHY"
    if [ "$state" != off ]; then
      state="$(_host_root "$KUBE_NODEAGENT_BIN" hostcare state </dev/null 2>/dev/null)" || state=unknown
    fi
    [ "$state" = off ] || fail "nodeagent hostcare enable failed (exit $rc) and this node's host care reads ${state//[^a-z]/?}: run sudo /usr/local/lib/portcullis/nodeagent hostcare disable (the cluster's settings stay)"
    fail "nodeagent hostcare enable failed (exit $rc): nothing of host care was left on this node (the cluster's settings stay)"
  fi
  [ -z "$out" ] || printf '%s\n' "$out" | sed 's/[[:cntrl:]]/?/g'
  _host_stage_clear || warn "the old staged install files are still in $(_host_stage)"
  if [ "$_HK_SEND" = true ]; then
    ok "Host care is on on this node ($_HK_ID): mode $HOST_MODE, window $(_host_window_text "$HOST_WINDOW"), grace $HOST_GRACE days, $HOST_UPDATES updates (the cluster's settings)"
  else
    ok "Host care is on on this node ($_HK_ID), with the cluster's settings"
  fi
  info "Other nodes are turned on on each node itself: sudo /usr/local/lib/portcullis/nodeagent hostcare enable there, or join it with --hostcare"
}

# _host_kube_hub_cmd — the `kubectl … exec -i <the Hub pod> -c hub -- hub
# hostcare` prefix print mode shows (the pod _node_hub_ref finds now).
_host_kube_hub_cmd() {
  local ref
  ref="$( (_node_hub_ref) 2>/dev/null)" || ref=""
  [ -n "$ref" ] || ref=deploy/hub
  printf 'kubectl --context %s -n %s exec -i %s -c hub -- hub hostcare' \
    "$(_sq "${PORTCULLIS_KUBE_CONTEXT:-<context>}")" "$(_sq "$(kube_ns)")" "$(_sq "$ref")"
}

# _host_kube_enable_print <user> — no root (§21.15 "Root"): change nothing,
# stage the files in tmp/hostcare-install and print the exact commands with
# who runs each. The config is staged with a placeholder server, which the
# printed jq replaces with this node's id (state.json is root's).
_host_kube_enable_print() {
  local user="$1" stage k
  _host_kube_settings_plan
  stage="$(_host_stage)"
  _host_stage_clear || exit 1
  [ -d "$PORTCULLIS_ROOT/tmp" ] || mkdir -m 0700 "$PORTCULLIS_ROOT/tmp" || fail "could not make $PORTCULLIS_ROOT/tmp"
  mkdir -m 0700 "$stage" || fail "could not make $stage"
  host_config_json kubernetes node > "$stage/config.json" || { _host_stage_clear || true; exit 1; }
  if [ "$_HK_SEND" = true ]; then
    host_settings_json "$HOST_MODE" "$HOST_WINDOW" "$HOST_GRACE" "$HOST_UPDATES" 1 "cli:$user" > "$stage/settings.json" || { _host_stage_clear || true; exit 1; }
  fi
  k="$(_host_kube_hub_cmd)"
  warn "No root here (not root, sudo -n refused, no terminal for a password): nothing was changed. Run these in this order:"
  echo "# step 0 (root): this node's state; go on only when it prints off"
  echo "sudo $(_sq "$KUBE_NODEAGENT_BIN") hostcare state"
  if [ "$_HK_SEND" = true ]; then
    echo "# step 1 (operator): the cluster's settings"
    echo "$k settings < $(_sq "$stage/settings.json")"
  else
    echo "# step 1: none ($HOST_KUBE_KEPT_MSG)"
  fi
  echo "# step 2 (root): nodeagent writes config.json with this node's id and turns host care on"
  echo "id=\"\$(sudo cat $(_sq "$KUBE_NODEAGENT_STATE/state.json") | jq -r .id)\""
  echo "jq -c --arg id \"\$id\" '.server = \$id' $(_sq "$stage/config.json") | sudo $(_sq "$KUBE_NODEAGENT_BIN") hostcare enable --config-stdin"
  exit 1
}

# _host_kube_unit_idle — nodeagent's hostcare unit is idle (R65): its
# ActiveState inactive or failed (a unit never loaded reads inactive).
# Else 1 with _HK_UNIT_WHY: busy (active, activating, deactivating,
# reloading, maintenance, refreshing) or unreadable (anything else, no
# answer included: never taken for idle).
HOST_KUBE_UNIT=portcullis-nodeagent-hostcare.service
_host_kube_unit_idle() {
  local st
  st="$(timeout 10 systemctl show -p ActiveState --value "$HOST_KUBE_UNIT" </dev/null 2>/dev/null)" || st=""
  case "$st" in
    inactive|failed) return 0 ;;
    active|activating|deactivating|reloading|maintenance|refreshing) _HK_UNIT_WHY="is $st (the host-care run continues in the background)" ;;
    *) _HK_UNIT_WHY="has a state that can't be read (a host-care run may still be going)" ;;
  esac
  return 1
}

# _host_kube_busy <why> [<what>] — a failed enable while a host-care run
# may be going (R64 / R65): this command removes nothing, exit 6. <why>
# says what is known; nodeagent's own line above says the rest. <what>
# defaults to "nothing was removed (config.json kept)"; nodeagent's 6
# passes "this command removed nothing" (nodeagent may have cleaned up).
_host_kube_busy() {
  printf '%sERROR:%s %s\n' "$C_RED" "$C_NC" "$1: ${2:-nothing was removed (config.json kept)}; check with sudo /usr/local/lib/portcullis/nodeagent hostcare state" >&2
  exit 6
}

# _host_kube_drop_config <handed config> — a failed enable's backstop
# (W-round): config.json removed only when it holds exactly the bytes this
# command handed in (other bytes are a concurrent enable's: kept), and its
# directory when empty. Never while nodeagent's hostcare unit may run
# (R65): a busy or unreadable unit keeps it and returns 1 (_HK_UNIT_WHY).
_host_kube_drop_config() {
  local f="$HOST_ETC_DIR/config.json"
  [ -f "$f" ] && [ ! -L "$f" ] && cmp -s -- "$f" "$1" || return 0
  # Checked again right before the rm. nodeagent's own lock-held cleanup
  # of a failed enable is the primary cleanup (it removes or keeps
  # config.json itself); this removal is only the backstop. A unit that
  # starts between this read and the rm is a small window: nodeagent only
  # starts one under its host-care lock.
  _host_kube_unit_idle || return 1
  _host_root rm -f -- "$f" </dev/null || { warn "could not remove $f: remove it by hand (host care stays off)"; return 0; }
  _host_root rmdir -- "$HOST_ETC_DIR" </dev/null 2>/dev/null || true
}

# _host_kube_disable — `host disable` on the install host (§21.15):
# --node ID the Hub's off for that node only; else the Hub's off (this node,
# or --all-nodes every node) FIRST, then `sudo nodeagent hostcare disable`
# here, whatever the Hub answered. A failing local disable is exit 1
# (nodeagent's 6: a run still going, its line says how — R65),
# also over a failed Hub off; else a failed Hub off is exit 1. --all-nodes doesn't wait for the
# nodes (R31): it says how to check. The CLI never writes or removes
# config.json (nodeagent's step 6).
HOST_KUBE_ALL_OFF_MSG="every node has an off order; each nodeagent turns host care off at its next poll (≤ 5 min); check with ./portcullis host status"
_host_kube_disable() {
  local user hub_ok=true hub_err="" rc=0
  env_load || true   # no need_env: off never depends on the cluster's checks
  user="$(_host_user)" || exit 1
  if [ -n "$HOST_NODE" ]; then
    _host_kube_off node "$HOST_NODE" "$user" \
      || fail "the Hub's off for $HOST_NODE failed (hub hostcare node $HOST_NODE off): $_HK_ERR"
    ok "host care is turned off on $HOST_NODE: its nodeagent turns it off at its next poll (≤ 5 min)"
    return 0
  fi
  if ! _host_kube_is_node; then
    if [ "$HOST_ALL_NODES" = false ]; then
      ok "host care is already off here: this host isn't a cluster node (--node ID or --all-nodes turn it off on the nodes)"
      return 0
    fi
    _host_kube_off cluster "$user" || fail "the Hub's off for every node failed (hub hostcare cluster off): $_HK_ERR"
    ok "$HOST_KUBE_ALL_OFF_MSG"
    return 0
  fi
  _host_root_probe || _host_kube_disable_print "$user"

  # The Hub's off first: nodeadm records who and when (U2).
  if [ "$HOST_ALL_NODES" = true ]; then
    _host_kube_off cluster "$user" || { hub_ok=false hub_err="the Hub's off for every node failed (hub hostcare cluster off): $_HK_ERR"; }
  elif _host_kube_self any; then
    _host_kube_off node "$_HK_ID" "$user" || { hub_ok=false hub_err="the Hub's off for this node failed (hub hostcare node $_HK_ID off): $_HK_ERR"; }
  else
    hub_ok=false hub_err="the Hub's off wasn't asked: $_HK_WHY"
  fi
  [ "$hub_ok" = true ] || warn "the Hub's off failed (the reason follows at the end): turning host care off here anyway, its notice carries the off to nodeadm"

  # Then this node's own disable (nodeagent's steps 3–6, its notice).
  _host_root "$KUBE_NODEAGENT_BIN" hostcare disable </dev/null || rc=$?
  if [ "$rc" != 0 ]; then
    [ "$hub_ok" = true ] || warn "$hub_err"
    # R65: nodeagent's 6 = its wait for a running run ended (nothing
    # changed), the run went to the background (Ctrl-C, its 2 h limit: the
    # node reads incomplete) or a unit started after it took the lock. Its
    # own line above says which (and what changed); this one claims neither.
    [ "$rc" != 6 ] || fail "host care: a host-care run is still going on this node (nodeagent's wait ended, or the run continues in the background; nodeagent's line says which); wait for it to finish (journalctl -u portcullis-nodeagent-hostcare) and run ./portcullis host disable again"
    warn "sudo /usr/local/lib/portcullis/nodeagent hostcare disable failed (exit $rc): this node isn't off yet; run ./portcullis host disable again"
    exit 1
  fi
  [ "$hub_ok" = true ] || fail "$hub_err (host care is off on this node)"
  ok "Host care is off on this node"
  [ "$HOST_ALL_NODES" = false ] || ok "$HOST_KUBE_ALL_OFF_MSG"
}

# _host_kube_disable_print <user> — no root: change nothing, print the steps
# with who runs each.
_host_kube_disable_print() {
  local user="$1" k
  k="$(_host_kube_hub_cmd)"
  warn "No root here (not root, sudo -n refused, no terminal for a password): nothing was changed. Run these in this order:"
  if [ "$HOST_ALL_NODES" = true ]; then
    echo "# step 1 (operator): the Hub's off for every node"
    echo "$k cluster off --actor cli:$user"
  else
    echo "# step 1 (root, then operator): this node's id, then the Hub's off for it"
    echo "id=\"\$(sudo cat $(_sq "$KUBE_NODEAGENT_STATE/state.json") | jq -r .id)\""
    echo "$k node \"\$id\" off --actor cli:$user"
  fi
  echo "# step 2 (root): this node's own disable (also when step 1 failed)"
  echo "sudo $(_sq "$KUBE_NODEAGENT_BIN") hostcare disable"
  [ "$HOST_ALL_NODES" = false ] || echo "# then: ./portcullis host status shows each node turning off (≤ 5 min)"
  exit 1
}

# ── host status (§21.6, §21.15) ───────────────────────────
# Files only: status.json (0644), config.json and the installed binary's
# `version`. Never the engine or need_env (ruling R14), and on a primary
# never root; on a worker status.json is read as root (directly or by
# `sudo -n`, never a prompt: _host_worker_read quiet, ruling R23). Never
# anything but a report: host care doesn't change ./portcullis status's exit
# code. Whatever can't be read is a problem, never healthy.
HOST_STATUS_STALE=7200   # seconds
HOST_SEMVER_RE='[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?'

# The status document as far as this reader uses it; its texts go to the
# terminal with control characters replaced.
# shellcheck disable=SC2016  # jq's variables
HOST_STATUS_JQ_DEFS='
  def o: type == "object";
  def s: type == "string";
  def n: type == "number";
  def a(f): type == "array" and all(.[]; f);
  def opt(f): . == null or f;
  def sev: . == "ok" or . == "note" or . == "warning" or . == "critical";
  def clean: gsub("[[:cntrl:]]"; "?");
  def valid:
    o and .v == 1
    and ([has("server", "carrier", "written_at", "version", "tz", "boot_id", "uptime_seconds", "os",
              "settings", "updates", "reboot", "checks", "kernel", "fixes", "maintenance")] | all)
    and (.written_at | s) and (.os | o)
    and (.settings | o and (.effective | opt(o and (.mode | s) and (.grace_days | n) and (.updates | s)
          and (.window | o and (.start | s) and (.minutes | n) and (.days | a(s))))))
    and (.updates | o and (.security_pending | n) and (.other_pending | n) and (.held | a(o and (.name | s))))
    and (.reboot | o and (.required | type == "boolean") and (.since | opt(s))
          and (.scheduled | opt(o and (.at | s) and (.announced_at | opt(s))))
          and (.postponed | opt(o and (.text | s)))
          and (.hold | opt(o and (.why | s))))
    and (.checks | a(o and (.severity | sev) and (.text | s))
          and map(.id) == ["run", "disk_root", "disk_data", "boot_space", "time_sync",
                           "failed_units", "os_eol", "reboot_pending", "updates_tool"])
    and (.kernel | o and (.groups | a(o and (.category | s) and (.subject | s) and (.severity | sev)
          and (.count | n) and (.last_at | s) and (.sample | s))));
  def doc_problems:
    (.checks[] | select(.severity == "warning" or .severity == "critical") | "\(.id): \(.text)"),
    (.reboot.postponed // empty | "reboot postponed: \(.text)"),
    (.reboot.hold // empty | "reboot hold: \(.why) — ./portcullis host clear-hold");
'

# _host_status_file — <out>/status.json of this host (§21.1).
_host_status_file() {
  if [ "$(worker_role)" = worker ]; then
    printf '%s\n' "$PORTCULLIS_ROOT/worker-data/hostcare/status.json"
  else
    printf '%s\n' "$PORTCULLIS_ROOT/hostcare-data/host/status.json"
  fi
}

# _host_checkout_version — `version` of [package] in hostcare/Cargo.toml.
_host_checkout_version() {
  local v
  v="$(awk '/^\[/ { p = ($0 == "[package]") }
            p && /^version[ \t]*=/ { if (match($0, /"[^"]*"/)) print substr($0, RSTART + 1, RLENGTH - 2); exit }' \
       "$PORTCULLIS_HOME/hostcare/Cargo.toml" 2>/dev/null)" || return 1
  [[ "$v" =~ ^$HOST_SEMVER_RE$ ]] || return 1
  printf '%s\n' "$v"
}

# _host_installed_version — the installed binary's `version`, as the caller.
_host_installed_version() {
  local out
  out="$(timeout -k 5 10 "$HOST_BIN" version </dev/null 2>/dev/null)" || return 1
  [[ "$out" =~ ^hostcare\ ($HOST_SEMVER_RE)$ ]] || return 1
  printf '%s\n' "${BASH_REMATCH[1]}"
}

# _host_version_older <a> <b> — semver a < b.
_host_version_older() {
  jq -en --arg a "$1" --arg b "$2" '
    def key: capture("^(?<core>[0-9.]+)(-(?<pre>.+))?$")
      | [(.core | split(".") | map(tonumber)),
         (if .pre == null then [1]
          else [0, (.pre | split(".") | map(if test("^[0-9]+$") then [0, tonumber] else [1, .] end))] end)];
    ($a | key) < ($b | key)' >/dev/null 2>&1
}

# _host_status_collect — sets _HS_ENABLED (config.json exists), _HS_DOC (the
# status document, or null), _HS_STALE and _HS_EXTRA (the problems this
# reader finds itself; the document's own are doc_problems).
_host_status_collect() {
  _HS_ENABLED=false _HS_DOC=null _HS_STALE=false
  _HS_EXTRA=()
  _host_there "$HOST_ETC_DIR/config.json" || return 0
  _HS_ENABLED=true

  local file why="" doc age written got=0
  file="$(_host_status_file)"
  # A worker's tree is the agent's: read as root, never prompting (R23).
  _HOST_READ_NOROOT=false
  if [ "$(worker_role)" = worker ]; then
    _host_worker_read quiet || got=1
  else
    _host_read_capped "$file" "$HOST_STATUS_CAP" || got=1
  fi
  if [ "$got" = 0 ]; then
    doc="$(printf '%s' "$_HOST_READ" | jq -ce -s "$HOST_STATUS_JQ_DEFS"' if length == 1 and (.[0] | valid) then .[0] else empty end' 2>/dev/null)" \
      && _HS_DOC="$doc" || why="it isn't a valid status document"
  else
    why="$_HOST_READ_WHY"
  fi
  if [ "$_HOST_READ_NOROOT" = true ]; then
    # Nothing read: neither "missing" nor any fact of an older read.
    _HS_STALE=true
    _HS_EXTRA+=("host care's status can't be read without root on a worker (worker-data/hostcare is the agent's): run it where sudo -n works, or as root")
  elif [ -n "$why" ]; then
    _HS_STALE=true
    _HS_EXTRA+=("host care's status.json is unreadable: $why")
  else
    age="$(printf '%s\n' "$_HS_DOC" | TZ=UTC jq -r --argjson max "$HOST_STATUS_STALE" '
      .written_at as $w
      | (if ($w | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"))
         then (try ($w | fromdateiso8601) catch null) else null end) as $t
      | if $t == null or ($t | todateiso8601) != $w then "bad" elif now - $t > $max then "stale" else "fresh" end')" || age=bad
    case "$age" in
      fresh) ;;
      stale)
        _HS_STALE=true
        written="$(printf '%s\n' "$_HS_DOC" | jq -r .written_at)"
        _HS_EXTRA+=("host care hasn't written its status since $written (more than 2 hours)") ;;
      *)
        _HS_STALE=true
        _HS_EXTRA+=("host care's status.json has an unreadable written_at") ;;
    esac
  fi

  # The fix is the upgrade (it keeps the settings), not enable again.
  local installed checkout fix="./portcullis upgrade"
  [ "$(worker_role)" != worker ] || fix="./portcullis worker upgrade"
  if installed="$(_host_installed_version)"; then
    if checkout="$(_host_checkout_version)" && [ "$installed" != "$checkout" ]; then
      if _host_version_older "$installed" "$checkout"; then
        _HS_EXTRA+=("host care binary $installed is older than this checkout's $checkout: $fix")
      else
        _HS_EXTRA+=("host care binary $installed differs from this checkout's $checkout: $fix")
      fi
    fi
  else
    _HS_EXTRA+=("can't read the installed host care binary's version")
  fi

  local cfg="$HOST_ETC_DIR/config.json" there="" home
  if ! _host_read_capped "$cfg" "$HOST_STATUS_CAP" \
     || ! there="$(printf '%s' "$_HOST_READ" | jq -er '.checkout | strings' 2>/dev/null)"; then
    _HS_EXTRA+=("host care's config.json is unreadable: run ./portcullis host enable again")
  else
    home="$(cd -P "$PORTCULLIS_HOME" 2>/dev/null && pwd)" || home=""
    if [ "$there" != "$home" ] || [ ! -e "$there/portcullis" ]; then
      _HS_EXTRA+=("the checkout moved: run ./portcullis host enable again from the new place")
    fi
  fi

  if [ "$(worker_role)" != worker ] && [ ! -d "$PORTCULLIS_ROOT/hostcare-data/hub" ]; then
    _HS_EXTRA+=("hostcare-data/hub is missing, so the Hub can't reach host care: ./portcullis host enable again")
  fi
}

# host_status_json — §21.15's {"enabled","status","stale","problems"}; on
# a Kubernetes install host the Hub's {"nodes": [...]}.
host_status_json() {
  local nodes
  if _host_kube; then
    nodes="$(_host_kube_nodes_json)" || return 1
    printf '%s\n' "$nodes" | jq .
    return 0
  fi
  _host_status_collect
  printf '%s\n' "$_HS_DOC" | jq --argjson enabled "$_HS_ENABLED" --argjson stale "$_HS_STALE" \
    "$HOST_STATUS_JQ_DEFS"' . as $doc
    | {enabled: $enabled, status: $doc, stale: $stale,
       problems: ($ARGS.positional + (if $doc == null then [] else [$doc | doc_problems] end) | map(clean))}' \
    --args ${_HS_EXTRA[@]+"${_HS_EXTRA[@]}"}
}

# host_status_fallback_json — status --json's `host` when host_status_json
# failed, in the shape this install's host_status_json gives (M4).
host_status_fallback_json() {
  if _host_kube; then
    printf '%s\n' '{"nodes":null,"problems":["the nodes'\'' host care can'\''t be read from the Hub (hub hostcare status)"]}'
  else
    printf '%s\n' '{"enabled":true,"status":null,"stale":true,"problems":["host care'\''s state can'\''t be read"]}'
  fi
}

# host_status_lines [all] — the Host block; "all" lists every kernel group,
# else the first 5. Off: one line, no heading.
host_status_lines() {
  local all=false p
  [ "${1:-}" != all ] || all=true
  if _host_kube; then _host_kube_status_lines "$all"; return 0; fi
  _host_status_collect
  if [ "$_HS_ENABLED" != true ]; then
    _st_line note "host care is off (./portcullis host enable)"
    return 0
  fi
  printf '\n%sHost%s\n' "${C_CYAN:-}" "${C_NC:-}"
  for p in ${_HS_EXTRA[@]+"${_HS_EXTRA[@]}"}; do _st_line warn "${p//[[:cntrl:]]/?}"; done
  _host_doc_lines "$_HS_DOC" "$all"
}

# _host_doc_lines <status doc|null> <all> — the Host block's lines of one
# status document.
_host_doc_lines() {
  local st text
  while IFS=$'\t' read -r st text; do
    _st_line "$st" "$text"
  done < <(printf '%s\n' "$1" | jq -r --argjson all "$2" "$HOST_STATUS_JQ_DEFS"'
    def mark: if . == "critical" then "fail" elif . == "warning" then "warn" else "note" end;
    def day: .[0:10];
    def minute: sub("T"; " ") | sub(":[0-9]{2}Z$"; " UTC");
    def line($m; $t): "\($m)\t\($t | clean)";
    if . == null then empty else
      (.settings.effective // empty | line("note";
        "mode \(.mode), window "
        + (.window | (if (.days | length) == 7 then "daily" else (.days | join(",")) end) + "@\(.start)+\(.minutes)")
        + ", grace \(.grace_days) days, \(.updates) updates")),
      (.updates | line("note"; "updates: \(.security_pending) security, \(.other_pending) other pending"
        + (if (.held | length) == 0 then "" else "; \(.held | length) held (\([.held[].name] | join(", ")))" end))),
      (.reboot
        | if .hold then line("warn"; "hold: \(.hold.why) — ./portcullis host clear-hold")
          elif .postponed then line("warn"; "postponed: \(.postponed.text)")
          elif .required then line("note"; "reboot pending since \(.since | if . == null then "an unknown date" else day end): "
            + (if .scheduled then "scheduled \(.scheduled.at | minute)"
                 + (if .scheduled.announced_at then " (announced)" else " (not announced yet)" end)
               else "not scheduled" end))
          elif .scheduled then line("note"; "reboot scheduled \(.scheduled.at | minute)")
          else line("note"; "no reboot pending") end),
      (.kernel.groups as $g
        | ($g[0:(if $all then ($g | length) else 5 end)][]
            | line(.severity | mark; "kernel \(.category) \(.subject): \(.count)×, last \(.last_at | day): \(.sample)")),
          (if ($all | not) and ($g | length) > 5
           then line("note"; "+\(($g | length) - 5) more in ./portcullis host status") else empty end)),
      (.checks[] | select(.severity != "ok") | line(.severity | mark; "\(.id): \(.text)"))
    end')
}

# The subcommands (parsed by cmd_host into the HOST_* variables).
host_status() {
  if [ "$HOST_JSON" = true ]; then
    host_status_json
  else
    host_status_lines all
  fi
}

# shellcheck disable=SC2034  # HOST_*: read by the host_<sub> functions
cmd_host() {
  local sub="${1:-}"
  [ $# -gt 0 ] && shift
  case "$sub" in
    ""|-h|--help|help) help_host; [ -n "$sub" ] || exit 2; return 0 ;;
    enable|disable|status|run|reboot|clear-hold) ;;
    *) usage_error host "unknown subcommand: $sub" ;;
  esac
  local fn="${sub//-/_}" updates=""
  _host_defaults
  while [ $# -gt 0 ]; do
    case "$sub:$1" in
      enable:--mode|enable:--window|enable:--grace|enable:--all-updates|enable:--security-only) HOST_SETTINGS_GIVEN=true ;;
    esac
    case "$sub:$1" in
      enable:--mode) HOST_GIVEN_MODE=true ;;
      enable:--window) HOST_GIVEN_WINDOW=true ;;
      enable:--grace) HOST_GIVEN_GRACE=true ;;
      enable:--all-updates|enable:--security-only) HOST_GIVEN_UPDATES=true ;;
    esac
    case "$sub:$1" in
      *:-h|*:--help) "help_host_$fn"; return 0 ;;
      enable:--mode)
        need_value "host enable" "$1" "${2:-}"
        case "$2" in A|B|C) HOST_MODE="$2" ;; *) usage_error "host enable" "--mode must be A, B or C" ;; esac
        shift ;;
      enable:--window)
        need_value "host enable" "$1" "${2:-}"
        HOST_WINDOW="$(host_window_parse "$2")" || exit $?
        shift ;;
      enable:--grace)
        need_value "host enable" "$1" "${2:-}"
        [[ "$2" =~ ^([1-9]|[1-8][0-9]|90)$ ]] || usage_error "host enable" "--grace must be 1 to 90 days"
        HOST_GRACE="$2"; shift ;;
      enable:--all-updates|enable:--security-only)
        [ -z "$updates" ] || [ "$updates" = "$1" ] || usage_error "host enable" "--all-updates and --security-only are exclusive"
        updates="$1"
        case "$1" in --all-updates) HOST_UPDATES=all ;; *) HOST_UPDATES=security ;; esac ;;
      enable:--node|enable:--node=*) usage_error "host enable" "$HOST_NODE_ENABLE_MSG" ;;
      disable:--node) need_value "host disable" "$1" "${2:-}"; HOST_NODE="$2"; shift ;;
      disable:--all-nodes) HOST_ALL_NODES=true ;;
      disable:--hub-only) HOST_HUB_ONLY=true ;;
      status:--json) HOST_JSON=true ;;
      reboot:--at)
        need_value "host reboot" "$1" "${2:-}"
        case "$2" in window|now) HOST_AT="$2" ;; *) usage_error "host reboot" "--at must be window or now" ;; esac
        shift ;;
      *) usage_error "host $sub" "unknown argument: $1" ;;
    esac
    shift
  done
  if [ "$sub" = disable ]; then
    local nodes=false
    if [ -n "$HOST_NODE" ] || [ "$HOST_ALL_NODES" = true ]; then nodes=true; fi
    if [ "$HOST_HUB_ONLY" = true ]; then
      [ "$nodes" = false ] || usage_error "host disable" "--hub-only can't be combined with --node or --all-nodes"
      # Anywhere but a primary (§21.15), a host without .env included.
      if _host_kube || [ "$(worker_role)" != primary ]; then
        usage_error "host disable" "--hub-only is for a primary (not a worker or a Kubernetes install host)"
      fi
    elif [ "$nodes" = true ]; then
      [ -z "$HOST_NODE" ] || [ "$HOST_ALL_NODES" = false ] || usage_error "host disable" "--node and --all-nodes are exclusive"
      _host_kube || usage_error "host disable" "--node and --all-nodes are for a Kubernetes install host"
      [ -z "$HOST_NODE" ] || [[ "$HOST_NODE" =~ $NODE_ID_RE ]] \
        || usage_error "host disable" "--node: invalid node id: $HOST_NODE (^[a-z][a-z0-9-]{0,30}\$)"
    fi
  fi
  "host_$fn"
}
