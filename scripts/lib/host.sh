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

HOST_NODE_ENABLE_MSG="host care is turned on on the node itself: ./portcullis host enable on the install host, sudo nodeagent hostcare enable on another node, or the join command's --hostcare"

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

# The subcommands (parsed by cmd_host into the HOST_* variables).
host_enable() { fail "not implemented yet"; }
host_disable() { fail "not implemented yet"; }
host_status() { fail "not implemented yet"; }
host_run() { fail "not implemented yet"; }
host_reboot() { fail "not implemented yet"; }
host_clear_hold() { fail "not implemented yet"; }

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
    fi
  fi
  "host_$fn"
}
