# shellcheck shell=bash
#
# The container runtime behind every docker / docker compose call:
# CONTAINER_RUNTIME=docker (rootful Docker) or podman (rootless Podman, its
# Docker-compatible API on the operator's user socket). Chosen by `init`,
# written to .env and never switched (backup → fresh init → restore). There
# is no default: a missing or unknown value is refused.
#
# Sourced at the end of common.sh (so every caller of common.sh has it).
#
# Overridable for tests:
#   RT_DOCKER_SOCK       the rootful Docker socket (default /var/run/docker.sock)
#   RT_PROC_PORT_START   the ip_unprivileged_port_start sysctl file
#   RT_CGROUP_ROOT       the cgroup v2 mount (default /sys/fs/cgroup)

RT_PODMAN_MIN="5.4"
RT_PORT_START_MAX=80
# With the mail profile: 25 / 465 / 587 are published too (contract §19.4).
RT_PORT_START_MAX_MAIL=25
RT_MIN_IDS=65536
# Docker Engine 25 (API 1.44): core's healthchecks set start_interval, which
# compose refuses on an older engine API.
RT_DOCKER_MIN_MAJOR=25
RT_DOCKER_MIN_API="1.44"

# runtime_name — docker|podman|kubernetes from CONTAINER_RUNTIME; anything
# else fails.
runtime_name() {
  case "${CONTAINER_RUNTIME:-}" in
    docker|podman|kubernetes) printf '%s\n' "$CONTAINER_RUNTIME" ;;
    "") fail "CONTAINER_RUNTIME is not set in .env (docker, podman or kubernetes): ./portcullis init writes it; an install from before rootless support adds CONTAINER_RUNTIME=docker by hand" ;;
    *) fail "CONTAINER_RUNTIME=$CONTAINER_RUNTIME is not docker, podman or kubernetes (.env)" ;;
  esac
}

# runtime_podman_socket — the operator's rootless Podman API socket. Without
# XDG_RUNTIME_DIR (sudo -u, cron, a systemd unit) it is derived from the uid.
runtime_podman_socket() {
  printf '%s/podman/podman.sock\n' "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
}

# _rt_is_podman — true under CONTAINER_RUNTIME=podman (fails on a bad value).
_rt_is_podman() {
  local rt
  rt="$(runtime_name)" || exit 1
  [ "$rt" = podman ]
}

# _rt_engine_probe [docker-host] — ask the engine's /version. Sets
# _RT_ENGINE (docker|podman|unknown) and _RT_ENGINE_VERSION; returns 1 when
# nothing answers.
_rt_engine_probe() {
  local comps out
  _rt_docker_only
  _RT_ENGINE="" _RT_ENGINE_VERSION="" _RT_ENGINE_API=""
  if [ -n "${1:-}" ]; then
    comps="$(DOCKER_HOST="$1" docker version --format '{{json .Server.Components}}' 2>/dev/null)" || return 1
  else
    comps="$(docker version --format '{{json .Server.Components}}' 2>/dev/null)" || return 1
  fi
  out="$(printf '%s' "$comps" | jq -r '
      if type != "array" then error("no components")
      elif any(.[]; .Name == "Podman Engine") then "podman\t" + ([.[] | select(.Name == "Podman Engine") | .Version][0] // "")
      elif any(.[]; .Name == "Engine") then [.[] | select(.Name == "Engine")][0] | "docker\t" + (.Version // "") + "\t" + (.Details.ApiVersion // "")
      else "unknown\t" end' 2>/dev/null)" || return 1
  [ -n "$out" ] || return 1
  IFS=$'\t' read -r _RT_ENGINE _RT_ENGINE_VERSION _RT_ENGINE_API <<< "$out"
}

# _rt_docker_too_old <version> <api> — prints why a Docker engine is older
# than Engine 25 / API 1.44 and returns 0; returns 1 when it isn't, or when
# neither value can be read (compose then names the problem itself). The API
# version decides when the engine reports one (distribution builds patch the
# version string), else the version's major.
_rt_docker_too_old() {
  local ver="$1" api="$2" maj min wmaj wmin
  if [[ "$api" =~ ^([0-9]+)\.([0-9]+) ]]; then
    maj="${BASH_REMATCH[1]}" min="${BASH_REMATCH[2]}"
    wmaj="${RT_DOCKER_MIN_API%%.*}" wmin="${RT_DOCKER_MIN_API#*.}"
    if [ "$maj" -lt "$wmaj" ] || { [ "$maj" -eq "$wmaj" ] && [ "$min" -lt "$wmin" ]; }; then
      echo "Docker Engine ${ver:-?} (API $api) is too old: Portcullis needs Docker Engine $RT_DOCKER_MIN_MAJOR or later (API $RT_DOCKER_MIN_API: healthchecks with start_interval); upgrade Docker"
      return 0
    fi
    return 1
  fi
  if [[ "$ver" =~ ^([0-9]+)\. ]] && [ "${BASH_REMATCH[1]}" -lt "$RT_DOCKER_MIN_MAJOR" ]; then
    echo "Docker Engine $ver is too old: Portcullis needs Docker Engine $RT_DOCKER_MIN_MAJOR or later (API $RT_DOCKER_MIN_API: healthchecks with start_interval); upgrade Docker"
    return 0
  fi
  return 1
}

# _rt_engine_label <docker|podman|unknown> — the engine as /version names it.
_rt_engine_label() {
  case "$1" in
    podman) echo "Podman Engine" ;;
    docker) echo "Docker Engine" ;;
    *) echo "an unknown engine" ;;
  esac
}

_rt_prep_hints() {
  cat <<EOF
no container engine answers: pass --runtime docker|podman, or prepare the host first:
  Docker: Docker Engine with the compose plugin, the operator in the docker group
  rootless Podman >= $RT_PODMAN_MIN (as the dedicated unprivileged operator): podman, passt,
    uidmap and the Docker CLI with the compose plugin; >= $RT_MIN_IDS ids in /etc/subuid and
    /etc/subgid; sudo loginctl enable-linger <user>;
    systemctl --user enable --now podman.socket podman-restart.service;
    sysctl net.ipv4.ip_unprivileged_port_start=$RT_PORT_START_MAX (sysctl.d)
  (docs: operations/rootless-podman)
EOF
}

# runtime_detect [docker|podman] — the runtime for a new install: the flag
# or CONTAINER_RUNTIME, else a Docker engine on the rootful socket (or
# DOCKER_HOST) without a Podman component, else rootless Podman answering
# on the user socket. Docker wins when both answer. Root with podman is
# refused (rootless only). Prints docker|podman; exit 1 with the host-prep
# hints otherwise.
runtime_detect() {
  local want="${1:-${CONTAINER_RUNTIME:-}}" sock
  case "$want" in
    docker) echo docker; return 0 ;;
    # Never detected: only by name (--runtime kubernetes, with its context).
    kubernetes) echo kubernetes; return 0 ;;
    podman)
      if [ "$(id -u)" = 0 ]; then
        echo "podman as root is not supported: Portcullis runs rootless Podman only (as a dedicated unprivileged user)" >&2
        return 1
      fi
      echo podman; return 0 ;;
    "") ;;
    *) echo "the container runtime must be docker, podman or kubernetes (got '$want')" >&2; return 1 ;;
  esac
  if [ -n "${DOCKER_HOST:-}" ]; then
    if _rt_engine_probe && [ "$_RT_ENGINE" = docker ]; then echo docker; return 0; fi
  elif [ -S "${RT_DOCKER_SOCK:-/var/run/docker.sock}" ]; then
    if _rt_engine_probe "unix://${RT_DOCKER_SOCK:-/var/run/docker.sock}" && [ "$_RT_ENGINE" = docker ]; then echo docker; return 0; fi
  fi
  if command -v podman >/dev/null 2>&1; then
    if [ "$(id -u)" = 0 ]; then
      echo "podman as root is not supported: Portcullis runs rootless Podman only (as a dedicated unprivileged user)" >&2
      return 1
    fi
    sock="$(runtime_podman_socket)"
    if [ -S "$sock" ] && _rt_engine_probe "unix://$sock" && [ "$_RT_ENGINE" = podman ]; then
      echo podman; return 0
    fi
  fi
  _rt_prep_hints >&2
  return 1
}

# _rt_selinux_enforcing — SELinux is present and enforcing.
_rt_selinux_enforcing() {
  command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null)" = Enforcing ]
}

# runtime_export — under podman: DOCKER_HOST=unix://<user socket> for every
# docker / docker compose call (a different DOCKER_HOST is refused), and the
# podman overlays added to COMPOSE_FILE: docker-compose.podman.yml always
# (restart: always, the policy podman-restart.service starts at boot), and
# on an SELinux-enforcing host docker-compose.podman-selinux.yml. The list is
# the current COMPOSE_FILE, or docker-compose.yml plus
# docker-compose.override.yml when it exists (compose stops auto-loading
# the override once COMPOSE_FILE is set), without duplicates; the entries
# added here are absolute (compose resolves COMPOSE_FILE against the
# working directory, not --project-directory). While host care is on, a
# primary on either runtime also gets its overlay (_runtime_hostcare_overlay);
# `--hostcare-overlay off` (host disable) leaves it out. That argument is the
# only way to turn it off: no .env key or environment variable does. Docker
# with host care off: COMPOSE_FILE is left alone.
# shellcheck disable=SC2120  # the argument is host disable's (host.sh)
runtime_export() {
  unset PORTCULLIS_HOSTCARE_OVERLAY
  local sock files f hostcare=auto
  local -a add=()
  case "$#:${1:-}:${2:-}" in
    0::) ;;
    2:--hostcare-overlay:off) hostcare=off ;;
    *) fail "runtime_export: unknown arguments: $*" ;;
  esac
  # Podman's address pools (10.88.0.0/16, its default network, and the
  # pinned 10.89.0.0/16): reserved against VPN provider ranges by wg and
  # group-gate (compose appends them to WG_CORE_SUBNETS / GATE_CORE_SUBNETS)
  # and by the Hub (vpn_reserved_ranges). Never taken from outside.
  export PORTCULLIS_VPN_RUNTIME_POOLS=""
  # Kubernetes: the pod and service networks (K-P11).
  if _rt_is_kube; then
    export PORTCULLIS_VPN_RUNTIME_POOLS="${PORTCULLIS_POD_CIDR:-} ${PORTCULLIS_SERVICE_CIDR:-}"
    PORTCULLIS_VPN_RUNTIME_POOLS="$(printf '%s' "$PORTCULLIS_VPN_RUNTIME_POOLS" | xargs)"
    return 0
  fi
  if _rt_is_podman; then
    export PORTCULLIS_VPN_RUNTIME_POOLS="$RT_PODMAN_POOLS"
    sock="$(runtime_podman_socket)"
    if [ -n "${DOCKER_HOST:-}" ] && [ "$DOCKER_HOST" != "unix://$sock" ]; then
      fail "DOCKER_HOST=$DOCKER_HOST, but CONTAINER_RUNTIME=podman talks to unix://$sock: unset DOCKER_HOST"
    fi
    export DOCKER_HOST="unix://$sock"
  fi
  # A worker server (contract §17.7): its own compose files only, on both
  # runtimes (worker.sh worker_compose_files; never the core overlays, P13).
  if [ "${PORTCULLIS_ROLE:-}" = worker ]; then
    export COMPOSE_FILE
    COMPOSE_FILE="$(worker_compose_files)"
    return 0
  fi
  if _rt_is_podman; then
    add=("$PORTCULLIS_HOME/docker-compose.podman.yml")
    if _rt_selinux_enforcing; then add+=("$PORTCULLIS_HOME/docker-compose.podman-selinux.yml"); fi
  fi
  _runtime_hostcare_drop
  [ "$hostcare" = off ] || _runtime_hostcare_overlay
  # Nothing to add (Docker, host care off): only the database upgrades' pin.
  [ "${#add[@]}" -gt 0 ] || { _runtime_db_pin; return 0; }
  files="${COMPOSE_FILE:-}"
  if [ -z "$files" ]; then
    files="$PORTCULLIS_ROOT/docker-compose.yml"
    [ ! -f "$PORTCULLIS_ROOT/docker-compose.override.yml" ] || files="$files:$PORTCULLIS_ROOT/docker-compose.override.yml"
  fi
  for f in "${add[@]}"; do
    case ":$files:" in *":$f:"*|*":${f##*/}:"*) ;; *) files="$files:$f" ;; esac
  done
  export COMPOSE_FILE="$files"
  _runtime_db_pin
}

# _runtime_hostcare_on — host care is on here: `host enable` made
# hostcare-data/hub (a real directory) and enabled the timer (`disable`
# disables it first, so the tree alone isn't "on"). Anything else systemctl
# says, or no answer, is off.
_runtime_hostcare_on() {
  local dir="$PORTCULLIS_ROOT/hostcare-data/hub" state
  [ -d "$dir" ] && [ ! -L "$dir" ] || return 1
  state="$(timeout 10 systemctl is-enabled portcullis-host.timer </dev/null 2>/dev/null)" || return 1
  [ "$state" = enabled ]
}

# _runtime_hostcare_overlay — while host care is on, the Hub's host-care
# overlay(s) appended to the caller's (runtime_export's) `add` list.
_runtime_hostcare_overlay() {
  _runtime_hostcare_on || return 0
  add+=("$PORTCULLIS_HOME/docker-compose.hostcare.yml")
  if _rt_is_podman && _rt_selinux_enforcing; then add+=("$PORTCULLIS_HOME/docker-compose.hostcare.podman-selinux.yml"); fi
}

# _runtime_hostcare_drop — COMPOSE_FILE without the host-care overlays: an
# earlier export's (or a hand-written) entry never outlives host care;
# runtime_export adds them again when it is on.
_runtime_hostcare_drop() {
  local f out=""
  local -a list
  [[ "${COMPOSE_FILE:-}" == *docker-compose.hostcare* ]] || return 0
  IFS=: read -r -a list <<< "$COMPOSE_FILE"
  for f in "${list[@]}"; do
    case "${f##*/}" in
      docker-compose.hostcare.yml|docker-compose.hostcare.podman-selinux.yml) ;;
      *) out="$out${out:+:}$f" ;;
    esac
  done
  export COMPOSE_FILE="$out"
}

# _runtime_db_pin — the database upgrades' pin (db.sh) last in COMPOSE_FILE.
# A pin file the CLI can't honour (db.sh not loaded) refuses: postgres must
# never start a new major on old data.
_runtime_db_pin() {
  if declare -F db_compose_export >/dev/null; then
    db_compose_export
  elif [ -f "${PORTCULLIS_ROOT:-.}/.portcullis-db-pin.yml" ]; then
    fail "the PostgreSQL pin .portcullis-db-pin.yml can't be applied here: run ./portcullis"
  fi
}

# runtime_check — once per run: CONTAINER_RUNTIME is valid, runtime_export,
# the engine answers and is the one CONTAINER_RUNTIME names; under podman
# PORTCULLIS_ENGINE_SOCKET is the user socket (a socket); under docker a set
# PORTCULLIS_ENGINE_SOCKET must be a socket.
runtime_check() {
  [ -z "${_RT_CHECKED:-}" ] || return 0
  local rt sock
  rt="$(runtime_name)" || exit 1
  runtime_export
  if [ "$rt" = kubernetes ]; then
    kube_runtime_check
    _RT_CHECKED=1
    return 0
  fi
  _rt_engine_probe || fail "the container engine doesn't answer (CONTAINER_RUNTIME=$rt, DOCKER_HOST=${DOCKER_HOST:-unset}): start it, or check the socket"
  [ "$_RT_ENGINE" = "$rt" ] || fail "CONTAINER_RUNTIME=$rt but the engine is $(_rt_engine_label "$_RT_ENGINE")${DOCKER_HOST:+ (DOCKER_HOST=$DOCKER_HOST)}"
  if [ "$rt" = podman ]; then
    sock="$(runtime_podman_socket)"
    [ -n "${PORTCULLIS_ENGINE_SOCKET:-}" ] || fail "PORTCULLIS_ENGINE_SOCKET is not set in .env (./portcullis init writes $sock)"
    [ "$PORTCULLIS_ENGINE_SOCKET" = "$sock" ] || fail "PORTCULLIS_ENGINE_SOCKET=$PORTCULLIS_ENGINE_SOCKET, but the rootless Podman socket is $sock"
    [ -S "$PORTCULLIS_ENGINE_SOCKET" ] || fail "PORTCULLIS_ENGINE_SOCKET=$PORTCULLIS_ENGINE_SOCKET is not a socket (systemctl --user enable --now podman.socket)"
  elif [ -n "${PORTCULLIS_ENGINE_SOCKET:-}" ]; then
    # Docker with a set socket: the proxies mount it, so it must be the
    # same kind of engine the CLI verified (never, e.g., a Podman socket).
    [ -S "$PORTCULLIS_ENGINE_SOCKET" ] || fail "PORTCULLIS_ENGINE_SOCKET=$PORTCULLIS_ENGINE_SOCKET is not a socket"
    _rt_engine_probe "unix://$PORTCULLIS_ENGINE_SOCKET" || fail "PORTCULLIS_ENGINE_SOCKET=$PORTCULLIS_ENGINE_SOCKET doesn't answer"
    [ "$_RT_ENGINE" = docker ] || fail "CONTAINER_RUNTIME=docker but PORTCULLIS_ENGINE_SOCKET=$PORTCULLIS_ENGINE_SOCKET is $(_rt_engine_label "$_RT_ENGINE")"
  fi
  _RT_CHECKED=1
}

# runtime_version — the engine's version (best effort, "" when it doesn't answer).
runtime_version() {
  if _rt_is_kube; then kube_server_version; return 0; fi
  _rt_engine_probe || return 0
  printf '%s\n' "$_RT_ENGINE_VERSION"
}

# _rt_map_norm — a uid_map / gid_map with its whitespace normalised.
_rt_map_norm() { awk 'NF { print $1 " " $2 " " $3 }'; }

# _rt_map_shape <map> <operator id> — "start count" for the one consistent
# shape (0 → the operator, 1… → one subordinate range of ≥ 65536 ids).
_rt_map_shape() {
  printf '%s\n' "$1" | awk -v op="$2" -v min="$RT_MIN_IDS" '
    NR == 1 { if ($1 != 0 || $2 != op || $3 != 1) bad = 1 }
    NR == 2 { if ($1 != 1 || $3 < min) bad = 1; s = $2; n = $3 }
    END { if (NR != 2 || bad) exit 1; print s " " n }'
}

# runtime_id_maps — the user namespace from `podman unshare`: sets _RT_UID_OP
# _RT_UID_START _RT_UID_N _RT_GID_OP _RT_GID_START _RT_GID_N. Returns 1 for
# an unreadable map, another shape, or fewer than 65536 subordinate ids.
runtime_id_maps() {
  local um gm u g
  um="$(podman unshare cat /proc/self/uid_map 2>/dev/null | _rt_map_norm)" || return 1
  gm="$(podman unshare cat /proc/self/gid_map 2>/dev/null | _rt_map_norm)" || return 1
  [ -n "$um" ] && [ -n "$gm" ] || return 1
  u="$(_rt_map_shape "$um" "$(id -u)")" || return 1
  g="$(_rt_map_shape "$gm" "$(id -g)")" || return 1
  _RT_UID_OP="$(id -u)" _RT_GID_OP="$(id -g)"
  read -r _RT_UID_START _RT_UID_N <<< "$u"
  read -r _RT_GID_START _RT_GID_N <<< "$g"
}

# runtime_port_start — net.ipv4.ip_unprivileged_port_start (missing or not a
# number: 1024, the kernel default).
runtime_port_start() {
  local v
  v="$(tr -d '[:space:]' < "${RT_PROC_PORT_START:-/proc/sys/net/ipv4/ip_unprivileged_port_start}" 2>/dev/null || true)"
  case "$v" in ''|*[!0-9]*) v=1024 ;; esac
  printf '%s\n' "$v"
}

# _ver_ge <a> <b> — version a >= b (dotted numbers; suffixes after the
# numbers ignored; an empty or non-numeric a is never >=).
_ver_ge() {
  local a="${1%%[!0-9.]*}" b="${2%%[!0-9.]*}" i x y
  [ -n "$a" ] || return 1
  local -a av bv
  IFS=. read -ra av <<< "$a"
  IFS=. read -ra bv <<< "$b"
  for ((i = 0; i < ${#bv[@]} || i < ${#av[@]}; i++)); do
    x="${av[i]:-0}" y="${bv[i]:-0}"
    x=$((10#${x:-0})) y=$((10#${y:-0}))
    [ "$x" -gt "$y" ] && return 0
    [ "$x" -lt "$y" ] && return 1
  done
  return 0
}

_rt_chk() { printf '%s\t%s\n' "$1" "$2"; }

# Podman's address pools, pinned (I3 ruling): every network Podman creates
# lies in its default network 10.88.0.0/16 or in 10.89.0.0/16 (/24s), both
# reserved against VPN provider ranges (vpn_reserved_ranges). Its stock
# pools reach 10.89–10.255.
RT_POOL_LINE='default_subnet_pools = [{"base" = "10.89.0.0/16", "size" = 24}]'
RT_PODMAN_POOLS="10.88.0.0/16 10.89.0.0/16"

# _rt_pool_check — one host-check line: where Podman really allocates
# networks (M5 ruling). A probe network is created, its subnet read and
# the network removed, so every config source counts ($CONTAINERS_CONF,
# $CONTAINERS_CONF_OVERRIDE, /etc/containers/containers.conf, the
# operator's file and drop-ins). Inside 10.89.0.0/16: ok. Outside (or no
# probe possible): fail with the wg profile on (VPN wiring relies on the
# reserved pools), warn with it off; the line to add is named either way.
_rt_pool_check() {
  local net="portcullis-pool-probe-$$" subnet="" why sev=warn
  _rt_docker_only
  case ",${COMPOSE_PROFILES:-}," in *,wg,*) sev=fail ;; esac
  if docker network create --label com.portcullis.pool-probe=1 "$net" >/dev/null 2>&1; then
    subnet="$(docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$net" 2>/dev/null | awk '{print $1}')"
    docker network rm "$net" >/dev/null 2>&1 || true
  fi
  # Inside 10.89.0.0/16: a 10.89.x.y network of /16 or longer.
  if [[ "$subnet" =~ ^10\.89\.[0-9]{1,3}\.[0-9]{1,3}/(1[6-9]|2[0-9]|3[0-2])$ ]]; then
    _rt_chk ok "Podman networks come from 10.89.0.0/16 (a probe network got $subnet)"
    return 0
  fi
  if [ -n "$subnet" ]; then why="a probe network got $subnet, outside 10.89.0.0/16"; else why="no probe network could be created"; fi
  _rt_chk "$sev" "Podman's network pool isn't pinned ($why; VPN provider ranges are kept out of 10.88.0.0/16 and 10.89.0.0/16 only): add under [network] in ${CONTAINERS_CONF_OVERRIDE:-${XDG_CONFIG_HOME:-$HOME/.config}/containers/containers.conf}: $RT_POOL_LINE"
}

# runtime_host_checks — the host preparation for rootless Podman, one
# "ok|warn|fail<TAB>text" line per item (fail = a † item: init, up,
# upgrade and restore refuse). Prints nothing under docker.
runtime_host_checks() {
  local uid user f ctl id lim lin u st pstart v um cm
  _rt_docker_only
  _rt_is_podman || return 0
  uid="$(id -u)" user="$(id -un)"
  if [ "$uid" = 0 ]; then
    _rt_chk fail "running as root: rootless Podman needs a dedicated unprivileged user"
  else
    _rt_chk ok "unprivileged operator $user (uid $uid)"
  fi
  if runtime_id_maps; then
    _rt_chk ok "user namespace: uid 0 = $user, subuid $_RT_UID_START+$_RT_UID_N, subgid $_RT_GID_START+$_RT_GID_N"
  else
    _rt_chk fail "subuid/subgid: podman unshare must map 0 to $user and 1… to one range of at least $RT_MIN_IDS ids in /etc/subuid and /etc/subgid (sudo usermod --add-subuids 100000-165535 --add-subgids 100000-165535 $(_sq "$user"), then podman system migrate)"
  fi
  um="$(podman unshare cat /proc/self/uid_map 2>/dev/null | _rt_map_norm || true)"
  cm="$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    "$PORTCULLIS_HELPER_IMAGE" cat /proc/self/uid_map 2>/dev/null | _rt_map_norm || true)"
  if [ -n "$um" ] && [ "$um" = "$cm" ]; then
    _rt_chk ok "containers run in the user's default user namespace"
  else
    _rt_chk fail "containers don't run in the user's default user namespace (containers.conf userns must be empty or host: no auto, no keep-id)"
  fi
  f="${RT_CGROUP_ROOT:-/sys/fs/cgroup}/user.slice/user-$uid.slice/user@$uid.service/cgroup.controllers"
  ctl=" $(tr '\n' ' ' < "$f" 2>/dev/null || true) "
  case "$ctl" in *" memory "*) case "$ctl" in *" pids "*) ctl=delegated ;; esac ;; esac
  case "$ctl" in
    delegated)
      lim=""
      if id="$(docker create --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
          --memory 16m --pids-limit 8 "$PORTCULLIS_HELPER_IMAGE" true 2>/dev/null)" && [ -n "$id" ]; then
        lim="$(docker inspect --format '{{.HostConfig.Memory}} {{.HostConfig.PidsLimit}}' "$id" 2>/dev/null || true)"
        docker rm -f "$id" >/dev/null 2>&1 || true
      fi
      if [ "$lim" = "16777216 8" ]; then
        _rt_chk ok "cgroup v2: memory and pids delegated, container limits enforced"
      else
        _rt_chk fail "cgroup v2: a probe container created with --memory 16m --pids-limit 8 doesn't keep its limits (mem/pids limits can't be enforced)"
      fi ;;
    *) _rt_chk fail "cgroup v2: memory and pids aren't both delegated in $f (mem/pids limits can't be enforced; cgroups v2 with systemd's default delegation)" ;;
  esac
  lin="$(loginctl show-user "$user" -p Linger --value 2>/dev/null || true)"
  if [ "$lin" = yes ]; then
    _rt_chk ok "linger enabled for $user"
  else
    _rt_chk fail "linger is off for $user: healthchecks and the start at boot need it (sudo loginctl enable-linger $(_sq "$user"))"
  fi
  for u in podman.socket podman-restart.service; do
    st="$(systemctl --user is-enabled "$u" 2>/dev/null || true)"
    if [ "$st" = enabled ]; then
      _rt_chk ok "user unit $u enabled"
    else
      _rt_chk fail "user unit $u is not enabled (systemctl --user enable --now $u)"
    fi
  done
  pstart="$(runtime_port_start)"
  if [ "$pstart" -le "$RT_PORT_START_MAX" ]; then
    _rt_chk ok "net.ipv4.ip_unprivileged_port_start = $pstart (ports >= $pstart)"
  else
    _rt_chk fail "net.ipv4.ip_unprivileged_port_start = $pstart: Traefik publishes 80 and 443 (sysctl -w net.ipv4.ip_unprivileged_port_start=$RT_PORT_START_MAX, and keep it in /etc/sysctl.d/)"
  fi
  case ",${COMPOSE_PROFILES:-}," in
    *,mail,*)
      if [ "$pstart" -le "$RT_PORT_START_MAX_MAIL" ]; then
        _rt_chk ok "net.ipv4.ip_unprivileged_port_start = $pstart: mail can publish 25, 465 and 587"
      else
        _rt_chk fail "net.ipv4.ip_unprivileged_port_start = $pstart: mail publishes ports 25, 465 and 587 (sysctl -w net.ipv4.ip_unprivileged_port_start=$RT_PORT_START_MAX_MAIL, and keep it in /etc/sysctl.d/; unprivileged users may then bind 25-79)"
      fi ;;
  esac
  if command -v nft >/dev/null 2>&1 || command -v iptables >/dev/null 2>&1; then
    _rt_chk ok "nft or iptables present (rootlessport keeps remote TCP client addresses)"
  else
    _rt_chk warn "neither nft nor iptables: remote clients' addresses are rewritten (rate limits, access logs)"
  fi
  v="$(podman version --format '{{.Client.Version}}' 2>/dev/null || true)"
  if _ver_ge "$v" "$RT_PODMAN_MIN"; then
    _rt_chk ok "podman $v"
  else
    _rt_chk fail "podman ${v:-not found}: rootless Portcullis needs podman >= $RT_PODMAN_MIN"
  fi
  if command -v passt >/dev/null 2>&1; then
    _rt_chk ok "passt present"
  else
    _rt_chk fail "passt is missing (rootless networking): install passt"
  fi
  _rt_apparmor_pasta_check
  _rt_pool_check
  if v="$(docker compose version --short 2>/dev/null)" && [ -n "$v" ]; then
    _rt_chk ok "docker compose $v"
  else
    _rt_chk fail "the Docker CLI with the compose plugin is missing (no Docker daemon needed)"
  fi
  if command -v getenforce >/dev/null 2>&1; then
    _rt_chk ok "SELinux $(getenforce 2>/dev/null || echo unknown)"
  else
    _rt_chk ok "SELinux not present"
  fi
}

# _rt_apparmor_pasta_check — one host-check line. Ubuntu's AppArmor (26.04:
# Launchpad #2154379, unfixed) runs podman under its stub profile "podman"
# while pasta's profile only accepts signals from unconfined processes, so
# podman's SIGTERM to the rootless-netns pasta is denied: removing the last
# container of a network fails ("rootless netns: kill network process:
# permission denied"), e.g. ./portcullis down / restore after a boot.
# Overridable for tests: RT_APPARMOR_ENABLED, RT_APPARMOR_DIR.
_rt_apparmor_pasta_check() {
  local d="${RT_APPARMOR_DIR:-/etc/apparmor.d}" en files policy newest f
  en="$(cat "${RT_APPARMOR_ENABLED:-/sys/module/apparmor/parameters/enabled}" 2>/dev/null || true)"
  if [ "$en" != Y ] || [ ! -f "$d/podman" ] || [ ! -f "$d/usr.bin.pasta" ]; then
    _rt_chk ok "AppArmor: no podman / pasta profile pair to reconcile"
    return 0
  fi
  # The local file counts only when the profile includes it.
  files=("$d/usr.bin.pasta")
  if sed 's/#.*//' "$d/usr.bin.pasta" | grep -Eq 'include[[:space:]]+(if[[:space:]]+exists[[:space:]]+)?<local/usr\.bin\.pasta>'; then
    files+=("$d/local/usr.bin.pasta")
  fi
  if { for f in "${files[@]}"; do cat "$f" 2>/dev/null; done; true; } | sed 's/#.*//' \
       | grep -Eq 'signal[^,]*receive[^,]*peer="?podman"?[[:space:]]*,'; then
    # Best effort: a profile file newer than the loaded policy wasn't reloaded
    # (the policy tree is readable only by root on most hosts: then unchecked).
    policy="${RT_APPARMOR_POLICY:-/sys/kernel/security/apparmor/policy}"
    newest=""
    for f in "${files[@]}"; do
      [ -f "$f" ] || continue
      if [ -z "$newest" ] || [ "$f" -nt "$newest" ]; then newest="$f"; fi
    done
    if [ -r "$policy" ] && [ -n "$newest" ] && [ "$newest" -nt "$policy" ]; then
      _rt_chk warn "AppArmor: $newest looks newer than the loaded policy: if it wasn't reloaded, run sudo apparmor_parser -r $d/usr.bin.pasta"
    else
      _rt_chk ok "AppArmor: pasta accepts podman's SIGTERM (in the profile files; reload them with apparmor_parser -r after an edit)"
    fi
  else
    _rt_chk fail "AppArmor: pasta's profile refuses podman's SIGTERM (Ubuntu bug 2154379), so removing the last container of a network fails: add 'signal (receive) set=(term) peer=podman,' to $d/local/usr.bin.pasta (when $d/usr.bin.pasta includes <local/usr.bin.pasta>; else to $d/usr.bin.pasta itself), then sudo apparmor_parser -r $d/usr.bin.pasta"
  fi
}

# runtime_require_host — under podman: refuse (listing every failed item)
# while a † host-prep item fails. Docker: refuse an engine older than Docker
# Engine 25 / API 1.44 (before anything is pulled or written).
runtime_require_host() {
  local lines fails why
  if _rt_is_kube; then kube_require_host; return; fi
  if ! _rt_is_podman; then
    [ -z "${_RT_HOST_OK:-}" ] || return 0
    _rt_engine_probe || fail "the container engine doesn't answer (DOCKER_HOST=${DOCKER_HOST:-unset})"
    if why="$(_rt_docker_too_old "$_RT_ENGINE_VERSION" "$_RT_ENGINE_API")"; then fail "$why"; fi
    _RT_HOST_OK=1
    return 0
  fi
  [ -z "${_RT_HOST_OK:-}" ] || return 0
  lines="$(runtime_host_checks)" || exit 1
  fails="$(printf '%s\n' "$lines" | awk -F'\t' '$1 == "fail" { print "  - " $2 }')"
  [ -z "$fails" ] || fail "this host isn't prepared for rootless Podman (docs: operations/rootless-podman):"$'\n'"$fails"
  _RT_HOST_OK=1
}

# runtime_build_local [service...] — podman: build the services that have a
# `build` section (all of them, or the named ones) with `podman build`, each
# tagged with its `image:` (else <project>-<service>), build args and target
# from the merged compose config (so overrides' args survive). Never the
# compat API's /build. Named services are looked up over every profile
# (pyhelper is in profile tools: `docker compose build <svc>` builds a
# named service of any profile too); with none, the active profiles' only.
runtime_build_local() {
  local cfg svc img ctx df args target a n=0
  local -a cmd prof=()
  _rt_docker_only
  [ "$#" -eq 0 ] || prof=(--profile '*')
  cfg="$(dc ${prof[@]+"${prof[@]}"} config --format json)" || fail "docker compose config failed (is .env complete?)"
  while IFS=$'\t' read -r svc img ctx df args target; do
    [ -n "$svc" ] || continue
    case "$df" in /*) ;; *) df="$ctx/$df" ;; esac
    # --format docker: the OCI format drops the Dockerfile's HEALTHCHECK
    # ("not supported for OCI image format and will be ignored").
    cmd=(podman build --format docker -t "$img" -f "$df")
    while IFS= read -r a; do
      [ -n "$a" ] && cmd+=(--build-arg "$a")
    done < <(printf '%s' "$args" | jq -r 'to_entries[] | if .value == null then .key else "\(.key)=\(.value)" end')
    [ -z "$target" ] || cmd+=(--target "$target")
    cmd+=("$ctx")
    info "Building $img (podman build)..."
    "${cmd[@]}" >&2 || fail "podman build of $svc ($img) failed"
    n=$((n + 1))
  done < <(printf '%s' "$cfg" | jq -r '
      $ARGS.positional as $want | (.name // "portcullis") as $p
      | .services | to_entries[]
      | select(.value.build != null)
      | select(($want | length) == 0 or (.key as $k | $want | index($k)))
      | [.key, (.value.image // ($p + "-" + .key)), .value.build.context,
         (.value.build.dockerfile // "Dockerfile"), ((.value.build.args // {}) | tojson),
         (.value.build.target // "")] | @tsv' --args "$@")
  [ "$#" -eq 0 ] || [ "$n" -eq "$#" ] || fail "runtime_build_local: no build section for some of: $*"
}

# runtime_build_service <service> — one service's local image: a core
# image pulled and verified (core_images_compose_ensure) unless
# PORTCULLIS_CORE_IMAGES=local; built otherwise: docker →
# `docker compose build --quiet`, podman → runtime_build_local.
runtime_build_service() {
  _rt_docker_only
  core_images_check_mode
  if ! core_images_local && core_is_image "$1"; then core_images_compose_ensure "$1"; return; fi
  if _rt_is_podman; then runtime_build_local "$1"; else dc build --quiet "$1"; fi
}

# runtime_no_build — "--no-build" for a `dc up` outside stack_compose_up
# (which builds first, then passes --no-build) unless CONTAINER_RUNTIME
# is docker with PORTCULLIS_CORE_IMAGES=local: under podman compose must
# never reach the compat /build, and core's pulled images are never
# built by compose instead (a missing image then fails).
runtime_no_build() {
  [ "${CONTAINER_RUNTIME:-}" = docker ] && core_images_local || echo --no-build
}

# runtime_build_all — every local image (the services with a `build`
# section, in the active profiles), then the CLI's helper image pyhelper
# (profile tools, so not among them), with every init / up / upgrade /
# restore. Core's images are pulled and cosign-verified
# (core_images_compose_ensure; a failure fails the command, nothing is
# built instead); PORTCULLIS_CORE_IMAGES=local builds them: docker →
# `docker compose build --quiet`, podman → runtime_build_local (a
# base-image bump reaches pyhelper too; a cached build is quick).
runtime_build_all() {
  _rt_docker_only
  core_images_check_mode
  if ! core_images_local; then
    core_images_compose_ensure && core_images_compose_ensure pyhelper
    return
  fi
  if _rt_is_podman; then
    runtime_build_local && runtime_build_local pyhelper
  else
    dc build --quiet || { warn "docker compose build failed"; return 1; }
    runtime_build_service pyhelper || { warn "docker compose build of pyhelper failed"; return 1; }
  fi
}

# stack_compose_up [service...] — the local images pulled (verified) or
# built FIRST (all of them: runtime_build_all), then one `dc up -d --no-build`, so no build competes
# with Keycloak's start (test server 2026-11-13: a rebuild next to
# Keycloak's restart made it miss its health deadline). Never
# --no-recreate / --force-recreate: compose recreates exactly the containers
# whose config or image changed. It compares the image's runnable content
# (its com.docker.compose.image label: under Docker's containerd store the
# platform manifest digest, not the image ID — that index digest also covers
# the provenance attestation and changes on every build, so a container's
# .Image differing from its tag's .Id is NOT a stale container; under
# Podman the image ID, which a fully cached `podman build` keeps). CI
# (build-and-test after an upgrade, e2e-podman after an up) checks that a
# changed image reaches its container and an unchanged one isn't recreated.
#
# A failed up only because a dependency is still starting (every container
# running or created, one or more health "starting" / "unhealthy", none
# restarted since): wait up to STACK_UP_WAIT seconds (default 300) for them
# to be healthy, then run the same up once more, so the dependents
# (forward-auth, ...) and the caller's later steps still happen. A container
# down (exited, dead, restarting) or restarted during the wait, or still not
# healthy at the end, fails at once: named, then compose_health_report.
stack_compose_up() {
  local rc=0 base chk i svc why wait="${STACK_UP_WAIT:-300}"
  _rt_docker_only
  runtime_build_all || return 1
  _stack_dc_up "$@" || rc=$?
  [ "$rc" -ne 0 ] || return 0
  base="$(_stack_up_states)"
  chk="$(_stack_up_check "$base")"
  if [ "${chk%% *}" = pending ]; then
    warn "compose up stopped while${chk#pending} still starting: waiting up to ${wait}s for it to be healthy, then running up again"
    for ((i = 0; i < wait; i += 5)); do
      sleep 5
      chk="$(_stack_up_check "$base")"
      [ "${chk%% *}" = pending ] || break
    done
    if [ "$chk" = ready ]; then
      info "Healthy now: running compose up again..."
      rc=0
      _stack_dc_up "$@" || rc=$?
      [ "$rc" -ne 0 ] || return 0
      warn "compose up failed again"
    fi
  fi
  case "$chk" in
    pending*) warn "${chk#pending } still not healthy after ${wait}s. Check: docker compose logs${chk#pending}" ;;
    down*) read -r _ svc why <<< "$chk"; warn "$svc is $why (not a slow start). Check: docker compose logs $svc" ;;
  esac
  compose_health_report
  return "$rc"
}

# _stack_dc_up [service...] — `dc up -d --no-build`, its output shown as it
# comes (stdout as is, stderr through tee). When the engine refuses to bind
# a host port ("address already in use"), names what listens on each such
# port (ss; with the process when `sudo -n` allows it), so the operator
# sees who holds :80 / :443 (CI 2026-12-12: fresh runners where something
# already held :443 before Traefik's first start).
_stack_dc_up() {
  local out rc p ports
  local -a st
  _rt_docker_only
  out="$(mktemp)"
  { dc up -d --no-build "$@" 2>&1 1>&3 | tee "$out" >&2; st=("${PIPESTATUS[@]}"); } 3>&1 || true
  rc="${st[0]:-1}"
  if [ "$rc" -ne 0 ] && grep -q 'address already in use' "$out"; then
    ports="$(grep -oE 'bind host port (for )?(\[[0-9a-fA-F:]*\]|[0-9.]*):[0-9]+' "$out" | grep -oE '[0-9]+$' | sort -u)" || true
    for p in $ports; do
      warn "host port $p is already taken; what listens on it:"
      if command -v ss >/dev/null 2>&1; then
        { sudo -n ss -ltnpH "sport = :$p" 2>/dev/null || ss -ltnH "sport = :$p"; } | sed 's/^/    /' >&2 || true
      else
        warn "    (no ss here: check with  sudo ss -ltnp 'sport = :$p')"
      fi
    done
  fi
  rm -f "$out"
  return "$rc"
}

# _stack_up_states — "<service> <status> <restart count> <health>" for each
# core container (health "none" without a healthcheck).
_stack_up_states() {
  local cid
  _rt_docker_only
  for cid in $(dc ps -aq 2>/dev/null); do
    docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{.State.Status}} {{.RestartCount}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid" 2>/dev/null || true
  done
}

# _stack_up_check <baseline states> — after a failed up: "down <service>
# <status|restarted>" when a container is down or restarted since the
# baseline, else "pending <service>..." for the running ones still starting
# or unhealthy, else "ready". Created containers (waiting on a dependency)
# don't count.
_stack_up_check() {
  local base="$1" svc st n hl b pending=""
  while read -r svc st n hl; do
    [ -n "$svc" ] || continue
    case "$st" in
      created) continue ;;
      running) ;;
      *) echo "down $svc $st"; return 0 ;;
    esac
    b="$(printf '%s\n' "$base" | awk -v s="$svc" '$1 == s { print $3; exit }')"
    if [ -n "$b" ] && [ "${n:-0}" -gt "$b" ] 2>/dev/null; then echo "down $svc restarted"; return 0; fi
    case "$hl" in starting|unhealthy) pending="$pending $svc" ;; esac
  done < <(_stack_up_states)
  if [ -n "$pending" ]; then echo "pending$pending"; else echo ready; fi
}

# runtime_proxies_refresh — rootless Podman: the socket proxies bind-mount
# the user socket FILE, so a restarted podman.socket (a new inode) leaves
# them talking to a dead one while they keep running (their /_ping health
# check fails). Restart each unhealthy proxy: a restart mounts the current
# socket. Docker: no-op (dockerd recreates its socket only with them).
runtime_proxies_refresh() {
  local svc
  _rt_is_podman || return 0
  for svc in socket-proxy-traefik socket-proxy-hub; do
    if [ "$(rt_health "$svc")" = unhealthy ]; then
      warn "$svc is unhealthy (podman.socket restarted?): restarting it on the current socket"
      rt_restart "$svc" >/dev/null || fail "could not restart $svc"
    fi
  done
}

# compose_health_report — after a failed `up`: each core container whose
# health is not healthy, with the exit code and output of its last three
# health checks (on stderr; outputs flattened and clipped to 300
# characters). Health checks print probe answers (HTTP status lines,
# wget errors, PING replies), never a secret. Best effort, never fails.
compose_health_report() {
  local cid name st
  _rt_docker_only
  for cid in $(dc ps -aq 2>/dev/null); do
    read -r name st < <(docker inspect --format '{{.Name}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid" 2>/dev/null) || continue
    case "$st" in
      unhealthy|starting)
        warn "${name#/} is $st; its last health checks:"
        docker inspect --format '{{json .State.Health.Log}}' "$cid" 2>/dev/null \
          | jq -r '(. // [])[-3:][] | "    exit \(.ExitCode): \((.Output // "") | gsub("\\s+"; " ") | .[0:300])"' >&2 2>/dev/null || true ;;
    esac
  done
  return 0
}

# runtime_status_json — {name, version, rootless, uid, subuid_start,
# subuid_count, subgid_start, subgid_count, port_start, checks: [{status, text}]}.
runtime_status_json() {
  local rt ver checks
  rt="$(runtime_name)" || exit 1
  ver="$(runtime_version)"
  if [ "$rt" = kubernetes ]; then kube_status_json "$ver"; return 0; fi
  if [ "$rt" = docker ]; then
    local why api=""
    checks='[]'
    if [ -n "$ver" ]; then
      _rt_engine_probe || true
      api="$_RT_ENGINE_API"
      if why="$(_rt_docker_too_old "$ver" "$api")"; then
        checks="$(jq -nc --arg t "$why" '[{status: "fail", text: $t}]')"
      else
        checks="$(jq -nc --arg t "Docker Engine $ver${api:+ (API $api)}: $RT_DOCKER_MIN_MAJOR or later (healthchecks with start_interval)" '[{status: "ok", text: $t}]')"
      fi
    fi
    jq -nc --arg v "$ver" --arg a "$api" --argjson u "$(id -u)" --argjson c "$checks" \
      '{name: "docker", version: (if $v == "" then null else $v end), api_version: (if $a == "" then null else $a end), rootless: false, uid: $u,
        subuid_start: null, subuid_count: null, subgid_start: null, subgid_count: null, port_start: null, checks: $c}'
    return 0
  fi
  checks="$(runtime_host_checks | jq -Rsc 'split("\n") | map(select(. != "") | split("\t") | {status: .[0], text: (.[1:] | join("\t"))})')"
  _RT_UID_START="" _RT_UID_N="" _RT_GID_START="" _RT_GID_N=""
  runtime_id_maps || true
  jq -nc --arg v "$ver" --argjson u "$(id -u)" --arg us "$_RT_UID_START" --arg un "$_RT_UID_N" \
    --arg gs "$_RT_GID_START" --arg gn "$_RT_GID_N" --argjson p "$(runtime_port_start)" --argjson c "$checks" \
    'def num: if . == "" then null else tonumber end;
     {name: "podman", version: (if $v == "" then null else $v end), rootless: true, uid: $u,
      subuid_start: ($us | num), subuid_count: ($un | num), subgid_start: ($gs | num), subgid_count: ($gn | num),
      port_start: $p, checks: $c}'
}

# Core's own images: pulled and cosign-verified, or built with
# PORTCULLIS_CORE_IMAGES=local (ruling 2027-01-02).
# shellcheck source=core_images.sh
source "$PORTCULLIS_LIB/core_images.sh"
# The kubernetes runtime (kube_ctl, the cluster checks, the probe, the
# rt_* kubernetes branch).
# shellcheck source=kube.sh
source "$PORTCULLIS_LIB/kube.sh"
# init's own k3s on the node mesh (kube_install_k3s, kube_install_mesh, the
# cluster addresses; plan R8).
# shellcheck source=kube_install.sh
source "$PORTCULLIS_LIB/kube_install.sh"
# Postgres on CloudNativePG, LLDAP's Postgres Secrets (plan Task 23).
# shellcheck source=ha.sh
source "$PORTCULLIS_LIB/ha.sh"
# Core's PostgreSQL major upgrades on CloudNativePG and the chart's major
# guard (database upgrades, plan 4 part B).
# shellcheck source=db_cnpg.sh
source "$PORTCULLIS_LIB/db_cnpg.sh"
# LLDAP SQLite → Postgres on a Docker / Podman backup's restore (Task 26).
# shellcheck source=lldap_convert.sh
source "$PORTCULLIS_LIB/lldap_convert.sh"
# nodeadm's objects, `kube params-sync` and its timer, the per-node host
# checks (plan R8).
# shellcheck source=node.sh
source "$PORTCULLIS_LIB/node.sh"
