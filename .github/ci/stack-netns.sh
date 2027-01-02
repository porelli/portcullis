#!/usr/bin/env bash
# stack-netns.sh — a ci.yml job's stack in a network namespace of its own
# (actions/runner-images#15496: on some GitHub-hosted VMs GitHub's
# /opt/hca/outbound-proxy holds 127.0.0.2:443 in the runner's namespace
# from boot, and Linux then refuses the stack's wildcard 0.0.0.0:443).
#
#   stack-netns.sh up         the job's step right after ghcr-login (whose
#                             Docker Hub mirror restarts the runner's dockerd)
#   shell: bash .github/ci/stack-netns.sh run {0}
#                             the shell of every step that runs the product
#                             or dials it
#   stack-netns.sh down       the job's last step (always)
#
# up: a docker:dind container (e2e-servers-worker.sh's pin) with its own
# dockerd, listening on unix sockets only: its own /var/run/docker.sock and
# one the runner reaches ($DOCKER_HOST, into $GITHUB_ENV for the image and
# build steps, which then load straight into it). The job's paths
# ($GITHUB_WORKSPACE, $RUNNER_TEMP, /tmp) are mounted at the same paths, so
# every bind mount the CLI and the Hub name exists for that daemon. Its
# daemon.json takes the runner's registry mirrors and image store kind.
# Before it starts, the squatter is simulated (GitHub-hosted only): a
# stand-in listener on 127.0.0.2:443 in the runner's namespace, unless `ss`
# already lists one there (then it is GitHub's own, never touched), and the
# runner's namespace is shown refusing a wildcard :443 bind, as on an
# affected VM. The stack's namespace must then have :80 / :443 free.
#
# run: the step's script as GitHub runs it (bash --noprofile --norc -eo
# pipefail), as the runner's user, in the container's network namespace and
# a private mount namespace where the inner daemon's socket is
# /var/run/docker.sock (DOCKER_HOST unset) and Docker's resolv.conf for the
# container is /etc/resolv.conf (systemd-resolved's stub 127.0.0.53 answers
# only in the runner's namespace). Everything else is the runner's: files,
# users, sudo, /etc/hosts. So the CLI, curl, iptables, ss, the browsers and
# the tests see a plain host that owns :80 / :443 on every address.
set -euo pipefail
cmd="${1:?up|run <script>|down}"
HERE="$(cd "$(dirname "$0")" && pwd)"
DIND_IMG="$(sed -n 's/^DIND_IMG="\(.*\)"$/\1/p' "$HERE/e2e-servers-worker.sh")"
[[ "$DIND_IMG" =~ ^docker\.io/library/docker:[0-9.]+-dind@sha256:[0-9a-f]{64}$ ]] \
  || { echo "stack-netns: FAIL: no pinned DIND_IMG in e2e-servers-worker.sh"; exit 1; }
NAME="pcci-netns-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-${GITHUB_JOB:-job}"
[[ "$NAME" =~ ^pcci-netns-[A-Za-z0-9_-]+$ ]] || { echo "stack-netns: bad name"; exit 2; }
SOCKDIR="/run/pcci-netns/$NAME"
STANDIN=pcci-port443-standin
PORTS="( sport = :80 or sport = :443 )"
# The runner's own dockerd, whatever DOCKER_HOST says.
outer() { docker --host unix:///var/run/docker.sock "$@"; }
netns_pid() { outer inspect -f '{{if .State.Running}}{{.State.Pid}}{{end}}' "$NAME" 2>/dev/null || true; }

held_127002() { grep -q '^LISTEN .* 127\.0\.0\.2:443 ' <<<"$(sudo ss -ltnH 'sport = :443')"; }

standin() {
  if held_127002; then
    echo "stack-netns: the runner already has a listener on 127.0.0.2:443 (the pre-check's lines): no stand-in"
  else
    # shellcheck disable=SC2016
    sudo setsid python3 -I -c 'import socket, time
s = socket.socket(); s.bind(("127.0.0.2", 443)); s.listen(16)
while True: time.sleep(3600)' "$STANDIN" </dev/null >/dev/null 2>&1 &
    for i in $(seq 1 50); do
      held_127002 && break
      [ "$i" -eq 50 ] && { echo "stack-netns: FAIL: the stand-in didn't listen on 127.0.0.2:443"; exit 1; }
      sleep 0.1
    done
    echo "stack-netns: a stand-in for GitHub's outbound-proxy listens on 127.0.0.2:443 in the runner's namespace"
  fi
  sudo ss -ltnpH "$PORTS"
  rc=0
  sudo python3 -I -c 'import errno, socket, sys
s = socket.socket()
try:
    s.bind(("0.0.0.0", 443))
except OSError as e:
    sys.exit(0 if e.errno == errno.EADDRINUSE else 2)
sys.exit(1)' || rc=$?
  [ "$rc" = 0 ] || { echo "stack-netns: FAIL: the runner's namespace didn't refuse a wildcard :443 (rc $rc): the squatter isn't simulated"; exit 1; }
  echo "stack-netns: the runner's namespace refuses 0.0.0.0:443 (EADDRINUSE), as on an affected VM"
}

case "$cmd" in
  up)
    unset DOCKER_HOST
    [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ] || standin
    outer image inspect "$DIND_IMG" >/dev/null 2>&1 || bash "$HERE/pull-retry.sh" "$DIND_IMG" </dev/null
    # The runner daemon's registry mirrors (dockerhub-mirror.sh) and image
    # store kind, so pulls, the image cache and `docker load` behave as there.
    ctrd=false
    ! grep -q 'io.containerd.snapshotter' <<<"$(outer info --format '{{json .DriverStatus}}')" || ctrd=true
    conf="$RUNNER_TEMP/stack-netns"; mkdir -p "$conf"
    jq -n --argjson m "$(outer info --format '{{json .RegistryConfig.Mirrors}}')" --argjson c "$ctrd" \
      '{"registry-mirrors": ($m // []), "features": {"containerd-snapshotter": $c}}' > "$conf/daemon.json"
    sudo mkdir -p "$SOCKDIR"
    # reviewed exception: the stack's dind runs privileged (its own daemon
    # and network namespace); never in a compose file or the product
    # (tests/test_cli.sh allows it here and in e2e-servers-worker.sh only).
    priv=(--privileged) # reviewed exception
    # Its own outer network, outside Docker's default pools (172.17–31/16,
    # 192.168/16): the namespace's address is the stack's "host" address
    # (RUNNER_IP), and a nested daemon (a dind worker) takes 172.17.0.0/16
    # for its own bridge, which would swallow a 172.17.x host address.
    outer network inspect "$NAME" >/dev/null 2>&1 || outer network create --subnet 10.252.0.0/24 "$NAME" >/dev/null
    outer run -d "${priv[@]}" --name "$NAME" --network "$NAME" --hostname "$(hostname)" -e DOCKER_TLS_CERTDIR= \
      -v "$GITHUB_WORKSPACE:$GITHUB_WORKSPACE" -v "$RUNNER_TEMP:$RUNNER_TEMP" -v /tmp:/tmp \
      -v "$SOCKDIR:$SOCKDIR" -v "$conf/daemon.json:/etc/docker/daemon.json:ro" \
      "$DIND_IMG" dockerd --host=unix:///var/run/docker.sock --host="unix://$SOCKDIR/docker.sock" \
      --group="$(stat -c %g /var/run/docker.sock)" >/dev/null
    for i in $(seq 1 60); do
      docker --host "unix://$SOCKDIR/docker.sock" info >/dev/null 2>&1 && break
      [ "$i" -eq 60 ] && { echo "stack-netns: FAIL: the inner daemon didn't start"; outer logs --tail=40 "$NAME"; exit 1; }
      sleep 1
    done
    pid="$(netns_pid)"
    held="$(sudo nsenter --net="/proc/$pid/ns/net" ss -ltnpH "$PORTS")"
    [ -z "$held" ] || { printf '%s\n' "$held"; echo "stack-netns: FAIL: :80 / :443 already taken in the stack's namespace"; exit 1; }
    echo "stack-netns: the stack's namespace ($NAME, Docker $(docker --host "unix://$SOCKDIR/docker.sock" version -f '{{.Server.Version}}')) has :80 / :443 free"
    if [ -n "${GITHUB_ENV:-}" ]; then echo "DOCKER_HOST=unix://$SOCKDIR/docker.sock" >> "$GITHUB_ENV"
    else echo "export DOCKER_HOST=unix://$SOCKDIR/docker.sock"; fi ;;
  run)
    script="${2:?run <script>}"
    pid="$(netns_pid)"
    [ -n "$pid" ] && [ "$pid" -gt 0 ] || { echo "stack-netns: FAIL: the stack's namespace ($NAME) isn't running (see the up step)"; exit 1; }
    resolv="$(outer inspect -f '{{.ResolvConfPath}}' "$NAME")"
    # buildx keys its current builder (setup-buildx-action's) by endpoint:
    # $DOCKER_HOST's outside, the default socket in here. Name it, so the
    # CLI's `compose build` uses the same builder (and its layer cache) as
    # without the namespace (else the daemon's own: a 7 min rebuild).
    bx="$(jq -r '.Name // empty' "$HOME/.docker/buildx/current" 2>/dev/null || true)"
    # The step's environment goes through a 0600 file of the runner's own
    # values, read and removed by the root wrapper: never on argv, and
    # ubuntu-26.04's sudo (sudo-rs) ignores -E.
    envf="$(mktemp "${RUNNER_TEMP:-/tmp}/stack-netns-env.XXXXXX")"
    env -0 > "$envf"
    [[ ! "$bx" =~ ^[A-Za-z0-9_.-]+$ ]] || printf 'BUILDX_BUILDER=%s\0' "$bx" >> "$envf"
    # shellcheck disable=SC2016  # expanded by the namespace's bash
    exec sudo nsenter --net="/proc/$pid/ns/net" unshare --mount --propagation slave bash --noprofile --norc -c '
      while IFS= read -r -d "" kv; do
        case "${kv%%=*}" in SHELLOPTS|BASHOPTS|UID|EUID|PPID|BASH_*) continue ;; esac
        [[ "$kv" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] && export "$kv"
      done < "$6"; rm -f "$6"
      mount --bind "$1" /var/run/docker.sock && mount --bind "$2" /etc/resolv.conf &&
      exec setpriv --reuid="$3" --regid="$4" --init-groups env -u DOCKER_HOST bash --noprofile --norc -eo pipefail "$5"' \
      sh "$SOCKDIR/docker.sock" "$resolv" "$(id -u)" "$(id -g)" "$script" "$envf" ;;
  down)
    outer rm -fv "$NAME" >/dev/null 2>&1 || true
    outer network rm "$NAME" >/dev/null 2>&1 || true
    sudo pkill -f "$STANDIN" 2>/dev/null || true
    sudo rm -rf "$SOCKDIR"
    echo "stack-netns: removed" ;;
  *) echo "usage: $0 up|run <script>|down"; exit 2 ;;
esac
