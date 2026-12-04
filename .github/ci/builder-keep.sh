#!/usr/bin/env bash
# builder-keep.sh — e2e-ha-k3d's kept cluster on the builder (ci.yml input
# keep=true with runner=builder: the HA iteration mode, CLAUDE.md "HA
# iteration mode"). The builder's runner container is new for every job;
# only its image store (the volumes runner-loop.sh keeps while the marker is
# within its TTL) carries the cluster from one job to the next: the k3d
# node containers stopped, their mesh addresses pinned, and this checkout's
# install state (every untracked file: .env, secrets/, certs/, the harness's
# traefik/dynamic pairs) in /var/lib/docker-store/pcci-keep/ (root, 0700).
#
#   k3d-start  (first step after checkout, every builder run of the job)
#              the runner's keep-gc.sh must have run for this job (else the
#              builder's runner predates keep: refused); E2E_HA_K3D_KEEP=true
#              and a kept cluster pk-ha whose harness stamp equals this
#              checkout's (e2e-ha-k3d-install.sh, e2e-ha-k3d-phases.sh, the
#              k3s / k3d pins) → reuse=true (the job resumes it: phases.sh
#              resume); anything else → the kept store wiped (keep-gc's
#              wipe) and reuse=false (a fresh cluster).
#   k3d-save   (always(), keep=true) the cluster stopped and kept with its
#              state; the marker's created = the cluster's first creation
#              (kept across reuses), expires = created + 6 h (hard: never
#              extended). Only pk-ha is kept (one cluster, never more).
set -euo pipefail
cd "$(dirname "$0")/../.."
TTL=21600
K=/var/lib/docker-store/pcci-keep
M=/var/lib/docker-store/pcci-keep.json
CL=pk-ha
fail() { echo "FAIL: $*" >&2; exit 1; }
out() { echo "$1=$2" >> "${GITHUB_OUTPUT:-/dev/null}"; }
# stamp — what a kept cluster must match to be reused: the harness that
# made it (the code itself may change: resume ups it).
stamp() {
  git ls-tree -r HEAD -- .github/ci/e2e-ha-k3d-install.sh .github/ci/e2e-ha-k3d-phases.sh .github/ci/builder-keep.sh \
    | sha256sum | cut -c1-16
}
wipe() { # the whole kept store, as keep-gc.sh does
  docker ps -aq | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker volume ls -q | xargs -r docker volume rm -f >/dev/null 2>&1 || true
  docker network prune -f >/dev/null 2>&1 || true
  sudo rm -rf "$K" "$M"
}

case "${1:-}" in
k3d-start)
  gc="$(sudo cat /run/pcci-keep-gc.json 2>/dev/null || true)"
  jq -e --arg run "${GITHUB_RUN_ID:-}" --arg job "${GITHUB_JOB:-}" '.run_id == $run and .job == $job' <<<"$gc" >/dev/null 2>&1 \
    || fail "the builder's runner didn't run its keep check for this job (/run/pcci-keep-gc.json): reinstall it (.github/ci/local/runner/install.sh)"
  echo "keep-gc: $(jq -r '"\(.action) (\(.why))"' <<<"$gc")"
  if [ "${E2E_HA_K3D_KEEP:-}" != true ]; then
    # keep-gc already left nothing (a normal run on an empty store).
    [ -z "$(docker ps -aq --filter label=app=k3d)" ] || fail "k3d containers in a normal run's store"
    out reuse false; echo "keep: off (a fresh cluster, removed with the job)"; exit 0
  fi
  reuse=false why=""
  if ! sudo test -e "$M"; then why="nothing kept"
  else
    m="$(sudo cat "$M")"
    if ! jq -e --argjson now "$(date +%s)" --argjson ttl "$TTL" '.expires > $now and .expires - .created <= $ttl' <<<"$m" >/dev/null; then why="past its TTL"
    elif [ "$(jq -r .stamp <<<"$m")" != "$(stamp)" ]; then why="the harness changed since $(jq -r '.commit[0:12]' <<<"$m") (install.sh / phases.sh / builder-keep.sh)"
    elif [ -z "$(docker ps -aq --filter "label=k3d.cluster=$CL")" ] || ! sudo test -s "$K/state.tar"; then why="its cluster or state is missing"
    else reuse=true why="the cluster of $(jq -r '.commit[0:12]' <<<"$m"), kept until $(date -u -d "@$(jq -r .expires <<<"$m")" +%FT%TZ)"
    fi
  fi
  if [ "$reuse" != true ]; then
    wipe
    echo "keep: a fresh cluster ($why); it is kept at the end of this run" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  else
    echo "keep: reusing $why" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  fi
  out reuse "$reuse"
  ;;
k3d-save)
  [ "${E2E_HA_K3D_KEEP:-}" = true ] || exit 0
  nodes="$(docker ps -aq --filter "label=k3d.cluster=$CL")"
  [ -n "$nodes" ] || { echo "keep: no cluster $CL to keep"; wipe; exit 0; }
  # One kept cluster: anything else in the store goes (the sites fake zone,
  # a stray cluster, the scenarios' helpers).
  for id in $(docker ps -aq); do
    [ "$(docker inspect -f '{{index .Config.Labels "k3d.cluster"}}' "$id")" = "$CL" ] || docker rm -f "$id" >/dev/null
  done
  # The TTL runs from the cluster's creation (its oldest node container),
  # never from a save: hard, whatever the reuses.
  created="$(for id in $nodes; do date -d "$(docker inspect -f '{{.Created}}' "$id")" +%s; done | sort -n | head -1)"
  [[ "$created" =~ ^[0-9]+$ ]] || fail "the cluster's creation time can't be read"
  if [ "${KEEP_REUSED:-}" = true ]; then
    prev="$(sudo cat "$M" 2>/dev/null | jq -r '.created // empty' 2>/dev/null || true)"
    [ -n "$prev" ] || fail "a reused cluster without its marker"
    [ "$prev" -le "$created" ] && created="$prev"
  fi
  expires=$(( created + TTL ))
  [ "$expires" -gt "$(date +%s)" ] || { echo "keep: the cluster is past its TTL: not kept"; wipe; exit 0; }
  # The install state: every untracked path of the checkout, whole
  # untracked directories as themselves (their owners and modes: a parent
  # tar made implicitly would be root's — builder run 46971075495), root-
  # owned files included; the artifacts aside.
  sudo mkdir -p "$K"; sudo chmod 700 "$K"
  git ls-files -z --others --directory | grep -zv '^e2e-artifacts/' | sudo tar --null -T - -cpf "$K/state.tar"
  sudo chmod 600 "$K/state.tar"
  # Stopped together (each node's k3s shuts down cleanly), then every node's
  # mesh address pinned: a stopped container's dynamic address may come
  # back another on start (etcd's peers are its addresses).
  # The addresses are read while the nodes run (a stopped container's
  # inspect has none: Docker 29 prints "invalid IP").
  net="$CL-mesh"
  declare -A ips=()
  for id in $nodes; do
    ip="$(docker inspect -f "{{with index .NetworkSettings.Networks \"$net\"}}{{.IPAddress}}{{end}}" "$id" 2>/dev/null || true)"
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && ips[$id]="$ip"
  done
  # shellcheck disable=SC2086  # one id per word
  docker stop -t 90 $nodes >/dev/null
  for id in "${!ips[@]}"; do
    docker network disconnect "$net" "$id" >/dev/null
    docker network connect --ip "${ips[$id]}" "$net" "$id" >/dev/null
  done
  jq -cn --argjson c "$created" --argjson e "$expires" --arg commit "$(git rev-parse HEAD)" --arg s "$(stamp)" --arg run "${GITHUB_RUN_ID:-}" \
    '{created: $c, expires: $e, commit: $commit, stamp: $s, run_id: $run, cluster: "pk-ha"}' | sudo tee "$M" >/dev/null
  echo "keep: $CL kept stopped until $(date -u -d "@$expires" +%FT%TZ) (hard TTL 6 h from its creation)" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  ;;
*) echo "usage: $0 k3d-start|k3d-save" >&2; exit 2 ;;
esac
