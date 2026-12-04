#!/usr/bin/env bash
# keep-gc.sh — the kept k3d cluster's garbage collection (ci.yml's HA
# iteration mode, keep=true; CLAUDE.md "HA iteration mode"). Installed as
# /usr/local/bin/pcci-keep-gc in every job container by runner-loop.sh and
# run by job-started-hook.sh at the start of EVERY builder job, before any
# step (a branch's ci.yml can't skip it; tests/lint_builder_keep.sh checks
# both calls are there).
#
# The kept cluster is the runner container's whole image store (volumes
# <c>-docker + <c>-containerd) with a marker at its root,
# /var/lib/docker-store/pcci-keep.json {created, expires, ...} written by
# .github/ci/builder-keep.sh k3d-save: the k3d node containers stopped (no
# CPU or memory between runs), the install's state beside them. The marker
# alone decides what survives:
#   - past its hard TTL (expires, at most PCCI_KEEP_TTL = 6 h after
#     created; never extended), or unreadable → the store is wiped;
#   - this job isn't one that may reuse it (ci.yml's e2e-ha-k3d, a
#     workflow_dispatch with keep=true and runner=builder, in this runner's
#     repository) → wiped: a normal run, any other job, always starts on an
#     empty store, as before keep existed;
#   - else it stays for the job (builder-keep.sh k3d-start decides reuse).
# Wiped = every container, volume, network, image and build cache of the
# container's engine and the marker gone, so runner-loop.sh deletes the
# volumes after the job as usual. Writes /run/pcci-keep-gc.json (what it
# did, for this run and job: builder-keep.sh refuses keep without it).
# Exit 0 unless the wipe itself failed (the hook then refuses the job).
set -uo pipefail
TTL="${PCCI_KEEP_TTL:-21600}"
M=/var/lib/docker-store/pcci-keep.json
now="$(date +%s)"
action=none why="no kept cluster"
eligible() {
  [ "${GITHUB_JOB:-}" = e2e-ha-k3d ] && [ "${GITHUB_EVENT_NAME:-}" = workflow_dispatch ] \
    && [ "${GITHUB_REPOSITORY:-}" = "${PCCI_ALLOWED_REPO:-}" ] && [ -r "${GITHUB_EVENT_PATH:-/nonexistent}" ] \
    && jq -e '((.inputs.keep // false) | tostring) == "true" and (.inputs.runner // "") == "builder"' "$GITHUB_EVENT_PATH" >/dev/null 2>&1
}
wipe() {
  docker ps -aq | xargs -r docker rm -f >/dev/null 2>&1
  docker volume ls -q | xargs -r docker volume rm -f >/dev/null 2>&1
  docker network prune -f >/dev/null 2>&1
  docker system prune -af --volumes >/dev/null 2>&1
  docker builder prune -af >/dev/null 2>&1
  sudo rm -rf /var/lib/docker-store/pcci-keep /var/lib/docker-store/pcci-keep.json
  [ -z "$(docker ps -aq)" ] && [ ! -e "$M" ]
}
if sudo test -e "$M"; then
  m="$(sudo cat "$M" 2>/dev/null || true)"
  if ! jq -e --argjson now "$now" --argjson ttl "$TTL" \
      '(.created | type) == "number" and (.expires | type) == "number" and .expires > $now and .expires - .created <= $ttl' <<<"$m" >/dev/null 2>&1; then
    action=wiped why="the kept cluster is past its TTL (or its marker is unreadable)"
  elif ! eligible; then
    action=wiped why="${GITHUB_JOB:-this job} isn't an e2e-ha-k3d keep=true run: a normal run starts on an empty store"
  else
    action=kept why="kept for this e2e-ha-k3d keep run (expires $(date -u -d "@$(jq -r .expires <<<"$m")" +%FT%TZ 2>/dev/null))"
  fi
elif [ -n "$(docker ps -aq --filter label=pcci.keep=true 2>/dev/null)" ]; then
  action=wiped why="kept k3d containers without a marker"
fi
rc=0
if [ "$action" = wiped ]; then wipe || rc=1; fi
jq -cn --arg run "${GITHUB_RUN_ID:-}" --arg job "${GITHUB_JOB:-}" --arg a "$action" --arg why "$why" --argjson at "$now" \
  '{run_id: $run, job: $job, action: $a, why: $why, at: $at}' | sudo tee /run/pcci-keep-gc.json >/dev/null
echo "pc-builder keep: $action ($why)"
exit "$rc"
