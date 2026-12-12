#!/usr/bin/env bash
# lint_builder_keep.sh — the builder's kept k3d cluster (ci.yml keep=true,
# CLAUDE.md "HA iteration mode") can't outlive its TTL or leak into another
# job (a forgotten k3d container once starved the builder for days):
#   1. the runner's job-started hook runs the TTL cleanup
#      (/usr/local/bin/pcci-keep-gc) on EVERY job, after the admission
#      checks and before any step, and refuses the job when it fails;
#   2. runner-loop.sh installs keep-gc.sh into every job container, keeps
#      the image store only through keep_valid (the marker within its TTL),
#      and sanitizes every store that isn't such a kept one;
#   3. install.sh installs keep-gc.sh with the other two;
#   4. one hard TTL of at most 6 h everywhere (runner-loop, keep-gc,
#      builder-keep.sh), and keep-gc wipes anything not an e2e-ha-k3d
#      keep=true run on the builder;
#   5. ci.yml: e2e-ha-k3d's first step after checkout is builder-keep.sh
#      k3d-start (on the builder) and its last is the always() k3d-save;
#      no other job uses builder-keep.sh or E2E_HA_K3D_KEEP.
# Run by CI unit-tests; needs yq + jq.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
R=.github/ci/local/runner
rc=0
no() { echo "FAIL: $*"; rc=1; }
hook="$R/job-started-hook.sh" loop="$R/runner-loop.sh" gc="$R/keep-gc.sh" bk=.github/ci/builder-keep.sh

# 1. the hook
grep -qx '/usr/local/bin/pcci-keep-gc || deny .*' "$hook" || no "$hook: no '/usr/local/bin/pcci-keep-gc || deny …' line"
gcl="$(grep -n 'pcci-keep-gc' "$hook" | grep -v '^[0-9]*:#' | head -1 | cut -d: -f1)"
adm="$(grep -n 'echo "pc-builder: admitted' "$hook" | cut -d: -f1)"
lastdeny="$(grep -n '^\[ .*deny \|^  \*) deny' "$hook" | tail -1 | cut -d: -f1)"
[ -n "$gcl" ] && [ -n "$adm" ] && [ -n "$lastdeny" ] && [ "$gcl" -gt "$lastdeny" ] && [ "$gcl" -gt "$adm" ] \
  || no "$hook: pcci-keep-gc must run after every admission check"
[ "$(grep -c '^exit\|^  exit' "$hook")" = 0 ] || no "$hook: an exit before the end could skip the keep check"

# 2. runner-loop
grep -q 'docker cp "$(dirname "$0")/keep-gc.sh" "$c:/usr/local/bin/pcci-keep-gc"' "$loop" || no "$loop: keep-gc.sh isn't copied into the job container"
grep -q '^keep_valid() {' "$loop" || no "$loop: no keep_valid"
sed -n '/^clean() {/,/^}/p' "$loop" | grep 'if keep_valid; then' >/dev/null || no "$loop: clean() keeps the store without keep_valid"
sed -n '/^clean() {/,/^}/p' "$loop" | grep 'vols+=(docker containerd)' >/dev/null || no "$loop: clean() never deletes the store volumes"
grep -q '! keep_valid; then' "$loop" && grep -q 'pcci-docker-sanitize' "$loop" || no "$loop: a store that isn't a valid kept one must be sanitized"

# 3. install.sh
grep -q '"$here/keep-gc.sh" /opt/pcci-runner/' "$R/install.sh" || no "$R/install.sh doesn't install keep-gc.sh"

# 4. the TTL, the eligibility
for f in "$loop" "$gc" "$bk"; do
  t="$(grep -oE '(PCCI_KEEP_TTL=|TTL="\$\{PCCI_KEEP_TTL:-|^TTL=)[0-9]+' "$f" | grep -oE '[0-9]+$' | head -1)"
  [ -n "$t" ] && [ "$t" -le 21600 ] && [ "$t" -gt 0 ] || no "$f: no hard TTL ≤ 21600 s (got '${t:-none}')"
done
grep -q '.expires - .created <= $ttl' "$gc" && grep -q '.expires - .created <= $ttl' "$loop" && grep -q '.expires - .created <= $ttl' "$bk" \
  || no "the TTL check must bound expires - created everywhere (never extended)"
grep -q '\[ "${GITHUB_JOB:-}" = e2e-ha-k3d \]' "$gc" && grep -q '(.inputs.runner // "") == "builder"' "$gc" && grep -q '"true"' "$gc" \
  || no "$gc: only an e2e-ha-k3d keep=true runner=builder run may keep the store"

# 5. ci.yml
wf=.github/workflows/ci.yml
j="$(yq -o json '.jobs["e2e-ha-k3d"].steps' "$wf")"
first="$(jq -r '.[1].run // ""' <<<"$j")"
[ "$first" = "bash .github/ci/builder-keep.sh k3d-start" ] || no "e2e-ha-k3d: the step after checkout must be builder-keep.sh k3d-start (got '$first')"
[ "$(jq -r '.[1].id // ""' <<<"$j")" = keep ] || no "e2e-ha-k3d: the k3d-start step's id must be keep"
last="$(jq -r '.[-1].run // ""' <<<"$j")"; lastif="$(jq -r '.[-1].if // ""' <<<"$j")"
[ "$last" = "bash .github/ci/builder-keep.sh k3d-save" ] && [[ "$lastif" == always\(\)* ]] || no "e2e-ha-k3d: the last step must be the always() builder-keep.sh k3d-save"
others="$(yq -o json '.jobs' "$wf" | jq -r 'to_entries[] | select(.key != "e2e-ha-k3d") | select(.value | tostring | test("builder-keep\\.sh|E2E_HA_K3D_KEEP")) | .key' | paste -sd' ' -)"
[ -z "$others" ] || no "only e2e-ha-k3d keeps a cluster on the builder (also: $others)"

[ "$rc" = 0 ] && echo "ok: the builder's kept cluster: TTL cleanup on every job, one hard 6 h TTL, e2e-ha-k3d only"
exit "$rc"
