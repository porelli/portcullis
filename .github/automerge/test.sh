#!/usr/bin/env bash
# Tests for automerge.sh with a fake `gh` serving API fixtures (no network).
# Run: bash .github/automerge/test.sh
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT=$HERE/automerge.sh
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

export REPO=porelli/portcullis-templates
export REQUIRED_WORKFLOWS=".github/workflows/lint.yml .github/workflows/test-apps.yml"
export FIX=$WORK/fix GH_LOG=$WORK/gh.log
unset GITHUB_OUTPUT GITHUB_STEP_SUMMARY RUN_ID PR DECISION || true
SHA=1111111111111111111111111111111111111111
OTHER_SHA=2222222222222222222222222222222222222222

# ── fake gh: GET endpoints from $FIX/<key>.json, everything else logged ──
mkdir -p "$WORK/bin"
cat > "$WORK/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $*" >> "$GH_LOG"
for a in "$@"; do [ "$a" = body=@- ] && { cat >> "$GH_LOG"; echo >> "$GH_LOG"; }; done
# Merge attempt N fails when $FIX/merge.err.N exists (what gh prints, exit 1).
if [ "$1 ${2:-}" = "pr merge" ]; then
  n=$(( $(cat "$FIX/merge.n" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$FIX/merge.n"
  [ -f "$FIX/merge.err.$n" ] && { cat "$FIX/merge.err.$n" >&2; exit 1; }
fi
[ "$1" = api ] || exit 0
shift; method=GET ep=
while [ $# -gt 0 ]; do
  case $1 in
    -X|--method) method=$2; shift 2 ;;
    -f|-F) shift 2 ;;
    --paginate) shift ;;
    *) ep=$1; shift ;;
  esac
done
[ "$method" = GET ] || { echo '{}'; exit 0; }
key=$(printf %s "${ep#repos/*/*/}" | tr '/?&=:%' '______')
if [ -f "$FIX/$key.json" ]; then cat "$FIX/$key.json"; else echo "gh: Not Found (HTTP 404) $ep" >&2; exit 1; fi
EOF
chmod +x "$WORK/bin/gh"
export PATH="$WORK/bin:$PATH"

put() { # endpoint json
  local key
  key=$(printf %s "${1#repos/*/*/}" | tr '/?&=:%' '______')
  printf '%s\n' "$2" > "$FIX/$key.json"
}
enc() { jq -rn --arg v "$1" '$v|@uri'; }

# ── a case: defaults below, override the variables before calling setup ──
defaults() {
  NUM=4 BRANCH=dependabot/docker_compose/matrix/element-hq/synapse-v1.164.2
  AUTHOR='dependabot[bot]' HEAD_REPO=$REPO RUN_REPO=$REPO RUN_EVENT=pull_request
  PR_SHA=$SHA RUN_SHA=$SHA COMMITS=1 COMMIT_AUTHOR='dependabot[bot]' VERIFIED=true REASON=valid
  COMMITTER=web-flow COMMITTER_EMAIL=noreply@github.com EXTRA_COMMIT=false
  PUSHER='dependabot[bot]' TIMELINE_AUTHOR='49699333+dependabot[bot]@users.noreply.github.com' NO_TIMELINE=false
  LINT=success TEST=success TEST_STATUS=completed LABELS='[]'
  # Red runs default to a second attempt (already re-run once): the report path.
  ATTEMPT=2 STARTED=2026-12-01T00:00:00Z MAIN_DATE=2026-11-30T00:00:00Z
  FILES='["matrix/compose.yml"]' ISSUES='[]'
  MSG='templates: bump element-hq/synapse from v1.164.1 to v1.164.2 in /matrix

Bumps [element-hq/synapse](https://github.com/element-hq/synapse) from v1.164.1 to v1.164.2.
- [Release notes](https://github.com/element-hq/synapse/releases)

---
updated-dependencies:
- dependency-name: element-hq/synapse
  dependency-version: v1.164.2
  dependency-type: direct:production
...

Signed-off-by: dependabot[bot] <support@github.com>'
}
setup() {
  rm -rf "$FIX"; mkdir -p "$FIX"; : > "$GH_LOG"
  put "repos/$REPO/actions/runs/900" "$(jq -n --arg e "$RUN_EVENT" --arg r "$RUN_REPO" --arg s "$RUN_SHA" --arg b "$BRANCH" \
    '{id: 900, event: $e, head_repository: {full_name: $r}, head_sha: $s, head_branch: $b}')"
  local pr
  pr=$(jq -n --argjson n "$NUM" --arg u "$AUTHOR" --arg hr "$HEAD_REPO" --arg s "$PR_SHA" --arg b "$BRANCH" \
    --argjson c "$COMMITS" --argjson l "$LABELS" --arg repo "$REPO" \
    '{number: $n, state: "open", draft: false, title: "templates: bump something", html_url: "https://github.com/\($repo)/pull/\($n)",
      user: {login: $u}, head: {sha: $s, ref: $b, repo: {full_name: $hr}}, base: {ref: "main", repo: {full_name: $repo}},
      commits: $c, labels: ($l | map({name: .}))}')
  put "repos/$REPO/pulls/$NUM" "$pr"
  # Like the real API, the list has no `commits` (only GET pulls/<n> does).
  put "repos/$REPO/pulls?state=open&head=$(enc "${REPO%%/*}:$BRANCH")&per_page=10" "$(jq -c '[del(.commits)]' <<<"$pr")"
  put "repos/$REPO/pulls/$NUM/commits?per_page=100" "$(jq -n --arg a "$COMMIT_AUTHOR" --argjson v "$VERIFIED" --arg m "$MSG" \
    --arg r "$REASON" --arg c "$COMMITTER" --arg ce "$COMMITTER_EMAIL" --arg s "$PR_SHA" --argjson extra "$EXTRA_COMMIT" '
    [{sha: $s, author: {login: $a}, committer: {login: $c},
      commit: {message: $m, committer: {email: $ce}, verification: {verified: $v, reason: $r}}}]
    | if $extra then [{sha: "3333333333333333333333333333333333333333", author: {login: "mallory"}, committer: {login: "mallory"},
                       commit: {message: "fix", committer: {email: "m@example.com"}, verification: {verified: true, reason: "valid"}}}] + . else . end')"
  [ "$NO_TIMELINE" = true ] || put "repos/$REPO/issues/$NUM/timeline?per_page=100" "$(jq -n --arg p "$PUSHER" --arg a "$TIMELINE_AUTHOR" --arg s "$PR_SHA" '
    [{event: "labeled", actor: {login: "dependabot[bot]"}},
     {event: "committed", sha: $s, author: {email: $a}, committer: {email: "noreply@github.com"}},
     {event: "head_ref_force_pushed", actor: {login: $p}},
     {event: "commented", actor: {login: "someone"}}]')"
  put "repos/$REPO/pulls/$NUM/files?per_page=100" "$(jq -c 'map({filename: .})' <<<"$FILES")"
  put "repos/$REPO/actions/runs?head_sha=$PR_SHA&event=pull_request&per_page=100" "$(jq -n --arg s "$PR_SHA" --arg repo "$REPO" \
    --arg lint "$LINT" --arg test "$TEST" --arg ts "$TEST_STATUS" --argjson att "$ATTEMPT" --arg started "$STARTED" '
    def run($id; $name; $path; $st; $c): {id: $id, name: $name, path: $path, head_sha: $s, status: $st,
      conclusion: (if $st == "completed" then $c else null end), head_repository: {full_name: $repo},
      run_attempt: $att, run_started_at: $started,
      html_url: "https://github.com/\($repo)/actions/runs/\($id)"};
    {workflow_runs: [
      run(10; "Lint"; ".github/workflows/lint.yml"; "completed"; "failure"),
      run(11; "Lint"; ".github/workflows/lint.yml"; "completed"; $lint),
      run(20; "Test Apps"; ".github/workflows/test-apps.yml"; $ts; $test),
      run(30; "Notify docs"; ".github/workflows/docs-dispatch.yml"; "completed"; "failure")]}')"
  put "repos/$REPO/actions/runs/20/jobs?per_page=100" "$(jq -n --arg repo "$REPO" \
    '{jobs: [{name: "gate", conclusion: "success", html_url: "u1"},
             {name: "test (matrix)", conclusion: "failure", html_url: "https://github.com/\($repo)/actions/runs/20/job/7"}]}')"
  put "repos/$REPO/actions/runs/11/jobs?per_page=100" '{"jobs":[{"name":"lint","conclusion":"failure","html_url":"https://x/lintjob"}]}'
  put "repos/$REPO/issues?state=open&labels=update-failed&per_page=100" "$ISSUES"
  put "repos/$REPO/commits/main" "$(jq -n --arg d "$MAIN_DATE" '{commit: {committer: {date: $d}}}')"
  put "repos/$REPO/actions/runs/20" "$(jq -n --argjson att "$ATTEMPT" '{id: 20, status: "completed", run_attempt: $att}')"
  put "repos/$REPO/actions/runs/11" "$(jq -n --argjson att "$ATTEMPT" '{id: 11, status: "completed", run_attempt: $att}')"
}

PASS=0 FAILN=0
ok() { PASS=$((PASS + 1)); echo "ok   $1"; }
bad() { FAILN=$((FAILN + 1)); echo "FAIL $1"; [ -z "${2:-}" ] || echo "     $2"; }
expect() { # description jq-filter (on $OUT)
  if jq -e "$2" <<<"$OUT" >/dev/null 2>&1; then ok "$1"; else bad "$1" "$(jq -c '{action, issue, reason, update_type, ci}' <<<"$OUT" 2>/dev/null || echo "$OUT")"; fi
}
logged() { # description grep-pattern
  if grep -qE -- "$2" "$GH_LOG"; then ok "$1"; else bad "$1" "log: $(tr '\n' '|' < "$GH_LOG")"; fi
}
not_logged() {
  if grep -qE -- "$2" "$GH_LOG"; then bad "$1" "log: $(tr '\n' '|' < "$GH_LOG")"; else ok "$1"; fi
}
decide() { OUT=$(RUN_ID=900 bash "$SCRIPT" decide 2>/dev/null); }
act() { DECISION=$OUT bash "$SCRIPT" "$1" >/dev/null 2>&1; }

echo "# classification"
while read -r from to docker want; do
  got=$(bash "$SCRIPT" classify "$from" "$to" "$docker")
  [ "$got" = "$want" ] && ok "classify $from -> $to ($docker) = $want" || bad "classify $from -> $to ($docker) = $want" "got $got"
done <<'EOF'
v1.164.1 v1.164.2 docker patch
v0.9.5-omnibus v0.10.0-omnibus docker minor
3.15.2-alpine3.24 3.15.3-alpine3.25 docker patch
17 18 docker major
26.2 27.0 none major
3.15.2-alpine 3.15.2-alpine docker digest
1830542 c098726 docker digest
1830542 c098726 none unknown
3.15.2-alpine 3.15.2-bookworm docker unknown
2.0 1.9 none unknown
latest stable docker unknown
0.30.0 0.31.0 none minor
version-6.7.15 version-6.7.17 docker patch
version-6.7.17 version-6.8.0 docker minor
v1.2.0 1.3.0 docker minor
version-6.7.15 release-6.7.17 docker unknown
EOF
for v in 3.16.0a1-alpine 3.16.0a1-alpine3.24 1.0.0-rc.1 18beta1 1.28rc1-alpine 1.0.0-dev v2.0.0-alpha.1 v1.2.4-0.20240101123456-abcdef123456; do
  bash "$SCRIPT" prerelease "$v" && ok "pre-release: $v" || bad "pre-release: $v"
done
for v in 3.15.2-alpine3.24 v0.10.0-omnibus 1.2.3-src v1.164.2 2024.10.1 latest-devel 1.27-alpine; do
  bash "$SCRIPT" prerelease "$v" && bad "stable: $v" || ok "stable: $v"
done

echo "# patch, green -> merge (squash, --match-head-commit), issue closed if one exists"
defaults
ISSUES='[{"number":77,"title":"Update failed: matrix: element-hq/synapse v1.164.1 → v1.164.2"},{"number":78,"title":"other"}]'
setup; decide
expect "action merge" '.action == "merge" and .update_type == "patch" and .ci == "green" and .issue == "close" and .app == "matrix"'
act pr
logged "merged with --match-head-commit" "^gh pr merge 4 -R $REPO --squash --match-head-commit $SHA$"
logged "branch deleted" "DELETE repos/$REPO/git/refs/heads/dependabot/docker_compose/matrix"
act issue
logged "issue 77 closed" "PATCH repos/$REPO/issues/77 -f state=closed"
not_logged "issue 78 untouched" "issues/78"
for wf in lint test-apps docs-dispatch stale waiting other-branch; do for st in queued in_progress waiting pending requested; do
  put "repos/$REPO/actions/workflows/$wf.yml/runs?branch=main&status=$st&per_page=10" '{"total_count":0,"workflow_runs":[]}'
done; done
run_listed() { # id status head_branch
  printf '{"total_count":1,"workflow_runs":[{"id":%s,"status":"%s","head_branch":"%s"}]}' "$1" "$2" "$3"
}
# A count with no run behind it (the status-filtered list's total_count is
# not the run's state: core #132 was skipped with no run on main).
put "repos/$REPO/actions/workflows/test-apps.yml/runs?branch=main&status=queued&per_page=10" '{"total_count":1,"workflow_runs":[]}'
put "repos/$REPO/actions/workflows/docs-dispatch.yml/runs?branch=main&status=in_progress&per_page=10" "$(run_listed 500 in_progress main)"
put "repos/$REPO/actions/runs/500" '{"id":500,"status":"in_progress","head_branch":"main"}'
# Listed as running, completed when read itself: not busy.
put "repos/$REPO/actions/workflows/stale.yml/runs?branch=main&status=in_progress&per_page=10" "$(run_listed 501 in_progress main)"
put "repos/$REPO/actions/runs/501" '{"id":501,"status":"completed","head_branch":"main"}'
# Waiting for its concurrency group: a dispatch would cancel it too.
put "repos/$REPO/actions/workflows/waiting.yml/runs?branch=main&status=pending&per_page=10" "$(run_listed 502 pending main)"
put "repos/$REPO/actions/runs/502" '{"id":502,"status":"pending","head_branch":"main"}'
# Another branch's run in the answer: not main's.
put "repos/$REPO/actions/workflows/other-branch.yml/runs?branch=main&status=in_progress&per_page=10" "$(run_listed 503 in_progress feature)"
put "repos/$REPO/actions/runs/503" '{"id":503,"status":"in_progress","head_branch":"feature"}'
# Listed on main, its own read fails: counts (it may be running).
for st in queued in_progress waiting pending requested; do
  put "repos/$REPO/actions/workflows/unreadable.yml/runs?branch=main&status=$st&per_page=10" '{"total_count":0,"workflow_runs":[]}'
done
put "repos/$REPO/actions/workflows/unreadable.yml/runs?branch=main&status=queued&per_page=10" "$(run_listed 504 queued main)"
DOUT=$(POST_MERGE_WORKFLOWS=$'lint.yml\ntest-apps.yml apps={apps}\ndocs-dispatch.yml\nstale.yml\nwaiting.yml\nother-branch.yml\nunreadable.yml' DECISION=$OUT bash "$SCRIPT" dispatch 2>/dev/null)
not_logged "unreadable: a listed run that can't be read: not dispatched" "^gh workflow run unreadable.yml"
logged "dispatched lint on main" "^gh workflow run lint.yml -R $REPO --ref main$"
logged "dispatched test-apps apps=matrix (a count without a run is not busy)" "^gh workflow run test-apps.yml -R $REPO --ref main -f apps=matrix$"
not_logged "docs-dispatch running on main: not dispatched (would cancel it)" "^gh workflow run docs-dispatch.yml"
grep -q "Skipped docs-dispatch.yml: run 500 is in_progress on main" <<<"$DOUT" && ok "the skip names the run" || bad "the skip names the run" "$DOUT"
logged "stale: listed running, completed when read: dispatched" "^gh workflow run stale.yml -R $REPO --ref main$"
not_logged "waiting: a pending run on main: not dispatched" "^gh workflow run waiting.yml"
logged "other-branch: another branch's run: dispatched" "^gh workflow run other-branch.yml -R $REPO --ref main$"

echo "# minor, green -> merge"
defaults
MSG='templates: bump analogj/scrutiny in /scrutiny

Bumps [analogj/scrutiny](https://github.com/AnalogJ/scrutiny) from v0.9.5-omnibus to v0.10.0-omnibus.

---
updated-dependencies:
- dependency-name: analogj/scrutiny
  dependency-version: v0.10.0-omnibus
  dependency-type: direct:production
...'
FILES='["scrutiny/compose.yml"]'
setup; decide
expect "action merge (minor)" '.action == "merge" and .update_type == "minor"'

echo "# digest-only refresh, green -> merge"
defaults
MSG='templates: bump postgres in /gitea

Bumps postgres from `1830542` to `c098726`.

---
updated-dependencies:
- dependency-name: postgres
  dependency-version: 18.1-alpine
  dependency-type: direct:production
...'
setup; decide
expect "action merge (digest)" '.action == "merge" and .update_type == "digest"'

echo "# grouped patch (core-style message, metadata update-type) -> merge; tests dir -> dispatch all apps"
defaults
BRANCH=dependabot/docker/enroll/enroll-images-0123456789
FILES='["enroll/Dockerfile","tests/x"]'
MSG='build(deps): bump the enroll-images group

Bumps the enroll-images group with 2 updates in the /enroll directory: golang and alpine.

Updates `golang` from 1.27.3-alpine3.24 to 1.27.4-alpine3.24

Updates `alpine` from 3.24.3 to 3.24.4

---
updated-dependencies:
- dependency-name: golang
  dependency-version: 1.27.4-alpine3.24
  dependency-type: direct:production
  update-type: version-update:semver-patch
  dependency-group: enroll-images
- dependency-name: alpine
  dependency-version: 3.24.4
  dependency-type: direct:production
  update-type: version-update:semver-patch
  dependency-group: enroll-images
...'
setup; decide
expect "grouped: merge, 2 deps, app list" '.action == "merge" and .update_type == "patch" and (.deps|length) == 2 and .app == "enroll,tests"'
POST_MERGE_WORKFLOWS='test-apps.yml apps={apps}' DECISION=$OUT bash "$SCRIPT" dispatch >/dev/null
logged "non-app dir: dispatch without apps (= all)" "^gh workflow run test-apps.yml -R $REPO --ref main$"

echo "# metadata says major although the prose looks minor -> major wins"
defaults
MSG=${MSG/  dependency-type: direct:production/  dependency-type: direct:production
  update-type: version-update:semver-major}
setup; decide
expect "max(metadata, derived) = major" '.action == "major" and .update_type == "major"'

echo "# MANUAL_MINOR_DEPS: a listed dependency's minors wait for a human (left open like a major); its patches and other dependencies' minors still merge"
defaults
MSG='templates: bump adguard/adguardhome from v1.0.0 to v1.1.0 in /adguard

Bumps adguard/adguardhome from v1.0.0 to v1.1.0.

---
updated-dependencies:
- dependency-name: adguard/adguardhome
  dependency-version: v1.1.0
  dependency-type: direct:production
...'
FILES='["adguard/compose.yml"]'
setup
OUT=$(MANUAL_MINOR_DEPS="foo/bar adguard/adguardhome" RUN_ID=900 bash "$SCRIPT" decide 2>/dev/null)
expect "listed minor: held, not merged" '.action == "major" and .update_type == "minor" and (.reason | test("manual merge"))'
OUT=$(RUN_ID=900 bash "$SCRIPT" decide 2>/dev/null)
expect "unlisted (no MANUAL_MINOR_DEPS): the same minor merges" '.action == "merge"'
MSG=${MSG//v1.1.0/v1.0.1}
setup
OUT=$(MANUAL_MINOR_DEPS="adguard/adguardhome" RUN_ID=900 bash "$SCRIPT" decide 2>/dev/null)
expect "listed patch: merges" '.action == "merge" and .update_type == "patch"'
defaults; setup
OUT=$(MANUAL_MINOR_DEPS="adguard/adguardhome" RUN_ID=900 bash "$SCRIPT" decide 2>/dev/null)
expect "another dependency's update: merges" '.action == "merge"'

echo "# major -> label major-update + comment, never merged; red major also gets an issue"
defaults
MSG='templates: bump postgres from 17.6 to 18.1 in /gitea

Bumps postgres from 17.6 to 18.1.

---
updated-dependencies:
- dependency-name: postgres
  dependency-version: "18.1"
  dependency-type: direct:production
  update-type: version-update:semver-major
...'
FILES='["gitea/compose.yml"]'
setup; decide
expect "action major, no issue" '.action == "major" and .issue == "none" and .update_type == "major"'
act pr
logged "label added" "POST repos/$REPO/issues/4/labels -f labels\\[\\]=major-update"
logged "comment posted" "POST repos/$REPO/issues/4/comments"
not_logged "not merged" "pr merge"
LABELS='["major-update"]'; setup; decide; : > "$GH_LOG"; act pr
not_logged "already labelled: no second comment" "comments"
TEST=failure; setup; decide
expect "red major: label + issue" '.action == "major" and .issue == "open"'

echo "# AUTOMERGE_MAJORS=true: a green major merges, a red one reports, MANUAL_MAJOR_DEPS still holds"
LABELS='[]'; TEST=success; setup
OUT=$(AUTOMERGE_MAJORS=true RUN_ID=900 bash "$SCRIPT" decide 2>/dev/null)
expect "green major merges" '.action == "merge" and .update_type == "major" and .issue == "close"'
TEST=failure; setup
OUT=$(AUTOMERGE_MAJORS=true RUN_ID=900 bash "$SCRIPT" decide 2>/dev/null)
expect "red major: report + issue" '.action == "report" and .issue == "open"'
TEST=success; setup
OUT=$(AUTOMERGE_MAJORS=true MANUAL_MAJOR_DEPS=postgres RUN_ID=900 bash "$SCRIPT" decide 2>/dev/null)
expect "MANUAL_MAJOR_DEPS: held" '.action == "major" and (.reason | test("manual merge"))'

echo "# unknown update type -> treated as major"
defaults
MSG='templates: bump foo in /x

Updates the requirements on [foo](https://x) to permit the latest version.

---
updated-dependencies:
- dependency-name: foo
  dependency-version: 2.0.0
...'
setup; decide
expect "unknown -> major" '.action == "major" and .update_type == "unknown"'

echo "# pre-release -> closed with a comment, whatever CI says"
defaults
BRANCH=dependabot/docker_compose/jellyfin/python-3.16.0a1-alpine NUM=2
MSG='templates: bump python in /jellyfin

Bumps python from 3.15.2-alpine to 3.16.0a1-alpine.

---
updated-dependencies:
- dependency-name: python
  dependency-version: 3.16.0a1-alpine
  dependency-type: direct:production
  update-type: version-update:semver-minor
...'
FILES='["jellyfin/compose.yml"]'
setup; decide
expect "action prerelease" '.action == "prerelease" and .issue == "none"'
act pr
logged "comment" "POST repos/$REPO/issues/2/comments"
logged "closed" "PATCH repos/$REPO/pulls/2 -f state=closed"
not_logged "not merged" "pr merge"

echo "# pre-release -> pre-release (already pinned to a pseudo-version): left to a human"
defaults
BRANCH=dependabot/go_modules/go-0123456789
MSG='build(deps): bump the go group

Updates `github.com/vjeantet/ldapserver` from 1.0.2-0.20260725103726-663e6b9910fb to 1.0.2-0.20261001000000-0123456789ab

---
updated-dependencies:
- dependency-name: github.com/vjeantet/ldapserver
  dependency-version: 1.0.2-0.20261001000000-0123456789ab
  dependency-type: direct:production
  dependency-group: go
...'
FILES='["go.mod","go.sum"]'
setup; decide
expect "pseudo -> pseudo: major (not closed)" '.action == "major" and .update_type == "unknown" and .app == "(root)"'

echo "# red on the first attempt -> failed jobs re-run once, no issue yet"
defaults
ATTEMPT=1 TEST=failure; setup; decide
expect "action rerun (failed), no issue" '.action == "rerun" and .issue == "none" and .rerun.mode == "failed" and (.rerun.runs | map(.id)) == [20]'
act issue
not_logged "no issue opened" "POST repos/$REPO/issues "
: > "$GH_LOG"; act rerun
logged "failed jobs re-run" "POST repos/$REPO/actions/runs/20/rerun-failed-jobs"
echo "# the run was re-run by someone else meanwhile (core's flake re-run) -> left alone"
ATTEMPT=1 TEST=failure; setup; decide
put "repos/$REPO/actions/runs/20" '{"id":20,"status":"queued","run_attempt":2}'
: > "$GH_LOG"; act rerun
not_logged "not re-run twice" "actions/runs/20/rerun"
put "repos/$REPO/actions/runs/20" '{"id":20,"status":"completed","run_attempt":2}'
: > "$GH_LOG"; act rerun
not_logged "a later attempt: not re-run" "actions/runs/20/rerun"
echo "# lint and test both red on attempt 1 -> both re-run"
ATTEMPT=1 TEST=failure LINT=failure; setup; decide
expect "both runs" '(.rerun.runs | map(.id) | sort) == [11, 20]'
echo "# rerun refuses other decisions"
DECISION='{"action":"merge","pr":4,"sha":"x","issue":"none"}' bash "$SCRIPT" rerun >/dev/null 2>&1 && bad "rerun refuses a merge" || ok "rerun refuses a merge"

echo "# RETEST_ON_MAIN: red again, main moved after the last attempt started -> whole run re-run; else report"
defaults
TEST=failure MAIN_DATE=2026-12-02T00:00:00Z; setup
OUT=$(RETEST_ON_MAIN=true RUN_ID=900 bash "$SCRIPT" decide 2>/dev/null)
expect "retest: rerun all, no issue" '.action == "rerun" and .rerun.mode == "all" and .issue == "none"'
: > "$GH_LOG"; act rerun
logged "whole run re-run" "POST repos/$REPO/actions/runs/20/rerun$"
TEST=failure MAIN_DATE=2026-11-30T00:00:00Z; setup
OUT=$(RETEST_ON_MAIN=true RUN_ID=900 bash "$SCRIPT" decide 2>/dev/null)
expect "main older than the attempt: report" '.action == "report" and .issue == "open"'
TEST=failure ATTEMPT=6 MAIN_DATE=2026-12-02T00:00:00Z; setup
OUT=$(RETEST_ON_MAIN=true RUN_ID=900 bash "$SCRIPT" decide 2>/dev/null)
expect "RETEST_MAX_ATTEMPTS reached: report" '.action == "report"'
TEST=failure MAIN_DATE=2026-12-02T00:00:00Z; setup; decide
expect "without RETEST_ON_MAIN: report" '.action == "report"'

echo "# redecide: one dispatch per open Dependabot PR"
defaults; setup
put "repos/$REPO/pulls?state=open&per_page=100" '[{"number":4,"user":{"login":"dependabot[bot]"},"head":{"ref":"dependabot/pip/x"}},{"number":5,"user":{"login":"someone"},"head":{"ref":"dependabot/pip/y"}},{"number":6,"user":{"login":"dependabot[bot]"},"head":{"ref":"feature"}},{"number":7,"user":{"login":"dependabot[bot]"},"head":{"ref":"dependabot/docker/z"}}]'
: > "$GH_LOG"; bash "$SCRIPT" redecide >/dev/null 2>&1 || bad "redecide ran"
logged "PR 4 re-decided" "^gh workflow run dependabot-automerge.yml -R $REPO --ref main -f pr=4 -f dry_run=false$"
logged "PR 7 re-decided" "-f pr=7 "
not_logged "not a human PR" "-f pr=5 "
not_logged "not a non-dependabot branch" "-f pr=6 "

echo "# red patch -> PR left open, update-failed issue opened, then updated, then left alone"
defaults
TEST=failure
setup; decide
expect "action report, issue open" '.action == "report" and .issue == "open" and .ci == "red" and (.failures|length) == 1 and .failures[0].jobs[0].name == "test (matrix)"'
act issue
logged "issue created with label + title" "POST repos/$REPO/issues -f title=Update failed: matrix: element-hq/synapse v1.164.1 → v1.164.2 -f labels\\[\\]=update-failed"
logged "body has failing job + run link" "job .test \\(matrix\\).: https://github.com/$REPO/actions/runs/20/job/7"
not_logged "PR not merged" "pr merge"
ISSUES='[{"number":55,"title":"Update failed: matrix: element-hq/synapse v1.164.1 → v1.164.2"}]'
setup; decide
put "repos/$REPO/issues/55" '{"body":"old run https://github.com/porelli/portcullis-templates/actions/runs/19"}'
put "repos/$REPO/issues/55/comments?per_page=100" '[]'
act issue
logged "existing issue: comment" "POST repos/$REPO/issues/55/comments"
not_logged "existing issue: no new issue" "POST repos/$REPO/issues -f title"
put "repos/$REPO/issues/55/comments?per_page=100" '[{"body":"Still failing: https://github.com/porelli/portcullis-templates/actions/runs/20"}]'
: > "$GH_LOG"; act issue
not_logged "same run already reported: no comment" "POST"
LINT=failure; setup; decide
expect "both red: two failures" '(.failures|length) == 2'

echo "# pending -> nothing yet"
defaults
TEST_STATUS=in_progress
setup; decide
expect "action none (waiting)" '.action == "none" and .issue == "none" and .ci == "pending"'
defaults; TEST=cancelled; setup; decide
expect "cancelled = waiting" '.action == "none" and .ci == "pending"'

echo "# green, but the merge fails -> one re-attempt for \"Base branch was modified\" only, else fail with the manual command"
export MERGE_RETRY_DELAY=0
HINT="gh workflow run dependabot-automerge.yml -f pr=4 -f dry_run=false"
BASE_MOD="GraphQL: Base branch was modified. Review and try the merge again. (mergePullRequest)"
merges() { grep -c '^gh pr merge 4 -R .* --squash --match-head-commit '"$SHA"'$' "$GH_LOG" || true; }
merge_case() { # description attempts-expected error-1 [error-2]
  defaults; setup; decide
  printf '%s\n' "$3" > "$FIX/merge.err.1"
  [ -z "${4:-}" ] || printf '%s\n' "$4" > "$FIX/merge.err.2"
  ERR=$(DECISION=$OUT bash "$SCRIPT" pr 2>&1 >/dev/null) && RC=0 || RC=$?
  [ "$(merges)" = "$2" ] && ok "$1: $2 merge attempt(s), same SHA" || bad "$1: $2 merge attempt(s), same SHA" "$(tr '\n' '|' < "$GH_LOG")"
  not_logged "$1: no comment (no @dependabot rebase)" "comments|@dependabot"
}
merge_fails() { # description expected-cause gh-error
  [ "$RC" -ne 0 ] && ok "$1: run fails" || bad "$1: run fails" "exit $RC"
  grep -qF "::error::PR #4 not merged at $SHA: $2" <<<"$ERR" && ok "$1: cause in the error" || bad "$1: cause in the error" "$ERR"
  grep -qF "No further automatic retry" <<<"$ERR" && grep -qF "$HINT" <<<"$ERR" \
    && ok "$1: manual retry command" || bad "$1: manual retry command" "$ERR"
  grep -qF "$3" <<<"$ERR" && ok "$1: gh output kept" || bad "$1: gh output kept" "$ERR"
  not_logged "$1: branch kept" "DELETE"
}
merge_case "base modified, then merged" 2 "$BASE_MOD"
[ "$RC" -eq 0 ] && ok "base modified, then merged: run succeeds" || bad "base modified, then merged: run succeeds" "$ERR"
grep -qF "one re-attempt in 0s at $SHA" <<<"$ERR" && ok "base modified, then merged: re-attempt logged" || bad "base modified, then merged: re-attempt logged" "$ERR"
logged "base modified, then merged: branch deleted" "DELETE repos/$REPO/git/refs/heads/dependabot/docker_compose/matrix"
merge_case "base modified twice" 2 "$BASE_MOD" "$BASE_MOD"
merge_fails "base modified twice" "the base branch moved during the merge" "$BASE_MOD"
merge_case "base modified, then 502" 2 "$BASE_MOD" "HTTP 502: Bad Gateway (https://api.github.com/graphql)"
merge_fails "base modified, then 502" "GitHub returned a server error" "HTTP 502"
merge_case "502" 1 'non-200 OK status code: 502 Bad Gateway body: "<html><head><title>502 Bad Gateway</title></head></html>"'
merge_fails "502" "GitHub returned a server error" "502 Bad Gateway"
merge_case "HTTP 503" 1 "HTTP 503: Service Unavailable (https://api.github.com/graphql)"
merge_fails "HTTP 503" "GitHub returned a server error" "HTTP 503"
merge_case "other failure" 1 "GraphQL: Pull request is not mergeable (mergePullRequest)"
merge_fails "other failure" "gh pr merge failed" "Pull request is not mergeable"
defaults; setup; decide
SUM=$WORK/summary; : > "$SUM"; printf 'HTTP 502\n' > "$FIX/merge.err.1"
GITHUB_STEP_SUMMARY=$SUM DECISION=$OUT bash "$SCRIPT" pr >/dev/null 2>&1 || true
grep -qF "$HINT" "$SUM" && ok "step summary has the manual command" || bad "step summary has the manual command" "$(cat "$SUM")"

echo "# refusals"
defaults; AUTHOR=someone; setup; decide
expect "wrong PR author" '.action == "refuse" and (.reason|test("opened by someone"))'
defaults; RUN_REPO=evil/fork; setup; decide
expect "fork run" '.action == "refuse" and (.reason|test("fork"))'
defaults; HEAD_REPO=evil/fork; setup; decide
expect "fork PR head" '.action == "refuse" and (.reason|test("fork"))'
defaults; PR_SHA=$OTHER_SHA; setup; decide
expect "SHA mismatch (PR head moved)" '.action == "refuse" and (.reason|test("stale"))'
defaults; COMMITS=2; setup; decide
expect "extra commits" '.action == "refuse" and (.reason|test("2 commits"))'
defaults; COMMIT_AUTHOR=mallory; setup; decide
expect "head commit not Dependabot's" '.action == "refuse" and (.reason|test("author mallory"))'
defaults; COMMITTER=mallory COMMITTER_EMAIL="49699333+dependabot[bot]@users.noreply.github.com"; setup; decide
expect "forged author (dependabot[bot]) with own verified signature, not web-flow" '.action == "refuse" and (.reason|test("committer mallory"))'
defaults; COMMITTER_EMAIL=mallory@example.com; setup; decide
expect "non-GitHub committer email" '.action == "refuse" and (.reason|test("committer email"))'
defaults; VERIFIED=false REASON=unsigned; setup; decide
expect "unsigned head commit" '.action == "refuse" and (.reason|test("signature"))'
defaults; REASON=bad_email; setup; decide
expect "verified but reason not valid" '.action == "refuse" and (.reason|test("signature"))'
defaults; EXTRA_COMMIT=true; setup; decide
expect "extra human commit in the list (PR count still 1)" '.action == "refuse" and (.reason|test("2 commits listed"))'
defaults; PUSHER=mallory; setup; decide
expect "human force-push in the timeline" '.action == "refuse" and (.reason|test("head_ref_force_pushed by mallory"))'
defaults; TIMELINE_AUTHOR=mallory@example.com; setup; decide
expect "timeline commit not Dependabot's" '.action == "refuse" and (.reason|test("commit .* by mallory"))'
defaults; NO_TIMELINE=true; setup; decide
expect "timeline unreadable: fail closed" '.action == "refuse" and (.reason|test("unreadable"))'
defaults; RUN_EVENT=push; setup; decide
expect "push run" '.action == "refuse" and (.reason|test("push run"))'
defaults; BRANCH=feature/x; setup; decide
expect "not a dependabot/ branch" '.action == "refuse"'
defaults; AUTHOR=someone; setup
OUT=$(PR=4 bash "$SCRIPT" decide 2>/dev/null)
expect "dispatch mode (PR=4) checks too" '.action == "refuse"'
defaults; setup
OUT=$(PR=4 bash "$SCRIPT" decide 2>/dev/null)
expect "dispatch mode (PR=4) merges a green patch" '.action == "merge"'
DECISION='{"action":"major","pr":4,"sha":"x","issue":"none"}' bash "$SCRIPT" dispatch >/dev/null 2>&1 && bad "dispatch refuses without a merge" || ok "dispatch refuses without a merge"
DECISION='{"action":"report","pr":4,"sha":"x"}' bash "$SCRIPT" pr >/dev/null 2>&1 && bad "pr refuses action report" || ok "pr refuses action report"

echo "# sweep: close update-failed issues whose PR was merged by anyone or closed"
rm -rf "$FIX"; mkdir -p "$FIX"; : > "$GH_LOG"
issue_json() { # number pr author [extra body]
  jq -n --argjson n "$1" --arg p "$2" --arg a "$3" '{number: $n, user: {login: $a}, labels: [{name: "update-failed"}],
    body: "A Dependabot update failed CI.\n\n- App: `matrix`\n- Update: a → b (patch)\n- PR: #\($p) (templates: bump x), head `abc`\n- Failed: **Test Apps** — https://x"}'
}
put "repos/$REPO/issues?state=open&labels=update-failed&per_page=100" "$(jq -s '. + [{number: 66, user: {login: "github-actions[bot]"}, pull_request: {url: "x"}, body: "- PR: #5 (x)"},
  {number: 67, user: {login: "github-actions[bot]"}, body: "no pr line here"}]' \
  <(issue_json 61 5 'github-actions[bot]') <(issue_json 62 6 'github-actions[bot]') <(issue_json 63 7 'github-actions[bot]') \
  <(issue_json 64 8 'github-actions[bot]') <(issue_json 65 5 mallory))"
put "repos/$REPO/pulls/5" '{"number":5,"state":"closed","merged_at":"2026-12-13T10:00:00Z","merge_commit_sha":"cafe"}'
put "repos/$REPO/pulls/6" '{"number":6,"state":"closed","merged_at":null,"merge_commit_sha":"dead"}'
put "repos/$REPO/pulls/7" '{"number":7,"state":"open","merged_at":null}'
# pulls/8 has no fixture: unreadable
OUT=$(bash "$SCRIPT" sweep 2>&1) && ok "sweep exits 0" || bad "sweep exits 0" "$OUT"
logged "merged PR: issue 61 commented" "POST repos/$REPO/issues/61/comments -f body=Fixed: #5 was merged \\(cafe\\)"
logged "merged PR: issue 61 closed completed" "PATCH repos/$REPO/issues/61 -f state=closed -f state_reason=completed"
logged "closed PR: issue 62 closed not_planned" "PATCH repos/$REPO/issues/62 -f state=closed -f state_reason=not_planned"
not_logged "open PR: issue 63 untouched" "-X (POST|PATCH) repos/$REPO/issues/63"
not_logged "unreadable PR: issue 64 untouched" "-X (POST|PATCH) repos/$REPO/issues/64"
not_logged "issue not opened by the workflow: 65 untouched" "issues/65"
not_logged "a PR in the issue list: 66 untouched" "issues/66"
not_logged "no PR line: 67 untouched" "issues/67"
rm -rf "$FIX"; mkdir -p "$FIX"; : > "$GH_LOG"
put "repos/$REPO/issues?state=open&labels=update-failed&per_page=100" '[]'
OUT=$(bash "$SCRIPT" sweep 2>&1) && [ "$OUT" = "No open update-failed issue" ] && ok "sweep with no issue" || bad "sweep with no issue" "$OUT"
rm -rf "$FIX"; mkdir -p "$FIX"; : > "$GH_LOG"
bash "$SCRIPT" sweep >/dev/null 2>&1 && bad "sweep fails when the issue list is unreadable" || ok "sweep fails when the issue list is unreadable"

echo
echo "$PASS passed, $FAILN failed"
[ "$FAILN" -eq 0 ]
