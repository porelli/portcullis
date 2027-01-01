#!/usr/bin/env bash
# Tests for .github/ci/flake-rerun.sh with a fake gh / curl (no network),
# and for .github/ci/port443-precheck.sh with a fake sudo ss, whose real
# output (as a job log) goes through flake-rerun.sh.
# Run: bash tests/test_flake_rerun.sh
set -euo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT=$HERE/.github/ci/flake-rerun.sh
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export FIX=$WORK/fix GH_LOG=$WORK/gh.log
export REPO=porelli/portcullis GH_TOKEN=tok-secret-1 GITHUB_API_URL=https://api.example
unset GITHUB_STEP_SUMMARY RUN_ATTEMPT DRY_RUN || true

mkdir -p "$WORK/bin"
# gh api … jobs: prints $FIX/jobs (id<TAB>name lines, the --jq result);
# gh run rerun: logged.
cat > "$WORK/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $*" >> "$GH_LOG"
case "$1" in
  api) cat "$FIX/jobs" ;;
esac
EOF
# curl: writes $FIX/log.<job id> to -o's file; a missing one fails (exit 22).
# The token header must come from a file descriptor, never argv.
cat > "$WORK/bin/curl" <<'EOF'
#!/usr/bin/env bash
out= url= hdr=
while [ $# -gt 0 ]; do
  case $1 in
    -o) out=$2; shift 2 ;;
    -H) hdr=$2; shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
echo "curl $url hdr=$hdr" >> "$GH_LOG"
case "$hdr" in @/dev/fd/*|@/proc/*) grep -q '^Authorization: Bearer tok-secret-1$' "${hdr#@}" || exit 9 ;; *) exit 9 ;; esac
id=${url##*/jobs/}; id=${id%/logs}
[ -f "$FIX/log.$id" ] || exit 22
cp "$FIX/log.$id" "$out"
EOF
# sudo ss …: prints $SS_OUT (the listeners), exit $SS_RC; logged.
cat > "$WORK/bin/sudo" <<'EOF'
#!/usr/bin/env bash
echo "sudo $*" >> "$GH_LOG"
[ "$1" = ss ] || exit 97
cat "$SS_OUT"
exit "${SS_RC:-0}"
EOF
chmod +x "$WORK/bin/gh" "$WORK/bin/curl" "$WORK/bin/sudo"
export PATH="$WORK/bin:$PATH"

pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; }
run() { rm -rf "$FIX" "$GH_LOG"; mkdir -p "$FIX"; : > "$GH_LOG"; }
reran() { grep -q '^gh run rerun 4242 -R porelli/portcullis --failed$' "$GH_LOG"; }

BIND='2026-12-13T01:37:59.2914058Z Error response from daemon: failed to set up container networking: driver failed programming external connectivity on endpoint portcullis-traefik-1 (74a5): failed to bind host port for 0.0.0.0:443:172.18.0.10:443/tcp: address already in use'
PODBIND='Error: rootlessport listen tcp 0.0.0.0:443: bind: address already in use'
HOLDER='2026-12-13T01:37:59.3744526Z LISTEN 0      4096   127.0.0.2:443 0.0.0.0:* users:(("outbound-proxy",pid=2123,fd=4))'
OTHER='LISTEN 0 4096 127.0.0.1:443 0.0.0.0:* users:(("nginx",pid=99,fd=4))'

# 1. every failed job has both lines → re-run once
run; printf '11\te2e\n12\te2e-settings\n' > "$FIX/jobs"
printf '%s\n%s\n' "$BIND" "$HOLDER" > "$FIX/log.11"
printf 'x\n%s\nmore\n%s\n' "$PODBIND" "$HOLDER" > "$FIX/log.12"
out=$(RUN_ID=4242 bash "$SCRIPT")
if reran && grep -q 'e2e e2e-settings' <<<"$out"; then ok "both flaky → re-run"; else bad "both flaky → re-run: $out"; fi
grep -q 'tok-secret-1' "$GH_LOG" && bad "token on argv" || ok "token never on argv"

# 2. one job failed for something else → nothing re-run
run; printf '11\te2e\n13\tunit-tests\n' > "$FIX/jobs"
printf '%s\n%s\n' "$BIND" "$HOLDER" > "$FIX/log.11"
printf 'FAIL: a real test\n' > "$FIX/log.13"
out=$(RUN_ID=4242 bash "$SCRIPT")
if ! reran && grep -q 'not re-run.*unit-tests' <<<"$out"; then ok "real failure → no re-run"; else bad "real failure: $out"; fi

# 3. bind error but another holder (or none named) → no re-run
run; printf '11\te2e\n' > "$FIX/jobs"
printf '%s\n%s\n' "$BIND" "$OTHER" > "$FIX/log.11"
out=$(RUN_ID=4242 bash "$SCRIPT")
if ! reran; then ok "other holder → no re-run"; else bad "other holder re-ran"; fi

# 4. holder named but the bind error is another port → no re-run
run; printf '11\te2e\n' > "$FIX/jobs"
printf '%s\n%s\n' "${BIND//0.0.0.0:443/0.0.0.0:8443}" "$HOLDER" > "$FIX/log.11"
out=$(RUN_ID=4242 bash "$SCRIPT")
if ! reran; then ok "other port → no re-run"; else bad "other port re-ran"; fi

# 5. log unreadable → no re-run
run; printf '11\te2e\n' > "$FIX/jobs"
out=$(RUN_ID=4242 bash "$SCRIPT")
if ! reran && grep -q 'log unreadable' <<<"$out"; then ok "unreadable log → no re-run"; else bad "unreadable log: $out"; fi

# 6. attempt 2 → never again (no API call at all)
run; printf '11\te2e\n' > "$FIX/jobs"
printf '%s\n%s\n' "$BIND" "$HOLDER" > "$FIX/log.11"
out=$(RUN_ID=4242 RUN_ATTEMPT=2 bash "$SCRIPT")
if [ ! -s "$GH_LOG" ]; then ok "attempt 2 → nothing"; else bad "attempt 2 called: $(cat "$GH_LOG")"; fi

# 7. no failed job → nothing; dry run → decision only
run; : > "$FIX/jobs"
out=$(RUN_ID=4242 bash "$SCRIPT")
if ! reran && grep -q 'no failed job' <<<"$out"; then ok "no failure → nothing"; else bad "no failure: $out"; fi
run; printf '11\te2e\n' > "$FIX/jobs"
printf '%s\n%s\n' "$BIND" "$HOLDER" > "$FIX/log.11"
out=$(RUN_ID=4242 DRY_RUN=true bash "$SCRIPT")
if ! reran && grep -q 'Dry run' <<<"$out"; then ok "dry run → no re-run"; else bad "dry run: $out"; fi

# 8. a bad run id is refused before any call
run
if ! RUN_ID='1;x' bash "$SCRIPT" >/dev/null 2>&1 && [ ! -s "$GH_LOG" ]; then ok "bad RUN_ID refused"; else bad "bad RUN_ID"; fi

# ── port443-precheck.sh (the jobs' step right after checkout) ──
PRE=$HERE/.github/ci/port443-precheck.sh
export SS_OUT=$WORK/ss
SS_HOLDER='LISTEN 0      4096   127.0.0.2:443 0.0.0.0:* users:(("outbound-proxy",pid=2123,fd=4))'
SS_OURS='LISTEN 0      4096   0.0.0.0:443 0.0.0.0:* users:(("docker-proxy",pid=4711,fd=7))'
# precheck <ss lines…>: runs it as on a GitHub-hosted runner; its output
# (GitHub's timestamps added, as in a job log) in $PRE_LOG, its exit in $prc.
PRE_LOG=$WORK/pre.log
precheck() {
  if [ $# -gt 0 ]; then printf '%s\n' "$@" > "$SS_OUT"; else : > "$SS_OUT"; fi
  prc=0
  RUNNER_ENVIRONMENT=github-hosted bash "$PRE" > "$WORK/pre.out" 2>&1 || prc=$?
  sed 's/^/2026-12-19T01:02:03.4567890Z /' "$WORK/pre.out" > "$PRE_LOG"
}

# 9. nothing listening → passes; not GitHub-hosted → skipped, ss not even run
run; precheck
if [ "$prc" = 0 ] && grep -q 'ok, nothing listens' "$PRE_LOG"; then ok "precheck: free → ok"; else bad "precheck free: rc=$prc $(cat "$PRE_LOG")"; fi
run; printf '%s\n' "$SS_HOLDER" > "$SS_OUT"
if out=$(RUNNER_ENVIRONMENT=self-hosted bash "$PRE") && grep -q skipped <<<"$out" && ! grep -q '^sudo' "$GH_LOG"; then
  ok "precheck: self-hosted → skipped"; else bad "precheck self-hosted: $out"; fi
run; printf '%s\n' "$SS_HOLDER" > "$SS_OUT"
if out=$(env -u RUNNER_ENVIRONMENT bash "$PRE") && grep -q skipped <<<"$out"; then
  ok "precheck: no RUNNER_ENVIRONMENT → skipped"; else bad "precheck unset env: $out"; fi
# ss itself failing → fails, never counts as the fault
run; SS_RC=1 precheck "$SS_HOLDER"
if [ "$prc" = 1 ] && grep -q 'ss could not list' "$PRE_LOG"; then ok "precheck: ss fails → FAIL"; else bad "precheck ss fails: rc=$prc"; fi

# 10. GitHub's proxy alone → FAIL with the ss line; that job log re-runs
run; precheck "$SS_HOLDER"
if [ "$prc" = 1 ] && grep -q 'outbound-proxy' "$PRE_LOG" && grep -q "FAIL: only GitHub's outbound-proxy" "$PRE_LOG"; then
  ok "precheck: outbound-proxy → FAIL (the fault's line)"; else bad "precheck proxy: rc=$prc $(cat "$PRE_LOG")"; fi
printf '11\te2e\n12\te2e-k3s\n' > "$FIX/jobs"
cp "$PRE_LOG" "$FIX/log.11"; cp "$PRE_LOG" "$FIX/log.12"
out=$(RUN_ID=4242 bash "$SCRIPT")
if reran && grep -q 'e2e e2e-k3s' <<<"$out"; then ok "precheck outbound-proxy → re-run"; else bad "precheck outbound-proxy: $out"; fi

# 11. another holder (our own leftover container), alone or next to the
#     proxy → FAIL, but never counted as the fault
run; precheck "$SS_OURS"
if [ "$prc" = 1 ] && grep -q 'already taken before the stack starts' "$PRE_LOG" && ! grep -q "only GitHub's" "$PRE_LOG"; then
  ok "precheck: other holder → FAIL (not the fault's line)"; else bad "precheck other: rc=$prc $(cat "$PRE_LOG")"; fi
printf '11\te2e\n' > "$FIX/jobs"; cp "$PRE_LOG" "$FIX/log.11"
out=$(RUN_ID=4242 bash "$SCRIPT")
if ! reran && grep -q 'not re-run.*e2e' <<<"$out"; then ok "precheck other holder → no re-run"; else bad "precheck other holder: $out"; fi
run; precheck "$SS_HOLDER" "$SS_OURS"
if [ "$prc" = 1 ] && ! grep -q "only GitHub's" "$PRE_LOG"; then ok "precheck: proxy + other → not the fault's line"; else bad "precheck proxy+other: $(cat "$PRE_LOG")"; fi
printf '11\te2e\n' > "$FIX/jobs"; cp "$PRE_LOG" "$FIX/log.11"
out=$(RUN_ID=4242 bash "$SCRIPT")
if ! reran; then ok "precheck proxy + other holder → no re-run"; else bad "precheck proxy + other re-ran"; fi

# 12. a precheck fault next to a real failure → nothing re-run
run; precheck "$SS_HOLDER"
printf '11\te2e\n13\tunit-tests\n' > "$FIX/jobs"
cp "$PRE_LOG" "$FIX/log.11"; printf 'FAIL: a real test\n' > "$FIX/log.13"
out=$(RUN_ID=4242 bash "$SCRIPT")
if ! reran && grep -q 'not re-run.*unit-tests' <<<"$out"; then ok "precheck + real failure → no re-run"; else bad "precheck + real: $out"; fi
# …and next to a late-bind fault → both count, re-run
run; precheck "$SS_HOLDER"
printf '11\te2e\n12\te2e-settings\n' > "$FIX/jobs"
cp "$PRE_LOG" "$FIX/log.11"; printf '%s\n%s\n' "$BIND" "$HOLDER" > "$FIX/log.12"
out=$(RUN_ID=4242 bash "$SCRIPT")
if reran; then ok "precheck + late bind → re-run"; else bad "precheck + late bind: $out"; fi

# 13. the fault's line without the ss line naming the proxy → no re-run
run; printf '11\te2e\n' > "$FIX/jobs"
grep -vF 'users:(("outbound-proxy"' "$PRE_LOG" > "$FIX/log.11" || true
grep -q "only GitHub's" "$FIX/log.11" || bad "fixture lost the precheck line"
out=$(RUN_ID=4242 bash "$SCRIPT")
if ! reran; then ok "precheck line without the ss line → no re-run"; else bad "precheck line alone re-ran"; fi

# 14. --netns (the stack in its own namespace, stack-netns.sh): the proxy or
#     any other holder in the runner's namespace is only reported → ok, and
#     its log never reads as the fault (no FAIL line)
precheck_netns() {
  printf '%s\n' "$@" > "$SS_OUT"; prc=0
  RUNNER_ENVIRONMENT=github-hosted bash "$PRE" --netns > "$WORK/pre.out" 2>&1 || prc=$?
  sed 's/^/2026-12-19T01:02:03.4567890Z /' "$WORK/pre.out" > "$PRE_LOG"
}
run; precheck_netns "$SS_HOLDER"
if [ "$prc" = 0 ] && grep -q "ok (the stack has its own network namespace): GitHub's outbound-proxy" "$PRE_LOG" && ! grep -q FAIL "$PRE_LOG"; then
  ok "precheck --netns: outbound-proxy → ok, reported"; else bad "precheck --netns proxy: rc=$prc $(cat "$PRE_LOG")"; fi
printf '11\te2e-mail\n' > "$FIX/jobs"; cp "$PRE_LOG" "$FIX/log.11"; printf 'FAIL: a real test\n' >> "$FIX/log.11"
out=$(RUN_ID=4242 bash "$SCRIPT")
if ! reran; then ok "precheck --netns line + a real failure → no re-run"; else bad "precheck --netns re-ran: $out"; fi
run; precheck_netns "$SS_HOLDER" "$SS_OURS"
if [ "$prc" = 0 ] && grep -q 'ok (the stack has its own network namespace): the listeners above' "$PRE_LOG"; then
  ok "precheck --netns: other holder → ok, reported"; else bad "precheck --netns other: rc=$prc $(cat "$PRE_LOG")"; fi
run; precheck_netns
if [ "$prc" = 0 ] && grep -q 'ok, nothing listens' "$PRE_LOG"; then ok "precheck --netns: free → ok"; else bad "precheck --netns free: rc=$prc"; fi

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
