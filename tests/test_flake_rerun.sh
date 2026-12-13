#!/usr/bin/env bash
# Tests for .github/ci/flake-rerun.sh with a fake gh / curl (no network).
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
chmod +x "$WORK/bin/gh" "$WORK/bin/curl"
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

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
