#!/usr/bin/env bash
# flake-rerun.sh — re-run a CI run's failed jobs ONCE when every one of them
# failed only because of GitHub's runner fault, never for anything else.
#   REPO=<owner/repo> RUN_ID=<id> [RUN_ATTEMPT=1] [DRY_RUN=true] flake-rerun.sh
# Called by .github/workflows/ci-flake-rerun.yml (workflow_run of CI);
# tests: tests/test_flake_rerun.sh (fake gh / curl).
#
# The fault (actions/runner-images#15496, since 2026-12-09, some westus2
# VMs): GitHub's egress proxy /opt/hca/outbound-proxy listens on
# 127.0.0.2:443 from boot, and Linux refuses a wildcard bind of a port that
# any specific address already listens on, so publishing Traefik's
# "443:443" fails "address already in use" (~1 job in 35-40). We can't free
# that address; a re-run lands on another VM.
#
# A job counts only when its log has the `ss` line naming outbound-proxy on
# 127.0.0.2:443 AND either Docker's / Podman's refusal of 0.0.0.0:443 (the
# late bind: every job's failure logs print the ss line — ci.yml "Collect
# logs" — and ./portcullis's own up names the holder) or the FAIL line
# .github/ci/port443-precheck.sh (the jobs' step right after checkout)
# prints when GitHub's proxy is the only listener on :80 / :443 (its line
# for any other listener, e.g. a leftover container, never counts). One
# failed job without both = a real failure: nothing is re-run. Only
# attempt 1 is re-run (one re-run, never a loop). Logs are data: only
# matched with grep, never run or echoed.
set -euo pipefail

: "${REPO:?REPO=<owner/repo>}" "${RUN_ID:?RUN_ID=<run id>}"
[[ "$RUN_ID" =~ ^[0-9]+$ ]] || { echo "RUN_ID isn't a run id: $RUN_ID" >&2; exit 2; }
ATTEMPT="${RUN_ATTEMPT:-1}"
DRY_RUN="${DRY_RUN:-false}"

BIND_RE='(failed to bind host port (for )?0\.0\.0\.0:443[^ ]*|listen tcp4? 0\.0\.0\.0:443: bind): address already in use'
HOLDER_RE='127\.0\.0\.2:443 .*\(\("outbound-proxy",'
# port443-precheck.sh's line when GitHub's proxy is the only listener
# (fixed string; its line for any other listener never matches).
PRECHECK_LINE="port443-precheck: FAIL: only GitHub's outbound-proxy holds 127.0.0.2:443 on this runner"

say() { echo "$*"; [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "$*" >> "$GITHUB_STEP_SUMMARY"; }

if [ "$ATTEMPT" != 1 ]; then
  say "Run $RUN_ID is attempt $ATTEMPT: re-run once already, nothing to do."
  exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

gh api --paginate "repos/$REPO/actions/runs/$RUN_ID/attempts/1/jobs?per_page=100" \
  --jq '.jobs[] | select(.conclusion == "failure") | "\(.id)\t\(.name)"' > "$work/failed"
if [ ! -s "$work/failed" ]; then
  say "Run $RUN_ID: no failed job, nothing to do."
  exit 0
fi

flaky=() real=()
while IFS=$'\t' read -r id name; do
  [[ "$id" =~ ^[0-9]+$ ]] || { real+=("$name (unreadable job id)"); continue; }
  # The token goes in a header file descriptor, never on argv.
  if ! curl -sSfL --retry 3 -o "$work/log" \
       -H @<(printf 'Authorization: Bearer %s\n' "${GH_TOKEN:?GH_TOKEN}") \
       "${GITHUB_API_URL:-https://api.github.com}/repos/$REPO/actions/jobs/$id/logs"; then
    real+=("$name (log unreadable)"); continue
  fi
  if grep -Eq "$HOLDER_RE" "$work/log" &&
     { grep -Eq "$BIND_RE" "$work/log" || grep -Fq "$PRECHECK_LINE" "$work/log"; }; then
    flaky+=("$name")
  else
    real+=("$name")
  fi
done < "$work/failed"

if [ "${#real[@]}" -gt 0 ]; then
  say "Run $RUN_ID: not re-run, a failure isn't the runner's port-443 fault: ${real[*]}"
  exit 0
fi
say "Run $RUN_ID: every failed job hit GitHub's outbound-proxy on 127.0.0.2:443 (actions/runner-images#15496): ${flaky[*]}"
if [ "$DRY_RUN" = true ]; then
  say "Dry run: would re-run the failed jobs."
  exit 0
fi
gh run rerun "$RUN_ID" -R "$REPO" --failed
say "Re-ran the failed jobs of run $RUN_ID."
