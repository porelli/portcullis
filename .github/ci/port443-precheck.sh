#!/usr/bin/env bash
# port443-precheck.sh — the step right after checkout of every ci.yml job
# that publishes the runner's :80 / :443 (Traefik on its Docker or Podman).
# Fails within seconds when anything already listens there, instead of the
# stack start failing 5-10 minutes in, after the image pulls and builds.
#
# The fault (actions/runner-images#15496): some GitHub-hosted VMs run
# GitHub's /opt/hca/outbound-proxy on 127.0.0.2:443 from boot, and Linux
# refuses Traefik's wildcard 0.0.0.0:443 next to it. When that proxy is the
# ONLY listener, the FAIL line says so; .github/ci/flake-rerun.sh re-runs a
# job once (on another VM) only with that line AND the ss line naming the
# proxy. Any other listener (a leftover container, another service) gets a
# different FAIL line: a real failure, never re-run. tests/test_flake_rerun.sh
# runs this script's output through flake-rerun.sh.
#
# GitHub-hosted runners only: a self-hosted runner (the builder, the EC2
# legs, run-job.sh) has no outbound-proxy and no other VM to re-run on.
set -uo pipefail

# The same holder pattern as flake-rerun.sh's HOLDER_RE.
HOLDER_RE='127\.0\.0\.2:443 .*\(\("outbound-proxy",'

if [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  echo "port443-precheck: skipped (not a GitHub-hosted runner)"
  exit 0
fi
if ! held="$(sudo ss -ltnpH '( sport = :80 or sport = :443 )')"; then
  echo "port443-precheck: FAIL: ss could not list the listeners on :80 / :443"
  exit 1
fi
if [ -z "$held" ]; then
  echo "port443-precheck: ok, nothing listens on :80 / :443"
  exit 0
fi
printf '%s\n' "$held"
if ! grep -Evq "$HOLDER_RE" <<<"$held"; then
  echo "port443-precheck: FAIL: only GitHub's outbound-proxy holds 127.0.0.2:443 on this runner (actions/runner-images#15496): Traefik's 0.0.0.0:443 can't bind here"
else
  echo "port443-precheck: FAIL: :80 / :443 already taken before the stack starts (the listeners above)"
fi
exit 1
