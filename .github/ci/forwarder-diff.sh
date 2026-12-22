#!/usr/bin/env bash
#
# forwarder-diff.sh — CI job forwarder-diff (pass bar B, design "The live
# differential harness"): builds the Go forwarder (CGO off, as the Go image)
# and the Rust release binary into $RUNNER_TEMP, regenerates the Go
# oracle's vectors in --check mode (the harness reads startup.json, so it
# must be Go's own here too), checks every Go test is mapped in
# forwarder/PORTING.md, runs the harness's self-test, then the harness:
# seed = the run id (printed; FORWARDER_DIFF_SEED=<id> repeats it), the
# report and the export into the workspace for the artifact step. Every
# harness socket is loopback. Run from the checkout's root.
set -euo pipefail
tmp="${RUNNER_TEMP:?}"
# diff_fixed.rs's FORWARDER_DIFF_FIXED (a local export, PINNED skipped) is
# for local runs only: no workflow may set it.
if grep -n FORWARDER_DIFF_FIXED .github/workflows/*.yml; then
  echo "::error::a workflow sets FORWARDER_DIFF_FIXED (diff_fixed.rs's local-only override)"; exit 1
fi
(cd forwarder && go mod verify && CGO_ENABLED=0 go build -o "$tmp/fwd-go" .)
(cd forwarder && cargo build --locked --release && cp target/release/forwarder "$tmp/fwd-rust")
# REQUIRE: a generator skipped for a host precondition fails.
(cd forwarder && FORWARDER_ORACLE_REQUIRE=1 FORWARDER_ORACLE_CHECK=1 go test -count=1 -v -run TestOracle ./...)
bash .github/ci/porting-go-tests.sh forwarder
python3 -I tests/forwarder_diff/test_harness.py --go "$tmp/fwd-go"
python3 -I tests/forwarder_diff/run.py --go "$tmp/fwd-go" --rust "$tmp/fwd-rust" \
  --seed "${FORWARDER_DIFF_SEED:?}" --report forwarder-diff-report.json --export forwarder-diff-export.json
