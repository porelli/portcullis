#!/usr/bin/env bash
#
# wg-diff.sh — CI job wg-diff (proof bar B while the Go wg exists; plan
# 2026-12-23-rust-wg Task 19, tests/wg_diff/): the Go wg built with
# `-tags diffharness` (CGO off, as the image) and the Rust one with
# `--features diffharness` (debug: lib.rs refuses it in release), the
# harness's WireGuard peer (tests/wg_diff/peer), the harness addresses
# (net.py up, sudo: /32 addresses on lo, one network per role with
# compose's addresses), the harness's self-test, the harness (seed = the
# run id: WG_DIFF_SEED=<id> repeats it; the report and the gzipped export
# into the workspace for the artifact step), then tests/diff_fixed.rs
# replaying THIS run's export (WG_DIFF_FIXED, set here only). Everything
# stays on the runner: loopback addresses, the DNS upstream a local fake.
# Run from the checkout's root.
set -euo pipefail
tmp="${RUNNER_TEMP:?}"
seed="${WG_DIFF_SEED:?}"
report="$PWD/wg-diff-report.json"
export_file="$tmp/wg-diff-export.json"
export_gz="$PWD/wg-diff-export.json.gz"

(cd wg && go mod verify && CGO_ENABLED=0 go build -tags diffharness -o "$tmp/wg-go" .)
(cd tests/wg_diff/peer && CGO_ENABLED=0 go build -o "$tmp/wg-diff-peer" .)
(cd wg && cargo build --locked --features diffharness --bin wg && cp target/debug/wg "$tmp/wg-rust")

sudo python3 -I tests/wg_diff/net.py up
trap 'sudo python3 -I tests/wg_diff/net.py down' EXIT

python3 -I tests/wg_diff/test_harness.py
python3 -I tests/wg_diff/run.py --go "$tmp/wg-go" --rust "$tmp/wg-rust" --peer "$tmp/wg-diff-peer" \
  --seed "$seed" --run-id "${GITHUB_RUN_ID:-local}" --report "$report" --export "$export_file" \
  --work "$tmp/wg-diff-work"
gzip -9 -c "$export_file" > "$export_gz"
cd wg
WG_DIFF_FIXED="$export_gz" cargo test --locked --features test-hooks --test diff_fixed -- --nocapture 2>&1 \
  | tee "$tmp/diff-fixed.log"
test "${PIPESTATUS[0]}" = 0
grep -q '^diff_fixed: PASS, .* replayed from WG_DIFF_FIXED' "$tmp/diff-fixed.log" \
  || { echo "::error::tests/diff_fixed.rs didn't replay this run's export"; exit 1; }
