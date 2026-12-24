#!/usr/bin/env bash
#
# rust-crate-check.sh <crate dir> [cargo args…] — the Rust jobs' checks of
# one crate, in this order, stopping at the first failure: `cargo fmt
# --check`, `cargo clippy --locked --all-targets [args] -- -D warnings`,
# `cargo test --locked [args]`, each run in <dir>. The extra args (e.g.
# `--all-features` for rust-shared/gocompat, whose ssh / x509 tests are
# feature-gated and compile to nothing without them) go to clippy and test.
# Job-specific env (FORWARDER_ORACLE_REQUIRE, …) is the step's.
# RUST_CHECK_REQUIRE_TESTS (space-separated test names): each must appear
# as `test <name> ... ok` in cargo test's output, else the step fails — the
# evidence that feature-gated test files compiled and ran. CI gate-rust (group-gate), forwarder-rust (rust-shared/gocompat,
# forwarder), enroll-rust (enroll).
# ENROLL_DIFF_FIXED (enroll/tests/diff_fixed.rs's override, which skips
# its PINNED check): no workflow may set it and it must be unset here, so
# the replay checks the committed export. Run from the checkout's root.
set -euo pipefail
dir="${1:?usage: rust-crate-check.sh <crate dir>}"
shift
if grep -n ENROLL_DIFF_FIXED .github/workflows/*.yml; then
  echo "::error::a workflow sets ENROLL_DIFF_FIXED (diff_fixed.rs's override, which skips its PINNED check: never in a workflow)"; exit 1
fi
[ -z "${ENROLL_DIFF_FIXED+x}" ] || { echo "::error::ENROLL_DIFF_FIXED is set: diff_fixed.rs would skip the pinned export"; exit 1; }
[ -f "$dir/Cargo.toml" ] || { echo "::error::rust-crate-check.sh: $dir/Cargo.toml not found"; exit 1; }
cd "$dir"
echo "== cargo fmt --check ($dir)"
cargo fmt --check
echo "== cargo clippy ($dir)"
cargo clippy --locked --all-targets "$@" -- -D warnings
echo "== cargo test ($dir)"
if [ -z "${RUST_CHECK_REQUIRE_TESTS:-}" ]; then
  cargo test --locked "$@"
  exit 0
fi
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
cargo test --locked "$@" 2>&1 | tee "$log"
for t in $RUST_CHECK_REQUIRE_TESTS; do
  grep -qxF "test $t ... ok" "$log" \
    || { echo "::error::rust-crate-check.sh: test $t didn't run in $dir (a feature-gated test file compiled to nothing?)"; exit 1; }
  echo "ran: $t"
done
