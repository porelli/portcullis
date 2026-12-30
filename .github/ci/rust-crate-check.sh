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
# forwarder), enroll-rust (enroll), wg-rust (wg-rust.sh: rust-shared/gocompat,
# wg), hostcare-rust (hostcare). Run from the checkout's root.
set -euo pipefail
dir="${1:?usage: rust-crate-check.sh <crate dir>}"
shift
[ -f "$dir/Cargo.toml" ] || { echo "::error::rust-crate-check.sh: $dir/Cargo.toml not found"; exit 1; }
cd "$dir"
echo "== cargo fmt --check ($dir)"
cargo fmt --check
echo "== cargo clippy ($dir)"
cargo clippy --locked --all-targets "$@" -- -D warnings
echo "== cargo test ($dir)"
# The whole test output goes to a log as well, kept when the step fails
# (its path printed last): a caller that shows only the tail of the
# output (an agent, a terminal scrollback) still has every panic line.
# RUST_CHECK_LOG_DIR picks where (default $RUNNER_TEMP, else $TMPDIR).
log="$(mktemp "${RUST_CHECK_LOG_DIR:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}}/rust-crate-check.XXXXXX")"
keep_log_on_failure() {
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    rm -f "$log"
  else
    echo "rust-crate-check.sh: $dir failed (exit $rc): the full cargo test log is kept at $log"
  fi
}
trap keep_log_on_failure EXIT
cargo test --locked "$@" 2>&1 | tee "$log"
[ -n "${RUST_CHECK_REQUIRE_TESTS:-}" ] || exit 0
for t in $RUST_CHECK_REQUIRE_TESTS; do
  grep -qxF "test $t ... ok" "$log" \
    || { echo "::error::rust-crate-check.sh: test $t didn't run in $dir (a feature-gated test file compiled to nothing?)"; exit 1; }
  echo "ran: $t"
done
