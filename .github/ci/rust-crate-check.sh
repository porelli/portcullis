#!/usr/bin/env bash
#
# rust-crate-check.sh <crate dir> — the Rust jobs' checks of one crate, in
# this order, stopping at the first failure: `cargo fmt --check`, `cargo
# clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, each
# run in <dir>. Job-specific env (FORWARDER_ORACLE_REQUIRE, …) is the
# step's. CI gate-rust (group-gate), forwarder-rust (rust-shared/gocompat,
# forwarder), enroll-rust (enroll).
set -euo pipefail
dir="${1:?usage: rust-crate-check.sh <crate dir>}"
[ -f "$dir/Cargo.toml" ] || { echo "::error::rust-crate-check.sh: $dir/Cargo.toml not found"; exit 1; }
cd "$dir"
echo "== cargo fmt --check ($dir)"
cargo fmt --check
echo "== cargo clippy ($dir)"
cargo clippy --locked --all-targets -- -D warnings
echo "== cargo test ($dir)"
cargo test --locked
