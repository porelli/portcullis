#!/usr/bin/env bash
#
# tests/lint_rust_ci.sh — ci.yml still runs every Rust hardening check of
# group-gate/SECURITY.md in its job: gate-rust (fmt, clippy -D warnings,
# the [lints] table, cargo deny, the fuzz lock and seeds, cargo test, the
# image checks), gate-fuzz (every target), build-and-test (the running
# container). A step merged away or dropped while trimming ci.yml fails
# here (CI unit-tests).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
ci="$root/.github/workflows/ci.yml"

job() { # job <name>: the lines of that top-level job
  awk -v j="  $1:" '$0 == j {f=1; next} f && /^  [A-Za-z0-9_-]+:$/ {exit} f' "$ci"
}

fails=0
need() { # need <job> <fixed string>
  local body
  body="$(job "$1" | grep -v '^ *#')"
  if grep -qF -- "$2" <<<"$body"; then
    echo "ok: $1 runs $2"
  else
    echo "FAIL: $1 no longer runs: $2"; fails=1
  fi
}

need gate-rust "cargo fmt --check"
need gate-rust "rust-hardening.sh clippy group-gate"
need gate-rust "rust-hardening.sh lints group-gate"
need gate-rust "rust-hardening.sh install-deny"
need gate-rust "rust-hardening.sh deny group-gate"
need gate-rust "rust-hardening.sh locks group-gate"
need gate-rust "rust-hardening.sh seeds group-gate"
need gate-rust "cargo test --locked"
need gate-rust "gate-image-data.sh portcullis-group-gate:test"
need gate-rust "rust-image-check.sh portcullis-group-gate:test 10003:10003 /usr/local/bin/group-gate /data"
need gate-fuzz "rust-hardening.sh install-fuzz"
need gate-fuzz "rust-hardening.sh fuzz group-gate 60"
need build-and-test "rust-hardening.sh container .github/ci/container-specs/group-gate.json group-gate"
# The clippy subcommand itself fails on any warning.
grep -qF 'cargo clippy --locked --all-targets -- -D warnings' "$root/.github/ci/rust-hardening.sh" \
  && echo "ok: rust-hardening.sh clippy denies warnings" \
  || { echo "FAIL: rust-hardening.sh clippy no longer runs clippy -D warnings"; fails=1; }

# Every subcommand dispatches to a function the script defines (a renamed
# or swallowed definition is exit 127 at run time, in CI only).
hs="$root/.github/ci/rust-hardening.sh"
while read -r fn; do
  if grep -q "^$fn() {" "$hs"; then echo "ok: rust-hardening.sh defines $fn"
  else echo "FAIL: rust-hardening.sh dispatches to $fn, which it doesn't define"; fails=1; fi
done < <(sed -n 's/^  [a-z-]*) \([a-z_]*\) .*;;$/\1/p' "$hs")
[ "$(grep -c '^  [a-z-]*) [a-z_]* .*;;$' "$hs")" -ge 9 ] \
  || { echo "FAIL: rust-hardening.sh's dispatch table not found"; fails=1; }

[ "$fails" -eq 0 ] && echo "PASS: lint_rust_ci.sh"
exit "$fails"
