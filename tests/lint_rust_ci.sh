#!/usr/bin/env bash
#
# tests/lint_rust_ci.sh — ci.yml still runs every Rust hardening check of
# group-gate/SECURITY.md in its job: gate-rust (fmt, clippy -D warnings,
# the [lints] table, cargo deny, the fuzz lock and seeds, cargo test, the
# image checks), wg-rust (the same for wg, plus its buildah image), gate-fuzz (every target), build-and-test (the running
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
need wg-rust "rust-toolchain.sh wg"
need wg-rust "rust-crate-check.sh rust-shared/gocompat --all-features"
need wg-rust "rust-hardening.sh clippy wg"
need wg-rust "rust-hardening.sh lints wg"
need wg-rust "rust-hardening.sh install-deny"
need wg-rust "rust-hardening.sh deny wg"
need wg-rust "rust-crate-check.sh wg"
need wg-rust "porting-go-tests.sh wg"
need wg-rust "rust-toolchains-match.sh"
need wg-rust "gocompat-copies.sh"
need wg-rust "docker build -f wg/Dockerfile.rust -t portcullis-wg:test wg"
need wg-rust "wg-image.sh portcullis-wg:test"
need wg-rust "rust-image-check.sh portcullis-wg:test 10006:10006 /wg /data=2750"
need wg-rust "buildah bud"
need wg-rust "wg-image.sh portcullis-wg:buildah"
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

# The pinned tools' directory: never a fixed shared path (another user could
# plant a cargo-deny / cargo-fuzz there), never on PATH but once, in fuzz,
# from the checked tools_dir; no GITHUB_PATH.
code="$(grep -v '^ *#' "$hs")"
if grep -nE -e '^/tmp' -e '[^[:alnum:]_}]/tmp' <<<"$code"; then
  echo "FAIL: rust-hardening.sh names /tmp (the tools dir needs RUST_TOOLS_DIR or RUNNER_TEMP)"; fails=1
else echo "ok: rust-hardening.sh has no /tmp fallback"; fi
paths="$(grep -nE -e '^ *(export +)?PATH=' -e '[^[:alnum:]_]PATH=' -e 'GITHUB_PATH' <<<"$code" || true)"
if [ "$(wc -l <<<"$paths")" -eq 1 ] && grep -qF 'PATH="$tools/bin:$PATH"' <<<"$paths" \
   && grep -qF 'tools="$(tools_dir)"' <<<"$code"; then
  echo "ok: rust-hardening.sh changes PATH once, to the checked tools dir"
else
  echo "FAIL: rust-hardening.sh PATH changes: $paths"; fails=1
fi
grep -qF '[ -O "$p" ]' "$hs" && grep -qF 'group- or world-writable' "$hs" \
  && echo "ok: tools_dir checks owner and mode" \
  || { echo "FAIL: tools_dir no longer checks the directory's owner and mode"; fails=1; }

[ "$fails" -eq 0 ] && echo "PASS: lint_rust_ci.sh"
exit "$fails"
