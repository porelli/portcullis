#!/usr/bin/env bash
#
# tests/lint_rust_ci.sh — ci.yml still runs every Rust hardening check of
# group-gate/SECURITY.md in its job: gate-rust (fmt, clippy -D warnings,
# the [lints] table, cargo deny, the fuzz lock and seeds, cargo test, the
# image checks), enroll-rust (enroll's crate, lints, deny, image), wg-rust
# (the same for wg, plus its buildah image), mcp-gate-rust (the same for
# mcp-gate, its image on BuildKit and buildah), hostcare-rust (hostcare's crate,
# lints, deny, image, the e2e owner checks as root), gate-fuzz and wg-fuzz (every
# target), mcp-gate-fuzz (every target), build-and-test (the running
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
# wg-rust's steps live in .github/ci/wg-rust.sh (ci.yml's size cap): the job
# calls every stage, and each stage still runs its checks.
wgs="$root/.github/ci/wg-rust.sh"
stage() { # stage <name>: the uncommented body of that case arm in wg-rust.sh
  awk -v s="  $1)" '$0 == s {f=1; next} f && /^    ;;$/ {exit} f' "$wgs" | grep -v '^ *#'
}
wg_need() { # wg_need <stage> <fixed string>
  if grep -qF -- "$2" <<<"$(stage "$1")"; then
    echo "ok: wg-rust.sh $1 runs $2"
  else
    echo "FAIL: wg-rust.sh $1 no longer runs: $2"; fails=1
  fi
}
for s in gocompat hardening crate replay scripts image buildah saturation; do need wg-rust "wg-rust.sh $s"; done
# The committed exports' replays (plan 2026-12-23-rust-wg Task 23): they
# keep the proof once the Go wg and its harness jobs are gone.
need wg-rust "actions/setup-go@"
wg_need replay "go build -o \"\$tmp/vpn-client\" ."
wg_need replay "WG_REPLAY_REQUIRE=1 WG_VPN_CLIENT=\"\$tmp/vpn-client\""
wg_need replay "cargo test --locked --test diff_fixed --test replay_tunnel"
wg_need replay "^diff_fixed: PASS, .* replayed from tests/vectors/diff_fixed.json"
wg_need replay "^replay_tunnel: PASS, .* steps replayed with vpn-client and the raw devices"
wg_need replay "^replay_tunnel: .* cases replayed with the Rust test client"
wg_need replay "trap replay_down EXIT"
wg_need replay "replay_up"
wg_need gocompat 'rust-crate-check.sh" rust-shared/gocompat --all-features'
wg_need hardening 'rust-hardening.sh" clippy wg'
wg_need hardening 'rust-hardening.sh" lints wg'
wg_need hardening 'rust-hardening.sh" install-deny'
wg_need hardening 'rust-hardening.sh" deny wg'
wg_need hardening 'rust-hardening.sh" locks wg'
wg_need hardening 'rust-hardening.sh" seeds wg'
wg_need crate 'rust-crate-check.sh" wg'
wg_need scripts 'rust-toolchains-match.sh"'
wg_need scripts 'gocompat-copies.sh"'
wg_need image "docker build -f wg/Dockerfile -t portcullis-wg:test wg"
wg_need image 'wg-image.sh" portcullis-wg:test'
wg_need image 'rust-image-check.sh" portcullis-wg:test 10006:10006 /wg /data=2750'
wg_need buildah "buildah bud"
wg_need buildah 'wg-image.sh" portcullis-wg:buildah'
# The saturation run (final review C-I5): its own wg-rust step, run even
# after an earlier failure, and the stage still runs the SAT_MODE=all load
# against a --memory 128m server and checks oom_kill 0.
sat_step="$(job wg-rust | grep -v '^ *#' | awk '/^      - name: Saturation/ {f=1; print; next} f && /^      - / {exit} f')"
if grep -qF 'run: bash .github/ci/wg-rust.sh saturation' <<<"$sat_step" \
   && grep -qF 'if: ${{ !cancelled() }}' <<<"$sat_step"; then
  echo "ok: wg-rust's saturation step runs if !cancelled()"
else
  echo "FAIL: wg-rust's saturation step is gone or no longer runs after an earlier failure"; fails=1
fi
wg_need saturation "saturation"
sat_body="$(awk '/^saturation\(\) \{$/ {f=1} f {print} f && /^}$/ {exit}' "$wgs" | grep -v '^ *#')"
for s in "--memory 128m --memory-swap 128m" "saturation_server --ignored" "-e SAT_MODE=all" \
  "saturation_load --ignored" "oom_kill 0" "SAT server PASS" "cargo test --locked --release --test saturation" \
  "trap sat_down EXIT"; do
  if grep -qF -- "$s" <<<"$sat_body"; then
    echo "ok: wg-rust.sh saturation runs $s"
  else
    echo "FAIL: wg-rust.sh saturation no longer runs: $s"; fails=1
  fi
done
need enroll-rust "rust-crate-check.sh rust-shared/gocompat --all-features"
need enroll-rust "rust-crate-check.sh enroll"
need enroll-rust "cargo clippy --locked --release --lib --bins -- -D warnings"
need enroll-rust "rust-hardening.sh lints enroll"
need enroll-rust "rust-hardening.sh lints rust-shared/gocompat"
need enroll-rust "rust-hardening.sh install-deny"
need enroll-rust "rust-hardening.sh deny enroll"
need enroll-rust "rust-hardening.sh deny rust-shared/gocompat"
need enroll-rust "enroll-image.sh portcullis-enroll:rust-test"
need mcp-gate-rust "rust-crate-check.sh rust-shared/gocompat --all-features"
need mcp-gate-rust "rust-hardening.sh clippy mcp-gate"
need mcp-gate-rust "rust-hardening.sh lints mcp-gate"
need mcp-gate-rust "rust-hardening.sh install-deny"
need mcp-gate-rust "rust-hardening.sh deny mcp-gate"
need mcp-gate-rust "rust-hardening.sh locks mcp-gate"
need mcp-gate-rust "rust-crate-check.sh mcp-gate"
# The harness's last green export (tests/diff_fixed.rs) must be replayed.
need mcp-gate-rust 'MCP_GATE_DIFF_REQUIRE: "1"'
need mcp-gate-rust "rust-toolchains-match.sh"
need mcp-gate-rust "gocompat-copies.sh"
need mcp-gate-rust "docker build -f mcp-gate/Dockerfile -t portcullis-mcp-gate:test mcp-gate"
need mcp-gate-rust "buildah bud --format docker --layers=false --ignorefile mcp-gate/.dockerignore"
need mcp-gate-rust "mcp-gate-image.sh portcullis-mcp-gate:test"
need mcp-gate-rust "mcp-gate-image.sh portcullis-mcp-gate:buildah"
need mcp-gate-rust "rust-image-check.sh portcullis-mcp-gate:test 10005:10005 /usr/local/bin/mcp-gate /data"
need mcp-gate-rust "rust-image-check.sh portcullis-mcp-gate:buildah 10005:10005 /usr/local/bin/mcp-gate /data"
need mcp-gate-rust "rust-hardening.sh seeds mcp-gate"
need hostcare-rust "rust-crate-check.sh hostcare"
need hostcare-rust "cargo clippy --locked --release --lib --bins -- -D warnings"
need hostcare-rust "rust-hardening.sh lints hostcare"
need hostcare-rust "rust-hardening.sh install-deny"
need hostcare-rust "rust-hardening.sh deny hostcare"
need hostcare-rust "docker build -t portcullis-hostcare:test ."
need hostcare-rust "hostcare-image.sh portcullis-hostcare:test"
need hostcare-rust 'sudo env "PATH=$PATH" "CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}" "RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}"'
need hostcare-rust "cargo test --offline --locked --features test-hooks --test run_e2e"
need gate-fuzz "rust-hardening.sh install-fuzz"
need gate-fuzz "rust-hardening.sh fuzz group-gate 60"
need mcp-gate-fuzz "rust-hardening.sh install-fuzz"
need mcp-gate-fuzz "rust-hardening.sh fuzz mcp-gate 30"
need wg-fuzz "rust-hardening.sh install-fuzz"
need wg-fuzz "rust-hardening.sh fuzz wg 60"
need build-and-test "rust-hardening.sh container .github/ci/container-specs/group-gate.json group-gate"
need build-and-test "rust-hardening.sh container .github/ci/container-specs/mcp-gate.json mcp-gate"
need build-and-test "rust-hardening.sh container .github/ci/container-specs/wg.json wg"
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
