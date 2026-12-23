#!/usr/bin/env bash
#
# enroll-diff.sh — CI job enroll-diff (proof bar B, design "The live
# differential harness"; tests/enroll_diff/): the Go enroll built with
# `-tags diffharness` (CGO off, as the image) and the Rust one with
# `--features diffharness` (debug: lib.rs refuses it in release), two
# throwaway dev Vaults of the compose pin (--rm, loopback ports, the root
# token by env name only, masked), each set up by
# tests/enroll_diff/vault_setup.sh (the CLI's own Vault / PKI / SSH set-up
# and the real vault/policies/enroll.hcl); then the harness's self-test,
# the harness (seed = the run id: ENROLL_DIFF_SEED=<id> repeats it; report
# and export into the workspace for the artifact step), and the Rust
# diffharness tests: tests/diffharness.rs and tests/diff_fixed.rs replaying
# THIS run's export (ENROLL_DIFF_FIXED, set here only: no workflow may set
# it). Every harness socket is loopback. Run from the checkout's root.
set -euo pipefail
tmp="${RUNNER_TEMP:?}"
seed="${ENROLL_DIFF_SEED:?}"
report="$PWD/enroll-diff-report.json"
export_file="$PWD/enroll-diff-export.json"
if grep -n ENROLL_DIFF_FIXED .github/workflows/*.yml; then
  echo "::error::a workflow sets ENROLL_DIFF_FIXED (diff_fixed.rs's override, set by enroll-diff.sh only)"; exit 1
fi
img=$(grep -oE 'docker\.io/hashicorp/vault:[^ ]+@sha256:[0-9a-f]{64}' docker-compose.yml | head -1)
[ -n "$img" ] || { echo "::error::no pinned Vault image in docker-compose.yml"; exit 1; }

(cd enroll && go mod verify && CGO_ENABLED=0 go build -tags diffharness -o "$tmp/enroll-go" .)
(cd enroll && cargo build --locked --features diffharness --bin enroll && cp target/debug/enroll "$tmp/enroll-rust")

trap 'docker rm -f enroll-diff-vault-go enroll-diff-vault-rust >/dev/null 2>&1 || true' EXIT
declare -A port=([go]=18211 [rust]=18212)
for side in go rust; do
  VAULT_DEV_ROOT_TOKEN_ID=$(openssl rand -hex 16)
  echo "::add-mask::$VAULT_DEV_ROOT_TOKEN_ID"
  export VAULT_DEV_ROOT_TOKEN_ID
  docker run -d --rm --name "enroll-diff-vault-$side" -p "127.0.0.1:${port[$side]}:8200" --cap-add IPC_LOCK \
    -e VAULT_DEV_ROOT_TOKEN_ID -e SKIP_SETCAP=1 "$img" server -dev >/dev/null
  for _ in $(seq 60); do curl -fsS "http://127.0.0.1:${port[$side]}/v1/sys/health" >/dev/null 2>&1 && break; sleep 1; done
  VAULT_TOKEN="$VAULT_DEV_ROOT_TOKEN_ID" bash tests/enroll_diff/vault_setup.sh \
    "enroll-diff-vault-$side" "http://127.0.0.1:${port[$side]}" "$tmp/vault-$side"
  # run.py scans for it and never prints it; masked in case anything does.
  echo "::add-mask::$(cat "$tmp/vault-$side/secrets/enroll/secret-id")"
  unset VAULT_DEV_ROOT_TOKEN_ID
done

python3 -I tests/enroll_diff/test_harness.py
python3 -I tests/enroll_diff/run.py --go "$tmp/enroll-go" --rust "$tmp/enroll-rust" \
  --vault-go "http://127.0.0.1:${port[go]}" --vault-go-dir "$tmp/vault-go" \
  --vault-rust "http://127.0.0.1:${port[rust]}" --vault-rust-dir "$tmp/vault-rust" \
  --seed "$seed" --report "$report" --export "$export_file"
cd enroll
cargo test --locked --features diffharness --test diffharness
ENROLL_DIFF_FIXED="$export_file" cargo test --locked --features diffharness --test diff_fixed -- --nocapture 2>&1 \
  | tee "$tmp/diff-fixed.log"
test "${PIPESTATUS[0]}" = 0
grep -q '^diff_fixed: PASS, .* replayed from ENROLL_DIFF_FIXED' "$tmp/diff-fixed.log" \
  || { echo "::error::tests/diff_fixed.rs didn't replay this run's export"; exit 1; }
