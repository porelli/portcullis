#!/usr/bin/env bash
#
# enroll-diff.sh — CI job enroll-diff (proof bar B, design "The live
# differential harness"; tests/enroll_diff/), one leg of its matrix:
# ENROLL_DIFF_SHARD=I/N runs the scenarios run.py's shard_of puts in leg I
# (a stable hash of the name). The Go enroll built with `-tags diffharness`
# (CGO off, as the image) and the Rust one with `--features diffharness`
# (debug: lib.rs refuses it in release), two throwaway dev Vaults of the
# compose pin (--rm, loopback ports, the root token by env name only,
# masked), each set up by tests/enroll_diff/vault_setup.sh (the CLI's own
# Vault / PKI / SSH set-up and the real vault/policies/enroll.hcl); then
# the harness's self-test, the harness (seed = the run id:
# ENROLL_DIFF_SEED=<id> repeats it; this leg's report and gzipped partial
# export into the workspace for the artifact step), and the Rust
# diffharness tests: tests/diffharness.rs and tests/diff_fixed.rs
# replaying THIS leg's export (ENROLL_DIFF_FIXED, set here only: no
# workflow may set it). Every harness socket is loopback.
#
# `enroll-diff.sh merge` (job enroll-diff-merge): the legs' artifacts in
# legs/ joined by enroll-diff-merge.py into enroll-diff-export-full.json.gz
# (what diff_fixed.rs reads; Task 22 commits it) and enroll-diff-report.json,
# failing closed unless every scenario of the corpus is there exactly once.
# Run from the checkout's root.
set -euo pipefail
if [ "${1:-}" = merge ]; then
  args=()
  for r in legs/enroll-diff-report-*.json; do args+=(--report "$r"); done
  exec python3 -I .github/ci/enroll-diff-merge.py --out enroll-diff-export-full.json.gz \
    --report-out enroll-diff-report.json "${args[@]}" legs/enroll-diff-export-*.json.gz
fi
tmp="${RUNNER_TEMP:?}"
seed="${ENROLL_DIFF_SEED:?}"
shard="${ENROLL_DIFF_SHARD:?}"
leg="${shard%%/*}"
[[ "$leg" =~ ^[1-9][0-9]?$ ]] || { echo "::error::ENROLL_DIFF_SHARD=$shard: the leg is 1..99"; exit 1; }
report="$PWD/enroll-diff-report-$leg.json"
export_file="$tmp/enroll-diff-export-$leg.json"
export_gz="$PWD/enroll-diff-export-$leg.json.gz"
if grep -n ENROLL_DIFF_FIXED .github/workflows/*.yml; then
  echo "::error::a workflow sets ENROLL_DIFF_FIXED (diff_fixed.rs's override, set by enroll-diff.sh only)"; exit 1
fi
img=$(grep -oE 'docker\.io/hashicorp/vault:[^ ]+@sha256:[0-9a-f]{64}' docker-compose.yml | head -1)
[ -n "$img" ] || { echo "::error::no pinned Vault image in docker-compose.yml"; exit 1; }

(cd enroll && go mod verify && CGO_ENABLED=0 go build -tags diffharness -o "$tmp/enroll-go" .)
(cd enroll && cargo build --locked --features diffharness --bin enroll && cp target/debug/enroll "$tmp/enroll-rust")

# Per leg (the builder may run several legs on one host): the Vaults'
# names and loopback ports carry the leg number, 18300 + 2 x leg (+1).
trap 'docker rm -f "enroll-diff-vault-go-$leg" "enroll-diff-vault-rust-$leg" >/dev/null 2>&1 || true' EXIT
declare -A port=([go]=$((18300 + 2 * leg)) [rust]=$((18301 + 2 * leg)))
for side in go rust; do
  VAULT_DEV_ROOT_TOKEN_ID=$(openssl rand -hex 16)
  echo "::add-mask::$VAULT_DEV_ROOT_TOKEN_ID"
  export VAULT_DEV_ROOT_TOKEN_ID
  docker run -d --rm --name "enroll-diff-vault-$side-$leg" -p "127.0.0.1:${port[$side]}:8200" --cap-add IPC_LOCK \
    -e VAULT_DEV_ROOT_TOKEN_ID -e SKIP_SETCAP=1 "$img" server -dev >/dev/null
  for _ in $(seq 60); do curl -fsS "http://127.0.0.1:${port[$side]}/v1/sys/health" >/dev/null 2>&1 && break; sleep 1; done
  VAULT_TOKEN="$VAULT_DEV_ROOT_TOKEN_ID" bash tests/enroll_diff/vault_setup.sh \
    "enroll-diff-vault-$side-$leg" "http://127.0.0.1:${port[$side]}" "$tmp/vault-$side"
  # run.py scans for it and never prints it; masked in case anything does.
  echo "::add-mask::$(cat "$tmp/vault-$side/secrets/enroll/secret-id")"
  unset VAULT_DEV_ROOT_TOKEN_ID
done

python3 -I tests/enroll_diff/test_harness.py
python3 -I tests/enroll_diff/run.py --go "$tmp/enroll-go" --rust "$tmp/enroll-rust" \
  --vault-go "http://127.0.0.1:${port[go]}" --vault-go-dir "$tmp/vault-go" \
  --vault-rust "http://127.0.0.1:${port[rust]}" --vault-rust-dir "$tmp/vault-rust" \
  --seed "$seed" --shard "$shard" --report "$report" --export "$export_file"
gzip -9 -c "$export_file" > "$export_gz"
cd enroll
cargo test --locked --features diffharness --test diffharness
ENROLL_DIFF_FIXED="$export_gz" cargo test --locked --features diffharness --test diff_fixed -- --nocapture 2>&1 \
  | tee "$tmp/diff-fixed.log"
test "${PIPESTATUS[0]}" = 0
grep -q '^diff_fixed: PASS, .* replayed from ENROLL_DIFF_FIXED' "$tmp/diff-fixed.log" \
  || { echo "::error::tests/diff_fixed.rs didn't replay this leg's export"; exit 1; }
