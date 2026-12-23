#!/usr/bin/env bash
#
# vault_setup.sh <container> <host addr> <out dir> — makes a throwaway dev
# Vault (the compose pin, `server -dev`, already running as <container>,
# its API published at <host addr>) into enroll's Vault the way the CLI
# does: scripts/lib/vault.sh's own `vault_init` (AppRole, the REAL
# vault/policies/enroll.hcl, role-id / secret-id) and scripts/lib/pki.sh's
# own `pki_setup` (root, pki_int, pki_file, pki_node, every role, the CRL
# config) and `ssh_setup` (ssh_user / ssh_host CAs, the host role). Only
# the runtime glue is replaced: `vault` runs the CLI inside <container>
# (`docker exec -i`, VAULT_TOKEN passed by NAME), the health probe asks the
# published address, and the stack / permission / Prometheus steps that
# need a compose project are no-ops. The root token comes from
# VAULT_TOKEN in the environment, never argv.
#
# Writes <out dir>/secrets/enroll/role-id and secret-id (0600) and
# <out dir>/certs/ (the exported CA files). Used by the enroll-diff CI job
# (.github/ci/enroll-diff.sh) and by local runs (tests/enroll_diff/README.md).
set -euo pipefail
ctr="${1:?usage: vault_setup.sh <container> <host addr> <out dir>}"
host_addr="${2:?usage}"
out="${3:?usage}"
: "${VAULT_TOKEN:?VAULT_TOKEN (the dev root token) must be set}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
mkdir -p "$out"
export PORTCULLIS_ROOT="$out" PORTCULLIS_HOME="$repo" PORTCULLIS_LIB="$repo/scripts/lib"
export PORTCULLIS_DOMAIN=example.org CONTAINER_RUNTIME=docker NO_COLOR=1
# The CLI inside the container talks to its own listener; the AIA / CRL
# URLs pki_setup writes name it, the same on every Vault of a run.
export VAULT_ADDR=http://127.0.0.1:8200
# shellcheck source=/dev/null
source "$repo/scripts/lib/common.sh"
# shellcheck source=/dev/null
source "$repo/scripts/lib/vault.sh"
# shellcheck source=/dev/null
source "$repo/scripts/lib/pki.sh"
# The real policy file, wherever PORTCULLIS_ROOT points.
export VAULT_ENROLL_POLICY_FILE="$repo/vault/policies/enroll.hcl"  # read by vault.sh

# ── runtime glue (the only replaced functions) ──
rt_running() { [ "$1" = vault ]; }
_rtd_exec() {
  local svc="$1"
  shift
  local -a opts=()
  while [ "$1" != -- ]; do opts+=("$1"); shift; done
  shift
  [ "$svc" = vault ] || fail "vault_setup.sh: exec into $svc"
  docker exec -i -e VAULT_ADDR ${opts[@]+"${opts[@]}"} "$ctr" "$@"
}
vault() { _vault_dc_exec "$@"; }
vault_health_code() {
  curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$host_addr/v1/sys/health" 2>/dev/null || true
}
stack_prepare() { (umask 077 && mkdir -p "$PORTCULLIS_ROOT/secrets/enroll" "$PORTCULLIS_ROOT/secrets/vault-unseal"); }
secrets_fix_perms() { :; }
vault_metrics_token() { :; }

vault_init
pki_setup false false
ls "$out/secrets/enroll/role-id" "$out/secrets/enroll/secret-id" >/dev/null
