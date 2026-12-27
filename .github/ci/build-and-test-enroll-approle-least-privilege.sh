#!/usr/bin/env bash
# ci.yml job build-and-test, step "Test enroll AppRole is least-privilege".
# Moved out of ci.yml (GitHub refuses a workflow file over 500 KB);
# the step runs it from the workspace root with GitHub's default shell
# behaviour (bash -e).
set -e
TOKEN=$(vault write -field=token auth/approle/login \
  role_id=@secrets/enroll/role-id secret_id=@secrets/enroll/secret-id)
[ -z "$TOKEN" ] || [ "$TOKEN" = null ] || echo "::add-mask::$TOKEN"
export VAULT_TOKEN="$TOKEN"
# allowed <vault args>: the policy lets the call through — it may still
# fail for other reasons (a bad CSR, an unknown serial), never 403.
allowed() {
  local out
  out="$(vault "$@" 2>&1 </dev/null)" && return 0
  case "$out" in *"permission denied"*)
    echo "FAIL: enroll token was denied: vault $*"; printf '%s\n' "$out"; exit 1 ;;
  esac
}
# denied <vault args>: refused by the policy — a non-zero exit AND
# "permission denied" (the CLI exits 2 for every API error).
denied() {
  local out rc=0
  out="$(echo 'path "*" { capabilities = ["sudo"] }' | vault "$@" 2>&1)" || rc=$?
  if [ "$rc" = 0 ] || [[ "$out" != *"permission denied"* ]]; then
    echo "FAIL: enroll token was not refused with permission denied: vault $* (exit $rc)"
    printf '%s\n' "$out"; exit 1
  fi
}
vault list pki_int/certs >/dev/null || { echo "FAIL: enroll token cannot list certs"; exit 1; }
allowed list pki_file/certs
allowed read pki_int/cert/ca
allowed read pki_file/cert/ca
# A bad CSR / unknown serial: Vault answers 400, which proves the policy allowed it.
allowed write pki_int/sign/client-cert csr=not-a-csr common_name=ci-policy-check
allowed write pki_file/sign/browser-cert csr=not-a-csr common_name=ci-policy-check
allowed write pki_int/revoke serial_number=00:00:00:00
allowed write pki_file/revoke serial_number=00:00:00:00
allowed read -format=json pki_int/crl/rotate
allowed read -format=json pki_file/crl/rotate
# SSH (contract §18.7): pki setup's ssh_setup made both mounts; the
# policy reads the CAs and checks, never a role above 12 h, a host
# role, a CA, or cert_type / critical_options on a user sign.
allowed read ssh_user/config/ca
allowed read ssh_host/config/ca
allowed read sys/mounts/ssh_user/tune
allowed read sys/mounts/ssh_host/tune
allowed read ssh_host/roles/host
allowed list ssh_user/roles
denied write ssh_user/roles/hg-ci key_type=ca max_ttl=86400
denied write ssh_user/roles/hg-ci key_type=ca allow_host_certificates=true
denied write ssh_user/roles/ci key_type=ca
denied write ssh_host/roles/host key_type=ca allow_user_certificates=true
denied write ssh_user/config/ca generate_signing_key=true
denied write ssh_user/sign/hg-ci public_key=x cert_type=host
denied write ssh_user/sign/hg-ci public_key=x critical_options=force-command=sh
denied write ssh_host/sign/host public_key=x cert_type=user
denied write -f pki/root/generate/internal common_name=x
denied write pki_int/issue/server-cert common_name=x.portcullis.local
denied write pki_file/issue/browser-cert common_name=x
denied write pki_file/roles/browser-cert max_ttl=87600h
denied write pki_file/config/crl disable=true
denied write pki_file/intermediate/set-signed certificate=x
# Signing never takes SANs (denied_parameters on both sign paths).
for san in alt_names=evil.example ip_sans=10.0.0.1 uri_sans=spiffe://evil other_sans="1.2.3.4;UTF8:evil"; do
  denied write pki_file/sign/browser-cert csr=not-a-csr common_name=ci-policy-check "$san"
  denied write pki_int/sign/client-cert csr=not-a-csr common_name=ci-policy-check "$san"
done
# pki_node (contract §17): sign node-worker / node-control, cert read,
# revoke, crl/rotate; never node-link, issue, roles or SANs.
allowed write pki_node/sign/node-worker csr=not-a-csr common_name=ci.node.portcullis.internal
allowed write pki_node/sign/node-control csr=not-a-csr common_name=hub.control
allowed read pki_node/cert/ca
allowed write pki_node/revoke serial_number=00:00:00:00
allowed read -format=json pki_node/crl/rotate
denied write pki_node/sign/node-link csr=not-a-csr common_name=link.control
denied write pki_node/issue/node-worker common_name=ci.node.portcullis.internal
denied write pki_node/roles/node-worker max_ttl=87600h
denied write -f pki_node/root/generate/internal common_name=x
for san in alt_names=evil.example ip_sans=10.0.0.1 uri_sans=spiffe://evil other_sans="1.2.3.4;UTF8:evil"; do
  denied write pki_node/sign/node-worker csr=not-a-csr common_name=ci.node.portcullis.internal "$san"
done
denied read sys/auth
denied read sys/mounts
denied policy write evil -
TTL=$(vault token lookup -format=json | jq -r .data.ttl)
[ "$TTL" -gt 0 ] && [ "$TTL" -le 3600 ] || { echo "FAIL: enroll token TTL $TTL not short-lived"; exit 1; }
echo "PASS: enroll token can only use its PKI paths (ttl ${TTL}s)"
