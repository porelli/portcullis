#!/usr/bin/env bash
# ci.yml job build-and-test, step "Test client-cert headers cannot be
# spoofed and path rules see X-Forwarded-Uri": forged client-certificate
# headers never reach group-gate, path_groups see Traefik's
# X-Forwarded-Uri, attribute / impersonation headers come only from
# group-gate, and directory.<domain> redirects to people.<domain>. Runs
# from the workspace root with the job's environment (CI_TOKEN_HWK,
# VAULT_ADDR, /tmp/ci-policy-v7.json). Stricter than the step's old inline
# shell (GitHub's default `bash -e {0}`, without pipefail).
set -eo pipefail

# (the gated router has no forward-auth: the username header is the test's)
# (a security-key session: the stand-in token of the mTLS step)
gated() { curl -s -o /dev/null -w '%{http_code}' --cacert certs/ca-chain.crt \
            --resolve "gated.portcullis.local:443:127.0.0.1" -H 'X-Auth-Request-Preferred-Username: testuser' \
            -H "X-Forwarded-Access-Token: $CI_TOKEN_HWK" "${@:2}" "https://gated.portcullis.local$1" || true; }
policy() { docker run --rm -i -v portcullis_hub_data:/d docker.io/library/alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a \
             sh -c 'cat > /d/group-gate-policy.json.tmp && chmod 644 /d/group-gate-policy.json.tmp && mv /d/group-gate-policy.json.tmp /d/group-gate-policy.json'; }
VAULT_TOKEN=$(jq -r .root_token secrets/vault-init.json); export VAULT_TOKEN
echo "::add-mask::$VAULT_TOKEN"
# Revoke a throwaway cert, then CLAIM it in spoofed headers (no TLS
# client cert). If Traefik passed them through, group-gate would deny.
openssl ecparam -name prime256v1 -genkey -noout -out /tmp/spoof.key
openssl req -new -key /tmp/spoof.key -subj "/CN=testuser" -out /tmp/spoof.csr
SN=$(vault write -format=json pki_int/sign/client-cert csr="$(cat /tmp/spoof.csr)" common_name=testuser ttl=1h | jq -r .data.serial_number)
./portcullis cert revoke --yes "$SN" >/dev/null
DEC=$(python3 -c "print(int('${SN//:/}', 16))")
INFO="Subject%3D%22CN%3Dtestuser%22%3BSerialNumber%3D%22$DEC%22"
for h in "X-Forwarded-Tls-Client-Cert-Info: $INFO" "X_Forwarded_Tls_Client_Cert_Info: $INFO" "X-Forwarded-Tls-Client-Cert: MIIB"; do
  code=$(gated / -H "$h")
  [ "$code" = 200 ] || { echo "FAIL: spoofed '$h' reached group-gate ($code)"; docker compose logs --tail=10 group-gate; exit 1; }
done
echo "PASS: Traefik strips client-supplied client-cert headers (incl. aliases)"

# path_groups through Traefik: group-gate only sees the path via
# X-Forwarded-Uri set by Traefik's forwardAuth.
jq '. + {groups: {"gated.portcullis.local": "users_ci"}, path_groups: {"gated.portcullis.local": [{prefix: "/admin", group: "admin_ci"}]}}' \
  /tmp/ci-policy-v7.json | policy
# (the gated router has no forward-auth, so the groups header is the test's)
for p in /admin /admin/x /%61dmin //admin /x/../admin /ADMIN '/admin;x=1' /admin%2fx; do
  code=$(gated "$p" --path-as-is -H 'X-Auth-Request-Groups: users_ci')
  [ "$code" = 403 ] || { echo "FAIL: $p without admin_ci got $code"; docker compose logs --tail=10 group-gate; exit 1; }
done
[ "$(gated /admin -H 'X-Auth-Request-Groups: users_ci,admin_ci')" = 200 ] || { echo "FAIL: admin_ci denied"; exit 1; }
[ "$(gated /administrator -H 'X-Auth-Request-Groups: users_ci')" = 200 ] || { echo "FAIL: /administrator denied"; exit 1; }
[ "$(gated /x%00 --path-as-is -H 'X-Auth-Request-Groups: users_ci')" = 403 ] || { echo "FAIL: NUL path allowed"; exit 1; }
[ "$(gated / -H 'X-Auth-Request-Groups: other')" = 403 ] || { echo "FAIL: host group not enforced"; exit 1; }
policy < /tmp/ci-policy-v7.json
echo "PASS: path_groups enforced on Traefik's X-Forwarded-Uri (bypass variants denied)"

# Attribute headers (contract §5): group-gate's reach the app, the
# client's never do (whoami echoes the request headers).
printf '%s' '{"version":2,"fields":{"city":"City"},"users":{"testuser":{"city":["Milan"]}},"hosts":{"gated.portcullis.local":{"Gated-Role":{"testuser":"Admin, Ops"}},"other.portcullis.local":{"Other-Role":{"testuser":"x"}}}}' \
  | docker run --rm -i -v portcullis_hub_data:/d docker.io/library/alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a \
      sh -c 'cat > /d/user-attributes.json && chmod 644 /d/user-attributes.json'
curl -s --cacert certs/ca-chain.crt --resolve "gated.portcullis.local:443:127.0.0.1" \
  -H 'X-Auth-Request-Preferred-Username: testuser' -H "X-Forwarded-Access-Token: $CI_TOKEN_HWK" -H 'X-Forwarded-Attr-City: Forged' -H 'X-Forwarded-Attr-Forged: x' \
  -H 'x-forwarded-attr-lower: x' -H 'X-Forwarded-Impersonator: root' -H "X-Forwarded-Impersonation: 0f3c$(printf 'a%.0s' $(seq 28))" \
  -H 'x-forwarded-impersonation: lower' https://gated.portcullis.local/ > /tmp/attrs.out || true
grep -qx 'X-Forwarded-Attr-City: Milan' <(tr -d '\r' < /tmp/attrs.out) || { echo "FAIL: attribute header missing"; cat /tmp/attrs.out; exit 1; }
# Per-host header (v2 `hosts`): this host's only, sent verbatim.
grep -qx 'X-Forwarded-Attr-Gated-Role: Admin, Ops' <(tr -d '\r' < /tmp/attrs.out) || { echo "FAIL: per-host attribute header missing"; cat /tmp/attrs.out; exit 1; }
if grep -qi 'Other-Role' /tmp/attrs.out; then echo "FAIL: another host's attribute header reached the app"; cat /tmp/attrs.out; exit 1; fi
if grep -qi 'Forged\|attr-lower' /tmp/attrs.out; then echo "FAIL: client-sent X-Forwarded-Attr-* reached the app"; cat /tmp/attrs.out; exit 1; fi
# Sign-in part 3 (contract §5): group-gate's impersonation headers only; client copies deleted.
if grep -qi 'Impersonat' /tmp/attrs.out; then echo "FAIL: a client-sent X-Forwarded-Impersonat* reached the app"; cat /tmp/attrs.out; exit 1; fi
echo "PASS: attribute headers from user-attributes.json; client copies (and of the impersonation headers) stripped"

# directory.<domain> redirects to the Hub's directory (people.<domain>).
loc=$(curl -s -o /dev/null -w '%{redirect_url}' --cacert certs/ca-chain.crt \
        --resolve "directory.portcullis.local:443:127.0.0.1" https://directory.portcullis.local/x || true)
[ "$loc" = "https://people.portcullis.local/" ] || { echo "FAIL: directory.<domain> redirects to '$loc'"; exit 1; }
echo "PASS: directory.<domain> → https://people.<domain>/"
