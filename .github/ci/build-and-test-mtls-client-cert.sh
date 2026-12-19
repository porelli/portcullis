#!/usr/bin/env bash
# ci.yml job build-and-test, step "Test mTLS authentication with client cert".
# Moved out of ci.yml (GitHub refuses a workflow file over 500 KB);
# the step runs it from the workspace root with GitHub's default shell
# behaviour (bash -e).
set -e
# The Hub isn't running yet: a policy file v7 (contract §4) like the
# Hub's fresh install writes (the four starting methods, Standard the
# default, every gated core page on Standard; the later steps add
# their keys to it). Without a file group-gate denies everything.
jq -n '{version: 7, methods: ["passkey_device", "passkey_synced", "security_key", "yubikey_cert"],
        templates: {standard: {op: "any", items: [{op: "any", items: ["passkey_synced", "passkey_device", "security_key"]},
                                                  {op: "any", items: ["yubikey_cert"]}]}},
        default: "standard", hosts: {},
        core: ([""] + ["directory.", "hub.", "metrics.", "people.", "traefik."]
               | map({key: (. + "portcullis.local"), value: "standard"}) | from_entries),
        people: {}, add_stronger: false, extra_domains: [],
        vpn: {hosts: {}, server_mode: false, admin_only: false, public_enrol: true, devices_file: "vpn.json"}}' > /tmp/ci-policy-v7.json
docker run --rm -i -v portcullis_hub_data:/d docker.io/library/alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a \
    sh -c 'cat > /d/group-gate-policy.json.tmp && chmod 644 /d/group-gate-policy.json.tmp && mv /d/group-gate-policy.json.tmp /d/group-gate-policy.json' \
  < /tmp/ci-policy-v7.json
# ci-gated has no forward-auth, so the tests send the session headers
# portcullis-auth would set, the access token included: group-gate
# reads only its amr / preferred_username (oauth2-proxy verified it
# upstream), so an unsigned stand-in per sign-in method will do.
# mtls counts only with testuser's own unrevoked cert on the request.
for m in mtls hwk spk; do
  printf 'CI_TOKEN_%s=%s\n' "${m^^}" "$(python3 -c 'import base64, json, sys
b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
print(b({"alg": "HS256", "typ": "JWT"}) + "." + b({"preferred_username": "testuser", "amr": [sys.argv[1]]}) + ".c2ln")' "$m")"
done >> "$GITHUB_ENV"
# shellcheck disable=SC1090
source <(sed 's/^/export /' "$GITHUB_ENV" | grep '^export CI_TOKEN_')
mtls() { curl -s -o /tmp/mtls.out -w '%{http_code}' --cacert certs/ca-chain.crt \
           --resolve "$1:443:127.0.0.1" "${@:2}" "https://$1/" || true; }

code=$(mtls mtls.portcullis.local)
[ "$code" = 000 ] || { echo "FAIL: protected tier accepted a request WITHOUT client cert ($code)"; exit 1; }
echo "PASS: protected tier rejects missing client cert"

code=$(mtls mtls.portcullis.local --cert /tmp/foreign.crt --key /tmp/foreign.key)
[ "$code" = 000 ] || { echo "FAIL: protected tier accepted a cert from a foreign CA ($code)"; exit 1; }
echo "PASS: protected tier rejects foreign-CA client cert"

code=$(mtls gated.portcullis.local --cert /tmp/foreign.crt --key /tmp/foreign.key)
[ "$code" = 000 ] || { echo "FAIL: default tier accepted a cert from a foreign CA ($code)"; exit 1; }
echo "PASS: default tier rejects foreign-CA client cert"

code=$(mtls mtls.portcullis.local --cert /tmp/test-client.crt --key /tmp/test-client.key)
[ "$code" = 200 ] || { echo "FAIL: valid client cert got $code"; cat /tmp/mtls.out; exit 1; }
grep -qi '^X-Forwarded-Tls-Client-Cert-Info:.*SerialNumber' /tmp/mtls.out \
  || { echo "FAIL: backend did not get cert info with SerialNumber"; cat /tmp/mtls.out; exit 1; }
grep -q "^RemoteAddr: $TRAEFIK_IP:" /tmp/mtls.out \
  || { echo "FAIL: backend saw requests from a non-Traefik IP"; cat /tmp/mtls.out; exit 1; }
echo "PASS: valid client cert accepted; backend sees cert info + Traefik's static IP"

code=$(mtls gated.portcullis.local --cert /tmp/test-client.crt --key /tmp/test-client.key)
[ "$code" = 403 ] || { echo "FAIL: group-gated router without a username got $code"; cat /tmp/mtls.out; exit 1; }
echo "PASS: group-gate fails closed without X-Auth-Request-Preferred-Username"
code=$(mtls gated.portcullis.local --cert /tmp/test-client.crt --key /tmp/test-client.key -H 'X-Auth-Request-Preferred-Username: testuser')
if [ "$code" != 403 ] || ! grep -q 'id="stepup-continue"' /tmp/mtls.out; then
  echo "FAIL: a cert without a session (no amr) got $code, want the step-up page"; cat /tmp/mtls.out; exit 1
fi
echo "PASS: a client cert alone is no sign-in: the step-up page"
code=$(mtls gated.portcullis.local -H 'X-Auth-Request-Preferred-Username: testuser' -H "X-Forwarded-Access-Token: $CI_TOKEN_MTLS")
if [ "$code" != 403 ] || ! grep -q 'id="present-certificate"' /tmp/mtls.out; then
  echo "FAIL: an mtls session without the cert on the request got $code, want the present-certificate page"; cat /tmp/mtls.out; exit 1
fi
echo "PASS: an mtls session needs the certificate on the request (mTLS binding)"
code=$(mtls gated.portcullis.local --cert /tmp/test-client.crt --key /tmp/test-client.key -H 'X-Auth-Request-Preferred-Username: testuser' \
         -H "X-Forwarded-Access-Token: $CI_TOKEN_MTLS")
[ "$code" = 200 ] || { echo "FAIL: group-gated router with valid cert got $code"; cat /tmp/mtls.out; exit 1; }
echo "PASS: group-gated router accepts valid, unrevoked cert bound to the mtls session"
