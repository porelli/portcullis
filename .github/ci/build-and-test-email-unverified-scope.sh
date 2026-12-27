#!/usr/bin/env bash
# ci.yml job build-and-test, step "Test the email-unverified scope (email claim, no email_verified)".
# Moved out of ci.yml (GitHub refuses a workflow file over 500 KB);
# the step runs it from the workspace root with GitHub's default shell
# behaviour (bash -e).
set -e
set -o pipefail
# configure is idempotent: a second run must leave the scope with
# exactly its one email mapper.
./portcullis keycloak configure >/dev/null
KC_TOKEN=$(printf '%s' "$KEYCLOAK_ADMIN_PASSWORD" | curl -sf http://127.0.0.1:8080/realms/master/protocol/openid-connect/token \
  --data-urlencode client_id=admin-cli --data-urlencode "username=$KEYCLOAK_ADMIN" \
  --data-urlencode grant_type=password --data-urlencode password@- | jq -r .access_token)
[ -z "$KC_TOKEN" ] || [ "$KC_TOKEN" = null ] || echo "::add-mask::$KC_TOKEN"
kc() { curl -sf -H @<(printf 'Authorization: Bearer %s\n' "$KC_TOKEN") -H 'Content-Type: application/json' "$@"; }
A=http://127.0.0.1:8080/admin/realms/portcullis
SCOPE=$(kc "$A/client-scopes" | jq -c '[.[] | select(.name == "email-unverified")][0] // empty')
[ -n "$SCOPE" ] || { echo "FAIL: email-unverified client scope missing"; exit 1; }
echo "$SCOPE" | jq -e '.protocol == "openid-connect" and .attributes["include.in.token.scope"] == "true"
    and ([.protocolMappers[] | .config["claim.name"]] == ["email"])' >/dev/null \
  || { echo "FAIL: email-unverified scope must have exactly one mapper, for email: $SCOPE"; exit 1; }

# A throwaway LLDAP user with a password and a direct-grant client
# that has email-unverified instead of email.
PW="$(openssl rand -hex 16)Aa1!"; echo "::add-mask::$PW"
LLDAP_TOKEN=$(jq -n '{username: "admin", password: env.LLDAP_ADMIN_PASSWORD}' \
  | curl -sf http://127.0.0.1:17170/auth/simple/login -H 'Content-Type: application/json' -d @- | jq -r .token)
[ -z "$LLDAP_TOKEN" ] || [ "$LLDAP_TOKEN" = null ] || echo "::add-mask::$LLDAP_TOKEN"
jq -n '{query: "mutation { createUser(user: {id: \"scopecheck\", email: \"scopecheck@portcullis.local\"}) { id } }"}' \
  | curl -sf http://127.0.0.1:17170/api/graphql -H @<(printf 'Authorization: Bearer %s\n' "$LLDAP_TOKEN") \
    -H 'Content-Type: application/json' -d @- | jq -e '.errors == null' >/dev/null
# As the CLI does (users.sh): the user's password via LLDAP_USER_PASSWORD,
# the admin JWT read from stdin inside the lldap container. The JWT is
# then lldap_set_password's --token argument: a container process's
# argv is visible from the host (ps) while it runs — the accepted
# exception (short-lived token; the tool has no env/file option).
{ printf '%s\n' "$LLDAP_TOKEN"; printf '%s\n' "$PW"; } | docker compose exec -T lldap sh -c 'read -r T; read -r P; export LLDAP_USER_PASSWORD="$P";
  exec /app/lldap_set_password --base-url http://localhost:17170 --token "$T" --username "$1"' _ scopecheck # secret-argv-ok: inside the lldap container
CS="$(openssl rand -hex 24)"; echo "::add-mask::$CS"
export CS
jq -n '{clientId: "ci-email-unverified", protocol: "openid-connect", publicClient: false,
    secret: env.CS, standardFlowEnabled: false, directAccessGrantsEnabled: true,
    defaultClientScopes: ["basic", "profile", "email-unverified"], optionalClientScopes: []}' \
  | kc -X POST -d @- "$A/clients"
CU=$(kc "$A/clients?clientId=ci-email-unverified" | jq -r '.[0].id')
trap 'kc -X DELETE "$A/clients/$CU" || true' EXIT
kc "$A/clients/$CU/default-client-scopes" | jq -e '[.[].name] | index("email-unverified") and (index("email") | not)' >/dev/null \
  || { echo "FAIL: throwaway client scopes: $(kc "$A/clients/$CU/default-client-scopes" | jq -c '[.[].name]')"; exit 1; }

TOK=$(printf '%s' "$PW" | curl -sf http://127.0.0.1:8080/realms/portcullis/protocol/openid-connect/token \
  -H @<(printf 'Authorization: Basic %s\n' "$(printf '%s' "ci-email-unverified:$CS" | base64 -w0)") --data-urlencode grant_type=password --data-urlencode scope=openid \
  --data-urlencode username=scopecheck --data-urlencode password@-)
claims() { echo "$TOK" | jq -r ".$1" | cut -d. -f2 | tr '_-' '/+' | awk '{while (length($0) % 4) $0 = $0 "="; print}' | base64 -d; }
for t in id_token access_token; do
  claims "$t" | jq -e '.email == "scopecheck@portcullis.local" and (has("email_verified") | not)
      and .preferred_username == "scopecheck"' >/dev/null \
    || { echo "FAIL: $t claims: $(claims "$t" | jq -c '{email, email_verified, preferred_username}')"; exit 1; }
done
AT=$(echo "$TOK" | jq -r .access_token)
curl -sf http://127.0.0.1:8080/realms/portcullis/protocol/openid-connect/userinfo -H @<(printf 'Authorization: Bearer %s\n' "$AT") \
  | jq -e '.email == "scopecheck@portcullis.local" and (has("email_verified") | not)' >/dev/null \
  || { echo "FAIL: userinfo carries email_verified or lacks email"; exit 1; }
echo "PASS: email-unverified scope: email in id/access token and userinfo, no email_verified"

# Control: the built-in email scope does send email_verified=false
# (LLDAP email is never trusted), which is why the scope exists.
kc -X DELETE "$A/clients/$CU/default-client-scopes/$(echo "$SCOPE" | jq -r .id)"
kc -X PUT "$A/clients/$CU/default-client-scopes/$(kc "$A/client-scopes" | jq -r '.[] | select(.name == "email") | .id')"
TOK=$(printf '%s' "$PW" | curl -sf http://127.0.0.1:8080/realms/portcullis/protocol/openid-connect/token \
  -H @<(printf 'Authorization: Basic %s\n' "$(printf '%s' "ci-email-unverified:$CS" | base64 -w0)") --data-urlencode grant_type=password --data-urlencode scope=openid \
  --data-urlencode username=scopecheck --data-urlencode password@-)
claims id_token | jq -e '.email_verified == false' >/dev/null \
  || { echo "FAIL: built-in email scope: $(claims id_token | jq -c '{email, email_verified}')"; exit 1; }
echo "PASS: built-in email scope sends email_verified=false"
