# shellcheck shell=bash
#
# `portcullis keycloak configure` and `portcullis oidc register`.
#
# Keycloak's admin API is reached on the loopback publish
# (127.0.0.1:8080), bypassing Traefik. Passwords, client secrets and the
# admin bearer token never appear on a command line: request bodies go to
# curl on stdin (-d @-) and the Authorization header through a
# process-substitution file (-H @/dev/fd/N).

KC_REALM="portcullis"

# AI support (contract §8 "Connection length and rotation"): the realm's
# offline-session upper bounds (30 d idle, 90 d max; the Hub sets shorter
# values per AI client). Refresh-token rotation stays OFF, pinned: Keycloak
# 26.8 has no per-client "revoke refresh token" (the client-policy executor
# suppress-refresh-token-rotation only drops the new token from the answer;
# reuse is still enforced realm-wide), and realm-wide rotation breaks
# forward-auth: oauth2-proxy's cookie sessions refreshed once a minute
# without a lock, so of two concurrent requests on one cookie the second
# presented the already-used refresh token and was sent to sign in (CI
# e2e-login refresh_rotation failed with it on). The session store
# (`sessions`) now gives refreshes a lock, but rotation stays off until a
# run proves it. Same values as
# realm-export.json (imported only into a new realm); pushed on every run.
# Never touched here: the Hub's AI clients (attribute
# portcullis.hub.template = portcullis-ai) and its mcp:* client scopes —
# nothing below reads, rewrites or deletes them.
# shellcheck disable=SC2034  # read by the tests
KC_REALM_TOKEN_SETTINGS='{"offlineSessionIdleTimeout": 2592000, "offlineSessionMaxLifespanEnabled": true, "offlineSessionMaxLifespan": 7776000, "revokeRefreshToken": false, "refreshTokenMaxReuse": 0}'

# Sign-in methods (contract §8.1, plan D6): no Level-of-Authentication map
# (the flows have no LoA conditions; the extension's providers decide), and
# brute-force protection for the password form (a lockout grows by 60 s per
# failure after 10, up to 15 min; never permanent). The passwordless WebAuthn
# policy asks for direct attestation (the extension classifies the passkey),
# allows any attachment, and requires a resident key and user verification.
# Same values as realm-export.json; pushed on every run.
# shellcheck disable=SC2034  # read by the tests
# webAuthnPolicyPasswordlessRpEntityName must be in the body: Keycloak 26.8's
# realm update applies the passwordless policy only when it is set and
# non-empty (DefaultExportImportManager.updateRealm), else the whole policy
# is silently kept (a 204 all the same).
KC_REALM_SIGNIN_SETTINGS='{"attributes": {"acr.loa.map": "{}"}, "bruteForceProtected": true, "permanentLockout": false, "failureFactor": 10, "waitIncrementSeconds": 60, "maxFailureWaitSeconds": 900, "webAuthnPolicyPasswordlessRpEntityName": "Portcullis", "webAuthnPolicyPasswordlessAttestationConveyancePreference": "direct", "webAuthnPolicyPasswordlessAuthenticatorAttachment": "not specified", "webAuthnPolicyPasswordlessRequireResidentKey": "Yes", "webAuthnPolicyPasswordlessUserVerificationRequirement": "required"}'

# Authenticator-app codes (contract §8.1 "Authenticator-app codes"): the
# realm OTP policy every common app computes (HMAC-SHA1, 6 digits, 30 s),
# one step of clock drift each way, each code accepted once. Same values as
# realm-export.json; pushed with the realm PUT on every run, read back
# (kc_otp_policy_drift) and a difference fails configure. Keycloak 26.8's
# realm update applies the OTP policy only when otpPolicyType is in the body
# and builds the whole policy from the body, so all seven always go together.
# shellcheck disable=SC2034  # read by the tests
KC_REALM_OTP_SETTINGS='{"otpPolicyType": "totp", "otpPolicyAlgorithm": "HmacSHA1", "otpPolicyDigits": 6, "otpPolicyPeriod": 30, "otpPolicyLookAheadWindow": 1, "otpPolicyCodeReusable": false, "otpPolicyInitialCounter": 0}'
# The two required actions behind adding / replacing (CONFIGURE_TOTP, the
# extension's override) and removing (delete_credential) an authenticator
# app: <alias>:<priority> (CONFIGURE_TOTP after the passkey action's 80,
# before the impersonation notice's 90). Both ask for a sign-in within the
# last KC_OTP_MAX_AUTH_AGE seconds (Keycloak re-authenticates first).
KC_OTP_ACTIONS="CONFIGURE_TOTP:85 delete_credential:100"
KC_OTP_MAX_AUTH_AGE=300

kc_url() { echo "${KEYCLOAK_URL:-http://127.0.0.1:8080}"; }

# kc_login — sets KC_TOKEN (admin-cli password grant on the master realm).
kc_login() {
  env_require KEYCLOAK_ADMIN_PASSWORD
  KC_TOKEN="$(printf '%s' "$KEYCLOAK_ADMIN_PASSWORD" | curl -sk --max-time 20 \
    "$(kc_url)/realms/master/protocol/openid-connect/token" \
    --data-urlencode "client_id=admin-cli" \
    --data-urlencode "username=${KEYCLOAK_ADMIN:-admin}" \
    --data-urlencode "grant_type=password" \
    --data-urlencode "password@-" | jq -r '.access_token // empty' 2>/dev/null || true)"
  [ -n "$KC_TOKEN" ] || fail "Could not authenticate to Keycloak at $(kc_url) as ${KEYCLOAK_ADMIN:-admin}. Is it running (portcullis status)?"
  KC_TOKEN_AT=$SECONDS
}

# _kc_fresh — admin-cli tokens live 60 s: log in again before they expire
# (in a $(...) subshell the new token only lives for that call).
_kc_fresh() {
  if [ -n "${KC_TOKEN_AT:-}" ] && [ $(( SECONDS - KC_TOKEN_AT )) -gt 40 ]; then kc_login; fi
}

# kc_get <path> — GET JSON from the admin API (path relative to /admin/realms).
kc_get() {
  _kc_fresh
  curl -sk --max-time 20 -H @<(printf 'Authorization: Bearer %s\n' "$KC_TOKEN") \
    "$(kc_url)/admin/realms$1"
}

# kc_send <METHOD> <path> — body on stdin (empty for none); prints HTTP code.
kc_send() {
  _kc_fresh
  curl -sk --max-time 20 -o /dev/null -w '%{http_code}' -X "$1" \
    -H @<(printf 'Authorization: Bearer %s\n' "$KC_TOKEN") \
    -H 'Content-Type: application/json' --data-binary @- \
    "$(kc_url)/admin/realms$2"
}

# kc_passkey_policy_drift — how the realm's passwordless WebAuthn policy
# differs from KC_REALM_SIGNIN_SETTINGS (contract §8.1 "Passkey kinds"):
# one "<setting> <value> (wanted <value>)" line per mismatch (attestation,
# attachment, resident key, user verification), "the realm can't be read"
# when it can't be (never empty then); nothing when it matches. With any
# conveyance but direct the browser zeroes the AAGUID and sends no
# attestation, so the extension counts every new passkey as synced.
kc_passkey_policy_drift() {
  kc_get "/$KC_REALM" 2>/dev/null | jq -rs --argjson w "$KC_REALM_SIGNIN_SETTINGS" '
      .[0] | if type != "object" or (.realm // "") == "" then "the realm can'"'"'t be read"
      else
        [["webAuthnPolicyPasswordlessAttestationConveyancePreference", "attestation"],
         ["webAuthnPolicyPasswordlessAuthenticatorAttachment", "attachment"],
         ["webAuthnPolicyPasswordlessRequireResidentKey", "resident key"],
         ["webAuthnPolicyPasswordlessUserVerificationRequirement", "user verification"]][] as [$k, $l]
        | select((.[$k] // "") != $w[$k])
        | "\($l) \(.[$k] // "unset" | if . == "" then "unset" else . end) (wanted \($w[$k]))"
      end' 2>/dev/null || echo "the realm can't be read"
}

# kc_passkey_actions_drift — the registration required actions (contract
# §8.1): webauthn-register-passwordless enabled (the extension's
# registration), the stock two-factor webauthn-register disabled. One line
# per mismatch or unreadable action; nothing when both are right.
kc_passkey_actions_drift() {
  local ra want
  for ra in webauthn-register-passwordless:true webauthn-register:false; do
    want="${ra#*:}" ra="${ra%%:*}"
    kc_get "/$KC_REALM/authentication/required-actions/$ra" 2>/dev/null | jq -rs --arg a "$ra" --argjson w "$want" '
        def state: if . then "enabled" else "disabled" end;
        .[0] | if type != "object" or (.enabled | type) != "boolean" then "required action \($a) can'"'"'t be read"
        elif .enabled != $w then "required action \($a) \(.enabled | state) (wanted \($w | state))"
        else empty end' 2>/dev/null || echo "required action $ra can't be read"
  done
}

# kc_otp_policy_drift — how the realm's OTP policy and the two
# authenticator-app required actions differ from KC_REALM_OTP_SETTINGS /
# KC_OTP_ACTIONS (contract §8.1 "Authenticator-app codes"): one
# "<setting> <value> (wanted <value>)" line per differing setting, by name
# (the seven otpPolicy* values, then each action's max_auth_age), a line
# per action that is missing, disabled, a default action or at another
# priority than KC_OTP_ACTIONS', "… can't be read" when the realm
# or an action can't be (never empty then); nothing when everything agrees.
kc_otp_policy_drift() {
  kc_get "/$KC_REALM" 2>/dev/null | jq -rs --argjson w "$KC_REALM_OTP_SETTINGS" '
      .[0] | if type != "object" or (.realm // "") == "" then "the realm can'"'"'t be read"
      else . as $r | $w | keys_unsorted[] as $k
        | select($r[$k] != $w[$k])
        | "\($k) \($r[$k] // "unset" | tostring) (wanted \($w[$k] | tostring))"
      end' 2>/dev/null || echo "the realm can't be read"
  local ra prio
  for ra in $KC_OTP_ACTIONS; do
    prio="${ra#*:}" ra="${ra%%:*}"
    # A default action would put authenticator setup on every new user.
    kc_get "/$KC_REALM/authentication/required-actions/$ra" 2>/dev/null | jq -rs --arg a "$ra" --argjson p "$prio" '
        .[0] | if type != "object" or (.alias // "") == "" then "required action \($a) missing (wanted enabled)"
        else
          (if .enabled != true then "required action \($a) disabled (wanted enabled)" else empty end),
          (if .defaultAction == true then "required action \($a) is a default action (wanted not)" else empty end),
          (if .priority != $p then "required action \($a) priority \(.priority // "unset" | tostring) (wanted \($p))" else empty end)
        end' 2>/dev/null || echo "required action $ra can't be read"
    kc_get "/$KC_REALM/authentication/required-actions/$ra/config" 2>/dev/null | jq -rs --arg a "$ra" --arg w "$KC_OTP_MAX_AUTH_AGE" '
        .[0] | if type != "object" then "required action \($a) config can'"'"'t be read"
        elif ((.config // {}) | type) != "object" then "required action \($a) config can'"'"'t be read"
        elif (.config.max_auth_age // "") != $w then "\($a) max_auth_age \(.config.max_auth_age // "unset" | tostring) (wanted \($w))"
        else empty end' 2>/dev/null || echo "required action $ra config can't be read"
  done
}

# _kc_otp_actions — registers CONFIGURE_TOTP and delete_credential when the
# realm lacks them (POST /authentication/register-required-action: a realm
# imported before they were in realm-export.json), keeps them enabled, not
# default actions, at their priority, and PUTs their config
# {"config":{"max_auth_age":"300"}}. configure reads all of it back with
# kc_otp_policy_drift and fails on any difference.
_kc_otp_actions() {
  local ra prio name cur code
  for ra in $KC_OTP_ACTIONS; do
    prio="${ra#*:}" ra="${ra%%:*}"
    case "$ra" in CONFIGURE_TOTP) name="Configure OTP" ;; *) name="Delete Credential" ;; esac
    cur="$(kc_get "/$KC_REALM/authentication/required-actions/$ra")"
    if ! printf '%s' "$cur" | jq -e --arg a "$ra" 'type == "object" and .alias == $a' >/dev/null 2>&1; then
      code="$(jq -nc --arg a "$ra" --arg n "$name" '{providerId: $a, name: $n}' \
        | kc_send POST "/$KC_REALM/authentication/register-required-action")"
      _kc_report "$ra required action registered" "$code" 204 201 || true
      cur="$(kc_get "/$KC_REALM/authentication/required-actions/$ra")"
    fi
    if ! printf '%s' "$cur" | jq -e --argjson p "$prio" '.enabled == true and .defaultAction == false and .priority == $p' >/dev/null 2>&1; then
      code="$(jq -nc --arg c "$cur" --arg a "$ra" --arg n "$name" --argjson p "$prio" \
          '((try ($c | fromjson) catch {}) | if type == "object" then . else {} end)
           + {alias: $a, providerId: $a, enabled: true, defaultAction: false, priority: $p} | .name //= $n' \
        | kc_send PUT "/$KC_REALM/authentication/required-actions/$ra")"
      _kc_report "$ra required action enabled (priority $prio)" "$code" 204 || true
    fi
    code="$(jq -nc --arg m "$KC_OTP_MAX_AUTH_AGE" '{config: {max_auth_age: $m}}' \
      | kc_send PUT "/$KC_REALM/authentication/required-actions/$ra/config")"
    _kc_report "$ra: a sign-in within the last $KC_OTP_MAX_AUTH_AGE s first" "$code" 204 || true
  done
}

# _kc_report <label> <code> <ok-codes...>
_kc_report() {
  local label="$1" code="$2" c
  shift 2
  for c in "$@"; do
    [ "$code" = "$c" ] && { echo "    $label: ok (HTTP $code)"; return 0; }
  done
  warn "    $label: unexpected HTTP $code"
  return 1
}

# _kc_ldap_patch <base-dn>: the LDAP federation component (JSON on stdin)
# with what `keycloak configure` enforces on every run (idempotent): DN +
# bind credential (env LLDAP_PASS), trustEmail off, the Hub's service
# account filtered out, and cachePolicy NO_CACHE — Keycloak's default user
# cache would keep a user's LDAP groups and attributes (attr_* claims)
# stale until eviction or the daily changed-users sync; with NO_CACHE a
# group or attribute change in LLDAP is visible at the next token refresh.
# Users and groups deleted straight in LLDAP don't linger in Keycloak:
# removeInvalidUsersEnabled — Keycloak deletes its copy of a federated user
# when a lookup finds the LDAP entry gone (Keycloak's LDAP sync itself
# never removes users; the Hub lists all users every 15 min, so each is
# looked up); an LDAP error keeps the user. fullSyncPeriod 1 h — every
# sync runs the group mapper first, which (drop.non.existing.groups.during
# .sync, _kc_group_mapper_patch) deletes the Keycloak groups LLDAP no
# longer has. Neither can touch core's own accounts: READ_ONLY never
# writes LDAP, local (non-federated) users and the master realm's admin
# are never validated against LDAP, and the Hub's service account is
# filtered out of the federation on purpose (its copy is removed below).
# uuidLDAPAttribute entryUUID: Keycloak links its copy of a user (and so
# the user id = every token's `sub`, sessions, consents, passkeys) to
# LLDAP's immutable per-account uuid, never the username — an account
# deleted and re-created under the same name is a new person: the old
# copy fails validation (LDAP_ID mismatch) and is removed, the new one is
# imported with a new id. A copy linked by an earlier uuid attribute fails
# validation the same way and is replaced at its next lookup (the
# operator procedure for an existing deployment is in the docs repo's
# hardening page).
# connectionTimeout / readTimeout 5 s (Task 33b VM run 46211127155): a
# pooled connection to an lldap pod whose node was reset (no FIN or RST)
# hung a token request for 21 s with no timeout set; now an LDAP call
# fails within 5 s and the next one opens a fresh connection (and the
# pool drops idle ones after 10 s: Keycloak's JAVA_OPTS_APPEND,
# -Dcom.sun.jndi.ldap.connect.pool.timeout=10000, compose and the chart;
# Task 33b ruling: a bind LLDAP failed late after a Postgres failover
# leaves an unbound pooled connection, so they mustn't live long; 5 s
# cost +394 ms on an idle sign-in's median, over the 150 ms the ruling
# allows, so 10 s).
_kc_ldap_patch() {
  jq --arg b "$1" '
    .config.usersDn = ["ou=people," + $b] |
    .config.bindDn = ["uid=admin,ou=people," + $b] |
    .config.bindCredential = [env.LLDAP_PASS] |
    .config.trustEmail = ["false"] |
    .config.customUserSearchFilter = ["(!(uid=portcullis-hub))"] |
    .config.cachePolicy = ["NO_CACHE"] |
    .config.editMode = ["READ_ONLY"] |
    .config.removeInvalidUsersEnabled = ["true"] |
    .config.fullSyncPeriod = ["3600"] |
    .config.uuidLDAPAttribute = ["entryUUID"] |
    .config.connectionPooling = ["true"] |
    .config.connectionTimeout = ["5000"] |
    .config.readTimeout = ["5000"]'
}

# _kc_group_mapper_patch <base-dn>: the LDAP group mapper (JSON on stdin):
# groups.dn, READ_ONLY, and Keycloak groups LLDAP no longer has dropped at
# every sync (the realm has no Keycloak-only groups: every group is an
# LLDAP group).
_kc_group_mapper_patch() {
  jq --arg b "$1" '
    .config["groups.dn"] = ["ou=groups," + $b] |
    .config.mode = ["READ_ONLY"] |
    .config["drop.non.existing.groups.during.sync"] = ["true"]'
}

# _kc_fwd_patch <domain>: the portcullis-forward-auth client (JSON on stdin)
# as `keycloak configure` wants it: no default acr (sign-in methods: the
# step-up asks with pc_method, contract §8.1; "" removes the attribute),
# PKCE S256 required (both
# oauth2-proxy services send it, oauth2-proxy/alpha.yaml: an authorization
# code sent to a stale or foreign callback is useless without the
# verifier), the acr scope, and the redirect URIs =
# https://auth.<domain>/oauth2/callback plus every
# https://<valid hostname>/oauth2/callback already there. The Hub keeps one
# per extra-domain host (forward-auth-ext, contract §5) and OWNS pruning
# them (instance disable/delete, hostname changes): configure can't tell a
# current one from a stale one, so it keeps them all. The realm export's
# placeholder host is dropped. post.logout.redirect.uris = exactly the
# Signed out page https://<domain>/signed-out (contract §5 "Sign out": the
# sign-out never sends the browser through Keycloak's end-session page,
# and a hand-made one with this client can land only there).
_kc_fwd_patch() {
  jq --arg d "$1" '
    .attributes = ((.attributes // {}) + {"default.acr.values": "", "pkce.code.challenge.method": "S256",
                                          "post.logout.redirect.uris": ("https://" + $d + "/signed-out")}) |
    .defaultClientScopes = ((.defaultClientScopes // []) + ["acr"] | unique) |
    .redirectUris = (["https://auth." + $d + "/oauth2/callback"]
      + [(.redirectUris // [])[] | strings
         | select(test("^https://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/oauth2/callback$"))
         | select(length <= 277)
         | select(. != "https://auth.portcullis.local/oauth2/callback")]
      | unique)'
}

# Marker client scope of the invite IdP's post-broker flow
# (portcullis-invite-session, realm-export.json): an invite login completes
# only for a client that has it as a default scope, i.e. only for
# portcullis-forward-auth (where setup links start: enroll/src/invite/ →
# auth.<domain>/oauth2/start?kc_idp_hint=portcullis-invite). Keycloak's
# broker endpoint finishes a brokered login through the post-broker flow,
# not the client's browser flow, so without it an unused link could sign
# in once to a client whose own flow would refuse the user (the Hub's
# access-role clients, contract §8). No mappers, not in tokens.
KC_INVITE_CLIENT_SCOPE="portcullis-invite-client"

# _kc_invite_client_scope — create the scope if missing; make it a default
# scope of portcullis-forward-auth and of NO other client (default or
# optional), and never a realm default (new clients would inherit it).
_kc_invite_client_scope() {
  local scope_id code cid fwd kind
  info "Ensuring the $KC_INVITE_CLIENT_SCOPE client scope (setup links only through forward-auth)..."
  scope_id="$(kc_get "/$KC_REALM/client-scopes" | jq -r --arg n "$KC_INVITE_CLIENT_SCOPE" '.[]? | select(.name == $n) | .id' | head -n1)"
  if [ -z "$scope_id" ]; then
    code="$(jq -nc --arg n "$KC_INVITE_CLIENT_SCOPE" '{name: $n, protocol: "openid-connect",
        description: "Marker: invite (setup link) logins complete only for clients with this default scope (portcullis-forward-auth)",
        attributes: {"include.in.token.scope": "false", "display.on.consent.screen": "false"}}' \
      | kc_send POST "/$KC_REALM/client-scopes")"
    _kc_report "$KC_INVITE_CLIENT_SCOPE scope" "$code" 201 || return 0
    scope_id="$(kc_get "/$KC_REALM/client-scopes" | jq -r --arg n "$KC_INVITE_CLIENT_SCOPE" '.[]? | select(.name == $n) | .id' | head -n1)"
    [ -n "$scope_id" ] || { warn "    $KC_INVITE_CLIENT_SCOPE scope not found after create — setup links are refused"; return 0; }
  fi
  for kind in default-default-client-scopes default-optional-client-scopes; do
    if kc_get "/$KC_REALM/$kind" | jq -e --arg id "$scope_id" 'any(.[]?; .id == $id)' >/dev/null; then
      code="$(kc_send DELETE "/$KC_REALM/$kind/$scope_id" < /dev/null)"
      _kc_report "$KC_INVITE_CLIENT_SCOPE: not a realm $kind" "$code" 204 || true
    fi
  done
  fwd="$(kc_get "/$KC_REALM/clients?clientId=portcullis-forward-auth" | jq -r '.[0].id // empty')"
  for cid in $(kc_get "/$KC_REALM/clients?max=-1" | jq -r '.[]?.id'); do
    if [ "$cid" = "$fwd" ]; then
      code="$(kc_send PUT "/$KC_REALM/clients/$cid/default-client-scopes/$scope_id" < /dev/null)"
      _kc_report "$KC_INVITE_CLIENT_SCOPE: default scope of portcullis-forward-auth" "$code" 204 || true
      continue
    fi
    for kind in default-client-scopes optional-client-scopes; do
      if kc_get "/$KC_REALM/clients/$cid/$kind" | jq -e --arg id "$scope_id" 'any(.[]?; .id == $id)' >/dev/null; then
        code="$(kc_send DELETE "/$KC_REALM/clients/$cid/$kind/$scope_id" < /dev/null)"
        _kc_report "$KC_INVITE_CLIENT_SCOPE: removed from client $cid ($kind)" "$code" 204 || true
      fi
    done
  done
  [ -n "$fwd" ] || warn "    client portcullis-forward-auth not found (run: ./portcullis oidc register) — setup links are refused until it has the $KC_INVITE_CLIENT_SCOPE scope"
}

keycloak_configure() {
  local wipe="$1" realm code comp ldap_id mapper fwd_uuid scope_id execs flow
  require_cmd curl jq
  kc_login
  local base_dn="${LLDAP_BASE_DN:-dc=portcullis,dc=local}" domain="${PORTCULLIS_DOMAIN:-portcullis.local}"

  # Last resort: flow changes are applied by _kc_sync_flow below. Wiping
  # deletes Keycloak's copy of every user incl. their passkeys (LLDAP keeps
  # the accounts); clients are re-registered by `portcullis oidc register`.
  if [ "$wipe" = true ]; then
    warn "--wipe-realm: deleting realm $KC_REALM before import"
    code="$(kc_send DELETE "/$KC_REALM" < /dev/null)"
    _kc_report "delete realm" "$code" 204 404 || true
  fi

  info "Importing realm $KC_REALM..."
  # realm-export.json keeps LLDAP_*_PLACEHOLDER values (it is git-tracked);
  # substitute in memory only, no secret is ever written to the repo.
  # (Keycloak's own --import-realm at first start loads the file verbatim;
  # the LDAP component is patched below and the client secret is pushed by
  # `portcullis oidc register`.)
  realm="$(LLDAP_PASS="${LLDAP_ADMIN_PASSWORD:-}" FWD_SECRET="${FORWARD_AUTH_CLIENT_SECRET:-}" jq --arg b "$base_dn" '
      walk(if type == "string" then
             gsub("LLDAP_BASE_DN_PLACEHOLDER"; $b) | gsub("LLDAP_PASSWORD_PLACEHOLDER"; env.LLDAP_PASS)
             | gsub("FORWARD_AUTH_CLIENT_SECRET_PLACEHOLDER"; env.FWD_SECRET)
           else . end)' "$PORTCULLIS_ROOT/keycloak/realm-export.json")" || fail "cannot read keycloak/realm-export.json"
  code="$(printf '%s' "$realm" | kc_send POST "")"
  case "$code" in
    201) echo "    realm created" ;;
    409) echo "    realm already exists (auto-imported at first start; --wipe-realm rebuilds it)" ;;
    *) warn "    realm import: unexpected HTTP $code" ;;
  esac

  info "Pointing the LDAP federation at LLDAP..."
  # Keycloak's own --import-realm loads the file verbatim, placeholders
  # included; patch DN + bind credential onto the component (plus the user
  # filter that keeps the Hub's service account out). trustEmail
  # stays off: LLDAP lets users edit their own mail, so it is never
  # asserted as verified (identity is the username, see oauth2-proxy/alpha.yaml).
  comp="$(kc_get "/$KC_REALM/components" | jq '[.[] | select(.providerId == "ldap")][0] // empty')"
  if [ -n "$comp" ]; then
    ldap_id="$(printf '%s' "$comp" | jq -r .id)"
    code="$(printf '%s' "$comp" | LLDAP_PASS="${LLDAP_ADMIN_PASSWORD:-}" _kc_ldap_patch "$base_dn" | kc_send PUT "/$KC_REALM/components/$ldap_id")"
    _kc_report "LDAP base DN + bind credential, portcullis-hub excluded, no cache, users gone from LLDAP removed, hourly sync, linked by entryUUID" "$code" 204 || true
    # The Hub's LLDAP service account (lldap_admin) must never sign in
    # through the gateway: the user filter above keeps it out of the
    # federation; drop a copy imported before the filter existed.
    local hub_kc
    hub_kc="$(kc_get "/$KC_REALM/users?username=portcullis-hub&exact=true" | jq -r '.[0].id // empty' 2>/dev/null || true)"
    if [ -n "$hub_kc" ]; then
      code="$(kc_send DELETE "/$KC_REALM/users/$hub_kc" < /dev/null)"
      _kc_report "remove Keycloak's copy of portcullis-hub" "$code" 204 404 || true
    fi
    mapper="$(kc_get "/$KC_REALM/components?parent=$ldap_id" | jq '[.[] | select(.providerId == "group-ldap-mapper")][0] // empty')"
    if [ -n "$mapper" ]; then
      code="$(printf '%s' "$mapper" | _kc_group_mapper_patch "$base_dn" \
        | kc_send PUT "/$KC_REALM/components/$(printf '%s' "$mapper" | jq -r .id)")"
      _kc_report "group mapper groups.dn, groups gone from LLDAP dropped at sync" "$code" 204 || true
    fi
  else
    warn "    no LDAP federation component found in realm $KC_REALM"
  fi

  info "Setting the sign-in settings (no LoA map, brute force, passkey and OTP policies), offline-session bounds, refresh-token reuse and the browser flow..."
  # Only switch browserFlow if it is unset or the realm's built-in value;
  # an operator's custom flow is preserved.
  # sslRequired=external: browsers only reach Keycloak through Traefik
  # (HTTPS; proxy headers trusted from Traefik only), and "all" would also
  # refuse the invite identity provider's back-channel URLs on the private
  # network (http://enroll:8445, Keycloak's URL check resolves the host).
  code="$(kc_get "/$KC_REALM" | jq --argjson tok "$KC_REALM_TOKEN_SETTINGS" --argjson signin "$KC_REALM_SIGNIN_SETTINGS" \
      --argjson otp "$KC_REALM_OTP_SETTINGS" '
      {sslRequired: "external"} + $signin + $otp + $tok +
      (if ((.browserFlow // "") == "" or .browserFlow == "portcullis-browser-flow")
       then {browserFlow: "portcullis-universal"} else {} end) +
      # Login theme: unique passkey labels, so a second key (recovery) can be
      # registered; an operator-chosen theme other than the defaults is kept.
      (if ((.loginTheme // "") | IN("", "keycloak", "keycloak.v2")) then {loginTheme: "portcullis"} else {} end)' | kc_send PUT "/$KC_REALM")"
  _kc_report "realm attributes" "$code" 204 || true
  # Fail closed (contract §8.1 "Passkey kinds"): Keycloak answers 204 even
  # when it kept the passwordless policy, and with any conveyance but
  # direct every new passkey counts as synced. Read it back.
  local drift
  drift="$(kc_passkey_policy_drift)"
  if [ -n "$drift" ]; then
    fail "the realm's passkey policy is still not the one Portcullis needs after the update: $(printf '%s' "$drift" | paste -sd, - | sed 's/,/, /g'). New passkeys can't be told apart (each one counts as synced). Check Keycloak (is the portcullis-keycloak image running?), then run ./portcullis keycloak configure again."
  fi
  echo "    passkey policy: direct attestation, any attachment, resident key and user verification required"

  info "Syncing the authentication flows from realm-export.json..."
  for flow in $KC_EXPORT_FLOWS; do _kc_sync_flow "$flow" || true; done
  _kc_pin_bindings
  _kc_invite_idp
  _kc_enroll_client
  # The extension's registration action (contract §8.1) overrides both
  # stock ids; Portcullis registers passkeys only through the passwordless
  # one, so the two-factor webauthn-register stays disabled.
  local ra want
  for ra in webauthn-register-passwordless:true webauthn-register:false; do
    want="${ra#*:}" ra="${ra%%:*}"
    code="$(kc_get "/$KC_REALM/authentication/required-actions/$ra")"
    if printf '%s' "$code" | jq -e --argjson w "$want" '.enabled != $w or .defaultAction != false' >/dev/null 2>&1; then
      code="$(printf '%s' "$code" | jq -c --argjson w "$want" '.enabled = $w | .defaultAction = false' \
        | kc_send PUT "/$KC_REALM/authentication/required-actions/$ra")"
      if [ "$want" = true ]; then _kc_report "$ra required action enabled" "$code" 204 || true
      else _kc_report "$ra (two-factor) required action disabled" "$code" 204 || true; fi
    fi
  done
  # Authenticator-app codes (contract §8.1): the realm OTP policy (PUT
  # above) and the two required actions, read back. Fail closed: a drifted
  # policy makes codes from the common apps fail, or accepts a code twice;
  # a missing max_auth_age lets an old session add or remove one.
  _kc_otp_actions
  drift="$(kc_otp_policy_drift)"
  if [ -n "$drift" ]; then
    fail "the realm's authenticator-app settings are still not the ones Portcullis needs after the update: $(printf '%s' "$drift" | paste -sd, - | sed 's/,/, /g'). Check Keycloak (is the portcullis-keycloak image running?), then run ./portcullis keycloak configure again."
  fi
  echo "    authenticator codes: HmacSHA1, 6 digits, 30 s, one step of drift, no reuse; a sign-in within $KC_OTP_MAX_AUTH_AGE s to add or remove one"

  info "Checking the sign-in executions carry AMR reference values..."
  # Every portcullis-x509, portcullis-password-form, portcullis-method and
  # portcullis-otp execution of the browser flow, and the invite flow's own allow-access
  # step (amr inv), needs an authenticatorConfig with default.reference.value
  # and default.reference.maxAge (36000): without it the amr claim lacks the
  # method and no reader can count it (contract §8.1).
  for flow in portcullis-universal portcullis-invite-session; do
    execs="$(kc_get "/$KC_REALM/authentication/flows/$flow/executions")"
    printf '%s' "$execs" | jq -e 'type == "array"' >/dev/null 2>&1 || continue
    while read -r provider cfg; do
      if [ "$cfg" = none ]; then
        warn "    $flow/$provider has no authenticator config → empty amr for this method"
      elif ! kc_get "/$KC_REALM/authentication/config/$cfg" \
          | jq -e '(.config["default.reference.value"] // "") != "" and .config["default.reference.maxAge"] == "36000"' >/dev/null 2>&1; then
        warn "    $flow/$provider config has no default.reference.value / maxAge 36000 → empty or short-lived amr for this method"
      fi
    done < <(printf '%s' "$execs" | jq -r '.[] | select((.providerId // "" | IN("portcullis-x509", "portcullis-password-form", "portcullis-method", "portcullis-otp"))
        or (.providerId == "allow-access-authenticator" and .level == 0)) | .providerId + " " + (.authenticationConfig // "none")')
  done

  info "Applying the X.509 authenticator configs (CA, method, CRL check, trust re-validation)..."
  # realm-export.json is only imported into a NEW realm; push each export
  # x509 config (x509-config: YubiKey certificates, pki_int; x509-browser-config:
  # browser certificates, pki_file) onto the execution whose config has that
  # alias (contract §8.1 "The two x509 executions"). A config with another
  # alias (a custom flow) is left alone: pushing one CA's settings onto the
  # other's execution would let it count the wrong kind.
  local x509_cfgs cfg_ids cid cur alias want pushed=" "
  x509_cfgs="$(jq -c '[.authenticatorConfig[] | select(.config | has("portcullis.method")) | {key: .alias, value: .config}] | from_entries' "$PORTCULLIS_ROOT/keycloak/realm-export.json")"
  cfg_ids="$(kc_get "/$KC_REALM/authentication/flows/portcullis-universal/executions" \
      | jq -r '.[]? | select(.providerId == "portcullis-x509") | .authenticationConfig // empty' 2>/dev/null | sort -u)"
  for cid in $cfg_ids; do
    cur="$(kc_get "/$KC_REALM/authentication/config/$cid")"
    alias="$(printf '%s' "$cur" | jq -r '.alias // empty' 2>/dev/null)"
    if [ -z "$alias" ] || ! jq -e --arg a "$alias" 'has($a)' <<<"$x509_cfgs" >/dev/null; then
      warn "    x509 config ${alias:-$cid} is not one of realm-export.json's (custom flow?) — left alone"
      continue
    fi
    code="$(printf '%s' "$cur" | jq --argjson c "$x509_cfgs" --arg a "$alias" '.config = ((.config // {}) + $c[$a])' \
      | kc_send PUT "/$KC_REALM/authentication/config/$cid")"
    _kc_report "x509 config $alias" "$code" 204 && pushed="$pushed$alias "
  done
  for want in $(jq -r 'keys[]' <<<"$x509_cfgs"); do
    case "$pushed" in *" $want "*) ;; *) warn "    no X.509 execution with config $want (custom flows?) — that certificate kind's CA / CRL checks not configured" ;; esac
  done

  info "Ensuring the amr mapper on the acr client scope..."
  scope_id="$(kc_get "/$KC_REALM/client-scopes" | jq -r '.[] | select(.name == "acr") | .id' | head -n1)"
  if [ -n "$scope_id" ]; then
    if [ "$(kc_get "/$KC_REALM/client-scopes/$scope_id/protocol-mappers/models" | jq '[.[] | select(.protocolMapper == "oidc-amr-mapper")] | length')" = 0 ]; then
      code="$(jq -n '{name: "amr", protocol: "openid-connect", protocolMapper: "oidc-amr-mapper",
          config: {"id.token.claim": "true", "access.token.claim": "true", "introspection.token.claim": "true",
                   "userinfo.token.claim": "true", "claim.name": "amr"}}' \
        | kc_send POST "/$KC_REALM/client-scopes/$scope_id/protocol-mappers/models")"
      _kc_report "amr mapper" "$code" 201 || true
    else
      echo "    amr mapper present"
    fi
  fi
  # Fail closed (contract §8.1): without the mapper an impersonated session's
  # tokens carry no act / pc_imp and look like the person's own.
  _kc_impersonation_mapper "$scope_id"
  _kc_impersonation_notice
  _kc_let_through

  info "Ensuring the groups client scope..."
  if [ "$(kc_get "/$KC_REALM/client-scopes" | jq '[.[] | select(.name == "groups")] | length')" = 0 ]; then
    code="$(jq -n '{name: "groups", protocol: "openid-connect",
        attributes: {"include.in.token.scope": "true", "display.on.consent.screen": "true"},
        protocolMappers: [{name: "groups", protocol: "openid-connect", protocolMapper: "oidc-group-membership-mapper",
          config: {"id.token.claim": "true", "access.token.claim": "true", "introspection.token.claim": "true",
                   "userinfo.token.claim": "true", "claim.name": "groups", "full.path": "false"}}]}' \
      | kc_send POST "/$KC_REALM/client-scopes")"
    _kc_report "groups scope" "$code" 201 || true
  else
    echo "    groups scope present"
  fi

  _kc_email_unverified_scope
  info "Granting lldap_admin the $KC_REALM realm console..."
  _kc_admin_roles

  info "Configuring the forward-auth client (no default acr, PKCE S256, groups, redirect URIs, post-logout URI)..."
  fwd_uuid="$(kc_get "/$KC_REALM/clients?clientId=portcullis-forward-auth" | jq -r '.[0].id // empty')"
  if [ -n "$fwd_uuid" ]; then
    # The realm export ships a placeholder host so Keycloak's URL parser
    # accepts it at import; put the real domain on, keep the Hub's
    # extra-domain callbacks (_kc_fwd_patch).
    code="$(kc_get "/$KC_REALM/clients/$fwd_uuid" | _kc_fwd_patch "$domain" \
      | kc_send PUT "/$KC_REALM/clients/$fwd_uuid")"
    _kc_report "forward-auth client" "$code" 204 || true
    scope_id="$(kc_get "/$KC_REALM/client-scopes" | jq -r '.[] | select(.name == "groups") | .id' | head -n1)"
    if [ -n "$scope_id" ]; then
      code="$(kc_send PUT "/$KC_REALM/clients/$fwd_uuid/default-client-scopes/$scope_id" < /dev/null)"
      _kc_report "attach groups scope" "$code" 204 || true
    fi
  else
    warn "    client portcullis-forward-auth not found (run: ./portcullis oidc register)"
  fi
  _kc_invite_client_scope

  local name="${PORTAL_DISPLAY_NAME:-Portcullis}"
  info "Applying branding: $name"
  code="$(jq -n --arg n "$name" '{displayName: $n,
      displayNameHtml: ("<span style=\"font-size:2rem;font-weight:700;letter-spacing:-0.02em\">" + $n + "</span>")}' \
    | kc_send PUT "/$KC_REALM")"
  _kc_report "branding" "$code" 204 || true

  _kc_directory_only_guard
  ok "Keycloak configured. Admin console: https://auth.$domain/admin/master/console/"
  echo "    SAML metadata: https://auth.$domain/realms/$KC_REALM/protocol/saml/descriptor"
}

# _kc_impersonation_mapper <acr scope id> — the sign-in extension's
# `impersonation` mapper (protocolMapper portcullis-impersonation: the
# act / pc_imp claims of a session as someone else, contract §8 / §8.1
# "Impersonation") on the acr client scope, next to amr, so every client
# with amr carries it. Only here, never in realm-export.json (its
# clientScopes would replace Keycloak's defaults); found by protocolMapper,
# so a renamed copy isn't added twice.
_kc_impersonation_mapper() {
  local scope_id="$1" code n
  [ -n "$scope_id" ] || fail "Keycloak has no acr client scope: the impersonation mapper can't be added (an impersonated session would look like the person's own). Fix the realm, then run ./portcullis keycloak configure again."
  # _kc_imp_mappers — how many portcullis-impersonation mappers the acr
  # scope has; "?" when the scope can't be read (never "0", never "present").
  _kc_imp_mappers() {
    kc_get "/$KC_REALM/client-scopes/$scope_id/protocol-mappers/models" \
      | jq -e 'if type == "array" then [.[] | select(.protocolMapper? == "portcullis-impersonation")] | length else error end' 2>/dev/null || echo "?"
  }
  n="$(_kc_imp_mappers)"
  if [ "$n" = 0 ]; then
    code="$(jq -n '{name: "impersonation", protocol: "openid-connect", protocolMapper: "portcullis-impersonation",
        config: {"id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true"}}' \
      | kc_send POST "/$KC_REALM/client-scopes/$scope_id/protocol-mappers/models")"
    _kc_report "impersonation mapper" "$code" 201 || true
    n="$(_kc_imp_mappers)"
  fi
  if [ "$n" != 1 ]; then
    if [ "$n" = "?" ]; then n="its mappers can't be read"; else n="it has $n portcullis-impersonation mappers, not exactly one"; fi
    fail "the impersonation mapper on the acr client scope: $n. An impersonated session would look like the person's own. Check Keycloak (is the portcullis-keycloak image running?), then run ./portcullis keycloak configure again."
  fi
  echo "    impersonation mapper present"
}

# KC_IMP_NOTICE — the notice required action exactly as realm-export.json
# has it (contract §8 "The notice required action"; the extension's smoke
# realm holds the same entry).
KC_IMP_NOTICE='{"alias":"portcullis-impersonation-notice","name":"Impersonation notice","providerId":"portcullis-impersonation-notice","enabled":true,"defaultAction":false,"priority":90,"config":{}}'

# _kc_impersonation_notice — keeps the extension's
# portcullis-impersonation-notice required action (realm-export.json has
# it) enabled, not a default action, at its priority; fails when the realm
# lacks it or it can't be enabled. The events config (IMPERSONATE) is the
# Hub's: never touched here.
_kc_impersonation_notice() {
  local ra=portcullis-impersonation-notice cur code
  cur="$(kc_get "/$KC_REALM/authentication/required-actions/$ra")"
  printf '%s' "$cur" | jq -e --arg a "$ra" 'type == "object" and .alias == $a' >/dev/null 2>&1 \
    || fail "the realm lacks the $ra required action (a fresh realm import has it): people wouldn't be told an administrator signed in as them. Check Keycloak (is the portcullis-keycloak image running?)."
  if ! printf '%s' "$cur" | jq -e --argjson w "$KC_IMP_NOTICE" '.enabled == true and .defaultAction == false and .priority == $w.priority' >/dev/null 2>&1; then
    code="$(jq -nc --arg c "$cur" --argjson w "$KC_IMP_NOTICE" \
        '((try ($c | fromjson) catch {}) | if type == "object" then . else {} end) + ($w | {alias, providerId, enabled, defaultAction, priority})' \
      | kc_send PUT "/$KC_REALM/authentication/required-actions/$ra")"
    _kc_report "$ra required action enabled" "$code" 204 || true
    cur="$(kc_get "/$KC_REALM/authentication/required-actions/$ra")"
  fi
  # Fail closed: without it the person is never told an administrator
  # signed in as them.
  printf '%s' "$cur" | jq -e --arg a "$ra" 'type == "object" and .alias == $a and .enabled == true' >/dev/null 2>&1 \
    || fail "the $ra required action can't be enabled in Keycloak: people wouldn't be told an administrator signed in as them. Check Keycloak (is the portcullis-keycloak image running?), then run ./portcullis keycloak configure again."
  echo "    $ra required action enabled"
}

# KC_LET_THROUGH — the sign-in's last page ("Let through — opening <host>…",
# contract §8.1 "Let through") exactly as realm-export.json has it (the
# extension's smoke realm holds the same entry): last of all required
# actions; the extension adds it to an authentication itself, never to a
# person, so it is never a default action.
KC_LET_THROUGH='{"alias":"portcullis-let-through","name":"Let through","providerId":"portcullis-let-through","enabled":true,"defaultAction":false,"priority":1000,"config":{}}'

# _kc_let_through — registers the extension's portcullis-let-through
# required action when the realm lacks it (POST register-required-action:
# a realm imported before it was in realm-export.json) and keeps it
# enabled, not a default action, at its priority. Only a warning when that
# fails: the page is the gate's rise, not a check — without it people go
# straight on to the app.
_kc_let_through() {
  local ra=portcullis-let-through cur code
  cur="$(kc_get "/$KC_REALM/authentication/required-actions/$ra")"
  if ! printf '%s' "$cur" | jq -e --arg a "$ra" 'type == "object" and .alias == $a' >/dev/null 2>&1; then
    code="$(jq -nc --argjson w "$KC_LET_THROUGH" '$w | {providerId, name}' \
      | kc_send POST "/$KC_REALM/authentication/register-required-action")"
    _kc_report "$ra required action registered" "$code" 204 201 || true
    cur="$(kc_get "/$KC_REALM/authentication/required-actions/$ra")"
  fi
  if ! printf '%s' "$cur" | jq -e --argjson w "$KC_LET_THROUGH" '.enabled == true and .defaultAction == false and .priority == $w.priority' >/dev/null 2>&1; then
    code="$(jq -nc --arg c "$cur" --argjson w "$KC_LET_THROUGH" \
        '((try ($c | fromjson) catch {}) | if type == "object" then . else {} end) + ($w | {alias, name, providerId, enabled, defaultAction, priority})' \
      | kc_send PUT "/$KC_REALM/authentication/required-actions/$ra")"
    _kc_report "$ra required action enabled" "$code" 204 || true
    cur="$(kc_get "/$KC_REALM/authentication/required-actions/$ra")"
  fi
  if printf '%s' "$cur" | jq -e --arg a "$ra" 'type == "object" and .alias == $a and .enabled == true' >/dev/null 2>&1; then
    echo "    $ra required action enabled"
  else
    warn "the $ra required action isn't enabled in Keycloak: people go straight on to the app after signing in (no \"Let through\" page). Run ./portcullis keycloak configure again."
  fi
}

# Client scope that carries `email` but never `email_verified`. LLDAP lets
# users edit their own mail, so the built-in `email` scope always says
# email_verified=false; apps that refuse that value but accept the claim
# being absent (Vaultwarden SSO signups) get this scope instead of `email`
# (Hub: keycloak_clients[].email_verified_claim: false). Identity stays the
# sub / username; the email is still unverified, just not labelled.
KC_EMAIL_UNVERIFIED_SCOPE="email-unverified"

# _kc_email_unverified_scope — create the scope, or reconcile an existing one
# to exactly one `email` mapper (any other mapper, e.g. an added
# "email verified", is deleted).
_kc_email_unverified_scope() {
  local scope_id rep mappers mid code
  local mapper='{name: "email", protocol: "openid-connect", protocolMapper: "oidc-usermodel-property-mapper",
      config: {"user.attribute": "email", "claim.name": "email", "jsonType.label": "String",
               "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true",
               "introspection.token.claim": "true"}}'
  local attrs='{"include.in.token.scope": "true", "display.on.consent.screen": "true"}'

  info "Ensuring the $KC_EMAIL_UNVERIFIED_SCOPE client scope (email, no email_verified)..."
  scope_id="$(kc_get "/$KC_REALM/client-scopes" | jq -r --arg n "$KC_EMAIL_UNVERIFIED_SCOPE" '.[] | select(.name == $n) | .id' | head -n1)"
  if [ -z "$scope_id" ]; then
    code="$(jq -n --arg n "$KC_EMAIL_UNVERIFIED_SCOPE" "{name: \$n, protocol: \"openid-connect\",
        description: \"email claim without email_verified (LLDAP email is user-editable)\",
        attributes: $attrs, protocolMappers: [$mapper]}" | kc_send POST "/$KC_REALM/client-scopes")"
    _kc_report "$KC_EMAIL_UNVERIFIED_SCOPE scope" "$code" 201 || true
    return 0
  fi

  rep="$(kc_get "/$KC_REALM/client-scopes/$scope_id")"
  code="$(printf '%s' "$rep" | jq "del(.protocolMappers) | .protocol = \"openid-connect\" |
      .attributes = ((.attributes // {}) + $attrs)" | kc_send PUT "/$KC_REALM/client-scopes/$scope_id")"
  _kc_report "$KC_EMAIL_UNVERIFIED_SCOPE scope attributes" "$code" 204 || true

  mappers="$(kc_get "/$KC_REALM/client-scopes/$scope_id/protocol-mappers/models")"
  printf '%s' "$mappers" | jq -e 'type == "array"' >/dev/null 2>&1 \
    || { warn "    cannot list $KC_EMAIL_UNVERIFIED_SCOPE mappers"; return 0; }
  for mid in $(printf '%s' "$mappers" | jq -r '.[] | select(.name != "email") | .id'); do
    code="$(kc_send DELETE "/$KC_REALM/client-scopes/$scope_id/protocol-mappers/models/$mid" < /dev/null)"
    _kc_report "remove extra mapper $mid" "$code" 204 || true
  done
  mid="$(printf '%s' "$mappers" | jq -r '[.[] | select(.name == "email")][0].id // empty')"
  if [ -z "$mid" ]; then
    code="$(jq -n "$mapper" | kc_send POST "/$KC_REALM/client-scopes/$scope_id/protocol-mappers/models")"
    _kc_report "email mapper" "$code" 201 || true
  else
    code="$(jq -n --arg id "$mid" "$mapper + {id: \$id}" \
      | kc_send PUT "/$KC_REALM/client-scopes/$scope_id/protocol-mappers/models/$mid")"
    _kc_report "email mapper" "$code" 204 || true
  fi
}

KC_EXPORT_FLOWS="portcullis-universal portcullis-invite-link portcullis-invite-session portcullis-direct-grant portcullis-reset-credentials"
# The realm bindings configure pins to export flows (contract §8.1
# "Directory people only": each runs portcullis-directory-only), always —
# a flow without the check would let a Keycloak-local account in.
KC_PINNED_BINDINGS="directGrantFlow:portcullis-direct-grant resetCredentialsFlow:portcullis-reset-credentials"

# _kc_export — realm-export.json (path) for jq.
_kc_export() { echo "$PORTCULLIS_ROOT/keycloak/realm-export.json"; }

# _kc_flow_tree <top-alias> — the export's flows reachable from <top-alias>
# plus the authenticator configs they use, as compact sorted JSON.
_kc_flow_tree() {
  jq -cS --arg top "$1" '
    .authenticationFlows as $f | .authenticatorConfig as $c
    | def reach($a): [$a] + ([$f[] | select(.alias == $a) | .authenticationExecutions[] | select(.flowAlias) | .flowAlias]
                            | map(reach(.)) | add // []);
      (reach($top) | unique) as $names
    | {flows: [$f[] | select(.alias as $a | $names | index($a))],
       configs: [$c[] | select(.alias as $a | [$f[] | select(.alias as $x | $names | index($x)) | .authenticationExecutions[].authenticatorConfig] | index($a))]}' \
    "$(_kc_export)"
}

# _kc_flow_id <alias> — id of the realm flow with that alias, or empty.
_kc_flow_id() {
  kc_get "/$KC_REALM/authentication/flows" | jq -r --arg a "$1" '[.[]? | select(.alias == $a)][0].id // empty'
}

# _kc_build_execs <tree-json> <export-flow> <realm-flow> <suffix> — add the
# export flow's executions (recursively) to an existing, empty realm flow.
# Sub-flows get "<alias>.<suffix>", configs "<alias>.<suffix>.<seq>" (aliases
# are realm-unique and the export shares x509-config between executions);
# _kc_sync_flow renames them once the old tree is gone.
_kc_build_execs() {
  local tree="$1" src="$2" dst="$3" sfx="$4" ex prio req sub prov cfg id code n
  while read -r ex; do
    prio="$(jq -r .priority <<<"$ex")"; req="$(jq -r .requirement <<<"$ex")"
    if [ "$(jq -r .authenticatorFlow <<<"$ex")" = true ]; then
      sub="$(jq -r .flowAlias <<<"$ex")"
      code="$(jq -nc --arg a "$sub.$sfx" --argjson p "$prio" \
          --arg d "$(jq -r --arg a "$sub" '[.flows[] | select(.alias == $a)][0].description // ""' <<<"$tree")" \
          '{alias: $a, type: "basic-flow", priority: $p, description: $d}' \
        | kc_send POST "/$KC_REALM/authentication/flows/$dst/executions/flow")"
      [ "$code" = 201 ] || { warn "    $dst: add sub-flow $sub: HTTP $code"; return 1; }
    else
      prov="$(jq -r .authenticator <<<"$ex")"
      code="$(jq -nc --arg p "$prov" --argjson n "$prio" '{provider: $p, priority: $n}' \
        | kc_send POST "/$KC_REALM/authentication/flows/$dst/executions/execution")"
      [ "$code" = 201 ] || { warn "    $dst: add $prov: HTTP $code"; return 1; }
    fi
    id="$(kc_get "/$KC_REALM/authentication/flows/$dst/executions" \
      | jq -c --argjson p "$prio" '[.[] | select(.level == 0 and .priority == $p)][0]')"
    code="$(jq -c --arg r "$req" '.requirement = $r' <<<"$id" | kc_send PUT "/$KC_REALM/authentication/flows/$dst/executions")"
    case "$code" in 202|204) ;; *) warn "    $dst: requirement $req (priority $prio): HTTP $code"; return 1 ;; esac
    cfg="$(jq -r '.authenticatorConfig // empty' <<<"$ex")"
    if [ -n "$cfg" ]; then
      _KC_CFG_SEQ=$(( _KC_CFG_SEQ + 1 ))
      code="$(jq -c --arg a "$cfg" --arg n "$cfg.$sfx.$_KC_CFG_SEQ" '[.configs[] | select(.alias == $a)][0] | .alias = $n' <<<"$tree" \
        | kc_send POST "/$KC_REALM/authentication/executions/$(jq -r .id <<<"$id")/config")"
      [ "$code" = 201 ] || { warn "    $dst: config $cfg: HTTP $code"; return 1; }
    fi
    if [ "$(jq -r .authenticatorFlow <<<"$ex")" = true ]; then
      _kc_build_execs "$tree" "$sub" "$sub.$sfx" "$sfx" || return 1
    fi
  done < <(jq -c --arg a "$src" '[.flows[] | select(.alias == $a)][0].authenticationExecutions | sort_by(.priority)[]' <<<"$tree")
}

# _kc_pin_bindings — bind the realm's direct grant and reset-credentials
# flows to the export's (KC_PINNED_BINDINGS), whatever they were; read back.
_kc_pin_bindings() {
  local b key alias cur code
  for b in $KC_PINNED_BINDINGS; do
    key="${b%%:*}" alias="${b#*:}"
    cur="$(kc_get "/$KC_REALM" | jq -r --arg k "$key" '.[$k] // ""')"
    [ "$cur" = "$alias" ] && continue
    # A missing flow (its sync failed) isn't bound: _kc_directory_only_guard
    # then fails configure (and turns the direct grant off).
    [ -n "$(_kc_flow_id "$alias")" ] || continue
    code="$(jq -nc --arg k "$key" --arg a "$alias" '{($k): $a}' | kc_send PUT "/$KC_REALM")"
    _kc_report "$key = $alias (was ${cur:-unset})" "$code" 204 || true
  done
}

# _kc_flow_has_directory_only <alias> — the realm flow <alias> runs
# portcullis-directory-only REQUIRED at its top level (exactly once).
_kc_flow_has_directory_only() {
  _kc_flow_has_step "$1" portcullis-directory-only
}

# _kc_flow_has_step <alias> <provider>… — the realm flow <alias> runs one
# of <provider>… REQUIRED at its top level; an unreadable flow doesn't.
_kc_flow_has_step() {
  local alias="$1"
  shift
  [ -n "$alias" ] || return 1
  kc_get "/$KC_REALM/authentication/flows/$(jq -rn --arg a "$alias" '$a | @uri')/executions" \
    | jq -e --args '[.[]? | select(.level == 0 and .requirement == "REQUIRED" and (.providerId as $p | $ARGS.positional | index($p)))] | length >= 1' "$@" \
      >/dev/null 2>&1
}

# _kc_idp_list — every identity provider of the realm as one JSON array,
# paged (the list endpoint answers at most 100 by default): pages of
# KC_IDP_PAGE until a short one. Prints nothing when a page can't be read
# (a caller fails closed on that).
KC_IDP_PAGE=100
_kc_idp_list() {
  local first=0 page all="[]" n
  while :; do
    page="$(kc_get "/$KC_REALM/identity-provider/instances?first=$first&max=$KC_IDP_PAGE")"
    printf '%s' "$page" | jq -e 'type == "array"' >/dev/null 2>&1 || return 0
    all="$(jq -c --argjson p "$page" '. + $p' <<<"$all")"
    n="$(jq 'length' <<<"$page")"
    [ "$n" -ge "$KC_IDP_PAGE" ] || break
    first=$((first + KC_IDP_PAGE))
  done
  printf '%s' "$all"
}

# _kc_flow_alias_of <flow id> — the alias of the realm flow with that id ("" when unreadable).
_kc_flow_alias_of() {
  kc_get "/$KC_REALM/authentication/flows/$1" | jq -r '.alias // ""' 2>/dev/null || true
}

# _kc_directory_only_guard — fail closed (contract §8.1 "Directory people
# only"), the last step of configure. Every way Keycloak can give a person
# a session must run portcullis-directory-only:
#   - the realm's browser, direct grant and reset-credentials bindings;
#   - every identity provider's first-broker AND post-broker flow (all of
#     them: the list is paged, _kc_idp_list; a linked
#     account's later logins run only the post-broker flow); the invite
#     provider portcullis-invite must exist and be readable;
#   - every client's browser override (the Hub's access flows: a copy of the
#     browser flow, whose top level ends with portcullis-template, which
#     refuses such an account too) and direct_grant override.
# No client may have CIBA or standard token exchange on (both skip the
# flows; core also starts Keycloak with them disabled). Direct access
# grants (the password grant) are turned off on every client of the realm:
# nothing in Portcullis uses them. Anything wrong fails configure, naming
# each one. Nothing is loosened on the way: an identity provider whose
# flows lack the check is disabled (configure enables portcullis-invite
# again only once its flows are verified); a realm or client list that
# can't be read fails at once. The master realm is never touched.
_kc_directory_only_guard() {
  info "Checking every sign-in flow lets only directory people in..."
  local realm bad="" key alias idps idp clients uuid code cid fid ok want
  realm="$(kc_get "/$KC_REALM")"
  printf '%s' "$realm" | jq -e '.realm' >/dev/null 2>&1 \
    || fail "can't read realm $KC_REALM to check its sign-in flows: Keycloak-local accounts might sign in. Check Keycloak, then run ./portcullis keycloak configure again."
  for key in browserFlow directGrantFlow resetCredentialsFlow; do
    alias="$(printf '%s' "$realm" | jq -r --arg k "$key" '.[$k] // ""')"
    _kc_flow_has_directory_only "$alias" || bad="$bad, the realm's $key (${alias:-unset})"
  done

  # Identity providers: each one's two flows; one that lacks the check is disabled.
  idps="$(_kc_idp_list)"
  if ! printf '%s' "$idps" | jq -e 'type == "array"' >/dev/null 2>&1; then
    bad="$bad, the identity providers (they can't be read)"
    idps="[]"
  elif ! printf '%s' "$idps" | jq -e 'any(.[]; .alias == "portcullis-invite")' >/dev/null; then
    bad="$bad, the invite identity provider portcullis-invite (missing: setup links don't work; see above)"
  fi
  for idp in $(printf '%s' "$idps" | jq -r '.[].alias | @base64'); do
    idp="$(printf '%s' "$idp" | base64 -d)"
    ok=true
    for key in firstBrokerLoginFlowAlias postBrokerLoginFlowAlias; do
      alias="$(printf '%s' "$idps" | jq -r --arg i "$idp" --arg k "$key" '.[] | select(.alias == $i) | .[$k] // ""')"
      _kc_flow_has_directory_only "$alias" || { ok=false; bad="$bad, identity provider $idp's $key (${alias:-unset})"; }
    done
    want="$(printf '%s' "$idps" | jq -r --arg i "$idp" '.[] | select(.alias == $i) | .enabled == true')"
    if [ "$ok" = false ] && [ "$want" = true ]; then
      code="$(kc_get "/$KC_REALM/identity-provider/instances/$(jq -rn --arg a "$idp" '$a | @uri')" | jq -c '.enabled = false' \
        | kc_send PUT "/$KC_REALM/identity-provider/instances/$(jq -rn --arg a "$idp" '$a | @uri')")"
      _kc_report "identity provider $idp disabled (its flows let Keycloak-local accounts in)" "$code" 204 \
        || bad="$bad, identity provider $idp (couldn't be disabled)"
    elif [ "$ok" = true ] && [ "$idp" = portcullis-invite ] && [ "$want" != true ] \
         && jq -e '.enabled == true' "$PORTCULLIS_ROOT/keycloak/invite-idp.json" >/dev/null 2>&1; then
      code="$(kc_get "/$KC_REALM/identity-provider/instances/portcullis-invite" | jq -c '.enabled = true' \
        | kc_send PUT "/$KC_REALM/identity-provider/instances/portcullis-invite")"
      _kc_report "invite identity provider enabled (its flows verified)" "$code" 204 || bad="$bad, the invite identity provider (couldn't be enabled)"
    fi
  done

  # Clients: overrides, CIBA / token exchange, and the password grant off everywhere.
  clients="$(kc_get "/$KC_REALM/clients?max=10000")"
  printf '%s' "$clients" | jq -e 'type == "array"' >/dev/null 2>&1 \
    || fail "can't list the clients of realm $KC_REALM to check their sign-in flows and grants: Keycloak-local accounts might sign in. Check Keycloak, then run ./portcullis keycloak configure again."
  for uuid in $(printf '%s' "$clients" | jq -r '.[].id'); do
    cid="$(printf '%s' "$clients" | jq -r --arg u "$uuid" '.[] | select(.id == $u) | .clientId')"
    fid="$(printf '%s' "$clients" | jq -r --arg u "$uuid" '.[] | select(.id == $u) | .authenticationFlowBindingOverrides.browser // ""')"
    if [ -n "$fid" ]; then
      alias="$(_kc_flow_alias_of "$fid")"
      _kc_flow_has_step "$alias" portcullis-directory-only portcullis-template \
        || bad="$bad, client $cid's browser flow override (${alias:-$fid})"
    fi
    fid="$(printf '%s' "$clients" | jq -r --arg u "$uuid" '.[] | select(.id == $u) | .authenticationFlowBindingOverrides.direct_grant // ""')"
    if [ -n "$fid" ]; then
      alias="$(_kc_flow_alias_of "$fid")"
      _kc_flow_has_directory_only "$alias" || bad="$bad, client $cid's direct grant flow override (${alias:-$fid})"
    fi
    for key in oidc.ciba.grant.enabled standard.token.exchange.enabled; do
      printf '%s' "$clients" | jq -e --arg u "$uuid" --arg k "$key" '.[] | select(.id == $u) | .attributes[$k] == "true"' >/dev/null \
        && bad="$bad, client $cid's $key (it skips the sign-in flows)"
    done
    if printf '%s' "$clients" | jq -e --arg u "$uuid" '.[] | select(.id == $u) | .directAccessGrantsEnabled == true' >/dev/null; then
      code="$(kc_get "/$KC_REALM/clients/$uuid" | jq -c '.directAccessGrantsEnabled = false' | kc_send PUT "/$KC_REALM/clients/$uuid")"
      _kc_report "client $cid: direct access grants off (the password grant: nothing in Portcullis uses it)" "$code" 204 \
        || bad="$bad, client $cid's direct access grants (couldn't be turned off)"
    fi
  done
  [ -z "$bad" ] || fail "Keycloak-local accounts could sign in: ${bad#, } — each must run REQUIRED portcullis-directory-only (a flow sync or binding failed, see above). Fix it, then run ./portcullis keycloak configure again."
  echo "    every sign-in flow lets only directory people in"
}

# _kc_sync_flow <top-alias> — make the realm's flow tree equal to the
# export's. Nested flow changes cannot be applied in place reliably, so a
# changed tree is rebuilt next to the old one ("<alias>.<hash>"), bindings
# (realm browser flow, identity providers) are moved over, the old tree is
# deleted (with its configs) and the new one renamed. The tree's hash is
# kept in the top flow's description: unchanged trees are left alone.
_kc_sync_flow() {
  local top="$1" tree hash marker cur old_id new_id code idp desc f sfx
  tree="$(_kc_flow_tree "$top")"
  hash="$(printf '%s' "$tree" | sha256sum | cut -c1-10)"
  marker="[sync $hash]"
  cur="$(kc_get "/$KC_REALM/authentication/flows" | jq -r --arg a "$top" '[.[]? | select(.alias == $a)][0].description // empty')"
  if [ "${cur% "$marker"}" != "$cur" ]; then
    echo "    $top: up to date"
    return 0
  fi
  # Leftovers of an interrupted run.
  for f in $(kc_get "/$KC_REALM/authentication/flows" | jq -r --arg a "$top." '.[]? | select(.alias | startswith($a)) | .id'); do
    kc_send DELETE "/$KC_REALM/authentication/flows/$f" < /dev/null >/dev/null
  done
  # Build suffix: unique per run, so a half-renamed earlier build never clashes.
  sfx="b$(date +%s)$$"
  desc="$(jq -r --arg a "$top" '[.flows[] | select(.alias == $a)][0].description' <<<"$tree") $marker"
  code="$(jq -nc --arg a "$top.$sfx" --arg d "$desc" \
      '{alias: $a, description: $d, providerId: "basic-flow", topLevel: true, builtIn: false}' \
    | kc_send POST "/$KC_REALM/authentication/flows")"
  [ "$code" = 201 ] || { warn "    $top: create: HTTP $code"; return 1; }
  _KC_CFG_SEQ=0
  _kc_build_execs "$tree" "$top" "$top.$sfx" "$sfx" || { warn "    $top: rebuild failed, the realm keeps the old flow"; return 1; }

  # Move the bindings, then drop the old tree.
  if [ "$(kc_get "/$KC_REALM" | jq -r --arg a "$top" '(.browserFlow // "") as $b | ($b == $a or ($a == "portcullis-universal" and ($b == "" or $b == "browser" or $b == "portcullis-browser-flow")))')" = true ]; then
    code="$(jq -nc --arg a "$top.$sfx" '{browserFlow: $a}' | kc_send PUT "/$KC_REALM")"
    _kc_report "$top: browser flow binding" "$code" 204 || return 1
  fi
  local key
  for key in directGrantFlow resetCredentialsFlow; do
    if [ "$(kc_get "/$KC_REALM" | jq -r --arg k "$key" '.[$k] // ""')" = "$top" ]; then
      code="$(jq -nc --arg k "$key" --arg a "$top.$sfx" '{($k): $a}' | kc_send PUT "/$KC_REALM")"
      _kc_report "$top: $key binding" "$code" 204 || return 1
    fi
  done
  while read -r idp; do
    [ -n "$idp" ] || continue
    code="$(kc_get "/$KC_REALM/identity-provider/instances/$idp" | jq -c --arg o "$top" --arg n "$top.$sfx" '
        (if .firstBrokerLoginFlowAlias == $o then .firstBrokerLoginFlowAlias = $n else . end)
        | (if .postBrokerLoginFlowAlias == $o then .postBrokerLoginFlowAlias = $n else . end)' \
      | kc_send PUT "/$KC_REALM/identity-provider/instances/$idp")"
    _kc_report "$top: identity provider $idp binding" "$code" 204 || return 1
  done < <(_kc_idp_list | jq -r --arg a "$top" '.[]? | select(.firstBrokerLoginFlowAlias == $a or .postBrokerLoginFlowAlias == $a) | .alias')
  old_id="$(_kc_flow_id "$top")"
  if [ -n "$old_id" ]; then
    code="$(kc_send DELETE "/$KC_REALM/authentication/flows/$old_id" < /dev/null)"
    _kc_report "$top: remove the previous flow" "$code" 204 || return 1
  fi
  # Canonical names (GET /flows lists top-level flows only: sub-flows come
  # from the executions).
  new_id="$(_kc_flow_id "$top.$sfx")"
  code="$(kc_get "/$KC_REALM/authentication/flows/$new_id" | jq -c --arg a "$top" '.alias = $a | del(.authenticationExecutions)' \
    | kc_send PUT "/$KC_REALM/authentication/flows/$new_id")"
  _kc_report "$top: rename" "$code" 204 || return 1
  while read -r f; do
    [ -n "$f" ] || continue
    code="$(kc_get "/$KC_REALM/authentication/flows/${f%% *}" | jq -c --arg a "${f#* }" '.alias = ($a | sub("\\.[^.]+$"; "")) | del(.authenticationExecutions)' \
      | kc_send PUT "/$KC_REALM/authentication/flows/${f%% *}")"
    [ "$code" = 204 ] || warn "    rename ${f#* }: HTTP $code"
  done < <(kc_get "/$KC_REALM/authentication/flows/$top/executions" \
    | jq -r --arg h ".$sfx" '.[] | select(.authenticationFlow == true and (.displayName | endswith($h))) | .flowId + " " + .displayName')
  # Configs: the first use of an export alias gets the alias, later ones "-2", "-3"...
  local seen=" " cfgs base n
  cfgs="$(for f in $(kc_get "/$KC_REALM/authentication/flows/$top/executions" | jq -r '.[] | .authenticationConfig // empty'); do
      kc_get "/$KC_REALM/authentication/config/$f" | jq -c '{id, alias}'
    done | jq -sc --arg h "$sfx" '[.[] | select(.alias | test("\\." + $h + "\\.[0-9]+$"))
      | . + (.alias | capture("^(?<base>.*)\\.[^.]+\\.(?<seq>[0-9]+)$") | {base, seq: (.seq | tonumber)})] | sort_by(.seq)[]')"
  while read -r f; do
    [ -n "$f" ] || continue
    base="$(jq -r .base <<<"$f")"
    n="$(printf '%s' "$seen" | tr ' ' '\n' | grep -cxF "$base" || true)"
    seen="$seen$base "
    [ "$n" = 0 ] && n="" || n="-$((n + 1))"
    code="$(kc_get "/$KC_REALM/authentication/config/$(jq -r .id <<<"$f")" | jq -c --arg a "$base$n" '.alias = $a' \
      | kc_send PUT "/$KC_REALM/authentication/config/$(jq -r .id <<<"$f")")"
    [ "$code" = 204 ] || warn "    rename config $base$n: HTTP $code"
  done <<<"$cfgs"
  echo "    $top: rebuilt from realm-export.json"
}

# Not in realm-export.json: Keycloak validates the http token / JWKS URLs
# against sslRequired=external by RESOLVING the host (SslRequired.isLocal:
# loopback / site-local only), and at the first start's --import-realm
# enroll may not run yet → "The url [token_url] requires secure
# connections" aborts the import. keycloak/invite-idp.json is created here.
# _kc_invite_idp — the `portcullis-invite` identity provider (enroll's
# one-time invite login, enroll/src/invite/): created from realm-export.json
# if missing, URLs (domain) and the client secret
# (secrets/enroll/invite-client-secret) pushed every run.
_kc_invite_idp() {
  info "Ensuring the invite identity provider (one-time setup links)..."
  local domain="${PORTCULLIS_DOMAIN:-portcullis.local}" secret_file="$PORTCULLIS_ROOT/secrets/enroll/invite-client-secret" rep code
  [ -r "$secret_file" ] || { warn "    $secret_file missing (./portcullis up creates it) — invite login not configured"; return 0; }
  rep="$(kc_get "/$KC_REALM/identity-provider/instances/portcullis-invite")"
  if ! printf '%s' "$rep" | jq -e '.alias' >/dev/null 2>&1; then
    # Created disabled: _kc_directory_only_guard enables it once its flows are verified.
    rep="$(jq -c '.enabled = false' "$PORTCULLIS_ROOT/keycloak/invite-idp.json")"
    code="$(printf '%s' "$rep" | kc_send POST "/$KC_REALM/identity-provider/instances")"
    _kc_report "invite identity provider" "$code" 201 || {
      warn "    Keycloak accepts the http back-channel (http://enroll:8445) only while the name enroll resolves to"
      warn "    a private address (sslRequired=external): start enroll, then re-run ./portcullis keycloak configure"
      return 0; }
    rep="$(kc_get "/$KC_REALM/identity-provider/instances/portcullis-invite")"
  fi
  code="$(printf '%s' "$rep" | jq -c --arg d "$domain" --rawfile secret "$secret_file" \
      --argjson want "$(jq -c . "$PORTCULLIS_ROOT/keycloak/invite-idp.json")" '
      . + ($want | {hideOnLogin, trustEmail, storeToken, linkOnly, firstBrokerLoginFlowAlias, postBrokerLoginFlowAlias})
      | .config = ((.config // {}) + $want.config + {
          clientSecret: ($secret | rtrimstr("\n")),
          authorizationUrl: ("https://enroll." + $d + "/invite/authorize"),
          issuer: ("https://enroll." + $d + "/invite")})' \
    | kc_send PUT "/$KC_REALM/identity-provider/instances/portcullis-invite")"
  _kc_report "invite identity provider (URLs, client secret)" "$code" 204 || true
}

# _kc_enroll_client — confidential client portcullis-enroll (service
# account only, secret = secrets/enroll/keycloak-client-secret) with
# realm-management view-users + manage-users: enroll adds the passkey
# registration required action to a user redeeming an invite.
_kc_enroll_client() {
  local f="$PORTCULLIS_ROOT/secrets/enroll/keycloak-client-secret" uuid code sa rm roles
  [ -r "$f" ] || { warn "    $f missing (./portcullis up creates it)"; return 0; }
  code="$(jq -nc --rawfile s "$f" '{clientId: "portcullis-enroll", name: "Portcullis enroll (invites)",
      enabled: true, protocol: "openid-connect", publicClient: false, secret: ($s | rtrimstr("\n")),
      serviceAccountsEnabled: true, standardFlowEnabled: false, implicitFlowEnabled: false,
      directAccessGrantsEnabled: false, frontchannelLogout: false}' | kc_send POST "/$KC_REALM/clients")"
  case "$code" in 201|409) ;; *) warn "    client portcullis-enroll: HTTP $code"; return 0 ;; esac
  uuid="$(kc_get "/$KC_REALM/clients?clientId=portcullis-enroll" | jq -r '.[0].id // empty')"
  [ -n "$uuid" ] || { warn "    client portcullis-enroll not found"; return 0; }
  code="$(kc_get "/$KC_REALM/clients/$uuid" | jq -c --rawfile s "$f" '.secret = ($s | rtrimstr("\n")) | .serviceAccountsEnabled = true
      | .standardFlowEnabled = false | .directAccessGrantsEnabled = false | .publicClient = false' \
    | kc_send PUT "/$KC_REALM/clients/$uuid")"
  _kc_report "client portcullis-enroll (service account, secret)" "$code" 204 || return 0
  sa="$(kc_get "/$KC_REALM/clients/$uuid/service-account-user" | jq -r '.id // empty')"
  rm="$(kc_get "/$KC_REALM/clients?clientId=realm-management" | jq -r '.[0].id // empty')"
  [ -n "$sa" ] && [ -n "$rm" ] || { warn "    portcullis-enroll: service account or realm-management missing"; return 0; }
  roles="$(kc_get "/$KC_REALM/clients/$rm/roles" | jq -c '[.[] | select(.name == "view-users" or .name == "manage-users")]')"
  code="$(printf '%s' "$roles" | kc_send POST "/$KC_REALM/users/$sa/role-mappings/clients/$rm")"
  _kc_report "portcullis-enroll: view-users, manage-users" "$code" 204 || true
}

# _kc_admin_roles — members of the LLDAP group lldap_admin administer the
# portcullis realm (realm-management realm-admin) with their normal
# passkey session at https://auth.<domain>/admin/portcullis/console/. The
# group appears in Keycloak through the LDAP group mapper; sync it first.
_kc_admin_roles() {
  local comp mapper gid client role code
  comp="$(kc_get "/$KC_REALM/components?type=org.keycloak.storage.UserStorageProvider" | jq -r '[.[]? | select(.providerId == "ldap")][0].id // empty')"
  mapper="$(kc_get "/$KC_REALM/components?parent=$comp" | jq -r '[.[]? | select(.providerId == "group-ldap-mapper")][0].id // empty')"
  if [ -n "$comp" ] && [ -n "$mapper" ]; then
    code="$(kc_send POST "/$KC_REALM/user-storage/$comp/mappers/$mapper/sync?direction=fedToKeycloak" < /dev/null)"
    _kc_report "sync LLDAP groups" "$code" 200 204 || true
  fi
  gid="$(kc_get "/$KC_REALM/groups?search=lldap_admin&exact=true" | jq -r '[.[]? | select(.name == "lldap_admin")][0].id // empty')"
  client="$(kc_get "/$KC_REALM/clients?clientId=realm-management" | jq -r '.[0].id // empty')"
  [ -n "$gid" ] && [ -n "$client" ] || { warn "    group lldap_admin or client realm-management not found — realm console access not granted"; return 0; }
  if kc_get "/$KC_REALM/groups/$gid/role-mappings/clients/$client" | jq -e 'any(.[]?; .name == "realm-admin")' >/dev/null; then
    echo "    lldap_admin: realm-admin"
    return 0
  fi
  role="$(kc_get "/$KC_REALM/clients/$client/roles/realm-admin")"
  code="$(printf '[%s]' "$role" | kc_send POST "/$KC_REALM/groups/$gid/role-mappings/clients/$client")"
  _kc_report "lldap_admin: realm-admin of $KC_REALM" "$code" 204 || true
}

# _oidc_client <client-id> <secret-var> <redirect-uri> <name> — create the
# client if missing, then push the secret from .env (the realm export,
# auto-imported at Keycloak's first start, carries a placeholder secret).
_oidc_client() {
  local id="$1" var="$2" redirect="$3" name="$4" code uuid
  code="$(SECRET="${!var}" jq -n --arg id "$id" --arg r "$redirect" --arg n "$name" '{
      clientId: $id, name: $n, enabled: true, protocol: "openid-connect", publicClient: false,
      secret: env.SECRET, redirectUris: [$r], standardFlowEnabled: true,
      directAccessGrantsEnabled: false, attributes: {"post.logout.redirect.uris": $r}}' \
    | kc_send POST "/$KC_REALM/clients")"
  case "$code" in
    201) printf '  %sCreated%s %s\n' "$C_GREEN" "$C_NC" "$id" ;;
    409) printf '  %sExists%s  %s\n' "$C_YELLOW" "$C_NC" "$id" ;;
    *)   printf '  %sFailed%s  %s (HTTP %s)\n' "$C_RED" "$C_NC" "$id" "$code"; return 1 ;;
  esac
  uuid="$(kc_get "/$KC_REALM/clients?clientId=$id" | jq -r '.[0].id // empty')"
  [ -n "$uuid" ] || { printf '  %sFailed%s  %s: client not found after create\n' "$C_RED" "$C_NC" "$id"; return 1; }
  code="$(kc_get "/$KC_REALM/clients/$uuid" | SECRET="${!var}" jq '.secret = env.SECRET' \
    | kc_send PUT "/$KC_REALM/clients/$uuid")"
  if [ "$code" = 204 ]; then
    printf '  %sSynced%s  %s secret from %s\n' "$C_GREEN" "$C_NC" "$id" "$var"
  else
    printf '  %sFailed%s  %s secret sync (HTTP %s)\n' "$C_RED" "$C_NC" "$id" "$code"
    return 1
  fi
}

oidc_register() {
  local domain="${PORTCULLIS_DOMAIN:-portcullis.local}" failed=0
  require_cmd curl jq
  env_require FORWARD_AUTH_CLIENT_SECRET
  kc_login
  info "Registering OIDC clients..."
  _oidc_client portcullis-forward-auth FORWARD_AUTH_CLIENT_SECRET \
    "https://auth.$domain/oauth2/callback" "Portcullis Forward Auth" || failed=1
  # Optional NetBird dashboard client (docker-compose.apps.yml) — only when
  # its secret is set in .env. Other apps' clients belong to their templates.
  if [ -n "${NETBIRD_OIDC_CLIENT_SECRET:-}" ]; then
    _oidc_client netbird-dashboard NETBIRD_OIDC_CLIENT_SECRET "https://netbird.$domain/*" "NetBird Dashboard" || failed=1
  fi
  [ "$failed" = 0 ] || fail "some OIDC clients could not be registered (see above)"
  ok "OIDC clients registered."
}

help_keycloak() {
  cat <<'EOF'
Usage: portcullis keycloak configure [--wipe-realm]

  configure   Import/patch the portcullis realm (LDAP, sign-in flows, scopes, branding)
EOF
}

help_keycloak_configure() {
  cat <<'EOF'
Usage: portcullis keycloak configure [--wipe-realm]

Idempotent post-start configuration of the portcullis realm via the admin
API on 127.0.0.1:8080 (override with KEYCLOAK_URL):
  - imports keycloak/realm-export.json if the realm does not exist
  - points the LDAP federation at LLDAP (LLDAP_BASE_DN, LLDAP_ADMIN_PASSWORD);
    users and groups deleted in LLDAP are removed from Keycloak (hourly sync,
    removeInvalidUsersEnabled, group mapper drops missing groups)
  - sets sslRequired=external, browserFlow=portcullis-universal, no ACR→LoA
  - binds directGrantFlow=portcullis-direct-grant and
    resetCredentialsFlow=portcullis-reset-credentials, always (each refuses
    an account that isn't in the directory)
    map, brute-force protection (10 failures, then 60 s more per failure up
    to 15 min, never permanent) and the passkey policy (direct attestation,
    any attachment, resident key + user verification required)
  - offline sessions at most 30 days idle / 90 days total (the Hub sets
    shorter values on its AI clients); refresh-token rotation off (realm-wide
    rotation would break concurrent forward-auth refreshes)
  - rebuilds every top-level flow of the file whose tree changed (the browser
    flow with the sign-in extension's methods and template check, the invite
    identity provider's first-login / post-login flows)
  - keeps webauthn-register-passwordless enabled and the two-factor
    webauthn-register disabled
  - the authenticator-app (OTP) policy: HmacSHA1, 6 digits, 30 s, one step
    of clock drift, each code accepted once; registers and enables the
    CONFIGURE_TOTP and delete_credential required actions, each asking for
    a sign-in within the last 5 minutes; read back, a difference fails
  - the invite identity provider portcullis-invite (enroll; URLs + client
    secret from secrets/enroll/invite-client-secret) and the service-account
    client portcullis-enroll (view-users, manage-users)
  - lldap_admin = realm-admin of the portcullis realm (realm console)
  - pushes the X.509 authenticator settings from the file (CRL check against
    Vault's pki_int CRL, trust re-validation, clientAuth EKU) to the realm
  - checks the sign-in executions' AMR reference values (max age 10 h),
    ensures the amr mapper, the sign-in extension's impersonation mapper
    (both on the acr scope) and groups scope
  - registers and enables the portcullis-impersonation-notice required
    action (the person's notice after an administrator signed in as them)
  - registers and enables the portcullis-let-through required action (the
    "Let through" page after an interactive sign-in, the gate rising)
  - ensures the email-unverified scope (email claim, no email_verified) that
    Hub templates opt into with keycloak_clients[].email_verified_claim: false
  - portcullis-forward-auth: acr/groups scopes, no default acr, requires PKCE S256, the
    auth.<domain> callback (keeps the Hub's extra-domain callbacks), and the
    portcullis-invite-client scope (setup links work only through it)
  - applies PORTAL_DISPLAY_NAME branding (it creates no user: every person
    comes from LLDAP)
  - never touches the Hub's AI clients (portcullis.hub.template =
    portcullis-ai) or its mcp:* client scopes

Options:
  --wipe-realm   delete the realm first and re-import it from the file
                 (users' passkeys are lost; clients must then be
                 re-registered with `portcullis oidc register`)
EOF
}

help_oidc() {
  cat <<'EOF'
Usage: portcullis oidc register

  register    Create the core OIDC clients and push their secrets from .env
EOF
}

help_oidc_register() {
  cat <<'EOF'
Usage: portcullis oidc register

Create the portcullis-forward-auth client (and netbird-dashboard when
NETBIRD_OIDC_CLIENT_SECRET is set in .env) and set
each client's secret in Keycloak to the value in .env, so oauth2-proxy and
Keycloak always agree. Idempotent. After changing FORWARD_AUTH_CLIENT_SECRET
run this, then `portcullis up`.
EOF
}

cmd_keycloak() {
  local sub="${1:-}" wipe=false
  [ $# -gt 0 ] && shift
  case "$sub" in
    ""|-h|--help|help) help_keycloak; [ -n "$sub" ] || exit 2; return 0 ;;
    configure) ;;
    *) usage_error keycloak "unknown subcommand: $sub" ;;
  esac
  while [ $# -gt 0 ]; do
    case "$1" in
      --wipe-realm) wipe=true ;;
      -h|--help) help_keycloak_configure; return 0 ;;
      *) usage_error "keycloak configure" "unknown argument: $1" ;;
    esac
    shift
  done
  need_env
  keycloak_configure "$wipe"
}

cmd_oidc() {
  local sub="${1:-}"
  [ $# -gt 0 ] && shift
  case "$sub" in
    ""|-h|--help|help) help_oidc; [ -n "$sub" ] || exit 2; return 0 ;;
    register) ;;
    *) usage_error oidc "unknown subcommand: $sub" ;;
  esac
  while [ $# -gt 0 ]; do
    case "$1" in
      -h|--help) help_oidc_register; return 0 ;;
      *) usage_error "oidc register" "unknown argument: $1" ;;
    esac
  done
  need_env
  oidc_register
}
