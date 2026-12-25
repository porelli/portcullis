# shellcheck shell=bash
#
# Users: one-time invite links (`portcullis invite`, enroll/src/invite/), the
# Hub's LLDAP service account (integration contract §9.1) and the secret
# files of both.
#
# No secret on a command line: LLDAP calls run inside the lldap container
# (`docker compose exec -T lldap ...`) with the password / token on stdin;
# curl expands the bearer token from its environment
# (--variable/--expand-header) instead of argv. One accepted exception: the
# admin JWT as lldap_set_password's --token (below) — inside the container,
# but a container process's argv is still visible from the host.

HUB_LLDAP_USER="portcullis-hub"

# users_secret_files — create the files nothing else generates (idempotent;
# modes and groups: secrets_fix_perms):
#   secrets/enroll/invite-client-secret   Keycloak ⇄ enroll invite OIDC client
#   secrets/enroll/keycloak-client-secret Keycloak client portcullis-enroll
#   secrets/enroll/invite-api-secret      Hub → enroll invite API bearer secret
#   secrets/hub/invite/secret             the same value, readable by the Hub
#   secrets/hub/lldap/{username,password} the Hub's LLDAP service account
users_secret_files() {
  local s="$PORTCULLIS_ROOT/secrets" f
  (umask 077 && mkdir -p "$s/enroll" "$s/hub/invite" "$s/hub/lldap")
  for f in enroll/invite-client-secret enroll/keycloak-client-secret enroll/invite-api-secret hub/lldap/password; do
    [ -s "$s/$f" ] || (umask 077 && gen_alnum 48 > "$s/$f")
  done
  [ "$(cat "$s/hub/lldap/username" 2>/dev/null)" = "$HUB_LLDAP_USER" ] || (umask 077 && echo "$HUB_LLDAP_USER" > "$s/hub/lldap/username")
  # One value, two owners (a file has one group): enroll 10002, Hub 10001.
  cmp -s "$s/enroll/invite-api-secret" "$s/hub/invite/secret" 2>/dev/null \
    || (umask 077 && cat "$s/enroll/invite-api-secret" > "$s/hub/invite/secret")
}

# ── LLDAP's key seed ───────────────────────────────────────
#
# LLDAP derives the OPAQUE server key that protects every stored password
# from key_seed. The upstream image's config template ships a PUBLIC
# default seed ("RanD0m STR1ng"): with it, anyone holding users.db (a
# backup's lldap_data archive) can attack the stored passwords offline
# without any server secret. So each install has its own seed:
#
#   secrets/lldap/key-seed   48 CSPRNG bytes, base64 (64 characters, no
#                            newline). Made once by init (0600), then
#                            operator-owned, group 1000 (the -rootless
#                            image's lldap), 0640; the directory 0700.
#                            Backed up and restored with secrets/.
#
# LLDAP reads it through LLDAP_KEY_SEED_FILE (its env provider's _FILE
# form: never argv, never a plain env value); LLDAP_KEY_FILE is empty, so a
# missing, empty or unreadable seed makes LLDAP refuse to start instead of
# writing a random key file. The image's entrypoint is not used (it copies
# the template, public seed included, into /data/lldap_config.toml):
# LLDAP runs with --config-file /dev/null and is configured by env only.
# A new seed invalidates every stored LLDAP password (LLDAP refuses to
# start until forced): it is NEVER regenerated on an existing install.
LLDAP_KEY_SEED_PUBLIC_DEFAULT="RanD0m STR1ng"
LLDAP_KEY_SEED_MIN=44   # base64 of 32 bytes

lldap_key_seed_file() { printf '%s/secrets/lldap/key-seed' "$PORTCULLIS_ROOT"; }

# lldap_key_seed_problem [file] — why LLDAP would run without a usable
# per-install seed (one line, never the seed), or nothing when the file
# (default: this install's; restore checks the backup's) is fine.
# shellcheck disable=SC2120  # backup.sh passes the backup's file
lldap_key_seed_problem() {
  local f="${1:-}" n
  [ -n "$f" ] || f="$(lldap_key_seed_file)"
  if [ -d "$f" ]; then echo "secrets/lldap/key-seed is a directory (made by Docker?): remove it and restore the file from a backup"; return 0; fi
  if [ ! -s "$f" ]; then echo "secrets/lldap/key-seed is missing or empty: LLDAP would have no seed"; return 0; fi
  if [ ! -r "$f" ]; then echo "secrets/lldap/key-seed is not readable"; return 0; fi
  n="$(wc -c < "$f" | tr -d ' ')"
  if [ "$(cat "$f")" = "$LLDAP_KEY_SEED_PUBLIC_DEFAULT" ]; then echo "secrets/lldap/key-seed is LLDAP's public default seed"; return 0; fi
  if [ "$n" -lt "$LLDAP_KEY_SEED_MIN" ]; then echo "secrets/lldap/key-seed is too short ($n characters, at least $LLDAP_KEY_SEED_MIN: 32 random bytes, base64)"; return 0; fi
  if [ "$(LC_ALL=C tr -d 'A-Za-z0-9+/=' < "$f" | wc -c | tr -d ' ')" != 0 ]; then echo "secrets/lldap/key-seed is not base64 (made by hand? generate it with openssl rand -base64 48)"; return 0; fi
  return 0
}

# lldap_key_seed_require — fail closed (up / upgrade / init) when the seed
# isn't usable. Existing installs are fixed by hand (LLDAP_KEY_SEED_DOC).
LLDAP_KEY_SEED_DOC="docs/operations/hardening.md#lldaps-key-seed"
lldap_key_seed_require() {
  local p
  p="$(lldap_key_seed_problem)"
  [ -z "$p" ] || fail "LLDAP: $p. Refusing to start LLDAP without its own key seed ($LLDAP_KEY_SEED_DOC)."
}

# lldap_key_seed_generate — init only: the seed when there is no file at
# all. It never replaces one: a present file (even an empty one) is only
# checked (lldap_key_seed_require). Written to a 0600 temporary file,
# checked to be 64 characters, then hard-linked into place (ln refuses an
# existing target, so a concurrent writer can't be overwritten either).
# Sets LLDAP_KEY_SEED_MADE=true when it made one.
# shellcheck disable=SC2034  # LLDAP_KEY_SEED_MADE is read by stack.sh
lldap_key_seed_generate() {
  local f d tmp
  LLDAP_KEY_SEED_MADE=false
  f="$(lldap_key_seed_file)"
  d="${f%/*}"
  [ ! -d "$f" ] || fail "$f is a directory (made by Docker): remove it (rmdir) and run again"
  if [ ! -e "$f" ] && [ ! -L "$f" ]; then
    (umask 077 && mkdir -p "$d")
    chmod 700 "$d"
    tmp="$(umask 077 && mktemp "$d/.key-seed.XXXXXX")"
    if ! openssl rand -base64 48 | tr -d '\n' > "$tmp" || [ "$(wc -c < "$tmp" | tr -d ' ')" != 64 ]; then
      rm -f "$tmp"
      fail "could not generate secrets/lldap/key-seed"
    fi
    chmod 600 "$tmp"
    if ! ln "$tmp" "$f" 2>/dev/null; then
      rm -f "$tmp"
      fail "secrets/lldap/key-seed appeared while it was being generated: not overwriting it"
    fi
    rm -f "$tmp"
    LLDAP_KEY_SEED_MADE=true
    ok "Generated secrets/lldap/key-seed (protects LLDAP's stored passwords; backed up with secrets/)."
  fi
  lldap_key_seed_require
}

# lldap_key_seed_new_on_old_data — init (docker / podman), right after
# lldap_key_seed_generate made a seed: refuse when lldap_data already holds
# a users.db. Its passwords are bound to another key (an install made
# before the seed, or one whose seed was lost): LLDAP would refuse to
# start, late, at the health wait. The seed just made is removed again, so
# a re-run behaves the same; the fix is by hand (LLDAP_KEY_SEED_DOC).
lldap_key_seed_new_on_old_data() {
  local vol="${COMPOSE_PROJECT_NAME:-portcullis}_lldap_data"
  _rt_docker_only
  [ "${LLDAP_KEY_SEED_MADE:-false}" = true ] || return 0
  docker volume inspect "$vol" >/dev/null 2>&1 || return 0
  ct_run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --mount "type=volume,src=$vol,dst=/v,readonly" "$PORTCULLIS_HELPER_IMAGE" test -e /v/users.db >/dev/null 2>&1 || return 0
  rm -f "$(lldap_key_seed_file)"
  fail "LLDAP: the volume $vol already holds a users.db, but this install had no secrets/lldap/key-seed. A new seed would void its stored passwords (LLDAP refuses to start). Restore the seed from a backup, or fix it by hand ($LLDAP_KEY_SEED_DOC). The seed just made was removed again; nothing was started."
}

# lldap_key_seed_fix_perms — called by secrets_fix_perms: the directory
# 0700 (single-file bind, nothing traverses it), the file 0640 group 1000.
lldap_key_seed_fix_perms() {
  local f
  f="$(lldap_key_seed_file)"
  [ -d "${f%/*}" ] || return 0
  chmod 700 "${f%/*}"
  [ -f "$f" ] || return 0
  chmod 640 "$f"
  ct_own "$(ct_operator_id):$CT_UID_LLDAP" "$f"
}

# lldap_key_seed_runtime_problems — what the RUNNING LLDAP container has
# (one problem per line, never a value): a plain LLDAP_KEY_SEED in its
# environment, no readable LLDAP_KEY_SEED_FILE, LLDAP_KEY_FILE set, or a
# key_seed in /data/lldap_config.toml (the image template's public default,
# left there by the old entrypoint, or any other). Nothing when LLDAP
# doesn't run (status shows that) or all is well.
lldap_key_seed_runtime_problems() {
  local out
  rt_running lldap 2>/dev/null || return 0
  # shellcheck disable=SC2016  # expanded by the container's sh
  out="$(rt_exec lldap -- sh -c '
    [ -z "${LLDAP_KEY_SEED+x}" ] || echo plain-env
    { [ -n "${LLDAP_KEY_SEED_FILE:-}" ] && [ -s "$LLDAP_KEY_SEED_FILE" ] && [ -r "$LLDAP_KEY_SEED_FILE" ]; } || echo no-seed-file
    [ -z "${LLDAP_KEY_FILE:-}" ] || echo key-file
    c=/data/lldap_config.toml
    if [ -f "$c" ] && grep -Eq "^[[:space:]]*key_seed[[:space:]]*=" "$c"; then
      if grep -Fq "$1" "$c"; then echo config-default; else echo config-seed; fi
    fi
    echo checked' _ "$LLDAP_KEY_SEED_PUBLIC_DEFAULT" 2>/dev/null)" || true
  case "$out" in *checked*) ;; *) echo "the LLDAP container's key seed couldn't be checked (exec failed)"; return 0 ;; esac
  case "$out" in *plain-env*) echo "LLDAP_KEY_SEED is set in the LLDAP container's environment (the seed belongs in secrets/lldap/key-seed, read through LLDAP_KEY_SEED_FILE)" ;; esac
  case "$out" in *no-seed-file*) echo "the LLDAP container has no readable LLDAP_KEY_SEED_FILE (recreate it: ./portcullis up)" ;; esac
  case "$out" in *key-file*) echo "LLDAP_KEY_FILE is set in the LLDAP container (it must be empty: the seed is the key)" ;; esac
  case "$out" in *config-default*) echo "/data/lldap_config.toml in lldap_data carries LLDAP's public default key_seed: delete that file ($LLDAP_KEY_SEED_DOC)" ;; esac
  case "$out" in *config-seed*) echo "/data/lldap_config.toml in lldap_data carries a key_seed: delete that file (the seed is secrets/lldap/key-seed only)" ;; esac
  return 0
}

# LLDAP_READINESS_USER: the name LLDAP's Kubernetes readiness probe logs in
# as with a public password (charts/portcullis/templates/lldap.yaml); it
# must never exist (the Hub and enroll refuse it, case-insensitively).
LLDAP_READINESS_USER=portcullis-readiness-none

# lldap_readiness_user_line — on Kubernetes, a warning line when LLDAP
# holds a user named $LLDAP_READINESS_USER (final review M6: made by hand,
# in LLDAP's own UI; LLDAP's names are lowercase), or when that couldn't be
# checked; nothing when it doesn't exist. Always returns 0.
lldap_readiness_user_line() {
  _rt_is_kube || return 0
  local tok out
  [ -n "${LLDAP_ADMIN_PASSWORD:-}" ] && tok="$( (_lldap_login) 2>/dev/null)" || true
  [ -n "${tok:-}" ] || { echo "the reserved name $LLDAP_READINESS_USER couldn't be checked (no LLDAP admin login)"; return 0; }
  out="$(_lldap_gql "$tok" 'query($id: String!) { user(userId: $id) { id } }' "$(jq -nc --arg id "$LLDAP_READINESS_USER" '{id: $id}')" 2>/dev/null)" || true
  case "$(printf '%s' "$out" | jq -r 'if (.data.user.id // "") != "" then "present" elif has("errors") or has("data") then "absent" else "unknown" end' 2>/dev/null)" in
    present) echo "LLDAP has a user named $LLDAP_READINESS_USER, the name its readiness probe logs in as with a public password: delete that user in LLDAP (if its password is the probe's, LLDAP turns unready and the directory is down)" ;;
    absent) ;;
    *) echo "the reserved name $LLDAP_READINESS_USER couldn't be checked (LLDAP didn't answer)" ;;
  esac
  return 0
}

# _lldap_login — prints an LLDAP JWT for the LLDAP admin (LLDAP_ADMIN_PASSWORD).
_lldap_login() {
  env_require LLDAP_ADMIN_PASSWORD
  # The password reaches jq through its environment, never argv.
  LLDAP_ADMIN_PASSWORD="$LLDAP_ADMIN_PASSWORD" jq -nc '{username: "admin", password: env.LLDAP_ADMIN_PASSWORD}' \
    | rt_exec -i lldap -- curl -sf --max-time 20 http://localhost:17170/auth/simple/login \
        -H 'Content-Type: application/json' -d @- | jq -r '.token // empty'
}

# _lldap_gql <token> <query> [variables-json] — GraphQL as the LLDAP admin.
_lldap_gql() {
  local vars="${3:-}"
  [ -n "$vars" ] || vars='{}'
  # shellcheck disable=SC2016  # expanded by the container's sh / curl
  { printf '%s\n' "$1"; jq -nc --arg q "$2" --argjson v "$vars" '{query: $q, variables: $v}'; } \
    | rt_exec -i lldap -- sh -c 'read -r T; export T; exec curl -sf --max-time 20 --variable %T \
        --expand-header "Authorization: Bearer {{T}}" -H "Content-Type: application/json" \
        -d @- http://localhost:17170/api/graphql'
}

# lldap_service_account — the Hub's LLDAP account (contract §9.1): user
# portcullis-hub in lldap_admin with the password in
# secrets/hub/lldap/password. Created if missing, re-added to the group,
# password reset when it no longer logs in. Needs a running LLDAP.
# Always returns 0 (it runs under set -e); sets LLDAP_SA_CHANGED=true when it
# created the account, added it to lldap_admin or reset its password.
# shellcheck disable=SC2034  # LLDAP_SA_CHANGED is read by stack.sh
lldap_service_account() {
  local tok out gid pw="$PORTCULLIS_ROOT/secrets/hub/lldap/password"
  LLDAP_SA_CHANGED=false
  info "Ensuring the Hub's LLDAP service account ($HUB_LLDAP_USER)..."
  [ -s "$pw" ] || users_secret_files
  tok="$(_lldap_login)" || true
  [ -n "$tok" ] || { warn "    cannot log in to LLDAP as admin — service account not checked"; return 0; }
  out="$(_lldap_gql "$tok" 'query($id: String!) { user(userId: $id) { id groups { displayName } } }' \
    "$(jq -nc --arg id "$HUB_LLDAP_USER" '{id: $id}')" || true)"
  if ! printf '%s' "$out" | jq -e '.data.user.id' >/dev/null 2>&1; then
    out="$(_lldap_gql "$tok" 'mutation($u: CreateUserInput!) { createUser(user: $u) { id } }' \
      "$(jq -nc --arg id "$HUB_LLDAP_USER" --arg d "${PORTCULLIS_DOMAIN:-portcullis.local}" \
        '{u: {id: $id, email: ($id + "@" + $d), displayName: "Portcullis Hub (service account)"}}')" || true)"
    if printf '%s' "$out" | jq -e '.data.createUser.id' >/dev/null 2>&1; then
      echo "    created $HUB_LLDAP_USER"
      LLDAP_SA_CHANGED=true
    else
      warn "    could not create $HUB_LLDAP_USER: $(printf '%s' "$out" | jq -c '.errors // .' 2>/dev/null)"
      return 0
    fi
    out='{"data":{"user":{"groups":[]}}}'
  fi
  if ! printf '%s' "$out" | jq -e 'any(.data.user.groups[]?; .displayName == "lldap_admin")' >/dev/null; then
    gid="$(_lldap_gql "$tok" '{ groups { id displayName } }' | jq -r '.data.groups[]? | select(.displayName == "lldap_admin") | .id')"
    out="$(_lldap_gql "$tok" 'mutation($u: String!, $g: Int!) { addUserToGroup(userId: $u, groupId: $g) { ok } }' \
      "$(jq -nc --arg u "$HUB_LLDAP_USER" --argjson g "${gid:-0}" '{u: $u, g: $g}')" || true)"
    if printf '%s' "$out" | jq -e '.data.addUserToGroup.ok' >/dev/null 2>&1; then
      echo "    $HUB_LLDAP_USER: added to lldap_admin"
      LLDAP_SA_CHANGED=true
    else
      warn "    could not add $HUB_LLDAP_USER to lldap_admin"
    fi
  fi
  # Password: try it; reset it when LLDAP and the file disagree.
  if jq -nc --arg u "$HUB_LLDAP_USER" --rawfile p "$pw" '{username: $u, password: ($p | rtrimstr("\n"))}' \
      | rt_exec -i lldap -- curl -sf -o /dev/null --max-time 20 http://localhost:17170/auth/simple/login \
          -H 'Content-Type: application/json' -d @-; then
    echo "    $HUB_LLDAP_USER: password matches secrets/hub/lldap/password"
    return 0
  fi
  # lldap_set_password takes the user's password from LLDAP_USER_PASSWORD;
  # it has no env / file option for the admin credential, so the short-lived
  # admin JWT is its one secret argument (secret-argv-ok, the accepted
  # exception): it reaches the lldap container on stdin, but the tool's argv
  # there is visible from the host (ps) while it runs.
  # shellcheck disable=SC2016
  if { printf '%s\n' "$tok"; cat "$pw"; echo; } | rt_exec -i lldap -- sh -c 'read -r T; read -r P; export LLDAP_USER_PASSWORD="$P";
      exec /app/lldap_set_password --base-url http://localhost:17170 --token "$T" --username "$1"' _ "$HUB_LLDAP_USER" >/dev/null; then # secret-argv-ok: inside the lldap container
    echo "    $HUB_LLDAP_USER: password set from secrets/hub/lldap/password"
    LLDAP_SA_CHANGED=true
    return 0
  else
    warn "    could not set the password of $HUB_LLDAP_USER"
    return 0
  fi
}

# invite_create <user> [ttl] [landing] — prints the one-time setup link
# (JSON from `enroll invite`, see enroll/src/invite/mod.rs).
invite_create() {
  local user="$1" ttl="${2:-}" landing="${3:-}" out
  local -a args=("$user")
  [ -z "$ttl" ] || args+=(-ttl "$ttl")
  [ -z "$landing" ] || args+=(-landing "$landing")
  out="$(rt_exec enroll -- enroll invite "${args[@]}")" || fail "enroll refused the invite for $user (see above; is the stack up?)"
  printf '%s' "$out" | jq -e '.url' >/dev/null 2>&1 || fail "unexpected answer from enroll: $out"
  printf '%s' "$out"
}

# The credentials `invite --replace-keys` deletes: every passkey kind and
# every authenticator app (`otp`: a lost phone is a lost second factor too).
INVITE_PASSKEY_TYPES_JQ='.[]? | select(.type | IN("webauthn", "webauthn-passwordless", "portcullis-device-passkey", "portcullis-security-key", "otp")) | .id'

# invite_replace_keys <user> — delete the user's passkeys, security keys and
# authenticator apps in Keycloak and end their sessions (lost or stolen key
# or phone), before a new link. The password stays.
invite_replace_keys() {
  local user="$1" uid cid code n=0
  require_cmd curl
  kc_login
  uid="$(kc_get "/$KC_REALM/users?username=$(jq -rn --arg u "$user" '$u|@uri')&exact=true" | jq -r '.[0].id // empty')"
  [ -n "$uid" ] || fail "$user is not known to Keycloak (no such LLDAP user?)"
  # Every passkey kind (contract §8.1 "Methods"): the stock types and the
  # extension's device-bound / security-key types; and `otp` (totp).
  for cid in $(kc_get "/$KC_REALM/users/$uid/credentials" | jq -r "$INVITE_PASSKEY_TYPES_JQ"); do
    code="$(kc_send DELETE "/$KC_REALM/users/$uid/credentials/$cid" < /dev/null)"
    [ "$code" = 204 ] || fail "could not delete a key of $user (HTTP $code)"
    n=$((n + 1))
  done
  code="$(kc_send POST "/$KC_REALM/users/$uid/logout" < /dev/null)"
  _kc_report "$user: removed $n key(s) and authenticator app(s), signed out everywhere" "$code" 204 || fail "could not sign $user out"
}

help_invite() {
  cat <<'EOF'
Usage: portcullis invite <user> [--ttl DURATION] [--to hub|portal|URL] [--replace-keys] [--json]

Prints a one-time setup link for an LLDAP user. Opening it lets the user
register a passkey / security key (YubiKey) and signs them in: no password,
no other step. The link is single use, expires after --ttl (default 72h,
max 168h) and replaces the user's previous links. Pending links do not
survive a restart of the enroll container.

This is also how the bootstrap `admin` gets (or recovers) its key: the Hub
refuses invites for `admin`; only the server can issue them.

  --ttl DURATION   Go duration, e.g. 30m, 24h
  --to             where to land afterwards: hub (https://hub.<domain>/),
                   portal (https://<domain>/, default) or an https URL on
                   the domain
  --replace-keys   lost / stolen key: first delete ALL of the user's passkeys,
                   security keys and authenticator apps in Keycloak and sign
                   them out everywhere.
                   Without it the new key is added next to the old ones (a
                   spare key); the old ones keep working.
  --json           print enroll's JSON ({"url","expires_at"})
EOF
}

cmd_invite() {
  local user="" ttl="" to="portal" json=false replace=false landing out
  while [ $# -gt 0 ]; do
    case "$1" in
      -h|--help) help_invite; return 0 ;;
      --ttl) [ $# -ge 2 ] || usage_error invite "--ttl needs a value"; ttl="$2"; shift ;;
      --to) [ $# -ge 2 ] || usage_error invite "--to needs a value"; to="$2"; shift ;;
      --json) json=true ;;
      --replace-keys) replace=true ;;
      -*) usage_error invite "unknown option: $1" ;;
      *) [ -z "$user" ] || usage_error invite "one user only"; user="$1" ;;
    esac
    shift
  done
  [ -n "$user" ] || usage_error invite "missing <user>"
  [[ "$user" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$ ]] || usage_error invite "invalid user name: $user"
  case "$to" in
    hub|portal|https://*) ;;
    *) usage_error invite "--to must be hub, portal or an https URL" ;;
  esac
  require_cmd docker jq
  need_env
  case "$to" in
    hub) landing="https://hub.${PORTCULLIS_DOMAIN:-portcullis.local}/" ;;
    portal) landing="" ;;
    *) landing="$to" ;;
  esac
  out="$(invite_create "$user" "$ttl" "$landing")"
  # The link first: if it can't be made, the old keys stay.
  if [ "$replace" = true ]; then
    invite_replace_keys "$user" >&2
  fi
  if [ "$json" = true ]; then
    printf '%s\n' "$out"
  else
    ok "One-time setup link for $user (expires $(printf '%s' "$out" | jq -r .expires_at)):"
    printf '\n  %s\n\n' "$(printf '%s' "$out" | jq -r .url)"
    echo "    Send it to $user over a channel you trust. It works once."
  fi
}

# The forwarder lldap-ui runs under rootless Podman (container addresses
# live in the rootless network namespace, unreachable from the host).
LLDAP_UI_FORWARD_IMAGE="docker.io/alpine/socat:1.8.1.3@sha256:e8a6e8868a8e6e01d9c2c321a8f8d4474d2d741d962462e5c5a124a8e66a0055"

help_lldap_ui() {
  cat <<'EOF'
Usage: portcullis lldap-ui

Break-glass access to LLDAP's own web UI. directory.<domain> only redirects
to people.<domain>, the Hub's directory (LLDAP has no single sign-on), so
LLDAP's UI is reachable only from the server. Prints the SSH tunnel to run on your machine; then open
http://localhost:17170 and sign in as the LLDAP admin (LLDAP_ADMIN_PASSWORD
in .env). Use it for recovery only: day-to-day, people and groups are
managed at people.<domain>.

Under rootless Podman (CONTAINER_RUNTIME=podman) the container's address
isn't reachable from the host: lldap-ui runs a forwarder container
(socat, read-only, no capabilities) publishing LLDAP on
127.0.0.1:17170 of the server (LLDAP_UI_PORT to change it) while it runs
(Ctrl-C stops and removes it), and the tunnel targets that port.
EOF
}

# _lldap_ui_podman — the forwarder on the portcullis network, published on
# the server's loopback only, removed when the command ends.
_lldap_ui_podman() {
  local port="${LLDAP_UI_PORT:-17170}" name="portcullis-lldap-ui-$$"
  _rt_docker_only
  [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] \
    || fail "LLDAP_UI_PORT=$port is not a port between 1024 and 65535"
  # shellcheck disable=SC2064  # $name is fixed now
  trap "docker rm -f '$name' >/dev/null 2>&1 || true" EXIT
  trap 'exit 130' INT TERM
  docker run -d --rm --name "$name" --network portcullis -p "127.0.0.1:$port:17170" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 65534:65534 \
    --memory 32m --pids-limit 32 "$LLDAP_UI_FORWARD_IMAGE" \
    TCP-LISTEN:17170,fork,reuseaddr TCP:lldap:17170 >/dev/null \
    || fail "could not start the LLDAP forwarder (is 127.0.0.1:$port free? set LLDAP_UI_PORT)"
  ok "LLDAP's web UI is forwarded to 127.0.0.1:$port on this server while this runs (Ctrl-C stops it). On your machine run:"
  printf '\n  ssh -N -L 17170:127.0.0.1:%s %s@%s\n\n' "$port" "$(id -un)" "$(hostname -f 2>/dev/null || hostname)"
  echo "    then open http://localhost:17170 and sign in as the LLDAP admin (LLDAP_ADMIN_PASSWORD in .env)."
  while [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = true ]; do sleep 5; done
  fail "the LLDAP forwarder stopped"
}

cmd_lldap_ui() {
  while [ $# -gt 0 ]; do
    case "$1" in
      -h|--help) help_lldap_ui; return 0 ;;
      *) usage_error lldap-ui "unknown argument: $1" ;;
    esac
  done
  need_env
  if _rt_is_kube; then
    # K16: a port-forward to LLDAP's own UI on this server's loopback.
    local port="${LLDAP_UI_PORT:-17170}"
    rt_running lldap || fail "LLDAP is not running (portcullis up)"
    ok "LLDAP's web UI on 127.0.0.1:$port (this server only) until you press Ctrl-C. On your machine run:"
    printf '\n  ssh -N -L 17170:127.0.0.1:%s %s@%s\n\n' "$port" "$(id -un)" "$(hostname -f 2>/dev/null || hostname)"
    echo "    then open http://localhost:17170 and sign in as the LLDAP admin (LLDAP_ADMIN_PASSWORD in .env)."
    kube_ctl -n "$(kube_ns)" port-forward --address 127.0.0.1 svc/lldap "$port:17170" >/dev/null
    return
  fi
  require_cmd docker
  _lldap_ui_run
}

# _lldap_ui_run — the docker / podman way to LLDAP's own UI (an SSH tunnel
# to its container address; podman: a loopback forwarder).
_lldap_ui_run() {
  local id ip
  _rt_docker_only
  id="$(dc ps -q lldap 2>/dev/null || true)"
  [ -n "$id" ] || fail "LLDAP is not running (portcullis up)"
  if _rt_is_podman; then
    _lldap_ui_podman
    return
  fi
  ip="$(docker inspect -f '{{with index .NetworkSettings.Networks "portcullis"}}{{.IPAddress}}{{end}}' "$id")"
  [ -n "$ip" ] || fail "LLDAP has no address on the portcullis network"
  ok "LLDAP's web UI listens on $ip:17170 (reachable from this server only). On your machine run:"
  printf '\n  ssh -N -L 17170:%s:17170 %s@%s\n\n' "$ip" "$(id -un)" "$(hostname -f 2>/dev/null || hostname)"
  echo "    then open http://localhost:17170 and sign in as the LLDAP admin (LLDAP_ADMIN_PASSWORD in .env)."
}
