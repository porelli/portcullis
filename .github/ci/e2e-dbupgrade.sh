#!/usr/bin/env bash
# e2e-dbupgrade (contract §13.19 "Core databases"; Hub design 2026-12-08
# §6.4): core installed on PostgreSQL 18 — the major existing installs run
# — through the CLI's own pin file (as `./portcullis upgrade` declining a
# new major leaves it), an LLDAP person and Keycloak's data digested; then
# `./portcullis db upgrade --yes` with a forced failure after the new
# server started (PORTCULLIS_DB_TEST_FAIL, CI only: it can only make the
# run fail) → rolled back from the dump: PostgreSQL 18 again, the pin back,
# the same data, Keycloak healthy; then the real upgrade → docker-compose
# .yml's major (19; versioned layout, the old cluster gone), no pin, the
# same data, Keycloak healthy and configured, status clean.
set -Eeuo pipefail
cd "$(dirname "$0")/../.."

OLD_IMG="docker.io/library/postgres:18.7-alpine3.24@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71"
OLD=18
NEW="$(sed -n 's#^    image: docker\.io/library/postgres:\([0-9]*\)\..*#\1#p' docker-compose.yml)"
[[ "$NEW" =~ ^[0-9]+$ ]] && [ "$NEW" -gt "$OLD" ] || { echo "FAIL: docker-compose.yml's postgres major is '$NEW', not newer than $OLD"; exit 1; }
redact() { sed -E 's#(/invite/)[A-Za-z0-9_-]+#\1<redacted>#g'; }
# What failed, in this step's own log (flaky-tests #35: a failure here left
# no trace when the job's log was lost): the phase, the line and command
# of a set -e exit, the CLI's last output and the containers' states, each
# read bounded (a wedged engine can't hang the step).
PHASE="setup"
diag() {
  echo "── e2e-dbupgrade diagnostics (phase: $PHASE) ──"
  for f in /tmp/db-*.txt; do [ -f "$f" ] && { echo "── tail $f"; tail -n 15 "$f" | redact; }; done
  echo "── docker compose ps -a"; timeout -k 5 30 docker compose ps -a 2>&1 || echo "(exit $?)"
}
trap 'echo "FAIL: line $LINENO: $BASH_COMMAND (exit $?) in phase $PHASE"; diag' ERR
fail() { echo "FAIL: $* (phase $PHASE)"; trap - ERR; diag; exit 1; }

# The Keycloak database's content that an upgrade must keep: the realms,
# clients, users (with their federation link), credentials, groups and
# memberships, attributes, and the components (the LDAP federation).
# Tables Keycloak itself rewrites at every start or configure (sessions,
# events, migration records) aren't part of it. digest_lines prints them
# one per line (shown on a mismatch).
DIGEST_SQL="
  select 'realm=' || md5(coalesce(string_agg(name, ',' order by name), '')) from realm
  union all select 'client=' || md5(coalesce(string_agg(client_id || ':' || realm_id, ',' order by client_id, realm_id), '')) from client
  union all select 'credential=' || count(*) from credential
  union all select 'group=' || md5(coalesce(string_agg(name, ',' order by name), '')) from keycloak_group
  union all select 'membership=' || count(*) from user_group_membership
  union all select 'component=' || md5(coalesce(string_agg(name || ':' || provider_id, ',' order by name, provider_id), '')) from component"
digest_lines() { docker compose exec -T postgres psql -X -A -t -U keycloak -d keycloak -c "$DIGEST_SQL" | sort; }
# Keycloak's users: LDAP users are imported on lookup (Keycloak's own
# federation, any time it runs), so the check is that every user from
# before is still there with its federation link — never a lost one.
users() { docker compose exec -T postgres psql -X -A -t -U keycloak -d keycloak -c "select username || ':' || coalesce(federation_link, '') || ':' || realm_id from user_entity order by 1"; }
digest() { digest_lines | md5sum | cut -d' ' -f1; }
check_digest() { # <label>
  local got lost
  got="$(digest_lines)"
  [ "$got" = "$want_lines" ] || { echo "before:"; echo "$want_lines"; echo "after:"; echo "$got"; fail "data after $1 differ"; }
  lost="$(comm -23 <(printf '%s\n' "$want_users") <(users))"
  [ -z "$lost" ] || fail "users lost after $1: $lost"
}

pg_major() { docker compose exec -T postgres psql -X -A -t -U keycloak -d keycloak -c 'show server_version_num' | cut -c1-2; }

kc_ready() {
  for _ in $(seq 1 100); do
    curl -sf http://127.0.0.1:9000/health/ready >/dev/null && return 0
    sleep 3
  done
  return 1
}

PHASE="init on $OLD"
# ── core on PostgreSQL $OLD (from 18 on the pin has no PGDATA: the
# image's default is <major>/docker) ──
printf 'services:\n  postgres:\n    image: %s\n' "$OLD_IMG" > .portcullis-db-pin.yml
./portcullis init --runtime docker --non-interactive --domain "$E2E_DOMAIN" \
  --email ci@portcullis.local --dns-provider none --no-config-repo 2>&1 | redact
[ "$(pg_major)" = "$OLD" ] || fail "core isn't on PostgreSQL $OLD"
bash .github/ci/lldap-create-person.sh db-person
./portcullis keycloak configure >/dev/null
kc_ready || fail "Keycloak isn't ready"
./portcullis db status | tee /tmp/db-status.txt
grep -q "^data:      PostgreSQL $OLD" /tmp/db-status.txt && grep -q "^compose:   PostgreSQL $NEW" /tmp/db-status.txt \
  && grep -q 'pinned' /tmp/db-status.txt || fail "db status: $(cat /tmp/db-status.txt)"
want_lines="$(digest_lines)"
want_users="$(users)"
[ -n "$want_users" ] || fail "no users"
want="$(digest)"
[ -n "$want_lines" ] || fail "no digest"
echo "PASS: core on PostgreSQL $OLD (pinned), digest $want"

PHASE="refusals"
# ── refused without a terminal and --yes ──
if ./portcullis db upgrade </dev/null >/tmp/db-refused.txt 2>&1; then fail "db upgrade without --yes and a terminal ran"; fi
[ "$(pg_major)" = "$OLD" ] || fail "a refused db upgrade changed the server"

# ── `./portcullis upgrade` meeting the new major: --skip-backup refused
# before anything changes (the check reads the running server's major, so
# it works with a Hub that predates `hub db`) ──
if ./portcullis upgrade --skip-backup </dev/null >/tmp/db-upg.txt 2>&1; then fail "upgrade --skip-backup ran with a new major"; fi
grep -q "PostgreSQL $OLD → $NEW needs its backup" /tmp/db-upg.txt || fail "upgrade --skip-backup: $(tail -3 /tmp/db-upg.txt)"
[ "$(pg_major)" = "$OLD" ] || fail "a refused upgrade changed the server"

PHASE="forced failure + rollback"
# ── a forced failure after the new server started: rolled back ──
if PORTCULLIS_DB_TEST_FAIL=after-start ./portcullis db upgrade --yes 2>&1 | tee /tmp/db-fail.txt; then
  fail "the forced failure didn't fail"
fi
grep -q 'was restored from' /tmp/db-fail.txt || fail "no rollback message: $(tail -5 /tmp/db-fail.txt)"
[ "$(pg_major)" = "$OLD" ] || fail "not back on PostgreSQL $OLD after the rollback"
[ -f .portcullis-db-pin.yml ] || fail "the pin isn't back after the rollback"
kc_ready || fail "Keycloak isn't ready after the rollback"
check_digest "the rollback"
echo "PASS: forced failure rolled back: PostgreSQL $OLD, pinned, the same data"

PHASE="upgrade $OLD → $NEW"
# ── the upgrade ──
./portcullis db upgrade --yes 2>&1 | tee /tmp/db-ok.txt
[ "$(pg_major)" = "$NEW" ] || fail "not PostgreSQL $NEW after the upgrade"
[ ! -f .portcullis-db-pin.yml ] || fail "the pin is still there"
kc_ready || fail "Keycloak isn't ready after the upgrade"
check_digest "the upgrade"
ls_out="$(docker compose exec -T postgres ls /var/lib/postgresql)"
case " $(echo "$ls_out" | tr '\n' ' ') " in *" $NEW "*) ;; *) fail "no $NEW/ layout: $ls_out" ;; esac
case " $(echo "$ls_out" | tr '\n' ' ') " in *" $OLD "*) fail "the old cluster stayed: $ls_out" ;; esac
# The images before 18 declare VOLUME /var/lib/postgresql/data: Docker
# made that mount point inside the volume; it must hold nothing.
if [ "$OLD" -lt 18 ]; then
  [ -z "$(docker compose exec -T postgres sh -c 'ls -A /var/lib/postgresql/data 2>/dev/null')" ] || fail "data/ isn't empty"
fi
grep -q "^data:      PostgreSQL $NEW" <<<"$(./portcullis db status)" || fail "db status after the upgrade"
./portcullis keycloak configure >/dev/null || fail "keycloak configure after the upgrade"
docker compose exec -T lldap sh -c 'true' || fail "LLDAP isn't running"
# Nothing to do the second time.
grep -q 'nothing to upgrade' <<<"$(./portcullis db upgrade --yes)" || fail "a second db upgrade wasn't a no-op"
echo "PASS: PostgreSQL $OLD → $NEW: the same data, Keycloak healthy, the old cluster removed"
