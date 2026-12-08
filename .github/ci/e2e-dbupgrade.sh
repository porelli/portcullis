#!/usr/bin/env bash
# e2e-dbupgrade (contract §13.19 "Core databases"; Hub design 2026-12-08
# §6.4): core installed on PostgreSQL 17 (the CLI's own pin file, as
# `./portcullis upgrade` declining a new major leaves it), an LLDAP person
# and Keycloak's data digested; then `./portcullis db upgrade --yes` with a
# forced failure after the new server started (PORTCULLIS_DB_TEST_FAIL,
# CI only: it can only make the run fail) → rolled back from the dump:
# PostgreSQL 17 again, the pin back, the same data, Keycloak healthy; then
# the real upgrade → PostgreSQL 18 (versioned layout, the old cluster gone),
# no pin, the same data, Keycloak healthy and configured, status clean.
set -euo pipefail
cd "$(dirname "$0")/../.."

PG17="docker.io/library/postgres:17.12-alpine3.24@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"
redact() { sed -E 's#(/invite/)[A-Za-z0-9_-]+#\1<redacted>#g'; }
fail() { echo "FAIL: $*"; exit 1; }

# The Keycloak database's content: every table's row count and the users'
# and realms' rows (the digest a restore or an upgrade must keep).
digest() {
  docker compose exec -T postgres psql -X -A -t -U keycloak -d keycloak -c "
    select md5(string_agg(n, ',' order by n)) from (
      select relname || '=' || (xpath('/row/c/text()', query_to_xml('select count(*) as c from ' || quote_ident(schemaname) || '.' || quote_ident(relname), false, true, '')))[1]::text n
      from pg_stat_user_tables where relname not in ('offline_user_session', 'offline_client_session', 'admin_event_entity', 'event_entity')
      union all select 'users:' || md5(string_agg(username || ':' || coalesce(federation_link, ''), ',' order by username)) from user_entity
      union all select 'realms:' || md5(string_agg(name, ',' order by name)) from realm) s" | tr -d '[:space:]'
}

pg_major() { docker compose exec -T postgres psql -X -A -t -U keycloak -d keycloak -c 'show server_version_num' | cut -c1-2; }

kc_ready() {
  for _ in $(seq 1 100); do
    curl -sf http://127.0.0.1:9000/health/ready >/dev/null && return 0
    sleep 3
  done
  return 1
}

# ── core on PostgreSQL 17 ──
printf 'services:\n  postgres:\n    image: %s\n    environment:\n      PGDATA: /var/lib/postgresql/17/docker\n' "$PG17" > .portcullis-db-pin.yml
./portcullis init --runtime docker --non-interactive --domain "$E2E_DOMAIN" \
  --email ci@portcullis.local --dns-provider none --no-config-repo 2>&1 | redact
[ "$(pg_major)" = 17 ] || fail "core isn't on PostgreSQL 17"
bash .github/ci/lldap-create-person.sh db-person
./portcullis keycloak configure >/dev/null
kc_ready || fail "Keycloak isn't ready"
./portcullis db status | tee /tmp/db-status.txt
grep -q '^data:      PostgreSQL 17' /tmp/db-status.txt && grep -q '^compose:   PostgreSQL 18' /tmp/db-status.txt \
  && grep -q 'pinned' /tmp/db-status.txt || fail "db status: $(cat /tmp/db-status.txt)"
want="$(digest)"
[ -n "$want" ] || fail "no digest"
echo "PASS: core on PostgreSQL 17 (pinned), digest $want"

# ── refused without a terminal and --yes ──
if ./portcullis db upgrade </dev/null >/tmp/db-refused.txt 2>&1; then fail "db upgrade without --yes and a terminal ran"; fi
[ "$(pg_major)" = 17 ] || fail "a refused db upgrade changed the server"

# ── a forced failure after the new server started: rolled back ──
if PORTCULLIS_DB_TEST_FAIL=after-start ./portcullis db upgrade --yes 2>&1 | tee /tmp/db-fail.txt; then
  fail "the forced failure didn't fail"
fi
grep -q 'was restored from' /tmp/db-fail.txt || fail "no rollback message: $(tail -5 /tmp/db-fail.txt)"
[ "$(pg_major)" = 17 ] || fail "not back on PostgreSQL 17 after the rollback"
[ -f .portcullis-db-pin.yml ] || fail "the pin isn't back after the rollback"
kc_ready || fail "Keycloak isn't ready after the rollback"
got="$(digest)"
[ "$got" = "$want" ] || fail "data after the rollback $got, want $want"
echo "PASS: forced failure rolled back: PostgreSQL 17, pinned, the same data"

# ── the upgrade ──
./portcullis db upgrade --yes 2>&1 | tee /tmp/db-ok.txt
[ "$(pg_major)" = 18 ] || fail "not PostgreSQL 18 after the upgrade"
[ ! -f .portcullis-db-pin.yml ] || fail "the pin is still there"
kc_ready || fail "Keycloak isn't ready after the upgrade"
got="$(digest)"
[ "$got" = "$want" ] || fail "data after the upgrade $got, want $want"
ls_out="$(docker compose exec -T postgres ls /var/lib/postgresql)"
case " $(echo "$ls_out" | tr '\n' ' ') " in *" 18 "*) ;; *) fail "no 18/ layout: $ls_out" ;; esac
case " $(echo "$ls_out" | tr '\n' ' ') " in *" 17 "*|*" data "*) fail "the old cluster stayed: $ls_out" ;; esac
grep -q '^data:      PostgreSQL 18' <<<"$(./portcullis db status)" || fail "db status after the upgrade"
./portcullis keycloak configure >/dev/null || fail "keycloak configure after the upgrade"
docker compose exec -T lldap sh -c 'true' || fail "LLDAP isn't running"
# Nothing to do the second time.
grep -q 'nothing to upgrade' <<<"$(./portcullis db upgrade --yes)" || fail "a second db upgrade wasn't a no-op"
echo "PASS: PostgreSQL 17 → 18: the same data, Keycloak healthy, the old cluster removed"
