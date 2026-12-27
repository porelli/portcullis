# shellcheck shell=bash
#
# `portcullis db status|upgrade` — core's PostgreSQL major upgrades on
# Docker and Podman (contract §13.19 "Core databases"; Hub design
# 2026-12-08 §4.1, plan 4, rulings 6 and 8). The data step is the Hub's:
# `hub db core-postgres <cmd>` in the running Hub (the same pinned
# pg_upgrade helper and the same job isolation as the apps' upgrade). This
# file is core's orchestration around it:
#
#   1. the data's major (the Hub reads PG_VERSION) vs the major of the
#      postgres image docker-compose.yml names;
#   2. a pin (DB_PIN_FILE) keeps postgres on the image that runs it until
#      the upgrade is done — `./portcullis upgrade` meeting a new major
#      writes it, so the rest of the stack moves on and postgres never
#      starts a new major on old data;
#   3. Keycloak stopped (nothing else writes the database: LLDAP is SQLite
#      on Docker), the restore point: a full backup (its pg_dump taken now)
#      and that dump's trial restore into a throwaway old-major server;
#   4. postgres stopped; the Hub's job; the pin dropped; postgres on the new
#      major, then Keycloak, both healthy, Keycloak's realm configured;
#   5. any failure rolls back: before the new server started the helper's
#      own reverse (or nothing to undo), after it the volume recreated on the
#      old major and the dump restored into it; Keycloak started again.
#
# Kubernetes: CloudNativePG's own major upgrade, orchestrated by
# db_cnpg.sh (plan 4 part B); the commands below hand over to it.

# DB_PIN_FILE — the compose overlay that pins postgres to its running image
# (written and removed only by this file; runtime_export adds it to
# COMPOSE_FILE). Its one allowed shape is checked before every use: the
# official image by digest, nothing else.
DB_PIN_FILE="${PORTCULLIS_ROOT}/.portcullis-db-pin.yml"
DB_PIN_RE='^docker\.io/library/postgres:[0-9]+\.[0-9]+[A-Za-z0-9._-]*@sha256:[0-9a-f]{64}$'

# db_pin_image — the pinned image ("" = no pin); a malformed pin fails.
# Its shape: the official image by digest; for a major before 18 (whose
# image defaults PGDATA to the flat path) also PGDATA = that major's
# versioned directory, so the data sits where the helper reads it.
db_pin_image() {
  local img m want
  [ -f "$DB_PIN_FILE" ] || return 0
  [ ! -L "$DB_PIN_FILE" ] || fail "$DB_PIN_FILE is a symlink: remove it"
  img="$(sed -n 's/^    image: \(.*\)$/\1/p' "$DB_PIN_FILE")"
  [[ "$img" =~ $DB_PIN_RE ]] || fail "$DB_PIN_FILE isn't a postgres pin written by ./portcullis db: remove it"
  m="$(db_major_of "$img")"
  want="$(_db_pin_text "$img" "$m")"
  [ "$(cat "$DB_PIN_FILE")" = "$want" ] || fail "$DB_PIN_FILE isn't a postgres pin written by ./portcullis db: remove it"
  printf '%s' "$img"
}

# _db_pin_text <image> <major> — the pin file's exact content.
_db_pin_text() {
  printf 'services:\n  postgres:\n    image: %s' "$1"
  if [ "$2" -lt 18 ]; then
    printf '\n    environment:\n      PGDATA: /var/lib/postgresql/%s/docker' "$2"
  fi
}

# db_pin_write <image> — pin postgres to image (by digest).
db_pin_write() {
  [[ "$1" =~ $DB_PIN_RE ]] || fail "can't pin postgres to $1: not the official image by digest"
  { _db_pin_text "$1" "$(db_major_of "$1")"; echo; } > "$DB_PIN_FILE.tmp"
  chmod 644 "$DB_PIN_FILE.tmp"
  mv "$DB_PIN_FILE.tmp" "$DB_PIN_FILE"
  db_compose_export
}

db_pin_remove() {
  rm -f "$DB_PIN_FILE"
  db_compose_export
}

# db_compose_export — COMPOSE_FILE with the pin last (when there is one);
# without it, as runtime_export leaves it.
db_compose_export() {
  local files
  files="${COMPOSE_FILE:-}"
  files="${files//:$DB_PIN_FILE/}"
  if [ ! -f "$DB_PIN_FILE" ]; then
    if [ "$files" = "$PORTCULLIS_ROOT/docker-compose.yml" ] || [ "$files" = "$PORTCULLIS_ROOT/docker-compose.yml:$PORTCULLIS_ROOT/docker-compose.override.yml" ]; then
      _rt_is_podman || { unset COMPOSE_FILE; return 0; }
    fi
    [ -z "$files" ] || export COMPOSE_FILE="$files"
    return 0
  fi
  db_pin_image >/dev/null
  if [ -z "$files" ]; then
    files="$PORTCULLIS_ROOT/docker-compose.yml"
    [ ! -f "$PORTCULLIS_ROOT/docker-compose.override.yml" ] || files="$files:$PORTCULLIS_ROOT/docker-compose.override.yml"
  fi
  export COMPOSE_FILE="$files:$DB_PIN_FILE"
}

# db_image_ref — the postgres image docker-compose.yml names.
db_image_ref() {
  awk '/^  postgres:$/ {f = 1; next} f && /^    image:/ {print $2; exit} /^  [a-z]/ {f = 0}' "$PORTCULLIS_HOME/docker-compose.yml"
}

# db_major_of <image ref> — the tag's major.
db_major_of() { printf '%s' "$1" | sed -n 's|^.*/postgres:\([0-9][0-9]*\)\..*$|\1|p'; }

# db_hub <args…> — `hub db core-postgres <args…>` in the running Hub.
db_hub() { rt_exec hub -- hub db core-postgres "$@"; }

# db_read_status — DB_DATA_MAJOR, DB_JOURNAL (none | the step) from the Hub.
db_read_status() {
  local line
  rt_running hub || fail "the Hub isn't running: start it (./portcullis up) — it reads and upgrades the data"
  line="$(db_hub status | sed -n 's/^PCU status //p' | tail -n 1)" || fail "the Hub couldn't read core's PostgreSQL data"
  DB_DATA_MAJOR="$(printf '%s\n' "$line" | tr ' ' '\n' | sed -n 's/^major=//p')"
  DB_JOURNAL="$(printf '%s\n' "$line" | tr ' ' '\n' | sed -n 's/^journal=//p')"
  [[ "$DB_DATA_MAJOR" =~ ^[0-9]+$ ]] || fail "the Hub's answer has no data major: $line"
}

# db_status — the data's major, the template's, the pin.
db_status() {
  local ref pin
  if _rt_is_kube; then db_status_cnpg; return 0; fi
  db_read_status
  ref="$(db_image_ref)"
  pin="$(db_pin_image)"
  printf 'data:      PostgreSQL %s%s\n' "$DB_DATA_MAJOR" "$([ "$DB_JOURNAL" = none ] || printf ' (an upgrade stopped part-way at step %s)' "$DB_JOURNAL")"
  printf 'compose:   PostgreSQL %s (%s)\n' "$(db_major_of "$ref")" "${ref%@*}"
  if [ -n "$pin" ]; then
    printf 'running:   PostgreSQL %s, pinned (%s) until ./portcullis db upgrade\n' "$(db_major_of "$pin")" "${pin%@*}"
  fi
}

# db_check_upgrade <skip_backup> <assume_yes> — `./portcullis upgrade`'s
# check (ruling 8), before anything changes: a new major in compose asks to
# upgrade now (DB_UPGRADE_AFTER=true: db_upgrade_core runs at the end) or
# keeps postgres pinned. Refuses --skip-backup with a new major.
# shellcheck disable=SC2034 # read by upgrade_run (stack.sh)
DB_UPGRADE_AFTER=false
db_check_upgrade() {
  local skip_backup="$1" assume_yes="$2" ref want running
  if _rt_is_kube; then db_check_upgrade_cnpg "$skip_backup" "$assume_yes"; return 0; fi
  _rt_docker_only
  rt_running postgres || return 0
  # Before the pull the running Hub may be one without `hub db`: the data's
  # major here is the running server's (a healthy postgres runs only its
  # own major); db upgrade, at the end, reads the data through the new Hub.
  running="$(docker inspect -f '{{.Config.Image}}' "$(dc ps -q postgres)")"
  DB_DATA_MAJOR="$(db_major_of "$running")"
  ref="$(db_image_ref)"
  want="$(db_major_of "$ref")"
  [ -n "$want" ] && [ -n "$DB_DATA_MAJOR" ] && [ "$DB_DATA_MAJOR" != "$want" ] || return 0
  [ "$DB_DATA_MAJOR" -lt "$want" ] || fail "core's PostgreSQL data is $DB_DATA_MAJOR but docker-compose.yml runs $want: a major is never lowered (restore a backup, or check out the matching core version)"
  [ "$skip_backup" != true ] || fail "PostgreSQL $DB_DATA_MAJOR → $want needs its backup: run ./portcullis upgrade without --skip-backup"
  [ -n "$(db_pin_image)" ] || db_pin_write "$running"
  if [ "$assume_yes" = true ] || confirm "PostgreSQL $DB_DATA_MAJOR → $want: sign-in is down for a few minutes while the database is upgraded (a backup is taken first). Upgrade it now?"; then
    # shellcheck disable=SC2034 # read by upgrade_run (stack.sh)
    DB_UPGRADE_AFTER=true
  else
    warn "PostgreSQL stays on $DB_DATA_MAJOR (pinned) for now: run ./portcullis db upgrade to move it to $want"
  fi
}

# _db_trial_restore <image> <dump> — the dump restores into a throwaway
# server of image (no network, trust auth on its own socket: no secret).
_db_trial_restore() {
  local n rc=0
  _rt_docker_only
  n="portcullis-dbtrial-$$"
  docker run -d --name "$n" --network none -e POSTGRES_HOST_AUTH_METHOD=trust --tmpfs /var/lib/postgresql --tmpfs /var/run/postgresql:mode=1777 \
    "$1" >/dev/null || return 1
  _verify_pg "$n" "$2" || rc=1
  docker rm -f "$n" >/dev/null 2>&1 || true
  return "$rc"
}

# _db_restore_old <image> <backup dir> — the rollback past the commit
# point: postgres pinned to image, its volume recreated (empty: the image
# initialises it from .env's credentials), the backup's dump restored.
_db_restore_old() {
  local img="$1" dir="$2" vol
  _rt_docker_only
  warn "Restoring core's PostgreSQL from $dir on ${img%@*}..."
  db_pin_write "$img"
  rt_stop postgres keycloak >/dev/null 2>&1 || true
  dc rm -f -s postgres >/dev/null 2>&1 || true
  _backup_load_cfg
  vol="$(_volume_name postgres_data)"
  [ -n "$vol" ] || fail "no postgres_data volume in the compose config — restore $dir by hand (./portcullis restore)"
  docker volume rm "$vol" >/dev/null || fail "could not remove $vol — restore $dir by hand (./portcullis restore)"
  rt_up postgres || fail "PostgreSQL ${img%@*} didn't start — restore $dir by hand (./portcullis restore)"
  wait_healthy 300 postgres || fail "PostgreSQL ${img%@*} isn't healthy — restore $dir by hand (./portcullis restore)"
  _restore_pg "$dir"
  rt_up keycloak || true
  wait_healthy 300 keycloak || warn "Keycloak isn't healthy yet: check ./portcullis status"
}

# db_upgrade_core <assume_yes> [--no-data-check] — the whole upgrade.
db_upgrade_core() {
  local assume_yes="$1" check=() ref want old dir rc=0 hub_rc started=false
  if _rt_is_kube; then DB_CNPG_CHECK="$([ "${2:-}" = --no-data-check ] && echo 0 || echo 1)" db_upgrade_cnpg "$assume_yes"; return; fi
  _rt_docker_only
  [ "${2:-}" != --no-data-check ] || check=(--no-data-check)
  db_read_status
  ref="$(db_image_ref)"
  want="$(db_major_of "$ref")"
  [ -n "$want" ] || fail "docker-compose.yml's postgres image has no major: $ref"
  if [ "$DB_JOURNAL" != none ]; then
    fail "an earlier upgrade stopped part-way (step $DB_JOURNAL): ./portcullis db upgrade --resume undoes it first"
  fi
  if [ "$DB_DATA_MAJOR" = "$want" ]; then
    [ -z "$(db_pin_image)" ] || { db_pin_remove; rt_up postgres; }
    ok "Core's PostgreSQL is $want: nothing to upgrade."
    return 0
  fi
  [ "$DB_DATA_MAJOR" -lt "$want" ] || fail "core's PostgreSQL data is $DB_DATA_MAJOR but docker-compose.yml runs $want: a major is never lowered"
  old="$(db_pin_image)"
  if [ -z "$old" ]; then
    rt_running postgres || fail "postgres isn't running and there is no pin: start it on its old major first"
    old="$(docker inspect -f '{{.Config.Image}}' "$(dc ps -q postgres)")"
    db_pin_write "$old"
  fi
  [ "$(db_major_of "$old")" = "$DB_DATA_MAJOR" ] || fail "the pinned image ${old%@*} isn't PostgreSQL $DB_DATA_MAJOR: remove $DB_PIN_FILE and start postgres on its data's major"
  if [ "$assume_yes" != true ] && ! confirm "Upgrade core's PostgreSQL $DB_DATA_MAJOR → $want now? Sign-in is down until it is done (a backup is taken first)."; then
    info "Not upgraded: PostgreSQL stays on $DB_DATA_MAJOR (pinned)."
    return 0
  fi
  info "Pulling ${old%@*} and ${ref%@*}..."
  docker pull -q "$old" >/dev/null && docker pull -q "$ref" >/dev/null || fail "could not pull the PostgreSQL images: nothing changed"
  info "Stopping Keycloak (sign-in is down from here)..."
  # Set before the stop: an interrupt before the job starts brings
  # Keycloak back on the old database.
  trap 'rt_up postgres keycloak >/dev/null 2>&1 || true; exit 130' INT TERM
  rt_stop keycloak || fail "could not stop Keycloak: nothing changed"
  info "Backing up (the restore point)..."
  ( backup_create ) || { rt_up keycloak >/dev/null 2>&1 || true; trap - INT TERM; fail "the backup failed: nothing was upgraded"; }
  dir="$(_backup_dirs | tail -n 1)"
  dir="$BACKUP_ROOT/$dir"
  [ -s "$dir/postgres.dump" ] || { rt_up keycloak >/dev/null 2>&1 || true; trap - INT TERM; fail "the backup has no postgres.dump: nothing was upgraded"; }
  info "Verifying the restore point (the dump restored into a throwaway PostgreSQL $DB_DATA_MAJOR)..."
  _db_trial_restore "$old" "$dir/postgres.dump" || { rt_up keycloak >/dev/null 2>&1 || true; trap - INT TERM; fail "the dump didn't restore into PostgreSQL $DB_DATA_MAJOR: nothing was upgraded"; }
  info "Stopping PostgreSQL..."
  rt_stop postgres || { rt_up keycloak >/dev/null 2>&1 || true; trap - INT TERM; fail "could not stop PostgreSQL: nothing was upgraded"; }
  trap - INT TERM
  info "Upgrading the data (pg_upgrade in the Hub's pinned helper)..."
  db_hub upgrade --from "$DB_DATA_MAJOR" --to "$want" "${check[@]}" || hub_rc=$?
  hub_rc="${hub_rc:-0}"
  case "$hub_rc" in
    0) ;;
    2|3)
      warn "The upgrade was refused or undone (exit $hub_rc): the data is as it was."
      rt_up postgres keycloak || true
      wait_healthy 300 postgres keycloak || true
      fail "core's PostgreSQL is still $DB_DATA_MAJOR (pinned); backup $dir kept"
      ;;
    *)
      _db_restore_old "$old" "$dir"
      fail "the upgrade failed (exit $hub_rc): PostgreSQL $DB_DATA_MAJOR was restored from $dir"
      ;;
  esac
  info "Starting PostgreSQL $want..."
  db_pin_remove
  started=true
  rt_up postgres && wait_healthy 300 postgres \
    && [ "$(rt_exec postgres -- psql -X -A -t -U keycloak -d keycloak -c 'show server_version_num' 2>/dev/null | cut -c1-2)" = "$want" ] || rc=1
  # CI only (e2e-dbupgrade): a failure after the new server started. It can
  # only make the run fail (and roll back).
  [ "${PORTCULLIS_DB_TEST_FAIL:-}" != after-start ] || rc=1
  if [ "$rc" = 0 ]; then
    info "Starting Keycloak..."
    rt_up keycloak && wait_healthy 300 keycloak && keycloak_configure false || rc=1
  fi
  if [ "$rc" != 0 ]; then
    _db_restore_old "$old" "$dir"
    fail "PostgreSQL $want or Keycloak didn't come up on the upgraded data: PostgreSQL $DB_DATA_MAJOR was restored from $dir"
  fi
  [ "$started" = true ]
  db_hub finalize --from "$DB_DATA_MAJOR" --to "$want" || warn "removing the old cluster's files failed: they stay in the volume (./portcullis db status)"
  ok "Core's PostgreSQL is $want (backup $dir kept)."
}

# db_resume — an upgrade stopped part-way: the helper's reverse (before
# the commit point), then postgres (pinned) and Keycloak started again.
db_resume() {
  local old
  if _rt_is_kube; then DB_CNPG_RESUME=true db_upgrade_cnpg true; return; fi
  _rt_docker_only
  db_read_status
  [ "$DB_JOURNAL" != none ] || { ok "No upgrade stopped part-way."; return 0; }
  old="$(db_pin_image)"
  [ -n "$old" ] || fail "no pin: start postgres on the data's old major by hand"
  rt_stop postgres >/dev/null 2>&1 || true
  db_hub reverse --from "$(db_major_of "$old")" --to "$(db_major_of "$(db_image_ref)")" \
    || fail "the reverse failed: restore the last backup (./portcullis restore)"
  rt_up postgres keycloak
  ok "Undone: PostgreSQL $(db_major_of "$old") runs again (pinned)."
}

help_db() {
  cat <<'EOF'
Usage: portcullis db <status|upgrade> [options]

  status    core's PostgreSQL: the data's major, compose's, the pin
  upgrade   upgrade core's PostgreSQL to docker-compose.yml's major

Run `portcullis db <subcommand> --help` for each.
EOF
}

help_db_status() {
  cat <<'EOF'
Usage: portcullis db status

The data's PostgreSQL major (read by the Hub from PG_VERSION), the major
docker-compose.yml runs, an upgrade that stopped part-way, and the pin that
keeps postgres on its old major until `./portcullis db upgrade`.

Kubernetes: the data's major as CloudNativePG records it, the major
charts/portcullis/kube-images.json runs, the Cluster's image, and an upgrade
under way.
EOF
}

help_db_upgrade() {
  cat <<'EOF'
Usage: portcullis db upgrade [--yes] [--no-data-check] [--resume]

Upgrade core's PostgreSQL to docker-compose.yml's major: Keycloak stopped
(sign-in is down), a backup and its dump's trial restore, pg_upgrade in the
Hub's pinned helper (pg_amcheck before and after), PostgreSQL and Keycloak
started and checked, the old cluster's files removed. Any failure rolls
back: the helper's own undo, or the volume recreated on the old major and
the dump restored. Docker and Podman.

Kubernetes (CloudNativePG, HA included): CloudNativePG's own in-place
upgrade. Refused, with nothing changed, unless the Cluster is healthy with
every instance ready and the primary its target, the new image is the
same flavour, no extension is installed and the volume has room; in HA
also unless nodeadm grants its hold (no revocation, node removal or
maintenance window under way; drains and maintenance refused meanwhile),
every main server is Ready and the instances sit where the chart places
them, with a server free for each re-clone. Then Keycloak and LLDAP stop
(sign-in and directory changes are down; signing people out still works),
a backup and its trial restore into a throwaway old-major server
(pg_amcheck before and after), a base backup to the destination when the
archive is on, the Cluster's image and the archive's serverName
(portcullis-pg-<id>-pg<new>) changed in one patch, the upgrade watched,
ANALYZE, the replicas re-cloned, `up`, and Keycloak / LLDAP checked. A
failure before CloudNativePG's Job completed sets the old image back
(CloudNativePG's rollback: no data was changed); after it, the backup is
restored into the upgraded cluster.

`./portcullis upgrade` meeting a new PostgreSQL major asks to run this at
its end (--yes: without asking); declined, postgres stays on its old major,
pinned, until this command.

Options:
  --yes             don't ask (scripts / CI); without a terminal --yes is required
  --no-data-check   skip pg_amcheck (very big databases)
  --resume          undo an upgrade that stopped part-way (Kubernetes: watch
                    it to its end, or roll it back)
EOF
}

cmd_db() {
  local sub="${1:-}" assume_yes=false nocheck="" resume=false
  [ $# -gt 0 ] && shift
  case "$sub" in
    ""|-h|--help|help) help_db; [ -n "$sub" ] || exit 2; return 0 ;;
    status|upgrade) ;;
    *) usage_error db "unknown subcommand: $sub" ;;
  esac
  while [ $# -gt 0 ]; do
    case "$1" in
      -h|--help) "help_db_$sub"; return 0 ;;
      -y|--yes) assume_yes=true ;;
      --no-data-check) nocheck=--no-data-check ;;
      --resume) resume=true ;;
      *) usage_error "db $sub" "unknown argument: $1" ;;
    esac
    shift
  done
  need_env
  require_cmd jq
  runtime_check
  _rt_is_kube || require_cmd docker
  if [ "$sub" = status ]; then
    db_status
    return 0
  fi
  if [ "$resume" = true ]; then
    db_resume
    return 0
  fi
  if [ "$assume_yes" != true ] && [ ! -t 0 ]; then
    usage_error "db upgrade" "no terminal to confirm on: pass --yes"
  fi
  db_upgrade_core "$assume_yes" "$nocheck"
}
