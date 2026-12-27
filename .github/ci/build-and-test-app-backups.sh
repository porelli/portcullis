#!/usr/bin/env bash
# ci.yml job build-and-test: the Hub's instance backups ("app backups") are
# left out of the core backup by default, kept by --with-app-backups,
# uploaded by --offsite as their own restic snapshot first (tag
# portcullis-app-backups, backup=<backup dir name>, domain=<domain>) and
# added back by restore --from-offsite (and --app-backups-only). A seeded archive in hub_data's backups/ stands for
# an instance backup.
#   seed                     the archive into hub_data (as the Hub)
#   with <backup dir>        a --with-app-backups backup holds it
#   without <dir> <output>   a default backup doesn't, says so, keeps the rest
#   offsite <core snapshots> one app-backups snapshot per core snapshot (paired by tag)
#   restored                 the archive is back after the fresh restore
#   redo                     restore --app-backups-only adds only (kept / back)
set -euo pipefail
ALPINE=docker.io/library/alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a
SEED=ci-app-seed/20261227T000000Z.tar
fail() { echo "FAIL: $*"; exit 1; }

case "${1:-}" in
  seed)
    docker run --rm --network none --user 10001:10001 -v portcullis_hub_data:/d "$ALPINE" \
      sh -c "umask 077 && mkdir -p /d/backups/${SEED%/*} && printf 'ci app backup\n' > /d/backups/$SEED"
    echo "PASS: seeded the instance backup backups/$SEED" ;;
  with)
    B="$2"
    jq -e '.app_backups == true' "$B/MANIFEST.json" >/dev/null || fail "--with-app-backups: MANIFEST.json app_backups isn't true"
    grep -qx "./backups/$SEED" <<<"$(tar -tzf "$B/hub_data.tar.gz")" || fail "--with-app-backups: the instance backup isn't in hub_data.tar.gz"
    echo "PASS: backup --with-app-backups keeps the instance backups in hub_data.tar.gz" ;;
  without)
    B="$2"
    jq -e --arg n "$(basename "$B")" '.app_backups == false and .name == $n' "$B/MANIFEST.json" >/dev/null \
      || fail "MANIFEST.json: app_backups / name: $(jq -c '{app_backups, name}' "$B/MANIFEST.json")"
    list="$(tar -tzf "$B/hub_data.tar.gz")"
    ! grep -q "^\./backups/${SEED%/*}" <<<"$list" || fail "the default backup holds the instance backup"
    [ -n "$(grep -v -e '^\./$' -e '^\./backups' <<<"$list" || true)" ] || fail "hub_data.tar.gz lost the Hub's own state: $list"
    # The mail provider's archive stays (the mail step after this one opens it).
    a="$(jq -r '.mail_provider_archive // ""' "$B/MANIFEST.json")"
    [ -z "$a" ] || grep -qx "./backups/$a" <<<"$list" || fail "the mail provider's archive $a is missing from hub_data.tar.gz"
    grep -q "App backups (the Hub's instance backups) are left out of this backup: --with-app-backups includes them" <<<"$(sed 's/\x1b\[[0-9;]*m//g' "$3")" \
      || fail "backup didn't say the app backups were left out"
    echo "PASS: the default backup leaves the instance backups out (the mail provider's archive kept), MANIFEST.json says so" ;;
  offsite)
    core="$2"
    repo="$(grep '^BACKUP_REPOSITORY=' .env | cut -d= -f2-)"
    img="$(sed -n 's/^BACKUP_RESTIC_IMAGE="\(.*\)"$/\1/p' scripts/lib/backup.sh)"
    RESTIC_PASSWORD="$(grep '^BACKUP_PASSWORD=' .env | cut -d= -f2-)"
    echo "::add-mask::$RESTIC_PASSWORD"
    export RESTIC_PASSWORD
    apps="$(docker run --rm --network none --user "$(id -u):$(id -g)" -e RESTIC_PASSWORD -e RESTIC_REPOSITORY="$repo" -e HOME=/tmp \
      -v "$repo:$repo" --entrypoint restic "$img" snapshots --no-cache --json --tag portcullis-app-backups)"
    [ "$(jq length <<<"$apps")" = "$(jq length <<<"$core")" ] \
      || fail "$(jq length <<<"$apps") app-backups snapshots for $(jq length <<<"$core") core ones: $(jq -c '[.[] | {id: .short_id, tags}]' <<<"$apps")"
    jq -en --argjson c "$core" --argjson a "$apps" \
      'def key: [.tags[] | select(startswith("backup=") or startswith("domain="))] | sort;
       [$c[] | key] as $want | [$a[] | key] as $have
       | ($want | sort) == ($have | sort) and ($want | all(length == 2))' >/dev/null \
      || fail "the app-backups snapshots don't pair with the core ones by backup=<name> and domain=<domain>"
    # The app half goes up first: each one is older than its core.
    jq -en --argjson c "$core" --argjson a "$apps" \
      'all($c[]; . as $k | [$a[] | select((.tags | index($k.tags[] | select(startswith("backup=")))) != null)][0].time[:19] <= $k.time[:19])' >/dev/null \
      || fail "an app-backups snapshot isn't older than its core one (the app half must go up first)"
    jq -e 'all(.[]; .paths == ["/app-backups.tar"] and (.tags | index("portcullis") == null))' <<<"$apps" >/dev/null \
      || fail "an app-backups snapshot isn't the stdin app-backups.tar, or carries the core tag"
    echo "PASS: --offsite uploads one app-backups snapshot per core snapshot (before it), paired by backup=<name> and domain=<domain>, retention keeps the pairs" ;;
  restored)
    got="$(docker run --rm --network none -v portcullis_hub_data:/d:ro "$ALPINE" sh -c "stat -c '%u %a' /d/backups/$SEED && cat /d/backups/$SEED")"
    [ "$got" = "$(printf '10001 600\nci app backup')" ] || fail "the instance backup after the fresh restore: $got"
    echo "PASS: restore --from-offsite brought the instance backup back (owner and mode kept)" ;;
  redo)
    # restore --from-offsite <core> --app-backups-only: only adds — a
    # same-name archive on the server is kept as it is, a missing one comes back.
    core="$(./portcullis backup --list --offsite --json | jq -r 'sort_by(.time) | last | .id')"
    docker run --rm --network none --user 10001:10001 -v portcullis_hub_data:/d "$ALPINE" sh -c "printf 'local copy\n' > /d/backups/$SEED"
    ./portcullis restore --from-offsite "$core" --app-backups-only > /tmp/redo.out 2>&1 || { tail -n 20 /tmp/redo.out; fail "restore --app-backups-only"; }
    grep -q "App backups restored." /tmp/redo.out || fail "restore --app-backups-only didn't say it restored them"
    got="$(docker run --rm --network none -v portcullis_hub_data:/d:ro "$ALPINE" cat "/d/backups/$SEED")"
    [ "$got" = "local copy" ] || fail "restore --app-backups-only rewrote an instance backup already on the server: $got"
    docker run --rm --network none --user 10001:10001 -v portcullis_hub_data:/d "$ALPINE" rm -f "/d/backups/$SEED"
    ./portcullis restore --from-offsite "${core:0:8}" --app-backups-only > /tmp/redo.out 2>&1 || { tail -n 20 /tmp/redo.out; fail "restore --app-backups-only (short id)"; }
    bash "$0" restored >/dev/null || fail "restore --app-backups-only didn't bring the removed instance backup back"
    echo "PASS: restore --from-offsite <core> --app-backups-only adds only: a same-name archive kept as it was, a removed one back (10001, 0600)" ;;
  *) echo "usage: $0 seed|with|without|offsite|restored|redo" >&2; exit 2 ;;
esac
