# shellcheck shell=bash
#
# Core's PostgreSQL major upgrades on Kubernetes (CloudNativePG, HA
# included): contract §13.19 "Core databases", Hub design 2026-12-08 §4.2,
# plan 4 part B. The data step is CloudNativePG's own offline in-place
# upgrade (checked against CNPG 1.30.2 and 1.30.3: a higher major in spec.imageName
# stops every instance, records the old image in .status.pgDataImageInfo,
# runs `pg_upgrade --link` in the Job <primary>-major-upgrade (backoffLimit
# 0), swaps the directories, destroys the replicas' PVCs and re-clones
# them; the image set back before the Job completed makes the operator
# delete the Job and start the old major on its untouched data). This
# file is core's orchestration around it:
#
#   - the chart guard's inputs (cnpg.dataMajor, cnpg.pinImage): every
#     render reads the live Cluster; kube-images.json naming a newer major than
#     the data keeps the running image (the pin), so a plain `up` /
#     `upgrade` never starts a major upgrade, and the chart refuses any
#     render whose image major isn't the data's;
#   - the preconditions (nothing changed when one fails): the Cluster
#     healthy with every instance ready and the primary its target, the
#     same image flavour, no extension, room in the volume, the archive
#     healthy; in HA also nodeadm's hold (its op lock: no revocation,
#     removal or maintenance window), every main server Ready and the
#     instances where the chart's placement wants them (one per server,
#     never on a small node, at the primary site, servers only) with a
#     server free for each re-clone;
#   - Keycloak and LLDAP stopped (sign-in down; nothing else writes), the
#     restore point (`./portcullis backup`: pg_dump of keycloak and lldap,
#     checked by pg_restore --list and a trial restore into a throwaway
#     old-major server), with the archive on also a base backup;
#   - the one change (spec.imageName and the archive's serverName
#     portcullis-pg-<8 hex>-pg<new>, in one patch), the watch, then ANALYZE,
#     `up` (Keycloak and LLDAP back, a first base backup of the new archive)
#     and the checks (the version, Keycloak configured, LLDAP's people);
#   - a failure before the Job completed: the old image and serverName set
#     back (CloudNativePG's rollback); after it: the restore point restored
#     into the upgraded cluster (forward recovery: the data equals the
#     backup's).

DB_CNPG_IMAGE_RE='^ghcr\.io/cloudnative-pg/postgresql:([0-9]+)\.[0-9]+([a-z0-9.-]*)@sha256:[0-9a-f]{64}$'
DB_CNPG_STATE_REL="secrets/kube/db-upgrade.json"
DB_CNPG_HEALTHY="Cluster in healthy state"

# cnpg_image_major <ref> — the tag's major ("" when not a CNPG image by tag@digest).
cnpg_image_major() { [[ "$1" =~ $DB_CNPG_IMAGE_RE ]] && printf '%s' "${BASH_REMATCH[1]}"; return 0; }
# cnpg_image_flavour <ref> — what follows the tag's version (-system-trixie).
cnpg_image_flavour() { [[ "$1" =~ $DB_CNPG_IMAGE_RE ]] && printf '%s' "${BASH_REMATCH[2]}"; return 0; }

# cnpg_pg_values <cluster json ("" = no Cluster)> <kube-images.json's pin> —
# the chart guard's values as one JSON object {dataMajor, pinImage}:
#   - no Cluster: dataMajor 0 (fresh: the pin's major is the data's);
#   - the data's major (pgDataImageInfo, else the running image's) = the
#     pin's: no pin;
#   - older than the pin's: the running spec.imageName is kept (pinImage)
#     when it is that major's CNPG image; an upgrade started (the spec on
#     another major than the data) refuses;
#   - newer than the pin's: refused (a major is never lowered).
# Exit 1 with the reason on stderr; nothing rendered then.
cnpg_pg_values() {
  local cl="$1" pin="$2" dm spec want
  want="$(cnpg_image_major "$pin")"
  [ -n "$want" ] || { echo "charts/portcullis/kube-images.json's postgres ($pin) isn't a CloudNativePG image by tag@digest" >&2; return 1; }
  if [ -z "$cl" ]; then
    jq -cn '{dataMajor: 0, pinImage: ""}'
    return 0
  fi
  spec="$(printf '%s' "$cl" | jq -r '.spec.imageName // ""' 2>/dev/null)" || spec=""
  dm="$(printf '%s' "$cl" | jq -r '.status.pgDataImageInfo.majorVersion // empty' 2>/dev/null)" || dm=""
  [ -n "$dm" ] || dm="$(cnpg_image_major "$(printf '%s' "$cl" | jq -r '.status.image // ""' 2>/dev/null)")"
  [ -n "$dm" ] || dm="$(cnpg_image_major "$spec")"
  [[ "$dm" =~ ^[0-9]+$ ]] || { echo "the Cluster $KUBE_CNPG_NS/$KUBE_PG_CLUSTER doesn't say which PostgreSQL major its data is (nothing rendered)" >&2; return 1; }
  if [ -n "$spec" ] && [ "$(cnpg_image_major "$spec")" != "$dm" ]; then
    echo "core's PostgreSQL is being upgraded from $dm (the Cluster asks for ${spec%@*}) or an upgrade stopped part-way: run ./portcullis db upgrade --resume (nothing rendered)" >&2
    return 1
  fi
  if [ "$dm" = "$want" ]; then
    jq -cn --argjson d "$dm" '{dataMajor: $d, pinImage: ""}'
  elif [ "$dm" -lt "$want" ]; then
    [ "$(cnpg_image_major "$spec")" = "$dm" ] || { echo "can't keep core's PostgreSQL $dm running: the Cluster's image ($spec) isn't a CloudNativePG $dm image by tag@digest (nothing rendered)" >&2; return 1; }
    jq -cn --argjson d "$dm" --arg p "$spec" '{dataMajor: $d, pinImage: $p}'
  else
    echo "core's PostgreSQL data is $dm but charts/portcullis/kube-images.json runs $want: a major is never lowered (restore a backup, or check out the matching core version; nothing rendered)" >&2
    return 1
  fi
}

# _cnpg_cluster_json — the live Cluster ("" when there is none); exit 1
# when it can't be read (fail closed).
_cnpg_cluster_json() {
  local out rc=0
  out="$(kube_ctl -n "$KUBE_CNPG_NS" get cluster.postgresql.cnpg.io "$KUBE_PG_CLUSTER" -o json 2>&1)" || rc=$?
  if [ "$rc" != 0 ]; then
    case "$out" in *NotFound*|*"not found"*) return 0 ;; esac
    echo "can't read the Cluster $KUBE_CNPG_NS/$KUBE_PG_CLUSTER" >&2
    return 1
  fi
  printf '%s' "$out"
}

# kube_pg_guard_values <values file> — cnpg.dataMajor / cnpg.pinImage
# into the values (kube_render_values); refused = nothing rendered.
kube_pg_guard_values() {
  local f="$1" cl pin v
  pin="$(jq -r '.images.postgres' "$PORTCULLIS_HOME/charts/portcullis/kube-images.json")"
  cl="$(_cnpg_cluster_json)" || fail "can't read the CloudNativePG Cluster: its data's major is unknown (nothing rendered)"
  v="$(cnpg_pg_values "$cl" "$pin")" || exit 1
  (umask 077 && jq --argjson v "$v" '.cnpg += $v' "$f" > "$f.tmp") && chmod 600 "$f.tmp" && mv -f "$f.tmp" "$f" \
    || fail "could not write the Postgres guard's values"
}

# cnpg_live_server_name <cluster json> <base> — the archive's serverName
# the Cluster writes now (the barman plugin's parameter) when it is this
# install's (base, or base-pg<NN> after an upgrade); else base.
cnpg_live_server_name() {
  local s
  s="$(printf '%s' "$1" | jq -r '[.spec.plugins[]? | select(.name == "barman-cloud.cloudnative-pg.io") | .parameters.serverName // ""][0] // ""' 2>/dev/null)" || s=""
  if [ -n "$s" ] && { [ "$s" = "$2" ] || [[ "$s" =~ ^$2-pg[0-9]{2}$ ]]; }; then printf '%s\n' "$s"; else printf '%s\n' "$2"; fi
}

# cnpg_refusals <cluster> <pods> <nodes> <ha true|false> <want instances>
# <target image> <primary site> — one line per precondition that fails
# (none: the upgrade may start). Pure (JSON in, lines out): every input
# is read by the caller.
cnpg_refusals() {
  local cl="$1" pods="$2" nodes="$3" ha="$4" want="$5" target="$6" site="$7" cur
  cur="$(printf '%s' "$cl" | jq -r '.spec.imageName // ""')"
  [ "$(cnpg_image_flavour "$cur")" = "$(cnpg_image_flavour "$target")" ] && [ -n "$(cnpg_image_flavour "$target")$(cnpg_image_major "$target")" ] \
    || echo "the new image ${target%@*} isn't the running image's flavour ($(cnpg_image_flavour "$cur")): CloudNativePG upgrades only between images of one distribution"
  [ "${cur%%:*}" = "${target%%:*}" ] || echo "the new image ${target%@*} isn't from ${cur%%:*}"
  jq -rn --argjson c "$cl" --argjson p "$pods" --argjson n "$nodes" --argjson ha "$ha" --argjson want "$want" --arg healthy "$DB_CNPG_HEALTHY" --arg site "$site" '
    ($c.status // {}) as $s
    | (if ($s.phase // "") != $healthy then "the Cluster isn'"'"'t healthy (phase: \($s.phase // "unknown")\(if ($s.phaseReason // "") != "" then ", " + $s.phaseReason else "" end))" else empty end),
      (if ($s.readyInstances // 0) != ($c.spec.instances // -1) then "\($s.readyInstances // 0) of \($c.spec.instances // 0) Postgres instances are ready (all must be)" else empty end),
      (if ($s.currentPrimary // "") == "" or $s.currentPrimary != ($s.targetPrimary // "") then "the primary is changing (current \($s.currentPrimary // "none"), target \($s.targetPrimary // "none")): wait until the switchover is done" else empty end),
      (if $s.targetPGDataImageInfo != null then "an upgrade to PostgreSQL \($s.targetPGDataImageInfo.majorVersion) is already under way" else empty end),
      (if $ha and ($c.spec.instances // 0) != $want then "Postgres runs \($c.spec.instances // 0) instance(s), the chart wants \($want): run ./portcullis up first" else empty end),
      (if $ha then
        ([$n.items[] | {name: .metadata.name, labels: (.metadata.labels // {}), unsched: (.spec.unschedulable // false),
           ready: any(.status.conditions[]?; .type == "Ready" and .status == "True")}]) as $nodes
        | ([$nodes[] | select(.labels["portcullis.io/site"] == $site and .labels["node-role.kubernetes.io/control-plane"] == "true")]) as $main
        | ([$nodes[] | select(.ready and (.unsched | not) and .labels["portcullis.io/site"] == $site
             and .labels["node-role.kubernetes.io/control-plane"] == "true" and (.labels["portcullis.io/class"] // "") != "small")]) as $fit
        | ([$p.items[] | select(.metadata.deletionTimestamp == null and (.metadata.labels["cnpg.io/podRole"] // "") == "instance")]) as $inst
        | ([$main[] | select(.ready | not) | .name] | if length > 0 then "main server(s) not Ready: \(join(", "))" else empty end),
          (if ($fit | length) < ($c.spec.instances // 0) then "only \($fit | length) Ready, schedulable server(s) at \($site) may hold a Postgres instance (\($c.spec.instances // 0) needed: each replica is re-cloned onto its own server)" else empty end),
          ([$inst[] | select((.spec.nodeName // "") as $nn | ($fit | map(.name) | index($nn)) == null) | "\(.metadata.name) on \(.spec.nodeName // "no node")"]
             | if length > 0 then "Postgres instance(s) outside the placement (a Ready, schedulable, non-small server at \($site)): \(join(", "))" else empty end),
          ([$inst[] | .spec.nodeName // ""] | group_by(.) | map(select(length > 1) | .[0]) | if length > 0 then "two Postgres instances share server(s) \(join(", "))" else empty end)
       else empty end)'
}

# cnpg_watch_state <cluster> <job json ("" = none)> <to> — running |
# committed (the data is <to>: CloudNativePG recorded it) | failed (the
# Job failed: no data was changed).
cnpg_watch_state() {
  if [ "$(printf '%s' "$1" | jq -r '.status.pgDataImageInfo.majorVersion // 0')" = "$3" ]; then echo committed; return 0; fi
  if [ -n "$2" ] && printf '%s' "$2" | jq -e '(.status.failed // 0) > 0 or any(.status.conditions[]?; .type == "Failed" and .status == "True")' >/dev/null 2>&1; then
    echo failed; return 0
  fi
  echo running
}

# _cnpg_job_json — the major-upgrade Job (name ends -major-upgrade, owned
# by the Cluster), "" when there is none.
_cnpg_job_json() {
  kube_ctl -n "$KUBE_CNPG_NS" get jobs -l "cnpg.io/cluster=$KUBE_PG_CLUSTER" -o json 2>/dev/null \
    | jq -c '[.items[] | select(.metadata.name | endswith("-major-upgrade"))][0] // empty' 2>/dev/null || true
}

_cnpg_pods_json() { kube_ctl -n "$KUBE_CNPG_NS" get pods -l "cnpg.io/cluster=$KUBE_PG_CLUSTER" -o json 2>/dev/null; }

# _cnpg_main_notready — the main servers not Ready ("" = none; HA).
_cnpg_main_notready() {
  kube_ctl get nodes -l "portcullis.io/site=$KUBE_PRIMARY_SITE,node-role.kubernetes.io/control-plane=true" -o json 2>/dev/null \
    | jq -r '[.items[] | select(any(.status.conditions[]?; .type == "Ready" and .status == "True") | not) | .metadata.name] | join(", ")' 2>/dev/null \
    || echo "unreadable"
}

# _cnpg_hub <args…> — `hub ha <args…>` in the Hub pod (the Lease holder).
_cnpg_hub() {
  kube_ctl -n "$(kube_ns)" exec "$(_node_hub_ref)" -c hub -- hub ha "$@" </dev/null \
    2> >(awk '!/^command terminated with exit code [0-9]+$/ { print; fflush() }' >&2)
}

# _cnpg_psql <db> <sql> — one value from the primary, as postgres.
_cnpg_psql() { _kube_pg_exec psql -XtAq -v ON_ERROR_STOP=1 -d "$1" -c "$2" 2>/dev/null; }

# _cnpg_extensions — extensions beyond plpgsql in the databases ("" = none).
_cnpg_extensions() {
  local db out all=""
  for db in postgres keycloak lldap; do
    out="$(_cnpg_psql "$db" "select string_agg(extname, ',') from pg_extension where extname <> 'plpgsql'")" || { echo "unreadable ($db)"; return 0; }
    [ -z "$out" ] || all="${all:+$all; }$db: $out"
  done
  printf '%s' "$all"
}

# _cnpg_space_ok — the primary's volume has room for link mode: free ≥
# 256 MiB + 10% of what PGDATA holds. Prints the numbers; exit 1 when short
# or unreadable.
_cnpg_space_ok() {
  local free used
  free="$(_kube_pg_exec sh -c 'df -Pk /var/lib/postgresql/data | awk "NR == 2 {print \$4}"' 2>/dev/null)" || free=""
  used="$(_kube_pg_exec sh -c 'du -sk /var/lib/postgresql/data/pgdata | cut -f1' 2>/dev/null)" || used=""
  [[ "$free" =~ ^[0-9]+$ ]] && [[ "$used" =~ ^[0-9]+$ ]] || { echo "the primary's free space is unreadable"; return 1; }
  [ "$free" -ge $((262144 + used / 10)) ] || { echo "the Postgres volume has $((free / 1024)) MiB free, the upgrade needs $(((262144 + used / 10) / 1024)) MiB: grow cnpg.storageSize first"; return 1; }
  echo "$((free / 1024)) MiB free"
}

# _cnpg_amcheck — pg_amcheck --heapallindexed on every database of the
# primary (design ruling 7), the amcheck extension it installs dropped
# again; skipped with DB_CNPG_CHECK=0 (--no-data-check). Exit 1 on a
# finding.
_cnpg_amcheck() {
  local db rc=0
  [ "${DB_CNPG_CHECK:-1}" = 1 ] || { warn "the data check (pg_amcheck) was skipped, as asked"; return 0; }
  _kube_pg_exec pg_amcheck --all --heapallindexed --install-missing >/dev/null || rc=1
  for db in $(_cnpg_psql postgres "select datname from pg_database where datallowconn order by 1"); do
    _cnpg_psql "$db" "drop extension if exists amcheck" >/dev/null || warn "could not drop the amcheck extension pg_amcheck installed in $db"
  done
  return "$rc"
}

# _cnpg_trial <image> <backup dir> — the dumps restored into a throwaway
# PostgreSQL of the old image (the restore point is real: Q3): a pod in
# cnpg-system with no network (no label the namespace's policies allow),
# no ServiceAccount token, as postgres (26), its data in an emptyDir, trust
# on its own socket only; removed afterwards.
_cnpg_trial() {
  local img="$1" dir="$2" m n rc=0 i f db
  m="$(cnpg_image_major "$img")"
  n="portcullis-pg-trial-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
  f="$(mktemp)"
  NS="$KUBE_CNPG_NS" N="$n" IMG="$img" M="$m" jq -n '{apiVersion: "v1", kind: "Pod",
      metadata: {name: env.N, namespace: env.NS, labels: {"app.kubernetes.io/managed-by": "portcullis", "portcullis.io/component": "pg-trial"}},
      spec: {automountServiceAccountToken: false, restartPolicy: "Never", enableServiceLinks: false, priorityClassName: "portcullis-core",
        securityContext: {runAsNonRoot: true, runAsUser: 26, runAsGroup: 26, fsGroup: 26, seccompProfile: {type: "RuntimeDefault"}},
        containers: [{name: "pg", image: env.IMG, imagePullPolicy: "IfNotPresent", command: ["sleep", "3600"],
          env: [{name: "PATH", value: ("/usr/lib/postgresql/" + env.M + "/bin:/usr/local/bin:/usr/bin:/bin")}],
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}},
          resources: {limits: {memory: "512Mi"}, requests: {memory: "256Mi"}},
          volumeMounts: [{name: "data", mountPath: "/var/lib/postgresql"}, {name: "run", mountPath: "/run/postgresql"}, {name: "tmp", mountPath: "/tmp"}]}],
        volumes: [{name: "data", emptyDir: {sizeLimit: "4Gi"}}, {name: "run", emptyDir: {medium: "Memory", sizeLimit: "16Mi"}}, {name: "tmp", emptyDir: {sizeLimit: "1Gi"}}]}}' > "$f"
  kube_ctl create -f "$f" >/dev/null || { rm -f "$f"; return 1; }
  rm -f "$f"
  for ((i = 0; i < 180; i += 2)); do
    [ "$(kube_ctl -n "$KUBE_CNPG_NS" get pod "$n" -o jsonpath='{.status.phase}' 2>/dev/null)" = Running ] && break
    sleep 2
  done
  # Each step bounded (a hung exec fails the trial, never the run).
  _cnpg_tx() { timeout "${DB_CNPG_TRIAL_STEP:-1800}" kubectl --context "$PORTCULLIS_KUBE_CONTEXT" -n "$KUBE_CNPG_NS" exec -i "$n" -c pg -- "$@" 2> >(awk '!/^command terminated with exit code [0-9]+$/ { print; fflush() }' >&2); }
  # pg_ctl's server logs to a file: with its output on the exec's pipe
  # the exec would never end (found in k3d).
  _cnpg_tx initdb -D /var/lib/postgresql/trial -U postgres --auth=trust >/dev/null </dev/null \
    && _cnpg_tx pg_ctl -D /var/lib/postgresql/trial -w -t 120 -l /tmp/trial.log -o "-c listen_addresses= -k /run/postgresql" start >/dev/null </dev/null || rc=1
  for db in keycloak lldap; do
    [ "$rc" = 0 ] || break
    f="$dir/postgres.dump"; [ "$db" = keycloak ] || f="$dir/lldap.dump"
    _cnpg_tx createdb -h /run/postgresql -U postgres "$db" && _cnpg_tx pg_restore -h /run/postgresql -U postgres -d "$db" --no-owner --no-privileges --exit-on-error --single-transaction < "$f" || { rc=1; break; }
    [ "$(_cnpg_tx psql -XtAq -h /run/postgresql -U postgres -d "$db" -c "select count(*) > 0 from information_schema.tables where table_schema = 'public'")" = t ] || rc=1
  done
  kube_ctl -n "$KUBE_CNPG_NS" delete pod "$n" --wait=false >/dev/null 2>&1 || warn "could not remove the trial pod $n"
  return "$rc"
}

# _cnpg_restore_point — the upgrade's restore point (design §4.2, Q3):
# keycloak and lldap dumped (pg_dump -Fc from the primary, as postgres;
# Keycloak and LLDAP are stopped, so nothing writes) into
# backups/db-upgrade/<UTC time>/ (0700; postgres.dump, lldap.dump — the
# names a restore reads — and SHA256SUMS). Never pruned by ./portcullis
# backup (another directory); the whole-install backup isn't taken here:
# nothing but these two databases changes, and on an HA cluster a
# volume in use on another node (Longhorn, RWO) can't be read meanwhile.
# Prints the directory.
_cnpg_restore_point() {
  local d
  d="$BACKUP_ROOT/db-upgrade/$(date -u +%Y%m%d-%H%M%S)"
  (umask 077 && mkdir -p "$d") || return 1
  chmod 700 "$BACKUP_ROOT/db-upgrade" "$d" 2>/dev/null || true
  ( _kube_pg_dump keycloak "$d/postgres.dump" && _kube_pg_dump lldap "$d/lldap.dump" ) >&2 || return 1
  ( cd "$d" && { sha256sum postgres.dump lldap.dump 2>/dev/null || shasum -a 256 postgres.dump lldap.dump; } > SHA256SUMS ) || return 1
  chmod 600 "$d"/* 2>/dev/null || true
  printf '%s\n' "$d"
}

# _cnpg_base_backup <serverName> <label> — an on-demand base backup
# through the barman plugin, waited for (≤ 30 min). Exit 1 when it failed.
_cnpg_base_backup() {
  local n f i ph
  n="portcullis-pg-$2-$(date -u +%Y%m%d%H%M%S)"
  f="$(mktemp)"
  NS="$KUBE_CNPG_NS" N="$n" jq -n '{apiVersion: "postgresql.cnpg.io/v1", kind: "Backup",
      metadata: {name: env.N, namespace: env.NS, labels: {"app.kubernetes.io/managed-by": "portcullis"}},
      spec: {method: "plugin", pluginConfiguration: {name: "barman-cloud.cloudnative-pg.io"}, cluster: {name: "portcullis-pg"}}}' > "$f"
  kube_ctl create -f "$f" >/dev/null || { rm -f "$f"; return 1; }
  rm -f "$f"
  for ((i = 0; i < 1800; i += 10)); do
    ph="$(kube_ctl -n "$KUBE_CNPG_NS" get backups.postgresql.cnpg.io "$n" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    case "$ph" in completed) return 0 ;; failed) return 1 ;; esac
    sleep 10
  done
  return 1
}

# _cnpg_state_write <json> / _cnpg_state — the upgrade under way
# (secrets/kube/db-upgrade.json, 0600): from, to, the old image and
# serverName, the new serverName, the backup; --resume reads it.
_cnpg_state_write() { (umask 077 && printf '%s\n' "$1" > "$PORTCULLIS_ROOT/$DB_CNPG_STATE_REL.tmp") && mv -f "$PORTCULLIS_ROOT/$DB_CNPG_STATE_REL.tmp" "$PORTCULLIS_ROOT/$DB_CNPG_STATE_REL"; }
_cnpg_state() { [ -f "$PORTCULLIS_ROOT/$DB_CNPG_STATE_REL" ] && cat "$PORTCULLIS_ROOT/$DB_CNPG_STATE_REL"; return 0; }

# _cnpg_patch <image> <serverName ("" = no archive)> — the one change.
_cnpg_patch() {
  local cl i ops
  cl="$(_cnpg_cluster_json)" && [ -n "$cl" ] || return 1
  ops="$(I="$1" jq -c '[{op: "replace", path: "/spec/imageName", value: env.I}]' <<<"{}")"
  if [ -n "$2" ]; then
    i="$(printf '%s' "$cl" | jq -r '[.spec.plugins // [] | to_entries[] | select(.value.name == "barman-cloud.cloudnative-pg.io") | .key][0] // empty')"
    [ -n "$i" ] || return 1
    ops="$(printf '%s' "$ops" | S="$2" P="/spec/plugins/$i/parameters/serverName" jq -c '. + [{op: "replace", path: env.P, value: env.S}]')"
  fi
  kube_ctl -n "$KUBE_CNPG_NS" patch cluster.postgresql.cnpg.io "$KUBE_PG_CLUSTER" --type=json -p "$ops" >/dev/null
}

# _cnpg_watch <to> <seconds> — the operator's upgrade to its end: 0
# committed (the data is <to> and the primary accepts connections), 3 the
# Job failed or it ran out of time before the commit (no data changed),
# 4 a main server went NotReady before the commit (HA: stopped there).
_cnpg_watch() {
  local to="$1" end=$((SECONDS + $2)) cl job st last="" ph nr renew=$((SECONDS + 1200))
  while [ "$SECONDS" -lt "$end" ]; do
    # nodeadm's hold ends on its own 2 h after it was last taken: renewed.
    if kube_ha_on && [ "$SECONDS" -ge "$renew" ]; then
      _cnpg_hub db-hold on >/dev/null 2>&1 || warn "could not renew nodeadm's database-upgrade hold"
      renew=$((SECONDS + 1200))
    fi
    cl="$(_cnpg_cluster_json 2>/dev/null)" || cl=""
    job="$(_cnpg_job_json)"
    if [ -n "$cl" ]; then
      st="$(cnpg_watch_state "$cl" "$job" "$to")"
      ph="$(printf '%s' "$cl" | jq -r '.status.phase // ""')"
      [ "$ph" = "$last" ] || { info "  CloudNativePG: ${ph:-…}$([ -z "$job" ] || printf ' (Job %s)' "$(printf '%s' "$job" | jq -r .metadata.name)")"; last="$ph"; }
      case "$st" in
        committed) _kube_pg_wait 600 && return 0; warn "the upgraded primary doesn't accept connections yet"; return 0 ;;
        failed) return 3 ;;
      esac
    fi
    if kube_ha_on; then
      nr="$(_cnpg_main_notready)"
      [ -z "$nr" ] || { warn "main server(s) not Ready during the upgrade: $nr"; return 4; }
    fi
    sleep "${DB_CNPG_POLL:-5}"
  done
  return 3
}

# _cnpg_rollback <old image> <old serverName> — CloudNativePG's rollback:
# the image (and serverName) set back; waited until the Cluster is healthy
# on the old major with every instance ready (≤ 15 min).
_cnpg_rollback() {
  local old="$1" srv="$2" i cl m
  warn "Rolling back: the Cluster's image set back to ${old%@*} (no data was changed)..."
  _cnpg_patch "$old" "$srv" || { warn "could not set the Cluster's image back"; return 1; }
  m="$(cnpg_image_major "$old")"
  for ((i = 0; i < 900; i += 5)); do
    cl="$(_cnpg_cluster_json 2>/dev/null)" || cl=""
    if [ -n "$cl" ] && [ -z "$(_cnpg_job_json)" ] && printf '%s' "$cl" | jq -e --arg h "$DB_CNPG_HEALTHY" --arg m "$m" '
        .status.phase == $h and (.status.readyInstances // 0) == (.spec.instances // -1)
        and ((.status.pgDataImageInfo.majorVersion // 0) | tostring) == $m and .status.targetPGDataImageInfo == null' >/dev/null 2>&1; then
      return 0
    fi
    sleep 5
  done
  return 1
}

# _cnpg_release — nodeadm's hold off and the descheduler resumed (HA); a
# trap's, so never fails.
_cnpg_release() {
  kube_ha_on || return 0
  kube_ctl -n "$(kube_ns)" patch cronjob descheduler --type=merge -p '{"spec":{"suspend":false}}' >/dev/null 2>&1 \
    || warn "could not resume the descheduler: kubectl -n $(kube_ns) patch cronjob descheduler --type=merge -p '{\"spec\":{\"suspend\":false}}'"
  _cnpg_hub db-hold off >/dev/null 2>&1 || warn "could not release nodeadm's database-upgrade hold (it ends on its own within 2 hours): ./portcullis db upgrade --resume releases it"
}

# _cnpg_stack_back — Keycloak and LLDAP (and the rest) back through the
# release: the next render pins or not from the live Cluster.
_cnpg_stack_back() {
  info "Starting Keycloak and LLDAP again (./portcullis up)..."
  rt_up || return 1
  wait_healthy 600 postgres keycloak lldap
}

# db_cnpg_preflight <target image> — every refusal printed; exit 1 when
# one fails (nothing changed).
db_cnpg_preflight() {
  local target="$1" cl pods nodes want=1 ha=false out rc=0 ext sp
  cl="$(_cnpg_cluster_json)" && [ -n "$cl" ] || fail "no CloudNativePG Cluster $KUBE_CNPG_NS/$KUBE_PG_CLUSTER to upgrade"
  pods="$(_cnpg_pods_json)" || fail "can't read Postgres' pods"
  nodes="$(kube_ctl get nodes -o json 2>/dev/null)" || fail "can't read the nodes"
  if kube_ha_on; then
    ha=true
    want="$(kube_pg_nodes_at_primary)" || exit 1
    [ "$want" -le 3 ] || want=3
  fi
  out="$(cnpg_refusals "$cl" "$pods" "$nodes" "$ha" "$want" "$target" "$KUBE_PRIMARY_SITE")"
  ha_cnpg_pins_ok || out="${out:+$out$'\n'}the CloudNativePG operator's pins: $_K_ERR"
  kube_ctl -n "$KUBE_CNPG_NS" get deploy -l app.kubernetes.io/name=cloudnative-pg -o json 2>/dev/null \
    | jq -e --arg d "$KUBE_CNPG_IMAGE_DIGEST" '[.items[] | select((.status.readyReplicas // 0) > 0 and any(.spec.template.spec.containers[]; .image | endswith($d)))] | length == 1' >/dev/null 2>&1 \
    || out="${out:+$out$'\n'}the CloudNativePG operator isn't running its pinned image (${KUBE_CNPG_IMAGE_DIGEST:7:12}…) ready"
  if [ -z "$out" ]; then
    ext="$(_cnpg_extensions)"
    [ -z "$ext" ] || out="extensions beyond the stock image's ($ext): CloudNativePG doesn't upgrade them"
    sp="$(_cnpg_space_ok)" || out="${out:+$out$'\n'}$sp"
    if [ "$(jq -r '.backup.cnpg.enabled // false' "$(kube_values_file)" 2>/dev/null)" = true ]; then
      printf '%s' "$cl" | jq -e '[.status.conditions[]? | select(.type == "ContinuousArchiving" and .status == "True")] | length == 1' >/dev/null 2>&1 \
        || out="${out:+$out$'\n'}Postgres isn't archiving to the backup destination (ContinuousArchiving): fix it first (./portcullis status)"
    fi
  fi
  if [ -n "$out" ]; then
    while IFS= read -r l; do [ -z "$l" ] || warn "refused: $l"; done <<<"$out"
    rc=1
  fi
  return "$rc"
}

# db_upgrade_cnpg <assume_yes> — the whole upgrade (or --resume of one
# under way: DB_CNPG_RESUME=true).
db_upgrade_cnpg() {
  local assume_yes="$1" cl target to from old base srv_old="" srv_new="" st dir rc=0 users_before archive=false resume="${DB_CNPG_RESUME:-false}" state
  target="$(jq -r '.images.postgres' "$PORTCULLIS_HOME/charts/portcullis/kube-images.json")"
  to="$(cnpg_image_major "$target")"
  [ -n "$to" ] || fail "charts/portcullis/kube-images.json's postgres isn't a CloudNativePG image by tag@digest"
  cl="$(_cnpg_cluster_json)" && [ -n "$cl" ] || fail "no CloudNativePG Cluster $KUBE_CNPG_NS/$KUBE_PG_CLUSTER to upgrade"
  from="$(printf '%s' "$cl" | jq -r '.status.pgDataImageInfo.majorVersion // empty')"
  [ -n "$from" ] || from="$(cnpg_image_major "$(printf '%s' "$cl" | jq -r '.spec.imageName // ""')")"
  old="$(printf '%s' "$cl" | jq -r '.spec.imageName // ""')"
  state="$(_cnpg_state)"
  if [ "$resume" = true ]; then
    _db_cnpg_resume "$cl" "$state"
    return
  fi
  if [ "$(cnpg_image_major "$old")" != "$from" ] || [ -n "$state" ]; then
    fail "an upgrade of core's PostgreSQL is under way or stopped part-way: ./portcullis db upgrade --resume"
  fi
  if [ "$from" = "$to" ]; then
    ok "Core's PostgreSQL is $to: nothing to upgrade."
    return 0
  fi
  [ "$from" -lt "$to" ] || fail "core's PostgreSQL data is $from but charts/portcullis/kube-images.json runs $to: a major is never lowered"
  base="$(kube_pg_server_name)" || base=""
  [ "$(jq -r '.backup.cnpg.enabled // false' "$(kube_values_file)" 2>/dev/null)" != true ] || archive=true
  if [ "$archive" = true ]; then
    [ -n "$base" ] || fail "PORTCULLIS_KUBE_INSTALL_ID isn't a uuid: the archive's serverName is unknown"
    srv_old="$(cnpg_live_server_name "$cl" "$base")"
    srv_new="$base-pg$to"
  fi
  if kube_ha_on; then
    # nodeadm's op lock first (HA): its refusals (a revocation, a removal,
    # a maintenance window under way) name the cause; then nothing of a
    # node changes while the preconditions are read and the upgrade runs.
    info "Taking nodeadm's database-upgrade hold (no drain, maintenance or removal meanwhile)..."
    st="$(_cnpg_hub db-hold on 2>&1)" || fail "nodeadm refused the hold: ${st:-no answer}: nothing changed"
    trap '_cnpg_release' EXIT
    kube_ctl -n "$(kube_ns)" patch cronjob descheduler --type=merge -p '{"spec":{"suspend":true}}' >/dev/null \
      || { _cnpg_release; trap - EXIT; fail "could not pause the descheduler: nothing changed"; }
  fi
  info "Checking that PostgreSQL $from → $to can work..."
  db_cnpg_preflight "$target" || { _cnpg_release; trap - EXIT; fail "PostgreSQL $from → $to refused: nothing changed"; }
  if [ "$assume_yes" != true ] && ! confirm "Upgrade core's PostgreSQL $from → $to now? Sign-in and directory changes are down until it is done (a backup is taken first). Signing out everyone or a person (sessions in Valkey) keeps working."; then
    _cnpg_release; trap - EXIT
    info "Not upgraded: PostgreSQL stays on $from."
    return 0
  fi
  users_before="$(_kube_pg_lldap_count)"
  info "Stopping Keycloak and LLDAP (sign-in is down from here)..."
  rt_stop keycloak lldap || { _cnpg_stack_back || true; fail "could not stop Keycloak and LLDAP: nothing was upgraded"; }
  info "Checking the data (pg_amcheck)..."
  _cnpg_amcheck || { _cnpg_stack_back || true; fail "pg_amcheck found a problem in the data: nothing was upgraded (fix it first)"; }
  info "The restore point (pg_dump of keycloak and lldap, nothing writing)..."
  dir="$(_cnpg_restore_point)" || { _cnpg_stack_back || true; fail "the restore point failed: nothing was upgraded"; }
  info "Verifying the restore point (pg_restore --list, then a trial restore into a throwaway PostgreSQL $from)..."
  if ! { [ "$(_kube_pg_exec pg_restore --list < "$dir/postgres.dump" 2>/dev/null | grep -c 'TABLE DATA')" -gt 0 ] \
         && [ "$(_kube_pg_exec pg_restore --list < "$dir/lldap.dump" 2>/dev/null | grep -c 'TABLE DATA')" -gt 0 ] \
         && _cnpg_trial "$old" "$dir"; }; then
    _cnpg_stack_back || true
    fail "the restore point didn't verify: nothing was upgraded (backup $dir kept)"
  fi
  if [ "$archive" = true ]; then
    info "A base backup to the destination before the change (PITR doesn't cross majors)..."
    _cnpg_base_backup "$srv_old" pre-upgrade || { _cnpg_stack_back || true; fail "the base backup before the upgrade failed: nothing was upgraded"; }
  fi
  _cnpg_state_write "$(jq -cn --arg f "$from" --arg t "$to" --arg o "$old" --arg so "${srv_old:-}" --arg sn "$srv_new" --arg d "$dir" --arg u "$users_before" \
    '{from: $f, to: $t, old_image: $o, old_server: $so, new_server: $sn, backup: $d, users: $u, started: (now | todate)}')" \
    || { _cnpg_stack_back || true; fail "could not record the upgrade: nothing was upgraded"; }
  info "Upgrading: CloudNativePG's pg_upgrade (every instance stops; the replicas are re-cloned after)..."
  _cnpg_patch "$target" "$srv_new" || { rm -f "$PORTCULLIS_ROOT/$DB_CNPG_STATE_REL"; _cnpg_stack_back || true; fail "could not change the Cluster's image: nothing was upgraded"; }
  _cnpg_watch "$to" "${DB_CNPG_WATCH:-1800}" || rc=$?
  _db_cnpg_after "$rc" "$(_cnpg_state)"
}

# _db_cnpg_after <watch rc> <state json> — the rest of the upgrade from
# the watch's outcome: the rollback, or the post steps and the checks.
_db_cnpg_after() {
  local rc="$1" s="$2" from to old srv_old dir users_before users_after pre
  from="$(jq -r .from <<<"$s")" to="$(jq -r .to <<<"$s")" old="$(jq -r .old_image <<<"$s")"
  srv_old="$(jq -r .old_server <<<"$s")" dir="$(jq -r .backup <<<"$s")" users_before="$(jq -r .users <<<"$s")"
  if [ "$rc" != 0 ]; then
    if _cnpg_rollback "$old" "$srv_old"; then
      rm -f "$PORTCULLIS_ROOT/$DB_CNPG_STATE_REL"
      _cnpg_stack_back || warn "the stack didn't come back healthy: ./portcullis status"
      fail "the upgrade failed ($([ "$rc" = 4 ] && echo "a main server went NotReady" || echo "CloudNativePG's Job failed or ran out of time")): rolled back, PostgreSQL $from runs as before (backup $dir kept)"
    fi
    fail "the upgrade failed and the rollback didn't finish within 15 minutes: check kubectl -n $KUBE_CNPG_NS get cluster $KUBE_PG_CLUSTER, then ./portcullis db upgrade --resume (backup $dir kept)"
  fi
  info "PostgreSQL $to runs. Statistics (pg_upgrade carries none)..."
  _kube_pg_exec vacuumdb --all --analyze-in-stages --missing-stats-only >/dev/null 2>&1 \
    || _kube_pg_exec vacuumdb --all --analyze-only >/dev/null 2>&1 || warn "ANALYZE failed: queries may be slow until autovacuum runs it"
  info "Waiting for the re-cloned replicas..."
  _cnpg_replicas_wait "${DB_CNPG_RECLONE_WAIT:-1800}" || warn "not every replica is back yet (CloudNativePG keeps re-cloning; ./portcullis status)"
  rc=0
  [ "$(_cnpg_psql postgres 'show server_version_num' | cut -c1-2)" = "$to" ] || rc=1
  [ "$rc" != 0 ] || _cnpg_amcheck || { warn "pg_amcheck found a problem after the upgrade"; rc=1; }
  if [ "$rc" = 0 ]; then
    _cnpg_stack_back && keycloak_configure false || rc=1
    users_after="$(_kube_pg_lldap_count)"
    [ "$users_after" = "$users_before" ] || { warn "LLDAP's people: $users_before before, $users_after after"; rc=1; }
  fi
  if [ "$rc" != 0 ]; then
    warn "PostgreSQL $to or Keycloak / LLDAP didn't come up right on the upgraded data: restoring the restore point into it..."
    rt_stop keycloak lldap >/dev/null 2>&1 || true
    pre="$(mktemp -d)"; chmod 700 "$pre"
    ( _kube_restore_pg "$dir" "$pre" ) && _cnpg_stack_back && _kube_pg_drop_pre_restore \
      || fail "the forward recovery failed: restore backup $dir by hand (./portcullis restore $dir); the databases before it: $pre"
    rm -rf "$pre"
    rm -f "$PORTCULLIS_ROOT/$DB_CNPG_STATE_REL"
    fail "PostgreSQL $to came up but the checks failed: the restore point ($dir) was restored into it — check ./portcullis status"
  fi
  if kube_ha_on; then
    _cnpg_sync_wait 600 || warn "no synchronous standby yet: commits wait for none until a replica is back (dataDurability preferred)"
  fi
  rm -f "$PORTCULLIS_ROOT/$DB_CNPG_STATE_REL"
  ok "Core's PostgreSQL is $to (backup $dir kept$([ -z "$(jq -r .new_server <<<"$s")" ] || printf '; the archive now writes %s' "$(jq -r .new_server <<<"$s")"))."
}

# _cnpg_replicas_wait <seconds> — every instance ready again.
_cnpg_replicas_wait() {
  local i
  for ((i = 0; i < "$1"; i += 10)); do
    _cnpg_cluster_json 2>/dev/null | jq -e --arg h "$DB_CNPG_HEALTHY" '.status.phase == $h and (.status.readyInstances // 0) == (.spec.instances // -1)' >/dev/null 2>&1 && return 0
    sleep 10
  done
  return 1
}

# _cnpg_sync_wait <seconds> — a synchronous (quorum) standby streams again.
_cnpg_sync_wait() {
  local i n
  for ((i = 0; i < "$1"; i += 10)); do
    n="$(_cnpg_psql postgres "select count(*) from pg_stat_replication where sync_state in ('sync', 'quorum')")" || n=0
    [ "${n:-0}" -ge 1 ] 2>/dev/null && return 0
    sleep 10
  done
  return 1
}

# _db_cnpg_resume <cluster> <state> — an upgrade the CLI didn't see to its
# end: watched again from where it is (or, with nothing under way, the
# hold released and the record dropped).
_db_cnpg_resume() {
  local cl="$1" s="$2" rc=0
  if [ -z "$s" ]; then
    _cnpg_release
    ok "No upgrade of core's PostgreSQL under way."
    return 0
  fi
  if kube_ha_on; then
    _cnpg_hub db-hold on >/dev/null 2>&1 || warn "nodeadm's database-upgrade hold couldn't be taken again: node operations aren't held off meanwhile"
    trap '_cnpg_release' EXIT
  fi
  info "Resuming the upgrade of core's PostgreSQL $(jq -r .from <<<"$s") → $(jq -r .to <<<"$s")..."
  _cnpg_watch "$(jq -r .to <<<"$s")" "${DB_CNPG_WATCH:-1800}" || rc=$?
  _db_cnpg_after "$rc" "$s"
}

# db_status_cnpg — the data's major, kube-images.json's, the Cluster's image.
db_status_cnpg() {
  local cl pin dm spec ph s
  pin="$(jq -r '.images.postgres' "$PORTCULLIS_HOME/charts/portcullis/kube-images.json")"
  cl="$(_cnpg_cluster_json)" || fail "can't read the CloudNativePG Cluster"
  [ -n "$cl" ] || { printf 'data:      none yet (no Cluster)\nimages:    PostgreSQL %s (%s)\n' "$(cnpg_image_major "$pin")" "${pin%@*}"; return 0; }
  dm="$(printf '%s' "$cl" | jq -r '.status.pgDataImageInfo.majorVersion // "unknown"')"
  spec="$(printf '%s' "$cl" | jq -r '.spec.imageName // ""')"
  ph="$(printf '%s' "$cl" | jq -r '.status.phase // "unknown"')"
  s="$(_cnpg_state)"
  printf 'data:      PostgreSQL %s (CloudNativePG: %s)\n' "$dm" "$ph"
  printf 'images:    PostgreSQL %s (%s)\n' "$(cnpg_image_major "$pin")" "${pin%@*}"
  printf 'running:   %s\n' "${spec%@*}"
  [ -z "$s" ] || printf 'upgrade:   %s → %s under way or stopped part-way (./portcullis db upgrade --resume)\n' "$(jq -r .from <<<"$s")" "$(jq -r .to <<<"$s")"
  if [ "$dm" != unknown ] && [ "$(cnpg_image_major "$pin")" != "$dm" ] && [ -z "$s" ]; then
    printf 'pending:   PostgreSQL %s → %s: ./portcullis db upgrade\n' "$dm" "$(cnpg_image_major "$pin")"
  fi
}

# db_check_upgrade_cnpg <skip_backup> <assume_yes> — `./portcullis
# upgrade`'s check on Kubernetes (ruling 8): kube-images.json's new major asks
# to upgrade at the end (DB_UPGRADE_AFTER); the release meanwhile keeps
# the running image (cnpg_pg_values' pin).
db_check_upgrade_cnpg() {
  local skip_backup="$1" assume_yes="$2" cl pin dm want
  pin="$(jq -r '.images.postgres' "$PORTCULLIS_HOME/charts/portcullis/kube-images.json")"
  cl="$(_cnpg_cluster_json)" || fail "can't read the CloudNativePG Cluster: its data's major is unknown (nothing changed)"
  [ -n "$cl" ] || return 0
  cnpg_pg_values "$cl" "$pin" >/dev/null || exit 1
  dm="$(printf '%s' "$cl" | jq -r '.status.pgDataImageInfo.majorVersion // empty')"
  want="$(cnpg_image_major "$pin")"
  [ -n "$dm" ] && [ "$dm" != "$want" ] || return 0
  [ "$skip_backup" != true ] || fail "PostgreSQL $dm → $want needs its backup: run ./portcullis upgrade without --skip-backup"
  if [ "$assume_yes" = true ] || confirm "PostgreSQL $dm → $want: sign-in is down for a few minutes while CloudNativePG upgrades the data (a backup is taken first). Upgrade it at the end of this upgrade?"; then
    # shellcheck disable=SC2034 # read by upgrade_run (stack.sh)
    DB_UPGRADE_AFTER=true
  else
    warn "PostgreSQL stays on $dm (the Cluster keeps its image) for now: run ./portcullis db upgrade to move it to $want"
  fi
}
