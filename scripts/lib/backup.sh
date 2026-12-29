# shellcheck shell=bash
#
# `portcullis backup [--offsite] | backup verify | backup schedule` and
# `portcullis restore` — consistent backups, kept locally and (optionally)
# off-host in a restic repository. docs/backups.md.
#
# A backup (backups/<YYYYmmdd-HHMMSS>/, 0700; built in <dir>.partial and
# renamed when complete) contains:
#   MANIFEST.json        format, creation time, versions, sha256 of every file
#   .env, realm-export.json, docker-compose.override.yml,
#   config/              whichever exist
#   certs/               CA chain, server cert/key, revoked-serial list
#   secrets/             Vault ROOT TOKEN + UNSEAL KEY, enroll AppRole, LLDAP's
#                        key seed (lldap/key-seed), ...
#   vault.snap           Vault raft snapshot (sys/storage/raft/snapshot)
#   postgres.dump        pg_dump -Fc of the Keycloak database
#   <volume>.tar.gz      lldap_data, hub_data, traefik_acme, domains_data (age-encrypted),
#                        mcp_gate_data (the MCP gate's access log), group_gate_data
#                        (group-gate's opened log, sign-in history): files, with every
#                        SQLite database copied through SQLite's online backup
#                        API (consistent while the service keeps running).
#                        hub_data leaves out the Hub's app instance backups
#                        (its backups/<instance>/<UTC>.tar, contract §11.5:
#                        0600 files of uid 10001, generated app secrets in
#                        clear; Kubernetes: the hub-backups volume) — they are
#                        backups already, and re-compressing them made every
#                        core backup (upgrade's restore point) slow — except
#                        the mail provider's archive this run takes
#                        (_backup_mail_provider, contract §19.11).
#                        MANIFEST.json's app_backups says which; with
#                        --with-app-backups hub_data (Kubernetes:
#                        hub_backups.tar.gz) holds them all, as before.
# --offsite uploads the Hub's instance backups as their own restic snapshot
# FIRST (tag portcullis-app-backups, one uncompressed tar streamed from the
# volume by a read-only helper: restic dedups the unchanged archives across
# runs; the Hub's in-flight files left out), then the backup; both tagged
# backup=<backup dir name> (MANIFEST.json's name) and domain=<domain>, the
# pair. A failed app upload is forgotten by id and nothing of the run goes
# up; a failed core upload forgets both halves (a truncated core restic
# saved with exit 3 too): a core snapshot never exists without its pair.
# Retention prunes the core series (grouped by host) and forgets every app
# snapshot whose core is gone. One repository per server.
# restore --from-offsite adds the pair's files to the Hub's backups;
# --without-app-backups skips it; --app-backups-only restores only the pair.
# A restore only ADDS instance backups: none already on the target is
# deleted or rewritten (a name already there is kept, _BACKUP_PY_APP_UNTAR,
# as the Hub, never through a link). hub_data is emptied except backups/,
# and the archive's backups/ entries (the mail archive, an older backup, or
# --with-app-backups) are added to it. What a restore adds must fit first
# (_restore_app_room): refused before anything changes.
# Nothing is stopped for a backup. secrets/ + vault.snap can decrypt the CA
# and every secret: a backup is as sensitive as the host. Off-host copies
# are encrypted by restic with BACKUP_PASSWORD — keep that password offline.

BACKUP_ROOT="${BACKUP_ROOT:-$PORTCULLIS_ROOT/backups}"
BACKUP_FORMAT=1
BACKUP_RESTIC_IMAGE="docker.io/restic/restic:0.19.1@sha256:136600b6ff6843d61d355f7f71f460a166429f35de6fd11b568fece3c9a4d510"
# Volumes archived as files: <compose volume>:<uid>:<gid> of the service
# that owns them (the snapshot container runs as that user so SQLite can
# open WAL databases; restore chowns the volume root back).
# domains_data holds only the age-encrypted store (contract §12.4).
# mcp_gate_data: the gate's access log (contract §15.8; 0640 group 10001,
# so the volume root goes back as 10005:10001).
# group_gate_data: group-gate's opened log, the sign-in history's source
# kept a year (contract §8.2; opened/ 2770 and 0640 day files, group 10001,
# so the volume root goes back as 10003:10001).
# hub_secrets is NEVER backed up (offsite would carry password hashes) and
# is emptied by restore (contract §11.6: a restored hash could revive a
# leaked password). It is handled separately in cmd_restore.
BACKUP_FILE_VOLUMES="lldap_data:$CT_UID_LLDAP:$CT_UID_LLDAP hub_data:$CT_UID_HUB:$CT_UID_HUB traefik_acme:0:0 domains_data:$CT_UID_DOMAINS:$CT_UID_DOMAINS mcp_gate_data:$CT_UID_MCP_GATE:$CT_UID_HUB group_gate_data:$CT_UID_GROUP_GATE:$CT_UID_HUB"
# Mail (contract §19.11): the mail certificate's ACME account, key and
# tlsa.json and its files are plain files, archived online (in
# BACKUP_FILE_VOLUMES, so a missing volume is skipped; links preserved).
# The provider's store is its instance's: a Hub instance backup (reason
# core) made first, so the hub_data archive holds it (_backup_mail_provider;
# MANIFEST.json's mail_provider_archive names it).
BACKUP_FILE_VOLUMES="$BACKUP_FILE_VOLUMES mail_acme:$CT_UID_DOMAINS:$CT_UID_DOMAINS mail_tls:$CT_UID_DOMAINS:$CT_GID_MAIL_PROVIDER"
# restic: fixed host + path, so snapshots of every run form one series.
BACKUP_RESTIC_HOST="portcullis"
BACKUP_SNAPSHOT_PATH="/portcullis-backup"
# Provider credentials passed to restic (by name, never on argv). For each,
# BACKUP_<NAME> wins over <NAME> — e.g. BACKUP_AWS_ACCESS_KEY_ID when the
# AWS_* variables already hold Route53 credentials for ACME.
RESTIC_PROVIDER_VARS="AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_DEFAULT_REGION
  B2_ACCOUNT_ID B2_ACCOUNT_KEY AZURE_ACCOUNT_NAME AZURE_ACCOUNT_KEY AZURE_ACCOUNT_SAS AZURE_ENDPOINT_SUFFIX
  GOOGLE_PROJECT_ID RESTIC_REST_USERNAME RESTIC_REST_PASSWORD RESTIC_COMPRESSION"
# shellcheck disable=SC2034  # read by callers (upgrade)
BACKUP_LAST_DIR=""
# The Hub's instance backups: left out of the core backup unless
# --with-app-backups; --offsite uploads them as their own snapshot.
BACKUP_WITH_APP_BACKUPS="${BACKUP_WITH_APP_BACKUPS:-false}"
BACKUP_APP_TAG="portcullis-app-backups"
BACKUP_APP_STDIN_NAME="app-backups.tar"
# restore --from-offsite: the paired app-backups snapshot (_restore_app_pair).
RESTORE_APP_SNAPSHOT=""
RESTORE_APP_FAILED=false
RESTORE_APP_ERROR=""
RESTORE_APP_CORE=""
_BACKUP_CFG=""
_RESTIC_MOUNTS=()

# The python helpers mount a volume at BACKUP_PY_MOUNT, a path the
# pyhelper image does NOT have: Docker copies an image's mountpoint owner
# and mode onto an EMPTY named volume at every mount (group-gate's /data,
# 10003:10001 0750, turned an empty domains_data into group-gate's and
# locked the domains service (uid 10004) out of it when the helpers ran in
# that image: test server, 2026-11-13). Nothing at the path, nothing
# copied, on either runtime (pyhelper/Dockerfile has no /data, no /vol).
BACKUP_PY_MOUNT="/vol"

# Runs inside the (locally built) pyhelper image, as the volume owner:
# the volume (BACKUP_PY_MOUNT) → gzipped tar on stdout; SQLite files via the
# online backup API. BACKUP_SKIP_DIR (a top-level directory, hub_data's
# backups) is left out, all but BACKUP_KEEP (a file below it: this run's
# mail provider archive) and the directories leading to it.
read -r -d '' _BACKUP_PY_SNAPSHOT <<'PY' || true
import os, sqlite3, sys, tarfile, tempfile
SRC = "/vol"
def is_sqlite(p):
    try:
        with open(p, "rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False
skip = os.environ.get("BACKUP_SKIP_DIR", "")
skip_root = os.path.join(SRC, skip) if skip else None
keep = set()
if skip_root and os.environ.get("BACKUP_KEEP", ""):
    k = os.path.normpath(os.path.join(skip_root, os.environ["BACKUP_KEEP"]))
    if k.startswith(skip_root + os.sep):
        while k != skip_root:
            keep.add(k)
            k = os.path.dirname(k)
        keep.add(skip_root)
def left_out(p):
    return skip_root is not None and (p == skip_root or p.startswith(skip_root + os.sep)) and p not in keep
paths, dbs = [], {}
for root, dirs, files in os.walk(SRC):
    dirs.sort()
    if left_out(root):
        dirs[:] = []
        continue
    paths.append(root)
    # A link to a directory is listed in dirs and never walked: kept as
    # the link itself (mail_tls's current -> .gen-*, mail-cert's pair).
    for d in dirs:
        if os.path.islink(os.path.join(root, d)) and not left_out(os.path.join(root, d)):
            paths.append(os.path.join(root, d))
    for fn in sorted(files):
        if not left_out(os.path.join(root, fn)):
            paths.append(os.path.join(root, fn))
skip = set()
tmp = tempfile.mkdtemp(dir="/tmp")
for p in paths:
    if os.path.isfile(p) and not os.path.islink(p) and is_sqlite(p):
        out = os.path.join(tmp, str(len(dbs)))
        src, dst = sqlite3.connect(p), sqlite3.connect(out)
        with dst:
            src.backup(dst)
        ok = dst.execute("PRAGMA quick_check").fetchone()[0]
        src.close(); dst.close()
        if ok != "ok":
            sys.exit(f"{p}: copy failed quick_check: {ok}")
        dbs[p] = out
        skip.update(p + s for s in ("-wal", "-shm", "-journal"))
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|gz") as tf:
    for p in paths:
        if p in skip:
            continue
        arc = "." if p == SRC else "./" + os.path.relpath(p, SRC)
        if p in dbs:
            ti = tf.gettarinfo(p, arcname=arc)
            ti.size = os.path.getsize(dbs[p])
            with open(dbs[p], "rb") as f:
                tf.addfile(ti, f)
        else:
            tf.add(p, arcname=arc, recursive=False)
print(f"{len(paths)} entries, {len(dbs)} sqlite database(s)", file=sys.stderr)
PY

# Runs inside the pyhelper image as the Hub, the volume read-only: the
# Hub's instance backups (APP_SRC) → an UNCOMPRESSED tar on stdout, members
# sorted and relative to APP_SRC (no "." member: a restore never changes the
# target directory itself), so restic's chunks of an unchanged archive repeat
# from run to run. Only directories and regular files: the Hub's in-flight
# work (.staging / .staging-* directories, *.partial files: Hub
# internal/hub/backup.go; a restore's own *.portcullis-restore temp
# files) and links are left out, and a path that vanishes
# while the stream runs (an archive the Hub deletes) is skipped, never a
# failure. A missing APP_SRC is an empty tar.
read -r -d '' _BACKUP_PY_APP_TAR <<'PY' || true
import os, stat, sys, tarfile
SRC = os.environ["APP_SRC"]
def inflight(name):
    return name == ".staging" or name.startswith(".staging-") or name.endswith((".partial", ".portcullis-restore"))
paths, left = [], 0
if os.path.isdir(SRC) and not os.path.islink(SRC):
    for root, dirs, files in os.walk(SRC):
        keep = []
        for d in sorted(dirs):
            if inflight(d) or os.path.islink(os.path.join(root, d)):
                left += 1
            else:
                keep.append(d)
        dirs[:] = keep
        if root != SRC:
            paths.append(root)
        for fn in sorted(files):
            p = os.path.join(root, fn)
            if inflight(fn) or os.path.islink(p):
                left += 1
            else:
                paths.append(p)
n = 0
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|", format=tarfile.PAX_FORMAT) as tf:
    for p in paths:
        try:
            m = os.lstat(p).st_mode
            if not (stat.S_ISDIR(m) or stat.S_ISREG(m)):
                left += 1
                continue
            tf.add(p, arcname="./" + os.path.relpath(p, SRC), recursive=False)
            n += 1
        except FileNotFoundError:
            left += 1
print(f"{n} entries ({left} in flight, links or gone: left out)", file=sys.stderr)
PY

# Runs inside the pyhelper image as the Hub: a tar of instance backups on
# stdin (APP_GZ=1: gzipped) added to APP_DST — only the members under
# APP_PREFIX when set (hub_data's "backups"), the prefix dropped. Restore
# only ADDS: a name already there is kept untouched (the Hub names them
# <instance>/<UTC>.tar: the same name is the same backup), nothing is
# deleted or overwritten. Never through a link: APP_DST itself a link or a
# file is replaced by a directory (as hub_data's restore does); a member
# whose path crosses a link or a non-directory is refused (named on
# stderr); only directories (made 0700) and regular files (0600, whatever
# the archive says) are written, each through a temp name of its own
# (.<name>.<random>.portcullis-restore, removed on any error; the Hub's
# <name>.partial is never touched) and a hard link (no replace even under
# a race; a link that fails otherwise refuses the member).
# APP_DRY=1 writes nothing and prints the bytes it would add. Any refused
# member: exit 3, after every other member was added.
read -r -d '' _BACKUP_PY_APP_UNTAR <<'PY' || true
import os, secrets, shutil, stat, sys, tarfile
DST = os.environ["APP_DST"]
PFX = os.environ.get("APP_PREFIX", "").strip("/")
DRY = os.environ.get("APP_DRY") == "1"
if not DRY:
    try:
        if not stat.S_ISDIR(os.lstat(DST).st_mode):
            os.unlink(DST)
    except FileNotFoundError:
        pass
    if not os.path.lexists(DST):
        os.mkdir(DST, 0o700)
def parent_of(parts):
    p = DST
    for c in parts:
        p = os.path.join(p, c)
        try:
            if not stat.S_ISDIR(os.lstat(p).st_mode):
                return None
        except FileNotFoundError:
            if not DRY:
                os.mkdir(p, 0o700)
    return p
added = kept = refused = need = 0
mode = "r|gz" if os.environ.get("APP_GZ") == "1" else "r|"
with tarfile.open(fileobj=sys.stdin.buffer, mode=mode) as tf:
    for m in tf:
        parts = [c for c in m.name.split("/") if c not in ("", ".")]
        if PFX:
            if not parts or parts[0] != PFX:
                continue
            parts = parts[1:]
        if not parts:
            continue
        rel = "/".join(parts)
        if ".." in parts or not (m.isdir() or m.isreg()):
            refused += 1
            print(f"refused (not a plain file or directory): {rel}", file=sys.stderr)
            continue
        if any(c == ".staging" or c.startswith(".staging-") for c in parts) or parts[-1].endswith((".partial", ".portcullis-restore")):
            continue
        parent = parent_of(parts if m.isdir() else parts[:-1])
        if parent is None:
            refused += 1
            print(f"refused (a link or a file on its path): {rel}", file=sys.stderr)
            continue
        if m.isdir():
            continue
        target = os.path.join(parent, parts[-1])
        if os.path.lexists(target):
            kept += 1
            continue
        if DRY:
            need += m.size
            continue
        # Our own temp name (never the Hub's <name>.partial, never one that
        # is there already), always removed; the file 0600 whatever the
        # archive says.
        tmp = os.path.join(parent, f".{parts[-1]}.{secrets.token_hex(6)}.portcullis-restore")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as out:
                os.fchmod(out.fileno(), 0o600)
                shutil.copyfileobj(tf.extractfile(m), out)
            os.utime(tmp, (m.mtime, m.mtime), follow_symlinks=False)
            try:
                os.link(tmp, target)
                added += 1
            except FileExistsError:
                kept += 1
            except OSError as e:
                refused += 1
                print(f"refused (could not be linked into place: {e.strerror}): {rel}", file=sys.stderr)
        finally:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
if DRY:
    print(need)
print(f"{added} added, {kept} kept (already there), {refused} refused", file=sys.stderr)
sys.exit(3 if refused else 0)
PY

# Runs inside the python image: lldap_data.tar.gz on stdin → the user
# database must open, pass integrity_check and contain users and groups.
read -r -d '' _BACKUP_PY_CHECK_LLDAP <<'PY' || true
import os, sqlite3, sys, tarfile
db, names = None, set()
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|gz") as tf:
    for m in tf:
        name = os.path.normpath(m.name)
        names.add(name)
        if name == "users.db" and m.isfile():
            db = "/tmp/users.db"
            with open(db, "wb") as out:
                out.write(tf.extractfile(m).read())
if db is None:
    sys.exit("users.db not in the archive")
c = sqlite3.connect(db)
ok = c.execute("PRAGMA integrity_check").fetchone()[0]
if ok != "ok":
    sys.exit(f"users.db integrity_check: {ok}")
users = c.execute("SELECT count(*) FROM users").fetchone()[0]
groups = c.execute("SELECT count(*) FROM groups").fetchone()[0]
if users < 1:
    sys.exit("users.db has no users")
print(f"users.db ok: {users} user(s), {groups} group(s)"
      + (" (WARNING: lldap_config.toml in the archive, LLDAP's key seed belongs in secrets/lldap/key-seed only)" if "lldap_config.toml" in names else ""))
PY

# Runs inside the python image with lldap_data mounted at BACKUP_PY_MOUNT (read-only):
# prints the number of LLDAP users other than admin and the Hub's service
# account, or "missing" when there is no readable user database.
read -r -d '' _BACKUP_PY_COUNT_LLDAP <<'PY' || true
import sqlite3, sys
try:
    c = sqlite3.connect("file:/vol/users.db?mode=ro&immutable=1", uri=True)
    n = c.execute("SELECT count(*) FROM users WHERE user_id NOT IN ('admin', 'portcullis-hub')").fetchone()[0]
except Exception as e:
    print("missing")
    sys.exit(0)
print(n)
PY

# ── helpers ────────────────────────────────────────────────

_backup_load_cfg() {
  _rt_docker_only
  # Every profile: a volume only a one-shot of another profile mounts
  # (mail_acme: mail-cert, tools) is in the config only then. Volumes are
  # archived only when they exist.
  [ -n "$_BACKUP_CFG" ] || _BACKUP_CFG="$(dc --profile '*' config --format json 2>/dev/null)" \
    || fail "docker compose config failed (is .env complete?)"
  [ -n "$_BACKUP_CFG" ] || fail "docker compose config returned nothing"
}
_volume_name() { printf '%s' "$_BACKUP_CFG" | jq -r --arg v "$1" '.volumes[$v].name // empty'; }

# _restore_drop_crl_state — group-gate's CRL order state (crl-order.json,
# its GATE_CRL_STATE_FILE) deleted from group_gate_data, after the volumes
# are restored: the restored Vault numbers its CRLs from the snapshot
# again, lower than the kept order, which would refuse them as rolled back
# (only a deny: certificates stop counting). A restore starts it fresh.
# Only "no such volume" is nothing to drop; any other failure warns with
# the file, the volume and the manual removal, and returns 1. The helper
# runs as group-gate (10003:10001, the volume root's owner), no capability.
_RESTORE_CRL_STATE_WARN="group-gate's CRL order state was not deleted everywhere (above): until it is, group-gate may refuse the restored Vault's revocation lists (\"older CRL number\" in its log) and certificates may not count"
_restore_drop_crl_state() {
  local full err ctr hint
  _rt_docker_only
  full="$(_volume_name group_gate_data)"
  [ -n "$full" ] || return 0
  ctr="$(_project_name)-group-gate-1"
  # The manual removal: the same helper on the volume (the gate's scratch
  # image has no rm, so nothing is exec'd into it), then the gate restarted.
  hint="docker run --rm --network none --user $CT_UID_GROUP_GATE:$CT_UID_HUB --cap-drop ALL -v $full:/data $PORTCULLIS_HELPER_IMAGE rm -f /data/crl-order.json /data/crl-order.json.tmp && docker restart $ctr"
  if ! err="$(docker volume inspect "$full" 2>&1 >/dev/null)"; then
    case "$err" in *[Nn]"o such volume"*) return 0 ;; esac
    warn "cannot check the volume $full ($err): /data/crl-order.json there was not deleted. Once Docker answers: $hint"
    return 1
  fi
  ct_run --rm --network none --user "$CT_UID_GROUP_GATE:$CT_UID_HUB" --cap-drop ALL -v "$full:/data" "$PORTCULLIS_HELPER_IMAGE" \
    rm -f /data/crl-order.json /data/crl-order.json.tmp && return 0
  warn "could not delete /data/crl-order.json in the volume $full. Delete it by hand: $hint"
  return 1
}
_svc_image() { printf '%s' "$_BACKUP_CFG" | jq -r --arg s "$1" '.services[$s].image // empty'; }
# _py_image — the pyhelper image (python3 for the SQLite helpers; compose
# service pyhelper, profile tools), built first if this host does not have
# it yet (e.g. verify before the first `up`).
_py_image() {
  local img
  _rt_docker_only
  img="$(_svc_image pyhelper)"
  [ -n "$img" ] || fail "pyhelper has no image name in the compose config"
  docker image inspect "$img" >/dev/null 2>&1 || runtime_build_service pyhelper >&2 \
    || fail "cannot build the pyhelper image ($img)"
  printf '%s' "$img"
}
_project_name() { printf '%s' "$_BACKUP_CFG" | jq -r '.name // "portcullis"'; }

# _sha256_c <listfile> — verify "<hash>  <path>" lines (cwd-relative).
_sha256_c() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum --quiet -c "$1"; else shasum -a 256 --quiet -c "$1"; fi
}
_sha256_files() {
  if command -v sha256sum >/dev/null 2>&1; then xargs -0 sha256sum; else xargs -0 shasum -a 256; fi
}

# _backup_manifest <dir> — MANIFEST.json with the sha256 of every file.
_backup_manifest() {
  local dir="$1" files
  files="$(cd "$dir" && find . -type f ! -name MANIFEST.json -print0 | LC_ALL=C sort -z | _sha256_files \
    | jq -Rn '[inputs | capture("^(?<h>[0-9a-f]{64}) [ *](?<p>.*)$") | {key: (.p | ltrimstr("./")), value: .h}] | from_entries')" \
    || fail "could not checksum $dir"
  local rt
  rt="$(runtime_name)" || exit 1
  jq -n --argjson format "$BACKUP_FORMAT" --arg created "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg version "$(portcullis_version)" --arg domain "${PORTCULLIS_DOMAIN:-}" \
    --arg hub "$(_svc_image hub)" --arg kc "$(_svc_image keycloak)" --argjson files "$files" \
    --arg rt "$rt" --arg rtv "$(runtime_version)" --arg mpa "${BACKUP_MAIL_ARCHIVE:-}" \
    --arg name "$(basename "${dir%.partial}")" --argjson apps "$([ "$BACKUP_WITH_APP_BACKUPS" = true ] && echo true || echo false)" \
    '{format: $format, created: $created, name: $name, portcullis_version: $version, domain: $domain,
      hub_image: $hub, keycloak_image: $kc, app_backups: $apps,
      runtime: {name: $rt, version: (if $rtv == "" then null else $rtv end)}, files: $files}
     + (if $mpa == "" then {} else {mail_provider_archive: $mpa} end)' > "$dir/MANIFEST.json"
}

# _backup_check_manifest <dir> — every file listed has its checksum.
_backup_check_manifest() {
  local dir="$1" list rc=0
  list="$(mktemp)"
  jq -r '.files | to_entries[] | "\(.value)  \(.key)"' "$dir/MANIFEST.json" > "$list" || { rm -f "$list"; return 1; }
  (cd "$dir" && _sha256_c "$list") || rc=$?
  rm -f "$list"
  return "$rc"
}

# _backup_check_layout <dir> — the pieces a restore cannot do without.
_backup_check_layout() {
  local dir="$1" f
  [ -f "$dir/MANIFEST.json" ] || fail "$dir has no MANIFEST.json — not a Portcullis backup."
  [ "$(jq -r .format "$dir/MANIFEST.json" 2>/dev/null)" = "$BACKUP_FORMAT" ] \
    || fail "$dir: unsupported backup format (want $BACKUP_FORMAT)."
  # secrets/lldap/key-seed and LLDAP's data: its stored passwords are bound
  # to the seed (a users.db without its seed refuses to start). Backups
  # made before the seed existed are refused (no back-compat). LLDAP's data
  # is lldap_data.tar.gz (Docker / Podman: SQLite) or lldap.dump (Kubernetes:
  # its Postgres database); Docker / Podman restore only the first (there is
  # no Postgres → SQLite conversion), Kubernetes both (lldap_convert.sh).
  for f in .env vault.snap postgres.dump secrets/vault-init.json secrets/vault-unseal/unseal-key secrets/lldap/key-seed; do
    [ -s "$dir/$f" ] || fail "$dir lacks $f — incomplete backup."
  done
  if [ ! -s "$dir/lldap_data.tar.gz" ]; then
    [ -s "$dir/lldap.dump" ] || fail "$dir lacks lldap_data.tar.gz — incomplete backup."
    _rt_is_kube || fail "$dir holds LLDAP as lldap.dump (a Kubernetes backup): Docker / Podman restore LLDAP only from lldap_data.tar.gz — restore it on Kubernetes."
  fi
  # The seed and the users.db it protects travel together: a restore never
  # pairs this host's users.db with the backup's seed, or a seed LLDAP
  # can't use (users.sh lldap_key_seed_problem).
  local p
  p="$(lldap_key_seed_problem "$dir/secrets/lldap/key-seed")"
  [ -z "$p" ] || fail "$dir: in the backup, $p — refusing to restore it."
  jq -e '.root_token and (.unseal_keys_b64 | length == 1)' "$dir/secrets/vault-init.json" >/dev/null 2>&1 \
    || fail "$dir/secrets/vault-init.json has no root token / unseal key."
}

# _backup_vault_snapshot <out> — the raft snapshot (root token, API) into
# <out>, checked. On Kubernetes from the raft leader (plan Task 25, ha.sh
# _kube_vault_snapshot: the voter that says it leads, with retries); else
# from VAULT_ADDR.
_backup_vault_snapshot() {
  local out="$1" code
  if _rt_is_kube; then _kube_vault_snapshot "$out"; return; fi
  code="$(_backup_vault_fetch "${VAULT_ADDR:-http://127.0.0.1:8200}" "$out")"
  [ "$code" = 200 ] || fail "Vault raft snapshot failed (HTTP ${code:-none})"
  _backup_vault_check "$out"
}

# _backup_vault_fetch <vault address> <out> — GET the snapshot; prints the
# HTTP status (the token on a header from a file descriptor, never argv).
_backup_vault_fetch() {
  curl -s --max-time 300 -o "$2" -w '%{http_code}' \
    -H @<(printf 'X-Vault-Token: %s\n' "$VAULT_TOKEN") \
    "$1/v1/sys/storage/raft/snapshot" || true
}

# _backup_vault_check <file> — a raft snapshot (gzip tar with meta.json and
# state.bin), else fail.
_backup_vault_check() {
  local out="$1"
  # List into a variable first: `tar -t | grep -q` under pipefail fails
  # whenever grep exits on the first entry (meta.json) and tar, still
  # listing state.bin / SHA256SUMS, dies of SIGPIPE.
  local list=""
  if ! gzip -t "$out" 2>/dev/null || ! list="$(tar -tzf "$out" 2>/dev/null)" \
     || ! grep -qxE '(\./)?meta\.json' <<< "$list" || ! grep -qxE '(\./)?state\.bin' <<< "$list"; then
    echo "  snapshot: $(wc -c < "$out") bytes, $(file -b "$out" 2>/dev/null || echo '?'), entries: $(tr '\n' ' ' <<< "$list")" >&2
    fail "Vault returned something that is not a raft snapshot"
  fi
}

_backup_pg_dump() {
  local out="$1"
  rt_exec postgres -- pg_dump -U keycloak -d keycloak -Fc > "$out" || fail "pg_dump failed"
  [ "$(head -c 5 "$out")" = PGDMP ] || fail "pg_dump output is not a custom-format dump"
}

# _backup_volume_files <volume> <uid> <gid> [<skip dir> [<keep>]] — tar.gz
# of the volume on stdout (<skip dir> / <keep>: _BACKUP_PY_SNAPSHOT's
# BACKUP_SKIP_DIR / BACKUP_KEEP).
_backup_volume_files() {
  local img
  _rt_docker_only
  img="$(_py_image)" || return 1
  docker run --rm --network none --user "$2:$3" --cap-drop ALL --security-opt no-new-privileges:true \
    --read-only --tmpfs /tmp -e PYTHONDONTWRITEBYTECODE=1 -e "BACKUP_SKIP_DIR=${4:-}" -e "BACKUP_KEEP=${5:-}" -v "$1:$BACKUP_PY_MOUNT" \
    "$img" python3 -c "$_BACKUP_PY_SNAPSHOT"
}

# _backup_skip_args <volume key> — hub_data's left-out tree and this run's
# mail archive (_backup_volume_files' last two arguments), else nothing.
_backup_skip_args() {
  [ "$1" = hub_data ] && [ "$BACKUP_WITH_APP_BACKUPS" != true ] || return 0
  printf '%s\n%s\n' backups "${BACKUP_MAIL_ARCHIVE:-}"
}

# _backup_app_note — the one line saying the app backups were left out.
_backup_app_note() {
  [ "$BACKUP_WITH_APP_BACKUPS" != true ] || return 0
  info "App backups (the Hub's instance backups) are left out of this backup: --with-app-backups includes them; --offsite uploads them as their own snapshot."
}

# _backup_app_stream — the Hub's instance backups as one uncompressed tar on
# stdout (_BACKUP_PY_APP_TAR), read from the volume by a read-only helper as
# the Hub: hub_data's backups/ (Docker / Podman) or the hub-backups volume
# (Kubernetes, ha.sh _kube_app_backups_stream). Never extracted on the host.
_backup_app_stream() { if _rt_is_kube; then _kube_app_backups_stream; else _backup_app_stream_docker; fi; }
_backup_app_stream_docker() {
  local full img
  _rt_docker_only
  full="$(_volume_name hub_data)"
  if [ -z "$full" ] || ! docker volume inspect "$full" >/dev/null 2>&1; then tar -cf - -T /dev/null; return; fi
  img="$(_py_image)" || return 1
  docker run --rm --network none --user "$CT_UID_HUB:$CT_UID_HUB" --cap-drop ALL --security-opt no-new-privileges:true \
    --read-only --tmpfs /tmp -e PYTHONDONTWRITEBYTECODE=1 -e "APP_SRC=$BACKUP_PY_MOUNT/backups" -v "$full:$BACKUP_PY_MOUNT:ro" \
    "$img" python3 -c "$_BACKUP_PY_APP_TAR"
}

# _backup_dirs — names of the timestamped backups in BACKUP_ROOT, oldest first.
_backup_dirs() {
  local d
  for d in "$BACKUP_ROOT"/[0-9]*-[0-9]*; do
    d="${d##*/}"
    [[ "$d" =~ ^[0-9]{8}-[0-9]{6}$ ]] && [ -d "$BACKUP_ROOT/$d" ] && printf '%s\n' "$d"
  done
  return 0
}

_backup_size_bytes() { echo $(( $(du -sk "$1" | cut -f1) * 1024 )); }

# _backup_metrics <kind> <duration> <size> — textfile metrics (monitoring).
_backup_metrics() {
  metrics_textfile_write "backup_$1" <<EOF
# HELP portcullis_backup_last_success_timestamp_seconds Unix time of the last successful backup.
# TYPE portcullis_backup_last_success_timestamp_seconds gauge
portcullis_backup_last_success_timestamp_seconds{kind="$1"} $(date +%s)
# HELP portcullis_backup_duration_seconds Duration of the last successful backup.
# TYPE portcullis_backup_duration_seconds gauge
portcullis_backup_duration_seconds{kind="$1"} $2
# HELP portcullis_backup_size_bytes Size of the last successful local backup.
# TYPE portcullis_backup_size_bytes gauge
portcullis_backup_size_bytes{kind="$1"} $3
# HELP portcullis_backup_app_backups_included 1 if the last successful backup of this kind holds the Hub's instance backups (offsite: always, as their own snapshot; local: only with --with-app-backups).
# TYPE portcullis_backup_app_backups_included gauge
portcullis_backup_app_backups_included{kind="$1"} $([ "$1" = offsite ] || [ "$BACKUP_WITH_APP_BACKUPS" = true ] && echo 1 || echo 0)
EOF
  # Every recorded run also refreshes backup_config.prom (the Hub's
  # Backups tab): upgrade's and restore's backups too, not only
  # `portcullis backup`. A failure there never fails the backup.
  backup_config_metrics || true
}

# _backup_timer_next — the next run of portcullis-backup.timer as Unix
# seconds (the operator's user manager under rootless Podman, else the
# system's), nothing when there is none: no systemctl, the timer not
# installed or not active, or a time systemctl can't give.
_backup_timer_next() {
  local v user=""
  command -v systemctl >/dev/null 2>&1 || return 0
  if _rt_is_podman; then user=--user; fi
  v="$(systemctl ${user:+"$user"} show --timestamp=unix -P NextElapseUSecRealtime portcullis-backup.timer 2>/dev/null)" || return 0
  case "$v" in
    @[0-9]*) v="${v#@}"; [[ "$v" =~ ^[0-9]+$ ]] && printf '%s' "$v" ;;
  esac
  return 0
}

# backup_config_metrics — monitoring/textfile/backup_config.prom: when it
# was written, whether offsite (restic) is configured and the backup
# timer's next run (absent: none). The Hub's Backups tab reads it from
# /project (contract §11.5 "Core backups"); written by status --textfile
# (after every scheduled backup) and by every backup. Never a repository
# name, a URL or a credential.
backup_config_metrics() {
  local on=0 next
  [ -z "${BACKUP_REPOSITORY:-}${PORTCULLIS_BACKUP_S3_URL:-}" ] || on=1
  next="$(_backup_timer_next)"
  {
    cat <<EOF
# HELP portcullis_backup_config_timestamp_seconds Unix time portcullis last wrote the backup configuration metrics.
# TYPE portcullis_backup_config_timestamp_seconds gauge
portcullis_backup_config_timestamp_seconds $(date +%s)
# HELP portcullis_backup_offsite_configured 1 if backup --offsite has a restic repository (BACKUP_REPOSITORY, or the Kubernetes backup destination).
# TYPE portcullis_backup_offsite_configured gauge
portcullis_backup_offsite_configured $on
# HELP portcullis_backup_timer_next_run_timestamp_seconds Next run of portcullis-backup.timer (absent: no timer scheduled).
# TYPE portcullis_backup_timer_next_run_timestamp_seconds gauge
EOF
    [ -z "$next" ] || printf 'portcullis_backup_timer_next_run_timestamp_seconds %s\n' "$next"
  } | metrics_textfile_write backup_config
}

# _backup_prune_local — keep the newest BACKUP_KEEP_LOCAL (default 7)
# timestamped backups; pre-restore-* and offsite-* dirs are left alone.
_backup_prune_local() {
  local keep="${BACKUP_KEEP_LOCAL:-7}" d n=0
  [[ "$keep" =~ ^[0-9]+$ ]] || { warn "BACKUP_KEEP_LOCAL=$keep is not a number — not pruning"; return 0; }
  [ "$keep" -gt 0 ] || return 0
  while IFS= read -r d; do
    n=$((n + 1))
    [ "$n" -le "$keep" ] && continue
    rm -rf "${BACKUP_ROOT:?}/$d" && echo "  removed old backup $d"
  done < <(_backup_dirs | sort -r)
}

# ── backup ─────────────────────────────────────────────────

# backup_create — a consistent, online backup (docker / podman: compose
# volumes and helper containers; kubernetes: scripts/lib/kube.sh).
backup_create() { if _rt_is_kube; then _backup_create_kube; else _backup_create_docker; fi; }

_backup_create_docker() {
  local dir work started="" svc t0 old_umask spec key uid gid full f
  _rt_docker_only
  require_cmd docker jq curl gzip tar
  t0="$(date +%s)"
  _backup_load_cfg
  dir="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)"
  work="$dir.partial"
  [ ! -e "$dir" ] && [ ! -e "$work" ] || fail "$dir already exists"

  # The dumps talk to the running Vault and Postgres; start them if needed
  # (and stop them again afterwards).
  for svc in postgres vault; do
    rt_running "$svc" || started="$started $svc"
  done
  if [ -n "$started" ]; then
    info "Starting$started for the backup..."
    # shellcheck disable=SC2086,SC2046  # $(runtime_no_build): nothing or --no-build
    dc up -d $(runtime_no_build) --no-deps $started
  fi
  wait_healthy 120 postgres
  vault_wait_active 90 || fail "Vault is not active — ./portcullis vault unseal"
  vault_admin_env >/dev/null || fail "no Vault admin token (secrets/vault-init.json or VAULT_TOKEN)"

  info "Creating backup in $dir..."
  old_umask="$(umask)"
  umask 077
  mkdir -p "$work"
  chmod 700 "$BACKUP_ROOT" "$work"
  cp "$(env_file)" "$work/.env"
  [ ! -f "$PORTCULLIS_ROOT/keycloak/realm-export.json" ] || cp "$PORTCULLIS_ROOT/keycloak/realm-export.json" "$work/realm-export.json"
  [ ! -f "$PORTCULLIS_ROOT/docker-compose.override.yml" ] || cp -L "$PORTCULLIS_ROOT/docker-compose.override.yml" "$work/docker-compose.override.yml"
  [ ! -d "$PORTCULLIS_ROOT/config" ] || cp -a "$PORTCULLIS_ROOT/config" "$work/config"
  [ ! -d "$PORTCULLIS_ROOT/certs" ] || cp -a "$PORTCULLIS_ROOT/certs" "$work/certs"
  [ ! -d "$PORTCULLIS_ROOT/secrets" ] || cp -a "$PORTCULLIS_ROOT/secrets" "$work/secrets"
  # Host-specific (the last detected public addresses): never archived.
  _strip_host_files "$work/secrets"

  printf '  %-26s' "vault (raft snapshot)"; _backup_vault_snapshot "$work/vault.snap"; printf ' %sdone%s\n' "$C_GREEN" "$C_NC"
  printf '  %-26s' "postgres (pg_dump)"; _backup_pg_dump "$work/postgres.dump"; printf ' %sdone%s\n' "$C_GREEN" "$C_NC"
  # The mail provider's store (contract §19.11) before hub_data is archived.
  _backup_mail_provider
  for spec in $BACKUP_FILE_VOLUMES; do
    IFS=: read -r key uid gid <<< "$spec"
    full="$(_volume_name "$key")"
    [ -n "$full" ] && docker volume inspect "$full" >/dev/null 2>&1 || continue
    printf '  %-26s' "$key"
    local -a skip=()
    mapfile -t skip < <(_backup_skip_args "$key")
    _backup_volume_files "$full" "$uid" "$gid" ${skip[@]+"${skip[@]}"} > "$work/$key.tar.gz" 2>"$work/.err" \
      || { cat "$work/.err" >&2; fail "could not back up volume $key"; }
    printf ' %sdone%s %s\n' "$C_GREEN" "$C_NC" "$(cat "$work/.err")"
    rm -f "$work/.err"
  done
  for f in "$work"/*.tar.gz; do
    [ -f "$f" ] && { gzip -t "$f" || fail "$f is corrupt"; }
  done
  _backup_manifest "$work"
  mv "$work" "$dir"
  umask "$old_umask"

  if [ -n "$started" ]; then
    # shellcheck disable=SC2086
    rt_stop $started >/dev/null 2>&1 || true
  fi
  # shellcheck disable=SC2034
  BACKUP_LAST_DIR="$dir"
  _backup_metrics local $(( $(date +%s) - t0 )) "$(_backup_size_bytes "$dir")"
  _backup_prune_local
  ok "Backup saved to $dir"
  _backup_app_note
  warn "It contains secrets/ (Vault root token + unseal key): protect it like the keys themselves."
}

# _backup_mail_provider — with the slot open and a provider wired, an
# instance backup of it through the Hub (`hub mail backup`: reason core,
# the instance stopped for the copy and back in void mode while a void is
# owed or it is held), waited for; its archive (relative to the Hub's
# instance backups in hub_data) goes into MANIFEST.json. The slot closed or
# nothing wired: none. A failure fails the backup (it would miss the mail
# store).
_backup_mail_provider() {
  local info out a
  BACKUP_MAIL_ARCHIVE=""
  mail_slot_open || return 0
  info="$(_mail_hub_wait)"
  if [ "$(printf '%s' "$info" | jq -r '.wired == true')" != true ]; then
    printf '  %-26s %s\n' "mail provider" "none wired"
    return 0
  fi
  printf '  %-26s' "mail provider (instance)"
  _mail_hub_retrying backup || { [ -z "${MAIL_HUB_ERR:-}" ] || printf '%s\n' "$MAIL_HUB_ERR" >&2
    fail "the mail provider's instance backup failed (hub mail backup): no backup made"; }
  out="$MAIL_HUB_OUT"
  a="$(printf '%s' "$out" | jq -r '.archive // ""' 2>/dev/null)"
  [[ "$a" =~ $MAIL_ARCHIVE_RE ]] || fail "the Hub's mail backup answer names no archive"
  BACKUP_MAIL_ARCHIVE="$a"
  printf ' %sdone%s %s\n' "$C_GREEN" "$C_NC" "$a"
}

backup_list() {
  local d any=false
  for d in "$BACKUP_ROOT"/*/; do
    [ -f "$d/MANIFEST.json" ] || [ -f "$d/.env" ] || continue
    any=true
    printf '  %-28s %6s  %s\n' "$(basename "$d")" "$(du -sh "$d" 2>/dev/null | cut -f1)" \
      "$(jq -r '"\(.created // "?")  \(.portcullis_version // "")"' "$d/MANIFEST.json" 2>/dev/null || echo "(pre-restore copy)")"
  done
  [ "$any" = true ] || echo "No backups in $BACKUP_ROOT"
}

# ── restic (off-host) ──────────────────────────────────────

# _backup_cred <NAME> — BACKUP_<NAME> if set, else <NAME>.
_backup_cred() { local o="BACKUP_$1"; printf '%s' "${!o:-${!1:-}}"; }

_restic_require() {
  backup_dest_restic
  [ -n "${BACKUP_REPOSITORY:-}" ] || fail "BACKUP_REPOSITORY is not set in .env (see docs/backups.md)"
  [ -n "${BACKUP_PASSWORD:-}" ] || fail "BACKUP_PASSWORD is not set in .env (./portcullis init generates it)"
  case "$BACKUP_REPOSITORY" in
    sftp:*|rclone:*) fail "BACKUP_REPOSITORY: sftp:/rclone: need tools the restic container does not have — use rest:, s3:, b2:, azure:, gs: or a local path" ;;
  esac
}

# _restic <restic args...> — restic in its pinned image, as the operator
# (files stay operator-owned; rootless Podman: container root without any
# capability IS the operator, reading by owner and mode only), read-only
# root FS, no capabilities. Repo
# password and provider credentials are passed by NAME (-e VAR), in a
# subshell, so they never reach argv or this shell's later commands.
# Extra mounts: _RESTIC_MOUNTS=(-v src:dst ...).
_restic() { if _rt_is_kube; then _restic_host "$@"; else _restic_docker "$@"; fi; }

_restic_docker() {
  local repo="$BACKUP_REPOSITORY" path v user
  _rt_docker_only
  if _rt_is_podman; then user=0:0; else user="$(id -u):$(id -g)"; fi
  local -a args=(run --rm -i --user "$user" --cap-drop ALL --security-opt no-new-privileges:true
    --read-only --tmpfs /tmp -e HOME=/tmp -e RESTIC_CACHE_DIR=/cache -v "$BACKUP_ROOT/.restic-cache:/cache"
    -e RESTIC_REPOSITORY -e RESTIC_PASSWORD -e RESTIC_PROGRESS_FPS=0.2)
  # Rootless Podman: a CLI helper bind-mounting host paths runs unlabelled
  # (common.sh ct_run), never with z / Z on backups/.
  if _rt_is_podman; then args+=(--security-opt label=disable); fi
  (umask 077 && mkdir -p "$BACKUP_ROOT/.restic-cache")
  case "$repo" in
    /*|local:/*)
      path="${repo#local:}"
      (umask 077 && mkdir -p "$path") || fail "cannot create $path"
      args+=(-v "$path:$path" --network none) ;;
  esac
  for v in $RESTIC_PROVIDER_VARS; do
    [ -n "$(_backup_cred "$v")" ] && args+=(-e "$v")
  done
  [ "${#_RESTIC_MOUNTS[@]}" -eq 0 ] || args+=("${_RESTIC_MOUNTS[@]}")
  (
    for v in $RESTIC_PROVIDER_VARS; do
      val="$(_backup_cred "$v")"
      [ -z "$val" ] || export "$v=$val"
    done
    export RESTIC_REPOSITORY="$repo" RESTIC_PASSWORD="$BACKUP_PASSWORD"
    docker "${args[@]}" --entrypoint restic "$BACKUP_RESTIC_IMAGE" "$@"
  )
}

# _restic_ensure_repo — open the repository, creating it on first use.
_restic_ensure_repo() {
  local rc=0
  _restic cat config >/dev/null 2>&1 || rc=$?
  case "$rc" in
    0) ;;
    10) info "Initialising the restic repository $BACKUP_REPOSITORY..."
        _restic init >/dev/null || fail "restic init failed" ;;
    12) fail "wrong BACKUP_PASSWORD for $BACKUP_REPOSITORY" ;;
    *)  _restic cat config >/dev/null || true
        fail "cannot open the restic repository $BACKUP_REPOSITORY (restic exit $rc)" ;;
  esac
}

# backup_offsite <dir> — upload the Hub's instance backups as their own
# snapshot FIRST (_backup_offsite_apps), then the core backup, then the
# retention (_backup_offsite_retention). App half first: a core snapshot
# only exists with its pair, so `latest` and the retention never pick a core
# whose instance backups are missing; a failed core upload forgets this
# run's app snapshot by id.
backup_offsite() {
  local dir="$1" t0 name
  t0="$(date +%s)"
  _restic_require
  _restic_ensure_repo
  name="$(basename "$dir")"
  _backup_offsite_apps "$dir" "$name"
  info "Uploading $dir to $BACKUP_REPOSITORY (restic, encrypted)..."
  _RESTIC_MOUNTS=(-v "$dir:$BACKUP_SNAPSHOT_PATH:ro")
  if ! _restic backup --host "$BACKUP_RESTIC_HOST" --tag portcullis --tag "domain=${PORTCULLIS_DOMAIN:-}" --tag "backup=$name" \
      "$BACKUP_SNAPSHOT_PATH"; then
    _RESTIC_MOUNTS=()
    # restic may have saved a truncated core (exit 3: some files unreadable):
    # never left as `latest` without its pair, nor the pair without it.
    local left=""
    _restic_forget_tagged "$(_backup_core_tags "$name")" || left="the core snapshot (tags $(_backup_core_tags "$name"))"
    _restic_forget_tagged "$(_backup_app_tags "$name")" || left="${left:+$left and }the app-backups snapshot (tags $(_backup_app_tags "$name"))"
    [ -z "$left" ] || fail "restic backup failed, and $left of this run could not be forgotten: run restic forget on their ids by hand (restic snapshots --tag <tags> lists them) before the next restore, or a core without its pair may be picked as latest"
    fail "restic backup failed (this run's snapshots were forgotten: nothing of $name is in the repository)"
  fi
  _RESTIC_MOUNTS=()
  _backup_offsite_retention
  _backup_metrics offsite $(( $(date +%s) - t0 )) "$(_backup_size_bytes "$dir")"
  # The Hub's backup_stale (contract §14.5): the last core backup that
  # reached the destination (Kubernetes; a failure to record only warns).
  if _rt_is_kube && [ -n "${PORTCULLIS_BACKUP_S3_URL:-}" ]; then kube_backup_status_record || warn "could not record the backup's time for the Hub (ConfigMap portcullis-backup-status)"; fi
  ok "Off-host backup done ($BACKUP_REPOSITORY)."
}

# _backup_app_tags <name> — the app-backups snapshot's tag set (AND),
# what pairs it with its core snapshot: the series tag, backup=<name> and
# domain=<domain> (both also on the core snapshot).
_backup_app_tags() { printf '%s' "$BACKUP_APP_TAG,backup=$1,domain=${2-${PORTCULLIS_DOMAIN:-}}"; }
# _backup_core_tags <name> — the core snapshot's tag set (AND), the same pair keys.
_backup_core_tags() { printf '%s' "portcullis,backup=$1,domain=${2-${PORTCULLIS_DOMAIN:-}}"; }

# _restic_ids <tag set> — the ids of this host's snapshots carrying every
# tag of the set, one per line (1 when restic fails).
_restic_ids() {
  local out
  out="$(_restic snapshots --json --host "$BACKUP_RESTIC_HOST" --tag "$1")" || return 1
  printf '%s' "$out" | jq -r '.[]?.id' 2>/dev/null || return 1
}

# _restic_forget_tagged <tag set> — forgets every snapshot of the set BY
# ID (restic's forget with tags but no policy removes nothing) and checks
# none is left; 1 when any is.
_restic_forget_tagged() {
  local -a ids=()
  mapfile -t ids < <(_restic_ids "$1" || echo "?")
  [ "${#ids[@]}" -gt 0 ] || return 0
  [ "${ids[*]}" != "?" ] || return 1
  _restic forget "${ids[@]}" >/dev/null || return 1
  mapfile -t ids < <(_restic_ids "$1" || echo "?")
  [ "${#ids[@]}" -eq 0 ]
}

# _backup_offsite_apps <dir> <name> — the Hub's instance backups as their
# own snapshot (tags portcullis-app-backups, backup=<name>, domain=<domain>;
# the stdin file app-backups.tar), streamed from the volume
# (_backup_app_stream). restic saves whatever it read, even when the stream
# failed: a failure forgets this run's app snapshot by id, then fails
# --offsite before the core goes up (never reported as done with the app
# backups missing). A backup made with --with-app-backups already holds
# them: no second copy.
_backup_offsite_apps() {
  local dir="$1" name="$2"
  if [ "$(jq -r '.app_backups' "$dir/MANIFEST.json" 2>/dev/null)" != false ]; then
    info "The app backups are inside this backup (--with-app-backups): no separate snapshot."
    return 0
  fi
  info "Uploading the app backups (the Hub's instance backups) as their own snapshot (tag $BACKUP_APP_TAG, backup=$name)..."
  if ! _backup_app_stream | _restic backup --stdin --stdin-filename "$BACKUP_APP_STDIN_NAME" \
      --host "$BACKUP_RESTIC_HOST" --tag "$BACKUP_APP_TAG" --tag "domain=${PORTCULLIS_DOMAIN:-}" --tag "backup=$name"; then
    _restic_forget_tagged "$(_backup_app_tags "$name")" \
      || fail "the app backups' upload failed and its partial snapshot could not be forgotten: run restic forget on the snapshots tagged $(_backup_app_tags "$name") by hand, then ./portcullis backup --offsite again. The core backup of $name was NOT uploaded"
    fail "the app backups' upload failed (its partial snapshot forgotten): nothing of $name was uploaded, this off-host backup is INCOMPLETE. Fix the cause and run ./portcullis backup --offsite again"
  fi
}

# _backup_offsite_retention — the core series (tag portcullis) by the
# policy, grouped by host only (Kubernetes' core snapshots each have their
# own path: grouped by path, nothing would ever be pruned); then every
# app-backups snapshot whose core (same backup= and domain= tags) is gone,
# forgotten by id; then one prune. So the two series never disagree.
_backup_offsite_retention() {
  local d="${BACKUP_KEEP_DAILY:-7}" w="${BACKUP_KEEP_WEEKLY:-4}" m="${BACKUP_KEEP_MONTHLY:-6}" cores apps g
  local -a gone=()
  info "Retention: $d daily, $w weekly, $m monthly..."
  _restic forget --host "$BACKUP_RESTIC_HOST" --tag portcullis --group-by host \
    --keep-daily "$d" --keep-weekly "$w" --keep-monthly "$m" >/dev/null \
    || { warn "restic forget failed (the new snapshots are safe)"; return 0; }
  if cores="$(_restic snapshots --json --host "$BACKUP_RESTIC_HOST" --tag portcullis)" \
      && apps="$(_restic snapshots --json --host "$BACKUP_RESTIC_HOST" --tag "$BACKUP_APP_TAG")" \
      && g="$(jq -rn --slurpfile c <(printf '%s' "$cores") --slurpfile a <(printf '%s' "$apps") '
           def key: [.tags[]? | select(startswith("backup=") or startswith("domain="))] | sort;
           [$c[0][] | key] as $kept | $a[0][] | key as $k | select(any($kept[]; . == $k) | not) | .id')"; then
    [ -z "$g" ] || mapfile -t gone <<< "$g"
    if [ "${#gone[@]}" -gt 0 ]; then
      _restic forget "${gone[@]}" >/dev/null || warn "could not forget ${#gone[@]} app-backups snapshot(s) whose core snapshot is gone"
    fi
  else
    warn "could not list the snapshots: the app-backups snapshots of forgotten core snapshots stay until the next run"
  fi
  _restic prune >/dev/null || warn "restic prune failed (the new snapshots are safe)"
}

# _restic_core_snapshot <id|latest> — "<id> <name> <domain>" of a core
# snapshot (tag portcullis; name and domain from its backup= / domain=
# tags, "-" when missing). 1: restic failed or no such snapshot.
_restic_core_snapshot() {
  local out
  local -a filter=()
  # restic ignores --host / --tag with an explicit id: the tag is checked below.
  [ "$1" != latest ] || filter=(--host "$BACKUP_RESTIC_HOST" --tag portcullis)
  out="$(_restic snapshots --json ${filter[@]+"${filter[@]}"} "$1")" || return 1
  printf '%s' "$out" | jq -er '[.[] | select((.tags // []) | index("portcullis"))] | sort_by(.time) | last | select(. != null)
    | def t($p): ([.tags[]? | select(startswith($p)) | ltrimstr($p)] | first // "-") | if . == "" then "-" else . end;
      "\(.id) \(t("backup=")) \(t("domain="))"' 2>/dev/null
}

# _restic_app_snapshot <name> <domain> — the id of the newest app-backups
# snapshot paired with that core (tags backup=<name>, domain=<domain>).
# 1: none in the repository; 2: restic failed (not the same thing: the
# caller says which).
_restic_app_snapshot() {
  local out id
  out="$(_restic snapshots --json --host "$BACKUP_RESTIC_HOST" --tag "$(_backup_app_tags "$1" "$2")")" || return 2
  id="$(printf '%s' "$out" | jq -r 'sort_by(.time) | last | .id // empty' 2>/dev/null)" || return 2
  [ -n "$id" ] || return 1
  printf '%s' "$id"
}

# _restic_snapshot_bytes <id> — the bytes a snapshot restores: restic's
# summary (total_bytes_processed; the app-backups tar's size), else restic
# stats --mode restore-size. An upper bound for an adds-only restore (names
# already there count too). 1: unknown.
_restic_snapshot_bytes() {
  local out b=""
  out="$(_restic snapshots --json "$1")" || return 1
  b="$(printf '%s' "$out" | jq -r '.[0].summary.total_bytes_processed // empty' 2>/dev/null)" || b=""
  if ! [[ "$b" =~ ^[0-9]+$ ]]; then
    out="$(_restic stats --json --mode restore-size "$1")" || return 1
    b="$(printf '%s' "$out" | jq -r '.total_size // empty' 2>/dev/null)" || b=""
  fi
  [[ "$b" =~ ^[0-9]+$ ]] || return 1
  printf '%s' "$b"
}

# _app_room_fits <bytes> <used KiB> <limit KiB> — bytes + 5 % + 1 MiB on top
# of used within the limit.
_app_room_fits() {
  local kib=$(( ($1 + 1023) / 1024 ))
  [ $((kib + kib / 20 + 1024 + $2)) -le "$3" ]
}

# _restore_app_room <backup dir|""> — before a restore changes anything
# (review M1 / I2): the instance backups it would add must fit. Kubernetes
# (_kube_restore_app_room, ha.sh): the backup's own (hub_backups.tar.gz or
# hub_data's backups/) and the paired off-host snapshot (RESTORE_APP_SNAPSHOT,
# usually the big part), against the hub-backups PVC. Docker / Podman
# (_restore_app_room_docker): the paired off-host snapshot against the free
# space where hub_data lives. Refused: nothing was restored.
_restore_app_room() {
  local pair=0
  if [ -n "${RESTORE_APP_SNAPSHOT:-}" ]; then
    pair="$(_restic_snapshot_bytes "$RESTORE_APP_SNAPSHOT")" \
      || fail "could not read the size of the app-backups snapshot $RESTORE_APP_SNAPSHOT (restic failed): nothing was restored. Retry once restic works"
  fi
  if _rt_is_kube; then _kube_restore_app_room "$1" "$pair"; else _restore_app_room_docker "$pair"; fi
}

# _restore_app_dry <helper argv…> — the bytes the paired snapshot would
# really add (_BACKUP_PY_APP_UNTAR APP_DRY=1 over restic dump: members
# already there don't count), the dump streamed into the given helper
# (container or pod, read-only on the instance backups); "" when unknown.
_restore_app_dry() {
  local b
  b="$(_restic dump "$RESTORE_APP_SNAPSHOT" "/$BACKUP_APP_STDIN_NAME" | "$@" 2>/dev/null | tail -n1)" || b=""
  [[ "$b" =~ ^[0-9]+$ ]] && printf '%s' "$b"
  return 0
}

# _restore_app_room_docker <pair bytes> — the paired off-host snapshot
# against the free space of hub_data's filesystem (df in a throwaway
# container on the volume, or on an anonymous volume — the same store —
# when it doesn't exist yet). The snapshot's size counts names already
# there: when it doesn't fit, the exact need is measured (a dry run over
# restic dump) before refusing. A backup's own instance backups (inside
# hub_data.tar.gz) aren't checked here.
_restore_app_room_docker() {
  local pair="$1" full avail img="" exact named=false
  [ "$pair" -gt 0 ] || return 0
  _rt_docker_only
  [ -n "$_BACKUP_CFG" ] || [ ! -f "$(env_file)" ] || _backup_load_cfg
  full="$(_volume_name hub_data)"; [ -n "$full" ] || full="portcullis_hub_data"
  local -a v=(-v /vol)
  if docker volume inspect "$full" >/dev/null 2>&1; then v=(-v "$full:/vol:ro"); named=true; fi
  avail="$(ct_run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true --read-only "${v[@]}" \
    "$PORTCULLIS_HELPER_IMAGE" df -Pk /vol 2>/dev/null | awk 'NR == 2 {print $4}')" || avail=""
  [[ "$avail" =~ ^[0-9]+$ ]] || fail "could not measure the free space for the Hub's instance backups (volume $full): nothing was restored"
  _app_room_fits "$pair" 0 "$avail" && return 0
  if [ "$named" = true ] && [ -n "$_BACKUP_CFG" ] && img="$(_py_image 2>/dev/null)"; then
    exact="$(_restore_app_dry docker run --rm -i --network none --user "$CT_UID_HUB:$CT_UID_HUB" --cap-drop ALL \
      --security-opt no-new-privileges:true --read-only --tmpfs /tmp -e PYTHONDONTWRITEBYTECODE=1 \
      -e "APP_DST=$BACKUP_PY_MOUNT/backups" -e APP_GZ=0 -e APP_DRY=1 -v "$full:$BACKUP_PY_MOUNT:ro" "$img" python3 -c "$_BACKUP_PY_APP_UNTAR")"
    [ -z "$exact" ] || pair="$exact"
  fi
  _app_room_fits "$pair" 0 "$avail" \
    || fail "the off-host app-backups snapshot $RESTORE_APP_SNAPSHOT ($(( (pair + 1023) / 1024 )) KiB not already there) doesn't fit in the ${avail} KiB free where the Hub's instance backups live (volume $full): nothing was restored. Free some space, or restore without them (--without-app-backups) and add them later: $(_restore_app_redo "${RESTORE_APP_CORE:-<snapshot>}")"
}

# The one command that redoes only the app-backups half (I3).
_restore_app_redo() { printf './portcullis restore --from-offsite %s --app-backups-only' "$1"; }

# _restore_app_pair <restored backup dir> <without:true|false> <core id>
# <name> <domain> — sets RESTORE_APP_SNAPSHOT to the core snapshot's paired
# app-backups snapshot. None owed (app_backups not false: inside the backup,
# or no such key) → nothing; owed but not in the repository → a warning, the
# core restore goes on (sign-in first); restic failing → RESTORE_APP_FAILED
# (loud now, the restore's exit at the end: _restore_app_outcome).
_restore_app_pair() {
  local dir="$1" core="$3" name="$4" dom="$5" rc=0
  RESTORE_APP_SNAPSHOT=""; RESTORE_APP_CORE="$core"
  [ "$(jq -r '.app_backups' "$dir/MANIFEST.json" 2>/dev/null)" = false ] || return 0
  if [ "$2" = true ]; then
    info "--without-app-backups: the Hub's instance backups are not restored (the ones on this host are kept). Later: $(_restore_app_redo "$core")"
    return 0
  fi
  [ "$dom" != - ] || dom=""
  if [ "$name" = - ]; then rc=1; else RESTORE_APP_SNAPSHOT="$(_restic_app_snapshot "$name" "$dom")" || rc=$?; fi
  case "$rc" in
    0) ;;
    1) RESTORE_APP_SNAPSHOT=""
       warn "No app-backups snapshot paired with core snapshot $core (tags $(_backup_app_tags "$name" "$dom")) in $BACKUP_REPOSITORY: restoring the core only; the Hub's instance backups on this host are kept. If it turns up: $(_restore_app_redo "$core")" ;;
    *) RESTORE_APP_SNAPSHOT=""
       _restore_app_failed "restic failed looking up the app-backups snapshot paired with core snapshot $core: the core restore goes on WITHOUT the Hub's instance backups. Once restic works: $(_restore_app_redo "$core")" ;;
  esac
}

# _restore_app_backups <core id> — after the volumes: the paired snapshot's
# files added to the Hub's instance backups (_BACKUP_PY_APP_UNTAR: only
# adds, never deletes or overwrites), through a helper on the volume as the
# Hub, never the host's disk. A failure is loud (RESTORE_APP_FAILED), the
# core restore goes on.
_restore_app_backups() {
  [ -n "${RESTORE_APP_SNAPSHOT:-}" ] || return 0
  info "Restoring the app backups (snapshot $RESTORE_APP_SNAPSHOT) into the Hub's instance backups (adding, never deleting or overwriting)..."
  if _restic dump "$RESTORE_APP_SNAPSHOT" "/$BACKUP_APP_STDIN_NAME" | _restore_app_backups_sink; then
    ok "App backups restored."
  else
    _restore_app_failed "the app backups (snapshot $RESTORE_APP_SNAPSHOT) could not be restored: the core restore goes on WITHOUT them (or with only part of them). Fix the cause, then: $(_restore_app_redo "${1:-${RESTORE_APP_CORE:-$RESTORE_APP_SNAPSHOT}}")"
  fi
}

# _restore_app_failed <message> — the app-backups half failed: loud now,
# the core restore goes on, the restore exits 1 at its end.
_restore_app_failed() {
  RESTORE_APP_FAILED=true; RESTORE_APP_ERROR="$1"
  printf '%sERROR:%s %s\n' "$C_RED" "$C_NC" "$1" >&2
}
_restore_app_failed_local() { _restore_app_failed "the instance backups in $1 could not all be added to the Hub's (see above): the rest of the restore goes on. Fix the cause and restore again (instance backups are only added)"; }

# _restore_app_outcome — the restore's exit when the app-backups half
# failed (after everything else ran): non-zero, naming the redo command.
_restore_app_outcome() {
  [ "${RESTORE_APP_FAILED:-false}" = true ] || return 0
  if [ "${RESTORE_MAIL_FAILED:-false}" = true ]; then warn "$RESTORE_APP_ERROR"; else fail "$RESTORE_APP_ERROR"; fi
}

_restore_app_backups_sink() { if _rt_is_kube; then _kube_app_backups_sink; else _restore_app_backups_sink_docker; fi; }
# _restore_app_backups_sink_docker [gz [prefix]] — the tar on stdin added
# to hub_data's backups/ by _BACKUP_PY_APP_UNTAR as the Hub (10001), never
# root; hub_data must exist (the core restore, or the stack, made it).
_restore_app_backups_sink_docker() {
  local full img
  _rt_docker_only
  full="$(_volume_name hub_data)"; [ -n "$full" ] || full="portcullis_hub_data"
  docker volume inspect "$full" >/dev/null 2>&1 || { echo "no volume $full (restore the core first)" >&2; return 1; }
  img="$(_py_image)" || return 1
  docker run --rm -i --network none --user "$CT_UID_HUB:$CT_UID_HUB" --cap-drop ALL --security-opt no-new-privileges:true \
    --read-only --tmpfs /tmp -e PYTHONDONTWRITEBYTECODE=1 -e "APP_DST=$BACKUP_PY_MOUNT/backups" \
    -e "APP_GZ=$([ "${1:-}" = gz ] && echo 1 || echo 0)" -e "APP_PREFIX=${2:-}" -v "$full:$BACKUP_PY_MOUNT" \
    "$img" python3 -c "$_BACKUP_PY_APP_UNTAR"
}

# restore --from-offsite <snapshot> --app-backups-only — only the core
# snapshot's paired app-backups snapshot, added to this server's instance
# backups (nothing else touched; the Hub may keep running).
restore_app_backups_only() {
  local snap="$1" core name dom rc=0
  # The compose config (volume names, the pyhelper image) on Docker / Podman.
  _rt_is_kube || { _BACKUP_CFG=""; _backup_load_cfg; }
  read -r core name dom < <(_restic_core_snapshot "$snap" || true) || true
  [ -n "${core:-}" ] || fail "no core snapshot $snap in $BACKUP_REPOSITORY (or restic failed): ./portcullis backup --list --offsite lists them"
  [ "$name" != - ] || fail "core snapshot $core has no backup= tag: it was made before the app backups went up apart (they are inside it: restore it whole)"
  [ "$dom" != - ] || dom=""
  RESTORE_APP_SNAPSHOT="$(_restic_app_snapshot "$name" "$dom")" || rc=$?
  case "$rc" in
    0) ;;
    1) fail "No app-backups snapshot paired with core snapshot $core (tags $(_backup_app_tags "$name" "$dom")) in $BACKUP_REPOSITORY" ;;
    *) fail "restic failed looking up the app-backups snapshot paired with core snapshot $core: fix it, then $(_restore_app_redo "$core")" ;;
  esac
  RESTORE_APP_CORE="$core"
  _restore_app_room ""
  _restore_app_backups "$core"
  [ "${RESTORE_APP_FAILED:-false}" != true ] || fail "$RESTORE_APP_ERROR"
}

# backup_snapshots [--json]
backup_snapshots() {
  _restic_require
  _restic snapshots --host "$BACKUP_RESTIC_HOST" --tag portcullis "$@"
}

# _restic_restore_to <snapshot> <dir> — restore a snapshot; prints the
# backup directory inside <dir>.
_restic_restore_to() {
  local snap="$1" target="$2"
  local -a filter=()
  [ "$snap" != latest ] || filter=(--host "$BACKUP_RESTIC_HOST" --tag portcullis)
  (umask 077 && mkdir -p "$target")
  chmod 700 "$target"
  _RESTIC_MOUNTS=(-v "$target:/restore")
  _restic restore "$snap" ${filter[@]+"${filter[@]}"} --target /restore >&2 || { _RESTIC_MOUNTS=(); fail "restic restore of $snap failed"; }
  _RESTIC_MOUNTS=()
  if [ ! -f "$target$BACKUP_SNAPSHOT_PATH/MANIFEST.json" ]; then
    # A snapshot made by the host restic (kubernetes) keeps the host path.
    local m
    m="$(find "$target" -name MANIFEST.json -path '*/MANIFEST.json' 2>/dev/null | head -n1)"
    [ -n "$m" ] || fail "snapshot $snap has no $BACKUP_SNAPSHOT_PATH/MANIFEST.json"
    printf '%s' "$(dirname "$m")"
    return 0
  fi
  printf '%s' "$target$BACKUP_SNAPSHOT_PATH"
}

# ── the backup destination (Kubernetes; spec §9.3, plan Task 26) ──
#
# PORTCULLIS_BACKUP_S3_URL in .env (the bucket path-style, no secret) and
# secrets/backup-destination.env (0600: AWS_ACCESS_KEY_ID,
# AWS_SECRET_ACCESS_KEY, AWS_DEFAULT_REGION), backed up with secrets/. The
# credentials come from stdin only; they reach restic and curl by
# environment / a config on stdin, the cluster as Secret backup-destination
# (ha.sh kube_backup_destination_sync), never argv or a log.

BACKUP_DEST_FILE_REL="secrets/backup-destination.env"
BACKUP_DEST_KEYS="AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_DEFAULT_REGION"
backup_dest_file() { printf '%s/%s' "$PORTCULLIS_ROOT" "$BACKUP_DEST_FILE_REL"; }

# backup_dest_url_problem <url> — why the URL isn't a destination (one
# line), or nothing. https only (http only with HUB_DEV=1: a local test
# endpoint); a host, a bucket (S3 naming: 3–63 of [a-z0-9.-]), an optional
# prefix of plain path segments; no userinfo, query, fragment or spaces.
backup_dest_url_problem() {
  local u="$1" rest host path bucket
  case "$u" in
    https://*) rest="${u#https://}" ;;
    http://*) [ "${HUB_DEV:-}" = 1 ] || { echo "the destination must be https:// (its credentials sign every request)"; return 0; }; rest="${u#http://}" ;;
    *) echo "the destination must be an https:// URL (path-style: https://<endpoint>/<bucket>[/<prefix>])"; return 0 ;;
  esac
  case "$rest" in *@*|*\?*|*\#*|*" "*|*"\\"*) echo "the destination URL has credentials, a query, a fragment or a space: give only https://<endpoint>/<bucket>[/<prefix>]"; return 0 ;; esac
  host="${rest%%/*}"; path="${rest#"$host"}"; path="${path#/}"; path="${path%/}"
  [[ "$host" =~ ^[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]] || { echo "the destination URL has no valid host"; return 0; }
  bucket="${path%%/*}"
  [[ "$bucket" =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]] || { echo "the destination URL names no valid bucket (https://<endpoint>/<bucket>[/<prefix>])"; return 0; }
  [ "$path" = "$bucket" ] || [[ "${path#"$bucket"/}" =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ ]] || { echo "the destination's prefix may hold only [A-Za-z0-9._-] segments"; return 0; }
  case "/$path/" in */./*|*/../*) echo "the destination's prefix has . or .. segments"; return 0 ;; esac
  return 0
}

# backup_dest_parts — splits PORTCULLIS_BACKUP_S3_URL (trailing / dropped)
# into _BD_SCHEME, _BD_HOST (with port), _BD_BUCKET, _BD_PREFIX ("" or
# "a/b"), _BD_ENDPOINT (scheme://host).
backup_dest_parts() {
  local u="${PORTCULLIS_BACKUP_S3_URL%/}" rest path p
  # Checked at every use (review I2): a URL edited into .env, or set under
  # HUB_DEV=1 (http), is refused here, never used (fail closed).
  p="$(backup_dest_url_problem "$u")"
  [ -z "$p" ] || fail "PORTCULLIS_BACKUP_S3_URL in .env: $p (refusing to use it)"
  _BD_SCHEME="${u%%://*}"; rest="${u#*://}"
  _BD_HOST="${rest%%/*}"; path="${rest#"$_BD_HOST"/}"
  _BD_BUCKET="${path%%/*}"; _BD_PREFIX=""
  [ "$path" = "$_BD_BUCKET" ] || _BD_PREFIX="${path#"$_BD_BUCKET"/}"
  _BD_ENDPOINT="$_BD_SCHEME://$_BD_HOST"
}

# backup_dest_sub <name> — <url>/<name> (core, cnpg, longhorn): the key
# prefix one mechanism writes under.
backup_dest_sub() { printf '%s/%s' "${PORTCULLIS_BACKUP_S3_URL%/}" "$1"; }

# backup_dest_read — the credentials file into _BD_AWS_ACCESS_KEY_ID,
# _BD_AWS_SECRET_ACCESS_KEY, _BD_AWS_DEFAULT_REGION (shell variables, never
# exported here); fails closed on a missing / malformed file.
backup_dest_read() {
  local f line k
  backup_dest_parts
  f="$(backup_dest_file)"
  [ -s "$f" ] || fail "the backup destination is set (PORTCULLIS_BACKUP_S3_URL) but $BACKUP_DEST_FILE_REL is missing: ./portcullis backup destination set"
  _BD_AWS_ACCESS_KEY_ID="" _BD_AWS_SECRET_ACCESS_KEY="" _BD_AWS_DEFAULT_REGION=""
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    k="${line%%=*}"
    case " $BACKUP_DEST_KEYS " in *" $k "*) ;; *) fail "$BACKUP_DEST_FILE_REL has an unknown line (only $BACKUP_DEST_KEYS)" ;; esac
    printf -v "_BD_$k" '%s' "${line#*=}"
  done < "$f"
  [ -n "$_BD_AWS_ACCESS_KEY_ID" ] && [ -n "$_BD_AWS_SECRET_ACCESS_KEY" ] || fail "$BACKUP_DEST_FILE_REL lacks AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY"
  case "$_BD_AWS_ACCESS_KEY_ID" in *:*) fail "$BACKUP_DEST_FILE_REL: AWS_ACCESS_KEY_ID has a ':' (it would split curl's user value)" ;; esac
  [ -n "$_BD_AWS_DEFAULT_REGION" ] || _BD_AWS_DEFAULT_REGION=us-east-1
}

# backup_dest_restic — with a destination (Kubernetes): restic's repository
# is s3:<url>/core and its credentials the destination's, as BACKUP_AWS_*
# shell variables (they win over Route53's AWS_*: _backup_cred). Another
# BACKUP_REPOSITORY is refused (one destination, spec §9.3).
backup_dest_restic() {
  local want
  [ -n "${PORTCULLIS_BACKUP_S3_URL:-}" ] || return 0
  _rt_is_kube || fail "PORTCULLIS_BACKUP_S3_URL is for Kubernetes installs (Docker / Podman: BACKUP_REPOSITORY)"
  want="s3:$(backup_dest_sub core)"
  [ -z "${BACKUP_REPOSITORY:-}" ] || [ "$BACKUP_REPOSITORY" = "$want" ] \
    || fail "BACKUP_REPOSITORY ($BACKUP_REPOSITORY) isn't the backup destination's $want: unset it (the destination is the one off-host copy)"
  backup_dest_read
  BACKUP_REPOSITORY="$want"
  # shellcheck disable=SC2034  # read through _backup_cred's indirection
  BACKUP_AWS_ACCESS_KEY_ID="$_BD_AWS_ACCESS_KEY_ID" BACKUP_AWS_SECRET_ACCESS_KEY="$_BD_AWS_SECRET_ACCESS_KEY" BACKUP_AWS_DEFAULT_REGION="$_BD_AWS_DEFAULT_REGION"
}

# _backup_dest_curl <method> <url> [curl args…] — one SigV4 request (curl
# --aws-sigv4, curl ≥ 7.75): the key pair reaches curl as a config on stdin
# (-K -), never argv; prints the HTTP status.
_backup_dest_curl() {
  local m="$1" u="$2"; shift 2
  { printf 'user = "%s:%s"\n' "$_BD_AWS_ACCESS_KEY_ID" "$_BD_AWS_SECRET_ACCESS_KEY"
    printf 'aws-sigv4 = "aws:amz:%s:s3"\n' "$_BD_AWS_DEFAULT_REGION"; } \
    | curl -s -o /dev/null -w '%{http_code}' --max-time 60 -K - -X "$m" "$@" "$u" || true
}

# backup_dest_test — writes one object under <url>/ and deletes it.
backup_dest_test() {
  require_cmd curl
  [ -n "${PORTCULLIS_BACKUP_S3_URL:-}" ] || fail "no backup destination is set (./portcullis backup destination set)"
  backup_dest_read
  _backup_dest_probe
}

# _backup_dest_probe — the test itself, with the _BD_* credentials already
# in variables (set tests a candidate before anything is written: review M1).
_backup_dest_probe() {
  local key code t
  key="$(backup_dest_sub ".portcullis-test-$(date +%s)-$(openssl rand -hex 4)")"
  t="$(mktemp)"; printf 'portcullis destination test %s\n' "$(date -u +%FT%TZ)" > "$t"
  code="$(_backup_dest_curl PUT "$key" -H 'Content-Type: text/plain' -H "x-amz-content-sha256: $(_kube_sha "$t")" --data-binary @"$t")"
  rm -f "$t"
  case "$code" in 200|201|204) ;; *) fail "the backup destination refused a test write (HTTP ${code:-none} for PUT $key): check the URL, the bucket and the credentials" ;; esac
  code="$(_backup_dest_curl DELETE "$key" -H "x-amz-content-sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")"
  case "$code" in 200|202|204) ;; *) fail "the backup destination took the test object but refused its delete (HTTP ${code:-none}): $key is left there; the backups' retention needs delete rights" ;; esac
  ok "Backup destination: wrote and deleted a test object under ${PORTCULLIS_BACKUP_S3_URL%/}/"
}

# backup_dest_set <url> — the credentials from stdin (see the help).
backup_dest_set() {
  local url="${1%/}" allow="${2:-false}" p line k f tmp n=0 id="" sec="" reg=""
  p="$(backup_dest_url_problem "$url")"
  [ -z "$p" ] || fail "$p"
  [ ! -t 0 ] || fail "backup destination set reads the credentials from stdin (AWS_ACCESS_KEY_ID=… / AWS_SECRET_ACCESS_KEY=… lines), never from an argument: pipe them in"
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    [ -n "$line" ] || continue
    n=$((n + 1)); [ "$n" -le 8 ] || fail "too many lines on stdin (the credentials only)"
    k="${line%%=*}"
    case "$k" in AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_DEFAULT_REGION) ;; *) fail "unknown line on stdin (only AWS_ACCESS_KEY_ID=, AWS_SECRET_ACCESS_KEY=, AWS_DEFAULT_REGION=)" ;; esac
    [[ "${line#*=}" =~ ^[A-Za-z0-9+/=._~:-]{1,256}$ ]] || fail "the value of $k on stdin is empty, too long or has a character a credential doesn't"
    case "$k" in
      AWS_ACCESS_KEY_ID) id="${line#*=}"; case "$id" in *:*) fail "AWS_ACCESS_KEY_ID on stdin has a ':' (no access key id does)" ;; esac ;;
      AWS_SECRET_ACCESS_KEY) sec="${line#*=}" ;;
      AWS_DEFAULT_REGION) reg="${line#*=}"; [[ "$reg" =~ ^[a-z0-9-]{2,32}$ ]] || fail "AWS_DEFAULT_REGION on stdin isn't a region name" ;;
    esac
  done
  [ -n "$id" ] && [ -n "$sec" ] || fail "stdin needs AWS_ACCESS_KEY_ID=… and AWS_SECRET_ACCESS_KEY=… lines"
  # The candidate is tested from variables first (review M1): a refused
  # write or delete leaves the file and .env as they were.
  PORTCULLIS_BACKUP_S3_URL="$url" backup_dest_parts
  _BD_AWS_ACCESS_KEY_ID="$id" _BD_AWS_SECRET_ACCESS_KEY="$sec" _BD_AWS_DEFAULT_REGION="${reg:-us-east-1}"
  PORTCULLIS_BACKUP_S3_URL="$url" _backup_dest_probe
  # The opt-in for a destination whose addresses rotate (security review:
  # never automatic), in effect for this check and then stored.
  local ar=""; [ "$allow" != true ] || ar=true
  PORTCULLIS_BACKUP_S3_URL="$url" backup_dest_egress_resolve "$ar" || fail "the backup destination: see above (nothing was written)"
  f="$(backup_dest_file)"
  (umask 077 && mkdir -p "${f%/*}")
  tmp="$(umask 077 && mktemp "${f%/*}/.backup-destination.XXXXXX")"
  { printf 'AWS_ACCESS_KEY_ID=%s\n' "$id"; printf 'AWS_SECRET_ACCESS_KEY=%s\n' "$sec"; printf 'AWS_DEFAULT_REGION=%s\n' "${reg:-us-east-1}"; } > "$tmp"
  chmod 600 "$tmp" && mv -f "$tmp" "$f"
  env_set PORTCULLIS_BACKUP_S3_URL "$url"
  env_set PORTCULLIS_BACKUP_ALLOW_ROTATING "$ar"
  export PORTCULLIS_BACKUP_S3_URL="$url" PORTCULLIS_BACKUP_ALLOW_ROTATING="$ar"
  ok "Backup destination set: $url (credentials in $BACKUP_DEST_FILE_REL, 0600)."
  kube_backup_destination_sync || fail "could not sync the destination to the cluster (Secret backup-destination): run ./portcullis up"
  ha_longhorn_backup_target
  info "Run ./portcullis up to apply it to the release (the Hub's HUB_BACKUP_DESTINATION; in HA CloudNativePG's archive and Longhorn's backup target)."
}

# backup_dest_show — the URL, its parts, the region and whether the
# credentials are set; never a key or a part of one.
backup_dest_show() {
  local f
  f="$(backup_dest_file)"
  if [ -z "${PORTCULLIS_BACKUP_S3_URL:-}" ]; then
    echo "Backup destination: not set (./portcullis backup destination set <url> < credentials)"
    [ ! -e "$f" ] || warn "$BACKUP_DEST_FILE_REL exists without PORTCULLIS_BACKUP_S3_URL: run backup destination unset, or set it again"
    return 0
  fi
  backup_dest_parts
  echo "Backup destination: ${PORTCULLIS_BACKUP_S3_URL%/}"
  echo "  endpoint: $_BD_ENDPOINT  bucket: $_BD_BUCKET  prefix: ${_BD_PREFIX:-(none)}"
  echo "  core archive (restic): s3:$(backup_dest_sub core)"
  echo "  CloudNativePG (barman-cloud, HA): s3://$_BD_BUCKET/${_BD_PREFIX:+$_BD_PREFIX/}cnpg"
  echo "  Longhorn (HA): s3://$_BD_BUCKET@<region>/${_BD_PREFIX:+$_BD_PREFIX/}longhorn"
  if [ "$(env_get PORTCULLIS_BACKUP_ALLOW_ROTATING 2>/dev/null || true)" = true ]; then
    echo "  rotating addresses: allowed (--allow-rotating-addresses: if they rotate, the backup pods reach any public address on 443)"
  else
    echo "  rotating addresses: not allowed (the endpoint's addresses must be stable: the backup pods reach exactly them)"
  fi
  if [ -s "$f" ]; then
    backup_dest_read
    echo "  region: $_BD_AWS_DEFAULT_REGION"
    echo "  credentials: set ($BACKUP_DEST_FILE_REL, mode $(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f"))"
  else
    echo "  credentials: MISSING ($BACKUP_DEST_FILE_REL)"
  fi
}

# backup_dest_unset — the URL, the file and the cluster's copies removed
# (the bucket's contents are kept).
backup_dest_unset() {
  env_set PORTCULLIS_BACKUP_S3_URL ""
  env_set PORTCULLIS_BACKUP_ALLOW_ROTATING ""
  PORTCULLIS_BACKUP_S3_URL="" PORTCULLIS_BACKUP_ALLOW_ROTATING=""
  rm -f "$(backup_dest_file)"
  kube_backup_destination_sync || warn "could not remove the cluster's Secret backup-destination: delete it by hand"
  ha_longhorn_backup_target
  ok "Backup destination removed (the bucket's contents are kept)."
  warn "Until ./portcullis up, the release still names it: CloudNativePG's WAL archive fails (its Secret is gone). Run ./portcullis up now."
}

cmd_backup_destination() {
  local sub="${1:-}"
  case "$sub" in
    -h|--help) help_backup_destination; return 0 ;;
    "") usage_error "backup destination" "expected set, show, test or unset" ;;
    set) shift
         local allow=false
         case "${1:-}" in -h|--help) help_backup_destination; return 0 ;; --allow-rotating-addresses) allow=true; shift ;; esac
         case "${1:-}" in "") usage_error "backup destination set" "expected <url> (the credentials come from stdin)" ;; esac
         # Review NN1: the flag after <url> is taken out, anything else stays an extra argument.
         [ "${2:-}" != --allow-rotating-addresses ] || { allow=true; set -- "$1" "${@:3}"; }
         [ $# -eq 1 ] || usage_error "backup destination set" "only <url> (and --allow-rotating-addresses) is an argument: the credentials come from stdin, never argv" ;;
    show|test|unset) shift
         case "${1:-}" in -h|--help) help_backup_destination; return 0 ;; "") ;; *) usage_error "backup destination $sub" "unknown argument: $1" ;; esac ;;
    *) usage_error "backup destination" "unknown subcommand: $sub (set, show, test, unset)" ;;
  esac
  need_env
  _rt_is_kube || fail "the backup destination is for Kubernetes installs (Docker / Podman: BACKUP_REPOSITORY with backup --offsite)"
  case "$sub" in
    set) backup_dest_set "$1" "$allow" ;;
    show) backup_dest_show ;;
    test) backup_dest_test ;;
    unset) backup_dest_unset ;;
  esac
}

# ── verify ─────────────────────────────────────────────────

# backup_verify_dir <dir> — checksums + every piece is usable.
backup_verify_dir() { if _rt_is_kube; then _backup_verify_dir_kube "$@"; else _backup_verify_dir_docker "$@"; fi; }

_backup_verify_dir_docker() {
  local dir="$1" t n rc=0 realms users kc pg_img py_img f
  _rt_docker_only
  _backup_check_layout "$dir"
  _backup_check_manifest "$dir" || fail "checksum mismatch in $dir"
  ok "checksums match MANIFEST.json ($(jq '.files | length' "$dir/MANIFEST.json") files)"

  # Vault: a raft snapshot is a tar.gz of meta.json, state.bin, SHA256SUMS.
  t="$(mktemp -d)"
  if tar -xzf "$dir/vault.snap" -C "$t" 2>/dev/null && [ -s "$t/state.bin" ] && [ -s "$t/SHA256SUMS" ] \
     && (cd "$t" && grep -E ' (meta\.json|state\.bin)$' SHA256SUMS > sums && _sha256_c sums) \
     && jq -e '.Index > 0' "$t/meta.json" >/dev/null 2>&1; then
    ok "vault.snap parses (raft index $(jq -r .Index "$t/meta.json"), checksums ok)"
  else
    rc=1; warn "vault.snap is not a valid raft snapshot"
  fi
  rm -rf "$t"

  _backup_load_cfg
  pg_img="$(_svc_image postgres)" py_img="$(_py_image)"
  # Postgres: restore the dump into a throwaway server.
  n="portcullis-verify-pg-$$"
  docker run -d --rm --name "$n" --network none --tmpfs /var/lib/postgresql \
    -e POSTGRES_PASSWORD=verify "$pg_img" >/dev/null || fail "cannot start a throwaway postgres"
  if _verify_pg "$n" "$dir/postgres.dump"; then
    realms="$(docker exec "$n" psql -U postgres -d keycloak -tAc 'select count(*) from realm' 2>/dev/null)"
    users="$(docker exec "$n" psql -U postgres -d keycloak -tAc 'select count(*) from user_entity' 2>/dev/null)"
    kc="$(docker exec "$n" psql -U postgres -d keycloak -tAc "select count(*) from realm where name = 'portcullis'" 2>/dev/null)"
    if [[ "$realms" =~ ^[0-9]+$ ]] && [ "$realms" -ge 1 ]; then
      ok "postgres.dump restores into a fresh postgres ($realms realm(s), $users Keycloak user(s))"
      [ "$kc" = 1 ] || warn "the dump has no 'portcullis' realm"
    else
      rc=1; warn "postgres.dump restored, but has no Keycloak realms"
    fi
  else
    rc=1; warn "postgres.dump does not restore"
  fi
  docker rm -f "$n" >/dev/null 2>&1 || true

  # LLDAP: the user database opens and has users.
  if [ -f "$dir/lldap_data.tar.gz" ]; then
    if f="$(docker run -i --rm --network none --read-only --tmpfs /tmp --user 65534:65534 --cap-drop ALL \
          --security-opt no-new-privileges:true -e PYTHONDONTWRITEBYTECODE=1 "$py_img" \
          python3 -c "$_BACKUP_PY_CHECK_LLDAP" < "$dir/lldap_data.tar.gz")"; then
      ok "lldap: $f"
    else
      rc=1; warn "lldap_data.tar.gz: the LLDAP database is unusable"
    fi
  else
    rc=1; warn "no lldap_data.tar.gz"
  fi
  for f in "$dir"/*.tar.gz; do
    [ -f "$f" ] || continue
    tar -tzf "$f" >/dev/null 2>&1 && ok "$(basename "$f") is a readable archive" || { rc=1; warn "$(basename "$f") is corrupt"; }
  done
  _backup_verify_mail_archive "$dir" || rc=1
  return "$rc"
}

# _backup_verify_mail_archive <dir> — the mail provider's instance archive
# MANIFEST.json names is inside hub_data's archive (the Hub's
# backups/<instance>/<file>.tar), a readable archive (M10).
_backup_verify_mail_archive() {
  local dir="$1" a list
  a="$(jq -r '.mail_provider_archive // ""' "$dir/MANIFEST.json" 2>/dev/null)"
  [ -n "$a" ] || return 0
  if ! [[ "$a" =~ $MAIL_ARCHIVE_RE ]]; then
    warn "MANIFEST.json's mail_provider_archive is malformed: $a"; return 1
  fi
  # The member itself, read as a tar (portable: no `tar -v` columns).
  if [ -f "$dir/hub_data.tar.gz" ] && list="$(tar -xzOf "$dir/hub_data.tar.gz" "./backups/$a" 2>/dev/null | tar -tf - 2>/dev/null)" \
     && [ -n "$list" ]; then
    ok "the mail provider's archive $a is in hub_data.tar.gz"
    return 0
  fi
  warn "the mail provider's archive $a is missing from hub_data.tar.gz (or not a readable archive)"
  return 1
}

_verify_pg() {
  local n="$1" dump="$2" i
  _rt_docker_only
  for ((i = 0; i < 60; i++)); do
    docker exec "$n" pg_isready -U postgres -h 127.0.0.1 -q 2>/dev/null && break
    sleep 2
  done
  docker exec "$n" createdb -U postgres keycloak >/dev/null 2>&1 \
    && docker exec -i "$n" pg_restore -U postgres -d keycloak --no-owner --no-privileges --exit-on-error < "$dump" >/dev/null
}

# backup_verify <snapshot|""> <local-dir|""> <local:true|false>
backup_verify() {
  local snap="$1" ldir="$2" local_only="$3" tmp dir rc=0
  require_cmd docker jq tar gzip
  if [ "$local_only" = true ]; then
    if [ -z "$ldir" ]; then
      ldir="$(_backup_dirs | tail -n1)"
      [ -n "$ldir" ] || fail "no local backups in $BACKUP_ROOT"
      ldir="$BACKUP_ROOT/$ldir"
    fi
    info "Verifying $ldir..."
    backup_verify_dir "$ldir" || fail "backup $ldir FAILED verification"
    ok "Backup $ldir verified."
    return 0
  fi
  _restic_require
  _restic_ensure_repo
  info "Checking the repository (restic check, reading ${BACKUP_VERIFY_READ_DATA:-10%} of the data)..."
  _restic check --read-data-subset="${BACKUP_VERIFY_READ_DATA:-10%}" || fail "restic check failed"
  tmp="$BACKUP_ROOT/.verify-$(date +%Y%m%d-%H%M%S)"
  info "Restoring ${snap:-latest} into $tmp..."
  dir="$(_restic_restore_to "${snap:-latest}" "$tmp")"
  backup_verify_dir "$dir" || rc=$?
  # The paired app-backups snapshot (when the backup owes one).
  if [ "$(jq -r '.app_backups' "$dir/MANIFEST.json" 2>/dev/null)" = false ]; then
    local core name dom prc=0
    read -r core name dom < <(_restic_core_snapshot "${snap:-latest}" || true) || true
    [ "${dom:--}" != - ] || dom=""
    if [ -z "${core:-}" ] || [ "${name:--}" = - ]; then prc=1; else _restic_app_snapshot "$name" "$dom" >/dev/null || prc=$?; fi
    case "$prc" in
      0) ok "its app-backups snapshot is in the repository (tags $(_backup_app_tags "$name" "$dom"))" ;;
      1) rc=1; warn "no app-backups snapshot paired with core snapshot ${core:-${snap:-latest}} (tag $BACKUP_APP_TAG): its instance backups never left the server" ;;
      *) rc=1; warn "restic failed looking up the app-backups snapshot of ${core:-${snap:-latest}}" ;;
    esac
  fi
  rm -rf "$tmp"
  [ "$rc" = 0 ] || fail "off-host backup ${snap:-latest} FAILED verification"
  ok "Off-host backup ${snap:-latest} verified (restic check + restore + sanity checks)."
}

# ── restore ────────────────────────────────────────────────

_restore_pg() {
  local dir="$1" i
  info "Restoring the Keycloak database (pg_restore)..."
  # TCP readiness = the final server (the image's init server only listens
  # on the socket).
  for ((i = 0; i < 90; i++)); do
    rt_exec postgres -- pg_isready -U keycloak -h 127.0.0.1 -q >/dev/null 2>&1 && break
    sleep 2
  done
  rt_exec -i postgres -- pg_restore -U keycloak -d keycloak --no-owner --exit-on-error --single-transaction \
    < "$dir/postgres.dump" || fail "pg_restore failed"
}

# _restore_vault <dir> — the fresh Vault is initialised with throwaway
# keys, the snapshot is force-restored (it brings the ORIGINAL keyring),
# then Vault is recreated with the restored secrets/ and auto-unseals with
# the original key.
_restore_vault() {
  local dir="$1" init tmp_key tmp_root code
  _rt_docker_only
  info "Restoring Vault (raft snapshot)..."
  unset VAULT_TOKEN
  _vault_start_and_status
  [ "$VAULT_INITIALIZED" = false ] || fail "the vault_data volume was not empty"
  init="$(vexec operator init -key-shares=1 -key-threshold=1 -format=json)" || fail "temporary vault init failed"
  tmp_key="$(printf '%s' "$init" | jq -r '.unseal_keys_b64[0]')"
  tmp_root="$(printf '%s' "$init" | jq -r '.root_token')"
  printf '%s' "$tmp_key" | vexec write -format=json sys/unseal key=- >/dev/null || fail "temporary unseal failed"
  vault_wait_active 60 || fail "temporary Vault did not become active"
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 300 -X POST \
    -H @<(printf 'X-Vault-Token: %s\n' "$tmp_root") --data-binary @"$dir/vault.snap" \
    "${VAULT_ADDR:-http://127.0.0.1:8200}/v1/sys/storage/raft/snapshot-force" || true)"
  [ "$code" = 204 ] || [ "$code" = 200 ] || fail "Vault snapshot restore failed (HTTP ${code:-none})"
  _restore_secrets "$dir"
  # shellcheck disable=SC2046  # nothing or --no-build
  dc up -d $(runtime_no_build) --no-deps --force-recreate vault >/dev/null
  vault_wait_active 120 || fail "Vault did not unseal with the restored key (secrets/ and vault.snap from different installs?)"
  ok "Vault restored and unsealed with the original key."
}

# _strip_host_files <secrets dir> — removes what belongs to one host, not
# the install: the last detected public addresses (domains.sh
# domains_public_ips falls back to them) and a pending ACME flip's settle
# point (relax/acme-relax.env, dns.sh; _restore_secrets keeps the live one), the
# CLI's Kubernetes state (secrets/kube: regenerated by the next up). A
# backup never carries them, a
# restore deletes them (older backups, or the same host: can't tell).
_strip_host_files() {
  rm -f "$1/domains/last-public-ipv4" "$1/domains/last-public-ipv6" "$1/domains/relax/acme-relax.env"
  # The CLI's Kubernetes state (values, digests, the setup record) belongs
  # to this host's cluster: never in a backup, never restored.
  rm -rf "$1/kube"
}

# _restore_relax_save / _restore_relax_put — the live settle point is
# copied aside (_RESTORE_RELAX_KEEP) before anything replaces or empties
# secrets/, and put back right after: it is never only in a temp file
# while the restore can still fail (a rerun would then lose it). Fail
# closed: one that can't be put back stays as an empty file — no usable
# point = the next flip waits 24 h (dns.sh) —, never none.
_restore_relax_save() {
  local relax="$PORTCULLIS_ROOT/secrets/domains/relax/acme-relax.env"
  _RESTORE_RELAX_KEEP=""
  [ -e "$relax" ] || return 0
  _RESTORE_RELAX_KEEP="$(mktemp)" && cp -p "$relax" "$_RESTORE_RELAX_KEEP"
}

_restore_relax_put() {
  local relax="$PORTCULLIS_ROOT/secrets/domains/relax/acme-relax.env" keep="${_RESTORE_RELAX_KEEP:-}"
  [ -n "$keep" ] || return 0
  (umask 077 && mkdir -p "$(dirname "$relax")") || fail "could not make $(dirname "$relax") for the ACME flip's settle point (a copy: $keep): put it there before any ACME_STAGING flip"
  if ! { cp -p "$keep" "$relax" && chmod 644 "$relax"; }; then
    : > "$relax" || fail "could not put back the ACME flip's settle point ($relax; a copy: $keep): put it there before any ACME_STAGING flip"
    warn "could not put back the ACME flip's settle point ($relax): left empty, so the next ACME_STAGING flip waits 24 h"
  fi
  rm -f "$keep"
  _RESTORE_RELAX_KEEP=""
}

_restore_secrets() {
  local dir="$1" kube="$PORTCULLIS_ROOT/secrets/kube" keepk=""
  # A pending ACME flip's settle point describes live DNS caches, which a
  # restore doesn't change: the live one is kept (I6); none is ever in a
  # backup. Likewise this host's Kubernetes state (secrets/kube: the
  # release's digests and values, the setup record) is kept as it is.
  _restore_relax_save || fail "could not copy the ACME flip's settle point aside: secrets/ not restored"
  if [ -d "$kube" ]; then keepk="$(mktemp -d)" && chmod 700 "$keepk" && cp -a "$kube" "$keepk/kube"; fi
  (umask 077 && rm -rf "$PORTCULLIS_ROOT/secrets.restore-tmp" && cp -a "$dir/secrets" "$PORTCULLIS_ROOT/secrets.restore-tmp")
  rm -rf "$PORTCULLIS_ROOT/secrets" && mv "$PORTCULLIS_ROOT/secrets.restore-tmp" "$PORTCULLIS_ROOT/secrets"
  _strip_host_files "$PORTCULLIS_ROOT/secrets"
  _restore_relax_put
  if [ -n "$keepk" ]; then
    cp -a "$keepk/kube" "$kube" && chmod 700 "$kube"
    rm -rf "$keepk"
  fi
  chmod 700 "$PORTCULLIS_ROOT/secrets"
  secrets_fix_perms
}

# _restore_mail_outcome — after the restore's last line: the provider's
# instance couldn't be restored from its archive → restore fails saying so
# (the Hub owes a void either way: hub_secrets was emptied).
_restore_mail_outcome() {
  [ "${RESTORE_MAIL_FAILED:-false}" != true ] || fail "the mail provider couldn't be restored from its archive (its mailboxes are NOT back yet; the Hub holds it): fix the cause and run ./portcullis restore again, or lift the hold with ./portcullis mail restore-hold clear (that starts nothing: the provider stays stopped until its Mail tab's Retry, then runs on what its volumes hold)"
}

# backup_restore <dir> <assume-yes>
# _restore_lldap_count — LLDAP users besides admin / portcullis-hub in the
# (stopped) lldap_data volume, or "missing".
_restore_lldap_count() {
  local vol
  _rt_docker_only
  vol="$(_volume_name lldap_data)"
  docker volume inspect "$vol" >/dev/null 2>&1 || { echo missing; return 0; }
  docker run --rm --network none --read-only --tmpfs /tmp --user "$CT_UID_LLDAP:$CT_UID_LLDAP" --cap-drop ALL \
    --security-opt no-new-privileges:true -e PYTHONDONTWRITEBYTECODE=1 -v "$vol:$BACKUP_PY_MOUNT:ro" "$(_py_image)" \
    python3 -c "$_BACKUP_PY_COUNT_LLDAP" 2>/dev/null || echo missing
}

# _restore_kc_federated_count — Keycloak users of the portcullis realm
# linked to the LDAP federation (the restored database; Postgres is up),
# besides admin; "" if unknown.
_restore_kc_federated_count() {
  rt_exec postgres -- psql -U keycloak -d keycloak -tAc \
    "select count(*) from user_entity u join realm r on r.id = u.realm_id where r.name = 'portcullis' and u.federation_link is not null and u.username <> 'admin'" \
    2>/dev/null | tr -d '[:space:]'
}

# _restore_lldap_guard <allow> — refuse (return 1, nothing more started)
# when LLDAP has no users but Keycloak's restored database has federated
# ones; <allow> = true (--allow-empty-lldap) only warns.
_restore_lldap_guard() {
  local allow="$1" ll kcn
  if _rt_is_kube; then ll="$(_kube_restore_lldap_count)"; else ll="$(_restore_lldap_count)"; fi
  kcn="$(_restore_kc_federated_count)"
  case "$kcn" in ''|*[!0-9]*) kcn=0 ;; esac
  if { [ "$ll" = missing ] || [ "$ll" = 0 ]; } && [ "$kcn" -gt 0 ]; then
    if [ "$allow" = true ]; then
      warn "LLDAP has no users (${ll}) but the restored Keycloak database has $kcn — starting anyway (--allow-empty-lldap): Keycloak will delete those users' copies, passkeys included, at their next lookup."
      return 0
    fi
    warn "LLDAP has no users (${ll}) but the restored Keycloak database has $kcn federated users."
    warn "Starting Keycloak now would delete their Keycloak copies — passkeys included — at the next sign-in attempt or Hub sweep."
    warn "Nothing else was started (Postgres and Vault are up). Restore a backup that includes lldap_data.tar.gz, or re-run with --allow-empty-lldap if the users are really gone."
    return 1
  fi
  [ "$ll" != missing ] || warn "LLDAP has no user database yet (the restored Keycloak database has no federated users either)."
  return 0
}

# _restore_stop_secret_apps <volume> <core project> [hub_stopped] — takes down
# (compose down, volumes kept) every app project with a container mounting the
# hub_secrets volume (the file-sharing apps' read-only subpath mounts):
# the restore removes that volume, and Docker refuses to remove a volume
# any container — running or stopped — still references. Run before
# anything changes: a failed down or a container left aborts the restore
# with nothing changed. The projects taken down are left in
# RESTORE_STOPPED_APPS (space-separated) for the closing message; they are
# never started again here (the restore voids their credentials).
# If hub_stopped=true, returns error codes instead of calling fail (so the
# caller can restart the Hub).
RESTORE_STOPPED_APPS=""
RESTORE_STOPPED_MAIL=""
# The Hub's instance archive names (its archiveRe, internal/hub/backup.go:
# instance ids may hold "_"; L4) and instance ids.
MAIL_ARCHIVE_RE='^[a-z0-9][a-z0-9_-]{0,63}/[0-9]{8}T[0-9]{6}Z\.tar$'
_RESTORE_ERROR_MSG=""

# _restore_mail_instance — the wired mail provider's instance id as the
# Hub names it (`hub mail status`), asked before the Hub stops; "" when
# the slot is closed, nothing is wired or the Hub can't answer (the stop
# below then goes by the volumes alone).
_restore_mail_instance() {
  local st
  mail_slot_open || return 0
  st="$(_mail_hub status 2>/dev/null)" || return 0
  printf '%s' "$st" | jq -r 'select(.wired == true) | .instance // empty | select(test("^[a-z0-9][a-z0-9_-]{0,63}$"))' 2>/dev/null || true
}

# _restore_stop_mail_provider <instance or ""> <core project> — Ruling
# X-H2: the provider mounts no hub_secrets since R-POD2, so the restore
# stops it on its own, before anything changes (contract §19.11: the Hub
# holds it until `hub mail restore` voided and restored it). Taken down
# (volumes kept): the Hub's wired instance, and every project with a
# container mounting the provider slot or mail_tls (the gated services;
# also when the Hub couldn't name it), listed in RESTORE_STOPPED_MAIL.
# Fail closed: an unlistable engine or a failed down returns 1 with
# _RESTORE_ERROR_MSG.
_restore_stop_mail_provider() {
  local inst="$1" core="$2" vol full projects="" ids id p empty
  _rt_docker_only
  [ -z "$inst" ] || projects="portcullis-$inst"
  for vol in mail_provider_slot mail_tls; do
    full="$(_volume_name "$vol")"; full="${full:-portcullis_$vol}"
    if ! ids="$(docker ps -aq --filter "volume=$full")"; then
      _RESTORE_ERROR_MSG="can't list the containers using $full (docker ps failed): nothing was restored"
      return 1
    fi
    for id in $ids; do
      if ! p="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$id")"; then
        _RESTORE_ERROR_MSG="can't inspect container $id (it mounts $full): nothing was restored"
        return 1
      fi
      [ "$p" = "$core" ] && continue
      if [ -z "$p" ]; then
        _RESTORE_ERROR_MSG="container $id mounts $full but isn't part of a compose project: remove it (docker rm -f $id), then restore again. Nothing was restored"
        return 1
      fi
      case " $projects " in *" $p "*) ;; *) projects="${projects:+$projects }$p" ;; esac
    done
  done
  [ -n "$projects" ] || return 0
  info "Taking down the mail provider (volumes kept; the Hub restores it): $projects"
  empty="$(mktemp -d)"
  for p in $projects; do
    case " $RESTORE_STOPPED_APPS $RESTORE_STOPPED_MAIL " in *" $p "*) continue ;; esac
    # By project name alone, from an empty directory (the Hub wrote its
    # compose files); a subshell without the core's compose variables.
    if ! (cd "$empty" && unset COMPOSE_FILE COMPOSE_PROJECT_NAME && docker compose -p "$p" down); then
      rmdir "$empty" 2>/dev/null || true
      _RESTORE_ERROR_MSG="could not take down the mail provider $p (docker compose -p $p down failed): nothing was restored"
      return 1
    fi
    RESTORE_STOPPED_MAIL="${RESTORE_STOPPED_MAIL:+$RESTORE_STOPPED_MAIL }$p"
  done
  rmdir "$empty" 2>/dev/null || true
}

_restore_stop_secret_apps() {
  local vol="$1" core="$2" hub_stopped="${3:-false}" ids id p left empty
  _rt_docker_only
  _RESTORE_ERROR_MSG=""
  if ! ids="$(docker ps -aq --filter "volume=$vol")"; then
    _RESTORE_ERROR_MSG="can't list the containers using $vol (docker ps failed): nothing was restored"
    [ "$hub_stopped" = true ] && return 1
    fail "$_RESTORE_ERROR_MSG"
  fi
  local projects=""
  for id in $ids; do
    if ! p="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$id")"; then
      _RESTORE_ERROR_MSG="can't inspect container $id (it mounts $vol): nothing was restored"
      [ "$hub_stopped" = true ] && return 1
      fail "$_RESTORE_ERROR_MSG"
    fi
    [ "$p" = "$core" ] && continue
    if [ -z "$p" ]; then
      _RESTORE_ERROR_MSG="container $id mounts $vol but isn't part of a compose project: remove it (docker rm -f $id), then restore again. Nothing was restored"
      [ "$hub_stopped" = true ] && return 1
      fail "$_RESTORE_ERROR_MSG"
    fi
    case " $projects " in *" $p "*) ;; *) projects="${projects:+$projects }$p" ;; esac
  done
  [ -n "$projects" ] || return 0
  info "Taking down the apps that mount $vol (volumes kept): $projects"
  # By project name alone, from an empty directory: the Hub wrote these
  # projects' compose files, which aren't readable here.
  empty="$(mktemp -d)"
  for p in $projects; do
    if ! (cd "$empty" && env -u COMPOSE_FILE -u COMPOSE_PROJECT_NAME docker compose -p "$p" down); then
      rmdir "$empty" 2>/dev/null || true
      _RESTORE_ERROR_MSG="could not take down $p (docker compose -p $p down failed): nothing was restored${RESTORE_STOPPED_APPS:+ (already taken down: $RESTORE_STOPPED_APPS)}"
      [ "$hub_stopped" = true ] && return 1
      fail "$_RESTORE_ERROR_MSG"
    fi
    RESTORE_STOPPED_APPS="${RESTORE_STOPPED_APPS:+$RESTORE_STOPPED_APPS }$p"
  done
  rmdir "$empty" 2>/dev/null || true
  left=""
  for id in $(docker ps -aq --filter "volume=$vol"); do
    p="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$id" 2>/dev/null || true)"
    [ "$p" = "$core" ] || left="${left:+$left }$id${p:+ ($p)}"
  done
  if [ -n "$left" ]; then
    _RESTORE_ERROR_MSG="containers still mount $vol after the down: $left — remove them, then restore again. Nothing was restored (taken down: $RESTORE_STOPPED_APPS)"
    [ "$hub_stopped" = true ] && return 1
    fail "$_RESTORE_ERROR_MSG"
  fi
}

# restore_runtime_from_host — the runtime of THIS host, before any docker
# call of a restore (P6): with a .env its keys (need_env has checked them),
# else runtime_detect (CONTAINER_RUNTIME from the environment, else the
# engine that answers) exported with the rootless socket; then the engine
# check and, under podman, the host preparation. Sets RESTORE_RUNTIME and
# RESTORE_ENGINE_SOCKET (podman only), which the restored .env gets.
RESTORE_RUNTIME="" RESTORE_ENGINE_SOCKET=""
restore_runtime_from_host() {
  if [ -f "$(env_file)" ]; then
    env_load
    RESTORE_RUNTIME="$(runtime_name)" || exit 1
  else
    RESTORE_RUNTIME="$(runtime_detect)" || exit 1
    export CONTAINER_RUNTIME="$RESTORE_RUNTIME"
    [ "$RESTORE_RUNTIME" != podman ] || export PORTCULLIS_ENGINE_SOCKET="${PORTCULLIS_ENGINE_SOCKET:-$(runtime_podman_socket)}"
  fi
  RESTORE_ENGINE_SOCKET=""
  [ "$RESTORE_RUNTIME" != podman ] || RESTORE_ENGINE_SOCKET="${PORTCULLIS_ENGINE_SOCKET:-}"
  # Kubernetes: the cluster's keys stay this host's (context, namespaces,
  # networks, install id, images, fixed ClusterIPs), never the backup's.
  RESTORE_KUBE_KEYS=""
  if [ "$RESTORE_RUNTIME" = kubernetes ]; then
    local k
    local v
    for k in $RESTORE_KUBE_KEY_NAMES; do
      v="${!k:-}"
      # The backup egress opt-in is .env's only (review NM3), never the environment's.
      [ "$k" != PORTCULLIS_BACKUP_ALLOW_ROTATING ] || v="$(env_get "$k" 2>/dev/null || true)"
      [ -z "$v" ] || RESTORE_KUBE_KEYS+="$k=$v"$'\n'
    done
  fi
  runtime_check
  runtime_require_host
}

# _restore_runtime_keys — the restored .env keeps this host's runtime, never
# the backup's: CONTAINER_RUNTIME always, the engine socket under podman; a
# PORTCULLIS_ENGINE_SOCKET the backup carried is dropped under docker.
# The .env keys that belong to a kubernetes host (restore keeps the host's;
# the backup egress opt-in too, review NM3: a restore never widens it).
RESTORE_KUBE_KEY_NAMES="PORTCULLIS_KUBE_CONTEXT PORTCULLIS_NAMESPACE PORTCULLIS_APPS_NAMESPACE PORTCULLIS_POD_CIDR PORTCULLIS_SERVICE_CIDR PORTCULLIS_KUBE_API_ENDPOINTS PORTCULLIS_KUBE_INSTALL_ID PORTCULLIS_KUBE_IMAGES PORTCULLIS_TRAEFIK_SERVICE_IP PORTCULLIS_TRAEFIK_VPN_SERVICE_IP PORTCULLIS_WG_EDGE_SERVICE_IP PORTCULLIS_K3S_VERSION PORTCULLIS_BACKUP_ALLOW_ROTATING"

_restore_runtime_keys() {
  local k line
  env_set CONTAINER_RUNTIME "$RESTORE_RUNTIME"
  if [ "$RESTORE_RUNTIME" = podman ]; then
    env_set PORTCULLIS_ENGINE_SOCKET "$RESTORE_ENGINE_SOCKET"
  else
    env_unset PORTCULLIS_ENGINE_SOCKET
  fi
  # The backup's kubernetes keys (if any) never survive; this host's do.
  local bar
  bar="$(env_get PORTCULLIS_BACKUP_ALLOW_ROTATING 2>/dev/null || true)"
  for k in $RESTORE_KUBE_KEY_NAMES; do env_unset "$k"; done
  if [ "$RESTORE_RUNTIME" = kubernetes ]; then
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      env_set "${line%%=*}" "${line#*=}"
    done <<< "${RESTORE_KUBE_KEYS:-}"
    if [ "$(env_get PORTCULLIS_BACKUP_ALLOW_ROTATING 2>/dev/null || true)" = true ]; then
      info "Kept this host's PORTCULLIS_BACKUP_ALLOW_ROTATING=true (backup destination: rotating addresses allowed), whatever the backup had."
    elif [ "$bar" = true ]; then
      info "The backup's PORTCULLIS_BACKUP_ALLOW_ROTATING=true isn't kept (this host never allowed rotating addresses): if wanted, set the destination again with --allow-rotating-addresses."
    fi
  fi
}

backup_restore() { if _rt_is_kube; then _backup_restore_kube "$@"; else _backup_restore_docker "$@"; fi; }

_backup_restore_docker() {
  local dir="$1" yes="$2" allow_empty_lldap="${3:-false}" pre had_env=false key uid gid full spec proj helper mail_inst=""
  _rt_docker_only
  require_cmd docker jq curl tar gzip
  [ -d "$dir" ] || fail "Backup directory not found: $dir"
  dir="$(cd "$dir" && pwd)"
  _backup_check_layout "$dir"
  _backup_check_manifest "$dir" || fail "checksum mismatch in $dir — refusing to restore a damaged backup"

  echo "This replaces .env, certs/, secrets/, the Vault data (raft snapshot), the Keycloak"
  echo "database (pg_dump) and$(for spec in $BACKUP_FILE_VOLUMES; do key="${spec%%:*}"; [ ! -f "$dir/$key.tar.gz" ] || printf ' %s' "$key"; done)"
  echo "with the backup from $(jq -r .created "$dir/MANIFEST.json") ($(jq -r '.domain' "$dir/MANIFEST.json"))."
  if [ "$yes" != true ]; then
    confirm "Continue with restore?" || { echo "Cancelled."; return 0; }
  fi

  # This host's runtime (never the backup's), checked before anything stops.
  [ -n "$RESTORE_RUNTIME" ] || restore_runtime_from_host
  # The paired off-host instance backups' room, before anything changes.
  _restore_app_room "$dir"
  [ -f "$(env_file)" ] && had_env=true
  # Stop the Hub so it can't restart secret apps, then take down the
  # file-sharing apps holding hub_secrets: all before anything changes
  # (contract §11.6; a failure here leaves everything as it was).
  hub_stopped=false
  if [ "$had_env" = true ]; then
    _backup_load_cfg
    mail_inst="$(_restore_mail_instance)"
    info "Stopping Hub..."
    rt_stop hub || fail "could not stop the Hub: nothing was restored"
    hub_stopped=true
    full="$(_volume_name hub_secrets)"
    if ! _restore_stop_secret_apps "${full:-portcullis_hub_secrets}" "$(_project_name)" true \
       || ! _restore_stop_mail_provider "$mail_inst" "$(_project_name)"; then
      info "Restarting Hub..."
      if rt_start hub 2>/dev/null; then
        fail "$_RESTORE_ERROR_MSG, Hub running again"
      else
        fail "$_RESTORE_ERROR_MSG, Hub was stopped but could not be restarted"
      fi
    fi
  else
    _restore_stop_secret_apps portcullis_hub_secrets portcullis false
    _restore_stop_mail_provider "" portcullis || fail "$_RESTORE_ERROR_MSG"
  fi
  pre="$BACKUP_ROOT/pre-restore-$(date +%Y%m%d-%H%M%S)"
  if [ "$had_env" = true ]; then
    info "Saving the current .env, secrets/ and certs/ to $pre..."
    if ! (umask 077 && mkdir -p "$pre" && cp "$(env_file)" "$pre/.env" \
      && { [ ! -d "$PORTCULLIS_ROOT/secrets" ] || cp -a "$PORTCULLIS_ROOT/secrets" "$pre/secrets"; } \
      && { [ ! -d "$PORTCULLIS_ROOT/certs" ] || cp -a "$PORTCULLIS_ROOT/certs" "$pre/certs"; }); then
      if [ "$hub_stopped" = true ]; then
        info "Restarting Hub..."
        if rt_start hub 2>/dev/null; then
          fail "could not save pre-restore copy: nothing was restored, Hub running again"
        else
          fail "could not save pre-restore copy: nothing was restored, Hub was stopped but could not be restarted"
        fi
      else
        fail "could not save pre-restore copy: nothing was restored"
      fi
    fi
    _backup_load_cfg
    info "Stopping services..."
    rt_down
    hub_stopped=false  # rt_down includes the Hub, so it's not independently stopped anymore
  fi

  # .env in place (keeps a symlink into config/ and the Hub's bind mount).
  if [ "$had_env" = true ]; then
    (umask 077 && cat "$dir/.env" > "$(env_file)")
  else
    (umask 077 && cp "$dir/.env" "$(env_file)")
  fi
  chmod 600 "$(env_file)" 2>/dev/null || true
  _restore_runtime_keys
  [ ! -f "$dir/realm-export.json" ] || cp "$dir/realm-export.json" "$PORTCULLIS_ROOT/keycloak/realm-export.json"
  if [ -d "$dir/config" ]; then
    if [ -e "$PORTCULLIS_ROOT/config" ]; then
      warn "config/ exists — kept as is (the backup's copy: $dir/config)"
    else
      cp -a "$dir/config" "$PORTCULLIS_ROOT/config"
    fi
  fi
  if [ -f "$dir/docker-compose.override.yml" ] && [ ! -e "$PORTCULLIS_ROOT/docker-compose.override.yml" ]; then
    cp "$dir/docker-compose.override.yml" "$PORTCULLIS_ROOT/docker-compose.override.yml"
  fi
  if [ -d "$dir/certs" ]; then
    rm -rf "$PORTCULLIS_ROOT/certs.restore-tmp" && cp -a "$dir/certs" "$PORTCULLIS_ROOT/certs.restore-tmp"
    rm -rf "$PORTCULLIS_ROOT/certs" && mv "$PORTCULLIS_ROOT/certs.restore-tmp" "$PORTCULLIS_ROOT/certs"
  fi
  env_reload
  # The restored .env may set COMPOSE_FILE: the SELinux overlay again.
  runtime_export
  _BACKUP_CFG=""
  _backup_load_cfg
  proj="$(_project_name)"
  helper="$PORTCULLIS_HELPER_IMAGE"
  network_check

  # Fresh Postgres + Vault volumes for the logical restores. secrets/ is
  # restored only after the snapshot (Vault must start without an unseal key).
  for key in postgres_data vault_data; do
    full="$(_volume_name "$key")"
    docker volume rm -f "$full" >/dev/null 2>&1 || true
    ! docker volume inspect "$full" >/dev/null 2>&1 || fail "cannot remove volume $full (still in use? docker ps -a --filter volume=$full)"
  done
  # The live ACME flip settle point survives the emptying (_restore_relax_put).
  _restore_relax_save || fail "could not copy the ACME flip's settle point aside: secrets/ not touched"
  rm -rf "$PORTCULLIS_ROOT/secrets"
  _restore_relax_put
  stack_prepare
  # shellcheck disable=SC2046  # nothing or --no-build
  dc up -d $(runtime_no_build) --no-deps postgres vault
  _restore_pg "$dir"
  _restore_vault "$dir"

  for spec in $BACKUP_FILE_VOLUMES; do
    IFS=: read -r key uid gid <<< "$spec"
    [ -f "$dir/$key.tar.gz" ] || continue
    full="$(_volume_name "$key")"
    [ -n "$full" ] || { warn "Volume $key is not in the compose config — skipped."; continue; }
    info "Restoring volume $key..."
    if [ "$key" = hub_data ]; then
      # The Hub's instance backups on this host are never deleted: the
      # volume is emptied but for backups/ (_RESTORE_HUB_DATA_SH).
      docker volume inspect "$full" >/dev/null 2>&1 \
        || docker volume create --label "com.docker.compose.project=$proj" --label "com.docker.compose.volume=$key" "$full" >/dev/null
      ct_run --rm --network none -v "$full:/data" -v "$dir:/backup:ro" "$helper" \
        sh -c "$_RESTORE_HUB_DATA_SH"' && chown "$3" "$1"' sh /data "/backup/$key.tar.gz" "$uid:$gid" \
        || fail "could not restore volume $key"
      _restore_app_backups_sink_docker gz backups < "$dir/$key.tar.gz" || _restore_app_failed_local "$dir/$key.tar.gz"
      continue
    fi
    docker volume rm -f "$full" >/dev/null 2>&1 || true
    docker volume create --label "com.docker.compose.project=$proj" --label "com.docker.compose.volume=$key" "$full" >/dev/null
    # tar as root keeps the archived ownership; the volume root belongs to the service user.
    ct_run --rm --network none -v "$full:/data" -v "$dir:/backup:ro" "$helper" \
      sh -c "tar xzf '/backup/$key.tar.gz' -C /data && chown $uid:$gid /data" \
      || fail "could not restore volume $key"
  done
  _restore_app_backups
  info "Starting group-gate's CRL order afresh..."
  _restore_drop_crl_state || warn "$_RESTORE_CRL_STATE_WARN"

  # Empty hub_secrets (contract §11.6, file sharing): never backed up, and
  # a restore voids every credential — the mail provider's gate sentinel
  # and API secret included (contract §19.11: the Hub's secrets-epoch
  # mismatch owes a mail void; a raw start of the provider fails closed). Remove and recreate with proper ownership.
  # Fail closed: a removal failure would leave old hashes in place.
  info "Emptying hub_secrets volume..."
  full="$(_volume_name hub_secrets)"
  [ -n "$full" ] || full="portcullis_hub_secrets"
  docker volume rm -f "$full" >/dev/null 2>&1 || true
  ! docker volume inspect "$full" >/dev/null 2>&1 || fail "cannot remove volume $full (still in use? docker ps -a --filter volume=$full)"
  docker volume create --label "com.docker.compose.project=$proj" --label "com.docker.compose.volume=hub_secrets" "$full" >/dev/null \
    || fail "could not create volume $full"
  # Ensure CT_UID_HUB:CT_UID_HUB 0700 (the Hub checks this at start).
  docker run --rm --network none -v "$full:/data" "$helper" \
    sh -c "chown $CT_UID_HUB:$CT_UID_HUB /data && chmod 0700 /data" \
    || fail "could not prepare hub_secrets volume"
  # The wired provider's slot files (R-POD2) go too: a raw start of the
  # provider then fails its gate until the Hub's void writes them again.
  full="$(_volume_name mail_provider_slot)"
  [ -n "$full" ] || full="portcullis_mail_provider_slot"
  if docker volume inspect "$full" >/dev/null 2>&1; then
    docker run --rm --network none -v "$full:/data" "$helper" sh -c 'find /data -mindepth 1 -delete' \
      || fail "could not empty the mail provider slot volume $full"
  fi

  # Keycloak deletes its copy of a federated user — passkeys included —
  # as soon as a lookup (a sign-in attempt, the Hub's sweep) finds the user
  # missing in LDAP: never start it on an empty LLDAP over a Keycloak
  # database that has users.
  _restore_lldap_guard "$allow_empty_lldap" || return 1

  stack_prepare
  config_build_ca_bundle
  # Refreshes the enroll AppRole creds and the metrics token, verifies the
  # restored root token works.
  vault_init false
  # The core must come up; a non-core service (e.g. a Hub image that cannot
  # be pulled right now) must not abort a restore.
  # The local images are built on both runtimes, as up / upgrade do
  # (rt_up: docker --build, podman podman build + --no-build), so
  # a restore never starts a container from an image older than this
  # checkout; compose recreates a container whose image content changed.
  # The mail provider (contract §19.11, Ruling R-C1): restored from the
  # archive the manifest names BEFORE the rest starts — the Hub alone
  # first (the hold file tells it a provider restore is coming: no void's
  # compose up creates empty volumes meanwhile), the restore waited for,
  # then the stack. A failure is loud: never "Restore complete".
  RESTORE_MAIL_FAILED=false
  _restore_mail_provider "$dir" || RESTORE_MAIL_FAILED=true
  rt_up || warn "some services did not start — check ./portcullis status"
  wait_healthy 300 vault postgres lldap keycloak
  if [ "$RESTORE_MAIL_FAILED" = true ]; then
    warn "Restore finished, but the mail provider was NOT restored from its archive.${pre:+ Previous .env/secrets/certs: $pre.}"
  else
    ok "Restore complete.${pre:+ Previous .env/secrets/certs: $pre.} Verify with ./portcullis status"
  fi
  [ -z "$RESTORE_STOPPED_MAIL" ] || info "The mail provider ($RESTORE_STOPPED_MAIL) was taken down for the restore: the Hub starts it again only after restoring it from the backup (above); else from its instance page."
  if [ -n "$RESTORE_STOPPED_APPS" ]; then
    warn "Taken down for the restore and NOT started again: $RESTORE_STOPPED_APPS. Their file-share passwords were voided by the restore (people create new ones on My apps). Start each one again from the Hub: its drift shows it as not running (resolve the drift there, or restart the app)."
  fi
  # Always the last line, on both restore paths (local and --from-offsite).
  _restore_lost_devices_note
}

# _RESTORE_HUB_DATA_SH <volume dir> <archive> — hub_data restored without
# touching the Hub's instance backups: everything but backups/ removed (a
# link or a file named backups goes too), the archive unpacked as root
# (archived owners kept) into an empty directory inside the volume, its own
# backups/ left out (never on the disk twice), the rest moved into place (the volume root takes
# the archive's mode). The archive's backups/ entries — this run's mail
# archive, an older backup's or a --with-app-backups backup's — are added
# afterwards by _BACKUP_PY_APP_UNTAR as the Hub (only adds: a name already
# there is kept).
_RESTORE_HUB_DATA_SH='d="$1"; t="$d/.restore-new"; if [ -L "$d/backups" ] || { [ -e "$d/backups" ] && [ ! -d "$d/backups" ]; }; then rm -f "$d/backups"; fi; find "$d" -mindepth 1 -maxdepth 1 ! -name backups -exec rm -rf {} + && mkdir -m 0700 "$t" && tar -xzf "$2" --exclude ./backups --exclude backups -C "$t" && rm -rf "$t/backups" && chmod "$(stat -c %a "$t")" "$d" && find "$t" -mindepth 1 -maxdepth 1 -exec mv {} "$d/" \; && rmdir "$t"'

# _restore_mail_provider <backup dir> — MANIFEST.json's
# mail_provider_archive with the slot open: the hold file in hub_data
# (hub_data/mail-restore-pending, the archive's name: the Hub holds the
# provider's void until the restore), the Hub started alone, then `hub
# mail restore {archive}` waited for to its op's end. Always, whether the
# instance's volumes exist or not (M9: the restore replaces them; the
# whole server goes back to the backup). Returns 1 on any failure (never
# an exit: the restore still finishes, M8).
_restore_mail_provider() {
  local a
  _rt_docker_only
  a="$(jq -r '.mail_provider_archive // ""' "$1/MANIFEST.json" 2>/dev/null)"
  [ -n "$a" ] || return 0
  [[ "$a" =~ $MAIL_ARCHIVE_RE ]] || { warn "MANIFEST.json's mail_provider_archive is malformed: not restored"; return 1; }
  if ! mail_slot_open; then
    warn "The backup holds a mail provider ($a) but the mail slot is closed here: ./portcullis mail enable --provider none, then restore it from the Hub."
    return 1
  fi
  _restore_mail_hold "$a" || { warn "could not write the mail restore hold into hub_data"; return 1; }
  info "Restoring the mail provider from $a (the Hub voids every mail password first)..."
  rt_up_service --deps hub >/dev/null 2>&1 || { warn "the Hub didn't start for the mail provider's restore"; return 1; }
  ( _mail_hub_wait >/dev/null ) || { warn "the Hub didn't answer for the mail provider's restore"; return 1; }
  # A store restore can take long (L-d): its own wait, the op's start
  # answer kept out of the restore's output.
  ( MAIL_OP_WAIT="${MAIL_RESTORE_WAIT:-21600}" _mail_hub_op restore "$(jq -cn --arg a "$a" '{archive: $a}')" >/dev/null ) \
    || { warn "the Hub couldn't restore the mail provider from $a"; return 1; }
}

# _restore_mail_hold <archive> — hub_data/mail-restore-pending (0600,
# the Hub's uid): written before the Hub starts in a core restore; the Hub
# holds the wired provider's void while it exists and `hub mail restore`
# removes it.
_restore_mail_hold() {
  local full
  full="$(_volume_name hub_data)"
  [ -n "$full" ] || full="portcullis_hub_data"
  printf '%s\n' "$1" | ct_run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --user "$CT_UID_HUB:$CT_UID_HUB" -v "$full:/d" "$PORTCULLIS_HELPER_IMAGE" \
    sh -c 'umask 077 && cat > /d/mail-restore-pending'
}

# _restore_lost_devices_note — restore's last line (contract §8.1
# "Authenticator-app codes", T24): the restored Keycloak database brings
# back every authenticator app and passkey removed after the backup's date,
# a lost phone or key included, and the restored audit can't say which.
_restore_lost_devices_note() {
  warn "Authenticator apps and passkeys removed after this backup's date work again: remove the ones reported lost since then (People → person → Sign-in)."
}

# ── schedule ───────────────────────────────────────────────

# backup_schedule_systemd <on-calendar> <output-dir|""> — system units
# (docker: User=, After/Requires docker.service), or under rootless Podman
# the operator's user units (After/Requires podman.socket, no User=,
# WantedBy=default.target; they run while linger keeps the user manager up),
# or on Kubernetes system units with User= and no engine dependency but
# k3s.service when this host runs it (a remote cluster: none).
backup_schedule_systemd() {
  local cal="$1" out="$2" user offsite="" svc timer env_line="" after requires user_line wanted podman=false
  user="$(id -un)"
  if _rt_is_podman; then podman=true; fi
  if _rt_is_kube; then
    after="network-online.target" requires="" user_line="User=$user" wanted="timers.target"
    if systemctl cat k3s.service >/dev/null 2>&1; then after="$after k3s.service" requires="k3s.service"; fi
  elif [ "$podman" = true ]; then
    after="network-online.target podman.socket" requires="podman.socket" user_line="" wanted="default.target"
  else
    after="network-online.target docker.service" requires="docker.service" user_line="User=$user" wanted="timers.target"
  fi
  [ -z "${BACKUP_REPOSITORY:-}${PORTCULLIS_BACKUP_S3_URL:-}" ] || offsite=" --offsite"
  [ "$PORTCULLIS_ROOT" = "$PORTCULLIS_HOME" ] || env_line="Environment=PORTCULLIS_ROOT=$PORTCULLIS_ROOT"
  svc="$(cat <<EOF
# portcullis-backup.service — generated by ./portcullis backup schedule --systemd
[Unit]
Description=Portcullis backup$( [ -n "$offsite" ] && echo " (local + off-host, restic)" || echo " (local only: BACKUP_REPOSITORY is not set)")
Wants=network-online.target
After=$after
${requires:+Requires=$requires
}
[Service]
Type=oneshot
${user_line:+$user_line
}WorkingDirectory=$PORTCULLIS_ROOT
Environment=NO_COLOR=1
${env_line}
ExecStart=$PORTCULLIS_HOME/portcullis backup$offsite
# Client-cert / CA expiry and service health for the monitoring profile
# (runs even when the backup failed).
ExecStopPost=-$PORTCULLIS_HOME/portcullis status --textfile
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=2h
EOF
)"
  timer="$(cat <<EOF
# portcullis-backup.timer — generated by ./portcullis backup schedule --systemd
[Unit]
Description=Daily Portcullis backup

[Timer]
OnCalendar=$cal
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=$wanted
EOF
)"
  if [ -n "$out" ]; then
    mkdir -p "$out"
    printf '%s\n' "$svc" > "$out/portcullis-backup.service"
    printf '%s\n' "$timer" > "$out/portcullis-backup.timer"
    ok "Wrote $out/portcullis-backup.service and portcullis-backup.timer"
    if [ "$podman" = true ]; then
      cat <<EOF
Install (as $user, user units; linger must be on: sudo loginctl enable-linger $(_sq "$user")):
  mkdir -p ~/.config/systemd/user
  install -m 0644 $(_sq "$out/portcullis-backup.service") $(_sq "$out/portcullis-backup.timer") ~/.config/systemd/user/
  systemctl --user daemon-reload && systemctl --user enable --now portcullis-backup.timer
  systemctl --user start portcullis-backup.service   # run once now; journalctl --user -u portcullis-backup
EOF
      return 0
    fi
    cat <<EOF
Install (as root):
  install -m 0644 $(_sq "$out/portcullis-backup.service") $(_sq "$out/portcullis-backup.timer") /etc/systemd/system/
  systemctl daemon-reload && systemctl enable --now portcullis-backup.timer
  systemctl start portcullis-backup.service   # run once now; journalctl -u portcullis-backup
EOF
  else
    printf '%s\n\n%s\n' "$svc" "$timer"
  fi
}

# ── help / commands ────────────────────────────────────────

help_backup() {
  cat <<'EOF'
Usage: portcullis backup [--offsite] [--with-app-backups] [--list [--json]]
       portcullis backup verify [--local [DIR] | --snapshot ID]
       portcullis backup schedule --systemd [--on-calendar SPEC] [--output DIR]

Create a consistent backup in backups/<timestamp>/ (0700) while everything
keeps running: Vault raft snapshot, pg_dump of the Keycloak database,
LLDAP / Hub / ACME / domains (age-encrypted) volumes (SQLite via its online backup API), .env,
certs/, secrets/, config/ and config files, plus MANIFEST.json with the
sha256 of every file. Keeps the newest BACKUP_KEEP_LOCAL (7) local backups.

The Hub's app instance backups (hub_data's backups/; Kubernetes: the
hub-backups volume) are left out — they are backups already — except the
mail provider's archive this run takes; MANIFEST.json's app_backups says
so. --offsite uploads them as their own restic snapshot.
Records the run in monitoring/textfile/backup_local.prom (and
backup_offsite.prom), and whether offsite is configured and the backup
timer's next run in backup_config.prom (the Hub's Backups tab reads them).

The backup contains secrets/ — the Vault ROOT TOKEN and UNSEAL KEY — so it
can decrypt the CA and every secret. Protect it like the keys.

Options:
  --offsite   also upload it to the restic repository BACKUP_REPOSITORY,
              encrypted with BACKUP_PASSWORD (keep that password OFFLINE:
              without it the off-host copies are useless, with it they
              are the keys to everything), then apply the retention
              BACKUP_KEEP_DAILY/WEEKLY/MONTHLY (7/4/6). The Hub's instance
              backups go up first as their own snapshot (tag
              portcullis-app-backups, backup=<backup dir name>,
              domain=<domain>; restic dedups the unchanged archives), the
              backup after it; if either upload fails, --offsite fails and
              the run's snapshots are forgotten. The retention keeps the
              two as pairs
  --with-app-backups
              keep the Hub's instance backups inside the backup (hub_data;
              Kubernetes: hub_backups.tar.gz), as one archive with the rest
              (slow with large ones); --offsite then uploads no separate
              snapshot
  --list      list local backups (with --offsite: the restic snapshots;
              --json for restic's JSON)

Subcommands: verify, schedule, destination (see 'portcullis backup <sub> --help').
See docs/backups.md.
EOF
}

help_backup_destination() {
  cat <<'EOF'
Usage: portcullis backup destination set [--allow-rotating-addresses] <url> < credentials
       portcullis backup destination show
       portcullis backup destination test
       portcullis backup destination unset

Kubernetes only (spec §9.3): the install's one backup destination, an
S3-compatible bucket outside the cluster. Every core mechanism writes
there, each under its own prefix of <url>:
  core/      the `backup --offsite` archive (restic; BACKUP_REPOSITORY must
             then be unset or equal s3:<url>/core)
  cnpg/      Postgres WAL and base backups (CloudNativePG's barman-cloud
             plugin, in HA)
  longhorn/  Longhorn backups of the replicated volumes (in HA)
HA can't be turned on without it.

<url> is the bucket, path-style: https://<endpoint>[:port]/<bucket>[/<prefix>]
(AWS: https://s3.<region>.amazonaws.com/<bucket>/...). No credentials,
query or fragment in it.

set reads the credentials from STDIN ONLY (never an argument), one per
line:
  AWS_ACCESS_KEY_ID=...
  AWS_SECRET_ACCESS_KEY=...
  AWS_DEFAULT_REGION=...      (optional, default us-east-1)
writes PORTCULLIS_BACKUP_S3_URL into .env and the credentials into
secrets/backup-destination.env (0600; backed up with secrets/), runs
`test`, then syncs them to the cluster (Secret backup-destination in
cnpg-system and, with Longhorn, in longhorn-system). For example:
  printf 'AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n' "$K" "$S" \
    | ./portcullis backup destination set https://s3.example.org/bucket/portcullis
Then ./portcullis up applies it to the release.

The backup pods (Postgres' instances, Longhorn's manager and instance
managers) may reach only the destination: set, test and every up resolve
its name 5 times. Stable addresses: exactly those, on its port. Addresses
that rotate between lookups (AWS S3, R2, B2 and most CDN-fronted S3) are
refused unless set was given --allow-rotating-addresses (.env
PORTCULLIS_BACKUP_ALLOW_ROTATING=true): then the backup pods reach any
PUBLIC address on TCP 443 (never private, CGNAT, link-local or the
cluster's ranges), and status says so. An IPv4 address in the URL is
always stable.

show    the URL, its parts, the region and whether credentials are set
        (never a key)
test    writes one object under <url>/ and deletes it again (curl SigV4,
        curl >= 7.75; the key pair on curl's stdin)
unset   removes the URL, the credentials file and the cluster's copies (the
        bucket's contents are kept)
EOF
}

help_backup_verify() {
  cat <<'EOF'
Usage: portcullis backup verify [--snapshot ID]
       portcullis backup verify --local [DIR]

Off-host (default): `restic check` (reading BACKUP_VERIFY_READ_DATA = 10%
of the pack data), restore the latest snapshot (or ID) into a temporary
directory, then check it. --local checks a local backup instead (DIR,
default the newest in backups/). The checks:
  - every file matches MANIFEST.json, .env / secrets/ are complete
  - vault.snap is a raft snapshot (meta.json, state.bin, SHA256SUMS ok)
  - postgres.dump restores into a throwaway postgres container (no
    network) and contains the Keycloak realms
  - the LLDAP database opens, passes integrity_check and has users
  - every volume archive is readable
Exits non-zero if anything fails.
EOF
}

help_backup_schedule() {
  cat <<'EOF'
Usage: portcullis backup schedule --systemd [--on-calendar SPEC] [--output DIR]

Print (or write to DIR) a systemd service + timer that run
`portcullis backup --offsite` (just `backup` while BACKUP_REPOSITORY is
unset) as the current user, followed by `portcullis status --textfile`
(metrics for the monitoring profile). The user must be able to run docker.
Under rootless Podman (CONTAINER_RUNTIME=podman) they are the operator's
user units (~/.config/systemd/user, after podman.socket, no User=).
Needs .env (its CONTAINER_RUNTIME).

Options:
  --systemd           generate systemd units (the only scheduler supported)
  --on-calendar SPEC  systemd OnCalendar (default: *-*-* 03:15:00, plus up
                      to 30 minutes random delay)
  --output DIR        write portcullis-backup.service/.timer into DIR and
                      print the install commands
EOF
}

help_restore() {
  cat <<'EOF'
Usage: portcullis restore [--yes] [--allow-empty-lldap] <backup-dir>
       portcullis restore [--yes] [--allow-empty-lldap] [--without-app-backups] --from-offsite [SNAPSHOT]
       portcullis restore --from-offsite [SNAPSHOT] --app-backups-only
       portcullis restore --list [--offsite]

Stop Portcullis and restore a backup made by `portcullis backup` /
`upgrade`: .env, certs/, secrets/, config files, the Vault data (the raft
snapshot is restored into a fresh Vault, which then unseals with the
backed-up key), the Keycloak database (pg_restore into a fresh Postgres),
the LLDAP / Hub / ACME / domains volumes. Then everything is started again. The
backup's checksums are verified first. The current .env, secrets/ and
certs/ are saved to backups/pre-restore-<timestamp>/.

App projects with a container mounting hub_secrets (file sharing:
Samba) are taken down first (volumes kept) — a failure there
changes nothing — and are NOT started again: the restore voids every
file-share password. Start them again from the Hub.

A restore only ADDS the Hub's instance backups: none already on this
host is deleted or rewritten (an archive of the same name is kept as it
is). hub_data is replaced except its backups/, and the backup's own
instance backups (the mail provider's archive, a --with-app-backups
backup's, an older backup's) are added to it.

--from-offsite restores SNAPSHOT (default: latest) from BACKUP_REPOSITORY,
then adds its paired app-backups snapshot (tag portcullis-app-backups, the
same backup= and domain= tags) to the Hub's instance backups. A missing pair
only warns and the core restore goes on; restic failing there is an error
(the core restore still goes on, the command exits 1). Either message names
the command that redoes only that half:
  portcullis restore --from-offsite SNAPSHOT --app-backups-only
which adds the pair's files to this server's instance backups and touches
nothing else (the stack keeps running). --without-app-backups skips the
pair (a fast core-only restore).
On a new host without .env, export BACKUP_REPOSITORY, BACKUP_PASSWORD and
the provider credentials first (the .env comes from the backup).

Before starting Keycloak, restore checks LLDAP: if it has no users (the
backup had no lldap_data.tar.gz and the volume is empty) while the restored
Keycloak database has users, it stops with Postgres and Vault up and
nothing else started — Keycloak would delete those users' copies, passkeys
included, at their next lookup.

Options:
  -y, --yes          do not ask for confirmation
  --allow-empty-lldap  start even if LLDAP has no users (their Keycloak
                     copies and passkeys are then removed)
  --from-offsite     restore from the restic repository
  --without-app-backups
                     with --from-offsite: don't restore the app-backups
                     snapshot
  --app-backups-only with --from-offsite: restore only SNAPSHOT's paired
                     app-backups snapshot (adds files, nothing else)
  --list             list local backups (--offsite: restic snapshots)
EOF
}

cmd_backup() {
  local offsite=false list=false json=false sub="" snap="" ldir="" local_only=false systemd=false cal="*-*-* 03:15:00" out=""
  case "${1:-}" in
    verify|schedule) sub="$1"; shift ;;
    destination) shift; cmd_backup_destination "$@"; return ;;
  esac
  while [ $# -gt 0 ]; do
    case "$sub:$1" in
      *:-h|*:--help) if [ -n "$sub" ]; then "help_backup_$sub"; else help_backup; fi; return 0 ;;
      :--offsite) offsite=true ;;
      :--with-app-backups) BACKUP_WITH_APP_BACKUPS=true ;;
      :--list) list=true ;;
      :--json) json=true ;;
      verify:--snapshot) need_value "backup verify" "$1" "${2:-}"; snap="$2"; shift ;;
      verify:--local)
        local_only=true
        if [ -n "${2:-}" ] && [ "${2#-}" = "$2" ]; then ldir="$2"; shift; fi ;;
      schedule:--systemd) systemd=true ;;
      schedule:--on-calendar) need_value "backup schedule" "$1" "${2:-}"; cal="$2"; shift ;;
      schedule:--output) need_value "backup schedule" "$1" "${2:-}"; out="$2"; shift ;;
      *) usage_error "backup${sub:+ $sub}" "unknown argument: $1" ;;
    esac
    shift
  done
  case "$sub" in
    verify)
      [ "$local_only" = false ] || [ -z "$snap" ] || usage_error "backup verify" "--local and --snapshot are exclusive"
      if [ -n "$ldir" ]; then
        case "$ldir" in /*) ;; *) if [ -d "$PORTCULLIS_CALLER_PWD/$ldir" ]; then ldir="$PORTCULLIS_CALLER_PWD/$ldir"; else ldir="$PORTCULLIS_ROOT/$ldir"; fi ;; esac
      fi
      need_env
      backup_verify "$snap" "$ldir" "$local_only"
      return ;;
    schedule)
      [ "$systemd" = true ] || usage_error "backup schedule" "--systemd is required (the only scheduler supported)"
      # The units depend on the runtime (podman: user units).
      [ -f "$(env_file)" ] || fail "$(env_file) not found: backup schedule needs CONTAINER_RUNTIME from it (./portcullis init first)."
      env_load
      runtime_name >/dev/null
      backup_schedule_systemd "$cal" "$out"
      return ;;
  esac
  [ "$json" = false ] || { [ "$list" = true ] && [ "$offsite" = true ]; } || usage_error backup "--json only goes with --list --offsite"
  if [ "$list" = true ]; then
    if [ "$offsite" = true ]; then
      need_env
      if [ "$json" = true ]; then backup_snapshots --json; else backup_snapshots; fi
    else
      backup_list
    fi
    return 0
  fi
  need_env
  backup_create
  [ "$offsite" = false ] || backup_offsite "$BACKUP_LAST_DIR"
}

cmd_restore() {
  local yes=false dir="" offsite=false list=false snap="" tmp allow=false noapps=false appsonly=false core name dom
  while [ $# -gt 0 ]; do
    case "$1" in
      --list) list=true ;;
      --without-app-backups) noapps=true ;;
      --app-backups-only) appsonly=true ;;
      --offsite) offsite=true ;;
      --from-offsite) offsite=true ;;
      -y|--yes) yes=true ;;
      --allow-empty-lldap) allow=true ;;
      -h|--help) help_restore; return 0 ;;
      -*) usage_error restore "unknown option: $1" ;;
      *) [ -z "$dir" ] || usage_error restore "unexpected argument: $1"; dir="$1" ;;
    esac
    shift
  done
  if [ "$list" = true ]; then
    if [ "$offsite" = true ]; then need_env; backup_snapshots; else backup_list; fi
    return 0
  fi
  [ "$noapps" = false ] || [ "$offsite" = true ] || usage_error restore "--without-app-backups goes with --from-offsite (a local backup's own instance backups are added, never deleting any)"
  [ "$appsonly" = false ] || [ "$offsite" = true ] || usage_error restore "--app-backups-only goes with --from-offsite <snapshot>"
  [ "$appsonly" = false ] || [ "$noapps" = false ] || usage_error restore "--app-backups-only and --without-app-backups are exclusive"
  if [ "$appsonly" = true ]; then
    # Only the pair, added to this server's instance backups: the stack
    # stays as it is.
    need_env
    _restic_require
    restore_app_backups_only "${dir:-latest}"
    return
  fi
  if [ "$offsite" = true ]; then
    snap="${dir:-latest}"
    # A new host has no .env yet: BACKUP_* come from the environment.
    [ ! -f "$(env_file)" ] || env_load
    require_cmd docker jq
    tmp="$BACKUP_ROOT/offsite-$(date +%Y%m%d-%H%M%S)"
    _restic_require
    # The runtime before the first docker call (restic runs in a container).
    if [ -f "$(env_file)" ]; then need_env; fi
    restore_runtime_from_host
    # The core snapshot by id (latest resolved once): the restore and its
    # app-backups pair are the same snapshot's.
    read -r core name dom < <(_restic_core_snapshot "$snap" || true) || true
    [ -n "${core:-}" ] || fail "no core snapshot $snap in $BACKUP_REPOSITORY (or restic failed): ./portcullis restore --list --offsite lists them"
    info "Restoring snapshot $core from $BACKUP_REPOSITORY into $tmp..."
    dir="$(_restic_restore_to "$core" "$tmp")"
    _restore_app_pair "$dir" "$noapps" "$core" "$name" "$dom"
    backup_restore "$dir" "$yes" "$allow"
    _restore_app_outcome
    _restore_mail_outcome
    return
  fi
  [ -n "$dir" ] || usage_error restore "expected <backup-dir> or --from-offsite (see --list)"
  # Relative paths: from where the command was run, else from the checkout.
  case "$dir" in
    /*) ;;
    *) if [ -d "$PORTCULLIS_CALLER_PWD/$dir" ]; then dir="$PORTCULLIS_CALLER_PWD/$dir"; else dir="$PORTCULLIS_ROOT/$dir"; fi ;;
  esac
  need_env
  restore_runtime_from_host
  backup_restore "$dir" "$yes" "$allow"
  _restore_app_outcome
  _restore_mail_outcome
}
