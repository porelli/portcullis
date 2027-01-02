#!/usr/bin/env bash
#
# Tests for ./portcullis argument parsing and dispatch: help output, every
# command's --help, usage errors (exit 2), and `init --env-only`. No Docker:
# a stub `docker` on PATH fails loudly if anything tries to use it.
#
# Run: bash tests/test_cli.sh
#
set -uo pipefail

# The shell environment wins over .env (like docker compose): make sure
# the caller's (e.g. CI's workflow-level) settings cannot leak in.
unset PORTCULLIS_DOMAIN VAULT_ADDR VAULT_TOKEN COMPOSE_FILE KEYCLOAK_URL

HERE="$(cd "$(dirname "$0")" && pwd)"
CLI="$HERE/../portcullis"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
t_pass() { PASS=$((PASS + 1)); echo "ok   - $*"; }
t_fail() { FAIL=$((FAIL + 1)); echo "FAIL - $*"; }
expect_eq() { if [ "$2" = "$3" ]; then t_pass "$1"; else t_fail "$1 (got '$2', want '$3')"; fi; }
file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

mkdir -p "$WORK/bin"
# The engine's /version components (runtime_check): a Docker Engine.
cat > "$WORK/stub-version" <<'STUBV'
[ "$1 $3" = "version {{json .Server.Components}}" ] && { echo '[{"Name":"Engine","Version":"29.0.0"}]'; exit 0; }
STUBV
# Only the engine's version answers (runtime_check, not logged); anything
# else is logged and fails loudly.
{ printf '#!/usr/bin/env bash\n'; cat "$WORK/stub-version"; cat <<'STUB'
echo "docker must not be called: $*" >&2
echo "$*" >> "$STUB_CALLS"
exit 99
STUB
} > "$WORK/bin/docker"
chmod +x "$WORK/bin/docker"
# Only the version answers; nothing else is logged (version with an .env).
mkdir -p "$WORK/quietbin"
{ printf '#!/usr/bin/env bash\n'; cat "$WORK/stub-version"; printf 'exit 1\n'; } > "$WORK/quietbin/docker"
chmod +x "$WORK/quietbin/docker"
# runtime_detect's rootful socket: a real unix socket here (the main stub
# answers as a Docker Engine), never the host's.
python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$WORK/docker.sock"
export RT_DOCKER_SOCK="$WORK/docker.sock"
# No engine at all: every call (the version too) is logged and fails.
mkdir -p "$WORK/noengine"
cat > "$WORK/noengine/docker" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$STUB_CALLS_NOENGINE"
exit 99
STUB
chmod +x "$WORK/noengine/docker"
export PATH="$WORK/bin:$PATH" STUB_CALLS="$WORK/docker-calls"
# An empty root: commands must not touch the real checkout.
export PORTCULLIS_ROOT="$WORK/root"
mkdir -p "$PORTCULLIS_ROOT"
unset PORTCULLIS_DOMAIN ACME_EMAIL DNS_PROVIDER CLOUDFLARE_API_TOKEN

# run <args...> — sets RC, OUT (stdout), ERR (stderr). stdin is /dev/null.
run() {
  RC=0
  "$CLI" "$@" >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?
  OUT="$(cat "$WORK/out")"; ERR="$(cat "$WORK/err")"
}

# ── top-level help / dispatch ──
run help;    expect_eq "help exits 0" "$RC" 0
HELP="$OUT"
run --help;  expect_eq "--help exits 0" "$RC" 0
expect_eq "--help == help" "$OUT" "$HELP"
run;         expect_eq "no command exits 2" "$RC" 2
expect_eq "no command prints help on stderr" "$ERR" "$HELP"
run frobnicate; expect_eq "unknown command exits 2" "$RC" 2
case "$ERR" in *"unknown command 'frobnicate'"*) t_pass "unknown command message" ;; *) t_fail "unknown command message: $ERR" ;; esac

# init --help names every DNS provider `dns setup` supports (stack.sh DNS_PROVIDERS).
run init --help
INIT_PROVIDERS="$(printf '%s\n' "$OUT" | sed -n '/--dns-provider NAME/,/another lego provider/p' | tr -s ' |\n' '\n\n\n' | sort -u | paste -sd' ' -)"
for p in $(sed -n 's/^DNS_PROVIDERS="\(.*\)"$/\1/p' "$HERE/../scripts/lib/stack.sh"); do
  case " $INIT_PROVIDERS " in *" $p "*) t_pass "init --help lists the DNS provider $p" ;; *) t_fail "init --help misses the DNS provider $p" ;; esac
done

# Every command listed in `portcullis help` must answer --help with its usage.
COMMANDS="$(printf '%s\n' "$HELP" | sed -n 's/^  \([a-z][a-z -]*[a-z]\)  .*/\1/p')"
expect_eq "help lists 72 commands" "$(printf '%s\n' "$COMMANDS" | wc -l | tr -d ' ')" 72
for c in "host enable" "host disable" "host status" "host run" "host reboot" "host clear-hold"; do
  case "$HELP" in *"  $c  "*) t_pass "help lists $c" ;; *) t_fail "help misses $c" ;; esac
done
# plan Tasks 30 / 31 (Task 30 review M6): the cluster-node and HA commands.
for c in "node add" "node list" "node remove" "node revoke" "ha status" "ha enable" "ha repair-replicas" "ha maintenance"; do
  case "$HELP" in *"  $c  "*) t_pass "help lists $c" ;; *) t_fail "help misses $c" ;; esac
done
while IFS= read -r c; do
  # shellcheck disable=SC2086
  run $c --help
  expect_eq "'$c --help' exits 0" "$RC" 0
  case "$OUT" in "Usage: portcullis $c"*) t_pass "'$c --help' shows its usage" ;; *) t_fail "'$c --help' output: ${OUT%%$'\n'*}" ;; esac
  sub_help="$OUT"
  # shellcheck disable=SC2086
  run help $c
  expect_eq "'help $c' == '$c --help'" "$RC:$OUT" "0:$sub_help"
done <<< "$COMMANDS"

# Every --help works with no engine (and never asks one), even next to an
# .env without CONTAINER_RUNTIME.
NE_ROOT="$WORK/ne-root"
mkdir -p "$NE_ROOT"
echo 'PORTCULLIS_DOMAIN=ne.example' > "$NE_ROOT/.env"
NE_BAD=""
: > "$WORK/noengine-calls"
while IFS= read -r c; do
  # shellcheck disable=SC2086
  PATH="$WORK/noengine:$PATH" PORTCULLIS_ROOT="$NE_ROOT" STUB_CALLS_NOENGINE="$WORK/noengine-calls" \
    "$CLI" $c --help >/dev/null 2>&1 </dev/null || NE_BAD="$NE_BAD $c"
done <<< "$COMMANDS"
expect_eq "every --help works with no engine" "$NE_BAD" ""
expect_eq "every --help works with no engine: the engine was never asked" "$(cat "$WORK/noengine-calls")" ""
run init --help
case "$OUT" in *"--runtime docker|podman"*"CONTAINER_RUNTIME"*"never switched"*) t_pass "init --help documents --runtime" ;; *) t_fail "init --help lacks --runtime" ;; esac

for g in vault pki keycloak oidc dns cert config signin vpn mail node ha host; do
  run "$g";        expect_eq "'$g' without subcommand exits 2" "$RC" 2
  run "$g" --help; expect_eq "'$g --help' exits 0" "$RC" 0
  run "$g" bogus;  expect_eq "'$g bogus' exits 2" "$RC" 2
done

# ── usage errors (all before .env / docker are needed) ──
while IFS='|' read -r args want; do
  # shellcheck disable=SC2086
  run $args
  expect_eq "'$args' exits 2" "$RC" 2
  case "$ERR" in *"$want"*) t_pass "'$args' says: $want" ;; *) t_fail "'$args' stderr: $ERR" ;; esac
done <<'EOF'
status --bogus|unknown argument: --bogus
up extra|unknown argument: extra
down -v|unknown argument: -v
upgrade --dry-run|unknown argument: --dry-run
upgrade --migrate-vault|unknown argument: --migrate-vault
backup now|unknown argument: now
backup --frob|unknown argument: --frob
backup --json|--json only goes with --list --offsite
backup verify --frob|unknown argument: --frob
backup verify --snapshot|--snapshot needs a value
backup verify --local x --snapshot y|exclusive
backup schedule|--systemd is required
backup schedule --systemd --on-calendar|--on-calendar needs a value
backup schedule --cron|unknown argument: --cron
restore|expected <backup-dir> or --from-offsite
backup destination|expected set, show, test or unset
backup destination bogus|unknown subcommand: bogus
backup destination set|expected <url> (the credentials come from stdin)
backup destination set --allow-rotating-addresses|expected <url> (the credentials come from stdin)
backup destination set https://s3.example.org/b AKIASECRET|the credentials come from stdin, never argv
backup destination set --allow-rotating-addresses https://s3.example.org/b AKIASECRET|the credentials come from stdin, never argv
backup destination set https://s3.example.org/b --allow-rotating-addresses AKIASECRET|the credentials come from stdin, never argv
backup destination show extra|unknown argument: extra
restore a b|unexpected argument: b
restore --frob|unknown option: --frob
restore --without-app-backups backups/x|--without-app-backups goes with --from-offsite
restore --app-backups-only backups/x|--app-backups-only goes with --from-offsite
restore --from-offsite --app-backups-only --without-app-backups|--app-backups-only and --without-app-backups are exclusive
backup verify --with-app-backups|unknown argument: --with-app-backups
version --bogus|unknown argument: --bogus
status --json --bogus|unknown argument: --bogus
init --domain|--domain needs a value
init --domain --email|--domain needs a value
init --frob|unknown argument: --frob
init --runtime|--runtime needs a value
init --runtime lxc|--runtime must be docker, podman or kubernetes
init --runtime docker --kube-context ci|--kube-context goes with --runtime kubernetes
init --kube-context|--kube-context needs a value
vault init --rotate-enroll-secret|unknown argument
pki setup --with-server-certs|unknown argument
cert enroll|expected <username> [email]
cert enroll a b c|expected <username> [email]
cert enroll 'bad;user'|invalid username
cert enroll --slot|--slot needs a value
cert revoke|expected exactly one <serial>
cert revoke a b|expected exactly one <serial>
cert revoke --force x|unknown option: --force
cert list --revoked|unknown option: --revoked
cert sync now|unexpected argument: now
config apply --force|unknown argument
config init --remote|--remote needs a value
config init --remote a --from b|mutually exclusive
dns setup --fix|unknown argument
dns plan --bogus|unknown argument
dns check --bogus|unknown argument
dns setup --only x|--only
dns setup --only|--only needs a value
dns setup --check|dns check
dns plan --yes|unknown argument
keycloak configure --wipe|unknown argument
oidc register now|unknown argument
invite|missing <user>
invite a b|one user only
invite --ttl|--ttl needs a value
invite a --to ftp://x|--to must be hub, portal or an https URL
invite 'bad;user'|invalid user name
invite a --frob|unknown option: --frob
lldap-ui now|unknown argument: now
signin reset-core --force|unknown argument: --force
kube check --now|unknown argument: --now
kube frob|unknown subcommand: frob
node frob|unknown subcommand: frob
node add|expected <id>
node add Bad|invalid node id: Bad
node add n4 n5|unexpected argument: n5
node add n4 --role boss|--role must be server or agent
node add n4 --class huge|--class must be small, home or cloud
node add n4 --site Main|--site must match
node add n4 --role|--role needs a value
node add n4 --code pcj2.x|unknown option: --code
node list now|unexpected argument: now
node list --all|unknown option: --all
node remove|expected <id>
node remove x;y|invalid node id
node remove n4 n5|unexpected argument: n5
node revoke|expected <id>
node revoke n4 --force|unknown option: --force
ha frob|unknown subcommand: frob
ha status now|unexpected argument: now
ha status --yes|unknown option: --yes
ha enable --force|unknown option: --force
ha enable --json|unknown option: --json
ha repair-replicas --json|unknown option: --json
ha repair-replicas now|unexpected argument: now
ha maintenance|expected <node> on|off
ha maintenance n2|expected <node> on|off
ha maintenance n2 up|expected <node> on|off
ha maintenance x;y on|invalid node id
ha maintenance n2 off --confirm|--confirm goes with on
ha maintenance n2 on --yes|unknown option: --yes
ha maintenance n2 on extra|unexpected argument: extra
signin reset-core|no terminal to confirm on: pass --yes
vpn init extra|unexpected argument: extra
vpn init --builtin|--builtin needs a value
vpn init --builtin maybe|--builtin must be on or off
vpn init --port 0|--port must be a UDP port number
vpn init --port x|--port must be a UDP port number
vpn init --subnet 10.213.0.1/22|--subnet must be an IPv4 network
vpn init --subnet 10.213.0.0/31|--subnet must be an IPv4 network
vpn init --subnet fd00::/64|--subnet must be an IPv4 network
vpn init --frob|unknown option: --frob
vpn mode|expected apps, admin or server
vpn mode everything|expected apps, admin or server
vpn mode apps admin|expected apps, admin or server
vpn mode server --public-enrol maybe|--public-enrol must be true or false
vpn mode server --public-enrol|--public-enrol needs a value
vpn builtin|expected on or off
vpn builtin maybe|expected on or off
vpn add-device alice|expected <user> <name>
vpn add-device 'Bad;user' phone|invalid user name
vpn add-device alice phone extra|expected <user> <name>
vpn devices --user|--user needs a value
vpn devices --user Alice|invalid user name
vpn devices bob|unexpected argument: bob
vpn revoke|expected exactly one <device-id>
vpn revoke a b|expected exactly one <device-id>
vpn revoke 'x;y'|invalid device id
vpn revoke --all|unknown option: --all
link frob|unknown subcommand: frob
link init extra|unexpected argument: extra
link init --port|--port needs a value
link init --port 0|--port must be a UDP port number
link init --port 70000|--port must be a UDP port number
link init --subnet 10.214.0.0/24|unknown option: --subnet
link status --frob|unknown option: --frob
link status now|unexpected argument: now
worker frob|unknown subcommand: frob
worker join --runtime|--runtime needs a value
worker join --runtime lxc|--runtime must be docker or podman
worker join --code x|unknown option: --code
worker status --frob|unknown option: --frob
worker status now|unexpected argument: now
worker upgrade now|unexpected argument: now
worker leave now|unexpected argument: now
worker stop|expected exactly one <instance>
worker stop a b|expected exactly one <instance>
worker start 'Bad;id'|invalid instance id
mail enable --lan-only maybe|--lan-only must be true or false
mail enable --hostname Mail.Example|--hostname must be a lowercase host name
mail enable --hostname|--hostname needs a value
mail enable extra|unexpected argument: extra
mail enable --frob|unknown option: --frob
mail enable --provider postfix|--provider must be stalwart or none
mail enable --rotate-key|unknown option: --rotate-key
mail disable now|unexpected argument: now
mail schedule|--systemd is required
mail schedule --systemd --out|--out needs a value
mail test|--to <address> is required
mail test --to nobody|--to <address> is required
mail dkim|expected: dkim rotate <domain>
mail dkim rotate|expected: dkim rotate <domain>
mail export|expected exactly one <former-id>
mail export alice|invalid former id
mail cert x|unexpected argument: x
mail rotate --now|unknown option: --now
mail restore-hold|expected: restore-hold clear
mail restore-hold drop|expected: restore-hold clear
mail restore-hold clear --force|unknown option: --force
EOF

# ── mail (contract §19.12, M9): refused on Kubernetes, and on rootless
# Podman unless unprivileged ports start at 25 — before any engine call ──
MR="$WORK/mail-root"
mkdir -p "$MR"
printf 'PORTCULLIS_DOMAIN=mail.example\nCONTAINER_RUNTIME=kubernetes\nPORTCULLIS_KUBE_CONTEXT=ci\nDNS_PROVIDER=cloudflare\n' > "$MR/.env"
: > "$WORK/mail-calls"
for c in "mail enable --yes" "mail disable --yes" "mail cert" "mail rotate" "mail status"; do
  RC=0
  # shellcheck disable=SC2086
  PATH="$WORK/noengine:$PATH" STUB_CALLS_NOENGINE="$WORK/mail-calls" PORTCULLIS_ROOT="$MR" "$CLI" $c >/dev/null 2>"$WORK/err" </dev/null || RC=$?
  expect_eq "$c on kubernetes → exit 1 with the text" "$RC:$(grep -c "mail isn't available on Kubernetes yet (Docker or rootless Podman only)" "$WORK/err")" "1:1"
done
expect_eq "mail on kubernetes: no engine call" "$(cat "$WORK/mail-calls")" ""
echo 25 > "$WORK/port-start25"
for args in "mail enable --yes --lan-only true" "mail enable --yes"; do
  printf 'PORTCULLIS_DOMAIN=mail.example\nCONTAINER_RUNTIME=podman\nDNS_PROVIDER=cloudflare\nMAIL_SUBMISSION_LAN_ONLY=true\n' > "$MR/.env"
  RC=0
  # shellcheck disable=SC2086
  PATH="$WORK/noengine:$PATH" STUB_CALLS_NOENGINE="$WORK/mail-calls" RT_PROC_PORT_START="$WORK/port-start25" PORTCULLIS_ROOT="$MR" \
    "$CLI" $args >/dev/null 2>"$WORK/err" </dev/null || RC=$?
  expect_eq "$args on rootless Podman with LAN-only → refused (the client address is rewritten)" \
    "$RC:$(grep -c "LAN-only needs the real client address; rootless Podman rewrites it" "$WORK/err")" "1:1"
done
printf 'PORTCULLIS_DOMAIN=mail.example\nCONTAINER_RUNTIME=podman\nDNS_PROVIDER=cloudflare\n' > "$MR/.env"
echo 80 > "$WORK/port-start"
RC=0; PATH="$WORK/noengine:$PATH" STUB_CALLS_NOENGINE="$WORK/mail-calls" RT_PROC_PORT_START="$WORK/port-start" PORTCULLIS_ROOT="$MR" \
  "$CLI" mail enable --yes >/dev/null 2>"$WORK/err" </dev/null || RC=$?
expect_eq "mail enable on podman with port start 80 → refused naming net.ipv4.ip_unprivileged_port_start=25" \
  "$RC:$(grep -c 'sysctl -w net.ipv4.ip_unprivileged_port_start=25' "$WORK/err"):$(cat "$WORK/mail-calls")" "1:1:"

# ── no secret on a command line (CLAUDE.md: stdin, -H @<(...), key=-, jq
# --rawfile / env.X) ── lines marked "secret-argv-ok" are reviewed exceptions.
ARGV_RE='--from-literal|--set(-string|-json)?[ =][^ ]*(secrets/|\$\(cat|PASSWORD|SECRET|TOKEN|SEED)|--arg(json)? [A-Za-z_]+ "?\$\(cat|--arg(json)? [A-Za-z_]+ "?\$\{?[A-Za-z_]*(PASSWORD|SECRET|TOKEN|PASS|SEED)\b|--(admin-)?password[ =]"?\$|--token[ =]"?\$|(PASSWORD|SECRET|TOKEN|SEED)=[^ ]*\$\(cat |(-e|--env)[ =]"?LLDAP_KEY_SEED=|LLDAP_KEY_SEED=[^ ]*\$|K3S_TOKEN=|--new-token|--agent-token[ =]'
HITS="$(grep -nE -e "$ARGV_RE" "$HERE/../portcullis" "$HERE"/../scripts/lib/*.sh "$HERE/../nodeadm/join.sh" | grep -v 'secret-argv-ok' | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' || true)"
expect_eq "no secrets on argv in the CLI" "$HITS" ""
# HA (Task 17): the grep covers the k3s installer (the token reaches k3s as
# --token-file only, the mesh key through wg-quick's PostUp file).
expect_eq "the argv grep covers scripts/lib/kube_install.sh" "$(printf '%s\n' "$HERE"/../scripts/lib/*.sh | grep -c '/kube_install\.sh$')" 1
# HA (Task 21): and nodeadm's join script (the join code from /dev/tty or a
# 0600 --code-file, to the nodeagent on stdin) and scripts/lib/node.sh
# (the server token and nodeadm's bearer through --from-file).
expect_eq "the argv grep covers nodeadm/join.sh and scripts/lib/node.sh" \
  "$(grep -cE '^HITS=.*/nodeadm/join\.sh"' "$0"):$(printf '%s\n' "$HERE"/../scripts/lib/*.sh | grep -c '/node\.sh$')" "1:1"
# join.sh: the code never on argv (an argument is refused), read with echo
# off or from a root-owned 0600 file, and given to the nodeagent on stdin.
JS="$HERE/../nodeadm/join.sh"
expect_eq "join.sh reads the code with echo off, checks --code-file's mode/owner, pipes it to nodeagent join" \
  "$(grep -c 'stty -echo </dev/tty' "$JS"):$(grep -c '"600 0"' "$JS"):$(grep -c 'nodeagent" join < "$work/code"' "$JS")" "1:1:1"
OUT="$(sh "$JS" pcj2.secret 2>&1; echo "rc=$?")"
case "$OUT" in *"the join code is a secret"*"rc=2") t_pass "join.sh refuses the code as an argument (exit 2)" ;; *) t_fail "join.sh argv: $OUT" ;; esac
# Piped, it runs the copy it verified (review M4): fetched, checked, exec'd
# with the code in its 0600 file; the internal --parent-work names only a
# join work directory.
expect_eq "join.sh piped: the verified download is what runs (exec after the sha256 check)" \
  "$(grep -c '^  exec sh "$work/join.sh" --code-file "$work/code" --parent-work "$work" ${hostcare:+--hostcare}$' "$JS"):$(awk '/curl .*"\$work\/join.sh"/{c=NR} /exec sh "\$work\/join.sh"/{e=NR} /sha256sum "\$work\/join.sh"/{v=NR} END{print (c<v && v<e) ? "ordered" : "unordered"}' "$JS")" "1:ordered"
OUT="$(sh "$JS" --parent-work /etc 2>&1; echo "rc=$?")"
case "$OUT" in *"rc=2"|*"run it as root"*"rc=1") t_pass "join.sh: --parent-work outside a join work directory is refused (or root is asked first)" ;; *) t_fail "join.sh parent-work: $OUT" ;; esac

# Host care (contract §20.3, P5): join.sh run for real with fake id / uname /
# stat / curl / sha256sum / install (a copy of it with AGENT_DIR moved): the
# nodeagent's and hostcare's "binaries" are what the fake curl serves.
HJ="$WORK/hj"; mkdir -p "$HJ/bin" "$HJ/dl"
sed "s|^AGENT_DIR=.*|AGENT_DIR=$HJ/agent|" "$JS" > "$HJ/join.sh"
printf '#!/bin/sh\necho 0\n' > "$HJ/bin/id"
printf '#!/bin/sh\necho x86_64\n' > "$HJ/bin/uname"
printf '#!/bin/sh\nif [ -d "$3" ]; then echo "700 0"; else echo "600 0"; fi\n' > "$HJ/bin/stat"
printf '#!/bin/sh\nprintf "%%s  %%s\\n" "$(openssl dgst -sha256 -r "$1" | cut -d" " -f1)" "$1"\n' > "$HJ/bin/sha256sum"
cat > "$HJ/bin/curl" <<'CURL'
#!/bin/sh
out="" url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; https://*) url="$1" ;; esac; shift; done
echo "curl $url" >> "$HJ/log"
cp "$HJ/dl/${url##*/}" "$out"
CURL
cat > "$HJ/bin/install" <<'INST'
#!/bin/sh
echo "install $*" >> "$HJ/log"
while [ $# -gt 2 ]; do shift; done
cp "$1" "$2" && chmod 755 "$2"
INST
cat > "$HJ/dl/nodeagent-amd64" <<'AGENT'
#!/bin/sh
echo "nodeagent $*" >> "$HJ/log"
if [ "$1 $2" = "hostcare enable" ]; then
  echo "staged $4 mode=$(ls -l "$4" | cut -c1-10) content=$(cat "$4") agentdir_hostcare=$([ -e "$HJ/agent/hostcare" ] && echo present || echo absent)" >> "$HJ/log"
  [ ! -f "$HJ/enable-fails" ] || exit 6
fi
AGENT
printf 'HOSTCARE-BINARY' > "$HJ/dl/hostcare-amd64"
cp "$HJ/join.sh" "$HJ/dl/join.sh"
chmod +x "$HJ"/bin/*
hj_sha() { openssl dgst -sha256 -r "$1" | cut -d' ' -f1; }
# hj_code <hostcare sha | none> → the join code file.
hj_code() {
  printf 'pcj2.%s' "$(jq -nc --arg s "$(hj_sha "$HJ/join.sh")" --arg a "$(hj_sha "$HJ/dl/nodeagent-amd64")" --arg h "$1" \
    '{v: 2, kind: "cluster", endpoint: "https://example.org/node", script_sha256: $s, agent_sha256: {amd64: $a, arm64: $a}}
     + (if $h == "none" then {} else {hostcare_sha256: {amd64: $h, arm64: $h}} end)' | tr -d '\n' | base64 | tr -d '\n=' | tr '+/' '-_')" > "$HJ/code"
}
# hj_run [args…] — run it from its file; sets OUT (ending rc=N).
hj_run() {
  rm -rf "$HJ/agent" "$HJ/log"; : > "$HJ/log"
  OUT="$(export PATH="$HJ/bin:$PATH" HJ; sh "$HJ/join.sh" --code-file "$HJ/code" "$@" </dev/null 2>&1; echo "rc=$?")"
}
hj_staged() { sed -n 's/^staged \([^ ]*\) .*/\1/p' "$HJ/log"; }
HC_SHA="$(hj_sha "$HJ/dl/hostcare-amd64")"
hj_code "$HC_SHA"; hj_run --hostcare
expect_eq "join_sh_hostcare_stages_binary: downloaded, staged 0600 (never at AGENT_DIR/hostcare), handed to hostcare enable --binary-file" \
  "$(printf '%s' "$OUT" | tail -n1):$(grep -c '^curl https://example.org/node/hostcare-amd64$' "$HJ/log"):$(grep -c '^staged .* mode=-rw------- content=HOSTCARE-BINARY agentdir_hostcare=absent$' "$HJ/log")" "rc=0:1:1"
expect_eq "join_sh_hostcare_stages_binary: the staged file is gone afterwards, AGENT_DIR holds the nodeagent alone" \
  "$([ -n "$(hj_staged)" ] && [ ! -e "$(hj_staged)" ] && echo gone):$(ls "$HJ/agent" | tr '\n' ' ')" "gone:nodeagent "
expect_eq "join_sh_hostcare_flag_turns_node_on: hostcare enable --binary-file after the join" \
  "$(grep '^nodeagent ' "$HJ/log" | sed 's/--binary-file .*/--binary-file FILE/' | tr '\n' '|')" "nodeagent join|nodeagent hostcare enable --binary-file FILE|"
hj_run
expect_eq "join_sh_without_hostcare_flag_leaves_off: no hostcare download, file or nodeagent hostcare call" \
  "$(printf '%s' "$OUT" | tail -n1):$(grep -c 'hostcare' "$HJ/log"):$([ -e "$HJ/agent/hostcare" ] && echo present || echo absent):$(grep -c '^nodeagent join$' "$HJ/log")" "rc=0:0:absent:1"
expect_eq "join_sh_without_hostcare_flag_leaves_off: join.sh never names nodeagent's host-care directory" \
  "$(grep -c '/var/lib/portcullis' "$JS")" "0"
hj_code "$(printf '0%.0s' $(seq 64))"; hj_run --hostcare
expect_eq "join_sh_refuses_bad_hostcare_sha: nothing installed, not even nodeagent" \
  "$(printf '%s' "$OUT" | tail -n1):$(printf '%s' "$OUT" | grep -c "hostcare-amd64 doesn't match the join code's hostcare_sha256: nothing was installed"):$(grep -c '^install \|^nodeagent ' "$HJ/log"):$([ -e "$HJ/agent" ] && echo present || echo absent)" "rc=1:1:0:absent"
for flag in "" --hostcare; do
  hj_code none; hj_run $flag
  expect_eq "join_sh_refuses_code_without_hostcare_sha ${flag:-(no option)}: refused before any download" \
    "$(printf '%s' "$OUT" | tail -n1):$(printf '%s' "$OUT" | grep -c 'this join code predates host care: make a new one with ./portcullis node add'):$(cat "$HJ/log")" "rc=1:1:"
done
touch "$HJ/enable-fails"; hj_code "$HC_SHA"; hj_run --hostcare
expect_eq "join.sh: hostcare enable fails → its exit code, the staged file gone, the hint" \
  "$(printf '%s' "$OUT" | tail -n1):$(printf '%s' "$OUT" | grep -c 'the node joined, but host care'):$([ ! -e "$(hj_staged)" ] && echo gone)" "rc=6:1:gone"
rm -f "$HJ/enable-fails"; : > "$HJ/log"; rm -rf "$HJ/agent"
OUT="$(export PATH="$HJ/bin:$PATH" HJ; sh -s -- --code-file "$HJ/code" --hostcare < "$HJ/join.sh" 2>&1; echo "rc=$?")"
expect_eq "join.sh piped with --hostcare: the verified copy keeps the option" \
  "$(printf '%s' "$OUT" | tail -n1):$(grep -c '^curl https://example.org/node/join.sh$' "$HJ/log"):$(grep -c '^nodeagent hostcare enable ' "$HJ/log")" "rc=0:1:1"
hj_run --hostcare=yes
expect_eq "join.sh: an unknown option stays refused" "$(printf '%s' "$OUT" | tail -n1):$(cat "$HJ/log")" "rc=2:"
# Container root is the operator under rootless Podman: an operator-owned
# file is chowned to ct_operator_id, never $(id -u) (a subuid there).
# Contract §6: the engine socket reaches only the two socket proxies, from
# PORTCULLIS_ENGINE_SOCKET (rootless Podman's user socket) or Docker's.
ROOT_DIR_SOCK="$(cd "$HERE/.." && pwd)"
expect_eq "the engine-socket mount appears exactly twice in docker-compose.yml" \
  "$(grep -cF -- '- ${PORTCULLIS_ENGINE_SOCKET:-/var/run/docker.sock}:/var/run/docker.sock:ro' "$ROOT_DIR_SOCK/docker-compose.yml")" 2
expect_eq "no literal /var/run/docker.sock:/var/run/docker.sock mount anywhere" \
  "$(git -C "$ROOT_DIR_SOCK" grep -nF '/var/run/docker.sock:/var/run/docker.sock' -- . ':!tests/test_cli.sh' || true)" ""
# The SELinux overlay never labels the checkout, secrets/, backups/ or .env
# (or a parent of them): an escaped container_t process could read every
# secret. selinux_bad_sources <file> — each offending labelled source.
selinux_bad_sources() {
  sed -n 's/.*source: *\([^,}]*\).*selinux: *[zZ].*/\1/p' "$1" | while IFS= read -r src; do
    src="${src%/}"
    case "$src" in
      .|./secrets|./backups|./.env|.env|..|../*|/*|*/..|*/../*|"") echo "$src" ;;
      ./*) ;;
      *) echo "$src" ;;
    esac
  done
}
expect_eq "the SELinux overlay labels no checkout root, secrets/, backups/, .env or a parent" \
  "$(selinux_bad_sources "$ROOT_DIR_SOCK/docker-compose.podman-selinux.yml")" ""
expect_eq "the host-care SELinux overlay labels no checkout root, secrets/, backups/, .env or a parent" \
  "$(selinux_bad_sources "$ROOT_DIR_SOCK/docker-compose.hostcare.podman-selinux.yml"):$(grep -c 'selinux: Z' "$ROOT_DIR_SOCK/docker-compose.hostcare.podman-selinux.yml")" ":2"
printf '%s\n' '      - {type: bind, source: ., target: /p, bind: {selinux: z}}' '      - {type: bind, source: ./secrets/, target: /s, bind: {selinux: Z}}' \
  '      - {type: bind, source: ./backups, target: /b, bind: {selinux: z}}' '      - {type: bind, source: ./.env, target: /e, bind: {selinux: Z}}' \
  '      - {type: bind, source: .., target: /u, bind: {selinux: z}}' '      - {type: bind, source: ./secrets/hub/core.env, target: /ok, bind: {selinux: Z}}' > "$WORK/bad-overlay.yml"
expect_eq "selinux_bad_sources catches ., ./secrets, ./backups, ./.env and a parent (and passes a per-file secret)" \
  "$(selinux_bad_sources "$WORK/bad-overlay.yml" | paste -sd' ' -)" ". ./secrets ./backups ./.env .."
expect_eq "the SELinux overlay: the Hub's /project root is a tmpfs, not the checkout" \
  "$(grep -c '{type: tmpfs, target: /project,' "$ROOT_DIR_SOCK/docker-compose.podman-selinux.yml"):$(grep -cE 'source: \.[,}]|source: \./?, ' "$ROOT_DIR_SOCK/docker-compose.podman-selinux.yml")" "1:0"
# Healthchecks behave the same on Docker and Podman (whose compat API
# re-splits CMD arguments on whitespace): tests/lint_healthchecks.sh.
mkdir -p "$WORK/hl-root"
PORTCULLIS_ROOT="$WORK/hl-root" "$CLI" init --env-only --runtime docker --non-interactive --domain ci.example.org --dns-provider none >/dev/null 2>&1 </dev/null
expect_eq "every core healthcheck test: no CMD argument with whitespace, no newline, CMD-SHELL one string" \
  "$(PATH="${PATH#"$WORK/bin:"}" "$HERE/lint_healthchecks.sh" "$WORK/hl-root/.env" 2>&1; echo "rc=$?")" "rc=0"
mkdir -p "$WORK/hl/tests" "$WORK/hl/.github/workflows"
cp "$HERE/lint_healthchecks.sh" "$WORK/hl/tests/"
cat > "$WORK/hl/docker-compose.yml" <<'YML'
services:
  a:
    image: docker.io/library/alpine:3
    healthcheck:
      test: ["CMD", "python3", "-c", "import x; x.y()"]
  b:
    image: docker.io/library/alpine:3
    healthcheck:
      test: ["CMD-SHELL", "true", "false"]
  c:
    image: docker.io/library/alpine:3
    healthcheck:
      test: ["CMD-SHELL", "a\nb"]
  d:
    image: docker.io/library/alpine:3
    healthcheck:
      test: ["CMD", "wget", "-q", "http://127.0.0.1/"]
    tmpfs:
      - /tmp
      - /run:mode=1777,size=1m
  e:
    image: docker.io/library/alpine:3
    tmpfs:
      - /home/x:uid=10001,gid=10001,mode=0700
  f:
    image: docker.io/library/alpine:3
    volumes:
      - {type: volume, source: v, target: /v, volume: {nocopy: true}}
volumes:
  v: {}
YML
printf '      test: ["CMD", "wget", "-q", "http://127.0.0.1/"]\n      test: ["CMD", "bash", "-c", "a b"]\n' > "$WORK/hl/.github/workflows/x.yml"
expect_eq "lint_healthchecks.sh flags a spaced CMD argument, a split CMD-SHELL, a newline, a tmpfs uid= option, volume nocopy and an inline workflow override (a plain CMD, tmpfs mode / size pass)" \
  "$(PATH="${PATH#"$WORK/bin:"}" "$WORK/hl/tests/lint_healthchecks.sh" "$WORK/hl-root/.env" docker-compose.yml 2>&1 | sed 's/:[0-9]*:.*//' ; echo "rc=${PIPESTATUS[0]}")" "docker-compose.yml: a: a CMD argument has whitespace (Podman re-splits it): use one CMD-SHELL string
docker-compose.yml: b: CMD-SHELL needs exactly one command string
docker-compose.yml: c: a test element has a newline
docker-compose.yml: e: tmpfs /home/x:uid=10001,gid=10001,mode=0700 has an option Podman refuses (only size / mode / ro / rw / noexec / nosuid / nodev)
docker-compose.yml: f: volume nocopy on /v
a workflow's inline compose override has a CMD healthcheck argument with whitespace:
.github/workflows/x.yml:2
rc=1"
# start_interval: needs a start_period; never left in a Podman file set
# (compose refuses it below Engine API 1.44); a !reset in the overlay passes.
rm -f "$WORK/hl/.github/workflows/x.yml"
cat > "$WORK/hl/si.yml" <<'YML'
services:
  g:
    image: docker.io/library/alpine:3
    healthcheck:
      test: ["CMD", "true"]
      interval: 30s
      start_interval: 2s
  h:
    image: docker.io/library/alpine:3
    healthcheck:
      test: ["CMD", "true"]
      interval: 30s
      start_period: 60s
      start_interval: 2s
YML
printf 'services:\n  g:\n    healthcheck:\n      start_period: 60s\n' > "$WORK/hl/si-fix.yml"
printf 'services:\n  g:\n    healthcheck:\n      start_interval: !reset null\n' > "$WORK/hl/si-podman-g.yml"
printf 'services:\n  g:\n    healthcheck:\n      start_interval: !reset null\n  h:\n    healthcheck:\n      start_interval: !reset null\n' > "$WORK/hl/si-podman-gh.yml"
expect_eq "lint_healthchecks.sh: start_interval without a start_period, or left in a Podman file set, fails; reset there passes" \
  "$(PATH="${PATH#"$WORK/bin:"}" "$WORK/hl/tests/lint_healthchecks.sh" "$WORK/hl-root/.env" si.yml "si.yml -f si-fix.yml" "si.yml -f si-podman-g.yml" "si.yml -f si-podman-gh.yml" 2>&1; echo "rc=$?")" "si.yml: g: healthcheck start_interval without a start_period (compose refuses it)
si.yml -f si-podman-g.yml: h: healthcheck start_interval on Podman (compose refuses it below API 1.44: reset it in the Podman overlay)
rc=1"

# GitHub refuses a workflow file over 500 KB (startup_failure, no jobs):
# tests/lint_ci_size.sh keeps ci.yml under 450,000 bytes, also in CI.
expect_eq "ci.yml is under 450,000 bytes" "$("$HERE/lint_ci_size.sh" 2>&1; echo "rc=$?")" "rc=0"
head -c 450000 /dev/zero > "$WORK/ci-450000.yml"
head -c 450001 /dev/zero > "$WORK/ci-450001.yml"
expect_eq "lint_ci_size.sh passes 450,000 bytes and fails 450,001" \
  "$("$HERE/lint_ci_size.sh" "$WORK/ci-450000.yml" >/dev/null; echo "rc=$?"):$("$HERE/lint_ci_size.sh" "$WORK/ci-450001.yml" >/dev/null; echo "rc=$?")" "rc=0:rc=1"
# Same-named branch lookups (Hub, Keycloak, templates): release tags are
# vX.Y.Z only — a `v*` glob also caught the branch vpn1 and quietly tested
# main / the published images — and the heads are listed once (a failed
# listing fails the step) and matched exactly (ls-remote patterns match
# suffixes too).
expect_eq "CI's same-named branch lookups: no v* tag glob, no ls-remote pattern lookup" \
  "$(grep -rnE '"\$REF" *(==|!=) *v\*|ls-remote --exit-code' "$HERE/../.github" | wc -l | tr -d ' ')" 0
expect_eq "CI's same-named branch lookups: every one lists the heads once and fails loudly" \
  "$(grep -cF 'heads=$(git ls-remote --heads "$url") || { echo "::error::git ls-remote $url failed"; exit 1; }' "$HERE/../.github/workflows/ci.yml" "$HERE/../.github/ci/e2e-ai-steps.sh" "$HERE/../.github/actions/hub-image/action.yml" "$HERE/../.github/actions/keycloak-image/action.yml" | awk -F: '{ s += $2 } END { print s }')" 13
# Client forwarded / address headers Traefik doesn't manage are deleted on
# every websecure and vpnsecure router (entrypoint http.middlewares).
expect_eq "strip-client-forwarded@file deletes Forwarded, X-Real-Ip's look-alikes and every unmanaged X-Forwarded-*" \
  "$(yq -o=json '.http.middlewares["strip-client-forwarded"].headers.customRequestHeaders' "$HERE/../traefik/dynamic/middlewares.yml" \
     | jq -c '[to_entries[] | select(.value != "") | .key] as $bad
              | ["Forwarded", "Forwarded-For", "X-Forwarded", "X-Forwarded-Prefix", "X-Forwarded-Uri", "X-Forwarded-Method", "X-Forwarded-Scheme",
                 "X-Forwarded-Ssl", "X-Forwarded-Protocol", "X-Url-Scheme", "X-Original-Forwarded-For", "X-Client-Ip", "True-Client-Ip",
                 "Cf-Connecting-Ip", "Fastly-Client-Ip", "X-Cluster-Client-Ip"] - keys | {missing: ., bad: $bad}')" '{"missing":[],"bad":[]}'
expect_eq "websecure and vpnsecure run strip-client-forwarded@file first" \
  "$(grep -cE '^      TRAEFIK_ENTRYPOINTS_(WEBSECURE|VPNSECURE)_HTTP_MIDDLEWARES: strip-client-forwarded@file$' "$HERE/../docker-compose.yml")" 2
# Fully qualified base images (rootless Podman: podman build never relies
# on registries.conf short names): tests/lint_images.sh, also in CI.
expect_eq "every Dockerfile FROM and compose image: is fully qualified" "$("$HERE/lint_images.sh" 2>&1; echo "rc=$?")" "rc=0"
mkdir -p "$WORK/lint/tests" "$WORK/lint/svc"
cp "$HERE/lint_images.sh" "$WORK/lint/tests/"
printf 'FROM alpine:3.24@sha256:00 AS build\nFROM build\nFROM docker.io/library/alpine:3.24@sha256:00\nFROM golang:1@sha256:00\n' > "$WORK/lint/svc/Dockerfile"
printf 'services:\n  a:\n    image: traefik/whoami:v1@sha256:00\n  b:\n    image: docker.io/library/nginx:1@sha256:00\n  c:\n    image: portcullis-domains\n  d:\n    image: ${HUB_IMAGE:-ghcr.io/x/y:edge}\n  e:\n    image: quay.io/x/y:1\n  f:\n    image: postgres:18@sha256:00\n' > "$WORK/lint/docker-compose.yml"
expect_eq "lint_images.sh flags alpine / golang FROMs and traefik/whoami / postgres images (a stage, docker.io/…, portcullis-*, \${VAR}, quay.io pass)" \
  "$("$WORK/lint/tests/lint_images.sh"; echo "rc=$?")" "svc/Dockerfile:1: alpine:3.24@sha256:00
svc/Dockerfile:4: golang:1@sha256:00
docker-compose.yml:3: traefik/whoami:v1@sha256:00
docker-compose.yml:13: postgres:18@sha256:00
rc=1"
# The CLI's image constants and the workflows' / CI templates' inline images.
mkdir -p "$WORK/lint/scripts/lib" "$WORK/lint/.github/workflows" "$WORK/lint/tests/e2e/apps/x"
printf 'A_IMAGE="alpine:3.24.3@sha256:0000000000000000000000000000000000000000000000000000000000000000"\nB_IMAGE="docker.io/library/alpine:3.24.3@sha256:0000000000000000000000000000000000000000000000000000000000000000"\n' > "$WORK/lint/scripts/lib/x.sh"
printf 'env:\n  ALPINE: alpine:3@sha256:0000000000000000000000000000000000000000000000000000000000000000\n  CURL_IMG: docker.io/curlimages/curl:8@sha256:0000000000000000000000000000000000000000000000000000000000000000\nrun: docker run --rm restic/restic:0.19.1@sha256:0000000000000000000000000000000000000000000000000000000000000000 x\n' > "$WORK/lint/.github/workflows/x.yml"
printf 'services:\n  a:\n    image: busybox:1@sha256:00\n' > "$WORK/lint/tests/e2e/apps/x/compose.yml"
OUT="$("$WORK/lint/tests/lint_images.sh"; echo "rc=$?")"
expect_eq "lint_images.sh flags short names in scripts/lib constants, workflow inline images and CI templates (qualified ones pass)" \
  "$(printf '%s\n' "$OUT" | grep -E '^(scripts|\.github|tests/e2e)' | sed 's/@sha256:.*//')" "tests/e2e/apps/x/compose.yml:3: busybox:1
scripts/lib/x.sh:1: alpine:3.24.3
.github/workflows/x.yml:2: alpine:3
.github/workflows/x.yml:4: restic/restic:0.19.1"
# Kubernetes (K1, K3): kube-images.json, the chart templates, kube/**/*.yaml.
Z64=0000000000000000000000000000000000000000000000000000000000000000
mkdir -p "$WORK/lint/charts/portcullis/templates" "$WORK/lint/kube/storage"
printf '{"images": {"a": "docker.io/library/postgres:18@sha256:%s", "b": "postgres:18@sha256:%s", "c": "docker.io/library/vault:2", "d": "docker.io/library/vault@sha256:%s"}}\n' "$Z64" "$Z64" "$Z64" > "$WORK/lint/charts/portcullis/kube-images.json"
printf 'spec:\n  containers:\n    - image: {{ .Values.images.vault }}\n    - image: busybox:1@sha256:%s\n' "$Z64" > "$WORK/lint/charts/portcullis/templates/x.yaml"
printf 'spec:\n  image: docker.io/rancher/local-path-provisioner:v0.0.37\n' > "$WORK/lint/kube/storage/p.yaml"
OUT="$("$WORK/lint/tests/lint_images.sh"; echo "rc=$?")"
expect_eq "lint_images.sh flags an unqualified / unpinned kube-images.json entry, and short or unpinned images in the chart templates and kube/" \
  "$(printf '%s\n' "$OUT" | grep -E '^(charts|kube)' | sed 's/@sha256:.*//' | sort -u)" "charts/portcullis/kube-images.json: b: postgres:18
charts/portcullis/kube-images.json: c: docker.io/library/vault:2 (not pinned tag@sha256)
charts/portcullis/kube-images.json: d: docker.io/library/vault
charts/portcullis/templates/x.yaml:4: busybox:1
kube/storage/p.yaml:2: docker.io/rancher/local-path-provisioner:v0.0.37"
# The chart's images come from compose at render time (K1, kube_install.sh
# kube_image_pins): no committed copy to go stale, and nothing unpinned ever
# reaches a render.
pins() { PORTCULLIS_HOME="$1" bash -c '. "$0/scripts/lib/kube_install.sh" && kube_image_pins' "$HERE/.."; }
expect_eq "the committed chart copies of compose's pins are gone (no images.yaml / images.json, no generator)" \
  "$(ls "$HERE/../charts/portcullis/images.yaml" "$HERE/../charts/portcullis/images.json" "$HERE/../scripts/gen-images-yaml.py" 2>/dev/null | wc -l | tr -d ' ')" 0
OUT="$(pins "$HERE/.." 2>&1)"
expect_eq "kube_image_pins on this checkout: the six core-built images (dns-tool on domains'), the Hub and Keycloak are tag_refs; no socket proxy or mail-cert; descheduler and CNPG's postgres from kube-images.json" \
  "$(printf '%s' "$OUT" | jq -r '[([.[] | objects | .tag_ref | select(startswith("ghcr.io/porelli/portcullis-") and endswith(":edge"))] | length), (has("socket-proxy-traefik") or has("socket-proxy-hub") or has("mail-cert")), .pyhelper.tag_ref, (.descheduler == $k.descheduler and .postgres == $k.postgres)] | map(tostring) | join(" ")' --argjson k "$(jq -c .images "$HERE/../charts/portcullis/kube-images.json")")" \
  "9 false ghcr.io/porelli/portcullis-pyhelper:edge true"
expect_eq "kube_image_pins on this checkout: every compose service but the absent ones, plus the Kubernetes-only descheduler; every third-party ref = compose's line, pinned tag@sha256" \
  "$(printf '%s' "$OUT" | jq -r 'keys | join(" ")'):$(printf '%s' "$OUT" | jq -r 'to_entries[] | select(.value | type == "string") | select(.key != "postgres" and .key != "descheduler") | .key + " " + .value' | while read -r k v; do
       [[ "$v" =~ ^[a-z0-9.-]+\.[a-z]+/[a-z0-9._/-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$ ]] || { echo "unpinned $k"; continue; }
       [ "$(awk -v s="  $k:" '$0 == s {f = 1; next} f && /^    image:/ {print $2; exit} /^  [a-z]/ {f = 0}' "$HERE/../docker-compose.yml")" = "$v" ] || echo "differs $k"; done)" \
  "$(awk '/^services:/ {s = 1; next} s && /^[^ #]/ {s = 0} s && /^  [a-z0-9][a-z0-9_.-]*:$/ {sub(/:$/, "", $1); print $1}' "$HERE/../docker-compose.yml" | grep -vxE 'socket-proxy-traefik|socket-proxy-hub|mail-cert' | { cat; echo descheduler; } | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//'):"
# A fixture install: each shape, then each refusal (exit 1, the reason, no map).
KP="$WORK/kpins"; mkdir -p "$KP/charts/portcullis"
kp_extra() { printf '{"images": {"postgres": "ghcr.io/cloudnative-pg/postgresql:19.0-system-trixie@sha256:%s", "descheduler": "registry.k8s.io/descheduler/descheduler:v0.37.0@sha256:%s"}}\n' "$Z64" "$Z64" > "$KP/charts/portcullis/kube-images.json"; }
kp_compose() { { printf 'name: x\nx-hardening: &hardening\n  cap_drop: [ALL]\nservices:\n'; printf '%s\n' "$@"; printf 'volumes:\n  data:\n'; } > "$KP/docker-compose.yml"; }
kp_extra
kp_compose '  vault:' "    image: \"docker.io/hashicorp/vault:2.2.2@sha256:$Z64\"  # pinned" '    <<: *hardening' '  hub:' '    image: ${HUB_IMAGE:-ghcr.io/porelli/portcullis-hub:edge}' \
  '  enroll:' '    build:' '      context: ./enroll' '  domains:' '    build: ./domains' '    image: portcullis-domains' '  dns-tool:' '    image: portcullis-domains' \
  '  postgres:' "    image: docker.io/library/postgres:19.0-alpine3.24@sha256:$Z64" '  socket-proxy-hub:' '    image: socket-proxy:3'
expect_eq "kube_image_pins: a pinned ref (quotes / comment dropped), a \${VAR:-default} tag_ref, local builds by build: or image portcullis-<x>, postgres replaced by CNPG's, the Kubernetes-only descheduler, the socket proxy left out" \
  "$(pins "$KP" 2>&1 | jq -c . | sed "s/$Z64/Z/g")" \
  '{"descheduler":"registry.k8s.io/descheduler/descheduler:v0.37.0@sha256:Z","dns-tool":{"tag_ref":"ghcr.io/porelli/portcullis-domains:edge"},"domains":{"tag_ref":"ghcr.io/porelli/portcullis-domains:edge"},"enroll":{"tag_ref":"ghcr.io/porelli/portcullis-enroll:edge"},"hub":{"tag_ref":"ghcr.io/porelli/portcullis-hub:edge"},"postgres":"ghcr.io/cloudnative-pg/postgresql:19.0-system-trixie@sha256:Z","vault":"docker.io/hashicorp/vault:2.2.2@sha256:Z"}'
kp_refused() {  # <what> <expected reason> <compose service lines…>
  local what="$1" want="$2"; shift 2; kp_compose "$@"
  local o; o="$(pins "$KP" 2>&1; echo "rc=$?")"
  case "$o" in "image pins: "*"$want"*"
rc=1") t_pass "kube_image_pins refuses $what (fail closed, no map)" ;; *) t_fail "kube_image_pins $what: $o" ;; esac
}
kp_refused "a compose ref without a digest" "vault: docker-compose.yml's image 'docker.io/hashicorp/vault:2.2.2' isn't fully qualified and pinned tag@sha256" '  vault:' '    image: docker.io/hashicorp/vault:2.2.2'
kp_refused "a floating :latest" "image 'docker.io/hashicorp/vault:latest'" '  vault:' '    image: docker.io/hashicorp/vault:latest'
kp_refused "a digest without its tag" "image 'docker.io/hashicorp/vault@sha256:$Z64'" '  vault:' "    image: docker.io/hashicorp/vault@sha256:$Z64"
kp_refused "a short name" "image 'vault:2.2.2@sha256:$Z64'" '  vault:' "    image: vault:2.2.2@sha256:$Z64"
kp_refused "a service without an image" "x: docker-compose.yml's image 'none'" '  x:' '    command: ["x"]'
kp_refused "a \${VAR:-default} outside our own edge tags" "image '\${X_IMAGE:-docker.io/evil/hub:edge}'" '  hub:' '    image: ${X_IMAGE:-docker.io/evil/hub:edge}'
kp_refused "an unknown local build" "evil: a locally built image (portcullis-evil)" '  evil:' '    build: ./evil' '    image: portcullis-evil'
V="    image: docker.io/hashicorp/vault:2.2.2@sha256:$Z64"
kp_refused "a service key with a trailing comment (never another service's image)" "docker-compose.yml:7: not a bare service key:   two:  # x" '  one:' "$V" '  two:  # x' "$V"
kp_refused "a service key with an anchor" "not a bare service key:   two: &x" '  one:' "$V" '  two: &x' "$V"
kp_refused "a quoted service key" "not a bare service key:   'two':" '  one:' "$V" "  'two':" "$V"
kp_refused "a second image: in one service" "a second image: in one" '  one:' "$V" '    command: ["x"]' "$V"
kp_compose '  # a comment at the key indent is fine' '  one:' "$V"
expect_eq "kube_image_pins: a full-line comment at the service key's indent is fine" "$(pins "$KP" 2>&1 | jq -r 'keys | join(" ")')" "descheduler one postgres"
printf '{"images": {"traefik": "docker.io/library/traefik:v3.8.3@sha256:%s"}}\n' "$Z64" > "$KP/charts/portcullis/kube-images.json"
kp_refused "kube-images.json replacing a compose service other than postgres" "kube-images.json names traefik, a compose service (only postgres may be replaced there)" '  traefik:' "    image: docker.io/library/traefik:v3.8.3@sha256:$Z64"
printf '{"images": {"descheduler": "registry.k8s.io/descheduler/descheduler:v0.37.0"}}\n' > "$KP/charts/portcullis/kube-images.json"
kp_refused "an unpinned kube-images.json entry" "kube-images.json's descheduler (registry.k8s.io/descheduler/descheduler:v0.37.0) isn't fully qualified and pinned" '  vault:' "    image: docker.io/hashicorp/vault:2.2.2@sha256:$Z64"
rm -f "$KP/charts/portcullis/kube-images.json"
kp_refused "a missing kube-images.json" "kube-images.json is unreadable" '  vault:' "    image: docker.io/hashicorp/vault:2.2.2@sha256:$Z64"
kp_extra; rm -f "$KP/docker-compose.yml"
OUT="$(pins "$KP" 2>&1; echo "rc=$?")"
case "$OUT" in "image pins: "*"docker-compose.yml is unreadable"*"rc=1") t_pass "kube_image_pins refuses a missing docker-compose.yml" ;; *) t_fail "kube_image_pins no compose: $OUT" ;; esac
expect_eq "kube_resolve_images fails closed on a pin it can't read (never a fallback)" \
  "$(grep -c 'json="$(kube_image_pins)" || fail ' "$HERE/../scripts/lib/kube.sh")" 1
expect_eq "the SELinux overlay adds only label=disable to security_opt (compose appends: a repeated no-new-privileges is a duplicate newer compose refuses)" \
  "$(grep -v '^[[:space:]]*#' "$ROOT_DIR_SOCK/docker-compose.podman-selinux.yml" | grep -c 'no-new-privileges'):$(grep -c '^    security_opt: \["label=disable"\]$' "$ROOT_DIR_SOCK/docker-compose.podman-selinux.yml")" "0:2"
HC_RESET='^    healthcheck:$|^      start_interval: !reset null$|^      interval: [0-9]+s$|^      retries: [0-9]+$'
expect_eq "docker-compose.podman.yml sets restart: always and the start_interval reset, nothing else (podman-restart.service starts only always at boot; compose refuses start_interval on Podman)" \
  "$(grep -vE "^[[:space:]]*(#|\$)|^services:\$|^  [a-z][a-z0-9-]*:\$|^    restart: always\$|$HC_RESET" "$ROOT_DIR_SOCK/docker-compose.podman.yml"):$(grep -c '^    restart: always$' "$ROOT_DIR_SOCK/docker-compose.podman.yml" | awk '{print ($1 >= 20)}'):$(grep -c '^      start_interval: !reset null$' "$ROOT_DIR_SOCK/docker-compose.podman.yml" | awk '{print ($1 >= 18)}')" ":1:1"
expect_eq "the SELinux overlay never names the engine socket" "$(grep -c 'docker.sock\|ENGINE_SOCKET' "$ROOT_DIR_SOCK/docker-compose.podman-selinux.yml")" 0
expect_eq "no ct_own \"\$(id -u)… in the CLI (ct_operator_id)" "$(grep -rnF 'ct_own "$(id -u)' "$HERE/../scripts/lib" "$HERE/../portcullis" || true)" ""
# ── worker servers (contract §17.7) ──
# test_worker_join_refuses_argv_code: never a code on the command line.
for a in "worker join pcj1.eyJ2IjoxfQ" "worker join --force pcj1.eyJ2IjoxfQ" "worker join --runtime docker pcj1.x"; do
  # shellcheck disable=SC2086
  run $a
  expect_eq "'$a' → exit 2 with the copy" "$RC:$(printf '%s' "$ERR" | grep -c 'the join code is a secret: paste it when asked, or pipe it in')" "2:1"
done
expect_eq "worker join: the code-on-argv refusal comes before any engine call" "$(cat "$STUB_CALLS" 2>/dev/null | grep -c . || true)" 0
# test_worker_refuses_kubernetes
run worker join --runtime kubernetes
expect_eq "worker join --runtime kubernetes → exit 2" "$RC:$(printf '%s' "$ERR" | grep -c "Kubernetes workers aren't supported")" "2:1"
WK="$WORK/wk-kube"; mkdir -p "$WK"
RC=0; printf 'pcj1.abc' | PATH="$WORK/noengine:$PATH" STUB_CALLS_NOENGINE="$WORK/wk-calls" CONTAINER_RUNTIME=kubernetes PORTCULLIS_ROOT="$WK" "$CLI" worker join >/dev/null 2>"$WORK/err" || RC=$?
expect_eq "worker join with CONTAINER_RUNTIME=kubernetes → exit 1, no engine call, nothing written" \
  "$RC:$(grep -c "Kubernetes workers aren't supported" "$WORK/err"):$(cat "$WORK/wk-calls" 2>/dev/null | grep -c . || true):$([ -e "$WK/.env" ] && echo env || echo none)" "1:1:0:none"
# A primary (an .env without PORTCULLIS_ROLE, or =primary) is refused.
for role in "" "PORTCULLIS_ROLE=primary"; do
  WK="$WORK/wk-prim"; rm -rf "$WK"; mkdir -p "$WK"; printf 'PORTCULLIS_DOMAIN=p.example\nCONTAINER_RUNTIME=docker\n%s\n' "$role" > "$WK/.env"
  RC=0; printf 'pcj1.abc' | PORTCULLIS_ROOT="$WK" "$CLI" worker join >/dev/null 2>"$WORK/err" || RC=$?
  expect_eq "worker join on a primary (${role:-no role}) → exit 1" "$RC:$(grep -c 'this host is a Portcullis primary' "$WORK/err")" "1:1"
done
# test_worker_role_guard: on a worker every command but worker, help,
# version and status refuses, before any engine call.
WK="$WORK/wk-role"; mkdir -p "$WK"; printf 'PORTCULLIS_ROLE=worker\nCONTAINER_RUNTIME=docker\n' > "$WK/.env"
: > "$WORK/wk-calls"
for c in up down upgrade "backup" "restore x" "vpn init" "link init" "pki setup" "mail status" "cert list" "invite bob"; do
  RC=0
  # shellcheck disable=SC2086
  PATH="$WORK/noengine:$PATH" STUB_CALLS_NOENGINE="$WORK/wk-calls" PORTCULLIS_ROOT="$WK" "$CLI" $c >/dev/null 2>"$WORK/err" </dev/null || RC=$?
  expect_eq "'$c' on a worker → exit 1 with the copy" "$RC:$(grep -c 'this host is a Portcullis worker: use ./portcullis worker …' "$WORK/err")" "1:1"
done
expect_eq "the role guard: no engine call" "$(grep -c . "$WORK/wk-calls" || true)" 0
RC=0; PORTCULLIS_ROOT="$WK" "$CLI" help >/dev/null 2>&1 </dev/null || RC=$?
expect_eq "help on a worker → 0" "$RC" 0
RC=0; PORTCULLIS_ROOT="$WK" "$CLI" up --help >/dev/null 2>&1 </dev/null || RC=$?
expect_eq "up --help on a worker → 0 (help never refuses)" "$RC" 0
expect_eq "need_env refuses on a worker but for worker … (defence in depth)" \
  "$( (source "$HERE/../scripts/lib/common.sh"; PORTCULLIS_ROOT="$WK"; need_env) 2>&1 | grep -c 'this host is a Portcullis worker')" 1
WK="$WORK/wk-prim2"; mkdir -p "$WK"; printf 'PORTCULLIS_DOMAIN=p.example\nCONTAINER_RUNTIME=docker\n' > "$WK/.env"
for c in "worker status" "worker leave --yes" "worker stop gitea"; do
  RC=0
  # shellcheck disable=SC2086
  PATH="$WORK/noengine:$PATH" STUB_CALLS_NOENGINE="$WORK/wk-calls" PORTCULLIS_ROOT="$WK" "$CLI" $c >/dev/null 2>"$WORK/err" </dev/null || RC=$?
  expect_eq "'$c' on a primary → exit 1" "$RC:$(grep -c "this host isn't a Portcullis worker" "$WORK/err")" "1:1"
done

# ── host care: `host` help and argument errors (contract §21.15) ──
# No .env, a Docker primary, a Kubernetes install host and a worker; no
# argument error or help ever asks an engine.
HC="$WORK/hc"; mkdir -p "$HC/none" "$HC/docker" "$HC/kube" "$HC/worker"
printf 'PORTCULLIS_DOMAIN=h.example\nCONTAINER_RUNTIME=docker\n' > "$HC/docker/.env"
printf 'PORTCULLIS_DOMAIN=h.example\nCONTAINER_RUNTIME=kubernetes\n' > "$HC/kube/.env"
printf 'PORTCULLIS_ROLE=worker\nCONTAINER_RUNTIME=docker\n' > "$HC/worker/.env"
: > "$WORK/hc-calls"
# hc <root> <args...> — sets RC, OUT, ERR.
hc() {
  local root="$HC/$1"; shift
  RC=0
  env -u CONTAINER_RUNTIME PATH="$WORK/noengine:$PATH" STUB_CALLS_NOENGINE="$WORK/hc-calls" PORTCULLIS_ROOT="$root" \
    "$CLI" "$@" >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?
  OUT="$(cat "$WORK/out")"; ERR="$(cat "$WORK/err")"
}
hc none host --help
expect_eq "host --help without .env exits 0" "$RC" 0
expect_eq "host --help lists exactly the §21.15 synopsis" "$(printf '%s\n' "$OUT" | grep -F './portcullis host' | sed 's/^ *//')" \
"./portcullis host enable [--mode A|B|C] [--window SPEC] [--grace DAYS] [--all-updates | --security-only]
./portcullis host disable [--node ID | --all-nodes]
./portcullis host disable --hub-only
./portcullis host status [--json]
./portcullis host run
./portcullis host reboot [--at window|now]
./portcullis host clear-hold"
for sub in enable disable status run reboot clear-hold; do
  hc none host "$sub" --help
  case "$RC:$OUT" in "0:Usage: portcullis host $sub"*) t_pass "host $sub --help without .env" ;; *) t_fail "host $sub --help: $RC ${OUT%%$'\n'*}" ;; esac
done
hc worker host reboot --help
expect_eq "host reboot --help on a worker → 0" "$RC" 0
hc none host reboot --help
REBOOT_HELP="$(printf '%s' "$OUT" | tr '\n' ' ' | tr -s ' ')"
for want in "never held by host care's own 24 h limit" "counts as the last reboot" "automatic or Hub-requested one waits 24 h" \
            "every other safety step applies" "nodeadm's maintenance window" "once-per-24 h cap"; do
  case "$REBOOT_HELP" in *"$want"*) t_pass "host_reboot_help_names_rate_limit_rule: $want" ;; *) t_fail "host reboot --help lacks: $want" ;; esac
done
hc none host
expect_eq "host alone exits 2" "$RC" 2
while IFS='|' read -r root args want; do
  # shellcheck disable=SC2086
  hc "$root" host $args
  expect_eq "($root) 'host $args' exits 2" "$RC" 2
  case "$ERR" in *"$want"*) t_pass "($root) 'host $args' says: $want" ;; *) t_fail "($root) 'host $args' stderr: $ERR" ;; esac
done <<'EOF'
none|bogus|unknown subcommand: bogus
docker|enable --mode D|--mode
docker|enable --mode|--mode needs a value
docker|enable --window funday@03:00|--window:
docker|enable --window|--window needs a value
docker|enable --grace 0|--grace
docker|enable --grace 91|--grace
docker|enable --grace 08|--grace
docker|enable --grace x|--grace
docker|enable --all-updates --security-only|--all-updates and --security-only are exclusive
docker|enable --security-only --all-updates|--all-updates and --security-only are exclusive
docker|enable --all-nodes|unknown argument: --all-nodes
docker|enable --frob|unknown argument: --frob
docker|enable now|unknown argument: now
docker|disable --node x|--node and --all-nodes are for a Kubernetes install host
docker|disable --all-nodes|--node and --all-nodes are for a Kubernetes install host
none|disable --node x|--node and --all-nodes are for a Kubernetes install host
worker|disable --all-nodes|--node and --all-nodes are for a Kubernetes install host
kube|disable --node x --all-nodes|--node and --all-nodes are exclusive
docker|disable --node x --all-nodes|--node and --all-nodes are exclusive
kube|disable --node|--node needs a value
kube|disable --node Bad_Node|--node: invalid node id
kube|disable --node 1x|--node: invalid node id
kube|disable --hub-only --node x|--hub-only
kube|disable --all-nodes --hub-only|--hub-only
docker|disable --hub-only --node x|--hub-only
docker|disable --hub-only --all-nodes|--hub-only
worker|disable --hub-only|--hub-only is for a primary
kube|disable --hub-only|--hub-only is for a primary
none|disable --hub-only|--hub-only is for a primary
docker|disable now|unknown argument: now
docker|status --frob|unknown argument: --frob
docker|run now|unknown argument: now
docker|reboot --at later|--at must be window or now
docker|reboot --at|--at needs a value
docker|reboot now|unknown argument: now
docker|clear-hold --force|unknown argument: --force
EOF
HC_NODE_MSG="host care is turned on on the node itself: ./portcullis host enable on the install host, sudo /usr/local/lib/portcullis/nodeagent hostcare enable on another node, or the join command's --hostcare"
for root in none docker kube worker; do
  for args in "--node x" "--node" "--mode A --node x" "--node=x"; do
    # shellcheck disable=SC2086
    hc "$root" host enable $args
    expect_eq "($root) 'host enable $args' → exit 2 with the on-node text" "$RC:$(printf '%s' "$ERR" | grep -cF -- "$HC_NODE_MSG")" "2:1"
  done
done
# host status with host care off (no config.json here): no engine, on a
# primary, a worker (no need_env, R14) and without .env.
for root in docker worker none; do
  hc "$root" host status
  expect_eq "host_status_off ($root): the one neutral line, exit 0" "$RC:$OUT:$ERR" "0:  · host care is off (./portcullis host enable):"
  hc "$root" host status --json
  expect_eq "host_status_off ($root) --json: §21.15's keys" "$RC:$(printf '%s' "$OUT" | jq -c . 2>&1)" \
    '0:{"enabled":false,"status":null,"stale":false,"problems":[]}'
done
# run / reboot / clear-hold with host care off (no config.json here) refuse
# before any root step, on a primary and a worker alike (R14: no need_env).
while IFS='|' read -r root args; do
  # shellcheck disable=SC2086
  hc "$root" host $args
  expect_eq "host_off_refuses: ($root) 'host $args' → exit 1, host care is off" "$RC:$(printf '%s' "$ERR" | grep -c 'host care is off (./portcullis host enable)')" "1:1"
done <<'EOF'
docker|run
docker|reboot
docker|reboot --at now
docker|reboot --at window
docker|clear-hold
worker|run
worker|clear-hold
EOF
# disable on a worker with nothing left: "already off" from the files on
# disk (a worker's disable itself: plan 04's tests below, R18). On a
# Kubernetes install host that isn't a node (no k3s.service here) there is
# no own node to turn off (plan 05).
for root in worker kube; do
  hc "$root" host disable
  expect_eq "host_disable_already_off ($root): nothing left → exit 0, already off" "$RC:$(printf '%s%s' "$OUT" "$ERR" | grep -c 'host care is already off')" "0:1"
done
for args in "--node x" "--all-nodes"; do
  # shellcheck disable=SC2086
  hc kube host disable $args
  expect_eq "host disable $args on Kubernetes without a context → exit 1 naming it (the Hub's off can't be asked)" \
    "$RC:$(printf '%s' "$ERR" | grep -c "PORTCULLIS_KUBE_CONTEXT is not set")" "1:1"
done
for root in worker kube; do
  hc "$root" host disable --hub-only
  expect_eq "host_disable_hub_only_usage: on $root → exit 2" "$RC" 2
done
for args in "--hub-only --node x" "--hub-only --all-nodes"; do
  # shellcheck disable=SC2086
  hc docker host disable $args
  expect_eq "host_disable_hub_only_usage: '$args' → exit 2" "$RC" 2
done
expect_eq "host help and argument handling never call an engine" "$(grep -c . "$WORK/hc-calls" || true)" 0
# A Kubernetes install host without a context is refused (need_env) before
# anything is asked (a worker's enable: plan 04's tests below, R18).
hc kube host enable
expect_eq "host enable on Kubernetes without a context → exit 1 naming it" "$RC:$(printf '%s' "$ERR" | grep -c "PORTCULLIS_KUBE_CONTEXT is not set")" "1:1"
expect_eq "host enable refused on Kubernetes never calls an engine" "$(grep -c . "$WORK/hc-calls" || true)" 0
# R15: host enable / disable take the CLI lock, the others never.
expect_eq "host_enable_takes_cli_lock: enable, disable lock; status, run, reboot, clear-hold and --help don't" \
  "$( (source "$HERE/../scripts/lib/common.sh"; PORTCULLIS_ROOT="$HC/docker"
       for a in "enable" "disable" "disable --hub-only" "status" "run" "reboot" "clear-hold" "enable --help"; do
         # shellcheck disable=SC2086
         ( unset PORTCULLIS_LOCKED; cli_lock host $a; printf '%s ' "${PORTCULLIS_LOCKED:-no}" )
       done) 2>&1)" "1 1 1 no no no no no "

# ── host care: host enable (contract §21.15; plan 02 Task 3) ──
# A fake checkout ($HE/root = PORTCULLIS_ROOT = PORTCULLIS_HOME) with the libs
# sourced, the installed paths moved under $HE/sys, stubs for docker /
# podman / sudo / install / chown / systemctl / id / getent / uname, and a
# fake hostcare (what `docker cp` extracts). Everything lands in $HE/log.
HE="$WORK/he"; mkdir -p "$HE/bin"
cat > "$HE/hostcare" <<'STUB'
#!/usr/bin/env bash
echo "hostcare $*" >> "$HE_LOG"
case "$1" in
  version) echo "hostcare ${HE_VER:-0.1.0}" ;;
  check-host)
    [ "${HE_CHECK:-0}" = 0 ] || { echo "unsupported alpine: this distribution isn't supported"; exit "$HE_CHECK"; }
    echo "supported debian ubuntu 24.04" ;;
  enable)
    cat > "$HE_STDIN"
    # A failure that left host changes and prior.json behind (run.rs).
    [ "${HE_LEAVE_PRIOR:-0}" = 0 ] || { mkdir -p "$HE_SYS/var/lib/portcullis-hostcare"; : > "$HE_SYS/var/lib/portcullis-hostcare/prior.json"; }
    [ "${HE_ENABLE_RC:-0}" = 0 ] || { echo "${HE_ENABLE_ERR:-the run lock is busy}" >&2; exit "$HE_ENABLE_RC"; } ;;
  status)
    [ "${2:-}" = --json ] || { echo "Host care (stub status)"; exit 0; }
    # A worker's tree (R23): the operator's view of the agent's 0750 tree is
    # mode 0 here (hw_foreign); only "root" (sudo's HE_AS_ROOT) gets in.
    [ "$3 $4" = "--config $HE_SYS/etc/portcullis-hostcare/config.json" ] || { echo "hostcare: bad argv $*" >&2; exit 2; }
    d="$PORTCULLIS_ROOT/worker-data/hostcare"
    [ "${HE_AS_ROOT:-}" = 1 ] || { echo "hostcare: $d: Permission denied" >&2; exit 1; }
    [ -z "${HE_HC_STATUS_ERR:-}" ] || { echo "hostcare: $HE_HC_STATUS_ERR" >&2; exit 1; }
    m="$(stat -c %a "$d" 2>/dev/null)" || { echo "hostcare: no status yet ($d/status.json)" >&2; exit 1; }
    chmod 0750 "$d"; rc=0
    if [ -f "$d/status.json" ]; then cat "$d/status.json"; else echo "hostcare: no status yet ($d/status.json)" >&2; rc=1; fi
    chmod "$m" "$d"; exit "$rc" ;;
  disable)
    # What hostcare disable removes (§21.14), or a failure / a leftover.
    cp "$HE_SYS/etc/portcullis-hostcare/config.json" "$HE_SYS/cfg-seen" 2>/dev/null || true
    # HE_DISABLE_KILL=INT|TERM|HUP: the root script (this process's parent)
    # gets that signal mid-call, as a Ctrl-C or a stop would send it; this
    # process then ends as killed, having changed nothing (R76).
    [ -z "${HE_DISABLE_KILL:-}" ] || { kill -s "$HE_DISABLE_KILL" "$PPID"; exit 143; }
    # HE_DISABLE_KILL_DONE=<sig>: only the root script gets the signal
    # (sudo relaying to its pid, a timeout); this process goes on, restores
    # everything and exits 0.
    [ -z "${HE_DISABLE_KILL_DONE:-}" ] || kill -s "$HE_DISABLE_KILL_DONE" "$PPID"
    [ "${HE_DISABLE_RC:-0}" = 0 ] || { echo "${HE_DISABLE_ERR:-disable failed}" >&2; exit "$HE_DISABLE_RC"; }
    /bin/rm -f "$PORTCULLIS_ROOT/monitoring/textfile/host.prom"
    case "${HE_DISABLE_LEAVE:-}" in
      tree) ;;
      dangling) /bin/rm -rf "$PORTCULLIS_ROOT/hostcare-data"; ln -s "$PORTCULLIS_ROOT/nowhere" "$PORTCULLIS_ROOT/hostcare-data" ;;
      *) /bin/rm -rf "$PORTCULLIS_ROOT/hostcare-data" "$PORTCULLIS_ROOT/worker-data/hostcare" ;;
    esac
    /bin/rm -rf "$HE_SYS/var/lib/portcullis-hostcare" ;;
  run) exit "${HE_HC_RC:-0}" ;;
  request|clear-hold)
    echo "stored"
    [ -z "${HE_HC_ERR:-}" ] || echo "$HE_HC_ERR" >&2
    exit "${HE_HC_RC:-0}" ;;
  *) exit 2 ;;
esac
STUB
cat > "$HE/bin/docker" <<'STUB'
#!/usr/bin/env bash
# HE_ENGINE_FAIL=1: an engine that fails every call.
[ -z "${HE_ENGINE_FAIL:-}" ] || { echo "docker $* (engine down)" >> "$HE_LOG"; exit 1; }
[ "$1 $3" = "version {{json .Server.Components}}" ] && { echo '[{"Name":"Engine","Version":"29.0.0"}]'; exit 0; }
case "$1" in
  build) echo "docker $*" >> "$HE_LOG"; [ "${HE_BUILD_RC:-0}" = 0 ] ;;
  create) echo "docker $*" >> "$HE_LOG"; echo c0ffee ;;
  cp) echo "docker $*" >> "$HE_LOG"; cp "$HE_BIN_SRC" "$3" ;;
  rm) echo "docker $*" >> "$HE_LOG" ;;
  run) echo "docker run $*" >> "$HE_LOG"; [ "${HE_RUN_RC:-0}" = 0 ] ;;
  compose)
    echo "docker compose ${*: -1} [${COMPOSE_FILE:-}]" >> "$HE_LOG"
    if [ -d "$PORTCULLIS_ROOT/hostcare-data/hub" ]; then echo "compose-hubdir yes" >> "$HE_LOG"; else echo "compose-hubdir no" >> "$HE_LOG"; fi
    [ "${HE_UP_RC:-0}" = 0 ] ;;
  *) echo "docker unexpected: $*" >> "$HE_LOG"; exit 99 ;;
esac
STUB
cat > "$HE/bin/podman" <<'STUB'
#!/usr/bin/env bash
echo "podman $*" >> "$HE_LOG"
case "$1" in build|unshare) exit 0 ;; *) exit 99 ;; esac
STUB
cat > "$HE/bin/sudo" <<'STUB'
#!/usr/bin/env bash
a="$*"; echo "sudo ${a%%$'\n'*}" >> "$HE_LOG"   # a script's first line only
[ "$1" = -n ] || exit 1   # never an interactive sudo in the tests
shift
[ "$1" != test ] || [ "${HE_TEST_FAIL:-0}" = 0 ] || exit 1
[ "${HE_SUDO:-ok}" = ok ] || { echo "sudo: a password is required" >&2; exit 1; }
# HE_SUDO_MIDRUN=fail: the probe (sudo -n true) passes, every later call fails.
[ "${HE_SUDO_MIDRUN:-ok}" = ok ] || [ "$1" = true ] || { echo "sudo: a password is required" >&2; exit 1; }
export HE_AS_ROOT=1
exec "$@"
STUB
# install: recorded, then the real one without -o / -g (the tests aren't root).
cat > "$HE/bin/install" <<'STUB'
#!/usr/bin/env bash
echo "install $*" >> "$HE_LOG"
[ "${HE_INSTALL_RC:-0}" = 0 ] || exit 1
a=()
while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac; done
exec /usr/bin/install "${a[@]}"
STUB
printf '#!/usr/bin/env bash\necho "chown $*" >> "$HE_LOG"\n' > "$HE/bin/chown"
# rm: recorded, then the real one. HE_RM_BUSY=<n>: the first n removals of
# a worker's tree (worker-data/hostcare) meet a file the agent wrote
# meanwhile (ENOTEMPTY, the tree left with that one file).
cat > "$HE/bin/rm" <<'STUB'
#!/usr/bin/env bash
echo "rm $*" >> "$HE_LOG"
last="${*: -1}"
if [ -n "${HE_RM_BUSY:-}" ] && [ "$1 $2" = "-r --one-file-system" ] && [ "${last%/worker-data/hostcare}" != "$last" ]; then
  n="$(cat "$HE_SYS/rm-busy" 2>/dev/null || echo 0)"; echo $((n + 1)) > "$HE_SYS/rm-busy"
  if [ "$n" -lt "$HE_RM_BUSY" ]; then
    /bin/rm -r -- "$last"; mkdir "$last"; echo '{}' > "$last/request.json"
    echo "rm: cannot remove '$last': Directory not empty" >&2
    exit 1
  fi
fi
exec /bin/rm "$@"
STUB
printf '#!/usr/bin/env bash\necho "sleep $*" >> "$HE_LOG"\nexec /bin/sleep "$@"\n' > "$HE/bin/sleep"
printf '#!/usr/bin/env bash\necho "rmdir $*" >> "$HE_LOG"\nexec /bin/rmdir "$@"\n' > "$HE/bin/rmdir"
cat > "$HE/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
# `systemctl cat k3s.service`: k3s's unit with HK_K3S=yes (a Kubernetes
# node, plan 05), else systemd's "No files found".
if [ "${1:-}" = cat ]; then
  [ "${2:-}" = k3s.service ] && [ "${HK_K3S:-no}" = yes ] || { echo "No files found for ${2:-}." >&2; exit 1; }
  printf '[Service]\nExecStart=/usr/local/bin/k3s \\\n    server \\\n\t%s \\\n' "'--node-name=${HK_SELF:-n1}'"
  exit 0
fi
# R65: nodeagent's hostcare unit's ActiveState, HK_UNIT (default
# inactive; unreadable = no answer, exit 1).
if [ "$*" = "show -p ActiveState --value portcullis-nodeagent-hostcare.service" ]; then
  echo "systemctl $*" >> "$HE_LOG"
  [ "${HK_UNIT:-inactive}" != unreadable ] || exit 1
  echo "${HK_UNIT:-inactive}"; exit 0
fi
# With $HE_SYS/sc: each unit's is-enabled / is-active answer in
# sc/<unit>.is-enabled|is-active (default disabled / inactive; notfound =
# systemd's "No such file" answer); disable [--now] / --runtime, stop and
# start change them. `show --property=ActiveState --value <unit>` (R58,
# not logged) answers is-active's word; sc/<unit>.busy-left = n: the unit
# reads active for n more reads, then inactive (a run that ends);
# HE_SHOW_FAIL=1: no answer at all; HE_SHOW_FAIL=<unit>: none for that unit.
sc="$HE_SYS/sc"
if [ "${1:-}" = show ]; then
  [ "$2 $3" = "--property=ActiveState --value" ] || { echo "systemctl unexpected: $*" >> "$HE_LOG"; exit 99; }
  u="$4"
  case "${HE_SHOW_FAIL:-}" in 1|"$u") exit 1 ;; esac
  if [ -f "$sc/$u.busy-left" ]; then
    n="$(cat "$sc/$u.busy-left")"
    if [ "$n" -gt 0 ]; then echo $((n - 1)) > "$sc/$u.busy-left"; echo active; exit 0; fi
    echo inactive > "$sc/$u.is-active"; /bin/rm -f "$sc/$u.busy-left"
  fi
  v="$(cat "$sc/$u.is-active" 2>/dev/null)" || v=""
  echo "${v:-inactive}"; exit 0
fi
if [ -d "$sc" ]; then
  case "$1" in
    stop|start)
      echo "systemctl $*" >> "$HE_LOG"
      [ "${HE_SYSTEMCTL_RC:-0}" = 0 ] || exit 1
      v=inactive; [ "$1" = stop ] || v=active
      shift; for u in "$@"; do echo "$v" > "$sc/$u.is-active"; done
      exit 0 ;;
    is-enabled|is-active)
      v="$(cat "$sc/$2.$1" 2>/dev/null)" || v=""
      if [ -z "$v" ]; then if [ "$1" = is-enabled ]; then v=disabled; else v=inactive; fi; fi
      case "$v" in
        notfound) echo "Failed to get unit file state for $2: No such file or directory" >&2; exit 1 ;;
        enabled*|static|alias|indirect|generated|transient|linked*|active) echo "$v"; exit 0 ;;
        *) echo "$v"; exit 3 ;;
      esac ;;
    disable)
      echo "systemctl $*" >> "$HE_LOG"
      [ "${HE_SYSTEMCTL_RC:-0}" = 0 ] || exit 1
      shift; how=""
      case "${1:-}" in --now|--runtime) how="$1"; shift ;; esac
      for u in "$@"; do
        case "$how:$(cat "$sc/$u.is-enabled" 2>/dev/null)" in
          --now:enabled|:enabled|--runtime:enabled-runtime) echo disabled > "$sc/$u.is-enabled" ;;
        esac
        [ "$how" != --now ] || echo inactive > "$sc/$u.is-active"
      done
      # HE_RUN_STARTS=1: a run starts right as the units are disabled.
      [ -z "${HE_RUN_STARTS:-}" ] || [ -n "$how" ] || echo active > "$sc/portcullis-host.service.is-active"
      exit 0 ;;
  esac
fi
if [ "$*" = "is-enabled portcullis-host.timer" ]; then
  if [ "${HE_TIMER:-}" = enabled ] || grep -q '^systemctl enable --now portcullis-host.timer' "$HE_LOG"; then echo enabled; exit 0; fi
  echo disabled; exit 1
fi
echo "systemctl $*" >> "$HE_LOG"
[ "${HE_SYSTEMCTL_RC:-0}" = 0 ]
STUB
cat > "$HE/bin/id" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  -u) echo "${HE_UID:-1000}" ;; -g) echo 1000 ;; -un) echo "${HE_USER:-pc}" ;;
  *) exec /usr/bin/id "$@" ;;
esac
STUB
cat > "$HE/bin/getent" <<'STUB'
#!/usr/bin/env bash
[ "$1" = passwd ] && [ "$2" = "${HE_USER:-pc}" ] || exit 2
echo "$2:x:1000:1000:PC:${HE_HOMEDIR-/home/pc}:/bin/bash"
STUB
cat > "$HE/bin/uname" <<'STUB'
#!/usr/bin/env bash
[ "$*" = -m ] && { echo "${HE_ARCH:-x86_64}"; exit 0; }
exec /usr/bin/uname "$@"
STUB
chmod +x "$HE/hostcare" "$HE/bin/"*
# he_reset [runtime] — a fresh checkout and system tree.
he_reset() {
  rm -rf "${HE:?}/root" "${HE:?}/sys" "${HE:?}/xdg"
  mkdir -p "$HE/root/hostcare" "$HE/sys/run/systemd/system" "$HE/sys/etc/systemd/system" "$HE/sys/usr/local/lib" "$HE/sys/etc" "$HE/xdg"
  printf 'PORTCULLIS_DOMAIN=h.example\nCONTAINER_RUNTIME=%s\n' "${1:-docker}" > "$HE/root/.env"
  : > "$HE/root/docker-compose.yml"; : > "$HE/root/hostcare/Dockerfile"
  printf '22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n' > "$HE/sys/mountinfo"
  : > "$HE/log"; rm -f "$HE/stdin"
}
HE_ETC="$HE/sys/etc/portcullis-hostcare" HE_LIBD="$HE/sys/usr/local/lib/portcullis" HE_UNITS="$HE/sys/etc/systemd/system"
HE_INSTALLED="$HE_LIBD/hostcare"
# he <shell code> — the code with the libs sourced (sets RC, OUT, ERR).
he() {
  RC=0
  ( cd "$HE/root" && env PATH="$HE/bin:$PATH" HE_LOG="$HE/log" HE_STDIN="$HE/stdin" HE_BIN_SRC="$HE/hostcare" \
      PORTCULLIS_ROOT="$HE/root" PORTCULLIS_HOME="$HE/root" PORTCULLIS_LIB="$HERE/../scripts/lib" NO_COLOR=1 \
      XDG_RUNTIME_DIR="$HE/xdg" HE_SYS="$HE/sys" bash -c 'set -euo pipefail
        for _l in common network vault pki certs keycloak users domains mcpgate sessions dns config status monitoring backup signin vpn link mail ssh worker host db stack; do
          source "$PORTCULLIS_LIB/$_l.sh"
        done
        HOST_BIN="$HE_SYS/usr/local/lib/portcullis/hostcare" HOST_LIB_DIR="$HE_SYS/usr/local/lib/portcullis"
        HOST_ETC_DIR="$HE_SYS/etc/portcullis-hostcare" HOST_UNIT_DIR="$HE_SYS/etc/systemd/system"
        HOST_SYSTEMD_RUN="$HE_SYS/run/systemd/system" HOST_PRIOR="$HE_SYS/var/lib/portcullis-hostcare/prior.json"
        HOST_STATE_DIR="$HE_SYS/var/lib/portcullis-hostcare" HOST_MOUNTINFO="$HE_SYS/mountinfo"
        # R58: disable waits for a running run; short here (a case sets
        # its own HOST_DISABLE_WAIT), polling without a pause.
        HOST_DISABLE_WAIT=20 HOST_DISABLE_POLL=0
        # A rootless Podman map (unused under docker): 0 → 1000, 1… → 100000….
        _RT_UID_OP=1000 _RT_UID_START=100000 _RT_UID_N=65536 _RT_GID_OP=1000 _RT_GID_START=100000 _RT_GID_N=65536
        '"$1" ) >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?
  OUT="$(cat "$WORK/out")"; ERR="$(cat "$WORK/err")"
}
# Podman: no engine socket checks (runtime_check's own tests cover them).
HE_POD='runtime_check() { runtime_export; }; '
# he_steps — the log as step names (root steps through sudo, the tree's
# chown helper, the Hub's recreate). Step 6 is one root script (sudo's log
# keeps its first line): its install -d, each put's chown of its temporary
# file (named by the destination dir), the chown -h and daemon-reload.
he_steps() {
  awk -v r="$HE/root" '
    /^docker run .*chown 10001:10001/ { print "tree"; next }
    /^sudo -n sh -eu -c SRC=/ { print "root-script"; next }
    /^install -d / { print "dirs"; next }
    /^chown 0:0 .*\/usr\/local\/lib\/portcullis\/\.hostcare-put\./ { print "binary"; next }
    /^chown 0:0 .*\/etc\/portcullis-hostcare\/\.hostcare-put\./ { print "config"; next }
    /^chown 0:0 .*\/etc\/systemd\/system\/\.hostcare-put\./ { print "units"; next }
    /^chown -h 0:0 / { print "chown"; next }
    /^systemctl daemon-reload/ { print "daemon-reload"; next }
    /^sudo -n .*hostcare enable --settings-stdin$/ { print "hostcare-enable"; next }
    /^sudo -n systemctl enable --now portcullis-host.timer portcullis-host-request.path$/ { print "enable-now"; next }
    /^sudo -n systemctl enable portcullis-host-boot.service$/ { print "enable-boot"; next }
    /^sudo -n rm / { print "rm"; next }
    /^sudo -n timeout -k 2 [0-9]+ .*hostcare status --json / { print "status-read"; next }
    /^docker compose hub / { print "hub"; next }
    /^sudo / && $0 != "sudo -n true" { print "other-sudo: " $0 }' "$HE/log" | uniq | paste -sd' ' -
}
he_tree() { [ -e "$HE/root/hostcare-data" ] && echo tree || echo none; }

he_reset
he 'cmd_host enable'
expect_eq "host_enable_as_operator_uses_sudo: exit 0" "$RC" 0
expect_eq "host_enable_as_operator_uses_sudo: tree, config, binary, units, chown, daemon-reload, hostcare enable, units enabled, then the Hub" \
  "$(he_steps)" "tree root-script dirs config dirs binary units chown daemon-reload hostcare-enable enable-now enable-boot hub"
expect_eq "host_enable_as_operator_uses_sudo: every root step through sudo -n" \
  "$(grep -c '^sudo -n sh -eu -c SRC=' "$HE/log"):$(grep -c '^sudo [^-]' "$HE/log" || true)" "1:0"
# (a) Every staged file goes through put: each temporary file next to its
# destination chowned 0:0, the destinations byte-equal to the staged files
# with the stated modes, no temporary file left.
expect_eq "host_enable_staged_files_put: one chown 0:0 per file (binary, config, four units)" \
  "$(grep -c "^chown 0:0 $HE_LIBD/\.hostcare-put\.[A-Za-z0-9]*$" "$HE/log"):$(grep -c "^chown 0:0 $HE_ETC/\.hostcare-put\.[A-Za-z0-9]*$" "$HE/log"):$(grep -c "^chown 0:0 $HE_UNITS/\.hostcare-put\.[A-Za-z0-9]*$" "$HE/log")" "1:1:4"
expect_eq "host_enable_staged_files_put: hostcare 0755, config.json 0644, the units 0644, the binary = the extracted one, no temporary file left" \
  "$(file_mode "$HE_INSTALLED") $(file_mode "$HE_ETC/config.json") $(cd "$HE_UNITS" && for u in *; do file_mode "$u"; done | sort -u):$(cmp -s "$HE_INSTALLED" "$HE/hostcare" && echo same):$(find "$HE/sys" -name '.hostcare-put.*' | wc -l | tr -d ' ')" \
  "755 644 644:same:0"
expect_eq "host_enable_makes_hostcare_data_and_recreates_hub: the tree's modes" \
  "$(file_mode "$HE/root/hostcare-data") $(file_mode "$HE/root/hostcare-data/hub") $(file_mode "$HE/root/hostcare-data/host")" "755 750 755"
expect_eq "host_enable_makes_hostcare_data_and_recreates_hub: hub/ via ct_own 10001:10001, host/ chowned 0:0" \
  "$(grep -c "^docker run .*src=$HE/root/hostcare-data/hub,.*chown 10001:10001 /t/0$" "$HE/log"):$(grep -c "^chown -h 0:0 $HE/root/hostcare-data/host$" "$HE/log")" "1:1"
expect_eq "host_enable_makes_hostcare_data_and_recreates_hub: rt_up_service hub with the overlay in COMPOSE_FILE" \
  "$(grep '^docker compose hub ' "$HE/log")" "docker compose hub [$HE/root/docker-compose.yml:$HE/root/docker-compose.hostcare.yml]"
expect_eq "host enable: the image built from the checkout's hostcare/ and the amd64 binary copied out" \
  "$(grep -E '^docker (build|create|cp|rm) ' "$HE/log" | sed "s|$HE/root|ROOT|g; s|ROOT/tmp/hostcare\.[^/]*/|TMP/|")" \
  "docker build -t portcullis-hostcare:local -f ROOT/hostcare/Dockerfile ROOT/hostcare
docker create --entrypoint /hostcare-linux-amd64 portcullis-hostcare:local
docker cp c0ffee:/hostcare-linux-amd64 TMP/hostcare
docker rm c0ffee"
expect_eq "host enable: check-host ran on the extracted binary before any root step" \
  "$(grep -nE '^(hostcare check-host|sudo -n sh)' "$HE/log" | head -n1 | cut -d: -f2-)" "hostcare check-host"
expect_eq "host enable: the installed config, binary and four units" \
  "$(jq -r '[.carrier, .in_dir, .out_dir, .checkout] | join(" ")' "$HE_ETC/config.json" 2>&1):$(file_mode "$HE_INSTALLED"):$(cd "$HE_UNITS" && ls | paste -sd' ' -)" \
  "primary $HE/root/hostcare-data/hub $HE/root/hostcare-data/host $HE/root:755:portcullis-host-boot.service portcullis-host-request.path portcullis-host.service portcullis-host.timer"
case "$OUT" in *"Host care is on: mode C, window sun@03:00+120, grace 14 days, security updates"*"host care's status.json is unreadable: it is missing"*) t_pass "host enable prints the settings and the Host block" ;; *) t_fail "host enable output: $OUT" ;; esac
expect_eq "host enable: its scratch under tmp/ is gone, nothing staged" "$(ls -A "$HE/root/tmp")" ""
# Carried from Task 1: the parsed options and their defaults, as enable
# hands them to hostcare (the settings document on its stdin, §21.3).
expect_eq "host_enable_settings_defaults: mode C, sun@03:00+120, grace 14, security, seq 1, actor cli:pc" \
  "$(jq -c 'del(.written_at)' "$HE/stdin")" \
  '{"v":1,"seq":1,"mode":"C","window":{"days":["sun"],"start":"03:00","minutes":120},"grace_days":14,"updates":"security","actor":"cli:pc"}'
expect_eq "host_enable_settings_defaults: written_at is RFC 3339 UTC" "$(jq -r '.written_at | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")' "$HE/stdin")" true
while IFS='|' read -r args want; do
  he_reset
  he "cmd_host enable $args"
  expect_eq "host_enable_settings: '$args' reaches hostcare's stdin" "$RC:$(jq -c '{mode, window, grace_days, updates}' "$HE/stdin" 2>&1)" "0:$want"
done <<'EOF'
--all-updates|{"mode":"C","window":{"days":["sun"],"start":"03:00","minutes":120},"grace_days":14,"updates":"all"}
--security-only|{"mode":"C","window":{"days":["sun"],"start":"03:00","minutes":120},"grace_days":14,"updates":"security"}
--mode A --window daily@04:30 --grace 1 --all-updates|{"mode":"A","window":{"days":["mon","tue","wed","thu","fri","sat","sun"],"start":"04:30","minutes":120},"grace_days":1,"updates":"all"}
--mode B --window sun,sat@02:00+180 --grace 90 --security-only|{"mode":"B","window":{"days":["sat","sun"],"start":"02:00","minutes":180},"grace_days":90,"updates":"security"}
EOF
case "$OUT" in *"mode B, window sat,sun@02:00+180, grace 90 days, security updates"*) t_pass "host enable's line shows the chosen settings" ;; *) t_fail "host enable line: $OUT" ;; esac

# Print mode: sudo -n refused and no terminal.
he_reset
HE_SUDO=fail he 'cmd_host enable'
expect_eq "host_enable_sudo_noninteractive: exit 1, no root step ran" "$RC:$(grep '^sudo ' "$HE/log" | paste -sd' ' -)" "1:sudo -n true"
expect_eq "host_enable_print_mode_leaves_no_tree" "$(he_tree)" none
# The printed root steps: one sh script (the staged files through put),
# then the settings, the units and the Hub's recreate.
he_block() { printf '%s\n' "$OUT" | awk '/^sudo sh -eu <<'"'"'EOF'"'"'$/ { f = 1; next } /^EOF$/ { f = 0 } f' > "$HE/install.sh"; }
he_block_sh() {  # the printed install script run with sh (the tests' "root")
  RC=0
  ( cd / && env PATH="$HE/bin:$PATH" HE_LOG="$HE/log" sh -eu "$HE/install.sh" ) >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?
  OUT="$(cat "$WORK/out")"; ERR="$(cat "$WORK/err")"
}
he_block
expect_eq "host_enable_print_mode: the printed install script is POSIX sh, its sources are the stage, the tree's owners the operator / Hub ids" \
  "$(sh -n "$HE/install.sh" 2>&1; echo $?):$(grep -cxF "SRC='$HE/root/tmp/hostcare-install'" "$HE/install.sh"):$(grep -cxF "USRC='$HE/root/tmp/hostcare-install'" "$HE/install.sh"):$(grep -cE '^(OU|OG)=1000$' "$HE/install.sh"):$(grep -cE '^(HU|HG)=10001$' "$HE/install.sh"):$(grep -c 'install -o 0 -g 0 -m' "$HE/install.sh" || true)" \
  "0:1:1:2:2:0"
expect_eq "host_enable_print_mode_leaves_no_tree: after the script, the settings, the units and the Hub's recreate last" \
  "$(printf '%s\n' "$OUT" | sed -n '/^EOF$/,$p' | sed "s|$HE/root|ROOT|g; s|$HE/sys|SYS|g")" \
  "EOF
sudo 'SYS/usr/local/lib/portcullis/hostcare' enable --settings-stdin < 'ROOT/tmp/hostcare-install/settings.json'
sudo systemctl enable --now portcullis-host.timer portcullis-host-request.path
sudo systemctl enable portcullis-host-boot.service
Then, as pc (not root), recreate the Hub with host care:
  cd 'ROOT' && ./portcullis up"
expect_eq "host enable print mode: the staging dir is the operator's 0700 with the seven files, the scratch gone" \
  "$(file_mode "$HE/root/tmp/hostcare-install"):$(ls "$HE/root/tmp/hostcare-install" | paste -sd' ' -):$(ls -A "$HE/root/tmp" | paste -sd' ' -)" \
  "700:config.json hostcare portcullis-host-boot.service portcullis-host-request.path portcullis-host.service portcullis-host.timer settings.json:hostcare-install"
he 'cmd_host enable'
expect_eq "host enable after print mode: the staged files are removed on success" "$RC:$(ls -A "$HE/root/tmp")" "0:"

# (a) The printed script, run with sh: the staged files installed through
# put (root-owned modes as stated), the tree made.
he_reset
HE_SUDO=fail he 'cmd_host enable'; he_block; : > "$HE/log"
he_block_sh
expect_eq "host_enable_printed_script_installs: exit 0; hostcare 0755 = the staged one, config.json 0644 = the staged one, four units 0644; the tree 755 750 755" \
  "$RC:$(file_mode "$HE_INSTALLED"):$(cmp -s "$HE_INSTALLED" "$HE/root/tmp/hostcare-install/hostcare" && echo same):$(file_mode "$HE_ETC/config.json"):$(cmp -s "$HE_ETC/config.json" "$HE/root/tmp/hostcare-install/config.json" && echo same):$(cd "$HE_UNITS" && ls | wc -l | tr -d ' '):$(cd "$HE_UNITS" && for u in *; do file_mode "$u"; done | sort -u):$(file_mode "$HE/root/hostcare-data") $(file_mode "$HE/root/hostcare-data/hub") $(file_mode "$HE/root/hostcare-data/host")" \
  "0:755:same:644:same:4:644:755 750 755"
expect_eq "host_enable_printed_script_installs: root ownership (each put's chown 0:0, the tree's owners), no temporary file left" \
  "$(grep -c '^chown 0:0 .*/\.hostcare-put\.' "$HE/log"):$(grep -cx 'chown 1000:1000 \.' "$HE/log"):$(grep -cx 'chown 10001:10001 \.' "$HE/log"):$(grep -cx 'chown 0:0 \.' "$HE/log"):$(grep -c "^chown -h 0:0 $HE/root/hostcare-data/host$" "$HE/log"):$(find "$HE/sys" -name '.hostcare-put.*' | wc -l | tr -d ' ')" \
  "6:1:1:1:1:0"
# Fix round 1: the tree's dirs are never followed. A symlinked (or
# non-directory) hostcare-data is refused before any owner change, its
# target untouched; an existing real one gets its owner and mode set from
# inside it (cd -P, pwd -P = the path).
for kind in symlink file; do
  he_reset
  HE_SUDO=fail he 'cmd_host enable'; he_block; : > "$HE/log"
  rm -rf -- "${HE:?}/victim"; mkdir -m 0700 "$HE/victim"
  if [ "$kind" = symlink ]; then ln -s "$HE/victim" "$HE/root/hostcare-data"; else : > "$HE/root/hostcare-data"; fi
  he_block_sh
  expect_eq "host_enable_printed_script_refuses_${kind}_tree: exit non-zero naming it, no tree owner change, the target's mode kept" \
    "$([ "$RC" != 0 ] && echo failed):$(printf '%s' "$ERR" | grep -cF "host care: $HE/root/hostcare-data is a symlink or not a directory: refused"):$(grep -c '^chown [0-9]*:[0-9]* \.$' "$HE/log" || true):$(file_mode "$HE/victim"):$([ -e "$HE/victim/hub" ] && echo hub)" \
    "failed:1:0:700:"
done
he_reset
HE_SUDO=fail he 'cmd_host enable'; he_block; : > "$HE/log"
mkdir -m 0700 "$HE/root/hostcare-data"
he_block_sh
expect_eq "host_enable_printed_script_existing_tree: an existing real hostcare-data → owner set on . from inside it, mode 0755" \
  "$RC:$(grep -cx 'chown 1000:1000 \.' "$HE/log"):$(file_mode "$HE/root/hostcare-data")" "0:1:755"
# A symlinked staged binary or config: refused, nothing read through the
# link, nothing of it installed, exit non-zero.
echo 'SECRET-SHADOW' > "$HE/secret"
for f in hostcare config.json; do
  he_reset
  HE_SUDO=fail he 'cmd_host enable'; he_block; : > "$HE/log"
  rm -f "$HE/root/tmp/hostcare-install/$f"; ln -s "$HE/secret" "$HE/root/tmp/hostcare-install/$f"
  he_block_sh
  expect_eq "host_enable_printed_script_refuses_symlinked_$f: exit non-zero naming it, nothing of it installed, the link's target never copied" \
    "$([ "$RC" != 0 ] && echo failed):$(printf '%s' "$ERR" | grep -cF "host care: $HE/root/tmp/hostcare-install/$f is a symlink or not a regular file: refused, nothing was installed from it"):$( { [ -e "$HE_INSTALLED" ] && [ "$f" = hostcare ]; } || { [ -e "$HE_ETC/config.json" ] && [ "$f" = config.json ]; } && echo installed):$(grep -rl SECRET-SHADOW "$HE/sys" 2>/dev/null | wc -l | tr -d ' ')" \
    "failed:1::0"
done

# (a) put itself (sh): a regular file within the cap only, read from one
# descriptor whose identity is the path's own; nothing left on a refusal.
HS_SHIM="$HE/shim"
# hs_shim <tool> <shell code> — a PATH shim running the code, then the real tool.
hs_shim() {
  rm -rf "${HS_SHIM:?}"; mkdir -p "$HS_SHIM"
  printf '#!/usr/bin/env bash\n%s\nexec %q "$@"\n' "$2" "$(command -v "$1")" > "$HS_SHIM/$1"
  chmod +x "$HS_SHIM/$1"
}
HS_WITH='PATH="$HE_SYS/../shim:$PATH"; '
HP_SRC="$HE/root/tmp/put-src"
hp() { he "$HS_WITH"'_host_root_put "$PORTCULLIS_ROOT/tmp" put-src "$HE_SYS/etc/put-dst" 0644 '"$1"; }
hp_state() { printf '%s:%s:%s' "$([ -e "$HE/sys/etc/put-dst" ] && cat "$HE/sys/etc/put-dst" || echo none)" \
  "$(find "$HE/sys/etc" -name '.hostcare-put.*' | wc -l | tr -d ' ')" "$(file_mode "$HE/sys/etc/put-dst" 2>/dev/null || echo -)"; }
he_reset; mkdir -p "$HE/root/tmp"; rm -rf "${HS_SHIM:?}"
printf 'sixteen-bytes-ok' > "$HP_SRC"; hp 16
expect_eq "host_put: exactly the cap → installed 0644, no temporary file" "$RC:$(hp_state)" "0:sixteen-bytes-ok:0:644"
he_reset; mkdir -p "$HE/root/tmp" "$HE/shim"; printf 'seventeen-bytes!!' > "$HP_SRC"; hp 16
expect_eq "host_put: one byte over the cap → refused, nothing installed or left" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'is larger than 16 bytes: refused'):$(hp_state)" "1:1:none:0:-"
for kind in symlink fifo dir missing; do
  he_reset; mkdir -p "$HE/root/tmp" "$HE/shim"
  case "$kind" in symlink) ln -s "$HE/secret" "$HP_SRC" ;; fifo) mkfifo "$HP_SRC" ;; dir) mkdir "$HP_SRC" ;; esac
  hp 64
  expect_eq "host_put: a $kind source → refused before any open, nothing installed" \
    "$RC:$(printf '%s' "$ERR" | grep -c 'is a symlink or not a regular file: refused'):$(hp_state)" "1:1:none:0:-"
done
# A swap after the type check (the shim of mktemp, which runs between the
# check and the open): a symlink to another file, or a FIFO (no hang:
# the open is under timeout).
for how in 'ln -sfn "$HE_SYS/../secret" "$s"' 'rm -f "$s"; mkfifo "$s"'; do
  he_reset; mkdir -p "$HE/root/tmp"; printf 'staged' > "$HP_SRC"
  hs_shim mktemp 's="$PORTCULLIS_ROOT/tmp/put-src"; '"$how"
  hp 64
  expect_eq "host_put_swap ($how): refused, nothing of the other file, no temporary file left" \
    "$RC:$(printf '%s' "$ERR" | grep -c 'was replaced by a symlink or not a regular file while it was read: refused'):$(hp_state)" "1:1:none:0:-"
done
# A swap between the open and the identity check (the shim of stat, first
# call): the descriptor is the old file, the path another one → refused.
he_reset; mkdir -p "$HE/root/tmp"; printf 'staged' > "$HP_SRC"; printf 'other' > "$HP_SRC.other"
hs_shim stat '[ -e "$HE_SYS/swapped" ] || { mv -f "$PORTCULLIS_ROOT/tmp/put-src.other" "$PORTCULLIS_ROOT/tmp/put-src"; : > "$HE_SYS/swapped"; }'
hp 64
expect_eq "host_put_swap (mv between the open and the identity check): refused, nothing installed" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'was replaced'):$([ -e "$HE/sys/swapped" ] && echo swapped):$(hp_state)" "1:1:swapped:none:0:-"
rm -rf "${HS_SHIM:?}"
# Fix round 1: a symlinked staging DIRECTORY (its target holds a regular
# file of that name) → refused by cd -P / pwd -P, nothing read through it.
he_reset; mkdir -p "$HE/root/tmp" "$HE/shim" "$HE/rootonly"; echo SECRET-SHADOW > "$HE/rootonly/put-src"
ln -s "$HE/rootonly" "$HE/root/tmp/stg"
he '_host_root_put "$PORTCULLIS_ROOT/tmp/stg" put-src "$HE_SYS/etc/put-dst" 0644 64'
expect_eq "host_put: a symlinked staging directory → refused, nothing installed or left" \
  "$RC:$(printf '%s' "$ERR" | grep -cF "the staging directory $HE/root/tmp/stg isn't that directory (a symlink in its path?): refused"):$(hp_state):$(grep -rl SECRET-SHADOW "$HE/sys" 2>/dev/null | wc -l | tr -d ' ')" "1:1:none:0:-:0"
# … swapped for a symlink after the first look (the mktemp shim): the
# child's own cd -P / pwd -P refuses it, the temporary file removed.
he_reset; mkdir -p "$HE/root/tmp/stg" "$HE/rootonly"; echo SECRET-SHADOW > "$HE/rootonly/put-src"; printf 'staged' > "$HE/root/tmp/stg/put-src"
hs_shim mktemp 'd="$PORTCULLIS_ROOT/tmp/stg"; [ -L "$d" ] || { mv "$d" "$d.real"; ln -s "$HE_SYS/../rootonly" "$d"; }'
he "$HS_WITH"'_host_root_put "$PORTCULLIS_ROOT/tmp/stg" put-src "$HE_SYS/etc/put-dst" 0644 64'
expect_eq "host_put_swap (the staging dir swapped for a symlink after the first look): refused, nothing installed or left" \
  "$RC:$(printf '%s' "$ERR" | grep -cF "the staging directory $HE/root/tmp/stg isn't that directory"):$([ -L "$HE/root/tmp/stg" ] && echo swapped):$(hp_state):$(grep -rl SECRET-SHADOW "$HE/sys" 2>/dev/null | wc -l | tr -d ' ')" "1:1:swapped:none:0:-:0"
rm -rf "${HS_SHIM:?}"
# … and a hard-linked source (one name in the stage, another elsewhere).
he_reset; mkdir -p "$HE/root/tmp" "$HE/shim"; printf 'staged' > "$HE/root/hl-target"; ln "$HE/root/hl-target" "$HP_SRC"
hp 64
expect_eq "host_put: a hard-linked source → refused, nothing installed or left" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'has more than one hard link: refused'):$(hp_state)" "1:1:none:0:-"
# A name with a slash, or a relative staging dir → refused before anything.
he_reset; mkdir -p "$HE/root/tmp"; printf 'staged' > "$HP_SRC"
he '_host_root_put "$PORTCULLIS_ROOT" tmp/put-src "$HE_SYS/etc/put-dst" 0644 64'
expect_eq "host_put: a name with a slash → refused" "$RC:$(printf '%s' "$ERR" | grep -c "isn't a file name in its staging directory"):$(hp_state)" "1:1:none:0:-"
he '_host_root_put tmp put-src "$HE_SYS/etc/put-dst" 0644 64'
expect_eq "host_put: a relative staging dir → refused" "$RC:$(printf '%s' "$ERR" | grep -c "isn't a file name in an absolute staging directory"):$(hp_state)" "1:1:none:0:-"

# config.json holds no secret (it is 0644, read by the operator in status):
# exactly §21.2's keys, each value a path, a name, an id or a flag. A new key
# fails here until it is reviewed (a secret would need 0640 and the
# operator's group).
he_reset
he 'host_config_json primary'
expect_eq "host_config_json_no_secret: exactly §21.2's key set (operator's too)" \
  "$RC:$(printf '%s' "$OUT" | jq -c '[(keys), (.operator | keys)]')" \
  '0:[["carrier","checkout","holds_core","in_dir","lock_file","operator","out_dir","runtime","server","textfile_dir","v","writer_uid"],["gid","home","runtime_dir","uid","user"]]'
expect_eq "host_config_json_no_secret: every value a path, a short name, a number, a flag or null" \
  "$(printf '%s' "$OUT" | jq -r '[.. | scalars | select(type == "string" and ((test("^/[A-Za-z0-9._/@+-]*$") or test("^[a-z][a-z0-9_-]{0,31}$")) | not))] | length')" 0

# Rootless Podman: hub/'s printed owner is the mapped id, never the raw 10001.
he_reset podman
HE_SUDO=fail he "$HE_POD"'cmd_host enable'
expect_eq "host_enable_print_mode_mapped_owner" \
  "$RC:$(printf '%s\n' "$OUT" | grep -cx 'HU=110000'):$(printf '%s\n' "$OUT" | grep -cx 'HG=110000'):$(printf '%s\n' "$OUT" | grep -c -- '10001' || true)" "1:1:1:0"
expect_eq "host enable under podman: podman build --format docker" \
  "$(grep -c "^podman build --format docker -t portcullis-hostcare:local -f $HE/root/hostcare/Dockerfile $HE/root/hostcare$" "$HE/log"):$(grep -c '^docker build' "$HE/log" || true)" "1:0"
he_reset podman
HE_SUDO=fail he "$HE_POD"'unset _RT_UID_START; runtime_id_maps() { return 1; }; cmd_host enable'
expect_eq "host enable: an unreadable rootless map refuses, nothing printed or made" \
  "$RC:$(printf '%s' "$ERR" | grep -c "can't read the rootless id map"):$(printf '%s\n' "$OUT" | grep -c '^  install' || true):$(he_tree):$(grep -c '^sudo' "$HE/log" || true)" "1:1:0:none:0"

# Failures before step 6 leave no tree.
he_reset
HE_CHECK=3 he 'cmd_host enable'
expect_eq "host_enable_unsupported_installs_nothing: exit 1, the reason, no sudo at all" \
  "$RC:$(printf '%s' "$ERR" | grep -c "host care can't run on this host: alpine: this distribution isn't supported"):$(grep -c '^sudo' "$HE/log" || true)" "1:1:0"
expect_eq "host_enable_failure_leaves_no_tree: check-host exit 3" "$(he_tree):$(ls -A "$HE/root/tmp")" "none:"
he_reset
HE_RUN_RC=1 he 'cmd_host enable'
expect_eq "host_enable_failure_leaves_no_tree: the tree's chown failing removes the tree this run made" \
  "$RC:$(he_tree):$(grep -c '^sudo -n sh' "$HE/log" || true):$(ls -A "$HE/root/tmp")" "1:none:0:"
he_reset
HE_ARCH=riscv64 he 'cmd_host enable'
expect_eq "host enable: an unknown CPU is refused" "$RC:$(printf '%s' "$ERR" | grep -c 'no hostcare binary for this CPU (riscv64)'):$(he_tree)" "1:1:none"
he_reset
HE_ARCH=aarch64 he 'cmd_host enable'
expect_eq "host enable: aarch64 → the arm64 binary" "$RC:$(grep -c '^docker create --entrypoint /hostcare-linux-arm64 portcullis-hostcare:local$' "$HE/log")" "0:1"

# R4: a failed first enable removes what it installed; a second one keeps it.
for rcmsg in "1|hostcare enable failed (exit 1)" "5|hostcare refused config.json: bad_in_dir" "6|a host care run is already going: try again in a few minutes"; do
  he_reset
  HE_ENABLE_RC="${rcmsg%%|*}" HE_ENABLE_ERR=bad_in_dir he 'cmd_host enable'
  expect_eq "host_enable_first_failure_cleans_up (exit ${rcmsg%%|*}): exit 1 with the message" \
    "$RC:$(printf '%s' "$ERR" | grep -cF "${rcmsg#*|}")" "1:1"
  expect_eq "host_enable_first_failure_cleans_up (exit ${rcmsg%%|*}): no binary, config dir, lib dir, unit or tree left; nothing enabled; no Hub recreate" \
    "$(find "$HE/sys/usr/local/lib" "$HE/sys/etc" "$HE_UNITS" -mindepth 1 -maxdepth 1 -name '*portcullis*' | wc -l | tr -d ' '):$(he_tree):$(grep -cE '^sudo -n systemctl enable|^docker compose' "$HE/log" || true):$(ls -A "$HE/root/tmp")" "0:none:0:"
done
expect_eq "host enable passes hostcare's stderr through (exit 6)" "$(printf '%s' "$ERR" | grep -c '^bad_in_dir$')" 1

he_mk_on() {  # an enabled host: config, tree and a status with settings seq $1
  mkdir -p "$HE_ETC" "$HE/root/hostcare-data/hub" "$HE/root/hostcare-data/host"
  echo old > "$HE_ETC/config.json"
  printf '%s\n' "$1" > "$HE/root/hostcare-data/host/status.json"
}
he_reset; he_mk_on '{"v":1,"settings":{"seq":4,"source":"cli"}}'
HE_TIMER=enabled he 'cmd_host enable --mode A'
expect_eq "host_enable_again_updates: seq 4 → 5, the binary installed again (R11)" \
  "$RC:$(jq -c '[.seq, .mode]' "$HE/stdin"):$(grep -c "^chown 0:0 $HE_LIBD/\.hostcare-put\." "$HE/log")" "0:[5,\"A\"]:1"
he_reset; he_mk_on '{"v":1,"settings":{"seq":4}}'
HE_ENABLE_RC=1 he 'cmd_host enable'
expect_eq "host_enable_second_failure_keeps_state: exit 1, stays-on message, nothing removed, the tree kept" \
  "$RC:$(printf '%s' "$ERR" | grep -c "host care stays on with its previous settings: fix the cause and run ./portcullis host enable again"):$(grep -c '^sudo -n rm' "$HE/log" || true):$([ -x "$HE_INSTALLED" ] && echo bin):$(he_tree):$(grep -c '^docker compose' "$HE/log" || true)" "1:1:0:bin:tree:0"
# R4b: a second enable whose new config hostcare refuses (exit 5) puts the
# previous config.json back, root-owned 0644.
he_reset; he_mk_on '{"v":1,"settings":{"seq":4}}'
HE_ENABLE_RC=5 HE_ENABLE_ERR=bad_in_dir he 'cmd_host enable'
expect_eq "host_enable_second_refused_config_restored: exit 1, the message, the old config back (0644, through put as root: the enable's put and the restore's)" \
  "$RC:$(printf '%s' "$ERR" | grep -c "hostcare refused config.json: bad_in_dir. The previous config.json was put back. host care stays on"):$(cat "$HE_ETC/config.json"):$(file_mode "$HE_ETC/config.json"):$(grep -c '^sudo -n sh -eu -c put() {$' "$HE/log"):$(grep -c "^chown 0:0 $HE_ETC/\.hostcare-put\." "$HE/log")" \
  "1:1:old:644:1:2"
he_reset; he_mk_on '{"v":1,"settings":{"seq":4}}'
HE_ENABLE_RC=1 he 'cmd_host enable'
expect_eq "host enable again: a non-5 failure leaves the new config (no restore)" "$RC:$(grep -c '^sudo -n sh -eu -c put() {$' "$HE/log" || true)" "1:0"
# R4b: a failed first enable that left prior.json (host changes it couldn't
# put back), or whose check can't be made, keeps everything for disable.
for case_ in "HE_LEAVE_PRIOR=1|prior.json left" "HE_TEST_FAIL=1|the check failing"; do
  he_reset
  export "${case_%%|*}"
  HE_ENABLE_RC=1 he 'cmd_host enable'
  unset HE_LEAVE_PRIOR HE_TEST_FAIL
  expect_eq "host_enable_first_failure_keeps_for_disable (${case_#*|}): exit 1, the disable message, binary / config / units / tree kept, nothing removed, no Hub recreate" \
    "$RC:$(printf '%s' "$ERR" | grep -c "host care's enable didn't finish: run ./portcullis host disable to put the host back"):$([ -x "$HE_INSTALLED" ] && echo bin):$([ -f "$HE_ETC/config.json" ] && echo cfg):$(find "$HE_UNITS" -name 'portcullis-host*' | wc -l | tr -d ' '):$(he_tree):$(grep -cE '^sudo -n (rm|rmdir)|^docker compose' "$HE/log" || true)" \
    "1:1:bin:cfg:4:tree:0"
done
for bad in '{"settings":{"seq":"4"}}' '{"settings":{"seq":4.5}}' '{"settings":{"seq":0}}' 'not json' '{"settings":null}'; do
  he_reset; he_mk_on "$bad"
  he 'cmd_host enable'
  expect_eq "host enable again with a malformed status ($bad) refuses, nothing changed" \
    "$RC:$(printf '%s' "$ERR" | grep -c "can't read the settings seq"):$(grep -cE '^(sudo|docker build)' "$HE/log" || true)" "1:1:0"
done
he_reset; mkdir -p "$HE/root/hostcare-data/host"; echo 'garbage' > "$HE/root/hostcare-data/host/status.json"
he 'cmd_host enable'
expect_eq "host enable first time with a malformed status → seq 1" "$RC:$(jq -r .seq "$HE/stdin")" "0:1"
he_reset
HE_UP_RC=1 he 'cmd_host enable'
expect_eq "host enable: a failed Hub recreate exits 1 naming ./portcullis up, the units stay enabled" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'run ./portcullis up'):$(grep -c '^sudo -n systemctl enable --now' "$HE/log")" "1:1:1"

# Refusals before anything (no build, no root step).
he_reset
he 'HOST_SYSTEMD_RUN=/nonexistent; cmd_host enable'
expect_eq "host_enable_refuses_without_systemd" "$RC:$(printf '%s' "$ERR" | grep -c 'host care needs systemd'):$(grep -cE '^(docker build|sudo)' "$HE/log" || true)" "1:1:0"
he_reset
HE_USER=Bad.User he 'cmd_host enable'
expect_eq "host enable: an operator name outside ^[a-z_][a-z0-9_-]{0,31}$ is refused first (R5)" "$RC:$(printf '%s' "$ERR" | grep -c "isn't a lower-case Unix name"):$(grep -cE '^(docker build|sudo)' "$HE/log" || true)" "1:1:0"
he_reset
HE_UID=0 he 'cmd_host enable'
expect_eq "host enable as root is refused (operator.uid ≥ 1)" "$RC:$(printf '%s' "$ERR" | grep -c 'not as root'):$(grep -cE '^(docker build|sudo)' "$HE/log" || true)" "1:1:0"
he_reset; mkdir -p "$HE/home2"
he "PORTCULLIS_HOME='$HE/home2'; cmd_host enable"
expect_eq "host enable: PORTCULLIS_ROOT isn't the checkout → refused (R2)" "$RC:$(printf '%s' "$ERR" | grep -c "isn't this checkout"):$(grep -cE '^(docker build|sudo)' "$HE/log" || true)" "1:1:0"

# host_config_json / host_units (pure).
he_reset
ln -s root "$HE/link"
he "PORTCULLIS_ROOT='$HE/link' PORTCULLIS_HOME='$HE/link'; host_config_json primary"
expect_eq "host_config_primary_json (docker): §21.2 for a primary from the physical checkout" "$RC:$OUT" \
  "0:$(jq -cn --arg r "$HE/root" '{v: 1, carrier: "primary", server: "primary", holds_core: true, in_dir: ($r + "/hostcare-data/hub"), out_dir: ($r + "/hostcare-data/host"), textfile_dir: ($r + "/monitoring/textfile"), writer_uid: 10001, operator: {user: "pc", uid: 1000, gid: 1000, home: "/home/pc", runtime_dir: null}, checkout: $r, lock_file: ($r + "/.portcullis.lock"), runtime: "docker"}')"
he_reset podman
he 'host_config_json primary'
expect_eq "host_config_primary_json (podman): writer_uid from the rootless map, runtime_dir, the exact keys" \
  "$RC:$(printf '%s' "$OUT" | jq -c '[.writer_uid, .operator.home, .operator.runtime_dir, .runtime, (keys | length), (.operator | keys)]')" \
  "0:[110000,\"/home/pc\",\"$HE/xdg\",\"podman\",12,[\"gid\",\"home\",\"runtime_dir\",\"uid\",\"user\"]]"
he 'XDG_RUNTIME_DIR=relative; host_config_json primary'
expect_eq "host_config_json: a bad XDG_RUNTIME_DIR under podman refuses" "$RC:$(printf '%s' "$ERR" | grep -c XDG_RUNTIME_DIR)" "1:1"
for h in "relative/home" "/home/pc/" "/home/../pc" "/$(printf 'h%.0s' {1..256})"; do
  he_reset
  HE_HOMEDIR="$h" he 'host_config_json primary'
  expect_eq "host_config_json: home '${h:0:20}' refused" "$RC:$(printf '%s' "$ERR" | grep -c "home")" "1:1"
done
he_reset
he 'PORTCULLIS_ROLE=worker; _worker_agent() { echo "{\"state\":\"ready\",\"server_id\":\"se1\"}"; }; host_config_json worker'
expect_eq "host_config_worker_json: server id, holds_core false, worker-data, 10008, operator + checkout set" \
  "$RC:$(printf '%s' "$OUT" | jq -c '[.carrier, .server, .holds_core, .in_dir == .out_dir, (.in_dir | endswith("/worker-data/hostcare")), .textfile_dir, .writer_uid, .operator.user, .operator.home, (.checkout != null), (.lock_file | endswith("/.portcullis.lock"))]')" \
  '0:["worker","se1",false,true,true,null,10008,"pc","/home/pc",true,true]'
he_reset podman
he 'PORTCULLIS_ROLE=worker; _worker_agent() { echo "{\"state\":\"ready\",\"server_id\":\"se1\"}"; }; host_config_json worker'
expect_eq "host_config_worker_json: writer_uid = ct_host_id 10008 under rootless Podman" "$RC:$(printf '%s' "$OUT" | jq -c .writer_uid)" "0:110007"
for st in '{"state":"joining","server_id":"se1"}' '' '{"state":"ready","server_id":"primary"}' '{"state":"ready","server_id":"se-"}'; do
  he_reset
  he "PORTCULLIS_ROLE=worker; _worker_agent() { printf '%s' '$st'; }; host_config_json worker"
  expect_eq "host_config_worker_json: agent '$st' refused" "$RC:$(printf '%s' "$ERR" | grep -cE "the worker's agent isn't ready: ./portcullis worker status|invalid server id")" "1:1"
done
he_reset
he 'host_units "$PORTCULLIS_ROOT/u" primary; cat "$PORTCULLIS_ROOT/u/portcullis-host.service" "$PORTCULLIS_ROOT/u/portcullis-host.timer" "$PORTCULLIS_ROOT/u/portcullis-host-request.path" "$PORTCULLIS_ROOT/u/portcullis-host-boot.service"'
expect_eq "host_units_docker_vs_podman: the docker units, exact" "$RC:$OUT" "0:# portcullis-host.service — generated by ./portcullis host enable
[Unit]
Description=Portcullis host care (updates, reboot policy, checks)
Wants=network-online.target
After=network-online.target docker.service
[Service]
Type=oneshot
ExecStart=$HE_INSTALLED run
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=3h
# portcullis-host.timer
[Unit]
Description=Hourly Portcullis host care
[Timer]
OnCalendar=hourly
Persistent=true
AccuracySec=1min
[Install]
WantedBy=timers.target
# portcullis-host-request.path — a Hub or CLI reboot request starts a run at once
[Unit]
Description=Portcullis host care: act on a reboot request
[Path]
PathModified=$HE/root/hostcare-data/hub/request.json
Unit=portcullis-host.service
[Install]
WantedBy=paths.target
# portcullis-host-boot.service
[Unit]
Description=Portcullis host care: health check after a host-care reboot
After=multi-user.target docker.service
[Service]
Type=oneshot
ExecStart=$HE_INSTALLED post-boot
TimeoutStartSec=20min
[Install]
WantedBy=multi-user.target"
he_reset podman
he 'host_units "$PORTCULLIS_ROOT/u" primary; grep -h "^After=" "$PORTCULLIS_ROOT/u/"*'
expect_eq "host_units_docker_vs_podman: podman → user@<uid>.service" "$RC:$OUT" "0:After=multi-user.target user@1000.service
After=network-online.target user@1000.service"
he 'host_units "$PORTCULLIS_ROOT/u" worker; grep -h "^PathModified=" "$PORTCULLIS_ROOT/u/"*'
expect_eq "host_units: a worker's request path is worker-data/hostcare" "$RC:$OUT" "0:PathModified=$HE/root/worker-data/hostcare/request.json"

# contract 34a2cf4: enable turns the units on before the Hub's recreate,
# whose COMPOSE_FILE then has the overlay.
he_reset
he 'cmd_host enable'
HE_ENABLE_STEPS=" $(he_steps) "
case "$HE_ENABLE_STEPS" in
  *" enable-now enable-boot hub "*) t_pass "host_enable_units_before_hub: systemctl enable --now of the timer before rt_up_service hub" ;;
  *) t_fail "host_enable_units_before_hub: $HE_ENABLE_STEPS" ;;
esac
expect_eq "host_enable_units_before_hub: the Hub's COMPOSE_FILE has the overlay" \
  "$(grep -c '^docker compose hub .*docker-compose\.hostcare\.yml' "$HE/log")" 1

# ── host care on a worker (contract §21.1 worker row, §21.15; plan 04 Task 3) ──
# hw_reset [runtime] — a fresh worker checkout: the worker's .env and its
# worker-data (0751, as worker join leaves it), no hostcare/ inside.
hw_reset() {
  he_reset "${1:-docker}"
  printf 'PORTCULLIS_ROLE=worker\nCONTAINER_RUNTIME=%s\nPORTCULLIS_WORKER_DATA=%s/root/worker-data\n' "${1:-docker}" "$HE" > "$HE/root/.env"
  mkdir -m 0751 "$HE/root/worker-data"
}
# The worker's agent: ready as se1 (HW_AGENT_ST overrides the answer).
export HW_AGENT_ST='{"state":"ready","server_id":"se1"}'
HW_AGENT='_worker_agent() { printf "%s\n" "$HW_AGENT_ST"; }; '
HW_TREE="$HE/root/worker-data/hostcare"

hw_reset
he "$HW_AGENT"'cmd_host enable'
expect_eq "host_enable_worker_makes_dir_and_config: exit 0" "$RC" 0
expect_eq "host_enable_worker_makes_dir_and_config: the tree as root, then the one root script (config, binary, units through put; no out_dir chown), daemon-reload, hostcare enable, units enabled; no Hub" \
  "$(he_steps)" "other-sudo: sudo -n mkdir -m 0750 -- $HW_TREE other-sudo: sudo -n chown -h 10008:10001 -- $HW_TREE root-script dirs config dirs binary units daemon-reload hostcare-enable enable-now enable-boot status-read"
expect_eq "host_enable_worker_makes_dir_and_config: worker-data/hostcare 0750, 10008:10001 (as root, never following a link: no ct_own helper)" \
  "$(file_mode "$HW_TREE"):$(grep -c '^docker run' "$HE/log" || true)" "750:0"
expect_eq "host_enable_worker_makes_dir_and_config: no hostcare-data/, no out_dir chown 0:0, no Hub recreate" \
  "$(he_tree):$(grep -c '^sudo -n chown -h 0:0' "$HE/log" || true):$(grep -c '^docker compose' "$HE/log" || true)" "none:0:0"
expect_eq "host_enable_worker_makes_dir_and_config: config.json (§21.2 worker: server from the agent, holds_core false, writer 10008, operator + checkout)" \
  "$(jq -c '[.carrier, .server, .holds_core, .in_dir, .out_dir, .textfile_dir, .writer_uid, .operator.user, .operator.uid, .operator.home, .checkout, .lock_file]' "$HE_ETC/config.json" 2>&1)" \
  "$(jq -cn --arg r "$HE/root" '["worker", "se1", false, ($r + "/worker-data/hostcare"), ($r + "/worker-data/hostcare"), null, 10008, "pc", 1000, "/home/pc", $r, ($r + "/.portcullis.lock")]')"
expect_eq "host_enable_worker_makes_dir_and_config: the boot unit after the engine, the request path in worker-data/hostcare" \
  "$(grep -h '^After=\|^PathModified=' "$HE_UNITS/portcullis-host-boot.service" "$HE_UNITS/portcullis-host-request.path")" \
  "After=multi-user.target docker.service
PathModified=$HW_TREE/request.json"
case "$OUT" in *"Host care is on: mode C"*) t_pass "host enable on a worker prints the settings" ;; *) t_fail "host enable on a worker: $OUT $ERR" ;; esac
expect_eq "host enable on a worker: the settings document on hostcare's stdin, seq 1" "$(jq -c '[.mode, .seq]' "$HE/stdin")" '["C",1]'
# R23: the tree is the agent's (0750, 10008:10001), so the operator can't
# traverse it. hw_foreign gives the operator that view (no bits: the tests
# aren't root and can't chown); hw_put writes into it as the agent would.
hw_foreign() { chmod 0 "$HW_TREE"; }
hw_put() { chmod 0750 "$HW_TREE"; cat > "$HW_TREE/status.json"; chmod 0 "$HW_TREE"; }
hw_foreign; : > "$HE/log"
he "$HW_AGENT"'cmd_host status --json'
expect_eq "host_status_worker_reads_as_root: no status yet → missing, read as root through the installed binary (sudo -n)" \
  "$(printf '%s' "$OUT" | jq -c '[.enabled, .status, .problems[0]]'):$(grep -c "^sudo -n timeout -k 2 10 $HE_INSTALLED status --json --config $HE_ETC/config.json$" "$HE/log")" \
  '[true,null,"host care'"'"'s status.json is unreadable: it is missing"]:1'
# The contract's full vector, fresh, seq 6.
HW_DOC="$(jq -c --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '.cases[0].doc | .written_at = $now | .settings.seq = 6' \
  "$HERE/../hostcare/testdata/contract/status_vectors.json")"
printf '%s\n' "$HW_DOC" | hw_put
he "$HW_AGENT"'cmd_host status --json'
expect_eq "host_status_worker_reads_as_root: the agent's 0750 tree read through hostcare status --json, the document as written, fresh" \
  "$(printf '%s' "$OUT" | jq -c '[.stale, .status.settings.seq, (.status == $d)]' --argjson d "$HW_DOC")" '[false,6,true]'
he "$HW_AGENT"'cmd_host status'
expect_eq "host_status_worker_reads_as_root: the Host block shows its facts" \
  "$RC:$(printf '%s\n' "$OUT" | grep -c '^  · mode ')" "0:1"
printf 'garbage\n' | hw_put
he "$HW_AGENT"'cmd_host status --json'
expect_eq "host_status_worker_reads_as_root: an invalid document is still refused" \
  "$(printf '%s' "$OUT" | jq -c '[.status, .problems[0]]')" '[null,"host care'"'"'s status.json is unreadable: it isn'"'"'t a valid status document"]'
# Without root: never "missing", never a fact; text and JSON both say so.
HW_NOROOT="host care's status can't be read without root on a worker (worker-data/hostcare is the agent's): run it where sudo -n works, or as root"
HE_SUDO=fail he "$HW_AGENT"'cmd_host status --json'
expect_eq "host_status_worker_without_root: status null, stale, the no-root problem, nothing says missing" \
  "$(printf '%s' "$OUT" | jq -c '[.enabled, .status, .stale, .problems[0]]'):$(printf '%s' "$OUT" | grep -c missing || true)" \
  "$(jq -cn --arg p "$HW_NOROOT" '[true, null, true, $p]'):0"
HE_SUDO=fail he "$HW_AGENT"'cmd_host status'
expect_eq "host_status_worker_without_root: the Host block says it, no missing, no settings line" \
  "$RC:$(printf '%s\n' "$OUT" | grep -cF "$HW_NOROOT"):$(printf '%s\n' "$OUT" | grep -c 'missing\|mode \|updates:' || true)" "0:1:0"
# The same checks as the operator's read: a NUL, more than 64 KiB, an error.
printf '{"a":1}\0\n' | hw_put
he "$HW_AGENT"'cmd_host status --json'
expect_eq "host_status_worker_reads_as_root: a NUL byte in what hostcare prints is refused" \
  "$(printf '%s' "$OUT" | jq -r '.problems[0]')" "host care's status.json is unreadable: it isn't a valid status document"
head -c 70000 /dev/zero | tr '\0' ' ' | hw_put
he "$HW_AGENT"'cmd_host status --json'
expect_eq "host_status_worker_reads_as_root: more than 64 KiB is refused" \
  "$(printf '%s' "$OUT" | jq -r '.problems[0]')" "host care's status.json is unreadable: it is larger than 64 KiB"
HE_HC_STATUS_ERR="$HW_TREE/status.json: not a regular file" he "$HW_AGENT"'cmd_host status --json'
expect_eq "host_status_worker_reads_as_root: hostcare's refusal is named" \
  "$(printf '%s' "$OUT" | jq -r '.problems[0]')" "host care's status.json is unreadable: hostcare status refused it: $HW_TREE/status.json: not a regular file"
# Final review Minor 3: no binary, or sudo failing after its probe, is "can't
# be read" with the reason, never "hostcare status refused it".
mv "$HE_INSTALLED" "$HE_INSTALLED.off"
he "$HW_AGENT"'cmd_host status --json'
expect_eq "host_status_worker_no_binary_cant_be_read: the reason named, not a refusal by hostcare" \
  "$(printf '%s' "$OUT" | jq -c --arg p "host care's status.json is unreadable: it can't be read (the hostcare binary $HE_INSTALLED is missing or can't be run)" \
     '[.status, (.problems | index($p) != null), any(.problems[]; test("refused it"))]')" '[null,true,false]'
mv "$HE_INSTALLED.off" "$HE_INSTALLED"
HE_SUDO_MIDRUN=fail he "$HW_AGENT"'cmd_host status --json'
expect_eq "host_status_worker_sudo_fails_midrun_cant_be_read: sudo's reason named, not a refusal by hostcare" \
  "$(printf '%s' "$OUT" | jq -c --arg p "host care's status.json is unreadable: it can't be read (sudo failed: a password is required)" \
     '[.status, (.problems | index($p) != null), any(.problems[]; test("refused it"))]')" '[null,true,false]'
# A second enable: the seq from the worker's status.json, read as root.
printf '%s\n' "$HW_DOC" | hw_put; : > "$HE/log"
HE_TIMER=enabled he "$HW_AGENT"'cmd_host enable --mode A'
expect_eq "host enable again on a worker: seq 6 → 7 from worker-data/hostcare/status.json (as root: the seq, then the Host block)" \
  "$RC:$(jq -c '[.mode, .seq]' "$HE/stdin"):$(grep -c "^sudo -n timeout -k 2 10 $HE_INSTALLED status --json" "$HE/log")" '0:["A",7]:2'
expect_eq "host enable again on a worker: the tree kept" "$(chmod 0750 "$HW_TREE"; file_mode "$HW_TREE"; hw_foreign)" 750
# Without root a second enable refuses before anything (no print mode).
: > "$HE/log"; rm -f "$HE/stdin"
HE_SUDO=fail HE_TIMER=enabled he "$HW_AGENT"'cmd_host enable --mode A'
expect_eq "host_enable_worker_again_without_root_refuses: exit 1, the message, no build, no install, nothing printed to run" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'which only root can read (worker-data/hostcare is the agent'"'"'s), and neither root, sudo -n nor an interactive sudo works here: nothing was changed'):$(grep -cE '^(docker build|install)' "$HE/log" || true):$([ -e "$HE/stdin" ] && echo ran || echo none)" \
  "1:1:0:none"
HE_HC_STATUS_ERR="no status yet ($HW_TREE/status.json)" HE_TIMER=enabled he "$HW_AGENT"'cmd_host enable --mode A'
expect_eq "host enable again on a worker, no status.json (as root): refused, nothing changed" \
  "$RC:$(printf '%s' "$ERR" | grep -c "can't read the settings seq from $HW_TREE/status.json as root"):$(grep -cE '^(docker build)' "$HE/log" || true)" "1:1:0"
chmod 0750 "$HW_TREE"
# Under rootless Podman: the mapped 10008 (print mode: no root here).
hw_reset podman
HE_SUDO=fail he "$HE_POD$HW_AGENT"'cmd_host enable'
expect_eq "host_enable_worker_makes_dir_and_config (podman): writer_uid and the tree's owner are the mapped 10008 / 10001; nothing made" \
  "$RC:$(jq -c .writer_uid "$HE/root/tmp/hostcare-install/config.json"):$(he_block; grep -cxF -e "TREE=worker" -e "T='$HW_TREE'" -e "HU=110007" -e "HG=110000" -e "OUT=''" "$HE/install.sh"):$([ -e "$HW_TREE" ] && echo made || echo none)" "1:110007:5:none"
expect_eq "host enable print mode on a worker: no hostcare-data, no Hub step" \
  "$(printf '%s\n' "$OUT" | grep -c 'hostcare-data\|recreate the Hub\|./portcullis up' || true)" 0
# The printed worker script, run with sh: worker-data/hostcare made 0750
# and given to the agent from inside it (tdir: no link followed), the
# files through put, no out_dir chown 0:0 (a worker's <out> is the agent's).
hw_reset
HE_SUDO=fail he "$HW_AGENT"'cmd_host enable'; he_block; : > "$HE/log"
he_block_sh
expect_eq "host_enable_printed_script_worker_tree: exit 0; the tree 0750, chowned 10008:10001 on .; six puts; no chown -h 0:0; the binary installed" \
  "$RC:$(file_mode "$HW_TREE"):$(grep -cx 'chown 10008:10001 \.' "$HE/log"):$(grep -c '^chown 0:0 .*/\.hostcare-put\.' "$HE/log"):$(grep -c '^chown -h 0:0' "$HE/log" || true):$(file_mode "$HE_INSTALLED")" \
  "0:750:1:6:0:755"
hw_reset
HE_SUDO=fail he "$HW_AGENT"'cmd_host enable'; he_block; : > "$HE/log"
rm -rf -- "${HE:?}/victim"; mkdir -m 0700 "$HE/victim"; ln -s "$HE/victim" "$HW_TREE"
he_block_sh
expect_eq "host_enable_printed_script_worker_refuses_symlink_tree: exit non-zero naming it, no owner change, the target's mode kept, nothing installed" \
  "$([ "$RC" != 0 ] && echo failed):$(printf '%s' "$ERR" | grep -cF "host care: $HW_TREE is a symlink or not a directory: refused"):$(grep -c '^chown [0-9]*:[0-9]* \.$' "$HE/log" || true):$(file_mode "$HE/victim"):$([ -e "$HE_INSTALLED" ] && echo installed)" \
  "failed:1:0:700:"
# The agent not ready (or not answering): refused before anything.
for st in '{"state":"enrolling","server_id":"se1"}' ''; do
  hw_reset
  HW_AGENT_ST="$st" he "$HW_AGENT"'cmd_host enable'
  expect_eq "host_enable_worker_agent_not_ready_refuses ('$st'): exit 1, the message, no build, no root step, no tree" \
    "$RC:$(printf '%s' "$ERR" | grep -c "the worker's agent isn't ready: ./portcullis worker status"):$(grep -cE '^(docker build|sudo)' "$HE/log" || true):$([ -e "$HW_TREE" ] && echo made || echo none)" "1:1:0:none"
done
# A failed first enable takes the tree it made away again (as root).
hw_reset
HE_ENABLE_RC=5 HE_ENABLE_ERR=bad_in_dir he "$HW_AGENT"'cmd_host enable'
expect_eq "host enable on a worker, hostcare refuses: exit 1, the tree this run made removed as root, nothing installed" \
  "$RC:$([ -e "$HW_TREE" ] && echo made || echo none):$(grep -c "^sudo -n rmdir -- $HW_TREE$" "$HE/log"):$([ -e "$HE_INSTALLED" ] && echo bin || echo nobin)" "1:none:1:nobin"
hw_reset; ln -s "$HE/elsewhere" "$HW_TREE"
he "$HW_AGENT"'cmd_host enable'
expect_eq "host enable on a worker: a symlinked worker-data/hostcare refuses, nothing installed" \
  "$RC:$(printf '%s' "$ERR" | grep -c "$HW_TREE exists and isn't a directory"):$(grep -c '^sudo -n install' "$HE/log" || true)" "1:1:0"
# A shell CONTAINER_RUNTIME=kubernetes wins over .env: refused on a worker.
HW_NOKUBE="a worker runs Docker or rootless Podman, not CONTAINER_RUNTIME=kubernetes: nothing was changed"
hw_reset
CONTAINER_RUNTIME=kubernetes he "$HW_AGENT"'cmd_host enable'
expect_eq "host_enable_worker_refuses_kubernetes_env: exit 1, the message, no sudo / hostcare / engine call, no tree" \
  "$RC:$(printf '%s' "$ERR" | grep -cF "$HW_NOKUBE"):$(wc -l < "$HE/log" | tr -d ' '):$([ -e "$HW_TREE" ] && echo made || echo none)" "1:1:0:none"

# ── host care: host disable / run / reboot / clear-hold (plan 02 Task 4) ──
HE_STATE="$HE/sys/var/lib/portcullis-hostcare"
HE_ALL_UNITS="portcullis-host.service portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service"
# hd_on — host care on: binary, config, units (timer + path enabled, the
# services static), the tree with running-ops.json, the state dir with
# prior.json, host.prom.
hd_on() {
  local u
  mkdir -p "$HE_LIBD" "$HE_ETC" "$HE/root/hostcare-data/hub" "$HE/root/hostcare-data/host" "$HE_STATE" \
    "$HE/root/monitoring/textfile" "$HE/sys/sc"
  cp "$HE/hostcare" "$HE_INSTALLED"
  echo '{"v":1,"carrier":"primary"}' > "$HE_ETC/config.json"
  for u in $HE_ALL_UNITS; do echo '[Unit]' > "$HE_UNITS/$u"; done
  echo enabled > "$HE/sys/sc/portcullis-host.timer.is-enabled"
  echo enabled > "$HE/sys/sc/portcullis-host-request.path.is-enabled"
  echo static > "$HE/sys/sc/portcullis-host.service.is-enabled"
  echo static > "$HE/sys/sc/portcullis-host-boot.service.is-enabled"
  echo active > "$HE/sys/sc/portcullis-host.timer.is-active"
  echo '{"v":1,"files":[]}' > "$HE_STATE/prior.json"
  echo 'portcullis_host_up 1' > "$HE/root/monitoring/textfile/host.prom"
  echo '{}' > "$HE/root/hostcare-data/hub/running-ops.json"
  echo '{}' > "$HE/root/hostcare-data/host/status.json"
}
# hd_left — what is left of host care.
hd_left() {
  local s=""
  [ -z "$(find "$HE_UNITS" -name 'portcullis-host*' 2>/dev/null)" ] || s="$s units"
  if [ -e "$HE_ETC/config.json" ]; then s="$s config"; fi
  if [ -e "$HE_ETC" ]; then s="$s etc"; fi
  if [ -e "$HE_INSTALLED" ]; then s="$s bin"; fi
  if [ -e "$HE_LIBD" ]; then s="$s lib"; fi
  if [ -e "$HE/root/hostcare-data" ] || [ -L "$HE/root/hostcare-data" ]; then s="$s tree"; fi
  if [ -e "$HE/root/worker-data/hostcare" ] || [ -L "$HE/root/worker-data/hostcare" ]; then s="$s wtree"; fi
  if [ -e "$HE_STATE" ]; then s="$s state"; fi
  if [ -e "$HE_STATE/prior.json" ] || [ -L "$HE_STATE/prior.json" ]; then s="$s prior"; fi
  if [ -e "$HE/root/monitoring/textfile/host.prom" ]; then s="$s prom"; fi
  echo "${s# }"
}
HD_ALL="units config etc bin lib tree state prior prom"
# hd_steps — the disable log as step names.
hd_steps() {
  awk '
    /^systemctl stop / { print "stop"; next }
    /^systemctl start / { print "start"; next }
    /^systemctl disable --now / { print "disable-now"; next }
    /^systemctl disable --runtime / { print "runtime"; next }
    /^systemctl disable / { print "disable"; next }
    /^docker compose hub / { print "hub"; next }
    /^docker build / { print "build"; next }
    /^hostcare disable$/ { print "hostcare-disable"; next }
    /^chown 0:0 .*\/usr\/local\/lib\/portcullis\/\.hostcare-put\./ { print "install-bin"; next }
    /^chown 0:0 .*\/etc\/portcullis-hostcare\/\.hostcare-put\./ { print "install-config"; next }
    /^rm -r --one-file-system -- .*\/hostcare-data$/ { print "rm-tree"; next }
    /^rm -r --one-file-system -- .*\/worker-data\/hostcare$/ { print "rm-wtree"; next }
    /^rm -r --one-file-system -- .*\/portcullis-hostcare$/ { print "rm-state"; next }
    /^rm -f -- .*\/host\.prom$/ { print "rm-prom"; next }
    /^rm -f -- .*\/portcullis-host[^ \/]*$/ { print "rm-unit"; next }
    /^systemctl daemon-reload$/ { print "daemon-reload"; next }
    /^rm -f -- .*\/config\.json$/ { print "rm-config"; next }
    /^rm -f -- .*\/hostcare$/ { print "rm-bin"; next }' "$HE/log" | uniq | paste -sd' ' -
}
# hd_script — the printed root script (between the heredoc markers) into
# $HE/script.sh; hd_sh runs it with sh (the tests' "root").
# Steps 3–6 are the heredoc after "# steps 3–6 (root)"; hd_script1 writes
# step 1's (R58: the wait) into $HE/script1.sh.
hd_script() { printf '%s\n' "$OUT" | awk '/^# steps 3/ { s = 1 } s && /^sudo sh -eu <<'"'"'EOF'"'"'$/ { f = 1; next } /^EOF$/ { f = 0 } f' > "$HE/script.sh"; }
hd_script1() { printf '%s\n' "$OUT" | awk '/^# step 1 / { s = 1 } /^# step 2 |^# steps 3/ { s = 0 } s && /^sudo sh -eu <<'"'"'EOF'"'"'$/ { f = 1; next } /^EOF$/ { f = 0 } f' > "$HE/script1.sh"; }
hd_sh() {
  RC=0
  ( cd / && env PATH="$HE/bin:$PATH" HE_LOG="$HE/log" HE_SYS="$HE/sys" PORTCULLIS_ROOT="$HE/root" sh -eu "$HE/script.sh" ) \
    >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?
  OUT="$(cat "$WORK/out")"; ERR="$(cat "$WORK/err")"
}
HD_NOPRIOR="no prior.json: the package-manager configuration was not restored; check it by hand"
HD_INVALID="prior.json is invalid (prior.json: v): fix $HE_STATE/prior.json by hand (or put back a copy of it), then run the disable again; nothing was changed"

he_reset; hd_on
he 'cmd_host disable'
HD_OK_ERR="$ERR"
expect_eq "host_disable_order_and_literal_paths: exit 0, the ok line" \
  "$RC:$(printf '%s' "$OUT" | grep -c 'Host care is off; the package-manager configuration is as it was before enable')" "0:1"
expect_eq "host_disable_order_and_literal_paths: units stopped, the Hub recreated, hostcare disable, then the unit files / config / binary" \
  "$(hd_steps)" "stop disable runtime hub hostcare-disable rm-unit daemon-reload rm-config rm-bin"
expect_eq "host_disable_order_and_literal_paths: the removals are exactly the literal paths" \
  "$(grep -E '^(rm -f --|rmdir --) ' "$HE/log" | sort)" \
  "$(printf '%s\n' "rm -f -- $HE_ETC/config.json" "rm -f -- $HE_INSTALLED" \
     "rm -f -- $HE_UNITS/portcullis-host-boot.service" "rm -f -- $HE_UNITS/portcullis-host-request.path" \
     "rm -f -- $HE_UNITS/portcullis-host.service" "rm -f -- $HE_UNITS/portcullis-host.timer" \
     "rmdir -- $HE_ETC" "rmdir -- $HE_LIBD" | sort)"
expect_eq "host_disable_order_and_literal_paths: nothing of host care is left" "$(hd_left)" ""
expect_eq "host_disable_step1_disables_all_units: as root in one script, the timer and path stopped, then disable and --runtime of all four (no service stopped, R58)" \
  "$(grep -c '^sudo -n sh -eu -c W=20$' "$HE/log"):$(grep -E '^systemctl (stop|start|disable)' "$HE/log")" \
  "1:systemctl stop portcullis-host.timer portcullis-host-request.path
systemctl disable portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service portcullis-host.service
systemctl disable --runtime portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service portcullis-host.service"
expect_eq "host_disable_overlay_gone_before_tree: the Hub recreated without the overlay while hostcare-data/hub existed, before hostcare disable" \
  "$(grep -nE '^docker compose hub |^compose-hubdir|^hostcare disable$' "$HE/log" | cut -d: -f2- | sed "s|$HE/root/docker-compose.yml||" | paste -sd'|' -)" \
  "docker compose hub []|compose-hubdir yes|hostcare disable"
expect_eq "host_disable_removes_hostcare_data_tree: no hostcare-data/ (running-ops.json included)" \
  "$([ -e "$HE/root/hostcare-data" ] && echo left || echo gone)" gone
he 'runtime_export; echo "CF=${COMPOSE_FILE:-}"'
expect_eq "host_disable_removes_hostcare_data_tree: the next runtime_export adds no overlay" "$(printf '%s' "$OUT" | grep -c hostcare)" 0
he_reset; hd_on
HE_ENGINE_FAIL=1 he 'cmd_host disable --hub-only'
expect_eq "host disable --hub-only while on is refused before the engine" "$RC:$(grep -c 'engine down' "$HE/log" || true)" "1:0"

# R58: a running host-care run is never stopped. disable stops the timer
# and the request path first, waits for the run, then disables the units.
he_reset; hd_on; echo 3 > "$HE/sys/sc/portcullis-host.service.busy-left"
he 'cmd_host disable'
expect_eq "host_disable_waits_for_running_run: exit 0, one progress line naming the unit, nothing left" \
  "$RC:$(printf '%s\n' "$OUT" | grep -c '^host care: waiting for the running portcullis-host.service to finish (at most 20 s; a run is never stopped mid-way)$'):$(hd_left)" "0:1:"
expect_eq "host_disable_waits_for_running_run: the run read busy until it ended, then disable; the Hub after" \
  "$([ -e "$HE/sys/sc/portcullis-host.service.busy-left" ] && echo still-busy || echo ended):$(hd_steps)" \
  "ended:stop disable runtime hub hostcare-disable rm-unit daemon-reload rm-config rm-bin"
expect_eq "host_disable_waits_for_running_run: no service is ever stopped, no disable --now" \
  "$(grep -cE '^systemctl (stop|disable --now) .*portcullis-host(-boot)?\.service' "$HE/log" || true)" 0
he_reset; hd_on; echo active > "$HE/sys/sc/portcullis-host-boot.service.is-active"
cp "$HE_STATE/prior.json" "$HE/prior.copy"; HD_BEFORE="$(find "$HE/root" "$HE/sys" -path "$HE/sys/sc" -prune -o -printf '%p %s %T@\n' 2>/dev/null | sort)"
he 'HOST_DISABLE_WAIT=0; cmd_host disable'
expect_eq "host_disable_wait_timeout_refuses: exit 1, the message names the run, nothing changed" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'host care: a host-care run is still going ( portcullis-host-boot.service ) after 0 s: nothing was changed; wait for it to finish')" "1:1"
expect_eq "host_disable_wait_timeout_refuses: the timer started again (it was active), the path not (it wasn't); no unit disabled" \
  "$(grep -E '^systemctl (stop|start|disable)' "$HE/log" | paste -sd'|' -):$(cat "$HE/sys/sc/portcullis-host.timer.is-active"):$(cat "$HE/sys/sc/portcullis-host-request.path.is-active"):$(cat "$HE/sys/sc/portcullis-host.timer.is-enabled" "$HE/sys/sc/portcullis-host-request.path.is-enabled" | paste -sd, -)" \
  "systemctl stop portcullis-host.timer portcullis-host-request.path|systemctl start portcullis-host.timer:active:inactive:enabled,enabled"
expect_eq "host_disable_wait_timeout_refuses: the Hub not recreated, no hostcare disable, prior.json and the tree untouched" \
  "$(grep -c '^docker' "$HE/log" || true):$(grep -c '^hostcare disable' "$HE/log" || true):$(cmp -s "$HE_STATE/prior.json" "$HE/prior.copy" && echo same):$(hd_left):$([ "$(find "$HE/root" "$HE/sys" -path "$HE/sys/sc" -prune -o -printf '%p %s %T@\n' 2>/dev/null | sort)" = "$HD_BEFORE" ] && echo untouched)" \
  "0:0:same:$HD_ALL:untouched"
he_reset; hd_on
HE_SHOW_FAIL=1 he 'cmd_host disable'
expect_eq "host_disable_unreadable_state_refuses: no ActiveState answer → exit 1 before any stop, nothing changed" \
  "$RC:$(printf '%s' "$ERR" | grep -c "host care: the state of portcullis-host.timer can't be read: nothing was changed"):$(grep -cE '^systemctl|^docker' "$HE/log" || true):$(hd_left)" "1:1:0:$HD_ALL"
he_reset; hd_on
HE_RUN_STARTS=1 he 'cmd_host disable'
expect_eq "host_disable_run_started_meanwhile: the units disabled, the run not stopped, exit 1 before the Hub" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'host care: a host-care run started meanwhile ( portcullis-host.service ): the units are disabled, nothing else was changed'):$(hd_steps):$(cat "$HE/sys/sc/portcullis-host.service.is-active")" \
  "1:1:stop disable runtime:active"
he_reset; hd_on
HE_SHOW_FAIL=portcullis-host-boot.service he 'cmd_host disable'
expect_eq "host_disable_unreadable_service_state_refuses: a service's state unreadable → exit 1 at once (no wait), the timer back, nothing disabled or removed" \
  "$RC:$(printf '%s' "$ERR" | grep -c "host care: can't read the state of portcullis-host-boot.service: nothing was changed"):$(grep -c '^sleep' "$HE/log" || true):$(grep -E '^systemctl (stop|start|disable)' "$HE/log" | paste -sd'|' -):$(cat "$HE/sys/sc/portcullis-host.timer.is-active"):$(hd_left)" \
  "1:1:0:systemctl stop portcullis-host.timer portcullis-host-request.path|systemctl start portcullis-host.timer:active:$HD_ALL"

# A state dir without prior.json: the CLI removes the leftovers itself.
he_reset; hd_on; rm -f "$HE_STATE/prior.json"
mkdir -p "$HE/outside"; echo keep > "$HE/outside/file"; ln -s "$HE/outside" "$HE/root/hostcare-data/hub/link"
he 'cmd_host disable'
HD_WARN_ERR="$ERR"
expect_eq "host_disable_no_prior_json_removes_leftover: exit 1, the warning, hostcare disable not run" \
  "$RC:$(printf '%s' "$ERR" | grep -c "$HD_NOPRIOR"):$(grep -c '^hostcare disable' "$HE/log" || true)" "1:1:0"
expect_eq "host_disable_no_prior_json_removes_leftover: tree, state dir, host.prom, config, binary and units gone; the link's target kept" \
  "$(hd_left):$(cat "$HE/outside/file")" ":keep"
expect_eq "host_disable_step3_removes_nothing: the tree, host.prom and the state dir go in step 4, then the gone-check, then step 6" \
  "$(hd_steps)" "stop disable runtime hub rm-tree rm-state rm-prom rm-unit daemon-reload rm-config rm-bin"
# The warning only for a state dir without prior.json.
expect_eq "host_disable_warning_only_without_prior: never with prior.json present" "$(printf '%s' "$HD_OK_ERR" | grep -c 'no prior.json' || true)" 0
expect_eq "host_disable_warning_only_without_prior: with a state dir but no prior.json" "$(printf '%s' "$HD_WARN_ERR" | grep -c 'no prior.json')" 1

# S-round: a re-run after an interrupted step 6.
he_reset; mkdir -p "$HE_ETC" "$HE/sys/sc"; echo '{}' > "$HE_ETC/config.json"; echo '[Unit]' > "$HE_UNITS/portcullis-host.timer"
he 'cmd_host disable'
expect_eq "host_disable_rerun_after_interrupted_step6: no state dir → exit 0, no warning, the config and the unit removed" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'no prior.json' || true):$(hd_left):$(grep -c '^systemctl disable portcullis-host.timer$' "$HE/log")" "0:0::1"
expect_eq "host_disable_warning_only_without_prior: never with no state dir" "$(printf '%s' "$ERR" | grep -c 'no prior.json' || true)" 0

# Already off: judged from the files on disk, never the engine.
he_reset
HE_ENGINE_FAIL=1 he 'cmd_host disable'
expect_eq "host_disable_already_off_without_engine: exit 0, already off, no engine call, no root step" \
  "$RC:$(printf '%s' "$OUT" | grep -c 'host care is already off'):$(grep -c '^docker' "$HE/log" || true):$(grep -c '^sudo -n systemctl' "$HE/log" || true)" "0:1:0:0"
he_reset; mkdir -p "$HE_STATE"
he 'cmd_host disable'
expect_eq "host_disable_already_off_checks_state_and_prom: only the state dir left → not already off, it is removed (no prior.json: exit 1)" \
  "$RC:$(printf '%s' "$OUT" | grep -c 'already off' || true):$(hd_left)" "1:0:"
he_reset; mkdir -p "$HE/root/monitoring/textfile"; echo x > "$HE/root/monitoring/textfile/host.prom"
he 'cmd_host disable'
expect_eq "host_disable_already_off_checks_state_and_prom: only host.prom left → removed, exit 0" \
  "$RC:$(printf '%s' "$OUT" | grep -c 'already off' || true):$(hd_left)" "0:0:"
expect_eq "host_disable_state_absent_removes_prom: removed in step 4, no warning" \
  "$(hd_steps | grep -o 'rm-prom'):$(printf '%s' "$ERR" | grep -c 'no prior.json' || true)" "rm-prom:0"
he 'cmd_host disable'
expect_eq "host_disable_already_off_checks_state_and_prom: nothing left → already off, exit 0" \
  "$RC:$(printf '%s' "$OUT" | grep -c 'host care is already off')" "0:1"
# I2 (U3): off and no root (print mode) → already off, nothing built or
# staged, no root probe, no printed script.
he_reset
HE_SUDO=fail he 'cmd_host disable'
expect_eq "host_disable_print_mode_already_off: exit 0, already off, no build, nothing staged, no root probe, no script" \
  "$RC:$(printf '%s' "$OUT" | grep -c 'host care is already off'):$(grep -c '^docker build\|^docker compose' "$HE/log" || true):$([ -e "$HE/root/tmp/hostcare-install" ] && echo staged || echo none):$(grep -c '^sudo' "$HE/log" || true):$(printf '%s\n' "$OUT" | grep -c "^sudo sh -eu <<'EOF'$" || true)" \
  "0:1:0:none:0:0"

# P present: a missing binary / config is put back first.
he_reset; hd_on; rm -f "$HE_INSTALLED"
he 'cmd_host disable'
expect_eq "host_disable_prior_present_binary_missing_reinstalls: built, installed root-owned 0755, then hostcare disable; no warning" \
  "$RC:$(hd_steps):$(grep -c "^chown 0:0 $HE_LIBD/\.hostcare-put\." "$HE/log"):$(printf '%s' "$ERR" | grep -c 'no prior.json' || true)" \
  "0:stop disable runtime hub build install-bin hostcare-disable rm-unit daemon-reload rm-config rm-bin:1:0"
he_reset; hd_on; rm -f "$HE_ETC/config.json"
he 'cmd_host disable'
expect_eq "host_disable_prior_present_config_missing_regenerates: config.json written again (0644), then hostcare disable reads it" \
  "$RC:$(hd_steps):$(jq -r '.carrier + " " + .in_dir' "$HE/sys/cfg-seen")" \
  "0:stop disable runtime hub install-config hostcare-disable rm-unit daemon-reload rm-config rm-bin:primary $HE/root/hostcare-data/hub"
he_reset; hd_on; rm -f "$HE_INSTALLED"
HE_BUILD_RC=1 he 'cmd_host disable'
expect_eq "host_disable_prior_present_cannot_restore_touches_nothing: exit 1, the message, prior.json, tree, config and units kept" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'prior.json is kept; host care can only be turned off with it: fix the hostcare binary'):$(hd_left):$(grep -c '^hostcare disable' "$HE/log" || true)" \
  "1:1:units config etc lib tree state prior prom:0"
he_reset; hd_on; cp "$HE_STATE/prior.json" "$HE/prior.copy"
HE_DISABLE_RC=1 HE_DISABLE_ERR="$HD_INVALID" he 'cmd_host disable'
expect_eq "host_disable_invalid_prior_message: passed through, exit 1, prior.json unchanged, nothing else removed" \
  "$RC:$(printf '%s' "$ERR" | grep -cF "$HD_INVALID"):$(cmp -s "$HE_STATE/prior.json" "$HE/prior.copy" && echo same):$(hd_left)" "1:1:same:$HD_ALL"
he_reset; hd_on
HE_DISABLE_RC=1 HE_DISABLE_ERR="disable stopped at step 3 (apt): boom" he 'cmd_host disable'
expect_eq "host_disable_stops_on_hostcare_failure: exit 1, its stderr, the units stopped, nothing removed" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'boom'):$(hd_steps):$(hd_left)" "1:1:stop disable runtime hub hostcare-disable:$HD_ALL"
# R76: an interrupt while hostcare disable runs ends the root script with
# its own line, exit 1, prior.json and everything else kept, no unit
# restarted.
HD_INTERRUPTED="host care: disable interrupted while hostcare disable ran: prior.json and the package-manager configuration are kept, the host-care units stay disabled; run ./portcullis host disable again"
for sig in INT TERM HUP; do
  he_reset; hd_on
  HE_DISABLE_KILL=$sig he 'cmd_host disable'
  expect_eq "host_disable_interrupted_mid_hostcare ($sig): exit 1, the line, prior.json kept, nothing removed, no unit started again" \
    "$RC:$(printf '%s\n' "$ERR" | grep -cxF "$HD_INTERRUPTED"):$([ -f "$HE_STATE/prior.json" ] && echo kept):$(hd_steps):$(hd_left):$(grep -c '^systemctl start' "$HE/log" || true)" \
    "1:1:kept:stop disable runtime hub hostcare-disable:$HD_ALL:0"
done
# R76: only the root script got the signal and hostcare finished (exit 0,
# prior.json gone): never success, never "kept", no later step.
HD_INTERRUPTED_DONE="host care: disable interrupted after hostcare disable finished: the package-manager configuration is back as before enable, the host-care units stay disabled; run ./portcullis host disable again to remove what's left"
he_reset; hd_on
HE_DISABLE_KILL_DONE=TERM he 'cmd_host disable'
expect_eq "host_disable_interrupted_after_hostcare_finished: exit 1, the finished line, no kept line, no later step, no unit started again" \
  "$RC:$(printf '%s\n' "$ERR" | grep -cxF "$HD_INTERRUPTED_DONE"):$(printf '%s\n' "$ERR" | grep -cF "are kept" || true):$(hd_steps):$(hd_left):$(grep -c '^systemctl start' "$HE/log" || true)" \
  "1:1:0:stop disable runtime hub hostcare-disable:units config etc bin lib:0"
# The trap covers the hostcare disable call alone: set on the line before
# it, reset on the line after, the intr check right after that, and no
# other trap in the script.
he_reset; hd_on
he '_host_disable_script "$PORTCULLIS_ROOT/tmp" print'
HD_TRAP_SHAPE="$(printf '%s\n' "$OUT" | grep -n -e '^ *trap ' -e '"\$BIN" disable </dev/null' -e '^ *if \[ "\$intr" = yes \]; then$' \
  | awk -F: '{ n++; l[n] = $1; sub(/^ */, "", $2); split($2, w, " "); k[n] = w[1] " " w[2] }
      END { print n "|" k[1] "|" k[2] "|" k[3] "|" k[4] "|" ((l[2] == l[1] + 1 && l[3] == l[2] + 1 && l[4] == l[3] + 1) ? "adjacent" : "apart") }')"
expect_eq "host_disable_trap_scoped_to_the_hostcare_call: set just before, reset just after, then the intr check, no other trap" \
  "$RC:$HD_TRAP_SHAPE" "0:4|trap 'intr=yes'|\"\$BIN\" disable|trap -|if [|adjacent"
expect_eq "host_disable_trap_lines: the set line only marks, the reset is exactly trap - INT TERM HUP" \
  "$(printf '%s\n' "$OUT" | grep -B1 -A1 -F '"$BIN" disable </dev/null' | sed -e 's/^ *//' -e '2d' | paste -sd'|' -)" "trap 'intr=yes' INT TERM HUP|trap - INT TERM HUP"
# T-round: a dangling or other-type prior.json goes to hostcare disable.
for kind in dangling dir; do
  he_reset; hd_on; rm -f "$HE_STATE/prior.json"
  if [ "$kind" = dangling ]; then ln -s "$HE/nowhere" "$HE_STATE/prior.json"; else mkdir "$HE_STATE/prior.json"; fi
  HE_DISABLE_RC=1 HE_DISABLE_ERR="$HD_INVALID" he 'cmd_host disable'
  expect_eq "host_disable_dangling_prior_goes_to_hostcare ($kind): hostcare disable runs, its exit 1 passed through, no leftover removal, no warning" \
    "$RC:$(grep -c '^hostcare disable$' "$HE/log"):$(printf '%s' "$ERR" | grep -cF "$HD_INVALID"):$(grep -c '^rm -r --one-file-system' "$HE/log" || true):$(printf '%s' "$ERR" | grep -c 'no prior.json' || true)" "1:1:1:0:0"
done

# Step 4's guards: mounts, a symlinked top, the gone-check.
he_reset; hd_on; rm -f "$HE_STATE/prior.json"
printf '40 22 0:50 / %s rw - tmpfs tmpfs rw\n' "$HE/root/hostcare-data/hub" >> "$HE/sys/mountinfo"
he 'cmd_host disable'
expect_eq "host_disable_refuses_mount_under_tree: exit 1 naming the mount, nothing removed" \
  "$RC:$(printf '%s' "$ERR" | grep -c "a mount is at or under host care's files: $HE/root/hostcare-data/hub"):$(hd_left):$(hd_steps)" "1:1:units config etc bin lib tree state prom:stop disable runtime hub"
he_reset; hd_on; rm -f "$HE_STATE/prior.json"; mkdir "$HE_STATE/x y"
printf '40 22 0:50 / %s rw - tmpfs tmpfs rw\n' "$HE_STATE/x\\040y" >> "$HE/sys/mountinfo"
he 'cmd_host disable'
expect_eq "host_disable_step3_removes_nothing: a mount under the state dir (an escaped name) → exit 1 naming it, nothing removed" \
  "$RC:$(printf '%s' "$ERR" | grep -c "a mount is at or under host care's files: $HE_STATE/x y"):$(hd_left)" "1:1:units config etc bin lib tree state prom"
he_reset; mkdir -p "$HE/elsewhere/hub" "$HE_ETC"; echo keep > "$HE/elsewhere/hub/f"; echo '{}' > "$HE_ETC/config.json"
ln -s "$HE/elsewhere" "$HE/root/hostcare-data"
he 'cmd_host disable'
expect_eq "host_disable_symlinked_top_unlinks_link_only: the link gone, the target kept, the message" \
  "$RC:$(hd_left):$(cat "$HE/elsewhere/hub/f"):$(printf '%s' "$OUT" | grep -c "$HE/root/hostcare-data was a symlink to $HE/elsewhere: removed the link only, $HE/elsewhere was left as it is")" "0::keep:1"
he_reset; hd_on
HE_DISABLE_LEAVE=dangling he 'cmd_host disable'
expect_eq "host_disable_gone_check_sees_dangling_symlink: exit 1 naming it before the final removals" \
  "$RC:$(printf '%s' "$ERR" | grep -c "$HE/root/hostcare-data is still there"):$(hd_left)" "1:1:units config etc bin lib tree"
he_reset; hd_on
HE_DISABLE_LEAVE=tree he 'cmd_host disable'
expect_eq "host_disable_tree_left_after_success_not_removed: the CLI removes nothing of it, the gone-check names it, config / binary / units kept" \
  "$RC:$(grep -c '^rm -r --one-file-system' "$HE/log" || true):$(printf '%s' "$ERR" | grep -c "$HE/root/hostcare-data is still there"):$(hd_left)" "1:0:1:units config etc bin lib tree"
he_reset; hd_on; rm -f "$HE_STATE/prior.json"; chmod 0555 "$HE/root/hostcare-data/host"
he 'cmd_host disable'
chmod 0755 "$HE/root/hostcare-data/host"
expect_eq "host_disable_tree_left_fails_before_removals: the tree can't be removed → exit 1 naming it; config, binary, units kept" \
  "$RC:$(printf '%s' "$ERR" | grep -c "$HE/root/hostcare-data is still there"):$(hd_left)" "1:1:units config etc bin lib tree"

# I1: re-runs pick up from whatever is left.
he_reset; hd_on
HE_DISABLE_RC=1 he 'cmd_host disable'
expect_eq "host_disable_rerun_after_failure: a failed hostcare disable leaves everything" "$RC:$(hd_left)" "1:$HD_ALL"
he 'cmd_host disable'
expect_eq "host_disable_rerun_after_failure: the second run finishes" "$RC:$(hd_left)" "0:"
echo '[Unit]' > "$HE_UNITS/portcullis-host-boot.service"
he 'cmd_host disable'
expect_eq "host_disable_rerun_after_failure: a third run with only a unit file left removes it" "$RC:$(hd_left)" "0:"
he 'cmd_host disable'
expect_eq "host_disable_rerun_after_failure: nothing left → already off" "$RC:$(printf '%s' "$OUT" | grep -c 'host care is already off')" "0:1"

# U-round: step 1 clears a runtime enablement.
he_reset; hd_on; echo enabled-runtime > "$HE/sys/sc/portcullis-host.timer.is-enabled"
HE_DISABLE_RC=1 he 'cmd_host disable'
expect_eq "host_disable_step1_clears_runtime_enablement: disable --runtime of the timer, is-enabled then disabled" \
  "$(grep -c '^systemctl disable --runtime portcullis-host.timer ' "$HE/log"):$(cat "$HE/sys/sc/portcullis-host.timer.is-enabled")" "1:disabled"
: > "$HE/log"
he 'cmd_host disable --hub-only'
expect_eq "host_disable_step1_clears_runtime_enablement: --hub-only then allowed, the Hub without the overlay" \
  "$RC:$(grep '^docker compose hub ' "$HE/log")" "0:docker compose hub []"
he 'runtime_export; echo "CF=${COMPOSE_FILE:-}"'
expect_eq "host_disable_step1_clears_runtime_enablement: runtime_export adds no overlay" "$(printf '%s' "$OUT" | grep -c hostcare)" 0

# --hub-only: step 2 alone, as the operator, while every unit is off.
he_reset; mkdir -p "$HE/sys/sc" "$HE/root/hostcare-data/hub"
he 'cmd_host disable --hub-only'
expect_eq "host_disable_hub_only_entry: the Hub recreated without the overlay, no sudo, nothing removed" \
  "$RC:$(grep '^docker compose hub ' "$HE/log"):$(grep -c '^sudo' "$HE/log" || true):$(grep -c '^rm' "$HE/log" || true):$(hd_left)" "0:docker compose hub []:0:0:tree"
he_reset; mkdir -p "$HE/sys/sc"
he 'cmd_host disable --hub-only'
expect_eq "host_disable_hub_only_entry: already off → the same, exit 0" "$RC:$(grep -c '^docker compose hub \[\]$' "$HE/log"):$(grep -c '^sudo' "$HE/log" || true)" "0:1:0"
for st in "portcullis-host.timer.is-enabled enabled" "portcullis-host.service.is-active active"; do
  he_reset; mkdir -p "$HE/sys/sc"; echo "${st#* }" > "$HE/sys/sc/${st%% *}"
  he 'cmd_host disable --hub-only'
  expect_eq "host_disable_hub_only_refused_while_on (${st}): exit 1, still on, no Hub recreate" \
    "$RC:$(printf '%s' "$ERR" | grep -c 'host care is still on: run ./portcullis host disable (step 1 first)'):$(grep -c '^docker compose' "$HE/log" || true)" "1:1:0"
done
he_reset; mkdir -p "$HE/sys/sc"
echo static > "$HE/sys/sc/portcullis-host.service.is-enabled"; echo static > "$HE/sys/sc/portcullis-host-boot.service.is-enabled"
he 'cmd_host disable --hub-only'
expect_eq "host_disable_hub_only_static_not_enabled: static services, disabled timer and path → allowed" "$RC" 0
for w in disabled static masked notfound; do
  for a in inactive failed; do
    he_reset; mkdir -p "$HE/sys/sc"
    for u in $HE_ALL_UNITS; do echo "$w" > "$HE/sys/sc/$u.is-enabled"; echo "$a" > "$HE/sys/sc/$u.is-active"; done
    he 'cmd_host disable --hub-only'
    expect_eq "host_disable_hub_only_off_states: is-enabled $w, is-active $a → allowed" "$RC" 0
  done
done
for st in is-enabled:enabled is-enabled:enabled-runtime is-enabled:linked is-enabled:alias is-enabled:indirect \
          is-enabled:generated is-enabled:transient is-enabled:bogus is-active:active is-active:activating \
          is-active:deactivating is-active:reloading is-active:bogus; do
  he_reset; mkdir -p "$HE/sys/sc"; echo "${st#*:}" > "$HE/sys/sc/portcullis-host-request.path.${st%%:*}"
  he 'cmd_host disable --hub-only'
  expect_eq "host_disable_hub_only_off_states: $st → exit 1 still on" "$RC:$(printf '%s' "$ERR" | grep -c 'host care is still on')" "1:1"
done

# Print mode (sudo fails): the CLI changes nothing and prints the steps.
he_reset; hd_on
hd_snap() { find "$HE/root" "$HE/sys" -path "$HE/sys/sc" -prune -o -printf '%p %s %T@\n' 2>/dev/null | sort; }
HD_BEFORE="$(hd_snap)"
HE_SUDO=fail he 'cmd_host disable'
expect_eq "host_disable_print_mode_order: exit 1, no Hub recreate, no root step, no file touched" \
  "$RC:$(grep -c '^docker compose' "$HE/log" || true):$(grep '^sudo' "$HE/log" | paste -sd' ' -):$([ "$(hd_snap)" = "$HD_BEFORE" ] && echo same)" "1:0:sudo -n true:same"
expect_eq "host_disable_print_mode_order: step 1 (root), step 2 (operator), steps 3–6 (root), in order" \
  "$(printf '%s\n' "$OUT" | grep -E '^# step' | paste -sd'|' -)" "# step 1 (root)|# step 2 (operator)|# steps 3–6 (root)"
expect_eq "host_disable_print_mode_order: step 1's root script (the wait, R58), step 2's hub-only" \
  "$(printf '%s\n' "$OUT" | grep -c "^sudo sh -eu <<'EOF'$"):$(printf '%s\n' "$OUT" | grep -c "&& ./portcullis host disable --hub-only$")" "2:1"
hd_script1
expect_eq "host_disable_print_mode_step1_waits: the printed step 1 holds the bound, the stop of the timer and path, the wait, the refusal and the disables, in order; never a stop of a service or disable --now" \
  "$(for t in 'W=20' "UNITS='portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service portcullis-host.service'" 'trap '"'"'trap - INT TERM HUP; back' 'systemctl stop $tp' 'busy || r=$?' 'a host-care run is still going' 'sleep "$I"' 'systemctl disable $UNITS' 'systemctl disable --runtime $UNITS'; do grep -nF -- "$t" "$HE/script1.sh" | head -n1 | cut -d: -f1; done | awk 'NR > 1 && $1 < p { bad = 1 } { p = $1; n++ } END { print (bad ? "unordered" : "ordered") ":" n }'):$(grep -cE -- '--now|stop (\$UNITS|portcullis-host\.service|portcullis-host-boot)' "$HE/script1.sh" || true):$(sh -n "$HE/script1.sh" 2>&1; echo $?)" \
  "ordered:9:0:0"
# The printed step 1 run with sh while a run is going: it waits, then
# disables; W=0 instead refuses with the timer back.
HD_S1="$(cat "$HE/script1.sh")"
printf '%s\n' "$HD_S1" | sed 's/^I=.*/I=0/' > "$HE/script.sh"
echo 2 > "$HE/sys/sc/portcullis-host.service.busy-left"; : > "$HE/log"
hd_sh
expect_eq "host_disable_printed_step1_waits: exit 0 after the run ended, the progress line, the units disabled" \
  "$RC:$(printf '%s\n' "$OUT" | grep -c '^host care: waiting for the running portcullis-host.service to finish'):$(grep -E '^systemctl (stop|start|disable)' "$HE/log" | paste -sd'|' -)" \
  "0:1:systemctl stop portcullis-host.timer portcullis-host-request.path|systemctl disable portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service portcullis-host.service|systemctl disable --runtime portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service portcullis-host.service"
he_reset; hd_on
printf '%s\n' "$HD_S1" | sed -e 's/^W=.*/W=0/' -e 's/^I=.*/I=0/' > "$HE/script.sh"
echo active > "$HE/sys/sc/portcullis-host.service.is-active"; : > "$HE/log"
hd_sh
expect_eq "host_disable_printed_step1_timeout: exit 1, the refusal, the timer started again, nothing disabled" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'a host-care run is still going ( portcullis-host.service ) after 0 s: nothing was changed'):$(grep -E '^systemctl (start|disable)' "$HE/log" | paste -sd'|' -):$(cat "$HE/sys/sc/portcullis-host.timer.is-enabled")" \
  "1:1:systemctl start portcullis-host.timer:enabled"
# Interrupted during the wait (Ctrl-C, a dropped ssh, a CI timeout): the
# timer back as before, exit non-zero, nothing disabled. The script runs
# in the background with job control on (else sh would start with SIGINT
# ignored, and an ignored signal can't be trapped).
for sig in INT TERM HUP; do
  he_reset; hd_on
  printf '%s\n' "$HD_S1" | sed -e 's/^W=.*/W=3600/' -e 's/^I=.*/I=1/' > "$HE/script.sh"
  echo active > "$HE/sys/sc/portcullis-host.service.is-active"; : > "$HE/log"
  RC="$( set -m
    ( cd / && exec env PATH="$HE/bin:$PATH" HE_LOG="$HE/log" HE_SYS="$HE/sys" PORTCULLIS_ROOT="$HE/root" sh -eu "$HE/script.sh" ) \
      >"$WORK/out" 2>"$WORK/err" </dev/null &
    p=$!
    for _ in $(seq 100); do grep -q '^host care: waiting for the running' "$WORK/out" && break; sleep 0.1; done
    kill -s "$sig" "$p"; rc=0; wait "$p" || rc=$?; echo "$rc" )"
  ERR="$(cat "$WORK/err")"
  expect_eq "host_disable_interrupted_wait_puts_back ($sig): exit non-zero, the message, the timer started again and active, nothing disabled, nothing else changed" \
    "$([ "$RC" != 0 ] && echo failed):$(printf '%s' "$ERR" | grep -c 'host care: disable interrupted: the timer and path unit are back as before; nothing else was changed'):$(grep -E '^systemctl (start|disable)' "$HE/log" | paste -sd'|' -):$(cat "$HE/sys/sc/portcullis-host.timer.is-active"):$(cat "$HE/sys/sc/portcullis-host.timer.is-enabled"):$(hd_left)" \
    "failed:1:systemctl start portcullis-host.timer:active:enabled:$HD_ALL"
done
he_reset; hd_on
HE_SUDO=fail he 'cmd_host disable'
hd_script
HD_LN() { grep -nF -- "$1" "$HE/script.sh" | head -n1 | cut -d: -f1; }
HD_ORDER="$(HD_LN 'host care is already off') $(HD_LN '"$BIN" disable') $(HD_LN 'print $5') $(HD_LN 'rm -r --one-file-system') $(HD_LN 'is still there') $(HD_LN 'rm -f -- "$UD/$u"')"
expect_eq "host_disable_print_mode_order: already-off test, hostcare disable, the mount guard, the removal, the gone-check, then step 6" \
  "$(printf '%s\n' $HD_ORDER | sort -n | paste -sd' ' -):$(printf '%s\n' $HD_ORDER | wc -l | tr -d ' ')" "$(printf '%s\n' $HD_ORDER | paste -sd' ' -):6"
he_reset; mkdir -p "$HE_STATE"; chmod 0000 "$HE/sys/var/lib"
HE_SUDO=fail he 'cmd_host disable'
chmod 0755 "$HE/sys/var/lib"
expect_eq "host_disable_print_mode_never_tests_root_paths: only the (unreadable) state dir left → not judged off, the script printed, exit 1" \
  "$RC:$(printf '%s\n' "$OUT" | grep -c '^==> host care is already off' || true):$(printf '%s\n' "$OUT" | grep -c "^sudo sh -eu <<'EOF'$")" "1:0:2"
expect_eq "host_disable_print_mode_never_tests_root_paths: the CLI never looked inside the state dir (the already-off test is the script's)" \
  "$(printf '%s\n' "$OUT" | grep -c '^  *echo "host care is already off"')" 1
expect_eq "host disable print mode: the missing binary and config staged (0700), the Hub untouched" \
  "$(file_mode "$HE/root/tmp/hostcare-install"):$(ls "$HE/root/tmp/hostcare-install" | paste -sd' ' -):$(grep -c '^docker compose' "$HE/log" || true)" "700:config.json hostcare:0"
expect_eq "host disable print mode: the printed script is POSIX sh" "$(printf '%s\n' "$OUT" | awk '/^sudo sh -eu <</ { f = 1; next } /^EOF$/ { f = 0 } f' | sh -n 2>&1; echo $?)" 0

# The printed script, run with sh against test roots.
he_reset; hd_on
HE_SUDO=fail he 'cmd_host disable'; hd_script; : > "$HE/log"
hd_sh
expect_eq "host_disable_printed_script_branches: prior.json present → hostcare disable runs, everything removed, exit 0" \
  "$RC:$(grep -c '^hostcare disable$' "$HE/log"):$(hd_left):$(printf '%s' "$OUT" | grep -c 'Host care is off')" "0:1::1"
he_reset; hd_on; rm -f "$HE_STATE/prior.json"
HE_SUDO=fail he 'cmd_host disable'; hd_script; : > "$HE/log"
hd_sh
expect_eq "host_disable_printed_script_branches: prior.json absent, state dir present → no hostcare disable, removed, the warning, exit 1" \
  "$RC:$(grep -c '^hostcare disable' "$HE/log" || true):$(hd_left):$(printf '%s' "$ERR" | grep -c "$HD_NOPRIOR")" "1:0::1"
he_reset; hd_on
HE_SUDO=fail he 'cmd_host disable'; hd_script; : > "$HE/log"
HE_DISABLE_RC=1 HE_DISABLE_ERR="$HD_INVALID" hd_sh
expect_eq "host_disable_printed_script_branches: an invalid prior.json → the fix-by-hand text, exit 1, nothing else removed" \
  "$RC:$(printf '%s' "$ERR" | grep -cF "$HD_INVALID"):$(hd_left)" "1:1:$HD_ALL"
hd_sh
expect_eq "host_disable_printed_script_branches: the script run again finishes" "$RC:$(hd_left)" "0:"
hd_sh
expect_eq "host_disable_printed_script_branches: and once more → already off" "$RC:$(printf '%s' "$OUT" | grep -c 'host care is already off')" "0:1"
he_reset; hd_on; rm -f "$HE_INSTALLED"
HE_SUDO=fail HE_BUILD_RC=1 he 'cmd_host disable'; hd_script; : > "$HE/log"
HD_BEFORE="$(hd_snap)"
hd_sh
expect_eq "host_disable_printed_script_prior_unstaged_exits_1: binary missing, nothing staged → exit 1 with the text, nothing changed" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'prior.json is kept; the hostcare binary is missing and nothing was staged: run ./portcullis host disable again as the operator'):$([ "$(hd_snap)" = "$HD_BEFORE" ] && echo same)" "1:1:same"
# (a) A symlinked staged binary: refused, nothing installed, prior.json kept.
ln -s "$HE/secret" "$HE/root/tmp/hostcare-install/hostcare"
HD_BEFORE="$(hd_snap)"
hd_sh
expect_eq "host_disable_script_refuses_symlinked_staged_binary: exit 1 naming it, nothing changed (prior.json kept), the target never copied" \
  "$RC:$(printf '%s' "$ERR" | grep -cF "prior.json is kept; the staged $HE/root/tmp/hostcare-install/hostcare is a symlink or not a regular file: refused, nothing was installed"):$([ "$(hd_snap)" = "$HD_BEFORE" ] && echo same):$(grep -c '^hostcare disable' "$HE/log" || true):$(grep -rl SECRET-SHADOW "$HE/sys" 2>/dev/null | wc -l | tr -d ' ')" "1:1:same:0:0"
rm -f "$HE/root/tmp/hostcare-install/hostcare"
cp "$HE/hostcare" "$HE/root/tmp/hostcare-install/hostcare"
hd_sh
expect_eq "host_disable_printed_script_prior_unstaged_exits_1: with a staged binary → installed (put, 0755), hostcare disable runs, the staging dir removed" \
  "$RC:$(grep -c "^chown 0:0 $HE_LIBD/\.hostcare-put\." "$HE/log"):$(grep -c '^hostcare disable$' "$HE/log"):$(hd_left):$([ -e "$HE/root/tmp/hostcare-install" ] && echo staged || echo gone)" "0:1:1::gone"
# (a) A symlinked staged config.json (a FIFO likewise): refused, nothing
# installed, prior.json kept; a regular one is installed 0644.
for kind in symlink fifo; do
  he_reset; hd_on; rm -f "$HE_ETC/config.json"
  HE_SUDO=fail he 'cmd_host disable'; hd_script; : > "$HE/log"
  rm -f "$HE/root/tmp/hostcare-install/config.json"
  if [ "$kind" = symlink ]; then ln -s "$HE/secret" "$HE/root/tmp/hostcare-install/config.json"; else mkfifo "$HE/root/tmp/hostcare-install/config.json"; fi
  HD_BEFORE="$(hd_snap)"
  hd_sh
  expect_eq "host_disable_script_refuses_${kind}_staged_config: exit 1 naming it, nothing changed (prior.json kept), the target never copied" \
    "$RC:$(printf '%s' "$ERR" | grep -cF "prior.json is kept; the staged $HE/root/tmp/hostcare-install/config.json is a symlink or not a regular file: refused, nothing was installed"):$([ "$(hd_snap)" = "$HD_BEFORE" ] && echo same):$(grep -c '^hostcare disable' "$HE/log" || true):$(grep -rl SECRET-SHADOW "$HE/sys" 2>/dev/null | wc -l | tr -d ' ')" "1:1:same:0:0"
done
# Fix round 1: a symlinked staging DIRECTORY whose target holds a
# config.json: put refuses (cd -P / pwd -P), prior.json kept, nothing read.
he_reset; hd_on; rm -f "$HE_ETC/config.json"
HE_SUDO=fail he 'cmd_host disable'; hd_script; : > "$HE/log"
mkdir -p "$HE/rootonly"; echo SECRET-SHADOW > "$HE/rootonly/config.json"
rm -rf -- "${HE:?}/root/tmp/hostcare-install"; ln -s "$HE/rootonly" "$HE/root/tmp/hostcare-install"
HD_BEFORE="$(hd_snap)"
hd_sh
expect_eq "host_disable_script_refuses_symlinked_staging_dir: exit 1, put names it, nothing changed (prior.json kept), the target never copied" \
  "$RC:$(printf '%s' "$ERR" | grep -cF "host care: the staging directory $HE/root/tmp/hostcare-install isn't that directory (a symlink in its path?): refused"):$(printf '%s' "$ERR" | grep -c 'prior.json is kept; run ./portcullis host disable again as the operator'):$([ "$(hd_snap)" = "$HD_BEFORE" ] && echo same):$([ -e "$HE_STATE/prior.json" ] && echo prior):$(grep -c '^hostcare disable' "$HE/log" || true):$(grep -rl SECRET-SHADOW "$HE/sys" 2>/dev/null | wc -l | tr -d ' ')" \
  "1:1:1:same:prior:0:0"
he_reset; hd_on; rm -f "$HE_ETC/config.json"
HE_SUDO=fail he 'cmd_host disable'; hd_script; : > "$HE/log"
hd_sh
expect_eq "host_disable_script_installs_staged_config: put 0644, then hostcare disable reads it" \
  "$RC:$(grep -c "^chown 0:0 $HE_ETC/\.hostcare-put\." "$HE/log"):$(jq -r .carrier "$HE/sys/cfg-seen"):$(hd_left)" "0:1:primary:"

# ── host disable on a worker (§21.15 "On a worker": no step 2; its tree
# is worker-data/hostcare; plan 04 Task 3) ──
# hw_on — host care on on a worker: binary, config, units, the tree with
# the agent's files and hostcare's status, the state dir with prior.json.
hw_on() {
  local u
  hw_reset
  mkdir -p "$HE_LIBD" "$HE_ETC" "$HW_TREE" "$HE_STATE" "$HE/sys/sc"
  cp "$HE/hostcare" "$HE_INSTALLED"
  echo '{"v":1,"carrier":"worker"}' > "$HE_ETC/config.json"
  for u in $HE_ALL_UNITS; do echo '[Unit]' > "$HE_UNITS/$u"; done
  echo enabled > "$HE/sys/sc/portcullis-host.timer.is-enabled"
  echo enabled > "$HE/sys/sc/portcullis-host-request.path.is-enabled"
  echo '{"v":1,"files":[]}' > "$HE_STATE/prior.json"
  echo '{}' > "$HW_TREE/running-ops.json"; echo '{}' > "$HW_TREE/settings.json"; echo '{}' > "$HW_TREE/status.json"
}
HW_ALL="units config etc bin lib wtree state prior"
HW_KEPT() { [ -d "$HE/root/worker-data" ] && [ ! -L "$HE/root/worker-data" ] && echo kept || echo gone; }

hw_on
he 'cmd_host disable'
expect_eq "host_disable_worker_removes_dir: exit 0, the ok line, nothing left, worker-data/ kept" \
  "$RC:$(printf '%s' "$OUT" | grep -c 'Host care is off; the package-manager configuration is as it was before enable'):$(hd_left):$(HW_KEPT)" "0:1::kept"
expect_eq "host_disable_worker_removes_dir: units stopped and disabled, hostcare disable (which removes the tree), then units / config / binary; no Hub step" \
  "$(hd_steps):$(grep -c '^docker compose' "$HE/log" || true)" "stop disable runtime hostcare-disable rm-unit daemon-reload rm-config rm-bin:0"
expect_eq "host_disable_worker_removes_dir: step 1 disables all four units, as root (the timer and path stopped, no service stopped)" \
  "$(grep -c '^sudo -n sh -eu -c W=20$' "$HE/log"):$(grep -E '^systemctl (stop|start|disable)' "$HE/log")" \
  "1:systemctl stop portcullis-host.timer portcullis-host-request.path
systemctl disable portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service portcullis-host.service
systemctl disable --runtime portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service portcullis-host.service"
he 'cmd_host disable'
expect_eq "host disable on a worker again: already off" "$RC:$(printf '%s' "$OUT" | grep -c 'host care is already off')" "0:1"

# A shell CONTAINER_RUNTIME=kubernetes: never the Kubernetes branch's
# "already off here" while this worker's host care is on.
hw_on; HD_BEFORE="$(hd_snap)"
CONTAINER_RUNTIME=kubernetes he 'cmd_host disable'
expect_eq "host_disable_worker_refuses_kubernetes_env: exit 1, the message, not judged off" \
  "$RC:$(printf '%s' "$ERR" | grep -cF "$HW_NOKUBE"):$(printf '%s' "$OUT" | grep -c 'already off' || true)" "1:1:0"
expect_eq "host_disable_worker_refuses_kubernetes_env: no sudo / hostcare / engine call, nothing removed" \
  "$(wc -l < "$HE/log" | tr -d ' '):$(hd_left):$([ "$(hd_snap)" = "$HD_BEFORE" ] && echo same)" "0:$HW_ALL:same"

# I1(c): no prior.json → the CLI removes the tree (a link inside unlinked,
# its target untouched), the state dir, then config / binary / units.
hw_on; rm -f "$HE_STATE/prior.json"
mkdir -p "$HE/outside"; echo keep > "$HE/outside/file"; ln -s "$HE/outside" "$HW_TREE/link"
he 'cmd_host disable'
expect_eq "host_disable_worker_no_prior_removes_leftover: exit 1 with the warning, hostcare disable not run" \
  "$RC:$(printf '%s' "$ERR" | grep -c "$HD_NOPRIOR"):$(grep -c '^hostcare disable' "$HE/log" || true)" "1:1:0"
expect_eq "host_disable_worker_no_prior_removes_leftover: everything gone, the link's target kept, worker-data/ kept" \
  "$(hd_left):$(cat "$HE/outside/file"):$(HW_KEPT)" ":keep:kept"
expect_eq "host_disable_worker_no_prior_removes_leftover: the tree, then the state dir, then units / config / binary" \
  "$(hd_steps)" "stop disable runtime rm-wtree rm-state rm-unit daemon-reload rm-config rm-bin"
expect_eq "host_disable_worker_no_prior_removes_leftover: the literal tree path" \
  "$(grep -c "^rm -r --one-file-system -- $HW_TREE$" "$HE/log")" 1

# The agent writes into the tree until it is gone: the CLI's removal
# retries ENOTEMPTY, 5 tries 1 s apart, then fails.
hw_on; rm -rf "${HE_STATE:?}"
HE_RM_BUSY=1 he 'cmd_host disable'
expect_eq "host_disable_worker_enotempty_retries: a file added once → the second try removes it, exit 0" \
  "$RC:$(grep -c "^rm -r --one-file-system -- $HW_TREE$" "$HE/log"):$(grep -c '^sleep 1$' "$HE/log"):$(hd_left)" "0:2:1:"
hw_on; rm -rf "${HE_STATE:?}"
HE_RM_BUSY=99 he 'cmd_host disable'
expect_eq "host_disable_worker_enotempty_retries: always busy → exit 1 after 5 tries, the tree named; config, binary and units kept" \
  "$RC:$(grep -c "^rm -r --one-file-system -- $HW_TREE$" "$HE/log"):$(grep -c '^sleep 1$' "$HE/log"):$(printf '%s' "$ERR" | grep -c "$HW_TREE is still there"):$(hd_left)" \
  "1:5:4:1:units config etc bin lib wtree"
he 'cmd_host disable'
expect_eq "host_disable_worker_enotempty_retries: a re-run once the agent stops writing finishes" "$RC:$(hd_left)" "0:"

# R-round: prior.json present, the binary or config.json missing.
hw_on; rm -f "$HE_INSTALLED"
he 'cmd_host disable'
expect_eq "host_disable_worker_prior_present_binary_missing_reinstalls: built, installed root-owned 0755, then hostcare disable; no warning" \
  "$RC:$(hd_steps):$(grep -c "^chown 0:0 $HE_LIBD/\.hostcare-put\." "$HE/log"):$(printf '%s' "$ERR" | grep -c 'no prior.json' || true)" \
  "0:stop disable runtime build install-bin hostcare-disable rm-unit daemon-reload rm-config rm-bin:1:0"
hw_on; rm -f "$HE_ETC/config.json"
he "$HW_AGENT"'cmd_host disable'
expect_eq "host_disable_worker_config_missing_regenerates: the worker's config.json written again, then hostcare disable reads it" \
  "$RC:$(hd_steps):$(jq -r '[.carrier, .server, .in_dir] | join(" ")' "$HE/sys/cfg-seen")" \
  "0:stop disable runtime install-config hostcare-disable rm-unit daemon-reload rm-config rm-bin:worker se1 $HW_TREE"
hw_on; rm -f "$HE_ETC/config.json"
HW_AGENT_ST='{"state":"enrolling"}' he "$HW_AGENT"'cmd_host disable'
expect_eq "host disable on a worker: config.json can't be written again (agent not ready) → exit 1, prior.json and the tree kept" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'prior.json is kept; host care can only be turned off with it: fix config.json'):$(hd_left)" "1:1:units etc bin lib wtree state prior"

# Step 4's guards on a worker's tree.
hw_on; rm -f "$HE_STATE/prior.json"
printf '40 22 0:50 / %s rw - tmpfs tmpfs rw\n' "$HW_TREE" >> "$HE/sys/mountinfo"
he 'cmd_host disable'
expect_eq "host_disable_worker_refuses_mount_under_tree: exit 1 naming the mount, nothing removed" \
  "$RC:$(printf '%s' "$ERR" | grep -c "a mount is at or under host care's files: $HW_TREE"):$(hd_left):$(hd_steps)" "1:1:units config etc bin lib wtree state:stop disable runtime"
hw_reset; mkdir -p "$HE/elsewhere" "$HE_ETC"; echo keep > "$HE/elsewhere/settings.json"; echo '{}' > "$HE_ETC/config.json"
ln -s "$HE/elsewhere" "$HW_TREE"
he 'cmd_host disable'
expect_eq "host_disable_worker_symlinked_top_unlinks_link_only: the link gone, its target kept, the message, worker-data/ kept" \
  "$RC:$(hd_left):$(cat "$HE/elsewhere/settings.json"):$(printf '%s' "$OUT" | grep -c "$HW_TREE was a symlink to $HE/elsewhere: removed the link only, $HE/elsewhere was left as it is"):$(HW_KEPT)" "0::keep:1:kept"
# Final review Minor 1: the link's target is the agent's to choose; its
# control characters never reach the terminal.
hw_reset; mkdir -p "$HE_ETC"; echo '{}' > "$HE_ETC/config.json"
ln -s "$HE/x$(printf '\033')]0;pwn$(printf '\a')y" "$HW_TREE"
he 'cmd_host disable'
expect_eq "host_disable_worker_symlink_target_sanitised: the link gone, the target printed with ? for each control character, no ESC / BEL" \
  "$RC:$(hd_left):$(printf '%s' "$OUT" | grep -cF "$HW_TREE was a symlink to $HE/x?]0;pwn?y: removed the link only"):$(printf '%s%s' "$OUT" "$ERR" | LC_ALL=C grep -c "$(printf '[\033\a]')" || true)" "0::1:0"

# T-round: hostcare disable exits 0 but leaves the tree.
hw_on
HE_DISABLE_LEAVE=tree he 'cmd_host disable'
expect_eq "host_disable_worker_tree_left_after_success_not_removed: no CLI removal, the gone-check names it, config / binary / units kept" \
  "$RC:$(grep -c '^rm -r --one-file-system' "$HE/log" || true):$(printf '%s' "$ERR" | grep -c "$HW_TREE is still there"):$(hd_left)" "1:0:1:units config etc bin lib wtree"

# I1: re-runs from whatever is left.
hw_on
HE_DISABLE_RC=1 he 'cmd_host disable'
expect_eq "host_disable_worker_rerun_after_failure: a failed hostcare disable keeps everything, exit 1" "$RC:$(hd_left)" "1:$HW_ALL"
he 'cmd_host disable'
expect_eq "host_disable_worker_rerun_after_failure: the re-run finishes" "$RC:$(hd_left):$(HW_KEPT)" "0::kept"
mkdir "$HW_TREE"; echo '{}' > "$HW_TREE/request.json"
he 'cmd_host disable'
expect_eq "host_disable_worker_rerun_after_failure: no config, only the tree left → removed, exit 0" "$RC:$(hd_left):$(HW_KEPT)" "0::kept"

# Final review I1: worker leave wipes worker-data (worker-data/hostcare with
# it), but host care's units, config.json, binary and state dir are the
# host's. Leave says so (a warning and its last line) and still exits 0:
# the e2e putback's step 0 is leave, then host disable. No engine call and
# no root to judge it (files on disk only, as the caller).
HW_LEAVE='_worker_projects() { :; }; dc() { echo "dc $*" >> "$HE_LOG"; }; '
HW_LEAVE_WARN="host care is still on on this host (its units, config and state remain): run ./portcullis host disable"
hw_on
HE_UID=0 he "$HW_AGENT$HW_LEAVE"'cmd_worker leave --yes'
expect_eq "worker_leave_warns_host_care_still_on: exit 0, worker-data gone, the warning, the last line names host disable" \
  "$RC:$([ -e "$HE/root/worker-data" ] && echo kept || echo gone):$(printf '%s\n' "$ERR" | grep -cxF "==> $HW_LEAVE_WARN"):$(printf '%s\n' "$OUT" | grep 'This host left' | grep -c 'host care is still on: run ./portcullis host disable')" "0:gone:1:1"
expect_eq "worker_leave_warns_host_care_still_on: host care's own files untouched, no root step, no hostcare call" \
  "$(hd_left):$(grep -cE '^(sudo|hostcare)' "$HE/log" || true)" "units config etc bin lib state prior:0"
# Then host disable (the putback's order): the tree already gone with
# worker-data, prior.json present → hostcare disable, everything removed.
he 'cmd_host disable'
expect_eq "host_disable_after_worker_leave: tree gone, prior.json present → hostcare disable, then units / config / binary, exit 0" \
  "$RC:$(hd_left):$(hd_steps):$(printf '%s' "$OUT" | grep -c 'Host care is off; the package-manager configuration is as it was before enable')" \
  "0::stop disable runtime hostcare-disable rm-unit daemon-reload rm-config rm-bin:1"
# Host care off: leave says nothing about it.
hw_reset
HE_UID=0 he "$HW_AGENT$HW_LEAVE"'cmd_worker leave --yes'
expect_eq "worker_leave_host_care_off_no_warning: exit 0, worker-data gone, no host-care text" \
  "$RC:$([ -e "$HE/root/worker-data" ] && echo kept || echo gone):$(printf '%s\n' "$OUT" "$ERR" | grep -c 'host care' || true):$(printf '%s\n' "$OUT" | grep -c 'This host left as se1. Remove the server in the Hub')" "0:gone:0:1"

# S-round print mode on a worker: nothing changed, never a test of the
# root-only state dir, step 1 then steps 3–6 (no step 2: no Hub).
hw_on
HD_BEFORE="$(hd_snap)"
HE_SUDO=fail he 'cmd_host disable'
expect_eq "host_disable_worker_print_mode_root_script: exit 1, no root step, no file touched" \
  "$RC:$(grep '^sudo' "$HE/log" | paste -sd' ' -):$([ "$(hd_snap)" = "$HD_BEFORE" ] && echo same)" "1:sudo -n true:same"
expect_eq "host_disable_worker_print_mode_root_script: step 1 (root), then steps 3–6 (root); no step 2, no hub-only" \
  "$(printf '%s\n' "$OUT" | grep -E '^# step' | paste -sd'|' -):$(printf '%s\n' "$OUT" | grep -c 'hub-only' || true)" "# step 1 (root)|# steps 3–6 (root):0"
hd_script
expect_eq "host_disable_worker_print_mode_root_script: the script's tree is worker-data/hostcare" \
  "$(grep -c "^T='$HW_TREE'$" "$HE/script.sh")" 1
: > "$HE/log"; hd_sh
expect_eq "host_disable_worker_print_mode_root_script: P present → hostcare disable, everything removed, exit 0, worker-data/ kept" \
  "$RC:$(grep -c '^hostcare disable$' "$HE/log"):$(hd_left):$(HW_KEPT)" "0:1::kept"
hw_on; rm -f "$HE_STATE/prior.json"
HE_SUDO=fail he 'cmd_host disable'; hd_script; : > "$HE/log"
hd_sh
expect_eq "host_disable_worker_print_mode_root_script: S without P → no hostcare disable, removed, the warning, exit 1" \
  "$RC:$(grep -c '^hostcare disable' "$HE/log" || true):$(hd_left):$(printf '%s' "$ERR" | grep -c "$HD_NOPRIOR"):$(HW_KEPT)" "1:0::1:kept"
hw_on
HE_SUDO=fail he 'cmd_host disable'; hd_script; : > "$HE/log"
HE_DISABLE_RC=1 HE_DISABLE_ERR="$HD_INVALID" hd_sh
expect_eq "host_disable_worker_print_mode_root_script: an invalid P → the fix-by-hand text, exit 1, nothing else removed" \
  "$RC:$(printf '%s' "$ERR" | grep -cF "$HD_INVALID"):$(hd_left)" "1:1:$HW_ALL"
hw_reset; mkdir -p "$HE_STATE"; chmod 0000 "$HE/sys/var/lib"
HE_SUDO=fail he 'cmd_host disable'
chmod 0755 "$HE/sys/var/lib"
expect_eq "host_disable_worker_print_mode_root_script: only the (unreadable) state dir left → not judged off, the script printed" \
  "$RC:$(printf '%s\n' "$OUT" | grep -c '^==> host care is already off' || true):$(printf '%s\n' "$OUT" | grep -c "^sudo sh -eu <<'EOF'$")" "1:0:2"

# host run / reboot / clear-hold: the installed binary as root, no lock,
# no .env or engine needed (R14, R15).
he_reset; mkdir -p "$HE_LIBD" "$HE_ETC"; cp "$HE/hostcare" "$HE_INSTALLED"; echo '{}' > "$HE_ETC/config.json"
for rc in 0 1 6; do
  : > "$HE/log"
  HE_ENGINE_FAIL=1 HE_HC_RC=$rc he 'cmd_host run'
  expect_eq "host_run_passes_exit_6: hostcare run exit $rc → exit $rc as root, no engine" \
    "$RC:$(grep -c "^sudo -n $HE_INSTALLED run$" "$HE/log"):$(grep -c '^docker' "$HE/log" || true):$(printf '%s' "$ERR" | grep -c 'a host care run is already going' || true)" \
    "$rc:1:0:$([ "$rc" = 6 ] && echo 1 || echo 0)"
done
: > "$HE/log"
HE_ENGINE_FAIL=1 he 'cmd_host reboot'
expect_eq "host_reboot_default_window: request reboot_window as cli:pc, then the service started" \
  "$RC:$(grep -E '^sudo -n ' "$HE/log" | grep -v '^sudo -n true$' | paste -sd'|' -):$(grep -c '^docker' "$HE/log" || true)" \
  "0:sudo -n $HE_INSTALLED request --kind reboot_window --actor cli:pc|sudo -n systemctl start --no-block portcullis-host.service:0"
: > "$HE/log"
he 'cmd_host reboot --at now'
expect_eq "host reboot --at now: reboot_now" "$RC:$(grep -c "^sudo -n $HE_INSTALLED request --kind reboot_now --actor cli:pc$" "$HE/log")" "0:1"
for rc in 2 4 5; do
  : > "$HE/log"
  HE_HC_RC=$rc HE_HC_ERR="hc says $rc" he 'cmd_host reboot'
  expect_eq "host reboot: hostcare exit $rc → exit 1, its stderr, no service start" \
    "$RC:$(printf '%s' "$ERR" | grep -c "hc says $rc"):$(grep -c 'systemctl start' "$HE/log" || true)" "1:1:0"
done
: > "$HE/log"
HE_HC_ERR="host care: $HE_STATE/cli-request.json.applying is stuck: remove it" he 'cmd_host reboot'
expect_eq "host reboot: a stuck side file's path passed through unchanged, exit 0" \
  "$RC:$(printf '%s' "$ERR" | grep -cxF "host care: $HE_STATE/cli-request.json.applying is stuck: remove it"):$(printf '%s' "$OUT" | grep -c '^stored$')" "0:1:1"
: > "$HE/log"
he 'cmd_host clear-hold'
expect_eq "host clear-hold: clear-hold --actor cli:pc as root" "$RC:$(grep -c "^sudo -n $HE_INSTALLED clear-hold --actor cli:pc$" "$HE/log")" "0:1"
HE_HC_RC=5 he 'cmd_host clear-hold'
expect_eq "host clear-hold: a hostcare failure → exit 1" "$RC" 1
for sub in reboot clear-hold; do
  : > "$HE/log"
  HE_USER=Bad.User he "cmd_host $sub"
  expect_eq "host $sub: a user name outside the actor rule is refused before root" "$RC:$(printf '%s' "$ERR" | grep -c "isn't a lower-case Unix name"):$(grep -c '^sudo' "$HE/log" || true)" "1:1:0"
done
: > "$HE/log"
HE_SUDO=fail he 'cmd_host reboot'
expect_eq "host reboot without root: the one exact command printed, exit 1" \
  "$RC:$(printf '%s\n' "$OUT" | grep -cxF "  sudo '$HE_INSTALLED' 'request' '--kind' 'reboot_window' '--actor' 'cli:pc' && sudo 'systemctl' 'start' '--no-block' 'portcullis-host.service'")" "1:1"
HE_SUDO=fail he 'cmd_host run'
expect_eq "host run without root: the command printed, exit 1" "$RC:$(printf '%s\n' "$OUT" | grep -cxF "  sudo '$HE_INSTALLED' 'run'")" "1:1"
he_reset
for sub in run reboot clear-hold; do
  he "cmd_host $sub"
  expect_eq "host_off_refuses: $sub without config.json → exit 1, no root step" "$RC:$(printf '%s' "$ERR" | grep -c 'host care is off (./portcullis host enable)'):$(grep -c '^sudo' "$HE/log" || true)" "1:1:0"
done

# ── host care: upgrade puts this checkout's binary in place (§21.15 "upgrade") ──
# hu_on [enable options] — host care turned on by `host enable` itself, then
# the units as systemd holds them (timer and path enabled and active); the
# enable's config.json and settings document kept for comparison. HU_NEW is
# the checkout's newer build, what docker cp extracts in HU's run.
HU_NEW="$HE/hostcare-new"
{ cat "$HE/hostcare"; echo '# a newer build'; } > "$HU_NEW"; chmod +x "$HU_NEW"
HU="export HE_BIN_SRC='$HU_NEW'; need_env; ( host_upgrade_binary './portcullis upgrade' ) || exit 1"
hu_on() {
  local u
  he "$@"
  [ "$RC" = 0 ] || t_fail "hu_on: host enable failed: $ERR"
  mkdir -p "$HE/sys/sc"
  for u in portcullis-host.timer portcullis-host-request.path; do
    echo enabled > "$HE/sys/sc/$u.is-enabled"; echo active > "$HE/sys/sc/$u.is-active"
  done
  cp "$HE_ETC/config.json" "$HE/config.before"; cp "$HE/stdin" "$HE/settings.before"; cp "$HE_INSTALLED" "$HE/bin.before"
  : > "$HE/log"; rm -f "$HE/stdin"
}
hu_sc() { grep -E '^systemctl (stop|start|disable|daemon-reload)' "$HE/log" | paste -sd'|' - || true; }
hu_kept() {  # config.json and the binary as enable left them, no hostcare enable since
  echo "$(cmp -s "$HE_ETC/config.json" "$HE/config.before" && echo config-kept):$(cmp -s "$HE_INSTALLED" "$HE/bin.before" && echo bin-kept):$(grep -c '^hostcare enable' "$HE/log" || true):$([ -e "$HE/stdin" ] && echo settings-sent || echo no-settings)"
}

he_reset; hu_on 'cmd_host enable --mode A --window daily@04:30 --grace 30 --all-updates'
he "$HU"
expect_eq "host_upgrade_replaces_binary: exit 0, the new binary installed 0755, config.json byte-equal, no hostcare enable, no settings sent" \
  "$RC:$(cmp -s "$HE_INSTALLED" "$HU_NEW" && echo new):$(file_mode "$HE_INSTALLED"):$(hu_kept | cut -d: -f1,3,4)" "0:new:755:config-kept:0:no-settings"
expect_eq "host_upgrade_replaces_binary: the enable's settings were mode A daily@04:30 grace 30 all (nothing resets them)" \
  "$(jq -c '[.mode, (.window.days | length), .window.start, .grace_days, .updates]' "$HE/settings.before")" '["A",7,"04:30",30,"all"]'
expect_eq "host_upgrade_replaces_binary: check-host on the new build, then one root script (R58's quiesce): the timer and path stopped and started again, nothing disabled, no daemon-reload (no unit changed)" \
  "$(grep -c '^hostcare check-host' "$HE/log"):$(grep -c '^sudo -n sh -eu -c W=20$' "$HE/log"):$(hu_sc)" \
  "1:1:systemctl stop portcullis-host.timer portcullis-host-request.path|systemctl start portcullis-host.timer portcullis-host-request.path"
expect_eq "host_upgrade_replaces_binary: the units' state as before, the Hub untouched, no scratch or stage left, no temporary file" \
  "$(cat "$HE/sys/sc/portcullis-host.timer.is-enabled" "$HE/sys/sc/portcullis-host.timer.is-active" "$HE/sys/sc/portcullis-host-request.path.is-active" | paste -sd, -):$(grep -c '^docker compose' "$HE/log" || true):$(ls -A "$HE/root/tmp"):$(find "$HE/sys" -name '.hostcare-put.*' | wc -l | tr -d ' ')" \
  "enabled,active,active:0::0"
case "$OUT" in *"Host care runs this checkout's hostcare binary now; its settings and config.json are kept"*) t_pass "host upgrade: the ok line" ;; *) t_fail "host upgrade output: $OUT $ERR" ;; esac
: > "$HE/log"
he "$HU"
expect_eq "host_upgrade_binary_current: the same build again → exit 0, no root step, no unit touched" \
  "$RC:$(printf '%s' "$OUT" | grep -c "Host care already runs this checkout's hostcare binary"):$(grep -c '^sudo -n sh' "$HE/log" || true):$(hu_sc)" "0:1:0:"

# Off (no config.json): nothing is built, created or run.
he_reset; mkdir -p "$HE/root/tmp"
HU_BEFORE="$(find "$HE/root" "$HE/sys" -printf '%p %s %T@\n' | sort)"
he "$HU"
expect_eq "host_upgrade_off_creates_nothing: exit 0, nothing in the log, no file changed" \
  "$RC:$(wc -l < "$HE/log" | tr -d ' '):$([ "$(find "$HE/root" "$HE/sys" -printf '%p %s %T@\n' | sort)" = "$HU_BEFORE" ] && echo same):$OUT" "0:0:same:"
# Kubernetes: nodeagent's upgrade replaces it (§20.3); nothing here.
he_reset; hu_on 'cmd_host enable'
he "CONTAINER_RUNTIME=kubernetes; export HE_BIN_SRC='$HU_NEW'; ( host_upgrade_binary './portcullis upgrade' ) || exit 1"
expect_eq "host_upgrade_kubernetes_skipped: exit 0, nothing run" "$RC:$(wc -l < "$HE/log" | tr -d ' '):$(hu_kept)" "0:0:config-kept:bin-kept:0:no-settings"
# Half on (config.json without the timer enabled: an enable or disable
# that didn't finish): a warning, the files left alone.
he_reset; hu_on 'cmd_host enable'; echo disabled > "$HE/sys/sc/portcullis-host.timer.is-enabled"
he "$HU"
expect_eq "host_upgrade_partial_left_alone: exit 0, the warning, nothing built" \
  "$RC:$(printf '%s' "$ERR" | grep -c "host care isn't fully on here"):$(grep -c '^docker build' "$HE/log" || true):$(hu_kept)" "0:1:0:config-kept:bin-kept:0:no-settings"
he_reset; hu_on 'cmd_host enable'; rmdir "$HE/root/hostcare-data/hub"
he "$HU"
expect_eq "host_upgrade_partial_left_alone: no hostcare-data/hub → the same" \
  "$RC:$(printf '%s' "$ERR" | grep -c "isn't enabled or hostcare-data/hub is missing"):$(grep -c '^docker build' "$HE/log" || true)" "0:1:0"

# R58: a running run is waited for, never stopped, then the binary goes in.
he_reset; hu_on 'cmd_host enable'; echo 3 > "$HE/sys/sc/portcullis-host.service.busy-left"
he "$HU"
expect_eq "host_upgrade_waits_for_running_run: exit 0, the progress line, the run ended first, the new binary, no service stopped" \
  "$RC:$(printf '%s\n' "$OUT" | grep -c '^host care: waiting for the running portcullis-host.service to finish (at most 20 s; a run is never stopped mid-way)$'):$([ -e "$HE/sys/sc/portcullis-host.service.busy-left" ] && echo busy || echo ended):$(cmp -s "$HE_INSTALLED" "$HU_NEW" && echo new):$(grep -cE '^systemctl stop .*\.service' "$HE/log" || true)" \
  "0:1:ended:new:0"
HU_KEPT_MSG="nothing was changed (host care keeps its installed binary)"
he_reset; hu_on 'cmd_host enable'; echo active > "$HE/sys/sc/portcullis-host-boot.service.is-active"
he "HOST_DISABLE_WAIT=0; $HU"
expect_eq "host_upgrade_wait_timeout_keeps_binary: exit 1, the message names the run and ./portcullis upgrade, the old binary and config kept" \
  "$RC:$(printf '%s' "$ERR" | grep -cF "host care: a host-care run is still going ( portcullis-host-boot.service ) after 0 s: $HU_KEPT_MSG; wait for it to finish (journalctl -u portcullis-host*) and run ./portcullis upgrade again"):$(hu_kept)" \
  "1:1:config-kept:bin-kept:0:no-settings"
expect_eq "host_upgrade_wait_timeout_keeps_binary: the timer and path started again as they were, nothing disabled" \
  "$(hu_sc):$(cat "$HE/sys/sc/portcullis-host.timer.is-active" "$HE/sys/sc/portcullis-host-request.path.is-active" "$HE/sys/sc/portcullis-host.timer.is-enabled" | paste -sd, -)" \
  "systemctl stop portcullis-host.timer portcullis-host-request.path|systemctl start portcullis-host.timer portcullis-host-request.path:active,active,enabled"
he_reset; hu_on 'cmd_host enable'
HE_SHOW_FAIL=portcullis-host.service he "$HU"
expect_eq "host_upgrade_unreadable_state_keeps_binary: exit 1, the message, the old binary, the timer and path back" \
  "$RC:$(printf '%s' "$ERR" | grep -cF "host care: can't read the state of portcullis-host.service: $HU_KEPT_MSG; run ./portcullis upgrade again"):$(hu_kept):$(cat "$HE/sys/sc/portcullis-host.timer.is-active")" \
  "1:1:config-kept:bin-kept:0:no-settings:active"
he_reset; hu_on 'cmd_host enable'
HE_CHECK=3 he "$HU"
expect_eq "host_upgrade_check_host_refuses: exit 1 before any root step, the old binary kept" \
  "$RC:$(printf '%s' "$ERR" | grep -c "this checkout's hostcare says host care can't run on this host"):$(grep -c '^sudo -n sh' "$HE/log" || true):$(hu_kept)" \
  "1:1:0:config-kept:bin-kept:0:no-settings"
HE_BUILD_RC=1 he "$HU"
expect_eq "host_upgrade_build_fails: exit 1, the old binary kept" \
  "$RC:$(printf '%s' "$ERR" | grep -c "host care keeps its installed binary; fix it and run ./portcullis upgrade again"):$(hu_kept)" "1:1:config-kept:bin-kept:0:no-settings"
# A unit this checkout writes differently goes in too (daemon-reload).
he_reset; hu_on 'cmd_host enable'; cp "$HE_UNITS/portcullis-host.service" "$HE/unit.want"; echo '# older text' >> "$HE_UNITS/portcullis-host.service"
he "$HU"
expect_eq "host_upgrade_changed_unit: exit 0, the unit as this checkout writes it, daemon-reload, the others untouched, config kept" \
  "$RC:$(cmp -s "$HE_UNITS/portcullis-host.service" "$HE/unit.want" && echo unit-new):$(hu_sc):$(printf '%s' "$OUT" | grep -c 'units updated: portcullis-host.service);'):$(hu_kept | cut -d: -f1)" \
  "0:unit-new:systemctl stop portcullis-host.timer portcullis-host-request.path|systemctl daemon-reload|systemctl start portcullis-host.timer portcullis-host-request.path:1:config-kept"

# No root: the one root script printed, the new build staged, nothing
# changed; the printed script run as root then installs it.
he_reset; hu_on 'cmd_host enable'
HE_SUDO=fail he "$HU"
expect_eq "host_upgrade_print_mode: exit 1, no root step, nothing changed, the build staged alone" \
  "$RC:$(grep '^sudo' "$HE/log" | paste -sd' ' -):$(hu_kept):$(ls "$HE/root/tmp/hostcare-install" | paste -sd' ' -):$(cmp -s "$HE/root/tmp/hostcare-install/hostcare" "$HU_NEW" && echo staged-new)" \
  "1:sudo -n true:config-kept:bin-kept:0:no-settings:hostcare:staged-new"
expect_eq "host_upgrade_print_mode: the script, then the command to run again" \
  "$(printf '%s\n' "$OUT" | grep -c "^sudo sh -eu <<'EOF'$"):$(printf '%s\n' "$OUT" | tail -n1)" "1:Then run ./portcullis upgrade again."
printf '%s\n' "$OUT" | awk '/^sudo sh -eu <<'"'"'EOF'"'"'$/ { f = 1; next } /^EOF$/ { f = 0 } f' | sed 's/^I=.*/I=0/' > "$HE/script.sh"
HU_S="$(cat "$HE/script.sh")"
echo 2 > "$HE/sys/sc/portcullis-host.service.busy-left"; : > "$HE/log"
hd_sh
expect_eq "host_upgrade_printed_script: run as root it waits for the run, installs the staged build and starts the timer and path again" \
  "$RC:$(printf '%s\n' "$OUT" | grep -c '^host care: waiting for the running portcullis-host.service'):$(cmp -s "$HE_INSTALLED" "$HU_NEW" && echo new):$(hu_sc)" \
  "0:1:new:systemctl stop portcullis-host.timer portcullis-host-request.path|systemctl start portcullis-host.timer portcullis-host-request.path"
he "$HU"
expect_eq "host_upgrade_printed_script: upgrade again finds the binary current and clears the stage" \
  "$RC:$(printf '%s' "$OUT" | grep -c 'already runs'):$([ -e "$HE/root/tmp/hostcare-install" ] && echo staged || echo cleared)" "0:1:cleared"
# Interrupted during the wait: the timer and path back, the old binary kept.
he_reset; hu_on 'cmd_host enable'
printf '%s\n' "$HU_S" | sed -e 's/^W=.*/W=3600/' -e 's/^I=.*/I=1/' > "$HE/script.sh"
echo active > "$HE/sys/sc/portcullis-host.service.is-active"; : > "$HE/log"
RC="$( set -m
  ( cd / && exec env PATH="$HE/bin:$PATH" HE_LOG="$HE/log" HE_SYS="$HE/sys" PORTCULLIS_ROOT="$HE/root" sh -eu "$HE/script.sh" ) \
    >"$WORK/out" 2>"$WORK/err" </dev/null &
  p=$!
  for _ in $(seq 100); do grep -q '^host care: waiting for the running' "$WORK/out" && break; sleep 0.1; done
  kill -s INT "$p"; rc=0; wait "$p" || rc=$?; echo "$rc" )"
expect_eq "host_upgrade_interrupted_wait_keeps_binary: exit non-zero, the message, the timer and path started again, the old binary" \
  "$([ "$RC" != 0 ] && echo failed):$(grep -cF "host care: upgrade interrupted: the timer and path unit are back as before; nothing else was changed (host care keeps its installed binary)" "$WORK/err"):$(hu_sc):$(hu_kept | cut -d: -f2)" \
  "failed:1:systemctl stop portcullis-host.timer portcullis-host-request.path|systemctl start portcullis-host.timer portcullis-host-request.path:bin-kept"

# A worker: the same through ./portcullis worker upgrade.
hw_reset; hu_on "$HW_AGENT"'cmd_host enable --grace 30'
he "export _PORTCULLIS_WORKER_CMD=1 HE_BIN_SRC='$HU_NEW'; need_env; ( host_upgrade_binary './portcullis worker upgrade' ) || exit 1"
expect_eq "host_upgrade_worker_replaces_binary: exit 0, the new binary, config.json kept, no settings sent, the timer and path back" \
  "$RC:$(cmp -s "$HE_INSTALLED" "$HU_NEW" && echo new):$(hu_kept | cut -d: -f1,3,4):$(hu_sc)" \
  "0:new:config-kept:0:no-settings:systemctl stop portcullis-host.timer portcullis-host-request.path|systemctl start portcullis-host.timer portcullis-host-request.path"
hw_reset; hu_on "$HW_AGENT"'cmd_host enable'; echo active > "$HE/sys/sc/portcullis-host.service.is-active"
he "export _PORTCULLIS_WORKER_CMD=1 HE_BIN_SRC='$HU_NEW'; need_env; HOST_DISABLE_WAIT=0; ( host_upgrade_binary './portcullis worker upgrade' ) || exit 1"
expect_eq "host_upgrade_worker_timeout: exit 1 naming ./portcullis worker upgrade, the old binary kept" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'run ./portcullis worker upgrade again'):$(hu_kept | cut -d: -f2)" "1:1:bin-kept"

# Wiring: upgrade replaces the binary before its backup and pulls (a
# refusal changes nothing); worker upgrade before it pulls the agent.
he 'declare -f upgrade_run; echo ==; declare -f worker_upgrade'
expect_eq "host_upgrade_wired_first: upgrade_run and worker_upgrade call host_upgrade_binary before anything changes" \
  "$(printf '%s\n' "$OUT" | awk '/^==$/ { w = 1 } /host_upgrade_binary/ { print (w ? "w" : "u") "-hc" } /backup_create|rt_pull|worker_roots_write|dc pull/ { sub(/;$/, "", $1); print (w ? "w" : "u") "-" $1 }' | uniq | paste -sd' ' -)" \
  "u-hc u-backup_create u-rt_pull w-hc w-worker_roots_write w-dc"

# ── host care: host status and the Host block (plan 02 Task 5) ──
# hs_on — host care on and healthy: config.json for this checkout, the
# installed binary of the checkout's version, and a status.json made from the
# contract's full vector (quiet: every check ok, nothing pending).
HS_VEC="$HERE/../hostcare/testdata/contract/status_vectors.json"
HS_STATUS="$HE/root/hostcare-data/host/status.json"
hs_on() {
  he_reset
  local c; c="$(cd -P "$HE/root" && pwd)"
  mkdir -p "$HE_LIBD" "$HE_ETC" "$HE/root/hostcare-data/hub" "$HE/root/hostcare-data/host"
  cp "$HE/hostcare" "$HE_INSTALLED"
  : > "$HE/root/portcullis"
  printf '[package]\nname = "hostcare"\nversion = "0.1.0"\n\n[dependencies]\nversion = "9.9.9"\n' > "$HE/root/hostcare/Cargo.toml"
  jq -cn --arg c "$c" '{v: 1, carrier: "primary", checkout: $c}' > "$HE_ETC/config.json"
  jq -c --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '.cases[0].doc
    | .written_at = $now
    | .checks |= map(.severity = "ok" | .text = "fine")
    | .reboot |= (.required = false | .since = null | .reasons = [] | .scheduled = null | .postponed = null | .hold = null)
    | .kernel.groups = []' "$HS_VEC" > "$HS_STATUS"
}
# hs_edit <jq filter> — edit status.json.
hs_edit() { jq -c "$1" "$HS_STATUS" > "$HS_STATUS.new" && mv "$HS_STATUS.new" "$HS_STATUS"; }
hs_json() { he 'cmd_host status --json'; }
hs_problems() { printf '%s' "$OUT" | jq -r '.problems[]' 2>&1; }

hs_on
hs_json
expect_eq "host_status_healthy: enabled, the document as written, not stale, no problems" \
  "$RC:$(printf '%s' "$OUT" | jq -c '[keys_unsorted, .enabled, .stale, .problems]'):$(printf '%s' "$OUT" | jq -cS .status)" \
  "0:[[\"enabled\",\"status\",\"stale\",\"problems\"],true,false,[]]:$(jq -cS . "$HS_STATUS")"
he 'cmd_host status'
expect_eq "host status, healthy: the Host block" "$RC:$OUT" "0:
Host
  · mode C, window sun@03:00+120, grace 14 days, security updates
  · updates: 2 security, 11 other pending; 2 held (docker-ce, containerd.io)
  · no reboot pending"
expect_eq "host status reads files only: no root step, no engine" "$(grep -cE '^(sudo|docker)' "$HE/log" || true)" 0
printf 'PORTCULLIS_ROLE=worker\n' >> "$HE/root/.env"
HE_ENGINE_FAIL=1 he 'need_env() { echo NEED_ENV; exit 9; }; cmd_host status'
expect_eq "host status on a worker: no need_env, worker-data's file (none here)" \
  "$RC:$(printf '%s' "$OUT" | grep -c NEED_ENV):$(printf '%s' "$OUT" | grep -c "status.json is unreadable: it is missing")" "0:0:1"

hs_on
hs_edit '.checks[2] |= (.severity = "critical" | .text = "2 % free on /x") | .checks[5] |= (.severity = "warning" | .text = "1 failed unit") | .checks[6] |= (.severity = "note" | .text = "end of life soon")'
hs_json
expect_eq "host status problems: the checks of severity warning and up, not notes" "$(hs_problems)" "disk_data: 2 % free on /x
failed_units: 1 failed unit"
he 'cmd_host status'
expect_eq "host status: each non-ok check, with its mark" "$(printf '%s\n' "$OUT" | grep -E 'disk_data|failed_units|os_eol')" \
"  ✗ disk_data: 2 % free on /x
  ! failed_units: 1 failed unit
  · os_eol: end of life soon"

hs_on
hs_edit '.reboot |= (.required = true | .since = "2026-04-03T07:15:00Z" | .scheduled = {at: "2026-04-26T01:00:00Z", kind: "auto", announced_at: "2026-04-03T07:15:00Z", sign_in_down: true})'
he 'cmd_host status'
expect_eq "host status: the pending and scheduled reboot" "$(printf '%s\n' "$OUT" | grep 'reboot')" \
  "  · reboot pending since 2026-04-03: scheduled 2026-04-26 01:00 UTC (announced)"
hs_edit '.reboot.since = null'
he 'cmd_host status'
expect_eq "host_status_since_unknown: a null since → the whole fallback text" "$(printf '%s\n' "$OUT" | grep 'reboot')" \
  "  · reboot pending since an unknown date: scheduled 2026-04-26 01:00 UTC (announced)"
hs_edit '.reboot.since = "2026-04-03T07:15:00Z"'
hs_edit '.reboot.postponed = {at: "2026-04-19T01:00:04Z", until: null, reason: "operation_running", text: "a backup is running"}'
he 'cmd_host status'
expect_eq "host_status_postponed_line" "$(printf '%s\n' "$OUT" | grep -E 'reboot|postponed')" "  ! postponed: a backup is running"
hs_json
expect_eq "host_status_postponed_line: a problem too" "$(hs_problems)" "reboot postponed: a backup is running"
hs_edit '.reboot.hold = {since: "2026-03-29T01:21:40Z", why: "unhealthy after the reboot"}'
he 'cmd_host status'
expect_eq "host_status_hold_line_names_clear_hold" "$(printf '%s\n' "$OUT" | grep -E 'reboot|postponed|hold')" \
  "  ! hold: unhealthy after the reboot — ./portcullis host clear-hold"
hs_json
expect_eq "host_status_hold_line_names_clear_hold: both problems" "$(hs_problems)" "reboot postponed: a backup is running
reboot hold: unhealthy after the reboot — ./portcullis host clear-hold"

hs_on
hs_edit '.kernel.groups = [range(7) | {id: "\(.)", category: "io_error", subject: "sd\(.)", container_id: null, severity: "warning", count: 3, first_at: "2026-04-18T00:00:00Z", last_at: "2026-04-20T00:00:00Z", sample: "bad\u001b[31m\nline \\ \(.)"}]'
he 'host_status_lines'
expect_eq "host status block: 5 kernel groups, then +N more; control characters replaced" \
  "$(printf '%s\n' "$OUT" | grep -c 'kernel io_error'):$(printf '%s\n' "$OUT" | grep -c '+2 more in ./portcullis host status'):$(printf '%s\n' "$OUT" | grep -cF '  ! kernel io_error sd0: 3×, last 2026-04-20: bad?[31m?line \ 0')" "5:1:1"
he 'cmd_host status'
expect_eq "host status: every kernel group" "$(printf '%s\n' "$OUT" | grep -c 'kernel io_error'):$(printf '%s\n' "$OUT" | grep -c 'more in' || true)" "7:0"

hs_on
hs_edit '.written_at = "2026-04-20T09:00:12Z"'
hs_json
expect_eq "host_status_stale: older than 2 h" "$(printf '%s' "$OUT" | jq -c .stale):$(hs_problems)" \
  "true:host care hasn't written its status since 2026-04-20T09:00:12Z (more than 2 hours)"
he 'cmd_host status'
expect_eq "host_status_stale: the warning line" "$(printf '%s\n' "$OUT" | grep -c "! host care hasn't written its status since")" 1
HS_NOW="$(date +%s)"
hs_edit ".written_at = $(jq -n --argjson t "$((HS_NOW - 3600))" '$t | todateiso8601')"
hs_json
expect_eq "host_status_stale: one hour old is fresh" "$(printf '%s' "$OUT" | jq -c '[.stale, .problems]')" '[false,[]]'
for w in "2026-13-45T99:00:00Z" "yesterday" "2030-01-01T00:00:00+00:00"; do
  hs_edit ".written_at = \"$w\""
  hs_json
  expect_eq "host_status_stale: written_at '$w' → stale and a problem" "$(printf '%s' "$OUT" | jq -c .stale):$(hs_problems)" \
    "true:host care's status.json has an unreadable written_at"
done

# Unreadable or invalid: status null, stale, one problem (fail closed).
hs_bad() {  # hs_bad <what> <reason>
  hs_json
  expect_eq "host_status_unreadable: $1" "$RC:$(printf '%s' "$OUT" | jq -c '[.enabled, .status, .stale]'):$(hs_problems)" \
    "0:[true,null,true]:host care's status.json is unreadable: $2"
}
hs_on; rm -f "$HS_STATUS"; hs_bad "missing" "it is missing"
for body in '' 'not json' '{"v":1}' '[]'; do
  hs_on; printf '%s' "$body" > "$HS_STATUS"; hs_bad "'$body'" "it isn't a valid status document"
done
for f in '.v = 2' '.checks |= .[1:]' '.checks[0].severity = "fine"' '.reboot.required = "no"' 'del(.kernel)' '.updates.security_pending = null' '., .'; do
  hs_on; hs_edit "$f"; hs_bad "$f" "it isn't a valid status document"
done
hs_on; head -c 66000 /dev/zero | tr '\0' ' ' >> "$HS_STATUS"; hs_bad "over 64 KiB" "it is larger than 64 KiB"
hs_on; mv "$HS_STATUS" "$HS_STATUS.real"; ln -s "$HS_STATUS.real" "$HS_STATUS"; hs_bad "a symlink" "it isn't a regular file"
# Every document the contract calls valid is read.
hs_on
HS_N="$(jq '[.cases[] | select(.valid)] | length' "$HS_VEC")"
HS_OK=0 HS_I=0
while [ "$HS_I" -lt "$HS_N" ]; do
  # A case is the document, or its exact bytes as {"raw_b64": …}.
  if jq -e --argjson i "$HS_I" '[.cases[] | select(.valid)][$i].doc | has("raw_b64")' "$HS_VEC" >/dev/null; then
    jq -r --argjson i "$HS_I" '[.cases[] | select(.valid)][$i].doc.raw_b64' "$HS_VEC" | base64 -d > "$HS_STATUS"
  else
    jq -c --argjson i "$HS_I" '[.cases[] | select(.valid)][$i].doc' "$HS_VEC" > "$HS_STATUS"
  fi
  hs_json
  [ "$(printf '%s' "$OUT" | jq -c '.status != null')" != true ] || HS_OK=$((HS_OK + 1))
  HS_I=$((HS_I + 1))
done
expect_eq "host status reads every valid status vector" "$HS_OK:$([ "$HS_N" -gt 3 ] && echo some)" "$HS_N:some"

HS_MOVED="the checkout moved: run ./portcullis host enable again from the new place"
hs_on; jq -c '.checkout = "/elsewhere/portcullis"' "$HE_ETC/config.json" > "$HE_ETC/c" && mv "$HE_ETC/c" "$HE_ETC/config.json"
hs_json
expect_eq "host_status_checkout_moved: another path" "$(hs_problems)" "$HS_MOVED"
he 'cmd_host status'
expect_eq "host_status_checkout_moved: the warning line" "$(printf '%s\n' "$OUT" | grep -cxF "  ! $HS_MOVED")" 1
hs_on; rm -f "$HE/root/portcullis"; hs_json
expect_eq "host_status_checkout_moved: no portcullis there" "$(hs_problems)" "$HS_MOVED"
hs_on; echo 'nope' > "$HE_ETC/config.json"; hs_json
expect_eq "host status: an unreadable config.json is a problem" "$(hs_problems)" \
  "host care's config.json is unreadable: run ./portcullis host enable again"

hs_on; HE_VER=0.0.9 he 'cmd_host status --json'
expect_eq "host_status_binary_outdated" "$(hs_problems)" \
  "host care binary 0.0.9 is older than this checkout's 0.1.0: ./portcullis upgrade"
HE_VER=0.1.0-rc.1 he 'cmd_host status'
expect_eq "host_status_binary_outdated: a pre-release is older; the warning line" \
  "$(printf '%s\n' "$OUT" | grep -cxF "  ! host care binary 0.1.0-rc.1 is older than this checkout's 0.1.0: ./portcullis upgrade")" 1
HE_VER=0.10.0 he 'cmd_host status --json'
expect_eq "host_status_binary_outdated: a newer one differs" "$(hs_problems)" \
  "host care binary 0.10.0 differs from this checkout's 0.1.0: ./portcullis upgrade"
for v in garbage "0.1.0 extra"; do
  HE_VER="$v" he 'cmd_host status --json'
  expect_eq "host status: version '$v' → can't read" "$(hs_problems)" "can't read the installed host care binary's version"
done
rm -f "$HE_INSTALLED"; hs_json
expect_eq "host status: no binary → can't read its version" "$(hs_problems)" "can't read the installed host care binary's version"
hs_on; rm -f "$HE/root/hostcare/Cargo.toml"; HE_VER=0.0.9 he 'cmd_host status --json'
expect_eq "host status: an unreadable checkout version → no outdated warning (R6)" "$(hs_problems)" ""

HS_HUBMSG="hostcare-data/hub is missing, so the Hub can't reach host care: ./portcullis host enable again"
hs_on; rmdir "$HE/root/hostcare-data/hub"; hs_json
expect_eq "host_status_hostcare_data_missing" "$(hs_problems)" "$HS_HUBMSG"
he 'cmd_host status'
expect_eq "host_status_hostcare_data_missing: the warning line" "$(printf '%s\n' "$OUT" | grep -cxF "  ! $HS_HUBMSG")" 1

# ── host care: status.json / config.json are opened once (SEC1) ──
# A file swapped between a check and a read must never bypass the type check
# or the cap: the bytes come from one descriptor, jq reads them on stdin.
# (hs_shim and HS_WITH: defined with the put tests above.)
hs_seq() { he "$HS_WITH"'_host_status_seq "$PORTCULLIS_ROOT/hostcare-data/host/status.json"'; }
# The other file: a larger, valid-looking one with another seq.
hs_other() { { jq -c '.settings.seq = 99' "$HS_STATUS"; head -c 70000 /dev/zero | tr '\0' ' '; } > "$HS_STATUS.other"; }

hs_on
hs_shim jq 'printf "%s\n" "$@" >> "$HE_SYS/jq-argv"'
he "$HS_WITH"'cmd_host status --json'
expect_eq "host_read_jq_stdin: status with a jq shim reads both documents" "$(printf '%s' "$OUT" | jq -c '[.status.settings.seq, .problems]')" '[7,[]]'
hs_seq
expect_eq "host_read_jq_stdin: the seq" "$RC:$OUT" "0:7"
expect_eq "host_read_jq_stdin: jq never gets status.json's or config.json's path" \
  "$([ -s "$HE/sys/jq-argv" ] && echo ran):$(grep -cE '(status|config)\.json$|^/.*hostcare' "$HE/sys/jq-argv" || true)" "ran:0"

# A swap after the open (the shim of the reader, head -c): the original bytes.
for how in 'mv -f "$o" "$f"' 'ln -sfn "$o" "$f"'; do
  hs_on; hs_other
  hs_shim head 'f="$PORTCULLIS_ROOT/hostcare-data/host/status.json" o="$PORTCULLIS_ROOT/hostcare-data/host/status.json.other"
[ "$1" != -c ] || [ ! -e "$o" ] || { '"$how"'; : > "$HE_SYS/swapped"; }'
  hs_seq
  expect_eq "host_read_swap_after_open ($how): the seq of the opened file" "$RC:$OUT:$([ -e "$HE/sys/swapped" ] && echo swapped)" "0:7:swapped"
done

# A swap between the path tests and the open (the shim of timeout, which runs
# the opening child), and between the open and the identity check (stat).
for tool in timeout stat; do
  for how in 'mv -f "$o" "$f"' 'ln -sfn "$o" "$f"' 'rm -f "$f"; mkfifo "$f"'; do
    # A regular file renamed over the path before the open is simply the file.
    [ "$tool:${how%% *}" != timeout:mv ] || continue
    hs_on; hs_other
    hs_shim "$tool" 'f="$PORTCULLIS_ROOT/hostcare-data/host/status.json" o="$PORTCULLIS_ROOT/hostcare-data/host/status.json.other"
[ -e "$HE_SYS/swapped" ] || case "$*" in *status.json*|*/dev/fd/*) '"$how"'; : > "$HE_SYS/swapped" ;; esac'
    he "$HS_WITH"'HOST_READ_TIMEOUT=2; _host_status_seq "$PORTCULLIS_ROOT/hostcare-data/host/status.json"'
    expect_eq "host_read_swap ($tool, $how): refused, nothing of the other file" "$RC:$OUT:$([ -e "$HE/sys/swapped" ] && echo swapped)" "1::swapped"
  done
done
# R39: hostcare's own atomic rename landing between the open and the
# identity check (the first attempt only) is read again: the new file.
hs_on; jq -c '.settings.seq = 99' "$HS_STATUS" > "$HS_STATUS.new"
hs_shim stat '[ -e "$HE_SYS/swapped" ] || { mv -f "$PORTCULLIS_ROOT/hostcare-data/host/status.json.new" "$PORTCULLIS_ROOT/hostcare-data/host/status.json"; : > "$HE_SYS/swapped"; }'
hs_seq
expect_eq "host_read_retry: a rename between the open and the check on the first attempt → read again, the new seq" \
  "$RC:$OUT:$([ -e "$HE/sys/swapped" ] && echo swapped)" "0:99:swapped"
# One that always mismatches: three attempts, then refused.
hs_on
hs_shim stat 'case "$*" in "-c %d:%i -- "*) echo "$*" >> "$HE_SYS/stat-calls"; echo 0:0; exit 0 ;; esac'
hs_seq
expect_eq "host_read_retry: an identity that never matches → 3 attempts, refused" "$RC:$OUT:$(grep -c . "$HE/sys/stat-calls")" "1::3"
he "$HS_WITH"'cmd_host status --json'
expect_eq "host_read_retry: then the same message" "$(hs_problems | head -n1)" "host care's status.json is unreadable: it isn't a regular file"
# Missing, symlink, oversized: never retried (one identity check at most).
for what in missing symlink big; do
  hs_on; rm -f "$HE/sys/stat-calls"
  case "$what" in
    missing) rm -f "$HS_STATUS" ;;
    symlink) mv "$HS_STATUS" "$HS_STATUS.real"; ln -s "$HS_STATUS.real" "$HS_STATUS" ;;
    big) head -c 70000 /dev/zero | tr '\0' ' ' >> "$HS_STATUS" ;;
  esac
  hs_shim stat 'case "$*" in "-c %d:%i -- "*) echo "$*" >> "$HE_SYS/stat-calls" ;; esac'
  hs_seq
  expect_eq "host_read_retry: $what → refused without a retry" "$RC:$(cat "$HE/sys/stat-calls" 2>/dev/null | grep -c . || true)" "1:$([ "$what" = big ] && echo 1 || echo 0)"
done
hs_on; hs_other
hs_shim timeout 'f="$PORTCULLIS_ROOT/hostcare-data/host/status.json"
case "$*" in *status.json*) ln -sfn "$f.other" "$f" ;; esac'
he "$HS_WITH"'cmd_host status --json'
expect_eq "host_read_swap: status.json swapped for a symlink before the open" "$(hs_problems)" \
  "host care's status.json is unreadable: it isn't a regular file"

# The cap: exactly 64 KiB is read, one byte more is refused.
hs_pad() { head -c "$(($1 - $(wc -c < "$2")))" /dev/zero | tr '\0' ' ' >> "$2"; }
hs_on; hs_pad 65536 "$HS_STATUS"; hs_json
expect_eq "host_read_cap: status.json of 65536 bytes" "$(printf '%s' "$OUT" | jq -c '[.status != null, .problems]')" '[true,[]]'
he '_host_status_seq "$PORTCULLIS_ROOT/hostcare-data/host/status.json"'
expect_eq "host_read_cap: the seq at 65536 bytes" "$RC:$OUT" "0:7"
printf ' ' >> "$HS_STATUS"; hs_bad "65537 bytes" "it is larger than 64 KiB"
he '_host_status_seq "$PORTCULLIS_ROOT/hostcare-data/host/status.json"'
expect_eq "host_read_cap: no seq at 65537 bytes" "$RC:$OUT" "1:"
HS_CFGMSG="host care's config.json is unreadable: run ./portcullis host enable again"
hs_on; hs_pad 65536 "$HE_ETC/config.json"; hs_json
expect_eq "host_read_cap: config.json of 65536 bytes" "$(hs_problems)" ""
printf ' ' >> "$HE_ETC/config.json"; hs_json
expect_eq "host_read_cap: config.json of 65537 bytes" "$(hs_problems)" "$HS_CFGMSG"

# Not a regular file (no hang on a FIFO) and NUL bytes, at all three sites.
for what in fifo dir symlink nul; do
  case "$what" in nul) why="it isn't a valid status document" ;; *) why="it isn't a regular file" ;; esac
  hs_spoil() {
    case "$what" in
      fifo) rm -f "$1"; mkfifo "$1" ;;
      dir) rm -f "$1"; mkdir "$1" ;;
      symlink) mv "$1" "$1.real"; ln -s "$1.real" "$1" ;;
      nul) printf '\0' >> "$1" ;;
    esac
  }
  hs_on; hs_spoil "$HS_STATUS"; hs_bad "$what" "$why"
  he '_host_status_seq "$PORTCULLIS_ROOT/hostcare-data/host/status.json"'
  expect_eq "host_read_refuses ($what): no seq" "$RC:$OUT" "1:"
  hs_on; hs_spoil "$HE_ETC/config.json"; hs_json
  expect_eq "host_read_refuses ($what): config.json" "$(hs_problems)" "$HS_CFGMSG"
done
rm -rf "${HS_SHIM:?}"

# test_worker_join_reads_stdin: the code reaches `portcullis-agent join`
# on stdin only; .env is the worker's; worker-data 0751 10008:10001.
WK="$WORK/wk-join"; mkdir -p "$WK/bin" "$WK/root" "$WK/engine" "$WK/srv" "$WK/mnt"
cat > "$WK/bin/docker" <<'STUB'
#!/usr/bin/env bash
[ "$1 $3" = "version {{json .Server.Components}}" ] && { echo '[{"Name":"Engine","Version":"29.0.0"}]'; exit 0; }
printf '%s\n' "$*" >> "$WK_LOG"
[ "$1" != compose ] || printf 'COMPOSE_FILE=%s\n' "${COMPOSE_FILE:-}" >> "$WK_LOG"
case "$*" in
  "info --format {{.DockerRootDir}}") echo "$WK_ENGINE" ;;
  *" run --rm --no-deps -T --entrypoint portcullis-agent agent join") cat > "$WK_STDIN" ;;
  *" exec -T agent portcullis-agent status") echo '{"state":"ready","server_id":"nas","tunnel_ip":"10.214.0.10"}' ;;
  *" ps -a --format json")
    # The agent's health check passes on the second look (join waits for it).
    n=$(cat "$WK_LOG.ps" 2>/dev/null || echo 0); echo $((n + 1)) > "$WK_LOG.ps"
    h=healthy; [ "$n" -ge 1 ] || h=starting
    printf '{"Service":"agent","State":"running","Health":"%s"}\n{"Service":"socket-proxy-agent","State":"running","Health":"healthy"}\n' "$h" ;;
esac
exit 0
STUB
chmod +x "$WK/bin/docker"
CODE="pcj1.eyJ2IjoxLCJzZWNyZXQiOiJ0b3Atc2VjcmV0LXRlc3QtY29kZSJ9"
RC=0; printf '%s\n' "$CODE" | PATH="$WK/bin:$PATH" WK_LOG="$WK/log" WK_STDIN="$WK/stdin" WK_ENGINE="$WK/engine" \
  PORTCULLIS_ROOT="$WK/root" PORTCULLIS_WORKER_BIND_ROOTS="$WK/srv:$WK/mnt" WORKER_JOIN_WAIT=5 \
  "$CLI" worker join --runtime docker >"$WORK/out" 2>"$WORK/err" || RC=$?
expect_eq "worker join (stdin): exit 0, ready" "$RC:$(grep -c 'This worker is ready' "$WORK/out" "$WORK/err" | awk -F: '{ s += $2 } END { print s }')" "0:1"
expect_eq "worker join: ready only once its containers are healthy (it waited for the agent's check)" \
  "$(cat "$WORK/out" "$WORK/err" | grep -c "waiting for the containers' health checks")" 1
expect_eq "worker join: the agent's join got the code on stdin" "$(cat "$WK/stdin")" "$CODE"
expect_eq "worker join: the code is on no argv and in no output" \
  "$(cat "$WK/log" "$WORK/out" "$WORK/err" | grep -c 'eyJ2IjoxLCJzZWNyZXQi' || true)" 0
expect_eq "worker join: .env (role, runtime, data, install, roots, engine root, port start), 0600" \
  "$(grep -cxE "PORTCULLIS_ROLE=worker|CONTAINER_RUNTIME=docker|PORTCULLIS_WORKER_DATA=$WK/root/worker-data|PORTCULLIS_WORKER_INSTALL=$WK/root|PORTCULLIS_WORKER_BIND_ROOTS=$WK/srv:$WK/mnt|PORTCULLIS_WORKER_ENGINE_ROOT=$WK/engine|AGENT_UNPRIVILEGED_PORT_START=[0-9]+" "$WK/root/.env"):$(file_mode "$WK/root/.env")" "7:600"
expect_eq "worker join: no AGENT_SELF_IMAGE_ID / AGENT_CONTAINER_ID written" "$(grep -c 'AGENT_SELF_IMAGE_ID\|AGENT_CONTAINER_ID' "$WK/root/.env" || true)" 0
expect_eq "worker join: worker-data 0751 (traversable for the apps), chowned to 10008:10001" \
  "$(file_mode "$WK/root/worker-data"):$(grep -c "src=$WK/root/worker-data,dst=/t/0 .* chown 10008:10001 /t/0" "$WK/log")" "751:1"
expect_eq "worker join: the folder roots bound read-only at their paths (generated)" \
  "$(grep -c "{type: bind, source: $WK/srv, target: $WK/srv, read_only: true}\|{type: bind, source: $WK/mnt, target: $WK/mnt, read_only: true}" "$WK/root/docker-compose.worker.roots.yml")" 2
expect_eq "worker join: compose on the worker files only (never docker-compose.yml)" \
  "$(grep '^COMPOSE_FILE=' "$WK/log" | sort -u)" "COMPOSE_FILE=$ROOT_DIR_SOCK/docker-compose.worker.yml:$WK/root/docker-compose.worker.roots.yml"
expect_eq "worker join: the agent's join runs before up" "$(grep -oE '^compose .* (run --rm|up -d)' "$WK/log" | grep -oE '(run --rm|up -d)$' | tr '\n' ' ')" "run --rm up -d "
# U3: off means off: join and upgrade never make worker-data/hostcare (only
# ./portcullis host enable does; the agent never creates it).
RC=0; PATH="$WK/bin:$PATH" WK_LOG="$WK/log-up" WK_ENGINE="$WK/engine" PORTCULLIS_ROOT="$WK/root" \
  "$CLI" worker upgrade >/dev/null 2>"$WORK/err" </dev/null || RC=$?
expect_eq "worker_off_has_no_hostcare_dir: after worker join and worker upgrade (exit $RC), no worker-data/hostcare" \
  "$RC:$([ -e "$WK/root/worker-data/hostcare" ] || [ -L "$WK/root/worker-data/hostcare" ] && echo made || echo none)" "0:none"
# R23 (plan 02 → 04): on a worker `./portcullis status` shows the Host block
# and `host` in --json; `worker status` (the post-boot health command,
# whose output hostcare reads under a 64 KiB cap) stays the agent's alone.
# Host care never changes either exit code.
wst() { RC=0; PATH="$WK/bin:$PATH" WK_LOG="$WK/log" WK_ENGINE="$WK/engine" PORTCULLIS_ROOT="$WK/root" "$CLI" "$@" >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?; OUT="$(cat "$WORK/out")"; }
wst status --json
expect_eq "worker_status_host_block: status --json on a worker has host (off), exit 0" \
  "$RC:$(printf '%s' "$OUT" | jq -c '[.agent.state, .host]')" '0:["ready",{"enabled":false,"status":null,"stale":false,"problems":[]}]'
wst status
expect_eq "worker_status_host_block: status on a worker prints the Worker block, then host care's line" \
  "$RC:$(printf '%s\n' "$OUT" | grep -c '^Worker'):$(printf '%s\n' "$OUT" | grep -c 'host care is off (./portcullis host enable)')" "0:1:1"
wst worker status --json
expect_eq "worker_status_host_block: worker status --json has no host key (the health command's output)" \
  "$RC:$(printf '%s' "$OUT" | jq -c 'has("host")')" "0:false"
wst worker status
expect_eq "worker_status_host_block: worker status prints no Host line" "$RC:$(printf '%s\n' "$OUT" | grep -c 'host care' || true)" "0:0"
RC=0; printf '%s\n' "$CODE" | PATH="$WK/bin:$PATH" WK_LOG="$WK/log2" WK_STDIN="$WK/stdin2" WK_ENGINE="$WK/engine" \
  PORTCULLIS_ROOT="$WK/root" WORKER_JOIN_WAIT=5 sh -c 'mkdir -p "$PORTCULLIS_ROOT/worker-data/identity" && : > "$PORTCULLIS_ROOT/worker-data/identity/pins.json" && "$0" worker join' "$CLI" >/dev/null 2>"$WORK/err" || RC=$?
expect_eq "worker join over an existing identity, no --force → exit 1, the agent not asked" \
  "$RC:$(grep -c 'already has an identity' "$WORK/err"):$([ -s "$WK/stdin2" ] && echo asked || echo no)" "1:1:no"
WK2="$WORK/wk-noroot"; mkdir -p "$WK2"
RC=0; printf '%s\n' "$CODE" | PATH="$WK/bin:$PATH" WK_LOG="$WK/log3" WK_STDIN="$WK/stdin3" WK_ENGINE="$WK/engine" \
  PORTCULLIS_ROOT="$WK2" PORTCULLIS_WORKER_BIND_ROOTS="$WK/nope" "$CLI" worker join --runtime docker >/dev/null 2>"$WORK/err" || RC=$?
expect_eq "worker join: a missing folder root → refused before the agent" \
  "$RC:$(grep -c "the folder root $WK/nope doesn't exist" "$WORK/err"):$([ -s "$WK/stdin3" ] && echo asked || echo no)" "1:1:no"
RC=0; printf '%s\n' "$CODE" | PATH="$WK/bin:$PATH" WK_LOG="$WK/log4" WK_STDIN="$WK/stdin4" WK_ENGINE="$WK/engine" \
  PORTCULLIS_ROOT="$WK/srv/inst" PORTCULLIS_WORKER_BIND_ROOTS="$WK/srv" sh -c 'mkdir -p "$PORTCULLIS_ROOT" && "$0" worker join --runtime docker' "$CLI" >/dev/null 2>"$WORK/err" || RC=$?
expect_eq "worker join: an install inside a folder root → refused" "$RC:$(grep -c 'is inside the folder root' "$WORK/err")" "1:1"
for bad in "nope" "pcj1.a b" ""; do
  RC=0; printf '%s' "$bad" | PATH="$WK/bin:$PATH" WK_LOG="$WK/log5" WK_STDIN="$WK/stdin5" PORTCULLIS_ROOT="$WORK/wk-bad" "$CLI" worker join --runtime docker >/dev/null 2>"$WORK/err" || RC=$?
  expect_eq "worker join: stdin '$bad' → refused, nothing written" "$RC:$([ -e "$WORK/wk-bad/.env" ] && echo env || echo none)" "1:none"
done

# test_worker_break_glass: stop / start / leave find the app instances
# through the engine's compose project labels (portcullis-<id>, never the
# agent's own portcullis-worker), not worker-data/projects (0700, the
# agent's uid); leave never reports success with app containers left.
WK="$WORK/wk-bg"; mkdir -p "$WK/bin" "$WK/root/worker-data/projects"
printf 'PORTCULLIS_ROLE=worker\nCONTAINER_RUNTIME=docker\nPORTCULLIS_WORKER_DATA=%s/root/worker-data\n' "$WK" > "$WK/root/.env"
cat > "$WK/bin/docker" <<'STUB'
#!/usr/bin/env bash
[ "$1 $3" = "version {{json .Server.Components}}" ] && { echo '[{"Name":"Engine","Version":"29.0.0"}]'; exit 0; }
printf '%s\n' "$*" >> "$WK_LOG"
case "$*" in
  'ps -a --format {{.Label "com.docker.compose.project"}}') cat "$WK_PROJECTS" ;;
  "compose -p portcullis-"*" down")
    p="${3}"; [ -n "${WK_STUCK:-}" ] || { grep -vx "$p" "$WK_PROJECTS" > "$WK_PROJECTS.n" || true; mv "$WK_PROJECTS.n" "$WK_PROJECTS"; } ;;
  *" exec -T agent portcullis-agent "*) exit 1 ;;  # the agent doesn't answer
esac
exit 0
STUB
chmod +x "$WK/bin/docker"
printf '%s\n' portcullis-worker portcullis-se1 portcullis-se1 "" portcullis-Bad_1 other-app portcullis-gitea > "$WK/projects"
chmod 000 "$WK/root/worker-data/projects"
bg() { RC=0; PATH="$WK/bin:$PATH" WK_LOG="$WK/log" WK_PROJECTS="$WK/projects" PORTCULLIS_ROOT="$WK/root" "$CLI" "$@" >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?; }
: > "$WK/log"; bg worker stop se1
expect_eq "worker stop se1 (worker-data/projects unreadable): compose -p portcullis-se1 stop" \
  "$RC:$(grep -cx 'compose -p portcullis-se1 stop' "$WK/log")" "0:1"
bg worker start gitea
expect_eq "worker start gitea: compose -p portcullis-gitea start" "$RC:$(grep -cx 'compose -p portcullis-gitea start' "$WK/log")" "0:1"
: > "$WK/log"
for id in worker other-app nope; do
  bg worker stop "$id"
  expect_eq "worker stop $id (not an app instance on this engine) → exit 1, no compose call" \
    "$RC:$(grep -c "no app instance $id on this worker" "$WORK/err"):$(grep -c '^compose' "$WK/log" || true)" "1:1:0"
done
chmod 755 "$WK/root/worker-data/projects"; rmdir "$WK/root/worker-data/projects"
: > "$WK/log"; WK_STUCK=1 bg worker leave --yes
expect_eq "worker leave with an app that won't go down → exit 1, the agent kept, worker-data kept" \
  "$RC:$(grep -c 'app containers are still here (portcullis-gitea portcullis-se1)' "$WORK/err"):$(grep -c 'down -v' "$WK/log" || true):$([ -d "$WK/root/worker-data" ] && echo kept)" "1:1:0:kept"
expect_eq "worker leave never says it left while apps run" "$(grep -c 'This host left' "$WORK/out" "$WORK/err" | awk -F: '{ s += $2 } END { print s }')" 0
: > "$WK/log"; bg worker leave --yes
expect_eq "worker leave (agent unreachable): every listed app down, then the agent, then worker-data removed" \
  "$RC:$(grep -cxE 'compose -p portcullis-(se1|gitea) down' "$WK/log"):$(grep -c 'down -v' "$WK/log"):$([ -d "$WK/root/worker-data" ] && echo kept || echo gone):$(grep -c 'This host left' "$WORK/out" "$WORK/err" | awk -F: '{ s += $2 } END { print s }')" "0:2:1:gone:1"

# Ruling P30: --privileged only in the CI's docker:dind worker and the
# stack's own network namespace (stack-netns.sh, the same dind) (and the
# local runner containers, e2e-k3s-local, run-job and the builder's runner-loop), each on its line marked
# "# reviewed exception"; never privileged: true in a compose file. HA
# (plan Task 24): SNR's agent template (its privileged line marked
# reviewed exception; portcullis-fencing-pods admits only that pod) and its
# vendored, sha256-pinned upstream copy (unedited) are the two others.
expect_eq "--privileged only in .github/ci/e2e-servers-worker.sh (and the local runner containers), next to # reviewed exception; no privileged: true anywhere" \
  "$(git -C "$ROOT_DIR_SOCK" grep -n -e '--privileged' -e 'privileged: *true' -- . ':!tests/test_cli.sh' ':!*.md' | grep -vE '^\.github/ci/(e2e-servers-worker|stack-netns|e2e-k3s-local|local/run-job|local/runner/runner-loop)\.sh:[0-9]+:.*--privileged.*# reviewed exception$' \
     | grep -vE '^kube/ha/fencing/agent-daemonset\.yaml\.tmpl:[0-9]+: +privileged: true  # reviewed exception: SNR resets the node; portcullis-fencing-pods pins this pod$' \
     | grep -vE '^kube/ha/fencing/upstream/self-node-remediation-deamonset\.yaml\.tmpl:[0-9]+: +privileged: true$' || true)" ""
expect_eq "the dind worker's privileged run is there (the exception the lint above allows)" \
  "$(grep -c -- '--privileged.*# reviewed exception$' "$ROOT_DIR_SOCK/.github/ci/e2e-servers-worker.sh")" 1
expect_eq "the stack netns' dind (stack-netns.sh, the same exception) has one privileged line" \
  "$(grep -c -- '--privileged' "$ROOT_DIR_SOCK/.github/ci/stack-netns.sh"):$(grep -c -- '--privileged.*# reviewed exception$' "$ROOT_DIR_SOCK/.github/ci/stack-netns.sh")" 1:1
expect_eq "worker join: an install under /root (the agent can't traverse it) → refused" \
  "$( (source "$HERE/../scripts/lib/common.sh"; source "$HERE/../scripts/lib/worker.sh"; PORTCULLIS_ROOT=/root/portcullis; worker_check_roots) 2>&1 | grep -c "is under /root")" 1
ln -s /root "$WORK/to-root"
expect_eq "worker join: an install under /root through a symlink → refused" \
  "$( (source "$HERE/../scripts/lib/common.sh"; source "$HERE/../scripts/lib/worker.sh"; PORTCULLIS_ROOT="$WORK/to-root/portcullis"; worker_check_roots) 2>&1 | grep -c "is under /root")" 1
# test_worker_roots_overlap (L9): a folder root containing the engine
# socket (resolved: /var/run is usually a link), the engine's data root or
# worker-data is refused before anything is written.
WK="$WORK/wk-ov"; mkdir -p "$WK/run" "$WK/vlib/docker" "$WK/inst" "$WK/srv" "$WK/varrun-target"
ln -s "$WK/run" "$WK/varrun"
python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$WK/run/docker.sock"
ov() { ( source "$HERE/../scripts/lib/common.sh"; source "$HERE/../scripts/lib/worker.sh"
         _worker_engine_root() { printf '%s' "$WK/vlib/docker"; }
         PORTCULLIS_ROOT="$WK/inst" PORTCULLIS_ENGINE_SOCKET="$WK/varrun/docker.sock" PORTCULLIS_WORKER_BIND_ROOTS="$1" worker_check_roots ) 2>&1; }
expect_eq "a folder root holding the engine socket (given through a symlinked dir) → refused" \
  "$(ov "$WK/run" | grep -c "the folder root $WK/run contains the engine socket")" 1
expect_eq "a folder root holding the engine's data root → refused" "$(ov "$WK/vlib" | grep -c "contains the engine data root")" 1
mkdir -p "$WK/inst/worker-data"
expect_eq "a folder root that is the install's parent → refused (install inside)" "$(ov "$WK" | grep -c "is inside the folder root $WK")" 1
expect_eq "a folder root next to them all → accepted" "$(ov "$WK/srv"; echo "rc=$?")" "rc=0"
# test_socket_literal_count: twice in docker-compose.yml, once in the worker file.
expect_eq "the engine-socket mount appears exactly once in docker-compose.worker.yml" \
  "$(grep -cF -- '- ${PORTCULLIS_ENGINE_SOCKET:-/var/run/docker.sock}:/var/run/docker.sock:ro' "$ROOT_DIR_SOCK/docker-compose.worker.yml")" 1
# test_worker_compose_hardening: the baseline over the worker file (with
# its overlays), the socket on the proxy alone, the agent's shape.
WENV=(PORTCULLIS_WORKER_DATA=/home/op/portcullis/worker-data PORTCULLIS_WORKER_INSTALL=/home/op/portcullis
      PORTCULLIS_WORKER_ENGINE_ROOT=/var/lib/docker AGENT_UNPRIVILEGED_PORT_START=1024 CONTAINER_RUNTIME=docker)
for files in "-f docker-compose.worker.yml" "-f docker-compose.worker.yml -f docker-compose.worker.podman.yml -f docker-compose.worker.podman-selinux.yml"; do
  # shellcheck disable=SC2086
  WCFG="$(cd "$ROOT_DIR_SOCK" && env -u COMPOSE_FILE "${WENV[@]}" PATH="${PATH#"$WORK/bin:"}" docker compose $files config --format json 2>&1)"
  expect_eq "worker compose ($files): the hardening baseline, the socket on the proxy alone (ro), the agent's shape" \
    "$(printf '%s' "$WCFG" | jq -r '
      .name == "portcullis-worker"
      and ([.services | keys[]] == ["agent", "socket-proxy-agent"])
      and ([.services[] | select((.security_opt // [] | index("no-new-privileges:true") | not) or ((.cap_drop // []) != ["ALL"]) or .mem_limit == null or .pids_limit == null or (.read_only != true))] == [])
      and ([.services | to_entries[] | select([.value.volumes[]? | .source] | index("/var/run/docker.sock")) | .key] == ["socket-proxy-agent"])
      and ([.services["socket-proxy-agent"].volumes[] | select(.source == "/var/run/docker.sock") | "\(.target):\(.read_only)"] == ["/var/run/docker.sock:true"])
      and .services.agent.user == "10008:10008" and .services.agent.group_add == ["10001"] and (.services.agent.cap_add // []) == []
      and (.services.agent.privileged // false) == false and (.services.agent.ports // []) == []
      and .services.agent.environment.AGENT_ENGINE == "tcp://socket-proxy-agent:2375"
      and .services.agent.environment.AGENT_DATA == "/home/op/portcullis/worker-data"
      and (.services.agent.environment | has("AGENT_SELF_IMAGE_ID") | not)
      and ([.services.agent.volumes[] | "\(.target):\(.read_only // false)"] | sort
           == ["/home/op/portcullis/worker-data:false", "/home/op/portcullis:true", "/var/lib/docker:true"])
      and ([.services.agent.volumes[] | select(.target == "/var/lib/docker") | .source] == ["/var/lib/docker"])
      and ([.services.agent.networks | keys[]] == ["socket-proxy-agent", "worker-egress"])
      and .networks["socket-proxy-agent"].internal == true
      and ([.services | to_entries[] | select(.value.networks | has("socket-proxy-agent")) | .key] | sort == ["agent", "socket-proxy-agent"])' 2>&1)" true
done
expect_eq "worker Podman overlay: restart always on both, the socket proxy's start_interval reset, nothing else" \
  "$(grep -vE "^[[:space:]]*(#|\$)|^services:\$|^  (agent|socket-proxy-agent):\$|^    restart: always\$|$HC_RESET" "$ROOT_DIR_SOCK/docker-compose.worker.podman.yml"):$(grep -c '^    restart: always$' "$ROOT_DIR_SOCK/docker-compose.worker.podman.yml"):$(grep -c '^      start_interval: !reset null$' "$ROOT_DIR_SOCK/docker-compose.worker.podman.yml")" ":2:1"
expect_eq "worker SELinux overlay: label=disable on exactly the agent and its socket proxy, and nothing else in their security_opt" \
  "$(yq -o=json '.services' "$ROOT_DIR_SOCK/docker-compose.worker.podman-selinux.yml" | jq -c '. as $s | ([$s | to_entries[] | select((.value.security_opt // []) | index("label=disable")) | .key] | sort) as $l
      | {label_disable: $l, other: [$s | to_entries[] | .value.security_opt // [] | .[] | select(. != "label=disable")]}')" \
  '{"label_disable":["agent","socket-proxy-agent"],"other":[]}'
expect_eq "no other compose file gives a worker service label=disable" \
  "$(grep -l 'label=disable' "$ROOT_DIR_SOCK"/docker-compose.worker*.yml | sed 's|.*/||')" "docker-compose.worker.podman-selinux.yml"
expect_eq "worker SELinux overlay: labels only worker-data (Z), never the checkout, the engine root or a folder root" \
  "$(grep -c 'selinux: [zZ]' "$ROOT_DIR_SOCK/docker-compose.worker.podman-selinux.yml"):$(grep -c 'source: ./worker-data,.*selinux: Z' "$ROOT_DIR_SOCK/docker-compose.worker.podman-selinux.yml")" "1:1"
expect_eq "the worker files: healthchecks lint" \
  "$(cd "$ROOT_DIR_SOCK" && env "${WENV[@]}" PATH="${PATH#"$WORK/bin:"}" "$HERE/lint_healthchecks.sh" "$WORK/hl-root/.env" "docker-compose.worker.yml -f docker-compose.worker.podman.yml -f docker-compose.worker.podman-selinux.yml" 2>&1; echo "rc=$?")" "rc=0"
expect_eq "the worker files: every image fully qualified and pinned (the agent's edge default aside)" \
  "$(grep -E '^\s+image:' "$ROOT_DIR_SOCK/docker-compose.worker.yml" | grep -vE 'image: \$\{AGENT_IMAGE:-ghcr\.io/porelli/portcullis-agent:edge\}$|image: ghcr\.io/[^ ]+:[^ @]+@sha256:[0-9a-f]{64}$' || true)" ""
expect_eq "the agent's socket proxy = socket-proxy-hub's image, environment and limits" \
  "$(diff <(yq -o=json '.services["socket-proxy-hub"] | {image, environment, mem_limit, pids_limit, cap_add, read_only, tmpfs, healthcheck}' "$ROOT_DIR_SOCK/docker-compose.yml") \
          <(yq -o=json '.services["socket-proxy-agent"] | {image, environment, mem_limit, pids_limit, cap_add, read_only, tmpfs, healthcheck}' "$ROOT_DIR_SOCK/docker-compose.worker.yml") && echo same)" same

# ── host care on Kubernetes: the install host (contract §20.3, §21.15;
# plan 05 Task 6) ──
# The he() checkout with CONTAINER_RUNTIME=kubernetes, plus: a fake kubectl
# (the Hub's `hub hostcare …` in its pod: kubectl exec -i), a fake nodeagent
# at KUBE_NODEAGENT_BIN with its state.json, and k3s's unit for `systemctl
# cat k3s.service` (HK_K3S=yes). The fakes log to $HE/log: "hub hostcare …"
# and "nodeagent … (hostcare binary present|absent)".
cat > "$HE/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
a="$*"
case "$a" in
  *" get lease "*) echo "kubectl get: $a" >> "$HE_LOG"; [ -n "${HK_LEASE:-}" ] || exit 1; echo "$HK_LEASE"; exit 0 ;;
  *" get pod "*) echo "kubectl get: $a" >> "$HE_LOG"; [ -n "${HK_LEASE:-}" ] || exit 1; echo "pod/$HK_LEASE"; exit 0 ;;
  "--context pc -n portcullis exec -i deploy/hub -c hub -- hub hostcare "*) ;;
  "--context pc -n portcullis exec -i pod/${HK_LEASE:-none} -c hub -- hub hostcare "*) ;;
  *) echo "kubectl unexpected: $a" >> "$HE_LOG"; exit 99 ;;
esac
hc="${a#* -- hub hostcare }"
echo "hub hostcare $hc" >> "$HE_LOG"
case "$hc" in
  settings)
    cat > "$HE_SYS/hub-settings"
    [ "${HK_SETTINGS_RC:-0}" = 0 ] || {
      echo "host-care settings seq is exhausted: see the reset path" >&2
      echo "command terminated with exit code $HK_SETTINGS_RC" >&2; exit "$HK_SETTINGS_RC"; }
    echo '{"seq":7}' ;;
  "node "*" off --actor "*)
    [ -z "${HK_HANG:-}" ] || exec sleep 30   # an API server that never answers (R44)
    [ "${HK_NODE_RC:-0}" = 0 ] || { echo "nodeadm can't be reached (node off)" >&2; exit "$HK_NODE_RC"; } ;;
  "cluster off --actor "*)
    [ -z "${HK_HANG:-}" ] || exec sleep 30
    [ "${HK_CLUSTER_RC:-0}" = 0 ] || { echo "nodeadm can't be reached (cluster off)" >&2; exit "$HK_CLUSTER_RC"; } ;;
  "status --json")
    n=$(( $(cat "$HE_SYS/hub-status-n" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$HE_SYS/hub-status-n"
    f="$HE_SYS/hub-status.$n"; [ -f "$f" ] || f="$HE_SYS/hub-status"
    [ "${HK_STATUS_RC:-0}" = 0 ] || { echo "nodeadm can't be reached (status)" >&2; exit "$HK_STATUS_RC"; }
    cat "$f" ;;
  *) exit 2 ;;
esac
STUB
cat > "$HE/nodeagent" <<'STUB'
#!/usr/bin/env bash
echo "nodeagent $* (hostcare binary $([ -e "$HE_SYS/usr/local/lib/portcullis/hostcare" ] && echo present || echo absent))" >> "$HE_LOG"
etc="$HE_SYS/etc/portcullis-hostcare"
case "$*" in
  "hostcare state")
    [ "${HK_STATE_RC:-0}" = 0 ] || { echo "nodeagent hostcare state: no state.json" >&2; exit 1; }
    # HK_STATE_AFTER: the state once an enable ran (M1's re-read).
    if [ -n "${HK_STATE_AFTER:-}" ] && [ -e "$HE_SYS/na-config" ]; then echo "$HK_STATE_AFTER"; else echo "${HK_STATE:-off}"; fi ;;
  "hostcare enable --config-stdin")
    cat > "$HE_SYS/na-config"
    case "${HK_WRITE:-same}" in
      same) mkdir -p "$etc"; cp "$HE_SYS/na-config" "$etc/config.json" ;;
      other) mkdir -p "$etc"; echo '{"v":1,"other":"enable"}' > "$etc/config.json" ;;
    esac
    [ "${HK_ENABLE_RC:-0}" = 0 ] || { [ -z "${HK_ENABLE_OUT:-}" ] || echo "$HK_ENABLE_OUT"; echo "${HK_ENABLE_ERR:-hostcare is busy (another run holds its lock); try again}" >&2; exit "$HK_ENABLE_RC"; }
    : > "$HE_SYS/usr/local/lib/portcullis/hostcare"
    echo "host care is on" ;;
  "hostcare disable")
    [ "${HK_DISABLE_RC:-0}" = 0 ] || { echo "${HK_DISABLE_ERR:-nodeagent: hostcare disable failed (exit $HK_DISABLE_RC)}" >&2; exit "$HK_DISABLE_RC"; }
    /bin/rm -f "$etc/config.json" "$HE_SYS/usr/local/lib/portcullis/hostcare"; /bin/rmdir "$etc" 2>/dev/null || true
    echo "host care is off" ;;
  *) exit 2 ;;
esac
STUB
chmod +x "$HE/bin/kubectl" "$HE/nodeagent"
HK_NA="$HE/sys/usr/local/lib/portcullis/nodeagent"
HK_PRE='runtime_check() { :; }
  KUBE_NODEAGENT_BIN="$HE_SYS/usr/local/lib/portcullis/nodeagent" KUBE_NODEAGENT_STATE="$HE_SYS/var/lib/portcullis/nodeagent"; '
# hk_reset — a fresh Kubernetes checkout, this host the node n1 (adopted),
# host care off, the cluster holding no settings yet.
hk_reset() {
  he_reset kubernetes
  printf 'PORTCULLIS_KUBE_CONTEXT=pc\n' >> "$HE/root/.env"
  mkdir -p "$HE/sys/usr/local/lib/portcullis" "$HE/sys/var/lib/portcullis/nodeagent"
  cp "$HE/nodeagent" "$HK_NA"
  echo '{"v":1,"id":"n1","mesh_ip":"10.215.0.1","role":"server","site":"","class":"","endpoint":"","servers":[],"adopted":true}' \
    > "$HE/sys/var/lib/portcullis/nodeagent/state.json"
  echo '{"nodes":[{"node":"n1","enabled":false,"status":null,"last_off":null}],"settings":null}' > "$HE/sys/hub-status"
}
# hk_on — host care on on this node: nodeagent wrote config.json, installed the binary.
hk_on() {
  hk_reset
  mkdir -p "$HE_ETC"
  echo '{"v":1,"carrier":"kubernetes","server":"n1"}' > "$HE_ETC/config.json"
  cp "$HE/hostcare" "$HE_INSTALLED"
}
# hk_steps — the log as steps: the fakes' calls, and every write the CLI
# itself makes (install / rm / rmdir, as root or not) under
# /etc/portcullis-hostcare or /usr/local/lib/portcullis.
hk_steps() {
  awk '
    /^nodeagent hostcare state / { print "na-state"; next }
    /^nodeagent hostcare enable --config-stdin / { print "na-enable"; next }
    /^nodeagent hostcare disable / { print "na-disable"; next }
    /^hub hostcare settings$/ { print "hub-settings"; next }
    /^hub hostcare node [a-z0-9-]+ off --actor cli:pc$/ { print "hub-node-off:" $4; next }
    /^hub hostcare cluster off --actor cli:pc$/ { print "hub-cluster-off"; next }
    /^hub hostcare status --json$/ { print "hub-status"; next }
    /^hub hostcare / { print "hub-other: " $0; next }
    /^(sudo -n )?(install|rm|rmdir|cp|mv|tee) .*(portcullis-hostcare|lib\/portcullis)/ { print "cli-write: " $0; next }
    /^kubectl unexpected/ { print $0 }' "$HE/log" | paste -sd' ' -
}
hk_mtime() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1"; }
HK_ON_NODE="host care is turned on on the node itself: ./portcullis host enable on the install host, sudo /usr/local/lib/portcullis/nodeagent hostcare enable on another node, or the join command's --hostcare"

hk_reset
HK_K3S=yes he "$HK_PRE"'cmd_host enable --mode A --window daily@04:30 --grace 7 --all-updates'
expect_eq "host_enable_kube_install_host: exit 0" "$RC" 0
expect_eq "host_enable_kube_install_host: the state, the cluster's settings read (none: defaults + options), the settings to the Hub, then nodeagent's enable with the config; no cluster on" \
  "$(hk_steps)" "na-state hub-status hub-settings na-enable"
expect_eq "host_enable_kube_install_host: nodeagent runs as root (sudo -n), each time" \
  "$(grep -c "^sudo -n $HK_NA hostcare state$" "$HE/log"):$(grep -c "^sudo -n $HK_NA hostcare enable --config-stdin$" "$HE/log")" "1:1"
expect_eq "host_enable_kube_install_host: the settings document on the Hub's stdin (cli actor)" \
  "$(jq -c '{v, mode, window, grace_days, updates, actor}' "$HE/sys/hub-settings")" \
  '{"v":1,"mode":"A","window":{"days":["mon","tue","wed","thu","fri","sat","sun"],"start":"04:30","minutes":120},"grace_days":7,"updates":"all","actor":"cli:pc"}'
HK_C="$(cd -P "$HE/root" && pwd)"
expect_eq "host_enable_kube_install_host: the install host's config.json on nodeagent's stdin (§21.2: kubernetes, this node, holds_core, writer 0, the operator)" \
  "$(jq -cS . "$HE/sys/na-config")" \
  "$(jq -cnS --arg c "$HK_C" '{v: 1, carrier: "kubernetes", server: "n1", holds_core: true,
      in_dir: "/var/lib/portcullis/nodeagent/hostcare", out_dir: "/var/lib/portcullis/nodeagent/hostcare",
      textfile_dir: null, writer_uid: 0,
      operator: {user: "pc", uid: 1000, gid: 1000, home: "/home/pc", runtime_dir: null},
      checkout: $c, lock_file: ($c + "/.portcullis.lock"), runtime: "kubernetes"}')"
expect_eq "host_enable_kube_install_host: the CLI itself writes nothing under /etc/portcullis-hostcare (nodeagent wrote it)" \
  "$(grep -v '^nodeagent ' "$HE/log" | grep -c 'portcullis-hostcare' || true):$(cmp -s "$HE_ETC/config.json" "$HE/sys/na-config" && echo nodeagents)" "0:nodeagents"
expect_eq "host_enable_kube_install_host: other nodes are turned on on themselves" \
  "$(printf '%s\n' "$OUT$ERR" | grep -c 'sudo /usr/local/lib/portcullis/nodeagent hostcare enable')" 1
expect_eq "host_enable_kube_no_binary_before_enable: nodeagent's enable installs hostcare (absent before it), the CLI never writes it" \
  "$(grep -c '^nodeagent hostcare enable --config-stdin (hostcare binary absent)$' "$HE/log"):$(grep -v '^nodeagent ' "$HE/log" | grep -c "$HE_INSTALLED" || true):$([ -e "$HE_INSTALLED" ] && echo installed)" "1:0:installed"

hk_reset
mkdir -p "$HE_ETC"; echo '{"v":1,"carrier":"kubernetes","server":"n1","kept":true}' > "$HE_ETC/config.json"
touch -t 202001010000 "$HE_ETC/config.json"
HK_BEFORE="$(cat "$HE_ETC/config.json"):$(hk_mtime "$HE_ETC/config.json")"
HK_K3S=yes HK_STATE=on he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_already_on_touches_nothing: exit 0, already on, only the state read, nothing sent" \
  "$RC:$(printf '%s' "$OUT$ERR" | grep -c 'host care is already on'):$(hk_steps):$([ -e "$HE/sys/hub-settings" ] && echo sent || echo none)" "0:1:na-state:none"
expect_eq "host_enable_kube_already_on_touches_nothing: config.json's bytes and mtime unchanged" \
  "$(cat "$HE_ETC/config.json"):$(hk_mtime "$HE_ETC/config.json")" "$HK_BEFORE"

hk_reset
HK_K3S=yes HK_STATE=incomplete he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_incomplete_refuses: exit 1 with nodeagent's text, nothing sent or written" \
  "$RC:$(printf '%s' "$ERR" | grep -c "an earlier enable or disable didn't finish; run sudo /usr/local/lib/portcullis/nodeagent hostcare disable"):$(hk_steps):$([ -e "$HE/sys/hub-settings" ] && echo sent || echo none):$([ -e "$HE_ETC" ] && echo etc || echo none)" \
  "1:1:na-state:none:none"

HK_BG="the host-care run continues in the background; check with sudo /usr/local/lib/portcullis/nodeagent hostcare state"
HK_CHECK="check with sudo /usr/local/lib/portcullis/nodeagent hostcare state"
HK_ON_BG="host care is on; its enable or first run continues in the background; $HK_CHECK"
HK_RC6_BUSY="nodeagent hostcare enable is busy (exit 6): this command removed nothing; $HK_CHECK"
hk_reset
HK_K3S=yes HK_ENABLE_RC=6 he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_rc6_busy_keeps_config (R65): nodeagent's lock-busy 6 → exit 6, its own line passed through, the busy line (this command removed nothing) without a background claim or 'config.json kept', config.json kept, nothing removed" \
  "$RC:$(printf '%s' "$ERR" | grep -cx 'hostcare is busy (another run holds its lock); try again'):$(printf '%s' "$ERR" | grep -c "ERROR:.*$HK_RC6_BUSY"):$(printf '%s' "$ERR" | grep -c 'continues in the background\|config.json kept' || true):$([ -e "$HE_ETC/config.json" ] && echo kept || echo gone):$(hk_steps):$(grep -c '^sudo -n rm' "$HE/log" || true)" \
  "6:1:1:0:kept:na-state hub-status hub-settings na-enable na-state:0"
hk_reset
HK_K3S=yes HK_ENABLE_RC=6 HK_ENABLE_ERR="$HK_BG" he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_rc6_background_keeps_config (R65): nodeagent's background 6 (state not on) → exit 6, nodeagent's background line once, the busy line, config.json kept" \
  "$RC:$(printf '%s' "$ERR" | grep -cxF -- "$HK_BG"):$(printf '%s' "$ERR" | grep -cF -- "$HK_RC6_BUSY"):$([ -e "$HE_ETC/config.json" ] && echo kept || echo gone):$(grep -c '^sudo -n rm' "$HE/log" || true)" \
  "6:1:1:kept:0"
hk_reset
HK_K3S=yes HK_ENABLE_RC=6 HK_ENABLE_ERR="nodeagent: progress line" HK_ENABLE_OUT="nodeagent: outcome line" he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_rc6_order (R65): nodeagent's stderr (progress) is printed before its stdout (outcome), then the CLI's line" \
  "$RC:$(printf '%s\n' "$ERR" | grep -o 'nodeagent: progress line\|nodeagent: outcome line\|is busy (exit 6)' | tr '\n' '|')" \
  "6:nodeagent: progress line|nodeagent: outcome line|is busy (exit 6)|"
hk_reset
mkdir -m 0700 "$HE/root/tmp" "$HE/root/tmp/hostcare-install"
echo '{}' > "$HE/root/tmp/hostcare-install/config.json"
HK_K3S=yes HK_ENABLE_RC=6 HK_ENABLE_ERR="$HK_BG" HK_STATE_AFTER=on he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_rc6_on (R65): nodeagent's 6 with the node reading on → exit 6, 'host care is on; its enable or first run continues in the background', config.json kept, the print-mode stage cleared, no busy line" \
  "$RC:$(printf '%s' "$ERR" | grep -cF -- "$HK_ON_BG"):$(printf '%s' "$ERR" | grep -c 'is busy (exit 6)' || true):$([ -e "$HE_ETC/config.json" ] && echo kept || echo gone):$([ -e "$HE/root/tmp/hostcare-install" ] && echo staged || echo cleared):$(hk_steps):$(grep -c '^sudo -n rm -f -- ' "$HE/log" || true)" \
  "6:1:0:kept:cleared:na-state hub-status hub-settings na-enable na-state:0"
for hk_u in active activating deactivating reloading maintenance refreshing unreadable; do
  hk_reset
  HK_K3S=yes HK_ENABLE_RC=1 HK_UNIT=$hk_u he "$HK_PRE"'cmd_host enable'
  hk_why="is $hk_u (the host-care run continues in the background)"; [ "$hk_u" != unreadable ] || hk_why="has a state that can't be read (a host-care run may still be going)"
  expect_eq "host_enable_kube_unit_busy_keeps_config (R65, unit $hk_u): a failed enable while nodeagent's hostcare unit may run → exit 6 before any state read, config.json kept" \
    "$RC:$(printf '%s' "$ERR" | grep -cF "nodeagent hostcare enable failed (exit 1) and portcullis-nodeagent-hostcare.service $hk_why: nothing was removed (config.json kept); $HK_CHECK"):$([ -e "$HE_ETC/config.json" ] && echo kept || echo gone):$(grep -c '^sudo -n rm' "$HE/log" || true):$(grep -c '^systemctl show -p ActiveState --value portcullis-nodeagent-hostcare.service$' "$HE/log"):$(hk_steps)" \
    "6:1:kept:0:1:na-state hub-status hub-settings na-enable"
done
hk_reset
HK_K3S=yes HK_ENABLE_RC=1 HK_WRITE=other HK_UNIT=active he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_unit_busy_keeps_config (R65): other bytes with a busy unit → exit 6, that config kept as it is" \
  "$RC:$(jq -c . "$HE_ETC/config.json" 2>&1):$(grep -c '^sudo -n rm' "$HE/log" || true)" '6:{"v":1,"other":"enable"}:0'
hk_reset
HK_K3S=yes HK_ENABLE_RC=1 HK_STATE_AFTER=on HK_UNIT=active he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_unit_busy_keeps_config (R65): a busy unit wins over a state that would read on → exit 6, config kept, no reads-on line" \
  "$RC:$([ -e "$HE_ETC/config.json" ] && echo kept || echo gone):$(printf '%s' "$ERR" | grep -c 'host care reads on although' || true)" "6:kept:0"
hk_reset
HK_K3S=yes HK_ENABLE_RC=1 HK_UNIT=failed he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_unit_failed_is_idle (R65): a failed unit is idle → the byte-equal config dropped, exit 1" \
  "$RC:$([ -e "$HE_ETC/config.json" ] && echo kept || echo gone):$(grep -c "^sudo -n rm -f -- $HE_ETC/config.json$" "$HE/log")" "1:gone:1"
hk_reset
HK_K3S=yes HK_ENABLE_RC=1 he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_nodeagent_fails_removes_config: an idle unit → removed as root (and the empty dir), the settings stay sent" \
  "$RC:$(grep -c "^sudo -n rm -f -- $HE_ETC/config.json$" "$HE/log"):$([ -e "$HE_ETC" ] && echo dir || echo nodir):$([ -e "$HE/sys/hub-settings" ] && echo sent)" "1:1:nodir:sent"
hk_reset
HK_K3S=yes HK_ENABLE_RC=1 HK_WRITE=other he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_nodeagent_busy_removes_config: a config with other bytes (a concurrent enable's) is kept" \
  "$RC:$(jq -c . "$HE_ETC/config.json" 2>&1):$(grep -c '^sudo -n rm ' "$HE/log" || true)" '1:{"v":1,"other":"enable"}:0'
hk_reset
HK_K3S=yes HK_ENABLE_RC=1 HK_ENABLE_ERR="nodeadm can't be reached, nothing was changed" he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_nodeagent_fails_removes_config: exit 1, nodeagent's error, no config.json left (U3)" \
  "$RC:$(printf '%s' "$ERR" | grep -c "nodeadm can't be reached, nothing was changed"):$([ -e "$HE_ETC/config.json" ] && echo kept || echo gone)" "1:1:gone"
hk_reset
HK_K3S=yes HK_SETTINGS_RC=1 he "$HK_PRE"'cmd_host enable'
expect_eq "host enable on Kubernetes: the Hub refusing the settings (R30's text) → exit 1 before nodeagent's enable" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'host-care settings seq is exhausted: see the reset path'):$(printf '%s' "$ERR" | grep -c 'command terminated'):$(hk_steps)" \
  "1:1:0:na-state hub-status hub-settings"

# M1: a failed enable reads the state again; "nothing left" only when off.
hk_reset
HK_K3S=yes HK_ENABLE_RC=1 HK_STATE_AFTER=incomplete he "$HK_PRE"'cmd_host enable'
expect_eq "host enable on Kubernetes: a failed enable leaving the node incomplete → exit 1 pointing to sudo nodeagent hostcare disable, never 'nothing left'" \
  "$RC:$(hk_steps | awk '{print $1, $2, $3, $4, $NF}'):$(printf '%s' "$ERR" | grep -c 'host care reads incomplete: run sudo /usr/local/lib/portcullis/nodeagent hostcare disable'):$(printf '%s' "$ERR" | grep -c 'nothing of host care was left' || true)" \
  "1:na-state hub-status hub-settings na-enable na-state:1:0"
hk_reset
HK_K3S=yes HK_ENABLE_RC=1 he "$HK_PRE"'cmd_host enable'
expect_eq "host enable on Kubernetes: a failed enable whose state reads off → the state read first (R45 M4), then 'nothing of host care was left'" \
  "$RC:$(hk_steps | awk '{print $1, $2, $3, $4, $5}'):$(printf '%s' "$ERR" | grep -c 'nothing of host care was left on this node')" \
  "1:na-state hub-status hub-settings na-enable na-state:1"
# R45 M4: a failed enable whose state reads on keeps config.json, its own text.
hk_reset
HK_K3S=yes HK_ENABLE_RC=1 HK_STATE_AFTER=on he "$HK_PRE"'cmd_host enable'
expect_eq "host enable on Kubernetes: a failed enable whose state reads on → exit 1, config.json kept, the reads-on text with nodeagent's full path" \
  "$RC:$(hk_steps):$([ -e "$HE_ETC/config.json" ] && echo kept || echo gone):$(grep -c '^sudo -n rm ' "$HE/log" || true):$(printf '%s' "$ERR" | grep -cF "host care reads on although enable exited 1; check sudo $HK_NA hostcare state"):$(printf '%s' "$ERR" | grep -c 'nothing of host care was left' || true)" \
  "1:na-state hub-status hub-settings na-enable na-state:kept:0:1:0"
hk_reset
HK_K3S=yes HK_ENABLE_RC=1 HK_STATE_AFTER=incomplete he "$HK_PRE"'cmd_host enable'
expect_eq "host enable on Kubernetes: a failed enable whose state doesn't read on → the byte-equal config dropped as before" \
  "$RC:$([ -e "$HE_ETC/config.json" ] && echo kept || echo gone):$(grep -c "^sudo -n rm -f -- $HE_ETC/config.json$" "$HE/log")" "1:gone:1"

# R45 M5: a successful enable clears print mode's stage.
hk_reset
mkdir -m 0700 "$HE/root/tmp" "$HE/root/tmp/hostcare-install"
echo '{}' > "$HE/root/tmp/hostcare-install/config.json"; echo '{}' > "$HE/root/tmp/hostcare-install/settings.json"
HK_K3S=yes he "$HK_PRE"'cmd_host enable'
expect_eq "host enable on Kubernetes: a successful enable clears tmp/hostcare-install (M5)" \
  "$RC:$([ -e "$HE/root/tmp/hostcare-install" ] && echo staged || echo cleared)" "0:cleared"
hk_reset
mkdir -m 0700 "$HE/root/tmp" "$HE/root/tmp/hostcare-install"
echo x > "$HE/root/tmp/hostcare-install/other"
HK_K3S=yes he "$HK_PRE"'cmd_host enable'
expect_eq "host enable on Kubernetes: a stage holding other files → enabled, a warning, the stage left" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'the old staged install files are still in'):$([ -e "$HE/root/tmp/hostcare-install/other" ] && echo kept)" "0:1:kept"

# R32: the settings are sent only when an option was given or the cluster
# holds none yet; the read is bounded (M3).
HK_SET='{"v":1,"seq":4,"written_at":"2026-12-30T10:00:00Z","mode":"B","window":{"days":["sun"],"start":"03:00","minutes":120},"grace_days":14,"updates":"security","actor":"hub:admin"}'
hk_reset
jq -cn --argjson s "$HK_SET" '{nodes: [], settings: $s}' > "$HE/sys/hub-status"
HK_K3S=yes he "$HK_PRE"'timeout() { if [ "$1" = -k ]; then echo "timeout $1 $2 $3" >> "$HE_LOG"; shift 3; else shift; fi; "$@"; }; cmd_host enable'
expect_eq "host_enable_kube_keeps_cluster_settings: no option and the cluster holds settings → nothing sent, the kept text, the node enabled" \
  "$RC:$(hk_steps):$([ -e "$HE/sys/hub-settings" ] && echo sent || echo none):$(printf '%s' "$OUT$ERR" | grep -cF "the cluster's settings are kept (change them on the Hub; they apply to every node)")" \
  "0:na-state hub-status na-enable:none:1"
expect_eq "host_enable_kube_keeps_cluster_settings: the Hub read runs under timeout -k 5 30 (M3)" \
  "$(grep -c '^timeout -k 5 30$' "$HE/log")" 1
# R43: the options given are laid over the cluster's stored settings; the
# rest keep the stored values (none of them the defaults here).
HK_SET2='{"v":1,"seq":9,"written_at":"2026-12-30T10:00:00Z","mode":"B","window":{"days":["mon","wed"],"start":"05:15","minutes":90},"grace_days":30,"updates":"all","actor":"hub:admin"}'
hk_content() { jq -c '{mode, window, grace_days, updates, actor, seq}' "$HE/sys/hub-settings" 2>&1; }
hk_reset
jq -cn --argjson s "$HK_SET2" '{nodes: [], settings: $s}' > "$HE/sys/hub-status"
HK_K3S=yes he "$HK_PRE"'cmd_host enable --mode A'
expect_eq "host_enable_kube_option_overlays_stored: one option → the cluster's settings read, only the mode changed, the other three kept, placeholder seq 1" \
  "$RC:$(hk_steps):$(hk_content)" \
  '0:na-state hub-status hub-settings na-enable:{"mode":"A","window":{"days":["mon","wed"],"start":"05:15","minutes":90},"grace_days":30,"updates":"all","actor":"cli:pc","seq":1}'
expect_eq "host_enable_kube_option_overlays_stored: the success line names the laid-over settings" \
  "$(printf '%s' "$OUT$ERR" | grep -c 'mode A, window mon,wed@05:15+90, grace 30 days, all updates (the cluster')" 1
hk_reset
jq -cn --argjson s "$HK_SET2" '{nodes: [], settings: $s}' > "$HE/sys/hub-status"
HK_K3S=yes he "$HK_PRE"'cmd_host enable --grace 7 --security-only --window daily@01:00+60'
expect_eq "host_enable_kube_options_overlay_stored: several options → those replaced, the stored mode kept" \
  "$RC:$(hk_steps):$(hk_content)" \
  '0:na-state hub-status hub-settings na-enable:{"mode":"B","window":{"days":["mon","tue","wed","thu","fri","sat","sun"],"start":"01:00","minutes":60},"grace_days":7,"updates":"security","actor":"cli:pc","seq":1}'
hk_reset
HK_K3S=yes he "$HK_PRE"'cmd_host enable --grace 5'
expect_eq "host_enable_kube_option_no_stored: no stored settings → the defaults plus the option" \
  "$RC:$(hk_steps):$(hk_content)" \
  '0:na-state hub-status hub-settings na-enable:{"mode":"C","window":{"days":["sun"],"start":"03:00","minutes":120},"grace_days":5,"updates":"security","actor":"cli:pc","seq":1}'
for hk_case in rc garbage nokey badseq badwindow badgrace; do
  hk_reset
  hk_rc=0
  case "$hk_case" in
    rc) hk_rc=1 ;;
    garbage) echo 'not json' > "$HE/sys/hub-status" ;;
    nokey) echo '{"nodes":[]}' > "$HE/sys/hub-status" ;;
    badseq) jq -cn --argjson s "$HK_SET2" '{nodes: [], settings: ($s | .seq = 0)}' > "$HE/sys/hub-status" ;;
    badwindow) jq -cn --argjson s "$HK_SET2" '{nodes: [], settings: ($s | .window.days = ["mon","mon"])}' > "$HE/sys/hub-status" ;;
    badgrace) jq -cn --argjson s "$HK_SET2" '{nodes: [], settings: ($s | .grace_days = 91)}' > "$HE/sys/hub-status" ;;
  esac
  HK_K3S=yes HK_STATUS_RC="$hk_rc" he "$HK_PRE"'cmd_host enable --mode A'
  expect_eq "host_enable_kube_option_unreadable_sends_nothing ($hk_case): exit 1, nothing sent or enabled" \
    "$RC:$(hk_steps):$([ -e "$HE/sys/hub-settings" ] && echo sent || echo none):$(printf '%s' "$ERR" | grep -cE "can't tell whether the cluster holds host-care settings yet|the cluster's host-care settings \(hub hostcare status\) aren't valid, so the options can't be laid over them. Nothing was sent or changed")" \
    "1:na-state hub-status:none:1"
done
hk_reset
HK_K3S=yes he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_no_settings_sends_defaults: the cluster holds none → the defaults sent (C, security, 14 days)" \
  "$RC:$(hk_steps):$(jq -c '{mode, updates, grace_days, actor}' "$HE/sys/hub-settings" 2>&1)" \
  '0:na-state hub-status hub-settings na-enable:{"mode":"C","updates":"security","grace_days":14,"actor":"cli:pc"}'
for hk_case in rc garbage nokey badseq; do
  hk_reset
  hk_rc=0
  case "$hk_case" in
    rc) hk_rc=1 ;;
    garbage) echo 'not json' > "$HE/sys/hub-status" ;;
    nokey) echo '{"nodes":[]}' > "$HE/sys/hub-status" ;;
    badseq) jq -cn --argjson s "$HK_SET" '{nodes: [], settings: ($s | .seq = 0)}' > "$HE/sys/hub-status" ;;
  esac
  HK_K3S=yes HK_STATUS_RC="$hk_rc" he "$HK_PRE"'cmd_host enable'
  expect_eq "host_enable_kube_settings_unreadable ($hk_case): exit 1, nothing sent or enabled" \
    "$RC:$(hk_steps):$([ -e "$HE/sys/hub-settings" ] && echo sent || echo none):$(printf '%s' "$ERR" | grep -c "can't tell whether the cluster holds host-care settings yet")" \
    "1:na-state hub-status:none:1"
done

# M10: already on with settings options → the Hub hint, nothing sent.
hk_reset
HK_K3S=yes HK_STATE=on he "$HK_PRE"'cmd_host enable --grace 3'
expect_eq "host enable on Kubernetes: already on with an option → exit 0, the change-them-on-the-Hub hint, nothing sent" \
  "$RC:$(hk_steps):$(printf '%s' "$OUT$ERR" | grep -c 'change them on the Hub (they apply to every node)')" "0:na-state:1"

# M7: a failing state read, an unknown state, a node that isn't adopted.
hk_reset
HK_K3S=yes HK_STATE_RC=1 he "$HK_PRE"'cmd_host enable'
expect_eq "host enable on Kubernetes: the state can't be read → exit 1, nothing sent" \
  "$RC:$(hk_steps):$(printf '%s' "$ERR" | grep -c "this node's host-care state can't be read")" "1:na-state:1"
hk_reset
HK_K3S=yes HK_STATE=sideways he "$HK_PRE"'cmd_host enable'
expect_eq "host enable on Kubernetes: an unknown state → exit 1 naming it, nothing sent" \
  "$RC:$(hk_steps):$(printf '%s' "$ERR" | grep -c "answered 'sideways': nothing was changed")" "1:na-state:1"
hk_reset
echo '{"v":1,"id":"n2","adopted":false}' > "$HE/sys/var/lib/portcullis/nodeagent/state.json"
HK_K3S=yes he "$HK_PRE"'cmd_host enable'
expect_eq "host enable on Kubernetes: a node that isn't the adopted first node → exit 1, nothing sent" \
  "$RC:$(hk_steps):$(printf '%s' "$ERR" | grep -c "this node (n2) isn't the cluster's first node")" "1:na-state:1"

hk_reset
HK_K3S=no he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_not_a_node_refuses: exit 1, the text, nothing asked or sent" \
  "$RC:$(printf '%s' "$ERR" | grep -c "host care on Kubernetes runs on the cluster's own nodes: run this on the install host"):$(hk_steps)" "1:1:"

hk_reset
HK_K3S=yes he "$HK_PRE"'cmd_host enable --node n2'
expect_eq "host_enable_node_refused_exit2: exit 2 with the on-node text (U2), nothing asked" \
  "$RC:$(printf '%s' "$ERR" | grep -cF -- "$HK_ON_NODE"):$(hk_steps)" "2:1:"

# host disable on this host: the Hub's off first, then the local disable.
hk_on
HK_K3S=yes he "$HK_PRE"'cmd_host disable'
expect_eq "host_disable_kube_this_host_only: node <self> off, then sudo nodeagent hostcare disable; no cluster off; exit 0" \
  "$RC:$(hk_steps):$(grep -c "^sudo -n $HK_NA hostcare disable$" "$HE/log")" "0:hub-node-off:n1 na-disable:1"
expect_eq "host_disable_kube_this_host_only: nodeagent's disable removed config.json and the binary" \
  "$([ -e "$HE_ETC/config.json" ] && echo cfg || echo nocfg):$([ -e "$HE_INSTALLED" ] && echo bin || echo nobin)" "nocfg:nobin"
hk_on
HK_K3S=yes HK_NODE_RC=1 he "$HK_PRE"'cmd_host disable'
expect_eq "host_disable_kube_this_host_only: a failing Hub off → the local disable still runs, exit 1 at the end naming the Hub error" \
  "$RC:$(hk_steps):$(printf '%s' "$ERR" | grep -c "nodeadm can't be reached (node off)"):$([ -e "$HE_ETC/config.json" ] && echo cfg || echo nocfg)" \
  "1:hub-node-off:n1 na-disable:1:nocfg"
# R44: the Hub's off is bounded; a hanging API server is a warning, the
# local disable still runs, exit 1 at the end.
for hk_case in node cluster; do
  hk_on
  hk_args=""; [ "$hk_case" = node ] || hk_args=" --all-nodes"
  HK_K3S=yes HK_HANG=1 he "$HK_PRE"'HOST_KUBE_OFF_TIMEOUT=1; cmd_host disable'"$hk_args"
  expect_eq "host_disable_kube_off_bounded ($hk_case): the Hub's off times out → a warning, sudo nodeagent hostcare disable still runs, exit 1 naming the timeout" \
    "$RC:$(grep -c "^sudo -n $HK_NA hostcare disable$" "$HE/log"):$([ -e "$HE_ETC/config.json" ] && echo cfg || echo nocfg):$(printf '%s' "$ERR" | grep -c "turning host care off here anyway"):$(printf '%s' "$ERR" | grep -c 'no answer within 1 s')" \
    "1:1:nocfg:1:1"
done
expect_eq "host_disable_kube_off_bounded: the default bound is 60 s" \
  "$(grep -c '^HOST_KUBE_OFF_TIMEOUT=60 ' "$HERE/../scripts/lib/host.sh")" 1
expect_eq "host_disable_kube_off_bounded: _node_hub_ref's two gets carry --request-timeout=10s" \
  "$(grep -c '^kubectl get: .* get \(lease\|pod\) .*--request-timeout=10s' "$HE/log"):$(grep '^kubectl get: ' "$HE/log" | grep -vc -- '--request-timeout=10s' || true)" "1:0"
for rc in 1 6; do
  hk_on
  HK_K3S=yes HK_DISABLE_RC=$rc he "$HK_PRE"'cmd_host disable'
  expect_eq "host_disable_kube_this_host_only: a failing local disable (exit $rc) → exit 1" "$RC:$(hk_steps)" "1:hub-node-off:n1 na-disable"
  hk_on
  HK_K3S=yes HK_DISABLE_RC=$rc HK_NODE_RC=1 he "$HK_PRE"'cmd_host disable'
  expect_eq "host_disable_kube_this_host_only: a failing local disable (exit $rc) → exit 1 also over a failed Hub off, both named" \
    "$RC:$(hk_steps):$(printf '%s' "$ERR" | grep -c "nodeadm can't be reached (node off)")" "1:hub-node-off:n1 na-disable:1"
done
HK_STILL="host care: a host-care run is still going on this node (nodeagent's wait ended, or the run continues in the background; nodeagent's line says which); wait for it to finish (journalctl -u portcullis-nodeagent-hostcare) and run ./portcullis host disable again"
hk_on
HK_K3S=yes HK_DISABLE_RC=6 he "$HK_PRE"'cmd_host disable'
expect_eq "host_disable_kube_wait_expired (R65): nodeagent's 6 (its wait ended) → exit 1 with the still-going line, config.json kept, no generic failure line" \
  "$RC:$(printf '%s' "$ERR" | grep -cF -- "$HK_STILL"):$(printf '%s' "$ERR" | grep -c "this node isn't off yet" || true):$([ -e "$HE_ETC/config.json" ] && echo cfg || echo nocfg)" "1:1:0:cfg"
hk_on
HK_K3S=yes HK_DISABLE_RC=6 HK_DISABLE_ERR="$HK_BG" he "$HK_PRE"'cmd_host disable'
expect_eq "host_disable_kube_background (R65): nodeagent's 6 with its background line → exit 1, nodeagent's line then the still-going line, which claims neither nothing changed nor a wait length" \
  "$RC:$(printf '%s' "$ERR" | grep -cxF -- "$HK_BG"):$(printf '%s' "$ERR" | grep -cF -- "$HK_STILL"):$(printf '%s' "$ERR" | grep -c 'nothing was changed\|(1 h)' || true):$(( $(printf '%s\n' "$ERR" | grep -nxF -- "$HK_BG" | cut -d: -f1) < $(printf '%s\n' "$ERR" | grep -nF -- "$HK_STILL" | cut -d: -f1) ))" "1:1:1:0:1"
hk_on
HK_K3S=yes HK_DISABLE_RC=1 he "$HK_PRE"'cmd_host disable'
expect_eq "host_disable_kube_wait_expired (R65): another failure (exit 1) keeps the generic line, never the still-going one" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'hostcare disable failed (exit 1): this node isn'"'"'t off yet'):$(printf '%s' "$ERR" | grep -c 'still going' || true)" "1:1:0"
hk_on
HK_K3S=yes HK_CLUSTER_RC=1 he "$HK_PRE"'cmd_host disable --all-nodes'
expect_eq "host_disable_kube_this_host_only --all-nodes: a failing cluster off → the local disable still runs, no wait, exit 1" \
  "$RC:$(hk_steps):$(printf '%s' "$ERR" | grep -c "nodeadm can't be reached (cluster off)")" "1:hub-cluster-off na-disable:1"
hk_on
HK_K3S=yes HK_CLUSTER_RC=1 HK_DISABLE_RC=6 he "$HK_PRE"'cmd_host disable --all-nodes'
expect_eq "host_disable_kube_this_host_only --all-nodes: a local disable's wait expired (6) → exit 1, still-going and the failed cluster off both named" \
  "$RC:$(hk_steps):$(printf '%s' "$ERR" | grep -cF -- "$HK_STILL"):$(printf '%s' "$ERR" | grep -c "nodeadm can't be reached (cluster off)")" "1:hub-cluster-off na-disable:1:1"
HK_ALL_OFF="every node has an off order; each nodeagent turns host care off at its next poll (≤ 5 min); check with ./portcullis host status"
hk_on
HK_K3S=yes he "$HK_PRE"'cmd_host disable --all-nodes'
expect_eq "host_disable_kube_this_host_only --all-nodes: cluster off ok → the local disable, no wait, the off-order text (R31)" \
  "$RC:$(hk_steps):$(printf '%s' "$OUT$ERR" | grep -cF -- "$HK_ALL_OFF")" "0:hub-cluster-off na-disable:1"

# M2: disable takes any valid id, adopted or not.
hk_on
echo '{"v":1,"id":"n2","adopted":false}' > "$HE/sys/var/lib/portcullis/nodeagent/state.json"
HK_K3S=yes he "$HK_PRE"'cmd_host disable'
expect_eq "host disable on Kubernetes: a node that isn't adopted still gets its own Hub off (M2)" \
  "$RC:$(hk_steps)" "0:hub-node-off:n2 na-disable"
# M7: no readable state.json → the Hub's off isn't asked, the local disable runs, exit 1.
hk_on
/bin/rm -f "$HE/sys/var/lib/portcullis/nodeagent/state.json"
HK_K3S=yes he "$HK_PRE"'cmd_host disable'
expect_eq "host disable on Kubernetes: no readable state.json → no Hub off, the local disable, exit 1 naming why" \
  "$RC:$(hk_steps):$(printf '%s' "$ERR" | grep -c "the Hub's off wasn't asked: nodeagent's state.json can't be read")" "1:na-disable:1"
# M7: --all-nodes on a host that isn't a node → the cluster off only.
hk_reset
HK_K3S=no he "$HK_PRE"'cmd_host disable --all-nodes'
expect_eq "host disable --all-nodes off the cluster's nodes: the cluster off only, no root, the off-order text, exit 0" \
  "$RC:$(hk_steps):$(grep -c '^sudo ' "$HE/log" || true):$(printf '%s' "$OUT$ERR" | grep -cF -- "$HK_ALL_OFF")" "0:hub-cluster-off:0:1"

for rc in 0 1 6; do
  hk_on
  HK_CFG_BEFORE="$(cat "$HE_ETC/config.json")"
  HK_K3S=yes HK_DISABLE_RC=$rc he "$HK_PRE"'cmd_host disable'
  HK_LEFT="nocfg"; [ ! -e "$HE_ETC/config.json" ] || HK_LEFT="$(cat "$HE_ETC/config.json")"
  HK_WANT="nocfg"; [ "$rc" = 0 ] || HK_WANT="$HK_CFG_BEFORE"
  HK_WRC=0; [ "$rc" = 0 ] || HK_WRC=1
  expect_eq "host_disable_kube_cli_never_touches_config (nodeagent exit $rc): the CLI writes, regenerates and removes nothing; 0, else exit 1" \
    "$RC:$(hk_steps):$HK_LEFT" "$HK_WRC:hub-node-off:n1 na-disable:$HK_WANT"
done

hk_on
HK_K3S=yes HE_SUDO=no he "$HK_PRE"'cmd_host disable'
expect_eq "host disable on Kubernetes without root: nothing changed, the steps printed with who runs each, exit 1" \
  "$RC:$(hk_steps):$(printf '%s\n' "$OUT" | grep -c '^# step'):$(printf '%s\n' "$OUT" | grep -c 'hub hostcare node "$id" off --actor cli:pc$'):$(printf '%s\n' "$OUT" | grep -c "nodeagent' hostcare disable$"):$([ -e "$HE_ETC/config.json" ] && echo cfg)" \
  "1::2:1:1:cfg"
hk_reset
HK_K3S=yes HE_SUDO=no he "$HK_PRE"'cmd_host enable'
expect_eq "host enable on Kubernetes without root: exit 1, only the Hub's settings read (R32), nothing sent" "$RC:$(hk_steps):$(printf '%s' "$ERR" | grep -c 'nothing was changed')" "1:hub-status:1"

hk_on
he "$HK_PRE"'cmd_host disable --node n2'
expect_eq "host_disable_node_sends_off: hub hostcare node n2 off only (nodeagent acts on its next poll), exit 0" \
  "$RC:$(hk_steps):$(grep -c '^sudo ' "$HE/log" || true):$(printf '%s' "$OUT" | grep -c 'next poll')" "0:hub-node-off:n2:0:1"
hk_on
HK_NODE_RC=1 he "$HK_PRE"'cmd_host disable --node n2'
expect_eq "host disable --node: the Hub's refusal → exit 1 with its text" \
  "$RC:$(printf '%s' "$ERR" | grep -c "nodeadm can't be reached (node off)")" "1:1"

hk_on
echo '{"nodes":[{"node":"n1","enabled":true,"status":null,"last_off":null},{"node":"n2","enabled":true,"status":null,"last_off":null}],"settings":null}' > "$HE/sys/hub-status"
HK_K3S=yes he "$HK_PRE"'cmd_host disable --all-nodes'
expect_eq "host_disable_all_nodes_waits_for_nodes (R31: no wait): cluster off, the local disable, no hub hostcare status, the off-order text" \
  "$RC:$(hk_steps):$(printf '%s' "$OUT$ERR" | grep -cF -- "$HK_ALL_OFF")" "0:hub-cluster-off na-disable:1"

# M5 / M6: print mode names the Hub pod the lease names, and enable prints
# the exact root commands with the staged files.
hk_on
HK_K3S=yes HE_SUDO=no HK_LEASE=hub-7c9f he "$HK_PRE"'cmd_host disable --all-nodes'
expect_eq "host disable on Kubernetes without root: the Hub pod from the lease, not deploy/hub (M5)" \
  "$RC:$(printf '%s\n' "$OUT" | grep -c "exec -i 'pod/hub-7c9f' -c hub -- hub hostcare cluster off --actor cli:pc$"):$(printf '%s\n' "$OUT" | grep -c 'deploy/hub' || true)" "1:1:0"
hk_reset
HK_K3S=yes HE_SUDO=no he "$HK_PRE"'cmd_host enable --mode B'
HK_ST="$HE/root/tmp/hostcare-install"
expect_eq "host_enable_kube_print_mode: exit 1, only the Hub read (R43), nothing asked as root or sent, the four commands in order (M6)" \
  "$RC:$(hk_steps):$(printf '%s\n' "$OUT" | grep -v '^#' | sed -e "s|$HE/sys|<sys>|g" -e "s|$HE/root|<root>|g")" \
  "1:hub-status:sudo '<sys>/usr/local/lib/portcullis/nodeagent' hostcare state
kubectl --context 'pc' -n 'portcullis' exec -i 'deploy/hub' -c hub -- hub hostcare settings < '<root>/tmp/hostcare-install/settings.json'
id=\"\$(sudo cat '<sys>/var/lib/portcullis/nodeagent/state.json' | jq -r .id)\"
jq -c --arg id \"\$id\" '.server = \$id' '<root>/tmp/hostcare-install/config.json' | sudo '<sys>/usr/local/lib/portcullis/nodeagent' hostcare enable --config-stdin"
expect_eq "host_enable_kube_print_mode: the staged settings (the option) and config (kubernetes, holds_core)" \
  "$(jq -r .mode "$HK_ST/settings.json" 2>&1):$(jq -c '{carrier, holds_core, runtime}' "$HK_ST/config.json" 2>&1)" \
  'B:{"carrier":"kubernetes","holds_core":true,"runtime":"kubernetes"}'
hk_reset
jq -cn --argjson s "$HK_SET" '{nodes: [], settings: $s}' > "$HE/sys/hub-status"
HK_K3S=yes HE_SUDO=no he "$HK_PRE"'cmd_host enable'
expect_eq "host_enable_kube_print_mode: the cluster holds settings and no option → no settings step, none staged" \
  "$RC:$(hk_steps):$(printf '%s\n' "$OUT" | grep -c 'hub hostcare settings' || true):$([ -e "$HE/root/tmp/hostcare-install/settings.json" ] && echo staged || echo none)" "1:hub-status:0:none"
hk_reset
jq -cn --argjson s "$HK_SET2" '{nodes: [], settings: $s}' > "$HE/sys/hub-status"
HK_K3S=yes HE_SUDO=no he "$HK_PRE"'cmd_host enable --mode A'
expect_eq "host_enable_kube_print_mode: an option over stored settings → the staged settings are the stored ones with the option (R43)" \
  "$RC:$(hk_steps):$(jq -c '{mode, window, grace_days, updates}' "$HE/root/tmp/hostcare-install/settings.json" 2>&1)" \
  '1:hub-status:{"mode":"A","window":{"days":["mon","wed"],"start":"05:15","minutes":90},"grace_days":30,"updates":"all"}'

# M4: status --json's fallback for host is Kubernetes-shaped.
hk_reset
HK_K3S=yes HK_STATUS_RC=1 he "$HK_PRE"'host_status_json 2>/dev/null || host_status_fallback_json'
expect_eq "status --json on Kubernetes: the Hub unreadable → host = {nodes: null, problems: [...]}" \
  "$RC:$(printf '%s' "$OUT" | jq -c '[keys, .nodes, (.problems | length)]' 2>&1)" '0:[["nodes","problems"],null,1]'

hk_on
HK_K3S=yes he "$HK_PRE"'cmd_host reboot --at now'
expect_eq "host_reboot_kube_now_says_window: the CLI request as root, no unit started, the window and nodeadm's 24 h limit named (P3)" \
  "$RC:$(grep -c "^sudo -n $HE_INSTALLED request --kind reboot_now --actor cli:pc$" "$HE/log"):$(grep -c 'systemctl start' "$HE/log" || true):$(printf '%s' "$OUT$ERR" | grep -c "on Kubernetes the reboot waits for this node's host-care window and nodeadm's once-per-24 h limit")" \
  "0:1:0:1"

# host status: the Hub's nodes (§21.15), exactly {"nodes": [{node, enabled, status, last_off}]}.
hk_reset
HK_DOC="$(jq -c --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '.cases[0].doc | .written_at = $now
    | .checks |= map(.severity = "ok" | .text = "fine")
    | .reboot |= (.required = false | .since = null | .reasons = [] | .scheduled = null | .postponed = null | .hold = null)
    | .kernel.groups = []' "$HS_VEC")"
jq -cn --argjson d "$HK_DOC" '{enabled: true, nodes: [
    {node: "a1", enabled: false, status: null, last_off: {actor: "cli:pc", at: "2026-12-30T10:00:00Z"}, state: "off", zone: null},
    {node: "n1", enabled: true, status: $d, last_off: null, state: "on", zone: "Europe/Rome"}]}' > "$HE/sys/hub-status"
HK_K3S=yes he "$HK_PRE"'cmd_host status --json'
expect_eq "host_status_kube_json_nodes_only: exactly nodes, each exactly node, enabled, status, last_off" \
  "$RC:$(printf '%s' "$OUT" | jq -c '[keys, (.nodes | map(keys) | unique), [.nodes[].node]]' 2>&1)" \
  '0:[["nodes"],[["enabled","last_off","node","status"]],["a1","n1"]]'
expect_eq "host_status_kube_json_nodes_only: the status document as the Hub gave it" \
  "$(printf '%s' "$OUT" | jq -cS '.nodes[1].status' 2>&1)" "$(printf '%s' "$HK_DOC" | jq -cS .)"
HK_K3S=yes he "$HK_PRE"'cmd_host status'
expect_eq "host status on Kubernetes: one Host block per node, this node first" \
  "$RC:$(printf '%s\n' "$OUT" | grep '^Host')" "0:Host n1 (this node)
Host a1"
expect_eq "host status on Kubernetes: an off node says who turned it off" \
  "$(printf '%s\n' "$OUT" | grep -c 'host care is off (turned off by cli:pc at 2026-12-30T10:00:00Z)')" 1
expect_eq "host status on Kubernetes: the on node's block from its report" \
  "$(printf '%s\n' "$OUT" | grep -c 'mode C, window sun@03:00+120, grace 14 days, security updates')" 1
echo '{"nodes":[{"node":"n1","enabled":"yes","status":null,"last_off":null}]}' > "$HE/sys/hub-status"
HK_K3S=yes he "$HK_PRE"'cmd_host status --json'
expect_eq "host status --json on Kubernetes: a malformed Hub answer → exit 1, nothing printed" "$RC:$OUT" "1:"

# ── the runtime layer (rt_*): no dc / docker call outside the docker
# branch. Every function (the libs sourced, bodies from `declare -f`, so
# comments are gone) that calls dc or docker in a command position must be
# `dc`, a `_rtd_*` docker-branch verb, or start with `_rt_docker_only`
# (refused under kubernetes). Quoted text without a command substitution
# (messages, hints) and the help_* texts are ignored.
rt_docker_hits() {
  ( set +eu
    PORTCULLIS_ROOT="$WORK/rtlint-root"
    for _l in common network vault pki certs keycloak users domains mcpgate sessions dns config status monitoring backup signin vpn link worker host stack; do
      # shellcheck source=/dev/null
      source "$HERE/../scripts/lib/$_l.sh"
    done
    for fn in $(declare -F | awk '{print $3}'); do
      case "$fn" in dc|_rtd_*|help_*|rt_docker_hits) continue ;; esac
      body="$(declare -f "$fn")"
      hit="$(printf '%s\n' "$body" | perl -0777 -pe 's/('"'"'[^'"'"']*'"'"')|"((?:[^"\\]|\\.)*)"/ defined($1) ? q{} : index($2, q{$(}) >= 0 ? qq{"$2"} : q{""} /gse' \
        | grep -vE '^[[:space:]]*[^ ()]+( \| [^ ()]+)*\)' | grep -E '(^|[;&|(!{`]|\$\(|then |do |else |&& |\|\| )[[:space:]]*(dc|docker)( |$)' || true)"
      [ -n "$hit" ] || continue
      first="$(printf '%s\n' "$body" | sed -n '3,$p' | grep -vE '^[[:space:]]*(local|declare) ' | head -n1 | tr -d ' ;')"
      [ "$first" = _rt_docker_only ] || printf '%s\n' "$fn"
    done ) 2>/dev/null
}
expect_eq "no dc / docker call outside the rt_* docker branch (functions starting with _rt_docker_only)" "$(rt_docker_hits | tr '\n' ' ')" ""
expect_eq "the rt_* lint catches a docker call in a function without the guard" \
  "$( (unguarded() { local x; x="$(dc ps -q)"; docker inspect "$x"; }; guarded() { local y=1; _rt_docker_only; docker ps "$y"; }
       msg() { warn "run: docker compose logs (docker compose -p x down)"; }
       for f in unguarded guarded msg; do body="$(declare -f "$f")"
         hit="$(printf '%s\n' "$body" | perl -0777 -pe 's/('"'"'[^'"'"']*'"'"')|"((?:[^"\\]|\\.)*)"/ defined($1) ? q{} : index($2, q{$(}) >= 0 ? qq{"$2"} : q{""} /gse' | grep -vE '^[[:space:]]*[^ ()]+( \| [^ ()]+)*\)' | grep -E '(^|[;&|(!{`]|\$\(|then |do |else |&& |\|\| )[[:space:]]*(dc|docker)( |$)' || true)"
         [ -n "$hit" ] || continue
         first="$(printf '%s\n' "$body" | sed -n '3,$p' | grep -vE '^[[:space:]]*(local|declare) ' | head -n1 | tr -d ' ;')"
         [ "$first" = _rt_docker_only ] || echo "$f"; done) 2>/dev/null)" "unguarded"
case "$(printf '%s\n' '  jq -n --arg p "$(cat "$f")" x' '  jq --arg pass "$LLDAP_ADMIN_PASSWORD"' '  kube_ctl create secret generic x --from-literal=a=b' '  kube_helm upgrade --set hub.secret=$(cat secrets/hub/x)' '  helm upgrade --set-string pw=$POSTGRES_PASSWORD' '  docker run -e LLDAP_KEY_SEED="$(cat "$f")" x' '  jq --arg s "$LLDAP_KEY_SEED" x' | grep -cE -e "$ARGV_RE")" in
  7) t_pass "argv secret pattern catches --arg \"\$(cat ...)\", secret variables, --from-literal, --set with a secret and LLDAP's key seed" ;; *) t_fail "argv secret pattern" ;; esac

# Task 26: the backup destination's help; the credentials from stdin only.
run backup destination --help
expect_eq "backup destination --help exits 0" "$RC" 0
case "$OUT" in *"STDIN ONLY"*"AWS_ACCESS_KEY_ID="*"never a key"*) t_pass "backup destination --help: credentials from stdin, show never prints a key" ;; *) t_fail "backup destination --help: $OUT" ;; esac
# version and backup schedule work without .env (and without docker).
run version
expect_eq "version without .env exits 0" "$RC" 0
case "$OUT" in "portcullis "*"hub image "*"ghcr.io/porelli/portcullis-hub:"*"(default)"*) t_pass "version shows core + hub image" ;; *) t_fail "version output: $OUT" ;; esac
RC=0; OUT="$(HUB_IMAGE=example/hub:1.2.3 "$CLI" version --json </dev/null)" || RC=$?
expect_eq "version --json honours HUB_IMAGE" "$RC:$(printf '%s' "$OUT" | jq -r '.hub_image + " " + .hub_image_source')" "0:example/hub:1.2.3 HUB_IMAGE"
run version
case "$OUT" in *"keycloak image   ghcr.io/porelli/portcullis-keycloak:edge (default)"*) t_pass "version shows the keycloak image" ;; *) t_fail "version keycloak image: $OUT" ;; esac
RC=0; OUT="$(KEYCLOAK_IMAGE=example/kc:2 "$CLI" version --json </dev/null)" || RC=$?
expect_eq "version --json honours KEYCLOAK_IMAGE" "$RC:$(printf '%s' "$OUT" | jq -r '.keycloak_image + " " + .keycloak_image_source')" "0:example/kc:2 KEYCLOAK_IMAGE"
run backup schedule --systemd
expect_eq "backup schedule --systemd without .env exits 1" "$RC" 1
case "$ERR" in *"CONTAINER_RUNTIME"*) t_pass "backup schedule without .env names CONTAINER_RUNTIME" ;; *) t_fail "backup schedule without .env: $ERR" ;; esac
echo 'PORTCULLIS_DOMAIN=x' > "$PORTCULLIS_ROOT/.env"
run backup schedule --systemd
expect_eq "backup schedule with .env but no CONTAINER_RUNTIME exits 1" "$RC" 1
case "$ERR" in *"CONTAINER_RUNTIME is not set in .env"*) t_pass "backup schedule: no CONTAINER_RUNTIME → refused naming the variable" ;; *) t_fail "backup schedule without CONTAINER_RUNTIME: $ERR" ;; esac
printf 'PORTCULLIS_DOMAIN=x\nCONTAINER_RUNTIME=docker\n' > "$PORTCULLIS_ROOT/.env"
run backup schedule --systemd
expect_eq "backup schedule --systemd exits 0" "$RC" 0
case "$OUT" in *"ExecStart=$(cd "$HERE/.." && pwd)/portcullis backup"*"ExecStopPost=-"*"status --textfile"*"OnCalendar=*-*-* 03:15:00"*"Persistent=true"*) t_pass "systemd units: backup + status, daily timer" ;; *) t_fail "systemd units: $OUT" ;; esac
case "$OUT" in *"backup --offsite"*) t_fail "no BACKUP_REPOSITORY → no --offsite" ;; *) t_pass "no BACKUP_REPOSITORY → local backup only" ;; esac
case "$OUT" in *"Environment=PORTCULLIS_ROOT=$PORTCULLIS_ROOT"*) t_pass "units keep PORTCULLIS_ROOT" ;; *) t_fail "units lack PORTCULLIS_ROOT" ;; esac
# The Hub's Backups tab: backup_config.prom (offsite configured, the
# timer's next run) is written by status --textfile and by every backup.
run status --help
case "$OUT" in *"--textfile"*"backup_config.prom"*"next run"*) t_pass "status --help: --textfile also writes backup_config.prom" ;; *) t_fail "status --help lacks backup_config.prom: $OUT" ;; esac
run backup --help
case "$OUT" in *"backup_local.prom"*"backup_config.prom"*) t_pass "backup --help names its textfile metrics" ;; *) t_fail "backup --help lacks the textfile metrics: $OUT" ;; esac
bcm_calls() { ( set +eu
  for _l in common network vault pki certs keycloak users domains mcpgate sessions dns config status monitoring backup signin vpn link worker host stack; do
    # shellcheck source=/dev/null
    source "$HERE/../scripts/lib/$_l.sh"
  done
  declare -f cmd_status | grep -A1 'backup_config_metrics' | tr -d ' ;' | tr '\n' ' '
  declare -f _backup_metrics | grep -c 'backup_config_metrics' ) 2>/dev/null; }
expect_eq "status --textfile writes backup_config.prom first (a failure never stops it); every recorded backup run writes it (upgrade's included)" "$(bcm_calls)" "backup_config_metrics||true status_textfile 1"
run backup schedule --systemd --on-calendar 'Sun 04:00' --output "$WORK/units"
expect_eq "backup schedule --output exits 0" "$RC" 0
expect_eq "timer written with OnCalendar" "$(grep -c '^OnCalendar=Sun 04:00$' "$WORK/units/portcullis-backup.timer" 2>/dev/null)" 1
expect_eq "service written" "$(grep -c "^ExecStart=" "$WORK/units/portcullis-backup.service" 2>/dev/null)" 1
RC=0; OUT="$(BACKUP_REPOSITORY=/srv/restic "$CLI" backup schedule --systemd </dev/null)" || RC=$?
case "$OUT" in *"portcullis backup --offsite"*) t_pass "BACKUP_REPOSITORY → backup --offsite" ;; *) t_fail "no --offsite: $OUT" ;; esac
# version with an .env: its runtime; without CONTAINER_RUNTIME refused (P7).
RC=0; OUT="$(PATH="$WORK/quietbin:$PATH" "$CLI" version </dev/null)" || RC=$?
case "$RC:$OUT" in "0:"*"runtime          docker 29.0.0"*) t_pass "version with .env shows the runtime" ;; *) t_fail "version runtime: $RC $OUT" ;; esac
RC=0; OUT="$(PATH="$WORK/quietbin:$PATH" "$CLI" version --json </dev/null)" || RC=$?
expect_eq "version --json: runtime + runtime_version" "$RC:$(printf '%s' "$OUT" | jq -r '.runtime + " " + .runtime_version')" "0:docker 29.0.0"
RC=0; OUT="$(PATH="$WORK/noengine:$PATH" STUB_CALLS_NOENGINE="$WORK/noengine-calls2" "$CLI" version </dev/null)" || RC=$?
case "$RC:$OUT" in "0:"*"runtime          docker (engine not reachable)"*) t_pass "version: an engine that doesn't answer is only noted" ;; *) t_fail "version without engine: $RC $OUT" ;; esac
echo 'PORTCULLIS_DOMAIN=x' > "$PORTCULLIS_ROOT/.env"
run version
expect_eq "version with .env but no CONTAINER_RUNTIME → refused" "$RC" 1
case "$ERR" in *"CONTAINER_RUNTIME is not set in .env"*) t_pass "version names CONTAINER_RUNTIME" ;; *) t_fail "version without CONTAINER_RUNTIME: $ERR" ;; esac
# need_env: every command needing the runtime refuses without it.
run status
expect_eq "need_env: no CONTAINER_RUNTIME → refused naming the variable" "$RC:$(printf '%s' "$ERR" | grep -c 'CONTAINER_RUNTIME is not set in .env (docker, podman or kubernetes)')" "1:1"
rm -f "$PORTCULLIS_ROOT/.env"
run restore --from-offsite
expect_eq "restore --from-offsite without a repository exits 1" "$RC" 1
case "$ERR" in *"BACKUP_REPOSITORY is not set"*) t_pass "restore --from-offsite explains BACKUP_REPOSITORY" ;; *) t_fail "restore --from-offsite: $ERR" ;; esac

# Commands that need .env fail cleanly without one (exit 1, no docker).
run up;          expect_eq "up without .env exits 1" "$RC" 1
case "$ERR" in *"portcullis init"*) t_pass "up without .env points to init" ;; *) t_fail "up without .env: $ERR" ;; esac
run cert list;   expect_eq "cert list without .env exits 1" "$RC" 1

# ── init --env-only ──
run init --env-only --non-interactive
expect_eq "init --non-interactive without a domain exits 2" "$RC" 2
run init --env-only --non-interactive --domain 'bad domain'
expect_eq "init rejects an invalid domain" "$RC" 1
RC=0; PATH="$WORK/noengine:$PATH" STUB_CALLS_NOENGINE="$WORK/noengine-calls3" "$CLI" init --env-only --non-interactive --domain ci.example.org --dns-provider none >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?
expect_eq "init --env-only: no engine and no --runtime → refused" "$RC:$(grep -c 'no container engine answers: pass --runtime docker|podman' "$WORK/err")" "1:1"
expect_eq "init --env-only: refused → no .env written" "$(test -e "$PORTCULLIS_ROOT/.env" && echo yes || echo no)" no
RC=0; CONTAINER_RUNTIME=podman "$CLI" init --env-only --non-interactive --domain ci.example.org --dns-provider none --runtime docker >/dev/null 2>"$WORK/err" </dev/null || RC=$?
expect_eq "init: --runtime contradicting CONTAINER_RUNTIME in the environment → refused" "$RC" 1
rm -f "$PORTCULLIS_ROOT/.env"
RC=0; XDG_RUNTIME_DIR=/run/user/4242 "$CLI" init --env-only --non-interactive --domain ci.example.org --dns-provider none --runtime podman >/dev/null 2>"$WORK/err" </dev/null || RC=$?
expect_eq "init --env-only writes CONTAINER_RUNTIME=podman and the rootless PORTCULLIS_ENGINE_SOCKET with --runtime podman" \
  "$RC:$(grep -c '^CONTAINER_RUNTIME=podman$' "$PORTCULLIS_ROOT/.env"):$(grep -c '^PORTCULLIS_ENGINE_SOCKET=/run/user/4242/podman/podman.sock$' "$PORTCULLIS_ROOT/.env")" "0:1:1"
rm -f "$PORTCULLIS_ROOT/.env"
# --runtime kubernetes: the context's networks detected, the kube keys
# written (a kubectl stub on the context ci; any other context fails).
mkdir -p "$WORK/kbin"
cat > "$WORK/kbin/kubectl" <<'KSTUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$KUBE_CALLS"
[ "$*" = "config get-contexts -o name" ] && { echo ci; exit 0; }
[ "$1 $2" = "--context ci" ] || exit 97
shift 2
case "$*" in
  "get nodes -o json") echo '{"items":[{"metadata":{"name":"n1"},"spec":{"podCIDRs":["10.42.0.0/24"]},"status":{"addresses":[{"type":"InternalIP","address":"10.1.0.4"}]}}]}' ;;
  "create --dry-run=server -f -") cat >/dev/null; echo 'The Service "portcullis-cidr-probe" is invalid: spec.clusterIPs: Invalid value: []string{"0.0.0.1"}: failed to allocate IP 0.0.0.1: the provided IP (0.0.0.1) is not in the valid range. The range of valid IPs is 10.43.0.0/16' >&2; exit 1 ;;
  "get endpointslices -n default -l kubernetes.io/service-name=kubernetes -o json") echo '{"items":[{"ports":[{"port":6443}],"endpoints":[{"addresses":["10.1.0.4"]}]}]}' ;;
  *) exit 98 ;;
esac
KSTUB
chmod +x "$WORK/kbin/kubectl"
RC=0; PATH="$WORK/kbin:$PATH" KUBE_CALLS="$WORK/kube-calls" STUB_CALLS="$WORK/kdocker-calls" "$CLI" init --env-only --non-interactive --domain ci.example.org --dns-provider none --runtime kubernetes --kube-context ci >/dev/null 2>"$WORK/err" </dev/null || RC=$?
expect_eq "init --env-only --runtime kubernetes writes CONTAINER_RUNTIME=kubernetes, the context, namespaces, detected networks, the install id, registry images and the fixed ClusterIPs" \
  "$RC:$(grep -cxE 'CONTAINER_RUNTIME=kubernetes|PORTCULLIS_KUBE_CONTEXT=ci|PORTCULLIS_NAMESPACE=portcullis|PORTCULLIS_APPS_NAMESPACE=portcullis-apps|PORTCULLIS_POD_CIDR=10\.42\.0\.0/24|PORTCULLIS_SERVICE_CIDR=10\.43\.0\.0/16|PORTCULLIS_KUBE_API_ENDPOINTS=10\.1\.0\.4:6443|PORTCULLIS_KUBE_INSTALL_ID=[0-9a-f-]{36}|PORTCULLIS_KUBE_IMAGES=registry|PORTCULLIS_TRAEFIK_SERVICE_IP=10\.43\.0\.20|PORTCULLIS_TRAEFIK_VPN_SERVICE_IP=10\.43\.0\.21|PORTCULLIS_WG_EDGE_SERVICE_IP=10\.43\.0\.22' "$PORTCULLIS_ROOT/.env"):$(grep -vc '^--context ci \|^config get-contexts' "$WORK/kube-calls")" "0:12:0"
expect_eq "init --runtime kubernetes: no docker call" "$(cat "$WORK/kdocker-calls" 2>/dev/null)" ""
run init --env-only --non-interactive --runtime docker
expect_eq "init: CONTAINER_RUNTIME=kubernetes in .env, --runtime docker → refused" "$RC:$(grep -c 'never switched' <<< "$ERR")" "1:1"
rm -f "$PORTCULLIS_ROOT/.env"
RC=0; PATH="$WORK/kbin:$PATH" KUBE_CALLS="$WORK/kube-calls" "$CLI" init --env-only --non-interactive --domain ci.example.org --dns-provider none --runtime kubernetes --kube-context prod >/dev/null 2>"$WORK/err" </dev/null || RC=$?
expect_eq "init --runtime kubernetes: a context that doesn't exist → refused, no .env" "$RC:$(grep -c "kube context prod doesn't exist" "$WORK/err"):$(test -e "$PORTCULLIS_ROOT/.env" && echo yes || echo no)" "1:1:no"
# Without --kube-context, init installs k3s on this host (T17 b): the host
# checks come first (here: not Linux → refused), nothing written.
RC=0; PATH="$WORK/kbin:$PATH" KUBE_CALLS="$WORK/kube-calls-noctx" KUBE_INSTALL_OS=Darwin "$CLI" init --env-only --non-interactive --domain ci.example.org --dns-provider none --runtime kubernetes >/dev/null 2>"$WORK/err" </dev/null || RC=$?
expect_eq "init --runtime kubernetes without --kube-context → the k3s install's host checks (Linux only), no .env, no cluster call" \
  "$RC:$(grep -c 'init installs k3s on Linux only' "$WORK/err"):$(test -e "$PORTCULLIS_ROOT/.env" && echo yes || echo no):$(cat "$WORK/kube-calls-noctx" 2>/dev/null | grep -vc '^config get-contexts' || true)" "1:1:no:0"
run init --env-only --non-interactive --domain ci.example.org --dns-provider none --runtime docker
expect_eq "init --env-only succeeds" "$RC" 0
ENVF="$PORTCULLIS_ROOT/.env"
expect_eq ".env is 0600" "$(file_mode "$ENVF")" 600
get() { grep "^$1=" "$ENVF" | tail -n1 | cut -d= -f2-; }
expect_eq "domain written" "$(get PORTCULLIS_DOMAIN)" ci.example.org
expect_eq "CONTAINER_RUNTIME=docker written, no engine socket" "$(get CONTAINER_RUNTIME):$(grep -c '^PORTCULLIS_ENGINE_SOCKET=' "$ENVF")" "docker:0"
expect_eq ".env says the runtime is never switched" "$(grep -c 'never switched' "$ENVF")" 1
expect_eq "email defaults to admin@domain" "$(get ACME_EMAIL)" admin@ci.example.org
expect_eq "LLDAP base DN from the domain" "$(get LLDAP_BASE_DN)" dc=ci,dc=example,dc=org
for v in POSTGRES_PASSWORD KEYCLOAK_ADMIN_PASSWORD LLDAP_ADMIN_PASSWORD LLDAP_JWT_SECRET \
         FORWARD_AUTH_CLIENT_SECRET FORWARD_AUTH_COOKIE_SECRET FORWARD_AUTH_REDIS_PASSWORD \
         FORWARD_AUTH_EXT_REDIS_PASSWORD HUB_PROXY_SECRET HUB_CLI_PROXY_SECRET; do
  val="$(get "$v")"
  if [ "${#val}" -ge 24 ]; then t_pass "$v generated"; else t_fail "$v not generated ('$val')"; fi
done
expect_eq "HUB_PROXY_SECRET is 64 hex chars" "$(get HUB_PROXY_SECRET | grep -Ec '^[0-9a-f]{64}$')" 1
expect_eq "HUB_CLI_PROXY_SECRET is 64 hex chars, not HUB_PROXY_SECRET" "$(get HUB_CLI_PROXY_SECRET | grep -Ec '^[0-9a-f]{64}$'):$([ "$(get HUB_CLI_PROXY_SECRET)" != "$(get HUB_PROXY_SECRET)" ] && echo differ)" "1:differ"
expect_eq "no public default forward-auth secret" "$(grep -c 'portcullis-forward-auth-secret' "$ENVF")" 0
expect_eq "BACKUP_PASSWORD generated (48 chars)" "$(get BACKUP_PASSWORD | grep -Ec '^[A-Za-z0-9]{48}$')" 1
# The two session-store passwords: 40 random [A-Za-z0-9] each (hashed into
# secrets/sessions/valkey.conf), never the same.
expect_eq "FORWARD_AUTH_REDIS_PASSWORD / _EXT_ are 40 [A-Za-z0-9]" \
  "$(get FORWARD_AUTH_REDIS_PASSWORD | grep -Ec '^[A-Za-z0-9]{40}$')$(get FORWARD_AUTH_EXT_REDIS_PASSWORD | grep -Ec '^[A-Za-z0-9]{40}$')" 11
if [ "$(get FORWARD_AUTH_REDIS_PASSWORD)" != "$(get FORWARD_AUTH_EXT_REDIS_PASSWORD)" ]; then t_pass "the two session-store passwords differ"; else t_fail "the two session-store passwords are the same"; fi
expect_eq "the session-store passwords are core secrets (never shared with the Hub) and rotatable (upgrade generates them)" \
  "$(bash -c '. "$1/scripts/lib/common.sh"; for v in FORWARD_AUTH_REDIS_PASSWORD FORWARD_AUTH_EXT_REDIS_PASSWORD; do case " $CORE_SECRETS " in *" $v "*) ;; *) echo "$v not core";; esac; case " $ROTATABLE_SECRETS " in *" $v "*) ;; *) echo "$v not rotatable";; esac; done' _ "$HERE/..")" ""
run backup verify --local
expect_eq "backup verify --local without backups exits 1" "$RC" 1
case "$ERR" in *"no local backups"*) t_pass "backup verify --local: no local backups" ;; *) t_fail "backup verify --local: $ERR" ;; esac
BEFORE="$(cat "$ENVF")"
run init --env-only --non-interactive --domain other.example
expect_eq "init re-run succeeds" "$RC" 0
expect_eq "init re-run keeps .env unchanged" "$(cat "$ENVF")" "$BEFORE"
case "$ERR" in *"ignored"*) t_pass "init re-run warns about ignored flags" ;; *) t_fail "no warning: $ERR" ;; esac
# A blanked secret is regenerated, the rest is untouched.
sed 's/^HUB_PROXY_SECRET=.*/HUB_PROXY_SECRET=/' "$ENVF" > "$WORK/e" && cat "$WORK/e" > "$ENVF"
run init --env-only --non-interactive
expect_eq "init fills a blank secret" "$(get HUB_PROXY_SECRET | grep -Ec '^[0-9a-f]{64}$')" 1
expect_eq "init keeps the other secrets" "$(get POSTGRES_PASSWORD)" "$(printf '%s\n' "$BEFORE" | grep '^POSTGRES_PASSWORD=' | cut -d= -f2-)"
run init --env-only --non-interactive --runtime podman
expect_eq "init: CONTAINER_RUNTIME=docker in .env, --runtime podman → refused" \
  "$RC:$(printf '%s' "$ERR" | grep -c 'CONTAINER_RUNTIME is docker in .env and is never switched (backup → fresh init → restore)')" "1:1"
RC=0; CONTAINER_RUNTIME=podman "$CLI" init --env-only --non-interactive >/dev/null 2>"$WORK/err" </dev/null || RC=$?
expect_eq "init: CONTAINER_RUNTIME=podman in the environment over a docker .env → refused" "$RC" 1
expect_eq "init: the refusals left CONTAINER_RUNTIME=docker" "$(get CONTAINER_RUNTIME)" docker
# A copied .env.example: no CONTAINER_RUNTIME → the detected value (P0).
sed '/^CONTAINER_RUNTIME=/d' "$ENVF" > "$WORK/e" && cat "$WORK/e" > "$ENVF"
run init --env-only --non-interactive
expect_eq "init: an existing .env without CONTAINER_RUNTIME gets the detected value" \
  "$RC:$(get CONTAINER_RUNTIME):$(printf '%s' "$OUT" | grep -c 'Set CONTAINER_RUNTIME=docker in .env')" "0:docker:1"
# DNS credentials come from the environment, not argv.
rm -f "$ENVF"
RC=0; CLOUDFLARE_API_TOKEN=tok123 "$CLI" init --env-only --non-interactive --domain x.example --dns-provider cloudflare --runtime docker >/dev/null 2>&1 </dev/null || RC=$?
expect_eq "init with provider creds from env" "$RC:$(get CLOUDFLARE_API_TOKEN):$(get DNS_PROVIDER)" "0:tok123:cloudflare"

# ── keycloak configure never touches the Hub's AI clients or mcp:* scopes
# (contract §8) and pushes the realm's offline bounds / refresh-token settings ──
# A stub curl answers the admin API: every request is logged as one JSON
# line {m, p, b}; writes answer 201 (POST) / 204, reads from the fixtures
# below ("[]" for collections, "{}" otherwise).
mkdir -p "$WORK/kcbin" "$WORK/kc"
cp -R "$HERE/../keycloak" "$PORTCULLIS_ROOT/keycloak"
cat > "$WORK/kc/clients.json" <<'JSON'
[{"id":"fwd-uuid","clientId":"portcullis-forward-auth","attributes":{}},
 {"id":"ai-uuid","clientId":"portcullis-ai-claude","attributes":{"portcullis.hub.template":"portcullis-ai"},"authenticationFlowBindingOverrides":{"browser":"access-id"}},
 {"id":"dg-uuid","clientId":"admin-cli","directAccessGrantsEnabled":true,"attributes":{}}]
JSON
cat > "$WORK/kc/scopes.json" <<'JSON'
[{"id":"acr-id","name":"acr"},{"id":"groups-id","name":"groups"},
 {"id":"invite-id","name":"portcullis-invite-client"},{"id":"emailu-id","name":"email-unverified"},
 {"id":"mcp-id","name":"mcp:gitea.gitea","attributes":{"include.in.token.scope":"true"}}]
JSON
cat > "$WORK/kcbin/curl" <<'STUB'
#!/usr/bin/env bash
m=GET url="" w=false body=false
while [ $# -gt 0 ]; do
  case "$1" in
    -X) m="$2"; shift ;;
    -w) w=true; shift ;;
    -o|-H|--max-time|--data-urlencode) shift ;;
    --data-binary) body=true; shift ;;
    http://*|https://*) url="$1" ;;
  esac
  shift
done
p="/${url#*://*/}"
b=""
if $body; then b="$(cat)"; fi
case "$p" in */protocol/openid-connect/token) cat >/dev/null; echo '{"access_token":"stub"}'; exit 0 ;; esac
jq -nc --arg m "$m" --arg p "$p" --arg b "$b" '{m: $m, p: $p, b: $b}' >> "$KC_LOG"
if [ "$m" != GET ]; then
  if [ "$m" = POST ]; then c=201; else c=204; fi
  if $w; then printf '%s' "$c"; fi
  exit 0
fi
R=/admin/realms/portcullis
# KC_BREAK: a comma list of what's broken in this Keycloak (the directory
# check's fail-closed tests): dg / browser / reset (a realm binding left on
# the stock flow), realm / realm-late / clients / idps (that read fails), invite-post /
# invite-off / no-invite / second-idp (the identity providers), client-dg /
# client-browser (a client override on a stock flow), ciba / tx (a client
# with CIBA / standard token exchange on).
B=",${KC_BREAK:-},"
brk() { case "$B" in *",$1,"*) return 0 ;; esac; return 1; }
clients() {
  jq -c --arg b "$B" '
    if ($b | contains(",client-dg,")) then .[2].authenticationFlowBindingOverrides.direct_grant = "stockdg-id" else . end
    | if ($b | contains(",client-browser,")) then .[0].authenticationFlowBindingOverrides.browser = "stockbr-id" else . end
    | if ($b | contains(",ciba,")) then .[2].attributes["oidc.ciba.grant.enabled"] = "true" else . end
    | if ($b | contains(",tx,")) then .[2].attributes["standard.token.exchange.enabled"] = "true" else . end' "$KC_FIX/clients.json"
}
idps() {
  jq -nc --arg b "$B" '
    [{alias: "portcullis-invite", enabled: ($b | contains(",invite-off,") | not),
      firstBrokerLoginFlowAlias: "portcullis-invite-link", postBrokerLoginFlowAlias: "portcullis-invite-session"}]
    | if ($b | contains(",invite-post,")) then .[0].postBrokerLoginFlowAlias = null else . end
    | if ($b | contains(",no-invite,")) then [] else . end
    | if ($b | contains(",second-idp,")) then . + [{alias: "google", enabled: true, firstBrokerLoginFlowAlias: "first broker login"}] else . end
    | if ($b | contains(",many-idps,")) then . + [range(1; 151) | ("idp-" + (tostring | if length < 3 then ("00" + .)[-3:] else . end)) as $a
        | {alias: $a, enabled: true, firstBrokerLoginFlowAlias: "portcullis-invite-link",
           postBrokerLoginFlowAlias: (if $a == "idp-120" then null else "portcullis-invite-session" end)}] else . end'
}
case "$p" in
  "$R/clients?max=-1") clients ;;
  "$R/clients?clientId=portcullis-forward-auth") clients | jq -c '[.[] | select(.clientId == "portcullis-forward-auth")]' ;;
  "$R/clients/fwd-uuid") clients | jq -c '.[0]' ;;
  "$R/clients/ai-uuid") clients | jq -c '.[1]' ;;
  "$R/clients/dg-uuid") clients | jq -c '.[2]' ;;
  "$R/clients?max=10000") if brk clients; then echo 'upstream connect error'; else clients; fi ;;
  # The list is paged (first / max; Keycloak's default max is 100). idps:
  # unreadable; idps-page2: its second page unreadable; many-idps: 151
  # providers, the 120th's post-broker flow unset.
  "$R/identity-provider/instances"|"$R/identity-provider/instances?"*)
    q="${p#*\?}"; [ "$q" != "$p" ] || q=""
    first="$(printf '%s' "$q" | sed -n 's/.*first=\([0-9]*\).*/\1/p')"; max="$(printf '%s' "$q" | sed -n 's/.*max=\([0-9]*\).*/\1/p')"
    if brk idps || { brk idps-page2 && [ "${first:-0}" -gt 0 ]; }; then echo '{"error":"unknown_error"}'
    else idps | jq -c --argjson f "${first:-0}" --argjson m "${max:-100}" '.[$f:$f + $m]'; fi ;;
  "$R/identity-provider/instances/"*) idps | jq -c --arg a "${p##*/}" '(.[] | select(.alias == $a)) // {}' ;;
  # The Hub's access flow (ai client's browser override: a copy of the
  # browser flow, ending with portcullis-template) and two stock flows.
  "$R/authentication/flows/access-id") echo '{"id":"access-id","alias":"portcullis-access-ai"}' ;;
  "$R/authentication/flows/portcullis-access-ai/executions")
    echo '[{"providerId":"portcullis-member","level":0,"requirement":"REQUIRED"},{"providerId":"portcullis-template","level":0,"requirement":"REQUIRED"}]' ;;
  "$R/authentication/flows/stockdg-id") echo '{"id":"stockdg-id","alias":"direct grant"}' ;;
  "$R/authentication/flows/stockbr-id") echo '{"id":"stockbr-id","alias":"browser"}' ;;
  "$R/authentication/flows/portcullis-invite-link/executions"|"$R/authentication/flows/portcullis-invite-session/executions")
    echo '[{"providerId":"idp-create-user-if-unique","level":0,"requirement":"ALTERNATIVE"},{"providerId":"portcullis-directory-only","level":0,"requirement":"REQUIRED"}]' ;;
  "$R/client-scopes") cat "$KC_FIX/scopes.json" ;;
  "$R/client-scopes/mcp-id") jq -c '.[4]' "$KC_FIX/scopes.json" ;;
  # What configure POSTed / PUT before (the Keycloak it talks to keeps it).
  "$R/client-scopes/acr-id/protocol-mappers/models")
    jq -sc --arg p "$p" '[.[] | select(.m == "POST" and .p == $p) | .b | fromjson]' "$KC_LOG" ;;
  "$R/authentication/required-actions/portcullis-impersonation-notice")
    jq -sc '[.[] | select(.m == "PUT" and (.p | endswith("/required-actions/portcullis-impersonation-notice"))) | .b | fromjson] | last
      // {"alias":"portcullis-impersonation-notice","name":"Impersonation notice","providerId":"portcullis-impersonation-notice","enabled":false,"defaultAction":false,"priority":90,"config":{}}' "$KC_LOG" ;;
  # The authenticator-app actions: absent until configure registers them
  # (POST register-required-action), then the last PUT; their config is the
  # last PUT unless KC_OTP_KEEP is set (Keycloak keeping the old one).
  "$R/authentication/required-actions/CONFIGURE_TOTP"|"$R/authentication/required-actions/delete_credential"|"$R/authentication/required-actions/portcullis-let-through")
    jq -sc --arg p "$p" --arg a "${p##*/}" '([.[] | select(.m == "PUT" and .p == $p) | .b | fromjson] | last)
        // (if any(.[]; .m == "POST" and (.p | endswith("/register-required-action")) and (.b | fromjson | .providerId) == $a)
            then {alias: $a, providerId: $a, name: $a, enabled: false, defaultAction: false, priority: 1000, config: {}} else {} end)' "$KC_LOG" ;;
  "$R/authentication/required-actions/CONFIGURE_TOTP/config"|"$R/authentication/required-actions/delete_credential/config")
    if [ -n "${KC_OTP_KEEP:-}" ]; then echo '{"config":{}}'
    else jq -sc --arg p "$p" '([.[] | select(.m == "PUT" and .p == $p) | .b | fromjson] | last) // {"config":{}}' "$KC_LOG"; fi ;;
  # A drifted passkey policy (the test server's); the realm PUTs configure
  # sent are applied on top unless KC_REALM_KEEP is set (Keycloak 26.8
  # keeping the policy).
  "$R")
    # The bindings already pinned (the flow list is empty here, so configure
    # can't pin them); KC_BREAK dg / browser / reset: that stock flow stayed
    # bound (a failed sync).
    # realm: that read fails from the start; realm-late: only after the
    # branding PUT (its body starts with displayName), configure's last
    # step before the directory check.
    if brk realm || { brk realm-late && grep -qF '"b":"{\n  \"displayName\":' "$KC_LOG"; }; then
      echo 'upstream connect error'; exit 0
    fi
    base='{"realm":"portcullis","browserFlow":"portcullis-universal","directGrantFlow":"portcullis-direct-grant","resetCredentialsFlow":"portcullis-reset-credentials","loginTheme":"portcullis","webAuthnPolicyPasswordlessAttestationConveyancePreference":"none","webAuthnPolicyPasswordlessAuthenticatorAttachment":"cross-platform","webAuthnPolicyPasswordlessRequireResidentKey":"Yes","webAuthnPolicyPasswordlessUserVerificationRequirement":"required"}'
    { if [ -n "${KC_REALM_KEEP:-}" ]; then printf '%s' "$base"
      # A rebuilt flow's binding names "<alias>.<suffix>" until its rename
      # (which the stub doesn't model): read back as the alias.
      else jq -sc --argjson b "$base" --arg p "$p" 'reduce (.[] | select(.m == "PUT" and .p == $p) | .b | fromjson) as $x ($b; . + $x)
          | with_entries(if (.key | test("Flow$")) and (.value | type) == "string" then .value |= sub("\\.[0-9a-z]+$"; "") else . end)' "$KC_LOG"; fi; } \
      | jq -c --arg b "$B" '
          if ($b | contains(",dg,")) then .directGrantFlow = "direct grant" else . end
          | if ($b | contains(",browser,")) then .browserFlow = "browser" else . end
          | if ($b | contains(",reset,")) then .resetCredentialsFlow = "reset credentials" else . end' ;;
  "$R/authentication/flows/portcullis-universal/executions")
    echo '[{"providerId":"portcullis-x509","level":2,"authenticationConfig":"x509-id"},{"providerId":"portcullis-x509","level":2,"authenticationConfig":"x509b-id"},{"providerId":"portcullis-x509","level":2,"authenticationConfig":"x509c-id"},{"providerId":"portcullis-method","level":3},{"providerId":"portcullis-directory-only","level":0,"requirement":"REQUIRED"},{"providerId":"portcullis-template","level":0}]' ;;
  "$R/authentication/flows/portcullis-direct-grant/executions"|"$R/authentication/flows/portcullis-reset-credentials/executions")
    echo '[{"providerId":"direct-grant-validate-username","level":0,"requirement":"REQUIRED"},{"providerId":"portcullis-directory-only","level":0,"requirement":"REQUIRED"}]' ;;
  "$R/authentication/flows/direct%20grant/executions")
    echo '[{"providerId":"direct-grant-validate-username","level":0,"requirement":"REQUIRED"},{"providerId":"direct-grant-validate-password","level":0,"requirement":"REQUIRED"}]' ;;
  "$R/authentication/config/x509-id") echo '{"id":"x509-id","alias":"x509-config","config":{"default.reference.value":"mtls","default.reference.maxAge":"36000"}}' ;;
  "$R/authentication/config/x509b-id") echo '{"id":"x509b-id","alias":"x509-browser-config","config":{"default.reference.value":"file","default.reference.maxAge":"36000"}}' ;;
  "$R/authentication/config/x509c-id") echo '{"id":"x509c-id","alias":"operator-x509","config":{"default.reference.value":"mtls","default.reference.maxAge":"36000"}}' ;;
  *\?*|*/flows|*/executions|*/client-scopes|*/models|*/instances|*-client-scopes|*/roles) echo '[]' ;;
  *) echo '{}' ;;
esac
STUB
chmod +x "$WORK/kcbin/curl"
: > "$WORK/kc/log"
RC=0
PATH="$WORK/kcbin:$PATH" KC_LOG="$WORK/kc/log" KC_FIX="$WORK/kc" \
  "$CLI" keycloak configure >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?
expect_eq "keycloak configure (stub admin API) exits 0" "$RC" 0
[ "$RC" = 0 ] || sed 's/^/    /' "$WORK/err" | tail -5
expect_eq "keycloak configure: every sign-in flow checked for directory people only (the Hub's access flow override passes)" \
  "$(grep -cx '    every sign-in flow lets only directory people in' "$WORK/out")" 1
# The password grant is off on every client of the realm (nothing uses it).
expect_eq "keycloak configure: direct access grants turned off on the client that had them (admin-cli), its client otherwise unchanged" \
  "$(jq -sc '[.[] | select(.m == "PUT" and .p == "/admin/realms/portcullis/clients/dg-uuid") | .b | fromjson]' "$WORK/kc/log"):$(grep -c 'client admin-cli: direct access grants off' "$WORK/out")" \
  '[{"id":"dg-uuid","clientId":"admin-cli","directAccessGrantsEnabled":false,"attributes":{}}]:1'
expect_eq "keycloak configure: no other client's grants touched on the healthy path" \
  "$(jq -sc '[.[] | select(.m == "PUT" and (.p | test("/clients/(fwd|ai)-uuid$")) and (.b | fromjson | has("directAccessGrantsEnabled")))] | length' "$WORK/kc/log")" 0
# Fail closed (contract §8.1 "Directory people only"): each way in that
# lacks the check fails configure (exit 1), names it, and nothing is
# loosened: no realm binding PUT, and an identity provider whose flows lack
# the check is disabled. kc_break <name> <KC_BREAK> runs configure so.
kc_break() {
  : > "$WORK/kc/log.$1"
  RC=0
  PATH="$WORK/kcbin:$PATH" KC_LOG="$WORK/kc/log.$1" KC_FIX="$WORK/kc" KC_BREAK="$2" \
    "$CLI" keycloak configure >"$WORK/out.$1" 2>"$WORK/err.$1" </dev/null || RC=$?
}
# The directory check's identity provider PUTs, "<alias>=<enabled>": not
# configure's invite PUT (it has a config) nor a flow sync's binding move
# (its broker flow is "<alias>.<suffix>").
kc_idp_puts() {
  jq -sr '[.[] | select(.m == "PUT" and (.p | test("/identity-provider/instances/[^/]+$"))) | .b | fromjson
    | select((has("config") | not) and ([.firstBrokerLoginFlowAlias, .postBrokerLoginFlowAlias] | all((. // "") | contains(".") | not)))
    | "\(.alias)=\(.enabled)"] | join(" ")' "$WORK/kc/log.$1"
}
cp "$WORK/kc/log" "$WORK/kc/log.ok"
expect_eq "keycloak configure: no identity provider enabled or disabled on the healthy path" "$(kc_idp_puts ok)" ""
for c in "dg|dg|the realm's directGrantFlow (direct grant)" \
         "many-idps|many-idps|identity provider idp-120's postBrokerLoginFlowAlias (unset)" \
         "idps-page2|idps-page2,many-idps|the identity providers (they can't be read)" \
         "browser|browser|the realm's browserFlow (browser)" \
         "reset|reset|the realm's resetCredentialsFlow (reset credentials)" \
         "invite-post|invite-post|identity provider portcullis-invite's postBrokerLoginFlowAlias (unset)" \
         "no-invite|no-invite|the invite identity provider portcullis-invite (missing" \
         "idps|idps|the identity providers (they can't be read)" \
         "second-idp|second-idp|identity provider google's postBrokerLoginFlowAlias (unset)" \
         "client-dg|client-dg|client admin-cli's direct grant flow override (direct grant)" \
         "client-browser|client-browser|client portcullis-forward-auth's browser flow override (browser)" \
         "ciba|ciba|client admin-cli's oidc.ciba.grant.enabled (it skips the sign-in flows)" \
         "tx|tx|client admin-cli's standard.token.exchange.enabled (it skips the sign-in flows)"; do
  IFS='|' read -r name brk want <<<"$c"
  kc_break "$name" "$brk"
  expect_eq "keycloak configure ($name broken): fails (exit 1), naming it, no all-clear" \
    "$RC:$(grep -cF -- "$want" "$WORK/err.$name"):$(grep -cx '    every sign-in flow lets only directory people in' "$WORK/out.$name")" "1:1:0"
  [ "$RC" = 1 ] || sed 's/^/    /' "$WORK/err.$name" | tail -5
  expect_eq "keycloak configure ($name broken): no realm binding moved to a flow that isn't Portcullis's on the failure path" \
    "$(jq -sc '[.[] | select(.m == "PUT" and .p == "/admin/realms/portcullis") | .b | fromjson | to_entries[] | select((.key | IN("browserFlow", "directGrantFlow", "resetCredentialsFlow")) and (.value | startswith("portcullis-") | not))] | length' "$WORK/kc/log.$name")" 0
done
expect_eq "keycloak configure (dg broken): direct access grants still turned off on admin-cli" \
  "$(jq -sc '[.[] | select(.m == "PUT" and .p == "/admin/realms/portcullis/clients/dg-uuid") | .b | fromjson | .directAccessGrantsEnabled]' "$WORK/kc/log.dg")" '[false]'
expect_eq "keycloak configure (invite post-broker flow unset): portcullis-invite disabled" "$(kc_idp_puts invite-post)" "portcullis-invite=false"
expect_eq "keycloak configure (a second identity provider without the check): it is disabled, portcullis-invite kept" "$(kc_idp_puts second-idp)" "google=false"
expect_eq "keycloak configure (151 identity providers, past the first page of 100): the 120th's flows checked, only it disabled" \
  "$(kc_idp_puts many-idps):$(jq -sr '[.[] | select(.m == "GET" and (.p | test("/identity-provider/instances[?]")))] | length >= 2' "$WORK/kc/log.many-idps")" "idp-120=false:true"
# A disabled portcullis-invite whose flows are verified is enabled again
# (invite-idp.json wants it on); nothing fails.
kc_break invite-off invite-off
expect_eq "keycloak configure (portcullis-invite disabled, flows verified): enabled again, configure passes" \
  "$RC:$(kc_idp_puts invite-off):$(grep -cx '    every sign-in flow lets only directory people in' "$WORK/out.invite-off")" "0:portcullis-invite=true:1"
# Unreadable realm or client list: configure fails before any all-clear
# (an unreadable realm from the start fails earlier, at its first read).
kc_break realm realm
expect_eq "keycloak configure (the realm can't be read at all): fails, no all-clear" \
  "$([ "$RC" != 0 ] && echo failed):$(grep -cx '    every sign-in flow lets only directory people in' "$WORK/out.realm")" "failed:0"
for c in "realm-late|can't read realm portcullis to check its sign-in flows" "clients|can't list the clients of realm portcullis"; do
  IFS='|' read -r name want <<<"$c"
  kc_break "$name" "$name"
  expect_eq "keycloak configure (the $name read fails): fails (exit 1), no all-clear" \
    "$RC:$(grep -cx '    every sign-in flow lets only directory people in' "$WORK/out.$name")" "1:0"
  expect_eq "keycloak configure (the $name read fails): says what it couldn't read" \
    "$(grep -cF -- "$want" "$WORK/err.$name")" 1
  [ "$(grep -cF -- "$want" "$WORK/err.$name")" = 1 ] || sed 's/^/    /' "$WORK/err.$name" | tail -5
done
expect_eq "keycloak configure re-read the realm's passkey policy after its PUT (the drifted one fixed)" \
  "$(grep -c 'passkey policy: direct attestation' "$WORK/out")" 1
# Authenticator-app codes (contract §8.1): the OTP policy in the realm PUT,
# both actions registered (absent from this realm), enabled at 85 / 100,
# their max_auth_age 300, all read back.
expect_eq "keycloak configure: the realm PUT carries the seven OTP policy values" \
  "$(jq -sc '[.[] | select(.m == "PUT" and .p == "/admin/realms/portcullis") | .b | fromjson | select(has("otpPolicyType"))
      | {otpPolicyType, otpPolicyAlgorithm, otpPolicyDigits, otpPolicyPeriod, otpPolicyLookAheadWindow, otpPolicyCodeReusable, otpPolicyInitialCounter}] | unique' "$WORK/kc/log")" \
  '[{"otpPolicyType":"totp","otpPolicyAlgorithm":"HmacSHA1","otpPolicyDigits":6,"otpPolicyPeriod":30,"otpPolicyLookAheadWindow":1,"otpPolicyCodeReusable":false,"otpPolicyInitialCounter":0}]'
expect_eq "keycloak configure: OTP settings equal realm-export.json's" \
  "$(jq -cS 'with_entries(select(.key | startswith("otpPolicy")))' "$HERE/../keycloak/realm-export.json")" \
  "$(bash -c ". '$HERE/../scripts/lib/keycloak.sh'; printf '%s' \"\$KC_REALM_OTP_SETTINGS\"" | jq -cS .)"
expect_eq "keycloak configure registers CONFIGURE_TOTP and delete_credential when the realm lacks them" \
  "$(jq -sc '[.[] | select(.m == "POST" and (.p | endswith("/authentication/register-required-action"))) | .b | fromjson | select(.providerId != "portcullis-let-through")]' "$WORK/kc/log")" \
  '[{"providerId":"CONFIGURE_TOTP","name":"Configure OTP"},{"providerId":"delete_credential","name":"Delete Credential"}]'
expect_eq "keycloak configure enables both (CONFIGURE_TOTP at 85, delete_credential at 100, never a default action)" \
  "$(jq -sc '[.[] | select(.m == "PUT" and (.p | test("/required-actions/(CONFIGURE_TOTP|delete_credential)$"))) | .b | fromjson | [.alias, .enabled, .defaultAction, .priority]]' "$WORK/kc/log")" \
  '[["CONFIGURE_TOTP",true,false,85],["delete_credential",true,false,100]]'
expect_eq "keycloak configure PUTs each action's config {\"config\":{\"max_auth_age\":\"300\"}}" \
  "$(jq -sc '[.[] | select(.m == "PUT" and (.p | test("/required-actions/[^/]+/config$"))) | (.p | split("/")[-2]) + " " + .b]' "$WORK/kc/log")" \
  '["CONFIGURE_TOTP {\"config\":{\"max_auth_age\":\"300\"}}","delete_credential {\"config\":{\"max_auth_age\":\"300\"}}"]'
expect_eq "keycloak configure re-read the OTP policy and both actions after its PUTs" \
  "$(grep -c 'authenticator codes: HmacSHA1, 6 digits, 30 s, one step of drift, no reuse' "$WORK/out")" 1
# Fail closed: Keycloak answered 204 but kept the actions' old config.
: > "$WORK/kc/log"
RC=0
PATH="$WORK/kcbin:$PATH" KC_LOG="$WORK/kc/log" KC_FIX="$WORK/kc" KC_OTP_KEEP=1 \
  "$CLI" keycloak configure >"$WORK/out2" 2>"$WORK/err2" </dev/null || RC=$?
expect_eq "keycloak configure fails when the OTP read-back differs (max_auth_age not taken), naming both" \
  "$RC:$(grep -c "authenticator-app settings are still not the ones Portcullis needs after the update: CONFIGURE_TOTP max_auth_age unset (wanted 300), delete_credential max_auth_age unset (wanted 300)" "$WORK/err2")" "1:1"
# Fail closed: Keycloak answered 204 but kept the drifted policy.
: > "$WORK/kc/log"
RC=0
PATH="$WORK/kcbin:$PATH" KC_LOG="$WORK/kc/log" KC_FIX="$WORK/kc" KC_REALM_KEEP=1 \
  "$CLI" keycloak configure >"$WORK/out2" 2>"$WORK/err2" </dev/null || RC=$?
expect_eq "keycloak configure fails when the realm keeps a drifted passkey policy after its PUT" \
  "$RC:$(grep -c "attestation none (wanted direct), attachment cross-platform (wanted not specified)" "$WORK/err2")" "1:1"
expect_eq "keycloak configure stops at the drifted policy (no flow sync after it)" \
  "$(jq -sc '[.[] | select(.p | test("/authentication/flows"))] | length' "$WORK/kc/log")" 0
: > "$WORK/kc/log"
PATH="$WORK/kcbin:$PATH" KC_LOG="$WORK/kc/log" KC_FIX="$WORK/kc" \
  "$CLI" keycloak configure >"$WORK/out" 2>"$WORK/err" </dev/null || true
expect_eq "keycloak configure listed the clients (the AI client was seen)" \
  "$(jq -sr '[.[] | select(.m == "GET" and .p == "/admin/realms/portcullis/clients?max=-1")] | length > 0' "$WORK/kc/log")" true
expect_eq "keycloak configure: no write to the portcullis-ai client or the mcp:* scope" \
  "$(jq -sc '[.[] | select(.m != "GET") | select((.p | test("ai-uuid|mcp-id")) or (.b | test("portcullis-ai|mcp:")))] | map(.m + " " + .p)' "$WORK/kc/log")" '[]'
expect_eq "keycloak configure: realm offline bounds + refresh-token settings pushed" \
  "$(jq -sc '[.[] | select(.m == "PUT" and .p == "/admin/realms/portcullis") | .b | fromjson
      | select(has("revokeRefreshToken")) | {offlineSessionIdleTimeout, offlineSessionMaxLifespanEnabled, offlineSessionMaxLifespan, revokeRefreshToken, refreshTokenMaxReuse}] | unique' "$WORK/kc/log")" \
  '[{"offlineSessionIdleTimeout":2592000,"offlineSessionMaxLifespanEnabled":true,"offlineSessionMaxLifespan":7776000,"revokeRefreshToken":false,"refreshTokenMaxReuse":0}]'
expect_eq "keycloak configure: the amr check walks the new browser flow (a portcullis-method without config warned, x509 not)" \
  "$(grep -c 'portcullis-universal/portcullis-method has no authenticator config' "$WORK/err"):$(grep -c 'portcullis-universal/portcullis-x509' "$WORK/err")" "1:0"
expect_eq "keycloak configure: x509-config pushed onto the portcullis-x509 execution's config" \
  "$(jq -sc '[.[] | select(.m == "PUT" and .p == "/admin/realms/portcullis/authentication/config/x509-id") | .b | fromjson | .config["x509-cert-auth.confirmation-page-disallowed"]]' "$WORK/kc/log")" '["true"]'
# x509_put <config id> — the method, reference, CA and CRL paths keycloak configure PUT there.
x509_put() { jq -sc --arg p "/admin/realms/portcullis/authentication/config/$1" '[.[] | select(.m == "PUT" and .p == $p) | .b | fromjson
    | {alias, m: .config["portcullis.method"], ref: .config["default.reference.value"], ca: .config["portcullis.ca"], crl: .config["x509-cert-auth.crl-relative-path"]}]' "$WORK/kc/log"; }
expect_eq "keycloak configure pushes x509-browser-config onto the browser execution and x509-config onto the YubiKey one (stubbed kc_get / kc_put)" \
  "$(x509_put x509-id) $(x509_put x509b-id)" \
  '[{"alias":"x509-config","m":"yubikey_cert","ref":"mtls","ca":"/opt/keycloak/conf/truststores/portcullis/portcullis-yubikey-ca.pem","crl":"http://vault:8200/v1/pki_int/crl##http://vault:8200/v1/pki_int/crl/delta"}] [{"alias":"x509-browser-config","m":"browser_cert","ref":"file","ca":"/opt/keycloak/conf/truststores/portcullis/portcullis-browser-ca.pem","crl":"http://vault:8200/v1/pki_file/crl##http://vault:8200/v1/pki_file/crl/delta"}]'
expect_eq "keycloak configure: an x509 config with another alias is left alone (warned)" \
  "$(x509_put x509c-id):$(grep -c 'x509 config operator-x509 is not one of' "$WORK/err")" '[]:1'
expect_eq "keycloak configure never touches the events config (no events request, no events keys in a realm PUT)" \
  "$(jq -sc '[.[] | select((.p | test("/events")) or (.m == "PUT" and .p == "/admin/realms/portcullis" and (.b | fromjson | keys | any(test("^(events|enabledEventTypes|adminEvents)")))))] | length' "$WORK/kc/log")" 0
expect_eq "keycloak configure: realm PUT has brute force (D6) and an empty acr.loa.map" \
  "$(jq -sc '[.[] | select(.m == "PUT" and .p == "/admin/realms/portcullis") | .b | fromjson
      | select(has("bruteForceProtected")) | {bruteForceProtected, failureFactor, waitIncrementSeconds, maxFailureWaitSeconds, permanentLockout, loa: .attributes["acr.loa.map"]}] | unique' "$WORK/kc/log")" \
  '[{"bruteForceProtected":true,"failureFactor":10,"waitIncrementSeconds":60,"maxFailureWaitSeconds":900,"permanentLockout":false,"loa":"{}"}]'
expect_eq "keycloak configure: forward-auth client PUT drops default.acr.values" \
  "$(jq -sc '[.[] | select(.m == "PUT" and .p == "/admin/realms/portcullis/clients/fwd-uuid") | .b | fromjson | .attributes["default.acr.values"] // "none"] | unique' "$WORK/kc/log")" '[""]'
expect_eq "keycloak configure: stock webauthn-register (two-factor) required action disabled" \
  "$(jq -sc '[.[] | select(.m == "PUT" and .p == "/admin/realms/portcullis/authentication/required-actions/webauthn-register") | .b | fromjson | .enabled] | unique' "$WORK/kc/log")" '[false]'
expect_eq "keycloak configure (stub admin API): the impersonation mapper POSTed onto the acr scope, the disabled notice action enabled (never registered)" \
  "$(jq -sc '[.[] | select(.m != "GET") | select(.p | test("acr-id/protocol-mappers|required-actions/portcullis-impersonation-notice")) | .m + " " + .p + " " + (.b | fromjson | .protocolMapper // (.enabled | tostring))]' "$WORK/kc/log")" \
  '["POST /admin/realms/portcullis/client-scopes/acr-id/protocol-mappers/models oidc-amr-mapper","POST /admin/realms/portcullis/client-scopes/acr-id/protocol-mappers/models portcullis-impersonation","PUT /admin/realms/portcullis/authentication/required-actions/portcullis-impersonation-notice true"]'
expect_eq "keycloak configure (stub admin API): the missing let-through action registered, then enabled last (priority 1000, never a default action)" \
  "$(jq -sc '[.[] | select(.m != "GET") | select((.p | endswith("/required-actions/portcullis-let-through")) or ((.p | endswith("/register-required-action")) and (.b | fromjson | .providerId) == "portcullis-let-through")) | .m + " " + (.p | sub(".*/"; "")) + " " + (.b | fromjson | if .priority then "\(.enabled) \(.defaultAction) \(.priority) \(.name)" else .name end)]' "$WORK/kc/log")" \
  '["POST register-required-action Let through","PUT portcullis-let-through true false 1000 Let through"]'
expect_eq "realm-export: requiredActions has exactly the pinned portcullis-let-through entry (KC_LET_THROUGH)" \
  "$(jq -cS '[.requiredActions[] | select(.alias == "portcullis-let-through" or .providerId == "portcullis-let-through")]' "$HERE/../keycloak/realm-export.json")" \
  "$(sed -n "s/^KC_LET_THROUGH='\(.*\)'\$/\1/p" "$HERE/../scripts/lib/keycloak.sh" | jq -cS '[.]')"

# ── keycloak configure: the impersonation mapper and the notice action
# (contract §8, sign-in part 3; F5), with kc_get / kc_send stubbed ──
# imp_configure <mappers JSON> <required action JSON> — runs the two steps
# against the fixtures; prints one line per write "<METHOD> <path> <body>".
imp_configure() {
  (
    export KC_IMP_MAPPERS="$1" KC_IMP_RA="$2" KC_IMP_LOG="$WORK/imp-log"
    : > "$KC_IMP_LOG"
    # shellcheck disable=SC1091
    . "$HERE/../scripts/lib/common.sh"
    # shellcheck disable=SC1091
    . "$HERE/../scripts/lib/keycloak.sh"
    kc_get() {
      case "$1" in
        */client-scopes/acr-id/protocol-mappers/models)
          # A POST that "took" (KC_IMP_KEEP unset) shows up in the next GET.
          if [ -z "${KC_IMP_KEEP:-}" ] && grep -q '^POST .*/protocol-mappers/models' "$KC_IMP_LOG"; then
            jq -c '. + [{"name":"impersonation","protocolMapper":"portcullis-impersonation"}]' <<<"$KC_IMP_MAPPERS"
          else printf '%s' "$KC_IMP_MAPPERS"; fi ;;
        */authentication/required-actions/portcullis-impersonation-notice)
          if [ -z "${KC_IMP_KEEP:-}" ] && grep -q '^PUT .*/required-actions/' "$KC_IMP_LOG"; then
            grep '^PUT .*/required-actions/' "$KC_IMP_LOG" | tail -n1 | cut -d' ' -f3-
          else printf '%s' "$KC_IMP_RA"; fi ;;
        *) echo '{}' ;;
      esac
    }
    kc_send() { printf '%s %s %s\n' "$1" "$2" "$(jq -cS . 2>/dev/null)" >> "$KC_IMP_LOG"; if [ "$1" = POST ]; then echo 201; else echo 204; fi; }
    rc=0
    ( _kc_impersonation_mapper acr-id >/dev/null 2>&1 ) || rc=$?
    [ "$rc" = 0 ] || { cat "$KC_IMP_LOG"; echo "mapper exit $rc"; exit 0; }
    ( _kc_impersonation_notice >/dev/null 2>&1 ) || rc=$?
    cat "$KC_IMP_LOG"
    [ "$rc" = 0 ] || echo "notice exit $rc"
  )
}
R=/portcullis
IMP_RA_ON='{"alias":"portcullis-impersonation-notice","name":"Impersonation notice","providerId":"portcullis-impersonation-notice","enabled":true,"defaultAction":false,"priority":90,"config":{}}'
expect_eq "keycloak configure ensures the impersonation mapper on acr (once, by protocolMapper) and the required action (stubbed kc_get / kc_send): no mapper, the action disabled at another priority → mapper POSTed, action enabled at 90" \
  "$(imp_configure '[{"name":"amr","protocolMapper":"oidc-amr-mapper"}]' "$(jq -c '.enabled = false | .priority = 120' <<<"$IMP_RA_ON")")" \
  "POST $R/client-scopes/acr-id/protocol-mappers/models {\"config\":{\"access.token.claim\":\"true\",\"id.token.claim\":\"true\",\"userinfo.token.claim\":\"true\"},\"name\":\"impersonation\",\"protocol\":\"openid-connect\",\"protocolMapper\":\"portcullis-impersonation\"}
PUT $R/authentication/required-actions/portcullis-impersonation-notice {\"alias\":\"portcullis-impersonation-notice\",\"config\":{},\"defaultAction\":false,\"enabled\":true,\"name\":\"Impersonation notice\",\"priority\":90,\"providerId\":\"portcullis-impersonation-notice\"}"
expect_eq "keycloak configure fails, without registering or PUTting it, when the realm lacks the notice action (a fresh realm import has it)" \
  "$(imp_configure '[{"protocolMapper":"portcullis-impersonation"}]' '' | tail -n1):$(imp_configure '[{"protocolMapper":"portcullis-impersonation"}]' '{}' | grep -c required-action || true)" \
  "notice exit 1:0"
expect_eq "keycloak configure: a mapper with protocolMapper portcullis-impersonation (any name) and the enabled action → no write" \
  "$(imp_configure '[{"name":"amr","protocolMapper":"oidc-amr-mapper"},{"name":"renamed","protocolMapper":"portcullis-impersonation"}]' "$IMP_RA_ON")" ""
expect_eq "keycloak configure: the action registered but disabled (or a default action) → one PUT, no registration" \
  "$(imp_configure '[{"protocolMapper":"portcullis-impersonation"}]' "$(jq -c '.enabled = false' <<<"$IMP_RA_ON")" | cut -d' ' -f1-2):$(imp_configure '[{"protocolMapper":"portcullis-impersonation"}]' "$(jq -c '.defaultAction = true' <<<"$IMP_RA_ON")" | jq -Rr 'split(" ")[2:] | join(" ") | fromjson | .defaultAction')" \
  "PUT $R/authentication/required-actions/portcullis-impersonation-notice:false"
# Fail closed (contract §8.1): configure stops (non-zero) when the mapper
# or the action isn't there afterwards.
expect_eq "keycloak configure fails when the impersonation mapper POST doesn't take (the acr scope still lacks it)" \
  "$(KC_IMP_KEEP=1 imp_configure '[]' "$IMP_RA_ON" | tail -n1)" "mapper exit 1"
expect_eq "keycloak configure fails when the acr scope's mappers can't be read (never 'present')" \
  "$(imp_configure '' "$IMP_RA_ON")" "mapper exit 1"
expect_eq "keycloak configure fails with two portcullis-impersonation mappers on acr" \
  "$(imp_configure '[{"protocolMapper":"portcullis-impersonation"},{"name":"x","protocolMapper":"portcullis-impersonation"}]' "$IMP_RA_ON")" "mapper exit 1"
expect_eq "keycloak configure fails when the notice action is still missing or disabled afterwards" \
  "$(KC_IMP_KEEP=1 imp_configure '[{"protocolMapper":"portcullis-impersonation"}]' "$(jq -c '.enabled = false' <<<"$IMP_RA_ON")" | tail -n1):$(KC_IMP_KEEP=1 imp_configure '[{"protocolMapper":"portcullis-impersonation"}]' '' | tail -n1)" \
  "notice exit 1:notice exit 1"
expect_eq "keycloak configure's impersonation steps never touch the events config" \
  "$(imp_configure '[]' '' | grep -c events || true)" 0

# ── status: the realm's passkey policy (contract §8.1 "Passkey kinds"),
# with kc_get stubbed: a drifted one fails status (a ✗ line, --json
# keycloak.passkey_policy, the textfile gauge) ──
PK_REALM_OK='{"realm":"portcullis","webAuthnPolicyPasswordlessAttestationConveyancePreference":"direct","webAuthnPolicyPasswordlessAuthenticatorAttachment":"not specified","webAuthnPolicyPasswordlessRequireResidentKey":"Yes","webAuthnPolicyPasswordlessUserVerificationRequirement":"required","otpPolicyType":"totp","otpPolicyAlgorithm":"HmacSHA1","otpPolicyDigits":6,"otpPolicyPeriod":30,"otpPolicyLookAheadWindow":1,"otpPolicyCodeReusable":false,"otpPolicyInitialCounter":0}'
# pk_status <realm JSON> <two-factor action enabled> <json|text|textfile> — status_run's output, then "rc <n>".
pk_status() {
  (
    export PK_REALM="$1" PK_2FA="$2" KEYCLOAK_ADMIN_PASSWORD=stub CONTAINER_RUNTIME=docker
    export PK_OTP_RA="${PK_OTP_RA-true}" PK_OTP_AGE="${PK_OTP_AGE-300}" PK_CLOCK="${PK_CLOCK:-true}" PK_OTP_DEFAULT="${PK_OTP_DEFAULT:-false}" PK_OTP_PRIO="${PK_OTP_PRIO:-}"
    for l in common keycloak status ${PK_HOST:+worker host}; do
      # shellcheck disable=SC1090
      . "$HERE/../scripts/lib/$l.sh"
    done
    # PK_HOST: host care's files under the he() scratch tree.
    if [ -n "${PK_HOST:-}" ]; then
      export PORTCULLIS_ROOT="$HE/root" PORTCULLIS_HOME="$HE/root" HE_LOG="$HE/log"
      # shellcheck disable=SC2034  # read by host.sh
      HOST_ETC_DIR="$HE_ETC" HOST_BIN="$HE_INSTALLED"
    fi
    dc() { echo '{"Service":"keycloak","State":"running","Health":"healthy","Status":"Up"}'; }
    vault_health_code() { echo 200; }
    vault_admin_env() { return 1; }
    rt_health() { echo healthy; }
    proxy_dns_shadows() { :; }
    domains_status_lines() { :; }
    _st_mcp_refusing() { :; }
    kc_login() { :; }
    metrics_textfile_write() { cat; }
    status_clock_synced() { echo "$PK_CLOCK"; }
    kc_get() {
      case "$1" in
        /portcullis) printf '%s' "$PK_REALM" ;;
        /portcullis/users/count) echo 3 ;;
        "/portcullis/clients?clientId=portcullis-forward-auth") echo '[{"id":"fwd"}]' ;;
        /portcullis/authentication/required-actions/webauthn-register-passwordless) echo '{"alias":"webauthn-register-passwordless","enabled":true}' ;;
        /portcullis/authentication/required-actions/webauthn-register) printf '{"alias":"webauthn-register","enabled":%s}' "$PK_2FA" ;;
        /portcullis/authentication/required-actions/CONFIGURE_TOTP|/portcullis/authentication/required-actions/delete_credential)
          a="${1##*/}"; p=85; [ "$a" = CONFIGURE_TOTP ] || p=100
          [ -z "$PK_OTP_RA" ] || printf '{"alias":"%s","enabled":%s,"defaultAction":%s,"priority":%s}' "$a" "$PK_OTP_RA" "$PK_OTP_DEFAULT" "${PK_OTP_PRIO:-$p}" ;;
        /portcullis/authentication/required-actions/*/config) printf '{"config":{"max_auth_age":"%s"}}' "$PK_OTP_AGE" ;;
        *) echo '{}' ;;
      esac
    }
    rc=0
    case "$3" in
      json) status_run true || rc=$? ;;
      textfile) status_textfile || rc=$? ;;
      *) status_run false 2>&1 || rc=$? ;;
    esac
    echo "rc $rc"
  )
}
expect_eq "status --json: the wanted passkey policy → ok, status ok" \
  "$(pk_status "$PK_REALM_OK" false json | jq -c 'select(type == "object") | [.ok, .keycloak.passkey_policy]')" '[true,{"ok":true,"problems":[]}]'
expect_eq "status: the wanted passkey policy → a ✓ line, exit 0" \
  "$(pk_status "$PK_REALM_OK" false text | grep -c '✓ passkey policy: direct attestation'):$(pk_status "$PK_REALM_OK" false text | tail -n1)" "1:rc 0"
PK_REALM_BAD="$(jq -c '.webAuthnPolicyPasswordlessAttestationConveyancePreference = "none" | .webAuthnPolicyPasswordlessAuthenticatorAttachment = "cross-platform"' <<<"$PK_REALM_OK")"
expect_eq "status: attestation none / cross-platform (the test server's drift) → a ✗ line naming both, exit 1" \
  "$(pk_status "$PK_REALM_BAD" false text | grep -F '✗' | sed 's/\x1b\[[0-9;]*m//g'):$(pk_status "$PK_REALM_BAD" false text | tail -n1)" \
  "  ✗ passkey policy: attestation none (wanted direct), attachment cross-platform (wanted not specified) — new passkeys can't be told apart; run ./portcullis keycloak configure:rc 1"
expect_eq "status --json: a drifted policy → ok false, the problems listed" \
  "$(pk_status "$PK_REALM_BAD" false json | jq -c 'select(type == "object") | [.ok, .keycloak.passkey_policy]')" \
  '[false,{"ok":false,"problems":["attestation none (wanted direct)","attachment cross-platform (wanted not specified)"]}]'
expect_eq "status --json: resident key / UV unset, the two-factor webauthn-register on → each a problem" \
  "$(pk_status "$(jq -c 'del(.webAuthnPolicyPasswordlessRequireResidentKey) | .webAuthnPolicyPasswordlessUserVerificationRequirement = "preferred"' <<<"$PK_REALM_OK")" true json | jq -c 'select(type == "object") | .keycloak.passkey_policy.problems')" \
  '["resident key unset (wanted Yes)","user verification preferred (wanted required)","required action webauthn-register enabled (wanted disabled)"]'
expect_eq "status --json: an unreadable realm or action → not ok (fail closed)" \
  "$(pk_status '' '"x"' json | jq -c 'select(type == "object") | .keycloak.passkey_policy.problems')" \
  "[\"the realm can't be read\",\"required action webauthn-register can't be read\"]"
expect_eq "status --textfile: portcullis_keycloak_passkey_policy_ok 1 / 0" \
  "$(pk_status "$PK_REALM_OK" false textfile | grep '^portcullis_keycloak_passkey_policy_ok '):$(pk_status "$PK_REALM_BAD" false textfile | grep '^portcullis_keycloak_passkey_policy_ok ')" \
  "portcullis_keycloak_passkey_policy_ok 1:portcullis_keycloak_passkey_policy_ok 0"
# ── status: the OTP policy and the authenticator-app actions (contract §8.1
# "Authenticator-app codes", T23) and the clock ──
expect_eq "status --json: the wanted OTP policy and actions → otp_policy ok; clock synced true" \
  "$(pk_status "$PK_REALM_OK" false json | jq -c 'select(type == "object") | [.ok, .keycloak.otp_policy, .system.clock_synced]')" '[true,{"ok":true,"problems":[]},true]'
expect_eq "status: the OTP line" \
  "$(pk_status "$PK_REALM_OK" false text | grep -c '✓ authenticator codes: HmacSHA1, 6 digits, 30 s, one step of drift, no reuse; 5-minute sign-in to add or remove')" 1
OTP_BAD="$(jq -c '.otpPolicyDigits = 8 | .otpPolicyCodeReusable = true | del(.otpPolicyAlgorithm)' <<<"$PK_REALM_OK")"
expect_eq "status --json: a drifted OTP policy → one named problem per setting, status fails" \
  "$(pk_status "$OTP_BAD" false json | jq -c 'select(type == "object") | [.ok, .keycloak.otp_policy]')" \
  '[false,{"ok":false,"problems":["otpPolicyAlgorithm unset (wanted HmacSHA1)","otpPolicyDigits 8 (wanted 6)","otpPolicyCodeReusable true (wanted false)"]}]'
expect_eq "status: a drifted OTP policy → a ✗ line, exit 1" \
  "$(pk_status "$OTP_BAD" false text | grep -F '✗ authenticator codes' | sed 's/\x1b\[[0-9;]*m//g'):$(pk_status "$OTP_BAD" false text | tail -n1)" \
  "  ✗ authenticator codes: otpPolicyAlgorithm unset (wanted HmacSHA1), otpPolicyDigits 8 (wanted 6), otpPolicyCodeReusable true (wanted false) — run ./portcullis keycloak configure:rc 1"
expect_eq "status --json: the actions disabled, max_auth_age 600 → named problems" \
  "$(PK_OTP_RA=false PK_OTP_AGE=600 pk_status "$PK_REALM_OK" false json | jq -c 'select(type == "object") | .keycloak.otp_policy.problems')" \
  '["required action CONFIGURE_TOTP disabled (wanted enabled)","CONFIGURE_TOTP max_auth_age 600 (wanted 300)","required action delete_credential disabled (wanted enabled)","delete_credential max_auth_age 600 (wanted 300)"]'
expect_eq "status --json: a default action, another priority → named problems (T12-L1)" \
  "$(PK_OTP_DEFAULT=true PK_OTP_PRIO=10 pk_status "$PK_REALM_OK" false json | jq -c 'select(type == "object") | .keycloak.otp_policy.problems')" \
  '["required action CONFIGURE_TOTP is a default action (wanted not)","required action CONFIGURE_TOTP priority 10 (wanted 85)","required action delete_credential is a default action (wanted not)","required action delete_credential priority 10 (wanted 100)"]'
expect_eq "status --json: the actions missing → problems (fail closed)" \
  "$(PK_OTP_RA='' pk_status "$PK_REALM_OK" false json | jq -c 'select(type == "object") | .keycloak.otp_policy.problems')" \
  '["required action CONFIGURE_TOTP missing (wanted enabled)","required action delete_credential missing (wanted enabled)"]'
expect_eq "status --json: an unreadable realm → the OTP policy not ok" \
  "$(pk_status '' false json | jq -c 'select(type == "object") | .keycloak.otp_policy.problems[0]')" "\"the realm can't be read\""
expect_eq "status --textfile: portcullis_keycloak_otp_policy_ok 1 / 0" \
  "$(pk_status "$PK_REALM_OK" false textfile | grep '^portcullis_keycloak_otp_policy_ok '):$(pk_status "$OTP_BAD" false textfile | grep '^portcullis_keycloak_otp_policy_ok ')" \
  "portcullis_keycloak_otp_policy_ok 1:portcullis_keycloak_otp_policy_ok 0"
expect_eq "status: a clock that isn't synchronised is a warning, never a problem (exit 0); --json false" \
  "$(PK_CLOCK=false pk_status "$PK_REALM_OK" false text | grep -c "! the clock isn't synchronised: authenticator-app codes fail"):$(PK_CLOCK=false pk_status "$PK_REALM_OK" false text | tail -n1):$(PK_CLOCK=false pk_status "$PK_REALM_OK" false json | jq -c 'select(type == "object") | [.ok, .system.clock_synced]')" \
  "1:rc 0:[true,false]"
expect_eq "status --json: clock unknown → \"unknown\"; textfile: the clock gauge 1 / 0, absent when unknown" \
  "$(PK_CLOCK=unknown pk_status "$PK_REALM_OK" false json | jq -c 'select(type == "object") | .system.clock_synced'):$(pk_status "$PK_REALM_OK" false textfile | grep '^portcullis_system_clock_synced '):$(PK_CLOCK=false pk_status "$PK_REALM_OK" false textfile | grep '^portcullis_system_clock_synced '):$(PK_CLOCK=unknown pk_status "$PK_REALM_OK" false textfile | grep -c '^portcullis_system_clock_synced ' || true)" \
  '"unknown":portcullis_system_clock_synced 1:portcullis_system_clock_synced 0:0'

# ── status: the Host block never changes its exit status (plan 02 Task 5;
# hs_on and he() are from the host status section above) ──
hs_on; rm -f "$HE_ETC/config.json"
HS_OFF="$(PK_HOST=1 pk_status "$PK_REALM_OK" false text)"
expect_eq "status_host_off_one_line: one exact line, no Host header, exit 0" \
  "$(printf '%s\n' "$HS_OFF" | grep -ci 'host care'):$(printf '%s\n' "$HS_OFF" | grep -cxF '  · host care is off (./portcullis host enable)'):$(printf '%s\n' "$HS_OFF" | grep -cx Host || true):$(printf '%s\n' "$HS_OFF" | tail -n1)" "1:1:0:rc 0"
hs_on; hs_edit '.checks |= map(.severity = "critical") | .reboot.hold = {since: "2026-03-29T01:21:40Z", why: "x"} | .written_at = "2026-01-01T00:00:00Z"'
HS_CRIT="$(PK_HOST=1 pk_status "$PK_REALM_OK" false text)"
expect_eq "status_host_critical_does_not_fail_status: the block shows it, exit 0" \
  "$(printf '%s\n' "$HS_CRIT" | grep -cx Host):$(printf '%s\n' "$HS_CRIT" | grep -c '✗ os_eol'):$(printf '%s\n' "$HS_CRIT" | tail -n1)" "1:1:rc 0"
HS_SJ="$(PK_HOST=1 pk_status "$PK_REALM_OK" false json)"
expect_eq "status_host_critical_does_not_fail_status: --json ok and problems untouched" \
  "$(printf '%s\n' "$HS_SJ" | sed '$d' | jq -c '[.ok, .problems, (.host.problems | length > 9)]'):$(printf '%s\n' "$HS_SJ" | tail -n1)" '[true,0,true]:rc 0'
he 'cmd_host status --json'
expect_eq "status_json_has_host: the same object as host status --json" \
  "$(printf '%s\n' "$HS_SJ" | sed '$d' | jq -cS .host)" "$(printf '%s' "$OUT" | jq -cS .)"

# ── realm-export.json: the sign-in flows of contract §8.1 (D6) ──
RX="$HERE/../keycloak/realm-export.json"
# flow <alias> — "<requirement> <authenticator or flowAlias>" per execution, by priority.
flow() { jq -c --arg a "$1" '[.authenticationFlows[] | select(.alias == $a) | .authenticationExecutions | sort_by(.priority)[]
    | .requirement + " " + (.authenticator // .flowAlias)]' "$RX"; }
# cfg <alias> <execution> — the config of an execution (authenticator or flowAlias) of a flow.
cfg() { jq -c --arg a "$1" --arg e "$2" '.authenticatorConfig as $c | [.authenticationFlows[] | select(.alias == $a) | .authenticationExecutions[]
    | select((.authenticator // .flowAlias) == $e) | .authenticatorConfig as $n | $c[] | select(.alias == $n) | .config][0]' "$RX"; }
expect_eq "realm export: portcullis-universal is REQUIRED portcullis-authenticate + REQUIRED portcullis-directory-only + REQUIRED portcullis-template" \
  "$(flow portcullis-universal)" '["REQUIRED portcullis-authenticate","REQUIRED portcullis-directory-only","REQUIRED portcullis-template"]'
# Directory people only (contract §8.1): every top-level flow that can give
# a person a session runs the check REQUIRED right after the account is
# known; the direct grant and reset-credentials bindings are export flows.
expect_eq "realm export: the invite first login links an existing user, then directory people only" \
  "$(flow portcullis-invite-link)" '["REQUIRED idp-detect-existing-broker-user","REQUIRED idp-auto-link","REQUIRED portcullis-directory-only"]'
# The check comes after every credential step (as in the browser flow): a
# refusal never tells a caller without the credentials which kind of
# account (local, directory, none) a username is.
expect_eq "realm export: portcullis-direct-grant = Keycloak's steps, then directory people only once the credentials are checked" \
  "$(flow portcullis-direct-grant) $(flow portcullis-direct-grant-otp)" \
  '["REQUIRED direct-grant-validate-username","REQUIRED direct-grant-validate-password","CONDITIONAL portcullis-direct-grant-otp","REQUIRED portcullis-directory-only"] ["REQUIRED conditional-user-configured","REQUIRED direct-grant-validate-otp"]'
expect_eq "realm export: portcullis-reset-credentials = deny (the same answer for every username), then directory people only" \
  "$(flow portcullis-reset-credentials)" '["REQUIRED deny-access-authenticator","REQUIRED portcullis-directory-only"]'
expect_eq "realm export: in every flow portcullis-directory-only comes after all the identifying / credential steps" \
  "$(jq -c '[.authenticationFlows[] | select(.topLevel and .alias != "portcullis-registration-flow")
      | (.authenticationExecutions | sort_by(.priority) | map(.authenticator // .flowAlias)) as $e
      | [.alias, ($e | index("portcullis-directory-only")), ($e | length)]]' "$RX")" \
  '[["portcullis-universal",1,3],["portcullis-invite-link",2,3],["portcullis-invite-session",0,5],["portcullis-direct-grant",3,4],["portcullis-reset-credentials",1,2]]'
expect_eq "realm export: the bindings (browser, direct grant, reset credentials) and reset off" \
  "$(jq -c '[.browserFlow, .directGrantFlow, .resetCredentialsFlow, .resetPasswordAllowed, .registrationAllowed]' "$RX")" \
  '["portcullis-universal","portcullis-direct-grant","portcullis-reset-credentials",false,false]'
expect_eq "realm export: every top-level flow but registration runs portcullis-directory-only, REQUIRED, once" \
  "$(jq -c '[.authenticationFlows[] | select(.topLevel and .alias != "portcullis-registration-flow")
      | [.alias, ([.authenticationExecutions[] | select(.authenticator == "portcullis-directory-only") | .requirement])]]' "$RX")" \
  '[["portcullis-universal",["REQUIRED"]],["portcullis-invite-link",["REQUIRED"]],["portcullis-invite-session",["REQUIRED"]],["portcullis-direct-grant",["REQUIRED"]],["portcullis-reset-credentials",["REQUIRED"]]]'
expect_eq "keycloak configure syncs every top-level flow but registration and pins the direct grant / reset bindings" \
  "$(PORTCULLIS_LIB="$HERE/../scripts/lib" bash -c 'source "$PORTCULLIS_LIB/keycloak.sh" 2>/dev/null; printf "%s|%s" "$KC_EXPORT_FLOWS" "$KC_PINNED_BINDINGS"')" \
  "$(jq -r '[.authenticationFlows[] | select(.topLevel and .alias != "portcullis-registration-flow") | .alias] | join(" ")' "$RX")|directGrantFlow:portcullis-direct-grant resetCredentialsFlow:portcullis-reset-credentials"
expect_eq "realm export: portcullis-universal is the browser flow" "$(jq -r .browserFlow "$RX")" portcullis-universal
expect_eq "realm export: portcullis-authenticate = cookie | invite redirector | portcullis-signin" \
  "$(flow portcullis-authenticate)" '["ALTERNATIVE auth-cookie","ALTERNATIVE identity-provider-redirector","ALTERNATIVE portcullis-signin"]'
expect_eq "realm export: portcullis-signin = x509 | x509 | passkey sub-flow | password form | authenticator code" \
  "$(flow portcullis-signin)" '["ALTERNATIVE portcullis-x509","ALTERNATIVE portcullis-x509","ALTERNATIVE portcullis-signin-passkey","ALTERNATIVE portcullis-password-form","ALTERNATIVE portcullis-otp"]'
expect_eq "realm-export: portcullis-signin = x509 (x509-config, mtls, yubikey CA), x509 (x509-browser-config, file, browser CA), passkey sub-flow, password form, authenticator code (otp-config, otp), in that order" \
  "$(jq -c '.authenticatorConfig as $c | [.authenticationFlows[] | select(.alias == "portcullis-signin") | .authenticationExecutions | sort_by(.priority)[]
      | (.authenticatorConfig // "") as $n | [.priority, (.authenticator // .flowAlias), $n,
         ([$c[] | select(.alias == $n) | .config | .["default.reference.value"], .["portcullis.method"], .["portcullis.ca"]] | map(. // "") | join(" "))]]' "$RX")" \
  '[[10,"portcullis-x509","x509-config","mtls yubikey_cert /opt/keycloak/conf/truststores/portcullis/portcullis-yubikey-ca.pem"],[20,"portcullis-x509","x509-browser-config","file browser_cert /opt/keycloak/conf/truststores/portcullis/portcullis-browser-ca.pem"],[30,"portcullis-signin-passkey","",""],[40,"portcullis-password-form","password-config","pwd  "],[50,"portcullis-otp","otp-config","otp  "]]'
expect_eq "realm-export: each x509 config's CRL paths name only its own mount" \
  "$(jq -c '[.authenticatorConfig[] | select(.config | has("portcullis.method")) | {(.alias): .config["x509-cert-auth.crl-relative-path"]}] | add' "$RX")" \
  '{"x509-config":"http://vault:8200/v1/pki_int/crl##http://vault:8200/v1/pki_int/crl/delta","x509-browser-config":"http://vault:8200/v1/pki_file/crl##http://vault:8200/v1/pki_file/crl/delta"}'
expect_eq "realm-export: both x509 configs check CRLs, abort on a stale CRL and keep the same X.509 settings" \
  "$(jq -c '[.authenticatorConfig[] | select(.config | has("portcullis.method")) | .config
      | del(.["portcullis.method"], .["portcullis.ca"], .["default.reference.value"], .["x509-cert-auth.crl-relative-path"])] | (unique | length), .[0]["x509-cert-auth.crl-checking-enabled"], .[0]["x509-cert-auth-crl-abort-if-non-updated"]' "$RX" | tr '\n' ' ')" '1 "true" "true" '
expect_eq "realm-export: events LOGIN, LOGIN_ERROR, IMPERSONATE, UPDATE_CREDENTIAL, REMOVE_CREDENTIAL, expiration 31536000" \
  "$(jq -c '[.eventsEnabled, (.enabledEventTypes | sort), .eventsExpiration]' "$RX")" '[true,["IMPERSONATE","LOGIN","LOGIN_ERROR","REMOVE_CREDENTIAL","UPDATE_CREDENTIAL"],31536000]'
expect_eq "realm-export: requiredActions has exactly the pinned portcullis-impersonation-notice entry; enabledEventTypes ⊇ LOGIN, LOGIN_ERROR, IMPERSONATE; no clientScopes" \
  "$(jq -cS '[.requiredActions[] | select(.alias == "portcullis-impersonation-notice" or .providerId == "portcullis-impersonation-notice")]' "$RX"):$(jq '.enabledEventTypes | contains(["LOGIN","LOGIN_ERROR","IMPERSONATE"])' "$RX"):$(jq 'has("clientScopes")' "$RX")" \
  "$(jq -cS '[.]' <<<'{"alias":"portcullis-impersonation-notice","name":"Impersonation notice","providerId":"portcullis-impersonation-notice","enabled":true,"defaultAction":false,"priority":90,"config":{}}'):true:false"
expect_eq "realm-export: the OTP policy (contract §8.1 \"Authenticator-app codes\")" \
  "$(jq -c '[.otpPolicyType, .otpPolicyAlgorithm, .otpPolicyDigits, .otpPolicyPeriod, .otpPolicyLookAheadWindow, .otpPolicyCodeReusable, .otpPolicyInitialCounter]' "$RX")" \
  '["totp","HmacSHA1",6,30,1,false,0]'
expect_eq "realm-export: CONFIGURE_TOTP (85) and delete_credential (100) enabled, never default, max_auth_age 300; the passkey action at 80, the notice at 90" \
  "$(jq -c '[.requiredActions[] | select(.alias | IN("webauthn-register-passwordless", "CONFIGURE_TOTP", "portcullis-impersonation-notice", "delete_credential"))
      | [.alias, .providerId, .enabled, .defaultAction, .priority, (.config.max_auth_age // null)]] | sort_by(.[4])' "$RX")" \
  '[["webauthn-register-passwordless","webauthn-register-passwordless",true,false,80,null],["CONFIGURE_TOTP","CONFIGURE_TOTP",true,false,85,"300"],["portcullis-impersonation-notice","portcullis-impersonation-notice",true,false,90,null],["delete_credential","delete_credential",true,false,100,"300"]]'
expect_eq "realm-export: no impersonation mapper anywhere (keycloak configure adds it, F5)" \
  "$(jq '[.. | objects | select(.protocolMapper? == "portcullis-impersonation")] | length' "$RX")" 0
expect_eq "realm export: portcullis-signin-passkey = REQUIRED portcullis-passkey + one CONDITIONAL sub-flow per kind" \
  "$(flow portcullis-signin-passkey)" '["REQUIRED portcullis-passkey","CONDITIONAL portcullis-passkey-security-key","CONDITIONAL portcullis-passkey-device","CONDITIONAL portcullis-passkey-synced"]'
for k in security-key:security_key:hwk device:passkey_device:dpk synced:passkey_synced:spk; do
  IFS=: read -r sub kind amr <<<"$k"
  expect_eq "realm export: portcullis-passkey-$sub = kind condition + portcullis-method" \
    "$(flow "portcullis-passkey-$sub")" '["REQUIRED portcullis-condition-passkey-kind","REQUIRED portcullis-method"]'
  expect_eq "realm export: portcullis-passkey-$sub condition kind $kind" \
    "$(cfg "portcullis-passkey-$sub" portcullis-condition-passkey-kind)" "{\"kind\":\"$kind\"}"
  expect_eq "realm export: portcullis-passkey-$sub method $kind, reference $amr" \
    "$(cfg "portcullis-passkey-$sub" portcullis-method | jq -c '{method, ref: .["default.reference.value"]}')" "{\"method\":\"$kind\",\"ref\":\"$amr\"}"
done
expect_eq "realm export: portcullis-x509 reference mtls, confirmation page disallowed" \
  "$(cfg portcullis-signin portcullis-x509 | jq -c '[.["default.reference.value"], .["x509-cert-auth.confirmation-page-disallowed"], .["x509-cert-auth.crl-checking-enabled"]]')" '["mtls","true","true"]'
expect_eq "realm export: portcullis-password-form reference pwd" \
  "$(cfg portcullis-signin portcullis-password-form | jq -r '.["default.reference.value"]')" pwd
expect_eq "no conditional-level-of-authentication anywhere" \
  "$(jq '[.. | strings | select(test("level-of-authentication|loa-"))] | length' "$RX")" 0
expect_eq "realm export: acr.loa.map is {}" "$(jq -r '.attributes["acr.loa.map"]' "$RX")" '{}'
expect_eq "every reference config has maxAge 36000" \
  "$(jq -c '[.authenticatorConfig[].config | select(has("default.reference.value")) | .["default.reference.maxAge"]] | unique' "$RX")" '["36000"]'
expect_eq "realm export: every amr of the browser and invite flows has a reference config" \
  "$(jq -c '[.authenticatorConfig[].config | .["default.reference.value"] // empty] | sort' "$RX")" '["dpk","file","hwk","inv","mtls","otp","pwd","spk"]'
expect_eq "realm export: the invite post-broker flow: directory people only, admit / deny, records inv, ends with portcullis-template" \
  "$(flow portcullis-invite-session)" '["REQUIRED portcullis-directory-only","CONDITIONAL portcullis-invite-client","CONDITIONAL portcullis-invite-deny","REQUIRED allow-access-authenticator","REQUIRED portcullis-template"]'
expect_eq "invite amr configs say inv" \
  "$(jq -c '.authenticatorConfig as $c | [.authenticationFlows[] | select(.alias | startswith("portcullis-invite")) | .authenticationExecutions[]
      | .authenticatorConfig // empty | . as $n | $c[] | select(.alias == $n) | .config | .["default.reference.value"] // empty]' "$RX")" '["inv"]'
expect_eq "realm export: the invite admit / deny sub-flows are unchanged" \
  "$(flow portcullis-invite-client) $(flow portcullis-invite-deny)" \
  '["REQUIRED conditional-client-scope","REQUIRED allow-access-authenticator"] ["REQUIRED conditional-sub-flow-executed","REQUIRED deny-access-authenticator"]'
expect_eq "bruteForceProtected true" \
  "$(jq -c '[.bruteForceProtected, .failureFactor, .waitIncrementSeconds, .maxFailureWaitSeconds, .permanentLockout]' "$RX")" '[true,10,60,900,false]'
expect_eq "realm export: passwordless policy direct, any attachment, resident key + UV required" \
  "$(jq -c '[.webAuthnPolicyPasswordlessAttestationConveyancePreference, .webAuthnPolicyPasswordlessAuthenticatorAttachment, .webAuthnPolicyPasswordlessRequireResidentKey, .webAuthnPolicyPasswordlessUserVerificationRequirement]' "$RX")" \
  '["direct","not specified","Yes","required"]'
expect_eq "keycloak configure's sign-in settings name the passwordless RP (Keycloak applies the policy only then) as the export does" \
  "$(PORTCULLIS_LIB="$HERE/../scripts/lib" bash -c 'source "$PORTCULLIS_LIB/keycloak.sh" 2>/dev/null; printf "%s" "$KC_REALM_SIGNIN_SETTINGS"' | jq -r .webAuthnPolicyPasswordlessRpEntityName)" \
  "$(jq -r .webAuthnPolicyPasswordlessRpEntityName "$RX")"
expect_eq "realm export: stock webauthn-register (two-factor) disabled, passwordless enabled" \
  "$(jq -c '[.requiredActions[] | select(.alias | startswith("webauthn-register")) | [.alias, .enabled]] | sort' "$RX")" '[["webauthn-register",false],["webauthn-register-passwordless",true]]'
expect_eq "realm export: forward-auth client has no default.acr.values" \
  "$(jq -c '.clients[] | select(.clientId == "portcullis-forward-auth") | .attributes | has("default.acr.values")' "$RX")" false
expect_eq "realm export: every authenticator config is used by exactly one execution" \
  "$(jq -c '[.authenticationFlows[].authenticationExecutions[].authenticatorConfig // empty] as $u | [.authenticatorConfig[].alias | . as $a | ($u | map(select(. == $a)) | length)] | unique' "$RX")" '[1]'
expect_eq "realm export: every sub-flow an execution names exists" \
  "$(jq -c '[.authenticationFlows[].alias] as $f | [.authenticationFlows[].authenticationExecutions[] | .flowAlias // empty | select(. as $x | $f | index($x) | not)]' "$RX")" '[]'

# ── docker-compose.yml: Keycloak is the portcullis-keycloak image ──
KC_SVC="$(awk '/^  keycloak:$/ {on = 1; next} on && /^  [a-z]/ {exit} on' "$HERE/../docker-compose.yml")"
# shellcheck disable=SC2016  # a literal ${KEYCLOAK_IMAGE:-...}
expect_eq 'compose keycloak image is ${KEYCLOAK_IMAGE:-ghcr.io/porelli/portcullis-keycloak:edge}' \
  "$(printf '%s\n' "$KC_SVC" | sed -n 's/^    image: //p')" '${KEYCLOAK_IMAGE:-ghcr.io/porelli/portcullis-keycloak:edge}'
expect_eq "keycloak mounts hub_data read-only at /hub-data" \
  "$(printf '%s\n' "$KC_SVC" | grep -cxF '      - hub_data:/hub-data:ro')" 1
expect_eq "keycloak command disables the impersonation feature (and no KC_FEATURES* env could re-enable it)" \
  "$(printf '%s\n' "$KC_SVC" | grep -cxF -- '      - --features-disabled=impersonation,ciba,token-exchange-standard'):$(printf '%s\n' "$KC_SVC" | grep -cE -- '--features(-enabled)?=.*(impersonation|ciba|token-exchange)' || true):$(cat "$HERE"/../docker-compose*.yml | grep -cE '^[[:space:]]*-?[[:space:]]*KC_FEATURES' || true)" "1:0:0"
# shellcheck disable=SC2016  # a literal ${PORTCULLIS_DOMAIN:-...}
expect_eq "keycloak gets PORTCULLIS_PORTAL_URL = the portal" \
  "$(printf '%s\n' "$KC_SVC" | sed -n 's/^      PORTCULLIS_PORTAL_URL: //p')" 'https://${PORTCULLIS_DOMAIN:-portcullis.local}/'
expect_eq "every forward-auth middleware's authResponseHeaders lists X-Forwarded-Impersonator and X-Forwarded-Impersonation" \
  "$(sed -n 's/^      traefik\.http\.middlewares\.\([a-z-]*\)\.forwardauth\.authResponseHeaders: \(.*\)$/\1 \2/p' "$HERE/../docker-compose.yml" \
      | while read -r mw hdrs; do
          # The sign-out guard hands on no identity (oauth2-proxy, its only
          # backend, reads none): exactly the landing page header.
          if [ "$mw" = portcullis-signout-guard ]; then
            [ "$hdrs" = X-Auth-Request-Redirect ] || echo "$mw: hands on more than X-Auth-Request-Redirect"
            continue
          fi
          if printf ',%s,' "$hdrs" | grep ',X-Forwarded-Impersonator,' >/dev/null && printf ',%s,' "$hdrs" | grep ',X-Forwarded-Impersonation,' >/dev/null; then
            echo "$mw"
          else echo "$mw: missing an impersonation header"; fi
        done | sort | tr '\n' ' ')" "portcullis-auth portcullis-auth-console portcullis-auth-ext portcullis-groups portcullis-groups-vpn "
# The login theme passes the extension's hints to the registration script.
expect_eq "theme: webauthn-register.ftl hands portcullisHints to webauthnRegister.js" \
  "$(grep -cF 'portcullisHints : ${(portcullisHints!"[]")?c}' "$HERE/../keycloak/themes/portcullis/login/webauthn-register.ftl" 2>/dev/null || echo 0)" 1
# The authenticator-app setup page (contract §8.1 "Authenticator-app codes"):
# a unique prefilled label, the apps named, the stock ids, hidden secret
# input and mode handling kept (the e2e hides the QR / key by id).
TOTP_FTL="$HERE/../keycloak/themes/portcullis/login/login-config-totp.ftl"
# shellcheck disable=SC2016  # literal FreeMarker
expect_eq "theme: login-config-totp.ftl prefills a unique label and names the apps" \
  "$(grep -cF 'value="${msg("portcullisTotpDeviceDefault")} ${.now?string("yyyy-MM-dd HH:mm:ss")}"' "$TOTP_FTL"):$(grep -c '"Google Authenticator", "Microsoft Authenticator", "Authy", "1Password", "Bitwarden", "FreeOTP", "Aegis"]' "$TOTP_FTL"):$(grep -cx 'portcullisTotpDeviceDefault=Authenticator' "$HERE/../keycloak/themes/portcullis/login/messages/messages_en.properties")" "1:1:1"
# shellcheck disable=SC2016  # literal FreeMarker
expect_eq "theme: login-config-totp.ftl keeps the stock QR / key ids, the hidden totpSecret and mode, totp / userLabel inputs" \
  "$(for n in 'id="kc-totp-secret-qr-code"' 'id="kc-totp-secret-key"' 'id="mode-manual"' 'name="totpSecret" value="${totp.totpSecret}"' 'name="mode" value="${mode}"' 'name="totp"' 'name="userLabel"' '<@passwordCommons.logoutOtherSessions/>' '<#if portcullisTotpReplace!false>'; do grep -cF -- "$n" "$TOTP_FTL"; done | tr '\n' ' ')" "1 1 1 1 1 1 1 1 1 "
expect_eq "theme: webauthnRegister.js asks for direct attestation and sets hints" \
  "$(grep -cE 'attestation = "direct"|publicKey\.hints = ' "$HERE/../keycloak/themes/portcullis/login/resources/js/webauthnRegister.js")" 2

# ── Hub startup race fix: init starts hub after lldap_service_account,
# up/upgrade restart hub only when the account changed ──
# Mock docker compose to track calls: config --services returns the service list,
# up/restart are logged. lldap_service_account is stubbed to return 0 (unchanged)
# or 1 (changed) based on a signal file.
mkdir -p "$WORK/dcbin"
DC_CALLS="$WORK/dc-calls"
cat > "$WORK/dcbin/docker" <<DCSTUB
#!/usr/bin/env bash
[ "\$1 \$3" = "version {{json .Server.Components}}" ] && { echo '[{"Name":"Engine","Version":"29.0.0"}]'; exit 0; }
if [ "\$1" != compose ]; then exit 0; fi
shift
# Skip --project-directory and its value
if [ "\$1" = "--project-directory" ]; then shift 2; fi
# Now \$1 should be the command (config, up, restart, etc.)
cmd="\$1"
shift
# Handle config --services specially
if [ "\$cmd" = "config" ] && [ "\$1" = "--services" ]; then
  printf 'vault\nlldap\nkeycloak\nhub\ntraefik\n'
  exit 0
fi
# For other commands, filter out -d, --build and --no-build, log the rest
args=""
while [ \$# -gt 0 ]; do
  case "\$1" in
    -d|--build|--no-build) shift; continue ;;
    *) args="\$args \$1"; shift ;;
  esac
done
printf '%s%s\n' "\$cmd" "\$args" >> "$DC_CALLS"
exit 0
DCSTUB
chmod +x "$WORK/dcbin/docker"
# Stub rt_health: returns "healthy" for vault/lldap/keycloak, "healthy" for hub (its image HEALTHCHECK).
cat > "$WORK/test-init-stub.sh" <<INITSTUB
rt_health() {
  case "\$1" in
    vault|lldap|keycloak|postgres) echo healthy ;;
    hub) echo healthy ;;
    *) echo missing ;;
  esac
}
wait_healthy() {
  local timeout="\$1"; shift
  for svc in "\$@"; do
    [ "\$(rt_health "\$svc")" = healthy ] || return 1
  done
}
# Stub the functions init_run calls that touch Vault/Keycloak/DNS.
vault_init() { :; }
pki_setup() { :; }
config_build_ca_bundle() { :; }
config_apply() { :; }
keycloak_configure() { :; }
oidc_register() { :; }
network_check() { :; }
stack_prepare() { :; }
sessions_restart_if_changed() { echo sessions_restart_if_changed >> "$DC_CALLS"; }
dns_setup() { [ \$# -eq 3 ] || { echo "dns_setup: want 3 arguments" >&2; return 1; }; }
dns_tighten_main() { wc -l < "$DC_CALLS" | tr -d " " > "$WORK/tighten-at"; }
config_init() { :; }
invite_create() { echo '{"url":"http://test","expires_at":"never"}'; }
lldap_service_account() {
  LLDAP_SA_CHANGED=false
  [ -f "\$LLDAP_ACCOUNT_CHANGED" ] && LLDAP_SA_CHANGED=true
  return 0
}
INITSTUB
# Source the common + stack libs with the stubs.
LLDAP_ACCOUNT_CHANGED="$WORK/lldap-changed"
rm -f "$LLDAP_ACCOUNT_CHANGED" "$DC_CALLS"
(
  export PATH="$WORK/dcbin:$PATH" LLDAP_ACCOUNT_CHANGED
  # shellcheck disable=SC1091
  . "$HERE/../scripts/lib/common.sh"
  # shellcheck disable=SC1091
  . "$WORK/test-init-stub.sh"
  # shellcheck disable=SC1091
  . "$HERE/../scripts/lib/stack.sh"
  # Call init_run (env_only=false, skip_dns=true, config_repo=false).
  init_run ci.example.org admin@ci.example.org none false true false >/dev/null 2>&1 || true
)
calls="$(cat "$DC_CALLS" 2>/dev/null || true)"
expect_eq "init: first up excludes hub" \
  "$(printf '%s\n' "$calls" | grep -c '^up.*vault.*lldap.*keycloak' || true)" 1
expect_eq "init: the session store's restart check runs before the first up" \
  "$(printf '%s\n' "$calls" | grep -E '^(sessions_restart_if_changed|up)' | head -n2 | paste -sd' ' - | cut -c1-30)" "sessions_restart_if_changed up"
expect_eq "init: first up does not include hub in the list" \
  "$(printf '%s\n' "$calls" | grep '^up' | head -1 | grep -c 'hub' || true)" 0
expect_eq "init: hub started after the service account step" \
  "$(printf '%s\n' "$calls" | grep -n 'up' | tail -1 | cut -d: -f1)" \
  "$(printf '%s\n' "$calls" | wc -l | tr -d ' ')"
expect_eq "init: second up is 'up hub'" \
  "$(printf '%s\n' "$calls" | tail -1 | tr -s ' ')" "up hub"
expect_eq "init: tighten runs at the end (after the Hub's up)" "$(cat "$WORK/tighten-at" 2>/dev/null)" "$(printf '%s\n' "$calls" | wc -l | tr -d ' ')"

# ── test_docker_init_unchanged (HA, Task 17): a Docker init gains no prompt,
# step, service or .env key. Its transcript (init --env-only through the
# CLI, then the whole init_run with the stubs above and its compose calls)
# and its .env key set equal the fixtures committed with Task 17.
DI="$WORK/docker-init"; rm -rf "$DI"; mkdir -p "$DI/a" "$DI/b/certs" "$DI/b/secrets"
{
  echo "== init --env-only --runtime docker"
  RC=0; PORTCULLIS_ROOT="$DI/a" "$CLI" init --env-only --runtime docker --non-interactive --domain ci.example.org --dns-provider none 2>&1 </dev/null || RC=$?
  echo "rc=$RC"
  echo "== init_run (stubbed), runtime docker"
  : > "$DC_CALLS"
  (
    export PATH="$WORK/dcbin:$PATH" LLDAP_ACCOUNT_CHANGED PORTCULLIS_ROOT="$DI/b"
    unset CONTAINER_RUNTIME
    # shellcheck disable=SC1091
    . "$HERE/../scripts/lib/common.sh"
    # shellcheck disable=SC1091
    # LLDAP's key seed (users.sh, from main): init makes it, as the CLI
    # does; the stubs below then replace users.sh's account / invite steps.
    # shellcheck disable=SC1091
    . "$HERE/../scripts/lib/users.sh"
    # shellcheck disable=SC1091
    . "$WORK/test-init-stub.sh"
    # The stub engine answers every volume as present: no old users.db here.
    lldap_key_seed_new_on_old_data() { :; }
    # shellcheck disable=SC1091
    . "$HERE/../scripts/lib/stack.sh"
    # shellcheck disable=SC2034  # read by init_run
    INIT_INTERACTIVE=false
    init_run ci.example.org admin@ci.example.org none false true false docker "" 2>&1 </dev/null
    echo "rc=$?"
  )
  echo "== compose calls"
  cat "$DC_CALLS"
} 2>&1 | sed "s#$WORK#<WORK>#g" > "$DI/transcript.txt"
env_keys() { grep -oE '^[A-Za-z_][A-Za-z0-9_]*=' "$1" | tr -d '=' | sort -u; }
{ env_keys "$DI/a/.env"; echo "--"; env_keys "$DI/b/.env"; } > "$DI/env-keys.txt"
FX="$HERE/fixtures"
if diff -u "$FX/docker-init-transcript.txt" "$DI/transcript.txt" > "$DI/t.diff" 2>&1; then
  t_pass "test_docker_init_unchanged: the Docker init transcript is the fixture"
else
  t_fail "test_docker_init_unchanged: the Docker init transcript changed: $(head -c 2000 "$DI/t.diff")"
fi
if diff -u "$FX/docker-env-keys.txt" "$DI/env-keys.txt" > "$DI/k.diff" 2>&1; then
  t_pass "test_docker_init_unchanged: the Docker .env key set is the fixture"
else
  t_fail "test_docker_init_unchanged: the Docker .env key set changed: $(head -c 2000 "$DI/k.diff")"
fi

# Test stack_up and upgrade_run: restart hub only when lldap_service_account changed.
# Set up VAULT_INIT_FILE
VAULT_INIT_FILE="$PORTCULLIS_ROOT/secrets/vault-init.json"
mkdir -p "$PORTCULLIS_ROOT/secrets"
echo '{}' > "$VAULT_INIT_FILE"
cat > "$WORK/test-up-stub.sh" <<UPSTUB
rt_health() {
  case "\$1" in vault|lldap|keycloak|postgres) echo healthy ;; *) echo running ;; esac
}
wait_healthy() {
  local timeout="\$1"; shift
  for svc in "\$@"; do [ "\$(rt_health "\$svc")" = healthy ] || return 1; done
}
vault_init() { :; }
pki_setup() { PKI_CREATED=false; PKI_TRUSTSTORE_CHANGED=false; }
config_build_ca_bundle() { :; }
config_apply() { :; }
keycloak_configure() { :; }
oidc_register() { :; }
network_check() { :; }
stack_prepare() { :; }
domains_restart_if_renewed() { :; }
monitoring_reload() { :; }
sessions_restart_if_changed() { echo sessions_restart_if_changed >> "$DC_CALLS"; }
hub_pinned_warn() { :; }
host_upgrade_binary() { :; }
backup_create() { :; }
hub_policy_check() { :; }
hub_sources_sync() { :; }
dns_tighten_main() { echo dns_tighten_main >> "$DC_CALLS"; }
lldap_service_account() {
  LLDAP_SA_CHANGED=false
  [ -f "\$LLDAP_ACCOUNT_CHANGED" ] && LLDAP_SA_CHANGED=true
  return 0
}
UPSTUB
# stack_up when account unchanged: no restart.
rm -f "$LLDAP_ACCOUNT_CHANGED" "$DC_CALLS"
(
  export PATH="$WORK/dcbin:$PATH" LLDAP_ACCOUNT_CHANGED PORTCULLIS_ROOT VAULT_INIT_FILE
  export PORTCULLIS_DOMAIN=test.example POSTGRES_PASSWORD=x KEYCLOAK_ADMIN_PASSWORD=x CONTAINER_RUNTIME=docker
  export LLDAP_ADMIN_PASSWORD=x LLDAP_JWT_SECRET=x FORWARD_AUTH_CLIENT_SECRET=x
  export FORWARD_AUTH_COOKIE_SECRET=x FORWARD_AUTH_REDIS_PASSWORD=x FORWARD_AUTH_EXT_REDIS_PASSWORD=y HUB_PROXY_SECRET=x HUB_CLI_PROXY_SECRET=y
  # shellcheck disable=SC1091
  . "$HERE/../scripts/lib/common.sh"
  # shellcheck disable=SC1091
  . "$WORK/test-up-stub.sh"
  # shellcheck disable=SC1091
  . "$HERE/../scripts/lib/stack.sh"
  stack_up >/dev/null 2>&1 || true
)
expect_eq "up: account unchanged, no hub restart" \
  "$(grep -c '^restart.*hub' "$DC_CALLS" 2>/dev/null || true)" 0
# A changed session-store config is applied (restart) before compose recreates the oauth2-proxies.
expect_eq "up: the session store's restart check runs before docker compose up" \
  "$(grep -E '^(sessions_restart_if_changed|up)' "$DC_CALLS" | head -n2 | paste -sd' ' -)" "sessions_restart_if_changed up"
# The local images are built before the first up recreates anything
# (test server 2026-11-13: a build next to Keycloak's restart).
expect_eq "up: the local images are built before the first docker compose up, the helper image pyhelper too (profile tools: rebuilt like the gate's image was)" \
  "$(grep -E '^(build|up)( |$)' "$DC_CALLS" | head -n3 | paste -sd'|' -)" "build --quiet|build --quiet pyhelper|up"

# stack_up when account changed: restart hub.
touch "$LLDAP_ACCOUNT_CHANGED"
rm -f "$DC_CALLS"
(
  export PATH="$WORK/dcbin:$PATH" LLDAP_ACCOUNT_CHANGED PORTCULLIS_ROOT VAULT_INIT_FILE
  export PORTCULLIS_DOMAIN=test.example POSTGRES_PASSWORD=x KEYCLOAK_ADMIN_PASSWORD=x CONTAINER_RUNTIME=docker
  export LLDAP_ADMIN_PASSWORD=x LLDAP_JWT_SECRET=x FORWARD_AUTH_CLIENT_SECRET=x
  export FORWARD_AUTH_COOKIE_SECRET=x FORWARD_AUTH_REDIS_PASSWORD=x FORWARD_AUTH_EXT_REDIS_PASSWORD=y HUB_PROXY_SECRET=x HUB_CLI_PROXY_SECRET=y
  # shellcheck disable=SC1091
  . "$HERE/../scripts/lib/common.sh"
  # shellcheck disable=SC1091
  . "$WORK/test-up-stub.sh"
  # shellcheck disable=SC1091
  . "$HERE/../scripts/lib/stack.sh"
  stack_up >/dev/null 2>&1 || true
)
expect_eq "up: account changed, hub restarted" \
  "$(grep -c '^restart.*hub' "$DC_CALLS" 2>/dev/null || true)" 1
expect_eq "up: the CAA tighten runs once, after compose up" \
  "$(grep -E '^(up|dns_tighten_main)' "$DC_CALLS" | paste -sd' ' - | cut -c1-2)$(grep -c '^dns_tighten_main$' "$DC_CALLS")" "up1"

# upgrade_run when account changed: restart hub.
touch "$LLDAP_ACCOUNT_CHANGED"
rm -f "$DC_CALLS"
(
  export PATH="$WORK/dcbin:$PATH" LLDAP_ACCOUNT_CHANGED PORTCULLIS_ROOT VAULT_INIT_FILE
  export PORTCULLIS_DOMAIN=test.example POSTGRES_PASSWORD=x KEYCLOAK_ADMIN_PASSWORD=x CONTAINER_RUNTIME=docker
  export LLDAP_ADMIN_PASSWORD=x LLDAP_JWT_SECRET=x FORWARD_AUTH_CLIENT_SECRET=x
  export FORWARD_AUTH_COOKIE_SECRET=x FORWARD_AUTH_REDIS_PASSWORD=x FORWARD_AUTH_EXT_REDIS_PASSWORD=y HUB_PROXY_SECRET=x HUB_CLI_PROXY_SECRET=y
  # shellcheck disable=SC1091
  . "$HERE/../scripts/lib/common.sh"
  # shellcheck disable=SC1091
  . "$WORK/test-up-stub.sh"
  # shellcheck disable=SC1091
  . "$HERE/../scripts/lib/stack.sh"
  upgrade_run true >/dev/null 2>&1 || true
)
expect_eq "upgrade: account changed, hub restarted" \
  "$(grep -c '^restart.*hub' "$DC_CALLS" 2>/dev/null || true)" 1
expect_eq "upgrade: the CAA tighten runs once" "$(grep -c '^dns_tighten_main$' "$DC_CALLS")" 1

# upgrade_run when account unchanged: no restart.
rm -f "$LLDAP_ACCOUNT_CHANGED" "$DC_CALLS"
(
  export PATH="$WORK/dcbin:$PATH" LLDAP_ACCOUNT_CHANGED PORTCULLIS_ROOT VAULT_INIT_FILE
  export PORTCULLIS_DOMAIN=test.example POSTGRES_PASSWORD=x KEYCLOAK_ADMIN_PASSWORD=x CONTAINER_RUNTIME=docker
  export LLDAP_ADMIN_PASSWORD=x LLDAP_JWT_SECRET=x FORWARD_AUTH_CLIENT_SECRET=x
  export FORWARD_AUTH_COOKIE_SECRET=x FORWARD_AUTH_REDIS_PASSWORD=x FORWARD_AUTH_EXT_REDIS_PASSWORD=y HUB_PROXY_SECRET=x HUB_CLI_PROXY_SECRET=y
  # shellcheck disable=SC1091
  . "$HERE/../scripts/lib/common.sh"
  # shellcheck disable=SC1091
  . "$WORK/test-up-stub.sh"
  # shellcheck disable=SC1091
  . "$HERE/../scripts/lib/stack.sh"
  upgrade_run true >/dev/null 2>&1 || true
)
expect_eq "upgrade: account unchanged, no hub restart" \
  "$(grep -c '^restart.*hub' "$DC_CALLS" 2>/dev/null || true)" 0
expect_eq "upgrade: the session store's restart check runs before docker compose up" \
  "$(grep -E '^(sessions_restart_if_changed|up)' "$DC_CALLS" | head -n2 | paste -sd' ' -)" "sessions_restart_if_changed up"
# The local images are built before the first up recreates anything
# (test server 2026-11-13: a build next to Keycloak's restart).
expect_eq "upgrade: the local images are built before the first docker compose up, the helper image pyhelper too (profile tools: rebuilt like the gate's image was)" \
  "$(grep -E '^(build|up)( |$)' "$DC_CALLS" | head -n3 | paste -sd'|' -)" "build --quiet|build --quiet pyhelper|up"

# ── static TLS options (contract §5 "TLS tier per host", plan D18) ──
ROOT_DIR="$(cd "$HERE/.." && pwd)"
expect_eq "MTLS_ENABLED appears nowhere in portcullis scripts/lib docker-compose.yml" \
  "$(grep -l MTLS_ENABLED "$ROOT_DIR/portcullis" "$ROOT_DIR"/scripts/lib/*.sh "$ROOT_DIR/docker-compose.yml" "$ROOT_DIR/.env.example" 2>/dev/null || true)" ""
TLS_YML="$ROOT_DIR/traefik/dynamic/tls.yml"
# One line per option: <name> <clientAuthType or none> <every caFiles entry, comma-joined> <minVersion> <sniStrict>.
TLS_GOT="$(awk '
  /^    [a-z-]+:$/ { if (n) print n, (t ? t : "none"), (ca ? ca : "-"), v, s; n = $1; sub(/:$/, "", n); t = ""; ca = ""; v = ""; s = ""; next }
  /clientAuthType:/ { t = $2 } /^[[:space:]]*- / { ca = (ca ? ca "," : "") $2 } /minVersion:/ { v = $2 } /sniStrict:/ { s = $2 }
  END { if (n) print n, (t ? t : "none"), (ca ? ca : "-"), v, s }' "$TLS_YML")"
expect_eq "traefik/dynamic/tls.yml defines exactly protected, protected-any, default, public with those clientAuth types and chains" "$TLS_GOT" \
"protected RequireAndVerifyClientCert /certs/ca-chain-yubikey.crt VersionTLS12 false
protected-any RequireAndVerifyClientCert /certs/ca-chain.crt VersionTLS12 false
default VerifyClientCertIfGiven /certs/ca-chain.crt VersionTLS12 false
public none - VersionTLS12 false"
expect_eq "tls.yml: only the tls.options block" "$(grep -cvE '^[[:space:]]*(#|$)' "$TLS_YML")" 26
expect_eq "tls.yml is tracked by git" "$(git -C "$ROOT_DIR" ls-files traefik/dynamic/tls.yml)" "traefik/dynamic/tls.yml"
# Every core router carries default.
ROUTERS="$(grep -oE 'traefik\.http\.routers\.[a-z0-9-]+\.rule' "$ROOT_DIR/docker-compose.yml" | sed 's/^traefik\.http\.routers\.//; s/\.rule$//' | sort -u)"
BAD=""
for r in $ROUTERS; do
  grep -qE "^[[:space:]]+traefik\.http\.routers\.$r\.tls\.options: default$" "$ROOT_DIR/docker-compose.yml" || BAD="$BAD $r"
done
expect_eq "every core router in docker-compose.yml uses default" "${BAD:-none}:$(printf '%s\n' "$ROUTERS" | grep -c .)" "none:29"
expect_eq "no other tls.options in docker-compose.yml" "$(grep -E 'tls\.options:' "$ROOT_DIR/docker-compose.yml" | grep -vcE 'tls\.options: default$' || true)" 0
# Traefik's default options are the core pages' (and the Hub's optional
# tier's) one name: a name without a router gets them, and Traefik answers
# 421 when the names differ (contract §5). The old name must not come back,
# and default is never provider-qualified.
expect_eq "no authaware option name or default@file reference in the tracked config, compose files, chart, scripts or CI" \
  "$(git -C "$ROOT_DIR" grep -nE 'authaware|default@file' -- traefik 'docker-compose*.yml' charts kube scripts portcullis .github tests/e2e ':!.github/ci/e2e-k3s-edge-admission.sh' || true)" ""
# The CLI's and CI's python3 helpers run in the pyhelper image (compose
# service pyhelper, profile tools; ghcr.io's portcullis-pyhelper on
# Kubernetes), never the gate's: its image has no Python once it is Rust.
# No helper pod, init container or docker run of the group-gate image runs
# `python3`: the image name and python3 in one block (a blank line, or a
# workflow step's own key, ends one), so continued lines, argv lists and
# template blocks count, over scripts, the CLI, CI, the chart and the e2e
# tests. (An exec into the running gate is the next guard's.)
gg_python_blocks() {
  python3 - "$1" <<'PY'
import os, re, subprocess, sys
root = sys.argv[1]
dirs = ["scripts", "portcullis", ".github", "charts", "tests/e2e"]
IMG = re.compile(r'portcullis-group-gate\b|_kube_image_of group-gate\b|_svc_image group-gate\b|"portcullis\.image" \(list [.$a-zA-Z]+ "group-gate"\)')
try:
    files = subprocess.run(["git", "-C", root, "ls-files", "--", *dirs], capture_output=True, text=True, check=True).stdout.split()
except (OSError, subprocess.CalledProcessError):
    files = []
    for d in dirs:
        p = os.path.join(root, d)
        if os.path.isfile(p):
            files.append(d)
        for base, _, names in os.walk(p):
            files += [os.path.relpath(os.path.join(base, n), root) for n in names]
for f in sorted(set(files)):
    try:
        with open(os.path.join(root, f), encoding="utf-8") as fh:
            lines = fh.read().split("\n")
    except (UnicodeDecodeError, OSError):
        continue
    block, start = [], 0
    for i, line in enumerate(lines + [""]):
        if line.strip() == "" or re.match(r"\s*- (name|uses|run):", line):
            b = "\n".join(block)
            m = IMG.search(b)
            if m and "python3" in b:
                print(f"{f}:{start + 1}: {m.group(0)} with python3")
            block, start = [], i
        if line.strip():
            block.append(line)
PY
}
expect_eq "no helper runs python3 in the group-gate image (helper pods / chart init containers: pyhelper; docker run: portcullis-pyhelper)" \
  "$(gg_python_blocks "$ROOT_DIR")" ""
# The guard bites: a continued docker run, a chart image block, an argv list;
# not a separate workflow step or the running gate's exec.
GGP="$WORK/ggpy"; mkdir -p "$GGP/scripts" "$GGP/charts" "$GGP/tests/e2e" "$GGP/.github/workflows"
printf 'docker run --rm \\\n  portcullis-group-gate \\\n  python3 -c x\n' > "$GGP/scripts/a.sh"
printf '{{- define "x" -}}\n{{- $i := include "portcullis.image" (list $root "group-gate") -}}\n  "command" (list "python3" "-c" $py)\n{{- end }}\n' > "$GGP/charts/h.tpl"
printf 'docker("create", "--entrypoint", "sh", "portcullis-group-gate", "-c",\n       "python3 /c/run.py")\n' > "$GGP/tests/e2e/m.py"
printf '      - name: a\n        run: python3 x.py\n      - name: b\n        run: docker build -t portcullis-group-gate:test .\n' > "$GGP/.github/workflows/w.yml"
printf 'rt_exec group-gate -- python3 -c x\n' > "$GGP/scripts/s.sh"
expect_eq "the python3-in-the-gate-image guard catches multi-line forms (shell, chart, python), not separate steps" \
  "$(gg_python_blocks "$GGP" | cut -d: -f1 | paste -sd' ' -)" "charts/h.tpl scripts/a.sh tests/e2e/m.py"
# The running gate is the Rust binary alone in a scratch image (no shell,
# rm, cat, grep, python3): every exec into its container or pod runs
# /usr/local/bin/group-gate — rt_exec, compose / docker exec, kubectl exec
# (deploy/group-gate, group-gate-<n>, -c group-gate), the exec API URL and
# argv lists — over the CLI, CI, the chart, kube/, monitoring/, compose and
# every test but this file and test_shell_libs.sh (their fixtures). The
# admission probe pod is named like the gate on purpose (it tests the exec
# guard with the Hub's own binary): reviewed, the only exception. The same
# guard holds enroll (svc_exec_cmds <root> enroll): its image is the Rust
# binary alone in scratch too, so only `enroll …` (by name: ENV PATH) or
# /usr/local/bin/enroll is ever exec'd into it — never wget, cat or sh —,
# and wg (wg_exec_cmds below: only /wg <subcommand>).
gg_exec_cmds() { svc_exec_cmds "$1" group-gate; }
svc_exec_cmds() {
  python3 - "$1" "$2" <<'PY'
import os, re, subprocess, sys
root, svc = sys.argv[1], sys.argv[2]
# Per service: the commands allowed, the names after "<svc>-" that are
# something else (files, other services), the exec-API pod name exempted.
# wg: wg-<n> / portcullis-wg-<n> are its containers and pods, and so is a
# Deployment's pod (wg-<replicaset hash>-<5>, the hash may start with a
# letter: wg-bd8f9c-x2k4z); any other wg-<word> (wg-metrics, wg-egress,
# wg-quick) isn't.
CFG = {
    "group-gate": ({"/usr/local/bin/group-gate"}, r'-map|-data|-policy', r'group-gate-portcullis-admission-probe/'),
    "enroll": ({"enroll", "/usr/local/bin/enroll"}, r'-go\b', None),
    "wg": ({"/wg"}, r'-(?!\d)(?![a-z0-9]{5,10}-[a-z0-9]{5}(?![\w.-]))', None),
    # mcp-gate: mcp-gate-<n> (a replica, an HA StatefulSet pod) and a
    # Deployment's pod are the gate; mcp-gate-data, mcp-gate-diff,
    # mcp-gate-rust, mcp-gate-image… aren't.
    "mcp-gate": ({"mcp-gate", "/usr/local/bin/mcp-gate"}, r'-(?!\d)(?![a-z0-9]{5,10}-[a-z0-9]{5}(?![\w.-]))', None),
}
ALLOWED, NOTAFTER, APISKIP = CFG[svc]
S = re.escape(svc)
dirs = ["scripts", "portcullis", ".github", "charts", "tests", "kube", "monitoring", "docker-compose.yml",
        "docker-compose.podman.yml", "docker-compose.podman-selinux.yml", "docker-compose.test.yml", "docker-compose.apps.yml",
        "docker-compose.hostcare.yml", "docker-compose.hostcare.podman-selinux.yml"]
SKIP = {"tests/test_cli.sh", "tests/test_shell_libs.sh", "tests/admission_vectors.json"}
# The service as an exec target: its name, quoted or not, inside a container
# / pod name (portcullis-group-gate-1, group-gate-0, component=group-gate)
# or a kubectl <kind>/ reference (deploy/, deployment/, statefulset/, sts/,
# pod/, po/, pods/group-gate…); never another path (/usr/local/bin/group-gate,
# /group-gate-data, /wg) or another name (group-gate-map.conf, wg-metrics).
KIND = r'(?:(?<=\bdeploy/)|(?<=\bdeployment/)|(?<=\bstatefulset/)|(?<=\bsts/)|(?<=\bpod/)|(?<=\bpo/)|(?<=\bpods/))'
GG = r'(?:(?<![\w/.])|' + KIND + r')' + S + r'(?![\w.]|' + NOTAFTER + r')'
TGT = r'["\']?[\w.${}:/=-]*' + GG + r'[\w.${}-]*["\']?'
OPT = r'\s+-[\w-]+(?:=\S+|\s+(?!-)["\']?[^\s"\']+["\']?)?'
ROPT = r'(?:\s+-i|\s+-T|\s+-e\s+\S+)*'
PATS = [
    # rt_exec [-i] [-e NAME] <svc> [-e NAME] -- argv, and its two branches.
    re.compile(r'\b(?:rt_exec|_rt[dk]_exec)\b' + ROPT + r'\s+["\']?' + S + r'["\']?' + ROPT + r'(?:\s+--)?\s+(\S+)'),
    # docker / podman / compose exec [options, with values] <container> argv.
    re.compile(r'\b(?:docker|podman|dc|compose)\s+(?:[^\n|;&]*?\s)?exec\b(?:' + OPT + r')*?\s+' + TGT + r'\s+(?!-)(\S+)'),
    # kubectl-style: exec … any reference to the service (pod name, a <kind>/
    # reference, -c, a label selector) … -- argv.
    re.compile(r'\bexec\b(?:(?!\s--\s)[^\n|;&])*?' + GG + r'(?:(?!\s--\s)[^\n|;&])*?\s--\s+(\S+)'),
    re.compile(r'pods/' + (r'(?!' + APISKIP + r')' if APISKIP else '') + S + r'[^/\s]*/exec\?command=([^&"\s]+)'),
    # argv lists: [..., "exec", ..., "group-gate…", ..., "--", "cmd"] and the
    # docker style ["exec", "-u", "0", "portcullis-group-gate-1", "cmd"]
    # (never another name after "<svc>-": wg-metrics isn't wg).
    re.compile(r'"exec"[^\n]*?"(?:deploy/)?' + S + r'(?![\w.]|' + NOTAFTER + r')[^"]*"[^\n]*?"--",\s*"([^"]+)"'),
    re.compile(r'"exec",\s*(?:"-[^"]*",\s*(?:"[^"-][^"]*",\s*)?)*"[^"]*' + GG + r'[^"]*",\s*"(?!-)([^"]+)"'),
]
def logical(text, py):
    """(first line number, line): shell continuations joined, and in Python
    every line inside an open bracket joined to its call."""
    out, buf, start, depth = [], "", 1, 0
    for n, raw in enumerate(text.split("\n"), 1):
        if not buf:
            start = n
        if py:
            quote, i = None, 0
            while i < len(raw):
                c = raw[i]
                if quote:
                    if c == "\\":
                        i += 1
                    elif c == quote:
                        quote = None
                elif c in "\"'":
                    quote = c
                elif c == "#":
                    break
                elif c in "([{":
                    depth += 1
                elif c in ")]}":
                    depth = max(0, depth - 1)
                i += 1
        if raw.endswith("\\"):
            buf += raw[:-1] + " "
            continue
        if py and depth > 0:
            buf += raw + " "
            continue
        out.append((start, buf + raw))
        buf, depth = "", 0
    if buf:
        out.append((start, buf))
    return out
try:
    files = subprocess.run(["git", "-C", root, "ls-files", "--", *dirs], capture_output=True, text=True, check=True).stdout.split()
except (OSError, subprocess.CalledProcessError):
    files = []
    for d in dirs:
        p = os.path.join(root, d)
        if os.path.isfile(p):
            files.append(d)
        for base, _, names in os.walk(p):
            files += [os.path.relpath(os.path.join(base, n), root) for n in names]
for f in sorted(set(files)):
    if f in SKIP:
        continue
    try:
        with open(os.path.join(root, f), encoding="utf-8") as fh:
            text = fh.read()
    except (UnicodeDecodeError, OSError):
        continue
    for n, line in logical(text, f.endswith(".py")):
        seen = []
        for pat in PATS:
            for m in pat.finditer(line):
                cmd = m.group(1).strip("'\"")
                if cmd not in ALLOWED and cmd not in seen:
                    seen.append(cmd)
                    print(f"{f}:{n}: {cmd}")
PY
}
# wg is the Rust binary alone in a scratch image too (no shell, id, stat,
# cat): every exec into it runs /wg <subcommand>; wg-<n> / portcullis-wg-<n>
# are its containers and pods, wg-metrics / wg-egress / wg-quick / /wg-data
# never are. File checks go through docker inspect or a helper container.
# A Deployment's pod (wg-<replicaset hash>-<5>, the hash may start with a
# letter: wg-bd8f9c-x2k4z) is wg too; any other wg-<word> isn't.
wg_exec_cmds() { svc_exec_cmds "$1" wg; }
expect_eq "only /wg <subcommand> is ever exec'd into wg (scratch image: no shell, id, stat, cat)" \
  "$(wg_exec_cmds "$ROOT_DIR")" ""
WGE="$WORK/wgexec"; mkdir -p "$WGE/scripts" "$WGE/tests/e2e" "$WGE/.github/ci"
{
  printf '%s\n' "docker compose exec -T wg sh -c 'id -u; stat /data'" 'docker compose exec -T wg /wg status' 'docker compose exec -T wg id -u'
  printf '%s\n' 'rt_exec wg -- cat /data/status.json' 'rt_exec -i wg -- /wg qr' 'podman exec portcullis-wg-1 stat /data'
  printf '%s\n' 'kubectl -n x exec deploy/wg -c wg -- ls /data' 'kube_ctl exec -i deploy/wg -c wg -- /wg keypair'
  printf '%s\n' 'docker exec hub cat /wg-data/status.json' "docker compose exec -T hub sh -c 'test -r /wg-data/status.json'" 'sudo ip netns exec wgr1 wg show'
  printf '%s\n' 'docker compose exec -T wg-metrics sh' 'docker exec portcullis-wg-1 /wg healthcheck'
} > "$WGE/.github/ci/a.sh"
printf '%s\n' 'sh("docker", "compose", "exec", "-T", "wg", "cat", "/data/x")' 'sh("docker", "compose", "exec", "-T", "wg", "/wg", "status")' > "$WGE/tests/e2e/b.py"
printf '%s\n' 'kubectl -n x exec wg-bd8f9c-x2k4z -- cat /data/status.json' 'kubectl -n x exec wg-metrics-pod -- cat /x' 'kubectl exec pod/wg-7d9f8b6c5-abcde -- /wg status' > "$WGE/.github/ci/c.sh"
expect_eq "the wg-exec guard catches compose / docker / podman exec, rt_exec, kubectl exec (a pod hash starting with a letter too) and argv lists (not /wg, the Hub's /wg-data, other wg-* names)" \
  "$(wg_exec_cmds "$WGE" | paste -sd' ' -)" ".github/ci/a.sh:1: sh .github/ci/a.sh:3: id .github/ci/a.sh:4: cat .github/ci/a.sh:6: stat .github/ci/a.sh:7: ls .github/ci/c.sh:1: cat tests/e2e/b.py:1: cat"
expect_eq "only /usr/local/bin/group-gate is ever exec'd into the gate (scratch image: no shell, rm, cat, grep, python3)" \
  "$(gg_exec_cmds "$ROOT_DIR")" ""
GGE="$WORK/ggexec"; mkdir -p "$GGE/scripts" "$GGE/tests/e2e" "$GGE/.github/ci"
printf 'rt_exec group-gate -- python3 -c x\nrt_exec group-gate -- /usr/local/bin/group-gate policy-version\n' > "$GGE/scripts/a.sh"
printf 'dc exec -T group-gate cat /x\ndocker exec portcullis-group-gate-1 rm -f /data/x\n' > "$GGE/scripts/b.sh"
printf 'K -n "$NS" exec deploy/group-gate -c group-gate -- grep -q x /y\nkubectl exec group-gate-0 -- rm -f /data/x\n' > "$GGE/.github/ci/c.sh"
printf 'K("-n", NS, "exec", n, "-c", "group-gate", "--", "cat", "/hub-data/p.json")\n' > "$GGE/tests/e2e/d.py"
printf 'url=/api/v1/namespaces/x/pods/group-gate-abc/exec?command=sh&stdout=true\nurl=/api/v1/namespaces/x/pods/group-gate-portcullis-admission-probe/exec?command=/portcullis-bin/hub\n' > "$GGE/scripts/e.sh"
expect_eq "the gate-exec guard catches rt_exec, compose / docker exec, kubectl exec, argv lists and the exec API (not the binary, not the admission probe)" \
  "$(gg_exec_cmds "$GGE" | paste -sd' ' -)" ".github/ci/c.sh:1: grep .github/ci/c.sh:2: rm scripts/a.sh:1: python3 scripts/b.sh:1: cat scripts/b.sh:2: rm scripts/e.sh:1: sh tests/e2e/d.py:1: cat"
# The forms a later edit could plausibly write: rt_exec -e before --, a
# quoted service, podman exec, an option with a value, _rtk_exec, a
# label-selected pod, a continued line and a multi-line argv list; not the
# binary, the Hub's /group-gate-data, a helper pod or the map file.
GGX="$WORK/ggexec2"; mkdir -p "$GGX/scripts" "$GGX/tests/e2e"
{
  printf '%s\n' 'rt_exec group-gate -e X=1 -- sh -c x' 'rt_exec "group-gate" -- cat /x' 'podman exec portcullis-group-gate-1 cat /x'
  printf '%s\n' 'docker exec --user 0 portcullis-group-gate-1 sh' '_rtk_exec group-gate sh -c x'
  printf '%s\n' 'kube_ctl exec "$(kube_ctl get pod -l portcullis.io/component=group-gate -o name)" -- cat /x'
  printf '%s\n' 'dc exec -T \' '  group-gate rm -f /x' 'rt_exec group-gate -e X=1 -- /usr/local/bin/group-gate policy-version'
  printf '%s\n' 'docker exec hub cat /group-gate-data/x' 'kube_ctl -n x exec "$pod" -- rm -f /vol/crl-order.json' 'docker exec -it hub cat group-gate-map.conf x'
} > "$GGX/scripts/f.sh"
{
  printf '%s\n' 'K("-n", NS, "exec", n,' '  "-c", "group-gate", "--", "cat", "/x")'
  printf '%s\n' 'docker("exec", "-u", "0", "portcullis-group-gate-1",' '       "sh", "-c", "x")'
  printf '%s\n' 'docker("exec", node, "sh", "-c", "cat /var/lib/kubelet/pods/x/volumes/*/hub-data/group-gate-policy.json")'
} > "$GGX/tests/e2e/g.py"
expect_eq "the gate-exec guard catches -e before --, quoted names, podman, option values, _rtk_exec, label selectors and multi-line calls" \
  "$(gg_exec_cmds "$GGX" | paste -sd' ' -)" "scripts/f.sh:1: sh scripts/f.sh:2: cat scripts/f.sh:3: cat scripts/f.sh:4: sh scripts/f.sh:5: sh scripts/f.sh:6: cat scripts/f.sh:7: rm tests/e2e/g.py:1: cat tests/e2e/g.py:3: sh"
# kubectl's <kind>/ targets (re-review N1): deploy/, deployment/,
# statefulset/, sts/, pod/, po/ — with or without -c; not the binary.
GGK="$WORK/ggexec3"; mkdir -p "$GGK/scripts"
{
  printf '%s\n' 'kube_ctl -n "$ns" exec deploy/group-gate -- cat /etc/group-gate/map.conf' 'kubectl exec deployment/group-gate -- ls'
  printf '%s\n' 'kubectl exec statefulset/group-gate -- rm -f /data/x' 'kubectl -n x exec sts/group-gate -- sh' 'kubectl exec pod/group-gate-0 -- grep x /y'
  printf '%s\n' 'kubectl exec po/group-gate-1 -c group-gate -- id' 'kubectl exec deploy/group-gate -- /usr/local/bin/group-gate policy-version'
} > "$GGK/scripts/k.sh"
expect_eq "the gate-exec guard catches kubectl <kind>/group-gate targets (deploy, deployment, statefulset, sts, pod, po), not the binary" \
  "$(gg_exec_cmds "$GGK" | paste -sd' ' -)" "scripts/k.sh:1: cat scripts/k.sh:2: ls scripts/k.sh:3: rm scripts/k.sh:4: sh scripts/k.sh:5: grep scripts/k.sh:6: id"
# R2: the gate's healthcheck is the binary's own probe, in compose and the
# chart alike (k8s_parity holds the chart to compose's probe); no python3
# or shell probe for group-gate in any compose file or the chart template.
# enroll likewise (svc_health <root> enroll, D11): its scratch image has no
# wget, so compose and the chart run `/usr/local/bin/enroll healthcheck`.
# svc_health <root> <svc> [<binary>]: the probe's binary, default
# /usr/local/bin/<svc> (mcp-gate keeps the Go image's `mcp-gate healthcheck`,
# found on the image's PATH).
gg_health() { svc_health "$1" group-gate; }
svc_health() {
  python3 - "$1" "$2" "${3:-/usr/local/bin/$2}" <<'PY'
import glob, os, re, sys
root, svc, binary = sys.argv[1], sys.argv[2], sys.argv[3]
out = []
want = f'test: ["CMD", "{binary}", "healthcheck"]'
for f in sorted(glob.glob(os.path.join(root, "docker-compose*.yml"))):
    text = open(f, encoding="utf-8").read()
    m = re.search(r'^  ' + re.escape(svc) + r':\n(.*?)(?=^  \S|\Z)', text, re.S | re.M)
    if not m:
        continue
    block, name = m.group(1), os.path.basename(f)
    tests = [l.strip() for l in block.split("\n")
             if not l.lstrip().startswith("#") and re.search(r'(?:^\s+|[{,]\s*)test\s*:', l)]
    if name == "docker-compose.yml" and tests != [want]:
        out.append(f"{name}: healthcheck {tests}")
    elif name != "docker-compose.yml" and tests:
        out.append(f"{name}: overrides the healthcheck {tests}")
    for l in block.split("\n"):
        if l.lstrip().startswith("#"):
            continue
        # A shell / python3 / wget probe, or the check switched off (disable: true,
        # test: ["NONE"]) in any file, overlays included.
        if re.search(r'python3|\bwget\b|CMD-SHELL|\bdisable\s*:|["\']?NONE["\']?\s*[\]},]', l):
            out.append(f"{name}: {l.strip()}")
chart = os.path.join(root, f"charts/portcullis/templates/{svc}.yaml")
text = open(chart, encoding="utf-8").read() if os.path.isfile(chart) else ""
if f'"health" (dict "test" (list "{binary}" "healthcheck")' not in text:
    out.append(f"{svc}.yaml: no binary health probe")
for l in text.split("\n"):
    if re.search(r'python3|\bwget\b', l) and not l.lstrip().startswith("#"):
        out.append(f"{svc}.yaml: {l.strip()}")
print("\n".join(out))
PY
}
expect_eq "group-gate's healthcheck is exactly [CMD, /usr/local/bin/group-gate, healthcheck] in compose and the chart, no python3 / shell probe" \
  "$(gg_health "$ROOT_DIR")" ""
GGH="$WORK/gghealth"; mkdir -p "$GGH/charts/portcullis/templates"
printf '  group-gate:\n    healthcheck:\n      test: ["CMD-SHELL", "python3 -c x"]\n  hub:\n    image: x\n' > "$GGH/docker-compose.yml"
printf '  group-gate:\n    healthcheck:\n      test: ["CMD", "python3", "/x"]\n' > "$GGH/docker-compose.podman.yml"
printf '{{- "health" (dict "test" (list "python3" "-c" "x")) }}\n' > "$GGH/charts/portcullis/templates/group-gate.yaml"
printf '  group-gate:\n    healthcheck:\n      disable: true\n' > "$GGH/docker-compose.podman-selinux.yml"
printf '  group-gate:\n    healthcheck: {test: ["NONE"]}\n' > "$GGH/docker-compose.test.yml"
expect_eq "the healthcheck check bites: a shell / python3 probe in compose, overlay overrides, disable: true, test NONE, the chart" \
  "$(gg_health "$GGH" | cut -d: -f1 | paste -sd' ' -)" "docker-compose.podman-selinux.yml docker-compose.podman.yml docker-compose.podman.yml docker-compose.test.yml docker-compose.test.yml docker-compose.yml docker-compose.yml group-gate.yaml group-gate.yaml"
# enroll (Rust stage 2): the scratch image runs nothing but its binary —
# `enroll invite …` (ENTRYPOINT ["enroll"], PATH=/usr/local/bin) or
# `enroll healthcheck`; reads that used `exec enroll wget` go through a
# pinned curl container on the portcullis network instead.
expect_eq "only enroll / /usr/local/bin/enroll is ever exec'd into enroll (scratch image: no shell, wget, cat)" \
  "$(svc_exec_cmds "$ROOT_DIR" enroll)" ""
ENE="$WORK/enexec"; mkdir -p "$ENE/scripts" "$ENE/.github/ci" "$ENE/tests/e2e"
{
  printf '%s\n' 'docker compose exec -T enroll wget -q -O - http://127.0.0.1:8445/oidc/jwks' 'rt_exec enroll -- cat /etc/group-gate/map.conf'
  printf '%s\n' 'rt_exec enroll -- enroll invite alice' 'dc exec -T enroll /usr/local/bin/enroll healthcheck' 'docker exec portcullis-enroll-1 sh -c x'
  printf '%s\n' 'kube_ctl -n "$ns" exec deploy/enroll -c enroll -- wget -q x' 'kubectl exec deploy/enroll -- enroll invite bob'
  printf '%s\n' 'exec python3 -I .github/ci/enroll-report.py --out enroll-report.json.gz' 'docker compose exec -T enroll-go wget -q x' 'dc exec -T hub cat /run/secrets/portcullis-enroll/x'
} > "$ENE/.github/ci/a.sh"
printf 'K("-n", NS, "exec", "deploy/enroll", "-c", "enroll", "--", "cat", "/x")\ndexec("web-1", "portcullis", "host", "enroll", "--service", "none")\n' > "$ENE/tests/e2e/b.py"
expect_eq "the enroll-exec guard catches wget / cat / sh in compose, docker, rt_exec, kubectl and argv lists (not enroll …, enroll-go, enroll-report, the portcullis CLI's enroll verb)" \
  "$(svc_exec_cmds "$ENE" enroll | paste -sd' ' -)" ".github/ci/a.sh:1: wget .github/ci/a.sh:2: cat .github/ci/a.sh:5: sh .github/ci/a.sh:6: wget tests/e2e/b.py:1: cat"
expect_eq "enroll's healthcheck is exactly [CMD, /usr/local/bin/enroll, healthcheck] in compose and the chart, no wget / shell probe" \
  "$(svc_health "$ROOT_DIR" enroll)" ""
ENH="$WORK/enhealth"; mkdir -p "$ENH/charts/portcullis/templates"
printf '  enroll:\n    healthcheck:\n      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8443/healthz"]\n  hub:\n    image: x\n' > "$ENH/docker-compose.yml"
printf '{{- "health" (dict "test" (list "wget" "-q" "-O" "/dev/null" "http://127.0.0.1:8443/healthz")) }}\n' > "$ENH/charts/portcullis/templates/enroll.yaml"
expect_eq "the enroll healthcheck check bites: a wget probe in compose and the chart" \
  "$(svc_health "$ENH" enroll | cut -d: -f1 | paste -sd' ' -)" "docker-compose.yml docker-compose.yml enroll.yaml enroll.yaml"
# mcp-gate (mcp-gate-rust plan Task 23): the Rust binary alone in scratch
# (no shell, id, cat, wget, nslookup, touch): only `mcp-gate <subcommand>`
# (ENTRYPOINT / PATH) or /usr/local/bin/mcp-gate is ever exec'd into it.
# build-and-test-mcp-gate.sh names the container "$CID", which the guard
# can't see: every exec there on "$CID" runs mcp-gate too. File, group,
# hosts and DNS checks go through docker inspect, /proc on the runner or a
# pinned helper in the gate's network namespace.
expect_eq "only mcp-gate / /usr/local/bin/mcp-gate is ever exec'd into mcp-gate (scratch image: no shell, id, cat, wget, nslookup)" \
  "$(svc_exec_cmds "$ROOT_DIR" mcp-gate)" ""
expect_eq "build-and-test-mcp-gate.sh execs nothing but mcp-gate <subcommand> into the gate's container (\"\$CID\")" \
  "$(grep -nE '\bexec\b[^|;&]*"\$CID"' "$ROOT_DIR/.github/ci/build-and-test-mcp-gate.sh" | grep -vE '"\$CID"[[:space:]]+mcp-gate[[:space:]]' | cut -d: -f1 | paste -sd' ' -)" ""
MGE="$WORK/mgexec"; mkdir -p "$MGE/scripts" "$MGE/.github/ci" "$MGE/tests/e2e"
{
  printf '%s\n' 'docker compose exec -T mcp-gate cat /etc/hosts' 'docker exec portcullis-mcp-gate-1 id -G' 'rt_exec mcp-gate -- mcp-gate healthcheck'
  printf '%s\n' "dc exec -T mcp-gate sh -c 'touch /x'" 'kube_ctl -n "$ns" exec deploy/mcp-gate -c mcp-gate -- wget -q x' 'kubectl exec mcp-gate-0 -- /usr/local/bin/mcp-gate healthcheck'
  printf '%s\n' 'docker compose exec -T hub cat /mcp-gate-data/access.jsonl' "docker compose exec -T hub sh -c 'test -r /run/portcullis/mcp-gate/hub-secret'" 'kubectl exec mcp-gate-7d9f8b6c5-abcde -- nslookup lldap'
  printf '%s\n' 'docker compose exec -T mcp-gate-diff sh' 'bash .github/ci/mcp-gate-diff.sh images'
} > "$MGE/.github/ci/a.sh"
# (An argv list naming the binary by name after the container,
# "mcp-gate", "mcp-gate", is flagged too — the docker-style pattern reads
# the first as -T's value —: a false alarm on the safe side; argv lists
# give the binary's path.)
printf 'sh("docker", "compose", "exec", "-T", "mcp-gate", "cat", "/data/access.jsonl")\nsh("docker", "compose", "exec", "-T", "mcp-gate", "/usr/local/bin/mcp-gate", "healthcheck")\n' > "$MGE/tests/e2e/b.py"
expect_eq "the mcp-gate-exec guard catches cat / id / sh / wget / nslookup in compose, docker, kubectl and argv lists (not mcp-gate …, the Hub's /mcp-gate-data, mcp-gate-diff)" \
  "$(svc_exec_cmds "$MGE" mcp-gate | paste -sd' ' -)" ".github/ci/a.sh:1: cat .github/ci/a.sh:2: id .github/ci/a.sh:4: sh .github/ci/a.sh:5: wget .github/ci/a.sh:9: nslookup tests/e2e/b.py:1: cat"
expect_eq "mcp-gate's healthcheck is exactly [CMD, mcp-gate, healthcheck] in compose and the chart, no wget / shell probe" \
  "$(svc_health "$ROOT_DIR" mcp-gate mcp-gate)" ""
expect_eq "no GOMEMLIMIT for the Rust mcp-gate in compose or the chart (mem_limit 1g stays)" \
  "$(cat "$ROOT_DIR/docker-compose.yml" "$ROOT_DIR/charts/portcullis/templates/mcp-gate.yaml" | grep -c GOMEMLIMIT || true)" 0
# (nine: main's eight helper pods and _kube_keygen's mcp-gate reader.)
expect_eq "the python helpers' images: _py_image names the pyhelper service, every helper pod's python3 is _kube_image_of pyhelper" \
  "$(sed -n '/^_py_image() {/,/^}/p' "$ROOT_DIR/scripts/lib/backup.sh" | grep -c '_svc_image pyhelper'):$(cat "$ROOT_DIR"/scripts/lib/*.sh | grep -o '_kube_image_of pyhelper' | wc -l | tr -d ' ')" "1:9"
expect_eq "CORE_SERVICE_NAMES has pyhelper" \
  "$(bash -c "source '$ROOT_DIR/scripts/lib/common.sh' >/dev/null 2>&1; source '$ROOT_DIR/scripts/lib/network.sh'; case \" \$CORE_SERVICE_NAMES \" in *' pyhelper '*) echo yes ;; esac")" yes
# VPN (contract §16, security ruling): every core router's entrypoints
# label is literally its class: routers without group-gate take
# PORTCULLIS_EP_* (websecure,vpnsecure or vpnsecure); routers through
# group-gate are split — the websecure one takes PORTCULLIS_WEB_* (websecure
# or parked, never vpnsecure) with portcullis-groups@docker, its -vpn twin is
# on vpnsecure only with portcullis-groups-vpn@docker (group-gate's VPN path,
# the only one a VPN binding is satisfied on); the two friendly routers sit
# on websecure. vpnsecure trusts PROXY only from wg's edge address.
EP_GOT="$(sed -n 's/^[[:space:]]*traefik\.http\.routers\.\([a-z0-9-]*\)\.entrypoints: \(.*\)$/\1 \2/p' "$ROOT_DIR/docker-compose.yml" | LC_ALL=C sort | tr '\n' ';')"
EP_WANT=""
for r in dashboard keycloak-admin hub grafana-metrics; do EP_WANT="$EP_WANT$r \${PORTCULLIS_WEB_ADMIN:-websecure}"$'\n'; done
for r in portal people; do EP_WANT="$EP_WANT$r \${PORTCULLIS_WEB_CORE:-websecure}"$'\n'; done
EP_WANT="${EP_WANT}people-vpn-enrol \${PORTCULLIS_WEB_ENROL:-websecure}"$'\n'
for r in lldap mcp hub-mcp people-mcp; do EP_WANT="$EP_WANT$r \${PORTCULLIS_EP_ADMIN:-websecure,vpnsecure}"$'\n'; done
for r in keycloak keycloak-resources keycloak-root oauth2-callback oauth2-signout signed-out enroll-invite enroll-invite-assets people-cli; do EP_WANT="$EP_WANT$r \${PORTCULLIS_EP_ENROL:-websecure,vpnsecure}"$'\n'; done
for r in dashboard keycloak-admin hub grafana-metrics portal people people-vpn-enrol; do EP_WANT="$EP_WANT$r-vpn vpnsecure"$'\n'; done
for r in core-vpn-required keycloak-admin-vpn-required; do EP_WANT="$EP_WANT$r websecure"$'\n'; done
EP_WANT="$(printf '%s' "$EP_WANT" | LC_ALL=C sort | tr '\n' ';')"
expect_eq "every core router's entrypoints is its class (EP_* without group-gate, WEB_* + a -vpn twin through it)" "$EP_GOT" "$EP_WANT"
expect_eq "every core router with a rule has an entrypoints label" \
  "$(printf '%s\n' "$ROUTERS" | LC_ALL=C sort | tr '\n' ' ')" \
  "$(printf '%s' "$EP_GOT" | tr ';' '\n' | awk 'NF {print $1}' | LC_ALL=C sort | tr '\n' ' ')"
# The VPN middlewares only on vpnsecure-only routers; the normal ones never on vpnsecure.
MW_BAD=""
while read -r r mw; do
  ep="$(sed -n "s/^[[:space:]]*traefik\.http\.routers\.$r\.entrypoints: //p" "$ROOT_DIR/docker-compose.yml")"
  case ",$mw," in
    *,portcullis-groups-vpn@docker,*|*,portal-vpn-path@docker,*|*,portcullis-public-guard-vpn@docker,*)
      [ "$ep" = vpnsecure ] || MW_BAD="$MW_BAD $r:$ep" ;;
    *,portcullis-groups@docker,*|*,portal-path@docker,*|*,portcullis-public-guard@docker,*)
      case "$ep" in *vpnsecure*) MW_BAD="$MW_BAD $r:$ep" ;; esac ;;
  esac
done < <(sed -n 's/^[[:space:]]*traefik\.http\.routers\.\([a-z0-9-]*\)\.middlewares: \(.*\)$/\1 \2/p' "$ROOT_DIR/docker-compose.yml")
expect_eq "the VPN gate middlewares are on vpnsecure-only routers, the normal ones never on vpnsecure" "${MW_BAD:-none}" none
# Each -vpn twin is its router with only the gate swapped.
TWIN_BAD=""
for r in dashboard keycloak-admin hub grafana-metrics portal people people-vpn-enrol; do
  for a in rule tls.options service priority; do
    [ "$(sed -n "s/^[[:space:]]*traefik\.http\.routers\.$r\.$a: //p" "$ROOT_DIR/docker-compose.yml")" = \
      "$(sed -n "s/^[[:space:]]*traefik\.http\.routers\.$r-vpn\.$a: //p" "$ROOT_DIR/docker-compose.yml")" ] || TWIN_BAD="$TWIN_BAD $r.$a"
  done
  [ "$(sed -n "s/^[[:space:]]*traefik\.http\.routers\.$r\.middlewares: //p" "$ROOT_DIR/docker-compose.yml" | sed 's/portcullis-groups@docker/portcullis-groups-vpn@docker/; s/portal-path@docker/portal-vpn-path@docker/')" = \
    "$(sed -n "s/^[[:space:]]*traefik\.http\.routers\.$r-vpn\.middlewares: //p" "$ROOT_DIR/docker-compose.yml")" ] || TWIN_BAD="$TWIN_BAD $r.middlewares"
done
expect_eq "each core -vpn twin = its router with portcullis-groups-vpn / portal-vpn-path" "${TWIN_BAD:-none}" none
expect_eq "the VPN gate paths and the parked entrypoint (Traefik's container loopback)" \
  "$(grep -cxE '      (traefik\.http\.middlewares\.portcullis-groups-vpn\.forwardauth\.address: http://group-gate:8080/auth/vpn|traefik\.http\.middlewares\.portcullis-public-guard-vpn\.forwardauth\.address: http://group-gate:8080/public-guard/vpn|traefik\.http\.middlewares\.portal-vpn-path\.replacepath\.path: /portal/vpn|TRAEFIK_ENTRYPOINTS_PARKED_ADDRESS: 127\.0\.0\.1:8441)' "$ROOT_DIR/docker-compose.yml")" 4
expect_eq "vpnsecure trusts PROXY from wg's portcullis-vpn-edge address only" \
  "$(grep -cF 'TRAEFIK_ENTRYPOINTS_VPNSECURE_PROXYPROTOCOL_TRUSTEDIPS: ${PORTCULLIS_VPN_EDGE_WG_IP:-172.31.254.67}/32' "$ROOT_DIR/docker-compose.yml"):$(grep -cF 'ipv4_address: ${PORTCULLIS_VPN_EDGE_WG_IP:-172.31.254.67}' "$ROOT_DIR/docker-compose.yml"):$(grep -c 'PROXYPROTOCOL_TRUSTEDIPS' "$ROOT_DIR/docker-compose.yml")" "1:1:1"
expect_eq "Traefik is not on portcullis-vpn (gateways are)" \
  "$(awk '/^  traefik:$/ {on = 1; next} on && /^  [a-z][a-z0-9-]*:$/ {exit} on' "$ROOT_DIR/docker-compose.yml" | grep -c '^      portcullis-vpn:$' || true)" 0
expect_eq "no forwardedHeaders trust and no PROXY insecure on vpnsecure (or anywhere)" \
  "$(grep -ciE 'TRAEFIK_ENTRYPOINTS_[A-Z]+_(FORWARDEDHEADERS|PROXYPROTOCOL_INSECURE)' "$ROOT_DIR/docker-compose.yml" || true)" 0
expect_eq "vpnsecure is bound to Traefik's portcullis-vpn-edge address and drops header aliases" \
  "$(grep -cE '^      TRAEFIK_ENTRYPOINTS_VPNSECURE_(ADDRESS: \$\{PORTCULLIS_VPN_EDGE_TRAEFIK_IP:-172\.31\.254\.66\}:8443|HTTP_ALIASHEADERSSTRATEGY: delete)$' "$ROOT_DIR/docker-compose.yml")" 2
# The Hub can't write traefik/: /project is read-only and no writable mount
# (short or long syntax: bind, volume, tmpfs) has traefik in its source or
# target; the writable ones are exactly these.
HUB_SVC="$(awk '/^  hub:$/ { f = 1; next } f && /^  [a-z][a-z0-9-]*:$/ { exit } f' "$ROOT_DIR/docker-compose.yml")"
# hub_writable_mounts <compose-file> — one line "<source> -> <target>" per
# mount of the hub service that is writable: short syntax without :ro,
# long syntax (bind, volume, tmpfs) without read_only: true.
hub_writable_mounts() {
  awk '
    function flush() { if (inlong && ro != "true") print (src == "" ? "(" typ ")" : src) " -> " tgt; inlong = 0; src = ""; tgt = ""; ro = ""; typ = "" }
    /^  hub:$/ { svc = 1; next }
    svc && /^  [a-z][a-z0-9-]*:$/ { flush(); exit }
    !svc { next }
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    /^    volumes:$/ { vol = 1; next }
    vol && /^    [a-z_]+:/ { flush(); vol = 0; next }
    !vol { next }
    /^      - type:/ { flush(); inlong = 1; typ = $3; next }
    /^      - / { flush(); m = $0; sub(/^      - /, "", m); sub(/[[:space:]]+#.*$/, "", m); n = split(m, p, ":")
                  if (p[n] != "ro") print p[1] " -> " p[2]; next }
    inlong && /^        source:/ { src = $2 } inlong && /^        target:/ { tgt = $2 } inlong && /^        read_only:/ { ro = $2 }
    END { flush() }' "$1"
}
expect_eq "the hub service mounts nothing under traefik/ read-write" \
  "$(hub_writable_mounts "$ROOT_DIR/docker-compose.yml" | grep -c traefik || true)" 0
expect_eq "the hub mounts the checkout read-only" "$(printf '%s\n' "$HUB_SVC" | grep -c '^      - \.:/project:ro$')" 1
expect_eq "the Hub's writable mounts are exactly templates/, appfiles/, its volumes and the masking tmpfs" \
  "$(hub_writable_mounts "$ROOT_DIR/docker-compose.yml" | LC_ALL=C sort | tr '\n' ';')" \
  "(tmpfs) -> /project/backups;(tmpfs) -> /project/secrets;./appfiles -> /project/appfiles;./templates -> /project/templates;group_gate_data -> /group-gate-data;hub_data -> /data;hub_secrets -> /secrets;link_doc -> /link-doc;mail_provider_slot -> /mail-provider-slot;mail_slot -> /mail-slot;vpn_doc -> /vpn-doc;"
# The check itself catches both syntaxes (planted mounts on a copy).
awk '{ print } /^      - \.\/templates:\/project\/templates:rw$/ { print "      - ./traefik/dynamic:/project/traefik/dynamic" }' "$ROOT_DIR/docker-compose.yml" > "$WORK/compose-short.yml"
awk '{ print } /^      - \.\/templates:\/project\/templates:rw$/ { print "      - type: bind"; print "        source: ./traefik"; print "        target: /etc/x"; print "        read_only: false" }' "$ROOT_DIR/docker-compose.yml" > "$WORK/compose-long.yml"
awk '{ print } /^      - \.\/templates:\/project\/templates:rw$/ { print "      - type: bind"; print "        source: ./traefik"; print "        target: /etc/x"; print "        read_only: true" }' "$ROOT_DIR/docker-compose.yml" > "$WORK/compose-long-ro.yml"
expect_eq "the traefik mount check catches a short-syntax rw bind" "$(hub_writable_mounts "$WORK/compose-short.yml" | grep -c traefik || true)" 1
expect_eq "the traefik mount check catches a long-syntax rw bind" "$(hub_writable_mounts "$WORK/compose-long.yml" | grep -c traefik || true)" 1
expect_eq "the traefik mount check passes a long-syntax read-only bind" "$(hub_writable_mounts "$WORK/compose-long-ro.yml" | grep -c traefik || true)" 0

# ── sign-in part 2 wiring (contract §4, §5 "Core routers", §8.1, §8.2) ──
DC="$ROOT_DIR/docker-compose.yml"
# svc <name> — the lines of one compose service.
svc() { awk -v s="  $1:" '$0 == s { f = 1; next } f && /^  [a-z][a-z0-9-]*:$/ { exit } f' "$DC"; }
GG_SVC="$(svc group-gate)"
expect_eq "no router in docker-compose.yml routes enroll.<domain> except enroll-invite (PathPrefix /invite/) and enroll-invite-assets (enroll's five asset paths)" \
  "$(grep -hE '^[[:space:]]+traefik\.http\.routers\.[a-z0-9-]+\.rule: .*enroll\.' "$DC" "$ROOT_DIR/docker-compose.apps.yml" "$ROOT_DIR/docker-compose.test.yml" | sed 's/^[[:space:]]*//')" \
  'traefik.http.routers.enroll-invite.rule: Host(`enroll.${PORTCULLIS_DOMAIN:-portcullis.local}`) && PathPrefix(`/invite/`)
traefik.http.routers.enroll-invite-assets.rule: Host(`enroll.${PORTCULLIS_DOMAIN:-portcullis.local}`) && (Path(`/invite/_assets/portcullis-tokens.css`) || Path(`/invite/_assets/portcullis-base.css`) || Path(`/invite/_assets/fonts/portcullis-fonts.css`) || Path(`/invite/_assets/fonts/inter-latin-wght-normal.woff2`) || Path(`/invite/_assets/fonts/jetbrains-mono-latin-wght-normal.woff2`))'
# Only the five static files leave rate-limit-auth (the general limit, the
# other middlewares as enroll-invite's, above its priority): the pages keep it.
expect_eq "enroll-invite keeps rate-limit-auth; enroll-invite-assets has the general limit, enroll-invite's other middlewares, a higher priority" \
  "$(grep -hE '^[[:space:]]+traefik\.http\.routers\.enroll-invite(-assets)?\.(middlewares|priority|service|tls\.options): ' "$DC" | sed 's/^[[:space:]]*//' | LC_ALL=C sort)" \
  'traefik.http.routers.enroll-invite-assets.middlewares: rate-limit@file,client-headers@file,security-headers@file
traefik.http.routers.enroll-invite-assets.priority: "120"
traefik.http.routers.enroll-invite-assets.service: enroll
traefik.http.routers.enroll-invite-assets.tls.options: default
traefik.http.routers.enroll-invite.middlewares: rate-limit-auth@file,client-headers@file,security-headers@file
traefik.http.routers.enroll-invite.priority: "110"
traefik.http.routers.enroll-invite.service: enroll
traefik.http.routers.enroll-invite.tls.options: default'
expect_eq "no enroll or enroll-self router labels left" \
  "$(grep -cE 'traefik\.http\.routers\.enroll(-self)?\.' "$DC" || true)" 0
# (the Rust gate's port of the Python suite's no_authenticated_endpoint and
# the requests that suite recorded may name it: they check it is no gate path;
# so may the fuzz seeds made from those requests, group-gate/fuzz/make_seeds.py)
expect_eq "no portcullis-self middleware and no \"/authenticated\" anywhere" \
  "$(git -C "$ROOT_DIR" grep -lE 'portcullis-self|/authenticated' -- ':!CHANGELOG.md' ':!tests/test_cli.sh' \
       ':!group-gate/tests/handler.rs' ':!group-gate/tests/vectors/requests.json' ':!group-gate/fuzz/seeds/' || true)" ""
expect_eq "the Rust gate's tests name \"/authenticated\" only in no_authenticated_endpoint" \
  "$(git -C "$ROOT_DIR" grep -n '/authenticated' -- group-gate/tests/handler.rs | cut -d: -f2 | tr '\n' ' ')" \
  "$(awk '/^fn no_authenticated_endpoint\(\)/ { f = 1 } f && /\/authenticated/ { printf "%d ", NR } f && /^}/ { exit }' "$ROOT_DIR/group-gate/tests/handler.rs")"
expect_eq "the people router uses client-cert-pem@file, before portcullis-groups@docker" \
  "$(svc hub | sed -n 's/^      traefik\.http\.routers\.people\.middlewares: //p')" \
  "rate-limit@file,client-cert-pem@file,portcullis-auth@docker,portcullis-groups@docker,hub-proxy-secret@docker,security-headers@file"
expect_eq "group-gate mounts group_gate_data read-write, has group_add 10001 (+ 10007 for vpn.json), and both CA files read-only; GATE_CRL_URLS lists pki_int and pki_file" \
  "$(printf '%s\n' "$GG_SVC" | grep -cxE '      - group_gate_data:/data|    group_add: \["10001", "10007"\]|      - \./certs/yubikey-ca\.crt:/etc/group-gate/ca/yubikey-ca\.crt:ro|      - \./certs/browser-ca\.crt:/etc/group-gate/ca/browser-ca\.crt:ro|      GATE_YUBIKEY_CA_FILE: /etc/group-gate/ca/yubikey-ca\.crt|      GATE_BROWSER_CA_FILE: /etc/group-gate/ca/browser-ca\.crt|      GATE_OPENED_DIR: /data/opened|      GATE_CRL_URLS: http://vault:8200/v1/pki_int/crl http://vault:8200/v1/pki_file/crl|      GATE_DELTA_CRL_URLS: http://vault:8200/v1/pki_int/crl/delta http://vault:8200/v1/pki_file/crl/delta'):$(printf '%s\n' "$GG_SVC" | grep -cE 'GATE_(DELTA_)?CRL_URL:' || true)" "9:0"
expect_eq "group-gate reads vpn.json from vpn_doc (read-only)" \
  "$(printf '%s\n' "$GG_SVC" | grep -cxE '      GATE_VPN_FILE: /vpn-doc/vpn\.json|      - vpn_doc:/vpn-doc:ro')" 2
# shellcheck disable=SC2016  # a literal ${IMPERSONATION_MAX_MINUTES:-30}
expect_eq "group-gate has GATE_IMPERSONATION_FILE under /hub-data; hub has HUB_IMPERSONATION_MAX_MINUTES" \
  "$(printf '%s\n' "$GG_SVC" | sed -n 's/^      GATE_IMPERSONATION_FILE: //p'):$(printf '%s\n' "$GG_SVC" | grep -cxF '      - hub_data:/hub-data:ro'):$(svc hub | sed -n 's/^      HUB_IMPERSONATION_MAX_MINUTES: //p')" \
  '/hub-data/impersonation.json:1:${IMPERSONATION_MAX_MINUTES:-30}'
expect_eq "hub mounts group_gate_data; HUB_CLIENT_CERT_TTL follows CLIENT_CERT_TTL" \
  "$(svc hub | grep -cxE '      - group_gate_data:/group-gate-data|      HUB_GROUP_GATE_DATA_DIR: /group-gate-data|      HUB_CLIENT_CERT_TTL: \$\{CLIENT_CERT_TTL:-720h\}|      HUB_CERT_EXPIRY_WARN_DAYS: \$\{CERT_EXPIRY_WARN_DAYS:-7\}')" 4
expect_eq "only group-gate and the Hub mount group_gate_data, and it is a declared volume" \
  "$(for s in $(grep -E '^  [a-z][a-z0-9-]*:$' "$DC" | tr -d ' :' | sort -u); do grep -q '^      - group_gate_data:' <<<"$(svc "$s")" && echo "$s"; done | tr '\n' ' ')$(awk '/^volumes:$/ { v = 1; next } v && /^  group_gate_data:$/ { print "declared" }' "$DC")" "group-gate hub declared"
# shellcheck disable=SC2016  # a literal ${PORTCULLIS_DOMAIN:-...}
expect_eq "keycloak gets PORTCULLIS_SIGNIN_URL = the Sign-in page" \
  "$(svc keycloak | sed -n 's/^      PORTCULLIS_SIGNIN_URL: //p')" 'https://people.${PORTCULLIS_DOMAIN:-portcullis.local}/signin'
expect_eq "group-gate-map.conf has no enroll entry" "$(grep -cE '^[[:space:]]*enroll[[:space:]]*=' "$ROOT_DIR/group-gate/group-gate-map.conf" || true)" 0
expect_eq "no file in the repo matches enroll\\.[^ ]*/self" \
  "$(git -C "$ROOT_DIR" grep -lE 'enroll\.[^ ]*/self' -- ':!CHANGELOG.md' ':!tests/test_cli.sh' || true)" ""
# User-facing texts (D34): "YubiKey certificate" / "Browser certificate"; a
# "client cert" stays only in code comments and contract internals.
expect_eq "no user-facing text (README, .env.example, docs, monitoring, theme, CLI output / help) says \"client certificate\"" \
  "$(git -C "$ROOT_DIR" grep -niE 'client cert' -- README.md .env.example docs monitoring keycloak/themes portcullis scripts/lib enroll/web group-gate/group-gate-map.conf \
      | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' || true)" ""
expect_eq "tls.yml's header says which option uses which chain and who uses it" \
  "$(grep -cE '^# (protected|protected-any|default|public): ' "$TLS_YML"):$(grep -c 'Used by' "$TLS_YML")" "4:4"

# config apply leaves tls.yml byte-identical and writes no traefik file.
CA_ROOT="$WORK/ca-root"
mkdir -p "$CA_ROOT/traefik/dynamic" "$WORK/cabin"
cp "$TLS_YML" "$CA_ROOT/traefik/dynamic/tls.yml"
printf 'PORTCULLIS_DOMAIN=ci.example.org\nACME_STAGING=false\nCONTAINER_RUNTIME=docker\n' > "$CA_ROOT/.env"
{ printf '#!/usr/bin/env bash\n'; cat "$WORK/stub-version"; printf 'exit 1\n'; } > "$WORK/cabin/docker"
chmod +x "$WORK/cabin/docker"
SUM_BEFORE="$(cksum < "$CA_ROOT/traefik/dynamic/tls.yml")"
RC=0; PATH="$WORK/cabin:$PATH" PORTCULLIS_ROOT="$CA_ROOT" "$CLI" config apply >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?
expect_eq "config apply exits 0" "$RC" 0
expect_eq "config apply leaves tls.yml byte-identical" "$(cksum < "$CA_ROOT/traefik/dynamic/tls.yml")" "$SUM_BEFORE"
expect_eq "config apply writes nothing else under traefik/" "$(find "$CA_ROOT/traefik" -type f | wc -l | tr -d ' ')" 1
case "$(cat "$WORK/out" "$WORK/err")" in *MTLS*|*mTLS*) t_fail "config apply mentions mTLS" ;; *) t_pass "config apply says nothing about mTLS" ;; esac

# ── signin reset-core (stubbed docker compose) ──
SR_ROOT="$WORK/sr-root"
mkdir -p "$SR_ROOT" "$WORK/srbin"
printf 'PORTCULLIS_DOMAIN=ci.example.org\nCONTAINER_RUNTIME=docker\n' > "$SR_ROOT/.env"
SR_CALLS="$WORK/sr-calls"
cat > "$WORK/srbin/docker" <<'STUB'
#!/usr/bin/env bash
[ "$1 $3" = "version {{json .Server.Components}}" ] && { echo '[{"Name":"Engine","Version":"29.0.0"}]'; exit 0; }
[ "$1" = compose ] || exit 97
shift
[ "$1" = --project-directory ] && shift 2
echo "dc $*" >> "$SR_CALLS"
case "$1" in
  run) if [ -n "${SR_RUN_RC:-}" ]; then echo "signin reset-core: the Hub is running on this data directory"; exit "$SR_RUN_RC"; fi
       echo "core page hub: mine -> standard" ;;
  stop) exit "${SR_STOP_RC:-0}" ;;
  start) exit "${SR_START_RC:-0}" ;;
esac
exit 0
STUB
chmod +x "$WORK/srbin/docker"
sr() {
  RC=0; : > "$SR_CALLS"
  PATH="$WORK/srbin:$PATH" PORTCULLIS_ROOT="$SR_ROOT" SR_CALLS="$SR_CALLS" "$CLI" signin reset-core "$@" >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?
  OUT="$(cat "$WORK/out")"; ERR="$(cat "$WORK/err")"
}
sr
expect_eq "signin reset-core without --yes and no tty refuses" "$RC:$(cat "$SR_CALLS")" "2:"
SR_WANT="dc stop hub
dc run --rm --no-deps -T --user 10001:10001 --label traefik.enable=false --entrypoint /usr/local/bin/hub hub signin reset-core
dc start hub"
sr --yes
expect_eq "signin reset-core --yes runs dc stop hub, dc run --rm --no-deps --entrypoint /usr/local/bin/hub hub signin reset-core, dc start hub (stubbed dc)" "$RC:$(cat "$SR_CALLS")" "0:$SR_WANT"
case "$OUT" in *"core page hub: mine -> standard"*) t_pass "signin reset-core shows the Hub's output" ;; *) t_fail "signin reset-core output: $OUT" ;; esac
SR_RUN_RC=3 sr --yes
expect_eq "signin reset-core: a failed run still starts the Hub, then fails" "$RC:$(cat "$SR_CALLS")" "1:$SR_WANT"
case "$ERR" in *"failed (exit 3): signin reset-core: the Hub is running on this data directory; the Hub was started again"*) t_pass "signin reset-core: the failure names the exit status and the Hub's message" ;; *) t_fail "signin reset-core failure: $ERR" ;; esac
case "$OUT$ERR" in *"nothing was reset"*) t_fail "signin reset-core: a failed run claims nothing was reset" ;; *) t_pass "signin reset-core: a failed run never claims nothing was reset" ;; esac
SR_STOP_RC=1 sr --yes
expect_eq "signin reset-core: a failed stop starts the Hub again and runs nothing" "$RC:$(cat "$SR_CALLS")" "1:dc stop hub
dc start hub"
SR_START_RC=1 sr --yes
expect_eq "signin reset-core: a failed start fails" "$RC" 1
case "$ERR" in *"could not be started again"*) t_pass "signin reset-core: a failed start says so" ;; *) t_fail "signin reset-core failed start: $ERR" ;; esac
mv "$SR_ROOT/.env" "$SR_ROOT/.env.x"
sr --yes
expect_eq "signin reset-core --yes without .env exits 1 before docker" "$RC:$(cat "$SR_CALLS")" "1:"
mv "$SR_ROOT/.env.x" "$SR_ROOT/.env"

# ── enroll's Vault policy: exactly the D21 paths (contract §8.1) ──
# The client certificate part: everything before the SSH section.
POLICY_PKI="$WORK/enroll-pki.hcl"
sed '/^# ── SSH (contract §18.7/,$d' "$HERE/../vault/policies/enroll.hcl" > "$POLICY_PKI"
POLICY_GOT="$(awk '
  function flush() { if (p != "") print p " " c (d != "" ? " deny=" d : ""); p = ""; c = ""; d = "" }
  /^[[:space:]]*path[[:space:]]+"/ { flush(); p = $2; gsub(/"/, "", p); ind = 0; next }
  /capabilities/ { c = $0; sub(/.*\[/, "", c); sub(/\].*/, "", c); gsub(/[" ]/, "", c); next }
  /denied_parameters/ { ind = 1; next }
  ind && /=[[:space:]]*\[\]/ { k = $1; gsub(/"/, "", k); d = (d == "" ? k : d "," k); next }
  ind && /^[[:space:]]*}/ { ind = 0; next }
  END { flush() }
' "$POLICY_PKI" | sort)"
POLICY_WANT="$(sort <<'EOF'
pki_int/sign/client-cert update deny=alt_names,ip_sans,uri_sans,other_sans
pki_file/sign/browser-cert update deny=alt_names,ip_sans,uri_sans,other_sans
pki_int/certs list
pki_file/certs list
pki_int/cert/* read
pki_file/cert/* read
pki_int/revoke update
pki_file/revoke update
pki_int/crl/rotate read
pki_file/crl/rotate read
pki_node/sign/node-worker update deny=alt_names,ip_sans,uri_sans,other_sans
pki_node/sign/node-control update deny=alt_names,ip_sans,uri_sans,other_sans
pki_node/sign/node-cluster update deny=alt_names,ip_sans,uri_sans,other_sans
pki_node/sign/node-frontdoor update deny=alt_names,ip_sans,uri_sans,other_sans
pki_node/sign/node-nodeadm update
pki_node/cert/* read
pki_node/revoke update
pki_node/crl/rotate read
EOF
)"
expect_eq "enroll.hcl grants exactly the D21 paths (sign/client-cert, sign/browser-cert, certs list, cert read, revoke, crl/rotate on both mounts) and the pki_node ones (sign node-worker / node-control, cert read, revoke, crl/rotate), nothing else" \
  "$POLICY_GOT" "$POLICY_WANT"
expect_eq "enroll.hcl's client certificate part has one path block per grant" \
  "$(grep -c '^[[:space:]]*path[[:space:]]' "$POLICY_PKI")" 18
# node-nodeadm (HA, contract §17.5) alone pins its parameters' values
# (allowed_parameters: the CN, its one SAN, exclude_cn_from_sans).
POLICY_NA="$(sed -n '/^path "pki_node\/sign\/node-nodeadm"/,/^}/p' "$POLICY_PKI")"
expect_eq "enroll.hcl's client certificate part: only capabilities and denied_parameters (no wildcard grants), allowed_parameters only on node-nodeadm" \
  "$(sed '/^path "pki_node\/sign\/node-nodeadm"/,/^}/d' "$POLICY_PKI" | grep -vE '^[[:space:]]*(#|$|path "pki_(int|file|node)/[a-z/-]+\*?" \{|capabilities = \["(update|list|read)"\]|denied_parameters = \{|"(alt_names|ip_sans|uri_sans|other_sans)" += \[\]|\})')" ""
expect_eq "enroll.hcl: node-nodeadm's allowed_parameters are exactly csr, ttl, its CN, its SAN and exclude_cn_from_sans" \
  "$(printf '%s\n' "$POLICY_NA" | grep -vE '^[[:space:]]*(path "pki_node/sign/node-nodeadm" \{|capabilities = \["update"\]|allowed_parameters = \{|"csr" += \[\]|"ttl" += \[\]|"common_name" += \["nodeadm\.control"\]|"alt_names" += \["nodeadm\.portcullis-nodeadm\.svc"\]|"exclude_cn_from_sans" = \["true"\]|\})$')" ""
# The SSH part (contract §18.7), comments and blank lines aside, is exactly
# this: no role TTL above 12 h (ttl / max_ttl pinned to whole hours up to
# 43200), no host certificates from a user role, no critical options or
# cert_type on user signs, host signs only with cert_type=host.
SSH_POLICY_WANT="$(cat <<'EOF'
path "ssh_user/sign/hg-*" {
capabilities = ["update"]
denied_parameters = {
"cert_type"        = []
"critical_options" = []
}
}
path "ssh_user/roles/hg-*" {
capabilities = ["create", "update", "read", "delete"]
allowed_parameters = {
"key_type"                 = ["ca"]
"allow_user_certificates"  = ["true"]
"allow_host_certificates"  = ["false"]
"allow_user_key_ids"       = ["true"]
"allowed_users"            = ["", "s:*", "sp:*", "u:*", "up:*"]
"allowed_extensions"       = ["permit-pty", "permit-pty,permit-port-forwarding",
"permit-pty,permit-agent-forwarding",
"permit-pty,permit-port-forwarding,permit-agent-forwarding"]
"default_extensions"       = [{}]
"allowed_critical_options" = ["", "source-address"]
"default_critical_options" = []
"allowed_user_key_lengths" = []
"ttl"                      = ["3600", "7200", "10800", "14400", "18000", "21600",
"25200", "28800", "32400", "36000", "39600", "43200"]
"max_ttl"                  = ["3600", "7200", "10800", "14400", "18000", "21600",
"25200", "28800", "32400", "36000", "39600", "43200"]
}
}
path "ssh_user/roles/" {
capabilities = ["list"]
}
path "ssh_host/sign/host" {
capabilities = ["update"]
allowed_parameters = {
"cert_type" = ["host"]
"*"         = []
}
}
path "ssh_user/config/ca" {
capabilities = ["read"]
}
path "ssh_host/config/ca" {
capabilities = ["read"]
}
path "sys/mounts/ssh_user/tune" {
capabilities = ["read"]
}
path "sys/mounts/ssh_host/tune" {
capabilities = ["read"]
}
path "ssh_host/roles/host" {
capabilities = ["read"]
}
EOF
)"
expect_eq "enroll.hcl's SSH part is exactly contract §18.7's" \
  "$(sed -n '/^# ── SSH (contract §18.7/,$p' "$HERE/../vault/policies/enroll.hcl" | grep -vE '^[[:space:]]*(#|$)' | sed 's/^[[:space:]]*//')" "$SSH_POLICY_WANT"
SSH_TTLS="$(sed -n '/^# ── SSH (contract §18.7/,$p' "$HERE/../vault/policies/enroll.hcl" | tr -d '\n' | grep -oE '"(max_)?ttl" += \[[^]]*\]' | grep -oE '"[0-9]+"' | tr -d '"' | sort -n | uniq)"
expect_eq "enroll.hcl: ssh_user role TTLs are exactly the whole hours up to 12 h (none above)" "$(printf '%s\n' "$SSH_TTLS" | tr '\n' ' ')" "3600 7200 10800 14400 18000 21600 25200 28800 32400 36000 39600 43200 "

# ── ssh_setup: the SSH CA mounts (contract §18.7; stub vault) ──
# State in $SS_DIR: mounts.json (vault secrets list -format=json),
# ca-<mount> (its CA public key line; absent = no CA yet). Every call is
# logged to $SS_DIR/calls.
SS_DIR="$WORK/ssh-setup"; SS_BIN="$WORK/ssh-setup-bin"
mkdir -p "$SS_DIR" "$SS_BIN"
cat > "$SS_BIN/vault" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$SS_DIR/calls"
case "$1 $2" in
  "secrets enable") m="${3#-path=}"; jq --arg m "$m/" '. + {($m): {type: "ssh", config: {max_lease_ttl: 2764800}}}' "$SS_DIR/mounts.json" > "$SS_DIR/m" && mv "$SS_DIR/m" "$SS_DIR/mounts.json" ;;
  "secrets tune") ;;
  "read -field=public_key")
    m="${3%/config/ca}"
    if [ -f "$SS_DIR/ca-$m" ]; then cat "$SS_DIR/ca-$m"; else
      printf 'Error reading %s/config/ca: Error making API request.\n\nCode: 400. Errors:\n\n* keys haven'"'"'t been configured yet\n' "$m" >&2; exit 2; fi ;;
  "write ssh_user/config/ca"|"write ssh_host/config/ca") m="${2%/config/ca}"; echo "ssh-ed25519 AAAA$m" > "$SS_DIR/ca-$m" ;;
  "write ssh_host/roles/host") ;;
  *) echo "unexpected vault call: $*" >&2; exit 1 ;;
esac
STUB
chmod +x "$SS_BIN/vault"
ss() {
  RC=0; : > "$SS_DIR/calls"
  OUT="$(PATH="$SS_BIN:$PATH" SS_DIR="$SS_DIR" bash -c '
    source "$1/scripts/lib/common.sh"; source "$1/scripts/lib/vault.sh"; source "$1/scripts/lib/pki.sh"
    ssh_setup "$(cat "$SS_DIR/mounts.json")"' _ "$HERE/.." 2>&1)" || RC=$?
}
echo '{"pki_int/": {"type": "pki", "config": {"max_lease_ttl": 157680000}}}' > "$SS_DIR/mounts.json"
ss
expect_eq "ssh_setup: a fresh Vault exits 0" "$RC" 0
expect_eq "ssh_setup: a fresh Vault gets both mounts, caps, ed25519 CAs and the host role (contract §18.7)" "$(grep -v '^read ' "$SS_DIR/calls")" \
'secrets enable -path=ssh_user ssh
secrets tune -max-lease-ttl=12h ssh_user
write ssh_user/config/ca generate_signing_key=true key_type=ed25519
secrets enable -path=ssh_host ssh
secrets tune -max-lease-ttl=2160h ssh_host
write ssh_host/config/ca generate_signing_key=true key_type=ed25519
write ssh_host/roles/host key_type=ca allow_host_certificates=true allow_user_certificates=false allow_user_key_ids=true allowed_domains=* allow_subdomains=true allow_bare_domains=true ttl=2160h max_ttl=2160h'
# The tuned caps as Vault lists them.
jq '."ssh_user/".config.max_lease_ttl = 43200 | ."ssh_host/".config.max_lease_ttl = 7776000' "$SS_DIR/mounts.json" > "$SS_DIR/m" && mv "$SS_DIR/m" "$SS_DIR/mounts.json"
ss
expect_eq "ssh_setup: a second run exits 0" "$RC" 0
expect_eq "ssh_setup: a second run creates nothing (only the host role is rewritten)" "$(grep -cE '^(secrets |write ssh_(user|host)/config/ca)' "$SS_DIR/calls"):$(grep -c '^write ssh_host/roles/host ' "$SS_DIR/calls")" "0:1"
jq '."ssh_user/".config.max_lease_ttl = 86400' "$SS_DIR/mounts.json" > "$SS_DIR/bad.json"
cp "$SS_DIR/mounts.json" "$SS_DIR/good.json"; cp "$SS_DIR/bad.json" "$SS_DIR/mounts.json"
ss
expect_eq "ssh_setup: another cap on ssh_user fails" "$RC" 1
case "$OUT" in *"ssh_user/ has max_lease_ttl 86400 s, not 12h"*) t_pass "ssh_setup: the cap failure names the mount and the fix" ;; *) t_fail "ssh_setup cap: $OUT" ;; esac
expect_eq "ssh_setup: a cap failure changes nothing" "$(grep -cE '^(secrets |write )' "$SS_DIR/calls")" 0
cp "$SS_DIR/good.json" "$SS_DIR/mounts.json"
echo "ssh-rsa AAAAold" > "$SS_DIR/ca-ssh_host"
ss
expect_eq "ssh_setup: a non-ed25519 CA fails (never replaced)" "$RC:$(grep -c 'config/ca generate' "$SS_DIR/calls")" "1:0"
case "$OUT" in *"the ssh_host CA is not ed25519 (ssh-rsa)"*) t_pass "ssh_setup: the CA failure names the mount and the type" ;; *) t_fail "ssh_setup CA type: $OUT" ;; esac
echo "ssh-ed25519 AAAAssh_host" > "$SS_DIR/ca-ssh_host"
jq '."ssh_user/".type = "kv"' "$SS_DIR/good.json" > "$SS_DIR/mounts.json"
ss
expect_eq "ssh_setup: ssh_user as another engine fails" "$RC" 1
case "$OUT" in *"ssh_user/ is a kv engine, not ssh"*) t_pass "ssh_setup: the engine failure names it" ;; *) t_fail "ssh_setup engine: $OUT" ;; esac
expect_eq "pki_setup calls ssh_setup on both paths (existing CA and new CA)" "$(grep -cE '^ +ssh_setup "[$]mounts"$' "$HERE/../scripts/lib/pki.sh")" 2

# ── cert list / revoke / enroll over both CAs (stub vault + ykman) ──
CT_ROOT="$WORK/cert-root"
CT_BIN="$WORK/cert-bin"
CT_DATA="$WORK/cert-data"
mkdir -p "$CT_ROOT/certs/revocation" "$CT_BIN" "$CT_DATA"
printf 'PORTCULLIS_DOMAIN=example.test\nCONTAINER_RUNTIME=docker\n' > "$CT_ROOT/.env"
# ct_cert <serial> <cn> <revocation_time> — Vault's JSON for a certificate.
ct_cert() {
  openssl ecparam -genkey -name prime256v1 -out "$CT_DATA/$1.key" 2>/dev/null
  openssl req -new -x509 -key "$CT_DATA/$1.key" -subj "/CN=$2" -days 30 -out "$CT_DATA/$1.pem" 2>/dev/null
  jq -n --rawfile c "$CT_DATA/$1.pem" --argjson rt "$3" '{data: {certificate: $c, revocation_time: $rt}}' > "$CT_DATA/$1.json"
}
ct_cert aa_01 alice 0
ct_cert bb_02 alice 0
ct_cert bb_03 bob 1767225600
cat > "$CT_BIN/vault" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$CT_CALLS"
# Like the real CLI (Vault 1.17), every API error exits 2 with an error
# text; only "No value found at <path>" means nothing is there.
# CT_SEALED=1: the lists answer exit 0 with no list (a sealed Vault's empty table).
if [ -n "${CT_SEALED:-}" ] && [ "$1" = list ]; then exit 0; fi
case "$*" in
  "read -format=json pki_int/cert/dd:44")
    printf 'Error reading pki_int/cert/dd:44: Error making API request.\n\nCode: 403. Errors:\n\n* permission denied\n' >&2; exit 2 ;;
  "read -format=json pki_file/cert/dd:44") cat "$CT_DATA/bb_02.json" ;;
  "list -format=json pki_int/certs") echo '["aa:01"]' ;;
  "list -format=json pki_file/certs") echo '["bb:02","bb:03"]' ;;
  "read -format=json pki_int/cert/aa:01") cat "$CT_DATA/aa_01.json" ;;
  "read -format=json pki_file/cert/bb:02") cat "$CT_DATA/bb_02.json" ;;
  "read -format=json pki_file/cert/bb:03") cat "$CT_DATA/bb_03.json" ;;
  "read -format=json pki_"*/cert/*) echo "No value found at ${3}" >&2; exit 2 ;;
  "list -format=json pki_int/certs/revoked") echo "No value found at pki_int/certs/revoked" >&2; exit 2 ;;
  "list -format=json pki_file/certs/revoked") echo '["bb:02","bb:03"]' ;;
  "write -format=json pki_int/sign/client-cert "*) jq -n --rawfile c "$CT_DATA/aa_01.pem" '{data: {certificate: $c}}' ;;
  "write pki_"*/revoke\ *|"read -format=json pki_"*/crl/rotate) ;;
  *) echo "unexpected vault call: $*" >&2; exit 1 ;;
esac
STUB
cat > "$CT_BIN/ykman" <<'STUB'
#!/usr/bin/env bash
echo "ykman $*" >> "$CT_CALLS"
case "$1 $2 $3" in
  "piv keys generate"|"piv certificates request") eval "out=\${$#}"; echo PEM > "$out" ;;
esac
exit 0
STUB
chmod +x "$CT_BIN/vault" "$CT_BIN/ykman"
ct() {
  RC=0
  rm -f "$WORK/cert-calls"; touch "$WORK/cert-calls"
  PATH="$CT_BIN:$PATH" CT_SEALED="${CT_SEALED:-}" CT_CALLS="$WORK/cert-calls" CT_DATA="$CT_DATA" VAULT_TOKEN=t PORTCULLIS_ROOT="$CT_ROOT" \
    "$CLI" cert "$@" >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?
  OUT="$(cat "$WORK/out")"; ERR="$(cat "$WORK/err")"
}
ct list --all
expect_eq "cert list --all exits 0" "$RC" 0
expect_eq "cert list --all prints KIND YubiKey / Browser and revoked rows" \
  "$(printf '%s\n' "$OUT" | awk '{print $1, $2, $3, $4}')" \
  "SERIAL KIND COMMON NAME
aa:01 YubiKey alice valid
bb:02 Browser alice valid
bb:03 Browser bob revoked"
ct list
expect_eq "cert list hides revoked rows" "$(printf '%s\n' "$OUT" | awk 'NR > 1 {print $1}' | tr '\n' ' ')" "aa:01 bb:02 "
ct revoke --yes bb:02
expect_eq "cert revoke <pki_file serial> exits 0" "$RC" 0
expect_eq "cert revoke <pki_file serial> revokes on pki_file and rotates pki_file's CRL" \
  "$(grep -E '/revoke |crl/rotate' "$WORK/cert-calls")" \
  "write pki_file/revoke serial_number=bb:02
read -format=json pki_file/crl/rotate"
expect_eq "cert revoke looks the serial up on pki_int first" "$(grep -cx 'read -format=json pki_int/cert/bb:02' "$WORK/cert-calls")" 1
case "$OUT" in *"Browser certificate (pki_file)"*) t_pass "cert revoke names the certificate's kind" ;; *) t_fail "cert revoke kind: $OUT" ;; esac
expect_eq "cert revoke syncs the union of both CAs' revoked serials" \
  "$(grep -v '^#' "$CT_ROOT/certs/revocation/revoked-serials.txt" | tr '\n' ' ')" "bb:02 bb:03 "
ct revoke --yes aa:01
expect_eq "cert revoke <pki_int serial> revokes on pki_int and rotates pki_int's CRL" \
  "$(grep -E '/revoke |crl/rotate' "$WORK/cert-calls")" \
  "write pki_int/revoke serial_number=aa:01
read -format=json pki_int/crl/rotate"
ct revoke --yes cc:99
expect_eq "cert revoke of an unknown serial exits 1" "$RC" 1
expect_eq "cert revoke of an unknown serial revokes nothing" "$(grep -c '/revoke ' "$WORK/cert-calls")" 0
ct revoke --yes dd:44
expect_eq "cert revoke: a 403 on pki_int (exit 2) is an error, not 'look on pki_file'" "$RC" 1
expect_eq "cert revoke: a 403 on pki_int revokes nothing" "$(grep -c '/revoke ' "$WORK/cert-calls")" 0
expect_eq "cert revoke: a 403 on pki_int never reads pki_file" "$(grep -c 'pki_file/cert/dd:44' "$WORK/cert-calls")" 0
CT_SEALED=1 ct list --all
expect_eq "cert list: a sealed Vault's empty answer (exit 0, no list) fails" "$RC" 1
ct enroll alice
expect_eq "cert enroll exits 0 (stub ykman)" "$RC" 0
case "$OUT" in *"https://people.example.test/signin"*) t_pass "cert enroll's renewal hint names https://people.<domain>/signin" ;; *) t_fail "cert enroll's renewal hint: $OUT" ;; esac
case "$OUT" in *"enroll.example.test"*) t_fail "cert enroll still names enroll.<domain>" ;; *) t_pass "cert enroll no longer names enroll.<domain>" ;; esac
expect_eq "cert enroll signs with pki_int's client-cert role" "$(grep -c '^write -format=json pki_int/sign/client-cert .*common_name=alice' "$WORK/cert-calls")" 1

# ── ssh breakglass-cert / enroll-self (contract §18.10; stub vault) ──
BG_ROOT="$WORK/bg-root"; BG_BIN="$WORK/bg-bin"
mkdir -p "$BG_ROOT/secrets" "$BG_BIN"
ssh-keygen -q -t ed25519 -N '' -C '' -f "$WORK/bg-ca" >/dev/null
ssh-keygen -q -t ed25519 -N '' -C '' -f "$WORK/bg-user" >/dev/null
ssh-keygen -q -s "$WORK/bg-ca" -I pc-breakglass:outage -n u:alice@web -z 4242 -V +1h "$WORK/bg-user.pub" >/dev/null 2>&1
cat > "$BG_BIN/vault" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$BG_CALLS"
cat > "$BG_STDIN"
case "$*" in
  "write -format=json ssh_user/sign/hg-web -") jq -n --rawfile c "$BG_CERT" '{data: {signed_key: $c, serial_number: "10:92"}}' ;;
  *) echo "Error writing data: Code: 400" >&2; exit 2 ;;
esac
STUB
chmod +x "$BG_BIN/vault"
bg() {
  RC=0; : > "$WORK/bg-calls"
  PATH="$BG_BIN:$PATH" BG_CALLS="$WORK/bg-calls" BG_STDIN="$WORK/bg-stdin" BG_CERT="$WORK/bg-user-cert.pub" \
    VAULT_TOKEN=ROOT-TOKEN-BG-777 PORTCULLIS_ROOT="$BG_ROOT" "$CLI" ssh breakglass-cert "$@" >"$WORK/out" 2>"$WORK/err" </dev/null || RC=$?
  OUT="$(cat "$WORK/out")"; ERR="$(cat "$WORK/err")"
}
bg --user alice --host-group web --ttl 1h --key "$WORK/bg-user.pub" --note outage
expect_eq "ssh breakglass-cert exits 0" "$RC" 0
expect_eq "ssh breakglass-cert prints the certificate" "$(printf '%s\n' "$OUT" | grep -c '^ssh-ed25519-cert-v01@openssh.com ')" 1
expect_eq "ssh breakglass-cert: one sign on ssh_user/sign/hg-web, the body on stdin" "$(cat "$WORK/bg-calls")" "write -format=json ssh_user/sign/hg-web -"
expect_eq "ssh breakglass-cert: the root token is on no argv" "$(grep -c 'ROOT-TOKEN-BG-777' "$WORK/bg-calls" || true)" 0
expect_eq "ssh breakglass-cert: the sign body (principal, ttl, permit-pty map, key id)" \
  "$(jq -c '[.valid_principals, .ttl, .extensions, .key_id, (.public_key | startswith("ssh-ed25519 "))]' "$WORK/bg-stdin")" \
  '["u:alice@web","3600s",{"permit-pty":""},"pc-breakglass:outage",true]'
expect_eq "ssh breakglass-cert: the record line (serial, principal, fingerprint, note) in secrets/ssh/breakglass.jsonl" \
  "$(jq -c '[.user, .host_group, .principals, .serial, (.key_fp | startswith("SHA256:")), .note, (.valid_before | endswith("Z")), (.public_key | startswith("ssh-ed25519 "))]' "$BG_ROOT/secrets/ssh/breakglass.jsonl")" \
  '["alice","web",["u:alice@web"],"4242",true,"outage",true,true]'
expect_eq "ssh breakglass-cert: the record 0640, its directory 0750" "$(file_mode "$BG_ROOT/secrets/ssh/breakglass.jsonl"):$(file_mode "$BG_ROOT/secrets/ssh")" "640:750"
for bad in "--user alice --account deploy --host-group web --ttl 1h --key $WORK/bg-user.pub" \
           "--host-group web --ttl 1h --key $WORK/bg-user.pub" \
           "--user Alice --host-group web --ttl 1h --key $WORK/bg-user.pub" \
           "--user alice --host-group portcullis-servers --ttl 1h --key $WORK/bg-user.pub" \
           "--user alice --host-group web --ttl 13h --key $WORK/bg-user.pub" \
           "--user alice --host-group web --ttl 4m --key $WORK/bg-user.pub" \
           "--user alice --host-group web --ttl 1d --key $WORK/bg-user.pub" \
           "--user alice --host-group web --ttl 1h --key $WORK/bg-user.pub --note bad;note" \
           "--user alice --host-group web --ttl 1h"; do
  # shellcheck disable=SC2086
  bg $bad
  expect_eq "ssh breakglass-cert $bad → exit 2, nothing signed" "$RC:$(wc -l < "$WORK/bg-calls" | tr -d ' ')" "2:0"
done
bg --user alice --host-group web --ttl 1h --key "$WORK/bg-user"
expect_eq "ssh breakglass-cert refuses a private key file (nothing signed)" "$RC:$(wc -l < "$WORK/bg-calls" | tr -d ' ')" "1:0"
bg --account deploy --host-group web --ttl 30m --key "$WORK/bg-user.pub"
expect_eq "ssh breakglass-cert: a certificate naming other principals than asked is refused, nothing recorded" \
  "$RC:$(jq -r '.valid_principals' "$WORK/bg-stdin"):$(wc -l < "$BG_ROOT/secrets/ssh/breakglass.jsonl" | tr -d ' ')" "1:s:deploy@web:1"
# Ruling RR3: --approved asks for the approved principal (up:).
ssh-keygen -q -s "$WORK/bg-ca" -I pc-breakglass:outage -n up:alice@web -z 4244 -V +1h "$WORK/bg-user.pub" >/dev/null 2>&1
bg --user alice --host-group web --ttl 1h --key "$WORK/bg-user.pub" --approved
expect_eq "ssh breakglass-cert --approved signs up:alice@web" "$RC:$(jq -r '.valid_principals' "$WORK/bg-stdin")" "0:up:alice@web"
# L-A6: a certificate naming the asked principal and another one too.
ssh-keygen -q -s "$WORK/bg-ca" -I pc-breakglass:outage -n u:alice@web,u:bob@web -z 4243 -V +1h -O clear "$WORK/bg-user.pub" >/dev/null 2>&1
bg --user alice --host-group web --ttl 1h --key "$WORK/bg-user.pub"
expect_eq "ssh breakglass-cert: a certificate naming the principal and another one is refused, nothing recorded" \
  "$RC:$(wc -l < "$BG_ROOT/secrets/ssh/breakglass.jsonl" | tr -d ' ')" "1:2"
RC=0; PORTCULLIS_ROOT="$BG_ROOT" "$CLI" ssh enroll-self pcenrol1.abc >/dev/null 2>&1 </dev/null || RC=$?
expect_eq "ssh enroll-self: a code on the command line is refused (exit 2)" "$RC" 2
RC=0; PORTCULLIS_ROOT="$BG_ROOT" "$CLI" ssh enroll-self --no-ssh >/dev/null 2>&1 </dev/null || RC=$?
expect_eq "ssh enroll-self --no-ssh exits 0 and does nothing" "$RC" 0
expect_eq "ssh enroll-self passes the code on stdin, never argv" \
  "$(sed -n '/^ssh_enroll_self()/,/^}/p' "$HERE/../scripts/lib/ssh.sh" | grep -c 'printf .%s\\n. "$code" | "${sudo\[@\]}" "$SSH_PORTCULLIS_BIN" "${args\[@\]}"')" 1

expect_eq "docker was never called" "$(cat "$STUB_CALLS" 2>/dev/null)" ""

echo ""
# lldap_service_account runs under set -e at init: it must never return
# non-zero to say "changed" (that would abort init right after creating the
# account) — it signals LLDAP_SA_CHANGED instead.
sa_body="$(sed -n '/^lldap_service_account() {/,/^}/p' "$HERE/../scripts/lib/users.sh")"
expect_eq "lldap_service_account never returns non-zero" "$(printf '%s\n' "$sa_body" | grep -cE 'return [1-9]|return \$' || true)" "0"
expect_eq "lldap_service_account sets LLDAP_SA_CHANGED" "$(printf '%s\n' "$sa_body" | grep -c 'LLDAP_SA_CHANGED=true' | awk '{print ($1>0)?"yes":"no"}')" "yes"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]

