#!/usr/bin/env bash
# test_hostcare_vm.sh — a dry run of .github/ci/e2e-hostcare-vm.sh's phases
# (ci.yml jobs e2e-hostcare-vm / e2e-hostcare-local) against a fake
# e2e-ha-vm-setup.sh (its ssh, reset), a fake hostcare-prior-check.sh and a
# fake sudo on PATH: no VM is reached and nothing on this host changes. It
# checks the order ruling R29 asks for (the dirty marker before any change;
# putback's marker removed only on a host whose steps 1–5 succeeded AND whose
# `compare before putback` was identical — taken before the harness's reset
# and prep, which would hide drift —, then the reset of exactly those; a
# difference, a failed down -v, reset or prep marks the VM again and asks for
# the golden fallback: never a VM left unmarked; a failed no-CLI hostcare
# disable keeps its files), that the local target never writes a marker and
# runs only with RUNNER_ENVIRONMENT=github-hosted, the kernel .debs only when
# hc_old_kernels runs, the domain check, and the pin built from fixture apt
# roots written here (every .sources / .list, mirror+file lists, the
# refusals; never this host's /etc/apt) plus its effect check (a simulated
# dist-upgrade changes only pc-hc-e2e), the R50 runtime fake (local freeze
# only: picked, pinned, wanted by the effect check), install's init then
# dns setup. dpkg, dpkg-query, apt-cache, apt-get and uname are faked for
# the local target. Run by CI unit-tests; needs jq.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
H=.github/ci/e2e-hostcare-vm.sh
# CI's workflow-wide COMPOSE_FILE (docker-compose.yml:docker-compose.ci.yml)
# would be refused by every local phase (local_compose): the cases that
# need a value set it themselves (5c).
unset COMPOSE_FILE
# Nor anything else a CI job's (or a dispatch's) environment sets that the
# phases select on: E2E_SCENARIOS naming no hc_worker_* skips vm2's Docker
# and join, the workflow's PORTCULLIS_DOMAIN / PORTCULLIS_PUBLIC_IPV4 feed
# local_env, the runner's GITHUB_OUTPUT / GITHUB_STEP_SUMMARY would get this
# dry run's golden=needed and summary lines. Each case that needs one sets
# it itself.
unset E2E_SCENARIOS E2E_FAIL_FAST E2E_PY E2E_HC_APT E2E_HA_VM_ACME_CA \
  HUB_LOCAL HUB_IMAGE KEYCLOAK_LOCAL KEYCLOAK_IMAGE RELAY_IMAGE AGENT_IMAGE \
  PORTCULLIS_DOMAIN PORTCULLIS_PUBLIC_IPV4 \
  RUNNER_ENVIRONMENT RUNNER_TEMP GITHUB_OUTPUT GITHUB_STEP_SUMMARY
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "ok: $1"; }
bad() { failn=$((failn + 1)); echo "FAIL: $1"; }
expect_in() { if grep -qF -- "$3" <<<"$2"; then ok "$1"; else bad "$1"; printf '  %s not in:\n%s\n' "$3" "$2" | head -40; fi; }
expect_not_in() { if grep -qF -- "$3" <<<"$2"; then bad "$1"; printf '  %s in:\n%s\n' "$3" "$2" | head -40; else ok "$1"; fi; }
expect_rc() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (exit $2, want $3)"; fi; }
# line_of <log> <text> — the first line number holding text (0: none).
line_of() { local n; n="$(grep -nF -- "$2" <<<"$1" | head -1 | cut -d: -f1)"; echo "${n:-0}"; }

mkdir -p "$W/bin" "$W/d" "$W/home/e2e-hostcare/before"
echo '{"user": "ubuntu", "domain": "ha.example.test", "vms": [{"vm": "vm1", "public": "192.0.2.1", "private": "10.0.0.1"}, {"vm": "vm2", "public": "192.0.2.2", "private": "10.0.0.2"}, {"vm": "vm3", "public": "192.0.2.3", "private": "10.0.0.3"}, {"vm": "vm4", "public": "192.0.2.4", "private": "10.1.0.4"}]}' > "$W/d/inventory.json"
LOG="$W/log"

# The fake e2e-ha-vm-setup.sh: `ssh <vm> <cmd>` answers the harness's
# remote commands (logged), `reset <vm>…` is logged.
cat > "$W/setup.sh" <<'EOF'
#!/usr/bin/env bash
L="${FAKE_LOG:?}"
case "$1" in
  reset) shift; echo "RESET $*" >> "$L"; exit "${FAKE_RESET_RC:-0}" ;;
  prep) shift; echo "PREP $*" >> "$L"; exit "${FAKE_PREP_RC:-0}" ;;
  ssh) shift; h="$1"; shift; cmd="$*" ;;
  *) echo "fake setup: $1" >&2; exit 1 ;;
esac
case "$h" in vm1|vm2|vm3|vm4) ;; *) echo "FAIL: $h isn't in the inventory" >&2; exit 2 ;; esac
first="$(printf '%s' "$cmd" | head -1)"
printf '%s: %s\n' "$h" "$first" >> "$L"
# Every line of every ssh command string, when a case asks for it.
[ -z "${FAKE_CMDS:-}" ] || printf '%s\n' "$cmd" >> "$FAKE_CMDS"
case "$cmd" in
  *"> /var/lib/e2e-hostcare-dirty"*) echo "MARK $h $(grep -o '[0-9A-Za-z-]* host-care e2e[^"]*' <<<"$cmd" | head -1)" >> "$L"; exit 0 ;;
  # freeze's scratch reset: a stdin body for the operator's sh.
  "sh -s") body="$(cat)"; echo "SCRATCH $h $(printf '%s' "$body" | tr '\n' ';')" >> "$L"; exit 0 ;;
  # The unmark: the rm a stdin body for root's sh (never in the ssh string).
  "sudo sh -s") body="$(cat)"; [ "$body" = "rm -f /var/lib/e2e-hostcare-dirty" ] && echo "UNMARK $h" >> "$L"; exit 0 ;;
  ". /etc/os-release"*) printf noble; exit 0 ;;
  "uname -r") echo 6.8.0-1001-aws; exit 0 ;;
  "uname -m") echo x86_64; exit 0 ;;
  # install (6b): the records after init; FAKE_DNS_RC fails them.
  "~/e2e-hostcare/pc dns setup --yes") exit "${FAKE_DNS_RC:-0}" ;;
  "cat ~/e2e-hostcare/before/kernel") echo 6.8.0-1001-aws; exit 0 ;;
  # The join phase (vm2 joins vm1 as a worker).
  "~/e2e-hostcare/pc link init") echo "LINKINIT $h" >> "$L"; exit 0 ;;
  "~/e2e-hostcare/pc link status --json") echo '{"up": true}'; exit 0 ;;
  "~/e2e-hostcare/pc worker join --runtime docker")
    cat > "${FAKE_JOINCODE:?}"; echo "JOIN $h" >> "$L"
    [ -z "${FAKE_JOIN_ECHO:-}" ] || cat "$FAKE_JOINCODE"
    echo "joined"; exit "${FAKE_JOIN_RC:-0}" ;;
  "~/e2e-hostcare/pc worker status --json") echo '{"agent": {"state": "ready", "server_id": "vm2"}}'; exit 0 ;;
  "~/e2e-hostcare/hubapi GET /api/servers/vm2") printf '200\n{"state": "ready"}\n'; exit 0 ;;
  "test -e ~/e2e-hostcare/worker-joining") [ -n "${FAKE_JOINED:-}" ] ;;
  "bash -s"|"bash -s -- "*)
    body="$(cat)"; arg="${cmd#bash -s}"; arg="${arg# -- }"
    case "$body" in
      *putback-ok*)
        echo "putback: steps on $h"
        echo "PUTBACK $h $arg" >> "$L"
        v="FAKE_PUTBACK_FAIL_$h"; [ -n "${!v:-}" ] && { echo "putback: FAILED: 2. the fixture repo removed"; exit 0; }
        echo putback-ok; exit 0 ;;
      *docker-compose-v2*) echo "DOCKERBODY $h" >> "$L"; exit "${FAKE_DOCKER_RC:-0}" ;;
      *Pin-Priority*) echo "PINBODY $h $arg" >> "$L"; PATH="$FAKE_SUDO_DIR:$PATH" bash -c "$body" pin "$arg"; exit $? ;;
      *"apt-get download"*) echo "DEBS $h" >> "$L"; exit 0 ;;
      *"dist-upgrade"*) echo "EFFECT $h" >> "$L"; printf '%s\n' "${FAKE_UPGRADE-Inst pc-hc-e2e}"; exit "${FAKE_UPGRADE_RC:-0}" ;;
    esac; exit 0 ;;
  "[ -x "*) [ -n "${FAKE_CHECKOUT:-}" ] ;;
  # step 5: compose removes the stack's volumes, every profile
  # (`./portcullis down` takes no -v).
  "cd "*" && docker compose --profile '*' down -v --remove-orphans") echo "DOWN $h" >> "$L"; exit "${FAKE_DOWN_RC:-0}" ;;
  *"pc down"*) echo "BAD-DOWN $h" >> "$L"; exit 2 ;;
  *) [ -t 0 ] || cat >/dev/null; exit 0 ;;
esac
EOF
# The fake hostcare-prior-check.sh: snapshot logged; compare <h> before <n>
# differs for the words of FAKE_DIFF naming <h> (any compare) or <h>:<n>.
cat > "$W/prior.sh" <<'EOF'
#!/usr/bin/env bash
echo "PRIOR $*" >> "${FAKE_LOG:?}"
case "$1" in
  snapshot) exit 0 ;;
  compare) case " ${FAKE_DIFF:-} " in *" $2 "*|*" $2:$4 "*) echo "--- packages"; echo "+linux-image-x"; exit 1 ;; esac; exit 0 ;;
esac
exit 2
EOF
# The fake sudo (the pin body, the local target): logged, never run, except
# the pin's install, copied into $W/pin; `test` says no.
mkdir -p "$W/sudo"
cat > "$W/sudo/sudo" <<'EOF'
#!/usr/bin/env bash
echo "SUDO $*" >> "${FAKE_LOG:?}"
case "$1" in
  install) for a in "$@"; do last="$a"; done; case "$last" in */preferences.d/90-e2e-hostcare) cp "${@: -2:1}" "$FAKE_PIN"; echo "PIN-TO $last" >> "$FAKE_LOG" ;; esac; exit 0 ;;
  test) case "$*" in *prior.json*) [ -n "${FAKE_PRIOR:-}" ] ;; *" /var/lib/docker"|*" /etc/docker") [ -n "${FAKE_DOCKER_DIRS:-}" ] ;;
      "test -x /usr/local/lib/portcullis/nodeagent") [ -n "${FAKE_NA:-}" ] ;; *) exit 1 ;; esac ;;
  /usr/local/lib/portcullis/hostcare) exit "${FAKE_HC_DISABLE_RC:-0}" ;;
  # R65: nodeagent's state (FAKE_NA_STATE, then off once a disable ran),
  # its hostcare unit's ActiveState (FAKE_NA_UNIT: busy-N = active for N
  # reads then inactive, unreadable = no answer, else that word) and its
  # disable (FAKE_NA_DISABLE_RC; FAKE_NA_STATE2 = the state it leaves,
  # whatever its exit), each only under timeout.
  timeout) case "$*" in
      "timeout -k 5 30 /usr/local/lib/portcullis/nodeagent hostcare state")
        if [ -s "$FAKE_NA_DONE" ]; then cat "$FAKE_NA_DONE"; elif [ -e "$FAKE_NA_DONE" ]; then echo off; else echo "${FAKE_NA_STATE:-on}"; fi; exit 0 ;;
      "timeout 10 systemctl show -p ActiveState --value portcullis-nodeagent-hostcare.service")
        u="${FAKE_NA_UNIT:-inactive}"
        case "$u" in
          busy-*) n=$(( $(cat "$FAKE_NA_READS" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$FAKE_NA_READS"
            if [ "$n" -le "${u#busy-}" ]; then echo active; else echo inactive; fi ;;
          unreadable) exit 1 ;;
          *) echo "$u" ;;
        esac; exit 0 ;;
      "timeout -k 30 180 /usr/local/lib/portcullis/nodeagent hostcare disable")
        if [ -n "${FAKE_NA_STATE2:-}" ]; then echo "$FAKE_NA_STATE2" > "$FAKE_NA_DONE"
        elif [ "${FAKE_NA_DISABLE_RC:-0}" = 0 ]; then : > "$FAKE_NA_DONE"; fi
        exit "${FAKE_NA_DISABLE_RC:-0}" ;;
      *) exit 99 ;;
    esac ;;
  # R58: a unit's ActiveState (active for the units FAKE_HC_ACTIVE names).
  systemctl) [ "$2" = show ] || exit 0
    case " ${FAKE_HC_ACTIVE:-} " in *" ${*: -1} "*) echo active ;; *) echo inactive ;; esac; exit 0 ;;
  bash|sh) [ -t 0 ] || cat >/dev/null; exit 0 ;;
  # apt-get update fails its first FAKE_APT_UPDATE_FAILS calls (counted in
  # $FAKE_APT_N): the harness's apt_update retry.
  apt-get) case " $* " in *" update "*)
      n=$(( $(cat "$FAKE_APT_N" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$FAKE_APT_N"
      [ "$n" -gt "${FAKE_APT_UPDATE_FAILS:-0}" ] || exit 100 ;; esac; exit 0 ;;
esac
exit 0
EOF
for t in docker apt-get systemctl; do printf '#!/usr/bin/env bash\necho "%s $*" >> "${FAKE_LOG:?}"\nexit 0\n' "$t" > "$W/sudo/$t"; done
chmod 755 "$W/setup.sh" "$W/prior.sh" "$W/sudo/"*
export E2E_HC_SETUP="$W/setup.sh" E2E_HC_PRIOR="$W/prior.sh" E2E_HA_VM_DIR="$W/d" FAKE_LOG="$LOG" FAKE_SUDO_DIR="$W/sudo" FAKE_PIN="$W/pin"
export E2E_HC_APT_PAUSE=0 FAKE_APT_N="$W/apt-n"
export GITHUB_RUN_ID=4242 GITHUB_RUN_ATTEMPT=2 E2E_ARTIFACTS="$W/art"
# The pin's apt roots: fixtures written here, never this host's /etc/apt.
# apt_root <name> — $W/apt-<name> with sources.list.d/ and preferences.d/.
apt_root() { mkdir -p "$W/apt-$1/sources.list.d" "$W/apt-$1/preferences.d"; printf '%s' "$W/apt-$1"; }
A_PLAIN="$(apt_root plain)"
printf '%s\n' 'Types: deb' 'URIs: http://archive.ubuntu.com/ubuntu/ http://us-west-2.ec2.archive.ubuntu.com/ubuntu/' \
  'Suites: noble noble-updates' 'Components: main' 'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' '' \
  'Types: deb' 'URIs: https://security.ubuntu.com:443/ubuntu' 'Suites: noble-security' 'Components: main' \
  > "$A_PLAIN/sources.list.d/ubuntu.sources"
A_MIRROR="$(apt_root mirror)"
printf 'http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n# a comment\n\nhttps://archive.ubuntu.com/ubuntu/\tpriority:2\n' > "$W/apt-mirrors.txt"
printf '%s\n' 'Types: deb' "URIs: mirror+file:$W/apt-mirrors.txt" 'Suites: noble noble-updates' 'Components: main' '' \
  'Types: deb' 'URIs: http://security.ubuntu.com/ubuntu' 'Suites: noble-security' 'Components: main' \
  > "$A_MIRROR/sources.list.d/ubuntu.sources"
A_LEGACY="$(apt_root legacy)"
printf '%s\n' '# legacy' 'deb http://archive.ubuntu.com/ubuntu jammy main' \
  'deb [ arch=amd64 signed-by=/usr/share/keyrings/x.gpg ] http://mirror.example.net:8080/ubuntu jammy-updates main' \
  'deb-src http://security.ubuntu.com/ubuntu jammy-security main' '# deb http://commented.example.org/ubuntu jammy main' \
  > "$A_LEGACY/sources.list"
A_BAD="$(apt_root bad)"
printf '%s\n' 'Types: deb' 'URIs: http://archive.ubuntu.com/ubuntu/ file:/srv/e2e-local-repo' 'Suites: noble' 'Components: main' \
  > "$A_BAD/sources.list.d/ubuntu.sources"
A_REMOTE="$(apt_root remote)"
printf '%s\n' 'Types: deb' 'URIs: mirror+http://mirrors.example.org/list.txt' 'Suites: noble' 'Components: main' \
  > "$A_REMOTE/sources.list.d/ubuntu.sources"
A_NOLIST="$(apt_root nolist)"
printf '%s\n' 'Types: deb' "URIs: mirror+file:$W/no-such-mirrors.txt" 'Suites: noble' 'Components: main' \
  > "$A_NOLIST/sources.list.d/ubuntu.sources"
A_EMPTY="$(apt_root empty)"
# Every *.sources (deb822: a lowercase field name, folded continuation
# lines, a comment inside the field) and *.list under sources.list.d, a
# glob-shaped URI; the fixture's own e2e-hostcare.sources (file:) skipped.
A_MANY="$(apt_root many)"
printf '%s\n' 'Types: deb' 'URIs: http://archive.ubuntu.com/ubuntu/' 'Suites: noble' 'Components: main' \
  > "$A_MANY/sources.list.d/ubuntu.sources"
printf '%s\n' 'Types: deb' 'uris: https://download.docker.com/linux/ubuntu' '  https://mirror.docker.example.com/linux/ubuntu' \
  '# a comment in the field' '	http://tab.docker.example.com/x' 'Suites: noble' 'Components: stable' '' \
  'Types: deb' 'URIs: http://glob.example.org/ubuntu/*' 'Suites: noble' 'Components: main' \
  > "$A_MANY/sources.list.d/docker.sources"
printf '%s\n' 'deb [signed-by=/usr/share/keyrings/k.gpg] https://packages.example.net/apt stable main' \
  > "$A_MANY/sources.list.d/extra.list"
printf '%s\n' 'Types: deb' 'URIs: file:/var/lib/e2e-hostcare/repo' 'Suites: noble-security' 'Components: main' \
  > "$A_MANY/sources.list.d/e2e-hostcare.sources"
: > "$A_MANY/sources.list.d/ignored.sources.bak"
printf '%s\n' 'deb http://bak.example.org/ubuntu noble main' > "$A_MANY/sources.list.d/old.list.save"
# Another source's file: repo (not the fixture's) is refused.
A_FILE2="$(apt_root file2)"
printf '%s\n' 'Types: deb' 'URIs: http://archive.ubuntu.com/ubuntu/' 'Suites: noble' 'Components: main' \
  > "$A_FILE2/sources.list.d/ubuntu.sources"
printf '%s\n' 'deb file:/srv/local-debs ./' > "$A_FILE2/sources.list.d/local.list"
export E2E_HC_APT="$A_PLAIN"
unset GITHUB_STEP_SUMMARY GITHUB_OUTPUT FAKE_DIFF

# 1. vm freeze: the marker is each VM's first command, with the run id.
: > "$LOG"; rm -f "$W/pin"
out="$(bash "$H" vm freeze 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "freeze: exit 0" "$rc" 0
for v in vm1 vm2; do
  expect_rc "freeze: $v's first command is the marker" "$(grep "^$v: " <<<"$log" | head -1 | grep -c 'e2e-hostcare-dirty')" 1
  expect_in "freeze: $v's marker names the run" "$log" "MARK $v 4242-2 host-care e2e in progress"
  expect_in "freeze: $v's scratch reset as a stdin body" "$log" "SCRATCH $v rm -rf ~/e2e-hostcare/debs ~/e2e-hostcare/evidence ~/e2e-hostcare/runtime-fake;mkdir -p ~/e2e-hostcare"
  expect_not_in "freeze: no rm in $v's ssh strings" "$(grep "^$v: " <<<"$log")" "rm -"
done
expect_in "freeze: vm2's worker record and join flag reset" "$log" "SCRATCH vm2 rm -rf ~/e2e-hostcare/debs ~/e2e-hostcare/evidence ~/e2e-hostcare/runtime-fake;mkdir -p ~/e2e-hostcare;rm -rf ~/e2e-hostcare/worker-docker ~/e2e-hostcare/worker-joining"
expect_in "freeze: vm1 downloads the kernels" "$log" "DEBS vm1"
expect_not_in "freeze: vm2 downloads none" "$log" "DEBS vm2"
expect_in "freeze: the frozen snapshot of vm2" "$log" "PRIOR snapshot vm2 frozen"
expect_not_in "freeze: vm3 never touched" "$log" "vm3:"
expect_not_in "freeze: vm4 never touched" "$log" "vm4:"
expect_rc "freeze: the marker before the pin on vm1" "$(( $(line_of "$log" "MARK vm1") < $(line_of "$log" "PINBODY vm1") ))" 1
expect_in "freeze: the pin body gets the apt root" "$log" "PINBODY vm1 $A_PLAIN"
expect_in "freeze: the pin written under the apt root" "$log" "PIN-TO $A_PLAIN/preferences.d/90-e2e-hostcare"
# pin_case <name> <apt root> — one vm freeze on that root; sets prc, pout, pin.
pin_case() {
  : > "$LOG"; rm -f "$W/pin"
  pout="$(E2E_HC_APT="$2" bash "$H" vm freeze 2>&1)"; prc=$?
  pin="$(cat "$W/pin" 2>/dev/null)"
}
# pin_records — one "<package>|<origin>|<priority>" line per record of the
# pin (origin "" as <local>).
pin_records() {
  awk '/^Package: /{p=$2} /^Pin: origin /{o=substr($0, 13); gsub(/"/, "", o); if (o == "") o = "<local>"} /^Pin-Priority: /{print p "|" o "|" $2}' <<<"$pin"
}
# pin_sites <label> <site>… — the pin's general records hold exactly these
# origins (<local> = origin "", the mirror+file sources), all at -1, and its
# one other record is the fixture's: pc-hc-e2e, origin "", 500.
pin_sites() {
  local label="$1"; shift
  expect_rc "$label: exit 0" "$prc" 0
  expect_rc "$label: exactly the sites" "$(pin_records | awk -F'|' '$1 == "*" {print $2}' | sort | xargs)" "$(printf '%s\n' "$@" | sort | xargs)"
  expect_rc "$label: every site at -1" "$(pin_records | awk -F'|' '$1 == "*" && $3 != "-1"' | grep -c . || true)" 0
  expect_rc "$label: the one other record is the fixture's" "$(pin_records | grep -v '^\*|' | xargs)" "pc-hc-e2e|<local>|500"
}
pin_case plain "$A_PLAIN"
pin_sites "pin (deb822, plain URIs)" archive.ubuntu.com us-west-2.ec2.archive.ubuntu.com security.ubuntu.com
pin_case mirror "$A_MIRROR"
pin_sites "pin (deb822, mirror+file)" '<local>' security.ubuntu.com
expect_not_in "pin (deb822, mirror+file): the list's path isn't a site" "$pin" "apt-mirrors"
expect_not_in "pin (deb822, mirror+file): no mirror host (apt never matches one for these)" "$pin" "azure.archive"
expect_in "pin (deb822, mirror+file): says so" "$pout" 'origin-""(mirror+file)'
# A runner with the mirror list as its only source still pins (origin "").
A_MONLY="$(apt_root monly)"
printf '%s\n' 'Types: deb' "URIs: mirror+file:$W/apt-mirrors.txt" 'Suites: noble noble-updates noble-security' 'Components: main' \
  > "$A_MONLY/sources.list.d/ubuntu.sources"
pin_case monly "$A_MONLY"
pin_sites "pin (mirror+file only)" '<local>'
pin_case legacy "$A_LEGACY"
pin_sites "pin (sources.list)" archive.ubuntu.com mirror.example.net security.ubuntu.com
expect_not_in "pin (sources.list): a commented line isn't read" "$pin" "commented.example.org"
pin_case many "$A_MANY"
pin_sites "pin (every .sources / .list)" archive.ubuntu.com download.docker.com mirror.docker.example.com \
  tab.docker.example.com glob.example.org packages.example.net
expect_not_in "pin (every .sources / .list): the fixture's file: source skipped" "$pout" "file:/var/lib/e2e-hostcare"
expect_not_in "pin (every .sources / .list): *.bak / *.save not read" "$pin" "bak.example.org"
pin_case file2 "$A_FILE2"
expect_rc "pin (another source's file: repo): freeze fails" "$prc" 1
expect_in "pin (another source's file: repo): names it" "$pout" "pin: file:/srv/local-debs isn't an http(s) archive URI"
expect_in "pin (another source's file: repo): names the file read" "$pout" "$A_FILE2/sources.list.d/local.list"
# The effect check after the fixture install: only pc-hc-e2e may change.
for c in "more|Inst pc-hc-e2e
Inst openssl|Inst openssl" "a removal|Inst pc-hc-e2e
Remv linux-image-6.8.0-1001-aws|Remv linux-image-6.8.0-1001-aws" "not the fixture|| (or not it)"; do
  label="${c%%|*}"; rest="${c#*|}"; up="${rest%|*}"; want="${rest##*|}"
  : > "$LOG"
  pout="$(FAKE_UPGRADE="$up" bash "$H" vm freeze 2>&1)"; prc=$?
  expect_rc "effect ($label): freeze fails" "$prc" 1
  expect_in "effect ($label): says what would change" "$pout" "$want"
  expect_not_in "effect ($label): no frozen snapshot" "$(cat "$LOG")" "PRIOR snapshot vm1 frozen"
  expect_not_in "effect ($label): vm2 not frozen" "$(cat "$LOG")" "vm2:"
done
: > "$LOG"
pout="$(FAKE_UPGRADE_RC=1 bash "$H" vm freeze 2>&1)"; prc=$?
expect_rc "effect (apt-get -s failed): freeze fails" "$prc" 1
expect_in "effect (apt-get -s failed): says so" "$pout" "the effect check (apt-get -s dist-upgrade) failed"
expect_rc "effect: the check runs after the pin, before the frozen snapshot" \
  "$(: > "$LOG"; bash "$H" vm freeze >/dev/null 2>&1; l="$(cat "$LOG")"; echo $(( $(line_of "$l" "PINBODY vm1") < $(line_of "$l" "EFFECT vm1") && $(line_of "$l" "EFFECT vm1") < $(line_of "$l" "PRIOR snapshot vm1 frozen") )))" 1
# Fail closed: nothing pinned, the URI named, every line read printed,
# vm1 marked (first) and vm2 never frozen.
for c in "bad|$A_BAD|file:/srv/e2e-local-repo isn't an http(s) archive URI|URIs: http://archive.ubuntu.com/ubuntu/ file:/srv/e2e-local-repo" \
         "remote mirror list|$A_REMOTE|mirror+http://mirrors.example.org/list.txt isn't an http(s) archive URI|URIs: mirror+http://mirrors.example.org/list.txt" \
         "missing mirror list|$A_NOLIST|the mirror list $W/no-such-mirrors.txt|URIs: mirror+file:$W/no-such-mirrors.txt" \
         "no sources|$A_EMPTY|no archive site in any apt source|(none)"; do
  IFS='|' read -r label root why line <<<"$c"
  pin_case "$label" "$root"
  expect_rc "pin ($label): freeze fails" "$prc" 1
  expect_in "pin ($label): names it" "$pout" "pin: $why"
  expect_in "pin ($label): prints the lines read" "$pout" "pin:   $line"
  expect_in "pin ($label): says the freeze stopped" "$pout" "FAIL: vm1: the pin"
  [ ! -e "$W/pin" ] && ok "pin ($label): nothing pinned" || bad "pin ($label): a pin was written"
  expect_in "pin ($label): vm1 marked before the pin" "$(cat "$LOG")" "MARK vm1"
  expect_not_in "pin ($label): vm2 not frozen (fail closed)" "$(cat "$LOG")" "vm2:"
done
pin_case badroot "/etc/apt;x"
expect_rc "pin: a bad E2E_HC_APT → exit 2" "$prc" 2
expect_rc "pin: nothing done for a bad E2E_HC_APT" "$(wc -l < "$LOG" | tr -d ' ')" 0
# hc_old_kernels not selected: no kernel .debs (nor their refusal).
: > "$LOG"
out="$(E2E_SCENARIOS=hc_enable_restore,hc_boot_hold bash "$H" vm freeze 2>&1)"; rc=$?
expect_rc "freeze (subset): exit 0" "$rc" 0
expect_not_in "freeze (subset): no kernel .debs" "$(cat "$LOG")" "DEBS vm1"
expect_in "freeze (subset): says so" "$out" "hc_old_kernels not selected"
: > "$LOG"
E2E_SCENARIOS="hc_boot_hold, hc_old_kernels" bash "$H" vm freeze >/dev/null 2>&1
expect_in "freeze (subset naming it): the kernel .debs" "$(cat "$LOG")" "DEBS vm1"
# A bad inventory domain is refused before it reaches a command line.
mkdir -p "$W/dbad"
jq '.domain = "ha.example.test;touch x"' "$W/d/inventory.json" > "$W/dbad/inventory.json"
: > "$LOG"
out="$(E2E_HA_VM_DIR="$W/dbad" bash "$H" vm install 2>&1)"; rc=$?
expect_rc "install: a bad domain → exit 1" "$rc" 1
expect_in "install: says so" "$out" "the domain isn't of the expected shape"
expect_rc "install: nothing sent for a bad domain" "$(wc -l < "$LOG" | tr -d ' ')" 0
# A bad run id is refused before anything.
: > "$LOG"
GITHUB_RUN_ID='1;rm' bash "$H" vm freeze >/dev/null 2>&1; rc=$?
expect_rc "freeze: a bad run id → exit 2" "$rc" 2
expect_rc "freeze: nothing done for a bad run id" "$(wc -l < "$LOG" | tr -d ' ')" 0

# 2. vm putback, both hosts fine and identical: down -v, the putback
# compare of each BEFORE its marker goes, then unmarked, the reset of both,
# prep, the final compare; no golden.
: > "$LOG"; export GITHUB_OUTPUT="$W/out1"; : > "$GITHUB_OUTPUT"
out="$(FAKE_CHECKOUT=1 bash "$H" vm putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "putback: exit 0" "$rc" 0
expect_in "putback: down -v on vm1" "$log" "DOWN vm1"
expect_rc "putback: the Docker carrier, on vm1 with the checkout" "$(grep -c "^PUTBACK vm1 .* $A_PLAIN docker\$" <<<"$log")" 1
expect_rc "putback: the Docker carrier, on vm2 without one" "$(grep -c "^PUTBACK vm2 \$HOME/no-checkout $A_PLAIN docker\$" <<<"$log")" 1
for v in vm1 vm2; do
  expect_in "putback: $v's putback snapshot" "$log" "PRIOR snapshot $v putback"
  expect_in "putback: compare $v before putback" "$log" "PRIOR compare $v before putback"
  expect_rc "putback: $v's putback compare before its marker goes" \
    "$(( $(line_of "$log" "PRIOR compare $v before putback") < $(line_of "$log" "UNMARK $v") ))" 1
  expect_in "putback: $v unmarked" "$log" "UNMARK $v"
  expect_not_in "putback: $v's unmark has no rm in its ssh string" "$(grep "^$v: " <<<"$log")" "rm -f /var/lib/e2e-hostcare-dirty"
done
expect_rc "putback: down -v before the putback snapshots" "$(( $(line_of "$log" "DOWN vm1") < $(line_of "$log" "PRIOR snapshot vm1 putback") ))" 1
expect_in "putback: the reset of both" "$log" "RESET vm1 vm2"
expect_rc "putback: unmarked before the reset" "$(( $(line_of "$log" "UNMARK vm2") < $(line_of "$log" "RESET vm1 vm2") ))" 1
expect_in "putback: prep again after the reset (before's state)" "$log" "PREP vm1 vm2"
expect_rc "putback: the reset, then prep, then the final snapshot" \
  "$(( $(line_of "$log" "RESET") < $(line_of "$log" "PREP") && $(line_of "$log" "PREP") < $(line_of "$log" "PRIOR snapshot vm1 final") ))" 1
expect_in "putback: compare vm2 before final" "$log" "PRIOR compare vm2 before final"
expect_rc "putback: no new marker" "$(grep -c '^MARK ' <<<"$log")" 0
expect_not_in "putback: no golden" "$(cat "$GITHUB_OUTPUT")" "golden"
expect_in "putback: says identical at putback" "$out" "PASS: vm1 is as before (hostcare-prior-check.sh compare vm1 before putback)"
expect_in "putback: says identical at final" "$out" "PASS: vm1 is as before (hostcare-prior-check.sh compare vm1 before final)"

# 2b. vm2 differs at the putback compare (host care left something): its
# marker stays, it isn't reset or prepped (that would hide the drift), the
# diff is in the summary, it's marked again; vm1 proceeds.
: > "$LOG"; export GITHUB_OUTPUT="$W/out1b"; : > "$GITHUB_OUTPUT"
export GITHUB_STEP_SUMMARY="$W/summary1b"; : > "$GITHUB_STEP_SUMMARY"
out="$(FAKE_DIFF=vm2:putback bash "$H" vm putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "putback (vm2 drifted): exit 1" "$rc" 1
expect_not_in "putback (vm2 drifted): vm2 never unmarked" "$log" "UNMARK vm2"
expect_in "putback (vm2 drifted): vm1 unmarked" "$log" "UNMARK vm1"
expect_rc "putback (vm2 drifted): the reset of vm1 alone" "$(grep -c '^RESET vm1$' <<<"$log")" 1
expect_rc "putback (vm2 drifted): the prep of vm1 alone" "$(grep -c '^PREP vm1$' <<<"$log")" 1
expect_not_in "putback (vm2 drifted): no final snapshot of vm2" "$log" "PRIOR snapshot vm2 final"
expect_in "putback (vm2 drifted): marked again" "$log" "MARK vm2 4242-2 host-care e2e: not put back"
expect_in "putback (vm2 drifted): the diff in the summary" "$(cat "$GITHUB_STEP_SUMMARY")" "vm2 is not put back: before / putback differ"
expect_in "putback (vm2 drifted): the diff's lines in the summary" "$(cat "$GITHUB_STEP_SUMMARY")" "+linux-image-x"
expect_in "putback (vm2 drifted): golden asked for" "$(cat "$GITHUB_OUTPUT")" "golden=needed"
expect_rc "putback (vm2 drifted): only vm2 for the fallback" "$(xargs < "$W/d/hostcare-differ")" "vm2"
unset GITHUB_STEP_SUMMARY

# 2c. down -v fails: vm1 (the primary) keeps its marker, no putback compare
# or reset of it, marked again; vm2 proceeds.
: > "$LOG"; export GITHUB_OUTPUT="$W/out1c"; : > "$GITHUB_OUTPUT"
out="$(FAKE_CHECKOUT=1 FAKE_DOWN_RC=1 bash "$H" vm putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "putback (down -v failed): exit 1" "$rc" 1
expect_in "putback (down -v failed): says so" "$out" "FAIL: vm1: docker compose down -v failed"
expect_not_in "putback (down -v failed): vm1 never unmarked" "$log" "UNMARK vm1"
expect_not_in "putback (down -v failed): no putback compare of vm1" "$log" "PRIOR compare vm1 before putback"
expect_rc "putback (down -v failed): the reset of vm2 alone" "$(grep -c '^RESET vm2$' <<<"$log")" 1
expect_in "putback (down -v failed): vm1 marked again" "$log" "MARK vm1 4242-2 host-care e2e: not put back"
expect_rc "putback (down -v failed): only vm1 for the fallback" "$(xargs < "$W/d/hostcare-differ")" "vm1"

# 3. vm2's steps 1–4 fail: vm2 keeps its marker, is left out of the reset,
# marked again, golden asked for; the job fails.
: > "$LOG"; export GITHUB_OUTPUT="$W/out2"; : > "$GITHUB_OUTPUT"
out="$(FAKE_PUTBACK_FAIL_vm2=1 bash "$H" vm putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "putback (vm2 failed): exit 1" "$rc" 1
expect_not_in "putback (vm2 failed): vm2 never unmarked" "$log" "UNMARK vm2"
expect_in "putback (vm2 failed): the reset of vm1 alone" "$log" "RESET vm1"
expect_not_in "putback (vm2 failed): vm2 not reset" "$log" "RESET vm1 vm2"
expect_rc "putback (vm2 failed): prep of vm1 alone" "$(grep -c '^PREP vm1$' <<<"$log")" 1
expect_in "putback (vm2 failed): vm2 marked again" "$log" "MARK vm2 4242-2 host-care e2e: not put back"
expect_in "putback (vm2 failed): golden asked for" "$(cat "$GITHUB_OUTPUT")" "golden=needed"
expect_in "putback (vm2 failed): vm2 listed for the fallback" "$(cat "$W/d/hostcare-differ")" "vm2"
expect_not_in "putback (vm2 failed): vm1 not listed" "$(cat "$W/d/hostcare-differ")" "vm1"
# A failed reset: no prep, the job fails, both hosts of it marked again
# (they were unmarked: never left unmarked) and listed for the fallback.
: > "$LOG"; export GITHUB_OUTPUT="$W/out2r"; : > "$GITHUB_OUTPUT"
out="$(FAKE_RESET_RC=1 bash "$H" vm putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "putback (reset failed): exit 1" "$rc" 1
expect_rc "putback (reset failed): no prep" "$(grep -c '^PREP' <<<"$log")" 0
for v in vm1 vm2; do
  expect_in "putback (reset failed): $v marked again" "$log" "MARK $v 4242-2 host-care e2e: not put back"
  expect_rc "putback (reset failed): $v marked after the reset" "$(( $(line_of "$log" "RESET vm1 vm2") < $(line_of "$log" "MARK $v 4242-2") ))" 1
done
expect_rc "putback (reset failed): both for the fallback" "$(xargs < "$W/d/hostcare-differ")" "vm1 vm2"
expect_in "putback (reset failed): golden asked for" "$(cat "$GITHUB_OUTPUT")" "golden=needed"
# A failed prep: no final compare, both marked again and listed.
: > "$LOG"; export GITHUB_OUTPUT="$W/out2p"; : > "$GITHUB_OUTPUT"
out="$(FAKE_PREP_RC=1 bash "$H" vm putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "putback (prep failed): exit 1" "$rc" 1
expect_in "putback (prep failed): says so" "$out" "FAIL: the prep of vm1 vm2 after the reset failed"
expect_not_in "putback (prep failed): no final snapshot" "$log" "final"
for v in vm1 vm2; do expect_in "putback (prep failed): $v marked again" "$log" "MARK $v 4242-2 host-care e2e: not put back"; done
expect_rc "putback (prep failed): both for the fallback" "$(xargs < "$W/d/hostcare-differ")" "vm1 vm2"

# 4. vm1 identical at putback but differs at final (the harness's own
# reset / prep): marked again (after the compare), golden.
: > "$LOG"; export GITHUB_OUTPUT="$W/out3"; : > "$GITHUB_OUTPUT"
export GITHUB_STEP_SUMMARY="$W/summary"; : > "$GITHUB_STEP_SUMMARY"
out="$(FAKE_DIFF=vm1:final bash "$H" vm putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "putback (vm1 differs at final): exit 1" "$rc" 1
expect_in "putback (vm1 differs at final): unmarked after the putback compare" "$log" "UNMARK vm1"
expect_in "putback (vm1 differs at final): marked again" "$log" "MARK vm1 4242-2 host-care e2e: not put back"
expect_rc "putback (vm1 differs at final): marked after its compare" "$(( $(line_of "$log" "PRIOR compare vm1 before final") < $(line_of "$log" "MARK vm1 4242-2") ))" 1
expect_rc "putback (vm1 differs at final): vm2 not marked" "$(grep -c '^MARK vm2' <<<"$log")" 0
expect_in "putback (vm1 differs at final): the diff in the summary" "$(cat "$GITHUB_STEP_SUMMARY")" "vm1 is not put back: before / final differ"
expect_in "putback (vm1 differs at final): golden asked for" "$(cat "$GITHUB_OUTPUT")" "golden=needed"
expect_rc "putback (vm1 differs at final): only vm1 for the fallback" "$(xargs < "$W/d/hostcare-differ")" "vm1"
unset GITHUB_STEP_SUMMARY

# 5. golden with nothing to restore is a no-op; local has no golden.
: > "$W/d/hostcare-differ"
out="$(bash "$H" vm golden 2>&1)"; rc=$?
expect_rc "golden: nothing to restore → exit 0" "$rc" 0
expect_in "golden: says so" "$out" "nothing to restore"
out="$(RUNNER_ENVIRONMENT=github-hosted bash "$H" local golden 2>&1)"; rc=$?
expect_rc "golden: refused on local" "$rc" 1
expect_in "golden: refused on local, as the VMs'" "$out" "the golden fallback is the VMs'"

# 5b. The local target only on a GitHub-hosted runner (the second guard
# after ci.yml's runs-on): every local phase and `exec local` refused
# elsewhere, before anything runs.
unset RUNNER_ENVIRONMENT
for env in unset self-hosted; do
  for ph in "local prep" "local freeze" "local putback" "exec local true"; do
    : > "$LOG"
    # shellcheck disable=SC2086  # the phase's words
    if [ "$env" = unset ]; then out="$(bash "$H" $ph 2>&1)"; rc=$?
    else out="$(RUNNER_ENVIRONMENT=$env bash "$H" $ph 2>&1)"; rc=$?; fi
    expect_rc "local guard ($env): $ph → exit 1" "$rc" 1
    expect_in "local guard ($env): $ph says why" "$out" "the local target runs only on a GitHub-hosted runner"
    expect_rc "local guard ($env): $ph does nothing" "$(wc -l < "$LOG" | tr -d ' ')" 0
  done
done
expect_rc "local guard: the vm target needs no RUNNER_ENVIRONMENT" "$(bash "$H" vm golden >/dev/null 2>&1; echo $?)" 0
export RUNNER_ENVIRONMENT=github-hosted

# 5c. Local compose: the job's COMPOSE_FILE=docker-compose.yml is unset for
# every local phase (an explicit COMPOSE_FILE skips
# docker-compose.override.yml, which hostcare's runs read); any other value
# (the CI override) is refused before anything runs.
# shellcheck disable=SC2016  # expanded by the target's shell
expect_rc "local compose: exec local sees COMPOSE_FILE unset" \
  "$(COMPOSE_FILE=docker-compose.yml bash "$H" exec local 'echo "[${COMPOSE_FILE-unset}]"' 2>&1)" "[unset]"
# shellcheck disable=SC2016
expect_rc "local compose: unset stays unset" \
  "$(env -u COMPOSE_FILE bash "$H" exec local 'echo "[${COMPOSE_FILE-unset}]"' 2>&1)" "[unset]"
for ph in "local prep" "local freeze" "exec local true"; do
  : > "$LOG"
  # shellcheck disable=SC2086  # the phase's words
  out="$(COMPOSE_FILE=docker-compose.yml:docker-compose.ci.yml bash "$H" $ph 2>&1)"; rc=$?
  expect_rc "local compose (CI override): $ph → exit 1" "$rc" 1
  expect_in "local compose (CI override): $ph says why" "$out" "COMPOSE_FILE must be docker-compose.yml alone or unset"
  expect_rc "local compose (CI override): $ph does nothing" "$(wc -l < "$LOG" | tr -d ' ')" 0
done
# An empty COMPOSE_FILE= is set, so `${COMPOSE_FILE-docker-compose.yml}` is
# "" and it is refused like the CI override, before anything runs (compose
# would read an empty value as no file list; refusing keeps the one shape
# hostcare's runs see).
for ph in "local install" "exec local true"; do
  : > "$LOG"
  # shellcheck disable=SC2086
  out="$(COMPOSE_FILE='' bash "$H" $ph 2>&1)"; rc=$?
  expect_rc "local compose (empty COMPOSE_FILE=): $ph → exit 1" "$rc" 1
  expect_in "local compose (empty COMPOSE_FILE=): $ph says why" "$out" "COMPOSE_FILE must be docker-compose.yml alone or unset"
  expect_rc "local compose (empty COMPOSE_FILE=): $ph does nothing" "$(wc -l < "$LOG" | tr -d ' ')" 0
done

# 6. The local target: no marker at freeze or putback, no reset; putback's
# body runs here under the fake sudo (nothing changes).
# This host's dpkg and kernel are faked too (dpkg -s: not installed;
# dpkg-query: $FAKE_DPKG — "<package> <status> <version>" lines, the whole
# list for a ${Package} format, one package's version for ${Version};
# apt-cache policy <p>: its candidate from $FAKE_APTCACHE; apt-get -s: the
# simulated upgrade $FAKE_SIM; uname -r: a fixed release), so nothing here
# reads its package database.
printf '#!/usr/bin/env bash\nexit 1\n' > "$W/sudo/dpkg"
cat > "$W/sudo/dpkg-query" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *'${Package}'*) cat "${FAKE_DPKG:?}" ;;
  *'${Version}'*) awk -v p="${@: -1}" '$1 == p {printf "%s", $3; f = 1; exit} END {exit !f}' "${FAKE_DPKG:?}" ;;
  *) cat "${FAKE_DPKG:?}" ;;
esac
EOF
cat > "$W/sudo/apt-cache" <<'EOF'
#!/usr/bin/env bash
[ "${1:-}" = policy ] || exit 0
awk -v p="${2:-}" '$1 == p {print p ":"; print "  Installed: (faked)"; print "  Candidate: " $2}' "${FAKE_APTCACHE:?}"
EOF
cat > "$W/sudo/apt-get" <<'EOF'
#!/usr/bin/env bash
echo "apt-get $*" >> "${FAKE_LOG:?}"
case " $* " in *" -s "*) printf '%s\n' "${FAKE_SIM-}" ;; esac
exit 0
EOF
printf '#!/usr/bin/env bash\n[ "${1:-}" = -r ] && { echo 6.8.0-1001-aws; exit 0; }\necho Linux\n' > "$W/sudo/uname"
chmod 755 "$W/sudo/dpkg" "$W/sudo/dpkg-query" "$W/sudo/apt-cache" "$W/sudo/apt-get" "$W/sudo/uname"
# The runner has moby-tini (R50 picks it) and docker-ce.
printf 'linux-image-6.8.0-1001-aws ii 6.8.0-1001.1\nbase-files ii 13ubuntu10\ndocker-ce ii 5:29.1.3-1~ubuntu.24.04~noble\nmoby-tini ii 0.19.0-1\npc-hc-e2e ii 1.0\n' > "$W/dpkg"
printf 'pc-hc-e2e 1.1\nmoby-tini 0.19.0-1+pc99\n' > "$W/aptcache"
SIM_OK="Inst moby-tini [0.19.0-1] (0.19.0-1+pc99 Ubuntu:noble-security [amd64])
Inst pc-hc-e2e [1.0] (1.1 Ubuntu:noble-security [all])"
export PATH="$W/sudo:$PATH" HOME="$W/home" FAKE_DPKG="$W/dpkg" FAKE_APTCACHE="$W/aptcache" FAKE_SIM="$SIM_OK"
echo 6.8.0-1001-aws > "$W/home/e2e-hostcare/before/kernel"
printf 'base-files 13ubuntu10\nlinux-image-6.8.0-1001-aws 6.8.0-1001.1\n' > "$W/home/e2e-hostcare/before/packages"
: > "$LOG"
bash "$H" local freeze >/dev/null 2>&1
log="$(cat "$LOG")"
expect_not_in "local freeze: no marker" "$log" "e2e-hostcare-dirty"
# R41 minor 3: apt-get update is tried up to 3 times (20 s apart; 0 here),
# then fails closed.
APT_UPD="SUDO apt-get -o DPkg::Lock::Timeout=600 update -qq"
APT_INST="install -y -qq pc-hc-e2e=1.0"
rm -f "$W/apt-n"; : > "$LOG"
out="$(FAKE_APT_UPDATE_FAILS=2 bash "$H" local freeze 2>&1)"
log="$(cat "$LOG")"
expect_rc "apt update retry (2 failures): 3 attempts" "$(grep -cxF "$APT_UPD" <<<"$log")" 3
expect_in "apt update retry (2 failures): says attempt 1" "$out" "apt-get update failed (attempt 1 of 3): again in 0 s"
expect_in "apt update retry (2 failures): says attempt 2" "$out" "apt-get update failed (attempt 2 of 3): again in 0 s"
expect_in "apt update retry (2 failures): then the install" "$log" "$APT_INST"
rm -f "$W/apt-n"; : > "$LOG"
out="$(FAKE_APT_UPDATE_FAILS=3 bash "$H" local freeze 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "apt update retry (3 failures): freeze fails" "$rc" 1
expect_rc "apt update retry (3 failures): 3 attempts, no more" "$(grep -cxF "$APT_UPD" <<<"$log")" 3
expect_in "apt update retry (3 failures): says so" "$out" "apt-get update failed 3 times"
expect_not_in "apt update retry (3 failures): no install" "$log" "$APT_INST"
expect_not_in "apt update retry (3 failures): no frozen snapshot" "$log" "PRIOR snapshot local frozen"
rm -f "$W/apt-n"

# 6a. Ruling R50, the local target only: an installed runtime package
# (moby-tini first, then adapter.rs RUNTIME_PACKAGES' order, "ii" only) is
# offered again by the fixture at <installed>+pc99 and pinned by a second
# record like pc-hc-e2e's; the effect check wants exactly both; its name
# and version go to ~/e2e-hostcare/runtime-fake. Fail closed otherwise.
RT_ORDER="$(sed -n '/^RUNTIME_FAKE_ORDER="/,/"$/p' "$H" | sed 's/^RUNTIME_FAKE_ORDER=//' | tr -d '"' | xargs)"
RT_ADAPTER="$(sed -n '/pub const RUNTIME_PACKAGES/,/^];/p' hostcare/src/adapter.rs | grep -o '"[^"]*"' | tr -d '"' | xargs)"
expect_rc "R50 order: moby-tini first, then RUNTIME_PACKAGES' order (the same set)" \
  "$RT_ORDER" "moby-tini $(printf '%s\n' $RT_ADAPTER | grep -vx moby-tini | xargs)"
expect_rc "R50 order: 31 names" "$(wc -w <<<"$RT_ORDER" | tr -d ' ')" 31
# e2e_hostcare.py's RUNTIME_ORDER tuple is adapter.rs's list, in order.
RT_PY="$(sed -n '/^RUNTIME_ORDER = (/,/)$/p' tests/e2e/e2e_hostcare.py | grep -o '"[^"]*"' | tr -d '"' | xargs)"
expect_rc "e2e_hostcare.py RUNTIME_ORDER = adapter.rs RUNTIME_PACKAGES, in order" "$RT_PY" "$RT_ADAPTER"
expect_rc "RUNTIME_PACKAGES: 31 names" "$(wc -w <<<"$RT_ADAPTER" | tr -d ' ')" 31
STATE="$W/home/e2e-hostcare/runtime-fake"
# r50 [VAR=value…] — one local freeze; sets prc, pout, log, pin, state.
r50() {
  : > "$LOG"; rm -f "$W/pin" "$STATE" "$W/apt-n"
  pout="$(env "$@" bash "$H" local freeze 2>&1)"; prc=$?
  log="$(cat "$LOG")"; pin="$(cat "$W/pin" 2>/dev/null)"; state="$(cat "$STATE" 2>/dev/null)"
}
fixture_line() { grep -F 'SUDO bash -s -- install ' <<<"$log" | head -1; }
r50
expect_rc "R50 local freeze: exit 0" "$prc" 0
expect_in "R50 local freeze: moby-tini picked" "$pout" "the runtime fake (R50): moby-tini 0.19.0-1 installed, the fixture offers 0.19.0-1+pc99"
expect_rc "R50 local freeze: the pin's two fixture records" "$(pin_records | grep -v '^\*|' | xargs)" "pc-hc-e2e|<local>|500 moby-tini|<local>|500"
expect_rc "R50 local freeze: every site still at -1" "$(pin_records | awk -F'|' '$1 == "*" && $3 != "-1"' | grep -c . || true)" 0
expect_rc "R50 local freeze: the fixture builds it from the installed version" "$(fixture_line | awk '{print $(NF-1), $NF}')" "moby-tini 0.19.0-1"
expect_in "R50 local freeze: the effect check wants exactly both" "$pout" "a dist-upgrade would change only moby-tini and pc-hc-e2e"
expect_rc "R50 local freeze: the state for the scenario" "$state" "moby-tini 0.19.0-1"
expect_rc "R50 local freeze: the state after the frozen snapshot" \
  "$(( $(line_of "$log" "PRIOR snapshot local frozen") > $(line_of "$log" "SUDO bash -s -- install") ))" 1
# Not moby-tini ("rc": removed, config kept) → the first "ii" one in order.
printf 'base-files ii 13ubuntu10\nmoby-tini rc 0.19.0-1\nrunc ii 1.3.0-0ubuntu2\ncontainerd.io ii 1.7.27-1\npc-hc-e2e ii 1.0\n' > "$W/dpkg-ord"
r50 FAKE_DPKG="$W/dpkg-ord"
expect_rc "R50 (no moby-tini): containerd.io, the first installed in order" "$(fixture_line | awk '{print $(NF-1), $NF}')" "containerd.io 1.7.27-1"
expect_rc "R50 (no moby-tini): its pin record" "$(pin_records | grep -v '^\*|' | xargs)" "pc-hc-e2e|<local>|500 containerd.io|<local>|500"
# … whose candidate here (no aptcache line) isn't the fake: refused, no state.
expect_rc "R50 (fake not the candidate): freeze fails" "$prc" 1
expect_in "R50 (fake not the candidate): says so" "$pout" "containerd.io isn't 1.7.27-1 with the fixture's 1.7.27-1+pc99 its candidate"
expect_rc "R50 (fake not the candidate): no state" "$state" ""
expect_not_in "R50 (fake not the candidate): no frozen snapshot" "$log" "PRIOR snapshot local frozen"
# No runtime package installed: refused before the pin and the fixture.
printf 'base-files ii 13ubuntu10\nmoby-tini rc 0.19.0-1\npc-hc-e2e ii 1.0\n' > "$W/dpkg-none"
r50 FAKE_DPKG="$W/dpkg-none"
expect_rc "R50 (none installed): freeze fails" "$prc" 1
expect_in "R50 (none installed): says so" "$pout" "no host-care runtime package is installed"
[ -z "$pin" ] && ok "R50 (none installed): nothing pinned" || bad "R50 (none installed): a pin was written"
expect_rc "R50 (none installed): no fixture repo" "$(fixture_line)" ""
# The effect check: both, nothing else.
for c in "the fake not offered|Inst pc-hc-e2e [1.0] (1.1)" "something else too|$SIM_OK
Inst openssl [3.0.13] (3.0.14)"; do
  label="${c%%|*}"; r50 FAKE_SIM="${c#*|}"
  expect_rc "R50 effect ($label): freeze fails" "$prc" 1
  expect_in "R50 effect ($label): says so" "$pout" "would change more than moby-tini and pc-hc-e2e (or not it)"
  expect_rc "R50 effect ($label): no state" "$state" ""
  expect_not_in "R50 effect ($label): no frozen snapshot" "$log" "PRIOR snapshot local frozen"
done
# The VM target never adds it (R49's checks only there).
: > "$LOG"; rm -f "$W/pin"
bash "$H" vm freeze >/dev/null 2>&1; rc=$?
log="$(cat "$LOG")"; pin="$(cat "$W/pin" 2>/dev/null)"
expect_rc "R50 vm freeze: exit 0" "$rc" 0
expect_rc "R50 vm freeze: the pin body gets the apt root alone" "$(grep -c -x -F "PINBODY vm1 $A_PLAIN" <<<"$log")" 1
expect_rc "R50 vm freeze: pc-hc-e2e the one fixture record" "$(pin_records | grep -v '^\*|' | xargs)" "pc-hc-e2e|<local>|500"
expect_rc "R50 vm freeze: the fixture repo without a runtime package" "$(grep -c -x -F 'vm1: sudo bash -s -- install noble' <<<"$log")" 1
expect_not_in "R50 vm freeze: no runtime-fake state written" "$log" "> ~/e2e-hostcare/runtime-fake"
: > "$LOG"; export GITHUB_OUTPUT="$W/out4"; : > "$GITHUB_OUTPUT"
out="$(bash "$H" local putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "local putback: exit 0" "$rc" 0
expect_in "local putback: steps 1–4 done" "$out" "putback-ok"
expect_not_in "local putback: no marker" "$log" "e2e-hostcare-dirty"
expect_not_in "local putback: no reset" "$log" "RESET"
expect_in "local putback: compare local before putback" "$log" "PRIOR compare local before putback"
expect_not_in "local putback: no prep, no final (the putback compare is the check)" "$log" "final"
expect_in "local putback: the fixture removed (as root)" "$log" "fixture-repo.sh remove"
expect_in "local putback: the pin removed under the freeze's apt root" "$log" "SUDO rm -f $A_PLAIN/preferences.d/90-e2e-hostcare"
expect_not_in "local putback: never this host's pin path" "$log" "SUDO rm -f /etc/apt/preferences.d/90-e2e-hostcare"
expect_in "local putback: no kernel beyond before (the faked dpkg)" "$out" "3. no kernel package beyond before"
expect_in "local putback: the kernel is before's (the faked uname)" "$out" "running 6.8.0-1001-aws = before"
rm -f "$W/apt-n"; : > "$LOG"
out="$(FAKE_APT_UPDATE_FAILS=1 bash "$H" local putback 2>&1)"; rc=$?
expect_rc "local putback (one apt update failure): retried, exit 0" "$rc:$(grep -cxF "$APT_UPD" "$LOG")" "0:2"
expect_in "local putback (one apt update failure): the lists refreshed" "$out" "putback: 2. the package lists refreshed"
rm -f "$W/apt-n"; : > "$LOG"
out="$(FAKE_APT_UPDATE_FAILS=3 bash "$H" local putback 2>&1)"; rc=$?
expect_rc "local putback (apt update always failing): 3 attempts, exit 1" "$rc:$(grep -cxF "$APT_UPD" "$LOG")" "1:3"
expect_in "local putback (apt update always failing): the step failed" "$out" "putback: FAILED: 2. the package lists refreshed"
rm -f "$W/apt-n"
# No CLI, prior.json there: hostcare disable, then its files; a failed
# disable keeps every file and fails the host.
: > "$LOG"
out="$(FAKE_PRIOR=1 bash "$H" local putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "local putback (no CLI, disable ok): exit 0" "$rc" 0
expect_in "local putback (no CLI, disable ok): hostcare disable" "$log" "SUDO /usr/local/lib/portcullis/hostcare disable"
expect_in "local putback (no CLI, disable ok): config removed after it" "$log" "SUDO rm -rf /etc/portcullis-hostcare"
expect_rc "local putback (no CLI, disable ok): removal after the disable" \
  "$(( $(line_of "$log" "SUDO /usr/local/lib/portcullis/hostcare disable") < $(line_of "$log" "SUDO rm -rf /etc/portcullis-hostcare") ))" 1
# R58: the timer and path stopped before hostcare disable; no service stopped.
expect_rc "local putback (no CLI): the timer and path stopped before hostcare disable" \
  "$(( $(line_of "$log" "SUDO systemctl stop portcullis-host.timer portcullis-host-request.path") > 0 && $(line_of "$log" "SUDO systemctl stop portcullis-host.timer portcullis-host-request.path") < $(line_of "$log" "SUDO /usr/local/lib/portcullis/hostcare disable") ))" 1
expect_rc "local putback (no CLI): no service stopped, no disable --now" \
  "$(grep -cE 'SUDO systemctl (stop .*portcullis-host(-boot)?\.service|disable --now)' <<<"$log")" 0
# A run still going: waited for (the fake sleep), then FAILED with the
# timer started again (it was active) and nothing disabled or removed.
mkdir -p "$W/nosleep"; printf '#!/bin/sh\necho "SLEEP $*" >> "$FAKE_LOG"\n' > "$W/nosleep/sleep"; chmod 755 "$W/nosleep/sleep"
: > "$LOG"
out="$(PATH="$W/nosleep:$PATH" FAKE_PRIOR=1 FAKE_HC_ACTIVE="portcullis-host-boot.service portcullis-host.timer" bash "$H" local putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "local putback (no CLI, a run going): exit 1" "$rc" 1
expect_in "local putback (no CLI, a run going): says so" "$out" "FAILED: 1. a host-care run is still going after 10 min (or its state is unreadable): nothing was changed (never stopped mid-run)"
expect_rc "local putback (no CLI, a run going): 20 waits of 30 s" "$(grep -cx 'SLEEP 30' <<<"$log")" 20
expect_in "local putback (no CLI, a run going): the timer started again" "$log" "SUDO systemctl start portcullis-host.timer"
expect_not_in "local putback (no CLI, a run going): the path not started (it wasn't active)" "$log" "start portcullis-host.timer portcullis-host-request.path"
expect_not_in "local putback (no CLI, a run going): no hostcare disable" "$log" "SUDO /usr/local/lib/portcullis/hostcare disable"
expect_not_in "local putback (no CLI, a run going): no unit disabled" "$log" "SUDO systemctl disable"
expect_not_in "local putback (no CLI, a run going): config kept" "$log" "SUDO rm -rf /etc/portcullis-hostcare"
# R67: steps 2-3 skipped (no apt or purge beside a run that may still go).
expect_in "local putback (no CLI, a run going): steps 2-3 skipped, said" "$out" "FAILED: 2-3. skipped: a host-care run may still be going or host care is not off (step 1): no apt, no purge; the marker stays"
expect_rc "local putback (no CLI, a run going): no apt-get, no purge, no fixture-repo body" \
  "$(grep -c 'apt-get\|purge\|SUDO bash -c\|preferences.d' <<<"$log" || true)" 0
: > "$LOG"; export GITHUB_OUTPUT="$W/out5"; : > "$GITHUB_OUTPUT"
out="$(FAKE_PRIOR=1 FAKE_HC_DISABLE_RC=5 bash "$H" local putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "local putback (no CLI, disable failed): exit 1" "$rc" 1
expect_in "local putback (no CLI, disable failed): says so" "$out" "FAILED: 1. hostcare disable (no CLI): its units, config and binary kept"
expect_not_in "local putback (no CLI, disable failed): config kept" "$log" "SUDO rm -rf /etc/portcullis-hostcare"
expect_not_in "local putback (no CLI, disable failed): binary kept" "$log" "SUDO rm -f /usr/local/lib/portcullis/hostcare"
expect_not_in "local putback (no CLI, disable failed): no putback compare" "$log" "PRIOR compare local before putback"
expect_rc "local putback (no CLI, disable failed): no apt-get, no purge, no fixture-repo body (R67)" \
  "$(grep -c 'apt-get\|purge\|SUDO bash -c\|preferences.d' <<<"$log" || true)" 0
# A kernel this job added (only in the faked dpkg): purged through sudo.
printf 'linux-image-6.8.0-1001-aws ii 6.8.0-1001.1\nlinux-image-6.8.0-900-aws ii 6.8.0-900.1\n' > "$W/dpkg"
: > "$LOG"
out="$(bash "$H" local putback 2>&1)"
expect_in "local putback: an added kernel purged" "$(cat "$LOG")" "purge -y -qq linux-image-6.8.0-900-aws"
printf 'linux-image-6.8.0-1001-aws ii 6.8.0-1001.1\nbase-files ii 13ubuntu10\n' > "$W/dpkg"
: > "$LOG"
out="$(FAKE_DIFF=local bash "$H" local putback 2>&1)"; rc=$?
expect_rc "local putback (differs): exit 1" "$rc" 1
expect_not_in "local putback (differs): no marker" "$(cat "$LOG")" "e2e-hostcare-dirty"
expect_not_in "local putback (differs): no golden" "$(cat "$GITHUB_OUTPUT")" "golden"

# 6a2. The fixture's unattended-upgrades guard (flaky-tests 56, CI run
# 53118040068: the runner's own apt-daily-upgrade.service ran 1 s after
# `host disable`, with host care's drop-in gone, and installed the runtime
# fake from the fixture repo, whose Release is shaped like noble-security).
# The guard clears every allowed origin and the periodic switch under any
# configuration but host care's: its name sorts after the stock files and
# before host care's drop-in (hostcare/src/apt.rs APT_CONF), it is written
# before the source and removed after it.
FX=tests/e2e/hostcare/fixture-repo.sh
guard_path="$(sed -n 's/^GUARD=//p' "$FX")"
hc_conf="$(sed -n 's/^const APT_CONF: &str = "\(.*\)";$/\1/p' hostcare/src/apt.rs)"
expect_rc "fixture guard: one GUARD= path in $FX" "$([ "$(grep -c '^GUARD=' "$FX")" = 1 ] && echo 1 || echo 0)" 1
expect_rc "fixture guard: in /etc/apt/apt.conf.d, like host care's drop-in ($hc_conf)" \
  "$([ "$(dirname "$guard_path")" = /etc/apt/apt.conf.d ] && [ "$(dirname "$hc_conf")" = /etc/apt/apt.conf.d ] && echo 1 || echo 0)" 1
order="$(printf '%s\n' 20auto-upgrades 50unattended-upgrades "$(basename "$hc_conf")" "$(basename "$guard_path")" | LC_ALL=C sort | tr '\n' ' ')"
expect_rc "fixture guard: apt reads it after the stock files and before host care's ($order)" \
  "$([ "$order" = "20auto-upgrades 50unattended-upgrades $(basename "$guard_path") $(basename "$hc_conf") " ] && echo 1 || echo 0)" 1
expect_rc "fixture guard: a name apt.conf.d reads ([A-Za-z0-9_.-], no extension)" \
  "$([[ "$(basename "$guard_path")" =~ ^[A-Za-z0-9_-]+$ ]] && echo 1 || echo 0)" 1
gc="$(bash "$FX" guard-conf 2>&1)"; rc=$?
expect_rc "fixture guard: guard-conf exit 0 without root" "$rc" 0
for l in 'APT::Periodic::Unattended-Upgrade "0";' '#clear Unattended-Upgrade::Origins-Pattern;' '#clear Unattended-Upgrade::Allowed-Origins;'; do
  expect_rc "fixture guard: the line $l" "$(grep -cxF -- "$l" <<<"$gc")" 1
done
expect_not_in "fixture guard: adds no origin of its own" "$gc" "Origins-Pattern {"
expect_not_in "fixture guard: adds no allowed origin" "$gc" "Allowed-Origins {"
inst="$(sed -n '/^install_repo() {/,/^}/p' "$FX")"
expect_rc "fixture guard: install writes it before the source" \
  "$(( $(line_of "$inst" 'install -m 0644 "$t/guard" "$GUARD"') > 0 && $(line_of "$inst" 'install -m 0644 "$t/guard" "$GUARD"') < $(line_of "$inst" 'install -m 0644 "$t/src" "$SRC"') ))" 1
rem="$(sed -n '/^remove_repo() {/,/^}/p' "$FX")"
expect_rc "fixture guard: remove deletes it after the source" \
  "$(( $(line_of "$rem" 'rm -f -- "$SRC"') > 0 && $(line_of "$rem" 'rm -f -- "$SRC"') < $(line_of "$rem" 'rm -f -- "$GUARD"') ))" 1
expect_rc "fixture guard: install and remove still need root" "$(grep -cE '^ +need_root; install_repo |^  remove\) need_root; remove_repo ;;$' "$FX")" 2

# 6b. install, both targets, from a throwaway checkout $W/ck (the harness
# copied in; a fake ./portcullis and common.sh; the VM's git archive of it):
# init --skip-dns, THEN dns setup --yes, then status; a failing dns setup
# fails install with its FAIL line and nothing after it runs.
CK="$W/ck"
mkdir -p "$CK/.github/ci" "$CK/scripts/lib" "$CK/traefik/dynamic" "$CK/tests/e2e/apps/echo" "$W/vmbin"
cp "$H" "$CK/.github/ci/"
# install's CI template source (plan 04: tests/e2e/apps/echo into hub_data).
printf 'id: echo\n' > "$CK/tests/e2e/apps/echo/manifest.yaml"
printf '%s\n' 'env_set() { printf "%s=%s\n" "$1" "$2" >> .env; }' > "$CK/scripts/lib/common.sh"
# shellcheck disable=SC2016  # the fake's own expansions
printf '%s\n' '#!/usr/bin/env bash' 'echo "PC $*" >> "${FAKE_LOG:?}"' \
  '[ "${1:-} ${2:-}" != "dns setup" ] || exit "${FAKE_DNS_RC:-0}"' 'exit 0' > "$CK/portcullis"
chmod 755 "$CK/portcullis"
# The VM's test-hooks build: docker faked (cp writes an empty binary).
# shellcheck disable=SC2016
printf '%s\n' '#!/usr/bin/env bash' 'echo "docker $*" >> "${FAKE_LOG:?}"' \
  'case "$1" in create) echo fakeid ;; cp) : > "$3" ;; esac' 'exit 0' > "$W/vmbin/docker"
chmod 755 "$W/vmbin/docker"
git -C "$CK" init -q && git -C "$CK" add -A \
  && git -C "$CK" -c user.name=t -c user.email=t@example.test -c commit.gpgsign=false commit -qm ck
HCK="$CK/.github/ci/e2e-hostcare-vm.sh"
INIT="pc init --runtime docker --non-interactive --no-config-repo --skip-dns"
for tg in vm local; do
  case "$tg" in vm) pfx="vm1: ~/e2e-hostcare/"; pc_init="$pfx$INIT"; pc_dns="${pfx}pc dns setup --yes"; pc_st="${pfx}pc status --json" ;;
    local) pc_init="PC ${INIT#pc }"; pc_dns="PC dns setup --yes"; pc_st="PC status --json" ;; esac
  : > "$LOG"
  out="$(PATH="$W/vmbin:$PATH" PORTCULLIS_DOMAIN=ci.example.test PORTCULLIS_PUBLIC_IPV4=192.0.2.9 bash "$HCK" "$tg" install 2>&1)"; rc=$?
  log="$(cat "$LOG")"
  expect_rc "install ($tg): exit 0" "$rc" 0
  expect_in "install ($tg): PASS" "$out" "PASS: installed on"
  li="$(line_of "$log" "$pc_init")"; ld="$(line_of "$log" "$pc_dns")"; ls_="$(line_of "$log" "$pc_st")"
  if [ "$li" -gt 0 ] && [ "$ld" -gt "$li" ] && [ "$ls_" -gt "$ld" ]; then ok "install ($tg): init --skip-dns, then dns setup, then status"
  else bad "install ($tg): order init $li, dns setup $ld, status $ls_"; printf '%s\n' "$log" | head -40; fi
  : > "$LOG"
  out="$(FAKE_DNS_RC=1 PATH="$W/vmbin:$PATH" PORTCULLIS_DOMAIN=ci.example.test PORTCULLIS_PUBLIC_IPV4=192.0.2.9 bash "$HCK" "$tg" install 2>&1)"; rc=$?
  log="$(cat "$LOG")"
  expect_rc "install ($tg, dns setup fails): exit 1" "$rc" 1
  case "$tg" in vm) h=vm1 ;; local) h=local ;; esac
  expect_in "install ($tg, dns setup fails): its FAIL line" "$out" "FAIL: dns setup on $h (the fake provider's records)"
  expect_in "install ($tg, dns setup fails): init ran" "$log" "$pc_init"
  expect_not_in "install ($tg, dns setup fails): no status after it" "$log" "$pc_st"
  expect_not_in "install ($tg, dns setup fails): no PASS" "$out" "PASS: installed on"
done

# 6c. The ha target (plan 05 Task 7, e2e-ha-vm-setup.sh hostcare-begin /
# hostcare-end): all four VMs; snapshot = `before` of each; freeze marks
# each first, no kernel .debs; putback: carrier kubernetes, no down -v,
# reset or prep, the check is compare before final; clean VMs unmarked,
# a difference marked again and named in the summary, no golden.
export GITHUB_STEP_SUMMARY="$W/sum-ha" GITHUB_OUTPUT="$W/out-ha"; : > "$GITHUB_STEP_SUMMARY"; : > "$GITHUB_OUTPUT"
: > "$LOG"
bash "$H" ha snapshot >/dev/null 2>&1; rc=$?
expect_rc "ha snapshot: exit 0" "$rc" 0
expect_rc "ha snapshot: before on each of the four, nothing else" "$(grep -c '^PRIOR snapshot vm[1-4] before$' "$LOG") $(wc -l < "$LOG" | tr -d ' ')" "4 4"
: > "$LOG"
out="$(bash "$H" ha freeze 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "ha freeze: exit 0" "$rc" 0
for v in vm1 vm2 vm3 vm4; do
  expect_rc "ha freeze: $v's first command is the marker" "$(grep "^$v: " <<<"$log" | head -1 | grep -c 'e2e-hostcare-dirty')" 1
  expect_in "ha freeze: $v pinned" "$log" "PINBODY $v $A_PLAIN"
  expect_in "ha freeze: $v's scratch reset as a stdin body" "$log" "SCRATCH $v rm -rf ~/e2e-hostcare/debs ~/e2e-hostcare/evidence ~/e2e-hostcare/runtime-fake;mkdir -p ~/e2e-hostcare"
  expect_not_in "ha freeze: no rm in $v's ssh strings" "$(grep "^$v: " <<<"$log")" "rm -"
  expect_in "ha freeze: $v's frozen snapshot" "$log" "PRIOR snapshot $v frozen"
done
expect_not_in "ha freeze: no kernel .debs" "$log" "DEBS"
: > "$LOG"
out="$(FAKE_CHECKOUT=1 bash "$H" ha putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "ha putback: exit 0" "$rc" 0
for v in vm1 vm2 vm3 vm4; do
  expect_rc "ha putback: $v with the kubernetes carrier, no checkout" "$(grep -c "^PUTBACK $v \$HOME/no-checkout $A_PLAIN kubernetes\$" <<<"$log")" 1
  expect_in "ha putback: compare $v before final" "$log" "PRIOR compare $v before final"
  expect_rc "ha putback: $v compared before its marker goes" "$(( $(line_of "$log" "PRIOR compare $v before final") < $(line_of "$log" "UNMARK $v") ))" 1
  expect_not_in "ha putback: $v's unmark has no rm in its ssh string" "$(grep "^$v: " <<<"$log")" "rm -f /var/lib/e2e-hostcare-dirty"
done
expect_not_in "ha putback: no putback-named compare" "$log" "before putback"
for x in DOWN RESET PREP BAD-DOWN; do expect_not_in "ha putback: no $x" "$log" "$x"; done
expect_rc "ha putback: no new marker" "$(grep -c '^MARK ' <<<"$log")" 0
expect_not_in "ha putback: no golden" "$(cat "$GITHUB_OUTPUT")" "golden"
: > "$LOG"
out="$(FAKE_DIFF="vm3:final" FAKE_PUTBACK_FAIL_vm4=1 bash "$H" ha putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "ha putback (vm3 differs, vm4's steps failed): exit 1" "$rc" 1
for v in vm1 vm2; do expect_in "ha putback (some differ): $v unmarked" "$log" "UNMARK $v"; done
for v in vm3 vm4; do
  expect_not_in "ha putback (some differ): $v never unmarked" "$log" "UNMARK $v"
  expect_in "ha putback (some differ): $v marked again" "$log" "MARK $v 4242-2 host-care e2e: not put back"
done
expect_not_in "ha putback (vm4's steps failed): no compare of vm4" "$log" "PRIOR compare vm4"
expect_in "ha putback (some differ): the summary names them" "$(cat "$GITHUB_STEP_SUMMARY")" "FAIL: not put back, marked /var/lib/e2e-hostcare-dirty"
expect_in "ha putback (some differ): vm3 and vm4 in that line" "$(grep 'FAIL: not put back' "$GITHUB_STEP_SUMMARY")" "vm3 vm4"
expect_in "ha putback (vm3 differs): its diff in the summary" "$(cat "$GITHUB_STEP_SUMMARY")" "+linux-image-x"
expect_not_in "ha putback (some differ): no golden" "$(cat "$GITHUB_OUTPUT")" "golden"
expect_rc "ha putback (some differ): no reset" "$(grep -c '^RESET' <<<"$log")" 0
for p in install up golden "" ; do
  bash "$H" ha "$p" >/dev/null 2>&1; rc=$?
  expect_rc "ha '$p' → exit 2 (snapshot, freeze, putback only)" "$rc" 2
done

# 7. exec: only vm1, vm2 or local.
bash "$H" exec vm3 true >/dev/null 2>&1; rc=$?
expect_rc "exec vm3 → exit 2" "$rc" 2
bash "$H" vm nope >/dev/null 2>&1; rc=$?
expect_rc "an unknown phase → exit 2" "$rc" 2
expect_not_in "the SS line is ci.yml's, never this script's (no pre-check on the VM job)" "$(cat "$H")" "sudo ss -ltnpH"

# 8. The worker (plan 04): vm2's Docker at freeze, the join phase, putback's
# worker leave before host disable before the Docker purge.
printf '#!/usr/bin/env bash\necho "SSH $*" >> "${FAKE_LOG:?}"\nexit 0\n' > "$W/sudo/ssh"
printf '#!/usr/bin/env bash\nexit 0\n' > "$W/sudo/getent"
chmod 755 "$W/sudo/ssh" "$W/sudo/getent"
# 8a. freeze: Docker on vm2 only, after its marker and before its pin, a new
# SSH master after it; none without a hc_worker_* scenario.
for sc in "" "hc_worker_metrics" "hc_boot_hold, hc_worker_ops_block"; do
  : > "$LOG"
  out="$(E2E_SCENARIOS="$sc" bash "$H" vm freeze 2>&1)"; rc=$?
  log="$(cat "$LOG")"
  expect_rc "worker freeze [$sc]: exit 0" "$rc" 0
  expect_in "worker freeze [$sc]: Docker on vm2" "$log" "DOCKERBODY vm2"
  expect_not_in "worker freeze [$sc]: none on vm1" "$log" "DOCKERBODY vm1"
  expect_rc "worker freeze [$sc]: vm2's marker, its Docker, its pin" \
    "$(( $(line_of "$log" "MARK vm2") < $(line_of "$log" "DOCKERBODY vm2") && $(line_of "$log" "DOCKERBODY vm2") < $(line_of "$log" "PINBODY vm2") ))" 1
  expect_rc "worker freeze [$sc]: a new SSH master after the docker group" \
    "$(( $(line_of "$log" "DOCKERBODY vm2") < $(line_of "$log" "SSH -F $W/d/ssh_config -O exit vm2") ))" 1
done
: > "$LOG"
out="$(E2E_SCENARIOS=hc_boot_hold bash "$H" vm freeze 2>&1)"; rc=$?
expect_rc "worker freeze (none selected): exit 0" "$rc" 0
expect_not_in "worker freeze (none selected): no Docker on vm2" "$(cat "$LOG")" "DOCKERBODY"
expect_in "worker freeze (none selected): says so" "$out" "no hc_worker_* scenario selected"
: > "$LOG"
out="$(FAKE_DOCKER_RC=1 bash "$H" vm freeze 2>&1)"; rc=$?
expect_rc "worker freeze (Docker failed): exit 1" "$rc" 1
expect_not_in "worker freeze (Docker failed): vm2 not pinned" "$(cat "$LOG")" "PINBODY vm2"
# The body itself: the record putback purges by, the install not reached
# when a host package would change.
expect_in "worker freeze: the body records the added packages" "$(cat "$H")" '> "$w/added"'
expect_in "worker freeze: the body refuses a changed package" "$(cat "$H")" "installing Docker changed packages the host had"

# 8b. join: the code from add-worker's 0600 file onto worker join's stdin,
# never on a command line or in the output; link init first; ready checked.
cat > "$W/py" <<'EOF'
#!/usr/bin/env bash
echo "ADDWORKER $*" >> "${FAKE_LOG:?}"
[ "$1 $3" = "-u add-worker" ] || exit 2
[ -z "${FAKE_ADD_RC:-}" ] || exit "$FAKE_ADD_RC"
[ "$(stat -c %a "$(dirname "$4")" 2>/dev/null || stat -f %Lp "$(dirname "$4")")" = 700 ] || { echo "the code's dir isn't 0700" >&2; exit 3; }
( umask 077; printf 'pcj1.c2VjcmV0LWpvaW4tY29kZQ' > "$4" )
echo "server vm2 added"
EOF
chmod 755 "$W/py"
export E2E_PY="$W/py" FAKE_JOINCODE="$W/joincode"
: > "$LOG"; rm -f "$W/joincode"; : > "$W/cmds"
out="$(FAKE_CMDS="$W/cmds" bash "$H" vm join 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "join: exit 0" "$rc" 0
expect_in "join: the old checkout removed by a stdin body" "$log" "SCRATCH vm2 rm -rf ~/portcullis;mkdir ~/portcullis"
expect_rc "join: no rm in any ssh command string" "$(grep -cE '(^|[^A-Za-z0-9_-])rm( |$)' "$W/cmds" || true)" 0
expect_in "join: says so" "$out" "PASS: vm2 joined vm1 as a Docker worker"
expect_rc "join: link init on vm1, then the flag, the checkout, add-worker, worker join" \
  "$(( $(line_of "$log" "LINKINIT vm1") < $(line_of "$log" "vm2: mkdir -p ~/e2e-hostcare && : > ~/e2e-hostcare/worker-joining") \
      && $(line_of "$log" "worker-joining") < $(line_of "$log" "SCRATCH vm2 rm -rf ~/portcullis;mkdir ~/portcullis") \
      && $(line_of "$log" "SCRATCH vm2 rm -rf ~/portcullis") < $(line_of "$log" "vm2: tar -C ~/portcullis -xf -") \
      && $(line_of "$log" "vm2: tar -C ~/portcullis -xf -") < $(line_of "$log" "ADDWORKER") \
      && $(line_of "$log" "ADDWORKER") < $(line_of "$log" "JOIN vm2") ))" 1
expect_rc "join: the code reached worker join's stdin" "$(cat "$W/joincode" 2>/dev/null)" "pcj1.c2VjcmV0LWpvaW4tY29kZQ"
expect_not_in "join: the code on no command line" "$log" "pcj1.c2Vj"
expect_not_in "join: the code in no output" "$out" "pcj1.c2Vj"
expect_in "join: the agent's extra_hosts to vm1's private address" "$log" "vm2: cat > ~/portcullis/docker-compose.worker.override.yml"
expect_rc "join: the code's dir removed" "$(find "$W/d" -maxdepth 1 -name 'join.*' | grep -c . || true)" 0
# With a local agent image: loaded on vm2, its archive removed after.
mkdir -p "$W/dk"
printf '#!/usr/bin/env bash\ncase "$1" in image) exit 0 ;; save) echo image ;; *) exit 2 ;; esac\n' > "$W/dk/docker"
chmod 755 "$W/dk/docker"
: > "$LOG"; : > "$W/cmds"
out="$(PATH="$W/dk:$PATH" AGENT_IMAGE=localhost/pc-agent:ci FAKE_CMDS="$W/cmds" bash "$H" vm join 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "join (agent image): exit 0" "$rc" 0
expect_in "join (agent image): loaded" "$out" "PASS: localhost/pc-agent:ci in vm2's Docker"
expect_rc "join (agent image): the archive sent and loaded, then removed by a stdin body" \
  "$(( $(line_of "$log" "vm2: cat > /tmp/e2e-hc-agent.tgz") > 0 \
      && $(line_of "$log" "vm2: cat > /tmp/e2e-hc-agent.tgz") < $(line_of "$log" "SCRATCH vm2 rm -f /tmp/e2e-hc-agent.tgz") ))" 1
expect_rc "join (agent image): no rm in any ssh command string" "$(grep -cE '(^|[^A-Za-z0-9_-])rm( |$)' "$W/cmds" || true)" 0
: > "$LOG"
out="$(FAKE_JOIN_ECHO=1 bash "$H" vm join 2>&1)"; rc=$?
expect_rc "join (the code in worker join's output): exit 1" "$rc" 1
expect_in "join (the code in worker join's output): says so" "$out" "the join code reached worker join's output"
expect_not_in "join (the code in worker join's output): never printed" "$out" "pcj1.c2Vj"
: > "$LOG"
out="$(FAKE_JOIN_RC=1 bash "$H" vm join 2>&1)"; rc=$?
expect_rc "join (worker join failed): exit 1" "$rc" 1
expect_rc "join (worker join failed): the code's dir removed" "$(find "$W/d" -maxdepth 1 -name 'join.*' | grep -c . || true)" 0
: > "$LOG"
out="$(FAKE_ADD_RC=1 bash "$H" vm join 2>&1)"; rc=$?
expect_rc "join (add-worker failed): exit 1" "$rc" 1
expect_not_in "join (add-worker failed): no worker join" "$(cat "$LOG")" "JOIN vm2"
expect_rc "join (add-worker failed): the code's dir removed" "$(find "$W/d" -maxdepth 1 -name 'join.*' | grep -c . || true)" 0
: > "$LOG"
out="$(E2E_SCENARIOS=hc_boot_hold bash "$H" vm join 2>&1)"; rc=$?
expect_rc "join (no worker scenario): exit 0" "$rc" 0
expect_in "join (no worker scenario): says so" "$out" "vm2 doesn't join"
expect_rc "join (no worker scenario): nothing sent" "$(wc -l < "$LOG" | tr -d ' ')" 0
out="$(bash "$H" local join 2>&1)"; rc=$?
expect_rc "join: refused on local" "$rc" 1
expect_in "join: refused on local, says why" "$out" "join: the VM pair only"
unset E2E_PY

# 8c. putback: a joined vm2 gets its checkout (worker leave, host disable
# with the CLI); a vm2 that never joined the no-checkout path.
: > "$LOG"; export GITHUB_OUTPUT="$W/out8"; : > "$GITHUB_OUTPUT"
FAKE_JOINED=1 bash "$H" vm putback >/dev/null 2>&1
# shellcheck disable=SC2016  # the host's $HOME
expect_in "putback (joined): vm2's checkout" "$(cat "$LOG")" 'PUTBACK vm2 $HOME/portcullis'
: > "$LOG"
bash "$H" vm putback >/dev/null 2>&1
# shellcheck disable=SC2016
expect_in "putback (never joined): vm2's no-checkout path" "$(cat "$LOG")" 'PUTBACK vm2 $HOME/no-checkout'
# The body itself on a fake worker checkout: 0. worker leave, 1. host
# disable, 2b. the Docker freeze added purged, its group and directories.
eval "$(sed -n "/^PUTBACK_BODY='{\$/,/^}'\$/p" "$H")"
# putback_one sends the body after APT_UPDATE_FN (its apt_update), so here too.
eval "$(sed -n '/^APT_PAUSE=/,/^"$/p' "$H")"
mkdir -p "$W/wck" "$W/home/e2e-hostcare/worker-docker"
printf '#!/usr/bin/env bash\n' > "$W/wck/portcullis"; chmod 755 "$W/wck/portcullis"
printf 'PORTCULLIS_ROLE=worker\n' > "$W/wck/.env"
printf '#!/usr/bin/env bash\necho "PC $*" >> "${FAKE_LOG:?}"\nexit "${FAKE_PC_RC:-0}"\n' > "$W/home/e2e-hostcare/pc"; chmod 755 "$W/home/e2e-hostcare/pc"
: > "$W/home/e2e-hostcare/fixture-repo.sh"
printf 'docker.io\ncontainerd\nrunc\n' > "$W/home/e2e-hostcare/worker-docker/added"
: > "$W/home/e2e-hostcare/worker-docker/group-new"
printf '/var/lib/docker\n/etc/docker\n/home/not-ours\n' > "$W/home/e2e-hostcare/worker-docker/dirs-new"
: > "$LOG"
out="$(FAKE_DOCKER_DIRS=1 bash -s -- "$W/wck" "$A_PLAIN" <<<"$APT_UPDATE_FN$PUTBACK_BODY" 2>&1)"
log="$(cat "$LOG")"
expect_in "putback body (worker): every step ok" "$out" "putback-ok"
expect_rc "putback body (worker): worker leave, then host disable, then the Docker purge" \
  "$(( $(line_of "$log" "PC worker leave --yes") > 0 && $(line_of "$log" "PC worker leave --yes") < $(line_of "$log" "PC host disable") \
      && $(line_of "$log" "PC host disable") < $(line_of "$log" "purge -y -qq docker.io containerd runc") ))" 1
expect_in "putback body (worker): the docker group freeze made removed" "$log" "SUDO groupdel docker"
expect_not_in "putback body (worker): no membership change with a new group (groupdel takes it)" "$log" "gpasswd"
expect_in "putback body (worker): /var/lib/docker removed" "$log" "SUDO rm -rf --one-file-system -- /var/lib/docker"
expect_in "putback body (worker): /etc/docker removed" "$log" "SUDO rm -rf --one-file-system -- /etc/docker"
expect_not_in "putback body (worker): only the engine's directories" "$log" "/home/not-ours"
expect_rc "putback body (worker): the record gone once put back" "$([ -e "$W/home/e2e-hostcare/worker-docker" ] && echo kept || echo gone)" gone
# Not a worker (no PORTCULLIS_ROLE=worker): no worker leave; no record: no purge.
printf 'PORTCULLIS_ROLE=\n' > "$W/wck/.env"
: > "$LOG"
out="$(bash -s -- "$W/wck" "$A_PLAIN" <<<"$APT_UPDATE_FN$PUTBACK_BODY" 2>&1)"
expect_not_in "putback body (no worker): no worker leave" "$(cat "$LOG")" "worker leave"
expect_not_in "putback body (no record): no Docker purge" "$(cat "$LOG")" "docker.io"
# R58, the CLI branch: the bounded pre-wait before ./portcullis host disable
# (the CLI's own wait is an hour: past putback's step limit).
log="$(cat "$LOG")"
expect_rc "putback body (CLI): the timer and path stopped before host disable" \
  "$(( $(line_of "$log" "SUDO systemctl stop portcullis-host.timer portcullis-host-request.path") > 0 && $(line_of "$log" "SUDO systemctl stop portcullis-host.timer portcullis-host-request.path") < $(line_of "$log" "PC host disable") ))" 1
: > "$LOG"
out="$(PATH="$W/nosleep:$PATH" FAKE_HC_ACTIVE="portcullis-host.service portcullis-host-request.path" bash -s -- "$W/wck" "$A_PLAIN" <<<"$APT_UPDATE_FN$PUTBACK_BODY" 2>&1)"
log="$(cat "$LOG")"
expect_in "putback body (CLI, a run going): FAILED after the bounded wait" "$out" "putback: FAILED: 1. a host-care run is still going after 10 min (or its state is unreadable): nothing was changed (never stopped mid-run)"
expect_rc "putback body (CLI, a run going): 20 waits of 30 s, the CLI never called" "$(grep -cx 'SLEEP 30' <<<"$log"):$(grep -c 'PC host disable' <<<"$log")" "20:0"
expect_in "putback body (CLI, a run going): the path started again (it was active)" "$log" "SUDO systemctl start portcullis-host-request.path"
expect_not_in "putback body (CLI, a run going): no ok line" "$out" "putback-ok"
expect_in "putback body (CLI, a run going): steps 2-3 skipped, said (R67)" "$out" "putback: FAILED: 2-3. skipped: a host-care run may still be going or host care is not off (step 1): no apt, no purge; the marker stays"
expect_rc "putback body (CLI, a run going): no apt-get, no purge, no fixture-repo body (R67)" \
  "$(grep -c 'apt-get\|purge\|SUDO bash -c\|preferences.d' <<<"$log" || true)" 0
: > "$LOG"
out="$(FAKE_PC_RC=1 bash -s -- "$W/wck" "$A_PLAIN" <<<"$APT_UPDATE_FN$PUTBACK_BODY" 2>&1)"
expect_in "putback body (CLI failed): FAILED" "$out" "putback: FAILED: 1. ./portcullis host disable"
expect_in "putback body (CLI failed): steps 2-3 skipped, said (R67)" "$out" "putback: FAILED: 2-3. skipped: a host-care run may still be going or host care is not off (step 1): no apt, no purge; the marker stays"
expect_rc "putback body (CLI failed): no apt-get, no purge, no fixture-repo body (R67)" \
  "$(grep -c 'apt-get\|purge\|SUDO bash -c\|preferences.d' <<<"$(cat "$LOG")" || true)" 0
: > "$LOG"
out="$(FAKE_PC_RC=1 FAKE_HC_ACTIVE=portcullis-host.timer bash -s -- "$W/wck" "$A_PLAIN" <<<"$APT_UPDATE_FN$PUTBACK_BODY" 2>&1)"
expect_in "putback body (CLI failed): the timer started again (active before, still enabled)" "$(cat "$LOG")" "SUDO systemctl start portcullis-host.timer"

# No rm in an ssh command string (every phase, the whole file): a removal
# goes to the host as a stdin body of `sh -s` / `sudo sh -s`. on_args
# <file> prints each `on <host> <arg>` call's command-string argument
# (quoted words joined as the shell would, escapes in "…" undone; a call's
# string may span lines), one record per call, NUL-terminated; rm_cmd
# <string> holds when the string runs rm (bare, with flags, after sudo /
# xargs / exec / a separator or a quote / a path: `docker run --rm` and
# rmdir are not rm).
# The host: a quoted word ("$h", "$(primary)"), a plain name (vm1), or an
# unquoted $var / ${var} / $1. Command strings kept in variables stay out
# of scope (ruling R63).
ON_RE='(^|[^A-Za-z0-9_.-])on[[:space:]]+("[^"]*"|[A-Za-z0-9]+|\$[A-Za-z_][A-Za-z0-9_]*|\$\{[^}]*\}|\$[0-9])[[:space:]]+(["'"'"'])'
RM_RE='(^|[[:space:];&|(){}!`/"'"'"']|sudo[[:space:]]|xargs[[:space:]]|exec[[:space:]])rm([[:space:]]|$)'
on_args() {
  local LC_ALL=C s rest c arg q i n
  s="$(cat "$1")"
  while [[ "$s" =~ $ON_RE ]]; do
    rest="${s#*"${BASH_REMATCH[0]}"}"
    rest="${BASH_REMATCH[3]}$rest"
    arg="" i=0 n="${#rest}" q=""
    while [ "$i" -lt "$n" ]; do
      c="${rest:i:1}"
      if [ "$q" = "'" ]; then
        if [ "$c" = "'" ]; then q=""; else arg+="$c"; fi
      elif [ "$q" = '"' ]; then
        if [ "$c" = '\' ]; then i=$((i + 1)); arg+="${rest:i:1}"
        elif [ "$c" = '"' ]; then q=""
        else arg+="$c"; fi
      else
        case "$c" in
          "'"|'"') q="$c" ;;
          ' '|$'\t'|$'\n'|';'|'|'|'&'|'<'|'>'|')') break ;;
          *) arg+="$c" ;;
        esac
      fi
      i=$((i + 1))
    done
    printf '%s\0' "$arg"
    s="${rest:i}"
  done
}
rm_cmd() { [[ "$1" =~ $RM_RE ]]; }
rm_in_on_args() { # rm_in_on_args <file> — each offending string, one per line
  local a
  while IFS= read -r -d '' a; do if rm_cmd "$a"; then printf '%s\n' "$a" | head -1; fi; done < <(on_args "$1")
}
NRM="$W/norm"; mkdir -p "$NRM"
# The two forms #252 had: both caught; the stdin-body forms allowed.
printf '%s\n' "git archive --format=tar HEAD | on vm1 'rm -rf ~/portcullis && mkdir ~/portcullis && tar -C ~/portcullis -xf -'" > "$NRM/install.sh"
printf '%s\n' "on vm1 \"cat > /tmp/x.tgz && [ \\\"\\\$(sha256sum /tmp/x.tgz | cut -d' ' -f1)\\\" = \$sum ] && gunzip -c /tmp/x.tgz | docker load -q && rm /tmp/x.tgz\" < \"\$D/x.tgz\"" > "$NRM/images.sh"
printf '%s\n' 'on "$h" "sudo sh -c '"'"'rm -f /x'"'"'"' 'on "$h" "docker ps;
rm -f /y"' 'on "$(primary)" "cd x && /bin/rm -f y"' > "$NRM/others.sh"
printf '%s\n' "printf '%s\n' 'rm -rf ~/portcullis' 'mkdir ~/portcullis' | on vm1 \"sh -s\"" \
  "printf 'rm -f %s\n' \"\$MARKER\" | on \"\$1\" \"sudo sh -s\"" \
  'on "$h" "cd $(ck) && docker run --rm -i x sh -c '"'"'rmdir /a; echo term'"'"'"' > "$NRM/allowed.sh"
expect_rc "no_rm_in_ssh_strings: the install form (single quotes) is caught" "$(rm_in_on_args "$NRM/install.sh" | wc -l | tr -d ' ')" 1
expect_rc "no_rm_in_ssh_strings: the vm_images form (an rm without a dash, escaped quotes) is caught" "$(rm_in_on_args "$NRM/images.sh" | wc -l | tr -d ' ')" 1
expect_rc "no_rm_in_ssh_strings: rm inside sh -c, after a newline, as /bin/rm: caught" "$(rm_in_on_args "$NRM/others.sh" | wc -l | tr -d ' ')" 3
printf '%s\n' "on \$h 'rm -f /x'" 'on ${h} "rm /y"' "on \$1 'cd / && rm -rf z'" > "$NRM/varhost.sh"
expect_rc "no_rm_in_ssh_strings: an unquoted \$var / \${var} / \$1 host is parsed and caught" "$(rm_in_on_args "$NRM/varhost.sh" | wc -l | tr -d ' ')" 3
expect_rc "no_rm_in_ssh_strings: stdin bodies to sh -s / sudo sh -s, docker run --rm, rmdir: allowed" "$(rm_in_on_args "$NRM/allowed.sh" | wc -l | tr -d ' ')" 0
expect_rc "no_rm_in_ssh_strings: the parser sees every on call of the harness (at least 60)" "$(( $(on_args "$H" | tr -cd '\0' | wc -c) >= 60 ))" 1
bad="$(rm_in_on_args "$H")"
expect_rc "no_rm_in_ssh_strings: none in $H" "$(printf '%s' "$bad" | grep -c . || true)" 0
[ -z "$bad" ] || printf '  %s\n' "$bad"

# 8d. putback body, carrier kubernetes (R65): nodeagent's hostcare unit is
# waited for (bounded, 300 s by a fake clock: sleep advances it), then ONE
# disable bounded by timeout; never a retry loop, never a stop.
mkdir -p "$W/kbin"
printf '#!/usr/bin/env bash\necho "SLEEP $*" >> "${FAKE_LOG:?}"\necho $(( $(cat "$FAKE_CLOCK") + $1 )) > "$FAKE_CLOCK"\n' > "$W/kbin/sleep"
printf '#!/usr/bin/env bash\nif [ "$*" = +%%s ]; then cat "$FAKE_CLOCK"; else exec /bin/date "$@"; fi\n' > "$W/kbin/date"
chmod 755 "$W/kbin/sleep" "$W/kbin/date"
export FAKE_CLOCK="$W/clock" FAKE_NA_DONE="$W/na-done" FAKE_NA_READS="$W/na-reads"
# kbody [VAR=value…] — the body with the kubernetes carrier, no checkout.
kbody() {
  echo 1000 > "$FAKE_CLOCK"; /bin/rm -f "$FAKE_NA_DONE" "$FAKE_NA_READS"; : > "$LOG"
  out="$(env FAKE_NA=1 "$@" PATH="$W/kbin:$PATH" bash -s -- "$W/no-ck" "$A_PLAIN" kubernetes <<<"$APT_UPDATE_FN$PUTBACK_BODY" 2>&1)"
  log="$(cat "$LOG")"
}
KDIS="SUDO timeout -k 30 180 /usr/local/lib/portcullis/nodeagent hostcare disable"
kbody
expect_in "putback body (k8s, unit idle): every step ok" "$out" "putback-ok"
expect_in "putback body (k8s, unit idle): one disable, said" "$out" "putback: 1. nodeagent hostcare disable (it read on)"
expect_rc "putback body (k8s, unit idle): exactly one bounded disable, no sleep" \
  "$(grep -cxF "$KDIS" <<<"$log"):$(grep -c '^SLEEP' <<<"$log" || true)" "1:0"
kbody FAKE_NA_UNIT=busy-3
expect_in "putback body (k8s, a run ends in the wait): every step ok" "$out" "putback-ok"
expect_rc "putback body (k8s, a run ends in the wait): three 10 s waits, then one disable after the last read" \
  "$(grep -cx 'SLEEP 10' <<<"$log"):$(grep -cxF "$KDIS" <<<"$log"):$(( $(grep -n 'ActiveState' <<<"$log" | tail -1 | cut -d: -f1) < $(grep -nxF "$KDIS" <<<"$log" | cut -d: -f1) ))" "3:1:1"
kbody FAKE_NA_UNIT=activating
expect_in "putback body (k8s, still going): FAILED after 300 s, nothing changed" "$out" \
  "putback: FAILED: 1. a host-care run is still going (portcullis-nodeagent-hostcare.service activating) after 300 s: nothing was changed (never stopped mid-run)"
expect_rc "putback body (k8s, still going): bounded (30 waits of 10 s), no disable, no stop, not ok" \
  "$(grep -cx 'SLEEP 10' <<<"$log"):$(grep -c 'hostcare disable' <<<"$log" || true):$(grep -c 'systemctl stop portcullis-nodeagent\|kill' <<<"$log" || true):$(grep -cx putback-ok <<<"$out" || true)" "30:0:0:0"
kbody FAKE_NA_UNIT=unreadable
expect_in "putback body (k8s, unreadable): FAILED at once" "$out" \
  "putback: FAILED: 1. the state of portcullis-nodeagent-hostcare.service can not be read: nothing was changed (never stopped mid-run)"
expect_rc "putback body (k8s, unreadable): no wait, no disable" \
  "$(grep -c '^SLEEP' <<<"$log" || true):$(grep -c 'hostcare disable' <<<"$log" || true)" "0:0"
kbody FAKE_NA_DISABLE_RC=6
expect_in "putback body (k8s, disable busy): FAILED once, never retried" "$out" "putback: FAILED: 1. nodeagent hostcare disable: exit 6, it reads on (nothing more removed)"
expect_rc "putback body (k8s, disable busy): exactly one disable" "$(grep -cxF "$KDIS" <<<"$log")" 1
kbody FAKE_NA_STATE=off
expect_rc "putback body (k8s, already off): no unit wait, no disable" \
  "$(grep -c 'ActiveState\|hostcare disable' <<<"$log" || true):$(grep -c 'putback: 1. host care was off' <<<"$out")" "0:1"
expect_rc "putback body (k8s): the old 6-retry loop is gone" "$(grep -c 'drc=6\|while \[ "\$drc" = 6 \]' "$H" || true)" 0
# R65 fix 1: a run that may still be going skips steps 2-3 (no apt-get,
# no purge, no fixture-repo body), FAILED, and so does any other failed
# disable after which the node doesn't read off; a failed disable (exit 1)
# that leaves it off still puts the rest back.
KSKIP="putback: FAILED: 2-3. skipped: a host-care run may still be going or host care is not off (step 1): no apt, no purge; the marker stays"
for kc in FAKE_NA_UNIT=activating FAKE_NA_UNIT=unreadable FAKE_NA_DISABLE_RC=6 FAKE_NA_DISABLE_RC=124 FAKE_NA_DISABLE_RC=137 \
  "FAKE_NA_DISABLE_RC=1 FAKE_NA_STATE2=on" "FAKE_NA_DISABLE_RC=1 FAKE_NA_STATE2=incomplete"; do
  # shellcheck disable=SC2086 # one or two VAR=value words
  kbody $kc
  expect_in "putback body (k8s, $kc): steps 2-3 skipped, said" "$out" "$KSKIP"
  expect_rc "putback body (k8s, $kc): no apt-get, no purge, no fixture-repo body, not ok" \
    "$(grep -c 'apt-get\|purge\|SUDO bash -c\|preferences.d' <<<"$log" || true):$(grep -cx putback-ok <<<"$out" || true)" "0:0"
done
kbody FAKE_NA_DISABLE_RC=1 FAKE_NA_STATE2=incomplete
expect_in "putback body (k8s, disable exit 1, incomplete): step 1 FAILED with the state" "$out" \
  "putback: FAILED: 1. nodeagent hostcare disable: exit 1, it reads incomplete (nothing more removed)"
kbody FAKE_NA_DISABLE_RC=1 FAKE_NA_STATE2=off
expect_rc "putback body (k8s, disable exit 1, then off): steps 2-3 still run, step 1 FAILED, not ok" \
  "$(grep -c 'skipped: a host-care run' <<<"$out" || true):$(grep -c 'apt-get' <<<"$log"):$(grep -c 'FAILED: 1. nodeagent hostcare disable: exit 1, it reads off' <<<"$out"):$(grep -cx putback-ok <<<"$out" || true)" "0:1:1:0"
expect_rc "putback body (k8s): every nodeagent call is bounded by timeout" \
  "$(grep -F '/usr/local/lib/portcullis/nodeagent' <<<"$log" | grep -vc '^SUDO timeout ' || true)" 1
expect_in "putback body (k8s): the one unbounded call is the test -x" "$(grep -F '/usr/local/lib/portcullis/nodeagent' <<<"$log" | grep -v '^SUDO timeout ')" "SUDO test -x /usr/local/lib/portcullis/nodeagent"

echo "test_hostcare_vm: $pass passed, $failn failed"
[ "$failn" = 0 ]
