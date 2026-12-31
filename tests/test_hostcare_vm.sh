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
  "bash -s"|"bash -s -- "*)
    body="$(cat)"; arg="${cmd#bash -s}"; arg="${arg# -- }"
    case "$body" in
      *putback-ok*)
        echo "putback: steps on $h"
        echo "PUTBACK $h $arg" >> "$L"
        v="FAKE_PUTBACK_FAIL_$h"; [ -n "${!v:-}" ] && { echo "putback: FAILED: 2. the fixture repo removed"; exit 0; }
        echo putback-ok; exit 0 ;;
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
  test) case "$*" in *prior.json*) [ -n "${FAKE_PRIOR:-}" ] ;; *) exit 1 ;; esac ;;
  /usr/local/lib/portcullis/hostcare) exit "${FAKE_HC_DISABLE_RC:-0}" ;;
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
: > "$LOG"; export GITHUB_OUTPUT="$W/out5"; : > "$GITHUB_OUTPUT"
out="$(FAKE_PRIOR=1 FAKE_HC_DISABLE_RC=5 bash "$H" local putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "local putback (no CLI, disable failed): exit 1" "$rc" 1
expect_in "local putback (no CLI, disable failed): says so" "$out" "FAILED: 1. hostcare disable (no CLI): its units, config and binary kept"
expect_not_in "local putback (no CLI, disable failed): config kept" "$log" "SUDO rm -rf /etc/portcullis-hostcare"
expect_not_in "local putback (no CLI, disable failed): binary kept" "$log" "SUDO rm -f /usr/local/lib/portcullis/hostcare"
expect_not_in "local putback (no CLI, disable failed): no putback compare" "$log" "PRIOR compare local before putback"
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

# 6b. install, both targets, from a throwaway checkout $W/ck (the harness
# copied in; a fake ./portcullis and common.sh; the VM's git archive of it):
# init --skip-dns, THEN dns setup --yes, then status; a failing dns setup
# fails install with its FAIL line and nothing after it runs.
CK="$W/ck"
mkdir -p "$CK/.github/ci" "$CK/scripts/lib" "$CK/traefik/dynamic" "$W/vmbin"
cp "$H" "$CK/.github/ci/"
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

echo "test_hostcare_vm: $pass passed, $failn failed"
[ "$failn" = 0 ]
