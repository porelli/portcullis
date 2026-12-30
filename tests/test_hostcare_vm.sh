#!/usr/bin/env bash
# test_hostcare_vm.sh — a dry run of .github/ci/e2e-hostcare-vm.sh's phases
# (ci.yml jobs e2e-hostcare-vm / e2e-hostcare-local) against a fake
# e2e-ha-vm-setup.sh (its ssh, reset), a fake hostcare-prior-check.sh and a
# fake sudo on PATH: no VM is reached and nothing on this host changes. It
# checks the order ruling R29 asks for (the dirty marker before any change;
# putback's marker removed only on a host whose steps 1–4 succeeded, before
# the reset of exactly those; a difference marks the VM again and asks for
# the golden fallback), that the local target never writes a marker, and the
# pin built from ubuntu.sources (when this host has one). Run by CI
# unit-tests; needs jq.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
H=.github/ci/e2e-hostcare-vm.sh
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
  prep) shift; echo "PREP $*" >> "$L"; exit 0 ;;
  ssh) shift; h="$1"; shift; cmd="$*" ;;
  *) echo "fake setup: $1" >&2; exit 1 ;;
esac
case "$h" in vm1|vm2|vm3|vm4) ;; *) echo "FAIL: $h isn't in the inventory" >&2; exit 2 ;; esac
first="$(printf '%s' "$cmd" | head -1)"
printf '%s: %s\n' "$h" "$first" >> "$L"
case "$cmd" in
  *"> /var/lib/e2e-hostcare-dirty"*) echo "MARK $h $(grep -o '[0-9A-Za-z-]* host-care e2e[^"]*' <<<"$cmd" | head -1)" >> "$L"; exit 0 ;;
  "sudo rm -f /var/lib/e2e-hostcare-dirty") echo "UNMARK $h" >> "$L"; exit 0 ;;
  ". /etc/os-release"*) printf noble; exit 0 ;;
  "uname -r") echo 6.8.0-1001-aws; exit 0 ;;
  "cat ~/e2e-hostcare/before/kernel") echo 6.8.0-1001-aws; exit 0 ;;
  "bash -s -- "*)
    body="$(cat)"
    case "$body" in *putback-ok*)
      echo "putback: steps on $h"
      v="FAKE_PUTBACK_FAIL_$h"; [ -n "${!v:-}" ] && { echo "putback: FAILED: 2. the fixture repo removed"; exit 0; }
      echo putback-ok; exit 0 ;;
    esac; exit 0 ;;
  "bash -s")
    body="$(cat)"
    case "$body" in
      *Pin-Priority*) echo "PINBODY $h" >> "$L"; PATH="$FAKE_SUDO_DIR:$PATH" bash -c "$body"; exit $? ;;
      *"apt-get download"*) echo "DEBS $h" >> "$L"; exit 0 ;;
    esac; exit 0 ;;
  "[ -x "*) exit 1 ;;
  *) [ -t 0 ] || cat >/dev/null; exit 0 ;;
esac
EOF
# The fake hostcare-prior-check.sh: snapshot logged; compare differs for
# the hosts in FAKE_DIFF.
cat > "$W/prior.sh" <<'EOF'
#!/usr/bin/env bash
echo "PRIOR $*" >> "${FAKE_LOG:?}"
case "$1" in
  snapshot) exit 0 ;;
  compare) case " ${FAKE_DIFF:-} " in *" $2 "*) echo "--- packages"; echo "+linux-image-x"; exit 1 ;; esac; exit 0 ;;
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
  install) for a in "$@"; do last="$a"; done; [ "$last" = /etc/apt/preferences.d/90-e2e-hostcare ] && cp "${@: -2:1}" "$FAKE_PIN"; exit 0 ;;
  test) exit 1 ;;
  bash|sh) [ -t 0 ] || cat >/dev/null; exit 0 ;;
esac
exit 0
EOF
for t in docker apt-get systemctl; do printf '#!/usr/bin/env bash\necho "%s $*" >> "${FAKE_LOG:?}"\nexit 0\n' "$t" > "$W/sudo/$t"; done
chmod 755 "$W/setup.sh" "$W/prior.sh" "$W/sudo/"*
export E2E_HC_SETUP="$W/setup.sh" E2E_HC_PRIOR="$W/prior.sh" E2E_HA_VM_DIR="$W/d" FAKE_LOG="$LOG" FAKE_SUDO_DIR="$W/sudo" FAKE_PIN="$W/pin"
export GITHUB_RUN_ID=4242 GITHUB_RUN_ATTEMPT=2 E2E_ARTIFACTS="$W/art"
unset GITHUB_STEP_SUMMARY GITHUB_OUTPUT FAKE_DIFF

# 1. vm freeze: the marker is each VM's first command, with the run id.
: > "$LOG"; rm -f "$W/pin"
out="$(bash "$H" vm freeze 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "freeze: exit 0" "$rc" 0
for v in vm1 vm2; do
  expect_rc "freeze: $v's first command is the marker" "$(grep "^$v: " <<<"$log" | head -1 | grep -c 'e2e-hostcare-dirty')" 1
  expect_in "freeze: $v's marker names the run" "$log" "MARK $v 4242-2 host-care e2e in progress"
done
expect_in "freeze: vm1 downloads the kernels" "$log" "DEBS vm1"
expect_not_in "freeze: vm2 downloads none" "$log" "DEBS vm2"
expect_in "freeze: the frozen snapshot of vm2" "$log" "PRIOR snapshot vm2 frozen"
expect_not_in "freeze: vm3 never touched" "$log" "vm3:"
expect_not_in "freeze: vm4 never touched" "$log" "vm4:"
expect_rc "freeze: the marker before the pin on vm1" "$(( $(line_of "$log" "MARK vm1") < $(line_of "$log" "PINBODY vm1") ))" 1
if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
  pin="$(cat "$W/pin" 2>/dev/null)"
  for s in $(grep -h -E '^[[:space:]]*URIs:' /etc/apt/sources.list.d/ubuntu.sources | sed -E 's/^[[:space:]]*URIs://' | tr ' ' '\n' | sed -n -E 's#^[a-z+]+://([A-Za-z0-9.-]+).*#\1#p' | sort -u); do
    expect_in "pin: $s at -1" "$pin" "Pin: origin \"$s\""
  done
  expect_in "pin: priority -1" "$pin" "Pin-Priority: -1"
  expect_not_in "pin: no other priority" "$(grep 'Pin-Priority' <<<"$pin" | grep -v -- '-1$')" "Pin-Priority"
else
  echo "skip: this host has no ubuntu.sources (the pin's own check)"
fi
# A bad run id is refused before anything.
: > "$LOG"
GITHUB_RUN_ID='1;rm' bash "$H" vm freeze >/dev/null 2>&1; rc=$?
expect_rc "freeze: a bad run id → exit 2" "$rc" 2
expect_rc "freeze: nothing done for a bad run id" "$(wc -l < "$LOG" | tr -d ' ')" 0

# 2. vm putback, both hosts fine and identical: unmarked, then the reset of
# both, then compare; no golden.
: > "$LOG"; export GITHUB_OUTPUT="$W/out1"; : > "$GITHUB_OUTPUT"
out="$(bash "$H" vm putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "putback: exit 0" "$rc" 0
expect_in "putback: vm1 unmarked" "$log" "UNMARK vm1"
expect_in "putback: vm2 unmarked" "$log" "UNMARK vm2"
expect_in "putback: the reset of both" "$log" "RESET vm1 vm2"
expect_rc "putback: unmarked before the reset" "$(( $(line_of "$log" "UNMARK vm2") < $(line_of "$log" "RESET vm1 vm2") ))" 1
expect_in "putback: prep again after the reset (before's state)" "$log" "PREP vm1 vm2"
expect_rc "putback: the reset, then prep, then the final snapshot" \
  "$(( $(line_of "$log" "RESET") < $(line_of "$log" "PREP") && $(line_of "$log" "PREP") < $(line_of "$log" "PRIOR snapshot vm1 final") ))" 1
expect_in "putback: compare vm2 before final" "$log" "PRIOR compare vm2 before final"
expect_rc "putback: no new marker" "$(grep -c '^MARK ' <<<"$log")" 0
expect_not_in "putback: no golden" "$(cat "$GITHUB_OUTPUT")" "golden"
expect_in "putback: says put back exactly" "$out" "PASS: vm1 is put back exactly"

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
# A failed reset: no prep, the job fails.
: > "$LOG"
out="$(FAKE_RESET_RC=1 bash "$H" vm putback 2>&1)"; rc=$?
expect_rc "putback (reset failed): exit 1" "$rc" 1
expect_rc "putback (reset failed): no prep" "$(grep -c '^PREP' "$LOG")" 0

# 4. vm1 differs after the reset: marked again (after the compare), golden.
: > "$LOG"; export GITHUB_OUTPUT="$W/out3"; : > "$GITHUB_OUTPUT"
export GITHUB_STEP_SUMMARY="$W/summary"; : > "$GITHUB_STEP_SUMMARY"
out="$(FAKE_DIFF=vm1 bash "$H" vm putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "putback (vm1 differs): exit 1" "$rc" 1
expect_in "putback (vm1 differs): marked again" "$log" "MARK vm1 4242-2 host-care e2e: not put back"
expect_rc "putback (vm1 differs): marked after its compare" "$(( $(line_of "$log" "PRIOR compare vm1 before final") < $(line_of "$log" "MARK vm1 4242-2") ))" 1
expect_rc "putback (vm1 differs): vm2 not marked" "$(grep -c '^MARK vm2' <<<"$log")" 0
expect_in "putback (vm1 differs): the diff in the summary" "$(cat "$GITHUB_STEP_SUMMARY")" "vm1 is not put back"
expect_in "putback (vm1 differs): golden asked for" "$(cat "$GITHUB_OUTPUT")" "golden=needed"
expect_rc "putback (vm1 differs): only vm1 for the fallback" "$(xargs < "$W/d/hostcare-differ")" "vm1"
unset GITHUB_STEP_SUMMARY

# 5. golden with nothing to restore is a no-op; local has no golden.
: > "$W/d/hostcare-differ"
out="$(bash "$H" vm golden 2>&1)"; rc=$?
expect_rc "golden: nothing to restore → exit 0" "$rc" 0
expect_in "golden: says so" "$out" "nothing to restore"
bash "$H" local golden >/dev/null 2>&1; rc=$?
expect_rc "golden: refused on local" "$rc" 1

# 6. The local target: no marker at freeze or putback, no reset; putback's
# body runs here under the fake sudo (nothing changes).
export PATH="$W/sudo:$PATH" HOME="$W/home"
uname -r > "$W/home/e2e-hostcare/before/kernel"
dpkg-query -W -f '${Package} ${Version}\n' 2>/dev/null | sort > "$W/home/e2e-hostcare/before/packages" || true
[ -s "$W/home/e2e-hostcare/before/packages" ] || echo "base-files 1" > "$W/home/e2e-hostcare/before/packages"
: > "$LOG"
bash "$H" local freeze >/dev/null 2>&1
log="$(cat "$LOG")"
expect_not_in "local freeze: no marker" "$log" "e2e-hostcare-dirty"
: > "$LOG"; export GITHUB_OUTPUT="$W/out4"; : > "$GITHUB_OUTPUT"
out="$(bash "$H" local putback 2>&1)"; rc=$?
log="$(cat "$LOG")"
expect_rc "local putback: exit 0" "$rc" 0
expect_in "local putback: steps 1–4 done" "$out" "putback-ok"
expect_not_in "local putback: no marker" "$log" "e2e-hostcare-dirty"
expect_not_in "local putback: no reset" "$log" "RESET"
expect_in "local putback: compare local before final" "$log" "PRIOR compare local before final"
expect_in "local putback: the fixture removed (as root)" "$log" "fixture-repo.sh remove"
expect_in "local putback: the pin removed" "$log" "SUDO rm -f /etc/apt/preferences.d/90-e2e-hostcare"
: > "$LOG"
out="$(FAKE_DIFF=local bash "$H" local putback 2>&1)"; rc=$?
expect_rc "local putback (differs): exit 1" "$rc" 1
expect_not_in "local putback (differs): no marker" "$(cat "$LOG")" "e2e-hostcare-dirty"
expect_not_in "local putback (differs): no golden" "$(cat "$GITHUB_OUTPUT")" "golden"

# 7. exec: only vm1, vm2 or local.
bash "$H" exec vm3 true >/dev/null 2>&1; rc=$?
expect_rc "exec vm3 → exit 2" "$rc" 2
bash "$H" vm nope >/dev/null 2>&1; rc=$?
expect_rc "an unknown phase → exit 2" "$rc" 2
expect_not_in "the SS line is ci.yml's, never this script's (no pre-check on the VM job)" "$(cat "$H")" "sudo ss -ltnpH"

echo "test_hostcare_vm: $pass passed, $failn failed"
[ "$failn" = 0 ]
