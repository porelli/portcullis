#!/usr/bin/env bash
# e2e-ha-vm, host care (plan 05 Task 7; tests/e2e/e2e_ha_vm.py's
# ha_vm_hostcare_* scenarios): the node side, as root on one test VM, the
# script on stdin (never installed, nothing left behind):
#
#   sudo bash -s -- <command> [args] < tests/e2e/ha/hostcare-node.sh
#
#   facts              one JSON line: nodeagent's id and `hostcare state`,
#                      which host-care paths and markers exist, the
#                      binary's sha256, config.json's holds_core, the
#                      running-ops file's ops and written_at, the
#                      maintenance file, the hostcare unit, the boot id
#   unit               one JSON line: nodeagent's hostcare unit
#                      (portcullis-nodeagent-hostcare.service): its
#                      ActiveState / SubState and whether it runs
#                      `hostcare run`
#   unit-log <epoch>   that unit's journal since <epoch> (systemd's lines
#                      included), at most 200 lines
#   probe              systemd-run with nodeagent's flags (R17: --wait
#                      --pipe --collect --quiet, a fixed unit name) on a
#                      unit of its own (e2e-hc-probe), not nodeagent's own
#                      call: exit 6 and 1 come back as 6 and 1, stdin
#                      reaches the unit, its stdout and stderr come back,
#                      NoNewPrivs is 0 and /home is visible in it (only
#                      those two of the sandbox), no unit is left after
#                      exit 1 (--collect), and systemd-run's refusal of a
#                      name already loaded holds "already exists" or
#                      "already loaded" (the texts nodeagent maps to busy;
#                      the wording printed)
#   hold-unit | release-unit   the hostcare unit's name taken by a sleep of
#                      the harness's own (/bin/sleep 1171), so nodeagent
#                      finds it busy; release stops only that sleep
#   reboot-required <epoch> | reboot-required-off
#                      /run/reboot-required with that mtime (hostcare's
#                      reboot_required_file reason, its `since` = the
#                      mtime), and the harness's flag under /run/e2e-hostcare
#                      (putback removes the file only with the flag); off
#                      removes both (only with the flag)
#   age <epoch>        hostcare's announcement (state.json announced_at,
#                      made by a run under mode C) dated <epoch>, under
#                      nodeagent's host-care lock with the unit inactive
#                      (no run can save over it); refused without one
#
# Removals live here, never in an ssh command line. Fail closed: anything
# unexpected exits non-zero with the reason on stderr.
{
exec </dev/null
set -euo pipefail
export LC_ALL=C
NA=/usr/local/lib/portcullis/nodeagent
HC=/usr/local/lib/portcullis/hostcare
HCDIR=/var/lib/portcullis/nodeagent/hostcare
STATE=/var/lib/portcullis-hostcare
CONFIG=/etc/portcullis-hostcare/config.json
UNIT=portcullis-nodeagent-hostcare.service
LOCK=/run/portcullis-nodeagent-hostcare.lock
FLAGS=/run/e2e-hostcare
HELD_ARGV="argv[]=/bin/sleep 1171 "
fail() { echo "hostcare-node: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail "run as root (sudo bash -s)"
epoch_ok() { [[ "${1:-}" =~ ^[0-9]{9,11}$ ]] || fail "not an epoch: ${1:-}"; }
there() { if [ -e "$1" ] || [ -L "$1" ]; then echo true; else echo false; fi; }
# json_of <file> <jq filter> — the filter's compact JSON, null when the file
# is missing or doesn't parse (fail closed: the caller asserts on it).
json_of() { local v; v="$(jq -c "$2" "$1" 2>/dev/null)" || v=null; [ -n "$v" ] || v=null; printf '%s' "$v"; }
unit_prop() { systemctl show -p "$1" --value "$UNIT" 2>/dev/null || true; }

unit_json() {
  local a s x run=false
  a="$(unit_prop ActiveState)"; s="$(unit_prop SubState)"; x="$(unit_prop ExecStart)"
  case "$x" in *"argv[]=$HC run "*) run=true ;; esac
  jq -cn --arg a "${a:-unknown}" --arg s "${s:-unknown}" --argjson run "$run" \
    --argjson held "$(case "$x" in *"$HELD_ARGV"*) echo true ;; *) echo false ;; esac)" \
    '{active: $a, sub: $s, run: $run, held: $held}'
}

facts() {
  local st id sha=null
  st="$("$NA" hostcare state 2>/dev/null)" || st=unreadable
  id="$(json_of /var/lib/portcullis/nodeagent/state.json .id)"
  if [ -f "$HC" ] && [ ! -L "$HC" ]; then sha="\"$(sha256sum < "$HC" | cut -d' ' -f1)\""; fi
  jq -cn --arg state "$st" --argjson id "$id" --argjson sha "$sha" \
    --argjson core "$(json_of "$CONFIG" .holds_core)" \
    --argjson ops "$(json_of "$HCDIR/running-ops.json" .ops)" \
    --argjson ops_at "$(json_of "$HCDIR/running-ops.json" .written_at)" \
    --argjson maint "$(json_of "$HCDIR/maintenance.json" .)" \
    --argjson unit "$(unit_json)" \
    --arg boot "$(cat /proc/sys/kernel/random/boot_id)" \
    --argjson binary "$(there "$HC")" --argjson dir "$(there "$HCDIR")" \
    --argjson config "$(there /etc/portcullis-hostcare)" --argjson statedir "$(there "$STATE")" \
    --argjson prior "$(there "$STATE/prior.json")" \
    --argjson disabling "$(there /var/lib/portcullis/nodeagent/hostcare-disabling)" \
    --argjson off_pending "$(there /var/lib/portcullis/nodeagent/hostcare-off-pending)" \
    '{node: $id, state: $state, sha256: $sha, holds_core: $core, ops: $ops, ops_at: $ops_at, maintenance: $maint,
      unit: $unit, boot_id: $boot,
      paths: {binary: $binary, dir: $dir, config: $config, statedir: $statedir, prior: $prior},
      markers: {disabling: $disabling, off_pending: $off_pending}}'
}

unit_log() {
  epoch_ok "${1:-}"
  journalctl -u "$UNIT" --since "@$1" --no-pager -o short-iso 2>/dev/null | tail -n 200 || true
}

probe() {
  local u=e2e-hc-probe rc out
  sdr() { systemd-run --wait --pipe --collect --quiet --unit="$u" -- "$@"; }
  [ "$(systemctl show -p LoadState --value "$u.service" 2>/dev/null)" != loaded ] || fail "probe: $u.service is already loaded"
  rc=0; sdr /bin/sh -c 'exit 6' >/dev/null 2>&1 || rc=$?
  [ "$rc" = 6 ] || fail "probe: a unit's exit 6 came back as $rc"
  rc=0; sdr /bin/sh -c 'exit 1' >/dev/null 2>&1 || rc=$?
  [ "$rc" = 1 ] || fail "probe: a unit's exit 1 came back as $rc"
  [ "$(systemctl show -p LoadState --value "$u.service" 2>/dev/null)" != loaded ] || fail "probe: --collect left $u.service after exit 1"
  out="$(printf 'e2e-stdin-%s\n' "$$" | sdr /bin/cat)" || fail "probe: cat in a unit failed"
  [ "$out" = "e2e-stdin-$$" ] || fail "probe: stdin didn't come back through --pipe (got: ${out:0:80})"
  out="$(sdr /bin/sh -c 'echo e2e-stderr >&2' 2>&1 >/dev/null)" || fail "probe: stderr in a unit failed"
  [ "$out" = e2e-stderr ] || fail "probe: stderr didn't come back (got: ${out:0:80})"
  out="$(sdr /bin/sh -c 'grep "^NoNewPrivs:" /proc/self/status; ls -d /home' 2>&1)" || fail "probe: the sandbox check failed: ${out:0:200}"
  [[ "$out" =~ NoNewPrivs:[[:space:]]+0 ]] && [[ "$out" == *"/home"* ]] || fail "probe: the unit is sandboxed: ${out:0:200}"
  # The name already loaded: systemd-run's own refusal (nodeagent maps
  # "already exists" / "already loaded" to busy, 6).
  systemd-run --collect --quiet --unit="$u" -- /bin/sleep 120 || fail "probe: the background unit didn't start"
  rc=0; out="$(sdr /bin/true 2>&1)" || rc=$?
  systemctl stop "$u.service" >/dev/null 2>&1 || true
  [ "$rc" != 0 ] || fail "probe: a second unit of a loaded name ran"
  [[ "$out" == *"already exists"* || "$out" == *"already loaded"* ]] \
    || fail "probe: systemd-run's refusal of a loaded name has neither text nodeagent maps to busy: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"
  echo "probe ok: exit 6 → 6, exit 1 → 1, stdin / stdout / stderr through --pipe, NoNewPrivs 0 and /home visible, no unit left after exit 1, a loaded name refused with a text nodeagent maps to busy"
  echo "probe: systemd-run on a loaded name (exit $rc): $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"
}

hold_unit() {
  local a
  a="$(unit_prop ActiveState)"
  case "$a" in inactive|failed|"") ;; *) fail "hold-unit: $UNIT is $a" ;; esac
  [ "$a" != failed ] || systemctl reset-failed "$UNIT"
  systemd-run --collect --quiet --unit="${UNIT%.service}" -- /bin/sleep 1171 || fail "hold-unit: systemd-run failed"
  [ "$(unit_json | jq -r .held)" = true ] || fail "hold-unit: the unit isn't the harness's sleep"
  echo "held: $UNIT is the harness's sleep"
}

release_unit() {
  case "$(unit_prop ExecStart)" in
    *"$HELD_ARGV"*) systemctl stop "$UNIT"; echo "released: $UNIT" ;;
    *) echo "release-unit: $UNIT isn't the harness's sleep: left alone" ;;
  esac
}

reboot_required() {
  epoch_ok "${1:-}"
  mkdir -p "$FLAGS"
  : > "$FLAGS/reboot-required"
  [ ! -L /run/reboot-required ] || fail "/run/reboot-required is a symlink"
  touch /run/reboot-required
  touch -d "@$1" /run/reboot-required
  echo "reboot-required: /run/reboot-required dated $(date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ)"
}

reboot_required_off() {
  if [ -e "$FLAGS/reboot-required" ]; then
    rm -f /run/reboot-required "$FLAGS/reboot-required"
    echo "reboot-required: removed"
  else
    echo "reboot-required: not the harness's: left alone"
  fi
}

age() {
  local t f="$STATE/state.json" tmp="$STATE/state.json.e2e-age" a i was
  epoch_ok "${1:-}"
  t="$(date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ)"
  [ -f "$LOCK" ] && [ ! -L "$LOCK" ] || fail "age: no host-care lock file $LOCK (host care isn't running here)"
  [ -f "$f" ] && [ ! -L "$f" ] || fail "age: no $f"
  exec 9<"$LOCK"
  for i in $(seq 1 30); do flock -n 9 && break; [ "$i" = 30 ] && fail "age: nodeagent's host-care lock stayed held for 60 s"; sleep 2; done
  a="$(unit_prop ActiveState)"
  case "$a" in inactive|failed|"") ;; *) fail "age: the hostcare unit is $a" ;; esac
  jq -e '.announced_at != null and .announced_mode == "C"' "$f" >/dev/null \
    || fail "age: no announcement under mode C in state.json ($(json_of "$f" '{announced_at, announced_mode}'))"
  was="$(json_of "$f" .announced_at)"
  jq -c --arg t "$t" '.announced_at = $t' "$f" > "$tmp"
  chown --reference="$f" "$tmp"; chmod --reference="$f" "$tmp"
  mv -f -- "$tmp" "$f"
  exec 9<&-
  echo "age: the announcement dated $t (was $was)"
}

case "${1:-}" in
  facts) facts ;;
  unit) unit_json ;;
  unit-log) unit_log "${2:-}" ;;
  probe) probe ;;
  hold-unit) hold_unit ;;
  release-unit) release_unit ;;
  reboot-required) reboot_required "${2:-}" ;;
  reboot-required-off) reboot_required_off ;;
  age) age "${2:-}" ;;
  *) fail "usage: facts | unit | unit-log <epoch> | probe | hold-unit | release-unit | reboot-required <epoch> | reboot-required-off | age <epoch>" ;;
esac
exit 0
}
