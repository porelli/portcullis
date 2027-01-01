#!/usr/bin/env bash
# test_ha_vm_keep.sh — a dry run of e2e-ha-vm's keep=true logic
# (.github/ci/e2e-ha-vm-setup.sh keep-check / keep-up / keep-save /
# keep-invalidate; ci.yml input `keep`) against a fake `ssh` on PATH: no VM
# is reached. The fake answers vm1's kept stamp, `ha status --json` and the
# kept file list from files in its directory, records every remote command,
# and swallows stdin — except the host-care commands, which run for real
# under a temp root per VM (the put-back, the dirty marker,
# hostcare-prior-check.sh). Run by CI unit-tests (GitHub's runner, Linux);
# needs git, jq.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
S=.github/ci/e2e-ha-vm-setup.sh
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "ok: $1"; }
bad() { failn=$((failn + 1)); echo "FAIL: $1"; }
expect_eq() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1"; printf '  got:  %s\n  want: %s\n' "$2" "$3"; fi; }
expect_in() { if grep -qF -- "$3" <<<"$2"; then ok "$1"; else bad "$1"; printf '  %s not in:\n%s\n' "$3" "$2"; fi; }
expect_not_in() { if grep -qF -- "$3" <<<"$2"; then bad "$1"; printf '  %s in:\n%s\n' "$3" "$2"; else ok "$1"; fi; }

mkdir -p "$W/bin" "$W/vm1" "$W/d"
chmod 700 "$W/d"
cat > "$W/d/inventory.json" <<'EOF'
{"user": "ubuntu", "domain": "ha.example.test", "lan_cidr": "10.0.0.0/16",
 "vms": [{"vm": "vm1", "node": "node-1", "role": "first", "site": "main", "public": "192.0.2.1", "private": "10.0.0.1"},
         {"vm": "vm2", "node": "vm2", "role": "server", "site": "main", "public": "192.0.2.2", "private": "10.0.0.2"},
         {"vm": "vm3", "node": "vm3", "role": "server", "site": "main", "public": "192.0.2.3", "private": "10.0.0.3"},
         {"vm": "vm4", "node": "vm4", "role": "agent", "site": "edge", "public": "192.0.2.4", "private": "10.1.0.4"}]}
EOF
: > "$W/d/ssh_config"
# The fake ssh: `ssh -F <config> [-o …] <host> <command…>`.
cat > "$W/bin/ssh" <<'EOF'
#!/usr/bin/env bash
F="${FAKE_VM:?}"
while [ $# -gt 0 ]; do case "$1" in -F|-o|-O) shift 2 ;; *) break ;; esac; done
h="$1"; shift; cmd="$*"
printf '%s: %s\n' "$h" "$cmd" >> "$F/log"
case "$cmd" in
  *"cat ~/e2e-ha/keep.json"*) cat "$F/keep.json" 2>/dev/null; exit 0 ;;
  *"cat > ~/e2e-ha/keep.json"*) cat > "$F/keep.json"; exit 0 ;;
  *"rm -f ~/e2e-ha/keep.json"*) rm -f "$F/keep.json"; exit 0 ;;
  *"cat ~/e2e-ha/files.txt"*) cat "$F/files.txt" 2>/dev/null; exit 0 ;;
  *"cat > ~/e2e-ha/files.txt"*) cat > "$F/files.txt"; exit 0 ;;
  *"ha status --json"*) cat "$F/status.json" 2>/dev/null; exit 0 ;;
  *"get deployments,statefulsets -o json"*) cat "$F/workloads.json" 2>/dev/null; exit 0 ;;
  *"ha status"*) echo "High availability: on"; exit 0 ;;
  *"_kube_local_import"*) cat >/dev/null; exit 0 ;;
  *"while IFS= read -r f; do rm -f"*) sed 's/^/gone: /' >> "$F/log"; exit 0 ;;
  # Host care (the marker, the put-back, the snapshots): the remote script
  # really runs, its paths under the host's own fake root $F/../roots/<h>.
  *e2e-hostcare-dirty*|*portcullis-hostcare*|*"portcullis/hostcare"*|*"sudo sh -s"*|"bash -s -- "*)
    R="${F%/*}/roots/$h"; mkdir -p "$R/etc/systemd/system" "$R/var/lib" "$R/usr/local/lib" "$R/home"
    export FAKE_ROOT="$R" FAKE_HOST="$h" HOME="$R/home"
    paths=(-e "s#/var/lib/#$R/var/lib/#g" -e "s#/etc/#$R/etc/#g" -e "s#/usr/local/lib/#$R/usr/local/lib/#g")
    case "$cmd" in
      # The snapshot body takes its root from its R= line alone.
      "bash -s -- "*) sed "s#^R=''\$#R='$R'#" | bash -c "$cmd" ;;
      *"sh -s"*) sed "${paths[@]}" | bash -c "$(sed "${paths[@]}" <<<"$cmd")" ;;
      *) bash -c "$(sed "${paths[@]}" <<<"$cmd")" </dev/null ;;
    esac
    exit ;;
  *boot_id*) echo "boot-$RANDOM$RANDOM"; exit 0 ;;
  *) [ -t 0 ] || cat >/dev/null; exit 0 ;;
esac
EOF
chmod 755 "$W/bin/ssh"
# The VM's tools as the host-care scripts see them: no real sudo, systemd,
# dpkg or passwd database, and reboots without the waiting.
printf '#!/bin/sh\nexec "$@"\n' > "$W/bin/sudo"
printf '#!/bin/sh\nexit 0\n' > "$W/bin/sleep"
printf '#!/bin/sh\n[ ! -e "$FAKE_ROOT/no-passwd" ] || exit 2\necho "u:x:1:1::$FAKE_ROOT/home:/bin/sh"\n' > "$W/bin/getent"
printf '#!/bin/sh\ncat "$FAKE_ROOT/packages"\n' > "$W/bin/dpkg-query"
cat > "$W/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s: systemctl %s\n' "$FAKE_HOST" "$*" >> "$FAKE_VM/log"
if [ -e "$FAKE_ROOT/no-bus" ] && [ "$1" = is-enabled ]; then
  echo "Failed to connect to bus: No such file or directory" >&2; exit 1
fi
case "$1" in
  list-unit-files) find "$FAKE_ROOT/etc/systemd/system" -maxdepth 1 -name 'portcullis-host*' -printf '%f enabled\n' ;;
  is-enabled) cat "$FAKE_ROOT/enabled-$2" 2>/dev/null || { echo "Failed to get unit file state for $2: No such file or directory" >&2; exit 1; } ;;
  is-active) echo inactive; exit 3 ;;
  # R58: the ActiveState the put-back waits on: $FAKE_ROOT/active-<unit>, else inactive.
  show) cat "$FAKE_ROOT/active-${*: -1}" 2>/dev/null || echo inactive ;;
  start|stop) for u in "${@:2}"; do case "$1" in start) echo active ;; stop) echo inactive ;; esac > "$FAKE_ROOT/active-$u"; done ;;
esac
EOF
chmod 755 "$W/bin/sudo" "$W/bin/sleep" "$W/bin/getent" "$W/bin/dpkg-query" "$W/bin/systemctl"
export PATH="$W/bin:$PATH" FAKE_VM="$W/vm1" E2E_HA_VM_DIR="$W/d" HUB_SRC="$W/no-hub" RUNNER_TEMP="$W"
unset GITHUB_STEP_SUMMARY HUB_LOCAL KEYCLOAK_LOCAL
healthy='{"ha": true, "enable": {"done": [{"step": "status"}]},
  "hub": {"checklist": [{"id": "nodes", "ok": true}], "quorum": {"etcd": {"voters": 3, "healthy": 3}, "vault": {"voters": 3, "healthy": 3}},
          "nodes": [{"name": "node-1", "ready": true}, {"name": "vm2", "ready": true}, {"name": "vm3", "ready": true}, {"name": "vm4", "ready": true}]}}'
# Every core workload at its replicas (Task 36 ruling R36-13: the settle's
# check, which ha status alone missed: VM run 47031701817 kept an install
# whose session store had no master).
allready='{"items": [{"kind": "StatefulSet", "metadata": {"name": "sessions"}, "spec": {"replicas": 2}, "status": {"readyReplicas": 2}},
  {"kind": "Deployment", "metadata": {"name": "hub"}, "spec": {"replicas": 1}, "status": {"readyReplicas": 1}}]}'
printf '%s\n' "$allready" > "$W/vm1/workloads.json"
settled() { jq -nc --arg c "$(git rev-parse HEAD)" '{commit: $c}' > "$W/d/settled.json"; }
check() { # check — keep-check's mode (its GITHUB_OUTPUT line) and its summary line
  : > "$W/out"; : > "$W/vm1/log"
  GITHUB_OUTPUT="$W/out" bash "$S" keep-check > "$W/said" 2>&1
  echo "$(cat "$W/out")|$(cat "$W/said")"
}
mine="$(bash "$S" keep-stamp)"
expect_eq "keep-stamp is a v1 stamp of HEAD" "$(jq -r '"\(.v) \(.commit)"' <<<"$mine")" "1 $(git rev-parse HEAD)"

# keep=false: full, and no VM is asked anything.
out="$(E2E_HA_VM_KEEP='' check)"
expect_eq "keep=false: mode full" "${out%%|*}" "mode=full"
expect_eq "keep=false: no remote command" "$(cat "$W/vm1/log")" ""

export E2E_HA_VM_KEEP=true
# keep-save refuses a run that selected a host-care scenario (no list = all):
# the keep cases below run a list without one (the refusal: further down).
export E2E_SCENARIOS=ha_vm_partition
rm -f "$W/vm1/keep.json"
out="$(check)"
expect_eq "keep=true, nothing kept: full" "${out%%|*}" "mode=full"
expect_in "keep=true, nothing kept: says why" "$out" "no kept install on vm1"

printf '%s\n' "$mine" > "$W/vm1/keep.json"; printf '%s\n' "$healthy" > "$W/vm1/status.json"
out="$(check)"
expect_eq "the same stamp, healthy: reuse" "${out%%|*}" "mode=reuse"
expect_not_in "reuse: nothing is written or deleted on vm1" "$(cat "$W/vm1/log")" "rm -f"

jq -c '.code = "0000000000000000" | .commit = "abcdef0123456789"' <<<"$mine" > "$W/vm1/keep.json"
out="$(check)"
expect_eq "the code changed: up" "${out%%|*}" "mode=up"
expect_in "up: names what changed" "$out" "the code changed since abcdef012345 (core)"
jq -c '.hub = "another"' <<<"$mine" > "$W/vm1/keep.json"
expect_eq "the Hub changed: up" "$(check | cut -d'|' -f1)" "mode=up"
jq -c '.keycloak = "another"' <<<"$mine" > "$W/vm1/keep.json"
expect_eq "Keycloak changed: up" "$(check | cut -d'|' -f1)" "mode=up"

jq -c '.infra = "0000000000000000" | .code = "1"' <<<"$mine" > "$W/vm1/keep.json"
out="$(check)"
expect_eq "the harness / base changed: full (even with the code changed)" "${out%%|*}" "mode=full"
expect_in "full: names the harness" "$out" "the harness or the cluster base changed"
jq -c '.k3s = "v1.0.0+k3s1"' <<<"$mine" > "$W/vm1/keep.json"
expect_eq "the k3s pin changed: full" "$(check | cut -d'|' -f1)" "mode=full"
jq -c '.v = 0' <<<"$mine" > "$W/vm1/keep.json"
expect_eq "another stamp version: full" "$(check | cut -d'|' -f1)" "mode=full"
echo 'not json' > "$W/vm1/keep.json"
expect_eq "an unreadable stamp: full" "$(check | cut -d'|' -f1)" "mode=full"

printf '%s\n' "$mine" > "$W/vm1/keep.json"
for broken in '.ha = false' '.enable.done = [{"step": "frontdoor"}]' '.hub.checklist[0].ok = false' \
              '.hub.quorum.vault.healthy = 2' '.hub.nodes[3].ready = false' '.hub.nodes |= .[0:3]'; do
  jq -c "$broken" <<<"$healthy" > "$W/vm1/status.json"
  out="$(check)"
  expect_eq "the same stamp but unhealthy ($broken): full" "${out%%|*}" "mode=full"
done
: > "$W/vm1/status.json"
expect_eq "the same stamp, no ha status: full" "$(check | cut -d'|' -f1)" "mode=full"

# keep-save: a healthy end writes this checkout's stamp and file list; an
# unhealthy one writes nothing and still exits 0; keep=false does nothing.
rm -f "$W/vm1/keep.json" "$W/vm1/files.txt"
printf '%s\n' "$healthy" > "$W/vm1/status.json"
settled
bash "$S" keep-save >/dev/null 2>&1; rc=$?
expect_eq "keep-save, healthy: exit 0, the stamp written" "$rc $(jq -c . "$W/vm1/keep.json" 2>/dev/null)" "0 $(jq -c . <<<"$mine")"
expect_eq "keep-save, healthy: the file list written" "$(wc -l < "$W/vm1/files.txt" | tr -d ' ')" "$(git ls-files | wc -l | tr -d ' ')"
rm -f "$W/vm1/keep.json"
jq -c '.ha = false' <<<"$healthy" > "$W/vm1/status.json"
out="$(bash "$S" keep-save 2>&1)"; rc=$?
expect_eq "keep-save, unhealthy: exit 0, nothing kept" "$rc $([ -e "$W/vm1/keep.json" ] && echo kept || echo none)" "0 none"
expect_in "keep-save, unhealthy: says so" "$out" "not kept"
printf '%s\n' "$healthy" > "$W/vm1/status.json"
E2E_HA_VM_KEEP='' bash "$S" keep-save >/dev/null 2>&1
expect_eq "keep-save with keep=false: nothing written" "$([ -e "$W/vm1/keep.json" ] && echo kept || echo none)" "none"

# R36-13: the stamp only when the drills' final settle passed (their
# settled.json for this commit), and only while every workload is ready.
rm -f "$W/vm1/keep.json" "$W/d/settled.json"
out="$(bash "$S" keep-save 2>&1)"
expect_eq "keep-save, no settled.json (the final settle failed): nothing kept" "$([ -e "$W/vm1/keep.json" ] && echo kept || echo none)" "none"
expect_in "keep-save, no settled.json: says why" "$out" "final settle didn't pass"
jq -nc '{commit: "0000000000000000000000000000000000000000"}' > "$W/d/settled.json"
bash "$S" keep-save >/dev/null 2>&1
expect_eq "keep-save, settled.json of another commit: nothing kept" "$([ -e "$W/vm1/keep.json" ] && echo kept || echo none)" "none"
settled
jq -c '.items[0].status.readyReplicas = 1' <<<"$allready" > "$W/vm1/workloads.json"
bash "$S" keep-save >/dev/null 2>&1
expect_eq "keep-save, a workload at 1/2 though ha status is clean: nothing kept" "$([ -e "$W/vm1/keep.json" ] && echo kept || echo none)" "none"
printf '%s\n' "$mine" > "$W/vm1/keep.json"
expect_eq "keep-check, a kept stamp but a workload at 1/2: full (re-verified before reuse)" "$(check | cut -d'|' -f1)" "mode=full"
printf '%s\n' "$allready" > "$W/vm1/workloads.json"
expect_eq "keep-check, the kept stamp and every workload ready: reuse" "$(check | cut -d'|' -f1)" "mode=reuse"
rm -f "$W/vm1/keep.json"

# Plan 05 Task 7: never kept after a run that selected or ran a host-care
# scenario (nodeadm's host-care settings and window log outlive the put-back).
for sel in "" "ha_vm_partition,ha_vm_hostcare_node_off" "ha_vm_partition ha_vm_hostcare_enable" ",,"; do
  rm -f "$W/vm1/keep.json"
  out="$(E2E_SCENARIOS="$sel" bash "$S" keep-save 2>&1)"; rc=$?
  expect_eq "keep-save, scenarios '$sel' (host care selected): exit 0, nothing kept" "$rc $([ -e "$W/vm1/keep.json" ] && echo kept || echo none)" "0 none"
  expect_in "keep-save, scenarios '$sel': says why" "$out" "a host-care scenario was selected"
done
: > "$W/d/hostcare-ran"
bash "$S" keep-save >/dev/null 2>&1
expect_eq "keep-save after a host-care run (hostcare-ran), scenarios without one: nothing kept" "$([ -e "$W/vm1/keep.json" ] && echo kept || echo none)" "none"
rm -f "$W/d/hostcare-ran"
E2E_SCENARIOS="ha_vm_partition,ha_vm_power_off" bash "$S" keep-save >/dev/null 2>&1
expect_eq "keep-save, a list without host care: kept" "$([ -e "$W/vm1/keep.json" ] && echo kept || echo none)" "kept"
rm -f "$W/vm1/keep.json"

# hostcare-begin / hostcare-end against a fake e2e-hostcare-vm.sh that logs
# its calls (E2E_HA_VM_HC) and fails a phase named in $W/hc-fail.
cat > "$W/hc-vm.sh" <<'EOF'
echo "HC $*" >> "$HC_LOG"
[ ! -e "$HC_FAIL_DIR/hc-fail-$2" ] || exit 1
EOF
export E2E_HA_VM_HC="$W/hc-vm.sh" HC_LOG="$W/hc.log" HC_FAIL_DIR="$W"
hc() { : > "$HC_LOG"; : > "$W/vm1/log"; out="$(bash "$S" "$@" 2>&1)"; rc=$?; hclog="$(cat "$HC_LOG")"; }
printf '%s\n' "$mine" > "$W/vm1/keep.json"
hc hostcare-begin
expect_eq "hostcare-begin: exit 0" "$rc" "0"
expect_eq "hostcare-begin: snapshot then freeze, on the ha target" "$hclog" "$(printf 'HC ha snapshot\nHC ha freeze')"
expect_eq "hostcare-begin: the kept stamp invalidated" "$([ -e "$W/vm1/keep.json" ] && echo kept || echo none)" "none"
expect_eq "hostcare-begin: the run marked, the put-back cue written" "$([ -e "$W/d/hostcare-ran" ] && echo ran) $([ -e "$W/d/hostcare-begun" ] && echo begun)" "ran begun"
hc hostcare-end
expect_eq "hostcare-end: exit 0, one putback" "$rc $hclog" "0 HC ha putback"
expect_eq "hostcare-end: the cue gone" "$([ -e "$W/d/hostcare-begun" ] && echo begun || echo none)" "none"
hc hostcare-end
expect_eq "hostcare-end without a freeze: exit 0, nothing run" "$rc [$hclog]" "0 []"
expect_in "hostcare-end without a freeze: says so" "$out" "nothing to put back"
rm -f "$W/d/hostcare-ran"
: > "$W/hc-fail-snapshot"
hc hostcare-begin
expect_eq "hostcare-begin, the snapshot failed: exit 1, no freeze" "$rc $hclog" "1 HC ha snapshot"
expect_eq "hostcare-begin, the snapshot failed: no put-back cue (nothing changed), still marked ran" \
  "$([ -e "$W/d/hostcare-begun" ] && echo begun || echo none) $([ -e "$W/d/hostcare-ran" ] && echo ran)" "none ran"
rm -f "$W/hc-fail-snapshot"
: > "$W/hc-fail-freeze"
hc hostcare-begin
expect_eq "hostcare-begin, the freeze failed: exit 1, the cue kept for the put-back" "$rc $([ -e "$W/d/hostcare-begun" ] && echo begun)" "1 begun"
rm -f "$W/hc-fail-freeze"
: > "$W/hc-fail-putback"
hc hostcare-end
expect_eq "hostcare-end, the putback failed: exit 1, the cue gone (never a second putback)" "$rc $([ -e "$W/d/hostcare-begun" ] && echo begun || echo none)" "1 none"
expect_in "hostcare-end, the putback failed: says the VMs stay marked" "$out" "stay marked"
rm -f "$W/hc-fail-putback" "$W/d/hostcare-ran"
unset E2E_HA_VM_HC

# keep-invalidate
printf '%s\n' "$mine" > "$W/vm1/keep.json"
bash "$S" keep-invalidate
expect_eq "keep-invalidate deletes the stamp" "$([ -e "$W/vm1/keep.json" ] && echo kept || echo none)" "none"

# keep-up (dry run): the stamp first, the kept commit's vanished files, this
# commit's files, the CLI's env, the three patches, the local images, up,
# the Hub and nodeadm rolled out, healthy.
printf '%s\n' "$mine" > "$W/vm1/keep.json"
{ git ls-files; echo "scripts/lib/gone-in-this-commit.sh"; echo "../escape"; } > "$W/vm1/files.txt"
printf '%s\n' "$healthy" > "$W/vm1/status.json"
: > "$W/vm1/log"
bash "$S" keep-up > "$W/up.out" 2>&1; rc=$?
log="$(cat "$W/vm1/log")"
expect_eq "keep-up: exit 0" "$rc" "0"
expect_eq "keep-up: the stamp deleted first" "$(head -1 <<<"$log")" "vm1: rm -f ~/e2e-ha/keep.json"
expect_in "keep-up: a file the kept commit tracked and this one doesn't is removed" "$log" "gone: scripts/lib/gone-in-this-commit.sh"
expect_not_in "keep-up: never a path outside the checkout" "$log" "gone: ../escape"
expect_in "keep-up: this commit's files over the kept tree (never rm -rf)" "$log" "vm1: tar -C ~/portcullis -xf -"
expect_not_in "keep-up: the kept tree is not wiped" "$log" "rm -rf ~/portcullis"
expect_in "keep-up: the CLI's env again" "$log" "cat > ~/e2e-ha/env"
expect_eq "keep-up: the three harness patches" "$(grep -c "python3 - '" <<<"$log")" "3"
expect_in "keep-up: nodeadm's and SNR's images by digest" "$log" "_kube_local_import portcullis-nodeadm:ci nodeadm"
expect_in "keep-up: up" "$log" "vm1: ~/e2e-ha/pc up"
expect_in "keep-up: the Hub rolled out" "$log" "rollout status deploy/hub"
expect_not_in "keep-up: no init, no join, no reset" "$log" "pc init"
expect_not_in "keep-up: no reboot" "$log" "reboot"
expect_in "keep-up: PASS" "$(cat "$W/up.out")" "up on the kept install"
expect_eq "keep-up: the new file list on vm1" "$(cat "$W/vm1/files.txt")" "$(git ls-files)"
expect_eq "keep-up: no stamp until keep-save" "$([ -e "$W/vm1/keep.json" ] && echo kept || echo none)" "none"

# access (final review minor): the inventory's addresses, domain, LAN range
# and user are masked in the job log before anything prints them.
AD="$W/access"
out="$(E2E_HA_VM_DIR="$AD" E2E_HA_VM_INVENTORY="$(cat "$W/d/inventory.json")" E2E_HA_VM_SSH_KEY=k E2E_HA_VM_KNOWN_HOSTS=h bash "$S" access 2>&1)"
expect_in "access: the VMs answer (the fake ssh)" "$out" "PASS: the four VMs answer over SSH"
for v in 192.0.2.1 10.0.0.1 10.1.0.4 ha.example.test 10.0.0.0/16 ubuntu; do
  expect_in "access: $v masked" "$out" "::add-mask::$v"
done
expect_eq "access: every mask before the first other line" \
  "$(awk '!/^::add-mask::/ {seen = 1} /^::add-mask::/ && seen {print "late: " $0}' <<<"$out")" ""

# ── Host care on the VMs ─────────────────────────────────
RT="$W/roots"
UNITS="portcullis-host.service portcullis-host.timer portcullis-host-request.path portcullis-host-boot.service"
# care <vm> <rc> — host care on: prior.json, config, units, the tree and a
# fake hostcare binary whose disable removes what the real one does and
# exits <rc>.
care() {
  local r="$RT/$1" u
  rm -rf "$RT"; mkdir -p "$r/var/lib/portcullis-hostcare" "$r/etc/portcullis-hostcare" "$r/etc/systemd/system/timers.target.wants" \
    "$r/usr/local/lib/portcullis" "$r/home/portcullis/hostcare-data/hub"
  echo '{}' > "$r/var/lib/portcullis-hostcare/prior.json"
  echo '{}' > "$r/etc/portcullis-hostcare/config.json"
  for u in $UNITS; do echo "[Unit]" > "$r/etc/systemd/system/$u"; done
  cat > "$r/usr/local/lib/portcullis/hostcare" <<BIN
#!/bin/sh
echo "$1: hostcare \$*" >> "\$FAKE_VM/log"
[ $2 = 0 ] || exit $2
rm -rf "$r/var/lib/portcullis-hostcare" "$r/home/portcullis/hostcare-data"
BIN
  chmod 755 "$r/usr/local/lib/portcullis/hostcare"
}
do_reset() { : > "$W/vm1/log"; bash "$S" reset > "$W/said" 2>&1; rc=$?; out="$(cat "$W/said")"; log="$(cat "$W/vm1/log")"; }
line_of() { grep -nF -m1 -- "$1" <<<"$log" | cut -d: -f1; }
r="$RT/vm2"

# reset_disables_hostcare_first
care vm2 0; do_reset
expect_eq "reset_disables_hostcare_first: exit 0" "$rc" "0"
a="$(line_of "vm2: hostcare disable")" b="$(line_of "vm2: sudo systemctl disable k3s.service")"
expect_eq "reset_disables_hostcare_first: before the reset's first step" "$([ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] && echo before)" "before"
for u in $UNITS; do
  expect_in "reset: $u disabled" "$log" "vm2: systemctl disable $u"
  expect_in "reset: $u's runtime enablement dropped" "$log" "vm2: systemctl disable --runtime $u"
  expect_in "reset: removing $u is logged" "$out" "vm2: host care: removed $r/etc/systemd/system/$u"
done
expect_in "reset: daemon-reload" "$log" "vm2: systemctl daemon-reload"
# R58: the timer and path stopped before hostcare disable, no service ever stopped.
a="$(line_of "vm2: systemctl stop portcullis-host.timer portcullis-host-request.path")" b="$(line_of "vm2: hostcare disable")"
expect_eq "reset_hostcare_waits_for_run: the timer and path stopped before hostcare disable" "$([ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] && echo before)" "before"
expect_eq "reset_hostcare_waits_for_run: no service stopped, no disable --now" \
  "$(grep -cE 'vm2: systemctl (stop .*portcullis-host(-boot)?\.service|disable --now)' <<<"$log" || true)" "0"
for p in "$r/etc/portcullis-hostcare/config.json" "$r/etc/portcullis-hostcare" "$r/usr/local/lib/portcullis/hostcare" "$r/usr/local/lib/portcullis"; do
  expect_in "reset: removing ${p#"$r"} is logged" "$out" "vm2: host care: removed $p"
  expect_eq "reset: ${p#"$r"} is gone" "$([ -e "$p" ] && echo there || echo gone)" "gone"
done
expect_not_in "reset: a VM without host care has nothing disabled" "$log" "vm3: hostcare"
# A run still going: the reset refuses, the timer started again, nothing disabled or removed.
care vm2 0; echo active > "$r/active-portcullis-host.service"; echo active > "$r/active-portcullis-host.timer"; do_reset
expect_eq "reset_hostcare_run_going_refuses: exit 1, named" "$rc:$(grep -c 'vm2: a host-care run is still going' <<<"$out")" "1:1"
expect_eq "reset_hostcare_run_going_refuses: the timer started again, no hostcare disable, no unit disabled, nothing removed" \
  "$(grep -c 'vm2: systemctl start portcullis-host.timer$' <<<"$log"):$(grep -c 'vm2: hostcare disable' <<<"$log" || true):$(grep -c 'vm2: systemctl disable' <<<"$log" || true):$([ -e "$r/usr/local/lib/portcullis/hostcare" ] && [ -e "$r/var/lib/portcullis-hostcare/prior.json" ] && echo kept)" \
  "1:0:0:kept"

care vm2 0; echo x > "$RT/vm2/usr/local/lib/portcullis/other"; do_reset
expect_eq "reset: /usr/local/lib/portcullis with another file is kept" "$rc $([ -e "$r/usr/local/lib/portcullis/other" ] && echo kept)" "0 kept"

care vm2 1; echo active > "$r/active-portcullis-host.timer"; do_reset
expect_eq "reset: a failed hostcare disable fails the reset" "$rc" "1"
expect_eq "reset: a failed hostcare disable starts the timer again (it was active), not the path (it wasn't)" \
  "$(grep -c 'vm2: systemctl start portcullis-host.timer$' <<<"$log"):$(grep -c 'vm2: systemctl start .*portcullis-host-request.path' <<<"$log" || true):$(cat "$r/active-portcullis-host.timer")" "1:0:active"
expect_in "reset: a failed hostcare disable names the VM" "$out" "vm2: hostcare disable failed"
expect_eq "reset: a failed disable removes nothing" "$([ -e "$r/usr/local/lib/portcullis/hostcare" ] && [ -e "$r/etc/systemd/system/portcullis-host.timer" ] && echo kept)" "kept"
expect_not_in "reset: a failed disable stops the VM's reset" "$log" "vm2: sudo systemctl disable k3s.service"

# reset_fails_on_hostcare_leftover
care vm2 0; ln -s ../portcullis-host.timer "$r/etc/systemd/system/timers.target.wants/portcullis-host.timer"; do_reset
expect_eq "reset_fails_on_hostcare_leftover: after a disable" "$rc" "1"
expect_in "reset_fails_on_hostcare_leftover: named" "$out" "vm2: host care is still there, nothing was deleted: $r/etc/systemd/system/timers.target.wants/portcullis-host.timer"
for p in etc/portcullis-hostcare var/lib/portcullis-hostcare usr/local/lib/portcullis/hostcare etc/systemd/system/portcullis-host.timer home/portcullis/hostcare-data \
         etc/apt/apt.conf.d/52portcullis-hostcare etc/needrestart/conf.d/50-portcullis-hostcare.conf; do
  rm -rf "$RT"; mkdir -p "$(dirname "$r/$p")"; echo x > "$r/$p"; do_reset
  expect_eq "reset_fails_on_hostcare_leftover: $p without prior.json" "$rc $([ -e "$r/$p" ] && echo kept)" "1 kept"
  expect_in "reset_fails_on_hostcare_leftover: $p named" "$out" "$r/$p"
  expect_not_in "reset_fails_on_hostcare_leftover: $p, no disable run" "$log" "hostcare disable"
done

rm -rf "$RT"; mkdir -p "$RT/vm2"; : > "$RT/vm2/no-passwd"; do_reset
expect_eq "reset: no home directory from getent: the leftovers can't be checked" "$rc" "1"
expect_in "reset: no home directory: says so" "$out" "vm2: can't check for host-care leftovers"

# reset / prep take an optional VM list (ruling R30): none = every inventory
# VM (the HA job), vm1 vm2 = the host-care job's, vm3 / vm4 never touched.
rm -rf "$RT"
do_reset
expect_eq "reset (no list): exit 0" "$rc" "0"
for v in vm1 vm2 vm3 vm4; do expect_in "reset (no list): $v reset" "$log" "$v: sudo systemctl disable k3s.service"; done
expect_in "reset (no list): says which" "$out" "reset and rebooted: vm1 vm2 vm3 vm4"
: > "$W/vm1/log"; bash "$S" reset vm1 vm2 > "$W/said" 2>&1; rc=$?; log="$(cat "$W/vm1/log")"
expect_eq "reset vm1 vm2: exit 0" "$rc" "0"
for v in vm1 vm2; do expect_in "reset vm1 vm2: $v reset" "$log" "$v: sudo systemctl disable k3s.service"; done
expect_not_in "reset vm1 vm2: vm3 never touched" "$log" "vm3:"
expect_not_in "reset vm1 vm2: vm4 never touched" "$log" "vm4:"
expect_in "reset vm1 vm2: says which" "$(cat "$W/said")" "reset and rebooted: vm1 vm2"
for bad in "vm9" "vm1 vm1" "../vm1"; do
  : > "$W/vm1/log"
  # shellcheck disable=SC2086  # the list's words
  out="$(bash "$S" reset $bad 2>&1)"; rc=$?
  expect_eq "reset $bad: refused (exit 2)" "$rc" "2"
  expect_eq "reset $bad: nothing done" "$(cat "$W/vm1/log")" ""
done
: > "$W/vm1/log"; out="$(bash "$S" prep vm2 2>&1)"; rc=$?; log="$(cat "$W/vm1/log")"
expect_eq "prep vm2: exit 0" "$rc" "0"
expect_in "prep vm2: vm2 prepared" "$log" "vm2: sudo E2E_TOOLS="
for v in vm1 vm3 vm4; do expect_not_in "prep vm2: $v never touched" "$log" "$v:"; done
: > "$W/vm1/log"; bash "$S" prep >/dev/null 2>&1; log="$(cat "$W/vm1/log")"
for v in vm1 vm2 vm3 vm4; do expect_in "prep (no list): $v prepared" "$log" "$v: sudo E2E_TOOLS="; done
out="$(bash "$S" prep vm5 2>&1)"; rc=$?
expect_eq "prep vm5: refused (exit 2)" "$rc" "2"

# access_refuses_hostcare_dirty
acc() {
  out="$(E2E_HA_VM_BASE="$1" E2E_HA_VM_DIR="$AD" E2E_HA_VM_INVENTORY="$(cat "$W/d/inventory.json")" E2E_HA_VM_SSH_KEY=k E2E_HA_VM_KNOWN_HOSTS=h bash "$S" access 2>&1)"; rc=$?
}
why="vm3 was changed by a host-care run that couldn't put it back: run e2e-ha-vm with vm_base=golden or reset it by hand"
rm -rf "$RT"; mkdir -p "$RT/vm3/var/lib"; : > "$RT/vm3/var/lib/e2e-hostcare-dirty"
for base in fresh refresh ''; do
  acc "$base"
  expect_eq "access_refuses_hostcare_dirty (vm_base=$base): exit 1" "$rc" "1"
  expect_in "access_refuses_hostcare_dirty (vm_base=$base): the text" "$out" "$why"
  expect_not_in "access_refuses_hostcare_dirty (vm_base=$base): no PASS" "$out" "PASS:"
done
acc golden
expect_eq "access, vm_base=golden: exit 0" "$rc" "0"
expect_in "access, vm_base=golden: warns" "$out" "::warning::vm3 was changed by a host-care run"
do_reset
expect_eq "reset after a golden run that restored nothing: a marked VM refused" "$rc" "1"
expect_in "reset: the marked VM's text" "$out" "$why"
expect_not_in "reset: nothing done on the marked VM" "$log" "vm3: sudo systemctl"
expect_eq "reset: the marker stays" "$([ -e "$RT/vm3/var/lib/e2e-hostcare-dirty" ] && echo kept)" "kept"

# ── hostcare-prior-check.sh ──────────────────────────────
# `local` runs a copy of the script whose root is a temp directory (the
# copy's `R=''` line only; the script itself takes no such setting); a VM
# target goes through the setup script's ssh and the fake above.
PC=.github/ci/hostcare-prior-check.sh
L="$W/local"; mkdir -p "$L/root" "$L/home"
sed "s#^R=''\$#R='$L/root'#" "$PC" > "$L/pc.sh"
export FAKE_ROOT="$L/root" FAKE_HOST=local
mkdir -p "$L/root/etc/apt/apt.conf.d" "$L/root/etc/systemd/system"
echo 'a "1";' > "$L/root/etc/apt/apt.conf.d/10a"
echo 'bash 5.2' > "$L/root/packages"
echo enabled > "$L/root/enabled-apt-daily.timer"
pc() { out="$(HOME="$L/home" bash "$L/pc.sh" "$@" 2>&1)"; rc=$?; }
pc snapshot local a; expect_eq "snapshot local: exit 0" "$rc" "0"
expect_eq "snapshot: one file per kind" "$(cd "$L/home/e2e-hostcare/a" && echo *)" "files kernel packages units"
expect_in "snapshot: a file's mode, owner and sha256" "$(cat "$L/home/e2e-hostcare/a/files")" \
  "/etc/apt/apt.conf.d/10a|regular file|$(stat -c '%a|%u:%g' "$L/root/etc/apt/apt.conf.d/10a")|$(sha256sum < "$L/root/etc/apt/apt.conf.d/10a" | cut -d' ' -f1)"
expect_in "snapshot: the unit words" "$(cat "$L/home/e2e-hostcare/a/units")" "apt-daily.timer enabled inactive"
expect_in "snapshot: a fixed host-care unit, absent" "$(cat "$L/home/e2e-hostcare/a/units")" "portcullis-host.timer not-found inactive"
pc snapshot local b; pc compare local a b
expect_eq "compare identical: exit 0" "$rc" "0"
chmod 600 "$L/root/etc/apt/apt.conf.d/10a"; pc snapshot local b; pc compare local a b
expect_eq "compare, a mode changed: exit 1" "$rc" "1"
chmod 644 "$L/root/etc/apt/apt.conf.d/10a"; pc snapshot local a
echo 'a "2";' > "$L/root/etc/apt/apt.conf.d/10a"; mkdir -p "$L/root/etc/portcullis-hostcare"; pc snapshot local b; pc compare local a b
expect_eq "compare, content changed: exit 1" "$rc" "1"
expect_in "compare: the diff names the file" "$out" "+/etc/portcullis-hostcare|directory|"
echo 'a "1";' > "$L/root/etc/apt/apt.conf.d/10a"; rmdir "$L/root/etc/portcullis-hostcare"
printf 'bash 5.2\npc-hc-e2e 1\n' > "$L/root/packages"; echo disabled > "$L/root/enabled-apt-daily.timer"; pc snapshot local b; pc compare local a b
expect_eq "compare, a package and a unit word changed: exit 1" "$rc" "1"
expect_in "compare: the package" "$out" "+pc-hc-e2e 1"
expect_in "compare: the unit" "$out" "+apt-daily.timer disabled inactive"
echo enabled > "$L/root/enabled-apt-daily.timer"; pc snapshot local b; pc compare local a b --ignore-package pc-hc-e2e
expect_eq "compare --ignore-package: exit 0" "$rc" "0"
pc compare local a nope; expect_eq "compare, a missing snapshot: exit 2" "$rc" "2"
for k in files packages; do
  pc snapshot local b; cp -R "$L/home/e2e-hostcare/b" "$L/home/e2e-hostcare/c"
  chmod 000 "$L/home/e2e-hostcare/b/$k" "$L/home/e2e-hostcare/c/$k"; pc compare local b c
  expect_eq "compare, $k unreadable in both: exit 2" "$rc" "2"
  expect_not_in "compare, $k unreadable: never identical" "$out" "are identical"
  rm -rf "$L/home/e2e-hostcare/c"
done
: > "$L/root/no-bus"; pc snapshot local bus
expect_eq "snapshot, systemctl can't reach the bus: exit 2, none taken" "$rc $([ -e "$L/home/e2e-hostcare/bus" ] && echo there || echo none)" "2 none"
rm "$L/root/no-bus"; pc snapshot local b
rm "$L/home/e2e-hostcare/b/units"; pc compare local a b; expect_eq "compare, a kind missing: exit 2" "$rc" "2"
printf '#!/bin/sh\nexit 1\n' > "$L/dpkg-query"; chmod 755 "$L/dpkg-query"
out="$(PATH="$L:$PATH" HOME="$L/home" bash "$L/pc.sh" snapshot local a 2>&1)"; rc=$?
expect_eq "snapshot that fails: exit 2, the older one gone" "$rc $([ -e "$L/home/e2e-hostcare/a" ] && echo there || echo gone)" "2 gone"
pc snapshot local ../x; expect_eq "a bad snapshot name: exit 2" "$rc" "2"

rm -rf "$RT"; mkdir -p "$RT/vm2/etc/systemd/system"; echo 'bash 5.2' > "$RT/vm2/packages"; echo x > "$RT/vm2/etc/systemd/system/x.service"
pcv() { out="$(bash "$PC" "$@" 2>&1)"; rc=$?; }
pcv snapshot vm2 a; expect_eq "snapshot vm2: exit 0 ($out)" "$rc" "0"
expect_in "snapshot vm2: on the VM's home" "$(cat "$RT/vm2/home/e2e-hostcare/a/files")" "/etc/systemd/system/x.service|regular file|"
pcv snapshot vm2 b; pcv compare vm2 a b; expect_eq "compare vm2 identical: exit 0" "$rc" "0"
echo y > "$RT/vm2/etc/systemd/system/x.service"; pcv snapshot vm2 b; pcv compare vm2 a b
expect_eq "compare vm2 different: exit 1" "$rc" "1"
pcv compare vm2 a nope; expect_eq "compare vm2, a missing snapshot: exit 2" "$rc" "2"
pcv compare vm9 a b; expect_eq "compare, a VM not in the inventory: exit 2" "$rc" "2"

echo "$pass passed, $failn failed"
[ "$failn" = 0 ]
