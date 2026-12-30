#!/usr/bin/env bash
# test_ha_vm_golden.sh — a dry run of e2e-ha-vm's golden snapshots
# (.github/ci/e2e-ha-vm-golden.sh plan / restore / prune / save; ci.yml
# input vm_base) against a fake `aws`, `ssh` and `ssh-keyscan` on PATH: no
# AWS account and no VM is reached. The fake aws keeps the EC2 state
# (instances by tag, snapshots, replace-root-volume tasks) in files and
# records every call; the fake ssh answers the harness's remote commands. Run by CI unit-tests
# (GitHub's runner); needs git, jq, openssl.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
G=.github/ci/e2e-ha-vm-golden.sh
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "ok: $1"; }
bad() { failn=$((failn + 1)); echo "FAIL: $1"; }
expect_in() { if grep -qF -- "$3" <<<"$2"; then ok "$1"; else bad "$1"; printf '  %s not in:\n%s\n' "$3" "$2" | head -40; fi; }
expect_not_in() { if grep -qF -- "$3" <<<"$2"; then bad "$1"; printf '  %s in:\n%s\n' "$3" "$2" | head -40; else ok "$1"; fi; }
expect_rc() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (exit $2, want $3)"; fi; }

mkdir -p "$W/bin" "$W/aws" "$W/vm" "$W/d"
chmod 700 "$W/d"
cat > "$W/d/inventory.json" <<'EOF'
{"user": "ubuntu", "domain": "ha.example.test", "lan_cidr": "10.0.0.0/16",
 "vms": [{"vm": "vm1", "node": "node-1", "role": "first", "site": "main", "public": "192.0.2.1", "private": "10.0.0.1"},
         {"vm": "vm2", "node": "vm2", "role": "server", "site": "main", "public": "192.0.2.2", "private": "10.0.0.2"},
         {"vm": "vm3", "node": "vm3", "role": "server", "site": "main", "public": "192.0.2.3", "private": "10.0.0.3"},
         {"vm": "vm4", "node": "vm4", "role": "agent", "site": "edge", "public": "192.0.2.4", "private": "10.1.0.4"}]}
EOF
KEY="AAAAC3NzaC1lZDI1NTE5AAAAIPinnedPinnedPinnedPinnedPinnedPinnedPin"
for i in 1 2 3 4; do echo "192.0.2.$i ssh-ed25519 $KEY"; done > "$W/d/known_hosts"
: > "$W/d/ssh_config"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fake -keyout /dev/null -out "$W/vm/cert.pem" 2>/dev/null

# The fake EC2: $FAKE_AWS/inst/<vm> (JSON: id, region, state, tags) for
# each instance, $FAKE_AWS/snaps/<region>.json (EC2's Snapshots shape),
# $FAKE_AWS/log (every call).
mk_inst() { # mk_inst <vm> <region> [<state>] [<extra file suffix>]
  jq -n --arg v "$1" --arg r "$2" --arg s "${3:-running}" --arg id "i-0fake${1}${4:-}000000" \
    '{id: $id, region: $r, state: $s, tags: {"portcullis-ci": "ha-vm", "pc-ha-vm": $v}}' > "$W/aws/inst/$1${4:-}"
}
cat > "$W/bin/aws" <<'EOF'
#!/usr/bin/env bash
F="${FAKE_AWS:?}"
printf '%s\n' "$*" >> "$F/log"
[ "$1" = ec2 ] || { echo "fake aws: $1" >&2; exit 1; }
shift
region="" q="" ids="" filters=() tagspec="" ispec="" snapid=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case "${args[$i]}" in
    --region) region="${args[$((i + 1))]}" ;;
    --query) q="${args[$((i + 1))]}" ;;
    --instance-ids|--instance-id) ids="${args[$((i + 1))]}" ;;
    --snapshot-ids|--snapshot-id) snapid="${args[$((i + 1))]}" ;;
    --filters) j=$((i + 1)); while [ $j -lt ${#args[@]} ] && [[ "${args[$j]}" != --* ]]; do filters+=("${args[$j]}"); j=$((j + 1)); done ;;
    --tag-specifications) tagspec="${args[$((i + 1))]}" ;;
    --instance-specification) ispec="${args[$((i + 1))]}" ;;
  esac
done
sub=""
for ((i = 0; i < ${#args[@]}; i++)); do
  a="${args[$i]}"
  case "$a" in --region|--output|--query) i=$((i + 1)) ;; --*) ;; *) sub="$a"; break ;; esac
done
by_id() { for f in "$F"/inst/*; do [ "$(jq -r .id "$f")" = "$1" ] && { echo "$f"; return 0; }; done; return 1; }
# One file per snapshot ($F/snaps/<region>/<id>.json): parallel creates never share a file.
snaps() { local f=("$F/snaps/$region"/*.json); if [ -e "${f[0]}" ]; then jq -s . "${f[@]}"; else echo '[]'; fi; }
case "$sub" in
  describe-instances)
    if [ -n "$ids" ]; then f="$(by_id "$ids")" || exit 255; jq -r .state "$f"; exit 0; fi
    want=""; for x in "${filters[@]}"; do case "$x" in Name=tag:pc-ha-vm,Values=*) want="${x#*Values=}" ;; esac; done
    tagged=0; for x in "${filters[@]}"; do [ "$x" = "Name=tag:portcullis-ci,Values=ha-vm" ] && tagged=1; done
    jq -s --arg v "$want" --arg r "$region" --argjson t "$tagged" '[.[] | select(.region == $r and .tags["pc-ha-vm"] == $v and ($t == 1) and .state != "terminated") | .id]' "$F"/inst/* ;;
  stop-instances) f="$(by_id "$ids")"; jq '.state = "stopped"' "$f" > "$f.t" && mv "$f.t" "$f"; echo '{}' ;;
  start-instances) f="$(by_id "$ids")"; jq '.state = "running"' "$f" > "$f.t" && mv "$f.t" "$f"; echo '{}' ;;
  create-snapshots)
    iid="${ispec#InstanceId=}"; iid="${iid%%,*}"; f="$(by_id "$iid")" || exit 255
    [ "$(jq -r .state "$f")" = stopped ] || { echo "fake: snapshot of a running VM" >&2; exit 1; }
    sid="snap-0fake$(jq -r '.tags["pc-ha-vm"]' "$f")$$"; mkdir -p "$F/snaps/$region"
    jq -n --arg id "$sid" --arg st "${FAKE_SNAP_STATE:-completed}" --arg t "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)" --argjson ts "$tagspec" \
      '{SnapshotId: $id, State: $st, StartTime: $t, Tags: $ts[0].Tags}' > "$F/snaps/$region/$sid.json"
    jq -cn --arg id "$sid" '[$id]' ;;
  describe-snapshots)
    if [ -n "$snapid" ]; then echo "${FAKE_SNAP_STATE:-completed}"; exit 0; fi
    tagged=0; for x in "${filters[@]}"; do [ "$x" = "Name=tag:portcullis-ci,Values=ha-vm-golden" ] && tagged=1; done
    snaps | jq --argjson t "$tagged" '[.[] | select($t == 0 or any(.Tags[]?; .Key == "portcullis-ci" and .Value == "ha-vm-golden"))]' ;;
  delete-snapshot) rm -f "$F/snaps/$region/$snapid.json"; echo '{}' ;;
  create-replace-root-volume-task) f="$(by_id "$ids")" || exit 255; [ "$(jq -r .state "$f")" = running ] || { echo "fake: instance not running" >&2; exit 1; }; echo "replacevol-0fake$RANDOM" ;;
  describe-replace-root-volume-tasks) echo "${FAKE_RRV_STATE:-succeeded}" ;;
  *) echo "fake aws: unknown $sub" >&2; exit 1 ;;
esac
EOF
cat > "$W/bin/ssh" <<'EOF'
#!/usr/bin/env bash
F="${FAKE_VM:?}"
while [ $# -gt 0 ]; do case "$1" in -F|-o) shift 2 ;; -O) shift 2; exit 0 ;; *) break ;; esac; done
h="$1"; shift; cmd="$*"
printf '%s: %s\n' "$h" "$cmd" >> "$F/log"
case "$cmd" in
  *"roots/0"*|*"pebble/ca.crt"*|*"ca-chain.crt"*) cat "$F/cert.pem"; exit 0 ;;
  *":8054/"*) # the fake zone's API: get / append ($F/zone: the live records)
    req="$(cat)"; printf '%s\n' "$req" >> "$F/zone-calls"
    case "$(jq -r .op <<<"$req")" in
      get) jq -c '{records: .}' "$F/zone" 2>/dev/null || echo '{"records": []}' ;;
      append) jq -c .records <<<"$req" > "$F/zone"; echo '{"records": []}' ;;
    esac; exit 0 ;;
  *"cat > ~/e2e-ha/golden-zone.json"*) cat > "$F/golden-zone.json"; exit 0 ;;
  *"cat ~/e2e-ha/golden-zone.json"*) cat "$F/golden-zone.json" 2>/dev/null; exit 0 ;;
  *"get configmap frontdoor-status"*) # the front door's status: what it publishes (FAKE_FD_PENDING: a change still pending)
    jq -c --arg p "${FAKE_FD_PENDING:-}" '[.[] | select(.type == "A" and .name == "@") | .data] as $a
      | {names: {"ha.example.test": ({addresses: $a} + (if $p != "" then {pending: {op: "add", value: $p}} else {} end)),
                 "*.ha.example.test": {addresses: $a}}}' "$F/zone" 2>/dev/null || echo '{}'; exit 0 ;;
  *"get secret frontdoor-acme"*) exit 0 ;;
  *"golden-flip.sh && chmod"*) cat > "$F/golden-flip.sh"; exit 0 ;;
  *"~/e2e-ha/golden-flip.sh"*) echo "flip: done"; exit "${FAKE_FLIP_RC:-0}" ;;
  *"ha status --json"*) cat "$F/status.json"; exit 0 ;;
  *"test ! -e /var/lib/e2e-hostcare-dirty"*) [ -z "${FAKE_MARKED:-}" ] ;;
  *'e2e-ha/keep.json" && test ! -e'*) exit "${FAKE_KEEP_RM_RC:-0}" ;;
  *"get deployments,statefulsets -o json"*) echo '{"items": [{"spec": {"replicas": 1}, "status": {"readyReplicas": 1}}]}'; exit 0 ;;
  *) [ -t 0 ] || cat >/dev/null; exit 0 ;;
esac
EOF
cat > "$W/bin/ssh-keyscan" <<'EOF'
#!/usr/bin/env bash
for a in "$@"; do h="$a"; done
echo "$h ssh-ed25519 ${FAKE_HOSTKEY:?}"
EOF
chmod 755 "$W/bin/"*
echo '{"ha": true, "enable": {"done": [{"step": "status"}]}, "hub": {"checklist": [], "quorum": [], "nodes": [{"ready": true}, {"ready": true}, {"ready": true}, {"ready": true}]}}' > "$W/vm/status.json"
export PATH="$W/bin:$PATH" FAKE_AWS="$W/aws" FAKE_VM="$W/vm" E2E_HA_VM_DIR="$W/d" HUB_SRC="$W/no-hub" RUNNER_TEMP="$W" FAKE_HOSTKEY="$KEY"
unset GITHUB_STEP_SUMMARY GITHUB_ENV HUB_LOCAL KEYCLOAK_LOCAL

reset_world() { # the four instances, no snapshots; the live zone holds records, the saved one too
  rm -rf "$W/aws/inst" "$W/aws/snaps" "$W/aws/log" "$W/vm/log" "$W/d"/golden-* "$W/vm/zone-calls" "$W/vm/golden-flip.sh"
  echo '[{"name": "@", "type": "A", "ttl": 60, "data": "192.0.2.1"}, {"name": "*", "type": "A", "ttl": 60, "data": "192.0.2.1"}]' > "$W/vm/zone"
  jq -c '{records: .}' "$W/vm/zone" > "$W/vm/golden-zone.json"
  mkdir -p "$W/aws/inst" "$W/aws/snaps"
  mk_inst vm1 us-west-2; mk_inst vm2 us-west-2; mk_inst vm3 us-west-2; mk_inst vm4 us-east-2
}
INFRA="$(bash .github/ci/e2e-ha-vm-setup.sh keep-stamp | jq -r .infra)"
K3S="$(bash .github/ci/e2e-ha-vm-setup.sh keep-stamp | jq -r .k3s | tr -c 'A-Za-z0-9+=._:/@ \n-' _)"
add_set() { # add_set <set> <infra> [--old] [<vms…>] — one golden set's snapshots
  local set="$1" infra="$2" t; t="$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"; shift 2
  [ "${1:-}" != --old ] || { t="2026-01-01T00:00:00.000Z"; shift; }
  [ $# -gt 0 ] || set -- vm1 vm2 vm3 vm4
  local v r
  for v in "$@"; do
    case "$v" in vm4) r=us-east-2 ;; *) r=us-west-2 ;; esac
    mkdir -p "$W/aws/snaps/$r"
    jq -n --arg id "snap-0$v$set" --arg set "$set" --arg v "$v" --arg i "$infra" --arg k "$K3S" --arg t "$t" \
      '{SnapshotId: $id, State: "completed", StartTime: $t,
        Tags: [{Key: "portcullis-ci", Value: "ha-vm-golden"}, {Key: "pc-golden-set", Value: $set}, {Key: "pc-golden-vm", Value: $v},
               {Key: "pc-golden-commit", Value: "0123456789abcdef0123"}, {Key: "pc-golden-infra", Value: $i}, {Key: "pc-golden-k3s", Value: $k}]}' \
      > "$W/aws/snaps/$r/snap-0$v$set.json"
    echo '{"SnapshotId": "snap-0unrelated", "State": "completed", "StartTime": "2020-01-01T00:00:00.000Z", "Tags": []}' > "$W/aws/snaps/$r/snap-0unrelated.json"
  done
}
noids() { grep -v '^::add-mask::' | grep -E -o '(i|snap|replacevol)-0fake[a-z0-9]*|snap-0vm[0-9][0-9A-Za-z-]*' || true; }

# 1. plan with no set: a fresh install, nothing changed.
reset_world
out="$(bash "$G" plan 2>&1)"; rc=$?
expect_rc "plan: exit 0 without a set" "$rc" 0
expect_in "plan: no set → fresh" "$out" "restore would take no set: no complete golden set"
expect_not_in "plan: only read calls" "$(cat "$W/aws/log")" "delete-"
expect_in "plan: snapshots read by tag" "$(cat "$W/aws/log")" "describe-snapshots --owner-ids self --filters Name=tag:portcullis-ci,Values=ha-vm-golden"

# 2. plan with sets: the newest complete one of this infra; incomplete and other-infra skipped.
add_set 20261201T000000Z-aaaaaaa "$INFRA"
add_set 20261202T000000Z-bbbbbbb "$INFRA"
add_set 20261203T000000Z-ccccccc "other-infra-hash"
add_set 20261204T000000Z-ddddddd "$INFRA" vm1 vm2
out="$(bash "$G" plan 2>&1)"
expect_in "plan: picks the newest complete set of this infra" "$out" "restore would take set 20261202T000000Z-bbbbbbb"
expect_in "plan: an incomplete set is listed as such" "$out" "20261204T000000Z-ddddddd: incomplete"
expect_in "plan: per VM what it would do" "$out" "vm4: pc-ha-vm4 (us-east-2, running), its root volume replaced in place"
expect_not_in "plan: no address printed" "$out" "10.0.0."
expect_not_in "plan: no public address printed" "$out" "192.0.2."
expect_rc "plan: no instance or snapshot id printed" "$(noids <<<"$out" | wc -l | tr -d ' ')" 0
expect_not_in "plan: still only read calls" "$(cat "$W/aws/log")" "delete-"
expect_not_in "plan: never a replace" "$(cat "$W/aws/log")" "create-replace-root-volume-task"

# 3. restore with a VM missing refuses before replacing anything.
reset_world
rm -f "$W/aws/inst/vm3"
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(bash "$G" restore 2>&1)"; rc=$?
expect_rc "restore: a VM missing → fails" "$rc" 1
expect_in "restore: names the missing VM" "$out" "vm3: 0 instances tagged"
# Two instances carrying one VM's tags: refused too.
reset_world; mk_inst vm2 us-west-2 running b
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(bash "$G" restore 2>&1)"; rc=$?
expect_rc "restore: two instances for vm2 → fails" "$rc" 1
expect_in "restore: names the doubled VM" "$out" "vm2: 2 instances tagged"
expect_not_in "restore: vm2 never replaced" "$(cat "$W/aws/log")" "i-0fakevm2"

# 4. restore: every VM's root volume replaced in place from its snapshot of the set, the marker.
reset_world
rm -f "$W/vm/zone"   # the fake zone after the restore's boot: empty
mk_inst vm3 us-west-2 stopped
add_set 20261201T000000Z-aaaaaaa "$INFRA"
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(bash "$G" restore 2>&1)"; rc=$?
expect_rc "restore: exit 0" "$rc" 0
log="$(cat "$W/aws/log")"
for v in vm1 vm2 vm3; do
  expect_in "restore: $v replaced from its snapshot of the newest set" "$log" "--region us-west-2 --output json create-replace-root-volume-task --instance-id i-0fake${v}000000 --snapshot-id snap-0${v}20261202T000000Z-bbbbbbb --delete-replaced-root-volume"
done
expect_in "restore: vm4 in its region" "$log" "--region us-east-2 --output json create-replace-root-volume-task --instance-id i-0fakevm4000000 --snapshot-id snap-0vm420261202T000000Z-bbbbbbb"
expect_in "restore: the task tagged at creation" "$log" '"ResourceType": "replace-root-volume-task", "Tags": [{"Key": "portcullis-ci", "Value": "ha-vm"}]'
expect_in "restore: a stopped VM started first" "$log" "--region us-west-2 --output json start-instances --instance-ids i-0fakevm3000000"
expect_not_in "restore: no older set used" "$log" "aaaaaaa --delete"
expect_not_in "restore: nothing deleted or terminated" "$log" "terminate-instances"
expect_not_in "restore: no snapshot deleted" "$log" "delete-snapshot"
expect_not_in "restore: no tagging call" "$log" "create-tags"
expect_in "restore: the marker" "$(cat "$W/d/golden-restored" 2>/dev/null)" "20261202T000000Z-bbbbbbb of 0123456789ab"
expect_in "restore: every VM lit" "$(cat "$W/vm/log")" "vm4: sudo e2e-ha-host light"
expect_rc "restore: the fake zone's records put back" "$(jq -c . "$W/vm/zone" 2>/dev/null)" "$(jq -c .records "$W/vm/golden-zone.json")"
expect_in "restore: the zone loaded before any VM was lit" "$(grep -n -E 'e2e-ha-host light|8054' "$W/vm/log" | head -1)" "8054"
expect_in "restore: the stale Pebble account dropped (its exact key)" "$(cat "$W/vm/log")" "/data/frontdoor-10.0.0.1-14443-$(printf '%s' https://10.0.0.1:14443/dir | sha256sum | cut -c1-8)"
expect_in "restore: the CLI's own flip" "$(cat "$W/vm/golden-flip.sh" 2>/dev/null)" 'dns_flip_main_account "$uri"'
expect_in "restore: the flip ran" "$(cat "$W/vm/log")" "vm1: ~/e2e-ha/golden-flip.sh"
expect_rc "restore: no instance or snapshot id in the output" "$(noids <<<"$out" | wc -l | tr -d ' ')" 0
expect_in "restore: keep-check then says up" "$(E2E_HA_VM_BASE=golden bash .github/ci/e2e-ha-vm-setup.sh keep-check 2>&1)" "keep: up (vm_base=golden"

# 4b. a replacement that fails: the job fails, no marker.
reset_world
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(FAKE_RRV_STATE=failed bash "$G" restore 2>&1)"; rc=$?
expect_rc "restore: a failed replacement → fails" "$rc" 1
expect_in "restore: says the replacement failed" "$out" "the root volume replacement failed"
[ ! -s "$W/d/golden-restored" ] && ok "restore: no marker after a failed replacement" || bad "restore: a marker after a failed replacement"

# 4c. a zone the front door already wrote is left alone; a failed flip fails the restore (no marker).
reset_world
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(FAKE_FLIP_RC=3 bash "$G" restore 2>&1)"; rc=$?
expect_in "restore: a zone with records is left as it is" "$out" "the fake zone already holds records: left as it is"
expect_not_in "restore: no append over a written zone" "$(cat "$W/vm/zone-calls")" '"op":"append"'
expect_rc "restore: a failed flip → fails" "$rc" 1
expect_in "restore: says the flip failed" "$out" "CAA account flip after the restore failed (3)"
[ ! -s "$W/d/golden-restored" ] && ok "restore: no marker after a failed flip" || bad "restore: a marker after a failed flip"

# 5. host keys that aren't the pinned ones: refused.
reset_world
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(FAKE_HOSTKEY=AAAAC3NzaC1lZDI1NTE5AAAAIOtherOtherOtherOtherOtherOtherOtherOth bash "$G" restore 2>&1)"; rc=$?
expect_rc "restore: other host keys → fails" "$rc" 1
expect_in "restore: names the pinned keys" "$out" "aren't the pinned ones"
[ ! -s "$W/d/golden-restored" ] && ok "restore: no marker after a host-key refusal" || bad "restore: a marker after a host-key refusal"

# 6. restore without a compatible set: fresh, nothing touched; keep-check says full.
reset_world
add_set 20261203T000000Z-ccccccc "other-infra-hash"
out="$(bash "$G" restore 2>&1)"; rc=$?
expect_rc "restore: no compatible set → exit 0" "$rc" 0
expect_in "restore: says fresh" "$out" "the fresh install instead"
expect_not_in "restore: nothing replaced" "$(cat "$W/aws/log")" "create-replace-root-volume-task"
expect_in "keep-check: full without a marker" "$(E2E_HA_VM_BASE=golden bash .github/ci/e2e-ha-vm-setup.sh keep-check 2>&1)" "keep: full (vm_base=golden: no golden install restored"

# 6b. restore-vms (the host-care e2e's fallback): only the named VMs, no
# light / zone / flip / health; the names into golden-replaced.
reset_world
add_set 20261201T000000Z-aaaaaaa "$INFRA"
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(bash "$G" restore-vms vm1 vm2 2>&1)"; rc=$?
expect_rc "restore-vms: exit 0" "$rc" 0
log="$(cat "$W/aws/log")"
expect_in "restore-vms: vm1 replaced from the newest set" "$log" "create-replace-root-volume-task --instance-id i-0fakevm1000000 --snapshot-id snap-0vm120261202T000000Z-bbbbbbb --delete-replaced-root-volume"
expect_in "restore-vms: vm2 replaced" "$log" "create-replace-root-volume-task --instance-id i-0fakevm2000000 --snapshot-id snap-0vm220261202T000000Z-bbbbbbb"
expect_not_in "restore-vms: vm3 never touched" "$log" "i-0fakevm3"
expect_not_in "restore-vms: vm4 never touched" "$log" "i-0fakevm4"
expect_not_in "restore-vms: vm3 / vm4 never resolved" "$log" "Values=vm3"
expect_not_in "restore-vms: nothing lit" "$(cat "$W/vm/log")" "e2e-ha-host light"
expect_not_in "restore-vms: no flip" "$(cat "$W/vm/log")" "golden-flip"
expect_in "restore-vms: the marker check on vm2" "$(cat "$W/vm/log")" "vm2: test ! -e /var/lib/e2e-hostcare-dirty"
for v in vm1 vm2; do
  expect_in "restore-vms: $v's keep stamp removed" "$(cat "$W/vm/log")" "$v: rm -f -- \"\$HOME/e2e-ha/keep.json\" && test ! -e \"\$HOME/e2e-ha/keep.json\""
  expect_rc "restore-vms: $v's keep stamp removed after its marker check" \
    "$(( $(grep -nF "$v: test ! -e /var/lib/e2e-hostcare-dirty" "$W/vm/log" | head -1 | cut -d: -f1) < $(grep -nF "$v: rm -f -- \"\$HOME/e2e-ha/keep.json\"" "$W/vm/log" | head -1 | cut -d: -f1) ))" 1
done
expect_rc "restore-vms: golden-replaced names them" "$(cat "$W/d/golden-replaced" 2>/dev/null)" "vm1 vm2"
[ ! -e "$W/d/golden-restored" ] && ok "restore-vms: no golden-restored (keep-check never says up for it)" || bad "restore-vms: wrote golden-restored"
expect_rc "restore-vms: no ids in the output" "$(noids <<<"$out" | wc -l | tr -d ' ')" 0
reset_world
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(FAKE_MARKED=1 bash "$G" restore-vms vm1 2>&1)"; rc=$?
expect_rc "restore-vms: a marked volume → fails" "$rc" 1
[ ! -e "$W/d/golden-replaced" ] && ok "restore-vms: no golden-replaced after a failure" || bad "restore-vms: golden-replaced after a failure"
reset_world
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(FAKE_KEEP_RM_RC=1 bash "$G" restore-vms vm1 2>&1)"; rc=$?
expect_rc "restore-vms: a keep stamp that stays → fails" "$rc" 1
expect_in "restore-vms: says so" "$out" "vm1: its keep stamp couldn't be removed"
[ ! -e "$W/d/golden-replaced" ] && ok "restore-vms: no golden-replaced with a stamp left" || bad "restore-vms: golden-replaced with a stamp left"
reset_world
add_set 20261203T000000Z-ccccccc "other-infra-hash"
out="$(bash "$G" restore-vms vm2 2>&1)"; rc=$?
expect_rc "restore-vms: no compatible set → exit 0" "$rc" 0
expect_in "restore-vms: says they stay" "$out" "vm2 stay as they are"
expect_not_in "restore-vms: nothing replaced without a set" "$(cat "$W/aws/log")" "create-replace-root-volume-task"
[ ! -e "$W/d/golden-replaced" ] && ok "restore-vms: no golden-replaced without a set" || bad "restore-vms: golden-replaced without a set"
reset_world
for bad_list in "vm9" "vm1 vm1" ""; do
  # shellcheck disable=SC2086  # the list's words
  out="$(bash "$G" restore-vms $bad_list 2>&1)"; rc=$?
  expect_rc "restore-vms '$bad_list' → exit 2" "$rc" 2
done
[ ! -s "$W/aws/log" ] && ok "restore-vms: a bad list makes no AWS call" || bad "restore-vms: AWS called for a bad list"

# 7. prune: the newest two complete sets kept, the third deleted; a young
# incomplete set kept, an old one deleted; never an untagged snapshot.
reset_world
add_set 20261201T000000Z-aaaaaaa "$INFRA"
add_set 20261202T000000Z-bbbbbbb "$INFRA"
add_set 20261205T000000Z-eeeeeee "$INFRA"
add_set 20261206T000000Z-fffffff "$INFRA" vm1
add_set 20261100T000000Z-ooooooo "$INFRA" --old vm2
out="$(bash "$G" prune 2>&1)"
expect_in "prune: keeps the newest two" "$out" "golden sets kept: 20261205T000000Z-eeeeeee, 20261202T000000Z-bbbbbbb"
log="$(cat "$W/aws/log")"
expect_in "prune: deletes the oldest complete set" "$log" "--region us-east-2 --output json delete-snapshot --snapshot-id snap-0vm420261201T000000Z-aaaaaaa"
expect_not_in "prune: keeps set b" "$log" "bbbbbbb"
expect_not_in "prune: keeps set e" "$log" "eeeeeee"
expect_not_in "prune: keeps a young incomplete set" "$log" "fffffff"
expect_in "prune: deletes an old incomplete set" "$log" "delete-snapshot --snapshot-id snap-0vm220261100T000000Z-ooooooo"
expect_not_in "prune: never an untagged snapshot" "$log" "unrelated"

# 8. save: hold, stop, one tagged snapshot per instance while stopped, start, light, healthy, completed, prune.
reset_world
add_set 20261201T000000Z-aaaaaaa "$INFRA"
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(bash "$G" save 2>&1)"; rc=$?
expect_rc "save: exit 0" "$rc" 0
log="$(cat "$W/aws/log")"
expect_in "save: every VM held" "$(cat "$W/vm/log")" "vm3: sudo e2e-ha-host hold"
expect_rc "save: the fake zone saved on vm1" "$(jq -c .records "$W/vm/golden-zone.json")" "$(jq -c . "$W/vm/zone")"
expect_in "save: the zone saved before the holds" "$(grep -n -E 'e2e-ha-host hold|golden-zone' "$W/vm/log" | head -1)" "golden-zone"
expect_in "save: vm4 snapshotted in its region" "$log" "--region us-east-2 --output json create-snapshots --instance-specification InstanceId=i-0fakevm4000000,ExcludeBootVolume=false"
expect_in "save: tagged at creation" "$log" '"Key":"portcullis-ci","Value":"ha-vm-golden"'
expect_in "save: the set's VM tag" "$log" '"Key":"pc-golden-vm","Value":"vm2"'
expect_in "save: started again" "$log" "start-instances --instance-ids i-0fakevm1000000"
expect_in "save: prune after (the oldest set goes)" "$log" "delete-snapshot --snapshot-id snap-0vm120261201T000000Z-aaaaaaa"
expect_in "save: the new set kept (the newest two: it and b)" "$out" "golden sets kept: $(grep -o 'making golden set [0-9TZ]*-[0-9a-f]*' <<<"$out" | cut -d' ' -f4), 20261202T000000Z-bbbbbbb"
expect_not_in "save: no tagging call" "$log" "create-tags"
sets="$(bash "$G" sets)"
expect_rc "save: the new set and b complete, a pruned" "$(jq -c '[.[] | select(.complete) | .set[-7:]]' <<<"$sets")" "[\"$(git rev-parse --short=7 HEAD)\",\"bbbbbbb\"]"
# The front door still publishing: no set (nothing held or stopped).
reset_world
out="$(FAKE_FD_PENDING=192.0.2.9 E2E_GOLDEN_SETTLE_TRIES=2 bash "$G" save 2>&1)"; rc=$?
expect_rc "save: the zone not settled → fails" "$rc" 1
expect_in "save: says the records didn't settle" "$out" "didn't settle in the fake zone"
expect_not_in "save: nothing held" "$(cat "$W/vm/log")" "e2e-ha-host hold"
expect_not_in "save: nothing stopped" "$(cat "$W/aws/log")" "stop-instances"
# A snapshot that ends in error: the set's snapshots deleted, the job fails.
reset_world
out="$(FAKE_SNAP_STATE=error bash "$G" save 2>&1)"; rc=$?
expect_rc "save: a failed snapshot → fails" "$rc" 1
expect_rc "save: the failed set's snapshots deleted" "$(bash "$G" sets | jq length)" 0

echo "test_ha_vm_golden: $pass passed, $failn failed"
[ "$failn" = 0 ]
