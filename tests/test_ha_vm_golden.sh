#!/usr/bin/env bash
# test_ha_vm_golden.sh — a dry run of e2e-ha-vm's golden snapshots
# (.github/ci/e2e-ha-vm-golden.sh plan / restore / prune / save; ci.yml
# input vm_base) against a fake `aws`, `ssh` and `ssh-keyscan` on PATH: no
# AWS account and no VM is reached. The fake aws keeps the Lightsail state
# (instances, snapshots, static IPs) in files and records every call; the
# fake ssh answers the harness's remote commands. Run by CI unit-tests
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
export E2E_HA_VM_LIGHTSAIL='{"vm1":{"region":"us-west-2","instance":"pc-ha-21"},"vm2":{"region":"us-west-2","instance":"pc-ha-22"},"vm3":{"region":"us-west-2","instance":"pc-ha-23"},"vm4":{"region":"us-east-2","instance":"pc-ha-4"}}'

# The fake Lightsail: $FAKE_AWS/inst/<name> (JSON) for each instance,
# $FAKE_AWS/snaps/<region>.json (the snapshots), $FAKE_AWS/log.
mk_inst() { # mk_inst <name> <az> <private> <static true|false>
  jq -n --arg n "$1" --arg az "$2" --arg p "$3" --argjson s "$4" \
    '{name: $n, location: {availabilityZone: $az}, bundleId: "c_xlarge_1_0", isStaticIp: $s, privateIpAddress: $p, state: {name: "running"}}' > "$W/aws/inst/$1"
}
cat > "$W/bin/aws" <<'EOF'
#!/usr/bin/env bash
F="${FAKE_AWS:?}"
printf '%s\n' "$*" >> "$F/log"
[ "$1" = lightsail ] || { echo "fake aws: $1" >&2; exit 1; }
shift
region="" name="" snap="" q=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case "${args[$i]}" in
    --region) region="${args[$((i + 1))]}" ;;
    --instance-name|--instance-names) name="${args[$((i + 1))]}" ;;
    --instance-snapshot-name) snap="${args[$((i + 1))]}" ;;
    --query) q="${args[$((i + 1))]}" ;;
  esac
done
sub=""
for a in "${args[@]}"; do case "$a" in --*) ;; *) [ -n "$sub" ] || { [[ " $region json " == *" $a "* ]] || sub="$a"; } ;; esac; done
case "$sub" in
  get-instance-snapshots) cat "$F/snaps/$region.json" 2>/dev/null || echo '[]' ;;
  get-instance-snapshot) echo available ;;
  get-instance-state) [ -f "$F/inst/$name" ] || exit 1; jq -r .state.name "$F/inst/$name" ;;
  get-instance)
    [ -f "$F/inst/$name" ] || { echo "NotFoundException" >&2; exit 254; }
    case "$q" in
      instance) cat "$F/inst/$name" ;;
      instance.isStaticIp) jq -r 'if .isStaticIp then "True" else "False" end' "$F/inst/$name" ;;
      instance.privateIpAddress) jq -r .privateIpAddress "$F/inst/$name" ;;
      *) cat "$F/inst/$name" ;;
    esac ;;
  get-static-ips) jq -s '[.[] | select(.isStaticIp) | {name: (.name + "-ip"), attachedTo: .name}]' "$F"/inst/* ;;
  get-instance-port-states)
    if [ "$q" = "length(portStates)" ]; then echo 4; else
      echo '[{"fromPort":22,"toPort":22,"protocol":"tcp","cidrs":["198.51.100.7/32"],"state":"open"},{"fromPort":443,"toPort":443,"protocol":"tcp","cidrs":["192.0.2.1/32"]}]'; fi ;;
  delete-instance) rm -f "$F/inst/$name"; echo '{}' ;;
  create-instances-from-snapshot)
    [ ! -f "$F/inst/$name" ] || { echo "already in use" >&2; exit 1; }
    case "$name" in pc-ha-4) az=us-east-2a ;; *) az=us-west-2a ;; esac
    n="${name##*-}"
    jq -n --arg n "$name" --arg az "$az" --arg p "10.9.9.$n" '{name: $n, location: {availabilityZone: $az}, bundleId: "c_xlarge_1_0", isStaticIp: false, privateIpAddress: $p, state: {name: "running"}}' > "$F/inst/$name"
    echo '{}' ;;
  attach-static-ip) jq '.isStaticIp = true' "$F/inst/$name" > "$F/inst/$name.t" && mv "$F/inst/$name.t" "$F/inst/$name"; echo '{}' ;;
  put-instance-public-ports) echo '{}' ;;
  delete-instance-snapshot) echo '{}' ;;
  *) echo '{}' ;;
esac
EOF
cat > "$W/bin/ssh" <<'EOF'
#!/usr/bin/env bash
F="${FAKE_VM:?}"
while [ $# -gt 0 ]; do case "$1" in -F|-o) shift 2 ;; -O) shift 2; exit 0 ;; *) break ;; esac; done
h="$1"; shift; cmd="$*"
printf '%s: %s\n' "$h" "$cmd" >> "$F/log"
case "$cmd" in
  *"e2elan keygen"*) echo "${h}keyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" | cut -c1-43 | sed 's/$/=/'; exit 0 ;;
  *"e2elan set"*) cat > "$F/lan-$h"; exit 0 ;;
  *"roots/0"*|*"pebble/ca.crt"*|*"ca-chain.crt"*) cat "$F/cert.pem"; exit 0 ;;
  *"ha status --json"*) cat "$F/status.json"; exit 0 ;;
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

reset_world() { # the four instances (static IPs), the snapshots of the given sets
  rm -rf "$W/aws/inst" "$W/aws/snaps" "$W/aws/log" "$W/vm/log" "$W/vm"/lan-* "$W/d"/golden-*
  mkdir -p "$W/aws/inst" "$W/aws/snaps"
  mk_inst pc-ha-21 us-west-2a 10.0.0.1 true; mk_inst pc-ha-22 us-west-2b 10.0.0.2 true
  mk_inst pc-ha-23 us-west-2c 10.0.0.3 true; mk_inst pc-ha-4 us-east-2a 10.1.0.4 true
}
INFRA="$(bash .github/ci/e2e-ha-vm-setup.sh keep-stamp | jq -r .infra)"
K3S="$(bash .github/ci/e2e-ha-vm-setup.sh keep-stamp | jq -r .k3s | tr -c 'A-Za-z0-9+=._:/@ \n-' _)"
add_set() { # add_set <set> <infra> [<vms…>] — one golden set's snapshots
  local set="$1" infra="$2"; shift 2
  [ $# -gt 0 ] || set -- vm1 vm2 vm3 vm4
  local v n r
  for v in "$@"; do
    case "$v" in vm1) n=pc-ha-21 r=us-west-2 ;; vm2) n=pc-ha-22 r=us-west-2 ;; vm3) n=pc-ha-23 r=us-west-2 ;; vm4) n=pc-ha-4 r=us-east-2 ;; esac
    [ -f "$W/aws/snaps/$r.json" ] || echo '[]' > "$W/aws/snaps/$r.json"
    jq --arg n "$n-golden-$set" --arg set "$set" --arg v "$v" --arg i "$infra" --arg k "$K3S" --arg from "$n" \
      '. + [{name: $n, state: "available", createdAt: "2026-12-01T00:00:00+00:00", fromInstanceName: $from,
             tags: [{key: "portcullis-ci", value: "ha-vm-golden"}, {key: "pc-golden-set", value: $set}, {key: "pc-golden-vm", value: $v},
                    {key: "pc-golden-commit", value: "0123456789abcdef0123"}, {key: "pc-golden-infra", value: $i}, {key: "pc-golden-k3s", value: $k}]},
            {name: "unrelated-snap", state: "available", tags: []}]' "$W/aws/snaps/$r.json" > "$W/aws/snaps/$r.t" && mv "$W/aws/snaps/$r.t" "$W/aws/snaps/$r.json"
  done
}

# 1. plan with no set: a fresh install, nothing changed.
reset_world
out="$(bash "$G" plan 2>&1)"; rc=$?
expect_rc "plan: exit 0 without a set" "$rc" 0
expect_in "plan: no set → fresh" "$out" "restore would take no set: no complete golden set"
expect_not_in "plan: only read calls" "$(cat "$W/aws/log")" "delete-"

# 2. plan with sets: the newest complete one of this infra; incomplete and other-infra skipped.
add_set 20261201T000000Z-aaaaaaa "$INFRA"
add_set 20261202T000000Z-bbbbbbb "$INFRA"
add_set 20261203T000000Z-ccccccc "other-infra-hash"
add_set 20261204T000000Z-ddddddd "$INFRA" vm1 vm2
out="$(bash "$G" plan 2>&1)"
expect_in "plan: picks the newest complete set of this infra" "$out" "restore would take set 20261202T000000Z-bbbbbbb"
expect_in "plan: an incomplete set is listed as such" "$out" "20261204T000000Z-ddddddd: incomplete"
expect_in "plan: per VM what it would do" "$out" "vm4: delete pc-ha-4 (us-east-2a, c_xlarge_1_0, static IP yes, 4 firewall rules), make it from pc-ha-4-golden-20261202T000000Z-bbbbbbb"
expect_not_in "plan: no address printed" "$out" "10.0.0."
expect_not_in "plan: no public address printed" "$out" "192.0.2."
expect_not_in "plan: still only read calls" "$(cat "$W/aws/log")" "delete-"

# 3. restore without a static IP refuses before deleting anything.
mk_inst pc-ha-23 us-west-2c 10.0.0.3 false
out="$(bash "$G" restore 2>&1)"; rc=$?
expect_rc "restore: no static IP → fails" "$rc" 1
expect_in "restore: says to run static-ips" "$out" "has no static IP"
expect_not_in "restore: pc-ha-23 never deleted" "$(cat "$W/aws/log")" "--region us-west-2 --output json delete-instance --instance-name pc-ha-23"

# 4. restore: every VM made again from the set, static IP and firewall back, the shim, the marker.
reset_world
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(bash "$G" restore 2>&1)"; rc=$?
expect_rc "restore: exit 0" "$rc" 0
log="$(cat "$W/aws/log")"
for n in pc-ha-21 pc-ha-22 pc-ha-23; do
  expect_in "restore: $n made from its snapshot" "$log" "--region us-west-2 --output json create-instances-from-snapshot --instance-names $n --availability-zone"
  expect_in "restore: $n static IP attached" "$log" "--region us-west-2 --output json attach-static-ip --static-ip-name $n-ip --instance-name $n"
done
expect_in "restore: pc-ha-4 in its region" "$log" "--region us-east-2 --output json create-instances-from-snapshot --instance-names pc-ha-4 --availability-zone us-east-2a --instance-snapshot-name pc-ha-4-golden-20261202T000000Z-bbbbbbb"
expect_in "restore: tagged for the role" "$log" "--tags key=portcullis-ci,value=ha-vm"
expect_in "restore: the firewall back" "$log" "--region us-east-2 --output json put-instance-public-ports --instance-name pc-ha-4 --port-infos file://"
pi="$(cat "$W/d/golden-portinfos-vm4.json")"
expect_in "restore: port infos without state" "$pi" '"fromPort":22,"toPort":22,"protocol":"tcp","cidrs":["198.51.100.7/32"]'
expect_not_in "restore: port infos drop the state field" "$pi" '"state"'
expect_in "restore: the marker" "$(cat "$W/d/golden-restored" 2>/dev/null)" "20261202T000000Z-bbbbbbb of 0123456789ab"
lan1="$(cat "$W/vm/lan-vm1")"
expect_in "restore: vm1's shim self line (identity → current)" "$lan1" "self 10.0.0.1 10.9.9.21"
expect_in "restore: vm1's shim peers vm2 (same site)" "$lan1" "10.0.0.2 10.9.9.22"
expect_not_in "restore: vm1's shim has no other-site peer" "$lan1" "10.1.0.4"
expect_in "restore: vm4's shim is its own identity only" "$(cat "$W/vm/lan-vm4")" "self 10.1.0.4 10.9.9.4"
expect_in "restore: every VM lit" "$(cat "$W/vm/log")" "vm4: sudo e2e-ha-host light"
expect_not_in "restore: no address in the output (but ::add-mask::)" "$(grep -v '^::add-mask::' <<<"$out")" "10.9.9."
expect_in "restore: keep-check then says up" "$(E2E_HA_VM_BASE=golden bash .github/ci/e2e-ha-vm-setup.sh keep-check 2>&1)" "keep: up (vm_base=golden"

# 5. host keys that aren't the pinned ones: refused.
reset_world
add_set 20261202T000000Z-bbbbbbb "$INFRA"
out="$(FAKE_HOSTKEY=AAAAC3NzaC1lZDI1NTE5AAAAIOtherOtherOtherOtherOtherOtherOtherOth bash "$G" restore 2>&1)"; rc=$?
expect_rc "restore: other host keys → fails" "$rc" 1
expect_in "restore: names the pinned keys" "$out" "aren't the pinned ones"
[ ! -s "$W/d/golden-restored" ] && ok "restore: no marker after a host-key refusal" || bad "restore: a marker after a host-key refusal"

# 6. restore without a compatible set: fresh, nothing deleted; keep-check says full.
reset_world
add_set 20261203T000000Z-ccccccc "other-infra-hash"
out="$(bash "$G" restore 2>&1)"; rc=$?
expect_rc "restore: no compatible set → exit 0" "$rc" 0
expect_in "restore: says fresh" "$out" "the fresh install instead"
expect_not_in "restore: nothing deleted" "$(cat "$W/aws/log")" "delete-instance "
expect_in "keep-check: full without a marker" "$(E2E_HA_VM_BASE=golden bash .github/ci/e2e-ha-vm-setup.sh keep-check 2>&1)" "keep: full (vm_base=golden: no golden install restored"

# 7. prune: the newest two complete sets kept, the third deleted; another infra's complete set too.
reset_world
add_set 20261201T000000Z-aaaaaaa "$INFRA"
add_set 20261202T000000Z-bbbbbbb "$INFRA"
add_set 20261205T000000Z-eeeeeee "$INFRA"
out="$(bash "$G" prune 2>&1)"
expect_in "prune: keeps the newest two" "$out" "golden sets kept: 20261205T000000Z-eeeeeee, 20261202T000000Z-bbbbbbb"
log="$(cat "$W/aws/log")"
expect_in "prune: deletes the oldest" "$log" "--region us-east-2 --output json delete-instance-snapshot --instance-snapshot-name pc-ha-4-golden-20261201T000000Z-aaaaaaa"
expect_not_in "prune: keeps set b" "$log" "golden-20261202T000000Z-bbbbbbb"
expect_not_in "prune: never an untagged snapshot" "$log" "unrelated-snap"

# 8. a map naming a non-test instance is refused.
out="$(E2E_HA_VM_LIGHTSAIL='{"vm1":{"region":"us-west-2","instance":"portcullis"},"vm2":{"region":"us-west-2","instance":"pc-ha-22"},"vm3":{"region":"us-west-2","instance":"pc-ha-23"},"vm4":{"region":"us-east-2","instance":"pc-ha-4"}}' bash "$G" plan 2>&1)"; rc=$?
expect_rc "a non-pc-ha instance in the map → refused" "$rc" 1

echo "test_ha_vm_golden: $pass passed, $failn failed"
[ "$failn" = 0 ]
