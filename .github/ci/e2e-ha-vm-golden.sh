#!/usr/bin/env bash
# e2e-ha-vm golden snapshots (ci.yml job e2e-ha-vm, input vm_base; speed-up:
# a restore instead of the ~45 min reset + install). The four test VMs are
# Lightsail instances (E2E_HA_VM_LIGHTSAIL, a repo variable: {"vm1":
# {"region": …, "instance": …}, …}); AWS access is keyless (GitHub OIDC,
# role AWS_CI_LIGHTSAIL_ROLE_ARN: only instances tagged portcullis-ci=ha-vm
# and snapshots tagged portcullis-ci=ha-vm-golden).
#
#   tools      the AWS CLI (pip, hashed: .github/ci/ec2-runner/requirements-awscli.txt)
#   save       (vm_base=refresh, after a fresh install) a new golden set:
#              the install healthy; every VM's next boot held dark
#              (e2e-ha-host hold: nothing starts, the node cut) and its
#              firewall saved on vm1; the four stopped together (a clean
#              shutdown); one instance snapshot each, tagged with the set,
#              the VM, this commit and the keep stamp's parts (infra, k3s,
#              Hub, Keycloak); then the VMs started, lit and healthy again
#              (the cold start a restore makes, proven before the set
#              counts: an unhealthy one deletes its snapshots and fails);
#              then prune
#   restore    (vm_base=golden) the newest complete set whose infra and k3s
#              match this checkout, else none (fresh, said in the summary):
#              per VM (in parallel) its firewall and static IP noted, the
#              instance deleted and made again from its snapshot with the
#              same name, zone and bundle, the static IP attached again (so
#              the inventory and the pinned host keys stay valid), the
#              firewall put back; the host keys checked against the pinned
#              known_hosts (a mismatch fails); the LAN shim (e2elan, below)
#              set up for the new private addresses; every VM lit; healthy
#              within 25 min → $D/golden-restored (then keep-check says
#              `up`: this checkout's images and code go up onto it)
#   prune      keep the newest complete set and the one before; delete
#              every other golden snapshot (incomplete sets once a day old)
#   plan       a dry run of restore: read-only AWS calls; prints the set it
#              would take (or why none), and per VM what it would do — no
#              address, no id (tests/test_ha_vm_golden.sh runs it against
#              a fake aws)
#   static-ips (admin, once, outside CI: AWS_PROFILE) a Lightsail static IP
#              allocated and attached to each VM that has none. Attaching
#              one CHANGES the VM's public address: the inventory and
#              known_hosts secrets, the VMs' firewall lists and an installed
#              cluster are then stale (docs/operations/testing.md "Golden
#              VM snapshots")
#
# The LAN shim: a VM made from a snapshot gets a new private address,
# while the installed cluster and the inventory name the old one (Lightsail
# has no in-place restore and no fixed private address). The inventory's
# private addresses stay the VMs' LAN identities and tests/e2e/ha/vm-lan.sh
# maps them onto the current ones (WireGuard between the current private
# addresses, the identities routed through it); a reset keeps it.
#
# Nothing here prints an address, an instance's id or the account: names
# and the set id only; the new private addresses are ::add-mask::ed and
# added to REDACT_ADDRESSES.
set -euo pipefail
cd "$(dirname "$0")/../.."
D="${E2E_HA_VM_DIR:-${RUNNER_TEMP:-/tmp}/ha-vm}"
SETUP=.github/ci/e2e-ha-vm-setup.sh
KEEP_SETS=2
fail() { echo "FAIL: $*" >&2; exit 1; }
note() { echo "golden: $*" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"; }
map() { : "${E2E_HA_VM_LIGHTSAIL:?the Lightsail names of the VMs: repo variable E2E_HA_VM_LIGHTSAIL}"; printf '%s' "$E2E_HA_VM_LIGHTSAIL"; }
vms() { map | jq -r 'keys[]'; }
region() { map | jq -er --arg v "$1" '.[$v].region'; }
inst() { map | jq -er --arg v "$1" '.[$v].instance'; }
L() { local r="$1"; shift; aws lightsail --region "$r" --output json "$@"; }
vm() { local h="$1"; shift; ssh -F "$D/ssh_config" "$h" "$@"; }
vmq() { local h="$1"; shift; ssh -F "$D/ssh_config" -o ControlMaster=no -o ControlPath=none "$h" "$@"; }
inv() { jq -er "$1" "$D/inventory.json"; }
field() { inv ".vms[] | select(.vm == \"$1\") | .$2"; }

check_map() {
  map | jq -e 'type == "object" and (keys == ["vm1","vm2","vm3","vm4"])
    and all(.[]; (.region | test("^[a-z]{2}-[a-z]+-[0-9]$")) and (.instance | test("^pc-ha-[a-z0-9-]+$")))' >/dev/null \
    || fail "E2E_HA_VM_LIGHTSAIL isn't {vm1..vm4: {region, instance: pc-ha-…}}"
}

each() { # each <fn> <vm>…: fn on every VM in parallel, every failure named
  local fn="$1" pids=() names=() rc=0 i; shift
  mkdir -p "$D"
  for h in "$@"; do "$fn" "$h" > "$D/golden-$fn-$h.log" 2>&1 & pids+=($!); names+=("$h"); done
  for i in "${!pids[@]}"; do
    if ! wait "${pids[$i]}"; then rc=1; echo "::group::$fn ${names[$i]}: failed"; tail -30 "$D/golden-$fn-${names[$i]}.log"; echo "::endgroup::"; fi
  done
  return $rc
}

# wait_state <vm> <state> [<tries of 10 s>]
wait_state() {
  local i s
  for i in $(seq 1 "${3:-60}"); do
    s="$(L "$(region "$1")" get-instance-state --instance-name "$(inst "$1")" --query state.name --output text 2>/dev/null || echo missing)"
    [ "$s" = "$2" ] && return 0
    sleep 10
  done
  fail "$1 ($(inst "$1")) isn't $2 (it is $s)"
}

tools() {
  if command -v aws >/dev/null 2>&1; then echo "PASS: the AWS CLI ($(aws --version 2>&1 | cut -d' ' -f1))"; return 0; fi
  python3 -m venv /tmp/aws-venv
  /tmp/aws-venv/bin/pip install --quiet --require-hashes --only-binary=:all: -r .github/ci/ec2-runner/requirements-awscli.txt
  sudo ln -sf /tmp/aws-venv/bin/aws /usr/local/bin/aws
  echo "PASS: the AWS CLI ($(aws --version 2>&1 | cut -d' ' -f1))"
}

# ── the sets ──
# snapshots — every golden snapshot of every region (one JSON array:
# name, region, state, createdAt, the pc-golden-* tags as an object).
snapshots() {
  local r
  for r in $(vms | while read -r v; do region "$v"; done | sort -u); do
    L "$r" get-instance-snapshots --query 'instanceSnapshots[]' \
      | jq --arg r "$r" '[.[] | select(any(.tags[]?; .key == "portcullis-ci" and .value == "ha-vm-golden"))
          | {name, region: $r, state, createdAt, fromInstanceName, t: ([.tags[]? | select(.key | startswith("pc-golden-")) | {(.key | ltrimstr("pc-golden-")): .value}] | add // {})}]'
  done | jq -s 'add // []'
}

# sets <snapshots json> — the sets, newest first: {set, complete, created, infra, k3s, commit, vms: {vm: snapshot}}.
sets() {
  jq --argjson want "$(vms | jq -R . | jq -s .)" '
    group_by(.t.set) | map({set: .[0].t.set, created: (map(.createdAt | tostring) | min),
      infra: .[0].t.infra, k3s: .[0].t.k3s, commit: .[0].t.commit,
      vms: (map({(.t.vm): .}) | add),
      states: map(.state)})
    | map(. + {complete: ((.vms | keys) == $want and all(.states[]; . == "available")
        and ([.vms[] | .t.infra] | unique | length) == 1 and ([.vms[] | .t.set] | unique | length) == 1)})
    | sort_by(.set) | reverse' <<<"$1"
}

# pick <sets json> <infra> <k3s> — the newest complete set of this infra and k3s, or "" with the reason on stderr.
pick() {
  local s
  s="$(jq -c --arg i "$2" --arg k "$3" '[.[] | select(.complete and .infra == $i and .k3s == $k)][0] // empty' <<<"$1")"
  if [ -z "$s" ]; then
    if [ "$(jq '[.[] | select(.complete)] | length' <<<"$1")" = 0 ]; then echo "no complete golden set" >&2
    else echo "no complete golden set of this harness and k3s pin (newest: $(jq -r '[.[] | select(.complete)][0] | "\(.set) of \(.commit[0:12])"' <<<"$1"); run vm_base=refresh)" >&2; fi
    return 0
  fi
  printf '%s\n' "$s"
}

this_stamp() { bash "$SETUP" keep-stamp; }

# ── save ──
save_hold() { vm "$1" 'sudo e2e-ha-host hold'; }
save_stop() { L "$(region "$1")" stop-instance --instance-name "$(inst "$1")" >/dev/null; wait_state "$1" stopped 60; }
save_snap() {
  local r n s
  r="$(region "$1")"; n="$(inst "$1")"; s="$n-golden-$SET"
  # Tag values: Lightsail allows letters, digits, spaces and + - = . _ : / @.
  L "$r" create-instance-snapshot --instance-name "$n" --instance-snapshot-name "$s" --tags \
    key=portcullis-ci,value=ha-vm-golden "key=pc-golden-set,value=$SET" "key=pc-golden-vm,value=$1" \
    "key=pc-golden-commit,value=$(jq -r .commit <<<"$STAMP")" "key=pc-golden-infra,value=$(jq -r .infra <<<"$STAMP")" \
    "key=pc-golden-k3s,value=$(jq -r .k3s <<<"$STAMP" | tr -c 'A-Za-z0-9+=._:/@ \n-' _)" \
    "key=pc-golden-code,value=$(jq -r .code <<<"$STAMP")" >/dev/null
  local i st=""
  for i in $(seq 1 270); do
    st="$(L "$r" get-instance-snapshot --instance-snapshot-name "$s" --query instanceSnapshot.state --output text 2>/dev/null || echo missing)"
    [ "$st" = available ] && return 0
    [ "$st" = error ] && fail "$s: the snapshot failed"
    sleep 10
  done
  fail "$s isn't available after 45 min ($st)"
}
save_start() { L "$(region "$1")" start-instance --instance-name "$(inst "$1")" >/dev/null; wait_state "$1" running 60; }

ssh_back() { # ssh_back <vm>: answers over SSH (host key pinned), within 10 min
  local i
  ssh -F "$D/ssh_config" -O exit "$1" >/dev/null 2>&1 || true
  for i in $(seq 1 60); do vmq "$1" true 2>/dev/null && return 0; sleep 10; done
  fail "$1 doesn't answer over SSH 10 min after its start"
}
light() { vmq "$1" 'sudo e2e-ha-host light'; }

wait_healthy() { # wait_healthy <minutes>
  local i
  for i in $(seq 1 $(( $1 * 2 ))); do
    bash "$SETUP" healthy && return 0
    sleep 30
  done
  return 1
}

save() {
  check_map
  bash "$SETUP" healthy || fail "the install isn't a healthy HA install: no golden set from it"
  STAMP="$(this_stamp)"
  SET="$(date -u +%Y%m%dT%H%M%SZ)-$(jq -r '.commit[0:7]' <<<"$STAMP")"
  export STAMP SET
  note "making golden set $SET ($(jq -r '.commit[0:12]' <<<"$STAMP"))"
  # The firewalls (they hold addresses: vm1's 0700 dir only), for a restore
  # that finds an instance gone.
  local v
  for v in $(vms); do
    L "$(region "$v")" get-instance-port-states --instance-name "$(inst "$v")" --query portStates
  done | jq -s --argjson n "$(vms | jq -R . | jq -s .)" '[$n, .] | transpose | map({(.[0]): .[1]}) | add' \
    | vm vm1 'umask 077; mkdir -p ~/e2e-ha && cat > ~/e2e-ha/golden-ports.json'
  # The tracked files of this commit (keep-up removes the ones a later
  # commit no longer tracks from the restored tree).
  git ls-files | vm vm1 'cat > ~/e2e-ha/files.txt'
  local t0; t0=$(date +%s)
  # shellcheck disable=SC2046
  each save_hold $(vms) || fail "a VM's next boot couldn't be held"
  # shellcheck disable=SC2046
  each save_stop $(vms) || fail "a VM didn't stop"
  # shellcheck disable=SC2046
  each save_snap $(vms) || { prune_set "$SET"; fail "a snapshot failed (this set's snapshots deleted)"; }
  note "snapshots of set $SET: $(( $(date +%s) - t0 )) s (hold, stop, snapshot)"
  t0=$(date +%s)
  # shellcheck disable=SC2046
  each save_start $(vms) || fail "a VM didn't start again"
  # shellcheck disable=SC2046
  each ssh_back $(vms) || fail "a VM didn't come back"
  # shellcheck disable=SC2046
  each light $(vms) || fail "a VM couldn't be lit"
  if ! wait_healthy 25; then
    prune_set "$SET"
    fail "the cold start from the held state isn't healthy within 25 min: set $SET deleted (a restore would start the same way)"
  fi
  note "set $SET: the cold start is healthy after $(( $(date +%s) - t0 )) s; kept"
  prune
}

# ── restore ──
rs_one() {
  local r n az bundle snap ports sip i
  r="$(region "$1")"; n="$(inst "$1")"
  snap="$(jq -r --arg v "$1" '.vms[$v].name' <<<"$PICK")"
  [ -n "$snap" ] && [ "$snap" != null ] || fail "$1: no snapshot in the set"
  local info; info="$(L "$r" get-instance --instance-name "$n" --query instance 2>/dev/null || true)"
  [ -n "$info" ] || fail "$1 ($n) doesn't exist: make it again from $snap by hand (docs/operations/testing.md), then restore"
  jq -e '.isStaticIp == true' <<<"$info" >/dev/null || fail "$1 ($n) has no static IP: .github/ci/e2e-ha-vm-golden.sh static-ips first"
  az="$(jq -r .location.availabilityZone <<<"$info")"; bundle="$(jq -r .bundleId <<<"$info")"
  sip="$(L "$r" get-static-ips --query staticIps | jq -r --arg n "$n" '[.[] | select(.attachedTo == $n) | .name][0] // empty')"
  [ -n "$sip" ] || fail "$1 ($n): its static IP's name can't be read"
  ports="$(L "$r" get-instance-port-states --instance-name "$n" --query portStates)"
  (umask 077; printf '%s\n' "$ports" > "$D/golden-ports-$1.json")
  jq -e 'type == "array" and length > 0' <<<"$ports" >/dev/null || fail "$1: no firewall rules to put back"
  echo "$1: deleting $n (static IP $sip, zone $az, bundle $bundle)"
  L "$r" delete-instance --instance-name "$n" >/dev/null
  for i in $(seq 1 60); do L "$r" get-instance --instance-name "$n" >/dev/null 2>&1 || break; sleep 5; done
  echo "$1: making $n from $snap"
  local ok=""
  for i in $(seq 1 30); do
    if L "$r" create-instances-from-snapshot --instance-names "$n" --availability-zone "$az" --instance-snapshot-name "$snap" \
        --bundle-id "$bundle" --ip-address-type dualstack --tags key=portcullis-ci,value=ha-vm >/dev/null 2>"$D/golden-create-$1.err"; then ok=1; break; fi
    sleep 10
  done
  [ -n "$ok" ] || { sed -E 's/[0-9]{12}/<account>/g' "$D/golden-create-$1.err" | tail -3; fail "$1: $n couldn't be made from $snap"; }
  wait_state "$1" running 60
  L "$r" attach-static-ip --static-ip-name "$sip" --instance-name "$n" >/dev/null
  for i in $(seq 1 30); do
    [ "$(L "$r" get-instance --instance-name "$n" --query instance.isStaticIp --output text)" = True ] && break
    sleep 5
  done
  jq -c '[.[] | {fromPort, toPort, protocol} + (if .cidrs then {cidrs} else {} end) + (if .ipv6Cidrs then {ipv6Cidrs} else {} end)
      + (if .cidrListAliases then {cidrListAliases} else {} end)]' "$D/golden-ports-$1.json" > "$D/golden-portinfos-$1.json"
  L "$r" put-instance-public-ports --instance-name "$n" --port-infos "file://$D/golden-portinfos-$1.json" >/dev/null
  echo "$1: $n made from $snap, static IP and firewall back"
}

# hostkeys <vm> — every host key the VM offers is in the pinned known_hosts under its address.
hostkeys() {
  local pub got want
  pub="$(field "$1" public)"
  got="$(ssh-keyscan -T 10 -t ed25519,ecdsa,rsa "$pub" 2>/dev/null | awk '{print $2, $3}' | sort -u)"
  [ -n "$got" ] || fail "$1 offers no host key"
  want="$(awk -v p="$pub" '$1 == p || $1 ~ "(^|,)" p "(,|$)" {print $2, $3}' "$D/known_hosts" | sort -u)"
  [ -z "$(comm -23 <(printf '%s\n' "$got") <(printf '%s\n' "$want"))" ] \
    || fail "$1: the restored VM's host keys aren't the pinned ones (E2E_HA_VM_KNOWN_HOSTS): refusing it"
  echo "$1: host keys = the pinned ones"
}

private_now() { L "$(region "$1")" get-instance --instance-name "$(inst "$1")" --query instance.privateIpAddress --output text; }

lan_shim() {
  local v cur pk
  declare -A now key
  for v in $(vms); do
    cur="$(private_now "$v")"
    [[ "$cur" =~ ^[0-9.]+$ ]] || fail "$v: its private address can't be read"
    echo "::add-mask::$cur"
    now[$v]="$cur"
    printf '%s\n' "$cur" >> "$D/golden-addresses"
  done
  [ -z "${GITHUB_ENV:-}" ] || echo "REDACT_ADDRESSES=$(tr '\n' ' ' < "$D/golden-addresses")${REDACT_ADDRESSES:-}" >> "$GITHUB_ENV"
  for v in $(vms); do
    vmq "$v" 'cat > /tmp/e2elan && sudo install -m 0755 /tmp/e2elan /usr/local/sbin/e2elan && rm -f /tmp/e2elan' < tests/e2e/ha/vm-lan.sh
    pk="$(vmq "$v" 'sudo e2elan keygen')"
    [[ "$pk" =~ ^[A-Za-z0-9+/]{43}=$ ]] || fail "$v: no shim key"
    key[$v]="$pk"
  done
  local site p changed=0
  for v in $(vms); do [ "$(field "$v" private)" = "${now[$v]}" ] || changed=$((changed + 1)); done
  for v in $(vms); do
    site="$(field "$v" site)"
    {
      printf 'self %s %s\n' "$(field "$v" private)" "${now[$v]}"
      for p in $(vms); do
        [ "$p" != "$v" ] && [ "$(field "$p" site)" = "$site" ] || continue
        printf 'peer %s %s %s\n' "${key[$p]}" "$(field "$p" private)" "${now[$p]}"
      done
    } | vmq "$v" 'sudo e2elan set'
  done
  note "LAN shim: $changed of 4 private addresses changed; the inventory's are routed over e2elan"
}

trust_again() {
  # Pebble keeps its state in memory: after the boot it has a new root.
  # Every host trusts it again (beside the old one), and the job gets core's
  # chain and Pebble's TLS CA back (the drills read them from $D).
  local i
  for i in $(seq 1 30); do vm vm1 'curl -fsk https://127.0.0.1:15443/roots/0' > "$D/pebble-root.crt" 2>/dev/null && break; sleep 5; done
  openssl x509 -noout -in "$D/pebble-root.crt" || fail "Pebble's root didn't come after the restore"
  for v in $(vms); do
    vm "$v" 'sudo install -m 0644 /dev/stdin /usr/local/share/ca-certificates/e2e-ha-pebble-root-2.crt && sudo update-ca-certificates >/dev/null 2>&1' < "$D/pebble-root.crt"
  done
  vm vm1 'cat ~/e2e-ha/pebble/ca.crt' > "$D/pebble-tls-ca.crt"
  vm vm1 'cat ~/portcullis/certs/ca-chain.crt' > "$D/core-root.crt"
}

restore() {
  check_map
  local snaps all why t0
  snaps="$(snapshots)"; all="$(sets "$snaps")"
  STAMP="$(this_stamp)"
  PICK="$(pick "$all" "$(jq -r .infra <<<"$STAMP")" "$(jq -r .k3s <<<"$STAMP" | tr -c 'A-Za-z0-9+=._:/@ \n-' _)" 2>"$D/golden-why")"
  if [ -z "$PICK" ]; then
    why="$(cat "$D/golden-why")"; note "vm_base=golden: $why — the fresh install instead"; return 0
  fi
  export PICK
  note "restoring golden set $(jq -r .set <<<"$PICK") (commit $(jq -r '.commit[0:12]' <<<"$PICK"))"
  t0=$(date +%s)
  # shellcheck disable=SC2046
  each rs_one $(vms) || fail "the restore of a VM failed (see above); the set is untouched: run it again"
  note "instances made again from the set: $(( $(date +%s) - t0 )) s"
  local v
  # shellcheck disable=SC2046
  each ssh_back $(vms) || fail "a restored VM doesn't answer over SSH with its pinned host key"
  for v in $(vms); do hostkeys "$v"; done
  lan_shim
  # shellcheck disable=SC2046
  each light $(vms) || fail "a restored VM couldn't be lit"
  if ! wait_healthy 25; then
    note "vm_base=golden: the restored install isn't healthy within 25 min — the fresh install instead (the VMs keep the LAN shim)"
    return 0
  fi
  trust_again
  jq -r '"\(.set) of \(.commit[0:12])"' <<<"$PICK" > "$D/golden-restored"
  note "golden set $(jq -r .set <<<"$PICK"): restored and healthy after $(( $(date +%s) - t0 )) s"
}

# ── prune ──
prune_set() { # prune_set <set>: every snapshot of that set
  local snaps
  snaps="$(snapshots)"
  jq -r --arg s "$1" '.[] | select(.t.set == $s) | "\(.region) \(.name)"' <<<"$snaps" | while read -r r n; do
    L "$r" delete-instance-snapshot --instance-snapshot-name "$n" >/dev/null && echo "golden: deleted $n"
  done
}

prune() {
  check_map
  local snaps all keep now
  snaps="$(snapshots)"; all="$(sets "$snaps")"
  keep="$(jq -c --argjson k "$KEEP_SETS" '[.[] | select(.complete) | .set][0:$k]' <<<"$all")"
  now="$(date -u +%s)"
  jq -r --argjson keep "$keep" --argjson now "$now" '.[] | select(.t.set as $s | ($keep | index($s)) == null)
      | select(.complete or ((.createdAt | tostring | sub("\\.[0-9]+"; "") | sub("(?<z>[+-][0-9]{2}:[0-9]{2}|Z)$"; "Z") | fromdateiso8601? // 0) < ($now - 86400)))
      | "\(.region) \(.name)"' <<<"$snaps" \
    | while read -r r n; do L "$r" delete-instance-snapshot --instance-snapshot-name "$n" >/dev/null && echo "golden: deleted $n"; done
  note "golden sets kept: $(jq -r 'join(", ")' <<<"$keep")"
}

# ── plan (dry run of restore) ──
plan() {
  check_map
  local snaps all p v info
  snaps="$(snapshots)"; all="$(sets "$snaps")"
  echo "golden sets (newest first):"
  jq -r '.[] | "  \(.set): \(if .complete then "complete" else "incomplete" end), commit \(.commit[0:12] // "?"), infra \(.infra // "?")"' <<<"$all"
  STAMP="$(this_stamp)"
  p="$(pick "$all" "$(jq -r .infra <<<"$STAMP")" "$(jq -r .k3s <<<"$STAMP" | tr -c 'A-Za-z0-9+=._:/@ \n-' _)" 2>&1 >/dev/null || true)"
  PICK="$(pick "$all" "$(jq -r .infra <<<"$STAMP")" "$(jq -r .k3s <<<"$STAMP" | tr -c 'A-Za-z0-9+=._:/@ \n-' _)" 2>/dev/null)"
  if [ -z "$PICK" ]; then echo "restore would take no set: $p (a fresh install)"; return 0; fi
  echo "restore would take set $(jq -r .set <<<"$PICK") (commit $(jq -r '.commit[0:12]' <<<"$PICK")) for this checkout (infra $(jq -r .infra <<<"$STAMP"))"
  for v in $(vms); do
    info="$(L "$(region "$v")" get-instance --instance-name "$(inst "$v")" --query instance 2>/dev/null || true)"
    if [ -z "$info" ]; then echo "  $v: $(inst "$v") MISSING: restore would refuse"; continue; fi
    printf '  %s: delete %s (%s, %s, static IP %s, %s firewall rules), make it from %s, attach the static IP, put the firewall back\n' \
      "$v" "$(inst "$v")" "$(jq -r .location.availabilityZone <<<"$info")" "$(jq -r .bundleId <<<"$info")" \
      "$(jq -r 'if .isStaticIp then "yes" else "NONE: restore would refuse" end' <<<"$info")" \
      "$(L "$(region "$v")" get-instance-port-states --instance-name "$(inst "$v")" --query 'length(portStates)' --output text)" \
      "$(jq -r --arg v "$v" '.vms[$v].name' <<<"$PICK")"
  done
  echo "  then: host keys checked against known_hosts, the LAN shim for the new private addresses, every VM lit, healthy within 25 min, keep-check → up"
}

# ── static IPs (admin, once) ──
static_ips() {
  check_map
  local v r n info
  for v in $(vms); do
    r="$(region "$v")"; n="$(inst "$v")"
    info="$(L "$r" get-instance --instance-name "$n" --query instance)"
    if jq -e '.isStaticIp' <<<"$info" >/dev/null; then echo "static-ips: $n has one"; continue; fi
    L "$r" allocate-static-ip --static-ip-name "$n-ip" >/dev/null
    L "$r" attach-static-ip --static-ip-name "$n-ip" --instance-name "$n" >/dev/null
    echo "static-ips: $n-ip attached to $n (its public address changed: update the inventory, known_hosts and the firewalls)"
  done
}

case "${1:-}" in
  tools) tools ;;
  save) save ;;
  restore) restore ;;
  prune) prune ;;
  plan) plan ;;
  static-ips) static_ips ;;
  sets) check_map; sets "$(snapshots)" ;;
  *) echo "usage: $0 tools|save|restore|prune|plan|static-ips|sets" >&2; exit 2 ;;
esac
