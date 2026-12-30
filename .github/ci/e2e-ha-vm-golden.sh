#!/usr/bin/env bash
# e2e-ha-vm golden snapshots (ci.yml job e2e-ha-vm, input vm_base; speed-up:
# a restore instead of the ~45 min reset + install). The four test VMs are
# EC2 instances tagged portcullis-ci=ha-vm and pc-ha-vm=<vm> (made by an
# admin: .github/ci/ec2-runner/ha-vms.sh), vm1-vm3 in us-west-2 and vm4 in
# us-east-2, each with a fixed private address and an Elastic IP. AWS access
# is keyless (GitHub OIDC, role AWS_CI_HA_VM_ROLE_ARN, policy
# .github/ci/ec2-runner/aws/policy-ha-vm.json: snapshots only of instances
# tagged ha-vm, tagged portcullis-ci=ha-vm-golden AT CREATION; the root
# volume replaced only on those instances and only from such snapshots;
# stop / start of those instances; nothing else, no standalone tagging).
#
#   tools      the AWS CLI (pip, hashed: .github/ci/ec2-runner/requirements-awscli.txt)
#   save       (vm_base=refresh, after a fresh install) a new golden set:
#              the install healthy; the fake zone's records saved on vm1
#              (it keeps them in memory); every VM's next boot held dark
#              (e2e-ha-host hold: nothing starts, the node cut); the four
#              stopped together (a clean shutdown); one EBS snapshot of each
#              root volume (CreateSnapshots of the instance), tagged with the
#              set, the VM, this commit and the keep stamp's parts (infra,
#              k3s, code); the VMs started again at once (a snapshot is the
#              volume at its start), lit and healthy again (the cold start a
#              restore makes, proven before the set counts: an unhealthy one
#              deletes its snapshots and fails); every snapshot completed;
#              then prune
#   restore    (vm_base=golden) the newest complete set whose infra and k3s
#              match this checkout, else none (fresh, said in the summary):
#              per VM (in parallel) its root volume replaced in place from
#              its snapshot (EC2 CreateReplaceRootVolumeTask, the replaced
#              volume deleted): the same instance, private address, Elastic
#              IP and host keys, so the inventory and the pinned known_hosts
#              stay valid; the host keys checked anyway (a mismatch fails);
#              the fake zone's records put back, every VM lit; healthy
#              within 25 min; the front door's ACME account made again at
#              the restarted Pebble (below) → $D/golden-restored (then
#              keep-check says `up`: this checkout's images and code go up
#              onto it)
#   restore-vms <vm>…  the host-care e2e's fallback (e2e-hostcare-vm.sh
#              golden): only the named VMs' root volumes replaced from that
#              set, host keys checked, nothing lit → $D/golden-replaced
#   prune      keep the newest complete set and the one before; delete
#              every other golden snapshot (incomplete sets once a day old)
#   plan       a dry run of restore: read-only AWS calls; prints the set it
#              would take (or why none), and per VM what it would do — no
#              address, no id (tests/test_ha_vm_golden.sh runs it against
#              a fake aws)
#   sets       the sets (JSON)
#
# vm1's fixtures keep their state in memory, and a restore boots vm1: the
# fake zone comes back empty (its records are saved with the set and put
# back before anything starts) and Pebble forgets every account, with new,
# random account URLs on a new registration. The front door's stored
# account then gets accountDoesNotExist, and a certificate of another
# account is never renewed on its own (it waits for the CAA flip). So the
# restore drops the stale Pebble account from frontdoor-acme and runs the
# CLI's own flip (dns_frontdoor_account_uri registers the new account,
# dns_flip_main_account relaxes, settles, orders and re-pins), as ha
# enable's step 9 does on a fresh install.
#
# Nothing here prints an address, an instance's or a snapshot's id or the
# account: VM names and the set id only.
set -euo pipefail
cd "$(dirname "$0")/../.."
D="${E2E_HA_VM_DIR:-${RUNNER_TEMP:-/tmp}/ha-vm}"
SETUP=.github/ci/e2e-ha-vm-setup.sh
KEEP_SETS=2
VMS="vm1 vm2 vm3 vm4"
fail() { echo "FAIL: $*" >&2; exit 1; }
note() { echo "golden: $*" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"; }
vms() { printf '%s\n' $VMS; }
region() { case "$1" in vm4) echo "${E2E_HA_VM_EDGE_REGION:-us-east-2}" ;; vm[123]) echo "${E2E_HA_VM_MAIN_REGION:-us-west-2}" ;; *) fail "no VM $1" ;; esac; }
regions() { for v in $VMS; do region "$v"; done | sort -u; }
E() { local r="$1"; shift; aws ec2 --region "$r" --output json "$@" </dev/null; }
vm() { local h="$1"; shift; ssh -F "$D/ssh_config" "$h" "$@"; }
vmq() { local h="$1"; shift; ssh -F "$D/ssh_config" -o ControlMaster=no -o ControlPath=none "$h" "$@"; }
inv() { jq -er "$1" "$D/inventory.json"; }
field() { inv ".vms[] | select(.vm == \"$1\") | .$2"; }

# resolve — every VM's instance id (exactly one live instance with its tags),
# into $D/golden-iid-<vm> (0600); run first, in the main shell, so a VM
# missing or doubled fails before anything is touched. iid <vm> reads it.
resolve() {
  local v out n
  mkdir -p "$D"
  for v in ${RESOLVE_VMS:-$VMS}; do
    out="$(E "$(region "$v")" describe-instances --filters Name=tag:portcullis-ci,Values=ha-vm "Name=tag:pc-ha-vm,Values=$v" \
      Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId')"
    n="$(jq length <<<"$out")"
    [ "$n" = 1 ] || fail "$v: $n instances tagged portcullis-ci=ha-vm, pc-ha-vm=$v (want 1: .github/ci/ec2-runner/ha-vms.sh)"
    (umask 077; jq -r '.[0]' <<<"$out" > "$D/golden-iid-$v")
  done
}
iid() { [ -s "$D/golden-iid-$1" ] || fail "$1: no instance id (resolve first)"; cat "$D/golden-iid-$1"; }
state() { E "$(region "$1")" describe-instances --instance-ids "$(iid "$1")" --query 'Reservations[0].Instances[0].State.Name' --output text; }
# wait_state <vm> <state> [<tries of 10 s>]
wait_state() {
  local i s=""
  for i in $(seq 1 "${3:-60}"); do
    s="$(state "$1" 2>/dev/null || echo unknown)"
    [ "$s" = "$2" ] && return 0
    sleep 10
  done
  fail "$1 isn't $2 (it is $s)"
}

each() { # each <fn> <vm>…: fn on every VM in parallel, every failure named
  local fn="$1" pids=() names=() rc=0 i; shift
  mkdir -p "$D"
  for h in "$@"; do "$fn" "$h" > "$D/golden-$fn-$h.log" 2>&1 & pids+=($!); names+=("$h"); done
  for i in "${!pids[@]}"; do
    if ! wait "${pids[$i]}"; then rc=1; echo "::group::$fn ${names[$i]}: failed"; sed -E 's/[0-9]{12}/<account>/g; s/(i|vol|snap|replacevol)-[0-9a-f]{8,}/<id>/g' "$D/golden-$fn-${names[$i]}.log" | tail -30; echo "::endgroup::"; fi
  done
  return $rc
}

tools() {
  if command -v aws >/dev/null 2>&1; then echo "PASS: the AWS CLI ($(aws --version 2>&1 | cut -d' ' -f1))"; return 0; fi
  python3 -m venv /tmp/aws-venv
  /tmp/aws-venv/bin/pip install --quiet --require-hashes --only-binary=:all: -r .github/ci/ec2-runner/requirements-awscli.txt
  sudo ln -sf /tmp/aws-venv/bin/aws /usr/local/bin/aws
  echo "PASS: the AWS CLI ($(aws --version 2>&1 | cut -d' ' -f1))"
}

# ── the sets ──
# snapshots — every golden snapshot of every region (one JSON array: id,
# region, state, createdAt, the pc-golden-* tags as an object).
snapshots() {
  local r
  for r in $(regions); do
    E "$r" describe-snapshots --owner-ids self --filters Name=tag:portcullis-ci,Values=ha-vm-golden --query 'Snapshots[]' \
      | jq --arg r "$r" '[.[] | {id: .SnapshotId, region: $r, state: (if .State == "completed" then "available" else .State end), createdAt: .StartTime,
          t: ([.Tags[]? | select(.Key | startswith("pc-golden-")) | {(.Key | ltrimstr("pc-golden-")): .Value}] | add // {})}]'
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


# ── vm1's fixtures (the fake zone, Pebble) ──
zone_api() { # zone_api <json on stdin> — the fake zone's API on vm1 (its JSON answer)
  # shellcheck disable=SC2029  # the address is expanded here
  vm vm1 "curl -fsS --max-time 20 -X POST -H 'Content-Type: application/json' --data-binary @- http://$(field vm1 private):8054/"
}
# zone_settled — the front door has nothing pending and the fake zone's A
# records at the apex and * are exactly the addresses its status publishes
# (it writes them at its own pace, one change a minute, after ha enable).
zone_settled() {
  local st zone d
  d="$(inv .domain)"
  st="$(vm vm1 "sudo k3s kubectl -n portcullis get configmap frontdoor-status -o jsonpath='{.data.status\\.json}'" 2>/dev/null)" || return 1
  zone="$(jq -cn --arg z "$d." '{op: "get", zone: $z, token: "e2e-golden"}' | zone_api 2>/dev/null)" || return 1
  jq -e -n --argjson st "$st" --argjson zone "$zone" --arg d "$d" '
    ($st.names // {}) as $n | ($n[$d].addresses // [] | sort) as $want
    | ($want | length) > 0 and ([$n[]? | .pending // empty] | length) == 0
    and (($n["*." + $d].addresses // []) | sort) == $want
    and ([$zone.records[] | select(.type == "A" and .name == "@") | .data] | sort) == $want
    and ([$zone.records[] | select(.type == "A" and .name == "*") | .data] | sort) == $want' >/dev/null 2>&1
}
zone_save() {
  local out i
  local tries="${E2E_GOLDEN_SETTLE_TRIES:-150}"  # 10 s apart: 25 min (seen: no nodeadm cluster snapshot for the front door for 12 min after ha enable; tests/test_ha_vm_golden.sh: fewer)
  for i in $(seq 1 "$tries"); do zone_settled && break; [ "$i" = "$tries" ] && fail "the front door's records didn't settle in the fake zone within $((tries * 10)) s"; sleep 10; done
  out="$(jq -cn --arg z "$(inv .domain)." '{op: "get", zone: $z, token: "e2e-golden"}' | zone_api)" || fail "the fake zone on vm1 doesn't answer"
  jq -e '(.records | length) > 0 and (.error // "") == ""' <<<"$out" >/dev/null || fail "the fake zone holds no record of the domain: nothing to save"
  printf '%s\n' "$out" | vm vm1 'umask 077; cat > ~/e2e-ha/golden-zone.json'
  echo "golden: the fake zone's $(jq '.records | length' <<<"$out") records saved"
}
zone_back() {
  local i out="" saved
  saved="$(vm vm1 'cat ~/e2e-ha/golden-zone.json 2>/dev/null')" || true
  jq -e '(.records | length) > 0' <<<"$saved" >/dev/null 2>&1 || fail "the set holds no saved fake zone (~/e2e-ha/golden-zone.json on vm1)"
  for i in $(seq 1 36); do
    out="$(jq -cn --arg z "$(inv .domain)." '{op: "get", zone: $z, token: "e2e-golden"}' | zone_api 2>/dev/null)" && break
    sleep 5
  done
  [ -n "$out" ] || fail "the fake zone on vm1 doesn't answer after the restore"
  if [ "$(jq '.records | length' <<<"$out")" != 0 ]; then note "the fake zone already holds records: left as it is"; return 0; fi
  out="$(jq -c --arg z "$(inv .domain)." '{op: "append", zone: $z, token: "e2e-golden", records: .records}' <<<"$saved" | zone_api)" \
    || fail "the fake zone's records couldn't be put back"
  jq -e '(.error // "") == ""' <<<"$out" >/dev/null || fail "the fake zone refused its records: $(jq -r .error <<<"$out")"
  note "the fake zone's $(jq '.records | length' <<<"$saved") records put back"
}
pebble_account_again() {
  # The stale account (AccountKeyFor: frontdoor-<host:port, : as ->-<8 hex
  # of sha256 of the CA URL>) out of frontdoor-acme, then the CLI's flip.
  local priv ca key rc=0 i
  priv="$(field vm1 private)"; ca="https://$priv:14443/dir"
  key="frontdoor-$priv-14443-$(printf '%s' "$ca" | sha256sum | cut -c1-8)"
  # shellcheck disable=SC2029  # the key is expanded here
  vm vm1 "sudo k3s kubectl -n portcullis get secret frontdoor-acme -o json | jq -e --arg k '$key' '.data | has(\$k)' >/dev/null \
    && sudo k3s kubectl -n portcullis patch secret frontdoor-acme --type=json -p '[{\"op\": \"remove\", \"path\": \"/data/$key\"}]' >/dev/null" \
    || fail "the front door's Pebble account isn't in frontdoor-acme"
  vm vm1 'cat > ~/e2e-ha/golden-flip.sh && chmod 700 ~/e2e-ha/golden-flip.sh' <<'EOF'
#!/bin/bash
# e2e-ha-vm golden restore: the CLI's own CAA account flip (ha enable step 9's), run from its libraries.
set -euo pipefail
set -a; . ~/e2e-ha/env; set +a
cd ~/portcullis
PORTCULLIS_HOME="$PWD" PORTCULLIS_LIB="$PWD/scripts/lib" PORTCULLIS_ROOT="$PWD" PORTCULLIS_CALLER_PWD="$PWD"
libs="$(sed -n 's/^for _lib in \(.*\); do$/\1/p' portcullis)"
[ -n "$libs" ] || { echo "the CLI's library list wasn't found" >&2; exit 3; }
for _lib in $libs; do . "$PORTCULLIS_LIB/$_lib.sh"; done
need_env
uri="$(dns_frontdoor_account_uri)"
dns_flip_main_account "$uri"
EOF
  for i in 1 2; do
    rc=0
    # shellcheck disable=SC2088  # the remote shell expands ~
    vm vm1 '~/e2e-ha/golden-flip.sh' > "$D/golden-flip.log" 2>&1 || rc=$?
    sed -E 's#https?://[^ ]*/my-account/[0-9a-f]+#<account>#g' "$D/golden-flip.log" | tail -8
    [ "$rc" = 1 ] || break
    echo "golden: the flip isn't settled yet: once more"
  done
  [ "$rc" = 0 ] || fail "the front door's CAA account flip after the restore failed ($rc)"
  note "the front door's ACME account made again at the restarted Pebble, its certificate ordered and the CAA re-pinned"
}

# ── save ──
save_hold() { vm "$1" 'sudo e2e-ha-host hold'; }
save_stop() { E "$(region "$1")" stop-instances --instance-ids "$(iid "$1")" >/dev/null; wait_state "$1" stopped 60; }
save_snap() {
  local tags
  # The k3s pin's characters kept to one safe set (restore and plan compare it the same way).
  tags="$(jq -cn --arg set "$SET" --arg vm "$1" --arg c "$(jq -r .commit <<<"$STAMP")" --arg i "$(jq -r .infra <<<"$STAMP")" \
    --arg k "$(jq -r .k3s <<<"$STAMP" | tr -c 'A-Za-z0-9+=._:/@ \n-' _)" --arg code "$(jq -r .code <<<"$STAMP")" \
    '[{ResourceType: "snapshot", Tags: [{Key: "portcullis-ci", Value: "ha-vm-golden"}, {Key: "pc-golden-set", Value: $set},
      {Key: "pc-golden-vm", Value: $vm}, {Key: "pc-golden-commit", Value: $c}, {Key: "pc-golden-infra", Value: $i},
      {Key: "pc-golden-k3s", Value: $k}, {Key: "pc-golden-code", Value: $code}]}]')"
  E "$(region "$1")" create-snapshots --instance-specification "InstanceId=$(iid "$1"),ExcludeBootVolume=false" \
    --tag-specifications "$tags" --query 'Snapshots[].SnapshotId' > "$D/golden-snap-$1.json"
  [ "$(jq length "$D/golden-snap-$1.json")" = 1 ] || fail "$1: want one snapshot (the root volume), got $(jq length "$D/golden-snap-$1.json")"
  echo "$1: snapshot of set $SET started"
}
save_wait() { # this VM's snapshot of $SET completed (≤ 90 min; a first, full one took 65)
  local i st="" id errs=0
  id="$(jq -r '.[0]' "$D/golden-snap-$1.json")"
  for i in $(seq 1 540); do
    if st="$(E "$(region "$1")" describe-snapshots --snapshot-ids "$id" --query 'Snapshots[0].State' --output text 2>"$D/golden-wait-$1.err")"; then
      errs=0
    else
      errs=$((errs + 1)); st=unknown
      [ "$errs" -lt 6 ] || fail "$1: the snapshot's state can't be read ($(sed -E 's/[0-9]{12}/<account>/g' "$D/golden-wait-$1.err" | tail -1))"
    fi
    [ "$st" = completed ] && { echo "$1: snapshot completed"; return 0; }
    [ "$st" = error ] && fail "$1: the snapshot failed"
    sleep 10
  done
  fail "$1: the snapshot isn't completed after 90 min ($st)"
}
save_start() { E "$(region "$1")" start-instances --instance-ids "$(iid "$1")" >/dev/null; wait_state "$1" running 60; }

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
  resolve
  bash "$SETUP" healthy || fail "the install isn't a healthy HA install: no golden set from it"
  STAMP="$(this_stamp)"
  SET="$(date -u +%Y%m%dT%H%M%SZ)-$(jq -r '.commit[0:7]' <<<"$STAMP")"
  export STAMP SET
  note "making golden set $SET ($(jq -r '.commit[0:12]' <<<"$STAMP"))"
  # The tracked files of this commit (keep-up removes the ones a later
  # commit no longer tracks from the restored tree).
  git ls-files | vm vm1 'cat > ~/e2e-ha/files.txt'
  zone_save
  local t0; t0=$(date +%s)
  # shellcheck disable=SC2046
  each save_hold $(vms) || fail "a VM's next boot couldn't be held"
  # shellcheck disable=SC2046
  each save_stop $(vms) || fail "a VM didn't stop"
  # shellcheck disable=SC2046
  each save_snap $(vms) || { prune_set "$SET"; fail "a snapshot couldn't be started (this set's snapshots deleted)"; }
  note "set $SET: held, stopped, snapshots started: $(( $(date +%s) - t0 )) s"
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
  note "set $SET: the cold start is healthy after $(( $(date +%s) - t0 )) s"
  t0=$(date +%s)
  # shellcheck disable=SC2046
  each save_wait $(vms) || { prune_set "$SET"; fail "a snapshot didn't complete (this set's snapshots deleted)"; }
  note "set $SET: snapshots completed $(( $(date +%s) - t0 )) s later; kept"
  prune
}

# ── restore ──
rs_one() {
  local r id snap task i st=""
  r="$(region "$1")"; id="$(iid "$1")"
  snap="$(jq -r --arg v "$1" '.vms[$v].id' <<<"$PICK")"
  [ -n "$snap" ] && [ "$snap" != null ] || fail "$1: no snapshot in the set"
  st="$(state "$1")"
  case "$st" in
    running) ;;
    stopped) E "$r" start-instances --instance-ids "$id" >/dev/null; wait_state "$1" running 60 ;;
    *) wait_state "$1" running 60 ;;
  esac
  task="$(E "$r" create-replace-root-volume-task --instance-id "$id" --snapshot-id "$snap" --delete-replaced-root-volume \
    --tag-specifications '[{"ResourceType": "replace-root-volume-task", "Tags": [{"Key": "portcullis-ci", "Value": "ha-vm"}]}]' \
    --query ReplaceRootVolumeTask.ReplaceRootVolumeTaskId --output text)"
  [[ "$task" =~ ^replacevol- ]] || fail "$1: no replace-root-volume task"
  echo "$1: root volume being replaced from set $(jq -r .set <<<"$PICK")"
  for i in $(seq 1 120); do
    st="$(E "$r" describe-replace-root-volume-tasks --replace-root-volume-task-ids "$task" --query 'ReplaceRootVolumeTasks[0].TaskState' --output text 2>/dev/null || echo unknown)"
    case "$st" in
      succeeded) echo "$1: root volume replaced in place"; return 0 ;;
      failed|failed-detached|failing) fail "$1: the root volume replacement $st" ;;
    esac
    sleep 10
  done
  fail "$1: the root volume replacement isn't done after 20 min ($st)"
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
  local snaps all why t0
  snaps="$(snapshots)"; all="$(sets "$snaps")"
  STAMP="$(this_stamp)"
  PICK="$(pick "$all" "$(jq -r .infra <<<"$STAMP")" "$(jq -r .k3s <<<"$STAMP" | tr -c 'A-Za-z0-9+=._:/@ \n-' _)" 2>"$D/golden-why")"
  if [ -z "$PICK" ]; then
    why="$(cat "$D/golden-why")"; note "vm_base=golden: $why — the fresh install instead"; return 0
  fi
  export PICK
  resolve
  note "restoring golden set $(jq -r .set <<<"$PICK") (commit $(jq -r '.commit[0:12]' <<<"$PICK"))"
  t0=$(date +%s)
  # shellcheck disable=SC2046
  each rs_one $(vms) || fail "the restore of a VM failed (see above); the set is untouched: run it again"
  note "root volumes replaced from the set: $(( $(date +%s) - t0 )) s"
  local v
  # shellcheck disable=SC2046
  each ssh_back $(vms) || fail "a restored VM doesn't answer over SSH with its pinned host key"
  for v in $(vms); do hostkeys "$v"; done
  zone_back
  # shellcheck disable=SC2046
  each light $(vms) || fail "a restored VM couldn't be lit"
  if ! wait_healthy 25; then
    note "vm_base=golden: the restored install isn't healthy within 25 min — the fresh install instead"
    return 0
  fi
  trust_again
  pebble_account_again
  jq -r '"\(.set) of \(.commit[0:12])"' <<<"$PICK" > "$D/golden-restored"
  note "golden set $(jq -r .set <<<"$PICK"): restored and healthy after $(( $(date +%s) - t0 )) s"
}

# restore_vms <vm>… — the host-care e2e's fallback (e2e-hostcare-vm.sh
# golden) for the VMs it couldn't put back: only those root volumes
# replaced from the newest matching set (the same pick as restore), the
# host keys checked, no marker on them; nothing else — no zone, no light,
# no health (a set is a held, dark HA install: the next job's reset makes
# the VM fresh). The other VMs are never touched. No set → nothing changes
# (the VMs stay marked). The names replaced → $D/golden-replaced.
restore_vms() {
  local v seen=" " why
  [ $# -gt 0 ] || { echo "usage: $0 restore-vms <vm>…" >&2; exit 2; }
  for v in "$@"; do
    case " $VMS " in *" $v "*) ;; *) echo "FAIL: $v isn't one of $VMS" >&2; exit 2 ;; esac
    case "$seen" in *" $v "*) echo "FAIL: $v is named twice" >&2; exit 2 ;; esac
    seen="$seen$v "
  done
  mkdir -p "$D"; rm -f -- "$D/golden-replaced"
  STAMP="$(this_stamp)"
  PICK="$(pick "$(sets "$(snapshots)")" "$(jq -r .infra <<<"$STAMP")" "$(jq -r .k3s <<<"$STAMP" | tr -c 'A-Za-z0-9+=._:/@ \n-' _)" 2>"$D/golden-why")"
  if [ -z "$PICK" ]; then
    why="$(cat "$D/golden-why")"; note "restore-vms: $why — $* stay as they are"; return 0
  fi
  export PICK
  RESOLVE_VMS="$*" resolve
  note "restore-vms $*: from golden set $(jq -r .set <<<"$PICK")"
  each rs_one "$@" || fail "the root volume of a VM couldn't be replaced (see above)"
  each ssh_back "$@" || fail "a replaced VM doesn't answer over SSH with its pinned host key"
  for v in "$@"; do
    hostkeys "$v"
    vmq "$v" 'test ! -e /var/lib/e2e-hostcare-dirty' || fail "$v: the set's volume carries the host-care marker"
    # A keep stamp the set's volume may carry would let the next keep run
    # reuse a cluster that isn't there (keep-check reads vm1's): gone, so
    # that keep-check says full (vm1's own was removed by the host-care
    # job's keep-invalidate step).
    # shellcheck disable=SC2016  # expanded on the VM
    vmq "$v" 'rm -f -- "$HOME/e2e-ha/keep.json" && test ! -e "$HOME/e2e-ha/keep.json"' \
      || fail "$v: its keep stamp couldn't be removed"
  done
  printf '%s\n' "$*" > "$D/golden-replaced"
  note "restore-vms: $* replaced from set $(jq -r .set <<<"$PICK") (left dark: the next reset makes them fresh)"
}

# ── prune ──
prune_set() { # prune_set <set>: every snapshot of that set
  local snaps
  snaps="$(snapshots)"
  jq -r --arg s "$1" '.[] | select(.t.set == $s) | "\(.region) \(.id) \(.t.vm)"' <<<"$snaps" | while read -r r id v; do
    E "$r" delete-snapshot --snapshot-id "$id" >/dev/null && echo "golden: deleted $v's snapshot of set $1"
  done
}

prune() {
  local snaps all keep done_sets now
  snaps="$(snapshots)"; all="$(sets "$snaps")"
  keep="$(jq -c --argjson k "$KEEP_SETS" '[.[] | select(.complete) | .set][0:$k]' <<<"$all")"
  done_sets="$(jq -c '[.[] | select(.complete) | .set]' <<<"$all")"
  now="$(date -u +%s)"
  # Not kept: a complete set's snapshots at once, an incomplete set's
  # (a save that failed or is still running) once a day old.
  jq -r --argjson keep "$keep" --argjson complete "$done_sets" --argjson now "$now" '.[]
      | (.t.set // "") as $s
      | select(([$keep[] | select(. == $s)] | length) == 0)
      | select(([$complete[] | select(. == $s)] | length) > 0
          or ((.createdAt | tostring | sub("\\.[0-9]+"; "") | sub("(?<z>[+-][0-9]{2}:[0-9]{2}|Z)$"; "Z") | fromdateiso8601? // 0) < ($now - 86400)))
      | "\(.region) \(.id) \(.t.vm // "?") \(.t.set // "?")"' <<<"$snaps" \
    | while read -r r id v s; do E "$r" delete-snapshot --snapshot-id "$id" >/dev/null && echo "golden: deleted $v's snapshot of set $s"; done
  note "golden sets kept: $(jq -r 'join(", ")' <<<"$keep")"
}

# ── plan (dry run of restore) ──
plan() {
  local snaps all p v st
  snaps="$(snapshots)"; all="$(sets "$snaps")"
  echo "golden sets (newest first):"
  jq -r '.[] | "  \(.set): \(if .complete then "complete" else "incomplete" end), commit \(.commit[0:12] // "?"), infra \(.infra // "?")"' <<<"$all"
  STAMP="$(this_stamp)"
  p="$(pick "$all" "$(jq -r .infra <<<"$STAMP")" "$(jq -r .k3s <<<"$STAMP" | tr -c 'A-Za-z0-9+=._:/@ \n-' _)" 2>&1 >/dev/null || true)"
  PICK="$(pick "$all" "$(jq -r .infra <<<"$STAMP")" "$(jq -r .k3s <<<"$STAMP" | tr -c 'A-Za-z0-9+=._:/@ \n-' _)" 2>/dev/null)"
  if [ -z "$PICK" ]; then echo "restore would take no set: $p (a fresh install)"; return 0; fi
  ( resolve ) 2>"$D/golden-why" || { echo "restore would refuse: $(sed "s/^FAIL: //" "$D/golden-why")"; return 0; }
  echo "restore would take set $(jq -r .set <<<"$PICK") (commit $(jq -r '.commit[0:12]' <<<"$PICK")) for this checkout (infra $(jq -r .infra <<<"$STAMP"))"
  for v in $(vms); do
    st="$(state "$v")"
    printf '  %s: pc-ha-%s (%s, %s), its root volume replaced in place from the set'"'"'s snapshot (same instance, addresses, host keys)\n' \
      "$v" "$v" "$(region "$v")" "$st"
  done
  echo "  then: host keys checked against known_hosts, every VM lit, healthy within 25 min, keep-check → up"
}

case "${1:-}" in
  tools) tools ;;
  save) save ;;
  restore) restore ;;
  restore-vms) shift; restore_vms "$@" ;;
  prune) prune ;;
  plan) plan ;;
  sets) sets "$(snapshots)" ;;
  *) echo "usage: $0 tools|save|restore|restore-vms <vm>…|prune|plan|sets" >&2; exit 2 ;;
esac
