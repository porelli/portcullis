#!/usr/bin/env bash
# test_ha_vm_keep.sh — a dry run of e2e-ha-vm's keep=true logic
# (.github/ci/e2e-ha-vm-setup.sh keep-check / keep-up / keep-save /
# keep-invalidate; ci.yml input `keep`) against a fake `ssh` on PATH: no VM
# is reached. The fake answers vm1's kept stamp, `ha status --json` and the
# kept file list from files in its directory, records every remote command,
# and swallows stdin. Run by CI unit-tests (GitHub's runner); needs git, jq.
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
  *) [ -t 0 ] || cat >/dev/null; exit 0 ;;
esac
EOF
chmod 755 "$W/bin/ssh"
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

echo "$pass passed, $failn failed"
[ "$failn" = 0 ]
