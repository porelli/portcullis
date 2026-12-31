#!/usr/bin/env bash
# e2e-ha-vm chaos (ci.yml job e2e-ha-vm): Playwright and tests/e2e/e2e_ha_vm.py
# (the physical drills) against the VMs installed by e2e-ha-vm-setup.sh. Runs
# on the CI runner (a container on the builder); kubectl reaches the cluster
# over an SSH tunnel the runner opens.
#
#   scenarios drills|hostcare  tests/e2e/e2e_ha_vm.py (E2E_SCENARIOS picks
#               a subset; E2E_HA_VM_PART: the drills, or the ha_vm_hostcare_*
#               scenarios alone — two ci.yml steps, ruling R39)
#   collect     failure artifacts (over SSH to vm1): nodes, pods, events,
#               the front-door status, the e2e results; never .env or secrets
#   snapshot <dir>  the evidence of one moment (e2e_ha_vm.py runs it the
#               moment a scenario fails; collect at the end): every VM's
#               nodeagent journal, k3s journal tail, mesh state (pcmesh's
#               and flannel-wg's own public key, their peers' public keys,
#               endpoints, allowed IPs and handshakes, its addresses and the PORTCULLIS-MESH
#               rules — never `wg show … dump` or a private key), nodeadm's
#               and every Hub pod's current and previous logs, the Hub's
#               mesh records (state.yaml's mesh: block only), the session
#               store's and Sentinels' logs and replication roles, every
#               namespace's events; then
#               every file through redact_artifacts.py. Prints nothing of
#               what it collects.
set -euo pipefail
cd "$(dirname "$0")/../.."
D="${E2E_HA_VM_DIR:?}"
ART="${E2E_ARTIFACTS:-e2e-artifacts}"
redact() { sed -u -E 's#(https?://[^ ]*/invite/)[A-Za-z0-9_-]+#\1<redacted>#g; s#pcj[0-9]\.[A-Za-z0-9_-]{16,}#<join code>#g'; }
kv() { ssh -F "$D/ssh_config" vm1 "$@"; }

# snapshot <dir>: see the header. Each command's output (and errors) only
# into its file; a VM that doesn't answer leaves a short file saying so.
snapshot() {
  local out="$1" h ns p
  mkdir -p "$out"
  for h in vm1 vm2 vm3 vm4; do
    ssh -F "$D/ssh_config" -o ConnectTimeout=10 "$h" 'sudo journalctl -u portcullis-nodeagent --no-pager -o short-iso-precise --since "3 hours ago" 2>&1 | tail -n 20000' \
      > "$out/vm-nodeagent-$h.log" 2>&1 || echo "(no answer from $h)" >> "$out/vm-nodeagent-$h.log"
    ssh -F "$D/ssh_config" -o ConnectTimeout=10 "$h" 'sudo journalctl -u k3s -u k3s-agent --no-pager -o short-iso-precise --since "1 hour ago" 2>&1 | tail -n 3000' \
      > "$out/vm-k3s-$h.log" 2>&1 || echo "(no answer from $h)" >> "$out/vm-k3s-$h.log"
    ssh -F "$D/ssh_config" -o ConnectTimeout=10 "$h" 'for w in public-key peers endpoints allowed-ips latest-handshakes listen-port; do echo "## wg show pcmesh $w"; sudo wg show pcmesh "$w" 2>&1; done
      for w in public-key peers endpoints allowed-ips latest-handshakes; do echo "## wg show flannel-wg $w"; sudo wg show flannel-wg "$w" 2>&1; done
      echo "## ip -4 addr show pcmesh"; ip -4 -br addr show pcmesh 2>&1
      echo "## PORTCULLIS-MESH rules"; sudo iptables -w -S 2>/dev/null | grep -i portcullis; sudo nft list ruleset 2>/dev/null | grep -i -A3 portcullis | head -200
      echo "## revoked mesh keys"; sudo cat /var/lib/portcullis/revoked-peers.json 2>&1 | head -c 20000' \
      > "$out/vm-mesh-$h.txt" 2>&1 || echo "(no answer from $h)" >> "$out/vm-mesh-$h.txt"
  done
  kv 'sudo k3s kubectl get events -A --sort-by=.lastTimestamp' > "$out/vm-events.txt" 2>&1 || true
  # CNPG's view (VM run 46558194034: an instance never re-created after its
  # node's reboot; the operator's own reasons weren't collected).
  kv 'sudo k3s kubectl -n cnpg-system get cluster.postgresql.cnpg.io portcullis-pg -o yaml; sudo k3s kubectl -n cnpg-system get pods,pvc -o wide' > "$out/vm-cnpg.txt" 2>&1 || true
  for p in $(kv "sudo k3s kubectl -n cnpg-system get pods -o name 2>/dev/null" | grep -- "/cnpg-cloudnative-pg" || true); do
    kv "sudo k3s kubectl -n cnpg-system logs $p --timestamps --limit-bytes=20000000" > "$out/vm-log-cnpg-operator-${p#pod/}.log" 2>&1 || true
  done
  kv 'sudo k3s kubectl get nodes -o wide' > "$out/vm-nodes.txt" 2>&1 || true
  # Every pod's node at this moment (Task 36, VM run 47078922967: the pods
  # packed on vm3 after vm2's reboot, read only from scheduling events).
  kv 'sudo k3s kubectl get pods -A -o wide' > "$out/vm-pods.txt" 2>&1 || true
  # Each Node's taints and cordon (Task 33b: CNPG switched over at 03:24
  # for an "unschedulable" node-1 that no flow of ours cordoned), and the
  # schedulability events (a cordon is a NodeNotSchedulable event).
  kv 'sudo k3s kubectl get nodes -o yaml' > "$out/vm-nodes.yaml" 2>&1 || true
  kv "sudo k3s kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name} unschedulable={.spec.unschedulable} taints={.spec.taints}{\"\\n\"}{end}'" > "$out/vm-node-taints.txt" 2>&1 || true
  kv 'sudo k3s kubectl get events -A --field-selector reason=NodeNotSchedulable; sudo k3s kubectl get events -A --field-selector reason=NodeSchedulable' > "$out/vm-cordon-events.txt" 2>&1 || true
  for p in $(kv "sudo k3s kubectl -n portcullis-nodeadm get pods -o name 2>/dev/null" || true); do
    kv "sudo k3s kubectl -n portcullis-nodeadm logs $p --all-containers --timestamps --limit-bytes=20000000" > "$out/vm-log-nodeadm-${p#pod/}.log" 2>&1 || true
    kv "sudo k3s kubectl -n portcullis-nodeadm logs $p --all-containers --timestamps --previous --limit-bytes=20000000" > "$out/vm-log-nodeadm-${p#pod/}.previous.log" 2>&1 \
      || echo "(no previous container)" >> "$out/vm-log-nodeadm-${p#pod/}.previous.log"
  done
  # The Hub's own view (Task 36, VM run 46807230105: vm4-2's mesh plan
  # never reached it and the Hub's reachability records weren't in the
  # evidence): every Hub pod's current and previous log, and the mesh
  # records of state.yaml only (public keys, mesh addresses, sites,
  # endpoints, reach and its times; awk keeps the top-level mesh: block,
  # nothing else of the file leaves the pipe).
  for p in $(kv "sudo k3s kubectl -n portcullis get pods -l portcullis.io/component=hub -o name 2>/dev/null" || true); do
    kv "sudo k3s kubectl -n portcullis logs $p -c hub --timestamps --limit-bytes=20000000" > "$out/vm-log-hub-${p#pod/}.log" 2>&1 || true
    kv "sudo k3s kubectl -n portcullis logs $p -c hub --timestamps --previous --limit-bytes=20000000" > "$out/vm-log-hub-${p#pod/}.previous.log" 2>&1 \
      || echo "(no previous container)" >> "$out/vm-log-hub-${p#pod/}.previous.log"
    kv "sudo k3s kubectl -n portcullis exec $p -c hub -- cat /data/state.yaml 2>/dev/null" 2>/dev/null \
      | awk '/^mesh:/ { f = 1; print; next } f && /^[^ ]/ { f = 0 } f' > "$out/vm-hub-mesh-${p#pod/}.yaml" 2>&1 || true
  done
  # The session store (Task 36 ruling R36-12, VM run 47031701817: its
  # deadlock left no logs here): every sessions / sessions-sentinel pod's
  # containers, current and previous, and the replication facts only (each
  # Sentinel's named master, each pod's role and link; never a password:
  # the pods' own VALKEYCLI_AUTH, nothing on argv).
  # The sign-in path too (VM run 47078922967: Keycloak's and the gates'
  # logs of the failing moment were gone by the final collection).
  for p in $(kv "sudo k3s kubectl -n portcullis get pods -o name 2>/dev/null | grep -E '/(sessions-(sentinel-)?[0-9]+|keycloak-[0-9]+|forward-auth(-ext)?-[0-9]+|group-gate-[0-9]+)$'" || true); do
    kv "sudo k3s kubectl -n portcullis logs $p --all-containers --timestamps --tail=2000" > "$out/vm-log-${p#pod/}.log" 2>&1 || true
    kv "sudo k3s kubectl -n portcullis logs $p --all-containers --timestamps --previous --tail=2000" > "$out/vm-log-${p#pod/}.previous.log" 2>&1 \
      || echo "(no previous container)" >> "$out/vm-log-${p#pod/}.previous.log"
  done
  kv 'K="sudo k3s kubectl -n portcullis"; for i in 0 1 2; do echo "sessions-sentinel-$i: $($K exec sessions-sentinel-$i -c sessions-sentinel -- valkey-cli --no-auth-warning -t 2 --user sessions-admin -p 26379 sentinel get-master-addr-by-name portcullis-sessions 2>&1 | head -n1)"; done
    for p in sessions-0 sessions-1; do echo "$p: $($K exec $p -c sessions -- valkey-cli --no-auth-warning -t 2 --user sessions-admin -h 127.0.0.1 info replication 2>&1 | tr -d "\r" | grep -E "^(role|master_host|master_link_status|connected_slaves):" | paste -sd" ")"; done' > "$out/vm-sessions-replication.txt" 2>&1 || true
  # Each Sentinel's view of its master (HA follow-ups 3, item A: a split
  # at equal config epochs): flags, config-epoch, the peers it knows.
  kv 'K="sudo k3s kubectl -n portcullis"; for i in 0 1 2; do echo "sessions-sentinel-$i: $($K exec sessions-sentinel-$i -c sessions-sentinel -- valkey-cli --no-auth-warning -t 2 --user sessions-admin -p 26379 sentinel master portcullis-sessions 2>&1 | paste - - | grep -E "^(name|ip|flags|config-epoch|num-slaves|num-other-sentinels)[[:space:]]" | tr "\t\n" "= ")"; done' >> "$out/vm-sessions-replication.txt" 2>&1 || true
  redact_files "$out"
}

# Every collected file through the redaction (the e2e venv's Python when
# it exists: collect also runs when the job failed before it was made).
# A failed redaction deletes what it was given (final review M5): only
# redacted output is ever uploaded, and the upload needs collect's
# REDACTED.txt (redact_artifacts.py --mark, written last).
redact_files() {
  local py="${E2E_PY:-/tmp/e2e-venv/bin/python}" d
  [ -x "$py" ] || py=python3
  "$py" .github/ci/redact_artifacts.py "$@" && return 0
  for d in "$@"; do [ "$d" = --mark ] || rm -rf -- "$d"; done
  echo "redact_files: the redaction failed: its evidence is deleted (nothing raw is uploaded)" >&2
  return 1
}

case "${1:-}" in
snapshot)
  [ -n "${2:-}" ] || { echo "usage: $0 snapshot <dir>" >&2; exit 2; }
  snapshot "$2"
  ;;
scenarios)
  # The part (ruling R39: each its own ci.yml step and timeout): drills =
  # every scenario but ha_vm_hostcare_*, hostcare = those only (they go
  # last: they reboot nodes). No default: a step names its part.
  case "${2:-}" in drills|hostcare) ;; *) echo "usage: $0 scenarios drills|hostcare" >&2; exit 2 ;; esac
  # Unbuffered and line-by-line through the redaction: the log's own times
  # are the drills' (run 3's lines all carried the step's end time).
  E2E_HA_VM_PART="$2" NODE_EXTRA_CA_CERTS="$D/core-root.crt" PYTHONUNBUFFERED=1 "${E2E_PY:-/tmp/e2e-venv/bin/python}" -u tests/e2e/e2e_ha_vm.py 2>&1 | redact
  ;;
collect)
  mkdir -p "$ART"
  # The moment's evidence first: the hosts' journals and mesh state need
  # only SSH, not the API (VM run 46531497723: the API answered 503, and
  # an unguarded pipeline below ended collect before anything else ran).
  snapshot "$ART/final"
  kv 'sudo k3s kubectl get nodes -o wide' > "$ART/vm-nodes.txt" 2>&1 || true
  kv 'sudo k3s kubectl get pods -A -o wide' > "$ART/vm-pods.txt" 2>&1 || true
  kv 'sudo k3s kubectl get events -A --sort-by=.lastTimestamp' > "$ART/vm-events.txt" 2>&1 || true
  kv 'sudo k3s kubectl -n portcullis get cm frontdoor-status -o jsonpath="{.data.status\.json}"' > "$ART/vm-frontdoor-status.json" 2>&1 || true
  kv 'sudo k3s kubectl get volumes.longhorn.io -A -o wide 2>/dev/null' > "$ART/vm-longhorn.txt" 2>&1 || true
  { kv 'sudo k3s kubectl get pods -A -o json 2>/dev/null' | jq -r '.items[]? | select(.status.phase != "Running" and .status.phase != "Succeeded") | "\(.metadata.namespace) \(.metadata.name)"' 2>/dev/null \
    | while read -r ns p; do kv "sudo k3s kubectl -n $ns describe pod $p" >> "$ART/vm-pending.txt" 2>&1 || true; done; } || true
  # The components' own logs (run 3's triage lacked them): whole and
  # timestamped, each capped at 20 MB, and a restarted container's previous
  # run (Task 33b: a 400-line tail taken at the end missed the drill's
  # failure), every container, never .env or a Secret.
  for spec in portcullis:hub portcullis:frontdoor portcullis:keycloak portcullis:group-gate portcullis:forward-auth portcullis:lldap \
              portcullis-nodeadm:nodeadm portcullis-ingress:traefik cnpg-system:portcullis-pg cnpg-system:cnpg-cloudnative-pg longhorn-system:longhorn-manager \
              portcullis-fencing:self-node-remediation; do
    ns="${spec%%:*}" app="${spec#*:}"
    for p in $(kv "sudo k3s kubectl -n $ns get pods -o name 2>/dev/null" | grep -- "/$app" || true); do
      kv "sudo k3s kubectl -n $ns logs $p --all-containers --timestamps --limit-bytes=20000000" > "$ART/vm-log-$ns-${p#pod/}.log" 2>&1 || true
      kv "sudo k3s kubectl -n $ns logs $p --all-containers --timestamps --previous --limit-bytes=20000000" > "$ART/vm-log-$ns-${p#pod/}.previous.log" 2>/dev/null \
        || rm -f "$ART/vm-log-$ns-${p#pod/}.previous.log"
    done
  done
  for h in vm1 vm2 vm3 vm4; do ssh -F "$D/ssh_config" -o ConnectTimeout=10 "$h" 'sudo e2e-ha-host state 2>/dev/null; sudo journalctl -u k3s -u k3s-agent --no-pager --since "30 min ago" 2>/dev/null | grep -E "fatal|newer than datastore|different token" | tail -20' > "$ART/vm-host-$h.txt" 2>&1 || true; done
  # Never a setup link or join code in an artifact.
  { grep -rlE '/invite/[A-Za-z0-9_-]{16,}|pcj[0-9]\.[A-Za-z0-9_-]{16,}' "$ART" 2>/dev/null || true; } | xargs -r sed -i -E 's#(/invite/)[A-Za-z0-9_-]+#\1<redacted>#g; s#pcj[0-9]\.[A-Za-z0-9_-]{16,}#<join code>#g'
  # Last: every file redacted, then the upload's marker.
  redact_files --mark "$ART"
  ;;
*) echo "usage: $0 scenarios drills|hostcare | collect | snapshot <dir>" >&2; exit 2 ;;
esac
