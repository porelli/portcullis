#!/usr/bin/env bash
# e2e-ha-k3d phases (ci.yml job e2e-ha-k3d; each step runs one):
#   images    the nodeagent image from the Hub checkout (HUB_SRC; CI: the
#             hub-image action's clone, else the Hub's main) and nodeadm's
#             image from this checkout with its binaries (`--build-context
#             nodeagent=…`, ruling P20) and GO_TAGS=testprovider (the
#             documentation ranges as public addresses, as the front door's
#             testprovider build); the hostcare image from this checkout, its
#             binaries in nodeadm's (`--build-context hostcare=…`)
#   init      on the k3d cluster `ha` (e2e-ha-k3d-install.sh main): .env for
#             kubernetes (K1 local images, the fake DNS provider of the
#             testprovider domains build, nodeadm on: the k3s version and
#             nodeadm's image by its digest in every node's containerd, the
#             k3s server token read from a server node into the path the
#             CLI reads it from), ./portcullis init --runtime kubernetes
#   ha        the HA switch the way `ha enable` makes it, minus its installs
#             (Longhorn, fencing: not in k3d; the replicated tier is the
#             harness's local-path class): a certificate of <d> and *.<d>
#             issued by core's own CA and named in traefik/dynamic (the
#             switch's served pair), then ha.sh's own steps volumes →
#             switch (PORTCULLIS_HA=on, up) → postgres → vault → sessions;
#             ha status after it
#   resume    the builder's kept cluster back (keep=true; builder-keep.sh):
#             started, its state restored, this checkout's code up, the
#             ha phase's checks
#   scenarios tests/e2e/e2e_ha.py (the HA scenarios; E2E_SCENARIOS)
#   sites     tests/e2e/e2e_ha.py sites (ha_dns_failover_sites, on the
#             5-server cluster `sites`)
#   collect   failure artifacts: pods, events, logs (never Secrets, .env)
# Output goes through redact (setup links); no secret is printed.
set -euo pipefail
cd "$(dirname "$0")/../.."
ctx="${E2E_HA_CONTEXT:-ha}"
K() { kubectl --context "$ctx" "$@"; }
# Line-buffered (sed -u): the job log's timestamps are the lines' own, so a
# step's time can be read from it (the install's profile, CLAUDE.md "HA
# iteration mode").
redact() { sed -u -E 's#(https?://[^ ]*/invite/)[A-Za-z0-9_-]+#\1<redacted>#g'; }
fail() { echo "FAIL: $*"; exit 1; }
# shellcheck disable=SC2016  # expanded by the inner bash
CLI_LIBS='for _lib in $(sed -n "s/^for _lib in \(.*\); do\$/\1/p" portcullis); do source "scripts/lib/$_lib.sh"; done'
# CRDS_ONLY: a YAML stream's CustomResourceDefinitions as one List (stdin → stdout).
# shellcheck disable=SC2089,SC2090  # Python source, passed whole
CRDS_ONLY='import sys, yaml, json
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": [d for d in yaml.safe_load_all(sys.stdin) if d and d.get("kind") == "CustomResourceDefinition"]}))'
# shellcheck disable=SC2090
export CRDS_ONLY
lib() { bash -c "$CLI_LIBS"'; need_env >/dev/null
'"$1"; }
E2E_DOMAIN="${E2E_DOMAIN:-portcullis.local}"
K3S_VERSION="v1.37.2+k3s1"
# CloudNativePG's PostgreSQL 18 — core's kube-images.json pin before 19, the
# major existing installs run (the same flavour as kube-images.json's 19: a
# major upgrade stays on one distribution) — the starting point of
# ha_db_upgrade.
E2E_HA_PG_OLD="ghcr.io/cloudnative-pg/postgresql:18.7-system-trixie@sha256:13f5dc1b42c5d96233724be976740df031136ca013f98a56a2877a62b362b453"

# The forwardAuth loopback entrypoints (Task 33b ruling (a)): each Traefik
# pod answers them on 127.0.0.1 only — not on its pod address (from itself
# or from another pod), not on its node's address from the runner.
authloop_only() {
  local helper probe="authloop-probe" p ip node nip port
  helper="$(bash -c 'source scripts/lib/common.sh >/dev/null 2>&1; printf "%s" "$PORTCULLIS_HELPER_IMAGE"')"
  K create namespace portcullis-e2e >/dev/null 2>&1 || true
  N="$probe" IMG="$helper" jq -n '{apiVersion: "v1", kind: "Pod", metadata: {name: env.N, namespace: "portcullis-e2e"},
    spec: {restartPolicy: "Never", automountServiceAccountToken: false,
      securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: "RuntimeDefault"}},
      containers: [{name: "c", image: env.IMG, command: ["sleep", "600"], resources: {limits: {memory: "32Mi"}},
        securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}}]}}' | K apply -f - >/dev/null
  K -n portcullis-e2e wait --for=condition=Ready "pod/$probe" --timeout=120s >/dev/null
  # Any HTTP answer is an answer; a refused or silent port none. The whole
  # output first, then the match: grep -q in the pipe exits on the first
  # line, kubectl's next write gets SIGPIPE, and pipefail made a 200 a
  # failure (CI run 46364446542) — and would make a broken probe a pass.
  # So a "doesn't answer" needs wget's own refusal or timeout, too.
  run() { "$@" 2>&1 || true; }
  answered() { grep -q 'HTTP/' <<<"$1"; }
  refused() { grep -qE "can't connect|Connection refused|timed out" <<<"$1"; }
  not_answered() { # not_answered <what> <output>
    ! answered "$2" || fail "$1 answers"
    refused "$2" || fail "$1: the probe didn't run (no refusal, no timeout): $(tail -2 <<<"$2")"
  }
  for p in $(K -n portcullis-ingress get pods -l app.kubernetes.io/name=traefik -o name); do
    ip="$(K -n portcullis-ingress get "$p" -o jsonpath='{.status.podIP}')"
    node="$(K -n portcullis-ingress get "$p" -o jsonpath='{.spec.nodeName}')"
    nip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$node" | awk '{print $1}')"
    out="$(run K -n portcullis-ingress exec "$p" -- wget -S -O /dev/null -T 3 http://127.0.0.1:8471/ping)"
    answered "$out" || fail "$p: the forwardAuth loopback :8471 doesn't answer on 127.0.0.1: $(tail -2 <<<"$out")"
    for port in 8471 8472 8473; do
      not_answered "$p: the loopback :$port on its pod address $ip" \
        "$(run K -n portcullis-ingress exec "$p" -- wget -S -O /dev/null -T 3 "http://$ip:$port/")"
      not_answered "$p: the loopback :$port to another pod on $ip" \
        "$(run K -n portcullis-e2e exec "$probe" -- wget -S -O /dev/null -T 3 "http://$ip:$port/")"
      code="$(curl -s -m 3 -o /dev/null -w '%{http_code}' "http://$nip:$port/" 2>/dev/null || true)"
      [ "$code" = 000 ] || fail "$p: the loopback :$port answers on its node $node ($nip) from the runner ($code)"
    done
  done
  K -n portcullis-e2e delete pod "$probe" --wait=false >/dev/null
  echo "PASS: the forwardAuth loopback entrypoints answer on 127.0.0.1 only in every Traefik pod (not its pod address, not another pod, not its node)"
}

# pull_profile <phase> — the image pulls the cluster's events record (k3s
# keeps events 1 h): how many images were pulled (not "already present"),
# their summed and longest pull time, per node; into the step summary. The
# install's profile (where init's and the HA switch's minutes go).
pull_profile() {
  K get events -A --field-selector reason=Pulled -o json 2>/dev/null | jq -r --arg phase "$1" '
    [.items[] | select(.message | test("^Successfully pulled")) | {node: (.source.host // .reportingInstance // "?"),
      s: (.message | capture("in (?<a>[0-9.]+)(?<u>m?s)") | (.a | tonumber) / (if .u == "ms" then 1000 else 1 end))}] as $p
    | [.items[] | select(.message | test("already present"))] as $h
    | "pulls (\($phase)): \($p | length) pulled, \($p | map(.s) | add // 0 | floor) s summed, longest \($p | map(.s) | max // 0 | floor) s; \($h | length) already present; per node: "
      + ($p | group_by(.node) | map("\(.[0].node) \(length)/\(map(.s) | add | floor) s") | join(", "))' 2>/dev/null \
    | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}" || true
}

# ha_checks — the HA install as the ha phase leaves it: ha status, status
# --json in HA (stuck_replicas [], vault_autopilot, frontdoor_cert, the
# Ready servers), the pods, the forwardAuth loopback.
ha_checks() {
  ./portcullis ha status 2>&1 | redact || true
  # status --json in HA is JSON with its HA fields (Task 33b VM run
  # 46183235752: a Vault exec inside its jq pipe ate the input and it died).
  ./portcullis status --json > /tmp/status-ha.json 2>/tmp/status-ha.err || true
  # ha_servers: the Ready servers (3 on the main cluster, 5 on sites).
  want_sv="$(K get nodes -l node-role.kubernetes.io/control-plane=true -o json \
    | jq '[.items[] | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))] | length')"
  jq -e --argjson sv "$want_sv" 'has("stuck_replicas") and (.stuck_replicas == []) and has("vault_autopilot") and has("frontdoor_cert") and (.ha_servers == $sv) and ($sv >= 3)' /tmp/status-ha.json >/dev/null \
    || { redact < /tmp/status-ha.err | tail -5; echo "FAIL: status --json in HA isn't JSON with stuck_replicas [], vault_autopilot, frontdoor_cert and ha_servers = the $want_sv Ready servers"; exit 1; }
  K -n portcullis get pods -o wide
  authloop_only
}

case "${1:-}" in
images)
  hub="${HUB_SRC:-$RUNNER_TEMP/portcullis-hub}"
  if [ ! -f "$hub/Dockerfile.nodeagent" ]; then
    git clone --quiet --depth=1 https://github.com/porelli/portcullis-hub "$hub"
  fi
  echo "nodeagent: built from $hub ($(git -C "$hub" rev-parse --short HEAD 2>/dev/null || echo archive))" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  for i in 1 2 3; do
    docker buildx build --load --provenance=false -f "$hub/Dockerfile.nodeagent" -t portcullis-nodeagent:ci "$hub" && break
    [ "$i" = 3 ] && fail "the nodeagent image didn't build"
    sleep 20
  done
  for i in 1 2 3; do
    docker buildx build --load --provenance=false -t portcullis-hostcare:ci hostcare && break
    [ "$i" = 3 ] && fail "the hostcare image didn't build"
    sleep 20
  done
  docker buildx build --load --provenance=false --build-arg GO_TAGS=testprovider \
    --build-context nodeagent=docker-image://portcullis-nodeagent:ci \
    --build-context hostcare=docker-image://portcullis-hostcare:ci -t portcullis-nodeadm:ci nodeadm
  echo "PASS: portcullis-nodeagent:ci, portcullis-hostcare:ci, portcullis-nodeadm:ci (testprovider)"
  ;;
init)
  # nodeadm's image in every node's containerd by its digest (the CLI's own
  # import: _kube_local_import through the k3s ctr shim).
  ref="$(bash -c 'source scripts/lib/common.sh; _kube_local_import portcullis-nodeadm:ci nodeadm')"
  [[ "$ref" =~ ^localhost/portcullis-nodeadm@sha256:[0-9a-f]{64}$ ]] || fail "nodeadm's image didn't import ($ref)"
  # The k3s server token where the CLI reads it on a server (root's 0600
  # file); read from a server node over docker exec, never argv.
  srv="$(K get nodes -l node-role.kubernetes.io/control-plane=true -o jsonpath='{.items[0].metadata.name}')"
  sudo install -d -m 0700 /var/lib/rancher/k3s/server
  docker exec "$srv" cat /var/lib/rancher/k3s/server/token | sudo tee /var/lib/rancher/k3s/server/token >/dev/null
  sudo chmod 600 /var/lib/rancher/k3s/server/token
  sudo test -s /var/lib/rancher/k3s/server/token || fail "no k3s server token from $srv"
  export PORTCULLIS_TESTPROVIDER=1
  # Core's PostgreSQL major upgrade (tests/e2e/e2e_ha.py ha_db_upgrade):
  # the main cluster starts on CloudNativePG's PostgreSQL 18 through this
  # checkout's kube-images.json (the previous core version's pin); the scenario
  # puts the file back and upgrades to kube-images.json's 19. The sites cluster
  # stays on 19.
  if [ "$ctx" = ha ] && [ "${E2E_HA_PG_START:-old}" = old ]; then
    jq --arg p "$E2E_HA_PG_OLD" '.images.postgres = $p' charts/portcullis/kube-images.json > /tmp/kube-images.json.pgold
    mv /tmp/kube-images.json.pgold charts/portcullis/kube-images.json
    echo "the CNPG Cluster starts on ${E2E_HA_PG_OLD%@*} (ha_db_upgrade upgrades it)"
  fi
  ./portcullis init --env-only --runtime kubernetes --kube-context "$ctx" --non-interactive --domain "$E2E_DOMAIN" \
    --email "ci@$E2E_DOMAIN" --dns-provider none
  # The fake provider's token: a CI test value (the testprovider build's
  # in-memory zone), in .env as any provider's credentials are.
  bash -c 'source scripts/lib/common.sh; env_set PORTCULLIS_KUBE_IMAGES local; env_set PORTCULLIS_PUBLIC_IPV4 198.51.100.11
    env_set DNS_PROVIDER fake; env_set FAKE_API_TOKEN ci-ha-fake-token-0123456789; env_set DNS_CAA false
    env_set PORTCULLIS_K3S_VERSION "$1"; env_set PORTCULLIS_NODEADM_IMAGE "$2"; env_set PORTCULLIS_TESTPROVIDER 1' _ "$K3S_VERSION" "$ref"
  printf 'tls:\n  certificates:\n    - certFile: /certs/server.crt\n      keyFile: /certs/server.key\n' > traefik/dynamic/ci-certs.yml
  # A real install starts on one node and the others join later (node
  # add), so every core volume (local, RWO) starts on that node: init runs
  # with the first server alone schedulable, the other nodes cordoned
  # until it is done (a multi-node first install spreads the core volumes
  # over nodes, and the Hub, which mounts several, can't be placed).
  first="$(K get nodes -l node-role.kubernetes.io/control-plane=true -o jsonpath='{.items[0].metadata.name}')"
  for n in $(K get nodes -o jsonpath='{.items[*].metadata.name}'); do [ "$n" = "$first" ] || K cordon "$n" >/dev/null; done
  ./portcullis init --runtime kubernetes --kube-context "$ctx" --non-interactive --no-config-repo 2>&1 | redact
  for n in $(K get nodes -o jsonpath='{.items[*].metadata.name}'); do K uncordon "$n" >/dev/null; done
  ./portcullis status --json > /tmp/status.json 2>/dev/null || true
  jq -c '{runtime: .runtime.name, vault: .vault.active, netpol, admission}' /tmp/status.json || true
  pull_profile init
  echo "PASS: init --runtime kubernetes on k3d (nodeadm $ref)"
  ;;
ha)
  # The switch's served pair: <d> and *.<d> exactly (_ha_cert_ok), the
  # leaf and its intermediate (a chain a browser trusting core's root
  # accepts), from core's CA (the root token on the vault pod's stdin; the key into a
  # 0600 file under certs/, never printed).
  root="$(jq -r .root_token secrets/vault-init.json)"; echo "::add-mask::$root"
  # shellcheck disable=SC2016  # expanded by the pod's sh
  printf '%s\n' "$root" | K -n portcullis exec -i pod/vault-0 -c vault -- sh -c 'IFS= read -r t; VAULT_TOKEN="$t" VAULT_ADDR=http://127.0.0.1:8200 exec vault write -format=json pki_int/issue/server-cert common_name="$1" alt_names="*.$1" ttl=2160h' _ "$E2E_DOMAIN" \
    > "$RUNNER_TEMP/ha-main.json"
  chmod 600 "$RUNNER_TEMP/ha-main.json"
  (umask 077 && jq -r '.data.certificate, .data.issuing_ca' "$RUNNER_TEMP/ha-main.json" > certs/ha-main.crt && jq -r .data.private_key "$RUNNER_TEMP/ha-main.json" > certs/ha-main.key)
  rm -f "$RUNNER_TEMP/ha-main.json"
  printf 'tls:\n  certificates:\n    - certFile: /certs/ha-main.crt\n      keyFile: /certs/ha-main.key\n' > traefik/dynamic/ci-ha-main.yml
  t0=$(date +%s)
  # k3d's replicated tier is a node-local class: each <pvc>-r is made
  # where its copy helper lands (any main non-small node), so the Hub's
  # three could end on three nodes and the Hub fit nowhere (seen in CI:
  # "3 node(s) didn't match PersistentVolume's node affinity"). Longhorn's
  # volumes follow the pod; here the volumes step runs with only the node
  # of init's own volumes schedulable (hub-state's), so they stay together.
  home="$(K get pv "$(K -n portcullis get pvc hub-state -o jsonpath='{.spec.volumeName}')" \
    -o jsonpath='{.spec.nodeAffinity.required.nodeSelectorTerms[0].matchExpressions[0].values[0]}')"
  [ -n "$home" ] || { echo "FAIL: hub-state's node unknown" >&2; exit 1; }
  lib 'set -euo pipefail
    _ha_namespace longhorn "$KUBE_LONGHORN_NS" "${PORTCULLIS_KUBE_API_ENDPOINTS:-}"
    ha_render longhorn "$(kube_apiserver_sources)" "$(kube_node_host_sources)" | python3 -c "$CRDS_ONLY" | _ha_apply
    _ha_namespace fencing "$KUBE_FENCING_NS" "${PORTCULLIS_KUBE_API_ENDPOINTS:-}"' 2>&1 | redact
  for n in $(K get nodes -o jsonpath='{.items[*].metadata.name}'); do [ "$n" = "$home" ] || K cordon "$n" >/dev/null; done
  lib 'set -euo pipefail; ha_enable_step_volumes' 2>&1 | redact
  for n in $(K get nodes -o jsonpath='{.items[*].metadata.name}'); do K uncordon "$n" >/dev/null; done
  # ha enable's own steps (scripts/lib/ha.sh), its installs left out:
  # only the Longhorn and fencing namespaces they make (with their
  # NetworkPolicies, as ha_install_longhorn / _fencing do), where the HA
  # chart gives nodeadm its Roles, and Longhorn's CRDs alone from the pinned
  # chart (ha_render longhorn; up writes its BackupTarget once the
  # namespace exists; no Longhorn manager runs). Each step on its own under errexit (an
  # && list would ignore a failure inside one).
  lib 'set -euo pipefail
    ha_enable_step_switch
    ha_enable_step_postgres
    ha_enable_step_vault
    ha_enable_step_sessions' 2>&1 | redact
  echo "HA switch: $(( $(date +%s) - t0 )) s" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  pull_profile "HA switch (init's included while events last)"
  # The CI template echo as the Hub's source (as e2e-k3s seeds it, here
  # on the replicated hub-state-r): ha_n_minus_1 makes an instance of it.
  ALPINE="docker.io/library/alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
  K -n portcullis scale deploy/hub --replicas=0 >/dev/null
  K -n portcullis wait --for=delete pod -l portcullis.io/component=hub --timeout=180s >/dev/null 2>&1 || true
  pod="seed-$RANDOM"
  N="$pod" IMG="$ALPINE" jq -n '{apiVersion: "v1", kind: "Pod", metadata: {name: env.N, namespace: "portcullis", labels: {"portcullis.io/component": "volume-helper"}},
    spec: {restartPolicy: "Never", automountServiceAccountToken: false, priorityClassName: "portcullis-core",
      securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, seccompProfile: {type: "RuntimeDefault"}},
      containers: [{name: "c", image: env.IMG, command: ["sleep", "600"], resources: {limits: {memory: "64Mi"}, requests: {memory: "64Mi"}},
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}},
        volumeMounts: [{name: "d", mountPath: "/data"}]}], volumes: [{name: "d", persistentVolumeClaim: {claimName: "hub-state-r"}}]}}' | K create -f - >/dev/null
  K -n portcullis wait --for=condition=Ready "pod/$pod" --timeout=180s >/dev/null
  # The sources list replaced by the CI one (the Hub's own default source
  # dropped), the rest of state.yaml kept.
  tar -cf - -C tests/e2e/apps echo | K -n portcullis exec -i "$pod" -- sh -c 'mkdir -p /data/repos/ci && tar -C /data/repos/ci -xf - &&
    { [ -f /data/state.yaml ] || : > /data/state.yaml; } &&
    awk "/^sources:/ { skip = 1; next } skip && /^[^ -]/ { skip = 0 } !skip" /data/state.yaml > /data/state.yaml.new &&
    printf "sources:\n  - name: ci\n    url: \"\"\n    path: /data/repos/ci\n" >> /data/state.yaml.new &&
    mv /data/state.yaml.new /data/state.yaml && chmod 600 /data/state.yaml'
  K -n portcullis delete pod "$pod" --wait=false >/dev/null
  K -n portcullis scale deploy/hub --replicas=1 >/dev/null
  K -n portcullis rollout status deploy/hub --timeout=300s
  ha_checks
  echo "PASS: HA on (volumes, switch, postgres, vault, sessions)"
  ;;
resume)
  # The builder's kept cluster (keep=true, .github/ci/builder-keep.sh): its
  # nodes started, this checkout's install state back (the untracked files
  # the kept run saved), the k3s token and nodeadm's image (this run's
  # build) as init has them, the CLI's timers on this runner, then `up`:
  # this checkout's chart and K1 images on the kept cluster (the code may
  # have changed since; the harness didn't: builder-keep.sh's stamp). Then
  # the HA checks the ha phase ends with.
  bash .github/ci/e2e-ha-k3d-install.sh resume
  sudo tar -xpf /var/lib/docker-store/pcci-keep/state.tar
  ref="$(bash -c 'source scripts/lib/common.sh; _kube_local_import portcullis-nodeadm:ci nodeadm')"
  [[ "$ref" =~ ^localhost/portcullis-nodeadm@sha256:[0-9a-f]{64}$ ]] || fail "nodeadm's image didn't import ($ref)"
  srv="$(K get nodes -l node-role.kubernetes.io/control-plane=true -o jsonpath='{.items[0].metadata.name}')"
  sudo install -d -m 0700 /var/lib/rancher/k3s/server
  docker exec "$srv" cat /var/lib/rancher/k3s/server/token | sudo tee /var/lib/rancher/k3s/server/token >/dev/null
  sudo chmod 600 /var/lib/rancher/k3s/server/token
  bash -c 'source scripts/lib/common.sh; env_set PORTCULLIS_NODEADM_IMAGE "$1"' _ "$ref"
  lib 'kube_check_timer_install; kube_params_timer_install' 2>&1 | redact
  t0=$(date +%s)
  ./portcullis up 2>&1 | redact
  K -n portcullis rollout status deploy/hub --timeout=600s
  echo "resume: up $(( $(date +%s) - t0 )) s" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  ha_checks
  echo "PASS: the kept HA cluster resumed with this checkout ($(git rev-parse --short HEAD))"
  ;;
scenarios)
  NODE_EXTRA_CA_CERTS="$PWD/certs/ca-chain.crt" "${E2E_PY:-/tmp/e2e-venv/bin/python}" tests/e2e/e2e_ha.py main
  ;;
sites)
  # The sites cluster (install.sh sites) is a fresh install: this
  # checkout's main install is wiped (its cluster is gone), then init and
  # the HA switch again on context sites.
  sudo rm -rf .env secrets certs templates appfiles traefik/dynamic/ci-certs.yml traefik/dynamic/ci-ha-main.yml
  git checkout -- secrets/.gitkeep 2>/dev/null || true
  E2E_HA_CONTEXT=sites bash "$0" init
  E2E_HA_CONTEXT=sites bash "$0" ha
  E2E_HA_CONTEXT=sites "${E2E_PY:-/tmp/e2e-venv/bin/python}" tests/e2e/e2e_ha.py sites
  ;;
collect)
  a="${E2E_ARTIFACTS:-e2e-artifacts}"; mkdir -p "$a"
  for c in ha sites; do
    kubectl --context "$c" get nodes -o wide > "$a/$c-nodes.txt" 2>&1 || continue
    kubectl --context "$c" get pods -A -o wide > "$a/$c-pods.txt" 2>&1 || true
    kubectl --context "$c" get events -A --sort-by=.lastTimestamp > "$a/$c-events.txt" 2>&1 || true
    kubectl --context "$c" get pods -A -o json 2>/dev/null | jq -r '.items[] | select(.status.phase == "Pending") | "\(.metadata.namespace) \(.metadata.name)"' \
      | while read -r ns p; do kubectl --context "$c" -n "$ns" describe pod "$p" >> "$a/$c-pending.txt" 2>&1 || true; done
    kubectl --context "$c" get pvc,pv -A -o wide > "$a/$c-volumes.txt" 2>&1 || true
    # Whole logs with their timestamps (a failure early in a two-hour run
    # was past a 300-line tail: Task 33b, ha_ldap_node_cut), each capped at
    # 20 MB, and a restarted container's previous run too. Setup links are
    # removed below; the pods log no other secret.
    for ns in portcullis portcullis-ingress portcullis-nodeadm cnpg-system portcullis-e2e portcullis-storage kube-system; do
      for p in $(kubectl --context "$c" -n "$ns" get pods -o name 2>/dev/null); do
        kubectl --context "$c" -n "$ns" logs "$p" --all-containers --timestamps --limit-bytes=20000000 > "$a/$c-$ns-${p#pod/}.log" 2>&1 || true
        kubectl --context "$c" -n "$ns" logs "$p" --all-containers --timestamps --previous --limit-bytes=20000000 > "$a/$c-$ns-${p#pod/}.previous.log" 2>/dev/null \
          || rm -f "$a/$c-$ns-${p#pod/}.previous.log"
      done
    done
  done
  # The sites scenario's fake zone (e2e_ha.py fakezone_up): its change log.
  docker logs pce2e-fakezone > "$a/sites-fakezone.log" 2>&1 || true
  # The k3d node containers' own logs (k3s: the server's etcd, the
  # kubelet) and their firewall (a scenario's isolation chain).
  for n in $(docker ps -a --filter label=app=k3d --format '{{.Names}}'); do
    docker logs --tail 400 "$n" > "$a/node-$n.log" 2>&1 || true
    docker inspect -f '{{.Name}} restarts={{.RestartCount}} started={{.State.StartedAt}}' "$n" >> "$a/node-restarts.txt" 2>&1 || true
    docker exec "$n" iptables -w -S > "$a/node-$n-iptables.txt" 2>&1 || true
  done
  ./portcullis ha status --json > "$a/ha-status.json" 2>&1 || true
  # Never a setup link in an artifact.
  { grep -rlE '/invite/[A-Za-z0-9_-]{16,}' "$a" 2>/dev/null || true; } | xargs -r rm -f
  # Whole logs (kube-system included) go to a public repo's artifacts:
  # every file through redact_artifacts.py, as e2e-ha-vm's (final review
  # M4); a failed redaction deletes them all (M5), and the upload needs
  # its REDACTED.txt.
  py="${E2E_PY:-/tmp/e2e-venv/bin/python}"; [ -x "$py" ] || py=python3
  "$py" .github/ci/redact_artifacts.py --mark "$a" \
    || { rm -rf -- "$a"; echo "collect: the redaction failed: the artifacts are deleted (nothing raw is uploaded)" >&2; exit 1; }
  ;;
*) echo "usage: $0 images|init|ha|resume|scenarios|sites|collect" >&2; exit 2 ;;
esac
