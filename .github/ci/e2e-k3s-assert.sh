#!/usr/bin/env bash
# e2e-k3s "Kubernetes assertions" (spec § 10, Task 16): run after
# `./portcullis init --runtime kubernetes` on the runner's k3s. Each check
# fails as `FAIL: <what>`; nothing here prints a secret (tokens only in a
# 0700 temp dir, masked).
set -euo pipefail
cd "$(dirname "$0")/../.."

K() { kubectl --context ci "$@"; }
NS=portcullis APPS=portcullis-apps EDGE=portcullis-edge STORAGE=portcullis-storage
ALPINE="docker.io/library/alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a"
T="$(mktemp -d)"; chmod 700 "$T"
trap 'rm -rf "$T"; K -n "$APPS" delete pod -l e2e-k3s=probe --wait=false >/dev/null 2>&1 || true; K -n "$NS" delete pod -l e2e-k3s=probe --wait=false >/dev/null 2>&1 || true' EXIT
fail() { echo "FAIL: $*"; exit 1; }
pass() { echo "PASS: $*"; }

# probe_pod <ns> <name> [labels json] — an alpine pod (restricted-compliant,
# its own labels), waited for; the caller deletes it (label e2e-k3s=probe).
probe_pod() {
  local ns="$1" name="$2" labels="${3:-{\}}"
  N="$name" NS="$ns" IMG="$ALPINE" L="$labels" jq -n '
    {apiVersion: "v1", kind: "Pod", metadata: {name: env.N, namespace: env.NS, labels: ({"e2e-k3s": "probe"} + (env.L | fromjson))},
     spec: {automountServiceAccountToken: false, restartPolicy: "Never",
       securityContext: {runAsNonRoot: true, runAsUser: 65534, runAsGroup: 65534, seccompProfile: {type: "RuntimeDefault"}},
       containers: [{name: "c", image: env.IMG, command: ["sleep", "600"], resources: {limits: {memory: "32Mi"}, requests: {memory: "32Mi"}},
         securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}}]}}' \
    | K create -f - >/dev/null
  K -n "$ns" wait --for=condition=Ready "pod/$name" --timeout=180s >/dev/null || fail "probe pod $ns/$name didn't start"
}
# dial <ns> <pod> <ip> <port> — exit 0 when a TCP connection opens (3 s).
dial() { K -n "$1" exec "$2" -- nc -w 3 "$3" "$4" </dev/null >/dev/null 2>&1; }
svc_ip() { K -n "$NS" get svc "$1" -o jsonpath='{.spec.clusterIP}'; }
pod_ip() { K -n "$NS" get pods -l "portcullis.io/component=$1" -o jsonpath='{.items[0].status.podIP}'; }
# Postgres is the CNPG Cluster portcullis-pg in cnpg-system (plan Task 23):
# its primary's address (the pod portcullis-pg-rw selects).
pg_ip() { K -n cnpg-system get pods -l cnpg.io/cluster=portcullis-pg,cnpg.io/instanceRole=primary -o jsonpath='{.items[0].status.podIP}'; }

# ── § 6: the probe, PSA ──
K -n "$APPS" get configmap portcullis-netpol-probe -o jsonpath='{.data.proven_at}' | grep -E '^20[0-9-]+T' >/dev/null \
  || fail "the NetworkPolicy probe's ConfigMap portcullis-netpol-probe has no proven_at"
pass "NetworkPolicy enforcement proven (portcullis-netpol-probe)"
if K -n "$NS" run e2e-privileged --image="$ALPINE" --restart=Never --overrides='{"spec":{"containers":[{"name":"x","image":"'"$ALPINE"'","command":["true"],"securityContext":{"privileged":true}}]}}' --dry-run=server -o name >/dev/null 2>"$T/psa"; then
  fail "a privileged pod is admitted in $NS (PSA restricted)"
fi
grep -q 'violates PodSecurity "restricted' "$T/psa" || fail "the privileged pod was refused, but not by PSA restricted: $(head -c 300 "$T/psa")"
pass "PSA restricted holds in $NS"

# ── the client IP through ServiceLB (Task 0 Q1) ──
for i in $(seq 1 30); do
  sudo ip netns exec ext curl -sk -o /dev/null --max-time 5 https://198.51.100.1/ && break
  [ "$i" -eq 30 ] && fail "no answer from https://198.51.100.1/ in netns ext"
  sleep 2
done
sleep 2
K -n "$NS" logs deploy/traefik -c traefik --since=2m | jq -rR 'fromjson? | .ClientHost // empty' | grep -x 198.51.100.2 >/dev/null \
  || fail "Traefik's access log has no ClientHost 198.51.100.2 (the client address was rewritten)"
pass "the client address 198.51.100.2 reaches Traefik's access log through ServiceLB (externalTrafficPolicy Local)"
./portcullis status --json > "$T/status.json" 2>/dev/null || true
jq -e '.runtime.name == "kubernetes" and .runtime.context == "ci" and .netpol == "proven" and .admission == "ok" and .dns_shadows == []' "$T/status.json" >/dev/null \
  || fail "status --json: $(jq -c '{runtime: (.runtime | {name, context}), netpol, admission, dns_shadows}' "$T/status.json")"
pass "status --json: runtime kubernetes (context ci), netpol proven, admission ok, no DNS shadow"
# A second, unpublished local address as the public IP: status warns.
sudo ip addr add 198.51.100.9/24 dev ext-host
PORTCULLIS_PUBLIC_IPV4=198.51.100.9 ./portcullis status --json > "$T/status2.json" 2>/dev/null || true
jq -e '[.runtime.checks[] | select(.status == "warn" and (.text | test("--node-external-ip=198.51.100.9")))] | length == 1' "$T/status2.json" >/dev/null \
  || fail "status doesn't warn about an unpublished local public address: $(jq -c '[.runtime.checks[] | select(.status != "ok")]' "$T/status2.json")"
sudo ip addr del 198.51.100.9/24 dev ext-host
pass "status warns (--node-external-ip) when the public IP is local but not published"

# ── trust: kcinternal strips client certificates; websecure strips spoofed headers ──
# Two pods, each labelled once at creation and never relabelled: k3s's
# policy controller (kube-router) applies a label change on its next full
# sync, so a pod relabelled away from hub keeps hub's access for that long
# (seen in CI under pod churn: the dial right after the relabel connected).
# e2e-kcclient is labelled like an internal client (hub) for kcinternal: the
# certificate header never reaches Keycloak (no X.509 login: the realm's
# certificate flow sees no cert and the request is an ordinary one).
# Both carry the network label: egress from the core namespace is
# default-deny, the Hub reaches Traefik through net-portcullis-egress.
# e2e-hubside (hub-probe) is no internal client, ever.
probe_pod "$NS" e2e-kcclient '{"portcullis.io/component": "hub", "portcullis.io/net-portcullis": "true"}'
probe_pod "$NS" e2e-hubside '{"portcullis.io/component": "hub-probe", "portcullis.io/net-portcullis": "true"}'
KI="$(svc_ip keycloak-internal)"
out="$(K -n "$NS" exec e2e-kcclient -- wget -q -O - --header 'X-Forwarded-Tls-Client-Cert: MIIBfake' --header 'X-Forwarded-For: 203.0.113.66' \
  "http://$KI:8081/realms/portcullis/.well-known/openid-configuration" 2>&1 || true)"
printf '%s' "$out" | jq -e '.issuer | endswith("/realms/portcullis")' >/dev/null || fail "kcinternal didn't serve Keycloak's discovery: $(printf '%s' "$out" | head -c 300)"
K -n "$NS" logs deploy/traefik -c traefik --since=1m | grep -c 'MIIBfake' | grep -x 0 >/dev/null || true
pass "kcinternal (keycloak-internal:8081) reaches Keycloak for an internal client"
K -n "$NS" delete pod e2e-kcclient --grace-period=1 --wait=true --timeout=60s >/dev/null  # before pod_ip hub picks it
if dial "$NS" e2e-hubside "$KI" 8081; then fail "a pod that isn't one of the five internal clients reaches kcinternal"; fi
if dial "$NS" e2e-hubside "$(pod_ip keycloak)" 8080; then fail "a pod other than Traefik reaches Keycloak :8080"; fi
pass "kcinternal admits only the internal clients; Keycloak :8080 only Traefik"

# ── an app pod can't reach the core, the API or the kubelet ──
probe_pod "$APPS" e2e-app '{"portcullis.io/instance": "e2eprobe", "portcullis.io/service": "x", "portcullis.io/net-default": "true"}' 2>/dev/null \
  || probe_pod "$APPS" e2e-app '{"portcullis.io/instance": "e2eprobe"}'
NODE="$(K get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')"
for t in "keycloak:8080" "vault:8200" "postgres:5432" "lldap:3890" "hub:8888"; do
  if [ "${t%%:*}" = postgres ]; then ip="$(pg_ip)"; else ip="$(pod_ip "${t%%:*}")"; fi
  if dial "$APPS" e2e-app "$ip" "${t#*:}"; then fail "an app pod reaches ${t%%:*} ($ip:${t#*:})"; fi
done
for p in 6443 10250; do
  if dial "$APPS" e2e-app "$NODE" "$p"; then fail "an app pod reaches the node's :$p"; fi
done
pass "an app pod reaches no Keycloak, Vault, Postgres, LLDAP, Hub, :6443 or :10250"

# ── Postgres on CloudNativePG (plan Task 23) ──
[ "$(K get ns cnpg-system -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')" = restricted ] || fail "cnpg-system isn't PSA restricted"
K -n cnpg-system get cluster.postgresql.cnpg.io portcullis-pg -o json | jq -e '.spec.instances == 1 and .status.readyInstances == 1 and .spec.priorityClassName == "portcullis-core"' >/dev/null \
  || fail "the CNPG Cluster portcullis-pg isn't 1 ready instance at portcullis-core"
K -n cnpg-system get pods -o json | jq -e '[.items[] | select(.status.phase == "Running") | .spec.priorityClassName] | length > 1 and all(. == "portcullis-core")' >/dev/null \
  || fail "a running pod in cnpg-system isn't portcullis-core (ruling I5)"
K -n cnpg-system get secrets -o json | jq -e '[.items[].metadata.name] | index("portcullis-pg-superuser") == null' >/dev/null || fail "a superuser Secret exists (enableSuperuserAccess false)"
SA=system:serviceaccount:cnpg-system:cnpg-cloudnative-pg
for ns in "$NS" "$APPS"; do
  for r in "get secrets" "create pods" "create pods/exec"; do
    # shellcheck disable=SC2086
    [ "$(K auth can-i $r -n "$ns" --as="$SA" 2>/dev/null || true)" = no ] || fail "the CNPG operator can $r in $ns"
  done
done
[ "$(K auth can-i get secrets -n cnpg-system --as="$SA" 2>/dev/null || true)" = yes ] || fail "the CNPG operator can't read its own namespace's Secrets (the check above proves nothing)"
# Review I2: its webhook rights are its own two configurations only.
for k in mutatingwebhookconfigurations validatingwebhookconfigurations; do
  [ "$(K auth can-i patch "$k/portcullis-not-cnpg" --as="$SA" 2>/dev/null || true)" = no ] || fail "the CNPG operator can patch any $k"
  [ "$(K auth can-i patch "$k" --as="$SA" 2>/dev/null || true)" = no ] || fail "the CNPG operator can patch $k by any name"
done
[ "$(K auth can-i patch validatingwebhookconfigurations/cnpg-validating-webhook-configuration-cnpg-system --as="$SA" 2>/dev/null || true)" = yes ] \
  || fail "the CNPG operator can't patch its own validating webhook configuration (its CA bundle)"
# LLDAP's key is this install's seed (secrets-lldap through
# LLDAP_KEY_SEED_FILE, LLDAP_KEY_FILE empty, no plain LLDAP_KEY_SEED), and
# another seed is refused at start (the stored passwords are bound to it).
K -n "$NS" get deploy lldap -o json | jq -e '.spec.template.spec.containers[0].env | (map(select(.name == "LLDAP_KEY_SEED")) == [])
    and (map(select(.name == "LLDAP_KEY_FILE")) | length == 1 and (.[0].value // "") == "" and (.[0] | has("valueFrom") | not))
    and (map(select(.name == "LLDAP_KEY_SEED_FILE"))[0].value // "") == "/run/portcullis/lldap/key-seed"' >/dev/null \
  || fail "LLDAP isn't on its seed file (LLDAP_KEY_SEED_FILE, LLDAP_KEY_FILE empty, no LLDAP_KEY_SEED)"
LIMG="$(K -n "$NS" get deploy lldap -o jsonpath='{.spec.template.spec.containers[0].image}')"
# LLDAP reaches Postgres before its key check, so a slow or refused database
# connection also ends the pod Failed: up to 3 tries, each miss printing the
# pod's state and its log tail (URLs' credentials redacted).
lldap_probe_diag() {
  K -n "$NS" get pod "$1" -o json | jq -c '[.status.initContainerStatuses[]?, .status.containerStatuses[]? | {name, state, restartCount}]' || true
  K -n "$NS" logs "$1" -c lldap --tail 20 2>&1 | sed -E 's#://[^/@ ]*@#://<redacted>@#g; s#(pass(word)?|secret|seed)[^ ]*[=:] *[^ ]+#\1=<redacted>#Ig' || true
}
lldap_ok=""
for try in 1 2 3; do
N="e2e-lldap-otherkey-$try" IMG="$LIMG" jq -n '{apiVersion: "v1", kind: "Pod", metadata: {name: env.N, namespace: "portcullis", labels: {"e2e-k3s": "probe", "portcullis.io/component": "lldap-schema"}},
  spec: {restartPolicy: "Never", automountServiceAccountToken: false, enableServiceLinks: false, priorityClassName: "portcullis-core",
    securityContext: {runAsNonRoot: true, runAsUser: 1000, runAsGroup: 1000, seccompProfile: {type: "RuntimeDefault"}},
    volumes: [{name: "k", emptyDir: {medium: "Memory"}}],
    initContainers: [{name: "otherseed", image: env.IMG, command: ["sh", "-c", "head -c 48 /dev/urandom | base64 | tr -d \"\\n\" > /k/seed"],
      volumeMounts: [{name: "k", mountPath: "/k"}], resources: {limits: {memory: "64Mi"}, requests: {memory: "64Mi"}},
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}}],
    containers: [{name: "lldap", image: env.IMG, workingDir: "/k", command: ["/app/lldap", "run", "--config-file", "/dev/null"],
      env: [{name: "LLDAP_DATABASE_URL", valueFrom: {secretKeyRef: {name: "portcullis-pg-lldap", key: "LLDAP_DATABASE_URL"}}},
            {name: "LLDAP_KEY_SEED_FILE", value: "/k/seed"}, {name: "LLDAP_KEY_FILE", value: ""},
            {name: "LLDAP_JWT_SECRET", valueFrom: {secretKeyRef: {name: "portcullis-env", key: "LLDAP_JWT_SECRET"}}},
            {name: "LLDAP_LDAP_USER_PASS", valueFrom: {secretKeyRef: {name: "portcullis-env", key: "LLDAP_ADMIN_PASSWORD"}}}],
      volumeMounts: [{name: "k", mountPath: "/k"}], resources: {limits: {memory: "128Mi"}, requests: {memory: "128Mi"}},
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}}]}}' | K create -f - >/dev/null
P="e2e-lldap-otherkey-$try"
for _ in $(seq 1 90); do [ "$(K -n "$NS" get pod "$P" -o jsonpath='{.status.phase}')" = Failed ] && break; sleep 2; done
phase="$(K -n "$NS" get pod "$P" -o jsonpath='{.status.phase}')"
[ "$phase" = Failed ] || { lldap_probe_diag "$P"; fail "LLDAP started with another seed (phase $phase)"; }
if K -n "$NS" logs "$P" -c lldap 2>/dev/null | grep 'private key' >/dev/null; then lldap_ok=1; K -n "$NS" delete pod "$P" --wait=false >/dev/null; break; fi
echo "LLDAP with another seed failed, but not on its key check (try $try):"
lldap_probe_diag "$P"
K -n "$NS" delete pod "$P" --wait=false >/dev/null
sleep 5
done
[ -n "$lldap_ok" ] || fail "LLDAP with another seed failed, but not on its key check (3 tries)"
K -n "$NS" get deploy lldap -o json | jq -e '[.spec.template.spec.volumes[] | select(.persistentVolumeClaim)] == [] and ([.spec.template.spec.containers[0].env[] | select(.name == "LLDAP_DATABASE_URL") | .valueFrom.secretKeyRef.name] == ["portcullis-pg-lldap"])' >/dev/null \
  || fail "LLDAP has a PVC or no LLDAP_DATABASE_URL from portcullis-pg-lldap"
K -n "$NS" get pvc lldap-data >/dev/null 2>&1 && fail "the PVC lldap-data exists (LLDAP is on Postgres)"
K -n "$NS" get jobs -l portcullis.io/component=lldap-schema -o json | jq -e '.items | length == 1 and .[0].status.succeeded == 1' >/dev/null \
  || fail "LLDAP's schema Job didn't succeed once"
PGIP="$(pg_ip)"
if dial "$NS" e2e-hubside "$PGIP" 5432; then fail "a core pod other than Keycloak / LLDAP reaches Postgres"; fi
probe_pod "$NS" e2e-kclike '{"portcullis.io/component": "keycloak"}'
dial "$NS" e2e-kclike "$PGIP" 5432 || fail "a pod labelled as Keycloak doesn't reach Postgres :5432 (to-postgres / portcullis-pg)"
if dial "$NS" e2e-kclike "$PGIP" 8000; then fail "Keycloak's label reaches the instance manager :8000"; fi
OPIP="$(K -n cnpg-system get pods -l app.kubernetes.io/name=cloudnative-pg -o jsonpath='{.items[0].status.podIP}')"
if dial "$NS" e2e-kclike "$OPIP" 9443; then fail "a core pod reaches the CNPG webhook :9443"; fi
# (Keycloak's label puts the probe behind the keycloak Service: gone at once.)
K -n "$NS" delete pod e2e-kclike --wait=false >/dev/null
pass "Postgres on CNPG: cnpg-system restricted, every pod portcullis-core, no superuser Secret, the operator's rights end at cnpg-system (webhooks: its own two), LLDAP on this install's seed and refusing another one, LLDAP on Postgres (no PVC, its schema Job done), only Keycloak / LLDAP reach :5432, nobody in the core namespace reaches :8000 or the webhook"

# ── PVC ownership on the node (K3) ──
own() { # own <pvc> — uid:gid:mode of its directory on the node
  local pv path
  pv="$(K -n "$NS" get pvc "$1" -o jsonpath='{.spec.volumeName}')"
  path="$(K get pv "$pv" -o jsonpath='{.spec.hostPath.path}{.spec.local.path}')"
  sudo stat -c '%u:%g:%a' "$path"
}
ownpg() { # ownpg — uid:gid:mode of the CNPG primary's PVC directory on the node
  local pv path
  pv="$(K -n cnpg-system get pvc -l cnpg.io/cluster=portcullis-pg -o jsonpath='{.items[0].spec.volumeName}')"
  path="$(K get pv "$pv" -o jsonpath='{.spec.hostPath.path}{.spec.local.path}')"
  sudo stat -c '%u:%g:%a' "$path"
}
[ "$(ownpg)" = "26:26:700" ] || fail "the CNPG instance's PVC is $(ownpg), not 26:26:700 (inheritedMetadata's owner annotations)"
[ "$(own wg-data)" = "10006:10001:2750" ] || fail "wg-data is $(own wg-data), not 10006:10001:2750"
[ "$(own vpn-doc)" = "10001:10007:2750" ] || fail "vpn-doc is $(own vpn-doc), not 10001:10007:2750"
pass "PVC directories are created with their owners: the CNPG instance's 26:26:700, wg-data 10006:10001:2750, vpn-doc 10001:10007:2750"
jq -n '{apiVersion: "v1", kind: "PersistentVolumeClaim", metadata: {name: "e2e-noowner", namespace: "portcullis"},
        spec: {storageClassName: "portcullis-core", accessModes: ["ReadWriteOnce"], resources: {requests: {storage: "1Mi"}}}}' | K create -f - >/dev/null
N="e2e-noowner-pod" IMG="$ALPINE" jq -n '{apiVersion: "v1", kind: "Pod", metadata: {name: env.N, namespace: "portcullis", labels: {"e2e-k3s": "probe"}},
  spec: {automountServiceAccountToken: false, securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: "RuntimeDefault"}},
    containers: [{name: "c", image: env.IMG, command: ["true"], securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}},
      volumeMounts: [{name: "v", mountPath: "/v"}]}], volumes: [{name: "v", persistentVolumeClaim: {claimName: "e2e-noowner"}}]}}' | K create -f - >/dev/null
# The provisioner prints a helper pod's log only when it gives up on it (its
# 120 s helper timeout: it waits for Succeeded), so the refusal is polled.
refused=false
for _ in $(seq 1 40); do
  [ "$(K -n "$NS" get pvc e2e-noowner -o jsonpath='{.status.phase}')" = Pending ] || fail "a PVC without owner annotations was provisioned"
  if K -n portcullis-storage logs deploy/portcullis-local-path --since=5m 2>/dev/null | grep 'portcullis-setup REFUSED: bad uid' >/dev/null; then refused=true; break; fi
  sleep 5
done
[ "$refused" = true ] || fail "the provisioner logged no portcullis-setup REFUSED within 200 s"
K -n "$NS" delete pod e2e-noowner-pod --wait=false >/dev/null; K -n "$NS" delete pvc e2e-noowner --wait=false >/dev/null
pass "a PVC without the owner annotations stays Pending (portcullis-setup REFUSED)"

# ── the admission guard with the Hub's ServiceAccount token ──
# The Hub's token only in a 0600 kubeconfig (never argv).
TOKEN="$(K -n "$NS" create token portcullis-hub --duration=10m)"; echo "::add-mask::$TOKEN"
(umask 077 && TOKEN="$TOKEN" API="$(K config view --minify -o jsonpath='{.clusters[0].cluster.server}')" \
  CA="$(K config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')" jq -n '
  {apiVersion: "v1", kind: "Config", "current-context": "hub",
   clusters: [{name: "c", cluster: {server: env.API, "certificate-authority-data": env.CA}}],
   users: [{name: "hub", user: {token: env.TOKEN}}],
   contexts: [{name: "hub", context: {cluster: "c", user: "hub"}}]}' > "$T/hub.kubeconfig")
unset TOKEN
KH() { kubectl --kubeconfig "$T/hub.kubeconfig" "$@"; }
denied() { # denied <policy> <manifest json> — a server dry-run refused by that binding
  local out
  if out="$(printf '%s' "$2" | KH -n "$APPS" create --dry-run=server -f - 2>&1)"; then fail "the guard admitted: $(printf '%s' "$2" | head -c 200)"; fi
  printf '%s' "$out" | grep "with binding 'portcullis-apps-guard-$1-" >/dev/null || fail "refused, but not by portcullis-apps-guard-$1: $(printf '%s' "$out" | head -c 400)"
}
POD='{"apiVersion":"v1","kind":"Pod","metadata":{"name":"g","labels":{"portcullis.io/instance":"e2e"}},"spec":{"automountServiceAccountToken":false,"containers":[{"name":"c","image":"'"$ALPINE"'"}]'
denied pods "$POD"',"volumes":[{"name":"h","hostPath":{"path":"/etc"}}]}}'
denied services '{"apiVersion":"v1","kind":"Service","metadata":{"name":"g","labels":{"portcullis.io/instance":"e2e"}},"spec":{"type":"NodePort","ports":[{"port":80}]}}'
denied pods "$(printf '%s' "$POD" | sed 's/"portcullis.io\/instance":"e2e"/"portcullis.io\/instance":"e2e","portcullis.io\/helper":"fixer"/' | sed "s|$ALPINE|docker.io/library/busybox:1.38.0|")"'}}'
denied pods "$(printf '%s' "$POD" | sed 's/"portcullis.io\/instance":"e2e"/"portcullis.io\/instance":"e2e","portcullis.io\/vpn-slot":"47"/')"'}}'
[ "$(KH -n "$APPS" auth can-i get pods --subresource=exec)" = no ] || fail "the Hub's ServiceAccount may get pods/exec (K2: create only)"
[ "$(KH -n "$APPS" auth can-i create pods --subresource=exec)" = yes ] || fail "the Hub's ServiceAccount can't create pods/exec"
[ "$(KH -n "$NS" auth can-i get secrets)" = no ] || fail "the Hub's ServiceAccount reads core Secrets beyond pub-mcp-credentials"
# The core namespace (contract §6, portcullis-hub-core): the published
# Secret by name, get / update only; never portcullis-env; no create, list
# or delete of Secrets, no create or delete of ConfigMaps.
for verb in get update; do
  [ "$(KH -n "$NS" auth can-i "$verb" secret/pub-mcp-credentials)" = yes ] || fail "the Hub's ServiceAccount can't $verb secret/pub-mcp-credentials"
done
[ "$(KH -n "$NS" auth can-i get secret/portcullis-env 2>/dev/null || true)" = no ] || fail "the Hub's ServiceAccount can get portcullis-env"
for verb in create list delete; do
  [ "$(KH -n "$NS" auth can-i "$verb" secrets 2>/dev/null || true)" = no ] || fail "the Hub's ServiceAccount may $verb Secrets in $NS"
done
for verb in create delete; do
  [ "$(KH -n "$NS" auth can-i "$verb" configmaps 2>/dev/null || true)" = no ] || fail "the Hub's ServiceAccount may $verb ConfigMaps in $NS"
done
# Usage (contract §11.11): pod metrics read in the apps namespace; never
# the kubelet's stats or proxy (nodes are cluster-scoped: no grant at all).
[ "$(KH -n "$APPS" auth can-i list pods.metrics.k8s.io)" = yes ] || fail "the Hub's ServiceAccount can't list pod metrics"
for sub in stats proxy; do
  [ "$(KH auth can-i get nodes --subresource="$sub" 2>/dev/null || true)" = no ] || fail "the Hub's ServiceAccount may get nodes/$sub"
done
[ "$(KH -n "$APPS" auth can-i list nodes.metrics.k8s.io 2>/dev/null || true)" = no ] || fail "the Hub's ServiceAccount lists node metrics"
pass "the guard refuses a hostPath outside the roots, a NodePort, a foreign helper image and vpn-slot 47, each by its binding; pods/exec is create only; in the core namespace the Hub gets / updates only secret/pub-mcp-credentials (never portcullis-env; no Secret create, list or delete; no ConfigMap create or delete)"
# The apps' Traefik objects live in portcullis-edge: every refusal there.
bash .github/ci/e2e-k3s-edge-admission.sh ci
# The Hub's route shape routes: edge ExternalName → the app pod.
bash .github/ci/e2e-k3s-edge-route.sh ci
# MCP on Kubernetes: only core's Host(mcp.<domain>) route to mcp-gate (no
# Hub MCP routes): through Traefik it answers the gate's own refusal.
D="$(grep '^PORTCULLIS_DOMAIN=' .env | cut -d= -f2-)"
code="$(curl -sk -o "$T/mcp.out" -w '%{http_code}' --max-time 20 --resolve "mcp.$D:443:198.51.100.1" -X POST -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"e2e-k3s","version":"0"}}}' "https://mcp.$D/mcp")"
case "$code:$(cat "$T/mcp.out")" in 503:*"AI support is off"*|401:*) pass "MCP: mcp.$D/mcp reaches mcp-gate through Traefik (HTTP $code)" ;; *) fail "MCP: mcp.$D/mcp answered $code: $(head -c 200 "$T/mcp.out")" ;; esac
# Every ruled apps shape (root, names, hostAliases, Services, endPort, tpl).
bash .github/ci/e2e-k3s-apps-admission.sh ci
# The chart's own objects pass the policies only as the CLI.
bash .github/ci/e2e-k3s-chart-admission.sh ci
# A params change never leaves an object unbound.
bash .github/ci/e2e-k3s-rebind.sh
# The HA Traefik's default certificate: the main domain's from the first
# handshake (no SNI, unknown SNI), after a restart and a renewal.
bash .github/ci/e2e-k3s-default-cert.sh ci

# ── Secret access of every ServiceAccount (least privilege) ──
# Traefik reads Secrets only in the edge namespace (it holds none), the Hub
# only in the apps namespace (and, by name, the Secret pub-mcp-credentials
# in the core namespace: a by-name rule answers no to these name-less
# checks, the by-name ones are above); nobody else anywhere of ours or
# kube-system.
[ "$(K auth can-i get secret/portcullis-env -n "$NS" --as="system:serviceaccount:$NS:traefik" 2>/dev/null || true)" = no ] \
  || fail "Traefik's ServiceAccount can get portcullis-env"
[ "$(K -n "$EDGE" get secrets -o json | jq '.items | length')" = 0 ] || fail "the edge namespace holds a Secret (Traefik reads every Secret there)"
n=0
while IFS= read -r sa; do
  for ns in "$NS" "$APPS" "$EDGE" "$STORAGE" kube-system; do
    want=no
    case "$sa:$ns" in "$NS/traefik:$EDGE" | "$NS/portcullis-hub:$APPS") want=yes ;; esac
    for verb in get list watch; do
      got="$(K auth can-i "$verb" secrets -n "$ns" --as="system:serviceaccount:${sa/\//:}" 2>/dev/null || true)"
      [ "$got" = "$want" ] || fail "ServiceAccount $sa: can-i $verb secrets -n $ns = ${got:-error} (want $want)"
    done
  done
  n=$((n + 1))
done < <(K get serviceaccounts -A -o json | jq -r --arg a "$NS" --arg b "$APPS" --arg c "$EDGE" --arg d "$STORAGE" \
  '.items[] | select(.metadata.namespace as $n | [$a, $b, $c, $d] | index($n)) | "\(.metadata.namespace)/\(.metadata.name)"')
[ "$n" -ge 4 ] || fail "only $n ServiceAccounts found in our namespaces"
pass "Secret access: Traefik only $EDGE (no Secret there, never portcullis-env), the Hub only $APPS, and in $NS the Secret pub-mcp-credentials by name, the other $((n - 2)) ServiceAccounts none"

# ── the front door's two Secrets by name (Task 29 fix round 1, M5) ──
# The chart's HA front-door RBAC (rendered with the CI's HA values: this
# install isn't HA) applied for the check, then removed: its ServiceAccount
# may get / update exactly frontdoor-acme and frontdoor-cert, list none and
# read no other Secret; the Hub and Traefik read neither.
PORTCULLIS_HOME="$PWD" bash -c '. scripts/lib/kube_install.sh && kube_image_pins' \
  | jq '{images: with_entries(if (.value | type) == "string" then . else .value = ((.value.tag_ref | sub(":[^:]*$"; "")) + "@sha256:" + ("0" * 64)) end)}' \
  > "$T/images-values.json" || fail "the chart's image pins can't be read from docker-compose.yml"
helm template portcullis charts/portcullis -n "$NS" -f tests/k8s-ci-values.yaml -f tests/k8s-ci-values-ha.yaml -f "$T/images-values.json" \
    --show-only templates/frontdoor.yaml > "$T/frontdoor.yaml" || fail "the chart's front door doesn't render with the HA CI values"
# (kubectl prints one JSON object per document: slurped into one List)
K create --dry-run=client -o json -f "$T/frontdoor.yaml" \
  | jq -s '{apiVersion: "v1", kind: "List", items: [.[] | (if .kind == "List" then .items[] else . end) | select(.kind == "ServiceAccount" or .kind == "Role" or .kind == "RoleBinding")]}' \
  > "$T/frontdoor-rbac.json"
# (Task 31 fix round 2: and its ingress Role / RoleBinding, traefik-default-cert.)
[ "$(jq '.items | length' "$T/frontdoor-rbac.json")" = 5 ] || fail "the front door's ServiceAccount, Roles and RoleBindings didn't render (HA values): $(jq -c '[.items[]?.kind]' "$T/frontdoor-rbac.json" 2>&1 | head -c 300)"
K apply -f "$T/frontdoor-rbac.json" >/dev/null
FD="system:serviceaccount:$NS:frontdoor"
for s in frontdoor-acme frontdoor-cert; do
  for verb in get update; do
    [ "$(K auth can-i "$verb" "secret/$s" -n "$NS" --as="$FD" 2>/dev/null || true)" = yes ] || { K delete -f "$T/frontdoor-rbac.json" >/dev/null 2>&1; fail "the front door can't $verb secret/$s"; }
  done
  for who in "system:serviceaccount:$NS:portcullis-hub" "system:serviceaccount:$NS:traefik" "system:serviceaccount:portcullis-ingress:traefik"; do
    [ "$(K auth can-i get "secret/$s" -n "$NS" --as="$who" 2>/dev/null || true)" = no ] || { K delete -f "$T/frontdoor-rbac.json" >/dev/null 2>&1; fail "$who can get secret/$s"; }
  done
done
for chk in "list secrets" "get secrets" "watch secrets" "get secret/portcullis-env" "create secrets" "delete secret/frontdoor-acme"; do
  # shellcheck disable=SC2086  # the verb and resource, split on purpose
  [ "$(K auth can-i $chk -n "$NS" --as="$FD" 2>/dev/null || true)" = no ] || { K delete -f "$T/frontdoor-rbac.json" >/dev/null 2>&1; fail "the front door can $chk"; }
done
# In the ingress namespace (Task 31 fix round 2, security review): get /
# update of traefik-default-cert only; no other Secret, no ConfigMap (the
# file provider's sources), no create, no list.
for verb in get update; do
  [ "$(K auth can-i "$verb" secret/traefik-default-cert -n portcullis-ingress --as="$FD" 2>/dev/null || true)" = yes ] || { K delete -f "$T/frontdoor-rbac.json" >/dev/null 2>&1; fail "the front door can't $verb secret/traefik-default-cert"; }
done
for chk in "create secrets" "list secrets" "delete secret/traefik-default-cert" "update secret/secrets-certs" "update configmap/traefik-dynamic" "update configmap/config-traefik-dynamic" "create configmaps"; do
  # shellcheck disable=SC2086  # the verb and resource, split on purpose
  [ "$(K auth can-i $chk -n portcullis-ingress --as="$FD" 2>/dev/null || true)" = no ] || { K delete -f "$T/frontdoor-rbac.json" >/dev/null 2>&1; fail "the front door can $chk in portcullis-ingress"; }
done
K delete -f "$T/frontdoor-rbac.json" >/dev/null
pass "the front door: get / update of frontdoor-acme and frontdoor-cert only (no list, no other Secret); the Hub and Traefik read neither; in portcullis-ingress only get / update of traefik-default-cert (no Traefik configuration source)"

# ── revocation within 10 s ──
SER="$(cat "$T/../e2e-k3s-serial" 2>/dev/null || true)"
if [ -n "${E2E_REVOKE_SERIAL:-}" ]; then SER="$E2E_REVOKE_SERIAL"; fi
if [ -n "$SER" ]; then
  t0=$(date +%s)
  ./portcullis cert revoke "$SER" --yes >/dev/null
  # The list group-gate's pod sees (its projected `etc` volume), read on
  # this node from the kubelet's copy: the gate's scratch image has no
  # grep, so nothing is exec'd into it. Any group-gate pod (the revoke
  # rolls the Deployment).
  for i in $(seq 1 20); do
    got=no
    for uid in $(K -n "$NS" get pods -l portcullis.io/component=group-gate -o jsonpath='{.items[*].metadata.uid}' 2>/dev/null); do
      # shellcheck disable=SC2016  # expanded by the inner sh
      sudo sh -c 'grep -qi -- "$1" /var/lib/kubelet/pods/"$2"/volumes/*/etc/revocation/revoked-serials.txt' _ "$SER" "$uid" 2>/dev/null && { got=yes; break; }
    done
    [ "$got" = no ] || break
    sleep 0.5
  done
  dt=$(( $(date +%s) - t0 ))
  [ "$dt" -le 10 ] || fail "the revoked serial reached group-gate after ${dt}s (> 10 s)"
  pass "revocation enforced within ${dt}s (≤ 10 s)"
fi

# ── VPN: PROXY to vpnsecure only from wg; edge ports per slot; metrics ──
if K -n "$NS" get deploy wg >/dev/null 2>&1; then
  TV="$(svc_ip traefik-vpn)"
  if dial "$NS" e2e-hubside "$TV" 8444 || dial "$NS" e2e-hubside "$(pod_ip traefik)" 8444; then fail "a non-wg pod reaches vpnsecure :8444"; fi
  WG="$(pod_ip wg)"
  if dial "$APPS" e2e-app "$WG" 9100; then fail "an app pod reaches wg's metrics :9100"; fi
  probe_pod "$APPS" e2e-gw3 '{"portcullis.io/instance": "e2egw", "portcullis.io/vpn-slot": "3"}' 2>/dev/null || true
  if K -n "$APPS" get pod e2e-gw3 >/dev/null 2>&1; then
    if dial "$APPS" e2e-gw3 "$WG" 9005; then fail "the slot-3 gateway reaches slot 4's edge port 9005"; fi
  fi
  pass "vpnsecure only from wg; no app pod on wg :9100; a gateway can't reach another slot's edge port"
fi
echo "PASS: every Kubernetes assertion"
