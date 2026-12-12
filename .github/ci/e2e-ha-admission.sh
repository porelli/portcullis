#!/usr/bin/env bash
# e2e-ha-admission.sh <kube context> — the HA pod policies against a live
# API server (plan Task 24 fix round 1, security review): applies
# portcullis-fencing-pods (ha_render fencing's policy + binding) and the
# host probes' namespace with portcullis-ha-probe-pods and its params
# (ha.sh _ha_probe_setup), then server-dry-runs every vector of
# tests/ha_admission_vectors.json: an allowed one must be admitted, a
# refused one refused BY ITS POLICY (the message names it); an
# "ephemeral" vector adds an ephemeral container to its (admitted, real)
# pod through pods/ephemeralcontainers; a "node" vector patches the first
# Node (or its "target", @NODE2@ = the second) as a node identity or SNR's
# manager under portcullis-node-labels
# (round 3 I1: the storm guard's inputs); frontdoor-status writes under
# portcullis-frontdoor-status (Task 28 fix round 1); the descheduler's
# pods under portcullis-core-descheduler (R36-15); removed node
# identities' Node and CSR writes under portcullis-removed-nodes (Task 30
# fix round 2; "subresource" = a status update). Run by
# e2e-ha-vm (Task 33) after the HA installs; locally against k3d / k3s.
# With HUB_DEV=1 + PORTCULLIS_DEV_SNR_IMAGE the vectors' SNR image is that
# one (as ha_render's).
set -euo pipefail
cd "$(dirname "$0")/../.."
ctx="${1:?usage: e2e-ha-admission.sh <kube context>}"
export PORTCULLIS_KUBE_CONTEXT="$ctx" PORTCULLIS_KUBE_INSTALL_ID="${PORTCULLIS_KUBE_INSTALL_ID:-0e2e0000-0000-4000-8000-0000000000aa}"
lib() { bash -c 'source scripts/lib/common.sh; '"$1"; }
# The class the shapes (and the in-force check pod) name first: the
# admission chain looks it up before any policy judges.
kubectl --context "$ctx" apply --server-side --force-conflicts --field-manager=portcullis-cli -f kube/priorityclasses.yaml >/dev/null
lib '_ha_probe_setup; psa="$(kube_psa fencing)"; kube_namespace_apply portcullis-fencing $psa'
# The policies and the ServiceAccounts the shapes run as.
for ns in portcullis-fencing portcullis-ha-probe; do
  kubectl --context "$ctx" -n "$ns" create serviceaccount vector-sa --dry-run=client -o json | kubectl --context "$ctx" apply -f - >/dev/null
done
lib 'ha_render fencing' | python3 -c 'import sys, yaml, json
keep = ("ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding")
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": [d for d in yaml.safe_load_all(sys.stdin) if d and (d["kind"].startswith("ValidatingAdmissionPolicy") or d["kind"] in keep)]}))' \
  | kubectl --context "$ctx" apply --server-side --force-conflicts --field-manager=portcullis-cli -f - >/dev/null
# portcullis-node-labels (round 3 I1) with its binding and a params
# ConfigMap of a test generation; SNR's RBAC above lets the manager patch.
kubectl --context "$ctx" create namespace portcullis --dry-run=client -o json | kubectl --context "$ctx" apply -f - >/dev/null
cli="$(kubectl --context "$ctx" auth whoami -o jsonpath='{.status.userInfo.username}')"
# The descheduler's two images (core Task 36 ruling R36-15) as the CLI
# renders them (name@sha256: kube_pinned_image), so the install's own
# descheduler pods pass these params too.
dimg="$(lib 'kube_pinned_image descheduler')"
# The gate's binary is the Hub's (R36-21): the install's own Hub image (its
# live params' hubImage), so its descheduler pods pass these params too;
# the vectors carry a fixed one, rewritten to it below (as the SNR image).
hvec="$(jq -r '.[] | select(.name == "descheduler: the chart'"'"'s pod") | .pod.spec.initContainers[0].image' tests/ha_admission_vectors.json)"
# Exactly the params the install's own descheduler binding names (HA
# follow-ups 4, item 5: the first labelled params ConfigMap was taken, and
# an older generation's — kept KUBE_PARAMS_GRACE after an `up` changed the
# Hub image — failed "the chart's pod" under the live binding, now and
# then, as the names sorted).
himg=""
for pr in $(kubectl --context "$ctx" get validatingadmissionpolicybinding -l portcullis.io/binding -o json 2>/dev/null \
  | jq -r '.items[] | select(.spec.policyName == "portcullis-core-descheduler" and (.metadata.name | startswith("portcullis-core-guard-descheduler-"))) | .spec.paramRef.name'); do
  h="$(kubectl --context "$ctx" -n portcullis get configmap "$pr" -o jsonpath='{.data.hubImage}' 2>/dev/null)"
  [ -z "$himg" ] || [ "$himg" = "$h" ] || { echo "FAIL - two descheduler bindings in force with different Hub images ($himg, $h)"; exit 1; }
  himg="$h"
done
[ -n "$himg" ] || himg="$hvec"
kubectl --context "$ctx" -n portcullis create configmap portcullis-admission-params --from-literal=generation=e2e00000000000aa --from-literal=cliUsername="$cli" \
  --from-literal=deschedulerImage="$dimg" --from-literal=hubImage="$himg" --dry-run=client -o json \
  | kubectl --context "$ctx" apply -f - >/dev/null
# portcullis-frontdoor-status (Task 28 fix round 1): the ConfigMap (made by
# the CLI, as the chart does), and update rights for the front door's
# ServiceAccount and an intruder (RBAC allows both: only the policy tells
# them apart).
kubectl --context "$ctx" -n portcullis create configmap frontdoor-status --dry-run=client -o json | kubectl --context "$ctx" apply -f - >/dev/null
for sa in frontdoor vector-intruder descheduler; do
  kubectl --context "$ctx" -n portcullis create serviceaccount "$sa" --dry-run=client -o json | kubectl --context "$ctx" apply -f - >/dev/null
done
kubectl --context "$ctx" -n portcullis create role vector-frontdoor-status --verb=get,update,create --resource=configmaps --dry-run=client -o json | kubectl --context "$ctx" apply -f - >/dev/null
kubectl --context "$ctx" -n portcullis create rolebinding vector-frontdoor-status --role=vector-frontdoor-status \
  --serviceaccount=portcullis:frontdoor --serviceaccount=portcullis:vector-intruder --dry-run=client -o json | kubectl --context "$ctx" apply -f - >/dev/null
python3 -c 'import sys, yaml, json
docs = [d for f in sys.argv[1:] for d in yaml.safe_load_all(open(f)) if d]
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": [d for d in docs if d["metadata"]["name"] in ("portcullis-node-labels", "portcullis-nodes-guard-labels",
    "portcullis-frontdoor-status", "portcullis-core-guard-frontdoor-status", "portcullis-core-descheduler", "portcullis-core-guard-descheduler")]}))' \
  kube/admission/policies.yaml kube/admission/bindings.yaml \
  | kubectl --context "$ctx" apply --server-side --force-conflicts --field-manager=portcullis-cli -f - >/dev/null
# portcullis-removed-nodes (Task 30 fix round 2) on its own params, under
# e2e names (a real install's fixed binding portcullis-nodes-guard-removed
# and its params portcullis-removed-nodes are nodeadm's: never touched):
# kube/admission/removed-nodes.yaml's list, and a second binding on params
# without removedNodes that judges only objects labelled
# vector.example/nokey (R-M2). RBAC lets the identities without the Node
# authorizer (a system:nodes member without a node name, a node name
# without the group) write Nodes and CSRs, so the policy decides; the Node
# vector-removed exists for the UPDATE vectors (removed at the end).
python3 -c 'import sys, yaml, json
docs = [d for f in sys.argv[1:] for d in yaml.safe_load_all(open(f)) if d]
items = [d for d in docs if d["metadata"]["name"] in ("portcullis-removed-nodes", "portcullis-nodes-guard-removed")]
for d in list(items):
    if d["kind"] == "ConfigMap":
        d["metadata"]["name"] = "portcullis-removed-nodes-e2e"; d["data"]["generation"] = "e2e00000000000aa"
    elif d["kind"] == "ValidatingAdmissionPolicyBinding":
        nokey = json.loads(json.dumps(d))
        d["metadata"]["name"] += "-e2e"; d["spec"]["paramRef"]["name"] = "portcullis-removed-nodes-e2e"
        nokey["metadata"]["name"] += "-e2e-nokey"; nokey["spec"]["paramRef"]["name"] = "portcullis-removed-nodes-e2e-nokey"
        nokey["spec"]["matchResources"]["objectSelector"] = {"matchLabels": {"vector.example/nokey": "true"}}
        items.append(nokey)
items.append({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "portcullis-removed-nodes-e2e-nokey", "namespace": "portcullis"},
              "data": {"generation": "e2e0nokey0000000"}})
items += [{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "vector-node-writer"},
           "rules": [{"apiGroups": [""], "resources": ["nodes", "nodes/status"], "verbs": ["create", "update"]},
                     {"apiGroups": ["certificates.k8s.io"], "resources": ["certificatesigningrequests"], "verbs": ["create"]}]},
          {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "vector-node-writer"},
           "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "vector-node-writer"},
           "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": n} for n in ("vector-nodes-member", "system:node:vector-removed")]}]
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))' \
  kube/admission/policies.yaml kube/admission/bindings.yaml kube/admission/removed-nodes.yaml \
  | kubectl --context "$ctx" apply --server-side --force-conflicts --field-manager=portcullis-cli -f - >/dev/null
trap 'kubectl --context "$ctx" delete node vector-removed --ignore-not-found >/dev/null 2>&1 || true' EXIT
jq -c '[.[] | select(.policy == "portcullis-removed-nodes" and (.update // false) and .object.kind == "Node")][0].object' tests/ha_admission_vectors.json \
  | kubectl --context "$ctx" apply --server-side --force-conflicts --field-manager=portcullis-cli -f - >/dev/null
# portcullis-barman-rbac (Task 26 review M4) with the plugin's Role (its
# create right), in cnpg-system, confirmed in force.
kubectl --context "$ctx" create namespace cnpg-system --dry-run=client -o json | kubectl --context "$ctx" apply -f - >/dev/null
lib 'HA_DIR=kube/ha KUBE_BARMAN_NS=cnpg-system; _ha_barman_policy_apply' || { echo "FAIL - portcullis-barman-rbac isn't in force"; exit 1; }
# The Role the plugin makes for the Cluster (its pinned shape, made here as
# the CLI): a RoleBinding create needs the Role it names to exist.
jq -c '.[] | select(.policy == "portcullis-barman-rbac" and .allowed and .object.kind == "Role") | .object' tests/ha_admission_vectors.json \
  | kubectl --context "$ctx" apply --server-side --force-conflicts --field-manager=portcullis-cli -f - >/dev/null
node="$(kubectl --context "$ctx" get nodes -o jsonpath='{.items[0].metadata.name}')"
node2="$(kubectl --context "$ctx" get nodes -o jsonpath='{.items[1].metadata.name}')"
[ -n "$node2" ] || { echo "FAIL - the node vectors need two Nodes"; exit 1; }
pinned="$(lib 'printf %s "$HA_SNR_IMAGE"')" img="$(lib ha_snr_image)"
sleep 3   # the bindings see their params
# conflict_retry <cmd…>: cmd's output, retried up to 4 times only while it is
# a 409 Conflict (the object changed under a replace: main CI 48236785755);
# the last answer is returned as is and judged as any other, so a retry
# can't turn a refusal into a pass.
conflict_retry() {
  local out rc i
  for i in 1 2 3 4; do
    out="$("$@" 2>&1)" && rc=0 || rc=$?
    case "$out" in
      *"(Conflict)"*"the object has been modified"*) [ "$i" -lt 4 ] && { sleep "${CONFLICT_RETRY_SLEEP:-1}"; continue; } ;;
    esac
    break
  done
  printf '%s' "$out"
  return "$rc"
}
# The ephemeral-container replace on the live pod (read, modify, replace).
eph_replace() {
  kubectl --context "$ctx" -n "$1" get pod "$2" -o json | jq --argjson e "$3" '.spec.ephemeralContainers = $e' \
    | kubectl --context "$ctx" replace --subresource=ephemeralcontainers --dry-run=server -f -
}

fail=0 n=0
while IFS= read -r v; do
  n=$((n + 1))
  name="$(jq -r .name <<<"$v")" allowed="$(jq -r .allowed <<<"$v")" policy="$(jq -r .policy <<<"$v")"
  if [ "$(jq -r '.node // false' <<<"$v")" = true ]; then
    # A Node patch as a node identity / SNR's manager (impersonated).
    as=(--as "$(jq -r .as.user <<<"$v" | sed "s|@NODE@|$node|")")
    while IFS= read -r g; do as+=(--as-group "$g"); done < <(jq -r '.as.groups[]' <<<"$v")
    tn="$(jq -r '.target // "@NODE@"' <<<"$v" | sed "s|@NODE2@|$node2|; s|@NODE@|$node|")"
    if jq -e '.taints_add' <<<"$v" >/dev/null; then
      p="$(kubectl --context "$ctx" get node "$tn" -o json | jq -c --argjson a "$(jq -c .taints_add <<<"$v")" '{spec: {taints: ((.spec.taints // []) + $a)}}')"
    else p="$(jq -c .patch <<<"$v")"; fi
    out="$(kubectl --context "$ctx" "${as[@]}" patch node "$tn" --type=merge -p "$p" --dry-run=server 2>&1)" && got=true || got=false
  elif [ "$(jq -r '.ephemeral // false' <<<"$v")" = true ]; then
    # pods/ephemeralcontainers: an admitted pod made for real, then the
    # subresource update (server dry-run), then the pod removed.
    ns="$(jq -r .pod.metadata.namespace <<<"$v")" pn="$(jq -r .pod.metadata.name <<<"$v")"
    jq -c .pod <<<"$v" | sed "s|$pinned|$img|g" | kubectl --context "$ctx" create -f - >/dev/null
    out="$(conflict_retry eph_replace "$ns" "$pn" "$(jq -c .ephemeralContainers <<<"$v")")" && got=true || got=false
    kubectl --context "$ctx" -n "$ns" delete pod "$pn" --wait=false >/dev/null 2>&1 || true
  elif jq -e '.object' <<<"$v" >/dev/null; then
    # An object created as an identity (Task 26 review M4: the barman plugin's RBAC).
    as=(--as "$(jq -r .as.user <<<"$v")")
    while IFS= read -r g; do as+=(--as-group "$g"); done < <(jq -r '.as.groups[]' <<<"$v")
    # A bound token's extra (the frontdoor-status vectors: its pod name).
    while IFS= read -r x; do as+=(--as-user-extra "$x"); done < <(jq -r '(.as.extra // {}) | to_entries[] | "\(.key)=\(.value)"' <<<"$v")
    verb=(create); [ "$(jq -r '.update // false' <<<"$v")" != true ] || verb=(replace)
    # A subresource update (Task 30 fix round 2: nodes/status).
    sub="$(jq -r '.subresource // empty' <<<"$v")"; [ -z "$sub" ] || verb+=(--subresource="$sub")
    obj="$(jq -c .object <<<"$v")"
    # A Node update is the live Node (its podCIDRs, set once by the node
    # IPAM, and the taints the node lifecycle controller adds: a change to
    # either is refused before this policy) with the vector's metadata.
    # vector-removed has no kubelet, so the controller keeps changing its
    # taints: one that moved between the read and the replace is refused by
    # NodeRestriction ("not allowed to modify taints"), so that answer alone
    # is retried (re-read, up to 4 times); the last answer is judged as is.
    if [ "${verb[0]}" = replace ] && [ "$(jq -r .kind <<<"$obj")" = Node ]; then
      vobj="$obj"
      for i in 1 2 3 4; do
        obj="$(kubectl --context "$ctx" get node "$(jq -r .metadata.name <<<"$vobj")" -o json | jq -c --argjson o "$vobj" 'del(.metadata.resourceVersion) * ($o | del(.spec))')"
        out="$(printf '%s' "$obj" | kubectl --context "$ctx" "${as[@]}" "${verb[@]}" --dry-run=server -f - 2>&1)" && got=true || got=false
        case "$out" in *"is not allowed to modify taints"*) [ "$i" -lt 4 ] && { sleep 1; continue; } ;; esac
        break
      done
    else
      out="$(printf '%s' "$obj" | kubectl --context "$ctx" "${as[@]}" "${verb[@]}" --dry-run=server -f - 2>&1)" && got=true || got=false
    fi
  else
    out="$(jq -c .pod <<<"$v" | sed "s|$pinned|$img|g; s|$hvec|$himg|g" | kubectl --context "$ctx" create --dry-run=server -f - 2>&1)" && got=true || got=false
  fi
  if [ "$allowed" = true ] && [ "$got" = true ]; then echo "ok   - $name: admitted"
  elif [ "$allowed" = false ] && [ "$got" = false ] && grep -q "$policy" <<<"$out" && grep -qF -- "$(jq -r '.reason_contains // ""' <<<"$v")" <<<"$out"; then echo "ok   - $name: refused by $policy"
  elif [ "$allowed" = false ] && [ "$got" = false ] && also="$(jq -r '.also_refused_by // empty' <<<"$v")" && [ -n "$also" ] && grep -qF "$also" <<<"$out"; then
    echo "ok   - $name: refused before $policy ($also)"
  else echo "FAIL - $name: allowed=$allowed got=$got: $(head -c 300 <<<"$out")"; fail=1; fi
done < <(jq -c '.[]' tests/ha_admission_vectors.json)
echo "$n vectors"
exit "$fail"
