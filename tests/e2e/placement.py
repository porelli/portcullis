"""Core replicas' placement (core Task 36 ruling R36-15): the nodes a pod
template can run on now, and the workloads with more than ceil(replicas /
eligible nodes) live pods on one node. Used by e2e_ha_vm.py's settle() and
e2e_ha.py's ha_rebalance; unit-tested by tests/test_e2e_ha_vm.py. Stdlib
only."""
from __future__ import annotations

import math


def _expr_ok(labels: dict, e: dict) -> bool:
    k, op, vals = e.get("key"), e.get("operator"), e.get("values") or []
    if op == "In":
        return labels.get(k) in vals
    if op == "NotIn":
        return labels.get(k) not in vals
    if op == "Exists":
        return k in labels
    if op == "DoesNotExist":
        return k not in labels
    return False  # Gt / Lt: no core workload uses them; never eligible


def _tolerates(tols: list, taint: dict) -> bool:
    for t in tols:
        if t.get("effect") not in (None, "", taint.get("effect")):
            continue
        if t.get("operator") == "Exists" and t.get("key") in (None, "", taint.get("key")):
            return True
        if t.get("key") == taint.get("key") and t.get("value", "") == taint.get("value", ""):
            return True
    return False


def eligible_nodes(spec: dict, nodes: list) -> list[str]:
    """The nodes a pod template can run on now: Ready, schedulable, its
    nodeSelector and required node affinity (one term matching), every
    NoSchedule / NoExecute taint tolerated."""
    sel = spec.get("nodeSelector") or {}
    terms = (((spec.get("affinity") or {}).get("nodeAffinity") or {}).get("requiredDuringSchedulingIgnoredDuringExecution") or {}).get("nodeSelectorTerms")
    tols = spec.get("tolerations") or []
    out = []
    for n in nodes:
        labels = n["metadata"].get("labels") or {}
        if n["spec"].get("unschedulable") or not any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"].get("conditions", [])):
            continue
        if any(labels.get(k) != v for k, v in sel.items()):
            continue
        if terms and not any(all(_expr_ok(labels, e) for e in t.get("matchExpressions") or []) for t in terms):
            continue
        if any(t.get("effect") in ("NoSchedule", "NoExecute") and not _tolerates(tols, t) for t in n["spec"].get("taints") or []):
            continue
        out.append(n["metadata"]["name"])
    return out


def placement_problems(workloads: list, pods: list, nodes: list) -> list[str]:
    """Core Task 36 ruling R36-15: no core Deployment / StatefulSet has more
    than ceil(replicas / eligible nodes) live pods on one node (VM run
    47078922967: after vm2's reboot keycloak 2/3, the sessions master and 2
    of 3 Sentinels sat on vm3, and losing vm3 took sign-in down). Each
    problem names the workload and the node."""
    out = []
    for w in workloads:
        want = w["spec"].get("replicas", 1) or 0
        sel = (w["spec"].get("selector") or {}).get("matchLabels") or {}
        if want < 2 or not sel:
            continue
        el = eligible_nodes(w["spec"]["template"]["spec"], nodes)
        if not el:
            continue
        limit = math.ceil(want / len(el))
        per: dict[str, int] = {}
        for p in pods:
            labels = p["metadata"].get("labels") or {}
            if p["metadata"].get("deletionTimestamp") or (p.get("status") or {}).get("phase") in ("Succeeded", "Failed"):
                continue
            if any(labels.get(k) != v for k, v in sel.items()) or not p["spec"].get("nodeName"):
                continue
            per[p["spec"]["nodeName"]] = per.get(p["spec"]["nodeName"], 0) + 1
        for node, c in sorted(per.items()):
            if c > limit:
                out.append(f"{w.get('kind', 'workload')} {w['metadata']['name']}: {c} of {want} replicas on node {node} "
                           f"(at most {limit} over {len(el)} eligible nodes: {', '.join(el)})")
    return out
