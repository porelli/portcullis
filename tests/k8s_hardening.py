#!/usr/bin/env python3
"""The hardening baseline on every pod the chart renders (Task 13, spec §5):
portcullis.io/component, its net labels, automountServiceAccountToken false
(but traefik and hub), drop ALL, no privilege escalation, a read-only root
(but keycloak, as on Docker), RuntimeDefault seccomp, runAsNonRoot,
the memory request portcullis.memRequest's (≤ the limit), portcullis.io/config-hash; and no workload in the
core namespace that PSA `restricted` would refuse. Also: no randAlphaNum /
randAscii / genPrivateKey anywhere in the chart, every image by digest.
Secret access (least privilege): every ServiceAccount's get / list / watch
on Secrets, per namespace, from the chart's and kube/storage's RBAC, is
exactly SECRET_READERS (Traefik only the edge namespace, which renders no
Secret; the Hub only the apps namespace; nobody the core one, which holds
portcullis-env, the age / wg / vault Secrets); Traefik watches only the edge
namespace, and every core IngressRoute / Middleware lives there.
HA (contract §20.10, plan Task 19): the baseline on every HA pod; the HA
shape (tests/k8s-ci-values-ha.yaml): the gates ×ha.gateReplicas (group-gate
and mcp-gate StatefulSets with a data PVC per replica), Keycloak ×2/3 and
Alertmanager ×2 StatefulSets, a PDB from 2 replicas, spread, no replicated
pod (nor the Hub) on a node-local PVC, the 30 s tolerations, the replicated
volumes <name>-r, Traefik a DaemonSet in portcullis-ingress with hostPort
80 / 443 only there; the log ports and the gate's own pruning only in HA, no
shared gate / wg data mount. Memory: request = the measured peak × 1.25
(values memoryPeakMi), at most the limit.

  python3 tests/k8s_hardening.py
"""
import os
import pathlib
import re
import subprocess
import copy
import json
import sys

import yaml

import k8s_lib as K

F = K.Failures("k8s_hardening")
TOKEN_OK = {"traefik", "hub", "frontdoor", "descheduler"}  # HA only: frontdoor (its Lease, frontdoor-status), descheduler (reads + evictions, R36-15)
WRITABLE_ROOT_OK = {"keycloak"}  # compose: not read_only (`start` re-augments)
# ServiceAccount (namespace/name) → the namespaces whose Secrets it may read.
SECRET_READERS = {
    f"{K.NS}/traefik": {K.EDGE_NS},
    f"{K.NS}/portcullis-hub": {K.APPS_NS},
}
# HA (plan Amendment 3): Traefik's ServiceAccount lives in its own namespace.
SECRET_READERS_HA = {
    f"{K.INGRESS_NS}/traefik": {K.EDGE_NS},
    f"{K.NS}/portcullis-hub": {K.APPS_NS},
}
# By-name Secret grants that don't make a ServiceAccount a reader of the
# namespace: (namespace, ServiceAccount) → the names its rules may list.
# The Hub's portcullis-hub-core: the published Secret only (contract §6).
# Any rule, from any Role, granting it more Secrets there counts in full.
# The front door (Task 29): its own ACME account and the main domain's
# certificate, by name (contract §20.8).
# Task 31 fix round 2 (M3): in the ingress namespace, Traefik's default
# certificate document traefik-default-cert, by name.
SECRET_BY_NAME = {(K.NS, f"{K.NS}/portcullis-hub"): {"pub-mcp-credentials"},
                  (K.NS, f"{K.NS}/frontdoor"): {"frontdoor-acme", "frontdoor-cert"},
                  ("portcullis-ingress", f"{K.NS}/frontdoor"): {"traefik-default-cert"}}
SECRET_READ_VERBS = {"get", "list", "watch", "*"}
RESTRICTED_VOLUMES = {"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "persistentVolumeClaim", "projected", "secret"}


def check_pod(name, ns, labels, spec, ann):
    if labels.get("portcullis.io/component") is None:
        F.add(f"{name}: no portcullis.io/component label")
    if spec.get("priorityClassName") != "portcullis-core":
        F.add(f"{name}: priorityClassName {spec.get('priorityClassName')} (every core pod: portcullis-core)")
    # LLDAP's schema Job (plan Task 23) talks to Postgres only, by its own
    # policy (to-postgres): no compose network; its pod template is
    # immutable, so its name, not a config-hash, follows its inputs.
    if not any(k.startswith("portcullis.io/net-") for k in labels) and labels.get("portcullis.io/component") not in ("hub-oneshot", "lldap-schema"):
        F.add(f"{name}: no portcullis.io/net-* label")
    tok = spec.get("automountServiceAccountToken")
    if name in TOKEN_OK:
        if tok is not True:
            F.add(f"{name}: needs its ServiceAccount token")
    elif tok is not False:
        F.add(f"{name}: automountServiceAccountToken must be false")
    if name not in TOKEN_OK and spec.get("serviceAccountName") not in (None, "default"):
        F.add(f"{name}: a ServiceAccount other than default")
    psc = spec.get("securityContext", {})
    if psc.get("runAsNonRoot") is not True:
        F.add(f"{name}: runAsNonRoot not set")
    if psc.get("runAsUser") in (0, None):
        F.add(f"{name}: runAsUser {psc.get('runAsUser')}")
    for k in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(k):
            F.add(f"{name}: {k}")
    for v in spec.get("volumes", []):
        kinds = set(v) - {"name"}
        if not kinds <= RESTRICTED_VOLUMES:
            F.add(f"{name}: volume {v['name']} of type {sorted(kinds)} (restricted allows {sorted(RESTRICTED_VOLUMES)})")
    if "portcullis.io/config-hash" not in ann and ns == K.NS and labels.get("portcullis.io/oneshot") != "true" and name != "lldap-schema":
        F.add(f"{name}: no portcullis.io/config-hash annotation")
    for c in spec.get("containers", []) + spec.get("initContainers", []):
        cn = f"{name}/{c['name']}"
        sc = c.get("securityContext", {})
        if sc.get("allowPrivilegeEscalation") is not False:
            F.add(f"{cn}: allowPrivilegeEscalation not false")
        if sc.get("privileged"):
            F.add(f"{cn}: privileged")
        caps = sc.get("capabilities", {})
        if caps.get("drop") != ["ALL"]:
            F.add(f"{cn}: capabilities don't drop ALL")
        if set(caps.get("add", [])) - {"NET_BIND_SERVICE"}:
            F.add(f"{cn}: adds {caps.get('add')} (restricted allows NET_BIND_SERVICE only)")
        ro = sc.get("readOnlyRootFilesystem")
        # The writable root is the service's own container's (init
        # containers, portcullis-bin, are read-only everywhere).
        if name in WRITABLE_ROOT_OK and c in spec.get("containers", []):
            if ro is not False:
                F.add(f"{cn}: expected the writable root compose gives it")
        elif ro is not True:
            F.add(f"{cn}: readOnlyRootFilesystem not true")
        seccomp = (sc.get("seccompProfile") or psc.get("seccompProfile") or {}).get("type")
        if seccomp != "RuntimeDefault":
            F.add(f"{cn}: seccomp {seccomp}")
        if sc.get("runAsUser") == 0:
            F.add(f"{cn}: runs as root")
        res = c.get("resources", {})
        lim, req = res.get("limits", {}).get("memory"), res.get("requests", {}).get("memory")
        # A service's own container: the request is portcullis.memRequest's
        # (the measured peak × 1.25, never above the limit); init containers
        # request their limit.
        want = K.mem_request(name, lim) if lim and c in spec.get("containers", []) else (K.mem_bytes(lim) if lim else None)
        if not lim or not req or K.mem_bytes(req) != want or K.mem_bytes(req) > K.mem_bytes(lim):
            F.add(f"{cn}: memory request {req} (limit {lim}; want {want} bytes: the measured peak × 1.25, at most the limit)")
        for p in c.get("ports", []):
            # Only Traefik's DaemonSet in portcullis-ingress (HA, plan
            # Amendment 3): 80 → 8000 and 443 → 8443.
            ok = (name, ns, p.get("hostPort"), p.get("containerPort")) in {("traefik", K.INGRESS_NS, 80, 8000), ("traefik", K.INGRESS_NS, 443, 8443)}
            if p.get("hostPort") and not ok:
                F.add(f"{cn}: hostPort {p['hostPort']}")
        if not re.search(r"@sha256:[0-9a-f]{64}$", c["image"]):
            F.add(f"{cn}: image {c['image']} not by digest")
        if c.get("securityContext", {}).get("procMount") not in (None, "Default"):
            F.add(f"{cn}: procMount")
    if spec.get("securityContext", {}).get("sysctls"):
        F.add(f"{name}: sysctls")


FRONTDOOR_RULES = [
    {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "resourceNames": ["portcullis-frontdoor"], "verbs": ["get", "update"]},
    {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["frontdoor-status"], "verbs": ["get", "update"]},
    {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["frontdoor-acme", "frontdoor-cert"], "verbs": ["get", "update"]},
]
FRONTDOOR_DEFAULT_CERT_RULES = [
    {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["traefik-default-cert"], "verbs": ["get", "update"]},
]


DNS_RULES = [{"apiGroups": [""], "resources": ["services", "namespaces"], "verbs": ["list", "watch"]},
             {"apiGroups": ["discovery.k8s.io"], "resources": ["endpointslices"], "verbs": ["list", "watch"]}]

EDGE_DNS_TERMS = [
    {"matchExpressions": [{"key": "portcullis.io/site", "operator": "In", "values": ["main"]},
                          {"key": "portcullis.io/class", "operator": "In", "values": ["small"]}]},
    {"matchExpressions": [{"key": "portcullis.io/site", "operator": "Exists"},
                          {"key": "portcullis.io/site", "operator": "NotIn", "values": ["main"]}]},
]


def coredns_small_problems(docs):
    """kube/ha/coredns/small.yaml (plan Task 25 fix round 2, re-review M-c):
    our CoreDNS DaemonSet on the small nodes is restricted — non-root,
    RuntimeDefault, drop ALL plus NET_BIND_SERVICE alone (it binds :53),
    no escalation, read-only root,
    no host namespace / hostPath / privileged, only ConfigMap volumes —, on
    k3s's CoreDNS image by digest, on the small nodes at main and every node
    outside main only (Task 28: edge pods resolve on their own node), and
    the PDB minAvailable 1 over both CoreDNS sets."""
    out = []
    ds = [d for d in docs if d.get("kind") == "DaemonSet"]
    pdb = [d for d in docs if d.get("kind") == "PodDisruptionBudget"]
    if len(ds) != 1 or len(pdb) != 1 or sorted(d.get("kind") for d in docs) != ["ClusterRole", "ClusterRoleBinding", "DaemonSet", "PodDisruptionBudget", "ServiceAccount"]:
        return ["coredns small: exactly one DaemonSet, one PodDisruptionBudget and its ServiceAccount, ClusterRole and binding"]
    # Task 28 fix round 1 (review M6): its own ServiceAccount, reading only
    # what CoreDNS's kubernetes plugin watches (no pods, no endpoints).
    cr = next(d for d in docs if d["kind"] == "ClusterRole")
    crb = next(d for d in docs if d["kind"] == "ClusterRoleBinding")
    sa = next(d for d in docs if d["kind"] == "ServiceAccount")
    if cr["metadata"]["name"] != "portcullis-dns" or cr.get("rules") != DNS_RULES or sa["metadata"] != {"name": "portcullis-dns", "namespace": "kube-system", "labels": {"app.kubernetes.io/managed-by": "portcullis"}} \
            or crb["roleRef"] != {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "portcullis-dns"} \
            or crb["subjects"] != [{"kind": "ServiceAccount", "name": "portcullis-dns", "namespace": "kube-system"}]:
        return [f"coredns small: the ServiceAccount portcullis-dns bound to exactly {DNS_RULES}"]
    sp = ds[0]["spec"]["template"]["spec"]
    psc = sp.get("securityContext", {})
    if psc.get("runAsNonRoot") is not True or not psc.get("runAsUser") or (psc.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
        out.append("coredns small: pod runAsNonRoot, a non-zero runAsUser and RuntimeDefault seccomp")
    if psc.get("sysctls"):
        out.append("coredns small: no sysctls")
    if any(sp.get(k) for k in ("hostNetwork", "hostPID", "hostIPC")) or sp.get("initContainers") or len(sp.get("containers", [])) != 1:
        out.append("coredns small: no host namespace, one container, no init container")
    if any(set(v) - {"name", "configMap"} for v in sp.get("volumes", [])):
        out.append("coredns small: ConfigMap volumes only")
    c = sp["containers"][0]
    sc = c.get("securityContext", {})
    caps = sc.get("capabilities", {})
    if sc.get("allowPrivilegeEscalation") is not False or sc.get("readOnlyRootFilesystem") is not True or sc.get("privileged") \
            or caps.get("drop") != ["ALL"] or caps.get("add") != ["NET_BIND_SERVICE"] or (sc.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
        out.append("coredns small: container no escalation, read-only root, drop ALL plus NET_BIND_SERVICE alone, RuntimeDefault")
    # A container-level override wins over the pod's (re-review 2 N-c).
    if sc.get("runAsNonRoot", True) is not True or sc.get("runAsUser", 1) in (0, None) or sc.get("runAsGroup", 1) in (0, None):
        out.append("coredns small: no container-level root override (runAsNonRoot false, runAsUser / runAsGroup 0)")
    if any("hostPort" in pt or "hostIP" in pt for pt in c.get("ports", [])):
        out.append("coredns small: no hostPort")
    if not re.fullmatch(r"docker\.io/rancher/mirrored-coredns-coredns:[0-9.]+@sha256:[0-9a-f]{64}", c.get("image", "")):
        out.append(f"coredns small: image {c.get('image')} (k3s's CoreDNS, by digest)")
    # Task 28: the small nodes at main and every node at another site (an
    # edge pod resolves on its own node), nothing else: exactly these two
    # ORed terms, no other placement field.
    if sp.get("nodeSelector") != {"kubernetes.io/os": "linux"} or sp.get("affinity") != {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": EDGE_DNS_TERMS}}} \
            or sp.get("nodeName") or sp.get("serviceAccountName") != "portcullis-dns":
        out.append("coredns small: the small nodes at main and every node outside main, the ServiceAccount portcullis-dns")
    if sp.get("tolerations") != [{"key": "portcullis.io/small", "operator": "Exists", "effect": "NoSchedule"}, {"key": "CriticalAddonsOnly", "operator": "Exists"}]:
        out.append("coredns small: tolerates the small taint and CriticalAddonsOnly only")
    if ds[0]["spec"]["template"]["metadata"]["labels"].get("k8s-app") != "kube-dns" or pdb[0]["spec"] != {"minAvailable": 1, "selector": {"matchLabels": {"k8s-app": "kube-dns"}}}:
        out.append("coredns small: labelled k8s-app=kube-dns; the PDB minAvailable 1 on k8s-app=kube-dns")
    return out


def check_coredns_small():
    docs = [d for d in yaml.safe_load_all((K.ROOT / "kube" / "ha" / "coredns" / "small.yaml").read_text()) if d]
    for p in coredns_small_problems(docs):
        F.add(p)
    ds = lambda d: next(x for x in d if x["kind"] == "DaemonSet")["spec"]["template"]["spec"]
    for mutate in (lambda d: ds(d)["containers"][0]["securityContext"]["capabilities"].__setitem__("add", ["NET_BIND_SERVICE", "NET_ADMIN"]),
                   lambda d: ds(d)["securityContext"].pop("runAsNonRoot"),
                   lambda d: ds(d).__setitem__("hostNetwork", True),
                   lambda d: ds(d)["containers"][0].__setitem__("image", "docker.io/rancher/mirrored-coredns-coredns:1.14.7"),
                   lambda d: ds(d)["volumes"].append({"name": "h", "hostPath": {"path": "/"}}),
                   lambda d: ds(d)["containers"][0]["securityContext"].__setitem__("runAsNonRoot", False),
                   lambda d: ds(d)["containers"][0]["securityContext"].__setitem__("runAsUser", 0),
                   lambda d: ds(d)["containers"][0]["ports"][0].__setitem__("hostPort", 53),
                   # Task 28: placement — every node, a third term, an extra toleration.
                   lambda d: ds(d).pop("affinity"),
                   lambda d: ds(d)["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"].append({"matchExpressions": [{"key": "kubernetes.io/os", "operator": "Exists"}]}),
                   lambda d: ds(d)["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"][1]["matchExpressions"].pop(1),
                   lambda d: ds(d)["tolerations"].append({"operator": "Exists"}),
                   # Review M6: k3s's broad ServiceAccount, or pods read again.
                   lambda d: ds(d).__setitem__("serviceAccountName", "coredns"),
                   lambda d: next(x for x in d if x["kind"] == "ClusterRole")["rules"][0]["resources"].append("pods")):
        bad = copy.deepcopy(docs)
        mutate(bad)
        if not coredns_small_problems(bad):
            F.add("coredns_small_problems misses a mutated DaemonSet (mutation test)")


def check_frontdoor():
    """HA only (contract §20.8): the front door's pod has the baseline, its
    Role is exactly its Lease, frontdoor-status and (Task 29) its two
    Secrets frontdoor-acme / frontdoor-cert (get / update, by name; its
    credentials are a file mount), only it mounts frontdoor-env and
    frontdoor-control-tls, nobody mounts frontdoor-acme (the ACME account
    key) and only the domains service mounts frontdoor-cert, read-only."""
    docs = K.render({"ha": {"enabled": True}})
    if [x for x in K.by_kind(K.render(), "Lease") if x["metadata"]["name"] == "portcullis-frontdoor"]:
        F.add("the front door's objects render without ha.enabled")
    pods = [p for p in K.pod_specs(docs) if p[0] == "frontdoor"]
    if len(pods) != 1:
        F.add(f"ha: {len(pods)} frontdoor pods")
    for name, ns, labels, spec, ann in pods:
        check_pod(name, ns, labels, spec, ann)
        if spec.get("serviceAccountName") != "frontdoor":
            F.add("frontdoor: ServiceAccount must be frontdoor")
    roles = [r for r in K.by_kind(docs, "Role") if r["metadata"]["name"] == "frontdoor"]
    if len(roles) != 1 or roles[0]["rules"] != FRONTDOOR_RULES:
        F.add(f"the front door's Role must be exactly {FRONTDOOR_RULES}")
    # Task 31 fix round 2 (M3): in the ingress namespace only get / update
    # of traefik-default-cert, bound to the front door's ServiceAccount.
    dc = [r for r in K.by_kind(docs, "Role") if r["metadata"]["name"] == "frontdoor-default-cert"]
    if len(dc) != 1 or dc[0]["metadata"].get("namespace") != "portcullis-ingress" or dc[0]["rules"] != FRONTDOOR_DEFAULT_CERT_RULES:
        F.add(f"the front door's ingress Role must be exactly {FRONTDOOR_DEFAULT_CERT_RULES} in portcullis-ingress")
    dcb = [b for b in K.by_kind(docs, "RoleBinding") if b["metadata"]["name"] == "frontdoor-default-cert"]
    if len(dcb) != 1 or dcb[0]["subjects"] != [{"kind": "ServiceAccount", "name": "frontdoor", "namespace": K.NS}] \
            or dcb[0]["roleRef"].get("name") != "frontdoor-default-cert":
        F.add("the front door's ingress RoleBinding must bind exactly frontdoor-default-cert to the frontdoor ServiceAccount")
    for name, ns, labels, spec, ann in K.pod_specs(docs):
        secrets = {v["secret"]["secretName"] for v in spec.get("volumes", []) if "secret" in v}
        for p in spec.get("volumes", []):
            for src in p.get("projected", {}).get("sources", []):
                if "secret" in src:
                    secrets.add(src["secret"]["name"])
        if name != "frontdoor" and secrets & {"frontdoor-env", "frontdoor-control-tls"}:
            F.add(f"{name}: mounts the front door's Secrets")
        if name == "frontdoor" and secrets != {"frontdoor-env", "frontdoor-control-tls"}:
            F.add(f"frontdoor: mounts {sorted(secrets)}")
        if "frontdoor-acme" in secrets:
            F.add(f"{name}: mounts frontdoor-acme (the front door's ACME account key)")
        if "frontdoor-cert" in secrets and name != "domains":
            F.add(f"{name}: mounts frontdoor-cert (only the domains service serves it)")
        # The default certificate (M3): only the HA Traefik, its pair projected
        # into its watched directory as default-cert/*.crt|key (never read as
        # configuration), 0440, never optional (without it Traefik v3.7.17
        # keeps a nil default); the chart's own traefik-dynamic carries the
        # store document (checked below).
        if "traefik-default-cert" in secrets:
            srcs = [src for v in spec.get("volumes", []) if v["name"] == "dynamic" for src in v.get("projected", {}).get("sources", [])
                    if src.get("secret", {}).get("name") == "traefik-default-cert"]
            if name != "traefik" or ns != "portcullis-ingress" or srcs != [{"secret": {"name": "traefik-default-cert",
                    "items": [{"key": "tls.crt", "path": "default-cert/tls.crt", "mode": 288}, {"key": "tls.key", "path": "default-cert/tls.key", "mode": 288}]}}]:
                F.add(f"{name} ({ns}): traefik-default-cert only as the HA Traefik's dynamic source tls.crt / tls.key → default-cert/*, 0440, not optional")
        if name == "traefik" and ns == "portcullis-ingress" and "traefik-default-cert" not in secrets:
            F.add("ha: the Traefik DaemonSet doesn't project traefik-default-cert (its default certificate)")
        if name == "domains":
            if "frontdoor-cert" not in secrets:
                F.add("ha: domains doesn't mount frontdoor-cert (the main domain's certificate)")
            mnt = {m["name"]: m for c in spec["containers"] for m in c.get("volumeMounts", [])}
            vol = next((v for v in spec.get("volumes", []) if v.get("secret", {}).get("secretName") == "frontdoor-cert"), None)
            if vol and (not mnt.get(vol["name"], {}).get("readOnly")
                        or sorted(i["key"] for i in vol["secret"].get("items", [])) != ["tls.crt", "tls.key"]):
                F.add("ha: domains must mount frontdoor-cert read-only, tls.crt and tls.key only")
    # The default store's document: the chart's, in HA only, naming exactly
    # the projected pair's files; the Secret is the CLI's, never rendered.
    want_doc = {"tls": {"stores": {"default": {"defaultCertificate": {"certFile": "/etc/traefik/dynamic/default-cert/tls.crt",
                                                                       "keyFile": "/etc/traefik/dynamic/default-cert/tls.key"}}}}}
    td = [d for d in docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "traefik-dynamic"]
    if len(td) != 1 or td[0]["metadata"].get("namespace") != "portcullis-ingress" \
            or yaml.safe_load(td[0]["data"].get("00-default-cert.yml", "") or "null") != want_doc:
        F.add(f"ha: traefik-dynamic's 00-default-cert.yml must be exactly {want_doc}")
    if [d for d in K.render() if d.get("kind") == "ConfigMap" and "00-default-cert.yml" in (d.get("data") or {})]:
        F.add("the default certificate document renders without ha.enabled")
    if [d for d in docs if d.get("kind") == "Secret" and d["metadata"]["name"] == "traefik-default-cert"]:
        F.add("ha: traefik-default-cert is rendered (the CLI creates it, the chart never)")
    for sec in ("frontdoor-acme", "frontdoor-cert"):
        objs = [d for d in docs if d.get("kind") == "Secret" and d["metadata"]["name"] == sec]
        if len(objs) != 1 or objs[0]["metadata"].get("annotations", {}).get("helm.sh/resource-policy") != "keep" or objs[0].get("data"):
            F.add(f"ha: {sec} must be rendered once, empty, with helm.sh/resource-policy: keep")
    check_secret_access(docs + storage_docs(), ha=True)
    check_volume_deleters(docs + storage_docs(), ha=True)
    check_ha_volume_deleters(docs)


# The Hub's own: no reader mounts them (contract §4, §20.1 "Core volumes").
PUB_PVCS = {"hub-state", "hub-state-r", "vpn-doc"}


def check_hub_core():
    """Contract §6 "On Kubernetes" / §20.5, every Kubernetes install (HA or
    not): the Role portcullis-hub-core is the byte copy of the Hub's
    role-core.yaml (here in the release namespace), bound to the Hub's
    ServiceAccount alone; its Secret rule names only pub-mcp-credentials;
    the Hub's Lease portcullis-hub is rendered once with no spec; the Hub
    has POD_NAME from metadata.name; HUB_GATE_REPLICAS = ha.gateReplicas
    in HA only (with the log ports); and no pod but the Hub (and its
    one-shot) mounts hub-state(-r) or vpn-doc ("ha: no pod but hub mounts
    hub-state")."""
    want = yaml.safe_load((K.CHART / "files" / "hub-role-core.yaml").read_text())
    for label, extra in (("", None), ("ha: ", {"ha": {"enabled": True}}), ("ha: ", {"ha": {"enabled": True, "gateReplicas": 2}})):
        docs = K.render(extra)
        roles = [r for r in K.by_kind(docs, "Role") if r["metadata"]["name"] == "portcullis-hub-core"]
        if len(roles) != 1 or roles[0]["metadata"]["namespace"] != K.NS or roles[0]["rules"] != want["rules"] \
                or roles[0]["metadata"].get("labels") != want["metadata"].get("labels"):
            F.add(f"{label}the Role portcullis-hub-core must be files/hub-role-core.yaml in {K.NS}, once")
        binds = [b for b in K.by_kind(docs, "RoleBinding") if b["roleRef"]["name"] == "portcullis-hub-core"]
        if len(binds) != 1 or binds[0]["metadata"]["namespace"] != K.NS or binds[0]["roleRef"]["kind"] != "Role" \
                or binds[0]["subjects"] != [{"kind": "ServiceAccount", "name": "portcullis-hub", "namespace": K.NS}]:
            F.add(f"{label}portcullis-hub-core must be bound to the Hub's ServiceAccount alone, in {K.NS}")
        # Task 33b: the Hub is an endpoint of svc/hub only once it serves
        # (it listens after taking its Lease, §20.5): readiness is its
        # unauthenticated GET /healthz on :8888, nothing else.
        hub = K.deployments(docs).get("hub")
        rp = hub["spec"]["template"]["spec"]["containers"][0].get("readinessProbe") if hub else None
        if not rp or rp.get("httpGet") != {"path": "/healthz", "port": 8888} or set(rp) - {"httpGet", "periodSeconds", "timeoutSeconds", "failureThreshold"}:
            F.add(f"{label}the Hub's readiness must be httpGet /healthz :8888 only: {rp}")
        for r in roles:
            for rule in r["rules"]:
                if reads_secrets(rule) and rule.get("resourceNames") != ["pub-mcp-credentials"]:
                    F.add(f"{label}portcullis-hub-core reads Secrets beyond pub-mcp-credentials: {rule}")
        leases = [x for x in K.by_kind(docs, "Lease") if x["metadata"]["name"] == "portcullis-hub"]
        if len(leases) != 1 or leases[0]["metadata"]["namespace"] != K.NS or "spec" in leases[0]:
            F.add(f"{label}the Lease portcullis-hub must render once in {K.NS}, with no spec")
        pods = {n: sp for n, _, _, sp, _ in K.pod_specs(docs)}
        env = {e["name"]: e for e in pods["hub"]["containers"][0].get("env", [])}
        if env.get("POD_NAME", {}).get("valueFrom") != {"fieldRef": {"fieldPath": "metadata.name"}}:
            F.add(f"{label}the Hub needs POD_NAME from the downward API (metadata.name): its Lease identity")
        ha = bool(extra)
        gr = str((extra or {}).get("ha", {}).get("gateReplicas", K.values()["ha"]["gateReplicas"]))
        if ha and env.get("HUB_GATE_REPLICAS", {}).get("value") != gr:
            F.add(f"{label}the Hub's HUB_GATE_REPLICAS {env.get('HUB_GATE_REPLICAS')} != ha.gateReplicas {gr}")
        if not ha and "HUB_GATE_REPLICAS" in env:
            F.add("HUB_GATE_REPLICAS without ha.enabled (the Hub reads the gates' files there)")
        for n, sp in pods.items():
            for v in sp.get("volumes", []):
                c = (v.get("persistentVolumeClaim") or {}).get("claimName")
                if c in PUB_PVCS and n not in ("hub", "oneshot-hub"):
                    F.add(f"{label}{n} mounts {c}: no pod but the Hub mounts its PVCs (readers get the published documents)")
    docs = K.render() + K.render({"oneshot": "hub"}, "templates/oneshot.yaml")
    if not any(n == "oneshot-hub" for n, *_ in K.pod_specs(docs)):
        F.add("the hub one-shot isn't rendered (check_hub_core's exception is stale)")
    # A by-name grant is allowed only for exactly its names: an extra Role
    # giving the Hub any other Secret of the core namespace (or all) counts.
    base = K.render()
    hub_sa = f"{K.NS}/portcullis-hub"
    if secret_access(base).get(hub_sa) != {K.APPS_NS}:
        F.add(f"the Hub's Secret access {secret_access(base).get(hub_sa)} (want {K.APPS_NS}, plus pub-mcp-credentials by name)")
    for names in (None, ["portcullis-env"], ["pub-mcp-credentials", "portcullis-env"]):
        rule = {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}
        if names:
            rule["resourceNames"] = names
        extra = [{"kind": "Role", "metadata": {"name": "x", "namespace": K.NS}, "rules": [rule]},
                 {"kind": "RoleBinding", "metadata": {"name": "x", "namespace": K.NS}, "roleRef": {"kind": "Role", "name": "x"},
                  "subjects": [{"kind": "ServiceAccount", "name": "portcullis-hub", "namespace": K.NS}]}]
        if K.NS not in secret_access(base + extra).get(hub_sa, set()):
            F.add(f"secret_access misses a second Role giving the Hub core Secrets {names or 'all'} (mutation test)")
    # The byte copy's namespace is rewritten to the release namespace.
    other = "portcullis-x"
    out = K.subprocess.run([K.os.environ.get("HELM", "helm"), "template", "portcullis", str(K.CHART), "-n", other,
                            "-f", str(K.ROOT / "tests" / "k8s-ci-values.yaml"), "-f", "/dev/stdin", "--show-only", "templates/hub-rbac.yaml"],
                           input=yaml.safe_dump(K.images_values()), check=True, capture_output=True, text=True).stdout
    core = [d for d in yaml.safe_load_all(out) if d and d.get("kind") == "Role" and d["metadata"]["name"] == "portcullis-hub-core"]
    if len(core) != 1 or core[0]["metadata"]["namespace"] != other:
        F.add(f"portcullis-hub-core doesn't follow the release namespace ({other}): {[c['metadata'].get('namespace') for c in core]}")


DESCHEDULER_READ_RULES = [
    {"apiGroups": [""], "resources": ["nodes", "namespaces", "pods", "persistentvolumeclaims"], "verbs": ["get", "list", "watch"]},
    {"apiGroups": ["scheduling.k8s.io"], "resources": ["priorityclasses"], "verbs": ["get", "list", "watch"]},
    {"apiGroups": ["policy"], "resources": ["poddisruptionbudgets"], "verbs": ["get", "list", "watch"]},
]
DESCHEDULER_EVICT_RULES = [{"apiGroups": [""], "resources": ["pods/eviction"], "verbs": ["create"]}]
DESCHEDULER_POLICY = {
    "apiVersion": "descheduler/v1alpha2", "kind": "DeschedulerPolicy",
    "profiles": [{"name": "portcullis-spread",
                  "pluginConfig": [
                      {"name": "DefaultEvictor", "args": {"nodeFit": True, "minReplicas": 2,
                                                          "podProtections": {"defaultDisabled": ["PodsWithLocalStorage"], "extraEnabled": ["PodsWithPVC"]}}},
                      {"name": "RemovePodsViolatingTopologySpreadConstraint",
                       "args": {"constraints": ["DoNotSchedule", "ScheduleAnyway"], "topologyBalanceNodeFit": True, "namespaces": {"include": [K.NS]}}}],
                  "plugins": {"balance": {"enabled": ["RemovePodsViolatingTopologySpreadConstraint"]}}}]}
DESCHEDULER_SA = {"kind": "ServiceAccount", "name": "descheduler", "namespace": K.NS}


def descheduler_problems(docs, ha=True):
    """Core Task 36 ruling R36-15 on one render: without HA nothing of the
    rebalancer; in HA exactly its policy (only RemovePodsViolatingTopologySpreadConstraint
    over the core namespace, the Default Evictor with nodeFit, minReplicas
    2, PVC pods protected), its CronJob (every 3 min, Forbid, one try, the
    kubectl gate on the primary site's nodes first, the two images by
    digest), its ServiceAccount bound to exactly the read-only ClusterRole
    and the one Role create pods/eviction in the core namespace (no other
    rule anywhere names it), and its NetworkPolicy (the API server only)."""
    mine = [d for d in docs if "descheduler" in d.get("metadata", {}).get("name", "")]
    if not ha:
        return [f"without HA: {d['kind']} {d['metadata']['name']} rendered" for d in mine]
    out = []
    by = {(d["kind"], d["metadata"]["name"]): d for d in mine}
    want = {("ConfigMap", "descheduler-policy"), ("CronJob", "descheduler"), ("ServiceAccount", "descheduler"),
            ("ClusterRole", "portcullis-descheduler"), ("ClusterRoleBinding", "portcullis-descheduler"),
            ("Role", "descheduler-evict"), ("RoleBinding", "descheduler-evict"), ("NetworkPolicy", "descheduler")}
    if set(by) != want:
        out.append(f"descheduler: objects {sorted(set(by) ^ want)} differ from the reviewed set")
    cm = by.get(("ConfigMap", "descheduler-policy"))
    pol = yaml.safe_load(cm["data"]["policy.yaml"]) if cm else None
    if pol != DESCHEDULER_POLICY:
        out.append(f"descheduler: the policy {pol} isn't exactly the reviewed one (one plugin, core namespace, nodeFit)")
    cr = by.get(("ClusterRole", "portcullis-descheduler"))
    if not cr or cr.get("rules") != DESCHEDULER_READ_RULES:
        out.append(f"descheduler: the ClusterRole must be exactly the reads {DESCHEDULER_READ_RULES}")
    role = by.get(("Role", "descheduler-evict"))
    if not role or role["metadata"].get("namespace") != K.NS or role.get("rules") != DESCHEDULER_EVICT_RULES:
        out.append(f"descheduler: the Role must be exactly create pods/eviction in {K.NS}")
    for kind, ref in (("ClusterRoleBinding", "ClusterRole"), ("RoleBinding", "Role")):
        b = by.get((kind, {"ClusterRoleBinding": "portcullis-descheduler", "RoleBinding": "descheduler-evict"}[kind]))
        if not b or b.get("subjects") != [DESCHEDULER_SA] or b["roleRef"].get("kind") != ref \
                or b["roleRef"].get("name") != {"ClusterRole": "portcullis-descheduler", "Role": "descheduler-evict"}[ref]:
            out.append(f"descheduler: the {kind} must bind exactly its {ref} to the descheduler ServiceAccount")
    # Nothing else grants it anything; no rule anywhere grants evictions
    # or pod deletes cluster-wide to it.
    for b in K.by_kind(docs, "RoleBinding") + K.by_kind(docs, "ClusterRoleBinding"):
        if b["metadata"]["name"] not in ("descheduler-evict", "portcullis-descheduler") \
                and any(sj.get("name") == "descheduler" and sj.get("namespace", b["metadata"].get("namespace")) == K.NS for sj in b.get("subjects", [])):
            out.append(f"descheduler: {b['kind']} {b['metadata']['name']} binds more to it")
    for r in (cr or {}).get("rules", []):
        if "pods/eviction" in r.get("resources", []) or set(r.get("verbs", [])) - {"get", "list", "watch"}:
            out.append(f"descheduler: the ClusterRole grants {r} (reads only; evictions are the core Role's)")
    cj = by.get(("CronJob", "descheduler"))
    if not cj:
        return out + ["descheduler: no CronJob"]
    sp, js = cj["spec"], cj["spec"]["jobTemplate"]["spec"]
    if (sp.get("schedule"), sp.get("concurrencyPolicy"), js.get("backoffLimit"), sp.get("successfulJobsHistoryLimit"), sp.get("failedJobsHistoryLimit")) \
            != ("*/3 * * * *", "Forbid", 0, 1, 1):
        out.append(f"descheduler: schedule {sp.get('schedule')} / {sp.get('concurrencyPolicy')} / backoffLimit {js.get('backoffLimit')} / history "
                   f"{sp.get('successfulJobsHistoryLimit')}+{sp.get('failedJobsHistoryLimit')} (every 3 min, Forbid, one try, history 1 + 1)")
    pod = js["template"]["spec"]
    if pod.get("serviceAccountName") != "descheduler" or pod.get("restartPolicy") != "Never":
        out.append("descheduler: ServiceAccount descheduler, restartPolicy Never")
    imgs = K.images_values()["images"]
    # R36-21: the gate is the Hub's binary (seeded by portcullis-bin), the
    # container's command: skipped (exit 0) unless every main node is Ready.
    init = pod.get("initContainers") or []
    if len(init) != 1 or init[0].get("name") != "portcullis-bin" or init[0].get("image") != imgs["hub"] \
            or init[0].get("command") != ["/usr/local/bin/hub", "seed-self", "/portcullis-bin"] or init[0].get("args"):
        out.append(f"descheduler: the init container must be exactly portcullis-bin seeding the Hub's binary: {init}")
    cs = pod.get("containers") or []
    if len(cs) != 1 or cs[0].get("image") != imgs["descheduler"] or cs[0].get("args") \
            or cs[0].get("command") != ["/portcullis-bin/hub", "descheduler-gate", f"--selector={K.SITE_KEY}={K.PRIMARY_SITE}", "--",
                                        "/bin/descheduler", "--policy-config-file=/policy/policy.yaml", "--v=2"]:
        out.append(f"descheduler: exactly one descheduler container behind the gate (every {K.PRIMARY_SITE} node Ready), on the policy file: {cs}")
    vols = {v["name"]: v for v in pod.get("volumes", [])}
    if set(vols) != {"policy", "tmp", "portcullis-bin"} or vols["policy"].get("configMap", {}).get("name") != "descheduler-policy" \
            or "emptyDir" not in vols["tmp"] or "emptyDir" not in vols["portcullis-bin"]:
        out.append(f"descheduler: volumes only the policy ConfigMap and the emptyDirs tmp and portcullis-bin: {sorted(vols)}")
    np = by.get(("NetworkPolicy", "descheduler"))
    if not np or np["spec"].get("ingress") != [] or set(np["spec"].get("policyTypes", [])) != {"Ingress", "Egress"} \
            or any(set(t) != {"ipBlock"} or not t["ipBlock"]["cidr"].endswith("/32") for e in np["spec"].get("egress", []) for t in e.get("to", [])):
        out.append("descheduler: its NetworkPolicy must admit nothing in and only the API servers' addresses out")
    return out


def check_descheduler():
    """R36-15: descheduler_problems on the plain and HA renders, and it
    bites (mutations: a second plugin, nodeFit off, another namespace, a
    cluster-wide eviction, a pod delete, a second binding, the gate gone,
    an unpinned image, anything rendered without HA)."""
    ha_vals = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    for p in descheduler_problems(K.render(), ha=False):
        F.add(p)
    docs = K.render(ha_vals)
    for p in descheduler_problems(docs):
        F.add(f"ha: {p}")

    def mutated(fn):
        bad = copy.deepcopy(docs)
        fn(bad)
        return descheduler_problems(bad)

    def obj(d, kind, name):
        return next(x for x in d if x.get("kind") == kind and x["metadata"]["name"] == name)

    def policy(d, f):
        cm = obj(d, "ConfigMap", "descheduler-policy")
        pol = yaml.safe_load(cm["data"]["policy.yaml"])
        f(pol["profiles"][0])
        cm["data"]["policy.yaml"] = yaml.safe_dump(pol)

    def podspec(d):
        return obj(d, "CronJob", "descheduler")["spec"]["jobTemplate"]["spec"]["template"]["spec"]

    muts = {
        "a second balance plugin": lambda d: policy(d, lambda p: p["plugins"]["balance"]["enabled"].append("LowNodeUtilization")),
        "a deschedule plugin": lambda d: policy(d, lambda p: p["plugins"].update(deschedule={"enabled": ["RemovePodsHavingTooManyRestarts"]})),
        "nodeFit off": lambda d: policy(d, lambda p: p["pluginConfig"][0]["args"].update(nodeFit=False)),
        "PVC pods evictable": lambda d: policy(d, lambda p: p["pluginConfig"][0]["args"]["podProtections"].pop("extraEnabled")),
        "another namespace": lambda d: policy(d, lambda p: p["pluginConfig"][1]["args"]["namespaces"]["include"].append(K.APPS_NS)),
        "a cluster-wide eviction": lambda d: obj(d, "ClusterRole", "portcullis-descheduler")["rules"].append(
            {"apiGroups": [""], "resources": ["pods/eviction"], "verbs": ["create"]}),
        "a pod delete": lambda d: obj(d, "ClusterRole", "portcullis-descheduler")["rules"][0]["verbs"].append("delete"),
        "events": lambda d: obj(d, "ClusterRole", "portcullis-descheduler")["rules"].append(
            {"apiGroups": ["events.k8s.io"], "resources": ["events"], "verbs": ["create"]}),
        "the Role widened": lambda d: obj(d, "Role", "descheduler-evict")["rules"][0]["resources"].append("pods"),
        "a second binding": lambda d: d.append({"kind": "RoleBinding", "metadata": {"name": "x", "namespace": K.APPS_NS},
                                                "roleRef": {"kind": "Role", "name": "x"}, "subjects": [dict(DESCHEDULER_SA)]}),
        "the gate's binary gone": lambda d: podspec(d).pop("initContainers"),
        "the gate bypassed": lambda d: podspec(d)["containers"][0].__setitem__("command", ["/bin/descheduler", "--policy-config-file=/policy/policy.yaml", "--v=2"]),
        "the gate on every node": lambda d: podspec(d)["containers"][0]["command"].__setitem__(2, "--selector=kubernetes.io/os=linux"),
        "a failed run kept 5 times": lambda d: obj(d, "CronJob", "descheduler")["spec"].__setitem__("failedJobsHistoryLimit", 5),
        "another image": lambda d: podspec(d)["containers"][0].__setitem__("image", "registry.k8s.io/descheduler/descheduler:v0.37.0"),
        "a hostPath": lambda d: podspec(d)["volumes"].append({"name": "h", "hostPath": {"path": "/"}}),
        "open egress": lambda d: obj(d, "NetworkPolicy", "descheduler")["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}),
        "a second CronJob schedule": lambda d: obj(d, "CronJob", "descheduler")["spec"].__setitem__("schedule", "* * * * *"),
    }
    for what, fn in muts.items():
        if not mutated(fn):
            F.add(f"descheduler_problems misses {what} (mutation test)")
    if not descheduler_problems(docs, ha=False):
        F.add("descheduler_problems misses the rebalancer rendered without HA (mutation test)")


SENTINEL_CLIENT_URL = "redis://sessions-sentinel-ready:26379"


def sentinel_client_problems(docs):
    """Core Task 36 ruling R36-16 on one HA render: every Sentinel client
    (each container passing --redis-sentinel-connection-urls: both
    oauth2-proxies) names only the ClusterIP Service sessions-sentinel-ready,
    which publishes ready Sentinels only; the Sentinels' peer discovery keeps
    the headless sessions-sentinel (publishNotReadyAddresses: identity)."""
    out = []
    clients = []
    for name, _, _, spec, _ in K.pod_specs(docs):
        for c in spec.get("containers", []):
            urls = [a.split("=", 1)[1] for a in c.get("args", []) if a.startswith("--redis-sentinel-connection-urls=")]
            if urls or any(a == "--redis-use-sentinel=true" for a in c.get("args", [])):
                clients.append(name)
                if urls != [SENTINEL_CLIENT_URL]:
                    out.append(f"{name}: Sentinel URLs {urls} (want only {SENTINEL_CLIENT_URL}: ready Sentinels only)")
    if sorted(clients) != ["forward-auth", "forward-auth-ext"]:
        out.append(f"Sentinel clients {sorted(clients)} (want forward-auth, forward-auth-ext)")
    svcs = {d["metadata"]["name"]: d for d in K.by_kind(docs, "Service")}
    ready = svcs.get("sessions-sentinel-ready")
    if not ready or ready["spec"].get("clusterIP") == "None" or ready["spec"].get("publishNotReadyAddresses") \
            or ready["spec"].get("selector") != {"portcullis.io/component": "sessions-sentinel"} \
            or [p.get("port") for p in ready["spec"].get("ports", [])] != [26379]:
        out.append("sessions-sentinel-ready must be a ClusterIP Service of the Sentinels on 26379 with ready endpoints only")
    peers = svcs.get("sessions-sentinel")
    if not peers or peers["spec"].get("clusterIP") != "None" or peers["spec"].get("publishNotReadyAddresses") is not True:
        out.append("sessions-sentinel (the Sentinels' peers) must stay headless with publishNotReadyAddresses")
    return out


def check_sentinel_clients():
    """R36-16: sentinel_client_problems on the HA render, and it bites."""
    ha_vals = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    docs = K.render(ha_vals)
    for p in sentinel_client_problems(docs):
        F.add(f"ha: {p}")

    def mutated(fn):
        bad = copy.deepcopy(docs)
        fn(bad)
        return sentinel_client_problems(bad)

    def container(d, name):
        w = next(x for x in d if x.get("kind") in ("Deployment", "StatefulSet") and x["metadata"]["name"] == name)
        return w["spec"]["template"]["spec"]["containers"][0]

    def headless_urls(d):
        c = container(d, "forward-auth-ext")
        c["args"] = [a if not a.startswith("--redis-sentinel-connection-urls=") else
                     "--redis-sentinel-connection-urls=redis://sessions-sentinel-0.sessions-sentinel:26379" for a in c["args"]]

    def svc(d, name):
        return next(x for x in d if x.get("kind") == "Service" and x["metadata"]["name"] == name)
    muts = {
        "forward-auth-ext on the headless Sentinels": headless_urls,
        "the ready Service publishing not-ready Sentinels": lambda d: svc(d, "sessions-sentinel-ready")["spec"].update(publishNotReadyAddresses=True),
        "the ready Service headless": lambda d: svc(d, "sessions-sentinel-ready")["spec"].update(clusterIP="None"),
        "the peers' Service losing publishNotReadyAddresses": lambda d: svc(d, "sessions-sentinel")["spec"].pop("publishNotReadyAddresses"),
    }
    for what, fn in muts.items():
        if not mutated(fn):
            F.add(f"sentinel_client_problems misses {what} (mutation test)")


KC_STACK = "portcullis-kubernetes"


def keycloak_cluster_problems(docs, ha=True):
    """Core Task 36 ruling R36-22b on one render: in HA Keycloak loads
    conf/portcullis-cache/cache-ispn.xml (the ConfigMap keycloak-cache, read
    only; --cache-config-file, --cache-stack portcullis-kubernetes and, R36-22c,
    --cache-embedded-mtls-enabled=true), whose one
    JGroups stack portcullis-kubernetes extends Infinispan's built-in
    kubernetes stack (DNS_PING) overriding only FD_ALL3 (interval 2 s,
    timeout 8 s) and VERIFY_SUSPECT2 (2 s); DNS_PING asks
    keycloak-discovery.<ns>.svc.cluster.local (-Djgroups.dns.query), a
    headless Service publishing not-ready Keycloak pods on 7800 only. No
    cache is redefined. Without HA none of it."""
    import xml.etree.ElementTree as ET
    kc = next((d for d in docs if d.get("kind") in ("Deployment", "StatefulSet") and d["metadata"]["name"] == "keycloak"), None)
    if kc is None:
        return ["keycloak: not rendered"]
    c = kc["spec"]["template"]["spec"]["containers"][0]
    cm = next((d for d in docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "keycloak-cache"), None)
    disc = next((d for d in docs if d.get("kind") == "Service" and d["metadata"]["name"] == "keycloak-discovery"), None)
    args = c.get("args", [])
    if not ha:
        return [f"without HA: {what}" for what, bad in (("the keycloak-cache ConfigMap", cm), ("keycloak-discovery", disc),
                ("--cache-config-file / --cache-stack", any(a.startswith(("--cache-config-file", "--cache-stack")) for a in args))) if bad]
    out = []
    if [a for a in args if a.startswith(("--cache-config-file", "--cache-stack", "--cache-embedded-mtls"))] \
            != ["--cache-config-file=portcullis-cache/cache-ispn.xml", f"--cache-stack={KC_STACK}", "--cache-embedded-mtls-enabled=true"]:
        out.append(f"keycloak: args must carry --cache-config-file=portcullis-cache/cache-ispn.xml, --cache-stack={KC_STACK} and "
                   "--cache-embedded-mtls-enabled=true (R36-22c: the cluster's traffic mutually authenticated and encrypted; "
                   "Keycloak's database-held cluster certificate, no keystore option)")
    env = {e["name"]: e.get("value", "") for e in c.get("env", [])}
    if f"-Djgroups.dns.query=keycloak-discovery.{K.NS}.svc.cluster.local" not in env.get("JAVA_OPTS_APPEND", "").split():
        out.append(f"keycloak: JAVA_OPTS_APPEND lacks -Djgroups.dns.query=keycloak-discovery.{K.NS}.svc.cluster.local")
    mounts = [m for m in c.get("volumeMounts", []) if m.get("mountPath") == "/opt/keycloak/conf/portcullis-cache"]
    vols = {v["name"]: v for v in kc["spec"]["template"]["spec"].get("volumes", [])}
    if len(mounts) != 1 or not mounts[0].get("readOnly") or vols.get(mounts[0]["name"], {}).get("configMap", {}).get("name") != "keycloak-cache":
        out.append("keycloak: conf/portcullis-cache must be the keycloak-cache ConfigMap, read-only")
    if not disc or disc["spec"].get("clusterIP") != "None" or disc["spec"].get("publishNotReadyAddresses") is not True \
            or disc["spec"].get("selector") != {"portcullis.io/component": "keycloak"} or [p.get("port") for p in disc["spec"].get("ports", [])] != [7800]:
        out.append("keycloak-discovery: a headless Service of the Keycloak pods, not-ready ones published, on 7800 only")
    if not cm or set(cm.get("data", {})) != {"cache-ispn.xml"}:
        return out + ["keycloak-cache: exactly cache-ispn.xml"]
    ns = {"i": "urn:infinispan:config:16.0"}
    root = ET.fromstring(cm["data"]["cache-ispn.xml"])
    stacks = root.findall("i:jgroups/i:stack", ns)
    if root.findall("i:jgroups/i:stack-file", ns) or [(x.get("name"), x.get("extends")) for x in stacks] != [(KC_STACK, "kubernetes")]:
        return out + [f"cache-ispn.xml: exactly the stack {KC_STACK} extending kubernetes"]
    prot = {e.tag.split("}")[-1]: e.attrib for e in stacks[0]}
    if prot != {"FD_ALL3": {"interval": "2s", "timeout": "8s", "stack.combine": "COMBINE"},
                "VERIFY_SUSPECT2": {"timeout": "2s", "stack.combine": "COMBINE"}}:
        out.append(f"cache-ispn.xml: {KC_STACK} must override only FD_ALL3 (2 s / 8 s) and VERIFY_SUSPECT2 (2 s): {prot}")
    t = root.find("i:cache-container/i:transport", ns)
    if t is None or t.get("stack") != KC_STACK or [e.tag.split("}")[1] for e in root.find("i:cache-container", ns)] != ["transport"]:
        out.append(f"cache-ispn.xml: the transport on {KC_STACK}, no cache redefined")
    return out


def check_keycloak_cluster():
    """R36-22b on the plain and HA renders, and it bites."""
    ha_vals = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    for p in keycloak_cluster_problems(K.render(), ha=False):
        F.add(p)
    docs = K.render(ha_vals)
    for p in keycloak_cluster_problems(docs):
        F.add(f"ha: {p}")

    def mutated(fn):
        bad = copy.deepcopy(docs)
        fn(bad)
        return keycloak_cluster_problems(bad)

    def cm(d):
        return next(x for x in d if x.get("kind") == "ConfigMap" and x["metadata"]["name"] == "keycloak-cache")["data"]

    def kc(d):
        return next(x for x in d if x.get("kind") in ("Deployment", "StatefulSet") and x["metadata"]["name"] == "keycloak")["spec"]["template"]["spec"]["containers"][0]

    def svc(d):
        return next(x for x in d if x.get("kind") == "Service" and x["metadata"]["name"] == "keycloak-discovery")["spec"]

    def xml(d, a, b):
        cm(d)["cache-ispn.xml"] = cm(d)["cache-ispn.xml"].replace(a, b)
    muts = {
        "JGroups' default 40 s timeout": lambda d: xml(d, 'timeout="8s"', 'timeout="40s"'),
        "an 8 s heartbeat": lambda d: xml(d, 'interval="2s"', 'interval="8s"'),
        "VERIFY_SUSPECT2 at 1 s": lambda d: xml(d, '<VERIFY_SUSPECT2 timeout="2s"', '<VERIFY_SUSPECT2 timeout="1s"'),
        "a third override": lambda d: xml(d, '</stack>', '<MERGE3 min_interval="1s" stack.combine="COMBINE"/></stack>'),
        "the tcp stack instead": lambda d: xml(d, 'extends="kubernetes"', 'extends="tcp"'),
        "the transport on jdbc-ping": lambda d: xml(d, 'stack="portcullis-kubernetes"', 'stack="jdbc-ping"'),
        "no DNS query": lambda d: kc(d)["env"].__setitem__(next(i for i, e in enumerate(kc(d)["env"]) if e["name"] == "JAVA_OPTS_APPEND"),
                                                           {"name": "JAVA_OPTS_APPEND", "value": "-Dcom.sun.jndi.ldap.connect.pool.timeout=10000"}),
        "ready pods only": lambda d: svc(d).update(publishNotReadyAddresses=False),
        "a wider discovery port set": lambda d: svc(d)["ports"].append({"name": "x", "port": 8080}),
        "the cache stack arg gone": lambda d: kc(d).update(args=[a for a in kc(d)["args"] if not a.startswith("--cache-stack")]),
        "mTLS off": lambda d: kc(d).update(args=[a.replace("mtls-enabled=true", "mtls-enabled=false") for a in kc(d)["args"]]),
        "mTLS left to the default": lambda d: kc(d).update(args=[a for a in kc(d)["args"] if not a.startswith("--cache-embedded-mtls")]),
    }
    for what, fn in muts.items():
        if not mutated(fn):
            F.add(f"keycloak_cluster_problems misses {what} (mutation test)")


LOG_PORTS = {"group-gate": ("GATE_LOG_PORT", "8091", 8091), "mcp-gate": ("MCP_GATE_LOG_LISTEN", ":8092", 8092),
             "wg": ("WG_STATUS_LISTEN", "$(WG_POD_IP):8093", 8093)}


def local_pvcs(docs):
    """The node-local PVCs (StorageClass portcullis-core): a pod mounting one
    is pinned to that node."""
    return {c["metadata"]["name"] for c in K.by_kind(docs, "PersistentVolumeClaim") if c["spec"].get("storageClassName") == "portcullis-core"}


def mounts_local(spec, local):
    return {(v.get("persistentVolumeClaim") or {}).get("claimName") for v in spec.get("volumes", [])} & local


# HA (spec §6, plan Task 19): the replicated workloads, their kind and
# their replicas from the CI HA values (tests/k8s-ci-values-ha.yaml); every
# other core workload is one replica. Keycloak 3 from 3 non-small nodes at
# the primary site (P33), else 2; enroll stays 1 (its invites live in its
# memory: a Task 19 concern).
def ha_replicas(vals):
    g = int(vals["ha"].get("gateReplicas", K.values()["ha"]["gateReplicas"]))
    kc = 3 if int(vals["ha"].get("nonSmallNodesAtPrimary", 0)) >= 3 else 2
    return {"group-gate": ("StatefulSet", g), "mcp-gate": ("StatefulSet", g), "forward-auth": ("StatefulSet", g),
            # Task 36 ruling R36-1: StatefulSets behind <c>-pods (Traefik's servers by replica name).
            "forward-auth-ext": ("StatefulSet", g), "keycloak": ("StatefulSet", kc), "alertmanager": ("StatefulSet", 2),
            # LLDAP on Postgres (plan Task 23, Amendment 2: 2 replicas are safe).
            "lldap": ("Deployment", 2),
            # Plan Task 25: Vault's three raft voters; the session store's
            # master + replica and its three Sentinels.
            "vault": ("StatefulSet", 3), "sessions": ("StatefulSet", 2), "sessions-sentinel": ("StatefulSet", 3)}


# Plan Task 25: a quorum of three keeps two through a drain.
QUORUM_PDB = {"vault": 2, "sessions-sentinel": 2}
# Plan Task 25: the quorum pieces' third member may run on the small node.
SMALL_TOLERATION = {"key": "portcullis.io/small", "operator": "Exists", "effect": "NoSchedule"}
SMALL_TOLERATED = {"vault", "sessions-sentinel"}


def gate_shape_problems(docs, vals=None):
    """The HA shape: the replicated workloads exactly (kind, replicas), every
    other one 1 replica (Traefik a DaemonSet on the ingress nodes); a PDB
    minAvailable 1 exactly for those of 2 or more; each spread over the
    nodes (hostname, maxSkew 1, ScheduleAnyway for the stateless pieces); no
    replicated pod mounts a node-local PVC (every replica would be pinned to
    that node); the gates' StatefulSets with a data PVC per replica
    (portcullis-core, the owner annotations, Retain), Parallel, port-bound;
    Alertmanager's too, its peers named through a headless Service; the
    Hub mounts no node-local PVC at all (it moves on a node loss)."""
    vals = vals or {"ha": {}}
    out = []
    want = ha_replicas(vals)
    pdbs = {d["spec"]["selector"]["matchLabels"].get("portcullis.io/component"): d["spec"] for d in K.by_kind(docs, "PodDisruptionBudget")}
    local = local_pvcs(docs)
    for d in docs:
        if d.get("kind") not in ("Deployment", "StatefulSet", "DaemonSet"):
            continue
        name, kind, sp = d["metadata"]["name"], d["kind"], d["spec"]
        tpl = sp["template"]["spec"]
        if name == "traefik":
            if kind != "DaemonSet" or d["metadata"]["namespace"] != K.INGRESS_NS or tpl.get("nodeSelector") != {"portcullis.io/ingress": "true"}:
                out.append("traefik: a DaemonSet in portcullis-ingress on the portcullis.io/ingress nodes")
            continue
        wk, wn = want.get(name, ("Deployment", 1))
        n = sp.get("replicas")
        if (kind, n) != (wk, wn):
            out.append(f"{name}: {kind} of {n} (want a {wk} of {wn})")
        if isinstance(n, int) and n > 1 and mounts_local(tpl, local):
            out.append(f"{name}: {n} replicas pinned to one node by {sorted(mounts_local(tpl, local))}")
        if name == "hub" and mounts_local(tpl, local):
            out.append(f"hub: mounts node-local {sorted(mounts_local(tpl, local))} (it would be pinned to that node)")
        replicated = isinstance(n, int) and n >= 2
        if replicated and (pdbs.get(name) is None or pdbs[name].get("minAvailable") != QUORUM_PDB.get(name, 1)):
            out.append(f"{name}: no PodDisruptionBudget minAvailable {QUORUM_PDB.get(name, 1)}")
        if not replicated and name in pdbs:
            out.append(f"{name}: a PodDisruptionBudget with {n} replica(s) blocks every drain")
        spread = tpl.get("topologySpreadConstraints") or []
        # Review I1 / M2: the node-local data replicas and Keycloak never
        # co-locate (DoNotSchedule, a tainted node no empty domain); the
        # stateless Deployments ScheduleAnyway.
        hard = name in DO_NOT_SCHEDULE
        want_sp = {"maxSkew": 1, "topologyKey": "kubernetes.io/hostname", "whenUnsatisfiable": "DoNotSchedule" if hard else "ScheduleAnyway",
                   "labelSelector": {"matchLabels": {"portcullis.io/component": name}}}
        if hard:
            want_sp["nodeTaintsPolicy"] = "Honor"
        if replicated and spread != [want_sp]:
            out.append(f"{name}: spread {spread} (want {want_sp})")
        if replicated and kind == "Deployment" and sp.get("strategy", {}).get("rollingUpdate", {}).get("maxUnavailable") != 0:
            out.append(f"{name}: a rollout may take every replica down (RollingUpdate maxUnavailable 0)")
        if kind != "StatefulSet":
            continue
        claims = sp.get("volumeClaimTemplates") or []
        want_claims = ["data"] if name in ("group-gate", "mcp-gate", "alertmanager", "vault") else []
        if [c["metadata"]["name"] for c in claims] != want_claims:
            out.append(f"{name}: per-replica PVCs {[c['metadata']['name'] for c in claims]} (want {want_claims})")
        for c in claims:
            a = c["metadata"].get("annotations", {})
            if c["spec"].get("storageClassName") != "portcullis-core" or not {"portcullis.io/uid", "portcullis.io/gid", "portcullis.io/mode"} <= set(a):
                out.append(f"{name}: its data PVCs need portcullis-core and the owner annotations")
        if sp.get("persistentVolumeClaimRetentionPolicy") != {"whenDeleted": "Retain", "whenScaled": "Retain"}:
            out.append(f"{name}: its PVCs must be kept (Retain)")
        if sp.get("podManagementPolicy") != "Parallel":
            out.append(f"{name}: podManagementPolicy {sp.get('podManagementPolicy')} (want Parallel)")
        if name in ("group-gate", "mcp-gate", "keycloak", "alertmanager") and sp["template"]["metadata"]["labels"].get("portcullis.io/ingress") != "bound":
            out.append(f"{name}: not port-bound (portcullis.io/ingress: bound)")
        heads = {"keycloak": "keycloak-pods", "alertmanager": "alertmanager-peers", "vault": "vault-internal",
                 "sessions": "sessions-pods", "sessions-sentinel": "sessions-sentinel"}
        if name in heads:
            svc = [s for s in K.by_kind(docs, "Service") if s["metadata"]["name"] == heads[name]]
            if sp.get("serviceName") != heads[name] or len(svc) != 1 or svc[0]["spec"].get("clusterIP") != "None":
                out.append(f"{name}: its pods' names need the headless Service {heads[name]}")
    for name, (wk, wn) in want.items():
        if wn > 1 and not any(d.get("kind") == wk and d["metadata"]["name"] == name for d in docs):
            out.append(f"{name}: no {wk}")
    return out


DO_NOT_SCHEDULE = {"group-gate", "mcp-gate", "alertmanager", "keycloak", "lldap", "vault", "sessions", "sessions-sentinel"}


def check_traefik_peer():
    """The Hub's HUB_TRAEFIK_PEER (its routed apps' NetworkPolicy peer, Hub
    Task 13) is exactly the admission params' traefik value the CLI writes
    (kube_traefik_peer), with and without HA: the policy compares the two."""
    for ha in (False, True):
        out = K.subprocess.run(["bash", "-c", f'source "{K.ROOT}/scripts/lib/common.sh" >/dev/null 2>&1; '
                                f'PORTCULLIS_NAMESPACE={K.NS} {"PORTCULLIS_HA=on " if ha else ""}kube_traefik_peer'],
                               check=True, capture_output=True, text=True).stdout.strip()
        docs = K.render({"ha": {"enabled": ha}})
        hub = next(sp for n, _, _, sp, _ in K.pod_specs(docs) if n == "hub")
        env = {e["name"]: e.get("value") for e in hub["containers"][0].get("env", [])}
        if not out or env.get("HUB_TRAEFIK_PEER") != out:
            F.add(f"{'ha: ' if ha else ''}the Hub's HUB_TRAEFIK_PEER {env.get('HUB_TRAEFIK_PEER')!r} != the params' traefik {out!r} (kube_traefik_peer)")


HA_TOLERATIONS = [{"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 30},
                  {"key": "node.kubernetes.io/unreachable", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 30}]


def check_ha_shape():
    """Task 19: the HA render with tests/k8s-ci-values-ha.yaml (and its
    variants: 3 non-small nodes at main, gateReplicas 3) has the replica
    counts, PDBs, spread and classes; every HA pod tolerates a lost node for
    30 s (contract §3.4), none without HA (nodeadm keeps its own); the
    replicated volumes are <name>-r on portcullis-core-replicated in HA,
    portcullis-core without; the Traefik DaemonSet in portcullis-ingress;
    no LoadBalancer for Traefik in HA, wg-people Cluster in HA and Local
    without."""
    base = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    for label, vals in (("ha", base), ("ha 3 nodes", {"ha": dict(base["ha"], nonSmallNodesAtPrimary=3)}),
                        ("ha gates 3", {"ha": dict(base["ha"], gateReplicas=3)})):
        docs = K.render(vals)
        for p in gate_shape_problems(docs, vals):
            F.add(f"{label}: {p}")
        for name, ns, labels, spec, ann in K.pod_specs(docs):
            if name == "nodeadm":
                continue
            want_t = HA_TOLERATIONS + ([SMALL_TOLERATION] if name in SMALL_TOLERATED else [])
            if spec.get("tolerations") != want_t:
                F.add(f"{label}: {name}: tolerations {spec.get('tolerations')} (want not-ready / unreachable at 30 s{', the small taint' if name in SMALL_TOLERATED else ''})")
        pvcs = {c["metadata"]["name"]: c["spec"].get("storageClassName") for c in K.by_kind(docs, "PersistentVolumeClaim")}
        for n in ("hub-state", "hub-secrets", "hub-backups", "domains-data", "wg-data"):
            if pvcs.get(n + "-r") != "portcullis-core-replicated" or n in pvcs:
                F.add(f"{label}: {n}-r must be on portcullis-core-replicated (and no {n}): {pvcs.get(n + '-r')}")
        if "traefik-acme" in pvcs or "vpn-doc" in pvcs:
            F.add(f"{label}: traefik-acme / vpn-doc rendered in HA")
        for s in K.by_kind(docs, "Service"):
            if s["metadata"]["name"] == "traefik" and (s["spec"].get("type") == "LoadBalancer" or s["metadata"]["namespace"] != K.INGRESS_NS):
                F.add(f"{label}: the traefik Service must be a ClusterIP in {K.INGRESS_NS} (hostPorts, no ServiceLB)")
            if s["metadata"]["name"] == "wg-people" and s["spec"].get("externalTrafficPolicy") != "Cluster":
                F.add(f"{label}: wg-people externalTrafficPolicy {s['spec'].get('externalTrafficPolicy')} (want Cluster)")
    plain = K.render()
    for name, ns, labels, spec, ann in K.pod_specs(plain):
        if spec.get("tolerations") and spec["tolerations"] != ([SMALL_TOLERATION] if name in SMALL_TOLERATED else []):
            F.add(f"{name}: tolerations without ha.enabled")
    pvcs = {c["metadata"]["name"]: c["spec"].get("storageClassName") for c in K.by_kind(plain, "PersistentVolumeClaim")}
    for n in ("hub-state", "hub-secrets", "hub-backups", "domains-data", "wg-data"):
        if pvcs.get(n) != "portcullis-core":
            F.add(f"{n} must be on portcullis-core without HA: {pvcs.get(n)}")
    # Vault is a StatefulSet of one voter in both modes (plan Task 25).
    if [d for d in plain if d.get("kind") in ("StatefulSet", "DaemonSet", "PodDisruptionBudget")
            and not (d["kind"] == "StatefulSet" and d["metadata"]["name"] == "vault" and d["spec"].get("replicas") == 1)]:
        F.add("StatefulSets / DaemonSets / PDBs without ha.enabled (Vault's one voter aside)")
    for s in K.by_kind(plain, "Service"):
        if s["metadata"]["name"] == "wg-people" and s["spec"].get("externalTrafficPolicy") != "Local":
            F.add("wg-people externalTrafficPolicy must stay Local without HA")
    # The pinning rule bites: a replicated pod on a node-local PVC.
    import copy as _c
    docs = K.render(base)
    bad = _c.deepcopy(docs)
    ff = next(d for d in bad if d.get("kind") == "Deployment" and d["metadata"]["name"] == "lldap")
    ff["spec"]["template"]["spec"].setdefault("volumes", []).append({"name": "x", "persistentVolumeClaim": {"claimName": "prometheus-data"}})
    if not any("pinned" in p for p in gate_shape_problems(bad, base)):
        F.add("gate_shape_problems misses a replicated pod on a node-local PVC (mutation test)")


REPLICATED_CLASS = "portcullis-core-replicated"


def replicated_mount_problems(docs):
    """Contract §20.11 (storage only at main): a pod mounting a volume of
    portcullis-core-replicated (a PVC of that class, or a StatefulSet claim
    of it) must be one of the pinned set (K.SITE_PINNED) and carry the site
    term: Longhorn's replicas live at main only, so a pod elsewhere would
    reach its volume across the mesh (or not at all)."""
    rep = {c["metadata"]["name"] for c in K.by_kind(docs, "PersistentVolumeClaim") if c["spec"].get("storageClassName") == REPLICATED_CLASS}
    out = []
    for d in docs:
        if d.get("kind") not in ("Deployment", "StatefulSet", "DaemonSet", "Pod"):
            continue
        name = d["metadata"]["name"]
        spec = pod_spec_of(d)
        uses = {(v.get("persistentVolumeClaim") or {}).get("claimName") for v in spec.get("volumes", [])} & rep
        uses |= {c["metadata"]["name"] for c in d.get("spec", {}).get("volumeClaimTemplates", []) or []
                 if c["spec"].get("storageClassName") == REPLICATED_CLASS}
        if uses and (name not in K.SITE_PINNED or not K.site_pinned(spec)):
            out.append(f"{name} mounts {sorted(uses)} ({REPLICATED_CLASS}) but isn't pinned to {K.PRIMARY_SITE}")
    return out


def check_sites_storage():
    """Task 20: "sites: no pod but the pinned set's may mount
    portcullis-core-replicated", on the HA renders (the one-shots too), with
    a mutation test (Grafana given hub-state-r; the Hub's pin dropped)."""
    base = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    sites = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha-sites.yaml").read_text())
    for label, vals in (("ha", base), ("ha sites", dict(base, ha=dict(base["ha"], **sites["ha"])))):
        docs = K.render(vals)
        for os_ in ("dns-tool", "hub"):
            docs += K.render(dict(vals, oneshot=os_), "templates/oneshot.yaml")
        if not any(c["spec"].get("storageClassName") == REPLICATED_CLASS for c in K.by_kind(docs, "PersistentVolumeClaim")):
            F.add(f"{label}: no {REPLICATED_CLASS} PVC rendered (the check would pass vacuously)")
        for p in replicated_mount_problems(docs):
            F.add(f"sites: {label}: {p}")
    docs = K.render(base)
    bad = copy.deepcopy(docs)
    gf = next(d for d in bad if d.get("kind") == "Deployment" and d["metadata"]["name"] == "grafana")
    gf["spec"]["template"]["spec"].setdefault("volumes", []).append({"name": "x", "persistentVolumeClaim": {"claimName": "hub-state-r"}})
    hub = next(d for d in bad if d["metadata"]["name"] == "hub" and d.get("kind") == "Deployment")
    hub["spec"]["template"]["spec"].pop("affinity", None)
    got = replicated_mount_problems(bad)
    if not any(p.startswith("grafana ") for p in got) or not any(p.startswith("hub ") for p in got):
        F.add(f"replicated_mount_problems misses Grafana on hub-state-r or an unpinned Hub (mutation test): {got}")


def check_log_ports():
    """HA (contract §20.10): every HA pod has the baseline; group-gate and
    mcp-gate are StatefulSets of ha.gateReplicas, each replica its own
    `data` PVC (no shared group-gate-data / mcp-gate-data), port-bound,
    with a PDB keeping one up; the log ports and group-gate's own pruning
    are set only in HA, and there no pod but its owner mounts a gate's or
    wg's data (the Hub reads them over the ports: HUB_GATE_LOG_SOURCES)."""
    ha = K.render({"ha": {"enabled": True}})
    plain = K.render()
    for name, ns, labels, spec, ann in K.pod_specs(ha):
        check_pod(name, ns, labels, spec, ann)
    envs = lambda docs: {n: {e["name"]: e.get("value") for c in sp["containers"] for e in c.get("env", [])}
                         for n, _, _, sp, _ in K.pod_specs(docs)}
    ports = lambda docs: {n: {p["containerPort"] for c in sp["containers"] for p in c.get("ports", [])}
                          for n, _, _, sp, _ in K.pod_specs(docs)}
    he, pe, hp, pp = envs(ha), envs(plain), ports(ha), ports(plain)
    for svc, (var, value, port) in LOG_PORTS.items():
        if he.get(svc, {}).get(var) != value or port not in hp.get(svc, set()):
            F.add(f"ha: {svc} must serve its log port {port} ({var}={value})")
        if var in pe.get(svc, {}) or port in pp.get(svc, set()):
            F.add(f"{svc}: the log port {port} without ha.enabled")
    if he.get("group-gate", {}).get("GATE_OPENED_PRUNE_DAYS") != "365" or "GATE_OPENED_PRUNE_DAYS" in pe.get("group-gate", {}):
        F.add("group-gate prunes its own log (GATE_OPENED_PRUNE_DAYS=365) in HA only")
    if he.get("hub", {}).get("HUB_GATE_LOG_SOURCES") != "http" or "HUB_GATE_LOG_SOURCES" in pe.get("hub", {}):
        F.add("the Hub reads the gates over HTTP (HUB_GATE_LOG_SOURCES=http) in HA only")
    for n in (0, 17):
        try:
            K.render({"ha": {"enabled": True, "gateReplicas": n}})
            F.add(f"ha: gateReplicas {n} renders (must be refused: the Hub takes 1-16)")
        except K.subprocess.CalledProcessError:
            pass
    K.render({"ha": {"enabled": True, "gateReplicas": 16}})
    pvcs = {c["metadata"]["name"] for c in K.by_kind(ha, "PersistentVolumeClaim")}
    if pvcs & {"group-gate-data", "mcp-gate-data"}:
        F.add(f"ha: the shared gate PVCs still render: {sorted(pvcs & {'group-gate-data', 'mcp-gate-data'})}")
    for name, _, _, spec, _ in K.pod_specs(ha):
        for v in spec.get("volumes", []):
            c = (v.get("persistentVolumeClaim") or {}).get("claimName")
            if c in ("group-gate-data", "mcp-gate-data", "wg-data") and name != c[: -len("-data")]:
                F.add(f"ha: {name} mounts {c} (the log ports replace it)")


CNPG_CHART_SHA256 = "9df3f074ecaa8af10277ad155899470618ea9a565d7c7c48187bdc7887655960"
CNPG_IMAGE = "ghcr.io/cloudnative-pg/cloudnative-pg:1.30.3@sha256:9f17767e19b273220953f92a5554da7ed6b4aef8c99eae64340c3f8215136357"


def check_cnpg():
    """Plan Task 23 (spec §7.4, ruling I5, security): the vendored operator
    chart is the pinned release asset (and ha.sh pins the same sha256 and
    image digest); its render runs the pinned image by digest, every pod
    portcullis-core and restricted, namespaced, the chart's RBAC off; ours
    (kube/ha/cnpg/rbac.yaml) is the chart's Role in cnpg-system verbatim
    and its cluster-wide rules with the webhook configurations narrowed by
    resourceNames to its own two (review I2: no Secret, pod, exec or other
    webhook right outside cnpg-system); its webhooks name its own Service.
    The Cluster (every render): portcullis-core, its image by digest, no
    superuser."""
    import hashlib
    tgz = K.ROOT / "kube" / "ha" / "cnpg" / "cloudnative-pg-0.29.2.tgz"
    if hashlib.sha256(tgz.read_bytes()).hexdigest() != CNPG_CHART_SHA256:
        F.add(f"{tgz.name}: not the pinned release asset ({CNPG_CHART_SHA256})")
    ha_sh = (K.ROOT / "scripts" / "lib" / "ha.sh").read_text()
    if f'KUBE_CNPG_CHART_SHA256="{CNPG_CHART_SHA256}"' not in ha_sh or f'KUBE_CNPG_IMAGE_DIGEST="{CNPG_IMAGE.split("@")[1]}"' not in ha_sh:
        F.add("scripts/lib/ha.sh: KUBE_CNPG_CHART_SHA256 / KUBE_CNPG_IMAGE_DIGEST differ from the pins")
    docs = K.render_cnpg()
    for d in docs:
        if d.get("kind") in POD_KINDS:
            sp = pod_spec_of(d)
            if sp.get("priorityClassName") != "portcullis-core":
                F.add(f"cnpg: {d['kind']} {d['metadata']['name']}: priorityClassName {sp.get('priorityClassName')} (ruling I5)")
            psc = sp.get("securityContext", {})
            for c in sp.get("containers", []) + sp.get("initContainers", []):
                sc = c.get("securityContext", {})
                if c["image"] != CNPG_IMAGE or sc.get("allowPrivilegeEscalation") is not False or sc.get("capabilities", {}).get("drop") != ["ALL"] \
                        or sc.get("readOnlyRootFilesystem") is not True or psc.get("runAsNonRoot") is not True \
                        or (sc.get("seccompProfile") or psc.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
                    F.add(f"cnpg: {d['metadata']['name']}/{c['name']}: the pinned image, restricted (no escalation, drop ALL, read-only, non-root, RuntimeDefault)")
            if sp.get("hostNetwork") or any("hostPath" in v for v in sp.get("volumes", [])):
                F.add(f"cnpg: {d['metadata']['name']}: hostNetwork / hostPath")
            env = {e["name"]: e.get("value") for e in sp["containers"][0].get("env", [])}
            if env.get("WATCH_NAMESPACE") != K.CNPG_NS or env.get("OPERATOR_IMAGE_NAME") != CNPG_IMAGE:
                F.add(f"cnpg: the operator watches {env.get('WATCH_NAMESPACE')} (want {K.CNPG_NS} only) and copies {env.get('OPERATOR_IMAGE_NAME')}")
    # Review I2: the chart's RBAC is off; ours (kube/ha/cnpg/rbac.yaml) is the
    # chart's Role verbatim and its cluster-wide rules with the webhook
    # configurations narrowed by resourceNames to the operator's own two.
    if [d["kind"] for d in docs if d.get("kind") in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding")]:
        F.add("cnpg: the chart renders RBAC (rbac.create must be false: kube/ha/cnpg/rbac.yaml is the operator's)")
    mine = [d for d in yaml.safe_load_all((K.ROOT / "kube" / "ha" / "cnpg" / "rbac.yaml").read_text()) if d]
    chart = K.render_cnpg("--set", "rbac.create=true")
    sa = next(d for d in docs if d.get("kind") == "ServiceAccount")["metadata"]
    hooks = {d["kind"]: d["metadata"]["name"] for d in docs if d.get("kind") in ("MutatingWebhookConfiguration", "ValidatingWebhookConfiguration")}
    roles = [d for d in mine if d["kind"] == "Role"]
    chart_role = [d for d in chart if d.get("kind") == "Role"]
    if len(roles) != 1 or roles[0]["metadata"].get("namespace") != K.CNPG_NS or len(chart_role) != 1 or roles[0]["rules"] != chart_role[0]["rules"]:
        F.add("cnpg: rbac.yaml's one Role (in cnpg-system) must be the chart's namespaced rules verbatim")
    # Re-review M-a: derived from the chart's bound ClusterRole (a chart bump
    # that adds a rule must show here): each webhook-configuration resource
    # becomes its own rule naming the operator's configuration of that kind.
    hook_of = {"mutatingwebhookconfigurations": hooks.get("MutatingWebhookConfiguration"),
               "validatingwebhookconfigurations": hooks.get("ValidatingWebhookConfiguration")}
    chart_bound = {b["roleRef"]["name"] for b in chart if b.get("kind") == "ClusterRoleBinding"}
    want_cr = []
    for r in (r for cr in chart if cr.get("kind") == "ClusterRole" and cr["metadata"]["name"] in chart_bound for r in cr.get("rules", [])):
        hooked = [x for x in r.get("resources", []) if x in hook_of]
        rest = [x for x in r.get("resources", []) if x not in hook_of]
        if rest:
            want_cr.append(dict(r, resources=rest))
        for x in hooked:
            want_cr.append({"apiGroups": r["apiGroups"], "resources": [x], "resourceNames": [hook_of[x]], "verbs": r["verbs"]})
    if len(want_cr) != 4 or None in hook_of.values():
        F.add(f"cnpg: the chart's cluster-wide rules changed ({want_cr}): review rbac.yaml against them")
    crs = [d for d in mine if d["kind"] == "ClusterRole"]
    if len(crs) != 1 or crs[0]["rules"] != want_cr:
        F.add(f"cnpg: rbac.yaml's ClusterRole must be exactly {want_cr} (webhook configurations by resourceNames, review I2)")
    for r in (r for cr in crs for r in cr.get("rules", [])):
        if any(res.endswith("webhookconfigurations") for res in r.get("resources", [])) and not r.get("resourceNames"):
            F.add("cnpg: a webhook-configuration rule without resourceNames (every webhook in the cluster)")
    for b in (d for d in mine if d["kind"] in ("RoleBinding", "ClusterRoleBinding")):
        ref = {"RoleBinding": "Role", "ClusterRoleBinding": "ClusterRole"}[b["kind"]]
        if b["roleRef"]["kind"] != ref or b["roleRef"]["name"] not in {d["metadata"]["name"] for d in mine if d["kind"] == ref} \
                or b["subjects"] != [{"kind": "ServiceAccount", "name": sa["name"], "namespace": K.CNPG_NS}]:
            F.add(f"cnpg: {b['kind']} {b['metadata']['name']} binds {b['roleRef']} to {b['subjects']} (want its {ref} to the operator's ServiceAccount {sa['name']})")
    if sorted(d["kind"] for d in mine) != ["ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"]:
        F.add(f"cnpg: rbac.yaml holds {sorted(d['kind'] for d in mine)} (one Role, ClusterRole and their bindings)")
    for w in (d for d in docs if d.get("kind") in ("MutatingWebhookConfiguration", "ValidatingWebhookConfiguration")):
        for h in w["webhooks"]:
            svc = h["clientConfig"].get("service") or {}
            if (svc.get("namespace"), svc.get("name")) != (K.CNPG_NS, "cnpg-webhook-service") or "url" in h["clientConfig"]:
                F.add(f"cnpg: webhook {h['name']} calls {h['clientConfig']}")
    for vals in ({}, yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())):
        c = K.cnpg_cluster(K.render(vals))
        s = (c or {}).get("spec", {})
        if c is None or s.get("priorityClassName") != "portcullis-core" or not re.search(r"@sha256:[0-9a-f]{64}$", s.get("imageName", "")) \
                or s.get("enableSuperuserAccess") is not False:
            F.add("the CNPG Cluster: priorityClassName portcullis-core, imageName by digest, enableSuperuserAccess false")



# The front door's Traefik document (domains/traefik.go, controller ruling on
# /healthz, Task 33): its only routers are the readiness route on the traefik
# entrypoint and the ingress health route: exactly Host(auth.<d>) &&
# Path(/healthz), GET / HEAD, ping@internal on websecure with TLS, the auth
# routes' rate limit, priority 10002 (above the Keycloak catch-all 10001,
# below every other auth route). Anything else there is a public route nobody
# reviewed.
INGRESS_HEALTH = {
    "rule": "\"Host(`auth.\" + main + \"`) && Path(`\" + IngressHealthPath + \"`) && (Method(`GET`) || Method(`HEAD`))\"",
    "service": '"ping@internal"', "middlewares": '[]string{"rate-limit-auth@file", "security-headers@file"}', "priority": "10002",
    "entrypoints": '[]string{"websecure"}', "tls": "&struct{}{}", "path": '"/healthz"'}


def ingress_health_problems(src: str) -> list[str]:
    out = []
    m = re.search(r'const IngressHealthPath = ("[^"]*")', src)
    if not m or m.group(1) != INGRESS_HEALTH["path"]:
        out.append(f"domains/traefik.go: IngressHealthPath {m.group(1) if m else 'missing'} (want {INGRESS_HEALTH['path']})")
    m = re.search(r"func ingressHealthRouter\(main string\) dynamicRouter \{\n(.*?)\n\}", src, re.S)
    body = m.group(1) if m else ""
    want = {"EntryPoints": INGRESS_HEALTH["entrypoints"], "Rule": INGRESS_HEALTH["rule"], "Service": INGRESS_HEALTH["service"],
            "Middlewares": INGRESS_HEALTH["middlewares"], "Priority": INGRESS_HEALTH["priority"], "TLS": INGRESS_HEALTH["tls"]}
    for k, v in want.items():
        if not re.search(re.escape(k) + r":\s*" + re.escape(v) + r"[,}]", body):
            out.append(f"domains/traefik.go: the ingress health route's {k} isn't {v}")
    # The router set (Task 33a review M8: any key form, not only
    # <Name>Router): the one Routers literal's top-level keys, and no
    # router added to the map anywhere else. domains' Go test
    # TestServableHAIncludesMain pins the built document's set as well.
    lits = [m.end() for m in re.finditer(r"Routers:\s*map\[string\]dynamicRouter\{", src)]
    keys: list[str] = []
    if len(lits) == 1:
        depth, elem, i = 1, "", lits[0]
        while i < len(src) and depth:
            ch = src[i]
            if ch in "{([":
                depth += 1
            elif ch in "})]":
                depth -= 1
            if depth == 1 and ch == ",":
                keys.append(elem.split(":", 1)[0].strip())
                elem = ""
            elif depth >= 1:
                elem += ch
            i += 1
        if elem.strip():
            keys.append(elem.split(":", 1)[0].strip())
    added = re.findall(r"Routers\[[^\]]*\]\s*=", src) + re.findall(r"Routers\s*=", src)
    if len(lits) != 1 or sorted(keys) != ["IngressHealthRouter", "MainCertReadyRouter"] or added:
        out.append(f"domains/traefik.go: the document's routers are {len(lits)} literal(s) {sorted(keys)}"
                   + (f", added by {added}" if added else "") + " (only the readiness and ingress health routes are reviewed)")
    return out


def check_ingress_health() -> None:
    src = (K.ROOT / "domains" / "traefik.go").read_text()
    for p in ingress_health_problems(src):
        F.add(p)
    for mut in (lambda t: t.replace("Path(`\" + IngressHealthPath", "PathPrefix(`\" + IngressHealthPath"),
                lambda t: t.replace(" && (Method(`GET`) || Method(`HEAD`))", ""),
                lambda t: t.replace('"rate-limit-auth@file", ', ""),
                lambda t: t.replace("Priority: 10002", "Priority: 99999"),
                lambda t: t.replace("IngressHealthRouter: ingressHealthRouter(main)}}", "IngressHealthRouter: ingressHealthRouter(main), ExtraRouter: {}}}"),
                lambda t: t.replace("IngressHealthRouter: ingressHealthRouter(main)}}", "IngressHealthRouter: ingressHealthRouter(main), \"x\": {Rule: \"PathPrefix(`/`)\"}}}"),
                lambda t: t.replace("IngressHealthRouter: ingressHealthRouter(main)}}", "IngressHealthRouter: ingressHealthRouter(main)}}\n\t\t\tdoc.HTTP.Routers[\"x\"] = dynamicRouter{}")):
        if not ingress_health_problems(mut(src)):
            F.add("ingress_health_problems misses a mutated route (mutation test)")

def main():
    # Every profile on, and the one-shots.
    docs = K.render()
    for oneshot in ("dns-tool", "hub"):
        docs += K.render({"oneshot": oneshot}, "templates/oneshot.yaml")
    for name, ns, labels, spec, ann in K.pod_specs(docs):
        if ns != K.NS:
            F.add(f"{name}: a workload outside the core namespace ({ns})")
        check_pod(name, ns, labels, spec, ann)
    for p in sorted((K.CHART / "templates").glob("*")):
        t = p.read_text()
        for bad in ("randAlphaNum", "randAscii", "randAlpha", "randNumeric", "genPrivateKey", "genCA", "genSignedCert", "genSelfSignedCert", "lookup "):
            if bad in t:
                F.add(f"{p.name}: {bad} (the chart never generates or looks up secrets)")
    # Services: no NodePort, no externalIPs; LoadBalancers only traefik and wg-people.
    for s in K.by_kind(docs, "Service"):
        sp = s["spec"]
        if sp.get("type") == "NodePort" or sp.get("externalIPs"):
            F.add(f"service {s['metadata']['name']}: NodePort / externalIPs")
        if sp.get("type") == "LoadBalancer":
            ports = sorted((p["port"], p.get("protocol", "TCP")) for p in sp["ports"])
            if s["metadata"]["name"] == "traefik" and ports != [(80, "TCP"), (443, "TCP")]:
                F.add(f"service traefik: LoadBalancer ports {ports} (only 80, 443)")
            elif s["metadata"]["name"] == "wg-people" and [p for _, p in ports] != ["UDP"]:
                F.add(f"service wg-people: ports {ports}")
            elif s["metadata"]["name"] not in ("traefik", "wg-people"):
                F.add(f"service {s['metadata']['name']}: a LoadBalancer")
    # The Hub's Role: exactly the contract's rules (K2), nothing cluster-scoped.
    for r in K.by_kind(docs, "ClusterRole") + K.by_kind(docs, "ClusterRoleBinding"):
        F.add(f"{r['kind']} {r['metadata']['name']}: nothing cluster-scoped")
    hub_roles = [r for r in K.by_kind(docs, "Role") if r["metadata"]["name"] == "portcullis-hub"]
    if sorted(r["metadata"]["namespace"] for r in hub_roles) != sorted([K.APPS_NS, K.EDGE_NS]):
        F.add(f"the Hub's Roles must be exactly two, in {K.APPS_NS} and {K.EDGE_NS}")
    for r in hub_roles:
        traefik_rules = [x for x in r["rules"] if "traefik.io" in x.get("apiGroups", [])]
        if r["metadata"]["namespace"] == K.EDGE_NS:
            if sorted((tuple(x["apiGroups"]), tuple(sorted(x["resources"]))) for x in r["rules"]) != [(("",), ("services",)), (("traefik.io",), ("ingressroutes", "middlewares"))]:
                F.add(f"the Hub's Role in {K.EDGE_NS}: only traefik.io ingressroutes + middlewares and services (its pinned ExternalName backends), got {r['rules']}")
        elif traefik_rules:
            F.add(f"the Hub's Role in {r['metadata']['namespace']}: traefik.io (Traefik objects live in {K.EDGE_NS})")
    # The Hub's edge Services are safe only under portcullis-edge-routes'
    # Service rule (ExternalName pinned to its own apps name): a Role that
    # grants services there without that rule fails.
    pol = next((d for d in yaml.safe_load_all((K.ROOT / "kube" / "admission" / "policies.yaml").read_text())
                if d and d.get("metadata", {}).get("name") == "portcullis-edge-routes"), None)
    judges_svc = bool(pol) and any("" in rr.get("apiGroups", []) and "services" in rr.get("resources", [])
                                   and {"CREATE", "UPDATE", "DELETE"} <= set(rr.get("operations", []))
                                   for rr in pol["spec"]["matchConstraints"]["resourceRules"])
    pins = bool(pol) and any("object.spec.externalName == object.metadata.name + '.' + variables.apps + '.svc.cluster.local'" in v["expression"]
                             for v in pol["spec"]["validations"])
    # CEL strings are single-quoted: an odd count of quotes in an expression
    # is a string that never ends (the API server refuses the whole policy).
    for d in yaml.safe_load_all((K.ROOT / "kube" / "admission" / "policies.yaml").read_text()):
        if not d or d.get("kind") != "ValidatingAdmissionPolicy":
            continue
        exprs = [v.get("expression", "") for v in d["spec"].get("variables", [])]
        exprs += [v.get(k, "") for v in d["spec"].get("validations", []) for k in ("expression", "messageExpression")]
        for e in exprs:
            # A YAML '' escape leaked into CEL (apps'' …) or an odd count.
            if e.replace("\\'", "").count("'") % 2 or re.search(r"[A-Za-z]''[A-Za-z ]", e):
                F.add(f"policy {d['metadata']['name']}: broken quotes in CEL: {e[:120]}")
    # The root shape is written once per policy (rootPod, rootShaped) and
    # used by both oneShot and the root init containers: the pods and the
    # workloads policies must agree on it, and on oneShot's tail.
    pols = {d["metadata"]["name"]: d for d in yaml.safe_load_all((K.ROOT / "kube" / "admission" / "policies.yaml").read_text())
            if d and d.get("kind") == "ValidatingAdmissionPolicy"}
    def var(pol, name):
        return next((" ".join(v["expression"].split()) for v in pols.get(pol, {}).get("spec", {}).get("variables", []) if v["name"] == name), None)
    for name in ("rootPod", "rootShaped"):
        a, b = var("portcullis-apps-pods", name), var("portcullis-apps-workloads", name)
        if not a or a != b:
            F.add(f"policies: the {name} variable differs between portcullis-apps-pods and portcullis-apps-workloads (or is missing)")
    tails = [(var(p, "oneShot") or "").partition("&& variables.rootPod")[2] for p in ("portcullis-apps-pods", "portcullis-apps-workloads")]
    if not tails[0] or tails[0] != tails[1] or "variables.rootShaped" not in tails[0]:
        F.add("policies: oneShot's root-shape tail (rootPod, own volumes, rootShaped) differs between the pods and workloads policies")
    for p in ("portcullis-apps-pods", "portcullis-apps-workloads"):
        if not any("c.name in variables.initNames && variables.rootPod && c.name in variables.rootShaped" in " ".join(v["expression"].split())
                   for v in pols.get(p, {}).get("spec", {}).get("validations", [])):
            F.add(f"policy {p}: the root init-container rule doesn't use rootPod and rootShaped")
    for r in hub_roles:
        if r["metadata"]["namespace"] == K.EDGE_NS and any("services" in x["resources"] for x in r["rules"]) and not (judges_svc and pins):
            F.add(f"the Hub's Role in {K.EDGE_NS} grants services but portcullis-edge-routes doesn't judge and pin Services (CREATE / UPDATE / DELETE, externalName = <name>.<apps ns>.svc.cluster.local)")
    for r in hub_roles + [x for x in K.by_kind(docs, "Role") if x["metadata"]["name"] == "portcullis-hub-core"]:
        for rule in r["rules"]:
            if "pods/exec" in rule["resources"] and rule["verbs"] != ["create"]:
                F.add("the Hub's Role: pods/exec must be create only, never get (K2)")
            if "pods" in rule["resources"] and set(rule["verbs"]) & {"patch", "update"}:
                F.add("the Hub's Role: never patch / update on pods")
            if set(rule["resources"]) & {"roles", "rolebindings", "serviceaccounts", "namespaces", "nodes", "pods/ephemeralcontainers"}:
                F.add(f"the Hub's Role: {rule['resources']}")
            if set(rule["verbs"]) & {"escalate", "bind", "impersonate", "*"}:
                F.add(f"the Hub's Role: verbs {rule['verbs']}")
            if "metrics.k8s.io" in rule.get("apiGroups", []) and (rule["resources"] != ["pods"] or sorted(rule["verbs"]) != ["get", "list"]):
                F.add("the Hub's Role: metrics.k8s.io only pods get/list (the Usage page; never nodes)")
            if any(x.startswith("nodes") for x in rule["resources"]):
                F.add(f"the Hub's Role: never nodes, nodes/stats or nodes/proxy ({rule['resources']})")
    # What Traefik 3.7's CRD provider lists in a watched namespace: a
    # resource it can't list keeps it from loading any route (e2e-k3s saw
    # configmaps forbidden → every core route 404).
    TRAEFIK_NEEDS = {("", "services"), ("", "secrets"), ("", "configmaps"), ("discovery.k8s.io", "endpointslices"),
                     ("traefik.io", "ingressroutes"), ("traefik.io", "middlewares"), ("traefik.io", "serverstransports"),
                     ("traefik.io", "tlsoptions"), ("traefik.io", "tlsstores"), ("traefik.io", "traefikservices")}
    for r in K.by_kind(docs, "Role"):
        if r["metadata"]["name"] == "traefik":
            have = {(g, res) for rule in r["rules"] if {"list", "watch"} <= set(rule["verbs"]) for g in rule["apiGroups"] for res in rule["resources"]}
            for g, res in sorted(TRAEFIK_NEEDS - have):
                F.add(f"Traefik's Role in {r['metadata']['namespace']}: no list / watch on {g or 'core'}/{res} (its CRD provider loads no route without it)")
            for rule in r["rules"]:
                if set(rule["verbs"]) - {"get", "list", "watch"}:
                    F.add(f"Traefik's Role in {r['metadata']['namespace']}: {rule['verbs']} (read-only)")
    check_secret_access(docs + storage_docs())
    check_volume_deleters(docs + storage_docs())
    check_edge(docs)
    check_edge(K.render(yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())))
    check_frontdoor()
    check_descheduler()
    check_sentinel_clients()
    check_keycloak_cluster()
    check_coredns_small()
    check_hub_core()
    check_nodeadm()
    check_log_ports()
    check_ha_shape()
    check_traefik_peer()
    check_sites_storage()
    check_psa()
    check_cnpg()
    check_ha_infra()
    check_backup_egress()
    check_priorities()
    check_classes(docs + K.render({"ha": {"enabled": True}}))
    check_core_exec()
    check_placement_twins()
    check_token_literal()
    check_token_policy_mutations()
    check_nodeadm_taint_rule()
    check_ingress_allowlists(K.render({"ha": {"enabled": True}}) + docs)
    check_ingress_health()
    # Every PVC a pod claims is rendered, with and without the optional
    # profiles (compose's named volumes exist in every profile), and in HA.
    for extra in (None, {"wg": {"enabled": False}}, {"ha": {"enabled": True}}):
        d = K.render(extra)
        have = {c["metadata"]["name"] for c in K.by_kind(d, "PersistentVolumeClaim")}
        for name, _, _, spec, _ in K.pod_specs(d):
            for v in spec.get("volumes", []):
                c = (v.get("persistentVolumeClaim") or {}).get("claimName")
                if c and c not in have:
                    F.add(f"{name}: claims PVC {c}, not rendered ({'CI values' if extra is None else extra})")
    return F.done()


# The PSA levels: charts/portcullis/namespaces.json is the one source (the
# CLI's kube_psa and templates/namespaces.yaml read it). Core and edge
# restricted; apps (root one-shots), storage (the helpers' hostPath) and
# (HA) ingress (Traefik's hostPort 80/443, pinned by portcullis-ingress-pods)
# can't be stricter than enforce privileged, warn / audit baseline.
PSA_WANT = {"core": ["restricted"] * 3, "apps": ["privileged", "baseline", "baseline"],
            "storage": ["privileged", "baseline", "baseline"], "edge": ["restricted"] * 3,
            "ingress": ["privileged", "baseline", "baseline"],
            # nodeadm: restricted (no etcd key, no hostPath: review I6).
            "nodeadm": ["restricted"] * 3,
            # cnpg-system (plan Task 23, spec §7.4): restricted.
            "cnpg": ["restricted"] * 3,
            # HA, plan Task 24: Longhorn's and fencing's pods are privileged
            # (iSCSI, the watchdog; warn privileged: every apply would warn),
            # cert-manager restricted.
            "longhorn": ["privileged", "privileged", "baseline"], "fencing": ["privileged", "privileged", "baseline"],
            "certmanager": ["restricted"] * 3,
            # The CLI's host probes (fix round 1): hostPID + the host's /.
            "haprobe": ["privileged", "privileged", "baseline"]}


NODEADM_NS = "portcullis-nodeadm"
NODEADM_VALUES = {"nodeadm": {"enabled": True, "image": "ghcr.io/porelli/portcullis-nodeadm@sha256:" + "4" * 64}}
NODEADM_CLUSTER_RULES = [
    {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get", "list", "watch", "patch", "delete"]},
    {"apiGroups": [""], "resources": ["pods"], "verbs": ["list", "watch"]},
    {"apiGroups": [""], "resources": ["pods/eviction"], "verbs": ["create"]},
    # Task 33a fix round 1: the volumes' node affinity (the snapshot's N−1 input).
    {"apiGroups": [""], "resources": ["persistentvolumeclaims", "persistentvolumes"], "verbs": ["list"]},
    # Task 33b VM run 15 (ruling A): a revoked server's volumes detached.
    {"apiGroups": ["storage.k8s.io"], "resources": ["volumeattachments"], "verbs": ["list"]},
    {"apiGroups": ["postgresql.cnpg.io"], "resources": ["clusters"], "verbs": ["get", "list"]},
    {"apiGroups": ["longhorn.io"], "resources": ["volumes", "nodes", "replicas"], "verbs": ["get", "list"]},
    {"apiGroups": ["self-node-remediation.medik8s.io"], "resources": ["selfnoderemediations"], "verbs": ["get", "list"]},
    # Task 33b ruling A: each API server's etcd readiness, that path only.
    {"nonResourceURLs": ["/readyz/etcd"], "verbs": ["get"]},
    # Task 30 fix round 2: the removed-node probe identity, exactly (no group).
    {"apiGroups": [""], "resources": ["users"], "resourceNames": ["system:node:portcullis-admission-probe"], "verbs": ["impersonate"]},
]
# The probe identity's only right (portcullis-removed-nodes refuses it but a dry run).
PROBE_CLUSTER_RULES = [{"apiGroups": [""], "resources": ["nodes"], "verbs": ["create"]}]
NODEADM_DEFAULT_RULES = [{"apiGroups": ["discovery.k8s.io"], "resources": ["endpointslices"], "resourceNames": ["kubernetes"], "verbs": ["get"]}]
NODEADM_CORE_RULES = [
    {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["nodeadm-k3s-token", "frontdoor-control-tls", "nodeadm-state"], "verbs": ["get", "update"]},
    {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["portcullis-cluster-addresses"], "verbs": ["update"]},
    {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["portcullis-admission-active", "portcullis-first-node"], "verbs": ["get"]},
    {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["portcullis-removed-nodes"], "verbs": ["get", "update"]},
    {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "resourceNames": ["portcullis-nodeadm"], "verbs": ["get", "update"]},
]
NODEADM_KUBE_SYSTEM_RULES = [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["create", "delete"]}]
# Task 33b security review: a revoked server's Node lease, read-only.
NODEADM_NODE_LEASE_RULES = [{"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "verbs": ["get"]}]
NODEADM_LONGHORN_RULES = [{"apiGroups": ["longhorn.io"], "resources": ["nodes"], "verbs": ["get", "patch"]}]
# Fix round 1 (Task 24): nodeadm creates / removes SNR's remediation requests.
# Task 33b ruling: the pre-revoke Postgres switchover (CNPG's targetPrimary).
NODEADM_CNPG_RULES = [{"apiGroups": ["postgresql.cnpg.io"], "resources": ["clusters/status"], "resourceNames": ["portcullis-pg"], "verbs": ["patch"]}]
NODEADM_FENCING_RULES = [{"apiGroups": ["self-node-remediation.medik8s.io"], "resources": ["selfnoderemediations"], "verbs": ["create", "delete"]}]
ADMISSION_RESOURCES = {"validatingadmissionpolicies", "validatingadmissionpolicybindings", "mutatingwebhookconfigurations",
                       "validatingwebhookconfigurations", "mutatingadmissionpolicies", "mutatingadmissionpolicybindings"}


# Router portcullis-node's public paths (contract §20.2): exactly these
# fifteen (user rulings 2026-12-27 / 28). Any other path needs the user.
PUBLIC_NODE_PATHS = (
    "/node/join.sh", "/node/nodeagent-amd64", "/node/nodeagent-arm64", "/node/v1/nonce", "/node/v1/enrol",
    "/node/v1/join", "/node/v1/renew", "/node/v1/renew/confirm", "/node/v1/cut-list",
    "/node/hostcare-amd64", "/node/hostcare-arm64", "/node/v1/hostcare", "/node/v1/hostcare/status",
    "/node/v1/hostcare/maintenance", "/node/v1/hostcare/off")


def portcullis_node_paths_fifteen(docs, label):
    """The one IngressRoute portcullis-node has one route: Host(...) && the
    fifteen exact Path()s (no prefix or regexp matcher)."""
    irs = [d for d in K.by_kind(docs, "IngressRoute") if d["metadata"]["name"] == "portcullis-node"]
    if len(irs) != 1 or len(irs[0]["spec"]["routes"]) != 1:
        F.add(f"{label}router portcullis-node: {len(irs)} rendered, want one with one route")
        return
    match = irs[0]["spec"]["routes"][0]["match"]
    paths = re.findall(r"Path\(`([^`]*)`\)", match)
    rest = re.sub(r"Path\(`[^`]*`\)", "", match)
    if sorted(paths) != sorted(PUBLIC_NODE_PATHS) or len(paths) != 15 or not re.fullmatch(r"Host\(`[^`]*`\) && \((\s*\|\|\s*)*\)", rest):
        F.add(f"{label}router portcullis-node: {match} (exactly the fifteen public node paths)")


def check_nodeadm():
    """nodeadm (contract §20.2, ruling R-ADM), rendered with nodeadm.enabled
    only: one pod in portcullis-nodeadm on a server node; one container,
    restricted as 10010; no init container, no hostPath, no etcd key (review
    I6); its RBAC exactly the contract's (no admission object anywhere, no
    ConfigMap create, Secrets only by name in the core namespace and create /
    delete in kube-system: bootstrap tokens)."""
    if [d for d in K.render() if d.get("metadata", {}).get("namespace") == NODEADM_NS or "nodeadm" in d.get("metadata", {}).get("name", "")]:
        F.add("nodeadm renders without nodeadm.enabled")
    for ha in (False, True):
        vals = dict(NODEADM_VALUES, ha={"enabled": ha})
        docs = K.render(vals)
        portcullis_node_paths_fifteen(docs, f"ha={ha}: ")
        pods = [p for p in K.pod_specs(docs) if p[0] == "nodeadm"]
        if len(pods) != 1 or pods[0][1] != NODEADM_NS:
            F.add(f"nodeadm: {len(pods)} pods (want one in {NODEADM_NS})")
            return
        name, ns, labels, spec, ann = pods[0]
        if spec.get("nodeSelector") != {"node-role.kubernetes.io/control-plane": "true"}:
            F.add(f"nodeadm: nodeSelector {spec.get('nodeSelector')} (server nodes only)")
        if spec.get("priorityClassName") != "portcullis-core" or spec.get("serviceAccountName") != "nodeadm":
            F.add("nodeadm: priority class / ServiceAccount")
        for k in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(k):
                F.add(f"nodeadm: {k}")
        for v in spec.get("volumes", []):
            kinds = set(v) - {"name"}
            if not kinds <= RESTRICTED_VOLUMES:
                F.add(f"nodeadm: volume {v['name']} {sorted(kinds)} (restricted volumes only)")
        inits, mains = spec.get("initContainers", []), spec.get("containers", [])
        if inits or [c["name"] for c in mains] != ["nodeadm"]:
            F.add("nodeadm: containers")
            return
        for c in inits + mains:
            sc = c.get("securityContext", {})
            if sc.get("allowPrivilegeEscalation") is not False or sc.get("privileged") or sc.get("readOnlyRootFilesystem") is not True \
                    or sc.get("capabilities") != {"drop": ["ALL"]}:
                F.add(f"nodeadm/{c['name']}: the baseline (no escalation, drop ALL and add nothing, read-only root)")
            res = c.get("resources", {})
            if not res.get("limits", {}).get("memory") or res["limits"]["memory"] != res.get("requests", {}).get("memory"):
                F.add(f"nodeadm/{c['name']}: memory limit != request")
            if not re.search(r"@sha256:[0-9a-f]{64}$", c["image"]):
                F.add(f"nodeadm/{c['name']}: image not by digest")
        # Ready only once :8443 accepts (/readyz, flaky-tests row 6); alive
        # while it waits for enroll (/healthz).
        probes = {k: (mains[0].get(k, {}).get("httpGet", {}).get("path"), mains[0].get(k, {}).get("httpGet", {}).get("port"))
                  for k in ("readinessProbe", "livenessProbe")}
        if probes != {"readinessProbe": ("/readyz", 9105), "livenessProbe": ("/healthz", 9105)}:
            F.add(f"nodeadm: probes {probes} (readiness /readyz, liveness /healthz, both :9105)")
        msc = mains[0]["securityContext"]
        if msc.get("runAsUser") != 10010 or msc.get("runAsNonRoot") is not True:
            F.add(f"nodeadm: runs as {msc.get('runAsUser')} (10010, non-root)")
        if (spec.get("securityContext", {}).get("seccompProfile") or {}).get("type") != "RuntimeDefault":
            F.add("nodeadm: seccomp")
        secrets = {v["secret"]["secretName"] for v in spec.get("volumes", []) if "secret" in v}
        if secrets != {"nodeadm-enroll"}:
            F.add(f"nodeadm: mounts {sorted(secrets)}")
        # RBAC.
        cr = [d for d in K.by_kind(docs, "ClusterRole") if d["metadata"]["name"] == "portcullis-nodeadm"]
        if len(cr) != 1 or cr[0]["rules"] != NODEADM_CLUSTER_RULES:
            F.add(f"nodeadm's ClusterRole must be exactly {NODEADM_CLUSTER_RULES}")
        roles = {(r["metadata"]["namespace"], r["metadata"]["name"]): r["rules"] for r in K.by_kind(docs, "Role")
                 if any(s.get("name") == "nodeadm" for b in K.by_kind(docs, "RoleBinding")
                        if b["roleRef"]["name"] == r["metadata"]["name"] and b["metadata"]["namespace"] == r["metadata"]["namespace"]
                        for s in b.get("subjects", []))}
        want = {(K.NS, "portcullis-nodeadm"): NODEADM_CORE_RULES, ("kube-system", "portcullis-nodeadm"): NODEADM_KUBE_SYSTEM_RULES,
                ("default", "portcullis-nodeadm"): NODEADM_DEFAULT_RULES,
                ("kube-node-lease", "portcullis-nodeadm"): NODEADM_NODE_LEASE_RULES}
        if ha:
            want[("longhorn-system", "portcullis-nodeadm")] = NODEADM_LONGHORN_RULES
            want[("portcullis-fencing", "portcullis-nodeadm")] = NODEADM_FENCING_RULES
            want[("cnpg-system", "portcullis-nodeadm")] = NODEADM_CNPG_RULES
        if roles != want:
            F.add(f"nodeadm's Roles {roles} != {want}")
        # The probe identity (Task 30 fix round 2): exactly one binding, to
        # exactly that user, of exactly nodes create; nothing else grants it.
        pr = [d for d in K.by_kind(docs, "ClusterRole") if d["metadata"]["name"] == "portcullis-admission-probe"]
        prb = [b for b in K.by_kind(docs, "ClusterRoleBinding") + K.by_kind(docs, "RoleBinding")
               if any(x.get("name") == "system:node:portcullis-admission-probe" for x in b.get("subjects", []))]
        if len(pr) != 1 or pr[0]["rules"] != PROBE_CLUSTER_RULES or len(prb) != 1 or prb[0]["roleRef"]["name"] != "portcullis-admission-probe" \
                or prb[0]["subjects"] != [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "system:node:portcullis-admission-probe"}]:
            F.add("the probe identity system:node:portcullis-admission-probe must hold exactly nodes create (ClusterRole portcullis-admission-probe)")
        for d in K.by_kind(docs, "ClusterRole") + K.by_kind(docs, "Role"):
            for r in d["rules"]:
                if "impersonate" in r.get("verbs", []) and not (d["metadata"]["name"] == "portcullis-nodeadm" and r == NODEADM_CLUSTER_RULES[-1]):
                    F.add(f"{d['kind']} {d['metadata']['name']}: impersonate (only nodeadm, only the probe user)")
        for d in K.by_kind(docs, "ClusterRole") + K.by_kind(docs, "Role"):
            if "nodeadm" in d["metadata"]["name"]:
                for r in d["rules"]:
                    if set(r.get("resources", [])) & ADMISSION_RESOURCES or "*" in r.get("resources", []) + r.get("verbs", []):
                        F.add(f"{d['kind']} {d['metadata']['name']}: an admission object or a wildcard (ruling R-ADM)")
                    if "configmaps" in r.get("resources", []) and {"create", "delete", "patch"} & set(r["verbs"]):
                        F.add(f"{d['kind']} {d['metadata']['name']}: configmaps {r['verbs']} (update the addresses and the removed-node params, get the records only)")
        got = secret_access(docs).get(f"{NODEADM_NS}/nodeadm", set())
        if got != {K.NS}:
            F.add(f"nodeadm reads Secrets in {sorted(got)} (the core namespace's three, by name)")
        if any(d.get("kind") in ("Secret", "ConfigMap") and d["metadata"]["name"] in ("nodeadm-k3s-token", "nodeadm-state", "portcullis-cluster-addresses")
               for d in docs):
            F.add("the chart renders an object nodeadm writes (the CLI creates them, never Helm)")


def check_psa():
    src = json.loads((K.CHART / "namespaces.json").read_text())
    for role, want in PSA_WANT.items():
        if src.get(role) != want:
            F.add(f"namespaces.json {role}: {src.get(role)} (want {want})")
    names = {"core": K.NS, "apps": K.APPS_NS, "storage": "portcullis-storage", "edge": K.EDGE_NS, "ingress": "portcullis-ingress",
             "nodeadm": NODEADM_NS, "cnpg": "cnpg-system"}
    ns = {d["metadata"]["name"]: d["metadata"].get("labels", {}) for d in K.by_kind(K.render({"renderNamespaces": True}), "Namespace")}
    for role, n in names.items():
        got = [ns.get(n, {}).get(f"pod-security.kubernetes.io/{m}") for m in ("enforce", "warn", "audit")]
        if got != src.get(role):
            F.add(f"the chart's namespace {n}: PSA {got} != namespaces.json {role} {src.get(role)}")
    kube = (K.ROOT / "scripts" / "lib" / "kube.sh").read_text()
    if re.search(r"kube_namespace_apply\s+\S+\s+(privileged|baseline|restricted)\b", kube) or re.search(r"(privileged|baseline|restricted),(privileged|baseline|restricted)", kube):
        F.add("scripts/lib/kube.sh spells PSA levels itself: kube_psa reads charts/portcullis/namespaces.json")


# The PriorityClasses (NEW, HA; plan Global Constraints): exactly five, no
# globalDefault (every pod names its class), portcullis-low never preempts.
PRIORITIES = {"portcullis-core": (1000000, "PreemptLowerPriority"), "portcullis-critical": (100000, "PreemptLowerPriority"),
              "portcullis-high": (10000, "PreemptLowerPriority"), "portcullis-normal": (1000, "PreemptLowerPriority"),
              "portcullis-low": (100, "Never")}


def check_priorities():
    docs = [d for d in yaml.safe_load_all((K.ROOT / "kube" / "priorityclasses.yaml").read_text()) if d]
    got = {d["metadata"]["name"]: (d["value"], d.get("preemptionPolicy"), d.get("globalDefault", False)) for d in docs if d.get("kind") == "PriorityClass"}
    want = {n: (v, p, False) for n, (v, p) in PRIORITIES.items()}  # no globalDefault (M-B)
    if got != want or len(docs) != len(want):
        F.add(f"kube/priorityclasses.yaml {got} != {want}")
    for p in sorted((K.CHART / "templates").glob("*")):
        if "kind: PriorityClass" in p.read_text():
            F.add(f"{p.name}: a PriorityClass in the chart (kube/priorityclasses.yaml is the CLI's, applied before anything names one)")


# Every pod that isn't an app's names a class (Task 18 fix round, ruling
# I5): without one it has priority 0 and app pods at any class preempt it,
# and N−1 counts it as evictable. Core and infrastructure: portcullis-core,
# or portcullis-critical where the plan assigns it to an infrastructure
# piece (the coordinator's I5 ruling allows it), or a system-* class. Every
# pod template of the chart (every profile, HA too) and of kube/ (the CLI's
# manifests, HA infrastructure included); the CLI's jq-built pods are held
# to portcullis-core by tests/test_shell_libs.sh.
CLASS_OK = re.compile(r"^(portcullis-core|portcullis-critical|system-node-critical|system-cluster-critical)$")
POD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}


def pod_spec_of(d):
    k = d.get("kind")
    if k == "Pod":
        return d.get("spec", {})
    if k == "CronJob":
        return d["spec"]["jobTemplate"]["spec"]["template"].get("spec", {})
    return d.get("spec", {}).get("template", {}).get("spec", {})


def check_classes(chart_docs):
    kube_docs = []
    for f in sorted((K.ROOT / "kube").rglob("*.yaml")):
        # kube/ha/*/upstream: vendored, as published (check_ha_infra judges
        # what ha_render makes of them).
        if "admission" in f.parts or f.name.endswith(".tmpl.yaml") or "upstream" in f.parts:
            continue
        kube_docs += [(f.relative_to(K.ROOT), d) for d in yaml.safe_load_all(f.read_text()) if d]
    for where, d in [("chart", d) for d in chart_docs] + kube_docs:
        if not isinstance(d, dict) or d.get("kind") not in POD_KINDS:
            continue
        c = pod_spec_of(d).get("priorityClassName")
        if not c or not CLASS_OK.match(c):
            F.add(f"{where}: {d['kind']} {d['metadata'].get('name')}: priorityClassName {c} (every non-app pod: portcullis-core, portcullis-critical or system-*)")


# The placement rules are written twice (pods, workloads): equal but for the
# guard (tests can't make CEL share an expression).
def check_placement_twins():
    pols = {d["metadata"]["name"]: d for d in yaml.safe_load_all((K.ROOT / "kube" / "admission" / "policies.yaml").read_text()) if d}
    msgs = ("app pods may use only", "the portcullis.io/small toleration", "nodeName is refused", "topologySpreadConstraints and affinity")

    def block(name):
        out = []
        for v in pols[name]["spec"]["validations"]:
            if any(str(v.get("message", "")).startswith(m) for m in msgs):
                e = v["expression"].split("\n", 1)[1]
                out.append((v["message"], e.replace("request.operation != 'CREATE' || ", "")))
        return out
    a, b = block("portcullis-apps-pods"), block("portcullis-apps-workloads")
    if len(a) != 4 or a != b:
        F.add("the placement rules of portcullis-apps-pods and portcullis-apps-workloads differ (beyond the guard and the pod-only nodeName create)")


# The token policy's matchCondition literal is the CLI's KUBE_NODEADM_SA
# (a matchCondition can't read params).
def check_token_literal():
    pol = [d for d in yaml.safe_load_all((K.ROOT / "kube" / "admission" / "nodeadm-tokens.yaml").read_text()) if d][0]
    sa = re.search(r'^KUBE_NODEADM_SA="([^"]+)"', (K.ROOT / "scripts" / "lib" / "kube_install.sh").read_text(), re.M)
    conds = [c["expression"] for c in pol["spec"].get("matchConditions", [])]
    if not sa or conds != [f"request.userInfo.username == '{sa.group(1)}'"]:
        F.add(f"portcullis-nodeadm-tokens matchConditions {conds} != the CLI's KUBE_NODEADM_SA {sa and sa.group(1)}")
    for p in token_policy_problems(pol):
        F.add(p)


# Final review minor: the rules judge every request the matchCondition
# selects, and params whose nodeadmServiceAccount doesn't name that user
# (empty, or a rename in one place only) refuse it — fail closed, never a
# pass (a "!variables.nodeadm ||" guard let every rule pass then).
TOKEN_NODEADM_VAR = "params.data.nodeadmServiceAccount != '' && request.userInfo.username == params.data.nodeadmServiceAccount"


def token_policy_problems(pol):
    out = []
    spec = pol["spec"]
    var = {v["name"]: v["expression"] for v in spec.get("variables", [])}
    vals = [v["expression"].strip() for v in spec.get("validations", [])]
    if var.get("nodeadm") != TOKEN_NODEADM_VAR:
        out.append(f"portcullis-nodeadm-tokens: variable nodeadm {var.get('nodeadm')!r} (want {TOKEN_NODEADM_VAR!r})")
    if "variables.nodeadm" not in vals:
        out.append("portcullis-nodeadm-tokens: no validation refusing params that don't name nodeadm's ServiceAccount (fail closed)")
    for e in vals:
        if "!variables.nodeadm" in e:
            out.append(f"portcullis-nodeadm-tokens: a rule passes when the params don't name nodeadm (fail open): {e[:80]}")
    if len(vals) != 7:
        out.append(f"portcullis-nodeadm-tokens: {len(vals)} validations (want 7: the probe, the params' user, type, expiry, usage, group, delete)")
    return out


def check_token_policy_mutations():
    pol = [d for d in yaml.safe_load_all((K.ROOT / "kube" / "admission" / "nodeadm-tokens.yaml").read_text()) if d][0]
    if token_policy_problems(pol):
        return
    muts = [
        lambda p: p["spec"]["validations"].pop(next(i for i, v in enumerate(p["spec"]["validations"]) if v["expression"].strip() == "variables.nodeadm")),
        lambda p: p["spec"]["validations"][2].__setitem__("expression", "!variables.nodeadm || " + p["spec"]["validations"][2]["expression"]),
        lambda p: next(v for v in p["spec"]["variables"] if v["name"] == "nodeadm").__setitem__("expression", "true"),
    ]
    for i, m in enumerate(muts):
        bad = copy.deepcopy(pol)
        m(bad)
        if not token_policy_problems(bad):
            F.add(f"token_policy_problems misses mutation {i} (mutation test)")


# portcullis-removed-nodes' nodeadm rule (Task 33b VM run 15, controller
# ruling A): nodeadm's ServiceAccount (the CLI's KUBE_NODEADM_SA literal)
# may put exactly the out-of-service taint, only on a node it lists
# removed, never lift it, and change no taint but its own two. Pinned
# whole (the variables and the rule), with mutation tests.
NODEADM_TAINT_VARS = {
    "nodeadm": "request.userInfo.username == '{sa}'",
    "oos": "'node.kubernetes.io/out-of-service=nodeshutdown:NoExecute'",
    "nodeadmOwn": "['portcullis.io/small=true:NoSchedule', 'nodeadm.portcullis/unlabelled=true:NoSchedule', 'node.kubernetes.io/out-of-service=nodeshutdown:NoExecute']",
}
NODEADM_TAINT_RULE = (
    "!variables.nodeadm || variables.csr || (request.operation == 'UPDATE' && size(variables.newTaintKeys) <= 64 && size(variables.oldTaintKeys) <= 64 "
    "&& variables.newTaintKeys.filter(k, !(k in variables.nodeadmOwn)).all(k, k in variables.oldTaintKeys) "
    "&& variables.oldTaintKeys.filter(k, !(k in variables.nodeadmOwn)).all(k, k in variables.newTaintKeys) "
    "&& (!(variables.oos in variables.oldTaintKeys) || variables.oos in variables.newTaintKeys) "
    "&& (!(variables.oos in variables.newTaintKeys) || variables.oos in variables.oldTaintKeys "
    "|| (variables.keyed && object.metadata.name in variables.removed)))")


def nodeadm_taint_problems(pol, sa):
    out = []
    norm = lambda e: " ".join(str(e).split())
    conds = [norm(c["expression"]) for c in pol["spec"].get("matchConditions", [])]
    want = [f"'system:nodes' in request.userInfo.groups || request.userInfo.username.startsWith('system:node:') || request.userInfo.username == '{sa}'"]
    if conds != want:
        out.append(f"portcullis-removed-nodes matchConditions {conds} != the node identities or nodeadm ({sa})")
    vs = {v["name"]: norm(v["expression"]) for v in pol["spec"].get("variables", [])}
    for k, e in NODEADM_TAINT_VARS.items():
        if vs.get(k) != e.format(sa=sa):
            out.append(f"portcullis-removed-nodes variable {k}: {vs.get(k)!r}")
    rules = [norm(v["expression"]) for v in pol["spec"].get("validations", [])]
    if NODEADM_TAINT_RULE not in rules:
        out.append("portcullis-removed-nodes lacks nodeadm's taint rule (ruling A), exactly")
    # The node identities' rules never let nodeadm off but where it is
    # judged by its own rule (the keyed / removed-name / CSR rules).
    let_off = [r for r in rules if r.startswith("variables.nodeadm ||")]
    if len(let_off) != 3:
        out.append(f"portcullis-removed-nodes: {len(let_off)} rules exempt nodeadm (want 3: keyed, the removed name, the CSR)")
    return out


def check_nodeadm_taint_rule():
    pol = next(d for d in yaml.safe_load_all((K.ROOT / "kube" / "admission" / "policies.yaml").read_text())
               if d and d.get("kind") == "ValidatingAdmissionPolicy" and d["metadata"]["name"] == "portcullis-removed-nodes")
    sa = re.search(r'^KUBE_NODEADM_SA="([^"]+)"', (K.ROOT / "scripts" / "lib" / "kube_install.sh").read_text(), re.M).group(1)
    for p in nodeadm_taint_problems(pol, sa):
        F.add(p)

    def rule_sub(a, b):
        def m(p):
            for v in p["spec"]["validations"]:
                if " ".join(v["expression"].split()) == NODEADM_TAINT_RULE:
                    v["expression"] = NODEADM_TAINT_RULE.replace(a, b)
        return m

    def var_set(k, e):
        def m(p):
            next(v for v in p["spec"]["variables"] if v["name"] == k)["expression"] = e
        return m

    def exempt_all(p):
        for v in p["spec"]["validations"]:
            if not v["expression"].lstrip().startswith(("!variables.nodeadm", "variables.nodeadm")):
                v["expression"] = "variables.nodeadm || " + v["expression"]

    for what, mutate in (
            ("the removed-name condition dropped", rule_sub(" && object.metadata.name in variables.removed", "")),
            ("lifting the taint allowed", rule_sub("(!(variables.oos in variables.oldTaintKeys) || variables.oos in variables.newTaintKeys) && ", "")),
            ("another taint key nodeadm may change", var_set("nodeadmOwn", "['portcullis.io/small=true:NoSchedule', 'nodeadm.portcullis/unlabelled=true:NoSchedule', 'example.com/x=:NoExecute', 'node.kubernetes.io/out-of-service=nodeshutdown:NoExecute']")),
            ("the out-of-service effect widened", var_set("oos", "'node.kubernetes.io/out-of-service=nodeshutdown:NoSchedule'")),
            ("another ServiceAccount", var_set("nodeadm", "request.userInfo.username == 'system:serviceaccount:portcullis:portcullis-hub'")),
            ("nodeadm exempt from every rule", exempt_all)):
        bad = copy.deepcopy(pol)
        mutate(bad)
        if not nodeadm_taint_problems(bad, sa):
            F.add(f"nodeadm_taint_problems misses {what} (mutation test)")


# portcullis-ingress-pods' allowlists hold the chart's Traefik pod: its
# environment names, its Secrets (volumes and valueFrom) and ConfigMaps, no
# command or args, no exec probe but `traefik healthcheck --ping`, no
# lifecycle hook but sleep. A Traefik pod in portcullis-ingress (Task 19's
# DaemonSet) is also held to the policy's volume kinds (emptyDir,
# configMap, secret, projected): the chart's acme PVC must be gone by then
# (today's Traefik is the core namespace's Deployment).
def check_ingress_allowlists(docs):
    pol = next(d for d in yaml.safe_load_all((K.ROOT / "kube" / "admission" / "policies.yaml").read_text())
               if d and d["metadata"]["name"] == "portcullis-ingress-pods")
    var = {v["name"]: set(re.findall(r"'([^']*)'", v["expression"])) for v in pol["spec"]["variables"] if v["name"].startswith("traefik")}
    found = False
    for d in docs:
        if d.get("kind") not in POD_KINDS or d["metadata"].get("name") != "traefik":
            continue
        found = True
        spec = pod_spec_of(d)
        in_ingress = d["metadata"].get("namespace") == "portcullis-ingress"
        for c in spec["containers"]:
            if c.get("command") or c.get("args") or c.get("envFrom"):
                F.add("traefik: command / args / envFrom (portcullis-ingress-pods refuses them)")
            for pr in ("startupProbe", "livenessProbe", "readinessProbe"):
                ex = c.get(pr, {}).get("exec")
                if ex is not None and ex.get("command") != ["traefik", "healthcheck", "--ping"]:
                    F.add(f"traefik: {pr} exec {ex} (only traefik healthcheck --ping)")
            # Task 31 fix round 1, M3: the HA Traefik is Ready only once it
            # serves the main certificate (the domains document's
            # /portcullis-main-cert route on its :8080 entrypoint).
            if in_ingress and c.get("readinessProbe", {}).get("httpGet") != {"path": "/portcullis-main-cert", "port": 8080}:
                F.add(f"traefik in portcullis-ingress: readiness {c.get('readinessProbe')} (want httpGet /portcullis-main-cert :8080)")
            for hk, h in c.get("lifecycle", {}).items():
                if set(h) - {"sleep"}:
                    F.add(f"traefik: lifecycle {hk} {h} (sleep only)")
            for e in c.get("env", []):
                if e["name"] not in var["traefikEnv"]:
                    F.add(f"traefik: env {e['name']} not in portcullis-ingress-pods' traefikEnv")
                ref = e.get("valueFrom", {}).get("secretKeyRef")
                if e.get("valueFrom") and (not ref or ref["name"] not in var["traefikSecrets"]):
                    F.add(f"traefik: env {e['name']} from {e['valueFrom']} (only secretKeyRef of traefikSecrets)")
        for v in spec.get("volumes", []):
            kinds = set(v) - {"name"}
            if in_ingress and not kinds <= {"emptyDir", "configMap", "secret", "projected"}:
                F.add(f"traefik in portcullis-ingress: volume {v['name']} {sorted(kinds)} (only emptyDir, configMap, secret, projected)")
            srcs = v.get("projected", {}).get("sources", []) + [v]
            for s in srcs:
                if "configMap" in s and s["configMap"]["name"] not in var["traefikConfigMaps"]:
                    F.add(f"traefik: ConfigMap {s['configMap']['name']} not in traefikConfigMaps")
                if "secret" in s and (s["secret"].get("secretName") or s["secret"].get("name")) not in var["traefikSecrets"]:
                    F.add(f"traefik: Secret {s['secret']} not in traefikSecrets")
    if not found:
        F.add("no traefik pod rendered")


# portcullis-core-exec (NEW, HA; contract §6 "core exec"): its document
# literals are tests/published_docs.json's: /vpn-doc vpn, /hub-data the
# other seven; the reader pod prefixes are the documents' readers.
def check_core_exec():
    pol = next((d for d in yaml.safe_load_all((K.ROOT / "kube" / "admission" / "policies.yaml").read_text())
                if d and d.get("metadata", {}).get("name") == "portcullis-core-exec"), None)
    if not pol:
        F.add("kube/admission/policies.yaml has no portcullis-core-exec")
        return
    expr = "\n".join(v["expression"] for v in pol["spec"]["validations"])
    docs = json.loads((K.ROOT / "tests" / "published_docs.json").read_text())
    by_mount = {}
    for d in docs:
        by_mount.setdefault(d["mount"], []).append(d["doc"])
    hub = re.search(r"variables\.cmd\[2\] == '/hub-data'\s*&& \(variables\.cmd\[3\] in \[([^\]]*)\]", expr)
    vpn = re.findall(r"variables\.cmd\[2\] == '/vpn-doc' && variables\.cmd\[3\] == '([^']*)'", expr)
    hub_docs = re.findall(r"'([^']*)'", hub.group(1)) if hub else None
    if hub_docs != by_mount.get("/hub-data") or vpn != by_mount.get("/vpn-doc"):
        F.add(f"portcullis-core-exec documents /hub-data {hub_docs}, /vpn-doc {vpn} != tests/published_docs.json {by_mount}")
    prefixes = re.search(r"\[([^\]]*)\]\.exists\(p, request\.name\.startsWith\(p\)\)", expr)
    readers = sorted({r + "-" for d in docs for r in d["readers"]})
    if not prefixes or sorted(re.findall(r"'([^']*)'", prefixes.group(1))) != readers:
        F.add(f"portcullis-core-exec reader pods {prefixes and prefixes.group(1)} != the documents' readers {readers}")


APP_ENTRYPOINTS = {"web", "websecure", "vpnsecure"}


def core_route_problems(docs, cr):
    """Hosts are disjoint (reservedHosts), so a core route can lose to an app
    route only where a core rule without Host(...) can match an app host:
    every such rule must be on an entrypoint apps can't use, or rank above
    maxAppPriority (its priority, else Traefik's default len(rule)); every
    Host-limited core rule names reserved hosts only. Defence in depth (a
    host-check bypass): every core route on an app entrypoint has an
    explicit priority above maxAppPriority."""
    dom = K.domain(docs)
    reserved = {dom} | {f"{s}.{dom}" for s in cr["subdomains"]}
    out = []
    for ir in K.by_kind(docs, "IngressRoute"):
        name, eps = ir["metadata"]["name"], set(ir["spec"].get("entryPoints") or [])
        for r in ir["spec"]["routes"]:
            if eps & APP_ENTRYPOINTS and not (isinstance(r.get("priority"), int) and r["priority"] > cr["maxAppPriority"]):
                out.append(f"IngressRoute {name}: on {sorted(eps & APP_ENTRYPOINTS)} at priority {r.get('priority')} (needs an explicit one above maxAppPriority {cr['maxAppPriority']})")
            hosts = re.findall(r"Host\(`([^`]*)`\)", r["match"])
            if not hosts:
                prio = r.get("priority") or len(r["match"])
                if (not eps or eps & APP_ENTRYPOINTS) and prio <= cr["maxAppPriority"]:
                    out.append(f"IngressRoute {name}: a rule without Host(...) on {sorted(eps) or 'every entrypoint'} at priority {prio} <= maxAppPriority {cr['maxAppPriority']}")
            for h in hosts:
                if h.lower() not in reserved:
                    out.append(f"IngressRoute {name}: host {h} isn't in reservedHosts (core-routes.json)")
    return out


def _hostless_on_websecure(docs):
    ir = next(d for d in docs if d.get("kind") == "IngressRoute" and d["metadata"]["name"] == "kcinternal")
    ir["spec"]["entryPoints"] = ["websecure"]
    ir["spec"]["routes"][0]["priority"] = 5
    return docs


def _hostless_no_entrypoints(docs):
    ir = next(d for d in docs if d.get("kind") == "IngressRoute" and d["metadata"]["name"] == "kcinternal")
    del ir["spec"]["entryPoints"]
    return docs


def _unreserved_host(docs):
    ir = next(d for d in docs if d.get("kind") == "IngressRoute" and d["metadata"]["name"] == "hub")
    ir["spec"]["routes"][0]["match"] = ir["spec"]["routes"][0]["match"].replace("hub.", "hubx.")
    return docs


def _core_low_priority(docs):
    ir = next(d for d in docs if d.get("kind") == "IngressRoute" and d["metadata"]["name"] == "core-vpn-required")
    ir["spec"]["routes"][0]["priority"] = 1
    return docs


def _core_no_priority(docs):
    ir = next(d for d in docs if d.get("kind") == "IngressRoute" and d["metadata"]["name"] == "hub")
    del ir["spec"]["routes"][0]["priority"]
    return docs


MUTATIONS = [
    ("a core route on websecure at priority 1", _core_low_priority),
    ("a core route on websecure without an explicit priority", _core_no_priority),
    ("a Host-less rule on websecure below the cap", _hostless_on_websecure),
    ("a Host-less rule on every entrypoint", _hostless_no_entrypoints),
    ("a core host outside reservedHosts", _unreserved_host),
]


def empty_tls_problems(docs):
    """An IngressRoute's tls is absent or a non-empty object: Helm 4's
    server-side apply sends a tls an upgrade empties (tls: {} after
    options / certResolver) as tls: null, which the CRD refuses, so the
    upgrade fails."""
    out = []
    for ir in K.by_kind(docs, "IngressRoute"):
        if "tls" in ir["spec"] and not (isinstance(ir["spec"]["tls"], dict) and ir["spec"]["tls"]):
            out.append(f"IngressRoute {ir['metadata']['name']}: tls is {ir['spec']['tls']!r} (absent or non-empty: Helm 4 upgrades send an emptied tls as null)")
    return out


def _tls_emptied(docs):
    next(d for d in docs if d.get("kind") == "IngressRoute" and d["metadata"]["name"] == "hub")["spec"]["tls"] = {}
    return docs


def _tls_null(docs):
    next(d for d in docs if d.get("kind") == "IngressRoute" and d["metadata"]["name"] == "lldap")["spec"]["tls"] = None
    return docs


def storage_docs():
    out = []
    for p in sorted((K.ROOT / "kube" / "storage").glob("*.yaml")):
        out += [d for d in yaml.safe_load_all(p.read_text()) if d]
    return out


def reads_secrets(rule):
    return (set(rule.get("apiGroups", [])) & {"", "*"}) and (set(rule.get("resources", [])) & {"secrets", "*"}) \
        and (set(rule.get("verbs", [])) & SECRET_READ_VERBS)


def secret_access(docs):
    """{"ns/sa": {namespace or "*"}} — where each ServiceAccount may read Secrets."""
    roles = {(d["kind"], d["metadata"].get("namespace", ""), d["metadata"]["name"]): d
             for d in docs if d.get("kind") in ("Role", "ClusterRole")}
    out = {}
    for b in docs:
        if b.get("kind") not in ("RoleBinding", "ClusterRoleBinding"):
            continue
        ref = b["roleRef"]
        bns = b["metadata"].get("namespace", "")
        role = roles.get((ref["kind"], bns if ref["kind"] == "Role" else "", ref["name"]))
        if role is None:
            F.add(f"{b['kind']} {bns}/{b['metadata']['name']}: its {ref['kind']} {ref['name']} isn't rendered")
            continue
        rules = [r for r in role.get("rules", []) if reads_secrets(r)]
        if not rules:
            continue
        where = bns if b["kind"] == "RoleBinding" else "*"
        for s in b.get("subjects", []):
            key = f"{s.get('namespace', bns)}/{s['name']}" if s["kind"] == "ServiceAccount" else f"{s['kind']}:{s['name']}"
            names = SECRET_BY_NAME.get((where, key))
            if names is not None and all(r.get("resourceNames") and set(r["resourceNames"]) <= names for r in rules):
                continue
            out.setdefault(key, set()).add(where)
    return out


WRITE_VERBS = {"create", "update", "patch", "delete", "deletecollection", "*"}
# Task 31 fix round 2 (security review): who may write a Traefik
# configuration source — the ConfigMaps / Secrets of the ingress namespace
# (the HA Traefik's file provider, its certificate files) or any traefik.io
# object (its CRD provider) — or (round 3) reach one indirectly:
# impersonate, RBAC bind / escalate / writes, ServiceAccount tokens, pod
# creates in the core or ingress namespace. (subject, where, what) → the resourceNames it
# may be limited to (None = any) and why. Everything else bound in the
# chart, the storage manifests or the HA installs is a finding.
TRAEFIK_CONFIG_WRITERS = {
    (f"{K.NS}/frontdoor", "portcullis-ingress", "secrets"): (
        {"traefik-default-cert"}, "the front door's served pair only; admission portcullis-ingress-default-cert holds it to a kubernetes.io/tls "
        "update of exactly tls.crt / tls.key, projected as .crt / .key files the file provider never reads as configuration"),
    (f"{K.NS}/portcullis-hub", K.EDGE_NS, "traefik.io"): (
        None, "the apps' IngressRoutes / Middlewares in the edge namespace, judged by portcullis-edge-routes"),
    # Round 3 (indirect routes): nodeadm acts only as the admission probe's
    # node identity, whose one right is nodes create, dry runs only (its
    # removed-nodes confirmation, Task 30).
    ("portcullis-nodeadm/nodeadm", "*", "impersonate"): (
        {"system:node:portcullis-admission-probe"}, "the removed-nodes params' confirmation as the probe's node identity (nodes create, dry runs)"),
}


def traefik_config_writers(docs):
    """{(subject, where, what): resourceNames or None} — every write grant on
    a Traefik configuration source (what: configmaps / secrets in the ingress
    namespace, or traefik.io anywhere; where: the namespace or "*")."""
    roles = {(d["kind"], d["metadata"].get("namespace", ""), d["metadata"]["name"]): d
             for d in docs if d.get("kind") in ("Role", "ClusterRole")}
    out = {}
    for b in docs:
        if b.get("kind") not in ("RoleBinding", "ClusterRoleBinding"):
            continue
        ref = b["roleRef"]
        bns = b["metadata"].get("namespace", "")
        role = roles.get((ref["kind"], bns if ref["kind"] == "Role" else "", ref["name"]))
        if role is None:
            continue
        where = bns if b["kind"] == "RoleBinding" else "*"
        for r in role.get("rules", []):
            groups, res = set(r.get("apiGroups", [])), set(r.get("resources", []))
            hits = []
            if set(r.get("verbs", [])) & WRITE_VERBS:
                if groups & {"", "*"} and where in ("*", "portcullis-ingress"):
                    hits += [x for x in ("configmaps", "secrets") if x in res or "*" in res]
                if groups & {"traefik.io", "traefik.containo.us", "*"}:
                    hits.append("traefik.io")
            # Round 3: the indirect routes to one — act as another identity,
            # grant oneself rights, mint a ServiceAccount's token, or run a pod
            # (with any ServiceAccount, any mount) — cluster-wide or in the
            # namespaces whose identities and objects reach Traefik's sources
            # (core, ingress, edge). Inside another namespace (an operator's
            # own) they reach only that namespace's identities, whose direct
            # grants are judged above.
            verbs = set(r.get("verbs", []))
            if where not in ("*", K.NS, "portcullis-ingress", K.EDGE_NS):
                verbs = set()
            if verbs & {"impersonate", "*"} and (res & {"users", "groups", "serviceaccounts", "uids", "userextras/scopes", "*"}
                                                    or any(x.startswith("userextras") for x in res)):
                hits.append("impersonate")
            if groups & {"rbac.authorization.k8s.io", "*"}:
                if verbs & {"bind", "escalate", "*"} and res & {"roles", "clusterroles", "*"}:
                    hits.append("rbac-bind-escalate")
                if verbs & WRITE_VERBS and res & {"roles", "rolebindings", "clusterroles", "clusterrolebindings", "*"}:
                    hits.append("rbac-write")
            if groups & {"", "*"} and verbs & {"create", "*"} and res & {"serviceaccounts/token", "*"}:
                hits.append("serviceaccounts/token")
            if groups & {"", "*"} and verbs & {"create", "*"} and res & {"pods", "*"} and where in ("*", K.NS, "portcullis-ingress"):
                hits.append("pods")
            for what in dict.fromkeys(hits):
                for sub in b.get("subjects", []):
                    key = f"{sub.get('namespace', bns)}/{sub['name']}" if sub["kind"] == "ServiceAccount" else f"{sub['kind']}:{sub['name']}"
                    names = set(r["resourceNames"]) if r.get("resourceNames") else None
                    k = (key, where, what)
                    if k in out and (out[k] is None or names is None):
                        out[k] = None
                    else:
                        out[k] = (out.get(k) or set()) | names if names is not None else None
    return out


def check_traefik_config_writers(docs):
    # Mutation test: a Role granting a ConfigMap update in the ingress
    # namespace, and a ClusterRole granting traefik.io writes, are found.
    probe = [{"kind": "Role", "metadata": {"name": "x", "namespace": "portcullis-ingress"},
              "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["update"]}]},
             {"kind": "RoleBinding", "metadata": {"name": "x", "namespace": "portcullis-ingress"}, "roleRef": {"kind": "Role", "name": "x"},
              "subjects": [{"kind": "ServiceAccount", "name": "evil", "namespace": "y"}]},
             {"kind": "ClusterRole", "metadata": {"name": "z"}, "rules": [{"apiGroups": ["traefik.io"], "resources": ["middlewares"], "verbs": ["patch"]}]},
             {"kind": "ClusterRoleBinding", "metadata": {"name": "z"}, "roleRef": {"kind": "ClusterRole", "name": "z"},
              "subjects": [{"kind": "ServiceAccount", "name": "evil", "namespace": "y"}]}]
    if set(traefik_config_writers(probe)) != {("y/evil", "portcullis-ingress", "configmaps"), ("y/evil", "*", "traefik.io")}:
        F.add("traefik_config_writers misses a grant (mutation test)")
    # Round 3: each indirect route is found (and a pod create in another
    # namespace isn't).
    def grant(kind, ns, rules):
        role = {"kind": kind, "metadata": {"name": "m", **({"namespace": ns} if ns else {})}, "rules": rules}
        b = {"kind": kind + "Binding", "metadata": {"name": "m", **({"namespace": ns} if ns else {})}, "roleRef": {"kind": kind, "name": "m"},
             "subjects": [{"kind": "ServiceAccount", "name": "evil", "namespace": "y"}]}
        return set(traefik_config_writers([role, b]))
    for rules, ns, kind, want in [
            ([{"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["impersonate"]}], None, "ClusterRole", ("y/evil", "*", "impersonate")),
            ([{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["bind"]}], None, "ClusterRole", ("y/evil", "*", "rbac-bind-escalate")),
            ([{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["rolebindings"], "verbs": ["create"]}], K.NS, "Role", ("y/evil", K.NS, "rbac-write")),
            ([{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}], K.NS, "Role", ("y/evil", K.NS, "serviceaccounts/token")),
            ([{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}], "portcullis-ingress", "Role", ("y/evil", "portcullis-ingress", "pods"))]:
        if want not in grant(kind, ns, rules):
            F.add(f"traefik_config_writers misses {want[2]} (mutation test)")
    if grant("Role", K.APPS_NS, [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]):
        F.add("traefik_config_writers flags a pod create outside the core / ingress namespaces (mutation test)")
    for k, names in sorted(traefik_config_writers(docs).items(), key=lambda x: x[0]):
        ok = TRAEFIK_CONFIG_WRITERS.get(k)
        if ok is None or (ok[0] is not None and (names is None or not names <= ok[0])):
            F.add(f"ha: {k[0]} may write the Traefik configuration source {k[2]} in {k[1]}"
                  f"{'' if names is None else ' ' + str(sorted(names))} (only the CLI may: see TRAEFIK_CONFIG_WRITERS)")


# Who may delete a volume claim or a volume (Task 33b, ruling B: a gone
# server's local claims are deleted only by a person, `ha repair-replicas`
# with the CLI's own identity): the Hub its instances' claims in the apps
# namespace, the local-path provisioner the volumes it made; none of the
# chart's identities may delete a claim of the core namespace.
VOLUME_DELETE_VERBS = {"delete", "deletecollection", "*"}
VOLUME_DELETERS = {
    f"{K.NS}/portcullis-hub": {(K.APPS_NS, "persistentvolumeclaims")},
    "portcullis-storage/portcullis-local-path": {("*", "persistentvolumes")},
}
# The HA infrastructure's identities (kube/ha/*/rbac.yaml, Task 33b review
# I4): the exact set with claim or volume delete rights, on top of the
# chart's. Each is a reviewed exception:
#   - Longhorn's manager (longhorn-system/longhorn-service-account) is the
#     replicated tier's CSI control plane: it creates and deletes the PVs
#     it provisions and updates claims (expansion, status). Its ClusterRole
#     keeps upstream's "*" on persistentvolumes and persistentvolumeclaims
#     cluster-wide, so it CAN delete any claim, the core namespace's
#     included. Longhorn is trusted storage infrastructure (it already
#     holds every replica's data, so a compromised manager loses them
#     either way); narrowing its verbs to upstream's real needs is a
#     follow-up, never silent: this pin changes with it.
#   - CNPG's operator (cnpg-system/cnpg-cloudnative-pg) may delete claims
#     in its own namespace only (upstream's namespaced Role, verbatim);
#     the core namespace's Postgres claims are not its to delete.
VOLUME_DELETERS_HA_INFRA = {
    "longhorn-system/longhorn-service-account": {("*", "persistentvolumes"), ("*", "persistentvolumeclaims")},
    "cnpg-system/cnpg-cloudnative-pg": {("cnpg-system", "persistentvolumeclaims")},
}


def ha_rbac_docs():
    """Every kube/ha/*/rbac.yaml (the HA infrastructure's own roles)."""
    out = []
    for p in sorted((K.ROOT / "kube" / "ha").glob("*/rbac.yaml")):
        out += [d for d in yaml.safe_load_all(p.read_text()) if d]
    return out


def volume_deleters(docs):
    """{"ns/sa": {(namespace or "*", resource)}} — who may delete claims or volumes."""
    roles = {(d["kind"], d["metadata"].get("namespace", ""), d["metadata"]["name"]): d
             for d in docs if d.get("kind") in ("Role", "ClusterRole")}
    out = {}
    for b in docs:
        if b.get("kind") not in ("RoleBinding", "ClusterRoleBinding"):
            continue
        ref = b["roleRef"]
        bns = b["metadata"].get("namespace", "")
        role = roles.get((ref["kind"], bns if ref["kind"] == "Role" else "", ref["name"]))
        if role is None:
            continue
        where = bns if b["kind"] == "RoleBinding" else "*"
        for r in role.get("rules", []):
            if not (set(r.get("apiGroups", [])) & {"", "*"}) or not (set(r.get("verbs", [])) & VOLUME_DELETE_VERBS):
                continue
            res = set(r.get("resources", []))
            got = {x for x in ("persistentvolumeclaims", "persistentvolumes") if x in res or "*" in res}
            for s in b.get("subjects", []):
                key = f"{s.get('namespace', bns)}/{s['name']}" if s["kind"] == "ServiceAccount" else f"{s['kind']}:{s['name']}"
                for x in got:
                    out.setdefault(key, set()).add((where, x))
    return out


def check_volume_deleters(docs, ha=False, want=None):
    want = VOLUME_DELETERS if want is None else want
    got = volume_deleters(docs)
    for sa in sorted(set(got) | set(want)):
        if got.get(sa, set()) != want.get(sa, set()):
            F.add(f"{'ha: ' if ha else ''}volume delete rights of {sa}: {sorted(got.get(sa, set()))} (want {sorted(want.get(sa, set()))}; "
                  "a gone server's claims are deleted only by ha repair-replicas, the reviewed exceptions aside: VOLUME_DELETERS_HA_INFRA)")


def check_ha_volume_deleters(docs):
    """The chart (HA), the storage provisioner and kube/ha/*/rbac.yaml
    together: exactly VOLUME_DELETERS plus VOLUME_DELETERS_HA_INFRA (review
    I4), with a mutation check that a new grant is seen."""
    want = {**VOLUME_DELETERS, **VOLUME_DELETERS_HA_INFRA}
    infra = ha_rbac_docs()
    if not volume_deleters(infra):
        F.add("ha: kube/ha/*/rbac.yaml grants no volume delete right at all (the review I4 pin reads nothing: check ha_rbac_docs)")
    check_volume_deleters(docs + storage_docs() + infra, ha=True, want=want)
    for name, extra in [
            ("a core-namespace claim delete", [{"kind": "Role", "metadata": {"name": "x", "namespace": K.NS},
                                                "rules": [{"apiGroups": [""], "resources": ["persistentvolumeclaims"], "verbs": ["delete"]}]},
                                               {"kind": "RoleBinding", "metadata": {"name": "x", "namespace": K.NS}, "roleRef": {"kind": "Role", "name": "x"},
                                                "subjects": [{"kind": "ServiceAccount", "name": "evil", "namespace": "cnpg-system"}]}]),
            ("a cluster-wide PV deletecollection", [{"kind": "ClusterRole", "metadata": {"name": "y"},
                                                     "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["deletecollection"]}]},
                                                    {"kind": "ClusterRoleBinding", "metadata": {"name": "y"}, "roleRef": {"kind": "ClusterRole", "name": "y"},
                                                     "subjects": [{"kind": "ServiceAccount", "name": "longhorn-service-account", "namespace": "kube-system"}]}])]:
        got = volume_deleters(docs + storage_docs() + infra + extra)
        if got == volume_deleters(docs + storage_docs() + infra):
            F.add(f"ha: volume_deleters misses {name} (mutation test)")


def check_secret_access(docs, ha=False):
    got = secret_access(docs)
    want = SECRET_READERS_HA if ha else SECRET_READERS
    for sa in sorted(set(got) | set(want)):
        if got.get(sa, set()) != want.get(sa, set()):
            F.add(f"{'ha: ' if ha else ''}Secret access of {sa}: {sorted(got.get(sa, set()))} (want {sorted(want.get(sa, set()))})")
    # portcullis-env lives in the core namespace: Traefik may never read it.
    for sa in (f"{K.NS}/traefik", f"{K.INGRESS_NS}/traefik"):
        if K.NS in got.get(sa, set()) or "*" in got.get(sa, set()):
            F.add("Traefik's ServiceAccount can read portcullis-env (Secrets of the core namespace)")


def check_edge(docs):
    for d in docs:
        ns = d.get("metadata", {}).get("namespace")
        if d.get("kind") == "Secret" and ns == K.EDGE_NS:
            F.add(f"Secret {d['metadata']['name']} in {K.EDGE_NS} (Traefik reads every Secret there)")
        if d.get("kind") in ("IngressRoute", "Middleware", "IngressRouteTCP", "IngressRouteUDP", "TLSOption", "TLSStore",
                             "ServersTransport", "TraefikService", "MiddlewareTCP"):
            if ns != K.EDGE_NS:
                F.add(f"{d['kind']} {d['metadata']['name']} in {ns}: core Traefik objects live in {K.EDGE_NS} (Traefik's only watched namespace)")
            if (d["metadata"].get("labels") or {}).get("portcullis.io/owner") != "core":
                F.add(f"{d['kind']} {d['metadata']['name']}: no portcullis.io/owner=core (the Hub could change it)")
    # Keycloak reads the Hub's signin-keycloak.json / impersonation.json
    # from /hub-data. HA (contract §4): that is its published documents (a
    # projected volume, portcullis.published), never the Hub's PVC
    # (hub-state, no hub-data PVC at all), so main's 0751 PVC root has no
    # counterpart; Keycloak gets no Hub group (10001) and no fsGroup,
    # read-only mount.
    pvcs = {d["metadata"]["name"]: d for d in K.by_kind(docs, "PersistentVolumeClaim")}
    if "hub-data" in pvcs:
        F.add("PVC hub-data: the Hub's data is hub-state; /hub-data is the published documents (projected)")
    kcs = [d for d in K.by_kind(docs, "Deployment") + K.by_kind(docs, "StatefulSet") if d["metadata"]["name"] == "keycloak"]
    if len(kcs) != 1:
        F.add(f"keycloak: {len(kcs)} workloads rendered")
    for dep in kcs:
        ps = dep["spec"]["template"]["spec"]
        sc = ps.get("securityContext") or {}
        if sc.get("fsGroup") is not None or 10001 in (sc.get("supplementalGroups") or []):
            F.add(f"keycloak: fsGroup {sc.get('fsGroup')} / supplementalGroups {sc.get('supplementalGroups')} (it needs no Hub group)")
        mnt = [m for c in ps["containers"] for m in c.get("volumeMounts", []) if m["name"] == "hub-data"]
        if not mnt or not all(m.get("readOnly") for m in mnt):
            F.add("keycloak: hub-data isn't mounted read-only")
        vol = [v for v in ps.get("volumes", []) if v["name"] == "hub-data"]
        if len(vol) != 1 or "projected" not in vol[0]:
            F.add(f"keycloak: /hub-data must be the projected published documents, got {vol}")
    # Sign out's backend logout (contract §5 "Sign out"): kcinternal-logout
    # = kcinternal's entrypoint, middleware and service on exactly the
    # logout path, with its access log off (the query carries the ID token),
    # and the only route anywhere with observability set.
    irs = {d["metadata"]["name"]: d for d in K.by_kind(docs, "IngressRoute")}
    lo, ki = irs.get("kcinternal-logout"), irs.get("kcinternal")
    if not lo or not ki:
        F.add("IngressRoute kcinternal-logout or kcinternal missing")
    else:
        r, k = lo["spec"]["routes"], ki["spec"]["routes"][0]
        if (lo["spec"].get("entryPoints") != ["kcinternal"] or len(r) != 1
                or r[0].get("match") != "Path(`/realms/portcullis/protocol/openid-connect/logout`)"
                or r[0].get("observability") != {"accessLogs": False}
                or r[0].get("middlewares") != k.get("middlewares") or r[0].get("services") != k.get("services")
                or not (isinstance(r[0].get("priority"), int) and r[0]["priority"] > len(k["match"]))):
            F.add(f"IngressRoute kcinternal-logout isn't kcinternal's route on the exact logout path without access logs: {r}")
    for p in empty_tls_problems(docs):
        F.add(p)
    if not empty_tls_problems(_tls_emptied(copy.deepcopy(docs))) or not empty_tls_problems(_tls_null(copy.deepcopy(docs))):
        F.add("empty_tls_problems misses an empty or null tls (mutation test)")
    for name, ir in irs.items():
        for r in ir["spec"]["routes"]:
            if "observability" in r and name != "kcinternal-logout":
                F.add(f"IngressRoute {name}: observability set (only kcinternal-logout turns its access log off)")
    # The apps' bounds (core-routes.json → params reservedHosts /
    # maxAppPriority), with their mutation tests.
    cr = json.loads((K.CHART / "core-routes.json").read_text())
    for p in core_route_problems(docs, cr):
        F.add(p)
    for what, mutate in MUTATIONS:
        if not core_route_problems(mutate(copy.deepcopy(docs)), cr):
            F.add(f"core_route_problems misses {what} (mutation test)")
    # Chart objects the admission policies judge (apps and edge namespaces)
    # carry portcullis.io/owner=core: the CLI's identity is what exempts
    # them, the label says whose they are.
    judged = {"NetworkPolicy", "Service", "Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Secret",
              "IngressRoute", "Middleware", "IngressRouteTCP", "IngressRouteUDP", "TLSOption", "TLSStore", "ServersTransport",
              "TraefikService", "MiddlewareTCP"}
    for d in docs:
        m = d.get("metadata", {})
        if m.get("namespace") in (K.APPS_NS, K.EDGE_NS) and d.get("kind") in judged \
                and (m.get("labels") or {}).get("portcullis.io/owner") != "core":
            F.add(f"{d['kind']} {m.get('namespace')}/{m['name']}: a chart object the policies judge without portcullis.io/owner=core")
    # The params' edgeCoreMiddlewares (no Hub route may name them) = the
    # chart's edge Middlewares + the CLI's hub-proxy-secret / hub-cli-proxy-secret.
    want = sorted(["hub-proxy-secret", "hub-cli-proxy-secret"] + [d["metadata"]["name"] for d in K.by_kind(docs, "Middleware")])
    params = yaml.safe_load((K.ROOT / "kube" / "admission" / "params.yaml").read_text())["data"]
    if sorted(params["edgeCoreMiddlewares"].split()) != want:
        F.add(f"kube/admission/params.yaml edgeCoreMiddlewares {params['edgeCoreMiddlewares']!r} != the core edge Middlewares {want}")
    tr = next(d for d in docs if d.get("kind") in ("Deployment", "DaemonSet") and d["metadata"]["name"] == "traefik")
    env = {e["name"]: e.get("value") for e in tr["spec"]["template"]["spec"]["containers"][0]["env"]}
    if env.get("TRAEFIK_PROVIDERS_KUBERNETESCRD_NAMESPACES") != K.EDGE_NS:
        F.add(f"traefik: kubernetesCRD namespaces {env.get('TRAEFIK_PROVIDERS_KUBERNETESCRD_NAMESPACES')!r} (want {K.EDGE_NS} only)")
    if env.get("TRAEFIK_PROVIDERS_KUBERNETESCRD_DISABLECLUSTERSCOPERESOURCES") != "true":
        F.add("traefik: kubernetesCRD disableClusterScopeResources must be true (its Role is namespaced: a Node list it can't make loads no route)")
    if env.get("TRAEFIK_PROVIDERS_KUBERNETESCRD_ALLOWEXTERNALNAMESERVICES") != "true":
        F.add("traefik: allowExternalNameServices must be true (the apps' backends are the Hub's pinned ExternalName Services in the edge namespace)")
    if env.get("TRAEFIK_PROVIDERS_KUBERNETESCRD_ALLOWCROSSNAMESPACE") != "false":
        F.add("traefik: allowCrossNamespace must be false (every route names edge-local or @file objects)")
    # Core's own objects are never ExternalName but these, each pinned (the
    # Hub's in the edge namespace are admitted by portcullis-edge-routes),
    # and the chart's only Service in the edge namespace is portcullis-node
    # (nodeadm's public paths, contract §20.2; owner=core, which the policy
    # refuses the Hub any change to).
    pinned = {(K.EDGE_NS, "portcullis-node"): "nodeadm.portcullis-nodeadm.svc.cluster.local",
              (K.NS, "keycloak-internal"): f"keycloak-internal.{K.INGRESS_NS}.svc.cluster.local",
              (K.NS, "traefik-metrics"): f"traefik-metrics.{K.INGRESS_NS}.svc.cluster.local"}
    for s in K.by_kind(docs, "Service"):
        key = (s["metadata"].get("namespace"), s["metadata"]["name"])
        if s["spec"].get("type") == "ExternalName" and pinned.get(key) != s["spec"].get("externalName"):
            F.add(f"service {s['metadata']['name']}: ExternalName {s['spec'].get('externalName')} (core's are only {pinned})")
        if key[0] == K.EDGE_NS and (key not in pinned or s["spec"].get("type") != "ExternalName"
                                   or (s["metadata"].get("labels") or {}).get("portcullis.io/owner") != "core"):
            F.add(f"service {s['metadata']['name']}: in {K.EDGE_NS} (only the Hub's ExternalName Services and core's pinned portcullis-node live there)")



# ── HA infrastructure (plan Task 24): Longhorn, external-snapshotter,
# fencing, cert-manager as ha_render renders them (helm template + kubectl
# kustomize; HELM / KUBECTL point at the binaries). ──
HA_API_SOURCES = "10.1.0.4 10.42.0.0 10.42.0.1"
HA_INITIATORS = "10.215.0.1 10.42.0.0 10.42.0.1"
IMAGE_REF = re.compile(r"(?:^|[\s=\"'])((?:[a-z0-9.-]+\.[a-z]{2,}|localhost)(?::\d+)?/[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?(?:@sha256:[0-9a-f]{64})?)(?=$|[\s\"',])")


def ha_render(c):
    """ha.sh's ha_render <c> (the same code the CLI applies)."""
    env = dict(os.environ)
    tools = pathlib.Path(env.get("RUNNER_TEMP", "/tmp")) / "k8s-tools"
    env["PATH"] = os.pathsep.join(p for p in (str(pathlib.Path(env["HELM"]).parent) if env.get("HELM") else "",
                                              str(pathlib.Path(env["KUBECTL"]).parent) if env.get("KUBECTL") else "", str(tools), env["PATH"]) if p)
    out = subprocess.run(["bash", "-c", 'source "$1/scripts/lib/common.sh"; ha_render "$2" "$3" "$4"', "_", str(K.ROOT), c, HA_API_SOURCES, HA_INITIATORS],
                         check=True, capture_output=True, text=True, env=env).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def ha_render_source_policies():
    """ha.sh's ha_longhorn_source_policies (ha_refresh_sources' render)."""
    env = dict(os.environ)
    tools = pathlib.Path(env.get("RUNNER_TEMP", "/tmp")) / "k8s-tools"
    env["PATH"] = os.pathsep.join(p for p in (str(pathlib.Path(env["HELM"]).parent) if env.get("HELM") else "", str(tools), env["PATH"]) if p)
    out = subprocess.run(["bash", "-c", 'source "$1/scripts/lib/common.sh"; ha_longhorn_source_policies "$2" "$3"', "_", str(K.ROOT), HA_API_SOURCES, HA_INITIATORS],
                         check=True, capture_output=True, text=True, env=env).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def strings_of(o):
    if isinstance(o, str):
        yield o
    elif isinstance(o, dict):
        for v in o.values():
            yield from strings_of(v)
    elif isinstance(o, list):
        for v in o:
            yield from strings_of(v)


def ha_image_problems(name, docs):
    """Every container image, and every image-shaped value in a pod's args
    and env (Longhorn hands its engine / CSI images on that way), is a
    qualified name:tag@sha256 ref."""
    out = []
    for d in docs:
        if d.get("kind") not in POD_KINDS:
            continue
        sp = pod_spec_of(d)
        for c in sp.get("containers", []) + sp.get("initContainers", []):
            refs = [c["image"]] + [m.group(1) for v in strings_of({"a": c.get("args", []), "c": c.get("command", []), "e": c.get("env", [])})
                                   for m in IMAGE_REF.finditer(v) if "/" in m.group(1) and ":" in m.group(1).split("/", 1)[1]]
            for r in refs:
                if not re.search(r"@sha256:[0-9a-f]{64}$", r) or not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}/", r):
                    out.append(f"{name}: {d['metadata']['name']}/{c['name']}: {r} (not a qualified name:tag@sha256)")
    return out


def rules_of(docs, kind, names=None):
    return [(d["metadata"]["name"], r) for d in docs if d.get("kind") == kind and (names is None or d["metadata"]["name"] in names) for r in d.get("rules", [])]


def bound_cluster_roles(docs, sa_ns):
    """The ClusterRoles a render binds cluster-wide to a ServiceAccount of sa_ns."""
    return {b["roleRef"]["name"] for b in docs if b.get("kind") == "ClusterRoleBinding"
            and any(x.get("kind") == "ServiceAccount" and x.get("namespace") == sa_ns for x in b.get("subjects", []))}


def wide_rule_problems(name, docs, sa_ns, allow_secret_read=False):
    """The hardening floor of a vendored operator's cluster-wide rights: no
    cluster-admin, no ClusterRole / ClusterRoleBinding / CRD write, no
    Node create / delete, Secrets at most read (and only where allowed), a
    webhook-configuration or Lease write only by resourceNames (create
    aside: RBAC can't name one)."""
    out = []
    bound = bound_cluster_roles(docs, sa_ns)
    if "cluster-admin" in bound:
        out.append(f"{name}: a ServiceAccount of {sa_ns} is bound to cluster-admin")
    for role, r in rules_of(docs, "ClusterRole", bound):
        res, verbs, named = set(r.get("resources", [])), set(r.get("verbs", [])), bool(r.get("resourceNames"))
        core = "" in r.get("apiGroups", [])
        write = verbs & {"*", "create", "update", "patch", "delete", "deletecollection", "escalate", "bind"}
        if "*" in res and r.get("apiGroups") != ["longhorn.io"]:
            out.append(f"{name}: {role}: every resource of {r.get('apiGroups')}")
        if res & {"clusterroles", "clusterrolebindings", "roles", "rolebindings"} and (write - ({"update"} if named else set())):
            out.append(f"{name}: {role}: RBAC write {sorted(write)} on {sorted(res)}")
        if "customresourcedefinitions" in res and write and (not named or write - {"update", "patch"}):
            out.append(f"{name}: {role}: CRDs {sorted(verbs)} (read, and update its own by name)")
        if core and "nodes" in res and verbs & {"*", "create", "delete", "deletecollection"}:
            out.append(f"{name}: {role}: Nodes {sorted(verbs)} (no create / delete)")
        if core and "secrets" in res and (write or not allow_secret_read):
            out.append(f"{name}: {role}: Secrets {sorted(verbs)} cluster-wide")
        if core and res & {"configmaps", "serviceaccounts", "pods/exec", "pods/log"}:
            out.append(f"{name}: {role}: {sorted(res & {'configmaps', 'serviceaccounts', 'pods/exec', 'pods/log'})} cluster-wide")
        if any(x.endswith("webhookconfigurations") for x in res) and (write - {"create"}) and not named:
            out.append(f"{name}: {role}: webhook configurations {sorted(write)} without resourceNames")
    return out


def snr_agent_problems(fe):
    """Security ruling (plan Task 24): SNR's agent ClusterRole has no
    Secret rule at all; its one Secret is the Role's get by name."""
    out = []
    for _, r in rules_of(fe, "ClusterRole", {"portcullis-snr-agent"}):
        res, verbs = set(r["resources"]), set(r["verbs"])
        if "secrets" in res or "*" in res or res & {"pods", "namespaces"} or ("nodes" in res and verbs - {"get", "list", "watch", "update"}) \
                or res & {"daemonsets", "volumeattachments", "pods/exec"} or "*" in verbs:
            out.append(f"fencing: the agent's ClusterRole rule {r} (no Secret at all, its Node's annotations, nothing else written)")
    # Review round 4 I1: SNR's resources read only — no status subresource,
    # no write verb (a node could forge another remediation's phase).
    for kind in ("ClusterRole", "Role"):
        for _, r in rules_of(fe, kind, {"portcullis-snr-agent"}):
            groups, res, verbs = set(r.get("apiGroups", [])), set(r["resources"]), set(r["verbs"])
            if (groups & {"self-node-remediation.medik8s.io", "*"}) and (verbs - {"get", "list", "watch"} or any(x.endswith("/status") or x == "*" for x in res)):
                out.append(f"fencing: the agent's {kind} writes SNR resources or their status: {r} (read only)")
    agent_role = [r for _, r in rules_of(fe, "Role", {"portcullis-snr-agent"})]
    # get / list / watch by name: the patched cache lists with the
    # metadata.name field selector (RBAC checks resourceNames then).
    if agent_role != [{"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["self-node-remediation-certificates"], "verbs": ["get", "list", "watch"]},
                      {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]}]:
        out.append(f"fencing: the agent's Role {agent_role} (only its peers' certificate Secret by name, and its peers' pods)")
    return out


def replicated_class_problems(sc, renders=None):
    """Core Task 36 ruling R36-18 (a): the core replicated tier keeps a copy
    on every server at main (3, the HA minimum: VM run 47215407597 — two
    copies, one on the revoked node and one being rebuilt, left none) with
    hard node anti-affinity (the class sets no soft one; Longhorn's setting
    replica-soft-anti-affinity is false: k8s_hardening's Longhorn values
    check). No single node ever holds a core volume's last copy."""
    out = []
    p = sc.get("parameters", {})
    if (sc["metadata"]["name"], sc["provisioner"], sc["reclaimPolicy"], p.get("numberOfReplicas"), p.get("dataLocality")) \
            != ("portcullis-core-replicated", "driver.longhorn.io", "Retain", "3", "best-effort"):
        out.append(f"storageclass-replicated.yaml: {sc} (Longhorn, 3 replicas: one per server at main, Retain, best-effort)")
    if p.get("replicaSoftAntiAffinity", "false") != "false" or p.get("replicaZoneSoftAntiAffinity", "false") not in ("false", "true"):
        out.append(f"storageclass-replicated.yaml: replicaSoftAntiAffinity {p.get('replicaSoftAntiAffinity')} (the node anti-affinity is hard)")
    return out


def check_ha_infra():
    """Plan Task 24: the pins, the images by digest, every pod portcullis-core
    (ruling I5), the narrowed RBAC (Task 23's I2 lesson: resourceNames where
    possible; the hardening floor in wide_rule_problems, each narrowed role
    a subset of upstream's), Longhorn's settings, the fencing conversion
    reproducible, the StorageClass."""
    import hashlib
    ha_sh = (K.ROOT / "scripts" / "lib" / "ha.sh").read_text()
    pins = re.findall(r"([a-z-]+/upstream/[A-Za-z0-9._-]+) ([0-9a-f]{64})", ha_sh)
    if len(pins) != 9:
        F.add(f"ha.sh _ha_pins / _ha_barman_pins: {len(pins)} pins (want the 9 upstream files)")
    for f, want in pins:
        got = hashlib.sha256((K.ROOT / "kube" / "ha" / f).read_bytes()).hexdigest()
        if got != want:
            F.add(f"kube/ha/{f}: sha256 {got} != the pin {want}")
    renders = {c: ha_render(c) for c in ("longhorn", "snapshotter", "fencing", "certmanager")}
    renders["snapshotter-crds"] = [d for d in yaml.safe_load_all((K.ROOT / "kube/ha/snapshotter/upstream/crds.yaml").read_text()) if d]
    renders["barman"] = barman_render()
    # Task 31 fix round 2 (security review): nobody but the CLI writes a
    # Traefik configuration source, the two reviewed grants aside.
    check_traefik_config_writers(K.render({"ha": {"enabled": True}, "nodeadm": {"enabled": True, "image": "ghcr.io/porelli/portcullis-nodeadm@sha256:" + "4" * 64}})
                                 + storage_docs() + [d for x in renders.values() for d in x]
                                 + [d for d in yaml.safe_load_all((K.ROOT / "kube" / "ha" / "cnpg" / "rbac.yaml").read_text()) if d])
    for c, docs in renders.items():
        for p in ha_image_problems(c, docs):
            F.add(p)
        for d in docs:
            if d.get("kind") in POD_KINDS and pod_spec_of(d).get("priorityClassName") != "portcullis-core":
                F.add(f"{c}: {d['kind']} {d['metadata']['name']}: priorityClassName {pod_spec_of(d).get('priorityClassName')} (ruling I5)")
            if d.get("kind") in ("Namespace", "PriorityClass"):
                F.add(f"{c}: renders {d['kind']} {d['metadata']['name']} (the CLI makes the namespace; one set of classes)")
    # Mutation: the image check bites on a tag-only arg.
    bad = [{"kind": "Deployment", "metadata": {"name": "x"}, "spec": {"template": {"spec": {"containers": [
        {"name": "x", "image": "docker.io/a/b:1@sha256:" + "0" * 64, "args": ["--engine-image=docker.io/longhornio/longhorn-engine:v1.13.0"]}]}}}}]
    if not ha_image_problems("mut", bad):
        F.add("ha_image_problems misses a tag-only image in args (mutation test)")
    lh = renders["longhorn"]
    # Longhorn: the chart's own bound ClusterRole is gone, ours a subset of it.
    if {d["metadata"]["name"] for d in lh if d.get("kind") in ("ClusterRole", "ClusterRoleBinding", "PriorityClass")} \
            - {"portcullis-longhorn", "longhorn-csi-role", "longhorn-csi-bind"}:
        F.add(f"longhorn: cluster objects {sorted(d['metadata']['name'] for d in lh if d.get('kind') in ('ClusterRole', 'ClusterRoleBinding', 'PriorityClass'))} (the chart's longhorn-role / -bind / -support-bundle / -critical must be gone)")
    for p in wide_rule_problems("longhorn", lh, K_LONGHORN_NS):
        F.add(p)
    chart = [d for d in yaml.safe_load_all(subprocess.run([os.environ.get("HELM", "helm"), "template", "longhorn", str(K.ROOT / "kube/ha/longhorn/upstream/longhorn-1.13.0.tgz"),
             "-n", K_LONGHORN_NS, "--no-hooks", "-f", str(K.ROOT / "kube/ha/longhorn/values.yaml")], check=True, capture_output=True, text=True).stdout) if d]
    up = [r for _, r in rules_of(chart, "ClusterRole", {"longhorn-role"})]
    for _, r in rules_of(lh, "ClusterRole", {"portcullis-longhorn"}):
        if not any(set(r["apiGroups"]) <= set(u["apiGroups"]) and set(r["resources"]) <= set(u["resources"])
                   and (set(r["verbs"]) <= set(u["verbs"]) or "*" in u["verbs"]) for u in up):
            F.add(f"longhorn: portcullis-longhorn's rule {r} isn't within the chart's longhorn-role")
    for _, r in rules_of(lh, "ClusterRole", {"portcullis-longhorn"}):
        if "" in r["apiGroups"] and "pods" in r["resources"] and set(r["verbs"]) - {"get", "list", "watch"}:
            F.add(f"longhorn: {r} (pods deleted only in longhorn-system, review M9)")
        if any(x.endswith("webhookconfigurations") for x in r["resources"]) and set(r["verbs"]) & {"create", "*", "update"}:
            F.add(f"longhorn: {r} (no webhook-configuration create: the CLI makes Longhorn's two, fix round 1)")
    crd_names = sorted(d["metadata"]["name"] for d in lh if d.get("kind") == "CustomResourceDefinition")
    crd_w = [r for _, r in rules_of(lh, "ClusterRole", {"portcullis-longhorn"}) if "customresourcedefinitions" in r["resources"] and set(r["verbs"]) - {"get", "list", "watch"}]
    if len(crd_w) != 1 or sorted(crd_w[0].get("resourceNames", [])) != crd_names or crd_w[0]["verbs"] != ["update"]:
        F.add(f"longhorn: CRD writes must be update on its own {len(crd_names)} by name only")
    settings = yaml.safe_load(next(d for d in lh if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "longhorn-default-setting")["data"]["default-setting.yaml"])
    want = {"create-default-disk-labeled-nodes": True, "node-down-pod-deletion-policy": "do-nothing", "replica-soft-anti-affinity": False,
            "auto-delete-pod-when-volume-detached-unexpectedly": False,
            "system-managed-components-node-selector": "portcullis.io/site:main", "priority-class": "portcullis-core", "upgrade-checker": False,
            "allow-collecting-longhorn-usage-metrics": False, "default-data-locality": "best-effort",
            # R36-18: a volume made outside the class keeps one copy per server too.
            "default-replica-count": '{"v1":"3"}', "auto-salvage": True}
    for k, v in want.items():
        if settings.get(k) != v:
            F.add(f"longhorn setting {k}: {settings.get(k)!r} (want {v!r})")
    for d in lh:
        if d.get("kind") in ("DaemonSet", "Deployment") and pod_spec_of(d).get("nodeSelector") != {"portcullis.io/site": K.PRIMARY_SITE}:
            F.add(f"longhorn: {d['metadata']['name']} runs off the primary site ({pod_spec_of(d).get('nodeSelector')}; T24/H6)")
    pols = {d["metadata"]["name"]: d for d in lh if d.get("kind") == "NetworkPolicy"}
    im = pols.get("instance-manager", {}).get("spec", {}).get("ingress", [])
    if not im or any(not r.get("from") for r in im):
        F.add("longhorn: instance-manager's ingress (iSCSI 3260) open to every source: the initiators' sources are missing")
    if any(not r.get("from") for r in pols.get("longhorn-webhook", {}).get("spec", {}).get("ingress", [{}])):
        F.add("longhorn: the webhook's ingress open to every source")
    # HA follow-ups 4, item 3: ha_refresh_sources applies only the policies
    # that carry the sources, rendered alone; they must be exactly the full
    # render's (no policy of the sources missed, none changed or added).
    src_pols = {n: d for n, d in pols.items() if any(ip in json.dumps(d) for ip in ("10.1.0.4/32", "10.215.0.1/32"))}
    alone = {d["metadata"]["name"]: d for d in ha_render_source_policies() if d.get("kind") == "NetworkPolicy"}
    if not src_pols or alone != src_pols:
        F.add(f"longhorn: ha_longhorn_source_policies renders {sorted(alone)}, the full render's policies with the sources are {sorted(src_pols)} (or they differ)")
    # Snapshotter: its Lease only by name; the Deployment portcullis-core.
    sn = renders["snapshotter"]
    for role, r in rules_of(sn, "Role"):
        if "leases" in r["resources"] and set(r["verbs"]) - {"create"} and not r.get("resourceNames"):
            F.add(f"snapshotter: {role}: every Lease in kube-system ({r['verbs']})")
    for p in wide_rule_problems("snapshotter", sn, "kube-system"):
        F.add(p)
    # Fencing: the conversion reproduces, the CSVs' wide roles replaced by
    # narrower ones (subsets), Secrets read only (SNR's cluster-wide cache).
    fdir = K.ROOT / "kube/ha/fencing"
    for b, out in (("snr-v0.13.0-bundle.tar.gz", "snr-v0.13.0.yaml"),):
        got = subprocess.run([sys.executable, str(fdir / "from-bundle.py"), str(fdir / "upstream" / b), K_FENCING_NS], check=True, capture_output=True, text=True).stdout
        if got != (fdir / "upstream" / out).read_text():
            F.add(f"kube/ha/fencing/upstream/{out} isn't from-bundle.py's conversion of {b}")
    fe = renders["fencing"]
    for p in wide_rule_problems("fencing", fe, K_FENCING_NS, allow_secret_read=True):
        F.add(p)
    csv = [d for d in yaml.safe_load_all((fdir / "upstream" / "snr-v0.13.0.yaml").read_text()) if d]
    for mine, theirs in (("portcullis-snr", "self-node-remediation-controller-manager"),):
        up = [r for _, r in rules_of(csv, "ClusterRole", {theirs})]
        for _, r in rules_of(fe, "ClusterRole", {mine}):
            if not any(set(r["apiGroups"]) <= set(u["apiGroups"]) and set(r["resources"]) <= set(u["resources"])
                       and (set(r["verbs"]) <= set(u["verbs"]) or "*" in u["verbs"]) for u in up):
                F.add(f"fencing: {mine}'s rule {r} isn't within the CSV's {theirs}")
    # Review round 5 M1: only nodeadm creates or deletes SelfNodeRemediations
    # (its Role in the chart, not in this render). Task 24 re-review 4 nit 2:
    # every rendered fencing ClusterRole / Role is judged, not only the
    # manager's.
    def snr_cr_writes(docs):
        return [(kind, name, r) for kind in ("ClusterRole", "Role") for name, r in rules_of(docs, kind)
                if set(r.get("apiGroups", [])) & {"self-node-remediation.medik8s.io", "*"}
                and set(r["resources"]) & {"selfnoderemediations", "*"} and set(r["verbs"]) & {"create", "delete", "deletecollection", "*"}]
    for kind, name, r in snr_cr_writes(fe):
        F.add(f"fencing: {kind} {name} may create / delete SelfNodeRemediations: {r} (nodeadm alone does)")
    for kind, name, extra in (("ClusterRole", "portcullis-snr", {"apiGroups": ["self-node-remediation.medik8s.io"], "resources": ["selfnoderemediations"], "verbs": ["create"]}),
                              ("ClusterRole", "portcullis-snr-agent", {"apiGroups": ["*"], "resources": ["selfnoderemediations"], "verbs": ["delete"]}),
                              ("Role", "portcullis-snr-agent", {"apiGroups": ["self-node-remediation.medik8s.io"], "resources": ["*"], "verbs": ["deletecollection"]})):
        mut_fe = copy.deepcopy(fe)
        next(d for d in mut_fe if d.get("kind") == kind and d["metadata"]["name"] == name)["rules"].append(extra)
        if not snr_cr_writes(mut_fe):
            F.add(f"snr_cr_writes misses {extra} on {kind} {name} (mutation test)")
    # Nit 1: the manager's verbs on the object are v0.13.0's exactly
    # (Update for its finalizer; status through the subresource).
    mgr_snr = [set(r["verbs"]) for _, r in rules_of(fe, "ClusterRole", {"portcullis-snr"}) if r["resources"] == ["selfnoderemediations"]]
    if mgr_snr != [{"get", "list", "update", "watch"}]:
        F.add(f"fencing: portcullis-snr's SelfNodeRemediation verbs {mgr_snr} (want get, list, update, watch: v0.13.0 only Updates its finalizer)")
    # The CSV's wide role and its aggregated ext-remediation role (create /
    # delete on SNR CRs, aggregated to NHC) stay deleted (kustomization.yaml).
    # (The CSV's namespaced Role of the manager stays: its leader Lease etc.)
    gone = {"ClusterRole": {"self-node-remediation-controller-manager", "self-node-remediation-ext-remediation"},
            "Role": {"self-node-remediation-ext-remediation"}}
    for kind in ("ClusterRole", "Role", "ClusterRoleBinding", "RoleBinding"):
        for d in fe:
            names = gone["Role" if kind in ("Role", "RoleBinding") else "ClusterRole"]
            if d.get("kind") == kind and (d["metadata"]["name"] in names
                                          or (kind.endswith("Binding") and d["roleRef"]["name"] in gone[d["roleRef"]["kind"]])):
                F.add(f"fencing: the CSV's {kind} {d['metadata']['name']} is still rendered")
    # Fix round 1: no Node Healthcheck at all; no Secret in any fencing
    # ClusterRole (our SNR caches one Secret by name in its namespace); the
    # manager's DaemonSet writes by name; our image, the same ref in the
    # Deployment, its agents' env and the pod policy, = ha.sh HA_SNR_IMAGE.
    if any("node-healthcheck" in d["metadata"].get("name", "") or d.get("kind") == "NodeHealthCheck"
           or "remediation.medik8s.io" == d.get("spec", {}).get("group") for d in fe):
        F.add("fencing: a Node Healthcheck object is still rendered (nodeadm replaces it)")
    for role, r in rules_of(fe, "ClusterRole"):
        if "secrets" in r.get("resources", []) or "*" in r.get("resources", []):
            F.add(f"fencing: ClusterRole {role} has a Secret rule {r} (none cluster-wide, fix round 1)")
    for role, r in rules_of(fe, "Role"):
        if r.get("resources") == ["secrets"] and set(r["verbs"]) - {"create"} and r.get("resourceNames") != ["self-node-remediation-certificates"]:
            F.add(f"fencing: Role {role}'s Secret rule {r} (only the peers' certificate by name; create can't be named)")
        if "daemonsets" in r.get("resources", []) and set(r["verbs"]) - {"create"} and r.get("resourceNames") != ["self-node-remediation-ds"]:
            F.add(f"fencing: Role {role}'s DaemonSet rule {r} (writes by name)")
    snr_img = re.search(r'^HA_SNR_IMAGE="([^"]+)"$', ha_sh, re.M)
    snr_img = snr_img.group(1) if snr_img else None
    for d in fe:
        if d.get("kind") == "Deployment":
            c = pod_spec_of(d)["containers"][0]
            env = {e["name"]: e.get("value") for e in c.get("env", [])}
            if c["image"] != snr_img or env.get("SELF_NODE_REMEDIATION_IMAGE") != snr_img:
                F.add(f"fencing: SNR's manager runs {c['image']} / its agents {env.get('SELF_NODE_REMEDIATION_IMAGE')} (want {snr_img}, ha.sh HA_SNR_IMAGE)")
    pols = [d for d in fe if d.get("kind") == "ValidatingAdmissionPolicy"]
    binds = [d for d in fe if d.get("kind") == "ValidatingAdmissionPolicyBinding"]
    if len(pols) != 1 or pols[0]["metadata"]["name"] != "portcullis-fencing-pods" or f"'{snr_img}'" not in json.dumps(pols[0]) \
            or len(binds) != 1 or binds[0]["spec"]["policyName"] != "portcullis-fencing-pods" or binds[0]["spec"]["validationActions"] != ["Deny"] \
            or binds[0]["spec"]["matchResources"]["namespaceSelector"]["matchLabels"] != {"kubernetes.io/metadata.name": K_FENCING_NS}:
        F.add("fencing: the pod policy portcullis-fencing-pods (our SNR image, Deny, bound to portcullis-fencing) is missing or off")
    snr_src = (fdir / "snr-patch" / "Dockerfile").read_text()
    psha = hashlib.sha256((fdir / "snr-patch" / "0001-secret-cache-own-namespace.patch").read_bytes()).hexdigest()
    if snr_src.count(f"ARG PATCH_SHA256={psha}") != 2 or "ARG SNR_COMMIT=79fb792830c6db78b0dab45c45f5b79591118c76" not in snr_src:
        F.add("snr-patch/Dockerfile: the patch's sha256 / the upstream commit aren't the pinned ones")
    if any(d.get("kind") in ("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration") for d in fe):
        F.add("fencing: a webhook configuration (none is registered)")
    # Security ruling: SNR's agents (every node) have their own
    # ServiceAccount: the template differs from upstream's in exactly the
    # ServiceAccount, the class and the pull policy; the agent's identity
    # never writes a Secret, never creates or deletes a Node; the managers
    # run only on the primary site's non-small nodes.
    up_t = (fdir / "upstream/self-node-remediation-deamonset.yaml.tmpl").read_text().splitlines()
    my_t = [re.sub(r"  # reviewed exception: .*$", "", l) for l in (fdir / "agent-daemonset.yaml.tmpl").read_text().splitlines() if not l.startswith("#")]
    diff = [(a, b) for a, b in zip(up_t, my_t) if a != b]
    if len(up_t) != len(my_t) or diff != [("      serviceAccountName: self-node-remediation-controller-manager", "      serviceAccountName: self-node-remediation-agent"),
                                          ("      priorityClassName: system-node-critical", "      priorityClassName: portcullis-core"),
                                          ("        imagePullPolicy: Always", "        imagePullPolicy: IfNotPresent")]:
        F.add(f"fencing: agent-daemonset.yaml.tmpl differs from SNR's template beyond the ServiceAccount / class / pull policy: {diff}")
    agent_roles = {b["roleRef"]["name"] for b in fe if b.get("kind") in ("ClusterRoleBinding", "RoleBinding")
                   and any(x.get("name") == "self-node-remediation-agent" for x in b.get("subjects", []))}
    if agent_roles != {"portcullis-snr-agent"}:
        F.add(f"fencing: the agent's ServiceAccount is bound to {sorted(agent_roles)} (only portcullis-snr-agent)")
    for p in snr_agent_problems(fe):
        F.add(p)
    mut_fe = copy.deepcopy(fe)
    next(d for d in mut_fe if d.get("kind") == "ClusterRole" and d["metadata"]["name"] == "portcullis-snr-agent")["rules"].append(
        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list", "watch"]})
    if not snr_agent_problems(mut_fe):
        F.add("snr_agent_problems misses a cluster-wide Secret rule on portcullis-snr-agent (mutation test)")
    for extra in ({"apiGroups": ["self-node-remediation.medik8s.io"], "resources": ["selfnoderemediations/status"], "verbs": ["get", "patch", "update"]},
                  {"apiGroups": ["self-node-remediation.medik8s.io"], "resources": ["selfnoderemediations"], "verbs": ["patch"]}):
        mut_fe = copy.deepcopy(fe)
        next(d for d in mut_fe if d.get("kind") == "ClusterRole" and d["metadata"]["name"] == "portcullis-snr-agent")["rules"].append(extra)
        if not any("writes SNR resources" in p for p in snr_agent_problems(mut_fe)):
            F.add(f"snr_agent_problems misses {extra} on portcullis-snr-agent (mutation test)")
    mgr_sa = {b["roleRef"]["name"] for b in fe if b.get("kind") == "ClusterRoleBinding"
              and any(x.get("name") == "self-node-remediation-controller-manager" for x in b.get("subjects", []))}
    if "portcullis-snr-agent" in mgr_sa or any(d.get("kind") == "DaemonSet" for d in fe):
        F.add("fencing: the manager holds the agent's role, or a DaemonSet is rendered (the manager makes it from the template)")
    for d in fe:
        if d.get("kind") == "Deployment":
            terms = (((pod_spec_of(d).get("affinity") or {}).get("nodeAffinity") or {}).get("requiredDuringSchedulingIgnoredDuringExecution") or {}).get("nodeSelectorTerms", [])
            exprs = [e for t in terms for e in t.get("matchExpressions", [])]
            if len(terms) != 1 or {"key": "portcullis.io/site", "operator": "In", "values": [K.PRIMARY_SITE]} not in exprs \
                    or {"key": "portcullis.io/class", "operator": "NotIn", "values": ["small"]} not in exprs:
                F.add(f"fencing: {d['metadata']['name']} isn't pinned to {K.PRIMARY_SITE}'s non-small nodes")
            mounts = {m["mountPath"]: m for c in pod_spec_of(d)["containers"] for m in c.get("volumeMounts", [])}
            if d["metadata"]["name"].startswith("self-node-remediation") and mounts.get("/install/self-node-remediation-deamonset.yaml", {}).get("subPath") != "self-node-remediation-deamonset.yaml":
                F.add("fencing: SNR's manager doesn't render our agent template (/install from the ConfigMap snr-install)")
    pol = (K.ROOT / "kube/admission/policies.yaml").read_text()
    if "system:serviceaccount:portcullis-fencing:self-node-remediation-agent" not in pol or "authentication.kubernetes.io/node-name" not in pol:
        F.add("admission: portcullis-node-labels doesn't hold SNR's agent to its own Node")
    cfg = [d for d in yaml.safe_load_all((fdir / "config.yaml").read_text()) if d]
    snrc = next(d for d in cfg if d["kind"] == "SelfNodeRemediationConfig")["spec"]
    if (snrc.get("watchdogFilePath"), snrc.get("safeTimeToAssumeNodeRebootedSeconds")) != ("/dev/watchdog", 150) \
            or not any(t.get("key") == "portcullis.io/small" for t in snrc.get("customDsTolerations", [])):
        F.add(f"fencing config: {snrc} (watchdog /dev/watchdog, safe time 150, small tolerated: S3)")
    # Pinned 1 (ruling R-FU2-SNR): the value every passing VM drill ran with
    # (SNR v0.13.0's CRD default); an SNR default change can't move it. The
    # agent policy pins the same value.
    if snrc.get("minPeersForRemediation") != 1 or type(snrc.get("minPeersForRemediation")) is not int:
        F.add(f"fencing config: minPeersForRemediation is {snrc.get('minPeersForRemediation')!r} (pinned 1, R-FU2-SNR)")
    if "'MIN_PEERS_FOR_REMEDIATION': '1'" not in (fdir / "admission.yaml").read_text():
        F.add("fencing admission: the agent's MIN_PEERS_FOR_REMEDIATION isn't pinned '1' (config.yaml's value)")
    if [d["kind"] for d in cfg] != ["SelfNodeRemediationConfig"]:
        F.add(f"fencing config.yaml: {[d['kind'] for d in cfg]} (only the SelfNodeRemediationConfig: nodeadm creates the remediations)")
    # The pod policies' admission vectors (fix round 1, security review):
    # current with the real shapes (e2e-ha-admission.sh runs them live).
    r = subprocess.run([sys.executable, str(K.ROOT / "tests" / "ha_admission_vectors.py"), "--check"], capture_output=True, text=True)
    if r.returncode != 0:
        F.add(f"tests/ha_admission_vectors.json: {(r.stderr or r.stdout).strip()}")
    else:
        vecs = json.loads((K.ROOT / "tests" / "ha_admission_vectors.json").read_text())
        for pol in ("portcullis-fencing-pods", "portcullis-ha-probe-pods"):
            vs = [v for v in vecs if v["policy"] == pol]
            if sum(v["allowed"] for v in vs) < 1 or sum(not v["allowed"] for v in vs) < 20 or not any(v.get("ephemeral") for v in vs):
                F.add(f"ha_admission_vectors: {pol} needs its admitted base(s) and the refused variants")
        # R36-15: the descheduler's pods (the chart's admitted, every
        # refused variant, a pod that is neither not judged).
        dv = [v for v in vecs if v["policy"] == "portcullis-core-descheduler"]
        if sum(v["allowed"] for v in dv) < 2 or sum(not v["allowed"] for v in dv) < 12:
            F.add("ha_admission_vectors: portcullis-core-descheduler needs the chart's pod admitted and its refused variants")
        dp = next((d for d in yaml.safe_load_all((K.ROOT / "kube" / "admission" / "policies.yaml").read_text())
                   if d and d["metadata"]["name"] == "portcullis-core-descheduler"), None)
        db = next((d for d in yaml.safe_load_all((K.ROOT / "kube" / "admission" / "bindings.yaml").read_text())
                   if d and d["metadata"]["name"] == "portcullis-core-guard-descheduler"), None)
        if not dp or not db or dp["spec"].get("failurePolicy") != "Fail" or db["spec"]["policyName"] != "portcullis-core-descheduler" \
                or db["spec"]["validationActions"] != ["Deny"] or [c["name"] for c in dp["spec"].get("matchConditions", [])] != ["descheduler"] \
                or db["spec"]["matchResources"]["namespaceSelector"]["matchLabels"] != {"kubernetes.io/metadata.name": "portcullis"}:
            F.add("admission: portcullis-core-descheduler (Fail, only its pods by matchConditions) and its Deny binding on the core namespace")
        else:
            # The policy's literal shape = the chart's pod (the commands).
            text = re.sub(r"\s+", " ", " ".join(v.get("expression", "") for v in dp["spec"]["validations"]))
            for frag in ("'--selector=portcullis.io/site=main', '--', '/bin/descheduler', '--policy-config-file=/policy/policy.yaml', '--v=2']",
                         "== ['/usr/local/bin/hub', 'seed-self', '/portcullis-bin']", "params.data.hubImage",
                         "v.configMap.name == 'descheduler-policy'"):
                if frag not in text:
                    F.add(f"admission: portcullis-core-descheduler doesn't pin {frag} (the chart's pod)")
        # Round 3 I1: the storm guard's admission vectors (node identities, SNR's manager).
        nl = [v for v in vecs if v["policy"] == "portcullis-node-labels"]
        if not any(v["allowed"] and v["as"]["user"].startswith("system:node:") for v in nl) \
                or sum(not v["allowed"] for v in nl) < 10 or not any(v["allowed"] and v.get("taints_add") for v in nl):
            F.add("ha_admission_vectors: portcullis-node-labels needs a node's and the manager's refused / admitted vectors")
        # Task 28 fix round 1 (review M2): who may write frontdoor-status.
        fs = [v for v in vecs if v["policy"] == "portcullis-frontdoor-status"]
        if sum(v["allowed"] for v in fs) != 2 or sum(not v["allowed"] for v in fs) < 6 \
                or not any("probe is refused" in v["name"] for v in fs) or not any("let by" in v["name"] and v["allowed"] for v in fs):
            F.add("ha_admission_vectors: portcullis-frontdoor-status needs the front door's own write admitted and the forged ones refused")
    fsp = next((d for d in yaml.safe_load_all((K.ROOT / "kube/admission/policies.yaml").read_text())
                if d and d.get("kind") == "ValidatingAdmissionPolicy" and d["metadata"]["name"] == "portcullis-frontdoor-status"), None)
    fsb = next((d for d in yaml.safe_load_all((K.ROOT / "kube/admission/bindings.yaml").read_text())
                if d and d["metadata"]["name"] == "portcullis-core-guard-frontdoor-status"), None)
    if not fsp or not fsb or fsp["spec"].get("failurePolicy") != "Fail" or fsp["spec"]["matchConditions"] != [{"name": "frontdoor-status", "expression": "request.name == 'frontdoor-status'"}] \
            or [r.get("resourceNames") for r in fsp["spec"]["matchConstraints"]["resourceRules"]] != [["frontdoor-status"]] \
            or "variables.otherProbe" not in fsp["spec"]["validations"][1]["expression"] \
            or fsb["spec"]["policyName"] != "portcullis-frontdoor-status" or fsb["spec"]["validationActions"] != ["Deny"]:
        F.add("admission: portcullis-frontdoor-status (Fail, frontdoor-status only) and its Deny binding on the core namespace")
    # Round 3 I1: portcullis-node-labels guards the storm guard's inputs.
    nlp = next((d for d in yaml.safe_load_all((K.ROOT / "kube/admission/policies.yaml").read_text())
                if d and d.get("kind") == "ValidatingAdmissionPolicy" and d["metadata"]["name"] == "portcullis-node-labels"), None)
    if not nlp:
        F.add("policies.yaml: portcullis-node-labels missing")
    else:
        nv = {v["name"]: v["expression"] for v in nlp["spec"]["variables"]}
        nexpr = "\n".join(v["expression"] for v in nlp["spec"]["validations"])
        if "'remediation.medik8s.io/'" not in nv.get("placed", "") or "'nodeadm.portcullis/'" not in nv.get("annPrefixes", "") \
                or "variables.newUnsched == variables.oldUnsched" not in nexpr \
                or "self-node-remediation-controller-manager'" not in nexpr \
                or "variables.newLabels == variables.oldLabels && variables.newAnn == variables.oldAnn" not in nexpr \
                or "system:serviceaccount:portcullis-fencing:" not in nlp["spec"]["matchConditions"][0]["expression"] \
                or "object.metadata.ownerReferences" not in nv.get("newOwners", "") or "object.metadata.finalizers" not in nv.get("newFinalizers", "") \
                or "variables.newOwners.all(o, o in variables.oldOwners) && variables.oldOwners.all(o, o in variables.newOwners)" not in nexpr \
                or "variables.newFinalizers.all(f, f in variables.oldFinalizers) && variables.oldFinalizers.all(f, f in variables.newFinalizers)" not in nexpr \
                or "managerTaints" in nv \
                or any(("t.key == 'remediation.medik8s.io/self-node-remediation' && t.effect == 'NoSchedule' && (!has(t.value) || t.value == '')" not in nv.get(k, "")
                        or "t.key == 'node.kubernetes.io/out-of-service' && t.effect == 'NoExecute' && has(t.value) && t.value == 'nodeshutdown'" not in nv.get(k, ""))
                       for k in ("newOtherTaints", "oldOtherTaints")) \
                or "variables.newOtherTaints.all(t, t in variables.oldOtherTaints) && variables.oldOtherTaints.all(t, t in variables.newOtherTaints)" not in nexpr:
            F.add("policies.yaml portcullis-node-labels: remediation.medik8s.io/ labels, nodeadm.portcullis/ annotations, cordons, owners / finalizers and the manager's own-taints-only rule")
    # Round 5 C1: the manager's NoSchedule taint key = the agent template's
    # NoSchedule toleration of SNR's own key (upstream-diffed, sha-pinned).
    tol = re.findall(r'- key: "([^"]*medik8s\.io[^"]*)"\n +operator: "Exists"\n +effect: "NoSchedule"',
                     (K.ROOT / "kube/ha/fencing/agent-daemonset.yaml.tmpl").read_text())
    nv_taints = {v["name"]: v["expression"] for v in nlp["spec"]["variables"]}.get("newOtherTaints", "") if nlp else ""
    if tol != ["remediation.medik8s.io/self-node-remediation"] or f"t.key == '{tol[0] if tol else ''}' && t.effect == 'NoSchedule'" not in nv_taints:
        F.add(f"policies.yaml: the manager's NoSchedule taint isn't SNR's own key (the agent template tolerates {tol})")
    # Round 3 M2 + nit: the manager's probes pinned exactly; each pod policy refuses its own generation first.
    fa = (K.ROOT / "kube/ha/fencing/admission.yaml").read_text()
    for probe, path in (("livenessProbe", "/healthz"), ("readinessProbe", "/readyz"), ("startupProbe", "/healthz")):
        b = f"variables.c.{probe}"
        for want in (f"{b}.httpGet.path == '{path}'", f"string({b}.httpGet.port) == '8081'", f"!has({b}.httpGet.host)",
                     f"!has({b}.httpGet.httpHeaders)", f"(!has({b}.httpGet.scheme) || {b}.httpGet.scheme == 'HTTP')",
                     f"!has({b}.exec)", f"!has({b}.tcpSocket)", f"!has({b}.grpc)"):
            if want not in fa:
                F.add(f"fencing admission.yaml: the manager's {probe} isn't pinned ({want})")
    for f, pol in (("kube/ha/fencing/admission.yaml", "portcullis-fencing-pods"), ("kube/ha/probe/admission.yaml", "portcullis-ha-probe-pods")):
        d = next(x for x in yaml.safe_load_all((K.ROOT / f).read_text()) if x and x["kind"] == "ValidatingAdmissionPolicy")
        v0 = d["spec"]["validations"][0]
        if "'@POLICY_GENERATION@'" not in v0["expression"] or v0.get("message") != f"{pol} generation @POLICY_GENERATION@ is in force":
            F.add(f"{f}: the first validation must refuse the in-force check of its own generation")
    probe_pol = [d for d in yaml.safe_load_all((K.ROOT / "kube/ha/probe/admission.yaml").read_text()) if d]
    pb = next((d for d in probe_pol if d["kind"] == "ValidatingAdmissionPolicyBinding"), None)
    if not pb or pb["spec"]["paramRef"] != {"name": "ha-probe-params", "namespace": "portcullis-ha-probe", "parameterNotFoundAction": "Deny"} \
            or pb["spec"]["matchResources"]["namespaceSelector"]["matchLabels"] != {"kubernetes.io/metadata.name": "portcullis-ha-probe"}:
        F.add("probe: portcullis-ha-probe-guard-pods must bind portcullis-ha-probe with its params, missing = deny")
    if "_ha_node_probes \"$KUBE_HA_PROBE_NS\"" not in ha_sh or ha_sh.count("_ha_probe_setup\n") < 2:
        F.add("ha.sh: the host probes must run in portcullis-ha-probe after _ha_probe_setup")
    # cert-manager: only cnpg-system and its own namespace; no ACME.
    cm = renders["certmanager"]
    for p in wide_rule_problems("certmanager", cm, K_CERTMANAGER_NS):
        F.add(p)
    for d in cm:
        if d.get("kind") in ("Role", "RoleBinding") and d["metadata"].get("namespace") not in (K_CERTMANAGER_NS, K.CNPG_NS):
            F.add(f"certmanager: {d['kind']} {d['metadata']['name']} in {d['metadata'].get('namespace')}")
    ctrl = next(d for d in cm if d.get("kind") == "Deployment" and d["metadata"]["name"] == "cert-manager")
    args = pod_spec_of(ctrl)["containers"][0]["args"]
    if f"--namespace={K.CNPG_NS}" not in args or any("acme" in a for a in args):
        F.add(f"certmanager: the controller's args {args} (--namespace={K.CNPG_NS}, no ACME)")
    # On the primary site only (controller ruling: the rebuild found it on
    # the small edge agent): every Deployment's nodeSelector names
    # portcullis.io/site: main, and there are three to check.
    deps = [d for d in cm if d.get("kind") == "Deployment"]
    if len(deps) != 3:
        F.add(f"certmanager: {len(deps)} Deployments (want 3: the site check would pass vacuously)")
    for d in deps:
        sel = pod_spec_of(d).get("nodeSelector") or {}
        if sel.get(K.SITE_KEY) != K.PRIMARY_SITE:
            F.add(f"certmanager: {d['metadata']['name']}'s nodeSelector {sel} (want {K.SITE_KEY}: {K.PRIMARY_SITE}, never an edge node)")
    for p in barman_problems(renders["barman"]):
        F.add(p)
    # The StorageClass.
    sc = yaml.safe_load((K.ROOT / "kube/storage/storageclass-replicated.yaml").read_text())
    for p in replicated_class_problems(sc, renders):
        F.add(p)
    # It bites (R36-18 mutations): 2 replicas, soft anti-affinity.
    bad = copy.deepcopy(sc)
    bad["parameters"]["numberOfReplicas"] = "2"
    if not replicated_class_problems(bad, renders):
        F.add("replicated_class_problems misses numberOfReplicas 2 (mutation test)")
    bad = copy.deepcopy(sc)
    bad["parameters"]["replicaSoftAntiAffinity"] = "true"
    if not replicated_class_problems(bad, renders):
        F.add("replicated_class_problems misses a soft node anti-affinity on the class (mutation test)")
    # The hardening floor bites (mutation): a Secret write, a ClusterRole write, cluster-admin.
    mut = [{"kind": "ClusterRole", "metadata": {"name": "m"}, "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "create"]},
            {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["create"]}]},
           {"kind": "ClusterRoleBinding", "metadata": {"name": "m"}, "roleRef": {"name": "m"}, "subjects": [{"kind": "ServiceAccount", "namespace": "x"}]},
           {"kind": "ClusterRoleBinding", "metadata": {"name": "a"}, "roleRef": {"name": "cluster-admin"}, "subjects": [{"kind": "ServiceAccount", "namespace": "x"}]}]
    if len(wide_rule_problems("mut", mut, "x")) != 3:
        F.add(f"wide_rule_problems misses a mutation: {wide_rule_problems('mut', mut, 'x')}")


K_LONGHORN_NS, K_FENCING_NS, K_CERTMANAGER_NS = "longhorn-system", "portcullis-fencing", "cert-manager"


def check_backup_egress():
    """Security ruling (Task 26): the backup egress reaches exactly the
    destination endpoint's addresses on its port, from exactly the pods that
    talk to it — the chart's portcullis-pg-backup (the CNPG instance pods
    only) and ha.sh's Longhorn policies (longhorn-manager and the instance
    managers, never a namespace-wide {}); a non-/32 endpoint is refused at
    render time."""
    import copy
    base = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    bk = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-backup.yaml").read_text())
    vals = copy.deepcopy(base); vals.update(bk)
    docs = K.render(vals, "templates/postgres-cnpg.yaml")
    pols = [d for d in K.by_kind(docs, "NetworkPolicy") if d["metadata"]["name"] == "portcullis-pg-backup"]
    if len(pols) != 1:
        F.add(f"backup egress: {len(pols)} portcullis-pg-backup policies (want 1 with backup.cnpg.enabled)")
    else:
        sp = pols[0]["spec"]
        if sp["podSelector"] != {"matchLabels": {"cnpg.io/cluster": "portcullis-pg", "cnpg.io/podRole": "instance"}}:
            F.add(f"backup egress: portcullis-pg-backup selects {sp['podSelector']} (the instance pods only)")
        to = [t for e in sp.get("egress", []) for t in e.get("to", [])]
        if to != [{"ipBlock": {"cidr": c}} for c in bk["backup"]["cnpg"]["endpointCIDRs"]] or sp.get("ingress"):
            F.add(f"backup egress: portcullis-pg-backup reaches {to} (exactly the endpoint's /32s)")
        if [p for e in sp["egress"] for p in e.get("ports", [])] != [{"protocol": "TCP", "port": bk["backup"]["cnpg"]["port"]}]:
            F.add("backup egress: portcullis-pg-backup's port isn't the destination's")
    # Review I1: the archive's serverName is this install's (the CLI derives
    # it from PORTCULLIS_KUBE_INSTALL_ID); none / another shape is refused.
    cl = K.by_kind(docs, "Cluster")[0]
    plug = [p for p in cl["spec"].get("plugins", []) if p["name"] == "barman-cloud.cloudnative-pg.io"]
    if len(plug) != 1 or plug[0]["parameters"].get("serverName") != bk["backup"]["cnpg"]["serverName"] \
            or not re.match(r"^portcullis-pg-[0-9a-f]{8}$", plug[0]["parameters"].get("serverName", "")):
        F.add(f"backup: the plugin's serverName {plug} (portcullis-pg-<install id>)")
    # Database upgrades (plan 4 part B): after a major upgrade the archive
    # is portcullis-pg-<8 hex>-pg<major> (a new archive per major).
    up = copy.deepcopy(vals); up["backup"]["cnpg"]["serverName"] += "-pg19"
    cl19 = K.by_kind(K.render(up, "templates/postgres-cnpg.yaml"), "Cluster")[0]
    if [p["parameters"]["serverName"] for p in cl19["spec"]["plugins"]] != [up["backup"]["cnpg"]["serverName"]]:
        F.add("backup: a per-major serverName (-pg19) doesn't render as given")
    for sn in ("", "portcullis-pg", "other", vals["backup"]["cnpg"]["serverName"] + "-pg1", vals["backup"]["cnpg"]["serverName"] + "-19",
               vals["backup"]["cnpg"]["serverName"] + "-pg19-pg20"):
        bad = copy.deepcopy(vals); bad["backup"]["cnpg"]["serverName"] = sn
        try:
            K.render(bad, "templates/postgres-cnpg.yaml"); F.add(f"backup: serverName {sn!r} renders (want refused)")
        except subprocess.CalledProcessError:
            pass
    # Review I3: rotating addresses → any public address on 443, the private
    # and cluster ranges excepted; another port refused.
    pub = copy.deepcopy(vals)
    priv = re.search(r'^BACKUP_DEST_PRIVATE_CIDRS="([^"]*)"', (K.ROOT / "scripts/lib/ha.sh").read_text(), re.M).group(1).split()
    exc = priv + ["10.42.0.0/24", "10.43.0.0/16", "10.215.0.0/24", "198.51.100.1/32"]
    pub["backup"]["cnpg"].update({"publicEgress": True, "endpointCIDRs": [], "publicExcept": exc})
    pp = [d for d in K.by_kind(K.render(pub, "templates/postgres-cnpg.yaml"), "NetworkPolicy") if d["metadata"]["name"] == "portcullis-pg-backup"]
    if not pp or pp[0]["spec"]["egress"] != [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": exc}}], "ports": [{"protocol": "TCP", "port": 443}]}] \
            or pp[0]["spec"]["podSelector"] != {"matchLabels": {"cnpg.io/cluster": "portcullis-pg", "cnpg.io/podRole": "instance"}}:
        F.add(f"backup egress (public): {pp and pp[0]['spec']}")
    for mut in ({"port": 8443}, {"publicExcept": exc[1:]}, {"publicExcept": [c for c in exc if c != "198.18.0.0/15"]}):
        bad = copy.deepcopy(pub); bad["backup"]["cnpg"].update(mut)
        try:
            K.render(bad, "templates/postgres-cnpg.yaml"); F.add(f"backup egress (public): {mut} renders (want refused)")
        except subprocess.CalledProcessError:
            pass
    bad = copy.deepcopy(vals); bad["backup"]["cnpg"]["endpointCIDRs"] = ["0.0.0.0/0"]
    try:
        K.render(bad, "templates/postgres-cnpg.yaml")
        F.add("backup egress: an endpointCIDRs of 0.0.0.0/0 renders (want refused)")
    except subprocess.CalledProcessError:
        pass
    if [d for d in K.by_kind(K.render(base, "templates/postgres-cnpg.yaml"), "NetworkPolicy") if d["metadata"]["name"] == "portcullis-pg-backup"]:
        F.add("backup egress: portcullis-pg-backup without a destination")
    ha_sh = (K.ROOT / "scripts" / "lib" / "ha.sh").read_text()
    if "_ha_backup_egress \"$KUBE_LONGHORN_NS\" backup-destination '{}'" in ha_sh or re.search(r"_ha_backup_egress [^\n]*'\{\}'", ha_sh):
        F.add("ha.sh: a namespace-wide ({}) backup egress policy")
    m = re.search(r"HA_LONGHORN_BACKUP_PODS='([^']*)'", ha_sh)
    want = {"backup-destination-manager": {"matchLabels": {"app": "longhorn-manager"}},
            "backup-destination-instance-manager": {"matchLabels": {"longhorn.io/component": "instance-manager"}}}
    got = {ln.split(" ", 1)[0]: json.loads(ln.split(" ", 1)[1]) for ln in (m.group(1).splitlines() if m else []) if ln.strip()}
    if got != want:
        F.add(f"ha.sh HA_LONGHORN_BACKUP_PODS {got} (longhorn-manager and the instance managers, by their pinned labels)")


def barman_render():
    """kubectl kustomize kube/ha/barman-cloud (ha_install_barman's render)."""
    env = dict(os.environ)
    kc = env.get("KUBECTL") or "kubectl"
    out = subprocess.run([kc, "kustomize", str(K.ROOT / "kube/ha/barman-cloud")], check=True, capture_output=True, text=True, env=env).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def barman_problems(docs):
    """Plan Task 26: the barman-cloud plugin's rights end at cnpg-system
    (WATCH_NAMESPACE; no ClusterRole / ClusterRoleBinding at all), Secrets
    read only, RBAC writes only its Cluster's pair by name (create aside),
    its Lease by name; the sidecar image pinned; no upstream Secret."""
    out = []
    for d in docs:
        k, n, ns = d.get("kind"), d["metadata"]["name"], d["metadata"].get("namespace")
        if k in ("ClusterRole", "ClusterRoleBinding"):
            out.append(f"barman: renders {k} {n} (its rights are Roles in {K.CNPG_NS})")
        if k not in ("CustomResourceDefinition", "ClusterRole", "ClusterRoleBinding") and ns != K.CNPG_NS:
            out.append(f"barman: {k} {n} outside {K.CNPG_NS} ({ns})")
        if k == "Secret":
            out.append(f"barman: renders the Secret {n} (the sidecar image is pinned in the Deployment)")
    for _, r in rules_of(docs, "Role"):
        res, verbs, named = set(r.get("resources", [])), set(r.get("verbs", [])), r.get("resourceNames")
        if "" in r.get("apiGroups", []) and "secrets" in res and verbs - {"get", "list", "watch"}:
            out.append(f"barman: Secrets {sorted(verbs)} (read only)")
        if res & {"roles", "rolebindings"} and (verbs - {"get", "list", "watch", "create"}) and named != ["portcullis-pg-barman-cloud"]:
            out.append(f"barman: RBAC {sorted(verbs)} on {sorted(res)} not by the Cluster's name")
        if "leases" in res and (verbs - {"create"}) and named != ["822e3f5c.cnpg.io"]:
            out.append(f"barman: Leases {sorted(verbs)} not by its name")
        if "*" in verbs or "*" in res or "escalate" in verbs or "bind" in verbs:
            out.append(f"barman: a wildcard / escalate / bind rule {r}")
    dep = next((d for d in docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "barman-cloud"), None)
    if dep is None:
        return out + ["barman: no Deployment barman-cloud"]
    # Mutation: the rule checks bite (a Secret write, an unnamed RBAC
    # patch, a ClusterRole).
    if docs and docs[0].get("metadata", {}).get("name") != "m":
        mut = [{"kind": "Role", "metadata": {"name": "m", "namespace": K.CNPG_NS}, "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "create"]},
                {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"], "verbs": ["patch"]}]},
               {"kind": "ClusterRole", "metadata": {"name": "c"}, "rules": []}]
        if len([p for p in barman_problems(mut) if "no Deployment" not in p]) != 3:
            out.append(f"barman_problems misses a mutation: {barman_problems(mut)}")
    c = pod_spec_of(dep)["containers"][0]
    env = {e["name"]: e.get("value") for e in c.get("env", [])}
    if env.get("WATCH_NAMESPACE") != K.CNPG_NS:
        out.append(f"barman: WATCH_NAMESPACE {env.get('WATCH_NAMESPACE')} (want {K.CNPG_NS})")
    if env.get("SIDECAR_IMAGE") != "ghcr.io/cloudnative-pg/plugin-barman-cloud-sidecar:v0.16.0@sha256:c669259e20ed1e11fad821f735c396c19d929985aa05b9544b13ecc8b5a386d0":
        out.append(f"barman: SIDECAR_IMAGE {env.get('SIDECAR_IMAGE')} (the pinned sidecar by digest)")
    sc = c.get("securityContext") or {}
    if sc.get("allowPrivilegeEscalation") is not False or sc.get("readOnlyRootFilesystem") is not True or (sc.get("capabilities") or {}).get("drop") != ["ALL"]:
        out.append(f"barman: the plugin container's securityContext {sc}")
    return out


if __name__ == "__main__":
    sys.exit(main())
