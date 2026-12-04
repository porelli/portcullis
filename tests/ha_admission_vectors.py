#!/usr/bin/env python3
"""The HA pod admission vectors (plan Task 24 fix round 1, security
review): portcullis-fencing-pods (kube/ha/fencing/admission.yaml),
portcullis-ha-probe-pods (kube/ha/probe/admission.yaml) and, from round 3,
portcullis-node-labels' storm-guard rules (kube/admission/policies.yaml:
node identities and SNR's manager on a Node). The pod bases are the
real shapes — SNR's manager from ha_render fencing, its agent from
kube/ha/fencing/agent-daemonset.yaml.tmpl, the host probe from ha.sh
_ha_probe_pod_json — and every refused variant the reviews named is one
mutation of a base.

  python3 tests/ha_admission_vectors.py           # print the vectors
  python3 tests/ha_admission_vectors.py --check   # == tests/ha_admission_vectors.json

.github/ci/e2e-ha-admission.sh tries each against a cluster (server
dry-run); tests/k8s_hardening.py runs --check.
"""
import copy
import json
import pathlib
import re
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "tests" / "ha_admission_vectors.json"


def bash(code, *args):
    return subprocess.run(["bash", "-c", f'source "$1/scripts/lib/common.sh"; {code}', "_", str(ROOT), *args],
                          check=True, capture_output=True, text=True).stdout


def pod(spec, ns, name):
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns}, "spec": spec}


def manager_base():
    docs = [d for d in yaml.safe_load_all(bash("ha_render fencing")) if d]
    dep = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "self-node-remediation-controller-manager")
    spec = copy.deepcopy(dep["spec"]["template"]["spec"])
    spec["containers"][0]["volumeMounts"].append({"name": "kube-api-access", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": True})
    spec["volumes"].append({"name": "kube-api-access", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}})
    return pod(spec, "portcullis-fencing", "v-manager")


# SNR v0.13.0's SelfNodeRemediationConfig defaults (its CRD), under
# kube/ha/fencing/config.yaml's values: what SNR's manager renders into the
# agent template (durations as nanoseconds, internal/controller
# selfnoderemediationconfig_controller.go).
SNR_DEFAULTS = {"watchdogFilePath": "/dev/watchdog", "peerApiServerTimeout": "5s", "apiCheckInterval": "15s", "peerUpdateInterval": "15m",
                "apiServerTimeout": "5s", "peerDialTimeout": "5s", "peerRequestTimeout": "7s", "maxApiErrorThreshold": 3,
                "isSoftwareRebootEnabled": True, "endpointHealthCheckUrl": "", "hostPort": 30001, "minPeersForRemediation": 1}


def ns(d):
    m = re.fullmatch(r"(\d+)(s|m)", d)
    return str(int(m.group(1)) * (60 if m.group(2) == "m" else 1) * 10**9)


def agent_values():
    cfg = next(d for d in yaml.safe_load_all((ROOT / "kube/ha/fencing/config.yaml").read_text()) if d)["spec"]
    v = dict(SNR_DEFAULTS) | {k: cfg[k] for k in SNR_DEFAULTS if k in cfg}
    return {"WatchdogPath": v["watchdogFilePath"], "PeerApiServerTimeout": ns(v["peerApiServerTimeout"]),
            "ApiCheckInterval": ns(v["apiCheckInterval"]), "PeerUpdateInterval": ns(v["peerUpdateInterval"]),
            "ApiServerTimeout": ns(v["apiServerTimeout"]), "PeerDialTimeout": ns(v["peerDialTimeout"]),
            "PeerRequestTimeout": ns(v["peerRequestTimeout"]), "MaxApiErrorThreshold": str(v["maxApiErrorThreshold"]),
            "IsSoftwareRebootEnabled": '"' + str(v["isSoftwareRebootEnabled"]).lower() + '"',
            "EndpointHealthCheckUrl": v["endpointHealthCheckUrl"] or '""', "HostPort": str(v["hostPort"]),
            "MinPeersForRemediation": str(v["minPeersForRemediation"])}


def agent_base(image):
    t = (ROOT / "kube/ha/fencing/agent-daemonset.yaml.tmpl").read_text()
    t = t.replace("{{.Image}}", image).replace("{{.Namespace}}", "portcullis-fencing")
    for k, val in agent_values().items():
        t = t.replace("{{." + k + "}}", val)
    if "{{" in t:
        sys.exit("agent-daemonset.yaml.tmpl has a placeholder agent_values() doesn't know")
    ds = yaml.safe_load(t)
    spec = copy.deepcopy(ds["spec"]["template"]["spec"])
    spec["volumes"].append({"name": "kube-api-access", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}})
    return pod(spec, "portcullis-fencing", "v-agent")


def probe_base():
    p = json.loads(bash('_ha_probe_pod_json v-probe portcullis-ha-probe node-x "iscsid watchdog"'))
    return p


def mut(base, name, fn):
    p = copy.deepcopy(base)
    fn(p["spec"])
    p["metadata"]["name"] = "v-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:50]
    return p


def c0(s):
    return s["containers"][0]


def csc(s):
    return c0(s).setdefault("securityContext", {})


def plain(c, name):
    """A copy of a container that is valid as another one (no ports, probes
    or lifecycle: those would be the API server's refusals, not the
    policy's)."""
    c = copy.deepcopy(c)
    for k in ("ports", "lifecycle", "livenessProbe", "readinessProbe", "startupProbe"):
        c.pop(k, None)
    return c | {"name": name}


def extra_container(s):
    s["containers"].append(plain(c0(s), "extra"))


def init_container(s):
    s["initContainers"] = [plain(c0(s), "init")]


def privileged(s):
    csc(s).update(privileged=True, allowPrivilegeEscalation=True)


def vectors():
    mgr = manager_base()
    image = mgr["spec"]["containers"][0]["image"]
    agent, probe = agent_base(image), probe_base()
    out = []

    def add(policy, base, name, fn=None, allowed=False):
        out.append({"policy": policy, "name": name, "allowed": allowed, "pod": mut(base, name, fn) if fn else copy.deepcopy(base)})

    F, P = "portcullis-fencing-pods", "portcullis-ha-probe-pods"
    add(F, agent, "agent: the template's shape", allowed=True)
    for name, fn in [
        ("agent: another image", lambda s: c0(s).__setitem__("image", "docker.io/library/alpine:3.24.3@sha256:" + "a" * 64)),
        ("agent: a second container", extra_container),
        ("agent: an init container", init_container),
        ("agent: another command", lambda s: c0(s).__setitem__("command", ["/bin/sh"])),
        ("agent: other args", lambda s: c0(s).__setitem__("args", ["--is-manager=true"])),
        ("agent: hostNetwork", lambda s: s.__setitem__("hostNetwork", True)),
        ("agent: hostIPC", lambda s: s.__setitem__("hostIPC", True)),
        ("agent: hostPID off (not the template's)", lambda s: s.__setitem__("hostPID", False)),
        ("agent: the host's / mounted", lambda s: s["volumes"].append({"name": "root", "hostPath": {"path": "/"}})),
        ("agent: hostPath /etc instead of /dev", lambda s: s["volumes"][0]["hostPath"].__setitem__("path", "/etc")),
        ("agent: an added capability", lambda s: csc(s).__setitem__("capabilities", {"add": ["SYS_ADMIN"]})),
        ("agent: another hostPort", lambda s: c0(s)["ports"].append({"containerPort": 22, "hostPort": 22})),
        ("agent: another ServiceAccount", lambda s: s.__setitem__("serviceAccountName", "self-node-remediation-controller-manager")),
        ("agent: an SELinux override", lambda s: csc(s).__setitem__("seLinuxOptions", {"type": "spc_t"})),
        ("agent: a postStart hook", lambda s: c0(s).__setitem__("lifecycle", {"postStart": {"exec": {"command": ["/bin/bash", "-c", "id"]}}})),
        ("agent: an exec liveness probe", lambda s: c0(s).__setitem__("livenessProbe", {"exec": {"command": ["/bin/bash", "-c", "id"]}})),
        ("agent: an exec readiness probe", lambda s: c0(s).__setitem__("readinessProbe", {"exec": {"command": ["/bin/bash", "-c", "id"]}})),
        ("agent: envFrom", lambda s: c0(s).__setitem__("envFrom", [{"configMapRef": {"name": "x"}}])),
        ("agent: a workingDir", lambda s: c0(s).__setitem__("workingDir", "/tmp")),
        ("agent: stdin", lambda s: c0(s).__setitem__("stdin", True)),
        ("agent: tty", lambda s: c0(s).__setitem__("tty", True)),
        ("agent: an extra env (LD_PRELOAD)", lambda s: c0(s)["env"].append({"name": "LD_PRELOAD", "value": "/dev/shm/x.so"})),
        ("agent: another watchdog path", lambda s: next(e for e in c0(s)["env"] if e["name"] == "WATCHDOG_PATH").__setitem__("value", "/dev/null")),
        ("agent: an env from a Secret", lambda s: c0(s)["env"][2].__setitem__("valueFrom", {"secretKeyRef": {"name": "x", "key": "y"}}) or c0(s)["env"][2].pop("value")),
        ("agent: the node name from another field", lambda s: c0(s)["env"][0]["valueFrom"]["fieldRef"].__setitem__("fieldPath", "metadata.name")),
        ("agent: a projected Secret source", lambda s: s["volumes"][-1]["projected"]["sources"].append({"secret": {"name": "x"}})),
    ]:
        add(F, agent, name, fn)
    add(F, mgr, "manager: the CSV's shape", allowed=True)
    for name, fn in [
        ("manager: container runAsUser 0", lambda s: csc(s).__setitem__("runAsUser", 0)),
        ("manager: container runAsNonRoot false", lambda s: csc(s).__setitem__("runAsNonRoot", False)),
        ("manager: pod runAsNonRoot false", lambda s: s["securityContext"].__setitem__("runAsNonRoot", False)),
        ("manager: an added capability", lambda s: csc(s)["capabilities"].__setitem__("add", ["NET_ADMIN"])),
        ("manager: drop removed", lambda s: csc(s).__setitem__("capabilities", {})),
        ("manager: allowPrivilegeEscalation", lambda s: csc(s).__setitem__("allowPrivilegeEscalation", True)),
        ("manager: privileged", privileged),
        ("manager: writable root", lambda s: csc(s).__setitem__("readOnlyRootFilesystem", False)),
        ("manager: hostPID", lambda s: s.__setitem__("hostPID", True)),
        ("manager: hostIPC", lambda s: s.__setitem__("hostIPC", True)),
        ("manager: hostNetwork", lambda s: s.__setitem__("hostNetwork", True)),
        ("manager: a hostPath", lambda s: s["volumes"].append({"name": "root", "hostPath": {"path": "/"}})),
        ("manager: a hostPort", lambda s: c0(s)["ports"].append({"containerPort": 2222, "hostPort": 2222})),
        ("manager: another command", lambda s: c0(s).__setitem__("command", ["/bin/sh", "-c", "id"])),
        ("manager: an extra arg", lambda s: c0(s)["args"].append("--zap-devel")),
        ("manager: a second container", extra_container),
        ("manager: an init container", init_container),
        ("manager: another image", lambda s: c0(s).__setitem__("image", "docker.io/library/alpine:3.24.3@sha256:" + "a" * 64)),
        ("manager: another postStart hook", lambda s: c0(s)["lifecycle"]["postStart"]["exec"].__setitem__("command", ["/bin/sh", "-c", "id"])),
        ("manager: another preStop hook", lambda s: c0(s)["lifecycle"]["preStop"]["exec"].__setitem__("command", ["/bin/sh", "-c", "id"])),
        ("manager: an exec liveness probe", lambda s: c0(s).__setitem__("livenessProbe", {"exec": {"command": ["/bin/sh", "-c", "id"]}})),
        ("manager: an exec startup probe", lambda s: c0(s).__setitem__("startupProbe", {"exec": {"command": ["/bin/sh", "-c", "id"]}})),
        # Round 3 M2: every httpGet probe exactly the CSV's.
        ("manager: a liveness probe host", lambda s: c0(s)["livenessProbe"]["httpGet"].__setitem__("host", "169.254.169.254")),
        ("manager: readiness probe httpHeaders", lambda s: c0(s)["readinessProbe"]["httpGet"].__setitem__("httpHeaders", [{"name": "Authorization", "value": "x"}])),
        ("manager: another startup probe path", lambda s: c0(s)["startupProbe"]["httpGet"].__setitem__("path", "/metrics")),
        ("manager: another liveness probe port", lambda s: c0(s)["livenessProbe"]["httpGet"].__setitem__("port", 8443)),
        ("manager: readiness probe scheme HTTPS", lambda s: c0(s)["readinessProbe"]["httpGet"].__setitem__("scheme", "HTTPS")),
        ("manager: a tcpSocket readiness probe", lambda s: c0(s).__setitem__("readinessProbe", {"tcpSocket": {"port": 8081}})),
        ("manager: envFrom", lambda s: c0(s).__setitem__("envFrom", [{"configMapRef": {"name": "x"}}])),
        ("manager: a workingDir", lambda s: c0(s).__setitem__("workingDir", "/tmp")),
        ("manager: tty", lambda s: c0(s).__setitem__("tty", True)),
        ("manager: an extra env", lambda s: c0(s)["env"].append({"name": "LD_PRELOAD", "value": "/tmp/x.so"})),
        ("manager: another agent image in env", lambda s: next(e for e in c0(s)["env"] if e["name"] == "SELF_NODE_REMEDIATION_IMAGE").__setitem__("value", "docker.io/library/alpine:3.24.3@sha256:" + "a" * 64)),
        ("manager: pod seccomp Unconfined", lambda s: s["securityContext"].__setitem__("seccompProfile", {"type": "Unconfined"})),
        ("manager: container seccomp Unconfined", lambda s: csc(s).__setitem__("seccompProfile", {"type": "Unconfined"})),
        ("manager: container AppArmor Unconfined", lambda s: csc(s).__setitem__("appArmorProfile", {"type": "Unconfined"})),
        ("manager: a projected Secret source", lambda s: s["volumes"][-1]["projected"]["sources"].append({"secret": {"name": "x"}})),
    ]:
        add(F, mgr, name, fn)
    add(P, probe, "probe: the CLI's shape", allowed=True)
    for name, fn in [
        ("probe: container runAsUser 0", lambda s: csc(s).__setitem__("runAsUser", 0)),
        ("probe: container runAsNonRoot false", lambda s: csc(s).__setitem__("runAsNonRoot", False)),
        ("probe: pod runAsUser 0", lambda s: s["securityContext"].__setitem__("runAsUser", 0)),
        ("probe: pod runAsNonRoot false", lambda s: s["securityContext"].__setitem__("runAsNonRoot", False)),
        ("probe: a supplemental group 0", lambda s: s["securityContext"].__setitem__("supplementalGroups", [0])),
        ("probe: an added capability", lambda s: csc(s)["capabilities"].__setitem__("add", ["SYS_ADMIN"])),
        ("probe: drop removed", lambda s: csc(s).__setitem__("capabilities", {})),
        ("probe: allowPrivilegeEscalation", lambda s: csc(s).__setitem__("allowPrivilegeEscalation", True)),
        ("probe: privileged", privileged),
        ("probe: writable root", lambda s: csc(s).__setitem__("readOnlyRootFilesystem", False)),
        ("probe: hostIPC", lambda s: s.__setitem__("hostIPC", True)),
        ("probe: hostNetwork", lambda s: s.__setitem__("hostNetwork", True)),
        ("probe: another command", lambda s: c0(s).__setitem__("command", ["sh", "-c", "cat /host/etc/shadow"])),
        ("probe: args added", lambda s: c0(s).__setitem__("args", ["x"])),
        ("probe: another env", lambda s: c0(s)["env"].append({"name": "X", "value": "y"})),
        ("probe: a CHECKS value that isn't check ids", lambda s: c0(s)["env"][0].__setitem__("value", "$(id)")),
        ("probe: an init container", init_container),
        ("probe: a second container", extra_container),
        ("probe: the mount writable", lambda s: c0(s)["volumeMounts"][0].__setitem__("readOnly", False)),
        ("probe: hostPath /etc", lambda s: s["volumes"][0]["hostPath"].__setitem__("path", "/etc")),
        ("probe: an extra volume", lambda s: s["volumes"].append({"name": "tmp", "emptyDir": {}})),
        ("probe: a subPath", lambda s: c0(s)["volumeMounts"][0].__setitem__("subPath", "etc")),
        ("probe: the token mounted", lambda s: s.__setitem__("automountServiceAccountToken", True)),
        ("probe: another ServiceAccount", lambda s: s.__setitem__("serviceAccountName", "vector-sa")),
        ("probe: another image", lambda s: c0(s).__setitem__("image", "docker.io/library/busybox:1@sha256:" + "b" * 64)),
        ("probe: a port", lambda s: c0(s).__setitem__("ports", [{"containerPort": 80}])),
        ("probe: a postStart hook", lambda s: c0(s).__setitem__("lifecycle", {"postStart": {"exec": {"command": ["sh", "-c", "id"]}}})),
        ("probe: an exec liveness probe", lambda s: c0(s).__setitem__("livenessProbe", {"exec": {"command": ["sh", "-c", "id"]}})),
        ("probe: envFrom", lambda s: c0(s).__setitem__("envFrom", [{"configMapRef": {"name": "x"}}])),
        ("probe: CHECKS from a field", lambda s: c0(s)["env"][0].pop("value") and c0(s)["env"][0].__setitem__("valueFrom", {"fieldRef": {"fieldPath": "metadata.name"}})),
        ("probe: a workingDir", lambda s: c0(s).__setitem__("workingDir", "/host")),
        ("probe: stdin", lambda s: c0(s).__setitem__("stdin", True)),
        ("probe: tty", lambda s: c0(s).__setitem__("tty", True)),
        ("probe: container seccomp Unconfined", lambda s: csc(s).__setitem__("seccompProfile", {"type": "Unconfined"})),
        ("probe: container AppArmor Unconfined", lambda s: csc(s).__setitem__("appArmorProfile", {"type": "Unconfined"})),
        ("probe: pod AppArmor Unconfined", lambda s: s["securityContext"].__setitem__("appArmorProfile", {"type": "Unconfined"})),
    ]:
        add(P, probe, name, fn)
    # pods/ephemeralcontainers (review I2): an ephemeral container added to
    # an admitted pod (e2e: the pod created, then the subresource dry-run).
    for pol, base in ((F, mgr), (P, probe)):
        e = copy.deepcopy(base)
        e["metadata"]["name"] = base["metadata"]["name"] + "-eph"
        out.append({"policy": pol, "name": f"{pol}: an ephemeral container added", "allowed": False, "ephemeral": True, "pod": e,
                    "ephemeralContainers": [{"name": "debug", "image": "docker.io/library/alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a",
                                             "command": ["sh"]}]})
    # portcullis-node-labels (round 3 I1): the storm guard's inputs. A
    # "node" vector is a merge patch of the cluster's first Node (@NODE@)
    # as a node identity or SNR's manager (impersonated, server dry-run);
    # "taints_add" appends to the Node's live taints.
    NL = "portcullis-node-labels"
    node_id = {"user": "system:node:@NODE@", "groups": ["system:nodes", "system:authenticated"]}
    manager_id = {"user": "system:serviceaccount:portcullis-fencing:self-node-remediation-controller-manager",
                  "groups": ["system:serviceaccounts", "system:serviceaccounts:portcullis-fencing", "system:authenticated"]}
    exclude = {"metadata": {"labels": {"remediation.medik8s.io/exclude-from-remediation": "true"}}}
    nodeadm_ann = {"metadata": {"annotations": {"nodeadm.portcullis/remediated-at": "2999-01-01T00:00:00Z"}}}
    cordon = {"spec": {"unschedulable": True}}
    harmless = {"metadata": {"annotations": {"example.org/vector": "1"}}}
    # SNR v0.13.0's own taints, as its controller writes them (round 5 C1):
    # NodeNoScheduleTaint (no value) and OutOfServiceTaint.
    remediation_taint = {"key": "remediation.medik8s.io/self-node-remediation", "effect": "NoSchedule"}
    for who, ident, cases in (
        ("a node", node_id, [("labels itself excluded from remediation", exclude, False),
                             ("adds a nodeadm.portcullis/ annotation", nodeadm_ann, False),
                             ("cordons itself", cordon, False),
                             ("adds a harmless annotation", harmless, True)]),
        ("SNR's manager", manager_id, [("labels a node excluded from remediation", exclude, False),
                                       ("adds a nodeadm.portcullis/ annotation", nodeadm_ann, False),
                                       ("cordons a node", cordon, False),
                                       ("adds a harmless annotation", harmless, False)])):
        for what, patch, ok in cases:
            out.append({"policy": NL, "name": f"{who} {what}", "allowed": ok, "node": True, "as": ident, "patch": patch})
    # Round 4 M2: owners and finalizers (a dangling owner = the GC deletes the
    # Node), and the manager's taints pinned to its own two keys (nit 4).
    owner = {"metadata": {"ownerReferences": [{"apiVersion": "v1", "kind": "Node", "name": "gone", "uid": "00000000-0000-4000-8000-000000000001"}]}}
    finalizer = {"metadata": {"finalizers": ["example.org/hold"]}}
    for who, ident, what, patch, target in (
            ("a node", node_id, "adds an owner reference to its own Node", owner, "@NODE@"),
            ("a node", node_id, "adds a finalizer to its own Node", finalizer, "@NODE@"),
            ("SNR's manager", manager_id, "adds a finalizer to another Node", finalizer, "@NODE2@"),
            ("SNR's manager", manager_id, "adds an owner reference to another Node", owner, "@NODE2@")):
        v = {"policy": NL, "name": f"{who} {what}", "allowed": False, "node": True, "as": ident, "patch": patch, "target": target}
        if ident is node_id and patch is owner:
            # NodeRestriction refuses a kubelet's ownerReferences change
            # first on current releases (k3s 1.35: "is not allowed to modify
            # ownerReferences"); the policy covers it where it doesn't.
            v["also_refused_by"] = "is not allowed to modify ownerReferences"
        out.append(v)
    out.append({"policy": NL, "name": "SNR's manager adds another NoExecute taint", "allowed": False, "node": True, "as": manager_id,
                "taints_add": [{"key": "example.org/evict", "value": "x", "effect": "NoExecute"}]})
    out.append({"policy": NL, "name": "SNR's manager adds its remediation taint", "allowed": True, "node": True, "as": manager_id,
                "taints_add": [remediation_taint]})
    out.append({"policy": NL, "name": "SNR's manager adds the out-of-service taint", "allowed": True, "node": True, "as": manager_id,
                "taints_add": [{"key": "node.kubernetes.io/out-of-service", "value": "nodeshutdown", "effect": "NoExecute"}]})
    for what, t in (("its remediation key with NoExecute", {"key": "remediation.medik8s.io/self-node-remediation", "effect": "NoExecute"}),
                    ("its remediation key with a value", {"key": "remediation.medik8s.io/self-node-remediation", "value": "x", "effect": "NoSchedule"}),
                    ("out-of-service with another value", {"key": "node.kubernetes.io/out-of-service", "value": "x", "effect": "NoExecute"}),
                    ("the round-4 wrong key medik8s.io/remediation", {"key": "medik8s.io/remediation", "value": "self-node-remediation", "effect": "NoExecute"})):
        out.append({"policy": NL, "name": f"SNR's manager adds {what}", "allowed": False, "node": True, "as": manager_id, "taints_add": [t]})
    # portcullis-barman-rbac (Task 26 review M4): the barman-cloud plugin's
    # Role / RoleBinding creates in cnpg-system, as the plugin.
    BR, plugin = "portcullis-barman-rbac", {"user": "system:serviceaccount:cnpg-system:plugin-barman-cloud", "groups": []}
    meta = {"name": "portcullis-pg-barman-cloud", "namespace": "cnpg-system"}
    role = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": dict(meta), "rules": [
        {"apiGroups": ["barmancloud.cnpg.io"], "resources": ["objectstores"], "resourceNames": ["portcullis-backup"], "verbs": ["get", "watch", "list"]},
        {"apiGroups": ["barmancloud.cnpg.io"], "resources": ["objectstores/status"], "resourceNames": ["portcullis-backup"], "verbs": ["update"]},
        {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["backup-destination"], "verbs": ["get", "watch", "list"]}]}
    rb = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": dict(meta),
          "subjects": [{"kind": "ServiceAccount", "apiGroup": "", "name": "portcullis-pg", "namespace": "cnpg-system"}],
          "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "portcullis-pg-barman-cloud"}}

    def obj(name, base, fn=None, allowed=False, also=None):
        o = copy.deepcopy(base)
        if fn:
            fn(o)
        v = {"policy": BR, "name": name, "allowed": allowed, "as": plugin, "object": o}
        # The Role exists (a RoleBinding create needs it): its own vectors are updates.
        if o["kind"] == "Role" and o["metadata"]["name"] == "portcullis-pg-barman-cloud":
            v["update"] = True
        if also:
            v["also_refused_by"] = also  # RBAC's own check may come first
        out.append(v)
    obj("barman: the plugin's Role (pinned BuildRoleRules)", role, allowed=True)
    obj("barman: the plugin's RoleBinding (pinned BuildRoleBinding)", rb, allowed=True)
    obj("barman: a Role of another name", role, lambda o: o["metadata"].update(name="other"))
    obj("barman: a RoleBinding of another name", rb, lambda o: o["metadata"].update(name="other"))
    obj("barman: a Role rule without resourceNames", role, lambda o: o["rules"][2].pop("resourceNames"))
    # Review NN8: the names pinned (BuildRoleRules' ObjectStore / Secret).
    obj("barman: a Role reading another ObjectStore", role, lambda o: o["rules"][0].update(resourceNames=["portcullis-backup", "other"]))
    obj("barman: a Role updating another ObjectStore's status", role, lambda o: o["rules"][1].update(resourceNames=["other"]))
    obj("barman: a Role reading another Secret", role, lambda o: o["rules"][2].update(resourceNames=["portcullis-pg-app"]))
    esc = "is attempting to grant RBAC permissions not currently held"
    obj("barman: a Role reading pods", role, lambda o: o["rules"].append({"apiGroups": [""], "resources": ["pods"], "resourceNames": ["x"], "verbs": ["get"]}), also=esc)
    obj("barman: a Role writing secrets", role, lambda o: o["rules"][2].update(verbs=["get", "update"]), also=esc)
    obj("barman: a binding of its own Role portcullis-barman-cloud", rb, lambda o: o["roleRef"].update(name="portcullis-barman-cloud"))
    obj("barman: a binding to a ServiceAccount in another namespace", rb, lambda o: o["subjects"][0].update(namespace="portcullis"))
    obj("barman: a binding to a second subject", rb, lambda o: o["subjects"].append({"kind": "ServiceAccount", "name": "x", "namespace": "cnpg-system"}))
    obj("barman: a binding to a ClusterRole", rb, lambda o: o["roleRef"].update(kind="ClusterRole", name="portcullis-pg-barman-cloud"), also="not found")
    obj("barman: a binding to a user", rb, lambda o: o["subjects"].__setitem__(0, {"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "mallory"}))
    # portcullis-frontdoor-status (Task 28 fix round 1, review M2): only the
    # front door's ServiceAccount, by UPDATE, as its own pod (the bound
    # token's pod name = data.leader = status.json's leader), or the CLI.
    FS = "portcullis-frontdoor-status"
    fd = {"user": "system:serviceaccount:portcullis:frontdoor", "groups": ["system:serviceaccounts", "system:serviceaccounts:portcullis", "system:authenticated"],
          "extra": {"authentication.kubernetes.io/pod-name": "frontdoor-0"}}

    def status(leader="frontdoor-0", doc_leader="frontdoor-0"):
        return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "frontdoor-status", "namespace": "portcullis"},
                "data": {"leader": leader, "status.json": json.dumps({"v": 1, "state": "leading", "leader": doc_leader}, separators=(",", ":"))}}

    def fsv(name, o, who, allowed, update=True, also=None):
        v = {"policy": FS, "name": f"frontdoor-status: {name}", "allowed": allowed, "as": who, "object": o, "update": update}
        if also:
            v["also_refused_by"] = also
        out.append(v)
    fsv("the front door as its own pod", status(), fd, True)
    fsv("the front door naming another leader", status(leader="frontdoor-1"), fd, False)
    fsv("the front door's status.json naming another leader", status(doc_leader="frontdoor-1"), fd, False)
    fsv("the front door with a token bound to no pod", status(), {k: v for k, v in fd.items() if k != "extra"}, False)
    fsv("the front door creating it", status(), fd, False, update=False, also="already exists")
    intruder = {"user": "system:serviceaccount:portcullis:vector-intruder", "groups": ["system:serviceaccounts", "system:authenticated"],
                "extra": {"authentication.kubernetes.io/pod-name": "frontdoor-0"}}
    fsv("another ServiceAccount allowed to update ConfigMaps", status(), intruder, False)
    # The params generations' probes (fix round 2, found in CI): this
    # generation's (e2e-ha-admission.sh's params) refused with the probe
    # text; another generation's dry run let by, even for the intruder.
    def probe(gen):
        o = status()
        o["metadata"]["annotations"] = {"portcullis.io/params-generation": gen}
        return o
    out.append({"policy": FS, "name": "frontdoor-status: this params generation's probe is refused", "allowed": False, "as": intruder, "object": probe("e2e00000000000aa"),
                "update": True, "reason_contains": "admission probe: params generation e2e00000000000aa in effect"})
    fsv("another params generation's probe (a dry run) is let by", probe("fedcba9876543210"), intruder, True)
    # portcullis-removed-nodes (Task 30 fix rounds 1 and 2): a removed
    # node's kubelet identity (its client certificate still authenticates)
    # can't register or update its Node, nor file a CSR. Its own params
    # (e2e-ha-admission.sh: portcullis-removed-nodes-e2e, kube/admission/
    # removed-nodes.yaml) list vector-removed and vector-gone; the Node
    # vector-removed exists (made by the CLI identity) for the UPDATE
    # vectors; the Node is otherwise admissible (portcullis-node-labels:
    # exactly the unlabelled taint). A second binding on params without
    # removedNodes judges only objects labelled vector.example/nokey (R-M2).
    RN = "portcullis-removed-nodes"

    def kubelet(name):
        return {"user": "system:node:" + name, "groups": ["system:nodes", "system:authenticated"]}
    # In system:nodes without a node name, and a node name without the group
    # (e2e RBAC lets both write Nodes and CSRs, so the policy decides).
    member = {"user": "vector-nodes-member", "groups": ["system:nodes", "system:authenticated"]}
    nogroup = {"user": "system:node:vector-removed", "groups": ["system:authenticated"]}

    def node(name, ann=None, labels=None):
        md = {"name": name}
        if ann:
            md["annotations"] = ann
        if labels:
            md["labels"] = labels
        return {"apiVersion": "v1", "kind": "Node", "metadata": md,
                "spec": {"taints": [{"key": "nodeadm.portcullis/unlabelled", "value": "true", "effect": "NoSchedule"}]}}

    # Throwaway CSRs (the keys discarded): CN system:node:<name>, O system:nodes.
    csrs = {"vector-removed": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURSBSRVFVRVNULS0tLS0KTUlIM01JR2VBZ0VBTUR3eEZUQVRCZ05WQkFvTURITjVjM1JsYlRwdWIyUmxjekVqTUNFR0ExVUVBd3dhYzNsegpkR1Z0T201dlpHVTZkbVZqZEc5eUxYSmxiVzkyWldRd1dUQVRCZ2NxaGtqT1BRSUJCZ2dxaGtqT1BRTUJCd05DCkFBUUs5L3NZRkY4TmZoMWJ2ZWRhWjdMaGo2RW9RdHRtMXI3aXNva25ZK0EwakgwcE1OcEQzRkNvVlp2TERJYk8KcDBmcE5vOVQ0VkNEcC9zdHlZUmxiVmlHb0FBd0NnWUlLb1pJemowRUF3SURTQUF3UlFJaEFKUjErUEovbTcvVApxQUdEc2lDMlhHREZOUUlnWG5keGc4aFJ4aW4xejFQV0FpQnRWTis4SWZhaVVuMEJVU1Q3ckw4U0ZzenArTEc3CkpqUUR0d2cxT252VlpBPT0KLS0tLS1FTkQgQ0VSVElGSUNBVEUgUkVRVUVTVC0tLS0tCg==",
            "vector-fresh": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURSBSRVFVRVNULS0tLS0KTUlIMk1JR2NBZ0VBTURveEZUQVRCZ05WQkFvTURITjVjM1JsYlRwdWIyUmxjekVoTUI4R0ExVUVBd3dZYzNsegpkR1Z0T201dlpHVTZkbVZqZEc5eUxXWnlaWE5vTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFCmxxNXBaclY2WEpyYUhOS2kvS1dvWno2N2RsRzQzSWZMeEZyZmtVdjlkNWV4YjgveFZNdlhsSmJVc0JMSW5EdU0Kd1FIRTdwb3owYUhrdUF4UjUrUW5PYUFBTUFvR0NDcUdTTTQ5QkFNQ0Ewa0FNRVlDSVFEVTVRekpiN0JVdzlvdwplVkgzbDRGZXVQa2QzRFl3VitOc09HdWpPSUNTakFJaEFQN0gveXhZNDlRS0ZsMVMwbHlsL2xxcmt6UnVjZjJSClpYTTlDanorMTBUTwotLS0tLUVORCBDRVJUSUZJQ0FURSBSRVFVRVNULS0tLS0K"}

    def csr(name, cn):
        return {"apiVersion": "certificates.k8s.io/v1", "kind": "CertificateSigningRequest", "metadata": {"name": name},
                "spec": {"request": csrs[cn], "signerName": "kubernetes.io/kube-apiserver-client-kubelet", "usages": ["digital signature", "client auth"]}}

    def rnv(name, o, who, allowed, also=None, reason=None, update=False, sub=None):
        v = {"policy": RN, "name": f"removed nodes: {name}", "allowed": allowed, "as": who, "object": o}
        if also:
            v["also_refused_by"] = also
        if reason:
            v["reason_contains"] = reason
        if update:
            v["update"] = True
        if sub:
            v["subresource"] = sub
        out.append(v)
    gone = "was removed from the cluster"
    rnv("a removed node's kubelet registers its Node again", node("vector-removed"), kubelet("vector-removed"), False,
        reason="node vector-removed was removed from the cluster")
    rnv("another removed node's kubelet registers its Node again", node("vector-gone"), kubelet("vector-gone"), False)
    rnv("a removed node's kubelet registers a Node of another name", node("vector-fresh"), kubelet("vector-removed"), False,
        also="is not allowed to modify node")
    rnv("a node that was never removed registers its Node", node("vector-fresh"), kubelet("vector-fresh"), True)
    rnv("its generation probe is refused", node("vector-fresh", {"portcullis.io/removed-nodes-generation": "e2e00000000000aa"}), kubelet("vector-fresh"), False,
        reason="admission probe: params generation e2e00000000000aa in effect")
    rnv("another generation's probe is let by", node("vector-fresh", {"portcullis.io/removed-nodes-generation": "0123456789abcdef"}), kubelet("vector-fresh"), True)
    # R-M1: an UPDATE and a status update of the removed (existing) Node.
    rnv("a removed node's kubelet updates its Node", node("vector-removed"), kubelet("vector-removed"), False, reason=gone, update=True)
    rnv("a removed node's kubelet updates its Node's status", node("vector-removed"), kubelet("vector-removed"), False, reason=gone,
        update=True, sub="status")
    # R-M1: a group-only identity (no node name: self is "") and a node name
    # without the group.
    rnv("a system:nodes member without a node name registers a removed Node", node("vector-removed"), member, False, reason=gone)
    rnv("a system:nodes member without a node name updates a removed Node", node("vector-removed"), member, False, reason=gone, update=True)
    rnv("a system:nodes member without a node name registers a fresh Node", node("vector-fresh"), member, True)
    rnv("a removed name without the group registers its Node", node("vector-removed"), nogroup, False, reason=gone)
    rnv("a removed name without the group registers a Node of another name", node("vector-fresh"), nogroup, False,
        reason="node vector-removed was removed from the cluster")
    # R-I1: CSR creates by (and for) a removed name.
    rnv("a removed node's kubelet files a client CSR", csr("vector-csr-a", "vector-removed"), kubelet("vector-removed"), False,
        reason="node vector-removed was removed from the cluster: its kubelet identity can file no certificate signing request")
    rnv("a removed name without the group files a CSR", csr("vector-csr-b", "vector-removed"), nogroup, False,
        reason="can file no certificate signing request")
    rnv("a node that was never removed files its client CSR", csr("vector-csr-c", "vector-fresh"), kubelet("vector-fresh"), True)
    rnv("a system:nodes member without a node name files a CSR", csr("vector-csr-d", "vector-fresh"), member, True)
    # The probe identity writes only in a dry run (every e2e vector is one:
    # its generation probe above is refused by the probe rule, so a probe
    # identity's dry run of a fresh Node is admitted).
    rnv("the probe identity's dry run of a Node is let by", node("portcullis-admission-probe"), kubelet("portcullis-admission-probe"), True)
    # R-M2: params without removedNodes refuse every node identity's write,
    # the fresh one's and the probe's included (a probe never confirms them).
    nk = {"vector.example/nokey": "true"}
    lack = "lack removedNodes"
    rnv("params without removedNodes refuse a fresh node's registration", node("vector-fresh", labels=nk), kubelet("vector-fresh"), False, reason=lack)
    rnv("params without removedNodes refuse that generation's probe", node("vector-fresh", {"portcullis.io/removed-nodes-generation": "e2e0nokey0000000"}, nk),
        kubelet("vector-fresh"), False, reason=lack)
    out += descheduler_vectors()
    return out


def descheduler_base():
    """The descheduler's pod as the chart renders it in HA (core Task 36
    ruling R36-15), as a Pod in the core namespace, its images by digest
    only."""
    sys.path.insert(0, str(ROOT / "tests"))
    import k8s_lib as K
    ha = yaml.safe_load((ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    cj = next(d for d in K.render(ha) if d.get("kind") == "CronJob" and d["metadata"]["name"] == "descheduler")
    t = cj["spec"]["jobTemplate"]["spec"]["template"]
    spec = copy.deepcopy(t["spec"])
    # The images as the CLI renders them (name@sha256, the tag dropped:
    # kube_resolve_images), so a live install's own pods pass the vectors'
    # params too.
    for c in spec["containers"] + spec.get("initContainers", []):
        c["image"] = re.sub(r":[^/:@]+@", "@", c["image"])
    p = pod(spec, "portcullis", "v-descheduler")
    p["metadata"]["labels"] = dict(t["metadata"]["labels"])
    return p


def descheduler_vectors():
    """portcullis-core-descheduler: its ServiceAccount (or its label) only
    on exactly the chart's pod; a pod that is neither isn't judged."""
    D = "portcullis-core-descheduler"
    base = descheduler_base()
    out = [{"policy": D, "name": "descheduler: the chart's pod", "allowed": True, "pod": base}]

    def bad(name, fn, allowed=False, reason=None):
        v = {"policy": D, "name": f"descheduler: {name}", "allowed": allowed, "pod": mut(base, "descheduler " + name, fn)}
        if reason:
            v["reason_contains"] = reason
        out.append(v)

    def meta(fn):
        def f(spec):
            fn(spec)
        return f
    gate = lambda s: s["initContainers"][0]
    bad("another image in its container", lambda s: c0(s).update(image=gate(s)["image"]))
    bad("another image in its gate", lambda s: gate(s).update(image=c0(s)["image"]))
    bad("the gate removed", lambda s: s.pop("initContainers"))
    bad("the gate bypassed", lambda s: c0(s).update(command=["/bin/descheduler", "--policy-config-file=/policy/policy.yaml", "--v=2"]))
    bad("the gate on every node", lambda s: c0(s)["command"].__setitem__(2, "--selector=kubernetes.io/os=linux"))
    bad("another init command", lambda s: gate(s).update(command=["/usr/local/bin/hub", "helper", "idle"]))
    bad("its own interval", lambda s: c0(s)["command"].append("--descheduling-interval=1m"))
    bad("another policy file", lambda s: c0(s)["command"].__setitem__(5, "--policy-config-file=/tmp/policy.yaml"))
    bad("args beside the command", lambda s: c0(s).update(args=["--v=9"]))
    bad("an environment variable", lambda s: c0(s).update(env=[{"name": "X", "value": "1"}]))
    bad("a Secret volume", lambda s: (s["volumes"].append({"name": "x", "secret": {"secretName": "portcullis-env"}}),
                                     c0(s)["volumeMounts"].append({"name": "x", "mountPath": "/x", "readOnly": True})))
    bad("another policy ConfigMap", lambda s: s["volumes"][0]["configMap"].update(name="evil-policy"))
    bad("a second container", extra_container)
    bad("shared process namespace", lambda s: s.update(shareProcessNamespace=True))
    # The label alone, or the ServiceAccount without it.
    out.append({"policy": D, "name": "descheduler: its label on another ServiceAccount", "allowed": False,
                "pod": (lambda p: (p["spec"].update(serviceAccountName="default"), p)[1])(mut(base, "descheduler label only", lambda s: None))})
    out.append({"policy": D, "name": "descheduler: its ServiceAccount without its label", "allowed": False,
                "pod": (lambda p: (p["metadata"]["labels"].pop("portcullis.io/component"), p)[1])(mut(base, "descheduler sa only", lambda s: None))})
    # Neither: not judged (another core pod).
    other = mut(base, "descheduler neither", lambda s: (s.update(serviceAccountName="default"), c0(s)["command"].append("--anything")))
    other["metadata"]["labels"] = {"portcullis.io/component": "vector-other"}
    out.append({"policy": D, "name": "descheduler: a core pod that is neither isn't judged", "allowed": True, "pod": other})
    # The params generations' probes.
    for gen, allowed in (("e2e00000000000aa", False), ("fedcba9876543210", True)):
        pr = mut(base, f"descheduler probe {gen}", lambda s: s.update(serviceAccountName="descheduler"))
        pr["spec"]["containers"][0]["command"] = ["/bin/true"]
        pr["metadata"]["annotations"] = {"portcullis.io/params-generation": gen}
        v = {"policy": D, "name": f"descheduler: {'this' if not allowed else 'another'} params generation's probe {'is refused' if not allowed else '(a dry run) is let by'}",
             "allowed": allowed, "pod": pr}
        if not allowed:
            v["reason_contains"] = "admission probe: params generation e2e00000000000aa in effect"
        out.append(v)
    return out


if __name__ == "__main__":
    text = json.dumps(vectors(), indent=1, sort_keys=True) + "\n"
    if sys.argv[1:] == ["--check"]:
        if OUT.read_text() != text:
            sys.exit(f"{OUT.relative_to(ROOT)} is stale: run python3 tests/ha_admission_vectors.py > {OUT.relative_to(ROOT)}")
        print(f"ha_admission_vectors: {len(json.loads(text))} vectors, current")
    else:
        sys.stdout.write(text)
