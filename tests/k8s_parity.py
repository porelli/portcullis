#!/usr/bin/env python3
"""The chart against docker-compose.yml, service by service (spec §3, Task 13):
image, uid/gid and groups, capabilities, read-only root, memory, environment
keys, mount targets (every one of the 53 project binds a ConfigMap / Secret
mount), probes (Task 4's mapping, K17), network labels; then every core
router's entrypoints for vpn mode apps|admin|server, its rule, priority,
middlewares and service; enroll's five static files the only
enroll.<domain> paths off rate-limit-auth (both sides, against
enroll/src/assets.rs); the entrypoint middlewares; the Traefik CRD bundle
at the compose Traefik version (K14); the published documents (contract §4:
"ha: every reader mounts its published documents through a projected
volume, never subPath", in every render). Reviewed differences live in
tests/k8s_parity_deltas.yaml, each with its reason; a delta that no longer
applies fails too (the list can't rot).

  python3 tests/k8s_parity.py
"""
import copy
import json
import math
import os
import re
import subprocess
import sys

import k8s_lib as K
yaml = K.yaml

F = K.Failures("k8s_parity")
D = K.deltas()
USED = set()


# The forwardAuth loopback entrypoints (HA, Task 33b ruling (a)) and the
# services whose transport has no response-header timeout (streams, long
# requests: the Hub's listeners, mcp-gate, Grafana).
AUTHLOOP_EPS = {"authfa": 8471, "authext": 8472, "authgate": 8473}
STREAM_SVCS = ("hub", "mcp-gate", "grafana")

def delta(kind, svc, item):
    """True when (kind, svc, item) is a reviewed delta."""
    for e in D.get(kind, []):
        if e.get("service") in (svc, "*") and str(e.get("item")) == str(item):
            USED.add((kind, e.get("service"), str(e.get("item"))))
            return True
    return False


READY_USER = "portcullis-readiness-none"
READY_LOGIN = ("[ \"$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 -H 'Content-Type: application/json' -d "
               "'{\"username\":\"portcullis-readiness-none\",\"password\":\"portcullis-readiness-none\"}' "
               "http://127.0.0.1:17170/auth/simple/login)\" = 401 ]")


def ready_login_problems(p):
    """LLDAP's readiness (Task 33b ruling): a login as a user that never
    exists, with a fixed dummy password, ready only on a 401 within 3 s,
    every 5 s, unready after 2 — and never a real credential: no variable,
    no file, no other user, no other host."""
    out = []
    cmd = (p.get("exec") or {}).get("command") or []
    if cmd[:2] != ["sh", "-c"] or len(cmd) != 3:
        return [f"not sh -c <one script>: {cmd}"]
    script = cmd[2]
    if script != READY_LOGIN:
        out.append(f"the script isn't the reviewed unknown-user login: {script!r}")
    if re.search(r"\$[A-Za-z_{]", script):
        out.append("the script expands a variable (a credential could reach it)")
    if any(w in script for w in ("@", "/run/", "/data", "cat ", "admin", "LLDAP_")):
        out.append("the script reads a file or names a real account / setting")
    body = re.findall(r"-d '([^']*)'", script)
    if len(body) != 1 or json.loads(body[0]) != {"username": READY_USER, "password": READY_USER}:
        out.append(f"the login body isn't the never-existing user's dummy: {body}")
    if (p.get("periodSeconds"), p.get("timeoutSeconds"), p.get("failureThreshold")) != (5, 3, 2):
        out.append(f"period / timeout / failures {p.get('periodSeconds')} / {p.get('timeoutSeconds')} / {p.get('failureThreshold')} != 5 / 3 / 2")
    return out


def interp(v):
    """compose ${VAR:-default} → default (the CI-values view of compose)."""
    if not isinstance(v, str):
        return v
    prev = None
    while prev != v:
        prev = v
        v = re.sub(r"\$\{[A-Z0-9_]+:-((?:[^{}]|\{[^{}]*\})*)\}", r"\1", v)
        v = re.sub(r"\$\{[A-Z0-9_]+(:?\?[^}]*)?\}", "", v)
    return v


def env_keys(svc):
    e = svc.get("environment") or {}
    if isinstance(e, list):
        return {x.split("=", 1)[0] for x in e}
    return set(e)


def health_cmd(test):
    """The command compose runs: its interpolation turns `$$` into `$`
    (the chart's probe has no interpolation, so it carries the `$`)."""
    if test[0] == "CMD-SHELL":
        return ["sh", "-c", test[1].replace("$$", "$")]
    if test[0] == "CMD":
        return [a.replace("$$", "$") for a in test[1:]]
    return None


HTTP_CHECK_URL = re.compile(r"^http://((?:127\.0\.0\.1|localhost):([0-9]{1,5}))(/[!-~]*)?$")
CURL_SHORT = re.compile(r"^-[fsSL]+$")
PROBE_PERIOD_MAX = 10  # K17: readiness / liveness every min(interval, 10 s)


def timeout_value(v):
    """A wget -T / curl -m value K17 accepts: 1-5 digits, at most 65535
    (the chart and the Hub's httpProbe take the same range)."""
    return bool(re.fullmatch(r"[0-9]{1,5}", v)) and int(v) <= 65535


def http_check(test, served):
    """K17: an exec-form (CMD) wget / curl of a loopback URL on a port the
    container serves to others (served: its declared ports) is an httpGet
    {path, port, scheme, httpHeaders: Host = the URL's host:port}; None
    otherwise (the chart's portcullis.httpCheck and the Hub's httpProbe)."""
    if not test or test[0] != "CMD" or len(test) < 3 or test[1] not in ("wget", "curl"):
        return None
    argv = test[1:]
    m = HTTP_CHECK_URL.match(argv[-1])
    if not m or not 1 <= int(m.group(2)) <= 65535 or int(m.group(2)) not in served:
        return None
    wget, ok, need = argv[0] == "wget", False, ""
    for a in argv[1:-1]:
        if need == "dest":
            if a not in ("/dev/null", "-"):
                return None
            need = ""
        elif need == "num":
            if not timeout_value(a):
                return None
            need = ""
        elif wget and a == "-q":
            pass
        elif wget and a == "--spider":
            ok = True
        elif wget and a == "-O":
            need, ok = "dest", True
        elif not wget and a == "-o":
            need = "dest"
        elif wget and a == "-T" or not wget and a in ("-m", "--max-time"):
            need = "num"
        elif not wget and CURL_SHORT.match(a):
            ok = ok or "f" in a
        elif not wget and a == "--fail":
            ok = True
        elif not wget and a in ("--silent", "--show-error", "--location"):
            pass
        else:
            return None
    if need or not ok:
        return None
    return {"path": m.group(3) or "/", "port": int(m.group(2)), "scheme": "HTTP",
            "httpHeaders": [{"name": "Host", "value": m.group(1)}]}


def probe_handler(test, served):
    """The probe handler K17 maps a compose test to: httpGet or exec."""
    g = http_check(test, served)
    return {"httpGet": g} if g else {"exec": {"command": health_cmd(test)}}


def check_http_rule():
    """K17's httpGet rule itself (the Hub's TestHTTPProbe has the same
    cases): only a port the container serves to others, and the timeout
    range 1-5 digits up to 65535."""
    get = ["CMD", "wget", "-q", "-T", "2", "-O", "/dev/null", "http://127.0.0.1:9090/-/ready"]
    if (http_check(get, {9090}) or {}).get("port") != 9090:
        F.add("K17: a served loopback wget check isn't an httpGet")
    if http_check(get, set()) is not None or http_check(get, {9091}) is not None:
        F.add("K17: a check on a port the container doesn't serve to others became an httpGet")
    for t, ok in (("0", True), ("65535", True), ("65536", False), ("000005", False), ("x", False)):
        argv = get[:4] + [t] + get[5:]
        if (http_check(argv, {9090}) is not None) != ok:
            F.add(f"K17: wget -T {t} accepted={not ok}")


def got_handler(p):
    return {k: p[k] for k in ("exec", "httpGet") if k in p}


def mount_covers(target, mounts, vols):
    """A compose target is a chart mount target, or a path inside one whose
    volume carries it (an item path / the whole object)."""
    for m in mounts:
        mp = m["mountPath"]
        if target == mp:
            return m
        if target.startswith(mp.rstrip("/") + "/"):
            rel = target[len(mp.rstrip("/")) + 1:]
            v = vols.get(m["name"], {})
            srcs = []
            if "projected" in v:
                srcs = [s.get("configMap") or s.get("secret") for s in v["projected"]["sources"]]
            elif "configMap" in v or "secret" in v:
                srcs = [v.get("configMap") or v.get("secret")]
            for s in srcs:
                items = (s or {}).get("items")
                if not items:
                    return m
                for it in items:
                    if it["path"] == rel or it["path"].startswith(rel + "/"):
                        return m
    return None


def check_services(comp, docs):
    deps = K.deployments(docs)
    imgs = K.images_values()["images"]
    for name, svc in sorted(comp["services"].items()):
        if name in K.ABSENT or name in K.REPLACED or name in K.CLI_IMAGES or name == "dns-tool":
            continue
        dep = deps.get(name)
        if not dep:
            F.add(f"{name}: no Deployment in the chart")
            continue
        pod = dep["spec"]["template"]["spec"]
        c = pod["containers"][0]
        sc = c.get("securityContext", {})
        psc = pod.get("securityContext", {})
        labels = dep["spec"]["template"]["metadata"].get("labels", {})
        # image: the chart's images.<svc>, = compose's ref for a pinned one.
        if c["image"] != imgs.get(name):
            F.add(f"{name}: image {c['image']} is not images.{name}")
        ci = interp(svc.get("image", ""))
        if "@sha256:" in ci and ci.split("@")[1] != c["image"].split("@")[1]:
            F.add(f"{name}: image digest differs from compose ({ci})")
        # uid / gid
        if "user" in svc:
            u, _, g = str(svc["user"]).partition(":")
            if (str(psc.get("runAsUser")), str(psc.get("runAsGroup"))) != (u, g or u) and not delta("user", name, svc["user"]):
                F.add(f"{name}: runAs {psc.get('runAsUser')}:{psc.get('runAsGroup')} != compose user {svc['user']}")
        elif not delta("user", name, f"{psc.get('runAsUser')}:{psc.get('runAsGroup')}"):
            F.add(f"{name}: compose has no user (the image's), the chart runs {psc.get('runAsUser')}:{psc.get('runAsGroup')}: add a reviewed delta")
        ga = sorted(int(x) for x in svc.get("group_add", []) if not delta("groups", name, x))
        if ga != sorted(psc.get("supplementalGroups", [])):
            F.add(f"{name}: supplementalGroups {psc.get('supplementalGroups')} != group_add {ga}")
        # capabilities
        add = sorted(svc.get("cap_add", []))
        cadd = sorted(sc.get("capabilities", {}).get("add", []))
        if add != cadd and not delta("caps", name, ",".join(add) + "->" + ",".join(cadd)):
            F.add(f"{name}: capabilities add {cadd} != compose cap_add {add}")
        if sc.get("capabilities", {}).get("drop") != ["ALL"]:
            F.add(f"{name}: capabilities don't drop ALL")
        # read-only root
        if bool(svc.get("read_only", False)) != bool(sc.get("readOnlyRootFilesystem")):
            F.add(f"{name}: readOnlyRootFilesystem {sc.get('readOnlyRootFilesystem')} != compose read_only {svc.get('read_only', False)}")
        # memory
        lim = c.get("resources", {}).get("limits", {}).get("memory")
        req = c.get("resources", {}).get("requests", {}).get("memory")
        # The limit is compose's mem_limit; the request the measured peak
        # × 1.25 (values memoryPeakMi, plan Amendment 2), never above it.
        if "mem_limit" in svc and (lim is None or K.mem_bytes(lim) != K.mem_bytes(svc["mem_limit"])
                                   or req is None or K.mem_bytes(req) != K.mem_request(name, lim)):
            F.add(f"{name}: memory limit {lim} / request {req} != compose mem_limit {svc['mem_limit']} / request {K.mem_request(name, lim) if lim else '?'}")
        # environment keys
        ck = env_keys(svc)
        kk = {e["name"] for e in c.get("env", [])}
        for k in sorted(ck - kk):
            if not delta("env-missing", name, k):
                F.add(f"{name}: env {k} (compose) missing in the chart")
        for k in sorted(kk - ck):
            if not delta("env-extra", name, k):
                F.add(f"{name}: env {k} only in the chart")
        # Values too for the settings whose drift would silently bring a
        # bug back: oauth2-proxy's per-request CSRF cookies (parallel
        # sign-in starts overwrote one fixed cookie's PKCE verifier) and
        # their limit.
        ce = svc.get("environment") or {}
        if isinstance(ce, list):
            ce = dict(x.split("=", 1) for x in ce)
        kv = {e["name"]: e.get("value") for e in c.get("env", [])}
        for k in sorted(k for k in ck & kk if k.startswith("OAUTH2_PROXY_COOKIE_CSRF_")):
            if str(interp(ce[k])) != str(kv[k]):
                F.add(f"{name}: env {k} = {kv[k]!r} in the chart, {ce[k]!r} in compose")
        # mounts
        mounts = c.get("volumeMounts", [])
        vols = {v["name"]: v for v in pod.get("volumes", [])}
        for v in svc.get("volumes", []):
            if isinstance(v, str):
                parts = v.split(":")
                src, target = parts[0], parts[1]
            else:
                src, target = v.get("source", ""), v["target"]
            if "docker.sock" in target:
                continue
            m = mount_covers(target, mounts, vols)
            if not m:
                if not delta("mount", name, target):
                    F.add(f"{name}: mount target {target} (compose {src}) has no chart mount")
                continue
            vol = vols.get(m["name"], {})
            bind = isinstance(v, str) and (src.startswith(".") or src.startswith("$"))
            if bind and not any(k in vol for k in ("configMap", "secret", "projected")) and not delta("bind", name, target):
                F.add(f"{name}: project bind {src} → {target} is not a ConfigMap / Secret mount")
        for t in svc.get("tmpfs", []):
            target = t.split(":")[0]
            m = mount_covers(target, mounts, vols)
            if not m or "emptyDir" not in vols.get(m["name"], {}):
                F.add(f"{name}: tmpfs {target} is not an emptyDir")
            elif ":" in t and "mode=" in t and not delta("tmpfs-mode", name, target):
                F.add(f"{name}: tmpfs {t}: the mode isn't carried (add a reviewed delta)")
        # probes (K17)
        hc = svc.get("healthcheck")
        if hc and not hc.get("disable"):
            handler = probe_handler(hc["test"], {int(cp["containerPort"]) for cp in c.get("ports") or []})
            # kube-exec: a reviewed exec kept where K17 would map compose's
            # test to an httpGet (the exec carries logic the endpoint
            # doesn't); the cadence stays compose's.
            sx = ((c.get("startupProbe") or c.get("readinessProbe") or {}).get("exec") or {}).get("command")
            if "httpGet" in handler and sx and delta("kube-exec", name, " ".join(sx)):
                handler = {"exec": {"command": sx}}
            iv, to, re_ = K.seconds(hc.get("interval", "30s")), K.seconds(hc.get("timeout", "30s")), int(hc.get("retries", 3))
            period = min(iv, PROBE_PERIOD_MAX)
            rp, lp, sp = c.get("readinessProbe"), c.get("livenessProbe"), c.get("startupProbe")
            want = {"handler": handler, "periodSeconds": period, "timeoutSeconds": to}
            for nm, p, fth in (("readiness", rp, re_), ("liveness", lp, re_ * 2)):
                if not p:
                    F.add(f"{name}: no {nm}Probe for the compose healthcheck")
                    continue
                if nm == "readiness" and delta("kube-ready", name, "unknown-user login"):
                    for why in ready_login_problems(p):
                        F.add(f"{name}: readinessProbe: {why}")
                    continue
                got = {"handler": got_handler(p), "periodSeconds": p["periodSeconds"], "timeoutSeconds": p["timeoutSeconds"]}
                if nm == "liveness" and p["failureThreshold"] != fth and delta("kube-live", name, f"failureThreshold {p['failureThreshold']}"):
                    fth = p["failureThreshold"]
                if got != want or p["failureThreshold"] != fth or "initialDelaySeconds" in p:
                    F.add(f"{name}: {nm}Probe {p} != compose healthcheck {hc}")
            if "start_period" in hc:
                # K17: every start_interval (else the probes' period) for the
                # start period plus the retries' time, as Docker counts them.
                st = K.seconds(hc["start_period"])
                si = K.seconds(hc["start_interval"]) if "start_interval" in hc else period
                fth = math.ceil(st / si) + math.ceil(re_ * iv / si)
                if not sp or got_handler(sp) != handler or sp["periodSeconds"] != si or sp["failureThreshold"] != fth:
                    F.add(f"{name}: startupProbe {sp} != start_period {hc['start_period']} (want periodSeconds {si}, failureThreshold {fth})")
            elif sp:
                F.add(f"{name}: a startupProbe without a compose start_period")
        elif c.get("livenessProbe") or c.get("startupProbe"):
            F.add(f"{name}: liveness / startup probes without a compose healthcheck")
        elif c.get("readinessProbe"):
            rp = c["readinessProbe"]
            hg = rp.get("httpGet") or {}
            if "exec" in rp or not hg or not delta("kube-probe", name, f"{hg.get('path')}:{hg.get('port')}"):
                F.add(f"{name}: a readinessProbe without a compose healthcheck (only a reviewed kube-probe httpGet)")
        # networks → labels
        nets = svc.get("networks") or ["default"]
        nets = set(nets if isinstance(nets, list) else nets.keys()) - K.ABSENT_NETS
        lab = {k[len("portcullis.io/net-"):] for k in labels if k.startswith("portcullis.io/net-")}
        if nets != lab:
            F.add(f"{name}: net labels {sorted(lab)} != compose networks {sorted(nets)}")
        nonint = {n for n in nets if not (comp["networks"].get(n) or {}).get("internal")}
        if bool(nonint) != (labels.get("portcullis.io/egress") == "true"):
            F.add(f"{name}: portcullis.io/egress {labels.get('portcullis.io/egress')} but non-internal networks {sorted(nonint)}")
        if labels.get("portcullis.io/component") != name:
            F.add(f"{name}: portcullis.io/component label missing")
    # dns-tool: the one-shot pod.
    one = [d for d in K.render({"oneshot": "dns-tool"}, "templates/oneshot.yaml") if d.get("kind") == "Pod"]
    if not one:
        F.add("dns-tool: no one-shot pod (templates/oneshot.yaml)")
    else:
        c = one[0]["spec"]["containers"][0]
        if c["command"] != comp["services"]["dns-tool"]["entrypoint"]:
            F.add(f"dns-tool: command {c['command']} != compose entrypoint")
        if c["image"] != imgs.get("dns-tool"):
            F.add("dns-tool: image isn't images.dns-tool")


def check_chart_images(comp, docs):
    """K1: compose is the one source of the chart's image pins. The CLI's
    map (kube_image_pins, read from docker-compose.yml at render time) has
    exactly the compose services that exist on Kubernetes plus
    kube-images.json's Kubernetes-only images; each third-party pin is
    compose's own line; and every image a pod of the chart runs (plain and
    HA) is one of that map's, resolved to a digest — nodeadm's aside (its
    own value, nodeadm.image)."""
    pins = K.image_pins()
    kext = json.loads((K.CHART / "kube-images.json").read_text())["images"]
    absent = {"socket-proxy-traefik", "socket-proxy-hub", "mail", "mailctl", "mail-resolver", "mail-cert"}
    want = {n for n in comp["services"] if n not in absent} | set(kext)
    for k in sorted(set(pins) ^ want):
        F.add(f"images.{k}: {'not a compose service or a kube-images.json entry' if k in pins else 'missing from the CLI image map (kube_image_pins)'}")
    for k in sorted(set(kext) & set(comp["services"]) - {"postgres"}):
        F.add(f"kube-images.json: {k} is a compose service (only postgres, CloudNativePG's, is replaced there)")
    for k, ref in sorted(pins.items()):
        if k in kext:
            if ref != kext[k]:
                F.add(f"images.{k}: {ref} is not kube-images.json's {kext[k]}")
            continue
        svc = comp["services"].get(k, {})
        img = svc.get("image", "")
        if "build" in svc or img.startswith("portcullis-"):
            want = {"tag_ref": f"ghcr.io/porelli/portcullis-{img[len('portcullis-'):] if img else k}:edge"}
        elif img.startswith("${"):
            want = {"tag_ref": interp(img)}
        else:
            want = interp(img)
        if ref != want:
            F.add(f"images.{k}: {ref} is not docker-compose.yml's image ({want})")
    vals = K.images_values()["images"]
    allowed = set(vals.values())
    ha = K.render(yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text()))
    for label, rendered in (("plain", docs), ("ha", ha)):
        for name, _ns, _labels, spec, _ann in K.pod_specs(rendered):
            for c in spec.get("initContainers", []) + spec.get("containers", []) + spec.get("ephemeralContainers", []):
                img = c.get("image", "")
                if name == "nodeadm" and c["name"] == "nodeadm":
                    continue
                if img not in allowed:
                    F.add(f"{label}: {name}/{c['name']} runs {img}, which isn't one of the CLI image map's (compose / kube-images.json)")
                elif "@sha256:" not in img:
                    F.add(f"{label}: {name}/{c['name']} runs {img} without a digest")


def check_helper_images(comp, docs):
    """K.CLI_IMAGES (pyhelper): a compose service only for its build and
    image name (profile tools, no network, no volume, nothing published),
    an images.<svc> entry the CLI resolves for its helper pods, and no
    chart workload of its own."""
    imgs = K.images_values()["images"]
    running = {name for name, _ns, _labels, _spec, _ann in K.pod_specs(docs)}
    for name in sorted(K.CLI_IMAGES):
        svc = comp["services"].get(name)
        if svc is None:
            F.add(f"{name}: not a compose service (K.CLI_IMAGES)")
            continue
        if not imgs.get(name):
            F.add(f"{name}: no images.{name} (the CLI's helper pods resolve it: kube.sh _kube_image_of)")
        if svc.get("profiles") != ["tools"] or svc.get("network_mode") != "none":
            F.add(f"{name}: compose profiles {svc.get('profiles')} / network_mode {svc.get('network_mode')} != [tools] / none")
        for key in ("volumes", "networks", "ports", "labels", "environment", "env_file", "secrets"):
            if svc.get(key):
                F.add(f"{name}: compose {key} on a helper image")
        if name in running:
            F.add(f"{name}: the chart runs it as a workload (it is only the CLI's helper-pod image)")


def count_binds(comp):
    n = 0
    for name, svc in comp["services"].items():
        for v in svc.get("volumes", []):
            if isinstance(v, str) and (v.startswith(".") or v.startswith("${PORTCULLIS_ENGINE")) and "docker.sock" not in v:
                n += 1
    return n


# ── routers ──

DOCKER_TO_K8S = {
    "portcullis-auth": "portcullis-auth@file", "portcullis-auth-ext": "portcullis-auth-ext@file",
    "portcullis-groups": "portcullis-groups@file", "portcullis-groups-vpn": "portcullis-groups-vpn@file",
    "portcullis-public-guard": "portcullis-public-guard@file", "portcullis-public-guard-vpn": "portcullis-public-guard-vpn@file",
    "vpn-required-path": "vpn-required-path@file",
    "hub-proxy-secret": "hub-proxy-secret", "hub-cli-proxy-secret": "hub-cli-proxy-secret", "portcullis-auth-console": "portcullis-auth-console",
    "portal-path": "portal-path", "portcullis-signout-guard": "portcullis-signout-guard", "portal-vpn-path": "portal-vpn-path", "directory-redirect": "directory-redirect",
    "auth-root-redirect": "auth-root-redirect",
}


def classes(mode):
    out = subprocess.run(["bash", "-c", f'source "{K.ROOT}/scripts/lib/common.sh" >/dev/null 2>&1; source "{K.ROOT}/scripts/lib/network.sh"; source "{K.ROOT}/scripts/lib/vpn.sh"; vpn_entrypoints {mode} true'],
                         check=True, capture_output=True, text=True).stdout
    return dict(line.split("=", 1) for line in out.split())


def compose_routers(comp, cls):
    routers = {}
    for name, svc in comp["services"].items():
        if name in K.ABSENT:
            continue
        labels = svc.get("labels") or {}
        if isinstance(labels, list):
            labels = dict(x.split("=", 1) for x in labels)
        for k, v in labels.items():
            m = re.match(r"traefik\.http\.routers\.([^.]+)\.(.+)$", k)
            if not m:
                continue
            r = routers.setdefault(m.group(1), {"owner": name})
            val = str(v)
            for key, cv in cls.items():
                val = re.sub(r"\$\{" + key + r":-[^}]*\}", cv, val)
            r[m.group(2)] = interp(val)
    return routers


def compose_ports(comp):
    """{traefik service name: its loadbalancer.server.port} from compose labels."""
    out = {}
    for svc in comp["services"].values():
        labels = svc.get("labels") or {}
        if isinstance(labels, list):
            labels = dict(x.split("=", 1) for x in labels)
        for k, v in labels.items():
            m = re.match(r"traefik\.http\.services\.([^.]+)\.loadbalancer\.server\.port$", k)
            if m:
                out[m.group(1)] = str(v)
    return out


def check_routers(comp):
    for mode in ("apps", "admin", "server"):
        cls = classes(mode)
        vals = {"entrypoints": {"ep": {"core": cls["PORTCULLIS_EP_CORE"], "admin": cls["PORTCULLIS_EP_ADMIN"], "enrol": cls["PORTCULLIS_EP_ENROL"]},
                                "web": {"core": cls["PORTCULLIS_WEB_CORE"], "admin": cls["PORTCULLIS_WEB_ADMIN"], "enrol": cls["PORTCULLIS_WEB_ENROL"]}},
                "vpn": {"mode": mode}}
        docs = K.render(vals)
        irs = {d["metadata"]["name"]: d for d in K.by_kind(docs, "IngressRoute")}
        cr = compose_routers(comp, cls)
        for rname, r in sorted(cr.items()):
            ir = irs.get(rname)
            if not ir:
                F.add(f"router {rname} ({r['owner']}): no IngressRoute")
                continue
            want_ep = r.get("entrypoints", "websecure").split(",")
            if ir["spec"]["entryPoints"] != want_ep:
                F.add(f"vpn mode {mode}: router {rname} entrypoints {ir['spec']['entryPoints']} != compose {want_ep}")
            route = ir["spec"]["routes"][0]
            want_rule = r["rule"].replace("ci.example.org", "ci.example.org")
            if route["match"] != interp(want_rule).replace("portcullis.local", "ci.example.org"):
                F.add(f"router {rname}: rule {route['match']!r} != compose {r['rule']!r}")
            # Core routes rank above every app route on Kubernetes: 10000 +
            # compose's priority (else Traefik's default len(rule)).
            want_prio = 10000 + (int(r["priority"]) if r.get("priority") else len(route["match"]))
            if route.get("priority") != want_prio:
                F.add(f"router {rname}: priority {route.get('priority')} != 10000 + compose's {r.get('priority') or 'len(rule)'} ({want_prio})")
            want_mw = []
            for mw in [x for x in r.get("middlewares", "").split(",") if x]:
                base, _, prov = mw.partition("@")
                want_mw.append(DOCKER_TO_K8S.get(base, mw) if prov == "docker" else mw)
            got_mw = [m["name"] for m in route.get("middlewares", [])]
            if got_mw != want_mw:
                F.add(f"router {rname}: middlewares {got_mw} != compose {want_mw}")
            svc = r.get("service", rname)
            gs = route["services"][0]["name"]
            # Core backends are file-provider services core-<service>-<port>@file
            # (the IngressRoutes live in the edge namespace): compare the
            # service and the compose port.
            m = re.match(r"^core-(.+)-([0-9]+)@file$", gs)
            if m:
                gs = m.group(1)
                want_port = compose_ports(comp).get(svc)
                if want_port and m.group(2) != want_port:
                    F.add(f"router {rname}: port {m.group(2)} != compose {want_port}")
            elif not gs.endswith("@internal"):
                F.add(f"router {rname}: service {gs} isn't a core-<service>-<port>@file or @internal service")
            if gs != svc and not (svc in ("hub-people", "hub-cli") and gs == "hub") and not (svc == rname and gs == r["owner"]) \
               and not (svc == "grafana-metrics" and gs == "grafana"):
                F.add(f"router {rname}: service {gs} != compose {svc}")
            # compose's `tls.options: default` (Traefik's default, contract
            # §5) is an IngressRoute with tls but no tls.options there.
            ir_tls = ir["spec"].get("tls")
            want_opt = r.get("tls.options")
            got_opt = (ir_tls or {}).get("options", {}).get("name") if isinstance(ir_tls, dict) else None
            if not isinstance(ir_tls, dict) or got_opt != (None if want_opt == "default" else want_opt):
                F.add(f"router {rname}: tls options {ir_tls} != compose {want_opt}")
        for extra in sorted(set(irs) - set(cr) - {"kcinternal", "kcinternal-logout", "portcullis-node"}):
            F.add(f"IngressRoute {extra}: no compose router")


def check_traefik(comp, docs):
    c = K.deployments(docs)["traefik"]["spec"]["template"]["spec"]["containers"][0]
    env = {e["name"]: e.get("value") for e in c["env"]}
    ce = comp["services"]["traefik"]["environment"]
    for ep in ("WEBSECURE", "VPNSECURE"):
        k = f"TRAEFIK_ENTRYPOINTS_{ep}_HTTP_MIDDLEWARES"
        if env.get(k) != ce.get(k):
            F.add(f"traefik: {k} {env.get(k)} != compose {ce.get(k)}")
    for ep in ("WEBSECURE", "VPNSECURE", "KCINTERNAL"):
        if env.get(f"TRAEFIK_ENTRYPOINTS_{ep}_HTTP_MIDDLEWARES") != "strip-client-forwarded@file":
            F.add(f"traefik: entrypoint {ep} doesn't run strip-client-forwarded@file first")
        if env.get(f"TRAEFIK_ENTRYPOINTS_{ep}_HTTP_ALIASHEADERSSTRATEGY") != "delete":
            F.add(f"traefik: entrypoint {ep} keeps header aliases")
    for k, v in env.items():
        if re.search(r"FORWARDEDHEADERS|PROXYPROTOCOL_INSECURE", k):
            F.add(f"traefik: {k} must never be set")
    # K14: one CRD bundle, versionless so a Traefik bump needs no rename;
    # its CONTENT is held to upstream's file at the compose Traefik version
    # by .github/ci/unit-tests-kube-static.sh (network).
    crds = sorted(p.name for p in (K.CHART / "crds").glob("*.yaml"))
    if crds != ["traefik.yaml"]:
        F.add(f"charts/portcullis/crds: {crds} != [traefik.yaml] (K14)")


PUB_DIRS = ("/hub-data", "/vpn-doc")


def published_problems(docs):
    """Contract §4 "On Kubernetes: published documents", against the rows of
    tests/published_docs.json (the Hub's byte copy): the eight objects
    rendered empty (no key) and kept; every reader mounts its rows through
    ONE projected volume per directory, read-only, never subPath, each
    object exactly once with items [its key, .rev → .rev-<doc>] at the
    row's mode and optional: true; the Secret's reader has the row's
    fsGroup; no reader mounts the Hub's PVCs there; every reader has the
    portcullis-bin init container (the Hub's image) and /portcullis-bin
    read-only in its container; no other pod projects a pub-* object."""
    out = []
    rows = json.loads((K.ROOT / "tests" / "published_docs.json").read_text())
    # The chart renders from its own byte copy: both are the Hub's file.
    if (K.CHART / "files" / "published_docs.json").read_bytes() != (K.ROOT / "tests" / "published_docs.json").read_bytes():
        out.append("charts/portcullis/files/published_docs.json differs from tests/published_docs.json (both are byte copies of the Hub's)")
    objs = {(d["kind"], d["metadata"]["name"]): d for d in docs if d.get("kind") in ("ConfigMap", "Secret")
            and d["metadata"]["name"].startswith("pub-")}
    want = {("Secret" if r["kind"] == "secret" else "ConfigMap", r["object"]) for r in rows}
    if set(objs) != want:
        out.append(f"published objects {sorted(objs)} != published_docs.json {sorted(want)}")
    for (kind, name), d in objs.items():
        if d.get("data") or d.get("stringData") or d.get("binaryData"):
            out.append(f"{kind} {name}: rendered with keys (the chart creates it empty; the Hub writes the document and .rev)")
        if (d["metadata"].get("annotations") or {}).get("helm.sh/resource-policy") != "keep":
            out.append(f"{kind} {name}: not helm.sh/resource-policy: keep")
    readers = sorted({x for r in rows for x in r["readers"]})
    hub_img = K.images_values()["images"]["hub"]
    pods = {n: sp for n, _, _, sp, _ in K.pod_specs(docs)}
    for name, sp in sorted(pods.items()):
        vols = {v["name"]: v for v in sp.get("volumes", [])}
        projected = {s_.get(k, {}).get("name") for v in vols.values() for s_ in v.get("projected", {}).get("sources", []) for k in ("configMap", "secret")}
        projected |= {(v.get("configMap") or {}).get("name") for v in vols.values()} | {(v.get("secret") or {}).get("secretName") for v in vols.values()}
        if name not in readers:
            if any(str(x).startswith("pub-") for x in projected):
                out.append(f"{name}: mounts a published document but isn't its reader")
            continue
        mine = [r for r in rows if name in r["readers"]]
        c = sp["containers"][0]
        for d_ in PUB_DIRS:
            rs = [r for r in mine if r["mount"] == d_]
            ms = [m for c_ in sp["containers"] for m in c_.get("volumeMounts", []) if m["mountPath"] == d_ or m["mountPath"].startswith(d_ + "/")]
            if not rs:
                if ms:
                    out.append(f"{name}: mounts {d_} without a document there")
                continue
            if len(ms) != 1 or ms[0]["mountPath"] != d_ or "subPath" in ms[0] or "subPathExpr" in ms[0] or ms[0].get("readOnly") is not True:
                out.append(f"{name}: {d_} must be one read-only mount of the whole projected volume, never subPath: {ms}")
                continue
            v = vols.get(ms[0]["name"], {})
            if set(v) != {"name", "projected"}:
                out.append(f"{name}: {d_} is {sorted(set(v) - {'name'})}, not a projected volume (never the Hub's PVC)")
                continue
            got = {}
            for src in v["projected"]["sources"]:
                (k, o), = src.items()
                got.setdefault(o["name"], []).append((k, o))
            if sorted(got) != sorted(r["object"] for r in rs):
                out.append(f"{name}: {d_} projects {sorted(got)} != its rows {sorted(r['object'] for r in rs)}")
            for r in rs:
                srcs = got.get(r["object"], [])
                if len(srcs) != 1:
                    continue
                k, o = srcs[0]
                mode = int(r["mode"], 8)
                if r["rev_path"] != f"{d_}/.rev-{r['doc']}":
                    out.append(f"published_docs.json {r['doc']}: rev_path {r['rev_path']} (want {d_}/.rev-{r['doc']})")
                items = [{"key": r["key"], "path": r["key"], "mode": mode}, {"key": ".rev", "path": r["rev_path"][len(d_) + 1:], "mode": mode}]
                if k != ("secret" if r["kind"] == "secret" else "configMap") or o.get("items") != items \
                        or o.get("optional") is not r["optional"] or set(o) != {"name", "items", "optional"}:
                    out.append(f"{name}: {r['object']} projected as {k} {o} (want items {items}, optional {r['optional']})")
                if r["fs_group"] is not None and sp.get("securityContext", {}).get("fsGroup") != r["fs_group"]:
                    out.append(f"{name}: fsGroup {sp.get('securityContext', {}).get('fsGroup')} (reads {r['object']}: fs_group {r['fs_group']})")
        inits = [i for i in sp.get("initContainers", []) if i["name"] == "portcullis-bin"]
        binm = [m for m in c.get("volumeMounts", []) if m["mountPath"] == "/portcullis-bin"]
        if len(inits) != 1 or inits[0]["image"] != hub_img \
                or inits[0].get("command") != ["/usr/local/bin/hub", "seed-self", "/portcullis-bin"] \
                or [(m["mountPath"], m.get("readOnly", False)) for m in inits[0].get("volumeMounts", [])] != [("/portcullis-bin", False)]:
            out.append(f"{name}: no portcullis-bin init container with the Hub's image copying hub to /portcullis-bin")
        elif len(binm) != 1 or binm[0].get("readOnly") is not True or "emptyDir" not in vols.get(binm[0]["name"], {}) \
                or binm[0]["name"] != inits[0]["volumeMounts"][0]["name"]:
            out.append(f"{name}: /portcullis-bin isn't the init container's emptyDir, read-only in {c['name']}")
    for r in readers:
        if r not in pods:
            out.append(f"reader {r}: no pod rendered")
    return out


def check_published():
    for label, extra in (("", None), ("ha: ", {"ha": {"enabled": True}}), ("ha: ", {"ha": {"enabled": True, "gateReplicas": 2}})):
        for p in published_problems(K.render(extra)):
            F.add(f"{label}{p}")
    # The check bites: a subPath, a PVC, a missing optional, a stray reader.
    import copy as _c
    base = K.render({"ha": {"enabled": True}})
    if published_problems(base):
        return  # reported above; the mutations need a passing chart

    def pod(docs, n):
        return next(sp for nm, _, _, sp, _ in K.pod_specs(docs) if nm == n)

    def subpath(d):
        m = next(m for m in pod(d, "group-gate")["containers"][0]["volumeMounts"] if m["mountPath"] == "/hub-data")
        m["subPath"] = "group-gate-policy.json"

    def pvc(d):
        v = next(v for v in pod(d, "keycloak")["volumes"] if v["name"] == "hub-data")
        v.pop("projected")
        v["persistentVolumeClaim"] = {"claimName": "hub-data", "readOnly": True}

    def required(d):
        v = next(v for v in pod(d, "mcp-gate")["volumes"] if v["name"] == "hub-data")
        v["projected"]["sources"][0][next(iter(v["projected"]["sources"][0]))]["optional"] = False

    def stray(d):
        pod(d, "lldap")["volumes"].append({"name": "x", "projected": {"sources": [{"configMap": {"name": "pub-vpn"}}]}})

    def nobin(d):
        sp = pod(d, "wg")
        sp["initContainers"] = []

    for what, mut in (("a subPath", subpath), ("a reader on the Hub's PVC", pvc), ("a required source", required),
                      ("a non-reader projecting pub-vpn", stray), ("a reader without portcullis-bin", nobin)):
        d = _c.deepcopy(base)
        mut(d)
        if not published_problems(d):
            F.add(f"published_problems misses {what} (mutation test)")


NODE_PATHS = ["/node/join.sh", "/node/nodeagent-amd64", "/node/nodeagent-arm64", "/node/v1/nonce", "/node/v1/enrol",
              "/node/v1/join", "/node/v1/renew", "/node/v1/renew/confirm", "/node/v1/cut-list",
              "/node/hostcare-amd64", "/node/hostcare-arm64", "/node/v1/hostcare", "/node/v1/hostcare/status",
              "/node/v1/hostcare/maintenance", "/node/v1/hostcare/off"]
ACME_ENV = re.compile(r"^(TRAEFIK_CERTIFICATESRESOLVERS_|TRAEFIK_ENTRYPOINTS_(WEBSECURE|VPNSECURE)_HTTP_TLS_|CF_|GCE_|PORKBUN_|AWS_|DO_|HETZNER_)")


def check_ha():
    """Task 19, HA against the plain chart (compose's form on Kubernetes):
    "ha: wg-people externalTrafficPolicy Cluster" (Local without HA); the
    Traefik DaemonSet has the Deployment's environment minus the ACME
    resolver and the DNS credentials (no ACME in HA), hostPort 80 / 443 on
    web / websecure; the Keycloak routers (and kcinternal) end with
    core-retry@file in HA only, no other router has it (not the single Hub:
    review M6); traefik-dynamic's core-retry is 3 attempts, the Keycloak
    services alone have the passive health check and the fast dial,
    Keycloak's servers its replicas by name;
    router portcullis-node (nodeadm on, both modes) is the main domain's
    exact /node/ paths with rate-limit@file to the edge Service
    portcullis-node:8080."""
    vals = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    ha, plain = K.render(vals), K.render()
    svc = lambda docs, n: next(s for s in K.by_kind(docs, "Service") if s["metadata"]["name"] == n)
    if svc(ha, "wg-people")["spec"].get("externalTrafficPolicy") != "Cluster":
        F.add("ha: wg-people externalTrafficPolicy Cluster (contract §16.1: a handshake through any ingress node)")
    if svc(plain, "wg-people")["spec"].get("externalTrafficPolicy") != "Local":
        F.add("wg-people externalTrafficPolicy Local without HA")
    tr = lambda docs, k: next(d for d in docs if d.get("kind") == k and d["metadata"]["name"] == "traefik")["spec"]["template"]["spec"]["containers"][0]
    ce, he = tr(plain, "Deployment"), tr(ha, "DaemonSet")
    want = {e["name"]: e for e in ce["env"] if not ACME_ENV.match(e["name"])}
    # The forwardAuth loopback entrypoints (Task 33b ruling (a)): HA only,
    # 127.0.0.1 only, trusted from 127.0.0.1/32 only, nothing appended to
    # X-Forwarded-For.
    for ep, port in AUTHLOOP_EPS.items():
        for k, v in ((f"{ep.upper()}_ADDRESS", f"127.0.0.1:{port}"), (f"{ep.upper()}_FORWARDEDHEADERS_TRUSTEDIPS", "127.0.0.1/32"),
                     (f"{ep.upper()}_FORWARDEDHEADERS_NOTAPPENDXFORWARDEDFOR", "true")):
            want[f"TRAEFIK_ENTRYPOINTS_{k}"] = {"name": f"TRAEFIK_ENTRYPOINTS_{k}", "value": v}
    if any(e["name"].startswith(("TRAEFIK_ENTRYPOINTS_AUTH",)) for e in ce["env"]):
        F.add("traefik: a forwardAuth loopback entrypoint without ha.enabled")
    if {e["name"]: e for e in he["env"]} != want:
        F.add(f"ha: traefik's environment differs from the Deployment's beyond the ACME resolver: {sorted(set(e['name'] for e in he['env']) ^ set(want))}")
    if any(p.get("containerPort") in AUTHLOOP_EPS.values() for p in he["ports"] + ce["ports"]):
        F.add("traefik: a forwardAuth loopback port is a container port")
    for label, docs in (("ha: ", ha), ("", plain)):
        for sv in K.by_kind(docs, "Service"):
            if any(p.get("targetPort") in AUTHLOOP_EPS.values() or p.get("port") in AUTHLOOP_EPS.values() for p in sv["spec"].get("ports", [])):
                F.add(f"{label}Service {sv['metadata']['name']} names a forwardAuth loopback port")
        for np_ in K.by_kind(docs, "NetworkPolicy"):
            for rule in np_["spec"].get("ingress", []) + np_["spec"].get("egress", []):
                if any(pp.get("port") in AUTHLOOP_EPS.values() for pp in rule.get("ports", []) or []):
                    F.add(f"{label}NetworkPolicy {np_['metadata']['name']} allows a forwardAuth loopback port")
    hp = {p["name"]: p.get("hostPort") for p in he["ports"]}
    if hp != {"web": 80, "websecure": 443, "kcinternal": None, "vpnsecure": None, "ping": None, "metrics": None}:
        F.add(f"ha: traefik hostPorts {hp} (web 80, websecure 443 only)")
    # Not the single Hub (review M6); Task 36 ruling R36-1: the gates too.
    retry_svcs = ("keycloak", "group-gate", "forward-auth")
    for label, docs in (("ha: ", ha), ("", plain)):
        for ir in K.by_kind(docs, "IngressRoute"):
            r = ir["spec"]["routes"][0]
            mws = [m["name"] for m in r.get("middlewares", [])]
            svcname = r["services"][0]["name"]
            want_retry = bool(label) and (ir["metadata"]["name"] == "kcinternal" or any(svcname.startswith(f"core-{s}-") for s in retry_svcs))
            if ("core-retry@file" in mws) != want_retry or (want_retry and mws[-1] != "core-retry@file"):
                F.add(f"{label}router {ir['metadata']['name']}: middlewares {mws} ({'last core-retry@file' if want_retry else 'no core-retry@file'})")
    dyn = next(c for c in ha if c.get("kind") == "ConfigMap" and c["metadata"]["name"] == "traefik-dynamic")
    if dyn["metadata"]["namespace"] != K.INGRESS_NS:
        F.add(f"ha: traefik-dynamic in {dyn['metadata']['namespace']} (Traefik's namespace)")
    http = yaml.safe_load(dyn["data"]["kubernetes.yml"])["http"]
    if http["middlewares"].get("core-retry", {}).get("retry", {}) != {"attempts": 3, "initialInterval": "100ms", "retryNonIdempotentMethod": False}:
        F.add(f"ha: core-retry must be attempts 3, initialInterval 100ms, never a non-idempotent method: {http['middlewares'].get('core-retry')}")
    kc = 3 if vals["ha"].get("nonSmallNodesAtPrimary", 0) >= 3 else 2
    for name, s in http["services"].items():
        lb = s["loadBalancer"]
        hc = name in PASSIVE_SVCS
        if hc != ("passiveHealthCheck" in lb):
            F.add(f"ha: service {name}: passive health check {'missing' if hc else 'unexpected'} (final review I2: only {sorted(PASSIVE_SVCS)})")
        act = name == "core-keycloak-8080" or (name in FAILOVER_SVCS and name not in PASSIVE_SVCS)
        if act != ("healthCheck" in lb):
            F.add(f"ha: service {name}: active health check {'missing' if act else 'unexpected'}")
        want_tr = "core-stream" if name in STREAM_SVCS or any(name.startswith(f"core-{x}-") for x in STREAM_SVCS) else "core-fast"
        if lb.get("serversTransport") != want_tr:
            F.add(f"ha: service {name}: serversTransport {lb.get('serversTransport')} (want {want_tr})")
    for name, (ep, url) in {"authloop-forward-auth": ("authfa", f"http://forward-auth.{K.NS}.svc.cluster.local:4180"),
                            "authloop-forward-auth-ext": ("authext", f"http://forward-auth-ext.{K.NS}.svc.cluster.local:4180"),
                            "authloop-group-gate": ("authgate", f"http://group-gate.{K.NS}.svc.cluster.local:8080")}.items():
        lb = http["services"].get(name, {}).get("loadBalancer", {})
        if lb.get("passHostHeader") is not False:
            F.add(f"ha: service {name}: {lb} (want passHostHeader false: the auth service's own Host, as before)")
        if http.get("routers", {}).get(name) != {"entryPoints": [ep], "rule": "PathPrefix(`/`)", "middlewares": ["core-retry"], "service": name}:
            F.add(f"ha: router {name}: {http.get('routers', {}).get(name)} (want entrypoint {ep} only, core-retry)")
    if set(http.get("routers", {})) != {"authloop-forward-auth", "authloop-forward-auth-ext", "authloop-group-gate"}:
        F.add(f"ha: traefik-dynamic routers {sorted(http.get('routers', {}))} (the three loopback routers only)")
    fwd = {n: m["forwardAuth"]["address"] for n, m in http["middlewares"].items() if "forwardAuth" in m}
    fwd.update({m["metadata"]["name"]: m["spec"]["forwardAuth"]["address"] for m in K.by_kind(ha, "Middleware") if "forwardAuth" in m["spec"]})
    for n, a in fwd.items():
        if not any(a == f"http://127.0.0.1:{p}" or a.startswith(f"http://127.0.0.1:{p}/") for p in AUTHLOOP_EPS.values()):
            F.add(f"ha: forwardAuth {n} → {a} (want a loopback entrypoint)")
    pfwd = {n: m["forwardAuth"]["address"] for n, m in yaml.safe_load(next(c for c in plain if c.get("kind") == "ConfigMap" and c["metadata"]["name"] == "traefik-dynamic")["data"]["kubernetes.yml"])["http"]["middlewares"].items() if "forwardAuth" in m}
    if any("127.0.0.1" in a for a in pfwd.values()) or not pfwd:
        F.add(f"forwardAuth without ha.enabled: {pfwd} (the services directly)")
    # Core clients reach the Traefik of their own node first (Task 33b).
    for n in ("traefik", "keycloak-internal"):
        sv_ = next(x for x in K.by_kind(ha, "Service") if x["metadata"]["name"] == n and x["metadata"]["namespace"] == K.INGRESS_NS)
        if sv_["spec"].get("trafficDistribution") != "PreferSameNode":
            F.add(f"ha: Service {n}: trafficDistribution {sv_['spec'].get('trafficDistribution')} (want PreferSameNode)")
    # The Lease holders' API connections (Task 33b, k3d 46325717522 /
    # 46334026526): client-go's HTTP/2 health check shortened.
    for kind, name in (("Deployment", "frontdoor"), ("Deployment", "nodeadm")):
        dep = next((d for d in ha if d.get("kind") == kind and d["metadata"]["name"] == name), None)
        env = {e["name"]: e.get("value") for e in dep["spec"]["template"]["spec"]["containers"][0]["env"]} if dep else {}
        if env.get("HTTP2_READ_IDLE_TIMEOUT_SECONDS") != "3" or env.get("HTTP2_PING_TIMEOUT_SECONDS") != "2":
            F.add(f"ha: {name}: HTTP2_READ_IDLE_TIMEOUT_SECONDS 3 / HTTP2_PING_TIMEOUT_SECONDS 2 ({dep is not None})")
    tr_ = http.get("serversTransports", {})
    if tr_.get("core-fast", {}).get("forwardingTimeouts") != {"dialTimeout": "1s", "idleConnTimeout": "5s", "responseHeaderTimeout": "15s"}:
        F.add(f"ha: serversTransport core-fast {tr_.get('core-fast')} (1s dial, 5s idle, 15s response headers)")
    if tr_.get("core-stream", {}).get("forwardingTimeouts") != {"dialTimeout": "1s", "idleConnTimeout": "5s"}:
        F.add(f"ha: serversTransport core-stream {tr_.get('core-stream')} (1s dial, 5s idle, no response-header timeout)")
        if name in ("core-keycloak-8080", "core-keycloak-internal-8080") and [x["url"] for x in lb["servers"]] != [f"http://keycloak-{i}.keycloak-pods.{K.NS}.svc.cluster.local:8080" for i in range(kc)]:
            F.add(f"ha: {name} servers {lb['servers']} (Keycloak's {kc} replicas by name)")
    yp = yaml.safe_load(next(c for c in plain if c.get("kind") == "ConfigMap" and c["metadata"]["name"] == "traefik-dynamic")["data"]["kubernetes.yml"])["http"]
    if "core-retry" in yp["middlewares"] or "serversTransports" in yp or "routers" in yp \
            or any("passiveHealthCheck" in s["loadBalancer"] or "healthCheck" in s["loadBalancer"] or "serversTransport" in s["loadBalancer"] for s in yp["services"].values()):
        F.add("retry / passive health checks / transports / loopback routers without ha.enabled")
    want_rule = f"Host(`{K.domain()}`) && (" + " || ".join(f"Path(`{p}`)" for p in NODE_PATHS) + ")"
    for label, docs in (("ha: ", ha), ("", K.render({"nodeadm": vals["nodeadm"]}))):
        irs = [d for d in K.by_kind(docs, "IngressRoute") if d["metadata"]["name"] == "portcullis-node"]
        if len(irs) != 1:
            F.add(f"{label}router portcullis-node: {len(irs)} rendered")
            continue
        r = irs[0]["spec"]["routes"][0]
        if r["match"] != want_rule or [m["name"] for m in r.get("middlewares", [])] != ["rate-limit@file"] \
                or r["services"] != [{"name": "portcullis-node", "kind": "Service", "port": 8080}] \
                or irs[0]["spec"]["entryPoints"] != ["websecure", "vpnsecure"] or irs[0]["spec"].get("tls") != {"domains": [{"main": K.domain()}]}:
            F.add(f"{label}router portcullis-node: {irs[0]['spec']} (want {want_rule}, rate-limit@file, portcullis-node:8080, tls: the apex's domains, no resolver, no options)")
        es = [s for s in K.by_kind(docs, "Service") if s["metadata"]["name"] == "portcullis-node"]
        if len(es) != 1 or es[0]["metadata"]["namespace"] != K.EDGE_NS or es[0]["spec"].get("externalName") != "nodeadm.portcullis-nodeadm.svc.cluster.local":
            F.add(f"{label}the edge Service portcullis-node must be ExternalName nodeadm.portcullis-nodeadm.svc.cluster.local")
    if [d for d in K.by_kind(plain, "IngressRoute") if d["metadata"]["name"] == "portcullis-node"]:
        F.add("router portcullis-node without nodeadm.enabled")


# Task 36 ruling R36-1 (VM run 46807230105 ha_vm_lose_small, k3d
# ha_ldap_node_cut): a lost node's gate pods stay endpoints for ~40 s, so in
# HA with 2 replicas or more Traefik reaches the gates by replica name
# (<c>-<i>.<c>-pods, the StatefulSet's headless Service), each service with
# a passive health check (a server that fails is out for 10 s,
# then back), behind core-retry; a single replica (and every non-HA render)
# keeps the one ClusterIP server and no check, so a service never has zero
# servers. All servers out = Traefik's 503, which the forwardAuth
# middlewares answer as a denial (never a bypass: traefik-authloop.sh 5).
FAILOVER_SVCS = {"core-group-gate-8080": ("group-gate", 8080), "group-gate": ("group-gate", 8080),
                 "authloop-group-gate": ("group-gate", 8080),
                 "core-forward-auth-4180": ("forward-auth", 4180), "authloop-forward-auth": ("forward-auth", 4180),
                 "forward-auth-ext": ("forward-auth-ext", 4180), "authloop-forward-auth-ext": ("forward-auth-ext", 4180)}
# One failure ejects (Task 36 ruling R36-5, traefik-authloop.sh 5: with 3
# failures to eject, two of Keycloak's three replicas failing fast could
# take all 3 of a request's attempts): out for 10 s, then tried again.
FAILOVER_HC = {"failureWindow": "10s", "maxFailedAttempts": 1}
# Final review I2/I3 (measured on the pinned images: the HA plan's
# review-fixes-report.md): an unauthenticated client makes oauth2-proxy
# answer 500 (/oauth2/callback, with or without a state), group-gate 501
# (every method but GET) and Keycloak 500 (a form POST with a broken
# %-escape or a cut multipart body, on every form endpoint, the machine ones
# too), and Traefik counts every answer >= 500 against the server. So the
# passive check judges only the services no unauthenticated request reaches
# with a 5xx: the forwardAuth loopback (Traefik's forwardAuth sends a GET;
# oauth2-proxy's /oauth2/auth answers 401) and Keycloak's kcinternal
# back-channel (the internal clients only). The browser-facing services keep
# their replicas by name, core-fast's 1 s dial and core-retry, and eject a
# dead replica by an active check of its own health path instead (retry
# alone measured 16 of 60 concurrent requests failed with two of three
# replicas gone), which no client's request can fail.
PASSIVE_SVCS = {"authloop-forward-auth", "authloop-forward-auth-ext", "authloop-group-gate", "core-keycloak-internal-8080"}
ACTIVE_PATHS = {"group-gate": "/healthz", "forward-auth": "/ping", "forward-auth-ext": "/ping",
                "keycloak": "/realms/portcullis/.well-known/openid-configuration"}


def active_hc(comp):
    return {"path": ACTIVE_PATHS[comp], "interval": "2s", "timeout": "1s"}


# R36-7b: Keycloak's machine endpoints (token, introspect, revoke, certs,
# userinfo, CIBA, device; every .well-known) keep JSON answers: an HA-only
# router at priority 3 (above keycloak's 1, below keycloak-resources' 5 and
# the console's 10, which keeps /realms/master behind its gate) without
# keycloak-unavailable@file.
KC_MACHINE_PATHS = ["token", "token/introspect", "revoke", "certs", "userinfo", "ext/ciba/auth", "auth/device"]
KC_BROWSER_PATHS = ["/realms/portcullis/protocol/openid-connect/auth", "/realms/portcullis/login-actions/authenticate",
                    "/realms/portcullis/protocol/openid-connect/logout", "/realms/portcullis/account", "/"]
KC_NOT_MACHINE = ["/realms/portcullis/protocol/openid-connect/tokenx", "/realms/portcullis/protocol/openid-connect/token/x",
                  "/realms/portcullis/protocol/openid-connect/auth/devicex", "/x/realms/portcullis/protocol/openid-connect/token",
                  "/realms/a/b/protocol/openid-connect/token", "/realms/portcullis/.well-known"]


def rule_matches(rule: str, host: str, path: str) -> bool:
    """A Traefik v3 rule (Host, Path, PathPrefix, PathRegexp, &&, ||,
    parentheses) evaluated for host and path."""
    toks = re.findall(r"(Host|PathPrefix|PathRegexp|Path)\(`([^`]*)`\)|(&&|\|\||\(|\))", rule)
    out = []
    for fn, arg, op in toks:
        if op:
            out.append({"&&": " and ", "||": " or ", "(": "(", ")": ")"}[op])
        else:
            v = {"Host": host == arg, "Path": path == arg, "PathPrefix": path.startswith(arg),
                 "PathRegexp": re.search(arg, path) is not None}[fn]
            out.append(str(v))
    return bool(eval("".join(out), {"__builtins__": {}}))  # noqa: S307 — only True/False/and/or/()


def route_winner(docs, host: str, path: str, ep: str = "websecure"):
    best = None
    for ir in K.by_kind(docs, "IngressRoute"):
        if ep not in ir["spec"]["entryPoints"]:
            continue
        r = ir["spec"]["routes"][0]
        if rule_matches(r["match"], host, path) and (best is None or r["priority"] > best[1]["priority"]):
            best = (ir, r)
    return best


# enroll's static invite files (enroll/src/assets.rs ASSETS) are the only
# enroll.<domain> paths on the general rate limit (router
# enroll-invite-assets, exact Path()s); every other path there, the invite
# pages included, stays on enroll-invite's rate-limit-auth (fail closed).
INVITE_NOT_ASSETS = ["/invite/", "/invite/authorize", "/invite/" + "a" * 43, "/invite/_assets", "/invite/_assets/",
                     "/invite/_assets/nope.css", "/invite/_assets/fonts/", "/invite/_assets/fonts/OFL.txt",
                     "/invite/_assets/portcullis-base.css/x", "/invite/_assets/../x", "/invite/_assets//portcullis-base.css",
                     "/invite/_assets/PORTCULLIS-BASE.CSS", "/invite/x/_assets/portcullis-base.css"]


def enroll_asset_paths():
    src = (K.ROOT / "enroll" / "src" / "assets.rs").read_text()
    block = re.search(r"pub const ASSETS: \[Asset; (\d+)\] = \[(.*?)\n\];", src, re.S)
    names = re.findall(r'name: "([^"]+)"', block.group(2)) if block else []
    if not block or len(names) != int(block.group(1)) or not names:
        F.add("enroll/src/assets.rs: no readable ASSETS list")
    return ["/invite/_assets/" + n for n in names]


def invite_assets_problems(routers, host, assets):
    """routers: [(name, rule, priority, [middlewares])] of one side (compose
    or the chart). The winner of each enroll path, by rule_matches and
    priority as route_winner, and the assets router's rule shape."""
    out = []
    by = {r[0]: r for r in routers}
    inv, ast = by.get("enroll-invite"), by.get("enroll-invite-assets")
    if not inv or not ast:
        return [f"routers enroll-invite / enroll-invite-assets missing ({sorted(by)})"]
    want_mw = ["rate-limit@file" if m == "rate-limit-auth@file" else m for m in inv[3]]
    if "rate-limit-auth@file" not in inv[3] or ast[3] != want_mw:
        out.append(f"enroll-invite-assets middlewares {ast[3]} != enroll-invite's {inv[3]} with rate-limit-auth@file → rate-limit@file")
    toks = re.findall(r"(Host|PathPrefix|PathRegexp|Path)\(`([^`]*)`\)", ast[1])
    paths = [a for f, a in toks if f != "Host"]
    if [f for f, _ in toks if f not in ("Host", "Path")] or sorted(paths) != sorted(assets) or len(set(paths)) != len(paths):
        out.append(f"enroll-invite-assets rule {ast[1]!r}: not exactly Path() of each of enroll's ASSETS {assets}")

    def winner(path):
        best = None
        for r in routers:
            if rule_matches(r[1], host, path) and (best is None or r[2] > best[2]):
                best = r
        return best

    for p in assets:
        w = winner(p)
        if not w or w[0] != "enroll-invite-assets":
            out.append(f"{p}: routed by {w and w[0]}, want enroll-invite-assets (the general rate limit)")
    for p in INVITE_NOT_ASSETS:
        w = winner(p)
        if not w or w[0] != "enroll-invite" or "rate-limit-auth@file" not in w[3]:
            out.append(f"{p}: routed by {w and w[0]} {w and w[3]}, want enroll-invite with rate-limit-auth@file")
    return out


def check_invite_assets(comp, docs):
    assets = enroll_asset_paths()
    cr = compose_routers(comp, {})
    crs = [(n, interp(r.get("rule", "")), int(r["priority"]) if r.get("priority") else len(interp(r.get("rule", ""))),
            [x for x in r.get("middlewares", "").split(",") if x]) for n, r in cr.items() if r.get("rule")]
    for p in invite_assets_problems(crs, "enroll.portcullis.local", assets):
        F.add(f"compose: {p}")

    def chart_routers(ds):
        return [(ir["metadata"]["name"], ir["spec"]["routes"][0]["match"], ir["spec"]["routes"][0]["priority"],
                 [m["name"] for m in ir["spec"]["routes"][0].get("middlewares", [])])
                for ir in K.by_kind(ds, "IngressRoute") if "websecure" in ir["spec"]["entryPoints"]]
    for p in invite_assets_problems(chart_routers(docs), "enroll.ci.example.org", assets):
        F.add(f"chart: {p}")
    # The check bites: a prefix rule, a lower priority, rate-limit-auth kept.
    for label, mut in (("PathPrefix", lambda r: r["spec"]["routes"][0].__setitem__("match", "Host(`enroll.ci.example.org`) && PathPrefix(`/invite/_assets/`)")),
                       ("priority", lambda r: r["spec"]["routes"][0].__setitem__("priority", 10100)),
                       ("limit", lambda r: r["spec"]["routes"][0]["middlewares"][0].__setitem__("name", "rate-limit-auth@file"))):
        d = copy.deepcopy(docs)
        mut(next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "enroll-invite-assets"))
        if not invite_assets_problems(chart_routers(d), "enroll.ci.example.org", assets):
            F.add(f"invite_assets_problems misses a mutated render ({label})")


def auth_root_problems(routers, host, redirects, portal):
    """routers: [(name, rule, priority, [middlewares], [entrypoints])] of one
    side; redirects: {middleware name: (regex, replacement)}. auth.<d>/
    (exactly) goes to the portal (https://<d>/) through keycloak-root's redirect, on every
    entrypoint Keycloak's own router has; the console paths stay on
    keycloak-admin; nothing else on auth.<d> reaches keycloak-root."""
    out = []
    by = {r[0]: r for r in routers}
    root, kc = by.get("keycloak-root"), by.get("keycloak")
    if not root or not kc:
        return [f"routers keycloak-root / keycloak missing ({sorted(by)})"]
    if root[4] != kc[4]:
        out.append(f"keycloak-root entrypoints {root[4]} != keycloak's {kc[4]}")
    red = [m for m in root[3] if m.split("@")[0] == "auth-root-redirect"]
    if len(red) != 1 or redirects.get(red[0].split("@")[0]) != ("^https?://[^/]+(/.*)?$", f"https://{portal}/"):
        out.append(f"keycloak-root middlewares {root[3]}: want one auth-root-redirect to https://{portal}/ (got {redirects.get('auth-root-redirect')})")
    for ep in sorted(set(kc[4])):
        def winner(path):
            best = None
            for r in routers:
                if ep in r[4] and rule_matches(r[1], host, path) and (best is None or r[2] > best[2]):
                    best = r
            return best and best[0]
        if winner("/") != "keycloak-root":
            out.append(f"{ep}: auth.<d>/ answered by {winner('/')}, want keycloak-root")
        for p in ("/admin", "/admin/", "/admin/master/console/", "/realms/master/protocol/openid-connect/auth"):
            if winner(p) not in ("keycloak-admin", "keycloak-admin-vpn", "keycloak-admin-vpn-required"):
                out.append(f"{ep}: {p} answered by {winner(p)}, want the console's router")
        for p in ("/x", "//", "/realms/portcullis/account", "/resources/x", "/oauth2/sign_in", "/oauth2/callback"):
            if winner(p) == "keycloak-root":
                out.append(f"{ep}: {p} answered by keycloak-root (only / is redirected)")
    return out


def check_auth_root(comp, docs):
    """auth.<domain>/ → the portal https://<domain>/ (keycloak-root), never
    Keycloak's /admin/ (the master realm's console login), in compose and
    the chart."""
    cr = compose_routers(comp, {})
    labels = {}
    for svc in comp["services"].values():
        lb = svc.get("labels") or {}
        labels.update(dict(x.split("=", 1) for x in lb) if isinstance(lb, list) else lb)
    reds = {}
    for k, v in labels.items():
        m = re.match(r"traefik\.http\.middlewares\.([^.]+)\.redirectregex\.(regex|replacement)$", k)
        if m:
            # $$ is compose's escaped $ (Traefik sees one).
            reds.setdefault(m.group(1), ["", ""])[1 if m.group(2) == "replacement" else 0] = interp(str(v)).replace("$$", "$")
    crs = [(n, interp(r.get("rule", "")), int(r["priority"]) if r.get("priority") else len(interp(r.get("rule", ""))),
            [x for x in r.get("middlewares", "").split(",") if x], interp(r.get("entrypoints", "websecure")).split(","))
           for n, r in cr.items() if r.get("rule")]
    for p in auth_root_problems(crs, "auth.portcullis.local", {k: tuple(v) for k, v in reds.items()}, "portcullis.local"):
        F.add(f"compose: {p}")
    d = K.domain()

    def chart(ds):
        rs = [(ir["metadata"]["name"], ir["spec"]["routes"][0]["match"],
               ir["spec"]["routes"][0].get("priority", len(ir["spec"]["routes"][0]["match"])),
               [m["name"] for m in ir["spec"]["routes"][0].get("middlewares", [])], ir["spec"]["entryPoints"])
              for ir in K.by_kind(ds, "IngressRoute")]
        reds = {m["metadata"]["name"]: (m["spec"]["redirectRegex"].get("regex"), m["spec"]["redirectRegex"].get("replacement"))
                for m in K.by_kind(ds, "Middleware") if "redirectRegex" in m.get("spec", {})}
        return auth_root_problems(rs, f"auth.{d}", reds, d)
    for p in chart(docs):
        F.add(f"chart: {p}")
    # The check bites: a prefix rule, the priority under keycloak's, another target.
    for label, mut in (("PathPrefix", lambda ds: next(x for x in ds if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "keycloak-root")
                        ["spec"]["routes"][0].__setitem__("match", f"Host(`auth.{d}`) && PathPrefix(`/`)")),
                       ("priority", lambda ds: next(x for x in ds if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "keycloak-root")
                        ["spec"]["routes"][0].__setitem__("priority", 10000)),
                       ("target", lambda ds: next(x for x in ds if x.get("kind") == "Middleware" and x["metadata"]["name"] == "auth-root-redirect")
                        ["spec"]["redirectRegex"].__setitem__("replacement", f"https://auth.{d}/admin/"))):
        ds = copy.deepcopy(docs)
        mut(ds)
        if not chart(ds):
            F.add(f"auth_root_problems misses a mutated render ({label})")


MIN_READY_S = 15
KC_UNAVAILABLE = {"errors": {"status": ["502-504"], "service": "core-group-gate-8080", "query": "/signin-unavailable"}}


def failover_problems(docs, ha, replicas):
    """R36-1 on one render (ha, the gates' replicas)."""
    out, tag = [], f"{'ha' if ha else 'plain'} (gate replicas {replicas})"
    dyn = next(c for c in docs if c.get("kind") == "ConfigMap" and c["metadata"]["name"] == "traefik-dynamic")
    http = yaml.safe_load(dyn["data"]["kubernetes.yml"])["http"]
    per = ha and replicas >= 2
    for name, lbs in http["services"].items():
        if not lbs["loadBalancer"].get("servers"):
            out.append(f"{tag}: service {name} has no server")
    for name, (comp, port) in FAILOVER_SVCS.items():
        lb = http["services"].get(name, {}).get("loadBalancer")
        if lb is None:
            if ha or not name.startswith("authloop-"):
                out.append(f"{tag}: service {name} missing")
            continue
        urls = [x["url"] for x in lb.get("servers", [])]
        want = ([f"http://{comp}-{i}.{comp}-pods.{K.NS}.svc.cluster.local:{port}" for i in range(replicas)] if per
                else [f"http://{comp}.{K.NS}.svc.cluster.local:{port}"])
        if urls != want:
            out.append(f"{tag}: service {name} servers {urls} (want {want})")
        want_p = FAILOVER_HC if per and name in PASSIVE_SVCS else None
        want_a = active_hc(comp) if per and name not in PASSIVE_SVCS else None
        if lb.get("passiveHealthCheck") != want_p:
            out.append(f"{tag}: service {name} passiveHealthCheck {lb.get('passiveHealthCheck')} (want {want_p}: "
                       "only where no unauthenticated request gets a 5xx, never on a lone server)")
        if lb.get("healthCheck") != want_a:
            out.append(f"{tag}: service {name} healthCheck {lb.get('healthCheck')} (want {want_a})")
    # Keycloak too (Task 36 ruling R36-5): its replicas by name with the
    # passive check, its routes (and kcinternal) ending with core-retry,
    # which replays no non-idempotent method; a failed lookup of a replica's
    # name is a dial failure the retry moves on from (traefik-authloop.sh 5).
    kcs = next((d for d in docs if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "keycloak"), None)
    kc = (http["services"].get("core-keycloak-8080") or {}).get("loadBalancer", {})
    kci = (http["services"].get("core-keycloak-internal-8080") or {}).get("loadBalancer")
    if ha:
        n_kc = (kcs or {}).get("spec", {}).get("replicas", 0)
        want_kc = [f"http://keycloak-{i}.keycloak-pods.{K.NS}.svc.cluster.local:8080" for i in range(n_kc)]
        if n_kc < 2 or [x["url"] for x in kc.get("servers", [])] != want_kc or "passiveHealthCheck" in kc \
                or kc.get("healthCheck") != active_hc("keycloak"):
            out.append(f"{tag}: core-keycloak-8080 {kc} (want {want_kc}, no passive check, {active_hc('keycloak')})")
        # Final review I2: kcinternal (the internal clients only) on its own
        # service, the passive check kept there.
        if kci is None or [x["url"] for x in kci.get("servers", [])] != want_kc or kci.get("passiveHealthCheck") != FAILOVER_HC \
                or "healthCheck" in kci or kci.get("serversTransport") != "core-fast":
            out.append(f"{tag}: core-keycloak-internal-8080 {kci} (want {want_kc}, {FAILOVER_HC}, core-fast)")
    elif kci is not None:
        out.append(f"{tag}: core-keycloak-internal-8080 without HA")
    for ir in K.by_kind(docs, "IngressRoute"):
        r = ir["spec"]["routes"][0]
        internal = ir["metadata"]["name"] in ("kcinternal", "kcinternal-logout")
        want_svc = "core-keycloak-internal-8080@file" if ha and internal else None
        if internal and r["services"][0]["name"] != (want_svc or "core-keycloak-8080@file"):
            out.append(f"{tag}: router {ir['metadata']['name']} → {r['services'][0]['name']} (want {want_svc or 'core-keycloak-8080@file'})")
        if not internal and r["services"][0]["name"] == "core-keycloak-internal-8080@file":
            out.append(f"{tag}: router {ir['metadata']['name']} → core-keycloak-internal-8080@file (kcinternal's only)")
    # The callback, which any client can make oauth2-proxy answer 500 on:
    # rate-limited per client address (defence in depth).
    cb = next((x for x in K.by_kind(docs, "IngressRoute") if x["metadata"]["name"] == "oauth2-callback"), None)
    if not cb or "rate-limit-auth@file" not in [x["name"] for x in cb["spec"]["routes"][0].get("middlewares", [])]:
        out.append(f"{tag}: router oauth2-callback without rate-limit-auth@file")
    if ha:
        if (http.get("middlewares", {}).get("core-retry") or {}).get("retry", {}).get("retryNonIdempotentMethod") is not False:
            out.append(f"{tag}: core-retry may replay a non-idempotent method")
        for ir in K.by_kind(docs, "IngressRoute"):
            r = ir["spec"]["routes"][0]
            if r["services"][0]["name"].startswith("core-keycloak-") or ir["metadata"]["name"] == "kcinternal":
                mws = [x["name"] for x in r.get("middlewares", [])]
                if not mws or mws[-1] != "core-retry@file":
                    out.append(f"{tag}: Keycloak router {ir['metadata']['name']} middlewares {mws} (want core-retry@file last)")
    # R36-7: Keycloak's browser routes (never kcinternal, the back-channel)
    # answer a 502–504 with group-gate's sign-in-unavailable page (the
    # status kept; Traefik drops the failed answer's headers, cookies
    # included), the errors middleware outside core-retry.
    kmw = (http.get("middlewares") or {}).get("keycloak-unavailable")
    if ha:
        if kmw != KC_UNAVAILABLE:
            out.append(f"{tag}: middleware keycloak-unavailable {kmw} (want {KC_UNAVAILABLE})")
        for ir in K.by_kind(docs, "IngressRoute"):
            r = ir["spec"]["routes"][0]
            mws = [x["name"] for x in r.get("middlewares", [])]
            browser = r["services"][0]["name"].startswith("core-keycloak-") and not ir["metadata"]["name"].startswith("kcinternal") \
                and ir["metadata"]["name"] != "keycloak-machine"
            if browser and mws[-2:] != ["keycloak-unavailable@file", "core-retry@file"]:
                out.append(f"{tag}: Keycloak browser router {ir['metadata']['name']} middlewares {mws} (want keycloak-unavailable@file, core-retry@file last)")
            if not browser and "keycloak-unavailable@file" in mws:
                out.append(f"{tag}: router {ir['metadata']['name']} has keycloak-unavailable@file (Keycloak's browser routes only)")
        # R36-7b: who answers each path on auth.<d>.
        auth = f"auth.{K.domain()}"
        for sub in KC_MACHINE_PATHS:
            for realm in ("portcullis", "e2e"):
                pth = f"/realms/{realm}/protocol/openid-connect/{sub}"
                w = route_winner(docs, auth, pth)
                if not w or w[0]["metadata"]["name"] != "keycloak-machine":
                    out.append(f"{tag}: {pth} answered by {w and w[0]['metadata']['name']} (want keycloak-machine)")
        for pth in ("/realms/portcullis/.well-known/openid-configuration", "/realms/portcullis/.well-known/uma2-configuration"):
            w = route_winner(docs, auth, pth)
            if not w or w[0]["metadata"]["name"] != "keycloak-machine":
                out.append(f"{tag}: {pth} answered by {w and w[0]['metadata']['name']} (want keycloak-machine)")
        for pth in KC_BROWSER_PATHS + KC_NOT_MACHINE:
            w = route_winner(docs, auth, pth)
            mws = [x["name"] for x in (w[1].get("middlewares") or [])] if w else []
            if not w or "keycloak-unavailable@file" not in mws:
                out.append(f"{tag}: {pth} answered by {w and w[0]['metadata']['name']} without keycloak-unavailable@file")
        # The console's gate keeps the master realm's machine paths.
        w = route_winner(docs, auth, "/realms/master/protocol/openid-connect/token")
        if not w or w[0]["metadata"]["name"] != "keycloak-admin":
            out.append(f"{tag}: /realms/master/protocol/openid-connect/token answered by {w and w[0]['metadata']['name']} (want keycloak-admin, behind the console's gate)")
        mach = next((x for x in K.by_kind(docs, "IngressRoute") if x["metadata"]["name"] == "keycloak-machine"), None)
        kcr = next((x for x in K.by_kind(docs, "IngressRoute") if x["metadata"]["name"] == "keycloak"), None)
        if mach and kcr:
            mm = [x["name"] for x in mach["spec"]["routes"][0].get("middlewares", [])]
            km = [x["name"] for x in kcr["spec"]["routes"][0].get("middlewares", [])]
            if mm != [x for x in km if x != "keycloak-unavailable@file"] or mach["spec"]["entryPoints"] != kcr["spec"]["entryPoints"] \
                    or mach["spec"]["routes"][0]["services"] != kcr["spec"]["routes"][0]["services"] or mach["spec"].get("tls") != kcr["spec"].get("tls"):
                out.append(f"{tag}: keycloak-machine {mach['spec']} (want keycloak's entrypoints, backend, TLS and middlewares but keycloak-unavailable@file)")
    elif kmw is not None:
        out.append(f"{tag}: middleware keycloak-unavailable without HA")
    if not ha and any(x["metadata"]["name"] == "keycloak-machine" for x in K.by_kind(docs, "IngressRoute")):
        out.append(f"{tag}: router keycloak-machine without HA")
    if not ha and kc and ("passiveHealthCheck" in kc or "healthCheck" in kc or [x["url"] for x in kc.get("servers", [])] != [f"http://keycloak.{K.NS}.svc.cluster.local:8080"]):
        out.append(f"{tag}: core-keycloak-8080 {kc} (one ClusterIP server, no check, without HA)")
    if ha:
        for n in ("authloop-forward-auth", "authloop-forward-auth-ext", "authloop-group-gate"):
            if (http.get("routers", {}).get(n) or {}).get("middlewares") != ["core-retry"]:
                out.append(f"{tag}: router {n} middlewares {(http.get('routers', {}).get(n) or {}).get('middlewares')} (want [core-retry])")
        for t in ("core-fast", "core-stream"):
            if (http.get("serversTransports", {}).get(t) or {}).get("forwardingTimeouts", {}).get("dialTimeout") != "1s":
                out.append(f"{tag}: serversTransport {t} dialTimeout isn't 1s")
    for comp, port in {c: p for c, p in FAILOVER_SVCS.values()}.items():
        heads = [x for x in K.by_kind(docs, "Service") if x["metadata"]["name"] == f"{comp}-pods"]
        wl = next((d for d in docs if d.get("kind") in ("Deployment", "StatefulSet") and d["metadata"]["name"] == comp), None)
        # In HA at every replica count (serviceName is immutable: a 1 ↔ 2
        # change never recreates the StatefulSet); never without HA.
        if ha:
            want_svc = {"clusterIP": "None", "selector": {"portcullis.io/component": comp},
                        "ports": [{"name": "http", "port": port, "targetPort": port}]}
            if len(heads) != 1 or heads[0]["spec"] != want_svc:
                out.append(f"{tag}: headless Service {comp}-pods {[h['spec'] for h in heads]} (want {want_svc})")
            if not wl or wl["kind"] != "StatefulSet" or wl["spec"].get("serviceName") != f"{comp}-pods" or wl["spec"].get("replicas") != replicas:
                out.append(f"{tag}: {comp} must be a StatefulSet of {replicas} with serviceName {comp}-pods "
                           f"(got {wl and wl['kind']} {wl and wl['spec'].get('serviceName')})")
        elif heads:
            out.append(f"{tag}: headless Service {comp}-pods without HA")
    # R36-8: a rolling restart stops the next replica only once the new one
    # has been Ready longer than an ejection lasts (FAILOVER_HC's 10 s).
    if ha:
        for comp in ("keycloak", "group-gate", "forward-auth", "forward-auth-ext"):
            sts = next((d for d in docs if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == comp), None)
            if not sts or sts["spec"].get("minReadySeconds") != MIN_READY_S:
                out.append(f"{tag}: StatefulSet {comp} minReadySeconds {sts and sts['spec'].get('minReadySeconds')} (want {MIN_READY_S} > the 10 s ejection)")
    # A StatefulSet with a crash-looping pod fails Helm 4's --wait at once
    # (kstatus: "1 pods have failed"; k3d run 46829828887's sites install):
    # oauth2-proxy exits while its OIDC discovery fails, so in HA each
    # forward-auth replica first waits for the issuer's discovery document
    # (init container wait-provider: the pyhelper image's Python, over
    # the pod's own path — the hostAlias to Traefik, the CA bundle mount).
    for comp in ("forward-auth", "forward-auth-ext"):
        wl = next((d for d in docs if d.get("kind") in ("Deployment", "StatefulSet") and d["metadata"]["name"] == comp), None)
        inits = (wl or {}).get("spec", {}).get("template", {}).get("spec", {}).get("initContainers", []) if wl else []
        w = [c for c in inits if c.get("name") == "wait-provider"]
        if not ha:
            if w:
                out.append(f"{tag}: {comp}: wait-provider without HA")
            continue
        url = f"https://auth.{K.domain()}/realms/portcullis/.well-known/openid-configuration"
        img = K.images_values()["images"]["pyhelper"]
        if len(w) != 1 or url not in " ".join(w[0].get("command", [])) \
                or {"name": "ca", "mountPath": "/etc/ssl/certs", "readOnly": True} not in w[0].get("volumeMounts", []) \
                or (img and w[0].get("image") != img):
            out.append(f"{tag}: {comp}: init container wait-provider (the pyhelper image, {url}, the ca mount) {w}")
    return out


def check_failover():
    """R36-1 without HA, in HA with the CI values' 2 gate replicas and with 1,
    and the check bites (mutation tests)."""
    vals = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    n = int(vals["ha"]["gateReplicas"])
    one = copy.deepcopy(vals)
    one["ha"]["gateReplicas"] = 1
    renders = [(False, 1, K.render()), (True, n, K.render(vals)), (True, 1, K.render(one))]
    for ha, r, docs in renders:
        for p in failover_problems(docs, ha, r):
            F.add(p)
    docs = renders[1][2]
    if failover_problems(docs, True, n):
        return  # the render already fails: the mutations would prove nothing

    def dyn(d, f):
        c = next(x for x in d if x.get("kind") == "ConfigMap" and x["metadata"]["name"] == "traefik-dynamic")
        y = yaml.safe_load(c["data"]["kubernetes.yml"])
        f(y["http"])
        c["data"]["kubernetes.yml"] = yaml.safe_dump(y)
    muts = [
        lambda d: dyn(d, lambda h: h["services"]["core-group-gate-8080"]["loadBalancer"].pop("healthCheck")),
        lambda d: dyn(d, lambda h: h["services"]["core-group-gate-8080"]["loadBalancer"].__setitem__("passiveHealthCheck", dict(FAILOVER_HC))),
        lambda d: dyn(d, lambda h: h["services"]["core-forward-auth-4180"]["loadBalancer"].__setitem__("passiveHealthCheck", dict(FAILOVER_HC))),
        lambda d: dyn(d, lambda h: h["services"]["group-gate"]["loadBalancer"].__setitem__("passiveHealthCheck", dict(FAILOVER_HC))),
        lambda d: dyn(d, lambda h: h["services"]["forward-auth-ext"]["loadBalancer"].__setitem__("passiveHealthCheck", dict(FAILOVER_HC))),
        lambda d: dyn(d, lambda h: h["services"]["forward-auth-ext"]["loadBalancer"]["healthCheck"].__setitem__("path", "/oauth2/callback")),
        lambda d: dyn(d, lambda h: h["services"]["authloop-group-gate"]["loadBalancer"].pop("passiveHealthCheck")),
        lambda d: dyn(d, lambda h: h["services"]["core-keycloak-8080"]["loadBalancer"].__setitem__("passiveHealthCheck", dict(FAILOVER_HC))),
        lambda d: dyn(d, lambda h: h["services"]["core-keycloak-8080"]["loadBalancer"].pop("healthCheck")),
        lambda d: dyn(d, lambda h: h["services"]["core-keycloak-internal-8080"]["loadBalancer"].pop("passiveHealthCheck")),
        lambda d: dyn(d, lambda h: h["services"].pop("core-keycloak-internal-8080")),
        lambda d: next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "kcinternal")["spec"]["routes"][0]["services"][0].__setitem__("name", "core-keycloak-8080@file"),
        lambda d: next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "keycloak")["spec"]["routes"][0]["services"][0].__setitem__("name", "core-keycloak-internal-8080@file"),
        lambda d: next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "oauth2-callback")["spec"]["routes"][0]["middlewares"].pop(0),
        lambda d: dyn(d, lambda h: h["services"]["authloop-forward-auth"]["loadBalancer"]["passiveHealthCheck"].__setitem__("failureWindow", "1h")),
        lambda d: dyn(d, lambda h: h["services"]["authloop-group-gate"]["loadBalancer"].__setitem__(
            "servers", [{"url": f"http://group-gate.{K.NS}.svc.cluster.local:8080"}])),
        lambda d: dyn(d, lambda h: h["services"]["forward-auth-ext"]["loadBalancer"]["servers"].pop()),
        lambda d: dyn(d, lambda h: h["services"]["core-forward-auth-4180"]["loadBalancer"].__setitem__("servers", [])),
        lambda d: dyn(d, lambda h: h["routers"]["authloop-forward-auth-ext"].pop("middlewares")),
        lambda d: dyn(d, lambda h: h["serversTransports"]["core-fast"]["forwardingTimeouts"].__setitem__("dialTimeout", "3s")),
        lambda d: dyn(d, lambda h: h["serversTransports"]["core-stream"]["forwardingTimeouts"].__setitem__("dialTimeout", "3s")),
        lambda d: next(x for x in d if x.get("kind") == "Service" and x["metadata"]["name"] == "group-gate-pods")["spec"].pop("clusterIP"),
        lambda d: d.remove(next(x for x in d if x.get("kind") == "Service" and x["metadata"]["name"] == "forward-auth-pods")),
        lambda d: _wl(d, "StatefulSet", "forward-auth-ext")["spec"].__setitem__("serviceName", "forward-auth-ext"),
        lambda d: _wl(d, "StatefulSet", "forward-auth")["spec"]["template"]["spec"].pop("initContainers"),
        lambda d: dyn(d, lambda h: h["services"]["core-keycloak-8080"]["loadBalancer"]["servers"].pop()),
        lambda d: dyn(d, lambda h: h["services"]["core-keycloak-internal-8080"]["loadBalancer"]["servers"].pop()),
        lambda d: dyn(d, lambda h: h["middlewares"]["core-retry"]["retry"].__setitem__("retryNonIdempotentMethod", True)),
        lambda d: next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "keycloak")["spec"]["routes"][0]["middlewares"].pop(),
        lambda d: next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "kcinternal")["spec"]["routes"][0]["middlewares"].pop(),
        lambda d: dyn(d, lambda h: h["middlewares"].pop("keycloak-unavailable")),
        lambda d: dyn(d, lambda h: h["middlewares"]["keycloak-unavailable"]["errors"].__setitem__("status", ["503"])),
        lambda d: dyn(d, lambda h: h["middlewares"]["keycloak-unavailable"]["errors"].__setitem__("service", "core-keycloak-8080")),
        lambda d: next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "keycloak-admin")["spec"]["routes"][0]["middlewares"].pop(-2),
        lambda d: next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "kcinternal")["spec"]["routes"][0]["middlewares"].insert(0, {"name": "keycloak-unavailable@file"}),
        lambda d: (lambda r: r.__setitem__("match", r["match"].replace("|revoke", "")))(next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "keycloak-machine")["spec"]["routes"][0]),
        lambda d: (lambda r: r.__setitem__("match", r["match"].replace("token|", "token.*|")))(next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "keycloak-machine")["spec"]["routes"][0]),
        lambda d: next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "keycloak-machine")["spec"]["routes"][0]["middlewares"].insert(-1, {"name": "keycloak-unavailable@file"}),
        lambda d: next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "keycloak-machine")["spec"]["routes"][0].__setitem__("priority", 10011),
        lambda d: d.remove(next(x for x in d if x.get("kind") == "IngressRoute" and x["metadata"]["name"] == "keycloak-machine")),
        lambda d: _wl(d, "StatefulSet", "group-gate")["spec"].pop("minReadySeconds", None),
        lambda d: _wl(d, "StatefulSet", "keycloak")["spec"].__setitem__("minReadySeconds", 5),
        lambda d: _wl(d, "StatefulSet", "forward-auth-ext")["spec"]["template"]["spec"]["initContainers"][0]["volumeMounts"].clear(),
    ]
    for i, mutate in enumerate(muts):
        bad = copy.deepcopy(docs)
        mutate(bad)
        if not failover_problems(bad, True, n):
            F.add(f"failover_problems misses mutation {i} (mutation test)")
    # One replica: a passive check on the lone server is refused.
    bad = copy.deepcopy(renders[2][2])
    dyn(bad, lambda h: h["services"]["core-group-gate-8080"]["loadBalancer"].__setitem__("passiveHealthCheck", dict(FAILOVER_HC)))
    if not failover_problems(bad, True, 1):
        F.add("failover_problems misses a passive health check on a lone server (mutation test)")


def site_problems(docs, ha=True):
    """Contract §20.11 on one render: in HA every pinned pod (K.SITE_PINNED)
    requires portcullis.io/site In [main] in each of its required terms, and
    no other pod carries any site term (frontdoor, nodeadm and the Traefik
    DaemonSet included); without HA no pod carries one."""
    out = []
    pods = K.placement_specs(docs)
    for n, sp in sorted(pods.items()):
        pinned = ha and n in K.SITE_PINNED
        if pinned and not K.site_pinned(sp):
            out.append(f"{n}: no required node affinity portcullis.io/site In [{K.PRIMARY_SITE}] (pinned to the primary site)")
        if pinned and len(K.site_exprs(sp)) != len(K.node_terms(sp)):
            out.append(f"{n}: site terms {K.site_exprs(sp)} beyond the one In [{K.PRIMARY_SITE}] per term")
        if not pinned and K.site_exprs(sp):
            out.append(f"{n}: a site term {K.site_exprs(sp)} ({'never pinned' if n in K.SITE_FREE else 'not in the pinned set'}{'' if ha else ', and none without HA'})")
        if ha and n in K.SERVER_PINNED and not K.server_pinned(sp):
            out.append(f"{n}: no required node affinity {K.SERVER_KEY} In [true] (on a server node, never the edge)")
    return out


def check_sites():
    """Task 20 (contract §20.11): "sites: every pinned component requires
    portcullis.io/site In [main]"; "sites: frontdoor, nodeadm, traefik carry
    no site term" (and they are rendered, so the check bites); none without
    HA; tests/k8s-ci-values-ha-sites.yaml (ha.primarySite main, as
    kube_render_values writes it) renders the same; any other primarySite is
    refused at render time; portcullis.sitePin merges a class term into the
    site term (never replacing it: the CNPG instances' main + NotIn small,
    Task 23) and renders only the class term without a pin."""
    ha_vals = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    sites_vals = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha-sites.yaml").read_text())
    merged = dict(ha_vals, ha=dict(ha_vals["ha"], **sites_vals.get("ha", {})))
    if merged["ha"].get("primarySite") != K.PRIMARY_SITE:
        F.add(f"tests/k8s-ci-values-ha-sites.yaml: ha.primarySite {merged['ha'].get('primarySite')} (main, as kube_render_values writes it)")
    if K.values()["ha"].get("primarySite") != K.PRIMARY_SITE:
        F.add(f"values.yaml: ha.primarySite {K.values()['ha'].get('primarySite')} (main)")
    for label, vals, ha in (("sites", ha_vals, True), ("sites (ha-sites values)", merged, True),
                            ("sites (3 nodes, 3 gates)", {"ha": dict(ha_vals["ha"], nonSmallNodesAtPrimary=3, gateReplicas=3), "nodeadm": ha_vals["nodeadm"]}, True),
                            ("sites without HA", {"nodeadm": ha_vals["nodeadm"]}, False)):
        docs = K.render(vals) + K.render(dict(vals, oneshot="hub"), "templates/oneshot.yaml")
        for p in site_problems(docs, ha):
            F.add(f"{label}: {p}")
        names = set(K.placement_specs(docs))
        # frontdoor and the Sentinels: HA only.
        want = (K.SITE_PINNED | (K.SITE_FREE if ha else {"traefik", "nodeadm"})) - (set() if ha else {"sessions-sentinel", "descheduler"})
        if not want <= names:
            F.add(f"{label}: not rendered {sorted(want - names)} (the site check would pass vacuously)")
    # The check bites (mutation tests): a pin removed, a site term on frontdoor.
    docs = K.render(ha_vals)
    bad = [json.loads(json.dumps(d)) for d in docs]
    kc = next(d for d in bad if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "keycloak")
    kc["spec"]["template"]["spec"].pop("affinity", None)
    fd = next(d for d in bad if d.get("kind") == "Deployment" and d["metadata"]["name"] == "frontdoor")
    fd["spec"]["template"]["spec"]["nodeSelector"] = {K.SITE_KEY: K.PRIMARY_SITE}
    pg = K.cnpg_cluster(bad)
    pg["spec"]["affinity"].pop("nodeAffinity", None)
    got = site_problems(bad)
    if not any(p.startswith("keycloak:") for p in got) or not any(p.startswith("frontdoor:") for p in got) \
            or not any(p.startswith("postgres:") for p in got):
        F.add(f"site_problems misses an unpinned keycloak, an unpinned CNPG Cluster or a pinned frontdoor (mutation test): {got}")
    # The front door's server term removed: caught too.
    bad = [json.loads(json.dumps(d)) for d in docs]
    fd = next(d for d in bad if d.get("kind") == "Deployment" and d["metadata"]["name"] == "frontdoor")
    fd["spec"]["template"]["spec"].pop("affinity", None)
    if not any(p.startswith("frontdoor:") and K.SERVER_KEY in p for p in site_problems(bad)):
        F.add(f"site_problems misses a frontdoor without its server term (mutation test): {site_problems(bad)}")
    # Any other primary site is refused at render time, with or without HA.
    for extra in ({"ha": dict(ha_vals["ha"], primarySite="edge")}, {"ha": {"primarySite": "edge"}}, {"ha": {"primarySite": ""}}):
        try:
            K.render(extra)
            F.add(f"the chart renders with ha.primarySite {extra['ha']['primarySite']!r} (only main in this version)")
        except subprocess.CalledProcessError as e:
            if "ha.primarySite" not in e.stderr:
                F.add(f"ha.primarySite {extra['ha']['primarySite']!r} refused without naming ha.primarySite: {e.stderr.strip()[-200:]}")
    # portcullis.sitePin merges a class term (Task 23's CNPG instances).
    for label, spec, ha, want in (
            ("pin + class", '"pin" true "nodeExpressions" (list (dict "key" "portcullis.io/class" "operator" "NotIn" "values" (list "small")))', True,
             [{"matchExpressions": [{"key": K.SITE_KEY, "operator": "In", "values": [K.PRIMARY_SITE]},
                                    {"key": "portcullis.io/class", "operator": "NotIn", "values": ["small"]}]}]),
            ("pin", '"pin" true', True, [{"matchExpressions": [{"key": K.SITE_KEY, "operator": "In", "values": [K.PRIMARY_SITE]}]}]),
            ("class only", '"nodeExpressions" (list (dict "key" "portcullis.io/class" "operator" "NotIn" "values" (list "small")))', True,
             [{"matchExpressions": [{"key": "portcullis.io/class", "operator": "NotIn", "values": ["small"]}]}]),
            ("pin without HA", '"pin" true', False, []),
            ("no pin", '', True, [])):
        got = K.render_helper(f'{{{{ include "portcullis.sitePin" (dict "root" . "s" (dict {spec})) }}}}', {"ha": {"enabled": ha}})
        terms = ((yaml.safe_load(got) or {}).get("nodeAffinity") or {}).get("requiredDuringSchedulingIgnoredDuringExecution", {}).get("nodeSelectorTerms", [])
        if terms != want:
            F.add(f"portcullis.sitePin {label}: {terms} (want {want})")


def pg_problems(docs, vals):
    """One render's Postgres (plan Task 23, D8; Amendment 2; preflight
    P36 / P40): no postgres Deployment / Service / PVC; the CNPG Cluster
    portcullis-pg in cnpg-system on images.postgres, with
    portcullis.pgInstances' instances (1, in HA min(3, non-small nodes at
    main)) and their synchronous setting (none / preferred / required),
    required hostname anti-affinity, in HA the class term NotIn [small]
    (never without HA); storage portcullis-core with the K3 owner
    annotations (26:26 0700), priority portcullis-core, no superuser; the
    roles keycloak / lldap from the CLI's Secrets, the databases keycloak
    (initdb) and lldap (Database); Keycloak's KC_DB_URL its rw Service;
    LLDAP's LLDAP_DATABASE_URL from the Secret portcullis-pg-lldap, its seed
    file from secrets-lldap (as compose: LLDAP_KEY_FILE empty, no plain
    LLDAP_KEY_SEED), also in its schema Job, no PVC; in HA 2 LLDAP
    replicas."""
    out = []
    ha = bool((vals.get("ha") or {}).get("enabled"))
    nsp = int((vals.get("cnpg") or {}).get("nodesAtPrimary") or 0)
    floor = int((vals.get("cnpg") or {}).get("minInstances") or 0)
    want_n = max(max(1, min(3, nsp)) if ha else 1, floor)
    for d in docs:
        if d.get("kind") in ("Deployment", "StatefulSet", "Service", "PersistentVolumeClaim") and d["metadata"]["name"] in ("postgres", "postgres-data", "lldap-data"):
            out.append(f"{d['kind']} {d['metadata']['name']}: Postgres is the CNPG Cluster (no compose-shaped postgres, no lldap-data)")
    c = K.cnpg_cluster(docs)
    if c is None:
        return out + ["no CNPG Cluster portcullis-pg"]
    s = c["spec"]
    if c["metadata"]["namespace"] != K.CNPG_NS:
        out.append(f"Cluster in {c['metadata']['namespace']} (want {K.CNPG_NS})")
    # With its tag (CNPG refuses a bare digest), = kube-images.json's pin.
    pin = json.loads((K.CHART / "kube-images.json").read_text())["images"]["postgres"]
    if s.get("imageName") != pin or ":" not in s["imageName"].split("@")[0].rsplit("/", 1)[1]:
        out.append(f"Cluster imageName {s.get('imageName')} is not kube-images.json's tagged pin {pin}")
    if s.get("instances") != want_n:
        out.append(f"Cluster instances {s.get('instances')} (want {want_n})")
    sync = (s.get("postgresql") or {}).get("synchronous")
    # Task 33b ruling: "preferred" at every count (writes never stop for
    # want of a standby; with one present every commit waits for it).
    want_sync = None if want_n == 1 else {"method": "any", "number": 1, "dataDurability": "preferred"}
    if sync != want_sync:
        out.append(f"Cluster synchronous {sync} (want {want_sync})")
    # HA follow-ups 6 (VM run 47758397454): with standbys, CNPG's HA
    # replication slots on (a standby that was briefly away streams what it
    # missed from the primary) and bounded, so a dead standby's slot can't
    # fill the primary's volume (max_slot_wal_keep_size = 40% of
    # cnpg.storageSize; WAL shares that volume); wal_keep_size pinned at
    # CNPG's 512MB (a reboot's WAL even without a slot), below the bound.
    params = (s.get("postgresql") or {}).get("parameters") or {}
    slots = s.get("replicationSlots") or {}
    size = str((vals.get("cnpg") or {}).get("storageSize") or "5Gi")
    cap = f"{int(size[:-2]) * 1024 * 40 // 100}MB" if size.endswith("Gi") else None
    want_slots = None if want_n == 1 else {"highAvailability": {"enabled": True}, "updateInterval": 30}
    want_params = {} if want_n == 1 else {"max_slot_wal_keep_size": cap, "wal_keep_size": "512MB"}
    if (slots or None) != want_slots:
        out.append(f"Cluster replicationSlots {slots} (want {want_slots})")
    if {k: params.get(k) for k in ("max_slot_wal_keep_size", "wal_keep_size") if k in params or want_params} != want_params:
        out.append(f"Cluster WAL retention {params} (want {want_params})")
    # HA follow-ups 7, item 4: a clean stop's smart shutdown gives up after
    # 5 s (was 15: a clean reboot of the primary's node cost ~21 s of
    # sign-ins), then a fast one; no acknowledged commit is lost either way
    # (synchronous to a standby while one is there; ha_vm_pg_primary_reboot).
    if s.get("smartShutdownTimeout") != 5:
        out.append(f"Cluster smartShutdownTimeout {s.get('smartShutdownTimeout')} (want 5)")
    a = s.get("affinity") or {}
    if (a.get("enablePodAntiAffinity"), a.get("topologyKey"), a.get("podAntiAffinityType")) != (True, "kubernetes.io/hostname", "required"):
        out.append(f"Cluster affinity {a}: required anti-affinity on kubernetes.io/hostname")
    cls = {"key": "portcullis.io/class", "operator": "NotIn", "values": ["small"]}
    terms = ((a.get("nodeAffinity") or {}).get("requiredDuringSchedulingIgnoredDuringExecution") or {}).get("nodeSelectorTerms") or []
    if ha != (bool(terms) and all(cls in t.get("matchExpressions", []) for t in terms)):
        out.append(f"Cluster class term NotIn [small]: {terms} ({'every term' if ha else 'none without HA'})")
    # Ruling R-FU7-PGLIVE (final run 48065317914: with a server lost, the
    # primary's API connection pinned to its dead API server and CNPG's
    # liveness isolation check restarted a healthy primary): in HA each
    # instance's manager talks to its own node's API server
    # (KUBERNETES_SERVICE_HOST = status.hostIP, port 6443), so the
    # instances run on servers only. Without HA the cluster may be any
    # distribution: the Service, as Kubernetes gives it.
    srv = {"key": "node-role.kubernetes.io/control-plane", "operator": "In", "values": ["true"]}
    if ha != (bool(terms) and all(srv in t.get("matchExpressions", []) for t in terms)):
        out.append(f"Cluster server term control-plane In [true]: {terms} ({'every term' if ha else 'none without HA'})")
    env = {e.get("name"): e for e in s.get("env") or []}
    want_env = {} if not ha else {
        "KUBERNETES_SERVICE_HOST": {"name": "KUBERNETES_SERVICE_HOST", "valueFrom": {"fieldRef": {"fieldPath": "status.hostIP"}}},
        "KUBERNETES_SERVICE_PORT": {"name": "KUBERNETES_SERVICE_PORT", "value": "6443"}}
    if {k: v for k, v in env.items() if k.startswith("KUBERNETES_")} != want_env:
        out.append(f"Cluster env {sorted(env)} (want {sorted(want_env) or 'no KUBERNETES_* override'}: R-FU7-PGLIVE)")
    st = s.get("storage") or {}
    ann = (s.get("inheritedMetadata") or {}).get("annotations") or {}
    if st.get("storageClass") != "portcullis-core" or ann.get("portcullis.io/uid") != "26" or ann.get("portcullis.io/gid") != "26" or ann.get("portcullis.io/mode") != "0700":
        out.append(f"Cluster storage {st} / owner annotations {ann} (portcullis-core, 26:26 0700)")
    if s.get("priorityClassName") != "portcullis-core" or s.get("enableSuperuserAccess") is not False:
        out.append("Cluster: priorityClassName portcullis-core and enableSuperuserAccess false")
    roles = {r["name"]: r.get("passwordSecret", {}).get("name") for r in (s.get("managed") or {}).get("roles", [])}
    if roles != {"keycloak": "portcullis-pg-keycloak", "lldap": "portcullis-pg-lldap"}:
        out.append(f"Cluster managed roles {roles}")
    if (s.get("bootstrap") or {}).get("initdb", {}).get("database") != "keycloak":
        out.append("Cluster bootstrap initdb database keycloak")
    dbs = [(d["spec"].get("name"), d["spec"].get("owner"), d["spec"]["cluster"]["name"]) for d in K.by_kind(docs, "Database")]
    if dbs != [("lldap", "lldap", K.PG_CLUSTER)]:
        out.append(f"Databases {dbs} (want lldap owned by lldap)")
    wl = {d["metadata"]["name"]: d for d in docs if d.get("kind") in ("Deployment", "StatefulSet")}
    env = lambda n: {e["name"]: e for e in wl[n]["spec"]["template"]["spec"]["containers"][0].get("env", [])}
    if env("keycloak")["KC_DB_URL"].get("value") != f"jdbc:postgresql://{K.PG_CLUSTER}-rw.{K.CNPG_NS}.svc.cluster.local:5432/keycloak":
        out.append(f"keycloak KC_DB_URL {env('keycloak')['KC_DB_URL']}")
    le = env("lldap")
    if le.get("LLDAP_DATABASE_URL", {}).get("valueFrom") != {"secretKeyRef": {"name": "portcullis-pg-lldap", "key": "LLDAP_DATABASE_URL"}}:
        out.append(f"lldap LLDAP_DATABASE_URL {le.get('LLDAP_DATABASE_URL')} (from the Secret portcullis-pg-lldap)")
    seed = lambda e: "LLDAP_KEY_SEED" not in e and e.get("LLDAP_KEY_FILE", {}).get("value") == "" and e.get("LLDAP_KEY_SEED_FILE", {}).get("value") == "/run/portcullis/lldap/key-seed"
    if not seed(le):
        out.append("lldap: LLDAP_KEY_SEED_FILE /run/portcullis/lldap/key-seed, LLDAP_KEY_FILE empty, no LLDAP_KEY_SEED")
    lp = wl["lldap"]["spec"]["template"]["spec"]
    vols = {v["name"]: v for v in lp.get("volumes", [])}
    seedvol = lambda vs: vs.get("key-seed", {}).get("secret", {}).get("secretName") == "secrets-lldap"
    if any("persistentVolumeClaim" in v for v in vols.values()) or not seedvol(vols) or any(v.get("secret", {}).get("secretName") == "secrets-lldap-key" for v in vols.values()):
        out.append(f"lldap volumes {sorted(vols)}: no PVC, the seed from secrets-lldap")
    if [c["name"] for c in lp.get("initContainers", [])] != ["wait-schema"] or lp.get("enableServiceLinks") is not False:
        out.append("lldap: the init container wait-schema, enableServiceLinks false")
    if wl["lldap"]["spec"].get("replicas") != (2 if ha else 1):
        out.append(f"lldap replicas {wl['lldap']['spec'].get('replicas')} (want {2 if ha else 1})")
    jobs = [j for j in K.by_kind(docs, "Job") if j["metadata"]["name"].startswith("lldap-schema-")]
    if len(jobs) != 1 or [c["name"] for c in jobs[0]["spec"]["template"]["spec"].get("initContainers", [])] != ["wait-postgres", "create-schema"]:
        out.append("one Job lldap-schema-<hash> (wait-postgres, create-schema, record)")
    else:
        js = jobs[0]["spec"]["template"]["spec"]
        cs = js["initContainers"][1]
        if not seed({e["name"]: e for e in cs.get("env", [])}) or not seedvol({v["name"]: v for v in js.get("volumes", [])}):
            out.append("lldap-schema's create-schema: the same seed file from secrets-lldap, LLDAP_KEY_FILE empty, no LLDAP_KEY_SEED")
    return out


def check_postgres():
    """Task 23: "postgres: CNPG cluster, LLDAP DATABASE_URL from Secret",
    without HA, on the CI HA values and with 3 non-small nodes; and the
    check bites (mutation tests)."""
    ha_vals = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    for label, vals in (("postgres", {}), ("postgres (ha)", ha_vals),
                        ("postgres (ha, 3 nodes)", dict(ha_vals, cnpg={"nodesAtPrimary": 3})),
                        ("postgres (ha, 1 node)", dict(ha_vals, cnpg={"nodesAtPrimary": 1})),
                        # Review I1: never below the live Cluster's instances.
                        ("postgres (ha, 1 node, 3 live)", dict(ha_vals, cnpg={"nodesAtPrimary": 1, "minInstances": 3})),
                        ("postgres (no ha, 2 live)", {"cnpg": {"minInstances": 2}}),
                        ("postgres (ha, 3 nodes, 10Gi)", dict(ha_vals, cnpg={"nodesAtPrimary": 3, "storageSize": "10Gi"}))):
        for p in pg_problems(K.render(vals), vals):
            F.add(f"{label}: {p}")
    # The slot bound must leave room above wal_keep_size: a volume under 2Gi
    # (or not in Gi) with standbys is refused at render time.
    for sz in ("1Gi", "5000Mi"):
        try:
            K.render(dict(ha_vals, cnpg={"nodesAtPrimary": 3, "storageSize": sz}))
            F.add(f"postgres: cnpg.storageSize {sz} with standbys renders (want refused: the slot bound)")
        except subprocess.CalledProcessError as e:
            if "cnpg.storageSize" not in e.stderr:
                F.add(f"postgres: storageSize {sz} refused without naming it: {e.stderr.strip()[-200:]}")
    docs = K.render(ha_vals)
    # The CLI's digest-only ref: the tag comes back from kube-images.json; another
    # digest is refused at render time.
    pin = json.loads((K.CHART / "kube-images.json").read_text())["images"]["postgres"]
    repo, dig = pin.split("@")[0].rsplit(":", 1)[0], pin.split("@")[1]
    c = K.cnpg_cluster(K.render({"images": {"postgres": f"{repo}@{dig}"}}))
    if c is None or c["spec"]["imageName"] != pin:
        F.add(f"postgres: the CLI's digest-only images.postgres doesn't render kube-images.json's tagged pin ({(c or {}).get('spec', {}).get('imageName')})")
    try:
        K.render({"images": {"postgres": f"{repo}@sha256:{'1' * 64}"}})
        F.add("postgres: another digest than kube-images.json's renders (the tag would be wrong)")
    except subprocess.CalledProcessError as e:
        if "the CNPG Cluster needs its tag" not in e.stderr:
            F.add(f"postgres: another digest refused without naming the tag: {e.stderr.strip()[-200:]}")
    check_pg_major_guard(repo, pin)
    for mutate in (lambda c: c["spec"].__setitem__("instances", 3), lambda c: c["spec"]["postgresql"]["synchronous"].__setitem__("dataDurability", "required"),
                   lambda c: c["spec"]["replicationSlots"]["highAvailability"].__setitem__("enabled", False),
                   lambda c: c["spec"].pop("replicationSlots"),
                   lambda c: c["spec"]["postgresql"]["parameters"].pop("max_slot_wal_keep_size"),
                   lambda c: c["spec"]["postgresql"]["parameters"].__setitem__("max_slot_wal_keep_size", "-1"),
                   lambda c: c["spec"]["postgresql"]["parameters"].__setitem__("wal_keep_size", "64MB"),
                   lambda c: c["spec"].__setitem__("enableSuperuserAccess", True), lambda c: c["spec"]["storage"].__setitem__("storageClass", "portcullis-core-replicated")):
        bad = [json.loads(json.dumps(d)) for d in docs]
        mutate(K.cnpg_cluster(bad))
        if not pg_problems(bad, ha_vals):
            F.add("pg_problems misses a mutated Cluster (mutation test)")


def check_pg_major_guard(repo, pin):
    """Database upgrades, plan 4 part B: a render never changes the CNPG
    Cluster's PostgreSQL major (a new major in imageName starts the
    operator's upgrade at once). cnpg.dataMajor = the data's (the CLI reads
    it from the live Cluster), cnpg.pinImage = the running image while
    kube-images.json names a newer major."""
    major = int(pin.split(":", 1)[1].split(".", 1)[0])
    flav = pin.split(":", 1)[1].split("@")[0].split(".", 1)[1].split("-", 1)[1]
    old = f"{repo}:{major - 1}.9-{flav}@sha256:{'2' * 64}"

    def image(vals):
        return K.cnpg_cluster(K.render(vals))["spec"]["imageName"]

    def refused(vals, why, want):
        try:
            K.render(vals)
            F.add(f"postgres guard: {why} renders (want refused)")
        except subprocess.CalledProcessError as e:
            if want not in e.stderr:
                F.add(f"postgres guard: {why} refused without naming it: {e.stderr.strip()[-200:]}")
    if image({"cnpg": {"dataMajor": 0}}) != pin or image({"cnpg": {"dataMajor": major}}) != pin:
        F.add("postgres guard: kube-images.json's pin doesn't render on a fresh Cluster or its own major")
    if image({"cnpg": {"dataMajor": major - 1, "pinImage": old}}) != old:
        F.add("postgres guard: the pinned running image (an older major) isn't the Cluster's image")
    refused({"cnpg": {"dataMajor": major - 1}}, "a newer major than the data's", "a major changes only through ./portcullis db upgrade")
    refused({"cnpg": {"dataMajor": major + 1}}, "an older major than the data's", "a major changes only through ./portcullis db upgrade")
    refused({"cnpg": {"dataMajor": major, "pinImage": old}}, "a pin of another major than the data's", "a major changes only through ./portcullis db upgrade")
    for bad in (old.split("@")[0], "docker.io/library/postgres:17.7@sha256:" + "3" * 64, f"{repo}@sha256:{'2' * 64}"):
        refused({"cnpg": {"dataMajor": major - 1, "pinImage": bad}}, f"pinImage {bad}", "isn't a CloudNativePG image by tag@digest")


# R36-16: the ready Sentinels only (the ClusterIP sessions-sentinel-ready).
SENTINEL_URLS = "redis://sessions-sentinel-ready:26379"
SMALL_TOL = {"key": "portcullis.io/small", "operator": "Exists", "effect": "NoSchedule"}


def _wl(docs, kind, name):
    return next((d for d in docs if d.get("kind") == kind and d["metadata"]["name"] == name), None)


def _spread(spec):
    return [(c.get("topologyKey"), c.get("whenUnsatisfiable"), c.get("maxSkew")) for c in spec.get("topologySpreadConstraints", [])]


def _pdb(docs, name):
    p = _wl(docs, "PodDisruptionBudget", name)
    return p and p["spec"].get("minAvailable")


def _headless(docs, name, component):
    s = _wl(docs, "Service", name)
    return bool(s) and s["spec"].get("clusterIP") == "None" and s["spec"].get("publishNotReadyAddresses") is True \
        and s["spec"].get("selector") == {"portcullis.io/component": component}


def sessions_problems(docs, ha):
    """Plan Task 25 on one render. HA ("ha: sentinel quorum 2, three
    sentinels, tolerate small"): StatefulSet sessions-sentinel × 3 (headless
    sessions-sentinel, spread DoNotSchedule on the hostname, the small taint
    tolerated, PDB minAvailable 2) whose start monitors portcullis-sessions
    with quorum 2; StatefulSet sessions × 2 (headless sessions-pods, never a
    small node and no small toleration, DoNotSchedule, the init guard, the
    replication readiness, minReadySeconds 10); each oauth2-proxy's args =
    its alpha config + --redis-use-sentinel=true
    --redis-sentinel-master-name=portcullis-sessions
    --redis-sentinel-connection-urls=<the ready Sentinels' Service>, its Sentinel
    password env from its own portcullis-env key (never argv), no
    connection URL. Without HA: the Deployment sessions, no Sentinel, the
    oauth2-proxies on redis://sessions:6379."""
    out = []
    tag = "ha: " if ha else "non-ha: "
    sent, sts, dep = _wl(docs, "StatefulSet", "sessions-sentinel"), _wl(docs, "StatefulSet", "sessions"), _wl(docs, "Deployment", "sessions")
    if ha:
        if not sent or not sts or dep:
            return [f"{tag}sentinel quorum 2, three sentinels, tolerate small: StatefulSets sessions-sentinel and sessions, no Deployment sessions"]
        ts, vs = sent["spec"]["template"]["spec"], sts["spec"]["template"]["spec"]
        cm = next((d for d in docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"].startswith("sessions-ha-scripts-")), None)
        init = (cm or {}).get("data", {}).get("sentinel-init.sh", "")
        if sent["spec"].get("replicas") != 3 or sent["spec"].get("serviceName") != "sessions-sentinel" or not _headless(docs, "sessions-sentinel", "sessions-sentinel"):
            out.append(f"{tag}sentinel quorum 2, three sentinels, tolerate small: replicas {sent['spec'].get('replicas')} (3), the headless sessions-sentinel")
        if "MASTER_NAME=portcullis-sessions" not in init or 'echo "sentinel monitor $MASTER_NAME $m 6379 2"' not in init:
            out.append(f"{tag}sentinel quorum 2, three sentinels, tolerate small: the Sentinels' start doesn't monitor portcullis-sessions with quorum 2")
        if SMALL_TOL not in ts.get("tolerations", []) or _spread(ts) != [("kubernetes.io/hostname", "DoNotSchedule", 1)] or _pdb(docs, "sessions-sentinel") != 2:
            out.append(f"{tag}sentinel quorum 2, three sentinels, tolerate small: the small toleration, the hostname spread DoNotSchedule, PDB minAvailable 2")
        if sts["spec"].get("replicas") != 2 or sts["spec"].get("serviceName") != "sessions-pods" or sts["spec"].get("minReadySeconds") != 10 \
                or not _headless(docs, "sessions-pods", "sessions"):
            out.append(f"{tag}sessions: 2 replicas, the headless sessions-pods, minReadySeconds 10")
        cls = {"key": "portcullis.io/class", "operator": "NotIn", "values": ["small"]}
        if SMALL_TOL in vs.get("tolerations", []) or not all(cls in t.get("matchExpressions", []) for t in K.node_terms(vs)) or not K.node_terms(vs) \
                or _spread(vs) != [("kubernetes.io/hostname", "DoNotSchedule", 1)]:
            out.append(f"{tag}sessions: never on a small node (class NotIn small, no small toleration), spread DoNotSchedule")
        c = vs["containers"][0]
        if c.get("readinessProbe", {}).get("exec", {}).get("command") != ["sh", "/scripts/ready.sh"]:
            out.append(f"{tag}sessions: the replication readiness")
        # Task 36 ruling R36-12: the guard runs at every container start
        # (start.sh: the guard, then valkey-server), never as an init
        # container only — a liveness restart re-ran no init container, and
        # the session store deadlocked; a startup probe covers the guard's
        # waits (2 × GUARD_WAIT 60 s) before liveness counts.
        sp = c.get("startupProbe") or {}
        if [i["name"] for i in vs.get("initContainers", [])] or (c.get("command") or []) + (c.get("args") or []) != ["sh", "/scripts/start.sh"] \
                or sp.get("periodSeconds", 0) * sp.get("failureThreshold", 0) < 180:
            out.append(f"{tag}sessions: the guard at every container start (sh /scripts/start.sh, no init guard, a startup probe of ≥ 180 s): "
                       f"init {[i['name'] for i in vs.get('initContainers', [])]}, {(c.get('command') or []) + (c.get('args') or [])}, startup {sp}")
        # HA follow-ups 3, item A (VM run 47514399323): a Sentinel's start
        # (sentinel-init, then valkey-sentinel) at every container start, no
        # init container (a liveness restart must re-read the master); ready
        # only while its master isn't a replica; restarted when stale, with
        # the clocks on /data and the scripts and the Secret's parts mounted.
        tc = ts["containers"][0]
        mounts = {m["mountPath"]: m["name"] for m in tc.get("volumeMounts", [])}
        cmd = lambda pr: (tc.get(pr) or {}).get("exec", {}).get("command")
        if [i["name"] for i in ts.get("initContainers", [])] or (tc.get("command") or []) + (tc.get("args") or []) != ["sh", "/scripts/sentinel-start.sh"] \
                or cmd("readinessProbe") != ["sh", "/scripts/sentinel-ready.sh"] or cmd("livenessProbe") != ["sh", "/scripts/sentinel-live.sh"] \
                or (tc.get("livenessProbe") or {}).get("timeoutSeconds", 0) < 10 \
                or mounts.get("/scripts") != "scripts" or mounts.get("/etc/sessions-ha") != "parts" or mounts.get("/data") != "data" or mounts.get("/conf") != "conf" \
                or not all(k in (cm or {}).get("data", {}) for k in ("sentinel-start.sh", "sentinel-ready.sh", "sentinel-live.sh")):
            out.append(f"{tag}sessions-sentinel: the start at every container start (sh /scripts/sentinel-start.sh, no init container), "
                       f"the stale-master readiness and liveness, the scripts, parts and /data mounted: init {[i['name'] for i in ts.get('initContainers', [])]}, "
                       f"{(tc.get('command') or []) + (tc.get('args') or [])}, ready {cmd('readinessProbe')}, live {cmd('livenessProbe')}, mounts {mounts}")
    else:
        if sent or sts or not dep or _wl(docs, "Service", "sessions-pods"):
            out.append(f"{tag}sessions: one Deployment, no Sentinel")
    for fa, key in (("forward-auth", "FORWARD_AUTH_REDIS_PASSWORD"), ("forward-auth-ext", "FORWARD_AUTH_EXT_REDIS_PASSWORD")):
        c = _wl(docs, "StatefulSet" if ha else "Deployment", fa)["spec"]["template"]["spec"]["containers"][0]
        env = {e["name"]: e for e in c.get("env", [])}
        want = ["--alpha-config=/etc/oauth2-proxy/alpha.yaml"]
        if ha:
            want += ["--redis-use-sentinel=true", "--redis-sentinel-master-name=portcullis-sessions", f"--redis-sentinel-connection-urls={SENTINEL_URLS}"]
        if c.get("args") != want:
            out.append(f"{tag}{fa}: args {c.get('args')} (want {want})")
        sp = env.get("OAUTH2_PROXY_REDIS_SENTINEL_PASSWORD")
        if ha and (not sp or sp.get("valueFrom") != {"secretKeyRef": {"name": "portcullis-env", "key": key}} or "value" in sp
                   or "OAUTH2_PROXY_REDIS_CONNECTION_URL" in env):
            out.append(f"{tag}{fa}: OAUTH2_PROXY_REDIS_SENTINEL_PASSWORD from portcullis-env {key} (env, never argv), no connection URL")
        if not ha and (sp or env.get("OAUTH2_PROXY_REDIS_CONNECTION_URL", {}).get("value") != "redis://sessions:6379"):
            out.append(f"{tag}{fa}: redis://sessions:6379, no Sentinel password")
        if any("pass" in a.lower() and a != "--redis-use-sentinel=true" for a in c.get("args", [])):
            out.append(f"{tag}{fa}: a password flag on argv")
    return out


def render_vault_hcl(env, pod):
    """vault/entrypoint.sh render with a voter's env (the chart's values,
    $(VAULT_RAFT_NODE_ID) as the kubelet expands it)."""
    import tempfile
    tls = tempfile.mkdtemp(prefix="vtls")
    for f in ("ca.crt", "tls.crt", "tls.key"):
        open(os.path.join(tls, f), "w").close()
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PORTCULLIS_VAULT_TEMPLATE": str(K.ROOT / "vault" / "vault.hcl.tmpl")}
    for k, v in env.items():
        e[k] = pod if v.get("valueFrom", {}).get("fieldRef", {}).get("fieldPath") == "metadata.name" else \
            K.NS if v.get("valueFrom", {}).get("fieldRef", {}).get("fieldPath") == "metadata.namespace" else \
            str(v.get("value", "")).replace("$(VAULT_RAFT_NODE_ID)", pod)
    if e.get("VAULT_JOIN_TLS_DIR") != "/vault/tls":
        return None  # the chart's mount (the join CA) is what's checked
    e["VAULT_JOIN_TLS_DIR"] = tls
    r = subprocess.run(["sh", str(K.ROOT / "vault" / "entrypoint.sh"), "render"], env=e, capture_output=True, text=True)
    import shutil
    shutil.rmtree(tls, ignore_errors=True)
    return r.stdout.replace(tls, "/vault/tls") if r.returncode == 0 else None


def vault_problems(docs, ha):
    """Plan Task 25 on one render ("ha: vault 3 voters, retry_join lists the
    other two"; "non-ha: vault 1 voter, node_id vault-0"): StatefulSet vault
    of 3 voters in HA (1 without), the headless vault-internal, a data PVC
    per voter, spread DoNotSchedule on the hostname, the small taint
    tolerated (the third voter), PDB minAvailable 2 in HA (none for one);
    each voter's rendered vault.hcl: node_id = its pod name (the downward
    API), api / cluster address <pod>.vault-internal, retry_join exactly
    the other voters, and no service_registration (it blocks a new leader
    on the API, found live); no ServiceAccount token, no Role, no Service
    vault-active (the CLI asks the voters for the leader)."""
    out = []
    n = 3 if ha else 1
    tag = "ha: vault 3 voters, retry_join lists the other two" if ha else "non-ha: vault 1 voter, node_id vault-0"
    v = _wl(docs, "StatefulSet", "vault")
    if not v or _wl(docs, "Deployment", "vault") or _wl(docs, "PersistentVolumeClaim", "vault-data"):
        return [f"{tag}: a StatefulSet vault, no Deployment, no vault-data PVC"]
    sp = v["spec"]["template"]["spec"]
    if v["spec"].get("replicas") != n or v["spec"].get("serviceName") != "vault-internal" or not _headless(docs, "vault-internal", "vault"):
        out.append(f"{tag}: replicas {v['spec'].get('replicas')} (want {n}), the headless vault-internal")
    if [c["metadata"]["name"] for c in v["spec"].get("volumeClaimTemplates", [])] != ["data"]:
        out.append(f"{tag}: one data PVC per voter")
    if SMALL_TOL not in sp.get("tolerations", []) or _spread(sp) != [("kubernetes.io/hostname", "DoNotSchedule", 1)]:
        out.append(f"{tag}: the voters spread DoNotSchedule on the hostname and tolerate the small taint")
    if _pdb(docs, "vault") != (2 if ha else None):
        out.append(f"{tag}: PDB minAvailable {_pdb(docs, 'vault')} (want {2 if ha else 'none'})")
    env = {e["name"]: e for e in sp["containers"][0].get("env", [])}
    for i in range(n):
        pod = f"vault-{i}"
        hcl = render_vault_hcl(env, pod)
        if hcl is None:
            out.append(f"{tag}: {pod}'s vault.hcl doesn't render")
            continue
        joins = re.findall(r'leader_api_addr\s*=\s*"https://([a-z0-9.-]+):8202"\s*leader_ca_cert_file\s*=\s*"/vault/tls/ca.crt"', hcl)
        if re.search(r'leader_api_addr\s*=\s*"http://', hcl) or 'address       = "0.0.0.0:8202"' not in hcl or 'tls_cert_file = "/vault/tls/tls.crt"' not in hcl:
            out.append(f"{tag}: {pod}: retry_join over https to the TLS join listener :8202 only (review M1)")
        want = [f"vault-{j}.vault-internal" for j in range(n) if j != i]
        if f'node_id = "{pod}"' not in hcl or joins != want:
            out.append(f"{tag}: {pod}: node_id / retry_join {joins} (want node_id {pod}, retry_join {want})")
        # Controller ruling (Task 33): raft's performance_multiplier 1 in HA
        # only (elections in 3–6 s); one voter keeps Vault's default.
        perf = re.findall(r"^\s*performance_multiplier\s*=\s*(\S+)\s*$", hcl, re.M)
        if perf != (["1"] if ha else []):
            out.append(f"{tag}: {pod}: performance_multiplier {perf} (want {['1'] if ha else 'none'})")
        if f'api_addr     = "http://{pod}.vault-internal:8200"' not in hcl or f'cluster_addr = "http://{pod}.vault-internal:8201"' not in hcl \
                or re.search(r"^\s*service_registration\b", hcl, re.M):
            out.append(f"{tag}: {pod}: api / cluster address on vault-internal, no service_registration")
    vols = {v["name"]: v for v in sp.get("volumes", [])}
    if vols.get("join-tls", {}).get("secret", {}).get("secretName") != "secrets-vault-join-tls":
        out.append(f"{tag}: the join TLS from Secret secrets-vault-join-tls at /vault/tls")
    if env.get("VAULT_RAFT_NODE_ID", {}).get("valueFrom") != {"fieldRef": {"fieldPath": "metadata.name"}}:
        out.append(f"{tag}: VAULT_RAFT_NODE_ID from the pod name (downward API)")
    if sp.get("automountServiceAccountToken") is not False or sp.get("serviceAccountName") not in (None, "default") \
            or _wl(docs, "Role", "vault") or _wl(docs, "ServiceAccount", "vault") or _wl(docs, "Service", "vault-active"):
        out.append(f"{tag}: no ServiceAccount token, Role, ServiceAccount or Service vault-active (no service registration)")
    return out


def check_sessions_vault():
    """Plan Task 25, without and with HA, and the checks bite (mutation
    tests)."""
    vals = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    for ha, docs in ((False, K.render()), (True, K.render(vals))):
        for p in sessions_problems(docs, ha) + vault_problems(docs, ha):
            F.add(p)
    docs = K.render(vals)
    def sts(d, n):
        return _wl(d, "StatefulSet", n)
    muts = [
        (sessions_problems, lambda d: sts(d, "sessions-sentinel")["spec"].__setitem__("replicas", 2)),
        (sessions_problems, lambda d: sts(d, "sessions")["spec"]["template"]["spec"].__setitem__("initContainers", [{"name": "guard"}])),
        (sessions_problems, lambda d: sts(d, "sessions")["spec"]["template"]["spec"]["containers"][0].__setitem__("args", ["valkey-server", "/conf/valkey.conf"])),
        (sessions_problems, lambda d: sts(d, "sessions")["spec"]["template"]["spec"]["containers"][0].pop("startupProbe", None)),
        (sessions_problems, lambda d: sts(d, "sessions-sentinel")["spec"]["template"]["spec"]["tolerations"].remove(SMALL_TOL)),
        # HA follow-ups 3, item A.
        (sessions_problems, lambda d: sts(d, "sessions-sentinel")["spec"]["template"]["spec"].__setitem__("initContainers", [{"name": "sentinel-init"}])),
        (sessions_problems, lambda d: sts(d, "sessions-sentinel")["spec"]["template"]["spec"]["containers"][0].__setitem__("args", ["valkey-sentinel", "/conf/sentinel.conf"])),
        (sessions_problems, lambda d: sts(d, "sessions-sentinel")["spec"]["template"]["spec"]["containers"][0]["readinessProbe"]["exec"].__setitem__(
            "command", ["sh", "-c", "valkey-cli -p 26379 ping | grep -qx PONG"])),
        (sessions_problems, lambda d: sts(d, "sessions-sentinel")["spec"]["template"]["spec"]["containers"][0]["livenessProbe"]["exec"].__setitem__(
            "command", ["sh", "-c", "valkey-cli -p 26379 ping | grep -qx PONG"])),
        (sessions_problems, lambda d: sts(d, "sessions-sentinel")["spec"]["template"]["spec"]["containers"][0]["volumeMounts"].pop()),
        (sessions_problems, lambda d: next(x for x in d if x.get("kind") == "ConfigMap" and x["metadata"]["name"].startswith("sessions-ha-scripts-"))["data"].__setitem__(
            "sentinel-init.sh", "MASTER_NAME=portcullis-sessions\necho \"sentinel monitor $MASTER_NAME $m 6379 1\"\n")),
        (sessions_problems, lambda d: _wl(d, "StatefulSet", "forward-auth")["spec"]["template"]["spec"]["containers"][0]["args"].append("--redis-sentinel-password=x")),
        (vault_problems, lambda d: sts(d, "vault")["spec"]["template"]["spec"]["containers"][0]["env"].append({"name": "VAULT_RAFT_PEERS", "value": "vault-0.vault-internal"})),
        (vault_problems, lambda d: sts(d, "vault")["spec"].__setitem__("replicas", 2)),
        (vault_problems, lambda d: next(e for e in sts(d, "vault")["spec"]["template"]["spec"]["containers"][0]["env"]
                                        if e["name"] == "VAULT_RAFT_PERFORMANCE_MULTIPLIER").__setitem__("value", "")),
        (vault_problems, lambda d: sts(d, "vault")["spec"]["template"]["spec"].__setitem__("automountServiceAccountToken", True)),
    ]
    if sessions_problems(docs, True) or vault_problems(docs, True):
        return  # the render already fails: the mutations would prove nothing
    for fn, mutate in muts:
        bad = copy.deepcopy(docs)
        mutate(bad)
        if not fn(bad, True):
            F.add(f"{fn.__name__} misses a mutated render (mutation test)")


def monitoring_problems(docs, ha, monitoring=True):
    """Task 32 (C1, I6): every object rendered once (kind, namespace,
    name); Prometheus's egress to nodeadm's metrics is the one
    NetworkPolicy prometheus-to-nodeadm in the core namespace (namespace
    ha.nodeadmNamespace + nodeadm's pods, TCP 9105) with monitoring on and
    absent without; nodeadm's own policy admits the core namespace's
    Prometheus on 9105 and its Service carries 9105; nodeadm's configured
    voters (NODEADM_VAULT_VOTERS / _SENTINEL_VOTERS) equal the vault and
    sessions-sentinel StatefulSets' replicas (0 without a set)."""
    out, label = [], ("ha: " if ha else "") + ("" if monitoring else "monitoring off: ")
    seen = {}
    for d in docs:
        k = (d.get("kind"), d["metadata"].get("namespace", ""), d["metadata"]["name"])
        seen[k] = seen.get(k, 0) + 1
    out += [f"{label}{k[0]} {k[1]}/{k[2]} rendered {n} times" for k, n in sorted(seen.items()) if n > 1]
    nns = K.values()["ha"]["nodeadmNamespace"]
    pols = [p for p in K.by_kind(docs, "NetworkPolicy") if p["metadata"]["name"] == "prometheus-to-nodeadm"]
    want = {"podSelector": {"matchLabels": {"portcullis.io/component": "prometheus"}}, "policyTypes": ["Egress"],
            "egress": [{"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": nns}},
                                "podSelector": {"matchLabels": {"portcullis.io/component": "nodeadm"}}}],
                        "ports": [{"protocol": "TCP", "port": 9105}]}]}
    if not monitoring:
        if pols:
            out.append(f"{label}prometheus-to-nodeadm rendered without monitoring")
    elif len(pols) != 1 or pols[0]["metadata"]["namespace"] != K.NS or pols[0]["spec"] != want:
        out.append(f"{label}prometheus-to-nodeadm: want exactly one in {K.NS}: {want}, got {[p['spec'] for p in pols]}")
    na = next((p for p in K.by_kind(docs, "NetworkPolicy") if p["metadata"]["name"] == "nodeadm" and p["metadata"]["namespace"] == nns), None)
    rule = {"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": K.NS}},
                      "podSelector": {"matchLabels": {"portcullis.io/component": "prometheus"}}}],
            "ports": [{"protocol": "TCP", "port": 9105}]}
    if na is None or (rule in (na["spec"].get("ingress") or [])) != monitoring:
        out.append(f"{label}nodeadm's NetworkPolicy: the core namespace's Prometheus on 9105 {'missing' if monitoring else 'without monitoring'}")
    svc = next((x for x in K.by_kind(docs, "Service") if x["metadata"]["name"] == "nodeadm" and x["metadata"]["namespace"] == nns), None)
    if svc is None or {"name": "metrics", "port": 9105, "targetPort": 9105} not in svc["spec"]["ports"]:
        out.append(f"{label}the nodeadm Service in {nns} has no metrics port 9105")
    dep = next((x for x in docs if x.get("kind") == "Deployment" and x["metadata"]["name"] == "nodeadm"), None)
    env = {e["name"]: e.get("value") for e in dep["spec"]["template"]["spec"]["containers"][0]["env"]} if dep else {}
    for var, sts in (("NODEADM_VAULT_VOTERS", "vault"), ("NODEADM_SENTINEL_VOTERS", "sessions-sentinel")):
        s = _wl(docs, "StatefulSet", sts)
        n = s["spec"]["replicas"] if s else 0
        if env.get(var) != str(n):
            out.append(f"{label}nodeadm's {var} is {env.get(var)!r}, the {sts} StatefulSet has {n} replicas")
    return out


def check_monitoring():
    """Task 32 (C1, I6) without and with HA, with and without monitoring;
    the CLI's nodeadm target (monitoring_prepare: nodeadm.$KUBE_NODEADM_NS)
    is the chart's namespace; and the checks bite (mutation tests)."""
    vals = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
    plain = K.render({"nodeadm": vals["nodeadm"]})
    ha = K.render(vals)
    for docs, h in ((plain, False), (ha, True)):
        for p in monitoring_problems(docs, h):
            F.add(p)
    for p in monitoring_problems(K.render({"nodeadm": vals["nodeadm"], "monitoring": {"enabled": False}}), False, monitoring=False):
        F.add(p)
    nodesh = (K.ROOT / "scripts" / "lib" / "node.sh").read_text()
    m = re.search(r'^KUBE_NODEADM_NS="([^"]+)"$', nodesh, re.M)
    if not m or m.group(1) != K.values()["ha"]["nodeadmNamespace"]:
        F.add(f"scripts/lib/node.sh KUBE_NODEADM_NS {m and m.group(1)!r} isn't the chart's ha.nodeadmNamespace")
    if 'nodeadm.$KUBE_NODEADM_NS.svc.cluster.local:9105' not in (K.ROOT / "scripts" / "lib" / "monitoring.sh").read_text():
        F.add("monitoring_prepare's nodeadm target isn't nodeadm.$KUBE_NODEADM_NS.svc.cluster.local:9105")
    if monitoring_problems(ha, True):
        return
    def pol(d):
        return next(p for p in d if p.get("kind") == "NetworkPolicy" and p["metadata"]["name"] == "prometheus-to-nodeadm")
    muts = [
        lambda d: d.append(copy.deepcopy(pol(d))),
        lambda d: pol(d)["spec"]["egress"][0]["to"][0]["namespaceSelector"]["matchLabels"].__setitem__("kubernetes.io/metadata.name", K.NS),
        lambda d: pol(d)["spec"]["egress"][0]["ports"][0].__setitem__("port", 9106),
        lambda d: next(e for e in next(x for x in d if x.get("kind") == "Deployment" and x["metadata"]["name"] == "nodeadm")
                       ["spec"]["template"]["spec"]["containers"][0]["env"] if e["name"] == "NODEADM_VAULT_VOTERS").__setitem__("value", "1"),
        lambda d: _wl(d, "StatefulSet", "vault")["spec"].__setitem__("replicas", 5),
    ]
    for mutate in muts:
        bad = copy.deepcopy(ha)
        mutate(bad)
        if not monitoring_problems(bad, True):
            F.add("monitoring_problems misses a mutated render (mutation test)")


def main():
    comp = K.compose()
    docs = K.render()
    nb = count_binds(comp)
    if nb != 53:
        F.add(f"compose has {nb} project binds, the parity map expects 53 (update this check and docker-compose.podman-selinux.yml)")
    check_http_rule()
    check_services(comp, docs)
    check_helper_images(comp, docs)
    check_chart_images(comp, docs)
    check_routers(comp)
    check_invite_assets(comp, docs)
    check_auth_root(comp, docs)
    check_traefik(comp, docs)
    check_published()
    check_ha()
    check_failover()
    check_sites()
    check_postgres()
    check_sessions_vault()
    check_monitoring()
    for kind, items in D.items():
        for e in items:
            if (kind, e.get("service"), str(e.get("item"))) not in USED:
                F.add(f"stale delta {kind} {e.get('service')} {e.get('item')}: it no longer applies")
            if not e.get("reason"):
                F.add(f"delta {kind} {e.get('service')} {e.get('item')} has no reason")
    return F.done()


if __name__ == "__main__":
    sys.exit(main())
