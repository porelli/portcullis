#!/usr/bin/env python3
"""End-to-end: high availability on k3d (CI job `e2e-ha-k3d`, plan Task 33
part A; spec §19.2 — the logic, not the storage).

Runs against core in HA on the k3d cluster `ha` (.github/ci/e2e-ha-k3d-
install.sh main: 3 servers + 1 small agent on 10.215.0.0/24, every server
at site main and an ingress node; e2e-ha-k3d-phases.sh init + ha). A node
"failure" is the node container's isolation (every packet dropped both
ways in its raw table but the API port, reset; see kill_node) and the heal
deletes it: the node stops answering as a VM does while its processes run
on (a power loss and a real partition are e2e-ha-vm's, part B).

    e2e_ha.py main    the scenarios on `ha`
    e2e_ha.py sites   ha_dns_failover_sites on `sites` (install.sh sites)

Scenarios (main):
  ha_cnpg_failover       a writer inserts one row a second into the CNPG
                         primary; its pod is deleted, then the new primary's
                         node container killed: writes resume within 60 s
                         each time, and every committed row is there after.
  ha_sentinel_promotion  the Valkey master pod is deleted: the Sentinels
                         promote the replica within 30 s, the old pod comes
                         back as a replica, and a signed-in session (its
                         ticket in Valkey) still opens the portal.
  ha_vault_leader_loss   the active Vault voter is deleted: a voter is active
                         again (a recreated pod counts) within 30 s by the
                         handover, or within 90 s by the watchdog (a voter
                         restarted by serving.sh's 60 s liveness: Vault's
                         stuck-standby, hashicorp/vault#10361), the path
                         noted; it issues, and the earlier certificate is
                         still readable by its serial.
  ha_hub_lease_handover  a second Hub pod (the Deployment at 2) never holds
                         the Lease portcullis-hub and answers 503 "standing
                         by" to a write; the holder stopped, the second
                         takes the Lease LeaseDuration (15 s) + its retries
                         after the holder's last renewal, and the whole
                         within the stopping Hub's 60 s grace + that
                         (ruling: a stopping Hub renews while its background
                         operations finish), and then writes.
  ha_published_docs      a group created and then deleted through the Hub:
                         the removal reaches every group-gate replica's
                         mounted policy (pub-group-gate-policy, a projected
                         volume, kubelet sync-frequency=10s) within 20 s.
  ha_signin_continuity   admin signs in once (setup link, virtual passkey);
                         then 300 sign-ins (the oauth2-proxy ticket dropped
                         before each: oauth2 start → Keycloak's SSO → the
                         callback → group-gate → the portal) while a
                         Keycloak pod, a group-gate and a forward-auth
                         replica are killed: at most 5 fail.
  ha_n_minus_1           the N−1 result for a server (the Hub's
                         availability view of a CI echo instance) against
                         the scheduler: that node cordoned and drained,
                         every pod of it the check placed starts elsewhere.
  ha_dns_failover_nodeadm_node  the ingress node running nodeadm cut: the
                         front door waits for nodeadm (its snapshot) to be
                         Ready elsewhere, then removes the address within
                         45 s of that and within 150 s of NotReady (ruling:
                         accepted for now; a second nodeadm is a follow-up).
  ha_ldap_node_cut       the node of an lldap pod cut; then one sign-in,
                         no retry, within 10 s (Keycloak's LDAP timeouts
                         5 s, its pool drops idle connections after 30 s):
                         the portal, or Keycloak's 503 page when it reused
                         a pooled connection to the cut pod — never the
                         sign-in page, the SSO cookie kept (ruling A2).
  ha_directory_outage    LLDAP scaled to 0 past a ticket's 1 min refresh:
                         a signed-in page keeps working, a sign-in gets
                         Keycloak's 503 page with the SSO cookie kept; a
                         person deleted in LLDAP meanwhile; after it SSO
                         signs in (no passkey) and that person is refused
                         (contract §8.1 "The user directory unavailable").
  ha_sentinel_node_cut   (R36-16) a Sentinel's node cut: 30 sign-ins right
                         after (each saves a session through the
                         Sentinels), at most 3 fail or take over 10 s.
  ha_keycloak_cluster    (R36-22b) every Keycloak replica's last Infinispan
                         cluster view has them all (DNS_PING on
                         keycloak-discovery).
  ha_hostcare_settings_roundtrip  (host care, plan 05 Task 7A) Hub ↔
                         nodeadm only: the cluster's settings saved through
                         the Hub's control socket reach nodeadm's GET
                         /v1/hostcare with seq = the stored + 1 (the Hub's
                         settings route through an off node is 409, R26); a
                         node off through PUT …/hostcare/node → 204, on →
                         400 with the on-node text; nodeadm's last_off (the
                         admin, this run's time) and the Hub's "turned off
                         by"; every node off, so no running-ops push.
  ha_rebalance           (R36-15) every replicated core pod without a claim
                         packed onto one server (the others cordoned, their
                         pods deleted, then a sign-in served on the packed
                         layout), then uncordoned: the descheduler
                         spreads them again within 10 min, at most 3 of the
                         sign-ins made meanwhile fail.
  ha_coredns_node_kill   (carry) the node of a CoreDNS replica killed: a
                         pod on another node keeps resolving the cluster
                         names (k3s' CoreDNS spread over two nodes and
                         portcullis-dns-small on the small node, ha_coredns).

Scenarios (sites): ha_dns_failover_sites — see sites_main().

Environment: E2E_DOMAIN, E2E_ARTIFACTS, E2E_HA_CONTEXT (default ha),
HUB_PROXY_SECRET read from .env (never printed or on argv). Every secret
goes through stdin or a 0600 file.
"""
from __future__ import annotations

import http.client
import json
import math
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scenarios  # noqa: E402  (E2E_SCENARIOS: single-scenario reruns)

CTX = os.environ.get("E2E_HA_CONTEXT", "ha")
DOMAIN = os.environ.get("E2E_DOMAIN", "portcullis.local")
ART = os.environ.get("E2E_ARTIFACTS", "e2e-artifacts")
NS, PG_NS, PG = "portcullis", "cnpg-system", "portcullis-pg"
LEASE_S, RETRY_S = 15, 2

results: list[tuple[str, bool, str]] = []
state: dict = {}
timings: list[str] = []


def check(name: str, fn) -> None:
    if scenarios.skip(name) or scenarios.stopped(name):  # E2E_SCENARIOS (tests/e2e/scenarios.py)
        return
    t0 = time.time()
    ok = False
    try:
        fn()
        ok = True
        results.append((name, True, ""))
        print(f"PASS: {name} ({time.time() - t0:.0f} s)", flush=True)
    except Exception as e:  # noqa: BLE001
        results.append((name, False, f"{type(e).__name__}: {e}"))
        print(f"FAIL: {name}: {e}", flush=True)
        traceback.print_exc()
        failure_logs(name.split(":")[0], time.time() - t0)
    finally:
        # Full redundancy back after the scenario is itself an HA property:
        # a cluster that didn't settle is a failed result of its own.
        try:
            settle()
        except Exception as e:  # noqa: BLE001
            ok = False
            short = name.split(':')[0]
            print(f"::warning::after {short}: the cluster didn't settle: {e}", flush=True)
            print(f"FAIL: {short} settle: {e}", flush=True)
            results.append((f"{short} settle: the cluster back at full redundancy", False, f"{type(e).__name__}: {e}"))
        if not ok:
            scenarios.failed(name)  # E2E_FAIL_FAST: the later checks are skipped


FAILURE_LOGS = ((NS, "portcullis.io/component in (keycloak,lldap,forward-auth,forward-auth-ext,group-gate,frontdoor,sessions,sessions-sentinel,hub)"),
                ("portcullis-ingress", "app.kubernetes.io/name=traefik"), ("portcullis-nodeadm", ""), (PG_NS, "cnpg.io/cluster"))


def log_fetches(pod: dict, span: float) -> list[tuple[str, bool, list[str]]]:
    """The kubectl logs calls of one pod for a failure (Task 36 ruling
    R36-7b: k3d 46939258377 lost the one Traefik pod's current log that
    covered the failing minute): every container, init ones too, current
    AND previous, one call each (a container that can't answer never hides
    the others' logs), --since covering the scenario (its span + 2 min, at
    least 10 min), no byte limit (which keeps the window's oldest bytes)."""
    since = max(600, math.ceil(span) + 120)
    name = pod["metadata"]["name"]
    out = []
    for c in (pod["spec"].get("initContainers") or []) + (pod["spec"].get("containers") or []):
        for prev in (False, True):
            out.append((c["name"], prev, ["logs", name, f"--container={c['name']}", "--timestamps", f"--since={since}s",
                                          *(["--previous"] if prev else [])]))
    return out


def failure_logs(short: str, span: float = 600) -> None:
    """The sign-in path's logs covering the scenario (timestamped, every
    container and its previous run: log_fetches), taken the moment a
    scenario fails: the pods restart during later scenarios, and the
    end-of-job collection keeps only their last two runs (Task 33b: a
    warm-up failure's Keycloak and Traefik logs were gone by then). A
    container whose log can't be read leaves a .missing.txt with kubectl's
    answer. The same pods as the collection; no secret is logged by them;
    the collect step redacts every file (redact_artifacts.py)."""
    d = os.path.join(ART, f"failure-{short}")
    os.makedirs(d, exist_ok=True)
    for ns, sel in FAILURE_LOGS:
        try:
            items = Kj("-n", ns, "get", "pods", *(["-l", sel] if sel else []))["items"]
        except Exception:  # noqa: BLE001 — best effort, never the result
            continue
        for p in items:
            n = p["metadata"]["name"]
            for c, prev, argv in log_fetches(p, span):
                try:
                    r = subprocess.run(["kubectl", "--context", CTX, "-n", ns, *argv], capture_output=True, text=True, timeout=60)
                except subprocess.TimeoutExpired:
                    r = subprocess.CompletedProcess(argv, 1, "", "timed out after 60 s")
                base = os.path.join(d, f"{ns}-{n}-{c}{'.previous' if prev else ''}")
                if r.returncode == 0 and r.stdout:
                    with open(base + ".log", "w") as f:
                        f.write(r.stdout)
                elif not prev:
                    with open(base + ".missing.txt", "w") as f:
                        f.write(f"exit {r.returncode}: {r.stderr.strip()[-500:]}\n")
    r = subprocess.run(["kubectl", "--context", CTX, "get", "events", "-A", "--sort-by=.lastTimestamp"], capture_output=True, text=True, timeout=60)
    with open(os.path.join(d, "events.txt"), "w") as f:
        f.write(r.stdout)
    print(f"failure logs: {d}", flush=True)


def needs(*keys: str) -> None:
    missing = [k for k in keys if k not in state]
    assert not missing, f"needs {', '.join(missing)} (an earlier scenario failed)"


def note(text: str) -> None:
    print(text, flush=True)
    timings.append(text)


def save(name: str, data) -> None:
    os.makedirs(ART, exist_ok=True)
    with open(os.path.join(ART, name), "w") as f:
        f.write(data if isinstance(data, str) else json.dumps(data, indent=2))


# ── kubectl / docker ──

def K(*argv: str, inp: str | None = None, timeout: float = 120, ok: bool = True, ctx: str | None = None) -> str:
    r = subprocess.run(["kubectl", "--context", ctx or CTX, *argv], input=inp, capture_output=True, text=True, timeout=timeout)
    if ok and r.returncode != 0:
        raise AssertionError(f"kubectl {' '.join(argv[:6])}: exit {r.returncode}: {r.stderr.strip()[-400:]}")
    return r.stdout


def Kj(*argv: str, ctx: str | None = None):
    return json.loads(K(*argv, "-o", "json", ctx=ctx))


def docker(*argv: str, timeout: float = 120) -> str:
    r = subprocess.run(["docker", *argv], capture_output=True, text=True, timeout=timeout)
    assert r.returncode == 0, f"docker {' '.join(argv)}: {r.stderr.strip()[-300:]}"
    return r.stdout


def wait_for(what: str, fn, timeout: float, every: float = 2):
    deadline, last = time.time() + timeout, None
    while True:
        try:
            out = fn()
            if out:
                return out
        except (AssertionError, subprocess.TimeoutExpired, ValueError, KeyError) as e:
            last = e
        if time.time() > deadline:
            raise AssertionError(f"{what}: not within {timeout:.0f} s ({last})")
        time.sleep(every)


def pods(ns: str, selector: str, ctx: str | None = None) -> list[dict]:
    return [p for p in Kj("-n", ns, "get", "pods", "-l", selector, ctx=ctx)["items"] if not p["metadata"].get("deletionTimestamp")]


def ready(p: dict) -> bool:
    return p.get("status", {}).get("phase") == "Running" and all(c.get("ready") for c in p["status"].get("containerStatuses") or [{}])


killed: set[str] = set()


ISOLATE = "PCE2E"
REJECT_API = ["INPUT", "-i", "eth0", "-p", "tcp", "--dport", "6443", "-j", "REJECT", "--reject-with", "tcp-reset"]


ISOLATION_RULES = [["-t", "raw", "-N", ISOLATE], ["-t", "raw", "-A", ISOLATE, "-i", "lo", "-j", "RETURN"],
                   ["-t", "raw", "-A", ISOLATE, "-o", "lo", "-j", "RETURN"],
                   ["-t", "raw", "-A", ISOLATE, "-i", "eth0", "-p", "tcp", "--dport", "6443", "-j", "RETURN"],
                   ["-t", "raw", "-A", ISOLATE, "-p", "tcp", "--tcp-flags", "RST", "RST", "--sport", "6443", "-j", "RETURN"],
                   ["-t", "raw", "-A", ISOLATE, "-j", "DROP"],
                   ["-t", "raw", "-I", "PREROUTING", "1", "-j", ISOLATE], ["-t", "raw", "-I", "OUTPUT", "1", "-j", ISOLATE],
                   ["-I", *REJECT_API]]
# The isolated nodes' container start times; the keeper re-isolates a node
# whose container started again (see kill_node). Guarded by cut_lock.
cut_started: dict[str, str] = {}
cut_lock = threading.Lock()
recut: list[str] = []


def started_at(node: str) -> str:
    r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}} {{.State.StartedAt}}", node],
                       capture_output=True, text=True, timeout=30)
    return r.stdout.strip() if r.returncode == 0 else ""


def isolate(node: str) -> None:
    for r in ISOLATION_RULES:
        docker("exec", node, "iptables", "-w", *r)


def keeper() -> None:
    """A cut node stays cut: k3s on an isolated server exits (it loses its
    controllers' leader election) and k3d restarts its container, whose
    new network namespace has none of the rules: the node would heal
    itself in the middle of the scenario (seen in CI: the victim back
    Ready, its address never removed). A VM whose k3s restarts keeps its
    network, so the cut is put back the moment the container runs again."""
    while True:
        time.sleep(1)
        with cut_lock:
            nodes = dict(cut_started)
        for n, was in nodes.items():
            now = started_at(n)
            if not now.startswith("true ") or now == was:
                continue
            with cut_lock:
                if n not in cut_started:
                    continue
                try:
                    isolate(n)
                except AssertionError as e:
                    print(f"{n}: re-isolating after its container restarted: {e}", flush=True)
                    continue
                cut_started[n] = now
                recut.append(n)
            print(f"{n}: its container restarted while cut ({was} → {now}): isolated again", flush=True)


keeper_on: list[threading.Thread] = []


def kill_node(node: str) -> float:
    """The node cut off: its container's traffic dropped both ways in the
    raw table, in a chain of its own (kube-router rewrites the filter
    table's INPUT chain: a jump there was seen gone, and a jump it saved
    and restored would outlive the heal), but for the API port, which the
    filter table answers with a reset so the harness's load balancer skips
    the node at once (its reset leaves through OUTPUT). A node that stops
    answering, as a VM does; its processes run on and resume when it's
    healed (a restarted or paused k3d server container doesn't come back
    healthy); a container that restarts while cut is cut again (keeper).
    The time it happened."""
    if not keeper_on:
        keeper_on.append(threading.Thread(target=keeper, daemon=True))
        keeper_on[0].start()
    with cut_lock:
        isolate(node)
        cut_started[node] = started_at(node)
    killed.add(node)
    return time.time()


def uncut(node: str) -> None:
    """The keeper stops watching node; then heal() removes the rules."""
    with cut_lock:
        cut_started.pop(node, None)


def heal(node: str) -> None:
    """Every rule of the isolation gone, checked: the jumps deleted until
    none is left, the chain flushed and deleted, the API reset removed
    (the keeper told first, so it never cuts the node again)."""
    uncut(node)
    for _ in range(10):
        for chain in ("PREROUTING", "OUTPUT"):
            while subprocess.run(["docker", "exec", node, "iptables", "-w", "-t", "raw", "-D", chain, "-j", ISOLATE],
                                 capture_output=True, timeout=30).returncode == 0:
                pass
        while subprocess.run(["docker", "exec", node, "iptables", "-w", "-D", *REJECT_API], capture_output=True, timeout=30).returncode == 0:
            pass
        subprocess.run(["docker", "exec", node, "iptables", "-w", "-t", "raw", "-F", ISOLATE], capture_output=True, timeout=30)
        subprocess.run(["docker", "exec", node, "iptables", "-w", "-t", "raw", "-X", ISOLATE], capture_output=True, timeout=30)
        left = docker("exec", node, "sh", "-c", "iptables -w -t raw -S; iptables -w -S | grep -- '--dport 6443 -j REJECT' || true")
        if ISOLATE not in left and "REJECT" not in left:
            return
        time.sleep(2)
    raise AssertionError(f"{node}: the isolation rules didn't go: {left[-400:]}")


def isolation_left(node: str) -> str:
    """Any isolation rule still on node ("" = none)."""
    left = docker("exec", node, "sh", "-c", "iptables -w -t raw -S; iptables -w -S | grep -- '--dport 6443 -j REJECT' || true")
    return "\n".join(ln for ln in left.splitlines() if ISOLATE in ln or "REJECT" in ln)


def start_node(node: str) -> None:
    heal(node)
    killed.discard(node)
    back = []

    def ready_again() -> bool:
        # kube-router restores the filter table from its own snapshot: a
        # rule it saved during the cut can come back after the heal.
        left = isolation_left(node)
        if left:
            back.append(left)
            heal(node)
        return node_ready(node)
    try:
        wait_for(f"node {node} Ready again", ready_again, 300, 5)
    except AssertionError:
        n = Kj("get", "node", node)
        conds = [(c["type"], c["status"], c.get("reason"), c.get("message", "")[:160]) for c in n["status"]["conditions"]]
        r = subprocess.run(["docker", "logs", "--since", "6m", node], capture_output=True, text=True)
        lines = [ln for ln in (r.stdout + r.stderr).splitlines() if not ln.startswith('{"level"')]
        fw = docker("exec", node, "sh", "-c", "iptables -w -t raw -S; iptables -w -S INPUT | head -20")
        print(f"::group::{node}: not Ready after the heal\nconditions: {conds}\nrules seen back: {back}\n"
              f"firewall:\n{fw[-3000:]}\nk3s (no etcd lines):\n" + "\n".join(lines[-80:])[-8000:] + "\n::endgroup::", flush=True)
        raise
    if back:
        note(f"{node}: isolation rules came back after the heal {len(back)}× (removed again): {back[0][:200]}")


def not_ready_at(node: str, since: float, timeout: float = 180) -> float:
    """When the API server marked node NotReady (polled every second)."""
    wait_for(f"node {node} NotReady", lambda: not node_ready(node), timeout, 1)
    return time.time()


def node_ready(node: str) -> bool:
    n = Kj("get", "node", node)
    return any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"])


CNPG_QUIET_S = 60


def cnpg_unsettled(c: dict) -> str:
    """Why the CNPG Cluster object c isn't settled ("" = settled): every
    instance ready, and no failover pending or running — one the last
    scenario set off can land after the heal (Task 33b: about 55 s after
    it, in the next scenario's sign-ins)."""
    st = c.get("status", {})
    if st.get("readyInstances") != c["spec"]["instances"]:
        return f"CNPG {st.get('readyInstances')}/{c['spec']['instances']} ready ({st.get('phase')})"
    if st.get("phase") != "Cluster in healthy state" or not st.get("currentPrimary") \
            or st.get("currentPrimary") != st.get("targetPrimary"):
        return f"CNPG: {st.get('phase')}, primary {st.get('currentPrimary')} → {st.get('targetPrimary')}"
    return ""


def uncordon_all(timeout: float = 120) -> None:
    """Every cordoned node uncordoned, the listing retried on a transient
    API error (k3d run 47182615606: a 503 right after a scenario)."""
    def done():
        for n in Kj("get", "nodes")["items"]:
            if n["spec"].get("unschedulable"):
                K("uncordon", n["metadata"]["name"])
        return True
    wait_for("the nodes listed (to uncordon)", done, timeout, 5)


# The Postgres instances `status` names as re-cloned by `ha repair-replicas`
# on their own live node (a crash loop, a pg_rewind that keeps failing).
PG_RECLONE_REASONS = ("crashloop", "rewind_failed")
PG_REPAIR_CHECK_S = 60


def pg_reclone_wanted(status: dict) -> list[str]:
    """The postgres instances status' stuck_replicas lists for a re-clone
    on their own live node (sorted; none when the list is unreadable)."""
    st = status.get("stuck_replicas")
    return sorted({x.get("pod", "") for x in st if isinstance(x, dict) and x.get("kind") == "cnpg"
                   and x.get("reason") in PG_RECLONE_REASONS}) if isinstance(st, list) else []


def settle(timeout: float = 600) -> None:
    """Between scenarios: every killed node started again, every node Ready
    and schedulable, every core workload at its replicas, CNPG healthy.
    A Postgres instance that can't come back by itself — `status` names it
    for `ha repair-replicas` (core #255 run 52798072733: a former primary
    whose pg_rewind was cut by its node's restart and fails ever since) — is
    repaired once, as the runbook says an operator does, and noted."""
    for n in list(killed):
        start_node(n)
    uncordon_all(min(timeout, 120))
    repair = {"done": False, "checked": 0.0}

    def pg_runbook(c: dict) -> None:
        st = c.get("status", {})
        if repair["done"] or st.get("readyInstances") == c["spec"]["instances"] or time.time() - repair["checked"] < PG_REPAIR_CHECK_S:
            return
        repair["checked"] = time.time()
        rc, out = cli("status", "--json", timeout=300, log="settle-cli.log")
        try:
            bad = pg_reclone_wanted(json.JSONDecoder().raw_decode(out[out.index("{"):])[0])
        except ValueError as e:
            note(f"settle: status --json unreadable (exit {rc}): {e}")
            bad = []
        if not bad:
            return
        repair["done"] = True
        msg = f"settle: CNPG {st.get('readyInstances')}/{c['spec']['instances']}; status names {bad} for a re-clone: ha repair-replicas (the runbook)"
        print(f"::warning::{msg}", flush=True)
        note(msg)
        rc, out = cli("ha", "repair-replicas", "--yes", timeout=900, log="settle-cli.log")
        last = out.strip().splitlines()[-1][:200] if out.strip() else "(no output)"
        note(f"settle: ha repair-replicas exit {rc}: {last}")

    def ok():
        bad = [n["metadata"]["name"] for n in Kj("get", "nodes")["items"]
               if not any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"])]
        assert not bad, f"nodes not Ready: {bad}"
        for kind in ("deployments", "statefulsets"):
            for w in Kj("-n", NS, "get", kind)["items"]:
                want = w["spec"].get("replicas", 1)
                have = w.get("status", {}).get("readyReplicas", 0) or 0
                assert have >= want, f"{kind[:-1]} {w['metadata']['name']}: {have}/{want} ready"
        c = Kj("-n", PG_NS, "get", "cluster.postgresql.cnpg.io", PG)
        pg_runbook(c)
        why = cnpg_unsettled(c)
        assert not why, why
        # Every lldap pod Ready: its readiness is a login that needs its database
        # (Task 33b ruling), so a pod whose database pool is still stuck
        # after a failover isn't. Nothing waits for Keycloak's LDAP pool:
        # what it still holds is the product's to handle (§8.1).
        unready = [p["metadata"]["name"] for p in pods(NS, "portcullis.io/component=lldap") if not ready(p)]
        assert not unready, f"lldap pods not Ready: {unready}"
        # The session store (R36-6): a master with a good replica and
        # Sentinel's failover delay past since the last failover, so the
        # next scenario's failover isn't held by the previous one's.
        why = sentinel_unsettled(sentinel_kv(sentinel("SENTINEL", "master", "portcullis-sessions")),
                                 sentinel_kvs(sentinel("SENTINEL", "replicas", "portcullis-sessions")))
        assert not why, f"the session store: {why}"
        # HA follow-ups 3, item A: every Sentinel names the master.
        why = sessions_split(*sessions_view())
        assert not why, f"the session store: {why}"
        return True
    deadline = time.time() + timeout
    wait_for("the cluster settled", ok, timeout, 5)
    # CNPG's primary stable for CNPG_QUIET_S, too: after a heal the node's
    # pods start again (k3d restarts the node container, as a reboot), and
    # CNPG may fail the primary over only then — Task 33b, the local run:
    # healthy at the settle, a failover 5–55 s later, in the next
    # scenario's sign-ins (the database, and LLDAP on it, out meanwhile).
    while True:
        prim, since = pg_primary(), time.time()
        while time.time() - since < CNPG_QUIET_S:
            c = Kj("-n", PG_NS, "get", "cluster.postgresql.cnpg.io", PG)
            if cnpg_unsettled(c) or c["status"].get("currentPrimary") != prim:
                break
            time.sleep(5)
        else:
            break
        note(f"settle: CNPG moved during the quiet {CNPG_QUIET_S} s ({cnpg_unsettled(c) or 'a new primary'}): settling again")
        wait_for("the cluster settled", ok, max(30.0, deadline - time.time()), 5)
    # The Hub serving, too: its pod counts as ready before it listens.
    hub.wait_serving(timeout)
    # And its cluster guard holding (contract §6 "On Kubernetes"): after a
    # node's restart its NetworkPolicies are enforced again only once the
    # node's policy controller has synced; a guard pass in that window
    # finds a denied connection succeeding and refuses every runtime
    # operation until a later pass (fail closed, as it must: k3d
    # 46344644779's ha_n_minus_1 met that 503).
    def guard_holds():
        code, body = hub("GET", "/api/runtime")
        assert code == 200 and isinstance(body, dict) and body.get("verified") is True, \
            f"the Hub's cluster guard: {code} {str(body.get('why') if isinstance(body, dict) else body)[:200]}"
        return True
    wait_for("the Hub's cluster guard holding", guard_holds, timeout, 5)


# ── the Hub's admin API (a port-forward; the proxy secret from .env) ──

def env_value(key: str) -> str:
    with open(".env") as f:
        for line in f:
            if line.startswith(key + "="):
                return line.rstrip("\n").split("=", 1)[1]
    raise AssertionError(f".env has no {key}")


SECRET = ""


class Forward:
    """kubectl port-forward to <target> (svc/hub, pod/<name>) on a free
    local port; ended with the object."""

    def __init__(self, target: str, port: int, ns: str = NS):
        self.log = tempfile.NamedTemporaryFile(prefix="pf-", delete=False)
        self.p = subprocess.Popen(["kubectl", "--context", CTX, "-n", ns, "port-forward", "--address", "127.0.0.1", target, f":{port}"],
                                  stdout=self.log, stderr=subprocess.STDOUT)
        self.port = 0
        for _ in range(100):
            m = re.search(rb"Forwarding from 127\.0\.0\.1:(\d+)", open(self.log.name, "rb").read())
            if m:
                self.port = int(m.group(1))
                break
            time.sleep(0.2)
        if not self.port:
            tail = open(self.log.name).read()[-300:]
            self.close()  # never leave kubectl running behind a failed forward
            raise AssertionError(f"no port-forward to {target}: {tail}")

    def close(self) -> None:
        self.p.terminate()
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()
        os.unlink(self.log.name)


def hub_call(port: int, method: str, path: str, body=None, timeout: float = 60) -> tuple[int, object]:
    for attempt in range(4):
        try:
            return _hub_call(port, method, path, body, timeout)
        except (ConnectionError, urllib.error.URLError, http.client.RemoteDisconnected):
            if attempt == 3:
                raise
            time.sleep(2)
    raise AssertionError("unreachable")


def _hub_call(port: int, method: str, path: str, body=None, timeout: float = 60) -> tuple[int, object]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method, headers={
        "X-Portcullis-Proxy-Secret": SECRET, "X-Forwarded-User": "admin", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            code, raw = r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        code, raw = e.code, e.read().decode()
    try:
        return code, json.loads(raw) if raw else ""
    except ValueError:
        return code, raw


class HubAPI:
    """The Hub through svc/hub, re-forwarded when the forward broke (a Hub
    pod went away)."""

    def __init__(self):
        self.f: Forward | None = None

    def __call__(self, method: str, path: str, body=None, timeout: float = 60) -> tuple[int, object]:
        for attempt in (1, 2, 3):
            if self.f is None:
                self.f = Forward("svc/hub", 8888)
            try:
                return hub_call(self.f.port, method, path, body, timeout)
            except (urllib.error.URLError, ConnectionError, TimeoutError):
                self.f.close()
                self.f = None
                if attempt == 3:
                    raise
                time.sleep(3)
        raise AssertionError("unreachable")

    def wait_serving(self, timeout: float = 600, path: str = "/api/instances") -> int:
        """Until the leading Hub answers over HTTP (any status but 503
        "standing by"), re-forwarding after every refused connection; its
        HTTP status. A Hub pod is Ready the moment its container starts (it
        has no readiness probe) but listens only once it holds the Lease
        (contract §20.5), up to LeaseDuration after the previous holder's
        last renewal, then its start (k3d run 46159195822: Running 16:32:30,
        the Lease 16:32:49, listening 16:32:54); and kubectl port-forward
        exits at the first connection the pod refuses, so a pod-Ready wait
        or a fixed retry budget isn't enough."""
        deadline, last = time.time() + timeout, ""
        while True:
            try:
                if self.f is None:
                    self.f = Forward("svc/hub", 8888)
                code, out = _hub_call(self.f.port, "GET", path, None, 10)
                if code != 503:
                    return code
                last = f"HTTP 503: {str(out)[:120]}"
            except (urllib.error.URLError, ConnectionError, TimeoutError, http.client.HTTPException, AssertionError) as e:
                last = f"{type(e).__name__}: {e}"
                if self.f is not None:
                    self.f.close()
                    self.f = None
            if time.time() > deadline:
                raise AssertionError(f"the Hub answering through svc/hub: not within {timeout:.0f} s ({last})")
            time.sleep(3)

    def ok(self, method: str, path: str, body=None, want: int = 200):
        code, out = self(method, path, body)
        assert code == want, f"{method} {path}: HTTP {code} (want {want}): {str(out)[:600]}"
        return out


hub = HubAPI()


# ── scenarios ──

def pg_primary() -> str:
    c = Kj("-n", PG_NS, "get", "cluster.postgresql.cnpg.io", PG)
    return c["status"]["currentPrimary"]


# The API server couldn't reach the pod's kubelet: the exec never started.
# k3s' servers reach kubelets through tunnels every agent opens to every
# server; after a server node restarts, the other nodes' tunnels to it come
# back a few seconds after it is Ready, and until then the requests the
# load balancer gives that server answer 502 (k3d run 52518462187: a SELECT
# went through, the DROP 0.7 s later "error dialing backend: proxy error
# from 127.0.0.1:6443 while dialing 10.215.0.1:10250, code 502").
KUBELET_TUNNEL_ERR = re.compile(r"unable to upgrade connection: error dialing backend")
# The API server itself wasn't there: the request never reached it (or its
# handler), so nothing ran either. k3s answers 503 "apiserver not ready"
# from its own listener while its apiserver starts; the cut node's k3s can
# restart right after the heal, its Node already Ready again, and the load
# balancer hands it requests at once (k3d runs 53094437034 and 53110432055,
# attempt 1: server-2 / server-1 started again 1.5 s / 2.6 s before the
# SELECT after start_node). kubectl's own "connection ... refused" is the
# load balancer itself not answering.
APISERVER_DOWN_ERR = re.compile(r"Error from server \(ServiceUnavailable\): apiserver not ready"
                                r"|The connection to the server \S+ was refused")


def not_started(err: str) -> bool:
    """kubectl failed before its request ran anything (a retry is safe)."""
    return bool(KUBELET_TUNNEL_ERR.search(err) or APISERVER_DOWN_ERR.search(err))


def psql(pod, sql: str, timeout: float = 8, tunnel_wait: float = 0) -> str:
    """psql in the pod (a name, or a function that names it, asked again
    on every try); `tunnel_wait` s of retries while kubectl's request
    can't start (not_started(): nothing ran, so a retry never runs the SQL
    twice), for the calls right after a node restart."""
    deadline = time.time() + tunnel_wait
    while True:
        try:
            name = pod() if callable(pod) else pod
            return K("-n", PG_NS, "exec", "-i", name, "-c", "postgres", "--", "psql", "-X", "-q", "-t", "-A", "-v",
                     "ON_ERROR_STOP=1", "-d", "postgres", "-f", "-", inp=sql, timeout=timeout)
        except AssertionError as e:
            if not not_started(str(e)) or time.time() > deadline:
                raise
            time.sleep(2)


class Writer(threading.Thread):
    """One INSERT a second into the CNPG primary (as postgres, over the
    pod's local socket); a row is committed when psql returned 0 (with
    synchronous replication ANY 1, a standby has it). Records each commit's
    time; re-resolves the primary on a failure."""

    def __init__(self):
        super().__init__(daemon=True)
        self.stop = threading.Event()
        self.committed: list[tuple[int, float]] = []
        self.failures = 0
        self.n = 0

    def run(self) -> None:
        pod = None
        while not self.stop.is_set():
            self.n += 1
            try:
                pod = pod or pg_primary()
                psql(pod, f"INSERT INTO e2e_ha_rows (n) VALUES ({self.n});", timeout=5)
                self.committed.append((self.n, time.time()))
            except Exception:  # noqa: BLE001 — counted; the primary is asked again
                self.failures += 1
                pod = None
            self.stop.wait(1)

    def resumed_after(self, t: float) -> float:
        later = [at for _, at in self.committed if at > t]
        return later[0] - t if later else -1


def cnpg_failover() -> None:
    c = Kj("-n", PG_NS, "get", "cluster.postgresql.cnpg.io", PG)
    assert c["spec"]["instances"] >= 2, f"CNPG has {c['spec']['instances']} instance(s): not HA"
    p0 = pg_primary()
    psql(p0, "DROP TABLE IF EXISTS e2e_ha_rows; CREATE TABLE e2e_ha_rows (n int PRIMARY KEY, at timestamptz DEFAULT now());")
    w = Writer()
    w.start()
    node, d2 = "", -1.0
    try:
        wait_for("the writer's first rows", lambda: len(w.committed) >= 5, 60, 1)
        # 1: the primary's pod deleted.
        t = time.time()
        K("-n", PG_NS, "delete", "pod", p0, "--wait=false")
        wait_for("writes resume after the primary pod's deletion", lambda: w.resumed_after(t) >= 0, 60, 1)
        d1 = w.resumed_after(t)
        p1 = wait_for("a new primary", lambda: (pg_primary() != p0 and pg_primary()), 60)
        note(f"ha_cnpg_failover: primary pod {p0} deleted → writes resumed after {d1:.1f} s (new primary {p1})")
        assert d1 <= 60, f"writes resumed after {d1:.1f} s (> 60)"
        # 2: the new primary's node container killed.
        node = Kj("-n", PG_NS, "get", "pod", p1)["spec"]["nodeName"]
        wait_for("the writer committing again", lambda: len([1 for _, at in w.committed if at > time.time() - 3]) > 0, 30, 1)
        t = kill_node(node)
        tn = not_ready_at(node, t)
        wait_for(f"writes resume after node {node} died", lambda: w.resumed_after(t) >= 0, 240, 1)
        d2 = w.resumed_after(tn)
        note(f"ha_cnpg_failover: node {node} (primary {p1}) cut off → NotReady after {tn - t:.1f} s → writes resumed "
             f"{w.resumed_after(t):.1f} s after the cut, {d2:.1f} s after NotReady (new primary {pg_primary()})")
        time.sleep(5)
    finally:
        w.stop.set()
        w.join(15)
    if node:
        start_node(node)
    want = {n for n, _ in w.committed}
    # After start_node: the restarted server's kubelet tunnels and its
    # apiserver (psql, and pg_primary's own kubectl get, retried).
    got = {int(x) for x in psql(pg_primary, "SELECT n FROM e2e_ha_rows;", tunnel_wait=60).split()}
    lost = sorted(want - got)
    note(f"ha_cnpg_failover: {len(want)} rows committed, {len(lost)} lost, {w.failures} failed attempts")
    assert not lost, f"committed rows lost: {lost[:20]}"
    # The node's own loss is detected by the kubelet's lease (k3s'
    # node-monitor grace); the failover itself is CNPG's: 60 s from there.
    assert 0 <= d2 <= 60, f"writes resumed {d2:.1f} s after the node went NotReady (> 60)"
    psql(pg_primary, "DROP TABLE e2e_ha_rows;", tunnel_wait=60)


# ── core PostgreSQL's major upgrade on CloudNativePG (database upgrades,
#    plan 4 part B; e2e-ha-k3d-phases.sh init starts the Cluster on
#    PostgreSQL 17 through charts/portcullis/kube-images.json) ──

def cli(*args: str, timeout: float = 3600, log: str = "db-upgrade-cli.log") -> tuple[int, str]:
    """./portcullis <args> from the checkout (the job's environment): its
    exit code and its output (stdout + stderr), appended to the artifact log."""
    r = subprocess.run(["./portcullis", *args], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    out = r.stdout + r.stderr
    os.makedirs(ART, exist_ok=True)
    with open(os.path.join(ART, log), "a") as f:
        f.write(f"$ ./portcullis {' '.join(args)}\n{out}\n[exit {r.returncode}]\n")
    return r.returncode, out


def pg_cluster() -> dict:
    return Kj("-n", PG_NS, "get", "cluster.postgresql.cnpg.io", PG)


def pg_data_major() -> int:
    return int(pg_cluster()["status"]["pgDataImageInfo"]["majorVersion"])


def psql_db(db: str, sql: str, timeout: float = 30) -> str:
    return K("-n", PG_NS, "exec", "-i", pg_primary(), "-c", "postgres", "--", "psql", "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1",
             "-d", db, "-f", "-", inp=sql, timeout=timeout).strip()


def pg_data_digest() -> dict:
    """What must survive an upgrade: Keycloak's users (as a set: Keycloak
    imports LDAP users on a lookup at any time, so only "none lost" is
    stable — e2e-dbupgrade's lesson) and realms, LLDAP's people and
    groups, and the harness's own canary rows."""
    return {
        "keycloak_users": set(psql_db("keycloak", "SELECT u.id || ':' || u.username FROM user_entity u;").split()),
        "keycloak_realms": psql_db("keycloak", "SELECT string_agg(name, ',' ORDER BY name) FROM realm;"),
        "lldap": psql_db("lldap", "SELECT md5(coalesce(string_agg(user_id || ':' || email, ',' ORDER BY user_id), '')) || '/' || "
                                  "(SELECT count(*) FROM groups) FROM users;"),
        "canary": psql_db("postgres", "SELECT md5(string_agg(n::text || v, ',' ORDER BY n)) FROM e2e_dbup;"),
    }


def pg_data_kept(before: dict, after: dict) -> str:
    """"" when after holds everything of before (Keycloak's users: none
    lost; the rest equal), else what differs."""
    lost = sorted(before["keycloak_users"] - after["keycloak_users"])
    if lost:
        return f"Keycloak users lost: {lost[:10]}"
    for k in ("keycloak_realms", "lldap", "canary"):
        if before[k] != after[k]:
            return f"{k}: {before[k]} → {after[k]}"
    return ""


def keycloak_replicas() -> int:
    n = 0
    for kind in ("statefulsets", "deployments"):
        for w in Kj("-n", NS, "get", kind, "-l", "portcullis.io/component=keycloak")["items"]:
            n += w["spec"].get("replicas", 1)
    return n


def images_json_pg() -> str:
    with open("charts/portcullis/kube-images.json") as f:
        return json.load(f)["images"]["postgres"]


# The major ha_db_upgrade starts from (e2e-ha-k3d-phases.sh E2E_HA_PG_OLD):
# the one existing installs run.
PG_OLD = 18


def db_upgrade() -> None:
    """CNPG PG_OLD (18, the major existing installs run) → kube-images.json's
    (19) through ./portcullis db upgrade: the chart guard keeps a plain `up`
    on the old major; the HA preconditions refuse (a maintenance window, a
    cordoned server), nothing changed; a forced failure of CloudNativePG's
    Job (a reg* column pg_upgrade refuses) rolls back by the image; then
    the real upgrade: data intact, 3/3 on the new major, a new archive name, sign-in
    back; a second run is a no-op."""
    c = pg_cluster()
    assert pg_data_major() == PG_OLD, f"the Cluster starts on PostgreSQL {pg_data_major()}, not {PG_OLD} (e2e-ha-k3d-phases.sh init pins {PG_OLD})"
    old_image = c["spec"]["imageName"]
    # --resume with no upgrade recorded releases nodeadm's hold (one an
    # interrupted run left: a kept cluster's earlier run, cancelled).
    rc, out = cli("db", "upgrade", "--resume")
    assert rc == 0 and "No upgrade of core's PostgreSQL under way" in out, f"db upgrade --resume: {rc} {out[-400:]}"
    psql_db("postgres", "DROP TABLE IF EXISTS e2e_dbup; CREATE TABLE e2e_dbup (n int PRIMARY KEY, v text NOT NULL);"
                        "INSERT INTO e2e_dbup SELECT g, md5(g::text) FROM generate_series(1, 5000) g;")
    before = pg_data_digest()
    kc_replicas = keycloak_replicas()
    # kube-images.json back to the checkout's (the new major): a plain up keeps
    # the old one.
    subprocess.run(["git", "checkout", "--", "charts/portcullis/kube-images.json"], check=True, timeout=30)
    target = images_json_pg()
    m = re.search(r":([0-9]+)\.", target)
    assert m and int(m.group(1)) > PG_OLD, f"the checkout's kube-images.json postgres is {target}, not newer than {PG_OLD}"
    new = int(m.group(1))
    rc, out = cli("db", "status")
    assert rc == 0 and f"PostgreSQL {PG_OLD}" in out and f"pending:   PostgreSQL {PG_OLD} → {new}" in out, f"db status: {rc} {out[-600:]}"
    rc, out = cli("up", timeout=1800)
    assert rc == 0, f"a plain up with kube-images.json on {new} failed: {out[-800:]}"
    assert pg_cluster()["spec"]["imageName"] == old_image and pg_data_major() == PG_OLD, "a plain up changed the Cluster's major"
    note(f"ha_db_upgrade: a plain up with kube-images.json on {new} kept the Cluster on {PG_OLD} (the guard's pin)")

    def refused(why: str, want: str) -> None:
        rc, out = cli("db", "upgrade", "--yes")
        assert rc != 0 and want in out, f"{why}: db upgrade {rc}, want a refusal naming {want!r}: {out[-800:]}"
        assert "nothing changed" in out, f"{why}: the refusal doesn't say nothing changed: {out[-400:]}"
        # The Cluster as it was: the same image and data major, no upgrade
        # target (a maintenance window drains its node's instance itself,
        # so readiness isn't the refusal's to keep).
        c2 = pg_cluster()
        assert c2["spec"]["imageName"] == old_image and pg_data_major() == PG_OLD and not c2["status"].get("targetPGDataImageInfo"), \
            f"{why}: the Cluster changed ({c2['spec']['imageName']}, {c2['status'].get('phase')})"
        assert not [j for j in Kj("-n", PG_NS, "get", "jobs")["items"] if j["metadata"]["name"].endswith("-major-upgrade")], f"{why}: an upgrade Job exists"
        # Keycloak never stopped (a drain may leave one replica Pending:
        # that's the maintenance window's, not the refusal's).
        assert keycloak_replicas() == kc_replicas, f"{why}: Keycloak was scaled ({keycloak_replicas()} of {kc_replicas})"
        note(f"ha_db_upgrade: refused with {why} ({want})")
    # A maintenance window: nodeadm refuses its hold.
    prim_node = Kj("-n", PG_NS, "get", "pod", pg_primary())["spec"]["nodeName"]
    other = next(n["metadata"]["name"] for n in Kj("get", "nodes", "-l", "node-role.kubernetes.io/control-plane=true")["items"]
                 if n["metadata"]["name"] != prim_node)
    rc, out = cli("ha", "maintenance", other, "on", "--confirm", timeout=1200)
    assert rc == 0, f"maintenance on {other}: {out[-600:]}"
    try:
        refused(f"{other} in maintenance", "is in maintenance")
    finally:
        cli("ha", "maintenance", other, "off", timeout=600)
    settle()
    # A cordoned server: no server free for each re-clone.
    K("cordon", other)
    try:
        refused(f"{other} cordoned", "schedulable server(s)")
    finally:
        K("uncordon", other)
    # A forced failure: pg_upgrade refuses a reg* column, CloudNativePG's
    # Job fails, the CLI sets the image back.
    psql_db("postgres", "DROP TABLE IF EXISTS e2e_dbup_fail; CREATE TABLE e2e_dbup_fail (p regproc); INSERT INTO e2e_dbup_fail VALUES ('now');")
    t = time.time()
    rc, out = cli("db", "upgrade", "--yes")
    assert rc != 0 and f"rolled back, PostgreSQL {PG_OLD} runs as before" in out, f"the forced failure: {rc} {out[-1200:]}"
    note(f"ha_db_upgrade: the forced Job failure rolled back in {time.time() - t:.0f} s")
    wait_for(f"CNPG healthy on {PG_OLD} again", lambda: not cnpg_unsettled(pg_cluster()) and pg_data_major() == PG_OLD, 600, 5)
    assert pg_cluster()["spec"]["imageName"] == old_image, "the rollback left another image"
    assert not [j for j in Kj("-n", PG_NS, "get", "jobs")["items"] if j["metadata"]["name"].endswith("-major-upgrade")], "the failed Job is still there"
    why = pg_data_kept(before, pg_data_digest())
    assert not why, f"the data changed across the rolled-back upgrade: {why}"
    psql_db("postgres", "DROP TABLE e2e_dbup_fail;")
    settle()
    state["session"].assert_open("after the rolled-back upgrade")
    # The upgrade.
    t = time.time()
    rc, out = cli("db", "upgrade", "--yes")
    took = time.time() - t
    assert rc == 0 and f"Core's PostgreSQL is {new}" in out, f"db upgrade: {rc} {out[-1500:]}"
    note(f"ha_db_upgrade: {PG_OLD} → {new} in {took:.0f} s")
    c = pg_cluster()
    assert pg_data_major() == new and c["spec"]["imageName"] == target, f"after: data {pg_data_major()}, image {c['spec']['imageName']}"
    wait_for(f"CNPG 3/3 on {new}", lambda: not cnpg_unsettled(pg_cluster()), 900, 10)
    assert psql_db("postgres", "SHOW server_version_num;").startswith(str(new)), f"the server isn't {new}"
    why = pg_data_kept(before, pg_data_digest())
    assert not why, f"the data changed: {why}"
    for p in pods(PG_NS, "cnpg.io/podRole=instance"):
        v = K("-n", PG_NS, "exec", p["metadata"]["name"], "-c", "postgres", "--", "psql", "-XtAq", "-c", "SHOW server_version_num;").strip()
        assert v.startswith(str(new)), f"{p['metadata']['name']} runs {v}"
    settle()
    state["session"].assert_open("after the upgrade")
    # A fresh sign-in through Keycloak on the upgraded database.
    wait_for(f"a fresh sign-in on PostgreSQL {new}", lambda: state["session"].signin(), 180, 10)
    rc, out = cli("db", "upgrade", "--yes")
    assert rc == 0 and "nothing to upgrade" in out, f"a second run: {rc} {out[-400:]}"
    psql_db("postgres", "DROP TABLE e2e_dbup;")


def sentinel(*cmd: str, pod: str = "sessions-sentinel-0") -> str:
    return K("-n", NS, "exec", pod, "--", "valkey-cli", "--no-auth-warning", "-t", "2", "--user", "sessions-admin",
             "-h", "127.0.0.1", "-p", "26379", *cmd, timeout=15)


def sentinel_kv(out: str) -> list[str]:
    """valkey-cli's flat answer (one field per line, no tty) as a list."""
    return [ln for ln in out.splitlines() if ln != ""]


def sentinel_kvs(out: str) -> list[list[str]]:
    """SENTINEL replicas' answer: one flat key/value list per replica, each
    starting at its "name" key."""
    flat, out_ = sentinel_kv(out), []
    for i in range(0, len(flat) - 1, 2):
        if flat[i] == "name":
            out_.append([])
        if out_:
            out_[-1] += flat[i:i + 2]
    return out_


def sentinel_unsettled(master: list[str], replicas: list[list[str]]) -> str | None:
    """Why the session store isn't settled for the next scenario (Task 36
    ruling R36-6), None when it is: the master's flags exactly "master" (no
    s_down / o_down / failover in progress), a replica flagged exactly
    "slave" with its link ok, and Sentinel's failover delay — 2 ×
    failover-timeout, its own 'Next failover delay' — past since the last
    failover (the master's role-reported-time; a Sentinel restart resets
    it, which only waits longer)."""
    kv = dict(zip(master[0::2], master[1::2]))
    if kv.get("flags") != "master":
        return f"the master's flags {kv.get('flags')!r}"
    good = [r for r in replicas if dict(zip(r[0::2], r[1::2])).get("flags") == "slave"
            and dict(zip(r[0::2], r[1::2])).get("master-link-status") == "ok"]
    if not good:
        return "no good replica of the master"
    since, delay = int(kv.get("role-reported-time", "0")), 2 * int(kv.get("failover-timeout", "60000"))
    if since < delay:
        return f"the last failover {since / 1000:.0f} s ago (Sentinel's failover delay is {delay / 1000:.0f} s)"
    return None


SENTINEL_PODS = ("sessions-sentinel-0", "sessions-sentinel-1", "sessions-sentinel-2")
VALKEY_PODS = ("sessions-0", "sessions-1")


def sentinel_named(out: str) -> str:
    """get-master-addr-by-name's answer as the pod's short name ("" = none)."""
    return (out.split() or [""])[0].split(".")[0]


def valkey_role(out: str) -> str:
    """INFO replication's role ("" = no answer)."""
    return next((ln.split(":", 1)[1].strip() for ln in out.splitlines() if ln.startswith("role:")), "")


def sessions_view() -> tuple[dict, dict]:
    """Each Sentinel's master (short name) and each Valkey pod's role, asked
    in the pods (their own VALKEYCLI_AUTH, nothing on argv)."""
    cli = ("valkey-cli", "--no-auth-warning", "-t", "2", "--user", "sessions-admin", "-h", "127.0.0.1")
    named = {p: sentinel_named(K("-n", NS, "exec", p, "-c", "sessions-sentinel", "--", *cli, "-p", "26379",
                                 "SENTINEL", "get-master-addr-by-name", "portcullis-sessions", ok=False, timeout=15))
             for p in SENTINEL_PODS}
    roles = {p: valkey_role(K("-n", NS, "exec", p, "-c", "sessions", "--", *cli, "info", "replication", ok=False, timeout=15))
             for p in VALKEY_PODS}
    return named, roles


def sessions_split(named: dict, roles: dict) -> str | None:
    """Why the session store isn't one consistent view, None when it is
    (HA follow-ups 3, item A; VM run 47514399323: one Sentinel named
    sessions-1, two sessions-0, and forward-auth wrote to a replica): all
    three Sentinels answer and name one pod, which says role:master, and
    the other says role:slave."""
    silent = [p for p in SENTINEL_PODS if not named.get(p)]
    if silent:
        return f"Sentinels with no answer: {silent}"
    if len(set(named.values())) != 1:
        return "the Sentinels disagree on the master: " + " ".join(f"{p}={named[p]}" for p in SENTINEL_PODS)
    m = named[SENTINEL_PODS[0]]
    if roles.get(m) != "master":
        return f"the master the Sentinels name ({m}) says role {roles.get(m) or 'unknown (no answer)'}"
    bad = [f"{p}={roles.get(p) or 'no answer'}" for p in VALKEY_PODS if p != m and roles.get(p) != "slave"]
    if bad:
        return f"no replica of {m}: {bad}"
    return None


# Two in-pod scripts (HA follow-ups 3, item A): forget the master, then
# monitor $1 again with the CLI's settings (the Secret's
# sentinel-monitor.conf, mounted in the Sentinel: the password stays in the
# pod, on valkey-cli's stdin).
_SENTINEL_FORGET = 'echo "SENTINEL REMOVE portcullis-sessions" | valkey-cli --no-auth-warning -t 5 --user sessions-admin -h 127.0.0.1 -p 26379'
_SENTINEL_MONITOR = ('{ echo "SENTINEL MONITOR portcullis-sessions $1 6379 2"; '
                     "sed -n 's/^sentinel \\([a-z-]*\\) portcullis-sessions \\(.*\\)$/SENTINEL SET portcullis-sessions \\1 \\2/p' /etc/sessions-ha/sentinel-monitor.conf; } "
                     "| valkey-cli --no-auth-warning -t 5 --user sessions-admin -h 127.0.0.1 -p 26379")


def make_sentinel_stale(stale: str, master: str, replica: str) -> None:
    """One Sentinel left naming the replica at the others' config epoch:
    the state Valkey's Sentinel can't leave by itself (VM run 47514399323:
    a hello's newer epoch adopted, the new master's name unresolvable).
    Every Sentinel forgets the master first (all config epochs back to 0,
    no hello can carry a newer one), then two monitor the master and
    `stale` the replica; equal epochs, so no hello moves it."""
    svc = "sessions-pods.portcullis.svc.cluster.local"
    for p in SENTINEL_PODS:
        out = K("-n", NS, "exec", p, "-c", "sessions-sentinel", "--", "sh", "-c", _SENTINEL_FORGET, timeout=20)
        assert out.strip() == "OK", f"{p}: SENTINEL REMOVE answered {out.strip()[:120]!r}"
    for p in SENTINEL_PODS:
        host = f"{replica if p == stale else master}.{svc}"
        out = K("-n", NS, "exec", p, "-c", "sessions-sentinel", "--", "sh", "-c", _SENTINEL_MONITOR, "_", host, timeout=20)
        assert out.split() and all(x == "OK" for x in out.split()), f"{p}: re-monitoring answered {out.strip()[:160]!r}"


def pod_ready(name: str) -> bool:
    try:
        return ready(Kj("-n", NS, "get", "pod", name))
    except Exception:  # noqa: BLE001  (gone or the API moving: not ready)
        return False


def pod_restarts(name: str) -> int:
    try:
        return sum(c.get("restartCount", 0) for c in Kj("-n", NS, "get", "pod", name)["status"].get("containerStatuses", []))
    except Exception:  # noqa: BLE001
        return -1


def sentinel_stale(signins=None) -> None:
    """HA follow-ups 3, item A: a Sentinel left naming the replica (equal
    epochs: it never converges by itself) is taken out of the clients'
    Service at once (its readiness: its master says role:slave), restarted
    once stale for 10 s (its liveness), and its start re-reads the master:
    within 90 s all three name the master again. `signins` (optional): a
    callable run meanwhile, returning the failures it saw."""
    named, roles = sessions_view()
    why = sessions_split(named, roles)
    assert not why, f"the session store before the drill: {why}"
    master = named[SENTINEL_PODS[0]]
    replica = next(p for p in VALKEY_PODS if p != master)
    stale = SENTINEL_PODS[1]
    r0 = pod_restarts(stale)
    make_sentinel_stale(stale, master, replica)
    t0 = time.time()
    named, _ = sessions_view()
    assert named[stale] == replica and all(named[p] == master for p in SENTINEL_PODS if p != stale), \
        f"the stale state wasn't made: {named}"
    note(f"ha_sentinel_stale: {stale} names the replica {replica}, the others the master {master}")
    unready = wait_for(f"{stale} not ready (it names a replica)", lambda: (not pod_ready(stale)) and time.time() - t0, 20, 0.5)
    failed = signins() if signins else 0
    wait_for("every Sentinel naming the master again", lambda: not sessions_split(*sessions_view()), 90, 2)
    d = time.time() - t0
    assert pod_restarts(stale) > r0, f"{stale} converged without a restart: {pod_restarts(stale)} restarts (was {r0})"
    note(f"ha_sentinel_stale: {stale} not ready after {unready:.1f} s, restarted, all three name {master} {d:.0f} s after"
         + (f"; {failed} sign-ins failed meanwhile" if signins else ""))
    assert failed <= 3, f"{failed} sign-ins failed with a stale Sentinel (> 3)"


def sentinel_stale_k3d() -> None:
    needs("session")
    s = state["session"]

    def signins() -> int:
        bad = 0
        for _ in range(30):
            bad += 0 if s.signin() else 1
            time.sleep(0.5)
        return bad
    sentinel_stale(signins)


def valkey_master() -> str:
    host = sentinel("SENTINEL", "get-master-addr-by-name", "portcullis-sessions").split()[0]
    return host.split(".")[0]


def sentinel_promotion() -> None:
    m0 = valkey_master()
    assert re.fullmatch(r"sessions-\d+", m0), f"the Sentinels' master is {m0!r}"
    t = time.time()
    K("-n", NS, "delete", "pod", m0, "--wait=false")
    m1 = wait_for("a promoted master", lambda: (valkey_master() != m0 and valkey_master()), 30, 0.5)
    d = time.time() - t
    note(f"ha_sentinel_promotion: master {m0} deleted → {m1} promoted after {d:.1f} s")

    def back_as_replica():
        out = K("-n", NS, "get", "pod", m0, "-o", "json")
        assert ready(json.loads(out)), f"{m0} not ready"
        info = sentinel("SENTINEL", "replicas", "portcullis-sessions")
        return m0 in info and valkey_master() == m1
    wait_for(f"{m0} back as a replica of {m1}", back_as_replica, 180, 3)
    if "session" in state:
        state["session"].assert_open("after the promotion")


def vault_status(pod: str) -> dict:
    return json.loads(K("-n", NS, "exec", pod, "-c", "vault", "--", "vault", "status", "-format=json", ok=False, timeout=10) or "{}")


def vault_active() -> str:
    for p in pods(NS, "portcullis.io/component=vault"):
        st = vault_status(p["metadata"]["name"])
        if st.get("is_self") and st.get("ha_enabled") and not st.get("sealed"):
            return p["metadata"]["name"]
    return ""


def vault_issue(pod: str, cn: str) -> str:
    root = json.load(open("secrets/vault-init.json"))["root_token"]
    out = K("-n", NS, "exec", "-i", pod, "-c", "vault", "--", "sh", "-c",
            'IFS= read -r t; VAULT_TOKEN="$t" VAULT_ADDR=http://127.0.0.1:8200 exec vault write -format=json pki_int/issue/client-cert common_name="$1" ttl=1h',
            "_", cn, inp=root + "\n", timeout=30)
    return json.loads(out)["data"]["serial_number"]


def vault_read_cert(pod: str, serial: str) -> bool:
    out = K("-n", NS, "exec", pod, "-c", "vault", "--", "sh", "-c",
            'VAULT_ADDR=http://127.0.0.1:8200 exec vault read -format=json "pki_int/cert/$1"', "_", serial, timeout=20, ok=False)
    return bool(out) and "BEGIN CERTIFICATE" in out


def vault_raft_leader(pod: str) -> str:
    """The raft leader's node id from pod (list-peers, the root token on stdin)."""
    root = json.load(open("secrets/vault-init.json"))["root_token"]
    out = K("-n", NS, "exec", "-i", pod, "-c", "vault", "--", "sh", "-c",
            'IFS= read -r t; VAULT_TOKEN="$t" VAULT_ADDR=http://127.0.0.1:8200 exec vault operator raft list-peers -format=json',
            inp=root + "\n", timeout=30)
    peers = json.loads(out).get("data", {}).get("config", {}).get("servers") or []
    return next((p.get("node_id", "") for p in peers if p.get("leader")), "")


def vault_signing_pod() -> str:
    """The active voter raft agrees leads (final review ruling C; k3d run
    46645722268: after a partition healed vault-1 still said is_self while
    raft's leader was vault-2, and its pki_node write failed "node is not
    the leader"): raft's leader as the first active-claiming pod's raft
    sees it, when that pod claims active too. Every other pod claiming
    active is logged stale and never used; "" while raft's leader isn't
    (yet) active."""
    active = [p["metadata"]["name"] for p in pods(NS, "portcullis.io/component=vault")
              if (lambda st: st.get("is_self") and st.get("ha_enabled") and not st.get("sealed"))(vault_status(p["metadata"]["name"]))]
    if not active:
        return ""
    try:
        leader = vault_raft_leader(active[0])
    except AssertionError as e:
        print(f"vault: raft's leader unreadable from {active[0]}: {str(e)[-200:]}", flush=True)
        return ""
    for pod in active:
        if pod != leader:
            print(f"vault: {pod} claims active but raft's leader is {leader or 'none'}: stale, not used", flush=True)
    return leader if leader in active else ""


def vault_voters_settled(_: str = "") -> bool:
    """Every voter unsealed in HA mode, agreeing on one leader, its applied
    raft index within 50 of the furthest (a voter on a node healed just
    before may still be catching up: then a delete may leave no quorum)."""
    sts = {p["metadata"]["name"]: vault_status(p["metadata"]["name"]) for p in pods(NS, "portcullis.io/component=vault")}
    view = {n: [st.get("sealed"), st.get("leader_address"), st.get("raft_applied_index")] for n, st in sts.items()}
    idx = [st.get("raft_applied_index") or 0 for st in sts.values()]
    leaders = {st.get("leader_address") for st in sts.values()}
    assert len(sts) == 3 and all(st.get("ha_enabled") and st.get("sealed") is False for st in sts.values()) \
        and len(leaders) == 1 and "" not in leaders and None not in leaders and max(idx) - min(idx) <= 50, f"voters: {json.dumps(view)}"
    # Vault's active node is the raft leader (seen split in CI: the raft
    # leader never took the HA lock after the active one was deleted).
    active = next((n for n, st in sts.items() if st.get("is_self")), "")
    leader = vault_raft_leader(active) if active else ""
    assert active and leader == active, f"the active node {active!r} isn't the raft leader {leader!r}"
    return True


VAULT_HANDOVER_S = 30   # the normal path: the deleted active's raft leadership handed over
VAULT_WATCHDOG_S = 90   # the watchdog path (controller ruling, Task 33): liveGrace 60 s + restart + election


def vault_leader_loss() -> None:
    """The active voter deleted: an active voter again (any voter, a
    recreated pod of the deleted one's name included: a new UID), and it
    issues; the earlier certificate is still readable. Two paths pass
    (controller ruling, Task 33): the normal handover within 30 s, or the
    watchdog within 90 s: Vault's raft leader sometimes never takes the HA
    lock while every standby keeps the deleted active's address
    (hashicorp/vault#10361's signature); serving.sh's liveness restarts a
    voter that can't serve for 60 s, which clears it. The path is noted."""
    a0 = wait_for("an active Vault voter", vault_active, 60)
    # Three healthy voters first (a voter on a node healed just before may
    # still be catching up: then the delete leaves no quorum to elect from).
    wait_for("three settled Vault voters", vault_voters_settled, 180, 5)
    s0 = vault_issue(a0, "e2e-ha-before")
    before = {p["metadata"]["name"]: p for p in pods(NS, "portcullis.io/component=vault")}
    uid0 = before[a0]["metadata"]["uid"]
    restarts0 = {n: sum(c.get("restartCount", 0) for c in p["status"].get("containerStatuses") or []) for n, p in before.items()}
    t = time.time()
    K("-n", NS, "delete", "pod", a0, "--wait=false")
    timeline: list[str] = []

    def active_again() -> str:
        live = {p["metadata"]["name"]: p for p in pods(NS, "portcullis.io/component=vault")}
        sts = {n: vault_status(n) for n in live}
        timeline.append(f"{time.time() - t:5.1f} s " + " ".join(f"{n}:{'A' if st.get('is_self') else '-'}{'S' if st.get('sealed') else ''}"
                                                          f"({(st.get('leader_address') or '?').split('//')[-1].split('.')[0]})" for n, st in sorted(sts.items())))
        return next((n for n, st in sts.items() if st.get("is_self") and st.get("ha_enabled") and not st.get("sealed")
                     and (n != a0 or live[n]["metadata"]["uid"] != uid0)), "")
    try:
        a1 = wait_for("an active voter again", active_again, VAULT_WATCHDOG_S, 0.5)
    except AssertionError:
        print("vault status over the wait (A active, S sealed, (leader)):\n  " + "\n  ".join(timeline[::8] + timeline[-2:]), flush=True)
        try:
            print(f"raft leader (from vault-1's view): {vault_raft_leader('vault-1')}", flush=True)
        except (AssertionError, ValueError, subprocess.TimeoutExpired) as e:
            print(f"raft leader unreadable: {e}", flush=True)
        for p in pods(NS, "portcullis.io/component=vault"):
            print(f"--- {p['metadata']['name']}:\n" + K("-n", NS, "logs", p["metadata"]["name"], "-c", "vault", "--tail", "30", ok=False)[-3000:], flush=True)
        print(K("-n", NS, "get", "pods", "-l", "portcullis.io/component=vault", "-o", "wide", ok=False), flush=True)
        raise
    d = time.time() - t
    after = {p["metadata"]["name"]: p for p in pods(NS, "portcullis.io/component=vault")}
    restarted = sorted(n for n, p in after.items() if n != a0
                       and sum(c.get("restartCount", 0) for c in p["status"].get("containerStatuses") or []) > restarts0.get(n, 0))
    if d <= VAULT_HANDOVER_S:
        path = "handover"
    else:
        # Past 30 s only the watchdog's path counts: a voter restarted by
        # serving.sh's liveness, then an election.
        print("vault status over the wait (A active, S sealed, (leader)):\n  " + "\n  ".join(timeline[::8] + timeline[-2:]), flush=True)
        assert restarted, f"an active voter after {d:.0f} s with no voter restarted: neither the handover (≤ {VAULT_HANDOVER_S} s) nor the watchdog"
        path = f"watchdog (liveness restarted {', '.join(restarted)})"
    note(f"ha_vault_leader_loss: active {a0} deleted → {a1}{' (recreated)' if a1 == a0 else ''} active after {d:.1f} s: path {path}")
    s1 = wait_for("a certificate issued by the new leader", lambda: vault_issue(a1, "e2e-ha-after"), 30, 2)
    assert vault_read_cert(a1, s0), f"the certificate {s0} issued before isn't readable"
    note(f"ha_vault_leader_loss: issued {s1}; {s0} (before) still readable")


def lease_holder() -> str:
    return Kj("-n", NS, "get", "lease", "portcullis-hub")["spec"].get("holderIdentity") or ""


def lease_time(v: str) -> float:
    """A Lease MicroTime (2026-11-24T08:44:15.123456Z) as epoch seconds."""
    from datetime import datetime, timezone
    assert v, "a Lease time missing"
    if "." in v:
        whole, frac = v.rstrip("Z").split(".", 1)
        v = f"{whole}.{frac[:6]}Z"  # RFC 3339 nanoseconds: %f takes 6 digits
    fmt = "%Y-%m-%dT%H:%M:%S.%fZ" if "." in v else "%Y-%m-%dT%H:%M:%SZ"
    return datetime.strptime(v, fmt).replace(tzinfo=timezone.utc).timestamp()


def hub_pods() -> list[str]:
    return sorted(p["metadata"]["name"] for p in pods(NS, "portcullis.io/component=hub") if ready(p))


def second_hub(name: str) -> dict:
    """A second Hub pod: the running Hub's own spec, its own pod name (the
    Lease identity), its data volumes as emptyDirs (two Hubs never share
    a data directory: the Hub's .hub.lock refuses the second), out of the
    hub Service (component hub-e2e-second); created by the CLI's identity,
    which the admission policies don't judge."""
    live = next(p for p in pods(NS, "portcullis.io/component=hub") if ready(p))
    spec = live["spec"]
    for k in ("nodeName", "hostname", "subdomain"):
        spec.pop(k, None)
    vols = []
    for v in spec.get("volumes", []):
        if "persistentVolumeClaim" in v:
            v = {"name": v["name"], "emptyDir": {}}
        vols.append(v)
    spec["volumes"] = vols
    labels = dict(live["metadata"].get("labels", {}))
    labels.pop("pod-template-hash", None)
    labels["portcullis.io/component"] = "hub-e2e-second"
    labels["portcullis.io/e2e-second"] = name  # its copies of the Hub's NetworkPolicies
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": NS, "labels": labels,
            "annotations": live["metadata"].get("annotations", {})}, "spec": spec}


def label_selects(sel: dict, labels: dict) -> bool:
    """A LabelSelector (matchLabels + matchExpressions) against labels."""
    if any(labels.get(k) != v for k, v in (sel.get("matchLabels") or {}).items()):
        return False
    for e in sel.get("matchExpressions") or []:
        k, op, vals = e["key"], e["operator"], e.get("values") or []
        if op == "In":
            ok = k in labels and labels[k] in vals
        elif op == "NotIn":
            ok = not (k in labels and labels[k] in vals)
        elif op == "Exists":
            ok = k in labels
        elif op == "DoesNotExist":
            ok = k not in labels
        else:
            raise AssertionError(f"selector operator {op!r}")
        if not ok:
            return False
    return True


def second_hub_policies(policies: list[dict], hub_labels: dict, second_labels: dict, name: str) -> list[dict]:
    """The second Hub's copies of the NetworkPolicies that select the Hub
    but not the second pod (its component differs: the chart's kube-api,
    hub-to-nodeadm, hub-to-log-ports), each selecting that pod alone. Without
    them default-deny refuses its new connections to the kube API: the
    Lease (k3d run 48848422671). The same network as the Hub, nothing more."""
    out = []
    for p in policies:
        sel = p["spec"].get("podSelector") or {}
        if not label_selects(sel, hub_labels) or label_selects(sel, second_labels):
            continue
        spec = json.loads(json.dumps(p["spec"]))
        spec["podSelector"] = {"matchLabels": {"portcullis.io/e2e-second": name}}
        out.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                    "metadata": {"name": f"{name}-{p['metadata']['name']}"[:63].rstrip("-"),"namespace": p["metadata"]["namespace"],
                                 "labels": {"portcullis.io/e2e-second": name}},
                    "spec": spec})
    return out


def hub_lease_handover() -> None:
    h0 = wait_for("the Lease held by a Hub pod", lambda: lease_holder() in hub_pods() and lease_holder(), 120)
    other = f"hub-e2e-second-{int(time.time()) % 10000}"
    pod = second_hub(other)
    hub_labels = next(p for p in pods(NS, "portcullis.io/component=hub") if ready(p))["metadata"].get("labels", {})
    # Its copies of the Hub's policies first, so even its first connection
    # to the kube API is the Hub's path (never a race with kube-router).
    pols = second_hub_policies(Kj("-n", NS, "get", "networkpolicies")["items"], hub_labels, pod["metadata"]["labels"], other)
    assert any(p["metadata"]["name"].endswith("-kube-api") for p in pols), \
        f"no copy of the Hub's kube-api NetworkPolicy for {other}: {[p['metadata']['name'] for p in pols]}"
    K("apply", "-f", "-", inp=json.dumps({"apiVersion": "v1", "kind": "List", "items": pols}))
    K("apply", "-f", "-", inp=json.dumps(pod))
    try:
        # Its container running (it is never Ready as a standby: readiness
        # is GET /healthz on :8888, and it listens only once it leads).
        wait_for(f"{other}'s container running", lambda: any((c.get("state") or {}).get("running")
                 for c in Kj("-n", NS, "get", "pod", other).get("status", {}).get("containerStatuses") or []), 300, 3)
        # Watched over 30 s: the second pod never holds the Lease and
        # refuses every write (the leader gate, before any handler).
        # (A standby may not listen yet: its start waits on the fence; then
        # a refused connection is no write either.)
        # A standby Hub doesn't listen at all until it leads (contract
        # §20.5 start order: the lock, the write gate, waiting to lead,
        # then hub.New and the listeners), so a write to it is refused at
        # the connection; one that lost the Lease answers 503 "standing
        # by". Anything else is a write. Each attempt counted, and the
        # standby's own log must say it waits for the Lease.
        refused = standing = 0
        t_watch = time.time()
        for _ in range(10):
            assert lease_holder() == h0, f"the Lease moved to {lease_holder()} while {h0} runs"
            try:
                f = Forward(f"pod/{other}", 8888)
                try:
                    code, out = _hub_call(f.port, "POST", "/api/directory/groups", {"name": "e2e-ha-standby"}, 10)
                finally:
                    f.close()
                assert code == 503 and "standing by" in str(out), f"the standby {other} answered a write {code}: {str(out)[:200]}"
                standing += 1
            except (ConnectionError, urllib.error.URLError, http.client.RemoteDisconnected, AssertionError) as e:
                if "answered a write" in str(e) or "Lease moved" in str(e):
                    raise
                refused += 1
            time.sleep(3)
        # A standby is never Ready, so never an endpoint (Task 33b: the
        # Hub's readiness is its listener).
        p2 = Kj("-n", NS, "get", "pod", other)
        assert not ready(p2), f"the standby {other} is Ready while it waits for the Lease (it would be an endpoint): {p2.get('status', {}).get('conditions')}"
        c2 = p2["spec"]["containers"][0]["name"]
        log2 = K("-n", NS, "logs", other, "-c", c2, ok=False)
        assert "leader: waiting for the Lease" in log2 and "Hub listening on" not in log2, \
            f"the standby {other}'s log doesn't show it waiting for the Lease (or it listens): {log2[-600:]}"
        note(f"ha_hub_lease_handover: the standby over {time.time() - t_watch:.0f} s: {refused} writes refused at the connection "
             f"(it doesn't listen before it leads), {standing} answered 503 \"standing by\", the Lease never moved, never Ready; its log waits for the Lease")
        # The holder gone (its Deployment at 0, so only the second is left).
        # A stopping Hub keeps its Lease while it finishes its background
        # operations, up to its grace period (the chart's 60 s), and never
        # releases it: the successor takes it LeaseDuration after the last
        # renewal. So the handover is judged on the Lease's own clock
        # (acquireTime − the holder's last renewTime), and the whole within
        # grace + LeaseDuration + retries. The old Hub's log is followed
        # (it is gone afterwards) to show what its shutdown waited on.
        live0 = Kj("-n", NS, "get", "pod", h0)
        grace = int(live0["spec"].get("terminationGracePeriodSeconds", 30))
        log0 = tempfile.TemporaryFile("w+")
        follow = subprocess.Popen(["kubectl", "--context", CTX, "-n", NS, "logs", "-f", "--since=10s", h0,
                                   "-c", live0["spec"]["containers"][0]["name"]], stdout=log0, stderr=subprocess.STDOUT)
        K("-n", NS, "scale", "deployment/hub", "--replicas=0")
        t = time.time()
        last_renew, gone, spec = "", None, {}
        try:
            while True:
                spec = Kj("-n", NS, "get", "lease", "portcullis-hub")["spec"]
                if spec.get("holderIdentity") == other:
                    break
                if spec.get("holderIdentity") == h0:
                    last_renew = spec.get("renewTime") or last_renew
                if gone is None and not K("-n", NS, "get", "pod", h0, "--ignore-not-found", "-o", "name", ok=False).strip():
                    gone = time.time() - t
                if time.time() - t > grace + LEASE_S + 2 * RETRY_S + 60:
                    print(K("-n", NS, "get", "pods", "-l", "portcullis.io/component in (hub,hub-e2e-second)", "-o", "wide", ok=False), flush=True)
                    print(K("-n", NS, "logs", other, "--tail", "40", ok=False)[-4000:], flush=True)
                    raise AssertionError(f"{other} didn't take the Lease within {time.time() - t:.0f} s (holder {spec.get('holderIdentity')}, last renewal {last_renew})")
                time.sleep(0.5)
        finally:
            follow.terminate()
            follow.wait(10)
            log0.seek(0)
            lines = [ln.rstrip() for ln in log0 if re.search(r"shutdown|leader|interrupted|background|signal|exit", ln, re.I)]
            log0.close()
            print(f"the old Hub {h0}'s shutdown lines:\n  " + "\n  ".join(lines[-30:] or ["(none)"]), flush=True)
        d = time.time() - t
        lag = lease_time(spec.get("acquireTime", "")) - lease_time(last_renew)
        gone_s = "still there" if gone is None else f"gone after {gone:.1f} s"
        note(f"ha_hub_lease_handover: holder {h0} stopped ({gone_s}, grace {grace} s) → {other} holds the Lease after {d:.1f} s, "
             f"{lag:.1f} s after {h0}'s last renewal")
        def writes():
            f = Forward(f"pod/{other}", 8888)
            try:
                r = _hub_call(f.port, "POST", "/api/directory/groups", {"name": "e2e-ha-lease"}, 15)
                if r[0] in (200, 201):
                    _hub_call(f.port, "DELETE", "/api/directory/groups/e2e-ha-lease", {"confirm": "e2e-ha-lease"}, 15)
                return r if r[0] != 503 else None
            except (ConnectionError, urllib.error.URLError, http.client.RemoteDisconnected) as e:
                raise AssertionError(str(e))
            finally:
                f.close()
        code, out = wait_for("the new holder writes", writes, 120, 3)
        assert code in (200, 201), f"the new holder's write: {code} {str(out)[:200]}"
        # The bound (controller ruling, Task 33): LeaseDuration + the
        # stopping Hub's 60 s grace (it renews while its background
        # operations finish: those writes need the fence) + the start.
        # The Lease's own clock: the standby saw the last renewal within a
        # retry and takes the Lease LeaseDuration after it saw it (one more
        # retry). client-go jitters each retry up to RetryPeriod × (1 + 1.2):
        # 2 × 4.4 s, plus 1 s of slack. The whole: the old Hub's grace on top.
        retry = RETRY_S * (1 + 1.2)
        assert lag <= LEASE_S + 2 * retry + 1, f"the Lease taken {lag:.1f} s after the last renewal (> LeaseDuration {LEASE_S} s + 2 jittered retries {retry:.1f} s + 1 s)"
        assert d <= grace + LEASE_S + 2 * retry + 10, f"handover took {d:.1f} s (> grace {grace} s + LeaseDuration {LEASE_S} s + 2 jittered retries + 10 s)"
    finally:
        K("-n", NS, "delete", "pod", other, "--wait=false", ok=False)
        K("-n", NS, "delete", "networkpolicy", "-l", f"portcullis.io/e2e-second={other}", "--wait=false", ok=False)
        K("-n", NS, "scale", "deployment/hub", "--replicas=1")
        # The Hub back and answering before the next scenario: it waits a
        # LeaseDuration for the second pod's Lease, and only then listens.
        def answers() -> bool:
            # Back = a pod of the Deployment holds the Lease (it writes) and
            # the API answers (a person's apps: 200 or 404, never a 5xx; a
            # GET route of its own — the bare user path has no GET, a 405).
            holder = lease_holder()
            assert holder in hub_pods(), f"the Lease held by {holder!r}, not a Hub pod of the Deployment {hub_pods()}"
            try:
                code, out = hub("GET", "/api/directory/users/e2e-ha-pub/apps")
            except (OSError, urllib.error.URLError, http.client.HTTPException, AssertionError) as e:
                raise AssertionError(str(e))
            assert code in (200, 404), f"GET /api/directory/users/e2e-ha-pub/apps: {code} {str(out)[:200]}"
            return True
        t_back = time.time()
        try:
            wait_for("the Hub answering again", answers, 600, 3)
        except AssertionError:
            print(f"Lease holder: {lease_holder()}", flush=True)
            print(K("-n", NS, "get", "pods", "-l", "portcullis.io/component in (hub,hub-e2e-second)", "-o", "wide", ok=False), flush=True)
            for p in pods(NS, "portcullis.io/component=hub"):
                print(K("-n", NS, "logs", p["metadata"]["name"], "--tail", "40", ok=False)[-4000:], flush=True)
            raise
        note(f"ha_hub_lease_handover: the Hub (back at 1) answered {time.time() - t_back:.0f} s after the scale-up")


def gate_policies() -> dict[str, str]:
    """Each group-gate replica's mounted policy (the projected volume),
    read on its node (a k3d node is a container): the kubelet's copy of
    the pod's `hub-data` volume, exactly what the gate's /hub-data shows.
    Never an exec into the gate: its scratch image has no `cat`."""
    out = {}
    for p in pods(NS, "portcullis.io/component=group-gate"):
        n, uid, node = p["metadata"]["name"], p["metadata"]["uid"], p["spec"].get("nodeName")
        if not node:
            continue
        out[n] = docker("exec", node, "sh", "-c",
                        f"cat /var/lib/kubelet/pods/{uid}/volumes/*/hub-data/group-gate-policy.json")
    return out


def published_policy() -> str:
    return Kj("-n", NS, "get", "configmap", "pub-group-gate-policy")["data"]["group-gate-policy.json"]


def published_docs() -> None:
    """A test person in a group until a time (the policy's `expiring`
    list names the membership, so group-gate enforces it); the group
    deleted through the Hub: the Hub publishes the policy without it, and
    every group-gate replica's mounted copy equals it within 20 s of the
    DELETE. (Never LLDAP's admin: a person of its own.)"""
    from datetime import datetime, timedelta, timezone
    u, g = "e2e-ha-pub", f"e2e-ha-pub-{int(time.time()) % 100000}"
    # The Next.js cutover (Hub #144) removed GET /api/directory/users/{u}: /apps answers 200 for an existing person.
    if hub("GET", f"/api/directory/users/{u}/apps")[0] != 200:
        hub.ok("POST", "/api/directory/users", {"username": u, "email": f"{u}@{DOMAIN}", "display_name": "HA publish"})
    hub.ok("POST", "/api/directory/groups", {"name": g})
    until = (datetime.now(timezone.utc) + timedelta(hours=2)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    hub.ok("POST", f"/api/directory/groups/{g}/members", {"username": u, "until": until})
    wait_for(f"{g} in the published policy and every replica's copy",
             lambda: g in published_policy() and len(gate_policies()) >= 2 and all(v == published_policy() for v in gate_policies().values()), 180, 2)
    before = published_policy()
    t = time.time()
    code, out = hub("DELETE", f"/api/directory/groups/{g}", {"confirm": g})
    assert code in (200, 204), f"DELETE {g}: {code} {str(out)[:300]}"
    new = wait_for("the Hub publishes the policy without the group", lambda: (lambda v: v if v != before and g not in v else None)(published_policy()), 30, 0.5)
    tp = time.time() - t
    seen: dict[str, float] = {}

    # The removal has reached a replica once its copy no longer names the
    # group (the Hub may publish again meanwhile: a later document, still
    # without it, counts too).
    def arrived():
        for n, v in gate_policies().items():
            if g not in v and n not in seen:
                seen[n] = time.time() - t
        return len(seen) >= 2 and len(seen) == len(gate_policies())
    try:
        wait_for("the removal in every group-gate replica", arrived, 60, 0.5)
    except AssertionError:
        cur = published_policy()
        print(f"published now: {len(cur)} bytes, names {g}: {g in cur}, = the first after the DELETE: {cur == new}", flush=True)
        for n, v in gate_policies().items():
            print(f"  {n}: {len(v)} bytes, names {g}: {g in v}, = published: {v == cur}, = before: {v == before}", flush=True)
        raise
    note(f"ha_published_docs: published {tp:.1f} s after the DELETE; reached " + ", ".join(f"{n} after {s:.1f} s" for n, s in sorted(seen.items())))
    worst = max(seen.values())
    assert worst <= 20, f"the removal took {worst:.1f} s (> 20) to reach a replica"


def ingress_ips() -> list[str]:
    out = []
    for n in Kj("get", "nodes", "-l", "portcullis.io/ingress=true")["items"]:
        out += [a["address"] for a in n["status"]["addresses"] if a["type"] == "InternalIP"]
    return sorted(out)


class Session:
    """admin's browser session (Playwright Chromium, a virtual passkey),
    reaching Traefik's hostPort on one ingress node."""

    def __init__(self, pw, ip: str, user: str = "admin"):
        import e2e_login  # the setup-link helpers (needs E2E_DOMAIN)
        self.e2e_login = e2e_login
        rules = f"MAP {DOMAIN} {ip},MAP *.{DOMAIN} {ip}"
        self.browser = pw.chromium.launch(args=[f"--host-resolver-rules={rules}"])
        self.ctx = self.browser.new_context()
        self.page = self.ctx.new_page()
        self.page.set_default_timeout(30_000)
        self.auth = e2e_login.Authenticator(self.page)
        link = e2e_login.mint_setup_link(user, "portal")
        e2e_login.setup_link_signin(self.page, link, who=user, mint=lambda: e2e_login.mint_setup_link(user, "portal"),
                                    until=f"https://{DOMAIN}/", label=f"ha-{user}", expect_stepups=1,
                                    import_first=False)  # no compose Keycloak publish on k3d

    def portal_ok(self) -> bool:
        """The portal opens in a page of the session (a navigation: the
        browser's host rules apply, its API request context's don't)."""
        page = self.ctx.new_page()
        try:
            resp = self.goto(page, f"https://{DOMAIN}/")
            return bool(resp) and resp.status == 200 and not self.e2e_login.on_login_pages(page)
        finally:
            page.close()

    def assert_open(self, when: str) -> None:
        assert self.portal_ok(), f"admin's session doesn't open the portal {when}"

    def goto(self, page, url: str):
        """page.goto, once more only when Chromium itself aborted it with
        net::ERR_NETWORK_CHANGED: a k3d node container (re)starting on the
        runner changes the host's interfaces and Chromium drops the request
        in flight (a client-side abort, never a server's answer; seen in
        ha_ldap_node_cut when the cut server's k3s exited and k3d restarted
        it). Noted as a warning, like e2e_login's setup-link retry."""
        try:
            return page.goto(url, wait_until="domcontentloaded", timeout=15_000)
        except Exception as e:  # noqa: BLE001
            if "ERR_NETWORK_CHANGED" not in str(e):
                raise
            print(f"::warning::{url}: Chromium aborted the request (net::ERR_NETWORK_CHANGED: the runner's network changed); once more", flush=True)
            return page.goto(url, wait_until="domcontentloaded", timeout=15_000)

    def attempt(self) -> tuple[int | None, str, str]:
        """The ticket cookie dropped, then the portal once: (the final
        status, the final URL without its query, the page's text)."""
        keep = [c for c in self.ctx.cookies() if not c["name"].startswith("_oauth2_proxy")]
        self.ctx.clear_cookies()
        self.ctx.add_cookies(keep)
        try:
            resp = self.goto(self.page, f"https://{DOMAIN}/")
            return (resp.status if resp else None), self.page.url.split("?")[0], self.page.inner_text("body")[:2000]
        except Exception as e:  # noqa: BLE001 — a failed request
            return None, f"{type(e).__name__}: {str(e).splitlines()[0][:160]}", ""

    def sso_cookie(self) -> bool:
        return any(c["name"] == "KEYCLOAK_IDENTITY" and c["value"] for c in self.ctx.cookies())

    def signin(self) -> bool:
        """One sign-in: the ticket cookie dropped, then the portal: oauth2
        start → Keycloak (its SSO cookie, no prompt) → the callback →
        group-gate → the portal."""
        keep = [c for c in self.ctx.cookies() if not c["name"].startswith("_oauth2_proxy")]
        self.ctx.clear_cookies()
        self.ctx.add_cookies(keep)
        t0 = time.time()
        try:
            resp = self.goto(self.page, f"https://{DOMAIN}/")
            ok = bool(resp) and resp.status == 200 and self.page.url.rstrip("/") == f"https://{DOMAIN}" \
                and not self.e2e_login.on_login_pages(self.page)
            why = "" if ok else f"status {resp.status if resp else None} at {self.page.url.split('?')[0][:120]}"
        except Exception as e:  # noqa: BLE001 — a failed request
            ok, why = False, f"{type(e).__name__}: {str(e).splitlines()[0][:160]}"
        if not ok:
            # Which Keycloak held the browser's auth session (the route
            # suffix of AUTH_SESSION_ID; never the id itself), for the logs.
            route = next((c["value"].rsplit(".", 1)[-1] for c in self.ctx.cookies()
                          if c["name"] == "AUTH_SESSION_ID" and "." in c["value"]), "-")
            print(f"sign-in failed at {time.strftime('%H:%M:%S', time.gmtime(t0))}Z after {time.time() - t0:.1f} s: "
                  f"{why}; auth session on {route}", flush=True)
        return ok

    def close(self) -> None:
        self.browser.close()


def signin_continuity() -> None:
    needs("session")
    s: Session = state["session"]
    kc = sorted(p["metadata"]["name"] for p in pods(NS, "portcullis.io/component=keycloak") if ready(p))
    gg = sorted(p["metadata"]["name"] for p in pods(NS, "portcullis.io/component=group-gate") if ready(p))
    fa = sorted(p["metadata"]["name"] for p in pods(NS, "portcullis.io/component=forward-auth") if ready(p))
    assert len(kc) >= 2 and len(gg) >= 2 and len(fa) >= 2, f"replicas: keycloak {kc}, group-gate {gg}, forward-auth {fa}"
    total, failed, fails = 300, 0, []
    t0 = time.time()
    for i in range(total):
        if i == 30:
            K("-n", NS, "delete", "pod", kc[0], "--grace-period=0", "--force", "--wait=false")
            note(f"ha_signin_continuity: request {i}: Keycloak {kc[0]} killed")
        if i == 150:
            K("-n", NS, "delete", "pod", gg[0], fa[0], "--grace-period=0", "--force", "--wait=false")
            note(f"ha_signin_continuity: request {i}: group-gate {gg[0]} and forward-auth {fa[0]} killed")
        if not s.signin():
            failed += 1
            fails.append((i, round(time.time() - t0, 1), s.page.url.split("?")[0]))
        time.sleep(0.3)
    note(f"ha_signin_continuity: {failed} of {total} sign-ins failed in {time.time() - t0:.0f} s: {fails[:10]}")
    assert failed <= 5, f"{failed} of {total} sign-ins failed (> 5): {fails[:20]}"


def seed_echo() -> None:
    """An instance of the CI template echo (the phases' ha step seeded the
    source), for the N−1 view (GET /api/instances/{id}/availability)."""
    import e2e_ops
    # The drill before may have cut the Hub's node (k3d runs 46103037926,
    # 46159195822: ha_dns_failover_nodeadm_node cut server-0; the new Hub
    # pod is Ready at once but listens only once it holds the Lease).
    hub.wait_serving(600)
    if hub("GET", "/api/instances/echo-ha")[0] == 200:
        return
    acc = e2e_ops.accepted(hub.ok("POST", "/api/instances", {"template": "echo", "id": "echo-ha", "label": "Echo HA",
                                                            "hosts": {"echo": f"echo-ha.{DOMAIN}"}}, want=202))
    rec = e2e_ops.wait(lambda path: hub("GET", path)[1], acc, 600)
    e2e_ops.check_ok(acc, rec)


def n_minus_1() -> None:
    seed_echo()
    v = wait_for("the N−1 view", lambda: (lambda r: r[1] if r[0] == 200 and r[1].get("n_minus_1") else None)(
        hub("GET", "/api/instances/echo-ha/availability")), 120, 5)
    save("n-minus-1.json", v)
    res = {r["node"]: r for r in v["n_minus_1"]}
    servers = sorted(n["metadata"]["name"] for n in Kj("get", "nodes", "-l", "node-role.kubernetes.io/control-plane=true")["items"])
    # The node whose result the scheduler can prove most: not red, and the
    # one holding the most core pods.
    load = {n: len([p for p in Kj("-n", NS, "get", "pods", "--field-selector", f"spec.nodeName={n}")["items"]]) for n in servers}
    cand = [n for n in servers if res.get(n, {}).get("level") in ("green", "yellow")]
    assert cand, f"no server green or yellow: {[(n, res.get(n, {}).get('level')) for n in servers]}"
    node = max(cand, key=lambda n: load[n])
    unplaced = set(res[node]["unplaced"])
    on_node = [p for p in Kj("get", "pods", "-A", "--field-selector", f"spec.nodeName={node}")["items"]
               if not any(o.get("kind") == "DaemonSet" for o in p["metadata"].get("ownerReferences") or [])
               and p["status"].get("phase") == "Running"]
    placeable = []
    for p in on_node:
        ns, name = p["metadata"]["namespace"], p["metadata"]["name"]
        key = name if ns == NS else f"{ns}/{name}"
        # k3d only: the replicated tier is a local-path class here, so a pod
        # on one of its volumes is bound to its node (Longhorn's, on a real
        # cluster, follows it); the check models Longhorn: left out.
        claims = [v["persistentVolumeClaim"]["claimName"] for v in p["spec"].get("volumes", []) if "persistentVolumeClaim" in v]
        if any(c.endswith("-r") for c in claims):
            continue
        # A bare pod (the CLI's NetworkPolicy probes) has no controller to
        # start it again anywhere: the drain just ends it.
        if not p["metadata"].get("ownerReferences"):
            continue
        if key not in unplaced:
            o = p["metadata"]["ownerReferences"][0]
            placeable.append({"ns": ns, "name": name, "uid": p["metadata"]["uid"], "kind": o.get("kind", ""), "owner": o.get("name", "")})
    assert placeable, f"no pod on {node} the check placed (unplaced {sorted(unplaced)}): nothing to prove"
    note(f"ha_n_minus_1: {node} is {res[node]['level']}: unplaced {sorted(unplaced)}; {len(placeable)} placeable pods: "
         + ", ".join(f"{x['ns']}/{x['name']}" for x in placeable))

    def owned(ns: str, kind: str, owner: str) -> list[dict]:
        return [p for p in Kj("-n", ns, "get", "pods")["items"]
                if any(o.get("kind") == kind and o.get("name") == owner for o in p["metadata"].get("ownerReferences") or [])]
    # Every pod of the placeable pods' owners before the drain: a pod
    # judged started elsewhere must be NEW (a UID not seen here), not a
    # sibling replica that already ran on another node.
    groups: dict[tuple[str, str, str], list[dict]] = {}
    for x in placeable:
        groups.setdefault((x["ns"], x["kind"], x["owner"]), []).append(x)
    seen = {g: {p["metadata"]["uid"] for p in owned(*g)} for g in groups}
    try:
        r = subprocess.run(["kubectl", "--context", CTX, "drain", node, "--ignore-daemonsets", "--delete-emptydir-data", "--force",
                            "--timeout=300s"], capture_output=True, text=True, timeout=330)
        assert r.returncode == 0, f"the drain of {node} failed (exit {r.returncode}): {r.stderr.strip()[-600:]}"

        def started():
            missing = []
            for (ns, kind, owner), evicted in groups.items():
                live = owned(ns, kind, owner)
                fresh = [p for p in live if p["metadata"]["uid"] not in seen[(ns, kind, owner)]
                         and p["spec"].get("nodeName") not in (None, node) and ready(p)]
                if kind == "StatefulSet":
                    # The same name, a new UID, Running and Ready off the node.
                    for x in evicted:
                        if not any(p["metadata"]["name"] == x["name"] for p in fresh):
                            missing.append(f"{ns}/{x['name']}")
                elif len(fresh) < len(evicted):
                    missing.append(f"{ns}/{kind}/{owner}: {len(fresh)} new of {len(evicted)} evicted")
            if missing:
                raise AssertionError(f"not started elsewhere as new pods: {missing}")
            return True
        try:
            wait_for(f"every pod the check placed off {node} running elsewhere as a new pod", started, 420, 10)
        except AssertionError:
            print(K("get", "pods", "-A", "-o", "wide", "--field-selector", "status.phase!=Running", ok=False)[-4000:], flush=True)
            for p in Kj("get", "pods", "-A", "--field-selector", "status.phase=Pending")["items"]:
                print(K("-n", p["metadata"]["namespace"], "describe", "pod", p["metadata"]["name"], ok=False)[-1500:], flush=True)
            raise
    finally:
        K("uncordon", node)


def rebalance() -> None:
    """R36-15: every replicated core pod without a claim packed onto one
    server (the other servers cordoned, their pods deleted, all Ready off
    them: on it, or on the small agent where a spread allows; then a
    sign-in served by the packed layout), then the others uncordoned: the
    descheduler (a CronJob every 3 min, after its
    gate sees every primary-site node Ready) spreads them again within 10
    min (placement_problems empty), with at most 3 of the sign-ins made
    meanwhile failing."""
    from placement import placement_problems
    needs("session")
    s: Session = state["session"]
    servers = sorted(n["metadata"]["name"] for n in Kj("get", "nodes", "-l", "node-role.kubernetes.io/control-plane=true")["items"])
    assert len(servers) >= 3, f"servers: {servers}"

    def workloads():
        return [dict(w, kind=k) for k in ("Deployment", "StatefulSet") for w in Kj("-n", NS, "get", k.lower() + "s")["items"]]

    def movable(w):  # a replicated workload whose pods have no claim (a claim pins its pod)
        sp = w["spec"]["template"]["spec"]
        return (w["spec"].get("replicas") or 0) >= 2 and not any("persistentVolumeClaim" in v for v in sp.get("volumes", [])) \
            and not w["spec"].get("volumeClaimTemplates")
    ws = [w for w in workloads() if movable(w)]
    names = sorted(w["metadata"]["name"] for w in ws)
    assert {"keycloak", "forward-auth", "sessions-sentinel"} <= set(names), f"movable workloads: {names}"
    target, others = servers[0], servers[1:]
    note(f"ha_rebalance: packing {names} onto {target} (cordoning {others})")
    try:
        for n in others:
            K("cordon", n)
        for w in ws:
            sel = ",".join(f"{k}={v}" for k, v in w["spec"]["selector"]["matchLabels"].items())
            for p in pods(NS, sel):
                if p["spec"].get("nodeName") != target:
                    K("-n", NS, "delete", "pod", p["metadata"]["name"], "--wait=false")

        def packed():
            live = workloads()
            for w in live:
                if w["metadata"]["name"] in names:
                    want = w["spec"].get("replicas", 1)
                    assert (w.get("status", {}).get("readyReplicas") or 0) >= want, f"{w['metadata']['name']} not ready again"
            # On the target, or a node the others' cordon left open (the
            # small agent: a Sentinel's spread keeps one there, k3d run
            # 47115359012).
            off = [p["metadata"]["name"] for w in ws for p in pods(NS, ",".join(f"{k}={v}" for k, v in w["spec"]["selector"]["matchLabels"].items()))
                   if p["spec"].get("nodeName") in others and not p["metadata"].get("deletionTimestamp")]
            assert not off, f"still on the cordoned {others}: {off}"
            return True
        wait_for(f"every movable replica Ready off {others}", packed, 600, 5)
        # Ready isn't serving yet: the packing deleted replicas directly (no
        # PodDisruptionBudget), maybe every replica of one (both
        # forward-auths, k3d run 48848422671), and Traefik's health checks
        # reach a StatefulSet pod by its headless name, which exists only
        # once the pod is Ready (then a check interval). That tail of the
        # packing's own outage is no rebalance: the packed layout must serve
        # a sign-in before the others are uncordoned and the window opens.
        t_ready, tries = time.time(), [0]

        def serving() -> bool:
            tries[0] += 1
            return s.signin()
        wait_for("the packed layout serving a sign-in", serving, 180, 2)
        note(f"ha_rebalance: the packed layout served a sign-in {time.time() - t_ready:.0f} s after every replica was Ready "
             f"({tries[0] - 1} failed before)")
    finally:
        for n in others:
            K("uncordon", n, ok=False)
    nodes = Kj("get", "nodes")["items"]
    before = placement_problems(workloads(), Kj("-n", NS, "get", "pods")["items"], nodes)
    assert before, "nothing packed: the scenario would prove nothing"
    note(f"ha_rebalance: packed: {before}")
    t0, failed, fails, total = time.time(), 0, [], 0
    spread = None
    while time.time() - t0 < 600:
        total += 1
        if not s.signin():
            failed += 1
            fails.append((total, round(time.time() - t0, 1), s.page.url.split("?")[0]))
        if total % 5 == 0:
            left = placement_problems(workloads(), Kj("-n", NS, "get", "pods")["items"], Kj("get", "nodes")["items"])
            if not left:
                spread = time.time() - t0
                break
        time.sleep(2)
    note(f"ha_rebalance: {failed} of {total} sign-ins failed meanwhile: {fails[:10]}")
    if spread is None:
        jobs = K("-n", NS, "get", "jobs,pods", "-l", "portcullis.io/component=descheduler", "-o", "wide", ok=False)
        print(jobs[-3000:], flush=True)
        for p in pods(NS, "portcullis.io/component=descheduler"):
            print(K("-n", NS, "logs", p["metadata"]["name"], "--all-containers", "--tail=200", ok=False)[-6000:], flush=True)
        raise AssertionError(f"not spread again within 10 min: {placement_problems(workloads(), Kj('-n', NS, 'get', 'pods')['items'], Kj('get', 'nodes')['items'])}")
    note(f"ha_rebalance: spread again {spread:.0f} s after the uncordon")
    assert failed <= 3, f"{failed} of {total} sign-ins failed while rebalancing (> 3): {fails[:20]}"


def sentinel_node_cut() -> None:
    """R36-16: the node of a Sentinel cut (not the session store's master,
    not the Postgres primary's, not the browser's ingress node): 30 sign-ins
    right after, each saving a session through the Sentinels; at most 3
    fail or take over 10 s. Before R36-16 the oauth2-proxies kept dialing
    the cut Sentinel's published address and each save stalled ~15 s (VM
    run 47215407597, ha_vm_lose_small 11/60)."""
    needs("session")
    s: Session = state["session"]
    master = valkey_master()
    nodes = {p["metadata"]["name"]: p["spec"]["nodeName"] for p in pods(NS, "portcullis.io/component=sessions") + pods(NS, "portcullis.io/component=sessions-sentinel")}
    master_node = nodes.get(master)
    pg_node = Kj("-n", PG_NS, "get", "pod", pg_primary())["spec"]["nodeName"]
    node_ip = {n["metadata"]["name"]: a["address"] for n in Kj("get", "nodes")["items"]
               for a in n["status"]["addresses"] if a["type"] == "InternalIP"}
    entry = ingress_ips()[0]
    sent = sorted({nodes[p] for p in nodes if p.startswith("sessions-sentinel-")})
    cands = [n for n in sent if n not in (master_node, pg_node) and node_ip.get(n) != entry]
    assert cands, f"no Sentinel node off the master ({master_node}), the Postgres primary ({pg_node}) and the entry ({entry}): {sent}"
    victim = cands[0]
    for _ in range(3):  # warm-up: the oauth2-proxies hold their Sentinel connections
        s.signin()
    note(f"ha_sentinel_node_cut: cutting {victim} (a Sentinel; master {master} on {master_node})")
    kill_node(victim)
    try:
        bad, times = [], []
        t0 = time.time()
        for i in range(30):
            t = time.time()
            ok = s.signin()
            d = time.time() - t
            times.append(round(d, 1))
            if not ok or d > 10:
                bad.append((i, round(t - t0, 1), round(d, 1), ok, s.page.url.split("?")[0]))
            time.sleep(0.5)
        note(f"ha_sentinel_node_cut: {len(bad)} of 30 sign-ins failed or took over 10 s: {bad[:10]}; times {times}")
        assert len(bad) <= 3, f"{len(bad)} of 30 sign-ins failed or stalled with a Sentinel's node cut (> 3): {bad[:10]}"
    finally:
        heal(victim)


KC_VIEW = re.compile(r"cluster view for channel [^:]+: \[[^\]]*\] \((\d+)\)")


def keycloak_view_size(log: str) -> int | None:
    """The member count of the last Infinispan cluster view in a Keycloak
    log (ISPN000093 / ISPN000094 "… cluster view for channel ISPN: [x|n]
    (N) […]"), None when none."""
    found = KC_VIEW.findall(log)
    return int(found[-1]) if found else None


def mtls_probe_problem(out: str, mode: str) -> str:
    """MtlsProbe.java's verdict: "" when the port answered (CONNECTED for
    plain, SERVER-TLS for the TLS modes) and the peer was REFUSED; else why
    not (a closed port is never a refusal)."""
    lines = out.strip().splitlines()
    first = "CONNECTED" if mode == "plain" else "SERVER-TLS"
    if not any(ln.startswith(first) for ln in lines):
        return f"the port never answered ({first} missing): {out.strip()[:200]}"
    if not lines or not lines[-1].startswith("REFUSED"):
        return f"not refused: {out.strip()[-200:]}"
    return ""


def keycloak_cluster() -> None:
    """R36-22b: Keycloak's replicas form one cluster over DNS_PING (the stack
    portcullis-kubernetes on keycloak-discovery): every replica's last
    cluster view has all of them."""
    want = int(Kj("-n", NS, "get", "statefulset", "keycloak")["spec"]["replicas"])

    def views():
        got = {}
        for p in pods(NS, "portcullis.io/component=keycloak"):
            n = p["metadata"]["name"]
            got[n] = keycloak_view_size(K("-n", NS, "logs", n, "-c", "keycloak", ok=False, timeout=60))
        assert len(got) == want and all(v == want for v in got.values()), f"cluster views {got} (want {want} members in each)"
        return got
    got = wait_for(f"a Keycloak cluster view of {want} in every replica", views, 300, 10)
    note(f"ha_keycloak_cluster: every replica's last view has {want} members: {got}")
    # R36-22c: the cluster's traffic mutually authenticated and encrypted —
    # every replica says so, and a peer without the cluster's certificate
    # (plain TCP, TLS without a client certificate, TLS with a self-signed
    # one) is refused by another replica's JGroups port.
    kc = sorted(p["metadata"]["name"] for p in pods(NS, "portcullis.io/component=keycloak"))
    for n in kc:
        assert "JGroups Encryption enabled (mTLS)" in K("-n", NS, "logs", n, "-c", "keycloak", ok=False, timeout=60), \
            f"{n}: no 'JGroups Encryption enabled (mTLS)' in its log"
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ha", "MtlsProbe.java")).read()
    prober, target = kc[0], Kj("-n", NS, "get", "pod", kc[1])["status"]["podIP"]
    K("-n", NS, "exec", "-i", prober, "-c", "keycloak", "--", "bash", "-c", "cat > /tmp/MtlsProbe.java", inp=src)
    # A throwaway self-signed client certificate (test only, in the pod's tmp).
    K("-n", NS, "exec", prober, "-c", "keycloak", "--", "bash", "-c",
      "rm -f /tmp/rogue.p12; keytool -genkeypair -keystore /tmp/rogue.p12 -storetype PKCS12 -storepass rogue-probe -alias r "
      "-keyalg EC -dname CN=rogue-peer -validity 1 >/dev/null 2>&1", timeout=60)
    for mode in ("plain", "nocert", "rogue"):
        extra = " /tmp/rogue.p12 rogue-probe" if mode == "rogue" else ""
        # stderr too (k3d run 47345657494: a plain probe printed CONNECTED and
        # nothing else to stdout).
        out = K("-n", NS, "exec", prober, "-c", "keycloak", "--", "bash", "-c",
                f"java -Xmx96m -XX:TieredStopAtLevel=1 /tmp/MtlsProbe.java {target} 7800 {mode}{extra} 2>&1; echo \"EXIT=$?\"", ok=False, timeout=90)
        out = "\n".join(ln for ln in out.strip().splitlines() if not ln.startswith("EXIT=0")) if "EXIT=0" in out else out
        why = mtls_probe_problem(out, mode)
        assert not why, f"{prober} → {kc[1]}:7800 ({mode}): {why}"
        note(f"ha_keycloak_cluster: {mode} peer refused by {kc[1]}: {out.strip().splitlines()[-1][:160]}")


# The probe pod's own lookup loop: each lookup bounded (10 s, past
# nslookup's own 5 s), logged as "lookup <start epoch s> <exit status>".
DNS_PROBE_LOOP = ('while :; do s=$(date +%s); timeout 10 nslookup kubernetes.default.svc.cluster.local >/dev/null 2>&1; '
                  'echo "lookup $s $?"; sleep 1; done')


def dns_probe_tally(log: str, t0: float, span: float) -> tuple[int, int, int]:
    """(total, failed, last start) of the probe's lookups started in the
    whole seconds [t0, t0 + span); last start is -1 with none."""
    total = failed = 0
    last = -1
    for ln in log.splitlines():
        f = ln.split()
        if len(f) != 3 or f[0] != "lookup" or not f[1].isdigit() or not f[2].isdigit():
            continue
        s = int(f[1])
        if int(t0) <= s < int(t0) + span:
            total += 1
            failed += f[2] != "0"
            last = max(last, s)
    return total, failed, last


def coredns_node_kill() -> None:
    """The lookups run in the probe pod itself and its log is read after
    the window: a `kubectl exec` per lookup (as before) measured the
    control plane too — main run 53217151648: right after the cut of
    k3d-pk-ha-server-0 (the controllers' leader, and the API server the
    probe node's kubelet was using: its lease updates timed out twice),
    one exec into the probe on k3d-pk-ha-agent-0 hung past its 20 s,
    while the 80-odd exec'd lookups of every earlier run had all answered.
    The clock is the host's for the pod and for this harness (k3d)."""
    cd = [p for p in pods("kube-system", "k8s-app=kube-dns") if ready(p)]
    nodes = sorted({p["spec"]["nodeName"] for p in cd})
    assert len(nodes) >= 2, f"CoreDNS runs on {nodes}: one node only"
    # The probe runs where a CoreDNS replica stays (the Service prefers the
    # node's own: trafficDistribution PreferSameNode, ha_coredns).
    victim = next(n for n in nodes if "agent" not in n)
    probe_node = next(n for n in nodes if n != victim)
    # A probe pod (portcullis-e2e, restricted) on another server.
    K("create", "namespace", "portcullis-e2e", ok=False)
    spec = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "dns-probe", "namespace": "portcullis-e2e"},
            "spec": {"nodeName": probe_node, "restartPolicy": "Never", "automountServiceAccountToken": False,
                     "securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [{"name": "c", "image": helper_image(), "command": ["sh", "-c", DNS_PROBE_LOOP],
                                     "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                                     "resources": {"limits": {"memory": "32Mi"}}}]}}
    K("apply", "-f", "-", inp=json.dumps(spec))
    try:
        K("-n", "portcullis-e2e", "wait", "--for=condition=Ready", "pod/dns-probe", "--timeout=120s", timeout=150)
        t = kill_node(victim)
        # The window, then the last lookup started in it finished (≤ 10 s).
        time.sleep(max(0.0, t + 90 + 12 - time.time()))
        log = wait_for("the DNS probe's log", lambda: K("-n", "portcullis-e2e", "logs", "dns-probe", timeout=30), 120, every=5)
        total, failed, last = dns_probe_tally(log, t, 90)
        note(f"ha_coredns_node_kill: CoreDNS node {victim} killed: {failed} of {total} lookups failed over 90 s")
        # A lookup at least every 11 s (10 s bound + 1 s pause), up to the end.
        assert total >= 8 and last >= t + 90 - 12, f"the probe's loop didn't run through the window: {total} lookups, the last at {last - t:.0f} s"
        assert failed <= 3, f"{failed} of {total} lookups failed after the CoreDNS node died"
    finally:
        K("-n", "portcullis-e2e", "delete", "pod", "dns-probe", "--wait=false", ok=False)


def ldap_node_cut() -> None:
    """The node of an lldap pod cut (dropped both ways, as a reset machine:
    no FIN, no RST), then exactly ONE sign-in, no retry, within the LDAP
    timeouts (5 s) plus normal latency. Task 33b VM run 46211127155: with
    connection pooling and no timeouts, a Keycloak's pooled connection to
    an lldap pod whose node was reset hung a token request 21 s (every
    token request reads the user from LDAP: cachePolicy NO_CACHE). Now the
    pool drops connections idle 30 s and every LDAP call fails within 5 s.
    Warm-up sign-ins first (the pools hold connections, to either lldap
    pod); after the cut, the wait is for the node NotReady and none of its
    core endpoints ready (so only Keycloak's own pooled connections can
    still point at the dead pod). Which pooled connection a Keycloak reuses
    is its choice: a regression shows as a failure here often, not always."""
    needs("session", "pw")
    s: Session = state["session"]
    ld = [p for p in pods(NS, "portcullis.io/component=lldap") if ready(p)]
    assert len(ld) >= 2, f"lldap replicas: {[p['metadata']['name'] for p in ld]}"
    ld_nodes = sorted({p["spec"]["nodeName"] for p in ld})
    # The LDAP path alone: not the Postgres primary's node (its loss is a
    # database failover, cnpg_failover's subject: Keycloak's own database
    # calls wait for the new primary — seen on the local k3d run, a 12.8 s
    # sign-in with agroal "acquisition timeout" while server-1 held both).
    # Nor a switchover first unless there's no other way: it takes lldap's
    # own database away too, and CI run 46354240103 showed what follows —
    # a bind lldap held 30 s on its database pool failed after Keycloak's
    # 5 s read timeout, the JNDI pool kept the connection as bound, and a
    # warm-up sign-in on it got "No user currently bound" (the 503 page).
    pg_node = Kj("-n", PG_NS, "get", "pod", pg_primary())["spec"]["nodeName"]
    cands = [n for n in ld_nodes if n != pg_node]
    if not cands:
        cands = ld_nodes
        other = next(p["metadata"]["name"] for p in pods(PG_NS, f"cnpg.io/cluster={PG}")
                     if p["spec"]["nodeName"] not in cands and ready(p))
        K("-n", PG_NS, "patch", "cluster.postgresql.cnpg.io", PG, "--subresource=status", "--type=merge",
          "-p", json.dumps({"status": {"targetPrimary": other}}))
        note(f"ha_ldap_node_cut: the Postgres primary switched to {other} first (every lldap pod shared its node)")
        wait_for("CNPG settled on the new primary", lambda: not cnpg_unsettled(Kj("-n", PG_NS, "get", "cluster.postgresql.cnpg.io", PG))
                 and pg_primary() == other, 300, 5)
    victim = cands[0]
    # The browser's ingress node mustn't be the one cut: admin's session if
    # it enters elsewhere, else a user of the drill's own through another.
    node_ip = {n["metadata"]["name"]: a["address"] for n in Kj("get", "nodes")["items"]
               for a in n["status"]["addresses"] if a["type"] == "InternalIP"}
    if node_ip.get(victim) == ingress_ips()[0]:
        entry = next(ip for ip in ingress_ips() if ip != node_ip[victim])
        user = "e2e-ha-ldapcut"
        code, out = hub("POST", "/api/directory/users", {"username": user, "email": f"{user}@{DOMAIN}", "display_name": "HA LDAP cut"})
        assert code in (200, 201) or (code == 409 and "already exists" in str(out)), f"POST /api/directory/users: {code} {str(out)[:200]}"
        s = Session(state["pw"], entry, user=user)
        note(f"ha_ldap_node_cut: {user} through {entry} (admin's ingress node is {victim})")
    try:
        for i in range(6):
            assert s.signin(), f"warm-up sign-in {i} failed (before any cut)"
            time.sleep(1)
        t = kill_node(victim)
        note(f"ha_ldap_node_cut: {victim} (an lldap pod's node) cut")
        wait_for(f"{victim} NotReady", lambda: not node_ready(victim), 180, 3)

        # A Service that publishes not-ready addresses (sessions-pods,
        # sessions-sentinel, vault-internal: their members find each other
        # before they're ready) keeps its endpoints "ready" whatever the pod's
        # state: those slices say nothing about routing.
        publish = {s["metadata"]["name"] for s in Kj("-n", NS, "get", "services")["items"]
                   if s["spec"].get("publishNotReadyAddresses")}

        def none_ready_on_victim() -> bool:
            for sl in Kj("-n", NS, "get", "endpointslices")["items"]:
                if sl["metadata"].get("labels", {}).get("kubernetes.io/service-name") in publish:
                    continue
                for e in sl.get("endpoints") or []:
                    if e.get("nodeName") == victim and (e.get("conditions") or {}).get("ready"):
                        return False
            return True
        wait_for(f"no core endpoint on {victim} ready", none_ready_on_victim, 180, 3)
        t1 = time.time()
        status, url, text = s.attempt()
        d = time.time() - t1
        portal = status == 200 and url.rstrip("/") == f"https://{DOMAIN}"
        # Ruling A2 (Task 33b): pooling stays on (off cost +460 ms per sign-in
        # on k3d), so a Keycloak may reuse a pooled connection to the cut pod:
        # its 5 s read timeout makes that request the directory-outage page
        # (503, the SSO cookie kept) — never the sign-in page.
        outage = status == 503 and "/protocol/openid-connect/auth" in url and OUTAGE_TEXT in text.lower()
        note(f"ha_ldap_node_cut: one sign-in {time.time() - t:.0f} s after the cut: "
             f"{'ok' if portal else 'the 503 page' if outage else 'FAILED'} in {d:.1f} s")
        assert portal or outage, f"the one sign-in after {victim} (an lldap pod's node) was cut: {status} at {url[:120]} (want the portal or the 503 page)"
        assert s.sso_cookie(), "the SSO cookie was expired"
        assert d <= 10, f"the one sign-in took {d:.1f} s (> the 5 s LDAP timeouts + 5 s)"
    finally:
        if s is not state["session"]:
            s.close()


def lldap_scale(n: int) -> None:
    """lldap at n replicas; at 0, until no lldap pod exists at all (a
    terminating pod still serves its open connections)."""
    K("-n", NS, "scale", "deploy/lldap", f"--replicas={n}")
    if n:
        K("-n", NS, "rollout", "status", "deploy/lldap", "--timeout=300s", timeout=320)
    else:
        wait_for("no lldap pod", lambda: not Kj("-n", NS, "get", "pods", "-l", "portcullis.io/component=lldap")["items"], 180, 2)


def lldap_delete_user(user: str) -> None:
    """The person removed from LLDAP's own store (its Postgres database) while
    LLDAP is down: as a deletion made in LLDAP that Keycloak meets only once
    the directory answers again."""
    out = K("-n", PG_NS, "exec", "-i", pg_primary(), "-c", "postgres", "--", "psql", "-X", "-q", "-t", "-A",
            "-v", "ON_ERROR_STOP=1", "-d", "lldap", "-f", "-",
            inp=f"DELETE FROM users WHERE user_id = '{user}' RETURNING user_id;\n", timeout=30)
    assert out.strip() == user, f"{user} not deleted from LLDAP's database: {out[-200:]!r}"


OUTAGE_TEXT = "temporarily unavailable"


def directory_outage() -> None:
    """The user directory unavailable (contract §8.1; Task 33b: one LDAP
    blip used to sign every browser that touched Keycloak out for good).
    LLDAP scaled to 0 for longer than a ticket's 1 min refresh:
      - admin's signed-in page keeps working on its tokens (the refresh gets
        503 temporarily_unavailable, which oauth2-proxy doesn't take as final);
      - a sign-in during it gets Keycloak's 503 page, or (every Keycloak
        replica ejected on those 503s: Task 36 ruling R36-7) the same text
        served by Traefik (group-gate's sign-in-unavailable page), and
        KEYCLOAK_IDENTITY is kept;
      - e2e-ha-gone, signed in before, is deleted in LLDAP meanwhile.
    With LLDAP back: admin signs in by SSO within 15 s (R36-7: a replica
    ejected on an outage 503 is out for 10 s; no passkey: Session.signin
    fails on any sign-in page); e2e-ha-gone is refused (its page and its
    sign-in land on the sign-in page) and Keycloak's copy goes."""
    needs("session", "pw")
    s: Session = state["session"]
    gone_user = "e2e-ha-gone"
    code, out = hub("POST", "/api/directory/users", {"username": gone_user, "email": f"{gone_user}@{DOMAIN}", "display_name": "HA outage"})
    assert code in (200, 201) or (code == 409 and "already exists" in str(out)), f"POST /api/directory/users: {code} {str(out)[:200]}"
    gone = Session(state["pw"], ingress_ips()[0], user=gone_user)
    replicas = Kj("-n", NS, "get", "deploy", "lldap")["spec"]["replicas"]
    try:
        assert s.signin() and gone.signin(), "a sign-in before the outage failed"
        assert s.portal_ok() and gone.portal_ok(), "the portal before the outage"
        fresh = time.time()  # both tickets just refreshed (or made)
        lldap_scale(0)
        t0 = time.time()
        note("ha_directory_outage: LLDAP at 0")
        lldap_delete_user(gone_user)
        time.sleep(max(0.0, fresh + 75 - time.time()))
        assert s.portal_ok(), "admin's page during the outage, its ticket past the 1 min refresh: signed out (the refresh was final)"
        status, url, text = s.attempt()
        assert status == 503 and "/protocol/openid-connect/auth" in url and OUTAGE_TEXT in text.lower(), \
            f"a sign-in during the outage: {status} at {url[:120]} (want Keycloak's 503 page or the sign-in-unavailable page)"
        # A note only: group-gate's page has the heading "Sign-in unavailable".
        page = "the sign-in-unavailable page (Keycloak ejected)" if "Sign-in unavailable" in text else "Keycloak's 503 page"
        assert s.sso_cookie(), "the SSO cookie was expired during the outage"
        note(f"ha_directory_outage: during it ({time.time() - t0:.0f} s): the page kept, a sign-in 503 ({page}), the SSO cookie kept")
    finally:
        lldap_scale(replicas)
    note(f"ha_directory_outage: LLDAP back after {time.time() - t0:.0f} s")
    # LLDAP answers again: SSO within 15 s (R36-7, §8.1: a Keycloak replica
    # ejected on an outage 503 is out for 10 s; the rollout waited for Ready
    # pods), each try a sign-in with no passkey.
    t_back = time.time()
    wait_for("admin's SSO after the outage (the cookie kept during it)", s.signin, 15, 2)
    note(f"ha_directory_outage: admin's SSO {time.time() - t_back:.0f} s after LLDAP was back")
    assert s.portal_ok()
    assert not gone.portal_ok(), f"{gone_user}, deleted in LLDAP during the outage, still opens the portal"
    assert not gone.signin(), f"{gone_user}, deleted in LLDAP during the outage, still signs in"
    gone.close()


# ── host care: the Hub ↔ nodeadm round trip (plan 05 Task 7A) ──

NODEADM_NS, NODEADM_SNI = "portcullis-nodeadm", "nodeadm.portcullis-nodeadm.svc"
# The Hub's only answer to turning host care on (U2; the Hub's
# internal/hub/hostcare_kube.go HostCareOnNodeText, byte for byte).
HOSTCARE_ON_NODE_TEXT = ("host care is turned on on the node itself: ./portcullis host enable on the install host, "
                         "sudo /usr/local/lib/portcullis/nodeagent hostcare enable on another node, or the join command's --hostcare")
HOSTCARE_CLI_ACTOR = "cli:e2e"


class _SNIConnection(http.client.HTTPSConnection):
    """HTTPS to a local port-forward, verifying the server as sni."""

    def __init__(self, port: int, sni: str, context, timeout: float):
        super().__init__(sni, port, context=context, timeout=timeout)

    def connect(self) -> None:
        sock = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class NodeadmAPI:
    """nodeadm's internal listener (:8443, contract §20.2) as hub.control:
    a port-forward to svc/nodeadm, a node-control certificate signed for
    this scenario (0700 temp dir, removed by close()), nodeadm's serving
    certificate verified against the node CA as nodeadm.portcullis-nodeadm.svc
    (the Hub's own client does the same). The Hub image has no TLS client,
    so this is the Hub's view of nodeadm without going through the Hub.
    ca_file / root_token: e2e_ha_vm.py's (the node CA and Vault root token
    of vm1's install), else this checkout's certs/ and secrets/."""

    def __init__(self, ca_file: str = "certs/node-ca.crt", root_token: str | None = None):
        self.f: Forward | None = None
        self.d = tempfile.mkdtemp(prefix="pc-hc-")
        try:
            os.chmod(self.d, 0o700)
            sign_node_cert("hub.control", self.d, role="node-control", root_token=root_token)
            self.ctx = ssl.create_default_context(cafile=ca_file)
            self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            self.ctx.load_cert_chain(f"{self.d}/cert.pem", f"{self.d}/key.pem")
        except BaseException:
            self.close()  # the key never outlives a failed setup
            raise

    def __call__(self, method: str, path: str, body=None) -> tuple[int, object]:
        for attempt in (1, 2, 3):
            if self.f is None:
                self.f = Forward("svc/nodeadm", 8443, ns=NODEADM_NS)
            c = _SNIConnection(self.f.port, NODEADM_SNI, self.ctx, 30)
            try:
                c.request(method, path, body=json.dumps(body).encode() if body is not None else None,
                          headers={"Content-Type": "application/json"} if body is not None else {})
                r = c.getresponse()
                code, raw = r.status, r.read().decode()
            except (ConnectionError, OSError, http.client.HTTPException):
                self.f.close()
                self.f = None
                if attempt == 3:
                    raise
                time.sleep(3)
                continue
            finally:
                c.close()
            if code == 503 and attempt < 3:  # not_leader (a nodeadm restart): retry
                time.sleep(5)
                continue
            try:
                return code, json.loads(raw) if raw else ""
            except ValueError:
                return code, raw
        raise AssertionError("unreachable")

    def hostcare(self) -> dict:
        code, out = self("GET", "/v1/hostcare")
        assert code == 200 and isinstance(out, dict) and out.get("v") == 1, f"nodeadm GET /v1/hostcare: HTTP {code}: {str(out)[:400]}"
        return out

    def close(self) -> None:
        try:
            if self.f is not None:
                self.f.close()
                self.f = None
        finally:
            shutil.rmtree(self.d, ignore_errors=True)


def hc_time(v: str) -> float:
    """§21.1's YYYY-MM-DDTHH:MM:SSZ as epoch seconds."""
    from datetime import datetime, timezone
    assert isinstance(v, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", v), f"not a §21.1 time: {v!r}"
    return datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def hc_node(ans: dict, node: str) -> dict:
    n = next((x for x in ans.get("nodes") or [] if x.get("node") == node), None)
    assert n is not None, f"nodeadm's GET /v1/hostcare lists no {node}: {[x.get('node') for x in ans.get('nodes') or []]}"
    return n


def hc_all_off(ans: dict, when: str) -> None:
    """Every node off in nodeadm's view: the Hub pushes its running ops only
    while nodeadm lists a node on (§21.5; the Hub's pushNodeadmOps)."""
    on = [n["node"] for n in ans.get("nodes") or [] if n.get("enabled") is not False or n.get("status") is not None]
    assert not on, f"{when}: nodeadm lists host care on (or a report) for {on}; k3d nodes never run the host-care loop"


def hub_exec(*argv: str, inp: str | None = None) -> str:
    """argv in the Hub pod that holds the Lease (the CLI's _node_hub_ref)."""
    h = lease_holder()
    ref = f"pod/{h}" if h and h in hub_pods() else "deploy/hub"
    return K("-n", NS, "exec", "-i", ref, "-c", "hub", "--", *argv, inp=inp, timeout=150)


def hostcare_settings_roundtrip() -> None:
    """(plan 05 Task 7A) Host care on k3d, Hub ↔ nodeadm only (k3d's nodes
    run nodeagent --probes-only: no node is ever on). The cluster's settings
    saved through the Hub reach nodeadm with seq = the stored one + 1 (R23 /
    R27); the Hub's settings route through an off node's id is 409 (R26) and
    writes nothing, so the save goes through the Hub's control socket (`hub
    hostcare settings`, what ./portcullis host enable uses); a node turned off
    through PUT …/hostcare/node {"enabled": false} → 204, {"enabled": true} →
    400 with the on-node text and nothing changed; nodeadm's GET /v1/hostcare
    has the node's last_off (the admin, this run's time) and the Hub's GET and
    `hub hostcare status` show "turned off by"; no running-ops push. Its
    evidence is the precondition: every node off in nodeadm before and after
    (the Hub pushes only while nodeadm lists a node on; nodeadm exposes its
    copy only as a node's signed `busy`, which k3d can't ask for, and logs
    no successful push). The Hub's and nodeadm's log checks only add to it:
    they catch a failed push or nodeadm read, never a successful one."""
    t0 = math.floor(time.time())
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0))
    na = NodeadmAPI()
    try:
        before = na.hostcare()
        hc_all_off(before, "before")
        names = sorted(n["node"] for n in before["nodes"])
        assert names, "nodeadm lists no node"
        agents = [n["name"] for n in node_facts() if n["role"] == "agent" and n["name"] in names]
        node = (agents or names)[-1]
        prev = before.get("settings") or None
        prev_seq = int(prev["seq"]) if prev else 0
        prev_off = hc_node(before, node).get("last_off")

        # 1. Settings. Through the Hub's API on an off node: 409, nothing written (R26).
        minutes = 180 if prev and prev["window"]["minutes"] == 120 else 120
        want = {"mode": "B", "window": {"days": ["mon", "thu"], "start": "03:30", "minutes": minutes}, "grace_days": 7, "updates": "security"}
        code, out = hub("PUT", f"/api/servers/{node}/hostcare/settings", want)
        assert code == 409 and "host care is off on " + node in str(out), f"settings through off {node}: HTTP {code} (want 409): {str(out)[:300]}"
        assert (na.hostcare().get("settings") or None) == prev, "the refused settings PUT changed nodeadm's settings"
        # The cluster's settings through the Hub's control socket (seq and
        # written_at are the Hub's: placeholders here).
        doc = {"v": 1, "seq": 1, **want, "written_at": since, "actor": HOSTCARE_CLI_ACTOR}
        saved = json.loads(hub_exec("hub", "hostcare", "settings", inp=json.dumps(doc)))
        assert saved == {"seq": prev_seq + 1}, f"hub hostcare settings answered {saved}, want seq {prev_seq + 1} (the stored {prev_seq} + 1)"

        # 2. Off: 204. 3. On: 400 with the exact on-node text.
        code, out = hub("PUT", f"/api/servers/{node}/hostcare/node", {"enabled": False})
        assert code == 204, f"PUT /api/servers/{node}/hostcare/node off: HTTP {code} (want 204): {str(out)[:300]}"
        t1 = time.time()
        after_off = na.hostcare()
        code, out = hub("PUT", f"/api/servers/{node}/hostcare/node", {"enabled": True})
        assert code == 400 and isinstance(out, dict) and out.get("error") == HOSTCARE_ON_NODE_TEXT, \
            f"PUT /api/servers/{node}/hostcare/node on: HTTP {code} (want 400 with the on-node text): {str(out)[:400]}"

        # 4. nodeadm's view.
        ans = na.hostcare()
        s = ans.get("settings") or {}
        assert s.get("seq") == prev_seq + 1, f"nodeadm's settings seq {s.get('seq')}, want {prev_seq + 1}"
        got = {k: s.get(k) for k in want}
        assert got == want and s.get("actor") == HOSTCARE_CLI_ACTOR and s.get("v") == 1, f"nodeadm's settings {s}, want {want} by {HOSTCARE_CLI_ACTOR}"
        assert t0 - 5 <= hc_time(s.get("written_at")) <= time.time() + 5, f"nodeadm's settings written_at {s.get('written_at')} isn't this run's"
        lo = hc_node(ans, node).get("last_off") or {}
        assert lo.get("actor") == "admin", f"{node}'s last_off {lo}, want the admin"
        assert t0 - 5 <= hc_time(lo.get("at")) <= t1 + 5, f"{node}'s last_off at {lo.get('at')} isn't this run's off ({since})"
        assert lo != prev_off, f"{node}'s last_off is the earlier one {prev_off}"
        assert hc_node(after_off, node).get("last_off") == lo, \
            f"the refused on changed {node}'s last_off: {hc_node(after_off, node).get('last_off')} → {lo}"
        for n in names:
            if n != node:
                assert hc_node(ans, n).get("last_off") == hc_node(before, n).get("last_off"), f"the off of {node} changed {n}'s last_off"
        hc_all_off(ans, "after")

        # 5. The Hub's GET and its CLI show who turned it off.
        v = hub.ok("GET", f"/api/servers/{node}/hostcare")
        assert v.get("state") == "off" and v.get("status") is None, f"the Hub's {node}: state {v.get('state')}, status {str(v.get('status'))[:200]}"
        hlo = v.get("last_off") or {}
        assert hlo.get("actor") == "admin" and hc_time(hlo.get("at")) == hc_time(lo["at"]), f"the Hub's {node} last_off {hlo}, nodeadm's {lo}"
        line = f"{node}: off (turned off by admin at {lo['at']})"
        st = hub_exec("hub", "hostcare", "status")
        assert line in st.splitlines(), f"hub hostcare status has no {line!r}: {st[-800:]}"

        # 6. No running-ops push: nothing on, and nothing about the push in
        # the Hub's or nodeadm's log since the start.
        holder = lease_holder()
        assert holder, "the Lease portcullis-hub has no holder: no Hub log to read"
        hub_log = K("-n", NS, "logs", holder, "-c", "hub", f"--since-time={since}", timeout=60)
        bad = [ln for ln in hub_log.splitlines() if "cannot write the running operations" in ln]
        assert not bad, f"the Hub logged a running-ops error (push or nodeadm read): {bad[0][-300:]}"
        na_pod = next(p["metadata"]["name"] for p in pods(NODEADM_NS, "portcullis.io/component=nodeadm") if ready(p))
        na_log = K("-n", NODEADM_NS, "logs", na_pod, "-c", "nodeadm", f"--since-time={since}", timeout=60)
        bad = [ln for ln in na_log.splitlines() if "/v1/hostcare/running-ops" in ln]
        assert not bad, f"nodeadm logged a running-ops call with every node off: {bad[0][-300:]}"
        note(f"ha_hostcare_settings_roundtrip: {node} off by admin at {lo['at']}; settings seq {prev_seq} → {prev_seq + 1}; "
             f"the on refused with the on-node text; every node off, no running-ops push")
    finally:
        na.close()


# ── the front door's DNS failover ──

CLUSTER_DOMAIN = "cluster.portcullis.internal"


def node_facts(ctx: str | None = None) -> list[dict]:
    out = []
    for n in Kj("get", "nodes", ctx=ctx)["items"]:
        lb = n["metadata"]["labels"]
        ann = json.loads(n["metadata"].get("annotations", {}).get("portcullis.io/addresses") or "{}")
        out.append({"name": n["metadata"]["name"], "site": lb.get("portcullis.io/site", "main"), "class": lb.get("portcullis.io/class", ""),
                    "ingress": lb.get("portcullis.io/ingress") == "true",
                    "role": "server" if lb.get("node-role.kubernetes.io/control-plane") == "true" else "agent",
                    "mesh": next(a["address"] for a in n["status"]["addresses"] if a["type"] == "InternalIP"),
                    "public": ann.get("public") or []})
    return sorted(out, key=lambda x: x["name"])


def sign_node_cert(cn: str, d: str, ctx: str | None = None, role: str = "node-cluster",
                   root_token: str | None = None) -> None:
    """d/key.pem + d/cert.pem: a pki_node certificate of role (node-cluster;
    node-control for hub.control) (Vault pki_node, the root token and the
    CSR on the vault pod's stdin; the key made here, 0600, never printed).
    The root token: secrets/vault-init.json's, or root_token (e2e_ha_vm.py:
    read on vm1, masked)."""
    assert role in ("node-cluster", "node-control"), f"role {role!r}"
    subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", f"{d}/key.pem", "-out", f"{d}/csr.pem", "-subj", f"/CN={cn}"], check=True, capture_output=True)
    os.chmod(f"{d}/key.pem", 0o600)
    root = root_token if root_token is not None else json.load(open("secrets/vault-init.json"))["root_token"]
    assert re.fullmatch(r"[A-Za-z0-9._-]{8,200}", root), "the Vault root token isn't of the expected shape"
    pod = wait_for("an active Vault voter that is raft's leader", vault_signing_pod, 120)
    out = K("-n", NS, "exec", "-i", pod, "-c", "vault", "--", "sh", "-c",
            'IFS= read -r t; VAULT_TOKEN="$t" VAULT_ADDR=http://127.0.0.1:8200 exec vault write -format=json "pki_node/sign/$2" common_name="$1" ttl=48h csr=-',
            "_", cn, role, inp=root + "\n" + open(f"{d}/csr.pem").read(), timeout=30, ctx=ctx)
    with open(f"{d}/cert.pem", "w") as f:
        f.write(json.loads(out)["data"]["certificate"] + "\n")


def probes_up(ctx: str | None = None) -> None:
    """tests/e2e/ha/nodeagent-probes.yaml on every node: each node's
    state, its node-cluster certificate and nodeadm's probe targets in the
    Secret nodeagent-probes (files in a 0700 temp dir, --from-file)."""
    nodes = node_facts(ctx)
    targets = {"domain": DOMAIN, "egress_host": "",
               "targets": [{"node": n["name"], "site": n["site"], "address": a} for n in nodes if n["ingress"] for a in n["public"]]}
    with tempfile.TemporaryDirectory() as d:
        os.chmod(d, 0o700)
        files, items = ["--from-file=ca.crt=certs/node-ca.crt"], []
        for n in nodes:
            nd = os.path.join(d, n["name"])
            os.mkdir(nd, 0o700)
            sign_node_cert(f"{n['name']}.{CLUSTER_DOMAIN}", nd, ctx)
            with open(f"{nd}/node.pem", "w") as f:
                f.write(open(f"{nd}/key.pem").read() + open(f"{nd}/cert.pem").read())
            json.dump({"v": 1, "id": n["name"], "mesh_ip": n["mesh"], "role": n["role"], "site": n["site"], "class": n["class"]},
                      open(f"{nd}/state.json", "w"))
            json.dump(targets, open(f"{nd}/targets.json", "w"))
            base = "var/lib/portcullis/nodeagent"
            for k in ("state.json", "node.pem", "targets.json"):
                files.append(f"--from-file={n['name']}.{k}={nd}/{k}")
                items.append({"key": f"{n['name']}.{k}", "path": f"{n['name']}/{base}/{k}"})
            items.append({"key": "ca.crt", "path": f"{n['name']}/{base}/ca.crt"})
        tpl = open("tests/e2e/ha/nodeagent-probes.yaml").read()
        img = subprocess.run(["bash", "-c", "source scripts/lib/common.sh; _kube_local_import portcullis-nodeagent:ci nodeagent"],
                             capture_output=True, text=True, check=True).stdout.strip()
        assert re.fullmatch(r"localhost/portcullis-nodeagent@sha256:[0-9a-f]{64}", img), f"nodeagent image {img!r}"
        docs = tpl.replace("@IMAGE@", img).replace("@ITEMS@", json.dumps(items))
        K("apply", "-f", "-", inp=docs.split("---\n", 1)[0], ctx=ctx)
        sec = K("-n", "portcullis-e2e", "create", "secret", "generic", "nodeagent-probes", *files, "--dry-run=client", "-o", "json", ctx=ctx)
        K("apply", "-f", "-", inp=sec, ctx=ctx)
        K("apply", "-f", "-", inp=docs.split("---\n", 1)[1], ctx=ctx)
    K("-n", "portcullis-e2e", "rollout", "status", "daemonset/nodeagent-probes", "--timeout=180s", timeout=200, ctx=ctx)


def fd_status(ctx: str | None = None) -> dict:
    cm = Kj("-n", NS, "get", "configmap", "frontdoor-status", ctx=ctx)
    return json.loads(cm.get("data", {}).get("status.json") or "{}")


FD_WHY = re.compile(r"no cluster snapshot|reading the address set|standing by|probes: |frontdoor: (add|remove) |leader|lease", re.I)


# One node's network view for nodeadm_sample: the DNAT targets kube-proxy
# programmed for nodeadm's :8443, how often each pod IP is in the ipsets
# (kube-router's NetworkPolicy sets) and how many kube-router policy and
# pod-firewall chains the filter table holds. A tool that fails prints
# "unreadable", never an empty (= "nothing programmed") answer.
_NODE_NET_SH = (
    "if n=$(iptables-save -t nat 2>/dev/null); then"
    " printf '%s\\n' \"$n\" | grep -F 'portcullis-nodeadm/nodeadm:internal' | grep -o 'to-destination [0-9.:]*' | sort | tr '\\n' ' ';"
    " else printf unreadable; fi; echo '|';"
    " if l=$(ipset list 2>/dev/null); then for ip in $IPS; do"
    " printf '%s=%s ' \"$ip\" \"$(printf '%s\\n' \"$l\" | awk -v ip=\"$ip\" '$1 == ip {c++} END {print c+0}')\"; done;"
    " else printf unreadable; fi; echo '|';"
    " if f=$(iptables-save -t filter 2>/dev/null); then"
    " printf 'nwplcy=%s podfw=%s' \"$(printf '%s\\n' \"$f\" | grep -c '^:KUBE-NWPLCY-')\" \"$(printf '%s\\n' \"$f\" | grep -c '^:KUBE-POD-FW-')\";"
    " else printf unreadable; fi")


def node_net(node: str, ips: list) -> str:
    """docker exec `node` (a k3d node is its container) for _NODE_NET_SH."""
    try:
        r = subprocess.run(["docker", "exec", "-e", "IPS=" + " ".join(ips), node, "sh", "-c", _NODE_NET_SH],
                           capture_output=True, text=True, timeout=20)
    except Exception as e:  # noqa: BLE001
        return f"{node}: ? ({str(e)[:80]})"
    if r.returncode != 0 and not r.stdout.strip():
        return f"{node}: ? (docker exec: exit {r.returncode})"
    dnat, _, rest = r.stdout.strip().partition("|")
    sets, _, chains = rest.partition("|")
    return f"{node}: dnat [{dnat.strip() or 'none'}] ipsets [{sets.strip() or '-'}] chains [{chains.strip() or '-'}]"


def nodeadm_sample(fd_node_name: str) -> str:
    """One line of the nodeadm Service's view (flaky-tests row 6): its
    EndpointSlices' endpoints (address, node, pod, ready / serving /
    terminating), the nodeadm pods (node, IP, phase, Ready, deleting), and
    node_net for the front door's node (the dial's DNAT and egress policy)
    and each nodeadm pod's node (where kube-router enforces nodeadm's
    ingress NetworkPolicy). Diagnostics only: a part that can't be read
    says so."""
    parts = []
    try:
        eps = []
        for sl in Kj("-n", "portcullis-nodeadm", "get", "endpointslices", "-l", "kubernetes.io/service-name=nodeadm")["items"]:
            for e in sl.get("endpoints") or []:
                c = e.get("conditions") or {}
                flags = "".join(k[0] if c.get(k) else "-" for k in ("ready", "serving", "terminating"))
                eps.append(f"{','.join(e.get('addresses') or [])}@{e.get('nodeName', '?')}/{(e.get('targetRef') or {}).get('name', '?')}:{flags}")
        parts.append("slices " + (" ".join(sorted(eps)) or "(none)"))
    except Exception as e:  # noqa: BLE001
        parts.append(f"slices ? ({str(e)[:80]})")
    ips, nodes = [], [fd_node_name] if fd_node_name else []
    try:
        ps = []
        for p in Kj("-n", "portcullis-nodeadm", "get", "pods", "-l", "portcullis.io/component=nodeadm")["items"]:
            st = p.get("status") or {}
            rd = next((c.get("status") for c in st.get("conditions") or [] if c.get("type") == "Ready"), "?")
            ip = st.get("podIP") or "-"
            if ip != "-":
                ips.append(ip)
            node = p["spec"].get("nodeName")
            if fd_node_name and node and node not in nodes:
                nodes.append(node)
            ps.append(f"{p['metadata']['name']}@{node or '?'}/{ip}:{st.get('phase', '?')},ready={rd}"
                      f"{',deleting' if p['metadata'].get('deletionTimestamp') else ''}")
        parts.append("pods " + " ".join(sorted(ps)))
    except Exception as e:  # noqa: BLE001
        parts.append(f"pods ? ({str(e)[:80]})")
    parts += [node_net(n, ips) for n in nodes]
    return "; ".join(parts)


class NodeadmSampler:
    """Samples nodeadm_sample about every second in a thread, keeping each
    change with its time (row 6's missing evidence: which endpoints the
    Service had when a front door round's dial timed out)."""

    def __init__(self, fd_node_name: str):
        self.fd_node_name, self.lines, self.stop = fd_node_name, [], threading.Event()
        self.t = threading.Thread(target=self.run, daemon=True)

    def run(self) -> None:
        last = None
        while not self.stop.is_set():
            # The time the sample starts (its kubectl reads), in ms, to line
            # up with the front door's --timestamps lines.
            t = time.time()
            at = time.strftime('%H:%M:%S', time.gmtime(t)) + f".{int(t * 1000) % 1000:03d}Z"
            try:
                cur = nodeadm_sample(self.fd_node_name)
            except Exception as e:  # noqa: BLE001
                cur = f"(sample failed: {str(e)[:120]})"
            if cur != last:
                self.lines.append(f"{at} {cur}")
                last = cur
            self.stop.wait(1)

    def __enter__(self):
        self.t.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop.set()
        self.t.join(30)


def fd_why(scenario: str, since: float) -> None:
    """Print the front door's round lines since `since` (a slow removal's
    cause: a round without nodeadm's snapshot or the address set — with
    its error — pauses the counts (Engine.Step's maxGap), a front door
    without the Lease writes nothing, a restart starts the counts again).
    Diagnostics only: printed, never asserted; the previous container's
    lines too (a front door that lost its Lease restarts in its pod)."""
    s = f"--since={int(time.time() - since) + 5}s"
    out = []
    try:
        for p in pods(NS, "portcullis.io/component=frontdoor"):
            for prev in ([], ["--previous"]):
                got = K("-n", NS, "logs", p["metadata"]["name"], "--timestamps", s, *prev, ok=False)
                out += [f"{p['metadata']['name']}{' (previous)' if prev else ''}: {ln}" for ln in got.splitlines() if FD_WHY.search(ln)]
    except Exception as e:  # noqa: BLE001 (diagnostics never hide the assertion)
        out.append(f"(the front door's logs couldn't be read: {e})")
    print(f"::group::{scenario}: front door lines since the cut\n" + "\n".join(sorted(out, key=lambda x: x.split(": ", 1)[1])[-80:])
          + "\n::endgroup::", flush=True)


def published(ctx: str | None = None) -> dict[str, list[str]]:
    st = fd_status(ctx)
    return {n: sorted(v.get("addresses") or []) for n, v in (st.get("names") or {}).items()}


def cert_fp(pem: str) -> str:
    r = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256"], input=pem, capture_output=True, text=True, check=True)
    return r.stdout.strip().split("=", 1)[1]


def served_fp(addr: str, sni: str) -> str:
    """The leaf a TLS handshake to addr:443 gets (from the runner, routed to
    the node's public address)."""
    argv = ["openssl", "s_client", "-connect", f"{addr}:443", "-showcerts"] + (["-servername", sni] if sni else ["-noservername"])
    out = subprocess.run(argv, input="", capture_output=True, text=True, timeout=20).stdout
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    assert m, f"no certificate from {addr} (SNI {sni or 'none'})"
    return cert_fp(m.group(0))


def traefik_unready(node: str, on: bool) -> None:
    """The node's Traefik made not Ready: its readiness probe (the kubelet,
    :8080) dropped in the node's raw table. With one site the probes never
    count (same-site results don't, §20.8): the front door judges a node by
    its readiness, Node and Traefik."""
    pod = next(p for p in pods("portcullis-ingress", "app.kubernetes.io/name=traefik") if p["spec"].get("nodeName") == node)
    ip = pod["status"]["podIP"]
    docker("exec", node, "iptables", "-w", "-t", "raw", "-I" if on else "-D", "OUTPUT", "-d", ip, "-p", "tcp", "--dport", "8080", "-j", "DROP")


def dns_failover() -> None:
    """The front door (testprovider: the fake DNS zone), its probers (the
    probes DaemonSet): every ingress node's public address published for
    <d> and *.<d>; a dead ingress node's address removed after about 30 s
    (3 failed rounds), the others kept; then Traefik made not Ready on the
    other ingress nodes one at a time: the second one's goes, the last one
    is never removed (fail static). One site: the probes don't count (same
    site), readiness decides; the sites cluster proves the probes. The zone
    is outside the cluster (fakezone_up, Task 36 R36-4): a front door that
    restarts finds its records there, as on a real provider."""
    if not state.get("fakezone"):
        fakezone_up()
    probes_up()
    nodes = node_facts()
    ing = {n["name"]: n["public"][0] for n in nodes if n["ingress"] and n["public"]}
    assert len(ing) >= 3, f"ingress nodes {ing}"
    names = [DOMAIN, f"*.{DOMAIN}"]
    want = sorted(ing.values())
    # Every ingress node serves the front door's served pair (frontdoor-cert
    # → the domains provider → each Traefik replica), by SNI and without.
    import base64
    served = base64.b64decode(Kj("-n", NS, "get", "secret", "frontdoor-cert")["data"]["tls.crt"]).decode()
    want_fp = cert_fp(served)
    for n in sorted(ing):
        for sni in (f"auth.{DOMAIN}", ""):
            got = served_fp(ing[n], sni)
            assert got == want_fp, f"{n} ({ing[n]}) serves {got} for SNI {sni or '(none)'}, not frontdoor-cert's {want_fp}"
    note(f"ha_dns_failover: every ingress node serves frontdoor-cert's certificate ({want_fp[:16]}…), with and without SNI")
    try:
        wait_for("every ingress address published", lambda: all(published().get(n) == want for n in names), 420, 5)
    finally:
        save("frontdoor-status-before.json", fd_status())
        print(json.dumps(fd_status())[:3000], flush=True)
    # One change per name per 60 s: the cut starts a minute after the last
    # add, so the removal measures the detection, not the rate limit.
    last = max(lease_time(v["last_change"]) for v in fd_status()["names"].values() if v.get("last_change"))
    time.sleep(max(0.0, last + 61 - time.time()))
    fd_node = Kj("-n", NS, "get", "pods", "-l", "portcullis.io/component=frontdoor")["items"][0]["spec"]["nodeName"]
    # Not nodeadm's node either: the front door judges readiness from
    # nodeadm's snapshot, and a nodeadm cut off with its node holds every
    # change until it is evicted and leads again elsewhere (R23: 65 s after
    # NotReady; the 45 s bound is the detection with nodeadm up).
    na_nodes = {p["spec"].get("nodeName") for p in pods("portcullis-nodeadm", "portcullis.io/component=nodeadm")}
    victim = next((n for n in sorted(ing) if n != fd_node and n not in na_nodes), None)
    assert victim, f"no ingress node without the front door ({fd_node}) or nodeadm ({sorted(na_nodes)})"
    t = kill_node(victim)
    rest = sorted(a for n, a in ing.items() if n != victim)
    # Counted from NotReady (controller ruling, as CNPG's: NodeDown covers
    # the detection): 3 failed rounds 10 s apart, about 30 s; 45 s allows
    # the round's alignment and the status write.
    t_nr = not_ready_at(victim, t)
    # (An empty set is a front door that hasn't read the provider yet since
    # its start: unknown, not a removal.)
    pub = published()
    assert all(not pub.get(n) or ing[victim] in pub[n] for n in names), f"{victim}'s address went before it was NotReady: {pub}"
    wait_for(f"{victim}'s address removed", lambda: all(published().get(n) == rest for n in names), 120, 1)
    d, d_nr = time.time() - t, time.time() - t_nr
    note(f"ha_dns_failover: ingress node {victim} cut → NotReady after {t_nr - t:.0f} s → {ing[victim]} removed {d_nr:.0f} s later "
         f"({d:.0f} s after the cut); {rest} kept")
    if not 15 <= d_nr <= 45:
        fd_why("ha_dns_failover", t)
    assert 15 <= d_nr <= 45, f"removed {d_nr:.0f} s after NotReady (want about 30 s: 3 failed rounds 10 s apart)"
    second = next(n for n in sorted(ing) if n not in (victim, fd_node))
    traefik_unready(second, True)
    try:
        last = sorted(a for n, a in ing.items() if n not in (victim, second))
        wait_for(f"{second}'s address removed (its Traefik not Ready)", lambda: all(published().get(n) == last for n in names), 240, 2)
        note(f"ha_dns_failover: {second}'s Traefik not Ready → {ing[second]} removed; {last} left")
        third = next(n for n, a in ing.items() if a == last[0])
        traefik_unready(third, True)
        try:
            t2 = time.time()
            while time.time() - t2 < 90:
                assert all(published().get(n) == last for n in names), f"the last address changed: {published()}"
                time.sleep(5)
            note(f"ha_dns_failover: the last address {last} failing too → kept for 90 s (fail static)")
        finally:
            traefik_unready(third, False)
    finally:
        traefik_unready(second, False)
    save("frontdoor-status-after.json", fd_status())


def dns_failover_nodeadm_node() -> None:
    """The ingress node running nodeadm cut off (ruling, fix round 2: a
    slower failover when nodeadm itself dies is accepted for now; a second
    nodeadm is a follow-up). The front door judges readiness from nodeadm's
    snapshot, so it changes nothing until nodeadm is rescheduled and Ready
    again; then the dead node's address goes within 45 s of that, and
    within 150 s of NotReady overall. Never the last. The zone is outside the
    cluster (fakezone_up; Task 36 ruling R36-4, k3d 46890274408: the front
    door lost its Lease during the cut and restarted, and its own in-memory
    zone came back empty — a test artifact, read as a live address lost): its
    change log shows no live node's address deleted. A front door restart is
    noted (its records survive it, as on a real provider). Both times noted."""
    if not state.get("fakezone"):
        fakezone_up()
    probes_up()
    nodes = node_facts()
    ing = {n["name"]: n["public"][0] for n in nodes if n["ingress"] and n["public"]}
    names = [DOMAIN, f"*.{DOMAIN}"]
    want = sorted(ing.values())
    wait_for("every ingress address published", lambda: all(published().get(n) == want for n in names), 420, 5)

    def fd_node() -> str:
        return Kj("-n", NS, "get", "pods", "-l", "portcullis.io/component=frontdoor")["items"][0]["spec"]["nodeName"]

    def nodeadm_pods() -> list[dict]:
        return pods("portcullis-nodeadm", "portcullis.io/component=nodeadm")
    na = wait_for("nodeadm Ready", lambda: (lambda r: r[0] if len(r) == 1 else None)([p for p in nodeadm_pods() if ready(p)]), 300, 5)
    # nodeadm and the front door on one node: nodeadm moved first (cordon,
    # delete, Ready elsewhere, uncordon), so the cut takes nodeadm only.
    if na["spec"]["nodeName"] == fd_node():
        n0 = na["spec"]["nodeName"]
        K("cordon", n0)
        try:
            K("-n", "portcullis-nodeadm", "delete", "pod", na["metadata"]["name"], "--wait=false")
            na = wait_for("nodeadm Ready off the front door's node", lambda: next(
                (p for p in nodeadm_pods() if ready(p) and p["spec"].get("nodeName") != n0), None), 300, 5)
        finally:
            K("uncordon", n0)
    victim, old_uid = na["spec"]["nodeName"], na["metadata"]["uid"]
    assert victim in ing, f"nodeadm runs on {victim}, not an ingress node ({sorted(ing)})"
    assert victim != fd_node(), f"the front door runs on nodeadm's node {victim}"
    wait_for("every ingress address published", lambda: all(published().get(n) == want for n in names), 420, 5)
    leader = fd_status().get("leader")
    # The front door's container restarts (review N3): a front door that
    # loses its Lease exits and restarts in the SAME pod (the Lease identity
    # is the pod name), which the leader check alone can't see; its
    # in-memory zone would restart empty.
    def fd_restarts() -> dict[str, int]:
        return {p["metadata"]["name"]: sum(c.get("restartCount", 0) for c in p["status"].get("containerStatuses") or [])
                for p in pods(NS, "portcullis.io/component=frontdoor")}
    restarts0 = fd_restarts()
    last = max(lease_time(v["last_change"]) for v in fd_status()["names"].values() if v.get("last_change"))
    time.sleep(max(0.0, last + 61 - time.time()))
    rest = sorted(a for n, a in ing.items() if n != victim)
    with NodeadmSampler(fd_node()) as samp:
        # Printed on a failure or a near miss (over 35 s of the 45 s), saved
        # always: row 6's Service view when a round's dial failed.
        near = True
        try:
            near = _nodeadm_node_cut(victim, ing, names, want, rest, old_uid, nodeadm_pods, leader, fd_restarts, restarts0) > 35
        finally:
            save("ha_dns_failover_nodeadm_node-endpoints.txt", "\n".join(samp.lines) + "\n")
            if near:
                print("::group::ha_dns_failover_nodeadm_node: the nodeadm Service over the scenario (EndpointSlices, pods, the front door node's DNAT and ipsets)\n" + "\n".join(samp.lines[-150:]) + "\n::endgroup::", flush=True)


def _nodeadm_node_cut(victim, ing, names, want, rest, old_uid, nodeadm_pods, leader, fd_restarts, restarts0) -> float:
    """ha_dns_failover_nodeadm_node from the cut on (sampled by its caller);
    returns how long after nodeadm was Ready again the address went."""
    t = kill_node(victim)
    t_nr = not_ready_at(victim, t)
    pub = published()
    assert all(not pub.get(n) or ing[victim] in pub[n] for n in names), f"{victim}'s address went before it was NotReady: {pub}"

    # Review N2: from NotReady until the new nodeadm container has started,
    # the front door has no snapshot and must change nothing (fail static,
    # §20.8): the victim's address still there and every other kept, checked
    # throughout (a removal while blind is a failure, not a note).
    def started_new() -> dict | None:
        for p in nodeadm_pods():
            if p["metadata"]["uid"] == old_uid or p["spec"].get("nodeName") == victim:
                continue
            for c in p["status"].get("containerStatuses") or []:
                if (c.get("state") or {}).get("running", {}).get("startedAt"):
                    return p
        return None

    def unchanged_while_blind() -> dict | None:
        pub = published()
        for n in names:
            got = pub.get(n) or []
            assert not got or set(want) <= set(got), f"{n} changed before the new nodeadm started: {got} (want all of {want})"
        return started_new()
    wait_for("the new nodeadm container started (the set unchanged until then)", unchanged_while_blind, 150, 1)
    na2 = wait_for("nodeadm rescheduled and Ready on another node", lambda: next(
        (p for p in nodeadm_pods() if ready(p) and p["metadata"]["uid"] != old_uid and p["spec"].get("nodeName") != victim), None), 150, 1)
    t_na = time.time()

    # After that, only the victim's address may go: the others are kept in
    # every sample until it is removed.
    def removed_others_kept() -> bool:
        pub = published()
        for n in names:
            got = pub.get(n) or []
            assert not got or set(rest) <= set(got), f"{n} lost a live node's address: {got} (want {rest} kept)"
        return all(published().get(n) == rest for n in names)
    wait_for(f"{victim}'s address removed (the others kept throughout)", removed_others_kept, max(5.0, t_nr + 200 - time.time()), 1)
    t_rm = time.time()
    note(f"ha_dns_failover_nodeadm_node: {victim} (nodeadm's node) cut → NotReady after {t_nr - t:.0f} s → nodeadm Ready on "
         f"{na2['spec']['nodeName']} {t_na - t_nr:.0f} s after NotReady → {ing[victim]} removed {t_rm - t_na:.0f} s after nodeadm was Ready, "
         f"{t_rm - t_nr:.0f} s after NotReady ({t_rm - t:.0f} s after the cut); {rest} kept throughout")
    gone = live_removals(zone_changes(), t, ing[victim])
    assert not gone, f"the zone's log deletes a live node's address after the cut: {gone}"
    st = fd_status()
    restarts1 = fd_restarts()
    if st.get("leader") != leader or restarts1 != restarts0:
        note(f"ha_dns_failover_nodeadm_node: the front door restarted or changed leader during the cut ({leader} → {st.get('leader')}, "
             f"restarts {restarts0} → {restarts1}): its records were kept in the zone")
    if t_rm - t_na > 35 or t_rm - t_nr > 150:  # a failure or a near miss (row 6)
        fd_why("ha_dns_failover_nodeadm_node", t)
    assert t_rm - t_na <= 45, f"removed {t_rm - t_na:.0f} s after nodeadm was Ready again (want ≤ 45 s)"
    assert t_rm - t_nr <= 150, f"removed {t_rm - t_nr:.0f} s after NotReady (want ≤ 150 s)"
    return t_rm - t_na


def helper_image() -> str:
    out = subprocess.run(["bash", "-c", 'source scripts/lib/common.sh >/dev/null 2>&1; printf "%s" "$PORTCULLIS_HELPER_IMAGE"'],
                         capture_output=True, text=True, check=True).stdout
    assert "@sha256:" in out, f"helper image {out!r}"
    return out


def main() -> int:
    global SECRET
    SECRET = env_value("HUB_PROXY_SECRET")
    print(f"::add-mask::{SECRET}", flush=True)
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        def signed_in():
            # Keycloak reads the Hub's published sign-in settings
            # (pub-signin-keycloak, projected at /hub-data): every replica
            # holds the published copy first.
            def kc_settings():
                want = Kj("-n", NS, "get", "configmap", "pub-signin-keycloak").get("data", {}).get("signin-keycloak.json", "")
                assert want, "pub-signin-keycloak is empty"
                for p in pods(NS, "portcullis.io/component=keycloak"):
                    got = K("-n", NS, "exec", p["metadata"]["name"], "-c", "keycloak", "--", "cat", "/hub-data/signin-keycloak.json", ok=False, timeout=15)
                    assert got == want, f"{p['metadata']['name']} doesn't hold the published sign-in settings yet"
                return True
            wait_for("every Keycloak replica holding the sign-in settings", kc_settings, 300, 5)
            state["pw"] = pw
            state["session"] = Session(pw, ingress_ips()[0])
            state["session"].assert_open("after the setup link")
        check("admin signs in (a setup link, a virtual passkey) through an ingress node", signed_in)
        check("ha_keycloak_cluster: every Keycloak replica in one cluster view (DNS_PING)", keycloak_cluster)
        check("ha_db_upgrade: core PostgreSQL 18 → 19 on CNPG; the guard, refused preconditions, a forced failure rolled back, data intact", db_upgrade)
        check("ha_cnpg_failover: the primary pod, then its node; writes resume within 60 s, no committed row lost", cnpg_failover)
        check("ha_sentinel_promotion: the master pod deleted, a replica promoted, the session kept", sentinel_promotion)
        check("ha_sentinel_stale: a Sentinel naming the replica leaves the clients' Service, restarts, names the master in 90 s; 30 sign-ins, ≤ 3 failed",
              sentinel_stale_k3d)
        check("ha_vault_leader_loss: the active voter deleted, another active and issuing", vault_leader_loss)
        check("ha_hub_lease_handover: a second Hub never writes; the handover within the Lease", hub_lease_handover)
        check("ha_published_docs: a group removal reaches group-gate within 20 s", published_docs)
        check("ha_hostcare_settings_roundtrip: settings and a node off through the Hub reach nodeadm; on refused; no running-ops push",
              hostcare_settings_roundtrip)
        check("ha_signin_continuity: 300 sign-ins over a Keycloak and a gate kill, at most 5 failed", signin_continuity)
        check("ha_coredns_node_kill: CoreDNS keeps answering with a node dead", coredns_node_kill)
        check("ha_sentinel_node_cut: a Sentinel's node cut; 30 sign-ins, at most 3 failed or stalled", sentinel_node_cut)
        check("ha_ldap_node_cut: an lldap pod's node cut; one sign-in, no retry, within 10 s", ldap_node_cut)
        check("ha_directory_outage: LLDAP down; the page kept, the 503 sign-in page, SSO after it, a user deleted meanwhile refused",
              directory_outage)
        check("ha_dns_failover: a dead ingress node's address removed after ~30 s, never the last", dns_failover)
        check("ha_dns_failover_nodeadm_node: nodeadm's own node cut; its address removed within 45 s of nodeadm back, 150 s of NotReady",
              dns_failover_nodeadm_node)
        check("ha_rebalance: packed core replicas spread again within 10 min of the uncordon, at most 3 sign-ins failed", rebalance)
        check("ha_n_minus_1: the N−1 page agrees with the scheduler", n_minus_1)
        if "session" in state:
            state["session"].close()
    return report()


def sites_main() -> int:
    # The Hub's proxy secret, as main(): settle()'s guard check calls the
    # Hub's API (CI run 46423635228: without it every call was a 403 and the
    # settle after the scenario timed out).
    global SECRET
    SECRET = env_value("HUB_PROXY_SECRET")
    print(f"::add-mask::{SECRET}", flush=True)
    check("ha_dns_failover_sites: three sites, an uplink lost, a blind site, the tie-breaker", sites_scenario)
    return report()


def uplink(nodes: list[str], down: bool, inbound: bool = True, outbound: bool = True) -> None:
    """A site's uplink (its public side) cut on its node containers: the
    public range TEST-NET-2 dropped both ways (inbound: no other site reaches
    its addresses; outbound: its probers reach nothing). The mesh range
    stays (the site's nodes still talk to the cluster)."""
    op = "-I" if down else "-D"
    for n in nodes:
        if inbound:
            docker("exec", n, "iptables", "-t", "raw", op, "PREROUTING", "-d", "198.51.100.0/24", "-j", "DROP")
        if outbound:
            docker("exec", n, "iptables", "-t", "raw", op, "OUTPUT", "-d", "198.51.100.0/24", "-j", "DROP")


FAKEZONE = "pce2e-fakezone"
ZONE_READ_TOKEN = "e2e-harness-read"  # the fake provider takes any token but bad-token-0000: not a secret


def fakezone_up() -> str:
    """The front door's DNS zone outside the cluster: `domains fakezone`
    (the testprovider image the CLI built, portcullis-domains:kube-local)
    in a container on the cluster's mesh network, and the front door on it
    (DOMAINS_FAKEDNS_REMOTE; a NetworkPolicy of ours admits its egress to
    :8054). Its records outlive every front-door restart (the front door's
    own in-memory zone starts empty each time) and it logs every change
    (fakedns.ChangeLog); the runner reads both. Its URL."""
    net = f"pk-{CTX}-mesh"
    subprocess.run(["docker", "rm", "-f", FAKEZONE], capture_output=True, timeout=60)
    docker("run", "-d", "--name", FAKEZONE, "--network", net, "--read-only", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "-e", "DOMAINS_FAKEDNS_API_ADDR=:8054",
           "--entrypoint", "domains", "portcullis-domains:kube-local", "fakezone")
    ip = docker("inspect", "-f", "{{(index .NetworkSettings.Networks \"" + net + "\").IPAddress}}", FAKEZONE).strip()
    assert re.fullmatch(r"10\.215\.0\.\d+", ip), f"the fake zone's address {ip!r}"
    url = f"http://{ip}:8054"
    state["fakezone"] = url
    wait_for("the fake zone answering", lambda: zone_a() is not None, 60, 2)
    K("apply", "-f", "-", inp=json.dumps({
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": "e2e-frontdoor-fakezone", "namespace": NS},
        "spec": {"podSelector": {"matchLabels": {"portcullis.io/component": "frontdoor"}}, "policyTypes": ["Egress"],
                 "egress": [{"to": [{"ipBlock": {"cidr": f"{ip}/32"}}], "ports": [{"protocol": "TCP", "port": 8054}]}]}}))
    K("-n", NS, "set", "env", "deployment/frontdoor", f"DOMAINS_FAKEDNS_REMOTE={url}")
    K("-n", NS, "rollout", "status", "deployment/frontdoor", "--timeout=300s", timeout=320)
    return url


def zone_a() -> dict[str, list[str]]:
    """The fake zone's A records by absolute name (sorted)."""
    req = urllib.request.Request(state["fakezone"], method="POST", headers={"Content-Type": "application/json"},
                                 data=json.dumps({"op": "get", "zone": f"{DOMAIN}.", "token": ZONE_READ_TOKEN, "records": []}).encode())
    # An unreachable zone is an AssertionError (wait_for retries it; the
    # sampler records it as a sample, so it fails the comparison).
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            out = json.load(r)
    except OSError as e:  # URLError, a refused or reset connection, a timeout
        raise AssertionError(f"the fake zone at {state['fakezone']}: {e}") from e
    assert not out.get("error"), f"the fake zone: {out.get('error')}"
    by: dict[str, list[str]] = {}
    for rr in out.get("records") or []:
        if rr["type"] != "A":
            continue
        n = rr["name"].rstrip(".")
        n = DOMAIN if n in ("@", "") else (n if n.endswith(DOMAIN) else f"{n}.{DOMAIN}")
        by.setdefault(n, []).append(rr["data"])
    return {n: sorted(v) for n, v in by.items()}


def zone_changes() -> list[tuple[float, str]]:
    """The fake zone's change history (its log: `fakezone: <UTC time> <op>
    <zone> <name> <type> <data>`), as (epoch seconds, the line's rest)."""
    out = []
    r = subprocess.run(["docker", "logs", FAKEZONE], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, f"docker logs {FAKEZONE}: {r.stderr.strip()[-300:]}"
    for ln in (r.stdout + r.stderr).splitlines():
        m = re.search(r"fakezone: (\S+) (.*)$", ln)
        if m:
            out.append((lease_time(m.group(1)), m.group(2)))
    return sorted(set(out))


def live_removals(changes: list[tuple[float, str]], since: float, victim: str) -> list[str]:
    """The zone's deletes since `since` of any address but the victim's
    (Task 36 ruling R36-4: a live node's address is never removed)."""
    return [c for t, c in changes if t >= since and c.split(" ", 1)[0] == "delete" and f'"{victim}"' not in c]


def quiet_for(what: str, fn, seconds: float) -> None:
    t = time.time()
    first = fn()
    while time.time() - t < seconds:
        cur = fn()
        assert cur == first, f"{what} changed: {first} → {cur}"
        time.sleep(5)


def sites_scenario() -> None:
    """ruling P48: 5 servers, main ×2 and edge ×2 (ingress), tb ×1 (small,
    the tie-breaker); the probes DaemonSet on every node. An uplink lost at
    edge: only edge's addresses go, main's stay; a blind site (edge's
    probers cut off, its addresses still reachable) changes nothing;
    stopping tb keeps quorum (4/5) and the set; stopping edge and tb loses
    quorum (2/5) and nothing is changed: the zone (outside the cluster,
    fakezone_up) sampled every 2 s from before the cut to the API's return
    equals the full set throughout, and its change log has nothing then."""
    fakezone_up()
    try:
        sites_steps()
    finally:
        try:
            save(f"e2e-ha-{CTX}-fakezone.log", "\n".join(f"{t:.6f} {c}" for t, c in zone_changes()))
        except Exception as e:  # noqa: BLE001
            print(f"the fake zone's log: {e}", flush=True)


def sites_steps() -> None:
    probes_up()
    nodes = node_facts()
    by_site: dict[str, list[dict]] = {}
    for n in nodes:
        by_site.setdefault(n["site"], []).append(n)
    assert sorted(by_site) == ["edge", "main", "tb"] and len(by_site["main"]) == 2 and len(by_site["edge"]) == 2, \
        f"sites {[(k, [n['name'] for n in v]) for k, v in by_site.items()]}"
    pub = {n["name"]: n["public"][0] for n in nodes if n["ingress"]}
    names = [DOMAIN, f"*.{DOMAIN}"]
    every = sorted(pub.values())
    # The zone starts empty (the front door just moved onto it): it adds
    # the set again, one change per name per 60 s.
    wait_for("every ingress address published (the status and the zone)",
             lambda: all(published().get(n) == every for n in names) and all(zone_a().get(n) == every for n in names), 900, 5)
    edge = [n["name"] for n in by_site["edge"]]
    main_only = sorted(pub[n["name"]] for n in by_site["main"])
    # One change per name per 60 s: the cut a minute after the last add
    # (edge's two addresses then go at least 60 s apart, by the same rule).
    last = max(lease_time(v["last_change"]) for v in fd_status()["names"].values() if v.get("last_change"))
    time.sleep(max(0.0, last + 61 - time.time()))
    # 1: edge's uplink lost.
    t = time.time()
    uplink(edge, True)
    try:
        wait_for("only edge's addresses removed", lambda: all(published().get(n) == main_only for n in names), 240, 2)
        note(f"ha_dns_failover_sites: edge's uplink cut → its addresses removed after {time.time() - t:.0f} s; main's {main_only} kept")
    finally:
        uplink(edge, False)
    wait_for("edge's addresses back (2 min passing)", lambda: all(published().get(n) == every for n in names), 420, 5)
    # 2: a blind site: edge's probers reach nothing, its addresses still answer.
    uplink(edge, True, inbound=False)
    try:
        quiet_for("the published set (edge blind)", published, 90)
        note("ha_dns_failover_sites: edge's probers blind for 90 s → nothing changed")
    finally:
        uplink(edge, False, inbound=False)
    # 3: the tie-breaker stopped: 4/5 servers, quorum kept.
    tb = by_site["tb"][0]["name"]
    kill_node(tb)
    try:
        wait_for("the API answering with tb down", lambda: K("get", "--raw", "/readyz", timeout=10) .strip() == "ok", 60, 3)
        quiet_for("the published set (tb down)", published, 60)
        note("ha_dns_failover_sites: tb stopped → quorum kept (API ready), the set unchanged")
        # 4: edge and tb down: 2/5, no quorum; nothing changes. The zone
        # sampled every 2 s from here to the API's return (the runner reads
        # it: outside the cluster, it outlives every front-door restart).
        before = zone_a()
        assert all(before.get(n) == every for n in names), f"the zone before the quorum loss: {before}, want {every} for {names}"
        assert all(published().get(n) == every for n in names), f"the front door's status before the quorum loss: {published()}"
        t_before = time.time()
        sampling.set()
        sampler = threading.Thread(target=sample_zone, daemon=True)
        sampler.start()
        for n in edge:
            kill_node(n)
        t_loss = time.time()
        time.sleep(90)
    finally:
        # kill_node isolates (the node container keeps running): heal it.
        for n in edge + [tb]:
            if n in killed:
                heal(n)
                killed.discard(n)
    try:
        wait_for("the API back", lambda: K("get", "--raw", "/readyz", timeout=10, ok=False).strip() == "ok", 300, 5)
        t_back = time.time()
        at_back = zone_a()
    finally:
        sampling.clear()
        sampler.join(30)
    # Up to the API's return (a change after it is the recovery's, noted).
    samples[:] = [(t, z) for t, z in samples if t <= t_back]
    bad = [(round(t - t_loss, 1), z) for t, z in samples if z != before]
    assert samples and not bad, f"the zone changed across the quorum loss ({len(samples)} samples; before {before}): {bad[:5]}"
    assert at_back == before, f"the zone at the API's return {at_back} != before the loss {before}"
    gaps = [b - a for (a, _), (b, _) in zip(samples, samples[1:])]
    assert samples[0][0] <= t_loss and samples[-1][0] >= t_back - 10 and max(gaps, default=0) < 30, \
        f"the zone wasn't sampled across the loss: {samples[0][0] - t_loss:.0f}..{samples[-1][0] - t_back:.0f} s, largest gap {max(gaps, default=0):.0f} s"
    changes = zone_changes()
    during = [f"{t - t_loss:+.1f} s {c}" for t, c in changes if t_before <= t <= t_back]
    assert not during, f"the zone's log has changes during the quorum loss: {during}"
    later = [f"{t - t_back:+.0f} s {c}" for t, c in changes if t > t_back]
    note(f"ha_dns_failover_sites: edge + tb stopped (2/5) for 90 s → the zone unchanged ({len(samples)} samples over "
         f"{t_back - t_before:.0f} s, equal to the full set at the cut and at the API's return; no change logged)"
         + (f"; after the API's return: {'; '.join(later)}" if later else "; no change after the return"))


sampling = threading.Event()
samples: list[tuple[float, dict]] = []


def sample_zone() -> None:
    """While `sampling` is set: the zone's A records every 2 s (an error
    is a sample of its own, so it fails the comparison)."""
    samples.clear()
    while sampling.is_set():
        try:
            z: dict = zone_a()
        except Exception as e:  # noqa: BLE001
            z = {"error": [f"{type(e).__name__}: {e}"]}
        samples.append((time.time(), z))
        time.sleep(2)


def report() -> int:
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if recut:
        timings.append(f"node containers restarted while cut (k3s exited), cut again: {', '.join(recut)}")
    lines = [f"- {'✅' if ok else '❌'} {n.split(':')[0]}{': ' + why if why else ''}" for n, ok, why in results] + [f"  - {t}" for t in timings]
    if summary:
        with open(summary, "a") as f:
            f.write("\n".join(lines) + "\n")
    save(f"e2e-ha-{CTX}-results.json", {"results": results, "timings": timings})
    bad = [n for n, ok, _ in results if not ok]
    print(f"{len(results) - len(bad)} passed, {len(bad)} failed" + (f": {', '.join(b.split(':')[0] for b in bad)}" if bad else ""), flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "main"
    if which == "sites":
        CTX = os.environ.get("E2E_HA_CONTEXT", "sites")
        sys.exit(sites_main())
    sys.exit(main())
