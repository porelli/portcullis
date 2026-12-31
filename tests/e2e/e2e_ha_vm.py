#!/usr/bin/env python3
"""End-to-end: high availability on the real test VMs (CI job `e2e-ha-vm`,
plan Task 33 part B, D9; workflow_dispatch -f runner=builder only). The
four D9 VMs are pc-ha-* (three servers at site main, one agent at site
edge); .github/ci/e2e-ha-vm-setup.sh resets, prepares and installs them
every run, then this runs the physical drills the k3d job can't: real
partitions, power loss, disk failures, a rolling upgrade and the agent-
token revoke/restart proof.

The scenarios run on the CI runner (a container on the builder; never a
node): kubectl reaches the cluster over an SSH tunnel to a surviving
server's API (retarget_api picks a healthy one), and node faults are the
harness's host side (tests/e2e/ha/vm-host.sh, `e2e-ha-host`, installed by
setup.sh) over SSH to each VM: a real partition (every packet but SSH
dropped both ways, so the node self-fences through softdog), a power loss
(sysrq reboot, the node held down by a flag until `light`), a dead disk
(device-mapper `error`), a full disk, and the public-ingress / mesh-port
cuts of the site scenarios. SSH (port 22) stays up throughout so the
harness keeps its reach; the node's own view is still a total loss (k3s'
API, etcd and the mesh are all gone).

    e2e_ha_vm.py          every scenario

Scenarios (brief Task 33):
  ha_vm_partition         the minority self-fences within T_fence; a writer
                          on it fails; a test app's data checksums equal the
                          majority's afterwards.
  ha_vm_power_off         a node powered off: its stateful app runs elsewhere
                          within 5 min of the crash.
  ha_vm_disk_kill         a storage node's Longhorn disk killed: its volumes
                          rebuild on the others, the data intact.
  ha_vm_disk_full         a storage node's Longhorn disk filled: Longhorn
                          reports it, the volumes stay healthy on the others.
  ha_vm_lose_small        the third server (the arm64 / small third voter
                          here: vm3) lost: quorum holds (2/3), sign-in and
                          the stateful apps keep working, it returns.
  ha_vm_rolling_upgrade   a rolling restart of Keycloak and the gates under
                          the sign-in loop: at most 5 of 300 fail.
  ha_vm_site_uplink_down  vm4's public 443 dropped (its mesh stays): its
                          address leaves the set, main keeps serving; then
                          main's ingress 443 dropped: those go and vm4 serves
                          sign-in through Traefik → main over pcmesh.
  ha_vm_site_down         vm4 powered off: quorum holds (servers at main),
                          edge's address removed but never the last.
  ha_vm_nat_relay         vm2's inbound mesh port (UDP 51830) closed to the
                          other sites: vm2 ↔ vm4 keeps working through vm1,
                          and sign-in is unaffected.
  ha_vm_snr_without_workers  (HA follow-ups 7) no node carries SNR's worker
                          label: vm4 isolated never resets; with vm4 off a
                          partitioned server self-fences within T_fence.
  ha_vm_pg_primary_crash / ha_vm_pg_primary_reboot  (HA follow-ups 7) the
                          Postgres primary's node crashed / rebooted cleanly
                          under a writer and sign-ins: measured, no commit
                          lost.
  ha_vm_pg_local_api      (R-FU7-PGLIVE) every Postgres instance on a server,
                          talking to its own node's API server; the
                          primary's node's k3s restarted: the primary stays.
  ha_vm_relay_silent_pair (HA follow-ups 7, relay B) vm2 ↔ vm4's direct path
                          silenced: relayed through a main server, direct
                          again at the retry.
  ha_vm_wan_no_flap       (HA follow-ups 7) the RTT limits plus a 12 s
                          blackout: no node goes NotReady.
  ha_vm_revoke_restarts   the agent-token fix (2026-11-22): revoke the agent
                          then a server; after each, every surviving server
                          restarts (alone, together, a reboot) and comes back
                          healthy, the credential files agree, the old token
                          401s and the new 200s, the revoked node can't
                          return, a survivor restarts on its identity and a
                          fresh node joins.

Carries (33a → 33b):
  ha_vm_pebble_issue_sni  the front door orders <d>/*.<d> from Pebble and
                          every ingress node serves it by SNI.
  ha_vm_cert_renew_leader_move  the front door's certificate renewed across a
                          Lease move (Pebble's short validity).
  ha_vm_same_site_reach   same-site probes never count; the cross-site
                          probers (vm4 ↔ main) do.
  ha_vm_etcd_remove_member  a cooperative server removal takes its etcd
                          member out (nodeadm, a nodeagent op).
  ha_vm_interrupted_removal  a server removal interrupted by a restart
                          resumes and finishes cleanly.
  ha_vm_front_door_node   (33a N1) the front door's own node cut: a new front
                          door takes the Lease, then the address is removed.
  ha_vm_front_door_nodeadm_one_node  (33a N1) the front door and nodeadm on
                          one node, that node cut.

Environment: E2E_HA_VM_DIR (the SSH config, the inventory), E2E_DOMAIN,
E2E_ARTIFACTS. Secrets never reach argv or the log.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scenarios  # noqa: E402

D = os.environ["E2E_HA_VM_DIR"]
INV = json.load(open(os.path.join(D, "inventory.json")))
DOMAIN = INV["domain"]
os.environ.setdefault("E2E_DOMAIN", DOMAIN)
os.environ.setdefault("E2E_HA_CONTEXT", "portcullis")
LAN_CIDR = INV["lan_cidr"]
NODE_VM = {v["node"]: v["vm"] for v in INV["vms"]}
VM_NODE = {v["vm"]: v["node"] for v in INV["vms"]}
VMS = {v["vm"]: v for v in INV["vms"]}
SERVERS = [v["node"] for v in INV["vms"] if v["role"] in ("first", "server")]
EDGE_VM = next(v["vm"] for v in INV["vms"] if v["role"] == "agent")
MESH = {"vm1": "10.215.0.1", "vm2": "10.215.0.2", "vm3": "10.215.0.3", "vm4": "10.215.0.4"}

SSH = ["ssh", "-F", os.path.join(D, "ssh_config")]


REDACT = [(re.compile(r"(/invite/)[A-Za-z0-9_-]+"), r"\1<redacted>"), (re.compile(r"pcj[0-9]\.[A-Za-z0-9_-]{16,}"), "<join code>")]


def redact(text: str) -> str:
    """Setup links and join codes out of anything printed or raised."""
    for rx, to in REDACT:
        text = rx.sub(to, text)
    return text


def sh(*argv: str, inp: str | None = None, timeout: float = 120, check: bool = True) -> str:
    r = subprocess.run(list(argv), input=inp, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise AssertionError(redact(f"{' '.join(argv[:4])}: exit {r.returncode}: {(r.stderr or r.stdout).strip()[-400:]}"))
    return r.stdout


def vm(h: str, command: str, inp: str | None = None, timeout: float = 120, check: bool = True, mux: bool = True) -> str:
    opts = SSH if mux else SSH + ["-o", "ControlMaster=no", "-o", "ControlPath=none"]
    try:
        r = subprocess.run([*opts, h, command], input=inp, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        # A host going down (VM run 12: the drill's own reboot, ssh hung
        # while vm2 shut down) or not answering: never a raw traceback.
        if check:
            raise AssertionError(f"ssh {h} timed out after {timeout:.0f} s: {ssh_probe(h)}") from None
        return ""
    if check and r.returncode == 255:
        # ssh's own failure, not the command's (VM run 10: vm4 reset under
        # the rejoin, an empty "exit 255"): say so, with what a fresh
        # connection sees now.
        raise AssertionError(redact(f"lost SSH to {h} (exit 255: the connection, not the command): {ssh_probe(h)}; "
                                    f"{(r.stderr or r.stdout).strip()[-300:]}"))
    if check and r.returncode != 0:
        raise AssertionError(redact(f"{' '.join(opts[:3])} {h}: exit {r.returncode}: {(r.stderr or r.stdout).strip()[-400:]}"))
    return r.stdout


def ssh_probe(h: str) -> str:
    """What a fresh SSH connection to h sees: its boot id, or the error."""
    try:
        r = subprocess.run([*SSH, "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ConnectTimeout=10", h,
                            "cat /proc/sys/kernel/random/boot_id"], capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return "a fresh connection timed out"
    if r.returncode == 0:
        return f"a fresh connection answers (boot {r.stdout.strip()[:8]})"
    return f"a fresh connection fails (exit {r.returncode}: {r.stderr.strip()[-160:]})"


def ssh_ready(h: str, what: str, timeout: float = 180) -> str:
    """Before a remote step: h answers SSH on a fresh connection within
    timeout, else a named failure. Its boot id."""
    end = time.time() + timeout
    last = ""
    while True:
        last = ssh_probe(h)
        if last.startswith("a fresh connection answers"):
            return last.split("boot ")[1].rstrip(")")
        if time.time() > end:
            raise AssertionError(f"{h} doesn't answer SSH before {what} ({timeout:.0f} s): {last}")
        time.sleep(5)


def host(h: str, *args: str, timeout: float = 60, check: bool = True) -> str:
    return vm(h, "sudo e2e-ha-host " + " ".join(args), timeout=timeout, check=check)


def host_state(h: str) -> dict:
    return json.loads(host(h, "state"))


def mask(*values: str) -> None:
    """::add-mask:: for each line of each credential value, and each line's
    value after a `key:` (a kubeconfig's client-key-data), the moment it is
    read, so no later log line can show it. One line per command, never a
    multi-line value: only a command's first line is the command, the rest
    is plain output — VM runs 46194242002 and 46479942802 printed the CLI
    kubeconfig's client-key-data that way (the whole value was masked as one
    print, its later lines shown unless their own mask came first)."""
    parts: list[str] = []
    for v in values:
        for line in v.splitlines():
            line = line.strip()
            m = re.match(r"^[\w.-]+:\s*(\S.*)$", line)
            for part in ((m.group(1).strip(),) if m else ()) + (line,):
                if len(part) >= 4 and "\n" not in part and "\r" not in part and part not in parts:
                    parts.append(part)
    for part in parts:
        print(f"::add-mask::{part}", flush=True)


def secret_read(h: str, command: str, timeout: float = 30) -> str:
    """A credential read on a VM: its output masked at once and never put
    in an error (a failed read says only which command failed)."""
    r = subprocess.run([*SSH, h, command], capture_output=True, text=True, timeout=timeout)
    out = r.stdout
    if out:
        mask(out)
    if r.returncode != 0:
        raise AssertionError(f"a credential read on {h} failed (exit {r.returncode}; its output withheld)")
    return out


def pc(*args: str, inp: str | None = None, timeout: float = 600, check: bool = True) -> str:
    """./portcullis on vm1 (through its harness wrapper); inp on its stdin
    (a typed confirmation, never argv)."""
    return vm("vm1", "~/e2e-ha/pc " + " ".join(args), inp=inp, timeout=timeout, check=check)


# ── kubectl over an SSH tunnel to a surviving API server ──

_tunnel: dict = {"proc": None, "server": "", "port": 0}
import atexit  # noqa: E402
atexit.register(lambda: _stop_tunnel())  # no tunnel outlives the run (a leftover holds its port)
OPERATOR_VM = "vm1"  # the first node: the CLI, Pebble, S3 and the fake zone live there; never cut
CONN_ERRORS = ("connection to the server", "apiserver not ready", "Unable to connect to the server", "connection refused", "EOF",
               "ServiceUnavailable", "unable to handle the request", "TLS handshake timeout", "i/o timeout",
               "no route to host", "context deadline exceeded", "http2: client connection lost")


_kc_fetched: list[bool] = []


def _kubeconfig() -> str:
    """The CLI's kubeconfig, fetched once per run (a copy from an earlier
    install carries another cluster CA: TLS fails)."""
    kc = os.path.join(D, "kubeconfig")
    if not _kc_fetched:
        raw = secret_read("vm1", "cat ~/portcullis/secrets/kube/kubeconfig")
        raw = re.sub(r"server: https://[0-9.]+:6443", "server: https://127.0.0.1:16443", raw)
        fd = os.open(kc, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(raw)
        os.chmod(kc, 0o600)
        _kc_fetched.append(True)
    return kc


def _api_ok() -> bool:
    """The API itself answers through the tunnel (/readyz), not just kubectl."""
    r = subprocess.run(["kubectl", "--context", "portcullis", "--server", f"https://127.0.0.1:{_tunnel['port']}",
                        "--request-timeout=6s", "get", "--raw", "/readyz"], capture_output=True, text=True, timeout=15)
    return r.returncode == 0 and r.stdout.strip() == "ok"


def _start_tunnel(server_vm: str) -> None:
    _stop_tunnel()
    port = 16440 + int(server_vm[-1])  # one local port per server: a dying tunnel never holds the next one's
    proc = subprocess.Popen([*SSH, "-N", "-o", "ExitOnForwardFailure=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none",
                             "-L", f"127.0.0.1:{port}:{MESH[server_vm]}:6443", server_vm],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    kc = _kubeconfig()
    os.environ["KUBECONFIG"] = kc
    _tunnel.update(proc=proc, server=server_vm, port=port)
    cl = subprocess.run(["kubectl", "config", "view", "-o", "jsonpath={.contexts[?(@.name==\"portcullis\")].context.cluster}"],
                        capture_output=True, text=True, timeout=15, check=True).stdout.strip()
    assert cl, "the kubeconfig has no context portcullis"
    subprocess.run(["kubectl", "config", "set-cluster", cl, f"--server=https://127.0.0.1:{port}"],
                   capture_output=True, timeout=15, check=True)
    e2e_ha.CTX = "portcullis"
    for _ in range(30):
        if proc.poll() is not None:
            break
        if _api_ok():
            return
        time.sleep(1)
    _stop_tunnel()
    raise AssertionError(f"the API tunnel to {server_vm} didn't answer /readyz")


def _stop_tunnel() -> None:
    p = _tunnel.get("proc")
    if p:
        p.terminate()
        try:
            p.wait(5)
        except Exception:  # noqa: BLE001
            p.kill()
    _tunnel["proc"] = None


def tunnel_node() -> str:
    return VM_NODE.get(_tunnel.get("server", ""), "")


def retarget_api(avoid: set[str] | None = None) -> None:
    """kubectl through a server whose API answers /readyz, never one in
    `avoid` (node names or VM names). The current tunnel is kept when it
    still answers and isn't avoided."""
    av = set(avoid or set())
    av |= {NODE_VM[n] for n in list(av) if n in NODE_VM}
    if _tunnel.get("proc") and _tunnel["proc"].poll() is None and _tunnel["server"] not in av:
        try:
            if _api_ok():
                return
        except Exception:  # noqa: BLE001
            pass
    last = ""
    for _ in range(3):
        for h in ["vm1", "vm2", "vm3"]:
            if h in av:
                continue
            try:
                _start_tunnel(h)
                return
            except AssertionError as e:
                last = str(e)
        time.sleep(10)
    raise AssertionError(f"no API server answers (avoiding {sorted(av)}): {last}")


# e2e_ha's helpers run against the tunnel; its docker-based node kill is
# replaced by the VM host faults below.
import e2e_ha  # noqa: E402
from e2e_ha import (  # noqa: E402
    K, Kj, pods, ready, node_ready, not_ready_at, pg_primary, psql, Writer,
    published, fd_status, lease_time, lease_holder, hub, note, save,
)

_K_raw = e2e_ha.K


def _K_failover(*argv: str, inp: str | None = None, timeout: float = 120, ok: bool = True, ctx: str | None = None) -> str:
    """e2e_ha.K that moves the tunnel to another answering server once when
    the API connection itself failed (a server going down mid-drill)."""
    try:
        return _K_raw(*argv, inp=inp, timeout=timeout, ok=ok, ctx=ctx)
    except (AssertionError, subprocess.TimeoutExpired) as e:
        if not any(c in str(e) for c in CONN_ERRORS):
            raise
        print(f"  (the API through {_tunnel.get('server')} failed: moving the tunnel)", flush=True)
        retarget_api(avoid={_tunnel.get("server", "")})
        return _K_raw(*argv, inp=inp, timeout=timeout, ok=ok, ctx=ctx)


e2e_ha.K = _K_failover
K = _K_failover

results = e2e_ha.results
state = e2e_ha.state
timings = e2e_ha.timings
NS, PG_NS, PG = e2e_ha.NS, e2e_ha.PG_NS, e2e_ha.PG


def failure_snapshot(name: str) -> None:
    """The evidence of the moment a scenario failed (Task 33b ruling: VM run
    46479942802's nodeadm logs were overwritten by its restarts before the
    job's collect): .github/ci/e2e-ha-vm-chaos.sh snapshot into
    <artifacts>/failure-<scenario>/, every file redacted there; only its
    one count line reaches this log."""
    out = os.path.join(os.environ.get("E2E_ARTIFACTS", "e2e-artifacts"), f"failure-{re.sub(r'[^a-z0-9_-]', '_', name.split(':')[0])}")
    try:
        r = subprocess.run(["bash", ".github/ci/e2e-ha-vm-chaos.sh", "snapshot", out], capture_output=True, text=True, timeout=600)
        tail = (r.stdout.strip().splitlines() or [""])[-1]
        print(f"failure evidence: {out} ({tail if tail.startswith('redact_artifacts:') else f'exit {r.returncode}'})", flush=True)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"failure evidence: {out} not collected ({type(e).__name__})", flush=True)


# R36-13: whether the last scenario's settle passed (the keep stamp needs it).
SETTLED: dict = {"last": None}


def write_settled(d: str, last_ok, commit: str) -> None:
    """settled.json in the harness directory only when the run's final
    settle passed (keep-save then keeps the install); else none (a stale one
    from an earlier run is removed)."""
    p = os.path.join(d, "settled.json")
    if last_ok is True:
        tmp = p + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"commit": commit}, f)
        os.replace(tmp, p)
    elif os.path.exists(p):
        os.remove(p)


# Ruling R39: ci.yml runs this file twice, the drills then the host-care
# scenarios (.github/ci/e2e-ha-vm-chaos.sh scenarios drills|hostcare), each
# its own step and timeout; the setup check runs in both. Empty = both (the
# unit tests, a run by hand).
PART_ENV = "E2E_HA_VM_PART"
HC_PREFIX = "ha_vm_hostcare_"


def run_part() -> str:
    p = os.environ.get(PART_ENV, "")
    if p not in ("", "drills", "hostcare"):
        print(f"FAIL: {PART_ENV}={p!r}: drills, hostcare or empty", file=sys.stderr, flush=True)
        sys.exit(2)
    return p


def part_skip(name: str) -> bool:
    """True (and says so) when name belongs to the other part."""
    key = name.split(":", 1)[0]
    p = run_part()
    if not p or not key.startswith("ha_vm_"):
        return False
    if (p == "drills") == key.startswith(HC_PREFIX):
        print(f"SKIP: {name} ({PART_ENV}={p}: the other step's)", flush=True)
        return True
    return False


SETUP_CHECK = "admin signs in (a setup link, a virtual passkey) through a main ingress node"


def hostcare_blocked(name: str) -> str | None:
    """Why an ha_vm_hostcare_* check can't run (R41 N1): this run's setup
    check (the sign-in and its settle) didn't pass, so the host-care
    scenarios fail named and nothing is frozen; None when it may run."""
    if not name.split(":", 1)[0].startswith(HC_PREFIX):
        return None
    if state.get("setup_ok") is True:
        return None
    return "not run: this run's setup (admin's sign-in and the settle after it) didn't pass: nothing frozen, nothing changed"


def hostcare_wanted() -> bool:
    """Whether E2E_SCENARIOS selects any ha_vm_hostcare_* scenario."""
    from pathlib import Path
    names = scenarios.known([Path(os.path.abspath(__file__))])["e2e_ha_vm.py"]
    return any(scenarios.wanted(n) for n in names if n.startswith(HC_PREFIX))


def check(name: str, fn) -> None:
    if scenarios.skip(name) or scenarios.stopped(name):
        return
    if part_skip(name):  # R39: the other ci.yml step's scenario
        return
    blocked = hostcare_blocked(name)
    if blocked:
        results.append((name, False, blocked))
        print(f"FAIL: {name}: {blocked}", flush=True)
        scenarios.failed(name)
        return
    t0 = time.time()
    ok = False
    try:
        retarget_api()
        fn()
        ok = True
    except Exception as e:  # noqa: BLE001
        import traceback
        results.append((name, False, f"{type(e).__name__}: {e}"))
        print(f"FAIL: {name}: {e}", flush=True)
        traceback.print_exc()
        failure_snapshot(name)
    finally:
        try:
            settle()
            SETTLED["last"] = True
            if ok:
                results.append((name, True, ""))
                print(f"PASS: {name} ({time.time() - t0:.0f} s)", flush=True)
        except Exception as e:  # noqa: BLE001
            # R36-17: past the repair window the drill fails itself (a
            # degraded / faulted volume, CNPG below 3/3...), with the
            # evidence of that moment: a cascade fails where it started.
            SETTLED["last"] = False
            short = name.split(":")[0]
            why = f"the cluster didn't settle after it (back to full redundancy): {type(e).__name__}: {e}"
            print(f"FAIL: {name}: {why}", flush=True)
            if ok:
                results.append((name, False, why))
                failure_snapshot(f"{short} settle")
            else:
                results[-1] = (results[-1][0], False, results[-1][2] + "; " + why)
            ok = False
        if not ok:
            scenarios.failed(name)  # E2E_FAIL_FAST: the later checks are skipped


def wait_for(what, fn, timeout, every=2):
    return e2e_ha.wait_for(what, fn, timeout, every)


# ── VM node faults ──

cut: dict[str, str] = {}   # node → the fault kind applied ("partition", "dark", …)
last_cut: dict[str, float] = {}  # node → when a drill last cut it (nodeadm's 20 min remediation back-off)


def boot_id(h: str) -> str:
    return vm(h, "cat /proc/sys/kernel/random/boot_id", check=False, timeout=15, mux=False).strip()


def node_vm(node: str) -> str:
    return NODE_VM[node]


def partition(node: str) -> float:
    """Every packet but SSH (and the machine's own metadata / DHCP) dropped
    both ways on the node: a real partition, so it loses the API and its
    peers and self-fences."""
    h = node_vm(node)
    assert h != OPERATOR_VM, f"refusing to cut {node}: vm1 is the operator and fixture host"
    retarget_api(avoid={node})
    host(h, "net set partition")
    cut[node] = "partition"
    last_cut[node] = time.time()
    return time.time()


def power_off(node: str) -> float:
    h = node_vm(node)
    assert h != OPERATOR_VM, f"refusing to power off {node}: vm1 is the operator and fixture host"
    retarget_api(avoid={node})
    b0 = boot_id(h)
    t_crash = time.time()  # sysrq reboots at once: the crash is now
    host(h, "dark", check=False)  # the SSH call may not return cleanly
    cut[node] = "dark"
    last_cut[node] = t_crash
    for _ in range(60):
        b = boot_id(h)
        if b and b != b0:
            return t_crash
        time.sleep(2)
    raise AssertionError(f"{h} didn't reboot dark (its boot id unchanged)")


def heal(node: str) -> None:
    h = node_vm(node)
    kind = cut.get(node, "")
    # Never silent: a heal that didn't happen leaves the node cut and every
    # later drill on a broken cluster (run 45892504006: SSH to vm1 refused,
    # the heal ignored, two servers left dark, etcd without quorum).
    last = ""
    for _ in range(10):
        try:
            if kind == "dark":
                vm(h, "sudo e2e-ha-host light", timeout=60, mux=False)
            else:
                host(h, "net clear")
            st = host_state(h)
            assert not st["dark"] and not st["net"] and st["live_rules"] == 0, f"{h} still cut: {st}"
            cut.pop(node, None)
            return
        except (AssertionError, subprocess.TimeoutExpired) as e:
            last = str(e)
            time.sleep(10)
    raise AssertionError(f"couldn't heal {node} ({h}): {last}")


def self_fenced(h: str, b0: str, timeout: float) -> float:
    """The node rebooted (its boot id changed): softdog fired. Polled over
    SSH, which stays up through the partition."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        b = boot_id(h)
        if b and b != b0:
            return time.time()
        time.sleep(2)
    raise AssertionError(f"{h} didn't self-fence within {timeout:.0f} s (boot id unchanged {b0})")


def fixtures_ok() -> None:
    """vm1's fixtures answer (the fake zone, Pebble, the S3 server): a dead
    one fails every drill in confusing ways (run 2: the zone down, every
    front-door round skipped, every probe verdict "none")."""
    priv = VMS[OPERATOR_VM]["private"]
    out = vm(OPERATOR_VM, f"curl -s -o /dev/null -w '%{{http_code}} ' -X POST -d '{{}}' http://{priv}:8054/; "
             f"curl -sk -o /dev/null -w '%{{http_code}} ' https://{priv}:14443/dir; curl -s -o /dev/null -w '%{{http_code}}' http://{priv}:9100/",
             check=False, timeout=40).split()
    assert len(out) == 3 and out[0] != "000" and out[1] == "200" and out[2] != "000", \
        f"vm1's fixtures don't all answer (fake zone, Pebble, S3: {out}): `docker ps -a` on vm1"


# The placement check (R36-15) lives in placement.py (e2e_ha.py's
# ha_rebalance uses it too).
from placement import eligible_nodes, placement_problems  # noqa: E402,F401


def crashlooping_pg(pods: list, cluster: dict, min_restarts: int = 5) -> list[str]:
    """R36-19: the CNPG instances (never the current or target primary)
    whose postgres container waits in CrashLoopBackOff after min_restarts
    restarts or more: what `status` warns about and `ha repair-replicas`
    re-clones."""
    st = cluster.get("status", {})
    prim = {st.get("currentPrimary"), st.get("targetPrimary")}
    out = []
    for p in pods:
        n = p["metadata"]["name"]
        if n in prim:
            continue
        if any(c.get("name") == "postgres" and (c.get("state", {}).get("waiting") or {}).get("reason") == "CrashLoopBackOff"
               and (c.get("restartCount") or 0) >= min_restarts for c in p.get("status", {}).get("containerStatuses") or []):
            out.append(n)
    return sorted(out)


def revoke_stuck_split(st: list, srv: str) -> tuple[list, list, list]:
    """ha_vm_revoke_restarts' stuck replicas after a server's revoke: (on
    the revoked server, a CNPG standby crash-looping after a failed recovery
    on its own live node — HA follow-ups 6: repair-replicas re-clones it —,
    anything else: a failure)."""
    reclone = [x for x in st if x.get("kind") == "cnpg" and x.get("reason") == "crashloop"
               and x.get("recovery_failed") is True and x.get("own_live_node") is True]
    gone = [x for x in st if x not in reclone and x.get("node") == srv]
    return gone, reclone, [x for x in st if x not in reclone and x not in gone]


def settle(timeout: float = 900) -> None:
    """Between scenarios: every cut healed, the API reachable, every node
    Ready and schedulable, core workloads at their replicas and spread
    (placement_problems, R36-15), CNPG healthy, Longhorn volumes attached
    and healthy."""
    for node in list(cut):
        heal(node)
    # The node mesh and k3s take a moment after a fenced node reboots.
    retarget_api()
    fixtures_ok()

    repaired: list = []

    def ok():
        nodes = Kj("get", "nodes")["items"]
        bad = [n["metadata"]["name"] for n in nodes
               if not any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"])]
        assert not bad, f"nodes not Ready: {bad}"
        for n in nodes:
            if n["spec"].get("unschedulable"):
                K("uncordon", n["metadata"]["name"])
            if any(t.get("key") == PLACING_TAINT for t in n["spec"].get("taints") or []):
                K("taint", "node", n["metadata"]["name"], f"{PLACING_TAINT}:NoSchedule-", ok=False)
        for kind in ("deployments", "statefulsets"):
            for w in Kj("-n", NS, "get", kind)["items"]:
                want = w["spec"].get("replicas", 1)
                have = w.get("status", {}).get("readyReplicas", 0) or 0
                assert have >= want, f"{kind[:-1]} {w['metadata']['name']}: {have}/{want} ready"
        # R36-15: spread again (the descheduler moves packed replicas back
        # once every node is Ready; settle waits for it).
        ws = [dict(w, kind=k) for k in ("Deployment", "StatefulSet") for w in Kj("-n", NS, "get", k.lower() + "s")["items"]]
        packed = placement_problems(ws, Kj("-n", NS, "get", "pods")["items"], nodes)
        assert not packed, "replicas packed: " + "; ".join(packed)
        # R36-21: the rebalancer judged by its last run's outcome.
        bad = cronjob_problems(Kj("-n", NS, "get", "cronjobs")["items"])
        assert not bad, "; ".join(bad)
        # HA follow-ups 3, item A (VM run 47514399323): every Sentinel names
        # the master, which says so, and the other pod replicates.
        why = e2e_ha.sessions_split(*e2e_ha.sessions_view())
        assert not why, f"the session store: {why}"
        c = Kj("-n", PG_NS, "get", "cluster.postgresql.cnpg.io", PG)
        st = c.get("status", {})
        if st.get("readyInstances") != c["spec"]["instances"] and not repaired:
            # R36-19: a replica crash-looping on its data — the runbook's
            # step, as an operator would take it: ha repair-replicas
            # (status warns about it; the repair re-clones from the primary
            # under its own safety rules, refusing what it must).
            bad = crashlooping_pg(Kj("-n", PG_NS, "get", "pods", "-l", f"cnpg.io/cluster={PG}")["items"], c)
            if bad:
                repaired.append(True)
                note(f"  settle: CNPG {st.get('readyInstances')}/{c['spec']['instances']} with {bad} crash-looping: ha repair-replicas (the runbook)")
                out = pc("ha", "repair-replicas", "--yes", "2>&1", timeout=900, check=False)
                note(f"  ha repair-replicas: {redact(out).strip().splitlines()[-1][:200] if out.strip() else '(no output)'}")
        assert st.get("readyInstances") == c["spec"]["instances"], f"CNPG {st.get('readyInstances')}/{c['spec']['instances']}"
        return True
    wait_for("the cluster settled", ok, timeout, 10)
    longhorn_healthy()


# ── Longhorn ──

LH = "longhorn-system"


def lh(*argv: str, **kw):
    return Kj("-n", LH, *argv, **kw)


def longhorn_volumes() -> list[dict]:
    try:
        return lh("get", "volumes.longhorn.io")["items"]
    except Exception:  # noqa: BLE001
        return []


def longhorn_problems(vols: list) -> list[str]:
    """R36-17: every volume degraded or faulted (attached or not: a detached
    faulted volume is one no pod can start on), or attached but not
    healthy. A detached volume with no consumer reads unknown: fine."""
    out = []
    for v in vols:
        st = v.get("status", {})
        state, rob = st.get("state", ""), st.get("robustness", "")
        if rob in ("degraded", "faulted") or (state == "attached" and rob != "healthy"):
            out.append(f"{v['metadata']['name']}: {state}, {rob}")
    return out


def longhorn_healthy(timeout: float = 420) -> None:
    def ok():
        bad = longhorn_problems(longhorn_volumes())
        assert not bad, f"Longhorn volumes not healthy: {bad}"
        return True
    wait_for("Longhorn volumes healthy", ok, timeout, 10)


# ── the admin browser session on a VM ingress node ──

def mint_vm(user: str = "admin", to: str = "portal") -> str:
    out = pc("invite", user, "--to", to, "--json", timeout=120)
    url = json.loads(out.strip().splitlines()[-1])["url"]
    assert re.fullmatch(r"https://enroll\.[A-Za-z0-9.-]+/invite/[A-Za-z0-9_-]{43}", url), f"malformed setup link"
    print(f"::add-mask::{url}", flush=True)
    return url


def ingress_public() -> list[str]:
    """Every main ingress node's public address (what the runner reaches)."""
    out = []
    for n in Kj("get", "nodes", "-l", "portcullis.io/ingress=true")["items"]:
        ann = json.loads(n["metadata"].get("annotations", {}).get("portcullis.io/addresses") or "{}")
        vmn = NODE_VM.get(n["metadata"]["name"])
        site = n["metadata"]["labels"].get("portcullis.io/site", "main")
        for a in ann.get("public") or []:
            out.append((n["metadata"]["name"], site, a))
    return out


class Session:
    """admin's Playwright session, routed to one VM public address."""

    def __init__(self, pw, ip: str):
        import e2e_login
        self.e2e_login = e2e_login
        rules = f"MAP {DOMAIN} {ip},MAP *.{DOMAIN} {ip}"
        self.browser = pw.chromium.launch(args=[f"--host-resolver-rules={rules}"])
        self.ctx = self.browser.new_context(ignore_https_errors=True)
        self.page = self.ctx.new_page()
        self.page.set_default_timeout(30_000)
        self.auth = e2e_login.Authenticator(self.page)
        link = mint_vm("admin", "portal")
        e2e_login.setup_link_signin(self.page, link, who="admin", mint=lambda: mint_vm("admin", "portal"),
                                    until=f"https://{DOMAIN}/", label="ha-vm-admin", expect_stepups=1,
                                    import_first=False)  # no compose Keycloak publish on the VMs

    def reroute(self, ip: str) -> None:
        rules = f"MAP {DOMAIN} {ip},MAP *.{DOMAIN} {ip}"
        cookies = self.ctx.cookies()
        self.browser.close()
        from playwright.sync_api import sync_playwright  # noqa: F401
        self.browser = state["pw"].chromium.launch(args=[f"--host-resolver-rules={rules}"])
        self.ctx = self.browser.new_context(ignore_https_errors=True)
        self.ctx.add_cookies(cookies)
        self.page = self.ctx.new_page()
        self.page.set_default_timeout(30_000)

    def signin(self) -> bool:
        keep = [c for c in self.ctx.cookies() if not c["name"].startswith("_oauth2_proxy")]
        self.ctx.clear_cookies()
        self.ctx.add_cookies(keep)
        try:
            resp = self.page.goto(f"https://{DOMAIN}/", wait_until="domcontentloaded", timeout=20_000)
            return bool(resp) and resp.status == 200 and self.page.url.rstrip("/") == f"https://{DOMAIN}" \
                and not self.e2e_login.on_login_pages(self.page)
        except Exception:  # noqa: BLE001
            return False

    def portal_ok(self) -> bool:
        page = self.ctx.new_page()
        try:
            resp = page.goto(f"https://{DOMAIN}/", wait_until="domcontentloaded", timeout=20_000)
            return bool(resp) and resp.status == 200 and not self.e2e_login.on_login_pages(page)
        finally:
            page.close()

    def close(self) -> None:
        try:
            self.browser.close()
        except Exception:  # noqa: BLE001
            pass


def signin_loop(s: Session, total: int, actions: list, pace: float = 0) -> int:
    """`total` sign-ins; actions = [(i, fn)] run at request i. Each failure
    is recorded with its time and the page it ended on (no query string).
    pace: each round takes at least that many seconds (the reboot drills:
    the loop spans the shutdown, the failover and the boot). Returns the
    number failed."""
    failed, fails = 0, []
    acts = dict(actions)
    t0 = time.time()
    for i in range(total):
        t = time.time()
        if i in acts:
            acts[i]()
        if not s.signin():
            failed += 1
            fails.append((i, round(time.time() - t0, 1), s.page.url.split("?")[0][:120]))
        time.sleep(max(0.2, pace - (time.time() - t)))
    note(f"  {failed} of {total} sign-ins failed in {time.time() - t0:.0f} s: {fails[:10]}")
    return failed


# ── a test app on the replicated tier (for the data-integrity drills) ──

MARKER_NS = "portcullis-e2e-vm"
MARKER_PVC = "e2e-marker"


def marker_pod(name: str, node: str | None = None, mode: str = "sleep") -> dict:
    sp = {"restartPolicy": "Never", "automountServiceAccountToken": False,
          "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001,
                              "seccompProfile": {"type": "RuntimeDefault"}},
          "containers": [{"name": "c", "image": state["alpine"], "command": ["sleep", "3600"],
                          "resources": {"limits": {"memory": "64Mi"}, "requests": {"memory": "64Mi"}},
                          "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                          "volumeMounts": [{"name": "d", "mountPath": "/data"}]}],
          "volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": MARKER_PVC}}]}
    # On the storage nodes only, as the replicated tier's own pods: Longhorn
    # has no disk or CSI topology elsewhere (run 2: scheduled on the edge
    # agent, "no topology key found for node vm4", the claim never bound).
    sp["nodeSelector"] = {"portcullis.io/storage": "true"}
    if node:
        sp["nodeName"] = node
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": MARKER_NS,
            "labels": {"app": "e2e-marker"}}, "spec": sp}


def marker_setup() -> str:
    """A replicated-tier PVC with a marker file; its md5 (the data to keep
    through the disk and partition drills)."""
    K("create", "namespace", MARKER_NS, ok=False)
    K("label", "namespace", MARKER_NS, "pod-security.kubernetes.io/enforce=restricted", "--overwrite", ok=False)
    pvc = {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
           "metadata": {"name": MARKER_PVC, "namespace": MARKER_NS},
           "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "portcullis-core-replicated",
                    "resources": {"requests": {"storage": "1Gi"}}}}
    K("apply", "-f", "-", inp=json.dumps(pvc))
    K("apply", "-f", "-", inp=json.dumps(marker_pod("marker-write")))
    K("-n", MARKER_NS, "wait", "--for=condition=Ready", "pod/marker-write", "--timeout=300s", timeout=320)
    data = "e2e-ha-vm marker " + str(int(time.time()))
    K("-n", MARKER_NS, "exec", "marker-write", "--", "sh", "-c", "printf '%s' \"$1\" > /data/marker && sync", "_", data)
    md5 = K("-n", MARKER_NS, "exec", "marker-write", "--", "md5sum", "/data/marker").split()[0]
    K("-n", MARKER_NS, "delete", "pod", "marker-write", "--wait=true", "--timeout=60s", ok=False)
    state["marker_md5"] = md5
    return md5


def marker_read() -> str:
    pod = "marker-read-" + str(int(time.time()) % 100000)
    K("apply", "-f", "-", inp=json.dumps(marker_pod(pod)))
    try:
        K("-n", MARKER_NS, "wait", "--for=condition=Ready", f"pod/{pod}", "--timeout=300s", timeout=320)
        return K("-n", MARKER_NS, "exec", pod, "--", "md5sum", "/data/marker").split()[0]
    finally:
        K("-n", MARKER_NS, "delete", "pod", pod, "--wait=false", ok=False)


# ── scenarios ──

def storage_servers() -> list[str]:
    return sorted(n["metadata"]["name"] for n in Kj("get", "nodes", "-l", "portcullis.io/storage=true")["items"])


def victim_server(avoid: set[str]) -> str:
    return fresh_victim(avoid, need_fence=False)


def ha_vm_partition() -> None:
    """The minority self-fences within T_fence; a writer on it fails; the
    test app's data afterwards is the majority's. A writer (the test app on
    the replicated tier) runs on the victim; the victim is partitioned (every
    packet but SSH dropped, kept across its reboot). Pass: it reboots by its
    watchdog within T_fence (150 s); the app runs on the majority; the
    minority writer's last line in the data is no later than its fence (it
    failed: nothing it wrote after the cut survives as acknowledged history
    beyond the fence), the log is one history (no gap, repeat or overlap of
    writers) and the marker's md5 is unchanged."""
    victim = fresh_victim()
    p0 = writer_start(victim)
    h = node_vm(victim)
    b0 = boot_id(h)
    note(f"ha_vm_partition: partitioning {victim} ({h}) with the writer {p0['metadata']['name']} on it")
    t = partition(victim)
    try:
        tf = self_fenced(h, b0, 240)
        note(f"ha_vm_partition: {victim} self-fenced (rebooted) {tf - t:.0f} s after the partition")
        assert tf - t <= 150 + 10, f"self-fenced {tf - t:.0f} s after the partition (T_fence 150 s)"
        p1 = writer_elsewhere(p0, victim, 420)
        t_mv = time.time()
        time.sleep(8)
        rows = writer_log(p1["metadata"]["name"])
    finally:
        heal(victim)
    old = [r for r in rows if r[2] == p0["metadata"]["name"]]
    new = [r for r in rows if r[2] == p1["metadata"]["name"]]
    assert old and new, f"the log lacks a writer (old {len(old)} lines, new {len(new)})"
    log_consistent(rows)
    assert old[-1][1] <= int(tf) + 2, f"the minority writer's line at {old[-1][1]} survives past its fence at {int(tf)}"
    note(f"ha_vm_partition: the writer ran on {p1['spec']['nodeName']} {t_mv - t:.0f} s after the cut; the minority's last kept line "
         f"{old[-1][1] - int(t):+d} s from the cut, the majority's first {new[0][1] - int(t):+d} s; {len(rows)} lines, one history")
    writer_stop()
    settle()
    md5 = marker_read()
    assert md5 == state["marker_md5"], f"the marker changed: {md5} != {state['marker_md5']}"


def marker_app(prefer: str) -> dict:
    """The stateful test app: a Deployment (1 replica, Recreate) on the
    marker's replicated-tier claim, preferring `prefer`, never on vm1's
    node (the operator host stays up), tolerating a dead node for 30 s like
    the HA pods (§3.4)."""
    pod = marker_pod("x")["spec"]
    pod.pop("nodeName", None)
    pod["restartPolicy"] = "Always"
    pod["affinity"] = {"nodeAffinity": {
        "requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [{"matchExpressions": [
            {"key": "kubernetes.io/hostname", "operator": "NotIn", "values": [VM_NODE[OPERATOR_VM]]},
            {"key": "node-role.kubernetes.io/control-plane", "operator": "In", "values": ["true"]}]}]},
        "preferredDuringSchedulingIgnoredDuringExecution": [{"weight": 100, "preference": {"matchExpressions": [
            {"key": "kubernetes.io/hostname", "operator": "In", "values": [prefer]}]}}]}}
    pod["tolerations"] = [{"key": k, "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 30}
                          for k in ("node.kubernetes.io/unreachable", "node.kubernetes.io/not-ready")]
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "marker-app", "namespace": MARKER_NS},
            "spec": {"replicas": 1, "strategy": {"type": "Recreate"}, "selector": {"matchLabels": {"app": "e2e-marker-app"}},
                     "template": {"metadata": {"labels": {"app": "e2e-marker-app"}}, "spec": pod}}}


def ha_vm_power_off() -> None:
    """A node powered off (sysrq reboot held dark): its stateful app runs
    elsewhere within 5 min of the crash (the contract's budget; the bound is
    on that measure, not on the drill's total time, which adds the writers'
    setup, the node's return and the settle), its data one history and the
    marker unchanged; Postgres' committed rows all there."""
    victim = fresh_victim()
    p0 = writer_start(victim)
    psql(pg_primary(), "DROP TABLE IF EXISTS e2e_ha_rows; CREATE TABLE e2e_ha_rows (n int PRIMARY KEY, at timestamptz DEFAULT now());")
    w = Writer()
    w.start()
    try:
        wait_for("the Postgres writer's first rows", lambda: len(w.committed) >= 5, 60, 1)
        note(f"ha_vm_power_off: powering off {victim} ({node_vm(victim)}), the writer's node")
        t = power_off(victim)
        tn = not_ready_at(victim, t, timeout=120)
        p1 = writer_elsewhere(p0, victim, 330)
        d = time.time() - t
        time.sleep(5)
        rows = writer_log(p1["metadata"]["name"])
        log_consistent(rows)
        note(f"ha_vm_power_off: {victim} off → NotReady after {tn - t:.0f} s → the app Ready on {p1['spec']['nodeName']} "
             f"{d:.0f} s after the crash; {len(rows)} lines, one history")
        # Contract Amendment 4's budget (controller ruling, run 6): ≤ 5 min
        # from the crash (NotReady ≤ 40 s + 30 s + T_fence 150 s + reattach
        # and start; measured ~262 s in run 6).
        assert d <= 300, f"the stateful app took {d:.0f} s from the crash to run elsewhere (> 5 min, the contract's budget)"
    finally:
        w.stop.set()
        w.join(15)
        heal(victim)
        writer_stop()
    settle()
    want = {n for n, _ in w.committed}
    got = {int(x) for x in psql(pg_primary(), "SELECT n FROM e2e_ha_rows;").split()}
    assert not (want - got), f"committed rows lost: {sorted(want - got)[:20]}"
    psql(pg_primary(), "DROP TABLE e2e_ha_rows;")
    md5 = marker_read()
    assert md5 == state["marker_md5"], f"the marker changed: {md5} != {state['marker_md5']}"


def lh_node_disks(node: str) -> list[dict]:
    try:
        n = lh("get", "nodes.longhorn.io", node)
    except Exception:  # noqa: BLE001
        return []
    return list((n.get("status", {}).get("diskStatus") or {}).values())


def rebuild_room(storage_nodes: list, replica_nodes: list, victim: str) -> list:
    """The storage nodes a killed disk's copy can be rebuilt on: none of
    the volume's copies there (hard node anti-affinity), never the victim."""
    return sorted(n for n in storage_nodes if n != victim and n not in replica_nodes)


def lh_storage_nodes() -> list[str]:
    """Longhorn's nodes with a Ready, schedulable disk."""
    try:
        items = lh("get", "nodes.longhorn.io")["items"]
    except Exception:  # noqa: BLE001
        return []
    out = []
    for n in items:
        ds = (n.get("status", {}).get("diskStatus") or {}).values()
        if any(all(any(c.get("type") == t and c.get("status") == "True" for c in (d.get("conditions") or [])) for t in ("Ready", "Schedulable"))
               for d in ds):
            out.append(n["metadata"]["name"])
    return sorted(out)


def ha_vm_disk_kill() -> None:
    """A storage node's Longhorn disk killed (device-mapper error, the page
    cache dropped so reads hit it: e2e-ha-host disk kill) under a writing
    app with a replica on it (controller ruling, run 6: Longhorn notices a
    dead disk through its own reads and its replicas' errors; one that dies
    under the page cache alone goes unnoticed until a write fails, a
    documented limit). Two bounds: noticed — that replica failed, the disk
    not Ready, the volume degraded — within 2 min, the app still writing;
    rebuilt — a healthy volume with the replica replaced on another node —
    within 15 min (Longhorn waits its replica-replenishment interval, 600 s
    by default, before rebuilding elsewhere) when a storage node holds no
    copy; with one copy per storage server (R36-18: 3 replicas, hard node
    anti-affinity, VM run 47266538302) there is no such node: the volume
    serves on its other copies within 2 min and is whole again once the
    disk is back (the reboot, then settle's Longhorn check). The data one
    history, the marker unchanged."""
    app_node = fresh_victim(need_fence=False)
    p0 = writer_start(app_node)
    vol = lh_volume_of_claim(MARKER_NS, MARKER_PVC)
    # A settled volume first (VM run 8: power_off's replenishment was still
    # rebuilding a third replica when the disk died, so "rebuilt" held 10 s
    # later without any rebuild): healthy, exactly numberOfReplicas
    # replicas, all running and none failed. The kill must force a rebuild.
    def settled():
        v = lh("get", "volumes.longhorn.io", vol)
        want = int(v.get("spec", {}).get("numberOfReplicas") or 0)
        r = lh_replicas(vol)
        ok = (v.get("status", {}).get("robustness") == "healthy" and want >= 2 and len(r) == want
              and all(x.get("status", {}).get("currentState") == "running" and not x["spec"].get("failedAt") for x in r))
        return r if ok else None
    reps = wait_for("the volume settled (healthy, exactly its replica count, all running)", settled, 900, 10)
    before = {r["metadata"]["name"] for r in reps}
    nodes = [r["spec"]["nodeID"] for r in reps]
    # A replica off vm1, preferably not the app's node (the app's own node
    # is fine: its root disk and the engine stay up, only Longhorn's disk dies).
    victim = next((n for n in nodes if n not in (app_node, VM_NODE[OPERATOR_VM])), None) or \
        next((n for n in nodes if n != VM_NODE[OPERATOR_VM]), None)
    assert victim, f"every replica of the test volume is on vm1: {nodes}"
    h = node_vm(victim)
    dead = next(r["metadata"]["name"] for r in reps if r["spec"]["nodeID"] == victim)
    room = rebuild_room(lh_storage_nodes(), nodes, victim)
    note(f"ha_vm_disk_kill: the writer on {app_node}; replicas on {nodes}; killing {victim}'s disk (replica {dead[:28]}…); "
         + (f"room for a rebuild on {room}" if room else "no storage node without a copy: it must serve degraded, whole again once the disk is back"))
    t = time.time()
    rebooted = False
    host(h, "disk", "kill")
    last_cut[victim] = t
    try:
        def noticed():
            rs = {r["metadata"]["name"]: r for r in lh_replicas(vol)}
            r = rs.get(dead)
            failed = r is None or bool(r["spec"].get("failedAt")) or r.get("status", {}).get("currentState") != "running"
            disk_down = any(any(c.get("type") == "Ready" and c.get("status") != "True" for c in (d.get("conditions") or []))
                            for d in lh_node_disks(victim)) or not lh_node_disks(victim)
            return failed and disk_down
        wait_for(f"Longhorn notices {victim}'s dead disk (its replica failed, the disk not Ready)", noticed, 120, 5)
        d_notice = time.time() - t
        rows = writer_log(writer_pod()["metadata"]["name"])
        assert rows and rows[-1][1] >= int(time.time()) - 10, "the app stopped writing after the disk died"

        def rebuilt():
            rs = lh_replicas(vol)
            live = [r for r in rs if r["spec"]["nodeID"] != victim and r.get("status", {}).get("currentState") == "running" and not r["spec"].get("failedAt")]
            new = [r for r in live if r["metadata"]["name"] not in before]
            return len(live) >= 2 and bool(new) and lh("get", "volumes.longhorn.io", vol).get("status", {}).get("robustness") == "healthy"

        def serving_degraded():
            # R36-18: one copy per storage server, no room elsewhere: the
            # others serve it (every copy off the victim running), degraded.
            rs = lh_replicas(vol)
            live = [r for r in rs if r["spec"]["nodeID"] != victim and r.get("status", {}).get("currentState") == "running" and not r["spec"].get("failedAt")]
            v = lh("get", "volumes.longhorn.io", vol).get("status", {})
            # R36-20: still attached (writable) and the writer's own pod —
            # no pod lost its volume.
            wp = writer_pod()
            assert wp and wp["metadata"]["uid"] == p0["metadata"]["uid"] and ready(wp), "the writer's pod changed or isn't Ready: it lost its volume"
            assert v.get("state") == "attached", f"the volume is {v.get('state')} (want attached: writable)"
            return len(live) >= 2 and len(live) == len(nodes) - 1 and v.get("robustness") in ("degraded", "healthy")
        if room:
            wait_for("the dead disk's replica rebuilt on another node, the volume healthy", rebuilt, 900, 15)
        else:
            wait_for("the volume serving on its other copies (no storage node without one)", serving_degraded, 120, 5)
        d_rebuilt = time.time() - t
        rows = writer_log(writer_pod()["metadata"]["name"])
        log_consistent(rows)
        # Still writing now (VM run 8 asserted t + 60 s, which a rebuild
        # quicker than 60 s can't meet): a line from the last 15 s.
        assert rows[-1][1] >= int(time.time()) - 15, f"the app stopped writing after the disk died (its last line at {rows[-1][1]}, now {int(time.time())})"
        note(f"ha_vm_disk_kill: noticed {d_notice:.0f} s after the kill (the replica failed, the disk not Ready); "
             + (f"rebuilt on another node, the volume healthy {d_rebuilt:.0f} s after" if room else
                f"serving on its {len(nodes) - 1} other copies {d_rebuilt:.0f} s after (whole again once the disk is back: settle)")
             + f"; the app kept writing ({len(rows)} lines, one history)")
        if not room and victim != app_node:
            # R36-20: the disk restored (the victim's boot: fsck, then the
            # linear table again) while the writer keeps the volume attached
            # — Longhorn rebuilds only an attached volume, and a detached
            # one reads robustness unknown (VM run 47308026312: waited for
            # it after the writer stopped, never healthy) —, then its copy
            # rebuilt on that node and the volume healthy within the window,
            # the writer's pod untouched.
            rebooted = True
            vm(h, "sudo systemctl reboot", check=False, timeout=30, mux=False)
            time.sleep(30)
            retarget_api()

            def whole():
                rs = lh_replicas(vol)
                here = [r for r in rs if r["spec"]["nodeID"] == victim and r.get("status", {}).get("currentState") == "running" and not r["spec"].get("failedAt")]
                v = lh("get", "volumes.longhorn.io", vol).get("status", {})
                wp = writer_pod()
                assert wp and wp["metadata"]["uid"] == p0["metadata"]["uid"], "the writer's pod changed while the disk came back"
                return bool(here) and v.get("state") == "attached" and v.get("robustness") == "healthy"
            wait_for(f"the volume's copy rebuilt on {victim} once its disk is back, the volume healthy", whole, 900, 15)
            log_consistent(writer_log(writer_pod()["metadata"]["name"]))
            note(f"ha_vm_disk_kill: {victim}'s disk back: its copy rebuilt there, the volume healthy {time.time() - t:.0f} s after the kill, "
                 "the writer's pod kept throughout")
    finally:
        writer_stop()
        if not rebooted:
            # The disk comes back at the node's boot (e2e-ha-disk: fsck,
            # then the linear table again).
            vm(h, "sudo systemctl reboot", check=False, timeout=30, mux=False)
    if not rebooted:
        time.sleep(30)
        retarget_api()
    settle()
    md5 = marker_read()
    assert md5 == state["marker_md5"], f"the marker changed: {md5} != {state['marker_md5']}"


def ha_vm_disk_full() -> None:
    marker_setup()
    victim = victim_server(set())
    h = node_vm(victim)
    note(f"ha_vm_disk_full: filling {victim}'s Longhorn disk ({h})")
    host(h, "fill")
    try:
        def reported():
            ds = lh_node_disks(victim)
            for d in ds:
                if any(c.get("type") == "Schedulable" and c.get("status") != "True" for c in (d.get("conditions") or [])):
                    return True
                if d.get("storageAvailable", 1 << 60) < 2 * (1 << 30):
                    return True
            return False
        wait_for(f"Longhorn reports {victim}'s disk full", reported, 240, 5)
        longhorn_healthy(600)
        md5 = marker_read()
        note(f"ha_vm_disk_full: Longhorn reported {victim}'s disk full; volumes stay healthy; marker {('equal' if md5 == state['marker_md5'] else 'CHANGED')}")
        assert md5 == state["marker_md5"], "the marker changed"
    finally:
        host(h, "unfill", check=False)
    settle()


def ha_vm_lose_small() -> None:
    """The third server lost (D9's small third voter; a cloud server in
    this bundle): quorum holds (2/3), a write through the Hub succeeds, and
    sign-in keeps working: 60 sign-ins across the outage, at most 3 failed,
    each failure's page and time recorded."""
    small = next((v["node"] for v in INV["vms"] if v.get("vm") == "vm3"), SERVERS[-1])
    s: Session = state["session"]
    # The write goes through the Hub, a singleton that is down while its
    # node is (it moves only after fencing, ≤ 5 min: ha_vm_power_off). D9's
    # vm3 was small and never held it; the EC2 vm3 is a cloud server that
    # can (final run 48170941508: the port-forward to svc/hub dialled the
    # lost vm3's kubelet). The Hub off vm3 first: this drill is quorum and
    # sign-in.
    h0 = (singleton("hub") or {}).get("spec", {}).get("nodeName")
    away(small, ["hub"])
    h1 = (singleton("hub") or {}).get("spec", {}).get("nodeName")
    note(f"ha_vm_lose_small: the Hub {'moved ' + str(h0) + ' → ' + str(h1) + ' first' if h0 != h1 else 'already off ' + small + ' (on ' + str(h1) + ')'}")
    note(f"ha_vm_lose_small: powering off {small} ({node_vm(small)}) under 60 sign-ins")
    t = power_off(small)
    try:
        failed = signin_loop(s, 60, [])
        # Sign-in never goes through the Hub: judged on its own, before the
        # Hub write below.
        assert failed <= 3, f"{failed} of 60 sign-ins failed with the third server down (> 3)"
        not_ready_at(small, t, timeout=120)
        wait_for("the API still serves (quorum 2/3)", lambda: bool(K("get", "--raw", "/readyz", ok=False, timeout=10)), 60, 2)
        g = "e2e-ha-small-" + str(int(time.time()) % 100000)
        code, _ = hub("POST", "/api/directory/groups", {"name": g})
        assert code in (200, 201), f"a write failed with the third server down: {code}"
        hub("DELETE", f"/api/directory/groups/{g}", {"confirm": g})
        note(f"ha_vm_lose_small: {small} down → the API, a write and sign-in work (quorum 2/3; {failed} of 60 sign-ins failed)")
    finally:
        heal(small)
    settle()
    wait_for(f"{small} Ready again", lambda: node_ready(small), 300, 5)


def ha_vm_maintenance_nodeadm_node() -> None:
    """HA follow-ups 4, item 1 (VM run 47544097788: `ha maintenance vm2 on`
    drained nodeadm off vm2 mid-request: unexpected EOF). nodeadm placed on
    a main server (never vm1), maintenance on there: one answer with the
    window, the node cordoned and drained (only DaemonSet pods left), nodeadm
    Ready on another server, the window in the HA view; on again: the same
    window (idempotent, since unchanged); off: uncordoned, the window gone.
    No reboot (ha_vm_maintenance_reboot reboots)."""
    victim = fresh_victim(need_fence=False)
    place(victim, ["nodeadm"])
    out = pc("ha", "maintenance", victim, "on", "--confirm", timeout=1500)
    assert f"{victim}: maintenance on until" in out, f"maintenance on nodeadm's node: {out[-400:]}"
    # The CLI says nodeadm moved when the answer it got was the first one
    # (nodeadm_moves); when the Hub's own pod was drained there too, the
    # answer it gets is the new nodeadm's after a retry (VM run
    # 47622651080). Either way the state is checked below.
    note(f"ha_vm_maintenance_nodeadm_node: nodeadm's move {'confirmed by the CLI' if 'it moved to another server' in out else 'answered after a retry'}")
    try:
        assert Kj("get", "node", victim)["spec"].get("unschedulable"), f"{victim} isn't cordoned in maintenance"
        # The CLI confirmed it already; the pods of the drain may still be
        # going (their grace period).
        na = wait_for(f"nodeadm Ready off {victim}", lambda: (lambda p: p if p and p["spec"].get("nodeName") != victim else None)(singleton("nodeadm")), 120, 5)

        def left():
            return [f"{p['metadata']['namespace']}/{p['metadata']['name']}" for p in
                    Kj("get", "pods", "-A", "--field-selector", f"spec.nodeName={victim}")["items"]
                    if p["status"].get("phase") in ("Pending", "Running")
                    and not any(o.get("kind") == "DaemonSet" for o in p["metadata"].get("ownerReferences", []))
                    and not p["metadata"].get("annotations", {}).get("kubernetes.io/config.mirror")]
        try:
            wait_for(f"{victim} drained (DaemonSet pods only)", lambda: not left(), 120, 5)
        except AssertionError:
            raise AssertionError(f"{victim} not drained: {left()}") from None

        def window():
            view = json.loads(pc("ha", "status", "--json", timeout=180)).get("hub") or {}
            return next((x for x in view.get("nodes", []) if x.get("name") == victim), {}).get("maintenance") or {}
        w1 = window()
        assert w1.get("until"), f"the HA view doesn't show {victim}'s window"
        again = pc("ha", "maintenance", victim, "on", "--confirm", timeout=900)
        assert f"{victim}: maintenance on until" in again and "moved to another server" not in again, f"on again: {again[-400:]}"
        w2 = window()
        assert w2.get("since") == w1.get("since"), f"on again changed the window: {w1} → {w2}"
        note(f"ha_vm_maintenance_nodeadm_node: {victim} in maintenance with nodeadm on it: one answer, nodeadm now on "
             f"{na['spec'].get('nodeName')}, drained, on again idempotent (since {w1.get('since')})")
    finally:
        off = pc("ha", "maintenance", victim, "off", timeout=300, check=False)
    assert f"{victim}: maintenance off" in off, f"maintenance off: {off[-300:]}"
    assert not Kj("get", "node", victim)["spec"].get("unschedulable"), f"{victim} still cordoned after maintenance off"
    settle()


def watchdog_after_boot(h: str, node: str) -> None:
    """HA follow-ups 7 (Ubuntu's kernels deny-list softdog for
    modules-load): after a reboot the node has its watchdog again — by the
    product's portcullis-watchdog.service when it is softdog (the harness
    keeps no boot unit of its own) — and its SNR agent runs Ready on it."""
    out = vm(h, "test -c /dev/watchdog && echo dev; cat /sys/class/watchdog/watchdog0/identity 2>/dev/null; "
                "systemctl is-enabled portcullis-watchdog.service 2>/dev/null; true", timeout=20, check=False).split("\n")
    assert out and out[0].strip() == "dev", f"{h}: no /dev/watchdog after its reboot: {out}"
    if any("Software Watchdog" in ln for ln in out):
        assert any(ln.strip() == "enabled" for ln in out), f"{h}: softdog without portcullis-watchdog.service enabled: {out}"

    def snr_ready():
        return any(p["spec"].get("nodeName") == node and ready(p) for p in pods("portcullis-fencing", "app.kubernetes.io/component=agent"))
    wait_for(f"{node}'s SNR agent Ready after its reboot", snr_ready, 300, 10)
    note(f"  {h}: /dev/watchdog after its reboot ({'softdog by portcullis-watchdog.service' if any('Software' in ln for ln in out) else 'hardware'}); its SNR agent Ready")


def ha_vm_maintenance_reboot() -> None:
    """HA follow-ups 2, item 1: a planned reboot in maintenance mode. A
    main server (never vm1) put in maintenance (`ha maintenance <n> on
    --confirm`: 3 servers leave 2) is cordoned and drained, the HA view
    shows its window; it reboots under 60 sign-ins (at most 3 fail): no
    SelfNodeRemediation for it at any time and exactly one new boot (no
    fence), back Ready; `off` uncordons it and the window is gone."""
    victim = fresh_victim(need_fence=False)
    h = node_vm(victim)
    s: Session = state["session"]
    out = pc("ha", "maintenance", victim, "on", "--confirm", timeout=1200)
    assert f"{victim}: maintenance on until" in out, f"maintenance on: {out[-400:]}"
    note(f"ha_vm_maintenance_reboot: {victim} ({h}) in maintenance: {out.strip().splitlines()[0][:200]}")
    try:
        n = Kj("get", "node", victim)
        assert n["spec"].get("unschedulable"), f"{victim} isn't cordoned in maintenance"
        view = json.loads(pc("ha", "status", "--json", timeout=180)).get("hub") or {}
        mine = next((x for x in view.get("nodes", []) if x.get("name") == victim), {})
        assert (mine.get("maintenance") or {}).get("until"), f"the HA view doesn't show {victim}'s window: {mine}"
        snr_seen: list[str] = []

        def no_snr() -> None:
            try:
                items = Kj("-n", "portcullis-fencing", "get", "selfnoderemediations").get("items", [])
            except Exception:  # noqa: BLE001  (the API moving: next look)
                return
            if any(x["metadata"]["name"] == victim for x in items):
                snr_seen.append(time.strftime("%H:%M:%S"))
        b0 = boot_id(h)
        assert b0, f"{h}'s boot id unreadable before its reboot: {ssh_probe(h)}"

        def reboot() -> None:
            vm(h, "sudo systemctl reboot", check=False, timeout=30, mux=False)
        acts = [(5, reboot)] + [(i, no_snr) for i in range(6, 60, 3)]
        failed = signin_loop(s, 60, acts)
        b1 = wait_for(f"{h} booted again", lambda: (lambda b: b if b and b != b0 else None)(boot_id(h)), 300, 5)

        def back() -> bool:
            no_snr()
            return node_ready(victim) and vm(h, "systemctl is-active k3s 2>/dev/null", check=False, timeout=15).strip() == "active"
        wait_for(f"{victim} back Ready after its reboot", back, 600, 10)
        # A fence would reset it once more as it boots: watch a while longer.
        t_end = time.time() + 120
        while time.time() < t_end:
            no_snr()
            time.sleep(10)
        assert not snr_seen, f"{victim} got a SelfNodeRemediation while in maintenance (at {snr_seen})"
        watchdog_after_boot(h, victim)
        assert boot_id(h) == b1, f"{h} booted a second time after its reboot (fenced while in maintenance)"
        assert failed <= 3, f"{failed} of 60 sign-ins failed during the maintenance reboot (> 3)"
    finally:
        off = pc("ha", "maintenance", victim, "off", timeout=300, check=False)
    assert f"{victim}: maintenance off" in off, f"maintenance off: {off[-300:]}"
    n = Kj("get", "node", victim)
    assert not n["spec"].get("unschedulable"), f"{victim} still cordoned after maintenance off"
    view = json.loads(pc("ha", "status", "--json", timeout=180)).get("hub") or {}
    mine = next((x for x in view.get("nodes", []) if x.get("name") == victim), {})
    assert not mine.get("maintenance"), f"{victim}'s window still shown after off: {mine}"
    note(f"ha_vm_maintenance_reboot: {victim} rebooted in maintenance: one boot, no remediation, {failed} of 60 sign-ins failed; off → uncordoned")
    settle()


def ha_vm_sentinel_stale() -> None:
    """HA follow-ups 3, item A (VM run 47514399323): a Sentinel left naming
    the replica at the others' config epoch (what a hello whose new master
    didn't resolve leaves; it never converges by itself) is out of the
    clients' Service at once, restarted once stale for 10 s, and names the
    master again within 90 s; 30 sign-ins meanwhile, at most 3 failed."""
    s: Session = state["session"]
    e2e_ha.sentinel_stale(signins=lambda: signin_loop(s, 30, []))


def sessions_target(role: str, master: str, nodes: dict, avoid: str) -> tuple[str, str, bool]:
    """The Valkey pod in `role` ("master" / "replica") given the master the
    Sentinels name and each pod's node: (pod, node, swap first) — swap when
    it's on `avoid` (the operator's node, never rebooted): a Sentinel
    failover puts the other pod in that role."""
    replica = next(p for p in nodes if p != master)
    pod = master if role == "master" else replica
    return pod, nodes[pod], nodes[pod] == avoid


def sessions_nodes() -> dict:
    return {p["metadata"]["name"]: p["spec"].get("nodeName", "") for p in pods(NS, "portcullis.io/component=sessions")}


def sessions_failover() -> str:
    """A Sentinel failover (asked on sentinel-0, as the guard does) and the
    store one view again; returns the new master."""
    named, _ = e2e_ha.sessions_view()
    m0 = named[e2e_ha.SENTINEL_PODS[0]]
    out = K("-n", NS, "exec", e2e_ha.SENTINEL_PODS[0], "-c", "sessions-sentinel", "--", "valkey-cli", "--no-auth-warning", "-t", "5",
            "--user", "sessions-admin", "-h", "127.0.0.1", "-p", "26379", "SENTINEL", "failover", "portcullis-sessions", timeout=20)
    assert out.strip() == "OK", f"SENTINEL failover answered {out.strip()[:120]!r}"

    def moved():
        n, r = e2e_ha.sessions_view()
        return not e2e_ha.sessions_split(n, r) and n[e2e_ha.SENTINEL_PODS[0]] != m0 and n[e2e_ha.SENTINEL_PODS[0]]
    return wait_for("the session store failed over and settled", moved, 120, 2)


def back_after_reboot(h: str, b0: str) -> str:
    """A reboot's end (as restart_cycle): a new boot within 5 min, then no
    SelfNodeRemediation open for its node (a non-maintenance reboot may be
    fenced once more as it boots: by design), k3s active and the Node
    Ready within 10 min. Returns the first new boot id."""
    b1 = wait_for(f"{h} booted again (a new boot id)", lambda: (lambda b: b if b and b != b0 else None)(boot_id(h)), 300, 5)
    node = VM_NODE[h]

    def back():
        try:
            snr = Kj("-n", "portcullis-fencing", "get", "selfnoderemediations")
        except Exception:  # noqa: BLE001  (the API moving: ask again)
            return False
        if any(x["metadata"]["name"] == node for x in snr.get("items", [])):
            return False
        return node_ready(node) and vm(h, "systemctl is-active k3s 2>/dev/null", check=False, timeout=15).strip() == "active"
    wait_for(f"{h} back after its reboot (no remediation open, k3s active, Ready)", back, 600, 10)
    return b1


def sessions_reboot(role: str, tag: str) -> None:
    """The node of the session store's master (or replica) rebooted, not in
    maintenance, under 60 sign-ins paced one per 3 s (the shutdown, the
    failover, the boot): at most 3 fail; then, back, the store is one view
    again (every Sentinel names the master, which says so; the other pod
    replicates) within 3 min and a sign-in works."""
    s: Session = state["session"]
    named, roles = e2e_ha.sessions_view()
    why = e2e_ha.sessions_split(named, roles)
    assert not why, f"the session store before the drill: {why}"
    pod, node, swap = sessions_target(role, named[e2e_ha.SENTINEL_PODS[0]], sessions_nodes(), VM_NODE[OPERATOR_VM])
    if swap:
        note(f"{tag}: the {role} {pod} is on {node} (the operator's): a Sentinel failover first")
        pod, node, swap = sessions_target(role, sessions_failover(), sessions_nodes(), VM_NODE[OPERATOR_VM])
        assert not swap, f"the {role} {pod} still on the operator's node {node}"
    h = node_vm(node)
    b0 = boot_id(h)
    assert b0, f"{h}'s boot id unreadable before its reboot: {ssh_probe(h)}"
    note(f"{tag}: rebooting {node} ({h}), the {role} {pod}'s node, under 60 sign-ins (one per 3 s)")

    def reboot() -> None:
        last_cut[node] = time.time()
        vm(h, "sudo systemctl reboot", check=False, timeout=30, mux=False)
    failed = signin_loop(s, 60, [(3, reboot)], pace=3)
    b1 = back_after_reboot(h, b0)
    t = time.time()
    wait_for("the session store one view again", lambda: not e2e_ha.sessions_split(*e2e_ha.sessions_view()), 180, 5)
    named, _ = e2e_ha.sessions_view()
    ok = s.signin()
    note(f"{tag}: {h} back ({'one boot' if boot_id(h) == b1 else 'a second boot: fenced as it booted'}); the store one view "
         f"{time.time() - t:.0f} s after (master {named[e2e_ha.SENTINEL_PODS[0]]}); {failed} of 60 sign-ins failed; a sign-in after: {ok}")
    assert failed <= 3, f"{failed} of 60 sign-ins failed with the {role}'s node rebooted (> 3)"
    assert ok, "a sign-in failed once the session store was one view again"


def ha_vm_sessions_master_reboot() -> None:
    """HA follow-ups 3, item A: the session store master's node rebooted."""
    sessions_reboot("master", "ha_vm_sessions_master_reboot")


def ha_vm_sessions_replica_reboot() -> None:
    """HA follow-ups 3, item A: the session store replica's node rebooted."""
    sessions_reboot("replica", "ha_vm_sessions_replica_reboot")


def rollout_restart(name: str, ns: str = NS) -> None:
    K("-n", ns, "rollout", "restart", f"{workload_kind(name, ns)}/{name}")


def ha_vm_rolling_upgrade() -> None:
    """A rolling restart of Keycloak, group-gate and forward-auth (each by
    its real kind: in HA group-gate is a StatefulSet) under 300 sign-ins:
    at most 5 fail."""
    s: Session = state["session"]
    names = ("keycloak", "group-gate", "forward-auth")
    kinds = {n: workload_kind(n) for n in names}
    note(f"ha_vm_rolling_upgrade: a rolling restart of {', '.join(f'{k}/{n}' for n, k in kinds.items())} under 300 sign-ins")
    failed = signin_loop(s, 300, [(20, lambda: rollout_restart("keycloak")), (120, lambda: rollout_restart("group-gate")),
                                  (200, lambda: rollout_restart("forward-auth"))])
    for n, k in kinds.items():
        K("-n", NS, "rollout", "status", f"{k}/{n}", "--timeout=300s", timeout=320, ok=False)
    assert failed <= 5, f"{failed} of 300 sign-ins failed during the rolling upgrade (> 5)"


def ha_vm_db_upgrade() -> None:
    """Core's PostgreSQL 18 → 19 on CloudNativePG (database upgrades, plan 4
    part B; the install starts on 18: e2e-ha-vm-setup.sh install) through
    ./portcullis db upgrade under the sign-in loop: fresh sign-ins fail only
    inside the upgrade's window (Keycloak and LLDAP are down by design) and
    every one passes again after it, and so does the signed-in session's
    portal (its misses, if any, inside the window too); nothing lost (Keycloak's users, LLDAP's
    people, the canary rows); 3/3 on 19; the archive moves to its -pg19
    serverName and gets a base backup there."""
    s: Session = state["session"]
    c = e2e_ha.pg_cluster()
    assert e2e_ha.pg_data_major() == 18, f"the Cluster starts on PostgreSQL {e2e_ha.pg_data_major()}, not 18"
    srv0 = [p["parameters"].get("serverName", "") for p in c["spec"].get("plugins", []) if p["name"] == "barman-cloud.cloudnative-pg.io"]
    e2e_ha.psql_db("postgres", "DROP TABLE IF EXISTS e2e_dbup; CREATE TABLE e2e_dbup (n int PRIMARY KEY, v text NOT NULL);"
                               "INSERT INTO e2e_dbup SELECT g, md5(g::text) FROM generate_series(1, 20000) g;")
    before = e2e_ha.pg_data_digest()
    note(f"ha_vm_db_upgrade: on 18 ({c['spec']['imageName'].split('@')[0]}), archive {srv0}; {len(before['keycloak_users'])} Keycloak users, lldap {before['lldap']}")
    # This checkout's kube-images.json (PostgreSQL 19) onto vm1's install.
    with open("charts/portcullis/kube-images.json") as f:
        vm("vm1", "cat > ~/portcullis/charts/portcullis/kube-images.json", inp=f.read())
    res: dict = {}

    def run():
        t = time.time()
        try:
            # stderr too (its warnings and errors: the reason of a failure).
            res["out"] = pc("db", "upgrade", "--yes", "2>&1", timeout=5400, check=False)
        except Exception as e:  # noqa: BLE001 — the assertion below names it
            res["out"] = f"{type(e).__name__}: {e}"
        res["took"] = time.time() - t
    th = threading.Thread(target=run, daemon=True)
    t0 = time.time()
    th.start()
    fresh, kept = [], []
    while th.is_alive() or time.time() - (t0 + res.get("took", 1e9)) < 180:
        fresh.append((time.time() - t0, s.signin()))
        kept.append((time.time() - t0, s.portal_ok()))
        time.sleep(2)
    th.join(60)
    out = res.get("out", "")
    art = os.environ.get("E2E_ARTIFACTS", "e2e-artifacts")
    os.makedirs(art, exist_ok=True)
    with open(os.path.join(art, "db-upgrade-vm.log"), "w") as f:
        f.write(out)
    took = res.get("took", -1)
    failed = [t for t, ok in fresh if not ok]
    note(f"ha_vm_db_upgrade: the upgrade took {took:.0f} s; fresh sign-ins {len(failed)} of {len(fresh)} failed "
         f"({(failed[0] if failed else 0):.0f}–{(failed[-1] if failed else 0):.0f} s); the signed-in session missed "
         f"{len([1 for _, ok in kept if not ok])} of {len(kept)}")
    assert "Core's PostgreSQL is 19" in out, f"db upgrade didn't end ok: {out[-1500:]}"
    assert not failed or failed[-1] <= took + 120, f"a fresh sign-in failed {failed[-1] - took:.0f} s after the upgrade ended (> 120)"
    assert all(ok for _, ok in fresh[-10:]), "the last sign-ins after the upgrade didn't all pass"
    missed = [t for t, ok in kept if not ok]
    assert not missed or missed[-1] <= took + 120, f"the signed-in session missed the portal {missed[-1] - took:.0f} s after the upgrade ended (> 120)"
    assert all(ok for _, ok in kept[-10:]), "the signed-in session doesn't open the portal after the upgrade"
    wait_for("CNPG 3/3 on 19", lambda: not e2e_ha.cnpg_unsettled(e2e_ha.pg_cluster()) and e2e_ha.pg_data_major() == 19, 1200, 10)
    why = e2e_ha.pg_data_kept(before, e2e_ha.pg_data_digest())
    assert not why, f"the data changed: {why}"
    for p in pods(e2e_ha.PG_NS, "cnpg.io/podRole=instance"):
        v = K("-n", e2e_ha.PG_NS, "exec", p["metadata"]["name"], "-c", "postgres", "--", "psql", "-XtAq", "-c", "SHOW server_version_num;").strip()
        assert v.startswith("19"), f"{p['metadata']['name']} runs {v}"
    c = e2e_ha.pg_cluster()
    srv = [p["parameters"].get("serverName", "") for p in c["spec"].get("plugins", []) if p["name"] == "barman-cloud.cloudnative-pg.io"]
    if srv0:
        assert srv == [srv0[0] + "-pg19"], f"the archive's serverName after the upgrade: {srv} (want {srv0[0]}-pg19)"

        # The new archive's first base backup: the one `up` starts after
        # the upgrade (kube_backup_after_release, portcullis-pg-base-*), made
        # since the upgrade began; a plugin Backup's status.serverName may be
        # empty (the CLI's own check accepts that too).
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0))

        def base_backup():
            bs = Kj("-n", e2e_ha.PG_NS, "get", "backups.postgresql.cnpg.io")["items"]
            return any(b["metadata"]["name"].startswith("portcullis-pg-base-") and b["metadata"].get("creationTimestamp", "") >= since
                       and b.get("status", {}).get("phase") == "completed" and b["status"].get("serverName", "") in ("", srv[0]) for b in bs)
        wait_for(f"a completed base backup of {srv[0]}", base_backup, 900, 15)
        cond = {c["type"]: c["status"] for c in e2e_ha.pg_cluster()["status"].get("conditions", [])}
        assert cond.get("ContinuousArchiving") == "True" and cond.get("LastBackupSucceeded") == "True", f"the archive after the upgrade: {cond}"
    rc_out = pc("db", "upgrade", "--yes", timeout=600, check=False)
    assert "nothing to upgrade" in rc_out, f"a second run: {rc_out[-400:]}"
    e2e_ha.psql_db("postgres", "DROP TABLE e2e_dbup;")


def site_of(node: str) -> str:
    return Kj("get", "node", node)["metadata"]["labels"].get("portcullis.io/site", "main")


def ingress_by_site() -> dict[str, list[tuple[str, str]]]:
    out: dict[str, list[tuple[str, str]]] = {}
    for node, site, addr in ingress_public():
        out.setdefault(site, []).append((node, addr))
    return out


def ha_vm_site_uplink_down() -> None:
    by = ingress_by_site()
    assert "edge" in by and by["edge"], f"no edge ingress address: {by}"
    names = [DOMAIN, f"*.{DOMAIN}"]
    want = sorted(a for lst in by.values() for _, a in lst)
    wait_for("every ingress address published", lambda: all(published().get(n) == want for n in names), 420, 5)
    edge_node, edge_addr = by["edge"][0]
    edge_h = node_vm(edge_node)
    main_addrs = sorted(a for _, a in by.get("main", []))
    # Step 1: vm4's public 443 dropped (its mesh stays up).
    note(f"ha_vm_site_uplink_down: dropping {edge_node}'s ({edge_h}) public 443; its mesh stays")
    host(edge_h, "net", "set", "drop443")
    try:
        rest = sorted(a for a in want if a != edge_addr)
        wait_for(f"{edge_node}'s address removed", lambda: all(published().get(n) == rest for n in names), 180, 2)
        note(f"ha_vm_site_uplink_down: {edge_addr} removed, {rest} kept; main keeps serving")
        # main keeps serving sign-in on its own address.
        assert e2e_ha.served_fp(main_addrs[0], f"auth.{DOMAIN}"), "main stopped serving"
        # Step 2: main's ingress 443 dropped too; vm4 serves sign-in through
        # Traefik → main over pcmesh (its 443 is back up).
        host(edge_h, "net", "clear")
        wait_for("vm4's address back", lambda: all(edge_addr in (published().get(n) or []) for n in names), 180, 2)
        for node, _ in by.get("main", []):
            host(node_vm(node), "net", "set", "drop443")
        wait_for("only edge's address left", lambda: all(published().get(n) == [edge_addr] for n in names), 240, 2)
        s = Session(state["pw"], edge_addr)
        try:
            assert s.portal_ok(), "sign-in through the edge node (Traefik → main over pcmesh) failed"
        finally:
            s.close()
        note(f"ha_vm_site_uplink_down: main's ingress 443 down → only {edge_addr} published; the edge node serves sign-in through main over pcmesh")
    finally:
        host(edge_h, "net", "clear", check=False)
        for node, _ in by.get("main", []):
            host(node_vm(node), "net", "clear", check=False)
    settle()


def ha_vm_site_down() -> None:
    by = ingress_by_site()
    names = [DOMAIN, f"*.{DOMAIN}"]
    want = sorted(a for lst in by.values() for _, a in lst)
    wait_for("every ingress address published", lambda: all(published().get(n) == want for n in names), 420, 5)
    edge_node, edge_addr = by["edge"][0]
    note(f"ha_vm_site_down: powering off {edge_node} ({node_vm(edge_node)})")
    t = power_off(edge_node)
    try:
        not_ready_at(edge_node, t, timeout=120)
        assert bool(K("get", "--raw", "/readyz", ok=False, timeout=10)), "quorum lost with only edge down"
        rest = sorted(a for a in want if a != edge_addr)
        wait_for(f"{edge_node}'s address removed, never the last", lambda: all(published().get(n) == rest for n in names), 240, 2)
        # The last main addresses are never removed (fail static) over 60 s.
        t2 = time.time()
        while time.time() - t2 < 60:
            assert all(set(rest) <= set(published().get(n) or []) for n in names), f"a main address went: {published()}"
            time.sleep(5)
        note(f"ha_vm_site_down: {edge_addr} removed, {rest} kept (quorum held, never the last)")
    finally:
        heal(edge_node)
    settle()


def mesh_ping(src_vm: str, dst_mesh: str) -> bool:
    return vm(src_vm, f"ping -c 2 -W 2 {dst_mesh} >/dev/null 2>&1 && echo ok", check=False, timeout=20).strip() == "ok"


def wg_route(src_vm: str, mesh_ip: str) -> str:
    """The pcmesh peer on src_vm whose allowed IPs carry mesh_ip: that
    peer's own mesh address (direct when it is mesh_ip itself)."""
    for ln in vm(src_vm, "sudo wg show pcmesh allowed-ips", timeout=20).splitlines():
        parts = ln.split()
        nets = parts[1:]
        if f"{mesh_ip}/32" in nets:
            own = next((n.split("/")[0] for n in nets if n.endswith("/32") and n.split("/")[0] in MESH.values() and n != f"{mesh_ip}/32"), mesh_ip)
            return own if len(nets) > 1 else mesh_ip
    return ""


def ha_vm_nat_relay() -> None:
    """(controller ruling, run 3 triage: the product as designed.) vm2
    behind a real NAT (NEW inbound UDP 51830 from outside its LAN dropped,
    replies kept: vm-host.sh natmesh), then vm4 too: vm2 ↔ vm4 keeps working
    in both directions at every check over 3 min each (the mesh plan has
    vm2 dial vm4 directly; behind two NATs the fixed ports punch through),
    the path vm4 uses to reach vm2 is recorded, and sign-in is unaffected.
    Reviewed deviation: the relay through vm1 (the plan's NAT↔NAT pair) is
    the meshplan unit vectors': on this layout the Hub keeps proving vm4's
    endpoint by vm4's own handshakes, so it never plans that relay."""
    s: Session = state["session"]
    assert mesh_ping("vm2", MESH["vm4"]) and mesh_ping("vm4", MESH["vm2"]), "vm2 ↔ vm4 don't ping before the cut"
    paths = {"before": wg_route("vm4", MESH["vm2"])}
    try:
        for step, nodes in (("vm2 behind a NAT", ["vm2"]), ("vm2 and vm4 behind a NAT", ["vm2", "vm4"])):
            for h in nodes:
                host(h, "net", "set", f"natmesh:{LAN_CIDR}")
            t = time.time()
            fails = 0
            while time.time() - t < 180:
                if not (mesh_ping("vm2", MESH["vm4"]) and mesh_ping("vm4", MESH["vm2"])):
                    fails += 1
                time.sleep(15)
            paths[step] = wg_route("vm4", MESH["vm2"])
            assert fails == 0, f"{step}: vm2 ↔ vm4 failed {fails} checks over 3 min"
            assert s.signin(), f"{step}: sign-in failed"
            note(f"ha_vm_nat_relay: {step}: vm2 ↔ vm4 kept working for 3 min (vm4 reaches vm2 via "
                 f"{'direct' if paths[step] == MESH['vm2'] else paths[step] or '?'}); sign-in unaffected")
    finally:
        for h in ("vm2", "vm4"):
            host(h, "net", "clear", check=False)
    # The teardown is complete (Task 36: ha_vm_interrupted_removal's rejoin
    # of vm4 followed): no fault recorded and no rule of the NAT left.
    for h in ("vm2", "vm4"):
        hs = host_state(h)
        assert hs.get("net") == "" and hs.get("live_rules") == 0, f"ha_vm_nat_relay: {h}'s NAT not cleared: {hs}"
    note(f"ha_vm_nat_relay: paths {paths}")
    settle()


# ── HA follow-ups 7: relay B, SNR without workers, unclean / clean loss ──

RELAY_TAG = "e2e-relay-b"


def mesh_pub(h: str) -> str:
    return vm(h, "sudo wg show pcmesh public-key", timeout=20).strip()


def wg_endpoint_ip(src_vm: str, peer_pub: str) -> str:
    """The address src_vm's pcmesh uses for the peer with key peer_pub ("" none)."""
    for ln in vm(src_vm, "sudo wg show pcmesh endpoints", timeout=20).splitlines():
        parts = ln.split()
        if len(parts) == 2 and parts[0] == peer_pub and parts[1] != "(none)":
            return parts[1].rsplit(":", 1)[0]
    return ""


def silence_pair(a: str, b: str, on: bool) -> list[str]:
    """Drop every pcmesh packet between VMs a and b (UDP 51830, both ways,
    on both ends, by the addresses each end's device uses for the other and
    their inventory addresses), tagged so the drill alone removes them. The
    rest of the mesh is untouched."""
    done = []
    for here, there in ((a, b), (b, a)):
        if on:
            ips = {wg_endpoint_ip(here, mesh_pub(there))} | {VMS[there].get(k, "") for k in ("public", "private")}
            for ip in sorted(i for i in ips if re.fullmatch(r"[0-9.]+", i or "")):
                for rule in (f"INPUT -p udp -s {ip} --sport 51830", f"OUTPUT -p udp -d {ip} --dport 51830"):
                    vm(here, f"sudo iptables -I {rule} -m comment --comment {RELAY_TAG} -j DROP", timeout=20)
                done.append(f"{here}×{ip}")
        else:
            out = vm(here, f"sudo iptables -S | grep -- '--comment {RELAY_TAG}' || true", timeout=20, check=False)
            for ln in out.splitlines():
                if ln.startswith("-A "):
                    vm(here, "sudo iptables -D " + ln[3:], timeout=20, check=False)
            left = vm(here, f"sudo iptables -S | grep -c -- '--comment {RELAY_TAG}' || true", timeout=20, check=False).strip()
            assert left in ("", "0"), f"{here}: relay-drill rules left: {left}"
    return done


def ha_vm_relay_silent_pair() -> None:
    """HA follow-ups 7, item 1 (relay B): vm2 ↔ vm4's direct path silenced
    (every UDP 51830 packet between them dropped on both ends; both still
    reach the rest of the mesh). Within 12 min the Hub plans the pair, both
    ways, through one common reachable main server; vm2 ↔ vm4 pings work
    through it; sign-in and the portal work throughout. Then the path is
    let through again: at the retry (30 min after the relay) the pair goes
    direct again, both ways. It runs before ha_vm_nat_relay: that drill's
    NAT leaves vm2 and vm4 held unreachable for 30 min, so their pair goes
    through the gateway (final run 48065317914)."""
    s: Session = state["session"]
    a, b = "vm2", "vm4"
    # An earlier fault may leave either held unreachable (re-offered every
    # 30 min): the pair direct first.
    wait_for(f"{a} ↔ {b} direct before the drill", lambda: wg_route(b, MESH[a]) == MESH[a] and wg_route(a, MESH[b]) == MESH[b], 35 * 60, 30)
    fails: list[str] = []

    def probe(tag: str) -> None:
        if not (s.signin() and s.portal_ok()):
            fails.append(f"{tag} {time.strftime('%H:%M:%S')}")
    t0 = time.time()
    try:
        cut_rules = silence_pair(a, b, True)
        note(f"ha_vm_relay_silent_pair: {a} ↔ {b} silenced ({', '.join(cut_rules)})")
        relays = {MESH[v] for v in ("vm1", "vm3")}

        def relayed() -> str | None:
            probe("silent")
            r1, r2 = wg_route(b, MESH[a]), wg_route(a, MESH[b])
            return r1 if r1 == r2 and r1 in relays else None
        via = wait_for(f"{a} ↔ {b} relayed through a main server", relayed, 12 * 60, 30)
        t_relay = time.time()
        assert mesh_ping(a, MESH[b]) and mesh_ping(b, MESH[a]), f"{a} ↔ {b} don't ping through {via}"
        note(f"ha_vm_relay_silent_pair: relayed through {via} {t_relay - t0:.0f} s after the cut; pings both ways")
        for _ in range(4):
            probe("relayed")
            time.sleep(15)
    finally:
        silence_pair(a, b, False)
    t_open = time.time()
    note("ha_vm_relay_silent_pair: the direct path let through again; the retry is due 30 min after the relay")

    def direct() -> bool:
        probe("retry")
        return wg_route(b, MESH[a]) == MESH[a] and wg_route(a, MESH[b]) == MESH[b]
    wait_for(f"{a} ↔ {b} direct again at the retry", direct, 30 * 60 - (t_open - t_relay) + 6 * 60, 60)
    t_direct = time.time()
    assert mesh_ping(a, MESH[b]) and mesh_ping(b, MESH[a]), f"{a} ↔ {b} don't ping directly again"
    note(f"ha_vm_relay_silent_pair: direct again {t_direct - t_relay:.0f} s after the relay; sign-in/portal failures: {fails}")
    assert not fails, f"sign-in or the portal failed during the drill: {fails}"


def worker_labelled() -> list[str]:
    return sorted(n["metadata"]["name"] for n in Kj("get", "nodes")["items"]
                  if "node-role.kubernetes.io/worker" in (n["metadata"].get("labels") or {}))


def ha_vm_snr_without_workers() -> None:
    """HA follow-ups 7, item 2 (minPeersForRemediation 0 vs 1). SNR v0.13.0
    counts as worker peers only nodes labelled node-role.kubernetes.io/
    worker, which no Portcullis node carries: to SNR every cluster is
    server-only. Its agent never reads minPeersForRemediation (main.go
    leaves apicheck's MinPeersForRemediation at 0, whatever the config's 1),
    so an isolated node with no worker peer is "isolated". (a) The agent vm4
    partitioned: it resets itself within T_fence (the worker rule). (b) vm4
    powered off (no agent running) and a main server partitioned: it
    self-fences within T_fence (the control-plane rule: no other server
    answers). An SNR whose agent starts honouring the pinned 1 would leave
    (a) unfenced: this drill fails then (ruling R-FU7-SNR)."""
    assert not worker_labelled(), f"nodes labelled node-role.kubernetes.io/worker: {worker_labelled()}"
    agent = VM_NODE[EDGE_VM]
    b0 = boot_id(EDGE_VM)
    t = partition(agent)
    try:
        tf = self_fenced(EDGE_VM, b0, 240)
    finally:
        heal(agent)
    note(f"ha_vm_snr_without_workers: the agent {agent} self-fenced {tf - t:.0f} s after its partition (no worker peer)")
    assert tf - t <= 150 + 10, f"the agent self-fenced {tf - t:.0f} s after the partition (T_fence 150 s)"
    wait_for(f"{agent} Ready again", lambda: node_ready(agent), 600, 10)
    settle()
    victim = fresh_victim()
    h = node_vm(victim)
    power_off(agent)
    try:
        wait_for(f"{agent} NotReady (no agent running)", lambda: not node_ready(agent), 180, 5)
        b0 = boot_id(h)
        note(f"ha_vm_snr_without_workers: {agent} off; partitioning the server {victim} ({h})")
        t = partition(victim)
        try:
            tf = self_fenced(h, b0, 240)
        finally:
            heal(victim)
        note(f"ha_vm_snr_without_workers: {victim} self-fenced {tf - t:.0f} s after the partition with no agent running")
        assert tf - t <= 150 + 10, f"self-fenced {tf - t:.0f} s after the partition (T_fence 150 s)"
    finally:
        heal(agent)


def primary_off_operator() -> str:
    """The Postgres primary on a main server other than vm1 (switched there
    when it is on vm1); returns its node."""
    pg_primary_off(VM_NODE[OPERATOR_VM])
    return Kj("-n", PG_NS, "get", "pod", pg_primary())["spec"]["nodeName"]


def outage(fails: list, total_s: float) -> str:
    if not fails:
        return "no sign-in failed"
    return f"{len(fails)} failed, from {fails[0][1]:.0f} s to {fails[-1][1]:.0f} s"


def pg_loss_drill(tag: str, how: str) -> dict:
    """The Postgres primary's node lost (`dark`: a crash, held down; or
    `reboot`: a clean systemctl reboot) under a Postgres writer (one
    commit a second, synchronous to a standby) and sign-ins one per 2 s for
    3 min. Measures the node's NotReady, the writes' gap, the sign-in
    failures' window; every committed row must be there afterwards."""
    s: Session = state["session"]
    node = primary_off_operator()
    h = node_vm(node)
    p0 = pg_primary()
    psql(p0, "DROP TABLE IF EXISTS e2e_ha_rows; CREATE TABLE e2e_ha_rows (n int PRIMARY KEY, at timestamptz DEFAULT now());")
    w = Writer()
    w.start()
    times: dict = {}
    b0 = boot_id(h)
    try:
        wait_for("the Postgres writer's first rows", lambda: len(w.committed) >= 5, 60, 1)
        note(f"{tag}: {'crashing' if how == 'dark' else 'rebooting'} {node} ({h}), the primary {p0}'s node")

        retarget_api(avoid={node})
        crash = threading.Thread(target=power_off, args=(node,), daemon=True)

        def act() -> None:
            last_cut[node] = time.time()
            times["t"] = time.time()
            if how == "dark":
                crash.start()  # it waits for the dark boot: the loop goes on
            else:
                vm(h, "sudo systemctl reboot", check=False, timeout=30, mux=False)
        fails: list = []
        others: set[str] = set()  # another node NotReady meanwhile (a flap)
        t_loop = time.time()
        for i in range(90):
            ti = time.time()
            if i == 3:
                act()
            if "t" in times:
                try:
                    for n in Kj("get", "nodes")["items"]:
                        nm = n["metadata"]["name"]
                        up = any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"])
                        if nm == node and not up and "nr" not in times:
                            times["nr"] = time.time()
                        elif nm != node and not up:
                            others.add(nm)
                except Exception:  # noqa: BLE001  (the API moving: next round)
                    pass
            if not s.signin():
                fails.append((i, time.time() - times.get("t", ti)))
            time.sleep(max(0.2, 2 - (time.time() - ti)))
        t = times["t"]
        # The writes' gap: the longest pause between two commits from the
        # loss on (the first one after it may still be the old primary's).
        ats = [at for _, at in w.committed if at >= t - 2]
        gap = max((b - a for a, b in zip(ats, ats[1:])), default=-1)
        prim = pg_primary()
        res = {"notready_s": round(times.get("nr", 0) - t, 1) if "nr" in times else None, "writes_gap_s": round(gap, 1),
               "signin_fails": len(fails), "signin_window_s": round(fails[-1][1] - fails[0][1] + 2, 1) if fails else 0.0,
               "first_fail_s": round(fails[0][1], 1) if fails else None, "new_primary": prim, "loop_s": round(time.time() - t_loop),
               "others_notready": sorted(others)}
        note(f"{tag}: {node} lost → NotReady {res['notready_s']} s, the writes' longest gap {res['writes_gap_s']} s, "
             f"{outage(fails, 0)} ({res['signin_window_s']} s window), primary {p0} → {prim}")
    finally:
        w.stop.set()
        w.join(15)
        if how == "dark":
            if crash.is_alive():
                crash.join(150)
            heal(node)
        else:
            back_after_reboot(h, b0)
    settle()
    want = {n for n, _ in w.committed}
    got = {int(x) for x in psql(pg_primary(), "SELECT n FROM e2e_ha_rows;").split()}
    lost = sorted(want - got)
    res["committed"], res["lost"] = len(want), len(lost)
    note(f"{tag}: {len(want)} commits acknowledged, {len(lost)} lost; other nodes NotReady meanwhile: {res['others_notready'] or 'none'}")
    assert not lost, f"committed rows lost: {lost[:20]}"
    assert not res["others_notready"], f"other nodes went NotReady while {node} was lost: {res['others_notready']}"
    psql(pg_primary(), "DROP TABLE e2e_ha_rows;")
    save(f"{tag}.json", json.dumps(res))
    return res


def ha_vm_pg_primary_crash() -> None:
    """HA follow-ups 7, item 3: the Postgres primary's node crashes (no
    shutdown). Measured: NotReady, the writes' gap, sign-in's window; no
    acknowledged commit lost; at most 90 s of sign-in failures (114 s
    before the 20 s lease and the 40 s grace: VM run 47967563771)."""
    r = pg_loss_drill("ha_vm_pg_primary_crash", "dark")
    assert r["signin_window_s"] <= 90, f"sign-in failed for {r['signin_window_s']} s after the primary's node crashed (> 90)"


def ha_vm_pg_primary_reboot() -> None:
    """HA follow-ups 7, item 4: the Postgres primary's node rebooted cleanly
    (not in maintenance: the kubelet's graceful shutdown stops CNPG's
    primary, smartShutdownTimeout then fast). Measured as the crash; no
    acknowledged commit lost; at most 30 s of sign-in failures."""
    r = pg_loss_drill("ha_vm_pg_primary_reboot", "reboot")
    assert r["signin_window_s"] <= 30, f"sign-in failed for {r['signin_window_s']} s across the primary's clean reboot (> 30)"


def ha_vm_pg_local_api() -> None:
    """Ruling R-FU7-PGLIVE (final run 48065317914: a lost server's dead API
    server, reached through the kubernetes Service, failed the primary's
    liveness isolation check and CNPG restarted a healthy primary). Each
    instance talks to its own node's API server: every instance runs on a
    server with KUBERNETES_SERVICE_HOST = its node's address (port 6443),
    which every server's serving certificate names; then the primary's own
    node's k3s restarts under the Postgres writer and sign-ins: the primary
    stays, its containers aren't restarted, no acknowledged commit is lost."""
    s: Session = state["session"]
    servers = {n["metadata"]["name"]: n for n in Kj("get", "nodes", "-l", "node-role.kubernetes.io/control-plane=true")["items"]}
    for p in pods(PG_NS, f"cnpg.io/cluster={PG}"):
        node, ip = p["spec"].get("nodeName"), p["status"].get("hostIP")
        assert node in servers, f"{p['metadata']['name']} runs on {node}, not a server"
        env = {e["name"]: e for c in p["spec"]["containers"] if c["name"] == "postgres" for e in c.get("env") or []}
        host = env.get("KUBERNETES_SERVICE_HOST", {})
        assert (host.get("valueFrom") or {}).get("fieldRef", {}).get("fieldPath") == "status.hostIP" \
            and (env.get("KUBERNETES_SERVICE_PORT") or {}).get("value") == "6443", f"{p['metadata']['name']}: env {sorted(env)}"
        h = node_vm(node)
        sans = vm("vm1", f"echo | openssl s_client -connect {ip}:6443 2>/dev/null | openssl x509 -noout -ext subjectAltName", timeout=30, check=False)
        assert f"IP Address:{ip}" in sans, f"{node}'s ({h}) API certificate doesn't name {ip}: {sans.strip()[-300:]}"
    # Never vm1's k3s (the operator host, the API tunnel's fallback: final
    # run 48170941508): the primary off vm1 first, then its node restarts.
    node = primary_off_operator()
    prim = pg_primary()
    pod0 = Kj("-n", PG_NS, "get", "pod", prim)
    assert pod0["spec"]["nodeName"] == node
    restarts0 = {c["name"]: c.get("restartCount", 0) for c in pod0["status"]["containerStatuses"]}
    psql(prim, "DROP TABLE IF EXISTS e2e_ha_rows; CREATE TABLE e2e_ha_rows (n int PRIMARY KEY, at timestamptz DEFAULT now());")
    w = Writer()
    w.start()
    try:
        wait_for("the Postgres writer's first rows", lambda: len(w.committed) >= 5, 60, 1)
        retarget_api(avoid={node})
        note(f"ha_vm_pg_local_api: restarting k3s on {node} ({node_vm(node)}), the primary {prim}'s node, under 40 sign-ins")
        rs = threading.Thread(target=restart_k3s, args=(node_vm(node),), daemon=True)
        failed = signin_loop(s, 40, [(3, rs.start)], pace=2)
        rs.join(150)
        wait_for(f"{node} Ready after its k3s restart", lambda: node_ready(node), 300, 5)
        time.sleep(10)
    finally:
        w.stop.set()
        w.join(15)
    pod1 = Kj("-n", PG_NS, "get", "pod", prim)
    restarts1 = {c["name"]: c.get("restartCount", 0) for c in pod1["status"]["containerStatuses"]}
    ats = [at for _, at in w.committed]
    gap = max((b - a for a, b in zip(ats, ats[1:])), default=-1)
    want = {n for n, _ in w.committed}
    got = {int(x) for x in psql(pg_primary(), "SELECT n FROM e2e_ha_rows;").split()}
    psql(pg_primary(), "DROP TABLE e2e_ha_rows;")
    note(f"ha_vm_pg_local_api: primary {prim} → {pg_primary()}, restarts {restarts0} → {restarts1}, the writes' longest gap {gap:.1f} s, "
         f"{len(want)} commits, {len(want - got)} lost, {failed} of 40 sign-ins failed")
    assert pg_primary() == prim, f"the primary moved during its node's k3s restart: {prim} → {pg_primary()}"
    assert restarts1 == restarts0, f"the primary's containers restarted during its node's k3s restart: {restarts0} → {restarts1}"
    assert not (want - got), f"committed rows lost: {sorted(want - got)[:20]}"


def ha_vm_wan_no_flap() -> None:
    """HA follow-ups 7, item 3 (the node-monitor timing across sites): vm4
    (the edge agent) behind 250 ms of round trip (netem 125 ms each way on
    its uplink, the agents' RTT limit) and vm3 (a server) behind 100 ms
    (the servers' limit) for 5 min, then vm4's link blacked out for 12 s:
    no node ever goes NotReady."""
    seen: list[str] = []
    gap = {"max": 0.0}
    dev = {}
    for h, ms in (("vm4", 125), ("vm3", 50)):
        dev[h] = vm(h, "ip route show default | awk '{print $5; exit}'", timeout=20).strip()
        assert re.fullmatch(r"[a-z0-9.@-]+", dev[h]), f"{h}'s uplink device {dev[h]!r}"
        vm(h, f"sudo tc qdisc replace dev {dev[h]} root netem delay {ms}ms", timeout=20)
    try:
        def watch(span: float) -> None:
            end = time.time() + span
            while time.time() < end:
                try:
                    for n in Kj("get", "nodes")["items"]:
                        if not any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"]):
                            seen.append(f"{n['metadata']['name']} {time.strftime('%H:%M:%S')}")
                    # How long vm4's kubelet went without renewing its lease
                    # (what node-monitor-grace-period must outlast).
                    lease = Kj("-n", "kube-node-lease", "get", "lease", VM_NODE["vm4"])
                    rt = e2e_ha.lease_time((lease.get("spec") or {}).get("renewTime") or "")
                    if rt:
                        gap["max"] = max(gap["max"], time.time() - rt)
                except Exception:  # noqa: BLE001  (the API moving: next look)
                    pass
                time.sleep(3)
        watch(300)
        host("vm4", "net set partition")
        cut[VM_NODE["vm4"]] = "partition"
        time.sleep(12)
        heal(VM_NODE["vm4"])
        watch(90)
    finally:
        for h in dev:
            vm(h, f"sudo tc qdisc del dev {dev[h]} root", timeout=20, check=False)
    note(f"ha_vm_wan_no_flap: 250 ms / 100 ms round trips for 5 min, a 12 s blackout of vm4: its lease's longest gap "
         f"{gap['max']:.0f} s; NotReady seen {len(seen)} times, from {seen[0] if seen else '-'} to {seen[-1] if seen else '-'}")
    assert not seen, f"nodes flapped NotReady: {seen[:10]}"


# ── carries: Pebble, probes, etcd, removal, front-door node ──

def served_pair() -> str:
    import base64
    try:
        return base64.b64decode(Kj("-n", NS, "get", "secret", "frontdoor-cert")["data"]["tls.crt"]).decode()
    except Exception:  # noqa: BLE001
        return ""


def cert_fp_pem(pem: str) -> str:
    return e2e_ha.cert_fp(pem)


def ha_vm_pebble_issue_sni() -> None:
    # The front door ordered <d> and *.<d> from Pebble (the fixture on vm1);
    # frontdoor-cert holds it, and every ingress node serves it by SNI and
    # without. The issuer is Pebble (not core's CA).
    pem = wait_for("frontdoor-cert holds a certificate", served_pair, 300, 5)
    issuer = subprocess.run(["openssl", "x509", "-noout", "-issuer"], input=pem, capture_output=True, text=True).stdout
    note(f"ha_vm_pebble_issue_sni: frontdoor-cert issuer {issuer.strip()}")
    assert "Pebble" in issuer, f"the served certificate isn't Pebble's: {issuer.strip()}"
    want_fp = cert_fp_pem(pem)
    by = ingress_public()
    assert len(by) >= 3, f"ingress addresses: {by}"
    # By SNI at once (the domains provider); without SNI once the front
    # door's 1-minute loop mirrored the pair as Traefik's default
    # certificate (§20.8): converged within 3 min, the time noted.
    t0 = time.time()
    for node, _site, addr in by:
        for sni in (f"auth.{DOMAIN}", ""):
            def serves(addr=addr, sni=sni, node=node):
                # The current pair each time: Pebble's 30 d + 12 min validity
                # makes the front door renew about every 12 minutes.
                cur = served_pair()
                assert "Pebble" in subprocess.run(["openssl", "x509", "-noout", "-issuer"], input=cur, capture_output=True, text=True).stdout, \
                    "frontdoor-cert isn't Pebble's"
                want = cert_fp_pem(cur)
                got = e2e_ha.served_fp(addr, sni)
                assert got == want, f"{node} ({addr}) serves {got} for SNI {sni or '(none)'}, not frontdoor-cert's {want}"
                return True
            wait_for(f"{node} serving frontdoor-cert (SNI {sni or 'none'})", serves, 180, 5)
    note(f"ha_vm_pebble_issue_sni: every ingress node serves frontdoor-cert ({want_fp[:16]}…) by SNI and without "
         f"(converged {time.time() - t0:.0f} s after the first check)")


def fd_pod() -> dict:
    return next(p for p in pods(NS, "portcullis.io/component=frontdoor") if ready(p))


def ha_vm_cert_renew_leader_move() -> None:
    # Pebble issues 30-day + 12-min certificates; the front door renews when
    # under RenewBefore (30 d), i.e. ~12 min after issue. Move the Lease (cut
    # the front door's pod) so a new front door renews, and the served
    # certificate's notBefore advances (a renewal).
    pem0 = wait_for("frontdoor-cert holds a certificate", served_pair, 300, 5)
    nb0 = subprocess.run(["openssl", "x509", "-noout", "-startdate"], input=pem0, capture_output=True, text=True).stdout.strip()
    fp0 = cert_fp_pem(pem0)
    note(f"ha_vm_cert_renew_leader_move: current certificate {fp0[:16]}… {nb0}; waiting for a renewal across a Lease move")
    # Nudge a leader move partway (delete the front door pod once) so the
    # renewal lands under a successor; then wait for a new notBefore.
    leader0 = fd_status().get("leader")
    K("-n", NS, "delete", "pod", fd_pod()["metadata"]["name"], "--wait=false")

    def renewed():
        pem = served_pair()
        if not pem or cert_fp_pem(pem) == fp0:
            # Nudge another leader move if a front door restarted in place.
            return None
        return pem
    # The validity is 30 d + 12 min, so the first renewal is ~12 min after
    # the certificate was issued; allow the front door's 1-min check plus a
    # margin, and move the Lease again midway.
    deadline = time.time() + 1500
    pem1 = None
    while time.time() < deadline:
        pem1 = renewed()
        if pem1:
            break
        if int(time.time()) % 300 < 5:
            try:
                K("-n", NS, "delete", "pod", fd_pod()["metadata"]["name"], "--wait=false", ok=False)
            except Exception:  # noqa: BLE001
                pass
        time.sleep(10)
    assert pem1, f"no renewal within {int((time.time() - (deadline - 1500)))} s (certificate still {fp0[:16]}…)"
    nb1 = subprocess.run(["openssl", "x509", "-noout", "-startdate"], input=pem1, capture_output=True, text=True).stdout.strip()
    leader1 = fd_status().get("leader")
    note(f"ha_vm_cert_renew_leader_move: renewed to {cert_fp_pem(pem1)[:16]}… {nb1} (leader {leader0} → {leader1})")
    assert nb1 != nb0, "the certificate's notBefore didn't advance"


def ha_vm_same_site_reach() -> None:
    """Same-site probes never count (§20.8, D12): with two sites, each
    ingress node is judged by the OTHER site's probers. In the front door's
    status every ingress node is ok, healthy, not blind and not
    internal_only (an outside vantage judged it), and the checklist's
    site_gateway ("a reachable node at every site", the mesh reach of
    ruling N1) is ok."""
    def judged():
        # Only the per-node verdicts (the map also holds flags).
        pr = {n: v for n, v in (fd_status().get("probes") or {}).items() if isinstance(v, dict)}
        ing = sorted(n for n, _s, _a in ingress_public())
        missing = [n for n in ing if n not in pr]
        assert not missing, f"no probe verdict for {missing}: {pr}"
        bad = {n: v for n, v in pr.items() if n in ing and not (v.get("ok") and v.get("verdict") == "healthy"
               and v.get("blind") is False and v.get("internal_only") is False)}
        assert not bad, f"probe verdicts not healthy from another site: {bad}"
        return pr
    pr = wait_for("every ingress node judged healthy by the other site's probers", judged, 300, 10)
    save("frontdoor-probes.json", pr)
    st = json.loads(pc("ha", "status", "--json"))
    # (Its top-level "ha" is a flag, not an object: the items are found by shape.)
    items = {i["id"]: i for i in _walk_items(st)}
    assert items.get("site_gateway", {}).get("ok") is True, f"site_gateway not ok: {items.get('site_gateway')}"
    note(f"ha_vm_same_site_reach: {sorted(pr)} judged healthy, none internal-only or blind; site_gateway ok")


def _walk_items(o):
    if isinstance(o, dict):
        if "id" in o and "ok" in o:
            yield o
        for v in o.values():
            yield from _walk_items(v)
    elif isinstance(o, list):
        for v in o:
            yield from _walk_items(v)


def ha_vm_etcd_remove_member() -> None:
    """(carry) A server's etcd member removed by the cluster (nodeadm →
    a surviving server's nodeagent POST /v1/etcd/remove-member), judged on
    the REAL member list (k3s' etcd JSON API) around revoke_restarts' server
    revoke: three members → the revoked one gone (two) → three again with
    the fresh server. (A cooperative removal below three servers is refused
    by design: `removing <node> would leave fewer than 3 servers`.)"""
    needs("etcd_revoke", "etcd_rejoin")
    ev = state["etcd_revoke"]
    assert len(ev["before"]) == 3 and member_of(ev["node"], ev["before"]), f"etcd before the revoke: {ev['before']}"
    assert len(ev["after"]) == 2 and not member_of(ev["node"], ev["after"]), f"etcd after the revoke: {ev['after']}"
    assert len(state["etcd_rejoin"]) == 3, f"etcd after the rejoin: {state['etcd_rejoin']}"
    note(f"ha_vm_etcd_remove_member: {ev['before']} → {ev['after']} → {state['etcd_rejoin']}")


# Item C: one node's files made as if it missed a revoke (python3 on the
# node, as root): the revoked key out of its revoked list, its peer back in
# the stored plan (an unused mesh address: the key is what counts).
_UNREVOKE = r"""
import json, sys
d = "/var/lib/portcullis/nodeagent/"
r = json.load(open(d + "revoked-peers.json"))
k = sys.argv[1]
assert k in r["keys"], "not revoked here"
r["keys"] = [x for x in r["keys"] if x != k]
json.dump(r, open(d + "revoked-peers.json", "w"))
p = json.load(open(d + "plan.json"))
p["peers"] = [q for q in p["peers"] if q["pub"] != k] + [{"id": sys.argv[2], "pub": k, "endpoint": None,
                                                         "allowed_ips": ["10.215.0.250/32"], "keepalive": 25}]
json.dump(p, open(d + "plan.json", "w"))
"""


def cut_list_restart(h: str) -> None:
    """On h: a revoked key nodeadm's cut list names, given back to its
    stored plan and pcmesh and taken off its revoked list (as a node
    offline during that revoke would hold it); its nodeagent restarted:
    within 2 min the peer is gone from pcmesh, the key revoked again, and
    its log says the cut list removed it (not a Hub push: that path logs
    nothing of the kind, and would leave the cut list nothing to remove)."""
    keys = json.loads(vm(h, "sudo cat /var/lib/portcullis/nodeagent/revoked-peers.json", timeout=20)).get("keys") or []
    assert keys, f"{h} holds no revoked key (revoke_restarts' revokes)"
    k = keys[-1]
    t0 = vm(h, "date -u +%Y-%m-%dT%H:%M:%SZ", timeout=15).strip()
    vm(h, "sudo systemctl stop portcullis-nodeagent.service", timeout=60)
    try:
        vm(h, "sudo python3 -I - '%s' e2e-missed-revoke" % k, inp=_UNREVOKE, timeout=30)
        vm(h, f"sudo wg set pcmesh peer '{k}' allowed-ips 10.215.0.250/32 persistent-keepalive 25", timeout=20)
    finally:
        vm(h, "sudo systemctl start portcullis-nodeagent.service", timeout=60)

    def gone() -> bool:
        peers = vm(h, "sudo wg show pcmesh peers", check=False, timeout=20).split()
        rv = vm(h, "sudo cat /var/lib/portcullis/nodeagent/revoked-peers.json", check=False, timeout=20)
        return k not in peers and k in rv
    wait_for(f"{h} dropping the missed revoke's peer at its start", gone, 120, 5)
    log = vm(h, f"sudo journalctl -u portcullis-nodeagent.service --since '{t0}' --no-pager -o cat", check=False, timeout=30)
    assert "the cut list removed revoked peers" in log and "cut list applied" in log, \
        f"{h}'s nodeagent log since its restart doesn't show the cut list removing the peer: {redact(log)[-600:]}"
    note(f"  {h}: the missed revoke's peer dropped at its nodeagent's start by nodeadm's signed cut list")


def ha_vm_cut_list_at_start() -> None:
    """HA follow-ups 3, item C: a node that missed a revoke drops the
    revoked peer at its nodeagent's next start, from nodeadm's signed cut
    list, without a Hub push: the first node vm1 (adopted: its endpoint
    from the CLI) and the server vm2 (enrolled), each made to hold a key
    revoke_restarts revoked."""
    needs("etcd_revoke")
    for h in ("vm1", "vm2"):
        cut_list_restart(h)


def ha_vm_interrupted_removal() -> None:
    """A removal interrupted and resumed (redesign, controller ruling: a
    server removal below 3 servers is refused by design, so the agent):
    `node remove` of the agent, the Hub restarted while it runs, the
    operation's state read, `node remove` again → the node gone cleanly (its
    Node, no leftover op); then it joins again with a fresh code."""
    agent = VM_NODE[EDGE_VM]
    note(f"ha_vm_interrupted_removal: removing {agent}, the Hub restarted mid-way, then the removal again")
    state["removal_boot"] = ssh_ready(EDGE_VM, "its removal")
    logf = tempfile.NamedTemporaryFile("w+", prefix="remove-", dir=D, delete=False)
    p = subprocess.Popen([*SSH, OPERATOR_VM, f"~/e2e-ha/pc node remove {agent}"], stdin=subprocess.PIPE, stdout=logf,
                         stderr=subprocess.STDOUT, text=True)
    p.stdin.write(agent + "\n")
    p.stdin.close()
    try:
        def underway() -> bool:
            # A CLI that already ended refused or failed: its output says why.
            assert p.poll() is None, f"node remove {agent} ended early (exit {p.returncode}): {redact(open(logf.name).read())[-600:]}"
            return Kj("get", "node", agent)["spec"].get("unschedulable") is True
        wait_for(f"{agent} cordoned (removal underway)", underway, 240, 2)
        hubp = next(x for x in pods(NS, "portcullis.io/component=hub") if ready(x))
        K("-n", NS, "delete", "pod", hubp["metadata"]["name"], "--wait=false")
        note(f"  the Hub {hubp['metadata']['name']} restarted while the removal ran")
        p.wait(900)
    finally:
        if p.poll() is None:
            p.terminate()
    first = redact(open(logf.name).read())
    os.unlink(logf.name)
    note(f"  the first removal ended (exit {p.returncode}): {first.strip().splitlines()[-1][:200] if first.strip() else '(no output)'}")
    wait_for("the Hub answering again", lambda: hub("GET", "/api/directory/users/e2e-ha-pub/apps")[0] in (200, 404), 600, 5)
    if any(n["metadata"]["name"] == agent for n in Kj("get", "nodes")["items"]):
        out = pc("node", "remove", agent, inp=agent + "\n", timeout=900, check=False)
        note(f"  the removal again: {redact(out).strip().splitlines()[-1][:200] if out.strip() else '(no output)'}")
    wait_for(f"{agent} gone", lambda: not any(n["metadata"]["name"] == agent for n in Kj("get", "nodes")["items"]), 400, 5)
    lst = pc("node", "list")
    assert agent not in [ln.split()[0] for ln in lst.splitlines()[1:] if ln.split()], f"{agent} still listed after its removal: {lst}"
    note(f"ha_vm_interrupted_removal: {agent} removed cleanly after the interrupted first run")
    # A cooperative removal never resets the machine (VM run 10: SNR's
    # agent, killed by the uninstall with its watchdog armed, reset vm4 60 s
    # later; the nodeagent now stops the watchdog). Watched past the
    # watchdog's 60 s.
    time.sleep(75)
    b1 = ssh_ready(EDGE_VM, "the reset check after its removal")
    assert b1 == state["removal_boot"], f"{EDGE_VM} reset after its removal (boot {state['removal_boot']} → {b1}): the watchdog SNR's agent armed"
    # HA follow-ups 3, item B: edge has no node now, and vm4 (a 1:1-NAT
    # cloud server) joins again without --public-endpoint: its address is
    # checked at its enrolment (refused while UDP 51830 is dropped on it,
    # the code kept; verified once open, and planned at it).
    rejoin_probed(EDGE_VM, "agent", VMS[EDGE_VM]["site"])


def planned_endpoint(plan: dict, mesh_ip: str) -> str:
    """The endpoint a nodeagent's stored plan (plan.json) gives the peer
    whose allowed IPs are exactly mesh_ip/32 ("" = none or no such peer)."""
    for p in plan.get("peers") or []:
        if p.get("allowed_ips") == [f"{mesh_ip}/32"]:
            return p.get("endpoint") or ""
    return ""


JOIN_CMD = ("curl -fsSL https://{d}/node/join.sh -o /tmp/join.sh && sudo sh /tmp/join.sh --code-file /root/e2e-join-code > /tmp/e2e-join.log 2>&1; "
            "rc=$?; tail -n 5 /tmp/e2e-join.log; rm -f /tmp/e2e-join.log; echo rc=$rc")


def rejoin_probed(vmn: str, role: str, site: str) -> str:
    """Item B's drill: vmn, the first node of its site, joins without
    --public-endpoint. With UDP 51830 dropped on it the enrolment is
    refused with R36-14's text (its endpoint unverified; nothing released,
    the code unused); open again, the same code joins, and main's nodes
    plan it at its public address (each one's stored plan)."""
    new_id = fresh_id(vmn)
    ssh_ready(vmn, "its wipe")
    wipe_node(vmn)
    out = pc("node", "add", new_id, "--role", role, "--class", "cloud", "--site", site, timeout=120)
    codes = [ln.strip() for ln in out.splitlines() if ln.startswith("pcj")]
    assert codes, f"node add {new_id} (no --public-endpoint, a new site's first node) printed no join code: {redact(out)[-300:]}"
    mask(codes[0])
    ssh_ready(vmn, "its join code")
    vm(vmn, "sudo install -m 0600 -o root -g root /dev/stdin /root/e2e-join-code", inp=codes[0] + "\n")
    del out, codes
    try:
        vm(vmn, "sudo iptables -I INPUT -p udp --dport 51830 -j DROP")
        first = vm(vmn, JOIN_CMD.format(d=DOMAIN), timeout=600, check=False)
    finally:
        vm(vmn, "sudo iptables -D INPUT -p udp --dport 51830 -j DROP", check=False)
    assert "rc=0" not in first and "has no node reachable on UDP 51830" in first and "--public-endpoint" in first, \
        f"the join with UDP 51830 dropped wasn't refused with R36-14's text: {redact(first)[-500:]}"
    assert not any(n["metadata"]["name"] == new_id for n in Kj("get", "nodes")["items"]), f"{new_id} registered while unverified"
    note(f"  {vmn} without --public-endpoint, UDP 51830 dropped: refused ({redact(first).strip().splitlines()[-2][:200]})")
    second = vm(vmn, JOIN_CMD.format(d=DOMAIN) + "; sudo rm -f /root/e2e-join-code", timeout=600, check=False)
    assert "rc=0" in second, f"the join once UDP 51830 is open: {redact(second)[-500:]}"
    wait_for(f"{new_id} Ready", lambda: node_ready(new_id), 450, 5)
    vm(OPERATOR_VM, "sudo bash -c 'refs=$(/usr/local/bin/k3s ctr -n k8s.io images ls -q | grep -E \"^localhost/portcullis-\" | sort -u); "
                    "t=$(mktemp /var/tmp/e2e-imp.XXXXXX); /usr/local/bin/k3s ctr -n k8s.io images export --platform linux/amd64 $t $refs && "
                    f"ssh -F /etc/e2e-ha/ssh_config {vmn} sudo k3s ctr -n k8s.io images import - < $t >/dev/null; rm -f $t; "
                    f"grep -qx {vmn} /etc/e2e-ha/peers || echo {vmn} >> /etc/e2e-ha/peers'", timeout=600)
    ann = json.dumps({"lan": [VMS[vmn]["private"]], "public": [VMS[vmn]["public"]]})
    K("annotate", "node", new_id, "--overwrite", f"portcullis.io/addresses={ann}")
    rename_node(vmn, new_id)
    want = f"{VMS[vmn]['public']}:51830"
    mesh_ip = next(a["address"] for a in Kj("get", "node", new_id)["status"]["addresses"] if a["type"] == "InternalIP")

    def planned() -> bool:
        for h in ("vm1", "vm2", "vm3"):
            raw = vm(h, "sudo cat /var/lib/portcullis/nodeagent/plan.json 2>/dev/null", check=False, timeout=20)
            try:
                if planned_endpoint(json.loads(raw), mesh_ip) != want:
                    return False
            except ValueError:
                return False
        return True
    wait_for(f"main's nodes planning {new_id} at its verified endpoint", planned, 300, 10)
    assert mesh_ping("vm1", mesh_ip), f"vm1 can't reach {new_id} over the mesh"
    note(f"  {vmn} joined again as {new_id} without --public-endpoint: its endpoint {want} verified, main plans it there")
    return new_id


SINGLETONS = {"frontdoor": (NS, "portcullis.io/component=frontdoor"),
              "nodeadm": ("portcullis-nodeadm", "portcullis.io/component=nodeadm"),
              "hub": (NS, "portcullis.io/component=hub")}


def singleton(kind: str) -> dict | None:
    ns, sel = SINGLETONS[kind]
    return next((p for p in pods(ns, sel) if ready(p)), None)


# HA follow-ups 6 (VM runs 47758397454, 47818025633): place() used to
# cordon the other servers, and CNPG switches its primary off a cordoned
# node — onto the one schedulable server, the node the drill then cut, a
# minute after the promotion, before the new timeline's history reached the
# archive: the failover reused that timeline number and the cut-off
# instance crash-looped later. So the other servers get a NoSchedule taint
# of the harness's own (none of the singletons tolerates it; it isn't one
# of CNPG's drain taints, so the primary stays), and a primary on the
# target is switched to an instance on a node that stays first.
PLACING_TAINT = "e2e.portcullis.io/placing"


def pg_switch_candidate(pg_pods: list, cluster: dict, target: str) -> str | None:
    """The instance to switch the Postgres primary to before `target` is
    cut: None when the primary isn't on target; else a Ready replica on
    another node (sorted, the first), "" when there is none."""
    prim = cluster.get("status", {}).get("currentPrimary")
    node = {p["metadata"]["name"]: p["spec"].get("nodeName") for p in pg_pods}
    if node.get(prim) != target:
        return None
    return next((n for n in sorted(node) if n != prim and node[n] and node[n] != target
                 and ready(next(p for p in pg_pods if p["metadata"]["name"] == n))), "")


def pg_primary_off(target: str) -> None:
    """The Postgres primary on a node other than `target` (a switchover by
    CNPG's targetPrimary, as e2e_ha's ldap_node_cut does), settled."""
    c = Kj("-n", PG_NS, "get", "cluster.postgresql.cnpg.io", PG)
    other = pg_switch_candidate(pods(PG_NS, f"cnpg.io/cluster={PG}"), c, target)
    if other is None:
        return
    assert other, f"the Postgres primary is on {target} and no Ready replica runs elsewhere to switch to"
    K("-n", PG_NS, "patch", "cluster.postgresql.cnpg.io", PG, "--subresource=status", "--type=merge",
      "-p", json.dumps({"status": {"targetPrimary": other}}))
    note(f"  place: the Postgres primary switched to {other} first (it was on {target}, about to be cut)")
    wait_for("CNPG settled on the new primary", lambda: not e2e_ha.cnpg_unsettled(Kj("-n", PG_NS, "get", "cluster.postgresql.cnpg.io", PG))
             and pg_primary() == other, 300, 5)


def place(target: str, kinds: list[str]) -> None:
    """Each singleton of `kinds` Ready on `target` (the other servers
    tainted NoSchedule with PLACING_TAINT while its pod is deleted, then
    untainted; never cordoned), the Postgres primary off `target` first."""
    others = [n for n in SERVERS if n != target]
    pg_primary_off(target)
    for kind in kinds:
        cur = singleton(kind)
        if cur and cur["spec"].get("nodeName") == target:
            continue
        for n in others:
            K("taint", "node", n, f"{PLACING_TAINT}=true:NoSchedule", "--overwrite")
        try:
            ns, sel = SINGLETONS[kind]
            if cur:
                K("-n", ns, "delete", "pod", cur["metadata"]["name"], "--wait=false")
            wait_for(f"{kind} Ready on {target}", lambda kind=kind: (lambda p: p and p["spec"].get("nodeName") == target)(singleton(kind)), 300, 5)
        finally:
            for n in others:
                K("taint", "node", n, f"{PLACING_TAINT}:NoSchedule-", ok=False)


def away(node: str, kinds: list[str]) -> None:
    """Each singleton of `kinds` off `node` (onto another non-vm1 server)."""
    for kind in kinds:
        cur = singleton(kind)
        if cur and cur["spec"].get("nodeName") == node:
            place(next(n for n in SERVERS if n not in (node, VM_NODE[OPERATOR_VM])), [kind])


def ha_vm_front_door_node() -> None:
    """(33a N1) The front door's own node cut: a new front door takes the
    Lease on another server and DNS failover still works: the cut node's
    address goes, the others stay, never the last."""
    victim = victim_server(set())
    place(victim, ["frontdoor"])
    away(victim, ["nodeadm"])  # this drill is the front door alone; nodeadm's case is the next one
    by = ingress_public()
    names = [DOMAIN, f"*.{DOMAIN}"]
    want = sorted(a for _, _, a in by)
    wait_for("every ingress address published", lambda: all(published().get(n) == want for n in names), 420, 5)
    leader0 = fd_status().get("leader")
    rest = sorted(a for node, _s, a in by if node != victim)
    note(f"ha_vm_front_door_node: cutting {victim}, the front door's own node (leader {leader0})")
    t = partition(victim)
    try:
        wait_for("a new front door leads on another node", lambda: (lambda p: p and p["spec"].get("nodeName") != victim
                 and fd_status().get("leader") == p["metadata"]["name"] != leader0)(singleton("frontdoor")), 300, 5)
        t_lead = time.time()

        def removed():
            pub = published()
            for n in names:
                got = pub.get(n) or []
                assert not got or set(rest) <= set(got), f"{n} lost a live node's address: {got}"
            return all(published().get(n) == rest for n in names)
        wait_for(f"{victim}'s address removed by the new front door, the others kept", removed, 300, 3)
        note(f"ha_vm_front_door_node: new front door {fd_status().get('leader')} led {t_lead - t:.0f} s after the cut; "
             f"the address went {time.time() - t:.0f} s after the cut; {rest} kept")
    finally:
        heal(victim)
    settle()


def ha_vm_front_door_nodeadm_one_node() -> None:
    """(33a N1) The front door and nodeadm on one node (about one install
    in three, both singletons on the servers), that node cut: both come
    back elsewhere, then the dead node's address goes; the others are kept
    throughout (fail static while there is no snapshot)."""
    victim = victim_server(set())
    place(victim, ["frontdoor", "nodeadm"])
    by = ingress_public()
    names = [DOMAIN, f"*.{DOMAIN}"]
    want = sorted(a for _, _, a in by)
    wait_for("every ingress address published", lambda: all(published().get(n) == want for n in names), 420, 5)
    rest = sorted(a for node, _s, a in by if node != victim)
    note(f"ha_vm_front_door_nodeadm_one_node: cutting {victim} (front door + nodeadm)")
    t = partition(victim)
    try:
        def others_kept_until_back():
            pub = published()
            for n in names:
                got = pub.get(n) or []
                assert not got or set(rest) <= set(got), f"{n} lost a live node's address: {got}"
            fd, na = singleton("frontdoor"), singleton("nodeadm")
            return fd and na and fd["spec"].get("nodeName") != victim and na["spec"].get("nodeName") != victim
        wait_for("the front door and nodeadm both Ready elsewhere (the others kept meanwhile)", others_kept_until_back, 360, 3)
        t_back = time.time()
        wait_for(f"{victim}'s address removed", lambda: all(published().get(n) == rest for n in names), 300, 3)
        note(f"ha_vm_front_door_nodeadm_one_node: both back elsewhere {t_back - t:.0f} s after the cut, "
             f"the address removed {time.time() - t:.0f} s after the cut; {rest} kept")
    finally:
        heal(victim)
    settle()


# ── ha_vm_revoke_restarts: the agent-token fix proof ──

PASSWD = "/var/lib/rancher/k3s/server/cred/passwd"


def server_vms() -> list[str]:
    return [NODE_VM[n] for n in SERVERS if NODE_VM.get(n)]


def live_server_vms() -> list[str]:
    out = []
    for n in Kj("get", "nodes", "-l", "node-role.kubernetes.io/control-plane=true")["items"]:
        if any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"]):
            h = NODE_VM.get(n["metadata"]["name"])
            if h:
                out.append(h)
    return sorted(out)


def passwd_lines(h: str) -> dict[str, str]:
    """passwd's credential per user (node, server, …); every credential masked."""
    out = {}
    for ln in secret_read(h, f"sudo cat {PASSWD}").splitlines():
        parts = ln.split(",")
        if len(parts) >= 2:
            mask(parts[0])
            out[parts[1]] = parts[0]
    return out


def passwd_digest(h: str) -> str:
    """sha256 of the whole passwd file, 12 hex: what is compared and
    reported (never the content)."""
    import hashlib
    return hashlib.sha256(secret_read(h, f"sudo cat {PASSWD}").encode()).hexdigest()[:12]


def passwd_node_eq_server(h: str) -> bool:
    """passwd's node line credential equals the server line's (one token)."""
    lines = passwd_lines(h)
    return bool(lines.get("node")) and lines.get("node") == lines.get("server")


def no_agent_token_file(h: str) -> bool:
    u = vm(h, "systemctl cat k3s.service 2>/dev/null; sudo cat /etc/rancher/k3s/config.yaml 2>/dev/null; sudo cat /etc/systemd/system/k3s.service.env 2>/dev/null; sudo ls /etc/rancher/k3s/ 2>/dev/null", check=False, timeout=20)
    return "agent-token-file" not in u and "agent-token" not in u


def token_password(token: str) -> str:
    """The basic-auth password of a k3s secure token K10<ca hash>::server:<pw>
    (VM run 11: the whole token sent as the password answers 401 before and
    after a rotation, so "old 401" passed for the wrong reason and "new 200"
    never could). Anything else is refused, never guessed."""
    head, sep, pw = token.strip().partition("::server:")
    assert sep and head.startswith("K10") and pw, "the server token isn't a k3s secure token (K10…::server:…)"
    return pw


def server_token(h: str) -> str:
    """The server token's password (masked), what /v1-k3s/server-bootstrap
    takes as user "server"'s basic-auth password."""
    pw = token_password(secret_read(h, "sudo cat /var/lib/rancher/k3s/server/token"))
    mask(pw)
    return pw


def node_cred(h: str) -> str:
    """The node credential derived from passwd's node line (masked)."""
    return passwd_lines(h).get("node", "")


def k3s_bootstrap_status(h: str, cred_user: str, cred_pw: str, path: str = "server-bootstrap") -> int:
    """The HTTP status of GET https://127.0.0.1:6443/v1-k3s/<path> on h with
    basic creds (a 0600 curl config on the node, never argv)."""
    cfg = f"user = \"{cred_user}:{cred_pw}\"\n"
    out = vm(h, "umask 077; cat > /tmp/e2e-k.cfg; "
             f"sudo curl -sk -o /dev/null -w '%{{http_code}}' -K /tmp/e2e-k.cfg https://127.0.0.1:6443/v1-k3s/{path}; "
             "rm -f /tmp/e2e-k.cfg", inp=cfg, check=False, timeout=30)
    try:
        return int(out.strip()[-3:])
    except ValueError:
        return 0


def pending_why(p: dict) -> str:
    """A pod's name and why it isn't running: a gone server's local volume
    named as such (VM run 13: group-gate-1, mcp-gate-1, vault-2 Pending on
    the revoked vm3's volumes; ha repair-replicas remakes them)."""
    msg = next((c.get("message", "") for c in p["status"].get("conditions", []) if c.get("type") == "PodScheduled" and c.get("status") == "False"), "")
    name = p["metadata"]["name"]
    if "didn't match PersistentVolume's node affinity" in msg:
        # Its volume's server can't take it now: gone (ha repair-replicas),
        # NotReady, or its spread refusing a second member there (VM run
        # 46578880082: vault-1 on a live vm2 — the old text said "gone").
        return f"{name} (Pending: its local volume's server can't take it: {msg[:160]})"
    return f"{name} ({p['status'].get('phase')}{': ' + msg[:120] if msg else ''})"


def unhealthy_core_pods(pods: list, cronjobs: list) -> list:
    """The core pods neither Running nor Succeeded; a CronJob's own pods
    (its Jobs <cronjob>-<n>) never count — R36-21: a CronJob is judged by
    its last schedule's outcome (cronjob_problems), not by old pods."""
    def of_cronjob(p):
        return any(o.get("kind") == "Job" and any(o.get("name", "").startswith(c + "-") for c in cronjobs)
                   for o in p["metadata"].get("ownerReferences") or [])
    def node_shutdown_leftover(p):
        # The kubelet's graceful node shutdown (R4-PG) leaves the pods it
        # ended Failed until garbage-collected; their controller replaced
        # them (final run 48065317914). Only that reason, only with one.
        st = p["status"]
        why = st.get("reason") in ("Terminated", "NodeShutdown") and "shut" in (st.get("message") or "").lower()
        return why and any(o.get("kind") in ("ReplicaSet", "StatefulSet", "DaemonSet") for o in p["metadata"].get("ownerReferences") or [])
    return [p for p in pods if p["status"].get("phase") not in ("Running", "Succeeded") and not of_cronjob(p)
            and not (p["status"].get("phase") == "Failed" and node_shutdown_leftover(p))]


def cronjob_problems(cronjobs: list) -> list[str]:
    """R36-21: a CronJob whose last scheduled run is over and didn't succeed
    (lastSuccessfulTime before lastScheduleTime, nothing active). A gate
    skip exits 0: it is a success."""
    out = []
    for c in cronjobs:
        st = c.get("status") or {}
        last, ok = st.get("lastScheduleTime"), st.get("lastSuccessfulTime")
        if last and not st.get("active") and (not ok or ok < last):
            out.append(f"CronJob {c['metadata']['name']}: its last run (scheduled {last}) didn't succeed (last success {ok or 'never'})")
    return out


def cluster_healthy(expect_ready: int) -> None:
    def ok():
        nodes = Kj("get", "nodes")["items"]
        rdy = [n["metadata"]["name"] for n in nodes
               if any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"])]
        assert len(rdy) >= expect_ready, f"{len(rdy)} Ready, want {expect_ready}: {[n['metadata']['name'] for n in nodes]}"
        cjs = Kj("-n", NS, "get", "cronjobs")["items"]
        crash = unhealthy_core_pods(Kj("-n", NS, "get", "pods")["items"], [c["metadata"]["name"] for c in cjs])
        assert not crash, f"core pods not Running: {[pending_why(p) for p in crash]}"
        bad = cronjob_problems(cjs)
        assert not bad, "; ".join(bad)
        return True
    wait_for(f"the cluster healthy ({expect_ready} Ready)", ok, 420, 10)


def restart_k3s(h: str) -> None:
    b0 = ""
    vm(h, "sudo systemctl restart k3s", check=False, timeout=120, mux=False)
    # Its /v1-k3s/readyz with the node credential answers once it is up.


# A host's journal floor (its own epoch seconds) since it was wiped for a
# re-join: a fatal line of the identity before is that identity's (VM run
# 46541152232: the revoked vm3's k3s failed "encrypted with different
# token" at 01:24:04 — as it should — and the re-joined vm3-2's check,
# looking back 3 min, took it for its own).
JOURNAL_FLOOR: dict[str, int] = {}


def journal_since(now: int, since_min: int, floor: int | None) -> int:
    """The epoch a fatal-line check starts at: since_min back, never
    before the host's floor."""
    return max(now - since_min * 60, floor or 0)


def no_fatal_since(h: str, since_min: int = 3) -> None:
    now = int(vm(h, "date -u +%s", check=False, timeout=15).strip() or 0)
    since = journal_since(now, since_min, JOURNAL_FLOOR.get(h)) if now else 0
    when = f"@{since}" if since else f"{since_min} min ago"
    out = vm(h, f"sudo journalctl -u k3s --since '{when}' --no-pager 2>/dev/null | "
             "grep -E 'newer than datastore|encrypted with different token' || true", check=False, timeout=30)
    assert not out.strip(), f"{h}: a fatal k3s line: {out.strip()[-300:]}"


def restart_cycle(survivor_vms: list[str], reboot_vm: str, expect_ready: int) -> None:
    # One at a time, twice.
    for _ in range(2):
        for h in survivor_vms:
            restart_k3s(h)
            wait_for(f"{h}'s k3s up", lambda: vm(h, "sudo k3s kubectl --request-timeout=5s get --raw /readyz >/dev/null 2>&1 && echo ok", check=False, timeout=15).strip() == "ok", 180, 3)
            no_fatal_since(h)
    retarget_api()
    cluster_healthy(expect_ready)
    # All together.
    for h in survivor_vms:
        vm(h, "sudo systemctl restart --no-block k3s", check=False, timeout=30, mux=False)
    time.sleep(10)
    retarget_api()
    cluster_healthy(expect_ready)
    for h in survivor_vms:
        no_fatal_since(h)
    # Reboot one host. Its shutdown takes ~80 s (k3s stopping), so nodeadm's
    # remediation (NotReady + 30 s) can open and SNR fence it once more as it
    # boots (VM run 12: a clean reboot, then a reset 37 s into the new boot,
    # the remediation removed 2.5 min later): by design, nodeadm can't tell
    # a planned reboot from a lost node. Waited for, bounded: a new boot
    # within 5 min, then no SelfNodeRemediation for it, k3s active and the
    # Node Ready within 10 min.
    b0 = boot_id(reboot_vm)
    assert b0, f"{reboot_vm}'s boot id unreadable before its reboot: {ssh_probe(reboot_vm)}"
    vm(reboot_vm, "sudo systemctl reboot", check=False, timeout=30, mux=False)
    state["_b_first"] = wait_for(f"{reboot_vm} booted again (a new boot id)", lambda: (lambda b: b if b and b != b0 else None)(boot_id(reboot_vm)), 300, 5)
    node = VM_NODE[reboot_vm]

    def back():
        try:
            snr = Kj("-n", "portcullis-fencing", "get", "selfnoderemediations")
        except Exception:  # noqa: BLE001  (the API moving: ask again)
            return False
        if any(x["metadata"]["name"] == node for x in snr.get("items", [])):
            return False
        return node_ready(node) and vm(reboot_vm, "systemctl is-active k3s 2>/dev/null", check=False, timeout=15).strip() == "active"
    wait_for(f"{reboot_vm} back after its reboot (no remediation open, k3s active, Ready)", back, 600, 10)
    b1 = boot_id(reboot_vm)
    note(f"  {reboot_vm} rebooted and back ({'one boot' if b1 == state.get('_b_first') else 'a second boot: SNR fenced the slow reboot'})")
    no_fatal_since(reboot_vm, 15)
    retarget_api()
    cluster_healthy(expect_ready)
    # passwd byte-equal, node == server, no agent-token-file.
    pws = {h: passwd_digest(h) for h in survivor_vms}
    assert len(set(pws.values())) == 1, f"passwd differs across servers (sha256 prefixes): {pws}"
    note(f"  passwd byte-equal on {sorted(pws)} (sha256 {next(iter(pws.values()))})")
    for h in survivor_vms:
        assert passwd_node_eq_server(h), f"{h}: passwd node != server"
        assert no_agent_token_file(h), f"{h}: an agent-token file is configured"


def ha_vm_revoke_restarts() -> None:
    """The agent-token fix's proof (2026-11-22): revoke the agent, then a
    server (two rotations). After each: every surviving server restarted
    one at a time, then together, then one host rebooted, each back with no
    fatal; passwd byte-equal (by sha256), node == server, no
    --agent-token-file; the old server token 401, the new 200; the revoked
    node can't return. Before the agent's revoke, it restarts on its node
    identity; after the server's, a fresh server joins with a new code. The
    server revoke's etcd member removal is recorded for
    ha_vm_etcd_remove_member (the real member list)."""
    survivors = live_server_vms()
    assert len(survivors) == 3, f"need three servers: {survivors}"
    s: Session = state["session"]
    ref = next(h for h in survivors if h != "vm3")
    old_token = server_token(ref)
    assert old_token, "couldn't read the server token"
    # The agent restarts on its node identity (its bootstrap token is gone
    # once it joined).
    agent_id = VM_NODE[EDGE_VM]
    # The agent must be there (run 6: the interrupted removal's rejoin had
    # failed, and this drill died on "k3s-agent.service not found").
    assert any(n["metadata"]["name"] == agent_id for n in Kj("get", "nodes")["items"]) and node_ready(agent_id), \
        f"the agent {agent_id} isn't a Ready node (an earlier drill left it out): can't revoke it"
    vm(EDGE_VM, "sudo systemctl restart k3s-agent", timeout=120, mux=False)
    wait_for(f"{agent_id} Ready after a restart on its node identity", lambda: node_ready(agent_id), 180, 5)
    # 1) Revoke the agent.
    note(f"ha_vm_revoke_restarts: revoking the agent {agent_id}")
    pc("node", "revoke", agent_id, inp=agent_id + "\n", timeout=900)
    wait_for("the agent's Node gone", lambda: not any(n["metadata"]["name"] == agent_id for n in Kj("get", "nodes")["items"]), 300, 5)

    def rotated(h, old):
        new = server_token(h)
        assert new != old, "the server token hasn't changed yet"
        assert k3s_bootstrap_status(h, "server", old) == 401, "the old server token still answers (want 401)"
        assert k3s_bootstrap_status(h, "server", new) == 200, "the new server token doesn't answer 200"
        # Every live server holds the same new token (compared by sha256).
        dig = {v: hashlib.sha256(server_token(v).encode()).hexdigest()[:12] for v in live_server_vms()}
        assert len(set(dig.values())) == 1, f"the servers' tokens differ after the rotation (sha256 prefixes): {dig}"
        return True
    wait_for("the k3s tokens rotated (old 401, new 200)", lambda: rotated(ref, old_token), 300, 5)
    restart_cycle(survivors, next(h for h in survivors if h != OPERATOR_VM), expect_ready=3)
    vm(EDGE_VM, "sudo systemctl restart k3s-agent 2>/dev/null; true", check=False, timeout=60, mux=False)
    time.sleep(30)
    assert not any(n["metadata"]["name"] == agent_id for n in Kj("get", "nodes")["items"]), "the revoked agent re-registered its Node"
    assert not K("-n", "kube-system", "get", "secret", f"{agent_id}.node-password.k3s", "--ignore-not-found", "-o", "name", ok=False).strip(), \
        "the revoked agent re-created its node-password Secret"
    assert s.signin(), "sign-in failed after the agent revoke"
    note(f"ha_vm_revoke_restarts: agent {agent_id} revoked; rotations proven; the survivors restarted, together and rebooted, healthy; it can't return")
    # 2) Revoke a server (vm3), two rotations; the real etcd member list.
    srv_id = VM_NODE["vm3"]
    before = etcd_member_names(ref)
    old_token2 = server_token(ref)
    # The Hub on the server being revoked (VM run 15's placement, Task 33b
    # review C1): it dies with it (SNR resets the revoked machine), its
    # volumes stay attached there until the revoke's out_of_service, and
    # nobody asks nodeadm again: nodeadm must cut the mesh and finish on
    # its own. nodeadm itself elsewhere (this drill is the Hub's case).
    place(srv_id, ["hub"])
    away(srv_id, ["nodeadm"])
    hub0 = singleton("hub")
    note(f"ha_vm_revoke_restarts: revoking the server {srv_id} (etcd members {before}), the Hub {hub0['metadata']['name']} on it")
    # The CLI execs into that Hub: it may break with it (exit 1 after its
    # bounded wait); nodeadm's own finish is what's asserted.
    out = pc("node", "revoke", srv_id, inp=srv_id + "\n", timeout=900, check=False)
    note(f"  node revoke: {redact(out).strip().splitlines()[-1][:200] if out.strip() else '(no output)'}")
    wait_for("the server's Node gone (nodeadm finished without the Hub)", lambda: not any(n["metadata"]["name"] == srv_id for n in Kj("get", "nodes")["items"]), 900, 5)
    hub1 = wait_for("a Ready Hub on another node (its volumes detached from the revoked one)",
                    lambda: (lambda p: p if p and p["spec"].get("nodeName") != srv_id else None)(singleton("hub")), 900, 5)
    note(f"  the Hub {hub1['metadata']['name']} Ready on {hub1['spec']['nodeName']}")
    # The new Hub agrees with nodeadm: the node out of every plan.
    lst = wait_for(f"the Hub lists {srv_id} revoked (confirmed) or no more",
                   lambda: (lambda o: o if not any(ln.split() and ln.split()[0] == srv_id and "goes on" in ln for ln in o.splitlines()[1:]) else None)(pc("node", "list", check=False, timeout=180)), 600, 15)
    note(f"  node list: {[ln for ln in lst.splitlines() if ln.split() and ln.split()[0] == srv_id] or 'not listed'}")
    wait_for("the server revoke's rotations (old 401, new 200)", lambda: rotated(ref, old_token2), 400, 5)
    after = wait_for("its etcd member removed", lambda: (lambda m: m if not member_of(srv_id, m) else None)(etcd_member_names(ref)), 300, 5)
    state["etcd_revoke"] = {"node": srv_id, "before": before, "after": after}
    # Its StatefulSet members on vm3's local volumes stay Pending (run 13):
    # status names them, ha repair-replicas remakes them on the survivors
    # (ruling B), then every core pod runs.
    def stuck():
        out = pc("status", "--json", check=False, timeout=180)
        try:
            j = json.loads(out[out.index("{"):])
        except ValueError:
            return None
        st = j.get("stuck_replicas")
        return st if st else None
    st = wait_for("status names the replicas stuck on the revoked server's local volumes", stuck, 300, 15)
    gone, reclone, other = revoke_stuck_split(st, srv_id)
    assert not other, f"stuck replicas on other nodes than {srv_id}: {other}"
    note(f"  status: stuck on {srv_id}'s local volumes: {sorted(x['pod'] for x in gone)}"
         + (f"; crash-looping after a failed recovery (repair-replicas re-clones them): {sorted(x['pod'] for x in reclone)}" if reclone else ""))
    # check=False: it exits 3 when members are refused for want of a free
    # server; its refusals are warnings, on stderr (VM run 46603409224).
    out = pc("ha", "repair-replicas", "--yes", "2>&1", timeout=900, check=False)
    note(f"  ha repair-replicas: {redact(out).strip().splitlines()[-1][:200] if out.strip() else '(no output)'}")
    # Two servers left: a member with one per server — Vault's, and (HA
    # follow-ups 4, item 4: it was deleted and waited for 10 min, then
    # ERROR) the Postgres instance, CNPG's one per server — has no free
    # server and is refused (Task 33b ruling A: never a second member's
    # local volume on one server); the others are repaired. No ERROR.
    assert "ERROR" not in out, f"repair-replicas right after the revoke said ERROR (want only refusals): {redact(out)[-500:]}"
    no_free = sorted(f"{x['set']}/{x['pod']}" for x in st if x["set"] == "vault")
    assert no_free, f"no Vault member stuck on the revoked server: {st}"
    for who in no_free:
        # The refusal itself, one line naming that member (VM run
        # 46603409224's was vault-1) with the way out, never just some warning.
        line = next((ln for ln in out.splitlines() if f"refused: {who}: no free server for it" in ln), "")
        assert "add a server first, then repair" in line, \
            f"repair-replicas right after the revoke didn't refuse {who} naming it with 'add a server first, then repair': {redact(out)[-400:]}"
    # Postgres's instance there is refused too (no free server, or only the
    # primary ready: VM run 47622651080), named, nothing of it deleted.
    for x in gone:
        if x.get("kind") == "cnpg":
            assert f"refused: postgres/{x['pod']}:" in out, f"repair-replicas deleted or didn't name postgres/{x['pod']}: {redact(out)[-400:]}"
    for x in reclone:
        # HA follow-ups 6: re-cloned now, or (another instance refused on
        # the gone server: CNPG makes no instance before it) named as
        # waiting for it, re-cloned by the re-join's repair below.
        assert (f"postgres/{x['pod']}: replaced" in out
                or f"refused: postgres/{x['pod']}: crash-looping after a failed recovery, re-cloned once" in out), \
            f"repair-replicas neither re-cloned nor named the crash-looping postgres/{x['pod']}: {redact(out)[-400:]}"
    no_free = [n.split("/", 1)[1] for n in no_free]
    note(f"  refused, no free server until the re-join: {no_free}")

    def only_refused():
        o = pc("status", "--json", check=False, timeout=180)
        if "{" not in o:
            return False
        left = json.loads(o[o.index("{"):]).get("stuck_replicas")
        # Left: only refused members (no free server, or a Postgres instance
        # refused while only the primary is ready).
        return left is not None and all(not x.get("free") or (x.get("kind") == "cnpg" and x.get("set_ready", 0) < 2) for x in left)
    wait_for("only the members with no free server stuck after the repair", only_refused, 300, 15)
    assert s.signin(), "sign-in failed after the server revoke"
    note(f"ha_vm_revoke_restarts: server {srv_id} revoked, two rotations, etcd {before} → {after}; the survivors serve")
    # A fresh server joins with a new code; etcd back to three members.
    new_id = rejoin("vm3", "server", "main")
    t_rejoin = time.time()
    state["etcd_rejoin"] = wait_for("etcd three members again", lambda: (lambda m: m if len(m) == 3 and member_of(new_id, m) else None)(etcd_member_names(ref)), 300, 5)
    # Postgres's instance on the revoked server (its volume pinned to a Node
    # the API no longer lists) is replaced by ha repair-replicas (Task 33b
    # ruling): every instance ready within 10 min of the re-join.
    out = pc("ha", "repair-replicas", "--yes", "2>&1", timeout=900, check=False)  # its refusals are warnings, on stderr (VM run 46603409224)
    note(f"  ha repair-replicas after the re-join: {redact(out).strip().splitlines()[-1][:200] if out.strip() else '(no output)'}")
    wait_for("no replica stuck after the re-join's repair", lambda: (lambda o: (lambda j: j.get("stuck_replicas") == [])(json.loads(o[o.index("{"):])) if "{" in o else False)(pc("status", "--json", check=False, timeout=180)), 300, 15)
    cnpg_after_rejoin(t_rejoin, require=True)
    # Then the restarts and a reboot on the new token, at three servers. Not
    # at two: a two-member etcd has no quorum while either is down, and SNR
    # (minPeersForRemediation 0, for fencing) resets the survivor that can't
    # reach the API or a peer (VM run 46194242002: vm2's reboot, vm1 reset
    # itself 25 s into it, "we are unhealthy, triggering a reboot").
    restart_cycle(survivors, next(h for h in survivors if h != OPERATOR_VM), expect_ready=3)
    assert s.signin(), "sign-in failed after the restarts on the rotated token"
    note(f"ha_vm_revoke_restarts: with {new_id} joined, three servers restarted, together and rebooted on the rotated token, healthy")


def cnpg_join_report(tag: str) -> dict:
    """HA follow-ups 7 (VM run 48231531491: a re-clone ran past
    repair-replicas' 10 min): each CNPG join pod's timing, the data it
    copies and the path's MTUs, its log saved as an artifact. Measuring
    only: never fails the drill."""
    out: dict = {"joins": []}
    try:
        prim = pg_primary()
        out["db_bytes"] = int(psql(prim, "SELECT sum(pg_database_size(datname)) FROM pg_database;").strip() or 0)
        for p in Kj("-n", PG_NS, "get", "pods", "-l", "cnpg.io/jobRole=join")["items"]:
            name, st = p["metadata"]["name"], p["status"]
            start = e2e_ha.lease_time(st.get("startTime") or "") if st.get("startTime") else 0
            end = 0.0
            for c in st.get("containerStatuses") or []:
                fin = ((c.get("state") or {}).get("terminated") or {}).get("finishedAt")
                if fin:
                    end = max(end, e2e_ha.lease_time(fin))
            took = (end or time.time()) - start if start else -1
            node = p["spec"].get("nodeName")
            j = {"pod": name, "node": node, "phase": st.get("phase"), "seconds": round(took), "done": bool(end)}
            if took > 0 and out["db_bytes"]:
                j["mb_per_s"] = round(out["db_bytes"] / 1e6 / took, 2)
            h = node_vm(node) if node else ""
            if h:
                j["mtu"] = vm(h, "ip -o link show pcmesh | grep -o 'mtu [0-9]*'; ip -o link show flannel-wg | grep -o 'mtu [0-9]*'",
                              timeout=20, check=False).split()
            save(f"{tag}-{name}.log", K("-n", PG_NS, "logs", name, "--all-containers", "--timestamps", ok=False, timeout=60))
            out["joins"].append(j)
    except Exception as e:  # noqa: BLE001  (measuring only)
        out["error"] = f"{type(e).__name__}: {e}"[:300]
    save(f"{tag}-cnpg-join.json", json.dumps(out))
    note(f"  CNPG joins: {out}")
    return out


def cnpg_after_rejoin(t0: float, limit: float = 600, require: bool = False) -> None:
    """How long after the re-join CNPG has every instance ready, or which
    one isn't within limit and why (VM run 46541152232: portcullis-pg-3, its
    local volume pinned to the revoked vm3, Pending until ha
    repair-replicas covered CNPG); with require, an assertion."""
    last = ""
    while True:
        try:
            c = Kj("-n", PG_NS, "get", "cluster.postgresql.cnpg.io", PG)
            want, ready = c["spec"].get("instances", 0), c.get("status", {}).get("readyInstances", 0)
            if want and ready >= want:
                note(f"  CNPG {ready}/{want} ready {time.time() - t0:.0f} s after the re-join")
                cnpg_join_report("cnpg-after-rejoin")
                return
            last = f"{ready}/{want}"
        except Exception as e:  # noqa: BLE001  (measuring only)
            last = f"unreadable ({type(e).__name__})"
        if time.time() - t0 > limit:
            break
        time.sleep(15)
    why = []
    try:
        for p in Kj("-n", PG_NS, "get", "pods", "-l", f"cnpg.io/cluster={PG}")["items"]:
            if p["status"].get("phase") != "Running":
                why.append(pending_why(p))
    except Exception:  # noqa: BLE001
        pass
    cnpg_join_report("cnpg-after-rejoin")
    note(f"  CNPG {last} ready {time.time() - t0:.0f} s after the re-join (not 3/3 within {limit:.0f} s): {why}")
    assert not require, f"CNPG {last} ready {time.time() - t0:.0f} s after the re-join (want every instance within {limit:.0f} s): {why}"


def fresh_victim(avoid=frozenset(), need_fence: bool = True) -> str:
    """A main storage server (never vm1), the one cut longest ago. With
    need_fence (the drill needs nodeadm to fence it): never one cut within
    the remediation back-off (nodeadm/remediate.go remediationBackoff, 20
    min; run 3's power_off reused vm2 4 min after the partition: no
    fencing, the volume never detached); the run waits instead, and says so."""
    cands = [n for n in storage_servers() if n not in avoid and n != VM_NODE[OPERATOR_VM]]
    assert cands, f"no storage server outside vm1 and {sorted(avoid)}"
    n = min(cands, key=lambda c: last_cut.get(c, 0.0))
    if need_fence:
        wait = last_cut.get(n, 0.0) + BACKOFF_S - time.time()
        if wait > 0:
            note(f"  {n} was cut {(time.time() - last_cut[n]) / 60:.0f} min ago: waiting {wait / 60:.1f} min for nodeadm's remediation back-off")
            time.sleep(wait)
    return n


BACKOFF_S = 21 * 60


WRITER = ('n=$(tail -n1 /data/log 2>/dev/null | cut -d" " -f1); n=${n:-0}; '
          'while :; do n=$((n+1)); echo "$n $(date +%s) $HOSTNAME" >> /data/log && sync; sleep 1; done')


def writer_app(prefer: str) -> dict:
    """The stateful test app: a Deployment (1 replica, Recreate) on the
    marker's replicated-tier claim that appends `seq epoch pod` to /data/log
    every second (synced), on the storage servers but never vm1, preferring
    `prefer`; HA pods' 30 s toleration of a dead node (§3.4)."""
    d = marker_app(prefer)
    c = d["spec"]["template"]["spec"]["containers"][0]
    c["command"] = ["sh", "-c", WRITER]
    d["metadata"]["name"] = "writer-app"
    d["spec"]["selector"] = {"matchLabels": {"app": "e2e-writer"}}
    d["spec"]["template"]["metadata"]["labels"] = {"app": "e2e-writer"}
    return d


def writer_pod() -> dict | None:
    return next((p for p in Kj("-n", MARKER_NS, "get", "pods", "-l", "app=e2e-writer")["items"]
                 if not p["metadata"].get("deletionTimestamp")), None)


def writer_start(prefer: str) -> dict:
    marker_setup()
    K("apply", "-f", "-", inp=json.dumps(writer_app(prefer)))
    p = wait_for(f"the writer Ready on {prefer}", lambda: (lambda p: p if p and ready(p) and p["spec"].get("nodeName") == prefer else None)(writer_pod()), 300, 5)
    wait_for("the writer's first lines", lambda: len(writer_log(p["metadata"]["name"])) >= 3, 60, 2)
    return p


def writer_log(pod: str) -> list[tuple[int, int, str]]:
    out = K("-n", MARKER_NS, "exec", pod, "--", "cat", "/data/log", ok=False, timeout=30)
    rows = []
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            rows.append((int(parts[0]), int(parts[1]), parts[2]))
    return rows


def writer_elsewhere(old: dict, victim: str, timeout: float) -> dict:
    def moved():
        p = writer_pod()
        return p if p and p["metadata"]["uid"] != old["metadata"]["uid"] and ready(p) and p["spec"].get("nodeName") != victim else None
    return wait_for("the writer Running elsewhere", moved, timeout, 3)


def log_consistent(rows: list[tuple[int, int, str]]) -> None:
    """One history: seq strictly 1, 2, 3, … (a gap or a repeat = lost or
    forked writes), each writer's lines contiguous, and the writers' time
    spans never overlap (two writers never wrote at once)."""
    assert rows, "the writer's log is empty"
    seqs = [r[0] for r in rows]
    bad = [(a, b) for a, b in zip(seqs, seqs[1:]) if b != a + 1]
    assert not bad and seqs[0] == 1, f"the log isn't one history (breaks at {bad[:5]}, starts at {seqs[0]})"
    spans: dict[str, list[int]] = {}
    order: list[str] = []
    for _, t, w in rows:
        if w not in spans:
            order.append(w)
            spans[w] = [t, t]
        spans[w][1] = t
        assert w == order[-1], f"writer {w} wrote again after {order[-1]} took over"
    for a, b in zip(order, order[1:]):
        assert spans[a][1] <= spans[b][0], f"writers {a} and {b} overlap ({spans[a]} / {spans[b]})"


def writer_stop() -> None:
    K("-n", MARKER_NS, "delete", "deployment", "writer-app", "--wait=false", ok=False)


def lh_volume_of_claim(ns: str, claim: str) -> str:
    return Kj("-n", ns, "get", "pvc", claim)["spec"]["volumeName"]


def lh_replicas(volume: str) -> list[dict]:
    return [r for r in lh("get", "replicas.longhorn.io")["items"] if r["spec"].get("volumeName") == volume]


def workload_kind(name: str, ns: str = NS) -> str:
    for kind in ("statefulset", "deployment"):
        if K("-n", ns, "get", kind, name, "--ignore-not-found", "-o", "name", ok=False).strip():
            return kind
    raise AssertionError(f"no StatefulSet or Deployment {name} in {ns}")


def rename_node(vmn: str, new_id: str) -> None:
    """vmn's node is now new_id (a removed or revoked name never re-enrols:
    the rejoin takes a fresh id); every map follows."""
    old = VM_NODE.get(vmn)
    if old in NODE_VM:
        del NODE_VM[old]
    NODE_VM[new_id] = vmn
    VM_NODE[vmn] = new_id
    if old in SERVERS:
        SERVERS[SERVERS.index(old)] = new_id


def fresh_id(vmn: str) -> str:
    base = VMS[vmn]["node"]
    taken = {n["metadata"]["name"] for n in Kj("get", "nodes")["items"]}
    for i in range(2, 20):
        cand = f"{base}-{i}"
        if cand not in taken:
            return cand
    raise AssertionError(f"no fresh id for {vmn}")


def wipe_node(vmn: str) -> None:
    """A node's k3s and nodeagent leftovers gone (after its removal or
    revoke), without a reboot: what a fresh machine would be."""
    # One unit per systemctl: `disable --now` of a list with a unit that
    # doesn't exist (k3s-agent on a server) stops none of them — VM run
    # 46479942802: the revoked identity's nodeagent kept running through
    # the re-join and removed the new mesh address (no mesh answer).
    vm(vmn, "sudo bash -c 'for u in portcullis-nodeagent k3s k3s-agent; do systemctl disable --now $u >/dev/null 2>&1; done; "
            "[ -x /usr/local/bin/k3s-agent-uninstall.sh ] && /usr/local/bin/k3s-agent-uninstall.sh >/dev/null 2>&1; "
            "[ -x /usr/local/bin/k3s-uninstall.sh ] && /usr/local/bin/k3s-uninstall.sh >/dev/null 2>&1; "
            "ip link del pcmesh 2>/dev/null; rm -rf /usr/local/lib/portcullis /var/lib/portcullis /etc/rancher /var/lib/rancher "
            "/etc/wireguard/pcmesh.conf /etc/wireguard/pcmesh.key /etc/systemd/system/portcullis-nodeagent.service; "
            "systemctl daemon-reload; true'", timeout=300, mux=False)
    left = vm(vmn, "for u in portcullis-nodeagent k3s k3s-agent; do systemctl is-active --quiet $u && echo $u; done; "
                   "pgrep -x nodeagent >/dev/null && echo nodeagent-process; true", mux=False).split()
    assert not left, f"{vmn} after its wipe still runs {left}"
    # The journal from here on is the next identity's.
    JOURNAL_FLOOR[vmn] = int(vm(vmn, "date -u +%s", mux=False).strip())


def rejoin(vmn: str, role: str, site: str, extra: str = "") -> str:
    """vmn joined again under a fresh id (its old name is burned): the
    code from node add on the node's stdin into a root 0600 file
    (join.sh --code-file), the public address named as setup does; the
    maps follow. The new id."""
    new_id = fresh_id(vmn)
    ssh_ready(vmn, "its wipe")
    wipe_node(vmn)
    out = pc("node", "add", new_id, "--role", role, "--class", "cloud", "--site", site, extra, timeout=120)
    codes = [ln.strip() for ln in out.splitlines() if ln.startswith("pcj")]
    assert codes, f"node add {new_id} printed no join code"
    mask(codes[0])
    ssh_ready(vmn, "its join code")
    vm(vmn, "sudo install -m 0600 -o root -g root /dev/stdin /root/e2e-join-code", inp=codes[0] + "\n")
    del out, codes
    ssh_ready(vmn, "its join")
    vm(vmn, f"curl -fsSL https://{DOMAIN}/node/join.sh -o /tmp/join.sh && sudo sh /tmp/join.sh --code-file /root/e2e-join-code; "
            "rc=$?; sudo rm -f /root/e2e-join-code /tmp/join.sh; exit $rc", timeout=600)
    wait_for(f"{new_id} Ready", lambda: node_ready(new_id), 450, 5)
    # The local images onto it, the peer list, the public address (as setup's join_node).
    vm(OPERATOR_VM, "sudo bash -c 'refs=$(/usr/local/bin/k3s ctr -n k8s.io images ls -q | grep -E \"^localhost/portcullis-\" | sort -u); "
                    "t=$(mktemp /var/tmp/e2e-imp.XXXXXX); /usr/local/bin/k3s ctr -n k8s.io images export --platform linux/amd64 $t $refs && "
                    f"ssh -F /etc/e2e-ha/ssh_config {vmn} sudo k3s ctr -n k8s.io images import - < $t >/dev/null; rm -f $t; "
                    f"grep -qx {vmn} /etc/e2e-ha/peers || echo {vmn} >> /etc/e2e-ha/peers'", timeout=600)
    ann = json.dumps({"lan": [VMS[vmn]["private"]], "public": [VMS[vmn]["public"]]})
    K("annotate", "node", new_id, "--overwrite", f"portcullis.io/addresses={ann}")
    rename_node(vmn, new_id)
    note(f"  {vmn} joined again as {new_id} ({role}, {site}) with a fresh code")
    return new_id


def etcd_member_names(h: str) -> list[str]:
    """The REAL etcd member list (k3s' etcd JSON API on 2382, the server's
    own etcd client certificate, paths only on argv)."""
    out = vm(h, "sudo curl -s --max-time 10 --cacert /var/lib/rancher/k3s/server/tls/etcd/server-ca.crt "
                "--cert /var/lib/rancher/k3s/server/tls/etcd/client.crt --key /var/lib/rancher/k3s/server/tls/etcd/client.key "
                "-X POST -d '{}' https://127.0.0.1:2382/v3/cluster/member/list", timeout=30)
    return sorted(m.get("name", "") for m in json.loads(out).get("members") or [])


def member_of(node: str, members: list[str]) -> bool:
    return any(m == node or m.startswith(node + "-") for m in members)


# ── host care on the cluster (plan 05 Task 7) ──
#
# The VMs are frozen first and put back after (e2e-ha-vm-setup.sh
# hostcare-begin / hostcare-end: plan 02's snapshot `before`, freeze,
# putback, compare before final). The node side is tests/e2e/ha/
# hostcare-node.sh, sent on stdin to `sudo bash -s` (never installed).
#
# Time: a mode A / C reboot waits 24 h after hostcare's announcement (and
# mode C the grace after `reboot.since`). The test build's clock offset
# can't stand in for that on Kubernetes: hostcare judges nodeagent's
# running-ops.json (written_at) and maintenance.json (at) by its own clock
# — more than 10 min old is stale (ops_file_stale, no grant) — and nodeagent
# writes both at the real time. So every clock stays real: the
# reboot-required file is dated 2 days back (its mtime is the reason's
# `since`), and once a run has announced under mode C the announcement is
# dated 26 h back in hostcare's state.json (hostcare-node.sh age, under
# nodeagent's host-care lock with the unit inactive). The window is real
# time for nodeadm and hostcare alike.

HC_NODE_SH = os.path.join(HERE, "ha", "hostcare-node.sh")
HC_VMS = ["vm1", "vm2", "vm3", "vm4"]
NODEAGENT = "/usr/local/lib/portcullis/nodeagent"
PRIOR = ".github/ci/hostcare-prior-check.sh"
HC_DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
ANOTHER_WINDOW = "node {} is in maintenance: one node at a time"  # nodeadm's hcTextAnother


def node_hc(h: str, *args: str, timeout: float = 120, check: bool = True) -> str:
    """tests/e2e/ha/hostcare-node.sh <args> as root on h (the script on stdin)."""
    with open(HC_NODE_SH) as f:
        body = f.read()
    return vm(h, "sudo bash -s -- " + " ".join(args), inp=body, timeout=timeout, check=check)


def hc_facts(h: str) -> dict:
    out = node_hc(h, "facts", timeout=60).strip().splitlines()
    assert out, f"{h}: hostcare-node.sh facts printed nothing"
    return json.loads(out[-1])


def vm_epoch(h: str) -> int:
    return int(vm(h, "date -u +%s", timeout=15).strip())


def na_cmd(h: str, sub: str, timeout: float = 900) -> tuple[int, str]:
    """`sudo nodeagent hostcare <sub>` on h: (exit code, its output)."""
    out = vm(h, f"sudo {NODEAGENT} hostcare {sub} 2>&1; echo \"e2e-rc=$?\"", timeout=timeout)
    lines = out.rstrip().splitlines()
    m = re.fullmatch(r"e2e-rc=(\d+)", lines[-1] if lines else "")
    assert m, f"{h}: nodeagent hostcare {sub}: no exit code in {out[-300:]!r}"
    return int(m.group(1)), "\n".join(lines[:-1])


def restart_nodeagent(h: str) -> None:
    """A round at once (a fresh process runs hostcare: no run yet)."""
    vm(h, "sudo systemctl restart portcullis-nodeagent.service", timeout=120)


def hc_vm_nodes() -> dict[str, str]:
    """vm → its node now (nodeagent's own id: the drills before rename and
    re-join nodes)."""
    out = {}
    for h in HC_VMS:
        n = hc_facts(h).get("node")
        assert isinstance(n, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,30}", n), f"{h}: nodeagent's id {n!r}"
        out[h] = n
    return out


def hc_view(node: str) -> dict:
    """The Hub's GET /api/servers/<node>/hostcare (§21.16)."""
    code, v = hub("GET", f"/api/servers/{node}/hostcare")
    assert code == 200 and isinstance(v, dict), f"GET /api/servers/{node}/hostcare: HTTP {code}: {str(v)[:300]}"
    return v


_NA: dict = {}


def nodeadm_hc() -> dict:
    """nodeadm's GET /v1/hostcare as hub.control (e2e_ha.NodeadmAPI, ruling
    R29): vm1's node CA and Vault root token (masked), a test certificate in
    a 0700 temp dir that close_nodeadm() removes."""
    if "api" not in _NA:
        ca = os.path.join(D, "node-ca.crt")
        pem = vm("vm1", "cat ~/portcullis/certs/node-ca.crt", timeout=30)
        assert "BEGIN CERTIFICATE" in pem, "vm1's certs/node-ca.crt isn't a certificate"
        with open(ca, "w") as f:
            f.write(pem)
        tok = secret_read("vm1", "jq -r .root_token ~/portcullis/secrets/vault-init.json").strip()
        _NA["api"] = e2e_ha.NodeadmAPI(ca_file=ca, root_token=tok)
    return _NA["api"].hostcare()


def close_nodeadm() -> None:
    api = _NA.pop("api", None)
    if api is not None:
        api.close()


atexit.register(close_nodeadm)  # the test certificate's key never outlives the run


def hc_settings(node: str, mode: str, start: str, grace: int = 1) -> int:
    """The cluster's settings through an on node (R26): every day from
    start for 120 min; the seq nodeadm stored."""
    body = {"mode": mode, "window": {"days": HC_DAYS, "start": start, "minutes": 120}, "grace_days": grace, "updates": "security"}
    code, out = hub("PUT", f"/api/servers/{node}/hostcare/settings", body)
    assert code == 200 and isinstance(out, dict) and isinstance(out.get("seq"), int), f"PUT settings: HTTP {code}: {str(out)[:300]}"
    return out["seq"]


def ha_status_whole(doc: dict, nodes: int = 4) -> list[str]:
    """What keeps `ha status --json` from whole (keep_healthy's rule): ha
    on, enable done, every checklist item ok, every quorum whole (≥ 3
    voters, all healthy), every node ready."""
    why = []
    if doc.get("ha") is not True:
        why.append("HA isn't on")
    if not any(d.get("step") == "status" for d in (doc.get("enable") or {}).get("done") or []):
        why.append("ha enable isn't done")
    h = doc.get("hub") or {}
    why += [f"checklist {c.get('id')} not ok" for c in h.get("checklist") or [] if c.get("ok") is not True]
    for k, q in (h.get("quorum") or {}).items():
        if not isinstance(q, dict) or q.get("voters") != q.get("healthy") or (q.get("voters") or 0) < 3:
            why.append(f"quorum {k}: {q}")
    ns = h.get("nodes") or []
    if len(ns) != nodes:
        why.append(f"{len(ns)} nodes, want {nodes}")
    why += [f"node {n.get('name')} not ready" for n in ns if n.get("ready") is not True]
    return why


def ha_whole(what: str, timeout: float = 600) -> None:
    def ok():
        why = ha_status_whole(json.loads(pc("ha", "status", "--json", timeout=180)))
        assert not why, "; ".join(why)
        return True
    wait_for(f"ha status whole {what}", ok, timeout, 15)


def open_windows(ans: dict) -> list[str]:
    """The nodes with a host-care window open in nodeadm's log."""
    return sorted({w["node"] for w in ans.get("windows") or [] if w.get("off_at") is None})


def window_entries(ans: dict, node: str, since: float) -> list[dict]:
    """node's window-log entries opened at or after since (epoch s)."""
    return [w for w in ans.get("windows") or [] if w.get("node") == node and e2e_ha.hc_time(w["on_at"]) >= since]


def refused_by(status: dict | None, other: str) -> bool:
    """A node's §21.6 status refused its window because other holds one
    (nodeadm's another_window text, in maintenance.why or the postponement)."""
    st = status or {}
    text = ANOTHER_WINDOW.format(other)
    m = st.get("maintenance") or {}
    if m.get("state") == "refused" and m.get("why") == text:
        return True
    p = (st.get("reboot") or {}).get("postponed") or {}
    return p.get("reason") == "maintenance_refused" and text in (p.get("text") or "")


def non_daemonset_pods(items: list[dict], node: str) -> list[str]:
    """ns/name of the pods on node a drain must have moved: everything but
    DaemonSet and mirror pods (and finished ones), as nodeadm's drainPods
    picks them; a terminating pod still counts (nodeadm waits for it gone).
    nodeadm's own pod is left out like drainPods' keepSelf (nodes.go
    isSelf): leaveNode evicts it only after SelfMove and, refused, lets it
    go down with the reboot. From outside it is the pod of the nodeadm
    Deployment (one replica, so the drainer itself): namespace
    portcullis-nodeadm, label portcullis.io/component=nodeadm."""
    out = []
    for p in items:
        if (p.get("spec") or {}).get("nodeName") != node:
            continue
        md = p.get("metadata") or {}
        if md.get("namespace") == e2e_ha.NODEADM_NS and (md.get("labels") or {}).get("portcullis.io/component") == "nodeadm":
            continue
        if (p.get("status") or {}).get("phase") in ("Succeeded", "Failed"):
            continue
        if ((p.get("metadata") or {}).get("annotations") or {}).get("kubernetes.io/config.mirror"):
            continue
        if any(o.get("kind") == "DaemonSet" for o in (p.get("metadata") or {}).get("ownerReferences") or []):
            continue
        out.append(f"{p['metadata'].get('namespace')}/{p['metadata'].get('name')}")
    return sorted(out)


def hc_off_clean(f: dict) -> list[str]:
    """What of host care a node that reads off still has (U3, P5)."""
    left = [k for k, v in (f.get("paths") or {}).items() if v is not False]
    left += [k for k, v in (f.get("markers") or {}).items() if v is not False]
    if f.get("state") != "off":
        left.insert(0, f"state {f.get('state')}")
    return left


def hc_wait_off(h: str, timeout: float = 600) -> dict:
    def off():
        f = hc_facts(h)
        left = hc_off_clean(f)
        assert not left, f"{h}: {left}"
        return f
    return wait_for(f"{h} reads off with nothing of host care left", off, timeout, 15)


def hc_wait_hub(node: str, want: str, timeout: float = 600) -> dict:
    def seen():
        v = hc_view(node)
        assert v.get("state") == want, f"{node}: the Hub shows {v.get('state')}"
        return v
    return wait_for(f"the Hub shows {node} {want}", seen, timeout, 15)


def hc_ensure_on(h: str) -> None:
    if hc_facts(h).get("state") != "on":
        rc, out = na_cmd(h, "enable")
        assert rc == 0, f"{h}: nodeagent hostcare enable: exit {rc}: {out[-300:]}"
    assert hc_facts(h).get("state") == "on", f"{h}: host care isn't on after enable"


def image_hostcare_sha(arch: str) -> str:
    out = K("-n", e2e_ha.NODEADM_NS, "exec", "deploy/nodeadm", "--", "sha256sum", f"/usr/local/lib/portcullis/hostcare-{arch}", timeout=60)
    sha = out.split()[0] if out.split() else ""
    assert re.fullmatch(r"[0-9a-f]{64}", sha), f"the nodeadm image's hostcare-{arch}: {out[:120]!r}"
    return sha


def vm_arch(h: str) -> str:
    m = {"x86_64": "amd64", "aarch64": "arm64"}.get(vm(h, "uname -m", timeout=15).strip())
    assert m, f"{h}: no hostcare binary for its CPU"
    return m


def hc_step(cmd: str) -> None:
    """e2e-ha-vm-setup.sh hostcare-begin | hostcare-end, its per-VM lines
    (snapshot, marker, pin, put-back steps, compares) printed into the log
    (M4), redacted; a non-zero exit fails with its last lines."""
    r = subprocess.run(["bash", ".github/ci/e2e-ha-vm-setup.sh", cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=3600)
    out = redact(r.stdout or "")
    for line in out.splitlines():
        print(f"  {cmd}: {line}", flush=True)
    assert r.returncode == 0, f"{cmd}: exit {r.returncode}: {out.strip()[-600:]}"


def hc_unit_ended(log: str) -> bool:
    """The hostcare unit's own end in its journal: exit 0 ("Deactivated
    successfully"), or 1 / 101 when its last print hits the gone pipe
    (T4 m3; R48 m3: a broken pipe ends hostcare with 1)."""
    return re.search(r"Deactivated successfully|code=exited, status=(?:1|101)/", log) is not None


def mid_run_restart(h: str, node: str) -> str:
    """Task 4 VM list 8: nodeagent restarted while its `hostcare run` unit
    runs. The unit isn't stopped and ends on its own (exit 0, or 1 / 101 when
    its last print hits the gone pipe: T4 m3, R48 m3), the round meanwhile finds it
    busy, and a later round runs and reports normally."""
    caught = None
    for attempt in range(1, 6):
        restart_nodeagent(h)
        end = time.time() + 120
        while time.time() < end:
            u = json.loads(node_hc(h, "unit", timeout=30).strip().splitlines()[-1])
            if u.get("active") == "active" and u.get("run"):
                caught = attempt
                break
            time.sleep(1)
        if caught:
            break
        # The run ended between two looks (or the round wasn't due): wait for
        # the unit to be gone before the next try.
        wait_for(f"{h}'s hostcare unit gone", lambda: json.loads(node_hc(h, "unit", timeout=30).strip().splitlines()[-1]).get("active")
                 in ("inactive", "failed", "unknown"), 600, 5)
    assert caught, f"{h}: `hostcare run` never seen running in 5 nodeagent restarts"
    t2 = vm_epoch(h)
    restart_nodeagent(h)  # mid-run
    still = json.loads(node_hc(h, "unit", timeout=30).strip().splitlines()[-1])
    wait_for(f"{h}'s hostcare run ended on its own", lambda: json.loads(node_hc(h, "unit", timeout=30).strip().splitlines()[-1]).get("active")
             in ("inactive", "failed", "unknown"), 1800, 5)
    # Since t2 (M2): the earlier tries' runs ended in this journal too, so
    # only lines after the mid-run restart prove this run's own end.
    log = node_hc(h, "unit-log", str(t2), timeout=60)
    assert not re.search(r"Stopp(ing|ed) portcullis-nodeagent-hostcare", log), f"{h}: the hostcare unit was stopped: {log[-600:]}"
    assert hc_unit_ended(log), f"{h}: the hostcare unit's end isn't in its journal: {log[-600:]}"
    if still.get("active") == "active":
        busy = vm(h, f"sudo journalctl -u portcullis-nodeagent.service --since @{t2} --no-pager -o cat", timeout=60, check=False)
        assert ("a hostcare unit is still running" in busy) or ("hostcare is busy" in busy), \
            f"{h}: nodeagent's rounds after the restart don't say the unit was busy: {busy[-600:]}"

    def reported():
        n = e2e_ha.hc_node(nodeadm_hc(), node)
        return n.get("reported_at") and e2e_ha.hc_time(n["reported_at"]) > t2 + 5
    wait_for(f"{node} reports again after the mid-run restart (a later round runs)", reported, 720, 15)
    return f"caught on try {caught}, {'busy' if still.get('active') == 'active' else 'already ended'} at the restart"


def ha_vm_hostcare_enable() -> None:
    """Plan 05 Task 7: every VM off and clean first, then frozen
    (hostcare-begin: before, then freeze, its per-VM lines noted);
    systemd-run with nodeagent's flags on a probe unit of the harness's
    (vm2: exit codes, stdin / stdout / stderr, NoNewPrivs and /home, no unit
    left, the loaded-name refusal's text — not nodeagent's own call, which
    the mid-run restart and the busy enable exercise), a busy unit refusing
    an enable with 6 and nothing changed (vm4), then ./portcullis host enable
    on vm1 (mode B: never reboots by itself) and sudo nodeagent hostcare
    enable on vm2 and vm3 (U2). Within 10 min vm1–vm3 have prior.json, the
    nodeadm image's binary, holds_core only on vm1, and are on in the Hub;
    vm4 stays off with nothing of host care (U3, P5). The Hub's running ops
    reach nodeadm (a fresh round writes an empty running-ops.json: not busy);
    nodeagent restarted mid-run leaves the run to finish (Task 4 item 8)."""
    # M5: every VM off and clean before anything changes (a VM with host
    # care left on would make `before` a wrong baseline).
    for h in HC_VMS:
        left = hc_off_clean(hc_facts(h))
        assert left == [], f"{h}: host care isn't off and clean before the freeze: {left}"
    hc_step("hostcare-begin")
    nodes = hc_vm_nodes()
    probe = node_hc("vm2", "probe", timeout=300)
    note(f"ha_vm_hostcare_enable: vm2 {probe.strip().splitlines()[-1][:240]}")
    # A unit already running: enable refuses with 6 before any change.
    node_hc("vm4", "hold-unit", timeout=60)
    try:
        rc, out = na_cmd("vm4", "enable", timeout=300)
    finally:
        node_hc("vm4", "release-unit", timeout=60)
    assert rc == 6, f"vm4: enable with the unit busy: exit {rc} (want 6): {out[-300:]}"
    assert hc_off_clean(hc_facts("vm4")) == [], f"vm4: a busy enable left {hc_off_clean(hc_facts('vm4'))}"
    out = pc("host", "enable", "--mode", "B", "2>&1", timeout=1800)
    note(f"ha_vm_hostcare_enable: vm1 host enable: {redact(out).strip().splitlines()[-1][:200] if out.strip() else '(no output)'}")
    for h in ("vm2", "vm3"):
        rc, out = na_cmd(h, "enable")
        assert rc == 0, f"{h}: nodeagent hostcare enable: exit {rc}: {out[-300:]}"
    shas = {a: image_hostcare_sha(a) for a in {vm_arch(h) for h in ("vm1", "vm2", "vm3")}}

    def on_everywhere():
        for h in ("vm1", "vm2", "vm3"):
            f = hc_facts(h)
            assert f.get("state") == "on" and (f.get("paths") or {}).get("prior") is True, f"{h}: {f.get('state')}, paths {f.get('paths')}"
            assert f.get("sha256") == shas[vm_arch(h)], f"{h}: the binary's sha256 isn't the nodeadm image's"
            assert f.get("holds_core") is (h == "vm1"), f"{h}: holds_core {f.get('holds_core')}"
            v = hc_view(nodes[h])
            assert v.get("state") == "on" and (v.get("status") or {}).get("server") == nodes[h], f"{h}: the Hub shows {v.get('state')}"
        return True
    wait_for("host care on on vm1–vm3 (prior.json, the image's binary, holds_core on vm1 only, on in the Hub)", on_everywhere, 600, 15)
    assert hc_off_clean(hc_facts("vm4")) == [], f"vm4: {hc_off_clean(hc_facts('vm4'))}"
    assert hc_view(nodes["vm4"]).get("state") == "off", "the Hub doesn't show vm4 off"
    ans = nodeadm_hc()
    assert [n["node"] for n in ans["nodes"] if n.get("enabled")] == sorted(nodes[h] for h in ("vm1", "vm2", "vm3")), \
        f"nodeadm's on nodes: {[n['node'] for n in ans['nodes'] if n.get('enabled')]}"
    # The Hub pushes its running ops while a node is on (≤ 60 s): a round of
    # vm2 then writes an empty list (no cluster_busy op).
    time.sleep(60)
    t = vm_epoch("vm2")
    restart_nodeagent("vm2")

    def not_busy():
        f = hc_facts("vm2")
        assert f.get("ops") == [] and f.get("ops_at") and e2e_ha.hc_time(f["ops_at"]) >= t - 5, f"vm2's running-ops: {f.get('ops')} at {f.get('ops_at')}"
        return True
    wait_for("vm2's running-ops.json empty and fresh (nodeadm has the Hub's ops: not busy)", not_busy, 180, 5)
    how = mid_run_restart("vm2", nodes["vm2"])
    state["hc_on"] = True
    state["hc_nodes"] = nodes
    note(f"ha_vm_hostcare_enable: vm1–vm3 on, vm4 off and clean, not busy; mid-run restart: {how}")


def ha_vm_hostcare_node_off() -> None:
    """The Hub turns vm3 off (PUT …/hostcare/node {"enabled": false}): within
    10 min vm3 reads off with its directory, config, state and binary gone
    (P5), as frozen (the prior compare, the fixture package aside), and the
    Hub and `hub hostcare status` show "turned off by admin at <time>". A
    local enable afterwards stays on over two more polls (the old order,
    still in the answer, is seen). A local disable (exit 0) shows off in the
    Hub within 10 min with the earlier last_off unchanged and no off-pending
    marker left; then on again."""
    needs("hc_on")
    nodes = state["hc_nodes"]
    n3 = nodes["vm3"]
    t_off = time.time()
    code, out = hub("PUT", f"/api/servers/{n3}/hostcare/node", {"enabled": False})
    assert code == 204, f"PUT …/hostcare/node off: HTTP {code}: {str(out)[:300]}"
    hc_wait_off("vm3", 600)
    sh("bash", PRIOR, "snapshot", "vm3", "node_off", timeout=300)
    r = subprocess.run(["bash", PRIOR, "compare", "vm3", "frozen", "node_off", "--ignore-package", "pc-hc-e2e"],
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, f"vm3 off isn't as frozen (compare exit {r.returncode}): {r.stdout[-1500:]}"
    v = hc_wait_hub(n3, "off")
    lo = v.get("last_off") or {}
    assert lo.get("actor") == "admin" and t_off - 5 <= e2e_ha.hc_time(lo.get("at") or "") <= time.time() + 5, f"the Hub's last_off: {lo}"
    line = f"{n3}: off (turned off by admin at {lo['at']})"
    st = e2e_ha.hub_exec("hub", "hostcare", "status")
    assert line in st.splitlines(), f"hub hostcare status lacks {line!r}: {st[-400:]}"
    na = e2e_ha.hc_node(nodeadm_hc(), n3)
    assert na.get("enabled") is False and na.get("last_off") == {"actor": "admin", "at": lo["at"]}, f"nodeadm: {na}"
    # On again locally: the old order (kept 7 days) is never acted on again.
    rc, out = na_cmd("vm3", "enable")
    assert rc == 0, f"vm3: enable after the off: exit {rc}: {out[-300:]}"
    hc_wait_hub(n3, "on")
    end = time.time() + 11 * 60  # two polls (5 min) and a margin
    while time.time() < end:
        f = hc_facts("vm3")
        assert f.get("state") == "on", f"vm3 went {f.get('state')} after the local enable (the old off order acted on again)"
        time.sleep(60)
    assert e2e_ha.hc_node(nodeadm_hc(), n3).get("enabled") is True, "nodeadm doesn't list vm3 on after two polls"
    # A local off.
    rc, out = na_cmd("vm3", "disable")
    assert rc == 0, f"vm3: nodeagent hostcare disable: exit {rc}: {out[-300:]}"
    hc_wait_off("vm3", 600)  # the off-pending marker included: the notice was delivered
    v = hc_wait_hub(n3, "off")
    assert v.get("last_off") == lo, f"a local off changed the Hub's last_off: {v.get('last_off')} (was {lo})"
    rc, out = na_cmd("vm3", "enable")
    assert rc == 0, f"vm3: enable after the local off: exit {rc}: {out[-300:]}"
    hc_wait_hub(n3, "on")
    note(f"ha_vm_hostcare_node_off: {n3} off from the Hub (as frozen, 'turned off by admin'), on again and kept on, off locally, on again")


def window_start(h: str, lead: int = 180) -> tuple[int, str]:
    """(begin epoch, HH:MM on h's clock) of a window lead s from now, on a
    whole minute."""
    begin = (vm_epoch(h) + lead + 59) // 60 * 60
    return begin, vm(h, f"date -d @{begin} +%H:%M", timeout=15).strip()


def announce_then_age(hs: list[str], nodes: dict, seq: int) -> None:
    """A run under the new settings on each host (a nodeagent restart: the
    first round runs at once) announces the reboot; then the announcement is
    dated 26 h back (the note above)."""
    for h in hs:
        node_hc(h, "reboot-required", str(vm_epoch(h) - 2 * 86400), timeout=60)
        restart_nodeagent(h)

    def announced():
        for h in hs:
            st = hc_view(nodes[h]).get("status") or {}
            eff = ((st.get("settings") or {}).get("effective") or {})
            rb = st.get("reboot") or {}
            assert (st.get("settings") or {}).get("seq") == seq and eff.get("mode") == "C", f"{h}: settings {st.get('settings')}"
            assert rb.get("required") is True and (rb.get("scheduled") or {}).get("announced_at"), f"{h}: reboot {rb}"
        return True
    wait_for(f"{', '.join(hs)} announced the reboot under the new settings", announced, 600, 15)
    for h in hs:
        out = node_hc(h, "age", str(vm_epoch(h) - 26 * 3600), timeout=120)
        note(f"  {h}: {out.strip().splitlines()[-1][:160]}")


def hc_back_mode_b() -> None:
    """The cluster's settings back to mode B (no automatic reboot), through
    any node still on."""
    nodes = state.get("hc_nodes") or {}
    for h in ("vm1", "vm2", "vm3"):
        if h in nodes:
            try:
                if hc_view(nodes[h]).get("state") == "on":
                    hc_settings(nodes[h], "B", "03:00")
                    return
            except AssertionError:
                continue


def ha_vm_hostcare_reboot_one_at_a_time() -> None:
    """Mode C, grace 1, a daily window from now + 3 min for 120 min (real
    time), a reboot required on vm2 and vm3 (the clocks: the note above).
    Both ask in the same minute (their nodeagents restarted together once
    the window is open: each round reads busy false, so each run asks):
    nodeadm grants one and refuses the other with its another_window text
    (review focus "two nodes want a window in the same minute"). At no 10 s
    sample do two nodes hold a window or stand cordoned; each reboots once,
    cordoned in its window, its status ends healthy, its window ends, ha
    status is whole after each; nodeadm's window log has one entry each
    (why window, off_at set) and the Hub shows them (U4). The refused node
    doesn't ask again by itself soon: its refused maintenance.json stays
    fresh for 10 min (decide.rs) and nodeagent re-asks only on wanted /
    granted (hostcare_loop.go). So once the other's window has ended its
    nodeagent is restarted (a run at once) every 5 min until its own window
    opens (ruling R38), each nudge noted, and the window must open before the
    scenario's 120-min window ends."""
    needs("hc_on")
    nodes = state["hc_nodes"]
    pair = ("vm2", "vm3")
    for h in pair:
        hc_ensure_on(h)
    tz = {h: (hc_view(nodes[h]).get("status") or {}).get("tz") for h in pair}
    assert tz["vm2"] and tz["vm2"] == tz["vm3"], f"vm2 / vm3 report different zones: {tz}"
    begin, start = window_start("vm2")
    seq = hc_settings(nodes["vm2"], "C", start, grace=1)
    try:
        announce_then_age(list(pair), nodes, seq)
        assert vm_epoch("vm2") < begin + 50 * 60, "the window was nearly over before the reboots were asked"
        wait_for("the window opened", lambda: vm_epoch("vm2") >= begin + 30, 900, 10)
        t0 = time.time()
        b0 = {h: boot_id(h) for h in pair}
        assert all(b0.values()), f"boot ids unreadable: {b0}"
        errs: list[str] = []

        def kick(h: str) -> None:
            try:
                restart_nodeagent(h)
            except Exception as e:  # noqa: BLE001
                errs.append(f"{h}: {type(e).__name__}: {e}")

        ts = [threading.Thread(target=kick, args=(h,)) for h in pair]
        for t in ts:
            t.start()
        for t in ts:
            t.join(150)
        assert not errs and not any(t.is_alive() for t in ts), f"the concurrent nodeagent restarts: {errs or 'still running after 150 s'}"
        seen = {h: {"boots": [], "cordoned": False, "drained": False, "left": None, "done": False} for h in pair}
        order: list[str] = []      # the VMs in the order their windows opened
        refused: list[str] = []    # "<vm> refused while <other> held its window"
        nudges: dict[str, list[float]] = {h: [] for h in pair}
        # The scenario's window ends (on this runner's clock): a node must
        # have its own window by then; nudges stop there.
        win_end = time.time() + (begin + 120 * 60 - vm_epoch("vm2"))
        misses, end = 0, time.time() + 80 * 60
        while not all(s["done"] for s in seen.values()):
            assert time.time() < end, f"the two reboots didn't finish in 80 min: {seen}, windows in order {order}"
            try:  # a node rebooting may hold the Hub or nodeadm: look again
                ans = nodeadm_hc()
                cordoned = [n["metadata"]["name"] for n in Kj("get", "nodes")["items"] if n["spec"].get("unschedulable")]
                views = {h: hc_view(nodes[h]) for h in pair}
                pod_items = Kj("get", "pods", "-A")["items"] if cordoned else []
            except Exception as e:  # noqa: BLE001
                misses += 1
                assert misses < 60, f"nodeadm / the Hub / the API unreadable for 10 min: {type(e).__name__}: {e}"
                time.sleep(10)
                continue
            misses = 0
            ow = open_windows(ans)
            assert len(ow) <= 1, f"two host-care windows open at once: {ow}"
            assert len(cordoned) <= 1, f"two nodes cordoned at once: {cordoned}"
            for h in pair:
                s, other = seen[h], pair[1 - pair.index(h)]
                if nodes[h] in ow and h not in order:
                    order.append(h)
                if nodes[h] in cordoned and nodes[h] in ow:
                    s["cordoned"] = True
                    if not s["boots"]:  # drained before its boot changes (the drain stays until uncordon)
                        s["left"] = non_daemonset_pods(pod_items, nodes[h])
                        s["drained"] = s["drained"] or not s["left"]
                if nodes[other] in ow and refused_by(views[h].get("status"), nodes[other]) and h not in refused:
                    refused.append(h)
                try:  # unreachable while it reboots
                    b = boot_id(h)
                except Exception:  # noqa: BLE001
                    b = ""
                if b and b != b0[h] and b not in s["boots"]:
                    s["boots"].append(b)
            for h in pair:
                s, other = seen[h], pair[1 - pair.index(h)]
                if s["done"] or not s["boots"]:
                    continue
                last = ((views[h].get("status") or {}).get("reboot") or {}).get("last") or {}
                closed = [w for w in window_entries(ans, nodes[h], t0 - 120) if w.get("off_at")]
                if last.get("result") == "healthy" and e2e_ha.hc_time(last.get("at") or "") >= t0 - 60 and closed and nodes[h] not in ow:
                    s["done"] = True
                    note(f"ha_vm_hostcare_reboot_one_at_a_time: {h} rebooted, healthy, its window closed")
                    ha_whole(f"after {h}'s reboot")
            # R38: the other node, its window not yet opened while this one's
            # is done: a nodeagent restart every 5 min (a run at once that
            # asks again) until its window opens, within the scenario window.
            for h in pair:
                other = pair[1 - pair.index(h)]
                if not seen[other]["done"] or h in order or seen[h]["boots"]:
                    continue
                assert time.time() < win_end, \
                    f"{h}'s window never opened before the scenario's window ended ({len(nudges[h])} nudges)"
                if not nudges[h] or time.time() - nudges[h][-1] >= 300:
                    restart_nodeagent(h)
                    nudges[h].append(time.time())
                    note(f"ha_vm_hostcare_reboot_one_at_a_time: nudge {len(nudges[h])}: {h}'s nodeagent restarted "
                         f"(its window not open yet; {max(0, int(win_end - time.time()))} s of the window left)")
            time.sleep(10)
        assert len(order) == 2, f"windows opened for {order} only"
        winner, loser = order
        assert loser in refused, f"{loser}'s status never showed nodeadm's another_window refusal while {winner} held its window"
        ans = nodeadm_hc()
        for h in pair:
            s = seen[h]
            assert len(s["boots"]) == 1 and boot_id(h) == s["boots"][0], f"{h} booted {len(s['boots'])} times: {s['boots']}"
            assert s["cordoned"], f"{h} was never seen cordoned in its window"
            assert s["drained"], f"{h} was never seen drained (only DaemonSet pods) before its reboot; last seen on it: {s['left']}"
            ws = window_entries(ans, nodes[h], t0 - 120)
            assert len(ws) == 1 and ws[0].get("why") == "window" and ws[0].get("off_at"), f"{h}'s window log: {ws}"
            hub_ws = hc_view(nodes[h]).get("windows") or []
            assert any(w.get("on_at") == ws[0]["on_at"] and w.get("off_at") == ws[0]["off_at"] for w in hub_ws), \
                f"the Hub doesn't show {h}'s window {ws[0]}: {hub_ws}"
        note(f"ha_vm_hostcare_reboot_one_at_a_time: {winner} then {loser}, one window at a time, {loser} refused meanwhile")
    finally:
        for h in pair:
            node_hc(h, "reboot-required-off", timeout=60, check=False)
        hc_back_mode_b()


def backups_vm1() -> tuple[int, int]:
    """(how many, the newest's mtime) under vm1's ~/portcullis/backups."""
    out = vm("vm1", "n=$(ls -1 ~/portcullis/backups 2>/dev/null | wc -l); "
             "t=$(ls -1t ~/portcullis/backups 2>/dev/null | head -1); "
             "echo \"$n $( [ -n \"$t\" ] && stat -c %Y ~/portcullis/backups/\"$t\" || echo 0)\"", timeout=30).split()
    return int(out[0]), int(out[1])


def ha_vm_hostcare_install_host() -> None:
    """vm1 (the install host, holds_core) needs a reboot: a core backup is
    made before its window opens (strictly before nodeadm's on_at), vm1 is
    seen drained (only DaemonSet / mirror pods) before its boot id changes,
    it reboots once in the window, admin's sign-in works again, its status
    ends healthy, the window ends and ha status is whole.

    vm1's reboot also restarts the harness's own services there (Pebble,
    the S3 fake, the fake DNS zone): accepted (ruling R40, M8) only because
    the host-care scenarios run last, after every drill that uses them."""
    needs("hc_on")
    nodes = state["hc_nodes"]
    h, n1 = "vm1", nodes["vm1"]
    hc_ensure_on(h)
    count0, _ = backups_vm1()
    begin, start = window_start(h)
    seq = hc_settings(n1, "C", start, grace=1)
    try:
        announce_then_age([h], nodes, seq)
        wait_for("vm1's window opened", lambda: vm_epoch(h) >= begin + 30, 900, 10)
        t0 = time.time()
        b0 = boot_id(h)
        assert b0, f"{h}'s boot id unreadable"
        restart_nodeagent(h)
        drain = {"drained": False, "left": None}

        def rebooted():
            # M6: drained before the boot id changes (the drain stays until
            # the uncordon after the boot, so a 15 s sample sees it).
            try:
                b = boot_id(h)
            except Exception:  # noqa: BLE001 (unreachable while it reboots)
                b = ""
            if b and b != b0:
                return b
            try:
                node = next((x for x in Kj("get", "nodes")["items"] if x["metadata"]["name"] == n1), None)
                if node and node["spec"].get("unschedulable") and not drain["drained"]:
                    drain["left"] = non_daemonset_pods(Kj("get", "pods", "-A")["items"], n1)
                    drain["drained"] = not drain["left"]
            except Exception:  # noqa: BLE001 (the API may blink while vm1 goes down)
                pass
            return None
        b1 = wait_for(f"{h} rebooted in its window (the backup first)", rebooted, 3600, 15)
        assert drain["drained"], f"{h} was never seen drained (only DaemonSet pods) before its reboot; last seen on it: {drain['left']}"
        back_after_reboot(h, b0)

        def healthy():
            st = hc_view(n1).get("status") or {}
            last = (st.get("reboot") or {}).get("last") or {}
            assert last.get("result") == "healthy" and e2e_ha.hc_time(last.get("at") or "") >= t0 - 60, f"reboot.last {last}"
            ws = [w for w in window_entries(nodeadm_hc(), n1, t0 - 120) if w.get("off_at")]
            assert ws, "vm1's window isn't closed"
            return ws
        ws = wait_for("vm1's status healthy and its window closed", healthy, 1200, 15)
        assert len(ws) == 1 and ws[0].get("why") == "window", f"vm1's window log: {ws}"
        count1, newest = backups_vm1()
        assert count1 > count0, f"no core backup made ({count0} → {count1})"
        assert t0 - 120 <= newest < e2e_ha.hc_time(ws[0]["on_at"]), \
            f"the newest backup ({newest}) isn't from strictly before the window opened ({ws[0]['on_at']})"
        s: Session = state["session"]
        wait_for("admin signs in again after vm1's reboot", s.signin, 600, 15)
        ha_whole("after vm1's reboot")
        assert boot_id(h) == b1, f"{h} booted a second time"
        note("ha_vm_hostcare_install_host: a core backup, then one reboot in the window, healthy, sign-in back")
    finally:
        node_hc(h, "reboot-required-off", timeout=60, check=False)
        hc_back_mode_b()


def ha_vm_hostcare_disable() -> None:
    """./portcullis host disable --all-nodes on vm1: every node reads off with
    no host-care directory, state, config or binary left (U3, P5), nodeadm
    lists none on, and the put-back's compare before final passes on every
    VM (hostcare-end: plan 02's putback, hostcare-prior-check.sh)."""
    needs("hc_on")
    nodes = state["hc_nodes"]
    out = pc("host", "disable", "--all-nodes", "2>&1", timeout=1800)
    note(f"ha_vm_hostcare_disable: {redact(out).strip().splitlines()[-1][:200] if out.strip() else '(no output)'}")
    for h in HC_VMS:
        hc_wait_off(h, 900)
    ans = nodeadm_hc()
    on = [n["node"] for n in ans["nodes"] if n.get("enabled")]
    assert not on, f"nodeadm still lists host care on for {on}"
    for h in HC_VMS:
        assert hc_view(nodes[h]).get("state") == "off", f"the Hub doesn't show {h} off"
    close_nodeadm()
    hc_step("hostcare-end")
    state.pop("hc_on", None)
    note("ha_vm_hostcare_disable: every node off and clean; every VM put back (compare before final identical)")


def needs(*keys: str) -> None:
    missing = [k for k in keys if k not in state]
    assert not missing, f"needs {', '.join(missing)} (an earlier scenario failed)"


def main() -> int:
    part = run_part()
    if part == "hostcare" and not hostcare_wanted():
        print(f"host care: no ha_vm_hostcare_* scenario selected ({scenarios.ENV}): nothing to run", flush=True)
        return 0
    if part != "hostcare":  # the drills' marker: keep-save refuses a host-care run anyway
        write_settled(D, None, "")  # R36-13: never an earlier run's marker
    e2e_ha.SECRET = _hub_secret()  # masked by secret_read
    retarget_api()  # kubectl over an SSH tunnel to a server that answers
    fixtures_ok()
    state["alpine"] = helper_image()
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        state["pw"] = pw

        def signed_in():
            addr = next(a for _, site, a in ingress_public() if site == "main")
            state["session"] = Session(pw, addr)
            assert state["session"].portal_ok(), "admin's session doesn't open the portal"
        check(SETUP_CHECK, signed_in)
        state["setup_ok"] = any(n == SETUP_CHECK and ok for n, ok, _ in results)  # R41 N1: host care needs it

        check("ha_vm_pebble_issue_sni: the front door issues from Pebble; every ingress node serves it by SNI", ha_vm_pebble_issue_sni)
        check("ha_vm_db_upgrade: core PostgreSQL 18 → 19 on CNPG under the sign-in loop; outage bounded to the window, nothing lost", ha_vm_db_upgrade)
        check("ha_vm_same_site_reach: same-site probes don't count; cross-site probers do", ha_vm_same_site_reach)
        check("ha_vm_partition: the minority self-fences, a writer on it fails, checksums equal the majority's", ha_vm_partition)
        check("ha_vm_snr_without_workers: no worker-labelled peers: an isolated agent never resets; with no agent running an isolated server self-fences", ha_vm_snr_without_workers)
        check("ha_vm_power_off: the stateful app runs elsewhere within 5 min of the crash", ha_vm_power_off)
        check("ha_vm_pg_local_api: Postgres talks to its own node's API server; that server's k3s restarts: the primary stays, nothing lost", ha_vm_pg_local_api)
        check("ha_vm_pg_primary_crash: the Postgres primary's node crashes: measured, no commit lost, ≤ 90 s of sign-in failures", ha_vm_pg_primary_crash)
        check("ha_vm_disk_kill: a storage node's disk killed, volumes rebuild, data intact", ha_vm_disk_kill)
        check("ha_vm_disk_full: a storage node's disk filled, Longhorn reports it, volumes healthy", ha_vm_disk_full)
        check("ha_vm_lose_small: the third server lost, quorum holds, sign-in works", ha_vm_lose_small)
        check("ha_vm_rolling_upgrade: a rolling restart under the sign-in loop, ≤ 5 of 300 fail", ha_vm_rolling_upgrade)
        check("ha_vm_maintenance_nodeadm_node: maintenance on nodeadm's own node: one answer, nodeadm moves after it, idempotent", ha_vm_maintenance_nodeadm_node)
        check("ha_vm_maintenance_reboot: a server in maintenance reboots: no fence, sign-in unaffected, off uncordons", ha_vm_maintenance_reboot)
        check("ha_vm_pg_primary_reboot: the Postgres primary's node rebooted cleanly: measured, no commit lost, ≤ 30 s of sign-in failures", ha_vm_pg_primary_reboot)
        check("ha_vm_sentinel_stale: a Sentinel naming the replica leaves the clients' Service, restarts, names the master in 90 s", ha_vm_sentinel_stale)
        check("ha_vm_sessions_master_reboot: the session store master's node rebooted under 60 sign-ins, ≤ 3 fail, one view after", ha_vm_sessions_master_reboot)
        check("ha_vm_sessions_replica_reboot: the session store replica's node rebooted under 60 sign-ins, ≤ 3 fail, one view after", ha_vm_sessions_replica_reboot)
        check("ha_vm_relay_silent_pair: vm2 ↔ vm4's direct path silenced: relayed through a main server, sign-in unaffected, direct again at the retry", ha_vm_relay_silent_pair)
        check("ha_vm_site_uplink_down: edge's uplink lost then main's; the other site keeps serving", ha_vm_site_uplink_down)
        check("ha_vm_site_down: edge powered off, quorum holds, its address removed but never the last", ha_vm_site_down)
        check("ha_vm_nat_relay: vm2, then vm4 too, behind a real NAT: vm2 ↔ vm4 keeps working, sign-in unaffected", ha_vm_nat_relay)
        check("ha_vm_wan_no_flap: the RTT limits plus a 12 s blackout: no node goes NotReady", ha_vm_wan_no_flap)
        check("ha_vm_front_door_node: the front door's own node cut, a new front door leads, failover recovers", ha_vm_front_door_node)
        check("ha_vm_front_door_nodeadm_one_node: the front door and nodeadm on one node, cut", ha_vm_front_door_nodeadm_one_node)
        check("ha_vm_cert_renew_leader_move: the front door's certificate renewed across a Lease move", ha_vm_cert_renew_leader_move)
        check("ha_vm_interrupted_removal: a removal interrupted by a Hub restart resumes cleanly (the agent)", ha_vm_interrupted_removal)
        check("ha_vm_revoke_restarts: revoke an agent then a server; restarts, reboots and credentials all healthy", ha_vm_revoke_restarts)
        check("ha_vm_etcd_remove_member: the revoked server's etcd member removed (the real member list)", ha_vm_etcd_remove_member)
        check("ha_vm_cut_list_at_start: a node that missed a revoke drops the peer at its start, from nodeadm's signed cut list", ha_vm_cut_list_at_start)
        # Host care last (plan 05 Task 7): it reboots nodes; hostcare-begin
        # (in the enable scenario) invalidates keep and freezes every VM.
        check("ha_vm_hostcare_enable: host care on through nodeadm on vm2 / vm3, one binary, the probe, a held unit refused", ha_vm_hostcare_enable)
        check("ha_vm_hostcare_node_off: one node off through the Hub, nothing of host care left on it", ha_vm_hostcare_node_off)
        check("ha_vm_hostcare_reboot_one_at_a_time: two nodes ask in one minute: one window at a time, the other refused", ha_vm_hostcare_reboot_one_at_a_time)
        check("ha_vm_hostcare_install_host: the install host: a core backup first, one reboot in its window, sign-in back", ha_vm_hostcare_install_host)
        check("ha_vm_hostcare_disable: host care off on every node, nothing left, the VMs put back", ha_vm_hostcare_disable)

        if "session" in state:
            state["session"].close()
    if part != "hostcare":
        commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        write_settled(D, SETTLED["last"], commit)
    return e2e_ha.report()


def helper_image() -> str:
    out = vm("vm1", "cd ~/portcullis && bash -c 'source scripts/lib/common.sh >/dev/null 2>&1; printf %s \"$PORTCULLIS_HELPER_IMAGE\"'", check=False)
    assert "@sha256:" in out, f"helper image {out!r}"
    return out.strip()


def _hub_secret() -> str:
    return secret_read("vm1", "grep '^HUB_PROXY_SECRET=' ~/portcullis/.env | cut -d= -f2-").strip()


if __name__ == "__main__":
    sys.exit(main())
