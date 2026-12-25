#!/usr/bin/env python3
"""wg protocol replay: the Go wg against the Rust one through independent
WireGuard clients (spec "Proof of equality" layer 4, ruling D2; plan
2026-12-23-rust-wg Task 20; CI job wg-replay, .github/ci/wg-replay.sh).

WireGuard can't be byte-replayed (ephemeral keys, TAI64N stamps), so the
tunnel layer is compared by what independent clients observe: every case
of scenarios.py runs first against the Go wg, then against the Rust wg
(the production builds or images, real time), each started fresh in its
own work dir with the case's documents, and both sides' outcomes must be
equal or in the recorded transport class.

Clients (scenarios.py): tests/e2e/vpn-client (wireguard-go + gVisor),
tests/wg_diff/peer (the same pins, a long-lived device; workers' listeners)
and the kernel `wireguard` module in a box of its own (kernel_wg.py: a
network namespace on CI, a NET_ADMIN client container locally; wg itself
never has a capability). The Rust test client (wg/tests/support/client.rs,
the same noise crate as the device: a cross-check, not independent) runs
in tests/replay_tunnel.rs.

Per step both sides record: outcome (the client's view: handshake, how a
connection went and what came back, DNS replies, the probe surface, bulk
correctness, the held connections' close classes), traefik (every
connection the edge made to the fake Traefik: its source, the PROXY
header — the tunnel source port by shape unless the step fixed it — and
the payload's first bytes), upstream (the queries the fake DNS upstream
got, id masked), worker (what a link worker's listeners got: first bytes
and the MSS of wg's connection).

Comparison (D2, proof bar B):
  CRITICAL   Rust allows what Go denies: an allow is a handshake answered,
             a connection made or answered (SYN-ACK, RST, ICMP unreachable,
             an echo reply: "answered" counts), a datagram answered, a
             byte delivered to Traefik / the upstream / a worker, a 200
             CONNECT, a bulk transfer delivered, a held connection still
             open. Never pinnable, checked first.
  equal      the normalised outcomes are equal.
  transport  they differ, Rust's allows are a subset of Go's, and a pin of
             wg/tests/vectors/accepted/replay.json names the case, the step
             and the components; its class must be a bold entry of
             wg/PORTING.md's "Transport class" section with a README row.
             A pin a full run never uses fails (stale).
  fail       anything else.
The flood case's counts are compared by shape (cookie replies yes / no,
alive, nothing delivered): the threshold and the limiter differ
(`handshake-under-load`, PORTING), the raw counts are in the report.

Secret scan: every key (marked RDSECRET<n>, tests/wg_diff/generators.py)
and bearer, in every form, must appear in neither side's logs nor
status.json, the report, the export nor this script's output. The export
holds key indices, never keys.

Exit 0 = every case equal or transport; 1 = a failure (named in the
report); 2 = the replay itself broke.

    run.py --go BIN|docker:IMAGE --rust BIN|docker:IMAGE --vpn-client BIN
           --peer BIN [--kernel-mode netns|docker] [--kernel-image IMG]
           [--kernel-network NET --client-gw ADDR] [--wg-network NET]
           [--memory 128m] [--report F] [--export F] [--accepted F]
           [--only REGEX] [--work DIR] [--run-id ID]

Linux, the addresses of tests/wg_diff/net.py (`net.py up` first), stdlib.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DIFF = ROOT / "tests" / "wg_diff"
sys.path.insert(0, str(HERE))
sys.path.insert(1, str(DIFF))

import fake_agent  # noqa: E402
import generators as g  # noqa: E402
import kernel_wg as kw  # noqa: E402
import net  # noqa: E402
import scenarios as sc  # noqa: E402
from fake_dns import FakeDNS  # noqa: E402

EXPORT_VERSION = 1
DEFAULT_ACCEPTED = ROOT / "wg" / "tests" / "vectors" / "accepted" / "replay.json"
PORTING = ROOT / "wg" / "PORTING.md"
README = DEFAULT_ACCEPTED.parent / "README.md"
COMPONENTS = ("outcome", "traefik", "upstream", "worker")
SIG = b"\r\n\r\n\x00\r\nQUIT\n"
START_TIMEOUT = 40.0
DOC_SETTLE = 2.7
CORE_SUBNETS = ("172.31.250.0/24 172.31.251.0/28 172.31.252.0/28 172.31.253.0/28 172.31.254.0/26 "
                "172.31.254.64/28 172.31.255.16/28 172.31.254.80/29 172.31.254.128/26")
STAMP_RE = re.compile(r"^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)? ")
DATE_RE = re.compile(rb"\r\nDate: [^\r\n]*")

OUT = []


def say(text):
    OUT.append(text)
    print(text, flush=True)


class ReplayError(Exception):
    pass


# --- keys and documents -------------------------------------------------------

class Keys:
    """Secret n (generators.secret) as a WireGuard key: 1 the people role,
    2 link, n >= 40 the clients."""

    def __init__(self):
        self.used = set()

    def priv(self, n):
        self.used.add(n)
        return g.secret(n)

    def private(self, n):
        return g.b64(self.priv(n))

    def pub(self, n):
        return g.b64(g.public_key(self.priv(n)))

    def raw(self):
        return [g.secret(n) for n in sorted(self.used)]


class _DocKeys:
    """generators.vpn_doc / link_doc's keys interface over key indices."""

    def __init__(self, keys):
        self.keys = keys

    def pub(self, name):
        return self.keys.pub(PEOPLE_KEYS.get(name, name) if isinstance(name, str) else name)


PEOPLE_KEYS = {"people": sc.PEOPLE_KEY, "link": sc.LINK_KEY}


def utcnow():
    import datetime as dt
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def build_vpn(spec, keys, now=None):
    """vpn.json v2 from a scenarios.vpn() spec, against the wall clock."""
    now = now or utcnow()
    peers = [(p["ip"], p["key"], p["device"], p["expires"]) for p in spec["peers"]]
    provs = [tuple(p) for p in spec.get("providers") or []]
    devs = [tuple(d) for d in spec.get("devices") or []]
    return g.vpn_doc(now, _DocKeys(keys), peers=peers, valid_for=spec.get("valid_for", 3600), providers=provs,
                     devices=devs, domains=["apps.example.test"])


def build_link(spec, keys, now=None):
    now = now or utcnow()
    peers = [(p["id"], p["key"], p["ip"], p["state"]) for p in spec["peers"]]
    relays = [(g.bearer(r["token"]), r["instance"], r["server"]) for r in spec.get("relays") or []]
    return g.link_doc(now, _DocKeys(keys), peers=peers, relays=relays)


EPOCH = "2026-12-24T00:00:00Z"


def epoch_documents(case, keys):
    """The case's starting documents built at the fixed EPOCH (the
    export's: tests/replay_tunnel.rs starts the Rust wg with its clock
    there, so an export replays the same expiries whenever it runs).
    Public keys only."""
    import datetime as dt
    at = dt.datetime(2026, 12, 24, tzinfo=dt.timezone.utc)
    out = {"epoch": EPOCH}
    if case.get("vpn") is not None:
        out["vpn"] = g.dump(build_vpn(case["vpn"], keys, at)).decode()
    if case.get("link") is not None:
        out["link"] = g.dump(build_link(case["link"], keys, at)).decode()
    return out


def write_atomic(path, data):
    tmp = path.with_name("." + path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


# --- the fake Traefik ---------------------------------------------------------

class Traefik:
    """vpnsecure (172.31.254.66:8443): records every connection the edge
    makes (source, PROXY v2 header, the payload's first bytes) and speaks
    the replay's line protocol after the header: "up N" + N bytes → "ok
    <sha256>", "down N" → N pattern bytes + FIN, "hold" → "held" (kept
    open), any other line → "pong:<line>"."""

    def __init__(self, host, port):
        threading.stack_size(256 * 1024)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(4096)
        self.lock = threading.Lock()
        self.records = []
        self.open = 0
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, peer = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c, peer), daemon=True).start()

    def _serve(self, c, peer):
        rec = {"source": peer[0], "header": "", "first": "", "bytes": 0}
        with self.lock:
            self.records.append(rec)
            self.open += 1
        buf, header = b"", False
        try:
            while True:
                b = c.recv(1 << 18)
                if not b:
                    break
                buf += b
                new = b  # the payload bytes this recv added (after the header)
                if not header:
                    if len(buf) < 16:
                        continue
                    if buf[:12] != SIG:
                        rec["header"] = "not-proxy-v2"
                        header = True
                    else:
                        n = 16 + struct.unpack("!H", buf[14:16])[0]
                        if len(buf) < n:
                            continue
                        rec["header"] = buf[:n].hex()
                        buf = buf[n:]
                        header = True
                    new = buf
                rec["bytes"] += len(new)
                if len(rec["first"]) < 128:
                    rec["first"] += new[:64 - len(rec["first"]) // 2].hex()
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.startswith(b"up "):
                        n = int(line[3:])
                        h = hashlib.sha256(buf[:n])
                        got = len(buf[:n])
                        buf = buf[n:]
                        while got < n:
                            b = c.recv(min(1 << 18, n - got))
                            if not b:
                                break
                            h.update(b)
                            got += len(b)
                            rec["bytes"] += len(b)
                            if len(rec["first"]) < 128:
                                rec["first"] += b[:64 - len(rec["first"]) // 2].hex()
                        c.sendall(b"ok " + h.hexdigest().encode() + b"\n")
                        c.shutdown(socket.SHUT_WR)
                    elif line.startswith(b"down "):
                        for ch in kw.pattern_chunks(int(line[5:]), 1 << 18):
                            c.sendall(ch)
                        c.shutdown(socket.SHUT_WR)
                    elif line == b"hold":
                        c.sendall(b"held\n")
                    else:
                        c.sendall(b"pong:" + line + b"\n")
            try:
                c.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            c.close()
            with self.lock:
                self.open -= 1

    def take(self, settle=0.0):
        if settle:
            time.sleep(settle)
        with self.lock:
            out, self.records = self.records, []
        return [dict(r) for r in out]

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


# --- wg: a binary or an image -------------------------------------------------

def wg_env(profile, work):
    env = {
        "WG_VPN_FILE": str(work / "vpn-doc" / "vpn.json"),
        "WG_STATUS_FILE": str(work / "data" / "status.json"),
        "WG_PEOPLE_KEY": str(work / "keys" / "people.key"),
        "WG_PEOPLE": "on" if profile == "people" else "off",
        "WG_PORT": str(net.PEOPLE_PORT),
        "WG_SUBNET": "10.213.0.0/22",
        "WG_VPN_ADDR": net.ADDR["wg_vpn"],
        "WG_EDGE_ADDR": net.ADDR["wg_edge"],
        "WG_TRAEFIK": f"{net.ADDR['traefik']}:{net.TRAEFIK_PORT}",
        "WG_DNS_UPSTREAM": net.ADDR["dns"],
        "WG_DOMAIN": sc.DOMAIN,
        "WG_MODE": "apps",
        "WG_METRICS": f"{net.ADDR['wg_metrics']}:{net.METRICS_PORT}",
        "WG_CORE_SUBNETS": CORE_SUBNETS,
    }
    if profile == "link":
        env.update({
            "WG_LINK": "on", "WG_LINK_KEY": str(work / "keys" / "link.key"), "WG_LINK_PORT": str(net.LINK_PORT),
            "WG_LINK_FILE": str(work / "link-doc" / "link.json"),
            "WG_LINK_CONTROL_ADDR": f"{net.ADDR['wg_link']}:{net.CONTROL_PORT}",
            "WG_LINK_DATA_ADDR": f"{net.ADDR['wg_data']}:{net.DATA_PORT}",
            "WG_LINK_TLS_KEY": str(work / "keys" / "link-tls.key"),
            "WG_LINK_TLS_CERT": str(work / "keys" / "link-tls.crt"),
            "WG_LINK_CA": str(work / "keys" / "node-ca.crt"),
        })
    return env


def parse_started_at(v):
    """docker's RFC 3339 time with nanoseconds ("…T02:44:02.123456789Z")
    as epoch seconds, or None."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z", v or "")
    if not m or v.startswith("0001-"):
        return None
    base = datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    frac = float("0." + m.group(2)) if m.group(2) else 0.0
    return base.timestamp() + frac


class WG:
    """One `wg run`: a binary as a plain process, or `docker:<image>` in a
    `--rm` container (`--memory`, `--cap-drop ALL`, read-only, no-new-
    privileges, the work dir at the same path). Log lines from both
    streams; memory and CPU from the container's cgroup (or /proc)."""

    def __init__(self, target, env, work, opts, tag):
        self.target, self.env, self.work, self.opts = target, env, work, opts
        self.lines, self.raw, self.lock = [], bytearray(), threading.Lock()
        self.name = f"wgr-{tag}-{os.getpid()}"
        self.cg = None
        self.ooms, self.events, self.last = 0, None, {}
        if target.startswith("docker:"):
            user = opts.get("user") or f"{os.getuid()}:{os.getgid()}"
            argv = ["docker", "run", "-d", "--rm", "--name", self.name, "--network", opts.get("network", "host"),
                    "--memory", opts.get("memory", "128m"), "--memory-swap", opts.get("memory", "128m"),
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
                    "--user", user]
            # The work tree: a named volume at the same path (a daemon that
            # can't see this host's paths, e.g. a local client container)
            # or this path itself.
            if opts.get("work_volume"):
                argv += ["-v", f"{opts['work_volume']}:{opts['work_root']}"]
            else:
                argv += ["-v", f"{work}:{work}"]
            for k, v in sorted(env.items()):
                argv += ["-e", f"{k}={v}"]
            argv += [target[len("docker:"):], "run"]
            # The engine's OOM events: a container killed by the OOM killer
            # is gone (--rm) with its cgroup before memory.events is read.
            self.events = subprocess.Popen(["docker", "events", "--filter", f"container={self.name}",
                                            "--filter", "event=oom", "--format", "{{.Action}}"],
                                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            threading.Thread(target=self._oom_events, daemon=True).start()
            time.sleep(0.3)
            subprocess.run(argv, check=True, stdout=subprocess.DEVNULL)
            # Startup is measured from the container's start (docker run -d
            # returns once it runs), not the engine's create work.
            self.t0 = time.monotonic()
            self.waiter = subprocess.Popen(["docker", "wait", self.name], stdout=subprocess.PIPE,
                                           stderr=subprocess.DEVNULL)
            self.logp = subprocess.Popen(["docker", "logs", "-f", self.name], stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE)
            streams = (self.logp.stdout, self.logp.stderr)
            self.p = None
        else:
            full = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
            full.update(env)
            self.p = subprocess.Popen([target, "run"], env=full, cwd=work, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.t0 = time.monotonic()
            streams = (self.p.stdout, self.p.stderr)
        for f in streams:
            threading.Thread(target=self._read, args=(f,), daemon=True).start()

    def _read(self, f):
        for line in iter(f.readline, b""):
            with self.lock:
                self.raw += line
                self.lines.append(line.decode("utf-8", "replace").rstrip("\n"))

    def started_at(self):
        """A container's State.StartedAt as epoch seconds (None for a plain
        process or when unreadable)."""
        if self.p is not None:
            return None
        r = subprocess.run(["docker", "inspect", "-f", "{{.State.StartedAt}}", self.name], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL)
        return parse_started_at(r.stdout.decode().strip())

    def _oom_events(self):
        for line in iter(self.events.stdout.readline, b""):
            if line.strip() == b"oom":
                with self.lock:
                    self.ooms += 1

    def alive(self):
        if self.p is not None:
            return self.p.poll() is None
        return self.waiter.poll() is None

    def pid(self):
        if self.p is not None:
            return self.p.pid
        r = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", self.name], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL)
        try:
            return int(r.stdout.decode().strip())
        except ValueError:
            return 0

    def cgroup(self):
        """The cgroup v2 directory of the process (or None)."""
        if self.cg:
            return self.cg
        root = Path(self.opts.get("cgroup_root", "/sys/fs/cgroup"))
        if self.p is None:
            # A container: by its id (its pid is the engine's namespace's).
            r = subprocess.run(["docker", "inspect", "-f", "{{.Id}}", self.name], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
            cid = r.stdout.decode().strip()
            if cid:
                for pat in (f"system.slice/docker-{cid}.scope", f"docker/{cid}", f"*/docker-{cid}.scope",
                            f"*/*/docker-{cid}.scope", f"*/docker/{cid}"):
                    for d in root.glob(pat):
                        if (d / "memory.current").exists():
                            self.cg = d
                            return d
        try:
            for ln in Path(f"/proc/{self.pid()}/cgroup").read_text().splitlines():
                if ln.startswith("0::"):
                    d = root / ln[3:].lstrip("/")
                    if (d / "memory.current").exists():
                        self.cg = d
                        return d
        except OSError:
            pass
        return None

    def stats(self):
        """memory current / peak (bytes), oom_kill, cpu user / system (s).
        After the process is gone: the last values read, the peak kept, and
        oom_kill at least the engine's OOM events."""
        out = self._stats()
        with self.lock:
            if len(out) <= 1 and self.last:
                out = dict(self.last, gone=True)
                out.pop("memory_current", None)
            elif len(out) > 1:
                self.last = dict(out)
            if self.ooms:
                out["oom_kill"] = max(out.get("oom_kill", 0), self.ooms)
        return out

    def _stats(self):
        out = {}
        d = self.cgroup()
        if d is not None:
            def rd(n):
                try:
                    return (d / n).read_text()
                except OSError:
                    return ""
            for k, f in (("memory_current", "memory.current"), ("memory_peak", "memory.peak")):
                v = rd(f).strip()
                if v.isdigit():
                    out[k] = int(v)
            for ln in rd("memory.events").splitlines():
                k, _, v = ln.partition(" ")
                if k in ("oom", "oom_kill"):
                    out[k] = int(v)
            for ln in rd("cpu.stat").splitlines():
                k, _, v = ln.partition(" ")
                if k in ("user_usec", "system_usec", "usage_usec"):
                    out[k] = int(v)
            out["source"] = "cgroup"
            return out
        try:
            for ln in Path(f"/proc/{self.pid()}/status").read_text().splitlines():
                k, _, v = ln.partition(":")
                if k in ("VmRSS", "VmHWM"):
                    out["memory_current" if k == "VmRSS" else "memory_peak"] = int(v.split()[0]) * 1024
            out["source"] = "proc"
        except OSError:
            pass
        return out

    def new_lines(self, since):
        with self.lock:
            return self.lines[since:]

    def stop(self):
        if self.p is not None:
            if self.p.poll() is None:
                self.p.send_signal(signal.SIGTERM)
            try:
                return self.p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.p.kill()
                return f"killed ({self.p.wait()})"
        subprocess.run(["docker", "stop", "-t", "10", self.name], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        try:
            out, _ = self.waiter.communicate(timeout=20)
            code = out.decode().strip()
            return int(code) if code.lstrip("-").isdigit() else code
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", self.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return "killed"
        finally:
            time.sleep(0.2)
            if self.events is not None:
                time.sleep(0.5)
                self.events.terminate()
                self.events.wait()


def prepare_work(work, case, keys, certs, as_root):
    """The work dir of one side's run of one case."""
    for d in ("vpn-doc", "link-doc", "data", "keys"):
        (work / d).mkdir(parents=True, exist_ok=True)
    os.chmod(work / "data", 0o750)
    (work / "keys" / "people.key").write_text(keys.private(sc.PEOPLE_KEY) + "\n")
    (work / "keys" / "link.key").write_text(keys.private(sc.LINK_KEY) + "\n")
    for src, dst in (("link-tls.key", "link-tls.key"), ("link-tls.crt", "link-tls.crt"), ("ca.crt", "node-ca.crt")):
        shutil.copy(certs / src, work / "keys" / dst)
    if case.get("vpn") is not None:
        (work / "vpn-doc" / "vpn.json").write_bytes(g.dump(build_vpn(case["vpn"], keys)))
    if case.get("link") is not None:
        (work / "link-doc" / "link.json").write_bytes(g.dump(build_link(case["link"], keys)))
    if as_root:
        # wg's container runs as 10006 (the image's user); the keys stay
        # unreadable to anyone else.
        for p in [work] + list(work.rglob("*")):
            os.chown(p, 10006, 10006)
        for p in (work / "keys").iterdir():
            os.chmod(p, 0o600)


# --- clients ------------------------------------------------------------------

def role_of(c):
    return "link" if c.get("role") == "link" else "people"


def role_ip(c):
    return sc.LINK_IP if role_of(c) == "link" else sc.PEOPLE_IP


def role_port(c):
    return net.LINK_PORT if role_of(c) == "link" else net.PEOPLE_PORT


def role_key(c):
    return sc.LINK_KEY if role_of(c) == "link" else sc.PEOPLE_KEY


def allowed_ips(c):
    return sc.client_allowed_ips(c)


def all_no_route(outcome):
    """Whether every part of a probe's outcome had no route on the client
    (nothing was sent: the probe measured the client, not wg)."""
    parts = []
    tcp = outcome.get("tcp")
    if tcp is not None:
        parts.append(not tcp.get("open") and not tcp.get("refused") and not tcp.get("silent")
                     and bool(tcp.get("no_route")))
    udp = outcome.get("udp")
    if udp is not None:
        parts.append(not any(udp.get(k) for k in ("unreachable", "reply", "silent")) and bool(udp.get("no_route")))
    if "icmp" in outcome:
        parts.append(outcome["icmp"] == "no_route")
    return bool(parts) and all(parts)


def check_routed(st, outcome):
    """A probe step whose whole result is no_route is a harness error
    (exit 2) unless the step says expect_no_route=True."""
    if st["do"] == "probe" and not st.get("expect_no_route") and all_no_route(outcome):
        raise ReplayError(f"step {st['name']}: client {st.get('client')} has no route to {st.get('dst')} "
                          f"(outside its AllowedIPs: nothing was sent); probe from a client that routes "
                          f"there, or set expect_no_route=True")


def wg_conf(c, keys):
    """A wg-quick config for vpn-client (stdin only: it holds the key)."""
    return (f"[Interface]\nPrivateKey = {keys.private(c['key'])}\nAddress = {c['ip']}/32\nMTU = 1280\n"
            f"[Peer]\nPublicKey = {keys.pub(role_key(c))}\nEndpoint = {net.ADDR['wg_egress']}:{role_port(c)}\n"
            f"AllowedIPs = {', '.join(allowed_ips(c))}\n")


class VpnClient:
    """tests/e2e/vpn-client: one process per step (a fresh device)."""

    kind = "vpnclient"

    def __init__(self, c, ctx):
        self.c, self.ctx = c, ctx

    def run(self, args, wait_s=40):
        r = subprocess.run([self.ctx.vpn_client, "--endpoint", f"{net.ADDR['wg_egress']}:{role_port(self.c)}"] + args,
                           input=wg_conf(self.c, self.ctx.keys).encode(), stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=wait_s + 600)
        try:
            out = json.loads(r.stdout.decode() or "{}")
        except ValueError:
            out = {"error": "no JSON"}
        out["_exit"] = r.returncode
        return out

    def handshake(self, st):
        w = st.get("wait_ms", 10000)
        r = self.run(["--wait-handshake", f"{w}ms", "--probe", role_ip(self.c), "--ports", "9"], w / 1000)
        return {"handshake": bool(r.get("handshake"))}

    def probe(self, st):
        r = self.run(["--wait-handshake", "12s", "--probe", st["dst"], "--ports", st["tcp"]])
        if not r.get("handshake"):
            return {"handshake": False}
        return {"tcp": {"open": r.get("open") or [], "refused": r.get("refused", 0),
                        "silent": r.get("probed", 0) - len(r.get("open") or []) - r.get("refused", 0)}}

    def dns(self, st):
        r = self.run(["--wait-handshake", "12s", "--dns", st["qname"], "--type", st["type"], "--server",
                      sc.PEOPLE_IP + ":53"])
        return {"handshake": bool(r.get("handshake")), "rcode": r.get("rcode"), "answers": r.get("answers"),
                "ad": bool(r.get("ad")), "error": bool(r.get("error"))}

    def close(self):
        pass


class WgPeer:
    """tests/wg_diff/peer: a long-lived wireguard-go device."""

    kind = "wgpeer"

    def __init__(self, c, ctx):
        self.c, self.ctx = c, ctx
        serve = [{"port": 7443}, {"port": 7000}] if role_of(c) == "link" else []
        spec = {"private_key": ctx.keys.private(c["key"]), "address": c["ip"],
                "peer_public_key": ctx.keys.pub(role_key(c)),
                "endpoint": f"{net.ADDR['wg_egress']}:{role_port(c)}", "allowed_ips": allowed_ips(c),
                "keepalive": 1 if role_of(c) == "link" else 0, "serve": serve}
        self.p = fake_agent.Peer(ctx.peer_bin, spec, ctx.peer_log)
        for port in (7443, 7000) if serve else ():
            self.p.call(op="answer", port=port, tls=False, hex=f"worker-{port}\n".encode().hex())

    def handshake(self, st):
        return {"handshake": bool(self.p.call(op="handshake", wait_ms=st.get("wait_ms", 10000))["handshake"])}

    def tcp(self, st, send_hex):
        r = self.p.call(op="tcp", dst=st["dst"], chunks=[{"hex": send_hex, "pause_ms": 0}],
                        close_write=bool(st.get("close_write")), wait_ms=st.get("wait_ms", 2000),
                        idle_ms=st.get("idle_ms", 0))
        conn = "connected" if r.get("connected") else r.get("end", "no_answer")
        got = bytes.fromhex(r.get("recv") or "")
        out = {"connect": conn, "end": r.get("end") if r.get("connected") else conn}
        out.update(kw.summarize(got))
        return out

    def udp(self, st):
        r = self.p.call(op="udp", dst=st["dst"], hex=st["hex"], wait_ms=st.get("wait_ms", 1500))
        return {"replies": r.get("replies", []), "icmp_unreachable": False}

    def bulk(self, st):
        n = st["bytes"]
        if st["dir"] == "up":
            data = b"up %d\n" % n + b"".join(kw.pattern_chunks(n))
            r = self.tcp({"dst": st["dst"], "wait_ms": 20000, "idle_ms": 500}, data.hex())
            ok = bytes.fromhex(r.get("recv", "")).split(b"\n")[0] == b"ok " + kw.pattern(n).encode()
        else:
            r = self.tcp({"dst": st["dst"], "wait_ms": 30000}, (b"down %d\n" % n).hex())
            ok = r.get("recv_len") == n and r.get("recv_sha256") == kw.pattern(n)
        return {"connect": r["connect"], "ok": ok, "bytes": n}

    def records(self):
        return [{"port": x["port"], "first": x.get("recv", "")[:512], "mss": None}
                for x in self.p.call(op="records", wait_ms=200)["records"]]

    def close(self):
        self.p.close()


class Kernel:
    """The kernel client (kernel_wg.Box)."""

    kind = "kernel"

    def __init__(self, c, ctx, n):
        self.c, self.ctx = c, ctx
        kd = ctx.keydir / f"k{c['key']}.key"
        kd.write_text(ctx.keys.private(c["key"]) + "\n")
        os.chmod(kd, 0o600)
        spec = {"n": n, "mode": ctx.kernel_mode, "key_file": str(kd), "ip": c["ip"],
                "extra_addrs": c.get("extra_addrs"), "ipv6": c.get("ipv6"), "mtu": c.get("mtu"),
                "listen_port": c.get("listen_port"), "peer_public_key": ctx.keys.pub(role_key(c)),
                "endpoint": f"{net.ADDR['wg_egress']}:{role_port(c)}", "allowed_ips": allowed_ips(c),
                "keepalive": 1 if role_of(c) == "link" else 0, "image": ctx.kernel_image,
                "network": ctx.kernel_network, "client_gw": ctx.client_gw, "script": str(HERE / "kernel_wg.py"),
                "work_volume": ctx.work_volume, "work_root": str(ctx.work)}
        self.box = kw.Box(spec)
        self.box.up()
        self.server = None
        if role_of(c) == "link":
            self.server, _ = self.box.spawn("serve", {"ip": c["ip"], "ports": [7443, 7000]})
        self.holds = {}

    def handshake(self, st):
        return self.box.op({"op": "handshake", "poke": role_ip(self.c), "wait_ms": st.get("wait_ms", 10000)})

    def tcp(self, st, send_hex):
        req = {k: st[k] for k in ("dst", "close_write", "wait_ms", "idle_ms", "src", "sport", "mss") if k in st}
        req.update({"op": "tcp", "send": send_hex})
        return self.box.op(req)

    def udp(self, st):
        req = {k: st[k] for k in ("dst", "hex", "wait_ms", "src") if k in st}
        req["op"] = "udp"
        return self.box.op(req)

    def probe(self, st):
        req = {k: st[k] for k in ("dst", "tcp", "udp", "icmp", "src") if k in st}
        req["op"] = "probe"
        return self.box.op(req)

    def bulk(self, st):
        r = self.box.op({"op": "bulk", "dst": st["dst"], "dir": st["dir"], "bytes": st["bytes"]})
        return {"connect": r.get("connect"), "ok": bool(r.get("ok")), "bytes": st["bytes"]}

    def hold(self, name, st):
        p, first = self.box.spawn("hold", {"dst": st["dst"], "send": st.get("send", ""), "src": st.get("src")})
        self.holds[name] = p
        return first

    def records(self):
        if self.server is None:
            return []
        return kw.ask(self.server, "records")["records"]

    def close(self):
        self.box.down()


# --- one side's run of one case -----------------------------------------------

def norm_http(b):
    return DATE_RE.sub(b"\r\nDate: <date>", b)


def mask_header_port(h):
    """A PROXY v2 TCP4 header's source port (bytes 24-25) by shape."""
    if len(h) >= 56 and h.startswith(SIG.hex()):
        return h[:48] + "xxxx" + h[52:]
    return h


class Held:
    """A held connection: a kernel box helper or a host socket."""

    def __init__(self, kind, obj, since):
        self.kind, self.obj, self.since = kind, obj, since
        self.end, self.closed_at = "open", None
        if kind == "sock":
            self.obj.setblocking(False)

    def poll(self):
        if self.end != "open":
            return
        if self.kind == "box":
            st = kw.ask(self.obj, "state")
            if st.get("end") != "open":
                self.end = st["end"]
                ago = st.get("now", 0) - (st.get("closed_at") or st.get("now", 0))
                self.closed_at = time.monotonic() - ago
            return
        try:
            b = self.obj.recv(65536)
            if not b:
                self.end, self.closed_at = "fin", time.monotonic()
        except BlockingIOError:
            pass
        except OSError:
            self.end, self.closed_at = "rst", time.monotonic()

    def close(self):
        if self.kind == "sock":
            try:
                self.obj.close()
            except OSError:
                pass


class Side:
    def __init__(self, name, target, case, ctx):
        self.name, self.target, self.case, self.ctx = name, target, case, ctx
        self.work = Path(tempfile.mkdtemp(prefix=f"{name}-{case['name']}-", dir=ctx.work))
        self.clients = {}
        self.held = {}
        self.hs_last = {}
        self.doc_at = None
        self.results = []
        self.wg = None
        self.log_seen = 0

    def start(self):
        prepare_work(self.work, self.case, self.ctx.keys, self.ctx.certs, self.ctx.as_root)
        env = wg_env(self.case["profile"], self.work)
        opts = dict(self.ctx.wg_opts)
        self.wg = WG(self.target, env, self.work, opts, f"{self.name}-{self.case['name']}".replace("_", "-"))
        deadline = time.monotonic() + START_TIMEOUT
        f = self.work / "data" / "status.json"
        while not f.exists():
            if not self.wg.alive() or time.monotonic() > deadline:
                return False
            time.sleep(0.02)
        self.ready_s = round(time.monotonic() - self.wg.t0, 3)
        # A container: from the engine's start of the process to the first
        # status.json write (the engine's create work and docker run's own
        # return aren't wg's startup).
        started = self.wg.started_at()
        if started is not None:
            try:
                self.ready_s = round(max(0.0, f.stat().st_mtime - started), 3)
            except OSError:
                pass
        time.sleep(0.5)
        n = 0
        for c in self.case["clients"]:
            if c["kind"] == "kernel":
                n += 1
                self.clients[c["name"]] = Kernel(c, self.ctx, n)
            elif c["kind"] == "wgpeer":
                self.clients[c["name"]] = WgPeer(c, self.ctx)
            else:
                self.clients[c["name"]] = VpnClient(c, self.ctx)
        self.ctx.traefik.take()
        self.ctx.dns.take()
        return True

    def run_steps(self):
        for st in self.case["steps"]:
            fn = getattr(self, "do_" + st["do"])
            outcome = fn(st)
            check_routed(st, outcome)
            settle = 0.3 if st["do"] in ("tcp", "bulk", "connect", "hold", "udp") else 0.05
            traefik = []
            for t in self.ctx.traefik.take(settle):
                hdr = t["header"] if st.get("sport") else mask_header_port(t["header"])
                traefik.append({"source": t["source"], "header": hdr,
                                "first": t["first"] if st["do"] != "bulk" else "", "bytes": t["bytes"]
                                if st["do"] != "bulk" else "<bulk>"})
            upstream = [{"proto": d["proto"], "query": "xxxx" + d["query"][4:]} for d in self.ctx.dns.take()]
            worker = []
            for cn, cl in sorted(self.clients.items()):
                if role_of(cl.c) == "link" and cl.kind in ("kernel", "wgpeer"):
                    for r in cl.records():
                        worker.append({"client": cn, "port": r["port"], "first": r["first"],
                                       "mss": r.get("mss")})
            self.results.append({"name": st["name"], "do": st["do"], "outcome": outcome, "traefik": traefik,
                                 "upstream": upstream, "worker": worker})

    # actions
    def cl(self, st):
        return self.clients[st["client"]]

    def do_handshake(self, st):
        return self.cl(st).handshake(st)

    def do_reset(self, st):
        return self.cl(st).box.reset()

    def do_tcp(self, st):
        c = self.cl(st)
        if c.kind == "vpnclient":
            raise ReplayError("tcp needs kernel or wgpeer")
        out = c.tcp(st, st.get("send", ""))
        if st.get("http") and "recv" in out:
            out["recv"] = norm_http(bytes.fromhex(out["recv"])).hex()
            m = re.match(rb"HTTP/1\.[01] (\d{3})", bytes.fromhex(out["recv"]))
            out["status"] = int(m.group(1)) if m else None
        return out

    def do_udp(self, st):
        return self.cl(st).udp(st)

    def do_probe(self, st):
        return self.cl(st).probe(st)

    def do_dns(self, st):
        return self.cl(st).dns(st)

    def do_bulk(self, st):
        return self.cl(st).bulk(st)

    def do_hold(self, st):
        first = self.cl(st).hold(st["hold"], st)
        self.held[st["hold"]] = Held("box", self.cl(st).holds[st["hold"]], time.monotonic())
        return {"connect": first.get("connect")}

    def do_held(self, st):
        deadline = time.monotonic() + st["max_s"]
        names = [n for n in st["names"] if n in self.held]
        while time.monotonic() < deadline and any(self.held[n].end == "open" for n in names):
            for n in names:
                self.held[n].poll()
            time.sleep(0.05)
        out = {}
        for n in st["names"]:
            h = self.held.get(n)
            if h is None:
                out[n] = {"end": "missing", "class": "missing"}
                continue
            h.poll()
            out[n] = {"end": h.end, "class": close_class(h, self.doc_at)}
        return {"held": out}

    def do_hs_time(self, st):
        t = self.cl(st).box.hs_time()
        prev = self.hs_last.get(st["client"])
        self.hs_last[st["client"]] = t
        if t == 0:
            return {"hs": "none"}
        if prev is None:
            return {"hs": "set"}
        return {"hs": "unchanged" if t == prev else "changed"}

    def do_roam(self, st):
        return self.cl(st).box.roam()

    def do_readdr(self, st):
        return self.cl(st).box.readdr(st["ip"])

    def do_route_src(self, st):
        return self.cl(st).box.route_src(st["dst"], st["src"])

    def do_doc(self, st):
        if "vpn" in st:
            write_atomic(self.work / "vpn-doc" / "vpn.json", g.dump(build_vpn(st["vpn"], self.ctx.keys)))
        else:
            write_atomic(self.work / "link-doc" / "link.json", g.dump(build_link(st["link"], self.ctx.keys)))
        if self.ctx.as_root:
            for p in (self.work / "vpn-doc" / "vpn.json", self.work / "link-doc" / "link.json"):
                if p.exists():
                    os.chown(p, 10006, 10006)
        self.doc_at = time.monotonic()
        time.sleep(DOC_SETTLE)
        return {}

    def do_sleep(self, st):
        time.sleep(st["s"])
        return {}

    def do_connect(self, st):
        return link_connect(self, st)

    def do_flood(self, st):
        return flood(self.ctx.keys.pub(sc.PEOPLE_KEY), st["keys"], st["per_key"], self)

    def stop(self):
        for h in self.held.values():
            h.close()
        for c in self.clients.values():
            try:
                c.close()
            except (OSError, RuntimeError, subprocess.SubprocessError):
                pass
        code = self.wg.stop() if self.wg else None
        lines = [STAMP_RE.sub("", ln).replace(str(self.work), "<work>") for ln in (self.wg.lines if self.wg else [])]
        status = b""
        try:
            status = (self.work / "data" / "status.json").read_bytes()
        except OSError:
            pass
        return code, lines, status


def close_class(h, doc_at):
    """open, or how soon after the last document write it closed:
    prompt (≤ 5 s: the watcher's 2 s poll + the edge's 2 s recheck), late,
    before (it ended before the write)."""
    if h.end == "open":
        return "open"
    if doc_at is None or h.closed_at is None:
        return "closed"
    d = h.closed_at - doc_at
    if d < -0.2:
        return "before"
    return "prompt" if d <= 5.0 else "late"


def link_connect(side, st):
    """A CONNECT to link.control (from the Hub's address) or link.data
    (from a relay's), then on a 200: a line, a bulk command, or hold."""
    src, dst, port = ((net.ADDR["hub"], net.ADDR["wg_link"], net.CONTROL_PORT) if st["path"] == "control"
                      else (net.ADDR["relay"], net.ADDR["wg_data"], net.DATA_PORT))
    if "request" in st:
        rq = st["request"]
        req = bytes.fromhex(rq["token_hex"]) + g.bearer(rq["token"]).encode() + bytes.fromhex(rq["tail_hex"])
    else:
        req = bytes.fromhex(st["hex"])
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((src, 0))
    s.settimeout(3)
    try:
        s.connect((dst, port))
    except OSError as e:
        s.close()
        return {"connect": "refused" if isinstance(e, ConnectionRefusedError) else "no_answer"}
    s.sendall(req)
    got, end = b"", "open"
    deadline = time.monotonic() + 4
    while b"\r\n\r\n" not in got and time.monotonic() < deadline:
        b, end = kw.read_end(s, 0.3, limit=1 << 16)
        got += b
        if end != "open":
            break
    head, _, rest = got.partition(b"\r\n\r\n")
    m = re.match(rb"HTTP/1\.[01] (\d{3})", head)
    status = int(m.group(1)) if m else None
    out = {"connect": "connected", "status": status, "head": norm_http(head).hex()}
    if status == 200 and end == "open":
        then = st.get("then", "line")
        if then == "line":
            s.sendall(b"hello-worker\n")
            more, end = kw.read_end(s, 1.5, idle=0.4)
            out["recv"] = (rest + more).hex()
        elif then in ("up", "down"):
            s.settimeout(None)
            ok, _secs = kw.bulk(s, then, st["bytes"])
            out["ok"] = ok
            end = "done"
        elif then == "hold":
            s.sendall(b"hold-line\n")
            side.held[st["hold"]] = Held("sock", s, time.monotonic())
            out["end"] = "open"
            return out
    else:
        out["recv"] = rest.hex()
    out["end"] = end
    s.close()
    return out


# --- the handshake flood --------------------------------------------------------

def mac1_key(server_pub_b64):
    return hashlib.blake2s(b"mac1----" + base64.b64decode(server_pub_b64)).digest()


def initiation(key, rnd):
    """A 148-byte handshake initiation: type 1, a random sender index,
    ephemeral and encrypted fields (random: an unauthenticated key), a
    valid mac1, mac2 zero."""
    body = struct.pack("<I", 1) + rnd[:4] + rnd[4:4 + 108]
    mac1 = hashlib.blake2s(body, digest_size=16, key=key).digest()
    return body + mac1 + bytes(16)


def flood(server_pub, nkeys, per_key, side):
    """nkeys × per_key initiations at once from one socket: cookie replies
    (type 3, 64 bytes) and responses counted; wg alive after; nothing
    delivered (the step's traefik / upstream records)."""
    key = mac1_key(server_pub)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind(("0.0.0.0", 0))
    s.setblocking(False)
    dst = (net.ADDR["wg_egress"], net.PEOPLE_PORT)
    cookies, responses, other, sent = 0, 0, 0, 0

    def drain():
        nonlocal cookies, responses, other
        while True:
            try:
                b = s.recv(2048)
            except (BlockingIOError, OSError):
                return
            t = struct.unpack("<I", b[:4])[0] if len(b) >= 4 else 0
            if t == 3 and len(b) == 64:
                cookies += 1
            elif t == 2:
                responses += 1
            else:
                other += 1

    msgs = [initiation(key, os.urandom(112)) for _ in range(nkeys)]
    for _ in range(per_key):
        for m in msgs:
            try:
                s.sendto(m, dst)
                sent += 1
            except BlockingIOError:
                time.sleep(0.001)
            except OSError:
                pass
            if sent % 256 == 0:
                drain()
    end = time.monotonic() + 2.0
    while time.monotonic() < end:
        drain()
        time.sleep(0.05)
    s.close()
    side.flood_counts = {"sent": sent, "cookies": cookies, "responses": responses, "other": other}
    return {"alive": side.wg.alive(), "cookie_replies": cookies > 0, "responses": responses}


# --- comparison -----------------------------------------------------------------

def allows(rec):
    """What a step's record opened or delivered (proof bar B for the
    tunnel: handshakes answered, flows delivered, addresses answered)."""
    o, a = rec["outcome"], set()
    if o.get("handshake"):
        a.add("handshake")
    if o.get("connect") == "connected":
        a.add("connected")
    # A TCP RST is an answer (the address is there): refused, or a reset end.
    # An accepted connection answers at least as much, so it implies it.
    if o.get("connect") in ("refused", "connected") or (rec["do"] == "tcp" and o.get("end") == "rst"):
        a.add("tcp_rst")
    if o.get("recv") or o.get("recv_len"):
        a.add("answered")
    if o.get("replies"):
        a.add("reply")
    if o.get("icmp_unreachable"):
        a.add("icmp_unreachable")
    if o.get("ok"):
        a.add("delivered")
    if o.get("status") == 200 and rec["do"] == "connect":
        a.add("connect200")
    if o.get("answers") or o.get("rcode") not in (None, ""):
        a.add("dns_answer")
    tcp = o.get("tcp") or {}
    for p in tcp.get("open") or []:
        a.add(f"tcp_open:{p}")
    if tcp.get("refused"):
        a.add("tcp_rst")
    udp = o.get("udp") or {}
    for p in udp.get("reply") or []:
        a.add(f"udp_reply:{p}")
    for p in udp.get("unreachable") or []:
        a.add(f"udp_unreachable:{p}")
    if o.get("icmp") == "echo":
        a.add("icmp_echo")
    for n, h in (o.get("held") or {}).items():
        if h.get("end") == "open":
            a.add(f"held_open:{n}")
    if o.get("responses"):
        a.add("handshake_response")
    if rec.get("traefik"):
        a.add("traefik")
    if rec.get("upstream"):
        a.add("upstream")
    if rec.get("worker"):
        a.add("worker")
    return a


def norm(rec):
    """A record as compared (by shape where D3 / the transport class say)."""
    o = json.loads(json.dumps(rec["outcome"]))
    for k in ("secs",):
        o.pop(k, None)
    return {"outcome": o, "traefik": rec["traefik"], "upstream": rec["upstream"], "worker": rec["worker"]}


def transport_section(text):
    m = re.search(r"^## Transport class\n(.*?)(?=^## )", text, re.S | re.M)
    return m.group(1) if m else ""


def load_pins(path, porting_path=None, readme_path=None):
    """accepted/replay.json's pins: each class bold in PORTING's Transport
    class section and named on replay.json's README row."""
    doc = json.loads(Path(path).read_text())
    sect = transport_section(Path(porting_path or PORTING).read_text())
    readme = Path(readme_path or README).read_text()
    row = next((ln for ln in readme.splitlines() if ln.startswith("| `replay.json`")), "")
    pins = []
    for p in doc.get("pins", []):
        for k in ("class", "case", "step", "components", "fields", "why"):
            if k not in p:
                raise ReplayError(f"replay.json: a pin without {k}")
        if f"**`{p['class']}`**" not in sect:
            raise ReplayError(f"replay.json: class {p['class']} isn't a bold entry of PORTING.md's Transport class")
        if f"`{p['class']}`" not in row:
            raise ReplayError(f"replay.json: class {p['class']} isn't on the README's replay.json row")
        q = dict(p)
        q["_used"] = 0
        pins.append(q)
    return pins


def compare(case, go, rust, pins):
    """None (equal), {"kind": "transport", ...} or a failure."""
    ga, ra = allows(go), allows(rust)
    extra = sorted(ra - ga)
    if extra:
        return {"kind": "CRITICAL", "why": "Rust allows what Go denies: " + ", ".join(extra)}
    gn, rn = norm(go), norm(rust)
    if gn == rn:
        return None
    diffs = sorted(c for c in COMPONENTS if gn[c] != rn[c])
    for p in pins:
        if re.fullmatch(p["case"], case) and re.fullmatch(p["step"], rust["name"]) \
                and set(diffs) <= set(p["components"]) \
                and (not p.get("fields") or drop_fields(gn, p["fields"]) == drop_fields(rn, p["fields"])):
            p["_used"] += 1
            return {"kind": "transport", "class": p["class"], "diffs": diffs}
    return {"kind": "differs", "diffs": diffs}


def drop_fields(v, fields):
    """v without the keys a pin names (at any depth): the pinned
    difference only, everything else must still be equal. No fields =
    the components as a whole (the caller skips the check)."""
    if isinstance(v, dict):
        return {k: drop_fields(x, fields) for k, x in v.items() if k not in fields}
    if isinstance(v, list):
        return [drop_fields(x, fields) for x in v]
    return v


def stale_pins(pins):
    """A full run's pins that matched nothing: failures."""
    return [{"kind": "stale_pin", "class": p["class"], "case": p["case"], "step": p["step"]}
            for p in pins if p["_used"] == 0]


class Secrets:
    def __init__(self, raw, certs=None):
        """raw: the marked secrets (WireGuard keys also as X25519 clamps
        them); certs: the directory whose *.key TLS keys are scanned too
        (DER, its inner key, the scalar, every PEM line)."""
        self.forms = set(g.marker_forms())
        for s in raw:
            self.forms |= g.key_forms(s)
        if certs is not None:
            for f in sorted(Path(certs).glob("*.key")):
                for s in g.tls_key_secrets(f.read_text()):
                    self.forms |= g.secret_forms(s)
                self.forms |= {ln.encode() for ln in f.read_text().splitlines()
                               if len(ln) >= 16 and not ln.startswith("-----")}

    def hits(self, blob):
        if isinstance(blob, str):
            blob = blob.encode()
        return sum(1 for f in self.forms if f in blob)

    def redact(self, s):
        for f in sorted(self.forms, key=len, reverse=True):
            s = s.replace(f.decode("latin-1"), "<secret>")
        return s


def secret_raws(keys):
    return keys.raw() + [g.bearer(i).encode() for i in (1, 2, 3, 9)]


# --- the run ----------------------------------------------------------------------

class Ctx:
    pass


def make_ctx(args):
    ctx = Ctx()
    ctx.work = Path(args.work or tempfile.mkdtemp(prefix="wg-replay-"))
    ctx.work.mkdir(parents=True, exist_ok=True)
    os.chmod(ctx.work, 0o755 if os.geteuid() == 0 else 0o700)
    ctx.keydir = ctx.work / "client-keys"
    ctx.keydir.mkdir(exist_ok=True)
    os.chmod(ctx.keydir, 0o700)
    ctx.keys = Keys()
    ctx.peer_bin = args.peer
    ctx.vpn_client = args.vpn_client
    ctx.kernel_mode = args.kernel_mode
    ctx.kernel_image = args.kernel_image
    ctx.kernel_network = args.kernel_network
    ctx.client_gw = args.client_gw
    ctx.as_root = os.geteuid() == 0
    ctx.work_volume = getattr(args, "work_volume", None)
    ctx.wg_opts = {"network": args.wg_network, "memory": args.memory, "cgroup_root": args.cgroup_root,
                   "work_volume": ctx.work_volume, "work_root": str(ctx.work)}
    if ctx.as_root:
        ctx.wg_opts["user"] = "10006:10006"
    ctx.certs = ctx.work / "certs"
    ctx.certs.mkdir(exist_ok=True)
    subprocess.run([args.peer, "certs", str(ctx.certs), "w1", "w2"], check=True, stdout=subprocess.DEVNULL)
    if ctx.as_root:
        os.chmod(ctx.certs, 0o755)
    ctx.peer_log = open(ctx.work / "peer.log", "wb")
    ctx.traefik = Traefik(net.ADDR["traefik"], net.TRAEFIK_PORT)
    ctx.dns = FakeDNS(net.ADDR["dns"], sc.DOMAIN)
    return ctx


def preflight(args):
    bad = []
    m = net.missing()
    if m:
        bad.append("the harness addresses aren't local (net.py up first): " + " ".join(m))
    bad += kw.have_tools(args.kernel_mode)
    if args.kernel_mode == "docker" and not (args.kernel_image and args.kernel_network and args.client_gw):
        bad.append("--kernel-mode docker needs --kernel-image, --kernel-network and --client-gw")
    for t in (args.go, args.rust):
        if not t.startswith("docker:") and not os.access(t, os.X_OK):
            bad.append(f"{t}: not executable")
    return bad


def control_problems(case, results):
    """Positive controls: a step sending from another source address must
    really have sent from it (a bind that failed sent nothing, so its
    silence proves nothing about wg)."""
    src_steps = {st["name"] for st in case["steps"] if st.get("src")}
    return [f"{case['name']}: {r['name']}: the source address couldn't be bound"
            for r in results if r["name"] in src_steps and (r.get("outcome") or {}).get("connect") == "bind_failed"]


def run_case(case, ctx, targets, secrets, scan):
    """Both sides of one case: (go results, rust results) or raises."""
    out = {}
    for name in ("go", "rust"):
        s = Side(name, targets[name], case, ctx)
        err = None
        try:
            if not s.start():
                lines = s.wg.lines[-6:] if s.wg else []
                raise ReplayError(f"{case['name']}: the {name} wg didn't start: "
                                  + secrets.redact(" | ".join(lines)))
            s.run_steps()
        except (OSError, RuntimeError, KeyError, ValueError, subprocess.SubprocessError) as e:
            err = f"{type(e).__name__}: {secrets.redact(str(e))[:300]} at step {len(s.results)}"
        finally:
            code, lines, status = s.stop()
        scan.append((f"{name} {case['name']} log", "\n".join(lines).encode()))
        scan.append((f"{name} {case['name']} status.json", status))
        if err:
            raise ReplayError(f"{case['name']}: {name}: {err}")
        bad = control_problems(case, s.results)
        if bad:
            raise ReplayError(f"{name}: " + "; ".join(bad))
        out[name] = {"results": s.results, "exit": code, "flood": getattr(s, "flood_counts", None)}
    return out


def make_export(run_id, export_cases, counts):
    """The export (tests/replay_tunnel.rs): key indices, never keys."""
    return {"version": EXPORT_VERSION, "run_id": run_id, "cases": export_cases, "counts": counts,
            "keys": "secret(n) of tests/wg_diff/generators.py (the marked secrets): 1 people, 2 link, clients by "
                    "their case's key index"}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--go", required=True)
    ap.add_argument("--rust", required=True)
    ap.add_argument("--vpn-client", required=True)
    ap.add_argument("--peer", required=True)
    ap.add_argument("--kernel-mode", choices=("netns", "docker"), default="netns")
    ap.add_argument("--kernel-image")
    ap.add_argument("--kernel-network")
    ap.add_argument("--client-gw")
    ap.add_argument("--wg-network", default="host")
    ap.add_argument("--memory", default="128m")
    ap.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    ap.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", "local"))
    ap.add_argument("--report")
    ap.add_argument("--export")
    ap.add_argument("--accepted", default=str(DEFAULT_ACCEPTED))
    ap.add_argument("--only")
    ap.add_argument("--work")
    ap.add_argument("--work-volume", help="a named volume mounted at --work (its mountpoint here) in every "
                                          "container (local runs)")
    args = ap.parse_args(argv)
    if args.memory != "128m":
        print("run.py: the limit is 128m (ruling Q2 overridden); never raised", file=sys.stderr)
        return 2

    cases = sc.cases()
    bad = sc.validate(cases) + preflight(args)
    if bad:
        for b in bad:
            say("run.py: " + b)
        return 2
    try:
        pins = load_pins(args.accepted)
    except (OSError, ValueError, ReplayError) as e:
        say(f"run.py: {e}")
        return 2
    if args.only:
        cases = [c for c in cases if re.search(args.only, c["name"])]
    ctx = make_ctx(args)
    targets = {"go": args.go, "rust": args.rust}
    for c in cases:
        for cl in c["clients"]:
            ctx.keys.priv(cl["key"])
    ctx.keys.priv(sc.PEOPLE_KEY)
    ctx.keys.priv(sc.LINK_KEY)
    secrets = Secrets(secret_raws(ctx.keys), ctx.certs)
    failures, export_cases, scan = [], [], []
    counts = {"cases": 0, "steps": 0, "equal": 0, "transport": 0, "failures": 0, "critical": 0}
    floods = {}
    t0 = time.monotonic()
    for case in cases:
        t = time.monotonic()
        try:
            res = run_case(case, ctx, targets, secrets, scan)
        except ReplayError as e:
            failures.append({"kind": "replay_error", "case": case["name"], "why": str(e)})
            say(f"run.py: {e}")
            continue
        go, rust = res["go"]["results"], res["rust"]["results"]
        if [r["name"] for r in go] != [r["name"] for r in rust]:
            failures.append({"kind": "replay_error", "case": case["name"], "why": "the sides ran different steps"})
            continue
        counts["cases"] += 1
        if res["go"]["flood"] or res["rust"]["flood"]:
            floods[case["name"]] = {"go": res["go"]["flood"], "rust": res["rust"]["flood"]}
        steps = []
        for gr, rr in zip(go, rust):
            counts["steps"] += 1
            f = compare(case["name"], gr, rr, pins)
            if f is None:
                counts["equal"] += 1
            elif f["kind"] == "transport":
                counts["transport"] += 1
            else:
                f.update({"case": case["name"], "step": rr["name"], "go": norm(gr), "rust": norm(rr)})
                failures.append(f)
                if f["kind"] == "CRITICAL":
                    counts["critical"] += 1
            steps.append({"step": rr["name"], "go": norm(gr), "rust": norm(rr),
                          "class": "equal" if f is None else f["kind"] if f["kind"] != "transport" else f["class"]})
        for side in ("go", "rust"):
            if res[side]["exit"] not in (0, None):
                failures.append({"kind": "exit", "case": case["name"], "side": side, "why": str(res[side]["exit"])})
        export_cases.append({"case": case, "steps": steps, "documents": epoch_documents(case, ctx.keys)})
        say(f"{case['name']}: {len(rust)} steps, {time.monotonic() - t:.1f} s, "
            f"{sum(1 for f in failures if f.get('case') == case['name'])} failures")
    if not args.only:
        failures += stale_pins(pins)
    counts["failures"] = len(failures)
    report = {"run_id": args.run_id, "counts": counts, "seconds": round(time.monotonic() - t0, 1),
              "failures": failures, "floods": floods,
              "pins": [{"class": p["class"], "case": p["case"], "step": p["step"], "used": p["_used"]} for p in pins]}
    export = make_export(args.run_id, export_cases, counts)
    rep_text = json.dumps(report, indent=1, sort_keys=True)
    exp_text = json.dumps(export, sort_keys=True)
    scan += [("the report", rep_text.encode()), ("the export", exp_text.encode()),
             ("run.py's output", "\n".join(OUT).encode())]
    leaks = [(w, secrets.hits(b)) for w, b in scan if secrets.hits(b)]
    for w, n in leaks:
        failures.append({"kind": "secret_leak", "where": w, "count": n})
    counts["failures"] = len(failures)
    if leaks:
        report = {"failures": [{"kind": f["kind"], "where": f.get("where", "")} for f in failures]}
        rep_text = json.dumps(report, indent=1, sort_keys=True)
    if args.report:
        Path(args.report).write_text(rep_text + "\n")
    if args.export:
        if failures:
            try:
                Path(args.export).unlink()
            except FileNotFoundError:
                pass
        else:
            Path(args.export).write_text(exp_text + "\n")
    for f in report["failures"]:
        say(f"FAIL {f['kind']}: {f.get('case', f.get('where', ''))} / {f.get('step', '')}: "
            f"{f.get('why', f.get('diffs', f.get('class', '')))}")
    ctx.traefik.close()
    ctx.dns.close()
    ok = not failures
    say(f"wg-replay: {'PASS' if ok else 'FAIL'}: {counts['cases']} cases, {counts['steps']} steps "
        f"({counts['equal']} equal, {counts['transport']} transport), {len(failures)} failures, "
        f"{counts['critical']} critical")
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ReplayError as e:
        say(f"run.py: {e}")
        sys.exit(2)
