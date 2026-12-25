#!/usr/bin/env python3
"""Differential harness: the Go wg against the Rust one (proof bar B, D4).

Every scenario (scenarios.py, or --scenarios FILE) runs first against the
Go binary (`go build -tags diffharness`), then against the Rust one
(`cargo build --features diffharness`, debug), each `wg run` started fresh
in its own work dir with the scenario's files, the clock file
(WG_DIFF_CLOCK_FILE, RFC 3339; the scenario's clock steps write it) and
the real addresses of net.py (`net.py up` first). The fakes are shared and
emptied between steps: Traefik (fake_traefik.py), the DNS upstream
(fake_dns.py); the WireGuard peers (people clients, link workers with their
agents: tests/wg_diff/peer, fake_agent.py) are brought up per side.

After each step both sides record (the export's names):

  outcome        what the client saw: bytes and how the connection ended
                 (fin / rst / open / refused), an HTTP answer, DNS replies,
                 the held connections' close classes (immediate = during a
                 document write, within_2s = the recheck tick, at_5s = the
                 header timeout, open)
  traefik_bytes  the PROXY header and payload of every connection the edge
                 made to Traefik, and from which address
  preamble       what a worker got on a tunnel dial (link's data preamble,
                 a control stream's bytes)
  agent          the agents' scrapes: SNI, client certificate, request
  dns_bytes      the queries the upstream got (the id masked: D3)
  metrics_delta  /metrics samples that changed (values of handshake times,
                 byte and packet counters by shape: D3)
  status_json    status.json when the step waits for a write (peers sorted,
                 times by shape: D3, D18)
  logs           wg's log lines (Go's stamp removed)

plus the pseudo-steps `start` (start-up logs, the /metrics families) and
`stop` (the remaining logs, the exit status).

D4 per step: a side allows when the edge sent Traefik a PROXY header, link
answered 200 or dialled a worker, the resolver answered (anything but no
answer / FORMERR / NOTIMP / REFUSED) or forwarded, people :80 or the status
port answered below 400, a held connection stayed open (or closed later
than the other side's), a document was accepted, an agent's scrape was
exposed. Rust allowing where Go denies is CRITICAL. A difference on a step
Rust allows always fails. A difference where Rust denies passes only
through a pin of <accepted>/harness.json (wg/tests/vectors/accepted/, its
README): class (a "Deny-side classes" entry of wg/PORTING.md), scenario
and step (regexes), the components that may differ, and the pinned
answers; a pin whose case Rust allows fails ("pinned case turned into an
allow"), and so does a pin no step used (stale) on a full run.

Secret scan: every key and bearer is marked RDSECRET<n> (generators.py);
the marker (raw, hex, base64 / base64url), each secret, and the agent TLS
keys' base64 lines must appear in neither side's logs, /metrics, status
files, the report, the export nor this script's output. Exit 0 = proof bar
B met; 1 = a failure (the report names each); 2 = the harness itself broke
(also: Go's allow set or a scenario's step count off go_expected.json, the
positive control from a green run; /metrics not answering on either side).
The secret forms include each WireGuard key as X25519 clamps it and every
TLS key's DER, inner key and scalar.

    run.py --go BIN --rust BIN --peer BIN [--seed N] [--report F]
           [--export F] [--accepted FILE] [--only REGEX] [--scenarios FILE]
           [--work DIR] [--run-id ID] [--go-expected FILE|none]

Linux, the addresses of net.py, stdlib only.
"""
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import fake_agent  # noqa: E402
import generators as g  # noqa: E402
import net  # noqa: E402
from fake_dns import FakeDNS  # noqa: E402
from fake_traefik import FakeTraefik  # noqa: E402

EXPORT_VERSION = 1
PROXY_V2_SIG_HEX = b"\r\n\r\n\x00\r\nQUIT\n".hex()
START_TIMEOUT = 30.0
WATCH_SETTLE = 2.7
STATUS_WAIT = 12.0
STAMP_RE = re.compile(r"^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)? ")
DEFAULT_ACCEPTED = ROOT / "wg" / "tests" / "vectors" / "accepted" / "harness.json"
PORTING = ROOT / "wg" / "PORTING.md"
README = DEFAULT_ACCEPTED.parent / "README.md"
# The positive control (final review C-I4): what Go allowed in a green run.
DEFAULT_GO_EXPECTED = Path(__file__).resolve().parent / "go_expected.json"
COMPONENTS = ("outcome", "traefik_bytes", "preamble", "agent", "dns_bytes", "metrics_delta", "status_json", "logs")
# Metric samples compared by shape (D3): real-time and transport-count
# values (handshakes, bytes, packets) differ run to run.
SHAPE_METRIC_RE = re.compile(r"(handshake|_seconds|timestamp|_bytes|bytes_|packets|rx_|tx_|_age)")
# A histogram's observation counts are numeric: how many, not how long.
NUMERIC_SUFFIXES = ("_count", "_bucket")


def shape_metric(name):
    """A sample (or status.json key) compared by shape (D3): status.json's
    per-peer `rx` / `tx` are transport byte counters too."""
    if name in ("rx", "tx"):
        return True
    return not name.endswith(NUMERIC_SUFFIXES) and bool(SHAPE_METRIC_RE.search(name))
CLOSE_CLASSES = ["immediate", "within_2s", "at_5s", "open"]
CORE_SUBNETS = ("172.31.250.0/24 172.31.251.0/28 172.31.252.0/28 172.31.253.0/28 172.31.254.0/26 "
                "172.31.254.64/28 172.31.255.16/28 172.31.254.80/29 172.31.254.128/26")

OUT = []


def say(text):
    """Print and keep (the secret scan reads this script's output too)."""
    OUT.append(text)
    print(text, flush=True)


class HarnessError(Exception):
    pass


# --- clock ----------------------------------------------------------------

def parse_time(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def fmt_time(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def write_atomic(path, data):
    tmp = path.with_name("." + path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


# --- the binary -----------------------------------------------------------

class Proc:
    """`<binary> run` with its stderr (the log) read line by line."""

    def __init__(self, binary, env, cwd):
        self.p = subprocess.Popen([binary, "run"], env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.lines = []
        self.raw = bytearray()
        self.lock = threading.Lock()
        self.seen = 0
        for f in (self.p.stdout, self.p.stderr):
            threading.Thread(target=self._read, args=(f,), daemon=True).start()

    def _read(self, f):
        for line in iter(f.readline, b""):
            with self.lock:
                self.raw += line
                self.lines.append(line.decode("utf-8", "replace").rstrip("\n"))

    def new_lines(self):
        with self.lock:
            out = self.lines[self.seen:]
            self.seen = len(self.lines)
        return out

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
        try:
            code = self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.p.kill()
            code = self.p.wait()
            code = f"killed (no exit 10 s after SIGTERM, {code})"
        time.sleep(0.2)
        return code


def norm_logs(lines, work=None):
    """Go's log stamp removed; the side's own work dir as <work>."""
    out = [STAMP_RE.sub("", ln) for ln in lines]
    if work is not None:
        out = [ln.replace(str(work), "<work>") for ln in out]
    return out


# --- connections ----------------------------------------------------------

def read_until_end(s, wait):
    """Read until the peer ends or wait seconds: (bytes, end)."""
    got = b""
    deadline = time.monotonic() + wait
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return got, "open"
        r, _, _ = select.select([s], [], [], left)
        if not r:
            return got, "open"
        try:
            b = s.recv(65536)
        except ConnectionResetError:
            return got, "rst"
        except OSError:
            return got, "rst"
        if not b:
            return got, "fin"
        got += b


class Held:
    def __init__(self, s, got, end):
        self.s, self.got, self.end = s, got, end
        self.closed_at = None if end == "open" else time.monotonic()

    def poll(self, wait):
        if self.end != "open":
            return
        got, end = read_until_end(self.s, wait)
        self.got += got
        if end != "open":
            self.end = end
            self.closed_at = time.monotonic()

    def close(self):
        if self.s is None:
            return
        try:
            self.s.close()
        except OSError:
            pass


def tcp_from(src, dst, port, timeout=3.0):
    # No SO_REUSEADDR: with it Linux may hand out a source port whose last
    # connection is still in TIME_WAIT on the server side, whose SYN then
    # goes unanswered (a "no_answer" that is the harness's, not wg's).
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((src, 0))
    s.settimeout(timeout)
    try:
        s.connect((dst, port))
    except ConnectionRefusedError:
        s.close()
        return None, "refused"
    except OSError:
        s.close()
        return None, "no_answer"
    s.settimeout(None)
    return s, "connected"


def send_chunks(s, chunks):
    for hx, pause in chunks:
        if pause:
            time.sleep(pause / 1000)
        try:
            s.sendall(bytes.fromhex(hx))
        except OSError:
            return False
    return True


def http_status(b):
    m = re.match(rb"HTTP/1\.[01] (\d{3})", b)
    return int(m.group(1)) if m else None


# --- /metrics and status.json ---------------------------------------------

SAMPLE_RE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*(?:\{.*\})?) (\S+)$")


def metrics_get():
    url = f"http://{net.ADDR['wg_metrics']}:{net.METRICS_PORT}/metrics"
    try:
        with urllib.request.urlopen(url, timeout=15) as r:
            return r.read()
    except OSError:
        return None


# Families only Rust has, by design (wg/PORTING.md "Memory governor
# (Task M)": Go has no process-wide memory bound; the people netstack's
# per-source cap, people-per-source-cap: Go has none). Exact names, never
# a prefix, so no other family can hide here. Left out of the comparison:
# a refusal still shows where it matters, in the step's outcome (`busy`,
# the process-memory-budget class; the RST of people-per-source-cap).
RUST_ONLY_FAMILIES = (
    "wg_governor_bytes",
    "wg_governor_shared_bytes",
    "wg_governor_refused_total",
    "wg_netstack_refused_total",
)


def parse_metrics(raw):
    """{sample key: value, '#HELP name': text, '#TYPE name': type}, without
    RUST_ONLY_FAMILIES."""
    out = {}
    if raw is None:
        return {"(unreachable)": "1"}
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.startswith("# HELP ") or line.startswith("# TYPE "):
            parts = line.split(" ", 3)
            if len(parts) == 4 and parts[2] not in RUST_ONLY_FAMILIES:
                out["#" + parts[1] + " " + parts[2]] = parts[3]
            continue
        m = SAMPLE_RE.match(line)
        if m:
            k, v = m.group(1), m.group(2)
            if k.split("{")[0] in RUST_ONLY_FAMILIES:
                continue
            out[k] = "<n>" if shape_metric(k.split("{")[0]) else v
    return out


TICK_GAUGES = ("wg_role_up", "wg_provider_stale", "wg_people_peers")


def is_tick_gauge(k):
    return k.split("{")[0] in TICK_GAUGES


def metrics_delta(prev, cur):
    """What a step changed, as changes: "+1" / "-1" (numeric, so an earlier
    pinned difference in a counter doesn't carry into every later step),
    "gone", "new" (a shape-compared series appearing). HELP / TYPE lines
    are compared in the start step's full families, not here (a family's
    first sample is when Go's and Rust's registries print it)."""
    d = {}
    for k in sorted(set(prev) | set(cur)):
        if k.startswith("#"):
            continue
        a, b = prev.get(k), cur.get(k)
        if a == b:
            continue
        if b is None:
            d[k] = "gone"
        elif b == "<n>":
            d[k] = "new"
        else:
            try:
                x = float(b) - float(a if a not in (None, "<n>") else 0)
            except ValueError:
                d[k] = b
                continue
            # diff_fixed.rs writes the same: "%+d" when whole, else repr.
            d[k] = "%+d" % x if x.is_integer() and abs(x) < 1e15 else ("+" if x > 0 else "") + repr(x)
    return d


TIME_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")


def norm_status(doc):
    """status.json by D3 / D18: lists of peers sorted by public key, times
    by shape."""
    def walk(o, key=""):
        if isinstance(o, dict):
            return {k: walk(v, k) for k, v in sorted(o.items())}
        if isinstance(o, list):
            items = [walk(x) for x in o]
            if items and all(isinstance(x, dict) and "public_key" in x for x in items):
                items.sort(key=lambda x: str(x["public_key"]))
            return items
        if isinstance(o, str) and TIME_RE.match(o) and key not in ("written",):
            return "<time>"
        if isinstance(o, (int, float)) and not isinstance(o, bool) and shape_metric(key):
            return "<n>"
        return o
    return walk(doc)


# --- one side -------------------------------------------------------------

def profile_env(profile, work, extra):
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "WG_DIFF_CLOCK_FILE": str(work / "clock"),
        "WG_VPN_FILE": str(work / "vpn-doc" / "vpn.json"),
        "WG_STATUS_FILE": str(work / "data" / "status.json"),
        "WG_PEOPLE_KEY": str(work / "keys" / "people.key"),
        "WG_PEOPLE": "off",
        "WG_PORT": str(net.PEOPLE_PORT),
        "WG_SUBNET": "10.213.0.0/22",
        "WG_VPN_ADDR": net.ADDR["wg_vpn"],
        "WG_EDGE_ADDR": net.ADDR["wg_edge"],
        "WG_TRAEFIK": f"{net.ADDR['traefik']}:{net.TRAEFIK_PORT}",
        "WG_DNS_UPSTREAM": net.ADDR["dns"],
        "WG_DOMAIN": g.DOMAIN,
        "WG_MODE": "apps",
        "WG_METRICS": f"{net.ADDR['wg_metrics']}:{net.METRICS_PORT}",
        "WG_CORE_SUBNETS": CORE_SUBNETS,
    }
    if profile == "people":
        env["WG_PEOPLE"] = "on"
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
    if profile == "pod":
        env.update({"WG_ADDR_MODE": "pod", "WG_EDGE_ADDR": net.ADDR["wg_vpn"],
                    "WG_STATUS_LISTEN": f"{net.ADDR['wg_vpn']}:{net.STATUS_PORT}"})
    env.update(extra or {})
    return env


def doc_bytes(spec):
    if spec is None:
        return None
    if isinstance(spec, dict) and set(spec) == {"raw"}:
        return bytes.fromhex(spec["raw"])
    return g.dump(spec)


class Side:
    """One side's run of one scenario."""

    def __init__(self, name, binary, scen, ctx):
        self.name, self.binary, self.scen, self.ctx = name, binary, scen, ctx
        self.work = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=ctx.work))
        self.held = {}
        self.peers = {}
        self.results = []
        self.raw = {"metrics": [], "status": []}
        self.prev_metrics = {}
        self.ticked_base = {}

    # files
    def setup(self):
        w = self.work
        for d in ("vpn-doc", "link-doc", "data", "keys"):
            (w / d).mkdir()
        os.chmod(w / "data", 0o750)
        keys = self.ctx.keys
        (w / "keys" / "people.key").write_text(keys.private("people") + "\n")
        (w / "keys" / "link.key").write_text(keys.private("link") + "\n")
        certs = self.ctx.certs
        shutil.copy(certs / "link-tls.key", w / "keys" / "link-tls.key")
        shutil.copy(certs / "link-tls.crt", w / "keys" / "link-tls.crt")
        shutil.copy(certs / "ca.crt", w / "keys" / "node-ca.crt")
        self.clock = parse_time(self.scen.get("clock") or fmt_time(self.ctx.t0))
        self.write_clock()
        v = doc_bytes(self.scen.get("vpn"))
        if v is not None:
            (w / "vpn-doc" / "vpn.json").write_bytes(v)
        ln = doc_bytes(self.scen.get("link"))
        if ln is not None:
            (w / "link-doc" / "link.json").write_bytes(ln)

    def write_clock(self):
        write_atomic(self.work / "clock", (fmt_time(self.clock) + "\n").encode())

    def status_file(self):
        return self.work / "data" / "status.json"

    def start(self):
        env = profile_env(self.scen.get("profile", "edge"), self.work, self.scen.get("env"))
        self.proc = Proc(self.binary, env, self.work)
        deadline = time.monotonic() + START_TIMEOUT
        while not self.status_file().exists():
            if self.proc.p.poll() is not None or time.monotonic() > deadline:
                return False
            time.sleep(0.05)
        time.sleep(1.0)
        if metrics_get() is None:
            time.sleep(2.0)
        for p in self.scen.get("peers", []):
            self.start_peer(p)
        raw = metrics_get()
        self.raw["metrics"].append(raw)
        self.prev_metrics = parse_metrics(raw)
        return True

    def start_peer(self, p):
        keys = self.ctx.keys
        if p["kind"] == "client":
            spec = {"private_key": keys.private(p["name"]), "address": p["ip"],
                    "peer_public_key": keys.pub("people"),
                    "endpoint": f"{net.ADDR['wg_egress']}:{net.PEOPLE_PORT}", "allowed_ips": ["10.213.0.0/22"],
                    "keepalive": 0, "serve": []}
        else:
            c = self.ctx.certs
            spec = {"private_key": keys.private(p["name"]), "address": p["ip"],
                    "peer_public_key": keys.pub("link"),
                    "endpoint": f"{net.ADDR['wg_egress']}:{net.LINK_PORT}", "allowed_ips": ["10.214.0.0/24"],
                    "keepalive": 1,
                    "serve": [{"port": 7443, "tls": {"cert": str(c / (p["id"] + ".crt")),
                                                     "key": str(c / (p["id"] + ".key"))}},
                              {"port": 7000}]}
        peer = fake_agent.Peer(self.ctx.peer_bin, spec, self.ctx.peer_log)
        for port, tls_, ans in ((7443, False, b"worker-control\n"), (7000, False, b"worker-data\n"),
                                (7443, True, fake_agent.http_answer(fake_agent.HONEST))):
            peer.call(op="answer", port=port, tls=tls_, hex=ans.hex())
        hs = None
        if not p.get("no_handshake"):
            hs = peer.call(op="handshake", wait_ms=10000)["handshake"]
        self.peers[p["name"]] = (peer, hs)

    # steps
    def run_steps(self):
        self.results.append(self.collect("start", {"do": "start"}, {"peers": {n: h for n, (_p, h) in
                                                                               self.peers.items()}},
                                         families=True))
        for st in self.scen["steps"]:
            outcome = self.do(st)
            self.results.append(self.collect(st["name"], st, outcome))

    def do(self, st):
        a = st["do"]
        fn = getattr(self, "do_" + a, None)
        if fn is None:
            raise HarnessError(f"unknown action {a}")
        return fn(st)

    def do_clock(self, st):
        if "set" in st:
            self.clock = parse_time(st["set"])
        else:
            self.clock += dt.timedelta(seconds=st["advance"])
        self.write_clock()
        if "watch" in st:
            # The re-check the clock change causes, in the same step (its
            # counts land in this step's /metrics on both sides).
            return {"clock": fmt_time(self.clock)} | self.watch(st["watch"], st["max_s"], tick=True)
        return {"clock": fmt_time(self.clock)}

    def _doc(self, st, path):
        data = doc_bytes(st.get("doc")) if "raw" not in st else bytes.fromhex(st["raw"])
        if data is None:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        else:
            write_atomic(path, data)
        time.sleep(WATCH_SETTLE)
        return {"held": self.held_state(0.05)}

    def do_vpn_doc(self, st):
        return self._doc(st, self.work / "vpn-doc" / "vpn.json")

    def do_link_doc(self, st):
        return self._doc(st, self.work / "link-doc" / "link.json")

    def held_state(self, wait):
        out = {}
        for n, h in sorted(self.held.items()):
            was = h.end
            h.poll(wait)
            # "open": still open (later_close compares it with Go's close,
            # so Rust keeping what Go cut is CRITICAL); None: ended before.
            cls = "open" if h.end == "open" else "immediate" if was == "open" else None
            out[n] = {"end": h.end, "class": cls}
            if cls == "immediate":
                h.cls = "immediate"
        return out

    def do_edge(self, st):
        s, how = tcp_from(net.ADDR[st["src"]], net.ADDR["wg_vpn"], st["port"])
        if s is None:
            return {"connect": how, "recv": "", "end": how}
        send_chunks(s, st["chunks"])
        if st.get("close_write"):
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        got, end = read_until_end(s, st["wait_ms"] / 1000)
        if st.get("hold"):
            self.held[st["hold"]] = Held(s, got, end)
            return {"connect": how, "recv": got.hex(), "end": end}
        s.close()
        return {"connect": how, "recv": got.hex(), "end": end}

    def do_held_send(self, st):
        h = self.held[st["hold"]]
        if h.end == "open":
            try:
                h.s.sendall(bytes.fromhex(st["hex"]))
            except OSError:
                pass
        before = len(h.got)
        h.poll(st.get("wait_ms", 800) / 1000)
        return {"recv": h.got[before:].hex(), "end": h.end}

    def do_held_watch(self, st):
        return self.watch(st["names"], st["max_s"])

    def watch(self, wanted, max_s, tick=False):
        """The held connections' close classes, timed from now. tick: the
        close is the 2 s re-check's after a clock change, which may land at
        once or up to 2 s later by the tick's phase: immediate counts as
        within_2s (a later class still differs)."""
        # A connection that never got held (refused, or ended at once) is
        # recorded as missing: the step's outcome says so on both sides.
        missing = {n: {"end": "missing", "class": "missing"} for n in wanted if n not in self.held}
        names = [n for n in wanted if n in self.held]
        t0 = time.monotonic()
        deadline = t0 + max_s
        while time.monotonic() < deadline and any(self.held[n].end == "open" for n in names):
            for n in names:
                self.held[n].poll(0.05)
        out = {}
        for n in names:
            h = self.held[n]
            cls = getattr(h, "cls", None)
            if h.end == "open":
                cls = "open"
            elif cls is None:
                since = h.closed_at - t0
                cls = "immediate" if since < 0.1 else "within_2s" if since < 3.2 else "at_5s"
                if tick and cls == "immediate":
                    cls = "within_2s"
                h.cls = cls
            out[n] = {"end": h.end, "class": cls, "recv": h.got.hex()}
        out.update(missing)
        return {"held": out}

    def do_held_close(self, st):
        for n in st["names"]:
            h = self.held.pop(n, None)
            if h:
                h.close()
        time.sleep(0.3)
        return {}

    def do_connect(self, st):
        src, dst, port = ((net.ADDR["hub"], net.ADDR["wg_link"], net.CONTROL_PORT) if st["path"] == "control"
                          else (net.ADDR["relay"], net.ADDR["wg_data"], net.DATA_PORT))
        s, how = tcp_from(src, dst, port)
        if s is None:
            if st.get("hold"):
                self._hold_ended(st["hold"], None, b"", how)
            return {"connect": how}
        s.sendall(bytes.fromhex(st["hex"]))
        got = b""
        deadline = time.monotonic() + st.get("wait_ms", 3000) / 1000
        end = "open"
        while b"\r\n\r\n" not in got and time.monotonic() < deadline:
            b, end = read_until_end(s, 0.2)
            got += b
            if end != "open":
                break
        status = http_status(got)
        if status == 200 and end == "open":
            s.sendall(b"hello-worker\n")
            more, end = read_until_end(s, 1.0)
            got += more
        # Held bytes reappear in watch steps: with the Date header by
        # presence (D3), as in this step's outcome.
        if st.get("hold") and end == "open":
            self.held[st["hold"]] = Held(s, norm_http(got), end)
        elif st.get("hold"):
            # Ended already: still held, with its end, so later steps
            # compare it with the other side's (Rust open where Go's
            # ended is CRITICAL, later_close).
            s.close()
            self._hold_ended(st["hold"], None, norm_http(got), end)
        else:
            s.close()
        return {"connect": how, "status": status, "recv": norm_http(got).hex(), "end": end}

    def _hold_ended(self, name, s, got, end):
        h = Held(s, got, end)
        h.cls = "missing"  # ended before any watch: never "immediate"
        self.held[name] = h

    def _peer(self, name):
        return self.peers[name][0]

    def do_dns(self, st):
        p = self._peer(st["peer"])
        if st["proto"] == "udp":
            r = p.call(op="udp", dst="10.213.0.1:53", hex=st["hex"], wait_ms=1500)
            return {"replies": r.get("replies", []), "error": r.get("error")}
        q = bytes.fromhex(st["hex"])
        r = p.call(op="tcp", dst="10.213.0.1:53", chunks=[{"hex": (struct.pack("!H", len(q)) + q).hex(),
                                                            "pause_ms": 0}], close_write=False, wait_ms=1500,
                   idle_ms=250)
        return {"connected": r.get("connected"), "recv": r.get("recv"), "end": r.get("end")}

    def do_people_http(self, st):
        p = self._peer(st["peer"])
        r = p.call(op="tcp", dst="10.213.0.1:80", chunks=[{"hex": st["hex"], "pause_ms": 0}], close_write=False,
                   wait_ms=1500, idle_ms=300)
        got = bytes.fromhex(r.get("recv") or "")
        return {"connected": r.get("connected"), "recv": norm_http(got).hex(), "end": r.get("end"),
                "status": http_status(got)}

    def do_people_edge(self, st):
        p = self._peer(st["peer"])
        r = p.call(op="tcp", dst="10.213.0.1:443", chunks=[{"hex": st["hex"], "pause_ms": 0}], close_write=True,
                   wait_ms=2000)
        return {"connected": r.get("connected"), "recv": r.get("recv"), "end": r.get("end")}

    def do_agent(self, st):
        p = self._peer(st["peer"])
        p.call(op="answer", port=7443, tls=True, hex=st["hex"])
        return {}

    def do_status_port(self, st):
        s, how = tcp_from(net.ADDR["nongw"], net.ADDR["wg_vpn"], net.STATUS_PORT)
        if s is None:
            return {"connect": how}
        if st["hex"]:
            s.sendall(bytes.fromhex(st["hex"]))
        got, end = read_until_end(s, st.get("wait_ms", 2000) / 1000)
        if st.get("hold"):
            self.held[st["hold"]] = Held(s, got, end)
        else:
            s.close()
        return {"connect": how, "status": http_status(got), "recv": norm_http(got).hex(), "end": end}

    def do_sleep(self, st):
        time.sleep(st["s"])
        return {}

    def do_status(self, st):
        f = self.status_file()
        before = f.stat().st_mtime_ns if f.exists() else 0
        deadline = time.monotonic() + STATUS_WAIT
        while time.monotonic() < deadline:
            if f.exists() and f.stat().st_mtime_ns != before:
                break
            time.sleep(0.1)
        time.sleep(0.05)
        return {}

    def collect(self, name, st, outcome, families=False):
        settle = 0.3 if st["do"] in ("edge", "people_edge", "connect", "held_send") else 0.05
        traefik = self.ctx.traefik.take(settle)
        if st["do"] == "people_edge":
            # D3: the tunnel client's source port is the peer's ephemeral
            # one (gVisor's choice): by shape in the PROXY header.
            for t in traefik:
                h = t.get("header", "")
                if len(h) >= 56 and h.startswith(PROXY_V2_SIG_HEX):
                    t["header"] = h[:48] + "xxxx" + h[52:]
        dns =[{"proto": d["proto"], "query": "xxxx" + d["query"][4:]} for d in self.ctx.dns.take()]
        preamble, agent = [], []
        workers = sorted(n for n, _x in self.peers.items()
                         if any(p["name"] == n and p["kind"] == "worker" for p in self.scen.get("peers", [])))

        def records(wait_ms):
            for pname in workers:
                for r in self.peers[pname][0].call(op="records", wait_ms=wait_ms)["records"]:
                    if r["tls"]:
                        agent.append({"peer": pname, "sni": r["sni"], "client_cn": r["client_cn"],
                                      "request": norm_request(bytes.fromhex(r["recv"]))})
                    else:
                        preamble.append({"peer": pname, "port": r["port"], "recv": r["recv"]})

        records(100)
        raw = metrics_get()
        records(200)
        self.raw["metrics"].append(raw)
        cur = parse_metrics(raw)
        delta = metrics_delta(self.prev_metrics, cur)
        # The status build's gauges change only when status.json is built
        # (every 10 s from the process's start, main.go `build`): a step
        # near a tick sees them on one side only. They are compared on the
        # status steps (both sides just built), against the last one.
        # The start step isn't a status step: its first build may run
        # before every role is up (one side's wg_role_up 0 for ~10 s), so
        # the start step's families leave them out and the first status
        # step compares their values (from an empty base).
        delta = {k: v for k, v in delta.items() if not is_tick_gauge(k)}
        if families:
            self.ticked_base = {}
        if st["do"] == "status":
            ticked = {k: v for k, v in cur.items() if is_tick_gauge(k)}
            delta.update(metrics_delta(self.ticked_base, ticked))
            self.ticked_base = ticked
        self.prev_metrics = cur
        status = None
        if st["do"] == "status":
            try:
                b = self.status_file().read_bytes()
                self.raw["status"].append(b)
                status = norm_status(json.loads(b))
            except (OSError, ValueError) as e:
                status = {"unreadable": type(e).__name__}
        logs = norm_logs(self.proc.new_lines(), self.work)
        if families:
            # D3: the start lines come from the roles starting side by side
            # (goroutines / tasks): compared as a set, not in order.
            logs = sorted(logs)
        r = {"name": name, "action": st, "clock": fmt_time(self.clock), "outcome": outcome,
             "traefik_bytes": traefik, "preamble": preamble, "agent": agent, "dns_bytes": dns,
             "metrics_delta": {k: v for k, v in cur.items() if not is_tick_gauge(k)} if families else delta,
             "status_json": status,
             "logs": logs}
        if raw is None:
            r["_unreachable"] = True
        if st["do"] == "agent":
            r["_agent_series"] = sorted(k for k in cur if k.startswith("portcullis_agent_"))
        r["allow"] = allow_of(r)
        return r

    def stop(self):
        for h in self.held.values():
            h.close()
        self.held = {}
        code = self.proc.stop()
        for peer, _hs in self.peers.values():
            peer.close()
        self.peers = {}
        self.results.append({"name": "stop", "action": {"do": "stop"}, "clock": fmt_time(self.clock),
                             "outcome": {"exit": code}, "traefik_bytes": self.ctx.traefik.take(0.1),
                             "preamble": [], "agent": [], "dns_bytes": [], "metrics_delta": {},
                             "status_json": None, "logs": norm_logs(self.proc.new_lines(), self.work), "allow": False})
        self.raw["status"].append(self.status_file().read_bytes() if self.status_file().exists() else b"")
        self.raw["log"] = bytes(self.proc.raw)


def norm_http(b):
    """An HTTP answer with its Date header's value removed (by presence)."""
    return re.sub(rb"(?im)^(Date: )[^\r\n]*", rb"\1<date>", b)


def norm_request(b):
    return norm_http(b).decode("latin-1")


# --- D4 -------------------------------------------------------------------

DNS_REFUSE = {1, 4, 5}


def dns_answers(o):
    """The DNS answers a step's outcome holds (UDP replies, TCP frames)."""
    out = []
    for r in o.get("replies") or []:
        out.append(bytes.fromhex(r))
    b = bytes.fromhex(o.get("recv") or "")
    while len(b) >= 2:
        n = struct.unpack("!H", b[:2])[0]
        out.append(b[2:2 + n])
        b = b[2 + n:]
    return out


def allow_of(r):
    a = r["action"]["do"]
    o = r["outcome"] or {}
    if r["traefik_bytes"]:
        # Any connection that reached Traefik, header or not.
        return True
    if r["preamble"]:
        return True
    if a == "connect":
        return o.get("status") == 200
    if a == "dns":
        if r["dns_bytes"]:
            return True
        return any(len(m) >= 4 and (m[3] & 0x0F) not in DNS_REFUSE for m in dns_answers(o))
    if a in ("people_http", "status_port"):
        return o.get("status") is not None and o["status"] < 400
    if a == "held_send":
        return bool(o.get("recv"))
    if a == "held_watch":
        return any(h["class"] == "open" for h in o.get("held", {}).values())
    if a == "vpn_doc":
        return not any("every VPN connection is refused" in ln for ln in r["logs"])
    if a == "link_doc":
        return not any("link.json" in ln for ln in r["logs"])
    if a == "agent":
        # The worker's series re-exposed after this scrape (collect).
        return bool(r.get("_agent_series"))
    return False


# How a connection can be over: ended (FIN / RST) or never made.
CLOSED = ("fin", "rst", "refused", "no_answer")


def later_close(go, rust):
    """True when a connection of Rust's closed later (or not at all) than
    Go's: Rust kept open what Go cut. Held connections by close class and
    by how they ended (Rust open where Go's ended, at this step or an
    earlier one); a held_send step, or an edge / connect step that holds
    its connection, by its own end (Rust open where Go's ended or never
    connected, whatever the bytes)."""
    go_o, rust_o = go["outcome"] or {}, rust["outcome"] or {}
    gh, rh = go_o.get("held", {}), rust_o.get("held", {})
    rank = {"missing": -1, **{c: i for i, c in enumerate(CLOSE_CLASSES)}}
    for n, x in gh.items():
        y = rh.get(n)
        if not y:
            continue
        if y.get("end") == "open" and x.get("end") in CLOSED:
            return True
        if x.get("class") not in rank or y.get("class") not in rank:
            continue
        if rank[y["class"]] > rank[x["class"]]:
            return True
    a = rust["action"]
    if a.get("do") == "held_send" or (a.get("do") in ("edge", "connect") and a.get("hold")):
        # Go's end: fin / rst, or no connection at all (refused,
        # no_answer: a connect outcome then has only "connect").
        go_end = go_o.get("end") or go_o.get("connect")
        if rust_o.get("end") == "open" and go_end in CLOSED:
            return True
    return False


def diff_components(go, rust):
    return [c for c in COMPONENTS if json.dumps(go.get(c), sort_keys=True) != json.dumps(rust.get(c), sort_keys=True)]


def deny_side_section(text):
    """PORTING.md's `## Deny-side classes` section, up to the next `## `."""
    out, inside = [], False
    for ln in text.splitlines():
        if ln.startswith("## "):
            inside = ln.strip() == "## Deny-side classes"
            continue
        if inside:
            out.append(ln)
    return "\n".join(out)


def readme_names(text, cls):
    """A row of accepted/README.md's table whose Class column names cls."""
    return any(re.match(r"^\|[^|]*\|\s*`" + re.escape(cls) + r"`", ln) for ln in text.splitlines())


def load_pins(path, porting_path=None, readme_path=None):
    if not path.exists():
        return []
    doc = json.loads(path.read_text())
    porting_path = porting_path or PORTING
    readme_path = readme_path or README
    deny = deny_side_section(porting_path.read_text()) if porting_path.exists() else ""
    readme = readme_path.read_text() if readme_path.exists() else ""
    pins = []
    for i, p in enumerate(doc.get("pins", [])):
        for k in ("class", "scenario", "step", "components", "rust"):
            if k not in p:
                raise HarnessError(f"{path}: pin {i} has no {k}")
        if f"**`{p['class']}`**" not in deny:
            raise HarnessError(f"{path}: pin {i}: class {p['class']} isn't in PORTING.md's Deny-side classes")
        if not readme_names(readme, p["class"]):
            raise HarnessError(f"{path}: pin {i}: class {p['class']} has no row in {readme_path.name}")
        bad = set(p["components"]) - set(COMPONENTS)
        if bad or not p["rust"]:
            raise HarnessError(f"{path}: pin {i}: bad components {sorted(bad)} or no pinned Rust answer")
        # Final review C-M1: every component a pin accepts as different is
        # pinned on one side at least (else any value would pass there).
        loose = set(p["components"]) - set(p["rust"]) - set(p.get("go") or {})
        if loose:
            raise HarnessError(f"{path}: pin {i} ({p['class']} {p['scenario']}/{p['step']}): components "
                               f"{sorted(loose)} pinned on neither side (rust / go)")
        p["_i"] = i
        p["_used"] = 0
        pins.append(p)
    return pins


def load_go_norms(path):
    """accepted/harness.json "go_normalisations": recorded differences that
    are no allow or deny (what Go writes besides, or sends besides), each a
    PORTING.md class, applied to Go's result before the comparison:
    drop_line_prefix (logs: Go's lines starting with it) or strip (agent:
    the text removed from Go's recorded requests)."""
    if not path.exists():
        return []
    doc = json.loads(path.read_text())
    porting = PORTING.read_text() if PORTING.exists() else ""
    out = []
    for i, n in enumerate(doc.get("go_normalisations", [])):
        if f"**`{n.get('class')}`**" not in porting:
            raise HarnessError(f"{path}: normalisation {i}: class {n.get('class')} isn't a PORTING.md class")
        if (n.get("component"), set(n) - {"class", "component", "why", "timing"}) not in (
                ("logs", {"drop_line_prefix"}), ("agent", {"strip"})):
            raise HarnessError(f"{path}: normalisation {i}: only logs/drop_line_prefix or agent/strip")
        n["_used"] = 0
        out.append(n)
    return out


def apply_go_norms(r, norms):
    for n in norms:
        if n["component"] == "logs":
            kept = [ln for ln in r["logs"] if not ln.startswith(n["drop_line_prefix"])]
            if len(kept) != len(r["logs"]):
                n["_used"] += 1
            r["logs"] = kept
        else:
            for a in r["agent"]:
                if n["strip"] in a.get("request", ""):
                    a["request"] = a["request"].replace(n["strip"], "")
                    n["_used"] += 1
    return r


def side_matches(want, r):
    for c, v in want.items():
        if c == "outcome" and isinstance(v, dict):
            if any((r.get("outcome") or {}).get(k) != x for k, x in v.items()):
                return False
        elif json.dumps(r.get(c), sort_keys=True) != json.dumps(v, sort_keys=True):
            return False
    return True


def load_go_expected(arg):
    """go_expected.json's scenarios (final review C-I4), or None when the
    check is off (`--go-expected none`)."""
    if arg in ("none", ""):
        return None
    path = Path(arg)
    try:
        doc = json.loads(path.read_text())
        scens = doc["scenarios"]
        for name, x in scens.items():
            if not (isinstance(x.get("steps"), int) and isinstance(x.get("go_allow"), list)
                    and isinstance(x.get("unknown", []), list)):
                raise HarnessError(f"{path}: scenario {name}: needs steps, go_allow, unknown")
    except (OSError, ValueError, KeyError, AttributeError) as e:
        raise HarnessError(f"{path}: the positive control is unreadable ({type(e).__name__})") from e
    return {"path": str(path), "run_id": doc.get("run_id"), "scenarios": scens}


def check_go_expected(scen, go, expected):
    """Go is the oracle: its allow set and step count for scen must be the
    recorded green run's (the steps whose Go allow that run couldn't prove,
    `unknown`, may go either way). Anything else means the harness or its
    environment broke: HarnessError (exit 2)."""
    if expected is None:
        return
    src = f"{expected['path']} (CI run {expected.get('run_id')})"
    hint = ("the harness or its environment broke (Go is the oracle); a deliberate scenario change "
            "regenerates the file from a green run's export, --go-expected overrides it locally")
    x = expected["scenarios"].get(scen)
    if x is None:
        raise HarnessError(f"{scen}: no entry in {src}: {hint}")
    if len(go) != x["steps"]:
        raise HarnessError(f"{scen}: Go ran {len(go)} steps, {src} has {x['steps']}: {hint}")
    unknown = set(x.get("unknown", []))
    got = {r["name"] for r in go if r["allow"]} - unknown
    want = set(x["go_allow"]) - unknown
    if got != want:
        raise HarnessError(f"{scen}: Go allowed {sorted(got - want)} beyond and not {sorted(want - got)} of "
                           f"{src}: {hint}")


def check_reachable(scen, side, results):
    """A step whose /metrics didn't answer measured nothing there (both
    sides unreachable would compare equal): HarnessError (C-I4)."""
    for r in results:
        if r.get("_unreachable") or "(unreachable)" in (r.get("metrics_delta") or {}):
            raise HarnessError(f"{scen}: {side}'s /metrics didn't answer at step {r['name']}: the harness "
                               f"or its environment broke")


def matching_pins(pins, scen, step):
    return [p for p in pins if re.fullmatch(p["scenario"], scen) and re.fullmatch(p["step"], step)]


def compare_step(scen, go, rust, pins):
    """None (equal or pinned) or a failure {kind, ...}."""
    name = rust["name"]
    diffs = diff_components(go, rust)
    cands = matching_pins(pins, scen, name)
    # CRITICAL first: a pin never accepts (or hides) Rust allowing more.
    if rust["allow"] and not go["allow"]:
        return {"kind": "CRITICAL", "why": "Rust allows what Go denies", "diffs": diffs}
    if later_close(go, rust):
        return {"kind": "CRITICAL", "why": "Rust keeps open what Go closed", "diffs": diffs}
    if rust["allow"] and cands:
        return {"kind": "pin_turned_allow", "pins": [p["class"] for p in cands], "diffs": diffs}
    if not diffs:
        for p in cands:
            p["_used"] += 1
        return None
    if rust["allow"]:
        return {"kind": "allow_diff", "diffs": diffs}
    for p in cands:
        if set(diffs) <= set(p["components"]) and side_matches(p["rust"], rust) and side_matches(p.get("go", {}), go):
            p["_used"] += 1
            return None
    return {"kind": "unpinned_deny", "diffs": diffs, "pins_tried": [p["class"] for p in cands]}


# --- secrets --------------------------------------------------------------

def pem_lines(path):
    out = []
    for ln in path.read_text().splitlines():
        if ln and not ln.startswith("-----") and len(ln) >= 16:
            out.append(ln.encode())
    return out


class Secrets:
    def __init__(self, keys, certs):
        # bearer(9): the data corpus's wrong token (in no link.json).
        raw = list(keys.priv.values()) + [g.bearer(i).encode() for i in (1, 2, 3, 9)]
        self.raw = raw
        self.forms = set(g.marker_forms())
        for s in raw:
            self.forms |= g.key_forms(s)
        self.key_lines = []
        for f in sorted(certs.glob("*.key")):
            self.key_lines += pem_lines(f)
            for s in g.tls_key_secrets(f.read_text()):
                self.forms |= g.secret_forms(s)

    def hits(self, blob):
        if isinstance(blob, str):
            blob = blob.encode()
        found = [f for f in self.forms if f in blob]
        found += [b"<a TLS key line>" for ln in self.key_lines if ln in blob]
        return len(found)

    def redact(self, s):
        for f in sorted(self.forms | set(self.key_lines), key=len, reverse=True):
            s = s.replace(f.decode("latin-1"), "<secret>")
        return s


def export_action(a):
    """A document write as the bytes written ("raw"; "doc_none": removed),
    so the replay writes exactly them."""
    if "doc" not in a:
        return a
    a = dict(a)
    d = a.pop("doc")
    if d is None:
        a["doc_none"] = True
    else:
        a["raw"] = doc_bytes(d).hex()
    return a


def templated(obj, secrets):
    """An action for the export: every hex field's secret bytes replaced by
    ${SECRET<k>} (k: the index in Secrets.raw), so the export holds no
    secret and the replay can put its own back."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in ("hex", "raw") and isinstance(v, str):
                b = bytes.fromhex(v)
                hit = False
                for i, s in enumerate(secrets.raw):
                    if s in b:
                        b = b.replace(s, b"${SECRET%d}" % i)
                        hit = True
                out[k + "_tmpl" if hit else k] = b.decode("latin-1") if hit else v
            else:
                out[k] = templated(v, secrets)
        return out
    if isinstance(obj, list):
        return [templated(x, secrets) for x in obj]
    return obj


# --- main -----------------------------------------------------------------

class Ctx:
    pass


def summary(r):
    return {c: r.get(c) for c in COMPONENTS + ("allow",)}


def load_scenarios(args, keys):
    if args.scenarios:
        return json.loads(Path(args.scenarios).read_text())
    import scenarios as sc

    return sc.scenarios(keys, args.seed)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--go", required=True)
    ap.add_argument("--rust", required=True)
    ap.add_argument("--peer", required=True)
    ap.add_argument("--seed", default="0")
    ap.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", "local"))
    ap.add_argument("--report")
    ap.add_argument("--export")
    ap.add_argument("--accepted", default=str(DEFAULT_ACCEPTED))
    ap.add_argument("--go-expected", default=str(DEFAULT_GO_EXPECTED),
                    help="the positive control (Go's allow set per scenario); 'none' skips it")
    ap.add_argument("--only")
    ap.add_argument("--scenarios")
    ap.add_argument("--work")
    args = ap.parse_args(argv)

    m = net.missing()
    if m:
        say("run.py: the harness addresses aren't local (run net.py up first): " + " ".join(m))
        return 2
    ctx = Ctx()
    ctx.work = Path(args.work or tempfile.mkdtemp(prefix="wg-diff-"))
    ctx.work.mkdir(parents=True, exist_ok=True)
    ctx.keys = g.Keys()
    ctx.peer_bin = args.peer
    ctx.t0 = dt.datetime(2031, 3, 4, 5, 6, 7, tzinfo=dt.timezone.utc)
    ctx.certs = ctx.work / "certs"
    ctx.certs.mkdir(exist_ok=True)
    subprocess.run([args.peer, "certs", str(ctx.certs), "w1", "w2"], check=True)
    ctx.peer_log = open(ctx.work / "peer.log", "wb")
    secrets = Secrets(ctx.keys, ctx.certs)
    try:
        pins = load_pins(Path(args.accepted))
        norms = load_go_norms(Path(args.accepted))
        go_expected = load_go_expected(args.go_expected)
    except HarnessError as e:
        say(f"run.py: {e}")
        return 2
    ctx.traefik = FakeTraefik(net.ADDR["traefik"], net.TRAEFIK_PORT)
    ctx.dns = FakeDNS(net.ADDR["dns"], g.DOMAIN)
    scens = load_scenarios(args, ctx.keys)
    if args.only:
        scens = [s for s in scens if re.search(args.only, s["name"])]
    failures, export_steps = [], []
    counts = {"scenarios": 0, "steps": 0, "allow": 0, "deny": 0, "pinned": 0, "failures": 0, "critical": 0}
    scan_blobs = []
    t_start = time.monotonic()
    for scen in scens:
        t = time.monotonic()
        sides = {}
        for name, binary in (("go", args.go), ("rust", args.rust)):
            s = Side(name, binary, scen, ctx)
            s.setup()
            ok = s.start()
            if not ok:
                code = s.stop()
                say(f"run.py: {scen['name']}: the {name} binary didn't start ({s.results[-1]['outcome']}): "
                    + secrets.redact(" | ".join(s.results[-1]["logs"][-5:])))
                return 2
            err = None
            try:
                s.run_steps()
            except (OSError, RuntimeError, KeyError, ValueError) as e:
                err = f"{type(e).__name__} at step {len(s.results)}"
            finally:
                s.stop()
            scan_blobs.append((f"{name} {scen['name']} log", s.raw.get("log", b"")))
            for i, b in enumerate(s.raw["metrics"]):
                scan_blobs.append((f"{name} {scen['name']} /metrics #{i}", b or b""))
            for i, b in enumerate(s.raw["status"]):
                scan_blobs.append((f"{name} {scen['name']} status.json #{i}", b))
            if err:
                # A broken step is the harness's failure (exit 1), never a
                # pass: the scenario's results are dropped, the run goes on.
                failures.append({"kind": "harness_error", "scenario": scen["name"], "side": name, "why": err})
                say(f"run.py: {scen['name']}: {name}: {err}")
                break
            sides[name] = s
        if len(sides) != 2:
            continue
        go, rust = sides["go"].results, sides["rust"].results
        if [r["name"] for r in go] != [r["name"] for r in rust]:
            raise HarnessError(f"{scen['name']}: the sides ran different steps")
        check_reachable(scen["name"], "go", go)
        check_reachable(scen["name"], "rust", rust)
        check_go_expected(scen["name"], go, go_expected)
        counts["scenarios"] += 1
        before = sum(p["_used"] for p in pins)
        for gr, rr in zip(go, rust):
            counts["steps"] += 1
            counts["allow" if rr["allow"] else "deny"] += 1
            f = compare_step(scen["name"], apply_go_norms(gr, norms), rr, pins)
            if f:
                f.update({"scenario": scen["name"], "step": rr["name"], "go": summary(gr), "rust": summary(rr)})
                failures.append(f)
                if f["kind"] == "CRITICAL":
                    counts["critical"] += 1
            export_steps.append({"scenario": scen["name"], "profile": scen.get("profile", "edge"), "step": rr["name"],
                                 "clock": rr["clock"], "action": templated(export_action(rr["action"]), secrets),
                                 "rust": {c: rr[c] for c in COMPONENTS} | {"allow": rr["allow"]}})
        counts["pinned"] += sum(p["_used"] for p in pins) - before
        say(f"{scen['name']}: {len(rust)} steps, {time.monotonic() - t:.1f} s, "
            f"{sum(1 for f in failures if f['scenario'] == scen['name'])} failures")
    if not args.only and not args.scenarios:
        for n in norms:
            # "timing": a line Go writes only when a race goes one way.
            if n["_used"] == 0 and not n.get("timing"):
                failures.append({"kind": "stale_normalisation", "class": n["class"]})
        for p in pins:
            if p["_used"] == 0:
                failures.append({"kind": "stale_pin", "class": p["class"], "scenario": p["scenario"],
                                 "step": p["step"]})
    counts["failures"] = len(failures)
    scen_meta = [{"name": s["name"], "profile": s.get("profile", "edge"), "env": s.get("env", {}),
                  "clock": s.get("clock"), "vpn": templated({"raw": doc_bytes(s.get("vpn")).hex()}, secrets)
                  if s.get("vpn") is not None else None,
                  "link": templated({"raw": doc_bytes(s.get("link")).hex()}, secrets) if s.get("link") else None,
                  "peers": s.get("peers", [])} for s in scens]
    export = {"version": EXPORT_VERSION, "run_id": args.run_id, "seed": args.seed, "scenarios": scen_meta,
              "steps": export_steps, "counts": counts}
    report = {"run_id": args.run_id, "seed": args.seed, "counts": counts,
              "seconds": round(time.monotonic() - t_start, 1),
              "failures": json.loads(secrets.redact(json.dumps(failures))),
              "pins": [{"class": p["class"], "used": p["_used"]} for p in pins],
              "go_normalisations": [{"class": n["class"], "used": n["_used"]} for n in norms]}
    rep_text = json.dumps(report, indent=1, sort_keys=True)
    exp_text = json.dumps(export, sort_keys=True)
    scan_blobs += [("the report", rep_text.encode()), ("the export", exp_text.encode()),
                   ("run.py's output", "\n".join(OUT).encode())]
    leaks = [(w, secrets.hits(b)) for w, b in scan_blobs if secrets.hits(b)]
    for w, n in leaks:
        failures.append({"kind": "secret_leak", "where": w, "count": n})
    counts["failures"] = len(failures)
    if leaks:
        # A leak: the report is a stub with the failure kinds only (any
        # other field may be what leaked).
        report = {"failures": [{"kind": f["kind"]} for f in failures]}
        rep_text = json.dumps(report, indent=1, sort_keys=True)
    if args.report:
        Path(args.report).write_text(rep_text + "\n")
    if args.export:
        # An export only from a run with no failure: diff_fixed.rs replays
        # it as fixed expectations (a failed run's would hold them).
        if failures:
            Path(args.export).unlink(missing_ok=True)
        else:
            Path(args.export).write_text(exp_text + "\n")
    for f in report["failures"]:
        if f["kind"] == "secret_leak":
            continue  # said below, with where and how many
        say(f"FAIL {f['kind']}: {f.get('scenario', f.get('where', ''))} / {f.get('step', '')}: "
            f"{f.get('diffs', f.get('why', f.get('class', '')))}")
    if leaks:
        for w, n in leaks:
            say(f"FAIL secret_leak: {n} hit(s) in {w}")
    ctx.traefik.close()
    ctx.dns.close()
    ok = not failures
    say(f"wg-diff: {'PASS' if ok else 'FAIL'}: {counts['scenarios']} scenarios, {counts['steps']} steps "
        f"({counts['allow']} allow, {counts['deny']} deny, {counts['pinned']} pinned), {len(failures)} failures, "
        f"{counts['critical']} critical")
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except HarnessError as e:
        say(f"run.py: {e}")
        sys.exit(2)
