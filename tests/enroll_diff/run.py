#!/usr/bin/env python3
"""Differential harness: the Go enroll against the Rust one (proof bar B).

Every scenario (scenarios.py, or --scenarios FILE) runs first against the
Go binary, then against the Rust one, each in a fresh work dir with the
fixture files (fixtures.py), the clock file, the fakes configured (the
Vault front of fake_vault.py in script / proxy mode, fake_ldap.py,
fake_keycloak.py, all on fixed loopback ports) and the binary started;
the steps run in order, then the binary is stopped. Both binaries are the
harness builds: Go `-tags diffharness`, Rust `--features diffharness`
(debug). The Rust side also gets ENROLL_DIFF_RNG_SEED (derived from
--seed and the scenario), so its run can be replayed.

D3 binding: per side, every non-deterministic value (an invite token, a
Vault token / accessor / request id, a serial, a code, a cookie, a PEM
block...) becomes a placeholder ${KIND<n>}, numbered in order of first
appearance, in the answers, the three transcripts and the log lines; a
later request template names it (${INVITE1}) and gets that side's value.
PEM blocks are compared by shape (fixtures.cert_summary / csr_summary).
${FIX:NAME} in a template is a fixture secret (fixtures.FIXTURE_SECRETS).

Compared per step: the status, every head's status line and headers (Date
by presence only), the body, the framing (Content-Length or the chunk
sizes), how the connection ended, the Vault / LDAP / Keycloak transcripts
and the log lines (stamp normalised); the pseudo-steps `start` (the
start-up's logs and transcripts) and `stop` (the rest, the exit status).

D4: a step is allow-side when either side answered < 400 or either side
made a Vault / LDAP / Keycloak call in it. An allow-side difference always
fails. A deny-side difference passes only when a pin of
<accepted>/harness.json covers it (enroll/tests/vectors/accepted/ by
default): the pin names the scenario and step (regexes), the components
that may differ (never a transcript) and each side's answer
({status, body, end, framing, logs}); Rust must deny (>= 400) unless the
pin names Rust's status itself. A pin can never accept an allow.

Secret scan: the fixture secrets embed RDSECRET<n>; that marker (raw, hex,
base64 / base64url) and each side's Vault secret-id must appear in neither
side's stderr / stdout / answers, the report, the export nor this
script's own output. Exit 0 only when proof bar B is met.

    run.py --go <bin> --rust <bin> [--vault-go URL --vault-go-dir D
           --vault-rust URL --vault-rust-dir D] [--seed N] [--report F]
           [--export F] [--accepted DIR] [--only REGEX] [--scenarios FILE]

--vault-<side>-dir is vault_setup.sh's out dir (secrets/enroll/role-id,
secret-id) of that side's own dev Vault; only proxy scenarios need them.
Linux (inside golang:1.27.4 in CI and locally), loopback only, stdlib only.
"""
import argparse
import base64
import binascii
import datetime
import hashlib
import importlib.util
import json
import os
import re
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import fixtures as fx  # noqa: E402
from fake_keycloak import FakeKeycloak, record as kc_record  # noqa: E402
from fake_ldap import FakeLdap  # noqa: E402
from fake_vault import FakeVault  # noqa: E402

EXPORT_VERSION = 1
START_TIMEOUT = 20.0
STOP_TIMEOUT = 10.0
STAMP_RE = re.compile(r"^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} ")
FIXED_PORTS = {fx.VAULT_PORT, fx.LDAP_PORT, fx.KC_PORT, fx.DEAD_PORT, *fx.LISTENERS.values()}
LOOPBACK_PORT_RE = re.compile(r"127\.0\.0\.1:(\d+)")
FIX = {
    "CLIENT_SECRET": fx.CLIENT_SECRET, "API_SECRET": fx.API_SECRET, "NODEADM_SECRET": fx.NODEADM_SECRET,
    "KC_SECRET": fx.KC_SECRET, "LDAP_PW": fx.LDAP_PW, "KC_TOKEN": fx.KC_TOKEN, "WRONG_BEARER": fx.WRONG_BEARER,
}
# The components a deny-side pin may let differ. Transcripts never: a
# difference there is a side effect, so the step is an allow.
PINNABLE = {"status", "body", "headers", "framing", "end", "logs", "shapes", "exit", "extra"}
PIN_SIDE_KEYS = {"status", "body", "end", "framing", "logs"}
TRANSCRIPTS = ("vault", "ldap", "keycloak")
# JSON string fields whose values are random per run (D3), by kind.
JSON_RANDOM = {
    "client_token": "VTOKEN", "accessor": "ACCESSOR", "entity_id": "ENTITY", "request_id": "REQID",
    "lease_id": "LEASE", "secret_id_accessor": "ACCESSOR", "token": "TOKEN", "code": "CODE",
    "password": "PASSWORD", "access_token": "ATOKEN", "id_token": "IDTOKEN", "refresh_token": "RTOKEN",
    "p12": "P12", "pkcs12": "P12", "nonce": "NONCE", "state": "STATE", "private_key": "KEY",
    "serial_number": "SERIAL", "serial": "SERIAL", "url": None,
}
JSON_FIELD_RE = re.compile(r'"([A-Za-z_]+)"\s*:\s*"((?:[^"\\]|\\.)*)"')
INVITE_RE = re.compile(r"/invite/(?!authorize\b)([A-Za-z0-9_-]{20,})")
QUERY_RE = re.compile(r"[?&](code|state|token|session_state)=([^&\s\"'<>]+)")
PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----((?:\\n|\\r|[\r\n]|[A-Za-z0-9+/=])+?)-----END \1-----")


class HarnessError(Exception):
    """A step that could not run: the scenario fails."""


# --- output with the secret scan -------------------------------------------

_out_lock = threading.Lock()
_leaked = []
_forms = set(fx.marker_forms(fx.FIXTURE_SECRETS))


def say(text):
    """Print a line; a line carrying a secret form is withheld and fails the run."""
    with _out_lock:
        if fx.scan(text.encode("utf-8", "replace"), _forms):
            _leaked.append(1)
            text = "<a line carrying a secret marker was withheld (secret scan)>"
        print(text, flush=True)


def sha(b):
    return fx.sha(b)[:16]


# --- D3 binding ------------------------------------------------------------

class Binder:
    """One side's binding table: value -> ${KIND<n>}, in order of first appearance."""

    def __init__(self, fixed, clock):
        self.map = {}  # value -> placeholder
        self.rev = {}  # placeholder -> value
        self.n = {}
        self.shapes = {}
        self.new_shapes = {}
        self.clock = clock
        for name, value in fixed.items():
            if value and len(value) >= 8:
                self.map[value] = "${%s}" % name
                self.rev["${%s}" % name] = value

    def bind(self, kind, value):
        if not value:
            return value
        ph = self.map.get(value)
        if ph is None:
            self.n[kind] = self.n.get(kind, 0) + 1
            ph = "${%s%d}" % (kind, self.n[kind])
            self.map[value] = ph
            self.rev[ph] = value
        return ph

    def _pem(self, m):
        label = m.group(1)
        norm = m.group(0).replace("\\n", "\n").replace("\\r", "\r")
        known = self.map.get(norm)
        if known:
            return known
        kind = {"CERTIFICATE": "CERT", "CERTIFICATE REQUEST": "CSR", "NEW CERTIFICATE REQUEST": "CSR"}.get(
            label, "KEY" if "PRIVATE KEY" in label else "PEM")
        ph = self.bind(kind, norm)
        body = re.sub(r"[^A-Za-z0-9+/=]", "", m.group(2).replace("\\n", "").replace("\\r", ""))
        try:
            der = base64.b64decode(body)
        except (binascii.Error, ValueError):
            der = b""
        if kind == "CERT":
            shape = fx.cert_summary(der, base=self.clock)
        elif kind == "CSR":
            shape = fx.csr_summary(der)
        else:
            shape = {"label": label, "len": len(der)}
        self.shapes[ph] = shape
        self.new_shapes[ph] = shape
        return ph

    def text(self, s):
        """s with every random value bound (discovery first, then replacement)."""
        if not s:
            return s
        s = PEM_RE.sub(self._pem, s)
        for m in JSON_FIELD_RE.finditer(s):
            kind = JSON_RANDOM.get(m.group(1), False)
            if kind and m.group(2) and not m.group(2).startswith("${"):
                self.bind(kind, m.group(2))
        for m in INVITE_RE.finditer(s):
            self.bind("INVITE", m.group(1))
        for m in QUERY_RE.finditer(s):
            if not m.group(2).startswith("${"):
                self.bind(m.group(1).upper(), m.group(2))
        for value in sorted(self.map, key=len, reverse=True):
            ph = self.map[value]
            if len(value) >= 8:
                s = s.replace(value, ph)
            else:
                s = s.replace('"%s"' % value, '"%s"' % ph)
        return s

    def header(self, k, v):
        if k.lower() == "date":
            return "<date>"
        if v in self.map:
            return self.map[v]
        if k.lower() == "set-cookie":
            name, _, rest = v.partition("=")
            val, sep, attrs = rest.partition(";")
            if val and not val.startswith("${"):
                val = self.bind("COOKIE", val)
            return self.text("%s=%s%s%s" % (name, val, sep, attrs))
        return self.text(v)

    def sub(self, template):
        """A request template with ${FIX:NAME} and this side's placeholders filled in."""
        def fix(m):
            if m.group(1) not in FIX:
                raise HarnessError("unknown fixture %s" % m.group(1))
            return FIX[m.group(1)]
        out = re.sub(r"\$\{FIX:([A-Z_]+)\}", fix, template)

        def ph(m):
            if m.group(0) not in self.rev:
                raise HarnessError("unbound placeholder %s" % m.group(0))
            return self.rev[m.group(0)]
        return re.sub(r"\$\{[A-Z_]+[0-9]*\}", ph, out)

    def take_shapes(self):
        out, self.new_shapes = self.new_shapes, {}
        return out


class ConnIds:
    """Fake connection numbers renumbered in order of first appearance."""

    def __init__(self):
        self.m = {}

    def __call__(self, n):
        if n not in self.m:
            self.m[n] = len(self.m) + 1
        return self.m[n]


# --- the enroll child ------------------------------------------------------

class Proc:
    """The enroll child; its pipes are read without threads (selectors)."""

    def __init__(self, binary, env, cwd):
        envb = {k.encode(): v.encode() for k, v in env.items()}
        self.p = subprocess.Popen([binary], env=envb, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, close_fds=True)
        self.err, self.out = bytearray(), bytearray()
        self.mark = 0
        self.sel = selectors.DefaultSelector()
        for f, buf in ((self.p.stderr, self.err), (self.p.stdout, self.out)):
            os.set_blocking(f.fileno(), False)
            self.sel.register(f, selectors.EVENT_READ, buf)

    def pump(self, timeout):
        if not self.sel.get_map():
            return False
        for key, _ in self.sel.select(timeout):
            try:
                b = os.read(key.fd, 65536)
            except BlockingIOError:
                continue
            if b:
                key.data.extend(b)
            else:
                self.sel.unregister(key.fileobj)
        return bool(self.sel.get_map())

    def new_err(self):
        """The stderr bytes since the last call (whole lines only)."""
        self.pump(0)
        end = self.err.rfind(b"\n", self.mark) + 1
        if end <= self.mark:
            return b""
        out = bytes(self.err[self.mark:end])
        self.mark = end
        return out

    def wait_ready(self, timeout):
        """'ready' once every listener accepts, 'exited', else 'hung'."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.pump(0.02)
            if self.p.poll() is not None:
                return "exited"
            ok = True
            for port in fx.LISTENERS.values():
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                except OSError:
                    ok = False
                    break
            if ok:
                return "ready"
        return "hung"

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
        end = time.monotonic() + STOP_TIMEOUT
        while self.p.poll() is None and time.monotonic() < end:
            self.pump(0.02)
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        end = time.monotonic() + 5
        while self.pump(0.05) and time.monotonic() < end:
            pass
        self.sel.close()
        self.p.stderr.close()
        self.p.stdout.close()
        return self.p.returncode


def norm_logs(raw, binder):
    out = []
    for line in raw.decode("latin-1").splitlines():
        line = STAMP_RE.sub("${STAMP} ", line)
        line = LOOPBACK_PORT_RE.sub(lambda m: m.group(0) if int(m.group(1)) in FIXED_PORTS else "127.0.0.1:${PORT}",
                                    line)
        out.append(binder.text(line))
    return out


# --- the world: the fakes on their fixed ports ------------------------------

class World:
    def __init__(self):
        self.vault = FakeVault()
        self.ldap = FakeLdap()
        self.kc = FakeKeycloak()

    def close(self):
        for f in (self.vault, self.ldap, self.kc):
            f.close()

    def configure(self, scen, step=None, upstream=None):
        src = step if step is not None else scen
        if "vault" in src:
            v = src["vault"] or {}
            mode = v.get("mode", "down")
            self.vault.configure(mode, upstream=upstream if mode == "proxy" else None,
                                 answers=v.get("answers"), faults=v.get("faults"))
        elif step is None:
            self.vault.configure("down")
        if "ldap" in src or step is None:
            lc = src.get("ldap") or {}
            self.ldap.set_directory(lc.get("directory"), down=bool(lc.get("down")))
        if "keycloak" in src or step is None:
            kc = src.get("keycloak") or {}
            self.kc.configure(kc.get("mode", "ok"), users=kc.get("users"), expires_in=kc.get("expires_in", 300))

    def sizes(self):
        with self.vault.lock, self.ldap.lock, self.kc.lock:
            return len(self.vault.log), len(self.ldap.log), len(self.kc.log)

    def drop(self):
        self.vault.take()
        self.ldap.take()
        self.kc.take()


def settle(world, proc, min_s=0.15, max_s=3.0):
    """Waits until no fake records and no log line arrive for min_s."""
    end = time.monotonic() + max_s
    last = None
    still = time.monotonic()
    while time.monotonic() < end:
        proc.pump(0.03)
        cur = (world.sizes(), len(proc.err))
        if cur != last:
            last, still = cur, time.monotonic()
        elif time.monotonic() - still >= min_s:
            return


def transcripts(world, binder, conns):
    vault = []
    for e in world.vault.take():
        req = e["req"]
        heads, _ = fx._parse_answers(e["resp"]) if e["resp"] else ([], b"")
        st = int(heads[-1][0].split(" ")[1]) if heads else None
        vault.append({
            "conn": conns["vault"](e["conn"]), "method": req.method, "target": binder.text(req.target),
            "headers": [[k, binder.header(k, v)] for k, v in req.headers],
            "body": binder.text(req.body.decode("latin-1")), "status": st,
            "answer": binder.text(heads[-1][3].decode("latin-1")) if heads else "",
            "close": e["close"], "fault": e["meta"].get("fault"),
        })
    ldap = []
    for e in world.ldap.take():
        e = dict(e)
        e["conn"] = conns["ldap"](e["conn"])
        ldap.append(json.loads(binder.text(json.dumps(e, sort_keys=True, default=str))))
    kc = []
    for e in world.kc.take():
        r = kc_record(e)
        r["conn"] = conns["keycloak"](r["conn"])
        r["target"] = binder.text(r["target"])
        r["body"] = binder.text(r["body"])
        kc.append(r)
    return {"vault": vault, "ldap": ldap, "keycloak": kc}


def answer_summary(a, binder, head_request):
    heads = []
    parsed, rest = fx._parse_answers(a.raw, head_request) if a.raw else ([], b"")
    for status, hdrs, framing, body in parsed:
        heads.append({"status_line": status, "headers": [[k, binder.header(k, v)] for k, v in hdrs],
                      "framing": framing, "body": binder.text(body.decode("latin-1"))})
    return {"status": a.status, "heads": heads, "end": a.end, "extra": binder.text(rest.decode("latin-1"))}


def build_request(req, binder):
    if "raw" in req:
        raw = req["raw"]
        if isinstance(raw, str):
            raw = raw.encode("latin-1")
        return binder.sub(raw.decode("latin-1")).encode("latin-1")
    body = req.get("body", "")
    if isinstance(body, (bytes, bytearray)):
        body = bytes(body).decode("latin-1")
    body = binder.sub(body).encode("latin-1")
    headers = [(k, binder.sub(v)) for k, v in req.get("headers", [])]
    return fx.request(req["method"], binder.sub(req["target"]), body=body, headers=headers,
                      host=req.get("host", "enroll." + fx.DOMAIN), close=req.get("close", True), cl=req.get("cl"))


def write_clock(work, value):
    p = os.path.join(work, "clock")
    with open(p + ".tmp", "w") as f:
        f.write(value + "\n")
    os.replace(p + ".tmp", p)


def run_side(binary, side, scen, ctx):
    """One side's run of a scenario: [step results], each {name, answer, transcripts, logs, ...}."""
    vmode = (scen.get("vault") or {}).get("mode", "down")
    if vmode == "proxy":
        if side not in ctx["vaults"]:
            raise HarnessError("a proxy scenario needs --vault-%s / --vault-%s-dir" % (side, side))
        upstream, role_id, secret_id = ctx["vaults"][side]
    else:
        upstream, role_id, secret_id = None, scen.get("role_id", "role"), scen.get("secret_id", "secret")
    clock = scen["_clock"]
    base = fx.parse_rfc3339(clock)
    binder = Binder(dict({"FIX:%s" % k: v for k, v in FIX.items()}, ROLE_ID=role_id, SECRET_ID=secret_id), base)
    conns = {k: ConnIds() for k in TRANSCRIPTS}
    world = ctx["world"]
    work = tempfile.mkdtemp(prefix="ed-%s-" % side)
    results = []
    raw_answers = []
    try:
        fx.write_fixture_files(work, role_id, secret_id, scen.get("files"))
        write_clock(work, clock)
        world.configure(scen, upstream=upstream)
        world.drop()
        env = fx.env_for(work, scen.get("env"))
        if side == "rust":
            env["ENROLL_DIFF_RNG_SEED"] = "enroll-diff:%s:%s" % (ctx["seed"], scen["name"])
        proc = Proc(binary, env, work)
        state = proc.wait_ready(START_TIMEOUT)
        settle(world, proc)
        start = {"name": "start", "kind": "start", "state": state, "status": 0,
                 "transcripts": transcripts(world, binder, conns), "logs": norm_logs(proc.new_err(), binder),
                 "shapes": binder.take_shapes()}
        results.append(start)
        now = base
        for step in scen["steps"]:
            r = {"name": step["name"], "kind": "step", "listener": step["listener"]}
            if state != "ready":
                r.update(status=0, answer={"not_run": state}, transcripts={k: [] for k in TRANSCRIPTS}, logs=[],
                         shapes={})
                results.append(r)
                continue
            if "clock" in step:
                c = step["clock"]
                now = now + float(c[1:]) if c.startswith("+") else fx.parse_rfc3339(c)
                write_clock(work, fx.rfc3339(now))
            r["clock"] = fx.rfc3339(now)
            world.configure(scen, step=step, upstream=upstream)
            req = build_request(step["request"], binder)
            head = step["request"].get("method") == "HEAD"
            a = fx.exchange(fx.LISTENERS[step["listener"]], req, timeout=step.get("timeout", 30.0), head_request=head)
            raw_answers.append(a.raw)
            settle(world, proc)
            # Transcripts first (the order of first appearance follows the
            # request's own flow: Vault / LDAP / Keycloak, then the answer).
            r["transcripts"] = transcripts(world, binder, conns)
            r["answer"] = answer_summary(a, binder, head)
            r["status"] = a.status
            r["logs"] = norm_logs(proc.new_err(), binder)
            r["shapes"] = binder.take_shapes()
            results.append(r)
        code = proc.stop()
        tail = proc.err[proc.mark:]
        stop = {"name": "stop", "kind": "stop", "status": 0, "exit": code,
                "transcripts": transcripts(world, binder, conns), "logs": norm_logs(bytes(tail), binder),
                "shapes": binder.take_shapes()}
        results.append(stop)
        forms = set(_forms) | set(fx.marker_forms([secret_id] if len(secret_id) >= 8 else []))
        leaks = []
        if fx.scan(bytes(proc.err), forms) or fx.scan(bytes(proc.out), forms):
            leaks.append("logs")
        for i, raw in enumerate(raw_answers):
            if fx.scan(raw, forms):
                leaks.append("the answer of step %s" % scen["steps"][i]["name"])
        if proc.out:
            stop["stdout_sha"] = sha(bytes(proc.out))
        return {"steps": results, "leaks": leaks, "binder": binder}
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --- comparison and D4 -----------------------------------------------------

def components(r):
    """A step result as its compared components."""
    a = r.get("answer") or {}
    heads = a.get("heads") or []
    final = heads[-1] if heads else {}
    c = {
        "status": r.get("status"),
        "headers": [[h["status_line"], h["headers"]] for h in heads],
        "body": [h["body"] for h in heads],
        "framing": [h["framing"] for h in heads],
        "end": a.get("end"),
        "extra": a.get("extra"),
        "logs": r.get("logs"),
        "shapes": r.get("shapes"),
        "state": r.get("state"),
        "not_run": a.get("not_run"),
        "exit": r.get("exit"),
    }
    for k in TRANSCRIPTS:
        c[k] = (r.get("transcripts") or {}).get(k)
    c["_final_body"] = final.get("body")
    c["_final_framing"] = final.get("framing")
    return c


def is_allow(go, rust):
    for c in (go, rust):
        if c["status"] and c["status"] < 400:
            return True
        if any(c[k] for k in TRANSCRIPTS):
            return True
    return False


def side_matches(want, c):
    for k, v in (want or {}).items():
        actual = {"status": c["status"], "body": c["_final_body"], "end": c["end"], "framing": c["_final_framing"],
                  "logs": c["logs"]}[k]
        if actual != v:
            return False
    return True


def find_pin(pins, scen, step, diffs, go, rust):
    for p in pins:
        if not re.search(p["scenario"], scen) or not re.search(p["step"], step):
            continue
        if not set(diffs) <= set(p["may_differ"]):
            continue
        if not (rust["status"] and rust["status"] >= 400) and "status" not in (p.get("rust") or {}):
            continue
        if side_matches(p.get("go"), go) and side_matches(p.get("rust"), rust):
            return p
    return None


def compare_step(scen, go_r, rust_r, pins):
    """(verdict, diffs, klass, pin id): verdict ok | accepted | fail."""
    go, rust = components(go_r), components(rust_r)
    diffs = sorted(k for k in go if not k.startswith("_") and go[k] != rust[k])
    klass = "allow" if is_allow(go, rust) else "deny"
    if not diffs:
        return "ok", [], klass, None
    if klass == "allow":
        return "fail", diffs, klass, None
    pin = find_pin(pins, scen, go_r["name"], diffs, go, rust)
    if pin:
        return "accepted", diffs, klass, pin["id"]
    return "fail", diffs, klass, None


def describe(diffs, go_r, rust_r):
    go, rust = components(go_r), components(rust_r)
    parts = []
    for d in diffs:
        if d == "status":
            parts.append("status go %s, rust %s" % (go["status"], rust["status"]))
        elif d in TRANSCRIPTS:
            parts.append("%s transcript (go %d items, rust %d)" % (d, len(go[d] or []), len(rust[d] or [])))
        elif d == "logs":
            parts.append("log lines (go %d, rust %d)" % (len(go["logs"] or []), len(rust["logs"] or [])))
        else:
            parts.append(d)
    return ", ".join(parts)


def load_pins(path):
    if not path:
        return []
    p = Path(path)
    f = p / "harness.json" if p.is_dir() else p
    if not f.exists():
        return []
    doc = json.loads(f.read_text())
    pins = doc.get("pins", [])
    seen = set()
    for pin in pins:
        for k in ("id", "class", "scenario", "step", "may_differ", "why"):
            if k not in pin:
                raise HarnessError("pin %s: no %s" % (pin.get("id"), k))
        if pin["id"] in seen:
            raise HarnessError("pin %s twice" % pin["id"])
        seen.add(pin["id"])
        bad = set(pin["may_differ"]) - PINNABLE
        if bad:
            raise HarnessError("pin %s: %s can't be pinned (only deny-side answer parts)" % (pin["id"], sorted(bad)))
        for side in ("go", "rust"):
            extra = set(pin.get(side) or {}) - PIN_SIDE_KEYS
            if extra:
                raise HarnessError("pin %s: %s.%s unknown" % (pin["id"], side, sorted(extra)))
    return pins


# --- report / export -------------------------------------------------------

def redact_obj(o, secrets):
    if isinstance(o, str):
        return fx.redact(o, secrets)
    if isinstance(o, list):
        return [redact_obj(x, secrets) for x in o]
    if isinstance(o, dict):
        return {k: redact_obj(v, secrets) for k, v in o.items()}
    return o


def report_side(r):
    out = {k: r.get(k) for k in ("status", "state", "exit", "logs", "shapes", "transcripts", "clock")}
    out["answer"] = r.get("answer")
    return out


def export_step(scen, step_def, r):
    a = r.get("answer") or {}
    heads = a.get("heads") or []
    final = heads[-1] if heads else {}
    req = None
    if step_def is not None:
        req = json.loads(json.dumps(step_def["request"], default=lambda b: {"hex": bytes(b).hex()}))
    return {"scenario": scen["name"], "step": r["name"], "kind": r["kind"], "clock": r.get("clock", scen["_clock"]),
            "listener": r.get("listener"), "request": req,
            "rust": {"status": r.get("status"), "heads": [[h["status_line"], h["headers"]] for h in heads],
                     "headers": final.get("headers"), "body": final.get("body"), "framing": final.get("framing"),
                     "end": a.get("end"), "shapes": r.get("shapes"), "transcript": r.get("transcripts"),
                     "logs": r.get("logs"), "exit": r.get("exit"), "state": r.get("state")}}


def write_scanned(path, obj, what, forms):
    text = json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=True, default=str) + "\n"
    if fx.scan(text.encode("utf-8", "surrogateescape"), forms):
        say("FAIL secret scan: the %s carries a secret marker; not written" % what)
        return False
    Path(path).write_text(text, encoding="utf-8", errors="surrogateescape")
    return True


def load_scenarios(path, seed):
    spec = importlib.util.spec_from_file_location("enroll_diff_scenarios", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.scenarios(seed)


def vault_side(url, d):
    if not url and not d:
        return None
    if not (url and d):
        raise HarnessError("--vault-<side> and --vault-<side>-dir go together")
    m = re.match(r"^http://([^/:]+):(\d+)/?$", url)
    if not m:
        raise HarnessError("a Vault URL is http://<host>:<port>")
    rid = Path(d, "secrets", "enroll", "role-id").read_text().strip()
    sid = Path(d, "secrets", "enroll", "secret-id").read_text().strip()
    return (m.group(1), int(m.group(2))), rid, sid


def bin_id(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return {"name": os.path.basename(path), "sha256": h.hexdigest()}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--go", required=True)
    ap.add_argument("--rust", required=True)
    ap.add_argument("--vault-go")
    ap.add_argument("--vault-go-dir")
    ap.add_argument("--vault-rust")
    ap.add_argument("--vault-rust-dir")
    ap.add_argument("--seed", default=os.environ.get("ENROLL_DIFF_SEED", "1"))
    ap.add_argument("--report")
    ap.add_argument("--export")
    ap.add_argument("--accepted", default=str(ROOT / "enroll" / "tests" / "vectors" / "accepted"))
    ap.add_argument("--only", help="run only the scenarios whose name matches this regex")
    ap.add_argument("--scenarios", default=str(HERE / "scenarios.py"))
    a = ap.parse_args()
    go_bin, rust_bin = os.path.abspath(a.go), os.path.abspath(a.rust)
    run_id = os.environ.get("GITHUB_RUN_ID", "local")
    say("enroll diff: seed %s (ENROLL_DIFF_SEED=%s repeats it), run %s" % (a.seed, a.seed, run_id))
    for b in (go_bin, rust_bin):
        if not os.access(b, os.X_OK):
            say("FAIL precondition: %s is not an executable" % b)
            return 1
    try:
        pins = load_pins(a.accepted)
        vaults = {}
        for side, url, d in (("go", a.vault_go, a.vault_go_dir), ("rust", a.vault_rust, a.vault_rust_dir)):
            v = vault_side(url, d)
            if v:
                vaults[side] = v
                if len(v[2]) >= 8:
                    _forms.update(fx.marker_forms([v[2]]))
    except (HarnessError, OSError, ValueError) as e:
        say("FAIL precondition: %s" % e)
        return 1
    scens = load_scenarios(a.scenarios, a.seed)
    names = [s["name"] for s in scens]
    if len(set(names)) != len(names):
        say("FAIL precondition: duplicate scenario names")
        return 1
    if a.only:
        rx = re.compile(a.only)
        scens = [s for s in scens if rx.search(s["name"])]
    if not scens:
        say("FAIL zero scenarios run")
        return 1
    say("note: %d pins loaded from %s" % (len(pins), a.accepted))

    try:
        world = World()
    except OSError as e:
        say("FAIL precondition: a fake's port is taken: %s" % e)
        return 1
    ctx = {"world": world, "vaults": vaults, "seed": a.seed}
    t0 = time.monotonic()
    failed = []
    report = {"run_id": run_id, "seed": a.seed, "go": bin_id(go_bin), "rust": bin_id(rust_bin), "scenarios": []}
    export = {"version": EXPORT_VERSION, "run_id": run_id, "seed": a.seed, "scenarios": [], "steps": []}
    counts = {"scenarios": 0, "steps": 0, "allow": 0, "deny": 0, "accepted": {}, "failed_steps": 0,
              "failed_scenarios": 0}
    secrets = list(FIX.values()) + [v[2] for v in vaults.values()]
    pins_used = set()
    try:
        for scen in scens:
            counts["scenarios"] += 1
            scen["_clock"] = scen.get("clock", "live")
            if scen["_clock"] == "live":
                scen["_clock"] = fx.rfc3339(float(int(time.time())))
            rep = {"name": scen["name"], "ok": True, "problems": [], "steps": []}
            try:
                go = run_side(go_bin, "go", scen, ctx)
                rust = run_side(rust_bin, "rust", scen, ctx)
            except Exception as e:  # noqa: BLE001 - a scenario that can't run fails
                msg = "harness: %s: %s" % (type(e).__name__, e)
                rep["ok"] = False
                rep["problems"].append(msg)
                say("FAIL %s: %s" % (scen["name"], msg))
                failed.append(scen["name"])
                report["scenarios"].append(rep)
                continue
            for side, res in (("go", go), ("rust", rust)):
                for where in res["leaks"]:
                    rep["problems"].append("secret scan: a marker in %s's %s" % (side, where))
                    say("FAIL %s: secret scan: a marker in %s's %s" % (scen["name"], side, where))
            defs = {s["name"]: s for s in scen["steps"]}
            for g, r in zip(go["steps"], rust["steps"]):
                counts["steps"] += 1
                verdict, diffs, klass, pin = compare_step(scen["name"], g, r, pins)
                counts[klass] += 1
                label = "%s/%s" % (scen["name"], g["name"])
                st = {"step": g["name"], "class": klass, "verdict": verdict, "diffs": diffs, "pin": pin,
                      "go": report_side(g), "rust": report_side(r)}
                if verdict == "fail":
                    side_word = "allow-side" if klass == "allow" else "deny-side, not pinned"
                    msg = "%s diff: %s" % (side_word, describe(diffs, g, r))
                    rep["problems"].append("%s: %s" % (g["name"], msg))
                    counts["failed_steps"] += 1
                    say("FAIL %s: %s" % (label, msg))
                elif verdict == "accepted":
                    counts["accepted"][pin] = counts["accepted"].get(pin, 0) + 1
                    pins_used.add(pin)
                    say("accepted %s: pin %s (%s)" % (label, pin, describe(diffs, g, r)))
                rep["steps"].append(st)
                export["steps"].append(export_step(scen, defs.get(g["name"]) if g["kind"] == "step" else None, r))
            if rep["problems"]:
                rep["ok"] = False
                failed.append(scen["name"])
            else:
                say("ok   %s (%d steps)" % (scen["name"], len(scen["steps"])))
            report["scenarios"].append(rep)
            export["scenarios"].append({"name": scen["name"], "clock": scen["_clock"], "setup": json.loads(json.dumps(
                {k: scen.get(k) for k in ("env", "files", "vault", "ldap", "keycloak")},
                default=lambda b: {"hex": bytes(b).hex()}))})
    finally:
        world.close()
    for p in pins:
        if p["id"] not in pins_used:
            say("note: pin %s matched no step this run" % p["id"])
    counts["failed_scenarios"] = len(failed)
    report["counts"] = export["counts"] = counts
    forms = set(_forms)
    if a.report and not write_scanned(a.report, redact_obj(report, secrets), "report", forms):
        failed.append("<report>")
    if a.export:
        if failed:
            say("export not written: the run failed")
        else:
            exp = redact_obj(export, secrets)
            if not write_scanned(a.export, exp, "export", forms):
                failed.append("<export>")
    took = time.monotonic() - t0
    if _leaked:
        failed.append("<output>")
        say("FAIL secret scan: run.py's own output carried a secret marker")
    if failed:
        say("FAIL: %d of %d scenarios differ or could not run (%.0f s)" % (len(failed), len(scens), took))
        return 1
    acc = sum(counts["accepted"].values())
    say("PASS: %d scenarios, %d steps (%d allow-side, %d deny-side), %d accepted deny-side diffs %s, zero "
        "unaccepted differences (%.0f s)" % (counts["scenarios"], counts["steps"], counts["allow"], counts["deny"],
                                            acc, json.dumps(counts["accepted"], sort_keys=True), took))
    return 0


if __name__ == "__main__":
    sys.exit(main())
