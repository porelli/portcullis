"""Scenarios (spec "Scenarios"), grouped for the CI matrix. A Scenario is
the fixture tree, the fakes' scripts and a list of Steps; both gates run
it one after the other (run.py). A step is one request (raw bytes, built
per side from the side's own earlier answers: session ids, cursors) plus
actions before it (file rewrites, fake scripts, waits).

Groups: startup, pipeline, protocol, companions, confirmations,
aggregate, portcullis, g28, reloads, logport (and perf, perf.py).
"""

import json

import fixtures
from clients import build

V2026 = "2026-07-28"
V2025 = "2025-11-25"
GROUPS = ("startup", "pipeline", "protocol", "companions", "confirmations", "aggregate", "portcullis",
          "g28", "reloads", "logport")
ACCEPT = "application/json, text/event-stream"


class Step:
    def __init__(self, name, request=None, before=None, pin=None, timeout=20.0, stream=None,
                 linger=0.5, wait=0.0, target="main", expect=None, fanout=False, client=None, parallel=0,
                 replay=True):
        self.target = target      # "main" | "log" (the log port)
        # False: diff_fixed.rs can't replay it (meta "replay": false; also
        # every client and parallel step).
        self.replay = replay and not client and not parallel
        # N > 0: the request sent N times at once (a barrier), compared as
        # the multiset of outcomes (run.parallel_answer) with the backend,
        # lines and stderr unordered (fanout).
        self.parallel = parallel
        if parallel:
            fanout = True
        # A whole tests/e2e/mcpclient flow instead of one request (the
        # official SDK client, as Claude Code would drive the gate):
        # {"host", "token", "method", "protocol"?, "tool"?, "args"?,
        # "elicitation"?, "elicit_answer"?}; clients.mcpclient runs it.
        self.client = client
        # "allow": Go must allow this step (a flow step); a Go deny there is
        # a harness failure, never a pass with both sides refusing.
        self.expect = expect
        # True: the answer holds a concurrent fan-out whose order Go leaves
        # unspecified (aggregate lists), compared as an unordered set.
        self.fanout = fanout
        self.name = name
        self.request = request    # callable(ctx) -> raw bytes (or bytes)
        self.before = before      # callable(ctx)
        self.pin = pin            # {"file", "class", "go_allows", "rust": {...}}
        self.timeout = timeout
        self.stream = stream      # companion name whose gated events this step releases
        self.linger = linger
        self.wait = wait          # seconds after the answer before the step's records are taken


class Scenario:
    def __init__(self, name, group, steps=(), gate="base", creds="base", attrs=None, env=None,
                 args=(), expect="serve", log_port=False, companions=None, jwks=None, hub=None,
                 setup=None, needs_companions=False, pin=None):
        self.pin = pin            # the start-up phase's pin (an exit scenario)
        self.name = name
        self.group = group
        self.steps = list(steps)
        self.gate = gate          # "base" | dict | bytes | None (absent) | callable(base) -> dict
        self.creds = creds        # "base" | dict | bytes | None
        self.attrs = attrs        # bytes | None
        self.env = env or {}      # extra env ("{hub_data}", "{data}", "{secrets}" placeholders; None = unset)
        self.args = list(args)
        self.expect = expect      # "serve" | "exit"
        self.log_port = log_port
        self.companions = companions or {}   # name -> Companion.configure kwargs
        self.jwks = jwks          # FakeJWKS.script kwargs
        self.hub = hub            # callable(fake_hub)
        self.setup = setup        # callable(ctx) after the files, before the start
        self.needs_companions = needs_companions

    @property
    def needs_mcpclient(self):
        return any(st.client for st in self.steps)

    def gate_doc(self):
        g = self.gate
        if g == "base":
            return fixtures.base_gate()
        if callable(g):
            return g(fixtures.base_gate())
        return g

    def creds_doc(self):
        return fixtures.creds_doc() if self.creds == "base" else self.creds


# --- request helpers -------------------------------------------------------------------------

def bearer(name):
    return "Bearer " + fixtures.token(name)


def rpc(method, params=None, mid=1):
    m = {"jsonrpc": "2.0", "id": mid, "method": method}
    if params is not None:
        m["params"] = params
    return m


def note(method, params=None):
    m = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        m["params"] = params
    return m


def init_params(version=V2025):
    return {"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "diff", "version": "1"}}


def meta2026(params=None):
    p = dict(params or {})
    p["_meta"] = {"io.modelcontextprotocol/protocolVersion": V2026,
                  "io.modelcontextprotocol/clientInfo": {"name": "diff", "version": "1"},
                  "io.modelcontextprotocol/clientCapabilities": {}}
    return p


def post(host, msg, token=None, session=None, version=None, accept=ACCEPT, extra=(), path="/mcp",
         raw_body=None, ctype="application/json"):
    """A request builder: callable(ctx) -> bytes. token: a corpus name or
    a callable(ctx); session: a step index (that step's Mcp-Session-Id on
    this side) or a callable(ctx)."""
    def make(ctx):
        hs = [("Host", host)]
        if token:
            hs.append(("Authorization", bearer(token) if isinstance(token, str) else token(ctx)))
        if ctype:
            hs.append(("Content-Type", ctype))
        if accept:
            hs.append(("Accept", accept))
        if version:
            hs.append(("Mcp-Protocol-Version", version))
        if session is not None:
            sid = session(ctx) if callable(session) else ctx.session_of(session)
            if sid:
                hs.append(("Mcp-Session-Id", sid))
        m = msg(ctx) if callable(msg) else msg
        if version and version >= V2026 and isinstance(m, dict) and "method" in m:
            hs.append(("Mcp-Method", m["method"]))
            name = (m.get("params") or {}).get("name") or (m.get("params") or {}).get("uri")
            if name:
                hs.append(("Mcp-Name", name))
        hs.extend(extra)
        body = raw_body if raw_body is not None else json.dumps(m, separators=(",", ":")).encode()
        return build("POST", path, hs, body)
    return make


def get(host, path="/mcp", token=None, extra=(), method="GET", session=None, accept=None):
    def make(ctx):
        hs = [("Host", host)]
        if token:
            hs.append(("Authorization", bearer(token)))
        if accept:
            hs.append(("Accept", accept))
        if session is not None:
            sid = ctx.session_of(session)
            if sid:
                hs.append(("Mcp-Session-Id", sid))
        hs.extend(extra)
        return build(method, path, hs)
    return make


def handshake(host, token, version=V2025, prefix=""):
    """initialize (step 0 of the returned list) then notifications/initialized."""
    return [
        Step(prefix + "initialize", post(host, rpc("initialize", init_params(version)), token=token)),
        Step(prefix + "initialized", post(host, note("notifications/initialized"), token=token,
                                          session=lambda ctx: ctx.session_of(prefix + "initialize"),
                                          version=version)),
    ]


def allow(steps):
    """I6: marks each step as one Go must allow (a flow's steps)."""
    for st in steps:
        st.expect = "allow"
    return steps


def in_session(host, token, init_step, msg, version=V2025, **kw):
    return post(host, msg, token=token, session=lambda ctx: ctx.session_of(init_step), version=version, **kw)


def load(groups=None):
    from scenarios import (aggregate, companions, confirmations, g28, gaps, logport, pipeline, portcullis,
                           protocol, reloads, sdk, startup)
    out = []
    for mod in (startup, pipeline, protocol, companions, confirmations, aggregate, portcullis, g28,
                reloads, logport, sdk, gaps):
        out.extend(mod.scenarios())
    names = [s.name for s in out]
    dup = {n for n in names if names.count(n) > 1}
    if dup:
        raise ValueError("duplicate scenario names: %s" % sorted(dup))
    return [s for s in out if groups is None or s.group in groups]
