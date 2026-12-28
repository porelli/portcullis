"""Fake companions (spec "Fakes"): one scripted MCP server per upstream
alias, independent of both SDKs. Streamable HTTP as go-sdk's servers
speak it: 2025-11-25 stateful (initialize hands out Mcp-Session-Id, the
standalone GET stream, DELETE), 2026-07-28 stateless (server/discover,
subscriptions/listen); JSON or SSE answers; tools / resources / prompts
with pagination and annotations; server-to-client requests on a call's
stream; scripted faults (oversize, slow, malformed SSE / JSON-RPC, unknown
ids, Set-Cookie, redirects, resets). Every request is recorded (fakehttp).

The script is a dict (Companion.script): keys below in DEFAULTS. A tool's
behaviour is script["tools"][name] (see call()).
"""

import json
import threading
import time

from fakehttp import RESET, Answer, Fake

V2026 = "2026-07-28"
V2025 = "2025-11-25"

DEFAULT_TOOLS = [
    {"name": "list_issues", "inputSchema": {"type": "object"}},
    {"name": "create_issue", "inputSchema": {"type": "object"}},
    {"name": "repo_write", "inputSchema": {"type": "object"}},
    {"name": "delete_repo", "inputSchema": {"type": "object"}},
    {"name": "wipe", "inputSchema": {"type": "object"}, "annotations": {"destructiveHint": True}},
    {"name": "update_write", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}},
]

DEFAULTS = {
    "versions": [V2026, V2025],   # what the server supports
    "sse": False,                 # answer POSTs as an event stream
    "event_ids": False,           # SSE events carry ids
    "page_size": 0,               # 0 = one page
    "tools": None,                # list of tool dicts (DEFAULT_TOOLS)
    "behaviour": {},              # tool name -> behaviour dict (call())
    "get_stream": "open",         # "open" | "405"
    "set_cookie": True,           # try to set a cookie through the gate
    "list_changed": True,         # capabilities.tools.listChanged
    "fault": None,                # every POST: "reset" | "500" | "redirect" | "not_json" | "html"
    "list_delay": 0.0,            # seconds before each tools/list answer (the aggregate's fan-out order)
}


def rpc_result(mid, result):
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def rpc_error(mid, code, message):
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def enc(v):
    return json.dumps(v, separators=(",", ":"), sort_keys=True).encode()


def sse_event(msg, eid=None):
    out = b""
    if eid is not None:
        out += b"id: " + eid.encode() + b"\n"
    return out + b"event: message\ndata: " + (msg if isinstance(msg, bytes) else enc(msg)) + b"\n\n"


class Companion(Fake):
    """One upstream (also the fake Hub's /mcp/admin and /mcp/people)."""

    def __init__(self, name):
        self.name = name
        self.closing = threading.Event()
        self.reset()

    def reset(self):
        self.closing.set()  # end the streams a previous run left open
        self.closing = threading.Event()
        self.script = dict(DEFAULTS)
        self.sessions = {}
        self.nsess = 0
        self.lock = threading.Lock()
        self.pending = {}    # server-request id -> Event (the client's answer)
        self.answers = {}
        self.gates = []      # the streaming proof's release gates, in order
        self.late = []       # gates that timed out instead (event indexes)
        self.nreq = 0

    def configure(self, **kw):
        for k, v in kw.items():
            if k not in DEFAULTS:
                raise KeyError(k)
            self.script[k] = v

    def release(self, k):
        """Downstream event k-1 arrived: let upstream event k go."""
        with self.lock:
            gates = list(self.gates)
        if 0 <= k < len(gates):
            gates[k].set()

    # --- HTTP -------------------------------------------------------------------------

    def _headers(self, extra=()):
        h = list(extra)
        if self.script["set_cookie"]:
            h.append(("Set-Cookie", "upstream=1; Path=/"))
        return h

    def answer(self, rec):
        m = rec["method"]
        hdr = {k.lower(): v for k, v in rec["headers"]}
        version = hdr.get("mcp-protocol-version", "")
        if m == "DELETE":
            sid = hdr.get("mcp-session-id", "")
            with self.lock:
                known = self.sessions.pop(sid, None) is not None
            return Answer(204 if known else 404, self._headers(), b"")
        if m == "GET":
            if self.script["get_stream"] == "405" or version >= V2026:
                return Answer(405, self._headers([("Allow", "POST, DELETE")]), b"method not allowed\n")
            return Answer(200, self._headers([("Content-Type", "text/event-stream")]), self._idle_stream())
        if m != "POST":
            return Answer(405, self._headers(), b"")
        fault = self.script["fault"]
        if fault == "reset":
            return RESET
        if fault == "500":
            return Answer(500, self._headers([("Content-Type", "text/plain")]), b"upstream broke\n")
        if fault == "redirect":
            return Answer(307, self._headers([("Location", "http://elsewhere.invalid/mcp")]), b"")
        if fault == "html":
            return Answer(200, self._headers([("Content-Type", "text/html")]), b"<html>hi</html>")
        try:
            msg = json.loads(rec["body"])
        except ValueError:
            return Answer(400, self._headers([("Content-Type", "text/plain")]), b"bad json\n")
        if fault == "not_json":
            return Answer(200, self._headers([("Content-Type", "application/json")]), b"{not json")
        if not isinstance(msg, dict):
            return Answer(400, self._headers(), b"")
        if "method" not in msg:  # the client's answer to our request
            ev = self.pending.get(json.dumps(msg.get("id")))
            if ev is not None:
                self.answers[json.dumps(msg.get("id"))] = msg
                ev.set()
            return Answer(202, self._headers(), b"")
        method = msg["method"]
        stateful = version < V2026 or method == "initialize"
        extra = []
        if method == "initialize":
            with self.lock:
                self.nsess += 1
                sid = "%s-s%d" % (self.name.replace("/", "-"), self.nsess)
                self.sessions[sid] = True
            extra.append(("Mcp-Session-Id", sid))
        elif stateful and version and method != "server/discover":
            sid = hdr.get("mcp-session-id", "")
            if sid not in self.sessions:
                return Answer(404, self._headers([("Content-Type", "text/plain")]), b"session not found\n")
        if "id" not in msg:  # a notification
            return Answer(202, self._headers(extra), b"")
        if method == "subscriptions/listen":
            return Answer(200, self._headers([("Content-Type", "text/event-stream")] + extra), self._idle_stream())
        with self.lock:
            self.nreq += 1
            key = "%s#%d" % (self.name, self.nreq)
        reply = self.dispatch(msg, version, key)
        if isinstance(reply, Answer) or reply is RESET:
            return reply
        if isinstance(reply, list):  # an event list (a call's stream)
            return Answer(200, self._headers([("Content-Type", "text/event-stream")] + extra), iter(reply))
        if self.script["sse"]:
            eid = "e1" if self.script["event_ids"] else None
            return Answer(200, self._headers([("Content-Type", "text/event-stream")] + extra), iter([sse_event(reply, eid)]))
        return Answer(200, self._headers([("Content-Type", "application/json")] + extra), enc(reply))

    def _idle_stream(self):
        closing = self.closing

        def gen():
            # An open stream: a comment now and then until the run ends.
            for _ in range(600):
                if closing.wait(0.5):
                    return
                yield b": keep-alive\n\n" if _ % 20 == 19 else b""
        return gen()

    # --- MCP ----------------------------------------------------------------------------

    def tools(self):
        return self.script["tools"] if self.script["tools"] is not None else DEFAULT_TOOLS

    def page(self, items, cursor, key):
        size = self.script["page_size"]
        start = 0
        if cursor:
            if not cursor.startswith("page-"):
                return None
            try:
                start = int(cursor[5:])
            except ValueError:
                return None
        if not size:
            return {key: items[start:]}
        out = {key: items[start:start + size]}
        if start + size < len(items):
            out["nextCursor"] = "page-%d" % (start + size)
        return out

    def caps(self):
        return {"tools": {"listChanged": self.script["list_changed"]}, "resources": {}, "prompts": {}}

    def dispatch(self, msg, version, key):
        mid, method = msg.get("id"), msg["method"]
        params = msg.get("params") or {}
        sup = self.script["versions"]
        info = {"name": self.name, "version": "1"}
        if method == "server/discover":
            if V2026 not in sup:
                return rpc_error(mid, -32601, "method not found")
            return rpc_result(mid, {"supportedVersions": sup, "capabilities": self.caps(),
                                    "_meta": {"io.modelcontextprotocol/serverInfo": info}})
        if method == "initialize":
            want = params.get("protocolVersion", "")
            pv = want if want in sup else sup[0]
            return rpc_result(mid, {"protocolVersion": pv, "capabilities": self.caps(), "serverInfo": info})
        if method == "ping":
            return rpc_result(mid, {})
        lists = {"tools/list": ("tools", self.tools()),
                 "resources/list": ("resources", [{"uri": "file:///r%d" % i, "name": "r%d" % i} for i in range(3)]),
                 "resources/templates/list": ("resourceTemplates", [{"uriTemplate": "file:///t/{x}", "name": "t"}]),
                 "prompts/list": ("prompts", [{"name": "p%d" % i} for i in range(3)])}
        if method in lists:
            k, items = lists[method]
            if method == "tools/list" and self.script["list_delay"]:
                time.sleep(self.script["list_delay"])
            res = self.page(items, params.get("cursor", ""), k)
            if res is None:
                return rpc_error(mid, -32602, "invalid cursor")
            return rpc_result(mid, res)
        if method == "resources/read":
            return rpc_result(mid, {"contents": [{"uri": params.get("uri", ""), "text": "content"}]})
        if method == "prompts/get":
            return rpc_result(mid, {"messages": [{"role": "user", "content": {"type": "text", "text": "hi"}}]})
        if method == "tools/call":
            return self.call(mid, params, key)
        return rpc_error(mid, -32601, "method not found")

    def call(self, mid, params, key):
        name = params.get("name", "")
        b = self.script["behaviour"].get(name, {})
        kind = b.get("kind", "ok")
        ok = rpc_result(mid, {"content": [{"type": "text", "text": "ok " + name}]})
        if kind == "ok":
            return ok
        if kind == "error":
            return rpc_error(mid, b.get("code", -32000), b.get("message", "tool failed"))
        if kind == "is_error":
            return rpc_result(mid, {"content": [{"type": "text", "text": "failed"}], "isError": True})
        if kind == "slow":
            time.sleep(b.get("seconds", 1.0))
            return ok
        if kind == "big":  # a text result of n bytes (D21: seed + sha256 in exports)
            return rpc_result(mid, {"content": [{"type": "text", "text": "x" * b["bytes"]}]})
        if kind == "unknown_id":
            return rpc_result("not-" + json.dumps(mid), {"content": []})
        if kind == "reset":
            return RESET
        if kind == "malformed_sse":
            return [b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\n\n"]
        if kind == "events":  # n progress notifications then the result, each gated
            # (b["gated"] False: all at once, for a gate that relays none of
            # them downstream: perf's sse_100x64k)
            n = b.get("n", 3)
            eid = self.script["event_ids"]
            gated = b.get("gated", True)
            with self.lock:
                self.gates = []  # one gated stream at a time
            out = []
            for k in range(n):
                note = {"jsonrpc": "2.0", "method": "notifications/progress",
                        "params": {"progressToken": (params.get("_meta") or {}).get("progressToken", 1),
                                   "progress": k + 1, "total": n + 1}}
                if b.get("pad"):  # perf: an event of about that many bytes
                    note["params"]["message"] = "x" * b["pad"]
                ev = sse_event(note, "e%d" % k if eid else None)
                out.append(self._gated(key, k, ev) if gated else ev)
            ev = sse_event(ok, "e%d" % n if eid else None)
            out.append(self._gated(key, n, ev) if gated else ev)
            return out
        if kind == "elicit":  # a server request on the call's stream (elicitation/create,
            # or b["method"]: sampling/createMessage, roots/list), then the result
            rid = "elicit-1"
            ev = threading.Event()
            self.pending[json.dumps(rid)] = ev
            req = {"jsonrpc": "2.0", "id": rid, "method": b.get("method", "elicitation/create"),
                   "params": b["params"]}
            closing = self.closing

            def result():
                for _ in range(100):
                    if ev.wait(0.1) or closing.is_set():
                        break
                got = self.answers.get(json.dumps(rid))
                act = ((got or {}).get("result") or {}).get("action", "none")
                return sse_event(rpc_result(mid, {"content": [{"type": "text", "text": "elicit " + act}]}))
            return [sse_event(req), result]
        if kind == "input_required":
            return rpc_result(mid, dict(b.get("result", {"resultType": "input_required", "inputRequests": {}})))
        raise ValueError(kind)

    def _gated(self, key, k, data):
        ev = threading.Event()
        with self.lock:
            self.gates.append(ev)
        closing = self.closing

        def chunk():
            # Released by the driver once downstream event k-1 arrived
            # (event 0 at once), else after 3 s: recorded as late, which
            # the comparison shows (Go streams: no late release).
            if k > 0 and not ev.wait(3.0):
                self.late.append(k)
            return None if closing.is_set() else data
        return chunk


def companion_routes(names):
    """name ("instance/companion") -> (alias host, Companion)."""
    out = {}
    for n in names:
        inst, comp = n.split("/")
        out["portcullis-mcp-%s--%s" % (inst, comp)] = Companion(n)
    return out
