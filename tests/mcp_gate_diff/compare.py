"""What is compared and how a difference is classified (spec "What is
compared", proof bar B, D3, ruling R8, Task 22 carries, review fix
round 1).

A side's record of one step (run.py): the answer (status line, headers
in order, the body's bytes — an event stream's de-chunked bytes too —,
the parsed SSE events, the end class), the backend requests of the step
(target, method, path, header lines, body bytes), the access-log lines,
the stderr lines and the late releases of the streaming proof.

Everything is compared AS BYTES (C1). JSON is parsed only to find a
field's position (the R8 cursor, the JSON-RPC error of the outcome),
never to make the compared text. normalise() changes only:
- the `Date` header (dropped) and Go's log timestamp prefix;
- Content-Length, read as `<body length>` when it is the one length
  header, equals the bytes read and no Transfer-Encoding is present
  (R8's envelope makes Rust's listing longer; the body is compared);
- D3, at its positions only (I1): the `Mcp-Session-Id` header value, a
  `portcullis-gate:` state, the log port's `.gen` tokens in
  X-Portcullis-Next, each numbered PER FIELD (never an `elicitationId`:
  the gates' own is the Hub's fixed confirmation id, a companion's passes
  through and is compared as sent; round 2 I1)
  in order of first appearance on its side; a value the step's own input
  holds before any answer did (client-chosen) maps to itself; a value
  once numbered is replaced by its number wherever it appears later
  (access lines, stderr, upstream requests), so a swap of two issued ids
  is a difference;
- R8, only in the answer to tools/list, resources/list,
  resources/templates/list and prompts/list, only `result.nextCursor`:
  the value's bytes are spliced to `<cursor:hex(inner)>` on both sides
  (Rust: the envelope's inner bytes after its format is checked —
  version 1, a 32-byte tag, canonical unpadded base64url; Go: the JSON
  string's text). Never in an upstream request: Rust must send the
  client's unwrapped cursor, byte-equal to Go's;
- the access log's `time` value and `duration_ms` (as a class: 0, under
  1 s, 1 s or more), in place in the raw line;
- each side's own listen addresses and tree in stderr.

classify(): equal → "equal". Otherwise:
- a step the scenario says Go allows (`expect="allow"`) that Go didn't,
  or refuses (`expect="deny"`) that Go allowed → "coverage" (FAIL: the
  environment proved nothing, I6);
- Rust allowed and anything differs → "allow-side" (FAIL);
- Rust sent a backend request Go never sent → "allow-side" (FAIL);
- else deny-side: accepted only through the step's pin, matched to the
  pin file's content (I2): the file's case (selected by the step), its
  go_allows checked against what Go did, its `rust` rule against Rust's
  answer and line, and nothing else differing but the status line, the
  answer's body / events / content headers, the JSON-RPC error and the
  lines' decision / upstream_status / duration (and fields the case's
  rule names); Rust's backend a sub-multiset of Go's (nothing upstream
  when the case says so) → "accepted:<pin>"; any other → "deny-side-new"
  or "pin-mismatch" (FAIL);
- a pinned step Rust now allows → "pin-now-allows" (FAIL).
Class 14: Rust's trailing `deny:write_timeout` lines, shaped as the pin
says (`"after":"allow"` exactly when the own line is `allow`), accepted
through server_write_timeout.json only.
Fan-out (I7): a step marked `fanout` (the aggregate's concurrent upstream
calls, unordered in Go) compares backend records per target (in order
within a target) and its access / stderr lines as a multiset.
Background listen (round 3, listen_view): go-sdk starts the upstream
listen (POST subscriptions/listen, or a standalone SSE GET) concurrently,
so its place among the step's requests and which racing JSON-RPC id it
takes are Go's race. With a listen on both sides and the same ids per
target (in send order apart from the listen, the listen never before its
session's first request), the listens are a multiset and the ids on
those targets RPC_ID; everything else, counts included, stays exact.
Parallel steps (round 5, parallel_view): the N concurrent requests' order
and their racing ids are the race on both sides: the backend is a
multiset with every request id RPC_ID, plus the ids sent per session.
warnDropped (round 5, e10_view): PORTING class 11's quoting, Rust's side.
list_changed (list_changed_view): on a GET's standalone stream, a run of
adjacent list_changed events (go-sdk's exact shape) is a multiset: each
kind's debounce timer fires on its own goroutine in Go (task in Rust).
"""

import base64
import hashlib
import json
import re
from pathlib import Path

import fixtures

RAND = re.compile(r"(?<![A-Z2-7])[A-Z2-7]{26}(?![A-Z2-7])")
GATE_STATE = re.compile(r"portcullis-gate:[A-Za-z0-9_-]+")
HEX32 = re.compile(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])")
LOG_TS = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(\.\d+)? ")
FIXED_IDS = {"ABCDEFGHIJKLMNOPQRSTUVWXYZ"}  # the fake Hub's confirmation id
WT = "deny:write_timeout"
WT_PIN = "server_write_timeout.json"
LIST_METHODS = ("tools/list", "resources/list", "resources/templates/list", "prompts/list")


class Masks:
    """One side's D3 map: per field, each value its first-seen number."""

    def __init__(self):
        self.fields = {}
        self.literal = set()
        self.known = {}

    def seed(self, text):
        """Values the client sent before any answer issued them map to
        themselves (a client-chosen id is compared as it is)."""
        for rx in (RAND, HEX32, GATE_STATE):
            for m in rx.finditer(text or ""):
                if m.group(0) not in self.known:
                    self.literal.add(m.group(0))

    def num(self, field, v):
        if not v or v in self.literal or v in FIXED_IDS:
            return v
        if v not in self.known:
            seen = self.fields.setdefault(field, {})
            seen[v] = len(seen) + 1
            self.known[v] = "<%s%d>" % (field, seen[v])
        return self.known[v]

    def header(self, name, value):
        n = name.lower()
        if n == "mcp-session-id":
            return self.num("sid", value.strip())
        if n == "x-portcullis-next":
            c = log_cursor(value.strip(), self)
            if c is not None:
                return c
            value = HEX32.sub(lambda m: self.num("gen", m.group(0)), value)
        return self.text(value)

    def text(self, s):
        """Position masks that hold anywhere (the gate's own states), then
        every value already numbered. An elicitationId is never masked by
        position (round 2, I1): the gates' own one is the Hub's
        confirmation id (FIXED_IDS, compared as it is) and a companion's
        passes through, so a changed one is a difference."""
        if not s:
            return s
        s = GATE_STATE.sub(lambda m: self.num("state", m.group(0)), s)
        for v, tok in sorted(self.known.items(), key=lambda kv: -len(kv[0])):
            if v in s:
                s = s.replace(v, tok)
        return s


LOG_CURSOR = re.compile(r"mg2\|([0-9a-f]{32}|)\|(0|[1-9][0-9]*)\|(0|[1-9][0-9]*)")


def log_cursor(s, masks):
    """Round 5 (CI 52241503506, logport_paging): the log port's
    X-Portcullis-Next, accesslog.Cursor.String() = unpadded base64url of
    `mg2|<generation>|<offset>|<unix time>` (read.go:58, canonical only)
    → `<log cursor mg2|<gen N>|<offset>|<unix time>>`: the generation (the
    log file's random id) numbered per side like every other id, the time
    by position, the offset exact. None: not that shape (compared as
    it is)."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", s or ""):
        return None
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        text = raw.decode("ascii")
    except ValueError:
        return None
    m = LOG_CURSOR.fullmatch(text)
    if not m or base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != s:
        return None
    gen = masks.num("gen", m.group(1)) if m.group(1) else ""
    return "<log cursor mg2|%s|%s|<unix time>>" % (gen, m.group(2))


def unwrap_cursor(s):
    """Rust's envelope → the inner bytes (None: not a well-formed one).
    The format is proven here (version 1, 32 tag bytes, canonical
    unpadded base64url); the tag itself is a per-process HMAC, proven by
    Rust accepting its own cursor back and refusing one with a flipped
    tag byte (the companion scenarios' c_page2 / c_tampered_tag)."""
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", s):
        return None
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except ValueError:
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != s or len(raw) < 33 or raw[0] != 1:
        return None
    return raw[33:]


def flip_tag(env):
    """A Rust envelope with one tag byte flipped (same version, inner)."""
    raw = bytearray(base64.urlsafe_b64decode(env + "=" * (-len(env) % 4)))
    raw[1] ^= 0x01
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()


NEXT_CURSOR = re.compile(r'("nextCursor"\s*:\s*")((?:[^"\\]|\\.)*)(")')


def splice_cursor(text, side):
    """R8: `result.nextCursor` of a list answer (one JSON-RPC message),
    spliced in place to <cursor:hex(inner)>. Located by a parse; only the
    value's bytes change."""
    try:
        v = json.loads(text)
    except (ValueError, TypeError):
        return text
    res = v.get("result") if isinstance(v, dict) else None
    cur = res.get("nextCursor") if isinstance(res, dict) else None
    if not isinstance(cur, str) or not cur:
        return text
    ms = [m for m in NEXT_CURSOR.finditer(text) if json.loads('"%s"' % m.group(2)) == cur]
    if len(ms) != 1:
        return text  # ambiguous: left as it is (and differs if it does)
    m = ms[0]
    inner = unwrap_cursor(cur) if side == "rust" else cur.encode("utf-8", "surrogatepass")
    if inner is None:
        return text
    return text[:m.start(2)] + "<cursor:%s>" % inner.hex() + text[m.end(2):]


def step_methods(raw):
    """The JSON-RPC method(s) of a step's request bytes."""
    if not raw:
        return []
    body = raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""
    try:
        v = json.loads(body)
    except ValueError:
        return []
    return [m.get("method") for m in (v if isinstance(v, list) else [v]) if isinstance(m, dict)]


KEYGEN = [(re.compile(r"^# created: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$"), "# created: <RFC 3339 UTC>"),
          (re.compile(r"^# public key: age1[0-9a-z]{58}$"), "# public key: <age1 recipient>"),
          (re.compile(r"^AGE-SECRET-KEY-1[0-9A-Z]{58}$"), "<AGE-SECRET-KEY-1 identity>")]


def keygen_shape(text):
    """keygen's stdout by shape (D3: the key and the time are random)."""
    out = []
    for ln in text.split("\n"):
        for rx, ph in KEYGEN:
            if rx.match(ln):
                ln = ph
                break
        out.append(ln)
    return "\n".join(out)


def duration_class(ms):
    # 0 and under a second are one class: a sub-millisecond request
    # rounds to 0 or 1 by timing alone (diff_replay's access_line too).
    return "<1s" if ms < 1000 else ">=1s"


TIME_FIELD = re.compile(r'("time"\s*:\s*")[^"]*(")')
DURATION_FIELD = re.compile(r'("duration_ms"\s*:\s*)(\d+)')


def access_line(raw, masks):
    """The raw line, `time` and `duration_ms` replaced in place."""
    s = TIME_FIELD.sub(lambda m: m.group(1) + "<time>" + m.group(2), raw, count=1)
    s = DURATION_FIELD.sub(lambda m: m.group(1) + '"%s"' % duration_class(int(m.group(2))), s, count=1)
    return masks.text(s)


def stderr_line(ln, own, masks):
    ln = LOG_TS.sub("<ts> ", ln)
    for a, ph in own:
        if a:
            ln = ln.replace(a, ph)
    return masks.text(ln)


def _text(b):
    return b.decode("utf-8", "surrogateescape") if isinstance(b, (bytes, bytearray)) else (b or "")


def backend(rec, masks):
    return {"target": rec["target"], "method": rec["method"], "path": masks.text(rec["path"]),
            "headers": [[k, masks.header(k, v)] for k, v in rec["headers"]],
            "body": masks.text(_text(rec["body"]))}


def _framing_length(a):
    cl = [v for k, v in a["headers"] if k.lower() == "content-length"]
    te = [v for k, v in a["headers"] if k.lower() == "transfer-encoding"]
    return len(cl) == 1 and not te and cl[0].strip() == str(a.get("body_len", -1))


def normalise(step, side, masks, own=()):
    """step: a side's raw record (run.py) → the comparable form."""
    if step.get("input"):
        masks.seed(_text(step["input"]))
    a = step.get("answer")
    out = {}
    listing = any(m in LIST_METHODS for m in step_methods(step.get("input")))
    if a is not None:
        out["status_line"] = a["status_line"]
        # Session ids first, so the body's mentions of them map alike.
        hs = []
        for k, v in a["headers"]:
            if k.lower() == "date":
                continue
            if k.lower() == "content-length" and _framing_length(a):
                hs.append([k, "<body length>"])
            else:
                hs.append([k, masks.header(k, v)])
        out["headers"] = hs
        body = a["body"] or ""
        if listing:
            if a["events"]:
                for e in a["events"]:
                    if e.get("data"):
                        sp = splice_cursor(e["data"], side)
                        if sp != e["data"]:
                            body = body.replace(e["data"], sp, 1)
            else:
                body = splice_cursor(body, side)
        if any(k.lower() == "content-type" and v.split(";")[0].strip().lower() == "application/x-ndjson"
               for k, v in a["headers"]):
            # Round 5 (logport_paging): the log port's served lines, each
            # masked at its positions like the gate's own access lines
            # (time → <time>, duration_ms → its class); the rest exact.
            out["body"] = "\n".join(access_line(ln, masks) if ln else ln for ln in body.split("\n"))
        else:
            out["body"] = masks.text(body)
        out["end"] = a["end"]
        # The parsed events: only for the outcome (JSON-RPC errors).
        out["_events"] = [e.get("data") or "" for e in a["events"]]
    out["backend"] = [backend(r, masks) for r in step.get("backend", [])]
    out["access"] = [access_line(ln, masks) for ln in step.get("access", [])]
    out["stderr"] = [stderr_line(ln, own, masks) for ln in step.get("stderr", [])]
    if "stdout" in step:
        out["stdout"] = keygen_shape(step["stdout"])
    for k in ("late", "files", "exit", "timing", "error"):
        if k in step:
            out[k] = step[k]
    return out


def fanout_view(n):
    """I7: the aggregate's concurrent fan-out, unordered in Go."""
    m = dict(n)
    per = {}
    for b in n.get("backend", []):
        per.setdefault(b["target"], []).append(b)
    m["backend"] = sorted(per.items())
    m["access"] = sorted(n.get("access", []))
    m["stderr"] = sorted(n.get("stderr", []))
    return m


RPC_ID = '"<rpc id>"'


def _rpc_id(b):
    """A companion request's top-level JSON-RPC id (an int) and its body
    with that id as RPC_ID; None when it has none (GET, DELETE, a
    notification), when it isn't a request (round 4: the gate's response
    to a companion's own request — elicitation, sampling, roots — keeps
    the companion's id, compared as it is), or the id isn't found where
    the encoders put it."""
    try:
        v = json.loads(b["body"])
    except (ValueError, TypeError):
        return None
    if not isinstance(v, dict) or isinstance(v.get("id"), bool) or not isinstance(v.get("id"), int):
        return None
    if not isinstance(v.get("method"), str) or "result" in v or "error" in v:
        return None
    lit = '"id":%d' % v["id"]
    if b["body"].count(lit) < 1:
        return None
    body = b["body"].replace(lit, '"id":' + RPC_ID, 1)
    try:
        if json.loads(body).get("id") != RPC_ID.strip('"'):
            return None
    except ValueError:
        return None
    return v["id"], body


def _is_listen(b):
    """The gate's background listen on a companion: a POST of
    subscriptions/listen, or a standalone SSE GET."""
    if "/" not in b["target"]:
        return False
    if b["method"] == "GET":
        return any(k.lower() == "accept" and "text/event-stream" in v for k, v in b["headers"])
    try:
        v = json.loads(b["body"])
    except (ValueError, TypeError):
        return False
    return isinstance(v, dict) and v.get("method") == "subscriptions/listen"


def _session_of(b):
    """target + the request's (masked) Mcp-Session-Id, "" without one:
    one upstream session's id space (round 4)."""
    sid = [v for k, v in b["headers"] if k.lower() == "mcp-session-id"]
    return "%s|%s" % (b["target"], sid[0] if sid else "")


def _listen_split(n):
    """One side's backend → (the others in order, the listens, the request
    ids per upstream session) with the requests' JSON-RPC ids as RPC_ID on
    every target that has a listen; None when the side has no listen or
    its order isn't one Go's race gives. Per session (target + session id,
    round 4): the others' request ids strictly increasing, no id twice,
    and no POST listen before its session's first other request of the
    step, by position and by id. A GET listen (follow-up): go-sdk and the
    port open the standalone GET right after initialize and before
    notifications/initialized (go-sdk v1.9.1 streamable.go:2365,
    client.go:404-407; streamable_client.rs:716-723, client.rs:841-844),
    so it is the first request carrying its session id: it needs an
    earlier other request on its target (the initialize, sent without a
    session id) instead."""
    bs = n.get("backend", [])
    listens = [b for b in bs if _is_listen(b)]
    if not listens:
        return None
    lt = {b["target"] for b in listens}
    with_others = {_session_of(b) for b in bs if not _is_listen(b)}
    t_others = {b["target"] for b in bs if not _is_listen(b)}
    others, ls, ids, seen, t_seen = [], [], {}, set(), set()
    for b in bs:
        s, li = _session_of(b), _is_listen(b)
        if li and b["method"] == "GET":
            if b["target"] in t_others and b["target"] not in t_seen:
                return None  # a GET listen before its target's first request
        elif li and s in with_others and s not in seen:
            return None  # a POST listen before its session's first request
        if not li:
            seen.add(s)
            t_seen.add(b["target"])
        rid = _rpc_id(b) if b["target"] in lt else None
        c = dict(b, body=rid[1]) if rid else b
        if rid:
            ids.setdefault(s, []).append((rid[0], li))
        (ls if li else others).append(c)
    for s, seq in ids.items():
        own = [i for i, li in seq if not li]
        if own != sorted(set(own)) or len({i for i, _ in seq}) != len(seq):
            return None
        if any(li and own and i < own[0] for i, li in seq):
            return None
    return others, sorted(ls, key=backend_key), {s: sorted(i for i, _ in seq) for s, seq in ids.items()}


def listen_view(g, r):
    """Round 3 (CI 52221456333): go-sdk starts the upstream background
    listen concurrently, so where it lands among the step's other
    requests, and which of the racing JSON-RPC ids it takes, are Go's
    race. When both sides have listens and the same ids per target, each
    side's backend becomes its other requests in order with their ids as
    RPC_ID, and `backend_listen` the listens as a multiset (ids as
    RPC_ID): method, headers, bodies and counts stay exact. Anything else
    (another id set, ids out of send order, no listen on one side) is
    compared as it was."""
    sg, sr = _listen_split(g), _listen_split(r)
    if sg is None or sr is None or sg[2] != sr[2]:
        return g, r
    return (dict(g, backend=sg[0], backend_listen=sg[1]), dict(r, backend=sr[0], backend_listen=sr[1]))


# One list_changed notification as go-sdk writes it on a standalone
# stream: the whole SSE event, nothing else in it (no id, no params).
LIST_CHANGED_EVENT = re.compile(r'event: message\ndata: \{"jsonrpc":"2\.0","method":'
                                r'"notifications/(?:tools|prompts|resources)/list_changed","params":\{\}\}')


def _list_changed_runs(body):
    """body with each run of adjacent list_changed events sorted."""
    blocks = body.split("\n\n")
    out, run = [], []
    for b in blocks:
        if LIST_CHANGED_EVENT.fullmatch(b):
            run.append(b)
            continue
        out += sorted(run) + [b]
        run = []
    return "\n\n".join(out + sorted(run))


def list_changed_view(step, g, r):
    """CI 52336782773 (aggregate_list_changed_on_stream): go-sdk v1.9.1
    debounces each list_changed kind on its own timer (server.go:771
    changeAndNotify, one time.AfterFunc per notification name; Rust's
    change_and_notify one task per name), and each timer's notifySessions
    runs on its own goroutine, so when one change touches tools and
    prompts at once, their two events reach the stream in either order.
    Only on a GET (the standalone stream), and only within a run of
    adjacent list_changed events, exactly go-sdk's shape: each run is
    compared as a multiset (sorted on both sides). Any other event, a
    different count or kind, or the same events on a POST's stream stays
    exact."""
    raw = step.get("input")
    if not isinstance(raw, (bytes, bytearray)) or not raw.startswith(b"GET "):
        return g, r

    def view(n):
        if not isinstance(n.get("body"), str):
            return n
        return dict(n, body=_list_changed_runs(n["body"]))
    return view(g), view(r)


def _json_method(b):
    try:
        v = json.loads(b["body"])
    except (ValueError, TypeError):
        return None
    return v.get("method") if isinstance(v, dict) else None


def _session_order_ok(bs):
    """parallel_view's order rule: per target initialized in the step,
    no request with a session id before its initialize, and none but the
    GET listen (or the notifications/initialized itself) before its
    notifications/initialized."""
    inits = {b["target"] for b in bs if _json_method(b) == "initialize"}
    seen_init, seen_done = set(), set()
    for b in bs:
        t, m = b["target"], _json_method(b)
        if m == "initialize":
            seen_init.add(t)
            continue
        if t not in inits or not _sid_of(b):
            continue
        if t not in seen_init:
            return False
        if m == "notifications/initialized":
            seen_done.add(t)
            continue
        if t not in seen_done and not (b["method"] == "GET" and _is_listen(b)):
            return False
    return True


def parallel_view(n):
    """Round 5 (CI 52241503506: busy_parallel, mint_parallel): a parallel
    step sends the same request N times at once, so on both sides which
    of the racing requests reaches a companion first, and which JSON-RPC
    id the gate's client gives each, is the race. Every request's id
    becomes RPC_ID, the backend a multiset, and `backend_ids` the ids sent
    per upstream session (sorted): bodies, headers, methods, counts and
    the id set stay exact. Responses (a companion's own request's answer)
    keep their ids (_rpc_id). The order the race can't give stays a
    difference (review minor, _listen_split's rule): when the step
    initializes a target, a request carrying a session id on it before
    that initialize, or (other than the standalone GET listen, which
    go-sdk opens between the two) before its notifications/initialized,
    leaves the side as it is, compared in order."""
    if not _session_order_ok(n.get("backend", [])):
        return n
    bs, ids = [], {}
    for b in n.get("backend", []):
        rid = _rpc_id(b)
        if rid:
            ids.setdefault(_session_of(b), []).append(rid[0])
            b = dict(b, body=rid[1])
        bs.append(b)
    return dict(n, backend=sorted(bs, key=backend_key),
                backend_ids={s: sorted(v) for s, v in sorted(ids.items())})


E10_DROPPED = re.compile(r"^((?:<ts> )?mcp-gate: template warning: aggregate (?:tool|resource|prompt) names "
                         r"collide and are dropped: )(.*)$", re.S)
TOOL_ALPHABET = re.compile(r"[A-Za-z0-9_./-]{1,256}")
E10_MAX = 256  # protocol::LOG_FRAGMENT_MAX
_GO_ESC = {"\a": "\\a", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\v": "\\v"}
_GO_UNESC = {v[1]: k for k, v in _GO_ESC.items()}


def go_quote(s):
    """Go's strconv.Quote of a valid UTF-8 string (unicode.IsPrint taken
    as str.isprintable, ASCII space printable: a rune the two judge apart
    only makes the round trip below fail, never pass)."""
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch in '"\\':
            out.append("\\" + ch)
        elif ch.isprintable():
            out.append(ch)
        elif ch in _GO_ESC:
            out.append(_GO_ESC[ch])
        elif o < 0x20 or o == 0x7F:
            out.append("\\x%02x" % o)
        elif o < 0x10000:
            out.append("\\u%04x" % o)
        else:
            out.append("\\U%08x" % o)
    return "".join(out) + '"'


def go_unquote_at(text, i):
    """The Go-quoted string starting at text[i] → (value, end); None when
    it isn't one (Go's escapes; \\x / octal only below 0x80, so the value
    stays text)."""
    if i >= len(text) or text[i] != '"':
        return None
    out, j = [], i + 1
    while j < len(text):
        ch = text[j]
        if ch == '"':
            return "".join(out), j + 1
        if ch == "\n":
            return None
        if ch != "\\":
            out.append(ch)
            j += 1
            continue
        e = text[j + 1:j + 2]
        if e in _GO_UNESC:
            out.append(_GO_UNESC[e])
            j += 2
        elif e in ('"', "\\"):
            out.append(e)
            j += 2
        elif e in ("x", "u", "U"):
            n = {"x": 2, "u": 4, "U": 8}[e]
            h = text[j + 2:j + 2 + n]
            if len(h) != n or not all(c in "0123456789abcdefABCDEF" for c in h):
                return None
            v = int(h, 16)
            if (e == "x" and v >= 0x80) or v > 0x10FFFF or 0xD800 <= v <= 0xDFFF:
                return None
            out.append(chr(v))
            j += 2 + n
        elif e and e in "01234567":
            h = text[j + 1:j + 4]
            if len(h) != 3 or not all(c in "01234567" for c in h) or int(h, 8) >= 0x80:
                return None
            out.append(chr(int(h, 8)))
            j += 4
        else:
            return None
    return None


def e10_dropped_line(ln):
    """Round 5, PORTING class 11 (E10, the main session's ruling;
    controller's harness rule, CI 52241503506): Rust's warnDropped line
    quotes a dropped name outside the tool alphabet where Go writes it
    raw. → Go's line for Rust's when every name is either a plain tool
    alphabet name or a quoted name outside that alphabet that unquotes
    (Go's rules) to a name quote_clipped leaves unchanged (≤ 256 bytes,
    re-quoted to the same text: a clipped name still differs); None for
    any other line."""
    m = E10_DROPPED.match(ln)
    if not m:
        return None
    text, i, names, quoted = m.group(2), 0, [], False
    while True:
        if text[i:i + 1] == '"':
            u = go_unquote_at(text, i)
            if u is None:
                return None
            name, end = u
            if TOOL_ALPHABET.fullmatch(name) or len(name.encode()) > E10_MAX or go_quote(name) != text[i:end]:
                return None
            names.append(name)
            quoted, i = True, end
        else:
            end = text.find(", ", i)
            end = len(text) if end < 0 else end
            name = text[i:end]
            if not TOOL_ALPHABET.fullmatch(name):
                return None
            names.append(name)
            i = end
        if i == len(text):
            break
        if text[i:i + 2] != ", ":
            return None
        i += 2
    return m.group(1) + ", ".join(names) if quoted else None


def e10_view(r):
    """Rust's warnDropped lines in Go's raw form (e10_dropped_line); the
    rest of stderr as it is."""
    st = r.get("stderr")
    if not st:
        return r
    out = []
    for ln in st:
        go = e10_dropped_line(ln)
        out.append(go if go is not None else ln)
    return dict(r, stderr=out)


# protocol::DECODER_TEXT_WITHHELD and the go-sdk / jsonrpc2 texts Rust
# keeps byte for byte (PORTING class 11): a Go text starting with one of
# those is never a withheld decoder text.
DECODER_TEXT_WITHHELD = "mcp-gate: the upstream's JSON doesn't decode (the decoder's text is not logged)"
JSONRPC_DECODE = "unmarshaling jsonrpc message: "
SDK_KEPT_TEXTS = ("invalid message version tag", "parse error: invalid ID type", "invalid numeric ID",
                  "invalid request", "empty batch")


def e10_decoder_line(go, rust):
    """Round 5 (CI 52241503506: companion_fault_not_json f_list,
    companion_tool_malformed_sse t_call), PORTING class 11 (E10): where Go
    logs a JSON decoder's own text after `unmarshaling jsonrpc message: `
    in its `upstream error:` line, Rust logs DECODER_TEXT_WITHHELD. True
    when Rust's line is Go's with exactly that one tail replaced: the same
    prefix byte for byte (it holds `upstream error: `), Go's tail one
    non-empty line that isn't a go-sdk text Rust keeps."""
    if not rust.endswith(DECODER_TEXT_WITHHELD):
        return False
    p = rust[:-len(DECODER_TEXT_WITHHELD)]
    if not p.endswith(JSONRPC_DECODE) or "upstream error: " not in p or not go.startswith(p):
        return False
    tail = go[len(p):]
    return bool(tail) and "\n" not in tail and tail != DECODER_TEXT_WITHHELD and not tail.startswith(SDK_KEPT_TEXTS)


def e10_decoder_view(g, r):
    """Rust's stderr with each line that is e10_decoder_line of Go's line
    at the same position replaced by Go's; everything else as it is."""
    gs, rs = g.get("stderr") or [], r.get("stderr") or []
    if not rs or len(gs) != len(rs):
        return r
    return dict(r, stderr=[gl if e10_decoder_line(gl, rl) else rl for gl, rl in zip(gs, rs)])


INIT_CLOSED = 'connection closed: calling "initialize": '
DISCOVER_SENDING = 'sending "server/discover": '


def init_race_line(go, rust):
    """CI 52445740193 (companion_fault_html f_list): go-sdk's Connect sends
    server/discover first. Its Write fails without ErrRejected (here
    "unsupported content type"), which sets jsonrpc2's writeErr. The
    retired call then closes the connection, and the reader's EOF sets
    readErr. The fallback initialize's shuttingDown checks connClosing,
    then readErr, then writeErr (jsonrpc2 conn.go ~140-152), so Go logs
    either `…calling "initialize": EOF` or `…calling "initialize": sending
    "server/discover": <write error>`, depending on whether the reader has
    exited yet. Rust (mcpsdk client.rs shutting_down, the same order) logs
    the second. True only when Go's tail is exactly `EOF` and Rust's is
    the discover write error on one line, with the same prefix byte for
    byte, holding `upstream error: `. Never in the reverse direction."""
    if not go.endswith(INIT_CLOSED + "EOF"):
        return False
    p = go[:-len("EOF")]
    if "upstream error: " not in p or not rust.startswith(p + DISCOVER_SENDING):
        return False
    tail = rust[len(p) + len(DISCOVER_SENDING):]
    return bool(tail) and "\n" not in tail


def init_race_view(g, r):
    """Rust's stderr with each init_race_line of Go's line at the same
    position replaced by Go's. Only when both sides refuse, have the same
    number of stderr lines and are equal in everything but stderr (answer,
    access lines, backend transcripts); otherwise r as it is."""
    gs, rs = g.get("stderr") or [], r.get("stderr") or []
    if not rs or len(gs) != len(rs) or allowed(g) or allowed(r):
        return r
    if diff_fields(dict(g, stderr=None), dict(r, stderr=None)):
        return r
    return dict(r, stderr=[gl if init_race_line(gl, rl) else rl for gl, rl in zip(gs, rs)])


def _shift_id(b, by):
    """A companion request (_rpc_id) with its JSON-RPC id + by; as it is
    otherwise."""
    rid = _rpc_id(b)
    if not rid or not by:
        return b
    return dict(b, body=rid[1].replace('"id":' + RPC_ID, '"id":%d' % (rid[0] + by), 1))


def _sid_of(b):
    sid = [v for k, v in b["headers"] if k.lower() == "mcp-session-id"]
    return sid[0] if sid else ""


def _upstream_responses(answer):
    """The JSON-RPC response ids (a result or an error, not a request or a
    notification) in what a fake companion answered: a JSON body or SSE
    `data:` lines, as fakehttp records them (`body`, or `chunks` as they
    went out)."""
    a = answer or {}
    raw = a.get("body")
    if raw is None:
        raw = b"".join(a.get("chunks") or [])
    text = _text(raw)
    lines = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")] or [text]
    ids = []
    for t in lines:
        try:
            v = json.loads(t)
        except (ValueError, TypeError):
            continue
        for m in v if isinstance(v, list) else [v]:
            if isinstance(m, dict) and "method" not in m and ("result" in m or "error" in m):
                ids.append(m.get("id"))
    return ids


class SigtermCancels:
    """Round 5 (CI 52241503506 and 52260487127: companion_tool_unknown_id
    <end>), the controller's ruling on the listen shape: at SIGTERM Go's
    deferred g.Close() closes the upstream sessions, and go-sdk's
    ClientSession.Close cancels a 2026-07-28 session's subscriptions/listen
    (mcp/client.go:354: "ClientSession.Close cancels the listenCtx context
    to send notifications/cancelled"); the listen's call() then sends the
    notification from a goroutine (transport.go:322-343), so whether it
    leaves before the gate is killed is a race. Rust sends nothing upstream
    once SIGTERM arrived: PORTING Deny-side C2 / I-B (a) ("a claimless
    request (… `notifications/cancelled` …) is refused"), pinned by
    tests/shutdown.rs `sigterm_notification_never_sent`.
    In the <end> phase only (view), Go's POSTs whose JSON-RPC method is
    notifications/cancelled, with no id, whose params.requestId names a
    subscriptions/listen Go forwarded earlier (record) in the same upstream
    session and target, with no JSON-RPC response in what the companion
    answered it, are dropped from Go's side. Everything else in <end>
    stays exact: a cancel of a listen that was answered, of another
    session's, of any other request (a tools/call included), and anything
    Rust sends, still differ."""

    def __init__(self):
        self.listens = {}  # (session, id) -> the raw records' answers

    def record(self, gn, raw):
        """gn: Go's normalised step; raw: the same step as run.py
        recorded it (normalise keeps the backend's order, and the answer
        is read at <end>: a stream's chunks grow as they go out)."""
        for b, rec in zip(gn.get("backend", []), (raw or {}).get("backend", [])):
            rid = _rpc_id(b)
            if rid and b["method"] == "POST" and _json_method(b) == "subscriptions/listen":
                self.listens.setdefault((_session_of(b), rid[0]), []).append(rec)

    def _dropped(self, b):
        if b["method"] != "POST":
            return False
        try:
            v = json.loads(b["body"])
        except (ValueError, TypeError):
            return False
        if not isinstance(v, dict) or v.get("method") != "notifications/cancelled" or "id" in v:
            return False
        p = v.get("params")
        rid = p.get("requestId") if isinstance(p, dict) else None
        if isinstance(rid, bool) or not isinstance(rid, int):
            return False
        recs = self.listens.get((_session_of(b), rid))
        return bool(recs) and not any(rid in _upstream_responses(r.get("answer")) for r in recs)

    def view(self, g):
        return dict(g, backend=[b for b in g.get("backend", []) if not self._dropped(b)])


class PinCascade:
    """Round 5 (CI 52241503506: companion_pagination_r8 c_empty_cursor,
    companion_r8_replayed <end>): an accepted pin where Go forwards what
    Rust refuses (bridge_r8_cursor.json: Go sends the forged cursor on,
    Rust answers -32602) leaves Go's upstream client ahead: its later
    requests in that session carry ids N higher, and a session Go opened
    only for that step is closed (DELETE) when the gate stops. Per
    scenario: after each accepted step, `debt[session]` += the requests
    with an id Go sent there minus Rust's (when positive), and the
    sessions Go opened in it on a target where Rust opened none are
    Go-only. Later steps: Rust's request ids in a session + its debt, and
    Go's DELETE of a Go-only session dropped. Nothing else changes: a
    request Rust sends with any other id, Go's other requests in a Go-only
    session, and every body, header and count stay compared."""

    def __init__(self):
        self.debt = {}
        self.go_only = set()
        self.seen = {"go": set(), "rust": set()}

    def view(self, g, r):
        if self.debt:
            r = dict(r, backend=[_shift_id(b, self.debt.get(_session_of(b), 0)) for b in r.get("backend", [])])
        if self.go_only:
            g = dict(g, backend=[b for b in g.get("backend", []) if not (
                b["method"] == "DELETE" and "%s|%s" % (b["target"], _sid_of(b)) in self.go_only)])
        return g, r

    def record(self, outcome, g, r):
        new = {}
        for side, n in (("go", g), ("rust", r)):
            new[side] = set()
            for b in n.get("backend", []):
                s = _sid_of(b)
                if s and (b["target"], s) not in self.seen[side]:
                    self.seen[side].add((b["target"], s))
                    new[side].add((b["target"], s))
        if not outcome.startswith("accepted:"):
            return
        rust_targets = {t for t, _ in new["rust"]}
        self.go_only |= {"%s|%s" % (t, s) for t, s in new["go"] if t not in rust_targets}
        # Review minor: a session Go alone opened (its initialize, sent
        # without a session id, and its own requests) owes nothing to a
        # later session on that target. A 2026-07-28 companion's requests
        # never carry a session id and still count (c_empty_cursor).
        count = {}
        for side, n in (("go", g), ("rust", r)):
            for b in n.get("backend", []):
                k = _session_of(b)
                if not _rpc_id(b) or _json_method(b) == "initialize" or k in self.go_only:
                    continue
                count[k] = count.get(k, 0) + (1 if side == "go" else -1)
        for k, d in count.items():
            if d > 0:
                self.debt[k] = self.debt.get(k, 0) + d


# --- outcomes -----------------------------------------------------------------------------

def _rpc_errors(norm):
    errs = []
    texts = [norm.get("body") or ""] if not norm.get("_events") else list(norm["_events"])
    for t in texts:
        try:
            v = json.loads(t)
        except (ValueError, TypeError):
            continue
        for m in v if isinstance(v, list) else [v]:
            if isinstance(m, dict) and isinstance(m.get("error"), dict) and "method" not in m:
                errs.append(m["error"])
    return errs


def _line(ln):
    try:
        v = json.loads(ln)
    except ValueError:
        return {}
    return v if isinstance(v, dict) else {}


def decisions(norm):
    return [_line(ln).get("decision", "?") for ln in norm.get("access", [])]


def status_of(norm):
    st = norm.get("status_line", "").split(" ")
    try:
        return int(st[1])
    except (IndexError, ValueError):
        return 0


def allowed(norm):
    """The side let the request through: a 2xx answer (no status — the
    connection closed or reset unanswered — is a refusal), no JSON-RPC
    error, and an allow among its lines when it wrote any."""
    if "status_line" in norm and not 200 <= status_of(norm) < 300:
        return False
    if _rpc_errors(norm):
        return False
    ds = decisions(norm)
    if ds and not any(d == "allow" for d in ds):
        return False
    # A start-up the gate went through ("running": it served).
    if "exit" in norm and norm["exit"] not in (0, None, "running"):
        return False
    return True


def backend_key(b):
    return json.dumps(b, sort_keys=True)


def rust_sent_more(g, r):
    """A backend request Rust sent that Go never sent (as a multiset)."""
    left = [backend_key(b) for b in g["backend"]]
    extra = []
    for b in r["backend"]:
        k = backend_key(b)
        if k in left:
            left.remove(k)
        else:
            extra.append(b)
    return extra


def diff_fields(g, r):
    return [k for k in sorted(set(g) | set(r)) if not k.startswith("_") and g.get(k) != r.get(k)]


# --- pins -----------------------------------------------------------------------------------

def load_pins(directory=None):
    """name → {"class", "doc"} for every accepted/*.json."""
    d = Path(directory or fixtures.ACCEPTED)
    pins = {}
    for p in sorted(d.glob("*.json")):
        doc = json.loads(p.read_text())
        pins[p.name] = {"class": doc.get("class") if isinstance(doc, dict) else None, "doc": doc}
    return pins


def pin_case(pin, spec, step_input=None):
    """The pin's case the step names: spec["case"] = {key: value} over the
    doc's `cases` (all must match), else the doc itself. With the step's
    request (round 2): a case naming a `method` fits only a step that sent
    it, and a spec with "cursor_shape" only a step whose cursor has it."""
    doc = pin["doc"]
    sel = spec.get("case")
    if step_input is not None and not _spec_sent(spec, step_input):
        return None
    if not sel:
        return doc
    for c in doc.get("cases", []):
        if all(c.get(k) == v for k, v in sel.items()):
            if step_input is not None and not _case_sent(c, step_input):
                return None
            return c
    return None


def step_cursors(raw):
    """The params.cursor value(s) of a step's request bytes."""
    body = raw.split(b"\r\n\r\n", 1)[1] if raw and b"\r\n\r\n" in raw else b""
    try:
        v = json.loads(body)
    except ValueError:
        return []
    return [m["params"].get("cursor") for m in (v if isinstance(v, list) else [v])
            if isinstance(m, dict) and isinstance(m.get("params"), dict)]


# go-sdk v1.9.1's gob type definition of pageToken{LastUID string}, as
# encodeCursor writes it first (gocompat gob.rs PAGE_TOKEN_DEF).
PAGE_TOKEN_DEF = b"\x22\x7f\x03\x01\x01\x09pageToken\x01\xff\x80\x00\x01\x01\x01\x07LastUID\x01\x0c\x00\x00\x00"


def bare_gob_cursor(s):
    """True when s is a bare go-sdk cursor: padded base64url of the
    pageToken type definition then one value message holding LastUID,
    nothing after; never a gate envelope (unwrap_cursor)."""
    if not isinstance(s, str) or unwrap_cursor(s) is not None:
        return False
    try:
        raw = base64.urlsafe_b64decode(s)
    except ValueError:
        return False
    if base64.urlsafe_b64encode(raw).decode() != s or not raw.startswith(PAGE_TOKEN_DEF):
        return False
    v = raw[len(PAGE_TOKEN_DEF):]
    # [len] ff 80 (type id 64) 01 (field 0 delta) [n] uid 00, small lengths.
    if len(v) < 6 or v[0] != len(v) - 1 or v[1:4] != b"\xff\x80\x01":
        return False
    n = v[4]
    return n < 0x80 and len(v) == 6 + n and v[-1] == 0


def _case_sent(case, raw):
    return "method" not in case or case["method"] in step_methods(raw)


def _spec_sent(spec, raw):
    """The step's own (harness-side) request checks: "cursor_shape": "gob"
    = every params.cursor sent is a bare go-sdk gob (bare_gob_cursor)."""
    if spec.get("cursor_shape") == "gob":
        cs = step_cursors(raw)
        return bool(cs) and all(bare_gob_cursor(c) for c in cs)
    return True


def _get(doc, path):
    for p in path.split("."):
        if not isinstance(doc, dict) or p not in doc:
            return None
        doc = doc[p]
    return doc


def upstream(b):
    """A request to a companion, the Hub (its internal API or its MCP
    listeners) or nobody (unrouted): everything but the JWKS."""
    return b["target"] != "jwks"


ACCESS_FIELDS_DENY ={"decision", "upstream_status", "duration_ms"}
ANSWER_FIELDS = {"status_line", "headers", "body", "end"}


def pin_fits(pin, spec, g, r, step_input=None):
    """The step's pin against both normalised sides, the pin file's
    content deciding what Rust must have done (I2). None = fits."""
    if pin is None:
        return "pin file missing"
    if spec.get("class") and pin["class"] != spec["class"]:
        return "class %s, the pin says %s" % (spec.get("class"), pin["class"])
    case = pin_case(pin, spec)
    if case is None:
        return "no case %s in the pin" % spec.get("case")
    if not _case_sent(case, step_input or b""):
        return "the pin's case %s names a method %r the step didn't send (sent %s)" % (
            spec.get("case"), case.get("method"), step_methods(step_input or b""))
    if not _spec_sent(spec, step_input or b""):
        return "the step's cursor isn't a %s cursor (sent %s)" % (
            spec.get("cursor_shape"), step_cursors(step_input or b""))
    if spec.get("input_path"):
        want_in = _get(pin["doc"], spec["input_path"])
        have = _text(step_input or b"")
        if not isinstance(want_in, str) or want_in not in have:
            return "the step's input isn't the pin's %s" % spec["input_path"]
    ga = case.get("go_allows", pin["doc"].get("go_allows") if isinstance(pin["doc"], dict) else None)
    if ga is None:
        ga = spec.get("go_allows")
    if ga is None:
        return "neither the pin nor the step says go_allows"
    if ga != allowed(g):
        return "the pin says go_allows %s but Go %s" % (ga, "allowed" if allowed(g) else "refused")
    want = dict(case.get("rust") or (pin["doc"].get("rust") if isinstance(pin["doc"], dict) else None) or {})
    if not want:
        want = dict(spec.get("rust", {}))
    errs = _rpc_errors(r)
    if "code" in want and not any(e.get("code") == want["code"] for e in errs):
        return "Rust's JSON-RPC code isn't %s" % want["code"]
    if "message_prefix" in want and not any(str(e.get("message", "")).startswith(want["message_prefix"]) for e in errs):
        return "Rust's message doesn't start %r" % want["message_prefix"]
    if "message" in want and not any(e.get("message") == want["message"] for e in errs):
        return "Rust's message isn't %r" % want["message"]
    if "status" in want and status_of(r) != want["status"]:
        return "Rust's status isn't %d" % want["status"]
    if "text" in want and not any(want["text"] in ln for ln in r.get("stderr", [])):
        return "Rust's stderr lacks the pin's text"
    rl = [_line(ln) for ln in r.get("access", [])]
    if "decision" in want and want["decision"] not in [x.get("decision") for x in rl]:
        return "Rust logged no %s" % want["decision"]
    named = set()
    for k in ("upstream_status", "via", "resource"):
        if k in want:
            named.add(k)
            if not any(x.get(k) == want[k] for x in rl):
                return "Rust's line has no %s %r" % (k, want[k])
    nothing = want.get("upstream_status") == 0 or want.get("upstream_requests") == 0 or \
        want.get("upstream_lists") == 0 or spec.get("nothing_sent")
    # What else may differ (I2): nothing but the answer and the lines'
    # deny-side fields.
    if want.get("kind") == "start_refused":
        return None  # Go serves, Rust doesn't start: the whole start-up differs
    left = [backend_key(b) for b in g["backend"]]
    for b in r["backend"]:
        k = backend_key(b)
        if k not in left:
            return "Rust sent a request Go didn't"
        left.remove(k)
    if nothing and any(upstream(b) for b in r["backend"]):
        return "the pin says nothing goes upstream and Rust sent a request there"
    if not nothing and left:
        return "Rust sent fewer upstream requests and the pin doesn't say nothing goes upstream"
    gl = [_line(ln) for ln in g.get("access", [])]
    if len(gl) != len(rl):
        return "access line counts differ (%d / %d)" % (len(gl), len(rl))
    for x, y in zip(gl, rl):
        if not str(y.get("decision", "")).startswith("deny:"):
            return "Rust's line isn't a deny"
        free = ACCESS_FIELDS_DENY | named
        # Round 4 (M2): only where Go allowed, or Go's own line is that
        # shape too (both refused at the protocol check).
        if pin["class"] == "R5" and protocol_stage_line(y) and (ga or protocol_stage_line(x)):
            free = free | PROTOCOL_STAGE_EMPTY
        if {k: v for k, v in x.items() if k not in free} != {k: v for k, v in y.items() if k not in free}:
            return "access lines differ outside decision / upstream_status / duration"
    # The answer may differ in its status, body and content headers only
    # (round 2): a refusal's other headers (Mcp-Session-Id, Retry-After,
    # WWW-Authenticate, ...) must be Go's. Round 3: where the pin says Go
    # allows, Go's answer is a success (a session id, SSE framing) no
    # refusal carries, so Rust's other headers must be among Go's.
    gh, rh = not_content(g.get("headers")), not_content(r.get("headers"))
    if ga:
        left = list(gh)
        for h in rh:
            if h not in left:
                return "an answer header other than Content-* that Go's answer lacks: %s" % h[0]
            left.remove(h)
    elif gh != rh:
        return "an answer header other than Content-* differs"
    for k in diff_fields(g, r):
        if k not in ANSWER_FIELDS | {"backend", "access"}:
            return "%s differs, which no pin may accept" % k
    return None


# Round 3 (the controller's ruling on CI 52221456333 decoy_initialize):
# Go's CheckProtocol refuses before parseCall (main.go:331-339), so its
# deny:protocol line has these three empty; Rust's R5 refusals are in its
# CheckProtocol port and write the same shape. Only for R5-class pins.
PROTOCOL_STAGE_EMPTY = frozenset({"method", "tool", "args_sha256"})


def protocol_stage_line(ln):
    return ln.get("decision") == "deny:protocol" and all(ln.get(k) == "" for k in PROTOCOL_STAGE_EMPTY)


def not_content(headers):
    return [h for h in headers or [] if not h[0].lower().startswith("content-")]


def split_write_timeout(g, r):
    """Class 14: Rust's access lines = Go's (same order) + trailing
    deny:write_timeout lines, each `"after":"allow"` exactly when the
    request's own (last Go) line is an allow. → (Rust lines without them,
    extras, a shape problem or None)."""
    ga, ra = g["access"], r["access"]
    extra = []
    while len(ra) > len(ga):
        if _line(ra[-1]).get("decision") != WT:
            break
        extra.insert(0, ra[-1])
        ra = ra[:-1]
    bad = None
    if extra:
        own = _line(ga[-1]).get("decision") if ga else None
        for x in extra:
            after = _line(x).get("after")
            if (own == "allow") != (after == "allow"):
                bad = "deny:write_timeout's after %r with the own line %r" % (after, own)
    return ra, extra, bad


def classify(step, g, r, pins):
    """→ (outcome, detail). step: {"pin", "expect", "fanout", "input"}.
    Outcomes: equal, accepted:<pin>, coverage, allow-side, deny-side-new,
    pin-now-allows, pin-mismatch."""
    spec = step.get("pin")
    if step.get("expect") == "allow" and not allowed(g):
        return "coverage", "the scenario says Go allows this step and Go refused (status %d, lines %s)" % (
            status_of(g), decisions(g))
    if step.get("expect") == "deny" and allowed(g):
        return "coverage", "the scenario says Go refuses this step and Go allowed it (status %d, lines %s)" % (
            status_of(g), decisions(g))
    # Round 3: the background listen's race (listen_view) before both views.
    if step.get("parallel"):
        g, r = parallel_view(g), parallel_view(r)
    else:
        g, r = listen_view(g, r)
    # The standalone stream's list_changed timers' race (list_changed_view).
    g, r = list_changed_view(step, g, r)
    # Round 5: the E10 warnDropped quoting (PORTING class 11), Rust's side.
    r = e10_decoder_view(g, e10_view(r))
    # go-sdk's readErr / writeErr race on a failed server/discover (CI 52445740193).
    r = init_race_view(g, r)
    # The backend requests as a flat multiset: what Rust sent more and the
    # pins' checks (round 2); the fan-out view only for the diff.
    flat = {"go": g.get("backend", []) + g.get("backend_listen", []),
            "rust": r.get("backend", []) + r.get("backend_listen", [])}
    if step.get("fanout"):
        g, r = fanout_view(g), fanout_view(r)
    notes = []
    ra, extra, bad = split_write_timeout(g, r)
    if extra:
        if WT_PIN not in pins:
            return "deny-side-new", "Rust-only deny:write_timeout lines and no %s" % WT_PIN
        if bad:
            return "pin-mismatch", "%s: %s" % (WT_PIN, bad)
        r = dict(r, access=ra)
        notes.append("class 14: %d Rust-only deny:write_timeout line(s) (%s)" % (len(extra), WT_PIN))
    diffs = diff_fields(g, r)
    if not diffs:
        if spec and allowed(r) and allowed(g) and pin_case(pins.get(spec["file"]) or {"doc": {}}, spec) is not None:
            return "pin-now-allows", "the pinned case %s no longer differs: Rust allows it" % spec["file"]
        return ("accepted:" + WT_PIN, "; ".join(notes)) if extra else ("equal", "")
    g, r = dict(g, backend=flat["go"]), dict(r, backend=flat["rust"])
    g.pop("backend_listen", None)
    r.pop("backend_listen", None)
    more = rust_sent_more(g, r)
    if more:
        return "allow-side", "Rust sent %d backend request(s) Go never sent (%s); differs in %s" % (
            len(more), ", ".join(sorted({b["target"] for b in more})), ", ".join(diffs))
    if allowed(r):
        if spec:
            return "pin-now-allows", "Rust allows the pinned case %s; differs in %s" % (spec["file"], ", ".join(diffs))
        return "allow-side", "Rust allowed and differs in %s" % ", ".join(diffs)
    if not spec:
        return "deny-side-new", "both refuse (or Go allows, Rust refuses) and differ in %s" % ", ".join(diffs)
    why = pin_fits(pins.get(spec["file"]), spec, g, r, step.get("input"))
    if why:
        return "pin-mismatch", "%s: %s; differs in %s" % (spec["file"], why, ", ".join(diffs))
    return "accepted:" + spec["file"], "; ".join(notes + ["differs in " + ", ".join(diffs)])


FAILING = ("allow-side", "deny-side-new", "pin-now-allows", "pin-mismatch", "coverage")


def failing(outcome):
    return outcome in FAILING


def digest(v):
    return hashlib.sha256(json.dumps(v, sort_keys=True, default=str).encode("utf-8", "surrogateescape")).hexdigest()


# --- the secret scan ----------------------------------------------------------------------------

def scan(text, where, literals):
    """Findings: (where, label) for every literal in text."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return [(where, label) for label, lit in literals if lit and lit in text]


def expected_identity(rec):
    """The credential value the one identity header of this upstream
    request legitimately carries (I4): an app_token companion's
    `Authorization: token <credential>`, the identity_headers companion's
    caller secret, the gate's Hub secret to the Hub. Anything else in
    those headers is scanned."""
    t = rec["target"]
    allowed_values = set()
    if t == "gitea/gitea":
        allowed_values |= {"token " + v for k, v in fixtures.CREDENTIALS.items() if k[0] == "gitea"}
    if t == "grafana/grafana":
        allowed_values.add("Bearer " + fixtures.CALLER_SECRET)  # the contract's "Bearer {secret}"
    if t == "hub" or t.startswith("hub/"):
        allowed_values.add(fixtures.hub_secret())
    return allowed_values


IDENTITY_HEADERS = ("authorization", "x-portcullis-mcp-secret", "x-portcullis-ai-secret")


def transcript_scan_text(records):
    """A side's backend requests, the identity header blanked only where
    it holds exactly its expected credential."""
    out = []
    for r in records:
        ok = expected_identity(r)
        for k, v in r["headers"]:
            out.append("%s: %s" % (k, "<identity>" if k.lower() in IDENTITY_HEADERS and v.strip() in ok else v))
        out.append(_text(r["body"]))
    return "\n".join(out)
