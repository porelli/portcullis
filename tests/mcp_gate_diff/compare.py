"""What is compared and how a difference is classified (spec "What is
compared", proof bar B, D3, ruling R8, Task 22 carries).

A side's record of one step (run.py): the answer (status line, headers
in order, body or SSE events with the end class), the backend requests
of the step (JWKS, Hub, each companion: method, target, header lines,
body), the access-log lines the step added, the stderr lines it added,
and the late releases of the streaming proof. normalise() masks only:
- `Date` (dropped) and Go's log timestamp prefix;
- D3: random ids (rand.Text's 26 base32 characters, gate states, .gen
  tokens), mapped consistently per side in order of first appearance;
- R8: every non-empty `nextCursor` of the Rust side is unwrapped
  (base64url of version 1 ‖ 32-byte tag ‖ inner) and compared by its
  inner bytes; a cursor that doesn't unwrap stays as it is (and differs);
- the access log's `time` (dropped) and `duration_ms` (as a class: 0,
  under 1 s, 1 s or more);
- each side's own listen addresses in stderr (native mode's ports).

classify(): equal → "equal". Otherwise:
- Rust allowed (2xx with no deny line and no JSON-RPC error) and
  anything differs → "allow-side" (FAIL; the controller's BLOCKED);
- Rust sent a backend request Go never sent (a companion, the Hub or the
  JWKS) → "allow-side" (FAIL);
- else a deny-side difference: accepted only through the step's pin
  (`accepted/<file>`, loaded and checked here: the file exists, its class
  and go_allows agree with what Go did, its rule fits Rust's answer) →
  "accepted:<pin>"; any other → "deny-side-new" (FAIL);
- a step with a pin whose Rust answer is now an allow → "pin-now-allows"
  (FAIL).
Class 14 (Task 17W / 21G): Rust's extra `deny:write_timeout` access-log
lines after the step's own lines are accepted through
server_write_timeout.json only; the lines are paired by order, so an
extra Rust line never hides a missing Go line.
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


class Masks:
    """One side's D3 map: each random value its first-seen number."""

    def __init__(self):
        self.seen = {}

    def num(self, v):
        if v not in self.seen:
            self.seen[v] = len(self.seen) + 1
        return "<rand%d>" % self.seen[v]

    def sub(self, s):
        if not s:
            return s
        s = GATE_STATE.sub(lambda m: "portcullis-gate:" + self.num(m.group(0)), s)
        s = HEX32.sub(lambda m: self.num(m.group(0)), s)
        return RAND.sub(lambda m: m.group(0) if m.group(0) in FIXED_IDS else self.num(m.group(0)), s)


def unwrap_cursor(s):
    """Rust's envelope → the inner cursor text (None: not an envelope)."""
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (ValueError, TypeError):
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != s or len(raw) < 33 or raw[0] != 1:
        return None
    try:
        return raw[33:].decode("utf-8")
    except UnicodeDecodeError:
        return None


def _cursors(v, side):
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            if k == "nextCursor" and isinstance(x, str) and x:
                inner = unwrap_cursor(x) if side == "rust" else x
                out[k] = "<cursor:%s>" % inner if inner is not None else x
            else:
                out[k] = _cursors(x, side)
        return out
    if isinstance(v, list):
        return [_cursors(x, side) for x in v]
    return v


def json_text(data, side, masks):
    """A body / event data: JSON re-encoded with its key order kept and the
    cursors unwrapped, then masked; anything else masked as text."""
    if data is None:
        return None
    try:
        v = json.loads(data, object_pairs_hook=dict)
    except (ValueError, TypeError):
        return masks.sub(data)
    return masks.sub(json.dumps(_cursors(v, side), separators=(",", ":"), ensure_ascii=False))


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
    return "0" if ms == 0 else ("<1s" if ms < 1000 else ">=1s")


def access_line(raw, masks):
    try:
        v = json.loads(raw, object_pairs_hook=dict)
    except ValueError:
        return "<not json> " + masks.sub(raw)
    v.pop("time", None)
    if isinstance(v.get("duration_ms"), int):
        v["duration_ms"] = duration_class(v["duration_ms"])
    return masks.sub(json.dumps(v, separators=(",", ":"), ensure_ascii=False))


def stderr_line(ln, own, masks):
    ln = LOG_TS.sub("<ts> ", ln)
    for a, ph in own:
        if a:
            ln = ln.replace(a, ph)
    return masks.sub(ln)


def backend(rec, side, masks):
    hs = []
    for k, v in rec["headers"]:
        hs.append([k, masks.sub(v)])
    body = rec["body"].decode("utf-8", "replace") if isinstance(rec["body"], bytes) else rec["body"]
    return {"target": rec["target"], "method": rec["method"], "path": masks.sub(rec["path"]),
            "headers": hs, "body": json_text(body, side, masks) if body else ""}


def normalise(step, side, masks, own=()):
    """step: a side's raw record (run.py) → the comparable form."""
    a = step.get("answer")
    out = {}
    if a is not None:
        out["status_line"] = a["status_line"]
        # Content-Length as "the body's length" when it is: R8's envelope
        # makes Rust's listing longer, and the body itself is compared.
        blen = a.get("body_len", len(a["body"].encode()))
        out["headers"] = [[k, "<body length>" if k.lower() == "content-length" and v.strip() == str(blen)
                           else masks.sub(v)] for k, v in a["headers"] if k.lower() != "date"]
        out["body"] = json_text(a["body"], side, masks) if a["body"] else ""
        out["events"] = [{"id": e["id"] and masks.sub(e["id"]), "event": e["event"], "retry": e["retry"],
                          "data": json_text(e["data"], side, masks)} for e in a["events"]]
        out["end"] = a["end"]
    out["backend"] = [backend(r, side, masks) for r in step.get("backend", [])]
    out["access"] = [access_line(ln, masks) for ln in step.get("access", [])]
    out["stderr"] = [stderr_line(ln, own, masks) for ln in step.get("stderr", [])]
    if "stdout" in step:
        out["stdout"] = keygen_shape(step["stdout"])
    for k in ("late", "files", "exit", "timing", "error"):
        if k in step:
            out[k] = step[k]
    return out


# --- outcomes -----------------------------------------------------------------------------

def _rpc_errors(norm):
    errs = []
    texts = [norm.get("body") or ""] + [e["data"] or "" for e in norm.get("events", [])]
    for t in texts:
        try:
            v = json.loads(t)
        except (ValueError, TypeError):
            continue
        for m in v if isinstance(v, list) else [v]:
            if isinstance(m, dict) and isinstance(m.get("error"), dict) and "method" not in m:
                errs.append(m["error"])
    return errs


def decisions(norm):
    out = []
    for ln in norm.get("access", []):
        try:
            out.append(json.loads(ln).get("decision", ""))
        except ValueError:
            out.append("?")
    return out


def allowed(norm):
    """The side let the request through: a 2xx (or 0 for a stream cut
    after its head), no JSON-RPC error, and no deny line of its own."""
    st = norm.get("status_line", "").split(" ")
    try:
        status = int(st[1])
    except (IndexError, ValueError):
        status = 0
    if "status_line" in norm and not 200 <= status < 300:
        return False
    if _rpc_errors(norm):
        return False
    ds = decisions(norm)
    if ds and not any(d == "allow" for d in ds):
        return False
    # A start-up the gate went through ("running": it served; a stop's
    # exit after serving is the end phase's).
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
    return [k for k in sorted(set(g) | set(r)) if g.get(k) != r.get(k)]


# --- pins -----------------------------------------------------------------------------------

def _walk_go_allows(x, out):
    if isinstance(x, dict):
        for k, v in x.items():
            if k == "go_allows":
                out.append(v)
            _walk_go_allows(v, out)
    elif isinstance(x, list):
        for v in x:
            _walk_go_allows(v, out)


def load_pins(directory=None):
    """name → {"class", "go_allows": set, "doc"} for every accepted/*.json."""
    d = Path(directory or fixtures.ACCEPTED)
    pins = {}
    for p in sorted(d.glob("*.json")):
        doc = json.loads(p.read_text())
        ga = []
        _walk_go_allows(doc, ga)
        pins[p.name] = {"class": doc.get("class") if isinstance(doc, dict) else None,
                        "go_allows": set(ga), "doc": doc}
    return pins


def pin_fits(pin, spec, g, r):
    """The step's pin spec {"file", "class", "go_allows", "rust": {code,
    decision, status, message_prefix}} against both normalised sides."""
    if pin is None:
        return "pin file missing"
    if spec.get("class") and pin["class"] != spec["class"]:
        return "class %s, the pin says %s" % (spec.get("class"), pin["class"])
    ga = spec.get("go_allows")
    if ga is None:
        return "the step names no go_allows"
    if pin["go_allows"] and ga not in pin["go_allows"]:
        return "the pin has no case with go_allows %s" % ga
    if ga != allowed(g):
        return "go_allows %s but Go %s" % (ga, "allowed" if allowed(g) else "refused")
    want = spec.get("rust", {})
    errs = _rpc_errors(r)
    if "code" in want and not any(e.get("code") == want["code"] for e in errs):
        return "Rust's JSON-RPC code isn't %s" % want["code"]
    if "message_prefix" in want and not any(str(e.get("message", "")).startswith(want["message_prefix"]) for e in errs):
        return "Rust's message doesn't start %r" % want["message_prefix"]
    if "decision" in want and want["decision"] not in decisions(r):
        return "Rust logged no %s" % want["decision"]
    if "status" in want and not r.get("status_line", "").startswith("HTTP/1.1 %d " % want["status"]):
        return "Rust's status isn't %d" % want["status"]
    if want.get("nothing_sent") and any(b["target"].startswith("companion:") or b["target"] == "hub" for b in r["backend"]):
        return "Rust sent something upstream"
    return None


def split_write_timeout(g, r):
    """Class 14: Rust's access lines = Go's (same order) + trailing
    deny:write_timeout lines. Returns (rust lines without them, extras)."""
    ga, ra = g["access"], r["access"]
    extra = []
    while len(ra) > len(ga):
        try:
            d = json.loads(ra[-1]).get("decision")
        except ValueError:
            break
        if d != WT:
            break
        extra.insert(0, ra[-1])
        ra = ra[:-1]
    return ra, extra


def classify(step, g, r, pins):
    """→ (outcome, detail). Outcomes: equal, accepted:<pin>, allow-side,
    deny-side-new, pin-now-allows, pin-mismatch."""
    spec = step.get("pin")
    notes = []
    ra, extra = split_write_timeout(g, r)
    if extra:
        if WT_PIN not in pins:
            return "deny-side-new", "Rust-only deny:write_timeout lines and no %s" % WT_PIN
        r = dict(r, access=ra)
        notes.append("class 14: %d Rust-only deny:write_timeout line(s) (%s)" % (len(extra), WT_PIN))
    diffs = diff_fields(g, r)
    if not diffs:
        if spec and spec.get("go_allows") and allowed(r):
            return "pin-now-allows", "the pinned case %s no longer differs: Rust allows it" % spec["file"]
        return ("accepted:" + WT_PIN, "; ".join(notes)) if extra else ("equal", "")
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
    why = pin_fits(pins.get(spec["file"]), spec, g, r)
    if why:
        return "pin-mismatch", "%s: %s; differs in %s" % (spec["file"], why, ", ".join(diffs))
    return "accepted:" + spec["file"], "; ".join(notes + ["differs in " + ", ".join(diffs)])


FAILING = ("allow-side", "deny-side-new", "pin-now-allows", "pin-mismatch")


def failing(outcome):
    return outcome in FAILING


def digest(v):
    return hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest()


# --- the secret scan ----------------------------------------------------------------------------

def scan(text, where, literals, allow_identity=False):
    """Findings: (where, label) for every literal in text. allow_identity:
    a backend transcript, where the identity header legitimately carries
    the credential (removed by the caller before the scan)."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    found = []
    for label, lit in literals:
        if lit and lit in text:
            found.append((where, label))
    return found


IDENTITY_HEADERS = ("authorization", "x-portcullis-mcp-secret")


def transcript_scan_text(records):
    """A side's backend requests with the identity header's value removed
    (the one place the credential belongs)."""
    out = []
    for r in records:
        for k, v in r["headers"]:
            out.append("%s: %s" % (k, "<identity>" if k.lower() in IDENTITY_HEADERS else v))
        out.append(r["body"].decode("utf-8", "replace") if isinstance(r["body"], bytes) else str(r["body"]))
    return "\n".join(out)
