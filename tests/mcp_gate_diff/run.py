#!/usr/bin/env python3
"""mcp-gate's live differential harness (spec "3. The live differential
harness", Task 22). Stdlib only.

The Go gate (the frozen sources, mcp-gate/Go.Dockerfile) and the Rust
gate (mcp-gate/Dockerfile) run ONE AFTER THE OTHER on each scenario:
the same fixture tree (fixtures.py), the same scripted fakes (fake_jwks,
fake_hub, fake_companion), the same requests (scenarios/). Per step both
records are normalised and classified (compare.py, proof bar B); the
secret scan runs over both sides' stderr, the access logs, the backend
transcripts (outside the identity header), the report and the export.

Usage:
  run.py --mode container --go IMG --rust IMG --group G [--group G2] --seed N
         --report FILE [--export FILE]
  run.py --mode native --go BIN --rust BIN --group startup ...
  run.py --merge --report FILE REPORT...      (the CI merge job)
  run.py --list
Exit 0 = proof bar B met (every step equal or accepted through a pin, no
secret found); 1 = a failure (the report says which); 2 = harness error.

Reports hold digests, outcomes and redacted (placeholder) differences,
never a secret or a raw transcript. The export (--export) is the Rust
side's run for tests/diff_fixed.rs: {version, run_id, seed, mode,
scenarios: [{name, group, expect, env, args, urls, tree, startup}],
steps: [{scenario, name, t, input, answer, sse, transcripts: {jwks, hub,
companions}, files, stderr}], counts}, every secret replaced by its
placeholder.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import clients  # noqa: E402
import compare  # noqa: E402
import fixtures  # noqa: E402
import scenarios  # noqa: E402
from fake_companion import Companion  # noqa: E402
from fake_hub import FakeHub  # noqa: E402
from fake_jwks import FakeJWKS  # noqa: E402
from net import ContainerNet, NativeNet  # noqa: E402

COMPANIONS = {"gitea/gitea": ("portcullis-mcp-gitea--gitea", 8080),
              "grafana/grafana": ("portcullis-mcp-grafana--grafana", 8000)}
JWKS_PORT, HUB_PORT = 8080, 8890
SIDES = ("go", "rust")


class Fakes:
    def __init__(self, net):
        self.net = net
        self.jwks = FakeJWKS(fixtures.public_jwks())
        self.hub = FakeHub()
        self.companions = {n: Companion(n) for n in COMPANIONS}
        if net.mode == "container":
            s8080 = net.serve(JWKS_PORT, default=self.jwks,
                              routes={"keycloak": self.jwks, COMPANIONS["gitea/gitea"][0]: self.companions["gitea/gitea"]})
            net.serve(8000, default=None, routes={COMPANIONS["grafana/grafana"][0]: self.companions["grafana/grafana"]})
            net.serve(HUB_PORT, default=self.hub, routes={"hub": self.hub})
            self.jwks_port, self.hub_port = s8080.port, HUB_PORT
        else:
            self.jwks_port = net.serve(0, default=self.jwks).port
            self.hub_port = net.serve(0, default=self.hub).port
            # Only test_harness.py's fake gates use these (no real gate can
            # resolve the companion names natively).
            net.upstreams = {alias: "127.0.0.1:%d" % net.serve(0, default=self.companions[n]).port
                             for n, (alias, _) in COMPANIONS.items()}

    def reset(self, sc, tree):
        self.net.recorder.clear()
        self.jwks.reset()
        if sc.jwks:
            self.jwks.script(**sc.jwks)
        self.hub.reset()
        for n, c in self.companions.items():
            c.reset()
            c.configure(**sc.companions.get(n, {}))

        def on_mint(rec):
            try:
                req = json.loads(rec["body"])
            except ValueError:
                return
            inst = req.get("resource", "").split("//")[-1].split(".")[0]
            key = "%s/%s/%s" % (inst, inst, req.get("user", ""))
            try:
                tree.write_creds(fixtures.creds_doc(minted=[key]))
            except KeyError:
                pass
        self.hub.on_mint = on_mint
        if sc.hub:
            sc.hub(self.hub)


class Ctx:
    """One side's run of a scenario, as steps and actions see it."""

    def __init__(self, side, tree, fakes, net):
        self.side = side
        self.tree = tree
        self.fakes = fakes
        self.net = net
        self.answers = {}
        self.gate = None

    def answer(self, name):
        return self.answers.get(name)

    def session_of(self, name):
        a = self.answers.get(name)
        v = a.header("mcp-session-id") if a else []
        return v[0] if v else ""

    def result(self, name):
        """The JSON-RPC answer of a step (its body or last data event)."""
        a = self.answers.get(name)
        if a is None:
            return None
        texts = [a.body] if a.body and not a.sse else [e["data"] for e in a.events if e["data"]]
        for t in reversed(texts):
            try:
                v = json.loads(t)
            except (ValueError, TypeError):
                continue
            if isinstance(v, dict) and ("result" in v or "error" in v):
                return v
        return None


def answered(events):
    for e in events:
        try:
            v = json.loads(e["data"] or "")
        except ValueError:
            continue
        if isinstance(v, dict) and "method" not in v and ("result" in v or "error" in v):
            return True
    return False


def parallel_requests(addr, raw, n, timeout, linger):
    """The request sent n times at once (every thread past a barrier
    before any sends): the n answers, in no set order."""
    import threading
    gate = threading.Barrier(n)
    out = [None] * n

    def one(k):
        try:
            gate.wait(timeout)
        except threading.BrokenBarrierError:
            pass
        out[k] = clients.request(addr, raw, timeout=timeout, idle_after=answered, linger=linger)
    ts = [threading.Thread(target=one, args=(k,)) for k in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout + 5)
    return out


def _outcome(a):
    """One parallel answer as "<status> <JSON-RPC error code | ok>"."""
    if a is None:
        return "none"
    sl = a.status_line.decode("latin-1")  # clients.Answer: bytes
    st = sl.split(" ")[1] if len(sl.split(" ")) > 1 else a.end
    texts = [e.get("data") or "" for e in a.events] or [a.body.decode("utf-8", "replace")]
    code = "ok"
    for t in texts:
        try:
            v = json.loads(t)
        except ValueError:
            continue
        if isinstance(v, dict) and isinstance(v.get("error"), dict) and "method" not in v:
            code = str(v["error"].get("code"))
        elif isinstance(v, dict) and isinstance(v.get("result"), dict) and v["result"].get("isError"):
            code = "isError"
    return "%s %s" % (st, code)


def _masked_body_digest(a, raw):
    """One parallel answer's body after the D3 masks (compare.normalise's
    order: the request seeds, the headers' session ids, then the body),
    each answer on its own Masks so the numbering doesn't follow the race's
    order → sha256 hex ("none": no answer)."""
    if a is None:
        return "none"
    m = compare.Masks()
    m.seed(compare._text(raw or b""))
    for k, v in getattr(a, "headers", None) or []:
        m.header(k.decode("latin-1") if isinstance(k, bytes) else k,
                 v.decode("latin-1") if isinstance(v, bytes) else v)
    body = a.body.decode("utf-8", "surrogateescape") if isinstance(a.body, bytes) else (a.body or "")
    return hashlib.sha256(m.text(body).encode("utf-8", "surrogateescape")).hexdigest()


def parallel_answer(answers, mints, raw=b""):
    """A parallel step's comparable answer: the outcome multiset, the
    sorted multiset of the masked bodies' digests (round 3: a body that
    differs on one copy is a difference) and the fake Hub's mint count
    (the order of the answers is the race's)."""
    counts = {}
    for a in answers:
        k = _outcome(a)
        counts[k] = counts.get(k, 0) + 1
    bodies = sorted(_masked_body_digest(a, raw) for a in answers)
    body = json.dumps({"outcomes": dict(sorted(counts.items())), "bodies": bodies, "mints": mints},
                      sort_keys=True)
    ok = all(k.startswith("200 ") for k in counts)
    # As clients.Answer.to_dict(): text, the length in bytes.
    return {"status_line": "HTTP/1.1 200 OK" if ok else "HTTP/1.1 599 parallel",
            "headers": [], "body": body, "body_len": len(body.encode()), "events": [], "end": "closed"}


def settle(net, tree, fakes, before_lines, quiet=0.25, cap=4.0):
    """Waits until the access log and the backend record stop growing."""
    end = time.monotonic() + cap
    last = None
    since = time.monotonic()
    while time.monotonic() < end:
        raw = net.read_data(tree, "access.jsonl") or b""
        cur = (raw.count(b"\n"), net.recorder.count())
        if cur != last:
            last, since = cur, time.monotonic()
        elif time.monotonic() - since >= quiet:
            break
        time.sleep(0.05)
    raw = net.read_data(tree, "access.jsonl") or b""
    lines = raw.decode("utf-8", "surrogateescape").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines[before_lines:], len(lines), raw


def tree_snapshot(tree, skip_data=False):
    """Every regular file and directory under the tree (relative path →
    {"dir": true} or {"mode", "data"}), before the gate starts.
    skip_data: without the gate's own data dir (what it writes)."""
    out = {}
    for p in sorted(tree.root.rglob("*")):
        rel = str(p.relative_to(tree.root))
        if skip_data and (p == tree.data or tree.data in p.parents):
            continue
        try:
            st = p.lstat()
        except OSError:
            continue
        if p.is_symlink():
            out[rel] = {"link": os.readlink(p)}
        elif p.is_dir():
            out[rel] = {"dir": True, "mode": "%o" % (st.st_mode & 0o7777)}
        elif p.is_file():
            try:
                data = p.read_bytes()
            except OSError:
                continue
            out[rel] = {"mode": "%o" % (st.st_mode & 0o7777), "data": data}
    return out


def mcpclient_binary():
    """tests/e2e/mcpclient built (CI: the images job builds and tests
    it); "" when not given, and then its scenarios are unsupported."""
    return os.environ.get("MCP_GATE_DIFF_MCPCLIENT", "")


def run_side(side, sc, net, fakes, root):
    tree = fixtures.Tree(Path(root) / side)
    rec = {"side": side, "steps": [], "startup": {}, "end": {}}
    try:
        g = sc.gate_doc()
        if g is not None:
            tree.write_gate(g)
        cd = sc.creds_doc()
        if cd is not None:
            tree.write_creds(cd)
        if sc.attrs is not None:
            tree.write(fixtures.ATTRS_FILE, sc.attrs)
        net.prepare_data(tree)
        fakes.reset(sc, tree)
        ctx = Ctx(side, tree, fakes, net)
        if sc.setup:
            sc.setup(ctx)
        jwks_url, hub_url = net.urls(fakes.jwks_port, fakes.hub_port)
        env = net.env(tree, jwks_url, hub_url, sc.env, log_port=sc.log_port)
        # The replay's inputs (diff_fixed.rs): the scenario's own env with
        # its placeholders, the fake URLs, the arguments and every file of
        # the tree as the gate will find it.
        rec["inputs"] = {"env": dict(sc.env or {}), "args": list(sc.args or []),
                         "urls": {"jwks": jwks_url, "hub": hub_url}, "tree": tree_snapshot(tree)}
        t0 = time.monotonic()
        gate = net.start(side, tree, env, sc.args)
        ctx.gate = gate
        own = [(str(tree.root), "<tree>")]
        if gate.addr and net.mode == "native":
            own.append(("%s:%d" % gate.addr, "<listen>"))
        if gate.log_addr and net.mode == "native":
            own.append(("%s:%d" % gate.log_addr, "<log-listen>"))
        rec["own"] = own
        if sc.expect == "exit":
            code = gate.wait_exit(20)
            if code is None:
                gate.stop()
                code = "running"
            lines, _ = gate.stderr_since(0)
            rec["startup"] = {"exit": code, "stderr": lines, "stdout": gate.stdout.decode("utf-8", "replace"),
                              "backend": net.recorder.of_step(-1)}
            return rec, tree
        if not gate.wait_line("listening on", 20) or not _connectable(gate.addr):
            lines, _ = gate.stderr_since(0)
            gate.stop()
            rec["startup"] = {"exit": gate.code, "stderr": lines, "error": "no listener"}
            return rec, tree
        time.sleep(0.3)
        lines, nlines = gate.stderr_since(0)
        acc, nacc, _ = settle(net, tree, fakes, 0)
        rec["startup"] = {"stderr": lines, "access": acc, "backend": net.recorder.of_step(-1)}
        last_tree = tree_snapshot(tree, skip_data=True)
        for i, st in enumerate(sc.steps):
            net.recorder.set_step(i)
            if st.before:
                st.before(ctx)
            s = {"name": st.name, "t": round(time.monotonic() - t0, 3),
                 "meta": {"timeout": st.timeout, "wait": st.wait, "linger": st.linger, "target": st.target}}
            # The files a step's `before` rewrote (the reloads), for the
            # replay; the gate's own data dir aside.
            now_tree = tree_snapshot(tree, skip_data=True)
            changes = {k: v for k, v in now_tree.items() if last_tree.get(k) != v}
            changes.update({k: None for k in last_tree if k not in now_tree})
            if changes:
                s["tree_changes"] = changes
            last_tree = now_tree
            if not st.replay:
                s["meta"]["replay"] = False  # diff_fixed.rs skips the scenario
            if st.parallel:
                raw = st.request(ctx) if callable(st.request) else st.request
                s["input"] = raw
                answers = parallel_requests(gate.addr, raw, st.parallel, st.timeout, st.linger)
                mints = sum(1 for b in net.recorder.of_step(i) if b["target"] == "hub"
                            and b["path"].split("?")[0] == "/internal/credentials")
                s["answer"] = parallel_answer(answers, mints, raw)
                s["t_first_event"] = None
            elif st.client:
                s["input"] = json.dumps(clients.mcpclient_argv(st.client) + ["--token", st.client["token"]]).encode()
                a = clients.mcpclient(mcpclient_binary(), gate.addr, st.client,
                                      fixtures.token(st.client["token"]), timeout=st.timeout)
                ctx.answers[st.name] = a
                s["answer"] = a.to_dict()
                s["t_first_event"] = None
            elif st.request is not None:
                raw = st.request(ctx) if callable(st.request) else st.request
                s["input"] = raw
                comp = fakes.companions.get(st.stream) if st.stream else None

                def on_event(k, ev, comp=comp):
                    if comp is not None:
                        comp.release(k + 1)
                addr = gate.log_addr if st.target == "log" else gate.addr
                a = clients.request(addr, raw, timeout=st.timeout, on_event=on_event,
                                    idle_after=answered, linger=st.linger)
                ctx.answers[st.name] = a
                s["answer"] = a.to_dict()
                s["t_first_event"] = a.t_first_event
            if st.wait:
                time.sleep(st.wait)
            acc, nacc, _ = settle(net, tree, fakes, nacc)
            s["access"] = acc
            s["backend"] = net.recorder.of_step(i)
            s["stderr"], nlines = gate.stderr_since(nlines)
            late = []
            for c in fakes.companions.values():
                late += c.late
                c.late = []
            if late:
                s["late"] = late
            rec["steps"].append(s)
        net.recorder.set_step(10 ** 6)
        code = gate.stop()
        acc, nacc, raw = settle(net, tree, fakes, nacc, cap=2.0)
        rest, _ = gate.stderr_since(nlines)
        rec["end"] = {"exit": code, "stderr": rest, "access": acc, "backend": net.recorder.of_step(10 ** 6),
                      "files": {"access.jsonl": net.data_stat(tree, "access.jsonl")}}
        rec["access_all"] = raw
        return rec, tree
    except Exception:
        rec["error"] = traceback.format_exc(limit=5)
        return rec, tree


def _connectable(addr, timeout=10.0):
    import socket
    end = time.monotonic() + timeout
    while addr and time.monotonic() < end:
        try:
            socket.create_connection(addr, timeout=1).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def compare_scenario(sc, recs, pins):
    out = []
    masks = {s: compare.Masks() for s in SIDES}

    def norm(side, step):
        return compare.normalise(step, side, masks[side], recs[side].get("own", ()))

    for side in SIDES:
        if recs[side].get("error"):
            out.append({"step": "<harness>", "outcome": "harness-error", "detail": side + ": " + recs[side]["error"]})
    if out:
        return out
    phases = [("<startup>", recs["go"]["startup"], recs["rust"]["startup"],
               scenarios.Step("<startup>", pin=sc.pin) if sc.pin else None)]
    gs, rs = recs["go"]["steps"], recs["rust"]["steps"]
    for i, st in enumerate(sc.steps):
        if i < len(gs) and i < len(rs):
            phases.append((st.name, gs[i], rs[i], st))
        else:
            out.append({"step": st.name, "outcome": "harness-error", "detail": "a side ran fewer steps"})
    phases.append(("<end>", recs["go"]["end"], recs["rust"]["end"], None))
    cascade = compare.PinCascade()
    sigterm = compare.SigtermCancels()
    for name, g, r, st in phases:
        gn, rn = norm("go", g), norm("rust", r)
        if st is not None and st.stream:
            gn["streamed"] = not g.get("late")
            rn["streamed"] = not r.get("late")
        spec = {"pin": st.pin if st is not None else None,
                "expect": getattr(st, "expect", None), "fanout": getattr(st, "fanout", False),
                "parallel": getattr(st, "parallel", 0),
                "input": g.get("input") if isinstance(g.get("input"), bytes) else None}
        if name == "<startup>" and sc.pin and sc.pin.get("input_env"):
            # A start-up pin's input: the env value both gates were given.
            v = (sc.env or {}).get(sc.pin["input_env"])
            spec["input"] = v.encode() if isinstance(v, str) else None
        # Round 5: what an earlier accepted pin left behind (PinCascade).
        vg, vr = cascade.view(gn, rn)
        # Round 5: Go's SIGTERM cancels of its listens (SigtermCancels).
        if name == "<end>":
            vg = sigterm.view(vg)
        else:
            sigterm.record(gn, g)
        outcome, detail = compare.classify(spec, vg, vr, pins)
        cascade.record(outcome, vg, vr)
        e = {"step": name, "outcome": outcome, "detail": detail,
             "go": compare.digest(gn), "rust": compare.digest(rn)}
        if spec["expect"]:
            e["expect"] = spec["expect"]
        if outcome != "equal":
            e["diff"] = {k: {"go": _clip(gn.get(k)), "rust": _clip(rn.get(k))} for k in compare.diff_fields(gn, rn)}
        out.append(e)
    return out


def _clip(v, n=4096):
    s = fixtures.redact(json.dumps(v, ensure_ascii=False, default=str))
    return s if len(s) <= n else s[:n] + "…(%d bytes)" % len(s)


def secret_findings(sc, recs):
    lits = fixtures.secret_literals()
    transcript_lits = [(k, v) for k, v in lits if k != "marker"]
    found = []
    for side in SIDES:
        r = recs[side]
        texts = [("stderr", "\n".join(r.get("startup", {}).get("stderr", []) +
                                      sum((s.get("stderr", []) for s in r.get("steps", [])), []) +
                                      r.get("end", {}).get("stderr", []))),
                 ("access log", r.get("access_all", b"")),
                 ("stdout", r.get("startup", {}).get("stdout", ""))]
        for where, t in texts:
            found += compare.scan(t, "%s %s %s" % (sc.name, side, where), lits)
        recs_all = list(r.get("startup", {}).get("backend", [])) + sum((s.get("backend", []) for s in r.get("steps", [])), []) \
            + list(r.get("end", {}).get("backend", []))
        found += compare.scan(compare.transcript_scan_text(recs_all), "%s %s transcripts" % (sc.name, side), transcript_lits)
        # Answers carry no token, key or Hub secret either.
        ans = "\n".join(json.dumps(s.get("answer"), default=str) for s in r.get("steps", []))
        found += compare.scan(ans, "%s %s answers" % (sc.name, side), transcript_lits)
    return found


def _small_blob(b):
    """Redacted bytes: UTF-8 text, else {"hex"} of the redacted bytes (a
    placeholder replaces a secret before the hex)."""
    t = fixtures.redact(b.decode("utf-8", "surrogateescape"))
    rb = t.encode("utf-8", "surrogateescape")
    try:
        return rb.decode("utf-8")
    except UnicodeDecodeError:
        return {"hex": rb.hex()}


LONG_RUN = re.compile(rb"(.)\1{4095,}", re.S)


def blob(v):
    """A value of the export (D21, I10): redacted text, {"hex"}, or above
    EXPORT_FILE_CAP its sha256 and length plus, when it is one byte
    repeated between a small prefix and suffix (the fakes' and scenarios'
    large bodies), the generator that rebuilds it ({"prefix", "fill",
    "count", "suffix"}); the replay checks the rebuilt bytes' sha256."""
    if v is None:
        return None
    b = bytes(v) if isinstance(v, (bytes, bytearray)) else str(v).encode("utf-8", "surrogateescape")
    if len(b) <= EXPORT_FILE_CAP:
        return _small_blob(b)
    out = {"sha256": hashlib.sha256(b).hexdigest(), "len": len(b)}
    runs = sorted(LONG_RUN.finditer(b), key=lambda m: m.end() - m.start())
    if runs:
        m = runs[-1]
        if len(b) - (m.end() - m.start()) <= EXPORT_FILE_CAP:
            out["gen"] = {"prefix": _small_blob(b[:m.start()]), "fill": b[m.start():m.start() + 1].hex(),
                          "count": m.end() - m.start(), "suffix": _small_blob(b[m.end():])}
    return out


def fake_answer(a):
    """What a fake answered one request (fakehttp's record)."""
    if a is None:
        return None
    if a.get("reset"):
        return {"reset": True}
    out = {"status": a["status"], "reason": a.get("reason") or "", "end": a.get("end", "done"),
           "headers": [[k, blob(v)] for k, v in a.get("headers", [])]}
    if "body" in a:
        out["body"] = blob(a["body"])
    else:
        out["chunks"] = [blob(c) for c in a.get("chunks", [])]
    return out


def transcripts(records):
    """The fakes' requests and answers, grouped by role, in order."""
    out = {"jwks": [], "hub": [], "companions": {}}
    for b in records:
        item = {"target": b["target"], "method": b["method"], "path": blob(b["path"]),
                "headers": [[k, blob(v)] for k, v in b["headers"]], "body": blob(b["body"]),
                "answer": fake_answer(b.get("answer"))}
        if b["target"] == "jwks":
            out["jwks"].append(item)
        elif b["target"].startswith("hub"):
            out["hub"].append(item)
        else:
            out["companions"].setdefault(b["target"], []).append(item)
    return out


def tree_entry(f):
    if f is None:
        return None
    if "data" not in f:
        return f
    d = f["data"]
    if len(d) > EXPORT_FILE_CAP:
        return {"mode": f["mode"], "blob": blob(d)}
    try:
        return {"mode": f["mode"], "text": fixtures.redact(d.decode("utf-8"))}
    except UnicodeDecodeError:
        return {"mode": f["mode"], "hex": d.hex()}


def own_text(rec, s):
    """A stderr line as the export holds it: the stamp as `<ts> `, the
    run's own paths and addresses as their placeholders, redacted."""
    s = compare.LOG_TS.sub("<ts> ", s)
    for a, ph in rec.get("own", []):
        if a:
            s = s.replace(a, ph)
    return fixtures.redact(s)


def export_side(sc, rec):
    steps = []
    for s in rec["steps"]:
        a = s.get("answer") or {}
        out = {"scenario": sc.name, "name": s["name"], "t": s["t"], "meta": s.get("meta", {}),
               "input": blob(s.get("input", b"")),
               "answer": {k: blob(v) if k == "body" else v for k, v in a.items() if k != "events"},
               "sse": [{k: (blob(v) if k == "data" and v else v) for k, v in e.items()} for e in a.get("events", [])],
               "transcripts": transcripts(s.get("backend", [])),
               "files": {"access": [blob(x) for x in s.get("access", [])]},
               "stderr": [own_text(rec, x) for x in s.get("stderr", [])]}
        if s.get("tree_changes"):
            out["tree_changes"] = {k: tree_entry(v) for k, v in s["tree_changes"].items()}
        steps.append(out)
    return steps


EXPORT_VERSION = 2
EXPORT_FILE_CAP = 1 << 20


def export_scenario(sc, rec, mode):
    """The scenario's inputs and start-up outcome (diff_fixed.rs replays
    the `exit` ones): redacted, a file above EXPORT_FILE_CAP as its sha256
    and length only, the tree's own path as <tree>."""
    own = rec.get("own", [])

    def text(s):
        for a, ph in own:
            if a:
                s = s.replace(a, ph)
        return fixtures.redact(s)
    inp = rec.get("inputs") or {}
    tree = {rel: tree_entry(f) for rel, f in (inp.get("tree") or {}).items()}
    st = rec.get("startup") or {}
    out = {"name": sc.name, "group": sc.group, "expect": sc.expect, "mode": mode,
           "env": {k: (None if v is None else fixtures.redact(v)) for k, v in (inp.get("env") or {}).items()},
           "args": inp.get("args", []), "urls": inp.get("urls", {}), "tree": tree,
           "log_port": bool(sc.log_port),
           # I10: the process facts a container run had, for the replay
           # (uid 10005, group 10001 for the access log, port 80 bindable).
           "process": ({"uid": 10005, "gid": 10005, "groups": [10001], "low_ports": True} if mode == "container"
                       else {"uid": os.getuid(), "gid": os.getgid(), "groups": sorted(os.getgroups()),
                             "low_ports": False}),
           "startup": {"stderr": [text(compare.LOG_TS.sub("<ts> ", x)) for x in st.get("stderr", [])],
                       "access": [blob(x) for x in st.get("access", [])],
                       "transcripts": transcripts(st.get("backend", []))}}
    if "exit" in st:
        out["startup"]["exit"] = st["exit"]
    if "stdout" in st:
        out["startup"]["stdout"] = compare.keygen_shape(text(st["stdout"]))
    end = rec.get("end") or {}
    if end:
        out["end"] = {"exit": end.get("exit"), "stderr": [own_text(rec, x) for x in end.get("stderr", [])],
                      "access": [blob(x) for x in end.get("access", [])],
                      "transcripts": transcripts(end.get("backend", []))}
    return out


def run(args):
    groups = args.group or list(scenarios.GROUPS)
    scs = scenarios.load(groups)
    if args.mode == "native":
        net = NativeNet(args.go, args.rust)
    else:
        net = ContainerNet(args.go, args.rust, [a for a, _ in COMPANIONS.values()])
    pins = compare.load_pins()
    fakes = Fakes(net)
    report = {"seed": args.seed, "run_id": os.environ.get("GITHUB_RUN_ID", ""), "mode": args.mode,
              "groups": groups, "scenarios": [], "secrets": [], "counts": {}}
    export = {"version": EXPORT_VERSION, "run_id": report["run_id"], "seed": args.seed, "mode": args.mode,
              "scenarios": [], "steps": [], "counts": {}}
    base = Path(tempfile.mkdtemp(prefix="mcp-gate-diff-"))
    started = time.monotonic()
    try:
        for sc in scs:
            if sc.needs_companions and not net.can_companions() or (
                    sc.expect == "serve" and not net.can_log_group()) or (
                    sc.needs_mcpclient and not mcpclient_binary()):
                report["scenarios"].append({"name": sc.name, "group": sc.group, "results": [
                    {"step": "<mode>", "outcome": "unsupported",
                     "detail": "%s mode can't run it (companion names / group 10001 / "
                               "MCP_GATE_DIFF_MCPCLIENT)" % net.mode}]})
                continue
            root = base / sc.name
            recs = {}
            for side in SIDES:
                recs[side], tree = run_side(side, sc, net, fakes, root)
                net.cleanup(tree)
            res = compare_scenario(sc, recs, pins)
            report["scenarios"].append({"name": sc.name, "group": sc.group, "results": res})
            report["secrets"] += [{"where": w, "label": lbl} for w, lbl in secret_findings(sc, recs)]
            export["scenarios"].append(export_scenario(sc, recs["rust"], net.mode))
            export["steps"] += export_side(sc, recs["rust"])
            bad = [r for r in res if r["outcome"] not in ("equal",) and not r["outcome"].startswith("accepted:")]
            print("%-40s %s" % (sc.name, "ok" if not bad else "FAIL " + ", ".join(
                "%s:%s" % (b["step"], b["outcome"]) for b in bad[:4])), flush=True)
    finally:
        net.close()
        for p in sorted(base.glob("**/*"), reverse=True):
            try:
                p.rmdir() if p.is_dir() else p.unlink()
            except OSError:
                pass
        try:
            base.rmdir()
        except OSError:
            pass
    report["seconds"] = round(time.monotonic() - started, 1)
    return finish(report, export, args)


def tally(report):
    c = {}
    for s in report["scenarios"]:
        for r in s["results"]:
            k = r["outcome"].split(":")[0]
            c[k] = c.get(k, 0) + 1
    return c


# I6: a leg must prove something. Per group, the steps marked
# expect="allow" that both sides allowed alike; a group below its floor
# fails (`coverage`) unless the mode couldn't run it (`unsupported`, itself
# a failure in container mode). The floors are today's marks: dropping a
# mark, or a run where the fakes were unreachable, fails.
MIN_ALLOWED = {"pipeline": 34, "companions": 82, "aggregate": 45, "portcullis": 10, "confirmations": 25,
               "g28": 4, "reloads": 10, "protocol": 4, "logport": 5}


def proven(report):
    """→ {group: {"allowed": n, "pinned": n}}"""
    out = {g: {"allowed": 0, "pinned": 0} for g in report.get("groups", [])}
    for s in report["scenarios"]:
        c = out.setdefault(s.get("group", ""), {"allowed": 0, "pinned": 0})
        for r in s["results"]:
            if r.get("expect") == "allow" and r["outcome"] == "equal":
                c["allowed"] += 1
            elif r["outcome"].startswith("accepted:"):
                c["pinned"] += 1
    return out


def coverage_problems(report):
    unsupported = {s.get("group", "") for s in report["scenarios"]
                   if any(r["outcome"] == "unsupported" for r in s["results"])}
    pv = proven(report)
    return ["%s: %d allowed steps proven, the floor is %d" % (g, pv.get(g, {}).get("allowed", 0), n)
            for g, n in sorted(MIN_ALLOWED.items())
            if g in report.get("groups", []) and g not in unsupported and pv.get(g, {}).get("allowed", 0) < n]


def finish_classes(report):
    return sorted({s["label"].split(":")[0] for s in report["secrets"]})


def stub_report(report):
    """What is written instead of a report the secret scan flagged."""
    return {"pass": False, "seed": report.get("seed"), "mode": report.get("mode"),
            "groups": report.get("groups", []), "secret_finding": finish_classes(report),
            "secrets": [{"where": "withheld", "label": c} for c in finish_classes(report)],
            "scenarios": [], "counts": report.get("counts", {})}


def finish(report, export, args):
    report["counts"] = tally(report)
    export["counts"] = {"scenarios": len(export["scenarios"]), "steps": len(export["steps"])}
    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False)
    etext = json.dumps(export, sort_keys=True, ensure_ascii=False)
    lits = fixtures.secret_literals()
    for where, t in (("report", text), ("export", etext)):
        report["secrets"] += [{"where": w, "label": lbl} for w, lbl in compare.scan(t, where, lits)]
    report["counts"] = tally(report)
    failed = report["secrets"] or any(
        r["outcome"] not in ("equal", "unsupported") and not r["outcome"].startswith("accepted:")
        for s in report["scenarios"] for r in s["results"])
    if args.mode == "container" and any(r["outcome"] == "unsupported" for s in report["scenarios"] for r in s["results"]):
        failed = True  # CI runs everything
    report["proven"] = proven(report)
    report["coverage"] = coverage_problems(report)
    if report["coverage"]:
        failed = True
        print("mcp-gate-diff: coverage: " + "; ".join(report["coverage"]))
    report["pass"] = not failed
    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False)
    if report["secrets"]:
        # I4: a report with a finding is never uploaded. Only a stub names
        # the finding classes; the detail stays on the runner's console as
        # classes and places, never values.
        text = json.dumps(stub_report(report), indent=2, sort_keys=True)
    if args.report:
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report).write_text(text + "\n")
    if args.export and not report["secrets"]:
        Path(args.export).parent.mkdir(parents=True, exist_ok=True)
        Path(args.export).write_text(etext + "\n")
    print("mcp-gate-diff: seed %s, %s; %s" % (report.get("seed"), json.dumps(report["counts"], sort_keys=True),
                                              "PASS" if not failed else "FAIL"))
    if report["secrets"]:
        print("mcp-gate-diff: secret scan found %d marker(s): %s" % (
            len(report["secrets"]), ", ".join(sorted({s["where"] + " " + s["label"].split(":")[0] for s in report["secrets"]}))))
    return 0 if not failed else 1


def merge_exports(paths):
    """→ (one export, problems): every group once, one version, one run."""
    out = {"version": EXPORT_VERSION, "run_id": None, "seed": None, "mode": None, "scenarios": [], "steps": [],
           "counts": {}}
    bad = []
    groups = set()
    for p in sorted(paths):
        try:
            e = json.loads(Path(p).read_text())
        except (OSError, ValueError):
            bad.append("export %s unreadable" % p)
            continue
        if e.get("version") != EXPORT_VERSION:
            bad.append("export %s: version %s" % (p, e.get("version")))
            continue
        for k in ("run_id", "seed", "mode"):
            if out[k] is None:
                out[k] = e.get(k)
            elif out[k] != e.get(k):
                bad.append("export %s: another %s" % (p, k))
        out["scenarios"] += e.get("scenarios", [])
        out["steps"] += e.get("steps", [])
        groups |= {s.get("group") for s in e.get("scenarios", [])}
    if groups != set(scenarios.GROUPS):
        bad.append("exports without groups %s" % sorted(set(scenarios.GROUPS) - groups))
    out["counts"] = {"scenarios": len(out["scenarios"]), "steps": len(out["steps"])}
    return out, bad


def merge(args):
    merged = {"seed": None, "run_id": os.environ.get("GITHUB_RUN_ID", ""), "mode": "merged", "groups": [],
              "scenarios": [], "secrets": [], "counts": {}}
    missing = []
    for p in args.reports:
        try:
            r = json.loads(Path(p).read_text())
        except (OSError, ValueError):
            missing.append(p)
            continue
        merged["seed"] = r.get("seed")
        merged["groups"] += r.get("groups", [])
        merged["scenarios"] += r.get("scenarios", [])
        merged["secrets"] += r.get("secrets", [])
        if not r.get("pass"):
            merged.setdefault("failed_groups", []).extend(r.get("groups", []))
    want = set(scenarios.GROUPS)
    if set(merged["groups"]) != want:
        missing.append("groups %s" % sorted(want - set(merged["groups"])))
    # I9: the perf leg's verdict counts: its report must exist, hold every
    # row and no floor miss.
    perf = None
    try:
        perf = json.loads(Path(args.perf).read_text()) if args.perf else None
    except (OSError, ValueError):
        perf = None
    if not isinstance(perf, dict) or not isinstance(perf.get("misses"), list) or not perf.get("rows"):
        missing.append("the perf report (%s)" % (args.perf or "not given"))
    else:
        import perf as perf_mod
        merged["perf"] = {"rows": sorted(perf["rows"]), "misses": perf["misses"]}
        rows_missing = sorted({n for n, _ in perf_mod.ROWS} - set(perf["rows"]))
        if rows_missing:
            missing.append("perf rows %s" % rows_missing)
        if perf["misses"]:
            merged.setdefault("failed_groups", []).append("perf")
    merged["counts"] = tally(merged)
    ok = not missing and not merged.get("failed_groups") and not merged["secrets"]
    # I10: the groups' exports as one file (what Task 25 commits), only
    # from a passing run whose every group wrote one.
    if args.export:
        export, bad = merge_exports(args.export_files or [])
        if bad:
            missing += bad
            ok = False
        elif ok:
            etext = json.dumps(export, sort_keys=True, ensure_ascii=False)
            if compare.scan(etext, "merged export", fixtures.secret_literals()):
                missing.append("the merged export failed the secret scan")
                ok = False
            else:
                Path(args.export).write_text(etext + "\n")
    merged["pass"] = ok
    merged["missing"] = missing
    Path(args.report).write_text(json.dumps(merged, indent=2, sort_keys=True) + "\n")
    print("mcp-gate-diff merge: %s; %s" % (json.dumps(merged["counts"], sort_keys=True), "PASS" if ok else "FAIL %s" % (
        missing or merged.get("failed_groups"))))
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mode", choices=("native", "container"), default="native")
    ap.add_argument("--go")
    ap.add_argument("--rust")
    ap.add_argument("--group", action="append", choices=scenarios.GROUPS)
    # Recorded only: the scenarios and their inputs are fixed (no random
    # choice anywhere); the seed names the run in the report and export.
    ap.add_argument("--seed", default=os.environ.get("MCP_GATE_DIFF_SEED", "1"))
    ap.add_argument("--report")
    ap.add_argument("--export")
    ap.add_argument("--merge", action="store_true")
    ap.add_argument("--perf", help="--merge: the perf leg's report (required for a pass)")
    ap.add_argument("--export-file", dest="export_files", action="append",
                    help="--merge: a group's export (with --export: merged into it)")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("reports", nargs="*")
    args = ap.parse_args(argv)
    try:
        if args.list:
            for sc in scenarios.load():
                print("%-14s %-40s %d steps" % (sc.group, sc.name, len(sc.steps)))
            return 0
        if args.merge:
            return merge(args)
        if not args.go or not args.rust:
            ap.error("--go and --rust are required")
        print("mcp-gate-diff: seed %s, mode %s" % (args.seed, args.mode), flush=True)
        return run(args)
    except Exception:
        # A traceback's locals-free text can still quote a value: redacted.
        sys.stderr.write(fixtures.redact(traceback.format_exc(limit=8)))
        return 2


if __name__ == "__main__":
    sys.exit(main())
