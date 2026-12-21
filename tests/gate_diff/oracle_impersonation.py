"""Task 8 oracle generator: impersonation (impersonation.json, act / pc_imp).

`generate_impersonation_vectors()` records what group-gate.py answers for:

- `valid_username(v)` and `valid_reason(v)` over hostile corpora (every
  character class the rules name, lengths 2–201, non-strings);
- `impersonation_claims(claims)` over ImpersonationTest's claims and
  SEEDED shapes (JSON texts: big ints, floats, 1e400, booleans, extra
  keys); an int too large for a float raises OverflowError in Python;
- `parse_impersonation_doc(doc)` over ImpersonationTest-style files and
  SEEDED mutations;
- `load_impersonation_file(now)` and `live_impersonation(imp, username,
  now)` through real files (scenarios: writes, removals, a directory, bad
  JSON / UTF-8, stale `written`, a path below a file); the scenario's
  directory shows as `{DIR}`.

Deterministic (fixed seed, fixed times), so `oracle.py --check` compares
byte for byte.
"""

import base64
import contextlib
import copy
import importlib.util
import io
import json
import os
import random
import tempfile
import time
from pathlib import Path

import oracle_policy
import oracle_vpn

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "tests" / "gate_diff" / "python" / "group-gate.py"
SEED = 1010
MUTATIONS = 1500
NOW = 1763035200.0
IMP_ID = "0f3c" + "a" * 28
IMP_ID2 = "1" * 32
IMP_REASON = "checking quota"


def _load():
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = "example.com"
        os.environ.pop("GATE_MAP", None)
        os.environ.pop("GATE_IMPERSONATION_FILE", None)
        spec = importlib.util.spec_from_file_location("group_gate_imp", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


def _lines(text):
    return text.split("\n")[:-1]


def rfc3339(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _r(x):
    return None if x is None else repr(x)


def _rec(rec):
    return {"id": rec["id"], "admin": rec["admin"], "target": rec["target"], "reason": rec["reason"],
            "until": _r(rec["until"]), "ended": _r(rec["ended"])}


def summary(doc):
    return {"allowed": doc["allowed"], "written": _r(doc["written"]),
            "sessions": [_rec(s) for s in doc["sessions"].values()]}


# ── usernames / reasons ──────────────────────────────────────────────

def _usernames(rng):
    vals = ["root", "alice", "a", "0", "a" * 64, "a" * 65, "", "Root", "-a", ".a", "_a", "a-b.c_d", "a b", "é",
            "a\n", "\na", "root\x00", "ａ", "١", "a/b", "a@b", None, 1, True, ["root"], {"a": 1}]
    alphabet = "az09._-A \n\x00é@"
    vals += ["".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 70))) for _ in range(400)]
    return vals


def _reasons(rng):
    bad = ["\x00", "\x1f", "\x7f", "\x80", "\x9f", "\u2028", "\u2029", "\u061c", "\u200e", "\u200f", "\u202a", "\u202e",
           "\u2066", "\u2069"]
    near = ["\xa0", "\u2027", "\u202f", "\u2065", "\u206a", "\u200d", "\u061b", "\ufeff", "\U0001F600", "é", " ", "\t"]
    vals = ["ok", "abc", "x" * 200, "x" * 201, "", "  ", "   ", IMP_REASON, None, 3, ["abc"]]
    for c in bad + near:
        vals += ["ab" + c, c * 3, "checking " + c + " quota"]
    pool = list("abc ") + bad + near
    vals += ["".join(rng.choice(pool) for _ in range(rng.choice([2, 3, 4, 50, 199, 200, 201]))) for _ in range(400)]
    return vals


# ── claims ───────────────────────────────────────────────────────────

def _claims_texts(rng):
    good = {"act": {"sub": "root"}, "pc_imp": {"id": IMP_ID, "until": 1800000000}}
    cases = [good, {**good, "pc_imp": {"id": IMP_ID, "until": 1.8e9}}, {}, {"amr": ["hwk"], "sub": "x"},
             {"act": good["act"]}, {"pc_imp": good["pc_imp"]}, {**good, "act": "root"}, {**good, "act": {"sub": "Root"}},
             {**good, "act": {"sub": ""}}, {**good, "act": {"sub": "root", "x": 1}}, {**good, "act": {}},
             {**good, "act": None}, {**good, "pc_imp": None}, {**good, "pc_imp": {"id": "XYZ", "until": 1800000000}},
             {**good, "pc_imp": {"id": IMP_ID.upper(), "until": 1800000000}},
             {**good, "pc_imp": {"id": IMP_ID + "\n", "until": 1800000000}},
             {**good, "pc_imp": {"id": IMP_ID, "until": "x"}}, {**good, "pc_imp": {"id": IMP_ID, "until": "1800000000"}},
             {**good, "pc_imp": {"id": IMP_ID, "until": True}}, {**good, "pc_imp": {"id": IMP_ID}},
             {**good, "pc_imp": {"id": IMP_ID, "until": 1800000000, "reason": "x"}},
             {**good, "pc_imp": [IMP_ID, 1800000000]}, {"act": None}, {"pc_imp": None}, {"act": None, "pc_imp": None},
             {**good, "pc_imp": {"id": IMP_ID, "until": None}}, {**good, "pc_imp": {"id": 7, "until": 1}},
             {**good, "pc_imp": {"id": IMP_ID, "until": 0}}, {**good, "pc_imp": {"id": IMP_ID, "until": -5}},
             {**good, "pc_imp": {"id": IMP_ID, "until": -0.0}}, {**good, "pc_imp": {"id": IMP_ID, "until": 1e308}},
             {**good, "act": {"sub": "a" * 65}}, {**good, "act": {"sub": 1}}]
    texts = [json.dumps(c) for c in cases]
    base = json.dumps(good)
    for num in ["NaN", "Infinity", "-Infinity", "1e400", "-1e400", "1" + "0" * 30, "9007199254740993",
                "9007199254740992", "18446744073709551617", "1" + "0" * 308, "1" + "0" * 309, "-" + "1" + "0" * 309,
                "179769313486231580793728971405303415079934132710037826936173778980444968292764750946649017977587207096"
                "330286416692887910946555547851940402630657488671505820681908902000708383676273854845817711531764475730"
                "270069855571366959622842914819860834936475292719074168444365510704342711559699508093042880177904174497"
                "791", "1" * 4300, "1" * 4301, "-0", "1.0", "2.5e-324", "1e-400", "-9007199254740993"]:
        texts.append(base.replace("1800000000", num))
    texts += ["[]", '"x"', "null", "7", '{"act": {"sub": "root"}, "act": {"sub": "x"}, "pc_imp": {"id": "' + IMP_ID
              + '", "until": 1}}']
    for _ in range(300):
        c = copy.deepcopy(good)
        target = rng.choice(["act", "pc_imp", "sub", "id", "until", "extra"])
        val = rng.choice([None, True, 1, -1, 1.5, "", "root", IMP_ID, [], {}, "1800000000", 1e300, 2 ** 70])
        if target in ("act", "pc_imp"):
            c[target] = val
        elif target == "sub":
            c["act"]["sub"] = val
        elif target in ("id", "until"):
            c["pc_imp"][target] = val
        else:
            c[rng.choice(["act", "pc_imp"])]["x"] = val
        if rng.random() < 0.2:
            del c[rng.choice(["act", "pc_imp"])]
        texts.append(json.dumps(c))
    return texts


def _claims_case(gg, text):
    case = {"text": text}
    try:
        claims = json.loads(text)
    except ValueError as e:
        case["json_error"] = str(e)
        return case
    case["unsupported"] = oracle_policy._unsupported(text)
    try:
        present, imp = gg.impersonation_claims(claims)
    except OverflowError:
        case["raises"] = "OverflowError"
        return case
    case["present"] = present
    case["imp"] = None if imp is None else [imp.id, imp.admin, repr(imp.until)]
    return case


# ── documents ────────────────────────────────────────────────────────

def session(**kw):
    rec = {"id": IMP_ID, "admin": "root", "target": "alice", "reason": IMP_REASON, "started": rfc3339(NOW - 60),
           "until": rfc3339(NOW + 1500), "ended": None}
    rec.update(kw)
    return rec


def imp_doc(sessions=None, allowed=True, written=NOW, **extra):
    return {"version": 1, "allowed": allowed, "written": rfc3339(written), "clients": ["portcullis-forward-auth"],
            "pending": [], "sessions": [session()] if sessions is None else sessions, "notices": {}, **extra}


ODD = [None, True, False, 0, 1, 2, 1.0, "", "x", [], {}, IMP_ID, IMP_ID.upper(), "root", "Root", "alice",
       IMP_REASON, "ab", "x" * 201, "a\u2028b", rfc3339(NOW), "2025-11-13T12:00:00", "2025-13-01T00:00:00Z",
       "2025-11-13T12:00:00.123456789+05:30", "__BIG__", "__HUGE__"]


def _mutate(rng, doc):
    for _ in range(rng.choice([1, 1, 2])):
        k = rng.randrange(5)
        if k == 0:
            doc[rng.choice(["version", "allowed", "written", "sessions", "x"])] = rng.choice(ODD)
        elif k == 1:
            key = rng.choice(list(doc))
            del doc[key]
        elif k == 2 and isinstance(doc.get("sessions"), list) and doc["sessions"]:
            s = rng.choice(doc["sessions"])
            if isinstance(s, dict):
                s[rng.choice(["id", "admin", "target", "reason", "until", "ended", "started", "x"])] = rng.choice(ODD)
        elif k == 3 and isinstance(doc.get("sessions"), list) and doc["sessions"]:
            s = rng.choice(doc["sessions"])
            if isinstance(s, dict) and s:
                del s[rng.choice(list(s))]
        elif isinstance(doc.get("sessions"), list):
            doc["sessions"].append(rng.choice([session(id=IMP_ID2, target="bob"), session(), "x",
                                               session(id=IMP_ID2, ended=rfc3339(NOW - 5))]))


def _doc_texts(rng):
    docs = [imp_doc(), imp_doc(allowed=False), imp_doc(sessions=[]), imp_doc(sessions=[session(ended=rfc3339(NOW - 1))]),
            imp_doc(sessions=[session(), session()]), imp_doc(sessions=[session(), session(id=IMP_ID2, target="bob")]),
            dict(imp_doc(), version=2), dict(imp_doc(), version=True), dict(imp_doc(), version=1.0),
            dict(imp_doc(), allowed=1), {k: v for k, v in imp_doc().items() if k != "written"},
            dict(imp_doc(), sessions=None), dict(imp_doc(), sessions={}), [], None, "x",
            imp_doc(sessions=[{k: v for k, v in session().items() if k != "ended"}]),
            imp_doc(sessions=[session(ended=5)]), imp_doc(sessions=[session(until=None)]),
            imp_doc(sessions=[session(reason="ab")]), imp_doc(sessions=[session(reason="x\u200ey")]),
            imp_doc(sessions=[session(admin="Root")]), imp_doc(sessions=[session(target="")]),
            imp_doc(sessions=[session(id=IMP_ID[:-1])]), imp_doc(sessions=["x"]),
            dict(imp_doc(), written="2025-11-13T12:00:00.999999999Z"), dict(imp_doc(), written="2025-02-29T00:00:00Z")]
    texts = [json.dumps(d) for d in docs]
    full = json.dumps(imp_doc())
    texts += [full.replace('"notices": {}', '"notices": NaN'), full.replace('"notices": {}', '"notices": "\\ud800"'),
              full.replace('"notices": {}', '"notices": ' + "[" * 200 + "]" * 200), full.replace('"version": 1', '"version": 1e0'),
              full.replace('"version": 1', '"version": 1, "version": 2'), full.replace('"version": 1', '"version": -0'),
              "{", "", "[1,]", full + " x"]
    for _ in range(MUTATIONS):
        d = imp_doc(sessions=[session(), session(id=IMP_ID2, target="bob", ended=rfc3339(NOW - 5))])
        _mutate(rng, d)
        texts.append(oracle_policy._dumps(d))
    return texts


def _doc_case(gg, text):
    case = {"text": text}
    try:
        doc = json.loads(text)
    except ValueError as e:
        case["json_error"] = str(e)
        return case
    case["unsupported"] = oracle_policy._unsupported(text)
    try:
        case["result"] = summary(gg.parse_impersonation_doc(doc))
    except ValueError as e:
        case["error"] = str(e)
    return case


# ── files ────────────────────────────────────────────────────────────

LIVE = [(IMP_ID, "root", NOW + 1500, "alice"), (IMP_ID, "root", NOW + 1000, "alice"), (IMP_ID, "root", NOW + 3000, "alice"),
        (IMP_ID, "root", NOW, "alice"), (IMP_ID, "root", NOW + 1500, "Alice"), (IMP_ID, "sam", NOW + 1500, "alice"),
        (IMP_ID2, "root", NOW + 1500, "bob"), (IMP_ID2, "root", NOW + 1500, "alice"), ("2" * 32, "root", NOW + 1500, "alice")]
LIVE_NOWS = [NOW, NOW + 999, NOW + 1000, NOW + 1499.5, NOW + 1500, NOW + 2000, NOW - 300.5, float("nan"), float("inf"),
             -float("inf")]


def _scenario(gg, steps):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "impersonation.json")
        gg._IMP_CACHE.clear()
        out = []
        for step in steps:
            kind = step[0]
            rec = {"step": kind}
            if kind in ("write", "write_bytes"):
                data = step[1].encode("utf-8", "surrogatepass") if kind == "write" else step[1]
                tmp = path + ".tmp"
                with open(tmp, "wb") as f:
                    f.write(data)
                os.replace(tmp, path)
                rec["b64"] = base64.b64encode(data).decode()
                rec["unsupported"] = oracle_vpn.unsupported_bytes(data)
            elif kind == "remove":
                os.remove(path)
            elif kind == "mkdir":
                os.mkdir(path)
            elif kind == "under_file":
                with open(os.path.join(d, "file"), "w"):
                    pass
                path = os.path.join(d, "file", "impersonation.json")
            elif kind == "load":
                gg.IMPERSONATION_FILE = path
                now = step[1]
                rec["now"] = repr(now)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    doc = gg.load_impersonation_file(now)
                rec["result"] = None if doc is None else summary(doc)
                rec["logs"] = [line.replace(d, "{DIR}") for line in _lines(buf.getvalue())]
            elif kind == "live":
                gg.IMPERSONATION_FILE = path
                rec["answers"] = []
                for imp_id, admin, until, user in LIVE:
                    for now in LIVE_NOWS:
                        buf = io.StringIO()
                        with contextlib.redirect_stdout(buf):
                            got = gg.live_impersonation(gg.Impersonation(imp_id, admin, until), user, now)
                        rec["answers"].append({"imp": [imp_id, admin, repr(until)], "user": user, "now": repr(now),
                                               "rec": None if got is None else _rec(got),
                                               "logs": [line.replace(d, "{DIR}") for line in _lines(buf.getvalue())]})
            out.append(rec)
        return out


def _scenarios():
    two = json.dumps(imp_doc(sessions=[session(), session(id=IMP_ID2, target="bob", until=rfc3339(NOW + 600))]))
    return [
        [("load", NOW), ("load", NOW)],
        [("write", two), ("live",)],
        [("write", two), ("load", NOW), ("load", NOW + 300), ("load", NOW + 300.5), ("load", NOW + 301),
         ("load", NOW + 10), ("load", NOW + 400)],
        [("write", json.dumps(imp_doc(allowed=False))), ("live",)],
        [("write", json.dumps(imp_doc(sessions=[session(ended=rfc3339(NOW - 1))]))), ("live",)],
        [("write", two), ("load", NOW), ("write", "{"), ("load", NOW), ("load", NOW), ("write", two), ("load", NOW)],
        [("write", two), ("load", NOW), ("remove",), ("load", NOW), ("load", NOW)],
        [("write", json.dumps(dict(imp_doc(), version=2))), ("load", NOW)],
        [("write", two.replace('"notices": {}', '"notices": NaN')), ("load", NOW)],
        [("write", two.replace('"notices": {}', '"notices": "\\ud800"')), ("load", NOW)],
        [("write", two.replace('"notices": {}', '"notices": ' + "[" * 100000 + "]" * 100000)), ("load", NOW)],
        [("write", two.replace('"notices": {}', '"' + "k" * 300 + '": 1, "version": 3')), ("load", NOW)],
        [("write", "{" + '"' + "k" * 300 + '"' + " 1}"), ("load", NOW)],
        [("write_bytes", two.replace(IMP_REASON, "chécking").encode("latin-1")), ("load", NOW)],
        [("write_bytes", b"\xef\xbb\xbf" + two.encode()), ("load", NOW)],
        [("mkdir",), ("load", NOW), ("load", NOW)],
        [("under_file",), ("load", NOW), ("load", NOW)],
        [("write", "null"), ("load", NOW)],
        [("write", json.dumps(imp_doc(written=NOW - 1000))), ("load", NOW), ("load", NOW), ("live",)],
        [("write", json.dumps(imp_doc(written=NOW + 1000))), ("load", NOW), ("live",)],
        [("write", two), ("load", float("nan")), ("load", float("inf")), ("load", -float("inf"))],
    ]


def generate_impersonation_vectors():
    gg = _load()
    rng = random.Random(SEED)
    old = gg.IMPERSONATION_FILE
    try:
        scenarios = [_scenario(gg, s) for s in _scenarios()]
    finally:
        gg.IMPERSONATION_FILE = old
    usernames = _usernames(rng)
    reasons = _reasons(rng)
    return {
        "usernames": [[v, gg.valid_username(v)] for v in usernames],
        "reasons": [[v, gg.valid_reason(v)] for v in reasons],
        "claims": [_claims_case(gg, t) for t in _claims_texts(rng)],
        "docs": [_doc_case(gg, t) for t in _doc_texts(rng)],
        "scenarios": scenarios,
    }
