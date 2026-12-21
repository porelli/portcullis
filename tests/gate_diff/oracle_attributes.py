"""Task 8 oracle generator: user attributes (user-attributes.json).

`generate_attributes_vectors()` records what group-gate.py answers for:

- `attr_encode(value)` over a hostile corpus;
- `parse_user_attributes(doc)` (log lines captured; ATTRIBUTES_FILE fixed
  to ATTR_PATH so the lines are stable) over the documents the Python
  suite writes (GateTest's attribute tests) and SEEDED mutated documents:
  invalid / colliding field names and headers, user spellings that fold
  together, values with `%`, `,`, control characters, non-ASCII, > 1024
  bytes, non-strings, hosts that aren't lowercase valid hostnames;
- `user_attribute_headers(username, host)` through real files (scenarios
  of writes, removals, a directory, bad JSON / UTF-8, a path below a
  file), queried for several users and hosts; the scenario's directory
  shows as `{DIR}` in the log lines.

Each parsed document carries `unsupported` (json.loads accepts it but the
Rust gate refuses it: NaN / Infinity, a lone surrogate, nesting deeper than
127). Deterministic (fixed seed), so `oracle.py --check` compares byte for
byte.
"""

import base64
import contextlib
import importlib.util
import io
import json
import os
import random
import tempfile
from pathlib import Path

import oracle_policy
import oracle_vpn

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "tests" / "gate_diff" / "python" / "group-gate.py"
SEED = 8008
MUTATIONS = 1500
ATTR_PATH = "/hub-data/user-attributes.json"


def _load():
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = "example.com"
        os.environ.pop("GATE_MAP", None)
        os.environ.pop("GATE_ATTRIBUTES_FILE", None)
        spec = importlib.util.spec_from_file_location("group_gate_attributes", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


def _lines(text):
    return text.split("\n")[:-1]


def _headers(pairs):
    return [[h, v] for h, v in pairs]


def _result(users, hosts, declared):
    return {
        "users": [[u, _headers(h)] for u, h in users.items()],
        "hosts": [[host, [[u, _headers(h)] for u, h in per.items()]] for host, per in hosts.items()],
        "declared": [[host, sorted(names)] for host, names in declared.items()],
    }


def _parse_case(gg, text):
    case = {"text": text}
    try:
        doc = json.loads(text)
    except ValueError as e:
        case["json_error"] = str(e)
        return case
    except RecursionError:
        case["json_error"] = "RecursionError"
        return case
    case["unsupported"] = oracle_policy._unsupported(text)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            case["result"] = _result(*gg.parse_user_attributes(doc))
        except gg.AttributesError as e:
            case["error"] = str(e)
        except ValueError as e:  # UnicodeEncodeError of a lone surrogate
            case["value_error"] = type(e).__name__
    case["logs"] = _lines(buf.getvalue())
    if case["unsupported"]:
        # Rust refuses the text before parsing it: keep only which outcome
        # Python had (its values may hold lone surrogates, which a strict
        # JSON reader of the vectors refuses).
        outcome = next(k for k in ("result", "error", "value_error") if k in case)
        for k in ("result", "error", "value_error", "logs"):
            case.pop(k, None)
        case["python_outcome"] = outcome
    return case


# ── documents ────────────────────────────────────────────────────────

SUITE_DOCS = [
    {"version": 2, "fields": {"city": "City", "cost_center": "Cost-Center", "bio": "Bio", "dept": "Dept"},
     "users": {"bob": {"city": ["Milan"], "cost_center": ["CC-1", "CC-2"], "bio": ["evil\r\nX-Injected: 1\x00\x7f"],
                       "dept": ["x" * 1025, "ok"]}, "alice": {"city": ["Berlin"]}}},
    {"version": 2, "fields": {"name": "Name", "quota": "Quota"},
     "users": {"bob": {"name": ["Doe, Jane", "Roe,Rick"], "quota": ["100%,%2C"]}}},
    {"version": 2, "fields": {"city": "City"}, "users": {"bob": {"city": ["Zürich", "東京"]}}},
    {"version": 2, "fields": {"city": "City", "dept_": "Dept-", "a__b": "A--B", "a" * 32: "A" * 32, "Bad": "Bad",
                              "ok_1": "Ok-1"},
     "users": {"bob": {"city": ["Milan"], "dept_": ["x"], "a__b": ["y"], "a" * 32: ["z"], "Bad": ["w"], "ok_1": ["v"]}}},
    {"version": 2, "fields": {"city\n": "City", "dept": "Dept\n", "ok": "Ok"},
     "users": {"bob": {"city\n": ["Milan"], "dept": ["x"], "ok": ["v"]}}},
    {"version": 2, "fields": {"city": "City\n"}, "users": {"bob": {"city": ["Milan"]}}},
    [], {"version": 3, "fields": {"city": "City"}, "users": {"bob": {"city": ["Milan"]}}},
    {"version": 2, "fields": {"city": "City\r\nX: y"}, "users": {"bob": {"city": ["Milan"]}}},
    {"version": 2, "fields": {"city": "City"}, "users": {"bob": {"city": "Milan"}}},
    {"version": 2, "fields": {"City!": "City"}, "users": {"bob": {"City!": ["Milan"]}}},
    {"version": 2, "fields": [], "users": {}},
    {"version": 2, "fields": {"city": "City", "town": "CITY"}, "users": {"bob": {"city": ["Milan"], "town": ["Rome"]}}},
    {"version": 2, "fields": {"department": "Department"}, "users": {"alice": {"department": ["Engineering"]}},
     "hosts": {"grafana.example.com": {"Grafana-Role": {"alice": "Admin", "bob": "Editor"}}}},
    {"version": 1, "fields": {"department": "Department"}, "users": {"alice": {"department": ["Engineering"]}}},
    {"version": "2", "fields": {}, "users": {}},
    {"version": 2, "fields": {"role": "Role", "city": "City"}, "users": {"alice": {"role": ["Viewer"], "city": ["Milan"]}},
     "hosts": {"grafana.example.com": {"Role": {"alice": "Admin"}}}},
    {"version": 2.0, "fields": {"a": "A"}, "users": {"x": {"a": ["1"]}}},
    {"version": True, "fields": {}, "users": {}},
    {"version": 2},
    {"version": 2, "users": {" Bob ": {"a": ["1"]}, "bob": {"a": ["2"]}, "BOB": {}}, "fields": {"a": "A"}},
    {"version": 2, "fields": {"a": "A"}, "users": {"bob": {"a": ["1"]}, "Bob": {"a": []}}},
    {"version": 2, "fields": {"a": "A"}, "users": {"bob": []}},
    {"version": 2, "fields": {"a": "A"}, "users": {"bob": {"zz": "not a list"}}},
    {"version": 2, "fields": {"a": "A"}, "users": {"bob": {"zz": ["ok", 1]}}},
    {"version": 2, "fields": {"a": 7}, "users": {}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"Grafana.example.com": {"X": {"a": "1"}}}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"grafana.example.com": []}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"bad host": []}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"bad host": {"X": {"a": "1"}}}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"g.example.com": {"X": {"a": 1}}}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"g.example.com": {"X!": {"a": "1"}, "Y": {"a": "2"}}}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"g.example.com": {"X!": [], "Y": {"a": "2"}}}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"g.example.com": {"Role": {"a": "1"}, "ROLE": {"b": "2"}}}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"g.example.com": {"Role": {"Ann": "1", " ann": "2"}}}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"g.example.com": {"Role": {"ann": "\x01\x02", "bo": "x" * 1025}}}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"g.example.com": {"Role": {}}}},
    {"version": 2, "fields": {}, "users": {}, "hosts": {"g.example.com": {"A": {"x": "1"}, "B": {"x": "2,3%"}}}},
    {"version": 2, "fields": {"a": "A", "b": "a"}, "users": {}},
    {"version": 2, "fields": {"a": "A-" + "B-" * 30 + "C"}, "users": {"u": {"a": ["v"]}}},
    {"version": 2, "fields": {"a": "A-" + "B-" * 29 + "C"}, "users": {"u": {"a": ["v"]}}},
    {"version": 2, "fields": {"a" * 31: "A"}, "users": {"u": {"a" * 31: ["v"]}}},
    {"version": 2, "fields": {"é": "E", "a": "Ä"}, "users": {}},
    {"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["é" * 512, "é" * 513, "\U0001F600" * 256, "€" * 342]}}},
    {"version": 2, "fields": {"a": "A"}, "users": {"İstanbul": {"a": ["1"]}, "ΣΑΣ": {"a": ["2"]}, "\u00a0z\u2028": {"a": ["3"]}}},
    {"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["\x85\u2028\x9f", "\t", ""]}}},
    {"version": 2, "fields": {"a": "A"}, "users": {}, "hosts": None},
    {"version": 2, "fields": None, "users": {}},
    {"version": 2, "fields": {"a": "A"}, "users": {"u": None}},
    {"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": None}}},
    "x", None, 2,
]

RAW_DOCS = [
    '{"version": 2, "fields": {"a": "A", "a": "B"}, "users": {"u": {"a": ["1"]}}}',
    '{"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["1"]}, "u": {"a": ["2"]}}}',
    '{"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["1"]}}, "x": NaN}',
    '{"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["\\ud800"]}}}',
    '{"version": 2, "fields": {"a": "A"}, "users": {"\\ud800": {"a": ["1"]}}}',
    '{"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["1"]}}, "x": "\\udc00"}',
    '{"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["1"]}}, "x": ' + "[" * 200 + "]" * 200 + "}",
    '{"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["1"]}}, "x": ' + "[" * 126 + "]" * 126 + "}",
    '{"version": 2e0, "fields": {}, "users": {}}',
    '{"version": 200000000000000000000000000000, "fields": {}, "users": {}}',
    '{"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["x\\u0000y\\u001fz\\u007f"]}}}',
    "{not json", "", "[", '{"version": 2,}',
]

FIELD_NAMES = ["city", "cost_center", "a", "a1", "a_1", "dept_", "a__b", "_a", "1a", "A", "Bad", "a" * 31, "a" * 32,
               "city\n", "é", "x_y_z", "ok_1", "b", "town", "role", ""]
HEADER_NAMES = ["City", "Cost-Center", "A", "A-1", "Dept-", "A--B", "-A", "CITY", "city", "Role", "ROLE", "X", "X!",
                "a b", "Ü", "City\n", "", "Grafana-Role", "A-" + "B-" * 30 + "C", 7, None]
USERS = ["bob", "Bob", " bob ", "BOB", "alice", "carol", "İ", "", " ", "ΣΑΣ", "a\tb"]
VALUES = ["Milan", "Doe, Jane", "100%", "%2C", ",", "%", "a\r\nb", "\x00", "\x7f", "x" * 1024, "x" * 1025,
          "é" * 512, "é" * 513, "東京", "", " ", "\u2028", "\x85", "ok"]
HOSTS = ["grafana.example.com", "g.example.com", "Grafana.example.com", "example.com", "bad host", "a..b", "x.y",
         "example.com.", "g.example.com\n"]


def _rand_values(rng):
    if rng.random() < 0.05:
        return rng.choice(["str", None, 1, {}, [1], ["a", 2]])
    return [rng.choice(VALUES) for _ in range(rng.randrange(0, 4))]


def _mutated(rng):
    doc = {"version": rng.choice([2] * 12 + [1, 3, "2", 2.0, True, None])}
    if rng.random() < 0.97:
        fields = {}
        for _ in range(rng.randrange(0, 5)):
            fields[rng.choice(FIELD_NAMES)] = rng.choice(HEADER_NAMES)
        doc["fields"] = fields if rng.random() < 0.97 else rng.choice([[], None, "x"])
    names = list(doc.get("fields") or {}) if isinstance(doc.get("fields"), dict) else []
    if rng.random() < 0.97:
        users = {}
        for _ in range(rng.randrange(0, 4)):
            vals = {}
            for _ in range(rng.randrange(0, 4)):
                vals[rng.choice(names + FIELD_NAMES[:4]) if names else rng.choice(FIELD_NAMES)] = _rand_values(rng)
            users[rng.choice(USERS)] = vals if rng.random() < 0.97 else rng.choice([[], None, "x"])
        doc["users"] = users
    if rng.random() < 0.6:
        hosts = {}
        for _ in range(rng.randrange(0, 3)):
            by_header = {}
            for _ in range(rng.randrange(0, 3)):
                hdr = rng.choice([h for h in HEADER_NAMES if isinstance(h, str)])
                if rng.random() < 0.05:
                    by_header[hdr] = rng.choice([[], "x", {"a": 1}])
                else:
                    by_header[hdr] = {rng.choice(USERS): rng.choice(VALUES) for _ in range(rng.randrange(0, 3))}
            hosts[rng.choice(HOSTS)] = by_header if rng.random() < 0.97 else rng.choice([[], None])
        doc["hosts"] = hosts
    return doc


def _parse_cases(gg, rng):
    texts = [json.dumps(d) for d in SUITE_DOCS] + [json.dumps(d, ensure_ascii=False) for d in SUITE_DOCS]
    texts += RAW_DOCS
    texts += [json.dumps(_mutated(rng), ensure_ascii=rng.random() < 0.5) for _ in range(MUTATIONS)]
    old = gg.ATTRIBUTES_FILE
    gg.ATTRIBUTES_FILE = ATTR_PATH
    try:
        return [_parse_case(gg, t) for t in texts]
    finally:
        gg.ATTRIBUTES_FILE = old


# ── files: user_attribute_headers ────────────────────────────────────

QUERIES = [("bob", "grafana.example.com"), ("Bob ", "grafana.example.com"), ("alice", "grafana.example.com"),
           ("alice", "other.example.com"), ("carol", "grafana.example.com"), ("bob", "g.example.com"),
           ("ann", "g.example.com"), ("u", "x.example.com"), ("", "grafana.example.com")]

GOOD = {"version": 2, "fields": {"city": "City", "role": "Role", "name": "Name"},
        "users": {"bob": {"city": ["Milan"], "role": ["Viewer"], "name": ["Doe, Jane"]}, "alice": {"city": ["Berlin"]}},
        "hosts": {"grafana.example.com": {"Role": {"alice": "Admin", "Bob": "Editor"}},
                  "g.example.com": {"X": {"ann": "1,2"}}}}

SCENARIOS = [
    [("missing",), ("query",)],
    [("write", json.dumps(GOOD)), ("query",), ("query",)],
    [("write", json.dumps(GOOD)), ("query",), ("write", json.dumps(SUITE_DOCS[0])), ("query",),
     ("remove",), ("query",), ("write", json.dumps(GOOD)), ("query",)],
    [("write", "{not json"), ("query",), ("query",), ("write", json.dumps(GOOD)), ("query",)],
    [("write", json.dumps(SUITE_DOCS[12])), ("query",)],
    [("write", json.dumps(SUITE_DOCS[3])), ("query",), ("query",)],
    [("write_bytes", b'{"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["\xe9"]}}}'), ("query",)],
    [("write_bytes", b'\xef\xbb\xbf{"version": 2, "fields": {}, "users": {}}'), ("query",)],
    [("write", '{"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["1\r\n2"]}}}\r\n'), ("query",)],
    [("mkdir",), ("query",), ("query",)],
    [("under_file",), ("query",), ("query",)],
    [("write", "null"), ("query",)],
    [("write", ""), ("query",)],
    [("write", json.dumps({"version": 1, "fields": {}, "users": {}})), ("query",)],
    [("write", RAW_DOCS[2]), ("query",)],
    [("write", RAW_DOCS[3]), ("query",)],
    [("write", RAW_DOCS[6]), ("query",)],
    [("write", '{"version": 2, "fields": {"a": "A"}, "users": {"u": {"a": ["1"]}}, "x": '
      + "[" * 100000 + "]" * 100000 + "}"), ("query",), ("write", json.dumps(GOOD)), ("query",)],
]


def _scenario(gg, steps):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "user-attributes.json")
        gg._ATTR_CACHE.update(key=None, users={}, hosts={}, declared={})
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
                path = os.path.join(d, "file", "user-attributes.json")
            elif kind == "query":
                gg.ATTRIBUTES_FILE = path
                rec["answers"] = []
                for user, host in QUERIES:
                    buf = io.StringIO()
                    ans = {"user": user, "host": host}
                    with contextlib.redirect_stdout(buf):
                        try:
                            ans["headers"] = _headers(gg.user_attribute_headers(user, host))
                        except RecursionError:
                            ans["raises"] = "RecursionError"
                    ans["logs"] = [line.replace(d, "{DIR}") for line in _lines(buf.getvalue())]
                    rec["answers"].append(ans)
            out.append(rec)
        return out


def generate_attributes_vectors():
    gg = _load()
    rng = random.Random(SEED)
    encode = ["", "a", "%", ",", "%,", "100%,%2C", "Doe, Jane", "%%", ",,", "%25", "é,%", "\x00%"]
    encode += ["".join(rng.choice("%,a é2C5") for _ in range(rng.randrange(0, 8))) for _ in range(200)]
    old = gg.ATTRIBUTES_FILE
    try:
        scenarios = [_scenario(gg, s) for s in SCENARIOS]
    finally:
        gg.ATTRIBUTES_FILE = old
    return {
        "attr_path": ATTR_PATH,
        "encode": [[s, gg.attr_encode(s)] for s in encode],
        "docs": _parse_cases(gg, rng),
        "scenarios": scenarios,
    }
