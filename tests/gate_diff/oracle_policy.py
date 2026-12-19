"""Task 5 oracle generator: the policy file, portal apps, expiring, host kinds.

`generate_policy_vectors()` records what group-gate.py answers for policy
FILES (bytes on disk, read through `load_policy_file()`):

- every policy file the Python suite's PolicyHostsTest, PolicyExpiringTest,
  SigninV6Test and BrandingTest write (recorded by running them,
  record_policy_docs.py, in a subprocess),
- MUTATIONS seeded mutations of a full v7 document (a required key dropped,
  an unknown key, wrong types, version 6 / 8 / "7" / missing / 7.0 / true /
  huge ints, nested breakage in every section, numbers whose repr matters),
- JSON texts Python refuses (truncations, single-character edits, the
  BOM, bad UTF-8, CRLF positions, the 4300-digit limit) and ones it accepts
  but the Rust gate refuses (NaN / Infinity, lone surrogates, nesting),
  and serde_json's `arbitrary_precision` magic key (a dict here, as in
  Python; `_magic_cases`).

Each case: the file (`text`, or `b64` for non-UTF-8 bytes), `unsupported`
(json.loads accepts it but the Rust gate refuses: NaN / Infinity literals,
a lone surrogate, nesting deeper than 127), Python's `load` result (`ok`
or the PolicyError text) and, when ok, the derived values: methods,
default, add_stronger, people, extra_domains, host_kind and rule_for_host
over HOSTS, expiring_entries (or its error) and expired_groups over
EXPIRED_QUERIES. Also `_parse_rfc3339` over RFC3339_CASES, the portal
documents (`load_portal_apps`) and GATE_PORTAL_FILE's default.

Deterministic (fixed seed), so `oracle.py --check` compares byte for byte.
"""

import base64
import importlib.util
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

import pyjson_depth

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "tests" / "gate_diff" / "python" / "group-gate.py"
RECORDER = Path(__file__).resolve().parent / "record_policy_docs.py"
SEED = 5005
MUTATIONS = 500
EDITS = 300
FUZZ = 2000

HOSTS = ["example.com", "hub.example.com", "auth.example.com", "mcp.example.com", "enroll.example.com",
         "people.example.com", "traefik.example.com", "directory.example.com", "metrics.example.com",
         "grafana.example.com", "random.example.com", "a.b.example.com", "team-b.example.org",
         "grafana.team-b.example.org", "x.y.team-b.example.org", "team-a.example.com", "x.team-a.example.com",
         "hub.team-b.example.org", "evil.com", "", "Hub.example.com", "x_y.example.com"]
EXPIRED_QUERIES = [(u, now) for u in ("bob", " Bob ", "alice", "BOB", "carol")
                   for now in (0.0, 1577836799.0, 1577836800.0, 1893456000.0, 4102444800.0)]

STANDARD = {"op": "any", "items": [{"op": "any", "items": ["passkey_synced", "passkey_device", "security_key"]},
                                    {"op": "any", "items": ["yubikey_cert"]}]}
STRONG = {"op": "any", "items": ["security_key", "yubikey_cert"]}
FULL = {
    "version": 7,
    "methods": ["password", "totp", "passkey_device", "passkey_synced", "security_key", "yubikey_cert"],
    "templates": {"standard": STANDARD, "strong": STRONG,
                  "cert": {"op": "any", "items": ["yubikey_cert"]},
                  "two": {"op": "all", "items": ["password", "totp"]},
                  "collision.2": {"op": "any", "items": ["passkey_device"]}},
    "default": "standard",
    "hosts": {"grafana.example.com": "strong", "grafana.team-b.example.org": "cert", "x.team-a.example.com": "two"},
    "core": {"directory.example.com": "standard", "hub.example.com": "strong", "metrics.example.com": "standard",
             "people.example.com": "strong", "example.com": "standard", "traefik.example.com": "collision.2"},
    "people": {"bob": ["security_key", "passkey_synced"], "alice": [], "carol": ["password", "totp"]},
    "add_stronger": True,
    "vpn": {"hosts": {"grafana.example.com": {"via": ["*"], "public_links": False},
                      "cloud.example.com": {"via": ["builtin", "hs-1"], "public_links": True},
                      "none.example.com": {"via": [], "public_links": False}},
            "server_mode": False, "admin_only": True, "public_enrol": False, "devices_file": "vpn.json"},
    "extra_domains": ["team-b.example.org", "team-a.example.com"],
    "groups": {"grafana.example.com": "users_grafana", "hub.example.com": "users_x", "grafana.team-b.example.org": "*"},
    "path_groups": {"grafana.example.com": [{"prefix": "/admin", "group": "admin_grafana"}]},
    "public_paths": {"cloud.example.com": {"paths": [{"path": "/s/{token}", "match": "prefix"}]}},
    "expiring": [{"user": "Bob ", "group": " users_grafana ", "at": "2020-01-01T00:00:00Z"},
                 {"user": "bob", "group": "b", "at": "2030-01-01T00:00:00.123456789+01:30"},
                 {"user": "alice", "group": "users_grafana", "at": "2999-12-31T23:59:59Z"}],
}
RAW_NUMBERS = {"__NEG0__": "-0", "__BIG__": "1" + "0" * 30, "__HUGE__": "1e400", "__NEGFLOAT0__": "-0.0",
               "__EXP__": "7e0", "__FRAC__": "7.0", "__TINY__": "1e-400", "__NEGBIG__": "-" + "9" * 25,
               "__LIMIT__": "1" * 4300, "__OVERLIMIT__": "2" * 4301}
ODD_VALUES = [None, True, False, 0, 1, -1, 7, 1.5, "", "x", "7", [], {}, [1], {"a": 1}, ["*"], "__NEG0__",
              "__BIG__", "__HUGE__", "__NEGFLOAT0__", "__EXP__", "__FRAC__", "__TINY__", "__NEGBIG__",
              "it's", 'a"b', "\u2028", "é", "\x00"]


def _load():
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = "example.com"
        os.environ.pop("GATE_MAP", None)
        spec = importlib.util.spec_from_file_location("group_gate_policy", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


def _recorded():
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "recorded.json")
        r = subprocess.run([sys.executable, str(RECORDER), out], capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit(f"record_policy_docs.py failed:\n{r.stderr[-4000:]}")
        with open(out, encoding="utf-8") as f:
            return json.load(f)


def _dumps(doc):
    """json.dumps, then the raw-number placeholders as their JSON text."""
    text = json.dumps(doc)
    for k, v in RAW_NUMBERS.items():
        text = text.replace(f'"{k}"', v)
    return text


# ── Mutations of FULL ────────────────────────────────────────────────

def _paths(node, prefix=()):
    """Every (path) into dicts / lists of node, depth-first."""
    out = [prefix]
    if isinstance(node, dict):
        for k, v in node.items():
            out += _paths(v, prefix + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out += _paths(v, prefix + (i,))
    return out


def _get(node, path):
    for p in path:
        node = node[p]
    return node


def _mutate(rng, doc):
    kind = rng.randrange(9)
    if kind == 0:  # drop a top-level key
        k = rng.choice(list(doc))
        del doc[k]
    elif kind == 1:  # an unknown key (top level or nested)
        target = rng.choice([p for p in _paths(doc) if isinstance(_get(doc, p), dict)])
        _get(doc, target)[rng.choice(["policies", "x", "Version", "zz", "groups2", "a", "b", "c", "d", "e", "f"])] = 1
    elif kind == 2:  # version
        doc["version"] = rng.choice([6, 8, "7", 7.0, True, 0, -7, None, "__EXP__", "__FRAC__", "__BIG__",
                                     "__NEG0__", "__HUGE__", "__NEGBIG__", [7], {"v": 7}])
        if rng.random() < 0.2:
            del doc["version"]
    elif kind == 3:  # a value somewhere replaced with an odd one
        target = rng.choice([p for p in _paths(doc) if p])
        parent = _get(doc, target[:-1])
        parent[target[-1]] = rng.choice(ODD_VALUES)
    elif kind == 4:  # dict keys made invalid
        target = rng.choice([p for p in _paths(doc) if isinstance(_get(doc, p), dict) and _get(doc, p)])
        m = _get(doc, target)
        k = rng.choice(list(m))
        m[rng.choice(["Grafana.example.com", "a..b", "x.hub.example.com", "Bob", "", "bad id", "UPPER",
                      "collision.0", "a" * 33, "*.example.com", "hub.example.com", "z.example.com",
                      "example.com", "é.example.com", "k" * 64 + ".com"])] = m.pop(k)
    elif kind == 5:  # list items
        target = rng.choice([p for p in _paths(doc) if isinstance(_get(doc, p), list)] or [()])
        lst = _get(doc, target) if target else None
        if isinstance(lst, list):
            op = rng.randrange(3)
            if op == 0 and lst:
                lst.append(lst[0])  # a duplicate
            elif op == 1:
                lst.append(rng.choice(ODD_VALUES + ["webauthn", "hub.example.com", "com", "example.com",
                                                    "x.hub.example.com", "team-b.example.org.", "*",
                                                    "Team-B.example.org", "builtin"]))
            elif lst:
                lst.pop(rng.randrange(len(lst)))
    elif kind == 6:  # vpn flags
        v = doc.get("vpn")
        if isinstance(v, dict):
            v[rng.choice(["server_mode", "admin_only", "public_enrol", "devices_file"])] = rng.choice(
                [True, False, 1, "vpn.json", "x.json", None])
    elif kind == 7:  # expiring entries
        doc["expiring"] = rng.choice([
            None, {}, ["x"], [{"user": "bob", "group": "b"}],
            [{"user": "bob", "group": "b", "at": rng.choice(RFC3339_CASES)}],
            [{"user": rng.choice(["", " ", "bob", 1]), "group": rng.choice(["", "b", None]), "at": "2030-01-01T00:00:00Z"}],
            [{"user": "bob", "group": "b", "at": rng.choice([1, None, "__BIG__", "__NEG0__", "__HUGE__"])}],
            [{"user": "bob", "group": "b", "at": "2030-01-01T00:00:00Z", "x": 1}],
        ])
    else:  # templates / people / hosts / core shapes
        sec = rng.choice(["templates", "people", "hosts", "core", "methods", "default", "add_stronger",
                          "extra_domains", "groups", "path_groups", "public_paths"])
        doc[sec] = rng.choice(ODD_VALUES + [{"standard": "security_key"}, {"standard": {"op": "some", "items": []}},
                                            {"x.example.com": "missing"}, {"bob": ["webauthn"]}, {"Bob": []},
                                            ["password", "password"], "missing", {"hub.example.com": "standard"}])


# ── JSON texts ───────────────────────────────────────────────────────

EDIT_CHARS = list('{}[],:" \\\n\r\tu0123aeEfnN.-+I\x01\x1fé\u2028') + ["\\u", "\\ud800", "\\udc00", "NaN", "Infinity"]


def _json_cases(rng):
    base = json.dumps(FULL, indent=1)
    out = []
    small = '{"version": 7, "a": [1, 2.5, "x\\u00e9", true, null, {"b": -0}]}'
    # every truncation of a small doc, seeded truncations of the full one
    out += [small[:i] for i in range(len(small))]
    out += [base[:i] for i in sorted(rng.sample(range(len(base)), 120))]
    for _ in range(EDITS):
        s = list(rng.choice([small, base]))
        i = rng.randrange(len(s) + 1)
        op = rng.randrange(3)
        if op == 0:
            s.insert(i, rng.choice(EDIT_CHARS))
        elif op == 1 and i < len(s):
            del s[i]
        elif i < len(s):
            s[i] = rng.choice(EDIT_CHARS)
        out.append("".join(s))
    out += [
        "", " ", "\n\n", "{", "[", "[[[[[", "{not json", "null", "[]", "7", '"x"', "\ufeff{}", base.replace("\n", "\r\n"),
        base.replace("\n", "\r"), base.replace("\n", "\r\n")[:-3], '{"a":1}\r\n\r\nx', '{"a":1,\r}', "[1,\r\n]",
        '{"version": NaN}', '{"version": 7, "x": [Infinity]}', '[-Infinity]', '-NaN', '[Infinityx]', '[NaN1]',
        '"\\ud800"', '"\\udc00"', '"\\ud800\\udc00"', '"\\ud800\\u0041"', '"\\ud800\\u12"', '"\\ud800', '"\\u1234',
        '"\\ud800\\udc00', '"\\ud83d\\ude00"', '"\\x"', '"\\u12x4"', '"a\x01"', '"\\', '"abc\\',
        "[" * 127 + "]" * 127, "[" * 128 + "]" * 128, "[" * 200 + "]" * 200, '{"a":' * 128 + "1" + "}" * 128,
        "[" * 130 + "1,]" + "]" * 129, "[" + "1" * 4300 + "]", "[" + "1" * 4301 + "]", "[-" + "1" * 4301 + "]",
        "[1." + "1" * 5000 + "]", "[1e" + "9" * 30 + "]", "[1e400, -0, 1E5, 1e+5, 1e-5]", "1 2", "{a}",
        '{"a" 1}', "[1 2]", "tru", "nul", "-", "1.", "1e", "1e+", "01", "[-]", "[1.5e]", "[1,,2]", "{,}",
        '{"a":1 "b":2}', '{"a":1}}', "[]]", '{"a":{}}x', "\t\n{\n \"a\" : [ 1 , ] }", '{"\\u0000": "\\u0000"}',
        '{"a": "x", "a": "y"}', "\u00a0{}", "{}\u00a0", "{\x0b}",
    ]
    # Short random texts over the grammar's characters (every corner of
    # the scanner: escapes, numbers, literals, delimiters, ends of input).
    alphabet = ['[', ']', '{', '}', '"', ',', ':', '\\', ' ', 'u', '0', 'd', '8', 'c', 'a', '1', 'e', 'E', '.',
                '-', '+', 'N', 'I', 'n', 't', 'f', '\n', '\x01', '"a"', '\\u', '\\ud800', '\\udc00', 'null',
                'true', 'false', 'NaN', 'Infinity', '-Infinity', '1e5', '0.5']
    for _ in range(FUZZ):
        out.append("".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 9))))
    # Valid v7 files json.loads accepts but the Rust gate refuses (Python
    # serves them: the odd value sits where nothing validates it).
    full = _dumps(FULL)
    groups = '"groups": {"grafana.example.com": "users_grafana", '
    assert groups in full
    for odd in ("NaN", "-Infinity", '"\\udc00"', '"\\ud800x"', "[" * 130 + "]" * 130, '{"a":' * 127 + "1" + "}" * 127,
                "[" * 126 + "]" * 126, "1e400", "-0", "1" * 4300):
        out.append(full.replace(groups, groups + f'"odd.example.com": {odd}, '))
    return [c.encode("utf-8", "surrogatepass") for c in out] + [
        b"\xff{}", b'{"a": "\xe9"}', b'{"a": "\xe2\x82"}', b'{"a": "\xe2\x82x"}', b"{}\xe2\x82",
        b'"\xed\xa0\x80"', b'"\xf0\x9f\x98"', b'"\xf0\x9f\x98\x80"', b"\xef\xbb\xbf{}", b'"\xc0\xaf"',
        b'"\xf5\x80"', b'"\x80"', b'{"a":1}\r\n\xff', b'"\xe0\x80"', b'"\xf4\x90\x80\x80"',
    ] + [c.encode() for c in _magic_cases(full, groups)]


# serde_json's `arbitrary_precision` reads an object whose only key is this
# as a number (fix round 1, C1); json.loads reads a dict. Plain and escaped.
MAGIC_KEYS = ('"$serde_json::private::Number"', '"$serde_json::private::\\u004eumber"')


def _magic_cases(full, groups):
    """The magic-key object everywhere a number would change the outcome:
    as `version` (alone and in a valid file), as a group value (Python
    serves the file), as a template item (Python refuses), as a method,
    a person's method and `add_stronger`."""
    out = []
    version = '"version": 7'
    assert version in full
    standard = '"standard": {"op": "any", "items": ['
    methods = '"methods": ['
    person = '"people": {"bob": ['
    for anchor in (standard, methods, person, '"add_stronger": true'):
        assert anchor in full, anchor
    for key in MAGIC_KEYS:
        for value in ('"7"', '"1"', '"x"', "7"):
            magic = "{" + key + ": " + value + "}"
            out.append('{"version": ' + magic + "}")
            out.append(full.replace(version, '"version": ' + magic, 1))
            out.append(full.replace(groups, groups + f'"odd.example.com": {magic}, '))
            out.append(full.replace(standard, standard + magic + ", ", 1))
            out.append(full.replace('"add_stronger": true', '"add_stronger": ' + magic, 1))
            out.append(full.replace(methods, methods + magic + ", ", 1))
            out.append(full.replace(person, person + magic + ", ", 1))
        out.append(full.replace(groups, groups + '"odd.example.com": {' + key + ': "7", "b": 1}, '))
    return out


def _unsupported(text):
    """json.loads accepts `text`; would the Rust gate refuse it?"""
    seen = []
    doc = json.loads(text, parse_constant=lambda c: seen.append(c) or 0.0)
    if seen:
        return True
    stack = [(doc, 1 if isinstance(doc, (dict, list)) else 0)]
    while stack:
        v, depth = stack.pop()
        if depth > 127:
            return True
        if isinstance(v, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in v):
                return True
        elif isinstance(v, dict):
            for k, x in v.items():
                if any(0xD800 <= ord(ch) <= 0xDFFF for ch in k):
                    return True
                stack.append((x, depth + 1 if isinstance(x, (dict, list)) else depth))
        elif isinstance(v, list):
            for x in v:
                stack.append((x, depth + 1 if isinstance(x, (dict, list)) else depth))
    return False


# ── Evaluating one file ──────────────────────────────────────────────

def _rule_json(rule):
    return rule


def _case(gg, path, data):
    case = {}
    if data is None:
        case["missing"] = True
        if os.path.exists(path):
            os.remove(path)
    else:
        try:
            case["text"] = data.decode("utf-8")
        except UnicodeDecodeError:
            case["b64"] = base64.b64encode(data).decode()
        with open(path, "wb") as f:
            f.write(data)
    gg._POLICY_CACHE.clear()
    case["unsupported"] = False
    if data is not None:
        try:
            text = data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
            case["unsupported"] = _unsupported(text)
        except ValueError:  # UnicodeDecodeError, JSONDecodeError, the digit limit
            pass
    try:
        doc = gg.load_policy_file()
    except gg.PolicyError as e:
        case["load"] = str(e).replace(path, "<POLICY_FILE>")
        if data is not None:
            # After nesting past 127 the Rust gate refuses it as too deep (N1).
            try:
                text = data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
                case["too_deep"] = pyjson_depth.too_deep_invalid(text)
            except UnicodeDecodeError:
                case["too_deep"] = False
        return case
    case["load"] = "ok"
    if case["unsupported"]:
        return case
    case["methods"] = [m for m in gg.METHOD_IDS if m in doc["methods"]]
    case["default"] = doc["default"]
    case["add_stronger"] = doc["add_stronger"]
    case["people"] = {u: [m for m in gg.METHOD_IDS if m in ms] for u, ms in doc["people"].items()}
    extra = gg.extra_domains(doc)
    case["extra_domains"] = extra
    case["hosts"] = {h: [gg.host_kind(h, extra), gg.rule_for_host(doc, h)] for h in HOSTS}
    try:
        entries = gg.expiring_entries(doc)
        case["expiring"] = [[u, g, repr(at)] for u, g, at in entries]
        case["expired"] = [sorted(gg.expired_groups(doc, u, now=now)) for u, now in EXPIRED_QUERIES]
    except gg.PolicyError as e:
        case["expiring_error"] = str(e)
    return case


RFC3339_CASES = [
    "2030-01-01T00:00:00Z", "2030-13-01T00:00:00Z", "2030-02-30T00:00:00Z", "2030-01-01T24:00:00Z",
    "2030-01-01T23:60:00Z", "2030-01-01T23:59:60Z", "0000-01-01T00:00:00Z", "0001-01-01T00:00:00+01:00",
    "9999-12-31T23:59:59-01:00", "2030-01-01T00:00:00+24:00", "2030-01-01T00:00:00+23:60",
    "2030-01-01T00:00:00+99:99", "2030-01-01T00:00:00.1234567891Z", "2030-01-01T00:00:00.5-00:00",
    "\u0662\u0660\u0663\u0660-01-01T00:00:00Z", "2030-01-01t00:00:00Z", "2030-01-01T00:00:00.000001Z",
    "1969-12-31T23:59:59.999999Z", "2030-00-01T00:00:00Z", "2030-01-00T00:00:00Z", "2030-01-01T25:00:00Z",
    "2030-01-01T00:00:00-00:01", "2030-01-01T24:00:01Z", "2030-01-01T24:00:00.000001Z", "2030-12-31T24:00:00Z",
    "9999-12-31T24:00:00Z", "2030-01-01T00:00:00.000000+23:59", "2030-00-00T24:00:00Z", "2030-01-00T24:00:00Z",
    "2030-02-29T24:00:00Z", "2028-02-29T24:00:00Z", "1900-02-29T00:00:00Z", "2000-02-29T00:00:00Z",
    "2030-01-01T00:00:00", "2030-01-01T00:00:00Z\n", "2030-01-01T00:00:00+00:00\n", "tomorrow", "",
    "2030-01-0\uff11T00:00:00Z", "2030-01-01T00:00:00.5\u0665Z", "2030-01-01T00:00:00+0\uff11:00",
    "2030-01-01T00:00:00.\u0665Z", "2030-01-01T00:00:00.123456789Z", "2030-01-01T00:00:00.1234567+00:00",
    "2030-01-01T00:00:00.9999999Z", "0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59.999999-23:59",
    "2030-01-01T00:00:00.Z", "2030-01-01 00:00:00Z", "2030-1-01T00:00:00Z", "12030-01-01T00:00:00Z",
    "2030-01-01T00:00:00+0100", "2030-01-01T00:00:00z", "2030-12-32T25:61:61+99:99", "2030-12-31T23:59:59+23:99",
    "0000-13-32T23:59:59+00:00", "2030-12-31T24:00:01+99:00", "1970-01-01T00:00:00.000001+00:00",
    "2038-01-19T03:14:08Z", "2030-01-01T00:00:00.1\U0001d7d8Z",
]


def _rfc3339(gg, rng):
    cases = list(RFC3339_CASES)
    digits = "0123456789"
    for _ in range(400):
        y = rng.choice(["0000", "0001", "1969", "1970", "2000", "2024", "2030", "9999", "1900"] +
                       ["".join(rng.choice(digits) for _ in range(4))])
        mo = rng.choice(["00", "01", "02", "12", "13", "99"] + [f"{rng.randrange(100):02d}"])
        d = rng.choice(["00", "01", "28", "29", "30", "31", "32"])
        h = rng.choice(["00", "23", "24", "25"])
        mi = rng.choice(["00", "59", "60"])
        s = rng.choice(["00", "59", "60"])
        frac = rng.choice(["", ".0", ".000000", ".000001", ".5", ".9999999", ".123456789", ".1234567890"])
        tz = rng.choice(["Z", "+00:00", "-00:00", "-00:01", "+23:59", "-23:59", "+24:00", "+00:60", "-99:99",
                         "+05:30"])
        cases.append(f"{y}-{mo}-{d}T{h}:{mi}:{s}{frac}{tz}")
    out = []
    for c in cases:
        try:
            out.append([c, repr(gg._parse_rfc3339(c))])
        except ValueError as e:
            out.append([c, {"error": str(e)}])
    return out


PORTAL_EXTRA = [
    None, "{broken", "[]", '{"version": 1, "apps": []}', '{"version": 1.0, "apps": [{"id": "a"}, 3, "x", null]}',
    '{"version": true, "apps": [{}]}', '{"version": 1e0, "apps": [{}]}', '{"version": 2, "apps": []}',
    '{"version": "1", "apps": []}', '{"apps": []}', '{"version": 1}', '{"version": 1, "apps": {}}',
    '{"version": 1, "apps": [], "domains": "x"}', '{"version": 1, "apps": [], "domains": ["a.b", "A.b", 1, null, "c..d", "x.y."]}',
    '{"version": 1, "apps": [{"id": NaN}]}', '{"version": 1, "apps": [{"id": "\\ud800"}]}', '{"version": -0, "apps": []}',
    '{"version": 10e-1, "apps": [{}]}', '{"version": 1.0000000000000001, "apps": [{}]}', '{"version": 1, "apps": [{"a": 1e400}]}',
    '{"version": 1, "apps": [' + "1" * 4301 + ']}', '\ufeff{"version": 1, "apps": []}', '{"version": false, "apps": []}',
] + [f'{{"version": {{{k}: "1"}}, "apps": [{{"id": {{{k}: "7"}}}}]}}' for k in MAGIC_KEYS] + [
    f'{{"version": 1, "apps": [{{"id": {{{k}: "7"}}}}], "domains": [{{{k}: "1"}}]}}' for k in MAGIC_KEYS
]


def _portal_cases(gg, docs, tmp):
    path = os.path.join(tmp, "portal-apps.json")
    gg.PORTAL_FILE = path
    out = []
    for doc in docs:
        case = {}
        if doc is None:
            case["missing"] = True
            if os.path.exists(path):
                os.remove(path)
        else:
            case["text"] = doc
            with open(path, "w", encoding="utf-8") as f:
                f.write(doc)
        apps, domains = gg.load_portal_apps()
        # repr(): apps may hold inf / nan, which a JSON vector can't carry.
        case["apps"] = None if apps is None else repr(apps)
        case["domains"] = domains
        if doc is not None and apps is not None:
            case["unsupported"] = _unsupported(doc)
        out.append(case)
    return out


def generate_policy_vectors():
    rng = random.Random(SEED)
    recorded = _recorded()
    gg = _load()
    files = []
    seen = set()
    for text in recorded["policies"]:
        data = None if text is None else text.encode("utf-8")
        if data in seen:
            continue
        seen.add(data)
        files.append(("suite", data))
    for _ in range(MUTATIONS):
        doc = json.loads(json.dumps(FULL))
        for _ in range(rng.choice([1, 1, 1, 2, 3])):
            try:
                _mutate(rng, doc)
            except (KeyError, IndexError, TypeError, ValueError):
                pass
        files.append(("mutation", _dumps(doc).encode()))
    files.append(("full", _dumps(FULL).encode()))
    for data in _json_cases(rng):
        files.append(("json", data))
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "policy.json")
        gg.POLICY_FILE = path
        cases = []
        for source, data in files:
            c = _case(gg, path, data)
            c["source"] = source
            cases.append(c)
        portals = []
        for doc in recorded["portals"] + PORTAL_EXTRA:
            if doc not in portals:
                portals.append(doc)
        portal = _portal_cases(gg, portals, tmp)
    portal_paths = ["/hub-data/group-gate-policy.json", "policy.json", "/policy.json", "//a//b.json", "a/b/",
                    "/", "", "rel/dir/p.json", "/x/./y.json"]
    return {
        "domain": "example.com",
        "hosts": HOSTS,
        "expired_queries": EXPIRED_QUERIES,
        "cases": cases,
        "rfc3339": _rfc3339(gg, rng),
        "portal": portal,
        "portal_file": [[p, os.path.join(os.path.dirname(p), "portal-apps.json")] for p in portal_paths],
    }
