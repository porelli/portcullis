"""Task 6 oracle generator: request paths and path_groups rules.

`generate_paths_vectors()` records what group-gate.py answers for:

- `normalize_path_candidates(raw)` (the candidates, or the PathError text)
  over every literal path of PathGroupsTest / PathFragmentTest, hand-picked
  hostile paths (overlong UTF-8 for '.' and '/', fullwidth '．' '／',
  U+2215, mixed-case %2e%2E, trailing dots, nested %25 layers, absolute
  form, paths far longer than anything Python limits), UTF-8 byte
  sequences percent-encoded once (strict decode) and twice (the
  errors='replace' repeated decode: U+FFFD boundaries), and SEEDED paths
  built from an alphabet of path pieces;
- for each path that normalises: `required_path_groups` over RULE_SETS,
  and `signin_path("people.example.com", raw, impersonated)` for both
  values of `impersonated`;
- `path_rules_for(doc, host)` over policy documents whose `path_groups`
  vary (PathGroupsTest's malformed rules, core hosts, prefix / group
  edge cases, generated rules): `validate_policy_doc`'s verdict, then per
  host the rules or the PolicyError text and the printed log lines.

Inputs are str (as http.server hands X-Forwarded-Uri over: latin-1
characters) plus non-latin-1 characters. Deterministic (fixed seed), so
`oracle.py --check` compares byte for byte.
"""

import contextlib
import copy
import importlib.util
import io
import json
import os
import random
from pathlib import Path

import oracle_policy

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "group-gate" / "group-gate.py"
SEED = 6006
GENERATED = 5000
GENERATED_RULES = 300
SIGNIN_GENERATED = 1000

# PathGroupsTest / PathFragmentTest literals (tests/test_group_gate.py).
SUITE_PATHS = [
    "/a//b/./c/../d?x=/admin", "/a#frag", "/a?x=1#frag", "/a%23b", "/%61dmin", "", "/x/..", "/../../admin",
    "http://h/admin?q", "http://h/admin\n", "/%2561dmin", "/admin;jsessionid=1/x", "/x\\..\\admin",
    "/foo/..%2fadmin", "/a%00", "/a%252fb", "/a%255Cb", "/a%2500", "/%0a", "/%ff", "/a\x00b",
    "/", "/administrator", "/admin", "/admin/super/x", "/api/admin/users",
    "/admin/../admin", "//admin", "/./admin", "/x/../admin/", "/Admin", "/ADMIN/x", "/admin?", "/admin#x",
    "/admin;x=1", "/admin%2f", "/%2e%2e/admin", "/.%2e/admin", "/admin%00", "admin", "/api//admin/x",
    "/x#/admin", "/x%23/../admin", "/admin%23", "/x?a=1",
]

HOSTILE_PATHS = [
    # overlong / invalid UTF-8 for '.' and '/'
    "/%c0%ae%c0%ae/admin", "/%c0%af/admin", "/x/%c0%ae%c0%ae%c0%afadmin", "/%e0%80%ae%e0%80%ae/admin",
    "/%f0%80%80%ae/admin", "/%C0%AE./admin", "/%25c0%25ae%25c0%25ae/admin", "/%25c0%25af", "/%25e0%2580%25ae",
    # fullwidth / look-alike separators and dots
    "/\uff0e\uff0e/admin", "/x/\uff0e\uff0e\uff0fadmin", "/\uff0fadmin", "/x\u2215..\u2215admin", "/\u2215admin",
    "/%ef%bc%8e%ef%bc%8e/admin", "/%ef%bc%8fadmin", "/%e2%88%95admin", "/%25ef%25bc%258e%25ef%25bc%258e/admin",
    "/\u00ef\u00bc\u008e\u00ef\u00bc\u008e/admin",  # the raw UTF-8 bytes of '．．' as latin-1 header chars
    "/\u00e2\u0088\u0095admin",
    # mixed-case encoded dots, trailing dots
    "/%2e%2E/admin", "/%2E%2e/admin", "/%2E%2E/admin", "/x/%2e%2E%2fadmin", "/admin.", "/admin..", "/admin/.",
    "/admin/..", "/admin/...", "/.../admin", "/admin%2e", "/admin%2e%2e", "/x/..%2e/admin", "/x/%2e./admin",
    "/admin./x", "/admin%2E/", "/admin/%2e", "/a/b/c/./../../admin", "/a/b/../../../../../admin",
    # nested %25 layers (once + up to three more decodes)
    "/%252e%252e/admin", "/%25252e%25252e/admin", "/%2525252e%2525252e/admin", "/%252525252e%252525252e/admin",
    "/%2561%2564%256d%2569%256e", "/%25%32%65", "/%%32%65", "/%2%65", "/%", "/%%", "/%g0admin", "/%2", "/a%",
    "/%252F", "/%255c", "/%252f%252e", "/%25", "/%2525", "/%25%25", "/%25ZZ", "/%2500", "/%25%30%30",
    "/a%250a", "/a%257f", "/a%25%37%66", "/a%2509", "/a%25", "/%2523", "/%25%32%33",
    # separators, parameters, queries, fragments
    "/admin;", "/;/admin", "/x;y/../admin", "/admin;a=b;c=d/x", "/x/..;/admin", "/x\\admin", "\\admin",
    "/x%5c..%5cadmin", "/x%5C..%5Cadmin", "/x%255c..%255cadmin", "/x?#", "?", "?/admin", "#", "/a?b#c",
    "/a?b?c", "/admin?x=%2f", "/admin%3fx", "/admin%3Fx/../y", "/admin%3b/x", "/admin%3B",
    # absolute form and garbage
    "http://h", "http://h/", "https://h:443/admin", "HTTP://h/admin", "h+t.p-s://h/admin", "1http://h/admin",
    "http:/h/admin", "http://h/a\nb", "http://h\n/admin", "http://h/a\rb", "ftp://u@h/admin;x", "mailto:x",
    "http://", "://h/admin", "a://", "a://b", "a://b/c?d", "admin/x", "./admin", "../admin", "", "   ",
    # controls and NUL
    "/a\tb", "/a\x7fb", "/a%7fb", "/a%09b", "/a%0db", "/a\x85b", "/a%c2%85b", "/a\u2028b", "/a%e2%80%a8b",
    "/a%7F", "/\x1f", "/%1f", "/a%2500b", "/a%25%300b",
    # case folding edge cases
    "/\u0130x", "/%c4%b0x", "/\u212a", "/%e2%84%aa", "/STRASSE", "/stra\u00dfe", "/stra%c3%9fe", "/\u03a3",
    "/ADMIN/SUPER", "/Admin/Super/x", "/aDmIn%2fsUpEr",
    # signin paths
    "/signin", "/signin/", "/api/me/signin", "/api/me/signin/", "/api/me/signin/x", "/static/", "/static/x",
    "/static/../api/directory", "/static/%2e%2e/api/directory", "/static/%252e%252e/api/directory",
    "/static/%25252e%25252e/api/directory", "/static/%2525252e%2525252e/api/directory",
    "/static/%252525252e%252525252e/api/directory", "/static/..;/api", "/static;/../x", "/static/x\\..\\..\\y",
    "/static/x%5c..", "/static/x%2f..", "/signin?x=1", "/signin#x", "/Signin", "/SIGNIN", "//signin",
    "/./signin", "/signin/.", "/impersonation/stop", "/api/me/impersonation", "/api/me/impersonation/stop",
    "/api/me/impersonation/stop/", "/impersonation/stop;x", "/static", "/static/;", "/static/%3b",
    "/api/me/signin/..", "/api/me/signin/%2e%2e", "/api/me/signin/x/../../../x",
]

# Long inputs: Python has no length limit anywhere on this path.
LONG_PATHS = [
    "/" + "a" * 70000,
    "/x" * 20000 + "/admin",
    "/.." * 20000 + "/admin",
    "/%2e%2e" * 5000 + "/admin",
    "/" + "%25" * 3000 + "2e",
    "/" + "%41" * 20000,
    "/" + "/" * 50000 + "admin",
    "/" + ";" * 10000 + "/admin",
    "/a" + "\\" * 10000 + "admin",
    "/" + "\uff0e" * 10000,
]

# UTF-8 byte sequences: truncated, overlong, surrogates, out of range, valid.
UTF8_SEQS = [
    "80", "bf", "c0", "c1", "c2", "df", "e0", "ef", "f0", "f4", "f5", "f7", "f8", "fb", "fc", "fd", "fe", "ff",
    "c080", "c0ae", "c0af", "c1bf", "c280", "c2bf", "dfbf", "c2", "c2c2", "c241", "c2e0", "e080", "e08080",
    "e09f80", "e0a080", "e0a0", "e080ae", "e0bfbf", "e1", "e180", "e18080", "ec8080", "ed8080", "ed9fbf",
    "eda080", "edbfbf", "edbf", "eda0", "ee8080", "efbfbf", "efbf", "efbc8e", "efbc8f", "e28895", "f08080",
    "f0808080", "f08f8080", "f0908080", "f09f", "f09f98", "f09f9880", "f48fbfbf", "f4908080", "f490", "f5808080",
    "f7bfbfbf", "f888808080", "fc8480808080", "80bf80", "c2c280", "e0e0a080", "f0f09f9880", "e2", "e282",
    "e282ac", "e282ac80", "f09f98e2", "c3a9", "c3", "c3e9", "c3a9a9", "ce", "cea3", "c4b0", "e284aa", "c285",
]


def _load():
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = "example.com"
        os.environ.pop("GATE_MAP", None)
        spec = importlib.util.spec_from_file_location("group_gate_paths", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


def _utf8_paths(rng):
    seqs = list(UTF8_SEQS)
    pool = ["80", "8f", "90", "9f", "a0", "bf", "c0", "c1", "c2", "df", "e0", "e1", "ed", "ef", "f0", "f4", "f5",
            "ff", "41", "2e", "2f"]
    for _ in range(400):
        seqs.append("".join(rng.choice(pool) for _ in range(rng.randint(1, 6))))
    out = []
    for s in seqs:
        pct = "".join("%" + s[i:i + 2] for i in range(0, len(s), 2))
        out.append("/a" + pct + "b")                      # strict decode
        out.append("/a" + pct.replace("%", "%25") + "b")  # replace decode
        out.append("/a" + pct.replace("%", "%25") + "\u00e9" + pct.replace("%", "%25"))  # split by non-ASCII
        out.append("/a" + pct + "\u00e9" + pct)
    return out


ALPHABET = ["/", ".", "..", "%2e", "%2E", "%2f", "%2F", "%5c", "%5C", "\\", ";", "?", "#", "%00", "%25", "//",
            "\u00e9", "\uff0e", "\uff0f", "\u2215", "\u0130", "\u212a", "%c0%ae", "%c0%af", "%e0%80%ae", "%2e%2E",
            "admin", "Admin", "super", "api", "signin", "static", "me", "x", "%61", "%41", "%", "%g", "%2",
            "%c3%a9", "%ef%bc%8e", "%25%32%65", "%252e", "%252f", "%3b", "%23", "%3f", "%7f", "%0a", "\x7f",
            "\t", "+", " ", "=", "http://h", "\u00c3", "\u00a9", "\u0085", "\u00ff", "%ff", "%c2", "%e2%88%95",
            "impersonation", "stop"]


# Pieces that keep a path decodable, drawn more often so that about half
# of the generated paths normalise (and reach the rules / signin checks).
BENIGN = ["/", ".", "..", "%2e", "%2E", "%2f", "%2F", ";", "//", "\\", "admin", "Admin", "super", "api", "signin",
          "static", "me", "x", "%61", "%41", "%252e", "%252f", "\u00e9", "\uff0e", "\u0130", "%c3%a9", "?",
          "impersonation", "stop", "%2e%2E", "=", "+"]


def _generated(rng, seen):
    out = []
    while len(out) < GENERATED:
        n = rng.randint(1, 12)
        pieces = [rng.choice(BENIGN) if rng.random() < 0.85 else rng.choice(ALPHABET) for _ in range(n)]
        p = "".join(pieces)
        if rng.random() < 0.8 and not p.startswith("/"):
            p = "/" + p
        if p in seen:
            continue
        seen.add(p)
        out.append(p)
    return out


SIGNIN_STARTS = ["/static/", "/api/me/signin/", "/signin", "/api/me/signin", "/impersonation/stop",
                 "/api/me/impersonation", "/api/me/impersonation/stop", "/static", "//static/", "/./static/"]


def _signin_generated(rng, seen):
    """Paths at or under the Sign-in set, with a few pieces after them
    (the allow side of signin_path)."""
    out = []
    while len(out) < SIGNIN_GENERATED:
        p = rng.choice(SIGNIN_STARTS) + "".join(rng.choice(BENIGN) for _ in range(rng.randint(0, 5)))
        if p in seen:
            continue
        seen.add(p)
        out.append(p)
    return out


# Rules for required_path_groups (already normalised, as path_rules_for gives them).
RULE_SETS = [
    [("/admin", "admin_vw"), ("/admin/super", "super_vw"), ("/api/admin", "admin_vw")],
    [("/", "root"), ("/admin", "a"), ("/Static", "S"), ("/stra\u00dfe", "ss"), ("/\u0130x", "dot"),
     ("/\u212a", "kelvin"), ("/signin", "s"), ("/\uff0e\uff0e", "fw"), ("/a\ufffd", "fffd"),
     ("/ADMIN/super", "upper")],
    [("/admin", "g1"), ("/admin", "g2"), ("/admin/x", "g1"), ("/Admin/X", "g3")],
]


def _path_case(gg, raw):
    case = {"raw": raw}
    try:
        cands = gg.normalize_path_candidates(raw)
    except gg.PathError as e:
        case["error"] = str(e)
        cands = None
    if cands is not None:
        case["candidates"] = cands
        case["required"] = [gg.required_path_groups(rs, cands) for rs in RULE_SETS]
    case["signin"] = [gg.signin_path("people.example.com", raw, False),
                      gg.signin_path("people.example.com", raw, True)]
    return case


# ── path_rules_for ───────────────────────────────────────────────────

RULE_HOSTS = ["vw.example.com", "hub.example.com", "example.com", "auth.example.com", "people.example.com",
              "mcp.example.com", "other.example.com", "grafana.team-b.example.org"]

PREFIXES = ["/admin", " /admin ", "/admin/", "//admin", "/", "  /  ", "/a%", "/a?", "/a#", "/a\\", "/a\x00",
            "/./a", "/a/.", "/a/..", "/a/../b", "/a/./b", "/A", "admin", "", " ", "\u2003/x\u2003", "/x\u2003",
            "/\u00e9", "/a//b", "///", "/a/", "/admin///", "\t/admin\n", "/%61", 1, 1.5, None, True, [], {},
            "/.", "/..", "/a/...", "/...", "/a./b"]
GROUPS = ["admin_vw", " admin_vw ", "*", " * ", "", " ", "\u2003g", 7, None, False, ["g"], "g g", "**", "\u00e9"]


def _rule_docs(rng):
    docs = []
    # PathGroupsTest malformed rules + its valid ones.
    docs += [[], {"vw.example.com": {"prefix": "/a"}}, {"vw.example.com": [{"prefix": "admin", "group": "g"}]},
             {"vw.example.com": [{"prefix": "/a", "group": ""}]}, {"vw.example.com": ["x"]},
             {"vw.example.com": [{"prefix": "/a/../b", "group": "g"}]},
             {"vw.example.com": [{"prefix": "/%61", "group": "g"}]},
             {"vw.example.com": [{"prefix": "/admin", "group": "admin_vw"},
                                 {"prefix": "/admin/super", "group": "super_vw"},
                                 {"prefix": "/api/admin/", "group": "admin_vw"}]},
             {"hub.example.com": [{"prefix": "/", "group": "nobody"}]},
             {"VW.example.com": [{"prefix": "/admin", "group": "admin_vw"}]}]
    docs += [None, {}, "x", 1, {"vw.example.com": None}, {"vw.example.com": []}, {"vw.example.com": "x"},
             {"vw.example.com": {}}, {"vw.example.com": [None]}, {"vw.example.com": [[]]},
             {"vw.example.com": [{}]}, {"vw.example.com": [{"group": "g"}]}, {"vw.example.com": [{"prefix": "/a"}]},
             {"vw.example.com": [{"prefix": "/a", "group": "g", "extra": 1}]}]
    for host in ("hub.example.com", "example.com", "auth.example.com", "people.example.com", "mcp.example.com",
                 "enroll.example.com", "traefik.example.com"):
        docs.append({host: [{"prefix": "/", "group": "g"}]})
        docs.append({host: "not a list"})
    for p in PREFIXES:
        docs.append({"vw.example.com": [{"prefix": p, "group": "g"}]})
    for g in GROUPS:
        docs.append({"vw.example.com": [{"prefix": "/admin", "group": g}]})
    for _ in range(GENERATED_RULES):
        pg = {}
        for host in rng.sample(RULE_HOSTS, rng.randint(1, 3)):
            if rng.random() < 0.1:
                pg[host] = rng.choice([None, "x", {}, 3])
                continue
            rules = []
            for _ in range(rng.randint(0, 4)):
                if rng.random() < 0.05:
                    rules.append(rng.choice([None, "x", [], 1]))
                    continue
                rule = {"prefix": rng.choice(PREFIXES[:24]) if rng.random() < 0.9 else rng.choice(PREFIXES),
                        "group": rng.choice(GROUPS[:3]) if rng.random() < 0.85 else rng.choice(GROUPS)}
                if rng.random() < 0.05:
                    rule.pop(rng.choice(["prefix", "group"]))
                rules.append(rule)
            pg[host] = rules
        docs.append(pg)
    return docs


def _rules_case(gg, pg):
    doc = copy.deepcopy(oracle_policy.FULL)
    if pg is None:
        doc.pop("path_groups", None)
    else:
        doc["path_groups"] = pg
    text = json.dumps(doc)
    case = {"doc": text}
    err = gg.validate_policy_doc(json.loads(text))
    case["valid"] = err is None
    if err is not None:
        case["refused"] = err
        return case
    loaded = json.loads(text)
    results = []
    for host in RULE_HOSTS:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try:
                rules = gg.path_rules_for(loaded, host)
                res = {"host": host, "rules": [list(r) for r in rules]}
            except gg.PolicyError as e:
                res = {"host": host, "error": str(e)}
        res["log"] = buf.getvalue().splitlines()
        results.append(res)
    case["hosts"] = results
    return case


def generate_paths_vectors():
    rng = random.Random(SEED)
    gg = _load()
    seen = set()
    groups = {}
    for name, paths in (("suite", SUITE_PATHS), ("hostile", HOSTILE_PATHS), ("long", LONG_PATHS),
                        ("utf8", _utf8_paths(rng))):
        cases = []
        for p in paths:
            if p in seen:
                continue
            seen.add(p)
            cases.append(_path_case(gg, p))
        groups[name] = cases
    groups["generated"] = [_path_case(gg, p) for p in _generated(rng, seen)]
    groups["signin_generated"] = [_path_case(gg, p) for p in _signin_generated(rng, seen)]
    return {
        "seed": SEED,
        "rule_sets": [[list(r) for r in rs] for rs in RULE_SETS],
        "paths": groups,
        "path_rules": [_rules_case(gg, pg) for pg in _rule_docs(rng)],
    }
