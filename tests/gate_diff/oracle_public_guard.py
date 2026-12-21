"""Task 7 oracle generator: the public guard.

`generate_public_guard_vectors()` records what group-gate.py answers for:

- `php_var_name(name)` over PhpVarNameTest's inputs, every PHP-mangled
  spelling of credential-looking names and SEEDED names;
- `re.compile(p)` / `fullmatch(s)` (token_pattern) over hand-picked
  patterns (`rust_unsupported` marks those the Rust port refuses on
  purpose: outside its subset of Python's syntax) and SEEDED patterns,
  each against one shared probe list (results as a '0'/'1' string);
- `public_config_for(doc, host)` over PUBLIC_DOC, PublicGuardTest's
  fail-closed documents and mutated entries, for several hosts;
- `public_guard_check(doc, host, headers, raw_uri)`,
  `credential_problem(cfg, headers, raw_uri)`, `public_path_allowed` per
  candidate, `log_uri(raw_uri, cfg)` and `log_uri(raw_uri)` over
  PublicGuardTest's requests and SEEDED requests: credential names in
  every spelling in query, cookie and header positions, published and
  unpublished paths, query values that `log_uri` must never show.

Headers are an `http.client.HTTPMessage` built from (name, value) pairs in
order (latin-1 str, as the server hands them over). Deterministic (fixed
seed), so `oracle.py --check` compares byte for byte.
"""

import http.client
import importlib.util
import json
import os
import random
import re
import warnings
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "tests" / "gate_diff" / "python" / "group-gate.py"
SEED = 7007
GENERATED_NAMES = 1500
GENERATED_PATTERNS = 3000
GENERATED_REQUESTS = 4000


def _load():
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = "example.com"
        os.environ.pop("GATE_MAP", None)
        spec = importlib.util.spec_from_file_location("group_gate_public", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


# ── php_var_name ─────────────────────────────────────────────────────

PHP_SUITE = ["nc_token", "nc.token", "nc token", " nc_token", "   nc.token", "nc[token", "nc[to.ken", "nc[to[ken",
             "nc_token[]", "nc_token[x]", "nc_token[ ]", "nc_token[x][y]", "nc_token\0junk", "nc+token", ""]

CRED_BASES = ["password", "pass.word", "pass word", "pass[word", "PASSWORD", "api_key", "api.key", "token[]",
              "auth_token", "apiKey", "nc_token", "nc_username", "token"]


def _spellings(base):
    """PHP-mangled and look-alike spellings of a name (raw text)."""
    out = [base]
    seps = ["_", ".", " ", "[", "+", "%2E", "%2e", "%20", "%5F", "%5f", "%5B", "%5b", "%2B", "%00", "\t", "]", "-"]
    for sep in seps:
        for ch in "_. [":
            if ch in base:
                out.append(base.replace(ch, sep, 1))
    out += [base.upper(), base.lower(), base.title(), base.swapcase(),
            base + "[]", base + "[x]", base + "[ ]", base + "[", base + "]", base + "[x", base + "[]]", base + "[\t]",
            " " + base, "  " + base, "+" + base, "%20" + base, "\t" + base, base + " ", base + "+", base + "%20",
            base + "%00x", base + "\0x", "[" + base, "." + base, base + ".", base + "%5B%5D", base + "%5b%5d",
            # every character percent-encoded, upper and lower hex, and twice
            "".join("%%%02X" % ord(c) for c in base), "".join("%%%02x" % ord(c) for c in base),
            "".join("%%25%02X" % ord(c) for c in base),
            # non-ASCII look-alikes (bytes.lower() is ASCII-only: these stay apart)
            base.replace("k", "\u212a"), base.replace("s", "\u017f"), base.replace("i", "\u0130"),
            base.replace("a", "\uff41"), base.replace("o", "\u00f6"), base.replace("t", "%C5%A3"),
            base.replace("a", "%C0%A1"), base.replace("_", "%C0%DF"), base.replace("e", "\u00e9"),
            base.replace("a", "\u00c3\u00a1")]
    seen, uniq = set(), []
    for s in out:
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    return uniq


NAME_PIECES = ["a", "b", "nc", "token", "_", ".", " ", "[", "]", "[]", "+", "%", "%2", "%5B", "%5D", "%2E", "%20", "\0",
               "\t", "\u00e9", "\u212a", "x", "Y", "=", "%00", "%C0%AE", "%e9", ";", "-"]


def _php_names(rng):
    names = list(PHP_SUITE)
    for b in CRED_BASES:
        names += _spellings(b)
    for _ in range(GENERATED_NAMES):
        names.append("".join(rng.choice(NAME_PIECES) for _ in range(rng.randint(0, 8))))
    seen, out = set(), []
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


# ── token_pattern ────────────────────────────────────────────────────

# (pattern, rust_unsupported)
PATTERNS = [
    ("^[A-Za-z0-9-]{1,32}$", False), ("^[a-z]{15}$", False), ("^(?:[A-Za-z0-9]{4}-){2}[A-Za-z0-9]{4}$", False),
    ("^\\w+$", False), ("^[^/]{1,20}$", False), ("^.{6,}$", False), ("^a|b$", False), ("^[a&&b]$", False),
    ("^[a--b]$", False), ("^[a~~b]$", False), ("^[a||b]$", False), ("^[[a]$", False), ("^[]a]$", False),
    ("^[^]a]$", False), ("^[a-]$", False), ("^[-a]$", False), ("^a{,3}$", False), ("^a{,}$", False),
    ("^a{}$", False), ("^a{x}$", False), ("^a{1,x}$", False), ("^a{$", False), ("^\\x41\\u0062\\U00000063$", False),
    ("^\\101$", False), ("^\\0$", False), ("^\\07$", False), ("^\\d\\D\\s\\S\\w\\W$", False),
    ("^\\bab\\B$", False), ("\\Aab\\Z", False), ("\\Aab\\z", False), ("^a*?b+?c??d{1,2}?$", False),
    ("^(a)(b)$", False), ("^(?#comment)a$", False), ("^a(?#c)*$", False), ("^[\\d-]$", False), ("^[\\w.~-]+$", False),
    ("^[\\x00-\\x7f]+$", False), ("^[\\u0000-\\uffff]+$", False), ("^\\.\\-\\~$", False), ("^\\é$", False),
    ("^é$", False), ("^\\n?a$", False), ("^a$\\n?", False), ("^(?:a|b|)c$", False), ("^(?:)a$", False),
    ("^()a$", False), ("^a\\Z$", False), ("^[\\b]$", False), ("^[\\]]$", False), ("^[\\^a]$", False),
    ("^[a\\-z]$", False), ("^[%]{2}$", False), ("^ a $", False), ("^#a$", False),
    # outside the subset (Rust refuses on purpose)
    ("^(?i)abc$", True), ("^(?i:abc)$", True), ("^(?x) a $", True), ("^(?P<n>a)(?P=n)$", True),
    ("^(a)\\1$", True), ("^(?=a)a$", True), ("^(?!b)a$", True), ("^(?<=a)b$", True), ("^(?>a+)$", True),
    ("^a*+$", True), ("^a++$", True), ("^a{1,2}+$", True), ("^(a)(?(1)b|c)$", True), ("^\\N{LATIN SMALL LETTER A}$", True),
    ("^\\ud800$", True), ("^[\\ud800-\\udfff]$", True), ("^(a*)*$", True), ("^(a|)+$", True), ("^(?:a?)*$", True),
    ("^(?:^)*a$", True), ("^a{0,100000}$", True), ("^(" * 40 + "a" + ")" * 40 + "$", True), ("^(?a)a$", True),
    ("^(?s).$", True), ("^(?m)a$", True),
    # Python errors (texts compared)
    ("^[a$", False), ("^(a$", False), ("^a)$", False), ("^*$", False), ("^a**$", False), ("^a{3,2}$", False),
    ("\\", False), ("^a\\", False), ("^\\q$", False), ("[\\x4]", False), ("^\\x4$", False), ("^\\u12$", False),
    ("^\\U00110000$", False), ("^\\1$", False), ("^\\8$", False), ("^(a)\\2$", False), ("^a\n(b$", False),
    ("^a\n\nb\n[c$", False), ("^[z-a]$", False), ("^[\\d-z]$", False), ("^[a-\\d]$", False), ("^(?", False),
    ("^(?y)$", False), ("^(?#x$", False), ("[]", False), ("[^]", False), ("^[\\8]$", False), ("^[\\A]$", False),
    ("^[\\q]$", False), ("^\\400$", False), ("^[\\400]$", False), ("^\\777$", False), ("^?a$", False),
    ("^\\b*$", False), ("^a|*$", False), ("^(*)$", False), ("^a{2}{3}$", False), ("^a??*$", False),
    ("^((a)$", False), ("^(a))$", False), ("^[a-]b-]$", False), ("^\\é\\$", False), ("^(?\\d)$", False),
    ("^(?é)$", False), ("^[a\n$", False),
    # OverflowError in Python
    ("^a{4294967295}$", False), ("^a{99999999999}$", False), ("^a{1,4294967295}$", False),
    ("^a{0004294967295}$", False), ("^a{,4294967295}$", False),
    # below MAXREPEAT: Python compiles them, Rust's size limit refuses
    ("^a{1073741823}$", True), ("^a{4294967294}$", True), ("^a{1,4294967294}$", True),
]

PATTERN_PIECES = ["a", "b", "A", "0", "-", "[a-z]", "[A-Z0-9]", "[^a]", "[a-]", "[]a]", "[^]a]", "\\d", "\\w", "\\W",
                  "\\s", "\\S", "\\D", ".", "(", ")", "(?:", "|", "*", "+", "?", "{2}", "{1,3}", "{,2}", "{2,}", "{",
                  "}", "[", "]", "^", "$", "\\b", "\\B", "\\A", "\\Z", "\\z", "\\-", "\\.", "\\~", "\\x41", "\\u0061",
                  "\\101", "\\1", "\\0", "(?#c)", "*?", "+?", "??", "{3,1}", "\\q", "[\\d-z]", "[z-a]", "[a&&b]",
                  "[a--b]", "[[a]", "\\", "(?i)", "(?P<n>a)", "(?=a)", "\u00e9", "\\n", "~", ".", "_", "[.~_-]",
                  "{0}", "{1}", "{,}", "*+", "\\\\", "[\\]]", "[\\w-]"]


def _patterns(rng):
    out = list(PATTERNS)
    seen = {p for p, _ in out}
    while len(out) < len(PATTERNS) + GENERATED_PATTERNS:
        p = "".join(rng.choice(PATTERN_PIECES) for _ in range(rng.randint(1, 8)))
        if rng.random() < 0.5:
            p = "^" + p + "$"
        if p in seen:
            continue
        seen.add(p)
        out.append((p, None))
    return out


def _probes(rng):
    alpha = ["a", "b", "A", "0", "-", ".", "_", "~"]
    out = [""]
    layer = [""]
    for _ in range(3):
        layer = [s + c for s in layer for c in alpha]
        out += layer
    wide = "abcxyzABCXYZ0123456789._~-"
    for _ in range(300):
        out.append("".join(rng.choice(wide) for _ in range(rng.randint(4, 40))))
    out += ["a" * n for n in (14, 15, 16, 31, 32, 33, 100, 128)]
    out += ["AbC123", "SeCrEtToKeN42", "abcdefghijklmno", "abcd-efgh-ijkl", "aaaa-bbbb-cccc"]
    return out


def _compile_case(pattern, probes):
    case = {"pattern": pattern}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            rx = re.compile(pattern)
        except re.error as e:
            case["error"] = str(e)
            return case
        except OverflowError:
            case["overflow"] = True
            return case
        except Exception as e:  # noqa: BLE001
            case["exception"] = type(e).__name__
            return case
    case["matches"] = "".join("1" if rx.fullmatch(s) else "0" for s in probes)
    return case


# ── public_config_for ────────────────────────────────────────────────

NC_ENTRY = {
    "paths": [
        {"path": "/s/{token}", "match": "prefix"},
        {"path": "/public.php/dav/files/{token}", "match": "prefix"},
        {"path": "/dist", "match": "static"},
        {"path": "/core/mimeicon", "match": "exact"},
        {"path": "/apps/text/public", "match": "prefix"},
    ],
    "token_pattern": "^[A-Za-z0-9-]{1,32}$",
    "static_extensions": ["css", "js", "svg"],
    "credential_headers": ["X-Api-Key"],
    "credential_cookies": ["nc_token", "nc_username"],
    "credential_query": ["auth_token", "apiKey"],
}

CRED_ENTRY = {
    "paths": [{"path": "/share/{token}", "match": "prefix"}, {"path": "/assets", "match": "static"},
              {"path": "/health", "match": "exact"}],
    "token_pattern": "^(?:[A-Za-z0-9]{4}-){2}[A-Za-z0-9]{4}$",
    "static_extensions": ["png", "woff2"],
    "credential_headers": ["X_Token", "Api-Key", "x-session"],
    "credential_cookies": ["password", "api.key", "token", "SESSION.ID", "a.b"],
    "credential_query": ["PASSWORD", "api_key", "pass.word", "token", "x-y"],
}

BASE_HOSTS = ["cloud.example.com", "files.example.com", "other.example.com", "hub.example.com", "example.com",
              "auth.example.com", "Cloud.example.com", "cloud.team-b.example.org", ""]


def _doc(pp, version=7):
    d = {"version": version}
    if pp is not ...:
        d["public_paths"] = pp
    return d


def _config_docs():
    nc = NC_ENTRY
    docs = [
        _doc({"cloud.example.com": nc, "files.example.com": CRED_ENTRY, "hub.example.com": nc, "example.com": nc,
              "cloud.team-b.example.org": nc}),
        _doc({"cloud.example.com": nc}, version=3), _doc({"cloud.example.com": nc}, version=6),
        _doc({"cloud.example.com": nc}, version=7.0), _doc({"cloud.example.com": nc}, version="7"),
        _doc({"cloud.example.com": nc}, version=True), _doc({"cloud.example.com": nc}, version=None),
        _doc({"cloud.example.com": nc}, version=8), {"public_paths": {"cloud.example.com": nc}}, {},
        _doc(...), _doc(None), _doc([]), _doc("x"), _doc({"cloud": nc}), _doc({"cloud.example.com": None}),
        _doc({"cloud.example.com": []}), _doc({"cloud.example.com": "x"}),
    ]
    mutations = [
        {"extra": 1}, {"zz": 1, "aa": 2}, {"paths": []}, {"paths": None}, {"paths": "x"},
        {"paths": [{"path": "/s/{token}", "match": "prefix"}], "token_pattern": ...},
        {"paths": [{"path": "/s/../x", "match": "prefix"}]}, {"paths": [{"path": "/s", "match": "regex"}]},
        {"paths": [{"path": "/s", "match": "prefix", "x": 1}]}, {"paths": [{"path": "/s"}]}, {"paths": ["/s"]},
        {"paths": [{"path": 5, "match": "prefix"}]}, {"paths": [{"path": "/s", "match": None}]},
        {"paths": [{"path": "s", "match": "prefix"}]}, {"paths": [{"path": "/", "match": "prefix"}]},
        {"paths": [{"path": "//s", "match": "prefix"}]}, {"paths": [{"path": "/s/", "match": "prefix"}]},
        {"paths": [{"path": "/s/.", "match": "prefix"}]}, {"paths": [{"path": "/s/a..b", "match": "prefix"}]},
        {"paths": [{"path": "/s/...", "match": "prefix"}]}, {"paths": [{"path": "/s/{token}/{token}", "match": "prefix"}]},
        {"paths": [{"path": "/s/{token}", "match": "exact"}]}, {"paths": [{"path": "/s/{token}", "match": "static"}]},
        {"paths": [{"path": "/s/{token}x", "match": "prefix"}]}, {"paths": [{"path": "/s/{Token}", "match": "prefix"}]},
        {"paths": [{"path": "/s/a b", "match": "prefix"}]}, {"paths": [{"path": "/s/\u00e9", "match": "prefix"}]},
        {"paths": [{"path": "/s/%2e", "match": "prefix"}]}, {"paths": [{"path": "/s/{token}/x", "match": "prefix"}]},
        {"token_pattern": None}, {"token_pattern": 5}, {"token_pattern": "[a-z]+"}, {"token_pattern": "^[a-z]+"},
        {"token_pattern": "[a-z]+$"}, {"token_pattern": "^[a-z$"}, {"token_pattern": "^(?i)[a-z]+$"},
        {"token_pattern": "^\\w{1,64}$"}, {"token_pattern": "^a{99999999999}$"}, {"token_pattern": "^.+$"},
        {"token_pattern": "^[a-z]+\\$"}, {"token_pattern": "^$"}, {"token_pattern": "^(a)\\1$"},
        {"static_extensions": None}, {"static_extensions": "js"}, {"static_extensions": ["JS"]},
        {"static_extensions": ["toolongext"]}, {"static_extensions": [""]}, {"static_extensions": [1]},
        {"static_extensions": []}, {"static_extensions": ["a.b"]},
        {"credential_headers": ["1abc"]}, {"credential_headers": ["a b"]}, {"credential_headers": ["X." + "a"]},
        {"credential_headers": ["A" * 64]}, {"credential_headers": ["A" * 65]}, {"credential_headers": None},
        {"credential_headers": ["X_Api__Key", "authorization"]},
        {"credential_cookies": ["a b"]}, {"credential_cookies": ["a[b"]}, {"credential_cookies": ["a" * 64]},
        {"credential_cookies": ["a" * 65]}, {"credential_cookies": [""]}, {"credential_cookies": "x"},
        {"credential_cookies": ["\u00e9"]}, {"credential_cookies": ["A.B", "a_b", "-x", "..."]},
        {"credential_query": ["a+b"]}, {"credential_query": ["a%20b"]}, {"credential_query": ["API.KEY", "Api_Key"]},
        {"credential_query": [None]},
    ]
    for m in mutations:
        entry = dict(NC_ENTRY)
        for k, v in m.items():
            if v is ...:
                entry.pop(k, None)
            else:
                entry[k] = v
        docs.append(_doc({"cloud.example.com": entry}))
    return docs


def _config_summary(cfg):
    return {
        "paths": [[p, m] for p, m in cfg.paths],
        "token_pattern": cfg.token_re.pattern if cfg.token_re is not None else None,
        "exts": list(cfg.exts),
        "headers": sorted(cfg.headers),
        "cookies": sorted(c.decode() for c in cfg.cookies),
        "query": sorted(q.decode() for q in cfg.query),
    }


def _config_case(gg, doc):
    text = json.dumps(doc)
    loaded = json.loads(text)
    case = {"doc": text, "hosts": []}
    for host in BASE_HOSTS:
        try:
            cfg = gg.public_config_for(loaded, host)
            res = {"host": host, "config": None if cfg is None else _config_summary(cfg)}
        except gg.PolicyError as e:
            res = {"host": host, "error": str(e)}
        except Exception as e:  # noqa: BLE001
            res = {"host": host, "exception": type(e).__name__}
        case["hosts"].append(res)
    return case


# ── requests ─────────────────────────────────────────────────────────

SUITE_ALLOWED = ["/s/AbC123", "/s/AbC123/", "/s/AbC123/download?files=a.txt", "/public.php/dav/files/AbC123/x.txt",
                 "/dist/core-common.js", "/dist/x/y.min.css", "/core/mimeicon?mime=text", "/apps/text/public/session/1",
                 "/s/AbC123?x=1&nc_tokens=2", "/s/AbC123?nc=token"]
SUITE_OUTSIDE = ["/", "/s", "/sx/AbC", "/s/a.b", "/s/..", "/s/AbC/../../apps/files", "/s/%2e%2e/apps",
                 "/s/AbC%2Fx", "/dist", "/dist/", "/dist/a", "/dist/a.php", "/dist/a.php/b.js", "/dist/x.y/a.js",
                 "/core/mimeicon/x", "/apps/text", "/index.php/s/AbC", "/S/AbC", "/s/AbC%00", "/s/%C0%AE%C0%AE/x",
                 "/s/" + "a" * 40]
SUITE_FRAGMENT = ["/s/AbC123#x", "/s/AbC123?a=1#nc_token=x", "/s/AbC123#?nc_token=x", "/s/Ab%23C", "/dist/a%23.js",
                  "/s/AbC123/%23", "/s/AbC123?x=1?auth_token=y", "/s/AbC123?x=1&auth_token=y"]
SUITE_HEADERS = [("Authorization", "Basic YWRtaW46YWRtaW4="), ("authorization", "Bearer x"), ("Proxy-Authorization", "x"),
                 ("X-Api-Key", "k"), ("x_api_key", "k"), ("Authorization", "")]
SUITE_COOKIES = ["nc_token=x", "a=1; nc_token=x", "a=1;nc_token=x", " nc_token=x", "nc.token=x", "nc token=x",
                 "nc[token=x", "nc_token[]=x", "nc_token[x]=y", "NC_TOKEN=x", "Nc.ToKeN=x", "nc+token=x",
                 "nc%5Ftoken=x", "%6Ec_token=x", "nc%2Etoken=x", "nc_username=bob", "a=1, nc_token=x",
                 "\tnc_token=x", "nc_token", "nc%C0%AEtoken=x"]
SUITE_QUERY = ["auth_token=x", "auth.token=x", "auth+token=x", "auth%20token=x", "+auth_token=x", "%20auth_token=x",
               "auth[token=x", "auth_token[]=x", "auth_token[x]=y", "AUTH_TOKEN=x", "%61uth_token=x",
               "a=1&auth_token=x", "a=1;auth_token=x", "auth_token", "apiKey=k", "apikey=k", "auth_token%00x=1",
               "auth%C0%AEtoken=1"]
LOG_CASES = [("/s/SeCrEtToKeN42/../../x?apiKey=S3cr3tValue&q=PlainValue",
              [("Cookie", "nc_token=CookieSecret"), ("Authorization", "Basic QmFzaWNTZWNyZXQ=")]),
             ("/s/SeCrEtToKeN42?apiKey=S3cr3tValue", [("Cookie", "nc_token=CookieSecret")]),
             ("/s/SeCrEtToKeN42", [("Authorization", "Basic QmFzaWNTZWNyZXQ=")]),
             ("/admin/SeCrEtToKeN42?apiKey=S3cr3tValue", []), ("/admin/%2fSeCrEtToKeN42?apiKey=S3cr3tValue", [])]

BENIGN_COOKIES = [("Cookie", "oc123=sess; nc_sameSiteCookielax=true")]

TOKENS = ["AbC123", "abcd-efgh-ijkl", "aaaa-bbbb-cccc", "a.b", "..", ".", "%2e%2e", "%41bc", "AbC%2D1", "a" * 32,
          "a" * 33, "a" * 128, "a" * 129, "abc~", "ab_c", "Ab\u00e9", "%C3%A9", "AbC;x=1", "AbC%3B", "%25", "~"]
PATH_HEADS = ["/s/", "/S/", "/public.php/dav/files/", "/share/", "/dist/", "/assets/", "/core/mimeicon", "/apps/text/public",
              "/health", "/", "//s/", "/./s/", "/x/../s/", "/s/x/../", "/dist//", "/s%2f", "/s\\"]
TAILS = ["", "/", "/x.txt", "/a.js", "/a.JS", "/x/y.min.css", "/a.js.php", "/x.y/a.js", "/@scope/+x.css", "/.hidden.js",
         "/a..js", "/a.", "/../../apps/files", "/%2e%2e/x", "/a%2Fb.js", "/a%5c.js", "/a%00.js", "/a%23", "/a%252f",
         "/a;b.js", "/a.png", "/f.woff2", "/x?y=1", "/\uff0e\uff0e/x", "/a\tb"]


GOOD_PATHS = ["/s/AbC123", "/s/AbC123/x.txt", "/share/abcd-efgh-ijkl", "/share/aaaa-bbbb-cccc/f", "/dist/a.js",
              "/assets/x.png", "/assets/d/f.woff2", "/health", "/core/mimeicon", "/apps/text/public/x"]


def _value(rng):
    return "V" + "".join(rng.choice("bcdfghjkmnpqrstvwxz") for _ in range(rng.randint(5, 12)))


def _cred_names():
    out = []
    for b in CRED_BASES + ["X-Api-Key", "x_api_key", "X_Token", "x-token", "api-key", "API_KEY", "session.id",
                           "SESSION_ID", "a[b", "a_b", "x-y", "x_y", "x.y"]:
        out += _spellings(b)
    return out


def _generated_requests(rng):
    names = _cred_names()
    plain = ["a", "q", "files", "mime", "dir", "x", "nc", "lang", "page", "_", "oc123"]
    out = []
    for _ in range(GENERATED_REQUESTS):
        if rng.random() < 0.6:
            # published paths: the credential checks decide
            path = rng.choice(GOOD_PATHS)
        else:
            head = rng.choice(PATH_HEADS)
            path = head + (rng.choice(TOKENS) if head.endswith("/") and rng.random() < 0.8 else "") + rng.choice(TAILS)
        headers = []
        qparts = []
        kind = rng.random()
        for _ in range(rng.randint(0, 4)):
            nm = rng.choice(names) if rng.random() < 0.5 else rng.choice(plain)
            r = rng.random()
            if r < 0.7:
                qparts.append(nm + "=" + _value(rng))
            elif r < 0.85:
                qparts.append(nm)
            else:
                qparts.append(nm + "=")
        uri = path
        if qparts or rng.random() < 0.2:
            sep = rng.choice(["&", ";", "&", "&&"])
            uri += "?" + sep.join(qparts)
        if kind < 0.5:
            for _ in range(rng.randint(1, 2)):
                parts = []
                for _ in range(rng.randint(1, 3)):
                    nm = rng.choice(names) if rng.random() < 0.5 else rng.choice(plain)
                    parts.append(rng.choice(["", " ", "\t", "  "]) + nm + ("=" + _value(rng) if rng.random() < 0.85 else ""))
                headers.append((rng.choice(["Cookie", "cookie", "COOKIE"]), rng.choice(["; ", ";", ", ", ","]).join(parts)))
        if kind > 0.6:
            hn = rng.choice(names + ["Authorization", "Proxy-Authorization", "X-Other", "Accept", "Cookie2"])
            hn = "".join(c for c in hn if 0x21 <= ord(c) <= 0x7e and c != ":") or "X"
            headers.append((hn, _value(rng)))
        out.append((uri, headers))
    return out


def _requests(rng):
    reqs = []
    for uri in SUITE_ALLOWED:
        reqs.append(("cloud.example.com", uri, BENIGN_COOKIES))
    for uri in SUITE_OUTSIDE + SUITE_FRAGMENT:
        reqs.append(("cloud.example.com", uri, []))
    for h in SUITE_HEADERS:
        reqs.append(("cloud.example.com", "/s/AbC123", [h]))
    for c in SUITE_COOKIES:
        reqs.append(("cloud.example.com", "/s/AbC123", [("Cookie", c)]))
    reqs.append(("cloud.example.com", "/s/AbC123", [("Cookie", "a=1"), ("Cookie", "nc_token=x")]))
    reqs.append(("cloud.example.com", "/s/AbC123", [("Cookie", "nc_token=x; nc_token=y")]))
    for q in SUITE_QUERY:
        reqs.append(("cloud.example.com", "/s/AbC123?" + q, []))
    for uri, hs in LOG_CASES:
        reqs.append(("cloud.example.com", uri, hs))
    for host in ["other.example.com", "cloud.evil.com", "hub.example.com", "", "files.example.com"]:
        reqs.append((host, "/s/AbC123", []))
    # Logs: many names, odd names, latin-1 and non-latin-1 characters.
    many = "&".join("p%d=%s" % (i, "W" * 6 + str(i)) for i in range(25))
    for uri in ["/s/AbC123?" + many, "/s/AbC123?" + "x" * 41 + "=VvvvSecret", "/s/AbC123?a%20b=VvSecret2",
                "/s/AbC123?=VnameLess", "/s/AbC123?&&;;", "/s/AbC123?a=b=c", "/s/%E9t%C3%A9?x=Vvalue",
                "/s/\u00e9t\u00e9", "/s/\u20ac", "", "?", "abc", "/s/AbC123#frag?x=Vhidden",
                "/" + "seg/" * 30 + "end", "/s/AbCDEFGHIJKLMNOPQ", "/s/abcdefghijklmnop", "/s/abcdefghijklmnopq",
                "/share/abcd-efgh-ijkl/x", "/share/abcdef", "/x/abcd-efgh-ijkl", "/s/%ZZ/%2"]:
        reqs.append(("cloud.example.com", uri, []))
        reqs.append(("files.example.com", uri, []))
    for uri, hs in _generated_requests(rng):
        reqs.append((rng.choice(["cloud.example.com", "files.example.com"]), uri, hs))
    return reqs


def _message(headers):
    msg = http.client.HTTPMessage()
    for k, v in headers:
        msg[k] = v
    return msg


def _request_case(gg, doc, host, uri, headers):
    msg = _message(headers)
    case = {"host": host, "uri": uri, "headers": [list(h) for h in headers]}
    case["reason"] = gg.public_guard_check(doc, host, msg, uri)
    try:
        cfg = gg.public_config_for(doc, host)
    except gg.PolicyError:
        cfg = None
    case["log"] = gg.log_uri(uri, cfg)
    case["log_nocfg"] = gg.log_uri(uri)
    if cfg is not None:
        case["credential"] = gg.credential_problem(cfg, msg, uri)
        try:
            cands = gg.normalize_path_candidates(uri)
        except gg.PathError:
            cands = None
        if cands is not None:
            case["allowed"] = [[c, gg.public_path_allowed(cfg, c)] for c in cands]
    return case


def generate_public_guard_vectors():
    rng = random.Random(SEED)
    gg = _load()
    names = _php_names(rng)
    php = [{"name": n, "out": gg.php_var_name(n.encode()).decode()} for n in names]
    probes = _probes(rng)
    patterns = []
    for p, unsupported in _patterns(rng):
        c = _compile_case(p, probes)
        if unsupported is not None:
            c["rust_unsupported"] = unsupported
        patterns.append(c)
    configs = [_config_case(gg, d) for d in _config_docs()]
    guard_doc = json.loads(json.dumps(_config_docs()[0]))
    requests = [_request_case(gg, guard_doc, h, u, hs) for h, u, hs in _requests(rng)]
    return {
        "seed": SEED,
        "domain": "example.com",
        "php_var_name": php,
        "probes": probes,
        "patterns": patterns,
        "configs": configs,
        "guard_doc": json.dumps(guard_doc),
        "requests": requests,
    }
