"""Task 3 oracle generator: hosts and map.conf.

`generate_hosts_vectors()` records what group-gate.py's host functions
answer: valid_hostname / normalize_host over a fixed corpus, core_hosts /
gated_core_hosts per domain, load_static_map over map.conf variants (the
shipped group-gate-map.conf + malformed ones) and build_group_map over
policy documents. Deterministic (fixed seed), so `oracle.py --check` can
compare byte for byte.

File contents are carried as "latin-1 strings": each character is one byte
(U+0000–U+00FF), so non-UTF-8 files fit in JSON.
"""

import contextlib
import importlib.util
import io
import json
import os
import random
import shutil
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "tests" / "gate_diff" / "python" / "group-gate.py"
MAP_PATH = REPO_ROOT / "group-gate" / "group-gate-map.conf"
SEED = 3003


def _load():
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = "example.com"
        os.environ.pop("GATE_MAP", None)
        spec = importlib.util.spec_from_file_location("group_gate_hosts", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


# ── Host corpus ──────────────────────────────────────────────────────

def _host_corpus():
    lab63 = "a" * 63
    lab64 = "a" * 64
    # 253 / 254 characters: four 63-char labels = 255; trim.
    h253 = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
    h254 = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 62])
    h252 = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 60])
    fixed = [
        "", " ", ",", ",,", "example.com", "a.b", "1.2", "a.b.c.d.e", "test-host.example.com",
        "grafana-a.team-a.com", "Grafana-A.Team-A.com", "GRAFANA-A.TEAM-A.COM.", "Grafana-A.team-a.com.:443",
        "grafana-a.team-a.com:8443", "grafana-a.team-a.com..", "grafana-a.team-a.com, evil.example.com",
        "grafana-a.team-a.com:x", "grafana-a.team-a.com:", "grafana-a.team-a.com:443:443",
        "user@grafana-a.team-a.com", "grafana-a..team-a.com", "[grafana-a.team-a.com]",
        "grafana-a.team-a.com/x", "grafana-a.team-a.com\\x", "x.grafana-a.team-a.com",
        "example", "example.", ".example", "example..com", "-a.com", "a-.com", "a.-com", "a.com-",
        "Example.com", "exa_mple.com", "example.com\n", "example.com\r\n", "\nexample.com", "exa\nmple.com",
        "example.com\n:443", "example.com:443\n", "example.com.\n", "example.com\x00", "example.com\t",
        "  example.com  ", "\texample.com\t", "\x1cexample.com\x1f", "\x85example.com\x85",
        "\u3000example.com\u3000", "\u2028example.com", "example.com\u200b", "\ufeffexample.com",
        f"{lab63}.com", f"{lab64}.com", f"x.{lab63}", f"x.{lab64}", h252, h253, h254,
        h253 + ".", h253 + ":443", h254 + ":443", h253 + ".:443", h254[:-1] + ".", h253 + "\n",
        "*.example.com", "*", "a.*.com", "*example.com", "example.*",
        "127.0.0.1", "127.0.0.1:8080", "10.0.0.1.", "[::1]", "[::1]:443", "::1", "fe80::1%eth0",
        "1.2.3.4.5", "0.0.0.0", "256.256.256.256",
        "example.com:0", "example.com:1", "example.com:65535", "example.com:65536", "example.com:99999",
        "example.com:123456", "example.com:00000", "example.com:-1", "example.com: 443", "example.com :443",
        "example.com:443 ", "example.com:\u0664\u0664\u0663", "example.com:\uff14\uff14\uff13", "example.com:\u00b2",
        "example.com.:443.", "example.com...:443", "example.com:443...", "example.com:443:", ":443", "::443",
        ".", "..", "...", ":", "a:", ".:", ".com", "com", "com.",
        "\u212aelvin.com", "\u212a.com", "\u0130stanbul.com", "\u0131stanbul.com", "stra\u00dfe.com",
        "\uff45xample.com", "\u0661\u0662\u0663.com", "a\u00b2.com", "\u00e9xample.com", "xn--e1afmkfd.com",
        "XN--E1AFMKFD.COM", "xn--.com", "\u03a3\u03a3.com", "\u1e9e.com", "\u2160.com", "\u24b6.com",
        "\U0001d41a.com", "a\u0307.com", "\u0130.com", "\u212b.com", "\u017f.com", "\u0345.com",
        "example.com,", ",example.com", " , example.com", "example.com , other.com", "EXAMPLE.COM,",
        "a.b,c.d,e.f", "example.com:443,evil.com", "example.com;evil.com", "example.com evil.com",
        "example.com#x", "example.com?x", "http://example.com", "example.com%2e", "%65xample.com",
        "hub.example.com", "people.example.com", "HUB.EXAMPLE.COM.", "mcp.example.com:443",
        "a" * 300, ("a." * 126) + "a", ("a." * 127) + "a", "1" * 63 + ".1", "0.0", "0-0.0-0", "a--b.c--d",
    ]
    rng = random.Random(SEED)
    alphabet = list("abcxyz0129-.:,AZ ") + ["\n", "\t", "\u212a", "\u0130", "\u00df", "\u0663", "\u3000", "\x85",
                                          "\u00e9", "_", "*", "[", "]", "@", "/"]
    gen = []
    for _ in range(260):
        n = rng.randint(0, 24)
        gen.append("".join(rng.choice(alphabet) for _ in range(n)))
    # Near-valid hosts, mutated.
    for _ in range(120):
        labels = ["".join(rng.choice("abc019-") for _ in range(rng.randint(1, 8))) for _ in range(rng.randint(1, 4))]
        h = ".".join(labels)
        r = rng.random()
        if r < 0.2:
            h = h.upper()
        elif r < 0.4:
            h += "." * rng.randint(1, 3)
        elif r < 0.6:
            h += ":" + str(rng.randint(0, 999999))
        elif r < 0.7:
            h += "\n"
        elif r < 0.8:
            h = " " + h + ", x.y"
        gen.append(h)
    seen = set()
    out = []
    for s in fixed + gen:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


# ── map.conf variants ────────────────────────────────────────────────

def _map_cases():
    shipped = MAP_PATH.read_bytes()
    c = []

    def add(name, data, env=None):
        c.append({"name": name, "file": data, "env": env})

    add("shipped", shipped)
    add("shipped_gate_map", shipped, "x.y=users_x,grafana.team-b.example.org=nobody,Wiki=users_w2")
    add("shipped_env_core", shipped, " hub = users_x , people=lldap_admin,,=,a=b=c, ")
    add("missing", None)
    add("missing_env", None, "adguard=users_a,ADGUARD=users_b")
    add("directory", "dir")
    add("empty", b"")
    add("only_comments", b"# a=b\n   # c=d\n#\n")
    add("crlf", b"a=x\r\nb=y\r\n")
    add("lone_cr", b"a=x\rb=y\rc=z")
    add("mixed_newlines", b"a=x\r\r\nb=y\n\rc=z\n")
    add("no_trailing_newline", b"a=x\nb=y")
    add("no_equals", b"adguard\nwiki users_wiki\n=\n")
    add("empty_sub_and_group", b"=users_x\nadguard=\n  =  \n")
    add("multi_equals", b"a=b=c\nd==e\n")
    add("duplicates_order", b"b=1\na=2\nb=3\nc=4\na=5\n")
    add("case_and_space", b"  AdGuard  =  users_adguard  \n\tWIKI\t=\tusers wiki\t\n")
    add("unicode_space", "\u3000adguard\u3000=\u3000users_a\u3000\n\x85wiki\x85=\x85users_w\x85\n".encode())
    add("unicode_lower", "\u212adguard=users_k\n\u0130x=users_i\nstra\u00dfe=users_s\n".encode())
    add("unicode_line_seps", "a=x\u2028b=y\nc=z\x85d=w\x0be=v\x0cf=u\x1cg=t\n".encode())
    add("bom", b"\xef\xbb\xbfadguard=users_a\nwiki=users_w\n")
    add("not_label", b"x.y=users_x\n*=users_s\na_b=users_u\n-a=users_m\na-=users_n\n" + b"a" * 64 + b"=long\n"
        + b"a" * 63 + b"=ok63\n")
    add("comment_after_space", b"  #adguard=x\n#\twiki=y\nreal=1 # not a comment\n")
    add("nul_byte", b"a\x00b=x\nc=\x00\n")
    add("invalid_utf8", b"adguard=users_a\nwiki=\xff\n")
    add("invalid_utf8_comment", b"# \xc3\x28\nadguard=users_a\n")
    add("truncated_utf8", b"adguard=users_a\n\xe2\x82")
    add("surrogate_utf8", b"a=\xed\xa0\x80\n")
    add("overlong_utf8", b"a=\xc0\xaf\n")
    add("latin1_file", "caf\u00e9=users_c\n".encode("latin-1"))
    add("big", b"".join(f"s{i}=g{i}\n".encode() for i in range(3000)))
    add("long_line", b"a=" + b"x" * 100000 + b"\n")
    add("env_only_spaces", b"", "  ,  , ")
    add("env_unicode", b"", "\u3000Wiki\u3000=\u3000users_w\u3000,\u212aa=users_k")
    add("env_separators", b"", "a=1;b=2,c=3\nd=4,\te=5\t")
    return c


def _latin1(data):
    return None if data is None else ("dir" if data == "dir" else data.decode("latin-1"))


def _run_static(module, case, tmp):
    path = os.path.join(tmp, "map.conf")
    if case["file"] == "dir":
        os.mkdir(path)
    elif case["file"] is not None:
        with open(path, "wb") as f:
            f.write(case["file"])
    module.MAP_FILE = path
    saved = os.environ.get("GATE_MAP")
    if case["env"] is None:
        os.environ.pop("GATE_MAP", None)
    else:
        os.environ["GATE_MAP"] = case["env"]
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            try:
                mapping = module.load_static_map()
                result = {"outcome": "ok", "pairs": [[k, v] for k, v in mapping.items()], "repr": repr(mapping)}
            except Exception as e:  # noqa: BLE001 — recorded
                result = {"outcome": "error", "exception": type(e).__name__}
    finally:
        if saved is None:
            os.environ.pop("GATE_MAP", None)
        else:
            os.environ["GATE_MAP"] = saved
        if case["file"] == "dir":
            os.rmdir(path)
        elif case["file"] is not None:
            os.remove(path)
    result["logs"] = out.getvalue().splitlines()
    return result


# ── build_group_map ──────────────────────────────────────────────────

POLICIES = [
    ("empty_object", "{}"),
    ("list", "[]"),
    ("string", '"x"'),
    ("null", "null"),
    ("groups_list", '{"groups": []}'),
    ("groups_null", '{"groups": null}'),
    ("groups_string", '{"groups": "users_x"}'),
    ("groups_empty", '{"groups": {}}'),
    ("app_entries", '{"groups": {"grafana-team-a.example.com": "users_grafana-team-a", '
                    '"grafana.team-b.example.org": "users_grafana-team-b", "passwords.example.com": "users_vaultwarden"}}'),
    ("override_app", '{"groups": {"grafana.example.com": "users_g2", "wiki.example.com": " users_w2 "}}'),
    ("core_entries", '{"groups": {"hub.example.com": "users_x", "example.com": "users_x", '
                     '"grafana.example.com": "users_g2", "people.example.com": "*", "auth.example.com": "lldap_admin", '
                     '"metrics.example.com": " lldap_admin ", "mcp.example.com": "users_m", "enroll.example.com": "users_e"}}'),
    ("non_strings", '{"groups": {"a.example.com": 1, "b.example.com": null, "c.example.com": true, '
                    '"d.example.com": [], "e.example.com": {}, "f.example.com": 1.5, "g.example.com": "ok"}}'),
    ("blank_values", '{"groups": {"a.example.com": "", "b.example.com": "   ", "c.example.com": "\\u3000", '
                     '"d.example.com": "\\u0085", "e.example.com": "\\u200b"}}'),
    ("any_signed_in", '{"groups": {"a.example.com": "*", "b.example.com": " * ", "c.example.com": "**", '
                      '"hub.example.com": "*", "d.example.com": "\\u3000*\\n"}}'),
    ("odd_keys", '{"groups": {"HUB.example.com": "users_x", "hub.example.com.": "users_y", "": "users_z", '
                 '"hub": "users_h", "x\\ny": "users_n", "\\u212a.example.com": "users_k"}}'),
    ("duplicate_keys", '{"groups": {"b.example.com": "g1", "a.example.com": "*", "b.example.com": "*", '
                       '"hub.example.com": "x", "a.example.com": "g2", "hub.example.com": "y"}}'),
    ("unicode_group", '{"groups": {"a.example.com": "\\u3000users_\\u00e9\\u3000", "b.example.com": "Users_B"}}'),
    ("other_keys", '{"version": 7, "hosts": {"a.example.com": "standard"}, "groups": {"a.example.com": "g"}}'),
]


def _group_cases():
    shipped = MAP_PATH.read_bytes()
    cases = []
    for pname, ptext in POLICIES:
        cases.append({"name": f"shipped_{pname}", "domain": "example.com", "file": shipped, "env": None,
                      "policy": ptext})
    small = b"grafana=users_grafana\nhub=users_hub\n"
    for pname, ptext in (("empty_object", "{}"), ("core_entries", dict(POLICIES)["core_entries"])):
        cases.append({"name": f"small_{pname}", "domain": "example.com", "file": small, "env": None, "policy": ptext})
        cases.append({"name": f"nomap_{pname}", "domain": "example.com", "file": None, "env": None, "policy": ptext})
        cases.append({"name": f"env_{pname}", "domain": "example.com", "file": small,
                      "env": "x.y=users_x,Wiki=users_w2,people=users_p,example=users_e", "policy": ptext})
        cases.append({"name": f"other_domain_{pname}", "domain": "team.example.org", "file": shipped, "env": None,
                      "policy": ptext})
    for dname, domain in (("empty", ""), ("upper", "Example.com"), ("single_label", "localhost"),
                          ("trailing_dot", "example.com."), ("newline", "example.com\n")):
        cases.append({"name": f"bad_domain_{dname}", "domain": domain, "file": shipped, "env": None,
                      "policy": dict(POLICIES)["core_entries"]})
        # An unreadable map.conf is never read without a valid domain.
        cases.append({"name": f"bad_domain_{dname}_bad_map", "domain": domain, "file": b"\xff\n", "env": None,
                      "policy": "{}"})
    cases.append({"name": "invalid_utf8_map", "domain": "example.com", "file": b"a=\xff\n", "env": None,
                  "policy": dict(POLICIES)["core_entries"]})
    cases.append({"name": "map_is_directory", "domain": "example.com", "file": "dir", "env": None,
                  "policy": dict(POLICIES)["app_entries"]})
    return cases


def _run_group(module, case, tmp):
    old = module.DOMAIN, module.DOMAIN_OK
    module.DOMAIN = case["domain"]
    module.DOMAIN_OK = module.valid_hostname(case["domain"])
    path = os.path.join(tmp, "map.conf")
    if case["file"] == "dir":
        os.mkdir(path)
    elif case["file"] is not None:
        with open(path, "wb") as f:
            f.write(case["file"])
    module.MAP_FILE = path
    saved = os.environ.get("GATE_MAP")
    if case["env"] is None:
        os.environ.pop("GATE_MAP", None)
    else:
        os.environ["GATE_MAP"] = case["env"]
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            try:
                mapping = module.build_group_map(json.loads(case["policy"]))
                result = {"outcome": "ok", "map": sorted([k, v] for k, v in mapping.items())}
            except Exception as e:  # noqa: BLE001 — recorded
                result = {"outcome": "error", "exception": type(e).__name__}
    finally:
        module.DOMAIN, module.DOMAIN_OK = old
        if saved is None:
            os.environ.pop("GATE_MAP", None)
        else:
            os.environ["GATE_MAP"] = saved
        if case["file"] == "dir":
            os.rmdir(path)
        elif case["file"] is not None:
            os.remove(path)
    result["logs"] = out.getvalue().splitlines()
    return result


def generate_hosts_vectors():
    module = _load()
    hostnames = []
    for s in _host_corpus():
        norm = module.normalize_host(s)
        hostnames.append({"input": s, "valid": module.valid_hostname(s), "normalized": norm,
                          "normalized_valid": module.valid_hostname(norm)})

    core = []
    old = module.DOMAIN, module.DOMAIN_OK
    try:
        for d in ("example.com", "a.b", "team.example.org", "", "Example.com", "localhost", "example.com.",
                  "example.com\n", "-x.com"):
            module.DOMAIN, module.DOMAIN_OK = d, module.valid_hostname(d)
            core.append({"domain": d, "core": sorted(module.core_hosts()),
                         "gated": sorted(module.gated_core_hosts())})
    finally:
        module.DOMAIN, module.DOMAIN_OK = old

    tmp = tempfile.mkdtemp(prefix="oracle-hosts-")
    try:
        static = []
        for case in _map_cases():
            r = _run_static(module, case, tmp)
            static.append({"name": case["name"], "file": _latin1(case["file"]), "env": case["env"], **r})
        group = []
        for case in _group_cases():
            r = _run_group(module, case, tmp)
            group.append({"name": case["name"], "domain": case["domain"], "file": _latin1(case["file"]),
                          "env": case["env"], "policy": case["policy"], **r})
    finally:
        shutil.rmtree(tmp)

    return {
        "notes": [
            "hostnames: valid_hostname(input), normalize_host(input), valid_hostname(normalize_host(input)).",
            "core_hosts: core_hosts() / gated_core_hosts() with DOMAIN = domain, DOMAIN_OK = valid_hostname(domain).",
            "file: map.conf bytes as a latin-1 string (one char per byte); null = no file; \"dir\" = a directory.",
            "env: GATE_MAP (null = unset).",
            "static_maps: load_static_map(): pairs in dict order, repr(dict), stdout lines. outcome error = "
            "Python raised (exception type): Rust answers PolicyError::MapUnreadable.",
            "group_maps: build_group_map(json.loads(policy)): sorted pairs, stdout lines.",
        ],
        "hostnames": hostnames,
        "core_hosts": core,
        "static_maps": static,
        "group_maps": group,
    }
