"""The harness's generated scenarios (stdlib only), seeded by run.py's --seed
through scenarios.build(seed): add_all(corpus, seed) adds them to the
corpus and counts each family in coverage() as gen.<family> (total = the
cases the family can make, run = the ones this seed picked, skipped = the
rest, "over this run's cap"). Deterministic per seed (random.Random of a
string seed); another seed picks other cases, so successive CI runs walk
the whole space.

Families (each step on its own connection, Connection: close):
  gen.bodies     hostile JSON bodies on every JSON endpoint of the api and
                 local listeners: shapes, type confusion, case-folded and
                 escaped keys, duplicate keys, nesting depth around Go's
                 10000, sizes around each endpoint's limit (4096-byte
                 LimitReader, 64 KiB / 512 KiB MaxBytesReader), invalid
                 UTF-8 and escapes, trailing data, chunked framing;
  gen.csr        Task 12's CSR corpus through the real endpoints:
                 validate_csr.json as YubiKey issues against its LDAP
                 identity, gocompat's x509_csr.json as YubiKey issues and
                 node signs, x509_cert.json's certificates as the presented
                 certificate of a YubiKey renewal;
  gen.users      folded user names (Unicode case folding: the Kelvin sign,
                 long s, dotted / dotless i, sharp s, the Angstrom sign,
                 full width, homoglyphs, combining marks, Unicode spaces
                 TrimSpace cuts, NUL) on every endpoint taking a user name,
                 raw and \\u-escaped, plus folded landing hosts;
  gen.invite     query strings, cookies and form bodies on /invite/* (the
                 authorization request's parameters, the redemption
                 cookie, redeem bodies) and the token endpoint's forms,
                 with and without a live invite / cookie / code, and
                 hostile nonces that reach the id_token's claims;
  gen.cop        CrossOriginProtection header mixes: Origin x
                 Sec-Fetch-Site x Host on every method of every public
                 route, and on a live invite's redeem.

Every /invite/* step carries its own X-Forwarded-For address, so the
failure rate limit (20 a minute per address) never decides an answer
unless a step means it to. Caps (CAPS) keep a full run (corpus plus these)
under about 90 minutes in CI.
"""
import base64
import json
import random
import re
import sys
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scenarios as sc  # noqa: E402

GOCOMPAT_VECTORS = (HERE.parents[1] / "rust-shared" / "gocompat" / "tests" / "vectors",
                    HERE.parents[1] / "enroll" / "rust-vendor" / "gocompat" / "tests" / "vectors")
# Steps per family and run (about 2300 steps: ~15 minutes of a full run).
CAPS = {"bodies": 480, "csr": 640, "users": 320, "invite": 330, "cop": 520}
# Steps per generated scenario (one enroll start per side and scenario).
CHUNK = 120
GEN_SETTLE = 0.1


def rng_for(seed, family):
    return random.Random("enroll-diff-gen:%s:%s" % (seed, family))


def gvec(name):
    for d in GOCOMPAT_VECTORS:
        p = d / (name + ".json")
        if p.exists():
            return json.loads(p.read_text())
    raise FileNotFoundError(name)


def pick(rng, items, cap):
    """A seeded sample of at most cap items, in their original order."""
    if len(items) <= cap:
        return list(items)
    idx = sorted(rng.sample(range(len(items)), cap))
    return [items[i] for i in idx]


def lat(b):
    return b.decode("latin-1") if isinstance(b, (bytes, bytearray)) else b


def safe(text):
    """A generated request never carries the harness's placeholder syntax."""
    if "${" in re.sub(r"\$\{(?:FIX:[A-Z_]+|CAP:[a-z0-9_]+)\}", "", text):
        raise ValueError("a generated request with ${: %r" % text[:80])
    return text


def jstr(s):
    """s (str or bytes) as a JSON string literal the way a client sends it."""
    return sc.go_json_str(s.encode("utf-8", "surrogatepass") if isinstance(s, str) else s)


def obj(pairs):
    """A JSON object of [(key literal, value literal)] (both already JSON)."""
    return "{" + ",".join("%s:%s" % (k, v) for k, v in pairs) + "}"


def api_step(name, method, target, body, listener="api", auth=True, chunked=False, ctype="application/json",
             **kw):
    hdr = []
    if auth:
        hdr.append(["Authorization", sc.BEARER])
    if ctype:
        hdr.append(["Content-Type", ctype])
    return sc.step(name, listener, safe(sc.capi_bytes(method, target, hdr, lat(body), chunked=chunked)), **kw)


CAP_USE_RE = re.compile(r"\$\{CAP:([a-z0-9_]+)\}")


def cap_uses(step):
    """The capture names a step's request (everything but its own capture
    specs) fills in."""
    return set(CAP_USE_RE.findall(json.dumps({k: v for k, v in step.items() if k != "capture"})))


def cap_defs(step):
    return {c["as"] for c in step.get("capture") or []}


def chain_safe(part):
    """True when every ${CAP:...} a step of part uses was captured by an
    earlier step of part (captures never cross a scenario)."""
    have = set()
    for st in part:
        if not cap_uses(st) <= have:
            return False
        have |= cap_defs(st)
    return True


def chunks(steps, size=CHUNK):
    """steps cut into scenarios of at most size steps, only at chain
    boundaries: each chunk chain_safe and the next one starting with a
    step that uses no capture (a create → redeem → authorize → token chain
    is never split)."""
    out, s = [], 0
    while s < len(steps):
        for e in range(min(len(steps), s + size), s, -1):
            if (e == len(steps) or not cap_uses(steps[e])) and chain_safe(steps[s:e]):
                break
        else:
            raise ValueError("no chain-safe cut after step %d (%s)" % (s, steps[s].get("name")))
        out.append(steps[s:e])
        s = e
    return out


def chunked_scenarios(c, family, base, steps, world, settle=GEN_SETTLE):
    for i, part in enumerate(chunks(steps)):
        c.add(dict(world, name="gen:%s:%s#%d" % (family, base, i + 1), settle=settle, steps=part))


def world_flow():
    return {"clock": sc.vec("nodes")["now"], "env": sc.ORACLE_ENV, "vault": sc.script({}),
            "ldap": {"directory": sc.flow_directory()}, "keycloak": {"users": sc.flow_kc_users()}}


def ip_for(family, n):
    """The n-th step's own X-Forwarded-For address (198.18.0.0/15, a
    block per family)."""
    block = {"users": 0, "invite": 1, "cop": 2}[family]
    return "198.%d.%d.%d" % (18 + block // 2, (block % 2) * 128 + (n // 256) % 128, n % 256)


# ---------------------------------------------------------------- hostile bodies

# The JSON endpoints: (method, target, listener, cap, {field: kind}, a valid object).
ENDPOINTS = [
    ("POST", "/internal/invites", "api", 4096, {"username": "s", "ttl": "s", "landing": "s", "authenticator": "b"},
     [("username", '"alice"'), ("ttl", '"2h"')]),
    ("POST", "/internal/invites", "local", 4096, {"username": "s", "ttl": "s", "landing": "s", "authenticator": "b"},
     [("username", '"bob"'), ("ttl", '"1h"')]),
    ("POST", "/internal/browser-certificates", "api", 65536,
     {"user": "s", "days": "i", "max_days": "i", "max_active": "i"},
     [("user", '"alice"'), ("days", "5"), ("max_days", "30"), ("max_active", "3")]),
    ("POST", "/internal/yubikey-certificates", "api", 65536, {"user": "s", "csr": "s"},
     [("user", '"alice"'), ("csr", '"-----BEGIN CERTIFICATE REQUEST-----\\nMIIB\\n-----END CERTIFICATE REQUEST-----\\n"')]),
    ("POST", "/internal/yubikey-certificates/renew", "api", 65536, {"user": "s", "presented": "s", "csr": "s"},
     [("user", '"alice"'), ("presented", '"x"'), ("csr", '"y"')]),
    ("POST", "/internal/certificates/revoke", "api", 65536, {"user": "s", "serial": "s"},
     [("user", '"alice"'), ("serial", '"1a:2b:3c:4d"')]),
    ("POST", "/internal/nodes/sign", "api", 65536, {"role": "s", "common_name": "s", "csr": "s"},
     [("role", '"node-worker"'), ("common_name", '"w1.node.portcullis.internal"'), ("csr", '"x"')]),
    ("POST", "/internal/nodes/revoke", "api", 65536, {"serial": "s"}, [("serial", '"1a:2b:3c:4d"')]),
    ("PUT", "/internal/ssh-roles/web", "api", 512 << 10,
     {"principals": "a", "extensions": "s", "source_address": "a", "max_ttl_s": "i"},
     [("principals", '["u:alice@web"]'), ("extensions", '"permit-pty"'), ("source_address", "null"),
      ("max_ttl_s", "28800")]),
    ("POST", "/internal/ssh-certificates", "api", 65536,
     {"user": "s", "host_group": "s", "public_key": "s", "principals": "a", "valid_seconds": "i", "extensions": "a",
      "key_id": "s"},
     [("user", '"alice"'), ("host_group", '"web"'), ("public_key", '"ssh-ed25519 AAAA"'),
      ("principals", '["alice"]'), ("valid_seconds", "3600")]),
    ("POST", "/internal/ssh-host-certificates", "api", 65536,
     {"public_key": "s", "principals": "a", "host_group": "s", "host_id": "s"},
     [("public_key", '"ssh-ed25519 AAAA"'), ("principals", '["h1.web"]'), ("host_group", '"web"'),
      ("host_id", '"h1"')]),
]

SHAPES = ["", " ", "\r\n", "null", "true", "1", '"x"', "[]", "[{}]", "{}", "{", "}", "{,}", '{"', '{"user"',
          '{"user":}', '{"user":"alice",}', "{'user':'alice'}", '/*c*/{}', "{}//", "NaN", "\xef\xbb\xbf{}",
          "\x00{}", "{\x00}", '{"":""}', '{"\\u0000":1}', "[" * 3 + "]" * 3, '{"a":1}' * 2]
STR_CONFUSE = ["1", "-0", "true", "null", "[]", "{}", '["x"]', '{"a":"b"}', "1e999", '"\\ud800"', '"\\udc00\\ud800"',
               '"\\u0000"', '"\\x41"', '"\\u12"', '"\x01"', '"\x7f"', '"\xff"', '"\xc3"', '"\xc0\xaf"',
               '"\xed\xa0\x80"', '"\xf4\x90\x80\x80"', '"\xe2\x80\xa8"', '"a\\/b"', '"\\"\\\\"', '"\x80\x80"']
INT_CONFUSE = ['"5"', "5.0", "5e0", "0.5", "-0", "-1", "00", "05", "+5", ".5", "5.", "1e1", "1E+1", "0x10",
               "9223372036854775807", "9223372036854775808", "-9223372036854775808", "-9223372036854775809",
               "2147483648", "1e400", "true", "null", "[]", "{}", "Infinity", "-", "1_0", " 5 "]
BOOL_CONFUSE = ['"true"', "1", "0", "True", "TRUE", "nul", "null", "[]", "tru", "falsey"]
ARR_CONFUSE = ['"x"', "1", "{}", "[1]", "[null]", '[["x"]]', "[" + ",".join(['"p"'] * 300) + "]", '["\xff"]', "[,]",
               '["a",]']
TRAILERS = [" {}", "x", "\n", " \t\r\n", "{", "]", '"', "\x00", "null", "{}" * 3, "\n\n{}", " /", "\xef\xbb\xbf",
            ",", ":1"]
BAD_UTF8 = [b"\xff", b"\xc3", b"\xc3\x28", b"\xc0\xaf", b"\xe0\x80\xaf", b"\xed\xa0\x80", b"\xed\xbf\xbf",
            b"\xf4\x90\x80\x80", b"\xf8\x88\x80\x80\x80", b"\x80", b"\xfe\xff", b"\xef\xbf\xbe"]
KEY_FOLDS = [
    lambda k: k.upper(), lambda k: k.title(), lambda k: k[:1].upper() + k[1:],
    lambda k: k.replace("s", "\u017f"), lambda k: k.replace("k", "\u212a"), lambda k: k.replace("i", "\u0130"),
    lambda k: k.replace("i", "\u0131"), lambda k: k.replace("_", "-"), lambda k: " " + k, lambda k: k + "\u0000",
    lambda k: "".join("\\u%04x" % ord(ch) for ch in k), lambda k: k.replace("e", "\u0435"),
]


def body_cases(ep):
    """Every hostile body of one endpoint: [(case name, body bytes as latin-1 text, chunked)]."""
    method, target, listener, cap, fields, valid = ep
    out = []
    vpairs = [(jstr(k), v) for k, v in valid]
    base = obj(vpairs)
    out.append(("valid", base, False))
    out.append(("valid_chunked", base, True))
    for i, s in enumerate(SHAPES):
        out.append(("shape%d" % i, s, False))
    for k, kind in sorted(fields.items()):
        confuse = {"s": STR_CONFUSE, "i": INT_CONFUSE, "b": BOOL_CONFUSE, "a": ARR_CONFUSE}[kind]
        others = [(a, b) for a, b in vpairs if a != jstr(k)]
        for i, v in enumerate(confuse):
            out.append(("type_%s_%d" % (k, i), obj(others + [(jstr(k), v)]), False))
        val = dict(vpairs).get(jstr(k), '"x"' if kind == "s" else "1")
        for i, f in enumerate(KEY_FOLDS):
            fk = f(k)
            lit = '"%s"' % fk if fk.startswith("\\u") else jstr(fk)
            out.append(("fold_%s_%d" % (k, i), obj(others + [(lit, val)]), False))
        # Duplicates: the last one wins in Go; a folded duplicate too.
        out.append(("dup_%s" % k, obj(vpairs + [(jstr(k), '"zz"' if kind == "s" else "7")]), False))
        out.append(("dup_%s_first_bad" % k, obj([(jstr(k), "[]")] + vpairs), False))
        out.append(("dup_%s_folded" % k, obj(vpairs + [(jstr(k.upper()), '"zz"' if kind == "s" else "7")]), False))
        if kind == "s":
            for i, bad in enumerate(BAD_UTF8):
                out.append(("utf8_%s_%d" % (k, i), obj(others + [(jstr(k), '"a' + lat(bad) + 'b"')]), False))
    out.append(("unknown", obj(vpairs + [('"extra"', "1")]), False))
    out.append(("unknown_first", obj([('"extra"', "1")] + vpairs), False))
    out.append(("unknown_nested_deep", obj(vpairs + [('"extra"', "[" * 10001 + "]" * 10001)]), False))
    out.append(("key_bad_utf8", obj(vpairs + [('"\xff"', "1")]), False))
    for i, t in enumerate(TRAILERS):
        out.append(("trail%d" % i, base + t, False))
    out.append(("lead_ws", " \t\r\n" + base, False))
    # Nesting depth around Go's 10000 (in a known field's value and in an
    # unknown one), bounded by the endpoint's size.
    k0 = jstr(sorted(fields)[0])
    for d in (1, 2, 64, 512, 1000, 2000, 9998, 9999, 10000, 10001, 10002):
        if 2 * d + 40 > cap * 1.2:
            continue
        out.append(("depth_arr%d" % d, obj([(k0, "[" * d + "]" * d)]), False))
        out.append(("depth_obj%d" % d, '{"a":' * d + "1" + "}" * d, False))
    out.append(("depth_unclosed", obj([(k0, "[" * 5000)]), False))
    # Sizes around the endpoint's limit: whitespace and a long string.
    for delta in (-1, 0, 1, 2):
        n = cap + delta
        pad = n - len(base)
        if pad > 0:
            out.append(("size_ws%+d" % delta, base[:-1] + " " * pad + "}", False))
        first = [p for p in vpairs if p[1].startswith('"')]
        if first:
            fk, fv = first[0]
            rest = [p for p in vpairs if p[0] != fk]
            shell = obj(rest + [(fk, '""')])
            m = n - len(shell)
            if m > 0:
                out.append(("size_str%+d" % delta, obj(rest + [(fk, '"' + "a" * m + '"')]), False))
        out.append(("size_trail%+d" % delta, base + " " * max(0, n - len(base)), False))
    out.append(("size_ws_chunked+1", base[:-1] + " " * (cap + 1 - len(base)) + "}", True))
    out.append(("size_double", base[:-1] + " " * (2 * cap) + "}", False))
    # A whole object filling the limit, then data past it (the invites'
    # LimitReader reads no further).
    out.append(("limit_then_junk", base[:-1] + " " * max(0, cap - len(base)) + "}" + "junk", False))
    return out


def gen_bodies(c, seed):
    rng = rng_for(seed, "bodies")
    per = []
    for ep in ENDPOINTS:
        per.append((ep, body_cases(ep)))
    total = sum(len(x) for _, x in per)
    c.fam("gen.bodies", total)
    share = CAPS["bodies"] // len(per)
    ran = 0
    for ep, cases in per:
        method, target, listener, cap, fields, valid = ep
        chosen = pick(rng, cases, share)
        steps = []
        for name, body, chunked in chosen:
            steps.append(api_step(name, method, target, body, listener=listener, auth=listener != "local",
                                  chunked=chunked, timeout=15.0))
        ran += len(steps)
        base = "%s%s" % (listener, target.replace("/internal/", "/"))
        chunked_scenarios(c, "bodies", base, steps, world_flow())
    c.ran("gen.bodies", ran)
    if total > ran:
        c.skip("gen.bodies", "over this run's cap (another seed picks others)", total - ran)


# ---------------------------------------------------------------- the CSR corpus

def _yk(name):
    for s in sc.vec("yubikey")["scenarios"]:
        if s["name"] == name:
            return s
    raise KeyError(name)


def pem_of(der, label="CERTIFICATE REQUEST"):
    b = base64.b64encode(der).decode()
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label, "\n".join(b[i:i + 64] for i in range(0, len(b), 64)),
                                                          label)


def gen_csr(c, seed):
    rng = rng_for(seed, "csr")
    vcsr = sc.vec("validate_csr")["cases"]
    xcsr = gvec("x509_csr")["cases"]
    xcert = gvec("x509_cert")["certs"]
    total = len(vcsr) + 2 * len(xcsr) + len(xcert)
    c.fam("gen.csr", total)
    cap = CAPS["csr"]
    n_v, n_x, n_n = cap * 3 // 8, cap * 2 // 8, cap // 8
    n_c = cap - n_v - n_x - n_n
    issue, renew = _yk("issue_ok"), _yk("renew_ok")
    hdr = [["Authorization", sc.BEARER], ["Content-Type", "application/json"]]
    # validateCSR's corpus as YubiKey issues, the LDAP email per case.
    steps = []
    for i, ce in enumerate(pick(rng, vcsr, n_v)):
        user = ce["user"]
        body = '{"user":%s,"csr":%s}' % (jstr(user), sc.go_json_str(sc.unhex(ce["pem"])))
        s = sc.step("v_" + ce["name"], "api", safe(sc.capi_bytes("POST", "/internal/yubikey-certificates", hdr,
                                                                  body)))
        if user:
            s["ldap"] = {"directory": sc.directory({user: (ce["email"], "", "")})}
        steps.append(s)
    chunked_scenarios(c, "csr", "validate_csr", steps,
                      {"clock": sc.vec("yubikey")["now"], "env": sc.ORACLE_ENV, "vault": sc.script(issue["answers"]),
                       "ldap": {"directory": sc.YK_DIR}}, settle=0.15)
    ran = len(steps)
    # gocompat's x509_csr corpus: YubiKey issues for alice (its subjects are
    # mostly CN=alice) and node signs on node-worker.
    steps = []
    for ce in pick(rng, xcsr, n_x):
        body = '{"user":"alice","csr":%s}' % sc.go_json_str(pem_of(sc.unhex(ce["der"])).encode())
        steps.append(sc.step("x_" + ce["name"], "api", safe(sc.capi_bytes("POST", "/internal/yubikey-certificates",
                                                                           hdr, body))))
    chunked_scenarios(c, "csr", "x509_csr_issue", steps,
                      {"clock": sc.vec("yubikey")["now"], "env": sc.ORACLE_ENV, "vault": sc.script(issue["answers"]),
                       "ldap": {"directory": sc.YK_DIR}}, settle=0.15)
    ran += len(steps)
    steps = []
    nadm = [["Authorization", "Bearer ${FIX:NODEADM_SECRET}"], ["Content-Type", "application/json"]]
    for ce in pick(rng, xcsr, n_n):
        body = '{"role":"node-worker","common_name":"alice","csr":%s}' % sc.go_json_str(
            pem_of(sc.unhex(ce["der"])).encode())
        steps.append(sc.step("n_" + ce["name"], "api", safe(sc.capi_bytes("POST", "/internal/nodes/sign", hdr, body))))
        if len(steps) % 2 == 0:
            body2 = '{"role":"node-nodeadm","common_name":"nodeadm","csr":%s}' % sc.go_json_str(
                pem_of(sc.unhex(ce["der"])).encode())
            steps[-1] = sc.step("n_" + ce["name"], "api", safe(sc.capi_bytes("POST", "/internal/nodes/sign", nadm,
                                                                              body2)))
    chunked_scenarios(c, "csr", "x509_csr_node", steps,
                      {"clock": sc.vec("nodes")["now"], "env": sc.ORACLE_ENV, "vault": sc.script({})}, settle=0.15)
    ran += len(steps)
    # x509_cert's certificates as the presented certificate of a renewal.
    steps = []
    rbody = json.loads(sc.unhex(renew["body"]))
    for i, ce in enumerate(pick(rng, xcert, n_c)):
        body = '{"user":"alice","presented":%s,"csr":%s}' % (
            sc.go_json_str(pem_of(sc.unhex(ce["der"]), "CERTIFICATE").encode()), jstr(rbody["csr"]))
        steps.append(sc.step("c_%d" % i, "api", safe(sc.capi_bytes("POST", "/internal/yubikey-certificates/renew",
                                                                    hdr, body))))
    chunked_scenarios(c, "csr", "x509_cert_renew", steps,
                      {"clock": sc.vec("yubikey")["now"], "env": sc.ORACLE_ENV, "vault": sc.script(renew["answers"]),
                       "ldap": {"directory": sc.YK_DIR}}, settle=0.15)
    ran += len(steps)
    c.ran("gen.csr", ran)
    if total > ran:
        c.skip("gen.csr", "over this run's cap (another seed picks others)", total - ran)


# ---------------------------------------------------------------- folded user names

BASE_USERS = ["admin", "portcullis-hub", "portcullis-readiness-none", "portcullis-x", "alice", "bob", "carol",
              "a_b", "kirk", "isaac", "jess"]
USER_FOLDS = [
    ("upper", lambda u: u.upper()), ("title", lambda u: u.title()),
    ("kelvin", lambda u: u.replace("k", "\u212a")), ("long_s", lambda u: u.replace("s", "\u017f")),
    ("dotted_I", lambda u: u.replace("i", "\u0130")), ("dotless_i", lambda u: u.replace("i", "\u0131")),
    ("sharp_s", lambda u: u.replace("ss", "\u00df").replace("s", "\u00df")),
    ("angstrom", lambda u: u.replace("a", "\u212b")), ("a_ring", lambda u: u.replace("a", "\u00e5")),
    ("fullwidth", lambda u: "".join(chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~" else ch for ch in u)),
    ("cyrillic_a", lambda u: u.replace("a", "\u0430")), ("greek_o", lambda u: u.replace("o", "\u03bf")),
    ("combining_dot", lambda u: u.replace("i", "i\u0307")), ("zwsp", lambda u: u[:1] + "\u200b" + u[1:]),
    ("soft_hyphen", lambda u: u[:1] + "\u00ad" + u[1:]), ("nbsp_around", lambda u: "\u00a0" + u + "\u00a0"),
    ("nel_around", lambda u: "\u0085" + u + "\u2003"), ("tab_around", lambda u: "\t" + u + "\n"),
    ("nul_end", lambda u: u + "\u0000"), ("ligature_ff", lambda u: u.replace("ff", "\ufb00")),
    ("kelvin_upper", lambda u: u.upper().replace("K", "\u212a")), ("long_s_upper", lambda u: u.upper().replace(
        "S", "\u017f")), ("micro", lambda u: u.replace("m", "\u00b5")), ("turkish_upper", lambda u: u.upper().replace(
            "I", "\u0130")),
]
# (endpoint, listener, body template with {u} = the name's JSON literal)
USER_SITES = [
    ("/internal/certificates/revoke", "api", '{"user":{u},"serial":"1a:2b:3c:4d"}'),
    ("/internal/browser-certificates", "api", '{"user":{u},"days":5,"max_days":30,"max_active":3}'),
    ("/internal/yubikey-certificates", "api", '{"user":{u},"csr":"x"}'),
    ("/internal/invites", "api", '{"username":{u},"ttl":"1h"}'),
    ("/internal/invites", "local", '{"username":{u},"ttl":"1h"}'),
    ("/internal/ssh-certificates", "api",
     '{"user":{u},"host_group":"web","public_key":"ssh-ed25519 AAAA","principals":["x"],"valid_seconds":60}'),
]
FOLDED_LANDINGS = ["https://\u0130.example.org/", "https://w\u0130ki.example.org/", "https://WIKI.EXAMPLE.ORG/",
                   "https://\u212aeep.example.org/", "https://wiki.example.\u043erg/", "https://wiki.example.org\u3002/",
                   "https://wiki\uff0eexample.org/", "https://xn--wiki-.example.org/", "https://wiki.EXAMPLE.org./",
                   "https://example.org\u0130/", "https://wi\u017fki.example.org/", "https://\u0131.example.org/"]


def gen_users(c, seed):
    rng = rng_for(seed, "users")
    cases = []
    for u in BASE_USERS:
        variants = [("plain", u)] + [(n, f(u)) for n, f in USER_FOLDS]
        seen = set()
        for vn, v in variants:
            if v in seen or (vn != "plain" and v == u):
                continue
            seen.add(v)
            for esc in (False, True):
                lit = jstr(v) if not esc else '"' + "".join("\\u%04x" % ord(ch) if ord(ch) < 0x10000 else ch
                                                             for ch in v) + '"'
                for target, listener, tmpl in USER_SITES:
                    cases.append(("%s_%s_%s_%s%s" % (u, vn, listener, target.rsplit("/", 1)[1], "_esc" if esc else ""),
                                  target, listener, tmpl.replace("{u}", lit)))
    for i, land in enumerate(FOLDED_LANDINGS):
        for listener in ("api", "local"):
            cases.append(("landing%d_%s" % (i, listener), "/internal/invites", listener,
                          '{"username":"alice","landing":%s}' % jstr(land)))
    c.fam("gen.users", len(cases))
    chosen = pick(rng, cases, CAPS["users"])
    steps = [api_step(n, "POST", t, b, listener=lst, auth=lst != "local") for n, t, lst, b in chosen]
    chunked_scenarios(c, "users", "names", steps, world_flow(), settle=0.15)
    c.ran("gen.users", len(steps))
    if len(cases) > len(steps):
        c.skip("gen.users", "over this run's cap (another seed picks others)", len(cases) - len(steps))


# ---------------------------------------------------------------- /invite/*: queries, cookies, forms

def authz_params():
    v = sc.flow_vars()
    return [("client_id", "keycloak"), ("code_challenge", v["{challenge}"]), ("code_challenge_method", "S256"),
            ("nonce", "n0"), ("redirect_uri", urllib.parse.unquote(v["{redirect}"])), ("response_type", "code"),
            ("scope", "openid"), ("state", "st")]


def q(params, raw=None):
    return raw if raw is not None else urllib.parse.urlencode(params, quote_via=urllib.parse.quote)


def query_cases():
    """[(name, query string)] for GET /invite/authorize."""
    p = authz_params()
    out = [("valid", q(p))]
    for i, (k, _) in enumerate(p):
        out.append(("drop_%s" % k, q([x for x in p if x[0] != k])))
        out.append(("empty_%s" % k, q([(a, "" if a == k else b) for a, b in p])))
        out.append(("dup_%s_bad_second" % k, q(p + [(k, "bad")])))
        out.append(("dup_%s_bad_first" % k, q([(k, "bad")] + p)))
        out.append(("upper_%s" % k, q([(a.upper() if a == k else a, b) for a, b in p])))
        out.append(("semicolon_%s" % k, q(p).replace("&" + k + "=", ";" + k + "=")))
    base = q(p)
    for name, tail in (("pct_bad", "&x=%zz"), ("pct_cut", "&x=%"), ("pct_one", "&x=%2"), ("nul", "&x=%00"),
                       ("ff", "&x=%ff"), ("plus", "&state=a+b"), ("hash", "#frag"), ("amp_amp", "&&"),
                       ("eq_only", "&="), ("long", "&x=" + "a" * 8000), ("semicolon", ";x=1"),
                       ("many", "&" + "&".join("p%d=1" % i for i in range(10001))),
                       ("raw_space", "&x=a b"), ("raw_utf8", "&x=\xc3\xa9"), ("raw_ff", "&x=\xff"),
                       ("cr", "&x=%0d%0a"), ("unicode_key", "&cl\u0131ent_id=keycloak".encode().decode("latin-1"))):
        out.append((name, base + tail))
    out.append(("state_nul", q([(a, "s\x00t" if a == "state" else b) for a, b in p])))
    out.append(("method_plain", q([(a, "plain" if a == "code_challenge_method" else b) for a, b in p])))
    out.append(("method_lower", q([(a, "s256" if a == "code_challenge_method" else b) for a, b in p])))
    out.append(("redirect_slash", q([(a, b + "/" if a == "redirect_uri" else b) for a, b in p])))
    out.append(("redirect_upper", q([(a, b.upper() if a == "redirect_uri" else b) for a, b in p])))
    out.append(("client_case", q([(a, "Keycloak" if a == "client_id" else b) for a, b in p])))
    out.append(("type_token", q([(a, "token" if a == "response_type" else b) for a, b in p])))
    return out


COOKIE_CASES = [
    ("none", None), ("empty", "portcullis_invite="), ("bogus", "portcullis_invite=bogus"),
    ("quoted_bogus", 'portcullis_invite="bogus"'), ("case_name", "Portcullis_invite=x"),
    ("two", "portcullis_invite=a; portcullis_invite=b"), ("semis", ";;portcullis_invite=x;;"),
    ("space_name", " portcullis_invite = x"), ("bad_bytes", "portcullis_invite=\x01\x7f"),
    ("utf8", "portcullis_invite=\xc3\xa9"), ("long", "portcullis_invite=" + "A" * 6000),
    ("comma", "portcullis_invite=a,b"), ("other_only", "session=x; a=b"), ("eq_in_value", "portcullis_invite=a=b"),
    ("no_eq", "portcullis_invite"), ("tab", "portcullis_invite=\tx"),
]
# Valid-cookie variants: {c} = the redemption cookie.
LIVE_COOKIE_CASES = [
    ("exact", "portcullis_invite={c}"), ("quoted", 'portcullis_invite="{c}"'),
    ("after_bogus", "portcullis_invite=bogus; portcullis_invite={c}"),
    ("before_bogus", "portcullis_invite={c}; portcullis_invite=bogus"), ("with_others", "a=1; portcullis_invite={c}; b=2"),
    ("trailing_semi", "portcullis_invite={c};"), ("space_before", "portcullis_invite= {c}"),
    ("case_name", "Portcullis_invite={c}"), ("two_headers", None),
]
FORM_BODIES = [
    ("empty", "", "application/x-www-form-urlencoded"), ("form", "a=b&c=d", "application/x-www-form-urlencoded"),
    ("junk", "\x00\xff\xfe", "application/octet-stream"), ("json", '{"x":1}', "application/json"),
    ("big", "a=" + "b" * 70000, "application/x-www-form-urlencoded"),
    ("multipart", "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n", "multipart/form-data; boundary=b"),
    ("pct_bad", "a=%zz", "application/x-www-form-urlencoded"), ("no_ctype", "a=b", None),
]


def token_form(code="${CAP:code}", **over):
    v = sc.flow_vars()
    f = [("client_id", "keycloak"), ("client_secret", "${FIX:CLIENT_SECRET}"), ("code", code),
         ("code_verifier", sc.FLOW_VERIFIER), ("grant_type", "authorization_code"),
         ("redirect_uri", urllib.parse.unquote(v["{redirect}"]))]
    out = []
    for k, val in f:
        if k in over:
            if over[k] is None:
                continue
            val = over[k]
        out.append((k, val))
    return "&".join("%s=%s" % (k, val if val.startswith("${") else urllib.parse.quote(val, safe="")) for k, val in out)


TOKEN_CASES = [
    ("valid", token_form(), "application/x-www-form-urlencoded", None),
    ("no_secret", token_form(client_secret=None), "application/x-www-form-urlencoded", None),
    ("wrong_secret", token_form(client_secret="nope"), "application/x-www-form-urlencoded", None),
    ("cut_secret", token_form(client_secret="${FIX:CLIENT_SECRET_CUT}"), "application/x-www-form-urlencoded", None),
    ("wrong_client", token_form(client_id="Keycloak"), "application/x-www-form-urlencoded", None),
    ("grant_case", token_form(grant_type="Authorization_Code"), "application/x-www-form-urlencoded", None),
    ("no_grant", token_form(grant_type=None), "application/x-www-form-urlencoded", None),
    ("bad_verifier", token_form(code_verifier="x" * 43), "application/x-www-form-urlencoded", None),
    ("redirect_slash", token_form(redirect_uri=urllib.parse.unquote(sc.flow_vars()["{redirect}"]) + "/"),
     "application/x-www-form-urlencoded", None),
    ("json_ctype", token_form(), "application/json", None),
    ("no_ctype", token_form(), None, None),
    ("ctype_charset", token_form(), "application/x-www-form-urlencoded; charset=utf-8", None),
    ("dup_code_bad_first", "code=bogus&" + token_form(), "application/x-www-form-urlencoded", None),
    ("semicolon", token_form().replace("&grant_type", ";grant_type"), "application/x-www-form-urlencoded", None),
    # Basic credentials: never the fixture secret (a request template must
    # name a secret by its placeholder, and Basic carries it base64'd).
    ("basic_wrong", token_form(client_id=None, client_secret=None), "application/x-www-form-urlencoded", "basic"),
    ("basic_over_form", token_form(), "application/x-www-form-urlencoded", "basic"),
    ("basic_bad_b64", token_form(client_id=None, client_secret=None), "application/x-www-form-urlencoded",
     "basic_bad"),
    ("pct_bad", token_form() + "&x=%zz", "application/x-www-form-urlencoded", None),
    ("query_only", None, "application/x-www-form-urlencoded", None),
]
NONCES = ["<>&", "\u2028\u2029", '"\\', "\x01\x1f", "\u00e9\u00ff", "%ff%fe", "n" * 2000, "", "a b+c", "\U0001f600"]


def gen_invite(c, seed):
    rng = rng_for(seed, "invite")
    cases = []  # (kind, name, data): turned into steps below
    for n, qs in query_cases():
        cases.append(("query", n, qs))
    for n, ck in COOKIE_CASES:
        cases.append(("cookie", n, ck))
    for n, ck in LIVE_COOKIE_CASES:
        cases.append(("live_cookie", n, ck))
    for n, b, ct in FORM_BODIES:
        cases.append(("redeem_body", n, (b, ct)))
        cases.append(("live_redeem_body", n, (b, ct)))
    for n, f, ct, auth in TOKEN_CASES:
        cases.append(("token", n, (f, ct, auth)))
        cases.append(("live_token", n, (f, ct, auth)))
    for i, nonce in enumerate(NONCES):
        cases.append(("nonce", "nonce%d" % i, nonce))
    for n, qs in query_cases():
        cases.append(("live_query", n, qs))
    # The live cases cost a create + redeem (+ authorize) first: counted by steps.
    c.fam("gen.invite", len(cases))
    ipn = [0]

    def xff():
        ipn[0] += 1
        return ["X-Forwarded-For", ip_for("invite", ipn[0])]
    same = ["Sec-Fetch-Site", "same-origin"]
    authz = "/invite/authorize?" + q(authz_params())

    def create(name):
        return api_step(name + "_create", "POST", "/internal/invites", '{"username":"alice","ttl":"2h"}',
                        capture=sc.CAPTURES["tok"])

    def redeem(name, body="", ctype=None):
        hdr = [same, xff()] + ([["Content-Type", ctype]] if ctype else [])
        return sc.step(name + "_redeem", "public", safe(sc.capi_bytes("POST", "/invite/${CAP:tok}", hdr, body)),
                       capture=sc.CAPTURES["cookie"])

    def authorize(name, target=authz, cookie="portcullis_invite=${CAP:cookie}"):
        hdr = [xff()] + ([["Cookie", cookie]] if cookie is not None else [])
        return sc.step(name + "_authorize", "public", safe(sc.capi_bytes("GET", target, hdr)),
                       capture=sc.CAPTURES["code"])

    def token(name, form, ctype="application/x-www-form-urlencoded", auth=None):
        hdr = ([["Content-Type", ctype]] if ctype else [])
        if auth == "basic":
            hdr.append(["Authorization", "Basic " + base64.b64encode(b"keycloak:not-the-secret").decode()])
        elif auth == "basic_bad":
            hdr.append(["Authorization", "Basic a2V5Y2xvYWs6%%%"])
        target = "/oidc/token"
        body = form
        if form is None:
            target, body = "/oidc/token?" + token_form(), ""
        r = sc.step(name + "_token", "oidc", sc.capi_bytes("POST", target, hdr, body))
        return r
    steps = []
    budget = CAPS["invite"]
    # Shuffled with the family's rng before the budget cut: another seed
    # runs other cases.
    order = list(cases)
    rng.shuffle(order)
    for kind, name, data in order:
        if len(steps) >= budget:
            break
        nm = "%s_%s" % (kind, name)
        if kind == "query":
            steps.append(authorize(nm, "/invite/authorize?" + data, cookie="portcullis_invite=bogus"))
        elif kind == "live_query":
            steps += [create(nm), redeem(nm), authorize(nm, "/invite/authorize?" + data)]
        elif kind == "cookie":
            steps.append(authorize(nm, cookie=data))
        elif kind == "live_cookie":
            seq = [create(nm), redeem(nm)]
            if data is None:
                a = authorize(nm, cookie="portcullis_invite=bogus")
                a["request"]["raw"] = a["request"]["raw"].replace(
                    "Cookie: portcullis_invite=bogus\r\n",
                    "Cookie: portcullis_invite=bogus\r\nCookie: portcullis_invite=${CAP:cookie}\r\n")
                seq.append(a)
            else:
                seq.append(authorize(nm, cookie=data.replace("{c}", "${CAP:cookie}")))
            steps += seq
        elif kind == "redeem_body":
            b, ct = data
            hdr = [same, xff()] + ([["Content-Type", ct]] if ct else [])
            steps.append(sc.step(nm, "public", safe(sc.capi_bytes("POST", sc.BOGUS, hdr, b))))
        elif kind == "live_redeem_body":
            b, ct = data
            steps += [create(nm), redeem(nm, b, ct)]
        elif kind == "token":
            f, ct, auth = data
            steps.append(token(nm, (f or "").replace("${CAP:code}", "bogus-code") if f else None, ct, auth))
        elif kind == "live_token":
            f, ct, auth = data
            steps += [create(nm), redeem(nm), authorize(nm), token(nm, f, ct, auth)]
        elif kind == "nonce":
            p = [(a, data if a == "nonce" else b) for a, b in authz_params()]
            steps += [create(nm), redeem(nm), authorize(nm, "/invite/authorize?" + q(p)),
                      token(nm, token_form())]
    ran_cases = sum(1 for s in steps if not s["name"].endswith(("_create", "_redeem")) or s["name"].startswith(
        ("redeem_body", "live_redeem_body")))
    chunked_scenarios(c, "invite", "http", steps, world_flow(), settle=0.15)
    c.ran("gen.invite", min(ran_cases, len(cases)))
    if len(cases) > ran_cases:
        c.skip("gen.invite", "over this run's cap (another seed picks others)", len(cases) - ran_cases)


# ---------------------------------------------------------------- CrossOriginProtection mixes

ORIGINS = [None, "https://enroll.example.org", "http://enroll.example.org", "https://enroll.example.org:443",
           "https://enroll.example.org:8443", "https://ENROLL.example.org", "https://enroll.example.org/",
           "https://evil.example", "null", "", "enroll.example.org", "https://auth.example.org", "two"]
SEC_FETCH = [None, "same-origin", "same-site", "cross-site", "none", "Same-Origin", "", "same-origin, cross-site",
             "two"]
HOSTS = ["enroll.example.org", "enroll.example.org:443", "ENROLL.EXAMPLE.ORG", "evil.example",
         "enroll.example.org:8443", ""]
METHODS = ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "post", "CONNECT", "TRACE"]
PUBLIC_TARGETS = ["/healthz", sc.BOGUS, "/invite/authorize?client_id=keycloak", "/elsewhere", "*"]


def cop_request(method, target, origin, sfs, host, extra=()):
    r = "%s %s HTTP/1.1\r\n" % (method, target)
    r += "Host: %s\r\n" % host
    r += "Connection: close\r\n"
    if origin == "two":
        r += "Origin: https://enroll.example.org\r\nOrigin: https://evil.example\r\n"
    elif origin is not None:
        r += "Origin: %s\r\n" % origin
    if sfs == "two":
        r += "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\n"
    elif sfs is not None:
        r += "Sec-Fetch-Site: %s\r\n" % sfs
    for k, v in extra:
        r += "%s: %s\r\n" % (k, v)
    if method.upper() in ("POST", "PUT", "PATCH"):
        r += "Content-Length: 0\r\n"
    return r + "\r\n"


def gen_cop(c, seed):
    rng = rng_for(seed, "cop")
    combos = [(m, t, o, s, h) for m in METHODS for t in PUBLIC_TARGETS for o in ORIGINS for s in SEC_FETCH
              for h in HOSTS]
    c.fam("gen.cop", len(combos) + 24)
    unsafe = [x for x in combos if x[0] not in ("GET", "HEAD", "OPTIONS")]
    safe_m = [x for x in combos if x[0] in ("GET", "HEAD", "OPTIONS")]
    cap = CAPS["cop"] - 24
    chosen = pick(rng, unsafe, cap * 3 // 4) + pick(rng, safe_m, cap - cap * 3 // 4)
    rng.shuffle(chosen)
    steps = []
    for i, (m, t, o, s, h) in enumerate(chosen):
        if t == "*" and m != "OPTIONS":
            t = "/healthz"
        raw = cop_request(m, t, o, s, h, [("X-Forwarded-For", ip_for("cop", i + 1))])
        st = sc.step("%d_%s_%s" % (i, m, t.split("?")[0].replace("/", "_")[:20]), "public", safe(raw))
        st["request"]["method"] = m  # run.py reads a HEAD answer without its body
        steps.append(st)
    chunked_scenarios(c, "cop", "mixes", steps, world_flow(), settle=sc.FAST)
    # A live invite's redeem under each mix: the first mix that passes the
    # protection redeems it (Keycloak's action), the later ones see it used.
    live = []
    mixes = pick(rng, [(o, s, h) for o in ORIGINS for s in SEC_FETCH for h in HOSTS[:3]], 12)
    for i, (o, s, h) in enumerate(mixes):
        live.append(api_step("live%d_create" % i, "POST", "/internal/invites", '{"username":"alice","ttl":"2h"}',
                             capture=sc.CAPTURES["tok"]))
        raw = cop_request("POST", "/invite/${CAP:tok}", o, s, h, [("X-Forwarded-For", ip_for("cop", 60000 + i))])
        live.append(sc.step("live%d_redeem" % i, "public", raw))
    c.add(dict(world_flow(), name="gen:cop:live#1", settle=0.15, steps=live))
    ran = len(steps) + len(live) // 2
    c.ran("gen.cop", ran)
    c.skip("gen.cop", "over this run's cap (another seed picks others)", len(combos) + 24 - ran)


def add_all(c, seed):
    gen_bodies(c, seed)
    gen_csr(c, seed)
    gen_users(c, seed)
    gen_invite(c, seed)
    gen_cop(c, seed)


def counts(seed):
    """{family: steps} of this seed's generated scenarios."""
    c = sc.Corpus()
    add_all(c, seed)
    out = {}
    for s in c.out:
        fam = s["name"].split(":")[1]
        out[fam] = out.get(fam, 0) + len(s["steps"])
    return out, c


if __name__ == "__main__":
    seed = sys.argv[1] if len(sys.argv) > 1 else "1"
    out, c = counts(seed)
    print("seed %s: %d generated scenarios, steps %s (total %d)" % (seed, len(c.out), json.dumps(out, sort_keys=True),
                                                                    sum(out.values())))
    for fam, cv in sorted(c.cov.items()):
        print("%-12s total %6d run %5d skipped %s" % (fam, cv["total"], cv["run"], json.dumps(cv["skipped"])))
