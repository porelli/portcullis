"""The harness's scenarios (stdlib only): scenarios(seed) -> [scenario],
coverage(seed) -> {family: {total, run, skipped: {reason: n}}}.

A scenario:
  name      unique;
  clock     RFC 3339 (both sides' clock file) or "live" (the real time
            when the scenario starts, the same for both sides);
  env       extra env over fixtures.env_for (None removes a variable);
  files     extra fixture files over fixtures.write_fixture_files (None
            removes one);
  settle    the quiet window after each step (s, default run.py's);
  vault     {"mode": "script", "answers": {"<METHOD> <URI>": [{status,
            body (hex)} | {"hang": true}]}, "faults": [...]} | {"mode":
            "proxy"} (each side's own real dev Vault: needs
            --vault-<side>[-dir]) | {"mode": "down"};
  ldap      {"directory": <fake_ldap directory, JSON form> | None, "down": bool};
  keycloak  {"mode": ..., "users": ..., "expires_in": ...};
  steps     [{name, listener (public / api / oidc / local), request:
            {method, target, headers: [[k, v]], body, host, close, cl} or
            {raw, cl_verbatim}} or {name, cli: [args]} (`enroll invite
            <args>` against that side's running server), optional clock
            ("+<s>", "+<n>ns" or RFC 3339), vault / ldap / keycloak
            reconfiguration before the step, capture: [{as, kind, once}]].
Templates: ${FIX:NAME} = a fixture secret, ${KIND<n>} = this side's bound
value, ${CAP:name} = a captured one (run.py's D3 binding).

The corpus: every request-level case of the Go oracle's vector families
(enroll/tests/vectors/*.json, made by enroll/oracle_*_test.go), replayed
over HTTP against both real binaries, plus the four whole flows against
each side's own real dev Vault. The vectors' bearers are swapped for the
fixture secrets (raw requests keep their bytes otherwise; run.py fixes a
raw Content-Length after the substitution). Cases that exist only in the
oracle's process (an unwired operation, a stubbed operation or user
lookup, a 300 ms in-process timeout, a remote address other than the
harness's loopback socket, function-level vectors) are skipped and
counted by coverage() with the reason. Then generators.py's seeded
families (gen:*), capped per run; their coverage families are gen.<name>.
"""
import binascii
import hashlib
import base64
import json
import sys
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fixtures as fx  # noqa: E402

VECTORS = HERE.parents[1] / "enroll" / "tests" / "vectors"
BEARER = "Bearer ${FIX:API_SECRET}"
# The vectors' own secrets (oracle test values, no secrets).
VEC_API = "0123456789abcdef0123456789abcdef-api"
VEC_NODEADM = "fedcba9876543210fedcba9876543210-nodeadm"
HOST = "enroll." + fx.DOMAIN
# testInvites' protected groups (protectedGroupSet("ops_root", "/nonexistent")).
ORACLE_ENV = {"INVITE_PROTECTED_GROUPS": "ops_root", "GATE_MAP_FILE": "/nonexistent/enroll-diff/map.conf"}
# Pure refusals without side effects: a shorter quiet window (their log
# lines are written before the answer).
FAST = 0.06
CAPI_NEXT = "GET /next HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n"

_vec_cache = {}


def vec(name):
    if name not in _vec_cache:
        _vec_cache[name] = json.loads((VECTORS / (name + ".json")).read_text())
    return _vec_cache[name]


def unhex(s):
    return binascii.unhexlify(s) if s else b""


def hexed(b):
    return binascii.hexlify(b if isinstance(b, bytes) else b.encode()).decode()


def lat(b):
    return b.decode("latin-1") if isinstance(b, (bytes, bytearray)) else b


def swap(text):
    """A vector request (latin-1 text) with the vectors' bearers swapped
    for the fixture secrets (a bearer less its last byte too)."""
    text = lat(text)
    for vs, name in ((VEC_API, "API_SECRET"), (VEC_NODEADM, "NODEADM_SECRET")):
        text = text.replace(vs, "${FIX:%s}" % name)
        text = text.replace(vs[:-1], "${FIX:%s_CUT}" % name)
    for left in ("0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"):
        if left in text:
            raise ValueError("a vector secret left in a request: %r" % text[:200])
    return text


def capi_bytes(method, target, headers, body=b"", keep_alive=False, chunked=False, host=HOST):
    """The oracle's capiReq.bytes() as a raw template (latin-1 text)."""
    body = lat(body)
    r = "%s %s HTTP/1.1\r\nHost: %s\r\n" % (method, target, host)
    if not keep_alive:
        r += "Connection: close\r\n"
    for k, v in headers:
        r += "%s: %s\r\n" % (k, v)
    if chunked:
        r += "Transfer-Encoding: chunked\r\n\r\n"
        if body:
            r += "%x\r\n%s\r\n" % (len(body), body)
        r += "0\r\n\r\n"
    else:
        if body or method == "POST":
            r += "Content-Length: %d\r\n" % len(body)
        r += "\r\n" + body
    if keep_alive:
        r += CAPI_NEXT
    return r


def go_json_str(b):
    """b (bytes) as a JSON string the way a client would send it: Go's
    escapes for <, >, &, U+2028/9, control bytes as \\u00XX, every other
    byte as is (invalid UTF-8 included: the server's decoder decides)."""
    b = b if isinstance(b, bytes) else b.encode("utf-8", "surrogateescape")
    out = ['"']
    for c in b:
        ch = chr(c)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif c < 0x20 or ch in "<>&":
            out.append("\\u%04x" % c)
        else:
            out.append(ch)
    s = "".join(out) + '"'
    return s.replace("\xe2\x80\xa8", "\\u2028").replace("\xe2\x80\xa9", "\\u2029")


def step(name, listener, raw, **kw):
    d = {"name": name, "listener": listener, "request": {"raw": raw}}
    d.update(kw)
    return d


def answers(amap, extra=None):
    """Vector answers ("<METHOD> <URI>" -> answer or [answers]) as the fake
    Vault's script; "HANG" never answers."""
    out = {}
    for k, v in (amap or {}).items():
        lst = v if isinstance(v, list) else [v]
        out[k] = [{"hang": True} if unhex(a.get("body", "")) == b"HANG" else
                  {"status": a["status"], "body": a.get("body", "")} for a in lst]
    for k, v in (extra or {}).items():
        out.setdefault(k, v)
    return out


def login_ok():
    return vec("nodes")["scenarios"][0]["answers"]["PUT /v1/auth/approle/login"]


LOGIN = "PUT /v1/auth/approle/login"


def script(amap, extra=None):
    a = answers(amap, extra)
    a.setdefault(LOGIN, login_ok())
    return {"mode": "script", "answers": a}


def directory(people, groups=None, errors=None):
    return {"people": {u: list(v) for u, v in people.items()}, "groups": groups or {}, "errors": errors or []}


# ykUsers: alice, bob, a_b (<u>@example.org); "ldapdown" fails.
YK_DIR = directory({u: (u + "@example.org", "", "") for u in ("alice", "bob", "a_b")})
# testInvites' users and groups: carol an lldap_admin, dave's groups fail.
FLOW_USERS = ("alice", "admin", "bob", "carol", "dave", "portcullis-hub")


def flow_directory(groups_override=None):
    people = {u: (u + "@example.org", "", "") for u in FLOW_USERS}
    member = {}
    errors = []
    for u in FLOW_USERS:
        if groups_override is not None and u in groups_override:
            gs = groups_override[u]
        elif u == "carol":
            gs = ["users_wiki", "lldap_admin"]
        elif u == "dave":
            errors.append(u)
            continue
        else:
            gs = ["users_wiki"]
        for g in gs:
            member.setdefault(g, []).append(u)
    return directory(people, member, errors)


def flow_kc_users():
    return {u: {"id": "22222222-bbbb-4bbb-8bbb-%012d" % (i + 1), "requiredActions": []}
            for i, u in enumerate(FLOW_USERS)}


class Corpus:
    def __init__(self):
        self.out = []
        self.cov = {}
        self.names = set()

    def fam(self, family, total=None):
        c = self.cov.setdefault(family, {"total": 0, "run": 0, "skipped": {}})
        if total is not None:
            c["total"] += total
        return c

    def ran(self, family, n=1):
        self.fam(family)["run"] += n

    def skip(self, family, reason, n=1):
        s = self.fam(family)["skipped"]
        s[reason] = s.get(reason, 0) + n

    def add(self, sc):
        base, n = sc["name"], 1
        while sc["name"] in self.names:
            n += 1
            sc["name"] = "%s#%d" % (base, n)
        self.names.add(sc["name"])
        self.out.append(sc)


UNWIRED = "in-process stub: an unwired operation (the binary always wires every operation)"


# ---------------------------------------------------------------- nodes / ssh / yubikey

def fam_nodes(c):
    v = vec("nodes")
    fam = "nodes.scenarios"
    c.fam(fam, len(v["scenarios"]))
    for sc in v["scenarios"]:
        if sc["unwired"]:
            c.skip(fam, UNWIRED)
            continue
        na = sc["nodeadm"]
        files = {}
        if na == "":
            files["secrets/nodeadm-api-secret"] = None
        elif na == VEC_API:
            files["secrets/nodeadm-api-secret"] = fx.API_SECRET + "\n"
        elif na != VEC_NODEADM:
            raise ValueError("nodes: nodeadm %r" % na)
        c.add({"name": "nodes:" + sc["name"], "clock": v["now"], "env": ORACLE_ENV, "files": files,
               "vault": script(sc["answers"]), "steps": [step("request", "api", swap(unhex(sc["request"])))]})
        c.ran(fam)
    # checkNodeRequest's matrix: role x CN x CSR x the nodeadm bearer, as
    # sign requests (a passing one reaches Vault: the login only, 404).
    fam = "nodes.checks"
    c.fam(fam, len(v["checks"]))
    steps = []
    for i, ch in enumerate(v["checks"]):
        csr = unhex(v["csrs"][ch["csr"]]).decode("latin-1")
        body = "{%s:%s,%s:%s,%s:%s}" % (go_json_str(b"common_name"), go_json_str(ch["cn"].encode()),
                                        go_json_str(b"csr"), go_json_str(csr.encode("latin-1")),
                                        go_json_str(b"role"), go_json_str(ch["role"].encode()))
        auth = "Bearer ${FIX:NODEADM_SECRET}" if ch["nodeadm"] else BEARER
        steps.append(step("check%d" % i, "api", capi_bytes("POST", "/internal/nodes/sign",
                                                            [["Authorization", auth],
                                                             ["Content-Type", "application/json"]], body)))
    c.add({"name": "nodes:checks", "clock": v["now"], "env": ORACLE_ENV, "vault": script({}), "settle": FAST,
           "steps": steps})
    c.ran(fam, len(steps))


def fam_ssh(c):
    v = vec("ssh")
    fam = "ssh.scenarios"
    c.fam(fam, len(v["scenarios"]))
    for sc in v["scenarios"]:
        if sc["unwired"]:
            c.skip(fam, UNWIRED)
            continue
        if sc["no_users"]:
            c.skip(fam, "in-process stub: sshUserExists unset (the binary always wires the LDAP check)")
            continue
        raw = swap(unhex(sc["request"]))
        ldap = {"directory": YK_DIR, "down": "ldapdown" in raw}
        c.add({"name": "ssh:" + sc["name"], "clock": v["now"], "env": ORACLE_ENV, "vault": script(sc["answers"]),
               "ldap": ldap, "steps": [step("request", "api", raw)]})
        c.ran(fam)
    for k in ("ed25519", "role_ttls", "signed_checks", "small_order"):
        c.fam("ssh." + k, len(v[k]))
        c.skip("ssh." + k, "function-level (no request): replayed in-process by the Rust vector tests", len(v[k]))


def fam_yubikey(c):
    v = vec("yubikey")
    fam = "yubikey.scenarios"
    c.fam(fam, len(v["scenarios"]))
    for sc in v["scenarios"]:
        body = unhex(sc["body"])
        raw = capi_bytes("POST", sc["target"], [["Authorization", BEARER], ["Content-Type", "application/json"]],
                         body)
        ldap = {"directory": YK_DIR, "down": b"ldapdown" in body}
        c.add({"name": "yubikey:" + sc["name"], "clock": v["now"], "env": ORACLE_ENV,
               "vault": script(sc["answers"]), "ldap": ldap, "steps": [step("request", "api", raw)]})
        c.ran(fam)


# ---------------------------------------------------------------- cert_list / cert_api / invite_body

def fam_cert_list(c):
    v = vec("cert_list")
    fam = "cert_list.scenarios"
    c.fam(fam, len(v["scenarios"]))
    for sc in v["scenarios"]:
        amap = dict(sc["answers"])
        if sc.get("read_default"):
            # ReadDefault answers every GET /v1/<mount>/cert/... the
            # oracle saw requested and the script doesn't name.
            for k in sc["requests"]:
                path = k.split(" ", 1)[1].split("?", 1)[0]
                if k not in amap and k.startswith("GET /v1/") and "/cert/" in path:
                    amap[k] = sc["read_default"]
        raw = capi_bytes("GET", "/internal/certificates", [["Authorization", BEARER]])
        c.add({"name": "cert_list:" + sc["name"], "clock": vec("nodes")["now"], "env": ORACLE_ENV,
               "vault": script(amap), "ldap": {"directory": flow_directory()},
               "steps": [step("list", "api", raw, timeout=40.0)]})
        c.ran(fam)


def capi_request(st, secret_tag="{api}"):
    body = unhex(st["body"]) + (st.get("pad_char") or "").encode("latin-1") * st.get("pad_n", 0) + unhex(
        st.get("tail", ""))
    hdr = [[k, swap(v.replace(secret_tag, VEC_API))] for k, v in st["header"]]
    return swap(capi_bytes(st["method"], st["target"], hdr, body, keep_alive=st["keep_alive"],
                           chunked=st["chunked"]))


def sweep_raw(r, vec_secret_len):
    """The oracle's sweepRecord.bytes() with the fixture bearer: the X-Pad
    header is shortened by the length the fixture secret adds, so the
    request head keeps the oracle's length (Go's read positions depend on
    it); a record without X-Pad keeps a head longer by that much."""
    delta = len(fx.API_SECRET) - vec_secret_len
    pad = r["pad"] - delta if r["pad"] > delta else r["pad"]
    body = r["head"] + "a" * r["an"] + r["mid"] + "b" * r["bn"]
    s = ("POST " + r["path"] + " HTTP/1.1\r\nHost: enroll.example.org\r\nContent-Type: application/json\r\n"
         "Authorization: Bearer ${FIX:API_SECRET}\r\n")
    if pad > 0:
        s += "X-Pad: " + "p" * pad + "\r\n"
    if r["expect"]:
        s += "Expect: 100-continue\r\n"
    if r["chunked"]:
        s += "Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
    else:
        s += "Content-Length: %d\r\n\r\n%s" % (len(body), body)
    return s + CAPI_NEXT


def fam_cert_api(c):
    v = vec("cert_api")
    fam = "cert_api.steps"
    c.fam(fam, len(v["steps"]))
    groups = {}
    for st in v["steps"]:
        if not st.get("wired", True):
            c.skip(fam, UNWIRED)
            continue
        if st["op"] != "ok":
            c.skip(fam, "in-process stub: the operation's canned outcome (op != ok; the real binary runs the "
                        "real operation, with its 15 s deadline, not timeout_ms 300)")
            continue
        groups.setdefault(st["target"], []).append(step(st["name"], st["listener"], capi_request(st)))
        c.ran(fam)
    for target, steps in sorted(groups.items()):
        c.add({"name": "cert_api:" + target, "clock": vec("nodes")["now"], "env": ORACLE_ENV,
               "vault": script({}), "ldap": {"directory": flow_directory()}, "steps": steps})
    fam = "cert_api.sweep"
    c.fam(fam, len(v["sweep"]))
    by = {}
    for r in v["sweep"]:
        by.setdefault(r["path"], []).append(step(r["name"], "api", sweep_raw(r, len(VEC_API))))
        c.ran(fam)
    for path, steps in sorted(by.items()):
        c.add({"name": "cert_api_sweep:" + path, "clock": vec("nodes")["now"], "env": ORACLE_ENV,
               "vault": script({}), "ldap": {"directory": flow_directory()}, "settle": FAST, "steps": steps})


def fam_invite_body(c):
    v = vec("invite_body")
    c.fam("invite_body.steps", len(v["steps"]))
    steps = [step(st["name"], st["listener"], capi_request(st)) for st in v["steps"]]
    c.ran("invite_body.steps", len(steps))
    world = {"clock": vec("nodes")["now"], "env": ORACLE_ENV, "vault": script({}),
             "ldap": {"directory": flow_directory()}}
    c.add(dict(world, name="invite_body:steps", steps=steps))
    c.fam("invite_body.sweep", len(v["sweep"]))
    steps = [step(r["name"], "api", sweep_raw(r, len(VEC_API))) for r in v["sweep"]]
    c.ran("invite_body.sweep", len(steps))
    c.add(dict(world, name="invite_body:sweep", settle=FAST, steps=steps))


# ---------------------------------------------------------------- invite_flow

FLOW_VERIFIER = "verifier-verifier-verifier-verifier-verifier"
LISTENER = {"public": "public", "internal": "oidc", "api": "api", "local": "local"}


def flow_vars():
    sha = hashlib.sha256(FLOW_VERIFIER.encode()).digest()
    redirect = "https://auth.%s/realms/portcullis/broker/portcullis-invite/endpoint" % fx.DOMAIN
    return {"{api}": "${FIX:API_SECRET}", "{client}": "${FIX:CLIENT_SECRET}", "{verifier}": FLOW_VERIFIER,
            "{challenge}": base64.urlsafe_b64encode(sha).rstrip(b"=").decode(),
            "{redirect}": urllib.parse.quote(redirect, safe=""), "{tok}": "${CAP:tok}", "{tok0}": "${CAP:tok0}",
            "{cookie}": "${CAP:cookie}", "{code}": "${CAP:code}"}


CAPTURES = {"tok": [{"as": "tok", "kind": "INVITE"}, {"as": "tok0", "kind": "INVITE", "once": True}],
            "cookie": [{"as": "cookie", "kind": "COOKIE"}], "code": [{"as": "code", "kind": "CODE"}]}


def flow_raw(st, subst):
    body = subst(st["body"])
    r = "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n" % (st["method"], subst(st["target"]), HOST)
    for k, val in st["header"] or []:
        r += "%s: %s\r\n" % (k, subst(val))
    if body or st["method"] == "POST":
        r += "Content-Length: %d\r\n" % len(body)
    return r + "\r\n" + body


def fam_invite_flow(c):
    """The oracle's flow script, its hidden state (groups, LDAP / Keycloak
    / TOTP down, clock advances) as the fakes' reconfiguration per step."""
    v = vec("invite_flow")
    fam = "invite_flow.steps"
    c.fam(fam, len(v["steps"]))
    vars_ = flow_vars()

    def subst(x):
        for k, val in vars_.items():
            x = x.replace(k, val)
        return x
    groups, ldap_down, kc_down, totp_down = None, False, False, False
    steps = []
    for st in v["steps"]:
        s = step(st["name"], LISTENER[st["listener"]], flow_raw(st, subst))
        changed_ldap = changed_kc = False
        if st.get("groups") is not None:
            groups, changed_ldap = st["groups"], True
        if st.get("ldap_down") is not None:
            ldap_down, changed_ldap = st["ldap_down"], True
        if st.get("kc_down") is not None:
            kc_down, changed_kc = st["kc_down"], True
        if st.get("totp_down") is not None:
            totp_down, changed_kc = st["totp_down"], True
        if changed_ldap:
            s["ldap"] = {"directory": flow_directory(groups), "down": ldap_down}
        if changed_kc:
            s["keycloak"] = {"mode": "down" if kc_down else "totp_500" if totp_down else "ok"}
        if st.get("advance"):
            s["clock"] = "+%d" % st["advance"]
        if st["capture"]:
            s["capture"] = CAPTURES[st["capture"]]
        steps.append(s)
    c.ran(fam, len(steps))
    c.add({"name": "invite_flow", "clock": fx.rfc3339(v["now"]), "env": ORACLE_ENV, "vault": script({}),
           "ldap": {"directory": flow_directory()}, "keycloak": {"users": flow_kc_users()}, "steps": steps})


# ---------------------------------------------------------------- function vectors reachable by a request

BOGUS = "/invite/" + "A" * 43


def fam_client_ip(c):
    """clientIP over a refused show (its log line names the IP); the remote
    address is always the harness's loopback socket."""
    v = vec("client_ip")
    fam = "client_ip.cases"
    c.fam(fam, len(v["cases"]))
    seen = {}
    for case in v["cases"]:
        xff = [unhex(x) for x in (case["xff"] or [])] if case["has_xff"] else None
        first = xff[0] if xff else b""
        if not first:
            c.skip(fam, "the remote address decides (no usable X-Forwarded-For): the harness's socket is always "
                        "127.0.0.1")
            continue
        seen.setdefault(tuple(xff), 0)
        c.ran(fam)
    steps = []
    for i, xff in enumerate(seen):
        if any(b"\r" in x or b"\n" in x for x in xff):
            raise ValueError("client_ip: a header value with CR / LF")
        hdr = [["X-Forwarded-For", lat(x)] for x in xff]
        steps.append(step("xff%d" % i, "public", capi_bytes("GET", BOGUS, hdr), clock="+61"))
    c.add({"name": "client_ip", "clock": fx.rfc3339(vec("invite_flow")["now"]), "env": ORACLE_ENV,
           "vault": script({}), "settle": FAST, "steps": steps})


def fam_rate_limit(c):
    """The rate-limit scripts over HTTP: an invite for alice first; "fail"
    = a refused show (unknown token), "limited" = a show of the live
    invite (429 when limited, else 200 and no failure), "advance" = the
    clock; the IP is the X-Forwarded-For. Over HTTP a refusal while
    limited adds no failure (the in-process fail() always does)."""
    v = vec("rate_limit")
    fam = "rate_limit.scripts"
    c.fam(fam, len(v["scripts"]))
    for n, scr in enumerate(v["scripts"]):
        steps = [step("create", "api", capi_bytes("POST", "/internal/invites", [["Authorization", BEARER],
                                                                                ["Content-Type", "application/json"]],
                                                  '{"username":"alice","ttl":"2h"}'),
                      capture=CAPTURES["tok"])]
        adv = 0
        for i, op in enumerate(scr["ops"]):
            if op["op"] == "advance":
                adv += op["ns"]
                continue
            target = BOGUS if op["op"] == "fail" else "/invite/${CAP:tok}"
            s = step("%d_%s_%s" % (i, op["op"], op["ip"]), "public",
                     capi_bytes("GET", target, [["X-Forwarded-For", op["ip"]]]))
            if adv:
                s["clock"] = "+%dns" % adv
                adv = 0
            steps.append(s)
        c.add({"name": "rate_limit:%d" % n, "clock": fx.rfc3339(vec("invite_flow")["now"]), "env": ORACLE_ENV,
               "vault": script({}), "ldap": {"directory": flow_directory()}, "settle": FAST, "steps": steps})
        c.ran(fam)


def fam_action_user(c):
    v = vec("action_user")
    fam = "action_user.users"
    c.fam(fam, len(v["users"]))
    steps = []
    for i, u in enumerate(v["users"]):
        body = '{"user":%s,"serial":"not-a-serial"}' % go_json_str(unhex(u["in"]))
        steps.append(step("user%d" % i, "api", capi_bytes("POST", "/internal/certificates/revoke",
                                                           [["Authorization", BEARER],
                                                            ["Content-Type", "application/json"]], body)))
    c.ran(fam, len(steps))
    c.add({"name": "action_user:users", "clock": vec("nodes")["now"], "env": ORACLE_ENV, "vault": script({}),
           "settle": FAST, "steps": steps})
    # validateCSR's email checks as YubiKey issues, the LDAP email set per step.
    fam = "action_user.csr_email"
    c.fam(fam, len(v["csr_email"]))
    steps = []
    for i, ce in enumerate(v["csr_email"]):
        user, email = unhex(ce["user"]), unhex(ce["email"])
        body = '{"user":%s,"csr":%s}' % (go_json_str(user), go_json_str(unhex(ce["pem"])))
        s = step(ce["name"], "api", capi_bytes("POST", "/internal/yubikey-certificates",
                                                [["Authorization", BEARER], ["Content-Type", "application/json"]],
                                                body))
        s["ldap"] = {"directory": directory({lat(user): (lat(email), "", "")})}
        steps.append(s)
    c.ran(fam, len(steps))
    c.add({"name": "action_user:csr_email", "clock": vec("nodes")["now"], "env": ORACLE_ENV, "vault": script({}),
           "steps": steps})


def fam_valid_landing(c):
    """validLanding per domain: loopback invite creates for alice (the
    landing is checked before any LDAP call there), PORTCULLIS_DOMAIN the
    vector's domain."""
    v = vec("valid_landing")
    fam = "valid_landing.cases"
    c.fam(fam, len(v["cases"]) * len(v["domains"]))
    for di, dom in enumerate(v["domains"]):
        steps = []
        for i, case in enumerate(v["cases"]):
            body = '{"username":"alice","landing":%s}' % go_json_str(unhex(case["raw"]))
            steps.append(step("raw%d" % i, "local", capi_bytes("POST", "/internal/invites",
                                                               [["Content-Type", "application/json"]], body)))
        c.ran(fam, len(steps))
        c.add({"name": "valid_landing:" + dom, "clock": vec("nodes")["now"],
               "env": dict(ORACLE_ENV, PORTCULLIS_DOMAIN=dom), "vault": script({}), "settle": FAST,
               "ldap": {"directory": flow_directory()}, "steps": steps})


def fam_cli_invite(c):
    """The CLI's argv shapes against each side's own running server (the
    answers are the real server's, not the oracle's scripted ones)."""
    v = vec("cli_invite")
    fam = "cli_invite.cases"
    c.fam(fam, len(v["cases"]) + 1)
    steps = []
    for i, case in enumerate(v["cases"]):
        args = [unhex(a) for a in case["args"]]
        if any(b"\x00" in a for a in args):
            c.skip(fam, "an argv with a NUL byte can't be passed to a process")
            continue
        steps.append({"name": "argv%d" % i, "cli": [lat(a) for a in args]})
    c.ran(fam, len(steps))
    c.skip(fam, "refused: needs no listener on 127.0.0.1:8446 (the server under test holds it)")
    c.add({"name": "cli_invite", "clock": vec("nodes")["now"], "env": ORACLE_ENV, "vault": script({}),
           "ldap": {"directory": flow_directory()}, "keycloak": {"users": flow_kc_users()}, "steps": steps})


def fam_not_request_level(c):
    for name, keys, why in (
            ("pages", ["cases"], "in-process template data (render() with hostile data no request can set); "
                                 "the six page sites are reached by invite_flow"),
            ("browser_csr", ["cases"], "function-level (no request)"),
            ("browser_filename", ["cases"], "function-level (no request); the real filename is in the "
                                            "browser-certificate flow"),
            ("browser_password", ["cases"], "function-level (no request)"),
            ("pkcs12_tree", ["cases"], "function-level (fixed keys and random streams); run.py's .p12 check "
                                       "(p12_check, its tree port held to these vectors by test_harness.py) runs on "
                                       "every browser-certificate answer"),
            ("jose", ["cases"], "function-level (a fixed key); run.py's id_token check runs on every token "
                                "answer"),
            ("validate_csr", ["cases"], "function-level; its request path is yubikey.json and "
                                        "action_user.csr_email"),
            ("clip_text", ["cases"], "function-level (no request)"),
            ("regexp", None, "function-level (no request)"),
            ("startup", ["cases"], "start-up level (Task 18's recorded differences (a)-(f)), no request"),
            ("ldap_transcript", ["cases"], "client-level (LDAP client replay)"),
            ("keycloak_transcript", ["cases"], "client-level (Keycloak client replay)"),
            ("vault_transcript", ["auth", "calls"], "client-level (Vault client replay)")):
        d = vec(name)
        n = sum(len(d[k]) for k in keys) if keys else sum(len(x["records"]) for x in d.values())
        c.fam(name, n)
        c.skip(name, why, n)


# ---------------------------------------------------------------- the whole flows (real Vault)

def _ssh_vec(name):
    for sc in vec("ssh")["scenarios"]:
        if sc["name"] == name:
            return swap(unhex(sc["request"]))
    raise KeyError(name)


def _body(raw):
    return raw.split("\r\n\r\n", 1)[1]


def api_post(name, target, body, listener="api", auth=BEARER, **kw):
    return step(name, listener, capi_bytes("POST", target, [["Authorization", auth],
                                                            ["Content-Type", "application/json"]], body), **kw)


def api_get(name, target, auth=BEARER):
    return step(name, "api", capi_bytes("GET", target, [["Authorization", auth]]))


def flows(c):
    proxy = {"mode": "proxy"}
    live = {"clock": "live", "vault": proxy, "ldap": {"directory": flow_directory()},
            "keycloak": {"users": flow_kc_users()}}
    c.fam("whole_flows", 4)
    v = flow_vars()
    authz = ("/invite/authorize?client_id=keycloak&code_challenge=%s&code_challenge_method=S256&nonce=n0"
             "&redirect_uri=%s&response_type=code&scope=openid&state=st" % (v["{challenge}"], v["{redirect}"]))
    token_body = ("client_id=keycloak&client_secret=${FIX:CLIENT_SECRET}&code=${CAP:code}&code_verifier=%s"
                  "&grant_type=authorization_code&redirect_uri=%s" % (FLOW_VERIFIER, v["{redirect}"]))
    same = [["Sec-Fetch-Site", "same-origin"]]
    # flow:invite never calls Vault after the start's login: a scripted
    # Vault (the login only), so it compares exactly (no proxy binding).
    c.add(dict(live, name="flow:invite", vault=script({}), steps=[
        api_post("create", "/internal/invites", '{"username":"alice","ttl":"2h"}', capture=CAPTURES["tok"]),
        step("show", "public", capi_bytes("GET", "/invite/${CAP:tok}", [])),
        step("redeem", "public", capi_bytes("POST", "/invite/${CAP:tok}", same), capture=CAPTURES["cookie"]),
        step("authorize", "public", capi_bytes("GET", authz, [["Cookie", "portcullis_invite=${CAP:cookie}"]]),
             capture=CAPTURES["code"]),
        step("token", "oidc", capi_bytes("POST", "/oidc/token", [["Content-Type",
                                                                   "application/x-www-form-urlencoded"]],
                                         token_body)),
        step("token_reused", "oidc", capi_bytes("POST", "/oidc/token", [["Content-Type",
                                                                          "application/x-www-form-urlencoded"]],
                                                token_body)),
        step("jwks", "oidc", capi_bytes("GET", "/oidc/jwks", [])),
    ]))
    yk = [s for s in vec("yubikey")["scenarios"] if s["name"] == "issue_ok"][0]
    c.add(dict(live, name="flow:certificates", steps=[
        api_post("issue_yubikey", "/internal/yubikey-certificates", lat(unhex(yk["body"]))),
        api_post("issue_browser", "/internal/browser-certificates",
                 '{"user":"alice","days":5,"max_days":30,"max_active":3}'),
        api_get("list", "/internal/certificates"),
        api_post("revoke_yubikey", "/internal/certificates/revoke", '{"user":"alice","serial":"${SERIAL1}"}'),
        api_post("revoke_browser", "/internal/certificates/revoke", '{"user":"alice","serial":"${SERIAL2}"}'),
        api_get("list_after", "/internal/certificates"),
        api_post("revoke_again", "/internal/certificates/revoke", '{"user":"alice","serial":"${SERIAL1}"}'),
    ]))
    nodes = vec("nodes")

    def sign_body(role, cn):
        csr = unhex(nodes["csrs"]["good:" + cn]).decode()
        return '{"common_name":%s,"csr":%s,"role":%s}' % (go_json_str(cn.encode()), go_json_str(csr.encode()),
                                                            go_json_str(role.encode()))
    nadm = "Bearer ${FIX:NODEADM_SECRET}"
    c.add(dict(live, name="flow:nodes", steps=[
        api_post("sign_cluster", "/internal/nodes/sign", sign_body("node-cluster", "n4.cluster.portcullis.internal"),
                 auth=nadm),
        api_post("sign_worker", "/internal/nodes/sign", sign_body("node-worker", "w1.node.portcullis.internal")),
        api_post("revoke_cluster", "/internal/nodes/revoke", '{"serial":"${SERIAL1}"}', auth=nadm),
        api_post("revoke_worker", "/internal/nodes/revoke", '{"serial":"${SERIAL2}"}'),
        api_post("revoke_again", "/internal/nodes/revoke", '{"serial":"${SERIAL1}"}', auth=nadm),
    ]))
    role = '{"principals":["s:deploy@web","u:alice@web"],"extensions":"permit-pty","source_address":null,' \
           '"max_ttl_s":28800}'
    c.add(dict(live, name="flow:ssh", steps=[
        step("ca", "api", capi_bytes("GET", "/internal/ssh-ca", [["Authorization", BEARER]])),
        step("role_put", "api", capi_bytes("PUT", "/internal/ssh-roles/web", [["Authorization", BEARER],
                                                                             ["Content-Type", "application/json"]],
                                           role)),
        api_get("roles", "/internal/ssh-roles"),
        api_post("sign_user", "/internal/ssh-certificates", _body(_ssh_vec("user_good"))),
        api_post("sign_host", "/internal/ssh-host-certificates", _body(_ssh_vec("host_good"))),
        step("role_delete", "api", capi_bytes("DELETE", "/internal/ssh-roles/web", [["Authorization", BEARER]])),
        api_post("sign_user_no_role", "/internal/ssh-certificates", _body(_ssh_vec("user_good"))),
    ]))
    c.ran("whole_flows", 4)


def build(seed):
    c = Corpus()
    # The starter scenarios (part 2b).
    c.add({"name": "healthz", "clock": vec("yubikey")["now"], "vault": script({}),
           "steps": [{"name": "get", "listener": "public", "request": {"method": "GET", "target": "/healthz"}}]})
    flows(c)
    fam_invite_flow(c)
    fam_invite_body(c)
    fam_cert_list(c)
    fam_cert_api(c)
    fam_yubikey(c)
    fam_ssh(c)
    fam_nodes(c)
    fam_action_user(c)
    fam_client_ip(c)
    fam_rate_limit(c)
    fam_valid_landing(c)
    fam_cli_invite(c)
    fam_not_request_level(c)
    # The seeded generators (generators.py): hostile bodies, the CSR
    # corpus, folded names, /invite/* queries / cookies / forms, the
    # CrossOriginProtection mixes, each family capped per run.
    import generators
    generators.add_all(c, seed)
    return c


def scenarios(seed):
    return build(seed).out


def coverage(seed):
    return build(seed).cov


if __name__ == "__main__":
    cov = coverage(0)
    for fam, cv in sorted(cov.items()):
        print("%-24s total %5d run %5d skipped %s" % (fam, cv["total"], cv["run"], json.dumps(cv["skipped"])))
    print("scenarios:", len(scenarios(0)), "steps:", sum(len(s["steps"]) for s in scenarios(0)))
