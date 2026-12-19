"""Task 10 oracle generator: session claims, identity headers, step-up URLs
(session.json).

`generate_session_vectors()` records what group-gate.py answers for:

- `decode_jwt_payload(token)` over JwtClaimsTest's tokens, hand-made
  edge cases of PyJWT 2.15.1's `verify_signature: False` path (segment
  count, base64url padding / alphabet / trailing bits, header JSON:
  non-objects, `alg` none / missing, `kid`, `crit`, `b64`; payload JSON:
  non-objects, json.loads(bytes)'s encodings — UTF-8 BOM, UTF-16 / UTF-32
  with and without BOM, `surrogatepass` UTF-8 surrogates —, NaN /
  Infinity, lone surrogate escapes, deep nesting, big ints, the
  4300-digit limit, duplicate keys) and SEEDED mutations of valid tokens
  (characters inserted / deleted / replaced, segments added / dropped,
  padding), and (fix round 1) NaN / Infinity / deep nesting / lone
  surrogates under every encoding json.loads(bytes) detects, in the header
  and in the payload, next to valid act / pc_imp. Per token: PyJWT's
  exception class (or none); whether the header JSON (any type) json.loads
  accepts holds NaN / Infinity, nesting past 127 or a lone surrogate
  (`header_unsupported`); the same for the payload JSON when PyJWT read it
  (`payload_unsupported`); `rust_err` = either (Rust's answer is then Err);
  else for accepted tokens repr(claims);
- `session_username` / `identity_headers(headers, groups, omit_tokens)`
  over http.client.HTTPMessage header lists;
- `return_path(raw_uri, method)` over SigninPart2Test's paths and SEEDED
  ones (`//`, `\\`, `%5c` in any case, control / non-ASCII bytes, 2048 /
  2049 bytes), and `stepup_url(host, method, extra, path)` over hosts ×
  every method (and refused ones) × both kinds × paths;
- `signin_page_url`, `sign_out_url`, `signed_out_url`, `signout_origins`
  per domain, and `signout_refusal(method, raw_uri, headers, domain)`;
- `log_session_id(claims, user)`.

Deterministic (fixed seed), so `oracle.py --check` compares byte for byte.
"""

import base64
import http.client
import importlib.util
import json
import os
import random
from pathlib import Path

import jwt
from jwt.api_jws import PyJWS

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "tests" / "gate_diff" / "python" / "group-gate.py"
SEED = 1111
MUTATIONS = 2000
DOMAIN = "example.com"


def _load():
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = DOMAIN
        os.environ.pop("GATE_MAP", None)
        spec = importlib.util.spec_from_file_location("group_gate_session", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


def _msg(headers):
    msg = http.client.HTTPMessage()
    for k, v in headers:
        msg[k] = v
    return msg


# ── JWT ──────────────────────────────────────────────────────────────

def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def b64p(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode()


def tok(header, payload, sig="c2ln"):
    h = header if isinstance(header, bytes) else json.dumps(header).encode()
    p = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return f"{b64(h)}.{b64(p)}.{sig}"


HDR = {"alg": "RS256", "typ": "JWT"}
IMP_ID = "0f3c" + "a" * 28
IMP = '"act": {"sub": "root"}, "pc_imp": {"id": "' + IMP_ID + '", "until": 1800000000}'


def _value_flags(v):
    """(deep, surrogate): nesting past 127; a lone surrogate in any str.
    Objects are dicts or `_Pairs` (every pair kept)."""
    deep = surrogate = False
    stack = [(v, 1 if isinstance(v, (dict, list)) else 0)]
    while stack:
        x, depth = stack.pop()
        if depth > 127:
            deep = True
        if isinstance(x, str):
            surrogate |= any(0xD800 <= ord(c) <= 0xDFFF for c in x)
        elif isinstance(x, (dict, _Pairs)):
            for k, y in (x.items() if isinstance(x, dict) else x):
                surrogate |= any(0xD800 <= ord(c) <= 0xDFFF for c in k)
                stack.append((y, depth + 1 if isinstance(y, (dict, list)) else depth))
        elif isinstance(x, list):
            for y in x:
                stack.append((y, depth + 1 if isinstance(y, (dict, list)) else depth))
    return deep, surrogate


class _Pairs(list):
    """Every (key, value) pair of an object, duplicates included."""


def _loads_flags(data: bytes):
    """json.loads(data) as PyJWT calls it: None when it raises, else
    (value, constant seen, deep, surrogate) — the flags over every pair,
    overwritten duplicate keys' values included."""
    try:
        v = json.loads(data)
    except (ValueError, RecursionError):
        return None
    seen = []
    tree = json.loads(data, parse_constant=lambda c: seen.append(c) or float("nan"), object_pairs_hook=_Pairs)
    deep, sur = _value_flags(tree)
    return v, bool(seen), deep, sur


def _segments(token: str):
    try:
        signing_input, crypto = token.encode().rsplit(b".", 1)
        h, p = signing_input.split(b".", 1)
    except ValueError:
        return None
    return h, p, crypto


def _jwt_case(gg, token):
    case = {"token": token}
    claims = gg.decode_jwt_payload(token)
    try:
        jwt.decode(token, options={"verify_signature": False})
        err, msg = None, ""
    except jwt.PyJWTError as e:
        err, msg = type(e).__name__, str(e)
    case["python_error"] = err
    # header_unsupported: the header segment decodes and json.loads accepts
    # it, but it holds NaN / Infinity, nesting past 127 or a lone surrogate
    # (any top-level type): Rust answers Err (fix round 1 ruling).
    hu = False
    segs = _segments(token)
    if segs is not None:
        try:
            hd = PyJWS._decode_base64url_segment(segs[0], "header")
        except jwt.PyJWTError:
            hd = None
        if hd is not None:
            r = _loads_flags(hd)
            if r is not None and (r[1] or r[2] or r[3]):
                hu = True
    case["header_unsupported"] = hu
    # payload_unsupported: PyJWT reached json.loads(payload), which accepted
    # it, and it holds the same (any top-level type).
    pu = False
    if err is None or msg == "Invalid payload string: must be a json object":
        payload = jwt.api_jws._jws_global_obj._load(token)[0]
        r = _loads_flags(payload)
        pu = r is not None and (r[1] or r[2] or r[3])
    case["payload_unsupported"] = pu
    case["rust_err"] = hu or pu
    if err is not None:
        assert claims == {}, token
        return case
    case["unsupported"] = pu
    if not pu:
        case["repr"] = repr(claims)
    return case


ENCODINGS = ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be"]
BADS = ["NaN", "Infinity", "-Infinity", "[" * 130 + "]" * 130, '"\\ud800"', '"\ud800"', '"\udfff x"']
LEADS = ["", " \n\t\r"]


def _enc(text, enc):
    return text.encode(enc, "surrogatepass")


def _encoded_unsupported_tokens():
    """Fix round 1: what json.loads(bytes) accepts and pyjson refuses, under
    every encoding (BOM or not) and leading whitespace, in the header and in
    the payload, each next to valid act / pc_imp; non-object ones too."""
    hdr = json.dumps(HDR)
    imp = "{" + IMP + "}"
    out = []
    for enc in ENCODINGS:
        for lead in LEADS:
            for bad in BADS:
                payload = lead + "{" + IMP + ', "z": ' + bad + "}"
                header = lead + '{"alg": "RS256", "z": ' + bad + "}"
                out.append(f"{b64(hdr.encode())}.{b64(_enc(payload, enc))}.c2ln")
                out.append(f"{b64(_enc(header, enc))}.{b64(imp.encode())}.c2ln")
                out.append(f"{b64(_enc(header, enc))}.{b64(_enc(imp, enc))}.c2ln")
                # Duplicate key: the unreadable value overwritten.
                dup = lead + "{" + IMP + ', "z": ' + bad + ', "z": 1}'
                out.append(f"{b64(hdr.encode())}.{b64(_enc(dup, enc))}.c2ln")
                # Non-objects (Python: {}; Rust: Err).
                out.append(f"{b64(hdr.encode())}.{b64(_enc(lead + '[' + bad + ']', enc))}.c2ln")
                out.append(f"{b64(_enc(lead + '[' + bad + ']', enc))}.{b64(imp.encode())}.c2ln")
            out.append(f"{b64(hdr.encode())}.{b64(_enc(lead + imp, enc))}.c2ln")
    return out


def _jwt_tokens(rng):
    good = tok(HDR, {"acr": "hwk", "amr": ["hwk"], "exp": 1, "aud": "other"}, "c2lnbmF0dXJl")
    hdr = b64(b'{"alg": "RS256"}')
    toks = [good, "", "x", "a.b", "x.y.z", f"{hdr}.{b64(b'[1, 2]')}.c2ln", f"{hdr}.{b64(b'not json')}.c2ln",
            f"{b64(b'[]')}.{b64(b'{}')}.c2ln"]
    P = {"sub": "u", "preferred_username": "bob", "amr": ["hwk", "mtls"], "sid": "s-1", "auth_time": 1700000000}
    pj = json.dumps(P).encode()
    # Segment counts.
    toks += [f"{b64(json.dumps(HDR).encode())}.{b64(pj)}", f"{b64(json.dumps(HDR).encode())}.{b64(pj)}.c2ln.x",
             f"{b64(json.dumps(HDR).encode())}.{b64(pj)}.c2ln.", f"{b64(json.dumps(HDR).encode())}.{b64(pj)}.",
             f".{b64(pj)}.c2ln", f"{b64(json.dumps(HDR).encode())}..c2ln", "..", "...", ".", "a..",
             f"{b64(json.dumps(HDR).encode())}.{b64(pj)}..", f"{b64(json.dumps(HDR).encode())}.{b64(pj)}.c2ln.c2ln"]
    # Headers.
    for h in [{}, {"alg": "none"}, {"alg": None}, {"alg": ""}, {"alg": 5}, {"typ": "JWT"}, {"alg": "HS256", "kid": 5},
              {"alg": "HS256", "kid": "k"}, {"alg": "HS256", "kid": None}, {"crit": []}, {"crit": ["b64"]},
              {"crit": ["b64"], "b64": True}, {"crit": ["b64"], "b64": False}, {"b64": False}, {"b64": True},
              {"b64": 0}, {"b64": None}, {"crit": ["x"], "x": 1}, {"crit": [1]}, {"crit": "b64", "b64": True},
              {"crit": None}, {"crit": {}}, {"crit": ["b64", "b64"], "b64": True}, {"kid": ""}]:
        toks.append(tok(h, P))
    toks.append(f"{b64(json.dumps({'b64': False, 'crit': ['b64']}).encode())}..c2ln")
    toks.append(f"{b64(json.dumps({'b64': False}).encode())}..c2ln")
    for raw in [b"[]", b'"x"', b"1", b"null", b"true", b"", b" ", b"{", b'{"alg": NaN}', b'{"alg": "x", "n": NaN}',
                b'[NaN]', b'{"a": Infinity}', b'{"kid": "\\ud800"}', b'{"crit": ["\\ud800"]}', b'{"\\ud800": 1}',
                b'{"kid": "\xed\xa0\x80"}', b'{"kid": 1, "kid": "x"}', b'{"crit": ["b64"], "b64": true, "b64": false}',
                b"\xef\xbb\xbf{}", b'{"a": 1} x', b"\t{}\n", b"{}\x00", b'{"alg":"' + b"1" * 5000 + b'"}',
                b'{"x": ' + b"1" * 4301 + b"}", b'{"x": ' + b"[" * 200 + b"]" * 200 + b"}",
                b'{"x": ' + b"[" * 127 + b"]" * 127 + b"}", b'{"x": ' + b"[" * 126 + b"]" * 126 + b"}",
                '{"alg": "x"}'.encode("utf-16"), '{"alg": "x"}'.encode("utf-16-le"), '{}'.encode("utf-32"),
                b"\xff\xfe"]:
        toks.append(f"{b64(raw)}.{b64(pj)}.c2ln")
        toks.append(f"{b64(raw)}.{b64(pj)}.c2l")
        toks.append(f"{b64(raw)}..c2ln")
        toks.append(f"{b64(raw)}.{b64(b'[]')}.c2ln")
    # Payloads.
    for raw in [b"[]", b'"x"', b"1", b"null", b"true", b"", b"{}", b"\xef\xbb\xbf{}", b"\xef\xbb\xbf\xef\xbb\xbf{}",
                b'{"amr": "hwk"}', b'{"amr": [1, null, "hwk"]}', b'{"amr": {"x": 1}}', b'{"exp": 1e400}',
                b'{"exp": ' + b"9" * 400 + b"}", b'{"exp": ' + b"9" * 4300 + b"}", b'{"exp": ' + b"9" * 4301 + b"}",
                b'{"exp": -0}', b'{"exp": -0.0}', b'{"exp": 1.5}', b'{"exp": "1"}', b'{"a": 1, "a": 2}',
                b'{"n": NaN}', b'{"n": Infinity}', b'{"n": -Infinity}', b'[NaN]', b'{"s": "\\ud800"}',
                b'{"s": "\\ud83d\\ude00"}', b'{"s": "\\ude00"}', b'{"\\udc00": 1}', b'{"s": "\xed\xa0\x80"}',
                b'{"s": "\xed\xa0\xbd\xed\xb8\x80"}', b'{"s": 1}\xed\xa0\x80', b"\xed\xa0\x80", b'{"s": "\xed\xa0"}',
                b'{"s": "\xe0\x80\x80"}', b'{"s": "\xc0\xaf"}', b'{"s": "\xf4\x90\x80\x80"}', b'{"s": "\xff"}',
                b'{"s": "\xc3\xa9"}', b'{"s": "\xf0\x9f\x98\x80"}', b'{"s": "\x7f"}', b'{"s": "\x1f"}',
                b'{"x": ' + b"[" * 126 + b"]" * 126 + b"}", b'{"x": ' + b"[" * 127 + b"]" * 127 + b"}",
                b'{"x": ' + b"[" * 2000 + b"]" * 2000 + b"}", b'{"x": ' + b"[" * 126 + b"]" * 126 + b", NaN}",
                ("{" + IMP + ', "n": NaN}').encode(), ("{" + IMP + ', "s": "\\udfff"}').encode(),
                ("{" + IMP + ', "s": "\xed\xb0\x80"}').encode("latin-1"),
                ("{" + IMP + ', "x": ' + "[" * 130 + "]" * 130 + "}").encode(),
                ("{" + IMP + "}").encode(), ("{" + IMP + ', "sid": "  s  "}').encode(),
                '{"a": "é"}'.encode("utf-16"), '{"a": "é"}'.encode("utf-16-be"), '{"a": "é"}'.encode("utf-16-le"),
                '{"a": "é"}'.encode("utf-32"), '{"a": "é"}'.encode("utf-32-be"), '{"a": "é"}'.encode("utf-32-le"),
                '{"a": "😀"}'.encode("utf-16-le"), '{"a": "😀"}'.encode("utf-32-be"),
                '{"a": "x"}'.encode("utf-16-le") + b"\x00", '{"a": "x"}'.encode("utf-32-le")[:-1],
                '{"a": "\ud800"}'.encode("utf-16-le", "surrogatepass"),
                '{"a": "\ud800"}'.encode("utf-32-be", "surrogatepass"), '{"a": "\udc00x"}'.encode("utf-16-be", "surrogatepass"),
                b'{\x00"\x00a\x00"\x00:\x001\x00}\x00', b"\x00{", b"{\x00", b"\x00\x00\x00{", b"{\x00\x00\x00",
                b"\xfe\xff\x00{\x00}", b"\xff\xfe{\x00}\x00", b"\xff\xfe\x00\x00{\x00\x00\x00}\x00\x00\x00",
                b"\x00\x00\xfe\xff\x00\x00\x00{\x00\x00\x00}", b"\x00\x00\x00{\x00\x00\x00}", b"{\x00\x00\x00}\x00\x00\x00",
                b"\x00\x00\x00{\x00\x11\x00\x00", '{"a": "x"}'.encode("utf-16") + b"\xff\xfe{\x00",
                b'{"a": 1}\r\n', b'  {"a": 1}  ', b'{"a": 1}\x0b', b'\x0c{"a": 1}', b'{"a":"\t"}', b'{"a": [1,]}',
                b'{"a": .5}', b'{"a": 01}', b'{"a": 1E5}', b'{"a": -1e-400}', b'{"a": "\\u00e9\\n\\/"}']:
        toks.append(f"{b64(json.dumps(HDR).encode())}.{b64(raw)}.c2ln")
    toks += _encoded_unsupported_tokens()
    # Base64url rules on each segment.
    hb, pb = json.dumps(HDR).encode(), pj
    for hs in [b64(hb), b64p(hb), b64(hb) + "=", b64(hb) + "==", b64(hb) + "===", b64(hb) + "====",
               b64(hb).replace("e", "+"), b64(hb) + "/", b64(hb)[:-1], b64(hb) + "A", b64(hb) + "AA", " " + b64(hb),
               b64(hb) + "\n", b64(hb).replace("J", "J\u00e9"), b64(hb) + "%3D"]:
        toks.append(f"{hs}.{b64(pb)}.c2ln")
    for raw in [b"{}", b'{"a":1}', b'{"ab":1}', b'{"abc":1}']:
        for pad in ["", "=", "==", "==="]:
            for ps in [b64(raw) + pad, b64p(raw) + pad]:
                toks.append(f"{b64(hb)}.{ps}.c2ln")
    for sig in ["", "c2ln", "c2ln=", "c2lu", "c2lv", "c2lw", "c2k", "c2l", "c2m", "c2o", "c", "cw", "cw==", "cx", "cx==",
                "cy==", "c2", "c2==", "c3==", "c2l=", "c2k=", "c2m=", "c2l==", "c2lu===", "c2l\u00e9", "c2l+", "c2l/",
                "c2l-", "c2l_", "c2l!", "!!!!", "====", "=", "==", "AAAA=", "AAAAAA==", "AAAAAAA=", "AAAAAAAA",
                "A" * 5, "AB==", "AQ==", "AR==", "AAE=", "AAF="]:
        toks.append(f"{b64(hb)}.{b64(pb)}.{sig}")
    # Non-ASCII anywhere.
    for t in [good + "\u00e9", "\u00e9" + good, good.replace(".", ".\u00a0", 1), good + "\u20ac", good + "\x00",
              good + " ", " " + good, good + "\t", good.replace(".", "\u00b7", 1)]:
        toks.append(t)
    # Seeded mutations.
    bases = [good, tok(HDR, P), tok({"alg": "none"}, P), tok(HDR, json.loads("{" + IMP + "}"))]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=.+/ \u00e9!%"
    for _ in range(MUTATIONS):
        t = rng.choice(bases)
        for _ in range(rng.randint(1, 3)):
            op = rng.randrange(7)
            i = rng.randint(0, len(t))
            if op == 0:
                t = t[:i] + rng.choice(alphabet) + t[i:]
            elif op == 1 and t:
                t = t[:i] + t[i + 1:]
            elif op == 2 and t:
                t = t[:i] + rng.choice(alphabet) + t[i + 1:]
            elif op == 3:
                t = t + "." + rng.choice(["", "c2ln", "x"])
            elif op == 4:
                parts = t.split(".")
                parts[rng.randrange(len(parts))] += rng.choice(["=", "==", "==="])
                t = ".".join(parts)
            elif op == 5:
                parts = t.split(".")
                if len(parts) > 1:
                    del parts[rng.randrange(len(parts))]
                t = ".".join(parts)
            else:
                parts = t.split(".")
                k = rng.randrange(len(parts))
                raw = rng.choice([b"[]", b"{}", b'{"amr": "hwk"}', b'{"exp": 1e999}', b'{"exp": ' + b"9" * 50 + b"}",
                                  b'{"n": NaN}', b'{"s": "\\ud800"}', b"\xed\xa0\x80", b'{"amr": [1, 2]}',
                                  b'{"crit": ["b64"]}', b'{"b64": false}', b'{"kid": 1}', b"null"])
                parts[k] = rng.choice([b64, b64p])(raw)
                t = ".".join(parts)
        toks.append(t)
    return toks


# ── identity headers ─────────────────────────────────────────────────

def _header_lists(rng):
    U, E, G = "X-Auth-Request-Preferred-Username", "X-Auth-Request-Email", "X-Auth-Request-Groups"
    T = [("Authorization", "Bearer abc"), ("X-Forwarded-Access-Token", "tok.en.x")]
    lists = [[], [("X-Auth-Request-User", "sub-uuid"), (E, "a@x")],
             [("X-Auth-Request-User", "sub-uuid"), (E, "a@x"), (U, "bob")],
             [(U, "bob"), (E, "bob@example.com"), (G, "users_a,admin_b")] + T,
             [(U, "  bob \t"), (E, " a@x "), (G, " g ")], [(U, ""), (E, "")], [(U, " "), (E, "\u00a0")],
             [(U, "\u00a0bob\u0085"), (E, "\x1fa@x\x1c")], [(U, "B\u00f6b"), (E, "\u00e9@x")],
             [("x-auth-request-preferred-username", "low"), ("X-AUTH-REQUEST-EMAIL", "UP@x")],
             [(U, "first"), (U, "second"), (E, "e1"), (E, "e2"), (G, "g1"), (G, "g2")],
             [(U, ""), (U, "second")], [("Authorization", ""), ("X-Forwarded-Access-Token", "")],
             [("Authorization", "a"), ("Authorization", "b"), ("authorization", "c")],
             [(U, "bob"), ("X-Forwarded-User", "evil"), ("X-Forwarded-Email", "evil@x"),
              ("X-Forwarded-Impersonator", "root")],
             [(U, "bob"), (G, "")], [(U, "bob"), (G, ",,")], [(U, "a\x00b")], [(U, "x" * 300)]]
    names = [U, E, G, "Authorization", "X-Forwarded-Access-Token", "x-auth-request-preferred-username", "Other"]
    values = ["", " ", "bob", " alice ", "\u00a0", "a,b", "\u00ff\u00e9", "\t\x0b", "x y"]
    for _ in range(150):
        lists.append([(rng.choice(names), rng.choice(values)) for _ in range(rng.randint(0, 6))])
    return lists


def _identity_cases(gg, rng):
    out = []
    for h in _header_lists(rng):
        msg = _msg(h)
        for groups in (None, "", "a,b", "users_x"):
            for omit in (False, True):
                ih = gg.identity_headers(msg, groups, omit_tokens=omit)
                out.append({"headers": [list(p) for p in h], "groups": groups, "omit_tokens": omit,
                            "username": gg.session_username(msg), "identity": [list(p) for p in ih.items()]})
    return out


# ── return_path / stepup_url ─────────────────────────────────────────

def _uris(rng):
    uris = ["/d/abc", "//evil.example/x", "/\\evil.example", "/%5Cevil", "/%5cevil", "/a\tb", "/a b", "/\u00e9",
            "/" + "a" * 2048, "/" + "a" * 2047, "", "x", "/d/abc?orgId=1&x=%20y", "/", "/?", "/#x", "/%5C", "/%5",
            "/%5c%5c", "/a%5Cb", "/a\\", "\\/", "/%2f%2fevil", "/\x7f", "/\x21~", "/\x00", "/\x80", "/\u00ff",
            "/a\nb", "/a\rb", "///", "/./..", "/..//x", "/a?b=//c", "/a?rd=\\", "/a?x=%5C", "/" + "%" * 2047,
            "/" + "a" * 4000, " /a", "/a ", "/\u0100", "/\U0001F600", "/a%5c", "/A%5Cz", "/%5C%5c"]
    pieces = ["/", "//", "\\", "%5c", "%5C", "%5", "a", "?", "&", "=", "#", " ", "\t", "\u00e9", "%2F", "..", ".",
              "~", "\x7f", "\x01", "%"]
    for _ in range(600):
        uris.append("".join(rng.choice(pieces) for _ in range(rng.randint(0, 8))))
    for n in (2046, 2047, 2048, 2049):
        uris.append("/" + "b" * (n - 1))
        uris.append("/?" + "c" * (n - 2))
    return uris


def _return_cases(gg, rng):
    methods = ["GET", "POST", "HEAD", "", "get", "GET ", "PUT", "OPTIONS"]
    return [[u, m, gg.return_path(u, m)] for u in _uris(rng) for m in methods]


def _stepup_cases(gg, rng):
    hosts = ["grafana.example.com", "x.example.com", f"grafana.team-b.test", "a b", "h\u00e9.x", "h/x?y#z&=+%",
             "", "\U0001F600.x"]
    methods = sorted(gg.STEPUP_METHODS) + ["hwk", "", "PASSWORD", "passkey ", "mtls"]
    paths = ["/", "/x?y=1", "/d/abc?orgId=1&x=%20y", "/a b+c", "/\u00e9\u20ac\U0001F600", "/~._-", "/!*'();:@&=+$,/?#[]",
             "/%25", "\x00\x7f", ""]
    out = []
    for h in hosts:
        for m in methods:
            for extra in (False, True):
                for p in paths:
                    try:
                        r = gg.stepup_url(h, m, extra, p)
                    except ValueError as e:
                        r = {"ValueError": str(e)}
                    out.append([h, m, extra, p, r])
    return out


# ── sign-out ─────────────────────────────────────────────────────────

def _signout_cases(gg, rng):
    domains = [DOMAIN, "", "Example.com", "a..b", "team-b.test", "x"]
    urls = [{"domain": d, "signin_page_url": gg.signin_page_url(d), "sign_out_url": gg.sign_out_url(d),
             "signed_out_url": gg.signed_out_url(d), "signout_origins": sorted(gg.signout_origins(d))} for d in domains]
    ok = [("Content-Type", "text/plain"), ("Sec-Fetch-Site", "same-site"), ("Origin", "https://example.com")]
    header_sets = [ok, [], [("Content-Type", "text/plain")], [("Sec-Fetch-Site", "same-origin")],
                   [("Sec-Fetch-Site", "same-origin"), ("Origin", "null")], [("Origin", "null")],
                   [("Origin", "https://hub.example.com")], [("Origin", "https://people.example.com")],
                   [("Origin", "https://auth.example.com")], [("Origin", "https://grafana.example.com")],
                   [("Origin", "https://example.com/")], [("Origin", " https://example.com ")],
                   [("Origin", "HTTPS://EXAMPLE.COM")], [("Sec-Fetch-Site", "cross-site"), ("Origin", "https://example.com")],
                   [("Sec-Fetch-Site", " Same-Origin ")], [("Sec-Fetch-Site", "SAME-SITE"), ("Origin", "https://example.com")],
                   [("Sec-Fetch-Site", "none")], [("Sec-Fetch-Site", "x" * 40)], [("Sec-Fetch-Site", "")],
                   [("Sec-Fetch-Site", ""), ("Origin", "https://example.com")],
                   [("Content-Type", "application/x-www-form-urlencoded"), ("Sec-Fetch-Site", "same-origin")],
                   [("Content-Type", " TEXT/PLAIN ; charset=utf-8"), ("Sec-Fetch-Site", "same-origin")],
                   [("Content-Type", ""), ("Sec-Fetch-Site", "same-origin")],
                   [("Content-Type", "text/plain"), ("content-type", "text/plain"), ("Sec-Fetch-Site", "same-origin")],
                   [("Sec-Fetch-Site", "same-origin"), ("sec-fetch-site", "same-origin")],
                   [("Origin", "https://example.com"), ("ORIGIN", "https://example.com")],
                   [("Content-Type", "multipart/form-data; boundary=x"), ("Origin", "https://example.com")],
                   [("Content-Type", "text/plain;"), ("Origin", "https://example.com")],
                   [("Content-Type", "text/plainx"), ("Origin", "https://example.com")],
                   [("Sec-Fetch-Site", "same-origin\u00a0")], [("Sec-Fetch-Site", "\u00c9t\u00e9")],
                   [("Content-Type", "\u00a0text/plain\x85"), ("Sec-Fetch-Site", "same-origin")]]
    methods = ["POST", "GET", "HEAD", "", "post", "P" * 30, "\u00e9" * 20]
    uris = ["/oauth2/sign_out", "/oauth2/sign_out?rd=x", "/oauth2/sign_out/", "/", ""]
    out = []
    for d in [DOMAIN, "", "a..b", "team-b.test"]:
        for h in header_sets:
            for m in methods:
                for u in uris:
                    out.append([m, u, [list(p) for p in h], d, gg.signout_refusal(m, u, _msg(h), d)])
    return urls, out


# ── log_session_id ───────────────────────────────────────────────────

def _session_id_cases(gg):
    claims = ['{}', '{"sid": "abc"}', '{"sid": "  abc  "}', '{"sid": ""}', '{"sid": "   "}', '{"sid": 5}',
              '{"sid": null}', '{"sid": "\\u00a0x\\u2028"}', '{"auth_time": 1700000000}', '{"auth_time": true}',
              '{"auth_time": 1.5}', '{"auth_time": "1"}', '{"auth_time": -0}', '{"auth_time": ' + "9" * 40 + "}",
              '{"auth_time": 1e3}', '{"sid": "", "auth_time": 7}', '{"sid": 1, "auth_time": 7}',
              '{"sid": "x", "auth_time": 7}', '{"sid": "\\t", "auth_time": 0}']
    users = ["", "bob", "Bob", "B\u00d6B", "\u0130x", "\u03a3\u03a3"]
    return [[c, u, gg.log_session_id(json.loads(c), u)] for c in claims for u in users]


def generate_session_vectors():
    gg = _load()
    rng = random.Random(SEED)
    urls, signout = _signout_cases(gg, rng)
    return {
        "jwt": [_jwt_case(gg, t) for t in _jwt_tokens(rng)],
        "identity": _identity_cases(gg, rng),
        "return_path": _return_cases(gg, rng),
        "stepup_url": _stepup_cases(gg, rng),
        "urls": urls,
        "signout_refusal": signout,
        "log_session_id": _session_id_cases(gg),
    }
