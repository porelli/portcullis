#!/usr/bin/env python3
"""Build fuzz/seeds/<target>/ from mcp-gate's fixed oracle vectors.

Stdlib only, deterministic (cases spread evenly, no randomness): run it
from anywhere, `python3 -I mcp-gate/fuzz/make_seeds.py`, and commit the
result. `make_seeds.py <dir>` writes into <dir> instead
(`rust-hardening.sh seeds` compares that with the committed fuzz/seeds/).
The seeds are small (at most MAX_FILES per target, each at most
MAX_BYTES): libFuzzer grows its own corpus from them in CI's scratch
directory, never here. tests/fuzz_regressions.rs replays every seed on
each `cargo test`; .github/ci/mcp-gate-fuzz-diff.sh runs them (and CI's
corpus) through the Go oracle and the Rust gate.

Input formats: fuzz/src/harness.rs's header. No seed carries a fixture
secret: anything with RDSECRET in it is left out (the age identities
below are made here from fixed, public bytes).
"""

import base64
import gzip
import hashlib
import json
import pathlib
import shutil
import sys

GATE = pathlib.Path(__file__).resolve().parent.parent
VEC = GATE / "tests" / "vectors" / "oracle"
OUT = GATE / "fuzz" / "seeds"
MAX_FILES = 40
MAX_BYTES = 8192


def vec(name):
    data = (VEC / name).read_bytes()
    if name.endswith(".gz"):
        data = gzip.decompress(data)
    return json.loads(data)


def spread(items, n):
    """n items spread evenly over the list (all of them when fewer)."""
    items = list(items)
    if len(items) <= n:
        return items
    step = len(items) / n
    return [items[int(i * step)] for i in range(n)]


def seg(s):
    """One generator segment: text or hex, `count` times."""
    if s is None:
        return None
    if "text" in s:
        one = s["text"].encode()
    elif "hex" in s:
        one = bytes.fromhex(s["hex"])
    else:
        one = b""
    return one * max(1, s.get("count", 1))


def segs(v):
    if v is None:
        return None
    if isinstance(v, dict):
        return seg(v)
    return b"".join(seg(s) for s in v)


def small(items, limit=MAX_BYTES):
    return [i for i in items if i is not None and len(i) <= limit]


# ------------------------------------------------------------- JOSE


def jws_compact():
    return [c["token"].encode() for c in spread(vec("jws.json")["cases"], 40)]


def jwt_claims():
    return [segs(c["payload"]) for c in spread(vec("claims.json")["cases"], 40)]


def jwks_set():
    bodies = [segs(c["body"]) for c in vec("jwks.json")["cases"] if c["status"] == 200]
    return spread(small(bodies), 40)


# ------------------------------------------------------------- config


def gate_file():
    return spread(small(segs(c["in"]) for c in vec("config_file.json.gz")["cases"]), 40)


def creds_file():
    return spread(small(segs(c["in"]) for c in vec("creds_file.json.gz")["cases"]), 40)


def user_attributes():
    return spread(small(segs(c["in"]) for c in vec("user_attributes.json.gz")["cases"]), 40)


def signin_rule():
    return spread(small(segs(c["in"]) for c in vec("signin_rule.json.gz")["rules"]), 40)


# ------------------------------------------------------------- age


def age_armor_decrypt():
    out = []
    for c in spread(vec("age_decrypt.json.gz")["cases"], 40):
        flags = (1 if c["armored"] else 0) | (2 if c["max"] <= 64 else 0)
        out.append(bytes([flags]) + segs(c["input"]))
    return out


CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32(hrp, data):
    def polymod(values):
        gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
        chk = 1
        for v in values:
            b = chk >> 25
            chk = (chk & 0x1FFFFFF) << 5 ^ v
            for i in range(5):
                chk ^= gen[i] if (b >> i) & 1 else 0
        return chk

    acc, bits, five = 0, 0, []
    for b in data:
        acc = acc << 8 | b
        bits += 8
        while bits >= 5:
            bits -= 5
            five.append(acc >> bits & 31)
    if bits:
        five.append(acc << (5 - bits) & 31)
    expand = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    pm = polymod(expand + five + [0] * 6) ^ 1
    check = [pm >> 5 * (5 - i) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in five + check)


def age_identity_file():
    key = bech32("age-secret-key-", hashlib.sha256(b"mcp-gate fuzz seed").digest()).upper()
    other = bech32("age-secret-key-", hashlib.sha256(b"mcp-gate fuzz seed 2").digest()).upper()
    made = [
        f"{key}\n",
        f"# created: 2026-12-25\n# public key: x\n{key}\n",
        f"{key}\r\n",
        f"{key}\n{other}\n",
        f"{key.lower()}\n",
        f"{key[:-1]}\n",
        "\n",
    ]
    out = [m.encode() for m in made]
    out += [segs(c["input"]) for c in vec("age_identity.json")["cases"]]
    return out


# ------------------------------------------------------------- arguments


def canon_arguments():
    v = vec("canon.json.gz")
    return spread(small(segs(c["input"]) for c in v["fixed"] + v["random"]), 40)


def head(headers, body):
    """jsonrpc_decode's input: `Name: value` lines, a blank line, the body."""
    lines = []
    for k, val in headers:
        if "\n" in k or "\n" in val or ": " in k or not k:
            return None
        lines.append(f"{k}: {val}\n")
    return "".join(lines).encode() + b"\n\n" + body


def jsonrpc_decode():
    out = [head(c["headers"], segs(c["body"])) for c in spread(vec("protocol.json.gz")["cases"], 24)]
    out += [head([], segs(c["body"])) for c in spread(vec("jsonrpc_decode.json.gz")["cases"], 10)]
    out += [head([], segs(c["body"])) for c in spread(vec("call_params.json.gz")["decode"], 6)]
    return small(out)


def gob_cursor():
    # Only canonical padded base64url cursors (Go's URLEncoding): the
    # base64 module's leniency (stray characters, wrong padding, data after
    # padding, trailing bits) differs between Python releases, and the
    # seeds must be the same on every one.
    alphabet = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    out = []
    for c in spread(vec("cursor.json.gz")["cases"], 40):
        text = segs(c["cursor"])
        body = text.rstrip(b"=")
        if not text or len(text) % 4 or len(text) - len(body) > 2 or not set(body) <= alphabet:
            continue
        raw = base64.urlsafe_b64decode(text)
        if base64.urlsafe_b64encode(raw) != text:
            continue
        out.append(raw)
    return out


def policy_match():
    p = vec("policy.json")
    out = [f"{c['pattern']}\0{c['tool']}\0{c['method']}".encode() for c in spread(p["match"], 32)]
    out += [f"*\0{c['name']}\0".encode() for c in spread(p["valid_tool_name"], 8)]
    return out


def normalize_host_target():
    hosts = [c["host"] for c in vec("normalize_host.json.gz")["cases"]]
    targets = [c["target"] for c in vec("target.json.gz")["cases"]]
    pairs = zip(spread(hosts, 40), spread(targets, 40) * 2)
    return [f"{h}\n{t}".encode() for h, t in pairs]


# ------------------------------------------------------------- upstream


def sse_client_parse():
    out = []
    for i, c in enumerate(spread(vec("sse_frames.json.gz")["parse"], 40)):
        flags = (i * 7) % 64 | (0x40 if 0 < c["max_event"] <= 512 else 0)
        out.append(bytes([flags]) + segs(c["script"]))
    return small(out)


def upstream_messages():
    out = []
    tools = vec("filter_tools.json")["cases"]
    for c in spread(tools, 8):
        listed = {"tools": [{"name": n, "inputSchema": {"type": "object"}} for n in c["tools"]]}
        out.append(b"\0" + json.dumps(listed).encode())
    for c in spread(vec("relay_input_requests.json.gz")["cases"], 10):
        out.append(b"\1" + segs(c["first"]))
    out += [
        b'\2{"messages":[],"resultType":"input_required","inputRequests":{}}',
        b'\3{"contents":[{"uri":"x://y","text":"t"}]}',
        b'\4{"prompts":[{"name":"p"}],"nextCursor":"c"}',
        b'\5{"resources":[{"uri":"x://y","name":"r"}],"resourceTemplates":[]}',
        b'\7[{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"2.0","method":"m"}]',
    ]
    for c in spread(vec("elicit_schema.json.gz")["cases"], 10):
        try:
            schema = json.loads(c["schema"])
        except ValueError:
            continue
        out.append(b"\6" + json.dumps({"message": "m", "requestedSchema": schema}).encode())
    for c in spread(vec("url_elicitation.json")["cases"], 5):
        params = {"mode": "url", "message": "m", "url": c["url"], "elicitationId": "e"}
        out.append(b"\6" + json.dumps(params).encode())
    return small(out)


# ------------------------------------------------------------- the Hub


OPS = {"mint": 0, "create": 1, "consume": 2}


def hubapi_answers():
    cases = [c for c in vec("hubapi_answers.json.gz")["cases"] if c["op"] in OPS]
    out = []
    for c in spread(cases, 40):
        out.append(bytes([OPS[c["op"]]]) + b"".join(bytes.fromhex(p) for p in c["resp"]))
    return small(out)


# ------------------------------------------------------------- the log port


def logport_query():
    return [segs(c["query"]) for c in spread(vec("log_query.json.gz")["cases"], 40)]


def access_log_read():
    v = vec("read_pages.json.gz")
    tpl = v["line_template"]

    def line(sec, r):
        t = f"2026-11-17T08:{sec // 60 % 60:02d}:{sec % 60:02d}.{sec:09d}Z"
        return tpl.replace("{T}", t).replace("{R}", r).encode()

    good = b"".join(line(s, f"https://r{s % 3}.example.com/mcp") for s in range(12))
    cursors = [segs(c["input"]) for c in spread(v["cursors"], 14)]
    for c in v["cases"]:
        for q in c["queries"]:
            if q["cursor"]:
                cursors.append(q["cursor"].encode())
    cursors = spread(sorted(set(cursors)), 20)
    files = [good, good[:-40], good + b"\0\0\0", b"{}\n" * 5, b"", good.replace(b"Z", b"+02:00")]
    out = [b"\n" + f for f in files]
    out += [c + b"\n" + files[i % len(files)] for i, c in enumerate(cursors) if b"\n" not in c]
    return small(out)


def http_request():
    reqs = [
        b"GET /v1/log HTTP/1.1\r\nHost: mcp-gate\r\n\r\n",
        b"GET /v1/log?limit=2&from=2026-11-17T00:00:00Z HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /v1/log?cursor=bWcyfDB8MHww HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        b"POST /v1/log HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc",
        b"GET /v1/log HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"GET /v1/log HTTP/1.0\r\n\r\n",
        b"GET * HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET http://x/v1/log HTTP/1.1\r\nHost: y\r\n\r\n",
        b"GET /v1/log HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
        b"GET /v1/log HTTP/1.1\r\n Host: x\r\n\r\n",
        b"GET /v1/log HTTP/1.1\nHost: x\n\n",
        b"GET /v1/log HTTP/1.1\r\nHost: x\r\n\r\nGET /v1/log HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /v1/%2e%2e/log HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /v1/log HTTP/9.9\r\nHost: x\r\n\r\n",
        b"\r\n\r\nGET /v1/log HTTP/1.1\r\nHost: x\r\n\r\n",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        b"GET /v1/log HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
        b"GET /v1/log HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\na",
        b"GET /v1/log?" + b"limit=1&" * 200 + b" HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /v1/log HTTP/1.1\r\nHost: x\r\nX: " + b"a" * 2000 + b"\r\n\r\n",
    ]
    reqs += [b"GET /v1/log?" + segs(c["query"]) + b" HTTP/1.1\r\nHost: x\r\n\r\n"
             for c in spread(vec("log_query.json.gz")["cases"], 10)]
    return reqs


TARGETS = {
    "jws_compact": jws_compact,
    "jwt_claims": jwt_claims,
    "jwks_set": jwks_set,
    "gate_file": gate_file,
    "creds_file": creds_file,
    "age_armor_decrypt": age_armor_decrypt,
    "age_identity_file": age_identity_file,
    "user_attributes": user_attributes,
    "signin_rule": signin_rule,
    "canon_arguments": canon_arguments,
    "jsonrpc_decode": jsonrpc_decode,
    "gob_cursor": gob_cursor,
    "policy_match": policy_match,
    "normalize_host_target": normalize_host_target,
    "sse_client_parse": sse_client_parse,
    "upstream_messages": upstream_messages,
    "hubapi_answers": hubapi_answers,
    "logport_query": logport_query,
    "access_log_read": access_log_read,
    "http_request": http_request,
}


def main():
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else OUT
    for name, build in TARGETS.items():
        d = out / name
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
        kept = 0
        for data in build():
            if data is None or len(data) > MAX_BYTES or kept >= MAX_FILES:
                continue
            if b"rdsecret" in data.lower():
                continue
            p = d / hashlib.sha1(data).hexdigest()
            if p.exists():
                continue
            p.write_bytes(data)
            kept += 1
        print(f"{name}: {len(list(d.iterdir()))} seeds")


if __name__ == "__main__":
    main()
