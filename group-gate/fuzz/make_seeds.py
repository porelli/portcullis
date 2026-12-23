#!/usr/bin/env python3
"""Build fuzz/seeds/<target>/ from group-gate's fixed test vectors.

Stdlib only, deterministic (every k-th case, no randomness): run it from
anywhere, `python3 -I group-gate/fuzz/make_seeds.py`, and commit the result.
`make_seeds.py <dir>` writes into <dir> instead (`rust-hardening.sh seeds`
compares that with the committed fuzz/seeds/).
The seeds are small (at most MAX_FILES per target, each at most MAX_BYTES):
libFuzzer grows its own corpus from them in CI's scratch directory, never
here. tests/fuzz_regressions.rs replays every seed on each `cargo test`.
"""

import base64
import json
import hashlib
import pathlib
import shutil
import sys
import urllib.parse

GATE = pathlib.Path(__file__).resolve().parent.parent
VEC = GATE / "tests" / "vectors"
PKI = GATE / "tests" / "fixtures" / "pki"
OUT = GATE / "fuzz" / "seeds"
MAX_FILES = 40
MAX_BYTES = 8192


def vec(name):
    with open(VEC / f"{name}.json", encoding="utf-8") as f:
        return json.load(f)


def spread(items, n):
    """n items spread evenly over the list (all of them when fewer)."""
    items = list(items)
    if len(items) <= n:
        return items
    step = len(items) / n
    return [items[int(i * step)] for i in range(n)]


def latin1(s):
    """A header value as the gate gets it (one byte per code point); None
    when it can't be sent at all."""
    try:
        return s.encode("latin-1")
    except UnicodeEncodeError:
        return None


def pem_body(path):
    lines = path.read_text(encoding="ascii").splitlines()
    return "".join(l for l in lines if not l.startswith("-----"))


def client_cert():
    out = []
    for leaf in sorted(PKI.glob("leaf-*.pem")):
        body = pem_body(leaf)
        out.append(urllib.parse.quote_plus(body).encode())  # Traefik's header
        out.append(body.encode())
    certs = vec("certs")
    out += [h["raw"].encode() for h in spread(certs["headers"], 10)]
    out += [latin1(i["raw"]) for i in spread(certs["info"], 10)]
    return out


def x509_der():
    certs = vec("certs")
    out = [base64.b64decode(pem_body(PKI / "yubikey-ca.pem"))]
    out += [base64.b64decode(pem_body(PKI / n)) for n in ("crl-full.pem", "crl-delta.pem")]
    out += [(PKI / "leaf-alice-yubikey.pem").read_bytes()]
    out += [base64.b64decode(l["der"]) for l in spread(certs["leaves"], 8)]
    out += [base64.b64decode(l["der"]) for l in spread(certs["leaf_mutations"], 8)]
    out += [base64.b64decode(c["data"]) for c in spread(certs["crls"], 6)]
    out += [base64.b64decode(c["data"]) for c in spread(certs["crl_mutations"], 8)]
    return out


def token():
    return [latin1(j["token"]) for j in spread(vec("session")["jwt"], MAX_FILES)]


def request_path():
    paths = vec("paths")["paths"]
    out = [latin1(p["raw"]) for p in spread(paths["suite"], 12)]
    out += [latin1(p["raw"]) for p in spread(paths["hostile"], 8)]
    out += [latin1(p["raw"]) for p in spread(paths["utf8"], 4)]
    out += [latin1(p["raw"]) for p in spread(paths["pr164"], 4)]
    out += [latin1(r[0]) for r in spread(vec("session")["return_path"], 6)]
    out += [latin1(h["input"]) for h in spread(vec("hosts")["hostnames"], 6)]
    return out


def public_guard():
    out = []
    for r in spread(vec("public_guard")["requests"], MAX_FILES):
        lines = [r["uri"]] + [f"{k}: {v}" for k, v in r["headers"]]
        out.append(latin1("\n".join(lines)))
    return out


def rules():
    out = []
    data = vec("rules")
    evals = data["evals"]
    for i, case in enumerate(spread(data["cases"], MAX_FILES)):
        have, set_up, held = evals[i % len(evals)]
        head = bytes([(x or 0) & 0xFF for x in (case["on"], have, set_up, held)])
        out.append(head + json.dumps(case["rule"]).encode())
    return out


def json_docs():
    out = [d["text"].encode() for d in spread(vec("vpn")["docs"], 8)]
    out += [p.encode() for p in vec("vpn")["binding"]["policies"]]
    out += [d["text"].encode() for d in spread(vec("impersonation")["docs"], 8)]
    out += [d["text"].encode() for d in spread(vec("attributes")["docs"], 8)]
    out += [c["doc"].encode() for c in vec("public_guard")["configs"]][:4]
    return out


def http_response():
    out = []
    for v in spread(vec("http_client")["vectors"], MAX_FILES):
        out.append("".join(part for part, _ in v["raw"]).encode("latin-1"))
    return out


def decide():
    out, seen = [], set()
    for r in vec("requests")["requests"]:
        if "path" not in r or "headers" not in r:
            continue
        key = (r["test"][0], r["path"].split("?")[0])
        if key in seen:
            continue
        seen.add(key)
        head = ["GET " + r["path"]]
        head += [f"{k}: {v}" for k, v in r["headers"]
                 if k not in ("Accept-Encoding", "User-Agent", "Connection")]
        out.append(latin1("\n".join(head)))
    return spread(out, MAX_FILES)


TARGETS = {
    "client_cert": client_cert,
    "x509_der": x509_der,
    "token": token,
    "request_path": request_path,
    "public_guard": public_guard,
    "rules": rules,
    "json_docs": json_docs,
    "http_response": http_response,
    "decide": decide,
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
            (d / hashlib.sha1(data).hexdigest()).write_bytes(data)
            kept += 1
        print(f"{name}: {len(list(d.iterdir()))} seeds")


if __name__ == "__main__":
    main()
