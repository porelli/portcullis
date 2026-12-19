"""The Python suite's request-level cases and tests/signin_vectors.json as HTTP requests.

1. `suite(...)`: every request tests/test_group_gate.py sends to the gate,
   as tests/gate_diff/record_requests.py recorded it from Python's
   Handler.do_GET (group-gate/tests/vectors/requests.json: the path, the
   headers in wire order, every file the gate read and the VPN mode). Each
   is replayed with the files it saw (written into the fixture tree before
   the request) on a gate pair started with its VPN mode, its timestamps
   shifted by (now − recorded now): documents' ISO times and an
   impersonation token's `pc_imp.until`, so nothing the test made expires
   or starts in between. What can't be rebuilt: the test's CRL cache
   (patched in memory; the pair reads the fixture CRLs) and the requests
   made with the domain switched off (Rust refuses to start then: skipped).
   An access token's signature segment is replaced by a GDSECRET marker
   when that keeps it a valid base64url segment (the secret scan).
2. `signin(...)`: every tests/signin_vectors.json case. Cases with the same
   switched-on methods share one policy (one template and one host
   `sv<i>.example.com` per case); a signed-in request with the case's amr
   (plus the YubiKey / browser leaf when the amr names mtls / file) goes to
   its host. Each `error` / `reject` case is a policy of its own (the gate
   must refuse it) with one request.
"""

import base64
import binascii
import json
import re
from pathlib import Path

from fixtures import DOMAIN, SECRETS, policy_doc, token

REPO = Path(__file__).resolve().parent.parent.parent
REQUESTS = REPO / "group-gate" / "tests" / "vectors" / "requests.json"
SIGNIN = REPO / "tests" / "signin_vectors.json"

FILE_KINDS = ("policy", "portal", "attributes", "vpn", "impersonation", "yubikey_ca", "browser_ca", "revoked")
TIMED = ("policy", "vpn", "impersonation")
ISO_RE = re.compile(rb'"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)"')
SEGMENT_RE = re.compile(r"[A-Za-z0-9_-]+")


class SuiteRequest:
    """One recorded request: `config` (vpn mode, public enrolment) picks the
    gate pair; `files(delta)` the file states; `raw(delta)` the head."""

    def __init__(self, rec, contents, index):
        self.rec = rec
        self.index = index
        self.config = (rec["vpn_mode"], bool(rec["vpn_public_enrol"]))
        self.test = "/".join(rec["test"] or ["?"])
        self._contents = contents

    @property
    def canonical(self) -> bytes:
        """What the accepted-case hash covers: the recorded head, unshifted."""
        return self._head(self.rec["headers"])

    def files(self, delta: int) -> dict:
        out = {}
        for kind in FILE_KINDS:
            f = self.rec["files"][kind]
            k = f["kind"]
            if k == "file":
                data = base64.b64decode(self._contents[f["sha"]])
                out[kind] = shift_iso(data, delta) if kind in TIMED else data
            elif k == "dir":
                out[kind] = "dir"
            elif k == "unreadable":
                out[kind] = "unreadable"
            else:  # missing, or a stat error (a path under a file): nothing there
                out[kind] = None
        return out

    def raw(self, delta: int) -> bytes:
        headers = []
        for name, value in self.rec["headers"]:
            if name.lower() in ("x-forwarded-access-token", "authorization"):
                value = shift_token(value, delta)
            headers.append([name, value])
        return self._head(headers)

    def _head(self, headers) -> bytes:
        out = f"GET {self.rec['path']} HTTP/1.1\r\n".encode("latin-1")
        for name, value in headers:
            out += name.encode("latin-1") + b": " + value.encode("latin-1") + b"\r\n"
        return out + b"\r\n"


def shift_iso(data: bytes, delta: int) -> bytes:
    """Every quoted ISO timestamp moved by delta seconds (same text format)."""
    import calendar
    import time

    def sub(m):
        y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
        if not (1971 <= y <= 9000):
            return m.group(0)
        try:
            t = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0)) + delta
            if not (0 < t < 253402300799):
                return m.group(0)
            st = time.gmtime(t)
        except (ValueError, OverflowError):
            return m.group(0)
        frac = m.group(7) or b""
        return b'"' + time.strftime("%Y-%m-%dT%H:%M:%S", st).encode() + frac + m.group(8) + b'"'

    return ISO_RE.sub(sub, data)


def _unb64(seg: str):
    try:
        return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
    except (binascii.Error, ValueError):
        return None


def shift_token(value: str, delta: int) -> str:
    """A token (optionally `Bearer `-prefixed) with pc_imp.until moved by delta
    and its signature segment replaced by a secret marker, where that changes
    nothing else about how it parses."""
    prefix = ""
    v = value
    if v.startswith("Bearer "):
        prefix, v = "Bearer ", v[7:]
    parts = v.split(".")
    if len(parts) != 3:
        return value
    head, body, sig = parts
    if SEGMENT_RE.fullmatch(sig or "") and len(sig) % 4 != 1:
        sig = SECRETS.new()
    raw = _unb64(body) if SEGMENT_RE.fullmatch(body or "") else None
    if raw is not None:
        try:
            claims = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            claims = None
        imp = claims.get("pc_imp") if isinstance(claims, dict) else None
        until = imp.get("until") if isinstance(imp, dict) else None
        if type(until) in (int, float) and until == until and abs(until) < 1e15 \
                and raw.strip().startswith(b"{") and json.dumps(claims).encode() == raw:
            imp["until"] = type(until)(until + delta)
            body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return prefix + ".".join((head, body, sig))


def suite(path: Path = REQUESTS):
    """(requests, skipped) — skipped counts the domain-off requests."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    out, skipped = [], 0
    for i, rec in enumerate(doc["requests"]):
        if "path" not in rec:  # an `event: print` entry (a test's own direct call)
            continue
        if rec["domain"] != DOMAIN or not rec["domain_ok"]:
            skipped += 1
            continue
        out.append(SuiteRequest(rec, doc["contents"], i))
    return out, skipped


# --- sign-in vectors ------------------------------------------------------------------

class SigninCase:
    def __init__(self, label, policy, raw):
        self.label = label
        self.policy = policy
        self.raw = raw


def _request(host, have, pki, now):
    claims = {"amr": have, "preferred_username": "bob", "sid": "sv"}
    lines = [("X-Forwarded-Host", host), ("X-Forwarded-Uri", "/"), ("X-Forwarded-Method", "GET"),
             ("X-Auth-Request-Preferred-Username", "bob"), ("X-Auth-Request-Groups", ""),
             ("X-Auth-Request-Email", "bob@example.com"), ("X-Forwarded-Access-Token", token(claims))]
    if "mtls" in have:
        lines.append(("X-Forwarded-Tls-Client-Cert", pki.cert_header("bob-yubikey")))
    elif "file" in have:
        lines.append(("X-Forwarded-Tls-Client-Cert", pki.cert_header("bob-browser")))
    head = b"GET / HTTP/1.1\r\n" + b"".join(f"{k}: {v}\r\n".encode("latin-1") for k, v in lines)
    return head + b"Connection: close\r\n\r\n"


def _policy(methods, templates, hosts):
    doc = policy_doc()
    first = next(iter(templates))
    doc.update(methods=sorted(methods), templates=templates, default=first, hosts=hosts,
               core={h: first for h in doc["core"]}, people={})
    for name in ("groups", "path_groups", "public_paths"):
        doc.pop(name, None)
    return doc


def signin(pki, now, path: Path = SIGNIN):
    """SigninCase list: one per request (a shared policy object per method set)."""
    cases = json.loads(path.read_text(encoding="utf-8"))["cases"]
    groups, single = {}, []
    for i, c in enumerate(cases):
        if "error" in c or c.get("reject"):
            single.append((i, c))
        else:
            groups.setdefault(tuple(sorted(c["on"])), []).append((i, c))
    out = []
    for on, members in groups.items():
        templates = {f"sv{i}": c["compiled"] for i, c in members}
        hosts = {f"sv{i}.{DOMAIN}": f"sv{i}" for i, c in members}
        doc = _policy(on, templates, hosts)
        for i, c in members:
            out.append(SigninCase(f"signin/{i} {c['name']}", doc, _request(f"sv{i}.{DOMAIN}", c["have"], pki, now)))
    for i, c in single:
        rule = c.get("compiled", c.get("rule"))
        methods = c.get("on", ["passkey_synced", "passkey_device", "security_key", "yubikey_cert", "password",
                               "browser_cert", "totp"])
        doc = _policy(methods, {f"sv{i}": rule}, {f"sv{i}.{DOMAIN}": f"sv{i}"})
        out.append(SigninCase(f"signin/{i} {c['name']}", doc, _request(f"sv{i}.{DOMAIN}", ["hwk"], pki, now)))
    return out
