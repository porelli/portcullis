"""Fixtures and shared helpers of the enroll differential harness (stdlib only).

- the fixture secrets (every one embeds the marker RDSECRET<n>) and the
  environment both binaries get;
- a raw HTTP/1.1 client that keeps the exact answer bytes (status line,
  header order, Content-Length or the chunk sizes, how the connection
  ended);
- a threaded raw HTTP/1.1 server the fakes build on (each request kept
  as bytes);
- DER / PEM / OpenSSH-certificate readers for the D3 shapes, an ES256
  verifier for the id_token, and the secret scan.
"""
import base64
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import threading
import time

MARK = "RDSECRET"

# The fixture secrets (contract sizes: the invite secrets >= 32 bytes).
CLIENT_SECRET = "0123456789abcdef0123456789abcdef-client-" + MARK + "1"
API_SECRET = "0123456789abcdef0123456789abcdef-api-" + MARK + "2"
NODEADM_SECRET = "fedcba9876543210fedcba9876543210-nodeadm-" + MARK + "3"
KC_SECRET = "0123456789abcdef0123456789abcdef-kc-" + MARK + "4"
LDAP_PW = "ldap-bind-" + MARK + "5"
KC_TOKEN = "kc-access-" + MARK + "6"
WRONG_BEARER = "0123456789abcdef0123456789abcdef-wrong-" + MARK + "7"
FIXTURE_SECRETS = [CLIENT_SECRET, API_SECRET, NODEADM_SECRET, KC_SECRET, LDAP_PW, KC_TOKEN, WRONG_BEARER]

DOMAIN = "example.org"
BASE_DN = "dc=portcullis,dc=local"
BIND_DN = "uid=admin,ou=people,dc=portcullis,dc=local"

# Fixed loopback ports: the same env (and so the same log lines) on both sides.
VAULT_PORT = 18200
LDAP_PORT = 13890
KC_PORT = 18080
DEAD_PORT = 18999  # nothing listens here
LISTENERS = {"public": 8443, "api": 8444, "oidc": 8445, "local": 8446}


def env_for(work, extra=None):
    """The environment both binaries start with (work: the scenario dir)."""
    sec = os.path.join(work, "secrets")
    env = {
        "VAULT_ADDR": "http://127.0.0.1:%d" % VAULT_PORT,
        "VAULT_ROLE_ID_FILE": os.path.join(work, "vault", "role-id"),
        "VAULT_SECRET_ID_FILE": os.path.join(work, "vault", "secret-id"),
        "LLDAP_URL": "ldap://127.0.0.1:%d" % LDAP_PORT,
        "LLDAP_BIND_PASSWORD": LDAP_PW,
        "PORTCULLIS_DOMAIN": DOMAIN,
        "ENROLL_SECRETS_DIR": sec,
        "KEYCLOAK_URL": "http://127.0.0.1:%d" % KC_PORT,
        "GATE_MAP_FILE": os.path.join(work, "group-gate-map.conf"),
        "ENROLL_DIFF_CLOCK_FILE": os.path.join(work, "clock"),
    }
    for k, v in (extra or {}).items():
        if v is None:
            env.pop(k, None)
        else:
            env[k] = v
    return env


def write_fixture_files(work, role_id, secret_id, files=None):
    """The secret files main reads (and the group-gate map)."""
    sec = os.path.join(work, "secrets")
    os.makedirs(sec, mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(work, "vault"), mode=0o700, exist_ok=True)
    base = {
        "secrets/invite-client-secret": CLIENT_SECRET + "\n",
        "secrets/invite-api-secret": API_SECRET + "\n",
        "secrets/nodeadm-api-secret": NODEADM_SECRET + "\n",
        "secrets/keycloak-client-secret": KC_SECRET + "\n",
        "vault/role-id": role_id,
        "vault/secret-id": secret_id,
        "group-gate-map.conf": "hub=lldap_admin\ndirectory = console_admins\nphotos=users_photos\n",
    }
    for k, v in (files or {}).items():
        if v is None:
            base.pop(k, None)
        else:
            base[k] = v
    for rel, content in base.items():
        p = os.path.join(work, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(content.encode() if isinstance(content, str) else content)
    return sorted(base)


# ---------------------------------------------------------------- time

def rfc3339(t):
    """Go's RFC3339Nano of a Unix time (float seconds, UTC)."""
    sec = int(t // 1)
    ns = int(round((t - sec) * 1e9))
    s = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(sec))
    if ns:
        s += ("." + "%09d" % ns).rstrip("0")
    return s + "Z"


def parse_rfc3339(s):
    m = re.match(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$", s)
    if not m:
        return None
    import calendar
    t = calendar.timegm(tuple(int(m.group(i)) for i in range(1, 7)) + (0, 0, 0))
    if m.group(7):
        t += float("0" + m.group(7))
    z = m.group(8)
    if z != "Z":
        sign = 1 if z[0] == "+" else -1
        t -= sign * (int(z[1:3]) * 3600 + int(z[4:6]) * 60)
    return t


# ---------------------------------------------------------------- raw HTTP client

class Answer:
    """One exchange as the client saw it."""

    def __init__(self):
        self.raw = b""
        self.heads = []  # [(status_line, [(name, value)], framing, body)]
        self.end = ""  # "fin", "rst", "open", "timeout", "refused"
        # Which path ended the read: "socket_timeout" (no byte for the
        # socket's timeout), "deadline" (bytes kept coming past the step's
        # monotonic deadline), "fin", "rst" or "refused".
        self.ended_by = ""
        self.err = ""

    def final(self):
        for h in reversed(self.heads):
            if not h[0].split(" ")[1:2] or not h[0].split(" ")[1].startswith("1"):
                return h
        return self.heads[-1] if self.heads else None

    @property
    def status(self):
        f = self.final()
        if not f:
            return 0
        try:
            return int(f[0].split(" ")[1])
        except (IndexError, ValueError):
            return 0

    def header(self, name):
        f = self.final()
        if not f:
            return None
        for k, v in f[1]:
            if k.lower() == name.lower():
                return v
        return None

    @property
    def body(self):
        f = self.final()
        return f[3] if f else b""


def _parse_answers(b, head_request=False):
    """The answers at the start of b: [(status_line, headers, framing, body)], rest."""
    out = []
    at = 0
    while at < len(b):
        end = b.find(b"\r\n\r\n", at)
        if end < 0:
            break
        head = b[at:end].decode("latin-1")
        lines = head.split("\r\n")
        status = lines[0]
        hdrs = []
        for l in lines[1:]:
            k, _, v = l.partition(":")
            hdrs.append((k, v.strip(" \t")))
        at = end + 4
        code = status.split(" ")[1] if len(status.split(" ")) > 1 else ""
        low = {k.lower(): v for k, v in hdrs}
        if code.startswith("1") or code in ("204", "304") or head_request:
            out.append((status, hdrs, "none", b""))
            continue
        if low.get("transfer-encoding", "").lower() == "chunked":
            sizes = []
            body = b""
            ok = False
            while True:
                e = b.find(b"\r\n", at)
                if e < 0:
                    break
                try:
                    n = int(b[at:e].split(b";")[0].strip(), 16)
                except ValueError:
                    break
                at = e + 2
                sizes.append(n)
                if n == 0:
                    # trailer lines until the empty line
                    while True:
                        e = b.find(b"\r\n", at)
                        if e < 0:
                            break
                        line, at = b[at:e], e + 2
                        if not line:
                            ok = True
                            break
                    break
                body += b[at:at + n]
                at += n + 2
            out.append((status, hdrs, "chunked:" + ",".join(map(str, sizes)) + ("" if ok else ":cut"), body))
            continue
        if "content-length" in low:
            try:
                n = int(low["content-length"])
            except ValueError:
                n = 0
            out.append((status, hdrs, "length:%d" % n + ("" if len(b) - at >= n else ":cut"), b[at:at + n]))
            at += n
            continue
        out.append((status, hdrs, "close", b[at:]))
        at = len(b)
    return out, b[at:]


def exchange(port, req, timeout=30.0, host="127.0.0.1", head_request=False):
    """Sends req (bytes) and reads until the server closes (or, for a
    connection it keeps, until the answers are whole and 300 ms pass).
    The step's deadline is monotonic (time.monotonic): a wall-clock jump
    (the Docker VM's clock) can't end a step early; Answer.ended_by says
    which path ended it."""
    a = Answer()
    try:
        c = socket.create_connection((host, port), timeout=5)
    except OSError as e:
        a.end, a.err, a.ended_by = "refused", str(e), "refused"
        return a
    c.settimeout(timeout)
    try:
        c.sendall(req)
    except OSError:
        pass
    buf = b""
    deadline = time.monotonic() + timeout
    while True:
        try:
            d = c.recv(65536)
        except socket.timeout:
            a.end = "open" if _whole(buf, head_request) else "timeout"
            a.ended_by = "socket_timeout"
            break
        except ConnectionResetError:
            a.end = a.ended_by = "rst"
            break
        except OSError as e:
            a.end, a.err, a.ended_by = "rst", str(e), "rst"
            break
        if not d:
            a.end = a.ended_by = "fin"
            break
        buf += d
        if _whole(buf, head_request):
            c.settimeout(0.3)
        elif time.monotonic() > deadline:
            a.end, a.ended_by = "timeout", "deadline"
            break
    c.close()
    a.raw = buf
    a.heads, _ = _parse_answers(buf, head_request)
    return a


def _whole(b, head_request):
    if not b:
        return False
    heads, rest = _parse_answers(b, head_request)
    if not heads or rest:
        return False
    last = heads[-1]
    if last[2].endswith(":cut") or last[2] == "close":
        return False
    return not last[0].split(" ")[1:2] or not last[0].split(" ")[1].startswith("1")


def request(method, target, body=b"", headers=(), host="enroll." + DOMAIN, close=True, cl=None):
    """A request as bytes; Content-Length for a body or a POST / PUT."""
    if isinstance(body, str):
        body = body.encode()
    r = "%s %s HTTP/1.1\r\nHost: %s\r\n" % (method, target, host)
    if close:
        r += "Connection: close\r\n"
    for k, v in headers:
        r += "%s: %s\r\n" % (k, v)
    if cl is not None:
        r += "Content-Length: %s\r\n" % cl
    elif body or method in ("POST", "PUT"):
        r += "Content-Length: %d\r\n" % len(body)
    return r.encode("utf-8", "surrogateescape") + b"\r\n" + body


# ---------------------------------------------------------------- raw HTTP server

class RawRequest:
    def __init__(self, conn, method, target, headers, body, raw):
        self.conn, self.method, self.target, self.headers, self.body, self.raw = conn, method, target, headers, body, raw
        # The request's bytes exactly as received (request line, headers,
        # chunk sizes / extensions, trailers): HttpFake sets it.
        self.wire = raw

    @property
    def path(self):
        return self.target.split("?", 1)[0]

    @property
    def query(self):
        return self.target.split("?", 1)[1] if "?" in self.target else ""

    def header(self, name):
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return None


class HttpFake:
    """A threaded HTTP/1.1 server on 127.0.0.1:port. handle(req) returns
    (status, reason, [(k, v)], body) or a dict {"raw": bytes, "close":
    bool, "delay": s} or {"hang": True} (recorded, never answered). Every request is recorded in self.log.
    Every connection's bytes as received are kept too: once it ends,
    take_wire() gives {conn, requests: [RawRequest, its .wire the exact
    bytes], leftover: the bytes after the last whole request (an aborted
    request, anything sent before the close)} — the raw secret scan."""

    def __init__(self, port):
        self.port = port
        self.lock = threading.Lock()
        self.log = []
        self.wire = []
        self.active = 0
        self.conns = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(256)
        self.stopped = False
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self.stopped = True
        try:
            self.sock.close()
        except OSError:
            pass

    def _accept(self):
        while not self.stopped:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with self.lock:
                self.conns += 1
                self.active += 1
                n = self.conns
            threading.Thread(target=self._serve, args=(c, n), daemon=True).start()

    def _serve(self, c, n):
        buf = b""
        wire = bytearray()
        reqs = []
        pos = 0
        c.settimeout(120)

        def rd():
            d = c.recv(65536)
            wire.extend(d)
            return d
        try:
            while True:
                while b"\r\n\r\n" not in buf:
                    d = rd()
                    if not d:
                        return
                    buf += d
                end = buf.index(b"\r\n\r\n")
                head = buf[:end].decode("latin-1")
                buf = buf[end + 4:]
                lines = head.split("\r\n")
                parts = lines[0].split(" ")
                method, target = parts[0], parts[1] if len(parts) > 1 else ""
                hdrs = []
                for l in lines[1:]:
                    k, _, v = l.partition(":")
                    hdrs.append((k, v.strip()))
                low = {k.lower(): v for k, v in hdrs}
                body = b""
                if low.get("transfer-encoding", "").lower() == "chunked":
                    while True:
                        while b"\r\n" not in buf:
                            d = rd()
                            if not d:
                                return
                            buf += d
                        e = buf.index(b"\r\n")
                        k = int(buf[:e].split(b";")[0], 16)
                        buf = buf[e + 2:]
                        if k == 0:
                            # Trailer lines up to the empty line.
                            while True:
                                while b"\r\n" not in buf:
                                    d = rd()
                                    if not d:
                                        return
                                    buf += d
                                e = buf.index(b"\r\n")
                                line, buf = buf[:e], buf[e + 2:]
                                if not line:
                                    break
                            break
                        while len(buf) < k + 2:
                            d = rd()
                            if not d:
                                return
                            buf += d
                        body += buf[:k]
                        buf = buf[k + 2:]
                else:
                    cl = int(low.get("content-length", "0") or 0)
                    while len(buf) < cl:
                        d = rd()
                        if not d:
                            return
                        buf += d
                    body, buf = buf[:cl], buf[cl:]
                req = RawRequest(n, method, target, hdrs, body, head.encode("latin-1") + b"\r\n\r\n" + body)
                req.wire = bytes(wire[pos:len(wire) - len(buf)])
                pos = len(wire) - len(buf)
                reqs.append(req)
                t0 = time.time()
                out = self.handle(req)
                if isinstance(out, tuple):
                    status, reason, rh, rb = out
                    out = {"raw": self.render(status, reason, rh, rb)}
                if out.get("hang"):
                    # Recorded now; held until the client closes (or 60 s).
                    with self.lock:
                        self.log.append({"conn": n, "req": req, "resp": b"", "close": True, "delay": 0,
                                         "meta": out.get("meta", {})})
                    c.settimeout(60)
                    while rd():
                        pass
                    return
                delay = out.get("delay", 0)
                if delay:
                    time.sleep(delay)
                with self.lock:
                    self.log.append({"conn": n, "req": req, "resp": out.get("raw", b""), "close": bool(out.get("close")),
                                     "delay": round(time.time() - t0, 1) if delay else 0, "meta": out.get("meta", {})})
                if out.get("raw"):
                    c.sendall(out["raw"])
                if out.get("close") or low.get("connection", "").lower() == "close":
                    return
        except (OSError, ValueError):
            return
        finally:
            try:
                # Whatever already arrived and was never read (after a
                # Connection: close request, say) is part of the leftover.
                c.setblocking(False)
                while rd():
                    pass
            except OSError:
                pass
            try:
                c.close()
            except OSError:
                pass
            with self.lock:
                self.wire.append({"conn": n, "requests": reqs, "leftover": bytes(wire[pos:])})
                self.active -= 1

    def take_wire(self, wait=0.0):
        """The ended connections' bytes since the last call; wait: up to
        that long for every open connection to end first."""
        end = time.monotonic() + wait
        while time.monotonic() < end:
            with self.lock:
                if not self.active:
                    break
            time.sleep(0.01)
        with self.lock:
            out, self.wire = self.wire, []
        return out

    @staticmethod
    def render(status, reason, headers, body):
        if isinstance(body, str):
            body = body.encode()
        h = "HTTP/1.1 %d %s\r\n" % (status, reason)
        have_cl = any(k.lower() == "content-length" for k, _ in headers)
        for k, v in headers:
            h += "%s: %s\r\n" % (k, v)
        if not have_cl and status not in (204, 304):
            h += "Content-Length: %d\r\n" % len(body)
        return h.encode("latin-1") + b"\r\n" + body

    def take(self):
        with self.lock:
            out, self.log = self.log, []
        return out

    def handle(self, req):  # pragma: no cover - overridden
        return 404, "Not Found", [], b""


# ---------------------------------------------------------------- DER

def der_read(b, at=0):
    """One TLV at b[at:]: (tag, constructed, content_start, end)."""
    tag = b[at]
    at += 1
    if tag & 0x1F == 0x1F:
        while b[at] & 0x80:
            at += 1
        at += 1
    n = b[at]
    at += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[at:at + k], "big")
        at += k
    return tag, bool(tag & 0x20), at, at + n


def der_children(b, start, end):
    out = []
    at = start
    while at < end:
        t, c, s, e = der_read(b, at)
        out.append((t, c, s, e))
        at = e
    return out


def der_tree(b, start=0, end=None, mask=None, depth=0):
    """The ASN.1 tree as nested lists; primitive values as hex, OCTET
    STRINGs / BIT STRINGs replaced by their length class when mask says so."""
    if end is None:
        end = len(b)
    out = []
    for t, c, s, e in der_children(b, start, end):
        if c and depth < 40:
            out.append([t, der_tree(b, s, e, mask, depth + 1)])
        else:
            v = b[s:e]
            if mask and t in mask:
                out.append([t, "<%d bytes>" % len(v) if mask[t] == "len" else "<masked>"])
            else:
                out.append([t, v.hex()])
    return out


def oid_text(v):
    arcs = []
    n = 0
    for i, x in enumerate(v):
        n = n << 7 | (x & 0x7F)
        if not x & 0x80:
            arcs.append(n)
            n = 0
    if not arcs:
        return ""
    first = arcs[0]
    a, b0 = (0, first) if first < 40 else (1, first - 40) if first < 80 else (2, first - 80)
    return ".".join(map(str, [a, b0] + arcs[1:]))


def _name_text(b, s, e):
    parts = []
    for _, _, rs, re_ in der_children(b, s, e):
        for _, _, as_, ae in der_children(b, rs, re_):
            kids = der_children(b, as_, ae)
            if len(kids) == 2:
                o = oid_text(b[kids[0][2]:kids[0][3]])
                parts.append("%s=%s:%s" % (o, kids[1][0], b[kids[1][2]:kids[1][3]].decode("utf-8", "replace")))
    return ",".join(parts)


def _der_time(b, t, s, e):
    import calendar
    v = b[s:e].decode("ascii", "replace")
    try:
        if t == 0x17:
            yy = int(v[0:2])
            yy += 2000 if yy < 50 else 1900
            rest = v[2:]
        else:
            yy = int(v[0:4])
            rest = v[4:]
        mo, d, h, mi, se = (int(rest[i:i + 2]) for i in range(0, 10, 2))
        return calendar.timegm((yy, mo, d, h, mi, se, 0, 0, 0))
    except (ValueError, IndexError):
        return None


def cert_summary(der, base=None):
    """The D3 shape of a certificate: every tbs field but the serial, the
    key's bytes, the signature and the key identifiers; times relative to
    base (rounded to the hour: Vault's clock is its own)."""
    try:
        _, _, s, e = der_read(der, 0)
        tbs, alg, sig = der_children(der, s, e)[:3]
        f = der_children(der, tbs[2], tbs[3])
        i = 0
        out = {}
        if f[0][0] == 0xA0:
            out["version"] = der[f[0][2]:f[0][3]].hex()
            i = 1
        out["serial_len"] = f[i][3] - f[i][2]
        out["sigalg"] = der_tree(der, f[i + 1][2], f[i + 1][3])
        out["issuer"] = _name_text(der, f[i + 2][2], f[i + 2][3])
        v = der_children(der, f[i + 3][2], f[i + 3][3])
        nb = _der_time(der, v[0][0], v[0][2], v[0][3])
        na = _der_time(der, v[1][0], v[1][2], v[1][3])
        out["validity_s"] = (na - nb) if (na is not None and nb is not None) else None
        if base is not None and na is not None:
            out["not_after_h"] = round((na - base) / 3600.0)
        out["subject"] = _name_text(der, f[i + 4][2], f[i + 4][3])
        spki = der_children(der, f[i + 5][2], f[i + 5][3])
        out["key_alg"] = der_tree(der, spki[0][2], spki[0][3])
        out["key_len"] = spki[1][3] - spki[1][2]
        out["key_sha8"] = hashlib.sha256(der[spki[1][2]:spki[1][3]]).hexdigest()[:8]
        exts = []
        for t, c, es, ee in f[i + 6:]:
            if t != 0xA3:
                continue
            for _, _, xs, xe in der_children(der, *der_children(der, es, ee)[0][2:4]):
                kids = der_children(der, xs, xe)
                o = oid_text(der[kids[0][2]:kids[0][3]])
                crit = len(kids) == 3 and der[kids[1][2]:kids[1][3]] == b"\xff"
                val = der[kids[-1][2]:kids[-1][3]]
                if o in ("2.5.29.14", "2.5.29.35"):  # SKI / AKI: key hashes
                    exts.append([o, crit, "<%d bytes>" % len(val)])
                else:
                    exts.append([o, crit, val.hex()])
        out["extensions"] = exts
        out["sig_alg"] = der_tree(der, alg[2], alg[3])
        return out
    except (IndexError, ValueError, TypeError):
        return {"unparsed_sha8": hashlib.sha256(der).hexdigest()[:8], "len": len(der)}


def csr_summary(der):
    try:
        _, _, s, e = der_read(der, 0)
        info, alg, _ = der_children(der, s, e)[:3]
        f = der_children(der, info[2], info[3])
        spki = der_children(der, f[2][2], f[2][3])
        return {
            "version": der[f[0][2]:f[0][3]].hex(),
            "subject": _name_text(der, f[1][2], f[1][3]),
            "key_alg": der_tree(der, spki[0][2], spki[0][3]),
            "key_len": spki[1][3] - spki[1][2],
            "attrs": der_tree(der, f[3][2], f[3][3]) if len(f) > 3 else [],
            "sig_alg": der_tree(der, alg[2], alg[3]),
        }
    except (IndexError, ValueError, TypeError):
        return {"unparsed_sha8": hashlib.sha256(der).hexdigest()[:8], "len": len(der)}


def leaf_spki(der):
    """The SubjectPublicKeyInfo bytes of a certificate."""
    _, _, s, e = der_read(der, 0)
    tbs = der_children(der, s, e)[0]
    f = der_children(der, tbs[2], tbs[3])
    i = 1 if f[0][0] == 0xA0 else 0
    t, c, ss, ee = f[i + 5]
    hdr_start = ss
    # rebuild the TLV
    for back in range(1, 6):
        if der_read(der, ss - back)[2] == ss:
            hdr_start = ss - back
            break
    return der[hdr_start:ee]


# ---------------------------------------------------------------- OpenSSH certificates

def _ssh_str(b, at):
    n = struct.unpack(">I", b[at:at + 4])[0]
    return b[at + 4:at + 4 + n], at + 4 + n


def ssh_cert_summary(line, base=None):
    """The D3 shape of an OpenSSH certificate line (type b64 [comment])."""
    try:
        parts = line.strip().split(" ")
        b = base64.b64decode(parts[1])
        typ, at = _ssh_str(b, 0)
        nonce, at = _ssh_str(b, at)
        t = typ.decode()
        nkey = {"ssh-ed25519-cert-v01@openssh.com": 1, "ecdsa-sha2-nistp256-cert-v01@openssh.com": 2,
                "ecdsa-sha2-nistp384-cert-v01@openssh.com": 2, "ecdsa-sha2-nistp521-cert-v01@openssh.com": 2,
                "ssh-rsa-cert-v01@openssh.com": 2}.get(t, 1)
        key = []
        for _ in range(nkey):
            k, at = _ssh_str(b, at)
            key.append(k.hex())
        serial = struct.unpack(">Q", b[at:at + 8])[0]
        at += 8
        ctype = struct.unpack(">I", b[at:at + 4])[0]
        at += 4
        keyid, at = _ssh_str(b, at)
        princ, at = _ssh_str(b, at)
        va, vb = struct.unpack(">QQ", b[at:at + 16])
        at += 16
        crit, at = _ssh_str(b, at)
        ext, at = _ssh_str(b, at)
        _, at = _ssh_str(b, at)
        signer, at = _ssh_str(b, at)
        ps = []
        p = 0
        while p < len(princ):
            s_, p = _ssh_str(princ, p)
            ps.append(s_.decode("utf-8", "replace"))
        out = {"type": t, "nonce_len": len(nonce), "key": key, "serial_nonzero": serial != 0,
               "cert_type": ctype, "key_id": keyid.decode("utf-8", "replace"), "principals": ps,
               "critical": crit.hex(), "extensions": ext.hex(),
               "signer_sha8": hashlib.sha256(signer).hexdigest()[:8], "comment": " ".join(parts[2:])}
        if base is not None:
            out["valid_after_rel_h"] = round((va - base) / 3600.0) if va < 2 ** 62 else "forever"
            out["valid_before_rel_h"] = round((vb - base) / 3600.0) if vb < 2 ** 62 else "forever"
            out["lifetime_s_rounded"] = round((vb - va) / 60.0) * 60 if vb < 2 ** 62 else "forever"
        return out, signer
    except (IndexError, ValueError, struct.error, UnicodeDecodeError):
        return {"unparsed": hashlib.sha256(line.encode()).hexdigest()[:8]}, b""


# ---------------------------------------------------------------- ES256

_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_A = _P - 3
_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
      0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % _P == 0:
        return None
    if p == q:
        lam = (3 * p[0] * p[0] + _A) * pow(2 * p[1], -1, _P) % _P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, _P) % _P
    x = (lam * lam - p[0] - q[0]) % _P
    return (x, (lam * (p[0] - x) - p[1]) % _P)


def _mul(k, p):
    r = None
    while k:
        if k & 1:
            r = _add(r, p)
        p = _add(p, p)
        k >>= 1
    return r


def b64url(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def es256_verify(x, y, signing_input, sig):
    """ECDSA P-256 / SHA-256 over signing_input, sig = r || s (64 bytes)."""
    if len(sig) != 64:
        return False
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (0 < r < _N and 0 < s < _N):
        return False
    q = (int.from_bytes(x, "big"), int.from_bytes(y, "big"))
    z = int.from_bytes(hashlib.sha256(signing_input).digest(), "big")
    w = pow(s, -1, _N)
    pt = _add(_mul(z * w % _N, _G), _mul(r * w % _N, q))
    return pt is not None and pt[0] % _N == r


# ---------------------------------------------------------------- secret scan

def marker_forms(extra=()):
    """The marker and the fixture secrets in every form a leak may take:
    as is, hex (lower and upper case), base64 and base64url (each at all
    three alignments). Every secret is alphanumeric plus "-", so its URL-
    and JSON-escaped forms are the raw one."""
    forms = set()
    for s in [MARK] + list(extra):
        if not s:
            continue
        b = s.encode()
        forms.add(b)
        forms.add(b.hex().encode())
        forms.add(b.hex().upper().encode())
        for pad in (b"", b"x", b"xx"):
            e = base64.b64encode(pad + b)
            cut = len(pad) * 4 // 3 + (2 if pad else 0)
            core = e[cut:len(e) - 4]
            if len(core) >= 8:
                forms.add(core)
                forms.add(core.replace(b"+", b"-").replace(b"/", b"_"))
    return forms


def scan(blob, forms):
    """The forms found in blob (bytes)."""
    return sorted(f.decode("latin-1") for f in forms if f in blob)


def sha(b):
    if isinstance(b, str):
        b = b.encode("utf-8", "surrogateescape")
    return hashlib.sha256(b).hexdigest()


def redact(text, secrets):
    """A report string with every secret value as its sha256."""
    for s in sorted(set(secrets), key=len, reverse=True):
        if s and s in text:
            text = text.replace(s, "<secret sha256:%s>" % sha(s)[:16])
    return re.sub(MARK + r"[0-9A-Za-z_-]*", lambda m: "<marker sha256:%s>" % sha(m.group(0))[:16], text)


# ---------------------------------------------------------------- key material

def run_quiet(argv, stdin=None, env=None, timeout=60):
    p = subprocess.run(argv, input=stdin, capture_output=True, env=env, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def make_csr(tmp, name, cn, email=None, key="ec", sans=None):
    """A CSR (PEM) and its key file via openssl (the key stays in tmp)."""
    k = os.path.join(tmp, name + ".key")
    if not os.path.exists(k):
        if key == "ec":
            run_quiet(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", k])
        elif key == "rsa":
            run_quiet(["openssl", "genrsa", "-out", k, "2048"])
        elif key == "ed25519":
            run_quiet(["openssl", "genpkey", "-algorithm", "ed25519", "-out", k])
        elif key == "p384":
            run_quiet(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", k])
    subj = "/CN=" + cn + ("/emailAddress=" + email if email else "")
    argv = ["openssl", "req", "-new", "-key", k, "-subj", subj, "-utf8"]
    if sans:
        argv += ["-addext", "subjectAltName=" + sans]
    rc, out, err = run_quiet(argv)
    if rc != 0:
        raise RuntimeError("openssl req %s: %s" % (name, err.decode(errors="replace")))
    return out.decode()


def ssh_pubkey(tmp, name, typ="ed25519"):
    k = os.path.join(tmp, "ssh-" + name)
    if not os.path.exists(k):
        argv = ["ssh-keygen", "-q", "-N", "", "-C", "", "-f", k, "-t", typ]
        if typ == "rsa":
            argv += ["-b", "2048"]
        if typ == "ecdsa":
            argv += ["-b", "256"]
        rc, _, err = run_quiet(argv)
        if rc != 0:
            raise RuntimeError("ssh-keygen: %s" % err.decode(errors="replace"))
    with open(k + ".pub") as f:
        return f.read().strip()
