"""wg differential harness: inputs (keys, documents, wire corpora).

Everything here is deterministic from the seed: the same seed gives both
binaries, and a later replay, the same bytes. Secrets embed RDSECRET<n>
(secret()), so the secret scan (run.py) finds any that leaks, raw, hex or
base64.

- X25519 (RFC 7748, pure Python): WireGuard public keys of the marked
  private keys.
- vpn.json / link.json builders on the harness's real addresses (net.py).
- PROXY v1 / v2 headers, the PROXY corpus, CONNECT corpora, DNS queries.
- edge_admission(): the cases of wg/tests/vectors/edge_admission.json
  (edge_admission's generator, wg/internal/edge/oracle_test.go) moved onto
  the harness's addresses: one scenario per document, one step per case.
"""
import base64
import hashlib
import json
import random
import struct
from pathlib import Path

import net

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "wg" / "tests" / "vectors"
MARKER = b"RDSECRET"

# --- secrets --------------------------------------------------------------


def secret(n, size=32):
    """The n-th marked secret: RDSECRET<n> padded to size bytes."""
    head = MARKER + str(n).encode()
    return (head + b"-" * size)[:size]


def b64(b):
    return base64.b64encode(b).decode()


def secret_forms(b):
    """Every form of a secret the scan looks for: raw, hex (both cases),
    base64 / base64url at the three alignments (the marker inside a longer
    encoded value)."""
    forms = {b, b.hex().encode(), b.hex().upper().encode()}
    for pad in range(3):
        enc = base64.b64encode(b"\0" * pad + b)
        # Drop the characters the padding bytes touch and the tail that
        # depends on what follows.
        skip = (pad * 8 + 5) // 6
        core = enc[skip:]
        core = core[: (len(b) * 8) // 6 - 1]
        if len(core) >= 8:
            forms.add(core)
            forms.add(core.replace(b"+", b"-").replace(b"/", b"_"))
    return forms


def marker_forms():
    """The marker alone in every form (any RDSECRET<n> that leaks), and
    its tail past byte 0 (X25519's clamp changes byte 0 of a scalar:
    "R" & 248 = "P", so a clamped key starts PDSECRET)."""
    return secret_forms(MARKER) | secret_forms(MARKER[1:])


def clamp(b):
    """A 32-byte WireGuard private key as X25519 uses it (RFC 7748)."""
    k = bytearray(b)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def key_forms(b):
    """secret_forms of a secret and, for a 32-byte WireGuard key, of its
    clamped scalar (raw, hex, base64, base64url) and of the part clamping
    never touches (bytes 1..30).

    The marker itself stays at byte 0 (secret()): moving it would change
    every key and so every recorded export (they hold the keys' public
    halves and templated documents), so the clamped forms are added to
    the scan instead (final review C-I3)."""
    forms = set(secret_forms(b))
    if len(b) == 32:
        forms |= secret_forms(clamp(b))
        forms |= secret_forms(b[1:31])
    return forms


def _der_len(d, i):
    """(length, next index) of the DER length at d[i]."""
    n = d[i]
    if n < 0x80:
        return n, i + 1
    k = n & 0x7F
    return int.from_bytes(d[i + 1:i + 1 + k], "big"), i + 1 + k


def _der_octets(d):
    """Every OCTET STRING's contents in d, at any depth (constructed
    SEQUENCE / context tags walked)."""
    out, i = [], 0
    while i < len(d):
        tag = d[i]
        try:
            n, j = _der_len(d, i + 1)
        except IndexError:
            break
        body = d[j:j + n]
        if tag == 0x04:
            out.append(body)
            out += _der_octets(body)
        elif tag & 0x20:
            out += _der_octets(body)
        i = j + n
    return out


# The shortest private key DER the scan takes as one (an Ed25519 PKCS#8 is
# 48 bytes, a P-256 SEC1 121).
MIN_KEY_DER = 32


def tls_key_secrets(pem_text):
    """The secrets of a PEM key file: each block's DER, every OCTET STRING
    inside it (PKCS#8's SEC1 ECPrivateKey, Ed25519's seed wrapper) and the
    raw private scalar (SEC1's 32 / 48 / 66-byte d, Ed25519's 32-byte
    seed), so a leak of any of them is found, not only a PEM line."""
    out = []
    body = None
    for ln in pem_text.splitlines():
        if ln.startswith("-----BEGIN"):
            body = []
        elif ln.startswith("-----END"):
            if body is not None:
                try:
                    der = base64.b64decode("".join(body))
                except ValueError:
                    # Not base64 (its PEM lines are still scanned).
                    body = None
                    continue
                # Only a DER SEQUENCE of a key's size is a key (every PKCS#8
                # / SEC1 / PKCS#1 key is): a test fixture's placeholder
                # ("fake") would otherwise make a common word a secret
                # form. Its PEM lines are still scanned.
                if len(der) < MIN_KEY_DER or der[0] != 0x30:
                    body = None
                    continue
                out.append(der)
                for o in _der_octets(der):
                    if len(o) >= 16:
                        out.append(o)
            body = None
        elif body is not None:
            body.append(ln.strip())
    return out


# --- X25519 (RFC 7748) ----------------------------------------------------

_P = 2**255 - 19
_A24 = 121665


def _clamp(k):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def x25519(k, u=9):
    """X25519(k, u) for a 32-byte scalar k; u the base point by default."""
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    s = _clamp(k)
    for t in reversed(range(255)):
        kt = (s >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % _P, (x2 - z2) % _P
        aa, bb = a * a % _P, b * b % _P
        e = (aa - bb) % _P
        c, d = (x3 + z3) % _P, (x3 - z3) % _P
        da, cb = d * a % _P, c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def public_key(priv):
    return x25519(priv)


class Keys:
    """The run's WireGuard keys, all marked: people (the people role's own),
    link (the link role's own), client<n> / worker<n> (the harness peers)."""

    def __init__(self):
        self.priv = {}
        n = 1
        for name in ("people", "link", "client1", "client2", "client3", "worker1", "worker2"):
            self.priv[name] = secret(n)
            n += 1

    def pub(self, name):
        return b64(public_key(self.priv[name]))

    def private(self, name):
        return b64(self.priv[name])


# Relay bearer tokens (link data CONNECT), marked.
def bearer(n):
    return secret(20 + n, 40).decode()


def sha256_hex(s):
    return hashlib.sha256(s.encode()).hexdigest()


# --- documents ------------------------------------------------------------

DOMAIN = "portcullis.test"


def rfc(t):
    """RFC 3339 of a datetime (UTC, seconds; Z)."""
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def vpn_doc(now, keys, *, providers=None, devices=None, peers=None, builtin=True, valid_for=3600,
            domains=None):
    """A vpn.json v2 at clock now (a datetime): the built-in provider (its
    peers: client1 at 10.213.0.5, client2 at 10.213.0.6 by default) and the
    given hook providers. providers: [(id, port, gateway, ranges, refreshed
    offset s, stale offset s)]; devices: [(ip, provider, user, id, expires
    offset s or None)]."""
    import datetime as dt

    def at(off):
        return rfc(now + dt.timedelta(seconds=off))

    doc = {"version": 2, "valid_until": at(valid_for)}
    provs = []
    if builtin:
        if peers is None:
            peers = [("10.213.0.5", "client1", "b1", None), ("10.213.0.6", "client2", "b2", None)]
        doc["builtin"] = {
            "subnet": "10.213.0.0/22",
            "server_public_key": keys.pub("people"),
            "domains": domains if domains is not None else ["apps.example.test"],
            "peers": [{"ip": ip, "public_key": keys.pub(k), "device_id": d,
                       "expires": None if e is None else at(e)} for ip, k, d, e in peers],
        }
        provs.append({"id": "builtin", "source": "builtin", "ranges": ["10.213.0.0/22"], "edge_port": 0,
                      "gateway_ip": "", "stale": False})
    for pid, port, gw, ranges, ref, stale in providers or []:
        provs.append({"id": pid, "source": "hook", "label": pid, "ranges": ranges, "edge_port": port,
                      "gateway_ip": gw, "refreshed_at": at(ref), "stale_after": at(stale), "stale": False})
    doc["providers"] = provs
    devs = []
    if builtin:
        for ip, _k, d, e in peers:
            devs.append({"ip": ip, "provider": "builtin", "user": "user-" + d, "device_id": d, "name": d,
                         "expires": None if e is None else at(e)})
    for ip, prov, user, did, exp in devices or []:
        devs.append({"ip": ip, "provider": prov, "user": user, "device_id": did, "name": did,
                     "expires": None if exp is None else at(exp)})
    doc["devices"] = devs
    return doc


def hs_provider(port=9001, gateway=None, ref=-60, stale=180, ranges=("100.64.0.0/10",), pid="hs"):
    return (pid, port, gateway or net.ADDR["gw1"], list(ranges), ref, stale)


def link_doc(now, keys, *, peers=None, relays=None):
    """A link.json v1: worker1 at 10.214.0.20 ready by default (worker
    addresses are .10-.250)."""
    if peers is None:
        peers = [("w1", "worker1", "10.214.0.20", "ready")]
    return {
        "version": 1, "written_at": rfc(now), "subnet": "10.214.0.0/24",
        "peers": [{"id": i, "public_key": keys.pub(k), "ip": ip, "state": s} for i, k, ip, s in peers],
        "relays": [{"token_sha256": sha256_hex(t), "instance": inst, "server": srv} for t, inst, srv in relays or []],
    }


def dump(doc):
    return (json.dumps(doc, indent=1) + "\n").encode()


# --- PROXY headers --------------------------------------------------------

SIG = b"\r\n\r\n\x00\r\nQUIT\n"


def v2(src, sport, dst="172.31.254.3", dport=9001, cmd=0x21, fam=0x11, tlv=b"", length=None, addr=None):
    """A PROXY v2 header (TCP over IPv4 by default)."""
    if addr is None:
        if fam in (0x11, 0x12):
            addr = (bytes(int(x) for x in src.split(".")) + bytes(int(x) for x in dst.split("."))
                    + struct.pack("!HH", sport, dport))
        elif fam in (0x21, 0x22):
            addr = bytes(15) + b"\x01" + bytes(15) + b"\x02" + struct.pack("!HH", sport, dport)
        else:
            addr = b""
    body = addr + tlv
    n = len(body) if length is None else length
    return SIG + bytes([cmd, fam]) + struct.pack("!H", n) + body


def v1(src, sport, dst="172.31.254.3", dport=9001, proto="TCP4"):
    return f"PROXY {proto} {src} {dst} {sport} {dport}\r\n".encode()


def proxy_corpus(client="100.64.0.7", sport=40000):
    """(name, header bytes): every PROXY shape the edge sorts: the good v2,
    v1, LOCAL, UDP, IPv6, unix, TLVs, bad lengths, a bad signature, junk,
    nothing."""
    good = v2(client, sport)
    crc_tlv = b"\x03\x00\x04" + b"\x00\x00\x00\x00"
    return [
        ("v2_tcp4", good),
        ("v2_tcp4_payload_same_segment", good + b"ping\n"),
        ("v2_tlv_noop", v2(client, sport, tlv=b"\x04\x00\x02ab")),
        ("v2_tlv_authority", v2(client, sport, tlv=b"\x02\x00\x0bexample.org")),
        ("v2_tlv_crc_wrong", v2(client, sport, tlv=crc_tlv)),
        ("v2_tlv_truncated", v2(client, sport, tlv=b"\x04\x00\x09ab")),
        ("v2_local", v2(client, sport, cmd=0x20)),
        ("v2_local_empty", v2(client, sport, cmd=0x20, fam=0x00)),
        ("v2_udp4", v2(client, sport, fam=0x12)),
        ("v2_tcp6", v2(client, sport, fam=0x21)),
        ("v2_unix", v2(client, sport, fam=0x31, addr=bytes(216))),
        ("v2_unspec_proxy", v2(client, sport, fam=0x00, addr=b"")),
        ("v2_bad_version", v2(client, sport, cmd=0x11)),
        ("v2_bad_command", v2(client, sport, cmd=0x22)),
        ("v2_short_length", v2(client, sport, length=8)),
        ("v2_long_length_eof", v2(client, sport, length=200)),
        ("v2_huge_length", v2(client, sport, length=65535)),
        ("v2_client_not_device", v2("100.64.0.99", sport)),
        ("v2_client_outside", v2("192.0.2.7", sport)),
        ("v2_client_builtin_range", v2("10.213.0.5", sport)),
        ("v2_client_zero_port", v2(client, 0)),
        ("bad_signature", b"\r\n\r\n\x00\r\nQUIT\x0b" + good[12:]),
        ("v1_tcp4", v1(client, sport)),
        ("v1_unknown", b"PROXY UNKNOWN\r\n"),
        ("v1_tcp6", v1("::1", sport, "::2", proto="TCP6")),
        ("http_request", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
        ("tls_hello", bytes.fromhex("160301002f0100002b0303") + bytes(32)),
        ("one_byte", b"\r"),
        ("nothing", b""),
    ]


# --- CONNECT corpora ------------------------------------------------------

def control_corpus(worker_ip="10.214.0.20"):
    """(name, raw request) for link.control :3128."""
    t = f"{worker_ip}:7443"
    return [
        ("connect_ready", f"CONNECT {t} HTTP/1.1\r\nHost: {t}\r\n\r\n".encode()),
        ("connect_http10", f"CONNECT {t} HTTP/1.0\r\n\r\n".encode()),
        ("connect_no_host_header", f"CONNECT {t} HTTP/1.1\r\n\r\n".encode()),
        ("connect_other_port", f"CONNECT {worker_ip}:7000 HTTP/1.1\r\nHost: x\r\n\r\n".encode()),
        ("connect_unknown_peer", b"CONNECT 10.214.0.29:7443 HTTP/1.1\r\nHost: x\r\n\r\n"),
        ("connect_below_workers", b"CONNECT 10.214.0.2:7443 HTTP/1.1\r\nHost: x\r\n\r\n"),
        ("connect_link_self", b"CONNECT 10.214.0.1:7443 HTTP/1.1\r\nHost: x\r\n\r\n"),
        ("connect_outside_subnet", b"CONNECT 172.31.254.82:7443 HTTP/1.1\r\nHost: x\r\n\r\n"),
        ("connect_name", b"CONNECT w1.node.portcullis.internal:7443 HTTP/1.1\r\nHost: x\r\n\r\n"),
        ("connect_ipv6", b"CONNECT [::1]:7443 HTTP/1.1\r\nHost: x\r\n\r\n"),
        ("connect_leading_zero", f"CONNECT {worker_ip}:07443 HTTP/1.1\r\nHost: x\r\n\r\n".encode()),
        ("connect_no_port", f"CONNECT {worker_ip} HTTP/1.1\r\nHost: x\r\n\r\n".encode()),
        ("connect_lowercase", f"connect {t} HTTP/1.1\r\nHost: x\r\n\r\n".encode()),
        ("get", f"GET http://{t}/ HTTP/1.1\r\nHost: {t}\r\n\r\n".encode()),
        ("post", f"POST / HTTP/1.1\r\nHost: {t}\r\nContent-Length: 0\r\n\r\n".encode()),
        ("connect_absolute", f"CONNECT http://{t}/ HTTP/1.1\r\nHost: x\r\n\r\n".encode()),
        ("connect_http2", f"CONNECT {t} HTTP/2.0\r\nHost: x\r\n\r\n".encode()),
        ("connect_bad_version", f"CONNECT {t} FOO/1.1\r\nHost: x\r\n\r\n".encode()),
        ("connect_header_space", f"CONNECT {t} HTTP/1.1\r\nHost : x\r\n\r\n".encode()),
        ("connect_big_header", f"CONNECT {t} HTTP/1.1\r\nHost: x\r\nX-Big: {'a' * 17000}\r\n\r\n".encode()),
        ("connect_body", f"CONNECT {t} HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello".encode()),
        ("connect_chunked", f"CONNECT {t} HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode()),
        ("garbage", b"\x00\x01\x02\r\n\r\n"),
        ("lf_only", f"CONNECT {t} HTTP/1.1\nHost: x\n\n".encode()),
    ]


def data_corpus(tok, other_tok, wrong_tok):
    """(name, raw request) for link.data :3129 (relays). tok is the ready
    relay's bearer for instance inst1 on w1, other_tok another instance's,
    wrong_tok a bearer link.json doesn't hold."""
    t = "inst1.web.relay:8080"

    def req(target, auth=None, extra=""):
        h = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        if auth is not None:
            for a in auth if isinstance(auth, list) else [auth]:
                h += f"Proxy-Authorization: {a}\r\n"
        return (h + extra + "\r\n").encode()

    return [
        ("data_ready", req(t, f"Bearer {tok}")),
        ("data_no_bearer", req(t)),
        ("data_basic", req(t, "Basic dXNlcjpwYXNz")),
        ("data_two_bearers", req(t, [f"Bearer {tok}", f"Bearer {tok}"])),
        ("data_bearer_lowercase", req(t, f"bearer {tok}")),
        ("data_bearer_empty", req(t, "Bearer ")),
        ("data_bearer_space", req(t, f"Bearer {tok} x")),
        ("data_wrong_token", req(t, f"Bearer {wrong_tok}")),
        ("data_other_instance", req(t, f"Bearer {other_tok}")),
        ("data_service_dot", req("inst1.web.svc.relay:8080", f"Bearer {tok}")),
        ("data_no_relay_suffix", req("inst1.web:8080", f"Bearer {tok}")),
        ("data_port_zero", req("inst1.web.relay:0", f"Bearer {tok}")),
        ("data_port_leading_zero", req("inst1.web.relay:08080", f"Bearer {tok}")),
        ("data_port_big", req("inst1.web.relay:65536", f"Bearer {tok}")),
        ("data_service_bad", req("inst1.-web.relay:8080", f"Bearer {tok}")),
        ("data_instance_upper", req("INST1.web.relay:8080", f"Bearer {tok}")),
        ("data_get", f"GET http://{t}/ HTTP/1.1\r\nHost: {t}\r\nProxy-Authorization: Bearer {tok}\r\n\r\n".encode()),
        ("data_ip_target", req("10.214.0.20:7000", f"Bearer {tok}")),
    ]


# --- DNS ------------------------------------------------------------------

QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33,
         "OPT": 41, "HTTPS": 65, "ANY": 255}


def qname(name):
    out = b""
    for label in name.rstrip(".").split(".") if name not in ("", ".") else []:
        out += bytes([len(label)]) + label.encode()
    return out + b"\0"


def query(name, qtype="A", qid=0x1234, flags=0x0100, qd=1, edns=None, extra=b""):
    t = QTYPE[qtype] if isinstance(qtype, str) else qtype
    ar = 1 if edns is not None else 0
    msg = struct.pack("!HHHHHH", qid, flags, qd, 0, 0, ar) + qname(name) + struct.pack("!HH", t, 1)
    if edns is not None:
        msg += b"\0" + struct.pack("!HHIH", 41, edns, 0, 0)
    return msg + extra


def dns_corpus(domain=DOMAIN):
    """(name, query bytes): the rewrite (the apex, people, the built-in
    domains), forwarding (other names, other types), and malformed
    messages (short, a response, two questions, a compression pointer
    loop, a bad label, an OPT problem)."""
    q = query
    return [
        ("apex_a", q(domain)),
        ("apex_aaaa", q(domain, "AAAA")),
        ("people_a", q("people." + domain)),
        ("hub_a", q("hub." + domain)),
        ("sub_mixed_case", q("PeOpLe." + domain.upper())),
        ("builtin_domain_a", q("app.apps.example.test")),
        ("builtin_domain_aaaa", q("app.apps.example.test", "AAAA")),
        ("builtin_domain_txt", q("apps.example.test", "TXT")),
        ("forward_a", q("www.example.org")),
        ("forward_aaaa", q("www.example.org", "AAAA")),
        ("forward_mx", q("example.org", "MX")),
        ("forward_nx", q("nx.example.org")),
        ("forward_cname", q("alias.example.org")),
        ("forward_big", q("big.example.org", "TXT")),
        ("forward_edns", q("www.example.org", edns=1232)),
        ("forward_edns_small", q("big.example.org", "TXT", edns=512)),
        ("forward_any", q("example.org", "ANY")),
        ("forward_ptr", q("7.2.0.192.in-addr.arpa", "PTR")),
        ("root_ns", q(".", "NS")),
        ("no_rd", q("www.example.org", flags=0x0000)),
        ("cd_ad_flags", q("www.example.org", flags=0x0130)),
        ("opcode_status", q("www.example.org", flags=0x1100)),
        ("opcode_notify", q("www.example.org", flags=0x2100)),
        ("response_bit", q("www.example.org", flags=0x8100)),
        ("two_questions", q("www.example.org", qd=2) + qname("b.example.org") + struct.pack("!HH", 1, 1)),
        ("no_question", struct.pack("!HHHHHH", 7, 0x0100, 0, 0, 0, 0)),
        ("short_header", b"\x12\x34\x01\x00\x00"),
        ("empty", b""),
        ("truncated_question", q("www.example.org")[:-3]),
        ("pointer_loop", struct.pack("!HHHHHH", 8, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)),
        ("label_too_long", struct.pack("!HHHHHH", 9, 0x0100, 1, 0, 0, 0) + b"\x40" + b"a" * 64 + b"\0"
         + struct.pack("!HH", 1, 1)),
        ("edns_two_opt", q("www.example.org", edns=1232) + b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)),
        ("trailing_bytes", q("www.example.org") + b"\x00\x01\x02"),
        ("class_chaos", query("version.bind", 16)[:-2] + struct.pack("!H", 3)),
        ("type_zero", q("www.example.org", 0)),
    ]


# --- edge_admission's generator -------------------------------------------

def _remap_doc(text):
    """The vectors' gateway addresses (loopback) moved onto the harness's
    VPN network: 127.0.0.<n> -> 172.31.254.<15 + n> (127.0.0.1 = gw1)."""
    import re

    return re.sub(r'"127\.0\.0\.(\d+)"', lambda m: '"172.31.254.%d"' % (15 + int(m.group(1))), text)


def edge_admission():
    """The gateway cases of edge_admission.json grouped by document: [(doc
    name, doc text, parse_now, [case])]. Only single-document cases with
    Traefik up and a header within the binaries' fixed 5 s timeout (the
    Go test's own timeouts are a knob the binaries don't have)."""
    v = json.loads((VECTORS / "edge_admission.json").read_text())
    groups = {}
    for c in v["cases"]:
        if c["path"] != "gateway" or len(c["docs"]) != 1 or c["traefik_down"]:
            continue
        pause = sum(ch["pause_ms"] for ch in c["chunks"] or [])
        if pause >= 4000 or c["wait_ms"] > 3000 or c["local_port"] == 0:
            continue
        groups.setdefault(c["docs"][0], []).append(c)
    out = []
    for name in sorted(groups):
        # "" = no vpn.json at all.
        text = _remap_doc(v["docs"][name]) if name else None
        out.append((name or "nodoc", text, v["parse_now"], groups[name]))
    return out


def rng(seed, name):
    return random.Random(f"{seed}:{name}")
