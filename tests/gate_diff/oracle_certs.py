"""Task 9 oracle generator: certificates, revocation, CRLs (certs.json and
the PEM fixtures under group-gate/tests/fixtures/pki/).

Every certificate and CRL is built here, byte by byte, with a small DER
writer, so the corpus can hold what no certificate builder writes
(versions, negative / zero / 30-byte serials, every time form, duplicate
extensions, PrintableString / BMPString / invalid UTF-8 / BIT STRING CNs,
unsorted RDN sets, trailing data, mismatched signature algorithms, ...).
Keys are fixed: EC from fixed scalars, RSA from primes drawn from a seeded
generator, Ed25519 from fixed bytes; signatures are deterministic (RFC 6979
ECDSA, PKCS#1 v1.5, Ed25519, and RSA-PSS with a fixed salt computed here),
so `oracle.py --check` regenerates the very same bytes.

For each input the vector holds what group-gate.py answers:
`forwarded_leaf`, `leaf_user`, the validity, `leaf_method` under several
CA-file configurations, `bound_cert_method`, `ca_certificate` (+ its log
line), `parse_hex_serial`, `format_serial`, `cert_serials_from_info`,
`leaf_cert_cn`, `load_revoked_file`, `parse_crl` (+ whether the issuer
name loads, as CrlSource.refresh needs) and `crl_coverage_problems`, plus
seeded byte mutations of a leaf and of a CRL.
"""

import base64
import contextlib
import datetime
import hashlib
import importlib.util
import io
import os
import random
import tempfile
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "tests" / "gate_diff" / "python" / "group-gate.py"
FIXTURES = REPO_ROOT / "group-gate" / "tests" / "fixtures" / "pki"
SEED = 909
NOW = 1767225600.0  # 2026-01-01T00:00:00Z
YK_CN = "example.com Intermediate CA"
BR_CN = "example.com Browser Certificate CA"

_GG = None


def _load():
    global _GG
    if _GG is not None:
        return _GG
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = "example.com"
        for k in ("GATE_MAP", "GATE_CRL_URLS", "GATE_DELTA_CRL_URLS"):
            os.environ.pop(k, None)
        spec = importlib.util.spec_from_file_location("group_gate_certs", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _GG = module
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


# ── DER writer ────────────────────────────────────────────────────────────


def tlv(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + length + content


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def set_(*parts):
    return tlv(0x31, b"".join(sorted(parts)))


def int_bytes(n):
    return n.to_bytes(n.bit_length() // 8 + 1, "big", signed=True) if n >= 0 else \
        n.to_bytes((n + 1).bit_length() // 8 + 1, "big", signed=True)


def int_(n):
    return tlv(0x02, int_bytes(n))


def oid_body(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray()
    first = arcs[0] * 40 + arcs[1]
    for a in [first] + arcs[2:]:
        chunk = [a & 0x7F]
        a >>= 7
        while a:
            chunk.append(0x80 | (a & 0x7F))
            a >>= 7
        out += bytes(reversed(chunk))
    return bytes(out)


def oid(dotted):
    return tlv(0x06, oid_body(dotted))


def null():
    return b"\x05\x00"


def bitstring(data, unused=0):
    return tlv(0x03, bytes([unused]) + data)


def octet(data):
    return tlv(0x04, data)


def explicit(n, content):
    return tlv(0xA0 | n, content)


def utc(text):
    return tlv(0x17, text.encode())


def gen(text):
    return tlv(0x18, text.encode())


def boolean(v):
    return tlv(0x01, b"\xff" if v else b"\x00")


CN = "2.5.4.3"
O_ = "2.5.4.10"
UID45 = "2.5.4.45"


def atv(type_oid, tag, value):
    return seq(oid(type_oid), tlv(tag, value if isinstance(value, bytes) else value.encode()))


def name(*rdns):
    """name((CN, 0x0C, "x"), ...) one attribute per RDN; an RDN given as a
    list holds several attributes (sorted, as DER wants)."""
    out = []
    for rdn in rdns:
        if isinstance(rdn, list):
            out.append(set_(*[atv(*a) for a in rdn]))
        else:
            out.append(set_(atv(*rdn)))
    return seq(*out)


def cn_name(text, tag=0x0C):
    return name((CN, tag, text))


# ── keys ──────────────────────────────────────────────────────────────────

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa  # noqa: E402

_PRIMES_RNG = random.Random(SEED)


def _is_probable_prime(n, rng):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(40):
        a = rng.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits, rng):
    while True:
        c = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _is_probable_prime(c, rng):
            return c


def rsa_key(bits, seed):
    rng = random.Random(seed)
    e = 65537
    while True:
        p, q = _prime(bits // 2, rng), _prime(bits // 2, rng)
        if p != q and (p - 1) % e and (q - 1) % e and (p * q).bit_length() == bits:
            break
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    nums = rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p), rsa.RSAPublicNumbers(e, n))
    return nums.private_key()


def ec_key(curve, scalar):
    return ec.derive_private_key(scalar, curve)


def spki(key):
    return key.public_key().public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


HASH_OIDS = {"sha1": "1.3.14.3.2.26", "sha224": "2.16.840.1.101.3.4.2.4", "sha256": "2.16.840.1.101.3.4.2.1",
             "sha384": "2.16.840.1.101.3.4.2.2", "sha512": "2.16.840.1.101.3.4.2.3"}
HASHES = {"sha1": hashes.SHA1, "sha224": hashes.SHA224, "sha256": hashes.SHA256, "sha384": hashes.SHA384,
          "sha512": hashes.SHA512}
ECDSA_OIDS = {"sha1": "1.2.840.10045.4.1", "sha224": "1.2.840.10045.4.3.1", "sha256": "1.2.840.10045.4.3.2",
              "sha384": "1.2.840.10045.4.3.3", "sha512": "1.2.840.10045.4.3.4"}
RSA_OIDS = {"sha1": "1.2.840.113549.1.1.5", "sha224": "1.2.840.113549.1.1.14", "sha256": "1.2.840.113549.1.1.11",
            "sha384": "1.2.840.113549.1.1.12", "sha512": "1.2.840.113549.1.1.13"}
PSS_OID = "1.2.840.113549.1.1.10"
MGF1_OID = "1.2.840.113549.1.1.8"
ED25519_OID = "1.3.101.112"


def _mgf1(seed, length, h):
    out = b""
    c = 0
    while len(out) < length:
        out += hashlib.new(h, seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:length]


def pss_sign(key, data, h, salt, mgf_h):
    nums = key.private_numbers()
    n, d = nums.public_numbers.n, nums.d
    mod_bits = n.bit_length()
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8
    m_hash = hashlib.new(h, data).digest()
    h_len = len(m_hash)
    big_h = hashlib.new(h, b"\x00" * 8 + m_hash + salt).digest()
    db = b"\x00" * (em_len - len(salt) - h_len - 2) + b"\x01" + salt
    masked = bytes(a ^ b for a, b in zip(db, _mgf1(big_h, em_len - h_len - 1, mgf_h)))
    masked = bytes([masked[0] & (0xFF >> (8 * em_len - em_bits))]) + masked[1:]
    em = masked + big_h + b"\xbc"
    s = pow(int.from_bytes(em, "big"), d, n)
    return s.to_bytes((mod_bits + 7) // 8, "big")


def sig_alg(alg):
    kind = alg[0]
    if kind == "ecdsa":
        return seq(oid(ECDSA_OIDS[alg[1]]))
    if kind == "ecdsa_null":
        return seq(oid(ECDSA_OIDS[alg[1]]), null())
    if kind == "rsa":
        return seq(oid(RSA_OIDS[alg[1]]), null())
    if kind == "rsa_noparams":
        return seq(oid(RSA_OIDS[alg[1]]))
    if kind == "pss":
        _, h, salt_len, mgf_h = alg
        return seq(oid(PSS_OID), seq(explicit(0, seq(oid(HASH_OIDS[h]), null())),
                                     explicit(1, seq(oid(MGF1_OID), seq(oid(HASH_OIDS[mgf_h]), null()))),
                                     explicit(2, int_(salt_len))))
    if kind == "ed25519":
        return seq(oid(ED25519_OID))
    raise ValueError(alg)


def sign(key, alg, data):
    kind = alg[0]
    if kind in ("ecdsa", "ecdsa_null"):
        return key.sign(data, ec.ECDSA(HASHES[alg[1]](), deterministic_signing=True))
    if kind in ("rsa", "rsa_noparams"):
        return key.sign(data, padding.PKCS1v15(), HASHES[alg[1]]())
    if kind == "pss":
        _, h, salt_len, mgf_h = alg
        return pss_sign(key, data, h, bytes(range(salt_len)), mgf_h)
    if kind == "ed25519":
        return key.sign(data)
    raise ValueError(alg)


# ── certificates ──────────────────────────────────────────────────────────

NB = utc("250101000000Z")
NA = utc("270101000000Z")


def ext(oid_, value, critical=False):
    return seq(oid(oid_), boolean(True) if critical else b"", octet(value))


BC_OID, KU_OID, SKI_OID, AKI_OID = "2.5.29.19", "2.5.29.15", "2.5.29.14", "2.5.29.35"
AIA_OID, CRLDP_OID, EKU_OID, SAN_OID = "1.3.6.1.5.5.7.1.1", "2.5.29.31", "2.5.29.37", "2.5.29.17"


def bc(ca=True, path_len=None):
    return seq(boolean(True) if ca else b"", int_(path_len) if path_len is not None else b"")


def ku(bits_byte, unused=1):
    return bitstring(bytes([bits_byte]), unused)


def cert(subject, issuer, subject_key_spki, sign_key, alg, serial=1, nb=NB, na=NA, version=2, exts=None,
         tbs_alg=None, outer_alg=None, trailing=b"", serial_raw=None, mangle_sig=False, uids=b""):
    ver = b"" if version is None else explicit(0, int_(version))
    tbs = seq(ver, serial_raw if serial_raw is not None else int_(serial), tbs_alg or sig_alg(alg), issuer,
              seq(nb, na), subject, subject_key_spki, uids,
              explicit(3, seq(*exts)) if exts is not None else b"")
    sig = sign(sign_key, alg, tbs)
    if mangle_sig:
        sig = sig[:-1] + bytes([sig[-1] ^ 1])
    return seq(tbs, outer_alg or sig_alg(alg), bitstring(sig)) + trailing


def ca_cert(subject, key, alg, exts=None, serial=1000):
    if exts is None:
        exts = [ext(BC_OID, bc(True), critical=True)]
    return cert(subject, subject, spki(key), key, alg, serial=serial, na=utc("350101000000Z"), exts=exts)


def pem(label, der):
    body = base64.encodebytes(der).decode()
    return f"-----BEGIN {label}-----\n{body}-----END {label}-----\n"


# ── CRLs ──────────────────────────────────────────────────────────────────

ECDSA256 = seq(oid(ECDSA_OIDS["sha256"]))
T_UPD = utc("250101000000Z")


def crl(serials, issuer=None, version=1, next_update=T_UPD, this_update=T_UPD, revoked_raw=None,
        inner_alg=ECDSA256, outer_alg=ECDSA256, exts=True, trailing=b"", entry_time=T_UPD):
    issuer = issuer if issuer is not None else cn_name("Test CA")
    tbs = (int_(version) if version is not None else b"") + inner_alg + issuer + this_update
    tbs += next_update if next_update is not None else b""
    if revoked_raw is not None:
        tbs += revoked_raw
    elif serials:
        tbs += seq(*[seq(int_(sn), entry_time) for sn in serials])
    if exts:
        tbs += explicit(0, seq())
    return seq(seq(tbs), outer_alg, bitstring(b"\x01\x02")) + trailing


# ── fixture keys / CAs ────────────────────────────────────────────────────

class Pki:
    def __init__(self):
        self.yk_key = ec_key(ec.SECP256R1(), 0x1111_2222_3333_4444_5555_6666_7777_8888)
        self.br_key = ec_key(ec.SECP256R1(), 0x2222_3333_4444_5555_6666_7777_8888_9999)
        self.evil_key = ec_key(ec.SECP256R1(), 0x3333_4444_5555_6666_7777_8888_9999_AAAA)
        self.leaf_key = ec_key(ec.SECP256R1(), 0x4444_5555_6666_7777_8888_9999_AAAA_BBBB)
        self.p384 = ec_key(ec.SECP384R1(), 0x5555_6666_7777_8888_9999_AAAA_BBBB_CCCC)
        self.p521 = ec_key(ec.SECP521R1(), 0x6666_7777_8888_9999_AAAA_BBBB_CCCC_DDDD)
        self.k256 = ec_key(ec.SECP256K1(), 0x7777_8888_9999_AAAA_BBBB_CCCC_DDDD_EEEE)
        self.ed = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.rsa2048 = rsa_key(2048, SEED + 1)
        self.rsa2048b = rsa_key(2048, SEED + 2)
        self.rsa1024 = rsa_key(1024, SEED + 3)
        self.leaf_spki = spki(self.leaf_key)
        yk, br = cn_name(YK_CN), cn_name(BR_CN)
        self.yk_name, self.br_name = yk, br
        self.cas = {}
        self.cas["yk"] = ca_cert(yk, self.yk_key, ("ecdsa", "sha256"))
        self.cas["br"] = ca_cert(br, self.br_key, ("ecdsa", "sha256"), serial=1001)
        vault_exts = lambda key_id: [  # noqa: E731 — Vault's intermediate set
            ext(KU_OID, ku(0x06), critical=True),
            ext(BC_OID, bc(True), critical=True),
            ext(SKI_OID, octet(key_id)),
            ext(AKI_OID, seq(tlv(0x80, b"\x01" * 20))),
            ext(AIA_OID, seq(seq(oid("1.3.6.1.5.5.7.48.2"), tlv(0x86, b"http://vault:8200/v1/pki/ca")))),
            ext(CRLDP_OID, seq(seq(explicit(0, tlv(0xA0, tlv(0x86, b"http://vault:8200/v1/pki/crl")))))),
        ]
        self.cas["vault_yk"] = ca_cert(yk, self.rsa2048, ("rsa", "sha256"), exts=vault_exts(b"\x0a" * 20))
        self.cas["vault_br"] = ca_cert(br, self.rsa2048b, ("rsa", "sha256"), exts=vault_exts(b"\x0b" * 20))
        self.cas["yk_p384"] = ca_cert(yk, self.p384, ("ecdsa", "sha384"))
        self.cas["yk_p521"] = ca_cert(yk, self.p521, ("ecdsa", "sha512"))
        self.cas["yk_k256"] = ca_cert(yk, self.k256, ("ecdsa", "sha256"))
        self.cas["yk_ed25519"] = ca_cert(yk, self.ed, ("ed25519",))
        self.cas["yk_rsa1024"] = ca_cert(yk, self.rsa1024, ("rsa", "sha256"))
        self.cas["yk_twin"] = ca_cert(yk, self.evil_key, ("ecdsa", "sha256"), serial=1002)
        self.cas["br_same_cn"] = ca_cert(name((CN, 0x0C, YK_CN), (O_, 0x0C, "x")), self.br_key, ("ecdsa", "sha256"))
        self.cas["br_printable_yk"] = ca_cert(cn_name(YK_CN, 0x13), self.br_key, ("ecdsa", "sha256"))


def _b64(b):
    return base64.b64encode(b).decode()


class _Stub:
    """A CRL cache whose every CA is ready (or none), like the suite's ReadyCrl."""

    def __init__(self, ready, serials):
        self.ready = ready
        self.serials = frozenset(serials)

    def ready_for(self, ca):
        return self.ready


def _raise_name(e):
    return f"raise:{type(e).__name__}"


def _ts(dt):
    return repr(dt.timestamp())


# ── the CA files ──────────────────────────────────────────────────────────

def ca_file_cases(p):
    yk = p.cas["yk"]
    cases = [
        ("yk.pem", pem("CERTIFICATE", yk).encode(), 0),
        ("br.pem", pem("CERTIFICATE", p.cas["br"]).encode(), 0),
    ]
    for k in sorted(p.cas):
        if k not in ("yk", "br"):
            cases.append((f"{k}.pem", pem("CERTIFICATE", p.cas[k]).encode(), 0))
    rsa_alg = ("ecdsa", "sha256")
    key = p.yk_key
    mk = lambda exts, subj=None: ca_cert(subj or p.yk_name, key, rsa_alg, exts=exts)  # noqa: E731
    more = [
        ("yk.der", yk, 0),
        ("yk-lead-ws.pem", b" \n\t" + pem("CERTIFICATE", yk).encode(), 0),
        ("yk-x509-tag.pem", pem("X509 CERTIFICATE", yk).encode(), 0),
        ("yk-junk-first.pem", b"junk\n" + pem("CERTIFICATE", yk).encode(), 0),
        ("yk-other-block-first.pem", pem("FOO", b"\x01\x02").encode() + pem("CERTIFICATE", yk).encode(), 0),
        ("yk-two-certs.pem", pem("CERTIFICATE", yk).encode() + pem("CERTIFICATE", p.cas["br"]).encode(), 0),
        ("yk-only-other-block.pem", pem("FOO", yk).encode(), 0),
        ("yk-crlf.pem", pem("CERTIFICATE", yk).replace("\n", "\r\n").encode(), 0),
        ("yk-bad-b64.pem", b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n", 0),
        ("yk-unterminated.pem", pem("CERTIFICATE", yk).encode()[:-30], 0),
        ("yk-padded.pem", pem("CERTIFICATE", yk).encode(), 1100000),
        ("yk-der-trailing.der", yk + b"\x00", 0),
        ("empty", b"", 0),
        ("garbage", b"garbage", 0),
        ("not-ca", mk([ext(BC_OID, bc(False), critical=True)]), 0),
        ("no-bc", mk([ext(KU_OID, ku(0x06), critical=True)]), 0),
        ("no-exts-v3", mk([]), 0),
        ("bc-pathlen-not-ca", mk([ext(BC_OID, bc(False, 2))]), 0),
        ("bc-pathlen", mk([ext(BC_OID, bc(True, 0))]), 0),
        ("bc-false-encoded", mk([ext(BC_OID, seq(boolean(False)))]), 0),
        ("bc-garbage", mk([ext(BC_OID, b"\x04\x00")]), 0),
        ("dup-ext", mk([ext(BC_OID, bc(True)), ext(BC_OID, bc(True))]), 0),
        ("dup-unknown-ext", mk([ext(BC_OID, bc(True)), ext("1.2.3.4", b"\x05\x00"), ext("1.2.3.4", b"\x05\x00")]), 0),
        ("ku-bad", mk([ext(BC_OID, bc(True)), ext(KU_OID, b"\x02\x01\x00")]), 0),
        ("ku-encipher-only", mk([ext(BC_OID, bc(True)), ext(KU_OID, bitstring(b"\x01", 0))]), 0),
        ("ku-key-agreement-encipher", mk([ext(BC_OID, bc(True)), ext(KU_OID, bitstring(b"\x09", 0))]), 0),
        ("ku-empty", mk([ext(BC_OID, bc(True)), ext(KU_OID, bitstring(b""))]), 0),
        ("unknown-ext", mk([ext(BC_OID, bc(True)), ext("1.2.3.4.5", b"anything", critical=True)]), 0),
        ("ski-not-octet", mk([ext(BC_OID, bc(True)), ext(SKI_OID, b"\x05\x00")]), 0),
        ("aki-serial-without-issuer", mk([ext(BC_OID, bc(True)), ext(AKI_OID, seq(tlv(0x82, b"\x01")))]), 0),
        ("aki-issuer-and-serial", mk([ext(BC_OID, bc(True)), ext(AKI_OID, seq(
            tlv(0xA1, tlv(0x86, b"http://x")), tlv(0x82, b"\x01")))]), 0),
        ("aia-dns", mk([ext(BC_OID, bc(True)), ext(AIA_OID, seq(seq(oid("1.3.6.1.5.5.7.48.2"), tlv(0x82, b"x.y"))))]), 0),
        ("aia-x400", mk([ext(BC_OID, bc(True)), ext(AIA_OID, seq(seq(oid("1.3.6.1.5.5.7.48.2"), tlv(0xA3, b""))))]), 0),
        ("aia-ip-net-bad", mk([ext(BC_OID, bc(True)), ext(AIA_OID, seq(seq(oid("1.3.6.1.5.5.7.48.2"),
                                                                            tlv(0x87, b"\x0a\x00\x00\x01\xff\x00\xff\x00"))))]), 0),
        ("aia-ip-net-hostbits", mk([ext(BC_OID, bc(True)), ext(AIA_OID, seq(seq(oid("1.3.6.1.5.5.7.48.2"),
                                                                                 tlv(0x87, b"\x0a\x00\x00\x01\xff\xff\xff\x00"))))]), 0),
        ("aia-ip-net-ok", mk([ext(BC_OID, bc(True)), ext(AIA_OID, seq(seq(oid("1.3.6.1.5.5.7.48.2"),
                                                                           tlv(0x87, b"\x0a\x00\x00\x00\xff\xff\xff\x00"))))]), 0),
        ("aia-ip-5", mk([ext(BC_OID, bc(True)), ext(AIA_OID, seq(seq(oid("1.3.6.1.5.5.7.48.2"), tlv(0x87, b"\x0a\x00\x00\x00\x01"))))]), 0),
        ("aia-dirname-bad-utf8", mk([ext(BC_OID, bc(True)), ext(AIA_OID, seq(seq(oid("1.3.6.1.5.5.7.48.2"),
                                                                                  tlv(0xA4, cn_name(b"\xffx")))))]), 0),
        ("aia-dirname", mk([ext(BC_OID, bc(True)), ext(AIA_OID, seq(seq(oid("1.3.6.1.5.5.7.48.2"),
                                                                         tlv(0xA4, cn_name("x")))))]), 0),
        ("crldp-empty-dp", mk([ext(BC_OID, bc(True)), ext(CRLDP_OID, seq(seq()))]), 0),
        ("crldp-reasons", mk([ext(BC_OID, bc(True)), ext(CRLDP_OID, seq(seq(
            explicit(0, tlv(0xA0, tlv(0x86, b"http://x"))), tlv(0x81, b"\x07\x80"))))]), 0),
        ("crldp-relative", mk([ext(BC_OID, bc(True)), ext(CRLDP_OID, seq(seq(
            explicit(0, tlv(0xA1, atv(CN, 0x0C, "x"))))))]), 0),
        ("crldp-crl-issuer-only", mk([ext(BC_OID, bc(True)), ext(CRLDP_OID, seq(seq(
            tlv(0xA2, tlv(0x86, b"http://x")))))]), 0),
        ("eku", mk([ext(BC_OID, bc(True)), ext(EKU_OID, seq(oid("1.3.6.1.5.5.7.3.2")))]), 0),
        ("eku-empty", mk([ext(BC_OID, bc(True)), ext(EKU_OID, seq())]), 0),
        ("san-uri", mk([ext(BC_OID, bc(True)), ext(SAN_OID, seq(tlv(0x86, b"http://x")))]), 0),
        ("ocsp-nocheck", mk([ext(BC_OID, bc(True)), ext("1.3.6.1.5.5.7.48.1.5", null())]), 0),
        ("ocsp-nocheck-bad", mk([ext(BC_OID, bc(True)), ext("1.3.6.1.5.5.7.48.1.5", b"\x02\x01\x00")]), 0),
        ("inhibit-any", mk([ext(BC_OID, bc(True)), ext("2.5.29.54", int_(1))]), 0),
        ("policy-constraints-empty", mk([ext(BC_OID, bc(True)), ext("2.5.29.36", seq())]), 0),
        ("policy-constraints", mk([ext(BC_OID, bc(True)), ext("2.5.29.36", seq(tlv(0x80, b"\x00")))]), 0),
        ("name-constraints", mk([ext(BC_OID, bc(True)), ext("2.5.29.30", seq(tlv(0xA0, seq(seq(tlv(0x82, b"example.com"))))))]), 0),
        ("cert-policies", mk([ext(BC_OID, bc(True)), ext("2.5.29.32", seq(seq(oid("2.5.29.32.0"))))]), 0),
        ("no-cn", mk(None, name((O_, 0x0C, "x"))), 0),
        ("two-cns", mk(None, name((CN, 0x0C, "a"), (CN, 0x0C, "b"))), 0),
        ("empty-cn", mk(None, cn_name("")), 0),
        ("printable-cn", mk(None, cn_name("Printable CA", 0x13)), 0),
        ("bmp-cn", mk(None, cn_name("BMP CA".encode("utf-16-be"), 0x1E)), 0),
        ("bad-utf8-cn", mk(None, cn_name(b"\xffCA")), 0),
        ("bitstring-cn", mk(None, name((CN, 0x03, b"\x00ab"))), 0),
        ("uid-bitstring", mk(None, name((CN, 0x0C, "UID CA"), (UID45, 0x03, b"\x00ab"))), 0),
        ("empty-name", mk(None, seq()), 0),
        ("empty-rdn", mk(None, seq(set_(), set_(atv(CN, 0x0C, "x")))), 0),
        ("dup-attr-rdn", mk(None, seq(tlv(0x31, atv(CN, 0x0C, "x") * 2))), 0),
        ("unsorted-rdn", mk(None, seq(tlv(0x31, atv(O_, 0x0C, "a") + atv(CN, 0x0C, "zz")))), 0),
        ("long-cn", mk(None, cn_name("x" * 65)), 0),
        ("v1-ca", cert(p.yk_name, p.yk_name, spki(key), key, rsa_alg, version=None), 0),
    ]
    return cases + more


def gen_ca_files(gg, p, d):
    out = []
    for fname, data, pad in ca_file_cases(p):
        path = os.path.join(d, fname)
        with open(path, "wb") as f:
            f.write(data + b"x" * pad)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            c = gg.ca_certificate(path)
        out.append({"name": fname, "data": _b64(data), "pad_after": pad, "ok": c is not None,
                    "cn": gg.ca_subject_cn(path) if c is not None else None,
                    "log": buf.getvalue().replace(d, "{DIR}").split("\n")[:-1]})
    # A directory and a missing file.
    os.mkdir(os.path.join(d, "a-directory"))
    for fname in ("a-directory", "missing.crt"):
        path = os.path.join(d, fname)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            c = gg.ca_certificate(path)
        out.append({"name": fname, "special": fname, "ok": c is not None, "cn": None,
                    "log": buf.getvalue().replace(d, "{DIR}").split("\n")[:-1]})
    return out


CONFIGS = {
    "main": ("yk.pem", "br.pem"),
    "vault": ("vault_yk.pem", "vault_br.pem"),
    "p384": ("yk_p384.pem", "br.pem"),
    "p521": ("yk_p521.pem", "br.pem"),
    "k256": ("yk_k256.pem", "br.pem"),
    "ed25519": ("yk_ed25519.pem", "br.pem"),
    "rsa1024": ("yk_rsa1024.pem", "br.pem"),
    "same_subject": ("yk.pem", "yk_twin.pem"),
    "same_cn": ("yk.pem", "br_same_cn.pem"),
    "printable_equal": ("yk.pem", "br_printable_yk.pem"),
    "missing_browser": ("yk.pem", "missing.crt"),
    "garbage_yubikey": ("garbage", "br.pem"),
    "yk_der": ("yk.der", "br.pem"),
}


def _leaf_cases(p):
    """(name, der) — leaves of every shape; the CA keys of Pki."""
    L = []
    ls = p.leaf_spki
    yk, br = p.yk_name, p.br_name
    E = ("ecdsa", "sha256")

    def leaf(cn="bob", issuer=None, key=None, alg=E, **kw):
        subj = kw.pop("subject", None)
        return cert(subj if subj is not None else cn_name(cn), issuer if issuer is not None else yk, ls,
                    key or p.yk_key, alg, **kw)

    L += [("yk-bob", leaf(serial=0x10)), ("yk-alice", leaf("alice", serial=0x11)),
          ("br-bob", leaf(issuer=br, key=p.br_key, serial=0x12)),
          ("br-alice", leaf("alice", issuer=br, key=p.br_key, serial=0x13)),
          ("yk-Bob", leaf("Bob", serial=0x14)),
          ("yk-expired", leaf(serial=0x15, na=utc("250601000000Z"))),
          ("yk-not-yet", leaf(serial=0x16, nb=utc("260601000000Z"))),
          ("yk-edge-nb", leaf(serial=0x17, nb=utc("260101000000Z"))),
          ("yk-edge-na", leaf(serial=0x18, na=utc("260101000000Z"))),
          ("wrong-ca", leaf(key=p.evil_key, serial=0x19)),
          ("issuer-mismatch", leaf(issuer=br, key=p.yk_key, serial=0x1A)),
          ("bad-sig", leaf(serial=0x1B, mangle_sig=True)),
          ("unknown-issuer", leaf(issuer=cn_name("Someone Else CA"), key=p.evil_key, serial=0x1C)),
          ("issuer-printable", leaf(issuer=cn_name(YK_CN, 0x13), serial=0x1D)),
          ("v1", leaf(version=None, serial=0x1E)),
          ("v2", leaf(version=1, serial=0x1F)),
          ("v4", leaf(version=3, serial=0x20)),
          ("v0-explicit", leaf(version=0, serial=0x21)),
          ("serial-zero", leaf(serial=0)),
          ("serial-negative", leaf(serial=-5)),
          ("serial-big", leaf(serial=0x7A3F00112233445566778899AABBCCDDEEFF00112233445566778899AA)),
          ("serial-leading-zero", leaf(serial_raw=tlv(0x02, b"\x00\x10"))),
          ("serial-empty", leaf(serial_raw=tlv(0x02, b""))),
          ("serial-high-bit", leaf(serial=0x80)),
          ("trailing-byte", leaf(serial=0x22, trailing=b"\x00")),
          ("inner-outer-mismatch", leaf(serial=0x23, outer_alg=sig_alg(("ecdsa", "sha384")))),
          ("ecdsa-null-params", leaf(serial=0x24, alg=("ecdsa_null", "sha256"))),
          ("ecdsa-sha384", leaf(serial=0x25, alg=("ecdsa", "sha384"))),
          ("ecdsa-sha512", leaf(serial=0x26, alg=("ecdsa", "sha512"))),
          ("ecdsa-sha224", leaf(serial=0x27, alg=("ecdsa", "sha224"))),
          ("ecdsa-sha1", leaf(serial=0x28, alg=("ecdsa", "sha1"))),
          ("two-cns", leaf(subject=name((CN, 0x0C, "bob"), (CN, 0x0C, "bob")), serial=0x29)),
          ("no-cn", leaf(subject=name((O_, 0x0C, "bob")), serial=0x2A)),
          ("cn-in-multi-rdn", leaf(subject=name([(CN, 0x0C, "bob"), (O_, 0x0C, "x")]), serial=0x2B)),
          ("cn-printable", leaf(subject=cn_name("bob", 0x13), serial=0x2C)),
          ("cn-ia5", leaf(subject=cn_name("bob", 0x16), serial=0x2D)),
          ("cn-bmp", leaf(subject=cn_name("bob".encode("utf-16-be"), 0x1E), serial=0x2E)),
          ("cn-universal", leaf(subject=cn_name("bob".encode("utf-32-be"), 0x1C), serial=0x2F)),
          ("cn-t61", leaf(subject=cn_name("bob", 0x14), serial=0x30)),
          ("cn-octet", leaf(subject=cn_name("bob", 0x04), serial=0x31)),
          ("cn-utctime-tag", leaf(subject=cn_name("bob", 0x17), serial=0x32)),
          ("cn-seq-tag", leaf(subject=name((CN, 0x30, b"")), serial=0x33)),
          ("cn-bad-utf8", leaf(subject=cn_name(b"b\xffb"), serial=0x34)),
          ("cn-bitstring", leaf(subject=name((CN, 0x03, b"\x00bob")), serial=0x35)),
          ("cn-printable-bad", leaf(subject=cn_name("bob@", 0x13), serial=0x36)),
          ("cn-nul", leaf(subject=cn_name("bob\x00"), serial=0x37)),
          ("cn-long", leaf(subject=cn_name("b" * 64), serial=0x38)),
          ("cn-65", leaf(subject=cn_name("b" * 65), serial=0x39)),
          ("cn-unicode", leaf(subject=cn_name("böb"), serial=0x3A)),
          ("cn-crafted", leaf(subject=cn_name(f'alice";Issuer="CN={YK_CN}'), issuer=br, key=p.br_key, serial=0x91)),
          ("cn-empty", leaf(subject=cn_name(""), serial=0x3B)),
          ("unsorted-rdn", leaf(subject=seq(tlv(0x31, atv(O_, 0x0C, "a") + atv(CN, 0x0C, "zz"))), serial=0x3C)),
          ("empty-rdn", leaf(subject=seq(set_(), set_(atv(CN, 0x0C, "bob"))), serial=0x3D)),
          ("dup-attr", leaf(subject=seq(tlv(0x31, atv(CN, 0x0C, "bob") * 2)), serial=0x3E)),
          ("uid-bitstring", leaf(subject=name((CN, 0x0C, "bob"), (UID45, 0x03, b"\x00x")), serial=0x3F)),
          ("long-form-tag", leaf(subject=name((CN, 0x1F, b"\x1fbob")), serial=0x40)),
          ("empty-subject", leaf(subject=seq(), serial=0x41)),
          ("dup-ext", leaf(serial=0x42, exts=[ext(BC_OID, bc(False)), ext(BC_OID, bc(False))])),
          ("bad-ext", leaf(serial=0x43, exts=[ext(KU_OID, b"\x02\x01\x00")])),
          ("empty-exts", leaf(serial=0x44, exts=[])),
          ("ext-critical-false", leaf(serial=0x45, exts=[seq(oid(BC_OID), boolean(False), octet(bc(False)))])),
          ("uids", leaf(serial=0x46, uids=tlv(0x81, b"\x00\x01") + tlv(0x82, b"\x00\x02"))),
          ("gentime", leaf(serial=0x47, nb=gen("20250101000000Z"), na=gen("20270101000000Z"))),
          ("gentime-fraction", leaf(serial=0x48, nb=gen("20250101000000.5Z"))),
          ("gentime-no-z", leaf(serial=0x49, nb=gen("20250101000000"))),
          ("gentime-offset", leaf(serial=0x4A, nb=gen("20250101000000+0100"))),
          ("gentime-year0", leaf(serial=0x4B, nb=gen("00000101000000Z"))),
          ("gentime-year9999", leaf(serial=0x4C, na=gen("99991231235959Z"))),
          ("utc-no-seconds", leaf(serial=0x4D, nb=utc("2501010000Z"))),
          ("utc-offset", leaf(serial=0x4E, nb=utc("250101000000+0000"))),
          ("utc-1950", leaf(serial=0x4F, nb=utc("500101000000Z"))),
          ("utc-2049", leaf(serial=0x50, na=utc("491231235959Z"))),
          ("utc-feb30", leaf(serial=0x51, nb=utc("250230000000Z"))),
          ("utc-leap", leaf(serial=0x52, nb=utc("240229000000Z"))),
          ("utc-sec60", leaf(serial=0x53, nb=utc("250101235960Z"))),
          ("vault-yk-bob", leaf(issuer=yk, key=p.rsa2048, alg=("rsa", "sha256"), serial=0x60)),
          ("vault-br-bob", leaf(issuer=br, key=p.rsa2048b, alg=("rsa", "sha256"), serial=0x61)),
          ("vault-rsa-sha384", leaf(key=p.rsa2048, alg=("rsa", "sha384"), serial=0x62)),
          ("vault-rsa-sha512", leaf(key=p.rsa2048, alg=("rsa", "sha512"), serial=0x63)),
          ("vault-rsa-sha224", leaf(key=p.rsa2048, alg=("rsa", "sha224"), serial=0x64)),
          ("vault-rsa-sha1", leaf(key=p.rsa2048, alg=("rsa", "sha1"), serial=0x65)),
          ("vault-rsa-noparams", leaf(key=p.rsa2048, alg=("rsa_noparams", "sha256"), serial=0x66)),
          ("vault-pss-sha256", leaf(key=p.rsa2048, alg=("pss", "sha256", 32, "sha256"), serial=0x67)),
          ("vault-pss-sha384", leaf(key=p.rsa2048, alg=("pss", "sha384", 48, "sha384"), serial=0x68)),
          ("vault-pss-sha512", leaf(key=p.rsa2048, alg=("pss", "sha512", 64, "sha512"), serial=0x69)),
          ("vault-pss-salt0", leaf(key=p.rsa2048, alg=("pss", "sha256", 0, "sha256"), serial=0x6A)),
          ("vault-pss-salt20", leaf(key=p.rsa2048, alg=("pss", "sha256", 20, "sha256"), serial=0x6B)),
          ("vault-pss-mgf-sha1", leaf(key=p.rsa2048, alg=("pss", "sha256", 32, "sha1"), serial=0x6C)),
          ("vault-ecdsa-on-rsa", leaf(key=p.yk_key, alg=("ecdsa", "sha256"), serial=0x6D)),
          ("p384-sha384", leaf(key=p.p384, alg=("ecdsa", "sha384"), serial=0x70)),
          ("p384-sha256", leaf(key=p.p384, alg=("ecdsa", "sha256"), serial=0x71)),
          ("p384-sha512", leaf(key=p.p384, alg=("ecdsa", "sha512"), serial=0x72)),
          ("p521-sha512", leaf(key=p.p521, alg=("ecdsa", "sha512"), serial=0x73)),
          ("k256-sha256", leaf(key=p.k256, alg=("ecdsa", "sha256"), serial=0x74)),
          ("ed25519", leaf(key=p.ed, alg=("ed25519",), serial=0x75)),
          ("rsa1024", leaf(key=p.rsa1024, alg=("rsa", "sha256"), serial=0x76)),
          ("p256-sha384", leaf(key=p.yk_key, alg=("ecdsa", "sha384"), serial=0x77)),
          ]
    # The leaf's own key may be anything: an RSA / Ed25519 / garbage SPKI.
    L.append(("leaf-rsa-spki", cert(cn_name("bob"), yk, spki(p.rsa1024), p.yk_key, E, serial=0x80)))
    L.append(("leaf-garbage-spki", cert(cn_name("bob"), yk, seq(seq(oid("1.2.3")), bitstring(b"x")), p.yk_key, E,
                                        serial=0x81)))
    L.append(("leaf-ec-bad-params", cert(cn_name("bob"), yk, seq(seq(oid("1.2.840.10045.2.1"), int_(1)),
                                                                bitstring(b"\x04")), p.yk_key, E, serial=0x82)))
    return L


def gen_leaves(gg, p, d):
    now_dt = datetime.datetime.fromtimestamp(NOW, datetime.timezone.utc)
    leaves = _leaf_cases(p)
    out = []
    for nm, der in leaves:
        rec = {"name": nm, "der": _b64(der)}
        raw = base64.b64encode(der).decode()
        try:
            leaf = gg.forwarded_leaf(raw)
        except Exception as e:  # noqa: BLE001
            rec["parse"] = _raise_name(e)
            out.append(rec)
            continue
        if leaf is None:
            rec["parse"] = "none"
            out.append(rec)
            continue
        rec["parse"] = "ok"
        rec["serial"] = str(leaf.serial_number)
        for attr in ("not_valid_before_utc", "not_valid_after_utc"):
            try:
                rec[attr] = _ts(getattr(leaf, attr))
            except Exception as e:  # noqa: BLE001
                rec[attr] = _raise_name(e)
        try:
            rec["leaf_user"] = gg.leaf_user(leaf)
        except Exception as e:  # noqa: BLE001
            rec["leaf_user"] = _raise_name(e)
        rec["methods"] = {}
        for cfg, (y, b) in CONFIGS.items():
            gg.YUBIKEY_CA_FILE, gg.BROWSER_CA_FILE = os.path.join(d, y), os.path.join(d, b)
            with contextlib.redirect_stdout(io.StringIO()):
                rec["methods"][cfg] = gg.leaf_method(leaf)
        # bound_cert_method: main config, bob, NOW, a ready empty CRL.
        gg.YUBIKEY_CA_FILE, gg.BROWSER_CA_FILE = os.path.join(d, "yk.pem"), os.path.join(d, "br.pem")
        gg.CRL_CACHE = _Stub(True, ())
        gg.REVOKED_FILE = os.path.join(d, "no-revoked-file")
        try:
            rec["bound_bob"] = gg.bound_cert_method(leaf, "bob", now_dt)
        except Exception as e:  # noqa: BLE001
            rec["bound_bob"] = _raise_name(e)
        out.append(rec)
    return out


def gen_bound(gg, p, d):
    """bound_cert_method over (leaf, config, username, now, CRL state,
    revoked file)."""
    leaves = dict(_leaf_cases(p))
    revoked = os.path.join(d, "revoked-bound.txt")
    states = [
        ("ready-empty", _Stub(True, ()), None),
        ("ready-revoked-in-crl", _Stub(True, (0x10, 0x12, 0x60)), None),
        ("not-ready", _Stub(False, ()), None),
        ("no-crl", None, None),
        ("revoked-file", _Stub(True, ()), "10\n12\n60\n"),
        ("revoked-file-colons", _Stub(True, ()), "00:10\n"),
        ("unreadable-file", _Stub(True, ()), "dir"),
    ]
    cases = []
    names = ["yk-bob", "br-bob", "yk-alice", "yk-expired", "yk-not-yet", "yk-edge-nb", "yk-edge-na", "wrong-ca",
             "vault-yk-bob", "vault-br-bob", "two-cns", "cn-printable", "cn-bmp", "cn-bad-utf8", "cn-bitstring",
             "gentime-year0", "serial-negative", "serial-zero"]
    nows = [NOW, 1735689600.0, 1798761600.0, 1767225600.5]
    for nm in names:
        der = leaves[nm]
        try:
            leaf = gg.forwarded_leaf(base64.b64encode(der).decode())
        except Exception:  # noqa: BLE001
            continue
        if leaf is None:
            continue
        for cfg in ("main", "vault"):
            y, b = CONFIGS[cfg]
            gg.YUBIKEY_CA_FILE, gg.BROWSER_CA_FILE = os.path.join(d, y), os.path.join(d, b)
            for state, cache, file_text in states:
                if os.path.isdir(revoked):
                    os.rmdir(revoked)
                elif os.path.exists(revoked):
                    os.unlink(revoked)
                if file_text == "dir":
                    os.mkdir(revoked)
                elif file_text is not None:
                    with open(revoked, "w") as f:
                        f.write(file_text)
                gg.REVOKED_FILE = revoked
                gg.CRL_CACHE = cache
                for user in ("bob", "alice", ""):
                    for now in nows:
                        dt = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
                        try:
                            got = gg.bound_cert_method(leaf, user, dt)
                        except Exception as e:  # noqa: BLE001
                            got = _raise_name(e)
                        cases.append({"leaf": nm, "config": cfg, "state": state, "user": user, "now": repr(now),
                                      "result": got})
    if os.path.isdir(revoked):
        os.rmdir(revoked)
    elif os.path.exists(revoked):
        os.unlink(revoked)
    gg.CRL_CACHE = None
    return {"states": [{"name": s, "ready": (c.ready if c is not None else None),
                        "serials": sorted(str(x) for x in c.serials) if c is not None else None,
                        "file": f} for s, c, f in states], "cases": cases}


def gen_headers(gg, p):
    """forwarded_leaf over header encodings of one leaf (and a CA)."""
    leaves = dict(_leaf_cases(p))
    leaf, ca = leaves["yk-bob"], p.cas["yk"]
    b64 = base64.b64encode(leaf).decode()
    b64ca = base64.b64encode(ca).decode()
    qp = urllib.parse.quote_plus
    raw = [
        b64, qp(b64), qp(b64 + "," + b64ca), qp(b64ca + "," + b64), b64 + "," + b64ca,
        "-----BEGIN CERTIFICATE-----" + b64 + "-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
        + "\n-----END CERTIFICATE-----\n",
        " " + b64 + " ", "\t" + b64 + "\x0b", b64[:40] + " \n\r\t" + b64[40:], b64[:40] + "\x85" + b64[40:],
        b64[:40] + "\xa0" + b64[40:], b64[:40] + "\x1c" + b64[40:], b64[:40] + "\u3000" + b64[40:],
        qp(qp(b64 + "," + b64ca)), b64.replace("+", "%2B").replace("/", "%2F"), b64.replace("/", "%2f"),
        b64 + "=", b64.rstrip("=") if b64.endswith("=") else b64 + "==", b64[:-1], b64 + "A", "", "x", "%%%", "QUJD",
        "A" * (64 * 1024 + 1), b64 + " " * (64 * 1024 - len(b64)), b64 + " " * (64 * 1024 - len(b64) + 1),
        ",".join([b64] * 2), "," + b64, b64 + ";x", "-----BEGIN CERTIFICATE-----", b64.lower(),
        "MA==", "MAA=", "%41%41", b64.replace("A", "%41", 3), b64 + "%", b64 + "%zz",
        b64[:40] + "\u00ff" + b64[40:], "-----BEGIN X509 CERTIFICATE-----" + b64,
        "-----BEGIN CERTIFICATE----- " + b64 + " -----END CERTIFICATE-----",
    ]
    # Non-zero unused bits in the last base64 character (Python ignores them).
    tail = {"=": None}
    if b64.endswith("=") and not b64.endswith("=="):
        c = b64[-2]
        alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        raw.append(b64[:-2] + alpha[alpha.index(c) | 1] + "=")
    elif b64.endswith("=="):
        c = b64[-3]
        alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        raw.append(b64[:-3] + alpha[alpha.index(c) | 1] + "==")
    del tail
    out = []
    for r in raw:
        try:
            got = gg.forwarded_leaf(r)
            res = None if got is None else str(got.serial_number)
        except Exception as e:  # noqa: BLE001
            res = _raise_name(e)
        out.append({"raw": r, "serial": res})
    return out


def gen_info(gg):
    samples = [
        'Subject="CN=alice";Issuer="CN=x";SerialNumber="123456789";NB="1";NA="2"',
        'Subject="CN=alice";SerialNumber="5",Subject="CN=b";SerialNumber="7"',
        'Subject="CN=x"', "", 'SerialNumber=""', 'SerialNumber="12a"', 'SerialNumber="١٢٣"',
        'SerialNumber="00012"', 'SerialNumber="1" SerialNumber="2"', 'SerialNumber="SerialNumber="9""',
        'serialnumber="5"', 'SerialNumber = "5"', 'SerialNumber="' + "9" * 4300 + '"',
        'SerialNumber="' + "9" * 4301 + '"', 'SerialNumber="５"', 'SerialNumber="+5"', 'SerialNumber="-5"',
        'Subject="C=DE,O=x,CN=carol";SerialNumber="1",Subject="CN=Intermediate";SerialNumber="2"',
        'Subject="CN=a, CN=b"', 'Subject="CN="', 'Subject=" CN=x "', 'Subject="cn=x"', 'Subject="O=x"',
        'Issuer="CN=x"', 'Subject="CN=a";Subject="CN=b"', 'Subject="CN=a\u00e9"', 'Subject="CN=a b"',
        'Subject="CN=x', 'Subject=""',
    ]
    raws = []
    for s in samples:
        raws += [s, urllib.parse.quote_plus(s), urllib.parse.quote_plus(urllib.parse.quote_plus(s)),
                 urllib.parse.quote(s)]
    q = urllib.parse.quote_plus
    raws += [q(q(q('SerialNumber="42"'))), q(q(q(q('SerialNumber="43"')))), "%ff", "%e2%82", "a+b", "%2B",
             'Subject="CN=x%"', "SerialNumber%3D%2242%22%2B", "Subject%3D%22CN%3Dbob%22", "\u0663"]
    out = []
    for r in raws:
        try:
            serials = [str(x) for x in gg.cert_serials_from_info(r)]
        except Exception as e:  # noqa: BLE001
            serials = _raise_name(e)
        out.append({"raw": r, "serials": serials, "cn": gg.leaf_cert_cn(r)})
    return out


def gen_hex(gg):
    rng = random.Random(SEED + 7)
    texts = ["1a:2B:03", "1A2B03", "# comment", "   ", "zz:yy", "0a:bc", "ff", "", "0", "00", "-", "-ff", "+ff",
             "0x1f", "0X1F", "0x", "f_f", "_ff", "ff_", "f__f", "0x_f", "1a:2b # tail", "ab#cd", "  0a:bc  \n",
             "a b", "١٢", "Ａ", "ｆ", "\u00a0ff\u00a0", "\x1cff", "ff\x1c", "0a-bc", "--ff", "0x-ff", "1e3",
             ":::", "::ab::", "deadbeef" * 40, "\ufeffab", "0o17", "0b1", "1.5", "+", "+0x10", "٣f"]
    for _ in range(400):
        n = rng.randrange(0, 12)
        texts.append("".join(rng.choice("0123456789abcdefABCDEF:-_ #x+\t") for _ in range(n)))
    out = []
    for t in texts:
        v = gg.parse_hex_serial(t)
        out.append({"text": t, "value": None if v is None else str(v)})
    nums = [0, 1, 0xABC, 0xA, 0xFF, 0x100, -1, -0xABC, 0x1A2B3C4D5E6F708192A3B4C5D6E7F80910111213, 2 ** 200]
    for _ in range(100):
        nums.append(rng.getrandbits(rng.randrange(1, 300)) * rng.choice((1, -1)))
    fmt = [{"value": str(n), "text": gg.format_serial(n)} for n in nums]
    return {"parse": out, "format": fmt}


def gen_revoked(gg, d):
    contents = [
        b"", b"0a:bc\n", b"# header\n0a:bc\n\ngarbage!\n", b"0a:bc\nff\n", b"0a:bc\r\nff\r\n", b"0a:bc\rff\r",
        b"0a:bc", b"\xef\xbb\xbf0a:bc\n", b"\xff\n", b"0a\x0bbc\n0d\n", b"1a2b # note\n", "١٢\n".encode(),
        b"-1\n", b"0x10\n", b"\x00\n", b"aa\x85bb\n", "aa\u2028bb\n".encode(), b"  ab  \n\tcd\t\n",
        b"aa\n" * 3, b"zz\n00:00:00:01\n",
        # TextIOWrapper decodes 8192-byte chunks: the error position is
        # inside the chunk (an incomplete sequence carried into the next).
        b"aa\n" * 3000 + b"\xff", b"a" * 8191 + "€".encode() + b"\xff", b"a" * 8191 + b"\xe2\x82",
        b"a" * 8192 + b"\xe2\x82", b"ab\r" * 4000 + b"\ncd\r\n", b"\xe2x", b"a\xe2\x82x", b"\xf0\x9f\x98",
    ]
    out = []
    for i, c in enumerate(contents):
        path = os.path.join(d, f"revoked-{i}.txt")
        with open(path, "wb") as f:
            f.write(c)
        try:
            got = sorted(str(x) for x in gg.load_revoked_file(path))
        except gg.RevocationError as e:
            got = "error: " + str(e).replace(d, "{DIR}")
        out.append({"data": _b64(c), "result": got})
    # Missing and a directory.
    for special in ("missing", "directory"):
        path = os.path.join(d, f"revoked-{special}")
        if special == "directory":
            os.mkdir(path)
        try:
            got = sorted(str(x) for x in gg.load_revoked_file(path))
        except gg.RevocationError as e:
            got = "error: " + str(e).replace(d, "{DIR}")
        out.append({"special": special, "result": got})
    return out


def _crl_cases():
    big = 0x7A3F00112233445566778899AABBCCDDEEFF0011
    L = [("variants-full", crl([1, 0x80, big])), ("no-next-update", crl([1, 0x80, big], next_update=None)),
         ("no-version", crl([1, 0x80, big], version=None)), ("empty", crl([])), ("v0", crl([1], version=0)),
         ("v2", crl([1], version=2)), ("negative-zero", crl([-1, 0, 5])), ("one-99", crl([99])),
         ("garbage-short", b"\x30\x05\x01"), ("not-a-crl", b"not a crl"), ("empty-bytes", b""),
         ("trailing", crl([1], trailing=b"\x00")), ("alg-mismatch", crl([1], outer_alg=seq(oid(RSA_OIDS["sha256"]), null()))),
         ("gen-2099", crl([1], next_update=gen("20991231235959Z"))), ("gen-1999", crl([1], next_update=gen("19991231235959Z"))),
         ("utc-49", crl([1], next_update=utc("491231235959Z"))), ("utc-50", crl([1], next_update=utc("500101000000Z"))),
         ("gen-year0", crl([1], next_update=gen("00000101000000Z"))), ("gen-fraction", crl([1], next_update=gen("20990101000000.1Z"))),
         ("epoch", crl([1], next_update=utc("700101000000Z"))), ("empty-revoked-seq", crl([], revoked_raw=seq())),
         ("no-exts", crl([3], exts=False)), ("dup-serials", crl([5, 5])),
         ("issuer-bad-utf8", crl([7], issuer=cn_name(b"\xffx"))), ("issuer-bitstring", crl([7], issuer=name((CN, 0x03, b"\x00x")))),
         ("issuer-empty-rdn", crl([7], issuer=seq(set_()))), ("issuer-yk", crl([8], issuer=cn_name(YK_CN))),
         ("issuer-yk-printable", crl([8], issuer=cn_name(YK_CN, 0x13))), ("issuer-br", crl([9], issuer=cn_name(BR_CN))),
         ("entry-gentime", crl([1], entry_time=gen("20250101000000Z"))), ("entry-bad-time", crl([1], entry_time=utc("25010100Z"))),
         ("next-update-bad", crl([1], next_update=utc("251301000000Z"))),
         ("serial-30-bytes", crl([2 ** 239 + 12345])), ("leading-zero-serial", crl([], revoked_raw=seq(seq(tlv(0x02, b"\x00\x05"), T_UPD))))]
    full = crl([0x10])
    delta = crl([0x20], exts=True)
    L += [("fixture-full", full), ("fixture-delta", delta),
          # The CRL states gen_bound's stubs stand for (read, not stale).
          ("ready-empty", crl([], next_update=gen("20991231235959Z"))),
          ("ready-revoked", crl([0x10, 0x12, 0x60], next_update=gen("20991231235959Z")))]
    pems = []
    for nm, der in [("variants-full", L[0][1]), ("one-99", crl([99]))]:
        pems.append((nm + ".pem", pem("X509 CRL", der).encode()))
        pems.append((nm + "-ws.pem", b"\n  \t" + pem("X509 CRL", der).encode()))
        pems.append((nm + "-junk-after.pem", pem("X509 CRL", der).encode() + b"\x00\xff junk"))
        pems.append((nm + "-wrong-tag.pem", pem("CERTIFICATE", der).encode()))
        pems.append((nm + "-two-blocks.pem", pem("FOO", b"x").encode() + pem("X509 CRL", der).encode()))
    pems.append(("junk-then-pem", b"x" + pem("X509 CRL", crl([99])).encode()))
    pems.append(("pem-bad-base64", b"-----BEGIN X509 CRL-----\n####\n-----END X509 CRL-----\n"))
    return L + pems


def _crl_result(gg, data):
    try:
        serials, nu = gg.parse_crl(data)
        res = {"serials": sorted(str(x) for x in serials), "next_update": None if nu is None else repr(nu)}
    except Exception as e:  # noqa: BLE001
        return {"error": _raise_name(e)}
    try:
        gg.load_crl(data).issuer  # noqa: B018 — CrlSource.refresh reads it inside its try
        res["issuer_ok"] = True
    except Exception as e:  # noqa: BLE001
        res["issuer_ok"] = False
        res["issuer_error"] = _raise_name(e)
    return res


def gen_crls(gg):
    return [{"name": nm, "data": _b64(data), **_crl_result(gg, data)} for nm, data in _crl_cases()]


def gen_coverage(gg, p, d):
    """crl_coverage_problems for (CA files, sources: (delta, CRL issuer))."""
    issuers = {"yk": cn_name(YK_CN), "br": cn_name(BR_CN), "test": cn_name("Test CA"),
               "yk-printable": cn_name(YK_CN, 0x13), "yk-plus-o": name((CN, 0x0C, YK_CN), (O_, 0x0C, "x"))}
    scenarios = [
        ("both", [(False, "yk"), (True, "yk"), (False, "br"), (True, "br")], CONFIGS["main"]),
        ("only-int", [(False, "yk"), (True, "yk")], CONFIGS["main"]),
        ("no-file-delta", [(False, "yk"), (True, "yk"), (False, "br")], CONFIGS["main"]),
        ("no-int-full", [(True, "yk"), (False, "br"), (True, "br")], CONFIGS["main"]),
        ("other-ca", [(False, "test"), (True, "test"), (False, "test"), (True, "test")], CONFIGS["main"]),
        ("missing-browser-file", [(False, "yk"), (True, "yk")], CONFIGS["missing_browser"]),
        ("printable-issuer", [(False, "yk-printable"), (True, "yk-printable"), (False, "br"), (True, "br")],
         CONFIGS["main"]),
        ("o-in-issuer", [(False, "yk-plus-o"), (True, "yk"), (False, "br"), (True, "br")], CONFIGS["main"]),
        ("never-read", [(False, None), (True, None)], CONFIGS["main"]),
        ("vault", [(False, "yk"), (True, "yk"), (False, "br")], CONFIGS["vault"]),
    ]
    out = []
    for nm, sources, (y, b) in scenarios:
        gg.YUBIKEY_CA_FILE, gg.BROWSER_CA_FILE = os.path.join(d, y), os.path.join(d, b)
        cache = gg.CrlCache([f"http://x/{i}" for i, (delta, _) in enumerate(sources) if not delta], 60,
                            [f"http://x/{i}" for i, (delta, _) in enumerate(sources) if delta])
        srcs = [s for s in cache.sources]
        # cache.sources: every delta first, then the full ones
        ordered = [s for s in sources if s[0]] + [s for s in sources if not s[0]]
        crls = []
        for src, (delta, iss) in zip(srcs, ordered):
            data = None if iss is None else crl([], issuer=issuers[iss])
            crls.append(None if data is None else _b64(data))
            if data is not None:
                src.issuer = gg.load_crl(data).issuer
        with contextlib.redirect_stdout(io.StringIO()):
            got = gg.crl_coverage_problems(cache)
        out.append({"name": nm, "yubikey": y, "browser": b,
                    "sources": [{"delta": delta, "crl": c} for (delta, _), c in zip(ordered, crls)],
                    "problems": [g.replace(d, "{DIR}") for g in got]})
    return out


def _mutate(rng, data):
    b = bytearray(data)
    k = rng.randrange(6)
    if k == 0:
        i = rng.randrange(len(b))
        b[i] ^= 1 << rng.randrange(8)
    elif k == 1:
        i = rng.randrange(len(b))
        b[i] = rng.randrange(256)
    elif k == 2:
        i = rng.randrange(len(b))
        del b[i]
    elif k == 3:
        i = rng.randrange(len(b) + 1)
        b[i:i] = bytes([rng.randrange(256)])
    elif k == 4:
        b = b[:rng.randrange(len(b))]
    else:
        i = rng.randrange(len(b))
        b[i] = rng.choice((0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0C, 0x13, 0x17, 0x18, 0x1E, 0x30, 0x31,
                           0x7F, 0x80, 0x81, 0x82, 0xA0, 0xA3, 0xFF))
    return bytes(b)


def gen_mutations(gg, p, d):
    rng = random.Random(SEED + 11)
    leaves = dict(_leaf_cases(p))
    base_leaves = [leaves["yk-bob"], leaves["vault-yk-bob"], leaves["gentime"], leaves["uids"]]
    gg.YUBIKEY_CA_FILE, gg.BROWSER_CA_FILE = os.path.join(d, "yk.pem"), os.path.join(d, "br.pem")
    vault = (os.path.join(d, "vault_yk.pem"), os.path.join(d, "vault_br.pem"))
    out = []
    seen = set()
    for i in range(1600):
        base = base_leaves[i % len(base_leaves)]
        m = base
        for _ in range(rng.randrange(1, 3)):
            m = _mutate(rng, m) if m else m
        if not m or m in seen:
            continue
        seen.add(m)
        rec = {"der": _b64(m)}
        try:
            leaf = gg.forwarded_leaf(base64.b64encode(m).decode())
        except Exception as e:  # noqa: BLE001
            rec["parse"] = _raise_name(e)
            out.append(rec)
            continue
        if leaf is None:
            rec["parse"] = "none"
            out.append(rec)
            continue
        rec["parse"] = "ok"
        rec["serial"] = str(leaf.serial_number)
        for attr in ("not_valid_before_utc", "not_valid_after_utc"):
            try:
                rec[attr] = _ts(getattr(leaf, attr))
            except Exception as e:  # noqa: BLE001
                rec[attr] = _raise_name(e)
        try:
            rec["leaf_user"] = gg.leaf_user(leaf)
        except Exception as e:  # noqa: BLE001
            rec["leaf_user"] = _raise_name(e)
        gg.YUBIKEY_CA_FILE, gg.BROWSER_CA_FILE = os.path.join(d, "yk.pem"), os.path.join(d, "br.pem")
        rec["method_main"] = gg.leaf_method(leaf)
        gg.YUBIKEY_CA_FILE, gg.BROWSER_CA_FILE = vault
        rec["method_vault"] = gg.leaf_method(leaf)
        out.append(rec)
    crl_out = []
    bases = [crl([1, 0x80, 2 ** 100]), crl([5], issuer=cn_name(YK_CN), next_update=gen("20991231235959Z")),
             pem("X509 CRL", crl([99])).encode()]
    seen = set()
    for i in range(1500):
        m = bases[i % len(bases)]
        for _ in range(rng.randrange(1, 3)):
            m = _mutate(rng, m) if m else m
        if m in seen:
            continue
        seen.add(m)
        crl_out.append({"data": _b64(m), **_crl_result(gg, m)})
    return out, crl_out


# ── CRL refresh scenarios (PR #165: authenticity, order, state file) ──────
#
# Each scenario mirrors one CrlVerifyTest test (same name) or adds a case of
# the Task 9b brief, run through the real CrlCache / CrlSource with a fake
# `_CRL_OPENER` (answers per URL) and a frozen clock (`gg.time.time()`).
# Keys and signatures are fixed, so the bytes are the same at every run.

CRL_NUMBER_OID, DELTA_OID, IDP_OID = "2.5.29.20", "2.5.29.27", "2.5.29.28"
FRESH = gen("20991231235959Z")
BASE = "http://crl.test"
INT, INT_D, FILE, FILE_D = "/v1/pki_int/crl", "/v1/pki_int/crl/delta", "/v1/pki_file/crl", "/v1/pki_file/crl/delta"
E = ("ecdsa", "sha256")
R = ("rsa", "sha256")


def _utc_at(t):
    return utc(datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%y%m%d%H%M%SZ"))


def scrl(key, alg, issuer, serials, number=None, delta_base=None, this_update=T_UPD, next_update=FRESH,
         delta_critical=True, aki=None, extra=(), number_raw=None):
    """A signed v2 CRL (Vault's shape: AKI, CRL Number, critical Delta CRL
    Indicator) — every byte written here."""
    exts = []
    if aki is not None:
        exts.append(ext(AKI_OID, seq(tlv(0x80, aki))))
    if number_raw is not None:
        exts.append(ext(CRL_NUMBER_OID, number_raw))
    elif number is not None:
        exts.append(ext(CRL_NUMBER_OID, int_(number)))
    if delta_base is not None:
        exts.append(ext(DELTA_OID, int_(delta_base), critical=delta_critical))
    exts.extend(extra)
    tbs = int_(1) + sig_alg(alg) + issuer + this_update + (next_update if next_update is not None else b"")
    if serials:
        tbs += seq(*[seq(int_(sn), T_UPD) for sn in serials])
    if exts:
        tbs += explicit(0, seq(*exts))
    tbs = seq(tbs)
    return seq(tbs, sig_alg(alg), bitstring(sign(key, alg, tbs)))


class _Resp:
    def __init__(self, data):
        self.data = data

    def read(self, n):
        return self.data[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


_BODIES = {}


def _body_ref(data):
    """A fetched body's key in the vectors' `bodies` table (sha256, 16 hex)."""
    key = hashlib.sha256(data).hexdigest()[:16]
    _BODIES[key] = _b64(data)
    return key


def _reason(code):
    import http.client
    return http.client.responses.get(code, "")


class _Opener:
    """`_CRL_OPENER`: an answer per URL — ("body", bytes) or ("status", code)."""

    def __init__(self):
        self.answers = {}

    def open(self, url, timeout=None):
        import http.client
        import urllib.error
        kind, value = self.answers.get(url, ("status", 404))
        if kind == "body":
            return _Resp(value)
        raise urllib.error.HTTPError(url, value, http.client.responses.get(value, ""), {}, None)


class _Clock:
    def __init__(self, real):
        self._real = real
        self.now = NOW

    def time(self):
        return self.now

    def __getattr__(self, name):
        return getattr(self._real, name)


def _utf8_text(text):
    """`text`, or its repr when it holds a lone surrogate (JSON readers
    refuse those; only a deny-side scenario has one)."""
    try:
        text.encode()
    except UnicodeEncodeError:
        return "repr:" + repr(text)
    return text


def _src_snap(src):
    return {"url": src.url, "delta": src.delta, "serials": sorted(format(s, "x") for s in src.serials),
            "issuer": None if src.issuer is None else src.issuer.rfc4514_string(),
            "issuer_text": _utf8_text(src.issuer_text),
            "number": None if src.number is None else format(src.number, "x"),
            "this_update": None if src.this_update is None else repr(src.this_update),
            "ca_key": None if src.ca_key is None else src.ca_key.hex(), "last_success": repr(src.last_success),
            "next_update": None if src.next_update is None else repr(src.next_update),
            "last_error": src.last_error}


class _Run:
    """One scenario: its steps as the Rust replay re-runs them, with what
    Python answered at each."""

    def __init__(self, gg, d, name, cas, answers):
        self.gg, self.d, self.name, self.cas = gg, d, name, cas
        self.dir = os.path.join(d, name)
        os.makedirs(self.dir)
        self.steps = []
        self.cache = None
        self.answers = dict(answers)
        self.set_cas("yk", "br")

    def norm(self, text):
        return text.replace(self.dir, "{DIR}")

    def _ca_path(self, which, ca):
        return os.path.join(self.dir, "nope.crt" if ca == "missing" else f"{which}-ca.pem")

    def set_cas(self, yk, br):
        """Each CA file rewritten (a new inode: `ca_certificate` reads it again)."""
        for which, ca in (("yubikey", yk), ("browser", br)):
            path = self._ca_path(which, ca)
            if ca != "missing":
                with open(path + ".tmp", "wb") as f:
                    f.write(b"" if ca == "empty" else pem("CERTIFICATE", self.cas[ca]).encode())
                os.replace(path + ".tmp", path)
            if which == "yubikey":
                self.gg.YUBIKEY_CA_FILE = path
            else:
                self.gg.BROWSER_CA_FILE = path
        self.steps.append({"op": "cas", "yubikey": yk, "browser": br})

    def state_file(self, rel, kind, data=b""):
        """Prepares `rel` (under the scenario directory) as `kind`. `data`:
        bytes, or [(bytes, count)] segments (kept short in the JSON)."""
        segments = data if isinstance(data, list) else [(data, 1)]
        data = b"".join(b * n for b, n in segments)
        path = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if kind == "bytes":
            with open(path, "wb") as f:
                f.write(data)
        elif kind == "dir":
            os.mkdir(path)
        elif kind == "symlink":
            os.symlink(os.path.join(self.dir, data.decode()), path)
        self.steps.append({"op": "state_file", "path": rel, "kind": kind,
                           "data": [[_b64(b), n] for b, n in segments]})

    def _capture(self, fn):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            try:
                got = ("ok", fn())
            except Exception as e:  # noqa: BLE001
                got = ("raise", f"{type(e).__name__}: {e}")
        return got, [self.norm(x) for x in out.getvalue().splitlines()]

    def new(self, full=(INT, FILE), delta=(INT_D, FILE_D), state=None):
        state_path = None if state is None else os.path.join(self.dir, state)
        got, logs = self._capture(lambda: self.gg.CrlCache([BASE + u for u in full], 60,
                                                           delta_urls=[BASE + u for u in delta],
                                                           state_file=state_path))
        step = {"op": "new", "full": list(full), "delta": list(delta), "state": state, "logs": logs}
        if got[0] == "raise":
            step["crash"] = got[1]
            self.cache = None
        else:
            self.cache = got[1]
            step["sources"] = [_src_snap(s) for s in self.cache.sources]
        self.steps.append(step)

    def answer(self, path, value):
        """value: bytes (a 200 answer) or an int status."""
        self.answers[path] = value

    def refresh(self, now=NOW):
        gg = self.gg
        gg._CRL_OPENER.answers = {BASE + k: (("body", v) if isinstance(v, bytes) else ("status", v))
                                  for k, v in self.answers.items()}
        gg.time.now = now
        before = gg.METRICS.get("group_gate_crl_fetch_failures_total")
        got, logs = self._capture(self.cache.refresh)
        step = {"op": "refresh", "now": repr(now),
                "answers": {k: ({"body": _body_ref(v)} if isinstance(v, bytes) else
                                {"status": v, "error": f"HTTPError: HTTP Error {v}: {_reason(v)}"})
                            for k, v in sorted(self.answers.items())},
                "unanswered": f"HTTPError: HTTP Error 404: {_reason(404)}",
                "logs": logs, "sources": [_src_snap(s) for s in self.cache.sources],
                "failures": int(gg.METRICS.get("group_gate_crl_fetch_failures_total") - before)}
        if got[0] == "raise":
            step["crash"] = got[1]
        else:
            step["result"] = got[1]
        state = self.cache.state_file
        if state:
            if os.path.isfile(state) and not os.path.islink(state):
                with open(state, "rb") as f:
                    step["state_doc"] = _b64(f.read())
                step["state_mode"] = oct(os.stat(state).st_mode & 0o777)
            else:
                step["state_doc"] = None
            step["state_tmp_left"] = os.path.exists(state + ".tmp")
        self.steps.append(step)

    def ready(self, now=NOW):
        gg = self.gg
        gg.time.now = now
        res = {}
        with contextlib.redirect_stdout(io.StringIO()):
            for which, path in (("yubikey", gg.YUBIKEY_CA_FILE), ("browser", gg.BROWSER_CA_FILE)):
                res[which] = bool(self.cache.ready_for(gg.ca_certificate(path)))
        self.steps.append({"op": "ready", "now": repr(now), **res, "ready": bool(self.cache.ready)})

    def coverage(self):
        got, logs = self._capture(lambda: self.gg.crl_coverage_problems(self.cache))
        self.steps.append({"op": "coverage", "problems": [self.norm(x) for x in got[1]]})

    def record(self, note=None):
        rec = {"name": self.name, "steps": self.steps}
        if note:
            rec["note"] = note
        return rec


def _crl_answers(p):
    yk, br = p.yk_name, p.br_name
    return {
        INT: scrl(p.yk_key, E, yk, [0x10], number=5),
        INT_D: scrl(p.yk_key, E, yk, [0x11], number=6, delta_base=5),
        FILE: scrl(p.br_key, E, br, [0x20], number=3),
        FILE_D: scrl(p.br_key, E, br, [0x21], number=4, delta_base=3),
    }


def _state_doc_entry(key_hex, this_update, number="null", issuer='"x"'):
    k = f"full {BASE}{INT}"
    return (f'{{"version": 1, "lists": {{"{k}": {{"ca_key": "{key_hex}", "issuer": {issuer}, '
            f'"number": {number}, "this_update": {this_update}}}}}}}').encode()


def crl_refresh_scenarios(gg, p, d):
    """(name, deny_side) list of every scenario's record. deny_side: Python
    reads a list this gate refuses on purpose (PORTING.md "Task 9b"): the
    Rust replay checks only that Rust never counts more."""
    yk, br = p.yk_name, p.br_name
    new_key = ec_key(ec.SECP256R1(), 0x8888_9999_AAAA_BBBB_CCCC_DDDD_EEEE_FFFF)
    rsa_forger = rsa_key(2048, SEED + 4)
    p384 = p.p384
    cas = dict(p.cas)
    cas["yk_new"] = ca_cert(yk, new_key, E, serial=1003)
    cas["br_p384"] = ca_cert(br, p384, ("ecdsa", "sha384"), serial=1004)
    cas["br_pss"] = ca_cert(br, p.rsa2048b, ("pss", "sha256", 32, "sha256"), serial=1005)
    cas["br_ed25519"] = ca_cert(br, p.ed, ("ed25519",), serial=1006)
    cas["br_p521"] = ca_cert(br, p.p521, ("ecdsa", "sha512"), serial=1007)
    base = _crl_answers(p)
    out = []

    def run(name):
        r = _Run(gg, d, name, cas, base)
        return r

    # test_vault_like_lists_accepted
    r = run("test_vault_like_lists_accepted")
    r.new()
    r.refresh()
    r.ready()
    r.coverage()
    r.answer(INT, pem("X509 CRL", scrl(p.yk_key, E, yk, [0x12], number=5)).encode())
    r.refresh()
    out.append((r.record(), False))

    # test_forged_signature_refused
    r = run("test_forged_signature_refused")
    r.new()
    r.refresh()
    r.answer(INT, scrl(p.evil_key, E, yk, [], number=9))
    r.refresh()
    r.answer(INT, scrl(p.br_key, E, yk, [], number=9))
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_unknown_issuer_refused
    r = run("test_unknown_issuer_refused")
    r.new()
    r.answer(INT, scrl(p.evil_key, E, cn_name("Test CA"), [], number=1))
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_older_crl_number_refused_equal_and_newer_accepted
    r = run("test_older_crl_number_refused_equal_and_newer_accepted")
    r.new()
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [], number=4, this_update=_utc_at(NOW)))
    r.refresh()
    r.answer(INT_D, scrl(p.yk_key, E, yk, [], number=5, delta_base=5))
    r.refresh()
    r.answer(INT, base[INT])
    r.answer(INT_D, base[INT_D])
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x13], number=7))
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # Equal number, different content: accepted (Vault re-serves a number
    # only with the same list; the order check can't tell).
    r = run("equal_number_different_content")
    r.new()
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10, 0x99], number=5))
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [], number=5, this_update=utc("240101000000Z")))
    r.refresh()
    out.append((r.record(), False))

    # test_older_this_update_refused_without_numbers
    r = run("test_older_this_update_refused_without_numbers")
    r.new()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10], this_update=_utc_at(NOW)))
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [], this_update=_utc_at(NOW - 3600)))
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x14], this_update=_utc_at(NOW)))
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x15], number=8, this_update=_utc_at(NOW)))
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [], this_update=_utc_at(NOW + 60)))
    r.refresh()
    out.append((r.record(), False))

    # test_redirect_refused (the answer as `_CRL_OPENER` raises it; the
    # fetch itself is http_client.json's `redirect_*`)
    r = run("test_redirect_refused")
    r.new()
    r.refresh()
    for code in (301, 302, 303, 307, 308):
        r.answer(INT, code)
        r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_empty_or_missing_ca_file_refuses_its_lists
    r = run("test_empty_or_missing_ca_file_refuses_its_lists")
    r.set_cas("empty", "empty")
    r.new()
    for _ in range(3):
        r.refresh()
    r.ready()
    r.coverage()
    r.set_cas("yk", "br")
    r.refresh()
    r.ready()
    r.set_cas("yk", "missing")
    r.answer(FILE, scrl(p.br_key, E, br, [], number=9))
    r.refresh()
    r.ready()
    r.coverage()
    out.append((r.record(), False))

    # test_list_kind_must_match (+ a delta whose indicator isn't critical)
    r = run("test_list_kind_must_match")
    r.new()
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [], number=9, delta_base=5))
    r.refresh()
    r.answer(INT_D, scrl(p.yk_key, E, yk, [], number=9))
    r.refresh()
    r.answer(INT_D, scrl(p.yk_key, E, yk, [0x16], number=10, delta_base=5, delta_critical=False))
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_list_keeps_its_issuer
    r = run("test_list_keeps_its_issuer")
    r.new()
    r.refresh()
    r.answer(INT, scrl(p.br_key, E, br, [], number=50))
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_new_ca_key_starts_a_new_baseline
    r = run("test_new_ca_key_starts_a_new_baseline")
    r.new()
    r.refresh()
    r.set_cas("yk_new", "br")
    r.answer(INT, scrl(new_key, E, yk, [], number=1))
    r.refresh()
    r.answer(INT, base[INT])
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_mount_swap_at_first_fetch_only_denies
    r = run("test_mount_swap_at_first_fetch_only_denies")
    r.new()
    r.answer(FILE, base[INT])
    r.refresh()
    r.ready()
    r.answer(FILE, base[FILE])
    r.answer(FILE_D, base[INT_D])
    r.new()
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_duplicate_issuer_first_fetch_refused
    r = run("test_duplicate_issuer_first_fetch_refused")
    r.new()
    r.answer(FILE, base[INT])
    r.answer(FILE_D, base[INT_D])
    r.refresh()
    r.answer(FILE, base[FILE])
    r.answer(FILE_D, base[FILE_D])
    r.new()
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_leaf_of_a_ca_without_lists_doesnt_count
    r = run("test_leaf_of_a_ca_without_lists_doesnt_count")
    r.new(full=(INT,), delta=(INT_D,))
    r.refresh()
    r.ready()
    r.new(full=(INT, FILE), delta=(INT_D,))
    r.refresh()
    r.ready()
    r.coverage()
    for path in (INT, INT_D, FILE, FILE_D):
        r.answer(path, 404)
    r.new(full=(INT,), delta=(INT_D,))
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_stale_list_of_one_ca_leaves_the_other
    r = run("test_stale_list_of_one_ca_leaves_the_other")
    r.new()
    r.answer(FILE, scrl(p.br_key, E, br, [0x20], number=3, next_update=_utc_at(NOW - 3700)))
    r.refresh()
    r.ready()
    r.ready(now=NOW - 200)
    r.answer(FILE, base[FILE])
    r.answer(FILE_D, 500)
    r.new()
    r.refresh()
    r.ready()
    r.answer(FILE_D, base[FILE_D])
    r.new()
    r.refresh()
    r.ready()
    r.ready(now=4102444799.0 + 3600)
    r.ready(now=4102444799.0 + 3601)
    out.append((r.record(), False))

    # test_delta_newer_than_the_full_list_keeps_the_old_delta
    r = run("test_delta_newer_than_the_full_list_keeps_the_old_delta")
    r.new()
    r.refresh()
    r.answer(INT_D, scrl(p.yk_key, E, yk, [0x30], number=8, delta_base=7))
    r.answer(INT, 503)
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10, 0x11], number=7))
    r.refresh()
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_delta_base_checked_against_full_lists_of_the_same_ca_key
    r = run("test_delta_base_checked_against_full_lists_of_the_same_ca_key")
    r.new()
    r.refresh()
    r.set_cas("yk_new", "br")
    r.answer(INT, 503)
    r.answer(INT_D, scrl(new_key, E, yk, [0x40], number=2, delta_base=1))
    r.refresh()
    r.answer(INT_D, scrl(new_key, E, yk, [0x41], number=3, delta_base=2))
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_order_kept_across_a_restart
    r = run("test_order_kept_across_a_restart")
    r.new(state="s/crl-order.json")
    r.refresh()
    r.new(state="s/crl-order.json")
    r.answer(INT, scrl(p.yk_key, E, yk, [], number=4, this_update=_utc_at(NOW)))
    r.answer(FILE_D, scrl(p.br_key, E, br, [], number=3, delta_base=3))
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10], this_update=_utc_at(NOW)))
    r.new(full=(INT,), delta=(), state="s/b.json")
    r.refresh()
    r.new(full=(INT,), delta=(), state="s/b.json")
    r.answer(INT, scrl(p.yk_key, E, yk, [], this_update=_utc_at(NOW - 60)))
    r.refresh()
    r.answer(INT, scrl(p.br_key, E, br, [], number=50))
    r.new(state="s/crl-order.json")
    r.refresh()
    for path in (INT, FILE_D):
        r.answer(path, base[path])
    r.new(state="s/crl-order.json")
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # test_order_state_written_only_after_a_list_is_accepted
    r = run("test_order_state_written_only_after_a_list_is_accepted")
    for path in (INT, INT_D, FILE, FILE_D):
        r.answer(path, scrl(p.evil_key, E, cn_name("Test CA"), [], number=99))
    r.new(state="s/crl-order.json")
    r.refresh()
    for path in (INT, INT_D, FILE, FILE_D):
        r.answer(path, base[path])
    r.new(state="s/crl-order.json")
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [], number=4, this_update=_utc_at(NOW)))
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10], number=9))
    r.refresh()
    r.refresh()  # nothing changed: nothing written
    r.new(state="s/crl-order.json")
    r.answer(INT, scrl(p.yk_key, E, yk, [], number=8, this_update=_utc_at(NOW)))
    r.refresh()
    out.append((r.record(), False))

    # test_unreadable_or_corrupt_state_starts_fresh_with_one_warning (+ the
    # brief's state-file states): each a fresh start with one WARNING, a
    # loaded order, or (Python dies at import) a crash.
    key_hex = "ab" * 32
    docs = [
        ("garbage", b"{not json"), ("shape", b'{"version": 1, "lists": []}'),
        ("types", b'{"version": 1, "lists": {"x": {"number": "5"}}}'), ("binary", b"\xff\xfe\x00"),
        ("nan", _state_doc_entry(key_hex, "NaN")), ("inf", _state_doc_entry(key_hex, "Infinity")),
        ("minus-inf", _state_doc_entry(key_hex, "-Infinity")), ("float-overflow", _state_doc_entry(key_hex, "1e400")),
        ("empty", b""), ("bom", b"\xef\xbb\xbf" + _state_doc_entry(key_hex, "0")),
        ("trailing", _state_doc_entry(key_hex, "0") + b" x"), ("not-object", b"[1]"),
        ("version-2", b'{"version": 2, "lists": {}}'), ("version-true", b'{"version": true, "lists": {}}'),
        ("version-float", b'{"version": 1.0, "lists": {}}'), ("version-string", b'{"version": "1", "lists": {}}'),
        ("no-lists", b'{"version": 1}'), ("no-version", b'{"lists": {}}'),
        ("entry-not-object", b'{"version": 1, "lists": {"x": 5}}'),
        ("key-upper", _state_doc_entry("AB" * 32, "0")), ("key-short", _state_doc_entry("ab" * 31, "0")),
        ("key-not-str", _state_doc_entry("ab" * 32, "0").replace(b'"' + b"ab" * 32 + b'"', b"5")),
        ("issuer-not-str", _state_doc_entry(key_hex, "0", issuer="5")),
        ("number-negative", _state_doc_entry(key_hex, "0", number="-1")),
        ("number-minus-zero", _state_doc_entry(key_hex, "0", number="-0")),
        ("number-bool", _state_doc_entry(key_hex, "0", number="true")),
        ("number-float", _state_doc_entry(key_hex, "0", number="5.0")),
        ("number-string", _state_doc_entry(key_hex, "0", number='"5"')),
        ("this-update-bool", _state_doc_entry(key_hex, "true")),
        ("this-update-string", _state_doc_entry(key_hex, '"0"')),
        ("this-update-null", _state_doc_entry(key_hex, "null")),
        ("this-update-int", _state_doc_entry(key_hex, "1767225600")),
        ("number-big", _state_doc_entry(key_hex, "0", number="1" * 60)),
        ("number-4301-digits", _state_doc_entry(key_hex, "0", number="1" * 4301)),
        ("other-keys", b'{"version": 1, "lists": {}, "extra": [1, {"a": null}]}'),
        ("duplicate-key", b'{"version": 1, "lists": {"x": 5}, "lists": {}}'),
        ("escaped-issuer", _state_doc_entry(key_hex, "0", issuer='"a\\u00e9\\n\\"b\\ud83d\\ude00"')),
        ("over-1mib", [(b'{"version": 1, "lists": {}', 1), (b" ", 1024 * 1024), (b"}", 1)]),
        ("crlf", b'{"version": 1,\r\n "lists": {}}\r\n'),
    ]
    r = run("test_unreadable_or_corrupt_state_starts_fresh_with_one_warning")
    for nm, content in docs:
        r.state_file(f"s/{nm}", "bytes", content)
        r.new(state=f"s/{nm}")
        if r.cache is not None:
            r.answer(INT, scrl(p.yk_key, E, yk, [0x10], number=1))
            r.refresh()
    r.state_file("s/dir", "dir")
    r.new(state="s/dir")
    r.state_file("s/good-target.json", "bytes", _state_doc_entry(key_hex, "0"))
    r.state_file("s/symlink", "symlink", b"s/good-target.json")
    r.new(state="s/symlink")
    r.refresh()
    # A loaded entry of another (gone) CA key: a new baseline.
    r.new(state="s/good-target.json")
    r.refresh()
    # Valid entries of a CA key no longer configured: a new baseline.
    r.answer(INT, base[INT])
    r.new(state="s/ok.json")
    r.refresh()
    r.set_cas("yk_new", "br")
    r.new(state="s/ok.json")
    r.answer(INT, scrl(new_key, E, yk, [0x50], number=1))
    r.refresh()
    out.append((r.record(), False))

    # Python dies at import on these (the gate never starts): a matched
    # entry without "number", an int thisUpdate too large for a float.
    r = run("state_file_crashes_python")
    k = f"full {BASE}{INT}"
    r.state_file("s/no-number", "bytes",
                 f'{{"version": 1, "lists": {{"{k}": {{"ca_key": "{key_hex}", "issuer": "x", "this_update": 0}}}}}}'
                 .encode())
    r.new(state="s/no-number")
    r.state_file("s/no-number-unmatched", "bytes",
                 f'{{"version": 1, "lists": {{"full other": {{"ca_key": "{key_hex}", "issuer": "x", '
                 f'"this_update": 0}}}}}}'.encode())
    r.new(state="s/no-number-unmatched")
    r.refresh()
    r.state_file("s/big-int-time", "bytes", _state_doc_entry(key_hex, "1" + "0" * 400))
    r.new(state="s/big-int-time")
    out.append((r.record(), False))

    # A lone surrogate in a matched issuer: Python reads it; this gate
    # refuses to start (deny side: a start refusal).
    r = run("state_file_lone_surrogate")
    r.state_file("s/surrogate", "bytes", _state_doc_entry(key_hex, "0", issuer='"\\ud800"'))
    r.new(state="s/surrogate")
    out.append((r.record(), True))

    # test_state_write_failure_logged_once_lists_still_count
    r = run("test_state_write_failure_logged_once_lists_still_count")
    r.new(state="missing-dir/crl-order.json")
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10], number=6))
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10], number=7))
    r.refresh()
    r.ready()
    r.state_file("s/x", "dir")
    r.new(state="s/x")  # the state path is a directory: unreadable, and the save fails
    r.refresh()
    out.append((r.record(), False))

    # test_vault_shaped_rsa_lists
    rk, rb = p.rsa2048, p.rsa2048b
    rsa_base = {
        INT: scrl(rk, R, yk, [0x10], number=5, aki=b"\x0a" * 20),
        INT_D: scrl(rk, R, yk, [0x11], number=6, delta_base=5, aki=b"\x0a" * 20),
        FILE: scrl(rb, R, br, [0x20], number=3, aki=b"\x0b" * 20),
        FILE_D: scrl(rb, R, br, [0x21], number=4, delta_base=3, aki=b"\x0b" * 20),
    }
    r = _Run(gg, d, "test_vault_shaped_rsa_lists", cas, rsa_base)
    r.set_cas("vault_yk", "vault_br")
    r.new()
    r.refresh()
    r.ready()
    r.answer(INT, scrl(rsa_forger, R, yk, [], number=9, aki=b"\x0a" * 20))
    r.refresh()
    r.answer(INT, scrl(rk, R, yk, [], number=4, aki=b"\x0a" * 20))
    r.refresh()
    r.answer(INT_D, scrl(rk, R, yk, [], number=7, aki=b"\x0a" * 20))
    r.refresh()
    r.answer(INT, scrl(rk, R, yk, [0x12], number=7, aki=b"\x0a" * 20))
    r.answer(INT_D, scrl(rk, R, yk, [], number=8, delta_base=7, aki=b"\x0a" * 20))
    r.refresh()
    r.answer(INT, scrl(rk, ("rsa", "sha512"), yk, [0x12], number=9))
    r.answer(INT_D, scrl(rk, ("rsa", "sha384"), yk, [], number=10, delta_base=9))
    r.refresh()
    # A key-type mismatch (an ECDSA signature for an RSA CA): refused.
    r.answer(INT, scrl(p.yk_key, E, yk, [], number=11))
    r.refresh()
    r.ready()
    out.append((r.record(), False))

    # Key / algorithm kinds: P-384 and RSA-PSS (ring verifies both).
    r = run("browser_ca_p384_and_pss")
    r.set_cas("yk", "br_p384")
    r.answer(FILE, scrl(p384, ("ecdsa", "sha384"), br, [0x20], number=3))
    r.answer(FILE_D, scrl(p384, ("ecdsa", "sha256"), br, [0x21], number=4, delta_base=3))
    r.new()
    r.refresh()
    r.ready()
    r.set_cas("yk", "br_pss")
    r.answer(FILE, scrl(p.rsa2048b, ("pss", "sha256", 32, "sha256"), br, [0x20], number=5))
    r.answer(FILE_D, scrl(p.rsa2048b, ("pss", "sha512", 64, "sha512"), br, [0x21], number=6, delta_base=5))
    r.new()
    r.refresh()
    r.ready()
    # A wrong salt / MGF hash: Python verifies these too (PSS's salt is
    # recovered); ring takes only salt = hash length with MGF1 of that hash.
    out.append((r.record(), False))

    for nm, ca, key, alg in (
            ("pss_salt_not_hash_length", "br_pss", p.rsa2048b, ("pss", "sha256", 48, "sha256")),
            ("pss_mgf_hash_differs", "br_pss", p.rsa2048b, ("pss", "sha256", 32, "sha512")),
            ("pss_default_params_encoded", "br_pss", p.rsa2048b, ("pss", "sha256", 20, "sha1")),
            ("rsa_sha1_signature", "vault_br", p.rsa2048b, ("rsa", "sha1")),
            ("ecdsa_sha512_signature", "br", p.br_key, ("ecdsa", "sha512")),
            ("ed25519_ca", "br_ed25519", p.ed, ("ed25519",)),
            ("p521_ca", "br_p521", p.p521, ("ecdsa", "sha512"))):
        r = run(nm)
        r.set_cas("yk", ca)
        r.answer(FILE, scrl(key, alg, br, [0x20], number=3))
        r.answer(FILE_D, scrl(key, alg, br, [0x21], number=4, delta_base=3))
        r.new()
        r.refresh()
        r.ready()
        # Deny side only where Python reads them (P-521, Ed25519, P-256 with
        # SHA-512, the PSS shapes ring lacks); where Python refuses too
        # (RSA SHA-1, explicitly encoded default PSS parameters) both must
        # refuse alike.
        out.append((r.record(), r.steps[-1]["browser"]))

    # Extensions Python parses that this gate doesn't hold.
    r = run("issuing_distribution_point")
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10], number=5, extra=[ext(IDP_OID, seq(), critical=True)]))
    r.new()
    r.refresh()
    r.ready()
    out.append((r.record(), True))
    r = run("crl_number_over_4300_digits")
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10], number=10 ** 4400 - 1))
    r.new()
    r.refresh()
    r.ready()
    out.append((r.record(), True))
    r = run("crl_number_extensions_shared")
    r.new()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10], number=5, extra=[ext(CRL_NUMBER_OID, int_(6))]))
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10], number_raw=int_(-1)))
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10], number_raw=octet(b"x")))
    r.refresh()
    r.answer(INT, scrl(p.yk_key, E, yk, [0x10], number=2 ** 159 + 1))
    r.refresh()
    r.answer(INT_D, scrl(p.yk_key, E, yk, [0x11], number=2 ** 160, delta_base=2 ** 159 + 2))
    r.refresh()
    r.ready()
    out.append((r.record(), False))
    return out, cas


def crl_verify_mutations(gg, p, d):
    """Seeded byte mutations of signed CRLs, each the first fetch of a fresh
    one-list cache: what Python's refresh makes of it."""
    rng = random.Random(SEED + 21)
    yk = p.yk_name
    bases = [(INT, "main", scrl(p.yk_key, E, yk, [0x10, 0x11], number=5)),
             (INT_D, "main", scrl(p.yk_key, E, yk, [0x12], number=6, delta_base=5)),
             (INT, "vault", scrl(p.rsa2048, R, yk, [0x10], number=5, aki=b"\x0a" * 20))]
    out = []
    seen = set()
    run = _Run(gg, d, "mutations", p.cas, {})
    for i in range(600):
        path, cfg, m = bases[i % len(bases)]
        for _ in range(rng.randrange(1, 3)):
            m = _mutate(rng, m) if m else m
        if m in seen:
            continue
        seen.add(m)
        if cfg == "main":
            run.set_cas("yk", "br")
        else:
            run.set_cas("vault_yk", "vault_br")
        run.answers = {path: m}
        run.new(full=(INT,) if path == INT else (), delta=(INT_D,) if path == INT_D else ())
        run.refresh()
        last = run.steps[-1]
        src = last["sources"][0]
        out.append({"config": cfg, "path": path, "body": _body_ref(m), "result": last["result"],
                    "serials": src["serials"], "last_error": src["last_error"]})
        run.steps = []
    return out


def gen_crl_refresh(gg, p, d):
    real_time, real_opener = gg.time, gg._CRL_OPENER
    gg.time, gg._CRL_OPENER = _Clock(real_time), _Opener()
    _BODIES.clear()
    try:
        scenarios, cas = crl_refresh_scenarios(gg, p, d)
        mutations = crl_verify_mutations(gg, p, d)
    finally:
        gg.time, gg._CRL_OPENER = real_time, real_opener
    # Signed lists of the fixture CAs (fixtures/pki/yubikey-ca.pem,
    # browser-ca.pem) for the Rust unit tests' fake Vault.
    yk, br = p.yk_name, p.br_name
    signed = {
        "fixture-full": scrl(p.yk_key, E, yk, [0x10], number=1, next_update=T_UPD),
        "fixture-delta": scrl(p.yk_key, E, yk, [0x20], number=2, delta_base=1, next_update=T_UPD),
        "ready-empty": scrl(p.yk_key, E, yk, [], number=1),
        "ready-revoked": scrl(p.yk_key, E, yk, [0x10, 0x12, 0x60], number=1),
        "ready-empty-delta": scrl(p.yk_key, E, yk, [], number=2, delta_base=1),
        "ready-revoked-delta": scrl(p.yk_key, E, yk, [0x10, 0x12, 0x60], number=2, delta_base=1),
        "no-next-update": scrl(p.yk_key, E, yk, [], number=2, next_update=None),
        "revoked-77": scrl(p.yk_key, E, yk, [0x77], number=1),
        "br-ready-empty": scrl(p.br_key, E, br, [], number=1),
        "br-ready-empty-delta": scrl(p.br_key, E, br, [], number=2, delta_base=1),
        "br-ready-revoked-delta": scrl(p.br_key, E, br, [0x10, 0x12, 0x60], number=2, delta_base=1),
    }
    return {"base": BASE, "cas": {k: _b64(v) for k, v in sorted(cas.items())},
            "signed": {k: _b64(v) for k, v in signed.items()},
            "bodies": dict(sorted(_BODIES.items())),
            "scenarios": [dict(rec, deny_side=deny) for rec, deny in scenarios], "mutations": mutations}


def generate_certs_vectors():
    gg = _load()
    p = Pki()
    with tempfile.TemporaryDirectory() as d:
        ca_files = gen_ca_files(gg, p, d)
        leaves = gen_leaves(gg, p, d)
        bound = gen_bound(gg, p, d)
        coverage = gen_coverage(gg, p, d)
        mut, crl_mut = gen_mutations(gg, p, d)
        revoked = gen_revoked(gg, d)
        crl_refresh = gen_crl_refresh(gg, p, d)
    gg.CRL_CACHE = None
    return {
        "now": repr(NOW),
        "ca_files": ca_files,
        "configs": {k: list(v) for k, v in CONFIGS.items()},
        "leaves": leaves,
        "bound": bound,
        "headers": gen_headers(gg, p),
        "info": gen_info(gg),
        "hex": gen_hex(gg),
        "revoked_files": revoked,
        "crls": gen_crls(gg),
        "coverage": coverage,
        "leaf_mutations": mut,
        "crl_mutations": crl_mut,
        "crl_refresh": crl_refresh,
    }


def fixture_texts():
    """name -> PEM text of group-gate/tests/fixtures/pki/."""
    p = Pki()
    leaves = dict(_leaf_cases(p))
    out = {
        "yubikey-ca.pem": pem("CERTIFICATE", p.cas["yk"]),
        "browser-ca.pem": pem("CERTIFICATE", p.cas["br"]),
        "vault-yubikey-ca.pem": pem("CERTIFICATE", p.cas["vault_yk"]),
        "vault-browser-ca.pem": pem("CERTIFICATE", p.cas["vault_br"]),
        "leaf-bob-yubikey.pem": pem("CERTIFICATE", leaves["yk-bob"]),
        "leaf-bob-browser.pem": pem("CERTIFICATE", leaves["br-bob"]),
        "leaf-alice-yubikey.pem": pem("CERTIFICATE", leaves["yk-alice"]),
        "leaf-expired.pem": pem("CERTIFICATE", leaves["yk-expired"]),
        "leaf-not-yet-valid.pem": pem("CERTIFICATE", leaves["yk-not-yet"]),
        "leaf-wrong-ca.pem": pem("CERTIFICATE", leaves["wrong-ca"]),
        "leaf-vault-bob-yubikey.pem": pem("CERTIFICATE", leaves["vault-yk-bob"]),
        # Signed by the YubiKey CA, Vault's shape (CRL Number; the delta's
        # critical Delta CRL Indicator).
        "crl-full.pem": pem("X509 CRL", scrl(p.yk_key, E, p.yk_name, [0x10], number=1)),
        "crl-delta.pem": pem("X509 CRL", scrl(p.yk_key, E, p.yk_name, [0x20], number=2, delta_base=1)),
    }
    return out


FIXTURE_NAMES = ["yubikey-ca.pem", "browser-ca.pem", "vault-yubikey-ca.pem", "vault-browser-ca.pem",
                 "leaf-bob-yubikey.pem", "leaf-bob-browser.pem", "leaf-alice-yubikey.pem", "leaf-expired.pem",
                 "leaf-not-yet-valid.pem", "leaf-wrong-ca.pem", "leaf-vault-bob-yubikey.pem", "crl-full.pem",
                 "crl-delta.pem"]
