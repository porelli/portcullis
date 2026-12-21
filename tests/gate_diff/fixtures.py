"""The differential harness's fixture tree (Task 15, spec "Proof of equality" §2).

One temporary directory holds everything both gates read: map.conf (a copy of
group-gate/group-gate-map.conf), the v7 policy, user attributes, vpn.json,
impersonation.json, portal-apps.json, the two CA files, the revoked file and
one opened-log directory per gate; a stdlib HTTP server serves the CRLs.

Every timestamp is relative to the `now` the documents are built with, and at
least `MARGIN` (1 h) from it: a boundary never falls inside a run (a run is
≤ 5 min; a boundary crossing between the Python and the Rust send of one
request would be a false difference). The impersonation file's freshness
(written ≤ 300 s ago) is the one short clock: run.py rewrites every document
(`Tree.write`) at the start of every phase.

The certificates are minted per run (`mint_pki`, run with the Python gate's
interpreter: it has `cryptography`; the harness itself is stdlib only, R5):
validity windows relative to now, so the harness never ages out.

Secrets: every token, cookie, credential value and certificate the harness
sends is registered in `SECRETS` (a `GDSECRET<nnnn>` marker for strings; for a
certificate two slices of its base64 body). `run.py` fails when one shows up
in a gate's log, its answers (one only in the request line aside), its
/metrics, the opened log, a candidate file or the report.
"""

import base64
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
MAP_CONF = REPO / "group-gate" / "group-gate-map.conf"
DOMAIN = "example.com"
MARGIN = 3600  # every future / past timestamp is at least this far from now
SECRET_PREFIX = "GDSECRET"


class Secrets:
    """Registry of the strings that must never reach a log, /metrics or the report."""

    def __init__(self):
        self._n = 0
        self._lock = threading.Lock()
        self.literals = set()

    def new(self) -> str:
        """A fresh marker: 12 characters (a multiple of 4: a valid base64url
        JWT signature segment, so it never changes how a token parses)."""
        with self._lock:
            self._n += 1
            return f"{SECRET_PREFIX}{self._n % 10000:04d}"

    def register(self, text: str) -> None:
        if text:
            self.literals.add(text)

    def find(self, text: str):
        """The first secret (or the bare marker) found in text, else None."""
        if SECRET_PREFIX in text:
            return SECRET_PREFIX
        for s in self.literals:
            if s in text:
                return s[:12] + "…"
        return None

    def find_all(self, text: str) -> set:
        """Every marker (`GDSECRET<nnnn>`, or the bare prefix) and every
        registered literal in text."""
        out = set(re.findall(SECRET_PREFIX + r"\d{4}", text))
        if not out and SECRET_PREFIX in text:
            out.add(SECRET_PREFIX)
        out.update(s for s in self.literals if s in text)
        return out


SECRETS = Secrets()


def iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def token(claims, header=None, raw_payload: bytes = None) -> str:
    """An access token: header.payload.<secret marker> (the signature is never
    checked: PyJWT verify_signature False, ported as is)."""
    head = b64url(json.dumps(header or {"alg": "RS256", "typ": "JWT"}).encode())
    body = b64url(raw_payload if raw_payload is not None else json.dumps(claims).encode())
    sig = SECRETS.new()
    return f"{head}.{body}.{sig}"


# --- PKI ---------------------------------------------------------------------

LEAVES = {
    # name: (CN, serial, issuer, not_before offset, not_after offset) in seconds from now
    "alice-yubikey": ("alice", 0x11, "yubikey", -30 * 86400, 30 * 86400),
    "bob-yubikey": ("bob", 0x10, "yubikey", -30 * 86400, 30 * 86400),
    "bob-yubikey-revoked": ("bob", 0x60, "yubikey", -30 * 86400, 30 * 86400),
    "bob-browser": ("bob", 0x12, "browser", -30 * 86400, 30 * 86400),
    "alice-browser": ("alice", 0x13, "browser", -30 * 86400, 30 * 86400),
    "bob-expired": ("bob", 0x15, "yubikey", -60 * 86400, -2 * 86400),
    "bob-not-yet-valid": ("bob", 0x16, "yubikey", 2 * 86400, 60 * 86400),
    "bob-wrong-ca": ("bob", 0x19, "wrong", -30 * 86400, 30 * 86400),
}
# Each CA's own full and delta list (readiness is per CA since PR #165):
# "full" / "delta" signed by the YubiKey CA, "bfull" / "bdelta" by the
# browser CA (its delta revokes alice-browser).
CRL_REVOKED = {"full": [0x60], "delta": [0x60, 0x61], "bfull": [0x62], "bdelta": [0x62, 0x13]}


def mint_pki(outdir: str, now: float) -> None:
    """Writes the CAs, leaves and CRLs as PEM files into outdir. Runs under the
    Python gate's interpreter (`cryptography`), never imported by the harness."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    t0 = datetime.datetime.fromtimestamp(int(now), datetime.timezone.utc)

    def at(off):
        return t0 + datetime.timedelta(seconds=off)

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    cas = {}
    for kind, cn, serial in (("yubikey", f"{DOMAIN} Intermediate CA", 1000),
                             ("browser", f"{DOMAIN} Browser Certificate CA", 1001),
                             ("wrong", "Somebody Else's CA", 1002)):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(cn))
                .public_key(key.public_key()).serial_number(serial)
                .not_valid_before(at(-365 * 86400)).not_valid_after(at(3650 * 86400))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .sign(key, hashes.SHA256()))
        cas[kind] = (key, cert)
        Path(outdir, f"{kind}-ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    for leaf, (cn, serial, issuer, nb, na) in LEAVES.items():
        ikey, icert = cas[issuer]
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(icert.subject)
                .public_key(key.public_key()).serial_number(serial)
                .not_valid_before(at(nb)).not_valid_after(at(na))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .sign(ikey, hashes.SHA256()))
        Path(outdir, f"leaf-{leaf}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    for kind, serials in CRL_REVOKED.items():
        ikey, icert = cas["browser" if kind.startswith("b") else "yubikey"]
        b = (x509.CertificateRevocationListBuilder().issuer_name(icert.subject)
             .last_update(at(-MARGIN)).next_update(at(7 * 86400)))
        for s in serials:
            b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s)
                                          .revocation_date(at(-2 * MARGIN)).build())
        delta = kind.endswith("delta")
        if delta:
            b = b.add_extension(x509.DeltaCRLIndicator(1), critical=True)
        b = b.add_extension(x509.CRLNumber(2 if delta else 1), critical=False)
        Path(outdir, f"crl-{kind}.pem").write_bytes(b.sign(ikey, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))


class Pki:
    """The minted PEM files and their certificate-header encodings."""

    def __init__(self, interp: str, outdir: Path, now: float):
        outdir.mkdir(parents=True, exist_ok=True)
        subprocess.run([interp, "-I", str(Path(__file__).resolve()), "mint-pki", str(outdir), str(int(now))],
                       check=True, stdin=subprocess.DEVNULL)
        self.dir = outdir
        self.yubikey_ca = outdir / "yubikey-ca.pem"
        self.browser_ca = outdir / "browser-ca.pem"
        self.wrong_ca = outdir / "wrong-ca.pem"
        self.crl = {k: (outdir / f"crl-{k}.pem").read_bytes() for k in CRL_REVOKED}
        self.leaf_header = {}
        for leaf in LEAVES:
            body = "".join(line for line in (outdir / f"leaf-{leaf}.pem").read_text().splitlines()
                           if not line.startswith("-----"))
            # Two 24-character slices of the DER's base64 (the key and the
            # signature, unique per run), 96 apart, in the plain and the
            # URL-quoted form: a 64-column PEM wrap can split one of them,
            # never both.
            for at in (len(body) // 3, len(body) // 3 + 96):
                piece = body[at: at + 24]
                assert len(piece) == 24, leaf
                SECRETS.register(piece)
                SECRETS.register(urllib.parse.quote_plus(piece))
            self.leaf_header[leaf] = urllib.parse.quote_plus(body)

    def cert_header(self, *leaves) -> str:
        """Traefik's pem: true header value: URL-encoded bodies joined by ','."""
        return ",".join(self.leaf_header[x] for x in leaves)


def cert_info(cn: str, serial) -> str:
    """X-Forwarded-Tls-Client-Cert-Info (Traefik's info header, URL-encoded)."""
    sn = "" if serial is None else f';SerialNumber="{serial}"'
    return urllib.parse.quote_plus(f'Subject="CN={cn}";Issuer="CN={DOMAIN} Intermediate CA"{sn};NB="1";NA="2"')


# --- CRL server ----------------------------------------------------------------

class CrlServer:
    """A local fake Vault serving the CRLs (paths /full, /delta, /bfull, /bdelta)."""

    def __init__(self, files):
        self.files = dict(files)
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = outer.files.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


# --- documents -------------------------------------------------------------------

STANDARD = {"op": "any", "items": [{"op": "any", "items": ["passkey_synced", "passkey_device", "security_key"]},
                                    {"op": "any", "items": ["yubikey_cert"]}]}
STRONG = {"op": "any", "items": ["security_key", "yubikey_cert"]}
ALL2 = {"op": "all", "items": ["security_key", "yubikey_cert"]}
BASIC = {"op": "any", "items": ["password", "security_key", "browser_cert"]}
OTP = {"op": "all", "items": ["password", "totp"]}
CERTS = {"op": "any", "items": ["yubikey_cert", "browser_cert"]}
ALL_METHODS = ["passkey_device", "passkey_synced", "security_key", "yubikey_cert", "password", "browser_cert", "totp"]


def policy_doc(d: str = DOMAIN) -> dict:
    """The base v7 policy: every template kind, groups, path groups, expiring
    memberships, an extra domain, per-person methods, public paths and VPN hosts."""
    core = {h: "standard" for h in [d] + [f"{s}.{d}" for s in ("traefik", "hub", "directory", "people", "metrics")]}
    core[f"hub.{d}"] = "strong"
    return {
        "version": 7, "methods": list(ALL_METHODS),
        "templates": {"standard": STANDARD, "strong": STRONG, "basic": BASIC, "all2": ALL2, "otp": OTP, "certs": CERTS},
        "default": "standard",
        "hosts": {f"wiki.{d}": "strong", f"pw.{d}": "basic", f"both.{d}": "all2", f"otp.{d}": "otp",
                  f"certs.{d}": "certs", "app.team.org": "basic"},
        "groups": {f"grafana.{d}": "users_grafana", f"ghost.{d}": "__portcullis_deny__", f"vpnapp.{d}": "users_vpn",
                   "app.team.org": "users_team", f"wiki.{d}": "users_wiki"},
        "path_groups": {f"grafana.{d}": [{"prefix": "/admin", "group": "admin_g"},
                                         {"prefix": "/api/x", "group": "__portcullis_deny__"}]},
        "expiring": [{"user": "bob", "group": "users_old", "at": "2020-01-01T00:00:00Z"},
                     {"user": "bob", "group": "users_grafana", "at": "2999-01-01T00:00:00Z"}],
        "extra_domains": ["team.org"],
        "core": core,
        "people": {"carol": ["passkey_synced"], "bob": ["security_key", "password"]}, "add_stronger": True,
        "public_paths": {
            f"share.{d}": {"paths": [{"path": "/s/{token}", "match": "prefix"}],
                            "token_pattern": "^[A-Za-z0-9-]{1,32}$", "static_extensions": [".css"],
                            "credential_headers": ["X-Api-Key"], "credential_cookies": ["sess"],
                            "credential_query": ["auth_token"]},
            f"vpnpub.{d}": {"paths": [{"path": "/p/{token}", "match": "prefix"}],
                             "token_pattern": "^[a-z]{1,8}$", "static_extensions": [],
                             "credential_headers": [], "credential_cookies": [], "credential_query": []}},
        "vpn": {"hosts": {f"vpnapp.{d}": {"via": ["*"], "public_links": False},
                          f"vpnpub.{d}": {"via": ["builtin"], "public_links": True},
                          f"vpnhs.{d}": {"via": ["hs"], "public_links": False}},
                "server_mode": False, "admin_only": False, "public_enrol": True, "devices_file": "vpn.json"}}


SERVER_KEY = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="
PEER_BOB = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
PEER_ALICE = "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0="
IMP_ID = "0f3c" + "a" * 28
IMP_UNTIL = 2 * MARGIN  # a live session ends this long after now


def vpn_doc(now: float, hs_stale: bool = False, valid: bool = True) -> dict:
    return {"version": 2, "valid_until": iso(now + (MARGIN if valid else -MARGIN)),
            "builtin": {"subnet": "10.213.0.0/22", "server_public_key": SERVER_KEY, "domains": [DOMAIN],
                        "peers": [{"ip": "10.213.0.5", "public_key": PEER_BOB, "device_id": "b1", "expires": None},
                                  {"ip": "10.213.0.6", "public_key": PEER_ALICE, "device_id": "a1", "expires": None}]},
            "providers": [
                {"id": "builtin", "source": "builtin", "ranges": ["10.213.0.0/22"], "edge_port": 0, "gateway_ip": "",
                 "stale": False},
                {"id": "hs", "source": "hook", "label": "Tailnet", "ranges": ["100.64.0.0/10"], "edge_port": 9001,
                 "gateway_ip": "172.31.254.16", "refreshed_at": iso(now - MARGIN), "stale_after": iso(now + MARGIN),
                 "stale": hs_stale}],
            "devices": [
                {"ip": "10.213.0.5", "provider": "builtin", "user": "bob", "device_id": "b1", "name": "laptop",
                 "expires": None},
                {"ip": "10.213.0.6", "provider": "builtin", "user": "alice", "device_id": "a1", "name": "phone",
                 "expires": None},
                {"ip": "10.213.0.7", "provider": "builtin", "user": "carol", "device_id": "c1", "name": "old",
                 "expires": iso(now - MARGIN)},
                {"ip": "100.64.0.7", "provider": "hs", "user": "bob", "device_id": "hs:12", "name": "tab",
                 "expires": None}]}


def imp_doc(now: float, written_ago: float = 0, target: str = "alice", admin: str = "root",
            allowed: bool = True, ended: bool = False) -> dict:
    """written_ago 0 = fresh (age grows during a phase; phases are well under
    the 300 s limit), 2 * MARGIN = stale."""
    until = now - MARGIN if ended else now + IMP_UNTIL
    return {"version": 1, "allowed": allowed, "written": iso(now - written_ago),
            "clients": ["portcullis-forward-auth"], "pending": [], "notices": {},
            "sessions": [{"id": IMP_ID, "admin": admin, "target": target, "reason": "checking <quota> & \"x\"",
                          "started": iso(now - MARGIN), "until": iso(on_minute(until)), "ended": None}]}


def on_minute(t: float) -> int:
    """A whole minute of the wall clock: the banner's "minutes left"
    (ceil((until - now) / 60)) then only steps at a whole minute, which
    run.py never sends across (`minute_guard`)."""
    return int(t // 60 * 60)


def imp_claims(now: float, sub: str = "root", sid: str = IMP_ID, until_off: float = IMP_UNTIL) -> dict:
    """The act / pc_imp claims of a token of the live session (until = the doc's)."""
    return {"act": {"sub": sub}, "pc_imp": {"id": sid, "until": on_minute(now + until_off)}}


ATTRS = {"version": 2, "fields": {"city": "City", "dept": "Department"},
         "users": {"bob": {"city": ["Zürich", "東京"]}, "alice": {"dept": ["Eng"]}},
         "hosts": {f"grafana.{DOMAIN}": {"Grafana-Role": {"alice": "Admin", "bob": "Editor"}}}}

PORTAL = {"version": 1, "domains": ["team.org"], "apps": [
    {"id": "wiki", "name": "Wiki <b>", "urls": [{"label": "Open", "url": f"https://wiki.{DOMAIN}/"}],
     "access_group": "users_wiki"},
    {"id": "graf", "name": "Grafana", "urls": [{"label": "Open", "url": f"https://grafana.{DOMAIN}/"}],
     "access_group": "users_grafana"},
    {"id": "team", "name": "Team", "urls": [{"label": "Open", "url": "https://app.team.org/"}],
     "access_group": "users_team"}]}


# --- the tree --------------------------------------------------------------------

FILES = ("policy", "attributes", "vpn", "impersonation", "portal", "revoked", "yubikey_ca", "browser_ca")
FILE_NAMES = {"policy": "policy.json", "attributes": "user-attributes.json", "vpn": "vpn.json",
              "impersonation": "impersonation.json", "portal": "portal-apps.json", "revoked": "revoked-serials.txt",
              "yubikey_ca": "yubikey-ca.crt", "browser_ca": "browser-ca.crt"}


class Tree:
    """The fixture tree both gates read. `files` holds what each file holds now
    (bytes, None = missing): the classifier's context for document rules."""

    def __init__(self, root: Path, interp: str, now: float):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(MAP_CONF, root / "map.conf")
        self.pki = Pki(interp, root / "pki", now)
        self.crl = CrlServer({f"/{k}": self.pki.crl[k] for k in CRL_REVOKED})
        self.files = {}
        self.opened = {}
        for side in ("python", "rust"):
            d = root / f"opened-{side}"
            d.mkdir()
            self.opened[side] = d

    def path(self, name: str) -> Path:
        return self.root / FILE_NAMES[name]

    def write(self, name: str, content) -> None:
        """Atomic replace (a new inode: both gates' caches see the change);
        None removes the file. dict/list → JSON."""
        p = self.path(name)
        if content in (None, "dir", "unreadable"):
            if self.files.get(name, b"") == content and (content is None or p.exists()):
                return
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p)
            elif p.exists() or p.is_symlink():
                p.unlink()
            if content == "dir":
                p.mkdir()
            elif content == "unreadable":
                # A file this user can't read (as root it stays readable: both
                # gates then read it alike).
                p.write_bytes(b"{}")
                p.chmod(0)
            self.files[name] = content
            return
        if isinstance(content, (dict, list)):
            content = json.dumps(content)
        data = content.encode() if isinstance(content, str) else content
        if self.files.get(name) == data and p.is_file():
            return
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, p)
        self.files[name] = data

    def write_base(self, now: float) -> None:
        self.write("policy", policy_doc())
        self.write("attributes", ATTRS)
        self.write("vpn", vpn_doc(now))
        self.write("impersonation", imp_doc(now))
        self.write("portal", PORTAL)
        self.write("revoked", "a0\n")
        self.write("yubikey_ca", self.pki.yubikey_ca.read_bytes())
        self.write("browser_ca", self.pki.browser_ca.read_bytes())

    def env(self, vpn_mode: str = "apps", public_enrol: bool = True, crl: bool = True, extra=None) -> dict:
        """The environment both gates get (GATE_PORT / GATE_OPENED_DIR are set per gate)."""
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1",
               "PORTCULLIS_DOMAIN": DOMAIN, "GATE_MAP_FILE": str(self.root / "map.conf"),
               "GATE_POLICY_FILE": str(self.path("policy")), "GATE_REVOKED_FILE": str(self.path("revoked")),
               "GATE_ATTRIBUTES_FILE": str(self.path("attributes")), "GATE_VPN_FILE": str(self.path("vpn")),
               "GATE_IMPERSONATION_FILE": str(self.path("impersonation")),
               "GATE_PORTAL_FILE": str(self.path("portal")),
               "GATE_YUBIKEY_CA_FILE": str(self.path("yubikey_ca")),
               "GATE_BROWSER_CA_FILE": str(self.path("browser_ca")),
               "GATE_OPENED_GID": str(os.getgid()), "GATE_VPN_MODE": vpn_mode,
               "GATE_VPN_PUBLIC_ENROL": "true" if public_enrol else "false",
               "GATE_DENY_USERS": "portcullis-hub svc"}
        if crl:
            env["GATE_CRL_URLS"] = f"{self.crl.url('/full')} {self.crl.url('/bfull')}"
            env["GATE_DELTA_CRL_URLS"] = f"{self.crl.url('/delta')} {self.crl.url('/bdelta')}"
        env.update(extra or {})
        return env

    def close(self):
        self.crl.stop()


if __name__ == "__main__" and len(sys.argv) == 4 and sys.argv[1] == "mint-pki":
    mint_pki(sys.argv[2], float(sys.argv[3]))
