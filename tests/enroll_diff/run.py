#!/usr/bin/env python3
"""Differential harness: the Go enroll against the Rust one (proof bar B).

Every scenario (scenarios.py, or --scenarios FILE) runs first against the
Go binary, then against the Rust one, each in a fresh work dir with the
fixture files (fixtures.py), the clock file, the fakes configured (the
Vault front of fake_vault.py in script / proxy mode, fake_ldap.py,
fake_keycloak.py, all on fixed loopback ports) and the binary started;
the steps run in order, then the binary is stopped. Both binaries are the
harness builds: Go `-tags diffharness`, Rust `--features diffharness`
(debug). The Rust side also gets ENROLL_DIFF_RNG_SEED (derived from
--seed and the scenario), so its run can be replayed.

D3 binding: per side, every non-deterministic value (an invite token, a
Vault token / accessor / request id, a serial, a code, a cookie, a PEM
block...) becomes a placeholder ${KIND<n>}, numbered in order of first
appearance, in the answers, the three transcripts and the log lines; a
later request template names it (${INVITE1}) and gets that side's value.
PEM blocks are compared by shape (fixtures.cert_summary / csr_summary).
${FIX:NAME} in a template is a fixture secret (fixtures.FIXTURE_SECRETS).
A step's "capture" binds a value of its own answer by name (${CAP:name}).
A serial's dash form (Vault's cert/1a-2b-... URIs) is ${SERIAL<n>_DASH}.
A {"raw"} template's Content-Length is the filled-in body's length, unless
the step says "cl_verbatim" (a case about a wrong Content-Length).

Proxy scenarios (each side's own real dev Vault) also bind what differs
between two Vaults: key ids, issuer / key ids, colon-hex serials, UUIDs,
SSH keys and certificates (by shape, the signer's hash bound), the CA key
hash of a certificate shape, the framing digits and every Content-Length,
and Vault's answer JSON is compared with its keys sorted (Go map order).
Vault's own times (unix "expiration" fields, RFC 3339 times) become
${VTIME<n>}: compared by shape (the same placeholders in the same places)
AND each side's offset from the scenario clock within VTIME_TOL (120 s) of
the other's. Script scenarios compare all of these as exact values.

The clock file holds RFC 3339 with nanoseconds; a step's "advance" is
"+<seconds>", "+<n>ns" or an absolute time. A {"cli": [...]} step runs
`<binary> invite <args>` with the server's environment and compares the
exit status, stdout and stderr.

Compared per step: the status, every head's status line and headers (Date
by presence only), the body, the framing (Content-Length or the chunk
sizes), how the connection ended, the Vault / LDAP / Keycloak transcripts
(LDAP's per connection: ldap_by_conn), the certificate shapes (a CA's —
basicConstraints cA, or the .p12's chain: certificates enroll never
issues, each side's own Vault set-up made them — without its validity:
ca_validity_loose; a leaf's validity exactly) and the log lines (stamp
normalised); the pseudo-steps `start` (the start-up's logs and
transcripts) and `stop` (the rest, the exit status). An id_token is bound
per occurrence (Binder._id_tokens), so a token's identity across steps
is never compared.

Two checks of what binding hides (a step's "checks", in the report, never
pinnable): a JSON answer with "p12" and "password" (the browser
certificate) gets the .p12 structure check — the masked ASN.1 tree
(oracle_browsercert_test.go's p12Masked, ported: p12_masked) related to the
side's own leaf (the key bag's localKeyId = sha1(leaf); the encrypted
certificates' length as whole AES blocks), and OpenSSL 3's decode
(`openssl pkcs12`, the password in the child's env only) to a key, a leaf
and a chain whose shapes, links and localKeyIDs must be equal, the key
being the leaf's; one with an "id_token" gets the id_token check — the
header and claims bytes after D3 binding (the kid as ${KID}) equal, and
the signature verifying (fixtures.es256_verify) with that side's own JWKS,
fetched once per scenario out of band (GET /oidc/jwks: no side effect, no
log line).

D4: a step is allow-side when either side answered < 400, either side
made a Vault / LDAP / Keycloak call in it, or a CLI step exited 0. An allow-side difference always
fails. A deny-side difference passes only when a pin of
<accepted>/harness.json covers it (enroll/tests/vectors/accepted/ by
default): the pin names the scenario and step (regexes), the components
that may differ (never a transcript) and each side's answer
({status, body, end, framing, logs}); Rust must deny (>= 400) unless the
pin names Rust's status itself. A pin can never accept an allow.

Secret scan: the fixture secrets embed RDSECRET<n>; that marker (raw, hex,
base64 / base64url) and each side's Vault secret-id must appear in neither
side's stderr / stdout / answers, the report, the export nor this
script's own output. Exit 0 only when proof bar B is met.

    run.py --go <bin> --rust <bin> [--vault-go URL --vault-go-dir D
           --vault-rust URL --vault-rust-dir D] [--seed N] [--report F]
           [--export F] [--accepted DIR] [--only REGEX] [--scenarios FILE]

--vault-<side>-dir is vault_setup.sh's out dir (secrets/enroll/role-id,
secret-id) of that side's own dev Vault; only proxy scenarios need them.
Linux (inside golang:1.27.4 in CI and locally), loopback only, stdlib only.
"""
import argparse
import base64
import binascii
import datetime
import hashlib
import importlib.util
import json
import os
import re
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import fixtures as fx  # noqa: E402
from fake_keycloak import FakeKeycloak, default_users as default_kc_users, record as kc_record  # noqa: E402
from fake_ldap import FakeLdap  # noqa: E402
from fake_vault import FakeVault  # noqa: E402

EXPORT_VERSION = 1
START_TIMEOUT = 20.0
STOP_TIMEOUT = 10.0
STAMP_RE = re.compile(r"^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} ")
FIXED_PORTS = {fx.VAULT_PORT, fx.LDAP_PORT, fx.KC_PORT, fx.DEAD_PORT, *fx.LISTENERS.values()}
LOOPBACK_PORT_RE = re.compile(r"127\.0\.0\.1:(\d+)")
FIX = {
    "CLIENT_SECRET": fx.CLIENT_SECRET, "API_SECRET": fx.API_SECRET, "NODEADM_SECRET": fx.NODEADM_SECRET,
    "KC_SECRET": fx.KC_SECRET, "LDAP_PW": fx.LDAP_PW, "KC_TOKEN": fx.KC_TOKEN, "WRONG_BEARER": fx.WRONG_BEARER,
    # A secret less its last byte (the vectors' "prefix" bearers).
    "API_SECRET_CUT": fx.API_SECRET[:-1], "NODEADM_SECRET_CUT": fx.NODEADM_SECRET[:-1],
    "CLIENT_SECRET_CUT": fx.CLIENT_SECRET[:-1],
}
# Vault's own times (proxy scenarios only: each side's real dev Vault keeps
# its own clock, the enroll clock file doesn't reach it): an RFC 3339 time
# anywhere, or a Unix time (9+ digits) in one of these JSON fields, is bound
# per occurrence as ${VTIME<n>} and compared by shape (the same placeholders
# in the same places) and by its offset from the scenario's clock within
# VTIME_TOL seconds (the Rust side runs after the Go side, so its Vault's
# clock is later by about the Go run's length).
VTIME_TOL = 120.0
RFC3339_RE = re.compile(r"\b[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})")
UNIX_TIME_RE = re.compile(r'("(?:expiration|revocation_time|issue_time|expire_time|creation_time|last_renewal_time|'
                          r'not_after|not_before|valid_after|valid_before)"\s*:\s*)([0-9]{9,})\b')
PLACEHOLDER_RE = re.compile(r"\$\{[A-Z_]+[0-9]*(?:_DASH)?\}")
DEFAULT_SETTLE = 0.15
# The components a deny-side pin may let differ. Transcripts never: a
# difference there is a side effect, so the step is an allow.
PINNABLE = {"status", "body", "headers", "framing", "end", "logs", "shapes", "exit", "extra"}
PIN_SIDE_KEYS = {"status", "body", "end", "framing", "logs"}
TRANSCRIPTS = ("vault", "ldap", "keycloak")
# JSON string fields whose values are random per run (D3), by kind.
JSON_RANDOM = {
    "client_token": "VTOKEN", "accessor": "ACCESSOR", "entity_id": "ENTITY", "request_id": "REQID",
    "lease_id": "LEASE", "secret_id_accessor": "ACCESSOR", "token": "TOKEN", "code": "CODE",
    "password": "PASSWORD", "access_token": "ATOKEN", "id_token": "IDTOKEN", "refresh_token": "RTOKEN",
    "p12": "P12", "pkcs12": "P12", "nonce": "NONCE", "state": "STATE", "private_key": "KEY",
    "serial_number": "SERIAL", "serial": "SERIAL", "url": None,
    # The JWKS key (a fresh P-256 key per start): its id and coordinates.
    "kid": "KID", "x": "JWKX", "y": "JWKY",
}
JSON_FIELD_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_]*)"\s*:\s*"((?:[^"\\]|\\.)*)"')
# Proxy scenarios only (each side's own real Vault: its own CA keys, ids
# and earlier certificates): these JSON fields, every colon-hex serial
# (8+ bytes) and every UUID are bound too, and a certificate shape's key
# hash is bound by order (a CA key is that Vault's own). Never in script
# scenarios: there both sides get the same bytes, and binding them would
# hide a difference.
PROXY_RANDOM = {"authority_key_id": "KEYID", "subject_key_id": "KEYID", "issuer_id": "VID", "key_id": "VID",
                "issuer_name": None, "public_key": "PUBKEY", "signed_key": "SSHCERT"}
COLON_HEX_RE = re.compile(r"\b[0-9a-f]{2}(?::[0-9a-f]{2}){7,}\b")
SSH_CERT_RE = re.compile(r"\b[a-z0-9-]+-cert-v01@openssh\.com AAAA[A-Za-z0-9+/]+=*")
SSH_KEY_RE = re.compile(r"\b(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-[a-z0-9@.-]+) AAAA[A-Za-z0-9+/]+=*")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
INVITE_RE = re.compile(r"/invite/(?!authorize\b)([A-Za-z0-9_-]{20,})")
QUERY_RE = re.compile(r"[?&](code|state|token|session_state)=([^&\s\"'<>]+)")
# Vault answer values enroll only passes back (never checks): the export's
# raw Vault answers carry them as their placeholders, so a dev Vault's
# token never lands in a file; diff_fixed.rs feeds its own stand-ins.
OPAQUE_KINDS = ("VTOKEN", "ACCESSOR", "ENTITY", "REQID", "LEASE")
PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----((?:\\n|\\r|[\r\n]|[A-Za-z0-9+/=])+?)-----END \1-----")


class HarnessError(Exception):
    """A step that could not run: the scenario fails."""


# The fakes' raw requests are scanned for every secret form (scan_request)
# BEFORE any binding. enroll sends a few credentials to the fakes by
# design; each such (fake, method, path, place, value) is listed here, and
# that one occurrence is removed before the scan only when the value at
# that place is exactly the expected one. The same credential anywhere
# else in the request, another value at its place, or it at another
# endpoint is still a leak.
KC_CLIENT_ID = "portcullis-enroll"
KC_TOKEN_PATH = "/realms/portcullis/protocol/openid-connect/token"
EXPECTED_CREDENTIALS = (
    # gocloak's LoginClient: the service account's client credentials as
    # Basic auth (QueryEscape(id):QueryEscape(secret)) on the token POST.
    ("keycloak", "POST", re.compile(r"^%s$" % re.escape(KC_TOKEN_PATH)), "header:Authorization",
     lambda sid: "Basic " + base64.b64encode(("%s:%s" % (KC_CLIENT_ID, fx.KC_SECRET)).encode()).decode()),
    # The same secret as a form client_secret (Keycloak's other client
    # authentication; enroll doesn't send it today) on the token POST only.
    ("keycloak", "POST", re.compile(r"^%s$" % re.escape(KC_TOKEN_PATH)), "form:client_secret",
     lambda sid: fx.KC_SECRET),
    # The admin API calls carry the token the fake's token endpoint issued.
    ("keycloak", None, re.compile(r"^/admin/realms/portcullis/users(?:[/?]|$)"), "header:Authorization",
     lambda sid: "Bearer " + fx.KC_TOKEN),
    # Vault's AppRole login (the one auth mount, scenarios.py): this side's
    # own secret-id (proxy: its dev Vault's, which is in the scan forms;
    # script: "secret").
    ("vault", "PUT", re.compile(r"^/v1/auth/approle/login$"), "json:secret_id", lambda sid: sid),
)
# The LDAP fake keeps records, not bytes: its bind records the password as
# booleans only, so LDAP_PW (sent in every bind) is never in what is scanned.

# How often each entry was removed, from the parsed request and from the
# wire bytes (the report's expected_credentials_removed: the evidence that
# no entry is dead code).
CRED_REMOVED = {}


def cred_label(entry):
    f, method, rx, place, _ = entry
    return "%s %s %s %s" % (f, method or "*", rx.pattern, place)


def cred_count(entry, where):
    c = CRED_REMOVED.setdefault(cred_label(entry), {"parsed": 0, "wire": 0})
    c[where] += 1


def credentials_removed():
    return {cred_label(e): dict(CRED_REMOVED.get(cred_label(e), {"parsed": 0, "wire": 0}))
            for e in EXPECTED_CREDENTIALS}


def scan_request(fake, req, sid, forms):
    """The secret forms found in one raw request a fake received (method,
    target, every header, the body), less the EXPECTED_CREDENTIALS at their
    one place when exactly the expected value."""
    headers = list(req.headers)
    body = req.body.decode("latin-1")
    path = req.target.split("?", 1)[0]
    for entry in EXPECTED_CREDENTIALS:
        f, method, rx, place, value = entry
        if f != fake or (method and req.method != method) or not rx.match(path):
            continue
        want = value(sid)
        kind, _, name = place.partition(":")
        if kind == "header":
            hits = [i for i, (k, v) in enumerate(headers) if k.lower() == name.lower()]
            if len(hits) == 1 and headers[hits[0]][1] == want:
                del headers[hits[0]]
                cred_count(entry, "parsed")
        elif kind == "form":
            pairs = body.split("&")
            hits = [i for i, p in enumerate(pairs) if p.split("=", 1)[0] == name]
            if len(hits) == 1 and urllib.parse.unquote_plus(pairs[hits[0]].split("=", 1)[-1]) == want:
                del pairs[hits[0]]
                body = "&".join(pairs)
                cred_count(entry, "parsed")
        elif kind == "json":
            try:
                doc = json.loads(body)
            except ValueError:
                doc = None
            lit = '"%s":%s' % (name, json.dumps(want))
            if isinstance(doc, dict) and doc.get(name) == want and body.count(lit) == 1:
                body = body.replace(lit, '"%s":""' % name, 1)
                cred_count(entry, "parsed")
    text = "%s %s\r\n%s\r\n\r\n%s" % (req.method, req.target, "".join("%s: %s\r\n" % kv for kv in headers), body)
    return fx.scan(text.encode("latin-1", "replace"), forms)


def expected_literals(fake, req, sid):
    """The exact wire bytes of each EXPECTED_CREDENTIALS entry at its one
    place in req (what scan_request removes), when the request carries it
    there exactly: the header line `Name: value` (one space, nothing
    else), the form pair as sent, the JSON member as sent."""
    out = []
    path = req.target.split("?", 1)[0]
    for entry in EXPECTED_CREDENTIALS:
        f, method, rx, place, value = entry
        if f != fake or (method and req.method != method) or not rx.match(path):
            continue
        want = value(sid)
        kind, _, name = place.partition(":")
        if kind == "header":
            if [v for k, v in req.headers if k.lower() == name.lower()] != [want]:
                continue
            head = req.wire.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]
            lines = [l for l in head if l.split(b":", 1)[0].lower() == name.lower().encode()]
            if len(lines) == 1 and lines[0].split(b":", 1)[1] == b" " + want.encode("latin-1"):
                out.append((entry, b"\r\n" + lines[0] + b"\r\n"))
        elif kind == "form":
            pairs = [x for x in req.body.decode("latin-1").split("&") if x.split("=", 1)[0] == name]
            if len(pairs) == 1 and urllib.parse.unquote_plus(pairs[0].split("=", 1)[-1]) == want:
                out.append((entry, pairs[0].encode("latin-1")))
        elif kind == "json":
            lit = ('"%s":%s' % (name, json.dumps(want))).encode()
            try:
                doc = json.loads(req.body)
            except ValueError:
                doc = None
            if isinstance(doc, dict) and doc.get(name) == want and req.body.count(lit) == 1:
                out.append((entry, lit))
    return out


def scan_wire(fake, conn, sid, forms):
    """The secret forms in one connection's bytes as received (HttpFake
    take_wire: each request's exact bytes, then the leftover at the close),
    less each expected credential's exact bytes (expected_literals) when
    they occur once in that request."""
    for req in conn["requests"]:
        w = req.wire
        for entry, lit in expected_literals(fake, req, sid):
            if w.count(lit) == 1:
                w = w.replace(lit, b"\r\n" if lit.startswith(b"\r\n") else b"", 1)
                cred_count(entry, "wire")
        if fx.scan(w, forms):
            return True
    return bool(fx.scan(conn["leftover"], forms))


# --- output with the secret scan -------------------------------------------

_out_lock = threading.Lock()
_leaked = []
_forms = set(fx.marker_forms(fx.FIXTURE_SECRETS))


def say(text):
    """Print a line; a line carrying a secret form is withheld and fails the run."""
    with _out_lock:
        if fx.scan(text.encode("utf-8", "replace"), _forms):
            _leaked.append(1)
            text = "<a line carrying a secret marker was withheld (secret scan)>"
        print(text, flush=True)


def sha(b):
    return fx.sha(b)[:16]


# --- D3 binding ------------------------------------------------------------

class Binder:
    """One side's binding table: value -> ${KIND<n>}, in order of first appearance."""

    def __init__(self, fixed, clock, vault_times=False):
        self.map = {}  # value -> placeholder
        self.rev = {}  # placeholder -> value
        self.n = {}
        self.shapes = {}
        self.new_shapes = {}
        self.clock = clock
        self.vault_times = vault_times
        self.vtimes = []  # this step's [placeholder, offset from the clock (s)]
        self.order = []  # placeholders in order of binding
        self.caps = {}  # capture name -> placeholder
        for name, value in fixed.items():
            if value and len(value) >= 8:
                self.map[value] = "${%s}" % name
                self.rev["${%s}" % name] = value

    def bind(self, kind, value):
        if not value:
            return value
        ph = self.map.get(value)
        if ph is None:
            self.n[kind] = self.n.get(kind, 0) + 1
            ph = "${%s%d}" % (kind, self.n[kind])
            self.map[value] = ph
            self.rev[ph] = value
            self.order.append(ph)
            if kind == "SERIAL" and ":" in value:
                # Vault's URIs name a serial in its dash form (cert/1a-2b-...).
                dash = value.replace(":", "-")
                self.map.setdefault(dash, ph[:-1] + "_DASH}")
                self.rev.setdefault(ph[:-1] + "_DASH}", dash)
        return ph

    def _ssh_cert(self, m):
        known = self.map.get(m.group(0))
        if known:
            return known
        ph = self.bind("SSHCERT", m.group(0))
        shape = fx.ssh_cert_summary(m.group(0), base=self.clock)[0]
        if "signer_sha8" in shape:
            shape["signer_sha8"] = self.bind("KEYH", shape["signer_sha8"])
        self.shapes[ph] = self.new_shapes[ph] = shape
        return ph

    def _vtime(self, text, seconds):
        self.n["VTIME"] = self.n.get("VTIME", 0) + 1
        ph = "${VTIME%d}" % self.n["VTIME"]
        off = None if seconds is None or self.clock is None else round(seconds - self.clock, 3)
        self.vtimes.append([ph, off])
        return ph

    def _times(self, s):
        if not self.vault_times:
            return s
        # One pass in text order: the placeholders number by position.
        hits = [(m.start(0), m.end(0), m.group(0), fx.parse_rfc3339(m.group(0))) for m in RFC3339_RE.finditer(s)]
        hits += [(m.start(2), m.end(2), m.group(2), float(m.group(2))) for m in UNIX_TIME_RE.finditer(s)]
        out, at = [], 0
        for a, b, text, sec in sorted(hits):
            if a < at:
                continue
            out.append(s[at:a])
            out.append(self._vtime(text, sec))
            at = b
        out.append(s[at:])
        return "".join(out)

    def take_vtimes(self):
        out, self.vtimes = self.vtimes, []
        return out

    def _id_tokens(self, s):
        """Every "id_token" JSON field's value bound per occurrence, never by
        value: a new ${IDTOKEN<n>} each time, kept out of the value map. Rust
        signs ES256 with RFC 6979's nonce, so identical claims in the same
        second give an identical id_token, where Go's hedged nonce doesn't;
        a token's identity across steps is never compared (the id_token
        check compares its header, claims and verification)."""
        out, at = [], 0
        for m in JSON_FIELD_RE.finditer(s):
            v = m.group(2)
            if m.group(1) != "id_token" or not v or v.startswith("${"):
                continue
            self.n["IDTOKEN"] = self.n.get("IDTOKEN", 0) + 1
            ph = "${IDTOKEN%d}" % self.n["IDTOKEN"]
            self.rev[ph] = v
            self.order.append(ph)
            out.append(s[at:m.start(2)])
            out.append(ph)
            at = m.end(2)
        if not out:
            return s
        out.append(s[at:])
        return "".join(out)

    def capture(self, since, specs):
        """specs [{as, kind, once}]: the first placeholder of kind bound
        since order index `since` becomes ${CAP:<as>} (else unchanged)."""
        got = {}
        for c in specs or []:
            if c.get("once") and c["as"] in self.caps:
                continue
            for ph in self.order[since:]:
                if re.fullmatch(r"\$\{%s[0-9]+\}" % c["kind"], ph):
                    self.caps[c["as"]] = got[c["as"]] = ph
                    break
        return got

    def _pem(self, m):
        label = m.group(1)
        norm = m.group(0).replace("\\n", "\n").replace("\\r", "\r")
        known = self.map.get(norm)
        if known:
            return known
        kind = {"CERTIFICATE": "CERT", "CERTIFICATE REQUEST": "CSR", "NEW CERTIFICATE REQUEST": "CSR"}.get(
            label, "KEY" if "PRIVATE KEY" in label else "PEM")
        ph = self.bind(kind, norm)
        body = re.sub(r"[^A-Za-z0-9+/=]", "", m.group(2).replace("\\n", "").replace("\\r", ""))
        try:
            der = base64.b64decode(body)
        except (binascii.Error, ValueError):
            der = b""
        if kind == "CERT":
            shape = fx.cert_summary(der, base=self.clock)
            if self.vault_times and "key_sha8" in shape:
                shape["key_sha8"] = self.bind("KEYH", shape["key_sha8"])
        elif kind == "CSR":
            shape = fx.csr_summary(der)
        else:
            shape = {"label": label, "len": len(der)}
        self.shapes[ph] = shape
        self.new_shapes[ph] = shape
        return ph

    def text(self, s):
        """s with every random value bound (discovery first, then replacement)."""
        if not s:
            return s
        s = self._id_tokens(s)
        s = PEM_RE.sub(self._pem, s)
        if self.vault_times:
            # Each Vault's own SSH CAs: certificates by shape, keys by order.
            s = SSH_CERT_RE.sub(self._ssh_cert, s)
            s = SSH_KEY_RE.sub(lambda m: self.bind("SSHKEY", m.group(0)), s)
        s = self._times(s)
        for m in JSON_FIELD_RE.finditer(s):
            kind = JSON_RANDOM.get(m.group(1), False)
            if kind and m.group(2) and not m.group(2).startswith("${"):
                self.bind(kind, m.group(2))
        if self.vault_times:
            for m in JSON_FIELD_RE.finditer(s):
                kind = PROXY_RANDOM.get(m.group(1))
                if kind and m.group(2) and not m.group(2).startswith("${"):
                    self.bind(kind, m.group(2))
            for rx, kind in ((COLON_HEX_RE, "SERIAL"), (UUID_RE, "UUID")):
                for m in rx.finditer(s):
                    self.bind(kind, m.group(0))
        for m in INVITE_RE.finditer(s):
            self.bind("INVITE", m.group(1))
        for m in QUERY_RE.finditer(s):
            if not m.group(2).startswith("${"):
                self.bind(m.group(1).upper(), m.group(2))
        for value in sorted(self.map, key=len, reverse=True):
            ph = self.map[value]
            if len(value) >= 8:
                s = s.replace(value, ph)
            else:
                s = s.replace('"%s"' % value, '"%s"' % ph)
        return s

    def peek(self, s):
        """s with the values bound so far replaced (text's replacement rule);
        nothing new is bound."""
        for value in sorted(self.map, key=len, reverse=True):
            ph = self.map[value]
            if len(value) >= 8:
                s = s.replace(value, ph)
            else:
                s = s.replace('"%s"' % value, '"%s"' % ph)
        return s

    def header(self, k, v):
        if k.lower() == "date":
            return "<date>"
        if v in self.map:
            return self.map[v]
        if k.lower() == "set-cookie":
            name, _, rest = v.partition("=")
            val, sep, attrs = rest.partition(";")
            if val and not val.startswith("${"):
                val = self.bind("COOKIE", val)
            return self.text("%s=%s%s%s" % (name, val, sep, attrs))
        return self.text(v)

    def sub(self, template):
        """A request template with ${FIX:NAME} and this side's placeholders filled in."""
        def fix(m):
            if m.group(1) not in FIX:
                raise HarnessError("unknown fixture %s" % m.group(1))
            return FIX[m.group(1)]
        out = re.sub(r"\$\{FIX:([A-Z_]+)\}", fix, template)

        def cap(m):
            if m.group(1) not in self.caps:
                raise HarnessError("nothing captured as %s" % m.group(1))
            return self.caps[m.group(1)]
        out = re.sub(r"\$\{CAP:([a-z0-9_]+)\}", cap, out)

        def ph(m):
            if m.group(0) not in self.rev:
                raise HarnessError("unbound placeholder %s" % m.group(0))
            return self.rev[m.group(0)]
        return PLACEHOLDER_RE.sub(ph, out)

    def take_shapes(self):
        out, self.new_shapes = self.new_shapes, {}
        return out


# --- the .p12 and id_token checks -------------------------------------------

def _p12_parse(b, at, path, keep):
    """One DER element at b[at:] (oracle_browsercert_test.go's p12Parse:
    one-byte tags, definite minimal lengths): (node, end)."""
    if len(b) - at < 2:
        raise ValueError("short element")
    tag, n = b[at], b[at + 1]
    if tag & 0x1F == 0x1F:
        raise ValueError("multi-byte tag")
    off = at + 2
    if n >= 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or len(b) < off + k or b[off] == 0:
            raise ValueError("bad length")
        n = int.from_bytes(b[off:off + k], "big")
        if n < 0x80:
            raise ValueError("non-minimal length")
        off += k
    if len(b) - off < n:
        raise ValueError("truncated")
    end = off + n
    node = {"t": "%02x" % tag}
    if tag & 0x20:
        kids, c = [], off
        while c < end:
            k, c = _p12_parse(b[:end], c, _p12_join(path, len(kids)), keep)
            kids.append(k)
        node["c"] = kids
        return node, end
    if tag == 0x04 and path not in keep and n > 0 and b[off] & 0x20:
        try:
            inner, r = _p12_parse(b[:end], off, _p12_join(path, 0), keep)
            if r == end:
                node["d"] = [inner]
                return node, end
        except ValueError:
            pass
    node["v"] = b[off:end].hex()
    return node, end


def _p12_join(path, i):
    return str(i) if path == "" else "%s.%d" % (path, i)


def p12_tree(b, keep=()):
    node, end = _p12_parse(b, 0, "", set(keep))
    if end != len(b):
        raise ValueError("trailing %d bytes" % (len(b) - end))
    return node


def _p12_kids(n):
    return (n or {}).get("c") or (n or {}).get("d") or []


def _p12_kid(n, i):
    k = _p12_kids(n)
    return k[i] if i < len(k) else None


P12_OID = {"pbkdf2": "2a864886f70d01050c", "pbes2": "2a864886f70d01050d", "aes256": "60864801650304012a",
           "data": "2a864886f70d010701"}


def _p12_is(n, oid):
    return bool(n) and n.get("t") == "06" and n.get("v") == P12_OID[oid]


def p12_mask_paths(root):
    """p12MaskPaths: every PBKDF2 salt, AES-256-CBC IV, the encrypted
    certificates, the shrouded key's ciphertext, the MAC digest and salt."""
    out = []

    def walk(n, path):
        k = _p12_kids(n)
        at = lambda *more: ".".join(str(i) for i in path + list(more))  # noqa: E731
        if n.get("t") == "30":
            if len(k) == 2 and _p12_is(_p12_kid(n, 0), "pbkdf2"):
                out.append(at(1, 0))
            elif len(k) == 2 and _p12_is(_p12_kid(n, 0), "aes256"):
                out.append(at(1))
            elif (len(k) == 3 and _p12_is(_p12_kid(n, 0), "data") and _p12_is(_p12_kid(_p12_kid(n, 1), 0), "pbes2")
                  and _p12_kid(n, 2).get("t") == "80"):
                out.append(at(2))
            elif (len(k) == 2 and _p12_is(_p12_kid(_p12_kid(n, 0), 0), "pbes2")
                  and _p12_kid(n, 1).get("t") == "04"):
                out.append(at(1))
        for i in range(len(k)):
            walk(k[i], path + [i])
    walk(root, [])
    return out + ["2.0.1", "2.1"]


def p12_masked(b):
    """p12Masked: (the masked tree, the masked paths) of a .p12's DER."""
    paths = p12_mask_paths(p12_tree(b))
    tree = p12_tree(b, paths)
    for p in paths:
        n, parent, idx = tree, None, -1
        for s in p.split("."):
            parent, idx = n, int(s)
            n = _p12_kid(n, idx)
            if n is None:
                raise ValueError("mask %s: no such node" % p)
        if "v" not in n:
            raise ValueError("mask %s: not a primitive" % p)
        _p12_kids(parent)[idx] = {"t": n["t"], "masked": len(n["v"]) // 2}
    return tree, paths


def _p12_relate(tree, leaf_sha1):
    """The harness form of a masked tree: each side's own leaf gives the key
    bag's localKeyId (sha1 of the leaf), bound as <sha1(leaf)>; the
    encrypted certificates' length follows the chain's certificates (its
    own Vault's serials and names), so it is compared as whole AES blocks
    (the certificates themselves are compared by shape after the decode)."""
    if isinstance(tree, list):
        return [_p12_relate(x, leaf_sha1) for x in tree]
    if not isinstance(tree, dict):
        return tree
    out = {k: _p12_relate(v, leaf_sha1) for k, v in tree.items()}
    if leaf_sha1 and out.get("v") == leaf_sha1:
        out["v"] = "<sha1(leaf)>"
    if out.get("t") == "80" and isinstance(out.get("masked"), int):
        m = out["masked"]
        out["masked"] = "<AES blocks>" if m > 0 and m % 16 == 0 else "<%d bytes: not whole AES blocks>" % m
    return out


OPENSSL = os.environ.get("ENROLL_DIFF_OPENSSL", "openssl")
PEM_BLOCK_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\r?\n([A-Za-z0-9+/=\r\n]+?)-----END \1-----")


def _openssl_p12(path, password, args):
    """`openssl pkcs12 -in <path> -passin env:ED_P12_PASS <args>`: the
    password only in the child's environment, never on argv."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "ED_P12_PASS": password}
    try:
        p = subprocess.run([OPENSSL, "pkcs12", "-in", path, "-passin", "env:ED_P12_PASS"] + args, env=env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "openssl: %s" % type(e).__name__
    if p.returncode != 0:
        # Never openssl's text: it may quote the input.
        return None, "openssl exit %d" % p.returncode
    return p.stdout.decode("latin-1") + p.stderr.decode("latin-1"), None


def _pem_ders(text):
    out = []
    for m in PEM_BLOCK_RE.finditer(text):
        out.append((m.group(1), base64.b64decode(re.sub(r"\s", "", m.group(2)))))
    return out


def _ec_private_public(der):
    """A PKCS #8 EC private key's (curve OID tree, the public point): the
    point from its publicKey field, else d·G (P-256 only)."""
    _, _, s, e = fx.der_read(der, 0)
    kids = fx.der_children(der, s, e)
    alg = fx.der_tree(der, kids[1][2], kids[1][3])
    t, c, os_, oe = kids[2]
    _, _, es, ee = fx.der_read(der, os_)
    inner = fx.der_children(der, es, ee)
    d = int.from_bytes(der[inner[1][2]:inner[1][3]], "big")
    pub = None
    for it, ic, is_, ie in inner[2:]:
        if it == 0xA1:
            _, _, bs, be = fx.der_read(der, is_)
            pub = der[bs + 1:be]
    if pub is None and alg == [[6, "2a8648ce3d0201"], [6, "2a8648ce3d030107"]]:
        q = fx._mul(d, fx._G)
        pub = b"\x04" + q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    return alg, pub


def _spki_point(cert_der):
    spki = fx.leaf_spki(cert_der)
    _, _, s, e = fx.der_read(spki, 0)
    kids = fx.der_children(spki, s, e)
    return spki[kids[1][2] + 1:kids[1][3]]


def p12_check(p12, password, base, work):
    """The .p12 structure check of one side's browser-certificate answer:
    {tree (the masked ASN.1 tree, oracle_browsercert_test.go's p12Masked,
    related to the side's own leaf), openssl: {info (the algorithms and
    iterations OpenSSL 3 reports), key (its algorithm, whether it is the
    leaf's), leaf and chain (certificate shapes, keys numbered by first
    appearance in this .p12), the bags' localKeyIDs}} — no secret in it."""
    out = {}
    try:
        tree, paths = p12_masked(p12)
        out["masked_paths"] = paths
    except (ValueError, IndexError) as e:
        return {"tree_error": str(e)}
    path = os.path.join(work, "check.p12")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, p12)
    finally:
        os.close(fd)
    try:
        info, err = _openssl_p12(path, password, ["-info", "-noout"])
        keys, kerr = _openssl_p12(path, password, ["-nodes", "-nocerts"])
        leafs, lerr = _openssl_p12(path, password, ["-clcerts", "-nokeys"])
        cas, cerr = _openssl_p12(path, password, ["-cacerts", "-nokeys"])
    finally:
        os.unlink(path)
    errs = [x for x in (err, kerr, lerr, cerr) if x]
    if errs:
        out["tree"] = _p12_relate(tree, None)
        out["openssl"] = {"error": errs}
        return out
    leaf = [d for lbl, d in _pem_ders(leafs) if lbl == "CERTIFICATE"]
    chain = [d for lbl, d in _pem_ders(cas) if lbl == "CERTIFICATE"]
    key = [d for lbl, d in _pem_ders(keys) if "PRIVATE KEY" in lbl]
    leaf_sha1 = hashlib.sha1(leaf[0]).hexdigest() if len(leaf) == 1 else None
    out["tree"] = _p12_relate(tree, leaf_sha1)
    knum = {}

    def shape(der):
        s = fx.cert_summary(der, base=base)
        if "key_sha8" in s:
            s["key_sha8"] = "K%d" % knum.setdefault(s["key_sha8"], len(knum) + 1)
        return s
    o = {"info": [ln.strip() for ln in info.splitlines() if ln.strip()],
         "leaf": [shape(d) for d in leaf], "chain": [shape(d) for d in chain], "keys": len(key)}
    # The chain's not_after is each Vault's own CA's: compared by its
    # validity only (the hour rounding of two set-ups minutes apart).
    for s in o["chain"]:
        s.pop("not_after_h", None)
    if len(key) == 1 and len(leaf) == 1:
        try:
            alg, pub = _ec_private_public(key[0])
            o["key"] = {"alg": alg, "is_the_leafs": pub is not None and pub == _spki_point(leaf[0])}
        except (ValueError, IndexError, TypeError):
            o["key"] = {"unparsed": True}
    ids = []
    for text in (keys, leafs, cas):
        for m in re.finditer(r"localKeyID:((?: [0-9A-F]{2})+)", text):
            v = m.group(1).replace(" ", "").lower()
            ids.append("<sha1(leaf)>" if v == leaf_sha1 else "<%d bytes>" % (len(v) // 2))
    o["local_key_ids"] = ids
    o["chain_links"] = [fx.cert_summary(a).get("issuer") == fx.cert_summary(b).get("subject")
                        for a, b in zip(leaf + chain, chain)]
    out["openssl"] = o
    return out


def jws_parts(token):
    """(header bytes, claims bytes, signing input, signature) of a compact JWS."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("%d segments" % len(parts))
    return fx.b64url(parts[0]), fx.b64url(parts[1]), (parts[0] + "." + parts[1]).encode(), fx.b64url(parts[2])


def jwks_verify(jwks_body, kid, signing_input, sig):
    """Whether sig verifies with the JWKS key of that kid (ES256)."""
    try:
        doc = json.loads(jwks_body)
    except ValueError:
        return "jwks unreadable"
    keys = [k for k in doc.get("keys") or [] if isinstance(k, dict) and k.get("kid") == kid]
    if len(keys) != 1:
        return "%d keys with the token's kid" % len(keys)
    k = keys[0]
    if (k.get("kty"), k.get("crv"), k.get("alg")) != ("EC", "P-256", "ES256"):
        return "not an ES256 key"
    try:
        return fx.es256_verify(fx.b64url(k["x"]), fx.b64url(k["y"]), signing_input, sig)
    except (KeyError, ValueError, TypeError):
        return "key unreadable"


def id_token_check(token, binder):
    """The id_token check's first half: the header and claims bytes after D3
    binding (the header's kid, a fresh key per start, as ${KID}: the
    second half checks it names that side's JWKS key), no new binding."""
    try:
        hdr, claims, signing_input, sig = jws_parts(token)
        kid = json.loads(hdr).get("kid")
    except (ValueError, TypeError, AttributeError, binascii.Error) as e:
        return {"error": "not a compact JWS (%s)" % type(e).__name__}, None
    h = hdr.decode("latin-1")
    if isinstance(kid, str) and kid:
        h = h.replace(json.dumps(kid), '"${KID}"')
    return {"header": binder.peek(h), "claims": binder.peek(claims.decode("latin-1")), "sig_len": len(sig)}, \
        (kid, signing_input, sig)


class ConnIds:
    """Fake connection numbers renumbered in order of first appearance."""

    def __init__(self):
        self.m = {}

    def __call__(self, n):
        if n not in self.m:
            self.m[n] = len(self.m) + 1
        return self.m[n]


# --- the enroll child ------------------------------------------------------

class Proc:
    """The enroll child; its pipes are read without threads (selectors)."""

    def __init__(self, binary, env, cwd):
        envb = {k.encode(): v.encode() for k, v in env.items()}
        self.p = subprocess.Popen([binary], env=envb, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, close_fds=True)
        self.err, self.out = bytearray(), bytearray()
        self.mark = 0
        self.sel = selectors.DefaultSelector()
        for f, buf in ((self.p.stderr, self.err), (self.p.stdout, self.out)):
            os.set_blocking(f.fileno(), False)
            self.sel.register(f, selectors.EVENT_READ, buf)

    def pump(self, timeout):
        if not self.sel.get_map():
            return False
        for key, _ in self.sel.select(timeout):
            try:
                b = os.read(key.fd, 65536)
            except BlockingIOError:
                continue
            if b:
                key.data.extend(b)
            else:
                self.sel.unregister(key.fileobj)
        return bool(self.sel.get_map())

    def new_err(self):
        """The stderr bytes since the last call (whole lines only)."""
        self.pump(0)
        end = self.err.rfind(b"\n", self.mark) + 1
        if end <= self.mark:
            return b""
        out = bytes(self.err[self.mark:end])
        self.mark = end
        return out

    def wait_ready(self, timeout):
        """'ready' once every listener accepts, 'exited', else 'hung'."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.pump(0.02)
            if self.p.poll() is not None:
                return "exited"
            ok = True
            for port in fx.LISTENERS.values():
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                except OSError:
                    ok = False
                    break
            if ok:
                return "ready"
        return "hung"

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
        end = time.monotonic() + STOP_TIMEOUT
        while self.p.poll() is None and time.monotonic() < end:
            self.pump(0.02)
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        end = time.monotonic() + 5
        while self.pump(0.05) and time.monotonic() < end:
            pass
        self.sel.close()
        self.p.stderr.close()
        self.p.stdout.close()
        return self.p.returncode


def norm_logs(raw, binder):
    out = []
    for line in raw.decode("latin-1").splitlines():
        line = STAMP_RE.sub("${STAMP} ", line)
        line = LOOPBACK_PORT_RE.sub(lambda m: m.group(0) if int(m.group(1)) in FIXED_PORTS else "127.0.0.1:${PORT}",
                                    line)
        out.append(binder.text(line))
    return out


# --- the world: the fakes on their fixed ports ------------------------------

class World:
    def __init__(self):
        self.vault = FakeVault()
        self.ldap = FakeLdap()
        self.kc = FakeKeycloak()

    def close(self):
        for f in (self.vault, self.ldap, self.kc):
            f.close()

    def configure(self, scen, step=None, upstream=None):
        src = step if step is not None else scen
        if "vault" in src:
            v = src["vault"] or {}
            mode = v.get("mode", "down")
            self.vault.configure(mode, upstream=upstream if mode == "proxy" else None,
                                 answers=v.get("answers"), faults=v.get("faults"))
        elif step is None:
            self.vault.configure("down")
        if "ldap" in src or step is None:
            lc = src.get("ldap") or {}
            self.ldap.set_directory(lc.get("directory"), down=bool(lc.get("down")))
        if "keycloak" in src or step is None:
            kc = src.get("keycloak") or {}
            # A step's reconfiguration without "users" keeps the realm's
            # users (their required actions so far).
            self.kc.configure(kc.get("mode", "ok"), users=kc.get("users"), expires_in=kc.get("expires_in", 300),
                              keep_users=step is not None and "users" not in kc)

    def sizes(self):
        with self.vault.lock, self.ldap.lock, self.kc.lock:
            return len(self.vault.log), len(self.ldap.log), len(self.kc.log)

    def drop(self):
        self.vault.take()
        self.ldap.take()
        self.kc.take()
        # A connection of a side that could not finish (its run failed).
        self.vault.take_wire(wait=2.0)
        self.kc.take_wire(wait=2.0)


def settle(world, proc, min_s=DEFAULT_SETTLE, max_s=3.0):
    """Waits until no fake records and no log line arrive for min_s."""
    end = time.monotonic() + max_s
    last = None
    still = time.monotonic()
    while time.monotonic() < end:
        proc.pump(0.03)
        cur = (world.sizes(), len(proc.err))
        if cur != last:
            last, still = cur, time.monotonic()
        elif time.monotonic() - still >= min_s:
            return


def raw_vault_answer(resp, binder):
    """A recorded Vault answer as the export's replay input: the bytes as
    latin-1 with every OPAQUE_KINDS value as its placeholder (binder.text's
    replacement rule). A private key is never exported."""
    text = resp.decode("latin-1")
    if "PRIVATE KEY" in text:
        raise HarnessError("a Vault answer carries a private key: it can't go into the export")
    for value in sorted(binder.map, key=len, reverse=True):
        ph = binder.map[value]
        if not ph.startswith("${") or not ph[2:-1].rstrip("0123456789") in OPAQUE_KINDS:
            continue
        text = text.replace(value, ph) if len(value) >= 8 else text.replace('"%s"' % value, '"%s"' % ph)
    return text


def transcripts(world, binder, conns, raw=None, scan=None, exact=None):
    """The three transcripts; raw (a list) also gets each Vault answer's
    replay input {answer, close, delay} (raw_vault_answer), in order; scan
    (fake, req or LDAP record) sees every request before any binding (the
    secret scan); exact (a list) gets each Vault request's Content-Length
    values as sent (a proxy scenario's transcript has ${LEN})."""
    vault = []
    for e in world.vault.take():
        req = e["req"]
        if scan:
            scan("vault", req)
        if exact is not None:
            exact.append([v for k, v in req.headers if k.lower() == "content-length"])
        heads, _ = fx._parse_answers(e["resp"]) if e["resp"] else ([], b"")
        st = int(heads[-1][0].split(" ")[1]) if heads else None
        hdrs = [[k, binder.header(k, v)] for k, v in req.headers]
        ans = heads[-1][3].decode("latin-1") if heads else ""
        if binder.vault_times:
            # Proxy scenarios: a request carrying bound values has that
            # side's length; a real Vault's JSON has its own key order.
            hdrs = [[k, "${LEN}" if k.lower() == "content-length" else v] for k, v in hdrs]
            try:
                ans = json.dumps(json.loads(ans), sort_keys=True, separators=(",", ":"))
            except ValueError:
                pass
        vault.append({
            "conn": conns["vault"](e["conn"]), "method": req.method, "target": binder.text(req.target),
            "headers": hdrs, "body": binder.text(req.body.decode("latin-1")), "status": st,
            "answer": binder.text(ans),
            "close": e["close"], "fault": e["meta"].get("fault"),
        })
        if raw is not None:
            raw.append({"answer": raw_vault_answer(e["resp"] or b"", binder), "close": e["close"],
                        "delay": e.get("delay", 0)})
    ldap = []
    for e in world.ldap.take():
        if scan:
            scan("ldap", e)
        e = dict(e)
        e["conn"] = conns["ldap"](e["conn"])
        ldap.append(json.loads(binder.text(json.dumps(e, sort_keys=True, default=str))))
    kc = []
    for e in world.kc.take():
        if scan:
            scan("keycloak", e["req"])
        r = kc_record(e)
        r["conn"] = conns["keycloak"](r["conn"])
        r["target"] = binder.text(r["target"])
        r["body"] = binder.text(r["body"])
        kc.append(r)
    return {"vault": vault, "ldap": ldap, "keycloak": kc}


def answer_summary(a, binder, head_request):
    heads = []
    exact = {"framing": [], "content_length": []}
    parsed, rest = fx._parse_answers(a.raw, head_request) if a.raw else ([], b"")
    for status, hdrs, framing, body in parsed:
        hs = [[k, binder.header(k, v)] for k, v in hdrs]
        exact["framing"].append(framing)
        exact["content_length"].append([v for k, v in hdrs if k.lower() == "content-length"])
        if binder.vault_times:
            # Proxy scenarios: a bound value's length is that Vault's (an
            # SSH serial's decimal digits): lengths compared by shape.
            framing = re.sub(r"[0-9]+", "N", framing)
            hs = [[k, "${LEN}" if k.lower() == "content-length" else v] for k, v in hs]
        heads.append({"status_line": status, "headers": hs, "framing": framing,
                      "body": binder.text(body.decode("latin-1"))})
    # ended_by: in the report only (never compared or exported). exact: a
    # proxy scenario's framing digits and Content-Lengths as sent (bound
    # above for the Go-vs-Rust comparison): exported for the replay only.
    return {"status": a.status, "heads": heads, "end": a.end, "extra": binder.text(rest.decode("latin-1")),
            "ended_by": a.ended_by, "exact": exact if binder.vault_times else None}


CL_RE = re.compile(r"(?im)^content-length:[ \t]*([0-9]+)[ \t]*$")
CHUNKED_RE = re.compile(r"(?im)^transfer-encoding:[^\r\n]*chunked")


def build_raw(req, binder):
    """A {"raw"} template filled in. Its Content-Length counts the body as
    written in the template (placeholders as written), so after the
    substitution it is set to the filled-in body's length: a filled-in
    value of another length never shifts the request's end. Not touched:
    a template marked "cl_verbatim" (a case about a wrong Content-Length:
    sent byte for byte), one without exactly one Content-Length, and a
    chunked one (refused when a placeholder sits in its body: its chunk
    sizes would be wrong)."""
    raw = req["raw"]
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("latin-1")
    if req.get("cl_verbatim"):
        return binder.sub(raw).encode("latin-1")
    head, sep, rest = raw.partition("\r\n\r\n")
    if sep and CHUNKED_RE.search(head):
        if PLACEHOLDER_RE.search(rest) or "${FIX:" in rest or "${CAP:" in rest:
            raise HarnessError("a chunked raw template with a placeholder in its body")
        return binder.sub(raw).encode("latin-1")
    cls = CL_RE.findall(head)
    if not sep or len(cls) != 1:
        return binder.sub(raw).encode("latin-1")
    n = int(cls[0])
    body = binder.sub(rest[:n])
    head = CL_RE.sub("Content-Length: %d" % len(body.encode("latin-1")), binder.sub(head), count=1)
    return (head + sep + body + binder.sub(rest[n:])).encode("latin-1")


def build_request(req, binder):
    if "raw" in req:
        return build_raw(req, binder)
    body = req.get("body", "")
    if isinstance(body, (bytes, bytearray)):
        body = bytes(body).decode("latin-1")
    body = binder.sub(body).encode("latin-1")
    headers = [(k, binder.sub(v)) for k, v in req.get("headers", [])]
    return fx.request(req["method"], binder.sub(req["target"]), body=body, headers=headers,
                      host=req.get("host", "enroll." + fx.DOMAIN), close=req.get("close", True), cl=req.get("cl"))


def parse_ns(s):
    """An RFC 3339 (nano) time as integer Unix nanoseconds."""
    m = re.match(r"^(.*T[0-9:]{8})(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$", s or "")
    if not m:
        raise HarnessError("bad clock %r" % s)
    sec = fx.parse_rfc3339(m.group(1) + m.group(3))
    if sec is None:
        raise HarnessError("bad clock %r" % s)
    frac = (m.group(2) or ".")[1:]
    return int(sec) * 10**9 + (int(frac.ljust(9, "0")) if frac else 0)


def format_ns(ns):
    """Go's RFC3339Nano (UTC) of integer Unix nanoseconds."""
    sec, frac = divmod(ns, 10**9)
    out = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(sec))
    if frac:
        out += ("." + "%09d" % frac).rstrip("0")
    return out + "Z"


def advance_ns(now, c):
    """A step's clock: "+<seconds>" (a decimal), "+<n>ns" or RFC 3339."""
    if c.startswith("+"):
        if c.endswith("ns"):
            return now + int(c[1:-2])
        whole, _, frac = c[1:].partition(".")
        return now + int(whole or "0") * 10**9 + (int(frac.ljust(9, "0")[:9]) if frac else 0)
    return parse_ns(c)


def write_clock(work, value):
    p = os.path.join(work, "clock")
    with open(p + ".tmp", "w") as f:
        f.write(value + "\n")
    os.replace(p + ".tmp", p)


def run_cli(binary, args, env, cwd, timeout):
    """`<binary> invite <args>` (the CLI, against this side's own running
    server on 127.0.0.1:8446): (exit, stdout, stderr)."""
    argv = [binary, "invite"] + [a.encode("latin-1") if isinstance(a, str) else bytes(a) for a in args]
    envb = {k.encode(): v.encode() for k, v in env.items()}
    try:
        p = subprocess.run(argv, env=envb, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout, close_fds=True)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        return "timeout", e.stdout or b"", e.stderr or b""


def prebound(scen):
    """Proxy scenarios bind UUIDs and SSH keys by order (each side's own
    Vault makes some). The ones the scenario itself gives (the fake
    Keycloak's user ids, the requests' SSH public keys) are bound by value
    up front instead, the same on both sides: ${FIXUUID<n>} /
    ${FIXSSHKEY<n>}, numbered in sorted order. Script scenarios compare
    them as exact values anyway: nothing."""
    if (scen.get("vault") or {}).get("mode", "down") != "proxy":
        return {}
    uuids, keys = set(), set()
    users = [default_kc_users(), (scen.get("keycloak") or {}).get("users")]
    users += [(st.get("keycloak") or {}).get("users") for st in scen["steps"]]
    for u in users:
        for v in (u or {}).values():
            if isinstance(v, dict) and isinstance(v.get("id"), str) and UUID_RE.fullmatch(v["id"]):
                uuids.add(v["id"])
    for st in scen["steps"]:
        text = json.dumps(jsonable(st.get("request") or st.get("cli")), ensure_ascii=False)
        keys.update(m.group(0) for m in SSH_KEY_RE.finditer(text))
    out = {"FIXUUID%d" % (i + 1): v for i, v in enumerate(sorted(uuids))}
    out.update({"FIXSSHKEY%d" % (i + 1): v for i, v in enumerate(sorted(keys))})
    return out


def run_side(binary, side, scen, ctx):
    """One side's run of a scenario: [step results], each {name, answer, transcripts, logs, ...}."""
    vmode = (scen.get("vault") or {}).get("mode", "down")
    if vmode == "proxy":
        if side not in ctx["vaults"]:
            raise HarnessError("a proxy scenario needs --vault-%s / --vault-%s-dir" % (side, side))
        upstream, role_id, secret_id = ctx["vaults"][side]
    else:
        upstream, role_id, secret_id = None, scen.get("role_id", "role"), scen.get("secret_id", "secret")
    clock = scen["_clock"]
    now = parse_ns(clock)
    base = now / 1e9
    binder = Binder(dict({"FIX:%s" % k: v for k, v in FIX.items()}, ROLE_ID=role_id, SECRET_ID=secret_id,
                         **prebound(scen)), base, vault_times=vmode == "proxy")
    conns = {k: ConnIds() for k in TRANSCRIPTS}
    world = ctx["world"]
    quiet = scen.get("settle", DEFAULT_SETTLE)
    work = tempfile.mkdtemp(prefix="ed-%s-" % side)
    results = []
    raw_answers = []
    forms = set(_forms) | set(fx.marker_forms([secret_id] if len(secret_id) >= 8 else []))
    leaks = []
    where = ["start"]

    def scan(fake, item):
        # Every request a fake got, before any binding (the secret scan).
        if fake == "ldap":
            hit = fx.scan(json.dumps(item, sort_keys=True, default=str).encode("latin-1", "replace"), forms)
        else:
            hit = scan_request(fake, item, secret_id, forms)
        if hit:
            leaks.append("%s request of step %s" % (fake, where[0]))

    def scan_wires(wait=0.0):
        # Every ended connection's bytes as received (the raw scan).
        for fake, f in (("vault", world.vault), ("keycloak", world.kc)):
            for conn in f.take_wire(wait):
                if scan_wire(fake, conn, secret_id, forms):
                    leaks.append("%s wire bytes (step %s)" % (fake, where[0]))
    proc = None
    try:
        fx.write_fixture_files(work, role_id, secret_id, scen.get("files"))
        write_clock(work, clock)
        world.configure(scen, upstream=upstream)
        world.drop()
        env = fx.env_for(work, scen.get("env"))
        if side == "rust":
            env["ENROLL_DIFF_RNG_SEED"] = "enroll-diff:%s:%s" % (ctx["seed"], scen["name"])
        proc = Proc(binary, env, work)
        jwks_cache = []

        def jwks():
            # This side's JWKS, fetched once out of band (GET /oidc/jwks has
            # no side effect and logs nothing) to verify its id_tokens.
            if not jwks_cache:
                ans = fx.exchange(fx.LISTENERS["oidc"], fx.request("GET", "/oidc/jwks"), timeout=10.0)
                parsed = fx._parse_answers(ans.raw)[0] if ans.raw else []
                jwks_cache.append(parsed[-1][3] if parsed else b"")
            return jwks_cache[0]
        state = proc.wait_ready(START_TIMEOUT)
        settle(world, proc)
        vraw, vcl = [], []
        start = {"name": "start", "kind": "start", "state": state, "status": 0,
                 "transcripts": transcripts(world, binder, conns, vraw, scan, vcl), "vault_raw": vraw,
                 "logs": norm_logs(proc.new_err(), binder)}
        scan_wires()
        if binder.vault_times:
            start["vault_cl_exact"] = vcl
        start["shapes"], start["vtimes"] = binder.take_shapes(), binder.take_vtimes()
        results.append(start)
        for step in scen["steps"]:
            r = {"name": step["name"], "kind": "step", "listener": step.get("listener", "cli" if "cli" in step else None)}
            if state != "ready":
                r.update(status=0, answer={"not_run": state}, transcripts={k: [] for k in TRANSCRIPTS}, logs=[],
                         shapes={})
                results.append(r)
                continue
            if "clock" in step:
                now = advance_ns(now, step["clock"])
                write_clock(work, format_ns(now))
            r["clock"] = format_ns(now)
            world.configure(scen, step=step, upstream=upstream)
            since = len(binder.order)
            vraw = []
            where[0] = step["name"]
            vcl = []
            if "cli" in step:
                code, out, err = run_cli(binary, [binder.sub(x) for x in step["cli"]], env, work,
                                         step.get("timeout", 30.0))
                raw_answers.append(out + err)
                settle(world, proc, min_s=quiet)
                r["transcripts"] = transcripts(world, binder, conns, vraw, scan, vcl)
                r["vault_raw"] = vraw
                r["cli"] = {"exit": code, "stdout": binder.text(out.decode("latin-1")),
                            "stderr": norm_logs(err, binder)}
                r["status"] = None
            else:
                req = build_request(step["request"], binder)
                head = step["request"].get("method") == "HEAD"
                a = fx.exchange(fx.LISTENERS[step["listener"]], req, timeout=step.get("timeout", 30.0),
                                head_request=head)
                raw_answers.append(a.raw)
                settle(world, proc, min_s=quiet)
                # Transcripts first (the order of first appearance follows the
                # request's own flow: Vault / LDAP / Keycloak, then the answer).
                r["transcripts"] = transcripts(world, binder, conns, vraw, scan, vcl)
                r["vault_raw"] = vraw
                r["answer"] = answer_summary(a, binder, head)
                r["status"] = a.status
                # Each raw id_token of the answer, in order (the replay
                # checks each occurrence exactly).
                r["id_tokens"] = [fx.sha(m.group(2)) for m in JSON_FIELD_RE.finditer(a.raw.decode("latin-1"))
                                  if m.group(1) == "id_token" and m.group(2)]
            scan_wires()
            if binder.vault_times:
                r["vault_cl_exact"] = vcl
            r["logs"] = norm_logs(proc.new_err(), binder)
            if "cli" not in step:
                checks = body_checks(a, head, binder, work, base, jwks)
                if checks:
                    r["checks"] = checks
            r["shapes"], r["vtimes"] = binder.take_shapes(), binder.take_vtimes()
            got = binder.capture(since, step.get("capture"))
            if got:
                r["captured"] = got
            results.append(r)
        code = proc.stop()
        tail = proc.err[proc.mark:]
        vraw, vcl = [], []
        where[0] = "stop"
        stop = {"name": "stop", "kind": "stop", "status": 0, "exit": code,
                "transcripts": transcripts(world, binder, conns, vraw, scan, vcl), "vault_raw": vraw,
                "logs": norm_logs(bytes(tail), binder)}
        scan_wires(wait=5.0)
        if binder.vault_times:
            stop["vault_cl_exact"] = vcl
        stop["shapes"], stop["vtimes"] = binder.take_shapes(), binder.take_vtimes()
        results.append(stop)
        if fx.scan(bytes(proc.err), forms) or fx.scan(bytes(proc.out), forms):
            leaks.append("logs")
        for i, raw in enumerate(raw_answers):
            if fx.scan(raw, forms):
                leaks.append("the answer of step %s" % scen["steps"][i]["name"])
        if proc.out:
            stop["stdout_sha"] = sha(bytes(proc.out))
        return {"steps": results, "leaks": leaks, "binder": binder}
    except HarnessError as e:
        e.partial = (side, results)
        raise
    finally:
        # A step that could not run (HarnessError) leaves no child behind
        # holding the listeners.
        if proc is not None and proc.p.poll() is None:
            proc.stop()
        shutil.rmtree(work, ignore_errors=True)


def body_checks(a, head_request, binder, work, base, jwks):
    """The answer's .p12 (p12_check) and id_token (id_token_check, then its
    signature against this side's own JWKS) when its JSON body has them."""
    parsed = fx._parse_answers(a.raw, head_request)[0] if a.raw else []
    if not parsed:
        return {}
    try:
        doc = json.loads(parsed[-1][3])
    except ValueError:
        return {}
    if not isinstance(doc, dict):
        return {}
    out = {}
    if isinstance(doc.get("p12"), str) and isinstance(doc.get("password"), str):
        try:
            p12 = base64.b64decode(doc["p12"], validate=True)
        except (binascii.Error, ValueError):
            out["p12"] = {"error": "p12 is not base64"}
        else:
            out["p12"] = p12_check(p12, doc["password"], base, work)
    if isinstance(doc.get("id_token"), str):
        out["id_token"], pending = id_token_check(doc["id_token"], binder)
        if pending:
            out["id_token"]["verifies"] = jwks_verify(jwks(), *pending)
    return out


# --- comparison and D4 -----------------------------------------------------

def ldap_by_conn(recs):
    """An LDAP transcript as [[conn, [its records]]] in the order the
    connections first appear: each connection's records compared exactly,
    with the connection count and opening order, but not how records of
    different connections interleave (one connection's eof races the next
    one's bind). The report and the export keep the observed order."""
    if recs is None:
        return None
    groups, at = [], {}
    for rec in recs:
        k = rec.get("conn") if isinstance(rec, dict) else None
        if k not in at:
            at[k] = len(groups)
            groups.append([k, []])
        groups[at[k]][1].append(rec)
    return groups


# A certificate shape's validity fields.
VALIDITY_KEYS = ("validity_s", "not_before", "not_after", "not_after_h")


def is_ca_shape(s):
    """A certificate shape with basicConstraints cA TRUE (2.5.29.19's
    value a SEQUENCE starting with BOOLEAN TRUE): a CA certificate, which
    enroll never issues (each side's own Vault set-up made it)."""
    for ext in (s or {}).get("extensions") or []:
        if len(ext) == 3 and ext[0] == "2.5.29.19" and isinstance(ext[2], str):
            try:
                v = bytes.fromhex(ext[2])
            except ValueError:
                continue
            if len(v) >= 5 and v[0] == 0x30 and v[2:5] == b"\x01\x01\xff":
                return True
    return False


def without_validity(s):
    return {k: v for k, v in s.items() if k not in VALIDITY_KEYS} if isinstance(s, dict) else s


def ca_validity_loose(shapes, p12):
    """(shapes, p12) for the comparison: the certificates enroll did NOT
    issue — CA shapes and the .p12's chain — without their validity, as
    each side's CA comes from its own Vault set-up (a second apart); every
    other field of theirs, and the leaf's validity, are compared exactly."""
    if isinstance(shapes, dict):
        shapes = {ph: without_validity(s) if is_ca_shape(s) else s for ph, s in shapes.items()}
    if isinstance(p12, dict) and isinstance(p12.get("openssl"), dict) \
            and isinstance(p12["openssl"].get("chain"), list):
        o = dict(p12["openssl"], chain=[without_validity(s) for s in p12["openssl"]["chain"]])
        p12 = dict(p12, openssl=o)
    return shapes, p12


def components(r):
    """A step result as its compared components."""
    a = r.get("answer") or {}
    heads = a.get("heads") or []
    final = heads[-1] if heads else {}
    c = {
        "status": r.get("status"),
        "headers": [[h["status_line"], h["headers"]] for h in heads],
        "body": [h["body"] for h in heads],
        "framing": [h["framing"] for h in heads],
        "end": a.get("end"),
        "extra": a.get("extra"),
        "logs": r.get("logs"),
        "shapes": r.get("shapes"),
        "state": r.get("state"),
        "not_run": a.get("not_run"),
        "exit": r.get("exit"),
        "vtimes": r.get("vtimes") or [],
        "cli": r.get("cli"),
        # The .p12 structure and id_token checks (only in allow-side
        # answers: never pinnable).
        "p12": (r.get("checks") or {}).get("p12"),
        "id_token": (r.get("checks") or {}).get("id_token"),
    }
    for k in TRANSCRIPTS:
        c[k] = (r.get("transcripts") or {}).get(k)
    c["ldap"] = ldap_by_conn(c["ldap"])
    c["shapes"], c["p12"] = ca_validity_loose(c["shapes"], c["p12"])
    c["_final_body"] = final.get("body")
    c["_final_framing"] = final.get("framing")
    return c


def is_allow(go, rust):
    for c in (go, rust):
        if c["status"] and c["status"] < 400:
            return True
        if c["cli"] and c["cli"]["exit"] == 0:
            return True
        if any(c[k] for k in TRANSCRIPTS):
            return True
    return False


def side_matches(want, c):
    for k, v in (want or {}).items():
        actual = {"status": c["status"], "body": c["_final_body"], "end": c["end"], "framing": c["_final_framing"],
                  "logs": c["logs"]}[k]
        if actual != v:
            return False
    return True


def find_pin(pins, scen, step, diffs, go, rust):
    for p in pins:
        if not re.fullmatch(p["scenario"], scen) or not re.fullmatch(p["step"], step):
            continue
        if not set(diffs) <= set(p["may_differ"]):
            continue
        if not (rust["status"] and rust["status"] >= 400) and "status" not in (p.get("rust") or {}):
            continue
        if side_matches(p.get("go"), go) and side_matches(p.get("rust"), rust):
            return p
    return None


def same(k, a, b):
    """A component equal on both sides; Vault's times by shape and within VTIME_TOL."""
    if k != "vtimes":
        return a == b
    if [p for p, _ in a] != [p for p, _ in b]:
        return False
    for (_, x), (_, y) in zip(a, b):
        if (x is None) != (y is None) or (x is not None and abs(x - y) > VTIME_TOL):
            return False
    return True


def compare_step(scen, go_r, rust_r, pins):
    """(verdict, diffs, klass, pin id): verdict ok | accepted | fail."""
    go, rust = components(go_r), components(rust_r)
    diffs = sorted(k for k in go if not k.startswith("_") and not same(k, go[k], rust[k]))
    klass = "allow" if is_allow(go, rust) else "deny"
    # An id_token must verify with its side's own JWKS on EACH side: equal
    # failures are no pass.
    unverified = [side for side, c in (("go", go), ("rust", rust))
                  if c["id_token"] is not None and c["id_token"].get("verifies") is not True]
    if unverified:
        return "fail", sorted(set(diffs) | {"id_token"}) + ["id_token unverified on %s" % "+".join(unverified)], \
            klass, None
    if not diffs:
        return "ok", [], klass, None
    if klass == "allow":
        return "fail", diffs, klass, None
    pin = find_pin(pins, scen, go_r["name"], diffs, go, rust)
    if pin:
        return "accepted", diffs, klass, pin["id"]
    return "fail", diffs, klass, None


def describe(diffs, go_r, rust_r):
    go, rust = components(go_r), components(rust_r)
    parts = []
    for d in diffs:
        if d == "status":
            parts.append("status go %s, rust %s" % (go["status"], rust["status"]))
        elif d in TRANSCRIPTS:
            parts.append("%s transcript (go %d items, rust %d)" % (d, len(go[d] or []), len(rust[d] or [])))
        elif d == "logs":
            parts.append("log lines (go %d, rust %d)" % (len(go["logs"] or []), len(rust["logs"] or [])))
        else:
            parts.append(d)
    return ", ".join(parts)


def anchored_whole(rx):
    """^ and $ anchor the whole pattern: its top level starts at the
    beginning and ends at the end, no top-level alternation (`^a|b$`
    parses as one BRANCH, `^(a|b)$` as AT, SUBPATTERN, AT)."""
    try:
        import re._parser as sre  # 3.11+
        from re._constants import AT, AT_BEGINNING, AT_END
    except ImportError:  # pragma: no cover: older Pythons
        import sre_parse as sre
        from sre_constants import AT, AT_BEGINNING, AT_END
    t = list(sre.parse(rx))
    return len(t) >= 2 and t[0] == (AT, AT_BEGINNING) and t[-1] == (AT, AT_END)


def load_pins(path):
    if not path:
        return []
    p = Path(path)
    f = p / "harness.json" if p.is_dir() else p
    if not f.exists():
        return []
    doc = json.loads(f.read_text())
    if not isinstance(doc, dict) or not isinstance(doc.get("pins", []), list):
        raise HarnessError("%s: not {pins: [...]}" % f)
    pins = doc.get("pins", [])
    seen = set()
    for pin in pins:
        if not isinstance(pin, dict):
            raise HarnessError("a pin that isn't an object")
        for k in ("id", "class", "scenario", "step", "may_differ", "why"):
            if k not in pin:
                raise HarnessError("pin %s: no %s" % (pin.get("id"), k))
        for k in ("scenario", "step"):
            rx = pin[k]
            if not (isinstance(rx, str) and len(rx) >= 2 and rx.startswith("^") and rx.endswith("$")
                    and not rx.endswith("\\$")):
                raise HarnessError("pin %s: %s %r is not an anchored regex (^...$)" % (pin["id"], k, rx))
            try:
                re.compile(rx)
            except re.error as e:
                raise HarnessError("pin %s: %s: %s" % (pin["id"], k, e))
            if not anchored_whole(rx):
                raise HarnessError("pin %s: %s %r is not anchored as a whole (a top-level | ?)" % (pin["id"], k, rx))
        st = (pin.get("rust") or {}).get("status")
        if not (isinstance(st, int) and not isinstance(st, bool) and st >= 400):
            raise HarnessError("pin %s: rust.status must name Rust's refusal (>= 400)" % pin["id"])
        if pin["id"] in seen:
            raise HarnessError("pin %s twice" % pin["id"])
        seen.add(pin["id"])
        bad = set(pin["may_differ"]) - PINNABLE
        if bad:
            raise HarnessError("pin %s: %s can't be pinned (only deny-side answer parts)" % (pin["id"], sorted(bad)))
        for side in ("go", "rust"):
            extra = set(pin.get(side) or {}) - PIN_SIDE_KEYS
            if extra:
                raise HarnessError("pin %s: %s.%s unknown" % (pin["id"], side, sorted(extra)))
    return pins


# --- report / export -------------------------------------------------------

def redact_obj(o, secrets):
    if isinstance(o, str):
        return fx.redact(o, secrets)
    if isinstance(o, list):
        return [redact_obj(x, secrets) for x in o]
    if isinstance(o, dict):
        return {k: redact_obj(v, secrets) for k, v in o.items()}
    return o


def report_side(r):
    out = {k: r.get(k) for k in ("status", "state", "exit", "logs", "shapes", "transcripts", "clock", "vtimes",
                                 "cli", "captured", "checks")}
    out["answer"] = r.get("answer")
    return out


def jsonable(o):
    return json.loads(json.dumps(o, default=lambda b: {"hex": bytes(b).hex()}))


def export_bindings(binder):
    """The Rust side's binding table as ({placeholder: sha256 of the value},
    {placeholder: its length}), the fixed values aside: diff_fixed.rs checks
    every value it binds, and feeds stand-ins of the same length for the
    OPAQUE_KINDS placeholders of the raw Vault answers."""
    kept = [(v, ph) for v, ph in binder.map.items()
            if not ph.startswith("${FIX:") and ph not in ("${ROLE_ID}", "${SECRET_ID}")]
    return {ph: fx.sha(v) for v, ph in kept}, {ph: len(v) for v, ph in kept}


def fix_refs(o):
    """A scenario set-up for the export: every fixture secret in it (a
    secret file's content, an env value) as its ${FIX:NAME}, longest first,
    which diff_fixed.rs fills in again."""
    if isinstance(o, str):
        for name, value in sorted(FIX.items(), key=lambda kv: len(kv[1]), reverse=True):
            o = o.replace(value, "${FIX:%s}" % name)
        return o
    if isinstance(o, list):
        return [fix_refs(x) for x in o]
    if isinstance(o, dict):
        return {k: fix_refs(v) for k, v in o.items()}
    return o


def export_step(scen, step_def, r):
    a = r.get("answer") or {}
    heads = a.get("heads") or []
    final = heads[-1] if heads else {}
    req, setup, timeout, capture = None, None, None, None
    if step_def is not None:
        req = jsonable(step_def["request"] if "request" in step_def else {"cli": step_def["cli"]})
        # The step's own fake reconfiguration (run_side's world.configure).
        setup = jsonable({k: step_def[k] for k in ("vault", "ldap", "keycloak") if k in step_def})
        timeout = step_def.get("timeout", 30.0)
        # What the step captures (Binder.capture): diff_fixed.rs captures again.
        capture = jsonable(step_def.get("capture"))
    return {"scenario": scen["name"], "step": r["name"], "kind": r["kind"], "clock": r.get("clock", scen["_clock"]),
            "listener": r.get("listener"), "request": req, "setup": setup, "timeout": timeout,
            "capture": capture, "vault_raw": r.get("vault_raw"),
            "rust": {"status": r.get("status"), "heads": [[h["status_line"], h["headers"]] for h in heads],
                     "headers": final.get("headers"), "body": final.get("body"), "framing": final.get("framing"),
                     "end": a.get("end"), "extra": a.get("extra"), "shapes": r.get("shapes"),
                     "transcript": r.get("transcripts"), "logs": r.get("logs"), "exit": r.get("exit"),
                     "state": r.get("state"), "vtimes": r.get("vtimes"), "cli": r.get("cli"),
                     "captured": r.get("captured"),
                     # Each raw id_token's sha256 in order (replayed exactly),
                     # the .p12 / id_token checks' results, and a proxy
                     # scenario's framing digits and Content-Lengths as sent.
                     "id_tokens": r.get("id_tokens"), "checks": r.get("checks"),
                     "exact": None if r.get("vault_cl_exact") is None else {
                         "framing": (a.get("exact") or {}).get("framing"),
                         "content_length": (a.get("exact") or {}).get("content_length"),
                         "vault_content_length": r["vault_cl_exact"]}}}


def dump(obj):
    return json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=True, default=str) + "\n"


def write_scanned(path, obj, what, forms, secrets):
    """The UN-redacted object scanned for every secret form first (a hit
    fails the run and nothing is written); only then redacted and written."""
    if fx.scan(dump(obj).encode("utf-8", "surrogateescape"), forms):
        say("FAIL secret scan: the %s carries a secret marker; not written" % what)
        return False
    Path(path).write_text(dump(redact_obj(obj, secrets)), encoding="utf-8", errors="surrogateescape")
    return True


def shard_of(name, n):
    """The leg (1..n) of a scenario: a stable hash of its name alone, so
    every scenario lands in exactly one leg whatever the corpus order."""
    return int(hashlib.sha256(("enroll-diff-shard:" + name).encode("utf-8", "surrogateescape")).hexdigest()[:16],
               16) % n + 1


def corpus_digest(names):
    """{corpus_sha256, corpus_count} of a set of scenario names (sorted,
    newline-joined): what the merge checks the legs' union against."""
    names = sorted(names)
    h = hashlib.sha256("\n".join(names).encode("utf-8", "surrogateescape")).hexdigest()
    return {"corpus_sha256": h, "corpus_count": len(names)}


def load_scenarios(path, seed):
    spec = importlib.util.spec_from_file_location("enroll_diff_scenarios", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cov = mod.coverage(seed) if hasattr(mod, "coverage") else None
    return mod.scenarios(seed), cov


def vault_side(url, d):
    if not url and not d:
        return None
    if not (url and d):
        raise HarnessError("--vault-<side> and --vault-<side>-dir go together")
    m = re.match(r"^http://([^/:]+):(\d+)/?$", url)
    if not m:
        raise HarnessError("a Vault URL is http://<host>:<port>")
    rid = Path(d, "secrets", "enroll", "role-id").read_text().strip()
    sid = Path(d, "secrets", "enroll", "secret-id").read_text().strip()
    return (m.group(1), int(m.group(2))), rid, sid


def bin_id(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return {"name": os.path.basename(path), "sha256": h.hexdigest()}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--go", required=True)
    ap.add_argument("--rust", required=True)
    ap.add_argument("--vault-go")
    ap.add_argument("--vault-go-dir")
    ap.add_argument("--vault-rust")
    ap.add_argument("--vault-rust-dir")
    ap.add_argument("--seed", default=os.environ.get("ENROLL_DIFF_SEED", "1"))
    ap.add_argument("--report")
    ap.add_argument("--export")
    ap.add_argument("--accepted", default=str(ROOT / "enroll" / "tests" / "vectors" / "accepted"))
    ap.add_argument("--only", help="run only the scenarios whose name matches this regex")
    ap.add_argument("--scenarios", default=str(HERE / "scenarios.py"))
    ap.add_argument("--shard", help="I/N: run only the scenarios whose name hashes to leg I of N (shard_of)")
    a = ap.parse_args()
    go_bin, rust_bin = os.path.abspath(a.go), os.path.abspath(a.rust)
    run_id = os.environ.get("GITHUB_RUN_ID", "local")
    say("enroll diff: seed %s (ENROLL_DIFF_SEED=%s repeats it), run %s" % (a.seed, a.seed, run_id))
    for b in (go_bin, rust_bin):
        if not os.access(b, os.X_OK):
            say("FAIL precondition: %s is not an executable" % b)
            return 1
    try:
        pins = load_pins(a.accepted)
        vaults = {}
        for side, url, d in (("go", a.vault_go, a.vault_go_dir), ("rust", a.vault_rust, a.vault_rust_dir)):
            v = vault_side(url, d)
            if v:
                vaults[side] = v
                if len(v[2]) >= 8:
                    _forms.update(fx.marker_forms([v[2]]))
    except (HarnessError, OSError, ValueError, TypeError, AttributeError) as e:
        say("FAIL precondition: %s" % e)
        return 1
    scens, coverage = load_scenarios(a.scenarios, a.seed)
    names = [s["name"] for s in scens]
    if len(set(names)) != len(names):
        say("FAIL precondition: duplicate scenario names")
        return 1
    if a.only:
        rx = re.compile(a.only)
        scens = [s for s in scens if rx.search(s["name"])]
    shard = None
    if a.shard:
        m = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", a.shard)
        if not m or int(m.group(1)) > int(m.group(2)):
            say("FAIL precondition: --shard is I/N with 1 <= I <= N")
            return 1
        i, n = int(m.group(1)), int(m.group(2))
        shard = dict(corpus_digest(s["name"] for s in scens), index=i, count=n)
        scens = [s for s in scens if shard_of(s["name"], n) == i]
        say("note: shard %d/%d: %d of the corpus's %d scenarios" % (i, n, len(scens), shard["corpus_count"]))
    if not scens:
        say("FAIL zero scenarios run")
        return 1
    say("note: %d pins loaded from %s" % (len(pins), a.accepted))

    try:
        world = World()
    except OSError as e:
        say("FAIL precondition: a fake's port is taken: %s" % e)
        return 1
    ctx = {"world": world, "vaults": vaults, "seed": a.seed}
    t0 = time.monotonic()
    failed = []
    report = {"run_id": run_id, "seed": a.seed, "go": bin_id(go_bin), "rust": bin_id(rust_bin),
              "coverage": coverage, "scenarios": []}
    export = {"version": EXPORT_VERSION, "run_id": run_id, "seed": a.seed, "scenarios": [], "steps": []}
    if shard:
        # One leg's partial export (and report): enroll-diff-merge.py joins
        # the legs and checks the corpus is covered exactly once.
        report["shard"] = export["shard"] = shard
    counts = {"scenarios": 0, "steps": 0, "allow": 0, "deny": 0, "accepted": {}, "failed_steps": 0,
              "failed_scenarios": 0}
    secrets = list(FIX.values()) + [v[2] for v in vaults.values()]
    pins_used = set()
    try:
        for scen in scens:
            counts["scenarios"] += 1
            scen["_clock"] = scen.get("clock", "live")
            if scen["_clock"] == "live":
                scen["_clock"] = format_ns(int(time.time()) * 10**9)
            rep = {"name": scen["name"], "ok": True, "problems": [], "steps": []}
            try:
                go = run_side(go_bin, "go", scen, ctx)
                rust = run_side(rust_bin, "rust", scen, ctx)
            except Exception as e:  # noqa: BLE001 - a scenario that can't run fails
                msg = "harness: %s: %s" % (type(e).__name__, e)
                rep["ok"] = False
                rep["problems"].append(msg)
                if getattr(e, "partial", None):
                    # The steps that ran on that side, for the diagnosis.
                    rep["partial"] = {e.partial[0]: [report_side(x) for x in e.partial[1]]}
                say("FAIL %s: %s" % (scen["name"], msg))
                failed.append(scen["name"])
                report["scenarios"].append(rep)
                continue
            for side, res in (("go", go), ("rust", rust)):
                for where in res["leaks"]:
                    rep["problems"].append("secret scan: a marker in %s's %s" % (side, where))
                    say("FAIL %s: secret scan: a marker in %s's %s" % (scen["name"], side, where))
            defs = {s["name"]: s for s in scen["steps"]}
            for g, r in zip(go["steps"], rust["steps"]):
                counts["steps"] += 1
                verdict, diffs, klass, pin = compare_step(scen["name"], g, r, pins)
                counts[klass] += 1
                label = "%s/%s" % (scen["name"], g["name"])
                st = {"step": g["name"], "class": klass, "verdict": verdict, "diffs": diffs, "pin": pin,
                      "go": report_side(g), "rust": report_side(r)}
                if verdict == "fail":
                    side_word = "allow-side" if klass == "allow" else "deny-side, not pinned"
                    msg = "%s diff: %s" % (side_word, describe(diffs, g, r))
                    rep["problems"].append("%s: %s" % (g["name"], msg))
                    counts["failed_steps"] += 1
                    say("FAIL %s: %s" % (label, msg))
                elif verdict == "accepted":
                    counts["accepted"][pin] = counts["accepted"].get(pin, 0) + 1
                    pins_used.add(pin)
                    say("accepted %s: pin %s (%s)" % (label, pin, describe(diffs, g, r)))
                rep["steps"].append(st)
                export["steps"].append(export_step(scen, defs.get(g["name"]) if g["kind"] == "step" else None, r))
            if rep["problems"]:
                rep["ok"] = False
                failed.append(scen["name"])
            else:
                say("ok   %s (%d steps)" % (scen["name"], len(scen["steps"])))
            report["scenarios"].append(rep)
            setup = {k: scen.get(k) for k in ("env", "files", "vault", "ldap", "keycloak")}
            if (scen.get("vault") or {}).get("mode", "down") != "proxy":
                # The AppRole files the side got (a proxy run's are its dev Vault's: never exported).
                setup.update(role_id=scen.get("role_id", "role"), secret_id=scen.get("secret_id", "secret"))
            else:
                setup["approle_lens"] = [len(vaults["rust"][1]), len(vaults["rust"][2])]
            shas, lens = export_bindings(rust["binder"])
            export["scenarios"].append({"name": scen["name"], "clock": scen["_clock"], "setup": fix_refs(jsonable(setup)),
                                        "settle": scen.get("settle", DEFAULT_SETTLE),
                                        "rust_seed": "enroll-diff:%s:%s" % (a.seed, scen["name"]),
                                        "prebound": prebound(scen), "bindings": shas, "lens": lens})
    finally:
        world.close()
    for p in pins:
        if p["id"] not in pins_used:
            say("note: pin %s matched no step this run" % p["id"])
    counts["failed_scenarios"] = len(failed)
    report["counts"] = export["counts"] = counts
    report["expected_credentials_removed"] = credentials_removed()
    say("note: expected credentials removed (parsed/wire): %s" % ", ".join(
        "%s %d/%d" % (k, v["parsed"], v["wire"]) for k, v in sorted(report["expected_credentials_removed"].items())))
    forms = set(_forms)
    if a.report and not write_scanned(a.report, report, "report", forms, secrets):
        failed.append("<report>")
    if a.export:
        if failed:
            say("export not written: the run failed")
        elif not write_scanned(a.export, export, "export", forms, secrets):
            failed.append("<export>")
    took = time.monotonic() - t0
    if _leaked:
        failed.append("<output>")
        say("FAIL secret scan: run.py's own output carried a secret marker")
    if failed:
        say("FAIL: %d of %d scenarios differ or could not run (%.0f s)" % (len(failed), len(scens), took))
        return 1
    acc = sum(counts["accepted"].values())
    say("PASS: %d scenarios, %d steps (%d allow-side, %d deny-side), %d accepted deny-side diffs %s, zero "
        "unaccepted differences (%.0f s)" % (counts["scenarios"], counts["steps"], counts["allow"], counts["deny"],
                                            acc, json.dumps(counts["accepted"], sort_keys=True), took))
    return 0


if __name__ == "__main__":
    sys.exit(main())
