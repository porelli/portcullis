"""The harness's fixture tree (spec "Fixtures").

Committed once, never regenerated (fixtures/, from Go:
mcp-gate/oracle_fixtures_test.go): the gate's age identity and Hub
secret, the credentials and caller secret encrypted to it by Go's age
(plus one entry for another identity and the entry a mint adds), the JWT
keys and the signed token corpus. Built here per scenario: the hub_data
tree (mcp-gate.json from the contract vector, edited per scenario;
mcp-credentials.json; user-attributes.json when a scenario wants one) and
the secrets directory.

Every secret embeds RDSECRET<n>; secret_literals() is every value the
secret scan looks for (the markers, each token, the age identity, the
private keys, the decrypted credentials and the Hub secret).
"""

import copy
import functools
import json
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIX = HERE.parent.parent / "mcp-gate" / "tests" / "diff_harness_fixtures"  # diff_fixed.rs reads them too
REPO = HERE.parent.parent
CONTRACT = REPO / "mcp-gate" / "tests" / "vectors" / "contract" / "mcp-gate.json"
ACCEPTED = REPO / "mcp-gate" / "tests" / "vectors" / "accepted"

GATE_FILE = "mcp-gate.json"
CREDS_FILE = "mcp-credentials.json"
ATTRS_FILE = "user-attributes.json"

# The decrypted values (the Go generator's plaintexts).
CREDENTIALS = {
    ("gitea", "gitea", "alice"): "RDSECRET1-gitea-alice",
    ("gitea", "gitea", "bob"): "RDSECRET4-gitea-bob",
    ("gitea", "gitea", "carol"): "RDSECRET6-gitea-carol",
}
CALLER_SECRET = "RDSECRET2-grafana-caller-secret-0123456789"
FOREIGN = "RDSECRET5-gitea-alice-foreign"
MARKER = "RDSECRET"


@functools.lru_cache(maxsize=None)
def _load(name):
    return json.loads((FIX / name).read_text())


@functools.lru_cache(maxsize=None)
def tokens():
    return {k: v["token"] for k, v in _load("tokens.json")["tokens"].items()}


def token(name):
    return tokens()[name]


def public_jwks():
    """kid -> public JWK."""
    return {k: v["jwk"] for k, v in _load("keys.json").items()}


def hub_secret():
    return (FIX / "hub-secret").read_text().strip()


def age_identity():
    return (FIX / "age.key").read_text().splitlines()[-1].strip()


# Secrets a scenario writes itself (startup's refused hub secrets): the
# export carries their placeholder; diff_fixed.rs holds the same literals.
SETUP_SECRETS = {"short": "RDSECRET7-short-0123456789", "s31": "RDSECRET8-" + "a" * 21}
# Values a client forges in identity headers (they must never reach an
# upstream; the export carries their placeholder).
FORGED = {"companion": "RDSECRET10-forged", "portcullis": "RDSECRET11-forged"}


def secret_literals():
    """(label, literal) pairs the scan looks for (never printed: the label
    names a finding): every fixture secret, the decrypted credentials, the
    caller secret, the foreign credential, the scenarios' own secrets."""
    out = [("marker", MARKER)]
    for k, v in sorted(tokens().items()):
        out.append(("token:" + k, v))
        # A token's signature part alone (a gate could log a cut token).
        out.append(("token-signature:" + k, v.rsplit(".", 1)[1]))
    ak = age_identity()
    out.append(("age-identity", ak))
    out.append(("age-identity-lower", ak.lower()))
    for k, v in sorted(_load("keys.json").items()):
        body = "".join(v["private_pem"].splitlines()[1:-1])
        out.append(("private-key:" + k, body[:64]))
    out.append(("hub-secret", hub_secret()))
    for key, v in sorted(CREDENTIALS.items()):
        out.append(("credential:" + "/".join(key), v))
    out.append(("caller-secret", CALLER_SECRET))
    out.append(("credential:foreign", FOREIGN))
    for name, v in sorted(SETUP_SECRETS.items()):
        out.append(("setup-secret:" + name, v))
    for name, v in sorted(FORGED.items()):
        out.append(("forged:" + name, v))
    return out


# --- the second set (perf.py's 200 people) ----------------------------------------------
#
# mcp-gate/oracle_fixtures_perf_test.go's one run, never regenerated: for
# p000..p199 a gitea credential (RDSECRET12-gitea-<p>, encrypted to the
# first set's age.pub) and a gitea and a grafana token (r1, jti
# RDSECRET13-<p>-<res>). Only perf.py uses it; its report is scanned with
# perf_secret_literals() (run.py's scans keep the first set's list: the
# scenarios never send these).
FIX_PERF = REPO / "mcp-gate" / "tests" / "diff_harness_fixtures_perf"
PERF_PEOPLE = ["p%03d" % i for i in range(200)]


@functools.lru_cache(maxsize=None)
def _load_perf(name):
    return json.loads((FIX_PERF / name).read_text())


def perf_token(name):
    return _load_perf("tokens.json")["tokens"][name]["token"]


def perf_credentials():
    return copy.deepcopy(_load_perf("credentials.json")["credentials"])


# The third set (oracle_fixtures_perf_test.go's TestFixturesDiffHarnessPerfES256,
# one run, never regenerated): a gitea token each for p000..p063 signed by
# the first set's e1 (ES256, jti RDSECRET14-<p>-gitea), for verify_es256's
# 16 / 64 concurrent workers, one person each (their credentials are the
# second set's).
FIX_PERF_ES256 = REPO / "mcp-gate" / "tests" / "diff_harness_fixtures_perf_es256"
PERF_ES256_PEOPLE = ["p%03d" % i for i in range(64)]


@functools.lru_cache(maxsize=None)
def _load_perf_es256():
    return json.loads((FIX_PERF_ES256 / "tokens.json").read_text())


def perf_es256_token(person):
    return _load_perf_es256()["tokens"][person + "_gitea_es256"]["token"]


def perf_secret_literals():
    out = secret_literals()
    for k, v in sorted(_load_perf("tokens.json")["tokens"].items()):
        out.append(("perf-token:" + k, v["token"]))
        out.append(("perf-token-signature:" + k, v["token"].rsplit(".", 1)[1]))
    for p in PERF_PEOPLE:
        out.append(("perf-credential:" + p, "RDSECRET12-gitea-" + p))
    for k, v in sorted(_load_perf_es256()["tokens"].items()):
        out.append(("perf-es256-token:" + k, v["token"]))
        out.append(("perf-es256-token-signature:" + k, v["token"].rsplit(".", 1)[1]))
    return out


@functools.lru_cache(maxsize=None)
def redactions():
    """literal -> placeholder, longest first (reports and the export carry
    placeholders, never a secret)."""
    m = {}
    for k, v in sorted(tokens().items()):
        m[v] = "<token:%s>" % k
        # A crafted token (payload_swap) carries a real signature alone.
        m.setdefault(v.rsplit(".", 1)[1], "<token-signature:%s>" % k)
    for name, v in FORGED.items():
        m[v] = "<forged:%s>" % name
    for key, v in CREDENTIALS.items():
        m[v] = "<credential:%s>" % "/".join(key)
    m[CALLER_SECRET] = "<caller-secret:grafana/grafana>"
    m[FOREIGN] = "<credential:foreign>"
    m[hub_secret()] = "<hub-secret>"
    m[age_identity()] = "<age-identity>"
    for name, v in SETUP_SECRETS.items():
        m[v] = "<setup-secret:%s>" % name
    return dict(sorted(m.items(), key=lambda kv: -len(kv[0])))


def redact(s):
    if isinstance(s, bytes):
        for lit, ph in redactions().items():
            s = s.replace(lit.encode(), ph.encode())
        return s
    for lit, ph in redactions().items():
        s = s.replace(lit, ph)
    return s


# --- the gate file ----------------------------------------------------------------------

def base_gate():
    """The contract vector: enabled, five resources (gitea app_token on
    2026-07-28 + 2025-11-25, grafana identity_headers on 2025-11-25, the
    Hub's admin and people resources, the aggregate)."""
    return json.loads(CONTRACT.read_text())


def resource(g, name):
    for r in g["resources"]:
        if r["url"] == "https://%s.example.com/mcp" % name:
            return r
    raise KeyError(name)


def gate_bytes(g):
    # The Hub's encoding (two-space indent, a newline).
    return (json.dumps(g, indent=2, ensure_ascii=False) + "\n").encode()


def creds_doc(entries=None, foreign=False, minted=()):
    fx = _load("credentials.json")
    creds = copy.deepcopy(fx["credentials"]) if entries is None else entries
    if foreign:
        for c in creds:
            if c["user"] == "alice":
                c["age"] = fx["foreign_age"]
    for key in minted:
        e = copy.deepcopy(fx["minted"][key])
        creds = [c for c in creds if "/".join((c["instance"], c["companion"], c["user"])) != key] + [e]
    creds.sort(key=lambda c: (c["instance"], c["companion"], c["user"]))
    return {"version": 1, "credentials": creds, "caller_secrets": fx["caller_secrets"]}


def creds_bytes(doc):
    return (json.dumps(doc, indent=2) + "\n").encode()


class Tree:
    """One side's fixture tree under root: hub_data/, data/, secrets/."""

    def __init__(self, root):
        self.root = Path(root)
        self.hub_data = self.root / "hub_data"
        self.data = self.root / "data"
        self.secrets = self.root / "secrets"
        for d in (self.hub_data, self.data, self.secrets):
            d.mkdir(parents=True, exist_ok=True)
        for name in ("age.key", "hub-secret"):
            (self.secrets / name).write_bytes((FIX / name).read_bytes())
            os.chmod(self.secrets / name, 0o644)
        os.chmod(self.hub_data, 0o755)

    def write(self, name, data):
        """Atomically, as the Hub writes (a rename)."""
        p = self.hub_data / name
        if data is None:
            if p.exists():
                p.unlink()
            return
        tmp = self.hub_data / ("." + name + ".tmp")
        tmp.write_bytes(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, p)

    def write_gate(self, g):
        self.write(GATE_FILE, gate_bytes(g) if isinstance(g, dict) else g)

    def write_creds(self, doc):
        self.write(CREDS_FILE, creds_bytes(doc) if isinstance(doc, dict) else doc)
