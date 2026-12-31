#!/usr/bin/env python3
"""VPN-only access end to end (CI job e2e-vpn; contract §4, §5, §16).

The whole stack with the VPN service (profile wg, `./portcullis vpn init`),
the Hub (same-named Hub branch) with one local template source = the CI
template tests/e2e/apps/echo and the templates repo's headscale, instances
echo-vpn (VPN-only) and headscale (wired as a provider, refresh 15 s).
Clients without privileges: tests/e2e/vpn-client (wireguard-go netstack)
for the built-in VPN and userspace tailscaled containers for the tailnet.

Cases, each `FAIL: <what>` on failure:
  websecure_vpn_required    echo-vpn on websecure answers only /vpn-required
  builtin_signin_demanded   alice's built-in device without a session: 302 to auth.<d>
  builtin_opens             alice's device + alice's session: echo-vpn opens
  builtin_not_yours         bob's device (host CLI) + alice's session: 403 "this device isn't yours"
  builtin_dns               the people resolver: echo-vpn.<d> A 10.213.0.1, AAAA NODATA, no AD
  tailnet_register          a tailscaled node registered as alice through Keycloak (Playwright)
  tailnet_opens             through the headscale gateway with alice's session: opens
  tailnet_dns               MagicDNS: echo-vpn.<d> → the gateway's tailnet address
  via_builtin               via ["builtin"]: the tailnet device 403, the built-in one opens
  tailnet_local_denied      a node of a local (non-OIDC) Headscale user: never opens
  gateway_claims_builtin    a raw PROXY v2 header claiming a built-in address on the
                            headscale edge port, from the gateway: closed,
                            wg_edge_rejected_total{reason="outside_ranges"} grows
  gateway_wrong_source      a valid PROXY header to the headscale edge port from another
                            portcullis-vpn address: closed, rejected{wrong_gateway} grows
  gateway_wrong_port        from the gateway, every other edge port: nothing listens
  valid_until_expired       the Hub stopped, vpn.json past its valid_until: an open
                            built-in connection closed (closed{expired}), no new one
                            (no handshake; a tailnet request rejected{expired})
  builtin_revoked           bob's device revoked: an already-open connection through the
                            edge closed (closed{builtin,revoked}), its handshake fails
                            within 5 s (+ one 3 s probe)
  tailnet_node_deleted      alice's node deleted in Headscale: an already-open connection
                            through the gateway closed (closed{headscale,revoked}),
                            denied within refresh + 10 s
  gateway_stopped           the gateway down: only tailnet devices fail
  identity_hook_broken      the API key cleared: tailnet denied once stale, the built-in unaffected
  wg_stopped                wg down: echo-vpn unreachable on both paths, no internet fallback
  server_mode               vpn mode server --force: on websecure only the public set
                            answers; vpn mode apps with wg stopped restores everything

  break_glass_hub_down      vpn mode admin, the Hub stopped (its policy still admin),
                            vpn mode apps: carol (lldap_admin) reaches Keycloak's console
                            on websecure; group-gate warns about the stale policy

Environment: E2E_DOMAIN, HUB_IP, E2E_HUB_SECRET, E2E_CAROL_INVITE, E2E_ALICE_INVITE,
E2E_BOB_INVITE, E2E_VPN_CLIENT (built), TS_IMG, PY_IMG, CURL_IMG, ALPINE,
E2E_ARTIFACTS. Keys, configs and cookies live in a 0700 temp directory,
never in artifacts or the log; setup links are masked; no Playwright traces.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e_login as base  # noqa: E402  (passkey_flow, Authenticator, shot)
import pagecheck  # noqa: E402  (check_page: the VPN only page)
import scenarios  # noqa: E402  (E2E_SCENARIOS: single-scenario reruns)

DOMAIN = os.environ["E2E_DOMAIN"]
PORTAL = f"https://{DOMAIN}/"
AUTH = f"https://auth.{DOMAIN}"
REALM = f"{AUTH}/realms/portcullis"
PEOPLE = f"https://people.{DOMAIN}"
ECHO = f"echo-vpn.{DOMAIN}"
HS = "headscale"
HS_HOST = f"vpn.{DOMAIN}"
HUB_API = f"http://{os.environ['HUB_IP']}:8888"
CA = "certs/ca-chain.crt"
VPN_CLIENT = os.environ["E2E_VPN_CLIENT"]
TS_IMG, PY_IMG, CURL_IMG = os.environ["TS_IMG"], os.environ["PY_IMG"], os.environ["CURL_IMG"]
REQUIRED = "This app is only reachable over a Portcullis VPN"
NOT_YOURS = "this device isn't yours; sign in on your own device"
TMP = tempfile.mkdtemp(prefix="e2e-vpn-")
os.chmod(TMP, 0o700)
results: list[tuple[str, bool, str]] = []
state: dict = {}


def redact(text: str) -> str:
    text = re.sub(r"(/invite/)[A-Za-z0-9_-]+", r"\1<redacted>", text)
    return re.sub(r"(PrivateKey = )\S+", r"\1<redacted>", text)


def check(name: str, fn) -> None:
    if scenarios.skip(name):  # E2E_SCENARIOS (tests/e2e/scenarios.py)
        return
    try:
        fn()
        results.append((name, True, ""))
        print(f"PASS: {name}", flush=True)
    except Exception as e:  # noqa: BLE001
        results.append((name, False, redact(f"{type(e).__name__}: {e}")))
        print(redact(f"FAIL: {name}: {e}"), flush=True)
        print(redact(traceback.format_exc()), flush=True)


def needs(*keys: str) -> None:
    missing = [k for k in keys if k not in state]
    assert not missing, f"needs {', '.join(missing)} (an earlier case failed)"


def until(what: str, fn, seconds: float, every: float = 3):
    deadline, last = time.time() + seconds, None
    while True:
        try:
            got = fn()
            if got:
                return got
            last = got
        except Exception as e:  # noqa: BLE001
            last = f"{type(e).__name__}: {e}"
        if time.time() > deadline:
            raise AssertionError(f"{what}: not within {seconds:.0f} s (last: {redact(str(last))[:600]})")
        time.sleep(every)


def sh(*cmd: str, stdin: str | None = None, timeout: float = 120) -> tuple[int, str]:
    p = subprocess.run(list(cmd), input=stdin, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def mask(value: str) -> None:
    if value:
        print(f"::add-mask::{value}", flush=True)


def secret_file(name: str, text: str) -> str:
    path = os.path.join(TMP, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    return path


# ── the Hub's admin API, as Traefik calls it ──

def hub(method: str, path: str, body=None, timeout: float = 300):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(HUB_API + path, data=data, method=method, headers={
        "X-Portcullis-Proxy-Secret": os.environ["E2E_HUB_SECRET"], "X-Forwarded-User": "admin",
        "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            code, raw = r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        code, raw = e.code, e.read().decode()
    try:
        return code, json.loads(raw) if raw else ""
    except ValueError:
        return code, raw


def hub_ok(method: str, path: str, body=None):
    code, out = hub(method, path, body)
    # 204: a change with no body (e.g. PUT …/reach).
    assert code in (200, 201, 202, 204), f"{method} {path}: HTTP {code} {str(out)[:400]}"
    return out


def last_op_id(inst: str) -> str | None:
    """The op_id of instance inst's current op record (None: no op yet)."""
    code, rec = hub("GET", f"/api/instances/{inst}/op")
    return rec.get("op_id") if code == 200 and isinstance(rec, dict) else None


def interfaces() -> str:
    """The runner's interfaces and their addresses (what Chromium's
    network-change notifier watches through netlink)."""
    out = sh("ip", "-o", "addr", "show", timeout=10)[1]
    return "\n".join(sorted(" ".join(ln.split()[1:4]) for ln in out.splitlines()))


def network_settled(quiet: float = 5, limit: float = 60) -> None:
    """Wait until no interface or address appeared or went for `quiet`
    seconds: a compose network made (a Linux bridge with an address) or
    a container attached (a veth) makes Chromium abort every request in
    flight with net::ERR_NETWORK_CHANGED."""
    deadline, last, since = time.time() + limit, interfaces(), time.time()
    while time.time() < deadline:
        time.sleep(1)
        now = interfaces()
        if now != last:
            last, since = now, time.time()
        elif time.time() - since >= quiet:
            return
    raise AssertionError(f"the runner's network still changed after {limit:.0f} s")


def set_reach(via: list) -> None:
    """PUT …/reach, then wait for what it owes. The Hub answers 204 at
    once and queues a restart that recreates echo-vpn (its compose
    network destroyed and made again, the containers attached anew):
    the restart's op record ended ok, then the runner's network quiet,
    so no later step (a browser navigation above all) runs while the
    app's network is being rebuilt."""
    before = last_op_id("echo-vpn")
    hub_ok("PUT", "/api/instances/echo-vpn/reach", {"mode": "vpn", "via": via, "public_links": False})

    def restarted():
        code, rec = hub("GET", "/api/instances/echo-vpn/op")
        if code == 200 and isinstance(rec, dict) and rec.get("op_id") not in (None, before) and not rec.get("running"):
            return rec
        return None
    rec = until(f"echo-vpn's restart after reach via {via}", restarted, 300, every=1)
    assert rec.get("op") == "restart" and rec.get("ok") is True, \
        f"echo-vpn after reach via {via}: op {rec.get('op')} ok={rec.get('ok')} {str(rec.get('error'))[:300]}"
    network_settled()


def provider(pid: str) -> dict:
    return next((p for p in hub_ok("GET", "/api/vpn").get("providers", []) if p.get("id") == pid), {})


# ── requests: websecure (the runner), the built-in tunnel, the tailnet ──

def web(host: str, path: str = "/", cookie_file: str | None = None) -> tuple[int, str]:
    args = ["curl", "-s", "-o", "-", "-w", "\n%{http_code}", "--max-time", "20", "--cacert", CA,
            "--resolve", f"{host}:443:127.0.0.1", f"https://{host}{path}"]
    if cookie_file:
        args[1:1] = ["-H", f"@{cookie_file}"]
    rc, out = sh(*args)
    body, _, code = out.rpartition("\n")
    return int(code) if code.isdigit() else 0, body


def tunnel(conf: str, host: str = ECHO, path: str = "/", cookie_file: str | None = None, wait: str = "20s") -> dict:
    args = [VPN_CLIENT, "--endpoint", "127.0.0.1:51820", "--wait-handshake", wait, "--ca-file", CA,
            "--resolve", f"{host}:443:10.213.0.1", "--get", f"https://{host}{path}"]
    if cookie_file:
        args += ["--header-file", cookie_file]
    with open(conf) as f:
        p = subprocess.run(args, stdin=f, capture_output=True, text=True, timeout=120)
    try:
        doc = json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        doc = {"error": f"no JSON (exit {p.returncode}): {p.stderr[-300:]}"}
    doc["rc"] = p.returncode
    return doc


def tunnel_dns(conf: str, name: str, typ: str) -> dict:
    with open(conf) as f:
        p = subprocess.run([VPN_CLIENT, "--endpoint", "127.0.0.1:51820", "--dns", name, "--type", typ],
                           stdin=f, capture_output=True, text=True, timeout=60)
    return json.loads(p.stdout.strip().splitlines()[-1])


def edge_metric(kind: str, prov: str, reason: str | None = None) -> float:
    """wg_edge_<kind>_total{provider[,reason]} from wg's metrics (their own
    network, portcullis-metrics-wg)."""
    out = sh("docker", "run", "--rm", "--network", "portcullis_portcullis-metrics-wg", CURL_IMG, "-s",
             "http://wg-metrics:9100/metrics")[1]
    labels = f'provider="{prov}"' + (f',reason="{reason}"' if reason else "")
    m = re.search(r"wg_edge_%s_total\{%s\} (\d+)" % (kind, re.escape(labels)), out)
    return float(m.group(1)) if m else 0.0


def tunnel_hold(conf: str, hold: str = "60s") -> subprocess.Popen:
    """A built-in connection through the edge held open after one request
    (vpn-client --hold): the JSON reports whether and when it was closed."""
    f = open(conf)
    return subprocess.Popen([VPN_CLIENT, "--endpoint", "127.0.0.1:51820", "--ca-file", CA, "--resolve",
                             f"{ECHO}:443:10.213.0.1", "--get", f"https://{ECHO}/", "--hold", hold],
                            stdin=f, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


TS_HOLD = r"""
import json, socket, ssl, struct, sys, time
host, ip, hold = sys.argv[1], sys.argv[2], float(sys.argv[3])
s = socket.create_connection(("127.0.0.1", 1055), 10)
s.sendall(b"\x05\x01\x00"); assert s.recv(2) == b"\x05\x00"
s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", 443))
r = s.recv(4); assert r[1] == 0, r
s.recv({1: 6, 4: 18}[r[3]] if r[3] in (1, 4) else s.recv(1)[0] + 2)
ctx = ssl.create_default_context(cafile="/ca.pem")
t = ctx.wrap_socket(s, server_hostname=host)
t.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n".encode())
buf = b""
while b"\r\n\r\n" not in buf:
    buf += t.recv(4096)
head, _, body = buf.partition(b"\r\n\r\n")
status = int(head.split()[1])
n = next((int(l.split(b":")[1]) for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")), 0)
while len(body) < n:
    body += t.recv(4096)
print("HELD", flush=True)
t.settimeout(hold)
t0, closed = time.time(), False
try:
    closed = t.recv(1) == b""
except (socket.timeout, TimeoutError):
    closed = False
except OSError:
    closed = True
print(json.dumps({"status": status, "closed": closed, "held_s": time.time() - t0}), flush=True)
"""


def ts_hold(node: str, hold: int = 60) -> subprocess.Popen:
    """The same through node's tailscaled (SOCKS5) and the gateway."""
    return subprocess.Popen(["docker", "run", "--rm", "-i", "--network", f"container:ts-{node}", "-v",
                             f"{os.path.abspath(CA)}:/ca.pem:ro", PY_IMG, "python3", "-c", TS_HOLD, ECHO, ts_ip(node), str(hold)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def held_result(p: subprocess.Popen, timeout: float) -> dict:
    out, err = p.communicate(timeout=timeout)
    for line in reversed(out.strip().splitlines()):
        if line.startswith("{"):
            return json.loads(line)
    return {"error": f"exit {p.returncode}: {(out + err)[-300:]}"}


PROXY_PROBE = ("import socket,struct,sys\n"
               "port,src=int(sys.argv[1]),sys.argv[2]\n"
               "s=socket.create_connection(('172.31.254.3',port),5)\n"
               "sig=b'\\r\\n\\r\\n\\x00\\r\\nQUIT\\n'\n"
               "addr=socket.inet_aton(src)+socket.inet_aton('172.31.254.3')+struct.pack('!HH',40000,port)\n"
               "s.sendall(sig+bytes([0x21,0x11])+struct.pack('!H',len(addr))+addr+b'GET / HTTP/1.0\\r\\n\\r\\n')\n"
               "s.settimeout(5)\n"
               "print(len(s.recv(100)))\n")


def hs_edge_port() -> int:
    vpn_json = sh("docker", "run", "--rm", "-v", "portcullis_vpn_doc:/d:ro", os.environ["ALPINE"], "cat", "/d/vpn.json")[1]
    return next(x["edge_port"] for x in json.loads(vpn_json)["providers"] if x["id"] == HS)


TAILNET_IP_RE = re.compile(r"\b100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.\d{1,3}\.\d{1,3}\b")


def ts_ip(node: str, host: str = ECHO) -> str:
    """host's tailnet address as node's MagicDNS answers it (the vpn-dns
    hook's extra records → the gateway). tailscaled's SOCKS5 can't be left
    to resolve it: with --accept-dns=false its dialer knows node names only
    and falls back to the container's resolver (the runner's /etc/hosts:
    127.0.0.1)."""
    rc, out = sh("docker", "exec", f"ts-{node}", "tailscale", "--socket=/tmp/ts.sock", "dns", "query", host)
    # Never quad-100 (MagicDNS's own resolver address) if it is printed.
    ips = [x for x in TAILNET_IP_RE.findall(out) if x != "100.100.100.100"] if rc == 0 else []
    assert ips, f"MagicDNS for {host} on ts-{node}: {out[-300:]}"
    return ips[0]


def ts_get(node: str, host: str = ECHO, path: str = "/", cookie_file: str | None = None) -> tuple[int, str]:
    """A request through node's tailscaled (its SOCKS5 proxy, in its netns)
    to the tailnet address MagicDNS gives host (ts_ip); TLS and Host stay
    host. The session cookie goes on curl's stdin (-H @-): the curl image
    runs as a non-root user that can't read the 0600 cookie file, and a
    cookie is a secret (never argv). (0, why) when MagicDNS has no address
    (no tailnet: e.g. the node was deleted)."""
    try:
        ip = ts_ip(node, host)
    except AssertionError as e:
        return 0, f"no tailnet address: {e}"
    stdin, hdr = None, []
    if cookie_file:
        with open(cookie_file) as f:
            stdin = f.read()
        hdr = ["-H", "@-"]
    rc, out = sh("docker", "run", "--rm", "-i", "--network", f"container:ts-{node}", "-v", f"{os.path.abspath(CA)}:/ca.pem:ro",
                 CURL_IMG, "-s", "-o", "-", "-w", "\n%{http_code}", "--max-time", "20", "--socks5", "127.0.0.1:1055",
                 "--resolve", f"{host}:443:{ip}", "--cacert", "/ca.pem", *hdr, f"https://{host}{path}",
                 stdin=stdin if stdin is not None else "", timeout=60)
    body, _, code = out.rpartition("\n")
    return int(code) if code.isdigit() else 0, body


def opens(code: int, body: str) -> bool:
    return code == 200 and "Hostname:" in body


def cookie_header(ctx) -> str:
    """The browser's Portcullis cookies as one Cookie header line (a file
    in TMP; a session secret)."""
    cs = [c for c in ctx.cookies() if c["domain"].lstrip(".").endswith(DOMAIN)]
    assert cs, "no Portcullis cookie in the browser"
    return "Cookie: " + "; ".join(f"{c['name']}={c['value']}" for c in cs) + "\n"


# ── the built-in devices ──

def keypair() -> tuple[str, str]:
    k = X25519PrivateKey.generate()
    priv = base64.b64encode(k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                            serialization.NoEncryption())).decode()
    pub = base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    return priv, pub


def wg_conf(priv: str, cfg: dict) -> str:
    return (f"[Interface]\nPrivateKey = {priv}\nAddress = {cfg['address']}/32\nDNS = {cfg['dns']}\nMTU = {cfg['mtu']}\n\n"
            f"[Peer]\nPublicKey = {cfg['server_public_key']}\nEndpoint = {cfg['endpoint']}\n"
            f"AllowedIPs = {cfg['allowed_ips']}\nPersistentKeepalive = 25\n")


def goto(page: Page, url: str) -> None:
    """page.goto, retried on Chromium's net::ERR_NETWORK_CHANGED (a
    container start or network attach on the runner aborts in-flight
    requests). Only for repeatable navigations: setup links are spent
    before any app container starts (the setup step waits for a quiet
    engine)."""
    for i in range(3):
        try:
            page.goto(url, wait_until="domcontentloaded")
            if not page.url.startswith("chrome-error://"):
                return
        except Exception as e:  # noqa: BLE001
            if "ERR_NETWORK_CHANGED" not in str(e) or i == 2:
                raise
        page.wait_for_timeout(2000)
    raise AssertionError(f"{url.split('?')[0]}: still a Chromium error page")


def fresh_proof(page: Page, label: str, redirect_uri: str) -> dict:
    """The /vpn/ page's fresh-auth popup flow (contract §5.1): prompt=login,
    max_age=0, PKCE S256 on the fresh-auth client; the proof it posts."""
    seen: list[str] = []
    page.on("request", lambda r: seen.append(r.url) if r.url.startswith(redirect_uri + "?") else None)
    verifier, nonce = secrets.token_urlsafe(48), secrets.token_urlsafe(16)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = {"client_id": "portcullis-fresh-auth", "response_type": "code", "scope": "openid", "redirect_uri": redirect_uri,
         "state": secrets.token_urlsafe(12), "nonce": nonce, "code_challenge": challenge,
         "code_challenge_method": "S256", "prompt": "login", "max_age": "0"}
    goto(page, f"{REALM}/protocol/openid-connect/auth?" + urllib.parse.urlencode(q))
    deadline = time.time() + 60
    while time.time() < deadline:
        for u in seen:
            code = urllib.parse.parse_qs(urllib.parse.urlsplit(u).query).get("code")
            if code:
                return {"code": code[0], "code_verifier": verifier, "nonce": nonce}
        if page.url.startswith(AUTH) and page.locator("#authenticateWebAuthnButton").is_visible():
            page.click("#authenticateWebAuthnButton")
        page.wait_for_timeout(700)
    base.shot(page, f"{label}-fresh-timeout")
    raise AssertionError(f"{label}: no fresh-auth code (stuck at {page.url.split('?')[0]})")


def main() -> int:
    with sync_playwright() as pw_:
        browser = pw_.chromium.launch(args=["--disable-features=WebAuthenticationConditionalUI"])

        def new_context():
            ctx = browser.new_context()
            ctx.set_default_timeout(30_000)
            ctx.on("page", lambda p: p.on("dialog", lambda d: d.accept(d.default_value)))
            return ctx

        # ── sessions: alice and bob from their setup links ──
        sessions = {}
        for who in ("alice", "bob", "carol"):
            def signs_in(who=who):
                ctx = new_context()
                page = ctx.new_page()
                key = base.Authenticator(page)
                base.setup_link_signin(page, os.environ[f"E2E_{who.upper()}_INVITE"], who=who,
                                       mint=lambda: base.mint_setup_link(who, "portal"),
                                       until=PORTAL, label=f"vpn-{who}", expect_stepups=1)
                sessions[who] = (ctx, page, key)
                state[f"{who}_cookie"] = secret_file(f"{who}.cookie", cookie_header(ctx))
            check(f"{who} signs in from a setup link", signs_in)

        # ── the built-in devices: alice through /vpn/ (fresh auth), bob through the host CLI ──
        def alice_device():
            needs("alice_cookie")
            _, page, _ = sessions["alice"]
            proof = fresh_proof(page, "alice-vpn", PEOPLE + "/vpn/")
            priv, pub = keypair()
            r = page.request.fetch(PEOPLE + "/vpn/api/devices", method="POST", max_redirects=0,
                                   data=json.dumps(dict(proof, name="laptop", public_key=pub)),
                                   headers={"Content-Type": "application/json"})
            assert r.status == 201, f"POST /vpn/api/devices: HTTP {r.status} {r.text()[:300]}"
            cfg = r.json()
            assert cfg["allowed_ips"] == "10.213.0.1/32" and cfg["dns"] == "10.213.0.1" and cfg["mtu"] == 1280, cfg
            assert "private" not in json.dumps(cfg).lower(), "the Hub answered key material"
            state["alice_conf"] = secret_file("alice.conf", wg_conf(priv, cfg))
            state["alice_ip"] = cfg["address"]
        check("alice's built-in device through people.<d>/vpn/ (fresh sign-in, the public key only)", alice_device)

        def bob_device():
            rc, out = sh("./portcullis", "vpn", "add-device", "bob", "laptop", timeout=120)
            assert rc == 0, f"vpn add-device bob: exit {rc} {redact(out)[-400:]}"
            conf = "\n".join(re.findall(r"^(?:\[Interface\]|\[Peer\]|[A-Za-z]+ = .*)$", out, re.M)) + "\n"
            m = re.search(r"^PrivateKey = (\S+)$", conf, re.M)
            assert m, "no config printed"
            mask(m.group(1))
            assert "AllowedIPs = 10.213.0.1/32" in conf, "no AllowedIPs = 10.213.0.1/32"
            state["bob_conf"] = secret_file("bob.conf", conf)
            code, devs = hub("GET", "/api/vpn/devices?user=bob")
            assert code == 200, f"GET /api/vpn/devices?user=bob: {code}"
            state["bob_device"] = next(d["id"] for d in devs if d.get("provider") == "builtin")
        check("bob's built-in device through ./portcullis vpn add-device (config + QR on stdout only)", bob_device)

        def websecure_vpn_required():
            set_reach(["*"])
            until("echo-vpn on websecure → /vpn-required", lambda: (lambda c, b: c == 403 and REQUIRED in b)(*web(ECHO)), 120)
            code, body = web(ECHO, cookie_file=state.get("alice_cookie"))
            assert code == 403 and REQUIRED in body, f"with alice's session: {code} {body[:200]}"
            # The page in alice's browser (her existing session, a new tab):
            # the gate's static page rules (pagecheck, gate=True), the
            # listener on before the load so its console is all recorded.
            if "alice" in sessions:
                page = sessions["alice"][0].new_page()
                try:
                    pagecheck._install_console_listener(page)
                    resp = page.goto(f"https://{ECHO}/", wait_until="domcontentloaded")
                    assert resp and resp.status == 403 and REQUIRED in page.inner_text("body"), \
                        f"echo-vpn in alice's browser: HTTP {resp and resp.status}"
                    pagecheck.check_page(page, "gate-vpn-required", gate=True, expect_status=403)
                finally:
                    page.close()
            state["vpn_only"] = True
        check("websecure_vpn_required: echo-vpn on websecure answers only /vpn-required", websecure_vpn_required)

        def builtin_signin_demanded():
            needs("alice_conf", "vpn_only")
            r = until("a tunnel answer", lambda: (lambda d: d if d.get("status") else None)(tunnel(state["alice_conf"])), 60)
            assert r["status"] in (302, 303) and r.get("location", "").startswith(AUTH + "/"), \
                f"without a session: {r.get('status')} {r.get('location', '')[:120]}"
        check("builtin_signin_demanded: through the tunnel, sign-in is still demanded (302 to auth.<d>)", builtin_signin_demanded)

        def builtin_opens():
            needs("alice_conf", "alice_cookie", "vpn_only")
            r = until("echo-vpn opens", lambda: (lambda d: d if d.get("status") == 200 else None)(
                tunnel(state["alice_conf"], cookie_file=state["alice_cookie"])), 60)
            assert "Hostname:" in r["body"], r["body"][:200]
            assert state["alice_ip"] in r["body"], "the app doesn't see the device's tunnel address (X-Forwarded-For / X-Real-Ip)"
        check("builtin_opens: alice's device + alice's session opens echo-vpn", builtin_opens)

        def builtin_not_yours():
            needs("bob_conf", "alice_cookie", "vpn_only")
            r = tunnel(state["bob_conf"], cookie_file=state["alice_cookie"])
            # The page HTML-escapes its text (isn&#x27;t): compare the text.
            page_text = html.unescape(re.sub(r"<[^>]+>", " ", r.get("body", "")))
            assert r.get("status") == 403 and NOT_YOURS in page_text, f"{r.get('status')} {page_text[-300:]}"
            assert "bob" not in page_text and "alice" not in page_text, "the page names a person"
        check("builtin_not_yours: bob's device with alice's session → 403 \"this device isn't yours\"", builtin_not_yours)

        def builtin_dns():
            needs("alice_conf")
            a = tunnel_dns(state["alice_conf"], ECHO, "A")
            assert a.get("rcode") == "NOERROR" and any(x.endswith("IN A 10.213.0.1") for x in a.get("answers", [])), a
            assert not a.get("ad"), "AD on a rewritten answer"
            aaaa = tunnel_dns(state["alice_conf"], ECHO, "AAAA")
            assert aaaa.get("rcode") == "NOERROR" and not [x for x in aaaa.get("answers", []) if " IN AAAA " in x], aaaa
        check("builtin_dns: the built-in resolver answers echo-vpn.<d> A 10.213.0.1 and AAAA NODATA", builtin_dns)

        # ── the tailnet (headscale, wired as a provider) ──
        def headscale_wired():
            until("headscale wired and fresh", lambda: (lambda p: p.get("wired") and not p.get("stale"))(provider(HS)), 240)
            state["hs_wired"] = True
        check("headscale is wired as a VPN provider and its map is fresh", headscale_wired)

        def ts_node(node: str):
            ca_bundle = os.path.join(TMP, "ts-ca.pem")
            if not os.path.exists(ca_bundle):
                with open(ca_bundle, "w") as out:
                    for p in ("/etc/ssl/certs/ca-certificates.crt", CA):
                        with open(p) as f:
                            out.write(f.read())
            sh("docker", "rm", "-f", f"ts-{node}")
            rc, out = sh("docker", "run", "-d", "--name", f"ts-{node}", "--add-host", f"{HS_HOST}:host-gateway",
                         "-v", f"{ca_bundle}:/etc/ssl/certs/ca-certificates.crt:ro", "--cap-drop", "ALL",
                         "--security-opt", "no-new-privileges:true", "--entrypoint", "tailscaled", TS_IMG,
                         "--tun=userspace-networking", "--state=mem:", "--socket=/tmp/ts.sock",
                         "--socks5-server=127.0.0.1:1055", "--no-logs-no-support")
            assert rc == 0, f"tailscaled {node}: {out[-300:]}"

        def tailnet_register():
            needs("hs_wired", "alice_cookie")
            ts_node("alice")
            sh("docker", "exec", "-d", "ts-alice", "sh", "-c",
               f"tailscale --socket=/tmp/ts.sock up --login-server=https://{HS_HOST} --hostname=alice-laptop "
               f"--accept-dns=false > /tmp/up.log 2>&1")
            url = until("a registration URL", lambda: (lambda o: (re.search(r"https://\S+/register/\S+", o) or [None])[0])(
                sh("docker", "exec", "ts-alice", "cat", "/tmp/up.log")[1]), 60)
            _, page, _ = sessions["alice"]
            goto(page, url)

            def registered():
                # Keycloak may ask alice's passkey again for headscale's
                # client (its sign-in template): the virtual authenticator answers.
                if page.url.startswith(AUTH) and page.locator("#authenticateWebAuthnButton").is_visible():
                    page.click("#authenticateWebAuthnButton")
                # Headscale >= 0.29 asks the signed-in person to confirm the
                # node ("Confirm node registration", "Registered to alice").
                if page.url.startswith(f"https://{HS_HOST}/register/confirm/"):
                    btn = page.get_by_role("button", name="Confirm registration")
                    if not btn.count():
                        btn = page.get_by_text("Confirm registration", exact=True)
                    if btn.count() and btn.first.is_visible():
                        btn.first.click()
                        page.wait_for_load_state("domcontentloaded")
                st = sh("docker", "exec", "ts-alice", "tailscale", "--socket=/tmp/ts.sock", "status", "--json")[1]
                return '"Online": true' in st or 'BackendState": "Running' in st
            try:
                until("alice's node registered", registered, 120)
            except AssertionError:
                # Where it stopped: the browser (page, text), tailscaled, headscale.
                base.shot(page, "tailnet-register")
                print(f"    browser at {page.url.split('?')[0]}: {page.inner_text('body')[:600]!r}", flush=True)
                print("    tailscale up: " + redact(sh("docker", "exec", "ts-alice", "cat", "/tmp/up.log")[1])[-800:], flush=True)
                print("    headscale: " + redact(sh("docker", "logs", "--tail", "40", f"portcullis-{HS}-headscale-1")[1])[-2500:], flush=True)
                raise
            state["ts_alice"] = True
        check("tailnet_register: a userspace tailscaled node registered as alice through Keycloak", tailnet_register)

        def tailnet_diag(label: str) -> None:
            """The tailnet data path hop by hop, into the artifacts: alice's
            tailscaled and the gateway (status, serve config, ping, netcheck,
            container state and env PORTCULLIS_VPN_EDGE), wg's edge metrics
            for the provider and its vpn.json section. No secret is in any
            of them (node keys are public, no auth key is printed)."""
            gw = f"portcullis-{HS}-gateway-1"
            gsock, asock = "--socket=/tmp/tailscaled.sock", "--socket=/tmp/ts.sock"
            out = []

            def add(title, *cmd, timeout=60):
                rc, o = sh(*cmd, timeout=timeout)
                out.append(f"## {title} (exit {rc})\n{redact(o)[-6000:]}\n")
            add("gateway: container state", "docker", "inspect", "-f",
                "{{.State.Status}} exit={{.State.ExitCode}} restarts={{.RestartCount}} started={{.State.StartedAt}} "
                "{{range .Config.Env}}{{if eq (index (split . \"=\") 0) \"PORTCULLIS_VPN_EDGE\"}}{{.}}{{end}}{{end}}", gw)
            add("gateway: tailscale status", "docker", "exec", gw, "tailscale", gsock, "status")
            add("gateway: tailscale serve status", "docker", "exec", gw, "tailscale", gsock, "serve", "status", "--json")
            add("gateway: netcheck", "docker", "exec", gw, "tailscale", gsock, "netcheck", timeout=90)
            add("gateway: log", "docker", "logs", "--tail", "80", gw)
            add("alice: tailscale status", "docker", "exec", "ts-alice", "tailscale", asock, "status")
            add("alice: netcheck", "docker", "exec", "ts-alice", "tailscale", asock, "netcheck", timeout=90)
            add("alice: ping the gateway", "docker", "exec", "ts-alice", "tailscale", asock, "ping", "--c", "3",
                "--timeout", "5s", "portcullis-gateway", timeout=60)
            add("alice: log", "docker", "logs", "--tail", "80", "ts-alice")
            add("wg: edge metrics", "sh", "-c",
                "docker run --rm --network portcullis_portcullis-metrics-wg %s -s http://wg-metrics:9100/metrics | grep -E '^wg_edge_.*provider=\"%s\"' || true"
                % (CURL_IMG, HS))
            rc, vj = sh("docker", "run", "--rm", "-v", "portcullis_vpn_doc:/d:ro", os.environ["ALPINE"], "cat", "/d/vpn.json")
            try:
                d = json.loads(vj)
                sect = {"valid_until": d.get("valid_until"), "provider": [p for p in d["providers"] if p["id"] == HS],
                        "devices": [x for x in d["devices"] if x["provider"] == HS]}
                out.append("## vpn.json: the tailnet provider\n" + json.dumps(sect, indent=1) + "\n")
            except (ValueError, KeyError) as e:
                out.append(f"## vpn.json unreadable: {e}\n")
            text = "\n".join(out)
            os.makedirs(base.ART, exist_ok=True)
            with open(os.path.join(base.ART, f"tailnet-diag-{label}.txt"), "w") as f:
                f.write(text)
            print(f"    tailnet diagnostics ({label}): e2e-artifacts/tailnet-diag-{label}.txt", flush=True)
            print(text[:4000], flush=True)

        def tailnet_opens():
            needs("ts_alice", "vpn_only")
            try:
                until("echo-vpn through the tailnet", lambda: opens(*ts_get("alice", cookie_file=state["alice_cookie"])), 150)
            except AssertionError:
                tailnet_diag("opens")
                raise
        check("tailnet_opens: through the headscale gateway with alice's session, echo-vpn opens", tailnet_opens)

        def tailnet_dns():
            needs("ts_alice")
            rc, out = sh("docker", "exec", "ts-alice", "tailscale", "--socket=/tmp/ts.sock", "dns", "query", ECHO)
            assert rc == 0 and re.search(r"100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.\d+\.\d+", out), \
                f"MagicDNS for {ECHO}: {out[-300:]}"
        check("tailnet_dns: MagicDNS resolves echo-vpn.<d> to the gateway's tailnet address", tailnet_dns)

        def via_builtin():
            needs("ts_alice", "alice_conf", "vpn_only")
            set_reach(["builtin"])
            try:
                until("the tailnet refused under via builtin", lambda: ts_get("alice", cookie_file=state["alice_cookie"])[0] == 403, 120)
                # The reach change recreates the app: the built-in opens once
                # it's back (no single-shot request during the restart).
                until("the built-in under via builtin", lambda: tunnel(state["alice_conf"], cookie_file=state["alice_cookie"]).get("status") == 200, 60)
            finally:
                set_reach(["*"])
            until("the tailnet back under via *", lambda: opens(*ts_get("alice", cookie_file=state["alice_cookie"])), 120)
        check("via_builtin: via [\"builtin\"] refuses the tailnet device (403), the built-in opens", via_builtin)

        def tailnet_local_denied():
            needs("hs_wired", "alice_cookie")
            hs = f"portcullis-{HS}-headscale-1"
            sh("docker", "exec", hs, "headscale", "users", "create", "ci-local")
            rc, out = sh("docker", "exec", hs, "headscale", "users", "list", "-o", "json")
            uid = next(u["id"] for u in json.loads(out) if u.get("name") == "ci-local")
            # JSON on stdout only: in text mode the CLI checks GitHub for a
            # newer release and logs the notice on stderr, which sh() appends
            # after the key (a stray juanfont/headscale tag made it fire).
            p = subprocess.run(["docker", "exec", hs, "headscale", "preauthkeys", "create", "--user", str(uid), "--expiration", "1h", "-o", "json"],
                               capture_output=True, text=True, timeout=60)
            assert p.returncode == 0, f"headscale preauthkeys create failed: {p.stderr[-300:]}"
            key = json.loads(p.stdout)["key"]
            mask(key)
            ts_node("local")
            rc, out = sh("docker", "exec", "ts-local", "tailscale", "--socket=/tmp/ts.sock", "up", f"--login-server=https://{HS_HOST}",
                         "--hostname=local-node", "--accept-dns=false", "--authkey", key, timeout=120)  # secret-argv-ok (CI-only node key)
            assert rc == 0, f"tailscale up (pre-auth key): {out[-300:]}"
            time.sleep(20)  # one refresh: the node is known to Headscale, never to Portcullis
            code, body = ts_get("local", cookie_file=state["alice_cookie"])
            assert not opens(code, body), f"a local Headscale user's node opened echo-vpn ({code})"
        check("tailnet_local_denied: a node of a local (non-OIDC) Headscale user never opens", tailnet_local_denied)

        def gateway_claims_builtin():
            needs("hs_wired")
            p = provider(HS)
            port = 9001 + int(p.get("slot", 0)) if "slot" in p else None
            if port is None:
                vpn_json = sh("docker", "run", "--rm", "-v", "portcullis_vpn_doc:/d:ro", os.environ["ALPINE"], "cat", "/d/vpn.json")[1]
                port = next(x["edge_port"] for x in json.loads(vpn_json)["providers"] if x["id"] == HS)

            def rejected() -> float:
                out = sh("docker", "run", "--rm", "--network", "portcullis_portcullis-metrics-wg", CURL_IMG, "-s",
                         "http://wg-metrics:9100/metrics")[1]
                m = re.search(r'wg_edge_rejected_total\{provider="%s",reason="outside_ranges"\} (\d+)' % HS, out)
                return float(m.group(1)) if m else 0.0
            before = rejected()
            gw = f"portcullis-{HS}-gateway-1"
            script = ("import socket,struct,sys\n"
                      "s=socket.create_connection(('172.31.254.3',%d),5)\n"
                      "sig=b'\\r\\n\\r\\n\\x00\\r\\nQUIT\\n'\n"
                      "addr=socket.inet_aton('10.213.0.5')+socket.inet_aton('172.31.254.3')+struct.pack('!HH',40000,%d)\n"
                      "s.sendall(sig+bytes([0x21,0x11])+struct.pack('!H',len(addr))+addr+b'GET / HTTP/1.0\\r\\n\\r\\n')\n"
                      "s.settimeout(5)\n"
                      "print(len(s.recv(100)))\n") % (port, port)
            rc, out = sh("docker", "run", "--rm", "--network", f"container:{gw}", PY_IMG, "python3", "-c", script, timeout=60)
            assert out.strip().endswith("0") or rc != 0, f"the edge answered a claimed built-in address: {out[-200:]}"
            until("outside_ranges counted", lambda: rejected() > before, 30, every=2)
        check("gateway_claims_builtin: a PROXY header claiming a built-in address on the headscale edge port is closed (outside_ranges)",
              gateway_claims_builtin)

        def gateway_wrong_source():
            needs("hs_wired")
            port = hs_edge_port()
            before = edge_metric("rejected", HS, "wrong_gateway")
            # Another container on portcullis-vpn (not the provider's
            # gateway_ip), a well-formed PROXY header for a tailnet address.
            rc, out = sh("docker", "run", "--rm", "--network", "portcullis-vpn", "--ip", "172.31.254.20", PY_IMG,
                         "python3", "-c", PROXY_PROBE, str(port), "100.64.0.7", timeout=60)
            assert out.strip().endswith("0") or rc != 0, f"the edge answered another source: {out[-200:]}"
            until("wrong_gateway counted", lambda: edge_metric("rejected", HS, "wrong_gateway") > before, 30, every=2)
        check("gateway_wrong_source: a PROXY header to the headscale edge port from another portcullis-vpn address is closed (wrong_gateway)",
              gateway_wrong_source)

        def gateway_wrong_port():
            needs("hs_wired")
            port = hs_edge_port()
            gw = f"portcullis-{HS}-gateway-1"
            script = ("import socket\n"
                      "for p in range(9001, 9017):\n"
                      "    if p == %d: continue\n"
                      "    try:\n"
                      "        socket.create_connection(('172.31.254.3', p), 3).close(); print('OPEN', p)\n"
                      "    except OSError: pass\n"
                      "print('DONE')\n") % port
            rc, out = sh("docker", "run", "--rm", "--network", f"container:{gw}", PY_IMG, "python3", "-c", script, timeout=90)
            assert "DONE" in out and "OPEN" not in out, f"from the gateway another edge port answers: {out[-300:]}"
        check("gateway_wrong_port: from the gateway every other edge port is closed (only its own provider's port listens)",
              gateway_wrong_port)

        def valid_until_expired():
            needs("alice_conf")
            vol = ["-v", "portcullis_vpn_doc:/d"]
            rc, mode = sh("docker", "run", "--rm", *vol, os.environ["ALPINE"], "stat", "-c", "%u:%g %a", "/d/vpn.json")
            owner, perm = mode.strip().split()
            orig = sh("docker", "run", "--rm", *vol, os.environ["ALPINE"], "cat", "/d/vpn.json")[1]
            doc = json.loads(orig)
            doc["valid_until"] = "2020-01-01T00:00:00Z"

            def write(text: str) -> None:
                rc, out = sh("docker", "run", "--rm", "-i", *vol, os.environ["ALPINE"], "sh", "-c",
                             f"cat > /d/.vpn.json.ci && chown {owner} /d/.vpn.json.ci && chmod {perm} /d/.vpn.json.ci "
                             "&& mv /d/.vpn.json.ci /d/vpn.json", stdin=text)
                assert rc == 0, f"writing vpn.json: {out[-200:]}"
            before_acc = edge_metric("accepted", "builtin")
            before = edge_metric("closed", "builtin", "expired")
            held = tunnel_hold(state["alice_conf"], "60s")
            until("the held connection admitted", lambda: edge_metric("accepted", "builtin") > before_acc, 40, every=1)
            sh("docker", "stop", "portcullis-hub-1", timeout=120)
            try:
                write(json.dumps(doc))
                until("the open connection closed (expired)", lambda: edge_metric("closed", "builtin", "expired") > before, 20, every=1)
                r = tunnel(state["alice_conf"], wait="5s")
                assert not r.get("status"), f"a new built-in request past valid_until: {r}"
                if "ts_alice" in state:
                    rb = edge_metric("rejected", HS, "expired")
                    ts_get("alice")
                    until("a tailnet request rejected (expired)", lambda: edge_metric("rejected", HS, "expired") > rb, 20, every=2)
            finally:
                write(orig)
                sh("docker", "start", "portcullis-hub-1", timeout=120)
                held_result(held, 90)
            until("the built-in back once vpn.json is valid", lambda: tunnel(state["alice_conf"]).get("status"), 180, every=5)
        check("valid_until_expired: the Hub stopped and vpn.json past valid_until → an open connection closed (expired), "
              "no new one on either path", valid_until_expired)

        def builtin_revoked():
            needs("bob_conf", "bob_device")
            before_acc = edge_metric("accepted", "builtin")
            before = edge_metric("closed", "builtin", "revoked")
            held = tunnel_hold(state["bob_conf"], "60s")
            until("bob's held connection admitted", lambda: edge_metric("accepted", "builtin") > before_acc, 40, every=1)
            rc, out = sh("./portcullis", "vpn", "revoke", state["bob_device"])
            assert rc == 0, f"vpn revoke: {out[-300:]}"
            t0 = time.time()
            # The edge closes the already-open connection (its FIN can't
            # reach a client whose peer is gone: the counter is the proof).
            until("bob's open connection closed (revoked)", lambda: edge_metric("closed", "builtin", "revoked") > before, 20, every=1)
            until("bob's handshake refused", lambda: not tunnel(state["bob_conf"], wait="3s").get("handshake"), 15, every=1)
            # 5 s (the brief) + one 3 s handshake probe of slack.
            assert time.time() - t0 <= 8, f"took {time.time() - t0:.0f} s"
            held_result(held, 90)
        check("builtin_revoked: a revoked built-in device's open connection is closed (closed{revoked}) and its handshake "
              "fails within 5 s", builtin_revoked)

        def tailnet_node_deleted():
            needs("ts_alice")
            hs = f"portcullis-{HS}-headscale-1"
            nodes = json.loads(sh("docker", "exec", hs, "headscale", "nodes", "list", "-o", "json")[1])
            nid = next(n["id"] for n in nodes if n.get("given_name", n.get("givenName", "")) == "alice-laptop" or n.get("name") == "alice-laptop")
            before = edge_metric("closed", HS, "revoked")
            held = ts_hold("alice", 90)
            first = held.stdout.readline()
            assert first.strip() == "HELD", f"no held tailnet connection: {first!r} {held.stderr.read()[-300:] if held.poll() is not None else ''}"
            t0 = time.time()
            rc, out = sh("docker", "exec", hs, "headscale", "nodes", "delete", "-i", str(nid), "--force")
            assert rc == 0, out[-300:]
            # The already-open connection through the gateway: the edge closes it
            # once the refreshed map drops the node (no WireGuard peer in wg here).
            until("alice's open tailnet connection closed (revoked)", lambda: edge_metric("closed", HS, "revoked") > before,
                  25 + 15, every=2)
            t_closed = time.time() - t0
            # Contract §3.3: within refresh (15 s) + 10 s; + 5 s for this poll
            # (every 2 s, each a metrics fetch in a container).
            assert t_closed <= 25 + 5, f"closed after {t_closed:.0f} s (refresh 15 s + 10 s)"
            until("alice's deleted node denied", lambda: not opens(*ts_get("alice", cookie_file=state["alice_cookie"])), 40, every=2)
            t_denied = time.time() - t0
            print(f"    closed after {t_closed:.0f} s, a new request denied after {t_denied:.0f} s", flush=True)
            assert t_denied <= 25 + 5 + 20, f"took {t_denied:.0f} s (refresh 15 s + 10 s, + one 20 s probe)"
            # Only now the held client: its FIN can't come back over a
            # tailnet that dropped the node, so it would sit out its whole
            # hold; it is stopped, never waited for inside the measured time.
            held.terminate()
            try:
                r = held_result(held, 20)
            except subprocess.TimeoutExpired:
                held.kill()
                r = {"error": "the held client didn't stop"}
            print(f"    the held tailnet connection: {r}", flush=True)
            state.pop("ts_alice")
        check("tailnet_node_deleted: a deleted Headscale node is denied within refresh + 10 s", tailnet_node_deleted)

        def gateway_stopped():
            needs("alice_conf", "alice_cookie")
            gw = f"portcullis-{HS}-gateway-1"
            sh("docker", "stop", gw)
            try:
                r = tunnel(state["alice_conf"], cookie_file=state["alice_cookie"])
                assert r.get("status") == 200, f"the built-in with the gateway down: {r.get('status')}"
            finally:
                sh("docker", "start", gw)
        check("gateway_stopped: with the gateway down the built-in still opens", gateway_stopped)

        def identity_hook_broken():
            needs("hs_wired", "alice_conf", "alice_cookie")
            # A secret setting (contract §13.12): cleared, never set as a plain value.
            hub_ok("PUT", f"/api/instances/{HS}/settings", {"secrets": {"api_key": {"clear": True}}})
            try:
                until("the tailnet provider stale", lambda: provider(HS).get("stale"), 3 * 60 + 15, every=5)
                r = tunnel(state["alice_conf"], cookie_file=state["alice_cookie"])
                assert r.get("status") == 200, f"the built-in with the tailnet stale: {r.get('status')}"
            finally:
                key = os.environ.get("E2E_HS_API_KEY_FILE")
                if key:
                    with open(key) as f:
                        hub_ok("PUT", f"/api/instances/{HS}/settings", {"secrets": {"api_key": {"value": f.read().strip()}}})
        check("identity_hook_broken: the API key cleared → the tailnet provider goes stale (≤ 3 min 15 s), the built-in unaffected",
              identity_hook_broken)

        def wg_stopped():
            needs("alice_conf", "alice_cookie", "vpn_only")
            sh("docker", "stop", "portcullis-wg-1")
            try:
                r = tunnel(state["alice_conf"], cookie_file=state["alice_cookie"], wait="5s")
                assert not r.get("handshake") and not r.get("status"), f"the tunnel answered with wg down: {r}"
                code, body = web(ECHO, cookie_file=state["alice_cookie"])
                assert code == 403 and REQUIRED in body, f"websecure with wg down: {code} {body[:120]}"
            finally:
                sh("docker", "start", "portcullis-wg-1")
            until("wg back", lambda: tunnel(state["alice_conf"], cookie_file=state["alice_cookie"]).get("status") == 200, 120)
        check("wg_stopped: wg down → echo-vpn unreachable on both paths, no internet fallback", wg_stopped)

        def server_mode():
            rc, out = sh("./portcullis", "vpn", "mode", "server", "--force", timeout=600)
            assert rc == 0, f"vpn mode server --force: {redact(out)[-500:]}"
            try:
                def public_set():
                    hub_code, hub_body = web(f"hub.{DOMAIN}")
                    kca_code, kca_body = web(f"auth.{DOMAIN}", "/admin/")
                    signin = web(f"auth.{DOMAIN}", "/realms/portcullis/.well-known/openid-configuration")[0]
                    enroll = web(f"enroll.{DOMAIN}", "/invite/x")[0]
                    vpn_page = web(f"people.{DOMAIN}", "/vpn/")
                    hs = web(HS_HOST, "/health")[0]
                    return (hub_code == 403 and REQUIRED in hub_body and kca_code == 403 and REQUIRED in kca_body
                            and signin == 200 and enroll not in (0, 403) and vpn_page[0] in (302, 303) and REQUIRED not in vpn_page[1]
                            and hs not in (0, 403))
                until("only the public set on websecure", public_set, 180)
            finally:
                sh("docker", "stop", "portcullis-wg-1")
                rc, out = sh("./portcullis", "vpn", "mode", "apps", timeout=600)
                assert rc == 0, f"vpn mode apps (break-glass, wg stopped): {redact(out)[-500:]}"
            until("hub.<d> back on websecure", lambda: web(f"hub.{DOMAIN}")[0] in (302, 303), 180)
            sh("docker", "start", "portcullis-wg-1")
        check("server_mode: only the public set on websecure (headscale's control router, auth sign-in pages, enroll, "
              "people.<d>/vpn/), not keycloak-admin or hub; vpn mode apps with wg stopped restores them", server_mode)

        def break_glass_hub_down():
            # I3 ruling: group-gate's GATE_VPN_MODE (from .env) decides the
            # core classes, so `vpn mode apps` restores the admin surfaces on
            # websecure although the Hub is down and its policy still says admin.
            needs("carol_cookie")
            console = "/admin/master/console/"
            rc, out = sh("./portcullis", "vpn", "mode", "admin", "--force", timeout=600)
            assert rc == 0, f"vpn mode admin --force: {redact(out)[-500:]}"
            until("Keycloak's console VPN-only on websecure", lambda: (lambda c, b: c == 403 and REQUIRED in b)(
                *web(f"auth.{DOMAIN}", console, cookie_file=state["carol_cookie"])), 180)
            pol = lambda: sh("docker", "run", "--rm", "-v", "portcullis_hub_data:/d:ro", os.environ["ALPINE"],  # noqa: E731
                             "cat", "/d/group-gate-policy.json")[1]
            until("the Hub's policy says admin", lambda: json.loads(pol()).get("vpn", {}).get("admin_only") is True, 120)
            sh("docker", "stop", "portcullis-hub-1", timeout=120)
            # The Hub stays down for the break-glass: an overlay puts it
            # behind a profile nobody enables (a Hub that can't start).
            nohub = secret_file("no-hub.yml", "services:\n  hub:\n    profiles: [ci-hub-down]\n")
            env = dict(os.environ, COMPOSE_FILE=os.environ.get("COMPOSE_FILE", "docker-compose.yml") + ":" + nohub)
            try:
                p = subprocess.run(["./portcullis", "vpn", "mode", "apps"], env=env, capture_output=True, text=True, timeout=600)
                assert p.returncode == 0, f"vpn mode apps with the Hub down: {redact(p.stdout + p.stderr)[-500:]}"
                assert sh("docker", "inspect", "-f", "{{.State.Running}}", "portcullis-hub-1")[1].strip() != "true", "the Hub started"
                assert json.loads(pol()).get("vpn", {}).get("admin_only") is True, "the policy changed without the Hub"
                until("carol reaches Keycloak's console on websecure", lambda: web(
                    f"auth.{DOMAIN}", console, cookie_file=state["carol_cookie"])[0] == 200, 180)
                gg_log = sh("docker", "compose", "logs", "--since", "10m", "group-gate")[1]
                assert "differs from GATE_VPN_MODE (apps" in gg_log, "group-gate didn't report the stale policy"
            finally:
                sh("./portcullis", "up", timeout=900)
            until("hub.<d> back on websecure", lambda: web(f"hub.{DOMAIN}")[0] in (302, 303), 240)
        check("break_glass_hub_down: vpn mode apps with the Hub down restores Keycloak's console on websecure "
              "(group-gate follows GATE_VPN_MODE, not the stale policy)", break_glass_hub_down)

        for ctx, _, _ in sessions.values():
            ctx.close()
        browser.close()

    shutil.rmtree(TMP, ignore_errors=True)
    for node in ("alice", "local"):
        sh("docker", "rm", "-f", f"ts-{node}")
    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed", flush=True)
    for n, ok, why in results:
        if not ok:
            print(f"  FAIL: {n}: {why[:300]}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
