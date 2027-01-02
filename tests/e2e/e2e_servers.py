#!/usr/bin/env python3
"""Multiple servers end to end (contract §17; ci.yml jobs e2e-servers and
e2e-servers-podman). The primary runs the whole stack with `link init`; the
workers are docker:dind containers (or a pinned quay.io/podman/stable
container running rootless Podman as its user `podman`), joined with `./portcullis worker join` and the code on stdin.

Cases, in this order (one function each):

  join_ok                         add w1 (fresh sign-in), the code on the worker's stdin, ready
  join_code_reused_refused        the same code on another worker never enrols
  join_code_expired_refused       a code past its 15 min (the Hub's clock, a CI-only hook) is refused
  echo_on_worker_signed_in        an instance placed on w1 answers through the primary, same tier as one on the primary
  stream_non_browser_clients      curl (HTTP/1.1 and HTTP/2, alice's cookies) streams through Traefik, forward-auth and the relay
  echo_on_worker_denied_without_sign_in
  no_portcullis_cookie_reaches_app      the app sees no Portcullis cookie
  parent_domain_set_cookie_stripped     a Set-Cookie for the parent domain comes back host-only
  move_worker_primary_worker_keeps_data the volume's marker survives w1 → primary (move) → w1 (Undo move)
  move_back_onto_kept_copy_refused      a direct move onto a server holding a kept copy is 409
  wg_stopped_fails_closed         wg down: the app is unreachable, its containers still run on w1
  wg_back_routes_again
  worker_break_glass_stop_start   ./portcullis worker stop / start se1 on w1 (as its operator), routed again
  hostcare_worker_carrier         (Podman job) host care's worker carrier, the agent: worker-data/hostcare
                                  as host enable makes it (root, the agent's subuid / subgid) with a root
                                  fixture status.json (the shared vector, server w1, carrier worker) → the
                                  Hub reads on; wg's link /metrics on the primary has exactly one
                                  portcullis_host_info{server="w1", carrier="worker"} 1 (the agent renders
                                  it from status.json, link adds server); a settings save → the agent's settings.json (0640, its
                                  host ids, the next seq); running-ops.json within 60 s with w1's backup
                                  in it and never the primary's; the tree gone → PUT 409, GET off
  rogue_worker                    .github/ci/e2e-servers-rogue.sh (dind job: two workers)
  revoke_drops_handshake_and_rotates    the peer gone, the instance's client secret new
  revoke_cuts_relayed_stream      a long-lived stream through the relay ends ≤ 10 s after the revoke
  socket_rule_both_stacks         .github/ci/e2e-servers-asserts.sh

The join code is a secret: written only to a 0700 temp dir and piped to
the worker; never an argument, an artifact or a log line. No secret is ever
printed, not even in an ::add-mask:: line (run-job's log keeps every line):
every failure text and command output goes through redact() (the known
secrets, join codes, bearer tokens, setup-link and OAuth code paths become
"[redacted]"); credentials come from core's .env, the setup links from
e2e-servers-setup.sh's 0600 files ($E2E_SERVERS_SECRETS).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e_login as base  # noqa: E402
import e2e_ops  # noqa: E402
import scenarios  # noqa: E402

DOMAIN = os.environ["E2E_DOMAIN"]
KIND = os.environ.get("E2E_WORKER_KIND", "dind")  # dind | podman
HUB_API = f"http://{os.environ['HUB_IP']}:8888"
AUTH = f"https://auth.{DOMAIN}"
HUB = f"https://hub.{DOMAIN}"
PORTAL = f"https://{DOMAIN}/"


def dotenv(key: str) -> str:
    """A value of core's .env (secrets never pass through the step env)."""
    for line in open(".env"):
        if line.startswith(key + "="):
            return line[len(key) + 1:].rstrip("\n")
    raise KeyError(key)


def secret_file(name: str) -> str:
    """A 0600 file of e2e-servers-setup.sh's 0700 dir (the setup links)."""
    return open(os.path.join(os.environ["E2E_SERVERS_SECRETS"], name)).read().strip()


SECRET = dotenv("HUB_PROXY_SECRET")
# Never in any output (CI's and run-job's logs keep everything): each known
# secret and every token-shaped value becomes a fixed placeholder.
SECRETS: list[str] = [SECRET, dotenv("LLDAP_ADMIN_PASSWORD"), dotenv("KEYCLOAK_ADMIN_PASSWORD")]
TOKEN_RES = [re.compile(r"pcj1\.[A-Za-z0-9_.-]+"), re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"),
             re.compile(r"::add-mask::.*"), re.compile(r"(/setup/|/invite/|[?&](?:token|code|key|code_verifier)=)[A-Za-z0-9._~%-]+")]


def redact(s: str) -> str:
    for v in SECRETS:
        if v and len(v) >= 6:
            s = s.replace(v, "[redacted]")
    for r in TOKEN_RES:
        s = r.sub(lambda m: (m.group(1) if m.re.groups else "") + "[redacted]", s)
    return s


def mint_link(user: str, to: str) -> str:
    """A new setup link, as e2e_login.mint_setup_link but printing nothing
    (no ::add-mask:: line: run-job's log keeps every line)."""
    out = subprocess.run(["./portcullis", "invite", user, "--to", to, "--json"], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, redact(f"portcullis invite {user}: exit {out.returncode} {out.stderr[-300:]}")
    url = json.loads(out.stdout)["url"]
    assert re.fullmatch(r"https://enroll\.[A-Za-z0-9.-]+/invite/[A-Za-z0-9_-]{43}", url), "malformed setup link"
    SECRETS.append(url)
    return url


# check is base.check with every failure's text redacted (its traceback too).
def check(name: str, fn) -> None:
    if scenarios.skip(name):  # E2E_SCENARIOS (tests/e2e/scenarios.py)
        return

    def run():
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            raise AssertionError(redact(f"{type(e).__name__}: {e}" if not isinstance(e, AssertionError) else str(e))) from None
    base.check(name=name, fn=run)


TMP = tempfile.mkdtemp(prefix="e2e-servers-")
os.chmod(TMP, 0o700)
WORKER_SH = ".github/ci/e2e-servers-worker.sh"
state: dict = {}


def hub(method: str, path: str, body=None, timeout: float = 60):
    """The Hub's admin API as Traefik calls it (proxy secret + the admin)."""
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(HUB_API + path, data=data, method=method, headers={
        "X-Portcullis-Proxy-Secret": SECRET, "X-Forwarded-User": "admin", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw.decode(errors="replace")[:400]


def hub_ok(method: str, path: str, body=None, want=(200, 201, 202, 204)):
    code, b = hub(method, path, body)
    assert code in want, f"{method} {path}: {code} {str(b)[:400]}"
    return b


def get(path: str):
    return hub_ok("GET", path)


def run_op(method: str, path: str, body=None, timeout: float = 600) -> dict:
    acc = e2e_ops.accepted(hub_ok(method, path, body, want=(202,)))
    rec = e2e_ops.wait(get, acc, timeout)
    return e2e_ops.check_ok(acc, rec)


def sh(*args, check=True, stdin=None, timeout=900) -> subprocess.CompletedProcess:
    p = subprocess.run(list(args), stdin=stdin, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise AssertionError(redact(f"{' '.join(args[:4])}: exit {p.returncode}: {p.stdout[-800:]} {p.stderr[-800:]}"))
    return p


def goto(page: Page, url: str) -> None:
    """page.goto, retried on Chromium's net::ERR_NETWORK_CHANGED (an
    instance's network created or removed on the runner, e.g. by a move,
    aborts in-flight requests). Only for repeatable navigations."""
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


def fresh_proof(page: Page, label: str) -> dict:
    """The Hub's fresh sign-in (prompt=login, max_age=0, PKCE S256) as the
    Servers page's popup runs it: the proof a † route takes.

    A flow that lands on Chromium's error page (an instance's network
    created or removed on the runner — a move — aborts the in-flight
    redirect: net::ERR_NETWORK_CHANGED) is started once more from scratch,
    with a new state, nonce and PKCE pair, and the retry is printed. Only
    that error page is retried, and only once: a second one, or any other
    stuck page, still fails."""
    fa = get("/api/servers")["fresh_auth"]
    redirect = fa["redirect_uri"]
    seen: list[str] = []
    page.on("request", lambda r: seen.append(r.url) if r.url.startswith(redirect + "?") else None)
    for attempt in (1, 2):
        seen.clear()
        verifier, nonce = secrets.token_urlsafe(48), secrets.token_urlsafe(16)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        q = {"client_id": fa["client_id"], "response_type": "code", "scope": "openid", "redirect_uri": redirect,
             "state": secrets.token_urlsafe(12), "nonce": nonce, "code_challenge": challenge,
             "code_challenge_method": "S256", "prompt": "login", "max_age": "0"}
        if fa.get("pc_method"):
            q["pc_method"] = fa["pc_method"]
        goto(page, fa["authorize_url"] + "?" + urllib.parse.urlencode(q))
        deadline = time.time() + 60
        chrome_error = False
        while time.time() < deadline:
            for u in seen:
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)
                # Only this attempt's callback (a late one of the first
                # attempt carries its state and wouldn't redeem).
                if qs.get("code") and qs.get("state") == [q["state"]]:
                    return {"code": qs["code"][0], "code_verifier": verifier, "nonce": nonce}
            if page.url.startswith("chrome-error://"):
                chrome_error = True
                break
            if page.url.startswith(AUTH) and page.locator("#authenticateWebAuthnButton").is_visible():
                page.click("#authenticateWebAuthnButton")
            page.wait_for_timeout(700)
        if chrome_error and attempt == 1:
            base.shot(page, f"{label}-fresh-chrome-error")
            print(f"    RETRY {label}: the fresh sign-in landed on Chromium's error page; starting it once more", flush=True)
            continue
        break
    base.shot(page, f"{label}-fresh-timeout")
    raise AssertionError(f"{label}: no fresh-auth code (stuck at {page.url.split('?')[0]}"
                         + (", after one retry" if attempt == 2 else "") + ")")


def add_server(sid: str) -> dict:
    """POST /api/servers (fresh sign-in): the code goes to a 0700 file only."""
    body = dict(id=sid, name=sid.upper(), **fresh_proof(state["admin_page"], f"add-{sid}"))
    code, ans = hub("POST", "/api/servers", body)
    if code >= 500:  # the Hub's view of its data dir (no secret in a listing)
        print(redact(sh("docker", "compose", "exec", "-T", "hub", "sh", "-c",
                        "id; ls -lan /data /data/nodes; stat -c '%A %u:%g %n' /data/nodes/* 2>&1", check=False).stdout), flush=True)
    assert code == 201 and isinstance(ans, dict) and ans.get("code", "").startswith("pcj1."), f"add {sid}: {code} {str(ans)[:200]}"
    path = os.path.join(TMP, f"{sid}.code")
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(ans["code"])
    ans["code"] = None  # never kept in memory past the file
    ans["code_file"] = path
    return ans


def join(kind: str, name: str, code_file: str, wait: int = 240, check=True) -> subprocess.CompletedProcess:
    """The worker script with the code on stdin; its output goes to a
    0600 file (checked for the code, then printed), also on a timeout."""
    log = os.path.join(TMP, f"{name}.join.log")
    rc = None
    with open(code_file) as f, open(log, "w") as out:
        os.chmod(log, 0o600)
        try:
            rc = subprocess.run(["bash", WORKER_SH, kind, name], stdin=f, stdout=out, stderr=subprocess.STDOUT,
                                timeout=wait + 420, env=dict(os.environ, WORKER_JOIN_WAIT=str(wait))).returncode
        except subprocess.TimeoutExpired:
            rc = "timeout"
            diag(name)
    text = open(log, errors="replace").read()
    assert "pcj1." not in text, "the join code reached the worker script's output"
    text = redact(text)
    print(f"::group::worker {name} ({kind}): exit {rc}\n{text[-6000:]}\n::endgroup::", flush=True)
    if check and rc != 0:
        raise AssertionError(f"worker {name}: exit {rc}: {text[-800:]}")
    return subprocess.CompletedProcess([WORKER_SH, kind, name], rc if isinstance(rc, int) else 124, text, "")


def wexec(name: str, *cmd, check=True) -> subprocess.CompletedProcess:
    return sh("bash", WORKER_SH, "exec", name, *cmd, check=check)


def server_state(sid: str):
    code, s = hub("GET", f"/api/servers/{sid}")
    return s.get("state") if code == 200 and isinstance(s, dict) else code


def needs(*keys: str) -> None:
    """An earlier case's state (scenarios.py reads these calls: running one
    case runs the cases that set its keys)."""
    missing = [k for k in keys if k not in state]
    assert not missing, f"needs {', '.join(missing)} (an earlier case failed)"


def wait_for(what: str, fn, timeout: float, every: float = 3):
    deadline, last = time.time() + timeout, None
    while time.time() < deadline:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:  # noqa: BLE001
            last = f"{type(e).__name__}: {e}"
        time.sleep(every)
    raise AssertionError(f"{what}: not within {timeout:.0f} s (last: {str(last)[:300]})")


def link_peers() -> list:
    st = json.loads(sh("docker", "compose", "exec", "-T", "wg", "/wg", "status").stdout)
    return (st.get("link") or {}).get("peers") or []


def lldap_member(user: str, group: str) -> None:
    tok = json.loads(urllib.request.urlopen(urllib.request.Request(
        "http://127.0.0.1:17170/auth/simple/login", method="POST", headers={"Content-Type": "application/json"},
        data=json.dumps({"username": "admin", "password": dotenv("LLDAP_ADMIN_PASSWORD")}).encode()), timeout=20).read())["token"]

    def gql(q: str) -> dict:
        return json.loads(urllib.request.urlopen(urllib.request.Request(
            "http://127.0.0.1:17170/api/graphql", method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
            data=json.dumps({"query": q}).encode()), timeout=20).read())
    gid = [g["id"] for g in gql("{ groups { id displayName } }")["data"]["groups"] if g["displayName"] == group][0]
    r = gql(f'mutation {{ addUserToGroup(userId: "{user}", groupId: {gid}) {{ ok }} }}')
    assert not r.get("errors"), r


def fresh_get(page: Page, url: str):
    """GET url with page's cookies on new connections (a throwaway context
    with its storage state): a kept-alive connection set up before a host
    had a router keeps answering 421 Misdirected Request, and Playwright's
    request client — unlike a browser — never retries on a new one."""
    ctx = state["browser"].new_context(storage_state=page.context.storage_state())
    try:
        r = ctx.request.get(url, max_redirects=0)
        return r.status, r.text(), [h["value"] for h in r.headers_array if h["name"].lower() == "set-cookie"], r.headers.get("location", "")
    finally:
        ctx.close()


def echo(page: Page, iid: str):
    """alice's GET of the instance's CGI through the primary: (status, body, set-cookies)."""
    st, body, cookies, _ = fresh_get(page, f"https://{iid}.{DOMAIN}/cgi-bin/echo")
    return st, body, cookies


def reach(page: Page, iid: str) -> bool:
    """The instance answers alice through the primary (the last answer is
    kept for the failure message: status, Location's path and whether the
    body names the host — never the body: it echoes her session cookie)."""
    try:
        st, body, _, loc = fresh_get(page, f"https://{iid}.{DOMAIN}/cgi-bin/echo")
        state[f"last_reach_{iid}"] = f"{st} {loc.split('?')[0]} host-line={'HOST=' in body} {len(body)} bytes"
        return st == 200 and f"HOST={iid}.{DOMAIN}" in body
    except Exception as e:  # noqa: BLE001
        state[f"last_reach_{iid}"] = f"{type(e).__name__}: {redact(str(e))[:200]}"
        return False


# ── the cases ──

def diag(name: str) -> None:
    """What a failed enrolment needs to be understood (no secret in any
    of it): link's peers, the agent's routes / addresses / log, its
    networks."""
    out = []
    for title, cmd in (
        ("link status", ["docker", "compose", "exec", "-T", "wg", "/wg", "status"]),
        ("wg log", ["docker", "compose", "logs", "--no-color", "--tail=40", "wg"]),
        (f"{name} agent routes", ["bash", WORKER_SH, "exec", name, "docker", "exec", "portcullis-worker-agent-1", "sh", "-c",
                                  "ip route; ip -4 addr; cat /etc/resolv.conf"]),
        (f"{name} networks", ["bash", WORKER_SH, "exec", name, "docker", "network", "ls"]),
        (f"{name} containers", ["bash", WORKER_SH, "exec", name, "docker", "ps", "-a", "--format", "{{.Names}} {{.Status}}"]),
        (f"{name} proxy health", ["bash", WORKER_SH, "exec", name, "docker", "inspect", "--format", "{{json .State.Health}}",
                                  "portcullis-worker-socket-proxy-agent-1"]),
        (f"{name} proxy log", ["bash", WORKER_SH, "compose", name, "logs", "--no-color", "--tail=30", "socket-proxy-agent"]),
        (f"{name} agent log", ["bash", WORKER_SH, "compose", name, "logs", "--no-color", "--tail=60", "agent"]),
    ):
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        out.append(f"--- {title} (exit {p.returncode})\n{(p.stdout + p.stderr)[-3000:]}")
    text = "\n".join(out)
    assert "pcj1." not in text
    print(f"::group::diagnostics {name}\n{redact(text)}\n::endgroup::", flush=True)


def join_ok():
    ans = add_server("w1")
    state["w1_op"] = ans
    join(KIND, "w1", ans["code_file"])
    rec = e2e_ops.wait(get, {"op_id": ans["op_id"], "poll": ans["poll"], "op": "server_enrol"}, 300)
    if not rec.get("ok"):
        diag("w1")
    assert rec.get("ok"), f"server_enrol: {e2e_ops.describe(rec)}"
    assert "pcj1." not in json.dumps(rec), "the code is in the op record"
    wait_for("w1 ready", lambda: server_state("w1") == "ready", 120)
    assert any(p["id"] == "w1" and p.get("handshake") for p in link_peers()), f"no w1 handshake: {link_peers()}"
    assert "pcj1." not in sh("docker", "compose", "logs", "hub", "wg").stdout, "the code is in the Hub's or wg's log"
    state["w1"] = True


def join_code_reused_refused():
    needs("w1")  # join_ok
    p = join(KIND if KIND == "dind" else "dind", "w1b", state["w1_op"]["code_file"], wait=60, check=False)
    assert p.returncode != 0, "a used code enrolled a second worker"
    names = [s["id"] for s in get("/api/servers")["servers"]]
    assert "w1b" not in names and names.count("w1") == 1, f"servers after a reused code: {names}"
    assert server_state("w1") == "ready", "w1 isn't ready after the reused code"
    sh("docker", "rm", "-f", "e2e-w1b", check=False)


def set_clock(offset: str) -> None:
    sh("docker", "run", "--rm", "-v", "portcullis_hub_data:/data", "--user", "10001:10001", os.environ["ALPINE"],
       "sh", "-c", f"printf '%s' '{offset}' > /data/dev-clock-offset")


def join_code_expired_refused():
    ans = add_server("w2x")
    try:
        set_clock("16m")
        rec = e2e_ops.wait(get, {"op_id": ans["op_id"], "poll": ans["poll"], "op": "server_enrol"}, 120)
        assert not rec.get("ok"), f"an expired code's enrolment didn't fail: {e2e_ops.describe(rec)}"
        p = join("dind", "w2x", ans["code_file"], wait=45, check=False)
        assert p.returncode != 0, "an expired code enrolled a worker"
        wait_for("w2x gone", lambda: server_state("w2x") == 404, 60)
    finally:
        set_clock("")
        sh("docker", "rm", "-f", "e2e-w2x", check=False)
    # A Hub clock 16 min ahead reads link's status as stale: w1 goes offline
    # (fail closed) until the next status write after the reset.
    if state.get("w1"):
        wait_for("w1 ready again after the clock reset", lambda: server_state("w1") == "ready", 180)


def echo_on_worker_signed_in():
    needs("w1")  # join_ok
    for iid, srv in (("se0", ""), ("se1", "w1")):
        run_op("POST", "/api/instances", {"template": "servers-echo", "id": iid, "label": iid.upper(),
                                          "hosts": {"secho": f"{iid}.{DOMAIN}"}, "server": srv})
        lldap_member("alice", f"users_{iid}")
        run_op("POST", "/api/templates/enable", {"id": iid}, timeout=900)
    page = state["alice_page"]
    try:
        wait_for("se1 through the relay", lambda: reach(page, "se1"), 180)
    except AssertionError as e:
        reach(page, "se0")
        raise AssertionError(f"{e}; se1's last answer: {state.get('last_reach_se1')}; se0's: {state.get('last_reach_se0')}") from None
    assert reach(page, "se0"), "se0 (on the primary) isn't reachable"
    # The data file (0640 group 10001) is readable by the app through its
    # group_add, on the primary and on the worker alike (§13.7 parity).
    for iid in ("se0", "se1"):
        body = echo(page, iid)[1]
        assert "DATAFILE=readable" in body, f"{iid}: the app can't read its data file (DATAFILE=unreadable: {'DATAFILE=unreadable' in body})"
    a, b = get("/api/instances/se0/signin"), get("/api/instances/se1/signin")
    assert {k: a.get(k) for k in ("template", "tier")} == {k: b.get(k) for k in ("template", "tier")}, f"tiers differ: {a} / {b}"
    ps = wexec("w1", "docker", "ps", "--filter", "label=com.docker.compose.project=portcullis-se1", "--format", "{{.Names}}").stdout
    assert ps.strip(), "se1 has no container on w1"
    # On the primary, se1's project holds only its relays (the same compose
    # project and service labels as the app's — contract §5 relays), never
    # the app's image.
    imgs = sh("docker", "ps", "-a", "--filter", "label=com.docker.compose.project=portcullis-se1",
              "--format", "{{.Image}}").stdout.split()
    assert imgs and all(i == os.environ["RELAY_IMAGE"] for i in imgs), f"se1's project on the primary runs {imgs}, not only the relay"
    state["se1"] = True


def stream_non_browser_clients():
    needs("se1")  # echo_on_worker_signed_in
    # A non-browser client streams through Traefik, forward-auth and the
    # relay too: curl over HTTP/1.1 and over HTTP/2, alice's se1 cookies in
    # a 0600 header file (never an argument), the first ticks within 8 s.
    st = state["alice_ctx"].cookies(f"https://se1.{DOMAIN}/cgi-bin/echo")
    hdr = os.path.join(TMP, "se1-cookie.hdr")
    with os.fdopen(os.open(hdr, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write("Cookie: " + "; ".join(f"{c['name']}={c['value']}" for c in st) + "\n")
    try:
        for proto in ("--http1.1", "--http2"):
            t0 = time.time()
            p = subprocess.Popen(["curl", "-sS", "-N", proto, "--cacert", "certs/ca-chain.crt", "-H", f"@{hdr}",
                                  "-o", "-", "-w", "\nHTTP=%{http_version} %{http_code}\n", "--max-time", "8",
                                  f"https://se1.{DOMAIN}/cgi-bin/echo?stream"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            first, ticks = None, 0
            for line in p.stdout:
                if line.startswith("tick "):
                    ticks += 1
                    first = first if first is not None else time.time() - t0
            p.wait()
            err = redact(p.stderr.read())[-200:]
            assert first is not None and first < 5 and ticks >= 3, \
                f"curl {proto}: no stream through the primary (first tick {first}, {ticks} ticks in 8 s; {err.strip()})"
    finally:
        os.unlink(hdr)


def echo_on_worker_denied_without_sign_in():
    needs("se1")  # echo_on_worker_signed_in
    ctx = state["browser"].new_context(ignore_https_errors=True)
    try:
        r = ctx.request.get(f"https://se1.{DOMAIN}/cgi-bin/echo", max_redirects=0)
        assert r.status in (302, 303, 401, 403) and "HOST=" not in r.text(), f"unsigned request: {r.status} {r.text()[:200]}"
    finally:
        ctx.close()


def no_portcullis_cookie_reaches_app():
    needs("se1")  # echo_on_worker_signed_in
    st, body, _ = echo(state["alice_page"], "se1")
    line = [ln for ln in body.splitlines() if ln.startswith("COOKIE=")][0]
    names = [c.split("=", 1)[0].strip() for c in line[len("COOKIE="):].split(";") if c.strip()]
    # The session cookies and the per-request CSRF cookies
    # (<cookie name>_<8 chars>_csrf) of both oauth2-proxies.
    for bad in ("_oauth2_proxy", "__Host-portcullis_ext"):
        seen = [n for n in names if n == bad or n.startswith(bad + "_")]
        assert not seen and bad not in line, f"the app on w1 saw {bad} (cookie names: {names})"  # never the values


def parent_domain_set_cookie_stripped():
    needs("se1")  # echo_on_worker_signed_in
    _, _, cookies = echo(state["alice_page"], "se1")
    wide = [c for c in cookies if c.startswith("wide=")]
    assert wide and all("domain=" not in c.lower() for c in wide), f"Set-Cookie for the parent domain: {cookies}"
    assert any(c.startswith("own=") for c in cookies), f"the host-only cookie is gone: {cookies}"


def marker(where: str, write: str | None = None) -> str:
    vol = "portcullis_se1-marker"  # the Hub's name for se1's volume (portcullis_<id>-<volume>)
    # Never create it: a mistyped name would silently make an empty one.
    probe = (lambda *c: sh(*c, check=False)) if where == "primary" else (lambda *c: wexec("w1", *c, check=False))
    assert probe("docker", "volume", "inspect", vol).returncode == 0, f"no volume {vol} on {where}"
    cmd = f"printf %s {write} > /d/marker && chmod 644 /d/marker" if write else "cat /d/marker"
    if where == "primary":
        return sh("docker", "run", "--rm", "-v", f"{vol}:/d", os.environ["ALPINE"], "sh", "-c", cmd).stdout
    return wexec("w1", "docker", "run", "--rm", "-v", f"{vol}:/d", os.environ["ALPINE"], "sh", "-c", cmd).stdout


def move_worker_primary_worker_keeps_data():
    needs("se1")  # echo_on_worker_signed_in
    mark = secrets.token_hex(8)
    marker("w1", mark)
    page = state["alice_page"]
    run_op("POST", "/api/instances/se1/move", {"server": ""}, timeout=900)
    assert marker("primary").strip() == mark, "the marker after the move to the primary"
    wait_for("se1 on the primary", lambda: f"MARKER={mark}" in echo(page, "se1")[1], 180)
    # Back onto w1, which keeps the previous copy: Undo move (contract
    # §17.6 "Kept copies"; a direct move there is refused — next case).
    body = dict(confirm="se1", **fresh_proof(state["admin_page"], "undo-se1"))
    run_op("POST", "/api/instances/se1/move/undo", body, timeout=900)
    assert marker("w1").strip() == mark, "the marker after the undo back to w1"
    wait_for("se1 on w1 again", lambda: f"MARKER={mark}" in echo(page, "se1")[1], 180)
    state["se1_moved"] = True


def move_back_onto_kept_copy_refused():
    needs("se1_moved")  # move_worker_primary_worker_keeps_data
    # The undo left the primary's copy kept: a direct move there is refused
    # up front, nothing sent, se1 still on w1.
    code, ans = hub("POST", "/api/instances/se1/move", {"server": ""})
    assert code == 409 and "still holds a previous copy of se1" in str(ans), f"a move onto the kept copy: {code} {str(ans)[:300]}"
    lst = get("/api/instances")
    rows = lst if isinstance(lst, list) else lst.get("instances", [])
    se1 = [r for r in rows if r.get("id") == "se1"]
    assert se1 and se1[0].get("server") == "w1", f"se1 left w1: {se1}"


def wg_stopped_fails_closed():
    needs("se1")  # echo_on_worker_signed_in
    sh("docker", "compose", "stop", "wg")
    page = state["alice_page"]
    wait_for("se1 unreachable with wg down", lambda: not reach(page, "se1"), 60)
    ps = wexec("w1", "docker", "ps", "--filter", "label=com.docker.compose.project=portcullis-se1", "--format", "{{.Status}}").stdout
    assert "Up" in ps, f"se1's containers stopped on w1: {ps}"


def wg_back_routes_again():
    t_wg = time.time()
    sh("docker", "compose", "start", "wg")  # always: later cases need wg
    needs("se1")  # echo_on_worker_signed_in
    # link back first (the Hub reads servers as off until wg's status is
    # fresh again), then w1 ready, then the app through it.
    # (GET /api/servers lists servers even while they are off: link's own
    # status, the file the Hub's servers-on check reads, is the signal.)
    def link_up():
        st = json.loads(sh("./portcullis", "link", "status", "--json", check=False).stdout or "{}")
        return st.get("up") is True
    wait_for("link up again", link_up, 120)
    # Ready from a poll after wg came back, never the state from before:
    # the Hub keeps a server ready through two missed 30 s polls (offline
    # at the third), so a bare "ready" here can be the stale one, and w1
    # then goes offline under the next cases (CI run 53090028201: offline
    # 05:17:51, back 05:18:42; hostcare_worker_carrier read "server
    # offline" in between). last_contact moves on good polls only.
    def w1_fresh():
        code, s = hub("GET", "/api/servers/w1")
        s = s if code == 200 and isinstance(s, dict) else {}
        lc = s.get("last_contact")
        fresh = isinstance(lc, str) and iso_time(lc) > t_wg
        assert s.get("state") == "ready" and fresh, f"{code} state {s.get('state')}, last_contact {lc}"
        return True
    wait_for("w1 ready again (a poll after wg's start)", w1_fresh, 240)
    wait_for("se1 routed again", lambda: reach(state["alice_page"], "se1"), 240)


def worker_break_glass_stop_start():
    needs("se1")  # echo_on_worker_signed_in
    # The worker's break-glass as its operator (the rootless Podman user on
    # the podman job): the instance found through the engine's labels.
    def se1_running() -> bool:
        out = wexec("w1", "docker", "ps", "--filter", "label=com.docker.compose.project=portcullis-se1",
                    "--format", "{{.State}}", check=False).stdout
        return "running" in out
    wexec("w1", "./portcullis", "worker", "stop", "se1")
    wait_for("se1 stopped on w1", lambda: not se1_running(), 60)
    wexec("w1", "./portcullis", "worker", "start", "se1")
    wait_for("se1 running on w1 again", se1_running, 60)
    wait_for("se1 routed again", lambda: reach(state["alice_page"], "se1"), 240)


# ── host care on a worker: the agent as carrier (contract §17.4 NEW, §21.1) ──
# No real hostcare here (a container worker has no host to care for): the
# test plays hostcare's part on the Podman worker container (the worker's
# host) as root there. The agent's side and the Hub's are the real ones.

W_HOME = "/home/podman/portcullis"  # e2e-servers-worker.sh podman: the checkout
W_HC = f"{W_HOME}/worker-data/hostcare"
STATUS_VECTORS = "hostcare/testdata/contract/status/v1/status_vectors.json"
FULL_CASE = "full: primary, every nullable field set but maintenance"


def wroot(name: str, *cmd: str, stdin: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    """cmd as root in the worker's container (the worker host's root)."""
    p = subprocess.run(["docker", "exec", "-i", f"e2e-{name}", *cmd], input=stdin, capture_output=True, text=True, timeout=120)
    if check and p.returncode != 0:
        raise AssertionError(redact(f"{name} (root): {' '.join(cmd[:4])}: exit {p.returncode}: {(p.stderr or p.stdout)[-600:]}"))
    return p


def worker_ids(name: str) -> tuple[int, int]:
    """The agent's host uid and the shared group's host gid on the worker,
    as ./portcullis host enable gets them (ct_host_id 10008, ct_host_gid
    10001: the live rootless id map)."""
    out = wexec(name, "bash", "-c",
                'export PORTCULLIS_HOME="$PWD" PORTCULLIS_ROOT="$PWD" PORTCULLIS_LIB="$PWD/scripts/lib"; '
                'source scripts/lib/common.sh; source scripts/lib/worker.sh; env_load; runtime_export; '
                'u="$(ct_host_id "$CT_UID_AGENT")" && g="$(ct_host_gid "$CT_UID_HUB")" && echo "HOSTIDS $u $g"').stdout
    out = [ln.split()[1:] for ln in out.splitlines() if ln.startswith("HOSTIDS ")]
    out = out[-1] if len(out) == 1 else []
    assert len(out) == 2 and all(re.fullmatch(r"[0-9]+", x) for x in out), f"the agent's host ids: {out}"
    hu, hg = int(out[0]), int(out[1])
    # Rootless Podman: both are subordinate ids, never the container's own.
    assert hu > 65535 and hg > 65535 and hu != hg, f"the agent's host ids {hu}:{hg} aren't from the subordinate range"
    return hu, hg


def worker_status_doc(server: str) -> str:
    """§21.6's full valid status (the shared vector) as hostcare would write
    it on worker `server`: carrier worker, written now."""
    cases = json.load(open(STATUS_VECTORS))["cases"]
    doc = json.loads(json.dumps([c for c in cases if c["name"] == FULL_CASE and c["valid"]][0]["doc"]))
    assert doc["maintenance"] is None and doc["settings"]["seq"] is not None, "the vector isn't the one this test reads"
    doc["server"], doc["carrier"] = server, "worker"
    doc["written_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return json.dumps(doc, separators=(",", ":"))


def iso_time(s: str) -> int:
    """An RFC 3339 UTC time (…Z, fractions dropped) as epoch seconds."""
    import calendar
    return calendar.timegm(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S"))


def wstat(name: str, path: str) -> tuple[str, int, int]:
    """(mode, uid, gid) of path on the worker's host, as root."""
    f = wroot(name, "stat", "-c", "%a %u %g", path).stdout.split()
    assert len(f) == 3, f"stat {path}: {f}"
    return f[0], int(f[1]), int(f[2])


def wdoc(name: str, file: str) -> dict:
    """One of the agent's documents in worker-data/hostcare, read as root."""
    return json.loads(wroot(name, "cat", f"{W_HC}/{file}").stdout)


METRIC_LABEL_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="((?:[^"\\]|\\.)*)"')


def wg_metrics() -> str:
    """wg's /metrics on the primary (the link role's agent families
    included), through a throwaway curl on portcullis-metrics-wg. A failed
    read raises (never an empty answer)."""
    p = sh("docker", "run", "--rm", "--network", "portcullis_portcullis-metrics-wg", os.environ["CURL_IMG"],
           "-sSf", "--max-time", "15", "http://wg-metrics:9100/metrics", timeout=60)
    assert "# TYPE" in p.stdout, f"wg's /metrics answered no metric families: {p.stdout[:300]}"
    return p.stdout


def host_info_series(server: str, timeout: float = 60) -> list[tuple[dict, str]]:
    """Every portcullis_host_info series wg's /metrics gives for <server>
    ((labels, value) pairs), polled until there is at least one (each
    /metrics fetches the agents live). Never within the timeout, or the
    endpoint unreadable all along: fails with the last answer or error."""
    def series():
        found = []
        for line in wg_metrics().splitlines():
            m = re.fullmatch(r"portcullis_host_info\{(.*)\} (\S+)", line.strip())
            if not m:
                continue
            labels = dict(METRIC_LABEL_RE.findall(m.group(1)))
            if labels.get("server") == server:
                found.append((labels, m.group(2)))
        return found or None
    return wait_for(f'portcullis_host_info{{server="{server}"}} in wg\'s link /metrics', series, timeout, every=5)


def hostcare_worker_carrier():
    needs("w1")  # join_ok
    assert KIND == "podman", "the carrier case runs on the Podman worker (its subuid map)"
    # The agent's data is this checkout's worker-data, as join wrote it.
    env = wroot("w1", "grep", "-x", f"PORTCULLIS_WORKER_DATA={W_HOME}/worker-data", f"{W_HOME}/.env", check=False)
    assert env.returncode == 0, f"w1's PORTCULLIS_WORKER_DATA isn't {W_HOME}/worker-data"
    assert wroot("w1", "test", "-e", W_HC, check=False).returncode != 0, "worker-data/hostcare exists before the test made it"
    code, v = hub("GET", "/api/servers/w1/hostcare")
    assert code == 200 and isinstance(v, dict) and v.get("state") == "off", f"w1's host care before: {code} {str(v)[:300]}"
    hu, hg = worker_ids("w1")
    started: list[dict] = []
    slow: list[str] = []  # echo_stop_grace raised (GRACE), reset in the finally
    reset_err = None
    try:
        # 1. The tree as ./portcullis host enable makes it (root, mkdir 0750,
        # chown -h to the agent's host ids), and hostcare's status.json, root's.
        wroot("w1", "mkdir", "-m", "0750", "--", W_HC)
        wroot("w1", "chown", "-h", f"{hu}:{hg}", "--", W_HC)
        doc = worker_status_doc("w1")
        wroot("w1", "install", "-o", "0", "-g", "0", "-m", "0644", "/dev/stdin", f"{W_HC}/status.json", stdin=doc)
        assert wstat("w1", W_HC) == ("750", hu, hg) and wstat("w1", f"{W_HC}/status.json") == ("644", 0, 0), \
            f"the fixture: {wstat('w1', W_HC)} / {wstat('w1', f'{W_HC}/status.json')}"
        t_on = time.time()
        # 2. The Hub reads it through the agent: on.
        code, v = hub("GET", "/api/servers/w1/hostcare")
        st = v.get("status") if isinstance(v, dict) else None
        assert code == 200 and v.get("state") == "on" and isinstance(st, dict), f"w1's host care: {code} {str(v)[:300]}"
        assert st.get("server") == "w1" and st.get("carrier") == "worker" and st.get("written_at") == json.loads(doc)["written_at"], \
            f"the status the Hub read isn't the fixture: {str(st)[:300]}"
        # 2b. The metrics leg (§21.10): the agent renders portcullis_host_*
        # from status.json on every /v1/metrics, and wg's link role fetches
        # the agents live on each of its own /metrics (no interval of its
        # own; 5 s per gather), adding server=w1. Read on the primary from a
        # throwaway curl on portcullis-metrics-wg (wg-metrics:9100, the only
        # address wg's metrics bind to). An unreadable endpoint never passes.
        host_info = host_info_series("w1")
        assert len(host_info) == 1 and host_info[0][0].get("carrier") == "worker" and host_info[0][1] == "1", \
            f"wg's link /metrics: portcullis_host_info for w1: {host_info}"
        # 3. A settings save lands as the agent's settings.json, the next seq
        # (the status's settings.seq and refused.seq, the higher + 1).
        s = json.loads(doc)["settings"]
        want_seq = max(s["seq"], (s.get("refused") or {}).get("seq") or 0) + 1
        body = {"mode": "A", "window": {"days": ["tue", "sat"], "start": "04:30", "minutes": 90}, "grace_days": 9, "updates": "all"}
        code, saved = hub("PUT", "/api/servers/w1/hostcare/settings", body)
        assert code == 200 and isinstance(saved, dict) and saved.get("seq") == want_seq, \
            f"PUT settings: {code} {str(saved)[:300]} (want seq {want_seq})"
        assert wstat("w1", f"{W_HC}/settings.json") == ("640", hu, hg), \
            f"settings.json is {wstat('w1', f'{W_HC}/settings.json')}, want 640 {hu}:{hg} (the agent's host ids)"
        got = wdoc("w1", "settings.json")
        assert got.get("seq") == want_seq and got.get("mode") == "A" and got.get("window") == body["window"] \
            and got.get("grace_days") == 9 and got.get("updates") == "all" and got.get("actor") == "admin", \
            f"settings.json on w1: {got}"
        # 4. The running operations, pushed at the Hub's 30 s servers poll
        # (60 s: two polls): first the file itself, then with an instance
        # backup on w1 in it and an op on the primary's instance never.
        def ops_file():
            p = wroot("w1", "test", "-f", f"{W_HC}/running-ops.json", check=False)
            return p.returncode == 0 and wdoc("w1", "running-ops.json")
        wait_for("running-ops.json on w1 (the Hub's push)", ops_file, max(5.0, 60 - (time.time() - t_on)))
        assert wstat("w1", f"{W_HC}/running-ops.json") == ("640", hu, hg), f"running-ops.json is {wstat('w1', f'{W_HC}/running-ops.json')}"
        # Two echo instances with a slow stop (echo_stop_grace: the backup
        # stops the app and compose waits for the SIGTERM-ignoring hold), one
        # on w1, one on the primary; both backed up at once.
        # GRACE: hcw1's backup stops its app first, so it runs ≥ 60 s from
        # its start: every 30 s push in that span lists it (two of them),
        # and the first comes ≤ 30 s after t_b, inside the 60 s wait below.
        # No more on w1: the Hub's down to the agent is one synchronous call
        # through the link, silent while compose waits, and a link
        # connection silent for 120 s is cut (wg's netstack TCP_TIMEOUT):
        # the 150 s down of the queued restart in the finally lost its
        # connection (EOF) in CI run 52878665250. hcw0 (the primary, no
        # link) keeps 150 s: it is started first and must still be running
        # once hcw1's backup is listed, ≤ 60 s after t_b.
        for iid, srv, grace in (("hcw1", "w1", "60s"), ("hcw0", "", "150s")):
            run_op("POST", "/api/instances", {"template": "echo", "id": iid, "label": iid.upper(),
                                              "hosts": {"echo": f"{iid}.{DOMAIN}"}, "server": srv})
            slow.insert(0, iid)
            hub_ok("PUT", f"/api/instances/{iid}/settings", {"values": {"echo_stop_grace": grace}}, want=(200,))
            run_op("POST", "/api/templates/enable", {"id": iid}, timeout=900)
        # The primary's backup first, running before w1's starts: a push
        # that lists hcw1's backup is then one the Hub computed while
        # hcw0's ran too (its written_at at or after hcw0's start).
        started.append(e2e_ops.accepted(hub_ok("POST", "/api/instances/hcw0/backups", {}, want=(202,)), instance="hcw0"))

        def hcw0_running():
            r = get(started[0]["poll"])
            return r if isinstance(r, dict) and r.get("running") is True and r.get("at") else None
        rec0 = wait_for("hcw0's backup running", hcw0_running, 60)
        hcw0_at = iso_time(rec0["at"])
        started.append(e2e_ops.accepted(hub_ok("POST", "/api/instances/hcw1/backups", {}, want=(202,)), instance="hcw1"))
        t_b = time.time()
        rows = get("/api/instances")
        rows = rows if isinstance(rows, list) else rows.get("instances", [])
        on_w1 = {r["id"] for r in rows if r.get("server") == "w1"}
        assert "hcw1" in on_w1 and "hcw0" not in on_w1, f"the instances' servers: {[(r.get('id'), r.get('server')) for r in rows]}"
        backup_id = started[1]["op_id"]

        def with_backup():
            d = wdoc("w1", "running-ops.json")
            listed = any(o.get("key") == "hcw1" and o.get("op_id") == backup_id for o in d.get("ops", []))
            return d if listed and iso_time(d["written_at"]) >= hcw0_at else None
        ops = wait_for("hcw1's backup in w1's running-ops.json", with_backup, max(5.0, 60 - (time.time() - t_b)))
        assert iso_time(ops["written_at"]) >= hcw0_at, f"the snapshot {ops['written_at']} predates hcw0's backup ({rec0['at']})"
        keys = [o.get("key") for o in ops["ops"]]
        bad = [k for k in keys if not isinstance(k, str) or k == "hcw0" or k == "_mail" or k.startswith("_domain.")
               or (k.startswith("_server.") and k != "_server.w1") or (not k.startswith("_") and k not in on_w1)]
        assert not bad, f"w1's running ops list another server's ops: {bad} (all: {keys})"
        # The primary's backup is still running (its record says so).
        rec0 = get(started[0]["poll"])
        assert isinstance(rec0, dict) and rec0.get("running") is True, f"hcw0's backup isn't running: {e2e_ops.describe(rec0)}"
        for acc in started:
            e2e_ops.check_ok(acc, e2e_ops.wait(get, acc, 600))
        started.clear()
        # 5. The tree gone (host disable): the next PUT is 409, the Hub reads off.
        rm_tree("w1")
        code, ans = hub("PUT", "/api/servers/w1/hostcare/settings", body)
        assert code == 409 and "host care is off" in str(ans), f"PUT settings with host care off: {code} {str(ans)[:300]}"
        code, v = hub("GET", "/api/servers/w1/hostcare")
        assert code == 200 and isinstance(v, dict) and v.get("state") == "off" and v.get("status") is None, \
            f"w1's host care after the tree went: {code} {str(v)[:300]}"
        # The agent never makes the tree itself (U3): still gone after a
        # servers poll (30 s) and its margin.
        t_off = time.time()
        while time.time() - t_off < 40:
            assert wroot("w1", "test", "-e", W_HC, check=False).returncode != 0, "worker-data/hostcare came back after it was removed"
            time.sleep(5)
    except Exception:
        # What the carrier held at the failure (no secret in these files),
        # before the cleanup below removes the tree.
        p = wroot("w1", "sh", "-c", f"ls -lan {W_HC} 2>&1; for f in {W_HC}/*.json; do [ -f \"$f\" ] && "
                  "{ echo \"== $f\"; head -c 65536 \"$f\"; echo; }; done", check=False)
        print(f"::group::w1 worker-data/hostcare at the failure\n{redact(p.stdout + p.stderr)[-12000:]}\n::endgroup::", flush=True)
        raise
    finally:
        for acc in started:  # never leave a backup running for the later cases
            try:
                e2e_ops.wait(get, acc, 600)
            except Exception as e:  # noqa: BLE001
                print(f"    (the {acc.get('instance')} backup: {redact(str(e))[:200]})", flush=True)
        # The slow stop back to the template's default (1s). An env delivery
        # on an enabled instance queues a background restart whose down
        # still waits out the old grace (hcw1 60 s, hcw0 150 s; hcw1's down
        # under the link's 120 s silence cut): waited for here, so it never
        # overlaps rogue_worker and the later cases.
        for iid in slow:
            try:
                before = current_op_id(iid)
                code, ans = hub("PUT", f"/api/instances/{iid}/settings", {"values": {"echo_stop_grace": "1s"}})
                assert code == 200 and isinstance(ans, dict), f"{iid}'s echo_stop_grace back to 1s: HTTP {code} {str(ans)[:200]}"
                if restart_owed(ans):
                    wait_restart(iid, before)
            except Exception as e:  # noqa: BLE001
                print(f"    ({iid}: {redact(str(e))[:300]})", flush=True)
                reset_err = reset_err or e
        if wroot("w1", "test", "-e", W_HC, check=False).returncode == 0:
            rm_tree("w1")
    if reset_err:
        raise reset_err


def restart_owed(saved: dict) -> bool:
    """A settings save's answer owes a restart: the Hub ran (or queued,
    when busy) a delivery — `deliveries` is there only for an enabled
    instance with a change — and the effect isn't a lesser one. Unclear
    = owed (the wait then fails closed rather than skipping)."""
    return "deliveries" in saved and saved.get("effect", "restart") == "restart"


def current_op_id(iid: str) -> str:
    """The op_id of the instance's current record (read before a save, so
    the restart it queues is told apart from any older record)."""
    code, r = hub("GET", f"/api/instances/{iid}/op")
    assert code == 200 and isinstance(r, dict) and r.get("op_id"), f"{iid}'s current op record: {code} {str(r)[:200]}"
    return r["op_id"]


def wait_restart(iid: str, before: str, timeout: float = 600) -> dict:
    """The restart a settings save queued (in the background: it replaces
    the instance's current record, `before` its op_id at the save) until
    it ended, ok. No such record within the timeout fails. The Hub omits
    `running` once a record ended (`json:"running,omitempty"`), so absent
    or false is ended, as e2e_ops.wait reads it. 600 s: the restart waits
    out the old grace (at most 150 s, hcw0's); two waits stay inside the
    Servers step."""
    def done():
        code, r = hub("GET", f"/api/instances/{iid}/op")
        if code != 200 or not isinstance(r, dict) or r.get("op") != "restart" \
                or not r.get("op_id") or r.get("op_id") == before:
            return None
        return r if not r.get("running") else None
    t0 = time.time()
    rec = wait_for(f"{iid}'s queued restart ended", done, timeout, every=5)
    assert rec.get("ok") is True, f"{iid}'s restart after the settings reset failed: {e2e_ops.describe(rec)}"
    print(f"    {iid}'s restart after the reset: {time.time() - t0:.0f} s", flush=True)
    return rec


def rm_tree(name: str) -> None:
    """worker-data/hostcare removed as root, as hostcare disable does (the
    agent may be writing into it: an ENOTEMPTY race is tried again)."""
    for i in range(5):
        if wroot(name, "rm", "-rf", "--", W_HC, check=False).returncode == 0 \
                and wroot(name, "test", "-e", W_HC, check=False).returncode != 0:
            return
        time.sleep(1 + i)
    raise AssertionError(f"{name}: {W_HC} couldn't be removed")


def rogue_worker():
    needs("w1")  # join_ok
    if KIND == "dind":
        ans = add_server("w3")
        join("dind", "w3", ans["code_file"])
        wait_for("w3 ready", lambda: server_state("w3") == "ready", 120)
    sh("bash", ".github/ci/e2e-servers-rogue.sh", KIND, timeout=1800)


def keycloak_admin():
    """A GET on Keycloak's portcullis admin API (the 127.0.0.1:8080 publish)."""
    tok = json.loads(urllib.request.urlopen(urllib.request.Request(
        "http://127.0.0.1:8080/realms/master/protocol/openid-connect/token", method="POST",
        data=urllib.parse.urlencode({"client_id": "admin-cli", "grant_type": "password", "username": dotenv("KEYCLOAK_ADMIN"),
                                     "password": dotenv("KEYCLOAK_ADMIN_PASSWORD")}).encode()), timeout=20).read())["access_token"]

    def kc(path: str):
        return json.loads(urllib.request.urlopen(urllib.request.Request(
            "http://127.0.0.1:8080/admin/realms/portcullis" + path, headers={"Authorization": f"Bearer {tok}"}), timeout=20).read())
    return kc


def keycloak_imported(user: str) -> None:
    """Have Keycloak import user from LLDAP before its setup link is
    redeemed. A user's first lookup imports it; a second lookup running
    at the same moment (the Hub's doctor lists every user, and the Hub
    UI's nav counts run it on each Hub page load) can commit the import
    between the other's database read and its LDAP read, and Keycloak's
    LDAP search then drops the user as "already local": enroll's exact
    search finds nobody and answers "the sign-in service is not
    reachable". Imported first, every later search finds the user in
    Keycloak's own database."""
    kc = keycloak_admin()
    q = urllib.parse.urlencode({"exact": "true", "username": user})
    wait_for(f"Keycloak lists {user}", lambda: len(kc(f"/users?{q}")) == 1, 60)


def keycloak_secret(client_like: str) -> str:
    kc = keycloak_admin()
    cl = [c for c in kc("/clients?max=500") if client_like in c.get("clientId", "")]
    assert cl, f"no Keycloak client like {client_like}"
    v = kc(f"/clients/{cl[0]['id']}/client-secret")["value"]
    SECRETS.append(v)
    return v


def revoke_drops_handshake_and_rotates():
    needs("se1")  # echo_on_worker_signed_in
    run_op("POST", "/api/instances", {"template": "oidc-echo", "id": "oe1", "label": "OE1",
                                      "hosts": {"oidc": f"oe1.{DOMAIN}"}, "server": "w1"})
    run_op("POST", "/api/templates/enable", {"id": "oe1"}, timeout=900)
    before = keycloak_secret("oe1")
    # A long-lived stream through the relay, open across the revocation:
    # a fetch() in alice's own page (the browser's cookies and connection
    # handling), read chunk by chunk; its progress polled from the page.
    sp = state["alice_ctx"].new_page()
    goto(sp, f"https://se1.{DOMAIN}/cgi-bin/echo")
    sp.evaluate("""() => {
      window.__s = {status: null, bytes: 0, first: null, done: null, err: null};
      fetch('/cgi-bin/echo?stream', {credentials: 'same-origin'}).then(async (r) => {
        window.__s.status = r.status;
        const rd = r.body.getReader();
        for (;;) {
          const {done, value} = await rd.read();
          if (done) break;
          if (window.__s.first === null) window.__s.first = Date.now();
          window.__s.bytes += value.length;
        }
        window.__s.done = Date.now();
      }).catch((e) => { window.__s.err = String(e); window.__s.done = Date.now(); });
    }""")

    def sstate() -> dict:
        return sp.evaluate("() => window.__s")
    # The stream must be flowing through the relay before the revocation
    # (else nothing is being cut).
    wait_for("the stream through the relay started", lambda: sstate()["first"] is not None or sstate()["done"] is not None, 30, every=1)
    if sstate()["first"] is None:
        plain = sp.evaluate("() => fetch('/cgi-bin/echo').then(r => r.status, e => String(e))")
        raise AssertionError(f"the stream never started: {sstate()}; a plain GET: {plain}")
    t0 = time.time()
    body = dict(confirm="w1", **fresh_proof(state["admin_page"], "revoke-w1"))
    hub_ok("POST", "/api/servers/w1/revoke", body)
    wait_for("w1 out of link", lambda: all(p["id"] != "w1" for p in link_peers()), 15, every=1)
    assert server_state("w1") == "revoked", f"w1 is {server_state('w1')}"
    wait_for("oe1's client secret rotated", lambda: keycloak_secret("oe1") != before, 120)
    # The page's clock (ms) → the stream's end relative to the revoke.
    deadline = time.time() + 60
    while sstate()["done"] is None and time.time() < deadline:
        time.sleep(1)
    s = sstate()
    now_page = sp.evaluate("() => Date.now()") / 1000.0
    closed = None if s["done"] is None else time.time() - (now_page - s["done"] / 1000.0)
    state["stream"] = (t0, closed)
    state["stream_note"] = {k: s[k] for k in ("status", "bytes", "err")}
    sp.close()


def revoke_cuts_relayed_stream():
    needs("stream")  # revoke_drops_handshake_and_rotates
    t0, closed = state["stream"]
    assert closed is not None and closed - t0 <= 10, f"the stream outlived the revocation ({None if closed is None else round(closed - t0, 1)} s after it, want ≤ 10; {state.get('stream_note')})"
    print(f"  the relayed stream ended {round(closed - t0, 1)} s after the revoke", flush=True)


def socket_rule_both_stacks():
    sh("bash", ".github/ci/e2e-servers-asserts.sh", KIND)


def main() -> int:
    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=["--disable-features=WebAuthenticationConditionalUI"])
        state["browser"] = browser
        for who, until in (("admin", HUB), ("alice", PORTAL)):
            def signs_in(who=who, until=until):
                ctx = browser.new_context()
                ctx.set_default_timeout(30_000)
                page = ctx.new_page()
                key = base.Authenticator(page)
                # alice's first Keycloak lookup must not race the admin's
                # open Hub page (keycloak_imported).
                keycloak_imported(who)
                base.setup_link_signin(page, secret_file(f"{who}.invite"), who=who,
                                       mint=lambda: mint_link(who, "hub" if who == "admin" else "portal"),
                                       until=until, label=f"servers-{who}", expect_stepups=1,
                                       import_first=False)  # imported just above
                state[f"{who}_ctx"], state[f"{who}_page"], state[f"{who}_key"] = ctx, page, key
            check(f"{who} signs in from a setup link", signs_in)
        # One check each, by a literal name (tests/e2e/scenarios.py reads them).
        check("join_ok", join_ok)
        check("join_code_reused_refused", join_code_reused_refused)
        check("join_code_expired_refused", join_code_expired_refused)
        check("echo_on_worker_signed_in", echo_on_worker_signed_in)
        check("stream_non_browser_clients", stream_non_browser_clients)
        check("echo_on_worker_denied_without_sign_in", echo_on_worker_denied_without_sign_in)
        check("no_portcullis_cookie_reaches_app", no_portcullis_cookie_reaches_app)
        check("parent_domain_set_cookie_stripped", parent_domain_set_cookie_stripped)
        check("move_worker_primary_worker_keeps_data", move_worker_primary_worker_keeps_data)
        check("move_back_onto_kept_copy_refused", move_back_onto_kept_copy_refused)
        check("wg_stopped_fails_closed", wg_stopped_fails_closed)
        check("wg_back_routes_again", wg_back_routes_again)
        check("worker_break_glass_stop_start", worker_break_glass_stop_start)
        # The Podman job's: the rootless map is what it proves (dind has none).
        if KIND == "podman":
            check("hostcare_worker_carrier", hostcare_worker_carrier)
        else:
            print("SKIP: hostcare_worker_carrier (the Podman worker's case)", flush=True)
        check("rogue_worker", rogue_worker)
        check("revoke_drops_handshake_and_rotates", revoke_drops_handshake_and_rotates)
        check("revoke_cuts_relayed_stream", revoke_cuts_relayed_stream)
        check("socket_rule_both_stacks", socket_rule_both_stacks)
        browser.close()
    failed = [n for n, ok, _ in base.results if not ok]
    print(f"\n{len(base.results) - len(failed)} passed, {len(failed)} failed: {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
