#!/usr/bin/env python3
"""The harness's performance group (spec "Performance", PORTING.md
"Performance"). Container mode only: both images in the same container
shape as the diff run (net.ContainerNet: --memory 1g, --pids-limit 256,
read-only), one fresh container per row and side, measured from its
cgroup (memory.peak / memory.current, cpu.stat usage_usec). Stdlib only.

Rows (each side, Go then Rust):
  idle            RSS 30 s after start
  cheap           CPU per single request (p50 / p99) for a
                  metadata GET, a 401 without a token, a 403 by population
  verify_rs256 / verify_es256
                  an allowed tools/list (2026-07-28, stateless) through the
                  companion: CPU per request p50 / p99 (alice), throughput
                  at 16 and 64 concurrent, each worker its own perf person
                  (p000..p063: the second set's r1 tokens, the third
                  set's e1 ones), so the per-person cap never answers
  large           a tools/call with an 8 MiB body, a 16 MiB JSON result,
                  100 x 64 KiB SSE events: peak RSS, time to first event
  budget          6 x 8 MiB POSTs at once from each of 7 people in gitea's
                  population (alice, bob, p000..p004 of the perf set) to a
                  companion that answers after 4 s: ~1008 MiB charged, past
                  Go's 512 MiB budget and Rust's 896 MiB pool, so the
                  waiters' 503 is certain: peak RSS, the first 503's time
  aggregate_20x1000
                  alice's aggregate tools/list over 20 more identity_headers
                  companions of 1000 tools each (the grafana resource
                  cloned, one committed caller secret): the first list's
                  CPU, time and peak, then the cached lists per request
  people_200x16   the second fixture set's 200 people x 16 sessions x 2
                  companions opened (mcp-gate/tests/diff_harness_fixtures_perf,
                  oracle_fixtures_perf_test.go), then a list per person and
                  companion: RSS with every session open, the peak, statuses

Floor (spec): Rust's peak RSS <= Go's in every row and < 800 MiB in the
budget row; CPU per request <= 2x Go's (p99 too); first SSE event <= Go's
+ 5 ms. Every answer's status (and the events) must be Go's, and a row
that failed on either side is a miss too. Each row also has its expected
outcome on both sides (expected(): idle a positive RSS, cheap 200 / 401 /
403 on every request, verify all 200, large 200 and sse_100x64k's one
event the companion's result (no gate relays upstream progress), budget
exactly the statuses {200, 503}, the aggregate 200 with every clone
tool, people every init and GET 200), so a row measuring the wrong
outcome can't pass; the rows run with the
rates raised (perf_limits) and payloads that fit the fixed size limits. Both sides get compose's env
(GOMEMLIMIT=900MiB). A miss is reported (exit 1), never tuned around.

  perf.py --go IMG --rust IMG --report FILE
"""

import argparse
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import clients  # noqa: E402
import fixtures  # noqa: E402
import run  # noqa: E402
from fake_companion import Companion  # noqa: E402
from net import ContainerNet  # noqa: E402
from scenarios import V2026, Scenario, get, meta2026, post, rpc  # noqa: E402

G = "gitea.example.com"
GITEA = "gitea/gitea"
FLOOR_RSS_BUDGET = 800 << 20
# Round 2 I2: the large rows must be allowed, so they fit the fixed
# limits (max_request_bytes 8 MiB, max_result_bytes 16 MiB) with room for
# the JSON-RPC envelope around them.
BLOB = (8 << 20) - 4096
RESULT = (16 << 20) - 4096
# The rows measure allowed requests: the per-person and per-resource rates
# (the contract vector's 120 rpm, burst 30) would refuse most of them.
PERF_RATE = 100000


def perf_limits(g):
    g["limits"].update(resource_rpm=PERF_RATE, resource_burst=PERF_RATE, person_rpm=PERF_RATE,
                       tool_calls_rpm=PERF_RATE)
    return g


class Ctx:
    """The minimum a request builder needs (no sessions: stateless)."""

    def session_of(self, _):
        return None


# CI 52336782773 (people_200x16): the published port is docker-proxy's,
# which dials the container's :8080 from the host's ephemeral ports and
# closes first when the client does, so every request leaves one host
# TIME_WAIT (60 s) to <container>:8080. The next side's container gets the
# same address back, so the previous side's 19,200 TIME_WAITs block those
# four-tuples: Rust (always second) ran out of the 28,232 ports after
# about 9,000 connections, and docker-proxy, failing its dial, dropped the
# client unanswered (reset / closed, nothing in the gate's stderr). A
# native run of the row answers every request on both gates. Each side
# now starts only once the host's TIME_WAITs to :8080 are few.
TW_PORT = 8080
TW_QUIET = 1000
TW_WAIT_S = 90


def time_waits(port=TW_PORT):
    """Host TCP sockets in TIME_WAIT to remote port `port` (Linux
    /proc/net/tcp, tcp6); None where they can't be read."""
    n, seen = 0, False
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(f).read_text().splitlines()[1:]
        except OSError:
            continue
        seen = True
        for ln in lines:
            parts = ln.split()
            if len(parts) > 3 and parts[3] == "06" and parts[2].rsplit(":", 1)[-1] == "%04X" % port:
                n += 1
    return n if seen else None


def drain_time_waits(quiet=TW_QUIET, cap=TW_WAIT_S):
    """Waits (up to `cap` s) until fewer than `quiet` TIME_WAITs to
    TW_PORT are left: {"before", "after", "waited_s"}."""
    t0 = time.monotonic()
    before = n = time_waits()
    while n is not None and n >= quiet and time.monotonic() - t0 < cap:
        time.sleep(1.0)
        n = time_waits()
    return {"before": before, "after": n, "waited_s": round(time.monotonic() - t0, 1)}


def read_cg(cg, name):
    p = cg / name
    try:
        return p.read_text()
    except OSError:
        r = subprocess.run(["sudo", "cat", str(p)], capture_output=True, text=True)
        return r.stdout


def pgfaults(cg):
    """memory.stat's pgfault: the cgroup's page faults so far (None when
    unreadable, e.g. a native run without a cgroup)."""
    if cg is None:
        return None
    for ln in read_cg(cg, "memory.stat").splitlines():
        k, _, v = ln.partition(" ")
        if k == "pgfault" and v.strip().isdigit():
            return int(v)
    return None


def cpu_usec(cg):
    for ln in read_cg(cg, "cpu.stat").splitlines():
        k, _, v = ln.partition(" ")
        if k == "usage_usec":
            return int(v)
    return 0


def mem(cg, name):
    t = read_cg(cg, name).strip()
    return int(t) if t.isdigit() else 0


def pct(xs, q):
    if not xs:
        return None
    s = sorted(xs)
    return s[min(len(s) - 1, int(round(q * (len(s) - 1))))]


# docker-compose.yml's mcp-gate environment (I8), the two URLs aside (the
# fakes'): both sides get it, so Go runs with its production GOMEMLIMIT.
COMPOSE_ENV = {"MCP_GATE_LISTEN": ":8080", "MCP_GATE_HUB_DATA": "/hub-data", "MCP_GATE_DATA": "/data",
               "MCP_GATE_AGE_KEY_FILE": "/run/portcullis/mcp-gate/age.key",
               "MCP_GATE_HUB_SECRET_FILE": "/run/portcullis/mcp-gate/hub-secret", "GOMEMLIMIT": "900MiB"}


class Side:
    def __init__(self, side, net, fakes, root, sc):
        self.tree = fixtures.Tree(root / side)
        self.tree.write_gate(sc.gate_doc())
        self.tree.write_creds(sc.creds_doc())
        net.prepare_data(self.tree)
        fakes.reset(sc, self.tree)
        jwks_url, hub_url = net.urls(fakes.jwks_port, fakes.hub_port)
        self.net = net
        env = dict(COMPOSE_ENV, **(sc.env or {}))
        self.gate = net.start(side, self.tree, net.env(self.tree, jwks_url, hub_url, env), ())
        if not self.gate.wait_line("listening on", 30):
            raise RuntimeError("%s: no listener" % side)
        self.cg = net.cgroup(self.gate)
        if self.cg is None:
            raise RuntimeError("%s: no cgroup" % side)
        time.sleep(1.5)  # the config store's first poll

    def req(self, raw, timeout=60):
        return clients.request(self.gate.addr, raw, timeout=timeout, idle_after=run.answered)

    def close(self):
        self.gate.stop()
        self.net.cleanup(self.tree)


def status_key(a):
    """The answer's status as text ("200"), else how it ended. Round 5
    (CI 52241503506): status_line is bytes, so its code is read through
    Answer.status."""
    return str(a.status) if a.status_line else a.end


def status_text(a):
    """The status line as text (clients.Answer keeps it as bytes)."""
    return a.status_line.decode("latin-1")


def cpu_per_request(s, raw, n=200):
    """CPU per single request (I8: the p99 is over requests, not batches),
    and the answers' statuses, which must match Go's."""
    per = []
    codes = {}
    for _ in range(n):
        c0 = cpu_usec(s.cg)
        a = s.req(raw)
        per.append(cpu_usec(s.cg) - c0)
        k = status_key(a)
        codes[k] = codes.get(k, 0) + 1
    return {"p50_us": pct(per, 0.5), "p99_us": pct(per, 0.99), "codes": codes}


def throughput(s, raws, conc, total=640):
    """total requests over conc workers; worker i sends raws[i] (round 5,
    CI 52260487127: one person for every worker met the per-person cap of
    6 in flight, 429 on both sides, so each worker is its own person)."""
    left = [total]
    lock = threading.Lock()
    codes = {}

    def worker(raw):
        while True:
            with lock:
                if left[0] <= 0:
                    return
                left[0] -= 1
            a = s.req(raw)
            k = status_key(a)
            with lock:
                codes[k] = codes.get(k, 0) + 1
    t0 = time.monotonic()
    ts = [threading.Thread(target=worker, args=(raws[i],)) for i in range(conc)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return {"rps": round(total / (time.monotonic() - t0), 1), "codes": codes}


def lst(token):
    return post(G, rpc("tools/list", meta2026()), token=token, version=V2026)(Ctx())


def call(token, args=None, mid=1, progress=None):
    params = meta2026({"name": "list_issues", "arguments": args or {}})
    if progress is not None:
        # The request's _meta.progressToken (the companion echoes it in
        # its notifications). Neither gate relays those downstream
        # (row_large's sse_100x64k), with or without it.
        params["_meta"]["progressToken"] = progress
    return post(G, rpc("tools/call", params, mid=mid), token=token, version=V2026)(Ctx())


def row_idle(s, _):
    time.sleep(30)
    return {"rss": mem(s.cg, "memory.current")}


def row_cheap(s, _):
    meta = get(G, "/.well-known/oauth-protected-resource/mcp")(Ctx())
    return {"metadata": cpu_per_request(s, meta, n=CHEAP_N), "no_token": cpu_per_request(s, lst(None), n=CHEAP_N),
            "population": cpu_per_request(s, lst("dave_gitea"), n=CHEAP_N)}


VERIFY_CONC = (16, 64)


def verify_tokens(alg):
    """One bearer per worker, each its own perf person: RS256 the second
    set's r1 gitea tokens, ES256 the third set's e1 ones."""
    people = fixtures.PERF_ES256_PEOPLE[:max(VERIFY_CONC)]
    if alg == "es256":
        toks = [fixtures.perf_es256_token(p) for p in people]
    else:
        toks = [fixtures.perf_token(p + "_gitea") for p in people]
    return [(lambda tok: (lambda ctx: "Bearer " + tok))(t) for t in toks]


def row_verify(token, alg):
    def f(s, _):
        out = cpu_per_request(s, lst(token))
        raws = [lst(b) for b in verify_tokens(alg)]
        for c in VERIFY_CONC:
            out["c%d" % c] = throughput(s, raws, c)
        return out
    return f


def row_large(s, fakes):
    comp = fakes.companions[GITEA]
    out = {}
    a = s.req(call("alice_gitea", {"blob": "x" * BLOB}), timeout=120)
    out["body_8mib"] = {"status": status_text(a), "peak": mem(s.cg, "memory.peak")}
    comp.script["behaviour"] = {"list_issues": {"kind": "big", "bytes": RESULT}}
    a = s.req(call("alice_gitea", mid=2), timeout=120)
    out["result_16mib"] = {"status": status_text(a), "peak": mem(s.cg, "memory.peak")}
    comp.script["sse"] = True
    a = s.req(call("alice_gitea", mid=3), timeout=120)
    out["sse_16mib"] = {"status": status_text(a), "events": len(a.events), "peak": mem(s.cg, "memory.peak"),
                        "first_event_ms": None if a.t_first_event is None else round(a.t_first_event * 1000, 2)}
    # 100 progress events of 64 KiB on the upstream stream, then the
    # result. Round 5 (CI 52293381609: 1 event at 120 s on both sides;
    # main's ruling, which corrects the plan's 101-event expectation):
    # upstream progress is not relayed (Go upstream.go:92 sets no
    # ProgressNotificationHandler, go-sdk client.go:1578 drops it; Rust's
    # port the same, as it must), so gating each event on the one
    # before reaching the client stalled the companion 3 s per event until
    # the gates' 120 s upstream timeout answered. The events now go at
    # once: the row measures the gate reading 6.4 MiB of SSE before its
    # answer, which must be the companion's result alone.
    comp.script["behaviour"] = {"list_issues": {"kind": "events", "n": 100, "pad": 64 << 10, "gated": False}}
    f0 = pgfaults(s.cg)
    a = s.req(call("alice_gitea", mid=4, progress="perf"), timeout=120)
    f1 = pgfaults(s.cg)
    peak = mem(s.cg, "memory.peak")
    # Report-only (floors compares neither key): the gate's page faults
    # during the measured call and the same call again, warm (CI
    # 52369576673: Rust 60.8 vs Go 49.3 ms on one cold call, no gap
    # natively; the musl allocator's map/unmap per large event suspected).
    w = s.req(call("alice_gitea", mid=5, progress="perf"), timeout=120)
    f2 = pgfaults(s.cg)
    diag = {"pgfault": None if f0 is None or f1 is None else f1 - f0,
            "warm_pgfault": None if f1 is None or f2 is None else f2 - f1,
            "warm_first_event_ms": None if w.t_first_event is None else round(w.t_first_event * 1000, 2)}
    ans = rpc_answer(a)
    res = ans.get("result") if isinstance(ans, dict) else None
    ok = isinstance(res, dict) and all(res.get(k) == v for k, v in SSE_100_RESULT.items())
    out["sse_100x64k"] = {"status": status_text(a), "events": len(a.events), "peak": peak,
                          "answer_ok": ok,
                          "first_event_ms": None if a.t_first_event is None else round(a.t_first_event * 1000, 2),
                          **diag}
    if not ok:
        # What the gate answered instead (CI 52312343594: false on both
        # sides with nothing to show why), cut short.
        out["sse_100x64k"]["answer"] = json.dumps(ans)[:512] if ans is not None else None
    return out


# sse_100x64k's answer on 2026-07-28 (CI 52312343594: false on both
# sides): the companion's content, and the resultType go-sdk's
# annotateResultType adds on that version. annotateServerInfo's _meta
# (the gate's own serverInfo) is not checked.
SSE_100_RESULT = {"content": [{"type": "text", "text": "ok list_issues"}], "resultType": "complete"}


# The budget row (round 3): BUDGET_PEOPLE x 6 (PerPersonInFlight) allowed
# 8 MiB POSTs at once, each charging 3 x its body: 42 x ~24 MiB = ~1008
# MiB, past Go's 512 MiB body budget (21 admitted) and Rust's ruled 896 MiB
# pool (PORTING "Body capacity": 37 admitted), so on both sides the rest
# wait. The companion answers after BUDGET_SLOW_S (> the 2 s BudgetWait),
# so nobody admitted gives bytes back while the others wait: the 503 is
# certain, and so are the admitted ones' 200 (expected()).
BUDGET_PEOPLE = ["alice", "bob"] + fixtures.PERF_PEOPLE[:5]
BUDGET_SLOW_S = 4.0  # round 4: 2 s of margin past BudgetWait


def _budget_token(p):
    return fixtures.token(p + "_gitea") if p in ("alice", "bob") else fixtures.perf_token(p + "_gitea")


def row_budget(s, _):
    big = {"blob": "x" * BLOB}
    first_503 = []
    t0 = time.monotonic()

    def one(token, mid):
        a = s.req(call(token, big, mid=mid), timeout=120)
        if a.status == 503:
            first_503.append(time.monotonic() - t0)
        return a
    seen = set()
    lock = threading.Lock()

    def worker(token, mid):
        a = one(token, mid)
        with lock:
            seen.add(status_key(a))
    ts = []
    for n, p in enumerate(BUDGET_PEOPLE):
        tok = _budget_token(p)
        ts += [threading.Thread(target=worker, args=(lambda ctx, tok=tok: "Bearer " + tok, 100 * n + i))
               for i in range(6)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    # Which request meets the full budget is a race: the statuses that
    # occur (not their counts) must be Go's.
    return {"peak": mem(s.cg, "memory.peak"), "status_set": sorted(seen),
            "first_503_s": round(min(first_503), 3) if first_503 else None}


# The aggregate row: 20 identity_headers companions (the grafana resource
# cloned under 20 instance names) of 1000 tools each, on the fakes' :8000
# listener by Host. Round 5 (CI 52260487127: both sides 503, the gate
# file refused): an identity_headers resource's secret_ref must be its
# own "<instance>/<companion>" and the resources sorted by url, so each
# clone names "pNN/grafana" and has its own caller_secrets entry. The
# entries reuse the committed "grafana/grafana" ciphertext (an age file
# binds no ref: no new fixture).
AGG_N, AGG_TOOLS = 20, 1000
A = "mcp.example.com"


def agg_names():
    return ["p%02d/grafana" % i for i in range(AGG_N)]


def agg_alias(name):
    inst, comp = name.split("/")
    return "portcullis-mcp-%s--%s" % (inst, comp)


def agg_gate(g):
    base = fixtures.resource(g, "grafana")
    for name in agg_names():
        inst = name.split("/")[0]
        r = json.loads(json.dumps(base))
        host = "%s.example.com" % inst
        r.update(url="https://%s/mcp" % host, scope="mcp:%s.grafana" % inst, instance=inst,
                 label="P" + inst[1:], host=host, hosts=[host], app_url="https://" + host,
                 upstream="http://%s:8000/mcp" % agg_alias(name), aggregate=True)
        r["identity"] = dict(r["identity"], secret_ref=name)
        g["resources"].append(r)
    g["resources"].sort(key=lambda r: r["url"])
    return g


def agg_creds():
    base = fixtures.creds_doc()
    shared = [s for s in base["caller_secrets"] if s["ref"] == "grafana/grafana"][0]
    secrets = base["caller_secrets"] + [dict(shared, ref=n) for n in agg_names()]
    return dict(base, caller_secrets=sorted(secrets, key=lambda s: s["ref"]))


class _AggCreds(Scenario):
    def creds_doc(self):
        return agg_creds()


AGG_SCENARIO = _AggCreds("perf_aggregate", "perf", [], gate=lambda g: agg_gate(perf_limits(g)),
                         needs_companions=True, companions={
    n: {"tools": [{"name": "t%04d" % k, "inputSchema": {"type": "object"}} for k in range(AGG_TOOLS)]}
    for n in agg_names()})


def agg_list(cursor=None):
    params = meta2026({"cursor": cursor} if cursor is not None else None)
    return post(A, rpc("tools/list", params), token="alice_mcp", version=V2026)(Ctx())


AGG_MAX_PAGES = 100  # 20000+ tools at go-sdk's DefaultPageSize 1000: ~21


def agg_rest(s, first):
    """The tool names of every page after the first answer's (round 5, CI
    52293381609: the aggregate's list is go-sdk's server's, paged at its
    DefaultPageSize 1000, server.go:57, so one answer never holds 20000
    tools): (names, pages), names None once a page has no tool list."""
    names, pages, a = [], 1, first
    while True:
        cursor = ((rpc_answer(a) or {}).get("result") or {}).get("nextCursor")
        if not cursor or pages >= AGG_MAX_PAGES:
            return names, pages
        a = s.req(agg_list(cursor), timeout=120)
        page = tool_names(a)
        if page is None:
            return None, pages
        names += page
        pages += 1


def rpc_answer(a):
    """The JSON-RPC response of an answer, whether a JSON body or an SSE
    stream (round 5, CI 52293381609: the aggregate's 2026-07-28 list is
    answered as SSE on both sides, so json.loads(a.body) found nothing).
    None without one."""
    if a.sse:
        datas = [e.get("data") or "" for e in a.events]
    else:
        datas = [a.body.decode("utf-8", "replace")]
    for d in datas:
        try:
            v = json.loads(d)
        except ValueError:
            continue
        if isinstance(v, dict) and "method" not in v and ("result" in v or "error" in v):
            return v
    return None


def tool_names(a):
    try:
        return [t["name"] for t in rpc_answer(a)["result"]["tools"]]
    except (KeyError, TypeError):
        return None


CLONE_TOOLS = {"p%02d__t%04d" % (i, k) for i in range(AGG_N) for k in range(AGG_TOOLS)}


def row_aggregate(s, _):
    """alice's aggregate list over 22 companions (the two fixture ones and
    the 20 clones): the first, uncached list's CPU and peak, then the
    cached lists per request. The answer's status and tool count must be
    Go's."""
    raw = agg_list()
    c0 = cpu_usec(s.cg)
    t0 = time.monotonic()
    a = s.req(raw, timeout=120)
    cpu, ms = cpu_usec(s.cg) - c0, round((time.monotonic() - t0) * 1000, 1)
    peak = mem(s.cg, "memory.peak")
    names = tool_names(a)
    pages = 1
    if names is not None:
        rest, pages = agg_rest(s, a)
        names = None if rest is None else names + rest
    # Every clone's 1000 tools exactly once over the pages, and the
    # fixture companions' on top (expected(): 200 tools=20000 + those).
    first = {"status": "%s tools=%s" % (status_key(a), None if names is None else len(names)), "cpu_us": cpu,
             "ms": ms, "peak": peak, "pages": pages,
             "clone_tools": None if names is None else len(CLONE_TOOLS & set(names)),
             "fixture_tools": None if names is None else len([n for n in names if n not in CLONE_TOOLS]),
             "distinct": None if names is None else len(names) == len(set(names))}
    out = {"first": first, "cached": cpu_per_request(s, raw, n=50)}
    out["peak"] = mem(s.cg, "memory.peak")
    return out


# The people row: the second fixture set's 200 people in both companions'
# populations, each with its own gitea credential.
PEOPLE_SESSIONS = 16  # = the gate's live sessions per (person, resource)
GF = "grafana.example.com"


def people_gate(g):
    perf_limits(g)
    for name in ("gitea", "grafana"):
        r = fixtures.resource(g, name)
        r["population"] = sorted(set(r["population"]) | set(fixtures.PERF_PEOPLE))
        if "people" in r:
            for p in fixtures.PERF_PEOPLE:
                r["people"][p] = {"email": p + "@example.org", "groups": ["users_" + name]}
    return g


def people_creds():
    base = fixtures.creds_doc()
    entries = base["credentials"] + fixtures.perf_credentials()
    entries.sort(key=lambda c: (c["instance"], c["companion"], c["user"]))
    return dict(base, credentials=entries)


class _LazyCreds(Scenario):
    """The perf set is read when the row runs, not at import."""

    def creds_doc(self):
        return people_creds()


PEOPLE_SCENARIO = _LazyCreds("perf_people", "perf", [], gate=people_gate, needs_companions=True)
# The budget row: the perf people's gitea credentials, a slow companion.
BUDGET_SCENARIO = _LazyCreds("perf_budget", "perf", [], gate=people_gate, needs_companions=True, companions={
    GITEA: {"behaviour": {"list_issues": {"kind": "slow", "seconds": BUDGET_SLOW_S}}}})


def _bearer(person, res):
    tok = fixtures.perf_token("%s_%s" % (person, res))
    return lambda ctx: "Bearer " + tok


def _proc_counts(gate):
    """The gate process's open file descriptors and threads (sudo: the
    container's /proc entries are its user's)."""
    r = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", gate.name], capture_output=True, text=True)
    pid = r.stdout.strip()
    if not pid.isdigit() or pid == "0":
        return {"fds": None, "threads": None}
    fds = subprocess.run(["sudo", "ls", "/proc/%s/fd" % pid], capture_output=True, text=True)
    st = subprocess.run(["sudo", "cat", "/proc/%s/status" % pid], capture_output=True, text=True)
    threads = None
    for ln in st.stdout.splitlines():
        if ln.startswith("Threads:"):
            threads = int(ln.split()[1])
    return {"fds": len(fds.stdout.split()) if fds.returncode == 0 else None, "threads": threads}


def _stderr_summary(gate, keep=12):
    """The gate's stderr during a row, for a row that went wrong (CI
    52312343594: Rust reset or closed most of people_200x16's
    connections with nothing in the report to say why): the line count
    and the first lines of each shape (digits folded, so one repeated
    error is one entry), each cut short. The gate's lines carry no
    secret (tests/secrets.rs); a line holding a fixture secret is still
    dropped here (counted), since rows reach the job log before the
    report's secret scan."""
    lits = [lit for _, lit in fixtures.perf_secret_literals() if lit]
    lines = [ln for _, ln in list(gate.lines)]
    dropped = sum(1 for ln in lines if any(lit in ln for lit in lits))
    lines = [ln for ln in lines if not any(lit in ln for lit in lits)]
    shapes = {}
    for ln in lines:
        k = "".join("0" if ch.isdigit() else ch for ch in ln)[:160]
        if k not in shapes:
            shapes[k] = [ln[:300], 0]
        shapes[k][1] += 1
    first = list(shapes.values())[:keep]
    return {"lines": len(lines), "dropped": dropped, "shapes": len(shapes),
            "first": [{"line": a, "n": n} for a, n in first]}


def _pool(jobs, fn, n=16):
    lock = threading.Lock()
    codes = {}

    def worker():
        while True:
            with lock:
                if not jobs:
                    return
                job = jobs.pop()
            k = fn(job)
            with lock:
                codes[k] = codes.get(k, 0) + 1
    ts = [threading.Thread(target=worker) for _ in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return codes


def row_people(s, _):
    """200 people x 16 sessions x 2 companions on 2025-11-25: every
    session initialized and holding an idle SSE GET stream (the spec's
    row), then one tools/list per person and companion. Jobs run session
    index first, so one (person, resource)'s requests are spread across
    the run and its rate limit (30 burst, 2 / s) is never the bottleneck
    — whatever it refuses must be what Go refuses. RSS, the peak, the
    gate's file descriptors and threads with every stream open; every
    phase's statuses (Go's)."""
    from scenarios import V2025, init_params
    keys = [(p, res, host) for p in fixtures.PERF_PEOPLE for res, host in (("gitea", G), ("grafana", GF))]
    order = [(k, i) for i in range(PEOPLE_SESSIONS) for k in keys]  # session index first
    sid = {}
    lock = threading.Lock()

    def init(job):
        (p, res, host), i = job
        a = s.req(post(host, rpc("initialize", init_params(V2025)), token=_bearer(p, res))(Ctx()))
        v = a.header("mcp-session-id")
        if v:
            with lock:
                sid[(p, res, host, i)] = v[0]
        return status_key(a)

    def initialized(job):
        (p, res, host), i = job
        v = sid.get((p, res, host, i))
        if v is None:
            return "no session"
        return status_key(s.req(post(host, {"jsonrpc": "2.0", "method": "notifications/initialized"},
                                     token=_bearer(p, res), session=lambda ctx: v, version=V2025)(Ctx())))
    streams = []

    def stream(job):
        (p, res, host), i = job
        v = sid.get((p, res, host, i))
        if v is None:
            return "no session"
        raw = clients.build("GET", "/mcp", [("Host", host), ("Authorization", _bearer(p, res)(None)),
                                            ("Accept", "text/event-stream"), ("Mcp-Session-Id", v),
                                            ("Mcp-Protocol-Version", V2025)])
        c = socket.create_connection(s.gate.addr, timeout=30)
        c.sendall(raw)
        head = b""
        try:
            while b"\r\n" not in head and len(head) < 256:
                b = c.recv(256 - len(head))
                if not b:
                    break
                head += b
        except OSError:
            pass
        with lock:
            streams.append(c)
        parts = head.split(b" ", 2)
        return parts[1].decode("latin-1") if len(parts) > 1 else "closed"
    t0 = time.monotonic()
    out = {"init": {"codes": _pool(list(reversed(order)), init)}}
    out["initialized"] = {"codes": _pool(list(reversed(order)), initialized)}
    out["get"] = {"codes": _pool(list(reversed(order)), stream)}
    out["open_s"] = round(time.monotonic() - t0, 1)
    time.sleep(2.0)
    out["rss"] = mem(s.cg, "memory.current")
    out["peak"] = mem(s.cg, "memory.peak")
    out.update(_proc_counts(s.gate))

    def lst(key):
        p, res, host = key
        v = sid.get((p, res, host, 0))
        if v is None:
            return "no session"
        return status_key(s.req(post(host, rpc("tools/list", mid=2), token=_bearer(p, res),
                                     session=lambda ctx: v, version=V2025)(Ctx())))
    out["list"] = {"codes": _pool(list(keys), lst)}
    out["peak_after"] = mem(s.cg, "memory.peak")
    out["stderr"] = _stderr_summary(s.gate)
    for c in streams:
        try:
            c.close()
        except OSError:
            pass
    return out


ROWS = [("idle", row_idle), ("cheap", row_cheap), ("verify_rs256", row_verify("alice_gitea", "rs256")),
        ("verify_es256", row_verify("alice_gitea_es256", "es256")), ("large", row_large), ("budget", row_budget),
        ("aggregate_20x1000", row_aggregate), ("people_200x16", row_people)]
# The verify rows' workers are perf people (round 5): gitea's population
# and credentials take the second set.
ROW_SCENARIOS = {"aggregate_20x1000": AGG_SCENARIO, "people_200x16": PEOPLE_SCENARIO, "budget": BUDGET_SCENARIO,
                 "verify_rs256": PEOPLE_SCENARIO, "verify_es256": PEOPLE_SCENARIO}
CHEAP_N = 200  # requests per cheap row case (row_cheap passes it to cpu_per_request)
DEFAULT_SCENARIO = Scenario("perf", "perf", [], gate=perf_limits, needs_companions=True)
PEOPLE_N = len(fixtures.PERF_PEOPLE) * 2 * PEOPLE_SESSIONS  # 200 x 2 companions x 16 = 6400
SSE_100_EVENTS = 1  # the result's alone: no gate relays upstream progress


def _code(status_line):
    parts = (status_line or "").split(" ")
    return parts[1] if len(parts) > 1 else None


def _total_tools(a_status):
    """The n of first.status "<code> tools=<n>"."""
    try:
        return int(a_status.split("tools=")[1])
    except (IndexError, ValueError, AttributeError):
        return None


def expected(name, v):
    """Round 2 I2: each row's own expected outcome, on each side; a row
    that measured refusals would compare equal and prove nothing."""
    miss = []
    where = lambda k: "%s.%s" % (name, k)  # noqa: E731

    def want(k, got, exp):
        if got != exp:
            miss.append("%s: expected %s, got %s" % (where(k), json.dumps(exp), json.dumps(got)))
    if name == "idle":
        rss = v.get("rss")
        if not isinstance(rss, int) or isinstance(rss, bool) or rss <= 0:
            miss.append("%s: expected a positive RSS in bytes, got %s" % (where("rss"), json.dumps(rss)))
    elif name == "cheap":
        # Round 3: the metadata GET 200, no token 401, outside the
        # population 403, every one of the n.
        for k, code in (("metadata", "200"), ("no_token", "401"), ("population", "403")):
            want(k + ".codes", (v.get(k) or {}).get("codes"), {code: CHEAP_N})
    elif name == "budget":
        # Round 3: the admitted ones' 200 and the waiters' 503, nothing else.
        want("status_set", v.get("status_set"), ["200", "503"])
        if not isinstance(v.get("first_503_s"), (int, float)):
            miss.append("%s: expected a first 503's time, got %s" % (where("first_503_s"), json.dumps(v.get("first_503_s"))))
    elif name.startswith("verify_"):
        want("codes", v.get("codes"), {"200": 200})
        for c in ("c16", "c64"):
            want(c + ".codes", (v.get(c) or {}).get("codes"), {"200": 640})
    elif name == "large":
        for k in ("body_8mib", "result_16mib", "sse_16mib", "sse_100x64k"):
            want(k + ".status", _code((v.get(k) or {}).get("status")), "200")
        want("sse_100x64k.events", (v.get("sse_100x64k") or {}).get("events"), SSE_100_EVENTS)
        want("sse_100x64k.answer_ok", (v.get("sse_100x64k") or {}).get("answer_ok"), True)
    elif name == "aggregate_20x1000":
        first = v.get("first") or {}
        st = first.get("status") or ""
        want("first.status", st.split(" ")[0], "200")
        want("first.clone_tools", first.get("clone_tools"), AGG_N * AGG_TOOLS)
        want("first.distinct", first.get("distinct"), True)  # no tool on two pages
        total, fx = _total_tools(st), first.get("fixture_tools")
        if not isinstance(fx, int) or fx <= 0 or total != AGG_N * AGG_TOOLS + fx:
            miss.append("%s: expected 200 tools=%d + the fixture companions' (%s), got %s"
                        % (where("first.status"), AGG_N * AGG_TOOLS, fx, json.dumps(st)))
        want("cached.codes", (v.get("cached") or {}).get("codes"), {"200": 50})
    elif name == "people_200x16":
        want("init.codes", (v.get("init") or {}).get("codes"), {"200": PEOPLE_N})
        want("get.codes", (v.get("get") or {}).get("codes"), {"200": PEOPLE_N})
        want("list.codes", (v.get("list") or {}).get("codes"), {"200": PEOPLE_N // PEOPLE_SESSIONS})
    return miss


def add_agg_companions(net, fakes):
    """The 20 clones' fake companions, routed on :8000 by their alias."""
    srv = net.servers[8000]
    for n in agg_names():
        fakes.companions[n] = Companion(n)
        srv.routes[agg_alias(n)] = fakes.companions[n]


def floors(name, g, r):
    """The spec's floor on one row: a list of misses (text)."""
    miss = []
    # I8: a row that failed to run on either side is a miss, never a pass.
    for side, v in (("go", g), ("rust", r)):
        if not v or "error" in v:
            miss.append("%s: the %s side didn't run (%s)" % (name, side, (v or {}).get("error", "no result")))
    if miss:
        return miss
    for side, v in (("go", g), ("rust", r)):
        miss += ["%s (%s)" % (m, side) for m in expected(name, v)]

    def walk(gv, rv, path):
        key = path[-1] if path else ""
        where = "%s.%s" % (name, ".".join(path))
        # The answers must be Go's: statuses, their counts, the events.
        if key in ("codes", "status", "status_set", "events"):
            if gv != rv:
                miss.append("%s: Rust %s, Go %s" % (where, json.dumps(rv), json.dumps(gv)))
            return
        if isinstance(gv, dict) and isinstance(rv, dict):
            for k in sorted(set(gv) - set(rv)):
                miss.append("%s.%s: Rust has no value" % (where, k))
            for k in gv:
                if k in rv:
                    walk(gv[k], rv[k], path + [k])
            return
        if not isinstance(gv, (int, float)) or not isinstance(rv, (int, float)) or isinstance(gv, bool):
            return
        if key in ("rss", "peak", "peak_after") and rv > gv:
            miss.append("%s: Rust %d > Go %d bytes" % (where, rv, gv))
        if key in ("p50_us", "p99_us", "cpu_us") and rv > 2 * gv:
            miss.append("%s: Rust %.0f > 2 x Go %.0f us" % (where, rv, gv))
        if key == "first_event_ms" and rv > gv + 5:
            miss.append("%s: Rust %.2f > Go %.2f + 5 ms" % (where, rv, gv))
    walk(g, r, [])
    if name == "budget" and isinstance(r.get("peak"), int) and r["peak"] >= FLOOR_RSS_BUDGET:
        miss.append("budget.peak: Rust %d >= 800 MiB" % r["peak"])
    return miss


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--go", required=True)
    ap.add_argument("--rust", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--rows", nargs="*", default=[n for n, _ in ROWS])
    args = ap.parse_args(argv)
    net = ContainerNet(args.go, args.rust,
                       [a for a, _ in run.COMPANIONS.values()] + [agg_alias(n) for n in agg_names()])
    fakes = run.Fakes(net)
    add_agg_companions(net, fakes)
    default_sc = DEFAULT_SCENARIO
    report = {"rows": {}, "misses": [], "not_measured": []}
    base = Path(tempfile.mkdtemp(prefix="mcp-gate-perf-"))
    try:
        for name, fn in ROWS:
            if name not in args.rows:
                continue
            sc = ROW_SCENARIOS.get(name, default_sc)
            res = {}
            for side in run.SIDES:
                tw = drain_time_waits()
                s = Side(side, net, fakes, base / name, sc)
                try:
                    res[side] = fn(s, fakes)
                except (OSError, socket.error, RuntimeError) as e:
                    res[side] = {"error": str(e)}
                finally:
                    s.close()
                # The side's own TIME_WAITs to :8080 at its end (the drain's
                # record; never compared).
                tw["left"] = time_waits()
                res[side]["time_waits"] = tw
                fakes.reset(sc, fixtures.Tree(base / name / ("reset-" + side)))
            report["rows"][name] = res
            report["misses"] += floors(name, res.get("go", {}), res.get("rust", {}))
            print("%-14s go %s\n%-14s rust %s" % (name, json.dumps(res.get("go")), "", json.dumps(res.get("rust"))),
                  flush=True)
    finally:
        net.close()
        shutil.rmtree(base, ignore_errors=True)  # each side's tree went through net.cleanup
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    # Both fixture sets' secrets (the report holds numbers and statuses).
    found = sorted({lbl.split(":")[0] for lbl, lit in fixtures.perf_secret_literals() if lit and lit in text})
    if found:
        report = {"rows": {}, "misses": ["secret scan: " + ", ".join(found)], "not_measured": []}
        text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    Path(args.report).parent.mkdir(parents=True, exist_ok=True)
    Path(args.report).write_text(text)
    for m in report["misses"]:
        print("::warning::mcp-gate perf floor missed: %s" % m)
    print("mcp-gate perf: %d row(s), %d floor miss(es)" % (len(report["rows"]), len(report["misses"])))
    return 1 if report["misses"] else 0


if __name__ == "__main__":
    sys.exit(main())
