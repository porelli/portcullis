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
                  companion: CPU per request p50 / p99, throughput at 16
                  and 64 concurrent
  large           a tools/call with an 8 MiB body, a 16 MiB JSON result,
                  100 x 64 KiB SSE events: peak RSS, time to first event
  budget          6 x 8 MiB POSTs from one person at once, then every
                  corpus person filling the body budget: peak RSS, the
                  first 503's time
Not measured here (the report says so): the aggregate with 20 upstreams
x 1000 tools (the fixture gate has one app_token and one identity_headers
companion), and 200 people x 16 sessions (the fixture corpus has five
people; the fixtures are never regenerated).

Floor (spec): Rust's peak RSS <= Go's in every row and < 800 MiB in the
budget row; CPU per request <= 2x Go's (p99 too); first SSE event <= Go's
+ 5 ms. Every answer's status (and the events) must be Go's, and a row
that failed on either side is a miss too. Both sides get compose's env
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
from net import ContainerNet  # noqa: E402
from scenarios import V2026, Scenario, get, meta2026, post, rpc  # noqa: E402

G = "gitea.example.com"
GITEA = "gitea/gitea"
FLOOR_RSS_BUDGET = 800 << 20


class Ctx:
    """The minimum a request builder needs (no sessions: stateless)."""

    def session_of(self, _):
        return None


def read_cg(cg, name):
    p = cg / name
    try:
        return p.read_text()
    except OSError:
        r = subprocess.run(["sudo", "cat", str(p)], capture_output=True, text=True)
        return r.stdout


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
    return a.status_line.split(" ")[1] if a.status_line else a.end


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


def throughput(s, raw, conc, total=640):
    left = [total]
    lock = threading.Lock()
    codes = {}

    def worker():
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
    ts = [threading.Thread(target=worker) for _ in range(conc)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return {"rps": round(total / (time.monotonic() - t0), 1), "codes": codes}


def lst(token):
    return post(G, rpc("tools/list", meta2026()), token=token, version=V2026)(Ctx())


def call(token, args=None, mid=1):
    params = meta2026({"name": "list_issues", "arguments": args or {}})
    return post(G, rpc("tools/call", params, mid=mid), token=token, version=V2026)(Ctx())


def row_idle(s, _):
    time.sleep(30)
    return {"rss": mem(s.cg, "memory.current")}


def row_cheap(s, _):
    meta = get(G, "/.well-known/oauth-protected-resource/mcp")(Ctx())
    return {"metadata": cpu_per_request(s, meta), "no_token": cpu_per_request(s, lst(None)),
            "population": cpu_per_request(s, lst("dave_gitea"))}


def row_verify(token):
    def f(s, _):
        raw = lst(token)
        out = cpu_per_request(s, raw)
        out["c16"] = throughput(s, raw, 16)
        out["c64"] = throughput(s, raw, 64)
        return out
    return f


def row_large(s, fakes):
    comp = fakes.companions[GITEA]
    out = {}
    a = s.req(call("alice_gitea", {"blob": "x" * (8 << 20)}), timeout=120)
    out["body_8mib"] = {"status": a.status_line, "peak": mem(s.cg, "memory.peak")}
    comp.script["behaviour"] = {"list_issues": {"kind": "big", "bytes": 16 << 20}}
    a = s.req(call("alice_gitea", mid=2), timeout=120)
    out["result_16mib"] = {"status": a.status_line, "peak": mem(s.cg, "memory.peak")}
    comp.script["sse"] = True
    a = s.req(call("alice_gitea", mid=3), timeout=120)
    out["sse_16mib"] = {"status": a.status_line, "events": len(a.events), "peak": mem(s.cg, "memory.peak"),
                        "first_event_ms": None if a.t_first_event is None else round(a.t_first_event * 1000, 2)}
    # 100 progress events of 64 KiB, each released as soon as the one
    # before reached the client (the companion's gates).
    comp.script["behaviour"] = {"list_issues": {"kind": "events", "n": 100, "pad": 64 << 10}}
    comp.release(0)

    def on_event(k, ev):
        comp.release(k + 1)
    a = clients.request(s.gate.addr, call("alice_gitea", mid=4), timeout=120, on_event=on_event,
                        idle_after=run.answered)
    out["sse_100x64k"] = {"events": len(a.events), "peak": mem(s.cg, "memory.peak"),
                          "first_event_ms": None if a.t_first_event is None else round(a.t_first_event * 1000, 2)}
    return out


def row_budget(s, _):
    big = {"blob": "x" * (8 << 20)}
    first_503 = []
    t0 = time.monotonic()

    def one(token, mid):
        a = s.req(call(token, big, mid=mid), timeout=120)
        if a.status_line and " 503 " in a.status_line + " ":
            first_503.append(time.monotonic() - t0)
        return a
    seen = set()
    lock = threading.Lock()

    def worker(token, mid):
        a = one(token, mid)
        with lock:
            seen.add(status_key(a))
    ts = [threading.Thread(target=worker, args=("alice_gitea", i)) for i in range(6)]
    for user in ("bob", "carol", "dave", "root"):
        ts += [threading.Thread(target=worker, args=("%s_gitea" % user, 100 + i)) for i in range(6)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    # Which request meets the full budget is a race: the statuses that
    # occur (not their counts) must be Go's.
    return {"peak": mem(s.cg, "memory.peak"), "status_set": sorted(seen),
            "first_503_s": round(min(first_503), 3) if first_503 else None}


ROWS = [("idle", row_idle), ("cheap", row_cheap), ("verify_rs256", row_verify("alice_gitea")),
        ("verify_es256", row_verify("alice_gitea_es256")), ("large", row_large), ("budget", row_budget)]


def floors(name, g, r):
    """The spec's floor on one row: a list of misses (text)."""
    miss = []
    # I8: a row that failed to run on either side is a miss, never a pass.
    for side, v in (("go", g), ("rust", r)):
        if not v or "error" in v:
            miss.append("%s: the %s side didn't run (%s)" % (name, side, (v or {}).get("error", "no result")))
    if miss:
        return miss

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
        if key in ("rss", "peak") and rv > gv:
            miss.append("%s: Rust %d > Go %d bytes" % (where, rv, gv))
        if key in ("p50_us", "p99_us") and rv > 2 * gv:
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
    net = ContainerNet(args.go, args.rust, [a for a, _ in run.COMPANIONS.values()])
    fakes = run.Fakes(net)
    sc = Scenario("perf", "perf", [], needs_companions=True)
    report = {"rows": {}, "misses": [], "not_measured": [
        "aggregate 20 upstreams x 1000 tools (the fixture gate has two companions)",
        "200 people x 16 sessions x 2 companions (the fixture corpus has five people)"]}
    base = Path(tempfile.mkdtemp(prefix="mcp-gate-perf-"))
    try:
        for name, fn in ROWS:
            if name not in args.rows:
                continue
            res = {}
            for side in run.SIDES:
                s = Side(side, net, fakes, base / name, sc)
                try:
                    res[side] = fn(s, fakes)
                except (OSError, socket.error, RuntimeError) as e:
                    res[side] = {"error": str(e)}
                finally:
                    s.close()
                fakes.reset(sc, fixtures.Tree(base / name / ("reset-" + side)))
            report["rows"][name] = res
            report["misses"] += floors(name, res.get("go", {}), res.get("rust", {}))
            print("%-14s go %s\n%-14s rust %s" % (name, json.dumps(res.get("go")), "", json.dumps(res.get("rust"))),
                  flush=True)
    finally:
        net.close()
        shutil.rmtree(base, ignore_errors=True)  # each side's tree went through net.cleanup
    Path(args.report).parent.mkdir(parents=True, exist_ok=True)
    Path(args.report).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    for m in report["misses"]:
        print("::warning::mcp-gate perf floor missed: %s" % m)
    print("mcp-gate perf: %d row(s), %d floor miss(es)" % (len(report["rows"]), len(report["misses"])))
    return 1 if report["misses"] else 0


if __name__ == "__main__":
    sys.exit(main())
