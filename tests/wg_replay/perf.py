#!/usr/bin/env python3
"""wg performance floor and the Go vs Rust comparison (plan 2026-12-23-rust-wg
Task 20; spec "Performance floor"; CI job wg-replay).

Both wg builds run the same scenarios on the same runner, each under
`docker run --memory 128m` (ruling Q2 as overridden: the limit is 128 MiB
and is never raised; a miss is a STOP for the controller, never a re-run
with more memory). Rust's wg includes the memory governor (wg/src/governor.rs)
when it is built from a tree that has it.

Measured per side (JSON to --out, a Markdown table to --summary /
$GITHUB_STEP_SUMMARY):

  image_bytes      docker image inspect .Size
  startup_s        exec to status.json (the ready mark both write first)
  idle_rss         memory.current ~3 s after ready (cgroup v2)
  bulk_up / down   one TCP stream of 64 MiB through the people tunnel
                   (kernel client) → the edge → the fake Traefik: MB/s
  cpu_s            user + system seconds of the two bulk runs (cpu.stat)
  bulk8_down       8 streams × 8 MiB at once: MB/s
  rr_p50 / p99     100 small requests, each a new connection: ms
  hs_per_s         handshakes per second from fresh static keys (the
                   kernel client switches key and address, 20 keys)
  edge_conns       1024 PROXY-v2 connections held open through a hook
                   provider's edge port (16 users × 2 devices × 32):
                   how many were admitted, memory.current with them open
  peak_rss         memory.peak over the whole run
  oom_kill         memory.events oom_kill (must be 0)

Floors (exit 1 on a miss, with the numbers): Rust bulk ≥ 50 % of Go's in
each direction, Rust p99 ≤ 2 × Go's, oom_kill 0 on both, Rust admits as
many edge connections as Go; Rust absolutes (always): alive, no error,
oom_kill 0, all 1024 edge connections admitted, every bulk run verified,
the requests without a failure and a p99, every fresh-key handshake,
startup / idle / peak RSS measured. When Go dies after it started and
handshook (OOM-killed or gone), a relative floor Go has no value for is
`no_baseline` with `go_failed: <why>` (neither a pass nor a miss); the
exit code then rests on the floors that have a baseline and on the Rust
absolutes. A Go that never started or never handshook is a broken
harness: exit 2. After a side's wg dies its remaining phases are skipped.

    perf.py --go docker:IMAGE --rust docker:IMAGE --peer BIN
            [--kernel-mode netns|docker ...] [--memory 128m] --out F
            [--summary F] [--run-id ID]
"""
import argparse
import json
import os
import resource
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import run as R  # noqa: E402  (puts tests/wg_diff on sys.path)
import generators as g  # noqa: E402
import kernel_wg as kw  # noqa: E402
import net  # noqa: E402
import scenarios as sc  # noqa: E402

BULK = 64 << 20
STREAMS, STREAM_BYTES = 8, 8 << 20
RR_N = 100
HS_KEYS = list(range(60, 80))
EDGE_USERS, EDGE_DEVICES, EDGE_PER_DEVICE = 16, 2, 32
EDGE_PORT = 9001
MB = 1e6

FLOORS = {"bulk_ratio": 0.5, "p99_ratio": 2.0}


def pct(xs, p):
    if not xs:
        return None
    s = sorted(xs)
    # nearest rank: the smallest value with at least p % of the samples at or below it
    k = -(-p * len(s) // 100)
    return s[min(len(s), max(1, k)) - 1]


def image_size(target):
    if not target.startswith("docker:"):
        try:
            return os.path.getsize(target)
        except OSError:
            return None
    r = subprocess.run(["docker", "image", "inspect", "-f", "{{.Size}}", target[len("docker:"):]],
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    v = r.stdout.decode().strip()
    return int(v) if v.isdigit() else None


def edge_devices():
    """The hook provider's devices: user u, device d at 100.64.u.d."""
    out = []
    for u in range(EDGE_USERS):
        for d in range(EDGE_DEVICES):
            out.append((f"100.64.{u + 1}.{d + 1}", "hs", f"user{u}", f"u{u}d{d}", None))
    return out


def perf_case():
    """The vpn.json of a perf run: the bulk client (key 40), the
    handshake keys, and a hook provider for the edge connections."""
    peers = [sc.peer("10.213.0.5", 40, "k1")] + [sc.peer(f"10.213.0.{k}", k, f"h{k}") for k in HS_KEYS]
    prov = [("hs", EDGE_PORT, net.ADDR["gw1"], ["100.64.0.0/10"], -60, 1200)]
    return {"name": "perf", "profile": "people", "vpn": sc.vpn(peers, providers=prov, devices=edge_devices()),
            "clients": [sc.client("k1", "kernel", 40, "10.213.0.5")], "steps": []}


def hold_edge(conns):
    """Open conns PROXY v2 connections from gw1 to wg's edge port, each
    asking the fake Traefik to hold: (admitted, sockets)."""
    socks, ok = [], 0
    devs = edge_devices()
    i = 0
    for dev in devs:
        for _ in range(EDGE_PER_DEVICE):
            if i >= conns:
                break
            i += 1
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind((net.ADDR["gw1"], 0))
                s.settimeout(5)
                s.connect((net.ADDR["wg_vpn"], EDGE_PORT))
                s.sendall(g.v2(dev[0], 40000 + i % 20000, net.ADDR["wg_vpn"], EDGE_PORT) + b"hold\n")
                got = b""
                while not got.endswith(b"\n"):
                    b = s.recv(64)
                    if not b:
                        break
                    got += b
                if got == b"held\n":
                    ok += 1
            except OSError:
                pass
            socks.append(s)
    return ok, socks


def hs_rate(box, ctx):
    """Handshakes per second from fresh static keys: per key, the box's
    private key and address switched, then the handshake awaited."""
    for k in HS_KEYS:
        f = ctx.keydir / f"h{k}.key"
        f.write_text(ctx.keys.private(k) + "\n")
        os.chmod(f, 0o600)
    r = box.op({"op": "hs_rate", "keys": [str(ctx.keydir / f"h{k}.key") for k in HS_KEYS],
                "ips": [f"10.213.0.{k}" for k in HS_KEYS], "allowed_ips": box.spec["allowed_ips"],
                "peer_public_key": box.spec["peer_public_key"], "endpoint": box.spec["endpoint"],
                "poke": sc.PEOPLE_IP})
    secs, done = r.get("secs"), r.get("done", 0)
    return (round(done / secs, 2) if secs else None), done


def mbps(n, secs):
    return round(n / MB / secs, 2) if secs else None


def measure(name, target, ctx):
    """One side's run. A phase runs only while wg is alive: after a death
    the rest is skipped (recorded in m["skipped"]) and the stats kept."""
    case = perf_case()
    ctx.keys.priv(40)
    for k in HS_KEYS:
        ctx.keys.priv(k)
    side = R.Side(name, target, case, ctx)
    m = {"side": name, "image_bytes": image_size(target)}
    started = False
    try:
        if not side.start():
            m["error"] = "did not start: " + " | ".join(side.wg.lines[-4:] if side.wg else [])
            return m
        started = True
        m["startup_s"] = side.ready_s
        time.sleep(3)
        m["idle_rss"] = side.wg.stats().get("memory_current")
        box = side.clients["k1"].box
        if not box.op({"op": "handshake", "poke": sc.PEOPLE_IP, "wait_ms": 15000}).get("handshake"):
            m["error"] = "no handshake: " + " | ".join(side.wg.lines[-4:])
            return m
        m["handshake"] = True
        dst = sc.PEOPLE_IP + ":443"

        def bulk():
            c0 = side.wg.stats()
            up = box.op({"op": "bulk", "dst": dst, "dir": "up", "bytes": BULK})
            m["bulk_up_ok"] = bool(up.get("ok"))
            m["bulk_up_mbps"] = mbps(BULK, up.get("secs")) if up.get("ok") else 0.0
            if not side.wg.alive():
                return
            down = box.op({"op": "bulk", "dst": dst, "dir": "down", "bytes": BULK})
            c1 = side.wg.stats()
            m["bulk_down_ok"] = bool(down.get("ok"))
            m["bulk_down_mbps"] = mbps(BULK, down.get("secs")) if down.get("ok") else 0.0
            if "user_usec" in c0 and "user_usec" in c1 and not c1.get("gone"):
                m["cpu_s"] = round((c1["user_usec"] + c1["system_usec"] - c0["user_usec"] - c0["system_usec"]) / 1e6,
                                   3)

        def bulk8():
            b8 = box.op({"op": "bulk_streams", "dst": dst, "dir": "down", "bytes": STREAM_BYTES, "streams": STREAMS})
            m["bulk8_ok"] = bool(b8.get("ok"))
            m["bulk8_down_mbps"] = mbps(b8.get("bytes", 0), b8.get("secs")) if b8.get("ok") else 0.0

        def rr():
            r = box.op({"op": "rr", "dst": dst, "n": RR_N})
            lat = r.get("latencies_ms") or []
            m["rr_fails"] = r.get("fails")
            m["rr_p50_ms"], m["rr_p99_ms"] = pct(lat, 50), pct(lat, 99)

        def hs():
            m["hs_per_s"], m["hs_done"] = hs_rate(box, ctx)

        def edge():
            want = EDGE_USERS * EDGE_DEVICES * EDGE_PER_DEVICE
            m["edge_admitted"], socks = hold_edge(want)
            time.sleep(1)
            m["edge_rss"] = side.wg.stats().get("memory_current")
            for s in socks:
                s.close()
            time.sleep(1)

        phases = [("bulk", bulk), ("bulk8", bulk8), ("rr", rr), ("hs", hs), ("edge", edge)]
        for i, (pname, fn) in enumerate(phases):
            if not side.wg.alive():
                m["skipped"] = [n for n, _ in phases[i:]]
                break
            fn()
            ctx.traefik.take()
    finally:
        if started:
            st = side.wg.stats()
            m["peak_rss"] = st.get("memory_peak")
            m["oom_kill"] = st.get("oom_kill", 0 if st.get("source") == "cgroup" else None)
            m["alive"] = side.wg.alive()
            m["stats_source"] = st.get("source")
        code, lines, _status = side.stop()
        m["exit"] = code
        m["log_lines"] = len(lines)
    return m


def harness_broken(m):
    """A side that never started or never handshook is a broken harness
    (exit 2), not a measurement: the reason, or None."""
    if m.get("startup_s") is None or not m.get("handshake"):
        return f"{m.get('side', '?')}: {m.get('error') or 'never started / handshook'}"
    return None


def go_failure(go):
    """Why Go's run gave no complete baseline, or None. Only a real death
    counts: Go started and handshook, then was OOM-killed or died."""
    if harness_broken(go):
        return None
    why = []
    if go.get("oom_kill"):
        why.append(f"oom_kill {go['oom_kill']} at the memory limit")
    if go.get("alive") is False:
        why.append(f"wg died (exit {go.get('exit')})")
    return "; ".join(why) or None


def evaluate(go, rust):
    """Every floor as {floor, status: pass | miss | no_baseline, detail}.
    The relative floors are strict; only when Go itself failed and has no
    value for a floor is that floor no_baseline (with go_failed: why),
    neither a pass nor a miss. The Rust absolutes always count: Rust alive,
    no error, oom_kill 0, every edge connection admitted."""
    gf = go_failure(go)
    out = []

    def rel(name, gv, rv, ok, detail):
        if gf and (gv is None or gv == 0):
            out.append({"floor": name, "status": "no_baseline", "go_failed": gf, "detail": f"rust {rv}, go {gv}"})
        else:
            out.append({"floor": name, "status": "pass" if (gv and rv is not None and ok(gv, rv)) else "miss",
                        "detail": detail})

    for k, ok_key in (("bulk_up_mbps", "bulk_up_ok"), ("bulk_down_mbps", "bulk_down_ok")):
        gv, rv = go.get(k), rust.get(k)
        if gf and go.get(ok_key) is False:
            gv = None
        rel(k, gv, rv, lambda g_, r_: r_ >= FLOORS["bulk_ratio"] * g_,
            f"rust {rv} vs {FLOORS['bulk_ratio']} × go {gv}")
    gp, rp = go.get("rr_p99_ms"), rust.get("rr_p99_ms")
    if gf and go.get("rr_fails"):
        gp = None
    rel("rr_p99_ms", gp, rp, lambda g_, r_: r_ <= FLOORS["p99_ratio"] * g_,
        f"rust {rp} vs {FLOORS['p99_ratio']} × go {gp}")
    ge, re_ = go.get("edge_admitted"), rust.get("edge_admitted")
    if gf:
        out.append({"floor": "edge_admitted_vs_go", "status": "no_baseline", "go_failed": gf,
                    "detail": f"rust {re_}, go {ge}"})
    else:
        out.append({"floor": "edge_admitted_vs_go", "status": "pass" if (re_ or 0) >= (ge or 0) else "miss",
                    "detail": f"rust {re_} vs go {ge}"})
    if gf:
        out.append({"floor": "go_oom_kill", "status": "no_baseline", "go_failed": gf,
                    "detail": f"go oom_kill {go.get('oom_kill')}"})
    else:
        out.append({"floor": "go_oom_kill", "status": "pass" if go.get("oom_kill") == 0 else "miss",
                    "detail": f"go oom_kill {go.get('oom_kill')}"})
    want = EDGE_USERS * EDGE_DEVICES * EDGE_PER_DEVICE
    for name, ok, detail in (
            ("rust_oom_kill", rust.get("oom_kill") == 0, f"rust oom_kill {rust.get('oom_kill')}"),
            ("rust_alive", rust.get("alive") is not False, f"rust alive {rust.get('alive')}"),
            ("rust_no_error", not rust.get("error"), f"rust: {rust.get('error')}"),
            ("rust_edge_admitted", (rust.get("edge_admitted") or 0) >= want,
             f"rust {rust.get('edge_admitted')} of {want}"),
            ("rust_bulk_up_ok", rust.get("bulk_up_ok") is True, f"rust bulk up verified {rust.get('bulk_up_ok')}"),
            ("rust_bulk_down_ok", rust.get("bulk_down_ok") is True,
             f"rust bulk down verified {rust.get('bulk_down_ok')}"),
            ("rust_bulk8_ok", rust.get("bulk8_ok") is True, f"rust 8 streams verified {rust.get('bulk8_ok')}"),
            ("rust_rr", rust.get("rr_fails") == 0 and rust.get("rr_p99_ms") is not None,
             f"rust rr fails {rust.get('rr_fails')}, p99 {rust.get('rr_p99_ms')}"),
            ("rust_handshakes", rust.get("hs_done") == len(HS_KEYS),
             f"rust handshakes {rust.get('hs_done')} of {len(HS_KEYS)}"),
            ("rust_measured", all(rust.get(k) is not None for k in ("startup_s", "idle_rss", "peak_rss")),
             f"rust startup {rust.get('startup_s')}, idle {rust.get('idle_rss')}, peak {rust.get('peak_rss')}")):
        out.append({"floor": name, "status": "pass" if ok else "miss", "detail": detail})
    return out


def floors(go, rust):
    """The misses (empty = the floor holds; no_baseline floors aren't misses)."""
    return [f"{x['floor']}: {x['detail']}" for x in evaluate(go, rust) if x["status"] == "miss"]


ROWS = [("image size (MB)", "image_bytes", 1e-6), ("startup (s)", "startup_s", 1), ("idle RSS (MiB)", "idle_rss", 1 / 1048576),
        ("peak RSS (MiB)", "peak_rss", 1 / 1048576), ("RSS, 1024 edge conns (MiB)", "edge_rss", 1 / 1048576),
        ("edge conns admitted", "edge_admitted", 1), ("CPU, bulk up+down (s)", "cpu_s", 1),
        ("bulk up, 1 stream (MB/s)", "bulk_up_mbps", 1), ("bulk down, 1 stream (MB/s)", "bulk_down_mbps", 1),
        ("bulk down, 8 streams (MB/s)", "bulk8_down_mbps", 1), ("p50, 100 requests (ms)", "rr_p50_ms", 1),
        ("p99, 100 requests (ms)", "rr_p99_ms", 1), ("handshakes/s (fresh keys)", "hs_per_s", 1),
        ("oom_kill", "oom_kill", 1)]


def fmt(v, scale):
    if v is None:
        return "–"
    if isinstance(v, bool):
        return str(v)
    x = v * scale
    return str(int(x)) if float(x).is_integer() else f"{x:.2f}"


def table(go, rust, run_id, memory):
    out = [f"Go vs Rust wg, run {run_id}, both `--memory {memory}`", "",
           "| metric | Go | Rust |", "|---|---|---|"]
    for label, k, scale in ROWS:
        out.append(f"| {label} | {fmt(go.get(k), scale)} | {fmt(rust.get(k), scale)} |")
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--go", required=True)
    ap.add_argument("--rust", required=True)
    ap.add_argument("--peer", required=True)
    ap.add_argument("--kernel-mode", choices=("netns", "docker"), default="netns")
    ap.add_argument("--kernel-image")
    ap.add_argument("--kernel-network")
    ap.add_argument("--client-gw")
    ap.add_argument("--wg-network", default="host")
    ap.add_argument("--memory", default="128m")
    ap.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    ap.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", "local"))
    ap.add_argument("--work")
    ap.add_argument("--work-volume")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY"))
    args = ap.parse_args(argv)
    if args.memory != "128m":
        print("perf.py: the limit is 128m (ruling Q2 overridden); never raised", file=sys.stderr)
        return 2
    args.vpn_client = "/nonexistent"
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 16384), hard))
    bad = R.preflight(args)
    if bad:
        for b in bad:
            print("perf.py: " + b, file=sys.stderr)
        return 2
    ctx = R.make_ctx(args)
    ctx.keys.priv(sc.PEOPLE_KEY)
    ctx.keys.priv(sc.LINK_KEY)
    try:
        go = measure("go", args.go, ctx)
        rust = measure("rust", args.rust, ctx)
    finally:
        ctx.traefik.close()
        ctx.dns.close()
    results = evaluate(go, rust)
    miss = floors(go, rust)
    nob = [x for x in results if x["status"] == "no_baseline"]
    broken = harness_broken(go)
    doc = {"run_id": args.run_id, "memory": args.memory, "floors": FLOORS, "go": go, "rust": rust,
           "results": results, "misses": miss, "go_failed": go_failure(go), "harness_broken": broken}
    secrets = R.Secrets(R.secret_raws(ctx.keys), ctx.certs)
    text = json.dumps(doc, indent=1, sort_keys=True)
    if secrets.hits(text):
        print("perf.py: a secret in the report", file=sys.stderr)
        return 2
    Path(args.out).write_text(text + "\n")
    md = table(go, rust, args.run_id, args.memory)
    if broken:
        md += f"\nHarness broken (exit 2, no measurement): {broken}\n"
    md += ("\nFloor: **held**\n" if not miss else "\nFloor: **MISSED** (STOP, report to the controller):\n"
           + "".join(f"- {x}\n" for x in miss))
    if nob:
        md += ("\nNo baseline (neither pass nor fail): go_failed: " + str(go_failure(go)) + "\n"
               + "".join(f"- {x['floor']}: {x['detail']}\n" for x in nob))
    print(md)
    if args.summary:
        with open(args.summary, "a") as f:
            f.write(md)
    if broken:
        return 2
    return 0 if not miss else 1


if __name__ == "__main__":
    sys.exit(main())
