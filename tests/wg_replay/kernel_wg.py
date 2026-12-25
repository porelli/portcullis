#!/usr/bin/env python3
"""wg protocol replay: the kernel WireGuard client (tests/wg_replay/).

Each kernel client lives in a box of its own, so its tunnel address, its
routes and its WireGuard interface `wgk0` are its alone:

  netns   (CI) a network namespace `wgr<n>` with a veth pair to the host
          (host 10.250.<n>.1/30, box 10.250.<n>.2/30) and a route to the
          wg-egress network (172.30.99.0/24) through it; commands run as
          `sudo -n ip netns exec wgr<n> ...` (root when run.py is root)
  docker  (local dev) a `--rm` container of a small image with python3,
          iproute2 and wireguard-tools, `--cap-add NET_ADMIN` (the client
          only, never wg), on a Docker network shared with the container
          that holds wg's addresses (`--client-gw` = that container's
          address on it); commands run as `docker exec -i <box> ...`

The service under test never gets a capability: wg reaches the client
only as UDP to its own socket. The private key is a file (0600 in a 0700
directory) that `wg set ... private-key <file>` reads: never on argv, in a
log or the export.

The in-box half of this file (`kernel_wg.py op|serve|hold`, run inside the
box as root) does what a step needs and prints one JSON document:

  op       one JSON request on stdin: tcp, udp, probe, bulk, rr, handshake,
           hs_time (see Box.op); the answer on stdout
  serve    a worker's listeners (link): one TCP listener per port on the
           tunnel address; each connection's first bytes and its MSS are
           recorded; a line "down N" gets N pattern bytes and a FIN, "up N"
           then N bytes gets "ok <sha256>", any other line
           "worker-<port>:<line>"; stdin "records" prints them (and clears)
  hold     connections kept open: stdin "state" prints how each ended

Stdlib only; the in-box half runs on the box's python3.
"""
import errno
import hashlib
import json
import os
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

PATTERN = bytes(range(251))
BOX_NET = "10.250.{n}.0/30"
EGRESS_NET = "172.30.99.0/24"
IFACE = "wgk0"
MAX_RECV_HEX = 65536


def pattern(n):
    """n bytes of the bulk pattern (a 251-byte cycle) and their sha256."""
    reps, rest = divmod(n, len(PATTERN))
    h = hashlib.sha256()
    chunk = PATTERN * 4096
    full, part = divmod(reps, 4096)
    for _ in range(full):
        h.update(chunk)
    h.update(PATTERN * part + PATTERN[:rest])
    return h.hexdigest()


def pattern_chunks(n, size=1 << 16):
    """The pattern as chunks of at most size bytes (the cycle kept)."""
    block = PATTERN * (size // len(PATTERN))
    left = n
    while left > 0:
        c = block[:left]
        left -= len(c)
        yield c


def summarize(b):
    """Received bytes for a record: hex up to MAX_RECV_HEX, else length +
    sha256."""
    if len(b) <= MAX_RECV_HEX:
        return {"recv": b.hex()}
    return {"recv_len": len(b), "recv_sha256": hashlib.sha256(b).hexdigest()}


# --- host side: the box -----------------------------------------------------

def _priv():
    return [] if os.geteuid() == 0 else ["sudo", "-n"]


class Box:
    """One kernel client's box. spec: {name, n (box number 1..250), mode
    (netns|docker), key_file, ip, extra_addrs, ipv6, mtu, listen_port,
    peer_public_key, endpoint, allowed_ips, keepalive, image, network,
    client_gw, script}."""

    def __init__(self, spec):
        self.spec = dict(spec)
        self.n = spec["n"]
        self.mode = spec["mode"]
        self.name = f"wgr{self.n}"
        self.script = spec.get("script") or os.path.abspath(__file__)
        self.listen_port = spec.get("listen_port") or (41000 + self.n)
        self.ip = spec["ip"]
        self.procs = []

    # plumbing
    def host(self, argv, check=True):
        return subprocess.run(_priv() + argv, check=check, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def argv(self, argv):
        if self.mode == "netns":
            return _priv() + ["ip", "netns", "exec", self.name] + argv
        return ["docker", "exec", "-i", self.name] + argv

    def run(self, argv, check=True, data=None, timeout=600):
        r = subprocess.run(self.argv(argv), input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout)
        if check and r.returncode != 0:
            raise RuntimeError(f"{self.name}: {argv[:3]}: exit {r.returncode}: "
                               + r.stderr.decode("utf-8", "replace")[-300:])
        return r

    def up(self):
        if self.mode == "netns":
            h, b = f"10.250.{self.n}.1", f"10.250.{self.n}.2"
            self.down_quiet()
            self.host(["ip", "netns", "add", self.name])
            self.host(["ip", "link", "add", f"wgrh{self.n}", "type", "veth", "peer", "name", f"wgrb{self.n}"])
            self.host(["ip", "link", "set", f"wgrb{self.n}", "netns", self.name])
            self.host(["ip", "addr", "add", f"{h}/30", "dev", f"wgrh{self.n}"])
            self.host(["ip", "link", "set", f"wgrh{self.n}", "up"])
            self.run(["ip", "addr", "add", f"{b}/30", "dev", f"wgrb{self.n}"])
            self.run(["ip", "link", "set", f"wgrb{self.n}", "up"])
            self.run(["ip", "link", "set", "lo", "up"])
            self.run(["ip", "route", "add", EGRESS_NET, "via", h])
        else:
            self.down_quiet()
            mounts = ["-v", f"{os.path.dirname(self.script)}:{os.path.dirname(self.script)}:ro"]
            if self.spec.get("work_volume"):
                mounts += ["-v", f"{self.spec['work_volume']}:{self.spec['work_root']}:ro"]
            else:
                p = os.path.dirname(self.spec["key_file"])
                mounts += ["-v", f"{p}:{p}:ro"]
            subprocess.run(["docker", "run", "-d", "--rm", "--name", self.name, "--network", self.spec["network"],
                            "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                            "--sysctl", "net.ipv6.conf.all.disable_ipv6=0"] + mounts
                           + [self.spec["image"], "sleep", "infinity"], check=True, stdout=subprocess.DEVNULL)
            self.run(["ip", "route", "add", EGRESS_NET, "via", self.spec["client_gw"]])
        self.wg_up()

    def wg_up(self):
        s = self.spec
        self.run(["ip", "link", "add", IFACE, "type", "wireguard"])
        argv = ["wg", "set", IFACE, "private-key", s["key_file"], "listen-port", str(self.listen_port),
                "peer", s["peer_public_key"], "endpoint", s["endpoint"], "allowed-ips", ",".join(s["allowed_ips"])]
        if s.get("keepalive"):
            argv += ["persistent-keepalive", str(s["keepalive"])]
        self.run(argv)
        self.run(["ip", "addr", "add", f"{self.ip}/32", "dev", IFACE])
        for a in s.get("extra_addrs") or []:
            self.run(["ip", "addr", "add", f"{a}/32", "dev", IFACE])
        if s.get("ipv6"):
            self.run(["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=0"], check=False)
            self.run(["ip", "-6", "addr", "add", f"{s['ipv6']}/128", "dev", IFACE, "nodad"])
        self.run(["ip", "link", "set", IFACE, "mtu", str(s.get("mtu") or 1280), "up"])
        for a in s["allowed_ips"]:
            self.run(["ip", "-6" if ":" in a else "-4", "route", "replace", a, "dev", IFACE])

    def reset(self):
        """The session forgotten: the interface re-made (same key, port)."""
        self.run(["ip", "link", "del", IFACE], check=False)
        self.wg_up()
        return {}

    def roam(self):
        self.listen_port += 1
        self.run(["wg", "set", IFACE, "listen-port", str(self.listen_port)])
        return {}

    def readdr(self, ip):
        """A new tunnel address, the source of new connections (the
        routes' src); the old one stays for explicit binds (a packet
        from it after the move must be dropped)."""
        self.ip = ip
        self.run(["ip", "addr", "add", f"{ip}/32", "dev", IFACE], check=False)
        for a in self.spec["allowed_ips"]:
            if ":" not in a:
                self.run(["ip", "route", "replace", a, "dev", IFACE, "src", ip])
        return {}

    def route_src(self, dst, src):
        self.run(["ip", "route", "replace", f"{dst}/32", "dev", IFACE, "src", src])
        return {}

    def hs_time(self):
        out = self.run(["wg", "show", IFACE, "latest-handshakes"]).stdout.decode().split()
        return int(out[1]) if len(out) >= 2 else 0

    def op(self, req, timeout=900):
        r = self.run(["python3", "-I", self.script, "op"], data=json.dumps(req).encode(), timeout=timeout)
        return json.loads(r.stdout.decode() or "{}")

    def spawn(self, mode, req):
        """A long-lived in-box helper (serve / hold): (Popen, first line)."""
        p = subprocess.Popen(self.argv(["python3", "-I", self.script, mode]), stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        p.stdin.write((json.dumps(req) + "\n").encode())
        p.stdin.flush()
        first = json.loads(p.stdout.readline() or b"{}")
        self.procs.append(p)
        return p, first

    def down_quiet(self):
        if self.mode == "netns":
            self.host(["ip", "netns", "del", self.name], check=False)
            self.host(["ip", "link", "del", f"wgrh{self.n}"], check=False)
        else:
            subprocess.run(["docker", "rm", "-f", self.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=False)

    def down(self):
        for p in self.procs:
            try:
                p.stdin.close()
            except OSError:
                pass
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        self.procs = []
        self.down_quiet()


def ask(p, line):
    """One line to an in-box helper, its JSON answer."""
    p.stdin.write((line + "\n").encode())
    p.stdin.flush()
    return json.loads(p.stdout.readline() or b"{}")


def have_tools(mode):
    """Problems that stop the kernel client before it starts."""
    bad = []
    if mode == "netns":
        for t in ("ip", "wg"):
            if not shutil.which(t):
                bad.append(f"{t} not installed")
    elif not shutil.which("docker"):
        bad.append("docker not installed")
    return bad


# --- in-box half --------------------------------------------------------------

def _family(host):
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def split_dst(dst):
    """host:port or [v6]:port."""
    if dst.startswith("["):
        host, _, port = dst[1:].partition("]:")
    else:
        host, _, port = dst.rpartition(":")
    return host, int(port)


def connect(dst, src=None, sport=0, timeout=3.0):
    host, port = split_dst(dst)
    fam = _family(host)
    s = socket.socket(fam, socket.SOCK_STREAM)
    if src or sport:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((src or ("::" if fam == socket.AF_INET6 else "0.0.0.0"), sport))
        except OSError:
            s.close()
            return None, "bind_failed"
    s.settimeout(timeout)
    try:
        s.connect((host, port))
    except ConnectionRefusedError:
        s.close()
        return None, "refused"
    except OSError:
        s.close()
        return None, "no_answer"
    s.settimeout(None)
    return s, "connected"


def read_end(s, wait, idle=0.0, limit=64 << 20):
    """(bytes, end): end fin / rst / open (wait passed, or idle after data)."""
    got = bytearray()
    deadline = time.monotonic() + wait
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return bytes(got), "open"
        s.settimeout(left)
        try:
            b = s.recv(1 << 16)
        except socket.timeout:
            return bytes(got), "open"
        except OSError:
            return bytes(got), "rst"
        if not b:
            return bytes(got), "fin"
        got += b
        if len(got) >= limit:
            return bytes(got), "open"
        if idle:
            deadline = min(deadline, time.monotonic() + idle)


def op_tcp(r):
    s, how = connect(r["dst"], r.get("src"), r.get("sport", 0))
    if s is None:
        return {"connect": how, "recv": "", "end": how}
    out = {"connect": how}
    if r.get("mss"):
        out["mss"] = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
    try:
        if r.get("send"):
            s.sendall(bytes.fromhex(r["send"]))
        if r.get("close_write"):
            s.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    got, end = read_end(s, r.get("wait_ms", 2000) / 1000, r.get("idle_ms", 0) / 1000)
    s.close()
    out.update(summarize(got))
    out["end"] = end
    return out


def op_udp(r):
    host, port = split_dst(r["dst"])
    fam = _family(host)
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if r.get("src"):
        s.bind((r["src"], 0))
    s.connect((host, port))
    replies, icmp = [], False
    try:
        s.send(bytes.fromhex(r["hex"]))
    except OSError:
        pass
    deadline = time.monotonic() + r.get("wait_ms", 1500) / 1000
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        s.settimeout(left)
        try:
            b = s.recv(65536)
        except socket.timeout:
            break
        except ConnectionRefusedError:
            icmp = True
            break
        except OSError:
            break
        replies.append(b.hex())
        deadline = min(deadline, time.monotonic() + 0.15)
    s.close()
    return {"replies": replies, "icmp_unreachable": icmp}


def parse_ports(spec):
    out = []
    for part in [p for p in str(spec).split(",") if p.strip()]:
        lo, _, hi = part.strip().partition("-")
        out.extend(range(int(lo), int(hi or lo) + 1))
    return out


def probe_tcp(host, ports, src=None, timeout=2.0, width=512):
    """Every port: open (connected), refused (RST), silent, or no_route
    (the client's kernel had no route: connect failed with ENETUNREACH at
    once, nothing was sent)."""
    fam = _family(host)
    sel = selectors.DefaultSelector()
    pending = list(ports)
    pending.reverse()
    live = {}
    open_, refused, silent, no_route = [], 0, 0, 0
    while pending or live:
        while pending and len(live) < width:
            p = pending.pop()
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.setblocking(False)
            if src:
                s.bind((src, 0))
            e = s.connect_ex((host, p))
            if e not in (0, errno.EINPROGRESS):
                s.close()
                if e == errno.ECONNREFUSED:
                    refused += 1
                elif e == errno.ENETUNREACH:
                    no_route += 1
                else:
                    silent += 1
                continue
            live[s] = (p, time.monotonic() + timeout)
            sel.register(s, selectors.EVENT_WRITE)
        for key, _ev in sel.select(0.05):
            s = key.fileobj
            p, _d = live.pop(s)
            sel.unregister(s)
            e = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if e == 0:
                open_.append(p)
            elif e == errno.ECONNREFUSED:
                refused += 1
            else:
                silent += 1
            s.close()
        now = time.monotonic()
        for s, (p, d) in list(live.items()):
            if now > d:
                live.pop(s)
                sel.unregister(s)
                s.close()
                silent += 1
    return sorted(open_), refused, silent, no_route


def probe_udp(host, ports, src=None):
    """Per port: unreachable (ICMP), reply or silent; four at a time,
    paced (ICMP errors are rate-limited on both stacks' paths). no_route:
    the client's own kernel had no route (outside its AllowedIPs, e.g. the
    link address from a people client in the runner's netns): nothing was
    sent, so the same on both sides."""
    res = {"unreachable": [], "reply": [], "silent": [], "no_route": []}
    fam = _family(host)
    for i in range(0, len(ports), 4):
        socks = []
        for p in ports[i:i + 4]:
            s = socket.socket(fam, socket.SOCK_DGRAM)
            if src:
                s.bind((src, 0))
            try:
                s.connect((host, p))
            except OSError:
                s.close()
                res["no_route"].append(p)
                continue
            try:
                s.send(b"\0")
            except OSError:
                pass
            socks.append((p, s))
        time.sleep(1.0)
        for p, s in socks:
            s.setblocking(False)
            try:
                s.recv(65536)
                res["reply"].append(p)
            except ConnectionRefusedError:
                res["unreachable"].append(p)
            except OSError:
                res["silent"].append(p)
            s.close()
        time.sleep(0.25)
    return res


def _csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def probe_icmp(host, src=None, wait=1.5):
    """An echo request (IPv4): echo (a reply from host), silent, or
    no_route (the client's kernel had no route: nothing sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    if src:
        s.bind((src, 0))
    ident = os.getpid() & 0xFFFF
    body = b"wg-replay-echo"
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
    pkt = struct.pack("!BBHHH", 8, 0, _csum(hdr + body), ident, 1) + body
    try:
        s.sendto(pkt, (host, 0))
    except OSError:
        s.close()
        return "no_route"
    deadline = time.monotonic() + wait
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return "silent"
            s.settimeout(left)
            try:
                b, a = s.recvfrom(2048)
            except socket.timeout:
                return "silent"
            ihl = (b[0] & 0xF) * 4
            t, _c, _x, rid, _seq = struct.unpack("!BBHHH", b[ihl:ihl + 8])
            if a[0] == host and t == 0 and rid == ident:
                return "echo"
    finally:
        s.close()


def op_probe(r):
    out = {}
    if r.get("tcp"):
        o, ref, sil, nr = probe_tcp(r["dst"], parse_ports(r["tcp"]), r.get("src"))
        out["tcp"] = {"open": o, "refused": ref, "silent": sil}
        if nr:
            # Only when there is any: a routed probe's record is unchanged.
            out["tcp"]["no_route"] = nr
    if r.get("udp"):
        out["udp"] = probe_udp(r["dst"], list(r["udp"]), r.get("src"))
    if r.get("icmp"):
        out["icmp"] = probe_icmp(r["dst"], r.get("src"))
    return out


def bulk(s, direction, n):
    """Over a connected socket to a bulk peer (the fake Traefik or a
    worker's listener): (ok, seconds)."""
    t0 = time.monotonic()
    want = pattern(n)
    if direction == "up":
        # A wg that dies mid-transfer (OOM) leaves a silent tunnel: no RST,
        # so a send without a timeout would block forever.
        s.settimeout(30)
        try:
            s.sendall(f"up {n}\n".encode())
            for c in pattern_chunks(n):
                s.sendall(c)
        except OSError:
            return False, time.monotonic() - t0
        s.settimeout(None)
        got, _end = read_end(s, 120, idle=0, limit=80)
        while b"\n" not in got:
            more, end = read_end(s, 30, limit=80)
            if not more:
                break
            got += more
        ok = got.split(b"\n")[0] == b"ok " + want.encode()
    else:
        s.sendall(f"down {n}\n".encode())
        h = hashlib.sha256()
        total = 0
        s.settimeout(120)
        while True:
            try:
                b = s.recv(1 << 18)
            except OSError:
                break
            if not b:
                break
            h.update(b)
            total += len(b)
        ok = total == n and h.hexdigest() == want
    return ok, time.monotonic() - t0


def op_bulk(r):
    s, how = connect(r["dst"])
    if s is None:
        return {"connect": how, "ok": False}
    ok, secs = bulk(s, r["dir"], r["bytes"])
    s.close()
    return {"connect": how, "ok": ok, "bytes": r["bytes"], "secs": round(secs, 4)}


def op_bulk_streams(r):
    """N parallel streams of r['bytes'] each (perf): ok, seconds."""
    res = []

    def one():
        res.append(op_bulk(r))

    t0 = time.monotonic()
    ts = [threading.Thread(target=one) for _ in range(r.get("streams", 1))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    secs = time.monotonic() - t0
    return {"ok": all(x.get("ok") for x in res) and len(res) == len(ts), "secs": round(secs, 4),
            "streams": len(ts), "bytes": r["bytes"] * len(ts)}


def op_rr(r):
    """n small requests, each on a new connection ("ping" → "pong:ping"):
    latencies in ms."""
    lat, fails = [], 0
    for _ in range(r.get("n", 100)):
        t0 = time.monotonic()
        s, how = connect(r["dst"])
        if s is None:
            fails += 1
            continue
        try:
            s.sendall(b"ping\n")
            got, _e = read_end(s, 5, idle=0, limit=10)
            while not got.endswith(b"\n"):
                more, e = read_end(s, 5, limit=10)
                if not more:
                    break
                got += more
            if got == b"pong:ping\n":
                lat.append((time.monotonic() - t0) * 1000)
            else:
                fails += 1
        finally:
            s.close()
    return {"latencies_ms": [round(x, 3) for x in lat], "fails": fails}


def op_handshake(r):
    """A datagram into the tunnel starts the handshake; then wait for
    `wg show latest-handshakes` to be non-zero."""
    deadline = time.monotonic() + r.get("wait_ms", 10000) / 1000
    last = 0.0
    while time.monotonic() < deadline:
        if time.monotonic() - last > 1.0:
            last = time.monotonic()
            try:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u.sendto(b"\0", (r["poke"], 9))
                u.close()
            except OSError:
                pass
        out = subprocess.run(["wg", "show", IFACE, "latest-handshakes"], stdout=subprocess.PIPE).stdout.split()
        if len(out) >= 2 and out[1] != b"0":
            return {"handshake": True}
        time.sleep(0.1)
    return {"handshake": False}


def op_hs_rate(r):
    """Handshakes from fresh static keys (perf): per key the interface's
    private key and address switched and the server peer re-added (its
    latest handshake back to 0), then the handshake awaited."""
    def wg(*a):
        subprocess.run(["wg", "set", IFACE] + list(a), check=True, stdout=subprocess.DEVNULL)

    done, t0 = 0, time.monotonic()
    for kf, ip in zip(r["keys"], r["ips"]):
        wg("private-key", kf)
        subprocess.run(["ip", "addr", "add", f"{ip}/32", "dev", IFACE], stderr=subprocess.DEVNULL)
        for a in r["allowed_ips"]:
            subprocess.run(["ip", "route", "replace", a, "dev", IFACE, "src", ip], check=True)
        wg("peer", r["peer_public_key"], "remove")
        wg("peer", r["peer_public_key"], "endpoint", r["endpoint"], "allowed-ips", ",".join(r["allowed_ips"]))
        deadline, last = time.monotonic() + 5, 0.0
        while time.monotonic() < deadline:
            if time.monotonic() - last > 0.5:
                last = time.monotonic()
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    u.sendto(b"\0", (r["poke"], 9))
                except OSError:
                    pass
                u.close()
            out = subprocess.run(["wg", "show", IFACE, "latest-handshakes"], stdout=subprocess.PIPE).stdout.split()
            if len(out) >= 2 and out[1] != b"0":
                done += 1
                break
            time.sleep(0.002)
    return {"done": done, "secs": round(time.monotonic() - t0, 4)}


OPS = {"tcp": op_tcp, "udp": op_udp, "probe": op_probe, "bulk": op_bulk, "bulk_streams": op_bulk_streams,
       "rr": op_rr, "handshake": op_handshake, "hs_rate": op_hs_rate}


def serve(req):
    """A worker's listeners on req['ip'] for req['ports'] (link)."""
    recs, lock = [], threading.Lock()

    def conn(c, port):
        rec = {"port": port, "mss": c.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG), "first": ""}
        with lock:
            recs.append(rec)
        buf = b""

        def note(b):
            # The stream's first 256 bytes, however they were segmented.
            if len(rec["first"]) < 512:
                rec["first"] += b[:256 - len(rec["first"]) // 2].hex()

        try:
            while True:
                b = c.recv(1 << 16)
                if not b:
                    break
                note(b)
                buf += b
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.startswith(b"down "):
                        for ch in pattern_chunks(int(line[5:])):
                            c.sendall(ch)
                        c.shutdown(socket.SHUT_WR)
                    elif line.startswith(b"up "):
                        n = int(line[3:])
                        h = hashlib.sha256()
                        h.update(buf[:n])
                        got = len(buf[:n])
                        buf = buf[n:]
                        while got < n:
                            b = c.recv(min(1 << 16, n - got))
                            if not b:
                                break
                            note(b)
                            h.update(b)
                            got += len(b)
                        c.sendall(b"ok " + h.hexdigest().encode() + b"\n")
                        c.shutdown(socket.SHUT_WR)
                    else:
                        c.sendall(f"worker-{port}:".encode() + line + b"\n")
        except OSError:
            pass
        finally:
            c.close()

    def accept(ls, port):
        while True:
            try:
                c, _a = ls.accept()
            except OSError:
                return
            threading.Thread(target=conn, args=(c, port), daemon=True).start()

    for port in req["ports"]:
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((req["ip"], port))
        ls.listen(64)
        threading.Thread(target=accept, args=(ls, port), daemon=True).start()
    print(json.dumps({"ready": True}), flush=True)
    for line in sys.stdin:
        if line.strip() == "records":
            time.sleep(0.2)
            with lock:
                out = [dict(x) for x in recs]
                recs.clear()
            print(json.dumps({"records": out}), flush=True)


def hold(req):
    """One connection kept open (send first); stdin "state": how it ended."""
    s, how = connect(req["dst"], req.get("src"))
    state = {"connect": how, "end": "open" if s else how, "recv": "", "closed_at": None}
    t0 = time.monotonic()
    if s:
        try:
            s.sendall(bytes.fromhex(req.get("send", "")))
        except OSError:
            pass

        def watch():
            got = b""
            while True:
                try:
                    b = s.recv(4096)
                except OSError:
                    state["end"] = "rst"
                    break
                if not b:
                    state["end"] = "fin"
                    break
                got += b
                state["recv"] = got[:256].hex()
            state["closed_at"] = time.monotonic() - t0

        threading.Thread(target=watch, daemon=True).start()
    print(json.dumps({"connect": how}), flush=True)
    for line in sys.stdin:
        if line.strip() == "state":
            out = dict(state)
            out["now"] = time.monotonic() - t0
            print(json.dumps(out), flush=True)


def main(argv):
    if argv == ["op"]:
        req = json.loads(sys.stdin.read())
        fn = OPS.get(req.get("op"))
        if fn is None:
            print(json.dumps({"error": "unknown op"}))
            return 2
        print(json.dumps(fn(req)))
        return 0
    if argv in (["serve"], ["hold"]):
        req = json.loads(sys.stdin.readline())
        (serve if argv == ["serve"] else hold)(req)
        return 0
    print("usage: kernel_wg.py op|serve|hold (in a box; run.py drives it)", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
