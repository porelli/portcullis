"""wg protocol replay: the cases (tests/wg_replay/run.py; spec "Proof of
equality" layer 4, ruling D2; plan 2026-12-23-rust-wg Task 20).

A case is one start of the binary (production build, real time: no
diffharness clock): a profile (people or link), the documents it starts
with, the WireGuard clients the replay brings up and its steps. Documents
are written as specs, built at write time against the wall clock
(build_vpn / build_link), so an export replays later with the same
meaning (expiry offsets, not times).

Clients (independent implementations; spec "Proof of equality" 4):

  vpnclient  tests/e2e/vpn-client (wireguard-go + gVisor netstack), one
             process per step: --probe / --dns (a fresh device each time)
  wgpeer     tests/wg_diff/peer (the same wireguard-go pins as vpn-client,
             as a long-lived device): raw TCP / UDP, bulk, a link worker
             with listeners (control :7443, data :7000)
  kernel     the kernel `wireguard` module in its own network namespace
             (kernel_wg.py): raw TCP / UDP from any source address, probes
             (TCP, UDP, ICMP), bulk, held connections, roaming, address
             changes, a link worker with listeners

Keys are the marked secrets of tests/wg_diff/generators.py: the people
role's own is secret 1, link's secret 2, client n's secret n (n >= 40).

Steps (the "do" key; client = a client's name):

  handshake  {client, wait_ms}                 the handshake answered?
  reset      {client}                          the kernel client's session
                                               forgotten (interface re-made)
  tcp        {client, dst, send | gen, close_write, wait_ms, idle_ms,
              src, sport, max}                 one connection: how it went,
                                               what came back (hex, or its
                                               length + sha256 past max)
  udp        {client, dst, hex, wait_ms, src}  one datagram: the replies
  probe      {client, dst, tcp, udp, icmp,     the reachability surface; a
              expect_no_route}                 probe whose every part had
                                               no route on the client (dst
                                               outside its AllowedIPs:
                                               nothing was sent) is a
                                               harness error unless
                                               expect_no_route=True
  dns        {client, qname, type}             vpn-client --dns
  bulk       {client, dst, dir, bytes}         up / down through the edge
                                               (or a CONNECT: link)
  hold       {client, hold, dst, send}         a connection kept open
                                               (hold = its name in held)
  held       {names, max_s}                    how / when they ended
  hs_time    {client}                          the kernel's latest
                                               handshake (compared as
                                               "unchanged since the last")
  roam       {client}                          a new source port
  readdr     {client, ip}                      a new tunnel address
  route_src  {client, dst, src}                `ip route ... src` (the
                                               source rewritten by the
                                               namespace's route)
  doc        {vpn | link}                      the document rewritten
  connect    {path, hex, then}                 link control / data CONNECT
                                               from the Hub's / a relay's
                                               address; then: a line, or
                                               a bulk command
  flood      {keys, per_key}                   initiations with a valid
                                               mac1 from unauthenticated
                                               keys; cookie replies counted
  sleep      {s}
"""
import copy
import ipaddress

DOMAIN = "portcullis.test"
PEOPLE_IP = "10.213.0.1"
LINK_IP = "10.214.0.1"
PEOPLE_KEY = 1
LINK_KEY = 2
MIB = 1 << 20

# The people role's surface, as Go answers it (Task 9's reachability
# vector): TCP 53 / 80 / 443 open, everything else RST.
ALL_PORTS = "1-65535"
UDP_SAMPLE = [1, 7, 9, 53, 67, 123, 137, 161, 443, 500, 1194, 4500, 5353, 8080, 51820, 51821, 65535]


def step(name, do, **kw):
    kw["do"] = do
    kw["name"] = name
    return kw


def client(name, kind, key, ip, role="people", **kw):
    """kw: extra_addrs, ipv6, mtu, listen_port, and allowed_ips (the
    client's own AllowedIPs, replacing its role's default)."""
    c = {"name": name, "kind": kind, "key": key, "ip": ip, "role": role}
    c.update(kw)
    return c


def client_allowed_ips(c):
    """The AllowedIPs (and so the routes) of a client's tunnel."""
    if c.get("allowed_ips"):
        return list(c["allowed_ips"])
    if c.get("role") == "link":
        return ["10.214.0.0/24", "10.213.0.1/32"]
    out = ["10.213.0.0/22"]
    if c.get("ipv6"):
        out.append("fd00:213::/64")
    return out


def routed(c, dst):
    """Whether the client's tunnel routes to dst (an address, maybe with a
    port or in brackets)."""
    host = dst
    if host.startswith("["):
        host = host[1:host.index("]")]
    elif host.count(":") == 1:
        host = host.split(":")[0]
    a = ipaddress.ip_address(host)
    return any(a in ipaddress.ip_network(n) for n in client_allowed_ips(c))


def peer(ip, key, device, expires=None):
    """A built-in peer of vpn.json: expires = seconds from the write
    (negative = expired), None = never."""
    return {"ip": ip, "key": key, "device": device, "expires": expires}


def vpn(peers, valid_for=3600, providers=None, devices=None):
    return {"peers": peers, "valid_for": valid_for, "providers": providers or [], "devices": devices or []}


def worker(wid, key, ip, state="ready"):
    return {"id": wid, "key": key, "ip": ip, "state": state}


def link(peers, relays=None):
    return {"peers": peers, "relays": relays or []}


# --- the cases --------------------------------------------------------------

def handshake():
    """Answered for a configured key; silence for an unknown key, a removed
    peer and an expired one (each client kind)."""
    clients = [
        client("k_ok", "kernel", 40, "10.213.0.5"),
        client("v_ok", "vpnclient", 41, "10.213.0.6"),
        client("p_ok", "wgpeer", 42, "10.213.0.7"),
        client("k_exp", "kernel", 43, "10.213.0.8"),
        client("v_exp", "vpnclient", 44, "10.213.0.9"),
        client("k_unk", "kernel", 45, "10.213.0.10"),
        client("v_unk", "vpnclient", 46, "10.213.0.11"),
        client("p_unk", "wgpeer", 47, "10.213.0.12"),
    ]
    doc = vpn([peer("10.213.0.5", 40, "k1"), peer("10.213.0.6", 41, "v1"), peer("10.213.0.7", 42, "p1"),
               peer("10.213.0.8", 43, "k2", expires=-30), peer("10.213.0.9", 44, "v2", expires=-30)])
    removed = vpn([peer("10.213.0.7", 42, "p1")])
    steps = [step("hs_" + c["name"], "handshake", client=c["name"],
                  wait_ms=12000 if c["name"].endswith("_ok") else 6000) for c in clients]
    steps += [
        step("remove_k_ok_v_ok", "doc", vpn=removed),
        step("reset_k_ok", "reset", client="k_ok"),
        step("hs_removed_kernel", "handshake", client="k_ok", wait_ms=6000),
        step("hs_removed_vpnclient", "handshake", client="v_ok", wait_ms=6000),
        step("p_ok_still_answered", "tcp", client="p_ok", dst=PEOPLE_IP + ":443", send=b"ping\n".hex(),
             close_write=True, wait_ms=2000),
    ]
    return {"name": "handshake", "profile": "people", "vpn": doc, "clients": clients, "steps": steps}


def spoofing():
    """allowed_ip_spoofing (Review Focus 4): a kernel client sending from
    another source address, inside the subnet (another peer's, a free one)
    or outside it, by a bound socket and by the namespace's route; its
    AllowedIPs (client side) carry the subnet. Never delivered."""
    clients = [client("k1", "kernel", 40, "10.213.0.5", extra_addrs=["10.213.0.6", "10.213.0.200", "10.99.0.7"]),
               client("k2", "kernel", 41, "10.213.0.6")]
    doc = vpn([peer("10.213.0.5", 40, "k1"), peer("10.213.0.6", 41, "k2")])
    ping = b"ping\n".hex()
    q = dns_query("www.example.org")
    steps = [step("hs_k1", "handshake", client="k1", wait_ms=12000),
             step("hs_k2", "handshake", client="k2", wait_ms=12000),
             step("own_source", "tcp", client="k1", dst=PEOPLE_IP + ":443", send=ping, close_write=True,
                  wait_ms=2000)]
    for name, src in (("other_peer", "10.213.0.6"), ("free_in_subnet", "10.213.0.200"),
                      ("outside_subnet", "10.99.0.7")):
        steps += [
            step("tcp_443_" + name, "tcp", client="k1", src=src, dst=PEOPLE_IP + ":443", send=ping,
                 close_write=True, wait_ms=3000),
            step("tcp_80_" + name, "tcp", client="k1", src=src, dst=PEOPLE_IP + ":80",
                 send=b"GET / HTTP/1.1\r\nHost: people.portcullis.test\r\n\r\n".hex(), wait_ms=3000),
            step("tcp_9_" + name, "tcp", client="k1", src=src, dst=PEOPLE_IP + ":9", send="", wait_ms=3000),
            step("udp_dns_" + name, "udp", client="k1", src=src, dst=PEOPLE_IP + ":53", hex=q, wait_ms=2000),
            step("udp_9_" + name, "udp", client="k1", src=src, dst=PEOPLE_IP + ":9", hex="00", wait_ms=1500),
            step("icmp_" + name, "probe", client="k1", src=src, dst=PEOPLE_IP, tcp="", udp=[], icmp=True),
        ]
    steps += [
        step("route_src_other_peer", "route_src", client="k1", dst=PEOPLE_IP, src="10.213.0.6"),
        step("tcp_443_by_route", "tcp", client="k1", dst=PEOPLE_IP + ":443", send=ping, close_write=True,
             wait_ms=3000),
        step("route_src_own", "route_src", client="k1", dst=PEOPLE_IP, src="10.213.0.5"),
        step("own_source_again", "tcp", client="k1", dst=PEOPLE_IP + ":443", send=ping, close_write=True,
             wait_ms=2000),
        step("k2_unaffected", "tcp", client="k2", dst=PEOPLE_IP + ":443", send=ping, close_write=True,
             wait_ms=2000),
    ]
    return {"name": "allowed_ip_spoofing", "profile": "people", "vpn": doc, "clients": clients, "steps": steps}


def reachability_people():
    """Every TCP port on .1 (vpn-client and kernel), a UDP sample and ICMP
    (kernel), other addresses in the subnet, the link address (from kh, a
    hostile kernel client whose own AllowedIPs route the link subnet into
    the tunnel: from k1 / v1 nothing would be sent), IPv6."""
    clients = [client("v1", "vpnclient", 40, "10.213.0.5"),
               client("k1", "kernel", 41, "10.213.0.6", ipv6="fd00:213::6"),
               client("kh", "kernel", 42, "10.213.0.7",
                      allowed_ips=["10.213.0.0/22", "10.214.0.0/24"])]
    doc = vpn([peer("10.213.0.5", 40, "v1"), peer("10.213.0.6", 41, "k1"), peer("10.213.0.7", 42, "kh")])
    few = "22,53,80,443,9100,51820"
    steps = [
        step("hs_k1", "handshake", client="k1", wait_ms=12000),
        step("hs_kh", "handshake", client="kh", wait_ms=12000),
        step("v1_tcp_all", "probe", client="v1", dst=PEOPLE_IP, tcp=ALL_PORTS),
        step("k1_tcp_all", "probe", client="k1", dst=PEOPLE_IP, tcp=ALL_PORTS, udp=UDP_SAMPLE, icmp=True),
    ]
    for a in ("10.213.0.2", "10.213.0.5", "10.213.0.200", "10.213.3.255", "10.213.0.0"):
        tag = a.replace(".", "_")
        steps += [step("v1_" + tag, "probe", client="v1", dst=a, tcp=few),
                  step("k1_" + tag, "probe", client="k1", dst=a, tcp=few, udp=[53, 9], icmp=True)]
    for a in (LINK_IP, "10.214.0.20"):
        tag = a.replace(".", "_")
        steps.append(step("kh_" + tag, "probe", client="kh", dst=a, tcp=few + ",3128,3129,7443",
                          udp=[53, 9, 51821], icmp=True))
    steps += [step("k1_ipv6_tcp", "tcp", client="k1", dst="[fd00:213::1]:443", send=b"ping\n".hex(),
                   close_write=True, wait_ms=2500),
              step("k1_ipv6_udp", "udp", client="k1", dst="[fd00:213::1]:53",
                   hex=dns_query("people." + DOMAIN), wait_ms=1500)]
    return {"name": "reachability_people", "profile": "people", "vpn": doc, "clients": clients, "steps": steps}


def reachability_link():
    """The link role's surface from a worker's own tunnel: no listener at
    all (every TCP port RST), a UDP sample, ICMP."""
    clients = [client("kw1", "kernel", 50, "10.214.0.20", role="link"),
               client("pw2", "wgpeer", 51, "10.214.0.21", role="link")]
    doc = link([worker("w1", 50, "10.214.0.20"), worker("w2", 51, "10.214.0.21")])
    steps = [step("hs_kw1", "handshake", client="kw1", wait_ms=12000),
             step("hs_pw2", "handshake", client="pw2", wait_ms=12000),
             step("kw1_tcp_all", "probe", client="kw1", dst=LINK_IP, tcp=ALL_PORTS, udp=UDP_SAMPLE, icmp=True),
             step("kw1_other_worker", "probe", client="kw1", dst="10.214.0.21", tcp="22,7000,7443", udp=[9],
                  icmp=True),
             step("kw1_people_addr", "probe", client="kw1", dst=PEOPLE_IP, tcp="53,80,443", udp=[53], icmp=True)]
    for port in (22, 53, 80, 443, 3128, 3129, 7443):
        steps.append(step(f"pw2_tcp_{port}", "tcp", client="pw2", dst=f"{LINK_IP}:{port}", send="", wait_ms=2500))
    return {"name": "reachability_link", "profile": "link", "link": doc, "clients": clients, "steps": steps}


def peer_sync():
    """An unchanged peer keeps its session (and its open connection) across
    a vpn.json reload; an address change keeps the session; a removed
    peer's next handshake is dropped. Observed on both Go and Rust: the
    removed peer's already-open connection stays open for at least the
    4 s held step (it is not cut at the reload); the replay records that
    and compares it, it doesn't assert a cut."""
    clients = [client("k_same", "kernel", 40, "10.213.0.5"),
               client("k_move", "kernel", 41, "10.213.0.6"),
               client("k_gone", "kernel", 42, "10.213.0.7")]
    doc = vpn([peer("10.213.0.5", 40, "a"), peer("10.213.0.6", 41, "b"), peer("10.213.0.7", 42, "c")])
    after = vpn([peer("10.213.0.5", 40, "a"), peer("10.213.0.9", 41, "b")])
    ping = b"ping\n".hex()
    steps = [step("hs_" + c["name"], "handshake", client=c["name"], wait_ms=12000) for c in clients]
    steps += [step("hs_time_" + c["name"], "hs_time", client=c["name"]) for c in clients]
    steps += [
        step("hold_same", "hold", client="k_same", hold="same", dst=PEOPLE_IP + ":443", send=ping),
        step("hold_gone", "hold", client="k_gone", hold="gone", dst=PEOPLE_IP + ":443", send=ping),
        step("reload", "doc", vpn=after),
        step("readdr_k_move", "readdr", client="k_move", ip="10.213.0.9"),
        step("watch", "held", names=["same", "gone"], max_s=4.0),
        step("same_new_conn", "tcp", client="k_same", dst=PEOPLE_IP + ":443", send=ping, close_write=True,
             wait_ms=2000),
        step("move_new_addr", "tcp", client="k_move", dst=PEOPLE_IP + ":443", send=ping, close_write=True,
             wait_ms=2500),
        step("move_old_addr", "tcp", client="k_move", src="10.213.0.6", dst=PEOPLE_IP + ":443", send=ping,
             close_write=True, wait_ms=2500),
        step("gone_next_packet", "tcp", client="k_gone", dst=PEOPLE_IP + ":443", send=ping, close_write=True,
             wait_ms=3000),
        step("hs_time_after_same", "hs_time", client="k_same"),
        step("hs_time_after_move", "hs_time", client="k_move"),
        step("watch_same_still", "held", names=["same"], max_s=1.0),
    ]
    return {"name": "peer_sync", "profile": "people", "vpn": doc, "clients": clients, "steps": steps}


def roaming():
    """A client changing its source port keeps working (the kernel client's
    listen port changed mid-session; vpn-client's every run is a new port)."""
    clients = [client("k1", "kernel", 40, "10.213.0.5", listen_port=41001),
               client("v1", "vpnclient", 41, "10.213.0.6")]
    doc = vpn([peer("10.213.0.5", 40, "k1"), peer("10.213.0.6", 41, "v1")])
    ping = b"ping\n".hex()
    steps = [step("hs_k1", "handshake", client="k1", wait_ms=12000),
             step("before", "tcp", client="k1", dst=PEOPLE_IP + ":443", send=ping, close_write=True, wait_ms=2000),
             step("roam", "roam", client="k1"),
             step("after", "tcp", client="k1", dst=PEOPLE_IP + ":443", send=ping, close_write=True, wait_ms=3000),
             step("roam_again", "roam", client="k1"),
             step("after_again", "probe", client="k1", dst=PEOPLE_IP, tcp="53,80,443,9", udp=[], icmp=True),
             step("v1_run1", "dns", client="v1", qname="people." + DOMAIN, type="A"),
             step("v1_run2", "dns", client="v1", qname="people." + DOMAIN, type="A")]
    return {"name": "roaming", "profile": "people", "vpn": doc, "clients": clients, "steps": steps}


def mtu_people():
    """The SYN-ACK's MSS (the kernel client's interface MTU above the
    role's, so the role's MSS decides) and 1 MiB up and down byte-correct
    over the people role (kernel and wireguard-go)."""
    clients = [client("k1", "kernel", 40, "10.213.0.5", mtu=1420),
               client("p1", "wgpeer", 41, "10.213.0.6")]
    doc = vpn([peer("10.213.0.5", 40, "k1"), peer("10.213.0.6", 41, "p1")])
    steps = [step("hs_k1", "handshake", client="k1", wait_ms=12000),
             step("hs_p1", "handshake", client="p1", wait_ms=12000)]
    for port in (443, 80, 53):
        steps.append(step(f"mss_{port}", "tcp", client="k1", dst=f"{PEOPLE_IP}:{port}", send="", wait_ms=300,
                          mss=True))
    for c in ("k1", "p1"):
        steps += [step(f"{c}_up_1mib", "bulk", client=c, dst=PEOPLE_IP + ":443", dir="up", bytes=MIB),
                  step(f"{c}_down_1mib", "bulk", client=c, dst=PEOPLE_IP + ":443", dir="down", bytes=MIB)]
    return {"name": "mtu_people", "profile": "people", "vpn": doc, "clients": clients, "steps": steps}


def dns():
    """DNS through the tunnel and the resolver: vpn-client --dns, raw
    queries over UDP and TCP from the kernel client (the answers by bytes,
    the upstream's queries with the id masked)."""
    clients = [client("v1", "vpnclient", 40, "10.213.0.5"), client("k1", "kernel", 41, "10.213.0.6")]
    doc = vpn([peer("10.213.0.5", 40, "v1"), peer("10.213.0.6", 41, "k1")])
    steps = [step("hs_k1", "handshake", client="k1", wait_ms=12000)]
    for name, typ in (("people." + DOMAIN, "A"), ("people." + DOMAIN, "AAAA"), (DOMAIN, "A"),
                      ("www.example.org", "A"), ("nx.example.org", "A"), ("alias.example.org", "A")):
        steps.append(step(f"v1_{name}_{typ}", "dns", client="v1", qname=name, type=typ))
    for name, typ in (("people." + DOMAIN, "A"), ("www.example.org", "AAAA"), ("big.example.org", "TXT")):
        q = dns_query(name, typ)
        steps.append(step(f"k1_udp_{name}_{typ}", "udp", client="k1", dst=PEOPLE_IP + ":53", hex=q, wait_ms=2000))
        steps.append(step(f"k1_tcp_{name}_{typ}", "tcp", client="k1", dst=PEOPLE_IP + ":53",
                          send=(len(bytes.fromhex(q)).to_bytes(2, "big").hex() + q), wait_ms=2000, idle_ms=300))
    return {"name": "dns", "profile": "people", "vpn": doc, "clients": clients, "steps": steps}


def http80():
    """people :80's 308 bytes (and its refusals), by kernel and wireguard-go."""
    clients = [client("k1", "kernel", 40, "10.213.0.5"), client("p1", "wgpeer", 41, "10.213.0.6")]
    doc = vpn([peer("10.213.0.5", 40, "k1"), peer("10.213.0.6", 41, "p1")])
    steps = [step("hs_k1", "handshake", client="k1", wait_ms=12000),
             step("hs_p1", "handshake", client="p1", wait_ms=12000)]
    reqs = [("get", b"GET /x?y=1 HTTP/1.1\r\nHost: people.portcullis.test\r\n\r\n"),
            ("other_host", b"GET / HTTP/1.1\r\nHost: hub.portcullis.test\r\n\r\n"),
            ("head", b"HEAD / HTTP/1.1\r\nHost: people.portcullis.test\r\n\r\n"),
            ("http10", b"GET / HTTP/1.0\r\n\r\n"),
            ("garbage", b"\x00\x01\x02\r\n\r\n")]
    for c in ("k1", "p1"):
        for n, raw in reqs:
            steps.append(step(f"{c}_{n}", "tcp", client=c, dst=PEOPLE_IP + ":80", send=raw.hex(), wait_ms=2000,
                              idle_ms=400, http=True))
    return {"name": "http80", "profile": "people", "vpn": doc, "clients": clients, "steps": steps}


def handoff443():
    """The PROXY header Traefik receives carries the tunnel source: the
    kernel client's from a fixed source port (exact), wireguard-go's port
    by shape (gVisor's choice)."""
    clients = [client("k1", "kernel", 40, "10.213.0.5"), client("p1", "wgpeer", 41, "10.213.0.6")]
    doc = vpn([peer("10.213.0.5", 40, "k1"), peer("10.213.0.6", 41, "p1")])
    steps = [step("hs_k1", "handshake", client="k1", wait_ms=12000),
             step("hs_p1", "handshake", client="p1", wait_ms=12000),
             step("k1_fixed_port", "tcp", client="k1", dst=PEOPLE_IP + ":443", sport=40443,
                  send=b"ping\nsecond line\n".hex(), close_write=True, wait_ms=2000),
             step("k1_no_payload", "tcp", client="k1", dst=PEOPLE_IP + ":443", sport=40444, send="",
                  close_write=True, wait_ms=2000),
             step("p1_any_port", "tcp", client="p1", dst=PEOPLE_IP + ":443", send=b"ping\n".hex(),
                  close_write=True, wait_ms=2000)]
    return {"name": "handoff443", "profile": "people", "vpn": doc, "clients": clients, "steps": steps}


def link_case():
    """A worker key dials in (kernel and wireguard-go workers); control
    and data CONNECTs reach the worker through the tunnel; 1 MiB down and
    up over link; a revoke (link.json without the worker) drops its
    handshake and cuts its streams."""
    from generators import bearer, sha256_hex  # noqa: F401  (tests/wg_diff on sys.path)
    clients = [client("kw1", "kernel", 50, "10.214.0.20", role="link"),
               client("pw2", "wgpeer", 51, "10.214.0.21", role="link")]
    relays = [{"token": 1, "instance": "inst1", "server": "w1"}, {"token": 2, "instance": "inst2", "server": "w2"}]
    doc = link([worker("w1", 50, "10.214.0.20"), worker("w2", 51, "10.214.0.21")], relays=relays)
    revoked = link([worker("w2", 51, "10.214.0.21")], relays=[relays[1]])

    def ctl(ip, port=7443):
        return f"CONNECT {ip}:{port} HTTP/1.1\r\nHost: {ip}:{port}\r\n\r\n".encode().hex()

    def data(tok, inst):
        t = f"{inst}.web.relay:8080"
        return {"token_hex": f"CONNECT {t} HTTP/1.1\r\nHost: {t}\r\nProxy-Authorization: Bearer ".encode().hex(),
                "token": tok, "tail_hex": b"\r\n\r\n".hex()}

    steps = [step("hs_kw1", "handshake", client="kw1", wait_ms=12000),
             step("hs_pw2", "handshake", client="pw2", wait_ms=12000),
             step("control_kw1", "connect", path="control", hex=ctl("10.214.0.20"), then="line"),
             step("control_pw2", "connect", path="control", hex=ctl("10.214.0.21"), then="line"),
             step("data_kw1", "connect", path="data", request=data(1, "inst1"), then="line"),
             step("data_pw2", "connect", path="data", request=data(2, "inst2"), then="line"),
             step("control_kw1_down_1mib", "connect", path="control", hex=ctl("10.214.0.20"),
                  then="down", bytes=MIB),
             step("control_kw1_up_1mib", "connect", path="control", hex=ctl("10.214.0.20"), then="up", bytes=MIB),
             step("data_kw1_down_1mib", "connect", path="data", request=data(1, "inst1"), then="down", bytes=MIB),
             step("control_unknown", "connect", path="control", hex=ctl("10.214.0.29"), then="line"),
             step("hold_control_kw1", "connect", path="control", hex=ctl("10.214.0.20"), then="hold", hold="ctl1"),
             step("hold_data_kw1", "connect", path="data", request=data(1, "inst1"), then="hold", hold="dat1"),
             step("hold_control_pw2", "connect", path="control", hex=ctl("10.214.0.21"), then="hold", hold="ctl2"),
             step("revoke_w1", "doc", link=revoked),
             step("watch_revoked", "held", names=["ctl1", "dat1", "ctl2"], max_s=4.0),
             step("reset_kw1", "reset", client="kw1"),
             step("hs_kw1_revoked", "handshake", client="kw1", wait_ms=6000),
             step("control_kw1_revoked", "connect", path="control", hex=ctl("10.214.0.20"), then="line"),
             step("control_pw2_after", "connect", path="control", hex=ctl("10.214.0.21"), then="line")]
    return {"name": "link", "profile": "link", "link": doc, "clients": clients, "steps": steps}


def load():
    """A handshake flood from 2000 unauthenticated keys (initiations with a
    valid mac1, random bodies): no crash, cookie replies under load,
    nothing delivered; a configured peer still gets through afterwards.
    The threshold and the rate limiter differ (transport class
    handshake-under-load): the counts are reported, compared by shape."""
    clients = [client("k1", "kernel", 40, "10.213.0.5")]
    doc = vpn([peer("10.213.0.5", 40, "k1")])
    steps = [step("hs_k1", "handshake", client="k1", wait_ms=12000),
             step("flood", "flood", keys=2000, per_key=2),
             step("sleep", "sleep", s=2.5),
             step("reset_k1", "reset", client="k1"),
             step("hs_k1_after", "handshake", client="k1", wait_ms=15000),
             step("k1_after", "tcp", client="k1", dst=PEOPLE_IP + ":443", send=b"ping\n".hex(), close_write=True,
                  wait_ms=2000)]
    return {"name": "load", "profile": "people", "vpn": doc, "clients": clients, "steps": steps}


def cases():
    return [handshake(), spoofing(), reachability_people(), reachability_link(), peer_sync(), roaming(),
            mtu_people(), dns(), http80(), handoff443(), link_case(), load()]


# --- helpers ----------------------------------------------------------------

QTYPES = {"A": 1, "AAAA": 28, "TXT": 16}


def dns_query(name, qtype="A", qid=0x4242):
    """A query with EDNS 1232 (hex): what a stub sends."""
    out = qid.to_bytes(2, "big") + bytes.fromhex("0100") + (1).to_bytes(2, "big") + bytes(4) + (1).to_bytes(2, "big")
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    out += b"\0" + QTYPES[qtype].to_bytes(2, "big") + (1).to_bytes(2, "big")
    out += b"\0" + (41).to_bytes(2, "big") + (1232).to_bytes(2, "big") + bytes(4) + bytes(2)
    return out.hex()


def validate(cs):
    """A case list run.py can run: unique names, every step's client
    declared, kinds known. Returns the problems."""
    bad = []
    seen = set()
    kinds = {"kernel", "vpnclient", "wgpeer"}
    known = {"handshake", "reset", "tcp", "udp", "probe", "dns", "bulk", "hold", "held", "hs_time", "roam",
             "readdr", "route_src", "doc", "connect", "flood", "sleep"}
    for c in cs:
        if c["name"] in seen:
            bad.append(f"{c['name']}: duplicate case")
        seen.add(c["name"])
        names = {x["name"]: x for x in c["clients"]}
        if len(names) != len(c["clients"]):
            bad.append(f"{c['name']}: duplicate client")
        for x in c["clients"]:
            if x["kind"] not in kinds:
                bad.append(f"{c['name']}: {x['name']}: kind {x['kind']}")
        steps = set()
        for s in c["steps"]:
            if s["name"] in steps:
                bad.append(f"{c['name']}: duplicate step {s['name']}")
            steps.add(s["name"])
            if s["do"] not in known:
                bad.append(f"{c['name']}: {s['name']}: unknown action {s['do']}")
            if "client" in s and s["client"] not in names:
                bad.append(f"{c['name']}: {s['name']}: unknown client {s['client']}")
            if s["do"] in ("dns",) and names.get(s.get("client"), {}).get("kind") != "vpnclient":
                bad.append(f"{c['name']}: {s['name']}: dns is vpn-client's")
            if s["do"] in ("hold", "roam", "readdr", "route_src", "hs_time", "reset", "udp", "probe") \
                    and names.get(s.get("client"), {}).get("kind") == "wgpeer" and s["do"] != "udp":
                bad.append(f"{c['name']}: {s['name']}: {s['do']} needs the kernel client")
            if s["do"] == "probe" and names.get(s.get("client"), {}).get("kind") == "vpnclient" \
                    and (s.get("udp") or s.get("icmp") or s.get("src")):
                bad.append(f"{c['name']}: {s['name']}: vpn-client probes TCP only")
            cl = names.get(s.get("client"))
            if s["do"] == "probe" and cl and not s.get("expect_no_route") and not routed(cl, s["dst"]):
                bad.append(f"{c['name']}: {s['name']}: {s['dst']} is outside {cl['name']}'s AllowedIPs "
                           f"(no route: nothing would be sent); probe from a client that routes there")
    return bad


def by_name(cs):
    return {c["name"]: copy.deepcopy(c) for c in cs}
