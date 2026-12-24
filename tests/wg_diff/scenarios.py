"""wg differential harness: the scenarios (tests/wg_diff/run.py).

A scenario is one start of the binary: a profile (which roles, which
limits), the files it starts with (vpn.json, link.json, keys), the WireGuard
peers the harness brings up (people clients, link workers) and its steps.
Each step is one action; run.py records what both sides did after it
(run.py's docstring lists the components).

Actions (the "do" key):

  clock        set (RFC 3339) or advance (seconds) the clock file
  vpn_doc      write vpn.json (doc, or raw hex; none = remove it) and wait
               for the watcher (2 s poll); held connections closed during
               the wait are the "immediate" close class
  link_doc     the same for link.json
  edge         a gateway connection: from (an address name of net.py) to
               wg's VPN address on port, chunks [(hex, pause ms)], close
               the write side, read until the edge ends or wait_ms; hold =
               keep it open under that name
  held_send    a line on a held connection and its answer
  held_watch   wait for the held connections to end: the close class
               (within_2s = the recheck tick, at_5s, open)
  held_close   close held connections (the client side)
  connect      a raw HTTP request to link.control (from the Hub's address)
               or link.data (from a relay's), then a payload line on a 200
  dns          a DNS message through a people client to 10.213.0.1:53
               (udp or tcp)
  people_http  raw HTTP through a people client to 10.213.0.1:80
  people_edge  a TCP connection through a people client to 10.213.0.1:443
               (the edge's built-in path)
  agent        set worker's agent answer (the next /metrics scrapes it)
  status_port  raw HTTP to the status port (pod profile), hold = keep it
  sleep        wall-clock seconds
  status       wait for a fresh status.json write and record it

Every step's /metrics is taken (a GET, which also scrapes the agents).
"""
import datetime as dt

import fake_agent
import generators as g
import net

T0 = dt.datetime(2031, 3, 4, 5, 6, 7, tzinfo=dt.timezone.utc)
CLIENT = "100.64.0.7"


def step(name, do, **kw):
    kw["do"] = do
    kw["name"] = name
    return kw


def edge(name, chunks, src="gw1", port=9001, close_write=True, wait_ms=1500, hold=None):
    if isinstance(chunks, (bytes, bytearray)):
        chunks = [(bytes(chunks).hex(), 0)]
    return step(name, "edge", src=src, port=port, chunks=[list(c) for c in chunks], close_write=close_write,
                wait_ms=wait_ms, hold=hold)


def hs_doc(keys, now=T0, devices=None, providers=None, **kw):
    if devices is None:
        devices = [(CLIENT, "hs", "alice", "hs:1", None), ("100.64.0.8", "hs", "alice", "hs:2", None),
                   ("100.64.0.9", "hs", "bob", "hs:3", None)]
    if providers is None:
        providers = [g.hs_provider()]
    return g.vpn_doc(now, keys, providers=providers, devices=devices, **kw)


def ping(client=CLIENT, sport=40000):
    return g.v2(client, sport) + b"ping\n"


def scenarios(keys, seed):
    out = []
    out += admission(keys)
    out += [proxy_corpus(keys), gateways(keys), caps(keys), pressure(keys), rechecks(keys), doc_writes(keys),
            slow_header(keys), people(keys, seed), link(keys)] + agents(keys) + [status_port(keys)]
    # status.json is compared on status steps (it is written every 10 s):
    # every scenario ends with one, before the harness's stop (ruling,
    # Task 19 fix round 1; PORTING "Differential harness", D3).
    for s in out:
        if s["steps"][-1]["do"] != "status":
            s["steps"].append(step("final_status", "status"))
    return out


# --- the edge -------------------------------------------------------------

def admission(keys):
    """edge_admission's generator: one scenario per document."""
    out = []
    for doc_name, text, now, cases in g.edge_admission():
        steps = []
        for c in cases:
            steps.append(step(c["name"] + ":clock", "clock", set=c["now"]))
            chunks = [(ch["hex"], ch["pause_ms"]) for ch in c["chunks"] or []]
            steps.append(edge(c["name"], chunks, port=c["local_port"], close_write=c["close_write"],
                              wait_ms=max(c["wait_ms"], 1500) if "slow" not in c["name"] else 7000))
        out.append({"name": "admission_" + doc_name, "profile": "edge", "clock": now,
                    "vpn": None if text is None else {"raw": text.encode().hex()}, "steps": steps})
    return out


def proxy_corpus(keys):
    steps = [edge(n, h + (b"ping\n" if h else b""), wait_ms=1500) for n, h in g.proxy_corpus()]
    steps.append(step("status", "status"))
    return {"name": "edge_proxy_corpus", "profile": "edge", "vpn": hs_doc(keys), "steps": steps}


def gateways(keys):
    """The gateway check: the provider's own gateway, another provider's,
    a non-gateway address; two providers on their ports."""
    provs = [g.hs_provider(), g.hs_provider(port=9002, gateway=net.ADDR["gw2"], ranges=["10.50.0.0/24"], pid="tm")]
    devs = [(CLIENT, "hs", "alice", "hs:1", None), ("10.50.0.1", "tm", "carol", "tm:1", None)]
    doc = hs_doc(keys, providers=provs, devices=devs)
    return {"name": "edge_gateways", "profile": "edge", "vpn": doc, "steps": [
        edge("hs_from_hs_gateway", ping()),
        edge("hs_from_tm_gateway", ping(), src="gw2"),
        edge("hs_from_nongateway", ping(), src="nongw"),
        edge("tm_from_tm_gateway", ping("10.50.0.1"), src="gw2", port=9002),
        edge("tm_claims_hs_device", ping(), src="gw2", port=9002),
        edge("hs_claims_tm_device", ping("10.50.0.1")),
        edge("unwired_port", ping(), port=9003),
        edge("people_port_on_vpn_addr", ping(), port=443),
        step("status", "status"),
    ]}


def caps(keys):
    """Client, user and provider caps (WG_EDGE_MAX_PER_*): busy. The
    user's third connection through one provider from another device is
    the pinned edge-user-cap-per-provider class (Rust's sub-cap 2): Go
    holds it, Rust refuses it, so it is closed at once (a4_closed) and
    both sides hold the same five before the provider cap is reached;
    otherwise every later count would differ by that one connection."""
    held = []

    def hold(name, client, wait=600):
        held.append(name)
        return edge(name, ping(client), close_write=False, wait_ms=wait, hold=name)

    return {"name": "edge_caps", "profile": "edge",
            "env": {"WG_EDGE_MAX_PER_CLIENT": "2", "WG_EDGE_MAX_PER_USER": "4", "WG_EDGE_MAX_PER_PROVIDER": "6"},
            "vpn": hs_doc(keys, devices=[(CLIENT, "hs", "alice", "hs:1", None),
                                          ("100.64.0.8", "hs", "alice", "hs:2", None),
                                          ("100.64.0.9", "hs", "bob", "hs:3", None),
                                          ("100.64.0.10", "hs", "dave", "hs:4", None),
                                          ("100.64.0.11", "hs", "erin", "hs:5", None)]),
            "steps": [
                hold("a1", CLIENT), hold("a2", CLIENT),
                edge("a3_client_cap", ping(CLIENT)),
                hold("a4_second_device", "100.64.0.8"),
                step("a4_closed", "held_close", names=["a4_second_device"]),
                hold("b1", "100.64.0.9"), hold("b2", "100.64.0.9"),
                hold("d1", "100.64.0.10"), hold("d2", "100.64.0.10"),
                edge("provider_cap", ping("100.64.0.11")),
                step("status", "status"),
                step("close_all", "held_close", names=held),
                edge("after_close", ping()),
            ]}


def pressure(keys):
    """Pressure: over 50 % of a 4-connection provider, a new connection
    closes the heaviest user's sessions idle for 1 s (by the clock)."""
    return {"name": "edge_pressure", "profile": "edge",
            "env": {"WG_EDGE_MAX_PER_PROVIDER": "4", "WG_EDGE_MAX_PER_USER": "4", "WG_EDGE_MAX_PER_CLIENT": "4",
                    "WG_EDGE_PRESSURE_PERCENT": "50", "WG_EDGE_PRESSURE_IDLE": "1s"},
            "vpn": hs_doc(keys),
            "steps": [
                edge("a1", ping(CLIENT), close_write=False, wait_ms=600, hold="a1"),
                edge("a2", ping(CLIENT), close_write=False, wait_ms=600, hold="a2"),
                step("idle", "clock", advance=5),
                edge("b1_relieves", ping("100.64.0.9"), close_write=False, wait_ms=600, hold="b1"),
                step("watch", "held_watch", names=["a1", "a2", "b1"], max_s=3.5),
                step("close", "held_close", names=["a1", "a2", "b1"]),
            ]}


def rechecks(keys):
    """Admitted sessions re-checked: by the clock (device expiry, stale map,
    valid_until, idle, lifetime) at the 2 s tick, by a new document at
    once."""
    devs = [(CLIENT, "hs", "alice", "hs:1", 30), ("100.64.0.8", "hs", "alice", "hs:2", None),
            ("100.64.0.9", "hs", "bob", "hs:3", None)]
    steps = [
        edge("expiring", ping(CLIENT), close_write=False, wait_ms=600, hold="exp"),
        edge("keeps", ping("100.64.0.8"), close_write=False, wait_ms=600, hold="keep"),
        edge("revoked_later", ping("100.64.0.9"), close_write=False, wait_ms=600, hold="rev"),
        step("device_expires", "clock", advance=40, watch=["exp", "keep"], max_s=3.5),
        step("keep_alive", "held_send", hold="keep", hex=b"still\n".hex()),
        step("revoke_doc", "vpn_doc", doc=hs_doc(keys, now=T0 + dt.timedelta(seconds=40), devices=devs[1:2])),
        step("watch_revoked", "held_watch", names=["rev", "keep"], max_s=1.0),
        step("stale_by_clock", "clock", advance=200, watch=["keep"], max_s=3.5),
        step("refresh_doc", "vpn_doc", doc=hs_doc(keys, now=T0 + dt.timedelta(seconds=240), devices=devs[1:])),
        edge("idle_one", ping("100.64.0.9"), close_write=False, wait_ms=600, hold="idle"),
        step("idle_hour", "clock", advance=3600 + 1, watch=["idle"], max_s=3.5),
        step("status", "status"),
    ]
    return {"name": "edge_rechecks", "profile": "edge", "vpn": hs_doc(keys, devices=devs), "steps": steps}


def doc_writes(keys):
    """Documents written mid-flight: re-slotted between the header's two
    halves (the pinned edge-stale-ingress class), the gateway moved under
    an admitted session (rebound), removed (no_doc), unparseable, followed
    by a "}" (the pinned vpndoc-trailing-close class), expired."""
    doc = hs_doc(keys)
    hdr = g.v2(CLIENT, 40000)
    reslot = hs_doc(keys, providers=[g.hs_provider(port=9005)])
    moved = hs_doc(keys, providers=[g.hs_provider(gateway=net.ADDR["gw3"])])
    return {"name": "edge_doc_writes", "profile": "edge", "vpn": doc, "steps": [
        edge("half_header", [(hdr[:10].hex(), 0)], close_write=False, wait_ms=200, hold="half"),
        step("reslot", "vpn_doc", doc=reslot),
        step("rest_of_header", "held_send", hold="half", hex=(hdr[10:] + b"ping\n").hex(), wait_ms=1500),
        step("watch_half", "held_watch", names=["half"], max_s=3.5),
        step("back", "vpn_doc", doc=doc),
        edge("admitted", ping(), close_write=False, wait_ms=600, hold="adm"),
        step("gateway_moved", "vpn_doc", doc=moved),
        step("watch_rebound", "held_watch", names=["adm"], max_s=1.0),
        edge("old_gateway", ping()),
        edge("new_gateway", ping(), src="gw3"),
        step("removed", "vpn_doc", doc=None),
        edge("no_doc", ping(), src="gw3"),
        step("status_no_doc", "status"),
        step("garbage", "vpn_doc", raw=b"{not json".hex()),
        edge("garbage_doc", ping(), src="gw3"),
        step("expired", "vpn_doc", doc=hs_doc(keys, valid_for=-10)),
        edge("expired_doc", ping()),
        step("status_expired", "status"),
        # Last: the pinned class leaves Go with a document and Rust without.
        step("trailing_close", "vpn_doc", raw=(g.dump(doc) + b"}").hex()),
        edge("trailing_close_doc", ping()),
        step("status_trailing", "status"),
    ]}


def slow_header(keys):
    """The 5 s header timeout (slow_header) and a header that arrives just
    in time."""
    hdr = g.v2(CLIENT, 40000)
    return {"name": "edge_slow_header", "profile": "edge", "vpn": hs_doc(keys), "steps": [
        edge("nothing_sent", b"", close_write=False, wait_ms=0, hold="s0"),
        edge("half_sent", [(hdr[:20].hex(), 0)], close_write=False, wait_ms=0, hold="s1"),
        step("watch_timeout", "held_watch", names=["s0", "s1"], max_s=7.0),
        edge("in_time", [(hdr[:20].hex(), 0), ((hdr[20:] + b"ping\n").hex(), 3500)], wait_ms=1500),
    ]}


# --- people ---------------------------------------------------------------

def people(keys, seed):
    """The people role: its peers, DNS by bytes (the rewrite, forwarding,
    malformed messages; UDP and TCP), :80 and the edge's built-in path.
    client3 is no peer of the document (no handshake answered)."""
    expired = [("10.213.0.5", "client1", "b1", None), ("10.213.0.6", "client2", "b2", -10)]
    doc = g.vpn_doc(T0, keys, peers=expired)
    steps = []
    for n, q in g.dns_corpus():
        steps.append(step("udp_" + n, "dns", peer="client1", proto="udp", hex=q.hex()))
    for n, q in g.dns_corpus()[:12] + [x for x in g.dns_corpus() if x[0] in ("forward_big", "pointer_loop",
                                                                               "short_header", "empty")]:
        steps.append(step("tcp_" + n, "dns", peer="client1", proto="tcp", hex=q.hex()))
    for n, raw in [
        ("http_get", b"GET /x?y=1 HTTP/1.1\r\nHost: people.portcullis.test\r\n\r\n"),
        ("http_no_host", b"GET / HTTP/1.1\r\n\r\n"),
        ("http_host_port", b"GET / HTTP/1.1\r\nHost: hub.portcullis.test:8080\r\n\r\n"),
        ("http_head", b"HEAD / HTTP/1.1\r\nHost: a.example\r\n\r\n"),
        ("http_post", b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\n\r\nabc"),
        ("http_bad", b"\x00\x01\x02\r\n\r\n"),
        ("http_10", b"GET / HTTP/1.0\r\n\r\n"),
    ]:
        steps.append(step(n, "people_http", peer="client1", hex=raw.hex()))
    steps += [
        step("edge_builtin", "people_edge", peer="client1", hex=b"ping\n".hex()),
        step("expired_peer_edge", "people_edge", peer="client2", hex=b"ping\n".hex()),
        step("unknown_peer_dns", "dns", peer="client3", proto="udp", hex=g.query("www.example.org").hex()),
        step("status", "status"),
    ]
    return {"name": "people", "profile": "people", "vpn": doc,
            "peers": [{"name": "client1", "kind": "client", "ip": "10.213.0.5"},
                      {"name": "client2", "kind": "client", "ip": "10.213.0.6"},
                      {"name": "client3", "kind": "client", "ip": "10.213.0.7", "no_handshake": True}],
            "steps": steps}


# --- link -----------------------------------------------------------------

def _relays():
    return [(g.bearer(1), "inst1", "w1"), (g.bearer(2), "inst2", "w1"), (g.bearer(3), "inst3", "w2")]


def link(keys):
    """link.control and link.data CONNECT corpora; a worker removed with a
    stream open (revoked); a not-ready worker."""
    peers = [("w1", "worker1", "10.214.0.20", "ready"), ("w2", "worker2", "10.214.0.21", "enrolling")]
    doc = g.link_doc(T0, keys, peers=peers, relays=_relays())
    steps = []
    for n, raw in g.control_corpus():
        steps.append(step("control_" + n, "connect", path="control", hex=raw.hex()))
    for n, raw in g.data_corpus(g.bearer(1), g.bearer(2), g.bearer(9)):
        steps.append(step(n, "connect", path="data", hex=raw.hex()))
    steps += [
        step("data_not_ready_server", "connect", path="data",
             hex=f"CONNECT inst3.web.relay:8080 HTTP/1.1\r\nProxy-Authorization: Bearer {g.bearer(3)}\r\n\r\n".encode().hex()),
        step("control_open", "connect", path="control", hold="ctl",
             hex=b"CONNECT 10.214.0.20:7443 HTTP/1.1\r\nHost: x\r\n\r\n".hex()),
        step("worker_removed", "link_doc", doc=g.link_doc(T0, keys, peers=peers[1:], relays=[])),
        step("watch_revoked", "held_watch", names=["ctl"], max_s=3.5),
        step("control_after_removal", "connect", path="control",
             hex=b"CONNECT 10.214.0.20:7443 HTTP/1.1\r\nHost: x\r\n\r\n".hex()),
        step("status", "status"),
    ]
    return {"name": "link", "profile": "link", "link": doc,
            "peers": [{"name": "worker1", "kind": "worker", "ip": "10.214.0.20", "id": "w1"}],
            "steps": steps}


def agents(keys):
    """Agent forgery: every answer of fake_agent.agent_corpus(), scraped
    through /metrics. The answers of a pinned class (gzip:
    agent-content-encoding, help_not_utf8: agent-body-help-not-utf8) leave
    Go exposing series Rust refused, so each is the last step of its own
    scenario (after an honest scrape): no later step inherits that."""
    doc = g.link_doc(T0, keys)
    corpus = dict(fake_agent.agent_corpus())
    pinned = ("gzip", "help_not_utf8")

    def scen(name, names):
        return {"name": name, "profile": "link", "link": doc,
                "peers": [{"name": "worker1", "kind": "worker", "ip": "10.214.0.20", "id": "w1"}],
                "steps": [step(n, "agent", peer="worker1", hex=corpus[n].hex()) for n in names]}

    return ([scen("link_agents", [n for n in corpus if n not in pinned])]
            + [scen("link_agents_" + p, ["honest", p]) for p in pinned])


# --- the status port ------------------------------------------------------

def status_port(keys):
    """The status port's bounds (pod mode): 4 connection slots, keep-alive
    off, GET /v1/status only, 16 KiB of header."""
    get = b"GET /v1/status HTTP/1.1\r\nHost: wg\r\n\r\n"
    steps = [
        step("get", "status_port", hex=get.hex()),
        step("head", "status_port", hex=b"HEAD /v1/status HTTP/1.1\r\nHost: wg\r\n\r\n".hex()),
        step("post", "status_port", hex=b"POST /v1/status HTTP/1.1\r\nHost: wg\r\nContent-Length: 0\r\n\r\n".hex()),
        step("query", "status_port", hex=b"GET /v1/status?x=1 HTTP/1.1\r\nHost: wg\r\n\r\n".hex()),
        step("encoded", "status_port", hex=b"GET /v1/%73tatus HTTP/1.1\r\nHost: wg\r\n\r\n".hex()),
        step("other_path", "status_port", hex=b"GET /metrics HTTP/1.1\r\nHost: wg\r\n\r\n".hex()),
        step("two_requests", "status_port", hex=(get + get).hex()),
        step("http10", "status_port", hex=b"GET /v1/status HTTP/1.0\r\n\r\n".hex()),
        step("big_header", "status_port",
             hex=(b"GET /v1/status HTTP/1.1\r\nHost: wg\r\nX: " + b"a" * 20000 + b"\r\n\r\n").hex()),
        step("garbage", "status_port", hex=b"\x16\x03\x01\x00\x05hello".hex()),
    ]
    for i in range(4):
        steps.append(step(f"slot{i}", "status_port", hex="", hold=f"slot{i}"))
    steps += [
        step("fifth_waits", "status_port", hex=get.hex(), wait_ms=1500),
        step("watch_slots", "held_watch", names=[f"slot{i}" for i in range(4)], max_s=7.0),
        step("after_slots", "status_port", hex=get.hex()),
    ]
    return {"name": "status_port", "profile": "pod", "vpn": hs_doc(keys), "steps": steps}
