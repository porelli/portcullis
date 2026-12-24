#!/usr/bin/env python3
"""Build fuzz/seeds/<target>/ for wg's fuzz targets.

Stdlib only, deterministic (fixed programs, no randomness): run it from
anywhere, `python3 -I wg/fuzz/make_seeds.py`, and commit the result.
`make_seeds.py <dir>` writes into <dir> instead (`rust-hardening.sh seeds`
compares that with the committed fuzz/seeds/).
Each seed is a small program in the encoding fuzz/src/harness.rs reads
(its module docs list the operations): TCP handshakes, data, closes and
aborts, dials answered and refused, fragment sequences (in order,
reversed, overlapping, past the 65515-byte bound, tombstone and block
floods, expiry), and on the tunnel a real client's handshake, data,
roaming, replay, cookies under load and malformed shapes, and DNS
messages (compressed or not, truncated to 512 / 1232 / 600, EDNS options,
TSIG, many record types, partial records, malformed), and resolver
requests with upstream replies (rewritten, out of scope, no upstream,
truncated, refused from the header or after unpacking, ignored), and agent
responses (identity, chunked, a refused Content-Encoding, 1xx, forged
server labels, type conflicts, a body Go's parser panics on, caps,
refusals), link's CONNECT requests (both paths, every document
variant, accepted and refused targets and bearers), and requests to the
people role's :80 (redirects, the handler's no host, Go's server's own
refusals, pipelining, HEAD, 100-continue, cut requests). At most
MAX_FILES per target, each at most MAX_BYTES: libFuzzer grows its own
corpus from them in CI's scratch directory, never here.
tests/fuzz_regressions.rs replays every seed on each `cargo test` and
requires them together to reach every path the harness counts.
"""

import hashlib
import pathlib
import shutil
import struct
import sys

OUT = pathlib.Path(__file__).resolve().parent / "seeds"
MAX_FILES = 40
MAX_BYTES = 8192

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


def u8(v):
    return struct.pack(">B", v & 0xFF)


def u16(v):
    return struct.pack(">H", v & 0xFFFF)


def u32(v):
    return struct.pack(">I", v & 0xFFFFFFFF)


# ------------------------------------------------------- netstack_inbound

def raw(b):
    return u8(0) + u16(len(b)) + b


def ip(src, proto, ident, frag, dst, payload):
    return (u8(1) + u8(src) + u8(proto) + u16(ident) + u16(frag) + u8(dst)
            + u16(len(payload)) + payload)


def frags(src, proto, ident, sport, dport, dlen, fill, parts):
    out = (u8(2) + u8(src) + u8(proto) + u16(ident) + u16(sport) + u16(dport)
           + u16(dlen) + u8(fill) + u8(len(parts)))
    for off, ln, more in parts:
        out += u16(off) + u16(ln) + u8(more)
    return out


def udp(src, sport, dport, payload_len, fill=0x41):
    """One whole UDP datagram (a single part, not a fragment)."""
    return frags(src, 0, 1, sport, dport, payload_len, fill, [(0, payload_len + 8, 0)])


def tcp(src, sport, dport, flags, auto=1, seq=1000, ack=0, win=65535, data=b""):
    return (u8(3) + u8(src) + u16(sport) + u16(dport) + u8(flags) + u8(auto)
            + u32(seq) + u32(ack) + u16(win) + u8(len(data)) + data)


def icmp(src, ty, code, quote=0, rest=b""):
    return u8(4) + u8(src) + u8(ty) + u8(code) + u8(quote) + u8(len(rest)) + rest


def advance(ms):
    return u8(5) + u16(ms // 8)


STEP = u8(6)
UDP = u8(13)


def accept(i=0):
    return u8(7) + u8(i)


def read(i=0, n=4096):
    return u8(8) + u8(i) + u16(n)


def write(i=0, n=100):
    return u8(9) + u8(i) + u16(n)


def close(i=0):
    return u8(10) + u8(i)


def close_write(i=0):
    return u8(11) + u8(i)


def dial(dst, port):
    return u8(12) + u8(dst) + u16(port)


def drop_listener(i=0):
    return u8(14) + u8(i)


def listen(port):
    return u8(15) + u16(port)


def handshake(src=0, sport=40000, dport=80):
    return (tcp(src, sport, dport, SYN, seq=1000) + STEP
            + tcp(src, sport, dport, ACK) + STEP)


def netstack_programs():
    p = []
    # Accepted connection: data both ways, FIN both ways.
    p.append(handshake() + accept()
             + tcp(0, 40000, 80, PSH | ACK, data=b"GET / HTTP/1.1\r\n\r\n") + STEP
             + read() + write() + STEP + tcp(0, 40000, 80, ACK) + STEP
             + tcp(0, 40000, 80, FIN | ACK) + STEP + close() + STEP
             + tcp(0, 40000, 80, ACK) + STEP)
    # Closed with unread data: reset (an aborted connection's RST).
    p.append(handshake(1, 40001, 443) + u8(7) + u8(1)
             + tcp(1, 40001, 443, PSH | ACK, data=b"unread") + STEP + close() + STEP)
    # A queued connection when its listener closes: reset.
    p.append(handshake(2, 40002, 80) + drop_listener(0) + STEP)
    # Data after our full close: gVisor resets it.
    p.append(handshake(3, 40003, 80) + accept() + close() + STEP
             + tcp(3, 40003, 80, PSH | ACK, data=b"late") + STEP)
    # Half-close, then retransmission timeout (its RST is dropped).
    p.append(handshake() + accept() + close_write() + write(0, 3000) + STEP
             + advance(60000) + advance(60000) + advance(30000) + STEP)
    # A closed port, FIN-only and flagless segments, a second SYN.
    p.append(tcp(0, 41000, 22, SYN) + STEP + tcp(0, 41001, 80, FIN, auto=0)
             + tcp(0, 41002, 80, 0, auto=0) + STEP
             + tcp(0, 41003, 80, SYN) + tcp(0, 41003, 80, SYN, auto=0, seq=1000) + STEP)
    # Half-open flood from one source.
    p.append(b"".join(tcp(1, 42000 + i, 80, SYN) for i in range(24)) + STEP
             + advance(9000) + STEP)
    # New ports: listen, connect, accept.
    p.append(listen(8443) + listen(8443) + handshake(0, 43000, 8443) + accept(2)
             + read() + STEP)
    # UDP: datagrams in, read, echoed back.
    p.append(udp(0, 5000, 53, 40) + udp(1, 5001, 53, 1200) + udp(2, 5002, 54, 10)
             + STEP + UDP + STEP)
    # Fragments in order (3000 bytes), then reversed, then read.
    dg = 3008
    p.append(frags(0, 0, 7, 5000, 53, dg - 8, 0x42, [(0, 1480, 1), (185, dg - 1480, 0)])
             + frags(1, 0, 8, 5001, 53, dg - 8, 0x43, [(185, dg - 1480, 0), (0, 1480, 1)])
             + STEP + UDP)
    # Overlap (released → poisoned), duplicate, then the same id after 31 s.
    p.append(frags(0, 0, 9, 5000, 53, 2000, 0x44, [(0, 1000, 1), (124, 16, 0), (0, 1000, 1)])
             + STEP + advance(31000)
             + frags(0, 0, 9, 5000, 53, 2000, 0x44, [(0, 1000, 1), (125, 1008, 0)])
             + STEP + UDP)
    # Ends in 65516–65536 (gVisor keeps it, Rust poisons: F6), at 65515,
    # and past 65536 (dropped alone).
    p.append(frags(0, 0, 10, 5000, 53, 65000, 0, [(0, 8, 1), (8188, 24, 0)]) + STEP
             + frags(1, 0, 11, 5000, 53, 65000, 0, [(0, 8, 1), (8188, 11, 0)]) + STEP
             + frags(2, 1, 12, 1, 1, 65000, 0, [(8188, 100, 0), (0, 8, 1)]) + STEP)
    # One source's new ids: one slot, then tombstones, then a block; expiry.
    p.append(b"".join(frags(0, 0, 100 + i, 5000, 53, 64, 0, [(0, 16, 1)]) for i in range(20))
             + STEP + advance(5000) + advance(31000) + STEP)
    # Four sources fill the slots; the fifth is refused; a slot times out.
    p.append(b"".join(frags(i, 0, 200, 5000, 53, 64, 0, [(0, 16, 1)]) for i in range(8))
             + STEP + advance(4500)
             + frags(0, 0, 200, 5000, 53, 64, 0, [(2, 56, 0)]) + STEP)
    # Too many separate ranges, a non-multiple-of-8 middle, an empty one.
    p.append(frags(0, 0, 12, 5000, 53, 400, 0,
                   [(0, 8, 1), (4, 8, 1), (8, 8, 1), (12, 8, 1), (20, 7, 1), (30, 0, 1)])
             + STEP)
    # ICMP: echo, an error, a fragmented echo.
    p.append(icmp(0, 8, 0, rest=b"\x00\x01\x00\x01hello") + icmp(1, 3, 3, rest=b"\x00" * 32)
             + frags(2, 1, 13, 1, 1, 2000, 0x45, [(0, 1000, 1), (125, 1008, 0)]) + STEP)
    # Raw shapes: garbage, IPv6, IP options, IGMP, another destination,
    # a bad header checksum, a TCP fragment.
    opts = bytes.fromhex("46000020000100004011000000000000" "0ad50002" "0ad50001") + b"\x01\x01\x01\x00" * 3
    p.append(raw(b"\x00" * 10) + raw(b"\x60" + b"\x00" * 39) + raw(opts)
             + ip(0, 2, 1, 0, 0, b"\x11\x64\x00\x00" * 2) + ip(0, 17, 1, 0, 1, b"x" * 8)
             + raw(bytes.fromhex("450000200001000040110000" "0ad50002" "0ad50001") + b"\x00" * 12)
             + ip(0, 6, 2, 0x2000, 0, b"\x9c\x40\x00\x50" + b"\x00" * 20) + STEP)
    p.append(ip(4, 17, 3, 0, 0, b"self") + ip(5, 1, 4, 0, 0, b"zero") + ip(6, 17, 5, 0x2001, 0, b"m" * 16)
             + ip(7, 6, 6, 0, 0, b"\x00" * 20) + STEP)
    # Dials (link role): answered, data, closed; refused by RST; ICMP.
    p.append(dial(1, 8080) + STEP + tcp(0, 0, 0, SYN | ACK, auto=3, seq=5000) + STEP
             + tcp(0, 0, 0, PSH | ACK, auto=3, data=b"hello") + STEP + read() + write()
             + STEP + close() + STEP)
    p.append(dial(2, 9100) + STEP + tcp(0, 0, 0, RST | ACK, auto=3, seq=0) + STEP
             + dial(3, 9101) + STEP + icmp(0, 3, 1, quote=1) + STEP
             + dial(3, 9102) + STEP + icmp(0, 3, 4, quote=1) + STEP + advance(2000))
    progs = []
    for role in (0, 1):
        for body in p:
            progs.append(u8(role) + body)
    return progs


# --------------------------------------------------------- tunnel_inbound

def t_raw(frm, b):
    return u8(0) + u8(frm) + u16(len(b)) + b


def patches(ps):
    out = u8(len(ps))
    for pos, x in ps:
        out += u16(pos) + u8(x)
    return out


def t_init(frm=0, ps=()):
    return u8(1) + u8(frm) + patches(ps)


def t_data(frm=0, kind=0, body=b"\x13\x88\x00\x35\x00\x0c\x00\x00ping", ps=()):
    return u8(2) + u8(frm) + u8(kind) + u16(len(body)) + body + patches(ps)


def t_out(dst=0, body=b"\x00\x35\x13\x88\x00\x0c\x00\x00pong"):
    return u8(3) + u8(dst) + u16(len(body)) + body


T_TIMERS = u8(4)


def t_replay(frm=0):
    return u8(5) + u8(frm)


def t_age(secs2):
    return u8(6) + u8(secs2)


def t_sync(mode):
    return u8(7) + u8(mode)


def t_shape(frm, ty, extra=0):
    size = {1: 148, 2: 92, 3: 64}.get(ty, 32 + extra)
    out = u8(8) + u8(frm) + u8(ty - 1)
    if ty == 4:
        out += u8(extra)
    return out + bytes((i * 7) & 0xFF for i in range(size - 4))


def t_flood(n):
    return u8(9) + u8(n)


def tunnel_programs():
    p = []
    # Handshake, data delivered, a packet back, timers.
    p.append(t_init() + t_data() + t_out() + T_TIMERS)
    # Spoofed source, IPv6, raw bytes, an empty packet (keepalive).
    p.append(t_init() + t_data(kind=1) + t_data(kind=3) + t_data(kind=2, body=b"\x45" + b"\x00" * 30)
             + t_data(kind=2, body=b""))
    # Roaming, replay from elsewhere, an IPv6 endpoint.
    p.append(t_init(0) + t_data(0) + t_data(1) + t_replay(3) + t_data(2) + t_out(0))
    # Out to the other peer (no endpoint) and to no peer.
    p.append(t_init() + t_data() + t_out(1) + t_out(2))
    # Under load: cookie reply, then the client retries with mac2.
    p.append(t_flood(150) + t_init() + t_init() + t_data())
    # Patched initiations: mac2 only (still valid), mac1, the static.
    p.append(t_init(ps=[(140, 1)]) + t_init(ps=[(120, 0x80)]) + t_init(ps=[(40, 1)]))
    # Patched data: the counter, the tag, the receiver index.
    p.append(t_init() + t_data(ps=[(9, 1)]) + t_data(ps=[(40, 1)]) + t_data(ps=[(4, 1)]))
    # Old sessions refuse data (RejectAfterTime).
    p.append(t_init() + t_data() + t_age(100) + t_data() + T_TIMERS)
    # Peers removed and re-added mid-session; a duplicate refused.
    p.append(t_init() + t_sync(1) + t_data() + t_sync(0) + t_sync(4) + t_init() + t_data()
             + t_sync(2 + 5 * 1) + t_out() + t_sync(3) + t_init())
    # Every valid shape with junk, and wrong sizes / reserved bytes.
    p.append(t_shape(0, 1) + t_shape(0, 2) + t_shape(1, 3) + t_shape(2, 4, 16)
             + t_raw(0, b"\x01\x00\x00\x00" + b"\x00" * 100)
             + t_raw(0, b"\x04\x00\x00\x01" + b"\x00" * 40) + t_raw(0, b""))
    # A response and a cookie reply for indices we never sent.
    p.append(t_init() + t_shape(0, 2) + t_shape(0, 3) + t_replay(0) + T_TIMERS)
    # Timers until the client rekeys; replayed initiation.
    p.append(t_init() + t_replay(0) + t_replay(1) + T_TIMERS + T_TIMERS + t_data())
    progs = []
    for mtu in (0, 1):
        for body in p:
            progs.append(u8(mtu) + body)
    return progs


# -------------------------------------------------------------- dns_codec

def dname(name):
    """A domain name in wire form, uncompressed ("." = the root)."""
    out = b""
    for label in name.rstrip(".").split("."):
        if label:
            out += u8(len(label)) + label.encode()
    return out + b"\x00"


def dhdr(ident=0x1234, flags=0x8180, qd=1, an=0, ns=0, ar=0):
    return u16(ident) + u16(flags) + u16(qd) + u16(an) + u16(ns) + u16(ar)


def dq(name="www.example.org.", ty=1, cl=1):
    return dname(name) + u16(ty) + u16(cl)


def drr(name, ty, rdata, cl=1, ttl=300, owner=None):
    """A record; `owner` is the owner name's wire form (e.g. a pointer)."""
    own = owner if owner is not None else dname(name)
    return own + u16(ty) + u16(cl) + u32(ttl) + u16(len(rdata)) + rdata


def dopt(udp=1232, ext=0, ver=0, do=True, opts=b""):
    ttl = (ext << 24) | (ver << 16) | (0x8000 if do else 0)
    return drr(".", 41, opts, cl=udp, ttl=ttl)


def dmsg(questions=(), an=(), ns=(), ar=(), ident=0x1234, flags=0x8180):
    return (
        dhdr(ident, flags, len(questions), len(an), len(ns), len(ar))
        + b"".join(questions)
        + b"".join(an)
        + b"".join(ns)
        + b"".join(ar)
    )


def dns_input(msg, compress=1, size=512):
    return u8(compress) + u16(size) + msg


PTR = b"\xc0\x0c"  # the question's name


def dns_programs():
    q = dq()
    a = lambda i: drr("", 1, bytes([192, 0, 2, i & 0xFF]), owner=PTR)
    txt = lambda n, fill: drr("", 16, u8(n) + bytes([fill]) * n, owner=PTR)
    soa = (
        dname("ns1.example.org.") + dname("hostmaster.example.org.")
        + u32(2026122401) + u32(7200) + u32(3600) + u32(1209600) + u32(300)
    )
    cookie = u16(10) + u16(16) + bytes(range(16))
    subnet = u16(8) + u16(7) + u16(1) + u8(24) + u8(0) + bytes([198, 51, 100])
    padding = u16(12) + u16(8) + bytes(8)
    ede = u16(15) + u16(6) + u16(18) + b"oops"
    svcb = (
        u16(1) + dname(".") + u16(1) + u16(6) + b"\x02h2\x02h3"
        + u16(3) + u16(2) + u16(443) + u16(4) + u16(4) + bytes([192, 0, 2, 1])
    )
    tsig = (
        dname("hmac-sha256.") + u16(0) + u32(1766534400) + u16(300)
        + u16(32) + bytes(32) + u16(0x1234) + u16(0) + u16(0)
    )
    nsec = dname("z.example.org.") + b"\x00\x06\x40\x01\x00\x00\x00\x03"
    progs = [
        # A query, and its answer, uncompressed and compressed.
        dns_input(dmsg([q], flags=0x0100), compress=0),
        dns_input(dmsg([q], [a(1)])),
        dns_input(dmsg([q], [drr("www.example.org.", 1, bytes([192, 0, 2, 7]))]), compress=0),
        # Many answers: truncated to 512, to 1232 with an OPT record.
        dns_input(dmsg([q], [a(i) for i in range(60)])),
        dns_input(dmsg([q], [a(i) for i in range(60)]), compress=0),
        dns_input(dmsg([q], [a(i) for i in range(120)], ar=[dopt()]), size=1232),
        dns_input(dmsg([q], [txt(200, 0x61 + i) for i in range(8)], ar=[dopt(4096)]), size=600),
        # Answer, authority and additional all filled; one fits, one doesn't.
        dns_input(dmsg(
            [q],
            [drr("", 5, dname("web.example.org."), owner=PTR),
             drr("web.example.org.", 28, bytes(15) + b"\x01")],
            [drr("example.org.", 2, dname("ns1.example.org.")) for _ in range(20)],
            [drr("ns1.example.org.", 1, bytes([192, 0, 2, 53])) for _ in range(20)]
            + [dopt(opts=cookie + subnet + padding + ede)],
        )),
        # Many record types; SOA in the authority section.
        dns_input(dmsg(
            [dq("example.org.", 255)],
            [drr("", 15, u16(10) + dname("mail.example.org."), owner=PTR),
             drr("", 16, b"\x05hello\x00\x08wor\\ld\"!", owner=PTR),
             drr("", 257, b"\x00\x05issueletsencrypt.org", owner=PTR),
             drr("", 33, u16(1) + u16(2) + u16(5060) + dname("sip.example.org."), owner=PTR),
             drr("", 64, svcb, owner=PTR),
             drr("", 65, svcb, owner=PTR),
             drr("", 47, nsec, owner=PTR),
             drr("", 43, u16(12345) + u8(13) + u8(2) + bytes(range(32)), owner=PTR),
             drr("", 48, u16(257) + u8(3) + u8(13) + bytes(range(64)), owner=PTR),
             drr("", 65280, b"\xde\xad\xbe\xef", owner=PTR)],
            [drr("example.org.", 6, soa)],
            [dopt(do=False)],
        ), compress=1, size=1232),
        # TSIG-signed: Truncate leaves it alone.
        dns_input(dmsg([q], [a(i) for i in range(60)], ar=[drr("key.", 250, tsig, cl=255, ttl=0)])),
        # Records that end early or are empty (zero-valued in Go).
        dns_input(dmsg([q], [drr("", 6, b"", owner=PTR), drr("", 15, u16(5), owner=PTR)])),
        # Malformed: short header, a pointer loop, rdlength past the end,
        # a label over 63 bytes, extended rcode and an EDNS version.
        dns_input(dhdr()[:7]),
        dns_input(dhdr(an=1) + b"\xc0\x0c\x00\x01\x00\x01"),
        dns_input(dmsg([q], [a(1)])[:-2]),
        dns_input(dhdr() + b"\x40" + b"a" * 64 + b"\x00\x00\x01\x00\x01"),
        dns_input(dmsg([q], [a(1)], ar=[dopt(ext=1, ver=1)], flags=0x8183)),
        dns_input(dmsg([q], ar=[dopt(), dopt()])),
        # UPDATE with an empty-rdata ANY record (delete an RRset).
        dns_input(dmsg([dq("example.org.", 6)], ns=[drr("www.example.org.", 255, b"", cl=255, ttl=0)], flags=0x2800)),
    ]
    return progs


PP2_SIG = b"\r\n\r\n\x00\r\nQUIT\n"


def pp2(src, sport=5555, dst=(172, 31, 254, 3), dport=9001, cmd=0x21, fam=0x11, tlv=b""):
    """A PROXY v2 header (cmd 0x21 PROXY, 0x20 LOCAL; fam 0x11 TCP4)."""
    if fam in (0x21, 0x22):
        addrs = bytes(16) + bytes(15) + b"\x01" + u16(sport) + u16(dport)
    else:
        addrs = bytes(src) + bytes(dst) + u16(sport) + u16(dport)
    body = addrs + tlv
    return PP2_SIG + u8(cmd) + u8(fam) + u16(len(body)) + body


ALICE, CAROL, DAVE, STRANGER = (100, 64, 0, 7), (100, 64, 0, 9), (198, 51, 100, 5), (100, 64, 0, 8)


def edge_programs():
    """edge_inbound: sel u8 (provider, port, gateway, clock, documents),
    then the gateway's stream."""
    ping = b"ping\n"
    progs = [
        u8(0x00) + pp2(ALICE) + ping,
        u8(0x00) + pp2(CAROL) + ping,
        u8(0x10) + pp2(CAROL) + ping,
        u8(0x10) + pp2(ALICE) + ping,
        u8(0x01) + pp2(DAVE, dport=9002) + ping,
        u8(0x01) + pp2(ALICE) + ping,
        u8(0x00) + pp2(DAVE) + ping,
        u8(0x00) + pp2(STRANGER) + ping,
        u8(0x00) + pp2((10, 213, 0, 5)) + ping,
        u8(0x20) + pp2(ALICE) + ping,
        u8(0x30) + pp2(ALICE) + ping,
        u8(0x40) + pp2(ALICE) + ping,
        # bit 7: a swap byte (the second read's document): none,
        # hs re-slotted, hs's gateway moved, hs gone, the same document
        u8(0x80) + u8(0) + pp2(ALICE) + ping,
        u8(0x80) + u8(1) + pp2(ALICE) + ping,
        u8(0x80) + u8(2) + pp2(ALICE) + ping,
        u8(0x80) + u8(3) + pp2(ALICE) + ping,
        u8(0x80) + u8(4) + pp2(ALICE) + ping,
        u8(0x81) + u8(1) + pp2(DAVE, dport=9002) + ping,
        u8(0x81) + u8(3) + pp2(DAVE, dport=9002) + ping,
        u8(0x04) + pp2(ALICE) + ping,
        u8(0x08) + pp2(ALICE) + ping,
        u8(0x02) + pp2((10, 213, 0, 5)) + ping,
        u8(0x03) + pp2(ALICE) + ping,
        u8(0x00) + b"PROXY TCP4 100.64.0.7 172.31.254.3 5555 9001\r\n" + ping,
        u8(0x00) + b"PROXY TCP6 ::1 ::1 5555 9001\r\n" + ping,
        u8(0x00) + pp2(ALICE, cmd=0x20) + ping,
        u8(0x00) + pp2(ALICE, fam=0x21) + ping,
        u8(0x00) + pp2(ALICE, fam=0x12) + ping,
        u8(0x00) + pp2(ALICE, tlv=b"\x04\x00\x03abc") + ping,
        u8(0x00) + pp2(ALICE, tlv=b"\x04\x00\x09abc") + ping,
        u8(0x00) + pp2(ALICE)[:20],
        u8(0x00) + pp2(ALICE)[:12],
        u8(0x00) + PP2_SIG + b"\x22\x11\x00\x0c" + bytes(12),
        u8(0x00) + b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        u8(0x00),
        u8(0x00) + pp2(ALICE) + bytes(range(256)) * 20,
        u8(0x00) + pp2(ALICE) + pp2(DAVE) + ping,
    ]
    return progs


# ------------------------------------------------------- resolver_inbound

def res_input(query, upstream=None, tcp=False):
    flags = (1 if tcp else 0) | (2 if upstream is not None else 0)
    return u8(flags) + u16(len(query)) + query + (upstream or b"")


def resolver_programs():
    srv_a = bytes([203, 0, 113, 10])
    srv_aaaa = bytes.fromhex("20010db8000000000000000000000010")
    mapped = bytes(10) + b"\xff\xff" + srv_a
    rrsig = (u16(1) + u8(13) + u8(2) + u32(300) + u32(1798070400)
             + u32(1766534400) + u16(12345) + dname("example.org.") + bytes(64))

    def query(name="www.example.org.", ty=1, ar=(), flags=0x0100, ident=0x1234):
        return dmsg([dq(name, ty)], ar=ar, ident=ident, flags=flags)

    def answer(name="www.example.org.", ty=1, an=(), ns=(), ar=(), flags=0x81a0):
        return dmsg([dq(name, ty)], an, ns, ar, ident=0x9999, flags=flags)

    a = lambda ip: drr("", 1, ip, owner=PTR)
    aaaa = lambda ip: drr("", 28, ip, owner=PTR)
    progs = [
        # In scope: A at the server rewritten (twice: deduplicated), AD
        # and RRSIGs dropped; over UDP and TCP.
        res_input(query(), answer(an=[a(srv_a), a(srv_a), drr("", 46, rrsig, owner=PTR)])),
        res_input(query(), answer(an=[a(srv_a), a(bytes([192, 0, 2, 1]))]), tcp=True),
        # AAAA at the server (plain and v4-mapped) dropped, others kept.
        res_input(query(ty=28), answer(ty=28, an=[aaaa(srv_aaaa), aaaa(bytes(15) + b"\x01")])),
        res_input(query(ty=28), answer(ty=28, an=[aaaa(mapped)])),
        # An enrolled domain, mixed case, trailing dot.
        res_input(query("WWW.Team-B.Test."), answer("WWW.Team-B.Test.", an=[a(srv_a)])),
        # Authority / additional: never rewritten, still deduplicated.
        res_input(query(), answer(
            ns=[drr("example.org.", 2, dname("ns1.example.org.")) for _ in range(3)],
            ar=[drr("ns1.example.org.", 1, srv_a), drr("ns1.example.org.", 1, srv_a)])),
        # Out of scope: passed unchanged (AD and RRSIG kept).
        res_input(query("www.example.com."), answer("www.example.com.",
                  an=[a(srv_a), drr("", 46, rrsig, owner=PTR)])),
        # No upstream answered: SERVFAIL.
        res_input(query()),
        # Many answers: truncated to 512, and to an EDNS size of 1232.
        res_input(query(), answer(an=[a(bytes([192, 0, 2, i])) for i in range(60)])),
        res_input(query(ar=[dopt(1232)]),
                  answer(an=[a(bytes([192, 0, 2, i])) for i in range(120)], ar=[dopt(1232)])),
        res_input(query(ar=[dopt(1232)]),
                  answer(an=[a(bytes([192, 0, 2, i])) for i in range(120)]), tcp=True),
        # A NOTIFY is accepted; a response is ignored.
        res_input(query(flags=0x2000), answer()),
        res_input(query(flags=0x8180), answer()),
        # Refused from the header: other opcodes, counts, the header alone.
        res_input(query(flags=0x1100)),
        res_input(query(flags=0x7800)),
        res_input(dhdr(qd=0, flags=0x0100)),
        res_input(dhdr(qd=2, flags=0x0100) + dq() + dq()),
        res_input(dhdr(an=2, flags=0x0100) + dq()),
        res_input(dhdr(ar=3, flags=0x0100) + dq()),
        res_input(dhdr(flags=0x0140)),
        # Refused after unpacking: a cut question, a pointer loop, a bad
        # answer record; the header cut short gets nothing.
        res_input(dhdr(flags=0x0100) + dq()[:-2]),
        res_input(dhdr(flags=0x0100) + b"\xc0\x0c\x00\x01\x00\x01"),
        res_input(dhdr(an=1, flags=0x0100) + dq() + drr("", 1, b"\x01\x02", owner=PTR)[:-1]),
        res_input(dhdr(flags=0x0100)[:11]),
        res_input(b""),
        # Extended rcode on the query; a query with an answer and EDNS.
        res_input(query(ar=[dopt(ext=1)]), answer(an=[a(srv_a)])),
        res_input(dmsg([dq()], [a(bytes([192, 0, 2, 9]))], [], [dopt()], flags=0x0100),
                  answer(an=[a(srv_a)], ar=[dopt(4096)])),
    ]
    return progs


# ------------------------------------------------------------- agent_body


def agent_programs():
    """flags u8 (read size, a second agent b, a failed agent c), then an
    agent's raw response."""
    def ok(body, extra=b""):
        return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n%s\r\n" % (len(body), extra) + body

    def chunked(body, n=7):
        parts = b"".join(b"%x\r\n%s\r\n" % (len(body[i:i + n]), body[i:i + n])
                         for i in range(0, len(body), n))
        return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + parts + b"0\r\nX-T: 1\r\n\r\n"

    up = b"# TYPE portcullis_agent_up gauge\nportcullis_agent_up 1\n"
    forged = (b"portcullis_agent_x{server=\"a\",k=\"1\"} 1\n"
              b"portcullis_agent_x{server=\"evil\"} 2\n"
              b"# TYPE portcullis_agent_s summary\nportcullis_agent_s{quantile=\"0.5\"} 1\n"
              b"portcullis_agent_s_sum 2\nportcullis_agent_s_count 3\n"
              b"# TYPE portcullis_agent_h histogram\nportcullis_agent_h_bucket{le=\"1\"} 1\n"
              b"portcullis_agent_h_bucket{le=\"+Inf\"} 2\nportcullis_agent_h_sum 3\nportcullis_agent_h_count 2\n"
              b"wg_link_peer_rx_bytes_total{server=\"x\"} 9\ngo_goroutines 3\n")
    many = b"".join(b"portcullis_agent_f%d 1\n" % i for i in range(300))
    return [
        u8(0) + ok(up),
        u8(1) + ok(up + forged),
        u8(0x40 | 7) + ok(forged),
        u8(0xC0) + chunked(up + forged),
        u8(3) + ok(up, b"Content-Encoding: identity\r\n"),
        u8(0x40) + ok(forged, b"Content-Encoding: gzip\r\n"),
        u8(0) + ok(b"portcullis_agent_l{" + b",".join(b"l%d=\"v\"" % i for i in range(129)) + b"} 1\n"),
        u8(0) + ok(b"portcullis_agent_l{" + b",".join(b"l%d=\"v\"" % i for i in range(128)) + b"} 1\n"),
        u8(0) + b"HTTP/1.1 100 Continue\r\n\r\n" + ok(up),
        u8(0) + b"HTTP/1.0 200 OK\r\n\r\n" + up,
        u8(0) + ok(many),
        u8(0) + ok(up).replace(b"200 OK", b"404 Not Found"),
        u8(0) + ok(b"# TYPE s summary\n# TYPE g gauge\n{\"s\",b=\"1\"} 1\n"),
        u8(0) + ok(b"# HELP portcullis_agent_bad b\xffd\nportcullis_agent_bad 1\n"),
        u8(0) + ok(b"# TYPE portcullis_agent_up counter\nportcullis_agent_up 1\n"),
        u8(0x40) + ok(up + b"portcullis_agent_up{server=\"b\"} 5\n"),
        u8(0) + b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nportcullis_agent_up 1\n",
        u8(5) + b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        u8(0) + b"",
    ]


# ----------------------------------------------------------- link_connect

def link_programs():
    """link_connect: sel u8 (bit 0 data path, bits 1-2 the documents),
    then the client's bytes."""

    def ctl(target, extra=b"", host=None, method=b"CONNECT"):
        h = target if host is None else host
        return method + b" " + target + b" HTTP/1.1\r\nHost: " + h + b"\r\n" + extra + b"\r\n"

    def data(target, tok=b"tok-a", extra=b""):
        auth = b"Proxy-Authorization: Bearer " + tok + b"\r\n" if tok is not None else b""
        return ctl(target, auth + extra)

    ping = b"ping\n"
    progs = [
        # control: listed peers, not listed, other ports, the link itself
        u8(0) + ctl(b"10.214.0.10:7443") + ping,
        u8(0) + ctl(b"10.214.0.11:7443") + ping,
        u8(0) + ctl(b"10.214.0.12:7443") + ping,
        u8(4) + ctl(b"10.214.0.12:7443") + ping,
        u8(4) + ctl(b"10.214.0.10:7443") + ping,
        u8(2) + ctl(b"10.214.0.10:7443") + ping,
        u8(6) + ctl(b"10.214.0.10:7443") + ping,
        u8(0) + ctl(b"10.214.0.10:7000") + ping,
        u8(0) + ctl(b"10.214.0.13:7443"),
        u8(0) + ctl(b"10.214.0.1:7443"),
        u8(0) + ctl(b"10.214.0.010:7443"),
        u8(0) + ctl(b"[::ffff:10.214.0.10]:7443"),
        u8(0) + ctl(b"w1.node.portcullis.internal:7443"),
        u8(0) + ctl(b"/", method=b"GET"),
        u8(0) + ctl(b"10.214.0.10:7443", host=b"10.214.0.11:7443") + ping,
        u8(0) + ctl(b"10.214.0.10:7443") + bytes(range(256)) * 4,
        u8(0) + b"CONNECT 10.214.0.10:7443 HTTP/1.0\n\n" + ping,
        u8(0) + b"CONNECT 10.214.0.10:7443 HTTP/1.1\r\n",
        u8(0) + b"CONNECT 10.214.0.10:7443 HTTP/2.0\r\nHost: x\r\n\r\n",
        u8(0) + b"",
        # data: each token, wrong instance, w3 gone, no / bad bearer
        u8(1) + data(b"gitea.web.relay:3000") + ping,
        u8(1) + data(b"gitea-b.web.relay:80", tok=b"tok-b") + ping,
        u8(1) + data(b"app.ui.relay:8080", tok=b"tok-d") + ping,
        u8(5) + data(b"app.ui.relay:8080", tok=b"tok-d") + ping,
        u8(5) + data(b"gitea.web.relay:3000") + ping,
        u8(3) + data(b"gitea.web.relay:3000") + ping,
        u8(7) + data(b"gitea.web.relay:3000") + ping,
        u8(1) + data(b"gitea-b.web.relay:3000") + ping,
        u8(1) + data(b"gitea.web.relay:3000", tok=None),
        u8(1) + data(b"gitea.web.relay:3000", tok=b"nope"),
        u8(1) + data(b"gitea.web.relay:3000", extra=b"Proxy-Authorization: Bearer tok-a\r\n"),
        u8(1) + ctl(b"gitea.web.relay:3000", b"Proxy-Authorization: Basic dG9rLWE=\r\n"),
        u8(1) + data(b"gitea.web.relay:0"),
        u8(1) + data(b"gitea.relay:3000"),
        u8(1) + data(b"Gitea.web.relay:3000"),
        u8(1) + data(b"gitea.a.b_c.relay:443") + ping,
        u8(1) + data(b"10.214.0.10:7000"),
        u8(1) + data(b"gitea.web.relay:3000") + b"{\"instance\":\"app\"}\n" + ping,
        u8(1) + ctl(b"/", method=b"POST"),
    ]
    return progs


# ------------------------------------------------------------ people_http


def people_programs():
    """sel u8 (read size), then what a client sends to the people :80."""
    def get(host, target=b"/p/q?z=1", method=b"GET", proto=b"HTTP/1.1", extra=b""):
        return method + b" " + target + b" " + proto + b"\r\nHost: " + host + b"\r\n" + extra + b"\r\n"

    return [
        u8(0) + get(b"app.example.org"),
        u8(1) + get(b"app.example.org:80"),
        u8(7) + get(b"[2001:db8::1]:80", b"/a%2Fb?x=%41"),
        u8(0) + get(b""),
        u8(0) + get(b":80"),
        u8(0) + get(b"a@b"),
        u8(0) + get(b"a b"),
        u8(0) + get(b"x", b"http://app.example.org/abs?q"),
        u8(0) + get(b"app.example.org", b"*", b"OPTIONS"),
        u8(0) + get(b"app.example.org", b"/", b"HEAD"),
        u8(0) + get(b"app.example.org", b"/", b"GET", b"HTTP/1.0"),
        u8(0) + get(b"app.example.org", b"/", b"GET", b"HTTP/2.0"),
        u8(3) + get(b"one.example", b"/a") + get(b"", b"/b") + get(b"two.example", b"/c"),
        u8(0) + get(b"app.example.org", b"/", b"POST", extra=b"Content-Length: 5\r\n") + b"hello",
        u8(0) + get(b"app.example.org", b"/", b"POST", extra=b"Expect: 100-continue\r\nContent-Length: 2\r\n") + b"hi",
        u8(0) + get(b"app.example.org", b"/", b"POST", extra=b"Transfer-Encoding: gzip\r\n"),
        u8(0) + get(b"app.example.org", b"/", b"POST", extra=b"Transfer-Encoding: chunked\r\n") + b"3\r\nabc\r\n0\r\n\r\n",
        u8(0) + get(b"app.example.org", extra=b"Connection: close\r\n") + get(b"never.example"),
        u8(0) + get(b"app.example.org", extra=b"X-Big: " + b"a" * 6000 + b"\r\n"),
        u8(0) + b"GET /p HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        u8(0) + b"GET /p HTTP/1.0\r\n\r\n",
        u8(0) + b"GET /p HTTP/1.1\r\nHost: app.example.org\r\n x\r\n\r\n",
        u8(0) + b"GARBAGE\r\n\r\n",
        u8(0) + b"GET /p HTTP/1.1\r\nHost: app.example.org",
        u8(0) + b"\r\n\r\nGET / HTTP/1.1\r\nHost: app.example.org\r\n\r\n",
        u8(0) + get(b"app.example.org", b"/x\xff?\x01"),
        u8(0) + get(b"app.example.org", b"opaque"),
        u8(0) + b"",
    ]


TARGETS = {
    "netstack_inbound": netstack_programs,
    "tunnel_inbound": tunnel_programs,
    "dns_codec": dns_programs,
    "resolver_inbound": resolver_programs,
    "agent_body": agent_programs,
    "edge_inbound": edge_programs,
    "link_connect": link_programs,
    "people_http": people_programs,
}


def main():
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else OUT
    for name, build in TARGETS.items():
        d = out / name
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
        kept = 0
        for data in build():
            if len(data) > MAX_BYTES or kept >= MAX_FILES:
                continue
            (d / hashlib.sha1(data).hexdigest()).write_bytes(data)
            kept += 1
        print(f"{name}: {len(list(d.iterdir()))} seeds")


if __name__ == "__main__":
    main()
