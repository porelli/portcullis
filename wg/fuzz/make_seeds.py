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
roaming, replay, cookies under load and malformed shapes. At most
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


TARGETS = {
    "netstack_inbound": netstack_programs,
    "tunnel_inbound": tunnel_programs,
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
