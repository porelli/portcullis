#!/usr/bin/env python3
"""Shadow branch only (never merged): the synthetic "recorded" pcaps of
wg/tests/shadow.rs, written deterministically (stdlib only; run with
`python3 -I wg/tests/shadow/make_pcaps.py` from the repository root).

They are SYNTHETIC: Task 19's Linux network can't run on the dev host, so
the packets are built here in its shape (portcullis-vpn 172.31.254.0/26 with
wg at .3 and the gateway at .10; portcullis-vpn-edge with Traefik at
.66:8443 and wg at .67), as `tcpdump -U -s 366 -w -` in wg's network
namespace writes them (classic libpcap; Ethernet, and what `-i any` writes:
SLL2 with ns timestamps, or SLL on older libpcap builds). The fixture
vpn.json is wg/tests/shadow/vpn.json.
"""
import os
import struct
import calendar
import time

HERE = os.path.dirname(os.path.abspath(__file__))

# 2026-11-13T10:01:00Z: the fixture document is valid and "hs" fresh.
T0 = calendar.timegm(time.strptime("2026-11-13T10:01:00", "%Y-%m-%dT%H:%M:%S"))

WG = "172.31.254.3"
GW = "172.31.254.10"
OTHER = "172.31.254.20"
EDGE = "172.31.254.67"
TRAEFIK = "172.31.254.66"
LINK_HUB = "172.31.254.82"
LINK_WG = "172.31.254.83"

# The secrets test looks for these in every form: never in the output.
BEARER = b"tap-bearer-7f3a9c0d5e1b2a4c6d8e0f1a3b5c7d9e"

SIG = b"\r\n\r\n\x00\r\nQUIT\n"


def ip4(s):
    return bytes(int(x) for x in s.split("."))


def proxy_v2(src, sport, dst, dport, tlv=b""):
    body = ip4(src) + ip4(dst) + struct.pack("!HH", sport, dport) + tlv
    return SIG + b"\x21\x11" + struct.pack("!H", len(body)) + body


def csum(b):
    if len(b) % 2:
        b += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ipv4(src, dst, proto, l4, ihl=5):
    total = ihl * 4 + len(l4)
    h = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, total, 1, 0x4000, 64, proto, 0, ip4(src), ip4(dst))
    h += b"\x00" * (ihl * 4 - 20)
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + l4


SYN, ACK, PSH, FIN, RST = 0x02, 0x10, 0x08, 0x01, 0x04


def tcp(src, sport, dst, dport, seq, flags, payload=b""):
    t = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0)
    return ipv4(src, dst, 6, t + payload)


def udp(src, sport, dst, dport, payload):
    u = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return ipv4(src, dst, 17, u)


def eth(ip):
    return b"\x02\x00\x00\x00\x00\x03" + b"\x02\x00\x00\x00\x00\x0a" + b"\x08\x00" + ip


def sll2(ip):
    return struct.pack("!HHIHBB8s", 0x0800, 0, 2, 1, 0, 6, b"\x02\x00\x00\x00\x00\x0a\x00\x00") + ip


def sll(ip):
    # LINKTYPE_LINUX_SLL (113), what `tcpdump -i any` writes on libpcap
    # builds without SLL2: packet type, ARPHRD_ETHER, address length, the
    # address (8 bytes), the protocol.
    return struct.pack("!HHH8sH", 0, 1, 6, b"\x02\x00\x00\x00\x00\x0a\x00\x00", 0x0800) + ip


FRAMERS = {1: eth, 113: sll, 276: sll2}


class Pcap:
    def __init__(self, linktype=1, nanos=False):
        self.linktype, self.nanos, self.recs = linktype, nanos, []

    def add(self, t, ip, incl=None):
        frame = FRAMERS[self.linktype](ip)
        self.recs.append((t, frame, incl))

    def write(self, name):
        magic = 0xA1B23C4D if self.nanos else 0xA1B2C3D4
        out = struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 366, self.linktype)
        for t, frame, incl in self.recs:
            sec = int(t)
            frac = round((t - sec) * (1e9 if self.nanos else 1e6))
            n = len(frame) if incl is None else incl
            out += struct.pack("<IIII", sec, frac, n, max(n, len(frame))) + frame[:n] + b"\x00" * max(0, n - len(frame))
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(out)


def gateway_conn(p, t, src, sport, client, cport, seq, data_after=b"", split=None, end=None):
    """A gateway connection to wg:9001 with the PROXY header for client."""
    hdr = proxy_v2(client, cport, WG, 9001) + data_after
    p.add(t, tcp(src, sport, WG, 9001, seq, SYN))
    p.add(t + 0.001, tcp(src, sport, WG, 9001, seq + 1, ACK))
    if split:
        p.add(t + 0.002, tcp(src, sport, WG, 9001, seq + 1, ACK | PSH, hdr[:split]))
        p.add(t + 0.012, tcp(src, sport, WG, 9001, seq + 1 + split, ACK | PSH, hdr[split:]))
    else:
        p.add(t + 0.002, tcp(src, sport, WG, 9001, seq + 1, ACK | PSH, hdr))
    if end is not None:
        p.add(t + end, tcp(src, sport, WG, 9001, seq + 1 + len(hdr), RST))


def forward(p, t, eport, client, cport, seq, data_after=b""):
    """wg's connection to Traefik with the PROXY header naming client."""
    hdr = proxy_v2(client, cport, TRAEFIK, 8443) + data_after
    p.add(t, tcp(EDGE, eport, TRAEFIK, 8443, seq, SYN))
    p.add(t + 0.001, tcp(EDGE, eport, TRAEFIK, 8443, seq + 1, ACK | PSH, hdr))


def main_set(p):
    req = b"GET / HTTP/1.1\r\nHost: echo\r\n\r\n"
    # forwarded: alice's device, the right PROXY header to Traefik.
    gateway_conn(p, T0, GW, 50000, "100.64.0.7", 40000, 1000, req)
    forward(p, T0 + 0.005, 41000, "100.64.0.7", 40000, 5000, req)
    # closed: a client not in the map (not_in_map).
    gateway_conn(p, T0 + 0.1, GW, 50001, "100.64.0.99", 40001, 2000, req, end=0.05)
    # forwarded: the PROXY header split across two segments.
    gateway_conn(p, T0 + 0.3, GW, 50002, "100.64.0.7", 40002, 3000, req, split=10)
    forward(p, T0 + 0.32, 41001, "100.64.0.7", 40002, 6000, req)
    # closed: a valid header from another portcullis-vpn address.
    gateway_conn(p, T0 + 0.5, OTHER, 50003, "100.64.0.7", 40003, 4000, req, end=0.05)


def ethernet():
    p = Pcap(1)
    main_set(p)
    # the built-in provider: only its forward is visible.
    forward(p, T0 + 0.7, 41002, "10.213.0.5", 33000, 7000)
    # a malformed record (IHL 3) to the edge port.
    bad = bytearray(tcp(GW, 50009, WG, 9001, 1, SYN))
    bad[0] = (4 << 4) | 3
    p.add(T0 + 0.8, bytes(bad))
    # a record over the snaplen (never parsed).
    p.add(T0 + 0.9, tcp(GW, 50010, WG, 9001, 1, ACK | PSH, b"OVERSNAP" * 44))
    # link's CONNECT port and a WireGuard datagram: dropped unparsed.
    p.add(T0 + 1.0, tcp(LINK_HUB, 45000, LINK_WG, 3128, 1, ACK | PSH, b"CONNECT 10.214.0.10:7443 HTTP/1.1\r\n\r\n"))
    p.add(T0 + 1.1, udp("198.51.100.9", 40000, WG, 51820, b"\x01" + b"\x00" * 147))
    # the capture goes on past every window.
    p.add(T0 + 10, udp("198.51.100.9", 40000, WG, 51820, b"\x04" + b"\x00" * 31))
    p.write("edge_ethernet.pcap")


def sll2_file():
    p = Pcap(276, nanos=True)
    main_set(p)
    p.add(T0 + 10, udp("198.51.100.9", 40000, WG, 51820, b"\x04" + b"\x00" * 31))
    p.write("edge_sll2.pcap")


def sll_file():
    p = Pcap(113)
    main_set(p)
    p.add(T0 + 10, udp("198.51.100.9", 40000, WG, 51820, b"\x04" + b"\x00" * 31))
    p.write("edge_sll.pcap")


def proxy_header():
    # Go's PROXY header to Traefik in another shape than Rust's (v2, PROXY,
    # TCP over IPv4, destination = Traefik): a v1 line naming the client
    # with another destination. Still the client's forward (agrees), and
    # one proxy_header diff (version, destination).
    p = Pcap(1)
    gateway_conn(p, T0, GW, 50040, "100.64.0.7", 40040, 1000)
    v1 = b"PROXY TCP4 100.64.0.7 172.31.254.99 40040 8443\r\n"
    p.add(T0 + 0.005, tcp(EDGE, 41040, TRAEFIK, 8443, 5000, SYN))
    p.add(T0 + 0.006, tcp(EDGE, 41040, TRAEFIK, 8443, 5001, ACK | PSH, v1))
    # and one in Rust's shape: agrees.
    gateway_conn(p, T0 + 0.3, GW, 50041, "100.64.0.7", 40041, 2000)
    forward(p, T0 + 0.305, 41041, "100.64.0.7", 40041, 6000)
    p.add(T0 + 10, udp("198.51.100.9", 40000, WG, 51820, b"\x04" + b"\x00" * 31))
    p.write("edge_proxyhdr.pcap")


def diffs():
    p = Pcap(1)
    # allow side: Rust admits alice's device, Go closed it (no forward).
    gateway_conn(p, T0, GW, 50020, "100.64.0.7", 40020, 1000,
                 b"GET /x HTTP/1.1\r\nAuthorization: Bearer " + BEARER + b"\r\n\r\n", end=0.1)
    # deny side: Go forwarded a client that isn't in the map.
    gateway_conn(p, T0 + 0.3, GW, 50021, "100.64.0.99", 40021, 2000)
    forward(p, T0 + 0.305, 41020, "100.64.0.99", 40021, 5000)
    p.add(T0 + 10, udp("198.51.100.9", 40000, WG, 51820, b"\x04" + b"\x00" * 31))
    p.write("edge_diffs.pcap")


def snaplen():
    p = Pcap(1)
    # a PROXY header whose TLVs run past the 232 bytes the tap keeps.
    hdr = proxy_v2("100.64.0.7", 40030, WG, 9001, tlv=b"\x04" + struct.pack("!H", 280) + b"T" * 280)
    p.add(T0, tcp(GW, 50030, WG, 9001, 1000, SYN))
    p.add(T0 + 0.001, tcp(GW, 50030, WG, 9001, 1001, ACK | PSH, hdr[:200]))
    p.add(T0 + 0.002, tcp(GW, 50030, WG, 9001, 1201, ACK | PSH, hdr[200:]))
    # 312 payload bytes in one record within the snaplen: 232 kept.
    p.add(T0 + 0.1, tcp(GW, 50031, WG, 9001, 2000, SYN))
    p.add(T0 + 0.101, tcp(GW, 50031, WG, 9001, 2001, ACK | PSH, b"P" * 232 + b"BEYOND232" * 8 + b"Q" * 8))
    # over the snaplen: skipped whole.
    p.add(T0 + 0.2, tcp(GW, 50032, WG, 9001, 1, ACK | PSH, b"OVERSNAP" * 44))
    p.add(T0 + 10, udp("198.51.100.9", 40000, WG, 51820, b"\x04" + b"\x00" * 31))
    p.write("edge_snaplen.pcap")


if __name__ == "__main__":
    ethernet()
    sll2_file()
    sll_file()
    proxy_header()
    diffs()
    snaplen()
