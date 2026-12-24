"""wg differential harness: the fake DNS upstream (wg-egress, 172.30.99.53:53).

The people resolver's only upstream (WG_DNS_UPSTREAM). It records every
query it gets (UDP and TCP, the raw bytes) and answers from a fixed zone,
so both binaries see the same upstream:

  <domain> / *.<domain>    A 203.0.113.10, AAAA 2001:db8::10 (the apex the
                           resolver rewrites to its own addresses)
  nx.example.org           NXDOMAIN
  alias.example.org        CNAME www.example.org + its A
  big.example.org TXT      40 TXT records of 200 bytes (over 512: TC on UDP
                           unless the query's EDNS size allows it)
  anything else            A 192.0.2.1, AAAA 2001:db8::1, MX, TXT, PTR, NS;
                           another type: an empty NOERROR

A message it can't parse gets no answer. Never a real upstream: nothing
leaves the runner (the rules' "DNS upstreams are local fakes").
"""
import socket
import struct
import threading


def _name(msg, off, depth=0):
    labels = []
    while True:
        if off >= len(msg) or depth > 20:
            raise ValueError("name")
        n = msg[off]
        if n == 0:
            return ".".join(labels).lower() + ".", off + 1
        if n & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", msg[off:off + 2])[0] & 0x3FFF
            rest, _ = _name(msg, ptr, depth + 1)
            labels.append(rest.rstrip("."))
            return ".".join(x for x in labels if x).lower() + ".", off + 2
        labels.append(msg[off + 1:off + 1 + n].decode("latin-1"))
        off += 1 + n


def _encode(name):
    out = b""
    for label in name.rstrip(".").split("."):
        if label:
            out += bytes([len(label)]) + label.encode()
    return out + b"\0"


def _rr(name, rtype, rdata, ttl=60):
    return _encode(name) + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata


class Zone:
    def __init__(self, domain):
        self.domain = domain.rstrip(".").lower() + "."

    def answer(self, q, udp):
        if len(q) < 12:
            return None
        qid, flags, qd = struct.unpack("!HHH", q[:6])
        if flags & 0x8000 or qd != 1:
            return None
        try:
            name, off = _name(q, 12)
            qtype, qclass = struct.unpack("!HH", q[off:off + 4])
        except (ValueError, struct.error):
            return None
        edns = 512
        ar = struct.unpack("!H", q[10:12])[0]
        if ar:
            # The first additional record, if it is an OPT at the root.
            p = off + 4
            if q[p:p + 3] == b"\0\0\x29":
                edns = max(512, struct.unpack("!H", q[p + 3:p + 5])[0])
        rcode, ans = 0, []
        apex = name == self.domain or name.endswith("." + self.domain)
        if name == "nx.example.org.":
            rcode = 3
        elif name == "alias.example.org.":
            ans.append(_rr(name, 5, _encode("www.example.org.")))
            if qtype in (1, 255):
                ans.append(_rr("www.example.org.", 1, bytes([192, 0, 2, 1])))
        elif name == "big.example.org." and qtype == 16:
            for i in range(40):
                t = (f"record-{i:02d}-" + "x" * 190).encode()[:200]
                ans.append(_rr(name, 16, bytes([len(t)]) + t))
        elif qtype in (1, 255):
            ans.append(_rr(name, 1, bytes([203, 0, 113, 10]) if apex else bytes([192, 0, 2, 1])))
        elif qtype == 28:
            ans.append(_rr(name, 28, bytes.fromhex("20010db8000000000000000000000010" if apex
                                                    else "20010db8000000000000000000000001")))
        elif qtype == 15:
            ans.append(_rr(name, 15, struct.pack("!H", 10) + _encode("mail.example.org.")))
        elif qtype == 16:
            ans.append(_rr(name, 16, b"\x06v=test"))
        elif qtype == 12:
            ans.append(_rr(name, 12, _encode("host.example.org.")))
        elif qtype == 2:
            ans.append(_rr(name, 2, _encode("a.root-servers.example.")))
        question = q[12:off + 4]
        body = b"".join(ans)
        tc = 0
        if udp and 12 + len(question) + len(body) > edns:
            body, ans, tc = b"", [], 0x0200
        hdr = struct.pack("!HHHHHH", qid, 0x8180 | (flags & 0x0100) | tc | rcode, 1, len(ans), 0, 0)
        return hdr + question + body


class FakeDNS:
    def __init__(self, host, domain, port=53):
        self.zone = Zone(domain)
        self.lock = threading.Lock()
        self.records = []
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((host, port))
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind((host, port))
        self.tcp.listen(64)
        threading.Thread(target=self._udp, daemon=True).start()
        threading.Thread(target=self._tcp, daemon=True).start()

    def _rec(self, proto, q):
        with self.lock:
            self.records.append({"proto": proto, "query": q.hex()})

    def _udp(self):
        while True:
            try:
                q, peer = self.udp.recvfrom(65535)
            except OSError:
                return
            self._rec("udp", q)
            a = self.zone.answer(q, True)
            if a is not None:
                self.udp.sendto(a, peer)

    def _tcp(self):
        while True:
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            threading.Thread(target=self._tcp_conn, args=(c,), daemon=True).start()

    def _tcp_conn(self, c):
        c.settimeout(5)
        buf = b""
        try:
            while True:
                b = c.recv(65535)
                if not b:
                    return
                buf += b
                while len(buf) >= 2:
                    n = struct.unpack("!H", buf[:2])[0]
                    if len(buf) < 2 + n:
                        break
                    q, buf = buf[2:2 + n], buf[2 + n:]
                    self._rec("tcp", q)
                    a = self.zone.answer(q, False)
                    if a is not None:
                        c.sendall(struct.pack("!H", len(a)) + a)
        except OSError:
            return
        finally:
            c.close()

    def take(self):
        with self.lock:
            out, self.records = self.records, []
        return out

    def close(self):
        for s in (self.udp, self.tcp):
            try:
                s.close()
            except OSError:
                pass
