"""wg differential harness: the fake agents and the WireGuard peers.

A worker's agent sits on its tunnel address (10.214.0.<n>:7443, TLS with a
<id>.node.portcullis.internal certificate of the harness's node CA): the
link role scrapes GET /v1/metrics from it on every /metrics request and
relabels what passes. It is served by tests/wg_diff/peer (wg-diff-peer, a
wireguard-go device): Peer drives one such process; agent_corpus() gives
the answers, from honest to forged.

Peer is also the people role's client (a device of the built-in VPN): DNS
by bytes, people :80 and the edge's port 443 through the tunnel.
"""
import gzip
import json
import subprocess
import threading


def http_answer(body, status="200 OK", headers=None):
    h = {"Content-Type": "text/plain; version=0.0.4; charset=utf-8", "Content-Length": str(len(body))}
    if headers:
        h.update(headers)
    head = f"HTTP/1.1 {status}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items() if v is not None) + "\r\n"
    return head.encode() + body


HONEST = (b"# HELP portcullis_agent_up 1 while the agent runs.\n# TYPE portcullis_agent_up gauge\n"
          b"portcullis_agent_up 1\n"
          b"# HELP portcullis_agent_disk_free_ratio Free disk.\n# TYPE portcullis_agent_disk_free_ratio gauge\n"
          b'portcullis_agent_disk_free_ratio{path="/"} 0.5\n')


def agent_corpus():
    """(name, raw HTTP answer) for the agent's /v1/metrics."""
    big = b"".join(b"portcullis_agent_x%d 1\n" % i for i in range(6000))
    return [
        ("honest", http_answer(HONEST)),
        ("forged_server_label", http_answer(HONEST + b'portcullis_agent_up{server="w2"} 1\n')),
        ("own_server_label", http_answer(b'portcullis_agent_jobs{server="w1",app="a"} 3\n')),
        ("other_prefix", http_answer(b"wg_link_peer_ready 1\nup 1\nportcullis_agent_up 1\n")),
        ("type_clash", http_answer(b"# TYPE portcullis_agent_c counter\nportcullis_agent_c 1\n"
                                   b"# TYPE portcullis_agent_c gauge\nportcullis_agent_c 2\n")),
        ("label_injection", http_answer(b'portcullis_agent_up{app="a\\"} 1\\nwg_x{"} 1\n')),
        ("bad_syntax", http_answer(b"portcullis_agent_up one\n")),
        ("not_ok", http_answer(HONEST, status="500 Internal Server Error")),
        ("redirect", http_answer(b"", status="302 Found", headers={"Location": "https://10.214.0.1/"})),
        ("gzip", http_answer(gzip.compress(HONEST, mtime=0), headers={"Content-Encoding": "gzip"})),
        ("help_not_utf8", http_answer(b"# HELP portcullis_agent_up \xff\xfe bad\nportcullis_agent_up 1\n")),
        ("too_many", http_answer(big)),
        ("chunked", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n"
                    + b"%x\r\n" % len(HONEST) + HONEST + b"\r\n0\r\n\r\n"),
        ("empty", http_answer(b"")),
        ("no_answer", b""),
    ]


class Peer:
    """One wg-diff-peer process: JSON lines in, JSON lines out."""

    def __init__(self, binary, spec, stderr):
        self.p = subprocess.Popen([binary, "run"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=stderr)
        self.lock = threading.Lock()
        self._send(spec)

    def _send(self, obj):
        self.p.stdin.write((json.dumps(obj) + "\n").encode())
        self.p.stdin.flush()

    def call(self, **cmd):
        with self.lock:
            self._send(cmd)
            line = self.p.stdout.readline()
        if not line:
            raise RuntimeError("wg-diff-peer ended")
        return json.loads(line)

    def close(self):
        try:
            self.call(op="quit")
        except (RuntimeError, OSError, ValueError):
            pass
        try:
            self.p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
