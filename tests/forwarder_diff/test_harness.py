#!/usr/bin/env python3
"""Self-test of the forwarder differential harness (tests/forwarder_diff/run.py).

The Go side is the real Go forwarder (--go, or FORWARDER_DIFF_GO); the
"Rust" side is a tiny Python forwarder written here into a temp dir, in one
of these modes:

  exact      behaves as Go on every socket case            -> run.py passes
  drop_last  drops the client's last byte towards the edge -> fails, naming the case
  v6_header  writes a TCPv6 header for an IPv4 client      -> fails, naming the case
  leak       prints a payload line to stderr               -> the secret scan fails
  lenient    starts whatever the env says (no edge check)  -> a start-up case fails
  late_close passes the edge's end on to the client 3 s late -> the close class fails

plus: a filter that selects no case fails (zero cases run), and Go against
itself on a start-up subset fails only on the recorded F2 / F3 / D13 cases
(Go's own outcome is not the Rust record). run.py's own output never
carries an RDSECRET marker, whatever the fake does.

Run (Linux, non-root, ip_unprivileged_port_start > 443, as CI):
    python3 tests/forwarder_diff/test_harness.py --go /path/to/fwd-go
stdlib only.
"""
import argparse
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = HERE / "run.py"
GO = os.environ.get("FORWARDER_DIFF_GO", "")

# The fake forwarder. MODE is substituted per test. It reads only the two
# variables (run.py starts it with nothing else), logs Go's start line in
# UTC, listens as Go (a wildcard is one dual-stack AF_INET6 socket), dials
# the edge over IPv4 with a 5 s timeout, writes go-proxyproto's v2 header
# and splices with half-close.
FAKE = r'''#!@PYTHON@ -I
import os, signal, socket, struct, sys, threading, time

MODE = "@MODE@"
SIG = b"\r\n\r\n\x00\r\nQUIT\n"


def say(text):
    os.write(2, text.encode())


edge = os.environ.get("PORTCULLIS_VPN_EDGE", "")
listen = os.environ.get("FORWARDER_LISTEN", "") or ":443"
if MODE != "lenient":
    try:
        eh, ep = edge.rsplit(":", 1)
        socket.inet_pton(socket.AF_INET, eh)
        if not ep.isdigit() or not 0 < int(ep) < 65536:
            raise ValueError
    except ValueError:
        say("forwarder: PORTCULLIS_VPN_EDGE must be the wg edge's <ipv4>:<port> (the Hub sets it on a wired provider)\n")
        sys.exit(2)
else:
    eh, _, ep = edge.rpartition(":")
    eh = eh or "127.0.0.1"
    ep = ep if ep.isdigit() and 0 < int(ep) < 65536 else "9"
host, _, port = listen.rpartition(":")
host = host.strip("[]")
try:
    if host in ("", "::", "0.0.0.0"):
        ln = socket.socket(socket.AF_INET6)
        ln.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        bind = ("::", int(port or 0))
    elif ":" in host:
        ln = socket.socket(socket.AF_INET6)
        bind = (host, int(port or 0))
    else:
        ln = socket.socket(socket.AF_INET)
        bind = (host, int(port or 0))
    ln.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ln.bind(bind)
    ln.listen(4096)
except (OSError, ValueError) as e:
    say("forwarder: listen %s: %s\n" % (listen, e))
    sys.exit(1)

signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
signal.signal(signal.SIGINT, lambda *_: os._exit(0))
say(time.strftime("%Y/%m/%d %H:%M:%S ", time.gmtime()) + "forwarder: %s \u2192 %s:%s (PROXY v2)\n" % (listen, eh, ep))


def unmap(ip):
    return ip[7:] if ip.startswith("::ffff:") and "." in ip else ip


def header(peer, local):
    src, dst = unmap(peer[0]), unmap(local[0])
    v4 = "." in src and "." in dst and MODE != "v6_header"
    if v4:
        body = socket.inet_aton(src) + socket.inet_aton(dst)
        fam = 0x11
    else:
        def a16(ip):
            return socket.inet_pton(socket.AF_INET6, ip if ":" in ip else "::ffff:" + ip)
        body = a16(src) + a16(dst)
        fam = 0x21
    body += struct.pack("!HH", peer[1], local[1])
    return SIG + bytes([0x21, fam]) + struct.pack("!H", len(body)) + body


def cp(dst, src, upward, done):
    held = b""
    leaked = False
    try:
        while True:
            b = src.recv(65536)
            if not b:
                break
            if upward and MODE == "leak" and not leaked:
                say(b.decode("latin-1") + "\n")
                leaked = True
            if upward and MODE == "drop_last":
                b, held = held + b[:-1], b[-1:]
            dst.sendall(b)
    except OSError:
        pass
    if not upward and MODE == "late_close":
        time.sleep(3)
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    done.release()


def forward(c, peer, local):
    try:
        up = socket.create_connection((eh, int(ep)), timeout=5)
        up.settimeout(None)
    except OSError:
        c.close()
        return
    try:
        up.sendall(header(peer, local))
    except OSError:
        up.close()
        c.close()
        return
    done = threading.Semaphore(0)
    threading.Thread(target=cp, args=(c, up, False, done), daemon=True).start()
    threading.Thread(target=cp, args=(up, c, True, done), daemon=True).start()
    done.acquire()
    done.acquire()
    c.close()
    up.close()


while True:
    try:
        c, peer = ln.accept()
    except OSError:
        time.sleep(0.05)
        continue
    threading.Thread(target=forward, args=(c, peer, c.getsockname()), daemon=True).start()
'''


def write_fake(d, mode):
    p = Path(d) / ("fake-%s.py" % mode)
    p.write_text(FAKE.replace("@PYTHON@", sys.executable).replace("@MODE@", mode))
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return str(p)


def run_harness(rust, *extra):
    cmd = [sys.executable, "-I", str(RUN), "--go", GO, "--rust", rust, "--seed", "7", *extra]
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    out = p.stdout.decode("utf-8", "replace")
    return p.returncode, out


class HarnessSelfTest(unittest.TestCase):
    tmp = None

    @classmethod
    def setUpClass(cls):
        if not GO or not os.access(GO, os.X_OK):
            raise RuntimeError("the Go forwarder binary is needed: --go <path> (or FORWARDER_DIFF_GO)")
        if not RUN.exists():
            raise RuntimeError("%s is missing" % RUN)
        cls.tmp = tempfile.TemporaryDirectory(prefix="fwd-selftest-")

    @classmethod
    def tearDownClass(cls):
        if cls.tmp:
            cls.tmp.cleanup()

    def harness(self, mode, *extra):
        code, out = run_harness(write_fake(self.tmp.name, mode), *extra)
        self.assertNotIn("RDSECRET", out, "run.py printed a payload marker")
        return code, out

    def test_a_drop_last_byte_fails_naming_the_case(self):
        code, out = self.harness("drop_last", "--only", "^request_response$")
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL request_response", out)
        self.assertIn("rust conn 0: edge payload", out)
        self.assertIn("edge bytes go", out)

    def test_b_v6_header_for_an_ipv4_client_fails(self):
        code, out = self.harness("v6_header", "--only", "^ipv4_peer@127.0.0.1$")
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL ipv4_peer@127.0.0.1", out)
        self.assertIn("rust conn 0: PROXY header 52 bytes", out)
        self.assertIn("want the computed 28 bytes", out)

    def test_c_payload_on_stderr_fails_the_secret_scan(self):
        code, out = self.harness("leak", "--only", "^request_response$")
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL request_response", out)
        self.assertIn("secret scan: a payload marker on rust's stderr / stdout", out)
        self.assertIn("rust: stderr <redacted: carries a payload marker>", out)

    def test_d_exact_fake_passes_every_socket_case(self):
        code, out = self.harness("exact", "--kind", "socket")
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)
        self.assertNotIn("FAIL", out)

    def test_h_late_client_close_fails_the_close_class(self):
        code, out = self.harness("late_close", "--only", "^request_response$")
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL request_response", out)
        self.assertRegex(out, r"rust conn 0: close_class unclassified \(3\.\d\d s after the edge\), want after_edge")

    def test_e_no_case_selected_fails(self):
        code, out = self.harness("exact", "--only", "^no such case$")
        self.assertNotEqual(code, 0, out)
        self.assertIn("zero cases", out)

    def test_f_lenient_start_up_fails(self):
        # TestRefusesWithoutEdge's "edge" value: Go refuses (exit 2), the
        # lenient fake starts.
        code, out = self.harness("lenient", "--kind", "startup", "--only", r"^startup/\d+ edge='edge' listen=None$")
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAIL startup/", out)

    def test_g_go_against_itself_differs_only_on_recorded_cases(self):
        # Every listen of one valid edge (started, refused, recorded).
        code, out = run_harness(GO, "--kind", "startup", "--only", r"^startup/\d+ edge='172\.31\.254\.3:9001' ")
        self.assertNotIn("RDSECRET", out)
        # Go on both sides: the recorded F2 / F3 / D13 cases differ from the
        # Rust record, so they are reported, and nothing else.
        fails = [l for l in out.splitlines() if l.startswith("FAIL ")]
        self.assertTrue(fails, out)
        for l in fails:
            self.assertIn("recorded", l, out)


def main():
    global GO
    ap = argparse.ArgumentParser()
    ap.add_argument("--go", default=GO)
    args, rest = ap.parse_known_args()
    GO = args.go
    unittest.main(argv=[sys.argv[0], "-v", *rest])


if __name__ == "__main__":
    main()
