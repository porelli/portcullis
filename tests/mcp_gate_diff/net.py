"""Where the gates and the fakes run (ruling MG7).

- container (CI): the stock images (mcp-gate/Go.Dockerfile and
  mcp-gate/Dockerfile.rust) in the production container shape (user
  10005:10005 + group 10001, read-only, tmpfs /tmp, 1 GiB, 256 pids, no
  capability, no-new-privileges), one after the other. Unlike
  production the gate sits on the default bridge, not the internal
  portcullis-mcp network: the fakes are the driver's own listeners on
  the host, so an internal network would cut them off (moving them into
  a container is left for later; the gate dials only the names below,
  so the extra egress is unused). The production names resolve to the
  fakes, which run in the driver on the Docker bridge's gateway: `keycloak` and `hub` as the gate's own extra_hosts
  pin them in compose, every `portcullis-mcp-<i>--<c>` likewise (one
  listener per port, routed by Host). /data is a directory owned by
  10005:10001 (sudo), read back with sudo.
- native (local, no Docker): both binaries as processes, the fakes on
  loopback. No companion name resolves, and the access log needs the
  process to be in group 10001, so only the start-up group runs where
  that isn't so (run.py refuses the rest rather than skip it).
"""

import os
import shutil
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path

from fakehttp import Recorder, Server

JWKS_PATH = "/realms/portcullis/protocol/openid-connect/certs"


def free_port(host="127.0.0.1"):
    s = socket.socket()
    s.bind((host, 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Gate:
    """One running gate: stderr lines as they come (with arrival times),
    its address, its exit code once stopped."""

    def __init__(self, proc, addr, log_addr, mode, name=None, cid=None):
        self.proc = proc
        self.addr = addr
        self.log_addr = log_addr
        self.mode = mode
        self.name = name
        self.cid = cid
        self.lines = []
        self.stdout = b""
        self.lock = threading.Lock()
        self.code = None
        self.t = threading.Thread(target=self._read, daemon=True)
        self.t.start()
        self.to = threading.Thread(target=self._read_out, daemon=True)
        self.to.start()

    def _read(self):
        for ln in iter(self.proc.stderr.readline, b""):
            with self.lock:
                self.lines.append((time.monotonic(), ln.rstrip(b"\n").decode("utf-8", "replace")))

    def _read_out(self):
        self.stdout = self.proc.stdout.read()

    def stderr_since(self, n):
        with self.lock:
            return [ln for _, ln in self.lines[n:]], len(self.lines)

    def wait_line(self, needle, timeout=20.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            with self.lock:
                if any(needle in ln for _, ln in self.lines):
                    return True
            if self.proc.poll() is not None:
                self.t.join(2)
                with self.lock:
                    return any(needle in ln for _, ln in self.lines)
            time.sleep(0.02)
        return False

    def wait_exit(self, timeout=20.0):
        try:
            self.code = self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            return None
        self.t.join(5)
        self.to.join(5)
        for f in (self.proc.stdout, self.proc.stderr):
            try:
                f.close()
            except OSError:
                pass
        return self.code

    def stop(self, timeout=15.0):
        if self.proc.poll() is None:
            if self.mode == "container":
                subprocess.run(["docker", "kill", "-s", "TERM", self.name], capture_output=True)
            else:
                self.proc.send_signal(signal.SIGTERM)
        if self.wait_exit(timeout) is None:
            if self.mode == "container":
                subprocess.run(["docker", "kill", self.name], capture_output=True)
            self.proc.kill()
            self.wait_exit(5)
            self.code = "killed"
        return self.code


class Net:
    """The fakes (shared by both modes) plus the mode's launcher."""

    mode = "?"

    def __init__(self, bind):
        self.recorder = Recorder()
        self.bind = bind
        self.servers = {}

    def serve(self, port, default=None, routes=None):
        srv = Server((self.bind, port), self.recorder, default)
        srv.routes.update(routes or {})
        self.servers[srv.port] = srv
        return srv

    def close(self):
        for s in self.servers.values():
            s.stop()


class NativeNet(Net):
    mode = "native"

    def __init__(self, go_bin, rust_bin, fake_gates=False):
        super().__init__("127.0.0.1")
        self.bins = {"go": go_bin, "rust": rust_bin}
        self.fake_gates = fake_gates  # test_harness.py: fake binaries reach the fakes by this map
        self.upstreams = {}

    def can_companions(self):
        return self.fake_gates

    def can_log_group(self):
        return self.fake_gates or 10001 in os.getgroups()

    def urls(self, jwks_port, hub_port):
        return ("http://127.0.0.1:%d%s" % (jwks_port, JWKS_PATH), "http://127.0.0.1:%d" % hub_port)

    def env(self, tree, jwks_url, hub_url, extra, log_port=False):
        port = free_port()
        e = {"PATH": "/usr/bin:/bin", "HOME": str(tree.root), "TMPDIR": str(tree.root),
             "MCP_GATE_LISTEN": "127.0.0.1:%d" % port,
             "MCP_GATE_HUB_DATA": str(tree.hub_data), "MCP_GATE_DATA": str(tree.data),
             "MCP_GATE_AGE_KEY_FILE": str(tree.secrets / "age.key"),
             "MCP_GATE_HUB_SECRET_FILE": str(tree.secrets / "hub-secret"),
             "MCP_GATE_JWKS_URL": jwks_url, "MCP_GATE_HUB_URL": hub_url}
        lport = None
        if log_port:
            lport = free_port()
            e["MCP_GATE_LOG_LISTEN"] = "127.0.0.1:%d" % lport
        e.update(self.resolve(tree, extra))
        if self.fake_gates:
            e["FAKE_GATE_UPSTREAMS"] = ",".join("%s=%s" % kv for kv in sorted(self.upstreams.items()))
        return e, ("127.0.0.1", port), ("127.0.0.1", lport) if lport else None

    def busy(self):
        """A loopback port something already listens on (a bind failure)."""
        if not hasattr(self, "_busy"):
            self._busy = socket.socket()
            self._busy.bind(("127.0.0.1", 0))
            self._busy.listen(1)
        return "127.0.0.1:%d" % self._busy.getsockname()[1]

    def resolve(self, tree, extra):
        out = {}
        for k, v in (extra or {}).items():
            if v is None:
                continue
            out[k] = v.replace("{hub_data}", str(tree.hub_data)).replace("{data}", str(tree.data)) \
                      .replace("{secrets}", str(tree.secrets)).replace("{busy}", self.busy()) \
                      .replace("{closed}", "127.0.0.1:%d" % free_port())
        return out

    def start(self, side, tree, env, args=()):
        e, addr, laddr = env
        unset = [k for k, v in e.items() if v is None]
        for k in unset:
            e.pop(k)
        p = subprocess.Popen([self.bins[side], *args], env=e, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(tree.root))
        return Gate(p, addr, laddr, "native")

    def prepare_data(self, tree):
        pass

    def read_data(self, tree, name):
        p = tree.data / name
        try:
            return p.read_bytes()
        except OSError:
            return None

    def data_stat(self, tree, name):
        try:
            st = os.stat(tree.data / name)
        except OSError:
            return None
        return {"mode": "%o" % (st.st_mode & 0o7777), "gid": st.st_gid}

    def cleanup(self, tree):
        shutil.rmtree(tree.root, ignore_errors=True)

    def cgroup(self, gate):
        return None


class ContainerNet(Net):
    mode = "container"

    def __init__(self, go_image, rust_image, aliases):
        gw = subprocess.run(["docker", "network", "inspect", "bridge", "-f",
                             "{{(index .IPAM.Config 0).Gateway}}"], capture_output=True, text=True, check=True)
        super().__init__(gw.stdout.strip())
        self.images = {"go": go_image, "rust": rust_image}
        self.aliases = list(aliases)
        self.n = 0
        self.holders = {}  # tree root -> busy-port holders, stopped by cleanup

    def can_companions(self):
        return True

    def can_log_group(self):
        return True

    def urls(self, jwks_port, hub_port):
        return ("http://keycloak:%d%s" % (jwks_port, JWKS_PATH), "http://hub:%d" % hub_port)

    BUSY_PORT = 8093

    def env(self, tree, jwks_url, hub_url, extra, log_port=False):
        e = {"MCP_GATE_JWKS_URL": jwks_url, "MCP_GATE_HUB_URL": hub_url}
        if log_port:
            e["MCP_GATE_LOG_LISTEN"] = ":8092"
        busy = False
        for k, v in (extra or {}).items():
            # {busy}: a port a holder already listens on in the gate's own
            # network namespace (I11: a real EADDRINUSE, start()); {closed}:
            # nothing listens.
            if v is not None and "{busy}" in v:
                busy = True
            e[k] = None if v is None else v.replace("{hub_data}", "/hub-data").replace("{data}", "/data") \
                                         .replace("{secrets}", "/run/portcullis/mcp-gate") \
                                         .replace("{busy}", ":%d" % self.BUSY_PORT) \
                                         .replace("{closed}", "127.0.0.1:8081")
        return e, {"busy": busy, "urls": (jwks_url, hub_url)}, log_port

    def prepare_data(self, tree):
        subprocess.run(["sudo", "chown", "10005:10001", str(tree.data)], check=True)
        subprocess.run(["sudo", "chmod", "0750", str(tree.data)], check=True)

    def _holder(self, side, tree, urls):
        """A gate of the same image on the same tree listening on
        BUSY_PORT: the scenario's gate joins its network namespace, where
        that port is then really in use (I11)."""
        hold = self.start(side, tree, ({"MCP_GATE_JWKS_URL": urls[0], "MCP_GATE_HUB_URL": urls[1],
                                         "MCP_GATE_LISTEN": ":%d" % self.BUSY_PORT}, None, False))
        if not hold.wait_line("listening on", 30):
            hold.stop()
            raise RuntimeError("the busy-port holder didn't start")
        self.holders.setdefault(str(tree.root), []).append(hold)
        return hold

    def start(self, side, tree, env, args=()):
        e, opts, log_port = env
        holder = self._holder(side, tree, opts["urls"]) if opts and opts.get("busy") else None
        self.n += 1
        name = "pc-mcpdiff-%d-%d" % (os.getpid(), self.n)
        # docker-compose.yml's shape: tmpfs /tmp without a size, mem_limit
        # 1g with Docker's default swap (no --memory-swap), 256 pids.
        cmd = ["docker", "run", "--rm", "--name", name, "--user", "10005:10005", "--group-add", "10001",
               "--read-only", "--tmpfs", "/tmp", "--memory", "1g",
               "--pids-limit", "256", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "-v", "%s:/hub-data:ro" % tree.hub_data, "-v", "%s:/data" % tree.data,
               "-v", "%s:/run/portcullis/mcp-gate:ro" % tree.secrets]
        if holder is not None:
            # The holder's namespace: no own ports or hosts (an exit
            # scenario: the bind fails before anything is dialled).
            cmd += ["--network", "container:%s" % holder.name]
        else:
            cmd += ["-p", "127.0.0.1::8080", "--add-host", "keycloak:host-gateway", "--add-host", "hub:host-gateway"]
            for a in self.aliases:
                cmd += ["--add-host", "%s:host-gateway" % a]
        if log_port and holder is None:
            cmd += ["-p", "127.0.0.1::8092"]
        for k, v in e.items():
            if v is not None:
                cmd += ["-e", k]  # by name: values never on argv
        env = dict(os.environ)
        env.update({k: v for k, v in e.items() if v is not None})
        p = subprocess.Popen(cmd + [self.images[side], *args], env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        g = Gate(p, None, None, "container", name=name)
        g.addr = self._port(name, 8080, p) if holder is None else None
        if log_port and holder is None:
            g.log_addr = self._port(name, 8092, p)
        cid = subprocess.run(["docker", "inspect", "-f", "{{.Id}}", name], capture_output=True, text=True)
        g.cid = cid.stdout.strip() or None
        return g

    @staticmethod
    def _port(name, port, p):
        for _ in range(200):
            r = subprocess.run(["docker", "port", name, "%d/tcp" % port], capture_output=True, text=True)
            if r.returncode == 0 and r.stdout.strip():
                hp = r.stdout.strip().splitlines()[0].rsplit(":", 1)
                return (hp[0], int(hp[1]))
            if p.poll() is not None:
                return None
            time.sleep(0.05)
        return None

    def read_data(self, tree, name):
        r = subprocess.run(["sudo", "cat", str(tree.data / name)], capture_output=True)
        return r.stdout if r.returncode == 0 else None

    def data_stat(self, tree, name):
        r = subprocess.run(["sudo", "stat", "-c", "%a %g", str(tree.data / name)], capture_output=True, text=True)
        if r.returncode != 0:
            return None
        m, g = r.stdout.split()
        return {"mode": m, "gid": int(g)}

    def sudo(self, *args):
        return subprocess.run(["sudo", *args], capture_output=True)

    def cleanup(self, tree):
        for hold in self.holders.pop(str(tree.root), []):
            hold.stop()
        if getattr(tree, "mounted", False):  # g28's tmpfs
            subprocess.run(["sudo", "umount", str(tree.data)], capture_output=True)
        subprocess.run(["sudo", "rm", "-rf", "--", str(tree.root)], capture_output=True)

    def cgroup(self, gate):
        if not gate.cid:
            return None
        for base in ("/sys/fs/cgroup/system.slice/docker-%s.scope" % gate.cid, "/sys/fs/cgroup/docker/%s" % gate.cid):
            if Path(base).is_dir():
                return Path(base)
        return None
