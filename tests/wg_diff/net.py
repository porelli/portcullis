#!/usr/bin/env python3
"""wg differential harness: the networks (tests/wg_diff/).

One network per wg role with compose's real addresses, each a set of /32
addresses on the loopback device labelled by network (lo:wd<net>), so both
binaries, the fakes and the clients run as plain processes in one network
namespace and every socket binds the address its role has in production:

  vpn     172.31.254.0/26    wg .3 (the edge ports), gateways .16 .17 .18,
                             a non-gateway .40 (compose portcullis-vpn)
  edge    172.31.254.64/28   the fake Traefik .66:8443, wg .67 (the PROXY
                             source; portcullis-vpn-edge)
  link    172.31.254.80/29   the Hub .82, wg .83:3128 (portcullis-link)
  data    172.31.254.128/26  wg .130:3129, a relay .161 (portcullis-link-data)
  egress  172.30.99.0/24     wg .2 (the UDP ports), the fake DNS upstream .53
                             (wg-egress; e2e-vpn's CoreDNS address)
  metrics 172.30.98.0/24     wg .2:9100 (portcullis-metrics-wg's wg-metrics)

    net.py up [STATE]    add the addresses (root: CI runs it with sudo; a
                         dev container as root) and let unprivileged
                         sockets bind 53 (the old
                         ip_unprivileged_port_start saved in STATE,
                         default /run/wg-diff-net.state)
    net.py down [STATE]  remove them and put the saved value back
    net.py check   exit 0 when every address is local (run.py checks too)

Linux only, stdlib only: `ip` when it is installed, else the SIOCSIFADDR
ioctl on lo aliases.
"""
import fcntl
import os
import shutil
import socket
import struct
import subprocess
import sys

NETS = {
    "vpn": ("172.31.254.0/26", {"wg_vpn": "172.31.254.3", "gw1": "172.31.254.16", "gw2": "172.31.254.17",
                                "gw3": "172.31.254.18", "nongw": "172.31.254.40"}),
    "edge": ("172.31.254.64/28", {"traefik": "172.31.254.66", "wg_edge": "172.31.254.67"}),
    "link": ("172.31.254.80/29", {"hub": "172.31.254.82", "wg_link": "172.31.254.83"}),
    "data": ("172.31.254.128/26", {"wg_data": "172.31.254.130", "relay": "172.31.254.161"}),
    "egress": ("172.30.99.0/24", {"wg_egress": "172.30.99.2", "dns": "172.30.99.53"}),
    "metrics": ("172.30.98.0/24", {"wg_metrics": "172.30.98.2"}),
}
ADDR = {k: v for _n, (_s, a) in NETS.items() for k, v in a.items()}
TRAEFIK_PORT = 8443
CONTROL_PORT = 3128
DATA_PORT = 3129
METRICS_PORT = 9100
STATUS_PORT = 9200
PEOPLE_PORT = 51820
LINK_PORT = 51821

UNPRIV = "/proc/sys/net/ipv4/ip_unprivileged_port_start"
DEFAULT_STATE = "/run/wg-diff-net.state"

SIOCSIFADDR = 0x8916
SIOCGIFFLAGS = 0x8913
SIOCSIFFLAGS = 0x8914
SIOCSIFNETMASK = 0x891C
IFF_UP = 0x1


def _labels():
    for i, (name, (_s, addrs)) in enumerate(sorted(NETS.items())):
        for j, (k, a) in enumerate(sorted(addrs.items())):
            yield f"lo:wd{i}{j}", a


def is_local(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((addr, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


def missing():
    return [a for a in ADDR.values() if not is_local(a)]


def _ifreq(name, addr=None, flags=None):
    n = name.encode().ljust(16, b"\0")
    if addr is not None:
        return n + struct.pack("<H", socket.AF_INET) + b"\0\0" + socket.inet_aton(addr) + bytes(8)
    return n + struct.pack("<H", flags or 0) + bytes(22)


def _ioctl_up(label, addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        fcntl.ioctl(s, SIOCSIFADDR, _ifreq(label, addr))
        fcntl.ioctl(s, SIOCSIFNETMASK, _ifreq(label, "255.255.255.255"))
        cur = struct.unpack_from("<H", fcntl.ioctl(s, SIOCGIFFLAGS, _ifreq(label, flags=0)), 16)[0]
        fcntl.ioctl(s, SIOCSIFFLAGS, _ifreq(label, flags=cur | IFF_UP))
    finally:
        s.close()


def _ioctl_down(label):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        cur = struct.unpack_from("<H", fcntl.ioctl(s, SIOCGIFFLAGS, _ifreq(label, flags=0)), 16)[0]
        fcntl.ioctl(s, SIOCSIFFLAGS, _ifreq(label, flags=cur & ~IFF_UP))
    except OSError:
        pass
    finally:
        s.close()


def up(state):
    ip = shutil.which("ip")
    for label, a in _labels():
        if is_local(a):
            continue
        if ip:
            subprocess.run([ip, "addr", "add", f"{a}/32", "dev", "lo", "label", label], check=True)
        else:
            _ioctl_up(label, a)
    # The fake DNS upstream binds :53 as the (unprivileged) runner user; a
    # container's /proc/sys is read-only, and root needs no change there.
    # The old value goes to the state file; `down` puts it back.
    try:
        with open(UNPRIV) as f:
            old = f.read().strip()
        if int(old) > 53:
            with open(UNPRIV, "w") as f:
                f.write("53\n")
            with open(state, "w") as f:
                f.write(old + "\n")
    except (OSError, ValueError) as e:
        print(f"net.py: ip_unprivileged_port_start unchanged ({getattr(e, 'strerror', e)})", file=sys.stderr)
    m = missing()
    if m:
        sys.exit("net.py: not local after up: " + " ".join(m))


def down(state):
    ip = shutil.which("ip")
    for label, a in _labels():
        if ip:
            subprocess.run([ip, "addr", "del", f"{a}/32", "dev", "lo"], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            _ioctl_down(label)
    try:
        with open(state) as f:
            old = str(int(f.read().strip()))
    except FileNotFoundError:
        return
    except (OSError, ValueError) as e:
        print(f"net.py: {state}: unreadable ({e}); ip_unprivileged_port_start left as is", file=sys.stderr)
        return
    try:
        with open(UNPRIV, "w") as f:
            f.write(old + "\n")
        os.unlink(state)
    except OSError as e:
        print(f"net.py: ip_unprivileged_port_start not restored ({e.strerror})", file=sys.stderr)


def main(argv):
    state = argv[1] if len(argv) == 2 else DEFAULT_STATE
    if argv[:1] == ["up"] and len(argv) <= 2:
        up(state)
    elif argv[:1] == ["down"] and len(argv) <= 2:
        down(state)
    elif argv == ["check"]:
        m = missing()
        if m:
            print("net.py: not local: " + " ".join(m), file=sys.stderr)
            return 1
    else:
        print("usage: net.py up|down [STATE] | check", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
