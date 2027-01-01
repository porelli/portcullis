"""The runner's network settling, shared by the browser e2e jobs.

A compose network made (a Linux bridge with an address), a container
started or attached (a veth, its IPv6 link-local address a moment after)
or a `docker network connect` changes the runner's links and addresses.
Chromium's network-change notifier watches them through netlink and
aborts every request in flight with net::ERR_NETWORK_CHANGED (page.goto
raises it, a popup is left at chrome-error://chromewebdata/). A step that
changes the runner's network waits here before the next browser step.

Flaky-test rows 39 (e2e-vpn: echo-vpn's restart after PUT …/reach) and
47 (e2e-mail: the provider switch's last down + up, then the remote's
network connect). Stdlib only: tests/test_e2e_mailcheck.py covers it.
"""
from __future__ import annotations

import subprocess
import time


def _ip(*args: str) -> list[str] | None:
    try:
        out = subprocess.run(["ip", "-o", *args, "show"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.splitlines()


def interfaces() -> str:
    """The runner's links (name and flags: up, lower up) and addresses,
    sorted: what Chromium's notifier sees. "" without iproute2 (nothing
    to compare: a wait then ends after its quiet time)."""
    links, addrs = _ip("link"), _ip("addr")
    if links is None or addrs is None:
        return ""
    rows = [" ".join(ln.split()[1:3]) for ln in links]
    rows += [" ".join(ln.split()[1:4]) for ln in addrs]
    return "\n".join(sorted(rows))


def network_settled(quiet: float = 5, limit: float = 60, strict: bool = True, what: str = "",
                    read=interfaces, clock=time.time, sleep=time.sleep) -> bool:
    """Wait until no link or address appeared, went or changed for
    `quiet` seconds. True once quiet; after `limit` seconds of changes an
    AssertionError when strict, else a job warning and False."""
    deadline, last, since = clock() + limit, read(), clock()
    while clock() < deadline:
        sleep(1)
        now = read()
        if now != last:
            last, since = now, clock()
        elif clock() - since >= quiet:
            return True
    msg = f"the runner's network still changed after {limit:.0f} s" + (f" ({what})" if what else "")
    if strict:
        raise AssertionError(msg)
    print(f"::warning::{msg}", flush=True)
    return False
