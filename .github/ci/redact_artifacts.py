#!/usr/bin/env python3
"""redact_artifacts.py <dir>… — every file under the directories rewritten
in place with credential shapes replaced (e2e-ha-vm's failure evidence,
Task 33b ruling: nodeagent journals, nodeadm logs, events, the mesh state).
Stdlib only; never prints a file's content (only how many files changed).

Replaced: PEM blocks (any BEGIN … END), kubeconfig data / token / password /
secret values, JWTs, k3s tokens (K10…::…), join codes (pcj<n>.…), setup
links (/invite/<token>), Authorization / Bearer values and WireGuard
private keys (a `PrivateKey =` / `private key:` line). WireGuard PUBLIC
keys are kept: the mesh state is collected as peers' public keys and
endpoints only (never `wg show … dump` or `private-key`).

Addresses: every address of the test hosts (the VM inventory,
$E2E_HA_VM_DIR/inventory.json: each VM's public and private address, and
REDACT_ADDRESSES, comma-separated) becomes <host address>; an inventory
named (E2E_HA_VM_DIR set) but missing, unreadable or unparseable fails
the run (exit 1, no REDACTED.txt) after masking every IPv4 literal but the
documentation ranges and loopback (<address>); every other
RFC 1918 literal (10/8, 172.16/12, 192.168/16) becomes <private address>,
except Portcullis' and k3s' fixed, published ranges (KEEP_NETS: the node
mesh 10.215.0.0/24, the server link 10.214.0.0/24, the VPN pool
10.213.0.0/16, k3s' pod / service CIDRs 10.42/16 and 10.43/16, core's
compose networks 172.31.250.0–255.255): those name nothing about a host
and the evidence needs them. Documentation ranges (192.0.2/24,
198.51.100/24, 203.0.113/24) are never RFC 1918 and stay. Every IPv6
literal becomes <address> (<host address> when it is a test host's) but
2001:db8::/32, ::1 and ::.

A file that can't be read or rewritten is deleted; one that can't be deleted
fails the run. `--mark` writes REDACTED.txt once every file is handled: the
upload steps are gated on it (final review M5)."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sys

R = "<redacted>"
PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|\Z)", re.S), R),
    (re.compile(r"(?i)((?:client-key|client-certificate|certificate-authority)-data|token|password|passwd|secret|private[_ -]?key|bearer[_-]?token)"
                r"(\"?\s*[:=]\s*\"?)[^\s\",}]+"), r"\1\2" + R),
    (re.compile(r"(?i)\b(authorization:\s*(?:bearer|basic)\s+|bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1" + R),
    (re.compile(r"\b([A-Z][A-Z0-9_]*(?:PASS|PASSWORD|SECRET|TOKEN|KEY|SEED)[A-Z0-9_]*)=[^\s\"']+"), r"\1=" + R),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), R),
    (re.compile(r"\bK10[0-9a-f]{16,}::[^\s\"']+"), R),
    (re.compile(r"\bpcj[0-9]\.[A-Za-z0-9_-]{16,}"), "<join code>"),
    (re.compile(r"(/invite/)[A-Za-z0-9_-]{16,}"), r"\1" + R),
]


KEEP_NETS = [ipaddress.ip_network(n) for n in (
    "10.215.0.0/24", "10.214.0.0/24", "10.213.0.0/16", "10.42.0.0/16", "10.43.0.0/16", "172.31.250.0/23", "172.31.252.0/22")]
PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d])")


DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")]
# IPv6 (final review minor: a dual-stack VM's address): every literal goes
# but the documentation range, loopback and the unspecified address. Fail
# safe (the coordinator's security review): candidates are found loosely —
# any run of hex digits, colons and dots with two colons or more, whatever
# text it is glued to (addr:2600::5, ip=2600::5x) — and inside each run
# every longest substring ipaddress reads as IPv6 is masked, left to right.
# Over-masking is the safe side: an "a::b" path segment goes too; times
# and MACs (no "::", fewer than eight groups) never parse.
IPV6_RUN = re.compile(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")
IPV6_MAX = 45  # the longest IPv6 text (an IPv4 tail included)
KEEP6 = [ipaddress.ip_network(n) for n in ("2001:db8::/32", "::1/128", "::/128")]


class InventoryError(Exception):
    """E2E_HA_VM_DIR is set but its inventory.json can't be read, parsed or
    has no VM addresses: the hosts' addresses are unknown (fail closed)."""


def host_addresses() -> set[str]:
    """The test hosts' own addresses: the VM inventory (when the job names
    one: E2E_HA_VM_DIR) and REDACT_ADDRESSES. An inventory that is named
    but missing, unreadable, unparseable or without one VM address raises
    InventoryError: never a silent empty set."""
    out = {a.strip() for a in os.environ.get("REDACT_ADDRESSES", "").split(",") if a.strip()}
    d = os.environ.get("E2E_HA_VM_DIR")
    if not d:
        return out
    p = os.path.join(d, "inventory.json")
    try:
        with open(p) as fh:
            inv = json.load(fh)
        addrs = {str(v[k]) for v in inv["vms"] for k in ("public", "private") if v.get(k)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise InventoryError(f"{p}: {type(e).__name__}") from None
    if not addrs:
        raise InventoryError(f"{p}: no VM address in it")
    return out | addrs


def _address(m: re.Match, hosts: set[str] | None) -> str:
    """hosts None: the hosts are unknown, so every IPv4 literal but the
    documentation ranges and loopback goes (strict)."""
    a = m.group(1)
    if hosts is not None and a in hosts:
        return "<host address>"
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return a
    if any(ip in n for n in DOC_NETS):
        return a
    if hosts is None:
        return "<address>"
    if any(ip in n for n in PRIVATE_NETS) and not any(ip in n for n in KEEP_NETS):
        return "<private address>"
    return a


_UNSET = object()


def redact(text: str, hosts=_UNSET) -> str:
    """hosts: the test hosts' addresses (default: host_addresses(), strict
    when the inventory is unavailable); None = strict."""
    for rx, rep in PATTERNS:
        text = rx.sub(rep, text)
    if hosts is _UNSET:
        try:
            hosts = host_addresses()
        except InventoryError:
            hosts = None
    return IPV4.sub(lambda m: _address(m, hosts), IPV6_RUN.sub(lambda m: _mask6(m.group(0), hosts), text))


def _mask6(run: str, hosts: set[str] | None) -> str:
    """Every IPv6 address inside one candidate run masked (leftmost, then
    longest), the rest of the run kept."""
    out, i, n = [], 0, len(run)
    while i < n:
        hit = None
        for j in range(min(n, i + IPV6_MAX), i + 1, -1):
            try:
                hit = (j, ipaddress.IPv6Address(run[i:j]))
                break
            except ValueError:
                continue
        if hit is None:
            out.append(run[i])
            i += 1
            continue
        j, ip = hit
        a = run[i:j]
        if hosts is not None and (a in hosts or str(ip) in {h.lower() for h in hosts}):
            out.append("<host address>")
        elif any(ip in k for k in KEEP6):
            out.append(a)
        else:
            out.append("<address>")
        i = j
    return "".join(out)


MARKER = "REDACTED.txt"


def open_text(p: str, mode: str = "r"):
    return open(p, mode, encoding="utf-8", errors="surrogateescape")


def remove(p: str) -> None:
    os.remove(p)


def main(args: list[str]) -> int:
    """Final review M5: a file that can't be read or rewritten is deleted,
    never left raw; if it can't be deleted either, the run fails (exit 1:
    the caller removes the directory). --mark writes REDACTED.txt into each
    directory, only when every file was handled — the upload's gate."""
    mark = "--mark" in args
    dirs = [a for a in args if a != "--mark"] or ["."]
    changed = removed = 0
    failed = []
    # Fail closed: an inventory named but unreadable means the VMs'
    # addresses are unknown: every file is still rewritten with every
    # non-documentation IPv4 masked, then the run fails with no marker (the
    # upload is gated on it).
    inv_err = None
    try:
        hosts = host_addresses()
    except InventoryError as e:
        hosts, inv_err = None, e
    for d in dirs:
        for root, _, files in os.walk(d):
            for f in files:
                p = os.path.join(root, f)
                if f == MARKER:
                    continue
                try:
                    with open_text(p) as fh:
                        s = fh.read()
                    r = redact(s, hosts)
                    if r != s:
                        with open_text(p, "w") as fh:
                            fh.write(r)
                        changed += 1
                except OSError:
                    try:
                        remove(p)
                        removed += 1
                    except OSError:
                        failed.append(p)
    print(f"redact_artifacts: {changed} file(s) redacted, {removed} unreadable file(s) deleted", flush=True)
    if failed:
        print(f"redact_artifacts: {len(failed)} file(s) neither redacted nor deleted: failing", file=sys.stderr, flush=True)
        return 1
    if inv_err is not None:
        print(f"redact_artifacts: the VM inventory is unavailable ({inv_err}): every non-documentation address masked, "
              "no REDACTED.txt: failing", file=sys.stderr, flush=True)
        return 1
    if mark:
        for d in dirs:
            with open_text(os.path.join(d, MARKER), "w") as fh:
                fh.write("every file redacted by .github/ci/redact_artifacts.py\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["."]))
