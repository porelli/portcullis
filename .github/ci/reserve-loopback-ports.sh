#!/usr/bin/env bash
# reserve-loopback-ports.sh PORT... — run right after checkout in a job whose
# tests bind a fixed loopback port that sits in Linux's ephemeral range
# (net.ipv4.ip_local_port_range, 32768-60999 on the runners).
#
# Why: tests/e2e/mcpclient login listens on 127.0.0.1:33418, the port
# Keycloak's portcullis-ai-claude-code / -generic clients register exactly
# (the Hub's keycloak.LoopbackRedirectURIs), so it can't move. The job's
# /etc/hosts sends every portcullis.local name to 127.0.0.1, so Chromium,
# urllib and curl open many 127.0.0.1 → 127.0.0.1:443 connections, each from
# an ephemeral source port; connect() picks those from the even ports first,
# and 33418 is even. When one of them (a keep-alive Chromium connection) holds
# 127.0.0.1:33418, the login's bind fails with "address already in use" and
# every later login of the run with it (flaky-tests-2026-12-30).
#
# net.ipv4.ip_local_reserved_ports takes the ports out of automatic
# assignment (connect(), bind to port 0) while an explicit bind still works.
# The ports are added to the runner's current list, never replacing it, and
# then checked free: run this before anything opens connections.
set -uo pipefail

[ "$#" -gt 0 ] || { echo "usage: $0 PORT..."; exit 2; }
for p in "$@"; do
  case "$p" in
    ''|*[!0-9]*) echo "reserve-loopback-ports: FAIL: not a port: $p"; exit 2 ;;
  esac
done

cur="$(sysctl -n net.ipv4.ip_local_reserved_ports)" || { echo "reserve-loopback-ports: FAIL: can't read net.ipv4.ip_local_reserved_ports"; exit 1; }
list="$cur"
for p in "$@"; do
  list="${list:+$list,}$p"
done
if ! sudo sysctl -q -w "net.ipv4.ip_local_reserved_ports=$list"; then
  echo "reserve-loopback-ports: FAIL: can't set net.ipv4.ip_local_reserved_ports"
  exit 1
fi
echo "reserve-loopback-ports: net.ipv4.ip_local_reserved_ports = $(sysctl -n net.ipv4.ip_local_reserved_ports)"

rc=0
for p in "$@"; do
  # The kernel prints the list as ranges ("33418" or "33000-34000,...").
  if ! sysctl -n net.ipv4.ip_local_reserved_ports | tr ',' '\n' | awk -F- -v p="$p" \
      '{ lo = $1; hi = ($2 == "" ? $1 : $2) } lo <= p && p <= hi { f = 1 } END { exit !f }'; then
    echo "reserve-loopback-ports: FAIL: $p is not in the reserved list"
    rc=1
  fi
  held="$(ss -tanH "( sport = :$p )")"
  if [ -n "$held" ]; then
    printf '%s\n' "$held"
    echo "reserve-loopback-ports: FAIL: something already uses local port $p (the sockets above)"
    rc=1
  fi
done
[ "$rc" -eq 0 ] && echo "reserve-loopback-ports: ok, $* reserved and free"
exit "$rc"
