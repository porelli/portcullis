#!/bin/sh
# Readiness of a Sentinel in HA (HA follow-ups 3, item A; VM run
# 47514399323): it answers PING, and the master it names doesn't say
# role:slave itself (asked directly). The clients (the oauth2-proxies) find
# the master through the ready Sentinels only (sessions-sentinel-ready, R36-16):
# a Sentinel naming a replica would send their writes to it (READONLY; at
# start oauth2-proxy crash-loops on it), and its normal clients are dropped
# so pooled connections ask again. An unreachable master is no
# evidence (a failover under way): ready. The remote check runs under a
# budget (SENTINEL_READY_BUDGET, 3 s) inside the probe's timeout: out of time
# is never a reason (a DNS outage can't empty the clients' Service). Names
# fully qualified with a trailing dot; passwords only through VALKEYCLI_AUTH
# (the env), never argv.
set -u
cli() { valkey-cli --no-auth-warning -t 2 --user sessions-admin "$@"; }
if [ -z "${READY_INNER:-}" ]; then
  cli -h 127.0.0.1 -p 26379 ping 2>/dev/null | grep -qx PONG || exit 1
  READY_INNER=1 timeout "${SENTINEL_READY_BUDGET:-3}" sh "$0"
  [ $? = 3 ] && exit 1
  exit 0
fi
m="$(cli -h 127.0.0.1 -p 26379 sentinel get-master-addr-by-name portcullis-sessions 2>/dev/null | head -n1)"
case "$m" in *.svc.cluster.local) ;; *) exit 0 ;; esac
r="$(cli -h "$m." -p 6379 info replication 2>/dev/null | tr -d '\r' | sed -n 's/^role://p')"
if [ "$r" = slave ]; then
  # Its pooled clients too (k3d 47544439186: readiness keeps only new
  # connections off it; an oauth2-proxy holding one kept asking it and
  # wrote to the replica until the restart): their connections dropped, they
  # ask the Service again, which no longer lists this Sentinel.
  cli -h 127.0.0.1 -p 26379 client kill type normal >/dev/null 2>&1
  echo "this Sentinel names $m, which says role:slave: its clients dropped"
  exit 3
fi
exit 0
