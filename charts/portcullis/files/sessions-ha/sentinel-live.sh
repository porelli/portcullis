#!/bin/sh
# Liveness of a Sentinel in HA (HA follow-ups 3, item A; VM run 47514399323):
#   - it answers PING: no PONG for 50 s restarts it (as before: 12 × 5 s);
#   - it isn't stale: the master M it names isn't a reachable role:master,
#     while the other Valkey pod X says role:master and another Sentinel
#     names X. Found live: a Sentinel adopts a hello's newer config epoch
#     before it changes the master's address, and when the new master's name
#     doesn't resolve (a pod being re-created after a node's fence) it keeps
#     the old master at the new epoch (valkey src/sentinel.c, the hello
#     handler and sentinelResetPrimaryAndChangeAddress): every later hello
#     has an equal epoch, so it never converges, alone it can't reach the
#     quorum to fail over, and it hands the clients a replica forever.
#     Stale for SENTINEL_STALE_AFTER (4 s: a hello every 2 s carries a
#     real failover's config; a restart while merely lagging only re-reads
#     the master) fails; the restart re-reads the master from the
#     other Sentinels and the pods (sentinel-start.sh, sentinel-init.sh).
#     Never against every other Sentinel: one naming X is never stale, so
#     at least one always stays. When no Sentinel names X and X is a
#     master with data (the Sentinels lost it: all three re-created
#     together), only the lowest-numbered Sentinel that answers is stale,
#     so the others stay; its start takes X, and then they follow it.
# The clocks are files in SENTINEL_LIVE_STATE (/data/live, an emptyDir that
# outlives the container; a fresh start clears them). The remote checks run
# under an 8 s budget (SENTINEL_LIVE_BUDGET) inside the probe's 10 s: out of
# time is never a reason and leaves the clock as it was. Names fully
# qualified with a trailing dot; passwords only through VALKEYCLI_AUTH (the
# env), never argv.
set -u
NS="${POD_NAMESPACE:-}" ME="${POD_NAME:-}"
STATE="${SENTINEL_LIVE_STATE:-/data/live}"
cli() { valkey-cli --no-auth-warning -t 2 --user sessions-admin "$@"; }
# since <clock> <seconds> — 0 (fail) once the clock is that old; starts it.
since() {
  now="$(date +%s)"
  [ -s "$STATE/$1" ] || { mkdir -p "$STATE" 2>/dev/null; echo "$now" > "$STATE/$1"; }
  t="$(cat "$STATE/$1" 2>/dev/null)"
  [ "$(( now - ${t:-$now} ))" -ge "$2" ]
}
if [ -z "${LIVE_INNER:-}" ]; then
  if ! cli -h 127.0.0.1 -p 26379 ping 2>/dev/null | grep -qx PONG; then
    if since pong 50; then echo "no PONG for 50 s"; exit 1; fi
    exit 0
  fi
  rm -f "$STATE/pong"
  [ -n "$NS" ] && [ -n "$ME" ] || exit 0
  LIVE_INNER=1 timeout "${SENTINEL_LIVE_BUDGET:-8}" sh "$0"
  case "$?" in
    0) rm -f "$STATE/stale"; exit 0 ;;
    3) if since stale "${SENTINEL_STALE_AFTER:-4}"; then echo "stale for ${SENTINEL_STALE_AFTER:-4} s: restarting (the start re-reads the master)"; exit 1; fi; exit 0 ;;
  esac
  echo "the checks ran out of time: not a reason"
  exit 0
fi
SVC="sessions-pods.$NS.svc.cluster.local"
info_of() { cli -h "$1." -p 6379 info replication 2>/dev/null | tr -d '\r'; }
m="$(cli -h 127.0.0.1 -p 26379 sentinel get-master-addr-by-name portcullis-sessions 2>/dev/null | head -n1)"
case "$m" in "sessions-0.$SVC") x="sessions-1.$SVC" ;; "sessions-1.$SVC") x="sessions-0.$SVC" ;; *) exit 0 ;; esac
[ "$(info_of "$m" | sed -n 's/^role://p')" = master ] && exit 0
xi="$(info_of "$x")"
[ "$(printf '%s\n' "$xi" | sed -n 's/^role://p')" = master ] || exit 0
lower="" past=""
for i in 0 1 2; do
  [ "sessions-sentinel-$i" != "$ME" ] || { past=1; continue; }
  a="$(cli -h "sessions-sentinel-$i.sessions-sentinel.$NS.svc.cluster.local." -p 26379 sentinel get-master-addr-by-name portcullis-sessions 2>/dev/null | head -n1)"
  if [ "$a" = "$x" ]; then echo "stale: names $m, not a master; $x is, and sessions-sentinel-$i names it"; exit 3; fi
  [ -n "$past" ] || [ -z "$a" ] || lower="sessions-sentinel-$i"
done
# No Sentinel names X (flaky-tests A row 54, k3d run 52990866518 attempt 2,
# ha_rebalance): the three Sentinels were re-created together (their config
# is an emptyDir), each start reached no Valkey pod in the new pod's first
# seconds and took the sessions-0 default, while sessions-1 was the master
# with every session. Nothing converges from there: the Sentinels learn
# replicas and each other from the master they monitor, which never starts
# (guard.sh refuses while the other pod is a master with data), so they
# never fail over, and every client is sent to a pod that isn't listening.
# X a master holding data (offset > 0) is the evidence; the lowest-numbered
# Sentinel that answers restarts (the others keep running, so never every
# Sentinel at once), its start takes X (sentinel-init.sh), and then the rule
# above moves the others.
[ -z "$lower" ] || exit 0
off="$(printf '%s\n' "$xi" | sed -n 's/^master_repl_offset://p')"
[ "${off:-0}" -gt 0 ] 2>/dev/null || exit 0
echo "stale: names $m, not a master; $x is a master with data that no Sentinel names (the Sentinels lost it): this one, the first that answers, restarts"
exit 3
