#!/bin/sh
# The session-store container's start in HA (Task 36 ruling R36-12, VM run
# 47031701817): the guard (guard.sh) at EVERY container start, then Valkey
# on the config it wrote. It ran only as an init container before, and a
# liveness restart re-runs no init container: sessions-0, named the master
# by two Sentinels, came back each time as the replica of the dead pod its
# first start had followed, sessions-1's guard refused a master that never
# said role:master, and the store had no master for 3 hours. Now a restart
# asks the Sentinels again: named the master with no peer holding data, the
# pod starts as the master; the other follows it once it says role:master.
# A guard refusal exits 1: the container restarts and asks anew.
set -u
sh "${GUARD_SCRIPT:-/scripts/guard.sh}" || exit 1
exec valkey-server "${GUARD_CONF:-/conf/valkey.conf}"
