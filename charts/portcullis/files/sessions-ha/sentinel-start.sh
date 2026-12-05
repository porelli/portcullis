#!/bin/sh
# A Sentinel container's start in HA (HA follow-ups 3, item A; VM run
# 47514399323): sentinel-init at EVERY container start, then valkey-sentinel
# on the config it wrote. It ran only as an init container before, and a
# liveness restart re-runs no init container: a stale Sentinel (see
# sentinel-live.sh) would have come back on its own rewritten config, still
# naming the old master at the new epoch. Now a restart asks the other
# Sentinels and the Valkey pods again (sentinel-init.sh). A fresh start
# clears the liveness clocks (/data, an emptyDir that outlives the
# container).
set -u
sh "${SENTINEL_INIT_SCRIPT:-/scripts/sentinel-init.sh}" || exit 1
rm -f "${SENTINEL_LIVE_STATE:-/data/live}"/* 2>/dev/null
exec valkey-sentinel "${SENTINEL_INIT_OUT:-/conf/sentinel.conf}"
