#!/usr/bin/env bash
# usage.sh — the runner's CPU and memory over the job (runner=ec2 legs): the
# sizing measurement for the EC2 instance type.
#   usage.sh start            a background sampler (every 10 s: load, used
#                             memory, available memory, disk used) into
#                             $RUNNER_TEMP/usage.tsv
#   usage.sh report <title>   the peaks (and the machine) into the step summary
set -euo pipefail
F="${RUNNER_TEMP:-/tmp}/usage.tsv"
case "${1:-}" in
  start)
    : > "$F"
    nohup bash -c 'while :; do
      read -r l1 _ < /proc/loadavg
      t=0 a=0
      while read -r k v _; do case "$k" in MemTotal:) t=$v ;; MemAvailable:) a=$v ;; esac; done < /proc/meminfo
      d="$(df -BG --output=used / | tail -1 | tr -dc 0-9)"
      printf "%s\t%s\t%d\t%d\t%s\n" "$(date +%s)" "$l1" $(( (t - a) / 1024 )) $(( a / 1024 )) "$d"
      sleep 10
    done' >> "$F" 2>/dev/null &
    echo "sampler: pid $!, $(nproc) vCPU, $(awk '/^MemTotal:/ {printf "%.1f", $2/1048576}' /proc/meminfo) GiB" ;;
  report)
    [ -s "$F" ] || { echo "usage: no samples"; exit 0; }
    out="$(awk -F'\t' -v t="${2:-runner}" -v cpu="$(nproc)" -v mem="$(awk '/^MemTotal:/ {printf "%.1f", $2/1048576}' /proc/meminfo)" '
      { n++; if ($2 > ml) ml = $2; if ($3 > mu) mu = $3; if (min == "" || $4 < min) min = $4; if ($5 > md) md = $5; s += $3 }
      END { printf "%s: %s vCPU / %s GiB; peak load %.1f, peak used memory %.1f GiB (mean %.1f), least available %.1f GiB, disk used %d GiB, %d samples\n", t, cpu, mem, ml, mu/1024, s/n/1024, min/1024, md, n }' "$F")"
    echo "$out" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}" ;;
  *) echo "usage: $0 start | report <title>" >&2; exit 2 ;;
esac
