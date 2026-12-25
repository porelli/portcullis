#!/usr/bin/env bash
#
# mcp-gate-oracle-stale.sh <log> — <log> is the output of
# `MCP_GATE_ORACLE_CHECK=1 go test -v -run TestOracle ./...` in mcp-gate/
# (ruling MG2). The oracle frame logs "oracle: checked <name>" for each
# vector it regenerated and found equal; each package runs in its own test
# binary, so only this log sees them all. Fails on:
#   - a committed vector no generator checked: every
#     mcp-gate/tests/vectors/oracle/<name>.json (as <name>) or
#     <name>.json.gz (as <name>.json.gz), and every
#     rust-shared/gocompat/tests/vectors/<x>.json that OWNERS gives to
#     mcp-gate (as gocompat/<x>) or <x>.json.gz (as gocompat/<x>.json.gz);
#   - a TestOracle… that skipped although the gate was set;
#   - a log with no checked vector at all.
# Fail closed. CI: unit-tests' mcp-gate step, right after the oracle CHECK.
set -euo pipefail

log="${1:?usage: mcp-gate-oracle-stale.sh <go test -v log>}"
[ -f "$log" ] || { echo "mcp-gate-oracle-stale.sh: $log not found"; exit 1; }
top="$(git rev-parse --show-toplevel)"
owners="$top/rust-shared/gocompat/tests/vectors/OWNERS"
[ -f "$owners" ] || { echo "mcp-gate-oracle-stale.sh: $owners not found"; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

{
  for f in "$top"/mcp-gate/tests/vectors/oracle/*.json; do
    [ -e "$f" ] || continue
    b="${f##*/}"
    echo "${b%.json}"
  done
  # A gzipped vector's name is its file name (x.json.gz).
  for f in "$top"/mcp-gate/tests/vectors/oracle/*.json.gz; do
    [ -e "$f" ] || continue
    echo "${f##*/}"
  done
  awk '{ sub(/#.*/, "")
    if ($2 != "mcp-gate") next
    if ($1 ~ /\.json\.gz$/) { print "gocompat/" $1; next }
    if ($1 ~ /\.json$/) { x = $1; sub(/\.json$/, "", x); print "gocompat/" x } }' "$owners"
} | LC_ALL=C sort -u > "$tmp/committed"

sed -n 's/^[[:space:]]*[^[:space:]]*_test\.go:[0-9]*: oracle: checked \([a-z0-9_/.]*\)$/\1/p' "$log" | LC_ALL=C sort -u > "$tmp/checked"
skipped="$(sed -n 's/^[[:space:]]*--- SKIP: \(TestOracle[A-Za-z0-9_]*\).*/\1/p' "$log" | LC_ALL=C sort -u)"

bad=0
if [ ! -s "$tmp/checked" ]; then
  echo "mcp-gate-oracle-stale.sh: $log has no \"oracle: checked\" line (not a -v CHECK log?)"
  bad=1
fi
stale="$(LC_ALL=C comm -23 "$tmp/committed" "$tmp/checked")"
if [ -n "$stale" ]; then
  echo "mcp-gate-oracle-stale.sh: committed vectors no generator checked (stale: delete them, or fix their generator):"
  printf '%s\n' "$stale"
  bad=1
fi
if [ -n "$skipped" ]; then
  echo "mcp-gate-oracle-stale.sh: oracle generators skipped with MCP_GATE_ORACLE_CHECK set:"
  printf '%s\n' "$skipped"
  bad=1
fi
[ "$bad" = 0 ] || exit 1
echo "mcp-gate oracle: $(wc -l < "$tmp/committed" | tr -d ' ') committed vectors, each checked; no generator skipped"
