#!/usr/bin/env bash
#
# gocompat-vector-owners.sh — every file in rust-shared/gocompat/tests/vectors
# (OWNERS aside) has exactly one OWNERS line naming its oracle (forwarder,
# enroll, wg or mcp-gate), and every OWNERS line names an existing file.
# The forwarder's and enroll's files are fixed expectations (their Go
# oracles are deleted); wg's oracle (wg/oracle_test.go) CHECK fails on a
# file it owns but didn't write and on a file it wrote but doesn't own,
# and mcp-gate's oracle frame (mcp-gate/oracle_frame_test.go) refuses to
# write a file it doesn't own, so an unowned file would escape them. Called by gocompat-copies.sh (CI
# forwarder-rust and enroll-rust). Fail closed.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
dir="rust-shared/gocompat/tests/vectors"
owners="$dir/OWNERS"
[ -f "$owners" ] || { echo "gocompat-vector-owners.sh: $owners not found"; exit 1; }

# One awk pass (no bash 4 associative arrays: macOS ships bash 3.2): the
# OWNERS lines, then the file list.
awk -v owners="$owners" -v dir="$dir" '
  FNR == NR {
    line = $0; sub(/#.*/, "", line); n = split(line, f, /[ \t]+/)
    # split on leading blanks gives an empty first field
    m = 0; for (i = 1; i <= n; i++) if (f[i] != "") g[++m] = f[i]
    if (m == 0) next
    if (m < 2 || m > 3 || (m == 3 && g[3] !~ /^host=[^\/]+\/[^\/]+$/)) { printf "%s:%d: want \"<file> <owner> [host=<goos>/<goarch>]\": %s\n", owners, FNR, $0; bad = 1; next }
    if (g[2] != "forwarder" && g[2] != "enroll" && g[2] != "wg" && g[2] != "mcp-gate") { printf "%s:%d: unknown owner %s\n", owners, FNR, g[2]; bad = 1 }
    if (g[1] in own) { printf "%s:%d: %s listed twice\n", owners, FNR, g[1]; bad = 1 }
    own[g[1]] = g[2]
    next
  }
  { files++; seen[$0] = 1; if (!($0 in own)) { printf "gocompat-vector-owners.sh: %s/%s has no OWNERS line\n", dir, $0; bad = 1 } }
  END {
    for (k in own) if (!(k in seen)) { printf "%s: %s does not exist\n", owners, k; bad = 1 }
    if (files == 0) { printf "gocompat-vector-owners.sh: no vector files in %s\n", dir; exit 1 }
    if (bad) exit 1
    printf "gocompat vectors: %d files, each with one owner\n", files
  }
' "$owners" <(find "$dir" -type f ! -name OWNERS | sed "s|^$dir/||" | sort)
