#!/usr/bin/env bash
#
# mcp-gate-oracle-frame.sh — mcp-gate's Go oracle frame (ruling MG2) is
# one file copied into every package with generators: each
# mcp-gate/**/oracle_frame_test.go must equal mcp-gate/oracle_frame_test.go
# byte for byte once its first line (its own `package <name>` line) is
# dropped, and every package holding an oracle_<area>_test.go or a
# `func TestOracle…` must hold a copy. target/, rust-vendor/ and fuzz/ are
# skipped. Fail closed. CI: unit-tests' mcp-gate step, while Go exists.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)/mcp-gate"
ref="oracle_frame_test.go"
[ -f "$ref" ] || { echo "mcp-gate-oracle-frame.sh: mcp-gate/$ref not found"; exit 1; }
[ "$(head -n 1 "$ref")" = "package main" ] || { echo "mcp-gate-oracle-frame.sh: mcp-gate/$ref: first line is not 'package main'"; exit 1; }

list() { find . \( -name target -o -name rust-vendor -o -name fuzz \) -prune -o "$@" -print | sed 's|^\./||' | sort; }

bad=0
copies=0
while IFS= read -r f; do
  copies=$((copies + 1))
  if ! [[ "$(head -n 1 "$f")" =~ ^package\ [a-z][a-z0-9_]*$ ]]; then
    echo "mcp-gate-oracle-frame.sh: mcp-gate/$f: first line is not a package line"
    bad=1
    continue
  fi
  if ! cmp -s <(tail -n +2 "$ref") <(tail -n +2 "$f"); then
    echo "mcp-gate-oracle-frame.sh: mcp-gate/$f differs from mcp-gate/$ref (apart from the package line):"
    diff <(tail -n +2 "$ref") <(tail -n +2 "$f") | head -n 20 || true
    bad=1
  fi
done < <(list -type f -name oracle_frame_test.go)

# Every package with generators holds a copy.
while IFS= read -r d; do
  [ -f "$d/oracle_frame_test.go" ] || { echo "mcp-gate-oracle-frame.sh: mcp-gate/$d has oracle generators but no oracle_frame_test.go"; bad=1; }
done < <(
  {
    list -type f -name 'oracle_*_test.go' ! -name oracle_frame_test.go
    list -type f -name '*_test.go' | while IFS= read -r f; do
      if grep -qE '^func TestOracle[A-Za-z0-9_]*\(' "$f"; then echo "$f"; fi
    done
  } | while IFS= read -r f; do dirname "$f"; done | sort -u
)

[ "$bad" = 0 ] || exit 1
echo "mcp-gate oracle frame: $copies copies, each equal to mcp-gate/$ref apart from the package line"
