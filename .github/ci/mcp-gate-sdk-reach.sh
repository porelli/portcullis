#!/usr/bin/env bash
#
# mcp-gate-sdk-reach.sh — every go-sdk function the Go gate can reach is
# in mcp-gate/PORTING.md's "go-sdk reachability" table (ruling MG5).
#
# golang.org/x/tools/cmd/callgraph (-algo vta, CALLGRAPH_VERSION from
# .github/ci/rust-tools.env, fetched with `go run …@<version>`: the gate's
# go.mod is never touched) builds the call graph of mcp-gate's main
# package. vta's graph covers every function of the program, so the
# reachable set is walked here from the gate's main and init. Each
# reachable, non-synthetic github.com/modelcontextprotocol/go-sdk/...
# function (a generic one by its origin) is keyed "<file>:<line>" (its
# declaration, relative to the go-sdk module root) + its name with the
# "github.com/modelcontextprotocol/go-sdk/" prefix dropped, e.g.
# `mcp/server.go:123` `(*mcp.Server).AddTool`. The table's rows are
#
#   | <file>:<line> | `<function>` | <Rust path> | <left out because> |
#
# with exactly one of the last two cells filled; a "(none yet)" row is
# ignored. Printed: each reachable function without a row (as a row to
# paste), each row with neither or both cells filled, each row no longer
# reachable. Report-only (exit 0) while MCP_GATE_SDK_REACH_STRICT is
# unset or empty; with it set any of these fails (Task 15 turns it on).
# A callgraph or table failure always fails. CI: unit-tests' mcp-gate step,
# while Go exists (the step's own Go).
set -euo pipefail

top="$(git rev-parse --show-toplevel)"
cd "$top/mcp-gate"
porting="PORTING.md"
[ -f "$porting" ] || { echo "mcp-gate-sdk-reach.sh: mcp-gate/$porting not found"; exit 1; }
version="$(sed -n 's/^CALLGRAPH_VERSION=//p' "$top/.github/ci/rust-tools.env")"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "mcp-gate-sdk-reach.sh: no CALLGRAPH_VERSION=vX.Y.Z in .github/ci/rust-tools.env"; exit 1; }
strict="${MCP_GATE_SDK_REACH_STRICT:-}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# One edge per line: caller, callee, callee's display name (its origin
# when instantiated), callee's position, callee's synthetic kind.
go run "golang.org/x/tools/cmd/callgraph@$version" -algo vta -test=false \
  -format '{{.Caller}}	{{.Callee}}	{{if .Callee.Origin}}{{.Callee.Origin}}{{else}}{{.Callee}}{{end}}	{{.Callee.Prog.Fset.Position .Callee.Pos}}	{{.Callee.Synthetic}}' \
  . > "$tmp/edges"
[ -s "$tmp/edges" ] || { echo "mcp-gate-sdk-reach.sh: callgraph printed no edges"; exit 1; }

# Reachable go-sdk functions: "<file>:<line>\t<function>", sorted.
awk -F '\t' '
  {
    out[$1] = out[$1] SUBSEP $2
    name[$2] = $3; pos[$2] = $4; synth[$2] = $5
  }
  END {
    n = 0
    for (r in out) if (r == "github.com/portcullis/mcp-gate.main" || r == "github.com/portcullis/mcp-gate.init") { q[++n] = r; seen[r] = 1 }
    if (n == 0) { print "mcp-gate-sdk-reach.sh: the gate'"'"'s main is not in the call graph" > "/dev/stderr"; exit 1 }
    for (i = 1; i <= n; i++) {
      k = split(out[q[i]], cs, SUBSEP)
      for (j = 2; j <= k; j++) if (!(cs[j] in seen)) { seen[cs[j]] = 1; q[++n] = cs[j] }
    }
    for (f in seen) {
      if (synth[f] != "" || name[f] !~ /github\.com\/modelcontextprotocol\/go-sdk\//) continue
      p = pos[f]
      if (!sub(/^.*\/github\.com\/modelcontextprotocol\/go-sdk@v[^\/]*\//, "", p)) continue
      sub(/:[0-9]+$/, "", p)  # the column
      fn = name[f]; gsub(/github\.com\/modelcontextprotocol\/go-sdk\//, "", fn)
      print p "\t" fn
    }
  }' "$tmp/edges" | LC_ALL=C sort -u > "$tmp/reach"
[ -s "$tmp/reach" ] || { echo "mcp-gate-sdk-reach.sh: no reachable go-sdk function found"; exit 1; }

# The table: "<file>:<line>\t<function>\t<state>" (state ok / empty / both).
awk '
  /^## / { on = ($0 == "## go-sdk reachability"); if (on) found = 1; next }
  !on || !/^\|/ { next }
  {
    n = split($0, c, "|")
    for (i = 2; i < n; i++) { gsub(/^[ \t]+|[ \t]+$/, "", c[i]) }
    if (c[2] ~ /^-+$/ || c[2] == "file:line" || c[2] == "(none yet)") next
    fn = c[3]; gsub(/^`|`$/, "", fn)
    if (n != 6 || c[2] !~ /^[^ ]+:[0-9]+$/ || fn == "") { print "BAD\t" $0; next }
    state = (c[4] == "" && c[5] == "") ? "empty" : (c[4] != "" && c[5] != "") ? "both" : "ok"
    print c[2] "\t" fn "\t" state
  }
  END { if (!found) print "NOTABLE" }' "$porting" > "$tmp/table"
if grep -q '^NOTABLE' "$tmp/table"; then echo "mcp-gate-sdk-reach.sh: mcp-gate/$porting has no \"## go-sdk reachability\" section"; exit 1; fi
if grep -q '^BAD' "$tmp/table"; then
  echo "mcp-gate-sdk-reach.sh: rows not of the form | <file>:<line> | \`<function>\` | <Rust> | <left out because> |:"
  awk -F '\t' '$1 == "BAD" { print $2 }' "$tmp/table"
  exit 1
fi
cut -f1,2 "$tmp/table" | LC_ALL=C sort > "$tmp/rows"
dups="$(uniq -d "$tmp/rows")"
[ -z "$dups" ] || { echo "mcp-gate-sdk-reach.sh: rows listed twice:"; echo "$dups"; exit 1; }

missing="$(LC_ALL=C comm -23 "$tmp/reach" "$tmp/rows")"
stale="$(LC_ALL=C comm -13 "$tmp/reach" "$tmp/rows")"
open="$(awk -F '\t' '$3 != "ok" { print $3 ": " $1 " " $2 }' "$tmp/table")"
total="$(wc -l < "$tmp/reach" | tr -d ' ')"
nmissing=0; [ -z "$missing" ] || nmissing="$(printf '%s\n' "$missing" | wc -l | tr -d ' ')"

if [ -n "$missing" ]; then
  echo "go-sdk functions reachable from the gate's main without a row in mcp-gate/$porting ($nmissing of $total):"
  printf '%s\n' "$missing" | awk -F '\t' '{ print "| " $1 " | `" $2 "` | | |" }'
fi
if [ -n "$open" ]; then
  echo "rows with neither or both of the Rust / left-out cells filled:"
  printf '%s\n' "$open"
fi
if [ -n "$stale" ]; then
  echo "rows no longer reachable (callgraph $version):"
  printf '%s\n' "$stale" | tr '\t' ' '
fi
if [ -z "$missing$open$stale" ]; then
  echo "go-sdk reachability: all $total reachable functions are in mcp-gate/$porting"
  exit 0
fi
if [ -n "$strict" ]; then
  echo "FAIL: mcp-gate/$porting's go-sdk reachability table is incomplete (MCP_GATE_SDK_REACH_STRICT set)"
  exit 1
fi
echo "go-sdk reachability: report only ($nmissing of $total reachable functions without a row; MCP_GATE_SDK_REACH_STRICT unset)"
