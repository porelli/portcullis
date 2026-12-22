#!/usr/bin/env bash
#
# porting-go-tests.sh <dir> — every Go test of <dir>/*_test.go is mapped in
# <dir>/PORTING.md's Go-test table ("## Go test → Rust test mapping"): each
# `func TestX(` except TestOracle (the vector generator, not a behaviour
# test) and each literal subtest `t.Run("name"` inside one, listed as
# TestX/name with spaces as `_` (go test's own naming). A table row is
# `| `<name>` | <Rust test> |`; a name without a row, or a row with an empty
# Rust cell, fails. A t.Run whose name isn't a string literal can't be
# listed: it is printed as a note (the brief's contract covers literals).
# Fail closed: no test file, no table or zero tests found is a failure.
# CI enroll-rust (enroll); later wg (the forwarder's Go is gone).
set -euo pipefail
dir="${1:?usage: porting-go-tests.sh <dir>}"
porting="$dir/PORTING.md"
[ -f "$porting" ] || { echo "porting-go-tests.sh: $porting not found"; exit 1; }
shopt -s nullglob
files=("$dir"/*_test.go)
[ "${#files[@]}" -gt 0 ] || { echo "porting-go-tests.sh: no *_test.go in $dir"; exit 1; }

# The Go tests: "Test" lines, then "Test/sub" lines; "NOTE ..." for a
# non-literal subtest name.
names="$(awk '
  /^func Test[A-Za-z0-9_]*\(/ {
    t = $2; sub(/\(.*/, "", t); cur = t
    if (t != "TestOracle") print "T " t
    next
  }
  /^func / { cur = "" }
  cur != "" && cur != "TestOracle" && /t\.Run\(/ {
    line = $0
    while (match(line, /t\.Run\(/)) {
      rest = substr(line, RSTART + RLENGTH)
      if (substr(rest, 1, 1) == "\"" && match(rest, /^"[^"]*"/)) {
        n = substr(rest, 2, RLENGTH - 2); gsub(/ /, "_", n)
        print "T " cur "/" n
      } else {
        print "NOTE " FILENAME ":" FNR ": t.Run with a non-literal name in " cur
      }
      line = rest
    }
  }' "${files[@]}")"
tests="$(printf '%s\n' "$names" | sed -n 's/^T //p' | sort -u)"
[ -n "$tests" ] || { echo "porting-go-tests.sh: no Go test found in $dir"; exit 1; }
printf '%s\n' "$names" | sed -n 's/^NOTE /note: /p'

# The table: from its heading to the next "## " heading.
table="$(awk '/^## Go test → Rust test mapping/ { on = 1; next } on && /^## / { exit } on' "$porting")"
[ -n "$table" ] || { echo "porting-go-tests.sh: $porting has no \"## Go test → Rust test mapping\" table"; exit 1; }

rc=0
n=0
while IFS= read -r t; do
  n=$((n + 1))
  row="$(printf '%s\n' "$table" | awk -v t="$t" -F'|' '
    { c = $2; gsub(/^[ \t]+|[ \t]+$/, "", c) }
    c == "`" t "`" { r = $3; gsub(/^[ \t]+|[ \t]+$/, "", r); print (r == "" ? "EMPTY" : "OK"); exit }')"
  case "$row" in
    OK) ;;
    EMPTY) echo "FAIL: $t has an empty Rust cell in $porting"; rc=1 ;;
    *) echo "FAIL: $t is not in $porting's Go-test table"; rc=1 ;;
  esac
done <<< "$tests"
[ "$rc" = 0 ] && echo "porting-go-tests.sh: all $n Go tests of $dir are mapped in $porting"
exit "$rc"
