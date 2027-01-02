#!/usr/bin/env bash
# Host-care contract vectors (contract §21): hostcare/testdata/contract/ is
# the source, one directory per document and major (<doc>/v<N>/, §21.18).
# nodeadm/testdata/hostcare/ and the Hub's internal/hostcare/testdata/contract/
# hold byte copies of every file but the README, in the same tree (the Hub's
# fetched from the same-named Hub branch when it exists, else main — like the
# vpn.json vectors step). nodeadm's copy holds exactly those files.
#
# Usage: hostcare-vectors-match.sh   (REF = the branch, default: the checkout's)
# Exit 0 when every copy matches; 1 on a difference or a failed fetch.
set -euo pipefail

cd "$(dirname "$0")/../.."
src=hostcare/testdata/contract
nodeadm=nodeadm/testdata/hostcare
hub_dir=internal/hostcare/testdata/contract
url="https://github.com/porelli/portcullis-hub"
# Every §21 document has a v1 compat file; these also have the released v1
# cases; the rest of the tree's files.
docs="settings request running_ops status config maintenance prior"
released="settings request running_ops status window nodeadm"
goldens="metrics/v1/metrics_golden.prom metrics/v1/metrics_golden_none.prom"

# fail <text>: on GitHub Actions an ::error:: annotation (stdout, like the
# vpn.json step), else plain text on stderr; exit 1.
fail() {
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "::error::$*"
  else
    echo "$*" >&2
  fi
  exit 1
}
differ() { fail "hostcare vectors differ: $1 ($2)"; }

# tree <dir> — its files but README.md, relative, sorted (C collation).
tree() { (cd "$1" && find . -type f ! -name README.md | sed 's|^\./||' | LC_ALL=C sort); }

want=""
for d in $docs; do want+="$d/v1/compat_vectors.json"$'\n'; done
for d in $released; do want+="$d/v1/${d}_vectors.json"$'\n'; done
for g in $goldens; do want+="$g"$'\n'; done
want="$(printf '%s' "$want" | LC_ALL=C sort)"

for f in $want; do
  [ -s "$src/$f" ] || differ "$src/$f" "core: missing or empty"
done
[ "$(tree "$src")" = "$want" ] || differ "$src" "core: the tree isn't the expected <doc>/v<N>/ files: $(tree "$src" | tr '\n' ' ')"
[ "$(tree "$nodeadm")" = "$want" ] || differ "$nodeadm" "nodeadm: not the same files as $src: $(tree "$nodeadm" | tr '\n' ' ')"
for f in $want; do
  cmp -s "$src/$f" "$nodeadm/$f" || differ "$nodeadm/$f" "nodeadm"
done

REF=${REF:-$(git rev-parse --abbrev-ref HEAD)}
heads=$(git ls-remote --heads "$url") || fail "hostcare vectors: git ls-remote $url failed"
ref=main
if [[ "$REF" =~ ^[A-Za-z0-9._/-]+$ ]] && [ "$REF" != main ] \
  && awk -v r="refs/heads/$REF" '$2 == r { f = 1 } END { exit !f }' <<<"$heads"; then
  ref="$REF"
fi
sha=$(awk -v r="refs/heads/$ref" '$2 == r { print $1 }' <<<"$heads")
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || fail "hostcare vectors: portcullis-hub has no single commit for refs/heads/$ref"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for f in $want; do
  out="$tmp/$(printf '%s' "$f" | tr / _)"
  code=$(curl -sS --max-time 30 -o "$out" -w '%{http_code}' "https://raw.githubusercontent.com/porelli/portcullis-hub/$sha/$hub_dir/$f") \
    || fail "hostcare vectors: fetching the Hub's $hub_dir/$f from $ref ($sha) failed"
  [ "$code" = 200 ] || differ "$hub_dir/$f" "hub $ref ($sha): HTTP $code"
  cmp -s "$src/$f" "$out" || differ "$hub_dir/$f" "hub $ref ($sha)"
done
echo "hostcare vectors match (core, nodeadm, hub $ref: $(printf '%s\n' "$want" | wc -l | tr -d ' ') files)"
