#!/usr/bin/env bash
# Host-care contract vectors (contract §21): hostcare/testdata/contract/ is
# the source. nodeadm/testdata/hostcare/ holds byte copies of the six vector
# files and the two metrics goldens; the Hub's internal/hostcare/testdata/contract/
# holds byte copies of all eight (fetched from the same-named Hub branch when
# it exists, else main — like the vpn.json vectors step).
#
# Usage: hostcare-vectors-match.sh   (REF = the branch, default: the checkout's)
# Exit 0 when every copy matches; 1 on a difference or a failed fetch.
set -euo pipefail

cd "$(dirname "$0")/../.."
src=hostcare/testdata/contract
hub_dir=internal/hostcare/testdata/contract
url="https://github.com/porelli/portcullis-hub"
all="settings_vectors.json request_vectors.json running_ops_vectors.json status_vectors.json window_vectors.json nodeadm_vectors.json metrics_golden.prom metrics_golden_none.prom"
nodeadm="settings_vectors.json request_vectors.json running_ops_vectors.json status_vectors.json window_vectors.json nodeadm_vectors.json metrics_golden.prom metrics_golden_none.prom"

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

for f in $all; do
  [ -s "$src/$f" ] || differ "$src/$f" "core: missing or empty"
done
for f in $nodeadm; do
  [ -f "nodeadm/testdata/hostcare/$f" ] || differ "nodeadm/testdata/hostcare/$f" "nodeadm: missing"
  cmp -s "$src/$f" "nodeadm/testdata/hostcare/$f" || differ "nodeadm/testdata/hostcare/$f" "nodeadm"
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
for f in $all; do
  code=$(curl -sS --max-time 30 -o "$tmp/$f" -w '%{http_code}' "https://raw.githubusercontent.com/porelli/portcullis-hub/$sha/$hub_dir/$f") \
    || fail "hostcare vectors: fetching the Hub's $hub_dir/$f from $ref ($sha) failed"
  [ "$code" = 200 ] || differ "$hub_dir/$f" "hub $ref ($sha): HTTP $code"
  cmp -s "$src/$f" "$tmp/$f" || differ "$hub_dir/$f" "hub $ref ($sha)"
done
echo "hostcare vectors match (core, nodeadm, hub $ref)"
