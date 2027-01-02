#!/usr/bin/env bash
#
# hostcare-published.sh <owner/portcullis-hostcare> <H.I.J> <tree> — release.yml
# (preflight and job `hostcare`, before the push): what is already PUBLISHED
# may not hold hostcare H.I.J from another hostcare/ tree, nor a higher
# hostcare. The git tags alone (hostcare-version.sh release) can be deleted or
# moved; the registry and the releases can't be rewritten that way:
#   ghcr.io/<repo>:X.Y.Z   every release-shaped tag (job `hostcare` is its only
#                          publisher) must carry the labels
#                          portcullis.hostcare.version and portcullis.tree on
#                          its linux/amd64 config (read anonymously through
#                          the registry API, the config checked against its
#                          digest); a tag without them is refused: its tree
#                          can't be told
#   GitHub releases        every release with a portcullis-hostcare_<H>-1_*.deb
#                          / portcullis-hostcare-<H>-1.*.rpm asset
#                          (GITHUB_REPOSITORY, GH_TOKEN) must have its image
#                          tag on ghcr with that hostcare version (else
#                          refused: its tree can't be told), and its version
#                          counts in the higher-hostcare rule
# The same H.I.J from the same tree passes (a re-run, or a later core release
# carrying the same hostcare). Fail closed: any registry or API read that
# fails, a malformed answer or a missing label is an error, never a pass.
# Tests: tests/test_hostcare_version.sh (fake curl / gh).
set -euo pipefail
repo="${1:-}" hv="${2:-}" tree="${3:-}"
usage() { echo "usage: hostcare-published.sh <owner/portcullis-hostcare> <H.I.J> <tree>" >&2; exit 2; }
[[ "$repo" =~ ^[a-z0-9._-]+/[a-z0-9._-]+$ ]] || usage
[[ "$hv" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || usage
[[ "$tree" =~ ^[0-9a-f]{40}$ ]] || usage
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is needed (the releases)}"
: "${GH_TOKEN:?GH_TOKEN is needed (the releases)}"
registry="${HOSTCARE_REGISTRY:-https://ghcr.io}"

fail() { echo "::error::hostcare published: $*" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# An anonymous pull token (the image is public); kept off argv.
curl -fsS --retry 3 -o "$tmp/token.json" "$registry/token?scope=repository:$repo:pull" \
  || fail "no registry token for $repo"
jq -r '.token // empty' "$tmp/token.json" > "$tmp/token" || fail "malformed token answer"
[ -s "$tmp/token" ] || fail "no token in the registry's answer"
auth() { printf 'Authorization: Bearer %s\n' "$(cat "$tmp/token")"; }

# get <url> <out> [accept…]: 200 or a failure.
get() {
  local url="$1" out="$2" a=() h
  shift 2
  for h in "$@"; do a+=(-H "Accept: $h"); done
  curl -fsSL --retry 3 -o "$out" -D "$out.hdr" ${a[@]+"${a[@]}"} -H @<(auth) "$url" \
    || fail "registry read failed: ${url#"$registry"}"
}

# Every tag, following the Link header's pages.
: > "$tmp/tags"
url="$registry/v2/$repo/tags/list?n=1000"
pages=0
while [ -n "$url" ]; do
  pages=$((pages + 1))
  [ "$pages" -le 100 ] || fail "more than 100 pages of tags"
  get "$url" "$tmp/page"
  jq -r '.tags | if type == "array" then .[] else error("no tags array") end' "$tmp/page" >> "$tmp/tags" \
    || fail "malformed tag list"
  next="$(sed -n 's/^[Ll]ink: *<\([^>]*\)>; *rel="next".*/\1/p' "$tmp/page.hdr" | tr -d '\r')"
  case "$next" in
    "") url="" ;;
    /v2/*) url="$registry$next" ;;
    *) fail "unexpected Link header: $next" ;;
  esac
done
[ -s "$tmp/tags" ] || fail "$repo has no tags: edge is published on every main push, so the read is wrong"

index_types=(application/vnd.oci.image.index.v1+json application/vnd.docker.distribution.manifest.list.v2+json
  application/vnd.oci.image.manifest.v1+json application/vnd.docker.distribution.manifest.v2+json)

# labels <tag>: "<hostcare version> <tree>" from the tag's linux/amd64 config.
labels() {
  local t="$1" m="$tmp/m" d
  get "$registry/v2/$repo/manifests/$t" "$m" "${index_types[@]}"
  if jq -e '.manifests' "$m" >/dev/null 2>&1; then
    d="$(jq -r '[.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64")] | if length == 1 then .[0].digest else "" end' "$m")"
    [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "$repo:$t has no single linux/amd64 manifest"
    get "$registry/v2/$repo/manifests/$d" "$m" "${index_types[@]:2}"
  fi
  d="$(jq -r '.config.digest // empty' "$m")"
  [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "$repo:$t's manifest has no config digest"
  get "$registry/v2/$repo/blobs/$d" "$tmp/config"
  [ "sha256:$(sha256sum < "$tmp/config" | cut -d' ' -f1)" = "$d" ] || fail "$repo:$t's config doesn't match its digest"
  jq -r '.config.Labels // {} | "\(.["portcullis.hostcare.version"] // "") \(.["portcullis.tree"] // "")"' "$tmp/config" \
    || fail "$repo:$t's config is malformed"
}

higher() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n1)" = "$1" ]; }

: > "$tmp/published"
while IFS= read -r t; do
  [[ "$t" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
  lab="$(labels "$t")" || exit 1
  read -r tv tt <<<"$lab" || true
  [[ "${tv:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [[ "${tt:-}" =~ ^[0-9a-f]{40}$ ]] \
    || fail "$repo:$t has no portcullis.hostcare.version / portcullis.tree labels: its hostcare tree can't be told"
  echo "$t $tv $tt" >> "$tmp/published"
  if [ "$tv" = "$hv" ] && [ "$tt" != "$tree" ]; then
    fail "hostcare $hv is already published ($repo:$t) from another tree ($tt, now $tree): bump hostcare/Cargo.toml's version"
  fi
  if higher "$tv" "$hv"; then
    fail "hostcare $hv is below $tv, published as $repo:$t: a release never moves hostcare back"
  fi
done < "$tmp/tags"

# The releases' hostcare assets: each must be explained by its image tag.
gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" \
  --jq '.[] | .tag_name as $t | .assets[] | "\($t) \(.name)"' > "$tmp/assets" \
  || fail "can't list the releases of $GITHUB_REPOSITORY"
while read -r rt name; do
  case "$name" in
    portcullis-hostcare_*-1_*.deb) av="${name#portcullis-hostcare_}" av="${av%%-1_*}" ;;
    portcullis-hostcare-*-1.*.rpm) av="${name#portcullis-hostcare-}" av="${av%%-1.*}" ;;
    *) continue ;;
  esac
  [[ "$av" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "release $rt's asset $name has no hostcare version"
  if higher "$av" "$hv"; then
    fail "hostcare $hv is below $av, attached to release $rt: a release never moves hostcare back"
  fi
  grep -qx "${rt#v} $av [0-9a-f]\{40\}" "$tmp/published" \
    || fail "release $rt carries hostcare $av ($name) but $repo:${rt#v} doesn't say hostcare $av: its tree can't be told"
done < "$tmp/assets"

echo "hostcare $hv from tree $tree: nothing published contradicts it ($(wc -l < "$tmp/published" | tr -d ' ') release tags, $(grep -c . "$tmp/assets" || true) release assets read)"
