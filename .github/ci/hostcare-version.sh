#!/usr/bin/env bash
#
# hostcare-version.sh <edge|release> — the portcullis-hostcare package's
# VERSION and SOURCE_DATE_EPOCH for hostcare/Dockerfile's build arguments,
# as `version=…`, `epoch=…`, `tree=…` lines (for $GITHUB_OUTPUT), from the
# checkout's HEAD (a full clone: the epoch needs hostcare's history).
#   X.Y.Z  = hostcare/Cargo.toml's [package] version (hostcare's own semver)
#   tree   = git's tree hash of hostcare/ at HEAD
#   epoch  = the earliest commit time among HEAD's ancestors whose
#            hostcare/ tree is this one (--full-history: side branches and
#            reverts included), so one tree always gets one version and one
#            mtime, whichever later commit builds it, and a change and its
#            revert give the old tree its old epoch back
#   edge    → X.Y.Z~dev.<epoch>.g<first 12 of tree> (images.yml, packages.yml;
#             sorts below X.Y.Z in dpkg and rpm)
#   release → X.Y.Z (release.yml), refused when an earlier release tag
#             (v*, the one being released aside) carries the same X.Y.Z
#             from another hostcare/ tree ("bump hostcare/Cargo.toml"), or
#             a higher one (a release never moves hostcare back); what is
#             already PUBLISHED (ghcr labels, release assets) is checked by
#             .github/ci/hostcare-published.sh: a tag deleted or moved
#             can't hide a release
# A test-hooks build is never named here: hostcare/packaging/build.sh adds
# +testhooks itself, from the binaries' profile. Fail closed: a shallow
# clone, no version or a dirty hostcare/ is an error.
set -euo pipefail
mode="${1:-}"
case "$mode" in edge|release) ;; *) echo "usage: hostcare-version.sh <edge|release>" >&2; exit 2 ;; esac
root="$(git rev-parse --show-toplevel)"
cd "$root"

fail() { echo "hostcare-version: $*" >&2; exit 1; }

[ "$(git rev-parse --is-shallow-repository)" = false ] || fail "a shallow clone: check out with fetch-depth: 0"
[ -z "$(git status --porcelain --untracked-files=all -- hostcare)" ] || fail "hostcare/ has uncommitted or untracked changes: the version names HEAD's tree"

v="$(awk '/^\[package\]$/ {p=1; next} /^\[/ {p=0} p && /^version = "/ {gsub(/^version = "|"$/, ""); print; exit}' hostcare/Cargo.toml)"
[[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "hostcare/Cargo.toml's [package] version '$v' isn't X.Y.Z"
tree="$(git rev-parse HEAD:hostcare)"
[[ "$tree" =~ ^[0-9a-f]{40}$ ]] || fail "no tree for hostcare/ at HEAD"
# Every commit that changed hostcare/ (a tree equal to HEAD's first appears
# at one of them), its hostcare/ tree read in one cat-file batch.
epoch=""
while read -r oid ct; do
  [ "$oid" = "$tree" ] || continue
  if [ -z "$epoch" ] || [ "$ct" -lt "$epoch" ]; then epoch="$ct"; fi
done < <(git log --full-history --format='%H:hostcare %ct' HEAD -- hostcare \
  | git cat-file --batch-check='%(objectname) %(rest)')
[[ "$epoch" =~ ^[0-9]{1,12}$ ]] || fail "no commit time for hostcare/'s tree $tree"

case "$mode" in
  edge) version="$v~dev.$epoch.g${tree:0:12}" ;;
  release)
    version="$v"
    self="${GITHUB_REF_NAME:-}"
    while IFS= read -r tag; do
      [ -n "$tag" ] && [ "$tag" != "$self" ] || continue
      # A tag from before hostcare/ existed has nothing to compare.
      git cat-file -e "$tag:hostcare/Cargo.toml" 2>/dev/null || continue
      tv="$(git show "$tag:hostcare/Cargo.toml" | awk '/^\[package\]$/ {p=1; next} /^\[/ {p=0} p && /^version = "/ {gsub(/^version = "|"$/, ""); print; exit}')"
      tt="$(git rev-parse "$tag:hostcare")"
      if [ "$tv" = "$v" ] && [ "$tt" != "$tree" ]; then
        fail "hostcare $v was released at $tag from another tree ($tt, now $tree): bump hostcare/Cargo.toml's version"
      fi
      if [ "$tv" != "$v" ] && [ "$(printf '%s\n%s\n' "$tv" "$v" | sort -V | tail -n1)" = "$tv" ]; then
        fail "hostcare $v is below $tv, released at $tag: a release never moves hostcare back"
      fi
    done < <(git tag -l 'v*')
    ;;
esac
echo "version=$version"
echo "epoch=$epoch"
echo "tree=$tree"
