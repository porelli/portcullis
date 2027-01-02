#!/usr/bin/env bash
#
# core-image-verify.sh — core's published images checked with the CLI's
# own code (scripts/lib/core_images.sh: the registry digest, the pinned
# cosign, the identity / issuer / annotation rules), against ghcr.io.
#
#   tree <image> <tree>     <image>:tree-<tree> resolves and verifies as the
#                           CLI checks a git checkout (images.yml's identity
#                           on main, portcullis.tree=<tree>). images.yml:
#                           the build decision and the check after signing.
#   release <image> <X.Y.Z> <image>:X.Y.Z verifies as the CLI checks a
#                           release tarball (release.yml at refs/tags/vX.Y.Z).
#   proof                   CI unit-tests: every core image's `edge` from
#                           main resolves, verifies with images.yml's
#                           identity and is refused with a wrong identity
#                           and with a tree annotation edge doesn't carry;
#                           one verified digest is pulled by digest; then
#                           each image whose tree tag for THIS checkout is
#                           published must pass the CLI's whole
#                           core_image_resolve (none published yet: a
#                           notice, not a failure).
#
# No secret: anonymous registry tokens (the CLI's -H @<(…)), keyless
# verification. The cosign download and Sigstore's TUF cache go to a
# throwaway PORTCULLIS_ROOT.
set -euo pipefail
here="$(cd "$(dirname "$0")/../.." && pwd)"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
export PORTCULLIS_ROOT="$root" PORTCULLIS_HOME="$here" CONTAINER_RUNTIME=docker
# shellcheck source=../../scripts/lib/common.sh
source "$here/scripts/lib/common.sh"

repo() { echo "$CORE_IMAGES_REGISTRY/portcullis-$1"; }
digest() { registry_digest "$(repo "$1"):$2"; }

case "${1:-}" in
  tree)
    [ "$#" -eq 3 ] && core_is_image "$2" && [[ "$3" =~ ^[0-9a-f]{40}$ ]] || { echo "usage: $0 tree <core image> <40-hex tree>" >&2; exit 2; }
    ref="$(digest "$2" "tree-$3")" || { echo "$(repo "$2"):tree-$3 doesn't resolve" >&2; exit 1; }
    core_verify "$ref" "$CORE_IDENTITY_MAIN" "$CORE_TREE_ANNOTATION=$3"
    echo "PASS: $(repo "$2"):tree-$3 = $ref, signed by images.yml on main for that tree"
    ;;
  release)
    [ "$#" -eq 3 ] && core_is_image "$2" && [[ "$3" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: $0 release <core image> <X.Y.Z>" >&2; exit 2; }
    ref="$(digest "$2" "$3")" || { echo "$(repo "$2"):$3 doesn't resolve" >&2; exit 1; }
    core_verify "$ref" "$CORE_IDENTITY_RELEASE$3"
    echo "PASS: $(repo "$2"):$3 = $ref, signed by release.yml at v$3"
    ;;
  proof)
    [ "$#" -eq 1 ] || { echo "usage: $0 proof" >&2; exit 2; }
    rc=0 pulled=""
    for img in $CORE_IMAGES; do
      if ! ref="$(digest "$img" edge)"; then echo "FAIL: $(repo "$img"):edge doesn't resolve"; rc=1; continue; fi
      if core_verify "$ref" "$CORE_IDENTITY_MAIN"; then
        echo "PASS: $(repo "$img"):edge = $ref verifies (images.yml on main, GitHub's OIDC issuer)"
      else
        echo "FAIL: $(repo "$img"):edge = $ref doesn't verify"; rc=1; continue
      fi
      # Negative: another workflow's identity, then a tree edge wasn't signed for.
      if core_verify "$ref" "${CORE_IDENTITY_RELEASE}0.0.0" 2>/dev/null; then
        echo "FAIL: $ref verified with a wrong identity (release.yml@refs/tags/v0.0.0)"; rc=1
      else
        echo "PASS: $ref refused with a wrong identity"
      fi
      if core_verify "$ref" "$CORE_IDENTITY_MAIN" "$CORE_TREE_ANNOTATION=0000000000000000000000000000000000000000" 2>/dev/null; then
        echo "FAIL: $ref verified with a tree annotation it wasn't signed with"; rc=1
      else
        echo "PASS: $ref refused with a tree annotation it wasn't signed with"
      fi
      if [ -z "$pulled" ]; then
        docker pull -q "$ref" >/dev/null || { echo "FAIL: docker pull $ref"; rc=1; }
        [ "$(docker image inspect --format '{{join .RepoDigests " "}}' "$ref" 2>/dev/null | tr ' ' '\n' | grep -cxF "$ref")" = 1 ] \
          && echo "PASS: pulled by digest: $ref" || { echo "FAIL: $ref isn't in the image store by that digest"; rc=1; }
        pulled=1
      fi
    done
    published=0
    for img in $CORE_IMAGES; do
      tree="$(git -C "$here" rev-parse "HEAD:$img")"
      if ! digest "$img" "tree-$tree" >/dev/null 2>&1; then
        echo "::notice::$(repo "$img"):tree-$tree (this checkout's $img/) isn't published: images.yml publishes main's trees"
        continue
      fi
      published=$((published + 1))
      if core_image_resolve "$img"; then
        echo "PASS: core_image_resolve $img = $_CORE_REF (this checkout's tree, verified)"
      else
        echo "FAIL: core_image_resolve $img"; rc=1
      fi
    done
    echo "this checkout's tree tags published: $published of $(wc -w <<< "$CORE_IMAGES" | tr -d ' ')"
    exit "$rc"
    ;;
  *) echo "usage: $0 tree <image> <tree> | release <image> <X.Y.Z> | proof" >&2; exit 2 ;;
esac
