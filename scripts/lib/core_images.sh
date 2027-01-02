#!/usr/bin/env bash
# Core's own images (ruling 2027-01-02): group-gate, enroll, domains (also
# the dns-tool and mail-cert), mcp-gate, wg, pyhelper and hostcare are
# PULLED, never compiled on the server: each tag is resolved to a digest,
# the digest's cosign signature is verified (keyless: the publishing
# workflow's identity and GitHub's OIDC issuer), and that digest is what
# runs. A local build only with PORTCULLIS_CORE_IMAGES=local (.env or the
# environment: CI and development). A tag that doesn't resolve, a digest
# whose signature doesn't verify, or a cosign that can't be fetched fails
# the command: nothing is ever built instead.
#
# Which tag (core_image_source):
#   - a release tarball (VERSION, no .git): X.Y.Z, signed by release.yml at
#     the tag refs/tags/vX.Y.Z;
#   - a git checkout: tree-<hash>, the git tree of the service's directory
#     in HEAD (the image's whole build context), signed by images.yml on
#     main with the annotation portcullis.tree=<hash>: the image built from
#     this checkout's own sources, whatever main has since. Uncommitted or
#     untracked files in that directory are refused (local mode builds
#     them).
# Used by runtime.sh (docker / podman: core_images_compose_ensure), host.sh
# (hostcare) and kube.sh (kube_resolve_images, PORTCULLIS_KUBE_IMAGES=registry).

CORE_IMAGES_REGISTRY="ghcr.io/porelli"
# The images core publishes (images.yml, release.yml). dns-tool and
# mail-cert run domains'.
CORE_IMAGES="group-gate enroll domains mcp-gate wg pyhelper hostcare"
CORE_OIDC_ISSUER="https://token.actions.githubusercontent.com"
CORE_IDENTITY_MAIN="https://github.com/porelli/portcullis/.github/workflows/images.yml@refs/heads/main"
CORE_IDENTITY_RELEASE="https://github.com/porelli/portcullis/.github/workflows/release.yml@refs/tags/v"
CORE_TREE_ANNOTATION="portcullis.tree"
# cosign (the verifier), a release binary pinned by sha256 (as k3s is),
# kept in <root>/.cache/cosign and hashed again before every run.
CORE_COSIGN_VERSION="v3.1.7"
CORE_COSIGN_SHA256_AMD64=51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
CORE_COSIGN_SHA256_ARM64=c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977

# core_images_local — PORTCULLIS_CORE_IMAGES=local (build from this checkout).
core_images_local() { [ "${PORTCULLIS_CORE_IMAGES:-}" = local ]; }

# core_images_check_mode — PORTCULLIS_CORE_IMAGES is unset / empty /
# registry (pull) or local (build); anything else is refused.
core_images_check_mode() {
  case "${PORTCULLIS_CORE_IMAGES:-registry}" in
    registry|local) ;;
    *) fail "PORTCULLIS_CORE_IMAGES must be registry (pull core's signed images, the default) or local (build them from this checkout), not '${PORTCULLIS_CORE_IMAGES}'" ;;
  esac
}

# core_is_image <name> — one of CORE_IMAGES.
core_is_image() { case " $CORE_IMAGES " in *" $1 "*) return 0 ;; esac; return 1; }

# _core_sha <file> — its sha256 (hex).
_core_sha() { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | awk '{print $1}'; }

# registry_digest <name:tag> — the registry's manifest(-list) digest for a
# tag (anonymous pull token, on -H @<(…), never argv; ghcr.io only).
# Prints name@sha256:…; exit 1 when it can't be resolved.
registry_digest() {
  local ref="$1" host rest repo tag tok dig
  host="${ref%%/*}" rest="${ref#*/}"
  repo="${rest%:*}" tag="${rest##*:}"
  [ "$host" = ghcr.io ] && [ "$repo" != "$rest" ] || { echo "can't resolve $ref: only ghcr.io tags are resolved (pin it name@sha256:…)" >&2; return 1; }
  tok="$(curl -fsS --max-time 20 "https://ghcr.io/token?scope=repository:$repo:pull" | jq -r '.token // empty')" || return 1
  [ -n "$tok" ] || return 1
  dig="$(curl -fsSI --max-time 20 -H @<(printf 'Authorization: Bearer %s\n' "$tok") \
      -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
      "https://ghcr.io/v2/$repo/manifests/$tag" | tr -d '\r' | awk -F': ' 'tolower($1) == "docker-content-digest" { print $2 }')" || return 1
  [[ "$dig" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
  echo "$host/$repo@$dig"
}

# core_image_source <image> — this checkout's tag for one core image:
# sets _CORE_TAG, _CORE_IDENTITY and _CORE_ANNOTATION (empty for a
# release). Returns 1 with the reason on stderr.
core_image_source() {
  local img="$1" v tree dirty
  _CORE_TAG="" _CORE_IDENTITY="" _CORE_ANNOTATION=""
  core_is_image "$img" || { echo "$img isn't one of core's images ($CORE_IMAGES)" >&2; return 1; }
  if [ -s "$PORTCULLIS_HOME/VERSION" ]; then
    v="$(tr -d '[:space:]' < "$PORTCULLIS_HOME/VERSION")"
    [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "$PORTCULLIS_HOME/VERSION isn't X.Y.Z ('$v')" >&2; return 1; }
    _CORE_TAG="$v" _CORE_IDENTITY="$CORE_IDENTITY_RELEASE$v"
    return 0
  fi
  command -v git >/dev/null 2>&1 && git -C "$PORTCULLIS_HOME" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
    || { echo "can't tell which $img image this checkout runs: $PORTCULLIS_HOME has no VERSION and isn't a git checkout (PORTCULLIS_CORE_IMAGES=local builds it)" >&2; return 1; }
  tree="$(git -C "$PORTCULLIS_HOME" rev-parse --verify --quiet "HEAD:./$img" 2>/dev/null)" || tree=""
  [[ "$tree" =~ ^[0-9a-f]{40}$ ]] || { echo "can't read the git tree of $img/ in $PORTCULLIS_HOME's HEAD" >&2; return 1; }
  dirty="$(git -C "$PORTCULLIS_HOME" status --porcelain --untracked-files=all -- "./$img" 2>/dev/null)" \
    || { echo "can't read git status of $PORTCULLIS_HOME/$img" >&2; return 1; }
  [ -z "$dirty" ] || { echo "$PORTCULLIS_HOME/$img has uncommitted or untracked changes: no published image is built from them (PORTCULLIS_CORE_IMAGES=local builds it)" >&2; return 1; }
  _CORE_TAG="tree-$tree" _CORE_IDENTITY="$CORE_IDENTITY_MAIN" _CORE_ANNOTATION="$CORE_TREE_ANNOTATION=$tree"
}

# core_cosign — the pinned cosign: downloaded once into
# <root>/.cache/cosign (0700), its sha256 checked before it is used (a
# mismatch is deleted and downloaded again, then refused). Sets
# _CORE_COSIGN; returns 1 with the reason on stderr.
core_cosign() {
  local dir="$PORTCULLIS_ROOT/.cache/cosign" arch want f got
  [ -z "${_CORE_COSIGN:-}" ] || return 0
  [ "$(uname -s)" = Linux ] || { echo "no pinned cosign for $(uname -s): core's images are verified on Linux only (PORTCULLIS_CORE_IMAGES=local builds them)" >&2; return 1; }
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 want="$CORE_COSIGN_SHA256_AMD64" ;;
    aarch64|arm64) arch=arm64 want="$CORE_COSIGN_SHA256_ARM64" ;;
    *) echo "no pinned cosign for $(uname -m): x86_64 and aarch64 only (PORTCULLIS_CORE_IMAGES=local builds core's images)" >&2; return 1 ;;
  esac
  f="$dir/cosign-$CORE_COSIGN_VERSION-linux-$arch"
  if [ -f "$f" ] && [ ! -L "$f" ] && [ "$(_core_sha "$f")" = "$want" ]; then _CORE_COSIGN="$f"; return 0; fi
  mkdir -p "$dir" && chmod 700 "$dir" || { echo "can't create $dir" >&2; return 1; }
  rm -f "$f" "$f.tmp"
  info "Downloading cosign $CORE_COSIGN_VERSION (verifies core's images)..." >&2
  curl -fsSL --retry 3 --max-time 600 -o "$f.tmp" "https://github.com/sigstore/cosign/releases/download/$CORE_COSIGN_VERSION/cosign-linux-$arch" \
    || { rm -f "$f.tmp"; echo "could not download cosign $CORE_COSIGN_VERSION (github.com unreachable?)" >&2; return 1; }
  got="$(_core_sha "$f.tmp")"
  [ "$got" = "$want" ] || { rm -f "$f.tmp"; echo "cosign-linux-$arch $CORE_COSIGN_VERSION doesn't match its pinned sha256 (want $want, got $got): not used" >&2; return 1; }
  chmod 755 "$f.tmp" && mv -f "$f.tmp" "$f" || { rm -f "$f.tmp"; echo "can't install $f" >&2; return 1; }
  _CORE_COSIGN="$f"
}

# core_verify <name@sha256:…> <identity> [annotation k=v] — cosign verify:
# a keyless signature by that workflow identity, GitHub's OIDC issuer, the
# signed claim naming this repository and digest (and the annotation).
# Sigstore's trust root comes through TUF (cached in <root>/.cache/sigstore).
# Returns 1 with cosign's reason on stderr.
core_verify() {
  local ref="$1" id="$2" ann="${3:-}" err rc=0
  local -a a=()
  [[ "$ref" =~ ^[a-z0-9.-]+/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$ ]] || { echo "not a digest reference: $ref" >&2; return 1; }
  core_cosign || return 1
  [ -z "$ann" ] || a=(-a "$ann")
  mkdir -p "$PORTCULLIS_ROOT/.cache/sigstore" && chmod 700 "$PORTCULLIS_ROOT/.cache/sigstore" || true
  err="$(TUF_ROOT="$PORTCULLIS_ROOT/.cache/sigstore" "$_CORE_COSIGN" verify \
    --certificate-identity "$id" --certificate-oidc-issuer "$CORE_OIDC_ISSUER" \
    ${a[@]+"${a[@]}"} "$ref" 2>&1 >/dev/null)" || rc=$?
  [ "$rc" = 0 ] && return 0
  echo "the signature of $ref doesn't verify (identity $id${ann:+, $ann}): $(printf '%s\n' "$err" | grep -v '^\s*$' | tail -n1)" >&2
  return 1
}

# core_image_resolve <image> — this checkout's image by digest, verified:
# sets _CORE_REF (ghcr.io/porelli/portcullis-<image>@sha256:…). Cached
# for the rest of this shell (_CORE_REFS). Returns 1 with the reason on
# stderr; never falls back to anything.
core_image_resolve() {
  local img="$1" repo ref hit
  hit="$(printf '%s\n' "${_CORE_REFS:-}" | awk -v i="$img" '$1 == i { print $2; exit }')"
  if [ -n "$hit" ]; then _CORE_REF="$hit"; return 0; fi
  _CORE_REF=""
  core_image_source "$img" || return 1
  repo="$CORE_IMAGES_REGISTRY/portcullis-$img"
  if ! ref="$(registry_digest "$repo:$_CORE_TAG")"; then
    case "$_CORE_TAG" in
      tree-*) echo "$repo:$_CORE_TAG isn't published (or ghcr.io is unreachable): images.yml publishes main's trees a few minutes after a merge; another commit's sources need PORTCULLIS_CORE_IMAGES=local" >&2 ;;
      *) echo "$repo:$_CORE_TAG can't be resolved to a digest (ghcr.io unreachable, or not released)" >&2 ;;
    esac
    return 1
  fi
  core_verify "$ref" "$_CORE_IDENTITY" "$_CORE_ANNOTATION" || return 1
  _CORE_REF="$ref"
  _CORE_REFS="${_CORE_REFS:+$_CORE_REFS
}$img $ref"
}

# core_image_pull_as <image> <local name> — docker / podman: pull the
# verified digest and tag it as the local name compose (or the helper)
# runs, so exactly that content runs. Returns 1 with the reason on stderr.
core_image_pull_as() {
  local img="$1" name="$2" eng=docker
  _rt_docker_only
  core_image_resolve "$img" || return 1
  ! _rt_is_podman || eng=podman
  info "Pulling $_CORE_REF (verified) as $name..." >&2
  "$eng" pull -q "$_CORE_REF" >/dev/null || { echo "$eng pull $_CORE_REF failed" >&2; return 1; }
  "$eng" tag "$_CORE_REF" "$name" || { echo "$eng tag $_CORE_REF $name failed" >&2; return 1; }
}

# core_images_compose_ensure [service...] — registry mode, docker / podman:
# every compose service with a build section (the named ones over every
# profile, else the active profiles'): a core image is pulled (verified)
# and tagged as its compose image name; any other one (an override's own
# build) is built as before. A failure fails the command.
core_images_compose_ensure() {
  local cfg svc img
  local -a prof=() other=()
  _rt_docker_only
  core_images_check_mode
  [ "$#" -eq 0 ] || prof=(--profile '*')
  cfg="$(dc ${prof[@]+"${prof[@]}"} config --format json)" || fail "docker compose config failed (is .env complete?)"
  while IFS=$'\t' read -r svc img; do
    [ -n "$svc" ] || continue
    if core_is_image "$svc"; then
      core_image_pull_as "$svc" "$img" || fail "core image $svc: see above. Nothing was built instead (PORTCULLIS_CORE_IMAGES=local builds core's images from this checkout)"
    else
      other+=("$svc")
    fi
  done < <(printf '%s' "$cfg" | jq -r '
      $ARGS.positional as $want | (.name // "portcullis") as $p
      | .services | to_entries[]
      | select(.value.build != null)
      | select(($want | length) == 0 or (.key as $k | $want | index($k)))
      | [.key, (.value.image // ($p + "-" + .key))] | @tsv' --args "$@")
  [ "${#other[@]}" -gt 0 ] || return 0
  if _rt_is_podman; then runtime_build_local "${other[@]}"; else dc build --quiet "${other[@]}"; fi
}
