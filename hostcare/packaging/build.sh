#!/bin/sh
# hostcare/packaging/build.sh <out dir> — the `packages` stage of
# hostcare/Dockerfile: portcullis-hostcare .deb + .rpm for amd64 and arm64,
# from the two binaries the build stage made (/out/hostcare-linux-<arch>,
# the very files the image carries), with nfpm.yaml. Writes exactly
#   <out>/hostcare-linux-amd64.deb  <out>/hostcare-linux-arm64.deb
#   <out>/hostcare-linux-amd64.rpm  <out>/hostcare-linux-arm64.rpm
# Environment (the Dockerfile's build arguments):
#   VERSION            hostcare's version: Cargo.toml's X.Y.Z, or
#                      X.Y.Z~dev.<epoch>.g<12 hex> (edge); empty = X.Y.Z~local
#                      (a local build). Anything else, or an X.Y.Z that isn't
#                      Cargo.toml's, is refused.
#   HOSTCARE_TEST_BUILD 1 = the test-hooks binaries: +testhooks is appended
#                      (never published: images.yml / release.yml refuse it).
#   SOURCE_DATE_EPOCH  every file's mtime and the build time (empty = 0).
# Fail closed: any missing input or failed step stops the build.
set -eu
out="${1:?usage: build.sh <out dir>}"
here="$(cd "$(dirname "$0")" && pwd)"

fail() { echo "packaging: $*" >&2; exit 1; }

cargo_v="$(sed -n 's/^version = "\([0-9]*\.[0-9]*\.[0-9]*\)"$/\1/p' Cargo.toml | head -n1)"
echo "$cargo_v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || fail "no X.Y.Z version in Cargo.toml"

v="${VERSION:-}"
[ -n "$v" ] || v="$cargo_v~local"
case "$v" in
  "$cargo_v" | "$cargo_v~local") ;;
  "$cargo_v"~dev.*)
    echo "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+~dev\.[0-9]{1,12}\.g[0-9a-f]{12}$' \
      || fail "VERSION '$v' isn't X.Y.Z~dev.<epoch>.g<12 hex>" ;;
  *) fail "VERSION '$v' isn't hostcare's version $cargo_v (Cargo.toml), $cargo_v~dev.<epoch>.g<12 hex> or empty" ;;
esac
case "${HOSTCARE_TEST_BUILD:-0}" in
  0) ;;
  1) v="$v+testhooks" ;;
  *) fail "HOSTCARE_TEST_BUILD must be 0 or 1" ;;
esac

sde="${SOURCE_DATE_EPOCH:-}"
[ -n "$sde" ] || sde=0
echo "$sde" | grep -Eq '^[0-9]{1,12}$' || fail "SOURCE_DATE_EPOCH '$sde' isn't a number of seconds"
SOURCE_DATE_EPOCH="$sde"
export SOURCE_DATE_EPOCH

# The staged tree nfpm.yaml names (/pkg): fixed paths, fixed mtimes.
rm -rf /pkg
mkdir -p /pkg/root /pkg/units /pkg/scripts "$out"
cp "$here/nfpm.yaml" "$here/90-portcullis-hostcare.preset" "$here/copyright" /pkg/
cp "$here"/units/portcullis-host* /pkg/units/
cp "$here"/scripts/*.sh /pkg/scripts/
cp SECURITY.md /pkg/SECURITY.md
# The package's changelog (Debian's format: lintian and apt's changelog
# read it), one entry for this version at SOURCE_DATE_EPOCH. -n: no name or
# time in the gzip header.
{
  echo "portcullis-hostcare ($v-1) unstable; urgency=medium"
  echo
  echo "  * What changed: CHANGELOG.md and the releases of"
  echo "    https://github.com/porelli/portcullis"
  echo
  echo " -- Portcullis <porelli@users.noreply.github.com>  $(date -u -R -d "@$SOURCE_DATE_EPOCH")"
} | gzip -9n > /pkg/changelog.gz
chmod 0644 /pkg/nfpm.yaml /pkg/*.preset /pkg/copyright /pkg/changelog.gz /pkg/SECURITY.md /pkg/units/*
chmod 0755 /pkg/scripts/*.sh

for arch in amd64 arm64; do
  bin="/out/hostcare-linux-$arch"
  [ -f "$bin" ] || fail "$bin is missing"
  cp "$bin" /pkg/root/hostcare
  chmod 0755 /pkg/root/hostcare
  find /pkg -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
  for fmt in deb rpm; do
    ARCH="$arch" VERSION="$v" nfpm package --config /pkg/nfpm.yaml --packager "$fmt" --target "$out/hostcare-linux-$arch.$fmt"
    [ -s "$out/hostcare-linux-$arch.$fmt" ] || fail "nfpm wrote no $fmt for $arch"
  done
done
rm -rf /pkg
echo "packaging: portcullis-hostcare $v (amd64, arm64; deb, rpm)"
