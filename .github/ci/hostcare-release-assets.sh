#!/usr/bin/env bash
#
# hostcare-release-assets.sh <image@sha256:digest> <hostcare version> <out dir>
# — release.yml job `hostcare`: the portcullis-hostcare packages taken out of
# the image just pushed and signed (by digest, the linux/amd64 manifest: the
# files are the same on both), checked, renamed and summed:
#   <out>/portcullis-hostcare_<v>-1_amd64.deb   <out>/portcullis-hostcare_<v>-1_arm64.deb
#   <out>/portcullis-hostcare-<v>-1.x86_64.rpm  <out>/portcullis-hostcare-<v>-1.aarch64.rpm
#   <out>/SHA256SUMS   the four packages and the two binaries they install
#                      (hostcare-linux-amd64 / -arm64, not attached: a host
#                      checks its /usr/libexec/portcullis/hostcare against
#                      them, `sha256sum --ignore-missing -c` for the files)
# Refused (fail closed): a version that isn't X.Y.Z (never +testhooks or
# ~dev), a package whose name / version / architecture differs, or whose
# binary isn't the image's. Signing SHA256SUMS is the workflow's step.
# Needs docker, dpkg-deb, rpm, rpm2cpio, cpio, sha256sum.
set -euo pipefail
ref="${1:?usage: hostcare-release-assets.sh <image@sha256:digest> <version> <out dir>}"
v="${2:?usage: hostcare-release-assets.sh <image@sha256:digest> <version> <out dir>}"
out="${3:?usage: hostcare-release-assets.sh <image@sha256:digest> <version> <out dir>}"

fail() { echo "::error::hostcare release assets: $*" >&2; exit 1; }

[[ "$ref" =~ ^ghcr\.io/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$ ]] || fail "'$ref' isn't <ghcr repo>@sha256:<digest>"
[[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "'$v' isn't a release version X.Y.Z"

tmp="$(mktemp -d)"
cid=""
trap '[ -z "$cid" ] || docker rm -f "$cid" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
docker pull -q --platform linux/amd64 "$ref" >/dev/null || fail "docker pull $ref failed"
cid="$(docker create --platform linux/amd64 --network none "$ref")" || fail "docker create failed"
for arch in amd64 arm64; do
  for f in "hostcare-linux-$arch" "hostcare-linux-$arch.deb" "hostcare-linux-$arch.rpm"; do
    docker cp "$cid:/$f" "$tmp/$f" >/dev/null || fail "docker cp /$f failed"
  done
done

mkdir -p "$out"
for arch in amd64 arm64; do
  case "$arch" in amd64) rarch=x86_64 ;; arm64) rarch=aarch64 ;; esac
  deb="$tmp/hostcare-linux-$arch.deb" rpm="$tmp/hostcare-linux-$arch.rpm" bin="$tmp/hostcare-linux-$arch"
  got="$(dpkg-deb -f "$deb" Package Version Architecture | tr '\n' ' ')"
  [ "$got" = "Package: portcullis-hostcare Version: $v-1 Architecture: $arch " ] || fail "$arch .deb: '$got'"
  got="$(rpm -qp --nosignature --qf '%{NAME} %{VERSION} %{RELEASE} %{ARCH}' "$rpm")"
  [ "$got" = "portcullis-hostcare $v 1 $rarch" ] || fail "$arch .rpm: '$got'"
  dpkg-deb --fsys-tarfile "$deb" | tar -xOf - ./usr/libexec/portcullis/hostcare | cmp -s - "$bin" \
    || fail "the $arch .deb's hostcare isn't the image's /hostcare-linux-$arch"
  rpm2cpio "$rpm" | cpio -i --quiet --to-stdout ./usr/libexec/portcullis/hostcare | cmp -s - "$bin" \
    || fail "the $arch .rpm's hostcare isn't the image's /hostcare-linux-$arch"
  cp "$deb" "$out/portcullis-hostcare_$v-1_$arch.deb"
  cp "$rpm" "$out/portcullis-hostcare-$v-1.$rarch.rpm"
  cp "$bin" "$tmp/sum-hostcare-linux-$arch"
done
(
  cd "$out"
  sha256sum -- portcullis-hostcare_* portcullis-hostcare-*.rpm
  cd "$tmp"
  for arch in amd64 arm64; do
    printf '%s  hostcare-linux-%s\n' "$(sha256sum < "sum-hostcare-linux-$arch" | cut -d' ' -f1)" "$arch"
  done
) > "$tmp/SHA256SUMS"
mv "$tmp/SHA256SUMS" "$out/SHA256SUMS"
cat "$out/SHA256SUMS"
