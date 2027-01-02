#!/usr/bin/env bash
#
# hostcare-image.sh <image> — the built hostcare image has Config.Entrypoint =
# ["/hostcare-linux-amd64"] (only so `docker create` works) and its layers
# hold exactly /hostcare-linux-amd64 and /hostcare-linux-arm64, each 0:0 0555,
# static, non-executable stack, full RELRO, and the four portcullis-hostcare
# packages /hostcare-linux-<amd64|arm64>.<deb|rpm>, each 0:0 0444
# (rust-image-files.py, runtime `none`, on `docker save`); each file is built
# for the machine its name says, each package is a .deb (ar, debian-binary
# 2.0) or an .rpm (lead magic, binary type) of that architecture, whose
# /usr/libexec/portcullis/hostcare is the image's binary — both packages,
# always: hostcare-package-binary.py reads them with the standard library
# (packages.yml tests the packages themselves on every distro).
# Then the builder's own binary runs with no network: `version` exits 0 with
# `hostcare <semver>`, no argument exits 2 with "a subcommand is required"
# and the usage (every subcommand listed) on stderr, nothing on stdout.
# The files the host gets are the ones `docker create` + `docker cp` copy out.
# Fail closed: an unreadable save, layer or copy is a failure.
# CI hostcare-rust, after the image build.
set -euo pipefail
img="${1:?usage: hostcare-image.sh <image>}"
here="$(cd "$(dirname "$0")" && pwd)"

fail() { echo "hostcare image: $*" >&2; exit 1; }

entrypoint="$(docker image inspect "$img" --format '{{json .Config.Entrypoint}}')"
[ "$entrypoint" = '["/hostcare-linux-amd64"]' ] || fail "Entrypoint must be [\"/hostcare-linux-amd64\"] (got: $entrypoint)"

tmp="$(mktemp -d)"
cid=""
trap '[ -z "$cid" ] || docker rm -f "$cid" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
docker save "$img" -o "$tmp/image.tar" || fail "docker save $img failed"
python3 -I "$here/rust-image-files.py" "$tmp/image.tar" /hostcare-linux-amd64 none --also /hostcare-linux-arm64 \
  --data /hostcare-linux-amd64.deb --data /hostcare-linux-arm64.deb --data /hostcare-linux-amd64.rpm --data /hostcare-linux-arm64.rpm

cid="$(docker create --network none "$img")" || fail "docker create failed"
# e_machine (2 bytes at offset 18, little endian): x86-64 = 62, AArch64 = 183.
for pair in amd64:3e00 arm64:b700; do
  arch="${pair%:*}"
  docker cp "$cid:/hostcare-linux-$arch" "$tmp/hostcare-linux-$arch" || fail "docker cp /hostcare-linux-$arch failed"
  machine="$(od -An -tx1 -j18 -N2 "$tmp/hostcare-linux-$arch" | tr -d ' \n')"
  [ "$machine" = "${pair#*:}" ] || fail "/hostcare-linux-$arch is not an $arch binary (e_machine bytes $machine)"
  for fmt in deb rpm; do
    docker cp "$cid:/hostcare-linux-$arch.$fmt" "$tmp/p.$arch.$fmt" || fail "docker cp /hostcare-linux-$arch.$fmt failed"
  done
  # .deb: an ar archive whose first member is debian-binary "2.0".
  [ "$(head -c 8 "$tmp/p.$arch.deb")" = '!<arch>' ] && [ "$(dd if="$tmp/p.$arch.deb" bs=1 skip=8 count=13 2>/dev/null)" = debian-binary ] \
    && [ "$(dd if="$tmp/p.$arch.deb" bs=1 skip=68 count=3 2>/dev/null)" = '2.0' ] || fail "/hostcare-linux-$arch.deb isn't a .deb"
  # .rpm: the lead's magic, major 3, type 0 (binary).
  [ "$(od -An -tx1 -N8 "$tmp/p.$arch.rpm" | tr -d ' \n')" = edabeedb03000000 ] || fail "/hostcare-linux-$arch.rpm isn't a binary .rpm"
  # Both packages' binary = the image's, and their name / architecture, read
  # by the standard library alone (no dpkg-deb / rpm2cpio to be missing).
  case "$arch" in amd64) rarch=x86_64 ;; arm64) rarch=aarch64 ;; esac
  for fmt in deb rpm; do
    got="$(python3 -I "$here/hostcare-package-binary.py" "$tmp/p.$arch.$fmt" "$tmp/bin.$arch.$fmt")" \
      || fail "/hostcare-linux-$arch.$fmt: its binary can't be read"
    case "$fmt" in deb) want="portcullis-hostcare $arch" ;; rpm) want="portcullis-hostcare $rarch" ;; esac
    [ "$got" = "$want" ] || fail "/hostcare-linux-$arch.$fmt is '$got', want '$want'"
    cmp -s "$tmp/bin.$arch.$fmt" "$tmp/hostcare-linux-$arch" || fail "/hostcare-linux-$arch.$fmt's hostcare isn't /hostcare-linux-$arch"
  done
done

case "$(docker version --format '{{.Server.Arch}}')" in
  amd64) native=amd64 ;;
  arm64) native=arm64 ;;
  *) fail "unsupported Docker server architecture" ;;
esac
run() { docker run --rm --network none --read-only --cap-drop ALL --entrypoint "/hostcare-linux-$native" "$img" "$@"; }

out="$(run version 2>"$tmp/err")" || fail "\`version\` failed: $(cat "$tmp/err")"
[[ "$out" =~ ^hostcare\ [0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "\`version\` printed '$out'"
[ ! -s "$tmp/err" ] || fail "\`version\` wrote to stderr: $(cat "$tmp/err")"

code=0
out="$(run 2>"$tmp/err")" || code=$?
[ "$code" = 2 ] || fail "no argument: exit $code, want 2"
[ -z "$out" ] || fail "no argument: stdout not empty"
# main.rs: the error line, then USAGE (its first line, then one line per
# subcommand).
[ "$(sed -n 1p "$tmp/err")" = 'hostcare: a subcommand is required' ] || fail "no argument: stderr is '$(cat "$tmp/err")'"
[ "$(sed -n 2p "$tmp/err")" = 'usage: hostcare <subcommand> [--config PATH]' ] || fail "no argument: no usage line in '$(cat "$tmp/err")'"
for sub in version check-host enable disable run post-boot request clear-hold status; do
  grep -Eq "^  $sub( |\$)" "$tmp/err" || fail "no argument: the usage doesn't list $sub"
done

echo "hostcare image ok: /hostcare-linux-amd64 /hostcare-linux-arm64 and their .deb / .rpm packages"
