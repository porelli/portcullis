#!/usr/bin/env bash
#
# hostcare-image.sh <image> — the built hostcare image has Config.Entrypoint =
# ["/hostcare-linux-amd64"] (only so `docker create` works) and its layers
# hold exactly /hostcare-linux-amd64 and /hostcare-linux-arm64, each 0:0 0555,
# static, non-executable stack, full RELRO (rust-image-files.py, runtime
# `none`, on `docker save`); each file is built for the machine its name says.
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
python3 -I "$here/rust-image-files.py" "$tmp/image.tar" /hostcare-linux-amd64 none --also /hostcare-linux-arm64

cid="$(docker create --network none "$img")" || fail "docker create failed"
# e_machine (2 bytes at offset 18, little endian): x86-64 = 62, AArch64 = 183.
for pair in amd64:3e00 arm64:b700; do
  arch="${pair%:*}"
  docker cp "$cid:/hostcare-linux-$arch" "$tmp/hostcare-linux-$arch" || fail "docker cp /hostcare-linux-$arch failed"
  machine="$(od -An -tx1 -j18 -N2 "$tmp/hostcare-linux-$arch" | tr -d ' \n')"
  [ "$machine" = "${pair#*:}" ] || fail "/hostcare-linux-$arch is not an $arch binary (e_machine bytes $machine)"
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

echo "hostcare image ok: /hostcare-linux-amd64 /hostcare-linux-arm64"
