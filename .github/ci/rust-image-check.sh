#!/usr/bin/env bash
#
# rust-image-check.sh <image> <uid:gid> <binary> [<extra path>[=2750]…] — a Rust
# service image is its one static binary and nothing else
# (group-gate/SECURITY.md "Container"): runs as <uid:gid> (never root), the
# command is <binary> alone (Cmd ["<binary>"], no Entrypoint; with
# RUST_IMAGE_ARGS set to a JSON array, e.g. '["run"]', exactly Entrypoint
# ["<binary>"] and Cmd = that array: wg; with RUST_IMAGE_ENTRYPOINT set to a
# JSON array, e.g. '["mcp-gate"]', exactly that Entrypoint and no Cmd:
# mcp-gate keeps the Go image's ENTRYPOINT ["mcp-gate"], found on PATH;
# never both), the filesystem holds exactly <binary>, its
# parent directories and the listed extra paths (so no shell, libc, package
# manager or CA bundle an attacker could use), and the binary is a static
# ELF (no interpreter) with a non-executable stack and full RELRO, owned
# by root and not writable at run time, nothing setuid / setgid but an
# extra directory named with its mode `=2750` (wg's /data)
# (rust-image-files.py, tested by tests/test_rust_image_files.py). Shared
# by the Rust images (group-gate, wg, mcp-gate). CI gate-rust, wg-rust,
# mcp-gate-rust, after the build.
set -euo pipefail
img="${1:?usage: rust-image-check.sh <image> <uid:gid> <binary> [<extra path>[=2750]…]}"
want_user="${2:?uid:gid}"
bin="${3:?binary path}"
shift 3

user="$(docker image inspect -f '{{.Config.User}}' "$img")"
[ "$user" = "$want_user" ] || { echo "FAIL: $img runs as '$user', want $want_user" >&2; exit 1; }
case "$user" in 0|0:*|root|root:*|"") echo "FAIL: $img runs as root" >&2; exit 1 ;; esac
cmd="$(docker image inspect -f '{{json .Config.Entrypoint}} {{json .Config.Cmd}}' "$img")"
if [ -n "${RUST_IMAGE_ARGS:-}" ] && [ -n "${RUST_IMAGE_ENTRYPOINT:-}" ]; then
  echo "FAIL: RUST_IMAGE_ARGS and RUST_IMAGE_ENTRYPOINT are both set" >&2; exit 1
elif [ -n "${RUST_IMAGE_ARGS:-}" ]; then
  want_cmd="[\"$bin\"] $RUST_IMAGE_ARGS"
elif [ -n "${RUST_IMAGE_ENTRYPOINT:-}" ]; then
  want_cmd="$RUST_IMAGE_ENTRYPOINT null"
else
  want_cmd="null [\"$bin\"]"
fi
[ "$cmd" = "$want_cmd" ] || { echo "FAIL: $img entrypoint/cmd $cmd, want $want_cmd" >&2; exit 1; }

dir="$(mktemp -d)"
trap 'rm -rf -- "$dir"' EXIT
# The image's own layers (docker save), not a container's filesystem:
# nothing Docker adds at run time can hide or excuse a file.
docker save "$img" > "$dir/image.tar"
python3 -I "$(dirname "$0")/rust-image-files.py" "$dir/image.tar" "$bin" "$want_user" "$@"
echo "PASS: $img is $bin alone, as $user"
