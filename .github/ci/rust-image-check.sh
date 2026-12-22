#!/usr/bin/env bash
#
# rust-image-check.sh <image> <uid:gid> <binary> [<extra path>…] — a Rust
# service image is its one static binary and nothing else
# (group-gate/SECURITY.md "Container"): runs as <uid:gid> (never root), the
# command is <binary> alone, the filesystem holds exactly <binary>, its
# parent directories and the listed extra paths (so no shell, libc, package
# manager or CA bundle an attacker could use), and the binary is a static
# ELF (no interpreter) with a non-executable stack and RELRO. Shared by the
# Rust images (group-gate today). CI gate-rust, after the image build.
set -euo pipefail
img="${1:?usage: rust-image-check.sh <image> <uid:gid> <binary> [<extra path>…]}"
want_user="${2:?uid:gid}"
bin="${3:?binary path}"
shift 3

user="$(docker image inspect -f '{{.Config.User}}' "$img")"
[ "$user" = "$want_user" ] || { echo "FAIL: $img runs as '$user', want $want_user" >&2; exit 1; }
case "$user" in 0|0:*|root|root:*|"") echo "FAIL: $img runs as root" >&2; exit 1 ;; esac
cmd="$(docker image inspect -f '{{json .Config.Entrypoint}} {{json .Config.Cmd}}' "$img")"
[ "$cmd" = "null [\"$bin\"]" ] || { echo "FAIL: $img entrypoint/cmd $cmd, want only $bin" >&2; exit 1; }

dir="$(mktemp -d)"
id="$(docker create "$img")"
trap 'docker rm "$id" >/dev/null' EXIT
docker export "$id" > "$dir/fs.tar"

python3 -I - "$dir/fs.tar" "$bin" "$@" <<'PY'
import struct, sys, tarfile

tar_path, binary, extra = sys.argv[1], sys.argv[2].lstrip("/"), [p.lstrip("/") for p in sys.argv[3:]]
# Docker adds these to every exported container (mount points / runtime
# files), empty: not part of the image.
RUNTIME = {".dockerenv", "dev", "dev/console", "dev/pts", "dev/shm", "etc", "etc/hostname",
           "etc/hosts", "etc/mtab", "etc/resolv.conf", "proc", "sys"}
allowed = set(RUNTIME)
for p in [binary] + extra:
    parts = p.split("/")
    for i in range(1, len(parts) + 1):
        allowed.add("/".join(parts[:i]))
with tarfile.open(tar_path) as t:
    names = {m.name.rstrip("/").removeprefix("./"): m for m in t.getmembers()}
    unexpected = sorted(n for n in names if n and n not in allowed)
    if unexpected:
        sys.exit(f"FAIL: unexpected files in the image: {unexpected[:20]}")
    for n in RUNTIME & names.keys():
        m = names[n]
        if m.isfile() and m.size:
            sys.exit(f"FAIL: {n} is not empty in the image")
    m = names.get(binary)
    if m is None or not m.isfile():
        sys.exit(f"FAIL: no {binary} in the image")
    elf = t.extractfile(m).read()

if elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
    sys.exit(f"FAIL: {binary} is not a 64-bit little-endian ELF")
e_phoff, = struct.unpack_from("<Q", elf, 0x20)
e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
types = {}
for i in range(e_phnum):
    p_type, p_flags = struct.unpack_from("<II", elf, e_phoff + i * e_phentsize)
    types.setdefault(p_type, []).append(p_flags)
PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO, PF_X = 3, 0x6474E551, 0x6474E552, 1
if PT_INTERP in types:
    sys.exit(f"FAIL: {binary} has an interpreter (dynamically linked)")
if PT_GNU_STACK not in types or any(f & PF_X for f in types[PT_GNU_STACK]):
    sys.exit(f"FAIL: {binary} has an executable (or unmarked) stack")
if PT_GNU_RELRO not in types:
    sys.exit(f"FAIL: {binary} has no RELRO segment")
print(f"{binary}: static ELF, non-executable stack, RELRO; image files: {sorted(n for n in names if n and n not in RUNTIME)}")
PY
echo "PASS: $img is $bin alone, as $user"
