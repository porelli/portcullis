#!/usr/bin/env bash
#
# wg-image.sh <image> — the built Rust wg image (wg/Dockerfile.rust) has
# Config.User = 10006:10006, Config.Entrypoint = ["/wg"], Config.Cmd =
# ["run"], and its layers hold exactly /wg and /data, with /data
# drwxr-s--- 10006/10001 (2750, setgid: status.json takes the Hub's group
# 10001 from it, and Docker copies a mountpoint's owner / mode onto an
# EMPTY named volume, wg_data). The image itself is read, not a container:
# `docker save`, its manifest.json, every layer tar's entries (Python's
# tarfile: the same answer with GNU tar and bsdtar). Run on both builders'
# images (BuildKit and buildah): the setgid bit must survive each.
# Fail closed: an unreadable save, manifest or layer is a failure.
# CI wg-rust, after each image build.
set -euo pipefail
img="${1:?usage: wg-image.sh <image>}"

user="$(docker image inspect "$img" --format '{{.Config.User}}')"
[ "$user" = "10006:10006" ] || { echo "wg image User must be 10006:10006 (got: $user)" >&2; exit 1; }
entrypoint="$(docker image inspect "$img" --format '{{json .Config.Entrypoint}}')"
[ "$entrypoint" = '["/wg"]' ] || { echo "wg image Entrypoint must be [\"/wg\"] (got: $entrypoint)" >&2; exit 1; }
cmd="$(docker image inspect "$img" --format '{{json .Config.Cmd}}')"
[ "$cmd" = '["run"]' ] || { echo "wg image Cmd must be [\"run\"] (got: $cmd)" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
docker save "$img" -o "$tmp/image.tar" || { echo "docker save $img failed" >&2; exit 1; }

python3 -I - "$tmp/image.tar" <<'PY'
import io, json, stat, sys, tarfile

def fail(msg):
    sys.exit(f"wg image: {msg}")

try:
    with tarfile.open(sys.argv[1]) as save:
        manifest = json.load(save.extractfile("manifest.json"))
        if not isinstance(manifest, list) or len(manifest) != 1:
            fail("manifest.json must describe one image")
        names = manifest[0].get("Layers")
        if not isinstance(names, list) or not names:
            fail("manifest.json lists no layers")
        entries = {}
        for name in names:
            blob = save.extractfile(name)
            if blob is None:
                fail(f"layer missing from the archive: {name}")
            with tarfile.open(fileobj=io.BytesIO(blob.read()), mode="r:*") as layer:
                for m in layer.getmembers():
                    path = m.name.removeprefix("./").rstrip("/")
                    if path in ("", "."):
                        continue
                    entries.setdefault(path, []).append(m)
except (OSError, KeyError, ValueError, tarfile.TarError) as e:
    fail(f"unreadable docker save archive: {e}")

print(f"layer contents: {sorted(entries)}")
if sorted(entries) != ["data", "wg"]:
    fail(f"the layers must hold exactly /wg and /data (got: {sorted(entries)})")
data = entries["data"]
if len(data) != 1:
    fail(f"more than one /data entry ({len(data)})")
d = data[0]
got = f"{stat.filemode(d.mode | (stat.S_IFDIR if d.isdir() else 0))} {d.uid}/{d.gid}"
print(f"/data: {got}")
if not d.isdir() or d.mode & 0o7777 != 0o2750 or (d.uid, d.gid) != (10006, 10001):
    fail(f"/data must be drwxr-s--- 10006/10001 (got: {got})")
PY
echo "PASS: $img is /wg + /data (drwxr-s--- 10006/10001), User 10006:10006, Entrypoint [\"/wg\"], Cmd [\"run\"]"
