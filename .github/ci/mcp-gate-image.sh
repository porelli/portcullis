#!/usr/bin/env bash
#
# mcp-gate-image.sh <image> — the built Rust mcp-gate image
# (mcp-gate/Dockerfile.rust; mcp-gate/Dockerfile after the cut-over) keeps
# the Go image's contract: Config.User = 10005:10005, Entrypoint
# ["mcp-gate"] with no Cmd, Env exactly ["PATH=/usr/local/bin"], the Go
# Dockerfile's HEALTHCHECK (["CMD","mcp-gate","healthcheck"], 30 s interval,
# 5 s timeout, 10 s start period), port 8080/tcp exposed, volume /data; and
# its layers hold exactly /usr/local/bin/mcp-gate (a regular file), its
# directories and /data, which is drwxr-x--- 10005/10001 (Docker copies a
# mountpoint's owner / mode onto an EMPTY named volume: mcp_gate_data's
# access log must stay readable by group 10001 only). The image itself is
# read (`docker save`, its manifest.json, every layer tar), never a
# container: a container adds what the engine creates for every one. Fail
# closed: an unreadable save, manifest or layer is a failure. Then the
# binary runs once (`--help`, no network): exit 2 with the usage line, so
# a build with test-hooks (exit 1, "… (refused)") never passes.
# rust-image-check.sh then checks the binary itself. CI mcp-gate-rust,
# after each image build (BuildKit and buildah).
set -euo pipefail
img="${1:?usage: mcp-gate-image.sh <image>}"

inspect() { docker image inspect "$img" --format "$1"; }

user="$(inspect '{{.Config.User}}')"
[ "$user" = "10005:10005" ] || { echo "mcp-gate image User must be 10005:10005 (got: $user)" >&2; exit 1; }

cmd="$(inspect '{{json .Config.Entrypoint}} {{json .Config.Cmd}}')"
[ "$cmd" = '["mcp-gate"] null' ] || { echo "mcp-gate image Entrypoint/Cmd must be [\"mcp-gate\"] null (got: $cmd)" >&2; exit 1; }

env_json="$(inspect '{{json .Config.Env}}')"
[ "$env_json" = '["PATH=/usr/local/bin"]' ] || { echo "mcp-gate image Env must be [\"PATH=/usr/local/bin\"] (got: $env_json)" >&2; exit 1; }

health="$(inspect '{{json .Config.Healthcheck}}')"
want_health='{"Test":["CMD","mcp-gate","healthcheck"],"Interval":30000000000,"Timeout":5000000000,"StartPeriod":10000000000}'
jq -e --argjson want "$want_health" '. == $want' <<<"$health" >/dev/null \
  || { echo "mcp-gate image HEALTHCHECK must be $want_health (got: $health)" >&2; exit 1; }

ports="$(inspect '{{json .Config.ExposedPorts}}')"
[ "$ports" = '{"8080/tcp":{}}' ] || { echo "mcp-gate image must expose 8080/tcp only (got: $ports)" >&2; exit 1; }

volumes="$(inspect '{{json .Config.Volumes}}')"
[ "$volumes" = '{"/data":{}}' ] || { echo "mcp-gate image volumes must be /data only (got: $volumes)" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
docker save "$img" -o "$tmp/image.tar" || { echo "docker save $img failed" >&2; exit 1; }

# Every layer's entries (python's tarfile: the same reading on GNU and BSD
# hosts), their union, the binary's type and /data's mode and owner.
python3 -I - "$tmp/image.tar" <<'PY'
import io, json, sys, tarfile

def fail(msg):
    sys.exit(f"mcp-gate image: {msg}")

try:
    save = tarfile.open(sys.argv[1])
    manifest = json.load(save.extractfile("manifest.json"))
except Exception as e:  # noqa: BLE001 — any unreadable part fails closed
    fail(f"unreadable docker save archive or manifest.json: {e}")
if not isinstance(manifest, list) or len(manifest) != 1:
    fail("manifest.json must describe one image")
layer_names = manifest[0].get("Layers")
if not isinstance(layer_names, list) or not layer_names:
    fail("manifest.json lists no layers")
entries = {}
for name in layer_names:
    if name.startswith("/") or ".." in name:
        fail(f"layer path outside the archive: {name}")
    try:
        blob = save.extractfile(name).read()
        layer = tarfile.open(fileobj=io.BytesIO(blob), mode="r:*")
        members = layer.getmembers()
    except Exception as e:  # noqa: BLE001
        fail(f"unreadable layer {name}: {e}")
    for m in members:
        path = m.name.removeprefix("./").rstrip("/")
        if path:
            entries[path] = m
want = ["data", "usr", "usr/local", "usr/local/bin", "usr/local/bin/mcp-gate"]
got = sorted(entries)
print(f"layer contents ({len(layer_names)} layer(s)):")
for p in got:
    print(f"  {p}")
if got != want:
    fail(f"layers must hold exactly {want} (got {got})")
if not entries["usr/local/bin/mcp-gate"].isfile():
    fail("usr/local/bin/mcp-gate is not a regular file")
d = entries["data"]
if not d.isdir() or (d.mode & 0o7777) != 0o750 or (d.uid, d.gid) != (10005, 10001):
    fail(f"/data must be drwxr-x--- 10005/10001 (got type {d.type!r}, mode {d.mode & 0o7777:o}, {d.uid}/{d.gid})")
PY

# The binary run once (Task 19 re-review R-2, a belt for the release stack
# test's escape hatch): `--help` is the usage line on stderr and exit 2;
# a build with test-hooks would print `mcp-gate: a release build with
# test-hooks (refused)` and exit 1. No network, nothing mounted.
platform="$(docker image inspect "$img" --format '{{.Os}}/{{.Architecture}}')"
rc=0
docker run --rm --platform "$platform" --network none "$img" --help >"$tmp/help.out" 2>"$tmp/help.err" || rc=$?
if grep -q 'test-hooks (refused)' "$tmp/help.err"; then
  echo "mcp-gate image: the binary was built with test-hooks (exit $rc):" >&2
  cat "$tmp/help.err" >&2
  exit 1
fi
[ "$rc" = 2 ] || { echo "mcp-gate image --help: exit $rc, want 2; stderr:" >&2; cat "$tmp/help.err" >&2; exit 1; }
[ "$(cat "$tmp/help.err")" = "usage: mcp-gate [serve|keygen|healthcheck]" ] && [ "$(wc -l <"$tmp/help.err" | tr -d ' ')" = 1 ] \
  || { echo "mcp-gate image --help: stderr is not the usage line:" >&2; cat "$tmp/help.err" >&2; exit 1; }
[ ! -s "$tmp/help.out" ] || { echo "mcp-gate image --help: stdout not empty" >&2; exit 1; }

echo "✓ User: $user"
echo "✓ Entrypoint/Cmd: $cmd"
echo "✓ Env: $env_json"
echo "✓ Healthcheck: $health"
echo "✓ ExposedPorts: $ports, Volumes: $volumes"
echo "✓ Layers: exactly /usr/local/bin/mcp-gate and /data (drwxr-x--- 10005/10001)"
echo "✓ --help: the usage line, exit 2 (no test-hooks build)"
