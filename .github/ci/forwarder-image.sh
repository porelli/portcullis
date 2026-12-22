#!/usr/bin/env bash
#
# forwarder-image.sh <image> — the built forwarder image has Config.User =
# 65534:65534, Config.Entrypoint = ["/forwarder"], and its layers hold
# exactly one file, /forwarder: no shell, no libs, no directories (the
# Dockerfile's single COPY to / creates none). The image itself is read,
# not a container: `docker save`, its manifest.json, every layer tar's
# entries; their union must be exactly `forwarder`. A container's export
# would add what the engine creates for every container (.dockerenv,
# dev/console, etc/hosts, …), which says nothing about the image.
# Fail closed: an unreadable save, manifest or layer is a failure.
# Then the image is run, twice, with no network (--network none: only its
# own loopback; nothing is sent anywhere): with no env it must exit 2 with
# exactly the PORTCULLIS_VPN_EDGE text on stderr; with a loopback edge
# (127.0.0.1:9, never dialled) and FORWARDER_LISTEN=127.0.0.1:0 it must
# print the start line (after its 20-byte log stamp) and exit 0 on SIGTERM.
# CI forwarder-rust, after the image build.
set -euo pipefail
img="${1:?usage: forwarder-image.sh <image>}"

user="$(docker image inspect "$img" --format '{{.Config.User}}')"
[ "$user" = "65534:65534" ] || { echo "forwarder image User must be 65534:65534 (got: $user)" >&2; exit 1; }

entrypoint="$(docker image inspect "$img" --format '{{json .Config.Entrypoint}}')"
[ "$entrypoint" = '["/forwarder"]' ] || { echo "forwarder image Entrypoint must be [\"/forwarder\"] (got: $entrypoint)" >&2; exit 1; }

tmp="$(mktemp -d)"
run_name="fwd-image-check-$$-$RANDOM"
trap 'docker rm -f "$run_name" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
docker save "$img" -o "$tmp/image.tar" || { echo "docker save $img failed" >&2; exit 1; }
mkdir "$tmp/image"
tar -xf "$tmp/image.tar" -C "$tmp/image" || { echo "unreadable docker save archive" >&2; exit 1; }

manifest="$tmp/image/manifest.json"
[ -f "$manifest" ] || { echo "docker save archive has no manifest.json" >&2; exit 1; }
count="$(jq 'if type == "array" then length else error("not an array") end' "$manifest")" \
  || { echo "unreadable manifest.json" >&2; exit 1; }
[ "$count" = 1 ] || { echo "manifest.json must describe one image (got $count)" >&2; exit 1; }
layer_list="$(jq -r '.[0].Layers | if type == "array" and length > 0 then .[] else error("no layers") end' "$manifest")" \
  || { echo "manifest.json has no layer list" >&2; exit 1; }
layers=()
while IFS= read -r layer; do
  [ -n "$layer" ] && layers+=("$layer")
done <<< "$layer_list"
[ "${#layers[@]}" -gt 0 ] || { echo "manifest.json lists no layers" >&2; exit 1; }

entries=""
for layer in "${layers[@]}"; do
  case "$layer" in
    /* | *..*) echo "layer path outside the archive: $layer" >&2; exit 1 ;;
  esac
  [ -f "$tmp/image/$layer" ] || { echo "layer missing from the archive: $layer" >&2; exit 1; }
  list="$(tar -tf "$tmp/image/$layer")" || { echo "unreadable layer: $layer" >&2; exit 1; }
  entries+="$list"$'\n'
done

# Normalise ./ prefixes and trailing slashes; drop the empty line.
union="$(printf '%s' "$entries" | sed -e 's|^\./||' -e 's|/$||' | grep -v '^\.\{0,1\}$' | sort -u || true)"

echo "$img layer contents (${#layers[@]} layer(s)):"
printf '%s\n' "$union" | sed 's/^/  /'

[ "$union" = "forwarder" ] || {
  echo "forwarder image layers must hold exactly 'forwarder'; got the entries above" >&2
  exit 1
}

# The image's own platform: a cross-built image runs (emulated) without
# the engine's platform-mismatch warning on stderr.
platform="$(docker image inspect "$img" --format '{{.Os}}/{{.Architecture}}')"

# 1. No env: exit 2, exactly the edge usage text on stderr, nothing on stdout.
edge_text="forwarder: PORTCULLIS_VPN_EDGE must be the wg edge's <ipv4>:<port> (the Hub sets it on a wired provider)"
rc=0
docker run --rm --platform "$platform" --network none "$img" >"$tmp/noenv.out" 2>"$tmp/noenv.err" || rc=$?
[ "$rc" = 2 ] || { echo "forwarder image without env: exit $rc, want 2; stderr:" >&2; cat "$tmp/noenv.err" >&2; exit 1; }
[ "$(cat "$tmp/noenv.err")" = "$edge_text" ] && [ "$(wc -l <"$tmp/noenv.err" | tr -d ' ')" = 1 ] \
  || { echo "forwarder image without env: stderr is not the edge usage text:" >&2; cat "$tmp/noenv.err" >&2; exit 1; }
[ ! -s "$tmp/noenv.out" ] || { echo "forwarder image without env: stdout not empty" >&2; exit 1; }

# 2. A valid env: the start line, then exit 0 on SIGTERM.
start_text="forwarder: 127.0.0.1:0 → 127.0.0.1:9 (PROXY v2)"
docker run -d --name "$run_name" --platform "$platform" --network none \
  -e PORTCULLIS_VPN_EDGE=127.0.0.1:9 -e FORWARDER_LISTEN=127.0.0.1:0 "$img" >/dev/null \
  || { echo "forwarder image with a valid env: docker run failed" >&2; exit 1; }
started=""
for _ in $(seq 1 100); do
  docker logs "$run_name" >"$tmp/run.out" 2>"$tmp/run.err" || { echo "docker logs $run_name failed" >&2; exit 1; }
  if [ -s "$tmp/run.err" ]; then started=1; break; fi
  [ "$(docker inspect -f '{{.State.Running}}' "$run_name")" = true ] || break
  sleep 0.1
done
[ -n "$started" ] || { echo "forwarder image with a valid env: no start line within 10 s" >&2; docker logs "$run_name" >&2 || true; exit 1; }
[ "$(docker inspect -f '{{.State.Running}}' "$run_name")" = true ] \
  || { echo "forwarder image with a valid env: not running after its start line:" >&2; cat "$tmp/run.err" >&2; exit 1; }
docker kill -s TERM "$run_name" >/dev/null || { echo "docker kill -s TERM $run_name failed" >&2; exit 1; }
code="$(timeout 10 docker wait "$run_name")" || { echo "forwarder image: still running 10 s after SIGTERM" >&2; exit 1; }
[ "$code" = 0 ] || { echo "forwarder image: exit $code after SIGTERM, want 0" >&2; cat "$tmp/run.err" >&2; exit 1; }
docker logs "$run_name" >"$tmp/run.out" 2>"$tmp/run.err" || { echo "docker logs $run_name failed" >&2; exit 1; }
[ ! -s "$tmp/run.out" ] || { echo "forwarder image with a valid env: stdout not empty" >&2; exit 1; }
[ "$(wc -l <"$tmp/run.err" | tr -d ' ')" = 1 ] || { echo "forwarder image: stderr is not one line:" >&2; cat "$tmp/run.err" >&2; exit 1; }
line="$(cat "$tmp/run.err")"
stamp="${line:0:20}"
[[ "$stamp" =~ ^[0-9]{4}/[0-9]{2}/[0-9]{2}\ [0-9]{2}:[0-9]{2}:[0-9]{2}\ $ ]] \
  || { echo "forwarder image: start line has no log stamp: $line" >&2; exit 1; }
[ "${line:20}" = "$start_text" ] || { echo "forwarder image: start line after the stamp is '${line:20}', want '$start_text'" >&2; exit 1; }

echo "✓ User: $user"
echo "✓ Entrypoint: $entrypoint"
echo "✓ Layers: exactly /forwarder"
echo "✓ Runs: no env → exit 2 with the edge usage text"
echo "✓ Runs: a valid env → the start line, exit 0 on SIGTERM"
