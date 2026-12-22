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
# CI forwarder-rust, after the image build.
set -euo pipefail
img="${1:?usage: forwarder-image.sh <image>}"

user="$(docker image inspect "$img" --format '{{.Config.User}}')"
[ "$user" = "65534:65534" ] || { echo "forwarder image User must be 65534:65534 (got: $user)" >&2; exit 1; }

entrypoint="$(docker image inspect "$img" --format '{{json .Config.Entrypoint}}')"
[ "$entrypoint" = '["/forwarder"]' ] || { echo "forwarder image Entrypoint must be [\"/forwarder\"] (got: $entrypoint)" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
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

echo "✓ User: $user"
echo "✓ Entrypoint: $entrypoint"
echo "✓ Layers: exactly /forwarder"
