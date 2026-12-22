#!/usr/bin/env bash
#
# forwarder-image.sh <image> — the built forwarder image has Config.User =
# 65534:65534, Config.Entrypoint = ["/forwarder"], and the exported filesystem
# holds only /forwarder (plus whatever mount-point directories Docker adds:
# /dev, /proc, /sys, /etc are allowed as empty directories that Docker creates
# for bind-mounting at runtime). No shell, no libs, no other files.
# CI forwarder-rust, after the image build.
set -euo pipefail
img="${1:?usage: forwarder-image.sh <image>}"

# Check Config via docker inspect
user="$(docker image inspect "$img" --format '{{.Config.User}}')"
[ "$user" = "65534:65534" ] || { echo "forwarder image User must be 65534:65534 (got: $user)" >&2; exit 1; }

entrypoint="$(docker image inspect "$img" --format '{{json .Config.Entrypoint}}')"
[ "$entrypoint" = '["/forwarder"]' ] || { echo "forwarder image Entrypoint must be [\"/forwarder\"] (got: $entrypoint)" >&2; exit 1; }

# Check filesystem contents via docker export
id="$(docker create "$img")"
trap 'docker rm "$id" >/dev/null' EXIT

# List all entries; allow only /forwarder and the standard mount-point dirs
# Docker adds (dev/, proc/, sys/, etc/ — empty directories for runtime mounts).
# .dockerenv is not in an exported container's tar (it's created at runtime).
entries="$(docker export "$id" | tar -t | sort)"

echo "$img filesystem contents:"
echo "$entries" | sed 's/^/  /'

allowed_dirs=("dev/" "proc/" "sys/" "etc/")

while IFS= read -r entry; do
  # Skip ./ prefix if present
  entry="${entry#./}"

  # Check if it's the forwarder binary
  if [ "$entry" = "forwarder" ]; then
    continue
  fi

  # Check if it's one of the allowed mount-point directories
  is_allowed=false
  for dir in "${allowed_dirs[@]}"; do
    if [ "$entry" = "$dir" ]; then
      is_allowed=true
      break
    fi
  done

  if [ "$is_allowed" = false ]; then
    echo "Unexpected entry in image: $entry" >&2
    echo "Allowed: /forwarder and mount-point dirs (dev/, proc/, sys/, etc/)" >&2
    exit 1
  fi
done <<< "$entries"

echo "✓ User: $user"
echo "✓ Entrypoint: $entrypoint"
echo "✓ Filesystem: only /forwarder and allowed mount-point dirs"
