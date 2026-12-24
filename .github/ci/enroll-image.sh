#!/usr/bin/env bash
#
# enroll-image.sh <image> — the built Rust enroll image (enroll/
# Dockerfile.rust) has Config.User = 10002:10002, Config.Entrypoint =
# ["enroll"], Config.Env = exactly ["PATH=/usr/local/bin"], port 8443
# exposed, no HEALTHCHECK (compose and the chart run `enroll healthcheck`,
# D11), and its layers hold exactly one file, /usr/local/bin/enroll (a
# regular file), plus the directories COPY made for it: no shell, no libs.
# The image itself is read, not a container: `docker save`, its
# manifest.json, every layer tar's entries; their union must be exactly
# usr, usr/local, usr/local/bin, usr/local/bin/enroll. A container's export
# would add what the engine creates for every container (.dockerenv,
# dev/console, etc/hosts, …), which says nothing about the image.
# The binary carries neither ENROLL_DIFF_RNG_SEED nor ENROLL_DIFF_CLOCK_FILE
# (no test-hooks / diffharness build). Last, rust-image-files.py on the
# same save: root-owned, not writable, nothing setuid / setgid, a static
# ELF with an NX stack and full RELRO (group-gate/SECURITY.md "Container").
# Fail closed: an unreadable save, manifest or layer is a failure.
# CI enroll-rust, after the image build.
set -euo pipefail
img="${1:?usage: enroll-image.sh <image>}"

user="$(docker image inspect "$img" --format '{{.Config.User}}')"
[ "$user" = "10002:10002" ] || { echo "enroll image User must be 10002:10002 (got: $user)" >&2; exit 1; }

entrypoint="$(docker image inspect "$img" --format '{{json .Config.Entrypoint}}')"
[ "$entrypoint" = '["enroll"]' ] || { echo "enroll image Entrypoint must be [\"enroll\"] (got: $entrypoint)" >&2; exit 1; }

env_json="$(docker image inspect "$img" --format '{{json .Config.Env}}')"
[ "$env_json" = '["PATH=/usr/local/bin"]' ] || { echo "enroll image Env must be [\"PATH=/usr/local/bin\"] (got: $env_json)" >&2; exit 1; }

ports="$(docker image inspect "$img" --format '{{json .Config.ExposedPorts}}')"
[ "$ports" = '{"8443/tcp":{}}' ] || { echo "enroll image must expose 8443/tcp only (got: $ports)" >&2; exit 1; }

health="$(docker image inspect "$img" --format '{{json .Config.Healthcheck}}')"
[ "$health" = null ] || { echo "enroll image must have no HEALTHCHECK (got: $health)" >&2; exit 1; }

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
  # The binary's entry must be a regular file ("-" in tar's long listing).
  long="$(tar -tvf "$tmp/image/$layer")" || { echo "unreadable layer: $layer" >&2; exit 1; }
  while IFS= read -r line; do
    case "$line" in
      *" usr/local/bin/enroll" | *" ./usr/local/bin/enroll")
        [ "${line:0:1}" = - ] || { echo "usr/local/bin/enroll is not a regular file: $line" >&2; exit 1; }
        bin_seen=1
        bin_layer="$layer"
        bin_entry="${line##* }" ;;
    esac
  done <<< "$long"
done
[ "${bin_seen:-0}" = 1 ] || { echo "no layer holds usr/local/bin/enroll" >&2; exit 1; }

# No test hook in the shipped binary (lib.rs refuses test-hooks and
# diffharness in release builds; this checks the built bytes): neither the
# harness's clock-file nor its RNG-seed variable name may be in it.
mkdir "$tmp/bin"
tar -xf "$tmp/image/$bin_layer" -C "$tmp/bin" "$bin_entry" \
  || { echo "cannot extract $bin_entry from $bin_layer" >&2; exit 1; }
[ -s "$tmp/bin/$bin_entry" ] || { echo "extracted usr/local/bin/enroll is empty" >&2; exit 1; }
for hook in ENROLL_DIFF_RNG_SEED ENROLL_DIFF_CLOCK_FILE; do
  if grep -aqF "$hook" "$tmp/bin/$bin_entry"; then
    echo "enroll image binary carries a test hook ($hook): built with test-hooks / diffharness" >&2
    exit 1
  fi
done

# Normalise ./ prefixes and trailing slashes; drop the empty line.
union="$(printf '%s' "$entries" | sed -e 's|^\./||' -e 's|/$||' | grep -v '^\.\{0,1\}$' | sort -u || true)"

echo "$img layer contents (${#layers[@]} layer(s)):"
printf '%s\n' "$union" | sed 's/^/  /'

want="$(printf '%s\n' usr usr/local usr/local/bin usr/local/bin/enroll)"
[ "$union" = "$want" ] || {
  echo "enroll image layers must hold exactly usr/local/bin/enroll (and its directories); got the entries above" >&2
  exit 1
}

echo "✓ User: $user"
echo "✓ Entrypoint: $entrypoint"
echo "✓ Env: $env_json"
echo "✓ ExposedPorts: $ports, no HEALTHCHECK"
echo "✓ Layers: exactly /usr/local/bin/enroll"
echo "✓ No test hooks in the binary"

# group-gate/SECURITY.md "Container"'s file rules, as rust-image-check.sh
# runs them for group-gate (not its entrypoint rule: enroll keeps the Go
# image's ENTRYPOINT ["enroll"], checked above): on the same docker save,
# the binary and its parents only, no link / device / whiteout, nothing
# setuid / setgid, the binary root-owned and not writable by 10002:10002,
# a static ELF (no interpreter) with a non-executable stack and full RELRO
# (BIND_NOW). Last, so tests/test_enroll_image.sh's text "binaries" reach
# every check above first.
python3 -I "$(dirname "$0")/rust-image-files.py" "$tmp/image.tar" /usr/local/bin/enroll 10002:10002 \
  || { echo "enroll image refused by rust-image-files.py (above)" >&2; exit 1; }
echo "✓ rust-image-files.py: static, root-owned, NX stack, full RELRO, nothing setuid / setgid"
