#!/usr/bin/env bash
#
# gate-image-data.sh <image> — the built group-gate image's /data is
# 10003:10001 0750 (drwxr-x---). It is the only place the scratch image
# gets that directory (COPY --chown --chmod), and Docker copies a
# mountpoint's owner / mode onto an EMPTY named volume (group_gate_data):
# a builder that left it 0755 would make the opened log's root
# world-listable. CI gate-rust, after the image build.
set -euo pipefail
img="${1:?usage: gate-image-data.sh <image>}"
id="$(docker create "$img")"
trap 'docker rm "$id" >/dev/null' EXIT
entry="$(docker export "$id" | tar -tvf - --numeric-owner | awk '$NF == "data/" || $NF == "./data/"')"
echo "$img: ${entry:-no /data}"
case "$entry" in
  "drwxr-x--- 10003/10001 "*) ;;
  *) echo "group-gate's /data must be drwxr-x--- 10003/10001 (got: ${entry:-nothing})" >&2; exit 1 ;;
esac
[ "$(printf '%s\n' "$entry" | wc -l | tr -d ' ')" = 1 ] || { echo "more than one /data entry" >&2; exit 1; }
