#!/usr/bin/env bash
#
# rust-toolchains-match.sh — every rust-toolchain.toml tracked in the repo
# is byte-identical. The Rust components (group-gate, forwarder, wg, enroll,
# hostcare, rust-shared/gocompat) must share one toolchain version, so the builder
# image, CI runners, and cross-compile mechanics stay in sync. This runs in
# the CI forwarder-rust job.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

mapfile -t files < <(git ls-files '*/rust-toolchain.toml')
[ "${#files[@]}" -ge 2 ] || { echo "rust-toolchains-match.sh: found ${#files[@]} rust-toolchain.toml files; needs at least 2"; exit 1; }

ref="${files[0]}"
echo "Reference: $ref"

for f in "${files[@]:1}"; do
  if ! cmp -s "$ref" "$f"; then
    echo "Mismatch: $f differs from $ref"
    diff -u "$ref" "$f" || true
    exit 1
  fi
done

echo "All ${#files[@]} rust-toolchain.toml files match"
