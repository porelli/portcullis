#!/usr/bin/env bash
#
# gocompat-copies.sh — every */rust-vendor/gocompat is byte-identical to
# rust-shared/gocompat (excluding target/ and Cargo.lock). The canonical
# source is rust-shared/gocompat/; each consuming crate vendored it so the
# build context stays per-component. This runs in the CI forwarder-rust job.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

canonical="rust-shared/gocompat"
[ -d "$canonical" ] || { echo "gocompat-copies.sh: $canonical does not exist"; exit 1; }

copies=()
while IFS= read -r copy; do
  copies+=("$copy")
done < <(find . -type d -path '*/rust-vendor/gocompat' | sed 's|^\./||')

if [ "${#copies[@]}" -eq 0 ]; then
  echo "gocompat-copies.sh: found no rust-vendor/gocompat copies"
  exit 1
fi

echo "Canonical: $canonical"
echo "Checking ${#copies[@]} vendored copy(ies)"

for copy in "${copies[@]}"; do
  echo "  $copy"
  # diff -r excluding target/ and Cargo.lock
  if ! diff -r -x target -x Cargo.lock "$canonical" "$copy"; then
    echo "Mismatch: $copy differs from $canonical"
    exit 1
  fi
done

echo "All vendored gocompat copies match the canonical source"
