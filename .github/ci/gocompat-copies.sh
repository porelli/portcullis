#!/usr/bin/env bash
#
# gocompat-copies.sh — every */rust-vendor/gocompat is byte-identical to
# rust-shared/gocompat excluding tests/, target/ and Cargo.lock, and carries
# no tests/ of its own (the canonical tests and vectors run in
# rust-shared/gocompat: rust-crate-check.sh rust-shared/gocompat). The
# canonical source is rust-shared/gocompat/; each consuming crate vendored
# it so the build context stays per-component. This runs in the CI
# forwarder-rust, enroll-rust and mcp-gate-rust jobs. It first runs
# gocompat-vector-owners.sh (every shared vector file has an owning
# oracle).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

bash .github/ci/gocompat-vector-owners.sh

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
  if [ -e "$copy/tests" ]; then
    echo "Mismatch: $copy/tests exists (vendored copies carry no tests/)"
    exit 1
  fi
  # diff -r excluding tests/, target/ and Cargo.lock
  if ! diff -r -x tests -x target -x Cargo.lock "$canonical" "$copy"; then
    echo "Mismatch: $copy differs from $canonical"
    exit 1
  fi
done

echo "All vendored gocompat copies match the canonical source"
