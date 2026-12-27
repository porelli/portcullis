#!/usr/bin/env bash
# check-shared-css.sh - Verify shared CSS copies match the pinned hashes.
# Run from the repo root with no arguments.
# Requires: scripts/shared-css.sha256 (the pin, verbatim SHA256SUMS)
#           scripts/shared-css.copies (list of "<shared path> <repo path>" rows,
#           at least the row "check-shared-css.sh scripts/check-shared-css.sh")
# The whole body is one function, called on the last line, so bash has parsed
# all of it before it runs (a copy over this file mid-run cannot change it).
set -euo pipefail

main() {
  cd "$(dirname "$0")/.."

  if command -v sha256sum >/dev/null 2>&1; then
    sha() { sha256sum "$1" | cut -d' ' -f1; }
  else
    sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
  fi

  # Check required files exist
  if [[ ! -f scripts/shared-css.sha256 ]]; then
    echo "check-shared-css: scripts/shared-css.sha256 is missing" >&2
    exit 1
  fi

  if [[ ! -f scripts/shared-css.copies ]]; then
    echo "check-shared-css: scripts/shared-css.copies is missing" >&2
    exit 1
  fi

  # Parse the pin into two parallel arrays (bash 3.2 has no associative arrays)
  local pinned_paths=() pinned_hashes=()
  local line hash path extra

  while IFS= read -r line || [[ -n "$line" ]]; do
    # Split into exactly 2 fields
    read -r hash path extra <<< "$line"

    # Skip if either field is empty (blank lines, etc.)
    if [[ -z "$hash" || -z "$path" ]]; then
      continue
    fi

    # Reject rows with 3+ fields
    if [[ -n "$extra" ]]; then
      echo "check-shared-css: bad row (not two fields): $line" >&2
      exit 1
    fi

    pinned_paths+=("$path")
    pinned_hashes+=("$hash")
  done < scripts/shared-css.sha256

  # Read the copies table and check each one
  local copy_count=0 has_self=0
  local shared_path repo_path found_hash got_hash i

  while IFS= read -r line || [[ -n "$line" ]]; do
    # Skip comments and blank lines
    if [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]]; then
      continue
    fi

    # Split into exactly 2 fields
    read -r shared_path repo_path extra <<< "$line"

    # Check both fields exist
    if [[ -z "$shared_path" || -z "$repo_path" ]]; then
      echo "check-shared-css: bad row (not two fields): $line" >&2
      exit 1
    fi

    # Reject rows with 3+ fields
    if [[ -n "$extra" ]]; then
      echo "check-shared-css: bad row (not two fields): $line" >&2
      exit 1
    fi

    if [[ "$shared_path" == check-shared-css.sh && "$repo_path" == scripts/check-shared-css.sh ]]; then
      has_self=1
    fi

    # Check the shared path is in the pin
    found_hash=""
    for i in "${!pinned_paths[@]}"; do
      if [[ "${pinned_paths[$i]}" == "$shared_path" ]]; then
        found_hash="${pinned_hashes[$i]}"
        break
      fi
    done

    if [[ -z "$found_hash" ]]; then
      echo "check-shared-css: $shared_path is not in scripts/shared-css.sha256" >&2
      exit 1
    fi

    # Check the repo copy exists
    if [[ ! -f "$repo_path" ]]; then
      echo "check-shared-css: $repo_path is missing" >&2
      exit 1
    fi

    # Check the hash matches
    got_hash=$(sha "$repo_path")
    if [[ "$got_hash" != "$found_hash" ]]; then
      echo "check-shared-css: $repo_path sha256 $got_hash, want $found_hash ($shared_path)" >&2
      exit 1
    fi

    copy_count=$((copy_count + 1))
  done < scripts/shared-css.copies

  if [[ $copy_count -eq 0 ]]; then
    echo "check-shared-css: scripts/shared-css.copies has no rows" >&2
    exit 1
  fi

  if [[ $has_self -eq 0 ]]; then
    echo "check-shared-css: scripts/shared-css.copies lacks the row: check-shared-css.sh scripts/check-shared-css.sh" >&2
    exit 1
  fi

  echo "check-shared-css: ok ($copy_count copies)"
}

main "$@"
