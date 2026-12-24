#!/usr/bin/env bash
# copy-shared-css.sh - Copy shared CSS files from a built dist to this repo.
# Usage: copy-shared-css.sh <dist-shared-dir>
# Verifies the dist's SHA256SUMS against the dist (not against a Hub commit),
# copies files per scripts/shared-css.copies, and writes scripts/shared-css.sha256.
# After copying, diff the resulting pin against the Hub's shared.sha256 at the
# commit you copied from to verify byte-for-byte agreement.
# The whole body is one function, called on the last line, so bash has parsed
# all of it before it runs: the copies table lists this file, and the copy
# replaces it mid-run. Each file is written to a temp file beside it and moved
# into place (a new inode; no half-written copy).
set -euo pipefail

tmp_file=""
cleanup() { if [[ -n "$tmp_file" ]]; then rm -f "$tmp_file"; fi; }
trap cleanup EXIT

# install_file <src> <dest>: copy src to a temp file in dest's folder, then
# rename it over dest.
install_file() {
  local dest_dir
  dest_dir="$(dirname "$2")"
  mkdir -p "$dest_dir"
  tmp_file="$dest_dir/.$(basename "$2").copy-shared-css.$$"
  cp "$1" "$tmp_file"
  mv -f "$tmp_file" "$2"
  tmp_file=""
}

main() {
  if [[ $# -ne 1 ]]; then
    echo "copy-shared-css: usage: copy-shared-css.sh <dist-shared-dir>" >&2
    exit 1
  fi

  # Resolve to absolute path before cd
  local dist_dir
  if ! dist_dir="$(cd "$1" 2>/dev/null && pwd)"; then
    echo "copy-shared-css: $1 is not a directory" >&2
    exit 1
  fi

  if [[ ! -f "$dist_dir/SHA256SUMS" ]]; then
    echo "copy-shared-css: $dist_dir/SHA256SUMS not found" >&2
    exit 1
  fi

  cd "$(dirname "$0")/.."

  if command -v sha256sum >/dev/null 2>&1; then
    sha() { sha256sum "$1" | cut -d' ' -f1; }
  else
    sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
  fi

  # Verify the dist: every row in SHA256SUMS must match its file
  echo "copy-shared-css: verifying $dist_dir/SHA256SUMS..."

  local line want_hash file_path extra full_path got_hash

  while IFS= read -r line || [[ -n "$line" ]]; do
    # Skip blank lines
    if [[ -z "$line" ]]; then
      continue
    fi

    # Split into exactly 2 fields
    read -r want_hash file_path extra <<< "$line"

    if [[ -z "$want_hash" || -z "$file_path" ]]; then
      echo "copy-shared-css: bad SHA256SUMS row: $line" >&2
      exit 1
    fi

    if [[ -n "$extra" ]]; then
      echo "copy-shared-css: bad SHA256SUMS row (not two fields): $line" >&2
      exit 1
    fi

    full_path="$dist_dir/$file_path"
    if [[ ! -f "$full_path" ]]; then
      echo "copy-shared-css: $file_path in SHA256SUMS but $full_path not found" >&2
      exit 1
    fi

    got_hash=$(sha "$full_path")
    if [[ "$got_hash" != "$want_hash" ]]; then
      echo "copy-shared-css: $file_path sha256 $got_hash, want $want_hash" >&2
      exit 1
    fi
  done < "$dist_dir/SHA256SUMS"

  # Check copies table exists
  if [[ ! -f scripts/shared-css.copies ]]; then
    echo "copy-shared-css: scripts/shared-css.copies not found" >&2
    exit 1
  fi

  # Parse the dist's SHA256SUMS into parallel arrays
  local dist_paths=() dist_hashes=()
  local hash path

  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ -z "$line" ]]; then
      continue
    fi

    read -r hash path <<< "$line"
    if [[ -n "$hash" && -n "$path" ]]; then
      dist_paths+=("$path")
      dist_hashes+=("$hash")
    fi
  done < "$dist_dir/SHA256SUMS"

  # Validate all copies table rows before writing anything
  echo "copy-shared-css: validating copies table..."

  local shared_path repo_path found i

  while IFS= read -r line || [[ -n "$line" ]]; do
    # Skip comments and blank lines
    if [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]]; then
      continue
    fi

    read -r shared_path repo_path extra <<< "$line"

    if [[ -z "$shared_path" || -z "$repo_path" ]]; then
      echo "copy-shared-css: bad row (not two fields): $line" >&2
      exit 1
    fi

    if [[ -n "$extra" ]]; then
      echo "copy-shared-css: bad row (not two fields): $line" >&2
      exit 1
    fi

    # Check the shared path is in the dist
    found=0
    for i in "${!dist_paths[@]}"; do
      if [[ "${dist_paths[$i]}" == "$shared_path" ]]; then
        found=1
        break
      fi
    done

    if [[ $found -eq 0 ]]; then
      echo "copy-shared-css: $shared_path in copies table but not in $dist_dir/SHA256SUMS" >&2
      exit 1
    fi
  done < scripts/shared-css.copies

  # Now copy each file (all validations passed)
  echo "copy-shared-css: copying files..."

  while IFS= read -r line || [[ -n "$line" ]]; do
    # Skip comments and blank lines
    if [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]]; then
      continue
    fi

    read -r shared_path repo_path extra <<< "$line"

    # Already validated above, but keep the checks for safety
    if [[ -z "$shared_path" || -z "$repo_path" || -n "$extra" ]]; then
      continue
    fi

    install_file "$dist_dir/$shared_path" "$repo_path"
  done < scripts/shared-css.copies

  # Write the pin
  echo "copy-shared-css: writing scripts/shared-css.sha256..."
  install_file "$dist_dir/SHA256SUMS" scripts/shared-css.sha256

  # Run the check
  echo "copy-shared-css: running check..."
  bash scripts/check-shared-css.sh
}

main "$@"
