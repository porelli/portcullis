#!/usr/bin/env bash
# test_enroll_image.sh — negative self-test of .github/ci/enroll-image.sh's
# test-hook guard: FROM scratch images shaped like the real one (User,
# Entrypoint, Env, the one port, no HEALTHCHECK, only
# /usr/local/bin/enroll), whose "binary" is a small text file. One holding
# ENROLL_DIFF_RNG_SEED and one holding ENROLL_DIFF_CLOCK_FILE must fail
# with the hook message; one holding neither must pass every check up to
# the hook guard (so the failures are the guard's, not another check's)
# and then be refused by rust-image-files.py's ELF rule (it is run).
# Needs Docker. CI enroll-rust, after the real image's check.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
check="$here/.github/ci/enroll-image.sh"
tmp="$(mktemp -d)"
imgs=()
cleanup() {
  for i in "${imgs[@]}"; do docker image rm -f "$i" >/dev/null 2>&1 || true; done
  rm -rf "$tmp"
}
trap cleanup EXIT

build() { # <tag> <file content>
  local d="$tmp/$1"
  mkdir -p "$d"
  printf '%s\n' "$2" > "$d/enroll"
  chmod 0755 "$d/enroll"
  cat > "$d/Dockerfile" <<'EOF'
FROM scratch
COPY enroll /usr/local/bin/enroll
ENV PATH=/usr/local/bin
USER 10002:10002
EXPOSE 8443
ENTRYPOINT ["enroll"]
EOF
  docker build -q -t "portcullis-enroll:selftest-$1" "$d" >/dev/null
  imgs+=("portcullis-enroll:selftest-$1")
}

fail=0
build clean "not a binary: no hook names here"
# The control passes every check up to the hook guard; then
# rust-image-files.py (last) refuses its text "binary" as not an ELF,
# which also proves enroll-image.sh runs it.
if out="$(bash "$check" portcullis-enroll:selftest-clean 2>&1)"; then
  echo "FAIL: the control image's text binary passed rust-image-files.py's ELF check"; fail=1
elif grep -qF "✓ No test hooks in the binary" <<< "$out" \
    && grep -qF "is not a 64-bit little-endian ELF" <<< "$out"; then
  echo "ok: an image without hook names passes the hook guard; rust-image-files.py refuses its text binary"
else
  echo "FAIL: the control image (no hook names) was refused before rust-image-files.py:"; printf '%s\n' "$out" | sed 's/^/  /'; fail=1
fi
for hook in ENROLL_DIFF_RNG_SEED ENROLL_DIFF_CLOCK_FILE; do
  tag="$(printf '%s' "$hook" | tr 'A-Z_' 'a-z-')"
  build "$tag" "fake enroll ${hook} inside"
  if out="$(bash "$check" "portcullis-enroll:selftest-$tag" 2>&1)"; then
    echo "FAIL: an image whose binary holds $hook passed enroll-image.sh"; fail=1
  elif grep -qF "carries a test hook ($hook)" <<< "$out"; then
    echo "ok: $hook refused by the hook guard"
  else
    echo "FAIL: $hook refused, but not by the hook guard:"; printf '%s\n' "$out" | sed 's/^/  /'; fail=1
  fi
done
exit "$fail"
