#!/usr/bin/env bash
# pull-retry.sh <image>… — `docker pull -q` each image, retrying only
# registry and network faults (flaky-tests B), with a clear log line.
#   --ghcr-core   also every tag@sha256 ghcr.io image in docker-compose.yml
#                 (core's own third-party pulls from ghcr: the socket
#                 proxies): a job whose `compose up` would pull them
#                 without a retry pre-pulls them here.
#   PULL_ENGINE   docker (default) or podman.
#   PULL_TRIES    attempts per image (default 8).
#
# Why a long window: ghcr's `toomanyrequests: retry-after: …, allowed:
# 44000/minute` also hits logged-in pulls (.github/actions/ghcr-login), and
# on core #251 / #257 runs it kept refusing one repository for over 3 min
# (4 tries in a row), so a short fixed retry isn't enough. Backoff 15, 30,
# 60, 90, then 120 s (+0–9 s jitter, so parallel jobs don't retry in
# step): 8 tries span about 9 min.
# Retried: 429 / toomanyrequests, registry 5xx, timeouts, resets, DNS and
# token-endpoint failures. Anything else (manifest unknown, denied, a bad
# ref) fails at once: a re-pull wouldn't change it.
# The registry's own answer is printed (never a credential: docker prints
# none, and the login lives in the engine's config, not in argv).
set -euo pipefail
engine="${PULL_ENGINE:-docker}"
tries="${PULL_TRIES:-8}"
case "$engine" in docker|podman) ;; *) echo "pull-retry: PULL_ENGINE must be docker or podman" >&2; exit 2 ;; esac

RETRY_RE='toomanyrequests|too many requests|retry-after|(status|code|HTTP)[^0-9]{0,8}(429|50[0234])([^0-9]|$)|(429|50[0234]) (Too Many|Internal Server|Bad Gateway|Service Unavailable|Gateway Time)|bad gateway|service unavailable|gateway time-?out|internal server error|unexpected HTTP status|timeout|timed out|connection reset|connection refused|broken pipe|unexpected EOF|: EOF( |$)|http2:|GOAWAY|stream error|download failed|short read|no such host|temporary failure|TLS handshake|failed to fetch oauth token|failed to do request|dial tcp|context deadline exceeded'

images=()
if [ "${1:-}" = --ghcr-core ]; then
  shift
  compose="$(dirname "$0")/../../docker-compose.yml"
  mapfile -t images < <(grep -oE 'ghcr\.io/[a-z0-9._/-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}' "$compose" | sort -u)
fi
images+=("$@")
[ "${#images[@]}" -gt 0 ] || { echo "pull-retry: no images" >&2; exit 2; }

pull_one() {
  local img="$1" i out rc wait
  for ((i = 1; ; i++)); do
    rc=0
    out="$("$engine" pull -q "$img" 2>&1 >/dev/null)" || rc=$?
    if [ "$rc" -eq 0 ]; then
      if [ "$i" -gt 1 ]; then echo "pulled $img (attempt $i)"; else echo "pulled $img"; fi
      return 0
    fi
    out="$(printf '%s' "$out" | tr '\n' ' ' | cut -c1-300)"
    if ! grep -qiE "$RETRY_RE" <<<"$out"; then
      echo "::error::pull $img: not a registry or network fault, not retried: $out"
      return 1
    fi
    if [ "$i" -ge "$tries" ]; then
      echo "::error::pull $img: still failing after $i attempts: $out"
      return 1
    fi
    case "$i" in 1) wait=15 ;; 2) wait=30 ;; 3) wait=60 ;; 4) wait=90 ;; *) wait=120 ;; esac
    wait=$((wait + RANDOM % 10))
    echo "::warning::pull $img: registry or network fault (attempt $i of $tries), retrying in ${wait}s: $out"
    sleep "$wait"
  done
}

rc=0
for img in "${images[@]}"; do
  pull_one "$img" || rc=1
done
exit "$rc"
