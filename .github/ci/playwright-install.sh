#!/usr/bin/env bash
# playwright-install.sh — the Playwright browsers and (DEPS=true) their OS
# packages, for .github/actions/playwright-browsers (flaky-tests B: a slow
# Ubuntu mirror ran `playwright install-deps` into a 10 min step limit,
# core run 52866827001 e2e-signin: ~250 kB/s from azure.archive.ubuntu.com).
#   PW        the venv's playwright (default /tmp/e2e-venv/bin/playwright)
#   BROWSERS  e.g. "chromium webkit"
#   DEPS      true = install-deps too (needs sudo), false = browsers only
#   DEBS_DIR  apt's archive dir for the .debs (the action caches it)
#   EXTRA_PACKAGES  more apt packages, same download path (libnss3-tools)
#
# The OS packages go in two passes: download only (apt's Download-Only
# config), each try bounded by `timeout` and safe to kill (dpkg isn't
# touched; apt resumes a partial .deb on the next try), then the install,
# which finds every .deb in DEBS_DIR (the cache, or the first pass) and
# never waits on a mirror. Browsers: `playwright install` (a no-op when the
# cache restored them), bounded the same way.
# Retried, up to 3 tries: only network faults — a try that hit its time
# limit (a stalled download), or output naming a network error (resets,
# timeouts, DNS, 5xx, apt's "Failed to fetch"). Anything else fails at once.
set -euo pipefail
PW="${PW:-/tmp/e2e-venv/bin/playwright}"
: "${BROWSERS:?}" "${DEPS:?}"
read -ra browsers <<<"$BROWSERS"
read -ra extra <<<"${EXTRA_PACKAGES:-}"
NET_RE='ECONNRESET|ETIMEDOUT|ECONNREFUSED|EAI_AGAIN|ENOTFOUND|EPIPE|socket hang up|timed out|timeout|server returned code 5[0-9][0-9]|Download failed|Download failure|Failed to fetch|Temporary failure resolving|Could not resolve|Could not connect|Connection failed|Connection reset|Unable to connect|Hash Sum mismatch|50[234] (Bad Gateway|Service Unavailable|Gateway Time)'

# try <what> <seconds per try, 0 = no limit> <sudo|user> <command…>
# The limit runs as the command's user: under sudo, `sudo timeout …`
# (a user-side timeout can't signal root's children, and sudo doesn't
# relay a signal from its own process group).
try() {
  local what="$1" limit="$2" as="$3" i rc why log
  shift 3
  local pre=()
  [ "$as" = sudo ] && pre=(sudo)
  [ "$limit" -gt 0 ] && pre+=(timeout -k 15 "$limit")
  log="$(mktemp)"
  for i in 1 2 3; do
    set +e
    "${pre[@]}" "$@" 2>&1 | tee "$log"
    rc="${PIPESTATUS[0]}"
    set -e
    [ "$rc" -ne 0 ] || { rm -f "$log"; return 0; }
    if [ "$limit" -gt 0 ] && { [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; }; then
      why="no end within ${limit}s (a stalled download)"
    elif why="$(grep -m1 -oiE ".{0,80}($NET_RE).{0,80}" "$log")"; then
      why="network error: $why"
    else
      echo "::error::$what failed (exit $rc), not a network error: not retried"
      rm -f "$log"; return "$rc"
    fi
    if [ "$i" -eq 3 ]; then
      echo "::error::$what: $why; gave up after 3 tries"
      rm -f "$log"; return "$rc"
    fi
    echo "::warning::$what: $why (try $i of 3), retrying in $((i * 20))s"
    sleep $((i * 20))
  done
}

if [ "$DEPS" = true ]; then
  : "${DEBS_DIR:?}"
  sudo mkdir -p "$DEBS_DIR/partial"
  conf="$(mktemp -d)"
  # apt reads /etc/apt/apt.conf.d first, then APT_CONFIG (in place of the
  # absent /etc/apt/apt.conf): the runner's own settings stay.
  printf '%s\n' "Dir::Cache::Archives \"$DEBS_DIR/\";" 'Acquire::Retries "3";' \
    'Acquire::http::Timeout "30";' 'Acquire::https::Timeout "30";' > "$conf/apt.conf"
  { cat "$conf/apt.conf"; echo 'APT::Get::Download-Only "true";'; } > "$conf/apt-download.conf"
  before="$(find "$DEBS_DIR" -maxdepth 1 -name '*.deb' | wc -l)"
  echo "OS packages: $before .deb file(s) from the cache"
  try "playwright install-deps (download)" 240 sudo env APT_CONFIG="$conf/apt-download.conf" "$PW" install-deps "${browsers[@]}"
  if [ "${#extra[@]}" -gt 0 ]; then
    try "apt download ${extra[*]}" 120 sudo env APT_CONFIG="$conf/apt-download.conf" apt-get install -y -qq "${extra[@]}"
  fi
  # The install itself is never killed (dpkg mid-way); only a network error
  # before dpkg starts (apt-get update, a .deb not downloaded) is retried.
  try "playwright install-deps" 0 sudo env APT_CONFIG="$conf/apt.conf" "$PW" install-deps "${browsers[@]}"
  if [ "${#extra[@]}" -gt 0 ]; then
    try "apt install ${extra[*]}" 0 sudo env APT_CONFIG="$conf/apt.conf" apt-get install -y -qq "${extra[@]}"
  fi
  # For the cache: only .debs apt can still use, the runner's own files
  # (apt leaves its lock and partial/ root- and _apt-owned).
  sudo env APT_CONFIG="$conf/apt.conf" apt-get autoclean -qq
  sudo rm -rf "$DEBS_DIR/partial"
  sudo rm -f "$DEBS_DIR/lock"
  sudo chown -R "$(id -u):$(id -g)" "$DEBS_DIR"
  rm -rf "$conf"
  echo "OS packages: $(find "$DEBS_DIR" -maxdepth 1 -name '*.deb' | wc -l) .deb file(s) kept ($(du -sh "$DEBS_DIR" | cut -f1))"
fi

try "playwright install ${browsers[*]}" 300 user "$PW" install "${browsers[@]}"
