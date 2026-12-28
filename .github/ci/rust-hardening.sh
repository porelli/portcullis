#!/usr/bin/env bash
#
# rust-hardening.sh — the Rust hardening checks, shared by every Rust crate
# of this repo (group-gate and wg today; enroll, mcp-gate when ported). CI job
# gate-rust runs them (one step), mcp-gate-rust clippy / lints / deny /
# locks for mcp-gate, gate-fuzz the fuzzing, build-and-test `container`;
# group-gate/SECURITY.md documents them.
#
#   install-deny            cargo-deny (rust-tools.env's version), sha256-checked
#   install-fuzz            the pinned nightly (rustup) + cargo-fuzz, sha256-checked
#   deny <crate-dir>        cargo deny check (advisories, bans, licenses,
#                           sources) with the repo's deny.toml, on the crate's
#                           Cargo.lock and, when present, its fuzz/Cargo.lock
#   clippy <crate-dir>      cargo clippy --locked --all-targets -- -D warnings
#                           (the [lints] table's lints are errors)
#   lints <crate-dir>       the crate's [lints] table = rust-lints.toml
#   locks <crate-dir>       every package version of Cargo.lock is the one in
#                           fuzz/Cargo.lock too (the fuzz build tests the
#                           code that ships; a fuzz-only dependency may add
#                           another semver range of a shared crate)
#   seeds <crate-dir>       fuzz/seeds/ = what fuzz/make_seeds.py writes
#   container <spec> <svc>  the one running container of compose service
#                           <svc> (docker inspect + docker volume inspect of
#                           its volumes) against <spec>
#                           (rust-container-check.sh; CI build-and-test)
#   fuzz <crate-dir> <secs> build every fuzz target (debug assertions on) and
#                           run each for <secs> seconds from its seed corpus;
#                           a crash fails, its input is kept under
#                           $FUZZ_ARTIFACTS (default <crate-dir>/fuzz/artifacts);
#                           the grown corpus is kept in $FUZZ_CORPUS/<target>
#                           when set (else deleted with the scratch dir);
#                           dependencies fetched --locked first, then the
#                           build and runs are offline
#
# Tools install into $RUST_TOOLS_DIR (default $RUNNER_TEMP/rust-tools; no
# other fallback: a shared directory such as /tmp would let another user
# plant a tool), which must be owned by this user and not group- or
# world-writable. They are run by absolute path; only `fuzz` puts the
# directory on PATH (cargo finds `cargo fuzz` there), after that check.
# Linux x86_64 only (the pinned hashes are of those release assets).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"

tool() { # tool <KEY>: a value of rust-tools.env (never sourced)
  local v
  v="$(sed -n "s/^$1=\\([A-Za-z0-9._-]*\\)\$/\\1/p" "$here/rust-tools.env")"
  [ -n "$v" ] || { echo "::error::rust-tools.env has no $1" >&2; exit 1; }
  printf '%s' "$v"
}

tools_dir() {
  local d p m
  if [ -n "${RUST_TOOLS_DIR:-}" ]; then d="$RUST_TOOLS_DIR"
  elif [ -n "${RUNNER_TEMP:-}" ]; then d="$RUNNER_TEMP/rust-tools"
  else echo "::error::set RUST_TOOLS_DIR (or RUNNER_TEMP): the pinned tools' directory" >&2; exit 1
  fi
  (umask 077 && mkdir -p "$d/bin")
  for p in "$d" "$d/bin"; do
    [ -d "$p" ] && [ ! -L "$p" ] && [ -O "$p" ] \
      || { echo "::error::$p must be a directory owned by $(id -un), not a link" >&2; exit 1; }
    m="$(ls -ld "$p")"
    case "${m:5:1}${m:8:1}" in
      *w*) echo "::error::$p is group- or world-writable" >&2; exit 1 ;;
    esac
  done
  printf '%s' "$d"
}

need_linux_x86_64() {
  [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] \
    || { echo "::error::pinned tool hashes are for Linux x86_64, not $(uname -s)-$(uname -m)" >&2; exit 1; }
}

# fetch <url> <sha256> <file>: download, then refuse anything but that hash.
fetch() {
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c --quiet - \
    || { echo "::error::sha256 mismatch for $1" >&2; exit 1; }
}

install_deny() {
  need_linux_x86_64
  local d v dl
  d="$(tools_dir)"
  v="$(tool CARGO_DENY_VERSION)"
  dl="$(mktemp -d)"
  fetch "https://github.com/EmbarkStudios/cargo-deny/releases/download/$v/cargo-deny-$v-x86_64-unknown-linux-musl.tar.gz" \
    "$(tool CARGO_DENY_SHA256_X86_64_LINUX_MUSL)" "$dl/cargo-deny.tar.gz"
  tar -xzf "$dl/cargo-deny.tar.gz" -C "$dl"
  install -m 0755 "$dl/cargo-deny-$v-x86_64-unknown-linux-musl/cargo-deny" "$d/bin/cargo-deny"
  "$d/bin/cargo-deny" --version
}

install_fuzz() {
  need_linux_x86_64
  local d v dl nightly
  d="$(tools_dir)"
  nightly="$(tool FUZZ_NIGHTLY)"
  command -v rustup >/dev/null || { echo "::error::rustup is not installed on this runner" >&2; exit 1; }
  rustup toolchain install "$nightly" --profile minimal --no-self-update
  v="$(tool CARGO_FUZZ_VERSION)"
  dl="$(mktemp -d)"
  fetch "https://github.com/rust-fuzz/cargo-fuzz/releases/download/$v/cargo-fuzz-$v-x86_64-unknown-linux-musl.tar.gz" \
    "$(tool CARGO_FUZZ_SHA256_X86_64_LINUX_MUSL)" "$dl/cargo-fuzz.tar.gz"
  tar -xzf "$dl/cargo-fuzz.tar.gz" -C "$dl"
  install -m 0755 "$dl/cargo-fuzz" "$d/bin/cargo-fuzz"
  "$d/bin/cargo-fuzz" --version
  rustc "+$nightly" --version
}

deny() {
  local crate="${1:?crate dir}" m deny_bin
  deny_bin="$(tools_dir)/bin/cargo-deny"
  [ -x "$deny_bin" ] || { echo "::error::no $deny_bin (run install-deny first)" >&2; exit 1; }
  for m in "$crate/Cargo.toml" "$crate/fuzz/Cargo.toml"; do
    [ -f "$m" ] || continue
    echo "cargo deny: $m"
    "$deny_bin" --manifest-path "$m" --locked --config "$root/deny.toml" check
  done
}

clippy() {
  local crate="${1:?crate dir}"
  (cd "$crate" && cargo clippy --locked --all-targets -- -D warnings)
}

lints() {
  local crate="${1:?crate dir}"
  python3 -I - "$crate/Cargo.toml" "$here/rust-lints.toml" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    got = tomllib.load(f).get("lints")
with open(sys.argv[2], "rb") as f:
    want = tomllib.load(f)["lints"]
if got != want:
    print(f"::error::{sys.argv[1]}: [lints] differs from {sys.argv[2]}")
    for table in sorted(set(want) | set(got or {})):
        a, b = (want.get(table) or {}), ((got or {}).get(table) or {})
        for k in sorted(set(a) | set(b)):
            if a.get(k) != b.get(k):
                print(f"  {table}.{k}: want {a.get(k)!r}, got {b.get(k)!r}")
    sys.exit(1)
print(f"{sys.argv[1]}: [lints] = {sys.argv[2]}")
PY
}

locks() {
  local crate="${1:?crate dir}"
  [ -f "$crate/fuzz/Cargo.lock" ] || { echo "::error::$crate has no fuzz/Cargo.lock" >&2; exit 1; }
  python3 -I - "$crate/Cargo.lock" "$crate/fuzz/Cargo.lock" <<'PY'
import sys, tomllib
def versions(path):
    with open(path, "rb") as f:
        out = {}
        for p in tomllib.load(f).get("package", []):
            out.setdefault(p["name"], set()).add(p["version"])
        return out
main, fuzz = versions(sys.argv[1]), versions(sys.argv[2])
# Every version the crate ships with is the one the fuzz build has: a lock
# never holds two semver-compatible versions of a crate, so the crate's
# dependencies resolve to exactly these. A version only the fuzz lock has
# is then another semver range a fuzz-only dependency needs (listed).
shared = main.keys() & fuzz.keys()
bad = sorted(n for n in shared if not main[n] <= fuzz[n])
if bad:
    print(f"::error::{sys.argv[2]} and {sys.argv[1]} disagree (cargo update -p <name> --precise <version> in fuzz/):")
    for n in bad:
        print(f"  {n}: {sorted(main[n])} vs fuzz {sorted(fuzz[n])}")
    sys.exit(1)
for n in sorted(n for n in shared if fuzz[n] - main[n]):
    print(f"  fuzz-only range: {n} {sorted(fuzz[n] - main[n])}")
print(f"{sys.argv[2]}: {len(shared)} shared packages at {sys.argv[1]}'s versions")
PY
}

seeds() {
  local crate="${1:?crate dir}" rc=0
  # Global, not local: the EXIT trap runs after this function returned.
  SEEDS_OUT="$(mktemp -d)"
  trap 'rm -rf -- "$SEEDS_OUT"' EXIT
  python3 -I "$crate/fuzz/make_seeds.py" "$SEEDS_OUT" >/dev/null
  # -q: file names only, never a seed's bytes (seeds hold fixture tokens).
  diff -rq "$SEEDS_OUT" "$crate/fuzz/seeds" || rc=1
  [ "$rc" -eq 0 ] || { echo "::error::$crate/fuzz/seeds differs from make_seeds.py's output (re-run it and commit)" >&2; exit 1; }
  echo "$crate/fuzz/seeds = make_seeds.py's output"
}


container() {
  local spec="${1:?spec.json}" svc="${2:?compose service}" ids
  ids="$(docker compose ps -q "$svc")"
  [ "$(wc -w <<<"$ids")" -eq 1 ] || { echo "FAIL: want exactly one $svc container, got: ${ids:-none}" >&2; exit 1; }
  # Global, not local: the EXIT trap runs after this function returned.
  CONTAINER_TMP="$(mktemp -d)"
  trap 'rm -rf -- "$CONTAINER_TMP"' EXIT
  docker inspect "$ids" > "$CONTAINER_TMP/inspect.json"
  # Its named volumes: driver local, no bind options.
  jq -r '.[0].Mounts[] | select(.Type == "volume") | .Name' "$CONTAINER_TMP/inspect.json" \
    | xargs -r docker volume inspect > "$CONTAINER_TMP/volumes.json"
  [ -s "$CONTAINER_TMP/volumes.json" ] || echo '[]' > "$CONTAINER_TMP/volumes.json"
  bash "$here/rust-container-check.sh" "$spec" "$CONTAINER_TMP/inspect.json" "$CONTAINER_TMP/volumes.json" "$root"
}

fuzz() {
  local crate="${1:?crate dir}" secs="${2:?seconds}" nightly host targets t corpus art tools failed=""
  nightly="$(tool FUZZ_NIGHTLY)"
  [ -f "$crate/fuzz/Cargo.toml" ] || { echo "::error::$crate has no fuzz/Cargo.toml" >&2; exit 1; }
  crate="$(cd "$crate" && pwd)"
  art="${FUZZ_ARTIFACTS:-$crate/fuzz/artifacts}"
  # Global, not local: the EXIT trap runs after this function returned.
  FUZZ_SCRATCH="$(mktemp -d)"
  # $FUZZ_CORPUS: keep the grown corpus there (mcp-gate's differential
  # replays it); else it goes with the scratch directory.
  corpus="${FUZZ_CORPUS:-$FUZZ_SCRATCH/corpus}"
  # The harness's fixture directories (one per process, never removed by
  # the process: its State is a static) land here and go with the run.
  export TMPDIR="$FUZZ_SCRATCH/tmp"
  mkdir -p "$corpus" "$TMPDIR"
  trap 'rm -rf -- "$FUZZ_SCRATCH"' EXIT
  # cargo runs `cargo fuzz` from PATH: only the checked tools dir, first.
  tools="$(tools_dir)"
  [ -x "$tools/bin/cargo-fuzz" ] || { echo "::error::no $tools/bin/cargo-fuzz (run install-fuzz first)" >&2; exit 1; }
  PATH="$tools/bin:$PATH"
  cd "$crate"
  # The toolchain's own host triple: a musl-built cargo-fuzz would default
  # to musl, whose static libc the sanitizers can't use.
  host="$(rustc "+$nightly" -vV | sed -n 's/^host: //p')"
  # cargo fuzz has no --locked: fetch exactly the lock's versions, then
  # nothing may reach the network (a missing or changed crate fails).
  cargo "+$nightly" fetch --locked --manifest-path fuzz/Cargo.toml
  export CARGO_NET_OFFLINE=true
  # -a: debug assertions (and overflow checks) on in the fuzz build.
  cargo "+$nightly" fuzz build -a --target "$host"
  # cargo fuzz has no --locked: the build must not have moved the lock.
  git diff --exit-code -- fuzz/Cargo.lock \
    || { echo "::error::fuzz/Cargo.lock changed during the build (commit the lock)" >&2; exit 1; }
  targets="$(cargo "+$nightly" fuzz list)"
  for t in $targets; do
    [ -d "fuzz/seeds/$t" ] || { echo "::error::fuzz target $t has no fuzz/seeds/$t" >&2; exit 1; }
    mkdir -p "$corpus/$t" "$art/$t"
    echo "::group::fuzz $t (${secs}s)"
    if ! cargo "+$nightly" fuzz run -a --target "$host" "$t" "$corpus/$t" "fuzz/seeds/$t" -- \
        -max_total_time="$secs" -timeout=10 -rss_limit_mb=2048 -max_len=16384 \
        -artifact_prefix="$art/$t/" -print_final_stats=1; then
      failed="$failed $t"
    fi
    echo "::endgroup::"
  done
  [ -z "$failed" ] || { echo "::error::fuzz targets failed:$failed (inputs in $art)" >&2; exit 1; }
  echo "fuzz: every target ran ${secs}s without a crash: $targets" | tr '\n' ' '
  echo
}

cmd="${1:-}"
shift || true
case "$cmd" in
  install-deny) install_deny ;;
  install-fuzz) install_fuzz ;;
  deny) deny "$@" ;;
  clippy) clippy "$@" ;;
  lints) lints "$@" ;;
  locks) locks "$@" ;;
  seeds) seeds "$@" ;;
  container) container "$@" ;;
  fuzz) fuzz "$@" ;;
  *) echo "usage: rust-hardening.sh install-deny|install-fuzz|deny <crate>|clippy <crate>|lints <crate>|locks <crate>|seeds <crate>|container <spec> <svc>|fuzz <crate> <secs>" >&2; exit 2 ;;
esac
