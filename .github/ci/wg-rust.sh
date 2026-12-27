#!/usr/bin/env bash
#
# wg-rust.sh <stage> — CI wg-rust's steps (the Rust wg, plan
# 2026-12-23-rust-wg; the Go wg is gone, wg/PORTING.md): forwarder-rust's
# shape plus gate-rust's hardening steps for wg. Kept out of ci.yml for its size cap
# (tests/lint_ci_size.sh); every step stays pinned by tests/lint_rust_ci.sh
# (the job's call of each stage and the commands below). Run from the
# repository root.
#   gocompat   rust-crate-check.sh rust-shared/gocompat --all-features:
#              tests/x509.rs and tests/ssh.rs are feature-gated
#              (`#![cfg(feature = …)]`) and compile to nothing without it;
#              the required tests prove they ran.
#   hardening  group-gate/SECURITY.md's hardening for wg: clippy -D
#              warnings, [lints] = rust-lints.toml, cargo deny (pinned,
#              sha256; ring the only TLS crypto provider, no aws-lc-rs; on
#              Cargo.lock and fuzz/Cargo.lock), fuzz/Cargo.lock has every
#              version of Cargo.lock, the seeds are make_seeds.py's output
#              (the fuzzing itself: CI wg-fuzz).
#   crate      fmt, clippy, tests of wg; vectors_manifest (every .json.gz
#              decompresses to its MANIFEST.json sha256 / length) and
#              vectors_budget (tests/vectors ≤ 25 MiB, spec D21) and
#              deny_side_classes_pinned (every PORTING.md deny-side class
#              has its accepted/ pin and README row, both ways) must run.
#   replay     the committed exports of the last green harness runs (Task
#              23, CI run 52069943079) replayed in-process against the
#              Rust wg: tests/diff_fixed.rs (the differential harness's
#              edge / pod / people scenarios) and tests/replay_tunnel.rs
#              (the protocol replay's people cases through
#              tests/e2e/vpn-client, built here: go mod verify, go vet,
#              gofmt -l first, and the kernel / wireguard-go clients' steps
#              on raw packets, tests/support/rawip.rs). The
#              harness addresses (the deleted harness's net.py ones: /32
#              addresses on lo, sudo) and ip_unprivileged_port_start ≤ 53
#              (the fake DNS upstream's port) for the stage only, put back
#              by the EXIT trap; WG_REPLAY_REQUIRE=1 makes a skip a
#              failure, and each test's PASS line must be in the log.
#              Everything stays on the runner (loopback addresses, local
#              fakes).
#   scripts    rust-toolchains-match.sh, gocompat-copies.sh.
#   image      wg/Dockerfile with BuildKit (wg/.dockerignore), then
#              wg-image.sh (User 10006:10006, Entrypoint ["/wg"], Cmd
#              ["run"], only /wg and /data drwxr-s--- 10006/10001) and
#              rust-image-check.sh (group-gate/SECURITY.md "Container";
#              /data=2750: the one setgid entry allowed).
#   buildah    the setgid bit of /data must survive buildah too (Podman
#              builds wg with it): the same Dockerfile through buildah bud,
#              loaded into Docker and checked by wg-image.sh.
#   saturation (final review C-I5) tests/saturation.rs with SAT_MODE=all,
#              the three roles at once past their bounds (PORTING "Memory
#              governor (Task M)"). The test binary is built (release +
#              debug assertions, static musl) in the pinned builder image
#              of wg/Dockerfile, into a throwaway volume; the server runs
#              alone in `--network none --memory 128m --memory-swap 128m`,
#              the load in a second container on its network namespace
#              (its memory is its own cgroup's). Passes only when the
#              server's test passed (it asserts memory.events oom_kill 0
#              itself: an OOM kill is exit 137 or that assertion), its
#              printed memory.events says oom_kill 0 and the load passed.
#              Both containers --rm; the server's log is followed into a
#              file. CARGO_NET_OFFLINE passes through (a local run without
#              the network). Its own step, run even after an earlier
#              failure.
set -euo pipefail
stage="${1:?usage: wg-rust.sh gocompat|hardening|crate|replay|scripts|image|buildah|saturation}"
ci="$(dirname "$0")"

# The replay stage's addresses: the deleted harness net.py's NETS (wg's six
# networks with compose's addresses; the tests bind them).
REPLAY_ADDRS="172.31.254.3 172.31.254.16 172.31.254.17 172.31.254.18 172.31.254.40
  172.31.254.66 172.31.254.67 172.31.254.82 172.31.254.83 172.31.254.130 172.31.254.161
  172.30.99.2 172.30.99.53 172.30.98.2"
REPLAY_ADDED=""
REPLAY_UNPRIV=""
UNPRIV=/proc/sys/net/ipv4/ip_unprivileged_port_start

replay_down() { # globals only: the EXIT trap runs after the stage's locals
  local a
  for a in $REPLAY_ADDED; do sudo ip addr del "$a/32" dev lo || true; done
  if [ -n "$REPLAY_UNPRIV" ]; then sudo sysctl -qw "net.ipv4.ip_unprivileged_port_start=$REPLAY_UNPRIV" || true; fi
}

replay_up() {
  local a cur
  for a in $REPLAY_ADDRS; do
    if ! grep -qF " inet $a/32 " <<<"$(ip -4 -o addr show dev lo)"; then
      sudo ip addr add "$a/32" dev lo
      REPLAY_ADDED="$REPLAY_ADDED $a"
    fi
  done
  cur="$(cat "$UNPRIV")"
  if [ "$cur" -gt 53 ]; then
    REPLAY_UNPRIV="$cur"
    sudo sysctl -qw net.ipv4.ip_unprivileged_port_start=53
  fi
}

# The saturation stage (header). The EXIT trap reads only globals.
SAT_TAG="wg-sat-$$"
SAT_LOGS=""
sat_down() {
  docker rm -f "$SAT_TAG" >/dev/null 2>&1 || true
  if [ -n "$SAT_LOGS" ]; then kill "$SAT_LOGS" 2>/dev/null || true; fi
  docker volume rm "$SAT_TAG-target" "$SAT_TAG-x" >/dev/null 2>&1 || true
}

saturation() {
  local tmp root image bin code waiter
  tmp="${RUNNER_TEMP:?}"
  root="$(pwd -P)"
  image="$(sed -n 's/^FROM --platform=\$BUILDPLATFORM \([^ ]*\) AS builder$/\1/p' wg/Dockerfile)"
  [ -n "$image" ] || { echo "::error::no builder image in wg/Dockerfile"; exit 1; }
  trap sat_down EXIT
  docker volume create "$SAT_TAG-target" >/dev/null
  docker volume create "$SAT_TAG-x" >/dev/null
  if ! docker run --rm -v "$root/wg:/src:ro" -v "$SAT_TAG-target:/target" \
    -v "${CARGO_HOME:-$HOME/.cargo}/registry:/usr/local/cargo/registry" -e CARGO_NET_OFFLINE \
    -e CARGO_TARGET_DIR=/target -e CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true -w /src "$image" \
    cargo test --locked --release --test saturation --no-run > "$tmp/sat-build.log" 2>&1; then
    tail -40 "$tmp/sat-build.log"; echo "::error::the saturation test binary didn't build"; exit 1
  fi
  # cargo names the binary on its "Executable" line (deps/ or, with the
  # newer build-dir layout, build/wg/<hash>/out/).
  bin="$(sed -n 's|^ *Executable tests/saturation\.rs (\(/target/release/[^ )]*/saturation-[0-9a-f]*\))$|\1|p' \
    "$tmp/sat-build.log" | tail -1)"
  [ -n "$bin" ] || { echo "::error::the saturation test binary wasn't built"; exit 1; }
  docker run -d --rm --name "$SAT_TAG" --network none --memory 128m --memory-swap 128m \
    --ulimit nofile=65536 --cap-drop ALL --security-opt no-new-privileges \
    -v "$SAT_TAG-target:/target:ro" -v "$SAT_TAG-x:/x" "$image" \
    "$bin" saturation_server --ignored --nocapture --test-threads 1 >/dev/null
  # Both before the load: a --rm container is gone once it exits.
  docker logs -f "$SAT_TAG" > "$tmp/sat-server.log" 2>&1 &
  SAT_LOGS=$!
  docker wait "$SAT_TAG" > "$tmp/sat-code" 2>&1 &
  waiter=$!
  if ! docker run --rm --network "container:$SAT_TAG" --ulimit nofile=65536 --cap-drop ALL \
    --security-opt no-new-privileges -v "$SAT_TAG-target:/target:ro" -v "$SAT_TAG-x:/x" \
    -e SAT_MODE=all "$image" "$bin" saturation_load --ignored --nocapture --test-threads 1 \
    > "$tmp/sat-load.log" 2>&1; then
    grep '^SAT' "$tmp/sat-load.log" | tail -40; tail -40 "$tmp/sat-server.log"
    echo "::error::the saturation load failed"; exit 1
  fi
  grep '^SAT load' "$tmp/sat-load.log" | tail -20 || true
  wait "$waiter" || true
  code="$(cat "$tmp/sat-code")"
  wait "$SAT_LOGS" || true
  SAT_LOGS=""
  grep '^SAT server' "$tmp/sat-server.log" || true
  [ "$code" = 0 ] || { echo "::error::the saturation server exited $code (137: killed, OOM)"; tail -40 "$tmp/sat-server.log"; exit 1; }
  grep -Eq '^SAT server memory.events: .*\boom_kill 0\b' "$tmp/sat-server.log" \
    || { echo "::error::memory.events doesn't say oom_kill 0"; exit 1; }
  grep -q '^SAT server PASS' "$tmp/sat-server.log" || { echo "::error::no SAT server PASS"; exit 1; }
  { echo "### wg saturation (SAT_MODE=all, --memory 128m)"; echo '```'
    grep '^SAT server \(memory.events\|peak\|governor\)' "$tmp/sat-server.log"; echo '```'; } \
    >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
}

case "$stage" in
  gocompat)
    RUST_CHECK_REQUIRE_TESTS="x509_csr_vectors x509_cert_vectors authorized_key_vectors small_order_list_is_dalek_weak_set" \
      bash "$ci/rust-crate-check.sh" rust-shared/gocompat --all-features
    ;;
  hardening)
    bash "$ci/rust-hardening.sh" clippy wg
    bash "$ci/rust-hardening.sh" lints wg
    bash "$ci/rust-hardening.sh" install-deny
    bash "$ci/rust-hardening.sh" deny wg
    bash "$ci/rust-hardening.sh" locks wg
    bash "$ci/rust-hardening.sh" seeds wg
    ;;
  crate)
    RUST_CHECK_REQUIRE_TESTS="vectors_manifest vectors_budget deny_side_classes_pinned" \
      bash "$ci/rust-crate-check.sh" wg
    ;;
  replay)
    tmp="${RUNNER_TEMP:?}"
    (
      cd tests/e2e/vpn-client
      go mod verify
      go vet ./...
      bad="$(gofmt -l .)"
      if [ -n "$bad" ]; then
        echo "::error::gofmt: $bad"
        exit 1
      fi
      CGO_ENABLED=0 go build -o "$tmp/vpn-client" .
    )
    # The trap first: an up that fails halfway is still put back.
    trap replay_down EXIT
    replay_up
    (
      cd wg
      WG_REPLAY_REQUIRE=1 WG_VPN_CLIENT="$tmp/vpn-client" WG_REPLAY_WORK="$tmp" \
        cargo test --locked --test diff_fixed --test replay_tunnel -- --nocapture 2>&1 | tee "$tmp/wg-replays.log"
      test "${PIPESTATUS[0]}" = 0
    )
    grep -q '^diff_fixed: PASS, .* replayed from tests/vectors/diff_fixed.json' "$tmp/wg-replays.log" \
      || { echo "::error::tests/diff_fixed.rs didn't replay the committed export"; exit 1; }
    grep -q '^replay_tunnel: PASS, .* steps replayed with vpn-client and the raw devices' "$tmp/wg-replays.log" \
      || { echo "::error::tests/replay_tunnel.rs didn't replay the committed export"; exit 1; }
    grep -q '^replay_tunnel: .* cases replayed with the Rust test client' "$tmp/wg-replays.log" \
      || { echo "::error::tests/replay_tunnel.rs didn't run the Rust test client's cross-check"; exit 1; }
    ;;
  scripts)
    bash "$ci/rust-toolchains-match.sh"
    bash "$ci/gocompat-copies.sh"
    ;;
  image)
    docker build -f wg/Dockerfile -t portcullis-wg:test wg
    bash "$ci/wg-image.sh" portcullis-wg:test
    RUST_IMAGE_ARGS='["run"]' bash "$ci/rust-image-check.sh" portcullis-wg:test 10006:10006 /wg /data=2750
    ;;
  buildah)
    command -v buildah >/dev/null || { echo "::error::buildah is not installed on this runner"; exit 1; }
    tar="${RUNNER_TEMP:?}/wg-buildah.tar"
    sudo buildah bud --layers=false -f wg/Dockerfile -t localhost/portcullis-wg:buildah wg
    sudo buildah push localhost/portcullis-wg:buildah "docker-archive:$tar:portcullis-wg:buildah"
    sudo chmod 0644 "$tar"
    docker load -i "$tar"
    bash "$ci/wg-image.sh" portcullis-wg:buildah
    ;;
  saturation)
    saturation
    ;;
  *)
    echo "wg-rust.sh: unknown stage $stage (gocompat|hardening|crate|replay|scripts|image|buildah|saturation)" >&2
    exit 2
    ;;
esac
