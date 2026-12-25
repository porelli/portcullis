#!/usr/bin/env bash
#
# wg-replay.sh build|run|saturation — CI job wg-replay (the protocol replay and the
# performance floor while the Go wg exists; plan 2026-12-23-rust-wg Task 20,
# tests/wg_replay/), two steps so each timeout covers its own work:
#
#   build  the images of both wg builds (wg/Go.Dockerfile: the harness-only
#          Go one, wg/Dockerfile: Rust, the production image; both with
#          BuildKit), the replay's
#          clients (tests/e2e/vpn-client and tests/wg_diff/peer: go mod
#          verify, go vet, gofmt -l first) and tests/replay_tunnel.rs
#          (compiled, not run), into $RUNNER_TEMP
#   run    the harness addresses (tests/wg_diff/net.py up, sudo: /32
#          addresses on lo; down restores the sysctl it changed), the
#          replay's self-test, the replay (each wg in `docker run --rm
#          --network host --memory 128m`, no capability; each kernel client
#          in a network namespace of its own with a veth to the host:
#          `sudo ip netns`, kernel WireGuard from wireguard-tools), the
#          performance comparison (perf.py: the floor, Go vs Rust, its
#          table into the step summary), then tests/replay_tunnel.rs on
#          THIS run's export (WG_REPLAY_TUNNEL, set here only). The report,
#          perf.json and the gzipped export go into the workspace for the
#          artifact step (no export from a failed run: run.py removes it).
#
# Everything stays on the runner: loopback and veth addresses, the DNS
# upstream a local fake, no outbound connection. Run from the checkout's
# root. The EXIT trap reads only globals (a `local` is gone by then).
set -euo pipefail
tmp="${RUNNER_TEMP:?}"
ROOT="$(pwd -P)"
NET_STATE="$tmp/wg-replay-net.state"
GO_IMAGE="portcullis-wg:replay-go"
RUST_IMAGE="portcullis-wg:replay-rust"

gobuild() { # <dir> <out>
  (
    cd "$1"
    go mod verify
    go vet ./...
    bad="$(gofmt -l .)"
    if [ -n "$bad" ]; then
      echo "::error::gofmt: $bad"
      exit 1
    fi
    CGO_ENABLED=0 go build -o "$2" .
  )
}

build() {
  DOCKER_BUILDKIT=1 docker build -q -f wg/Go.Dockerfile -t "$GO_IMAGE" wg
  DOCKER_BUILDKIT=1 docker build -q -f wg/Dockerfile -t "$RUST_IMAGE" wg
  gobuild tests/e2e/vpn-client "$tmp/vpn-client"
  gobuild tests/wg_diff/peer "$tmp/wg-diff-peer"
  (cd wg && cargo test --locked --features test-hooks --test replay_tunnel --no-run)
}

net_down() {
  # Leftover wg containers of an interrupted run (their names: wgr-<tag>-<pid>).
  docker ps -aq --filter name='^wgr-' | xargs -r docker rm -f >/dev/null || true
  sudo python3 -I "$ROOT/tests/wg_diff/net.py" down "$NET_STATE" || true
  for ns in $(sudo ip netns list 2>/dev/null | awk '/^wgr[0-9]/ {print $1}'); do
    sudo ip netns del "$ns" || true
  done
}

run() {
  local export_file
  export_file="$tmp/wg-replay-export.json"
  command -v wg >/dev/null || { echo "::error::wireguard-tools isn't installed"; exit 1; }
  sudo modprobe wireguard
  # The trap first: a net.py up that fails halfway still gets torn down.
  trap net_down EXIT
  sudo python3 -I "$ROOT/tests/wg_diff/net.py" up "$NET_STATE"

  python3 -I tests/wg_replay/test_replay.py
  python3 -I tests/wg_replay/run.py --go "docker:$GO_IMAGE" --rust "docker:$RUST_IMAGE" \
    --vpn-client "$tmp/vpn-client" --peer "$tmp/wg-diff-peer" --kernel-mode netns \
    --wg-network host --memory 128m --run-id "${GITHUB_RUN_ID:-local}" \
    --report "$PWD/wg-replay-report.json" --export "$export_file" --work "$tmp/wg-replay-work"
  gzip -9 -c "$export_file" > "$PWD/wg-replay-export.json.gz"
  python3 -I tests/wg_replay/perf.py --go "docker:$GO_IMAGE" --rust "docker:$RUST_IMAGE" \
    --peer "$tmp/wg-diff-peer" --kernel-mode netns --wg-network host --memory 128m \
    --run-id "${GITHUB_RUN_ID:-local}" --out "$PWD/wg-replay-perf.json" --work "$tmp/wg-replay-perf"
  (
    cd wg
    WG_REPLAY_TUNNEL="$export_file" WG_REPLAY_WORK="$tmp" \
      cargo test --locked --features test-hooks --test replay_tunnel -- --nocapture 2>&1 | tee "$tmp/replay-tunnel.log"
    test "${PIPESTATUS[0]}" = 0
  )
  grep -q '^replay_tunnel: .* cases replayed with the Rust test client' "$tmp/replay-tunnel.log" \
    || { echo "::error::tests/replay_tunnel.rs didn't replay this run's export"; exit 1; }
}

# saturation (final review C-I5): tests/saturation.rs with SAT_MODE=all, the
# three roles at once past their bounds (PORTING "Memory governor (Task M)").
# The test binary is built (release + debug assertions, static musl) in the
# pinned builder image of wg/Dockerfile, into a throwaway volume; the server
# runs alone in `--network none --memory 128m --memory-swap 128m`, the load
# in a second container on its network namespace (its memory is its own
# cgroup's). Passes only when the server's test passed (it asserts
# memory.events oom_kill 0 itself: an OOM kill is exit 137 or that
# assertion), its printed memory.events says oom_kill 0 and the load
# passed. Both containers --rm; the server's log is followed into a file.
# CARGO_NET_OFFLINE passes through (a local run without the network).
SAT_TAG="wg-sat-$$"
SAT_LOGS=""
sat_down() {
  docker rm -f "$SAT_TAG" >/dev/null 2>&1 || true
  if [ -n "$SAT_LOGS" ]; then kill "$SAT_LOGS" 2>/dev/null || true; fi
  docker volume rm "$SAT_TAG-target" "$SAT_TAG-x" >/dev/null 2>&1 || true
}

saturation() {
  local image bin code
  image="$(sed -n 's/^FROM --platform=\$BUILDPLATFORM \([^ ]*\) AS builder$/\1/p' wg/Dockerfile)"
  [ -n "$image" ] || { echo "::error::no builder image in wg/Dockerfile"; exit 1; }
  trap sat_down EXIT
  docker volume create "$SAT_TAG-target" >/dev/null
  docker volume create "$SAT_TAG-x" >/dev/null
  if ! docker run --rm -v "$ROOT/wg:/src:ro" -v "$SAT_TAG-target:/target" \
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
  local waiter=$!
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

case "${1:-}" in
  build) build ;;
  run) run ;;
  saturation) saturation ;;
  *) echo "usage: wg-replay.sh build|run|saturation" >&2; exit 2 ;;
esac
