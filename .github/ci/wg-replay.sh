#!/usr/bin/env bash
#
# wg-replay.sh build|run — CI job wg-replay (the protocol replay and the
# performance floor while the Go wg exists; plan 2026-12-23-rust-wg Task 20,
# tests/wg_replay/), two steps so each timeout covers its own work:
#
#   build  the images of both wg builds (wg/Dockerfile.go: the harness-only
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
  DOCKER_BUILDKIT=1 docker build -q -f wg/Dockerfile.go -t "$GO_IMAGE" wg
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

case "${1:-}" in
  build) build ;;
  run) run ;;
  *) echo "usage: wg-replay.sh build|run" >&2; exit 2 ;;
esac
