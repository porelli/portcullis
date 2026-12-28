#!/usr/bin/env bash
# ci.yml jobs mcp-gate-diff-images / mcp-gate-diff / mcp-gate-diff-merge:
# the mcp-gate Rust port's live differential harness (tests/mcp_gate_diff,
# spec "3. The live differential harness", proof bar B), while the Go gate
# exists. Run from the workspace root.
#
#   mcp-gate-diff.sh images         the harness self-test (fake gates, no
#                                   Docker), then both images built
#                                   (mcp-gate/Go.Dockerfile = the frozen Go
#                                   gate, mcp-gate/Dockerfile.rust) and saved
#                                   to $RUNNER_TEMP/mcp-gate-diff-images.tar
#   mcp-gate-diff.sh run <group>    the images loaded; run.py --mode container
#                                   on one scenario group (or perf.py for
#                                   `perf`), seed MCP_GATE_DIFF_SEED; the
#                                   report and the export into
#                                   mcp-gate-diff-out/
#   mcp-gate-diff.sh merge <dir>    every group's report merged: one verdict
#
# The harness binds its fakes on the docker bridge's gateway address
# (8080, 8000, 8890) and publishes each gate's port on 127.0.0.1 only:
# nothing on the runner's :80 / :443. Reports and exports hold digests and
# placeholders, never a secret (both are secret-scanned before writing).
set -euo pipefail

GO_IMG=mcp-gate-diff-go:ci
RUST_IMG=mcp-gate-diff-rust:ci
TAR="${RUNNER_TEMP:?}/mcp-gate-diff-images.tar"
OUT=mcp-gate-diff-out
export PYTHONDONTWRITEBYTECODE=1
export TMPDIR="$RUNNER_TEMP/mcp-gate-diff-tmp"
mkdir -p "$TMPDIR"

case "${1:-}" in
  images)
    echo "::group::harness self-test (fake gates)"
    python3 -I tests/mcp_gate_diff/test_harness.py
    echo "::endgroup::"
    DOCKER_BUILDKIT=1 docker build -f mcp-gate/Go.Dockerfile -t "$GO_IMG" mcp-gate
    DOCKER_BUILDKIT=1 docker build -f mcp-gate/Dockerfile.rust -t "$RUST_IMG" mcp-gate
    docker save -o "$TAR" "$GO_IMG" "$RUST_IMG"
    ;;
  run)
    group="${2:?usage: mcp-gate-diff.sh run <group>}"
    : "${MCP_GATE_DIFF_SEED:?}"
    docker load -i "$TAR"
    mkdir -p "$OUT"
    if [ "$group" = perf ]; then
      python3 -I tests/mcp_gate_diff/perf.py --go "$GO_IMG" --rust "$RUST_IMG" --report "$OUT/perf.json"
    else
      python3 -I tests/mcp_gate_diff/run.py --mode container --go "$GO_IMG" --rust "$RUST_IMG" \
        --group "$group" --seed "$MCP_GATE_DIFF_SEED" \
        --report "$OUT/report-$group.json" --export "$OUT/export-$group.json"
    fi
    ;;
  merge)
    dir="${2:?usage: mcp-gate-diff.sh merge <dir>}"
    mapfile -t reports < <(find "$dir" -name 'report-*.json' | sort)
    [ "${#reports[@]}" -gt 0 ] || { echo "::error::no mcp-gate-diff report found under $dir"; exit 1; }
    mkdir -p "$OUT"
    python3 -I tests/mcp_gate_diff/run.py --merge --report "$OUT/report.json" "${reports[@]}"
    ;;
  *)
    echo "usage: mcp-gate-diff.sh images | run <group> | merge <dir>" >&2
    exit 2
    ;;
esac
