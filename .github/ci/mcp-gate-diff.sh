#!/usr/bin/env bash
# ci.yml jobs mcp-gate-diff-images / mcp-gate-diff (the groups) /
# mcp-gate-diff-perf (`run perf`) / mcp-gate-diff-merge:
# the mcp-gate Rust port's live differential harness (tests/mcp_gate_diff,
# spec "3. The live differential harness", proof bar B), while the Go gate
# exists. Run from the workspace root.
#
#   mcp-gate-diff.sh images         the harness self-test (fake gates, no
#                                   Docker), then both images built
#                                   (mcp-gate/Go.Dockerfile = the frozen Go
#                                   gate, mcp-gate/Dockerfile = the Rust
#                                   one compose ships) and saved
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
# Built by `images`, shipped with the images: the SDK-flow scenarios.
MCPCLIENT="$RUNNER_TEMP/mcpclient"
OUT=mcp-gate-diff-out
export PYTHONDONTWRITEBYTECODE=1
export TMPDIR="$RUNNER_TEMP/mcp-gate-diff-tmp"
mkdir -p "$TMPDIR"

CONSOLE="$RUNNER_TEMP/mcp-gate-diff-console.log"

# The CI output (as the mcp-gate-rust job): no fixture secret, bearer
# token, age identity or sign-in cookie in what a command printed. Only
# line numbers are shown, never a matching line.
no_markers() {
  if grep -qE 'RDSECRET|eyJ|AGE-SECRET-KEY|_oauth2_proxy' "$CONSOLE"; then
    echo "::error::secret markers in the mcp-gate-diff output, at lines:"
    grep -nE 'RDSECRET|eyJ|AGE-SECRET-KEY|_oauth2_proxy' "$CONSOLE" | cut -d: -f1 | head -50
    return 1
  fi
}

# Runs "$@" with its output on the console and in $CONSOLE, then the scan;
# the command's own failure wins.
scanned() {
  local rc=0
  "$@" 2>&1 | tee "$CONSOLE" || rc=$?
  no_markers || rc=1
  return "$rc"
}

# tests/e2e/mcpclient's checks and the binary the SDK-flow scenarios drive
# (its tests print what they send: scanned too). Chained with &&: under
# scanned's `||` bash ignores set -e.
mcpclient_build() (
  cd tests/e2e/mcpclient &&
    go mod verify &&
    go vet ./... &&
    go test ./... &&
    CGO_ENABLED=0 go build -trimpath -o "$MCPCLIENT" .
)

case "${1:-}" in
  images)
    echo "::group::harness self-test (fake gates)"
    scanned python3 -I tests/mcp_gate_diff/test_harness.py
    echo "::endgroup::"
    echo "::group::tests/e2e/mcpclient (go-sdk pinned in go.mod / go.sum)"
    scanned mcpclient_build
    echo "::endgroup::"
    DOCKER_BUILDKIT=1 docker build -f mcp-gate/Go.Dockerfile -t "$GO_IMG" mcp-gate
    DOCKER_BUILDKIT=1 docker build -f mcp-gate/Dockerfile -t "$RUST_IMG" mcp-gate
    docker save -o "$TAR" "$GO_IMG" "$RUST_IMG"
    ;;
  run)
    group="${2:?usage: mcp-gate-diff.sh run <group>}"
    : "${MCP_GATE_DIFF_SEED:?}"
    docker load -i "$TAR"
    chmod 0755 "$MCPCLIENT"  # artifacts drop the mode
    export MCP_GATE_DIFF_MCPCLIENT="$MCPCLIENT"
    mkdir -p "$OUT"
    if [ "$group" = perf ]; then
      scanned python3 -I tests/mcp_gate_diff/perf.py --go "$GO_IMG" --rust "$RUST_IMG" --report "$OUT/perf.json"
    else
      scanned python3 -I tests/mcp_gate_diff/run.py --mode container --go "$GO_IMG" --rust "$RUST_IMG" \
        --group "$group" --seed "$MCP_GATE_DIFF_SEED" \
        --report "$OUT/report-$group.json" --export "$OUT/export-$group.json"
    fi
    ;;
  merge)
    dir="${2:?usage: mcp-gate-diff.sh merge <dir>}"
    mapfile -t reports < <(find "$dir" -name 'report-*.json' | sort)
    [ "${#reports[@]}" -gt 0 ] || { echo "::error::no mcp-gate-diff report found under $dir"; exit 1; }
    # The perf job's report is required: a missing one fails the merge.
    perf="$(find "$dir" -name perf.json | sort | head -n 1)"
    # Every group's export merged into one (written only on a pass).
    exports=()
    while IFS= read -r f; do exports+=(--export-file "$f"); done < <(find "$dir" -name 'export-*.json' | sort)
    mkdir -p "$OUT"
    scanned python3 -I tests/mcp_gate_diff/run.py --merge --report "$OUT/report.json" --perf "${perf:-$dir/perf.json}" \
      --export "$OUT/export.json" "${exports[@]}" "${reports[@]}"
    ;;
  *)
    echo "usage: mcp-gate-diff.sh images | run <group> | merge <dir>" >&2
    exit 2
    ;;
esac
