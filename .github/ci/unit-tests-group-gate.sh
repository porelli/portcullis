#!/usr/bin/env bash
# ci.yml job unit-tests, step "group-gate unit tests (in the Python gate's
# image)": tests/test_group_gate.py against the Python gate kept as the Rust
# gate's oracle (tests/gate_diff/python/, ruling R13), with the interpreter
# the Python gate shipped on — tests/gate_diff/python/Dockerfile's FROM,
# pinned by digest — and its pinned, hashed requirements. group-gate.py's
# behaviour depends on the Python version (Task 15 fix 1, C1: CPython
# 3.15.2's int() / fromisoformat / JSON nesting limit differ from 3.15.3's),
# so the suite runs where the oracle vectors and the gate-diff job run,
# never on the runner's python3. As the runner's user (not root: root reads
# the fixtures' mode-0 files). Run from the workspace root.
set -euo pipefail

df=tests/gate_diff/python/Dockerfile
img="$(sed -n 's/^FROM //p' "$df")"
case "$img" in
  *@sha256:*) ;;
  *) echo "::error::$df's FROM is not pinned by digest: $img"; exit 1 ;;
esac
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$PWD:/w" -w /w "$img" sh -euc '
    python3 -VV
    python3 -m venv /tmp/gg-venv
    /tmp/gg-venv/bin/pip install --quiet --disable-pip-version-check --no-cache-dir \
      --require-hashes --only-binary=:all: -r tests/gate_diff/python/requirements.txt
    /tmp/gg-venv/bin/python tests/test_group_gate.py'
