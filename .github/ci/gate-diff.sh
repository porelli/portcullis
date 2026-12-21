#!/usr/bin/env bash
# ci.yml job gate-diff, step "Oracle vectors, the harness self-test and the
# differential run (in the Python gate's image)": gate-rust's binary (at
# /tmp/gate-rust/group-gate, out of its image) against the Python gate kept
# as the oracle (tests/gate_diff/python/group-gate.py, ruling R13), in that
# gate's pinned Python image (tests/gate_diff/python/Dockerfile's FROM) with
# its hashed requirements: oracle.py --check (the vectors regenerate byte
# for byte), the harness's self-test, then the run (seed GATE_DIFF_SEED,
# 5000 requests at most within 300 s). The report goes to gate-diff-report/,
# with the run's export (diff_fixed.json: group-gate/tests/diff_fixed.rs's
# input, plan Task 20).
# As the runner's user, not root: root reads the fixtures' mode-0 files.
# Run from the workspace root.
set -euo pipefail

df=tests/gate_diff/python/Dockerfile
img="$(sed -n 's/^FROM //p' "$df")"
case "$img" in *@sha256:*) ;; *) echo "::error::$df's FROM is not pinned by digest: $img"; exit 1 ;; esac
: "${GATE_DIFF_SEED:?}"
chmod 0755 /tmp/gate-rust/group-gate
mkdir -p gate-diff-report
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e GATE_DIFF_SEED -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$PWD:/w" -v /tmp/gate-rust:/gate-rust:ro -w /w "$img" sh -euc '
    python3 -m venv /tmp/gg-venv
    /tmp/gg-venv/bin/pip install --quiet --disable-pip-version-check --no-cache-dir \
      --require-hashes --only-binary=:all: -r tests/gate_diff/python/requirements.txt
    echo "::group::oracle.py --check"
    /tmp/gg-venv/bin/python tests/gate_diff/oracle.py --check
    echo "::endgroup::"
    echo "::group::harness self-test"
    GATE_PY_INTERP=/tmp/gg-venv/bin/python /tmp/gg-venv/bin/python -I tests/gate_diff/test_harness.py
    echo "::endgroup::"
    /tmp/gg-venv/bin/python -I tests/gate_diff/run.py --rust /gate-rust/group-gate \
      --python /tmp/gg-venv/bin/python --python-gate tests/gate_diff/python/group-gate.py \
      --seed "$GATE_DIFF_SEED" --cap 5000 --budget 300 --min-per-phase 10 --report-dir gate-diff-report \
      --export gate-diff-report/diff_fixed.json'
