#!/usr/bin/env bash
# ci.yml job e2e, step "Gate page matrix": tests/e2e/e2e_gate_pages.py
# (plan 10a Task 7) on the job's stack, after the browser login tests and
# the re-invite step. Every group-gate page the job reaches (the portal as
# admin and as a person, step-up, Access Denied, the sign-out confirmation,
# the signed-out page) in Chromium and WebKit (installed by the job's
# Playwright step), at 390 and 1440 px, dark and light; the screenshots go
# to $E2E_ARTIFACTS/pages/. Setup links are minted by the script itself
# (./portcullis invite, masked). Moved out of ci.yml (its size cap); run
# from the workspace root.
set -euo pipefail
export E2E_USER=e2e
# WebKit doesn't read Chromium's NSS database (where the job trusts core's
# CA): the switch for the WebKit matrix contexts only, which ignore
# certificate errors instead (the local CI stack only). Every Chromium
# context (the sign-ins and the matrix) keeps verifying.
export E2E_IGNORE_HTTPS_ERRORS=1
NODE_EXTRA_CA_CERTS="$PWD/certs/ca-chain.crt" /tmp/e2e-venv/bin/python tests/e2e/e2e_gate_pages.py
