#!/usr/bin/env bash
# ci.yml job e2e-signin, step "Keycloak page matrix": tests/e2e/e2e_keycloak_pages.py
# (plan 10b Task 6) on the job's stack, after the sign-in scenarios and the
# authenticator codes. Every Keycloak page of the portcullis theme in
# Chromium and WebKit (installed by the job's Playwright step), at 390 and
# 1440 px, dark and light; the screenshots go to e2e-artifacts/signin-screens/
# (the job's always() upload), never one of the authenticator-app setup page.
# Moved out of ci.yml (its size cap); run from the workspace root.
set -euo pipefail
E2E_HUB_SECRET="$(grep '^HUB_PROXY_SECRET=' .env | cut -d= -f2-)"; echo "::add-mask::$E2E_HUB_SECRET"
export E2E_HUB_SECRET
export E2E_FIXTURE=/tmp/signin-fixture/extra-authenticators.json
export E2E_PAT_PASSWORD_FILE=/tmp/e2e-secrets/pat.password
# WebKit doesn't read Chromium's NSS database (where the job trusts core's
# CA); the matrix's contexts ignore certificate errors instead (the local
# CI stack only).
export E2E_IGNORE_HTTPS_ERRORS=1
NODE_EXTRA_CA_CERTS="$PWD/certs/ca-chain.crt" /tmp/e2e-venv/bin/python tests/e2e/e2e_keycloak_pages.py
