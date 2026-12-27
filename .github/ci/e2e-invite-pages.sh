#!/usr/bin/env bash
# ci.yml job e2e, step "Invite pages (WebKit chain + matrix)": plan 10c
# Task 5, after the re-invite step (which runs today's Chromium full flow,
# unchanged). Two more tests/e2e/e2e_invite.py runs, each on a fresh link of
# its own throwaway LLDAP person (created like e2e-spare / e2e-lost, by
# lldap-create-person.sh: the password from .env and the token masked):
#   - e2e-webkit: --engine webkit, the form-action redirect chain (the link
#     page, #invite-continue, Keycloak's passkey registration on auth.<d>;
#     no CSP / form-action console message). The link is used up there.
#   - e2e-pages: --pages, the invite page matrix (Chromium + WebKit, 390 and
#     1440 px, dark and light: the landing by GET only and an unknown
#     token's 404), screenshots to $E2E_ARTIFACTS/pages/. That link is
#     never POSTed, so it stays unused (and expires).
# The links go to the script as argv through $(...) and are never printed
# (e2e_invite.py scrubs every line it prints and fails on a token in its
# output). Run from the workspace root.
set -euo pipefail
for u in e2e-webkit e2e-pages; do bash .github/ci/lldap-create-person.sh "$u"; done
export NODE_EXTRA_CA_CERTS="$PWD/certs/ca-chain.crt"
# WebKit doesn't read Chromium's NSS database (where the job trusts core's
# CA): it ignores certificate errors instead (the local CI stack only);
# every Chromium context of --pages keeps verifying (e2e_gate_pages.py's
# rule).
export E2E_IGNORE_HTTPS_ERRORS=1
/tmp/e2e-venv/bin/python tests/e2e/e2e_invite.py "$(./portcullis invite e2e-webkit --json | jq -r .url)" https://portcullis.local/ \
  --engine webkit
/tmp/e2e-venv/bin/python tests/e2e/e2e_invite.py "$(./portcullis invite e2e-pages --json | jq -r .url)" https://portcullis.local/ \
  --pages
