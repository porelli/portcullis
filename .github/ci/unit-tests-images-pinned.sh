#!/usr/bin/env bash
# ci.yml job unit-tests, step "every image is pinned tag@sha256 (all compose files, all profiles, CLI, workflows)".
# Moved out of ci.yml (GitHub refuses a workflow file over 500 KB);
# the step runs it from the workspace root with GitHub's default shell
# behaviour (bash -e).
set -e
# The env file from the previous step makes every compose file render.
bad=0
for files in "docker-compose.yml" "docker-compose.yml -f docker-compose.apps.yml" "docker-compose.test.yml"; do
  # shellcheck disable=SC2086
  docker compose -f $files --profile '*' config --format json \
    | jq -r '.services | to_entries[] | select(.value.build == null) | "\(.key)\t\(.value.image // "")"'
done | sort -u > /tmp/images
while IFS=$'\t' read -r svc img; do
  # The Hub and Keycloak come from HUB_IMAGE / KEYCLOAK_IMAGE (edge on
  # main; release.yml requires a pinned release of each).
  case "$svc" in hub|keycloak) continue ;; esac
  # dns-tool runs the locally built domains image (no build of its own).
  [ "$svc:$img" != dns-tool:portcullis-domains ] || continue
  [ "$svc:$img" != mail-cert:portcullis-domains ] || continue
  [[ "$img" =~ ^[^@[:space:]]+:[^@[:space:]]+@sha256:[0-9a-f]{64}$ ]] || { echo "UNPINNED: $svc → $img"; bad=1; }
done < /tmp/images
for df in enroll/Dockerfile group-gate/Dockerfile pyhelper/Dockerfile domains/Dockerfile mcp-gate/Dockerfile mcp-gate/Go.Dockerfile mcp-gate/Dockerfile.rust wg/Dockerfile forwarder/Dockerfile mailctl/Dockerfile tests/e2e/mail-fake/Dockerfile; do
  if grep -E '^FROM ' "$df" | grep -v '@sha256:' | grep -vx 'FROM scratch'; then echo "UNPINNED base image in $df"; bad=1; fi
done
# One Go builder (tag and digest) for every locally built Go service.
# mcp-gate/Dockerfile stays Go (compose builds it) until the Rust cut-over
# (mcp-gate-rust plan Task 23), which drops it here; Go.Dockerfile (CI and
# the harness) stays until the Go code goes (Task 26).
GO_DFS="domains/Dockerfile mcp-gate/Dockerfile mcp-gate/Go.Dockerfile wg/Dockerfile mailctl/Dockerfile tests/e2e/mail-fake/Dockerfile"
# shellcheck disable=SC2086  # a list of paths
if [ "$(grep -hE '^FROM docker.io/library/golang:' $GO_DFS | awk '{print $2}' | sort -u | wc -l | tr -d ' ')" != 1 ]; then
  # shellcheck disable=SC2086
  echo "The Go Dockerfiles pin different golang builders:"; grep -nE '^FROM docker.io/library/golang:' $GO_DFS; bad=1
fi
# One Rust builder (tag and digest) for every Rust Dockerfile (group-gate/Dockerfile, forwarder/Dockerfile, enroll/Dockerfile, mcp-gate/Dockerfile.rust, later wg/Dockerfile.rust).
RUST_DFS="group-gate/Dockerfile forwarder/Dockerfile enroll/Dockerfile mcp-gate/Dockerfile.rust"
# shellcheck disable=SC2086  # a list of paths
if [ "$(grep -hE '^FROM (--platform=[^ ]+ )?docker.io/library/rust:' $RUST_DFS | grep -oE 'docker.io/library/rust:[^ ]+' | sort -u | wc -l | tr -d ' ')" != 1 ]; then
  # shellcheck disable=SC2086
  echo "The Rust Dockerfiles pin different rust builders:"; grep -nE '^FROM (--platform=[^ ]+ )?docker.io/library/rust:' $RUST_DFS; bad=1
fi
# Fully qualified registry names (docker.io/library/…, docker.io/<org>/…):
# podman build / pull never depend on registries.conf short-name
# resolution (rootless Podman). Local images (portcullis-*) and the
# HUB_IMAGE / KEYCLOAK_IMAGE defaults are exempt.
UNQ="$(tests/lint_images.sh)" || true
[ -z "$UNQ" ] || { echo "UNQUALIFIED image names (use docker.io/library/… or <registry>/…):"; echo "$UNQ"; bad=1; }
# The e2e venvs' cryptography deps: exact pins with hashes,
# installed with --require-hashes.
# shellcheck disable=SC2043  # one file today; the loop takes more
for req in tests/e2e/requirements-signin.txt; do
  if grep -vE '^\s*(#|$|--hash=sha256:[0-9a-f]{64})' "$req" | grep -vE '^[A-Za-z0-9._-]+==[^ ]+( ;.*)? \\$'; then
    echo "$req: not an exact pin with hashes"; bad=1
  fi
done
# Images the CLI runs itself (PORTCULLIS_HELPER_IMAGE, BACKUP_RESTIC_IMAGE, ...).
if grep -nE '^[A-Z_]+_IMAGE="' scripts/lib/*.sh | grep -v '@sha256:[0-9a-f]\{64\}"'; then echo "UNPINNED image constant in scripts/lib"; bad=1; fi
# Inline compose snippets and docker run images in the workflows.
if grep -nE '^\s+image: ' .github/workflows/*.yml .github/ci/*.sh | grep -v '@sha256:'; then echo "UNPINNED image in a workflow"; bad=1; fi
if grep -nE '(ALPINE|_IMG|IMAGE): [a-z]' .github/workflows/*.yml .github/ci/*.sh | grep -v '@sha256:'; then echo "UNPINNED image variable in a workflow"; bad=1; fi
# The CI-only app templates (job e2e-instances).
# (Local CI builds — portcullis-mail-fake:ci — are exempt.)
if grep -nE '^\s+image: ' tests/e2e/apps/*/compose.yml | grep -v '@sha256:' | grep -vE 'image: portcullis-[a-z-]+:ci$'; then echo "UNPINNED image in a CI template"; bad=1; fi
# Actions by full commit SHA.
if grep -nE '^\s+(- )?uses: ' .github/workflows/*.yml .github/actions/*/action.yml | grep -vE 'uses: (\./|[^@]+@[0-9a-f]{40} # v[0-9]+\.[0-9]+\.[0-9]+$)'; then echo "Action not pinned by commit SHA (# vX.Y.Z)"; bad=1; fi
[ "$bad" = 0 ] || exit 1
echo "PASS: $(wc -l < /tmp/images) compose images, CLI images and actions are pinned"
