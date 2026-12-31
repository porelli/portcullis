#!/usr/bin/env bash
# dockerhub-mirror.sh — the runner's Docker pulls docker.io images through
# Google's public Docker Hub cache mirror.gcr.io first (flaky-tests B: the
# runners' shared address hits Docker Hub's unauthenticated pull limit,
# `toomanyrequests: You have reached your unauthenticated pull rate limit`,
# and its 502s). There is no Docker Hub credential in this repo, so there
# is no login. The engine falls back to Docker Hub itself when the mirror
# fails or lacks an image. Every image is pinned by digest and the engine
# checks the content against it, so the mirror can't change what runs.
# Every pull through the daemon goes this way: compose, `docker pull`,
# `docker build`, the Hub's pulls through its socket proxy, k3d's.
# GitHub-hosted runners only (the builder and EC2 runners keep their own
# config). Run before any container starts: it restarts dockerd. Merges
# into daemon.json (e2e-fxa-dns.sh adds "dns" later the same way).
set -euo pipefail
MIRROR=https://mirror.gcr.io
if [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  echo "Docker Hub mirror: not a GitHub-hosted runner, left alone"; exit 0
fi
if ! systemctl is-active --quiet docker 2>/dev/null; then
  echo "Docker Hub mirror: no running dockerd, left alone"; exit 0
fi
cur="$(sudo cat /etc/docker/daemon.json 2>/dev/null || true)"
new="$(jq --arg m "$MIRROR" '.["registry-mirrors"] = (((.["registry-mirrors"] // []) + [$m]) | unique)' <<<"${cur:-{\}}")"
if [ "$(jq -S . <<<"${cur:-{\}}")" != "$(jq -S . <<<"$new")" ]; then
  printf '%s\n' "$new" | sudo tee /etc/docker/daemon.json.new >/dev/null
  sudo mv /etc/docker/daemon.json.new /etc/docker/daemon.json
  sudo systemctl restart docker
fi
for i in $(seq 1 30); do
  docker info >/dev/null 2>&1 && break
  [ "$i" = 30 ] && { echo "::error::dockerd didn't come back after adding the Docker Hub mirror"; exit 1; }
  sleep 1
done
echo "Docker Hub mirror: $(docker info --format '{{json .RegistryConfig.Mirrors}}')"
