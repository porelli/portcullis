#!/usr/bin/env bash
# ci.yml job e2e-podman, step "Podman phase — template sources, /srv/e2e-pod, init --runtime podman".
# Moved out of ci.yml byte for byte (its size cap, tests/lint_ci_size.sh);
# the step runs it from the workspace root with GitHub's default shell
# behaviour: `bash -e {0}`, no pipefail (the step has no `shell:`).
set -e
set -o pipefail
# shellcheck source=/dev/null
source "$RUNNER_TEMP/podlib.sh"
# The Hub's only template source: echo, folder-writer and scrutiny
# as a local source (path, no URL), seeded before the first start.
docker volume create --label com.docker.compose.project=portcullis --label com.docker.compose.volume=hub_data portcullis_hub_data >/dev/null
docker run --rm -v portcullis_hub_data:/data -v "$PWD/tests/e2e/apps:/src:ro" -v "$RUNNER_TEMP/templates:/tpl:ro" "$ALPINE" sh -c '
  mkdir -p /data/repos/ci &&
  cp -r /tpl/scrutiny /src/echo /src/folder-writer /data/repos/ci/ &&
  printf "sources:\n  - name: ci\n    url: \"\"\n    path: /data/repos/ci\n" > /data/state.yaml &&
  chown -R 10001:10001 /data && chmod 600 /data/state.yaml'
# The fixer's tree: operator-owned, with one host-root child.
fs="$(findmnt -no FSTYPE --target /srv)"; [ "$fs" = ext4 ] || { echo "FAIL: /srv is $fs, not ext4"; exit 1; }
me="$(id -un)"
sudo rm -rf "$E2E_POD"
sudo install -d -o "$me" -g "$me" -m 0750 "$E2E_POD" "$E2E_POD/ok" "$E2E_POD/rooted"
for f in 1 2 3; do echo "pod $f" > "$E2E_POD/ok/file-$f.txt"; echo "rooted $f" > "$E2E_POD/rooted/file-$f.txt"; done
sudo install -d -o root -g root -m 0755 "$E2E_POD/rooted/root-owned"
./portcullis init --runtime podman --non-interactive --domain portcullis.local \
  --email ci@portcullis.local --dns-provider none --no-config-repo 2>&1 | redact
if ! grep -qx 'CONTAINER_RUNTIME=podman' .env || ! grep -qx "PORTCULLIS_ENGINE_SOCKET=$XDG_RUNTIME_DIR/podman/podman.sock" .env; then
  echo "FAIL: .env lacks CONTAINER_RUNTIME=podman / the rootless socket"; grep -E '^(CONTAINER_RUNTIME|PORTCULLIS_ENGINE_SOCKET)=' .env; exit 1
fi
status_wait 240
jq -c '.runtime' /tmp/status.json | tee -a "$GITHUB_STEP_SUMMARY"
# The SELinux overlay's layout is in use (getenforce stub): the CLI's
# COMPOSE_FILE has it, the Hub's /project is a tmpfs, the map file
# bound into it, the proxies carry label=disable.
[ "$(getenforce)" = Enforcing ] || { echo "FAIL: the getenforce stub isn't on PATH"; exit 1; }
CF="$(bash -c 'source scripts/lib/common.sh; env_load; runtime_export; printf "%s" "$COMPOSE_FILE"')"
case "$CF" in *docker-compose.podman.yml*docker-compose.podman-selinux.yml*) ;; *) echo "FAIL: the CLI's COMPOSE_FILE lacks the podman overlays: $CF"; exit 1 ;; esac
# Podman's inspect lists no tmpfs under Mounts: the mount table of
# the Hub's own process is the evidence (/project a tmpfs, no bind of
# the checkout; the map file bound into it).
HUB_CID="$(docker compose ps -q hub)"
docker inspect -f '{{json .Mounts}}' "$HUB_CID" | jq -e --arg p "$PWD" '
    (map(select(.Destination == "/project")) | length == 0)
    and (map(select(.Source == $p)) | length == 0)
    and (map(select(.Destination == "/project/group-gate/group-gate-map.conf")) | length == 1)
    and (map(select(.Destination == "/project/monitoring/textfile")) | length == 1)' >/dev/null \
  || { echo "FAIL: the Hub's mounts aren't the overlay's (no checkout bind, the map file and monitoring/textfile bound)"; docker inspect -f '{{json .Mounts}}' "$HUB_CID"; exit 1; }
HUB_PID="$(docker inspect -f '{{.State.Pid}}' "$HUB_CID")"
podman unshare awk '$5 == "/project" { for (i = 7; i <= NF; i++) if ($i == "-") { print $(i + 1); exit } }' "/proc/$HUB_PID/mountinfo" | grep -x tmpfs >/dev/null \
  || { echo "FAIL: the Hub's /project is not a tmpfs:"; podman unshare grep ' /project' "/proc/$HUB_PID/mountinfo"; exit 1; }
for p in socket-proxy-traefik socket-proxy-hub; do
  docker inspect -f '{{json .HostConfig.SecurityOpt}}' "$(docker compose ps -q "$p")" | jq -e 'any(.[]?; test("^label[=:]disable$"))' >/dev/null \
    || { echo "FAIL: $p has no label=disable"; exit 1; }
done
echo "PASS: the SELinux overlay's layout runs (Hub /project tmpfs + map bind, label=disable on the proxies)"
# Local images keep their Dockerfile HEALTHCHECK (podman build
# --format docker: the OCI format drops it), and every core
# container with a healthcheck (compose or image) reports a health.
for df in */Dockerfile; do
  grep -q '^HEALTHCHECK' "$df" || continue
  img="portcullis-${df%%/*}"
  podman image inspect "$img" | jq -e '.[0] | (.Healthcheck // .Config.Healthcheck // null) | .Test | length > 0' >/dev/null \
    || { echo "FAIL: $img has no Healthcheck (built in OCI format?)"; podman image inspect "$img" | jq '.[0] | {Healthcheck, Config}'; exit 1; }
  echo "  $img keeps its HEALTHCHECK"
done
for cid in $(docker compose ps -q); do
  read -r name hc st < <(docker inspect -f '{{.Name}} {{if .Config.Healthcheck}}{{len .Config.Healthcheck.Test}}{{else}}0{{end}} {{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}}' "$cid")
  [ "$hc" = 0 ] || [ "$st" != - ] || { echo "FAIL: ${name#/} has a healthcheck but reports no health"; exit 1; }
done
echo "PASS: local images keep their HEALTHCHECK; every core container with a healthcheck reports a health"
echo "PASS: init --runtime podman; status clean (runtime podman, ports ≥ $(jq .runtime.port_start /tmp/status.json))"
