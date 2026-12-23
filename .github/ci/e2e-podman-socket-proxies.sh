#!/usr/bin/env bash
# ci.yml job e2e-podman, step "The socket proxies on the Podman API (libpod and /build denied)".
# Moved out of ci.yml byte for byte (its size cap, tests/lint_ci_size.sh);
# the step runs it from the workspace root with GitHub's default shell
# behaviour: `bash -e {0}`, no pipefail (the step has no `shell:`).
set -e
tp() { docker compose exec -T traefik wget -q -O /dev/null -S "$@" 2>&1 | grep -o 'HTTP/[0-9.]* [0-9]*' | tail -n1 | cut -d' ' -f2; }
[ "$(tp http://socket-proxy-traefik:2375/version)" = 200 ] || { echo "FAIL: traefik proxy /version"; exit 1; }
[ "$(tp http://socket-proxy-traefik:2375/containers/json)" = 200 ] || { echo "FAIL: traefik proxy /containers/json"; exit 1; }
for denied in /images/json /info /volumes /secrets /swarm /system/df /libpod/info /libpod/play/kube /v5.0.0/libpod/containers/json /build; do
  [ "$(tp "http://socket-proxy-traefik:2375$denied")" = 403 ] || { echo "FAIL: traefik proxy allowed $denied"; exit 1; }
done
[ "$(tp --post-data='{}' --header 'Content-Type: application/json' http://socket-proxy-traefik:2375/containers/create)" = 403 ] \
  || { echo "FAIL: traefik proxy allowed a POST"; exit 1; }
# Traversal / encoded paths into libpod (Podman's router isn't
# dockerd's): never a 2xx through the proxy (a 403, or a redirect
# the proxy then denies).
for odd in "/containers/../libpod/info" "/containers/%2e%2e/libpod/info" "/containers%2F..%2Flibpod%2Finfo" "/v1.41/build" "/v5.0.0/libpod/info"; do
  c="$(tp "http://socket-proxy-traefik:2375$odd")"
  case "$c" in 2*) echo "FAIL: traefik proxy answered $c for $odd"; exit 1 ;; esac
done
echo "PASS: socket-proxy-traefik is read-only and minimal (libpod and /build denied)"
NET="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$(docker compose ps -q socket-proxy-hub)")"
mkdir -p /tmp/hubproj && cat > /tmp/hubproj/compose.yml <<'YML'
services:
  web:
    image: docker.io/traefik/whoami:v1.12.0@sha256:c4717a8d1f0134a7444e24f881160e033991f23027c6c5a9a3f8fd22e70d1d44
    volumes: [data:/data]
    networks: [portcullis-proxy, default]
volumes:
  data:
networks:
  portcullis-proxy:
    external: true
YML
dcli() { docker run --rm --network "$NET" -e DOCKER_HOST=tcp://socket-proxy-hub:2375 -v /tmp/hubproj:/p:ro -w /p \
           docker.io/library/docker:29.9.2-cli@sha256:5e6baf67325a79f64ed3bed6863954d5e05d0f3d4e57cbdb14809346814bbfdb "$@"; }
dcli docker compose -p ci-hubproxy up -d --pull missing || { docker compose logs --tail=30 socket-proxy-hub; echo "FAIL: compose up through socket-proxy-hub"; exit 1; }
dcli docker compose -p ci-hubproxy ps --format json | grep '"State":"running"' >/dev/null || { echo "FAIL: compose ps"; exit 1; }
dcli docker compose -p ci-hubproxy logs web >/dev/null || { echo "FAIL: compose logs"; exit 1; }
dcli docker compose -p ci-hubproxy restart web || { echo "FAIL: compose restart"; exit 1; }
.github/ci/usage-proxy-asserts.sh "$NET" "$(dcli docker compose -p ci-hubproxy ps -q web)" podman
dcli docker compose -p ci-hubproxy down -v || { echo "FAIL: compose down -v"; exit 1; }
for denied in "docker swarm init" "docker system df" "docker plugin ls" "docker secret ls" "docker node ls"; do
  # shellcheck disable=SC2086
  if dcli $denied >/dev/null 2>&1; then echo "FAIL: socket-proxy-hub allowed: $denied"; exit 1; fi
done
hp() { docker run --rm --network "$NET" --entrypoint wget \
         docker.io/library/docker:29.9.2-cli@sha256:5e6baf67325a79f64ed3bed6863954d5e05d0f3d4e57cbdb14809346814bbfdb \
         -q -O /dev/null -S "$@" 2>&1 | grep -o 'HTTP/[0-9.]* [0-9]*' | tail -n1 | cut -d' ' -f2; }
for odd in "/containers/../libpod/info" "/containers/%2e%2e/libpod/info" "/containers%2F..%2Flibpod%2Finfo" "/v1.41/build" "/v5.0.0/libpod/info"; do
  c="$(hp "http://socket-proxy-hub:2375$odd")"
  case "$c" in 2*) echo "FAIL: socket-proxy-hub answered $c for $odd"; exit 1 ;; esac
done
for denied in /libpod/info /libpod/play/kube /v5.0.0/libpod/containers/json /build; do
  [ "$(hp "http://socket-proxy-hub:2375$denied")" = 403 ] || { echo "FAIL: socket-proxy-hub allowed GET $denied"; exit 1; }
  [ "$(hp --post-data='{}' --header 'Content-Type: application/json' "http://socket-proxy-hub:2375$denied")" = 403 ] \
    || { echo "FAIL: socket-proxy-hub allowed POST $denied"; exit 1; }
done
# The engine socket: only the two proxies mount it (the user socket).
for cid in $(docker compose ps -q); do
  name="$(docker inspect -f '{{.Name}}' "$cid" | tr -d /)"
  if docker inspect -f '{{json .Mounts}}' "$cid" | jq -e --arg s "$XDG_RUNTIME_DIR/podman/podman.sock" 'any(.[]; .Source == $s or .Destination == "/var/run/docker.sock")' >/dev/null; then
    case "$name" in *socket-proxy-traefik*|*socket-proxy-hub*) ;; *) echo "FAIL: $name mounts the engine socket"; exit 1 ;; esac
  fi
done
echo "PASS: compose through socket-proxy-hub on Podman; swarm/system/plugins/secrets/nodes, libpod and /build denied; only the proxies mount the engine socket"
