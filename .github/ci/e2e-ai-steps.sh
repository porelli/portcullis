#!/usr/bin/env bash
# ci.yml job e2e-ai: the bodies of its long run: steps, one function per
# step (moved out of ci.yml, which GitHub refuses over 500 KB; cap 450,000
# bytes, tests/lint_ci_size.sh). Each step runs `bash .github/ci/e2e-ai-steps.sh <step>`
# from the workspace root:
#   templates   "Templates (same-named templates branch, else main)" (env REF)
#   env         "Generate .env and the CI override (Pebble, fake DNS provider, app hostnames on Traefik)"
#   images      "List the images this job runs"
#   app-images  "Pull the template's images (by digest)"
#   stack       "Start the whole stack (Hub with the gitea / grafana / echo template source)"
#   users       "CI users (root in lldap_admin, alice, bob, carol) and setup links"
#   scenarios   "Run the AI scenarios 1–7 (MCP client through mcp-gate with Keycloak OAuth)" (env E2E_HUB_ACTOR)
#   logs        "Collect logs" (failure() only; keeps the ss line flake-rerun.sh reads)
#   cleanup     "Cleanup" (always())
# The job's env (E2E_DOMAIN, E2E_ARTIFACTS, ALPINE) and GitHub's RUNNER_TEMP /
# GITHUB_ENV / GITHUB_STEP_SUMMARY come from the environment. Shell options
# are GitHub's default for a run: step (bash -e, no pipefail, no nounset);
# a step that set pipefail itself still does. Secrets and setup links are
# ::add-mask::ed before anything can print them, never echoed.
set -e

step_templates() {
  url=https://github.com/porelli/portcullis-templates
  ref=main
  # The heads, listed once: a failed listing fails the step instead
  # of quietly testing main. Exactly refs/heads/<REF>; release tags
  # are vX.Y.Z only (a branch like vpn1 is a branch).
  heads=$(git ls-remote --heads "$url") || { echo "::error::git ls-remote $url failed"; exit 1; }
  if [[ "$REF" =~ ^[A-Za-z0-9._/-]+$ ]] && [ "$REF" != main ] && ! [[ "$REF" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] \
      && awk -v r="refs/heads/$REF" '$2 == r { f = 1 } END { exit !f }' <<<"$heads"; then
    ref="$REF"
  fi
  git clone --quiet --depth=1 --branch "$ref" "$url" "$RUNNER_TEMP/templates"
  echo "Templates: portcullis-templates@$ref ($(git -C "$RUNNER_TEMP/templates" rev-parse --short HEAD))" | tee -a "$GITHUB_STEP_SUMMARY"
  grep -q '^ai:' "$RUNNER_TEMP/templates/gitea/manifest.yaml" \
    || { echo "FAIL: the templates checkout's gitea has no ai: block"; exit 1; }
  grep -q 'mode: identity_headers' "$RUNNER_TEMP/templates/grafana/manifest.yaml" \
    || { echo "FAIL: the templates checkout's grafana has no identity_headers companion"; exit 1; }
}

step_env() {
  ./portcullis init --env-only --runtime docker --non-interactive --domain portcullis.local \
    --email ci@portcullis.local --dns-provider none
  for v in KEYCLOAK_ADMIN KEYCLOAK_ADMIN_PASSWORD LLDAP_ADMIN_PASSWORD; do
    val="$(grep "^$v=" .env | cut -d= -f2-)"
    [ "$v" = KEYCLOAK_ADMIN ] || echo "::add-mask::$val"
  done
  # Public DNS stand-in: on portcullis-proxy auth.<domain> resolves
  # to Traefik (Gitea's OIDC discovery and token calls), as through
  # public DNS in production. The static address is restated: the
  # override replaces the entry.
  cat > docker-compose.ci.yml <<'YML'
services:
  # CI only (contract §8.1 "Extra entries"): the Hub's trust list
  # gets Chromium's virtual authenticator as a security key.
  hub:
    environment:
      HUB_DEV: "1"
      HUB_SIGNIN_EXTRA_AUTHENTICATORS: /run/portcullis/signin/extra-authenticators.json
    volumes:
      - ./tests/e2e/fixtures/virtual-authenticators.json:/run/portcullis/signin/extra-authenticators.json:ro
  keycloak:
    ports:
      - "127.0.0.1:9000:9000"
  lldap:
    ports:
      - "127.0.0.1:17170:17170"
  traefik:
    networks:
      portcullis-proxy:
        ipv4_address: ${PORTCULLIS_TRAEFIK_IP:-172.31.250.2}
        aliases:
          - auth.portcullis.local
  domains:
    build:
      args:
        GO_TAGS: testprovider
    environment:
      ACME_CA_SERVER: https://pebble:14000/dir
      LEGO_CA_CERTIFICATES: /run/ci/pebble.minica.pem
      DOMAINS_RESOLVERS: 127.0.0.1:8053
    volumes:
      - /tmp/pebble.minica.pem:/run/ci/pebble.minica.pem:ro
  pebble:
    image: ghcr.io/letsencrypt/pebble:2.10.3@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef
    command: ["-config", "/test/config/pebble-config.json", "-dnsserver", "domains:8053"]
    environment:
      PEBBLE_VA_NOSLEEP: "1"
      PEBBLE_WFE_NONCEREJECT: "0"
    networks: [domains-egress]
YML
  docker compose config -q
  docker compose config --format json | jq -e '.services.traefik.networks["portcullis-proxy"] | (.aliases | index("auth.portcullis.local")) and .ipv4_address != null' >/dev/null \
    || { echo "FAIL: Traefik alias override not applied"; exit 1; }
}

step_images() {
  {
    docker compose config --images | grep -vxE 'portcullis-(enroll|group-gate|domains|mcp-gate)|ghcr\.io/porelli/portcullis-(hub|keycloak):.*'
    grep -ohE '[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}' .github/workflows/ci.yml .github/ci/*.sh scripts/lib/common.sh tests/e2e/apps/*/compose.yml \
      | grep -E '^docker\.io/(library/(alpine|busybox)|traefik/whoami|curlimages/curl):'
  } | sort -u > "$RUNNER_TEMP/images.txt"
}

step_app_images() {
  set -o pipefail
  grep -ohE '[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}' "$RUNNER_TEMP"/templates/{gitea,grafana}/compose.yml \
    | sort -u > "$RUNNER_TEMP/app-images.txt"
  cat "$RUNNER_TEMP/app-images.txt"
  # Registry / network faults retried for ~9 min (flaky-tests B).
  xargs -P 4 -n 1 bash .github/ci/pull-retry.sh < "$RUNNER_TEMP/app-images.txt"
}

step_stack() {
  PEBBLE_IMG=$(docker compose config --format json | jq -r .services.pebble.image)
  cid="$(docker create "$PEBBLE_IMG")"; docker cp "$cid:/test/certs/pebble.minica.pem" /tmp/pebble.minica.pem; docker rm "$cid" >/dev/null
  chmod 644 /tmp/pebble.minica.pem
  ./portcullis vault init  # first: its stack_prepare gives LLDAP its key seed
  docker compose up -d postgres lldap
  ./portcullis pki setup --with-server-cert
  ./portcullis config apply --bundle-only
  printf 'tls:\n  certificates:\n    - certFile: /certs/server.crt\n      keyFile: /certs/server.key\n' > traefik/dynamic/ci-certs.yml
  # The Hub's only template source: gitea and grafana from the
  # templates checkout and the CI fixture echo (the throwaway
  # instance of the admin MCP's delete), as a local source (path,
  # no URL: never pulled).
  docker volume create --label com.docker.compose.project=portcullis --label com.docker.compose.volume=hub_data portcullis_hub_data >/dev/null
  docker run --rm -v portcullis_hub_data:/data -v "$RUNNER_TEMP/templates:/tpl:ro" -v "$PWD/tests/e2e/apps:/src:ro" "$ALPINE" sh -c '
    mkdir -p /data/repos/ci && cp -r /tpl/gitea /tpl/grafana /src/echo /data/repos/ci/ &&
    printf "sources:\n  - name: ci\n    url: \"\"\n    path: /data/repos/ci\n" > /data/state.yaml &&
    chown -R 10001:10001 /data && chmod 600 /data/state.yaml'
  # shellcheck disable=SC2046
  docker compose up -d $(docker compose config --services | grep -vx hub)
  for i in $(seq 1 100); do
    curl -sf http://127.0.0.1:9000/health/ready >/dev/null && break
    [ "$i" -eq 100 ] && { echo "FAIL: Keycloak not ready"; docker compose logs --tail=80 keycloak; exit 1; }
    sleep 3
  done
  ./portcullis keycloak configure
  ./portcullis oidc register
  ./portcullis up
  docker compose restart forward-auth forward-auth-ext
  docker compose ps
  HUB_IP=$(docker inspect -f '{{(index .NetworkSettings.Networks "portcullis").IPAddress}}' "$(docker compose ps -q hub)")
  echo "HUB_IP=$HUB_IP" >> "$GITHUB_ENV"
  for i in $(seq 1 40); do
    [ "$(curl -s -o /dev/null -w '%{http_code}' "http://$HUB_IP:8888/healthz")" = 200 ] && break
    [ "$i" -eq 40 ] && { echo "FAIL: hub /healthz"; docker compose logs --tail=40 hub; exit 1; }
    sleep 2
  done
  for i in $(seq 1 30); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q mcp-gate)")" = healthy ] && break
    [ "$i" -eq 30 ] && { echo "FAIL: mcp-gate not healthy"; docker compose logs --tail=40 mcp-gate; exit 1; }
    sleep 2
  done
}

step_users() {
  set -o pipefail
  # The users are created with the Hub's own LLDAP service account
  # (what the Hub uses itself), never LLDAP's bootstrap admin.
  LLDAP_TOKEN=$(jq -n --rawfile u secrets/hub/lldap/username --rawfile p secrets/hub/lldap/password \
      '{username: ($u | rtrimstr("\n")), password: ($p | rtrimstr("\n"))}' \
    | curl -sf http://127.0.0.1:17170/auth/simple/login -H 'Content-Type: application/json' -d @- | jq -r .token)
  [ -z "$LLDAP_TOKEN" ] || [ "$LLDAP_TOKEN" = null ] || echo "::add-mask::$LLDAP_TOKEN"
  [ -n "$LLDAP_TOKEN" ] && [ "$LLDAP_TOKEN" != null ] || { echo "FAIL: LLDAP login as the Hub's service account"; exit 1; }
  gql() { jq -n --arg q "$1" '{query: $q}' | curl -sf http://127.0.0.1:17170/api/graphql \
            -H @<(printf 'Authorization: Bearer %s\n' "$LLDAP_TOKEN") -H 'Content-Type: application/json' -d @-; }
  for u in root alice bob carol; do
    gql "mutation { createUser(user: {id: \"$u\", email: \"$u@portcullis.local\"}) { id } }" | jq -e '.errors == null' >/dev/null
  done
  gid=$(gql '{ groups { id displayName } }' | jq -r '.data.groups[] | select(.displayName == "lldap_admin") | .id')
  gql "mutation { addUserToGroup(userId: \"root\", groupId: $gid) { ok } }" | jq -e '.errors == null' >/dev/null
  echo "127.0.0.1 portcullis.local auth.portcullis.local enroll.portcullis.local hub.portcullis.local people.portcullis.local mcp.portcullis.local gitea.portcullis.local gitea-b.portcullis.local grafana.portcullis.local" | sudo tee -a /etc/hosts
  # root is an administrator: only the CLI invites it (the Hub refuses).
  for spec in "E2E_ROOT_INVITE root" "E2E_ALICE_INVITE alice" "E2E_BOB_INVITE bob" "E2E_CAROL_INVITE carol"; do
    read -r var who <<<"$spec"
    url="$(./portcullis invite "$who" --to portal --json | jq -r .url)"
    # Masked before anything can print it: a malformed link may still carry a token.
    [ -z "$url" ] || [ "$url" = null ] || echo "::add-mask::$url"
    [[ "$url" =~ ^https://enroll\.portcullis\.local/invite/[A-Za-z0-9_-]{43}$ ]] || { echo "FAIL: setup link for $who: $url"; exit 1; }
    echo "$var=$url" >> "$GITHUB_ENV"
  done
}

step_scenarios() {
  E2E_HUB_SECRET="$(grep '^HUB_PROXY_SECRET=' .env | cut -d= -f2-)"; echo "::add-mask::$E2E_HUB_SECRET"
  export E2E_HUB_SECRET
  E2E_TOKEN_DIR="$(mktemp -d)"; export E2E_TOKEN_DIR
  export E2E_MCPCLIENT="$RUNNER_TEMP/mcpclient" E2E_CA="$PWD/certs/ca-chain.crt"
  NODE_EXTRA_CA_CERTS="$PWD/certs/ca-chain.crt" /tmp/e2e-venv/bin/python tests/e2e/e2e_ai.py
}

step_logs() {
  mkdir -p e2e-artifacts/apps
  sudo ss -ltnpH '( sport = :80 or sport = :443 )' || true   # who holds them (see e2e's Collect logs)
  SECRET="$(grep '^HUB_PROXY_SECRET=' .env | cut -d= -f2-)"; echo "::add-mask::$SECRET"
  docker compose ps -a > e2e-artifacts/compose-ps.txt 2>&1 || true
  docker ps -a > e2e-artifacts/docker-ps.txt 2>&1 || true
  for svc in traefik keycloak forward-auth group-gate lldap hub mcp-gate socket-proxy-hub; do
    docker compose logs --no-color "$svc" > "e2e-artifacts/$svc.log" 2>&1 || true
  done
  for c in $(docker ps -aq --filter label=com.docker.compose.project); do
    name="$(docker inspect -f '{{.Name}}' "$c" | tr -d /)"
    case "$name" in portcullis-*-*) docker logs "$c" > "e2e-artifacts/apps/$name.log" 2>&1 || true ;; esac
  done
  # AI state (no credential: the Hub's views carry metadata only; the
  # gate files' credentials are age-encrypted and not copied).
  for p in /api/ai/settings /api/instances/gitea/ai /api/instances/gitea-b/ai /api/instances/grafana/ai \
           /api/instances/gitea/op /api/instances/gitea-b/op /api/instances/grafana/op /api/instances/echo-del/op \
           "/api/ai/activity?n=200" /api/directory/audit; do
    curl -s -H @<(printf 'X-Portcullis-Proxy-Secret: %s\nX-Forwarded-User: root\n' "$SECRET") \
      "http://$HUB_IP:8888$p" > "e2e-artifacts/api$(echo "${p%%\?*}" | tr / _).json" 2>&1 || true
  done
  docker run --rm -v portcullis_hub_data:/d:ro "$ALPINE" sh -c 'cat /d/mcp-gate.json; ls -la /d /d/overrides; cat /d/overrides/*.yml' > e2e-artifacts/hub-data.txt 2>&1 || true
}

step_cleanup() {
  for p in $(docker ps -aq --filter label=com.docker.compose.project | xargs -r docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' | sort -u | grep '^portcullis-.'); do
    docker compose -p "$p" down -v 2>/dev/null || true
  done
  docker compose down -v
}

case "${1:-}" in
  templates) step_templates ;;
  env) step_env ;;
  images) step_images ;;
  app-images) step_app_images ;;
  stack) step_stack ;;
  users) step_users ;;
  scenarios) step_scenarios ;;
  logs) step_logs ;;
  cleanup) step_cleanup ;;
  *) echo "usage: $0 templates|env|images|app-images|stack|users|scenarios|logs|cleanup" >&2; exit 2 ;;
esac
