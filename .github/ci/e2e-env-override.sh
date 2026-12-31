#!/usr/bin/env bash
# ci.yml jobs e2e-mail and e2e-fxa, step "Generate .env and the CI override
# (Pebble, the shared fake zone, pinned egress networks)": the same steps in
# both jobs, here to keep ci.yml under tests/lint_ci_size.sh's limit.
set -e  # as the inline step ran (bash -e)

./portcullis init --env-only --runtime docker --non-interactive --domain "$E2E_DOMAIN" \
  --email "ci@$E2E_DOMAIN" --dns-provider none
for v in KEYCLOAK_ADMIN KEYCLOAK_ADMIN_PASSWORD LLDAP_ADMIN_PASSWORD; do
  val="$(grep "^$v=" .env | cut -d= -f2-)"
  [ "$v" = KEYCLOAK_ADMIN ] || echo "::add-mask::$val"
  echo "$v=$val" >> "$GITHUB_ENV"
done
# The CI-only fake provider for the main domain (records into the
# shared zone), mail-cert against Pebble, the public address =
# stalwart's pinned address on the template's egress network
# (the CI checkout pins it: SPF / the remote's MX target).
# (init wrote DNS_PROVIDER=none: the first line of a key wins.)
sed -i '/^DNS_PROVIDER=/d' .env
cat >> .env <<'ENV'
DNS_PROVIDER=fake
FAKE_API_TOKEN=ci-fake-token-0123456789
PORTCULLIS_TESTPROVIDER=1
MAIL_ACME_CA_SERVER=https://pebble:14000/dir
MAIL_CAA_ISSUER=pebble.test
PORTCULLIS_PUBLIC_IPV4=172.30.88.2
ENV
cat > docker-compose.ci.yml <<'YML'
services:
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
  domains:
    build:
      args:
        GO_TAGS: testprovider
    environment:
      ACME_CA_SERVER: https://pebble:14000/dir
      LEGO_CA_CERTIFICATES: /run/ci/pebble.minica.pem
      DOMAINS_RESOLVERS: 127.0.0.1:8053
      DNS_CAA_ISSUER: pebble.test
      # The fake zone's provider API for the one-shots below.
      DOMAINS_FAKEDNS_API_ADDR: ":8054"
    volumes:
      - /tmp/pebble.minica.pem:/run/ci/pebble.minica.pem:ro
    # The fake zone for the mail template's resolver (its egress
    # network reaches the runner, never domains-egress).
    ports:
      - "8053:8053/udp"
      - "8053:8053/tcp"
    networks:
      domains-egress:
        ipv4_address: 172.30.87.53
  pebble:
    image: ghcr.io/letsencrypt/pebble:2.10.3@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef
    command: ["-config", "/test/config/pebble-config.json", "-dnsserver", "172.30.87.53:8053"]
    environment:
      PEBBLE_VA_NOSLEEP: "1"
      PEBBLE_WFE_NONCEREJECT: "0"
    networks: [domains-egress]
  dns-tool:
    environment:
      DOMAINS_RESOLVERS: 172.30.87.53:8053
      DOMAINS_FAKEDNS_REMOTE: http://172.30.87.53:8054
  mail-cert:
    environment:
      LEGO_CA_CERTIFICATES: /run/ci/pebble.minica.pem
      DOMAINS_RESOLVERS: 172.30.87.53:8053
      DOMAINS_FAKEDNS_REMOTE: http://172.30.87.53:8054
    volumes:
      - /tmp/pebble.minica.pem:/run/ci/pebble.minica.pem:ro
networks:
  domains-egress:
    ipam:
      config:
        - subnet: 172.30.87.0/24
YML
docker compose config -q
docker compose config --format json | jq -e '.services.domains.networks["domains-egress"].ipv4_address == "172.30.87.53"' >/dev/null \
  || { echo "FAIL: the egress pin isn't applied"; exit 1; }
