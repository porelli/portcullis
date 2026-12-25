#!/usr/bin/env bash
# ci.yml job build-and-test, step "Test the VPN service (wg userspace, least privilege; vpnsecure trusts only wg's PROXY)".
# Moved out of ci.yml (GitHub refuses a workflow file over 500 KB);
# the step runs it from the workspace root with GitHub's default shell
# behaviour (bash -e).
set -e
set -o pipefail
CURL_IMG=docker.io/curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93
ALPINE="${ALPINE:-docker.io/library/alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a}"
# vpn init needs the Hub (hub vpn host-info; it waits up to 120 s for an
# answer): show its state first.
docker inspect --format 'Hub: {{.State.Status}} health={{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} restarts={{.RestartCount}}' "$(docker compose ps -q hub)" \
  || { echo "FAIL: no Hub container before vpn init"; docker compose ps -a; exit 1; }
./portcullis vpn init
grep -qx 'COMPOSE_PROFILES=wg' .env || { echo "FAIL: vpn init did not add wg to COMPOSE_PROFILES"; grep '^COMPOSE_PROFILES' .env; exit 1; }
WG_CID="$(docker compose ps -q wg)"
[ -n "$WG_CID" ] || { echo "FAIL: no wg container"; exit 1; }
docker inspect "$WG_CID" | jq -e '.[0] | .Config.User == "10006:10006"
    and (.HostConfig.CapAdd // [] | length) == 0 and .HostConfig.CapDrop == ["ALL"]
    and (.HostConfig.Privileged | not) and (.HostConfig.Devices // [] | length) == 0
    and .HostConfig.GroupAdd == ["10007", "10009"] and .HostConfig.ReadonlyRootfs
    and ([.Mounts[] | select(.Source | test("docker\\.sock|podman\\.sock"))] == [])
    and (.State.Health.Status == "healthy")' >/dev/null \
  || { echo "FAIL: wg container: $(docker inspect "$WG_CID" | jq -c '.[0] | {User: .Config.User, CapAdd: .HostConfig.CapAdd, GroupAdd: .HostConfig.GroupAdd, Health: .State.Health.Status}')"; docker compose logs --tail=40 wg; exit 1; }
# wg's image is scratch (the /wg binary alone: no shell, id or stat): its
# ids come from docker inspect (above: User 10006:10006, GroupAdd 10007 and
# 10009 only, and no /etc/group in the image to add any), wg_data's modes
# from a throwaway pinned alpine on wg_data alone (never wg's key binds),
# read-only, no network, as wg's own uid (root without capabilities can't
# search the 2750 dir).
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --user 10006:10006 -v portcullis_wg_data:/data:ro "$ALPINE" \
    stat -c '%a %u %g' /data /data/status.json > /tmp/wg-ids.txt
[ "$(tr '\n' '|' < /tmp/wg-ids.txt)" = "2750 10006 10001|640 10006 10001|" ] \
  || { echo "FAIL: wg_data modes: $(tr '\n' '|' < /tmp/wg-ids.txt)"; exit 1; }
for i in $(seq 1 40); do
  docker compose exec -T wg /wg status | jq -e '.version == 1 and .people.ok and .edge.ok and (.people.public_key | length) == 44
      and .people.port == 51820 and .people.subnet == "10.213.0.0/22" and .people.mtu == 1280 and .link == null' >/dev/null 2>&1 && break
  [ "$i" -eq 40 ] && { echo "FAIL: wg status: $(docker compose exec -T wg /wg status)"; docker compose logs --tail=40 wg hub; exit 1; }
  sleep 3
done
# The Hub reads status.json read-only through group 10001, never the engine.
docker compose exec -T hub sh -c 'test -r /wg-data/status.json && ! test -w /wg-data/status.json && test -w /vpn-doc && test -w /link-doc' \
  || { echo "FAIL: the Hub's wg_data / vpn_doc access"; exit 1; }
# The people key: 0640 group 10006, never printed (a 44-character base64 key).
[ "$(stat -c '%a %g %s' secrets/wg/people.key)" = "640 10006 45" ] || { echo "FAIL: people.key $(stat -c '%a %g %s' secrets/wg/people.key)"; exit 1; }
echo "PASS: vpn init: wg healthy as 10006 (groups 10007, 10009 only), link null while off, no capability / device / privilege, wg_data 2750 10006:10001, status.json 0640 group 10001, the people role on"

# The link role (contract §17.2): link init on the same wg — the key, the
# TLS key and the link.control certificate (pki_node), link's status up on
# its port with no peer, link_doc 2750 10001:10009.
./portcullis link init
grep -qx 'PORTCULLIS_LINK=on' .env || { echo "FAIL: link init did not write PORTCULLIS_LINK=on"; exit 1; }
for i in $(seq 1 40); do
  docker compose exec -T wg /wg status | jq -e '.link.ok and .link.port == 51821 and (.link.public_key | length) == 44 and .link.peers == []' >/dev/null 2>&1 && break
  [ "$i" -eq 40 ] && { echo "FAIL: link status: $(docker compose exec -T wg /wg status | jq -c .link)"; docker compose logs --tail=40 wg; exit 1; }
  sleep 3
done
[ "$(stat -c '%a %g' secrets/wg/link.key secrets/wg/link-tls.key secrets/wg/link-tls.crt | sort -u)" = "640 10006" ] \
  || { echo "FAIL: link key files: $(stat -c '%n %a %g' secrets/wg/link*)"; exit 1; }
openssl x509 -in secrets/wg/link-tls.crt -noout -subject -nameopt RFC2253 | grep -x 'subject=CN=link.control' >/dev/null \
  && openssl verify -CAfile certs/node-ca.crt -purpose sslclient secrets/wg/link-tls.crt >/dev/null \
  && ! openssl verify -CAfile certs/ca-chain.crt secrets/wg/link-tls.crt >/dev/null 2>&1 \
  || { echo "FAIL: link-tls.crt is not a link.control client cert under the node CA alone"; exit 1; }
docker run --rm -v portcullis_link_doc:/d:ro "$ALPINE" stat -c '%a %u %g' /d | grep -x '2750 10001 10009' >/dev/null \
  || { echo "FAIL: link_doc owner / mode"; exit 1; }
./portcullis link status --json | jq -e '.enabled and .up and .problem == false and .port == 51821' >/dev/null \
  || { echo "FAIL: link status --json: $(./portcullis link status --json)"; exit 1; }
echo "PASS: link init: link up on 51821 with its own key, link.control signed by pki_node only, link_doc 2750 10001:10009, link status up"

# A whoami on both entrypoints (no middleware): it echoes what a backend gets.
cat > /tmp/ci-vpnecho.yml <<'YML'
services:
  whoami:
    image: docker.io/traefik/whoami:v1.12.0@sha256:c4717a8d1f0134a7444e24f881160e033991f23027c6c5a9a3f8fd22e70d1d44
    networks: [portcullis-proxy]
    labels:
      traefik.enable: "true"
      traefik.http.services.ci-vpnecho.loadbalancer.server.port: "80"
      traefik.http.routers.ci-vpnecho.rule: Host(`vpnecho.portcullis.local`)
      traefik.http.routers.ci-vpnecho.entrypoints: websecure,vpnsecure
      traefik.http.routers.ci-vpnecho.tls.options: default
      traefik.http.routers.ci-vpnecho.service: ci-vpnecho
      # Through group-gate (its normal public guard, websecure): proves a
      # request carrying every forged header reaches group-gate and isn't
      # let in by them.
      traefik.http.routers.ci-vpnguard.rule: Host(`vpnguard.portcullis.local`)
      traefik.http.routers.ci-vpnguard.entrypoints: websecure
      traefik.http.routers.ci-vpnguard.tls.options: default
      traefik.http.routers.ci-vpnguard.middlewares: portcullis-public-guard@docker
      traefik.http.routers.ci-vpnguard.service: ci-vpnecho
networks:
  portcullis-proxy:
    external: true
YML
sed -i 's/^          //' /tmp/ci-vpnecho.yml
docker compose -p ci-vpnecho -f /tmp/ci-vpnecho.yml up -d
echo_web() { curl -s --cacert certs/ca-chain.crt --resolve "vpnecho.portcullis.local:443:127.0.0.1" "$@" https://vpnecho.portcullis.local/ || true; }
for i in $(seq 1 30); do echo_web | grep '^Hostname:' >/dev/null && break; [ "$i" -eq 30 ] && { echo "FAIL: vpnecho not routed"; exit 1; }; sleep 2; done
# Spoofed client addresses on websecure: Traefik drops them (no
# forwarded-header trust), the backend sees the real peer only.
# Every client forwarded / address / scheme header, forged with one
# marker value (and `_` aliases): none may reach a backend, on websecure
# here and over the tunnel on vpnsecure below. Traefik sets XFF / X-Real-Ip
# itself; strip-client-forwarded@file deletes the ones it doesn't manage.
FORGED_HDRS="$RUNNER_TEMP/forged-headers.txt"
for h in Forwarded Forwarded-For X-Forwarded X-Forwarded-For X-Forwarded-Host X-Forwarded-Proto X-Forwarded-Port \
         X-Forwarded-Server X-Forwarded-Prefix X-Forwarded-Scheme X-Forwarded-Ssl X-Forwarded-Protocol X-Forwarded-Uri \
         X-Url-Scheme X-Real-Ip X-Client-Ip True-Client-Ip Cf-Connecting-Ip Fastly-Client-Ip X-Cluster-Client-Ip \
         X-Original-Forwarded-For X_Forwarded_For X_Real_Ip; do
  case "$h" in Forwarded) printf '%s: for=203.0.113.66\n' "$h" ;; *) printf '%s: 203.0.113.66\n' "$h" ;; esac
done > "$FORGED_HDRS"
# whoami ends its lines with CRLF: strip the CR before matching.
OUT="$(echo_web -H "@$FORGED_HDRS" | tr -d '\r')"
printf '%s' "$OUT" | grep '^Hostname:' >/dev/null || { echo "FAIL: whoami on websecure didn't answer: $OUT"; exit 1; }
if printf '%s' "$OUT" | grep '203\.0\.113\.66' >/dev/null; then echo "FAIL: a client-sent forwarded header reached the backend on websecure:"; printf '%s\n' "$OUT" | grep '203\.0\.113\.66'; exit 1; fi
printf '%s\n' "$OUT" | grep -x 'X-Forwarded-Host: vpnecho.portcullis.local' >/dev/null && printf '%s\n' "$OUT" | grep -x 'X-Forwarded-Proto: https' >/dev/null \
  || { echo "FAIL: X-Forwarded-Host / -Proto on websecure aren't Traefik's: $OUT"; exit 1; }
# Exactly one X-Forwarded-For with exactly one address (Traefik replaced
# the forged value instead of appending to it), and X-Real-Ip the same.
XFF="$(printf '%s\n' "$OUT" | grep -iE '^X-Forwarded-For:' || true)"
[ "$(printf '%s\n' "$XFF" | grep -c .)" = 1 ] && [[ "$XFF" =~ ^X-Forwarded-For:\ ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)$ ]] \
  || { echo "FAIL: not exactly one single-address X-Forwarded-For on websecure: $OUT"; exit 1; }
PEER="${BASH_REMATCH[1]}"
printf '%s\n' "$OUT" | grep -x "X-Real-Ip: $PEER" >/dev/null || { echo "FAIL: X-Real-Ip isn't the real peer $PEER: $OUT"; exit 1; }
# group-gate behind the forged headers: the request must reach it (its
# DENIED line for that host) and be refused (no public exception: no
# forged address or scheme lets it in), and the forged value never shows
# up in what group-gate logged.
code="$(curl -s -o /dev/null -w '%{http_code}' --cacert certs/ca-chain.crt --resolve "vpnguard.portcullis.local:443:127.0.0.1" \
  -H "@$FORGED_HDRS" https://vpnguard.portcullis.local/ || true)"
[ "$code" = 403 ] || { echo "FAIL: vpnguard (group-gate's public guard) with forged headers answered $code, want 403"; exit 1; }
GG="$(docker compose logs --since 2m group-gate)"
printf '%s\n' "$GG" | grep "DENIED public host='vpnguard.portcullis.local'" >/dev/null \
  || { echo "FAIL: group-gate never saw the forged request (no DENIED line for vpnguard)"; printf '%s\n' "$GG" | tail -20; exit 1; }
if printf '%s\n' "$GG" | grep "vpnguard" | grep '203\.0\.113\.66' >/dev/null; then echo "FAIL: group-gate logged a forged value"; exit 1; fi
echo "PASS: no client-sent forwarded / address / scheme header ($(wc -l < "$FORGED_HDRS") forged) reaches a backend on websecure; group-gate never sees a spoofed address"

# A PROXY header to vpnsecure from anything but wg: from a gateway's
# network (portcullis-vpn) Traefik isn't reachable at all; from the
# edge network (only wg and Traefik belong there: a throwaway
# container stands in for an intruder) the header isn't honoured.
EDGE_TRAEFIK=172.31.254.66
if docker run --rm --network portcullis-vpn --ip 172.31.254.20 "$CURL_IMG" -s --max-time 8 -k -o /dev/null \
     --haproxy-protocol --haproxy-clientip 10.213.0.5 --resolve "vpnecho.portcullis.local:8443:$EDGE_TRAEFIK" \
     https://vpnecho.portcullis.local:8443/; then
  echo "FAIL: a container on portcullis-vpn reached vpnsecure"; exit 1
fi
OUT="$(docker run --rm --network portcullis-vpn-edge --ip 172.31.254.70 "$CURL_IMG" -s --max-time 8 -k \
         --haproxy-protocol --haproxy-clientip 10.213.0.5 --resolve "vpnecho.portcullis.local:8443:$EDGE_TRAEFIK" \
         https://vpnecho.portcullis.local:8443/ || true)"
if printf '%s' "$OUT" | grep '10\.213\.0\.5' >/dev/null; then echo "FAIL: vpnsecure honoured a PROXY header from 172.31.254.70:"; printf '%s\n' "$OUT"; exit 1; fi
OUT="$(printf '%s' "$OUT" | tr -d '\r')"
printf '%s' "$OUT" | grep -E '^X-Forwarded-For: 172\.31\.254\.70$' >/dev/null || [ -z "$OUT" ] \
  || { echo "FAIL: unexpected answer on vpnsecure: $OUT"; exit 1; }
echo "PASS: vpnsecure honours PROXY only from wg (portcullis-vpn can't reach it; another edge address is ignored)"
# Nothing listens on the edge's provider ports without a wired provider.
if docker run --rm --network portcullis-vpn --ip 172.31.254.21 "$CURL_IMG" -s --max-time 5 -o /dev/null telnet://172.31.254.3:9001 </dev/null; then
  echo "FAIL: an edge port answers with no provider wired"; exit 1
fi
# The positive proof: a built-in device through the tunnel (wg's people
# stack → the edge → PROXY v2 → vpnsecure) sends forged forwarded
# headers; the backend sees exactly the device's tunnel address, the one
# wg put in the PROXY header, and nothing the client sent.
umask 077
for i in $(seq 1 20); do
  ./portcullis vpn add-device testuser ci-xff > "$RUNNER_TEMP/vpn-xff.out" 2>&1 && break
  [ "$i" -eq 20 ] && { echo "FAIL: vpn add-device: $(grep -v PrivateKey "$RUNNER_TEMP/vpn-xff.out")"; exit 1; }
  sleep 6
done
sed -n '/^\[Interface\]/,/^PersistentKeepalive/p' "$RUNNER_TEMP/vpn-xff.out" > "$RUNNER_TEMP/vpn-xff.conf"
DEV_IP="$(sed -n 's|^Address = \([0-9.]*\)/32$|\1|p' "$RUNNER_TEMP/vpn-xff.conf")"
[[ "$DEV_IP" =~ ^10\.213\.[0-9]+\.[0-9]+$ ]] || { echo "FAIL: no tunnel address in the device config"; exit 1; }
for i in $(seq 1 10); do
  "$RUNNER_TEMP/vpn-client" --endpoint 127.0.0.1:51820 --ca-file certs/ca-chain.crt --header-file "$FORGED_HDRS" \
    --resolve "vpnecho.portcullis.local:443:10.213.0.1" --get "https://vpnecho.portcullis.local/" < "$RUNNER_TEMP/vpn-xff.conf" > /tmp/vpn-xff.json || true
  jq -e '.handshake and .status == 200' /tmp/vpn-xff.json >/dev/null && break
  [ "$i" -eq 10 ] && { echo "FAIL: whoami through the tunnel: $(jq -c 'del(.body)' /tmp/vpn-xff.json)"; docker compose logs --tail=40 wg traefik; exit 1; }
  sleep 5
done
rm -f "$RUNNER_TEMP/vpn-xff.out" "$RUNNER_TEMP/vpn-xff.conf"
BODY="$(jq -r .body /tmp/vpn-xff.json | tr -d '\r')"
if printf '%s' "$BODY" | grep '203\.0\.113\.66' >/dev/null; then echo "FAIL: a client-sent forwarded header reached the backend over the tunnel:"; printf '%s\n' "$BODY" | grep '203\.0\.113\.66'; exit 1; fi
printf '%s\n' "$BODY" | grep -x 'X-Forwarded-Host: vpnecho.portcullis.local' >/dev/null && printf '%s\n' "$BODY" | grep -x 'X-Forwarded-Proto: https' >/dev/null \
  || { echo "FAIL: X-Forwarded-Host / -Proto over the tunnel aren't Traefik's: $BODY"; exit 1; }
[ "$(printf '%s\n' "$BODY" | grep -ciE '^X-Forwarded-For:')" = 1 ] && printf '%s\n' "$BODY" | grep -x "X-Forwarded-For: $DEV_IP" >/dev/null \
  && printf '%s\n' "$BODY" | grep -x "X-Real-Ip: $DEV_IP" >/dev/null \
  || { echo "FAIL: over the tunnel the backend must see exactly the tunnel address $DEV_IP: $BODY"; exit 1; }
echo "PASS: over the tunnel the backend sees exactly the device's tunnel address ($DEV_IP, from wg's PROXY header); none of the $(wc -l < "$FORGED_HDRS") forged forwarded headers reaches it"
docker compose -p ci-vpnecho -f /tmp/ci-vpnecho.yml down
# wg stays on (profile wg) for the rest of the job: up, upgrade,
# backup and restore run with it (secrets/wg is backed up).
echo "PASS: the VPN service"
