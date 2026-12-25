#!/usr/bin/env bash
#
# tests/shadow/wg-canary.sh <wg.conf> — shadow branch only (never merged):
# the daily check of the wg canary (plan 2026-12-23-rust-wg Task 22, spec
# Q1) on the test server while the branch's Rust wg is live. Through
# tests/e2e/vpn-client (a userspace WireGuard client, the config on its
# stdin) with a built-in VPN device's wg-quick config:
#   handshake    the tunnel shook hands
#   people_a     people.<d> A → 10.213.0.1 (the people resolver)
#   aaaa_nodata  people.<d> AAAA → NOERROR with no answer
#   people_get   GET https://people.<d>/ through the edge → forward-auth's
#                302 to https://auth.<d>/
#   http80       10.213.0.1:80 accepts a connection (the 308 redirect
#                listener; vpn-client has no plain-HTTP mode, so the 308
#                itself isn't read here)
#   link_status  ./portcullis link status clean, only when link reports a
#                joined worker ("skipped" otherwise)
# Prints one JSON line; exit 0 when every check passed, 1 otherwise, 2 on
# a usage error.
#
# Environment: VPN_CLIENT (the built vpn-client binary, required:
# `cd tests/e2e/vpn-client && CGO_ENABLED=0 go build -o <dir>/vpn-client .`),
# CANARY_CHECKOUT (the install's checkout, e.g. ~/portcullis: its .env and
# ./portcullis; default the checkout this script sits in, which is wrong
# for a copy run from elsewhere such as ~/wg-shadow/canary/),
# CANARY_DOMAIN (else PORTCULLIS_DOMAIN from the checkout's .env, parsed,
# never sourced), CANARY_ENDPOINT (host:port overriding the config's
# Endpoint), CANARY_CA_FILE (a PEM bundle to trust, e.g. the ACME staging
# root). The config is copied into a 0700 directory under $TMPDIR, never
# printed and never on argv, and removed on exit.
#
# `./portcullis vpn add-device` prints the config, then the QR code: the
# copy keeps only blank lines, # comments, [Section] headers and
# `Key = value` lines (vpn-client refuses any other line).
# `wg-canary.sh --self-test` checks that filter on a fixture (no network).
set -euo pipefail

# The wg-quick lines of stdin (drops the QR block add-device prints after
# the config).
conf_filter() {
  LC_ALL=C grep -E '^[[:space:]]*($|#|\[|[A-Za-z]+[[:space:]]*=)' || true
}

# Exit 0 when the JSON line on stdin passed: the five checks true and
# link_status true or "skipped". The parentheses matter: without them jq
# applies `.link_status` to the array (exit 5, "Cannot index array").
verdict() {
  jq -e '([.handshake, .people_a, .aaaa_nodata, .people_get, .http80] | all)
         and (.link_status == true or .link_status == "skipped")' >/dev/null
}

self_test_verdict() {
  local ok='"handshake":true,"people_a":true,"aaaa_nodata":true,"people_get":true,"http80":true'
  local line want rc
  for line in "{$ok,\"link_status\":\"skipped\"}=0" "{$ok,\"link_status\":true}=0" \
      "{$ok,\"link_status\":false}=1" \
      '{"handshake":true,"people_a":false,"aaaa_nodata":true,"people_get":true,"http80":true,"link_status":"skipped"}=1'; do
    want="${line##*=}"
    rc=0
    verdict <<<"${line%=*}" || rc=$?
    if [ "$rc" != "$want" ]; then
      echo "wg-canary self-test: verdict exit $rc, want $want for ${line%=*}" >&2
      return 1
    fi
  done
}

self_test() {
  local d want got
  self_test_verdict || return 1
  d="$(mktemp -d "${TMPDIR:-/tmp}/wg-canary-test.XXXXXX")"
  # shellcheck disable=SC2064 # expand now: the path is fixed
  trap "rm -rf -- '$d'" RETURN
  want="$(printf '%s\n' \
    '# WireGuard config for alice (canary): import it, or scan the QR code below. Shown once.' \
    '[Interface]' 'PrivateKey = AAAAfixtureAAAAnotAkeyAAAAAAAAAAAAAAAAAAAAA=' \
    'Address = 10.213.0.9/32' 'DNS = 10.213.0.1' 'MTU = 1280' '' '[Peer]' \
    'PublicKey = BBBBfixtureBBBBnotAkeyBBBBBBBBBBBBBBBBBBBBB=' \
    'Endpoint = vpn.example.org:51820' 'AllowedIPs = 10.213.0.0/22' \
    'PersistentKeepalive = 25' '')"
  {
    printf '%s\n\n' "$want"
    printf '%s\n' \
      '█▀▀▀▀▀█ ▄▀▄ █▀▀▀▀▀█' '█ ███ █ ▀▄█ █ ███ █' '  ▀▀▀▀▀ ▀ ▀ ▀▀▀▀▀▀▀  ' \
      $'\e[40m  \e[47m  \e[0m' '▄▄▄ = ▀▀' ''
  } > "$d/add-device.out"
  got="$(conf_filter < "$d/add-device.out")"
  if [ "$got" != "$want" ]; then
    echo "wg-canary self-test: the filter kept more than the config:" >&2
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") >&2 || true
    return 1
  fi
  echo "wg-canary self-test: ok"
}

if [ "${1:-}" = "--self-test" ] && [ $# -eq 1 ]; then
  self_test
  exit $?
fi

if [ $# -ne 1 ] || [ -z "${1:-}" ]; then
  echo "usage: wg-canary.sh <wg.conf> | --self-test" >&2
  exit 2
fi
conf="$1"
if [ ! -r "$conf" ]; then
  echo "wg-canary: the config file is unreadable" >&2
  exit 2
fi
client="${VPN_CLIENT:-}"
if [ -z "$client" ] || [ ! -x "$client" ]; then
  echo "wg-canary: set VPN_CLIENT to the built tests/e2e/vpn-client binary" >&2
  exit 2
fi
command -v jq >/dev/null || { echo "wg-canary: jq is required" >&2; exit 2; }
root="${CANARY_CHECKOUT:-$(cd "$(dirname "$0")/../.." && pwd)}"

domain="${CANARY_DOMAIN:-}"
if [ -z "$domain" ] && [ -r "$root/.env" ]; then
  domain="$(grep -E '^PORTCULLIS_DOMAIN=' "$root/.env" | tail -n 1 | cut -d= -f2- | tr -d "\"'" || true)"
fi
if [ -z "$domain" ]; then
  echo "wg-canary: set CANARY_DOMAIN (no PORTCULLIS_DOMAIN in .env)" >&2
  exit 2
fi

umask 077
tmp="$(mktemp -d "${TMPDIR:-/tmp}/wg-canary.XXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
chmod 0700 "$tmp"
: > "$tmp/wg.conf"
chmod 0600 "$tmp/wg.conf"
conf_filter < "$conf" > "$tmp/wg.conf"

common=()
if [ -n "${CANARY_ENDPOINT:-}" ]; then
  common+=(--endpoint "$CANARY_ENDPOINT")
fi
ca=()
if [ -n "${CANARY_CA_FILE:-}" ]; then
  ca+=(--ca-file "$CANARY_CA_FILE")
fi

# One vpn-client run: its JSON line ({} when it printed none). Its stderr
# (usage errors only; it never prints the config) is dropped.
vc() {
  local out
  out="$("$client" ${common[@]+"${common[@]}"} "$@" < "$tmp/wg.conf" 2>/dev/null || true)"
  if [ -z "$out" ] || ! jq -e 'type == "object"' >/dev/null 2>&1 <<<"$out"; then
    out='{}'
  fi
  printf '%s' "$out"
}

host="people.$domain"
a="$(vc --dns "$host" --type A)"
aaaa="$(vc --dns "$host" --type AAAA)"
get="$(vc ${ca[@]+"${ca[@]}"} --resolve "$host:443:10.213.0.1" --get "https://$host/")"
probe="$(vc --probe 10.213.0.1 --ports 80)"

handshake="$(jq '.handshake == true' <<<"$a")"
people_a="$(jq '(.answers // []) | any(endswith(" A 10.213.0.1"))' <<<"$a")"
aaaa_nodata="$(jq '.handshake == true and .rcode == "NOERROR" and ((.answers // []) | length) == 0' <<<"$aaaa")"
people_get="$(jq --arg auth "https://auth.$domain/" '.status == 302 and ((.location // "") | startswith($auth))' <<<"$get")"
http80="$(jq '(.open // []) | index(80) != null' <<<"$probe")"

link='"skipped"'
if [ -x "$root/portcullis" ]; then
  lj="$(cd "$root" && ./portcullis link status --json 2>/dev/null || true)"
  if jq -e '.enabled == true and ((.peers // []) | length) > 0' >/dev/null 2>&1 <<<"$lj"; then
    link="$(jq '.problem == false' <<<"$lj")"
  fi
fi

line="$(jq -cn \
  --argjson handshake "$handshake" --argjson people_a "$people_a" \
  --argjson aaaa_nodata "$aaaa_nodata" --argjson people_get "$people_get" \
  --argjson http80 "$http80" --argjson link_status "$link" \
  '{handshake: $handshake, people_a: $people_a, aaaa_nodata: $aaaa_nodata,
    people_get: $people_get, http80: $http80, link_status: $link_status}')"
printf '%s\n' "$line"
verdict <<<"$line"
