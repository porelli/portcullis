#!/usr/bin/env bash
# traefik-authloop.sh — the HA forwardAuth loopback (Task 33b ruling (a)),
# live on the pinned Traefik, with the chart's own HA values (rendered here:
# the loopback entrypoints' environment, the loopback routers / services,
# core-fast, the portcullis-auth middleware). CI unit-tests; Docker only.
#   1. headers: the request the auth service sees through the loopback is
#      byte-for-byte the one it sees from the middleware directly (the
#      original host, proto, URI, method, client address; X-Forwarded-For
#      not appended to), and so is what the client gets back from a denial;
#      a client's own X-Auth-Request-User never reaches the app (the auth
#      service's answer replaces it), on both paths;
#   2. fail closed: an auth service slower than core-fast's response-header
#      timeout gets the client a 5xx, never the app;
#   3. loopback only: the entrypoints answer on 127.0.0.1 inside Traefik's
#      container and nowhere else (not its own address, not another
#      container, not a published port);
#   4. no replay (final review M10): through the chart's core-retry and
#      core-fast, a POST reaches a backend that drops it once, and one
#      slower than the response-header timeout once. Found here: Traefik
#      retries no request once its headers were sent (a GET neither), only
#      a connection that was refused (nothing reached the backend, a POST
#      too); a refused GET spending core-retry's back-off (≥ its 100 ms
#      initialInterval, the access log's Overhead) proves the retry is
#      wired, so the POST checks can't pass vacuously.
#   5. failover (Task 36 ruling R36-1), through the chart's loopback
#      routers and services as rendered (core-retry, core-fast's 1 s dial,
#      the passive health check) with two servers: one at an address
#      nobody holds (a lost node's pod) and one live: every forwardAuth
#      request reaches the app, the dead server is ejected after its
#      failures (later requests never wait on its dial), and once it
#      answers again it serves again after the check's window; with every
#      server dead the client gets a 5xx, never the app (fail closed).
#      Keycloak's service as rendered (Task 36 ruling R36-5) behind
#      core-retry with two of three replica names unresolvable (a lost
#      node's or a restarting pod's: no DNS record): a failed lookup is a
#      dial failure the retry moves on from, so every request, one at a
#      time and 12 at once, reaches the live replica.
#      Final review I2: the browser routes' Keycloak service (its active
#      check) and kcinternal's (the passive one) both pass this.
#   6. Keycloak's browser routes all ejected (Task 36 ruling R36-7): the
#      chart's keycloak-unavailable middleware as rendered (only its page
#      service's server swapped for group-gate itself, built from this
#      checkout) before core-retry: with every replica name unresolvable,
#      and with a replica answering the designed outage 503 that sets a
#      cookie, the client gets the page with the failed answer's status
#      (group-gate serves it with 200: final review I3), Retry-After, its
#      text and no Set-Cookie at all.
#   7. Keycloak's machine endpoints (R36-7b): the chart's keycloak-machine
#      and keycloak routers' rules and priorities as rendered, on this
#      Traefik: every machine path (token, introspect, revoke, certs,
#      userinfo, CIBA, device, .well-known) reaches the machine router; the
#      browser paths (auth, login-actions, logout) and near misses the other.
#   8. No unauthenticated lever (final review I2): every browser-facing
#      service as rendered (core-group-gate-8080, group-gate,
#      core-forward-auth-4180, forward-auth-ext, core-keycloak-8080) keeps
#      serving after its replicas answered 500 and 501 (what any client can
#      make oauth2-proxy, Keycloak and group-gate answer); the passive
#      services (the loopback's, kcinternal's) eject on the same answers, so
#      the check bites.
# Images by digest (compose's Traefik, the e2e busybox). Nothing secret.
set -euo pipefail
cd "$(dirname "$0")/../.."
PY="${PY:-/tmp/k8s-venv/bin/python}"
TRAEFIK="$(PORTCULLIS_HOME="$PWD" bash -c '. scripts/lib/kube_install.sh && kube_image_pins' | jq -r '.traefik')"
BUSYBOX="docker.io/library/busybox:1.38.0-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6"
case "$TRAEFIK" in *@sha256:*) ;; *) echo "FAIL: compose's traefik isn't pinned by digest"; exit 1 ;; esac
fail() { echo "FAIL: $*"; exit 1; }
w="$(mktemp -d)"; chmod 755 "$w"
id="ta$$"
cleanup() { docker rm -f "$id-tr" "$id-be" "$id-other" "$id-drop" "$id-be2" "$id-be3" "$id-gg" >/dev/null 2>&1 || true; docker network rm "$id" >/dev/null 2>&1 || true; docker rmi "$id-gg" >/dev/null 2>&1 || true; rm -rf "$w"; }
trap cleanup EXIT

# The auth stand-in: busybox httpd CGIs. deny: 401 + the request's headers;
# allow: 200 + X-Auth-Request-User alice; slow: 20 s, then 200; app: the
# headers the app gets.
mkdir -p "$w/www/cgi-bin" "$w/dyn"
hdrs='env | grep -E "^(HTTP_|REQUEST_URI=|REQUEST_METHOD=|QUERY_STRING=)" | LC_ALL=C sort'
printf '#!/bin/sh\necho "Status: 401 Unauthorized"\necho "Content-Type: text/plain"\necho "X-Auth-Deny: 1"\necho\n%s\n' "$hdrs" > "$w/www/cgi-bin/deny"
printf '#!/bin/sh\necho "Status: 200 OK"\necho "X-Auth-Request-User: alice"\necho "Content-Type: text/plain"\necho\necho ok\n' > "$w/www/cgi-bin/allow"
printf '#!/bin/sh\nsleep 20\necho "Status: 200 OK"\necho "X-Auth-Request-User: alice"\necho\necho late\n' > "$w/www/cgi-bin/slow"
printf '#!/bin/sh\necho "Content-Type: text/plain"\necho\necho APP\n%s\n' "$hdrs" > "$w/www/cgi-bin/app"
printf '#!/bin/sh\necho "$HOSTNAME" >> /hits/who\necho "Status: 200 OK"\necho "X-Auth-Request-User: alice"\necho\necho ok\n' > "$w/www/cgi-bin/allow5"
printf '#!/bin/sh\necho "Status: 503 Service Unavailable"\necho "Retry-After: 60"\necho "Cache-Control: no-store"\necho "Content-Type: text/html"\necho\necho "UNAVAILABLE-PAGE Sign-in is temporarily unavailable"\n' > "$w/www/cgi-bin/unavail"
printf '#!/bin/sh\necho "Status: 503 Service Unavailable"\necho "Set-Cookie: KEYCLOAK_IDENTITY=gone; Max-Age=0; Path=/"\necho\necho KC-OUTAGE\n' > "$w/www/cgi-bin/kc503"
printf '#!/bin/sh\necho "Content-Type: text/plain"\necho\necho MACHINE\n' > "$w/www/cgi-bin/mach"
printf '#!/bin/sh\necho "Content-Type: text/plain"\necho\necho BROWSER\n' > "$w/www/cgi-bin/kcb"
printf '#!/bin/sh\necho "Status: 500 Internal Server Error"\necho\necho ERR\n' > "$w/www/cgi-bin/e500"
printf '#!/bin/sh\necho "Status: 501 Not Implemented"\necho\necho ERR\n' > "$w/www/cgi-bin/e501"
# The active checks' paths (portcullis.healthPath) on the stand-ins.
mkdir -p "$w/www/realms/portcullis/.well-known"
for f in healthz ping realms/portcullis/.well-known/openid-configuration; do echo ok > "$w/www/$f"; done
printf '#!/bin/sh\necho "$REQUEST_METHOD" >> /hits/log\nsleep 20\necho "Status: 200 OK"\necho\necho late\n' > "$w/www/cgi-bin/count"
# drop: reads the request line, records the method, closes without an answer.
printf '#!/bin/sh\nread -r m _\necho "$m" >> /hits/drop\n' > "$w/www/drop"; chmod 755 "$w/www/drop"
mkdir -p "$w/hits"; chmod 777 "$w/hits"
chmod 755 "$w/www/cgi-bin/"*

# The chart's HA values → Traefik's static flags + one dynamic file.
"$PY" - "$w" <<'PY'
import json, pathlib, sys, yaml
sys.path.insert(0, "tests")
import k8s_lib as K
w = pathlib.Path(sys.argv[1])
vals = yaml.safe_load((K.ROOT / "tests" / "k8s-ci-values-ha.yaml").read_text())
docs = K.render(vals)
ds = next(d for d in docs if d.get("kind") == "DaemonSet" and d["metadata"]["name"] == "traefik")
env = {e["name"]: e.get("value") for e in ds["spec"]["template"]["spec"]["containers"][0]["env"]}
flags = []
eps = {}
for k, v in env.items():
    if k.startswith("TRAEFIK_ENTRYPOINTS_AUTH"):
        rest = k[len("TRAEFIK_ENTRYPOINTS_"):]
        ep, _, opt = rest.partition("_")
        opt = {"ADDRESS": "address", "FORWARDEDHEADERS_TRUSTEDIPS": "forwardedHeaders.trustedIPs",
               "FORWARDEDHEADERS_NOTAPPENDXFORWARDEDFOR": "forwardedHeaders.notAppendXForwardedFor"}[opt]
        flags.append(f"--entrypoints.{ep.lower()}.{opt}={v}")
        if opt == "address":
            eps[ep.lower()] = v
assert set(eps) == {"authfa", "authext", "authgate"}, eps
dyn = next(c for c in docs if c.get("kind") == "ConfigMap" and c["metadata"]["name"] == "traefik-dynamic")
http = yaml.safe_load(dyn["data"]["kubernetes.yml"])["http"]
fa = http["middlewares"]["portcullis-auth"]["forwardAuth"]
assert fa["address"] == f"http://{eps['authfa']}", fa
be = "http://authbe:8080"
mw, routers, services = {}, {}, {}
for case in ("deny", "allow", "slow"):
    direct = dict(fa, address=f"{be}/cgi-bin/{case}")
    loop = dict(fa, address=f"http://{eps['authfa']}/cgi-bin/{case}")
    mw[f"direct-{case}"], mw[f"loop-{case}"] = {"forwardAuth": direct}, {"forwardAuth": loop}
    for path in ("direct", "loop"):
        routers[f"{path}-{case}"] = {"entryPoints": ["pub"], "rule": f"PathPrefix(`/{path}/{case}`)",
                                     "middlewares": [f"{path}-{case}", "to-app"], "service": "app"}
mw["to-app"] = {"replacePath": {"path": "/cgi-bin/app"}}
services["app"] = {"loadBalancer": {"servers": [{"url": be}]}}
# The chart's loopback router and service as rendered, the server the stand-in.
r = http["routers"]["authloop-forward-auth"]
routers["authloop-forward-auth"] = r
s = json.loads(json.dumps(http["services"]["authloop-forward-auth"]))
s["loadBalancer"]["servers"] = [{"url": be}]
# One stand-in server here: the chart's rule for a lone server (no passive
# check: one failure — case 2's timed-out leg — would leave none). Case 5
# runs the check as rendered, with two servers.
s["loadBalancer"].pop("passiveHealthCheck", None)
services["authloop-forward-auth"] = s
# 4. The chart's core-retry before a slow backend on core-fast.
assert http["middlewares"]["core-retry"]["retry"].get("retryNonIdempotentMethod") is False, http["middlewares"]["core-retry"]
mw["core-retry"] = http["middlewares"]["core-retry"]
mw["to-count"] = {"replacePath": {"path": "/cgi-bin/count"}}
routers["retry"] = {"entryPoints": ["pub"], "rule": "PathPrefix(`/retry`)", "middlewares": ["core-retry", "to-count"], "service": "slowapp"}
services["slowapp"] = {"loadBalancer": {"servers": [{"url": be}], "serversTransport": "core-fast"}}
routers["drop"] = {"entryPoints": ["pub"], "rule": "PathPrefix(`/drop`)", "middlewares": ["core-retry"], "service": "dropapp"}
routers["refused"] = {"entryPoints": ["pub"], "rule": "PathPrefix(`/refused`)", "middlewares": ["core-retry"], "service": "refusedapp"}
services["refusedapp"] = {"loadBalancer": {"servers": [{"url": "http://dropbe:9001"}], "serversTransport": "core-fast"}}
services["dropapp"] = {"loadBalancer": {"servers": [{"url": "http://dropbe:9000"}], "serversTransport": "core-fast"}}
# 5. failover: the chart's authext / authgate loopback routers and services
# as rendered (core-retry, core-fast, the passive check, passHostHeader),
# only the servers swapped for the test's addresses (filled in by the shell).
for lr, srv in (("authloop-forward-auth-ext", ["@BE3@", "@BE2@"]), ("authloop-group-gate", ["@DEAD1@", "@DEAD2@"])):
    assert http["routers"][lr].get("middlewares") == ["core-retry"], http["routers"][lr]
    routers[lr] = http["routers"][lr]
    s5 = json.loads(json.dumps(http["services"][lr]))
    assert s5["loadBalancer"].get("passiveHealthCheck"), s5
    s5["loadBalancer"]["servers"] = [{"url": u} for u in srv]
    services[lr] = s5
kc = json.loads(json.dumps(http["services"]["core-keycloak-8080"]))
assert kc["loadBalancer"].get("healthCheck") and "passiveHealthCheck" not in kc["loadBalancer"] and kc["loadBalancer"].get("serversTransport") == "core-fast", kc
kc["loadBalancer"]["servers"] = [{"url": "http://kc-gone-1:8080"}, {"url": "http://kc-gone-2:8080"}, {"url": "@BE2@"}]
services["kc"] = kc
kci = json.loads(json.dumps(http["services"]["core-keycloak-internal-8080"]))
assert kci["loadBalancer"].get("passiveHealthCheck") and "healthCheck" not in kci["loadBalancer"] and kci["loadBalancer"].get("serversTransport") == "core-fast", kci
kci["loadBalancer"]["servers"] = kc["loadBalancer"]["servers"]
services["kci"] = kci
mw["to-allow5"] = {"replacePath": {"path": "/cgi-bin/allow5"}}
routers["kc"] = {"entryPoints": ["pub"], "rule": "PathPrefix(`/kc/`)", "middlewares": ["to-allow5", "core-retry"], "service": "kc"}
routers["kci"] = {"entryPoints": ["pub"], "rule": "PathPrefix(`/kci/`)", "middlewares": ["to-allow5", "core-retry"], "service": "kci"}
# 6. The chart's keycloak-unavailable, its page service the stand-in.
ku = json.loads(json.dumps(http["middlewares"]["keycloak-unavailable"]))
assert ku["errors"]["status"] == ["502-504"] and ku["errors"]["query"] == "/signin-unavailable", ku
assert ku["errors"]["service"] == "core-group-gate-8080", ku
ku["errors"]["service"] = "unavailpage"
mw["keycloak-unavailable"] = ku
# The page's service as rendered, its server group-gate (this checkout's).
pg = json.loads(json.dumps(http["services"]["core-group-gate-8080"]))
pg["loadBalancer"]["servers"] = [{"url": "http://ggpage:8080"}]
services["unavailpage"] = pg
kcdead = json.loads(json.dumps(http["services"]["core-keycloak-8080"]))
kcdead["loadBalancer"]["servers"] = [{"url": "http://kc-dead-1:8080"}, {"url": "http://kc-dead-2:8080"}]
services["kcdead"] = kcdead
kc503 = json.loads(json.dumps(http["services"]["core-keycloak-8080"]))
kc503["loadBalancer"]["servers"] = [{"url": "@BE2@"}]
services["kc503"] = kc503
mw["to-kc503"] = {"replacePath": {"path": "/cgi-bin/kc503"}}
routers["kcerr"] = {"entryPoints": ["pub"], "rule": "PathPrefix(`/kcerr`)", "middlewares": ["keycloak-unavailable", "core-retry"], "service": "kcdead"}
routers["kcout"] = {"entryPoints": ["pub"], "rule": "PathPrefix(`/kcout`)", "middlewares": ["to-kc503", "keycloak-unavailable", "core-retry"], "service": "kc503"}
# 7. The rendered machine / keycloak rules on this Traefik (host auth.<d>).
irs = {d["metadata"]["name"]: d["spec"]["routes"][0] for d in docs if d.get("kind") == "IngressRoute"}
for name, tag in (("keycloak-machine", "mach"), ("keycloak", "kcb")):
    mw[f"to-{tag}"] = {"replacePath": {"path": f"/cgi-bin/{tag}"}}
    routers[f"r-{tag}"] = {"entryPoints": ["pub"], "rule": irs[name]["match"], "priority": irs[name]["priority"], "middlewares": [f"to-{tag}"], "service": "app"}
# 8. Each service as rendered, its two servers live stand-ins.
mw["to-e500"], mw["to-e501"] = {"replacePath": {"path": "/cgi-bin/e500"}}, {"replacePath": {"path": "/cgi-bin/e501"}}
lever = {}
for name in ("core-group-gate-8080", "group-gate", "core-forward-auth-4180", "forward-auth-ext", "core-keycloak-8080",
             "authloop-group-gate", "authloop-forward-auth", "authloop-forward-auth-ext", "core-keycloak-internal-8080"):
    s8 = json.loads(json.dumps(http["services"][name]))
    s8["loadBalancer"]["servers"] = [{"url": "@BE2@"}, {"url": be}]
    services[f"lv-{name}"] = s8
    lever[name] = "passive" if "passiveHealthCheck" in s8["loadBalancer"] else "active"
    for t, m in (("e500", "to-e500"), ("e501", "to-e501"), ("ok", "to-allow5")):
        routers[f"lv-{name}-{t}"] = {"entryPoints": ["pub"], "rule": f"PathPrefix(`/lv/{name}/{t}`)", "middlewares": [m], "service": f"lv-{name}"}
assert lever == {"core-group-gate-8080": "active", "group-gate": "active", "core-forward-auth-4180": "active", "forward-auth-ext": "active",
                 "core-keycloak-8080": "active", "authloop-group-gate": "passive", "authloop-forward-auth": "passive",
                 "authloop-forward-auth-ext": "passive", "core-keycloak-internal-8080": "passive"}, lever
(w / "lever").write_text("".join(f"{k} {v}\n" for k, v in lever.items()))
for case, ep in (("five", "authext"), ("dead", "authgate")):
    mw[f"loop-{case}"] = {"forwardAuth": dict(fa, address=f"http://{eps[ep]}/cgi-bin/allow5")}
    routers[f"loop-{case}"] = {"entryPoints": ["pub"], "rule": f"PathPrefix(`/{case}`)", "middlewares": [f"loop-{case}", "to-app"], "service": "app"}
doc = {"http": {"middlewares": mw, "routers": routers, "services": services,
                "serversTransports": {"core-fast": http["serversTransports"]["core-fast"]}}}
assert http["serversTransports"]["core-fast"]["forwardingTimeouts"]["dialTimeout"] == "1s", http["serversTransports"]["core-fast"]
(w / "dyn" / "d.yml").write_text(yaml.safe_dump(doc))
(w / "flags").write_text("\n".join(flags) + "\n")
print("core-fast:", http["serversTransports"]["core-fast"], flush=True)
PY
mapfile -t flags < "$w/flags"
# The placeholders filled in once the network's subnet is known (below).
for _ in 1 2 3 4 5; do
  net="10.253.$((RANDOM % 250)).0"
  docker network create --subnet "$net/24" "$id" >/dev/null 2>&1 && break
  net=""
done
[ -n "$net" ] || fail "no free test subnet for the network"
pre="${net%.0}"
d="$(sed "s#@BE2@#http://$pre.20:8080#; s#@BE3@#http://$pre.21:8080#; s#@DEAD1@#http://$pre.98:8080#; s#@DEAD2@#http://$pre.99:8080#" "$w/dyn/d.yml")"
printf '%s\n' "$d" > "$w/dyn/d.yml"
# be2 live; be3 made but not started (its address held by nobody: a lost
# node's pod), started later for the comeback.
docker run -d --name "$id-be2" --hostname be2 --network "$id" --ip "$pre.20" -v "$w/www:/www:ro" -v "$w/hits:/hits" "$BUSYBOX" httpd -f -p 8080 -h /www >/dev/null
docker create --name "$id-be3" --hostname be3 --network "$id" --ip "$pre.21" -v "$w/www:/www:ro" -v "$w/hits:/hits" "$BUSYBOX" httpd -f -p 8080 -h /www >/dev/null
# group-gate itself for the sign-in-unavailable page (6; final review I3).
docker build -q -t "$id-gg" group-gate >/dev/null
docker run -d --name "$id-gg" --network "$id" --network-alias ggpage -e PORTCULLIS_DOMAIN=ci.example.org "$id-gg" >/dev/null
docker run -d --name "$id-be" --network "$id" --network-alias authbe -v "$w/www:/www:ro" -v "$w/hits:/hits" "$BUSYBOX" httpd -f -p 8080 -h /www >/dev/null
docker run -d --name "$id-tr" --network "$id" -p 127.0.0.1::8000 -v "$w/dyn:/dyn:ro" "$TRAEFIK" \
  --entrypoints.pub.address=:8000 --entrypoints.pub.asDefault=true "${flags[@]}" \
  --providers.file.directory=/dyn --log.level=INFO --accesslog=true --accesslog.format=json >/dev/null
docker run -d --name "$id-other" --network "$id" "$BUSYBOX" sleep 600 >/dev/null
docker run -d --name "$id-drop" --network "$id" --network-alias dropbe -v "$w/www:/www:ro" -v "$w/hits:/hits" "$BUSYBOX" nc -lk -p 9000 -e /www/drop >/dev/null
port="$(docker port "$id-tr" 8000/tcp | sed -n 's/.*:\([0-9]*\)$/\1/p' | head -1)"
# Up, and the file provider's routers loaded (until then every path is
# Traefik's own 404: CI run 46334026526).
for _ in $(seq 1 60); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/direct/deny/ready")" = 401 ] \
    && [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/loop/deny/ready")" = 401 ] && break
  sleep 1
done
req() { # req <path> [extra curl args]: the body, then the status line
  curl -s -m 30 -w '\n%{http_code}\n' -H 'X-Forwarded-For: 203.0.113.9' -H 'X-Forwarded-Host: evil.example' \
    -H 'X-Forwarded-Proto: gopher' -H 'X-Auth-Request-User: evil' -H 'X-Real-Ip: 203.0.113.9' "$@" "http://127.0.0.1:$port$1"
}

# 1. headers: the denial echoes what the auth service saw.
for p in direct loop; do req "/$p/deny/some/path?q=1&r=%2F" -H 'Cookie: a=b' | sed "s#/$p/#/X/#g" > "$w/$p-deny"; done
grep -q '^401$' "$w/direct-deny" || fail "the direct denial isn't a 401: $(tail -3 "$w/direct-deny")"
grep -q '^HTTP_X_FORWARDED_URI=/X/deny/some/path?q=1&r=%2F$' "$w/direct-deny" || fail "no X-Forwarded-Uri in $(cat "$w/direct-deny")"
diff -u "$w/direct-deny" "$w/loop-deny" || fail "the auth service sees another request through the loopback (above)"
grep -q 'HTTP_X_FORWARDED_FOR=[0-9.]*$' "$w/loop-deny" || fail "X-Forwarded-For isn't one address through the loopback"
# The client's own X-Auth-Request-User is replaced by the auth answer's.
for p in direct loop; do req "/$p/allow/x" > "$w/$p-allow"; done
for p in direct loop; do
  grep -q '^APP$' "$w/$p-allow" || fail "$p: an allowed request didn't reach the app: $(tail -3 "$w/$p-allow")"
  grep -q '^HTTP_X_AUTH_REQUEST_USER=alice$' "$w/$p-allow" || fail "$p: the app's X-Auth-Request-User isn't the auth service's: $(grep X_AUTH "$w/$p-allow")"
done
diff -u <(sed 's#/direct/#/X/#g' "$w/direct-allow") <(sed 's#/loop/#/X/#g' "$w/loop-allow") || fail "the app sees another request through the loopback (above)"
echo "PASS: the auth service and the app see the same request through the loopback (host, proto, URI, client address; no hop appended; X-Auth-Request-* the auth service's)"

# 2. fail closed: slower than core-fast's response-header timeout.
t0=$SECONDS
out="$(req /loop/slow/x)"; code="$(printf '%s\n' "$out" | tail -1)"
[ "${code:0:1}" = 5 ] || fail "a slow auth service through the loopback answered $code (want a 5xx): $out"
printf '%s\n' "$out" | grep '^APP$' >/dev/null && fail "a timed-out auth leg reached the app"
[ $((SECONDS - t0)) -lt 19 ] || fail "the loopback didn't time the auth service out ($((SECONDS - t0)) s)"
echo "PASS: a timed-out auth leg is denied with $code in $((SECONDS - t0)) s, never the app"

# 3. loopback only.
docker exec "$id-tr" wget -q -O /dev/null -T 3 "http://127.0.0.1:8471/cgi-bin/allow" || fail "the loopback doesn't answer on 127.0.0.1 inside Traefik"
ip="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$id\").IPAddress}}" "$id-tr")"
for p in 8471 8472 8473; do
  docker exec "$id-tr" wget -q -O /dev/null -T 3 "http://$ip:$p/" 2>/dev/null && fail "the loopback :$p answers on Traefik's own address $ip"
  docker exec "$id-other" wget -q -O /dev/null -T 3 "http://$ip:$p/" 2>/dev/null && fail "the loopback :$p answers another container"
  docker port "$id-tr" "$p/tcp" >/dev/null 2>&1 && fail "the loopback :$p is published"
done
echo "PASS: the loopback entrypoints answer on 127.0.0.1 only (not $ip, not another container, not published)"

# 4. no replay: a POST reaches a backend that drops it once, and one past
# core-fast's response-header timeout once; core-retry's back-off on a
# refused GET shows the retry runs on these routers (not vacuous).
: > "$w/hits/drop"; : > "$w/hits/log"
curl -s -m 30 -o /dev/null -X POST -d 'x=1' "http://127.0.0.1:$port/drop/post" || true
curl -s -m 30 -o /dev/null "http://127.0.0.1:$port/refused/get" || true
sleep 1
# The retry's back-off on a refused GET (Overhead, ns): it ran.
over() { docker logs "$id-tr" 2>&1 | jq -R -r --arg p "$1" 'fromjson? | select(.RequestPath? == $p) | .Overhead // 0' | tail -1; }
[ "$(over /refused/get)" -ge 90000000 ] || fail "a refused GET spent $(over /refused/get) ns in Traefik (want ≥ core-retry's 100 ms back-off: the retry isn't wired, the POST checks prove nothing)"
[ "$(grep -c '^POST$' "$w/hits/drop")" = 1 ] || fail "a dropped POST reached the backend $(grep -c '^POST$' "$w/hits/drop") times (want once: never replayed)"
code="$(curl -s -m 60 -o /dev/null -w '%{http_code}' -X POST -d 'x=1' "http://127.0.0.1:$port/retry/post")"
sleep 1
[ "${code:0:1}" = 5 ] || fail "a POST past the header timeout answered $code (want a 5xx)"
[ "$(grep -c '^POST$' "$w/hits/log")" = 1 ] || fail "a timed-out POST reached the backend $(grep -c '^POST$' "$w/hits/log") times (want once: never replayed)"
echo "PASS: POSTs reach the backend once (dropped: not replayed; timed out with $code: not replayed); core-retry's back-off ran on a refused GET"

# 5. failover through the chart's loopback router / service shapes.
: > "$w/hits/who"
slow=0
for i in $(seq 1 12); do
  t="$(curl -s -m 30 -o "$w/five.out" -w '%{http_code} %{time_total}' "http://127.0.0.1:$port/five/x$i")"
  [ "${t% *}" = 200 ] && grep -q '^APP$' "$w/five.out" || fail "failover: request $i with one dead server answered ${t% *} (want the app)"
  awk -v x="${t#* }" 'BEGIN { exit !(x >= 0.9) }' && slow=$((slow + 1))
done
[ "$slow" -le 4 ] || fail "failover: $slow of 12 requests waited on the dead server's dial (want ≤ 4: ejected after 3 failures)"
grep -q '^be3$' "$w/hits/who" && fail "failover: be3 served while it was down"
echo "PASS: one dead server of two: 12 of 12 forwardAuth requests reached the app, $slow waited on its 1 s dial before the passive check ejected it"
docker start "$id-be3" >/dev/null
sleep 12  # the check's 10 s window
: > "$w/hits/who"
for i in $(seq 1 10); do curl -s -m 30 -o /dev/null "http://127.0.0.1:$port/five/back$i"; done
grep -q '^be3$' "$w/hits/who" || fail "failover: be3 never served again after the check's window (an ejected server must come back)"
echo "PASS: the ejected server serves again once it answers ($(grep -c '^be3$' "$w/hits/who") of 10 after the window)"
for i in $(seq 1 6); do
  out="$(curl -s -m 30 -w '\n%{http_code}\n' "http://127.0.0.1:$port/dead/x$i")"; code="$(printf '%s\n' "$out" | tail -1)"
  [ "${code:0:1}" = 5 ] || fail "failover: every auth server dead answered $code (want a 5xx)"
  printf '%s\n' "$out" | grep '^APP$' >/dev/null && fail "failover: every auth server dead reached the app"
done
echo "PASS: every auth server dead (ejected): a 5xx each time ($code last), never the app"

# 5. Keycloak's services: two of three replica names unresolvable (the
# browser routes' ejects them by its active check: its first round is in).
sleep 3
for k in kc kci; do
  for i in $(seq 1 12); do
    code="$(curl -s -m 30 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/$k/x$i")"
    [ "$code" = 200 ] || fail "$k: Keycloak's service with two replica names unresolvable answered $code (request $i; want the live replica)"
  done
  bad="$(seq 1 60 | xargs -P 12 -I{} curl -s -m 30 -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$port/$k/p{}" | grep -cv '^200$' || true)"
  [ "$bad" = 0 ] || fail "$k: Keycloak's service with two replica names unresolvable: $bad of 60 concurrent requests failed"
done
echo "PASS: Keycloak's services as rendered (the browser routes' with its active check, kcinternal's with the passive one), two of three replica names unresolvable: 12 of 12 and 60 of 60 (12 at once) reached the live replica"

# 6. Keycloak all ejected: the sign-in-unavailable page, no cookie.
for p in kcerr kcout; do
  for i in 1 2 3 4; do
    curl -s -m 30 -D "$w/$p.h" -o "$w/$p.b" -H 'Cookie: KEYCLOAK_IDENTITY=kept' "http://127.0.0.1:$port/$p/auth$i" >/dev/null
    code="$(head -1 "$w/$p.h" | awk '{print $2}')"
    case "$code" in 502|503|504) ;; *) fail "$p: Keycloak all out answered $code (want the failed answer's 502–504 kept)" ;; esac
    grep -q 'id="pc-signin-unavailable"' "$w/$p.b" && grep -q 'Sign-in is temporarily unavailable' "$w/$p.b" \
      || fail "$p: not group-gate's sign-in-unavailable page: $(head -c 200 "$w/$p.b")"
    grep -qi '^Retry-After: 60' "$w/$p.h" || fail "$p: no Retry-After: $(cat "$w/$p.h")"
    grep -qi '^Set-Cookie' "$w/$p.h" && fail "$p: a cookie changed: $(grep -i '^Set-Cookie' "$w/$p.h")"
  done
done
# The page itself is a 200 (final review I3): never a 5xx of its own.
[ "$(docker exec "$id-tr" wget -S -q -O /dev/null http://ggpage:8080/signin-unavailable 2>&1 | awk '/HTTP\//{print $2}' | tail -1)" = 200 ] \
  || fail "group-gate's /signin-unavailable isn't a 200"
echo "PASS: Keycloak's browser routes with every replica out (names unresolvable; a replica's outage 503 setting a cookie): group-gate's sign-in-unavailable page (itself a 200), the failed answer's status kept ($code), Retry-After, no Set-Cookie"

# 7. Keycloak's machine endpoints on the rendered rules.
auth="auth.$("$PY" -c 'import sys; sys.path.insert(0, "tests"); import k8s_lib as K; print(K.domain())')"
for sub in token token/introspect revoke certs userinfo ext/ciba/auth auth/device; do
  got="$(curl -s -m 10 -H "Host: $auth" "http://127.0.0.1:$port/realms/portcullis/protocol/openid-connect/$sub")"
  [ "$got" = MACHINE ] || fail "machine path $sub answered by ${got:-nothing} (want keycloak-machine)"
done
[ "$(curl -s -m 10 -H "Host: $auth" "http://127.0.0.1:$port/realms/portcullis/.well-known/openid-configuration")" = MACHINE ] || fail ".well-known isn't keycloak-machine's"
for p in /realms/portcullis/protocol/openid-connect/auth /realms/portcullis/login-actions/authenticate /realms/portcullis/protocol/openid-connect/logout \
         /realms/portcullis/protocol/openid-connect/tokenx /realms/portcullis/protocol/openid-connect/token/x /realms/portcullis/.well-known; do
  got="$(curl -s -m 10 -H "Host: $auth" "http://127.0.0.1:$port$p")"
  [ "$got" = BROWSER ] || fail "browser path $p answered by ${got:-nothing} (want keycloak's router, with keycloak-unavailable@file)"
done
echo "PASS: the rendered keycloak-machine rule on this Traefik: its 8 machine paths reach it; auth, login-actions, logout and near misses reach keycloak's router"

# 8. No unauthenticated lever (final review I2).
while read -r name kind; do
  for i in 1 2 3; do
    for t in e500 e501; do curl -s -m 10 -o /dev/null "http://127.0.0.1:$port/lv/$name/$t/$i"; done
  done
  code="$(curl -s -m 10 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/lv/$name/ok/x")"
  if [ "$kind" = active ]; then
    [ "$code" = 200 ] || fail "$name: after its replicas answered 500 / 501 a request got $code (want 200: no 5xx a client can cause may eject a browser-facing replica)"
  else
    [ "$code" = 503 ] || fail "$name: after its replicas answered 500 / 501 a request got $code (want 503: its passive check ejects them — the check bites)"
  fi
done < "$w/lever"
echo "PASS: 500 / 501 answers eject no replica of the browser-facing services (their active checks); the loopback's and kcinternal's passive checks eject on them"
