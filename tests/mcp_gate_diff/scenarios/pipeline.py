"""The request pipeline's refusals (spec "Routes and the request
pipeline"): bad targets, metadata documents, every 401 reason (no token,
malformed, bad signature, alg none / HS256, unknown kid with its JWKS
refetch, expired, not yet valid, typ, client, audience, issuer), every
403 (scope, impersonated, population, sign-in rule, Origin), 404, 405,
413, the rate limits' 429, and an allowed request beside each."""

import base64
import hashlib
import hmac
import time

import fixtures
from clients import build
from scenarios import V2025, Scenario, Step, get, init_params, post, rpc

G = "gitea.example.com"
META = "/.well-known/oauth-protected-resource/mcp"


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def crafted(kind):
    t = fixtures.token("alice_gitea")
    h, p, s = t.split(".")
    if kind == "tampered":
        return h + "." + p + "." + ("A" if s[0] != "A" else "B") + s[1:]
    if kind == "none":
        return _b64(b'{"alg":"none","typ":"JWT"}') + "." + p + "."
    if kind == "hs256":
        hh = _b64(b'{"alg":"HS256","kid":"r1","typ":"JWT"}')
        sig = hmac.new(b"RDSECRET9-hmac", (hh + "." + p).encode(), hashlib.sha256).digest()
        return hh + "." + p + "." + _b64(sig)
    if kind == "unknown_kid":
        return fixtures.token("alice_gitea_r2")
    if kind == "payload_swap":  # bob's payload under alice's signature
        return h + "." + fixtures.token("bob_gitea").split(".")[1] + "." + s
    if kind == "two_parts":
        return h + "." + p
    if kind == "long":
        return h + "." + p + "." + s + "A" * 9000
    raise ValueError(kind)


def raw_bearer(value):
    return lambda ctx: "Bearer " + value


def list_tools(token, host=G, extra=(), **kw):
    return post(host, rpc("initialize", init_params(V2025)), token=token, extra=extra, **kw)


def scenarios():
    steps = [
        Step("meta_gitea", get(G, META)),
        Step("meta_aggregate", get("mcp.example.com", META)),
        Step("meta_hub", get("hub.example.com", META)),
        Step("meta_people", get("people.example.com", META)),
        Step("meta_unknown_host", get("nope.example.com", META)),
        Step("meta_core_host", get("auth.example.com", META)),
        Step("meta_post", get(G, META, method="POST")),
        Step("meta_head", get(G, META, method="HEAD")),
        Step("healthz", get(G, "/healthz")),
        Step("unknown_path", get(G, "/other")),
        Step("target_absolute", lambda ctx: build("GET", "http://gitea.example.com/mcp", [("Host", G)])),
        Step("target_query", get(G, "/mcp?x=1")),
        Step("target_escaped", get(G, "/%6dcp")),
        Step("target_double_slash", get(G, "//mcp")),
        Step("target_star", lambda ctx: build("OPTIONS", "*", [("Host", G)])),
        Step("no_token", list_tools(None)),
        Step("not_bearer", list_tools(lambda ctx: "Basic YTpi")),
        Step("bearer_empty", list_tools(lambda ctx: "Bearer ")),
        Step("bearer_lowercase", list_tools(lambda ctx: "bearer " + fixtures.token("alice_gitea"))),
    ]
    for k in ("tampered", "none", "hs256", "unknown_kid", "payload_swap", "two_parts", "long"):
        steps.append(Step("token_" + k, list_tools(raw_bearer(crafted(k)))))
    for name in ("expired", "future", "no_exp", "typ_id", "client", "aud_other", "aud_extra", "aud_client",
                 "scope", "act", "pc_imp", "pwd", "amr_string", "upper", "kelvin", "issuer", "es256"):
        steps.append(Step("token_" + name, list_tools("alice_gitea_" + name)))
    for who in ("bob_gitea", "carol_gitea", "dave_gitea", "root_gitea", "bob_grafana", "alice_hub",
                "root_hub", "dave_mcp", "alice_people", "alice_grafana"):
        steps.append(Step("who_" + who, list_tools(who, host=who.split("_")[1] + ".example.com")))
    steps += [
        Step("origin_refused", list_tools("alice_gitea", extra=[("Origin", "https://evil.example")])),
        Step("origin_empty", list_tools("alice_gitea", extra=[("Origin", "")])),
        Step("host_with_port", list_tools("alice_gitea", host=G + ":443")),
        Step("host_upper", list_tools("alice_gitea", host="GITEA.example.com")),
        Step("host_trailing_dot", list_tools("alice_gitea", host=G + ".")),
        Step("put", get(G, "/mcp", token="alice_gitea", method="PUT")),
        Step("patch", get(G, "/mcp", token="alice_gitea", method="PATCH")),
        Step("content_type_text", post(G, rpc("initialize", init_params()), token="alice_gitea", ctype="text/plain")),
        Step("accept_missing", post(G, rpc("initialize", init_params()), token="alice_gitea", accept=None)),
        Step("body_over_8mib", post(G, None, token="alice_gitea", raw_body=b"{" + b" " * (8 << 20) + b"}")),
        Step("body_not_json", post(G, None, token="alice_gitea", raw_body=b"{nope")),
        Step("body_empty", post(G, None, token="alice_gitea", raw_body=b"")),
        Step("body_array", post(G, None, token="alice_gitea", raw_body=b"[]")),
    ]
    out = [Scenario("pipeline_refusals", "pipeline", steps)]
    # The resource rate limit (resource_rpm 120, burst 30): the 31st request
    # in a burst is refused; another resource is unaffected.
    # I6: the first 30 and the other resource are allowed (their upstreams
    # are the fakes: container mode).
    burst = [Step("burst_%02d" % i, list_tools("alice_people", host="people.example.com"),
                  expect="allow" if i < 30 else None) for i in range(32)]
    burst.append(Step("burst_other_resource", list_tools("alice_gitea"), expect="allow"))
    out.append(Scenario("pipeline_rate_limit", "pipeline", burst, needs_companions=True))
    # JWKS: an unknown kid refetches (throttled), rotation publishes r2, a
    # removed key stops verifying at the next refresh, a failed fetch keeps
    # the old set (spec Review Focus 8).
    def jw(mode="ok", kids=None):
        return lambda ctx: ctx.fakes.jwks.script(mode=mode, kids=kids)
    out.append(Scenario("pipeline_jwks", "pipeline", [
        Step("r1_ok", list_tools("alice_gitea"), expect="allow"),
        Step("r2_unknown", list_tools("alice_gitea_r2")),
        Step("r2_published_within_throttle", list_tools("alice_gitea_r2"), before=jw(kids=["r1", "r2", "e1"])),
        # Round 5 (CI 52241503506: both gates refused after 8 s): once a
        # fetch has succeeded the throttle is refreshEvery, 60 s gate-wide
        # (keyset.go:25; 5 s only until the first success), counted from
        # r1_ok's fetch: wait past it.
        Step("r2_after_throttle", list_tools("alice_gitea_r2"), before=lambda ctx: time.sleep(62),
             expect="allow", timeout=30),
        Step("fetch_fails_old_set_kept", list_tools("alice_gitea_r2"), before=jw(mode="5xx")),
        Step("r1_still", list_tools("alice_gitea"), expect="allow"),
        Step("bad_set_kept", list_tools("alice_gitea"), before=jw(mode="not_json")),
        Step("redirect_not_followed", list_tools("alice_gitea_es256"), before=jw(mode="redirect")),
        Step("oversize_set", list_tools("alice_gitea_es256"), before=jw(mode="oversize")),
    ], needs_companions=True))
    return out
