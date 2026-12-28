"""The log port (spec "The log port", contract §20.10): GET /v1/log
paging (limit, from, cursor; X-Portcullis-Next / -Truncated), the query
refusals in Go's texts, 404 / 405, and the main listener's lines it
serves (the access log written by earlier requests)."""

from clients import build
from scenarios import Scenario, Step, init_params, post, rpc

G = "gitea.example.com"


def log(query="", method="GET", path="/v1/log"):
    return lambda ctx: build(method, path + query, [("Host", "mcp-gate:8092")])


def next_of(step, extra=""):
    def make(ctx):
        a = ctx.answer(step)
        nxt = (a.header("x-portcullis-next") or [""])[0] if a else ""
        return build("GET", "/v1/log?cursor=" + nxt + extra, [("Host", "mcp-gate:8092")])
    return make


def scenarios():
    lines = [Step("line_%d" % i, post(G, rpc("initialize", init_params()), token=t))
             for i, t in enumerate(("alice_gitea", "dave_gitea", "bob_gitea", "alice_gitea_expired"))]
    lp = lambda name, req, **kw: Step(name, req, target="log", **kw)  # noqa: E731
    # Round 2 I3: the reads that must succeed on Go (the coverage guard).
    ok = lambda name, req: lp(name, req, expect="allow")  # noqa: E731
    steps = lines + [
        ok("all", log()),
        ok("limit_1", log("?limit=1")),
        ok("next_page", next_of("limit_1", "&limit=1")),
        ok("next_page_2", next_of("next_page", "&limit=2")),
        lp("limit_0", log("?limit=0")),
        lp("limit_10001", log("?limit=10001")),
        lp("limit_plus", log("?limit=+1")),
        lp("limit_leading_zero", log("?limit=01")),
        lp("from_bad", log("?from=yesterday")),
        lp("from_zero", log("?from=0001-01-01T00:00:00Z")),
        ok("from_ok", log("?from=2026-01-01T00:00:00Z")),
        lp("cursor_garbage", log("?cursor=nope")),
        lp("cursor_and_from", log("?cursor=x&from=2026-01-01T00:00:00Z")),
        lp("two_faults", log("?limit=0&from=bad")),
        lp("unknown_param", log("?x=1")),
        lp("post", log(method="POST")),
        lp("other_path", log(path="/v1/other")),
        lp("raw_path", log(path="/v1/%6cog")),
    ]
    return [Scenario("logport_paging", "logport", steps, log_port=True)]
