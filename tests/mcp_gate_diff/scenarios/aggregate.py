"""The aggregate (mcp.<d>, spec "the aggregate"): eligibility per
population (the contract vector: alice gitea + grafana + people, bob
gitea + people, carol people only, root no companion; never the Hub's
admin resource), calls routed by prefix, the cached second list, its own
cursors (R8: a client-made bare gob, the pin's case), an upstream down and
back, its bounds (caps: items, pages, one upstream's and the total's
bytes), and a gate-file change: the next list and list_changed on a GET
stream (list_changed)."""

import threading
import time

import fixtures
from scenarios import V2025, Scenario, Step, allow, get, handshake, in_session, rpc

A = "mcp.example.com"
C = "gitea/gitea"
# The pin's "bare gob" case (aggregate_r8_cursor.json): go-sdk v1.9.1's own
# encodeCursor output for pageToken{LastUID: "t10"} (base64.URLEncoding of
# the gob: the type definition, gocompat gob.rs PAGE_TOKEN_DEF, then the
# value), which Go decodes and pages from after t10. Checked by Go's
# encoding/gob decoder; compare.bare_gob_cursor checks the sent one's shape.
BARE_GOB = "In8DAQEJcGFnZVRva2VuAf-AAAEBAQdMYXN0VUlEAQwAAAAI_4ABA3QxMAA="


def agg_handshake(token, prefix):
    """handshake() on the aggregate. Its initialize lists every eligible
    upstream for the server's instructions: the same concurrent fan-out as
    a list (I7), so it is marked fanout (round 5, CI 52241503506: Go's own
    order of the upstreams' connects varies between runs)."""
    st = handshake(A, token, prefix=prefix)
    st[0].fanout = True
    return st


def scenarios():
    out = []
    for who in ("alice", "bob", "carol", "root"):
        tok = who + "_mcp"
        st = agg_handshake(tok, who + "_")
        s = lambda m, tok=tok, who=who: in_session(A, tok, who + "_initialize", m)  # noqa: E731
        # The lists fan out to every eligible upstream at once: their
        # upstream requests, lines and stderr come in no set order (I7).
        st += [
            Step(who + "_tools", s(rpc("tools/list", mid=2)), fanout=True),
            Step(who + "_tools_cached", s(rpc("tools/list", mid=3)), fanout=True),
            Step(who + "_resources", s(rpc("resources/list", mid=4)), fanout=True),
            Step(who + "_prompts", s(rpc("prompts/list", mid=5)), fanout=True),
            Step(who + "_call_gitea", s(rpc("tools/call", {"name": "gitea__list_issues", "arguments": {}}, mid=6))),
            Step(who + "_call_grafana", s(rpc("tools/call", {"name": "grafana__list_issues", "arguments": {}}, mid=7))),
            Step(who + "_call_unprefixed", s(rpc("tools/call", {"name": "list_issues", "arguments": {}}, mid=8))),
            Step(who + "_call_confirm", s(rpc("tools/call", {"name": "gitea__delete_repo", "arguments": {}}, mid=9))),
        ]
        # I6: what each population's flow must get through on Go.
        must = {"alice": {"tools", "tools_cached", "resources", "prompts", "call_gitea", "call_grafana"},
                "bob": {"tools", "tools_cached", "resources", "prompts", "call_gitea"},
                "carol": {"tools", "tools_cached", "resources", "prompts"}}.get(who)
        if must:
            allow(st[:2] + [x for x in st[2:] if x.name[len(who) + 1:] in must])
        out.append(Scenario("aggregate_" + who, "aggregate", st, needs_companions=True))
    st = agg_handshake("alice_mcp", "x_")
    s = lambda m: in_session(A, "alice_mcp", "x_initialize", m)  # noqa: E731
    st += [
        Step("x_tools_grafana_down", s(rpc("tools/list", mid=2)), fanout=True,
             before=lambda ctx: ctx.fakes.companions["grafana/grafana"].configure(fault="reset")),
        Step("x_forged_cursor", s(rpc("tools/list", {"cursor": BARE_GOB}, mid=3)),
             # A cursor the client made (a bare go-sdk gob): the pin's "bare
             # gob" case; "cursor_shape" makes compare check the sent cursor
             # is a bare pageToken gob, never a gate envelope.
             pin={"file": "aggregate_r8_cursor.json", "class": "R8", "case": {"name": "bare gob"},
                  "cursor_shape": "gob", "nothing_sent": True}),
        Step("x_recovered", s(rpc("tools/list", mid=4)), fanout=True, expect="allow",
             before=lambda ctx: ctx.fakes.companions["grafana/grafana"].configure(fault=None), wait=0.5),
    ]
    out.append(Scenario("aggregate_faults_and_cursor", "aggregate", st, needs_companions=True,
                        companions={C: {"page_size": 2}}))
    return out + caps() + list_changed()


def _big_tools(n, prefix="big"):
    """n tools of about 512 KiB each (their description)."""
    return [{"name": "%s%d" % (prefix, k), "description": "x" * (512 << 10), "inputSchema": {"type": "object"}}
            for k in range(n)]


def _alice_list(prefix):
    st = agg_handshake("alice_mcp", prefix)
    st.append(Step(prefix + "tools", in_session(A, "alice_mcp", prefix + "initialize", rpc("tools/list", mid=2)),
                   fanout=True, timeout=60))
    return allow(st)


def caps():
    """The aggregate's bounds (aggregate.go maxItems, maxPages,
    maxUpstreamBytes, maxTotalBytes; round 2): alice's list with gitea
    scripted past one of them. The upstream over a bound drops out (its
    stderr line, the instructions' "unavailable" note); the list itself is
    allowed."""
    many = [{"name": "t%04d" % k, "inputSchema": {"type": "object"}} for k in range(1001)]
    pages = [{"name": "t%04d" % k, "inputSchema": {"type": "object"}} for k in range(101)]
    # Over the total: three upstreams of 3 MiB; the people resource's list
    # is held 1.5 s so it is always the one that crosses 8 MiB (the running
    # total is shared by the concurrent fan-out).
    def people_big(h):
        h.people.configure(tools=_big_tools(6, "pbig"), list_delay=1.5)
    return [
        Scenario("aggregate_cap_items", "aggregate", _alice_list("i_"), needs_companions=True,
                 companions={C: {"tools": many, "page_size": 500}}),
        Scenario("aggregate_cap_pages", "aggregate", _alice_list("p_"), needs_companions=True,
                 companions={C: {"tools": pages, "page_size": 1}}),
        Scenario("aggregate_cap_upstream_bytes", "aggregate", _alice_list("u_"), needs_companions=True,
                 companions={C: {"tools": _big_tools(9)}}),
        Scenario("aggregate_cap_total_bytes", "aggregate", _alice_list("t_"), needs_companions=True,
                 companions={C: {"tools": _big_tools(6, "gbig")}, "grafana/grafana": {"tools": _big_tools(6, "fbig")}},
                 hub=people_big),
    ]


def _drop_grafana(ctx):
    g = fixtures.base_gate()
    fixtures.resource(g, "grafana")["aggregate"] = False
    try:
        ctx.tree.write_gate(g)
    except OSError:
        pass  # the Timer outlived a side that ended early (its tree is gone)


def list_changed():
    """The aggregate follows the gate file (round 2): a list, the file
    rewritten (grafana taken out of the aggregate), the next list without
    grafana's tools; and on a 2025-11-25 session's GET stream, the file
    rewritten about 1 s into the stream: notifications/tools/list_changed
    on it."""
    st = _alice_list("v_")
    st += allow([Step("v_tools_after", in_session(A, "alice_mcp", "v_initialize", rpc("tools/list", mid=3)),
                      fanout=True, before=lambda ctx: (_drop_grafana(ctx), time.sleep(2.5)))])
    inval = Scenario("aggregate_list_after_reload", "aggregate", st, needs_companions=True)
    st = _alice_list("n_")
    # Round 5 (CI 52241503506: both gates answered -32022 without it): the
    # session's protocol version on the GET, as a 2025-11-25 client sends.
    st += allow([Step("n_stream", get(A, token="alice_mcp", accept="text/event-stream", session="n_initialize",
                                      extra=(("Mcp-Protocol-Version", V2025),)),
                      timeout=5, before=lambda ctx: threading.Timer(1.0, _drop_grafana, (ctx,)).start(),
                      replay=False)])  # the rewrite lands mid-step: no tree_changes for diff_fixed
    note_ = Scenario("aggregate_list_changed_on_stream", "aggregate", st, needs_companions=True)
    return [inval, note_]
