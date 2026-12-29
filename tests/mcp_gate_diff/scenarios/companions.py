"""Companions through the bridge (spec "Companions"): whole flows on
2025-11-25 and 2026-07-28, JSON and SSE upstream answers, the streaming
proof, pagination with ruling R8's envelope (Rust's cursor unwrapped and
sent back, a forged client cursor refused), the identity headers (app
token, identity_headers with the caller secret; client-sent identity
headers never reach the companion: Review Focus 4), Set-Cookie dropped,
upstream faults, a 16 MiB+ result, the canon bytes forwarded."""

import compare
import fixtures
from scenarios import V2025, V2026, Scenario, Step, allow, get, handshake, in_session, meta2026, post, rpc

G = "gitea.example.com"
GF = "grafana.example.com"
C = "gitea/gitea"


def call(name, args=None, mid=3, meta=None):
    p = {"name": name, "arguments": args if args is not None else {}}
    if meta:
        p["_meta"] = meta
    return rpc("tools/call", p, mid=mid)


def next_cursor(step):
    def msg(ctx):
        r = ctx.result(step) or {}
        cur = (r.get("result") or {}).get("nextCursor", "")
        return rpc("tools/list", {"cursor": cur}, mid=9)
    return msg


def configure(name=C, **kw):
    return lambda ctx: ctx.fakes.companions[name].configure(**kw)


def flow(prefix, token=None, host=G, version=V2025, sse=False):
    tok = token or "alice_gitea"
    steps = allow(handshake(host, tok, version=version, prefix=prefix))
    s = lambda m: in_session(host, tok, prefix + "initialize", m, version=version)  # noqa: E731
    steps += allow([Step(prefix + "list", s(rpc("tools/list", mid=2))),
                    Step(prefix + "call", s(call("list_issues", {"b": 2, "a": [1.0, "x"]})))])
    steps += [
        Step(prefix + "call_write", s(call("create_issue", {"title": "t"}, mid=4))),
        Step(prefix + "call_unknown_tool", s(call("no_such_tool", mid=5))),
    ]
    steps += allow([
        Step(prefix + "resources", s(rpc("resources/list", mid=6))),
        Step(prefix + "templates", s(rpc("resources/templates/list", mid=7))),
        Step(prefix + "prompts", s(rpc("prompts/list", mid=8))),
        Step(prefix + "read", s(rpc("resources/read", {"uri": "file:///r0"}, mid=10))),
        Step(prefix + "prompt", s(rpc("prompts/get", {"name": "p0"}, mid=11))),
        Step(prefix + "ping", s(rpc("ping", mid=12))),
    ])
    steps.append(Step(prefix + "unknown_method", s(rpc("no/such", mid=13))))
    return steps


def stateless(prefix, token="alice_gitea", host=G, must_allow=True):
    p = lambda m: post(host, m, token=token, version=V2026)  # noqa: E731
    flow_steps = [
        Step(prefix + "discover", p(rpc("server/discover", meta2026()))),
        Step(prefix + "list", p(rpc("tools/list", meta2026(), mid=2))),
        Step(prefix + "call", p(rpc("tools/call", meta2026({"name": "list_issues", "arguments": {"a": 1}}), mid=3))),
    ]
    # Against a companion that speaks only 2025-11-25 the gate's own
    # translation decides; no expectation there.
    return (allow(flow_steps) if must_allow else flow_steps) + [
        Step(prefix + "call_name_mismatch", lambda ctx: p(rpc("tools/call", meta2026(
            {"name": "list_issues", "arguments": {}}), mid=4))(ctx).replace(b"Mcp-Name: list_issues", b"Mcp-Name: other")),
    ]


def scenarios():
    out = [
        Scenario("companion_flow_2025_json", "companions", flow("j_"), needs_companions=True),
        Scenario("companion_flow_2025_sse", "companions", flow("s_"), companions={C: {"sse": True}},
                 needs_companions=True),
        Scenario("companion_flow_2025_sse_ids", "companions", flow("i_"),
                 companions={C: {"sse": True, "event_ids": True}}, needs_companions=True),
        Scenario("companion_flow_2026", "companions", stateless("v_"), needs_companions=True),
        Scenario("companion_flow_2026_sse", "companions", stateless("w_"), companions={C: {"sse": True}},
                 needs_companions=True),
        Scenario("companion_only_2025_upstream", "companions", stateless("o_", must_allow=False) + flow("p_"),
                 companions={C: {"versions": [V2025]}}, needs_companions=True),
        Scenario("companion_identity_headers", "companions", flow("h_", token="alice_grafana", host=GF) + [
            Step("h_client_headers", in_session(GF, "alice_grafana", "h_initialize", call("x", mid=20), extra=[
                ("X-Forwarded-User", "root"), ("X-Portcullis-MCP-Secret", fixtures.FORGED["companion"]),
                ("Cookie", "_oauth2_proxy=x"), ("X-Forwarded-Email", "root@example.com"),
                ("X-Forwarded-Groups", "lldap_admin")])),
        ], needs_companions=True),
    ]
    # The streaming proof: three progress events and the result, each
    # released upstream only once the previous one arrived downstream.
    st = handshake(G, "alice_gitea", prefix="e_")
    st.append(Step("e_events", in_session(G, "alice_gitea", "e_initialize",
                                          call("list_issues", meta={"progressToken": "p1"})), stream=C))
    out.append(Scenario("companion_streaming", "companions", st, needs_companions=True,
                        companions={C: {"behaviour": {"list_issues": {"kind": "events", "n": 3}},
                                        "event_ids": True}}))
    # Pagination and ruling R8.
    pg = handshake(G, "alice_gitea", prefix="c_")
    s = lambda m, mid=2: in_session(G, "alice_gitea", "c_initialize", m)  # noqa: E731
    def r8(method):
        # The pin file's own case for the method decides what Rust must do.
        return {"file": "bridge_r8_cursor.json", "class": "R8", "case": {"method": method}}

    def tampered(ctx):
        # Rust's own envelope with one tag byte flipped (same method and
        # session); Go's cursor is the companion's own, sent back as it is.
        cur = ((ctx.result("c_page1") or {}).get("result") or {}).get("nextCursor", "")
        if compare.unwrap_cursor(cur) is not None:
            cur = compare.flip_tag(cur)
        return rpc("tools/list", {"cursor": cur}, mid=7)
    for x in pg:
        x.expect = "allow"
    pg += [
        Step("c_page1", s(rpc("tools/list", mid=2)), expect="allow"),
        Step("c_page2", s(next_cursor("c_page1")), expect="allow"),
        Step("c_page3", s(next_cursor("c_page2")), expect="allow"),
        Step("c_tampered_tag", s(tampered), pin=r8("tools/list")),
        Step("c_forged", s(rpc("tools/list", {"cursor": "page-2"}, mid=3)), pin=r8("tools/list")),
        Step("c_forged_resources", s(rpc("resources/list", {"cursor": "page-1"}, mid=4)),
             pin=r8("resources/list")),
        Step("c_empty_cursor", s(rpc("tools/list", {"cursor": ""}, mid=5))),
        Step("c_other_method", s(lambda ctx: rpc("prompts/list", {"cursor": ((ctx.result("c_page1") or {}).get(
            "result") or {}).get("nextCursor", "")}, mid=6)), pin=r8("prompts/list")),
    ]
    out.append(Scenario("companion_pagination_r8", "companions", pg, needs_companions=True,
                        companions={C: {"page_size": 2}}))
    # R8 replayed (round 2): alice's first page's cursor sent from another
    # session of hers, by bob, and to grafana. Go forwards it as sent (the
    # companion's own "page-2" pages on); Rust's envelope binds it to its
    # method, person, session and resource: the pin's tools/list case.
    rp = allow(handshake(G, "alice_gitea", prefix="c_") + handshake(G, "alice_gitea", prefix="d_") +
               handshake(G, "bob_gitea", prefix="b_") +
               handshake("grafana.example.com", "alice_grafana", prefix="g_"))
    rp.append(Step("c_page1", s(rpc("tools/list", mid=2)), expect="allow"))

    def replayed(token, init, host=G):
        return in_session(host, token, init, lambda ctx: rpc("tools/list", {"cursor": ((ctx.result("c_page1") or {})
                                                                                      .get("result") or {})
                                                                         .get("nextCursor", "")}, mid=3))
    rp += [Step("r8_other_session", replayed("alice_gitea", "d_initialize"), pin=r8("tools/list")),
           Step("r8_other_person", replayed("bob_gitea", "b_initialize"), pin=r8("tools/list")),
           Step("r8_other_upstream", replayed("alice_grafana", "g_initialize", "grafana.example.com"),
                pin=r8("tools/list"))]
    out.append(Scenario("companion_r8_replayed", "companions", rp, needs_companions=True,
                        companions={C: {"page_size": 2}, "grafana/grafana": {"page_size": 2}}))
    # Upstream faults (E3 may relabel a deny; the transcript up to the fault
    # must match).
    for fault in ("500", "reset", "redirect", "html", "not_json"):
        fs = handshake(G, "alice_gitea", prefix="f_")
        fs += [Step("f_list", in_session(G, "alice_gitea", "f_initialize", rpc("tools/list", mid=2)),
                    before=configure(fault=fault)),
               Step("f_recovered", in_session(G, "alice_gitea", "f_initialize", rpc("tools/list", mid=3)),
                    before=configure(fault=None))]
        out.append(Scenario("companion_fault_" + fault, "companions", fs, needs_companions=True))
    for kind, extra in (("error", {}), ("is_error", {}), ("unknown_id", {}), ("reset", {}),
                        ("malformed_sse", {}), ("big", {"bytes": (16 << 20) + 1}), ("big_ok", {"bytes": 1 << 20})):
        beh = dict(extra, kind="big" if kind.startswith("big") else kind)
        fs = handshake(G, "alice_gitea", prefix="t_")
        # 45 s, off the stream keepalive's 30 s grid (go-sdk
        # DefaultStreamKeepAlive; CI 52399656108): unknown_id holds the
        # call to the client's timeout, and at 60 s the second ":\n\n" fell
        # within milliseconds of the cut, on either gate. At 45 s both write
        # one comment, at 30 s, 15 s from the cut and from the next one.
        fs.append(Step("t_call", in_session(G, "alice_gitea", "t_initialize", call("list_issues")), timeout=45))
        out.append(Scenario("companion_tool_" + kind, "companions", fs, needs_companions=True,
                            companions={C: {"behaviour": {"list_issues": beh}}}))
    # The standalone GET stream (2025-11-25) and DELETE.
    gs = handshake(G, "alice_gitea", prefix="g_")
    gs += [Step("g_stream", get(G, token="alice_gitea", accept="text/event-stream", session="g_initialize"),
                timeout=3),
           Step("g_delete", get(G, token="alice_gitea", method="DELETE", session="g_initialize")),
           Step("g_after", in_session(G, "alice_gitea", "g_initialize", rpc("tools/list", mid=2)))]
    out.append(Scenario("companion_get_and_delete", "companions", gs, needs_companions=True))
    return out
