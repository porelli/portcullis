"""The aggregate (mcp.<d>, spec "the aggregate"): eligibility per
population (alice: gitea + grafana + people; bob: gitea; carol: people;
root: none of the companions), calls routed by prefix, its own cursors
(R8: Rust's envelope unwrapped; a forged one refused), an upstream down,
list_changed, caching."""

from scenarios import Scenario, Step, allow, handshake, in_session, rpc

A = "mcp.example.com"
C = "gitea/gitea"
# The pin's "bare gob" case (aggregate_r8_cursor.json `cursor`): a gob
# pageToken{UID: "t10"}, which go-sdk decodes (an unknown field) and pages
# from the start.
BARE_GOB = "Kf-BAwEBCnBhZ2VUb2tlbgH_ggABAQEDVUlEAQwAAAAI_4IBA3QxMAA="


def scenarios():
    out = []
    for who in ("alice", "bob", "carol", "root"):
        tok = who + "_mcp"
        st = handshake(A, tok, prefix=who + "_")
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
    st = handshake(A, "alice_mcp", prefix="x_")
    s = lambda m: in_session(A, "alice_mcp", "x_initialize", m)  # noqa: E731
    st += [
        Step("x_tools_grafana_down", s(rpc("tools/list", mid=2)), fanout=True,
             before=lambda ctx: ctx.fakes.companions["grafana/grafana"].configure(fault="reset")),
        Step("x_forged_cursor", s(rpc("tools/list", {"cursor": BARE_GOB}, mid=3)),
             # A cursor the client made (a bare gob): the pin's "bare gob"
             # case, whose `cursor` must be the one sent (compare.pin_case).
             pin={"file": "aggregate_r8_cursor.json", "class": "R8", "case": {"name": "bare gob"},
                  "nothing_sent": True}),
        Step("x_recovered", s(rpc("tools/list", mid=4)), fanout=True, expect="allow",
             before=lambda ctx: ctx.fakes.companions["grafana/grafana"].configure(fault=None), wait=0.5),
    ]
    out.append(Scenario("aggregate_faults_and_cursor", "aggregate", st, needs_companions=True,
                        companions={C: {"page_size": 2}}))
    return out
