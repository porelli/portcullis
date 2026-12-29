"""Confirmations (spec "confirmation flows"): a confirm-rule tool
(`delete_*`) and a destructive one (`wipe`, destructiveHint) through the
fake Hub: consume none → create (the text, or a URL elicitation when the
client offers it), pending, declined, consumed → forwarded once; too
many; the Hub down or answering garbage; mints (each outcome)."""

from scenarios import V2025, Scenario, Step, allow, in_session, init_params, note, post, rpc

G = "gitea.example.com"


def call(name, args=None, mid=3):
    return rpc("tools/call", {"name": name, "arguments": args or {"repo": "r1"}}, mid=mid)


def hub(**kw):
    def f(ctx):
        for k, v in kw.items():
            setattr(ctx.fakes.hub, k, v)
    return f


def session(prefix, caps=None, token="alice_gitea"):
    p = init_params(V2025)
    if caps is not None:
        p["capabilities"] = caps
    return allow([Step(prefix + "initialize", post(G, rpc("initialize", p), token=token)),
                  Step(prefix + "initialized", post(G, note("notifications/initialized"), token=token,
                                                    session=prefix + "initialize", version=V2025))])


def scenarios():
    s = lambda m, p="a_", tok="alice_gitea": in_session(G, tok, p + "initialize", m)  # noqa: E731
    steps = session("a_") + [
        Step("confirm_create", s(call("delete_repo"))),
        Step("confirm_pending", s(call("delete_repo", mid=4)), before=hub(consume={"kind": "pending"})),
        Step("confirm_declined", s(call("delete_repo", mid=5)), before=hub(consume={"kind": "declined"})),
        *allow([Step("confirm_consumed", s(call("delete_repo", mid=6)), before=hub(consume={"kind": "ok"}))]),
        Step("confirm_changed_args", s(call("delete_repo", {"repo": "r2"}, mid=7)), before=hub(consume={"kind": "none"})),
        Step("destructive_create", s(call("wipe", mid=8))),
        *allow([Step("destructive_consumed", s(call("wipe", mid=9)), before=hub(consume={"kind": "ok"}))]),
        Step("too_many", s(call("delete_repo", {"repo": "r3"}, mid=10)),
             before=hub(consume={"kind": "none"}, create={"kind": "too_many"})),
        Step("hub_reset", s(call("delete_repo", {"repo": "r4"}, mid=11)), before=hub(create={"kind": "reset"})),
        Step("hub_redirect", s(call("delete_repo", {"repo": "r5"}, mid=12)), before=hub(create={"kind": "redirect"})),
        Step("hub_oversize", s(call("delete_repo", {"repo": "r6"}, mid=13)), before=hub(create={"kind": "oversize"})),
        Step("hub_unlisted_status", s(call("delete_repo", {"repo": "r7"}, mid=14)),
             before=hub(create={"kind": "status", "status": 418})),
        Step("hub_not_confirmable", s(call("delete_repo", {"repo": "r8"}, mid=15)),
             before=hub(create={"kind": "status", "status": 400})),
        Step("consume_garbage", s(call("delete_repo", {"repo": "r9"}, mid=16)),
             before=hub(create={"kind": "ok"}, consume={"kind": "status", "status": 409, "body": {"state": "weird"}})),
        Step("hub_cookie", s(call("delete_repo", {"repo": "r10"}, mid=17)),
             before=hub(consume={"kind": "none"}, create={"kind": "cookie"})),
        Step("repo_write_delete", s(call("repo_write", {"action": "delete"}, mid=18)),
             before=hub(create={"kind": "ok"})),
        Step("repo_write_read", s(call("repo_write", {"action": "read"}, mid=19))),
    ]
    out = [Scenario("confirm_text_2025", "confirmations", steps, needs_companions=True)]
    el = session("u_", caps={"elicitation": {"url": {}}})
    # 45 s, off the stream keepalive's 30 s grid (CI 52399656108's
    # companion_tool_unknown_id): the client never answers the
    # elicitation, so the stream is held to the timeout (CI 52241503506:
    # end open, 30 s), and at 30 s the first keepalive, due 30 s after the
    # elicitation/create write, raced the cut. At 45 s both gates write one
    # comment at about 30 s; the gate's 60 s elicitation wait (elicitWait)
    # stays 15 s past the cut.
    el += [Step("url_elicitation", in_session(G, "alice_gitea", "u_initialize", call("delete_repo")), timeout=45)]
    out.append(Scenario("confirm_url_elicitation_2025", "confirmations", el, needs_companions=True))
    # Mints: carol has no credential (her entry is revoking), each Hub answer.
    for kind in ("ok", "no_account", "mint_failed", "status403", "status404", "reset", "oversize", "slow_write"):
        mint = {"kind": kind}
        if kind == "ok":
            # Task 22 fix round 3 (CI 52221456333): the call's duration is
            # the mint plus the wait for the gate's 1 s file poll, whose
            # phase is random on both sides (0.3-1.3 s: Go ">=1s", Rust
            # "<1s" once). The Hub answering after 1 s puts both in ">=1s".
            mint["delay"] = 1.0
        if kind.startswith("status"):
            mint = {"kind": "status", "status": int(kind[6:])}
        if kind == "slow_write":
            mint = {"kind": "ok", "write_after": 3.0}
        ms = session("m_", token="carol_gitea")
        calls = [Step("m_call", in_session(G, "carol_gitea", "m_initialize", call("list_issues")), timeout=40,
                      before=hub(mint=mint)),
                 Step("m_again", in_session(G, "carol_gitea", "m_initialize", call("list_issues", mid=4)), timeout=40)]
        ms += allow(calls) if kind == "ok" else calls  # I6: a minted credential is used
        out.append(Scenario("mint_" + kind, "confirmations", ms, needs_companions=True,
                            gate=_carol_member))
    return out


def _carol_member(g):
    for r in g["resources"]:
        if r["url"] == "https://gitea.example.com/mcp":
            r["population"] = sorted(set(r["population"]) | {"carol"})
    return g
