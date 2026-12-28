"""The spec classes the first review found missing (review I13, "Blocking
gaps" 12), each in the group whose leg runs it:

- pipeline: the 408 of a trickling body (bodyReadTimeout 30 s).
- companions: Review Focus 2 on tools/call (`Arguments` / `NAME` decoys
  beside the real keys); companion-initiated server requests on the
  call's stream (form and URL elicitation to the resource's own host and
  to another, sampling, roots), with and without the client declaring
  them; a companion's own input_required round on 2026-07-28 and its
  continuation.
- confirmations: the 2026-07-28 confirmation through the gate's own URL
  elicitation (input_required with a `portcullis-gate:` state), the
  pending and approved retries, the state replayed after use, a state
  bound to other arguments, a forged state, a confirmation reason past
  its cap.
- reloads: a leaver mid-session (the person dropped from the population
  while a session is open: the next call and list are refused).

- concurrency (round 2): mint single flight (confirmations) and the
  per-person in-flight 429 (pipeline) as parallel steps.

Each side sends its own states and session ids (ctx). Not here, with the
reason (PORTING.md "Not driven by the live harness"): the body budget's
503 (its 2 s wait against the gate-wide pool: perf's budget row measures
it), the log port's 4-connection bound and its 410 / 503 while pruning
stay with the unit tests.
"""

import time

import fixtures
from scenarios import V2025, V2026, Scenario, Step, allow, handshake, in_session, meta2026, post, rpc

G = "gitea.example.com"
C = "gitea/gitea"
WAIT = 2.5  # past the gate file's 1 s poll


def _configure(**kw):
    return lambda ctx: ctx.fakes.companions[C].configure(**kw)


def _call(name, args, mid, extra=None):
    p = {"name": name, "arguments": args}
    p.update(extra or {})
    return rpc("tools/call", p, mid=mid)


def _hub(**kw):
    def f(ctx):
        for k, v in kw.items():
            setattr(ctx.fakes.hub, k, v)
    return f


def body_timeout():
    """A body that stops after 10 of its 100 announced bytes."""
    head = post(G, None, token="alice_gitea", raw_body=b'{"jsonrpc"', extra=[("Content-Length", "100")])
    return [Scenario("pipeline_body_timeout", "pipeline", [Step("trickle", head, timeout=45)])]


def call_decoys():
    st = allow(handshake(G, "alice_gitea", prefix="d_"))
    s = lambda m: in_session(G, "alice_gitea", "d_initialize", m)  # noqa: E731
    raw = lambda b: in_session(G, "alice_gitea", "d_initialize", None, raw_body=b)  # noqa: E731
    st += [
        # Go's decoder folds keys: the last of `arguments` / `Arguments` wins.
        Step("d_arguments_folded", raw(b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":'
                                       b'{"name":"list_issues","arguments":{},"Arguments":{"repo":"r1"}}}')),
        Step("d_name_folded", raw(b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":'
                                  b'{"name":"list_issues","NAME":"delete_repo","arguments":{}}}')),
        Step("d_name_folded_confirm", raw(b'{"jsonrpc":"2.0","id":4,"method":"tools/call","params":'
                                          b'{"NAME":"list_issues","name":"delete_repo","arguments":{}}}')),
        Step("d_method_folded", raw(b'{"jsonrpc":"2.0","id":5,"METHOD":"tools/list","method":"tools/call",'
                                    b'"params":{"name":"delete_repo","arguments":{}}}')),
        Step("d_arguments_null", s(_call("list_issues", None, 6))),
        Step("d_arguments_array", s(_call("list_issues", [1], 7))),
    ]
    return [Scenario("companion_call_decoys", "companions", st, needs_companions=True)]


def server_requests():
    out = []
    reqs = {
        "elicit_form": {"kind": "elicit", "params": {"mode": "form", "message": "name?",
                                                     "requestedSchema": {"type": "object", "properties": {}}}},
        "elicit_url_own": {"kind": "elicit", "params": {"mode": "url", "message": "open",
                                                        "url": "https://gitea.example.com/login/x",
                                                        "elicitationId": "e1"}},
        "elicit_url_other": {"kind": "elicit", "params": {"mode": "url", "message": "open",
                                                          "url": "https://evil.example.net/x", "elicitationId": "e2"}},
        "sampling": {"kind": "elicit", "method": "sampling/createMessage",
                     "params": {"messages": [{"role": "user", "content": {"type": "text", "text": "hi"}}],
                                "maxTokens": 10}},
        "roots": {"kind": "elicit", "method": "roots/list", "params": {}},
    }
    for caps_name, caps in (("declared", {"elicitation": {"form": {}, "url": {}}, "sampling": {}, "roots": {}}),
                            ("none", {})):
        p = "q_"
        init = {"protocolVersion": V2025, "capabilities": caps, "clientInfo": {"name": "diff", "version": "1"}}
        st = [Step(p + "initialize", post(G, rpc("initialize", init), token="alice_gitea")),
              Step(p + "initialized", post(G, {"jsonrpc": "2.0", "method": "notifications/initialized"},
                                           token="alice_gitea", version=V2025,
                                           session=lambda ctx: ctx.session_of("q_initialize")))]
        allow(st)
        for i, (name, beh) in enumerate(reqs.items()):
            # Unanswered: the companion's result after its 10 s wait shows
            # what reached it ("elicit none"), the stream what the gate let
            # through to the client.
            st.append(Step(p + name, in_session(G, "alice_gitea", p + "initialize", _call("list_issues", {}, 10 + i)),
                           before=_configure(behaviour={"list_issues": beh}, sse=True), timeout=25))
        out.append(Scenario("companion_server_requests_" + caps_name, "companions", st, needs_companions=True))
    # A companion's own input_required on 2026-07-28, then its continuation.
    ir = {"resultType": "input_required", "requestState": "upstream-state-1",
          "inputRequests": {"q": {"method": "elicitation/create",
                                  "params": {"mode": "form", "message": "m",
                                             "requestedSchema": {"type": "object", "properties": {}}}}}}

    def cont(ctx):
        r = ((ctx.result("u_first") or {}).get("result") or {})
        return rpc("tools/call", meta2026({"name": "list_issues", "arguments": {},
                                           "requestState": r.get("requestState", ""),
                                           "inputResponses": {"q": {"action": "accept", "content": {}}}}), mid=3)
    v = lambda m: post(G, m, token="alice_gitea", version=V2026)  # noqa: E731
    out.append(Scenario("companion_input_required_2026", "companions", [
        Step("u_first", v(rpc("tools/call", meta2026({"name": "list_issues", "arguments": {}}), mid=2)),
             before=_configure(behaviour={"list_issues": {"kind": "input_required", "result": ir}})),
        Step("u_continue", v(cont), before=_configure(behaviour={})),
    ], needs_companions=True))
    return out


def confirm_2026():
    caps = {"elicitation": {"url": {}}}

    def m26(params):
        p = meta2026(params)
        p["_meta"]["io.modelcontextprotocol/clientCapabilities"] = caps
        return p

    def retry(step, args=None, state=None, mid=3):
        def msg(ctx):
            r = ((ctx.result(step) or {}).get("result") or {})
            st = state if state is not None else r.get("requestState", "")
            return rpc("tools/call", m26({"name": "delete_repo", "arguments": args or {"repo": "r1"},
                                          "requestState": st,
                                          "inputResponses": {"portcullis_confirmation": {"action": "accept"}}}),
                       mid=mid)
        return msg
    v = lambda m: post(G, m, token="alice_gitea", version=V2026)  # noqa: E731
    first = rpc("tools/call", m26({"name": "delete_repo", "arguments": {"repo": "r1"}}), mid=2)
    st = [
        Step("k_first", v(first), before=_hub(consume={"kind": "none"}, create={"kind": "ok"})),
        Step("k_pending", v(retry("k_first")), before=_hub(consume={"kind": "pending"})),
        Step("k_again", v(first)),
        Step("k_approved", v(retry("k_again", mid=4)), before=_hub(consume={"kind": "ok"})),
        Step("k_replayed", v(retry("k_again", mid=5)), before=_hub(consume={"kind": "none"})),
        Step("k_fresh", v(rpc("tools/call", m26({"name": "delete_repo", "arguments": {"repo": "r2"}}), mid=6))),
        Step("k_other_args", v(retry("k_fresh", args={"repo": "r3"}, mid=7))),
        Step("k_forged", v(retry("k_fresh", state="portcullis-gate:" + "A" * 43, mid=8))),
        Step("k_not_ours", v(retry("k_fresh", state="someone-else", mid=9))),
        Step("k_long_args", v(rpc("tools/call", m26({"name": "delete_repo",
                                                       "arguments": {"repo": "r" * 70000}}), mid=10))),
    ]
    return [Scenario("confirm_2026_gate_state", "confirmations", st, needs_companions=True)]


def leaver():
    st = allow(handshake(G, "alice_gitea", prefix="l_"))
    s = lambda m: in_session(G, "alice_gitea", "l_initialize", m)  # noqa: E731

    def drop(ctx):
        g = fixtures.base_gate()
        fixtures.resource(g, "gitea")["population"] = ["bob"]
        ctx.tree.write_gate(g)
        time.sleep(WAIT)
    st += allow([Step("l_call", s(_call("list_issues", {}, 2)))])
    st += [Step("l_call_after_leaving", s(_call("list_issues", {}, 3)), before=drop, expect="deny"),
           Step("l_list_after_leaving", s(rpc("tools/list", mid=4)))]
    return [Scenario("reloads_leaver_mid_session", "reloads", st, needs_companions=True)]


def _stateless_call(token, mid):
    """A 2026-07-28 tools/call (no session: every copy of a parallel step
    is the same request)."""
    return post(G, rpc("tools/call", meta2026({"name": "list_issues", "arguments": {}}), mid=mid), token=token,
                version=V2026)


def concurrency():
    """Round 2 (the controller's ruling): the concurrency classes as
    bounded parallel steps, N copies past a barrier on each side, compared
    as the outcome multiset (run.parallel_answer):

    - mint single flight: carol has no credential (confirmations'
      _carol_member) and 4 calls at once while the Hub's mint takes 1 s:
      one mint (the fake Hub's count is in the answer), every call 200;
    - the per-person in-flight cap (6 POSTs): 8 calls at once while the
      companion takes 2 s each: 6 answered, 2 refused 429."""
    from scenarios.confirmations import _carol_member
    mint = [Step("mint_parallel", _stateless_call("carol_gitea", 2), parallel=4, timeout=40, expect="allow",
                 before=_hub(mint={"kind": "ok", "delay": 1.0}))]
    # Round 3: expect="deny": Go must refuse some of the 8 (the parallel
    # answer is a 599 unless every copy got a 200), else coverage.
    busy = [Step("busy_parallel", _stateless_call("alice_gitea", 3), parallel=8, timeout=30, expect="deny")]
    return [Scenario("mint_single_flight", "confirmations", mint, needs_companions=True, gate=_carol_member),
            Scenario("pipeline_person_in_flight", "pipeline", busy, needs_companions=True,
                     companions={C: {"behaviour": {"list_issues": {"kind": "slow", "seconds": 2.0}}}})]


def scenarios():
    return body_timeout() + call_decoys() + server_requests() + confirm_2026() + leaver() + concurrency()
