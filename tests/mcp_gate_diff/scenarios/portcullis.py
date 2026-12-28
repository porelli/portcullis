"""The Portcullis resources (spec "The Portcullis resources"): hub.<d>/mcp
(admin) and people.<d>/mcp proxied to the Hub's :8890 with exactly the
four identity headers the gate sets, whatever the client sent; the
answer headers' allow list; bounds."""

import fixtures
from scenarios import Scenario, Step, allow, get, handshake, in_session, post, rpc

H = "hub.example.com"
P = "people.example.com"
FORGED = [("X-Forwarded-User", "alice"), ("X-Portcullis-MCP-Secret", fixtures.FORGED["portcullis"]),
          ("X-Portcullis-AI-Client", "evil"), ("X-Portcullis-AI-Resource", "https://evil/mcp"),
          ("Cookie", "a=b"), ("Authorization-Extra", "x"), ("X-Custom", "y")]


def scenarios():
    out = []
    for host, tok, who in ((H, "root_hub", "admin"), (P, "alice_people", "people")):
        st = allow(handshake(host, tok, prefix=who + "_"))
        s = lambda m, extra=(), host=host, tok=tok, who=who: in_session(host, tok, who + "_initialize", m,  # noqa: E731
                                                                         extra=extra)
        st += allow([
            Step(who + "_tools", s(rpc("tools/list", mid=2))),
            # The forged identity headers are replaced, not refused.
            Step(who + "_forged_headers", s(rpc("tools/list", mid=3), extra=FORGED)),
            Step(who + "_call", s(rpc("tools/call", {"name": "list_issues", "arguments": {"z": 1}}, mid=4))),
        ]) + [
            Step(who + "_get", get(host, token=tok, accept="text/event-stream", session=who + "_initialize"), timeout=3),
            Step(who + "_delete", get(host, token=tok, method="DELETE", session=who + "_initialize")),
        ]
        out.append(Scenario("portcullis_" + who, "portcullis", st, needs_companions=True))
    out.append(Scenario("portcullis_hub_faults", "portcullis", [
        Step("hub_500", post(H, rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                                    "clientInfo": {"name": "d", "version": "1"}}), token="root_hub"),
             before=lambda ctx: ctx.fakes.hub.admin.configure(fault="500")),
        Step("hub_reset", post(H, rpc("tools/list"), token="root_hub"),
             before=lambda ctx: ctx.fakes.hub.admin.configure(fault="reset")),
        Step("hub_redirect", post(H, rpc("tools/list"), token="root_hub"),
             before=lambda ctx: ctx.fakes.hub.admin.configure(fault="redirect")),
    ], needs_companions=True))
    return out
