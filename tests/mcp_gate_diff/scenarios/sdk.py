"""Whole client flows through tests/e2e/mcpclient (the official go-sdk
client, review I13 "mcpclient flows"): in every protocol version the gate
supports (mcp-gate/internal/config SupportedProtocols), a companion's
tools/list and tools/call, the aggregate's tools/list, and a confirm-rule
call with URL elicitation declared. Each step is one SDK session:
initialize, initialized, the method, the session's DELETE. The client
dials the gate with --dial; the production host is the Host header."""

from scenarios import Scenario, Step, allow

G = "gitea.example.com"
A = "mcp.example.com"
VERSIONS = ("2025-06-18", "2025-11-25", "2026-07-28")


def _tag(v):
    return v.replace("-", "")


def scenarios():
    out = []
    for v in VERSIONS:
        t = _tag(v)
        out.append(Scenario("sdk_companion_" + t, "companions", allow([
            Step("list", client={"host": G, "token": "alice_gitea", "method": "tools/list", "protocol": v},
                 timeout=60),
            Step("call", client={"host": G, "token": "alice_gitea", "method": "tools/call", "protocol": v,
                                 "tool": "list_issues", "args": {}}, timeout=60),
        ]), needs_companions=True))
        out.append(Scenario("sdk_aggregate_" + t, "aggregate", allow([
            Step("list", client={"host": A, "token": "alice_mcp", "method": "tools/list", "protocol": v},
                 timeout=60, fanout=True),
        ]), needs_companions=True))
        # The confirmation's answer differs by version (the text, an
        # elicitation/create, an input_required result): not an allow.
        out.append(Scenario("sdk_confirm_" + t, "confirmations", [
            Step("confirm", client={"host": G, "token": "alice_gitea", "method": "tools/call", "protocol": v,
                                    "tool": "delete_repo", "args": {"repo": "r1"}, "elicitation": "url",
                                    "elicit_answer": "accept"}, timeout=60),
        ], needs_companions=True))
    return out
