"""Protocol checks per version (spec "protocol mismatches per version",
R5 / R10 decoy keys, the session cap, session hijack across persons:
Review Focus 1)."""

from scenarios import (V2025, V2026, Scenario, Step, get, handshake, in_session, init_params, meta2026, note,
                       post, rpc)

G = "gitea.example.com"


# Byte for byte the pin's request.body (protocol_r5_initialize_protocolversion.json).
DECOY = (b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28x",'
         b'"capabilities":{},"clientInfo":{"name":"c","version":"1"},"PROTOCOLVERSION":"2025-06-18"}}')


def scenarios():
    s = [
        Step("init_2024", post(G, rpc("initialize", init_params("2024-11-05")), token="alice_gitea")),
        Step("init_unknown_version", post(G, rpc("initialize", init_params("1999-01-01")), token="alice_gitea")),
        Step("init_header_mismatch", post(G, rpc("initialize", init_params(V2025)), token="alice_gitea",
                                          version="1999-01-01")),
        Step("init_2026_header", post(G, rpc("initialize", init_params(V2025)), token="alice_gitea", version=V2026)),
        # Round 2 I3: the 2026-07-28 flows Go must allow (the coverage guard).
        Step("discover_2026", post(G, rpc("server/discover", meta2026()), token="alice_gitea", version=V2026),
             expect="allow"),
        Step("list_2026", post(G, rpc("tools/list", meta2026()), token="alice_gitea", version=V2026),
             expect="allow"),
        Step("list_2026_no_meta", post(G, rpc("tools/list", {}), token="alice_gitea", version=V2026)),
        Step("list_no_session_2025", post(G, rpc("tools/list"), token="alice_gitea", version=V2025)),
        Step("list_unknown_session", post(G, rpc("tools/list"), token="alice_gitea", version=V2025,
                                          extra=[("Mcp-Session-Id", "NOSUCHSESSIONNOSUCHSESSION")])),
        Step("notification_only", post(G, note("notifications/initialized"), token="alice_gitea")),
        Step("response_only", post(G, {"jsonrpc": "2.0", "id": 5, "result": {}}, token="alice_gitea")),
        Step("decoy_initialize", post(G, None, token="alice_gitea", raw_body=DECOY), pin={
            "file": "protocol_r5_initialize_protocolversion.json", "class": "R5", "go_allows": True,
            "input_path": "request.body"}),
        Step("get_without_session", get(G, token="alice_gitea", accept="text/event-stream")),
        Step("delete_without_session", get(G, token="alice_gitea", method="DELETE")),
    ]
    out =[Scenario("protocol_checks", "protocol", s, needs_companions=True)]

    # Review Focus 1: person B with person A's session id.
    hs = handshake(G, "alice_gitea", prefix="a_") + handshake(G, "bob_gitea", prefix="b_")
    hs += [
        Step("a_list", in_session(G, "alice_gitea", "a_initialize", rpc("tools/list", mid=2)), expect="allow"),
        Step("b_with_a_session", in_session(G, "bob_gitea", "a_initialize", rpc("tools/list", mid=2))),
        Step("b_with_a_session_call", in_session(G, "bob_gitea", "a_initialize",
                                                 rpc("tools/call", {"name": "list_issues", "arguments": {}}, mid=3))),
        # The owner's session survives B's attempts.
        Step("a_session_intact", in_session(G, "alice_gitea", "a_initialize", rpc("tools/list", mid=4)),
             expect="allow"),
        Step("a_session_on_grafana", in_session("grafana.example.com", "alice_grafana", "a_initialize",
                                                rpc("tools/list", mid=5))),
        Step("a_session_on_aggregate", in_session("mcp.example.com", "alice_mcp", "a_initialize",
                                                  rpc("tools/list", mid=6))),
        Step("b_get_a_stream", get(G, token="bob_gitea", accept="text/event-stream", session="a_initialize")),
        Step("b_delete_a", get(G, token="bob_gitea", method="DELETE", session="a_initialize")),
        Step("a_delete", get(G, token="alice_gitea", method="DELETE", session="a_initialize")),
        Step("a_after_delete", in_session(G, "alice_gitea", "a_initialize", rpc("tools/list", mid=7))),
    ]
    out.append(Scenario("protocol_session_hijack", "protocol", hs, needs_companions=True))

    # 17 sessions of one person on one resource (16 per key).
    many = [Step("init_%02d" % i, post(G, rpc("initialize", init_params()), token="alice_gitea")) for i in range(17)]
    out.append(Scenario("protocol_17_sessions", "protocol", many, needs_companions=True))
    return out
