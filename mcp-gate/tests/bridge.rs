#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

//! internal/bridge's bridge_test.go / bridge_3b_test.go ports (Task 17):
//! the gate under test is `Bridge` behind a simulated authz, the
//! companions are Rust SDK servers on loopback, the person's client is
//! the Rust SDK client (or raw POSTs where a test needs the wire).

mod support;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gocompat::json::Value;
use mcp_gate::bridge::identity::{MintError, Minter};
use mcp_gate::bridge::REQUEST_ID_HEADER;
use mcp_gate::mcpsdk::client::{CallToolParams, ClientOptions, ElicitationHandler};
use mcp_gate::mcpsdk::protocol::{
    CallToolResult, ElicitParams, ElicitResult, InputRequest, InputRequestMap,
};
use mcp_gate::mcpsdk::server::{BoxFuture, RpcError, ToolHandler};
use mcp_gate::mcpsdk::streamable_client::BoxFuture as RtFuture;

use support::fake_companion::{self, any, text_result, tool};
use support::{
    call, check_only_headers, ctx10, eventually, raw_post, res_mut, result_text, snapshot, v,
    ClientOpts, Harness, ALICE_TOKEN, GITEA_UP, GITEA_URL, GRAFANA_UP,
};

const LIST: &str = r#"{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{}}"#;

/// TestIdentityAppToken (first part) + TestClientHeadersNeverForwarded
/// (app_token): only transport headers and the credential reach the
/// companion; the person's bearer, X-Test-User and the request id never.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_app_token_only_allowed_headers() {
    let up = fake_companion::start(&[], |_, _| {}).await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |_| {}).await;
    let hostile = vec![
        ("Cookie".to_string(), "session=stolen".to_string()),
        ("X-Forwarded-User".to_string(), "root".to_string()),
        ("Authorization-Extra".to_string(), "x".to_string()),
    ];
    for ver in ["2025-11-25", "2026-07-28"] {
        let (cs, rt) = h
            .connect(
                "alice",
                ClientOpts {
                    version: ver.to_string(),
                    extra: hostile.clone(),
                    ..ClientOpts::default()
                },
            )
            .await;
        let r = call(&cs, "list_issues", Some("{}")).await.unwrap();
        assert_eq!(result_text(&r), "ok list_issues", "{ver}");
        assert!(
            rt.set_cookies.lock().unwrap().is_empty(),
            "{ver}: Set-Cookie"
        );
    }
    let hs = up.rec.headers.lock().unwrap().clone();
    assert!(!hs.is_empty());
    for (i, (_, hd)) in hs.iter().enumerate() {
        let a = hd.values(b"Authorization");
        assert_eq!(a.len(), 1, "request {i}");
        assert_eq!(
            a[0],
            format!("token {ALICE_TOKEN}").into_bytes(),
            "request {i}"
        );
        assert!(hd.get(REQUEST_ID_HEADER.as_bytes()).is_empty());
    }
    check_only_headers(&hs, &["Authorization"]);
}

/// Review Focus 1 (TestSessionsBoundToPerson): another person presenting
/// a session id gets 404, so does another resource; the client never
/// sees the companion's session id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_id_of_other_person_404() {
    let up = fake_companion::start(&["2025-11-25"], |_, _| {}).await;
    let h = Harness::new(snapshot(|_| {}, true), &[(GITEA_UP, up.port)], |_| {}).await;
    let (cs, rt) = h.connect("alice", v("2025-11-25")).await;
    call(&cs, "list_issues", None).await.unwrap();
    let ids = rt.session_ids.lock().unwrap().clone();
    assert!(!ids.is_empty() && !cs.id().is_empty());
    let up_ids = up.rec.sessions.lock().unwrap().clone();
    assert!(!up_ids.is_empty(), "the upstream gave no session id");
    for id in &ids {
        assert!(
            !up_ids.contains(id),
            "the client saw the upstream's session id"
        );
    }
    let seen = up.rec.headers.lock().unwrap().len();
    let (s, _, body) = raw_post(&h, "gitea.example.com", "bob", &cs.id(), "2025-11-25", LIST).await;
    assert_eq!(
        (s, body.as_str()),
        (404, "session not found\n"),
        "bob with alice's session"
    );
    assert_eq!(
        up.rec.headers.lock().unwrap().len(),
        seen,
        "bob's 404 sent something upstream"
    );
    let (s, _, _) = raw_post(
        &h,
        "gitea.example.com",
        "alice",
        &cs.id(),
        "2025-11-25",
        LIST,
    )
    .await;
    assert_eq!(s, 200, "alice");
    h.routes.add(GRAFANA_UP, up.port);
    let (s, _, _) = raw_post(
        &h,
        "grafana.example.com",
        "alice",
        &cs.id(),
        "2025-11-25",
        LIST,
    )
    .await;
    assert_eq!(s, 404, "alice's session on another resource");
}

/// Set-Cookie from a companion never reaches the person (noCookie), on
/// the initialize, the calls, a refusal and the stateless version.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_cookie_dropped() {
    let up = fake_companion::start(&[], |_, _| {}).await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |_| {}).await;
    for ver in ["2025-11-25", "2026-07-28"] {
        let (cs, rt) = h.connect("alice", v(ver)).await;
        call(&cs, "list_issues", None).await.unwrap();
        cs.list_tools(&ctx10(), &Default::default()).await.unwrap();
        assert!(rt.set_cookies.lock().unwrap().is_empty(), "{ver}");
    }
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}"#;
    for user in ["alice", "carol", ""] {
        let (_, hd, _) = raw_post(&h, "gitea.example.com", user, "", "2025-11-25", init).await;
        assert!(hd.values(b"Set-Cookie").is_empty(), "{user}");
    }
    // The companion did try.
    assert!(!up.rec.headers.lock().unwrap().is_empty());
}

/// TestServeResourceRefusals: Go's texts and statuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_resource_refusals() {
    let h = Harness::new(snapshot(|_| {}, false), &[], |_| {}).await;
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}"#;
    let (s, _, b) = raw_post(&h, "gitea.example.com", "carol", "", "2025-11-25", init).await;
    assert_eq!((s, b.as_str()), (403, "forbidden\n"));
    let (s, _, b) = raw_post(&h, "gitea.example.com", "", "", "2025-11-25", init).await;
    assert_eq!((s, b.as_str()), (403, "forbidden\n"));
    let (s, _, b) = raw_post(&h, "mcp.example.com", "alice", "", "2025-11-25", init).await;
    assert_eq!(
        (s, b.as_str()),
        (503, "MCP forwarding is not available for this resource\n")
    );
    h.store(mcp_gate::config::Snapshot {
        err: Some("bad".to_string()),
        ..Default::default()
    });
    let (s, _, _) = raw_post(&h, "gitea.example.com", "alice", "", "2025-11-25", init).await;
    // The harness's own lookup fails first on a broken snapshot.
    assert_eq!(s, 404);
}

/// Review Focus 3 (TestForwardsCanonicalArguments): the companion gets
/// exactly the canonical bytes the gate hashed (and logged); arguments
/// that can't round-trip are refused before anything is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forwarded_arguments_are_canon_bytes() {
    let got: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let g2 = got.clone();
    let up = fake_companion::start(&[], move |_, s| {
        let h: ToolHandler = Arc::new(move |_ctx, req| -> BoxFuture<_> {
            let p: serde_json::Value =
                serde_json::from_slice(req.params.as_deref().unwrap()).unwrap();
            // The raw arguments' bytes: re-read from the params text.
            let raw = String::from_utf8(req.params.as_deref().unwrap().clone()).unwrap();
            let start = raw.find("\"arguments\":").unwrap() + "\"arguments\":".len();
            let mut depth = 0i32;
            let mut end = start;
            let mut in_str = false;
            let mut esc = false;
            for (i, c) in raw.get(start..).unwrap().char_indices() {
                if in_str {
                    if esc {
                        esc = false;
                    } else if c == '\\' {
                        esc = true;
                    } else if c == '"' {
                        in_str = false;
                    }
                    continue;
                }
                match c {
                    '"' => in_str = true,
                    '{' | '[' => depth += 1,
                    '}' | ']' => {
                        depth -= 1;
                        if depth == 0 {
                            end = start + i + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let _ = p;
            g2.lock()
                .unwrap()
                .push(raw.as_bytes().get(start..end).unwrap().to_vec());
            Box::pin(async { Ok(text_result("ok")) })
        });
        s.add_tool(tool("echo_args"), Some(h)).unwrap();
    })
    .await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |_| {}).await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    for raw in [
        r#"{"b":1.0,"a":"x","n":1e2}"#,
        r#"{"n":100,"a":"x","b":1}"#,
        r#"{"h":"<a&b>"}"#,
    ] {
        let r = call(&cs, "echo_args", Some(raw)).await.unwrap();
        assert!(!r.is_error, "{raw}");
    }
    {
        let g = got.lock().unwrap();
        assert_eq!(g.len(), 3);
        assert_eq!(g[0], br#"{"a":"x","b":1,"n":100}"#);
        assert_eq!(g[1], g[0]);
        assert_eq!(g[2], br#"{"h":"<a&b>"}"#);
    }
    for e in h.event_list() {
        if e.tool == "echo_args" {
            let a = e.args.as_ref().unwrap().bytes().to_vec();
            assert!(a == br#"{"a":"x","b":1,"n":100}"# || a == br#"{"h":"<a&b>"}"#);
        }
    }
    assert!(call(&cs, "echo_args", Some(r#"{"h":"\u2028"}"#))
        .await
        .is_err());
    assert!(
        call(&cs, "echo_args", Some(r#"{"id":12345678901234567890}"#))
            .await
            .is_err()
    );
    assert_eq!(
        got.lock().unwrap().len(),
        3,
        "refused arguments were forwarded"
    );
    let d = h.decisions("tools/call");
    assert_eq!(d.last().unwrap(), "deny:bad_arguments");
}

/// TestResultTooLargeAndTimeout + the default failure: Go's texts,
/// decisions and the E10 log line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failure_texts_verbatim() {
    let up = fake_companion::start(&["2025-11-25"], |_, s| {
        let big: ToolHandler = Arc::new(|_ctx, _req| -> BoxFuture<_> {
            Box::pin(async { Ok(text_result(&"x".repeat(300 << 10))) })
        });
        s.add_tool(tool("big"), Some(big)).unwrap();
        let slow: ToolHandler = Arc::new(|ctx, _req| -> BoxFuture<_> {
            Box::pin(async move {
                tokio::select! {
                    _ = ctx.cancel.done() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                Ok(text_result("late"))
            })
        });
        s.add_tool(tool("slow"), Some(slow)).unwrap();
    })
    .await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.max_result_bytes = 200 << 10;
        c.upstream_timeout = Duration::from_millis(300);
    })
    .await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let e = call(&cs, "big", None).await.unwrap_err();
    assert!(e.text().contains("result too large"), "{}", e.text());
    call(&cs, "list_issues", None).await.unwrap();
    let start = std::time::Instant::now();
    let e = call(&cs, "slow", None).await.unwrap_err();
    assert!(
        e.text().contains("Gitea took too long to answer"),
        "{}",
        e.text()
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "the timeout did not apply"
    );
    let d = h.decisions("tools/call");
    assert!(d.contains(&"deny:too_large".to_string()), "{d:?}");
    assert!(d.contains(&"deny:timeout".to_string()), "{d:?}");
}

/// A companion that can't be reached, before or after a first call: Go's
/// upstream client turns the transport failure into jsonrpc2's
/// ErrRejected (-32005 "rejected by transport"), which failure() passes
/// through as the companion's own JSON-RPC error: the decision stays
/// allow (status 0 before a session, 200 after), nothing logged. Checked
/// against Go with a throwaway probe of bridge_test.go's harness
/// (2026-12-26: `calling "tools/call": rejected by transport`, `event
/// tools/call allow status 0` / `200`, log ""). Nothing reaches a
/// companion here: a mislabelled log line, not an allow-side path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_failures_pass_through_as_go() {
    let closed = {
        let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        ln.local_addr().unwrap().port()
    };
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, closed)], |_| {}).await;
    for ver in ["2025-11-25", "2026-07-28"] {
        let (cs, _) = h.connect("alice", v(ver)).await;
        let e = call(&cs, "list_issues", None).await.unwrap_err();
        assert_eq!(
            e.text(),
            "calling \"tools/call\": rejected by transport",
            "{ver}"
        );
    }
    for e in h.event_list() {
        assert_eq!((e.decision.as_str(), e.upstream_status), ("allow", 0));
    }
    assert!(h.log_lines().is_empty(), "{:?}", h.log_lines());

    let up = fake_companion::start(&["2025-11-25"], |_, _| {}).await;
    let h2 = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |_| {}).await;
    let (cs, _) = h2.connect("alice", v("2025-11-25")).await;
    call(&cs, "list_issues", None).await.unwrap();
    // The companion's name now dials a closed port.
    h2.routes.add(GITEA_UP, closed);
    let e = call(&cs, "list_issues", None).await.unwrap_err();
    assert_eq!(e.text(), "calling \"tools/call\": rejected by transport");
    let last = h2.event_list().pop().unwrap();
    assert_eq!(
        (last.decision.as_str(), last.upstream_status),
        ("allow", 200)
    );
    assert!(h2.log_lines().is_empty(), "{:?}", h2.log_lines());
}

/// A JSON-RPC error from the companion is the companion's answer: passed
/// through with its code and message, the decision stays allow (status
/// 200), nothing logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_jsonrpc_error_is_allow_side() {
    let up = fake_companion::start(&["2025-11-25"], |_, s| {
        let h: ToolHandler = Arc::new(|_ctx, _req| -> BoxFuture<_> {
            Box::pin(async { Err(RpcError::wire(-32001, "no such repo RDSECRET4")) })
        });
        s.add_tool(tool("fails"), Some(h)).unwrap();
    })
    .await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |_| {}).await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let e = call(&cs, "fails", None).await.unwrap_err();
    let w = e.rpc_error().expect("a JSON-RPC error");
    assert_eq!(w.code, -32001);
    assert_eq!(w.message, "no such repo RDSECRET4");
    let ev = h
        .event_list()
        .into_iter()
        .find(|e| e.tool == "fails")
        .unwrap();
    assert_eq!(ev.decision, "allow");
    assert_eq!(ev.upstream_status, 200);
    assert!(h.log_lines().iter().all(|l| !l.contains("RDSECRET")));
}

/// TestDownstreamSessionsCapped: the 17th session of (alice, gitea)
/// evicts the oldest and its upstream session; bob is untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sixteen_sessions_per_key_evicts_oldest() {
    let up = fake_companion::start(&["2025-11-25"], |_, _| {}).await;
    let h = Harness::new(snapshot(|_| {}, true), &[(GITEA_UP, up.port)], |_| {}).await;
    let mut sessions = Vec::new();
    for _ in 0..16 {
        let (cs, _) = h.connect("alice", v("2025-11-25")).await;
        call(&cs, "list_issues", None).await.unwrap();
        sessions.push(cs);
    }
    let (csb, _) = h.connect("bob", v("2025-11-25")).await;
    assert_eq!(h.bridge.live_pooled("alice"), 16);
    let before = up.rec.deletes();
    let (last, _) = h.connect("alice", v("2025-11-25")).await;
    call(&last, "list_issues", None).await.unwrap();
    assert_eq!(h.bridge.live_sessions("alice", GITEA_URL), 16);
    assert!(
        eventually(5, || up.rec.deletes() > before).await,
        "the evicted session's upstream session was not closed"
    );
    assert!(
        call(&sessions[0], "list_issues", None).await.is_err(),
        "the evicted (oldest) session still works"
    );
    for cs in &sessions[1..] {
        call(cs, "list_issues", None).await.unwrap();
    }
    call(&csb, "list_issues", None).await.unwrap();
}

/// Review Focus 5, the streaming case (TestLeaverPooledSessionClosed + a
/// call in flight). Despite the name, Go does NOT cut a stream that is
/// already answering, and neither does this: what it asserts is Go's
/// behaviour. A person dropped from the population while her tools/call's
/// SSE answer is held open by the companion:
/// - Reconcile takes her links out of the maps at once and closes them
///   with go-sdk's graceful `ClientSession.Close` (jsonrpc2 waits for the
///   outgoing call), so Reconcile waits for the call;
/// - the in-flight answer finishes, reaches her and is logged allow 200;
/// - after the cut the companion sees nothing of hers but the DELETEs of
///   the closed links (the recorder, by her credential);
/// - every later request of hers is refused (403 at the resource, the
///   client's call fails) and nothing of hers is logged allow.
/// Checked against Go with throwaway probes of bridge_test.go's harness
/// (2026-12-26): "reconcile took 3.0s", "err=<nil> text=HELD", "event
/// allow status 200", then one DELETE and no other upstream request.
/// The elicitation-wait case is `leaver_mid_elicitation_cut`.
/// Fix round 6 (CI 52052626826): after the links, Reconcile closes her
/// downstream session, which ends her standalone GET right after the
/// gate wrote the answer. Her client (go-sdk's, `MaxRetries: -1` as in
/// bridge_test.go) fails its connection on that EOF ("exceeded 0
/// retries"), and an answer it hasn't dispatched yet is lost: `Read`
/// checks the failure first. Go's client loses it the same way (a
/// throwaway probe of this case on Go's harness, 2026-12-27: 19 of 1200
/// runs, the same error); Rust 1 of 50, 3 of 100 on part 1 (39b59e1c).
/// The gate's side (the answer written, logged allow 200) is the same
/// either way, so her client sees the end of the GET only after the
/// answer (`ClientRt::hold_get_end`): the order Go's probe shows almost
/// always. A second cause Go shares: an answer the gate is still writing
/// when go-sdk's Close has begun is refused on the server side (the
/// session is closing), so her client never gets it in either port.
/// Task 22 fix round 3 (CI 52221456333, "request terminated without
/// response"): that second cause, seen once. Both ports close her links
/// first, each awaiting its DELETE (go-sdk's `Close`; Rust's
/// `drop_matching` → `ClientSession::close`), then her downstream session,
/// and both refuse a response once that close has begun (jsonrpc2
/// `write` → `shuttingDown(ErrConnClosing)`; Rust `shutting_down_err`). So
/// the order of the handler's answer write and the downstream close is a
/// race in Go too, not a gate difference. The test makes it
/// deterministic: the companion answers the DELETE of the session carrying
/// `hold` only after her client has the answer (`Rec::hold_deletes`, keyed
/// by Mcp-Session-Id; fix round 4: the idle link's DELETE goes through, and
/// the test checks no DELETE of the in-flight session came before the
/// answer and that it then arrives and is parked), so the downstream close
/// can only come after the write. A gate that closed her downstream session
/// before her links still fails (her answer refused: the call errs or never
/// ends), and one whose Reconcile ends without waiting on her links'
/// DELETEs fails the `rec.is_finished()` check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaver_mid_stream_cut() {
    let started = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    // Fix round 4: the companion session carrying `hold`, so only its
    // DELETE is held (the idle link's goes through).
    let hold_sid = Arc::new(std::sync::Mutex::new(String::new()));
    let (s2, r2, h2) = (started.clone(), release.clone(), hold_sid.clone());
    let up = fake_companion::start(&["2025-11-25"], move |_, s| {
        let h2 = h2.clone();
        let hold: ToolHandler = Arc::new(move |ctx, req| -> BoxFuture<_> {
            *h2.lock().unwrap() = req.session.id();
            s2.fetch_add(1, Ordering::SeqCst);
            let r3 = r2.clone();
            Box::pin(async move {
                tokio::select! {
                    _ = ctx.cancel.done() => return Ok(text_result("CANCELLED")),
                    _ = r3.notified() => {}
                }
                Ok(text_result("HELD"))
            })
        });
        s.add_tool(tool("hold"), Some(hold)).unwrap();
    })
    .await;
    let h = Harness::new(snapshot(|_| {}, true), &[(GITEA_UP, up.port)], |_| {}).await;
    let (cs, alice_rt) = h.connect("alice", v("2025-11-25")).await;
    // Fix round 6: her client gets the end of her standalone GET only
    // after the in-flight answer (see the doc above).
    let get_end = Arc::new(AtomicBool::new(false));
    *alice_rt.hold_get_end.lock().unwrap() = Some(get_end.clone());
    call(&cs, "list_issues", None).await.unwrap();
    let res = {
        let sn = h.sn.lock().unwrap().clone().unwrap();
        sn.resource("gitea.example.com", "/mcp").unwrap().r.clone()
    };
    h.bridge
        .upstream(&ctx10(), "alice", &res)
        .await
        .unwrap_or_else(|e| panic!("{}", e.text()));
    assert_eq!(h.bridge.live_pooled("alice"), 2);
    let (csb, _) = h.connect("bob", v("2025-11-25")).await;
    call(&csb, "list_issues", None).await.unwrap();

    // Task 22 fix round 3 (CI 52221456333: "request terminated without
    // response"): the companion answers her links' DELETEs only after her
    // client has the answer (see the doc above). Fix round 4: only the
    // DELETE of the session carrying `hold`.
    let deletes_go = Arc::new(AtomicBool::new(false));
    let cs2 = cs.clone();
    let inflight = tokio::spawn(async move { call(&cs2, "hold", None).await });
    assert!(eventually(5, || started.load(Ordering::SeqCst) == 1).await);
    let held_sid = hold_sid.lock().unwrap().clone();
    assert!(!held_sid.is_empty(), "the hold call carried no session id");
    *up.rec.hold_deletes.lock().unwrap() = Some((held_sid.clone(), deletes_go.clone()));
    let held_deleted = || up.rec.delete_sids.lock().unwrap().contains(&held_sid);
    let alice_at_cut = up.rec.methods_of(ALICE_TOKEN).len();
    h.store(snapshot(
        |f| {
            let g = res_mut(f, "gitea");
            g["population"] = serde_json::json!(["bob"]);
            g["expiring"] = serde_json::json!({});
        },
        true,
    ));
    let b2 = h.bridge.clone();
    let rec = tokio::spawn(async move { b2.reconcile().await });
    // Her links are out of the maps at once; the close waits for the call.
    assert!(eventually(5, || h.bridge.live_pooled("alice") == 0).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !rec.is_finished(),
        "Reconcile didn't wait for the call (Go's does)"
    );
    assert!(
        !held_deleted(),
        "the in-flight session's DELETE came before its answer"
    );
    assert!(!rec.is_finished(), "Reconcile ended before the answer");
    release.notify_one();
    let r = tokio::time::timeout(Duration::from_secs(10), inflight)
        .await
        .expect("the in-flight call never ended")
        .unwrap()
        .unwrap_or_else(|e| panic!("{}", e.text()));
    assert_eq!(result_text(&r), "HELD");
    // Her answer came while Reconcile was still on her links' DELETEs, so
    // before any downstream close began: the gate reaches a held DELETE.
    assert!(
        eventually(5, || held_deleted()
            && up.rec.delete_parked.load(Ordering::SeqCst))
        .await,
        "Reconcile never sent the in-flight session's DELETE, or it wasn't parked"
    );
    assert!(
        !rec.is_finished(),
        "Reconcile ended before her links' DELETEs were answered"
    );
    deletes_go.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(10), rec)
        .await
        .expect("reconcile never ended")
        .unwrap();
    assert!(h.bridge.live_pooled("bob") > 0, "bob lost his session");
    // Only now may her client see the gate end her standalone stream.
    get_end.store(true, Ordering::SeqCst);
    // m16: the gate did end her standalone GET.
    assert!(
        eventually(5, || alice_rt.get_ends.load(Ordering::SeqCst) > 0).await,
        "her standalone GET never ended"
    );
    let hold: Vec<_> = h
        .event_list()
        .into_iter()
        .filter(|e| e.tool == "hold")
        .collect();
    assert_eq!(hold.len(), 1);
    assert_eq!(
        (hold[0].decision.as_str(), hold[0].upstream_status),
        ("allow", 200)
    );
    let cut_at = h.event_list().len();
    assert!(
        eventually(5, || up.rec.deletes() > 0).await,
        "no DELETE upstream"
    );
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}"#;
    let (s, _, _) = raw_post(&h, "gitea.example.com", "alice", "", "2025-11-25", init).await;
    assert_eq!(s, 403, "alice after leaving");
    assert!(call(&cs, "list_issues", None).await.is_err());
    for e in &h.event_list()[cut_at..] {
        if e.user == "alice" {
            assert_ne!(e.decision, "allow", "{e:?}");
        }
    }
    // Exactly one DELETE per closed link (her two pooled links), nothing
    // else.
    assert!(
        eventually(5, || up.rec.methods_of(ALICE_TOKEN).len()
            >= alice_at_cut + 2)
        .await
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after: Vec<String> = up.rec.methods_of(ALICE_TOKEN)[alice_at_cut..].to_vec();
    assert_eq!(
        after,
        ["DELETE", "DELETE"],
        "alice's upstream requests after the cut"
    );
    call(&csb, "list_issues", None).await.unwrap();
    h.bridge.drop_user("bob").await;
    assert_eq!(h.bridge.live_pooled("bob"), 0);
}

/// Review Focus 5, the elicitation-wait case: a 2025-11-25 companion's
/// tools/call waits on an `elicitation/create` the gate passed to the
/// person, and she leaves the population while she is being asked. What
/// Go does (throwaway probe of bridge_test.go's harness, 2026-12-26):
/// her answer POST is refused 403 by ServeResource (her client: "sending
/// jsonrpc response #1: Forbidden"), the companion receives nothing more
/// of hers (no elicitation answer, no DELETE, no new request), its Elicit
/// never returns, Reconcile stays blocked in the graceful close (still
/// running after 80 s) and no tools/call line is logged. The test pins
/// the observable parts with bounded waits: the 403, nothing of hers
/// upstream after the cut, the companion never got an answer, no allow
/// of hers, and Reconcile still waiting (it is aborted at the end).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaver_mid_elicitation_cut() {
    let outcome: Arc<Mutex<Option<String>>> = Arc::default();
    let o2 = outcome.clone();
    let up = fake_companion::start(&["2025-11-25"], move |_, s| {
        let ask: ToolHandler = Arc::new(move |ctx, req| -> BoxFuture<_> {
            let o3 = o2.clone();
            Box::pin(async move {
                let p = ElicitParams {
                    message: "name?".to_string(),
                    requested_schema: any(
                        r#"{"type":"object","properties":{"name":{"type":"string"}}}"#,
                    ),
                    ..ElicitParams::default()
                };
                let r = req.session.elicit(&ctx, &p, Duration::from_secs(600)).await;
                let got = match r {
                    Ok(r) => r.action,
                    Err(_) => "error".to_string(),
                };
                *o3.lock().unwrap() = Some(got.clone());
                Ok(text_result(&format!("ELICITED {got}")))
            })
        });
        s.add_tool(tool("ask"), Some(ask)).unwrap();
    })
    .await;
    let h = Harness::new(snapshot(|_| {}, true), &[(GITEA_UP, up.port)], |_| {}).await;
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let answer = Arc::new(tokio::sync::Notify::new());
    let (s2, a2) = (seen.clone(), answer.clone());
    let eh: ElicitationHandler = Arc::new(move |_ctx, p| {
        s2.lock().unwrap().push(format!("elicit:{}", p.message));
        let a3 = a2.clone();
        Box::pin(async move {
            a3.notified().await;
            let mut c = BTreeMap::new();
            c.insert("name".to_string(), any(r#""Al""#));
            Ok(ElicitResult {
                action: "accept".to_string(),
                content: gocompat::json::GoMap(Some(c)),
                ..ElicitResult::default()
            })
        })
    });
    let (cs, rt) = h
        .connect(
            "alice",
            ClientOpts {
                version: "2025-11-25".to_string(),
                opts: Some(ClientOptions {
                    elicitation_handler: Some(eh),
                    ..ClientOptions::default()
                }),
                ..ClientOpts::default()
            },
        )
        .await;
    call(&cs, "list_issues", None).await.unwrap();
    let (csb, _) = h.connect("bob", v("2025-11-25")).await;
    call(&csb, "list_issues", None).await.unwrap();

    let cs2 = cs.clone();
    let inflight = tokio::spawn(async move {
        cs2.call_tool(
            &mcp_gate::mcpsdk::client::Ctx::background().with_timeout(Duration::from_secs(120)),
            &CallToolParams {
                name: "ask".to_string(),
                ..CallToolParams::default()
            },
        )
        .await
    });
    assert!(eventually(5, || !seen.lock().unwrap().is_empty()).await);
    assert_eq!(*seen.lock().unwrap(), vec!["elicit:name?".to_string()]);
    let alice_at_cut = up.rec.methods_of(ALICE_TOKEN).len();
    h.store(snapshot(
        |f| {
            let g = res_mut(f, "gitea");
            g["population"] = serde_json::json!(["bob"]);
            g["expiring"] = serde_json::json!({});
        },
        true,
    ));
    let b2 = h.bridge.clone();
    let rec = tokio::spawn(async move { b2.reconcile().await });
    assert!(eventually(5, || h.bridge.live_pooled("alice") == 0).await);
    let posts_before = rt.statuses.lock().unwrap().len();
    answer.notify_one();
    // Her answer POST is refused at the resource.
    assert!(
        eventually(5, || rt.statuses.lock().unwrap()[posts_before..]
            .iter()
            .any(|(m, s)| m == "POST" && *s == 403))
        .await,
        "her answer wasn't refused 403: {:?}",
        rt.statuses.lock().unwrap()
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let after: Vec<String> = up.rec.methods_of(ALICE_TOKEN)[alice_at_cut..].to_vec();
    assert!(
        after.is_empty(),
        "alice's upstream requests after the cut: {after:?}"
    );
    assert_ne!(
        outcome.lock().unwrap().as_deref(),
        Some("accept"),
        "her answer reached the companion"
    );
    assert!(
        !rec.is_finished(),
        "Reconcile didn't wait for the call (Go's blocks)"
    );
    for e in h.event_list() {
        if e.user == "alice" && e.tool == "ask" {
            assert_ne!(e.decision, "allow", "{e:?}");
        }
    }
    // Bob is untouched.
    call(&csb, "list_issues", None).await.unwrap();
    rec.abort();
    inflight.abort();
}

/// Stress: calls racing population flips and reconciles never deadlock,
/// never panic, and once the person is gone for good nothing is allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconcile_races_in_flight_call() {
    let up = fake_companion::start(&["2025-11-25"], |_, _| {}).await;
    let h = Arc::new(Harness::new(snapshot(|_| {}, true), &[(GITEA_UP, up.port)], |_| {}).await);
    let (cs, _) = h.connect("bob", v("2025-11-25")).await;
    call(&cs, "list_issues", None).await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let cs = cs.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..15 {
                let _ = call(&cs, "list_issues", None).await;
            }
        }));
    }
    for i in 0..30 {
        let pop = if i % 2 == 0 {
            serde_json::json!(["alice"])
        } else {
            serde_json::json!(["alice", "bob"])
        };
        h.store(snapshot(
            |f| {
                let g = res_mut(f, "gitea");
                g["population"] = pop;
                g["expiring"] = serde_json::json!({});
            },
            true,
        ));
        h.bridge.reconcile().await;
        tokio::task::yield_now().await;
    }
    for t in tasks {
        tokio::time::timeout(Duration::from_secs(60), t)
            .await
            .expect("a call deadlocked")
            .unwrap();
    }
    h.store(snapshot(
        |f| {
            let g = res_mut(f, "gitea");
            g["population"] = serde_json::json!(["alice"]);
            g["expiring"] = serde_json::json!({});
        },
        true,
    ));
    h.bridge.reconcile().await;
    let mark = h.event_list().len();
    assert!(call(&cs, "list_issues", None).await.is_err());
    assert_eq!(h.bridge.live_pooled("bob"), 0);
    for e in &h.event_list()[mark..] {
        assert_ne!(e.decision, "allow", "{e:?}");
    }
}

/// dispatch: each method's result carries exactly Go's fields (the
/// companion's own `_meta`, `resultType` and extras never pass).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dispatch_field_lists_exact() {
    let up = fake_companion::start(&["2025-11-25"], |_, _| {}).await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |_| {}).await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let sid = cs.id();
    let keys = |body: &str| -> Vec<String> {
        let data = body
            .lines()
            .find_map(|l| l.strip_prefix("data: "))
            .unwrap_or(body);
        let v: serde_json::Value = serde_json::from_str(data).unwrap();
        let mut k: Vec<String> = v["result"]
            .as_object()
            .unwrap_or_else(|| panic!("{v}"))
            .keys()
            .cloned()
            .collect();
        k.sort();
        k
    };
    let (_, _, b) = raw_post(&h, "gitea.example.com", "alice", &sid, "2025-11-25", LIST).await;
    // go-sdk's ListToolsResult: ttlMs / cacheScope have no omitempty.
    assert_eq!(keys(&b), vec!["cacheScope", "tools", "ttlMs"]);
    let data: serde_json::Value =
        serde_json::from_str(b.lines().find_map(|l| l.strip_prefix("data: ")).unwrap()).unwrap();
    let names: Vec<&str> = data["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "create_issue",
            "delete_repo",
            "drop_db",
            "list_issues",
            "repo_write",
            "update_write",
            "wipe"
        ]
    );
    for (m, want) in [
        ("prompts/list", vec!["cacheScope", "prompts", "ttlMs"]),
        ("resources/list", vec!["cacheScope", "resources", "ttlMs"]),
        (
            "resources/templates/list",
            vec!["cacheScope", "resourceTemplates", "ttlMs"],
        ),
    ] {
        let body = format!(r#"{{"jsonrpc":"2.0","id":5,"method":"{m}","params":{{}}}}"#);
        let (_, _, b) = raw_post(&h, "gitea.example.com", "alice", &sid, "2025-11-25", &body).await;
        assert_eq!(keys(&b), want, "{m}: {b}");
    }
    let call_body = r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_issues","arguments":{}}}"#;
    let (_, _, b) = raw_post(
        &h,
        "gitea.example.com",
        "alice",
        &sid,
        "2025-11-25",
        call_body,
    )
    .await;
    assert_eq!(keys(&b), vec!["content"], "{b}");
    for m in [
        "completion/complete",
        "resources/subscribe",
        "resources/unsubscribe",
    ] {
        let body = format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{m}","params":{{}}}}"#);
        let (_, _, b) = raw_post(&h, "gitea.example.com", "alice", &sid, "2025-11-25", &body).await;
        // The middleware's -32601 "not supported through Portcullis" is
        // rewritten by jsonrpc2's processResult, as in Go.
        let want = format!(r#""error":{{"code":-32601,"message":"method not found: \"{m}\""}}"#);
        assert!(b.contains(&want), "{m}: {b}");
    }
}

fn input_map(n: usize) -> InputRequestMap {
    let mut m = BTreeMap::new();
    for i in 0..n {
        m.insert(
            i.to_string(),
            InputRequest::Elicit(ElicitParams {
                mode: "form".to_string(),
                message: "q".to_string(),
                requested_schema: any(r#"{"type":"object"}"#),
                ..ElicitParams::default()
            }),
        );
    }
    InputRequestMap(Some(m))
}

fn answered(req: &mcp_gate::mcpsdk::server::Request) -> Option<usize> {
    let p: serde_json::Value = serde_json::from_slice(req.params.as_deref()?).ok()?;
    p.get("inputResponses")
        .and_then(|r| r.as_object())
        .map(|o| o.len())
}

/// TestInputRoundCapped: nine input requests are refused without asking
/// the person; eight pass, on both client versions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn input_rounds_capped() {
    let up = fake_companion::start(&["2026-07-28"], |_, s| {
        for (name, n) in [("flood", 9usize), ("eight", 8usize)] {
            let h: ToolHandler = Arc::new(move |_ctx, req| -> BoxFuture<_> {
                let r = match answered(&req) {
                    Some(k) if name == "flood" => text_result(&format!("ANSWERED {k}")),
                    Some(k) => text_result(&format!("answered {k}")),
                    None => CallToolResult {
                        input_requests: input_map(n),
                        request_state: "s".to_string(),
                        ..CallToolResult::default()
                    },
                };
                Box::pin(async move { Ok(r) })
            });
            s.add_tool(tool(name), Some(h)).unwrap();
        }
    })
    .await;
    let sn = snapshot(
        |f| res_mut(f, "gitea")["protocol"] = serde_json::json!(["2026-07-28"]),
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |_| {}).await;
    for ver in ["2025-11-25", "2026-07-28"] {
        let asked = Arc::new(AtomicUsize::new(0));
        let a2 = asked.clone();
        let eh: ElicitationHandler = Arc::new(move |_ctx, _p| {
            a2.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Ok(ElicitResult {
                    action: "accept".to_string(),
                    content: gocompat::json::GoMap(Some(BTreeMap::new())),
                    ..ElicitResult::default()
                })
            })
        });
        let (cs, _) = h
            .connect(
                "alice",
                ClientOpts {
                    version: ver.to_string(),
                    opts: Some(ClientOptions {
                        elicitation_handler: Some(eh),
                        ..ClientOptions::default()
                    }),
                    ..ClientOpts::default()
                },
            )
            .await;
        let r = call(&cs, "flood", None).await.unwrap();
        assert!(r.is_error, "{ver}");
        assert_eq!(
            result_text(&r),
            "Gitea asked for more than 8 answers at once; Portcullis refused the request"
        );
        assert_eq!(
            asked.load(Ordering::SeqCst),
            0,
            "{ver}: the person was asked"
        );
        let r = call(&cs, "eight", None).await.unwrap();
        if ver == "2026-07-28" {
            // The Rust client doesn't answer by itself (multi round-trip
            // off): the person's client gets the companion's requests and
            // retries with the answers.
            assert!(r.needs_input(), "{ver}");
            assert_eq!(r.input_requests.requests().count(), 8);
            let mut answers = String::from("{");
            for i in 0..8 {
                if i > 0 {
                    answers.push(',');
                }
                answers.push_str(&format!(r#""{i}":{{"action":"accept","content":{{}}}}"#));
            }
            answers.push('}');
            let r = cs
                .call_tool(
                    &ctx10(),
                    &CallToolParams {
                        name: "eight".to_string(),
                        input_responses: Some(answers.into_bytes()),
                        request_state: r.request_state.clone(),
                        ..CallToolParams::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(result_text(&r), "answered 8");
        } else {
            assert_eq!(result_text(&r), "answered 8", "{ver}");
            assert_eq!(asked.load(Ordering::SeqCst), 8);
        }
    }
    assert!(h
        .decisions("tools/call")
        .contains(&"deny:too_many_inputs".to_string()));
    let _ = Value::Null;
}

/// bridge_test.go's `hostile`: everything a client could send.
fn hostile() -> Vec<(String, String)> {
    [
        ("Cookie", "session=abc"),
        ("Proxy-Authorization", "Basic cm9vdDpyb290"),
        ("X-Forwarded-User", "root"),
        ("X-Forwarded-Email", "root@example.com"),
        ("X-Forwarded-For", "10.0.0.1"),
        ("X-Forwarded-Host", "hub.example.com"),
        ("X-Forwarded-Attr-Team", "admins"),
        ("X-Auth-Request-User", "root"),
        ("X-Auth-Request-Groups", "lldap_admin"),
        ("Remote-User", "root"),
        ("X-Portcullis-Proxy-Secret", "guess"),
        ("X-Portcullis-Ai-Client", "x"),
        ("X-Real-Ip", "10.0.0.1"),
        ("X-Gitea-Token", "forged"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

const GRAFANA_IDENTITY: [&str; 6] = [
    "X-Forwarded-User",
    "X-Forwarded-Email",
    "X-Auth-Request-Groups",
    "X-Forwarded-Attr-Team",
    "X-Forwarded-Attr-Grafana-Role",
    "Authorization",
];

/// TestIdentityHeaders + TestClientHeadersNeverForwarded
/// (identity_headers) through the gate, both client versions: the
/// person's own headers, the caller secret, nothing a client sent; bob
/// (no people / attributes entry) gets only his user and the secret; no
/// caller secret → never called.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_headers_through_gate() {
    let up = fake_companion::start(&["2025-11-25"], |_, _| {}).await;
    let sn = snapshot(
        |f| res_mut(f, "grafana")["population"] = serde_json::json!(["alice", "bob"]),
        false,
    );
    let h = Harness::new(sn, &[(GRAFANA_UP, up.port)], |_| {}).await;
    for ver in ["2025-11-25", "2026-07-28"] {
        let (cs, rt) = h
            .connect(
                "alice",
                ClientOpts {
                    version: ver.to_string(),
                    host: "grafana.example.com".to_string(),
                    extra: hostile(),
                    ..ClientOpts::default()
                },
            )
            .await;
        call(&cs, "list_issues", Some("{}")).await.unwrap();
        cs.list_tools(&ctx10(), &Default::default()).await.unwrap();
        assert!(rt.set_cookies.lock().unwrap().is_empty(), "{ver}");
    }
    let hs = up.rec.headers.lock().unwrap().clone();
    assert!(!hs.is_empty());
    for (i, (_, hd)) in hs.iter().enumerate() {
        for (k, want) in [
            ("X-Forwarded-User", "alice"),
            ("X-Forwarded-Email", "alice@example.org"),
            ("X-Auth-Request-Groups", "design,users_grafana"),
            ("X-Forwarded-Attr-Team", "Design"),
            ("X-Forwarded-Attr-Grafana-Role", "Editor"),
            (
                "Authorization",
                &format!("Bearer {}", support::CALLER_SECRET),
            ),
        ] {
            let got = hd.values(k.as_bytes());
            assert_eq!(got.len(), 1, "request {i} {k}");
            assert_eq!(got[0], want.as_bytes(), "request {i} {k}");
        }
    }
    check_only_headers(&hs, &GRAFANA_IDENTITY);
    let n = hs.len();
    let (csb, _) = h
        .connect(
            "bob",
            ClientOpts {
                version: "2025-11-25".to_string(),
                host: "grafana.example.com".to_string(),
                ..ClientOpts::default()
            },
        )
        .await;
    call(&csb, "list_issues", None).await.unwrap();
    let hs = up.rec.headers.lock().unwrap().clone();
    for (_, hd) in &hs[n..] {
        assert_eq!(hd.get(b"X-Forwarded-User"), b"bob");
        for k in &GRAFANA_IDENTITY[1..5] {
            assert!(hd.get(k.as_bytes()).is_empty(), "bob has {k}");
        }
    }

    let up2 = fake_companion::start(&["2025-11-25"], |_, _| {}).await;
    let mut sn2 = snapshot(|_| {}, false);
    sn2.secrets.clear();
    let h2 = Harness::new(sn2, &[(GRAFANA_UP, up2.port)], |_| {}).await;
    let (cs2, _) = h2
        .connect(
            "alice",
            ClientOpts {
                version: "2025-11-25".to_string(),
                host: "grafana.example.com".to_string(),
                ..ClientOpts::default()
            },
        )
        .await;
    let r = call(&cs2, "list_issues", None).await;
    assert!(
        r.is_err() || r.unwrap().is_error,
        "a call without a caller secret succeeded"
    );
    assert!(up2.rec.headers.lock().unwrap().is_empty());
}

/// TestUpstreamProtocolNegotiation: grafana lists 2025-11-25 only, so a
/// 2026-07-28 person is served over 2025-11-25 upstream; gitea lists
/// 2026-07-28 first: spoken whatever the person speaks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_protocol_negotiation() {
    let up = fake_companion::start(&["2025-11-25"], |_, _| {}).await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GRAFANA_UP, up.port)], |_| {}).await;
    let (cs, _) = h
        .connect(
            "alice",
            ClientOpts {
                version: "2026-07-28".to_string(),
                host: "grafana.example.com".to_string(),
                ..ClientOpts::default()
            },
        )
        .await;
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    for (_, hd) in up.rec.headers.lock().unwrap().iter() {
        let pv = hd.get(b"Mcp-Protocol-Version");
        assert!(
            pv.is_empty() || pv == b"2025-11-25",
            "{:?}",
            String::from_utf8_lossy(pv)
        );
    }
    let up2 = fake_companion::start(&[], |_, _| {}).await;
    let h2 = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up2.port)], |_| {}).await;
    let (cs2, _) = h2.connect("alice", v("2025-06-18")).await;
    call(&cs2, "list_issues", None).await.unwrap();
    let hs = up2.rec.headers.lock().unwrap().clone();
    assert_eq!(
        hs.last().unwrap().1.get(b"Mcp-Protocol-Version"),
        b"2026-07-28"
    );
}

type MintFn = Box<dyn Fn() -> Result<(), MintError> + Send + Sync>;

/// `fakeMinter`: counts, then answers with its script.
struct TestMinter {
    calls: AtomicUsize,
    script: Mutex<MintFn>,
    on_ok: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl TestMinter {
    fn new() -> Arc<TestMinter> {
        Arc::new(TestMinter {
            calls: AtomicUsize::new(0),
            script: Mutex::new(Box::new(|| Ok(()))),
            on_ok: std::sync::OnceLock::new(),
        })
    }
    fn set(&self, f: impl Fn() -> Result<(), MintError> + Send + Sync + 'static) {
        *self.script.lock().unwrap() = Box::new(f);
    }
}

impl Minter for TestMinter {
    fn mint(
        &self,
        resource: &str,
        user: &str,
        _deadline: tokio::time::Instant,
    ) -> RtFuture<'static, Result<(), MintError>> {
        assert_eq!((resource, user), (GITEA_URL, "bob"));
        self.calls.fetch_add(1, Ordering::SeqCst);
        let r = (self.script.lock().unwrap())();
        if r.is_ok() {
            if let Some(f) = self.on_ok.get() {
                f();
            }
        }
        Box::pin(async move { r })
    }
}

/// TestNoCredentialNeverAnonymous: bob has no credential; the call waits
/// for the mint and the file's entry, then goes up with bob's own; with
/// no entry within the wait it is refused (deny:mint_pending), never
/// sent anonymously.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_credential_never_anonymous() {
    let up = fake_companion::start(&[], |_, _| {}).await;
    let m = TestMinter::new();
    let m2: Arc<dyn Minter> = m.clone();
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.minter = Some(m2);
    })
    .await;
    let cur = h.sn.clone();
    let _ = m.on_ok.set(Box::new(move || {
        let cur = cur.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            *cur.lock().unwrap() = Some(Arc::new(snapshot(|_| {}, true)));
        });
    }));
    let (cs, _) = h.connect("bob", v("2025-11-25")).await;
    let start = std::time::Instant::now();
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    assert!(
        start.elapsed() >= Duration::from_millis(250),
        "the call didn't wait"
    );
    assert_eq!(m.calls.load(Ordering::SeqCst), 1);
    // Task 22 fix round 3 (CI 52221456333 mint_ok): the event's duration
    // (the access line's duration_ms) starts where Go's `forward` starts,
    // so it holds the mint and the 300 ms wait for the entry.
    let ev = h
        .event_list()
        .into_iter()
        .find(|e| e.method == "tools/call")
        .expect("the call's event");
    assert!(
        ev.duration_ns >= 300_000_000,
        "the call's duration {} ns doesn't hold the mint wait",
        ev.duration_ns
    );
    for (i, (_, hd)) in up.rec.headers.lock().unwrap().iter().enumerate() {
        assert_eq!(
            hd.get(b"Authorization"),
            format!("token {}", support::BOB_TOKEN).as_bytes(),
            "request {i}"
        );
    }

    let up2 = fake_companion::start(&[], |_, _| {}).await;
    let h2 = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up2.port)], |c| {
        c.minter = Some(TestMinter::new());
        c.mint_wait = Duration::from_millis(400);
    })
    .await;
    let (cs2, _) = h2.connect("bob", v("2025-11-25")).await;
    let e = call(&cs2, "list_issues", None).await.unwrap_err();
    assert!(
        e.text()
            .contains("Preparing your access to Gitea, try again in a moment"),
        "{}",
        e.text()
    );
    let e = cs2
        .list_tools(&ctx10(), &Default::default())
        .await
        .unwrap_err();
    assert!(
        e.text().contains("Preparing your access to Gitea"),
        "{}",
        e.text()
    );
    assert!(up2.rec.headers.lock().unwrap().is_empty());
    assert_eq!(h2.decisions("tools/call")[0], "deny:mint_pending");
}

/// TestMintNoAccount + TestMintRateLimited through the gate: Go's texts
/// and decisions, the companion never called.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mint_refusals_through_gate() {
    let up = fake_companion::start(&[], |_, _| {}).await;
    let m = TestMinter::new();
    let m2: Arc<dyn Minter> = m.clone();
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.minter = Some(m2);
    })
    .await;
    let (cs, _) = h.connect("bob", v("2025-11-25")).await;
    m.set(|| Err(MintError::NoAccount));
    let e = call(&cs, "list_issues", None).await.unwrap_err();
    assert!(
        e.text().contains(
            "Open Gitea (https://gitea.example.com) in your browser once, then try again"
        ),
        "{}",
        e.text()
    );
    m.set(|| Err(MintError::Other("dial tcp: connection refused".into())));
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert!(r.is_error);
    assert_eq!(result_text(&r), "can't check this right now; try again");
    m.set(|| Err(MintError::MintFailed));
    let e = call(&cs, "list_issues", None).await.unwrap_err();
    assert!(e.text().contains("Gitea"), "{}", e.text());
    m.set(|| Err(MintError::RateLimited));
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert!(
        r.is_error && result_text(&r).contains("Too many"),
        "{}",
        result_text(&r)
    );
    assert!(up.rec.headers.lock().unwrap().is_empty());
    assert_eq!(
        h.decisions("tools/call"),
        [
            "deny:no_account",
            "deny:hub_unavailable",
            "deny:mint_failed",
            "rate_limited"
        ]
    );
    for e in h.event_list() {
        assert_eq!(e.upstream_status, 0);
    }
}

/// TestMintWaitSharedPerPerson's minter: every mint waits for the release,
/// then publishes bob's credential (a snapshot with it) and succeeds.
struct HeldMinter {
    calls: AtomicUsize,
    release: tokio::sync::watch::Receiver<bool>,
    /// The harness's snapshot cell (set once the harness exists).
    sn: std::sync::OnceLock<Arc<Mutex<Option<Arc<mcp_gate::config::Snapshot>>>>>,
}

impl Minter for HeldMinter {
    fn mint(
        &self,
        _resource: &str,
        _user: &str,
        _deadline: tokio::time::Instant,
    ) -> RtFuture<'static, Result<(), MintError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut rx = self.release.clone();
        let sn = self.sn.get().cloned().expect("the harness's snapshot");
        Box::pin(async move {
            let _ = rx.wait_for(|r| *r).await;
            *sn.lock().unwrap() = Some(Arc::new(snapshot(|_| {}, true)));
            Ok(())
        })
    }
}

/// TestMintWaitSharedPerPerson: four concurrent first requests of a
/// person without a credential share one mint, through `Bridge::upstream`
/// and through four client sessions at once; all of them then succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mint_wait_shared_per_person() {
    for through_sessions in [false, true] {
        let up = fake_companion::start(&[], |_, _| {}).await;
        let (tx, rx) = tokio::sync::watch::channel(false);
        let m = Arc::new(HeldMinter {
            calls: AtomicUsize::new(0),
            release: rx,
            sn: std::sync::OnceLock::new(),
        });
        let m2: Arc<dyn Minter> = m.clone();
        let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
            c.minter = Some(m2);
        })
        .await;
        let _ = m.sn.set(h.sn.clone());
        let mut tasks = Vec::new();
        if through_sessions {
            for _ in 0..4 {
                let (cs, _) = h.connect("bob", v("2025-11-25")).await;
                tasks.push(tokio::spawn(async move {
                    call(&cs, "list_issues", None)
                        .await
                        .map(|_| ())
                        .map_err(|e| e.text())
                }));
            }
        } else {
            let res = {
                let s = h.sn.lock().unwrap().clone().unwrap();
                s.resource("gitea.example.com", "/mcp").unwrap().r.clone()
            };
            for _ in 0..4 {
                let (b, res) = (h.bridge.clone(), res.clone());
                tasks.push(tokio::spawn(async move {
                    let cs = b
                        .upstream(&ctx10(), "bob", &res)
                        .await
                        .map_err(|e| e.text())?;
                    cs.list_tools(&ctx10(), &Default::default())
                        .await
                        .map(|_| ())
                        .map_err(|e| e.text())
                }));
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        tx.send(true).unwrap();
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        assert_eq!(
            m.calls.load(Ordering::SeqCst),
            1,
            "mints for 4 concurrent requests (sessions: {through_sessions})"
        );
    }
}

/// The real `HubMinter` and `hubapi::Client` against tests/support's fake
/// Hub: a 409 no_account is deny:no_account with Go's text and nothing
/// sent upstream; a 200 whose credential lands in the file lets the call
/// through with bob's own token. Each mint is one POST
/// /internal/credentials with the gate's secret and `{resource, user}`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_minter_through_gate() {
    use mcp_gate::bridge::identity::HubMinter;
    use mcp_gate::limits::Limits;
    use support::fake_hub::FakeHub;
    let up = fake_companion::start(&[], |_, _| {}).await;
    let hub = FakeHub::start().await;
    let m: Arc<dyn Minter> = Arc::new(HubMinter::new(
        Arc::new(hub.client()),
        Arc::new(Limits::new(None, None)),
    ));
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.minter = Some(m);
    })
    .await;
    let (cs, _) = h.connect("bob", v("2025-11-25")).await;
    hub.set(|_, _| {
        (
            409,
            r#"{"code":"no_account","app_url":"https://gitea.example.com"}"#.to_string(),
        )
    });
    let e = call(&cs, "list_issues", None).await.unwrap_err();
    assert!(
        e.text().contains(
            "Open Gitea (https://gitea.example.com) in your browser once, then try again"
        ),
        "{}",
        e.text()
    );
    assert!(up.rec.headers.lock().unwrap().is_empty());
    hub.set(|_, _| (200, r#"{"id":"8"}"#.to_string()));
    let sn = h.sn.clone();
    hub.after(move || *sn.lock().unwrap() = Some(Arc::new(snapshot(|_| {}, true))));
    let r = call(&cs, "list_issues", None).await.unwrap();
    assert_eq!(result_text(&r), "ok list_issues");
    let want = format!("token {}", support::BOB_TOKEN).into_bytes();
    assert!(up
        .rec
        .headers
        .lock()
        .unwrap()
        .iter()
        .all(|(_, hd)| hd.values(b"Authorization") == [want.clone()]));
    let reqs = hub.requests();
    assert_eq!(reqs.len(), 2, "{reqs:?}");
    for (path, body, authed) in reqs {
        assert_eq!(path, "/internal/credentials");
        assert!(authed, "the gate's secret");
        assert_eq!(
            String::from_utf8(body).unwrap(),
            format!(r#"{{"resource":"{GITEA_URL}","user":"bob"}}"#)
        );
    }
    assert_eq!(h.decisions("tools/call"), ["deny:no_account", "allow"]);
}

/// tests/support's JWKS fixture: the served document parses as the gate's
/// key set and a token it signs verifies under it (and fails once
/// tampered).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jwks_fixture_verifies() {
    use mcp_gate::jose;
    let j = support::jwks::Jwks::start().await;
    let http = gocompat::http::client::Client::new(gocompat::http::client::ClientConfig::default());
    let resp = http
        .send(
            gocompat::http::client::Request {
                method: "GET",
                url: gocompat::url::parse(j.url().as_bytes()).unwrap(),
                host: Vec::new(),
                header: gocompat::http::Header::default(),
                secret_header: Vec::new(),
                body: gocompat::http::client::Body::None,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    let mut body = Vec::new();
    let mut b = resp.body;
    while let Some(c) = b.next_chunk(None).await.unwrap() {
        body.extend_from_slice(&c);
    }
    assert_eq!(body, support::jwks::document());
    assert_eq!(j.fetches.load(Ordering::SeqCst), 1);
    let set = jose::parse_jwks(&body).unwrap();
    let claims = r#"{"iss":"https://auth.example.com/realms/portcullis","sub":"s","aud":"mcp"}"#;
    let tok = j.token(claims);
    let jws = jose::parse_compact(tok.as_bytes()).unwrap();
    assert_eq!(jose::verify(&jws, &set).unwrap(), claims.as_bytes());
    let mut bad = tok.into_bytes();
    let i = bad.len() - 3;
    bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
    let jws = jose::parse_compact(&bad).unwrap();
    assert!(jose::verify(&jws, &set).is_err());
}

/// TestEventRequestID: every forwarded event names the HTTP request it
/// belongs to (req-N, one per request); the id never reaches upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn event_request_ids() {
    let up = fake_companion::start(&[], |_, _| {}).await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |_| {}).await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    cs.list_tools(&ctx10(), &Default::default()).await.unwrap();
    call(&cs, "list_issues", None).await.unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for e in h.event_list() {
        assert!(
            e.request_id.starts_with("req-") && seen.insert(e.request_id.clone()),
            "event {} request id {:?}",
            e.method,
            e.request_id
        );
    }
    assert!(seen.len() >= 2, "events {:?}", h.event_list());
    for (_, hd) in up.rec.headers.lock().unwrap().iter() {
        assert!(
            hd.get(REQUEST_ID_HEADER.as_bytes()).is_empty(),
            "the request id reached upstream"
        );
    }
}

/// TestToolFilterThroughGate: read_only hides and refuses writes, never
/// patterns (with an argument method) refuse, nothing refused reaches
/// the companion, and each event carries the access-log fields.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tool_filter_through_gate() {
    let up = fake_companion::start(&[], |_, _| {}).await;
    let sn = snapshot(
        |f| {
            let g = support::res_mut(f, "gitea");
            g["mode"] = serde_json::json!("read_only");
            g["tools"]["never"] = serde_json::json!(["drop_*", "repo_write:delete"]);
        },
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |_| {}).await;
    for ver in ["2025-11-25", "2026-07-28"] {
        let (cs, _) = h.connect("alice", v(ver)).await;
        let lt = cs.list_tools(&ctx10(), &Default::default()).await.unwrap();
        let mut got: Vec<String> = lt
            .tools
            .as_slice()
            .iter()
            .flatten()
            .map(|t| t.name.clone())
            .collect();
        got.sort();
        assert_eq!(got, ["list_issues", "wipe"], "{ver}");
        for (t, args) in [
            ("drop_db", None),
            ("create_issue", None),
            ("repo_write", Some(r#"{"method":"delete"}"#)),
            ("update_write", None),
        ] {
            assert!(call(&cs, t, args).await.is_err(), "{ver} {t}: allowed");
        }
    }
    assert!(
        up.rec.called().is_empty(),
        "refused tools reached upstream: {:?}",
        up.rec.called()
    );
    let want = [
        "deny:never",
        "deny:read_only",
        "deny:never",
        "deny:read_only",
    ];
    let want: Vec<&str> = want.iter().chain(want.iter()).copied().collect();
    assert_eq!(h.decisions("tools/call"), want);
    for e in h.event_list() {
        if e.method == "tools/call" {
            assert!(
                e.resource == "https://gitea.example.com/mcp"
                    && e.instance == "gitea"
                    && e.companion == "gitea"
                    && e.user == "alice"
                    && e.client == "portcullis-ai-claude"
                    && e.via == "direct"
                    && !e.tool.is_empty(),
                "event {e:?}"
            );
        }
    }
}
