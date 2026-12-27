#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

//! R8 through the bridge (Task 17, ruling-R8-cursor-envelope.md): every
//! list answer's `nextCursor` is wrapped for (method, person, session,
//! upstream); a client cursor this process didn't issue for exactly that
//! is refused with invalid params, nothing sent upstream, one access-log
//! event `deny:cursor` with no upstream status, for each of the four
//! list methods. Go forwards every client cursor as it is (deny-side
//! class R8).

mod support;

use std::sync::{Arc, Mutex};

use mcp_gate::mcpsdk::client::{ClientError, ClientSession, ListParams};
use mcp_gate::mcpsdk::server::{BoxFuture, Middleware, ServerResult};

use support::fake_companion::{self, Capabilities};
use support::{ctx10, snapshot, v, ClientOpts, Harness, GITEA_UP, GRAFANA_UP};

const METHODS: [(&str, &str); 4] = [
    ("tools/list", "tools"),
    ("resources/list", "resources"),
    ("resources/templates/list", "resourceTemplates"),
    ("prompts/list", "prompts"),
];

/// The companion's list answers: an empty page whose `nextCursor` names
/// the method and the cursor it got; every cursor received recorded.
fn lists(
    seen: Arc<Mutex<Vec<(String, String)>>>,
) -> impl FnOnce(&Arc<fake_companion::Rec>, &mcp_gate::mcpsdk::server::Server) {
    move |_, s| {
        let mw: Middleware = Arc::new(move |ctx, method, req, next| -> BoxFuture<_> {
            let Some((_, key)) = METHODS.iter().find(|(m, _)| *m == method) else {
                return next(ctx, method, req);
            };
            let cursor = req
                .params
                .as_deref()
                .and_then(|p| serde_json::from_slice::<serde_json::Value>(p).ok())
                .and_then(|v| v.get("cursor").and_then(|c| c.as_str()).map(str::to_string))
                .unwrap_or_default();
            seen.lock().unwrap().push((method.clone(), cursor.clone()));
            let next_c = format!("up:{method}:{}", cursor.len());
            let body = format!(r#"{{"{key}":[],"nextCursor":"{next_c}"}}"#);
            Box::pin(async move { Ok(Some(ServerResult::Raw(body.into_bytes()))) })
        });
        s.add_receiving_middleware(mw);
    }
}

fn caps() -> Option<Capabilities> {
    Some(Capabilities {
        tools: Some(false),
        resources: Some((false, false)),
        prompts: Some(false),
        ..Capabilities::default()
    })
}

async fn list(cs: &ClientSession, method: &str, cursor: &str) -> Result<String, ClientError> {
    let p = ListParams {
        cursor: cursor.to_string(),
        ..ListParams::default()
    };
    let ctx = ctx10();
    Ok(match method {
        "tools/list" => cs.list_tools(&ctx, &p).await?.next_cursor.clone(),
        "resources/list" => cs.list_resources(&ctx, &p).await?.next_cursor.clone(),
        "resources/templates/list" => cs
            .list_resource_templates(&ctx, &p)
            .await?
            .next_cursor
            .clone(),
        "prompts/list" => cs.list_prompts(&ctx, &p).await?.next_cursor.clone(),
        m => panic!("not a list method: {m}"),
    })
}

fn refused(r: Result<String, ClientError>, what: &str) {
    let e = r.err().unwrap_or_else(|| panic!("{what}: accepted"));
    let w = e
        .rpc_error()
        .unwrap_or_else(|| panic!("{what}: {}", e.text()));
    assert_eq!(w.code, -32602, "{what}");
    assert!(w.message.starts_with("cursor "), "{what}: {}", w.message);
}

/// accepted/bridge_r8_cursor.json: one case per list method, the shape
/// `refused` and the event checks below assert.
#[test]
fn r8_pin_matches_the_checks() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/accepted/bridge_r8_cursor.json"
    );
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for (c, (m, _)) in cases.iter().zip(METHODS) {
        assert_eq!(c["method"], m);
        assert_eq!(c["go_allows"], true);
        assert_eq!(
            c["rust"],
            serde_json::json!({"code": -32602, "message_prefix": "cursor ", "decision": "deny:cursor", "upstream_status": 0})
        );
    }
    assert_eq!(v["band"]["go_allows"], true);
    assert_eq!(
        v["band"]["rust"],
        serde_json::json!({"status": 413, "client_text_contains": "Request Entity Too Large", "upstream_requests": 0})
    );
    assert_eq!(v["no_key"]["go_allows"], true);
    assert_eq!(
        v["no_key"]["rust"],
        serde_json::json!({"code": -32603, "message": "Portcullis is busy; try again", "decision": "deny:cursor", "upstream_status": 200})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_cursor_envelope_through_bridge() {
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let up = fake_companion::start_with(&["2025-11-25"], caps(), lists(seen.clone())).await;
    let sn = snapshot(
        |f| {
            let g = support::res_mut(f, "grafana");
            g["population"] = serde_json::json!(["alice", "bob"]);
        },
        true,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port), (GRAFANA_UP, up.port)], |_| {}).await;
    let (alice, _) = h.connect("alice", v("2025-11-25")).await;
    let (alice2, _) = h.connect("alice", v("2025-11-25")).await;
    let (bob, _) = h.connect("bob", v("2025-11-25")).await;
    let (graf, _) = h
        .connect(
            "alice",
            ClientOpts {
                version: "2025-11-25".to_string(),
                host: "grafana.example.com".to_string(),
                ..ClientOpts::default()
            },
        )
        .await;
    let other = Harness::new(snapshot(|_| {}, true), &[(GITEA_UP, up.port)], |_| {}).await;
    let (restarted, _) = other.connect("alice", v("2025-11-25")).await;

    for (i, (method, _)) in METHODS.iter().enumerate() {
        // The first page: the empty cursor passes as it is.
        let first = list(&alice, method, "").await.unwrap();
        let inner = format!("up:{method}:0");
        assert_ne!(
            first, inner,
            "{method}: the upstream's cursor reached the client"
        );
        assert!(!first.contains("up:"), "{method}");
        assert_eq!(
            seen.lock().unwrap().last().unwrap(),
            &(method.to_string(), String::new())
        );
        // Its own cursor back: the exact inner bytes upstream.
        let second = list(&alice, method, &first).await.unwrap();
        assert!(!second.is_empty());
        assert_eq!(
            seen.lock().unwrap().last().unwrap(),
            &(method.to_string(), inner.clone())
        );

        let before = seen.lock().unwrap().len();
        let events_before = h.event_list().len();
        let mut tampered = first.clone().into_bytes();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        let other_method = METHODS[(i + 1) % 4].0;
        let cross = list(&alice, other_method, "").await.unwrap();
        let after_cross = seen.lock().unwrap().len();
        refused(list(&alice, method, &tampered).await, "tampered");
        refused(list(&alice2, method, &first).await, "another session");
        refused(list(&bob, method, &first).await, "another person");
        refused(list(&graf, method, &first).await, "another upstream");
        refused(list(&alice, method, &cross).await, "another method");
        refused(list(&restarted, method, &first).await, "a new key");
        // The scope report's shapes: gob bytes, deep nesting, a huge map,
        // as bare base64url and as raw text.
        for forged in [
            "Pv-BAwEBBmN1cnNvcgH_ggABAQEDVUlEAQwAAAAJ_4IBA2FiYwA",
            &"W1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tb".repeat(64),
            "DP-BBAEC_4IAAQwBDAAA_-D_gvwAAAAAAAAAAA",
            "up:tools/list:0",
            "not base64 !",
        ] {
            refused(list(&alice, method, forged).await, "forged");
        }
        assert_eq!(
            seen.lock().unwrap().len(),
            after_cross,
            "{method}: a refused cursor reached the companion"
        );
        assert_eq!(after_cross, before + 1);
        let evs: Vec<_> = h.event_list()[events_before..]
            .iter()
            .filter(|e| e.method == *method && e.decision == "deny:cursor")
            .cloned()
            .collect();
        // tampered, alice2, bob, the grafana session, the other method's
        // cursor and the five forged ones (the new key's is `other`'s).
        assert_eq!(evs.len(), 10, "{method}: {evs:?}");
        for e in &evs {
            assert_eq!(e.upstream_status, 0);
            assert_eq!(e.via, "direct");
            assert!(e.tool.is_empty() && e.args.is_none());
        }
        let restarted_ev = other.event_list().pop().unwrap();
        assert_eq!(restarted_ev.decision, "deny:cursor");
    }
    // Never echoed into a log line.
    for l in h.log_lines().iter().chain(other.log_lines().iter()) {
        assert!(!l.contains("up:"), "{l}");
    }
}

/// R8's cost band (I2, accepted/bridge_r8_cursor.json `band`): an
/// upstream `nextCursor` of 7 MiB (in the band above 6,291,423 bytes) is
/// relayed wrapped, but its envelope is over the 8 MiB request cap, so
/// sending it back is refused and nothing reaches the companion. Go
/// relays the bare 7 MiB cursor, whose request still fits under 8 MiB,
/// and forwards it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_cursor_band_6_to_8_mib() {
    use mcp_gate::mcpsdk::cursor::envelope::{MAX_ENVELOPE_LEN, OVERHEAD};
    const INNER: usize = 7 << 20;
    let seen: Arc<Mutex<Vec<usize>>> = Arc::default();
    let s2 = seen.clone();
    let up = fake_companion::start_with(&["2025-11-25"], caps(), move |_, s| {
        let mw: Middleware = Arc::new(move |ctx, method, req, next| -> BoxFuture<_> {
            if method != "tools/list" {
                return next(ctx, method, req);
            }
            s2.lock()
                .unwrap()
                .push(req.params.as_deref().map_or(0, Vec::len));
            let body = format!(r#"{{"tools":[],"nextCursor":"{}"}}"#, "c".repeat(INNER));
            Box::pin(async move { Ok(Some(ServerResult::Raw(body.into_bytes()))) })
        });
        s.add_receiving_middleware(mw);
    })
    .await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |_| {}).await;
    let (alice, _) = h.connect("alice", v("2025-11-25")).await;
    let first = list(&alice, "tools/list", "").await.unwrap();
    // Wrapped: base64url (no padding) of version ‖ tag ‖ the 7 MiB.
    assert_eq!(first.len(), ((OVERHEAD + INNER) * 4).div_ceil(3));
    assert!(first.len() > MAX_ENVELOPE_LEN, "{}", first.len());
    assert!(!first.contains("ccccccccc"));
    // Go's bare cursor back would fit the 8 MiB body cap.
    let go_body = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{{"cursor":"{}"}}}}"#,
        "c".repeat(INNER)
    );
    assert!(go_body.len() < 8 << 20);
    let before = seen.lock().unwrap().len();
    let e = list(&alice, "tools/list", &first)
        .await
        .expect_err("the band's envelope was accepted");
    // The request body is over the cap: the handler's 413 (and the SDK
    // client then closes its connection, as go-sdk's does).
    assert!(
        e.text().contains("Request Entity Too Large"),
        "{}",
        e.text()
    );
    assert_eq!(
        seen.lock().unwrap().len(),
        before,
        "the band's cursor reached the companion"
    );
}

/// E2 through the bridge (accepted/bridge_r8_cursor.json `no_key`): with
/// no cursor key (the RNG failed at start) an upstream's non-empty
/// `nextCursor` can't be wrapped, so the answer is refused -32603
/// "Portcullis is busy; try again" and logged deny:cursor with the
/// upstream's status (it answered); a client cursor is refused before
/// anything is sent; an empty cursor both ways passes. Go has no
/// envelope and relays the cursor (allow, 200).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_no_key_refuses_every_cursor() {
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let up = fake_companion::start_with(&["2025-11-25"], caps(), lists(seen.clone())).await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.no_cursor_key = true;
    })
    .await;
    let (alice, _) = h.connect("alice", v("2025-11-25")).await;
    for (method, _) in METHODS {
        let e = list(&alice, method, "").await.expect_err("relayed");
        let w = e.rpc_error().unwrap_or_else(|| panic!("{}", e.text()));
        assert_eq!(
            (w.code, w.message.as_str()),
            (-32603, "Portcullis is busy; try again"),
            "{method}"
        );
        let ev = h
            .event_list()
            .into_iter()
            .rfind(|e| e.method == method)
            .unwrap();
        assert_eq!(
            (ev.decision.as_str(), ev.upstream_status),
            ("deny:cursor", 200),
            "{method}"
        );
        let n = seen.lock().unwrap().len();
        refused(list(&alice, method, "AQ").await, "no key");
        assert_eq!(seen.lock().unwrap().len(), n, "{method}");
    }
}
