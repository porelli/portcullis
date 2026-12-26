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
