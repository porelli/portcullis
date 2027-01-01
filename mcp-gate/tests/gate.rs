#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! gate_test.go, main_test.go and gate_aggregate_test.go through the
//! gate's real handler (`server::Gate` / `GateHandler`), and Task 19's
//! pipeline pins: the stage order, the fallback table, an unloggable
//! tools/call never forwarded, E1's handler panic and poisoned mutex.

mod common;
mod gate_env;
mod support;

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use gocompat::http::server::{
    read_all, Body, Handler as HttpHandler, HandlerFuture, Reply, Request,
};
use gocompat::http::Answer;
use mcp_gate::accesslog::{self, Line};
use mcp_gate::authz::Admitted;
use mcp_gate::bridge::{Event, REQUEST_ID_HEADER};
use mcp_gate::config::Snapshot;
use mcp_gate::limits::{self, InFlight};
use mcp_gate::server::{self as gate_server, fallback_decision, parse_call, Forward};
use mcp_gate::{canon, confirm};

use gate_env::*;
use support::jwks::Jwks;

const CALL: &str = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_issues","arguments":{}}}"#;
const LIST: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
const NOTIFY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

fn digest(raw: &str) -> String {
    confirm::args_digest(&canon::arguments(raw.as_bytes()).unwrap())
}

fn vector() -> Snapshot {
    Snapshot {
        file: Some(support::vector_file(|_| {})),
        ..Snapshot::default()
    }
}

// =============================================================== env

/// gate_test.go TestGateEndToEnd: the bridge with the real hubapi client
/// against a fake Hub, the limits and the access log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate_end_to_end() {
    let e = Env::new(|_| {}).await;
    // bob has no credential: the gate mints through the Hub, waits for
    // the entry, then calls with it.
    let bob = e.connect("bob").await;
    let r = call(
        &bob,
        "list_issues",
        Some(&format!(r#"{{"q":"{ARG_MARKER}"}}"#)),
    )
    .await;
    assert!(
        !r.is_error && text(&r) == "ok list_issues",
        "bob: {}",
        text(&r)
    );
    {
        let h = e.hub.st.lock().unwrap();
        assert_eq!(h.mints.len(), 1, "mints {:?}", h.mints);
        assert_eq!(s(&h.mints[0], "user"), "bob");
        assert_eq!(s(&h.mints[0], "resource"), GITEA_URL);
    }
    let mut saw_bob = false;
    for (_, h) in e.comp.rec.headers.lock().unwrap().iter() {
        let auth = String::from_utf8_lossy(h.get(b"Authorization")).into_owned();
        if auth == format!("token {}", support::BOB_TOKEN) {
            saw_bob = true;
        }
        assert!(
            !auth.is_empty() && h.get(REQUEST_ID_HEADER.as_bytes()).is_empty(),
            "upstream headers {h:?}"
        );
    }
    assert!(saw_bob, "the minted credential was never used");

    // alice: delete_repo needs a confirmation; the upstream isn't called.
    let alice = e.connect("alice").await;
    let args = format!(r#"{{"b":1,"repo":"{ARG_MARKER}"}}"#);
    let r = call(&alice, "delete_repo", Some(&args)).await;
    let want = format!(
        "This needs your confirmation in your browser: open {}, then ask me to try again.",
        people_conf()
    );
    assert!(r.is_error && text(&r) == want, "unconfirmed: {}", text(&r));
    let dg = digest(&args);
    {
        let mut h = e.hub.st.lock().unwrap();
        assert_eq!(h.creates.len(), 1);
        let c = &h.creates[0];
        assert_eq!(
            (
                s(c, "args_sha256"),
                s(c, "reason"),
                s(c, "client"),
                s(c, "tool"),
                s(c, "user")
            ),
            (
                dg.clone(),
                "confirm".into(),
                "portcullis-ai-claude".into(),
                "delete_repo".into(),
                "alice".into()
            )
        );
        h.approved = true;
    }
    assert_eq!(e.calls().len(), 1, "upstream calls before approval");
    let r = call(&alice, "delete_repo", Some(&args)).await;
    assert!(
        !r.is_error && text(&r) == "ok delete_repo",
        "approved: {}",
        text(&r)
    );
    let r = call(&alice, "delete_repo", Some(&args)).await;
    assert!(r.is_error, "a consumed confirmation was used twice");
    let got = e.calls();
    assert_eq!(got.len(), 2);
    assert_eq!(got[1], "delete_repo");

    // A refused token: logged with an empty user and client.
    let resp = e
        .raw(
            "POST",
            "gitea.example.com",
            "",
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            &[],
        )
        .await;
    assert_eq!(resp.status, 401);

    let lines = e.lines().await;
    let b = std::fs::read_to_string(&e.log_path).unwrap();
    for marker in [
        support::ALICE_TOKEN,
        support::BOB_TOKEN,
        ARG_MARKER,
        HUB_SECRET,
        "eyJ",
    ] {
        assert!(!b.contains(marker), "{marker:?} is in the access log");
    }
    let keys = [
        "time",
        "user",
        "client",
        "resource",
        "instance",
        "companion",
        "via",
        "method",
        "tool",
        "args_sha256",
        "decision",
        "upstream_status",
        "duration_ms",
    ];
    let mut decisions = Vec::new();
    let (mut saw_init, mut saw_deny) = (false, false);
    let mut n: BTreeMap<String, usize> = BTreeMap::new();
    for l in &lines {
        let o = l.as_object().unwrap();
        let extra = usize::from(o.contains_key("confirmation_id"));
        assert_eq!(o.len(), keys.len() + extra, "line {l}");
        for k in keys {
            assert!(o.contains_key(k), "key {k} missing in {l}");
        }
        *n.entry(s(l, "method")).or_default() += 1;
        match s(l, "method").as_str() {
            "tools/call" => {
                if s(l, "user") == "alice" {
                    decisions.push(s(l, "decision"));
                    assert_eq!(s(l, "args_sha256"), dg, "{l}");
                }
                assert!(
                    !s(l, "tool").is_empty()
                        && s(l, "instance") == "gitea"
                        && s(l, "via") == "direct"
                        && s(l, "client") == "portcullis-ai-claude",
                    "tools/call line {l}"
                );
            }
            "initialize" | "server/discover" => {
                saw_init = true;
                assert!(
                    s(l, "args_sha256").is_empty()
                        && s(l, "tool").is_empty()
                        && !s(l, "user").is_empty(),
                    "initialize line {l}"
                );
            }
            _ => {}
        }
        if s(l, "decision").starts_with("deny:no_token") {
            saw_deny = true;
            assert!(
                s(l, "user").is_empty()
                    && s(l, "client").is_empty()
                    && s(l, "resource") == GITEA_URL,
                "deny line {l}"
            );
        }
    }
    let want = vec![
        format!("confirm:{CONFIRM_ID}"),
        "allow".to_string(),
        format!("confirm:{CONFIRM_ID}"),
    ];
    assert_eq!(decisions, want, "alice's tools/call decisions");
    assert!(
        saw_init && saw_deny,
        "initialize {saw_init}, deny {saw_deny}"
    );
    // One line per HTTP request: two connects, four calls, one refusal.
    let inits =
        n.get("initialize").copied().unwrap_or(0) + n.get("server/discover").copied().unwrap_or(0);
    assert!(
        inits == 2 && n.get("tools/call") == Some(&4) && n.get("") == Some(&1) && lines.len() == 7,
        "lines per method {n:?} ({} lines)",
        lines.len()
    );
}

/// gate_test.go TestGateHubFailClosed (G26): the Hub down, or refusing
/// the gate's secret (Go swaps the gate's client to a wrong secret; the
/// Hub's answer is the same 401).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate_hub_fail_closed() {
    for mode in ["down", "wrong secret"] {
        let e = Env::new(|_| {}).await;
        if mode == "down" {
            e.hub.down();
        } else {
            e.hub.st.lock().unwrap().expect = "w".repeat(40);
        }
        let bob = e.connect("bob").await;
        let r = call(&bob, "list_issues", None).await;
        assert!(
            r.is_error && text(&r) == "can't check this right now; try again",
            "{mode}: mint: {}",
            text(&r)
        );
        let alice = e.connect("alice").await;
        let r = call(&alice, "delete_repo", Some(r#"{"repo":"x"}"#)).await;
        assert!(
            r.is_error && text(&r) == "can't check this right now; try again",
            "{mode}: confirm: {}",
            text(&r)
        );
        assert!(e.calls().is_empty(), "{mode}: upstream called");
        let ds: Vec<String> = e
            .lines()
            .await
            .iter()
            .filter(|l| s(l, "method") == "tools/call")
            .map(|l| s(l, "decision"))
            .collect();
        assert_eq!(
            ds,
            ["deny:hub_unavailable", "deny:hub_unavailable"],
            "{mode}"
        );
    }
}

/// gate_test.go TestUnloggableToolCallRefused (G28).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unloggable_tool_call_refused() {
    let e = Env::new(|_| {}).await;
    let alice = e.connect("alice").await;
    e.gate.act.set_healthy(Some(Arc::new(|| false)));
    assert!(tool_names(&alice)
        .await
        .contains(&"list_issues".to_string()));
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let resp = e.raw("POST", "gitea.example.com", &tok, CALL, &[]).await;
    assert_eq!(resp.status, 503);
    let resp = raw_to(
        e.addr,
        "POST",
        "gitea.example.com",
        &tok,
        CALL,
        &[("Content-Type", "application/json")],
        false,
    )
    .await;
    assert!(
        resp.body.contains("AI activity can't be logged right now"),
        "body {:?}",
        resp.body
    );
    assert!(e.calls().is_empty(), "upstream called");
    let _ = e.connect("bob").await;
}

/// gate_test.go TestLimitsHTTP.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limits_http() {
    let e = Env::new(|v| v["limits"]["tool_calls_rpm"] = 2.into()).await;
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let alice = e.connect("alice").await;
    call(&alice, "list_issues", None).await;
    call(&alice, "list_issues", None).await;
    let resp = e.raw("POST", "gitea.example.com", &tok, CALL, &[]).await;
    assert_eq!(resp.status, 429, "3rd tool call");
    let ra: i64 = resp.h("Retry-After").parse().unwrap_or(0);
    assert!(
        (1..=60).contains(&ra),
        "Retry-After {:?}",
        resp.h("Retry-After")
    );
    assert_eq!(e.calls().len(), 2);
    let big = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{"x":"{}"}}}}"#,
        "a".repeat(9 << 20)
    );
    assert_eq!(
        post_reading_early(e.addr, "gitea.example.com", &tok, &big).await,
        413,
        "9 MiB"
    );
    let (mut limited, mut too_large) = (false, false);
    for l in e.lines().await {
        if s(&l, "decision") == "rate_limited"
            && s(&l, "method") == "tools/call"
            && s(&l, "tool") == "list_issues"
            && s(&l, "user") == "alice"
        {
            limited = true;
        }
        if s(&l, "decision") == "deny:too_large" {
            too_large = true;
        }
    }
    assert!(
        limited && too_large,
        "rate_limited {limited}, too_large {too_large}"
    );

    // Requests per minute per person and resource (burst 30).
    let e2 = Env::new(|_| {}).await;
    let tok2 = e2.token("bob", GITEA_URL, "mcp:gitea.gitea");
    let mut codes: BTreeMap<u16, usize> = BTreeMap::new();
    for _ in 0..31 {
        let r = e2
            .raw("POST", "gitea.example.com", &tok2, NOTIFY, &[])
            .await;
        *codes.entry(r.status).or_default() += 1;
    }
    assert_eq!(codes.get(&429), Some(&1), "codes {codes:?}");
}

/// A POST whose answer is read while its body is still being written, as
/// Go's transport does (its readLoop runs beside the writeLoop). The gate
/// answers an oversized body's 413 before reading it all and closes the
/// connection 500 ms later (Go's closeWriteAndWait); a client that reads
/// only after its last write (gocompat's) then fails with a broken pipe
/// when that write is still going on under load, and gets no answer.
async fn post_reading_early(addr: std::net::SocketAddr, host: &str, tok: &str, body: &str) -> u16 {
    let c = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut rd, mut wr) = c.into_split();
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\nMcp-Protocol-Version: 2025-11-25\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body.as_bytes());
    // The write may fail once the gate has answered and closed.
    let writer = tokio::spawn(async move {
        let _ = wr.write_all(&req).await;
    });
    let mut got = Vec::new();
    let mut buf = vec![0u8; 4096];
    while !got.windows(2).any(|w| w == b"\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(20), rd.read(&mut buf))
            .await
            .expect("no answer")
            .unwrap_or(0);
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    writer.abort();
    status_of(&got)
}

/// gate_test.go TestRequestIDNotForgeable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_id_not_forgeable() {
    let e = Env::new(|_| {}).await;
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let forged = [(REQUEST_ID_HEADER, "forged")];
    let _ = e
        .raw("POST", "gitea.example.com", &tok, NOTIFY, &forged)
        .await;
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}"#;
    let r = e
        .raw("POST", "gitea.example.com", &tok, init, &forged)
        .await;
    assert_eq!(r.status, 200, "initialize");
    let mut n: BTreeMap<String, usize> = BTreeMap::new();
    for l in e.lines().await {
        if s(&l, "user") == "alice" {
            *n.entry(format!("{} {}", s(&l, "method"), s(&l, "decision")))
                .or_default() += 1;
        }
    }
    assert!(
        n.get("notifications/initialized allow") == Some(&1)
            && n.get("initialize allow") == Some(&1)
            && n.len() == 2,
        "lines {n:?}"
    );
}

/// E2: without a random source the gate has no request id, so a request
/// it would forward answers 503 and nothing reaches the companion; a
/// `tools/call` fills its reserved line `deny:internal` (Go's
/// `rand.Text` is fatal: the process dies).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_id_rng_failure_503_e2() {
    let e = Env::with_hooks(
        |_| {},
        |h| {
            h.rng = Some(Arc::new(|| Err(gocompat::rand_text::RngError)));
        },
    )
    .await;
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let call = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_issues","arguments":{}}}"#;
    let r = e.raw("POST", "gitea.example.com", &tok, call, &[]).await;
    assert_eq!(
        (r.status, r.body.as_str()),
        (503, "no random source for an id\n")
    );
    assert!(e.calls().is_empty(), "forwarded: {:?}", e.calls());
    let lines = e.lines().await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(
        (s(&lines[0], "method"), s(&lines[0], "decision")),
        ("tools/call".to_string(), "deny:internal".to_string())
    );
}

// ====================================================== handler-only

/// One POST to `addr` with alice's or bob's token.
async fn post(addr: std::net::SocketAddr, host: &str, tok: &str, body: &str) -> Resp {
    raw_to(addr, "POST", host, tok, body, &[], false).await
}

/// gate_test.go TestRefusalFloodKeepsRoomForCalls (review fix 3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusal_flood_keeps_room_for_calls() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let stall = Stall::default();
    let rel = ReleaseOnDrop(stall.clone());
    let d = deps_with(
        &snap,
        accesslog::Options {
            queue_size: 16,
            write_hook: Some(stall.hook()),
            ..accesslog::Options::default()
        },
    )
    .await;
    let fw = Arc::new(Recording::default());
    let f2: Arc<dyn Forward> = fw.clone();
    let h = handler(&snap, &jwks, Some(f2), &d, None, Duration::ZERO);
    let (addr, _t) = serve(h).await;
    let bad = token(&jwks, "bob", GITEA_URL, "mcp:grafana.grafana");
    for i in 0..40 {
        let r = post(addr, "gitea.example.com", &bad, CALL).await;
        assert_eq!(r.status, 403, "refusal {i}");
    }
    let good = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
    for _ in 0..10 {
        let _ = post(addr, "gitea.example.com", &good, "{not json").await;
    }
    assert!(d.log.healthy(), "refusals made the log unhealthy");
    assert_eq!(
        post(addr, "gitea.example.com", &good, CALL).await.status,
        299
    );
    drop(rel);
    assert!(d.log.flush(Duration::from_secs(5)).await);
    let b = std::fs::read_to_string(&d.path).unwrap();
    assert!(
        b.contains(r#""user":"alice","client":"portcullis-ai-claude","resource":"https://gitea.example.com/mcp","instance":"gitea","companion":"gitea","via":"direct","method":"tools/call","tool":"list_issues""#)
            && b.contains(r#""decision":"allow""#),
        "the allowed call's line is missing:\n{b}"
    );
}

/// gate_test.go TestParseCallStrict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parse_call_strict() {
    let (m, tool, args) = parse_call(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_issues","arguments":{"q":1}}}"#,
    )
    .expect("plain");
    assert_eq!((m.as_str(), tool.as_str()), ("tools/call", "list_issues"));
    assert_eq!(args.as_deref(), Some(&br#"{"q":1}"#[..]));
    for params in [
        r#"{"name":"list_issues","name":"delete_repo"}"#,
        r#"{"name":"list_issues","Name":"delete_repo"}"#,
        r#"{"NAME":"delete_repo"}"#,
        r#"{"name":"x","Arguments":{"a":1}}"#,
        r#"{"name":"x","arguments":{},"Arguments":{"a":1}}"#,
        r#"{"name":"x","arguments":{},"arguments":{"a":1}}"#,
        r#"{"name":"x","\u006eame":"y"}"#,
        "[1]",
    ] {
        let b = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{params}}}"#);
        assert!(parse_call(b.as_bytes()).is_none(), "{params} accepted");
    }
    let (_, tool, _) = parse_call(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","_meta":{"a":1}}}"#,
    )
    .expect("_meta refused");
    assert_eq!(tool, "x");
    let (m, _, _) = parse_call(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
    assert_eq!(m, "tools/list");
    let (m, _, _) = parse_call(b"").expect("empty body");
    assert_eq!(m, "");

    // Through the handler: 400, never forwarded.
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let fw = Arc::new(Recording::default());
    let f2: Arc<dyn Forward> = fw.clone();
    let (addr, _t) = serve(handler(&snap, &jwks, Some(f2), &d, None, Duration::ZERO)).await;
    let r = post(
        addr,
        "gitea.example.com",
        &token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea"),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_issues","Name":"delete_repo"}}"#,
    )
    .await;
    assert_eq!((r.status, fw.n.load(Ordering::SeqCst)), (400, 0));
}

/// gate_test.go TestFallbackDecision, and Task 19's
/// `fallback_decision_table`: every status class.
#[test]
fn fallback_decision_table() {
    for (st, want) in [
        (0, "deny:client_gone"),
        (200, "allow"),
        (202, "allow"),
        (400, "deny:protocol"),
        (403, "deny:population"),
        (404, "deny:session"),
        (503, "deny:off"),
        (500, "deny:refused"),
        (299, "allow"),
        (300, "deny:refused"),
        (401, "deny:refused"),
        (405, "deny:method"),
        (413, "deny:too_large"),
        (429, "deny:refused"),
        (502, "deny:refused"),
        (100, "deny:refused"),
    ] {
        assert_eq!(fallback_decision(st), want, "{st}");
    }
}

/// `floodingForwarder`: fills the log queue with allowed lines while the
/// call runs, then answers like the bridge after a tools/call event.
struct Flooding {
    act: Arc<gate_server::Activity>,
    event: bool,
}

impl Forward for Flooding {
    fn serve<'a, 'c: 'a>(
        &'a self,
        req: &'a Request,
        _body: &'a mut Body<'c>,
        d: &'a Admitted,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let l = || Line {
                user: "bob".to_string(),
                method: "tools/list".to_string(),
                decision: "allow".to_string(),
                ..Line::default()
            };
            while self.act.log.write(l()).await.is_ok() {}
            if self.event {
                self.act.event(Event {
                    user: d.user().to_string(),
                    client: d.client().to_string(),
                    resource: d.resource().url.clone(),
                    method: "tools/call".to_string(),
                    tool: "list_issues".to_string(),
                    decision: "allow".to_string(),
                    request_id: String::from_utf8_lossy(
                        req.header.get(REQUEST_ID_HEADER.as_bytes()),
                    )
                    .into_owned(),
                    upstream_status: 200,
                    ..Event::default()
                });
            }
            Answer {
                status: 200,
                ..Answer::default()
            }
            .into()
        })
    }
}

/// gate_test.go TestToolCallLineReservedBeforeForwarding (G28, I2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tool_call_line_reserved_before_forwarding() {
    for via_event in [true, false] {
        let jwks = Jwks::start().await;
        let snap = snap_source(vector());
        let stall = Stall::default();
        let rel = ReleaseOnDrop(stall.clone());
        let d = deps_with(
            &snap,
            accesslog::Options {
                queue_size: 16,
                write_hook: Some(stall.hook()),
                ..accesslog::Options::default()
            },
        )
        .await;
        let fw: Arc<dyn Forward> = Arc::new(Flooding {
            act: d.act.clone(),
            event: via_event,
        });
        let (addr, _t) = serve(handler(&snap, &jwks, Some(fw), &d, None, Duration::ZERO)).await;
        let tok = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
        assert_eq!(
            post(addr, "gitea.example.com", &tok, CALL).await.status,
            200,
            "event {via_event}"
        );
        assert_eq!(
            post(addr, "gitea.example.com", &tok, CALL).await.status,
            503,
            "event {via_event}: call with a full queue"
        );
        drop(rel);
        assert!(d.log.flush(Duration::from_secs(5)).await);
        d.log.close().await;
        let b = std::fs::read_to_string(&d.path).unwrap();
        assert_eq!(
            b.matches(r#""user":"alice","client":"portcullis-ai-claude","resource":"https://gitea.example.com/mcp""#)
                .count(),
            1,
            "event {via_event}: lines of the admitted call:\n{b}"
        );
        assert!(
            b.contains(r#""method":"tools/call","tool":"list_issues""#),
            "event {via_event}"
        );
    }
}

/// Task 19 `tools_call_unloggable_never_forwarded`: with no slot (the
/// log unhealthy, or its queue full) a tools/call is 503 and the
/// forwarder never runs; other methods still go through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tools_call_unloggable_never_forwarded() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let fw = Arc::new(Recording::default());
    let f2: Arc<dyn Forward> = fw.clone();
    let (addr, _t) = serve(handler(&snap, &jwks, Some(f2), &d, None, Duration::ZERO)).await;
    let tok = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
    d.act.set_healthy(Some(Arc::new(|| false)));
    let r = post(addr, "gitea.example.com", &tok, CALL).await;
    assert_eq!(r.status, 503);
    assert!(
        r.body.contains("AI activity can't be logged right now"),
        "{:?}",
        r.body
    );
    assert_eq!(
        fw.n.load(Ordering::SeqCst),
        0,
        "an unloggable call was forwarded"
    );
    assert_eq!(
        post(addr, "gitea.example.com", &tok, LIST).await.status,
        299
    );
    assert_eq!(fw.n.load(Ordering::SeqCst), 1);
    d.act.set_healthy(None);
    assert_eq!(
        post(addr, "gitea.example.com", &tok, CALL).await.status,
        299
    );
    assert!(d.log.flush(Duration::from_secs(5)).await);
    let ds: Vec<String> = read_lines(&d.path)
        .iter()
        .map(|l| s(l, "decision"))
        .collect();
    assert!(ds.contains(&"deny:unloggable".to_string()), "{ds:?}");
}

/// M2 (Task 19 review): the writer really stuck (its write hook stalled
/// past the 5 s `stallAfter` on one line): a tools/call is refused 503
/// unloggable, never forwarded, and its in-flight slot is given back (one
/// slot per person: the next call, once the writer moves, is forwarded).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tools_call_stuck_writer_never_forwarded() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let stall = Stall::default();
    let rel = ReleaseOnDrop(stall.clone());
    let d = deps_with(
        &snap,
        accesslog::Options {
            write_hook: Some(stall.hook()),
            ..accesslog::Options::default()
        },
    )
    .await;
    let fw = Arc::new(Recording::default());
    let f2: Arc<dyn Forward> = fw.clone();
    let inf = InFlight::with(1, limits::inflight::POOL_BYTES, Duration::from_millis(50));
    let (addr, _t) = serve(handler(
        &snap,
        &jwks,
        Some(f2),
        &d,
        Some(inf.clone()),
        Duration::ZERO,
    ))
    .await;
    // A refused request's line: the writer takes it and stalls.
    let bad = token(&jwks, "bob", GITEA_URL, "mcp:grafana.grafana");
    assert_eq!(
        post(addr, "gitea.example.com", &bad, CALL).await.status,
        403
    );
    tokio::time::sleep(accesslog::log::STALL_AFTER + Duration::from_millis(500)).await;
    assert_eq!(
        d.log.reserve().err(),
        Some(accesslog::log::LogError::Unloggable),
        "the writer isn't stuck"
    );
    let tok = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
    let r = post(addr, "gitea.example.com", &tok, CALL).await;
    assert_eq!(r.status, 503);
    assert!(
        r.body.contains("AI activity can't be logged right now"),
        "{:?}",
        r.body
    );
    assert_eq!(fw.n.load(Ordering::SeqCst), 0, "forwarded");
    assert!(inf.people().is_empty(), "slot held: {:?}", inf.people());
    assert_eq!(inf.pool().share_of("alice"), 0, "pool share held");
    drop(rel);
    assert!(support::eventually(5, || d.log.reserve().is_ok()).await);
    assert_eq!(
        post(addr, "gitea.example.com", &tok, CALL).await.status,
        299
    );
    assert_eq!(fw.n.load(Ordering::SeqCst), 1);
}

/// `blockingForwarder`: holds every forwarded request until released.
struct Blocking {
    entered: AtomicI64,
    release: tokio::sync::Notify,
    open: AtomicBool,
}

impl Forward for Blocking {
    fn serve<'a, 'c: 'a>(
        &'a self,
        _req: &'a Request,
        _body: &'a mut Body<'c>,
        _d: &'a Admitted,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.entered.fetch_add(1, Ordering::SeqCst);
            while !self.open.load(Ordering::SeqCst) {
                let n = self.release.notified();
                if self.open.load(Ordering::SeqCst) {
                    break;
                }
                let _ = tokio::time::timeout(Duration::from_millis(50), n).await;
            }
            Answer {
                status: 200,
                ..Answer::default()
            }
            .into()
        })
    }
}

/// gate_test.go TestParallelMaxBodiesBounded (final review I3).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn parallel_max_bodies_bounded() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let big = Arc::new(format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{"x":"{}"}}}}"#,
        "a".repeat((8 << 20) - 200)
    ));
    let run = |inf: InFlight, users: Vec<&'static str>| {
        let (jwks, snap, big) = (&jwks, snap.clone(), big.clone());
        async move {
            let d = deps_with(&snap, accesslog::Options::default()).await;
            let fw = Arc::new(Blocking {
                entered: AtomicI64::new(0),
                release: tokio::sync::Notify::new(),
                open: AtomicBool::new(false),
            });
            let f2: Arc<dyn Forward> = fw.clone();
            let h: Arc<dyn HttpHandler> =
                handler(&snap, jwks, Some(f2), &d, Some(inf), Duration::ZERO);
            let codes: Arc<Mutex<BTreeMap<u16, usize>>> = Arc::default();
            let mut tasks = Vec::new();
            for u in &users {
                let tok = token(jwks, u, GITEA_URL, "mcp:gitea.gitea");
                let (codes, big, h) = (codes.clone(), big.clone(), h.clone());
                tasks.push(tokio::spawn(async move {
                    let st = exchange(h, post_bytes("gitea.example.com", &tok, &big)).await;
                    *codes.lock().unwrap().entry(st).or_default() += 1;
                }));
            }
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                let done = {
                    let c = codes.lock().unwrap();
                    fw.entered.load(Ordering::SeqCst) as usize
                        + c.get(&429).copied().unwrap_or(0)
                        + c.get(&503).copied().unwrap_or(0)
                        + c.get(&403).copied().unwrap_or(0)
                };
                if done == users.len() {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "stuck: forwarded {}, codes {:?}",
                    fw.entered.load(Ordering::SeqCst),
                    codes.lock().unwrap()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let fwd = fw.entered.load(Ordering::SeqCst);
            fw.open.store(true, Ordering::SeqCst);
            fw.release.notify_waiters();
            for t in tasks {
                t.await.unwrap();
            }
            let c = codes.lock().unwrap().clone();
            (c, fwd)
        }
    };
    let per = limits::inflight::PER_PERSON_IN_FLIGHT as usize;
    let (codes, fwd) = run(InFlight::new(), vec!["alice"; per + 3]).await;
    assert!(
        fwd as usize == per && codes.get(&429) == Some(&3),
        "one person: forwarded {fwd}, codes {codes:?}"
    );
    // Go's `Charge(8<<20) * 2`: room for two maximal bodies, in the pool's
    // unit (8× a body since Task 22 round 5, `pool_charge`).
    let budget = limits::inflight::pool_charge(limits::inflight::charge(8 << 20)) * 2;
    let (codes, fwd) = run(
        InFlight::with(
            limits::inflight::PER_PERSON_IN_FLIGHT,
            budget,
            Duration::from_millis(100),
        ),
        vec!["alice", "bob", "alice", "bob"],
    )
    .await;
    assert!(
        fwd == 2 && codes.get(&503) == Some(&2),
        "budget: forwarded {fwd}, codes {codes:?}"
    );
}

// ========================================================== main_test

/// A log writer for `gocompat::log::set_output`.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn req(method: &str, host: &str, target: &str, extra: &str) -> Vec<u8> {
    format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

/// main_test.go TestHandler.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handler_basics() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let h = handler(&snap, &jwks, None, &d, None, Duration::ZERO);
    let logs = Capture::default();
    gocompat::log::set_output(Some(Box::new(logs.clone())));
    let (addr, _t) = serve(h.clone()).await;
    // A token is refused, never logged; the challenge names the resource.
    const TOK: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln";
    let r = raw_to(
        addr,
        "POST",
        "gitea.example.com",
        TOK,
        "{}",
        &[("X-Forwarded-Host", "hub.example.com")],
        false,
    )
    .await;
    assert_eq!(r.status, 401);
    assert!(
        r.h("WWW-Authenticate")
            .contains("https://gitea.example.com/.well-known/oauth-protected-resource/mcp"),
        "{:?}",
        r.h("WWW-Authenticate")
    );
    assert!(
        !String::from_utf8_lossy(&logs.0.lock().unwrap()).contains(&TOK[..20]),
        "the token was logged"
    );
    assert!(r.h("Set-Cookie").is_empty(), "a cookie was set");
    let hh: Arc<dyn HttpHandler> = h.clone();
    assert_eq!(
        exchange_from(
            hh.clone(),
            "127.0.0.1:5555",
            &req("POST", "evil.example", "/mcp", "")
        )
        .await,
        404
    );
    assert_eq!(
        exchange_from(
            hh.clone(),
            "127.0.0.1:5555",
            &req(
                "GET",
                "gitea.example.com",
                "/.well-known/oauth-protected-resource/mcp",
                ""
            )
        )
        .await,
        200
    );
    assert_eq!(
        exchange_from(
            hh.clone(),
            "127.0.0.1:5555",
            &req("GET", "x", "/healthz", "")
        )
        .await,
        200
    );
    assert_ne!(
        exchange_from(
            hh.clone(),
            "172.31.250.2:5555",
            &req("GET", "gitea.example.com", "/healthz", "")
        )
        .await,
        200,
        "healthz from the proxy network"
    );
    for target in [
        "/%6Dcp",
        "/.well-known/oauth-protected-resource/%6Dcp",
        "https://gitea.example.com/mcp",
    ] {
        assert_eq!(
            exchange_from(
                hh.clone(),
                "127.0.0.1:5555",
                &req("GET", "gitea.example.com", target, "")
            )
            .await,
            400,
            "{target}"
        );
    }
    gocompat::log::set_output(None);
    // Off and corrupt → 503 for everything; /healthz stays 200 and says
    // why for a refused file only.
    for bad in ["off", "err"] {
        let sn = if bad == "off" {
            Snapshot {
                off: true,
                ..Snapshot::default()
            }
        } else {
            Snapshot {
                err: Some("invalid argument".into()),
                ..Snapshot::default()
            }
        };
        let bsnap = snap_source(sn);
        let h: Arc<dyn HttpHandler> = handler(&bsnap, &jwks, None, &d, None, Duration::ZERO);
        assert_eq!(
            exchange_from(
                h.clone(),
                "127.0.0.1:5555",
                &req("POST", "gitea.example.com", "/mcp", "")
            )
            .await,
            503,
            "{bad}"
        );
        let (mut c, sv) = tokio::io::duplex(1 << 16);
        let opts = gate_server::server_options();
        let t = tokio::spawn(async move {
            gocompat::http::server::serve_conn(
                sv,
                "127.0.0.1:5555".parse().unwrap(),
                "127.0.0.1:8080".parse().unwrap(),
                h,
                &opts,
                gocompat::http::server::Ctx::new(),
            )
            .await;
        });
        c.write_all(&req("GET", "x", "/healthz", "")).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
        t.abort();
        let out = String::from_utf8_lossy(&out).into_owned();
        let body = out.split("\r\n\r\n").nth(1).unwrap_or_default().to_string();
        assert_eq!(status_of(out.as_bytes()), 200, "{bad} healthz");
        assert!(body.starts_with("ok\n"), "{bad}: {body:?}");
        assert_eq!(
            body.contains(gate_server::REFUSING_PREFIX),
            bad == "err",
            "{bad}: {body:?}"
        );
    }
}

/// main_test.go TestBodyReadDeadline (fix round 1, item 6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn body_read_deadline() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let fw: Arc<dyn Forward> = Arc::new(Recording::default());
    let h = handler(&snap, &jwks, Some(fw), &d, None, Duration::from_millis(300));
    let (addr, _t) = serve(h).await;
    let tok = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    c.write_all(
        format!(
            "POST /mcp HTTP/1.1\r\nHost: gitea.example.com\r\nAuthorization: Bearer {tok}\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{{"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let start = std::time::Instant::now();
    let mut buf = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf))
        .await
        .expect("no answer")
        .unwrap();
    assert_eq!(status_of(&buf[..n]), 408);
    assert!(
        start.elapsed() <= Duration::from_secs(3),
        "answered after {:?}",
        start.elapsed()
    );
}

/// main_test.go TestServerTimeouts.
#[test]
fn server_timeouts() {
    let o = gate_server::server_options();
    assert!(o.config.read_header_timeout.is_some_and(|d| !d.is_zero()));
    assert!(o.read_timeout.is_some_and(|d| !d.is_zero()));
    assert!(o.config.idle_timeout.is_some_and(|d| !d.is_zero()));
    assert!(o.max_header_bytes.is_some_and(|n| n > 0));
    // E6: Go's net/http has no cap; the gate's is 8192.
    assert_eq!(o.config.max_conns, Some(gate_server::MAX_CONNS));
}

/// main_test.go TestAllowedCompanionForwarded (Task 3a).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_companion_forwarded() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let fw = Arc::new(Recording::default());
    let f2: Arc<dyn Forward> = fw.clone();
    let (addr, _t) = serve(handler(&snap, &jwks, Some(f2), &d, None, Duration::ZERO)).await;
    let tok = |aud: &str, scope: &str| token(&jwks, "Alice", aud, scope);
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
    let r = post(
        addr,
        "gitea.example.com",
        &tok(GITEA_URL, "mcp:gitea.gitea"),
        body,
    )
    .await;
    assert_eq!(r.status, 299);
    assert_eq!(fw.n.load(Ordering::SeqCst), 1);
    assert_eq!(
        fw.seen.lock().unwrap().clone().unwrap(),
        (
            "alice".to_string(),
            "portcullis-ai-claude".to_string(),
            "gitea".to_string(),
            body.to_string()
        )
    );
    let r = post(addr, "mcp.example.com", &tok(MCP_URL, "mcp:all"), body).await;
    assert_eq!(
        (r.status, fw.n.load(Ordering::SeqCst)),
        (503, 1),
        "aggregate"
    );
    let r = post(
        addr,
        "gitea.example.com",
        &tok("https://grafana.example.com/mcp", "mcp:gitea.gitea"),
        body,
    )
    .await;
    assert_eq!(
        (r.status, fw.n.load(Ordering::SeqCst)),
        (401, 1),
        "wrong audience"
    );
}

// ================================================== gate_aggregate_test

/// gate_aggregate_test.go TestPortcullisThroughGate (G25).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn portcullis_through_gate() {
    let e = Env::new(|_| {}).await;
    let (cs, _) = e
        .connect_to(
            "hub.example.com",
            &e.token("root", HUB_URL, "mcp:portcullis.admin"),
            "",
            None,
        )
        .await
        .unwrap_or_else(|er| panic!("{}", er.text()));
    assert_eq!(tool_names(&cs).await, ["delete_instance", "list_instances"]);
    assert_eq!(
        text(&call(&cs, "list_instances", Some("{}")).await),
        "hub list_instances"
    );
    let (paths, hdrs) = e.hub.seen_mcp();
    for (i, p) in paths.iter().enumerate() {
        let g = |k: &str| String::from_utf8_lossy(hdrs[i].get(k.as_bytes())).into_owned();
        assert!(
            p == "/mcp/admin"
                && g("X-Forwarded-User") == "root"
                && g("X-Portcullis-Ai-Resource") == HUB_URL
                && g("X-Portcullis-Ai-Client") == "portcullis-ai-claude"
                && g("Authorization").is_empty(),
            "Hub request {i}: {p} {:?}",
            hdrs[i]
        );
    }
    let n = paths.len();
    let r = e
        .raw(
            "POST",
            "hub.example.com",
            &e.token_for(
                "root",
                HUB_URL,
                "mcp:portcullis.admin",
                "portcullis-ai-generic",
            ),
            LIST,
            &[],
        )
        .await;
    assert_eq!(r.status, 401, "generic client on admin");
    let r = e
        .raw(
            "POST",
            "hub.example.com",
            &e.token("root", HUB_URL, "mcp:portcullis.people"),
            LIST,
            &[],
        )
        .await;
    assert!(
        r.status == 403 && r.h("WWW-Authenticate").contains("insufficient_scope"),
        "no admin scope: {} {:?}",
        r.status,
        r.h("WWW-Authenticate")
    );
    let r = e
        .raw(
            "POST",
            "hub.example.com",
            &e.token("alice", HUB_URL, "mcp:portcullis.admin"),
            LIST,
            &[],
        )
        .await;
    assert_eq!(r.status, 403, "alice on admin");
    assert_eq!(
        e.hub.seen_mcp().0.len(),
        n,
        "refused requests reached the Hub"
    );
    let (ps, _) = e
        .connect_to(
            "people.example.com",
            &e.token("alice", PEOPLE_URL, "mcp:portcullis.people"),
            "",
            None,
        )
        .await
        .unwrap_or_else(|er| panic!("{}", er.text()));
    assert_eq!(tool_names(&ps).await, ["invite_person", "my_apps"]);
    let (paths, hdrs) = e.hub.seen_mcp();
    let last = hdrs.last().unwrap();
    let g = |k: &str| String::from_utf8_lossy(last.get(k.as_bytes())).into_owned();
    assert!(
        paths.last().unwrap() == "/mcp/people"
            && g("X-Portcullis-Ai-Resource") == PEOPLE_URL
            && g("X-Forwarded-User") == "alice",
        "people: {:?} {last:?}",
        paths.last()
    );
    let (mut hub, mut people) = (0, 0);
    for l in e.lines().await {
        match s(&l, "resource").as_str() {
            HUB_URL => {
                hub += 1;
                if s(&l, "decision") == "allow" {
                    assert_eq!(l["upstream_status"].as_i64(), Some(200), "line {l}");
                }
                if s(&l, "method") == "tools/call" {
                    assert!(
                        s(&l, "tool") == "list_instances" && !s(&l, "args_sha256").is_empty(),
                        "{l}"
                    );
                }
            }
            PEOPLE_URL => people += 1,
            _ => {}
        }
        assert!(
            s(&l, "instance").is_empty() && s(&l, "via") == "direct",
            "line {l}"
        );
    }
    assert!(hub >= 4 && people >= 2, "lines: hub {hub} people {people}");
    // Final review M1: arguments the gate can't canonicalise never reach
    // the Hub: 400, deny:bad_arguments.
    for args in [r#"{"a":{"x":1,"x":2}}"#, r#"{"n":12345678901234567890}"#] {
        let b = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"list_instances","arguments":{args}}}}}"#
        );
        let r = e
            .raw(
                "POST",
                "hub.example.com",
                &e.token("root", HUB_URL, "mcp:portcullis.admin"),
                &b,
                &[],
            )
            .await;
        assert_eq!(r.status, 400, "{args}");
    }
    assert_eq!(
        e.hub.seen_mcp().0.len(),
        paths.len(),
        "non-canonical arguments reached the Hub"
    );
    let bad = e
        .lines()
        .await
        .iter()
        .filter(|l| {
            s(l, "decision") == "deny:bad_arguments"
                && s(l, "resource") == HUB_URL
                && s(l, "tool") == "list_instances"
        })
        .count();
    assert_eq!(bad, 2);
}

/// gate_aggregate_test.go TestPortcullisLimits (G25).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn portcullis_limits() {
    let e = Env::new(|_| {}).await;
    e.republish(|v| v["limits"]["tool_calls_rpm"] = 1.into());
    let (cs, _) = e
        .connect_to(
            "people.example.com",
            &e.token("alice", PEOPLE_URL, "mcp:portcullis.people"),
            "2025-11-25",
            None,
        )
        .await
        .unwrap_or_else(|er| panic!("{}", er.text()));
    call(&cs, "my_apps", Some("{}")).await;
    assert!(
        call_res(&cs, "my_apps", Some("{}")).await.is_err(),
        "second tools/call allowed"
    );
    let limited = e.lines().await.iter().any(|l| {
        s(l, "resource") == PEOPLE_URL
            && s(l, "decision") == "rate_limited"
            && s(l, "tool") == "my_apps"
    });
    assert!(limited, "no rate_limited line");
}

/// gate_aggregate_test.go TestAggregateThroughGate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aggregate_through_gate() {
    let e = Env::new(|_| {}).await;
    let (cs, _) = e
        .connect_to(
            "mcp.example.com",
            &e.token("alice", MCP_URL, "mcp:all"),
            "",
            None,
        )
        .await
        .unwrap_or_else(|er| panic!("{}", er.text()));
    assert_eq!(
        tool_names(&cs).await,
        [
            "gitea__delete_repo",
            "gitea__list_issues",
            "portcullis__my_apps"
        ]
    );
    let r = call(
        &cs,
        "gitea__list_issues",
        Some(&format!(r#"{{"q":"{ARG_MARKER}"}}"#)),
    )
    .await;
    assert_eq!(text(&r), "ok list_issues");
    let r = call(&cs, "portcullis__my_apps", Some("{}")).await;
    assert_eq!(text(&r), "hub my_apps");
    for p in e.hub.seen_mcp().0 {
        assert_eq!(p, "/mcp/people", "the aggregate asked {p}");
    }
    let (mut companion, mut people) = (false, false);
    let lines = e.lines().await;
    for l in &lines {
        if s(l, "method") == "tools/call" && s(l, "resource") == GITEA_URL {
            companion = s(l, "via") == "aggregate"
                && s(l, "tool") == "list_issues"
                && s(l, "instance") == "gitea"
                && s(l, "decision") == "allow";
        }
        if s(l, "method") == "tools/call" && s(l, "resource") == PEOPLE_URL {
            people = s(l, "via") == "aggregate" && s(l, "tool") == "my_apps";
        }
    }
    assert!(
        companion && people,
        "lines: companion {companion} people {people}: {lines:?}"
    );
    let r = e
        .raw(
            "POST",
            "mcp.example.com",
            &e.token("alice", GITEA_URL, "mcp:gitea.gitea"),
            LIST,
            &[],
        )
        .await;
    assert_eq!(r.status, 401, "companion token on the aggregate");
    let r = e
        .raw(
            "POST",
            "gitea.example.com",
            &e.token("alice", MCP_URL, "mcp:all"),
            LIST,
            &[],
        )
        .await;
    assert_eq!(r.status, 401, "aggregate token on gitea");
}

/// gate_aggregate_test.go TestConfirmationIDLogged (§15.8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirmation_id_logged() {
    let e = Env::new(|_| {}).await;
    let cs = e.connect("alice").await;
    call(&cs, "delete_repo", Some(r#"{"repo":"x"}"#)).await;
    e.hub.st.lock().unwrap().approved = true;
    let r = call(&cs, "delete_repo", Some(r#"{"repo":"x"}"#)).await;
    assert_eq!(text(&r), "ok delete_repo");
    let mut with = 0;
    for l in e.lines().await {
        let Some(id) = l.get("confirmation_id") else {
            continue;
        };
        with += 1;
        assert!(
            id == CONFIRM_ID && s(&l, "decision") == "allow" && s(&l, "tool") == "delete_repo",
            "line {l}"
        );
    }
    assert_eq!(with, 1);
}

// ======================================================= Task 19 pins

/// A forwarder that panics (E1's handler panic).
struct Panicking;

impl Forward for Panicking {
    fn serve<'a, 'c: 'a>(
        &'a self,
        _req: &'a Request,
        body: &'a mut Body<'c>,
        _d: &'a Admitted,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let _ = read_all(body).await;
            panic!("test: the forwarder panics");
        })
    }
}

/// E1: a handler panic answers 500 `internal error` (Connection: close)
/// and the reserved slot of the tools/call is filled `deny:internal`;
/// the next request is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handler_panic_500_e1() {
    mcp_gate::supervise::install_panic_hook();
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let fw: Arc<dyn Forward> = Arc::new(Panicking);
    let (addr, _t) = serve(handler(&snap, &jwks, Some(fw), &d, None, Duration::ZERO)).await;
    let tok = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
    let r = post(addr, "gitea.example.com", &tok, CALL).await;
    assert_eq!(r.status, 500);
    assert_eq!(r.body, "internal error\n");
    let r = post(addr, "gitea.example.com", &tok, LIST).await;
    assert_eq!(r.status, 500, "a list panics too, the server still answers");
    assert!(d.log.flush(Duration::from_secs(5)).await);
    let lines = read_lines(&d.path);
    let calls: Vec<String> = lines
        .iter()
        .filter(|l| s(l, "method") == "tools/call")
        .map(|l| s(l, "decision"))
        .collect();
    assert_eq!(calls, ["deny:internal"], "{lines:?}");
}

/// E1: a poisoned shared mutex → every MCP request 503, the metadata
/// documents and /healthz still answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poisoned_mutex_503_except_meta() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let fw = Arc::new(Recording::default());
    let f2: Arc<dyn Forward> = fw.clone();
    let h = handler(&snap, &jwks, Some(f2), &d, None, Duration::ZERO);
    let (addr, _t) = serve(h.clone()).await;
    let tok = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
    assert_eq!(
        post(addr, "gitea.example.com", &tok, LIST).await.status,
        299
    );
    d.act.poison_for_tests();
    assert!(d.act.poisoned());
    for body in [LIST, CALL, NOTIFY] {
        let r = post(addr, "gitea.example.com", &tok, body).await;
        assert_eq!(r.status, 503, "{body}");
        assert!(
            r.body.contains("the gate hit an internal error"),
            "{:?}",
            r.body
        );
    }
    assert_eq!(fw.n.load(Ordering::SeqCst), 1, "forwarded while poisoned");
    let hh: Arc<dyn HttpHandler> = h;
    assert_eq!(
        exchange_from(
            hh.clone(),
            "127.0.0.1:5555",
            &req(
                "GET",
                "gitea.example.com",
                "/.well-known/oauth-protected-resource/mcp",
                ""
            )
        )
        .await,
        200
    );
    assert_eq!(
        exchange_from(hh, "127.0.0.1:5555", &req("GET", "x", "/healthz", "")).await,
        200
    );
}

/// Task 19 `pipeline_order_vectors`: a request that fails several
/// stages gets the first stage's answer (main.go's order: target →
/// healthz → meta → check → in-flight → body → protocol → parseCall →
/// reserve → limits → dispatch).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipeline_order_vectors() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let fw = Arc::new(Recording::default());
    let f2: Arc<dyn Forward> = fw.clone();
    let inf = InFlight::with(1, limits::inflight::POOL_BYTES, Duration::from_millis(50));
    let h = handler(&snap, &jwks, Some(f2), &d, Some(inf), Duration::ZERO);
    let hh: Arc<dyn HttpHandler> = h.clone();
    let (addr, _t) = serve(h).await;
    let good = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
    // 1 target before check: an escaped path with no token → 400, not 401.
    assert_eq!(
        exchange_from(
            hh.clone(),
            "127.0.0.1:1",
            &req("POST", "gitea.example.com", "/%6Dcp", "")
        )
        .await,
        400
    );
    // 3 meta before check: no token needed.
    assert_eq!(
        exchange_from(
            hh.clone(),
            "127.0.0.1:1",
            &req(
                "GET",
                "evil.example",
                "/.well-known/oauth-protected-resource/mcp",
                ""
            )
        )
        .await,
        404
    );
    // 4 check before the body: a bad token with a broken, oversized body
    // → 401, never 413 / 400.
    let big = "x".repeat(9 << 20);
    assert_eq!(
        exchange(hh.clone(), post_bytes("gitea.example.com", "nope", &big)).await,
        401
    );
    // 6 body before protocol / parse: 9 MiB of broken JSON → 413.
    assert_eq!(
        exchange(hh.clone(), post_bytes("gitea.example.com", &good, &big)).await,
        413
    );
    // 8 parseCall: duplicate params keys → 400 (-32600), before the
    // limits and the forwarder.
    let r = post(
        addr,
        "gitea.example.com",
        &good,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"}}"#,
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(fw.n.load(Ordering::SeqCst), 0);
    // 9 reserve before 10 limits: unloggable → 503 although allowed.
    d.act.set_healthy(Some(Arc::new(|| false)));
    assert_eq!(
        post(addr, "gitea.example.com", &good, CALL).await.status,
        503
    );
    d.act.set_healthy(None);
    assert_eq!(
        post(addr, "gitea.example.com", &good, CALL).await.status,
        299
    );
    assert_eq!(fw.n.load(Ordering::SeqCst), 1);
    assert!(d.log.flush(Duration::from_secs(5)).await);
    let ds: Vec<String> = read_lines(&d.path)
        .iter()
        .map(|l| s(l, "decision"))
        .collect();
    for want in [
        "deny:bad_token",
        "deny:too_large",
        "deny:protocol",
        "deny:unloggable",
        "allow",
    ] {
        assert!(
            ds.iter().any(|d| d.starts_with(want)),
            "no {want} line in {ds:?}"
        );
    }
}

/// I3 / m3: the in-flight admission is keyed by the same person as the
/// line's user (lowercased): "Alice" and "alice" share one cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn inflight_person_key_is_line_user() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let fw = Arc::new(Blocking {
        entered: AtomicI64::new(0),
        release: tokio::sync::Notify::new(),
        open: AtomicBool::new(false),
    });
    let f2: Arc<dyn Forward> = fw.clone();
    let inf = InFlight::with(1, limits::inflight::POOL_BYTES, Duration::from_millis(50));
    let (addr, _t) = serve(handler(
        &snap,
        &jwks,
        Some(f2),
        &d,
        Some(inf.clone()),
        Duration::ZERO,
    ))
    .await;
    let t1 = token(&jwks, "Alice", GITEA_URL, "mcp:gitea.gitea");
    let first =
        tokio::spawn(async move { post(addr, "gitea.example.com", &t1, LIST).await.status });
    assert!(support::eventually(5, || fw.entered.load(Ordering::SeqCst) == 1).await);
    assert_eq!(inf.people().keys().cloned().collect::<Vec<_>>(), ["alice"]);
    // M1: the pool's share is the same key (the body's charge, held
    // while the call is forwarded).
    assert!(inf.pool().share_of("alice") > 0, "no pool share for alice");
    assert_eq!(inf.pool().share_of("Alice"), 0);
    let t2 = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
    assert_eq!(post(addr, "gitea.example.com", &t2, LIST).await.status, 429);
    fw.open.store(true, Ordering::SeqCst);
    fw.release.notify_waiters();
    assert_eq!(first.await.unwrap(), 200);
    assert!(d.log.flush(Duration::from_secs(5)).await);
    for l in read_lines(&d.path) {
        assert_eq!(s(&l, "user"), "alice", "{l}");
    }
}

/// M1 (Task 19 review): an aggregate People call of "Alice" holds its
/// in-flight slot and its pool share as "alice" (the line's user), and
/// the Hub's people session (whose answers the pool charges as its
/// person's) is alice's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inflight_person_key_aggregate_people() {
    let e = Env::new(|_| {}).await;
    let (cs, _) = e
        .connect_to(
            "mcp.example.com",
            &e.token("Alice", MCP_URL, "mcp:all"),
            "",
            None,
        )
        .await
        .unwrap_or_else(|er| panic!("{}", er.text()));
    e.hub.st.lock().unwrap().hold_calls = true;
    let cs = Arc::new(cs);
    let c2 = cs.clone();
    let t = tokio::spawn(async move { call(&c2, "portcullis__my_apps", Some("{}")).await });
    assert!(support::eventually(5, || e.hub.st.lock().unwrap().held == 1).await);
    let inf = e.gate.handler.deps().inflight.clone().unwrap();
    assert_eq!(inf.people().keys().cloned().collect::<Vec<_>>(), ["alice"]);
    assert!(inf.pool().share_of("alice") > 0, "no pool share for alice");
    assert_eq!(inf.pool().share_of("Alice"), 0);
    for h in e.hub.seen_mcp().1 {
        assert_eq!(h.get(b"X-Forwarded-User"), b"alice");
    }
    e.hub.st.lock().unwrap().hold_calls = false;
    assert_eq!(text(&t.await.unwrap()), "hub my_apps");
    for l in e.lines().await {
        assert_eq!(s(&l, "user"), "alice", "{l}");
    }
}

/// I1 (Task 19 review, deny-side, PORTING): a request with a body is
/// admitted and charged whatever its method (Go: POSTs only). Sends
/// `method` with an 8 MiB Content-Length and the first KiB, then reads
/// the pool while the gate reads the rest.
async fn body_held(
    addr: std::net::SocketAddr,
    method: &str,
    tok: &str,
) -> (tokio::net::TcpStream, Vec<u8>) {
    let n: usize = 8 << 20;
    let head = format!(
        "{method} /mcp HTTP/1.1\r\nHost: gitea.example.com\r\nAuthorization: Bearer {tok}\r\nMcp-Protocol-Version: 2025-11-25\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
    );
    let mut body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{"x":"{}"}}}}"#,
        "a".repeat(n - 70)
    )
    .into_bytes();
    body.resize(n, b' ');
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    c.write_all(head.as_bytes()).await.unwrap();
    c.write_all(&body[..1024]).await.unwrap();
    (c, body.split_off(1024))
}

async fn answer_of(mut c: tokio::net::TcpStream, rest: Vec<u8>) -> String {
    let (mut rd, mut wr) = c.split();
    let w = async move {
        let _ = wr.write_all(&rest).await;
    };
    let mut out = Vec::new();
    let r = async {
        let _ = tokio::time::timeout(Duration::from_secs(20), rd.read_to_end(&mut out)).await;
    };
    tokio::join!(w, r);
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn any_body_admitted_and_charged() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let fw = Arc::new(Blocking {
        entered: AtomicI64::new(0),
        release: tokio::sync::Notify::new(),
        open: AtomicBool::new(false),
    });
    let f2: Arc<dyn Forward> = fw.clone();
    let inf = InFlight::new();
    let (addr, _t) = serve(handler(
        &snap,
        &jwks,
        Some(f2),
        &d,
        Some(inf.clone()),
        Duration::ZERO,
    ))
    .await;
    let tok = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
    let want = limits::inflight::charge(8 << 20);
    let pin = common::load_obj("accepted/server_i1_any_body_charged.json");
    let case = &pin["cases"][0];
    let methods: Vec<&str> = case["methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    assert_eq!(methods, ["PUT", "GET", "DELETE"]);
    let status = case["rust"]["status"].as_u64().unwrap();
    for (i, m) in methods.into_iter().enumerate() {
        let (mut c, rest) = body_held(addr, m, &tok).await;
        // Charged before the rest of the body is read.
        assert!(
            support::eventually(5, || inf.pool().share_of("alice") == want).await,
            "{m}: the body is read outside the pool (share {})",
            inf.pool().share_of("alice")
        );
        c.write_all(&rest).await.unwrap();
        // ... and for the forwarded request's life (a GET's stream).
        assert!(
            support::eventually(10, || fw.entered.load(Ordering::SeqCst) == i as i64 + 1).await
        );
        assert_eq!(inf.pool().share_of("alice"), want, "{m}: released early");
        fw.open.store(true, Ordering::SeqCst);
        fw.release.notify_waiters();
        let a = answer_of(c, Vec::new()).await;
        assert!(a.starts_with(&format!("HTTP/1.1 {status} ")), "{m}: {a}");
        fw.open.store(false, Ordering::SeqCst);
        assert!(
            support::eventually(5, || inf.pool().share_of("alice") == 0).await,
            "{m}: the charge was kept"
        );
    }
}

/// I1: with the pool full (bob's 8 MiB POST held in the forwarder), a GET
/// with an 8 MiB body (a stream it would open) waits the 100 ms, then is
/// refused 503 `deny:busy` before its body is read; nothing forwarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn body_get_refused_when_pool_full() {
    let jwks = Jwks::start().await;
    let snap = snap_source(vector());
    let d = deps_with(&snap, accesslog::Options::default()).await;
    let fw = Arc::new(Blocking {
        entered: AtomicI64::new(0),
        release: tokio::sync::Notify::new(),
        open: AtomicBool::new(false),
    });
    let f2: Arc<dyn Forward> = fw.clone();
    let want = limits::inflight::charge(8 << 20);
    let inf = InFlight::with(6, want + (1 << 20), Duration::from_millis(100));
    let (addr, _t) = serve(handler(
        &snap,
        &jwks,
        Some(f2),
        &d,
        Some(inf.clone()),
        Duration::ZERO,
    ))
    .await;
    let bob = token(&jwks, "bob", GITEA_URL, "mcp:gitea.gitea");
    let (mut c, rest) = body_held(addr, "POST", &bob).await;
    c.write_all(&rest).await.unwrap();
    assert!(support::eventually(10, || fw.entered.load(Ordering::SeqCst) == 1).await);
    let alice = token(&jwks, "alice", GITEA_URL, "mcp:gitea.gitea");
    let pin = common::load_obj("accepted/server_i1_any_body_charged.json");
    let r = &pin["cases"][1]["rust"];
    let (c2, rest2) = body_held(addr, "GET", &alice).await;
    let a = answer_of(c2, rest2).await;
    let status = r["status"].as_u64().unwrap();
    assert!(a.starts_with(&format!("HTTP/1.1 {status} ")), "{a}");
    assert!(a.ends_with(r["body"].as_str().unwrap()), "{a}");
    assert_eq!(fw.entered.load(Ordering::SeqCst), 1, "forwarded");
    assert_eq!(inf.pool().share_of("alice"), 0);
    fw.open.store(true, Ordering::SeqCst);
    fw.release.notify_waiters();
    let _ = answer_of(c, Vec::new()).await;
    assert!(d.log.flush(Duration::from_secs(5)).await);
    let ds: Vec<(String, String)> = read_lines(&d.path)
        .iter()
        .map(|l| (s(l, "user"), s(l, "decision")))
        .collect();
    let dec = r["decision"].as_str().unwrap().to_string();
    assert!(ds.contains(&("alice".to_string(), dec)), "{ds:?}");
}

/// `Reply` is in scope for the forwarders above.
#[allow(dead_code)]
fn _reply(r: Reply) -> Reply {
    r
}
