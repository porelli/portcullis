#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

//! Task 19 fix round 1 (C1 / C2 / M3): what SIGTERM stops, through the
//! gate's real handler and `server::shutdown` (main ruling 2026-12-27,
//! user to confirm; PORTING "SIGTERM"). Go's main returns as soon as
//! `srv.Shutdown` starts; Rust drains instead, and:
//!
//! - C1: no connection starts a request after the signal: a keep-alive
//!   connection's next request is never answered and the connection
//!   closes; nothing reaches the companion;
//! - C2 pin 1 (`sigterm_mint_wait_never_forwarded`): a call waiting on a
//!   mint is cancelled on Go's cancel path (`deny:mint_pending`), the
//!   companion receives nothing;
//! - C2 pin 2 (`sigterm_forwarded_call_answered_and_logged`): a call
//!   already forwarded gets its answer and its line within the drain.

mod common;
mod gate_env;
mod support;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use gocompat::http::client as goclient;
use mcp_gate::mcpsdk::streamable_client::{BoxFuture, RoundTrip, RtError, RtResponse};

use gate_env::*;

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}"#;
const CALL: &str = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_issues","arguments":{}}}"#;

/// The pin's case `i`: each tools/call line's decision, as an outcome
/// set per line (D3).
fn pinned(i: usize) -> Vec<Vec<String>> {
    let pin = common::load_obj("accepted/server_sigterm_drain.json");
    pin["cases"][i]["rust"]["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|set| {
            set.as_array()
                .unwrap()
                .iter()
                .map(|d| d.as_str().unwrap().to_string())
                .collect()
        })
        .collect()
}

/// The lines' tools/call decisions, each in its pinned outcome set.
fn assert_pinned(lines: &[Value], i: usize) {
    let got = decisions(lines, "tools/call");
    let want = pinned(i);
    assert_eq!(got.len(), want.len(), "{lines:?}");
    for (g, w) in got.iter().zip(&want) {
        assert!(w.contains(g), "{g} not in {w:?}: {lines:?}");
    }
}

fn decisions(lines: &[Value], method: &str) -> Vec<String> {
    lines
        .iter()
        .filter(|l| l["method"] == method)
        .map(|l| l["decision"].as_str().unwrap_or_default().to_string())
        .collect()
}

async fn eventually(secs: u64, f: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(Instant::now() < end, "never happened");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Everything until the peer closes (EOF or a reset), at most 5 s.
async fn read_until_closed(c: &mut tokio::net::TcpStream) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match c.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await
    .is_ok();
    (out, closed)
}

/// A keep-alive connection to the gate with one answered request
/// (/healthz from loopback: `ok\n`, Content-Length framed).
async fn kept_alive(e: &Env) -> tokio::net::TcpStream {
    let mut c = tokio::net::TcpStream::connect(e.addr).await.unwrap();
    c.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while !out.ends_with(b"\r\n\r\nok\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "closed: {}", String::from_utf8_lossy(&out));
        out.extend_from_slice(&buf[..n]);
    }
    let head = String::from_utf8_lossy(&out);
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(!head.contains("Connection: close"), "{head}");
    c
}

/// `post_bytes` without its `Connection: close`.
fn post_keep_alive(host: &str, tok: &str, body: &str) -> Vec<u8> {
    let b = post_bytes(host, tok, body);
    let s = String::from_utf8(b).unwrap();
    s.replacen("Connection: close\r\n", "", 1).into_bytes()
}

/// C1 + M3 (keep-alive): after SIGTERM a kept-alive connection's next
/// request (initialize, tools/call) is never answered, the connection
/// closes, nothing reaches the companion and no line is written for it;
/// the person's SDK session (its standalone GET stream open) can't call
/// either, and the drain doesn't wait on that stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_keep_alive_starts_nothing() {
    let mut e = Env::new(|_| {}).await;
    let alice = e.connect("alice").await;
    let r = call(&alice, "list_issues", None).await;
    assert_eq!(text(&r), "ok list_issues");
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let before = e.comp.rec.headers.lock().unwrap().len();
    let mut c1 = kept_alive(&e).await;
    let mut c2 = kept_alive(&e).await;
    let t = Instant::now();
    let sd = e.sigterm();
    eventually(5, || e.gate.drain.stopping()).await;
    let _ = c1
        .write_all(&post_keep_alive("gitea.example.com", &tok, INIT))
        .await;
    let _ = c2
        .write_all(&post_keep_alive("gitea.example.com", &tok, CALL))
        .await;
    for c in [&mut c1, &mut c2] {
        let (out, closed) = read_until_closed(c).await;
        assert!(
            out.is_empty(),
            "answered: {}",
            String::from_utf8_lossy(&out)
        );
        assert!(closed, "the connection stayed open");
    }
    let r = call_res(&alice, "list_issues", None).await;
    assert!(
        r.as_ref().map_or(true, |r| r.is_error),
        "a call after SIGTERM succeeded"
    );
    sd.await.unwrap();
    assert!(t.elapsed() < Duration::from_secs(5), "the drain waited");
    assert_eq!(
        e.comp.rec.headers.lock().unwrap().len(),
        before,
        "the companion got a request after SIGTERM"
    );
    assert_eq!(e.calls(), ["list_issues"]);
    let lines = read_lines(&e.log_path);
    // The warm-up call's line; none for the requests after the signal.
    assert_eq!(decisions(&lines, "tools/call"), ["allow"], "{lines:?}");
    assert!(pinned(0).is_empty());
}

/// C2 pin 1: bob has no credential; the Hub takes the mint but never
/// publishes the entry, so his call waits on the mint (8 s). SIGTERM
/// cancels it on Go's cancel path: `deny:mint_pending` (Go's decision
/// for a call cancelled in the wait, bridge_confirm.rs
/// mint_cancelled_by_person_is_mint_pending), long before the wait would
/// end, and the companion receives nothing of bob's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_mint_wait_never_forwarded() {
    let mut e = Env::with_hooks(
        |_| {},
        |h| {
            h.mint_wait = Duration::from_secs(8);
        },
    )
    .await;
    e.hub.st.lock().unwrap().hold_publish = true;
    let bob = Arc::new(e.connect("bob").await);
    let b2 = bob.clone();
    let pending = tokio::spawn(async move { call_res(&b2, "list_issues", None).await });
    eventually(5, || e.hub.st.lock().unwrap().mints.len() == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t = Instant::now();
    e.sigterm().await.unwrap();
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "the drain waited for the mint"
    );
    let r = tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .expect("the call never ended")
        .unwrap();
    assert!(
        r.as_ref().map_or(true, |r| r.is_error),
        "the call succeeded"
    );
    assert!(
        e.comp.rec.methods_of(support::BOB_TOKEN).is_empty(),
        "bob's call reached the companion"
    );
    assert!(e.calls().is_empty());
    assert_pinned(&read_lines(&e.log_path), 1);
}

/// The companions' transport with every tools/call's answer held (after
/// the companion answered it) until released.
struct HoldAnswers {
    inner: Arc<dyn RoundTrip>,
    held: Arc<AtomicUsize>,
    open: Arc<AtomicBool>,
}

impl RoundTrip for HoldAnswers {
    fn round_trip(
        &self,
        method: &'static str,
        req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        let is_call = matches!(&req.body, goclient::Body::InMemory(b)
            if b.windows(10).any(|w| w == b"tools/call"));
        let fut = self.inner.round_trip(method, req, deadline);
        let (held, open) = (self.held.clone(), self.open.clone());
        Box::pin(async move {
            let r = fut.await;
            if is_call {
                held.fetch_add(1, Ordering::SeqCst);
                while !open.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            r
        })
    }
}

/// C2 pin 2 + M3 (in flight): a call forwarded before SIGTERM (the
/// companion has answered it, the answer still on its way) gets its
/// answer and its `allow` line; the drain waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_forwarded_call_answered_and_logged() {
    let held = Arc::new(AtomicUsize::new(0));
    let open = Arc::new(AtomicBool::new(false));
    let routes = support::Routes::new();
    let (h2, o2, r2) = (held.clone(), open.clone(), routes.clone());
    let mut e = Env::with_hooks(
        |_| {},
        move |h| {
            h.base = Some(Arc::new(HoldAnswers {
                inner: r2,
                held: h2,
                open: o2,
            }));
        },
    )
    .await;
    routes.add(support::GITEA_UP, e.comp.port);
    let alice = Arc::new(e.connect("alice").await);
    let a2 = alice.clone();
    let pending = tokio::spawn(async move { call_res(&a2, "list_issues", None).await });
    eventually(5, || held.load(Ordering::SeqCst) == 1).await;
    assert_eq!(e.calls(), ["list_issues"]);
    let sd = e.sigterm();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!sd.is_finished(), "the drain didn't wait for the call");
    open.store(true, Ordering::SeqCst);
    let r = tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .expect("no answer")
        .unwrap()
        .unwrap_or_else(|e| panic!("call: {}", e.text()));
    assert_eq!(text(&r), "ok list_issues");
    tokio::time::timeout(Duration::from_secs(5), sd)
        .await
        .expect("the drain never ended")
        .unwrap();
    assert_pinned(&read_lines(&e.log_path), 2);
    assert_eq!(e.calls(), ["list_issues"]);
}
