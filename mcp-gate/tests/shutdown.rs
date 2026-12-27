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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;
use zeroize::Zeroizing;

use gocompat::http::client as goclient;
use mcp_gate::mcpsdk::streamable_client::{
    BoxFuture, Budget, Lease, RoundTrip, RtBody, RtError, RtResponse,
};
use mcp_gate::server::Hooks;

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

// ------------------------------------------- fix round 2: I-A, I-B, I-C

/// The companions' transport under the drain: answers of one JSON-RPC
/// method held (after the companion answered) while `hold` names it, and
/// every GET's body ended once `cut` is set (the companion's standalone
/// stream ends).
#[derive(Default)]
struct TapSt {
    hold: Option<&'static str>,
    held: usize,
    cut: bool,
}

struct Tap {
    inner: Arc<dyn RoundTrip>,
    st: Arc<Mutex<TapSt>>,
}

fn rpc_of(b: &[u8]) -> String {
    serde_json::from_slice::<Value>(b)
        .ok()
        .and_then(|v| v["method"].as_str().map(str::to_string))
        .unwrap_or_default()
}

impl RoundTrip for Tap {
    fn round_trip(
        &self,
        method: &'static str,
        req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        let rpc = match &req.body {
            goclient::Body::InMemory(b) => rpc_of(b),
            _ => String::new(),
        };
        // The standalone stream: 2025-11-25's GET, 2026-07-28's listen.
        let get = req.method == "GET" || rpc == "subscriptions/listen";
        let fut = self.inner.round_trip(method, req, deadline);
        let st = self.st.clone();
        Box::pin(async move {
            let mut r = fut.await;
            let hold = {
                let mut s = st.lock().unwrap();
                let h = !rpc.is_empty() && s.hold == Some(rpc.as_str());
                if h {
                    s.held += 1;
                }
                h
            };
            while hold && st.lock().unwrap().hold.is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if get {
                if let Ok(resp) = r.as_mut() {
                    let inner = std::mem::replace(&mut resp.body, Box::new(Ended));
                    resp.body = Box::new(CutBody {
                        inner,
                        st: st.clone(),
                    });
                }
            }
            r
        })
    }
}

struct Ended;

impl RtBody for Ended {
    fn next_chunk(
        &mut self,
        _: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, goclient::ClientError>> {
        Box::pin(async { Ok(None) })
    }
}

struct CutBody {
    inner: Box<dyn RtBody>,
    st: Arc<Mutex<TapSt>>,
}

impl RtBody for CutBody {
    fn next_chunk(
        &mut self,
        deadline: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, goclient::ClientError>> {
        Box::pin(async move {
            let st = self.st.clone();
            let cut = async move {
                while !st.lock().unwrap().cut {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::select! {
                r = self.inner.next_chunk(deadline) => r,
                () = cut => Ok(None),
            }
        })
    }

    fn take_lease(&mut self) -> Option<Lease> {
        self.inner.take_lease()
    }

    fn set_budget(&mut self, budget: Option<Budget>) {
        self.inner.set_budget(budget);
    }
}

/// The upstream versions gitea's companion is spoken to in (the
/// resource's `protocol`), with each one's first connect request.
const UPSTREAMS: [(&str, &str); 2] = [
    ("2025-11-25", "initialize"),
    ("2026-07-28", "server/discover"),
];

/// An env whose companions are reached through a [`Tap`], gitea spoken
/// to in `up`.
async fn tap_env(up: &'static str, tweak: impl FnOnce(&mut Hooks)) -> (Env, Arc<Mutex<TapSt>>) {
    let st = Arc::new(Mutex::new(TapSt::default()));
    let routes = support::Routes::new();
    let (s2, r2) = (st.clone(), routes.clone());
    let e = Env::with_hooks(
        move |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!([up]),
        move |h| {
            h.base = Some(Arc::new(Tap { inner: r2, st: s2 }));
            tweak(h);
        },
    )
    .await;
    routes.add(support::GITEA_UP, e.comp.port);
    (e, st)
}

/// Where the companion's and the Hub's records stand.
#[derive(Clone, Copy)]
struct Mark {
    http: usize,
    rpc: usize,
    hub: usize,
    mints: usize,
}

fn mark(e: &Env) -> Mark {
    let http = e.comp.rec.headers.lock().unwrap().len();
    let rpc = e.comp.rec.methods.lock().unwrap().len();
    let s = e.hub.st.lock().unwrap();
    Mark {
        http,
        rpc,
        hub: s.mcp_reqs.len(),
        mints: s.mints.len(),
    }
}

/// What reached the companion since `m`: HTTP methods, JSON-RPC methods.
fn comp_since(e: &Env, m: Mark) -> (Vec<String>, Vec<String>) {
    let http = e.comp.rec.headers.lock().unwrap()[m.http..]
        .iter()
        .map(|(m, _)| m.clone())
        .collect();
    let rpc = e.comp.rec.methods.lock().unwrap()[m.rpc..].to_vec();
    (http, rpc)
}

/// What reached the Hub's /mcp endpoints since `m`.
fn hub_since(e: &Env, m: Mark) -> Vec<(String, String, String)> {
    e.hub.st.lock().unwrap().mcp_reqs[m.hub..].to_vec()
}

/// Until the Hub's request count holds still for 300 ms (at most 5 s).
async fn settle_hub(e: &Env) {
    let n = || e.hub.st.lock().unwrap().mcp_reqs.len();
    let end = Instant::now() + Duration::from_secs(5);
    let mut last = n();
    loop {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let now = n();
        if now == last {
            return;
        }
        assert!(Instant::now() < end, "the Hub's requests never settled");
        last = now;
    }
}

async fn sigterm_now(e: &mut Env) -> tokio::task::JoinHandle<()> {
    let sd = e.sigterm();
    eventually(5, || e.gate.drain.stopping()).await;
    sd
}

async fn drained(sd: tokio::task::JoinHandle<()>, secs: u64) {
    tokio::time::timeout(Duration::from_secs(secs), sd)
        .await
        .expect("the drain never ended")
        .unwrap();
}

/// I-B (a), a sent claim: alice's first call connects the link; its
/// `initialize` is sent before SIGTERM (the companion's answer held), the
/// rest of the connect and the `tools/call` come after it. Neither is
/// sent (Go: the process has ended), the call ends, the drain doesn't
/// wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_connect_started_never_calls() {
    for (up, first) in UPSTREAMS {
        let (mut e, tap) = tap_env(up, |_| {}).await;
        let alice = Arc::new(e.connect("alice").await);
        tap.lock().unwrap().hold = Some(first);
        let a2 = alice.clone();
        let pending = tokio::spawn(async move { call_res(&a2, "list_issues", None).await });
        eventually(5, || tap.lock().unwrap().held == 1).await;
        let m = mark(&e);
        let sd = sigterm_now(&mut e).await;
        tap.lock().unwrap().hold = None;
        let r = tokio::time::timeout(Duration::from_secs(5), pending)
            .await
            .expect("the call never ended")
            .unwrap();
        assert!(
            r.as_ref().map_or(true, |r| r.is_error),
            "{up}: the call succeeded"
        );
        drained(sd, 5).await;
        let (http, rpc) = comp_since(&e, m);
        assert!(
            rpc.is_empty(),
            "{up}: sent after SIGTERM: {rpc:?} ({http:?})"
        );
        assert!(http.is_empty(), "{up}: {http:?}");
        assert!(e.calls().is_empty());
        assert_pinned(&read_lines(&e.log_path), 3);
    }
}

/// I-C: bob's first call mints and connects; its `initialize` is sent
/// before SIGTERM (the answer held), and then his credential leaves the
/// file. The connect's next request after SIGTERM would need a new mint:
/// no Hub request is made (one mint in all), nothing more reaches the
/// companion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_starts_no_mint() {
    for (up, first) in UPSTREAMS {
        let (mut e, tap) = tap_env(up, |_| {}).await;
        let bob = Arc::new(e.connect("bob").await);
        tap.lock().unwrap().hold = Some(first);
        let b2 = bob.clone();
        let pending = tokio::spawn(async move { call_res(&b2, "list_issues", None).await });
        eventually(5, || tap.lock().unwrap().held == 1).await;
        assert_eq!(e.hub.st.lock().unwrap().mints.len(), 1, "{up}");
        // The minted credential is gone from the file.
        e.republish(move |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!([up]));
        let m = mark(&e);
        let sd = sigterm_now(&mut e).await;
        tap.lock().unwrap().hold = None;
        let r = tokio::time::timeout(Duration::from_secs(5), pending)
            .await
            .expect("the call never ended")
            .unwrap();
        assert!(
            r.as_ref().map_or(true, |r| r.is_error),
            "{up}: the call succeeded"
        );
        drained(sd, 5).await;
        assert_eq!(
            e.hub.st.lock().unwrap().mints.len(),
            m.mints,
            "{up}: a mint after SIGTERM"
        );
        let (http, rpc) = comp_since(&e, m);
        assert!(
            rpc.is_empty(),
            "{up}: sent after SIGTERM: {rpc:?} ({http:?})"
        );
        assert!(http.is_empty(), "{up}: {http:?}");
        assert!(e.calls().is_empty());
    }
}

/// A raw 2025-11-25 session on `host`: its id.
async fn raw_session(e: &Env, host: &str, tok: &str) -> String {
    let r = raw_to(e.addr, "POST", host, tok, INIT, &[], true).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let sid = r.h("Mcp-Session-Id");
    assert!(!sid.is_empty());
    let r = raw_to(
        e.addr,
        "POST",
        host,
        tok,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        &[("Mcp-Session-Id", &sid)],
        true,
    )
    .await;
    assert_eq!(r.status, 202, "{}", r.body);
    sid
}

/// I-B (a), a claimless request: alice's call is forwarded before SIGTERM
/// (its answer held); then she goes away. The gate's client would tell
/// the companion (`notifications/cancelled`, a request without a claim):
/// nothing reaches it after SIGTERM.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_notification_never_sent() {
    for (up, _) in UPSTREAMS {
        notification_never_sent(up).await;
    }
}

async fn notification_never_sent(up: &'static str) {
    let (mut e, tap) = tap_env(up, |_| {}).await;
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let sid = raw_session(&e, "gitea.example.com", &tok).await;
    tap.lock().unwrap().hold = Some("tools/call");
    let mut c = tokio::net::TcpStream::connect(e.addr).await.unwrap();
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: gitea.example.com\r\nAuthorization: Bearer {tok}\r\nMcp-Protocol-Version: 2025-11-25\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n\r\n",
        CALL.len()
    );
    c.write_all(head.as_bytes()).await.unwrap();
    c.write_all(CALL.as_bytes()).await.unwrap();
    eventually(5, || tap.lock().unwrap().held == 1).await;
    let m = mark(&e);
    let sd = sigterm_now(&mut e).await;
    // The person goes away: the call's context ends.
    drop(c);
    tokio::time::sleep(Duration::from_millis(500)).await;
    tap.lock().unwrap().hold = None;
    drained(sd, 5).await;
    let (http, rpc) = comp_since(&e, m);
    assert!(
        rpc.is_empty(),
        "{up}: sent after SIGTERM: {rpc:?} ({http:?})"
    );
    assert!(http.iter().all(|m| m == "DELETE"), "{up}: {http:?}");
}

/// I-B (a), a claimless request: the link's standalone stream (its
/// list_changed channel) ends after SIGTERM, while a forwarded call keeps
/// the drain open; its reconnect GET never reaches the companion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_standalone_reconnect_never_sent() {
    for (up, _) in UPSTREAMS {
        let (mut e, tap) = tap_env(up, |_| {}).await;
        let alice = Arc::new(e.connect("alice").await);
        let r = call(&alice, "list_issues", None).await;
        assert_eq!(text(&r), "ok list_issues");
        // The channel is open: 2025-11-25's GET, 2026-07-28's listen.
        let streams = |e: &Env| {
            let get = e
                .comp
                .rec
                .headers
                .lock()
                .unwrap()
                .iter()
                .filter(|(m, _)| m == "GET")
                .count();
            let listen = e
                .comp
                .rec
                .methods
                .lock()
                .unwrap()
                .iter()
                .filter(|m| *m == "subscriptions/listen")
                .count();
            get + listen
        };
        eventually(5, || streams(&e) >= 1).await;
        tap.lock().unwrap().hold = Some("tools/call");
        let a2 = alice.clone();
        let pending = tokio::spawn(async move { call_res(&a2, "list_issues", None).await });
        eventually(5, || tap.lock().unwrap().held == 1).await;
        let m = mark(&e);
        let sd = sigterm_now(&mut e).await;
        tap.lock().unwrap().cut = true;
        // go-sdk's first reconnect comes within 1-2 s (backoff + jitter).
        tokio::time::sleep(Duration::from_secs(4)).await;
        tap.lock().unwrap().hold = None;
        let _ = tokio::time::timeout(Duration::from_secs(5), pending).await;
        drained(sd, 5).await;
        let (http, rpc) = comp_since(&e, m);
        assert!(
            rpc.is_empty() && http.iter().all(|m| m == "DELETE"),
            "{up}: a reconnect after SIGTERM: {http:?} {rpc:?}"
        );
    }
}

/// I-B (b) + M-3: open downstream GET streams (the bridge's standalone
/// stream on gitea.example.com, the Hub's SSE relay on hub.example.com)
/// end at SIGTERM and the drain doesn't wait for them; each writes its
/// line (pin case 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_ends_get_streams() {
    let mut e = Env::new(|_| {}).await;
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let (alice, _) = e
        .connect_to("gitea.example.com", &tok, "2025-11-25", None)
        .await
        .unwrap();
    let tok = e.token("root", HUB_URL, "mcp:portcullis.admin");
    let (root, _) = e
        .connect_to("hub.example.com", &tok, "2025-11-25", None)
        .await
        .unwrap();
    // Alice's GET stream open: the gate's handler is in it (root's GET
    // is the fake Hub's 405 at once: it has no stream to relay).
    eventually(5, || e.gets.load(Ordering::SeqCst) == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(e.gets.load(Ordering::SeqCst), 1);
    let t = Instant::now();
    let sd = sigterm_now(&mut e).await;
    drained(sd, 8).await;
    assert!(
        t.elapsed() < Duration::from_secs(3),
        "the drain waited for the GET streams ({:?})",
        t.elapsed()
    );
    drop((alice, root));
    let lines = read_lines(&e.log_path);
    // The stream's line: method "" (a GET carries no JSON-RPC).
    let gets: Vec<String> = lines
        .iter()
        .filter(|l| {
            l["method"].as_str().unwrap_or_default().is_empty() && l["resource"] == GITEA_URL
        })
        .map(|l| l["decision"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(gets.len(), 1, "{lines:?}");
    let pin = common::load_obj("accepted/server_sigterm_drain.json");
    let want: Vec<String> = pin["cases"][4]["rust"]["get_decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_str().unwrap().to_string())
        .collect();
    assert!(
        gets.iter().all(|g| want.contains(g)),
        "{gets:?} not in {want:?}: {lines:?}"
    );
}

/// I-B, the people send point: the aggregate's refresh connects alice's
/// people session; its first request to /mcp/people is sent before
/// SIGTERM (the Hub's answer held), the refresh's next ones come after:
/// none reaches the Hub.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_people_route_sends_nothing_new() {
    let mut e = Env::new(|_| {}).await;
    let first = PEOPLE_FIRST_RPC;
    e.hub.st.lock().unwrap().hold_people_rpc = Some(first.to_string());
    let tok = e.token("alice", MCP_URL, "mcp:all");
    let addr = e.addr;
    let pending = tokio::spawn(async move {
        let rt = PersonRt::new("mcp.example.com", &tok);
        let tr = mcp_gate::mcpsdk::streamable_client::Transport::with_round_trip(
            &format!("http://{addr}/mcp"),
            rt,
            0,
        )
        .max_retries(-1);
        let c = mcp_gate::mcpsdk::client::Client::new(
            mcp_gate::mcpsdk::protocol::Implementation {
                name: "person".to_string(),
                version: "1".to_string(),
                ..Default::default()
            },
            Default::default(),
        );
        if let Ok(cs) = c.connect(&support::ctx10(), &tr, "2025-11-25").await {
            let _ = tool_names(&cs).await;
        }
    });
    eventually(5, || e.hub.st.lock().unwrap().held >= 1).await;
    // The refresh's tools/list goes out alongside the held discover: wait
    // until the Hub has everything sent before the signal.
    settle_hub(&e).await;
    let m = mark(&e);
    let sd = sigterm_now(&mut e).await;
    e.hub.st.lock().unwrap().hold_people_rpc = None;
    let _ = tokio::time::timeout(Duration::from_secs(5), pending).await;
    drained(sd, 5).await;
    let sent = hub_since(&e, m);
    assert!(
        sent.iter().all(|(m, _, _)| m == "DELETE"),
        "sent to the Hub after SIGTERM: {sent:?}"
    );
}

/// The people send point marks a call sent: alice's `portcullis__my_apps`
/// through the aggregate is forwarded to the Hub before SIGTERM (its
/// answer held). It keeps its answer within the drain (pin case 2's rule)
/// and nothing more reaches the Hub. Without the send point the call's
/// claim would stay unsent and be cancelled at the stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_people_forwarded_call_answered() {
    let mut e = Env::new(|_| {}).await;
    let tok = e.token("alice", MCP_URL, "mcp:all");
    let sid = raw_session(&e, "mcp.example.com", &tok).await;
    e.hub.st.lock().unwrap().hold_people_rpc = Some("tools/call".to_string());
    let call = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"portcullis__my_apps","arguments":{}}}"#;
    let mut c = tokio::net::TcpStream::connect(e.addr).await.unwrap();
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: mcp.example.com\r\nAuthorization: Bearer {tok}\r\nMcp-Protocol-Version: 2025-11-25\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n\r\n",
        call.len()
    );
    c.write_all(head.as_bytes()).await.unwrap();
    c.write_all(call.as_bytes()).await.unwrap();
    eventually(5, || e.hub.st.lock().unwrap().held == 1).await;
    let m = mark(&e);
    let sd = sigterm_now(&mut e).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    e.hub.st.lock().unwrap().hold_people_rpc = None;
    let (out, closed) = read_until_closed(&mut c).await;
    let out = String::from_utf8_lossy(&out);
    assert!(closed, "{out}");
    assert!(
        out.contains(r#""result":"#) && !out.contains(r#""isError":true"#),
        "the forwarded call lost its answer: {out}"
    );
    drained(sd, 5).await;
    let sent = hub_since(&e, m);
    assert!(sent.is_empty(), "sent to the Hub after SIGTERM: {sent:?}");
    let lines = read_lines(&e.log_path);
    assert_eq!(decisions(&lines, "tools/call"), ["allow"], "{lines:?}");
}

/// The JSON-RPC method of a people session's first request.
const PEOPLE_FIRST_RPC: &str = "server/discover";

/// I-B, the Hub route's send point: root's request to hub.example.com is
/// being read when SIGTERM arrives (half its body sent); once it is read,
/// nothing is sent to the Hub.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_hub_route_sends_nothing() {
    let mut e = Env::new(|_| {}).await;
    let tok = e.token("root", HUB_URL, "mcp:portcullis.admin");
    let m = mark(&e);
    let mut c = tokio::net::TcpStream::connect(e.addr).await.unwrap();
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: hub.example.com\r\nAuthorization: Bearer {tok}\r\nMcp-Protocol-Version: 2025-11-25\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        INIT.len()
    );
    c.write_all(head.as_bytes()).await.unwrap();
    let (a, b) = INIT.as_bytes().split_at(INIT.len() / 2);
    c.write_all(a).await.unwrap();
    eventually(5, || e.busy.load(Ordering::SeqCst) == 1).await;
    let sd = sigterm_now(&mut e).await;
    c.write_all(b).await.unwrap();
    let (out, _) = read_until_closed(&mut c).await;
    drained(sd, 5).await;
    let sent = hub_since(&e, m);
    assert!(
        sent.is_empty(),
        "sent to the Hub after SIGTERM: {sent:?} ({})",
        String::from_utf8_lossy(&out)
    );
}

/// I-B (a), the people send point with a claimless request: alice's
/// stateless `portcullis__my_apps` through the aggregate is being read
/// when SIGTERM arrives (half its body sent). Once it is read, its people
/// session's connect (the pool's, claimless) never reaches the Hub, and
/// neither does anything else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_people_late_request_sends_nothing() {
    let mut e = Env::new(|_| {}).await;
    let tok = e.token("alice", MCP_URL, "mcp:all");
    // Her list first: the aggregate knows the tool (and her people
    // session is pooled).
    let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    let r = raw_to(
        e.addr,
        "POST",
        "mcp.example.com",
        &tok,
        list,
        &[
            ("Mcp-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "tools/list"),
        ],
        true,
    )
    .await;
    assert!(r.body.contains("portcullis__my_apps"), "{}", r.body);
    let m = mark(&e);
    let call = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"portcullis__my_apps","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    let mut c = tokio::net::TcpStream::connect(e.addr).await.unwrap();
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: mcp.example.com\r\nAuthorization: Bearer {tok}\r\nMcp-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: portcullis__my_apps\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        call.len()
    );
    c.write_all(head.as_bytes()).await.unwrap();
    let (a, b) = call.as_bytes().split_at(call.len() / 2);
    c.write_all(a).await.unwrap();
    eventually(5, || e.busy.load(Ordering::SeqCst) == 1).await;
    let sd = sigterm_now(&mut e).await;
    c.write_all(b).await.unwrap();
    let (out, _) = read_until_closed(&mut c).await;
    drained(sd, 5).await;
    let sent = hub_since(&e, m);
    assert!(
        sent.is_empty(),
        "sent to the Hub after SIGTERM: {sent:?} ({})",
        String::from_utf8_lossy(&out)
    );
}

/// I-A: the DELETEs Go's deferred `g.Close()` sends at SIGTERM (go-sdk's
/// `streamableClientConn.Close` for every live upstream session with an
/// id), per downstream version: alice's companion session and her
/// aggregate's people session, live at the signal. Pin case 5.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_closes_live_sessions_as_go() {
    let pin = common::load_obj("accepted/server_sigterm_drain.json");
    let runs = UPSTREAMS
        .iter()
        .flat_map(|(up, _)| ["2025-11-25", "2026-07-28"].map(move |v| (*up, v)));
    for (i, (up, v)) in runs.enumerate() {
        let mut e = Env::new(move |f| {
            support::res_mut(f, "gitea")["protocol"] = serde_json::json!([up]);
        })
        .await;
        let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
        let (gitea, _) = e
            .connect_to("gitea.example.com", &tok, v, None)
            .await
            .unwrap();
        assert_eq!(
            text(&call(&gitea, "list_issues", None).await),
            "ok list_issues"
        );
        let tok = e.token("alice", MCP_URL, "mcp:all");
        let (agg, _) = e
            .connect_to("mcp.example.com", &tok, v, None)
            .await
            .unwrap();
        let _ = call_res(&agg, "portcullis__my_apps", None).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let m = mark(&e);
        let sd = sigterm_now(&mut e).await;
        drained(sd, 8).await;
        let (mut comp, rpc) = comp_since(&e, m);
        comp.sort();
        let mut hub: Vec<String> = hub_since(&e, m)
            .into_iter()
            .map(|(m, p, _)| format!("{m} {p}"))
            .collect();
        hub.sort();
        let want = &pin["cases"][5]["rust"]["upstream_at_close"][i];
        let strs = |k: &str| -> Vec<String> {
            want[k]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(want["upstream"], up);
        assert_eq!(want["downstream"], v);
        assert_eq!(
            comp,
            strs("companion"),
            "{up}/{v}: companion {comp:?} {rpc:?}"
        );
        assert_eq!(hub, strs("hub"), "{up}/{v}: hub {hub:?}");
        assert!(rpc.is_empty(), "{up}/{v}: {rpc:?}");
        drop((gitea, agg));
    }
}
