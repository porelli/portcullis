#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

//! Task 17W: the downstream write deadline (deny-side class 14, Rust only;
//! Go has no WriteTimeout, main.go:217, and keeps waiting). A downstream
//! write that makes no progress for `server::WRITE_STALL` (30 s; scaled to
//! 1 s here through the listener's `write_stall`) is a write timeout: the
//! answer is dropped, the connection closed, every lease the answer holds
//! given back, the call's upstream work ended on Go's cancel path with
//! nothing new sent upstream, and the access log gets `deny:write_timeout`
//! (a second line when the request's own line was already written).
//! Pinned in tests/vectors/accepted/server_write_timeout.json.

mod common;
mod gate_env;
mod support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use gocompat::http::server as http_server;
use mcp_gate::limits::Pool;
use mcp_gate::mcpsdk::protocol::ElicitParams;
use mcp_gate::mcpsdk::server::{BoxFuture, ToolHandler};

use gate_env::*;
use support::fake_companion::{any, text_result, tool};

/// WRITE_STALL scaled 30×.
const STALL: Duration = Duration::from_secs(1);
/// What the tests allow past the stall before the release must show.
const SLACK: Duration = Duration::from_secs(4);
/// An answer far past any loopback buffer the client's 4 KiB window lets
/// the gate fill.
const BIG: usize = 12 << 20;

const META26: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;

fn big_tool(len: usize) -> ToolHandler {
    Arc::new(move |_ctx, _req| -> BoxFuture<_> {
        Box::pin(async move { Ok(text_result(&"r".repeat(len))) })
    })
}

/// A gate whose listener times a stalled write out after `stall`.
async fn env(mutate: impl Fn(&mut Value) + Send + Sync + 'static, stall: Option<Duration>) -> Env {
    Env::with_server(mutate, |_| {}, move |o| o.write_stall = stall).await
}

fn pool(e: &Env) -> Pool {
    e.gate.handler.deps().inflight.as_ref().unwrap().pool()
}

fn decisions(lines: &[Value], method: &str) -> Vec<String> {
    lines
        .iter()
        .filter(|l| l["method"] == method)
        .map(|l| l["decision"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// A client socket whose receive window is 4 KiB: the gate's writes stall
/// as soon as the kernel buffers fill.
async fn small_window(e: &Env) -> TcpStream {
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    s.set_recv_buffer_size(4096).unwrap();
    s.connect(e.addr).await.unwrap()
}

/// A request head for `host`, the body's length and `extra` header lines.
fn head(host: &str, tok: &str, version: &str, extra: &str, len: usize) -> String {
    format!(
        "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\nMcp-Protocol-Version: {version}\r\n{extra}Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    )
}

/// A 2025-11-25 session on gitea.example.com (raw: initialize, then
/// notifications/initialized): its id. `caps` = the client capabilities.
async fn session_2025(e: &Env, tok: &str, caps: &str) -> String {
    let init = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-11-25","capabilities":{caps},"clientInfo":{{"name":"x","version":"1"}}}}}}"#
    );
    let r = e.raw("POST", "gitea.example.com", tok, &init, &[]).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let sid = r.h("Mcp-Session-Id");
    assert!(!sid.is_empty());
    let r = e
        .raw(
            "POST",
            "gitea.example.com",
            tok,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            &[("Mcp-Session-Id", &sid)],
        )
        .await;
    assert_eq!(r.status, 202, "{}", r.body);
    sid
}

/// Sends `head` + `body` on a small-window socket and reads only the first
/// bytes of the answer (its status line), then stops reading.
async fn stalled(e: &Env, head: &str, body: &str) -> TcpStream {
    let mut c = small_window(e).await;
    c.write_all(head.as_bytes()).await.unwrap();
    c.write_all(body.as_bytes()).await.unwrap();
    let mut first = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(10), c.read_exact(&mut first))
        .await
        .expect("no answer")
        .unwrap();
    assert_eq!(
        &first,
        b"HTTP/1.1 200",
        "{}",
        String::from_utf8_lossy(&first)
    );
    c
}

/// Polls `f` until it holds or `within` passed: whether it held.
async fn within(within: Duration, f: impl Fn() -> bool) -> bool {
    let end = Instant::now() + within;
    while !f() {
        if Instant::now() > end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    true
}

/// The connection reads to its end (EOF or a reset) within 5 s.
async fn closed(c: &mut TcpStream) -> bool {
    let mut buf = vec![0u8; 256 << 10];
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match c.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .is_ok()
}

fn call26(name: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"{name}","arguments":{{}},{META26}}}}}"#
    )
}

const CALL25: &str =
    r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"big","arguments":{}}}"#;

/// A client that stops reading a large tools/call answer (both downstream
/// versions): within WRITE_STALL + slack the answer's leases (its result
/// charge and the request's in-flight charge) are back in the pool, the
/// connection is closed, and the access log has the call's `allow` then
/// `deny:write_timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_reader_released_after_stall() {
    for ver in ["2026-07-28", "2025-11-25"] {
        let e = env(|_| {}, Some(STALL)).await;
        e.comp
            .server
            .add_tool(tool("big"), Some(big_tool(BIG)))
            .unwrap();
        let p = pool(&e);
        let size = p.size() as usize;
        let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
        let mut c = if ver == "2026-07-28" {
            let body = call26("big");
            let h = head(
                "gitea.example.com",
                &tok,
                ver,
                "Mcp-Method: tools/call\r\nMcp-Name: big\r\n",
                body.len(),
            );
            stalled(&e, &h, &body).await
        } else {
            let sid = session_2025(&e, &tok, "{}").await;
            let h = head(
                "gitea.example.com",
                &tok,
                ver,
                &format!("Mcp-Session-Id: {sid}\r\n"),
                CALL25.len(),
            );
            stalled(&e, &h, CALL25).await
        };
        // The answer decoded: its charge is held while the write stalls.
        assert!(
            within(Duration::from_secs(10), || p.available() + BIG * 28 <= size).await,
            "{ver}: the answer was never charged"
        );
        let t0 = Instant::now();
        assert!(
            within(STALL + SLACK, || p.available() == size).await,
            "{ver}: the leases are still held {:?} after the stall began ({} of {size} free)",
            t0.elapsed(),
            p.available()
        );
        assert_eq!(p.share_of("alice"), 0, "{ver}");
        assert!(closed(&mut c).await, "{ver}: the connection stayed open");
        let lines = e.lines().await;
        assert_eq!(
            decisions(&lines, "tools/call"),
            ["allow", "deny:write_timeout"],
            "{ver}: {lines:?}"
        );
        let cut = lines
            .iter()
            .find(|l| l["decision"] == "deny:write_timeout")
            .unwrap();
        assert_eq!(cut["user"], "alice");
        assert_eq!(cut["tool"], "big");
        assert_eq!(cut["resource"], GITEA_URL);
    }
}

/// SSE streams: an idle stream with nothing to send is never cut (a
/// 2025-11-25 standalone GET stream open for 3× the stall); a relayed SSE
/// stream (the Hub's answer streamed through the Portcullis route, a write
/// and a flush per piece) whose reader stops is: the request's in-flight
/// charge back in the pool, the connection closed, `allow` (the Hub's
/// status) then `deny:write_timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_sse_reader_released() {
    let e = env(|_| {}, Some(STALL)).await;
    // The idle stream.
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let sid = session_2025(&e, &tok, "{}").await;
    let mut g = TcpStream::connect(e.addr).await.unwrap();
    g.write_all(
        format!(
            "GET /mcp HTTP/1.1\r\nHost: gitea.example.com\r\nAuthorization: Bearer {tok}\r\nMcp-Protocol-Version: 2025-11-25\r\nMcp-Session-Id: {sid}\r\nAccept: text/event-stream\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !got.windows(6).any(|w| w == b": ok\n\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), g.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "{}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    let idle = tokio::time::timeout(STALL * 3, g.read(&mut buf)).await;
    assert!(idle.is_err(), "the idle stream ended: {idle:?}");

    // The relayed stream.
    e.hub
        .admin
        .add_tool(tool("big"), Some(big_tool(BIG)))
        .unwrap();
    let p = pool(&e);
    let size = p.size() as usize;
    let tok = e.token("root", HUB_URL, "mcp:portcullis.admin");
    let body = call26("big");
    let h = head(
        "hub.example.com",
        &tok,
        "2026-07-28",
        "Mcp-Method: tools/call\r\nMcp-Name: big\r\n",
        body.len(),
    );
    let mut c = stalled(&e, &h, &body).await;
    assert!(
        within(Duration::from_secs(10), || p.available() < size).await,
        "the request was never charged"
    );
    let t0 = Instant::now();
    assert!(
        within(STALL + SLACK, || p.available() == size).await,
        "the request's charge is still held {:?} after the stall began",
        t0.elapsed()
    );
    assert!(closed(&mut c).await, "the connection stayed open");
    let lines = e.lines().await;
    let hub: Vec<_> = lines
        .iter()
        .filter(|l| l["resource"] == HUB_URL && l["method"] == "tools/call")
        .map(|l| l["decision"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(hub, ["allow", "deny:write_timeout"], "{lines:?}");
    // The idle stream is still open.
    let idle = tokio::time::timeout(Duration::from_millis(200), g.read(&mut buf)).await;
    assert!(idle.is_err(), "the idle stream ended: {idle:?}");
}

/// Reads `c` to its end: everything.
async fn read_all_of(c: &mut tokio::io::DuplexStream) -> Vec<u8> {
    let mut out = Vec::new();
    c.read_to_end(&mut out).await.unwrap();
    out
}

fn without_date(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b).into_owned();
    s.lines()
        .filter(|l| !l.starts_with("Date: "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// One stateless tools/call of `mid` on a connection served by hand over
/// an in-memory pipe of 64 bytes (no kernel buffers, no window rules: a
/// byte read is a byte the gate's write may hand on), the listener's
/// settings `opts`; `slow` reads 1 byte per 33 ms for 3 s first (the
/// brief's 1 byte per second over 60 s, scaled like the stall).
async fn mid_call(e: &Env, opts: http_server::ServerOptions, slow: bool) -> Vec<u8> {
    let (mut c, s) = tokio::io::duplex(64);
    let h = e.counted();
    let srv = tokio::spawn(async move {
        http_server::serve_conn(
            s,
            "127.0.0.1:40000".parse().unwrap(),
            "127.0.0.1:8080".parse().unwrap(),
            h,
            &opts,
            http_server::Ctx::new(),
        )
        .await;
    });
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let body = call26("mid");
    let h = head(
        "gitea.example.com",
        &tok,
        "2026-07-28",
        "Mcp-Method: tools/call\r\nMcp-Name: mid\r\n",
        body.len(),
    );
    c.write_all(h.as_bytes()).await.unwrap();
    c.write_all(body.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    if slow {
        let end = Instant::now() + STALL * 3;
        let mut one = [0u8; 1];
        while Instant::now() < end {
            let n = c.read(&mut one).await.unwrap();
            assert_eq!(n, 1, "cut after {} bytes", out.len());
            out.push(one[0]);
            tokio::time::sleep(Duration::from_millis(33)).await;
        }
    }
    out.extend(read_all_of(&mut c).await);
    srv.await.unwrap();
    out
}

/// A slow but progressing reader is never cut, and what it reads is byte
/// for byte what a listener without the stall rule writes (framing,
/// flushes and chunks unchanged; the Date header aside).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reading_client_unaffected() {
    let e = env(|_| {}, Some(STALL)).await;
    e.comp
        .server
        .add_tool(tool("mid"), Some(big_tool(256 << 10)))
        .unwrap();
    let mut with = gocompat_opts();
    with.write_stall = Some(STALL);
    let mut without = gocompat_opts();
    without.write_stall = None;
    let slow = mid_call(&e, with, true).await;
    let plain = mid_call(&e, without, false).await;
    assert!(slow.len() > 256 << 10, "{}", slow.len());
    assert_eq!(without_date(&slow), without_date(&plain));
    let lines = e.lines().await;
    assert_eq!(
        decisions(&lines, "tools/call"),
        ["allow", "allow"],
        "{lines:?}"
    );
}

fn gocompat_opts() -> http_server::ServerOptions {
    mcp_gate::server::server_options()
}

/// What reached the companion since `n` requests.
fn comp_since(e: &Env, n: usize) -> Vec<(String, String)> {
    e.comp.rec.headers.lock().unwrap()[n..]
        .iter()
        .map(|(m, h)| {
            (
                m.clone(),
                String::from_utf8_lossy(h.get(b"Content-Length")).into_owned(),
            )
        })
        .collect()
}

/// Nothing new reaches the companion after the timeout:
/// - the answer's write stalls (the call already answered upstream): no
///   request at all after the call;
/// - the call is still in flight upstream when the stall begins (a
///   2025-11-25 companion's in-band elicitation, 8 MiB, relayed to the
///   person, who doesn't read): the call is cancelled, and the gate sends
///   the companion no answer to its elicitation (Go's write never
///   returns: Go never answers it either), no `notifications/cancelled`
///   and no DELETE; the request's one line is `deny:write_timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_upstream_after_write_timeout() {
    // The answer's write.
    let e = env(|_| {}, Some(STALL)).await;
    e.comp
        .server
        .add_tool(tool("big"), Some(big_tool(BIG)))
        .unwrap();
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let body = call26("big");
    let h = head(
        "gitea.example.com",
        &tok,
        "2026-07-28",
        "Mcp-Method: tools/call\r\nMcp-Name: big\r\n",
        body.len(),
    );
    let mut c = stalled(&e, &h, &body).await;
    assert!(
        within(Duration::from_secs(10), || e
            .comp
            .rec
            .methods
            .lock()
            .unwrap()
            .iter()
            .any(|m| m == "tools/call"))
        .await,
        "the call never reached the companion"
    );
    let n = e.comp.rec.headers.lock().unwrap().len();
    tokio::time::sleep(STALL + SLACK).await;
    assert!(closed(&mut c).await, "the connection stayed open");
    let lines = e.lines().await;
    assert_eq!(
        decisions(&lines, "tools/call"),
        ["allow", "deny:write_timeout"],
        "{lines:?}"
    );
    let sent = comp_since(&e, n);
    assert!(sent.is_empty(), "sent after the timeout: {sent:?}");
    drop(e);

    // The call in flight.
    let e = env(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!(["2025-11-25"]),
        Some(STALL),
    )
    .await;
    let asked = Arc::new(AtomicBool::new(false));
    let answered = Arc::new(AtomicBool::new(false));
    let (a2, b2) = (asked.clone(), answered.clone());
    let ask: ToolHandler = Arc::new(move |ctx, req| -> BoxFuture<_> {
        let (a, b) = (a2.clone(), b2.clone());
        Box::pin(async move {
            let p = ElicitParams {
                message: "m".repeat(8 << 20),
                requested_schema: any(
                    r#"{"type":"object","properties":{"name":{"type":"string"}}}"#,
                ),
                ..ElicitParams::default()
            };
            a.store(true, Ordering::SeqCst);
            let r = req.session.elicit(&ctx, &p, Duration::from_secs(60)).await;
            b.store(true, Ordering::SeqCst);
            Ok(text_result(&format!("asked {}", r.is_ok())))
        })
    });
    e.comp.server.add_tool(tool("ask"), Some(ask)).unwrap();
    let p = pool(&e);
    let size = p.size() as usize;
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let sid = session_2025(&e, &tok, r#"{"elicitation":{"form":{}}}"#).await;
    let call =
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ask","arguments":{}}}"#;
    let h = head(
        "gitea.example.com",
        &tok,
        "2025-11-25",
        &format!("Mcp-Session-Id: {sid}\r\n"),
        call.len(),
    );
    let mut c = stalled(&e, &h, call).await;
    assert!(
        within(Duration::from_secs(10), || asked.load(Ordering::SeqCst)).await,
        "the companion never asked"
    );
    let n = e.comp.rec.headers.lock().unwrap().len();
    assert!(
        within(STALL + SLACK, || p.available() == size).await,
        "the leases are still held ({} of {size} free)",
        p.available()
    );
    assert!(closed(&mut c).await, "the connection stayed open");
    tokio::time::sleep(STALL * 2).await;
    let sent = comp_since(&e, n);
    assert!(sent.is_empty(), "sent after the timeout: {sent:?}");
    assert!(
        !answered.load(Ordering::SeqCst),
        "the companion's elicitation was answered"
    );
    let lines = e.lines().await;
    assert_eq!(
        decisions(&lines, "tools/call"),
        ["deny:write_timeout"],
        "{lines:?}"
    );
    // The pin holds these outcomes.
    let pin = common::load_obj("accepted/server_write_timeout.json");
    assert_eq!(pin["go_allows"], true);
}
