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
//! write that makes no progress for `server::WRITE_STALL` (60 s; scaled to
//! 1 s here through the listener's `write_stall`) is a write timeout: the
//! answer is dropped, the connection closed, every lease the answer holds
//! given back, the call's upstream work ended on Go's cancel path with
//! nothing new sent upstream, and the access log gets `deny:write_timeout`
//! after the request's own line when it has one (fix 1, I-2: Go's line
//! keeps its place, whichever comes first), else as its one line.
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

/// WRITE_STALL scaled 60×.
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

/// Each line's decision, and (Task 21G) its `after` key when present:
/// `deny:write_timeout after:"allow"`.
fn decisions(lines: &[Value], method: &str) -> Vec<String> {
    lines
        .iter()
        .filter(|l| l["method"] == method)
        .map(decision)
        .collect()
}

fn decision(l: &Value) -> String {
    let d = l["decision"].as_str().unwrap_or_default().to_string();
    match l.get("after") {
        Some(a) => format!("{d} after:{a}"),
        None => d,
    }
}

/// Task 21G: the extra line of a request answered `allow` first.
const CUT_AFTER_ALLOW: &str = "deny:write_timeout after:\"allow\"";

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
    session_on(e, "gitea.example.com", tok, caps).await
}

/// [`session_2025`] on `host`.
async fn session_on(e: &Env, host: &str, tok: &str, caps: &str) -> String {
    let init = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-11-25","capabilities":{caps},"clientInfo":{{"name":"x","version":"1"}}}}}}"#
    );
    let r = e.raw("POST", host, tok, &init, &[]).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let sid = r.h("Mcp-Session-Id");
    assert!(!sid.is_empty());
    let r = e
        .raw(
            "POST",
            host,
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
        let n = e.comp.rec.headers.lock().unwrap().len();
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
            ["allow", CUT_AFTER_ALLOW],
            "{ver}: {lines:?}"
        );
        let cut = lines
            .iter()
            .find(|l| l["decision"] == "deny:write_timeout")
            .unwrap();
        assert_eq!(cut["user"], "alice");
        assert_eq!(cut["tool"], "big");
        assert_eq!(cut["resource"], GITEA_URL);
        // M-3: nothing reached the companion after the call, on both
        // versions (2025-11-25: its session and SSE stream live).
        let sent = comp_since(&e, n);
        assert!(sent.is_empty(), "{ver}: sent after the timeout: {sent:?}");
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
        .map(decision)
        .collect();
    assert_eq!(hub, ["allow", CUT_AFTER_ALLOW], "{lines:?}");
    // The idle stream is still open.
    let idle = tokio::time::timeout(Duration::from_millis(200), g.read(&mut buf)).await;
    assert!(idle.is_err(), "the idle stream ended: {idle:?}");
}

/// Task 21G: a request with no reserved slot through the Portcullis route
/// (a prompts/get, 12 MiB, whose client stops reading): its own line,
/// `allow`, is written outside a slot, and its extra `deny:write_timeout`
/// still says `after: allow`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_prompt_answered_then_cut_says_after_allow() {
    let e = env(|_| {}, Some(STALL)).await;
    let h: mcp_gate::mcpsdk::server::PromptHandler = Arc::new(|_ctx, _req| {
        Box::pin(async move {
            Ok(mcp_gate::mcpsdk::protocol::GetPromptResult {
                messages: gocompat::json::Slice::from_vec(vec![Some(
                    mcp_gate::mcpsdk::protocol::PromptMessage {
                        content: mcp_gate::mcpsdk::protocol::Content::Text {
                            text: "p".repeat(BIG),
                            meta: gocompat::json::GoMap(None),
                            annotations: None,
                        },
                        role: "user".to_string(),
                    },
                )]),
                ..Default::default()
            })
        })
    });
    e.hub.admin.add_prompt(
        mcp_gate::mcpsdk::protocol::Prompt {
            name: "p".to_string(),
            ..Default::default()
        },
        Some(h),
    );
    let tok = e.token("root", HUB_URL, "mcp:portcullis.admin");
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":9,"method":"prompts/get","params":{{"name":"p",{META26}}}}}"#
    );
    let h = head(
        "hub.example.com",
        &tok,
        "2026-07-28",
        "Mcp-Method: prompts/get\r\nMcp-Name: p\r\n",
        body.len(),
    );
    let mut c = stalled(&e, &h, &body).await;
    tokio::time::sleep(STALL + SLACK).await;
    assert!(closed(&mut c).await, "the connection stayed open");
    let lines = lines_when(&e, |l| decisions(l, "prompts/get").len() >= 2).await;
    assert_eq!(
        decisions(&lines, "prompts/get"),
        ["allow", CUT_AFTER_ALLOW],
        "{lines:?}"
    );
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
/// flushes and chunks unchanged; the Date header aside). An in-memory
/// pipe: over TCP a reader below the floor (about 930 KiB per stall on
/// Linux) is cut; gocompat's tcp_* tests pin a safe reader, PORTING class
/// 14 the floor.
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
        ["allow", CUT_AFTER_ALLOW],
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

/// A 2025-11-25 gitea gate whose companion's `name` handler first runs
/// `before` on its session, then elicits 8 MiB (relayed to the person):
/// the env and the flag set once it asks.
async fn asking_env(name: &str, prompt: bool, before: bool) -> (Env, Arc<AtomicBool>) {
    let e = env(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!(["2025-11-25"]),
        Some(STALL),
    )
    .await;
    let asked = Arc::new(AtomicBool::new(false));
    let a2 = asked.clone();
    let run = move |ctx: mcp_gate::mcpsdk::server::Ctx,
                    req: mcp_gate::mcpsdk::server::Request,
                    a: Arc<AtomicBool>| async move {
        if before {
            // Refused by the gate (deny:sampling, a link event tagged
            // with this request).
            let _ = req
                .session
                .request_raw(
                    &ctx,
                    "sampling/createMessage",
                    br#"{"messages":[],"maxTokens":1}"#.to_vec(),
                    Duration::from_secs(5),
                )
                .await;
        }
        let p = ElicitParams {
            message: "m".repeat(8 << 20),
            requested_schema: any(r#"{"type":"object","properties":{"name":{"type":"string"}}}"#),
            ..ElicitParams::default()
        };
        a.store(true, Ordering::SeqCst);
        let r = req.session.elicit(&ctx, &p, Duration::from_secs(60)).await;
        format!("asked {}", r.is_ok())
    };
    if prompt {
        let h: mcp_gate::mcpsdk::server::PromptHandler = Arc::new(move |ctx, req| {
            let a = a2.clone();
            Box::pin(async move {
                let text = run(ctx, req, a).await;
                Ok(mcp_gate::mcpsdk::protocol::GetPromptResult {
                    messages: gocompat::json::Slice::from_vec(vec![Some(
                        mcp_gate::mcpsdk::protocol::PromptMessage {
                            content: mcp_gate::mcpsdk::protocol::Content::Text {
                                text,
                                meta: gocompat::json::GoMap(None),
                                annotations: None,
                            },
                            role: "user".to_string(),
                        },
                    )]),
                    ..Default::default()
                })
            })
        });
        e.comp.server.add_prompt(
            mcp_gate::mcpsdk::protocol::Prompt {
                name: name.to_string(),
                ..Default::default()
            },
            Some(h),
        );
    } else {
        let h: ToolHandler = Arc::new(move |ctx, req| -> BoxFuture<_> {
            let a = a2.clone();
            Box::pin(async move { Ok(text_result(&run(ctx, req, a).await)) })
        });
        e.comp.server.add_tool(tool(name), Some(h)).unwrap();
    }
    (e, asked)
}

/// Sends `body` on a 2025-11-25 session's small-window socket whose
/// client stops reading, waits for the companion to ask and for the cut:
/// the access log's lines once `method` has `n` of them.
async fn cut_mid_call(
    e: &Env,
    asked: &AtomicBool,
    body: &str,
    method: &str,
    n: usize,
) -> Vec<Value> {
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let sid = session_2025(e, &tok, r#"{"elicitation":{"form":{}}}"#).await;
    let h = head(
        "gitea.example.com",
        &tok,
        "2025-11-25",
        &format!("Mcp-Session-Id: {sid}\r\n"),
        body.len(),
    );
    let mut c = stalled(e, &h, body).await;
    assert!(
        within(Duration::from_secs(10), || asked.load(Ordering::SeqCst)).await,
        "the companion never asked"
    );
    tokio::time::sleep(STALL + SLACK).await;
    assert!(closed(&mut c).await, "the connection stayed open");
    lines_when(e, |l| decisions(l, method).len() >= n).await
}

/// Fix 2, N-1 (controller ruling, option a): a call forwarded to the
/// companion and cut before its answer came (the companion's in-band
/// elicitation stalls the person's stream) never looks like a call that
/// never left the gate. Its one line, `deny:write_timeout`, is Go's line
/// of a forwarded call: instance, companion, the route, the tool and the
/// arguments' digest, and the upstream status of the call's response head
/// (200: the elicitation came on the call's own SSE stream).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forwarded_call_cut_before_its_answer_marked() {
    let (e, asked) = asking_env("ask", false, false).await;
    let call =
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ask","arguments":{}}}"#;
    let lines = cut_mid_call(&e, &asked, call, "tools/call", 1).await;
    let mine: Vec<&Value> = lines
        .iter()
        .filter(|l| l["method"] == "tools/call")
        .collect();
    assert_eq!(mine.len(), 1, "{lines:?}");
    let l = mine[0];
    assert_eq!(l["decision"], "deny:write_timeout", "{l}");
    // Task 21G: the request's one line: no `after`.
    assert!(l.get("after").is_none(), "{l}");
    assert_eq!(l["instance"], "gitea", "{l}");
    assert_eq!(l["companion"], "gitea", "{l}");
    assert_eq!(l["via"], "direct", "{l}");
    assert_eq!(l["tool"], "ask", "{l}");
    assert_eq!(l["upstream_status"], 200, "{l}");
    assert_eq!(l["user"], "alice", "{l}");
    assert!(
        !l["args_sha256"].as_str().unwrap_or_default().is_empty(),
        "{l}"
    );
}

/// Fix 3, m-1: the gate's own upstream request under the call's context
/// (the annotation's tools/list of an uncached tool, sent before the
/// call) never marks the call forwarded. The companion elicits 8 MiB
/// while answering that tools/list; relayed to the call's stream, whose
/// client doesn't read, it cuts the call before the tools/call is sent:
/// the call's one line, `deny:write_timeout`, has no instance or companion
/// and upstream_status 0 (the tools/list's 200 isn't the call's), and the
/// tools/call never reached the companion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn annotation_list_never_marks_the_call_forwarded() {
    let e = env(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!(["2025-11-25"]),
        Some(STALL),
    )
    .await;
    let asked = Arc::new(AtomicBool::new(false));
    let a2 = asked.clone();
    let mw: mcp_gate::mcpsdk::server::Middleware = Arc::new(move |ctx, method, req, next| {
        let a = a2.clone();
        Box::pin(async move {
            if method == "tools/list" && !a.swap(true, Ordering::SeqCst) {
                let p = ElicitParams {
                    message: "m".repeat(8 << 20),
                    requested_schema: any(
                        r#"{"type":"object","properties":{"name":{"type":"string"}}}"#,
                    ),
                    ..ElicitParams::default()
                };
                let _ = req.session.elicit(&ctx, &p, Duration::from_secs(60)).await;
            }
            next(ctx, method, req).await
        })
    });
    e.comp.server.add_receiving_middleware(mw);
    let call = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_issues","arguments":{}}}"#;
    let lines = cut_mid_call(&e, &asked, call, "tools/call", 1).await;
    let mine: Vec<&Value> = lines
        .iter()
        .filter(|l| l["method"] == "tools/call")
        .collect();
    assert_eq!(mine.len(), 1, "{lines:?}");
    let l = mine[0];
    assert_eq!(l["decision"], "deny:write_timeout", "{l}");
    // Task 21G: the request's one line: no `after`.
    assert!(l.get("after").is_none(), "{l}");
    assert_eq!(l["instance"], "", "{l}");
    assert_eq!(l["companion"], "", "{l}");
    assert_eq!(l["upstream_status"], 0, "{l}");
    assert!(
        !e.comp
            .rec
            .methods
            .lock()
            .unwrap()
            .iter()
            .any(|m| m == "tools/call"),
        "the call reached the companion"
    );
}

/// Fix 2, N-2: a link's own events (here the gate's refusal of the
/// companion's sampling request, tagged with the request in flight) are
/// separate lines and never count as the timed-out request's own line: a
/// prompts/get (no reserved slot) whose companion asks for sampling, then
/// elicits 8 MiB to a client that doesn't read, gets `deny:sampling`
/// first, then its own `deny:write_timeout` (forwarded: status 200), and
/// nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_event_never_the_requests_own_line() {
    let (e, asked) = asking_env("p", true, true).await;
    let get = r#"{"jsonrpc":"2.0","id":9,"method":"prompts/get","params":{"name":"p"}}"#;
    let lines = cut_mid_call(&e, &asked, get, "prompts/get", 1).await;
    let order: Vec<(String, String)> = lines
        .iter()
        .filter(|l| l["method"] == "prompts/get" || l["method"] == "sampling/createMessage")
        .map(|l| {
            (
                l["method"].as_str().unwrap_or_default().to_string(),
                decision(l),
            )
        })
        .collect();
    assert_eq!(
        order,
        [
            (
                "sampling/createMessage".to_string(),
                "deny:sampling".to_string()
            ),
            ("prompts/get".to_string(), "deny:write_timeout".to_string()),
        ],
        "{lines:?}"
    );
    let l = lines.iter().find(|l| l["method"] == "prompts/get").unwrap();
    assert_eq!(l["upstream_status"], 200, "{l}");
    assert_eq!(l["instance"], "gitea", "{l}");
}

/// The access log's lines, once `f` holds of them (5 s at most; without
/// waiting for requests still handled).
async fn lines_when(e: &Env, f: impl Fn(&[Value]) -> bool) -> Vec<Value> {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        let l = read_lines(&e.log_path);
        if f(&l) || Instant::now() > end {
            return l;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Fix 1, C-1 (allow-side): a companion's in-band elicitation is relayed
/// to the newest request in flight on the session, here one that the
/// gate refuses before anything goes upstream (a tools/list with a cursor
/// the gate never issued), held right after its in-flight entry was made
/// (the `entered` test hook) — where b0067e96's entry had no claim yet.
/// The person's client doesn't read: the relayed write stalls. Go's relay
/// is blocked on that write for ever and never answers the companion, so
/// the gate sends the companion nothing: no answer (b0067e96 declined),
/// no notifications/cancelled. The refused request's own line comes first,
/// then `deny:write_timeout` (I-2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relayed_elicitation_of_a_refused_request_never_answered() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let go = Arc::new(tokio::sync::Notify::new());
    let (en, g2) = (entered.clone(), go.clone());
    let hook: mcp_gate::bridge::serve::EnteredHook = Arc::new(move |method: &str| {
        let pause = method == "tools/list";
        let (en, g2) = (en.clone(), g2.clone());
        Box::pin(async move {
            if pause {
                en.notify_one();
                g2.notified().await;
            }
        })
    });
    let e = Env::with_server(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!(["2025-11-25"]),
        move |h| h.entered = Some(hook),
        |o| o.write_stall = Some(STALL),
    )
    .await;
    let now = Arc::new(tokio::sync::Notify::new());
    let asked = Arc::new(AtomicBool::new(false));
    let (n2, a2) = (now.clone(), asked.clone());
    let ask: ToolHandler = Arc::new(move |ctx, req| -> BoxFuture<_> {
        let (n2, a2) = (n2.clone(), a2.clone());
        Box::pin(async move {
            n2.notified().await;
            let p = ElicitParams {
                message: "m".repeat(8 << 20),
                requested_schema: any(
                    r#"{"type":"object","properties":{"name":{"type":"string"}}}"#,
                ),
                ..ElicitParams::default()
            };
            a2.store(true, Ordering::SeqCst);
            let r = req.session.elicit(&ctx, &p, Duration::from_secs(60)).await;
            Ok(text_result(&format!("asked {}", r.is_ok())))
        })
    });
    e.comp.server.add_tool(tool("ask"), Some(ask)).unwrap();
    let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
    let sid = session_2025(&e, &tok, r#"{"elicitation":{"form":{}}}"#).await;
    let sess = format!("Mcp-Session-Id: {sid}\r\n");
    // A: the call whose companion asks; its client reads.
    let call =
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ask","arguments":{}}}"#;
    let mut a = TcpStream::connect(e.addr).await.unwrap();
    a.write_all(head("gitea.example.com", &tok, "2025-11-25", &sess, call.len()).as_bytes())
        .await
        .unwrap();
    a.write_all(call.as_bytes()).await.unwrap();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 << 10];
        while matches!(a.read(&mut buf).await, Ok(n) if n > 0) {}
    });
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
    // B: refused before anything goes upstream; held after its entry.
    let list = r#"{"jsonrpc":"2.0","id":10,"method":"tools/list","params":{"cursor":"bogus"}}"#;
    let mut b = small_window(&e).await;
    b.write_all(head("gitea.example.com", &tok, "2025-11-25", &sess, list.len()).as_bytes())
        .await
        .unwrap();
    b.write_all(list.as_bytes()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), entered.notified())
        .await
        .expect("the list never reached the bridge");
    let n = e.comp.rec.headers.lock().unwrap().len();
    now.notify_one();
    assert!(
        within(Duration::from_secs(10), || asked.load(Ordering::SeqCst)).await,
        "the companion never asked"
    );
    // The relayed write stalls (B's client doesn't read) and times out.
    tokio::time::sleep(STALL + SLACK).await;
    go.notify_one();
    tokio::time::sleep(STALL).await;
    let sent = comp_since(&e, n);
    assert!(sent.is_empty(), "sent to the companion: {sent:?}");
    let lines = lines_when(&e, |l| decisions(l, "tools/list").len() >= 2).await;
    assert_eq!(
        decisions(&lines, "tools/list"),
        ["deny:cursor", "deny:write_timeout"],
        "{lines:?}"
    );
    assert!(closed(&mut b).await, "B's connection stayed open");
    reader.abort();
}

/// The tools/list lines of `lines` from index `from`: (resource, the
/// decision with its `after` key).
fn list_lines(lines: &[Value], from: usize) -> Vec<(String, String)> {
    lines
        .iter()
        .skip(from)
        .filter(|l| l["method"] == "tools/list")
        .map(|l| {
            (
                l["resource"].as_str().unwrap_or_default().to_string(),
                decision(l),
            )
        })
        .collect()
}

/// Task 21G fix (m-1, the controller's ruling), end to end: an aggregate
/// tools/list (2 MiB, its client not reading) that refreshes writes one
/// own line per upstream it lists, and its extra line says `after:
/// allow`; the same list answered from the cache writes no own line, so
/// its cut line is its one line, without the key (main's ruling,
/// literally: no allow line of this request was written).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aggregate_list_refreshed_then_cached() {
    let e = env(|_| {}, Some(STALL)).await;
    let mut t = tool("wide");
    t.description = "w".repeat(2 << 20);
    e.hub.people.add_tool(t, Some(big_tool(1))).unwrap();
    let tok = e.token("alice", MCP_URL, "mcp:all");
    let sid = agg_session(&e, &tok).await;
    // A new snapshot: the next tools/list refreshes under its own id.
    *e.sn.lock().unwrap() = Arc::new(support::snapshot(|_| {}, false));
    let list = r#"{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{}}"#;
    let h = head(
        "mcp.example.com",
        &tok,
        "2025-11-25",
        &format!("Mcp-Session-Id: {sid}\r\n"),
        list.len(),
    );
    let cut = |l: &[Value], from: usize| {
        list_lines(l, from)
            .iter()
            .filter(|(r, _)| r == MCP_URL)
            .count()
    };
    let from = read_lines(&e.log_path).len();
    let mut c = stalled(&e, &h, list).await;
    tokio::time::sleep(STALL + SLACK).await;
    assert!(closed(&mut c).await, "the connection stayed open");
    let lines = lines_when(&e, |l| cut(l, from) >= 1).await;
    let got = list_lines(&lines, from);
    let (own, mine): (Vec<_>, Vec<_>) = got.iter().partition(|(r, _)| r != MCP_URL);
    assert!(own.len() >= 2, "no refresh under the request: {got:?}");
    assert!(own.iter().any(|(_, d)| d == "allow"), "{got:?}");
    assert_eq!(
        mine.iter().map(|(_, d)| d.as_str()).collect::<Vec<_>>(),
        [CUT_AFTER_ALLOW],
        "{got:?}"
    );
    // The same list again, from the cache: no own line, no key.
    let from = lines.len();
    let mut c = stalled(&e, &h, list).await;
    tokio::time::sleep(STALL + SLACK).await;
    assert!(closed(&mut c).await, "the connection stayed open");
    let lines = lines_when(&e, |l| cut(l, from) >= 1).await;
    assert_eq!(
        list_lines(&lines, from),
        [(MCP_URL.to_string(), "deny:write_timeout".to_string())],
        "{lines:?}"
    );
}

/// An unreserved request registered on a fresh access log (`queue`
/// slots; writes held by `gate` when set): the deps and the request.
async fn open_request(
    queue: usize,
    gate: Option<mcp_gate::accesslog::log::WriteHook>,
) -> (Deps, mcp_gate::server::TestRequest) {
    let snap = snap_source(support::snapshot(|_| {}, false));
    let d = deps_with(
        &snap,
        mcp_gate::accesslog::Options {
            queue_size: queue,
            write_hook: gate,
            ..mcp_gate::accesslog::Options::default()
        },
    )
    .await;
    let r = d.act.begin_open_for_tests("tools/list").unwrap();
    (d, r)
}

fn own_event(rid: &str, resource: &str, decision: &str) -> mcp_gate::bridge::Event {
    mcp_gate::bridge::Event {
        user: "alice".to_string(),
        resource: resource.to_string(),
        via: "aggregate".to_string(),
        method: "tools/list".to_string(),
        decision: decision.to_string(),
        request_id: rid.to_string(),
        ..Default::default()
    }
}

/// The log's lines once `n` are written (5 s at most).
async fn log_lines(d: &Deps, n: usize) -> Vec<Value> {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        let l = read_lines(&d.path);
        if l.len() >= n || Instant::now() > end {
            return l;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Task 21G fix (m-1, the controller's ruling): ANY own `allow` line of
/// the request counts, in either order: `allow` then a refusal (the
/// last-wins rule gave no key) and a refusal then `allow`; no own line at
/// all (a list from the cache): no key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn any_own_allow_counts_in_either_order() {
    for order in [["allow", "deny:upstream"], ["deny:upstream", "allow"]] {
        let (d, r) = open_request(0, None).await;
        d.act
            .event(own_event(&r.id, "https://a.example.com/mcp", order[0]));
        d.act
            .event(own_event(&r.id, "https://b.example.com/mcp", order[1]));
        d.act.write_timeout(&r.id);
        r.end();
        let got: Vec<String> = log_lines(&d, 3).await.iter().map(decision).collect();
        assert_eq!(got, [order[0], order[1], CUT_AFTER_ALLOW], "{order:?}");
    }
    let (d, r) = open_request(0, None).await;
    d.act.write_timeout(&r.id);
    r.end();
    let got: Vec<String> = log_lines(&d, 1).await.iter().map(decision).collect();
    assert_eq!(got, ["deny:write_timeout"]);
}

/// A write hook that blocks until opened (opened on drop).
#[derive(Clone, Default)]
struct Held(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

impl Held {
    fn hook(&self) -> mcp_gate::accesslog::log::WriteHook {
        let g = self.clone();
        Arc::new(move || {
            let (m, c) = &*g.0;
            let mut open = m.lock().unwrap();
            while !*open {
                open = c.wait(open).unwrap();
            }
            Ok(())
        })
    }
    fn open(&self) {
        let (m, c) = &*self.0;
        *m.lock().unwrap() = true;
        c.notify_all();
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if Arc::strong_count(&self.0) == 1 {
            self.open();
        }
    }
}

/// Task 21G fix (m-2): an own `allow` that finds the log full waits for
/// room on its own task, and the timeout's extra line waits for it: it
/// never comes ahead of the allow, and says `after: allow` only once the
/// allow is queued. The log opens within the wait: the allow is written,
/// and the extra line, if any, follows it with the key (low priority: at
/// the moment the allow got its slot the queue may still be over half
/// full, and then it is dropped, M-1). Or the log stays full: the allow
/// is dropped after 50 ms, and no line claims it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_allow_counts_only_once_queued() {
    for opens in [true, false] {
        let held = Held::default();
        let (d, r) = open_request(8, Some(held.hook())).await;
        let filler = |i: usize| mcp_gate::accesslog::Line {
            decision: format!("filler-{i}"),
            ..Default::default()
        };
        // The writer takes the first and blocks on it; the rest fill the
        // queue.
        assert!(d.log.try_write(&filler(0)));
        assert!(within(Duration::from_secs(5), || d.log.slots_len_for_tests() == 0).await);
        let mut i = 1;
        while d.log.try_write(&filler(i)) {
            i += 1;
        }
        d.act
            .event(own_event(&r.id, "https://a.example.com/mcp", "allow"));
        d.act.write_timeout(&r.id);
        r.end();
        let got: Vec<String> = if opens {
            tokio::time::sleep(Duration::from_millis(10)).await;
            held.open();
            log_lines(&d, i + 1).await.iter().map(decision).collect()
        } else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            held.open();
            tokio::time::sleep(Duration::from_millis(200)).await;
            read_lines(&d.path).iter().map(decision).collect()
        };
        let allow = got.iter().position(|g| g == "allow");
        let cut: Vec<usize> = (0..got.len())
            .filter(|&k| got[k].starts_with("deny:write_timeout"))
            .collect();
        assert!(cut.len() <= 1, "{got:?}");
        match allow {
            Some(a) => {
                assert!(opens, "an allow written past its wait: {got:?}");
                for &k in &cut {
                    assert!(k > a && got[k] == CUT_AFTER_ALLOW, "{got:?}");
                }
            }
            None => {
                assert!(!opens, "the allow lost although the log opened: {got:?}");
                assert!(!got.iter().any(|g| g.contains("after")), "{got:?}");
            }
        }
    }
}

/// Task 21G re-review 1 (m-1), the dropped-allow half deterministically:
/// an own `allow` that finds the log full waits 50 ms and is dropped; the
/// log is then drained, and only then does the request time out, so the
/// extra line is written (the queue is empty) and must not claim the
/// dropped allow: plain `deny:write_timeout`, no key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_own_allow_never_claimed() {
    let held = Held::default();
    let (d, r) = open_request(8, Some(held.hook())).await;
    let filler = |i: usize| mcp_gate::accesslog::Line {
        decision: format!("filler-{i}"),
        ..Default::default()
    };
    assert!(d.log.try_write(&filler(0)));
    assert!(within(Duration::from_secs(5), || d.log.slots_len_for_tests() == 0).await);
    let mut i = 1;
    while d.log.try_write(&filler(i)) {
        i += 1;
    }
    d.act
        .event(own_event(&r.id, "https://a.example.com/mcp", "allow"));
    // Past the 50 ms wait: the allow is dropped (QueueFull).
    tokio::time::sleep(Duration::from_millis(200)).await;
    held.open();
    assert!(within(Duration::from_secs(5), || d.log.slots_len_for_tests() == 0).await);
    d.act.write_timeout(&r.id);
    r.end();
    let got: Vec<String> = log_lines(&d, i + 1).await.iter().map(decision).collect();
    assert!(!got.iter().any(|g| g == "allow"), "{got:?}");
    assert_eq!(
        got.last().map(String::as_str),
        Some("deny:write_timeout"),
        "{got:?}"
    );
}

/// A 2025-11-25 session on the aggregate (mcp.example.com): its id.
async fn agg_session(e: &Env, tok: &str) -> String {
    session_on(e, "mcp.example.com", tok, "{}").await
}

/// Fix 1, I-2, the people route (an id-less claim, never cut): the Hub
/// answered first. Alice's `portcullis__big` through the aggregate gets
/// a 12 MiB answer her client doesn't read: Go's line (allow, in the
/// call's reserved slot), then `deny:write_timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_call_answered_then_cut() {
    let e = env(|_| {}, Some(STALL)).await;
    e.hub
        .people
        .add_tool(tool("big"), Some(big_tool(BIG)))
        .unwrap();
    let tok = e.token("alice", MCP_URL, "mcp:all");
    let sid = agg_session(&e, &tok).await;
    let call = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"portcullis__big","arguments":{}}}"#;
    let h = head(
        "mcp.example.com",
        &tok,
        "2025-11-25",
        &format!("Mcp-Session-Id: {sid}\r\n"),
        call.len(),
    );
    let mut c = stalled(&e, &h, call).await;
    tokio::time::sleep(STALL + SLACK).await;
    assert!(closed(&mut c).await, "the connection stayed open");
    let lines = e.lines().await;
    assert_eq!(
        decisions(&lines, "tools/call"),
        ["allow", CUT_AFTER_ALLOW],
        "{lines:?}"
    );
}

/// Fix 1, I-2, the people route, the other order: the timeout comes
/// while the Hub still holds the call's answer (the hook's own pair,
/// `Activity::write_timeout` then `Drain::cut`, called for the request's
/// id; the id-less leg is never cut). The leg runs to its end, as Go's
/// handler does: its line (allow) keeps the reserved slot and comes
/// first, `deny:write_timeout` after it; no line is dropped, none is
/// written outside the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_call_cut_before_its_answer() {
    let ids = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let i2 = ids.clone();
    let rng: mcp_gate::server::RngFn = Arc::new(move || {
        let mut v = i2.lock().unwrap();
        let id = format!("rid{:04}", v.len());
        v.push(id.clone());
        Ok(id)
    });
    let e = Env::with_server(
        |_| {},
        move |h| h.rng = Some(rng),
        |o| o.write_stall = Some(STALL),
    )
    .await;
    let tok = e.token("alice", MCP_URL, "mcp:all");
    let sid = agg_session(&e, &tok).await;
    e.hub.st.lock().unwrap().hold_calls = true;
    let call = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"portcullis__my_apps","arguments":{}}}"#;
    let mut c = TcpStream::connect(e.addr).await.unwrap();
    c.write_all(
        head(
            "mcp.example.com",
            &tok,
            "2025-11-25",
            &format!("Mcp-Session-Id: {sid}\r\n"),
            call.len(),
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    c.write_all(call.as_bytes()).await.unwrap();
    assert!(
        within(Duration::from_secs(10), || e.hub.st.lock().unwrap().held
            >= 1)
        .await,
        "the call never reached the Hub"
    );
    let rid = ids.lock().unwrap().last().cloned().unwrap();
    e.gate.act.write_timeout(&rid);
    e.gate.drain.cut(&rid);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let early = read_lines(&e.log_path);
    assert!(
        decisions(&early, "tools/call").is_empty(),
        "a line before the call's own ({rid} of {:?}): {early:?}",
        ids.lock().unwrap()
    );
    e.hub.st.lock().unwrap().hold_calls = false;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
    let lines = e.lines().await;
    assert_eq!(
        decisions(&lines, "tools/call"),
        ["allow", CUT_AFTER_ALLOW],
        "{lines:?}"
    );
}

/// Fix 1, M-4: a request is never registered (so never gets a line from
/// the write-timeout hook) without its person, resource and method.
#[tokio::test]
async fn no_registration_without_request_info() {
    let e = env(|_| {}, None).await;
    assert!(e.gate.act.begin_for_tests(false).is_none());
    assert!(e.gate.act.begin_for_tests(true).is_some());
}
