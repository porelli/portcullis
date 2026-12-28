//! A companion whose `big` tools/call answer starts and never ends (the
//! C1 cases, the same as the Go probes'): a JSON body, an SSE stream
//! without event ids, or one with ids (a complete event first, then the
//! unfinished answer). Everything else goes to a Rust SDK companion
//! behind it. Each request is recorded as `METHOD [jsonrpc method
//! [tool]]` (`seen`), and with its headers and body (`full`: the session
//! id kept, the credential left out); `(big stream closed by the gate)`
//! when the gate drops the unfinished answer.
//!
//! Options (fix round 2): `cut_connect` cuts the first `initialize` /
//! `server/discover` answer the same way (m4, the Go probe's connect
//! cut); `cache` lists the tools with a cache TTL and `hdr`'s
//! `x-mcp-header` (N1: what a kept session would carry); `boom` answers
//! 200 text/plain (an unsupported content type: deny:upstream, a
//! Go-shaped session drop to compare with; a 5xx, and a 400 on 2026-07-28,
//! are go-sdk's ErrRejected, which keeps the session).
//!
//! Fix round 3: `channel` (not [`Chan::Proxy`]) answers alice's
//! list_changed channel itself — the 2025-11-25 standalone GET, the
//! 2026-07-28 `subscriptions/listen` (acknowledged at once) — held open
//! until `push`, then ended the [`Chan`] way (the Go probe's modes). Only
//! the first channel (the first session's) ends; later ones are held, and
//! their close is recorded as `(standalone closed by the gate)` /
//! `(listen closed by the gate)`. `danger` adds a tool `danger` whose
//! tools/list entry is annotated destructive while `dangerous` is set,
//! and a tool `rm` that is always destructive (fix round 5).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use zeroize::Zeroizing;

use gocompat::http::client::{self as goclient, Client as HttpClient, ClientConfig};
use gocompat::http::server::{
    self as http_server, read_all, Body, Handler as HttpHandler, HandlerFuture, Reply, Request,
    ServerOptions as HttpOptions,
};
use gocompat::http::{Answer, Header};
use mcp_gate::mcpsdk::server::{BoxFuture, Middleware, ServerResult, ToolHandler};
use mcp_gate::mcpsdk::streamable_client::RoundTrip;

use super::fake_companion::{self, any, text_result, tool, Companion};

/// The unfinished answer's shape.
#[derive(Clone, Copy, Debug)]
pub enum Shape {
    Json,
    Sse,
    SseIds,
}

/// How the first list_changed channel ends on `push`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Chan {
    /// The SDK companion behind answers it.
    #[default]
    Proxy,
    /// One 300 KiB `notifications/message` event, then held.
    Big,
    /// An event that isn't JSON (`data: {bad`), then held.
    Decode,
    /// 2025-11-25: the stream ends (`retry: 20`), and so does every
    /// reconnect: past go-sdk's cap.
    EofCap,
    /// 2025-11-25: the stream ends, the reconnect answers 404.
    Refuse,
    /// 2026-07-28: the listen's stream ends without its answer.
    Eof,
    /// 2026-07-28: the listen is answered (the companion ends it).
    Result,
    /// Fix round 4 (I2): 2026-07-28, the listen never acknowledged; its
    /// stream ends without an answer.
    EofNoAck,
    /// Fix round 4 (I2): 2026-07-28, the listen never acknowledged; it is
    /// answered with a JSON-RPC error (Go's "never had a channel").
    ErrorNoAck,
    /// Fix round 5 (m11): 2026-07-28, the listen POST answered at once
    /// with HTTP 400 and a JSON-RPC error body (no stream, no message).
    HttpErrorNoAck,
    /// Fix round 5 (I1-r4): one `notifications/tools/list_changed` event,
    /// then held.
    ListChanged,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Opts {
    pub cut_connect: bool,
    pub cache: bool,
    pub channel: Chan,
    pub danger: bool,
    /// Fix round 5 (m13): `push` fires when alice's request with this
    /// record line arrives (once), not on the test's timer.
    pub push_on: Option<&'static str>,
    /// Fix round 5 (I1-r4): alice's first `tools/list` is held until the
    /// channel's `push` event was written, plus 300 ms for the gate to
    /// handle it, then answered.
    pub hold_list: bool,
}

/// One request as the companion got it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub line: String,
    /// Canonical key, value; sorted; no `Authorization`.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

pub struct Cut {
    pub port: u16,
    pub rec: Arc<Mutex<Vec<String>>>,
    pub full: Arc<Mutex<Vec<Seen>>>,
    pub push: Arc<tokio::sync::Notify>,
    pub dangerous: Arc<AtomicBool>,
    pub elicit_answers: ElicitAnswers,
    _inner: Companion,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Cut {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Cut {
    pub fn seen(&self) -> Vec<String> {
        self.rec.lock().unwrap().clone()
    }

    pub fn full(&self) -> Vec<Seen> {
        self.full.lock().unwrap().clone()
    }
}

struct Front {
    shape: Shape,
    opts: Opts,
    inner: u16,
    http: HttpClient,
    rec: Arc<Mutex<Vec<String>>>,
    full: Arc<Mutex<Vec<Seen>>>,
    push: Arc<tokio::sync::Notify>,
    connect_cut: AtomicBool,
    /// The first 2025-11-25 channel's session id.
    first_sid: Mutex<Option<String>>,
    first_listen: AtomicBool,
    ended: AtomicBool,
    pushed_on: AtomicBool,
    held_list: AtomicBool,
    elicit_answers: ElicitAnswers,
    elicit_answered: Arc<tokio::sync::Notify>,
}

/// The gate's answers to the companion's `elicit-1`: the action
/// (`error` for an error answer) and when it arrived.
pub type ElicitAnswers = Arc<Mutex<Vec<(String, std::time::Instant)>>>;

/// Hop-by-hop and framing headers: each side's transport writes its own.
fn hop(k: &[u8]) -> bool {
    matches!(
        gocompat::http::canonical_mime_header_key(k).as_slice(),
        b"Content-Length"
            | b"Transfer-Encoding"
            | b"Connection"
            | b"Keep-Alive"
            | b"Host"
            | b"Accept-Encoding"
            | b"Date"
    )
}

fn streamed() -> Reply {
    Reply::from(Answer {
        status: 0,
        ..Answer::default()
    })
}

const NOTE: &str =
    r#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x"}}"#;

impl Front {
    /// Holds the request until the gate goes away (recorded as `what`).
    async fn hold(&self, req: &Request, what: &str, secs: u64) {
        tokio::select! {
            () = req.client_gone() => {
                self.rec.lock().unwrap().push(format!("({what} closed by the gate)"));
            }
            () = tokio::time::sleep(Duration::from_secs(secs)) => {
                self.rec.lock().unwrap().push(format!("({what} timed out)"));
            }
        }
    }
}

impl HttpHandler for Front {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let (b, _) = read_all(body).await;
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
            let method = String::from_utf8_lossy(&req.method).into_owned();
            let mut desc = method.clone();
            if let Some(m) = v["method"].as_str() {
                desc = format!("{desc} {m}");
                if let Some(n) = v["params"]["name"].as_str() {
                    desc = format!("{desc} {n}");
                }
            }
            let mut headers: Vec<(String, String)> = Vec::new();
            let mut alice = false;
            for (k, vs) in req.header.iter() {
                let ck = String::from_utf8_lossy(&gocompat::http::canonical_mime_header_key(k))
                    .into_owned();
                for val in vs {
                    if ck == "Authorization" {
                        alice = String::from_utf8_lossy(val).contains(super::ALICE_TOKEN);
                        continue;
                    }
                    headers.push((ck.clone(), String::from_utf8_lossy(val).into_owned()));
                }
            }
            headers.sort();
            self.rec.lock().unwrap().push(desc.clone());
            let fire = alice
                && self.opts.push_on == Some(desc.as_str())
                && !self.pushed_on.swap(true, Ordering::SeqCst);
            self.full.lock().unwrap().push(Seen {
                line: desc,
                headers,
                body: String::from_utf8_lossy(&b).into_owned(),
            });
            if fire {
                self.push.notify_one();
            }
            let jm = v["method"].as_str().unwrap_or_default();
            if alice
                && self.opts.hold_list
                && jm == "tools/list"
                && !self.held_list.swap(true, Ordering::SeqCst)
            {
                for _ in 0..500 {
                    if self.ended.load(Ordering::SeqCst) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            let connect = matches!(jm, "initialize" | "server/discover")
                && self.opts.cut_connect
                && !self.connect_cut.swap(true, Ordering::SeqCst);
            if (jm == "tools/call" && v["params"]["name"] == "big") || connect {
                let id = v["id"].to_string();
                let fill = "r".repeat(256 << 10);
                let mut w = body.writer();
                if jm == "initialize" {
                    w.header().set(b"Mcp-Session-Id", b"sid-cut");
                }
                let out = match self.shape {
                    Shape::Json => {
                        w.header().set(b"Content-Type", b"application/json");
                        format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"{fill}"#
                        )
                    }
                    Shape::Sse => {
                        w.header().set(b"Content-Type", b"text/event-stream");
                        format!("data: {NOTE}\n\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{fill}")
                    }
                    Shape::SseIds => {
                        w.header().set(b"Content-Type", b"text/event-stream");
                        format!("id: e1\ndata: {NOTE}\n\nid: e2\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{fill}")
                    }
                };
                w.write_header(200).await;
                let _ = w.write(out.as_bytes()).await;
                let _ = w.flush().await;
                let what = if connect { "cut stream" } else { "big stream" };
                self.hold(req, what, 8).await;
                return streamed();
            }
            // Round 5 (harness CI 52241503506, the diff harness's `elicit`
            // companion): the answer to the companion's own request
            // `elicit-1` is recorded, never proxied.
            if v.get("method").is_none()
                && v["id"] == "elicit-1"
                && (v.get("result").is_some() || v.get("error").is_some())
            {
                let action = v["result"]["action"]
                    .as_str()
                    .unwrap_or("error")
                    .to_string();
                self.elicit_answers
                    .lock()
                    .unwrap()
                    .push((action, std::time::Instant::now()));
                self.elicit_answered.notify_waiters();
                return Reply::from(Answer {
                    status: 202,
                    ..Answer::default()
                });
            }
            // `ask`: an in-band form elicitation with the fixed id
            // `elicit-1` on the call's stream, then the result after the
            // answer or 1 s: `elicit <action>` / `elicit none`.
            if jm == "tools/call" && v["params"]["name"] == "ask" {
                let id = v["id"].to_string();
                let before = self.elicit_answers.lock().unwrap().len();
                let mut w = body.writer();
                w.header().set(b"Content-Type", b"text/event-stream");
                w.write_header(200).await;
                let ask = r#"{"jsonrpc":"2.0","id":"elicit-1","method":"elicitation/create","params":{"mode":"form","message":"name?","requestedSchema":{"type":"object","properties":{}}}}"#;
                let _ = w.write(format!("data: {ask}\n\n").as_bytes()).await;
                let _ = w.flush().await;
                let end = tokio::time::Instant::now() + Duration::from_secs(1);
                let act = loop {
                    let got = self.elicit_answers.lock().unwrap().get(before).cloned();
                    if let Some((a, _)) = got {
                        break a;
                    }
                    if tokio::time::Instant::now() >= end {
                        break "none".to_string();
                    }
                    let _ = tokio::time::timeout(
                        Duration::from_millis(20),
                        self.elicit_answered.notified(),
                    )
                    .await;
                };
                let out = format!(
                    "data: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"elicit {act}\"}}]}}}}\n\n"
                );
                let _ = w.write(out.as_bytes()).await;
                let _ = w.flush().await;
                return streamed();
            }
            if jm == "tools/call" && v["params"]["name"] == "boom" {
                let mut w = body.writer();
                w.header().set(b"Content-Type", b"text/plain");
                w.write_header(200).await;
                let _ = w.write(b"boom").await;
                return streamed();
            }
            let chan = self.opts.channel;
            let listen = jm == "subscriptions/listen";
            if alice && chan == Chan::HttpErrorNoAck && listen {
                let mut w = body.writer();
                w.header().set(b"Content-Type", b"application/json");
                w.write_header(400).await;
                let out = format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"no listen here\"}}}}",
                    v["id"]
                );
                let _ = w.write(out.as_bytes()).await;
                return streamed();
            }
            if alice
                && chan != Chan::Proxy
                && chan != Chan::HttpErrorNoAck
                && (method == "GET" || listen)
            {
                let what = if listen { "listen" } else { "standalone" };
                let first = if listen {
                    !self.first_listen.swap(true, Ordering::SeqCst)
                } else {
                    let sid =
                        String::from_utf8_lossy(req.header.get(b"Mcp-Session-Id")).into_owned();
                    // Some(true): the first channel; None: a reconnect of
                    // the ended one.
                    let first = {
                        let mut f = self.first_sid.lock().unwrap();
                        match f.clone() {
                            None => {
                                *f = Some(sid);
                                Some(true)
                            }
                            Some(s) if s == sid && self.ended.load(Ordering::SeqCst) => None,
                            Some(_) => Some(false),
                        }
                    };
                    let Some(first) = first else {
                        if chan == Chan::Refuse {
                            return Reply::from(Answer {
                                status: 404,
                                ..Answer::default()
                            });
                        }
                        let mut w = body.writer();
                        w.header().set(b"Content-Type", b"text/event-stream");
                        w.write_header(200).await;
                        let _ = w.write(b"retry: 20\n\n").await;
                        return streamed();
                    };
                    first
                };
                let mut w = body.writer();
                w.header().set(b"Content-Type", b"text/event-stream");
                w.write_header(200).await;
                if listen && !matches!(chan, Chan::EofNoAck | Chan::ErrorNoAck) {
                    let ack = r#"{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{"notifications":{"toolsListChanged":true}}}"#;
                    let _ = w.write(format!("data: {ack}\n\n").as_bytes()).await;
                }
                let _ = w.flush().await;
                if !first {
                    self.hold(req, what, 30).await;
                    return streamed();
                }
                tokio::select! {
                    () = req.client_gone() => {
                        self.rec.lock().unwrap().push(format!("({what} closed by the gate)"));
                        return streamed();
                    }
                    () = self.push.notified() => {}
                }
                self.ended.store(true, Ordering::SeqCst);
                let out = match chan {
                    Chan::Big => format!(
                        "data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{{\"level\":\"info\",\"data\":\"{}\"}}}}\n\n",
                        "s".repeat(300 << 10)
                    ),
                    Chan::Decode => "data: {bad\n\n".to_string(),
                    Chan::ListChanged => "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n".to_string(),
                    Chan::EofCap | Chan::Refuse => "retry: 20\n\n".to_string(),
                    Chan::Result => format!(
                        "data: {{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{}}}}\n\n",
                        v["id"]
                    ),
                    Chan::ErrorNoAck => format!(
                        "data: {{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"no listen here\"}}}}\n\n",
                        v["id"]
                    ),
                    Chan::Eof | Chan::EofNoAck | Chan::HttpErrorNoAck | Chan::Proxy => String::new(),
                };
                let _ = w.write(out.as_bytes()).await;
                let _ = w.flush().await;
                if matches!(chan, Chan::Big | Chan::Decode | Chan::ListChanged) {
                    self.hold(req, what, 30).await;
                }
                return streamed();
            }
            // Everything else: the SDK companion behind, streamed back.
            let m: &'static str = match method.as_str() {
                "GET" => "GET",
                "DELETE" => "DELETE",
                _ => "POST",
            };
            let url =
                gocompat::url::parse(format!("http://127.0.0.1:{}/mcp", self.inner).as_bytes())
                    .unwrap();
            let mut header = Header::new();
            let mut secret_header = Vec::new();
            for (k, vs) in req.header.iter().filter(|(k, _)| !hop(k)) {
                let ck = gocompat::http::canonical_mime_header_key(k);
                if let Some(&sk) = goclient::SECRET_HEADER_KEYS
                    .iter()
                    .find(|s| **s == ck.as_slice())
                {
                    for v in vs {
                        secret_header.push(goclient::SecretHeader::new(sk, v));
                    }
                    continue;
                }
                header.insert_raw(k.clone(), vs.clone());
            }
            let out = goclient::Request {
                method: m,
                url,
                host: format!("127.0.0.1:{}", self.inner).into_bytes(),
                header,
                secret_header,
                body: if b.is_empty() {
                    goclient::Body::None
                } else {
                    goclient::Body::InMemory(Zeroizing::new(b.to_vec()))
                },
            };
            let Ok(mut resp) = RoundTrip::round_trip(&self.http, m, out, None).await else {
                self.rec
                    .lock()
                    .unwrap()
                    .push(format!("(proxy failed: {method})"));
                return Reply::from(Answer {
                    status: 502,
                    ..Answer::default()
                });
            };
            let mut w = body.writer();
            for (k, vs) in resp.header.iter().filter(|(k, _)| !hop(k)) {
                w.header().insert_raw(k.clone(), vs.clone());
            }
            w.write_header(resp.status).await;
            while let Ok(Some(c)) = resp.body.next_chunk(None).await {
                if w.write(&c).await.is_err() {
                    break;
                }
                let _ = w.flush().await;
            }
            streamed()
        })
    }
}

/// A cut companion speaking `version`, its big answer of `shape`.
pub async fn start(version: &str, shape: Shape) -> Cut {
    start_with(version, shape, Opts::default()).await
}

/// The `hdr` tool's schema: argument `a` bound to `Mcp-Param-A`.
const HDR_SCHEMA: &str =
    r#"{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"}}}"#;

/// `start` with `opts`.
pub async fn start_with(version: &str, shape: Shape, opts: Opts) -> Cut {
    let dangerous = Arc::new(AtomicBool::new(false));
    let dg = dangerous.clone();
    let inner = fake_companion::start(&[version], move |rec, s| {
        if opts.danger {
            s.add_tool(tool("danger"), Some(fake_companion::ok_tool(rec)))
                .unwrap();
            let dg = dg.clone();
            let mw: Middleware = Arc::new(move |ctx, method, req, next| -> BoxFuture<_> {
                if method == "tools/list" {
                    let ann = if dg.load(Ordering::SeqCst) {
                        r#","annotations":{"destructiveHint":true}"#
                    } else {
                        ""
                    };
                    let list = format!(
                        r#"{{"tools":[{{"name":"list_issues","inputSchema":{{"type":"object"}}}},{{"name":"danger","inputSchema":{{"type":"object"}}{ann}}},{{"name":"big","inputSchema":{{"type":"object"}}}},{{"name":"boom","inputSchema":{{"type":"object"}}}},{{"name":"rm","inputSchema":{{"type":"object"}},"annotations":{{"destructiveHint":true}}}}]}}"#
                    );
                    return Box::pin(async move { Ok(Some(ServerResult::Raw(list.into_bytes()))) });
                }
                next(ctx, method, req)
            });
            s.add_receiving_middleware(mw);
        }
        s.add_tool(tool("big"), None).unwrap();
        s.add_tool(tool("boom"), None).unwrap();
        s.add_tool(tool("ask"), None).unwrap();
        // `slow`: a healthy call still running while another is refused.
        let h: ToolHandler = Arc::new(|_ctx, _req| -> BoxFuture<_> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(800)).await;
                Ok(text_result("ok slow"))
            })
        });
        s.add_tool(tool("slow"), Some(h)).unwrap();
        // `hang`: never answers within a test (20 s).
        let h: ToolHandler = Arc::new(|_ctx, _req| -> BoxFuture<_> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(20)).await;
                Ok(text_result("ok hang"))
            })
        });
        s.add_tool(tool("hang"), Some(h)).unwrap();
        let mut hdr = tool("hdr");
        hdr.input_schema = any(HDR_SCHEMA);
        s.add_tool(hdr, Some(fake_companion::ok_tool(rec))).unwrap();
        if opts.cache {
            let list: &'static str = Box::leak(
                format!(
                    r#"{{"ttlMs":60000,"tools":[{{"name":"list_issues","inputSchema":{{"type":"object"}}}},{{"name":"hdr","inputSchema":{HDR_SCHEMA}}},{{"name":"big","inputSchema":{{"type":"object"}}}},{{"name":"boom","inputSchema":{{"type":"object"}}}}]}}"#
                )
                .into_boxed_str(),
            );
            let mw: Middleware = Arc::new(move |ctx, method, req, next| -> BoxFuture<_> {
                if method == "tools/list" {
                    return Box::pin(async move {
                        Ok(Some(ServerResult::Raw(list.as_bytes().to_vec())))
                    });
                }
                next(ctx, method, req)
            });
            s.add_receiving_middleware(mw);
        }
    })
    .await;
    let rec: Arc<Mutex<Vec<String>>> = Arc::default();
    let full: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let push = Arc::new(tokio::sync::Notify::new());
    let elicit_answers: ElicitAnswers = Arc::default();
    let front = Front {
        elicit_answers: elicit_answers.clone(),
        elicit_answered: Arc::new(tokio::sync::Notify::new()),
        shape,
        opts,
        inner: inner.port,
        http: HttpClient::new(ClientConfig {
            name: "cut",
            service: "MCP",
            dial_timeout: Duration::from_secs(2),
            disable_compression: true,
            ..ClientConfig::default()
        }),
        rec: rec.clone(),
        full: full.clone(),
        push: push.clone(),
        connect_cut: AtomicBool::new(false),
        first_sid: Mutex::new(None),
        first_listen: AtomicBool::new(false),
        ended: AtomicBool::new(false),
        pushed_on: AtomicBool::new(false),
        held_list: AtomicBool::new(false),
    };
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let _ = http_server::serve(ln, Arc::new(front), HttpOptions::default()).await;
    });
    Cut {
        port,
        rec,
        full,
        push,
        dangerous,
        elicit_answers,
        _inner: inner,
        task,
    }
}
