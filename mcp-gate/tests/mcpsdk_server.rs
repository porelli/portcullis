#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! go-sdk's server side (Task 14) against the oracle
//! (internal/mcpsdk/oracle_streamable_test.go `TestOracleStreamable`):
//! the raw HTTP scripts replayed against the Rust `Server` +
//! `streamable_server::Handler` behind `auth::require_bearer_token`
//! (`streamable_server_vectors`), AddTool's refusals
//! (`add_tool_refusals_match_go`), and the behaviours a script can't pin
//! by itself: session binding, the list-changed debounce, 17 concurrent
//! initializes against a 16-session cap built on the SDK's primitives,
//! and Elicit's 60 s deadline on paused time.

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use common::{load_obj, load_obj_gz, Mismatches};
use serde_json::Value as Json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use gocompat::http::server::{self as http_server, ServerOptions as HttpOptions};
use gocompat::json::Value;
use mcp_gate::mcpsdk::auth::{self, TokenInfo, Verifier, VerifyError};
use mcp_gate::mcpsdk::elicit_schema;
use mcp_gate::mcpsdk::jsonrpc::{Id, Message};
use mcp_gate::mcpsdk::protocol::{self, CallToolResult, ElicitParams, GoAny, Implementation, Tool};
use mcp_gate::mcpsdk::server::{
    BoxFuture, Capabilities, Connection, Ctx, InitInfo, Middleware, RpcError, Server,
    ServerOptions, SessionState, ToolHandler, WriteError,
};
use mcp_gate::mcpsdk::streamable_client::{
    BoxFuture as RtFuture, RoundTrip, RtError, RtResponse, Transport,
};
use mcp_gate::mcpsdk::streamable_server::{Handler, HandlerOptions};

// ------------------------------------------------------------- the server

fn any(src: &str) -> GoAny {
    let mut g = GoAny(Value::Null);
    protocol::sdk_unmarshal(src.as_bytes(), &mut g).expect("schema");
    g
}

fn tool(name: &str, description: &str) -> Tool {
    Tool {
        name: name.to_string(),
        description: description.to_string(),
        input_schema: any(r#"{"type":"object"}"#),
        ..Tool::default()
    }
}

fn result_of(json: &str) -> CallToolResult {
    CallToolResult {
        structured_content: Some(any(json).0),
        ..CallToolResult::default()
    }
}

fn empty_tool() -> ToolHandler {
    Arc::new(|_ctx, _req| -> BoxFuture<_> { Box::pin(async { Ok(CallToolResult::default()) }) })
}

/// `ssServer`: the aggregate's shape.
fn ss_server() -> Server {
    let s = Server::new(
        Implementation {
            name: "portcullis-mcp-gate".to_string(),
            title: "All my apps on Portcullis".to_string(),
            version: "1".to_string(),
            ..Implementation::default()
        },
        ServerOptions {
            capabilities: Some(Capabilities {
                tools: Some(true),
                resources: Some((true, false)),
                prompts: Some(true),
                ..Capabilities::default()
            }),
            supported_protocol_versions: vec![
                "2025-06-18".to_string(),
                "2025-11-25".to_string(),
                "2026-07-28".to_string(),
            ],
            page_size: 2,
            ..ServerOptions::default()
        },
    );
    for n in ["t0", "t1", "t2"] {
        let json = format!(r#"{{"tool":"{n}"}}"#);
        let h: ToolHandler = Arc::new(move |_ctx, _req| -> BoxFuture<_> {
            let r = result_of(&json);
            Box::pin(async move { Ok(r) })
        });
        s.add_tool(tool(n, &format!("tool {n}")), Some(h))
            .expect("add");
    }
    let el: ToolHandler = Arc::new(|ctx, req| -> BoxFuture<_> {
        Box::pin(async move {
            let p = ElicitParams {
                message: "ok?".to_string(),
                ..ElicitParams::default()
            };
            match req.session.elicit(&ctx, &p, Duration::from_secs(60)).await {
                Ok(r) => Ok(result_of(&format!(r#"{{"action":"{}"}}"#, r.action))),
                Err(e) => Err(RpcError::plain(e.0)),
            }
        })
    });
    s.add_tool(tool("elicit", ""), Some(el)).expect("add");
    s
}

/// `ssSlow.add`: slow (200 ms or its context's end, counted),
/// slowstate (the counts) and elicitschema (nextcloud-mcp-server's
/// LoginConfirmation form).
fn add_slow(s: &Server) {
    // roots/list_changed holds the handler queue for 300 ms.
    let mw: Middleware = Arc::new(|ctx, method, req, next| -> BoxFuture<_> {
        Box::pin(async move {
            if method == "notifications/roots/list_changed" {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            next(ctx, method, req).await
        })
    });
    s.add_receiving_middleware(mw);
    let closeme: ToolHandler = Arc::new(|_ctx, req| -> BoxFuture<_> {
        let session = req.session.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            session.close().await;
        });
        Box::pin(async { Ok(result_of(r#"{"closing":true}"#)) })
    });
    s.add_tool(tool("closeme", ""), Some(closeme)).expect("add");
    // closelater closes the session 150 ms after it answers.
    let closelater: ToolHandler = Arc::new(|_ctx, req| -> BoxFuture<_> {
        let session = req.session.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            session.close().await;
        });
        Box::pin(async { Ok(result_of(r#"{"closing":true}"#)) })
    });
    s.add_tool(tool("closelater", ""), Some(closelater))
        .expect("add");
    let counts = Arc::new(std::sync::Mutex::new((0u32, 0u32)));
    // slow (200 ms), mid (450 ms) and hold (2 s), each until its
    // context ends.
    for (name, ms) in [("slow", 200), ("mid", 450), ("hold", 2000)] {
        let c1 = counts.clone();
        let h: ToolHandler = Arc::new(move |ctx, _req| -> BoxFuture<_> {
            let counts = c1.clone();
            Box::pin(async move {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(ms)) => {}
                    _ = ctx.cancel.done() => {}
                }
                let mut g = counts.lock().unwrap();
                g.0 += 1;
                if ctx.cancel.is_done() {
                    g.1 += 1;
                }
                Ok(result_of(r#"{"slow":true}"#))
            })
        });
        s.add_tool(tool(name, ""), Some(h)).expect("add");
    }
    let state: ToolHandler = Arc::new(move |_ctx, _req| -> BoxFuture<_> {
        let (done, cancelled) = *counts.lock().unwrap();
        let r = result_of(&format!(r#"{{"done":{done},"cancelled":{cancelled}}}"#));
        Box::pin(async move { Ok(r) })
    });
    s.add_tool(tool("slowstate", ""), Some(state)).expect("add");
    let el: ToolHandler = Arc::new(|ctx, req| -> BoxFuture<_> {
        Box::pin(async move {
            let p = ElicitParams {
                message: "log in".to_string(),
                requested_schema: any(
                    r#"{"description":"Schema for login confirmation elicitation.","properties":{"acknowledged":{"default":false,"description":"Check this box after completing login at the provided URL","title":"Acknowledged","type":"boolean"}},"title":"LoginConfirmation","type":"object"}"#,
                ),
                ..ElicitParams::default()
            };
            match req.session.elicit(&ctx, &p, Duration::from_secs(60)).await {
                Ok(r) => {
                    let content =
                        String::from_utf8(gocompat::json::marshal(&r.content)).expect("utf-8");
                    let action =
                        String::from_utf8(gocompat::json::marshal(&r.action)).expect("utf-8");
                    Ok(result_of(&format!(
                        r#"{{"action":{action},"content":{content}}}"#
                    )))
                }
                Err(e) => Err(RpcError::plain(e.0)),
            }
        })
    });
    s.add_tool(tool("elicitschema", ""), Some(el)).expect("add");
}

fn ss_verifier() -> Verifier {
    Arc::new(|_req, token| {
        let now = SystemTime::now();
        let hour = Duration::from_secs(3600);
        let user = |u: &str, exp: Option<SystemTime>| {
            Ok(Some(TokenInfo {
                user_id: u.to_string(),
                expiration: exp,
                ..TokenInfo::default()
            }))
        };
        match token {
            b"tok-alice" => user("alice", Some(now + hour)),
            b"tok-bob" => user("bob", Some(now + hour)),
            b"tok-expired" => user("alice", Some(now - hour)),
            b"tok-noexp" => user("alice", None),
            b"tok-invalid" => Err(VerifyError::InvalidToken(
                "invalid token: bad signature".to_string(),
            )),
            b"tok-oauth" => Err(VerifyError::OAuth("oauth error: bad request".to_string())),
            b"tok-nil" => Ok(None),
            _ => Err(VerifyError::Other("no identity".to_string())),
        }
    })
}

struct Running {
    addr: std::net::SocketAddr,
    server: Server,
    handler: Handler,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_with(server: Server, stateless: bool) -> Running {
    let opts = HandlerOptions {
        stateless,
        session_timeout: (!stateless).then(|| Duration::from_secs(600)),
        max_body: 8_388_608,
        ..HandlerOptions::default()
    };
    let s2 = server.clone();
    let handler = Handler::new(Arc::new(move |_| Some(s2.clone())), opts);
    let wrapped = auth::require_bearer_token(ss_verifier(), handler.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let _ = http_server::serve(listener, Arc::new(wrapped), HttpOptions::default()).await;
    });
    Running {
        addr,
        server,
        handler,
        task,
    }
}

async fn start(stateless: bool) -> Running {
    start_with(ss_server(), stateless).await
}

// ------------------------------------------------------------- the client

/// `textproto.CanonicalMIMEHeaderKey` for the keys a server writes.
fn canonical(k: &str) -> String {
    let mut out = String::new();
    let mut upper = true;
    for c in k.chars() {
        out.push(if upper {
            c.to_ascii_uppercase()
        } else {
            c.to_ascii_lowercase()
        });
        upper = c == '-';
    }
    out
}

enum Framing {
    Length(u64),
    Chunked { left: u64, done: bool },
    Close,
}

struct Resp {
    status: u16,
    /// `resp.Close`: a Connection header with the close token.
    close: bool,
    header: BTreeMap<String, Vec<String>>,
    te: Vec<String>,
    r: BufReader<TcpStream>,
    framing: Framing,
}

impl Resp {
    /// The next bytes of the body (empty at its end).
    async fn chunk(&mut self) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        match &mut self.framing {
            Framing::Length(0) => Vec::new(),
            Framing::Length(n) => {
                let want = (*n).min(4096) as usize;
                let got = self.r.read(&mut buf[..want]).await.expect("read");
                assert!(got > 0, "body cut short");
                *n -= got as u64;
                buf.truncate(got);
                buf
            }
            Framing::Close => {
                let got = self.r.read(&mut buf).await.expect("read");
                buf.truncate(got);
                buf
            }
            Framing::Chunked { left, done } => {
                if *done {
                    return Vec::new();
                }
                if *left == 0 {
                    let mut line = String::new();
                    self.r.read_line(&mut line).await.expect("chunk size");
                    let size = u64::from_str_radix(line.trim_end().split(';').next().unwrap(), 16)
                        .unwrap_or_else(|_| panic!("chunk size {line:?}"));
                    if size == 0 {
                        // Trailers, then the blank line.
                        loop {
                            let mut t = String::new();
                            self.r.read_line(&mut t).await.expect("trailer");
                            if t == "\r\n" || t.is_empty() {
                                break;
                            }
                        }
                        *done = true;
                        return Vec::new();
                    }
                    *left = size;
                }
                let want = (*left).min(4096) as usize;
                let got = self.r.read(&mut buf[..want]).await.expect("read");
                assert!(got > 0, "chunk cut short");
                *left -= got as u64;
                if *left == 0 {
                    let mut crlf = [0u8; 2];
                    self.r.read_exact(&mut crlf).await.expect("crlf");
                }
                buf.truncate(got);
                buf
            }
        }
    }

    async fn read_all(&mut self) -> String {
        let mut out = Vec::new();
        loop {
            let c = self.chunk().await;
            if c.is_empty() {
                break;
            }
            out.extend_from_slice(&c);
        }
        String::from_utf8(out).expect("utf-8 body")
    }
}

/// A stream left open: the body's bytes read so far, served line by line.
struct Open {
    resp: Resp,
    pending: Vec<u8>,
}

impl Open {
    async fn line(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(i) = self.pending.iter().position(|b| *b == b'\n') {
                let rest = self.pending.split_off(i + 1);
                return Some(std::mem::replace(&mut self.pending, rest));
            }
            let c = self.resp.chunk().await;
            if c.is_empty() {
                return None;
            }
            self.pending.extend_from_slice(&c);
        }
    }

    /// `ssFrames`: n SSE frames, each ending with a blank line.
    async fn frames(&mut self, n: usize) -> String {
        let mut out = Vec::new();
        let mut got = 0;
        while got < n {
            let line = self.line().await.expect("stream ended before the frames");
            if line.len() == 1 {
                got += 1;
            }
            out.extend_from_slice(&line);
        }
        String::from_utf8(out).expect("utf-8")
    }

    async fn rest(&mut self) -> String {
        let mut out = std::mem::take(&mut self.pending);
        loop {
            let c = self.resp.chunk().await;
            if c.is_empty() {
                break;
            }
            out.extend_from_slice(&c);
        }
        String::from_utf8(out).expect("utf-8")
    }
}

/// `ssRequest`.
fn request_bytes(step: &Json, sid: &str) -> Vec<u8> {
    let method = step["method"].as_str().unwrap();
    let mut b = format!("{method} /mcp HTTP/1.1\r\nHost: gate.test\r\n");
    for h in step["headers"].as_array().into_iter().flatten() {
        let v = h[1].as_str().unwrap().replace("{sid}", sid);
        b.push_str(&format!("{}: {v}\r\n", h[0].as_str().unwrap()));
    }
    let mut body = step["body"].as_str().unwrap_or("").to_string();
    let pad = step["pad"].as_u64().unwrap_or(0);
    if pad > 0 {
        body.push_str(&"x".repeat(pad as usize));
        body.push_str("\"}}");
    }
    if method == "POST" || !body.is_empty() {
        b.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    b.push_str("\r\n");
    let mut out = b.into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

async fn send(addr: std::net::SocketAddr, raw: &[u8], head_method: &str) -> Resp {
    let mut c = TcpStream::connect(addr).await.expect("dial");
    c.write_all(raw).await.expect("write");
    read_resp(c, head_method).await
}

/// `http.ReadResponse` on a connection whose request was written.
async fn read_resp(c: TcpStream, head_method: &str) -> Resp {
    let mut r = BufReader::new(c);
    let mut line = String::new();
    r.read_line(&mut line).await.expect("status line");
    let status: u16 = line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("status line {line:?}"));
    let mut header: BTreeMap<String, Vec<String>> = BTreeMap::new();
    loop {
        let mut h = String::new();
        r.read_line(&mut h).await.expect("header");
        let h = h.trim_end_matches(['\r', '\n']);
        if h.is_empty() {
            break;
        }
        let (k, v) = h.split_once(':').expect("header line");
        header
            .entry(canonical(k))
            .or_default()
            .push(v.trim_matches([' ', '\t']).to_string());
    }
    // Go's ReadResponse (transfer.go shouldClose) drops a Connection
    // header carrying the close token (and sets resp.Close).
    let close = header.get("Connection").is_some_and(|vs| {
        vs.iter().any(|v| {
            v.split(',')
                .any(|t| gocompat::strings::to_lower(t.trim().as_bytes()) == b"close")
        })
    });
    if close {
        header.remove("Connection");
    }
    let mut te = Vec::new();
    let framing = if let Some(t) = header.remove("Transfer-Encoding") {
        te = t;
        header.remove("Content-Length");
        Framing::Chunked {
            left: 0,
            done: false,
        }
    } else if status == 204 || status == 304 || head_method == "HEAD" {
        Framing::Length(0)
    } else if let Some(n) = header.get("Content-Length") {
        Framing::Length(n[0].parse().expect("length"))
    } else {
        Framing::Close
    };
    Resp {
        status,
        close,
        header,
        te,
        r,
        framing,
    }
}

// ---------------------------------------------------------------- vectors

fn header_of(v: &Json) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    if let Some(m) = v.as_object() {
        for (k, vs) in m {
            out.insert(
                k.clone(),
                vs.as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap().to_string())
                    .collect(),
            );
        }
    }
    out
}

fn str_list(v: &Json) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(20)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streamable_server_vectors() {
    let v = load_obj_gz("oracle/streamable_server.json.gz");
    // R16's pins: a step's Go data and Rust's in its place.
    let mut pins: BTreeMap<(String, usize), Json> = BTreeMap::new();
    for pin in load_obj(R16_PINS)["cases"].as_array().unwrap() {
        let key = (
            pin["name"].as_str().unwrap().to_string(),
            pin["step"].as_u64().unwrap() as usize,
        );
        pins.insert(key, pin.clone());
    }
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().expect("cases") {
        let name = c["name"].as_str().unwrap();
        let run = start(c["server"].as_str().unwrap() == "stateless").await;
        let mut open: BTreeMap<String, Open> = BTreeMap::new();
        let mut sent: BTreeMap<String, TcpStream> = BTreeMap::new();
        let mut sid = String::new();
        for (i, step) in c["steps"].as_array().unwrap().iter().enumerate() {
            let what = format!("{name} step {i}");
            let op = step["op"].as_str().unwrap();
            let mut got_data = String::new();
            match op {
                "req" | "open" | "recv" => {
                    m.checked();
                    let mut resp = if op == "recv" {
                        // The answer to a "send", read now.
                        let c = sent.remove(step["h"].as_str().unwrap()).unwrap();
                        tokio::time::timeout(Duration::from_secs(10), read_resp(c, "POST"))
                            .await
                            .unwrap_or_else(|_| panic!("{what}: no answer"))
                    } else {
                        let method = step["method"].as_str().unwrap();
                        send(run.addr, &request_bytes(step, &sid), method).await
                    };
                    if let Some(s) = resp.header.get_mut("Mcp-Session-Id") {
                        sid = s[0].clone();
                        s[0] = "{sid}".to_string();
                    }
                    resp.header.remove("Date");
                    let want_status = step["status"].as_u64().unwrap() as u16;
                    if resp.status != want_status {
                        m.add(format!("{what}: status {} (Go {want_status})", resp.status));
                    }
                    let want_header = header_of(&step["header"]);
                    if resp.header != want_header {
                        m.add(format!(
                            "{what}: header\n  rust {:?}\n  go   {want_header:?}",
                            resp.header
                        ));
                    }
                    let want_close = step["close"].as_bool().unwrap_or(false);
                    if resp.close != want_close {
                        m.add(format!("{what}: close {} (Go {want_close})", resp.close));
                    }
                    let want_te = str_list(&step["te"]);
                    if resp.te != want_te {
                        m.add(format!(
                            "{what}: transfer encoding {:?} (Go {want_te:?})",
                            resp.te
                        ));
                    }
                    if op != "open" {
                        got_data = tokio::time::timeout(Duration::from_secs(10), resp.read_all())
                            .await
                            .unwrap_or_else(|_| panic!("{what}: body never ended"));
                    } else {
                        open.insert(
                            step["h"].as_str().unwrap().to_string(),
                            Open {
                                resp,
                                pending: Vec::new(),
                            },
                        );
                    }
                }
                "frames" => {
                    m.checked();
                    let o = open.get_mut(step["h"].as_str().unwrap()).unwrap();
                    let n = step["n"].as_u64().unwrap() as usize;
                    got_data = tokio::time::timeout(Duration::from_secs(10), o.frames(n))
                        .await
                        .unwrap_or_else(|_| panic!("{what}: frames never came"));
                }
                "rest" => {
                    m.checked();
                    let mut o = open.remove(step["h"].as_str().unwrap()).unwrap();
                    got_data = tokio::time::timeout(Duration::from_secs(10), o.rest())
                        .await
                        .unwrap_or_else(|_| panic!("{what}: stream never ended"));
                }
                "send" => {
                    // The request alone, nothing read.
                    let mut c = TcpStream::connect(run.addr).await.expect("dial");
                    c.write_all(&request_bytes(step, &sid))
                        .await
                        .expect("write");
                    sent.insert(step["h"].as_str().unwrap().to_string(), c);
                }
                "close" => {
                    let h = step["h"].as_str().unwrap();
                    open.remove(h);
                    sent.remove(h);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                "sleep" => {
                    tokio::time::sleep(Duration::from_millis(step["n"].as_u64().unwrap())).await;
                }
                "addslow" => add_slow(&run.server),
                "addtool" => {
                    let n = step["tool"].as_str().unwrap();
                    run.server
                        .add_tool(tool(n, ""), Some(empty_tool()))
                        .unwrap();
                }
                "removetool" => {
                    run.server.remove_tools(&[step["tool"].as_str().unwrap()]);
                }
                other => panic!("{what}: op {other}"),
            }
            let mut want_data = step["data"].as_str().unwrap_or("").to_string();
            if let Some(pin) = pins.remove(&(name.to_string(), i)) {
                assert_eq!(
                    pin["go"].as_str().unwrap(),
                    want_data,
                    "{what}: the pin's Go value is not the vector's"
                );
                want_data = pin["rust"].as_str().unwrap().to_string();
            }
            if got_data != want_data {
                m.add(format!(
                    "{what} ({op}): data\n  rust {got_data:?}\n  go   {want_data:?}"
                ));
            }
            settle().await;
        }
        drop(open);
        drop(sent);
        run.handler.close_all().await;
    }
    assert!(pins.is_empty(), "{R16_PINS}: pins on no step: {pins:?}");
    m.finish("streamable_server");
}

/// PORTING.md R16.
const R16_PINS: &str = "accepted/server_r16_queued_call.json";

#[test]
fn add_tool_refusals_match_go() {
    let v = load_obj_gz("oracle/streamable_server.json.gz");
    let mut m = Mismatches::default();
    for c in v["add_tool"].as_array().expect("add_tool") {
        m.checked();
        let schema = match c["schema"].as_str() {
            None => GoAny(Value::Null),
            Some(s) => any(s),
        };
        let s = Server::new(
            Implementation {
                name: "x".to_string(),
                version: "1".to_string(),
                ..Implementation::default()
            },
            ServerOptions::default(),
        );
        let t = Tool {
            name: "t".to_string(),
            input_schema: schema,
            ..Tool::default()
        };
        let got = match s.add_tool(t, Some(empty_tool())) {
            Ok(()) => String::new(),
            Err(e) => e.0,
        };
        let want = str_list(&c["errs"]);
        if !want.contains(&got) {
            m.add(format!(
                "schema {}: Rust {got:?}, Go one of {want:?}",
                c["schema"]
            ));
        }
    }
    m.finish("add_tool");
}

// --------------------------------------------------------- the behaviours

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{}},"clientInfo":{"name":"c","version":"1"}}}"#;

fn post(body: &str, token: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut b = format!(
        "POST /mcp HTTP/1.1\r\nHost: gate.test\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nAuthorization: Bearer {token}\r\n"
    );
    for (k, v) in extra {
        b.push_str(&format!("{k}: {v}\r\n"));
    }
    b.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    b.into_bytes()
}

async fn initialize(addr: std::net::SocketAddr, token: &str) -> String {
    let mut r = send(addr, &post(INIT, token, &[]), "POST").await;
    assert_eq!(r.status, 200);
    let sid = r.header["Mcp-Session-Id"][0].clone();
    r.read_all().await;
    let inited = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let mut r = send(
        addr,
        &post(
            inited,
            token,
            &[
                ("Mcp-Session-Id", &sid),
                ("Mcp-Protocol-Version", "2025-11-25"),
            ],
        ),
        "POST",
    )
    .await;
    assert_eq!(r.status, 202);
    r.read_all().await;
    sid
}

async fn ping(addr: std::net::SocketAddr, token: &str, sid: &str) -> (u16, String) {
    let body = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
    let mut r = send(
        addr,
        &post(
            body,
            token,
            &[
                ("Mcp-Session-Id", sid),
                ("Mcp-Protocol-Version", "2025-11-25"),
            ],
        ),
        "POST",
    )
    .await;
    let s = r.status;
    (s, r.read_all().await)
}

#[tokio::test]
async fn session_bound_to_user_id() {
    let run = start(false).await;
    let sid = initialize(run.addr, "tok-alice").await;
    assert_eq!(
        ping(run.addr, "tok-bob", &sid).await,
        (403, "session user mismatch\n".to_string())
    );
    let (s, body) = ping(run.addr, "tok-alice", &sid).await;
    assert_eq!(s, 200, "{body}");
    // Bob can't end Alice's session either.
    let del = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: gate.test\r\nAuthorization: Bearer tok-bob\r\nMcp-Session-Id: {sid}\r\n\r\n"
    );
    let mut r = send(run.addr, del.as_bytes(), "DELETE").await;
    assert_eq!(r.status, 403);
    r.read_all().await;
    assert_eq!(run.handler.session_ids(), vec![sid]);
}

#[tokio::test]
async fn unknown_session_404() {
    let run = start(false).await;
    assert_eq!(
        ping(run.addr, "tok-alice", "nope").await,
        (404, "session not found\n".to_string())
    );
    let sid = initialize(run.addr, "tok-alice").await;
    let del = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: gate.test\r\nAuthorization: Bearer tok-alice\r\nMcp-Session-Id: {sid}\r\n\r\n"
    );
    let mut r = send(run.addr, del.as_bytes(), "DELETE").await;
    assert_eq!(r.status, 204);
    r.read_all().await;
    assert_eq!(ping(run.addr, "tok-alice", &sid).await.0, 404);
    assert!(run.handler.session_ids().is_empty());
}

const META26: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;

#[tokio::test]
async fn stateless_2026_07_28() {
    let run = start(true).await;
    let body =
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{{{META26}}}}}"#);
    let mut r = send(
        run.addr,
        &post(
            &body,
            "tok-alice",
            &[
                ("Mcp-Protocol-Version", "2026-07-28"),
                ("Mcp-Method", "server/discover"),
            ],
        ),
        "POST",
    )
    .await;
    assert_eq!(r.status, 200);
    let text = r.read_all().await;
    assert!(text.contains(r#""resultType":"complete""#), "{text}");
    assert!(text.contains(r#""supportedVersions":["#), "{text}");
    assert!(
        run.handler.session_ids().is_empty(),
        "stateless keeps no session"
    );

    // The stateful server refuses 2026-07-28 requests.
    let run = start(false).await;
    let sid = initialize(run.addr, "tok-alice").await;
    let body = format!(r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{{META26}}}}}"#);
    let mut r = send(
        run.addr,
        &post(
            &body,
            "tok-alice",
            &[
                ("Mcp-Session-Id", &sid),
                ("Mcp-Protocol-Version", "2026-07-28"),
                ("Mcp-Method", "tools/list"),
            ],
        ),
        "POST",
    )
    .await;
    assert_eq!(r.status, 400);
    assert!(r.read_all().await.contains("-32022"));
}

async fn open_get(addr: std::net::SocketAddr, sid: &str) -> Open {
    let get = format!(
        "GET /mcp HTTP/1.1\r\nHost: gate.test\r\nAccept: text/event-stream\r\nAuthorization: Bearer tok-alice\r\nMcp-Session-Id: {sid}\r\n\r\n"
    );
    let resp = send(addr, get.as_bytes(), "GET").await;
    assert_eq!(resp.status, 200);
    let mut o = Open {
        resp,
        pending: Vec::new(),
    };
    assert_eq!(o.frames(1).await, ": ok\n\n");
    o
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_changed_debounced_10ms() {
    let run = start(false).await;
    let sid = initialize(run.addr, "tok-alice").await;
    let mut o = open_get(run.addr, &sid).await;
    let note = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\",\"params\":{}}\n\n";
    // A burst inside one 10 ms window: one notification.
    for i in 0..5 {
        run.server
            .add_tool(tool(&format!("b{i}"), ""), Some(empty_tool()))
            .unwrap();
    }
    assert_eq!(o.frames(1).await, note);
    assert!(
        tokio::time::timeout(Duration::from_millis(150), o.frames(1))
            .await
            .is_err(),
        "a second notification for one burst"
    );
    // A change after the window: one more.
    run.server.remove_tools(&["b0"]);
    assert_eq!(o.frames(1).await, note);
    // Removing nothing changes nothing.
    run.server.remove_tools(&["nope"]);
    assert!(
        tokio::time::timeout(Duration::from_millis(150), o.frames(1))
            .await
            .is_err()
    );
}

/// The aggregate's `track` (Task 17) on the SDK's primitives: every
/// initialize is seen by a receiving middleware, a new session past 16
/// closes the oldest. 17 concurrent initializes leave 16 live sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn seventeen_initializes_keep_16() {
    let server = ss_server();
    let order: Arc<Mutex<Vec<Arc<mcp_gate::mcpsdk::server::ServerSession>>>> = Arc::default();
    let o2 = order.clone();
    let mw: Middleware = Arc::new(move |ctx, method, req, next| -> BoxFuture<_> {
        let order = o2.clone();
        Box::pin(async move {
            let session = req.session.clone();
            let out = next(ctx, method.clone(), req).await;
            if method == "initialize" {
                let victims: Vec<_> = {
                    let mut o = order.lock().unwrap();
                    o.push(session);
                    let n = o.len().saturating_sub(16);
                    o.drain(..n).collect()
                };
                for v in victims {
                    tokio::spawn(async move { v.close().await });
                }
            }
            out
        })
    });
    server.add_receiving_middleware(mw);
    let run = start_with(server, false).await;
    let mut tasks = Vec::new();
    for _ in 0..17 {
        let addr = run.addr;
        tasks.push(tokio::spawn(async move {
            let mut r = send(addr, &post(INIT, "tok-alice", &[]), "POST").await;
            assert_eq!(r.status, 200);
            r.read_all().await;
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while run.handler.session_ids().len() > 16 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(run.handler.session_ids().len(), 16);
    assert_eq!(run.server.sessions().len(), 16);
    assert_eq!(order.lock().unwrap().len(), 16);
}

/// A transport that records what the session writes; the answer to the
/// call `fail`'s id fails with its error instead.
#[derive(Default)]
struct Recorder {
    sent: Mutex<Vec<Message>>,
    fail: Mutex<Option<(Id, WriteError)>>,
}

impl Connection for Recorder {
    fn write(&self, _ctx: Ctx, msg: Message) -> BoxFuture<Result<(), WriteError>> {
        let failed = match (&msg, &*self.fail.lock().unwrap()) {
            (Message::Response { id, .. }, Some((f, e))) if id == f => Some(e.clone()),
            _ => None,
        };
        self.sent.lock().unwrap().push(msg);
        Box::pin(async move { failed.map_or(Ok(()), Err) })
    }
    fn session_id(&self) -> String {
        "rec".to_string()
    }
    fn supports_protocol_version(&self, _v: &str) -> bool {
        true
    }
    fn close(&self) {}
}

/// An initialized 2025-11-25 session with form elicitation, on a
/// recorder.
fn recorded_session(
    server: &Server,
) -> (Arc<Recorder>, Arc<mcp_gate::mcpsdk::server::ServerSession>) {
    let rec = Arc::new(Recorder::default());
    let state = SessionState {
        initialize_params: Some(InitInfo {
            protocol_version: "2025-11-25".to_string(),
            has_capabilities: true,
            elicitation: Some((true, false)),
            client_name: "c".to_string(),
        }),
        initialized: true,
        negotiated_version: "2025-11-25".to_string(),
        ..SessionState::default()
    };
    let ss = server.connect(rec.clone(), Some(state), None);
    (rec, ss)
}

/// One Elicit on a fresh recorded session: `schema` ("" = none) and the
/// client's `answer`; Go's vector form of the outcome.
async fn elicit_outcome(server: &Server, schema: &str, answer: &str) -> String {
    let (rec, ss) = recorded_session(server);
    let p = ElicitParams {
        message: "m".to_string(),
        requested_schema: if schema.is_empty() {
            GoAny::default()
        } else {
            any(schema)
        },
        ..ElicitParams::default()
    };
    let ss2 = ss.clone();
    let call = tokio::spawn(async move {
        ss2.elicit(&Ctx::default(), &p, Duration::from_secs(60))
            .await
    });
    while rec.sent.lock().unwrap().is_empty() {
        tokio::task::yield_now().await;
    }
    let reply = Message::Response {
        id: Id::Int(1),
        result: Some(answer.as_bytes().to_vec()),
        error: None,
    };
    assert!(ss.deliver(reply, None, Ctx::default()).await);
    match call.await.unwrap() {
        Ok(res) => format!(
            "ok:{}",
            String::from_utf8(gocompat::json::marshal(&res)).unwrap()
        ),
        Err(e) => format!("err:{}", e.0),
    }
}

/// The accepted answer's schema check (elicit_schema.rs) against Go's
/// (`elicit_schema.json.gz`, TestOracleElicitSchema): inside the subset
/// Rust's outcome is one of Go's (the error text, or the content with
/// Go's defaults byte for byte); outside it Rust refuses with R13, and
/// exactly the cases pinned in `accepted/elicit_r13_outside_subset.json`
/// are refused so, with Go's outcomes as the pin records them.
#[tokio::test]
async fn elicit_schema_vectors() {
    let server = ss_server();
    let v = load_obj_gz("oracle/elicit_schema.json.gz");
    let pin = common::load_obj("accepted/elicit_r13_outside_subset.json");
    assert_eq!(pin["class"], "R13");
    let pinned: BTreeMap<String, &Json> = pin["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["name"].as_str().unwrap().to_string(), c))
        .collect();
    let mut m = Mismatches::default();
    let mut r13 = 0;
    let cases = v["cases"].as_array().unwrap();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let go: Vec<&str> = c["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o.as_str().unwrap())
            .collect();
        let got = elicit_outcome(
            &server,
            c["schema"].as_str().unwrap(),
            c["answer"].as_str().unwrap(),
        )
        .await;
        m.checked();
        let is_r13 = got.starts_with(&format!("err:{}", elicit_schema::R13_PREFIX));
        match (is_r13, pinned.get(name)) {
            (true, Some(p)) => {
                r13 += 1;
                let pgo: Vec<&str> = p["go"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|o| o.as_str().unwrap())
                    .collect();
                if pgo != go || p["rust"].as_str() != Some(&got) {
                    m.add(format!("{name}: pin {p} vs go {go:?} rust {got}"));
                }
            }
            (true, None) => m.add(format!("{name}: R13 but not pinned: {got}")),
            (false, Some(_)) => m.add(format!("{name}: pinned but not R13: {got}")),
            (false, None) => {
                if !go.contains(&got.as_str()) {
                    m.add(format!("{name}: rust {got}\n  go {go:?}"));
                }
            }
        }
    }
    assert_eq!(r13, pinned.len(), "pinned cases missing from the vector");
    m.finish("elicit_schema");
}

/// Go's checks on what the companion gets back: an answer with no
/// content, or declined, is handed on unchecked; defaults fill only
/// absent, optional properties.
#[tokio::test]
async fn elicit_schema_defaults_and_passthrough() {
    let server = ss_server();
    let nc = r#"{"description":"d","properties":{"acknowledged":{"default":false,"type":"boolean"}},"type":"object"}"#;
    for (schema, answer, want) in [
        (
            nc,
            r#"{"action":"accept","content":{}}"#,
            r#"ok:{"action":"accept","content":{"acknowledged":false}}"#,
        ),
        (nc, r#"{"action":"accept"}"#, r#"ok:{"action":"accept"}"#),
        (
            r#"{"type":"string"}"#,
            r#"{"action":"decline","content":{"a":1}}"#,
            r#"ok:{"action":"decline","content":{"a":1}}"#,
        ),
        (
            "null",
            r#"{"action":"accept","content":{"a":5}}"#,
            r#"ok:{"action":"accept","content":{"a":5}}"#,
        ),
    ] {
        let got = elicit_outcome(&server, schema, answer).await;
        assert_eq!(got, want, "{schema} {answer}");
    }
}

#[tokio::test(start_paused = true)]
async fn elicit_times_out_60s() {
    let server = ss_server();
    let (rec, ss) = recorded_session(&server);
    let p = ElicitParams {
        message: "ok?".to_string(),
        ..ElicitParams::default()
    };
    let t0 = tokio::time::Instant::now();
    let err = ss
        .elicit(&Ctx::default(), &p, Duration::from_secs(60))
        .await
        .expect_err("no answer");
    assert_eq!(err.0, "context deadline exceeded");
    assert_eq!(t0.elapsed(), Duration::from_secs(60));
    // The cancellation goes out on its own task.
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let sent = rec.sent.lock().unwrap();
    assert_eq!(sent.len(), 2, "{sent:?}");
    match &sent[0] {
        Message::Request {
            id: Id::Int(1),
            method,
            ..
        } => assert_eq!(method, "elicitation/create"),
        m => panic!("first write {m:?}"),
    }
    match &sent[1] {
        Message::Request {
            id: Id::None,
            method,
            params,
        } => {
            assert_eq!(method, "notifications/cancelled");
            assert_eq!(
                params.as_deref(),
                Some(&br#"{"reason":"context deadline exceeded","requestId":1}"#[..])
            );
        }
        m => panic!("second write {m:?}"),
    }
}

/// A transport whose answer writes take 100 ms and record (ACKS)
/// whether the request's context was already cancelled when the write
/// completed.
#[derive(Default)]
struct SlowAck;

impl Connection for SlowAck {
    fn write(&self, ctx: Ctx, msg: Message) -> BoxFuture<Result<(), WriteError>> {
        let answer = matches!(msg, Message::Response { .. });
        Box::pin(async move {
            if answer {
                tokio::time::sleep(Duration::from_millis(100)).await;
                ACKS.lock().unwrap().push(ctx.cancel.is_done());
            }
            Ok(())
        })
    }
    fn session_id(&self) -> String {
        "slowack".to_string()
    }
    fn supports_protocol_version(&self, _v: &str) -> bool {
        true
    }
    fn close(&self) {}
}

static ACKS: Mutex<Vec<bool>> = Mutex::new(Vec::new());

/// Round 5 (harness CI 52241503506): Go's processResult cancels a
/// request's context once its answer is written (jsonrpc2 conn.go:770).
/// The answer's write completes with the context still live (the cancel
/// never races the answer), and the handler's context is cancelled right
/// after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finish_cancels_the_request_context_after_the_answer() {
    let server = ss_server();
    let seen: Arc<Mutex<Option<Ctx>>> = Arc::default();
    let s2 = seen.clone();
    let h: ToolHandler = Arc::new(move |ctx, _req| -> BoxFuture<_> {
        *s2.lock().unwrap() = Some(ctx.clone());
        Box::pin(async { Ok(result_of(r#"{"ok":true}"#)) })
    });
    server.add_tool(tool("cap", ""), Some(h)).expect("add");
    let conn = Arc::new(SlowAck);
    let state = SessionState {
        initialize_params: Some(InitInfo {
            protocol_version: "2025-11-25".to_string(),
            has_capabilities: true,
            elicitation: None,
            client_name: "c".to_string(),
        }),
        initialized: true,
        negotiated_version: "2025-11-25".to_string(),
        ..SessionState::default()
    };
    let ss = server.connect(conn.clone(), Some(state), None);
    ACKS.lock().unwrap().clear();
    let call = Message::Request {
        id: Id::Int(7),
        method: "tools/call".to_string(),
        params: Some(br#"{"name":"cap","arguments":{}}"#.to_vec()),
    };
    assert!(ss.deliver(call, None, Ctx::default()).await);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while ACKS.lock().unwrap().is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "no answer written");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        *ACKS.lock().unwrap(),
        [false],
        "cancelled before the answer's write completed"
    );
    let ctx = seen.lock().unwrap().clone().expect("the handler ran");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !ctx.cancel.is_done() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the handler's context outlived its answer"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(conn);
}

/// I1: a client gone mid-call cancels nothing (go-sdk's detached
/// context: the call runs to completion), and the late answer drops its
/// stream and route, so the session is back to its standalone stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnect_mid_call_completes_and_drops_stream() {
    let run = start(false).await;
    add_slow(&run.server);
    let sid = initialize(run.addr, "tok-alice").await;
    let base = run.handler.open_streams(&sid).expect("session");
    assert_eq!(base, (1, 0));
    let hdrs = [
        ("Mcp-Session-Id", sid.as_str()),
        ("Mcp-Protocol-Version", "2025-11-25"),
    ];
    let call =
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow","arguments":{}}}"#;
    let mut c = TcpStream::connect(run.addr).await.expect("dial");
    c.write_all(&post(call, "tok-alice", &hdrs))
        .await
        .expect("write");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while run.handler.open_streams(&sid) != Some((2, 1)) {
        assert!(tokio::time::Instant::now() < deadline, "the call's stream");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(c);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while run.handler.open_streams(&sid) != Some(base) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "stream left behind: {:?}",
            run.handler.open_streams(&sid)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let state = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"slowstate","arguments":{}}}"#;
    let mut r = send(run.addr, &post(state, "tok-alice", &hdrs), "POST").await;
    assert_eq!(r.status, 200);
    let body = r.read_all().await;
    assert!(
        body.contains(r#""structuredContent":{"cancelled":0,"done":1}"#),
        "{body}"
    );
    assert_eq!(run.handler.open_streams(&sid), Some(base));
}

/// A transport whose writes never finish (a peer that stopped reading);
/// counts the writes started and the ones dropped.
#[derive(Default)]
struct Stalled {
    started: Arc<std::sync::atomic::AtomicUsize>,
    dropped: Arc<std::sync::atomic::AtomicUsize>,
}

struct DropCount(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for DropCount {
    fn drop(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Connection for Stalled {
    fn write(&self, _ctx: Ctx, _msg: Message) -> BoxFuture<Result<(), WriteError>> {
        self.started
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let guard = DropCount(self.dropped.clone());
        Box::pin(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
            Ok(())
        })
    }
    fn session_id(&self) -> String {
        "stalled".to_string()
    }
    fn supports_protocol_version(&self, _v: &str) -> bool {
        true
    }
    fn close(&self) {}
}

/// I4: list_changed goes to every session concurrently, each under
/// notifyTimeout (10 s): a stalled session neither delays the others
/// nor holds its write past the timeout.
#[tokio::test(start_paused = true)]
async fn list_changed_fan_out_concurrent_10s_timeout() {
    use std::sync::atomic::Ordering as O;
    let server = ss_server();
    let stalled = Arc::new(Stalled::default());
    let state = SessionState {
        initialize_params: Some(InitInfo {
            protocol_version: "2025-11-25".to_string(),
            has_capabilities: true,
            elicitation: None,
            client_name: "c".to_string(),
        }),
        initialized: true,
        negotiated_version: "2025-11-25".to_string(),
        ..SessionState::default()
    };
    let _ss1 = server.connect(stalled.clone(), Some(state), None);
    let (rec, _ss2) = recorded_session(&server);
    let t0 = tokio::time::Instant::now();
    server
        .add_tool(tool("new", ""), Some(empty_tool()))
        .unwrap();
    // The debounce (10 ms), then both writes start at once.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(stalled.started.load(O::SeqCst), 1);
    let sent: Vec<String> = rec
        .sent
        .lock()
        .unwrap()
        .iter()
        .map(|m| match m {
            Message::Request { method, .. } => method.clone(),
            m => format!("{m:?}"),
        })
        .collect();
    assert_eq!(sent, vec!["notifications/tools/list_changed".to_string()]);
    assert_eq!(stalled.dropped.load(O::SeqCst), 0);
    // Still held just before notifyTimeout, ended after it.
    tokio::time::sleep_until(t0 + Duration::from_millis(9_900)).await;
    assert_eq!(stalled.dropped.load(O::SeqCst), 0);
    tokio::time::sleep_until(t0 + Duration::from_millis(10_050)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(stalled.dropped.load(O::SeqCst), 1);
}

/// N3: `notifications/cancelled` sent as a call with params the
/// canceller refuses is answered with processResult's error (Go:
/// acceptRequest's `Preempt` error). The streamable server refuses that
/// shape before the session (`unexpected id`, `streamable_server.json.gz`
/// "cancelled as a call"), so this is the session's own path.
#[tokio::test]
async fn cancelled_as_a_call_answers_the_canceller_error() {
    let server = ss_server();
    for (params, code, text) in [
        (
            r#"{"requestId":true}"#,
            -32700,
            Some("parse error: invalid ID type bool"),
        ),
        (r#"{"requestId":2,"reason":5}"#, 0, None),
    ] {
        let (rec, ss) = recorded_session(&server);
        let msg = Message::Request {
            id: Id::Int(5),
            method: "notifications/cancelled".to_string(),
            params: Some(params.as_bytes().to_vec()),
        };
        assert!(ss.deliver(msg, None, Ctx::default()).await);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while rec.sent.lock().unwrap().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{params}: no answer"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let sent = rec.sent.lock().unwrap();
        match &sent[..] {
            [Message::Response {
                id: Id::Int(5),
                result: None,
                error: Some(e),
            }] => {
                assert_eq!(e.code, code, "{params}");
                if let Some(t) = text {
                    assert_eq!(e.message, t);
                }
            }
            other => panic!("{params}: {other:?}"),
        }
    }
}

/// The gate's identity transport, reduced to the bearer.
struct Bearer(gocompat::http::client::Client);

impl RoundTrip for Bearer {
    fn round_trip(
        &self,
        method: &'static str,
        mut req: gocompat::http::client::Request,
        deadline: Option<tokio::time::Instant>,
    ) -> RtFuture<'static, Result<RtResponse, RtError>> {
        req.secret_header
            .push(gocompat::http::client::SecretHeader::new(
                b"Authorization",
                b"Bearer tok-alice",
            ));
        RoundTrip::round_trip(&self.0, method, req, deadline)
    }
}

/// Polish 3, R16's ordering: the session is closing, call A runs (its
/// handler holds an upstream tools/call, as the bridge does), call B is
/// queued behind a serial handler (the 300 ms notification). B's R16
/// refusal at dequeue is the first refused write: A's context ends
/// (the in-flight cause `connection is closing: connection is closing`,
/// which nothing outside the entry reads), and A's upstream gets
/// `notifications/cancelled` for its call. Neither answer is written.
/// Go starts B instead, so A finishes uncancelled when it ends before B
/// does (`accepted/server_r16_queued_call.json`, the second case).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_refusal_cancels_the_running_call_upstream() {
    use mcp_gate::mcpsdk::client::{self, CallToolParams, Client, ClientOptions};
    // The upstream: uphold waits 5 s or until its context ends; the
    // middleware records every notification's method and params.
    let up_server = ss_server();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let s2 = seen.clone();
    let mw: Middleware = Arc::new(move |ctx, method, req, next| -> BoxFuture<_> {
        if !req.id.is_valid() {
            let p = req
                .params
                .as_deref()
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .unwrap_or_default();
            s2.lock().unwrap().push(format!("{method} {p}"));
        }
        next(ctx, method, req)
    });
    up_server.add_receiving_middleware(mw);
    let up_state: Arc<Mutex<(bool, Option<bool>)>> = Arc::default();
    let u2 = up_state.clone();
    let uphold: ToolHandler = Arc::new(move |ctx, _req| -> BoxFuture<_> {
        let st = u2.clone();
        Box::pin(async move {
            st.lock().unwrap().0 = true;
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = ctx.cancel.done() => {}
            }
            st.lock().unwrap().1 = Some(ctx.cancel.is_done());
            Ok(CallToolResult::default())
        })
    });
    up_server
        .add_tool(tool("uphold", ""), Some(uphold))
        .unwrap();
    let up = start_with(up_server, false).await;
    let url = format!("http://{}/mcp", up.addr);

    // The gate's server: A calls uphold upstream under its own context.
    let server = ss_server();
    add_slow(&server);
    let a_state: Arc<Mutex<Option<(bool, String)>>> = Arc::default();
    let a2 = a_state.clone();
    let a: ToolHandler = Arc::new(move |ctx, _req| -> BoxFuture<_> {
        let st = a2.clone();
        let url = url.clone();
        Box::pin(async move {
            let http = gocompat::http::client::Client::new(
                gocompat::http::client::ClientConfig::default(),
            );
            let tr = Transport::with_round_trip(&url, Arc::new(Bearer(http)), 0);
            let c = Client::new(
                Implementation {
                    name: "portcullis-mcp-gate".to_string(),
                    version: "1".to_string(),
                    ..Implementation::default()
                },
                ClientOptions::default(),
            );
            let cs = c
                .connect(&client::Ctx::background(), &tr, "2025-11-25")
                .await
                .expect("connect upstream");
            let p = CallToolParams {
                name: "uphold".to_string(),
                ..CallToolParams::default()
            };
            let res = cs
                .call_tool(&client::Ctx::from_cancel(ctx.cancel.clone()), &p)
                .await;
            let err = res.err().map(|e| e.text()).unwrap_or_default();
            *st.lock().unwrap() = Some((ctx.cancel.is_done(), err));
            Ok(CallToolResult::default())
        })
    });
    server.add_tool(tool("a", ""), Some(a)).unwrap();
    let (rec, ss) = recorded_session(&server);
    let call = |id: i64, name: &str| Message::Request {
        id: Id::Int(id),
        method: "tools/call".to_string(),
        params: Some(format!(r#"{{"name":"{name}","arguments":{{}}}}"#).into_bytes()),
    };
    assert!(ss.deliver(call(2, "a"), None, Ctx::default()).await);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !up_state.lock().unwrap().0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "uphold never started"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // B queued behind the 300 ms notification, then Close begins.
    let note = Message::Request {
        id: Id::None,
        method: "notifications/roots/list_changed".to_string(),
        params: None,
    };
    assert!(ss.deliver(note, None, Ctx::default()).await);
    assert!(ss.deliver(call(3, "slow"), None, Ctx::default()).await);
    tokio::time::sleep(Duration::from_millis(20)).await;
    let closing = ss.clone();
    let closed = tokio::spawn(async move { closing.close().await });
    // Before B's dequeue nothing is cancelled.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        a_state.lock().unwrap().is_none(),
        "A ended before B's dequeue"
    );
    tokio::time::timeout(Duration::from_secs(5), closed)
        .await
        .expect("close drains")
        .unwrap();
    let (a_cancelled, a_err) = a_state.lock().unwrap().clone().expect("A ended");
    assert!(a_cancelled, "A's context ended (R16's refused write)");
    assert_eq!(a_err, "context canceled");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while up_state.lock().unwrap().1.is_none() {
        assert!(tokio::time::Instant::now() < deadline, "uphold never ended");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(up_state.lock().unwrap().1, Some(true), "uphold cancelled");
    let notes = seen.lock().unwrap().clone();
    assert!(
        notes.contains(
            &r#"notifications/cancelled {"reason":"context canceled","requestId":2}"#.to_string()
        ),
        "upstream notifications: {notes:?}"
    );
    // Neither A's nor B's answer is written (refused while closing).
    assert!(
        rec.sent
            .lock()
            .unwrap()
            .iter()
            .all(|m| !matches!(m, Message::Response { .. })),
        "an answer was written"
    );
    up.handler.close_all().await;
}

/// I1 against C1 (polish 2): an answer the transport rejects
/// (`ErrRejected`: the client's stream is gone, as on a disconnect)
/// breaks nothing, so the call still running goes on to its end
/// uncancelled and a later call runs; an answer whose write fails
/// otherwise (`session is closed`) is jsonrpc2's writeErr: the running
/// call is cancelled at once and a later call is refused unrun, its
/// answer never written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_write_is_not_a_broken_connection() {
    let call = |id: i64, name: &str| Message::Request {
        id: Id::Int(id),
        method: "tools/call".to_string(),
        params: Some(format!(r#"{{"name":"{name}","arguments":{{}}}}"#).into_bytes()),
    };
    for (fail, broken) in [
        (
            WriteError::rejected("rejected by transport: write to closed stream"),
            false,
        ),
        (WriteError::broken("session is closed"), true),
    ] {
        let server = ss_server();
        let seen: Arc<Mutex<Vec<bool>>> = Arc::default();
        let s2 = seen.clone();
        let watch: ToolHandler = Arc::new(move |ctx, _req| -> BoxFuture<_> {
            let seen = s2.clone();
            Box::pin(async move {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(300)) => {}
                    _ = ctx.cancel.done() => {}
                }
                seen.lock().unwrap().push(ctx.cancel.is_done());
                Ok(CallToolResult::default())
            })
        });
        server.add_tool(tool("watch", ""), Some(watch)).unwrap();
        let (rec, ss) = recorded_session(&server);
        *rec.fail.lock().unwrap() = Some((Id::Int(3), fail.clone()));
        assert!(ss.deliver(call(2, "watch"), None, Ctx::default()).await);
        assert!(ss.deliver(call(3, "t0"), None, Ctx::default()).await);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(ss.deliver(call(4, "watch"), None, Ctx::default()).await);
        tokio::time::sleep(Duration::from_millis(700)).await;
        let answered: Vec<Id> = rec
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter_map(|m| match m {
                Message::Response { id, .. } => Some(id.clone()),
                Message::Request { .. } => None,
            })
            .collect();
        if broken {
            assert_eq!(*seen.lock().unwrap(), vec![true], "{fail:?}");
            assert_eq!(answered, vec![Id::Int(3)], "{fail:?}");
        } else {
            assert_eq!(*seen.lock().unwrap(), vec![false, false], "{fail:?}");
            assert_eq!(
                answered,
                vec![Id::Int(3), Id::Int(2), Id::Int(4)],
                "{fail:?}"
            );
        }
    }
}

/// Yields long enough for every ready task and socket to be served:
/// a yield polls the I/O driver without moving the paused clock.
async fn yield_settle() {
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
}

/// A response read on paused time: its status, when its head came, and
/// its first chunks, each with its time since the request.
type Stepped = (u16, Duration, Vec<(Duration, String)>, Resp);

/// Sends `req` and reads `n` body chunks on a task of its own while this
/// task moves the paused clock by hand, 1 s at a time for at most `secs`
/// seconds, settling after each step. The runtime is never idle, so the
/// clock never jumps to the next timer by itself while a socket's bytes
/// are still on their way (auto-advance; seen under load), and every
/// time is the whole second the bytes were read at.
async fn stepped(addr: std::net::SocketAddr, req: Vec<u8>, n: usize, secs: u64) -> Stepped {
    let t0 = tokio::time::Instant::now();
    let task = tokio::spawn(async move {
        let mut r = send(addr, &req, "POST").await;
        let head = t0.elapsed();
        let mut out = Vec::new();
        while out.len() < n {
            let c = r.chunk().await;
            assert!(!c.is_empty(), "the stream ended after {out:?}");
            out.push((t0.elapsed(), String::from_utf8(c).expect("utf-8")));
        }
        (r.status, head, out, r)
    });
    yield_settle().await;
    for _ in 0..secs {
        if task.is_finished() {
            break;
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        yield_settle().await;
    }
    assert!(task.is_finished(), "fewer than {n} chunks in {secs} s");
    task.await.expect("reader")
}

/// Cancels the held call `id` of session `sid` and waits, without moving
/// the clock, until the session has only its standalone stream again.
async fn cancel_held(run: &Running, sid: &str, id: u32) {
    let body = format!(
        r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":{id}}}}}"#
    );
    let hdrs = [
        ("Mcp-Session-Id", sid),
        ("Mcp-Protocol-Version", "2025-11-25"),
    ];
    let mut r = send(run.addr, &post(&body, "tok-alice", &hdrs), "POST").await;
    assert_eq!(r.status, 202);
    r.read_all().await;
    for _ in 0..10_000 {
        if run.handler.open_streams(sid) == Some((1, 0)) {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("call {id} still open: {:?}", run.handler.open_streams(sid));
}

/// go-sdk streamable.go:1121-1178 (`startKeepAliveLocked`, `keepAlive`;
/// DefaultStreamKeepAlive 30 s), on paused time. A held call's stream
/// gets ":\n\n" after 30 s of silence (that comment commits the headers)
/// and again 30 s after it; a message written at 45 s moves the next
/// comment to 75 s (30 s after the last write). A listen stream writes
/// nothing before its first event (the acknowledgement, held here 40 s
/// by a middleware), then its keepalive runs from that event. The harness
/// keeps its held steps off this 30 s grid (CI 52399656108).
#[tokio::test(start_paused = true)]
async fn stream_keepalive_30s_after_the_last_write() {
    let server = ss_server();
    let hold: ToolHandler = Arc::new(|ctx, _req| -> BoxFuture<_> {
        Box::pin(async move {
            ctx.cancel.done().await;
            Ok(result_of(r#"{"held":true}"#))
        })
    });
    server
        .add_tool(tool("keep_hold", ""), Some(hold))
        .expect("add");
    let note: ToolHandler = Arc::new(|ctx, req| -> BoxFuture<_> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_secs(45)).await;
            let p = br#"{"level":"info","data":"at 45 s"}"#.to_vec();
            req.session
                .notify(&ctx, "notifications/message", p)
                .await
                .expect("notify");
            ctx.cancel.done().await;
            Ok(result_of(r#"{"held":true}"#))
        })
    });
    server
        .add_tool(tool("keep_note", ""), Some(note))
        .expect("add");
    // No session idle timeout: on paused time the clock jumps to the next
    // timer whenever the runtime waits on the sockets, so a 600 s idle
    // timer would end the session between two requests.
    let opts = HandlerOptions {
        max_body: 8_388_608,
        ..HandlerOptions::default()
    };
    let s2 = server.clone();
    let handler = Handler::new(Arc::new(move |_| Some(s2.clone())), opts);
    let wrapped = auth::require_bearer_token(ss_verifier(), handler.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let _ = http_server::serve(listener, Arc::new(wrapped), HttpOptions::default()).await;
    });
    let run = Running {
        addr,
        server,
        handler,
        task,
    };
    let sid = initialize(run.addr, "tok-alice").await;
    let call = |id: u32, name: &str| {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{{}}}}}}"#
        );
        post(
            &body,
            "tok-alice",
            &[
                ("Mcp-Session-Id", &sid),
                ("Mcp-Protocol-Version", "2025-11-25"),
            ],
        )
    };
    let s30 = Duration::from_secs(30);

    // A held call: the first comment at 30 s, the next at 60 s.
    let (status, head, got, r) = stepped(run.addr, call(5, "keep_hold"), 2, 70).await;
    assert_eq!(status, 200);
    assert_eq!(head, s30, "the headers wait for the first comment");
    assert_eq!(
        got,
        vec![(s30, ":\n\n".to_string()), (2 * s30, ":\n\n".to_string())]
    );
    drop(r);
    // Ended here, so its stream's timer is gone before the next case.
    cancel_held(&run, &sid, 5).await;

    // A message at 45 s: the comment after it at 75 s, not 60 s.
    let (status, _, got, r) = stepped(run.addr, call(6, "keep_note"), 3, 85).await;
    assert_eq!(status, 200);
    assert_eq!(got[0], (s30, ":\n\n".to_string()));
    assert_eq!(got[1].0, Duration::from_secs(45));
    assert!(
        got[1].1.starts_with("event: message\ndata: ")
            && got[1].1.contains(r#""method":"notifications/message""#),
        "{got:?}"
    );
    assert_eq!(got[2], (Duration::from_secs(75), ":\n\n".to_string()));
    drop(r);
    cancel_held(&run, &sid, 6).await;
    drop(run);

    // A listen stream (2026-07-28, stateless): nothing before its first
    // event at 40 s, then a comment 30 s after it.
    let server = ss_server();
    let mw: Middleware = Arc::new(|ctx, method, req, next| -> BoxFuture<_> {
        Box::pin(async move {
            if method == "subscriptions/listen" {
                tokio::time::sleep(Duration::from_secs(40)).await;
            }
            next(ctx, method, req).await
        })
    });
    server.add_receiving_middleware(mw);
    let run = start_with(server, true).await;
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{{"notifications":{{"toolsListChanged":true}},{META26}}}}}"#
    );
    let listen = post(
        &body,
        "tok-alice",
        &[
            ("Mcp-Protocol-Version", "2026-07-28"),
            ("Mcp-Method", "subscriptions/listen"),
        ],
    );
    let (status, head, got, _r) = stepped(run.addr, listen, 2, 80).await;
    assert_eq!(status, 200);
    assert_eq!(head, Duration::from_secs(40), "{got:?}");
    assert_eq!(got[0].0, Duration::from_secs(40), "{got:?}");
    assert!(
        got[0]
            .1
            .contains("notifications/subscriptions/acknowledged"),
        "{got:?}"
    );
    assert_eq!(got[1], (Duration::from_secs(70), ":\n\n".to_string()));
}
