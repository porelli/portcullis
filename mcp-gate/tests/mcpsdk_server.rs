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

use common::{load_obj_gz, Mismatches};
use serde_json::Value as Json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use gocompat::http::server::{self as http_server, ServerOptions as HttpOptions};
use gocompat::json::Value;
use mcp_gate::mcpsdk::auth::{self, TokenInfo, Verifier, VerifyError};
use mcp_gate::mcpsdk::jsonrpc::{Id, Message};
use mcp_gate::mcpsdk::protocol::{self, CallToolResult, ElicitParams, GoAny, Implementation, Tool};
use mcp_gate::mcpsdk::server::{
    BoxFuture, Capabilities, Connection, Ctx, InitInfo, Middleware, RpcError, Server,
    ServerOptions, SessionState, ToolHandler,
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
    // header carrying the close token.
    if header.get("Connection").is_some_and(|vs| {
        vs.iter().any(|v| {
            v.split(',')
                .any(|t| gocompat::strings::to_lower(t.trim().as_bytes()) == b"close")
        })
    }) {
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
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().expect("cases") {
        let name = c["name"].as_str().unwrap();
        let run = start(c["server"].as_str().unwrap() == "stateless").await;
        let mut open: BTreeMap<String, Open> = BTreeMap::new();
        let mut sid = String::new();
        for (i, step) in c["steps"].as_array().unwrap().iter().enumerate() {
            let what = format!("{name} step {i}");
            let op = step["op"].as_str().unwrap();
            let mut got_data = String::new();
            match op {
                "req" | "open" => {
                    m.checked();
                    let method = step["method"].as_str().unwrap();
                    let mut resp = send(run.addr, &request_bytes(step, &sid), method).await;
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
                    let want_te = str_list(&step["te"]);
                    if resp.te != want_te {
                        m.add(format!(
                            "{what}: transfer encoding {:?} (Go {want_te:?})",
                            resp.te
                        ));
                    }
                    if op == "req" {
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
                "close" => {
                    open.remove(step["h"].as_str().unwrap());
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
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
            let want_data = step["data"].as_str().unwrap_or("");
            if got_data != want_data {
                m.add(format!(
                    "{what} ({op}): data\n  rust {got_data:?}\n  go   {want_data:?}"
                ));
            }
            settle().await;
        }
        drop(open);
        run.handler.close_all().await;
    }
    m.finish("streamable_server");
}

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

/// A transport that records what the session writes.
#[derive(Default)]
struct Recorder {
    sent: Mutex<Vec<Message>>,
}

impl Connection for Recorder {
    fn write(&self, _ctx: Ctx, msg: Message) -> BoxFuture<Result<(), String>> {
        self.sent.lock().unwrap().push(msg);
        Box::pin(async { Ok(()) })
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

/// The requested-schema check isn't ported (PORTING, OPEN): an accepted
/// answer with content to a request with a schema fails closed; without a
/// schema, or declined, it is handed on as Go does.
#[tokio::test]
async fn elicit_schema_check_fails_closed() {
    let server = ss_server();
    for (schema, answer, ok) in [
        (
            r#"{"type":"object"}"#,
            r#"{"action":"accept","content":{"a":"b"}}"#,
            false,
        ),
        (r#"{"type":"object"}"#, r#"{"action":"decline"}"#, true),
        (r#"{"type":"object"}"#, r#"{"action":"accept"}"#, true),
        ("null", r#"{"action":"accept","content":{"a":"b"}}"#, true),
    ] {
        let (rec, ss) = recorded_session(&server);
        let p = ElicitParams {
            message: "ok?".to_string(),
            requested_schema: any(schema),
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
        let got = call.await.unwrap();
        assert_eq!(got.is_ok(), ok, "{schema} {answer}: {got:?}");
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
