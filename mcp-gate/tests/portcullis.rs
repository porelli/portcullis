#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/portcullis's proxy_test.go ported (TestPortcullisProxy,
//! TestPortcullisProxyFailures; TestPeopleSession is Task 18's), the oracle
//! vector `portcullis_proxy.json.gz` replayed through the same rig as its
//! generator (a raw client → gocompat's server running main.go's tail →
//! `Hub::serve` → a raw recording fake Hub), the header allowlists both
//! ways, the copy bound after a 2xx (logged allow), M11's gate request
//! header, and the secret's confinement to its header.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::{timeout, Instant};

use common::{load_obj_gz, Mismatches};
use gocompat::http::server::{
    self, Body as ServerBody, Config, Handler, HandlerFuture, Reply, Request as ServerRequest,
};
use gocompat::strings::equal_fold;
use mcp_gate::authz::Admitted;
use mcp_gate::config::{Resource, KIND_ADMIN, KIND_AGGREGATE, KIND_COMPANION, KIND_PEOPLE};
use mcp_gate::portcullis::{Forward, Hub, Kind, ProxyOutcome};
use mcp_gate::secret::Secret;

const SECRET: &str = "portcullis-test-RDSECRET14-0123456789abcdef";
const ADMIN_URL: &str = "https://hub.example.com/mcp";
const PEOPLE_URL: &str = "https://people.example.com/mcp";

fn secret(s: &str) -> Secret {
    Secret::new(zeroize::Zeroizing::new(s.to_string()))
}

// ---- the rig (oracle_proxy_test.go's ppRig)

/// One case: what the generator's ppCase holds.
#[derive(Clone, Default)]
struct Spec {
    kind: String,
    resource: String,
    user: String,
    client: String,
    base: String,
    secret: String,
    inbound: Vec<u8>,
    gone: String,
    gone_after: Vec<u8>,
    down: bool,
    /// (delay, bytes)
    resp: Vec<(u64, Vec<u8>)>,
    then: String,
    timeout_ms: i64,
    max_result: i64,
}

impl Spec {
    fn new(kind: &str, inbound: Vec<u8>, resp: Vec<Vec<u8>>) -> Spec {
        Spec {
            kind: kind.to_string(),
            resource: if kind == KIND_PEOPLE {
                PEOPLE_URL
            } else {
                ADMIN_URL
            }
            .to_string(),
            user: "alice".to_string(),
            client: "portcullis-ai-claude".to_string(),
            inbound,
            resp: resp.into_iter().map(|b| (0, b)).collect(),
            then: "close".to_string(),
            secret: SECRET.to_string(),
            ..Spec::default()
        }
    }
}

#[derive(Default)]
struct HubState {
    raw: Vec<u8>,
    conns: usize,
}

/// The raw Hub's read of one request: the head, then a Content-Length or
/// chunked body (what Go's server reads before its handler hijacks).
async fn read_request(s: &mut TcpStream, st: &Arc<Mutex<HubState>>) -> bool {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 65536];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let field = |name: &str| {
                head.lines()
                    .skip(1)
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| equal_fold(k.trim().as_bytes(), name.as_bytes()))
                    .map(|(_, v)| v.trim().to_string())
            };
            let rest = &buf[end + 4..];
            let complete = if field("transfer-encoding").is_some() {
                chunked_end(rest)
            } else {
                let cl = field("content-length").map_or(0, |v| v.parse::<usize>().unwrap());
                rest.len() >= cl
            };
            if complete {
                st.lock().unwrap().raw.extend_from_slice(&buf);
                return true;
            }
        }
        match s.read(&mut tmp).await {
            Ok(0) | Err(_) => {
                st.lock().unwrap().raw.extend_from_slice(&buf);
                return false;
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

/// Whether `b` holds a whole chunked body (the last chunk and trailer).
fn chunked_end(mut b: &[u8]) -> bool {
    loop {
        let Some(i) = b.windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let line = String::from_utf8_lossy(&b[..i]).to_string();
        let size = line.split(';').next().unwrap().trim().to_string();
        let Ok(n) = usize::from_str_radix(&size, 16) else {
            return true;
        };
        b = &b[i + 2..];
        if n == 0 {
            loop {
                let Some(k) = b.windows(2).position(|w| w == b"\r\n") else {
                    return false;
                };
                if k == 0 {
                    return true;
                }
                b = &b[k + 2..];
            }
        }
        if b.len() < n + 2 {
            return false;
        }
        b = &b[n + 2..];
    }
}

struct FakeHub {
    addr: String,
    st: Arc<Mutex<HubState>>,
    got: Arc<Notify>,
    done: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

async fn fake_hub(spec: &Spec) -> FakeHub {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let st = Arc::new(Mutex::new(HubState::default()));
    let (got, done) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (st2, got2, done2) = (st.clone(), got.clone(), done.clone());
    let resp = spec.resp.clone();
    let hang = spec.then == "hang";
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            st2.lock().unwrap().conns += 1;
            let (st3, got3, done3) = (st2.clone(), got2.clone(), done2.clone());
            let resp = resp.clone();
            tokio::spawn(async move {
                if !read_request(&mut s, &st3).await {
                    done3.notify_one();
                    return;
                }
                got3.notify_one();
                for (delay, b) in &resp {
                    if *delay > 0 {
                        tokio::time::sleep(Duration::from_millis(*delay)).await;
                    }
                    if s.write_all(b).await.is_err() {
                        break;
                    }
                }
                if hang {
                    let mut tmp = [0u8; 4096];
                    let end = Instant::now() + Duration::from_secs(10);
                    loop {
                        match tokio::time::timeout_at(end, s.read(&mut tmp)).await {
                            Ok(Ok(n)) if n > 0 => {
                                st3.lock().unwrap().raw.extend_from_slice(&tmp[..n]);
                            }
                            _ => break,
                        }
                    }
                }
                drop(s);
                done3.notify_one();
            });
        }
    });
    FakeHub {
        addr,
        st,
        got,
        done,
        task,
    }
}

/// main.go's tail for the Portcullis kinds: the body read whole, then
/// `Hub::serve`; the outcome recorded.
struct Gate {
    hub: Arc<Hub>,
    admitted: Admitted,
    kind: Kind,
    out: Arc<Mutex<Option<ProxyOutcome>>>,
    done: Arc<Notify>,
}

impl Handler for Gate {
    fn serve<'a, 'c: 'a>(
        &'a self,
        req: &'a ServerRequest,
        body: &'a mut ServerBody<'c>,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let (b, _) = server::read_all(&mut *body).await;
            let mut w = body.writer();
            let o = self
                .hub
                .serve(
                    &self.admitted,
                    Forward {
                        request: req,
                        body: b,
                    },
                    &mut w,
                    self.kind,
                )
                .await;
            *self.out.lock().unwrap() = Some(o);
            self.done.notify_one();
            Reply::default()
        })
    }
}

fn replace(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() {
        return hay.to_vec();
    }
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

/// ppMask: the Hub's address → HOST, then any other loopback address →
/// ADDR.
fn mask(s: &[u8], host: &str) -> Vec<u8> {
    let s = replace(s, host.as_bytes(), b"HOST");
    let pat = b"127.0.0.1:";
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i..].starts_with(pat) {
            let mut j = i + pat.len();
            while j < s.len() && s[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + pat.len() {
                out.extend_from_slice(b"ADDR");
                i = j;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

/// ppDechunk.
fn dechunk(mut b: &[u8]) -> (Vec<u8>, &'static str) {
    let mut out = Vec::new();
    loop {
        let Some(i) = b.windows(2).position(|w| w == b"\r\n") else {
            return (out, "cut");
        };
        let line = String::from_utf8_lossy(&b[..i]).to_string();
        let size = line.split(';').next().unwrap().trim().to_string();
        let Ok(n) = u64::from_str_radix(&size, 16) else {
            return (out, "bad");
        };
        let n = n as usize;
        b = &b[i + 2..];
        if n == 0 {
            loop {
                let Some(k) = b.windows(2).position(|w| w == b"\r\n") else {
                    return (out, "cut");
                };
                if k == 0 {
                    return (out, if b.len() > 2 { "extra" } else { "complete" });
                }
                b = &b[k + 2..];
            }
        }
        if b.len() < n + 2 {
            out.extend_from_slice(&b[..b.len().min(n)]);
            return (out, "cut");
        }
        out.extend_from_slice(&b[..n]);
        b = &b[n + 2..];
    }
}

/// ppDeframe.
fn deframe(raw: &[u8], method: &str) -> Value {
    let mut heads: Vec<Value> = Vec::new();
    let mut rest = raw;
    let mut body: Vec<u8> = Vec::new();
    let end;
    loop {
        let Some(i) = rest.windows(4).position(|w| w == b"\r\n\r\n") else {
            heads.push(json!(format!("PARTIAL {}", hex::encode(rest))));
            end = "cut";
            break;
        };
        let raw_head = String::from_utf8_lossy(&rest[..i + 4]).to_string();
        rest = &rest[i + 4..];
        let head = raw_head
            .split("\r\n")
            .map(|l| {
                if l.starts_with("Date: ") {
                    "Date: DATE".to_string()
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\r\n");
        heads.push(json!(head));
        let code: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        if (100..200).contains(&code) && code != 101 {
            continue;
        }
        let mut cl: Option<usize> = None;
        let mut chunked = false;
        for l in head.split("\r\n") {
            if let Some(v) = l.strip_prefix("Content-Length: ") {
                cl = v.parse().ok();
            }
            if l == "Transfer-Encoding: chunked" {
                chunked = true;
            }
        }
        if method == "HEAD" || matches!(code, 101 | 204 | 304) {
            body = rest.to_vec();
            end = if rest.is_empty() { "complete" } else { "extra" };
        } else if chunked {
            let (b, e) = dechunk(rest);
            body = b;
            end = e;
        } else if let Some(cl) = cl {
            if rest.len() < cl {
                body = rest.to_vec();
                end = "cut";
            } else {
                body = rest[..cl].to_vec();
                end = if rest.len() > cl { "extra" } else { "complete" };
            }
        } else {
            body = rest.to_vec();
            end = "eof";
        }
        break;
    }
    let mut a = Map::new();
    a.insert("heads".into(), Value::Array(heads));
    a.insert("body_len".into(), json!(body.len()));
    a.insert(
        "body_sha256".into(),
        json!(hex::encode(Sha256::digest(&body))),
    );
    if !body.is_empty() && body.len() <= 64 << 10 {
        a.insert("body".into(), json!(hex::encode(&body)));
    }
    a.insert("end".into(), json!(end));
    Value::Object(a)
}

/// The outcome in the generator's ppOut shape (omitempty as Go writes
/// it), plus the raw request the Hub read (unmasked) for the named tests.
struct Run {
    out: Value,
    hub_request: Vec<u8>,
    raw_answer: Vec<u8>,
    log: Vec<String>,
}

async fn run(spec: &Spec) -> Run {
    let hubsrv = fake_hub(spec).await;
    let host = hubsrv.addr.clone();
    let mut addr = host.clone();
    if spec.down {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addr = l.local_addr().unwrap().to_string();
        drop(l);
    }
    let base = if spec.base.is_empty() {
        "http://HOST".to_string()
    } else {
        spec.base.clone()
    };
    let mut hub = Hub::new(&base.replace("HOST", &addr), &secret(&spec.secret))
        .unwrap_or_else(|e| panic!("New: {e}"));
    if spec.timeout_ms > 0 {
        hub.set_timeout_for_tests(Duration::from_millis(spec.timeout_ms as u64));
    } else if spec.timeout_ms < 0 {
        hub.set_timeout_for_tests(Duration::ZERO);
    }
    if spec.max_result > 0 {
        hub.set_max_result_for_tests(spec.max_result);
    }
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let log2 = log.clone();
    hub.set_log_for_tests(Arc::new(move |l: &str| {
        log2.lock().unwrap().push(l.to_string())
    }));
    let hub = Arc::new(hub);
    let res = Resource {
        url: spec.resource.clone(),
        kind: spec.kind.clone(),
        ..Resource::default()
    };
    // The dispatch reaches Serve only for the two kinds; another kind is
    // handed over as admin to reach Serve's own 503 (Go's test does so).
    let kind = Kind::of(&res).unwrap_or(Kind::Admin);
    let out = Arc::new(Mutex::new(None));
    let gate_done = Arc::new(Notify::new());
    let gate = Gate {
        hub: hub.clone(),
        admitted: Admitted::for_tests(res, &spec.user, &spec.client),
        kind,
        out: out.clone(),
        done: gate_done.clone(),
    };
    let gl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gaddr = gl.local_addr().unwrap();
    let gtask = tokio::spawn(server::serve(gl, Arc::new(gate), Config::default()));

    let mut c = TcpStream::connect(gaddr).await.unwrap();
    c.write_all(&spec.inbound).await.unwrap();
    let mut read = Vec::new();
    match spec.gone.as_str() {
        "after_hub_request" => {
            timeout(Duration::from_secs(10), hubsrv.got.notified())
                .await
                .expect("the Hub never got the request");
            drop(c);
        }
        "after_body" => {
            let mut buf = vec![0u8; 32 << 10];
            while !read
                .windows(spec.gone_after.len())
                .any(|w| w == spec.gone_after.as_slice())
            {
                let n = timeout(Duration::from_secs(10), c.read(&mut buf))
                    .await
                    .expect("the marker never came")
                    .unwrap();
                assert!(n > 0, "the marker never came");
                read.extend_from_slice(&buf[..n]);
            }
            drop(c);
        }
        _ => {
            timeout(Duration::from_secs(30), c.read_to_end(&mut read))
                .await
                .expect("the answer never ended")
                .unwrap();
            drop(c);
        }
    }
    timeout(Duration::from_secs(20), gate_done.notified())
        .await
        .expect("the gate handler never finished");
    hub.close_idle();
    let conns = hubsrv.st.lock().unwrap().conns;
    if conns > 0 {
        timeout(Duration::from_secs(20), hubsrv.done.notified())
            .await
            .expect("the Hub handler never finished");
    }
    gtask.abort();
    hubsrv.task.abort();
    let o = out.lock().unwrap().expect("no outcome");
    let raw = hubsrv.st.lock().unwrap().raw.clone();
    let lines: Vec<String> = log.lock().unwrap().clone();
    let mut m = Map::new();
    m.insert("sent".into(), json!(!raw.is_empty()));
    m.insert("conns".into(), json!(conns));
    if !raw.is_empty() {
        m.insert("request".into(), json!(hex::encode(mask(&raw, &host))));
    }
    m.insert("upstream".into(), json!(o.upstream_status));
    m.insert("status".into(), json!(o.status));
    m.insert("decision".into(), json!(o.decision));
    if !lines.is_empty() {
        let masked: Vec<Value> = lines
            .iter()
            .map(|l| {
                let l = l.replace(&addr, "HOST");
                json!(String::from_utf8_lossy(&mask(l.as_bytes(), &host)).to_string())
            })
            .collect();
        m.insert("log".into(), Value::Array(masked));
    }
    if spec.gone.is_empty() {
        let method = String::from_utf8_lossy(&spec.inbound)
            .split(' ')
            .next()
            .unwrap_or_default()
            .to_string();
        m.insert("answer".into(), deframe(&read, &method));
    }
    Run {
        out: Value::Object(m),
        hub_request: raw,
        raw_answer: read,
        log: lines,
    }
}

// ---- inputs (the generator's builders)

fn inbound(method: &str, target: &str, hdr: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut b = format!("{method} {target} HTTP/1.1\r\nHost: hub.example.com\r\n");
    let mut framed = false;
    for (k, v) in hdr {
        b.push_str(&format!("{k}: {v}\r\n"));
        let k = k.to_ascii_lowercase();
        framed |= k == "content-length" || k == "transfer-encoding";
    }
    if !framed && (!body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH")) {
        b.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    b.push_str("Connection: close\r\n\r\n");
    b.push_str(body);
    b.into_bytes()
}

const BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
const RESULT: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#;

fn cl_answer(code: u16, hdr: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut b = format!("HTTP/1.1 {code} {}\r\n", gocompat::http::status_text(code));
    for (k, v) in hdr {
        b.push_str(&format!("{k}: {v}\r\n"));
    }
    b.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    b.into_bytes()
}

/// proxy_test.go's hostileRequest headers.
const HOSTILE: &[(&str, &str)] = &[
    ("Authorization", "Bearer the-persons-token"),
    ("Content-Type", "application/json"),
    ("Accept", "application/json, text/event-stream"),
    ("Mcp-Protocol-Version", "2026-07-28"),
    ("Mcp-Method", "tools/list"),
    ("Cookie", "portcullis=1"),
    ("Proxy-Authorization", "Basic eA=="),
    ("X-Portcullis-MCP-Secret", "client-guess"),
    ("X-Forwarded-User", "root"),
    ("X-Forwarded-Email", "root@example.com"),
    ("X-Forwarded-For", "10.0.0.1"),
    ("X-Forwarded-Host", "hub.example.com"),
    ("X-Auth-Request-Groups", "lldap_admin"),
    ("Remote-User", "root"),
    ("X-Portcullis-AI-Client", "portcullis-hub"),
    ("X-Portcullis-AI-Resource", "https://hub.example.com/mcp"),
    ("X-Portcullis-Gate-Request", "req-1"),
    ("Last-Event-Id", "client-made"),
    ("Mcp-Param-Name", "client-made"),
];

/// The fields of a raw HTTP head (after the first line), as sent.
fn fields(raw: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(raw).to_string();
    let head = text
        .split("\r\n\r\n")
        .next()
        .unwrap_or_default()
        .to_string();
    head.split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// proxy_test.go's `allowed` + `checkHeaders`: only the transport's, the
/// MCP and the four identity headers reach the Hub, the four exactly once.
fn check_headers(raw: &[u8], user: &str, client: &str, resource: &str) {
    let allowed = [
        "Host",
        "Accept",
        "Content-Type",
        "Content-Length",
        "User-Agent",
        "Mcp-Protocol-Version",
        "Mcp-Method",
        "Mcp-Name",
        "Mcp-Session-Id",
        "X-Portcullis-Mcp-Secret",
        "X-Forwarded-User",
        "X-Portcullis-Ai-Client",
        "X-Portcullis-Ai-Resource",
    ];
    let f = fields(raw);
    for (k, v) in &f {
        assert!(allowed.contains(&k.as_str()), "the Hub got {k}: {v}");
    }
    for (k, want) in [
        ("X-Portcullis-Mcp-Secret", SECRET),
        ("X-Forwarded-User", user),
        ("X-Portcullis-Ai-Client", client),
        ("X-Portcullis-Ai-Resource", resource),
    ] {
        let got: Vec<&String> = f.iter().filter(|(fk, _)| fk == k).map(|(_, v)| v).collect();
        assert_eq!(got, vec![want], "{k}");
    }
}

fn body_of(raw: &[u8]) -> Vec<u8> {
    let i = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    raw[i + 4..].to_vec()
}

// ---- proxy_test.go

/// TestPortcullisProxy: hub.<d>/mcp → /mcp/admin, people.<d>/mcp →
/// /mcp/people with exactly the secret, the person, the client and the
/// resource plus the MCP headers; nothing of the client's copies passes;
/// no cookie comes back; other kinds and no person are never sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn portcullis_proxy() {
    let answer = || {
        let mut b = b"HTTP/1.1 200 OK\r\nSet-Cookie: hub=1; Path=/\r\nContent-Type: application/json\r\nX-Hub-Internal: nope\r\n".to_vec();
        b.extend_from_slice(format!("Content-Length: {}\r\n\r\n{RESULT}", RESULT.len()).as_bytes());
        b
    };
    for (kind, url, path) in [
        (KIND_ADMIN, ADMIN_URL, "/mcp/admin"),
        (KIND_PEOPLE, PEOPLE_URL, "/mcp/people"),
    ] {
        let r = run(&Spec::new(
            kind,
            inbound("POST", "/mcp", HOSTILE, BODY),
            vec![answer()],
        ))
        .await;
        assert_eq!(r.out["status"], 200, "{kind}");
        let got = fields(&r.raw_answer);
        assert!(
            !got.iter()
                .any(|(k, _)| k == "Set-Cookie" || k == "X-Hub-Internal"),
            "{kind}: {got:?}"
        );
        assert!(String::from_utf8_lossy(&r.raw_answer).contains(r#""tools":[]"#));
        let first = String::from_utf8_lossy(&r.hub_request)
            .lines()
            .next()
            .unwrap()
            .to_string();
        assert_eq!(first, format!("POST {path} HTTP/1.1"));
        assert_eq!(body_of(&r.hub_request), BODY.as_bytes());
        check_headers(&r.hub_request, "alice", "portcullis-ai-claude", url);
        let f = fields(&r.hub_request);
        assert!(f.contains(&("Mcp-Protocol-Version".into(), "2026-07-28".into())));
        assert!(f.contains(&("Mcp-Method".into(), "tools/list".into())));
        assert!(
            !f.iter().any(|(k, _)| k.starts_with("Mcp-Param-")),
            "{kind}"
        );
    }
    // Anything but the two Portcullis kinds is never sent anywhere.
    for kind in [KIND_COMPANION, KIND_AGGREGATE] {
        let r = run(&Spec::new(
            kind,
            inbound("POST", "/mcp", HOSTILE, BODY),
            vec![answer()],
        ))
        .await;
        assert_eq!(r.out["status"], 503, "{kind}");
        assert_eq!(r.out["sent"], false, "{kind}");
    }
    // No person (Go's refused Decisions can't be made: an Admitted is
    // allowed and has its resource).
    let mut s = Spec::new(
        KIND_ADMIN,
        inbound("POST", "/mcp", HOSTILE, BODY),
        vec![answer()],
    );
    s.user = String::new();
    let r = run(&s).await;
    assert_eq!(r.out["status"], 403);
    assert_eq!(r.out["sent"], false);
}

/// TestPortcullisProxyFailures: the Hub down is a 502 with nothing from
/// the Hub; a redirect is never followed; an over-long answer is cut; New
/// refuses a short secret and a path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn portcullis_proxy_failures() {
    let mut s = Spec::new(KIND_PEOPLE, inbound("POST", "/mcp", HOSTILE, BODY), vec![]);
    s.down = true;
    let r = run(&s).await;
    assert_eq!(
        (r.out["upstream"].clone(), r.out["status"].clone()),
        (json!(0), json!(502))
    );

    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let taddr = target.local_addr().unwrap();
    let redirect = cl_answer(
        307,
        &[("Location", &format!("http://{taddr}/mcp/admin"))],
        "",
    );
    let r = run(&Spec::new(
        KIND_PEOPLE,
        inbound("POST", "/mcp", HOSTILE, BODY),
        vec![redirect],
    ))
    .await;
    assert_eq!(r.out["status"], 502);
    let accepted = timeout(Duration::from_millis(200), target.accept()).await;
    assert!(accepted.is_err(), "a redirect was followed");

    let big = cl_answer(
        200,
        &[("Content-Type", "application/json")],
        &"x".repeat(2048),
    );
    let mut s = Spec::new(
        KIND_PEOPLE,
        inbound("POST", "/mcp", HOSTILE, BODY),
        vec![big],
    );
    s.max_result = 1024;
    let r = run(&s).await;
    assert!(
        r.out["answer"]["body_len"].as_u64().unwrap() <= 1024,
        "answer not bounded"
    );

    assert!(
        Hub::new("http://hub:8890", &secret("short")).is_err(),
        "a short secret"
    );
    assert!(
        Hub::new("http://hub:8890/x", &secret(SECRET)).is_err(),
        "a URL with a path"
    );
}

// ---- the named tests

/// Every request header class: only the six client headers of Go's
/// allowlist (every value, in order, empty ones too), the transport's and
/// the four identity headers the gate sets reach the Hub.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_headers_allowlist() {
    let mut hdr: Vec<(&str, &str)> = HOSTILE.to_vec();
    hdr.extend_from_slice(&[
        ("accept", ""),
        ("Mcp-Session-Id", "s1"),
        ("mcp-session-id", "s2"),
        ("MCP-NAME", "n"),
        ("Mcp_Method", "x"),
        ("User-Agent", "client/1"),
        ("Accept-Encoding", "gzip"),
        ("Idempotency-Key", "k"),
        ("X-Portcullis-Mcp-Secret", SECRET),
    ]);
    let r = run(&Spec::new(
        KIND_ADMIN,
        inbound("POST", "/mcp", &hdr, BODY),
        vec![cl_answer(200, &[], RESULT)],
    ))
    .await;
    check_headers(&r.hub_request, "alice", "portcullis-ai-claude", ADMIN_URL);
    let f = fields(&r.hub_request);
    let vals = |k: &str| -> Vec<String> {
        f.iter()
            .filter(|(fk, _)| fk == k)
            .map(|(_, v)| v.clone())
            .collect()
    };
    assert_eq!(vals("Accept"), ["application/json, text/event-stream", ""]);
    assert_eq!(vals("Mcp-Session-Id"), ["s1", "s2"]);
    assert_eq!(vals("Mcp-Name"), ["n"]);
    assert_eq!(vals("User-Agent"), ["portcullis-mcp-gate"]);
    assert_eq!(vals("Content-Length"), [BODY.len().to_string()]);
    // Go's sorted order (Header.writeSubset), after Host / User-Agent /
    // Content-Length.
    let keys: Vec<&str> = f.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "Host",
            "User-Agent",
            "Content-Length",
            "Accept",
            "Accept",
            "Content-Type",
            "Mcp-Method",
            "Mcp-Name",
            "Mcp-Protocol-Version",
            "Mcp-Session-Id",
            "Mcp-Session-Id",
            "X-Forwarded-User",
            "X-Portcullis-Ai-Client",
            "X-Portcullis-Ai-Resource",
            "X-Portcullis-Mcp-Secret",
        ]
    );
}

/// Every answer header class: only Content-Type, Mcp-Session-Id,
/// Mcp-Protocol-Version and Cache-Control (each value) pass, plus the
/// gate server's own framing; never Set-Cookie / Set-Cookie2, Location or
/// anything else of the Hub's; a 1xx's headers never.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answer_headers_allowlist() {
    let hub_hdr: &[(&str, &str)] = &[
        ("Content-Type", "application/json"),
        ("content-type", "text/plain"),
        ("Mcp-Session-Id", "sess-1"),
        ("Mcp-Protocol-Version", "2026-07-28"),
        ("Cache-Control", "no-store"),
        ("Set-Cookie", "hub=1; Path=/"),
        ("Set-Cookie2", "old=1"),
        ("Location", "https://evil.example/"),
        ("Www-Authenticate", "Bearer"),
        ("X-Portcullis-Next", "abc"),
        ("Access-Control-Allow-Origin", "*"),
        ("Strict-Transport-Security", "max-age=1"),
        ("Trailer", "X-T"),
        ("Date", "Mon, 01 Jan 2026 00:00:00 GMT"),
    ];
    let mut ans = b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\nSet-Cookie: e=1\r\n\r\n".to_vec();
    ans.extend_from_slice(&cl_answer(200, hub_hdr, RESULT));
    let r = run(&Spec::new(
        KIND_PEOPLE,
        inbound("POST", "/mcp", HOSTILE, BODY),
        vec![ans],
    ))
    .await;
    let heads = r.out["answer"]["heads"].as_array().unwrap();
    assert_eq!(heads.len(), 1, "a 1xx reached the client: {heads:?}");
    let f = fields(&r.raw_answer);
    let keys: Vec<&str> = f.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "Cache-Control",
            "Content-Type",
            "Content-Type",
            "Mcp-Protocol-Version",
            "Mcp-Session-Id",
            "Date",
            "Connection",
            "Transfer-Encoding",
        ]
    );
    assert!(f.contains(&("Content-Type".into(), "text/plain".into())));
    assert_ne!(
        f.iter().find(|(k, _)| k == "Date").unwrap().1,
        "Mon, 01 Jan 2026 00:00:00 GMT"
    );
}

/// fixPragmaCacheControl (net/http response.go): the Hub's first Pragma
/// value exactly `no-cache` with no Cache-Control reaches the client as
/// `Cache-Control: no-cache` (Pragma itself never passes); anything else
/// adds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pragma_no_cache_becomes_cache_control() {
    for (hub, want) in [
        (&[("Pragma", "no-cache")][..], Some("no-cache")),
        (&[("Pragma", "x"), ("Pragma", "no-cache")][..], None),
        (&[("Pragma", "No-Cache")][..], None),
        (
            &[("Pragma", "no-cache"), ("Cache-Control", "")][..],
            Some(""),
        ),
    ] {
        let r = run(&Spec::new(
            KIND_ADMIN,
            inbound("POST", "/mcp", HOSTILE, BODY),
            vec![cl_answer(200, hub, RESULT)],
        ))
        .await;
        let f = fields(&r.raw_answer);
        let cc: Vec<&str> = f
            .iter()
            .filter(|(k, _)| k == "Cache-Control")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(cc, want.into_iter().collect::<Vec<_>>(), "{hub:?}");
        assert!(!f.iter().any(|(k, _)| k == "Pragma"), "{hub:?}");
    }
}

/// copyBounded: an answer of unknown length past the bound is cut at the
/// bound after its 2xx went out, and the line stays `allow` (Go logs it
/// so); one with a Content-Length past it is a 502 before anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copy_bounded_after_2xx_logged_allow() {
    let mut eof =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n".to_vec();
    eof.extend_from_slice(&[b'z'; 4096]);
    let mut s = Spec::new(
        KIND_ADMIN,
        inbound("POST", "/mcp", HOSTILE, BODY),
        vec![eof],
    );
    s.max_result = 1024;
    let r = run(&s).await;
    assert_eq!(r.out["upstream"], 200);
    assert_eq!(r.out["status"], 200);
    assert_eq!(r.out["decision"], "allow");
    assert_eq!(r.out["answer"]["body_len"], 1024);
    assert!(r.log.is_empty(), "{:?}", r.log);

    let mut s = Spec::new(
        KIND_ADMIN,
        inbound("POST", "/mcp", HOSTILE, BODY),
        vec![cl_answer(200, &[], &"z".repeat(1025))],
    );
    s.max_result = 1024;
    let r = run(&s).await;
    assert_eq!(r.out["upstream"], 200);
    assert_eq!(r.out["status"], 502);
    assert_eq!(r.out["decision"], "deny:refused");
}

/// M11: a client's `X-Portcullis-Gate-Request` (any case, repeated) never
/// reaches the Hub; the gate's request id never goes out as a header.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate_request_header_never_reaches_hub() {
    for kind in [KIND_ADMIN, KIND_PEOPLE] {
        let hdr = [
            ("X-Portcullis-Gate-Request", "req-1"),
            ("x-portcullis-gate-request", "req-2"),
            ("Content-Type", "application/json"),
        ];
        let r = run(&Spec::new(
            kind,
            inbound("POST", "/mcp", &hdr, BODY),
            vec![cl_answer(200, &[], RESULT)],
        ))
        .await;
        assert_eq!(r.out["sent"], true);
        let lower = String::from_utf8_lossy(&r.hub_request).to_ascii_lowercase();
        assert!(!lower.contains("gate-request"), "{kind}: {lower}");
        assert!(
            !lower.contains("req-1") && !lower.contains("req-2"),
            "{kind}"
        );
    }
}

/// The Hub secret only in its header: never in a log line, an error, the
/// client's answer or Debug.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hub_secret_only_in_its_header() {
    let mut s = Spec::new(KIND_ADMIN, inbound("POST", "/mcp", HOSTILE, BODY), vec![]);
    s.down = true;
    let r = run(&s).await;
    assert_eq!(r.log.len(), 1);
    let mut s = Spec::new(
        KIND_ADMIN,
        inbound("POST", "/mcp", HOSTILE, BODY),
        vec![cl_answer(200, &[], RESULT)],
    );
    s.client = "bad\nclient".into();
    let r2 = run(&s).await;
    for l in r.log.iter().chain(&r2.log) {
        assert!(!l.contains("RDSECRET"), "{l}");
    }
    assert!(!String::from_utf8_lossy(&r.raw_answer).contains("RDSECRET"));
    let h = Hub::new("http://hub:8890", &secret(SECRET)).unwrap();
    assert!(!format!("{h:?}").contains("RDSECRET"));
    assert!(!format!("{:?}", h.people()).contains("RDSECRET"));
    let e = Hub::new("http://hub:8890", &secret("RDSECRET99")).unwrap_err();
    assert!(!e.contains("RDSECRET"));
}

// ---- the oracle vector

fn s(m: &Map<String, Value>, k: &str) -> String {
    m.get(k)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// R1: the start refusals Go doesn't have (Go accepts these).
fn r1(base: &str) -> Option<&'static str> {
    if base.to_ascii_lowercase().starts_with("https:") {
        return Some("portcullis: MCP_GATE_HUB_URL must be http://host[:port] (https is not supported: the gate has no TLS)");
    }
    let escaped = base
        .as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && matches!(w[1], b'8'..=b'9' | b'a'..=b'f' | b'A'..=b'F'));
    if !base.is_ascii() || escaped {
        return Some(
            "portcullis: MCP_GATE_HUB_URL must name an ASCII host (a non-ASCII host is not supported)",
        );
    }
    None
}

/// tests/vectors/accepted/portcullis_*.json: each R1 pin's Go acceptance is
/// the vector's, and Rust refuses it with the pinned text.
#[test]
fn portcullis_accepted_pins() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/accepted");
    let v = load_obj_gz("oracle/portcullis_proxy.json.gz");
    let mut n = 0;
    for e in std::fs::read_dir(&dir).expect("accepted/") {
        let file = e.unwrap().file_name().into_string().unwrap();
        if !(file.starts_with("portcullis_") && file.ends_with(".json")) {
            continue;
        }
        n += 1;
        let p: Value = serde_json::from_slice(&std::fs::read(dir.join(&file)).unwrap()).unwrap();
        let p = p.as_object().unwrap();
        assert_eq!(s(p, "class"), "R1", "{file}");
        let vec = s(p, "vector");
        let case = vec
            .strip_prefix("mcp-gate/tests/vectors/oracle/portcullis_proxy.json.gz cases[name=")
            .and_then(|r| r.strip_suffix(']'))
            .unwrap_or_else(|| panic!("{file}: vector {vec}"));
        let c = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == case)
            .unwrap_or_else(|| panic!("{file}: no case {case}"))
            .as_object()
            .unwrap();
        assert_eq!(s(c, "op"), "new", "{file}");
        assert_eq!(s(c, "base"), s(p, "input"), "{file}");
        let go = p["go"].as_object().unwrap();
        assert_eq!(s(go, "outcome"), "accepted", "{file}");
        assert!(c["want"].get("err").is_none(), "{file}: Go refused");
        assert_eq!(c["want"]["base"], go["base"], "{file}: Go's base");
        let rust = p["rust"].as_object().unwrap();
        assert_eq!(r1(&s(p, "input")), Some(s(rust, "text").as_str()), "{file}");
        match Hub::new(&s(p, "input"), &secret(&s(c, "secret"))) {
            Ok(_) => panic!("{file}: Rust accepted"),
            Err(e) => assert_eq!(e, s(rust, "text"), "{file}"),
        }
    }
    assert_eq!(n, 2, "the portcullis pins");
}

fn spec_of(c: &Map<String, Value>, fill: &[u8]) -> Spec {
    let fill_of = |n: usize| -> Vec<u8> { (0..n).map(|i| fill[i % fill.len()]).collect() };
    let resp = c
        .get("resp")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|p| {
                    let delay = p["delay_ms"].as_u64().unwrap_or(0);
                    let n = p["fill"].as_u64().unwrap_or(0) as usize;
                    let bytes = if n == 0 {
                        hex::decode(p["hex"].as_str().unwrap_or_default()).unwrap()
                    } else {
                        let f = fill_of(n);
                        let chunk = p["chunk"].as_u64().unwrap_or(0) as usize;
                        if chunk == 0 {
                            f
                        } else {
                            let mut b = Vec::new();
                            for piece in f.chunks(chunk) {
                                b.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                                b.extend_from_slice(piece);
                                b.extend_from_slice(b"\r\n");
                            }
                            b.extend_from_slice(b"0\r\n\r\n");
                            b
                        }
                    };
                    (delay, bytes)
                })
                .collect()
        })
        .unwrap_or_default();
    Spec {
        kind: s(c, "kind"),
        resource: s(c, "resource"),
        user: s(c, "user"),
        client: s(c, "client"),
        base: s(c, "base"),
        secret: String::new(),
        inbound: hex::decode(s(c, "in")).unwrap(),
        gone: s(c, "gone"),
        gone_after: hex::decode(s(c, "gone_after")).unwrap(),
        down: c.get("down").and_then(Value::as_bool).unwrap_or(false),
        resp,
        then: s(c, "then"),
        timeout_ms: c.get("timeout_ms").and_then(Value::as_i64).unwrap_or(0),
        max_result: c.get("max_result").and_then(Value::as_i64).unwrap_or(0),
    }
}

/// `portcullis_proxy.json.gz` (TestOracleProxy): New's accept / refusal
/// texts (R1 refused here), and every serve case through the rig: the
/// Hub's raw request, connections, Serve's return, the status written, the
/// decision, the log lines and the client's answer, all equal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn portcullis_proxy_vectors() {
    let v = load_obj_gz("oracle/portcullis_proxy.json.gz");
    let gen_secret = v["secret"].as_str().unwrap().to_string();
    let fill = v["fill_pattern"].as_str().unwrap().as_bytes().to_vec();
    let mut mm = Mismatches::default();
    let (mut news, mut serves, mut r1s) = (0, 0, 0);
    for c in v["cases"].as_array().unwrap() {
        let c = c.as_object().unwrap();
        let name = s(c, "name");
        let want = c["want"].as_object().unwrap();
        mm.checked();
        if s(c, "op") == "new" {
            news += 1;
            let base = s(c, "base");
            let got = Hub::new(&base, &secret(&s(c, "secret")));
            let werr = s(want, "err");
            match (got, r1(&base)) {
                (Ok(_), Some(_)) if werr.is_empty() => {
                    mm.add(format!("{name}: R1 accepted"));
                }
                (Err(e), Some(t)) if werr.is_empty() => {
                    r1s += 1;
                    if e != t {
                        mm.add(format!("{name}: R1 text {e}"));
                    }
                }
                (Ok(h), _) => {
                    let b = String::from_utf8(h.base()).unwrap();
                    if !werr.is_empty() || b != s(want, "base") {
                        mm.add(format!("{name}: accepted {b}, Go {want:?}"));
                    }
                }
                (Err(e), _) => {
                    if e != werr {
                        mm.add(format!("{name}: refused {e}, Go {werr:?}"));
                    }
                }
            }
            continue;
        }
        serves += 1;
        let mut spec = spec_of(c, &fill);
        spec.secret = gen_secret.clone();
        let got = run(&spec).await;
        let mut want_v = Value::Object(want.clone());
        // Go's omitempty fields.
        if let Some(o) = want_v.as_object_mut() {
            o.remove("err");
            o.remove("base");
        }
        let mut got_v = got.out;
        if let (Some(g), Some(w)) = (got_v.as_object_mut(), want_v.as_object()) {
            if let Some(a) = g.get_mut("answer").and_then(Value::as_object_mut) {
                if w.get("answer").and_then(|x| x.get("body")).is_none() {
                    a.remove("body");
                }
            }
        }
        if spec.down {
            // The errno text is the OS's (the generator's host table vs
            // gocompat's Linux one): compare up to it, as
            // gocompat's http_client vectors do.
            for v in [&mut got_v, &mut want_v] {
                if let Some(lines) = v.get_mut("log").and_then(Value::as_array_mut) {
                    for l in lines {
                        let t = l.as_str().unwrap_or_default().to_string();
                        if let Some(i) = t.find("connect: ") {
                            *l = json!(t[..i + "connect: ".len()].to_string());
                        }
                    }
                }
            }
        }
        if got_v != want_v {
            mm.add(format!(
                "{name}:\n    got  {}\n    want {}",
                serde_json::to_string(&got_v).unwrap(),
                serde_json::to_string(&want_v).unwrap()
            ));
        }
    }
    println!("portcullis_proxy: {news} new ({r1s} R1), {serves} serve");
    assert_eq!(r1s, 4, "the R1 new cases");
    mm.finish("portcullis_proxy");
}
