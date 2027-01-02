//! gocompat::http::client (feature `http-client`) pinned by Go's
//! http.Client with the gate's transports (vectors/http_client_mcp.json.gz;
//! generator `TestOracleGocompatHTTPClient` in
//! mcp-gate/oracle_httpclient_test.go): every case replayed against a Rust
//! recording raw server that reads requests as the Go one does; the bytes
//! the server saw, the connection each came on, and per request the error
//! text or the status, Status, ContentLength, header and body (with the
//! read's error) must be Go's. Each case runs three times: the body read
//! chunk by chunk (`next_chunk`, Go's ReadAll keeps the bytes before an
//! error), by 32 KiB reads (`read`, the same) and whole (`read_all`).
//!
//! Plus the behaviours a vector can't hold: every header byte refused as
//! Go refuses it, no redirect followed, a body streamed chunk by chunk
//! before the server sends the next one, and the idle pool's reuse, limits
//! and expiry.

#![cfg(feature = "http-client")]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{load_obj_gz, unhex, Mismatches};
use gocompat::http::client::{
    Body, Client, ClientConfig, ClientError, Request, SecretHeader, SECRET_HEADER_KEYS,
};
use gocompat::http::Header;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;
use zeroize::Zeroizing;

/// The gate's transports (oracle_httpclient_test.go hcTransport).
fn config(name: &str) -> ClientConfig {
    let mut c = ClientConfig {
        name: "mcp-gate",
        service: "upstream",
        dial_timeout: Duration::from_secs(5),
        keep_alive: Duration::from_secs(15),
        disable_compression: true,
        max_idle_conns: 0,
        max_idle_conns_per_host: 0,
        idle_conn_timeout: Duration::from_secs(90),
        response_header_timeout: None,
    };
    match name {
        "proxy" => c.max_idle_conns = 50,
        "bridge" => c.max_idle_conns = 100,
        "hubapi" => {
            c.max_idle_conns = 16;
            c.response_header_timeout = Some(Duration::from_secs(25));
        }
        "rht" => {
            c.max_idle_conns = 16;
            c.response_header_timeout = Some(Duration::from_millis(300));
        }
        _ => panic!("transport {name}"),
    }
    c
}

fn method(m: &str) -> &'static str {
    match m {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "HEAD" => "HEAD",
        "CONNECT" => "CONNECT",
        "PROPFIND" => "PROPFIND",
        "SEARCH" => "SEARCH",
        _ => panic!("method {m}"),
    }
}

fn secret_key(k: &[u8]) -> Option<&'static [u8]> {
    SECRET_HEADER_KEYS.iter().copied().find(|s| *s == k)
}

fn replace(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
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

/// One request's raw bytes, read as oracle_httpclient_test.go
/// hcReadRequest does (Ok(None): EOF before any byte).
async fn read_request(br: &mut BufReader<TcpStream>) -> (Vec<u8>, bool) {
    let mut raw = Vec::new();
    let mut cl: i64 = -1;
    let mut chunked = false;
    loop {
        let mut line = Vec::new();
        match br.read_until(b'\n', &mut line).await {
            Ok(0) | Err(_) => return (raw, false),
            Ok(_) => {}
        }
        raw.extend_from_slice(&line);
        if !line.ends_with(b"\n") {
            return (raw, false);
        }
        if line == b"\r\n" {
            break;
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end_matches(['\r', '\n']);
        if let Some((k, v)) = text.split_once(':') {
            match k.to_ascii_lowercase().as_str() {
                "content-length" => cl = v.trim().parse().unwrap_or(0),
                "transfer-encoding" => chunked = v.trim().eq_ignore_ascii_case("chunked"),
                _ => {}
            }
        }
    }
    async fn read(br: &mut BufReader<TcpStream>, n: usize) -> (Vec<u8>, bool) {
        let mut b = vec![0u8; n];
        let r = br.read_exact(&mut b).await;
        (b, r.is_ok())
    }
    if chunked {
        loop {
            let mut line = Vec::new();
            match br.read_until(b'\n', &mut line).await {
                Ok(0) | Err(_) => return (raw, false),
                Ok(_) => {}
            }
            raw.extend_from_slice(&line);
            let text = String::from_utf8_lossy(&line);
            let size = text.trim_end_matches(['\r', '\n']);
            let size = size.split(';').next().unwrap_or("").trim();
            let Ok(n) = i64::from_str_radix(size, 16) else {
                return (raw, false);
            };
            if n == 0 {
                loop {
                    let mut tl = Vec::new();
                    match br.read_until(b'\n', &mut tl).await {
                        Ok(0) | Err(_) => return (raw, false),
                        Ok(_) => {}
                    }
                    raw.extend_from_slice(&tl);
                    if tl == b"\r\n" {
                        return (raw, true);
                    }
                }
            }
            let (b, ok) = read(br, n as usize + 2).await;
            raw.extend_from_slice(&b);
            if !ok {
                return (raw, false);
            }
        }
    }
    if cl > 0 {
        let (b, ok) = read(br, cl as usize).await;
        raw.extend_from_slice(&b);
        return (raw, ok);
    }
    (raw, true)
}

type Seen = Arc<Mutex<Vec<(usize, Vec<u8>)>>>;

struct Server {
    port: u16,
    seen: Seen,
    accept: tokio::task::JoinHandle<()>,
    conns: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

/// oracle_httpclient_test.go hcServe: every connection answers its
/// requests in turn with `response` (after `stall`), closing after it when
/// `close`.
async fn serve(response: Vec<u8>, close: bool, stall: Duration) -> Server {
    serve_with(response, close, stall, false).await
}

/// [`serve`]; `drop_second`: each connection reads its second request to
/// its end and closes without answering (hcCase.dropSecond).
async fn serve_with(response: Vec<u8>, close: bool, stall: Duration, drop_second: bool) -> Server {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let conns: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> = Arc::default();
    let (seen2, conns2) = (seen.clone(), conns.clone());
    let accept = tokio::spawn(async move {
        let mut n = 0usize;
        loop {
            let Ok((s, _)) = ln.accept().await else {
                return;
            };
            let id = n;
            n += 1;
            let (seen, response) = (seen2.clone(), response.clone());
            let h = tokio::spawn(async move {
                let mut br = BufReader::new(s);
                for i in 0usize.. {
                    let (raw, ok) = read_request(&mut br).await;
                    if !raw.is_empty() {
                        seen.lock().unwrap().push((id, raw));
                    }
                    if !ok || (drop_second && i == 1) {
                        return;
                    }
                    if !stall.is_zero() {
                        tokio::time::sleep(stall).await;
                    }
                    if br.get_mut().write_all(&response).await.is_err() || close {
                        return;
                    }
                }
            });
            conns2.lock().unwrap().push(h);
        }
    });
    Server {
        port,
        seen,
        accept,
        conns,
    }
}

impl Server {
    /// Stops accepting and waits for every connection to end.
    async fn finish(self) -> Vec<(usize, Vec<u8>)> {
        self.accept.abort();
        let _ = self.accept.await;
        let hs: Vec<_> = std::mem::take(&mut *self.conns.lock().unwrap());
        for h in hs {
            let _ = tokio::time::timeout(Duration::from_secs(20), h).await;
        }
        let seen = self.seen.lock().unwrap().clone();
        seen
    }
}

/// A loopback port nothing listens on while the returned socket lives: it
/// is bound (without SO_REUSEADDR) but never listening, so a connect is
/// refused and no other `bind("127.0.0.1:0")` or outgoing connect in the
/// process can be given it. A listener bound and dropped frees its port
/// at once, and the tests run in parallel: a vector's recording server
/// got such a port and saw `client_refuses_what_go_refuses`'s requests
/// (seen in CI). Linux answers a SYN to a bound, not listening socket with
/// a reset (macOS drops it; the vectors' refusal is Linux's).
fn closed_port() -> (tokio::net::TcpSocket, u16) {
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    assert!(!s.reuseaddr().unwrap(), "the closed port must be exclusive");
    s.bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .unwrap();
    let port = s.local_addr().unwrap().port();
    (s, port)
}

/// hcFill: the marker the case's `fill` 'a' bytes replace.
const FILL: &[u8] = b"<FILL>";

/// A dial error's text up to its errno text ("…connect: "); the whole
/// text when it has none.
fn errno_cut(e: &str) -> String {
    match e.rfind("connect: ") {
        Some(i) => e[..i + "connect: ".len()].to_string(),
        None => e.to_string(),
    }
}

fn hex_of(v: &Value, k: &str) -> Vec<u8> {
    unhex(v[k].as_str().unwrap_or_else(|| panic!("no {k}")))
}

fn build(c: &Value, port: u16) -> Result<Request, String> {
    let raw = [
        format!("http://127.0.0.1:{port}").into_bytes(),
        hex_of(c, "path_hex"),
    ]
    .concat();
    let url = gocompat::url::parse(&raw)?;
    let mut header = Header::new();
    let mut secret_header = Vec::new();
    for kv in c["header"].as_array().into_iter().flatten() {
        let k = unhex(kv[0].as_str().unwrap());
        let v = unhex(kv[1].as_str().unwrap());
        match secret_key(&k) {
            Some(sk) => secret_header.push(SecretHeader::new(sk, &v)),
            None => header.add_raw(k, v),
        }
    }
    let body = hex_of(c, "body_hex");
    let mode = c["body_mode"].as_str().unwrap();
    Ok(Request {
        method: method(c["method"].as_str().unwrap()),
        url,
        host: c["host"].as_str().unwrap().as_bytes().to_vec(),
        header,
        secret_header,
        // "" (the generator's default): Go's nil body.
        // hcCase.bodyMode: "" (the generator's default) is Go's nil body.
        body: match mode {
            "" => Body::None,
            "sized" => Body::InMemory(Zeroizing::new(body)),
            "nopcloser" => Body::Opaque(Zeroizing::new(body)),
            "chunked" => Body::Unknown(Zeroizing::new(body)),
            m => panic!("body mode {m}"),
        },
    })
}

/// One request's result as the generator records it.
async fn once(client: &Client, c: &Value, port: u16, how: &str) -> Value {
    let port_text = format!("127.0.0.1:{port}");
    let sub = |b: &[u8]| replace(b, port_text.as_bytes(), b"127.0.0.1:PORT");
    let subs = |b: &[u8]| String::from_utf8_lossy(&sub(b)).into_owned();
    let req = match build(c, port) {
        Ok(r) => r,
        Err(e) => return serde_json::json!({ "new_error": subs(e.as_bytes()) }),
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let resp = match client.send(req, Some(deadline)).await {
        Ok(r) => r,
        Err(e) => return serde_json::json!({ "error": subs(&e.text()) }),
    };
    let mut header = Vec::new();
    for (k, vs) in resp.header.iter() {
        let vs: Vec<Value> = vs
            .iter()
            .map(|v| Value::from(hex::encode(sub(v))))
            .collect();
        header.push(serde_json::json!([hex::encode(k), vs]));
    }
    let (status, status_text, cl) = (resp.status, resp.status_text.clone(), resp.content_length);
    let mut body = resp.body;
    let mut got: Vec<u8> = Vec::new();
    let mut berr = String::new();
    if how == "next_chunk" {
        loop {
            match body.next_chunk(Some(deadline)).await {
                Ok(Some(b)) => {
                    assert!(!b.is_empty(), "next_chunk returned an empty chunk");
                    got.extend_from_slice(&b);
                }
                Ok(None) => break,
                Err(e) => {
                    // The same error again on the next call.
                    assert_eq!(body.next_chunk(Some(deadline)).await.err(), Some(e.clone()));
                    berr = subs(&e.text());
                    break;
                }
            }
        }
    } else if how == "read" {
        loop {
            match body.read(32 << 10, Some(deadline)).await {
                Ok(Some(b)) => {
                    assert!(!b.is_empty(), "read returned no bytes");
                    assert!(b.len() <= 32 << 10, "read past its max");
                    got.extend_from_slice(&b);
                }
                Ok(None) => break,
                Err(e) => {
                    assert_eq!(
                        body.read(32 << 10, Some(deadline)).await.err(),
                        Some(e.clone())
                    );
                    berr = subs(&e.text());
                    break;
                }
            }
        }
    } else {
        match body.read_all(Some(deadline)).await {
            Ok(b) => got = b.to_vec(),
            Err(e) => berr = subs(&e.text()),
        }
    }
    serde_json::json!({
        "error": "",
        "status": status,
        "status_text": String::from_utf8_lossy(&status_text),
        "content_length": cl,
        // Go's nil slice: null when the response has no header.
        "header": if header.is_empty() { Value::Null } else { Value::from(header) },
        "body_hex": hex::encode(sub(&got)),
        "body_error": berr,
    })
}

/// Replays one case; the mismatches.
async fn replay(c: &Value, how: &str) -> Vec<String> {
    let name = c["name"].as_str().unwrap();
    let fill = vec![b'a'; c["fill"].as_u64().unwrap() as usize];
    let response = {
        let r = hex_of(c, "response_hex");
        let at = r
            .windows(FILL.len())
            .position(|w| w == FILL)
            .unwrap_or(r.len());
        let rest = r.get(at + FILL.len()..).unwrap_or_default();
        [&r[..at], fill.as_slice(), rest].concat()
    };
    let dial_closed = c["dial_closed"].as_bool().unwrap();
    // hcCase.dialClosed: nothing listens on the port (held until the
    // case ends).
    let (server, port, _closed) = if dial_closed {
        let (s, port) = closed_port();
        (None, port, Some(s))
    } else {
        let server = serve_with(
            response,
            c["close"].as_bool().unwrap(),
            Duration::from_millis(c["stall_ms"].as_u64().unwrap()),
            c["drop_second"].as_bool().unwrap(),
        )
        .await;
        let port = server.port;
        (Some(server), port, None)
    };
    let client = Client::new(config(c["transport"].as_str().unwrap()));
    let mut results = Vec::new();
    for _ in 0..c["repeat"].as_u64().unwrap() {
        let mut r = once(&client, c, port, how).await;
        if dial_closed {
            // The errno text is the OS's (Go's darwin table vs gocompat's
            // Linux one): compare up to it; both must refuse.
            if let Some(e) = r["error"].as_str() {
                r["error"] = Value::from(errno_cut(e));
            }
        }
        results.push(r);
    }
    client.close_idle();
    let seen = match server {
        Some(s) => s.finish().await,
        None => Vec::new(),
    };
    let port_text = format!("127.0.0.1:{port}");
    let seen: Vec<Value> = seen
        .iter()
        .map(|(conn, raw)| {
            serde_json::json!({
                "conn": conn,
                "raw_hex": hex::encode(replace(raw, port_text.as_bytes(), b"127.0.0.1:PORT")),
            })
        })
        .collect();
    let mut bad = Vec::new();
    let want_reqs = c["requests"].as_array().cloned().unwrap_or_default();
    if seen != want_reqs {
        let show = |v: &[Value]| -> Vec<String> {
            v.iter()
                .map(|r| {
                    format!(
                        "{}:{:?}",
                        r["conn"],
                        String::from_utf8_lossy(&unhex(r["raw_hex"].as_str().unwrap()))
                    )
                })
                .collect()
        };
        bad.push(format!(
            "{name} ({how}): requests\n    got  {:?}\n    want {:?}",
            show(&seen),
            show(&want_reqs)
        ));
    }
    let want = c["results"].as_array().unwrap();
    for (i, (g, w)) in results.iter().zip(want).enumerate() {
        // read_all keeps no bytes before an error (enroll's callers use
        // none): compare the error only.
        let mut w = w.clone();
        if dial_closed {
            let e = w["error"].as_str().map(errno_cut).unwrap_or_default();
            assert!(e.ends_with("connect: "), "{name}: {e}");
            w["error"] = Value::from(e);
        }
        let mut g = g.clone();
        if how == "read_all" && w["body_error"].as_str().is_some_and(|e| !e.is_empty()) {
            w["body_hex"] = Value::from("");
            g["body_hex"] = Value::from("");
        }
        if g != w {
            bad.push(format!("{name} ({how}) #{i}:\n    got  {g}\n    want {w}"));
        }
    }
    if results.len() != want.len() {
        bad.push(format!(
            "{name}: {} results, want {}",
            results.len(),
            want.len()
        ));
    }
    bad
}

async fn replay_where(filter: impl Fn(&str) -> bool, what: &str) {
    let v = load_obj_gz("http_client_mcp.json.gz");
    let cases = v["cases"].as_array().unwrap();
    let mut m = Mismatches::default();
    for c in cases {
        if !filter(c["name"].as_str().unwrap()) {
            continue;
        }
        for how in ["next_chunk", "read", "read_all"] {
            m.checked();
            for b in replay(c, how).await {
                m.add(b);
            }
        }
    }
    m.finish(what);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_client_mcp_vectors() {
    replay_where(|_| true, "http_client_mcp").await;
}

/// The request bytes: line, Host, User-Agent, the length or chunked
/// framing, sorted headers, no Accept-Encoding (DisableCompression).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_write_order_matches_go() {
    replay_where(
        |n| {
            n.starts_with("get_")
                || n.starts_with("post_")
                || n.starts_with("put_")
                || n.starts_with("delete_")
                || n.starts_with("head")
                || n.starts_with("user_agent")
                || n.starts_with("host_")
                || n == "excluded_keys"
                || n == "accept_encoding_set"
                || n == "hubapi_post"
                || n == "bridge_post"
        },
        "request_write_order",
    )
    .await;
}

/// Review Focus 4: every byte 0x00-0xff in a header name and in a value
/// (plain and in a secret slot) is refused exactly when Go refuses it,
/// before anything is dialled, with Go's text; the refusal names the key,
/// never the value.
#[tokio::test]
async fn client_refuses_what_go_refuses() {
    // Nothing listens here: an accepted header gets as far as the dial.
    let (_dead, port) = closed_port();
    let client = Client::new(config("proxy"));
    let url = gocompat::url::parse(format!("http://127.0.0.1:{port}/mcp").as_bytes()).unwrap();
    let req = |header: Header, secret_header: Vec<SecretHeader>| Request {
        method: "POST",
        url: url.clone(),
        host: Vec::new(),
        header,
        secret_header,
        body: Body::InMemory(Zeroizing::new(b"{}".to_vec())),
    };
    let refused = |r: &Result<_, ClientError>, what: &str| -> Option<String> {
        match r {
            Err(ClientError::Text(t)) => {
                let t = String::from_utf8_lossy(t).into_owned();
                t.contains(what).then_some(t)
            }
            _ => None,
        }
    };
    // Go's tables, written out independently of the port.
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let value_ok = |b: u8| b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80;
    for b in 0u8..=255 {
        let mut h = Header::new();
        let name = vec![b'X', b, b'y'];
        h.add_raw(name.clone(), b"v".to_vec());
        let r = client.round_trip(&req(h, vec![]), None).await.map(|_| ());
        let got = refused(&r, "invalid header field name");
        assert_eq!(got.is_some(), !tchar(b), "name byte {b:#04x}: {r:?}");
        if let Some(t) = got {
            assert_eq!(
                t,
                format!(
                    "net/http: invalid header field name {}",
                    gocompat::strconv::quote_bytes(&name)
                )
            );
        }
        for v in [vec![b'a', b, b'z'], vec![b, b'a', b], vec![b]] {
            let mut h = Header::new();
            h.add_raw(b"X-V".to_vec(), v.clone());
            let r = client.round_trip(&req(h, vec![]), None).await.map(|_| ());
            let got = refused(&r, "invalid header field value");
            assert_eq!(got.is_some(), !value_ok(b), "value byte {b:#04x}: {r:?}");
            if let Some(t) = got {
                assert_eq!(t, "net/http: invalid header field value for \"X-V\"");
            }
            // The same value in a secret slot.
            let s = vec![SecretHeader::new(b"Authorization", &v)];
            let r = client
                .round_trip(&req(Header::new(), s), None)
                .await
                .map(|_| ());
            let got = refused(&r, "invalid header field value");
            assert_eq!(got.is_some(), !value_ok(b), "secret byte {b:#04x}: {r:?}");
            if let Some(t) = got {
                assert_eq!(
                    t,
                    "net/http: invalid header field value for \"Authorization\""
                );
            }
        }
    }
    let mut h = Header::new();
    h.add_raw(Vec::new(), b"v".to_vec());
    let r = client.round_trip(&req(h, vec![]), None).await.map(|_| ());
    assert_eq!(
        refused(&r, "invalid header field name").as_deref(),
        Some("net/http: invalid header field name \"\"")
    );
    // The vector holds the same sweep through Client::send.
    replay_where(
        |n| n.starts_with("name_") || n.starts_with("value_") || n.starts_with("header_"),
        "header_bytes",
    )
    .await;
}

/// CheckRedirect = ErrUseLastResponse: the 3xx comes back as it is and
/// the Location is never requested.
#[tokio::test]
async fn no_redirect_followed() {
    let target = serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
        false,
        Duration::ZERO,
    )
    .await;
    for code in [301, 302, 303, 307, 308] {
        let resp = format!(
            "HTTP/1.1 {code} Moved\r\nLocation: http://127.0.0.1:{}/next\r\nContent-Length: 0\r\n\r\n",
            target.port
        );
        let s = serve(resp.into_bytes(), false, Duration::ZERO).await;
        let client = Client::new(config("bridge"));
        let req = Request {
            method: "POST",
            url: gocompat::url::parse(format!("http://127.0.0.1:{}/mcp", s.port).as_bytes())
                .unwrap(),
            host: Vec::new(),
            header: Header::new(),
            secret_header: Vec::new(),
            body: Body::InMemory(Zeroizing::new(b"{}".to_vec())),
        };
        let r = client.send(req, None).await.unwrap();
        assert_eq!(r.status, code);
        assert!(r.header.get(b"Location").ends_with(b"/next"));
        assert!(r.body.read_all(None).await.unwrap().is_empty());
        client.close_idle();
        assert_eq!(s.finish().await.len(), 1);
    }
    assert!(target.finish().await.is_empty(), "a redirect was followed");
}

/// shouldRetryRequest on a pooled connection the server dropped without
/// `Connection: close` (it reads the second request, then closes): Go
/// re-sends it once on a new connection only when the body can be rewound
/// (none, or in memory: GetBody) and the request is replayable (an
/// idempotent method or an Idempotency-Key header). A body without GetBody
/// (`Body::Unknown`, and proxy.go's NopCloser `Body::Opaque`, empty or
/// not) is never sent twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reused_connection_retry_follows_go() {
    /// (method, body kind, body, header key, retried)
    type RetryCase = (
        &'static str,
        &'static str,
        &'static [u8],
        Option<&'static [u8]>,
        bool,
    );
    let cases: [RetryCase; 16] = [
        ("GET", "none", b"", None, true),
        ("GET", "mem", b"abc", None, true),
        ("GET", "mem", b"", None, true),
        ("GET", "unknown", b"abc", None, false),
        ("GET", "unknown", b"", None, false),
        ("HEAD", "unknown", b"q", None, false),
        ("GET", "opaque", b"abc", None, false),
        ("GET", "opaque", b"", None, false),
        ("DELETE", "opaque", b"", None, false),
        ("POST", "none", b"", None, false),
        ("POST", "mem", b"{}", None, false),
        ("POST", "mem", b"{}", Some(b"Idempotency-Key"), true),
        ("POST", "mem", b"", Some(b"Idempotency-Key"), true),
        ("POST", "unknown", b"{}", Some(b"Idempotency-Key"), false),
        ("POST", "opaque", b"{}", Some(b"Idempotency-Key"), false),
        ("POST", "opaque", b"", Some(b"Idempotency-Key"), false),
    ];
    for (m, kind, body, key, retried) in cases {
        let mk_body = || {
            let b = Zeroizing::new(body.to_vec());
            match kind {
                "none" => Body::None,
                "mem" => Body::InMemory(b),
                "opaque" => Body::Opaque(b),
                "unknown" => Body::Unknown(b),
                k => panic!("{k}"),
            }
        };
        let s = serve_with(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            false,
            Duration::ZERO,
            true,
        )
        .await;
        let client = Client::new(config("proxy"));
        let mk = || {
            let mut header = Header::new();
            if let Some(k) = key {
                header.add_raw(k.to_vec(), b"k".to_vec());
            }
            Request {
                method: m,
                url: gocompat::url::parse(format!("http://127.0.0.1:{}/mcp", s.port).as_bytes())
                    .unwrap(),
                host: Vec::new(),
                header,
                secret_header: Vec::new(),
                body: mk_body(),
            }
        };
        let what = format!("{m} {kind} body={body:?} key={key:?}");
        let first = client.send(mk(), None).await.unwrap();
        first.body.read_all(None).await.unwrap();
        assert_eq!(client.idle_count(), 1, "{what}: first not pooled");
        let second = client.send(mk(), None).await;
        assert_eq!(
            second.is_ok(),
            retried,
            "{what}: {:?}",
            second.as_ref().err()
        );
        if let Err(e) = &second {
            let t = String::from_utf8_lossy(&e.text()).into_owned();
            assert!(t.ends_with("/mcp\": EOF"), "{what}: {t}");
        }
        drop(second);
        client.close_idle();
        let seen = s.finish().await;
        let conns: Vec<usize> = seen.iter().map(|(c, _)| *c).collect();
        let want: &[usize] = if retried { &[0, 0, 1] } else { &[0, 0] };
        assert_eq!(conns, want, "{what}: requests the server received");
    }
}

async fn read_head(s: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        assert_eq!(s.read(&mut b).await.unwrap(), 1);
        buf.push(b[0]);
    }
    buf
}

/// An SSE-shaped chunked body: each chunk reaches the caller before the
/// server sends the next one; the end puts the connection back.
#[tokio::test]
async fn streaming_body_chunk_by_chunk() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let (got_tx, mut got_rx) = tokio::sync::mpsc::channel::<()>(4);
    let server = tokio::spawn(async move {
        let (mut s, _) = ln.accept().await.unwrap();
        read_head(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .unwrap();
        for ev in ["event: message\ndata: 1\n\n", "event: message\ndata: 2\n\n"] {
            s.write_all(format!("{:x}\r\n{ev}\r\n", ev.len()).as_bytes())
                .await
                .unwrap();
            // The next chunk only once the client has this one.
            got_rx.recv().await.unwrap();
        }
        s.write_all(b"0\r\n\r\n").await.unwrap();
        // Held open: the connection is pooled, not closed.
        let mut b = [0u8; 1];
        let _ = s.read(&mut b).await;
    });
    let client = Client::new(config("bridge"));
    let req = Request {
        method: "GET",
        url: gocompat::url::parse(format!("http://127.0.0.1:{port}/mcp").as_bytes()).unwrap(),
        host: Vec::new(),
        header: Header::new(),
        secret_header: Vec::new(),
        body: Body::None,
    };
    let deadline = Some(Instant::now() + Duration::from_secs(10));
    let mut r = client.send(req, deadline).await.unwrap();
    assert_eq!(r.content_length, -1);
    for want in ["event: message\ndata: 1\n\n", "event: message\ndata: 2\n\n"] {
        let c = r.body.next_chunk(deadline).await.unwrap().unwrap();
        assert_eq!(&c[..], want.as_bytes());
        got_tx.send(()).await.unwrap();
    }
    assert!(r.body.next_chunk(deadline).await.unwrap().is_none());
    assert!(r.body.next_chunk(deadline).await.unwrap().is_none());
    assert_eq!(client.idle_count(), 1);
    client.close_idle();
    server.await.unwrap();
}

/// A chunked body of `n` chunks of 100 bytes (chunk i is 100 × the
/// letter a + i).
fn chunks_of(from: u8, n: u8) -> (Vec<u8>, Vec<u8>) {
    let (mut framed, mut data) = (Vec::new(), Vec::new());
    for i in from..from + n {
        let c = vec![b'a' + i; 100];
        framed.extend_from_slice(b"64\r\n");
        framed.extend_from_slice(&c);
        framed.extend_from_slice(b"\r\n");
        data.extend_from_slice(&c);
    }
    (framed, data)
}

/// A server answering one GET with a chunked head and then `parts`, each
/// written once the client signalled (the first at once); then held open.
async fn chunked_server(
    parts: Vec<Vec<u8>>,
) -> (
    u16,
    tokio::sync::mpsc::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(4);
    let task = tokio::spawn(async move {
        let (mut s, _) = ln.accept().await.unwrap();
        read_head(&mut s).await;
        let mut first = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                rx.recv().await.unwrap();
            }
            first.extend_from_slice(p);
            s.write_all(&first).await.unwrap();
            first.clear();
        }
        let mut b = [0u8; 1];
        let _ = s.read(&mut b).await;
    });
    (port, tx, task)
}

async fn get_chunked(client: &Client, port: u16) -> gocompat::http::client::Response {
    let req = Request {
        method: "GET",
        url: gocompat::url::parse(format!("http://127.0.0.1:{port}/").as_bytes()).unwrap(),
        host: Vec::new(),
        header: Header::new(),
        secret_header: Vec::new(),
        body: Body::None,
    };
    client
        .send(req, Some(Instant::now() + Duration::from_secs(10)))
        .await
        .unwrap()
}

/// `read`: Go's chunkedReader.Read — every chunk already buffered in one
/// read (where `next_chunk` gives one), at most `max` bytes, the last
/// chunk and trailer read with the last bytes (the connection pooled).
#[tokio::test]
async fn read_takes_every_buffered_chunk() {
    let (framed, data) = chunks_of(0, 11);
    let (port, _tx, task) = chunked_server(vec![[framed, b"0\r\n\r\n".to_vec()].concat()]).await;
    let client = Client::new(config("proxy"));
    let mut r = get_chunked(&client, port).await;
    let dl = Some(Instant::now() + Duration::from_secs(10));
    assert_eq!(
        &r.body.read(250, dl).await.unwrap().unwrap()[..],
        &data[..250]
    );
    assert_eq!(
        &r.body.read(32 << 10, dl).await.unwrap().unwrap()[..],
        &data[250..]
    );
    assert!(r.body.read(32 << 10, dl).await.unwrap().is_none());
    assert_eq!(client.idle_count(), 1);
    client.close_idle();
    task.await.unwrap();
}

/// `read` never waits for a chunk whose line isn't buffered yet once it
/// has bytes; an error after bytes comes on the next call, and again.
#[tokio::test]
async fn read_stops_at_an_unbuffered_chunk_and_keeps_errors() {
    let (a, da) = chunks_of(0, 2);
    let (b, db) = chunks_of(2, 3);
    let (port, tx, task) = chunked_server(vec![a, [b, b"zz\r\n".to_vec()].concat()]).await;
    let client = Client::new(config("proxy"));
    let mut r = get_chunked(&client, port).await;
    let dl = Some(Instant::now() + Duration::from_secs(10));
    assert_eq!(
        &r.body.read(32 << 10, dl).await.unwrap().unwrap()[..],
        &da[..]
    );
    tx.send(()).await.unwrap();
    assert_eq!(
        &r.body.read(32 << 10, dl).await.unwrap().unwrap()[..],
        &db[..]
    );
    let e = r.body.read(32 << 10, dl).await.unwrap_err();
    assert_eq!(e.text(), b"invalid byte in chunk length");
    assert_eq!(r.body.read(32 << 10, dl).await.unwrap_err(), e);
    assert_eq!(client.idle_count(), 0);
    drop(r);
    task.abort();
}

/// A raw keep-alive server.
async fn ok_server() -> Server {
    serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        false,
        Duration::ZERO,
    )
    .await
}

/// The connections a server has seen requests on.
fn conns(s: &Server) -> usize {
    s.seen
        .lock()
        .unwrap()
        .iter()
        .map(|(id, _)| *id)
        .max()
        .map_or(0, |m| m + 1)
}

async fn get(client: &Client, port: u16) {
    let req = Request {
        method: "GET",
        url: gocompat::url::parse(format!("http://127.0.0.1:{port}/").as_bytes()).unwrap(),
        host: Vec::new(),
        header: Header::new(),
        secret_header: Vec::new(),
        body: Body::None,
    };
    let r = client.send(req, None).await.unwrap();
    assert_eq!(&r.body.read_all(None).await.unwrap()[..], b"ok");
}

/// IdleConnTimeout, MaxIdleConns (the oldest goes) and
/// MaxIdleConnsPerHost (the returned one goes).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_pool_reuse_and_expiry() {
    // Reuse, then expiry.
    let s = ok_server().await;
    let mut cfg = config("proxy");
    cfg.idle_conn_timeout = Duration::from_millis(300);
    let client = Client::new(cfg);
    get(&client, s.port).await;
    get(&client, s.port).await;
    assert_eq!(conns(&s), 1, "the idle connection was not reused");
    assert_eq!(client.idle_count(), 1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    get(&client, s.port).await;
    assert_eq!(conns(&s), 2, "an expired idle connection was reused");
    client.close_idle();
    s.finish().await;

    // MaxIdleConns 1: the second host's connection evicts the first's.
    let (a, b) = (ok_server().await, ok_server().await);
    let mut cfg = config("proxy");
    cfg.max_idle_conns = 1;
    let client = Client::new(cfg);
    get(&client, a.port).await;
    get(&client, b.port).await;
    assert_eq!(client.idle_count(), 1);
    get(&client, a.port).await;
    assert_eq!(conns(&a), 2, "host A's connection should have been evicted");
    get(&client, a.port).await;
    assert_eq!(conns(&a), 2);
    assert_eq!(conns(&b), 1);
    client.close_idle();
    a.finish().await;
    b.finish().await;

    // MaxIdleConnsPerHost (0 = Go's 2): three concurrent requests, two
    // connections kept.
    let s = ok_server().await;
    let port = s.port;
    let client = Client::new(config("proxy"));
    let reqs = (0..3).map(|_| {
        let client = client.clone();
        async move {
            let req = Request {
                method: "GET",
                url: gocompat::url::parse(format!("http://127.0.0.1:{port}/").as_bytes()).unwrap(),
                host: Vec::new(),
                header: Header::new(),
                secret_header: Vec::new(),
                body: Body::None,
            };
            client.send(req, None).await.unwrap()
        }
    });
    let resps = futures_join(reqs.collect()).await;
    assert_eq!(conns(&s), 3);
    for r in resps {
        r.body.read_all(None).await.unwrap();
    }
    assert_eq!(client.idle_count(), 2);
    client.close_idle();
    s.finish().await;
}

/// Transport.roundTrip checks ctx.Done() before anything: a deadline
/// already passed sends nothing, on a pooled connection (whose write
/// would otherwise go out before the timer is polled) and on a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_deadline_sends_nothing() {
    let s = ok_server().await;
    let client = Client::new(config("hubapi"));
    get(&client, s.port).await;
    assert_eq!(client.idle_count(), 1);
    let past = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap();
    for body in [Body::None, Body::InMemory(Zeroizing::new(b"{}".to_vec()))] {
        let req = Request {
            method: "POST",
            url: gocompat::url::parse(format!("http://127.0.0.1:{}/x", s.port).as_bytes()).unwrap(),
            host: Vec::new(),
            header: Header::new(),
            secret_header: Vec::new(),
            body,
        };
        assert_eq!(
            client.send(req, Some(past)).await.err(),
            Some(ClientError::Deadline)
        );
    }
    // The deadline exactly now counts as passed (ctx.Done is closed at it).
    let now = Instant::now();
    let req = Request {
        method: "GET",
        url: gocompat::url::parse(format!("http://127.0.0.1:{}/", s.port).as_bytes()).unwrap(),
        host: Vec::new(),
        header: Header::new(),
        secret_header: Vec::new(),
        body: Body::None,
    };
    assert_eq!(
        client.send(req, Some(now)).await.err(),
        Some(ClientError::Deadline)
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.close_idle();
    let seen = s.finish().await;
    assert_eq!(seen.len(), 1, "an expired request reached the server");
}

/// One gzip member of `n` zero bytes (best compression: ~1 KiB per MiB).
fn gzip_zeros(n: usize) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(&vec![0u8; n]).unwrap();
    e.finish().unwrap()
}

/// A server answering one GET with a chunked gzip body made of `members`
/// (each chunk `split` bytes at most, or the member whole), then the
/// last chunk; the compressed bytes it managed to write.
async fn gzip_server(
    members: impl Iterator<Item = Vec<u8>> + Send + 'static,
    split: usize,
) -> (u16, tokio::task::JoinHandle<usize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut r = BufReader::new(&mut s);
        let mut line = String::new();
        loop {
            line.clear();
            r.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
        }
        let head =
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n";
        if s.write_all(head.as_bytes()).await.is_err() {
            return 0;
        }
        let mut sent = 0usize;
        for m in members {
            for part in m.chunks(split.max(1)) {
                let mut c = format!("{:x}\r\n", part.len()).into_bytes();
                c.extend_from_slice(part);
                c.extend_from_slice(b"\r\n");
                if s.write_all(&c).await.is_err() {
                    return sent;
                }
                sent += part.len();
            }
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
        let mut b = [0u8; 1];
        let _ = s.read(&mut b).await;
        sent
    });
    (port, h)
}

fn gzip_get(port: u16) -> Request {
    Request {
        method: "GET",
        url: gocompat::url::parse(format!("http://127.0.0.1:{port}/certs").as_bytes()).unwrap(),
        host: Vec::new(),
        header: Header::new(),
        secret_header: Vec::new(),
        body: Body::None,
    }
}

/// A gzip bomb (~10 MiB compressed, 10 GiB of zeros) read chunk by chunk
/// up to 1 MiB + 1 (the JWKS fetch's `io.LimitReader`) stops there: every
/// chunk at most 32 KiB, and only a few MiB of the compressed body read
/// before the caller drops it (Go's gzipReader under a LimitReader reads
/// as little).
#[tokio::test]
async fn gzip_bomb_stops_at_the_callers_limit() {
    const LIMIT: usize = (1 << 20) + 1;
    let member = gzip_zeros(1 << 20);
    let n = (10 << 20) / member.len();
    let (port, server) = gzip_server(std::iter::repeat_n(member.clone(), n), 1 << 16).await;
    let client = Client::new(ClientConfig {
        disable_compression: false,
        ..config("bridge")
    });
    let deadline = Some(Instant::now() + Duration::from_secs(10));
    let mut r = client.send(gzip_get(port), deadline).await.unwrap();
    let start = std::time::Instant::now();
    let mut got = 0usize;
    while got < LIMIT {
        let c = r.body.next_chunk(deadline).await.unwrap().unwrap();
        assert!(
            !c.is_empty() && c.len() <= 32 * 1024,
            "chunk of {}",
            c.len()
        );
        assert!(c.iter().all(|&b| b == 0));
        got += c.len();
    }
    assert!(got < LIMIT + 32 * 1024, "{got}");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    drop(r);
    let sent = server.await.unwrap();
    // The whole bomb is n members; the client stopped after a few.
    assert!(
        sent < n * member.len() / 2,
        "sent {sent} of {}",
        n * member.len()
    );
}

/// Streaming decompression gives what `gunzip_into` gives over the whole
/// body, bytes and error, however the raw body is split: several members
/// with header fields, a bad checksum, a truncated member, corrupt
/// deflate, trailing garbage.
#[tokio::test]
async fn gzip_streamed_equals_whole() {
    let a = gzip_zeros(100_000);
    let mut named = flate2::GzBuilder::new()
        .filename("f.txt")
        .comment("c")
        .extra(vec![1, 2, 3])
        .write(Vec::new(), flate2::Compression::fast());
    {
        use std::io::Write;
        named.write_all(b"hello, streamed gzip").unwrap();
    }
    let named = named.finish().unwrap();
    let mut bad_crc = a.clone();
    let k = bad_crc.len() - 8;
    bad_crc[k] ^= 1;
    let truncated = a[..a.len() - 3].to_vec();
    let mut corrupt = named.clone();
    corrupt[40] ^= 0xff;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("two_members", [a.clone(), named.clone()].concat()),
        ("bad_crc", [named.clone(), bad_crc].concat()),
        ("truncated", truncated),
        ("corrupt", corrupt),
        (
            "trailing_garbage",
            [named.clone(), b"not a gzip header".to_vec()].concat(),
        ),
        ("trailing_short", [named.clone(), b"xyz".to_vec()].concat()),
        ("empty_member", gzip_zeros(0)),
    ];
    for (name, body) in cases {
        let mut want = zeroize::Zeroizing::new(Vec::new());
        let want_err = gocompat::http::client::gunzip_into(&body, None, &mut want)
            .err()
            .map(|e| e.text());
        let clean = matches!(name, "two_members" | "empty_member");
        assert_eq!(want_err.is_none(), clean, "{name}: {want_err:?}");
        if name == "trailing_garbage" {
            assert_eq!(want_err.as_deref(), Some(&b"gzip: invalid header"[..]));
        }
        if name == "truncated" || name == "trailing_short" {
            assert_eq!(want_err.as_deref(), Some(&b"unexpected EOF"[..]));
        }
        for split in [1usize, 7, 4096, usize::MAX] {
            let (port, server) = gzip_server(std::iter::once(body.clone()), split).await;
            let client = Client::new(ClientConfig {
                disable_compression: false,
                ..config("bridge")
            });
            let deadline = Some(Instant::now() + Duration::from_secs(10));
            let mut r = client.send(gzip_get(port), deadline).await.unwrap();
            let mut got = Vec::new();
            let mut err = None;
            loop {
                match r.body.next_chunk(deadline).await {
                    Ok(Some(c)) => got.extend_from_slice(&c),
                    Ok(None) => break,
                    Err(e) => {
                        err = Some(e.text());
                        break;
                    }
                }
            }
            assert_eq!(err, want_err, "{name} split {split}");
            if want_err.is_none() {
                assert_eq!(got, want.to_vec(), "{name} split {split}");
            }
            drop(r);
            client.close_idle();
            server.abort();
        }
    }
}

/// Runs the futures concurrently (no futures crate).
async fn futures_join<F: std::future::Future + Send + 'static>(fs: Vec<F>) -> Vec<F::Output>
where
    F::Output: Send + 'static,
{
    let hs: Vec<_> = fs.into_iter().map(tokio::spawn).collect();
    let mut out = Vec::new();
    for h in hs {
        out.push(h.await.unwrap());
    }
    out
}
