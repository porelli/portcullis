//! gocompat::http::server pinned by Go 1.27.4's HTTP/1 server on real
//! loopback connections (enroll's oracle_server_test.go,
//! vectors/http_server.json): the raw-request corpus replayed against
//! the Rust server with the same probe handler on the same listeners
//! (public = cross-origin protection before the mux, oidc / api / local
//! = their muxes); every response's bytes (Date by shape only), how the
//! reads ended and the probe's answer must be Go's.
//!
//! Plus the server's own cases: OPTIONS * never reaches the handler, a
//! status of 0 is 200, the answer's log lines through gocompat::log.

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

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use common::{load_obj, unhex, Mismatches};
use gocompat::http::io::ReadError;
use gocompat::http::mux::{Matched, Mux, Routed};
use gocompat::http::server::{
    self, Body, Config, Handler, HandlerFuture, Limit, MaxBytes, Reply, Request,
};
use gocompat::http::{cop, Answer, Header};
use gocompat::url::Values;

fn xf(b: &[u8]) -> String {
    format!("x{}", hex::encode(b))
}

fn hex_list(xs: &[Vec<u8>]) -> String {
    let parts: Vec<String> = xs.iter().map(hex::encode).collect();
    format!("{}:{}", xs.len(), parts.join(","))
}

fn header_fields(h: &Header) -> String {
    let mut f = vec![h.len().to_string()];
    for (k, vs) in h.iter() {
        f.push(xf(k));
        f.push(hex_list(vs));
    }
    f.join(" ")
}

fn values_fields(v: &Values) -> String {
    let mut f = vec![v.len().to_string()];
    for (k, vs) in v {
        f.push(xf(k));
        f.push(hex_list(vs));
    }
    f.join(" ")
}

fn fnv32a(b: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &c in b {
        h ^= u32::from(c);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// oracle_http_test.go wildcardNames.
fn wildcard_names(p: &str) -> Vec<String> {
    p.split('/')
        .filter(|s| s.starts_with('{') && s.ends_with('}') && *s != "{$}")
        .map(|s| s[1..s.len() - 1].trim_end_matches("...").to_string())
        .collect()
}

/// oracle_server_test.go probeEcho.
fn probe_echo(
    req: &Request,
    trailer: Option<&Header>,
    pattern: &str,
    m: &Matched<'_, usize>,
    body: &[u8],
    berr: Option<String>,
    form: &str,
) -> String {
    let mut b = String::new();
    b += &format!(
        "m {}\nu {}\np {} {} {}\nh {}\n",
        xf(&req.method),
        xf(&req.request_uri),
        xf(&req.proto),
        req.proto_major,
        req.proto_minor,
        xf(&req.host)
    );
    let names = wildcard_names(pattern);
    let mut f = vec![
        "pat".to_string(),
        xf(pattern.as_bytes()),
        names.len().to_string(),
    ];
    for n in &names {
        f.push(xf(n.as_bytes()));
        f.push(xf(m.path_value(n)));
    }
    b += &(f.join(" ") + "\n");
    b += &format!("hdr {}\n", header_fields(&req.header));
    let te = if req.transfer_encoding.is_empty() {
        "nil".to_string()
    } else {
        hex_list(&req.transfer_encoding)
    };
    b += &format!(
        "cl {} te {} close {}\n",
        req.content_length,
        te,
        if req.close { "1" } else { "0" }
    );
    let bf = if body.len() > 256 {
        format!("fnv{:08x}", fnv32a(body))
    } else {
        xf(body)
    };
    let e = berr.map_or("nil".to_string(), |e| xf(e.as_bytes()));
    b += &format!("body {} {bf} err {e}\n", body.len());
    match trailer {
        None => b += "tr nil\n",
        Some(t) => b += &format!("tr {}\n", header_fields(t)),
    }
    if !form.is_empty() {
        b += &format!("form {form}\n");
    }
    b.split_inclusive('\n')
        .map(|l| {
            if l.len() > 1024 {
                let tag = l.split(' ').next().unwrap();
                format!("{tag} fnv{:08x} {}\n", fnv32a(l.as_bytes()), l.len())
            } else {
                l.to_string()
            }
        })
        .collect()
}

fn read_err_text(e: Option<ReadError>) -> Option<String> {
    e.map(|e| match e {
        ReadError::Eof => "EOF".to_string(),
        ReadError::Other(s) => s,
    })
}

/// oracle_server_test.go probeHandler.
async fn probe(req: &Request, body: &mut Body<'_>, pattern: &str, m: &Matched<'_, usize>) -> Reply {
    let xp = String::from_utf8_lossy(req.header.get(b"X-Probe")).to_string();
    if pattern == "GET /healthz" && xp.is_empty() {
        return Answer {
            status: 0,
            header: Header::new(),
            body: gocompat::http::Body::Plain(b"ok\n".to_vec()),
        }
        .into();
    }
    let mut o: BTreeMap<String, String> = BTreeMap::new();
    for f in xp.split(';') {
        if let Some((k, v)) = f.split_once('=') {
            o.insert(k.to_string(), v.to_string());
        }
    }
    let b = o.get("b").cloned().unwrap_or_default();
    let num = |prefix: &str| -> u64 {
        b.strip_prefix(prefix)
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    };
    let mut data = zeroize::Zeroizing::new(Vec::new());
    let mut berr = None;
    let mut form = String::new();
    if b == "all" {
        let (d, e) = server::read_all(body).await;
        (data, berr) = (d, read_err_text(e));
    } else if b.starts_with("maxform") {
        let (f, e) = server::parse_form(req, body, Some(num("maxform"))).await;
        berr = e;
        form = format!(
            "{} | {}",
            values_fields(&f.post_form),
            values_fields(&f.form)
        );
    } else if b.starts_with("max") {
        let (d, e) = server::read_all(&mut MaxBytes::new(body, num("max"))).await;
        (data, berr) = (d, read_err_text(e));
    } else if b.starts_with("lim") {
        let (d, e) = server::read_all(&mut Limit::new(&mut *body, num("lim"))).await;
        (data, berr) = (d, read_err_text(e));
    } else if b == "form" {
        let (f, e) = server::parse_form(req, body, None).await;
        berr = e;
        form = format!(
            "{} | {}",
            values_fields(&f.post_form),
            values_fields(&f.form)
        );
    }
    let trailer = body.trailer().cloned().or_else(|| req.trailer.clone());
    let mut out = probe_echo(req, trailer.as_ref(), pattern, m, &data, berr, &form).into_bytes();
    let mut header = Header::new();
    for (k, h) in [
        ("ct", "Content-Type"),
        ("cl", "Content-Length"),
        ("cn", "Connection"),
        ("te", "Transfer-Encoding"),
    ] {
        if let Some(v) = o.get(k) {
            header.set(h.as_bytes(), v.as_bytes());
        }
    }
    if o.get("nl").map(String::as_str) == Some("1") {
        header.set(b"X-Nl", b" a\r\nb\n c ");
    }
    if o.get("bad").map(String::as_str) == Some("1") {
        header.set(b"Bad Name", b"1");
    }
    if o.get("e").map(String::as_str) == Some("1") {
        out.clear();
    }
    let status = o.get("s").map_or(0, |s| s.parse().unwrap_or(0));
    let writes = o.get("w").map(|w| {
        w.split(',')
            .map(|n| n.parse().unwrap_or(0))
            .collect::<Vec<usize>>()
    });
    Reply {
        answer: Answer {
            status,
            header,
            body: gocompat::http::Body::Plain(out),
        },
        writes,
        whole_body: false,
    }
}

/// A listener's probe handlers behind its mux (and cross-origin
/// protection on the public listener, as main.go:583).
struct ProbeListener {
    mux: Mux<usize>,
    patterns: Vec<String>,
    cop: bool,
}

impl ProbeListener {
    fn new(patterns: &[&str], cop: bool) -> Self {
        let mut mux = Mux::new();
        for (i, p) in patterns.iter().enumerate() {
            mux.handle(p, i).unwrap();
        }
        ProbeListener {
            mux,
            patterns: patterns.iter().map(|s| s.to_string()).collect(),
            cop,
        }
    }
}

impl Handler for ProbeListener {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            if self.cop {
                if let Err(e) = cop::check(&req.method, &req.header, &req.host) {
                    return cop::refusal(e).into();
                }
            }
            match self.mux.route(
                &req.method,
                &req.request_uri,
                &req.url,
                &req.host,
                req.proto_at_least(1, 1),
            ) {
                Routed::Answer(a) => a.into(),
                Routed::Match(m) => probe(req, body, &self.patterns[m.route], &m).await,
            }
        })
    }
}

/// oracle_http_test.go enrollMuxPatterns.
const PUBLIC: &[&str] = &[
    "GET /healthz",
    "GET /invite/authorize",
    "GET /invite/{token}",
    "POST /invite/{token}",
];
const OIDC: &[&str] = &["POST /oidc/token", "GET /oidc/jwks"];
const API: &[&str] = &[
    "POST /internal/invites",
    "GET /internal/certificates",
    "POST /internal/browser-certificates",
    "POST /internal/yubikey-certificates",
    "POST /internal/yubikey-certificates/renew",
    "POST /internal/certificates/revoke",
    "PUT /internal/ssh-roles/{hg}",
    "DELETE /internal/ssh-roles/{hg}",
    "GET /internal/ssh-roles",
    "POST /internal/ssh-certificates",
    "POST /internal/ssh-host-certificates",
    "GET /internal/ssh-ca",
    "POST /internal/nodes/sign",
    "POST /internal/nodes/revoke",
];
const LOCAL: &[&str] = &["POST /internal/invites"];

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
    })
}

/// Starts a server with `h` on 127.0.0.1:0; its address.
fn start(h: Arc<dyn Handler>, cfg: Config) -> String {
    let rt = runtime();
    let l = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = l.local_addr().unwrap().to_string();
    rt.spawn(async move {
        let e = server::serve(l, h, cfg).await;
        panic!("serve: {e}");
    });
    addr
}

fn listeners() -> &'static BTreeMap<&'static str, String> {
    static L: OnceLock<BTreeMap<&'static str, String>> = OnceLock::new();
    L.get_or_init(|| {
        let cfg = Config {
            read_header_timeout: Some(Duration::from_secs(10)),
            ..Config::default()
        };
        let mut m = BTreeMap::new();
        m.insert(
            "public",
            start(Arc::new(ProbeListener::new(PUBLIC, true)), cfg.clone()),
        );
        m.insert(
            "oidc",
            start(Arc::new(ProbeListener::new(OIDC, false)), cfg.clone()),
        );
        m.insert(
            "api",
            start(Arc::new(ProbeListener::new(API, false)), cfg.clone()),
        );
        m.insert(
            "local",
            start(Arc::new(ProbeListener::new(LOCAL, false)), cfg),
        );
        m
    })
}

// ---------------------------------------------------------------- client

/// oracle_server_test.go dateLine.
fn date_ok(line: &str) -> bool {
    let re = regex::Regex::new(
        r"^Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-3][0-9] (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} [0-2][0-9]:[0-5][0-9]:[0-6][0-9] GMT\r\n$",
    )
    .unwrap();
    re.is_match(line)
}

#[derive(Debug, PartialEq)]
enum End {
    Timeout,
    Eof,
}

fn end_of(e: &std::io::Error) -> End {
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => End::Timeout,
        _ => End::Eof,
    }
}

/// Go bufio.Reader.ReadString('\n') on a latin-1 string: the bytes up to
/// and including '\n', and the error that ended a shorter read.
fn read_line(br: &mut BufReader<TcpStream>) -> (Vec<u8>, Option<std::io::Error>) {
    let mut buf = Vec::new();
    match br.read_until(b'\n', &mut buf) {
        Ok(0) => (
            buf,
            Some(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
        ),
        Ok(_) if buf.last() == Some(&b'\n') => (buf, None),
        Ok(_) => (
            buf,
            Some(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
        ),
        Err(e) => (buf, Some(e)),
    }
}

fn read_full(br: &mut BufReader<TcpStream>, n: usize, out: &mut Vec<u8>) -> Option<std::io::Error> {
    let mut left = n;
    let mut buf = vec![0u8; 8192];
    while left > 0 {
        let k = left.min(buf.len());
        match br.read(&mut buf[..k]) {
            Ok(0) => return Some(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            Ok(r) => {
                out.extend_from_slice(&buf[..r]);
                left -= r;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Some(e),
        }
    }
    None
}

/// oracle_server_test.go readServerResponse.
fn read_response(br: &mut BufReader<TcpStream>, head: bool) -> (Vec<u8>, Option<std::io::Error>) {
    let mut buf = Vec::new();
    let (mut status, mut chunked, mut cl) = (0i64, false, -1i64);
    let mut first = true;
    loop {
        let (mut line, err) = read_line(br);
        if line.starts_with(b"Date: ") {
            let s: String = line.iter().map(|&c| c as char).collect();
            if date_ok(&s) {
                line = b"Date: *\r\n".to_vec();
            } else {
                let mut l = b"Date: BAD ".to_vec();
                l.extend_from_slice(&line);
                line = l;
            }
        }
        buf.extend_from_slice(&line);
        if let Some(e) = err {
            return (buf, Some(e));
        }
        let s: String = line.iter().map(|&c| c as char).collect();
        if first {
            first = false;
            let f: Vec<&str> = s.split_ascii_whitespace().collect();
            if f.len() >= 2 {
                status = f[1].parse().unwrap_or(0);
            }
            continue;
        }
        if s == "\r\n" {
            break;
        }
        let t = s.trim_end_matches(['\r', '\n']);
        let (k, v) = t.split_once(':').unwrap_or((t, ""));
        let v = v.trim();
        match k.to_ascii_lowercase().as_str() {
            "transfer-encoding" => chunked = v.eq_ignore_ascii_case("chunked"),
            "content-length" => {
                if let Ok(n) = v.parse::<i64>() {
                    cl = n;
                }
            }
            _ => {}
        }
    }
    if ((100..200).contains(&status) && status != 101) || head || status == 204 || status == 304 {
        return (buf, None);
    }
    if chunked {
        loop {
            let (line, err) = read_line(br);
            buf.extend_from_slice(&line);
            if let Some(e) = err {
                return (buf, Some(e));
            }
            let s: String = line.iter().map(|&c| c as char).collect();
            let t = s.trim_end_matches(['\r', '\n']);
            let sz = t.split(';').next().unwrap().trim();
            let Ok(n) = i64::from_str_radix(sz, 16) else {
                return (buf, Some(std::io::Error::other("bad chunk size")));
            };
            if n == 0 {
                loop {
                    let (l, err) = read_line(br);
                    buf.extend_from_slice(&l);
                    if let Some(e) = err {
                        return (buf, Some(e));
                    }
                    if l == b"\r\n" {
                        return (buf, None);
                    }
                }
            }
            if let Some(e) = read_full(br, n as usize + 2, &mut buf) {
                return (buf, Some(e));
            }
        }
    }
    if cl >= 0 {
        let e = read_full(br, cl as usize, &mut buf);
        return (buf, e);
    }
    let mut rest = Vec::new();
    let e = br.read_to_end(&mut rest).err();
    buf.extend_from_slice(&rest);
    (
        buf,
        Some(e.unwrap_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))),
    )
}

struct Step {
    data: Vec<u8>,
    shut: bool,
    n: usize,
    head: bool,
}

#[derive(Debug, PartialEq, Default)]
struct Outcome {
    got: Vec<String>,
    end: String,
    probe: Option<String>,
    probe_answer: Option<String>,
}

/// oracle_server_test.go runServerVector.
fn run_vector(addr: &str, steps: &[Step], probe_req: &[u8]) -> Outcome {
    let c = TcpStream::connect(addr).unwrap();
    let mut br = BufReader::new(c.try_clone().unwrap());
    let mut out = Outcome {
        end: "done".into(),
        ..Outcome::default()
    };
    for s in steps {
        let mut w = c.try_clone().unwrap();
        let data = s.data.clone();
        let shut = s.shut;
        let writer = std::thread::spawn(move || {
            w.set_write_timeout(Some(Duration::from_secs(10))).ok();
            let _ = w.write_all(&data);
            if shut {
                let _ = w.shutdown(Shutdown::Write);
            }
        });
        for _ in 0..s.n {
            c.set_read_timeout(Some(Duration::from_secs(3))).ok();
            let (raw, err) = read_response(&mut br, s.head);
            out.got.push(hex::encode(&raw));
            if let Some(e) = err {
                out.end = if end_of(&e) == End::Timeout {
                    "timeout"
                } else {
                    "eof"
                }
                .into();
                break;
            }
        }
        let _ = writer.join();
        if out.end != "done" {
            break;
        }
    }
    if out.end != "done" {
        return out;
    }
    let mut w = c.try_clone().unwrap();
    w.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let _ = w.write_all(probe_req);
    c.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let (raw, err) = read_response(&mut br, false);
    if !raw.is_empty() {
        out.probe = Some("open".into());
        out.probe_answer = Some(hex::encode(&raw));
    } else if err.as_ref().is_some_and(|e| end_of(e) == End::Timeout) {
        out.probe = Some("timeout".into());
    } else {
        out.probe = Some("closed".into());
    }
    out
}

fn s(v: &serde_json::Value, k: &str) -> String {
    v.get(k)
        .and_then(|x| x.as_str())
        .unwrap_or_else(|| panic!("no {k}"))
        .to_string()
}

#[test]
fn server_vectors() {
    let obj = load_obj("http_server.json");
    let probe_req = unhex(obj.get("probe").and_then(|p| p.as_str()).unwrap());
    let vectors = obj
        .get("vectors")
        .and_then(|v| v.as_array())
        .unwrap()
        .clone();
    let addrs = listeners();
    let results: Arc<Mutex<Vec<(String, Outcome, Outcome)>>> = Arc::new(Mutex::new(Vec::new()));
    let queue = Arc::new(Mutex::new(vectors));
    let mut workers = Vec::new();
    for _ in 0..16 {
        let queue = queue.clone();
        let results = results.clone();
        let probe_req = probe_req.clone();
        workers.push(std::thread::spawn(move || loop {
            let Some(v) = queue.lock().unwrap().pop() else {
                return;
            };
            let steps: Vec<Step> = v["steps"]
                .as_array()
                .unwrap()
                .iter()
                .map(|st| {
                    let mut data = unhex(&s(st, "pre"));
                    let pad = unhex(&s(st, "pad"));
                    for _ in 0..st["pad_len"].as_u64().unwrap() {
                        data.extend_from_slice(&pad);
                    }
                    data.extend_from_slice(&unhex(&s(st, "post")));
                    Step {
                        data,
                        shut: st["shut"].as_bool().unwrap(),
                        n: st["n"].as_u64().unwrap() as usize,
                        head: st["head"].as_bool().unwrap(),
                    }
                })
                .collect();
            let want = Outcome {
                got: v["got"]
                    .as_array()
                    .map(|a| a.iter().map(|g| g.as_str().unwrap().to_string()).collect())
                    .unwrap_or_default(),
                end: s(&v, "end"),
                probe: v.get("probe").and_then(|p| p.as_str()).map(String::from),
                probe_answer: v
                    .get("probe_answer")
                    .and_then(|p| p.as_str())
                    .map(String::from),
            };
            let addr = &listeners()[s(&v, "listener").as_str()];
            let got = run_vector(addr, &steps, &probe_req);
            results.lock().unwrap().push((s(&v, "name"), want, got));
        }));
    }
    let _ = addrs;
    for w in workers {
        w.join().unwrap();
    }
    let mut mm = Mismatches::default();
    let mut results = std::mem::take(&mut *results.lock().unwrap());
    results.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, want, got) in results {
        mm.checked();
        if want != got {
            let show = |o: &Outcome| {
                let gots: Vec<String> = o
                    .got
                    .iter()
                    .map(|g| {
                        String::from_utf8_lossy(&unhex(g))
                            .chars()
                            .take(600)
                            .collect()
                    })
                    .collect();
                let pa = o.probe_answer.as_ref().map(|p| {
                    String::from_utf8_lossy(&unhex(p))
                        .chars()
                        .take(300)
                        .collect::<String>()
                });
                format!("{gots:?} end={} probe={:?} {pa:?}", o.end, o.probe)
            };
            mm.add(format!(
                "{name}:\n    want {}\n    got  {}",
                show(&want),
                show(&got)
            ));
        }
    }
    mm.finish("http_server");
}

// ---------------------------------------------------------------- own cases

/// A handler that answers every request with `answer`.
struct Fixed(Answer);

impl Handler for Fixed {
    fn serve<'a, 'c: 'a>(
        &'a self,
        _req: &'a Request,
        _body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        let a = self.0.clone();
        Box::pin(async move { a.into() })
    }
}

fn roundtrip(addr: &str, raw: &[u8]) -> String {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(raw).unwrap();
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    let s = String::from_utf8_lossy(&out).to_string();
    s.split("\r\n")
        .filter(|l| !l.starts_with("Date: "))
        .collect::<Vec<_>>()
        .join("\r\n")
}

#[test]
fn status_zero_is_200() {
    let addr = start(
        Arc::new(Fixed(Answer {
            status: 0,
            header: Header::new(),
            body: gocompat::http::Body::Plain(b"hi".to_vec()),
        })),
        Config::default(),
    );
    let got = roundtrip(
        &addr,
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(
        got,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nhi"
    );
}

/// A handler that answers with a `size`-byte body in `writes` (None = one
/// write), with `whole_body` as given.
struct Big {
    size: usize,
    writes: Option<Vec<usize>>,
    whole_body: bool,
}

impl Handler for Big {
    fn serve<'a, 'c: 'a>(
        &'a self,
        _req: &'a Request,
        _body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        let mut header = Header::new();
        header.set(b"Content-Type", b"text/html; charset=utf-8");
        header.set(b"X-Robots-Tag", b"noindex");
        let body: Vec<u8> = (0..self.size).map(|i| b'a' + (i % 26) as u8).collect();
        let reply = Reply {
            answer: Answer {
                status: 403,
                header,
                body: gocompat::http::Body::Plain(body),
            },
            writes: self.writes.clone(),
            whole_body: self.whole_body,
        };
        Box::pin(async move { reply })
    }
}

fn big_body(n: usize) -> String {
    (0..n).map(|i| char::from(b'a' + (i % 26) as u8)).collect()
}

/// `Reply::whole_body` (Plan 10c ruling R4): a 5000-byte body, written in
/// pieces, goes out whole with Content-Length where Go's server puts a
/// computed one (after Date, before Connection), as a body of at most
/// 2048 bytes would; never chunked. HEAD: the same headers, no body.
#[test]
fn whole_body_sends_content_length_at_gos_position() {
    for writes in [None, Some(vec![1000, 3000, 1000]), Some(vec![2049, 2951])] {
        let addr = start(
            Arc::new(Big {
                size: 5000,
                writes: writes.clone(),
                whole_body: true,
            }),
            Config::default(),
        );
        let get = roundtrip(
            &addr,
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        );
        let head = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nX-Robots-Tag: noindex\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n";
        assert_eq!(get, format!("{head}{}", big_body(5000)), "{writes:?}");
        let got = roundtrip(
            &addr,
            b"HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(got, head, "HEAD {writes:?}");
    }
    // Keep-alive: the length-framed answer leaves the connection open
    // for the next request, as a short one does.
    let addr = start(
        Arc::new(Big {
            size: 5000,
            writes: None,
            whole_body: true,
        }),
        Config::default(),
    );
    let mut c = TcpStream::connect(&addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    let s = String::from_utf8_lossy(&out);
    assert_eq!(s.matches("HTTP/1.1 403 Forbidden\r\n").count(), 2, "{s}");
    assert_eq!(s.matches("Content-Length: 5000\r\n").count(), 2, "{s}");
    assert!(!s.contains("Transfer-Encoding"), "{s}");
}

/// Without the opt-in a body over 2048 bytes is chunked by Go's
/// `bufio.Writer` as before (the writes cut the chunks), and a short one
/// with the opt-in is framed as without it.
#[test]
fn whole_body_off_still_chunks() {
    let addr = start(
        Arc::new(Big {
            size: 5000,
            writes: Some(vec![1000, 3000, 1000]),
            whole_body: false,
        }),
        Config::default(),
    );
    let got = roundtrip(
        &addr,
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    // bufio: 1000 buffered; 1048 of the 3000 fill it (2048 out), 1952
    // buffered; 96 of the last 1000 fill it (2048 out); 904 at the end.
    let b = big_body(5000);
    assert_eq!(
        got,
        format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nX-Robots-Tag: noindex\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n800\r\n{}\r\n800\r\n{}\r\n388\r\n{}\r\n0\r\n\r\n",
            &b[..2048],
            &b[2048..4096],
            &b[4096..]
        )
    );
    for whole_body in [false, true] {
        let addr = start(
            Arc::new(Big {
                size: 100,
                writes: Some(vec![40, 60]),
                whole_body,
            }),
            Config::default(),
        );
        let got = roundtrip(
            &addr,
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(
            got,
            format!("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nX-Robots-Tag: noindex\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{}", big_body(100)),
            "whole_body {whole_body}"
        );
    }
}

/// OPTIONS * is globalOptionsHandler's even when the handler would
/// refuse everything (server.go:3437).
#[test]
fn options_star_never_reaches_the_handler() {
    let addr = start(
        Arc::new(Fixed(Answer {
            status: 418,
            header: Header::new(),
            body: gocompat::http::Body::Plain(b"handler".to_vec()),
        })),
        Config::default(),
    );
    let got = roundtrip(
        &addr,
        b"OPTIONS * HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(
        got,
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let got = roundtrip(
        &addr,
        b"OPTIONS /x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert!(got.starts_with("HTTP/1.1 418 I'm a teapot\r\n"), "{got}");
}

/// The server's log lines go through gocompat::log in Go's format.
#[test]
fn invalid_content_length_logged_in_go_format() {
    #[derive(Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let sink = Sink(Arc::new(Mutex::new(Vec::new())));
    gocompat::log::set_output(Some(Box::new(sink.clone())));
    let mut header = Header::new();
    header.set(b"Content-Length", b"x1");
    let addr = start(
        Arc::new(Fixed(Answer {
            status: 200,
            header,
            body: gocompat::http::Body::Plain(b"abc".to_vec()),
        })),
        Config::default(),
    );
    let got = roundtrip(
        &addr,
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    gocompat::log::set_output(None);
    assert!(got.starts_with("HTTP/1.1 200 OK\r\n"), "{got}");
    let log = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    let re = regex::Regex::new(
        r#"(?m)^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} http: invalid Content-Length of "x1"$"#,
    )
    .unwrap();
    assert!(re.is_match(&log), "{log:?}");
}

/// A reader that records every read's size and fills it.
struct Rec {
    left: usize,
    sizes: Vec<usize>,
}

impl server::AsyncGoReader for Rec {
    async fn read(&mut self, p: &mut [u8]) -> (usize, Option<ReadError>) {
        self.sizes.push(p.len());
        if self.left == 0 {
            return (0, Some(ReadError::Eof));
        }
        let n = p.len().min(self.left);
        p[..n].fill(b'r');
        self.left -= n;
        (n, None)
    }
}

/// io.ReadAll's read sizes (fix round 1, M2): Go 1.27.4's own sequence
/// for a 3,000,000-byte body (recorded with `go run` of an io.ReadAll
/// over a reader that logs len(p)), size-class rounding included.
#[test]
fn read_all_read_sizes_are_go_s() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut r = Rec {
        left: 3_000_000,
        sizes: Vec::new(),
    };
    let (out, err) = rt.block_on(server::read_all(&mut r));
    assert!(err.is_none());
    assert_eq!(out.len(), 3_000_000);
    assert_eq!(
        r.sizes,
        [
            512, 256, 384, 576, 896, 1408, 2048, 3072, 4864, 6784, 10240, 16384, 24576, 40960,
            57344, 81920, 114688, 172032, 253952, 385024, 573440, 851968, 1277952, 881280
        ]
    );
}

/// Answers whether the request's context was already done when the
/// handler first ran.
struct CtxState;

impl Handler for CtxState {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, _body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let done = req.ctx.is_done();
            Answer {
                status: 0,
                header: Header::new(),
                body: gocompat::http::Body::Plain(format!("done={done}").into_bytes()),
            }
            .into()
        })
    }
}

/// The background read starts before the handler (fix round 1, M1; Go
/// `startBackgroundRead` before ServeHTTP, server.go:2107): a GET whose
/// client already half-closed has its context cancelled by the time a
/// synchronous handler runs.
#[test]
fn background_read_runs_before_the_handler() {
    // The request and the FIN are in the socket before the server
    // accepts it (the kernel's backlog completes the handshake), so the
    // first round's background read sees the EOF.
    let rt = runtime();
    let l = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let mut c = TcpStream::connect(&addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    rt.spawn(async move {
        let e = server::serve(l, Arc::new(CtxState), Config::default()).await;
        panic!("serve: {e}");
    });
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    let s = String::from_utf8_lossy(&out);
    assert!(s.ends_with("\r\n\r\ndone=true"), "{s:?}");
}

/// Reads its whole body, then waits for the request's context: answers
/// "cancelled" when the client went away, "timeout" after 5 s.
struct ReadThenWait;

impl Handler for ReadThenWait {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let (_, err) = server::read_all(body).await;
            assert!(err.is_none(), "{err:?}");
            let text = tokio::select! {
                _ = req.ctx.done() => "cancelled",
                _ = tokio::time::sleep(Duration::from_secs(5)) => "timeout",
            };
            Answer {
                status: 0,
                header: Header::new(),
                body: gocompat::http::Body::Plain(text.as_bytes().to_vec()),
            }
            .into()
        })
    }
}

/// The background read is polled again after the handler returns Pending
/// (Task 6b review M1): a handler that reaches its body's end (onHitEOF
/// starts the read inside its own poll) and then waits still sees the
/// client's FIN cancel its context, as Go's goroutine would.
#[test]
fn background_read_started_inside_the_handler_wakes() {
    let rt = runtime();
    let l = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = l.local_addr().unwrap().to_string();
    rt.spawn(async move {
        let e = server::serve(l, Arc::new(ReadThenWait), Config::default()).await;
        panic!("serve: {e}");
    });
    let mut c = TcpStream::connect(&addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    c.write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc")
        .unwrap();
    // The handler has read the body and is waiting on its context.
    std::thread::sleep(Duration::from_millis(500));
    let start = std::time::Instant::now();
    c.shutdown(Shutdown::Write).unwrap();
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    let s = String::from_utf8_lossy(&out);
    assert!(s.ends_with("\r\n\r\ncancelled"), "{s:?}");
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "{:?}",
        start.elapsed()
    );
}
