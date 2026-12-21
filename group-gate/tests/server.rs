//! The gate port over a socket: R8 (a panic is a 500, counted, logged
//! without its message, and the server keeps answering) and R6's limits.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use group_gate::config::Config;
use group_gate::decision::Decision;
use group_gate::decision::GateRequest;
use group_gate::handler::{decide, header_check, State};
use group_gate::metrics::Metrics;
use group_gate::opened_log::LogSink;
use group_gate::server::{
    install_panic_hook, raw_header_lines, serve_with, Decider, ServerLimits, CONNECTION_DEADLINE,
    HEADER_READ_TIMEOUT, MAX_CONNECTIONS, MAX_HEADERS, MAX_HEAD_BYTES,
};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::Instant;

struct Running {
    addr: SocketAddr,
    st: Arc<State>,
    logs: Arc<Mutex<Vec<String>>>,
}

fn start(tag: &str) -> Running {
    start_with(tag, ServerLimits::default(), None)
}

fn start_with(tag: &str, limits: ServerLimits, decider: Option<Decider>) -> Running {
    install_panic_hook();
    let dir = std::env::temp_dir().join(format!("gg-t14-srv-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let env: Vec<(String, String)> = vec![
        (
            "GATE_MAP_FILE".into(),
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("group-gate-map.conf")
                .to_str()
                .unwrap()
                .into(),
        ),
        ("GATE_POLICY_FILE".into(), p("policy.json")),
        ("GATE_OPENED_DIR".into(), p("opened")),
        (
            "GATE_OPENED_GID".into(),
            rustix::process::getgid().as_raw().to_string(),
        ),
        ("PORTCULLIS_DOMAIN".into(), "example.com".into()),
    ];
    let names: Vec<OsString> = env.iter().map(|(k, _)| OsString::from(k)).collect();
    let get = |name: &str| {
        env.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| OsString::from(v))
    };
    let cfg = Config::from_env(&get, &names).unwrap();
    let logs = Arc::new(Mutex::new(Vec::new()));
    let l2 = Arc::clone(&logs);
    let log: LogSink = Arc::new(move |l: String| l2.lock().unwrap().push(l));
    let st = Arc::new(State::new(cfg, Metrics::new(), log).unwrap());
    // `panic-probe`: one path panics (with request text in the message,
    // which must never reach the log); everything else is `decide`.
    let probe: Decider = Arc::new(|req: &GateRequest, st: &State, now: f64| {
        if req.path == "/panic-probe" {
            panic!("secret request text {}", req.path);
        }
        decide(req, st, now)
    });
    let decider = decider.unwrap_or(probe);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let st2 = Arc::clone(&st);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(listener).unwrap();
            serve_with(l, st2, decider, limits).await;
        });
    });
    Running { addr, st, logs }
}

/// One raw request; the whole answer (the server closes or we time out).
fn raw(addr: SocketAddr, request: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(request).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.windows(4).any(|w| w == b"\r\n\r\n") && answered(&out) {
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The head is in and the body (Content-Length) is complete.
fn answered(out: &[u8]) -> bool {
    let text = String::from_utf8_lossy(out);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let len = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .map(|v| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    body.len() >= len
}

fn get(addr: SocketAddr, path: &str) -> String {
    raw(
        addr,
        format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
    )
}

#[test]
fn panic_becomes_500() {
    let r = start("panic");
    let ans = get(r.addr, "/panic-probe");
    assert!(ans.starts_with("HTTP/1.1 500 "), "{ans}");
    assert!(
        ans.contains("Content-Type: text/plain; charset=utf-8"),
        "{ans}"
    );
    assert!(ans.ends_with("\r\n\r\ninternal error\n"), "{ans}");
    assert!(r.st.render_metrics().contains("group_gate_panics_total 1"));
    let logs = r.logs.lock().unwrap().clone();
    assert_eq!(
        logs,
        vec!["group-gate: ERROR: request handler panicked (gate)".to_string()]
    );
    assert!(!logs.iter().any(|l| l.contains("secret")));
    // The server still answers.
    let ans = get(r.addr, "/healthz");
    assert!(ans.starts_with("HTTP/1.1 200 "), "{ans}");
    assert!(ans.ends_with("\r\n\r\nok\n"));
    assert!(!ans.to_ascii_lowercase().contains("\r\nserver:"));
}

#[test]
fn allow_and_deny_over_the_wire() {
    let r = start("wire");
    let ans = raw(
        r.addr,
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX-Forwarded-Host: grafana.example.com\r\n\r\n",
    );
    assert!(ans.starts_with("HTTP/1.1 403 "), "{ans}");
    assert!(ans.contains("Content-Type: text/html; charset=utf-8"));
    // Latin-1 header bytes go back out as the same bytes (identity echo).
    std::fs::write(
        r.st.cfg.policy_file.clone(),
        serde_json::json!({
            "version": 7, "methods": ["security_key"], "templates": {"s": {"op": "any", "items": ["security_key"]}},
            "default": "s", "hosts": {},
            "core": {"directory.example.com": "s", "hub.example.com": "s", "metrics.example.com": "s",
                     "people.example.com": "s", "example.com": "s", "traefik.example.com": "s"},
            "people": {}, "add_stronger": false,
            "vpn": {"hosts": {}, "server_mode": false, "admin_only": false, "public_enrol": true, "devices_file": "vpn.json"}
        })
        .to_string(),
    )
    .unwrap();
    let send = |user: &[u8]| {
        let mut req = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX-Forwarded-Host: random.example.com\r\n\
X-Auth-Request-Preferred-Username: "
            .to_vec();
        req.extend_from_slice(user);
        // {"alg":"RS256"}.{"amr":["hwk"]}
        req.extend_from_slice(
            b"\r\nX-Forwarded-Access-Token: eyJhbGciOiJSUzI1NiJ9.eyJhbXIiOlsiaHdrIl19.c2ln\r\n\r\n",
        );
        let mut s = TcpStream::connect(r.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&req).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        out
    };
    // A UTF-8 name: its bytes go back out unchanged (latin-1 both ways).
    let out = send(b"b\xc3\xa9b");
    assert!(
        out.starts_with(b"HTTP/1.1 200 "),
        "{}",
        String::from_utf8_lossy(&out)
    );
    assert!(out
        .windows(24)
        .any(|w| w == b"X-Forwarded-User: b\xc3\xa9b\r\n"));
    // Not UTF-8: denied (user ruling).
    assert!(send(b"b\xe9b").starts_with(b"HTTP/1.1 403 "));
}

#[test]
fn r6_too_many_headers_refused() {
    let r = start("limits");
    let mut req = String::from("GET /healthz HTTP/1.1\r\nHost: x\r\n");
    for i in 0..101 {
        req.push_str(&format!("X-H{i}: v\r\n"));
    }
    req.push_str("\r\n");
    let ans = raw(r.addr, req.as_bytes());
    assert!(!ans.starts_with("HTTP/1.1 200"), "{ans}");
    // 64 KiB of head: refused too.
    let big = format!(
        "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Big: {}\r\n\r\n",
        "a".repeat(70 * 1024)
    );
    let ans = raw(r.addr, big.as_bytes());
    assert!(!ans.starts_with("HTTP/1.1 200"), "{ans}");
    // A normal request still works.
    assert!(get(r.addr, "/healthz").starts_with("HTTP/1.1 200 "));
}

#[test]
fn request_body_is_not_read() {
    let r = start("body");
    let ans = raw(
        r.addr,
        b"GET /healthz HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello",
    );
    assert!(ans.starts_with("HTTP/1.1 200 "), "{ans}");
    assert!(ans.contains("Connection: close"), "{ans}");
}

#[test]
fn r6_limits_are_the_rulings() {
    assert_eq!(
        ServerLimits::default(),
        ServerLimits {
            max_connections: 1024,
            header_read_timeout: Duration::from_secs(10),
            connection_deadline: Duration::from_secs(30),
        }
    );
    assert_eq!(
        (
            MAX_CONNECTIONS,
            HEADER_READ_TIMEOUT,
            MAX_HEAD_BYTES,
            MAX_HEADERS,
            CONNECTION_DEADLINE
        ),
        (
            1024,
            Duration::from_secs(10),
            64 * 1024,
            100,
            Duration::from_secs(30)
        )
    );
}

/// An idle connection that sent half a head.
fn idle(addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();
    s
}

/// R6: connections beyond the cap are closed at once, without an answer;
/// once one closes, the next is served. (A small cap: a test process may
/// not have 2 x 1024 descriptors; the default is pinned above.)
#[test]
fn r6_connection_cap() {
    let r = start_with(
        "cap",
        ServerLimits {
            max_connections: 4,
            header_read_timeout: Duration::from_secs(60),
            connection_deadline: Duration::from_secs(120),
        },
        None,
    );
    let mut held: Vec<TcpStream> = (0..4).map(|_| idle(r.addr)).collect();
    std::thread::sleep(Duration::from_millis(300));
    let t = Instant::now();
    let ans = get(r.addr, "/healthz");
    assert_eq!(ans, "", "beyond the cap: closed without an answer");
    assert!(t.elapsed() < Duration::from_secs(2));
    held.pop();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        std::thread::sleep(Duration::from_millis(100));
        if get(r.addr, "/healthz").starts_with("HTTP/1.1 200 ") {
            break;
        }
        assert!(Instant::now() < deadline, "never served again");
    }
}

/// R6: a head not finished within the deadline is closed (the real 10 s).
#[test]
fn r6_header_read_timeout() {
    let r = start("hdrtimeout");
    let mut s = idle(r.addr);
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let t = Instant::now();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let took = t.elapsed();
    assert!(
        took >= Duration::from_millis(9500) && took < Duration::from_secs(15),
        "{took:?}"
    );
    assert!(!String::from_utf8_lossy(&out).contains(" 200 "));
}

/// Source review M2: a connection past its deadline is closed and its slot
/// freed, whatever it is waiting on (here a decision that takes longer;
/// in the field, a peer that never reads the answer).
#[test]
fn connection_deadline_closes_and_frees_the_slot() {
    let slow: Decider = Arc::new(|req: &GateRequest, st: &State, now: f64| {
        if req.path == "/slow" {
            std::thread::sleep(Duration::from_secs(3));
        }
        decide(req, st, now)
    });
    let r = start_with(
        "deadline",
        ServerLimits {
            max_connections: 1,
            header_read_timeout: Duration::from_secs(10),
            connection_deadline: Duration::from_millis(800),
        },
        Some(slow),
    );
    let t = Instant::now();
    let ans = get(r.addr, "/slow");
    let took = t.elapsed();
    assert_eq!(ans, "", "closed without an answer");
    assert!(
        took >= Duration::from_millis(700) && took < Duration::from_millis(2500),
        "{took:?}"
    );
    // The one slot is free again (the slow decision still runs).
    let ans = get(r.addr, "/healthz");
    assert!(ans.starts_with("HTTP/1.1 200 "), "{ans}");
}

/// Source review M1: a header hyper can't send (a control byte, DEL, a
/// name that isn't a token) makes the decision `Internal` in the handler,
/// so it is counted and logged like R8, never a silent 500.
#[test]
fn unsendable_header_is_internal_counted_and_logged() {
    let allow = |k: &str, v: &str| Decision::Allow {
        headers: vec![(k.to_string(), v.to_string())],
    };
    for (k, v) in [
        ("X-Forwarded-User", "a\u{1}b"),
        ("X-Forwarded-User", "a\u{7f}b"),
        ("X-Forwarded-User", "a\nb"),
        ("X-Forwarded User", "ab"),
        ("X-Forwarded-User", "a\u{100}"),
    ] {
        assert!(header_check(allow(k, v)).is_none(), "{k:?}: {v:?}");
    }
    for v in ["a\tb", "caf\u{e9}", "", "a b"] {
        assert!(
            header_check(allow("X-Forwarded-User", v)).is_some(),
            "{v:?}"
        );
    }
    let bad: Decider = Arc::new(|req: &GateRequest, st: &State, now: f64| {
        if req.path == "/bad-header" {
            return header_check(Decision::Allow {
                headers: vec![("X-Forwarded-User".into(), "a\u{1}b".into())],
            })
            .unwrap_or(Decision::Internal { endpoint: "gate" });
        }
        decide(req, st, now)
    });
    let r = start_with("badheader", ServerLimits::default(), Some(bad));
    let ans = get(r.addr, "/bad-header");
    assert!(ans.starts_with("HTTP/1.1 500 "), "{ans}");
    assert!(ans.ends_with("\r\n\r\ninternal error\n"), "{ans}");
    assert!(r.st.render_metrics().contains("group_gate_panics_total 1"));
    assert_eq!(
        r.logs.lock().unwrap().clone(),
        vec!["group-gate: ERROR: request handler panicked (gate)".to_string()]
    );
}

/// Header names reach the decision as written on the wire (hyper
/// lowercases them; Python logs `reason=credential header Authorization`),
/// values as `http.client` reads them (leading spaces dropped, trailing
/// kept), in wire order.
#[test]
fn header_names_and_values_as_written() {
    let echo: Decider = Arc::new(|req: &GateRequest, _st: &State, _now: f64| {
        let mut body = Vec::new();
        for (k, v) in &req.headers {
            body.extend_from_slice(k.as_bytes());
            body.push(b'=');
            body.extend_from_slice(v);
            body.extend_from_slice(b"|\n");
        }
        Decision::Plain {
            status: 200,
            content_type: "text/plain".into(),
            body,
        }
    });
    let r = start_with("case", ServerLimits::default(), Some(echo));
    let ans = raw(
        r.addr,
        b"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer a\r\nx-API-key:  k  \r\nX-Api-Key:\tz\r\n\r\n",
    );
    let body = ans.split_once("\r\n\r\n").unwrap().1;
    assert_eq!(
        body,
        "Host=x|\nAuthorization=Bearer a|\nx-API-key=k  |\nX-Api-Key=z|\n"
    );
}

/// The credential-header log line names the header as the client wrote it.
#[test]
fn credential_header_logged_as_written() {
    let r = start("credlog");
    std::fs::write(
        r.st.cfg.policy_file.clone(),
        serde_json::json!({
            "version": 7, "methods": ["security_key"], "templates": {"s": {"op": "any", "items": ["security_key"]}},
            "default": "s", "hosts": {},
            "core": {"directory.example.com": "s", "hub.example.com": "s", "metrics.example.com": "s",
                     "people.example.com": "s", "example.com": "s", "traefik.example.com": "s"},
            "people": {}, "add_stronger": false,
            "vpn": {"hosts": {}, "server_mode": false, "admin_only": false, "public_enrol": true, "devices_file": "vpn.json"},
            "public_paths": {"share.example.com": {
                "paths": [{"path": "/s/{token}", "match": "prefix"}],
                "token_pattern": "^[A-Za-z0-9-]{1,32}$", "static_extensions": [],
                "credential_headers": ["X-Api-Key"], "credential_cookies": [], "credential_query": []}}
        })
        .to_string(),
    )
    .unwrap();
    for name in ["Authorization", "authorization", "X-Api-Key", "x-API-key"] {
        let req = format!(
            "GET /public-guard HTTP/1.1\r\nHost: x\r\nX-Forwarded-Host: share.example.com\r\n\
X-Forwarded-Uri: /s/abc\r\n{name}: v\r\n\r\n"
        );
        assert!(
            raw(r.addr, req.as_bytes()).starts_with("HTTP/1.1 403 "),
            "{name}"
        );
        let want = format!(
            "group-gate: DENIED public host='share.example.com' uri='/s/<token>' reason=credential header {name}"
        );
        assert!(
            r.logs.lock().unwrap().contains(&want),
            "{want}\n{:?}",
            r.logs.lock().unwrap()
        );
    }
}

#[test]
fn raw_header_lines_check_against_hyper() {
    let head = b"\r\nGET / HTTP/1.1\r\nHost: x\r\nA-b:  1 \r\n\r\nbody";
    let want = vec![
        ("Host".to_string(), b"x".to_vec()),
        ("A-b".to_string(), b"1 ".to_vec()),
    ];
    assert_eq!(
        raw_header_lines(head, &["host".into(), "a-b".into()]),
        Some(want)
    );
    // What hyper parsed must be what the head holds, else no request.
    assert_eq!(raw_header_lines(head, &["host".into()]), None);
    assert_eq!(
        raw_header_lines(b"GET / HTTP/1.1\r\nHost: x\r\n", &["host".into()]),
        None
    );
}
