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
use group_gate::decision::GateRequest;
use group_gate::handler::{decide, State};
use group_gate::metrics::Metrics;
use group_gate::opened_log::LogSink;
use group_gate::server::{install_panic_hook, serve, Decider};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Running {
    addr: SocketAddr,
    st: Arc<State>,
    logs: Arc<Mutex<Vec<String>>>,
}

fn start(tag: &str) -> Running {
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
    let st = Arc::new(State::new(cfg, Metrics::new(), log));
    // `panic-probe`: one path panics (with request text in the message,
    // which must never reach the log); everything else is `decide`.
    let decider: Decider = Arc::new(|req: &GateRequest, st: &State, now: f64| {
        if req.path == "/panic-probe" {
            panic!("secret request text {}", req.path);
        }
        decide(req, st, now)
    });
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
            serve(l, st2, decider).await;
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
