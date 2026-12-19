//! Shadow mode (Task 18, branch shadow/group-gate-rust only): the upstream's
//! answer is returned as it came, differences are logged with no secret,
//! and without an upstream answer the gate fails closed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use group_gate::config::Config;
use group_gate::handler::{decide, State};
use group_gate::metrics::Metrics;
use group_gate::opened_log::LogSink;
use group_gate::server::{install_panic_hook, serve_shadow, Decider, ServerLimits};
use group_gate::shadow::{diff_line, parse_answer, DiffKey, Shadow, Upstream};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SECRET: &str = "GDSECRET";

struct Running {
    addr: SocketAddr,
    diffs: Arc<Mutex<Vec<String>>>,
    dir: PathBuf,
}

/// The gate in shadow mode in front of `upstream_port`.
fn start(tag: &str, upstream_port: u16) -> Running {
    install_panic_hook();
    let dir = std::env::temp_dir().join(format!("gg-t18-shadow-{tag}-{}", std::process::id()));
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
        ("GATE_OPENED_PRUNE_DAYS".into(), "30".into()),
        ("PORTCULLIS_DOMAIN".into(), "example.com".into()),
        (
            "GATE_SHADOW_UPSTREAM".into(),
            format!("http://127.0.0.1:{upstream_port}"),
        ),
    ];
    let names: Vec<OsString> = env.iter().map(|(k, _)| OsString::from(k)).collect();
    let get = |name: &str| {
        env.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| OsString::from(v))
    };
    let cfg = Config::from_env(&get, &names).unwrap();
    // Shadow mode keeps the CRL order in memory only (the upstream owns /data).
    assert_eq!(cfg.crl_state_file, "");
    let upstream = cfg.shadow_upstream.clone().unwrap();
    let log: LogSink = Arc::new(|_l: String| {});
    let st = Arc::new(State::new(cfg, Metrics::new(), log).unwrap());
    let diffs = Arc::new(Mutex::new(Vec::new()));
    let d2 = Arc::clone(&diffs);
    let sink: LogSink = Arc::new(move |l: String| d2.lock().unwrap().push(l));
    let shadow = Arc::new(Shadow {
        upstream,
        sink,
        key: DiffKey::generate().unwrap(),
    });
    let decider: Decider = Arc::new(decide);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(listener).unwrap();
            serve_shadow(l, st, decider, ServerLimits::default(), shadow).await;
        });
    });
    Running { addr, diffs, dir }
}

/// A fake upstream: answers every connection with `answer` and keeps the
/// request heads it got.
fn upstream(answer: &'static [u8]) -> (u16, Arc<Mutex<Vec<Vec<u8>>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let h2 = Arc::clone(&heads);
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            h2.lock().unwrap().push(got);
            s.write_all(answer).unwrap();
            // HTTP/1.0: close after the answer.
        }
    });
    (port, heads)
}

/// One raw request; everything the server sends until it closes.
fn raw(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(request).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    out
}

fn split(answer: &[u8]) -> (String, Vec<u8>) {
    let at = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        String::from_utf8_lossy(&answer[..at]).into_owned(),
        answer[at + 4..].to_vec(),
    )
}

fn secret_request() -> Vec<u8> {
    format!(
        "GET / HTTP/1.1\r\nHost: group-gate:8080\r\nX-Forwarded-Host: app.example.com\r\n\
         X-Forwarded-Uri: /files/{SECRET}0f3a9c2e7b?access_token={SECRET}&x=1\r\n\
         X-Forwarded-Method: GET\r\nX-Forwarded-Proto: https\r\n\
         Cookie: _portcullis={SECRET}cookie\r\nAuthorization: Bearer {SECRET}bearer\r\n\
         X-Auth-Request-Preferred-Username: alice\r\n\
         X-Forwarded-Access-Token: {SECRET}access\r\n\
         X-Forwarded-Tls-Client-Cert: MIIB{SECRET}cert\r\n\r\n"
    )
    .into_bytes()
}

const PY_ALLOW: &[u8] = b"HTTP/1.0 200 OK\r\nServer: BaseHTTP/0.6 Python/3.15.2\r\n\
Date: Fri, 18 Dec 2026 10:00:00 GMT\r\nX-Forwarded-User: alice\r\n\
X-Forwarded-Email: GDSECRETmail@example.com\r\nContent-Length: 11\r\n\r\nbody\x00\xffbytes";

#[test]
fn shadow_returns_upstream_answer() {
    let (port, heads) = upstream(PY_ALLOW);
    let g = start("returns", port);
    let req = secret_request();
    let got = raw(g.addr, &req);
    let (head, body) = split(&got);
    // The upstream's answer, body byte for byte (Rust alone denies: no policy).
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    assert!(head.contains("X-Forwarded-User: alice"), "{head}");
    assert!(
        head.contains("X-Forwarded-Email: GDSECRETmail@example.com"),
        "{head}"
    );
    assert!(
        head.contains("Server: BaseHTTP/0.6 Python/3.15.2"),
        "{head}"
    );
    assert!(
        head.contains("Date: Fri, 18 Dec 2026 10:00:00 GMT"),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase().contains("content-length: 11"),
        "{head}"
    );
    assert_eq!(body, b"body\x00\xffbytes");
    // The identical request reached the upstream.
    assert_eq!(heads.lock().unwrap().as_slice(), &[req]);
    // One diff line: Rust denied what Python allowed.
    let diffs = g.diffs.lock().unwrap().clone();
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    assert!(diffs[0].starts_with("SHADOW-DIFF {"), "{}", diffs[0]);
    assert!(
        diffs[0].contains("\"kind\":\"rust_deny_python_allow\""),
        "{}",
        diffs[0]
    );
    // Rust wrote no opened log.
    assert!(
        !g.dir.join("opened").exists()
            || std::fs::read_dir(g.dir.join("opened"))
                .unwrap()
                .next()
                .is_none()
    );
}

#[test]
fn shadow_same_answer_no_diff() {
    // /healthz: Rust's 200 "ok\n"; the same from the upstream → no line.
    let (port, _) = upstream(
        b"HTTP/1.0 200 OK\r\nServer: BaseHTTP/0.6 Python/3.15.2\r\nDate: Fri, 18 Dec 2026 10:00:00 GMT\r\n\
Content-Type: text/plain\r\nContent-Length: 3\r\n\r\nok\n",
    );
    let g = start("same", port);
    let got = raw(g.addr, b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n");
    let (head, body) = split(&got);
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    assert_eq!(body, b"ok\n");
    let diffs = g.diffs.lock().unwrap().clone();
    assert!(diffs.is_empty(), "{diffs:?}");
}

#[test]
fn shadow_diff_line_has_no_secrets() {
    let (port, _) = upstream(PY_ALLOW);
    let g = start("secrets", port);
    let _ = raw(g.addr, &secret_request());
    let diffs = g.diffs.lock().unwrap().clone();
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    let line = &diffs[0];
    assert!(!line.contains(SECRET), "{line}");
    let v: serde_json::Value =
        serde_json::from_str(line.strip_prefix("SHADOW-DIFF ").unwrap()).unwrap();
    assert_eq!(v["host"], "app.example.com");
    assert_eq!(v["uri"], "/files/<token>?access_token&x");
    assert_eq!(v["python_status"], 200);
    assert_eq!(v["endpoint"], "gate");
    // Headers by name and hash only; both bodies by hash and length.
    for h in v["headers"].as_array().unwrap() {
        let mut keys: Vec<&String> = h.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["name", "python_hmac", "rust_hmac"]);
    }
    assert!(v["body"]["python_hmac"].as_str().unwrap().len() == 64);
    assert!(!line.contains("sha256"), "{line}");
    // No plain sha256 of anything planted: only the per-process HMAC.
    let planted: [&[u8]; 4] = [
        SECRET.as_bytes(),
        b"GDSECRETmail@example.com",
        b"alice",
        b"body\x00\xffbytes",
    ];
    for p in planted {
        assert!(!line.contains(&plain_sha256(p)), "{line}");
    }

    // The pure diff on an allow whose identity header differs: names and
    // hashes, never the values.
    let rust = (
        200u16,
        vec![
            ("X-Forwarded-User".to_string(), format!("{SECRET}u")),
            ("Authorization".to_string(), format!("Bearer {SECRET}b")),
        ],
        Vec::new(),
    );
    let py = parse_answer(
        b"HTTP/1.0 200 OK\r\nX-Forwarded-User: GDSECRETv\r\nAuthorization: Bearer GDSECRETb\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    let key = DiffKey::generate().unwrap();
    let line = diff_line(&key, "gate", None, &rust, &py).unwrap();
    assert!(!line.contains(SECRET), "{line}");
    for p in [SECRET, "GDSECRETu", "GDSECRETv"] {
        assert!(!line.contains(&plain_sha256(p.as_bytes())), "{line}");
    }
    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["kind"], "both_allow");
    assert_eq!(v["headers"].as_array().unwrap().len(), 1);
    assert_eq!(v["headers"][0]["name"], "x-forwarded-user");
    // Same key: the same tags (correlated within a run); another key
    // (another run): different tags.
    assert_eq!(diff_line(&key, "gate", None, &rust, &py).unwrap(), line);
    let other = DiffKey::generate().unwrap();
    let line2 = diff_line(&other, "gate", None, &rust, &py).unwrap();
    assert_ne!(line2, line);
}

fn plain_sha256(data: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn shadow_fails_closed_without_upstream() {
    // A port nobody listens on.
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let g = start("closed", port);
    // Rust allows /healthz (200): without the upstream that is a 503.
    let (head, body) = split(&raw(g.addr, b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n"));
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");
    assert_eq!(body, b"shadow upstream unavailable\n");
    // Rust denies (no policy): its own deny is sent.
    let (head, body) = split(&raw(g.addr, &secret_request()));
    assert!(!head.starts_with("HTTP/1.1 2"), "{head}");
    assert_ne!(body, b"shadow upstream unavailable\n");
    let diffs = g.diffs.lock().unwrap().clone();
    assert_eq!(diffs.len(), 4, "{diffs:?}");
    assert!(diffs.iter().all(|l| !l.contains(SECRET)));
    let upstream_lines = diffs
        .iter()
        .filter(|l| l.starts_with("SHADOW-UPSTREAM {"))
        .count();
    assert_eq!(upstream_lines, 2, "{diffs:?}");
    let _ = Upstream::parse("http://x:1");
}

/// The SHADOW-DIFF lines of `diffs`, parsed.
fn diff_json(diffs: &[String]) -> Vec<serde_json::Value> {
    diffs
        .iter()
        .filter_map(|l| l.strip_prefix("SHADOW-DIFF "))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Review I1: no answer from the upstream is a SHADOW-DIFF of kind
/// python_no_answer carrying Rust's status, for an allow and a deny, both
/// when nothing listens and when the upstream closes without answering
/// (BaseHTTPRequestHandler on a head starting with an empty line).
#[test]
fn shadow_no_answer_is_a_diff() {
    let refused = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (silent, _) = upstream(b"");
    for (tag, port, error) in [
        ("refused", refused, "connect"),
        ("silent", silent, "unparseable"),
    ] {
        let g = start(&format!("noanswer-{tag}"), port);
        // Rust allows (/healthz 200) …
        let _ = raw(g.addr, b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n");
        // … and Rust denies (no policy).
        let (head, _) = split(&raw(g.addr, &secret_request()));
        let deny_status: u64 = head[9..12].parse().unwrap();
        assert!(!(200..300).contains(&deny_status), "{head}");
        let diffs = g.diffs.lock().unwrap().clone();
        assert!(diffs.iter().all(|l| !l.contains(SECRET)), "{diffs:?}");
        let v = diff_json(&diffs);
        assert_eq!(v.len(), 2, "{tag}: {diffs:?}");
        for d in &v {
            assert_eq!(d["kind"], "python_no_answer", "{tag}: {d}");
            assert_eq!(d["python_status"], serde_json::Value::Null, "{tag}: {d}");
            assert_eq!(d["error"], error, "{tag}: {d}");
        }
        assert_eq!(v[0]["rust_status"], 200, "{tag}");
        assert_eq!(v[1]["rust_status"], deny_status, "{tag}");
        assert_eq!(v[1]["host"], "app.example.com", "{tag}");
        assert_eq!(v[1]["uri"], "/files/<token>?access_token&x", "{tag}");
    }
}
