//! statusport.go: `TestStatusEndpoint`, `TestStatusPortBounds`
//! (statusport_test.go), the oracle vector `statusport.json`
//! (statusport_oracle_test.go: Go's newStatusServer behind
//! newBoundedListener over a request corpus and the file states) and
//! `fifth_connection_waits_for_a_slot`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

#[path = "support/vectors.rs"]
mod vector_files;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wg::status::{self, Doc, Role};
use wg::statusport;

fn vectors(name: &str) -> Value {
    serde_json::from_slice(&vector_files::bytes(name)).unwrap()
}

/// A fresh empty directory, removed (modes repaired first) on drop. The
/// name stays short: a unix socket's path has a 104-byte cap on macOS.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "wgsp-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Ok(rd) = std::fs::read_dir(&self.0) {
            for e in rd.flatten() {
                if let Ok(md) = std::fs::symlink_metadata(e.path()) {
                    if md.is_file() {
                        let _ = std::fs::set_permissions(
                            e.path(),
                            std::fs::Permissions::from_mode(0o640),
                        );
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A server on a fresh loopback listener with the given per-connection
/// deadline: its address.
async fn start(file: PathBuf, deadline: Duration) -> String {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let _ = statusport::serve_listener(ln, file, deadline, None).await;
    });
    addr
}

/// Writes `req`, then reads until EOF, a reset or `wait` ("open").
async fn exchange(addr: &str, req: &[u8], wait: Duration) -> (Vec<u8>, &'static str) {
    let mut c = TcpStream::connect(addr).await.unwrap();
    if !req.is_empty() {
        c.write_all(req).await.unwrap();
    }
    read_all(&mut c, wait).await
}

async fn read_all(c: &mut TcpStream, wait: Duration) -> (Vec<u8>, &'static str) {
    let end = tokio::time::Instant::now() + wait;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match tokio::time::timeout_at(end, c.read(&mut buf)).await {
            Err(_) => return (out, "open"),
            Ok(Ok(0)) => return (out, "eof"),
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => return (out, "reset"),
            Ok(Err(e)) => panic!("read: {e}"),
        }
    }
}

/// Every `Date: <29 bytes ending GMT>` header line → `Date: *`.
fn date_normalize(out: &[u8]) -> Vec<u8> {
    let mut res = Vec::with_capacity(out.len());
    let mut i = 0;
    let key = b"\r\nDate: ";
    while i < out.len() {
        if out[i..].starts_with(key) {
            let v = i + key.len();
            // 29 value bytes ("Mon, 02 Jan 2006 15:04:05 GMT"), then CRLF.
            if out.len() >= v + 31 && &out[v + 25..v + 31] == b" GMT\r\n" {
                res.extend_from_slice(b"\r\nDate: *\r\n");
                i = v + 31;
                continue;
            }
        }
        res.push(out[i]);
        i += 1;
    }
    res
}

fn status_of(out: &[u8]) -> &[u8] {
    let end = out
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(out.len());
    &out[..end]
}

fn header_of<'a>(out: &'a [u8], key: &str) -> Option<&'a str> {
    let text = std::str::from_utf8(&out[..out.windows(4).position(|w| w == b"\r\n\r\n")?]).ok()?;
    text.split("\r\n")
        .skip(1)
        .find_map(|l| l.strip_prefix(&format!("{key}: ")))
}

fn body_of(out: &[u8]) -> &[u8] {
    let p = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    &out[p + 4..]
}

fn get(target: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: x\r\n\r\n").into_bytes()
}

fn is_root(dir: &Path) -> bool {
    let p = dir.join(".probe");
    std::fs::write(&p, b"x").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read(&p).is_ok();
    std::fs::remove_file(&p).unwrap();
    readable
}

const SP_DOC: &str = "{\"version\":1,\"written\":\"2026-12-23T10:00:00Z\",\"mode\":\"apps\",\"edge\":{\"ok\":true,\"error\":\"\"},\"people\":null,\"link\":null}\n";

fn sized(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn write_mode(p: &Path, b: &[u8], mode: u32) {
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The oracle's `spState`: the path the server reads, and what must live
/// as long as the case (a listening unix socket).
fn sp_state(dir: &Path, state: &str) -> (PathBuf, Option<std::os::unix::net::UnixListener>) {
    let file = dir.join("status.json");
    let max = statusport::STATUS_MAX as usize;
    match state {
        "absent" => {}
        "absent_parent" => return (dir.join("missing").join("status.json"), None),
        "parent_is_file" => {
            write_mode(&dir.join("f"), SP_DOC.as_bytes(), 0o640);
            return (dir.join("f").join("status.json"), None);
        }
        "empty" => write_mode(&file, b"", 0o640),
        "doc" => write_mode(&file, SP_DOC.as_bytes(), 0o640),
        "binary" => write_mode(&file, &(0..=255u8).collect::<Vec<_>>(), 0o640),
        "unreadable" => write_mode(&file, SP_DOC.as_bytes(), 0),
        "symlink" => {
            write_mode(&dir.join("other.json"), b"{\"secret\":1}", 0o640);
            std::os::unix::fs::symlink(dir.join("other.json"), &file).unwrap();
        }
        "symlink_dangling" => std::os::unix::fs::symlink(dir.join("nothing.json"), &file).unwrap(),
        "symlink_dir" => {
            std::fs::create_dir(dir.join("d")).unwrap();
            std::os::unix::fs::symlink(dir.join("d"), &file).unwrap();
        }
        "fifo" => {
            let st = std::process::Command::new("mkfifo")
                .arg("-m")
                .arg("640")
                .arg(&file)
                .status()
                .unwrap();
            assert!(st.success(), "mkfifo");
        }
        "socket" => {
            let l = std::os::unix::net::UnixListener::bind(&file).unwrap();
            return (file, Some(l));
        }
        "directory" => std::fs::create_dir(&file).unwrap(),
        "dev_null" => return (PathBuf::from("/dev/null"), None),
        "size_4mib_minus1" => write_mode(&file, &sized(max - 1), 0o640),
        "size_4mib" => write_mode(&file, &sized(max), 0o640),
        "size_4mib_plus1" => write_mode(&file, &sized(max + 1), 0o640),
        s => panic!("unknown state {s}"),
    }
    (file, None)
}

/// Go's newStatusServer behind newBoundedListener over the corpus and the
/// file states: the bytes and the connection's end equal Go's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn statusport_vectors() {
    let v = vectors("statusport");
    let deadline = Duration::from_millis(v["deadline_ms"].as_u64().unwrap());
    let cases = v["cases"].as_array().unwrap().clone();
    assert!(cases.len() >= 90, "{} cases", cases.len());
    let probe = TempDir::new();
    let root = is_root(&probe.0);
    let states: std::collections::BTreeSet<&str> =
        cases.iter().map(|c| c["state"].as_str().unwrap()).collect();
    for s in [
        "absent",
        "unreadable",
        "symlink",
        "fifo",
        "size_4mib_minus1",
        "size_4mib",
        "size_4mib_plus1",
    ] {
        assert!(states.contains(s), "the corpus lacks the state {s}");
    }
    let mut tasks = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap().to_string();
        let state = c["state"].as_str().unwrap().to_string();
        if root && state == "unreadable" {
            // CI runs as a non-root user: there the case must run.
            assert!(
                std::env::var_os("CI").is_none(),
                "{name}: running as root under CI, where the unreadable state must be checked"
            );
            eprintln!("{name}: skipped as root (mode 0 doesn't stop root)");
            continue;
        }
        tasks.push(tokio::spawn(async move {
            let dir = TempDir::new();
            let (file, _keep) = sp_state(&dir.0, &state);
            let addr = start(file, deadline).await;
            let req = hex::decode(c["request"].as_str().unwrap()).unwrap();
            let (out, end) = exchange(&addr, &req, Duration::from_secs(5)).await;
            let out = date_normalize(&out);
            let mut bad = Vec::new();
            if end != c["end"].as_str().unwrap() {
                bad.push(format!("end {end}, Go {}", c["end"]));
            }
            if out.len() as u64 != c["out_len"].as_u64().unwrap() {
                bad.push(format!("out_len {}, Go {}", out.len(), c["out_len"]));
            }
            if let Some(sum) = c.get("out_sha256").and_then(Value::as_str) {
                if hex::encode(Sha256::digest(&out)) != sum {
                    bad.push(format!(
                        "out sha256 differs (head {:?})",
                        String::from_utf8_lossy(&out[..out.len().min(200)])
                    ));
                }
            } else {
                let want = hex::decode(c["out"].as_str().unwrap_or("")).unwrap();
                if out != want {
                    bad.push(format!(
                        "out\n  rust {:?}\n  go   {:?}",
                        String::from_utf8_lossy(&out),
                        String::from_utf8_lossy(&want)
                    ));
                }
            }
            (name, bad)
        }));
    }
    let mut fails = BTreeMap::new();
    for t in tasks {
        let (name, bad) = t.await.unwrap();
        if !bad.is_empty() {
            fails.insert(name, bad);
        }
    }
    assert!(fails.is_empty(), "{} cases differ: {fails:#?}", fails.len());
}

/// read_status's states without a server: absent is the one not-exist
/// error, everything but a regular file of at most 4 MiB is refused, and a
/// FIFO never blocks.
#[test]
fn read_status_states() {
    let dir = TempDir::new();
    let root = is_root(&dir.0);
    for (state, ok, not_exist) in [
        ("absent", false, true),
        ("absent_parent", false, true),
        ("parent_is_file", false, false),
        ("empty", true, false),
        ("doc", true, false),
        ("unreadable", root, false),
        ("symlink", false, false),
        ("symlink_dangling", false, false),
        ("symlink_dir", false, false),
        ("fifo", false, false),
        ("socket", false, false),
        ("directory", false, false),
        ("dev_null", false, false),
        ("size_4mib_minus1", true, false),
        ("size_4mib", true, false),
        ("size_4mib_plus1", false, false),
    ] {
        let d = TempDir::new();
        let (file, _keep) = sp_state(&d.0, state);
        let start = Instant::now();
        let r = statusport::read_status(&file);
        assert!(start.elapsed() < Duration::from_secs(2), "{state}: blocked");
        assert_eq!(r.is_ok(), ok, "{state}: {r:?}");
        if let Err(e) = &r {
            assert_eq!(e.is_not_exist(), not_exist, "{state}: {e}");
        }
        if state == "doc" {
            assert_eq!(r.unwrap(), SP_DOC.as_bytes());
        }
    }
}

/// TestStatusEndpoint: the status port answers status.json as written,
/// GET only; WG_STATUS_LISTEN only in pod mode, on the pod's address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_endpoint() {
    let dir = TempDir::new();
    let file = dir.0.join("status.json");
    let addr = start(file.clone(), statusport::STATUS_DEADLINE).await;
    let wait = Duration::from_secs(5);
    let (out, _) = exchange(&addr, &get("/v1/status"), wait).await;
    assert_eq!(
        status_of(&out),
        b"HTTP/1.1 503 Service Unavailable",
        "no file yet"
    );
    let doc = Doc {
        mode: "apps".into(),
        edge: Role {
            ok: true,
            error: String::new(),
        },
        ..Doc::default()
    };
    status::write(&file, &doc, SystemTime::now()).unwrap();
    let disk = std::fs::read(&file).unwrap();
    let (out, _) = exchange(&addr, &get("/v1/status"), wait).await;
    assert_eq!(status_of(&out), b"HTTP/1.1 200 OK");
    assert_eq!(header_of(&out, "Content-Type"), Some("application/json"));
    assert_eq!(header_of(&out, "Cache-Control"), Some("no-store"));
    assert_eq!(body_of(&out), &disk[..]);
    let d = status::parse(body_of(&out)).unwrap();
    assert!(d.edge.ok, "the served file doesn't parse");
    for m in [
        "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "FOO",
    ] {
        let req = format!("{m} /v1/status HTTP/1.1\r\nHost: x\r\n\r\n");
        let (out, _) = exchange(&addr, req.as_bytes(), wait).await;
        assert_eq!(status_of(&out), b"HTTP/1.1 405 Method Not Allowed", "{m}");
        assert_eq!(header_of(&out, "Allow"), Some("GET"), "{m}");
    }
    for p in [
        "/",
        "/v1/status/",
        "/v1/log",
        "/metrics",
        "/v1/status?x=1",
        "/v1/%73tatus",
    ] {
        let (out, _) = exchange(&addr, &get(p), wait).await;
        assert_eq!(status_of(&out), b"HTTP/1.1 404 Not Found", "{p}");
    }
    // Never through a symlink.
    let other = dir.0.join("other.json");
    std::fs::write(&other, b"{\"secret\":1}").unwrap();
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(&other, &file).unwrap();
    let (out, _) = exchange(&addr, &get("/v1/status"), wait).await;
    assert_eq!(
        status_of(&out),
        b"HTTP/1.1 500 Internal Server Error",
        "symlink"
    );
    assert!(!out.windows(6).any(|w| w == b"secret"), "symlink: {out:?}");

    // The variable: pod mode, the pod's own address, a port.
    let pod: BTreeMap<&str, &str> = [
        ("WG_ADDR_MODE", "pod"),
        ("WG_VPN_ADDR", "10.42.0.17"),
        ("WG_EDGE_ADDR", "10.42.0.17"),
        ("WG_TRAEFIK", "10.43.0.21:8444"),
        ("WG_DOMAIN", "example.org"),
        ("WG_METRICS", "10.42.0.17:9100"),
        ("WG_STATUS_LISTEN", "10.42.0.17:8093"),
    ]
    .into_iter()
    .collect();
    let load = |over: &[(&str, &str)]| {
        let mut env: BTreeMap<String, String> = pod
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        for (k, v) in over {
            env.insert(k.to_string(), v.to_string());
        }
        wg::config::load(&|k: &str| env.get(k).cloned())
    };
    let c = load(&[]).unwrap();
    assert_eq!(c.status_listen.unwrap().to_string(), "10.42.0.17:8093");
    assert_eq!(
        load(&[("WG_STATUS_LISTEN", "")]).unwrap().status_listen,
        None,
        "unset = off"
    );
    for (name, over) in [
        (
            "another address",
            &[("WG_STATUS_LISTEN", "10.42.0.18:8093")][..],
        ),
        ("all addresses", &[("WG_STATUS_LISTEN", ":8093")][..]),
        ("port 0", &[("WG_STATUS_LISTEN", "10.42.0.17:0")][..]),
        ("no port", &[("WG_STATUS_LISTEN", "10.42.0.17")][..]),
        (
            "docker mode",
            &[("WG_ADDR_MODE", "docker"), ("WG_EDGE_ADDR", "10.42.1.17")][..],
        ),
    ] {
        assert!(load(over).is_err(), "{name}: accepted");
    }
}

/// TestStatusPortBounds: at most 4 connections (a further one waits),
/// each ended at its deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_port_bounds() {
    let dir = TempDir::new();
    let file = dir.0.join("status.json");
    status::write(
        &file,
        &Doc {
            mode: "apps".into(),
            ..Doc::default()
        },
        SystemTime::now(),
    )
    .unwrap();
    let addr = start(file, Duration::from_secs(1)).await;
    let mut idle = Vec::new();
    for _ in 0..statusport::STATUS_MAX_CONNS {
        idle.push(TcpStream::connect(&addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let start = Instant::now();
    let mut c = TcpStream::connect(&addr).await.unwrap();
    c.write_all(b"GET /v1/status HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut b = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(10), c.read(&mut b))
        .await
        .unwrap()
        .unwrap();
    assert!(b[..n].starts_with(b"HTTP/1.1 200"), "fifth: {:?}", &b[..n]);
    let el = start.elapsed();
    assert!(
        el >= Duration::from_millis(700) && el <= Duration::from_secs(5),
        "the fifth connection after {el:?} (want after the idle ones' deadline)"
    );
    drop(idle);
}

/// A fifth connection is accepted only once a slot is free: not while the
/// four are open (their deadline is far), and at once when one of them
/// closes; it then has its own full deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fifth_connection_waits_for_a_slot() {
    let dir = TempDir::new();
    let file = dir.0.join("status.json");
    std::fs::write(&file, SP_DOC).unwrap();
    let addr = start(file, Duration::from_secs(30)).await;
    let mut idle = Vec::new();
    for _ in 0..statusport::STATUS_MAX_CONNS {
        idle.push(TcpStream::connect(&addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c = TcpStream::connect(&addr).await.unwrap();
    c.write_all(&get("/v1/status")).await.unwrap();
    let mut b = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), c.read(&mut b))
            .await
            .is_err(),
        "the fifth connection was served with every slot taken"
    );
    let start = Instant::now();
    drop(idle.pop());
    let (out, end) = read_all(&mut c, Duration::from_secs(5)).await;
    assert!(out.starts_with(b"HTTP/1.1 200 OK"), "fifth: {out:?}");
    assert_eq!(body_of(&out), SP_DOC.as_bytes());
    assert_eq!(end, "eof");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    // Still three taken and one free again: a sixth is served at once.
    let (out, _) = exchange(&addr, &get("/v1/status"), Duration::from_secs(5)).await;
    assert!(out.starts_with(b"HTTP/1.1 200 OK"), "sixth: {out:?}");
}

/// The server's settings, transcribed from Go: newStatusServer
/// (statusport.go:34-41: ReadHeaderTimeout 5 s, ReadTimeout 10 s,
/// WriteTimeout 30 s, MaxHeaderBytes 16 << 10, SetKeepAlivesEnabled(false),
/// no IdleTimeout, the standard ErrorLog) on newBoundedListener
/// (statusport.go:53: statusMaxConns 4 slots, each connection clamped to
/// its deadline).
#[test]
fn options_are_go_new_status_server() {
    let want = |d: &str| {
        format!(
            "ServerOptions {{ config: Config {{ read_header_timeout: Some(5s), idle_timeout: None, \
             max_conns: Some(4) }}, max_header_bytes: Some(16384), read_timeout: Some(10s), \
             write_timeout: Some(30s), disable_keep_alives: true, error_log: Default, \
             per_conn_deadline: Some({d}), shutdown: None, write_stall: None }}"
        )
    };
    assert_eq!(
        format!("{:?}", statusport::options(statusport::STATUS_DEADLINE)),
        want("30s")
    );
    assert_eq!(
        format!("{:?}", statusport::options(Duration::from_millis(1500))),
        want("1.5s")
    );
    assert_eq!(statusport::STATUS_DEADLINE, Duration::from_secs(30));
    assert_eq!(statusport::STATUS_MAX_CONNS, 4);
    assert_eq!(statusport::STATUS_MAX, 4 << 20);
}

/// When a stalled request head ends: with a 1.5 s per-connection deadline
/// the clamp ends it (1.5 to 3 s), with the production 30 s deadline
/// ReadHeaderTimeout does (5 s, within 7). The client waits 12 s, longer
/// than both. Silent close, as Go (a timeout is a common net read error).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_header_ends_at_its_deadline() {
    let dir = TempDir::new();
    let file = dir.0.join("status.json");
    std::fs::write(&file, SP_DOC).unwrap();
    let stall = b"GET /v1/status HTTP/1.1\r\nHost: x\r\n";
    let run = |deadline: Duration| {
        let file = file.clone();
        async move {
            let addr = start(file, deadline).await;
            let t = Instant::now();
            let (out, end) = exchange(&addr, stall, Duration::from_secs(12)).await;
            (out, end, t.elapsed())
        }
    };
    let (short, long) = tokio::join!(
        run(Duration::from_millis(1500)),
        run(statusport::STATUS_DEADLINE)
    );
    for (name, (out, end, _)) in [("short", &short), ("long", &long)] {
        assert_eq!(end, &"eof", "{name}");
        assert!(out.is_empty(), "{name}: {out:?}");
    }
    assert!(
        short.2 >= Duration::from_millis(1500) && short.2 < Duration::from_secs(3),
        "1.5 s deadline: ended after {:?}",
        short.2
    );
    assert!(
        long.2 >= Duration::from_secs(5) && long.2 < Duration::from_secs(7),
        "30 s deadline: ended after {:?} (want ReadHeaderTimeout 5 s)",
        long.2
    );
}

#[derive(Clone, Default)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// D24: a panic in the handler (the test-hooks trigger) answers 500
/// `internal error\n` with `Cache-Control: no-store`, logs the line
/// without the message and counts wg_panics_total{task="statusport"}.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_in_handler_500_and_counted() {
    let dir = TempDir::new();
    let file = dir.0.join(statusport::PANIC_FILE_NAME);
    std::fs::write(&file, SP_DOC).unwrap();
    let m = std::sync::Arc::new(wg::metrics::Metrics::new());
    let log = LogBuf::default();
    wg::gocompat::log::set_output(Some(Box::new(log.clone())));
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let srv = tokio::spawn(statusport::serve_listener(
        ln,
        file,
        Duration::from_secs(5),
        Some(m.clone()),
    ));
    let (out, end) = exchange(&addr, &get("/v1/status"), Duration::from_secs(5)).await;
    srv.abort();
    wg::gocompat::log::set_output(None);
    assert_eq!(
        status_of(&out),
        b"HTTP/1.1 500 Internal Server Error",
        "{out:?}"
    );
    assert_eq!(header_of(&out, "Cache-Control"), Some("no-store"));
    assert_eq!(
        header_of(&out, "Content-Type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(body_of(&out), b"internal error\n");
    assert_eq!(end, "eof");
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains(" wg: ERROR: request handler panicked (/v1/status)\n"),
        "{text}"
    );
    assert!(
        !text.contains("test hook"),
        "the panic message was logged: {text}"
    );
    let reply =
        wg::goport::prom::handler(&*m.gatherer(None), &wg::gocompat::http::Header::new(), b"");
    let scrape = String::from_utf8(reply.answer.body.as_bytes().to_vec()).unwrap();
    assert!(
        scrape.contains("wg_panics_total{task=\"statusport\"} 1\n"),
        "{scrape}"
    );
}
