//! The listeners' shell (src/server.rs): the panic guard, the server
//! settings (ReadHeaderTimeout 10 s; D12's 1024 connections and 60 s idle
//! keep-alive, through the test-hooks cap and time scale), cross-origin
//! protection before the mux, and bind's Go error text.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use enroll::gocompat::http::mux::Matched;
use enroll::gocompat::http::server::{self, Body, HandlerFuture, Reply, Request};
use enroll::gocompat::http::{Answer, Header};
use enroll::server::{bind, ListenerHandler, Routes, ServeOpts};

const PATTERNS: &[&str] = &[
    "GET /panic",
    "GET /ok",
    "POST /echo",
    "GET /slow",
    "GET /healthz",
    "GET /double",
];

/// Panics in its Drop: dropped while GET /double's panic unwinds, so
/// the process aborts (a panic cannot unwind out of a cleanup).
struct PanicsOnDrop;

impl Drop for PanicsOnDrop {
    fn drop(&mut self) {
        panic!("secret-in-drop-panic");
    }
}

/// The test routes: GET /panic panics (its message must never be
/// logged), POST /echo answers its body, GET /slow waits 300 ms, the
/// rest answer "ok\n".
struct TestRoutes;

impl Routes for TestRoutes {
    fn call<'a, 'c: 'a>(
        &'a self,
        m: &'a Matched<'a, usize>,
        _req: &'a Request,
        body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let ok = |b: Vec<u8>| -> Reply {
                Answer {
                    status: 0,
                    header: Header::new(),
                    body: enroll::gocompat::http::Body::Plain(b),
                }
                .into()
            };
            match m.route {
                0 => panic!("secret-in-panic-message"),
                2 => {
                    let (b, _) = server::read_all(body).await;
                    ok(b.to_vec())
                }
                3 => {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    ok(b"slow\n".to_vec())
                }
                5 => {
                    let _d = PanicsOnDrop;
                    panic!("secret-in-panic-message")
                }
                _ => ok(b"ok\n".to_vec()),
            }
        })
    }
}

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

/// A listener with the test routes on 127.0.0.1; its address.
fn start(cop: bool, opts: ServeOpts) -> String {
    let rt = runtime();
    let l = rt.block_on(async { bind("127.0.0.1:0") }).unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let h = Arc::new(ListenerHandler::new(PATTERNS, cop, TestRoutes).unwrap());
    rt.spawn(async move {
        let e = enroll::server::serve(l, h, &opts).await;
        panic!("serve: {e}");
    });
    addr
}

/// Sends raw, reads to EOF (or the timeout), Date dropped.
fn roundtrip(addr: &str, raw: &[u8]) -> String {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(raw).unwrap();
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    String::from_utf8_lossy(&out)
        .split("\r\n")
        .filter(|l| !l.starts_with("Date: "))
        .collect::<Vec<_>>()
        .join("\r\n")
}

/// Reads until the peer closes; how long that took (None: still open
/// after `max`).
fn closes_within(c: &mut TcpStream, max: Duration) -> Option<Duration> {
    let t0 = Instant::now();
    c.set_read_timeout(Some(max)).unwrap();
    let mut buf = [0u8; 4096];
    loop {
        match c.read(&mut buf) {
            Ok(0) => return Some(t0.elapsed()),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return None
            }
            Err(_) => return Some(t0.elapsed()),
        }
    }
}

const GET_OK: &[u8] = b"GET /ok HTTP/1.1\r\nHost: x\r\n\r\n";
const OK_ANSWER_LEN: usize = 113; // without Date: ~ 150 with it

/// Reads one keep-alive "ok\n" answer (Content-Length: 3).
fn read_ok(c: &mut TcpStream) -> String {
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    while !got.ends_with(b"\r\n\r\nok\n") {
        let n = c.read(&mut buf).unwrap();
        assert!(n > 0, "closed after {:?}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    let _ = OK_ANSWER_LEN;
    String::from_utf8_lossy(&got).to_string()
}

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

#[test]
fn panic_becomes_500_and_server_keeps_serving() {
    let sink = Sink(Arc::new(Mutex::new(Vec::new())));
    enroll::gocompat::log::set_output(Some(Box::new(sink.clone())));
    let addr = start(false, ServeOpts::go());
    let got = roundtrip(&addr, b"GET /panic HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(
        got,
        "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 15\r\n\r\ninternal error\n"
    );
    // The server keeps serving, on new connections and many times.
    for _ in 0..3 {
        assert!(roundtrip(&addr, b"GET /panic HTTP/1.1\r\nHost: x\r\n\r\n")
            .starts_with("HTTP/1.1 500 "));
        let ok = roundtrip(
            &addr,
            b"GET /ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        );
        assert!(ok.ends_with("\r\n\r\nok\n"), "{ok}");
    }
    enroll::gocompat::log::set_output(None);
    let log = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    let line = regex_line(&log, "ERROR: request handler panicked (GET /panic)");
    assert_eq!(line, 4, "{log}");
    assert!(!log.contains("secret-in-panic-message"), "{log}");
}

/// How many log lines are `<Go date> <msg>`.
fn regex_line(log: &str, msg: &str) -> usize {
    log.lines()
        .filter(|l| {
            l.len() == 20 + msg.len()
                && l.as_bytes()[4] == b'/'
                && l.as_bytes()[7] == b'/'
                && l.as_bytes()[10] == b' '
                && l.as_bytes()[19] == b' '
                && l.ends_with(msg)
        })
        .count()
}

#[test]
fn read_header_timeout_10s() {
    assert_eq!(
        ServeOpts::go().read_header_timeout(),
        Duration::from_secs(10)
    );
    // Scaled by 10: 1 s. A head that never ends is dropped (Go: a
    // timeout read error, no answer) at the timeout, counted from the
    // connection's start. The upper bound stays under both the unscaled
    // 10 s and the scaled idle timeout (6 s); a 100 ms window (scale 100)
    // was missed by 2 s on a loaded machine (rc101 report).
    let addr = start(false, ServeOpts::go().with_time_scale(10));
    let mut c = TcpStream::connect(&addr).unwrap();
    c.write_all(b"GET /ok HTTP/1.1\r\nHost: x\r\n").unwrap();
    let t = closes_within(&mut c, Duration::from_secs(8)).expect("never closed");
    assert!(
        t >= Duration::from_millis(800) && t < Duration::from_secs(5),
        "{t:?}"
    );
    // Nothing sent at all: the same.
    let mut c = TcpStream::connect(&addr).unwrap();
    let t = closes_within(&mut c, Duration::from_secs(8)).expect("never closed");
    assert!(
        t >= Duration::from_millis(800) && t < Duration::from_secs(5),
        "{t:?}"
    );
    // A head that ends in time is served.
    let mut c = TcpStream::connect(&addr).unwrap();
    c.write_all(GET_OK).unwrap();
    assert!(read_ok(&mut c).contains("200 OK"));
}

#[test]
fn idle_keepalive_60s() {
    assert_eq!(ServeOpts::go().idle_timeout(), Duration::from_secs(60));
    // Scaled by 10: idle 6 s, ReadHeaderTimeout 1 s. An idle keep-alive
    // connection outlives the header timeout (Go waits for the next
    // request's first bytes before starting it) and closes at the idle
    // timeout. Scale 100's 100 ms / 600 ms windows were missed on a loaded
    // machine (a reset connection; rc101 report).
    let addr = start(false, ServeOpts::go().with_time_scale(10));
    let mut c = TcpStream::connect(&addr).unwrap();
    c.write_all(GET_OK).unwrap();
    read_ok(&mut c);
    let t = closes_within(&mut c, Duration::from_secs(35)).expect("never closed");
    assert!(
        t >= Duration::from_millis(4500) && t < Duration::from_secs(30),
        "{t:?}"
    );
    // A second request inside the idle window is served.
    let mut c = TcpStream::connect(&addr).unwrap();
    c.write_all(GET_OK).unwrap();
    read_ok(&mut c);
    std::thread::sleep(Duration::from_millis(2500));
    c.write_all(GET_OK).unwrap();
    read_ok(&mut c);
}

#[test]
fn connection_cap_1024() {
    assert_eq!(ServeOpts::go().max_conns(), 1024);
    // Cap 2: a third connection is accepted by the kernel but not served
    // until one of the two closes.
    let addr = start(false, ServeOpts::go().with_cap(2));
    let mut a = TcpStream::connect(&addr).unwrap();
    a.write_all(GET_OK).unwrap();
    read_ok(&mut a);
    let mut b = TcpStream::connect(&addr).unwrap();
    b.write_all(GET_OK).unwrap();
    read_ok(&mut b);
    let mut c = TcpStream::connect(&addr).unwrap();
    c.write_all(GET_OK).unwrap();
    c.set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    let mut buf = [0u8; 64];
    assert!(
        c.read(&mut buf).is_err(),
        "third connection served over the cap"
    );
    drop(a);
    assert!(read_ok(&mut c).contains("200 OK"));
    // The fourth waits for b or c.
    let mut d = TcpStream::connect(&addr).unwrap();
    d.write_all(GET_OK).unwrap();
    d.set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    assert!(
        d.read(&mut buf).is_err(),
        "fourth connection served over the cap"
    );
    drop(b);
    assert!(read_ok(&mut d).contains("200 OK"));
}

/// main.go:583: CrossOriginProtection wraps the public mux, so a
/// cross-origin POST to a GET-only path is 403, never the mux's 405.
#[test]
fn cop_runs_before_the_mux() {
    let public = start(true, ServeOpts::go());
    let got = roundtrip(
        &public,
        b"POST /healthz HTTP/1.1\r\nHost: x\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(got.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{got}");
    assert!(
        got.ends_with("cross-origin request detected from Sec-Fetch-Site header\n"),
        "{got}"
    );
    let got = roundtrip(
        &public,
        b"POST /healthz HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(
        got.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
        "{got}"
    );
    // Not on the other listeners.
    let api = start(false, ServeOpts::go());
    let got = roundtrip(
        &api,
        b"POST /echo HTTP/1.1\r\nHost: x\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
    );
    assert!(got.ends_with("\r\n\r\nhi"), "{got}");
}

#[test]
fn bind_errors_are_go_texts() {
    let rt = runtime();
    let l = rt.block_on(async { bind("127.0.0.1:0") }).unwrap();
    let port = l.local_addr().unwrap().port();
    let e = rt
        .block_on(async { bind(&format!("127.0.0.1:{port}")) })
        .err()
        .unwrap();
    // gocompat's errno texts are Linux's (the image's OS).
    if cfg!(target_os = "linux") {
        assert_eq!(
            e,
            format!("listen tcp 127.0.0.1:{port}: bind: address already in use")
        );
    } else {
        assert!(
            e.starts_with(&format!("listen tcp 127.0.0.1:{port}: bind: ")),
            "{e}"
        );
    }
    let e = rt.block_on(async { bind("127.0.0.1") }).err().unwrap();
    assert_eq!(e, "listen tcp: address 127.0.0.1: missing port in address");
    let e = rt
        .block_on(async { bind("127.0.0.1:99999") })
        .err()
        .unwrap();
    assert_eq!(e, "listen tcp: address 99999: invalid port");
    // Names are refused, never resolved.
    assert!(rt.block_on(async { bind("localhost:0") }).is_err());
}

/// A panic while a guarded panic unwinds (fix round 1, M4) aborts the
/// process: the hook's one fixed line names the route, never either
/// message. Run in a child copy of this test binary.
#[test]
fn panic_while_unwinding_aborts_with_a_fixed_line() {
    if std::env::var_os("ENROLL_SHELL_ABORT_CHILD").is_some() {
        let addr = start(false, ServeOpts::go());
        roundtrip(&addr, b"GET /double HTTP/1.1\r\nHost: x\r\n\r\n");
        // Not reached: the process aborts first.
        std::thread::sleep(Duration::from_secs(10));
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "panic_while_unwinding_aborts_with_a_fixed_line",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("ENROLL_SHELL_ABORT_CHILD", "1")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    // "2006/01/02 15:04:05 " then the fixed text, exactly once.
    const TEXT: &str =
        "ERROR: request handler panicked while unwinding a panic (GET /double): aborting";
    let hits: Vec<&str> = err
        .lines()
        .filter(|l| l.contains("while unwinding"))
        .collect();
    assert_eq!(hits.len(), 1, "{err}");
    let (ts, text) = hits[0].split_at(20);
    assert_eq!(text, TEXT, "{err}");
    assert!(
        ts.bytes().enumerate().all(|(i, c)| match i {
            4 | 7 => c == b'/',
            10 | 19 => c == b' ',
            13 | 16 => c == b':',
            _ => c.is_ascii_digit(),
        }),
        "{err}"
    );
    assert!(!err.contains("secret-in"), "{err}");
}
