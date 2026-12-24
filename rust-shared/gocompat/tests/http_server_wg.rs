//! gocompat::http::server as wg configures it (G-W1, G-W2), pinned by Go
//! 1.27's server (wg/gocompat_http_oracle_test.go, vectors/
//! http_server_wg.json): the link server (ReadHeaderTimeout 10 s,
//! MaxHeaderBytes 16 KiB, ErrorLog discarding), the status port (5 / 10 /
//! 30 s, 16 KiB, no keep-alive, 4 connections each clamped to 30 s; and a
//! 1.5 s clamp), people :80 (10 s header, 30 s idle; served through
//! `serve_conn`, as on a tunnel stream). The same probe handler as the Go
//! oracle's answers every case on a fresh server; the client replays the
//! steps and the bytes read (Date by shape), how the connection ended,
//! when it ended and whether a log line named the client must be Go's.
//!
//! When it ended: Go's vector holds whole seconds (`secs`, the floor of
//! Go's elapsed time). Rust's elapsed time, on the monotonic clock, must be
//! at least `secs` (a timeout that fires early fails: the server's timer
//! starts after the client's clock) and under `secs + 1 + LATE_SLACK` (one
//! that fires late by more than the slack, or never, fails; never also
//! ends "open"). The slack absorbs a loaded host's scheduling delay, which
//! made the rounded seconds come out one high (11 for Go's 10).
//!
//! Plus: a hijack hands over the bytes the server read past the request;
//! keep-alive off answers one request and closes; 16 KiB of headers plus
//! Go's 4096 bytes of slack is the limit.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{load_obj, unhex, Mismatches};
use gocompat::http::server::{
    self, Body, Config, Ctx, ErrorLog, Handler, HandlerFuture, Hijacked, Reply, Request,
    ServerOptions,
};
use gocompat::http::{Answer, Header};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
    })
}

/// The hijack callback of the probe: Go's `conn.Write(200 line)` then
/// `io.Copy(conn, brw.Reader)` (the buffered bytes, then the socket) and
/// `conn.Close()`.
fn echo_hijack(h: Hijacked) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async move {
        let Hijacked {
            mut stream,
            buffered,
        } = h;
        if stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        if !buffered.is_empty() && stream.write_all(&buffered).await.is_err() {
            return;
        }
        let mut buf = vec![0u8; 32 << 10];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = stream.shutdown().await;
    })
}

/// wg/gocompat_http_oracle_test.go probeWG.
struct Probe;

impl Handler for Probe {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            if req.method == b"CONNECT" && req.host == b"hijack.test:1" {
                body.hijack(Box::new(echo_hijack));
                return Reply::default();
            }
            if req.method == b"CONNECT" {
                let mut h = Header::new();
                h.set(b"Connection", b"close");
                return gocompat::http::error(h, b"Forbidden", 403).into();
            }
            if req.request_uri == b"/panic" {
                panic!("probe panic");
            }
            let (data, err) = server::read_all(body).await;
            let mut header = Header::new();
            header.set(b"Content-Type", b"text/plain");
            let line = format!(
                "m {} u {} h {} cl {} body {} {} err {}\n",
                hex::encode(&req.method),
                hex::encode(&req.request_uri),
                hex::encode(&req.host),
                req.content_length,
                data.len(),
                hex::encode(&data[..]),
                u8::from(err.is_some()),
            );
            Answer {
                status: 0,
                header,
                body: gocompat::http::Body::Plain(line.into_bytes()),
            }
            .into()
        })
    }
}

/// Each wg server's settings (see the oracle's file comment).
fn options(server: &str) -> ServerOptions {
    match server {
        "link" => ServerOptions {
            config: Config {
                read_header_timeout: Some(Duration::from_secs(10)),
                ..Config::default()
            },
            max_header_bytes: Some(16 << 10),
            error_log: ErrorLog::Discard,
            ..ServerOptions::default()
        },
        "status" | "status_short" => ServerOptions {
            config: Config {
                read_header_timeout: Some(Duration::from_secs(5)),
                max_conns: Some(4),
                ..Config::default()
            },
            read_timeout: Some(Duration::from_secs(10)),
            write_timeout: Some(Duration::from_secs(30)),
            max_header_bytes: Some(16 << 10),
            disable_keep_alives: true,
            per_conn_deadline: Some(if server == "status" {
                Duration::from_secs(30)
            } else {
                Duration::from_millis(1500)
            }),
            ..ServerOptions::default()
        },
        "people80" => ServerOptions {
            config: Config {
                read_header_timeout: Some(Duration::from_secs(10)),
                idle_timeout: Some(Duration::from_secs(30)),
                ..Config::default()
            },
            ..ServerOptions::default()
        },
        s => panic!("unknown server {s}"),
    }
}

/// Starts the named server with `h` on a fresh loopback listener; people
/// :80 goes through `serve_conn` (an accept loop of its own).
fn start(server: &str, h: Arc<dyn Handler>) -> String {
    let rt = runtime();
    let l = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let opts = options(server);
    if server == "people80" {
        rt.spawn(async move {
            loop {
                let Ok((s, remote)) = l.accept().await else {
                    return;
                };
                let local = s.local_addr().unwrap();
                let h = h.clone();
                let opts = opts.clone();
                tokio::spawn(async move {
                    server::serve_conn(s, remote, local, h, &opts, Ctx::new()).await;
                });
            }
        });
    } else {
        rt.spawn(async move {
            let _ = server::serve(l, h, opts).await;
        });
    }
    addr
}

struct Step {
    delay: u64,
    data: Vec<u8>,
    shut: bool,
}

fn date_normalize(out: &[u8]) -> Vec<u8> {
    let re = regex::bytes::Regex::new(
        r"Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-3][0-9] (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} [0-2][0-9]:[0-5][0-9]:[0-6][0-9] GMT\r\n",
    )
    .unwrap();
    re.replace_all(out, &b"Date: *\r\n"[..]).into_owned()
}

/// How much later than Go's whole-second window a connection may end.
const LATE_SLACK: Duration = Duration::from_secs(1);

/// The oracle's wgHTTPRun: (out, end, the elapsed time unless the
/// connection stayed open, the client's address).
fn run_client(
    addr: &str,
    steps: Vec<Step>,
    wait: u64,
) -> (Vec<u8>, String, Option<Duration>, String) {
    let start = Instant::now();
    let c = TcpStream::connect(addr).unwrap();
    let local = c.local_addr().unwrap().to_string();
    let total: u64 = steps.iter().map(|s| s.delay).sum();
    let deadline = start + Duration::from_millis(total + wait);
    let mut w = c.try_clone().unwrap();
    std::thread::spawn(move || {
        for s in steps {
            std::thread::sleep(Duration::from_millis(s.delay));
            if !s.data.is_empty() && w.write_all(&s.data).is_err() {
                return;
            }
            if s.shut {
                let _ = w.shutdown(Shutdown::Write);
            }
        }
    });
    let mut r = c;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 32 << 10];
    let end = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break "open";
        }
        // macOS refuses SO_RCVTIMEO on a connection the peer already
        // closed (EINVAL); the read then ends at once anyway.
        let _ = r.set_read_timeout(Some(left));
        match r.read(&mut buf) {
            Ok(0) => break "eof",
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break "reset",
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break "open"
            }
            Err(e) => panic!("read: {e}"),
        }
    };
    let took = (end != "open").then(|| start.elapsed());
    (date_normalize(&out), end.to_string(), took, local)
}

#[derive(Clone, Default)]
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
fn http_server_wg_vectors() {
    let v = load_obj("http_server_wg.json");
    let cases = v["cases"].as_array().unwrap().clone();
    let sink = Sink::default();
    gocompat::log::set_output(Some(Box::new(sink.clone())));
    let handles: Vec<_> = cases
        .into_iter()
        .map(|c| {
            std::thread::spawn(move || {
                let server = c["server"].as_str().unwrap().to_string();
                let addr = start(&server, Arc::new(Probe));
                let steps = c["steps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| Step {
                        delay: s["delay_ms"].as_u64().unwrap(),
                        data: unhex(s["data"].as_str().unwrap()),
                        shut: s["shut"].as_bool().unwrap(),
                    })
                    .collect();
                let got = run_client(&addr, steps, c["wait_ms"].as_u64().unwrap());
                (c, got)
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    // The panic lines are written as the server recovers, before the
    // connection closes (which the client saw).
    let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
    gocompat::log::set_output(None);
    let mut m = Mismatches::default();
    for (c, (out, end, took, local)) in results {
        m.checked();
        let name = c["name"].as_str().unwrap();
        let want_out = unhex(c["out"].as_str().unwrap());
        if out != want_out {
            m.add(format!(
                "{name}: out\n  got  {:?}\n  want {:?}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&want_out)
            ));
        }
        if end != c["end"].as_str().unwrap() {
            m.add(format!("{name}: end {end}, Go {}", c["end"]));
        }
        let go = c["secs"].as_i64().unwrap();
        let ok = match (go, took) {
            (-1, None) => true,
            (s, Some(d)) if s >= 0 => {
                let from = Duration::from_secs(s as u64);
                d >= from && d < from + Duration::from_secs(1) + LATE_SLACK
            }
            _ => false,
        };
        if !ok {
            m.add(format!(
                "{name}: ended after {took:?}, Go {go} s (allowed [{go}, {} s))",
                go + 1 + LATE_SLACK.as_secs() as i64
            ));
        }
        let logged = logs.contains(&format!(" {local}:")) || logs.contains(&format!(" {local}\n"));
        if logged != c["logged"].as_bool().unwrap() {
            m.add(format!("{name}: logged {logged}, Go {}", c["logged"]));
        }
    }
    m.finish("http_server_wg");
}

/// Hands the hijack's `buffered` bytes back on a channel.
struct Grab(Mutex<Option<std::sync::mpsc::Sender<Vec<u8>>>>);

impl Handler for Grab {
    fn serve<'a, 'c: 'a>(&'a self, _req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        let tx = self.0.lock().unwrap().take();
        Box::pin(async move {
            body.hijack(Box::new(move |h: Hijacked| {
                Box::pin(async move {
                    let Hijacked {
                        mut stream,
                        buffered,
                    } = h;
                    if let Some(tx) = tx {
                        tx.send(buffered).unwrap();
                    }
                    // The rest of the client's bytes come from the stream.
                    let mut rest = Vec::new();
                    let _ = stream.read_to_end(&mut rest).await;
                    let _ = stream.write_all(&rest).await;
                    let _ = stream.shutdown().await;
                })
            }));
            Reply::default()
        })
    }
}

/// A hijack carries the bytes the server read past the CONNECT (Go's
/// `brw.Reader`), and the stream the later ones, in order; nothing of the
/// handler's Reply is written.
#[test]
fn hijack_carries_buffered_bytes() {
    let (tx, rx) = std::sync::mpsc::channel();
    let addr = start("link", Arc::new(Grab(Mutex::new(Some(tx)))));
    let mut c = TcpStream::connect(&addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"CONNECT x.test:1 HTTP/1.1\r\nHost: x.test:1\r\n\r\nPIPELINED")
        .unwrap();
    let buffered = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(buffered, b"PIPELINED");
    c.write_all(b"-AFTER").unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"-AFTER");
}

/// Keep-alive off (the status port): two pipelined requests get one
/// answer, with `Connection: close`, then the connection ends.
#[test]
fn keepalive_off_closes_after_one() {
    let addr = start("status", Arc::new(Probe));
    let mut c = TcpStream::connect(&addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n")
        .unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    let s = String::from_utf8_lossy(&out);
    assert_eq!(s.matches("HTTP/1.1 200 OK").count(), 1, "{s}");
    assert!(s.contains("\r\nConnection: close\r\n"), "{s}");
    assert!(s.contains(&format!("u {} ", hex::encode("/a"))), "{s}");
    // The same server with keep-alive on answers both.
    let addr = start("link", Arc::new(Probe));
    let mut c = TcpStream::connect(&addr).unwrap();
    c.set_read_timeout(Some(Duration::from_millis(800)))
        .unwrap();
    c.write_all(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n")
        .unwrap();
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    let s = String::from_utf8_lossy(&out);
    assert_eq!(s.matches("HTTP/1.1 200 OK").count(), 2, "{s}");
}

/// The request head may take MaxHeaderBytes (16 KiB) + 4096 bytes off the
/// wire (Go's initialReadLimitSize); one more byte is 431.
#[test]
fn max_header_bytes_16k_plus_slack() {
    let addr = start("link", Arc::new(Probe));
    let head = |n: usize| {
        let pre = "GET /p HTTP/1.1\r\nHost: x\r\nX-Pad: ";
        format!("{pre}{}\r\n\r\n", "a".repeat(n - pre.len() - 4))
    };
    for (n, want) in [(20480usize, "HTTP/1.1 200 OK"), (20481, "HTTP/1.1 431 ")] {
        let mut c = TcpStream::connect(&addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c.write_all(head(n).as_bytes()).unwrap();
        let mut buf = vec![0u8; 64];
        let k = c.read(&mut buf).unwrap();
        let s = String::from_utf8_lossy(&buf[..k]);
        assert!(s.starts_with(want), "{n}: {s}");
    }
    // Without MaxHeaderBytes the default (1 MiB) applies.
    let addr = start("people80", Arc::new(Probe));
    let mut c = TcpStream::connect(&addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    c.write_all(head(20481).as_bytes()).unwrap();
    let mut buf = vec![0u8; 64];
    let k = c.read(&mut buf).unwrap();
    assert!(buf[..k].starts_with(b"HTTP/1.1 200 OK"));
}
