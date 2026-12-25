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
//! Go's elapsed time; -1 = still open at the client's read deadline).
//! The vectors run on one current-thread runtime with tokio's paused clock
//! (`test-util`), which the server's deadlines (`tokio::time::Instant`,
//! `timeout_at`, `sleep`) and the client's step delays and read deadline
//! all read (`run_cases`): auto-advance is held off for the whole run and
//! a ticker moves the clock `TICK` at a time, after `SETTLE` of real time
//! and `QUIET_ROUNDS` scheduler rounds, so loopback I/O lands at the same
//! virtual instant. Real elapsed time (a loaded host, QEMU) only slows the
//! run down; the virtual time a connection ended at is the server's own
//! deadline (exactly, as measured: 10 s, 5 s, 1.5 s; 2 s and 10.5 s with
//! closeWriteAndWait's 500 ms), so the floor of the virtual seconds must
//! equal Go's `secs` exactly: a timeout firing early (by a tick or more),
//! late by a second or more, of the wrong kind (5 s header vs 10 s read vs
//! 1.5 s per-connection) or never (then "open") fails, with the vector,
//! the measured and expected value and the window named.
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
use std::time::Duration;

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

/// Starts the named server with `h` on a fresh loopback listener, on the
/// shared real-clock runtime.
fn start(server: &str, h: Arc<dyn Handler>) -> String {
    runtime().block_on(listen(server, h))
}

/// Starts the named server with `h` on a fresh loopback listener, on the
/// current runtime; people :80 goes through `serve_conn` (an accept loop
/// of its own).
async fn listen(server: &str, h: Arc<dyn Handler>) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let opts = options(server);
    if server == "people80" {
        tokio::spawn(async move {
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
        tokio::spawn(async move {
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

/// How far one tick moves the paused test clock: the resolution of every
/// time measured here (a deadline 10 ms early on a whole second fails, one
/// 1 ms early rounds up to the tick). Every step delay and deadline in the
/// vector is a multiple of 10 ms, so each lands exactly on a tick; the
/// nearest window edge is 400 ms past any deadline. The clock doesn't jump
/// to the next timer (tokio's auto-advance) because, under load, Linux may
/// hand loopback delivery to ksoftirqd: an idle-looking runtime can still
/// have bytes in flight.
const TICK: Duration = Duration::from_millis(10);
/// The real time between ticks: lets a loopback write reach its reader
/// (synchronous on Linux, maybe not on macOS) before the clock moves on.
/// A slower host only makes the run take longer.
const SETTLE: Duration = Duration::from_millis(1);
/// Scheduler rounds before each tick: a `yield_now` on the current-thread
/// runtime resumes only after every task queued before it ran and the I/O
/// driver was polled, so each round carries every pending exchange one I/O
/// hop further. Counted, not timed: load slows them down, never skips them.
const QUIET_ROUNDS: usize = 32;

/// Every vector on one current-thread runtime with the paused clock: the
/// servers (a fresh listener each) and the clients all run on it, so each
/// server's deadlines and its client's delays and read deadline are on the
/// same virtual clock. Auto-advance (which would jump to the next timer
/// whenever the runtime looks idle, also while loopback I/O is in flight)
/// is held off by the pacer, a blocking task for the whole run; the clock
/// moves only by the ticker's `advance(TICK)`, once per pacer beat and
/// after `QUIET_ROUNDS` rounds. One runtime and one pacer thread for all
/// cases: per-case runtimes ticking in parallel cost about 15 s of CPU
/// under amd64 emulation and starved the real-clock tests beside them.
fn run_cases(cases: Vec<(String, Vec<Step>, u64)>) -> Vec<Ran> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let beat = Arc::new(tokio::sync::Notify::new());
        // A running spawn_blocking task inhibits auto-advance.
        let pacer = tokio::task::spawn_blocking({
            let (stop, beat) = (stop.clone(), beat.clone());
            move || {
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    std::thread::sleep(SETTLE);
                    beat.notify_one();
                }
            }
        });
        let ticker = tokio::spawn(async move {
            loop {
                beat.notified().await;
                for _ in 0..QUIET_ROUNDS {
                    tokio::task::yield_now().await;
                }
                tokio::time::advance(TICK).await;
            }
        });
        let runs: Vec<_> = cases
            .into_iter()
            .map(|(server, steps, wait)| {
                tokio::spawn(async move {
                    let addr = listen(&server, Arc::new(Probe)).await;
                    run_client(&addr, steps, wait).await
                })
            })
            .collect();
        let mut ran = Vec::new();
        for r in runs {
            ran.push(r.await.unwrap());
        }
        ticker.abort();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        pacer.await.unwrap();
        ran
    })
}

/// What one case's client saw: out, end, the elapsed test-clock time
/// unless the connection stayed open, the client's address.
type Ran = (Vec<u8>, String, Option<Duration>, String);

async fn write_all(s: &tokio::net::TcpStream, mut b: &[u8]) -> std::io::Result<()> {
    while !b.is_empty() {
        s.writable().await?;
        match s.try_write(b) {
            Ok(n) => b = &b[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// The oracle's wgHTTPRun on the test clock: the steps from their own
/// task (the delays on the test clock), the reads until EOF / reset or the
/// read deadline (start + the steps' delays + wait).
async fn run_client(addr: &str, steps: Vec<Step>, wait: u64) -> Ran {
    let start = tokio::time::Instant::now();
    // Bound before the connect (port 0, no SO_REUSEADDR): a port no other
    // socket holds, so the client's address names this one connection in
    // the shared log ("logged"). A bare connect() only keeps the 4-tuple
    // unique: two clients of different servers can share a local port (seen
    // on Linux, 1 run in 102: another case's panic line read as logged).
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let c = Arc::new(sock.connect(addr.parse().unwrap()).await.unwrap());
    let local = c.local_addr().unwrap().to_string();
    let total: u64 = steps.iter().map(|s| s.delay).sum();
    let deadline = start + Duration::from_millis(total + wait);
    let w = c.clone();
    let writer = tokio::spawn(async move {
        for s in steps {
            tokio::time::sleep(Duration::from_millis(s.delay)).await;
            if !s.data.is_empty() && write_all(&w, &s.data).await.is_err() {
                return;
            }
            if s.shut {
                let _ = socket2::SockRef::from(&*w).shutdown(Shutdown::Write);
            }
        }
    });
    let mut out = Vec::new();
    let mut buf = vec![0u8; 32 << 10];
    let end = loop {
        match tokio::time::timeout_at(deadline, c.readable()).await {
            Err(_) => break "open",
            Ok(Err(e)) => panic!("readable: {e}"),
            Ok(Ok(())) => {}
        }
        match c.try_read(&mut buf) {
            Ok(0) => break "eof",
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break "reset",
            Err(e) => panic!("read: {e}"),
        }
    };
    let took = (end != "open").then(|| start.elapsed());
    writer.abort();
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
    let inputs = cases
        .iter()
        .map(|c| {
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
            (
                c["server"].as_str().unwrap().to_string(),
                steps,
                c["wait_ms"].as_u64().unwrap(),
            )
        })
        .collect();
    let results: Vec<_> = cases.into_iter().zip(run_cases(inputs)).collect();
    // The panic lines are written as the server recovers, before the
    // connection closes (which the client saw).
    let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
    gocompat::log::set_output(None);
    // "logged" below finds a client by its address: each must be unique.
    let mut seen = std::collections::HashSet::new();
    for (c, (_, _, _, local)) in &results {
        assert!(
            seen.insert(local.clone()),
            "{}: client address {local} shared with another case",
            c["name"]
        );
    }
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
        // When it ended, on the test clock: the floor of its seconds is
        // Go's `secs`, i.e. it ended within [secs, secs + 1) s; -1 = Go's
        // connection was still open at the read deadline.
        let go = c["secs"].as_i64().unwrap();
        let ok = match (go, took) {
            (-1, None) => true,
            (s, Some(d)) => s >= 0 && d.as_secs() == s as u64,
            _ => false,
        };
        if !ok {
            let read_deadline_ms = c["steps"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["delay_ms"].as_u64().unwrap())
                .sum::<u64>()
                + c["wait_ms"].as_u64().unwrap();
            let got = match took {
                Some(d) => format!("ended ({end}) after {d:?}"),
                None => format!("still open at the {read_deadline_ms} ms read deadline"),
            };
            let want = if go < 0 {
                format!("still open at the {read_deadline_ms} ms read deadline (secs -1)")
            } else {
                format!("ended within [{go} s, {} s) (secs {go})", go + 1)
            };
            m.add(format!(
                "{name}: timing on the test clock: {got}; Go: {want}"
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
