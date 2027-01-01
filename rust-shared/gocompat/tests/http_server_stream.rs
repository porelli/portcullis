//! gocompat::http::server's streaming side (mcp-gate Task 5): Body::writer
//! (`Write`, `Flush`, `ResponseController.SetReadDeadline`),
//! Body::read_timed_out, Request::client_gone (`Context().Done()`) and the
//! E6 connection cap, pinned by Go 1.27's server as the gate builds it
//! (mcp-gate/oracle_httpstream_test.go, vectors/http_server_stream.json.gz).
//!
//! The same scripted handler as the Go oracle's answers every case on a
//! fresh server with the gate's settings (main: newServer; log:
//! newLogServer on newBoundedListener); the client replays the steps, the
//! slow reads and the snapshots. Compared: the bytes read (Date by shape),
//! how the read ended, the byte counts at the snapshots and the handler's
//! events. Everything runs on one current-thread runtime with tokio's
//! paused clock, paced as tests/http_server_wg.rs paces it (a tick of 10
//! ms after a millisecond of real time and 32 scheduler rounds): every
//! delay, deadline and snapshot in the vector is a multiple of 10 ms and
//! at least 200 ms from what decides it in Go.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{load_obj_gz, unhex, Mismatches};
use gocompat::http::server::{
    self, Body, Config, Handler, HandlerFuture, Limit, Reply, Request, ResponseWriter,
    ServerOptions, WriteError,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

/// The handler's record (the oracle's ssRec).
#[derive(Default)]
struct Rec {
    events: Mutex<Vec<String>>,
    active: AtomicUsize,
}

impl Rec {
    fn add(&self, e: String) {
        self.events.lock().unwrap().push(e);
    }
}

struct Active(Arc<Rec>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The oracle's ssHandler: the ops, in order, for every request.
struct Ops {
    ops: Vec<String>,
    rec: Arc<Rec>,
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| b'a' + (i % 26) as u8).collect()
}

fn write_class(r: Result<usize, WriteError>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(WriteError::BodyNotAllowed) => "notallowed",
        Err(WriteError::ContentLength) => "contentlength",
        Err(_) => "conn",
    }
}

/// Go `http.Error(w, text, code)` on the writer.
async fn http_error(w: &mut ResponseWriter<'_>, text: &str, code: u16) {
    let h = w.header();
    h.del(b"Content-Length");
    h.set(b"Content-Type", b"text/plain; charset=utf-8");
    h.set(b"X-Content-Type-Options", b"nosniff");
    w.write_header(code).await;
    let _ = w.write(format!("{text}\n").as_bytes()).await;
}

fn ms(s: &str) -> u64 {
    s.parse().unwrap()
}

impl Handler for Ops {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.rec.active.fetch_add(1, Ordering::SeqCst);
            let _active = Active(self.rec.clone());
            let rec = &self.rec;
            for op in &self.ops {
                let f: Vec<&str> = op.splitn(3, ' ').collect();
                let arg = |i: usize| f.get(i).copied().unwrap_or("");
                match f[0] {
                    "set" => body
                        .writer()
                        .header()
                        .set(arg(1).as_bytes(), arg(2).as_bytes()),
                    "add" => body
                        .writer()
                        .header()
                        .add(arg(1).as_bytes(), arg(2).as_bytes()),
                    "del" => body.writer().header().del(arg(1).as_bytes()),
                    "wh" => body.writer().write_header(ms(arg(1)) as u16).await,
                    "w" => {
                        let n = ms(arg(1)) as usize;
                        let r = body.writer().write(&pattern(n)).await;
                        rec.add(format!("w {n} {}", write_class(r)));
                    }
                    "wloop" => {
                        let p = pattern(ms(arg(1)) as usize);
                        let mut class = "ok";
                        for _ in 0..ms(arg(2)) {
                            if let Err(e) = body.writer().write(&p).await {
                                class = write_class(Err(e));
                                break;
                            }
                        }
                        rec.add(format!("wloop {class}"));
                    }
                    "wtext" => {
                        let text = op.strip_prefix("wtext ").unwrap();
                        let r = body.writer().write(text.as_bytes()).await;
                        rec.add(format!("w {} {}", text.len(), write_class(r)));
                    }
                    "flush" => {
                        let _ = body.writer().flush().await;
                    }
                    "rd" => {
                        let d = ms(arg(1));
                        let t = (d > 0).then(|| Instant::now() + Duration::from_millis(d));
                        body.writer().set_read_deadline(t);
                    }
                    "read" => {
                        let (data, err) = server::read_all(&mut *body).await;
                        let class = match err {
                            None => "nil",
                            Some(_) if body.read_timed_out() => "timeout",
                            Some(_) => "err",
                        };
                        rec.add(format!("read {} {class}", data.len()));
                    }
                    "readgate" => {
                        // main.go newHandler, with the gate's default 8 MiB cap.
                        const MAX: u64 = 8 << 20;
                        let d = Duration::from_millis(ms(arg(1)));
                        body.writer().set_read_deadline(Some(Instant::now() + d));
                        let (data, err) =
                            server::read_all(&mut Limit::new(&mut *body, MAX + 1)).await;
                        let timeout = err.is_some() && body.read_timed_out();
                        let class = match (&err, timeout) {
                            (None, _) => "nil",
                            (Some(_), true) => "timeout",
                            (Some(_), false) => "err",
                        };
                        rec.add(format!("readgate {} {class}", data.len()));
                        if err.is_some() {
                            let mut w = body.writer();
                            if timeout {
                                http_error(&mut w, "request body too slow", 408).await;
                            } else {
                                http_error(&mut w, "cannot read the request", 400).await;
                            }
                            return Reply::default();
                        }
                    }
                    "done" => {
                        let timer = tokio::time::sleep(Duration::from_millis(ms(arg(1))));
                        tokio::select! {
                            biased;
                            () = req.client_gone() => rec.add("done".into()),
                            () = timer => rec.add("timer".into()),
                        }
                    }
                    "pause" => tokio::time::sleep(Duration::from_millis(ms(arg(1)))).await,
                    "error" => {
                        let mut w = body.writer();
                        http_error(&mut w, arg(2), ms(arg(1)) as u16).await;
                    }
                    other => panic!("unknown op {other}"),
                }
            }
            Reply::default()
        })
    }
}

/// The gate's servers (the oracle's newServer / newLogServer).
fn options(server: &str, max_conns: Option<usize>) -> ServerOptions {
    match server {
        // E6: 8192 on the main listener (Go has no cap; below it, Go's).
        "main" => ServerOptions {
            config: Config {
                read_header_timeout: Some(Duration::from_secs(10)),
                idle_timeout: Some(Duration::from_secs(120)),
                max_conns,
            },
            read_timeout: Some(Duration::from_secs(60)),
            max_header_bytes: Some(64 << 10),
            ..ServerOptions::default()
        },
        "log" => ServerOptions {
            config: Config {
                read_header_timeout: Some(Duration::from_secs(10)),
                max_conns: Some(4),
                ..Config::default()
            },
            read_timeout: Some(Duration::from_secs(10)),
            write_timeout: Some(Duration::from_secs(30)),
            max_header_bytes: Some(16 << 10),
            disable_keep_alives: true,
            per_conn_deadline: Some(Duration::from_secs(30)),
            ..ServerOptions::default()
        },
        s => panic!("unknown server {s}"),
    }
}

async fn listen(opts: ServerOptions, h: Arc<dyn Handler>) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let _ = server::serve(l, h, opts).await;
    });
    addr
}

const TICK: Duration = Duration::from_millis(10);
const SETTLE: Duration = Duration::from_millis(1);
const QUIET_ROUNDS: usize = 32;

/// Runs `f` on a current-thread runtime with the paused clock, which only
/// moves a `TICK` at a time after `SETTLE` of real time and
/// `QUIET_ROUNDS` scheduler rounds (see tests/http_server_wg.rs
/// run_cases: loopback I/O lands at the same virtual instant).
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn paced<F: Future>(f: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        let stop = Arc::new(AtomicBool::new(false));
        // A failing assertion in `f` unwinds through here: the pacer must
        // stop then too, or the runtime's drop waits for it forever.
        let _stop_on_unwind = StopOnDrop(stop.clone());
        let beat = Arc::new(tokio::sync::Notify::new());
        // A running spawn_blocking task inhibits auto-advance.
        let pacer = tokio::task::spawn_blocking({
            let (stop, beat) = (stop.clone(), beat.clone());
            move || {
                while !stop.load(Ordering::SeqCst) {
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
        let out = f.await;
        ticker.abort();
        stop.store(true, Ordering::SeqCst);
        pacer.await.unwrap();
        out
    })
}

#[derive(Clone)]
struct Step {
    delay: u64,
    data: Vec<u8>,
    shut: bool,
    close: bool,
}

#[derive(Clone)]
struct Case {
    server: String,
    steps: Vec<Step>,
    ops: Vec<String>,
    snaps: Vec<u64>,
    wait: u64,
    chunk: usize,
    delay: u64,
    /// The client's first read, ms after the start (0 = at once).
    read_start: u64,
    /// Only the first N bytes read are compared, and the snapshot counts
    /// capped at N (0 = all).
    out_head: usize,
}

#[derive(Debug)]
struct Ran {
    out: Vec<u8>,
    end: String,
    snap_lens: Vec<usize>,
    /// Whether the client's read had ended (EOF, an error, its deadline)
    /// at each snapshot.
    snap_ends: Vec<bool>,
    events: Vec<String>,
}

fn date_normalize(out: &[u8]) -> Vec<u8> {
    let re = regex::bytes::Regex::new(
        r"Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-3][0-9] (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} [0-2][0-9]:[0-5][0-9]:[0-6][0-9] GMT\r\n",
    )
    .unwrap();
    re.replace_all(out, &b"Date: *\r\n"[..]).into_owned()
}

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

/// The oracle's ssRun on the test clock.
async fn run_case(c: Case) -> Ran {
    let rec = Arc::new(Rec::default());
    let h = Arc::new(Ops {
        ops: c.ops.clone(),
        rec: rec.clone(),
    });
    let addr = listen(options(&c.server, Some(8192)), h).await;
    let stream = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let conn = Arc::new(stream);
    let start = Instant::now();
    let total: u64 = c.steps.iter().map(|s| s.delay).sum();
    let deadline = start + Duration::from_millis(total + c.wait);
    let closed = Arc::new(tokio::sync::Notify::new());
    let out = Arc::new(Mutex::new(Vec::new()));
    let writer = tokio::spawn({
        let (w, closed, steps) = (conn.clone(), closed.clone(), c.steps.clone());
        async move {
            for s in steps {
                tokio::time::sleep(Duration::from_millis(s.delay)).await;
                if !s.data.is_empty() {
                    let _ = write_all(&w, &s.data).await;
                }
                if s.shut {
                    let _ = socket2::SockRef::from(&*w).shutdown(std::net::Shutdown::Write);
                }
                if s.close {
                    closed.notify_one();
                    return;
                }
            }
        }
    });
    let ended = Arc::new(AtomicBool::new(false));
    let snaps = tokio::spawn({
        let (out, list, ended, head) = (out.clone(), c.snaps.clone(), ended.clone(), c.out_head);
        async move {
            let (mut lens, mut ends) = (Vec::new(), Vec::new());
            for ms in list {
                tokio::time::sleep_until(start + Duration::from_millis(ms)).await;
                let n = out.lock().unwrap().len();
                lens.push(if head > 0 { n.min(head) } else { n });
                ends.push(ended.load(Ordering::SeqCst));
            }
            (lens, ends)
        }
    });
    let size = if c.chunk == 0 { 32 << 10 } else { c.chunk };
    let mut buf = vec![0u8; size];
    if c.read_start > 0 {
        tokio::time::sleep_until(start + Duration::from_millis(c.read_start)).await;
    }
    let end = loop {
        tokio::select! {
            biased;
            () = closed.notified() => break "closed",
            r = tokio::time::timeout_at(deadline, conn.readable()) => match r {
                Err(_) => break "open",
                Ok(Err(e)) => panic!("readable: {e}"),
                Ok(Ok(())) => {}
            },
        }
        match conn.try_read(&mut buf) {
            Ok(0) => break "eof",
            Ok(n) => {
                out.lock().unwrap().extend_from_slice(&buf[..n]);
                if c.delay > 0 {
                    tokio::time::sleep(Duration::from_millis(c.delay)).await;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break "reset",
            Err(e) => panic!("read: {e}"),
        }
    };
    ended.store(true, Ordering::SeqCst);
    // The client's conn.Close(): every handle dropped.
    writer.abort();
    let _ = writer.await;
    drop(conn);
    let (snap_lens, snap_ends) = snaps.await.unwrap();
    for _ in 0..2000 {
        if rec.active.load(Ordering::SeqCst) == 0 {
            break;
        }
        tokio::time::sleep(TICK).await;
    }
    assert_eq!(
        rec.active.load(Ordering::SeqCst),
        0,
        "a handler is still running"
    );
    let events = rec.events.lock().unwrap().clone();
    let mut out = date_normalize(&out.lock().unwrap());
    if c.out_head > 0 {
        out.truncate(c.out_head);
    }
    Ran {
        out,
        end: end.to_string(),
        snap_lens,
        snap_ends,
        events,
    }
}

/// Every case side by side on one paced runtime (as the oracle runs them).
fn run_cases(cases: Vec<Case>) -> Vec<Ran> {
    paced(async {
        let runs: Vec<_> = cases
            .into_iter()
            .map(|c| tokio::spawn(run_case(c)))
            .collect();
        let mut ran = Vec::new();
        for r in runs {
            ran.push(r.await.unwrap());
        }
        ran
    })
}

fn case_of(v: &serde_json::Value) -> Case {
    let u = |k: &str| v[k].as_u64().unwrap();
    Case {
        server: v["server"].as_str().unwrap().to_string(),
        steps: v["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| Step {
                delay: s["delay_ms"].as_u64().unwrap(),
                data: unhex(s["data"].as_str().unwrap()),
                shut: s["shut"].as_bool().unwrap(),
                close: s["close"].as_bool().unwrap(),
            })
            .collect(),
        ops: v["ops"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o.as_str().unwrap().to_string())
            .collect(),
        // Go's nil slice: null.
        snaps: v["snaps"]
            .as_array()
            .map(|a| a.iter().map(|s| s.as_u64().unwrap()).collect())
            .unwrap_or_default(),
        wait: u("wait_ms"),
        chunk: u("read_chunk") as usize,
        delay: u("read_delay_ms"),
        read_start: u("read_start_ms"),
        out_head: u("out_head") as usize,
    }
}

fn show(b: &[u8]) -> String {
    if b.len() > 700 {
        format!(
            "{}…<{} bytes>…{}",
            String::from_utf8_lossy(&b[..400]),
            b.len(),
            String::from_utf8_lossy(&b[b.len() - 200..])
        )
    } else {
        String::from_utf8_lossy(b).into_owned()
    }
}

#[test]
fn http_server_stream_vectors() {
    let v = load_obj_gz("http_server_stream.json.gz");
    let cases = v["cases"].as_array().unwrap().clone();
    let results = run_cases(cases.iter().map(case_of).collect());
    let mut m = Mismatches::default();
    for (c, r) in cases.iter().zip(results) {
        m.checked();
        let name = c["name"].as_str().unwrap();
        let want_out = unhex(c["out"].as_str().unwrap());
        if r.out != want_out {
            m.add(format!(
                "{name}: out\n  got  {:?}\n  want {:?}",
                show(&r.out),
                show(&want_out)
            ));
        }
        if r.end != c["end"].as_str().unwrap() {
            m.add(format!("{name}: end {}, Go {}", r.end, c["end"]));
        }
        let want_snaps: Vec<usize> = c["snap_lens"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as usize)
            .collect();
        if r.snap_lens != want_snaps {
            m.add(format!(
                "{name}: snapshots {:?}, Go {want_snaps:?}",
                r.snap_lens
            ));
        }
        let want_ends: Vec<bool> = c["snap_ends"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_bool().unwrap())
            .collect();
        if r.snap_ends != want_ends {
            m.add(format!(
                "{name}: ended at the snapshots {:?}, Go {want_ends:?}",
                r.snap_ends
            ));
        }
        let want_events: Vec<String> = c["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap().to_string())
            .collect();
        if r.events != want_events {
            m.add(format!("{name}: events {:?}, Go {want_events:?}", r.events));
        }
    }
    m.finish("http_server_stream");
}

fn get_case(ops: &[&str], steps: Vec<Step>, snaps: &[u64], wait: u64) -> Case {
    Case {
        server: "main".into(),
        steps,
        ops: ops.iter().map(|s| s.to_string()).collect(),
        snaps: snaps.to_vec(),
        wait,
        chunk: 0,
        delay: 0,
        read_start: 0,
        out_head: 0,
    }
}

fn step(delay: u64, data: &str) -> Step {
    Step {
        delay,
        data: data.as_bytes().to_vec(),
        shut: false,
        close: false,
    }
}

const GET: &str = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";

/// A Flush before anything says the body's length: chunked framing, the
/// header out at once (before the handler's next write), no
/// Content-Length, no sniffed Content-Type; HTTP/1.0 gets no chunks.
#[test]
fn flush_before_length_is_chunked() {
    let ran = run_cases(vec![
        get_case(
            &[
                "set Content-Type text/plain",
                "flush",
                "pause 400",
                "wtext hello",
            ],
            vec![step(0, GET)],
            &[200],
            1000,
        ),
        get_case(
            &["flush", "wtext <html>"],
            vec![step(0, "GET / HTTP/1.0\r\n\r\n")],
            &[],
            1000,
        ),
        get_case(&["w 5"], vec![step(0, GET)], &[], 1000),
    ]);
    let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nDate: *\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(
        String::from_utf8_lossy(&ran[0].out),
        format!("{}5\r\nhello\r\n0\r\n\r\n", String::from_utf8_lossy(head))
    );
    // Snapshots count the raw bytes: the real Date line is 28 longer.
    let date = "Date: Mon, 02 Jan 2006 15:04:05 GMT\r\n".len() - "Date: *\r\n".len();
    assert_eq!(
        ran[0].snap_lens,
        vec![head.len() + date],
        "the header went out at the Flush"
    );
    assert_eq!(
        String::from_utf8_lossy(&ran[1].out),
        "HTTP/1.0 200 OK\r\nDate: *\r\n\r\n<html>"
    );
    assert_eq!(ran[1].end, "eof");
    // No Flush: the handler's whole answer is short, so it has a length.
    assert_eq!(
        String::from_utf8_lossy(&ran[2].out),
        "HTTP/1.1 200 OK\r\nDate: *\r\nContent-Length: 5\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nabcde"
    );
}

/// The header goes out as it was at WriteHeader (explicit, or the first
/// Write's implicit one): later Set / Del are not sent, trailers are.
#[test]
fn header_snapshot_at_first_write() {
    let ran = run_cases(vec![
        get_case(
            &["set X-A 1", "wtext hi", "set X-A 2", "set X-B 3"],
            vec![step(0, GET)],
            &[],
            1000,
        ),
        get_case(
            &[
                "set Trailer X-T",
                "wh 202",
                "set X-A 1",
                "flush",
                "wtext a",
                "set X-T v",
            ],
            vec![step(0, GET)],
            &[],
            1000,
        ),
    ]);
    assert_eq!(
        String::from_utf8_lossy(&ran[0].out),
        "HTTP/1.1 200 OK\r\nX-A: 1\r\nDate: *\r\nContent-Length: 2\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhi"
    );
    assert_eq!(
        String::from_utf8_lossy(&ran[1].out),
        "HTTP/1.1 202 Accepted\r\nTrailer: X-T\r\nDate: *\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX-T: v\r\n\r\n"
    );
}

/// main.go's body read: SetReadDeadline(now + 300 ms), then a body that
/// comes too late is a read error whose Timeout() is true, answered 408
/// at the deadline (not before), the connection closed after it.
#[test]
fn read_deadline_408_path() {
    let post = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n";
    let ran = run_cases(vec![
        get_case(
            &["readgate 300", "wtext unreachable"],
            vec![step(0, post), step(800, "0123456789")],
            // 200 ms either side of the 300 ms deadline (the vector's
            // margin: a loaded machine's ticks still land in it).
            &[100, 500],
            1000,
        ),
        get_case(
            &["readgate 300", "wtext ok"],
            vec![step(0, post), step(200, "0123456789")],
            &[],
            1000,
        ),
    ]);
    let want = "HTTP/1.1 408 Request Timeout\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nDate: *\r\nContent-Length: 22\r\nConnection: close\r\n\r\nrequest body too slow\n";
    assert_eq!(String::from_utf8_lossy(&ran[0].out), want);
    assert_eq!(ran[0].events, vec!["readgate 0 timeout"]);
    assert_eq!(ran[0].end, "eof");
    // Nothing before the deadline; everything (Date normalised aside) after.
    assert_eq!(ran[0].snap_lens[0], 0);
    assert!(ran[0].snap_lens[1] > 0);
    // In time: read, answered.
    assert_eq!(ran[1].events, vec!["readgate 10 nil", "w 2 ok"]);
}

/// Context().Done(): a client that half-closes or closes after the body
/// was read wakes the handler at that moment; a body not read to its end
/// means no background read (the timer wins), and so does the request's
/// read deadline set before the body's end (startBackgroundRead clears
/// it); one set after it ends the read.
#[test]
fn disconnect_signals_handler() {
    let shut = Step {
        delay: 300,
        data: Vec::new(),
        shut: true,
        close: false,
    };
    let post2 = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nab";
    let post5 = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello";
    let ran = run_cases(vec![
        get_case(
            &["done 2000", "wtext after"],
            vec![step(0, GET), shut.clone()],
            &[100, 500],
            1000,
        ),
        get_case(
            &["done 800", "wtext x"],
            vec![step(0, post5), shut.clone()],
            &[],
            1000,
        ),
        get_case(
            &["rd 400", "read", "done 1500", "wtext x"],
            vec![step(0, post2)],
            &[],
            2500,
        ),
        get_case(
            &["read", "rd 400", "done 1500", "wtext x"],
            vec![step(0, post2)],
            &[200, 600],
            1000,
        ),
    ]);
    assert_eq!(ran[0].events, vec!["done", "w 5 ok"]);
    assert_eq!(ran[0].snap_lens[0], 0, "not before the client went away");
    assert!(ran[0].snap_lens[1] > 0, "at once after it");
    assert_eq!(ran[1].events, vec!["timer", "w 1 ok"]);
    assert_eq!(ran[2].events, vec!["read 2 nil", "timer", "w 1 ok"]);
    assert_eq!(ran[3].events, vec!["read 2 nil", "done", "w 1 ok"]);
    assert_eq!(ran[3].snap_lens[0], 0);
    assert!(ran[3].snap_lens[1] > 0);
}

/// E6: with `max_conns` the listener takes a connection only while fewer
/// are open (a third waits in the backlog until one closes, then is
/// served as Go serves it); None (Go's default, enroll's tests) serves all
/// at once.
#[test]
fn connection_cap_e6() {
    async fn get(addr: &str) -> tokio::net::TcpStream {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(GET.as_bytes()).await.unwrap();
        c
    }
    async fn answered(c: &mut tokio::net::TcpStream, within: Duration) -> bool {
        let mut b = [0u8; 256];
        matches!(tokio::time::timeout(within, c.read(&mut b)).await, Ok(Ok(n)) if n > 0)
    }
    for cap in [Some(2), None] {
        paced(async move {
            let rec = Arc::new(Rec::default());
            let h = Arc::new(Ops {
                ops: vec!["wtext x".into()],
                rec,
            });
            let addr = listen(options("main", cap), h).await;
            let mut a = get(&addr).await;
            let mut b = get(&addr).await;
            assert!(answered(&mut a, Duration::from_secs(1)).await);
            assert!(answered(&mut b, Duration::from_secs(1)).await);
            let mut c = get(&addr).await;
            let third = answered(&mut c, Duration::from_secs(2)).await;
            assert_eq!(third, cap.is_none(), "cap {cap:?}: third answered at once");
            if cap.is_some() {
                // A and B are idle keep-alive connections holding the two
                // slots; one closing lets C in.
                drop(a);
                assert!(answered(&mut c, Duration::from_secs(2)).await);
            }
            drop(b);
        });
    }
}

/// After Go's panic (WriteHeader with an invalid code) a handler that runs
/// on can't read its body: Go's handler stops there, so no `100 Continue`
/// is ever sent and the connection closes with nothing written.
#[test]
fn no_body_read_after_the_writeheader_panic() {
    let post = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n";
    let ran = run_cases(vec![get_case(
        &["wh 99", "read"],
        vec![step(0, post), step(300, "abc")],
        &[],
        1000,
    )]);
    assert_eq!(ran[0].events, vec!["read 0 err"]);
    assert_eq!(String::from_utf8_lossy(&ran[0].out), "");
    assert_eq!(ran[0].end, "eof");
}

/// The first request streams until a write fails, then runs on for 5 s;
/// every later one answers `x`.
struct FirstStreams {
    n: AtomicUsize,
    rec: Arc<Rec>,
}

impl Handler for FirstStreams {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.rec.active.fetch_add(1, Ordering::SeqCst);
            let _active = Active(self.rec.clone());
            let mut w = body.writer();
            if self.n.fetch_add(1, Ordering::SeqCst) > 0 {
                let _ = w.write(b"x").await;
                return Reply::default();
            }
            let p = pattern(65536);
            for _ in 0..4096 {
                if let Err(e) = w.write(&p).await {
                    self.rec.add(format!("wloop {}", write_class(Err(e))));
                    break;
                }
            }
            tokio::select! {
                biased;
                () = req.client_gone() => self.rec.add("done".into()),
                () = tokio::time::sleep(Duration::from_millis(100)) => self.rec.add("timer".into()),
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
            Reply::default()
        })
    }
}

/// chunkWriter.Write's `rwc.Close()`: a write that fails (here past a 2 s
/// WriteTimeout, the client reading nothing) closes the socket at once,
/// the handler still running, and hands back the connection's slot: with
/// `max_conns: Some(1)` a second client waiting in the backlog is served
/// then, not after the first handler's 5 s; the first client drains to
/// EOF at once.
#[test]
fn write_failure_closes_and_frees_the_slot() {
    paced(async {
        let rec = Arc::new(Rec::default());
        let h = Arc::new(FirstStreams {
            n: AtomicUsize::new(0),
            rec: rec.clone(),
        });
        let opts = ServerOptions {
            config: Config {
                max_conns: Some(1),
                ..Config::default()
            },
            write_timeout: Some(Duration::from_secs(2)),
            ..ServerOptions::default()
        };
        let addr = listen(opts, h).await;
        let start = Instant::now();
        let mut a = tokio::net::TcpStream::connect(&addr).await.unwrap();
        a.write_all(GET.as_bytes()).await.unwrap();
        tokio::time::sleep_until(start + Duration::from_millis(500)).await;
        // B is in the backlog: A holds the one slot.
        let mut b = tokio::net::TcpStream::connect(&addr).await.unwrap();
        b.write_all(GET.as_bytes()).await.unwrap();
        let mut one = [0u8; 256];
        let got = tokio::time::timeout_at(start + Duration::from_secs(3), b.read(&mut one)).await;
        assert!(
            matches!(got, Ok(Ok(n)) if n > 0),
            "B served once A's write failed: {got:?}"
        );
        assert_eq!(
            rec.active.load(Ordering::SeqCst),
            1,
            "A's handler still runs"
        );
        assert_eq!(*rec.events.lock().unwrap(), vec!["wloop conn", "done"]);
        // A was closed at its failed write: what the buffers hold, then EOF.
        let mut buf = vec![0u8; 64 << 10];
        let drained = tokio::time::timeout_at(start + Duration::from_secs(4), async {
            loop {
                match a.read(&mut buf).await {
                    Ok(0) => return "eof",
                    Ok(_) => {}
                    Err(_) => return "error",
                }
            }
        })
        .await;
        assert_eq!(drained, Ok("eof"), "A ends before its handler does");
    });
}

/// mcp-gate's handler reads the body itself, then hands the request on
/// with `r.Body = io.NopCloser(bytes.NewReader(body))` behind a
/// `statusWriter`: Body::set_body makes later reads return those bytes
/// (bytes.Reader: the bytes, then io.EOF, in reads no larger than asked),
/// and Body::writer_status is the statusWriter's status (0 until the
/// first WriteHeader or Write, then that code, 200 for a Write first).
struct Rebody {
    rec: Arc<Rec>,
}

impl Handler for Rebody {
    fn serve<'a, 'c: 'a>(&'a self, _req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let (first, err) = server::read_all(&mut Limit::new(&mut *body, 100)).await;
            self.rec.add(format!("first {} {:?}", first.len(), err));
            body.set_body(zeroize::Zeroizing::new(b"replaced".to_vec()));
            let mut p = [0u8; 5];
            for _ in 0..3 {
                let (n, err) = body.read(&mut p).await;
                self.rec.add(format!(
                    "{} {:?}",
                    String::from_utf8_lossy(&p[..n]),
                    err.is_some()
                ));
            }
            self.rec.add(format!("status {}", body.writer_status()));
            {
                let mut w = body.writer();
                w.write(b"").await.unwrap();
                w.write_header(404).await;
            }
            self.rec.add(format!("status {}", body.writer_status()));
            Reply::from(gocompat::http::Answer::default())
        })
    }
}

#[test]
fn set_body_and_writer_status() {
    paced(async {
        let rec = Arc::new(Rec::default());
        let addr = listen(
            options("main", Some(8192)),
            Arc::new(Rebody { rec: rec.clone() }),
        )
        .await;
        let mut c = tokio::net::TcpStream::connect(&addr).await.unwrap();
        c.write_all(
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        let out = String::from_utf8_lossy(&out);
        // The first Write (empty) set 200: the later WriteHeader(404) is
        // superfluous on the wire and in the statusWriter.
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
        assert_eq!(
            *rec.events.lock().unwrap(),
            vec![
                "first 4 None",
                "repla false",
                "ced false",
                " true",
                "status 0",
                "status 200",
            ]
        );
    });
}

/// mcp-gate's bridge (Task 22 round 5): Body::take_replaced_within hands
/// over a replaced body nothing has read, when it fits the limit (what
/// `io.ReadAll(http.MaxBytesReader(w, r.Body, max))` would return), and
/// later reads are io.EOF; otherwise None and the body is untouched.
struct Retake {
    rec: Arc<Rec>,
}

impl Handler for Retake {
    fn serve<'a, 'c: 'a>(&'a self, _req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let show = |b: Option<zeroize::Zeroizing<Vec<u8>>>| match b {
                Some(b) => String::from_utf8_lossy(&b).into_owned(),
                None => "none".to_string(),
            };
            // The connection's own body is never handed over.
            self.rec
                .add(format!("own {}", show(body.take_replaced_within(100))));
            body.set_body(zeroize::Zeroizing::new(b"replaced".to_vec()));
            self.rec
                .add(format!("past {}", show(body.take_replaced_within(7))));
            self.rec
                .add(format!("fits {}", show(body.take_replaced_within(8))));
            let mut p = [0u8; 5];
            let (n, err) = body.read(&mut p).await;
            self.rec.add(format!("then {n} {:?}", err.is_some()));
            body.set_body(zeroize::Zeroizing::new(b"again".to_vec()));
            let (n, _) = body.read(&mut p[..2]).await;
            self.rec.add(format!(
                "read {} {}",
                n,
                show(body.take_replaced_within(100))
            ));
            let (n, err) = body.read(&mut p).await;
            self.rec.add(format!(
                "rest {} {:?}",
                String::from_utf8_lossy(&p[..n]),
                err.is_some()
            ));
            Reply::from(gocompat::http::Answer::default())
        })
    }
}

#[test]
fn take_replaced_within_hands_over() {
    paced(async {
        let rec = Arc::new(Rec::default());
        let addr = listen(
            options("main", Some(8192)),
            Arc::new(Retake { rec: rec.clone() }),
        )
        .await;
        let mut c = tokio::net::TcpStream::connect(&addr).await.unwrap();
        c.write_all(
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        assert_eq!(
            *rec.events.lock().unwrap(),
            vec![
                "own none",
                "past none",
                "fits replaced",
                "then 0 true",
                "read 2 none",
                "rest ain false",
            ]
        );
    });
}

/// Answers "ok"; `/slow` first waits 500 ms. Counts the requests served.
struct Served {
    n: AtomicUsize,
}

impl Handler for Served {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, _body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.n.fetch_add(1, Ordering::SeqCst);
            if req.url.path == b"/slow" {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Reply::from(gocompat::http::Answer {
                status: 200,
                header: gocompat::http::Header::new(),
                body: gocompat::http::Body::Plain(b"ok".to_vec()),
            })
        })
    }
}

/// Reads until EOF (or an error) within 2 s: what came.
async fn read_to_close(c: &mut tokio::net::TcpStream) -> (String, &'static str) {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    let end = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match c.read(&mut buf).await {
                Ok(0) => return "eof",
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(_) => return "error",
            }
        }
    })
    .await
    .unwrap_or("open");
    (String::from_utf8_lossy(&out).into_owned(), end)
}

/// `Server.Shutdown`: no connection starts a request once it began. An
/// idle keep-alive connection is closed at once (closeIdleConns); one
/// whose next request is only partly read is closed without an answer;
/// a request sent after it on a connection still open is never served;
/// the answer of a handler already running is written with
/// `Connection: close` (doKeepAlives false) and the connection closes.
#[test]
fn shutdown_starts_no_request_and_ends_keep_alive() {
    paced(async {
        let h = Arc::new(Served {
            n: AtomicUsize::new(0),
        });
        let sd = server::Ctx::new();
        let opts = ServerOptions {
            shutdown: Some(sd.clone()),
            ..ServerOptions::default()
        };
        let addr = listen(opts, h.clone()).await;
        let mut buf = [0u8; 1024];
        // idle: one answer kept alive.
        let mut idle = tokio::net::TcpStream::connect(&addr).await.unwrap();
        idle.write_all(GET.as_bytes()).await.unwrap();
        let n = idle.read(&mut buf).await.unwrap();
        let first = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first}");
        assert!(!first.contains("Connection: close"), "{first}");
        // partial: half a request head.
        let mut partial = tokio::net::TcpStream::connect(&addr).await.unwrap();
        partial.write_all(b"GET / HTTP/1.1\r\nHo").await.unwrap();
        // busy: a handler running.
        let mut busy = tokio::net::TcpStream::connect(&addr).await.unwrap();
        busy.write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(h.n.load(Ordering::SeqCst), 2);
        sd.cancel();
        tokio::time::sleep(Duration::from_millis(50)).await;
        // A request after the signal on the kept-alive connection.
        let _ = idle.write_all(GET.as_bytes()).await;
        let _ = partial.write_all(b"st: x\r\n\r\n").await;
        // Closed: EOF, or a reset for the bytes written after the close.
        for c in [&mut idle, &mut partial] {
            let (out, end) = read_to_close(c).await;
            assert_eq!(out, "", "no answer");
            assert_ne!(end, "open", "closed");
        }
        let (out, end) = read_to_close(&mut busy).await;
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
        assert!(out.contains("\r\nConnection: close\r\n"), "{out}");
        assert!(out.ends_with("\r\n\r\nok"), "{out}");
        assert_eq!(end, "eof");
        assert_eq!(h.n.load(Ordering::SeqCst), 2, "nothing served after it");
    });
}
