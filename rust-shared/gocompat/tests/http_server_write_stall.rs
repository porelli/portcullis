//! `ServerOptions::write_stall` (not a Go field; mcp-gate Task 17W): a
//! write that makes no progress for the stall limit fails as a timeout
//! (`ResponseWriter::write_timed_out`, `Body::write_timed_out`), the
//! connection's context is cancelled and the connection closed; progress
//! is a write step completing at the stream. Through an in-memory pipe
//! (tokio's paused clock) any reader that takes bytes completes steps and
//! is never cut, and reads what a server without the rule writes. Over
//! real TCP a step completes only when the kernel reports the socket
//! writable again, after a large part of its send buffer drained (Linux,
//! default buffers: about 930 KiB, measured), so a reader slower than
//! about that step per stall is cut (Task 17W fix 1, I-1): the loopback
//! tests pin a reader well above that floor (never cut) and a stopped one
//! (cut). None (every Go-shaped server: enroll, forwarder, wg) never
//! cuts.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use gocompat::http::server::{
    self, Body, Ctx, Handler, HandlerFuture, Reply, Request, ServerOptions,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::Instant;

const STALL: Duration = Duration::from_secs(30);
const GET: &str = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";

/// Writes `n` bytes in writes of `chunk`, each flushed, and records each
/// failure, whether it was the stall, and the end.
struct Writes {
    n: usize,
    chunk: usize,
    rec: Arc<Mutex<Vec<String>>>,
}

impl Handler for Writes {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            {
                let mut w = body.writer();
                let p: Vec<u8> = (0..self.chunk).map(|i| b'a' + (i % 26) as u8).collect();
                let mut left = self.n;
                while left > 0 {
                    let k = left.min(self.chunk);
                    let ok = w.write(&p[..k]).await.is_ok() && w.flush().await.is_ok();
                    if !ok {
                        self.rec
                            .lock()
                            .unwrap()
                            .push(format!("failed timed_out={}", w.write_timed_out()));
                        break;
                    }
                    left -= k;
                }
            }
            let gone = tokio::time::timeout(Duration::ZERO, req.client_gone())
                .await
                .is_ok();
            self.rec.lock().unwrap().push(format!(
                "end timed_out={} gone={gone}",
                body.write_timed_out()
            ));
            Reply::from(gocompat::http::Answer::default())
        })
    }
}

fn serve(
    stall: Option<Duration>,
    n: usize,
    chunk: usize,
    pipe: usize,
) -> (
    DuplexStream,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let (c, s) = tokio::io::duplex(pipe);
    let rec = Arc::new(Mutex::new(Vec::new()));
    let h = Arc::new(Writes {
        n,
        chunk,
        rec: rec.clone(),
    });
    let opts = ServerOptions {
        write_stall: stall,
        disable_keep_alives: true,
        ..ServerOptions::default()
    };
    let t = tokio::spawn(async move {
        server::serve_conn(
            s,
            "127.0.0.1:40000".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            h,
            &opts,
            Ctx::new(),
        )
        .await;
    });
    (c, rec, t)
}

fn date_free(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .lines()
        .filter(|l| !l.starts_with("Date: "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A reader that stops: the write that can't go on fails after the stall
/// (not before), as a timeout; the connection closes (the client reads
/// what the pipe holds, then EOF) and the request's context is cancelled.
#[tokio::test(start_paused = true)]
async fn stopped_reader_cut_after_the_stall() {
    let (mut c, rec, t) = serve(Some(STALL), 1 << 20, 64 << 10, 4096);
    c.write_all(GET.as_bytes()).await.unwrap();
    let mut head = [0u8; 12];
    c.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");
    let t0 = Instant::now();
    tokio::time::sleep(Duration::from_secs(29)).await;
    assert!(rec.lock().unwrap().is_empty(), "{:?}", rec.lock().unwrap());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        *rec.lock().unwrap(),
        ["failed timed_out=true", "end timed_out=true gone=true"]
    );
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), c.read_to_end(&mut rest))
        .await
        .expect("the connection stayed open")
        .unwrap();
    assert!(rest.len() < 1 << 20);
    t.await.unwrap();
    assert!(t0.elapsed() < STALL + Duration::from_secs(3));
}

/// One byte per 29 s through a 16-byte pipe (every write makes progress
/// inside the stall): never cut, and the bytes are those of a server
/// without the rule.
#[tokio::test(start_paused = true)]
async fn slow_reader_never_cut() {
    let (mut c, rec, t) = serve(Some(STALL), 300, 100, 16);
    c.write_all(GET.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    let mut one = [0u8; 1];
    loop {
        match c.read(&mut one).await.unwrap() {
            0 => break,
            _ => got.push(one[0]),
        }
        tokio::time::sleep(Duration::from_secs(29)).await;
    }
    t.await.unwrap();
    assert_eq!(*rec.lock().unwrap(), ["end timed_out=false gone=false"]);

    let (mut c, rec2, t) = serve(None, 300, 100, 1 << 20);
    c.write_all(GET.as_bytes()).await.unwrap();
    let mut plain = Vec::new();
    c.read_to_end(&mut plain).await.unwrap();
    t.await.unwrap();
    assert_eq!(*rec2.lock().unwrap(), ["end timed_out=false gone=false"]);
    assert_eq!(date_free(&got), date_free(&plain));
}

/// None: a reader that stops is waited for (Go's server has no such
/// rule): nothing fails in ten minutes.
#[tokio::test(start_paused = true)]
async fn no_rule_waits() {
    let (mut c, rec, t) = serve(None, 1 << 20, 64 << 10, 4096);
    c.write_all(GET.as_bytes()).await.unwrap();
    let mut head = [0u8; 12];
    c.read_exact(&mut head).await.unwrap();
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert!(rec.lock().unwrap().is_empty(), "{:?}", rec.lock().unwrap());
    assert!(!t.is_finished());
    t.abort();
}

// ---- real TCP (Task 17W fix 1, I-1): loopback, default socket buffers,
// real time.

/// The stall, scaled down from mcp-gate's 60 s (Task 17W fix 2, N-4: 5 s,
/// so a loaded CI host's scheduling delays stay well inside it).
const TCP_STALL: Duration = Duration::from_secs(5);
/// The safe reader: 2 MiB/s. Linux's writable step with default buffers
/// (tcp_wmem max 4 MiB) is about 930 KiB (measured: python epoll
/// edge-triggered writer, a steady reader, kernel defaults and Ubuntu's
/// tcp_rmem/tcp_wmem), so a step takes it about 0.45 s: ~11× inside the
/// 5 s stall. The floor at this stall is about 186 KiB/s (930 KiB / 5 s),
/// so the reader is ~11× above it; at mcp-gate's 60 s, about 15.5 KiB/s.
const TCP_RATE: usize = 2 << 20;

/// One `Writes` server on a loopback listener: the client's stream.
async fn serve_tcp(
    stall: Option<Duration>,
    n: usize,
) -> (
    tokio::net::TcpStream,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let rec = Arc::new(Mutex::new(Vec::new()));
    let h = Arc::new(Writes {
        n,
        chunk: 64 << 10,
        rec: rec.clone(),
    });
    let opts = ServerOptions {
        write_stall: stall,
        disable_keep_alives: true,
        ..ServerOptions::default()
    };
    let t = tokio::spawn(async move {
        let (s, peer) = ln.accept().await.unwrap();
        server::serve_conn(s, peer, addr, h, &opts, Ctx::new()).await;
    });
    let c = tokio::net::TcpStream::connect(addr).await.unwrap();
    (c, rec, t)
}

/// A reader at [`TCP_RATE`] (steady 10 ms ticks) for 2× the stall over
/// real TCP is never cut and reads the whole answer; the longest wait for
/// a read is printed (the floor's evidence on the platform that runs it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_reader_above_the_floor_never_cut() {
    let n = TCP_RATE * 2 * TCP_STALL.as_secs() as usize;
    let (mut c, rec, t) = serve_tcp(Some(TCP_STALL), n).await;
    c.write_all(GET.as_bytes()).await.unwrap();
    let tick = Duration::from_millis(10);
    let per = TCP_RATE / 100;
    let mut buf = vec![0u8; per];
    let mut got = 0usize;
    let mut worst = Duration::ZERO;
    let mut next = Instant::now();
    loop {
        let mut want = per;
        let mut eof = false;
        while want > 0 {
            let t0 = Instant::now();
            let k = c.read(&mut buf[..want]).await.unwrap();
            worst = worst.max(t0.elapsed());
            if k == 0 {
                eof = true;
                break;
            }
            got += k;
            want -= k;
        }
        if eof {
            break;
        }
        next += tick;
        tokio::time::sleep_until(next).await;
    }
    t.await.unwrap();
    println!("tcp reader: {got} bytes, longest read wait {worst:?}");
    assert_eq!(*rec.lock().unwrap(), ["end timed_out=false gone=false"]);
    assert!(got > n, "{got} of {n}");
}

/// A reader that stops over real TCP: cut after the stall, not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_stopped_reader_cut() {
    let (mut c, rec, t) = serve_tcp(Some(TCP_STALL), 256 << 20).await;
    c.write_all(GET.as_bytes()).await.unwrap();
    let mut head = [0u8; 12];
    c.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");
    let t0 = Instant::now();
    let end = t0 + TCP_STALL * 4;
    while rec.lock().unwrap().is_empty() && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let took = t0.elapsed();
    assert_eq!(
        *rec.lock().unwrap(),
        ["failed timed_out=true", "end timed_out=true gone=true"]
    );
    // (The stall began when the buffers filled, just before `t0`.)
    assert!(
        took + Duration::from_millis(500) >= TCP_STALL,
        "cut after {took:?}"
    );
    t.await.unwrap();
}
