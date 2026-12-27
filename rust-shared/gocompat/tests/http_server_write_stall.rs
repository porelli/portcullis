//! `ServerOptions::write_stall` (not a Go field; mcp-gate Task 17W): a
//! write that makes no progress for the stall limit fails as a timeout
//! (`ResponseWriter::write_timed_out`, `Body::write_timed_out`), the
//! connection's context is cancelled and the connection closed; a reader
//! that takes bytes, however slowly, is never cut and reads what a server
//! without the rule writes; None (every Go-shaped server: enroll,
//! forwarder, wg) never cuts. In-memory pipes on tokio's paused clock.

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
