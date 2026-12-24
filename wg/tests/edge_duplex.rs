//! Fix round 2, N1 (kept through fix round 3): sessions never wait on
//! each other for splice buffers. Each session has its own buffer per
//! direction (its slot, taken at admission), so it can always move bytes
//! both ways. (With buffers lent per direction from a pool, every
//! session's client → Traefik direction could hold one, blocked on a
//! Traefik that stopped reading because its own write back waits for a
//! Traefik → client buffer: a circle that only idle or lifetime breaks.)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

#[path = "support/edge.rs"]
mod support;

use std::net::SocketAddr;
use std::time::Duration;

use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wg::edge::SLOT_BYTES;

/// Each way: far more than the kernel buffers on the way hold.
const BYTES: usize = 32 << 20;

/// A full-duplex client: sends `BYTES` and reads its echo at the same
/// time, then checks it got every byte back.
async fn duplex(addr: SocketAddr, src: String) {
    let c = TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = c.into_split();
    w.write_all(&v2_header(&src)).await.unwrap();
    let send = async move {
        let chunk = vec![5u8; 64 << 10];
        let mut sent = 0;
        while sent < BYTES {
            w.write_all(&chunk).await.unwrap();
            sent += chunk.len();
        }
        w.shutdown().await.unwrap();
    };
    let recv = async move {
        let mut got = 0usize;
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let n = r.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            assert!(buf[..n].iter().all(|b| *b == 5));
            got += n;
        }
        got
    };
    let ((), got) = tokio::join!(send, recv);
    assert_eq!(got, BYTES, "{src}: the whole echo");
}

// Four full-duplex sessions on two providers in an eight-slot budget
// (all four admitted before the pressure line); each Traefik reads
// nothing for 500 ms, so every client
// sends first, then echoes with a plain copy (it reads again only once
// its write went out). Every session completes, none is closed.
#[tokio::test(flavor = "multi_thread")]
async fn full_duplex_sessions_never_wait_on_each_other() {
    let doc = multi_doc(
        &[("tm", 9002, "10.50.0.0/24")],
        &[
            ("100.64.1.1", "hs", "h1"),
            ("100.64.1.2", "hs", "h2"),
            ("10.50.0.1", "tm", "t1"),
            ("10.50.0.2", "tm", "t2"),
        ],
    );
    let traefik = delayed_echo_traefik(Duration::from_millis(500)).await;
    let mut f = Fixture::with_traefik(&doc, traefik, |l| {
        l.splice_budget = 8 * SLOT_BYTES;
    })
    .await;
    let tm = f.serve_also("tm", 9002).await;
    let mut tasks = Vec::new();
    for (addr, src) in [
        (f.addr, "100.64.1.1:40000"),
        (f.addr, "100.64.1.2:40000"),
        (tm, "10.50.0.1:40000"),
        (tm, "10.50.0.2:40000"),
    ] {
        tasks.push(tokio::spawn(duplex(addr, src.to_string())));
    }
    let all = async {
        for t in tasks {
            t.await.unwrap();
        }
    };
    tokio::time::timeout(Duration::from_secs(30), all)
        .await
        .expect("every session completed (no circular wait)");
    for p in ["hs", "tm"] {
        for r in ["pressure", "idle"] {
            assert_eq!(closed_count(&f.edge, p, r), 0.0, "{p} {r}");
        }
    }
    wait_idle(&f.edge).await;
    assert_eq!(f.edge.splice_slots_in_use(), 0);
}
