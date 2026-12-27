//! The edge's session buffers (fix round 3, Alternative A): a session is
//! admitted with a slot of two 4 KiB buffers of its own, held until it
//! ends, from a budget with a reserve per provider; under pressure (half
//! the shared slots taken) a provider or person at its share gets no more
//! shared slots. Without pressure the shares never apply. An admitted
//! session never waits, yields or is closed for memory; a refusal is a
//! reject `busy` before the dial (deny side, PORTING.md "Edge memory").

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
#[path = "support/vectors.rs"]
mod vector_files;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::TcpStream;
use wg::edge::{Edge, Limits, SLOT_BYTES};

/// A client that sends without end and never reads its replies (Traefik
/// echoes them): its session ends up blocked on a write both ways.
struct Filler {
    read: OwnedReadHalf,
    writer: tokio::task::JoinHandle<()>,
    /// Bytes the client got into its socket so far.
    written: Arc<AtomicUsize>,
}

impl Drop for Filler {
    fn drop(&mut self) {
        self.writer.abort();
    }
}

impl Filler {
    async fn at(addr: SocketAddr, src: &str) -> Filler {
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.set_send_buffer_size(64 << 10).unwrap();
        s.set_recv_buffer_size(64 << 10).unwrap();
        let c = s.connect(addr).await.unwrap();
        let (read, mut w) = c.into_split();
        w.write_all(&v2_header(src)).await.unwrap();
        let written = Arc::new(AtomicUsize::new(0));
        let count = written.clone();
        let writer = tokio::spawn(async move {
            let chunk = vec![7u8; 16 << 10];
            while w.write_all(&chunk).await.is_ok() {
                count.fetch_add(chunk.len(), Ordering::SeqCst);
            }
        });
        Filler {
            read,
            writer,
            written,
        }
    }

    /// Waits until the client can't send any more for 500 ms: every
    /// kernel buffer on the way is full, its session blocked on writes.
    async fn stalled(&self) {
        let end = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut last = usize::MAX;
        let mut steady = 0;
        while tokio::time::Instant::now() < end {
            let now = self.written.load(Ordering::SeqCst);
            if now == last && now > 0 {
                steady += 1;
                if steady == 50 {
                    return;
                }
            } else {
                steady = 0;
            }
            last = now;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("not stalled");
    }

    /// Stops sending (a FIN) and reads every reply to the end: the
    /// session drains and ends.
    async fn finish(mut self) {
        self.writer.abort();
        let _ = (&mut self.writer).await;
        let mut sink = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(20), self.read.read_to_end(&mut sink))
            .await
            .expect("the session drains");
    }
}

/// The fixture with a small-buffered echo Traefik and `slots` session
/// slots (0: a budget that admits nothing).
async fn fixture(doc: &str, slots: usize) -> Fixture {
    Fixture::with_traefik(doc, small_echo_traefik().await, |l: &mut Limits| {
        l.splice_budget = (slots * SLOT_BYTES).max(1);
    })
    .await
}

/// These tests fill loopback's buffers on purpose (one at a time; a
/// tokio mutex: a failed test doesn't poison it).
async fn one_at_a_time() -> tokio::sync::MutexGuard<'static, ()> {
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    ONE.lock().await
}

/// Every count back to 0: sessions, caps, slots, the budget's entries.
async fn all_returned(e: &Edge) {
    wait_idle(e).await;
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while e.splice_slots_in_use() != 0 && tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(e.splice_slots_in_use(), 0);
    assert_eq!(e.splice_tenant_entries(), 0);
    assert_eq!(e.cap_entries(), 0);
}

/// Waits (up to 10 s) until `n` slots are taken.
async fn slots_soon(e: &Edge, n: usize) {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while e.splice_slots_in_use() != n && tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(e.splice_slots_in_use(), n);
}

/// An admitted session at `addr`: "ping\n" out and back.
async fn pings_at(addr: SocketAddr, src: &str) -> TcpStream {
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&v2_header(src)).await.unwrap();
    ping(&mut c).await;
    c
}

/// A session at `addr` the edge refuses: closed without an answer, a FIN
/// (a plain close, forward's reject: the header and "ping\n" went in one
/// write, so the header reader took both and nothing is left unread).
async fn refused_at(addr: SocketAddr, src: &str) {
    let mut c = TcpStream::connect(addr).await.unwrap();
    let mut bytes = v2_header(src);
    bytes.extend_from_slice(b"ping\n");
    c.write_all(&bytes).await.unwrap();
    let (got, close) = tokio::time::timeout(Duration::from_secs(10), read_to_close(&mut c, false))
        .await
        .expect("closed");
    assert!(got.is_empty(), "{src}: no answer");
    assert_eq!(close, "fin", "{src}: a plain close, everything read");
}

/// `bytes` out through a session at `addr` and echoed back, byte for
/// byte, within 30 s.
async fn bulk_at(addr: SocketAddr, src: &str, bytes: usize) {
    let c = TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = c.into_split();
    w.write_all(&v2_header(src)).await.unwrap();
    let send = async move {
        let data: Vec<u8> = (0..bytes).map(|i| (i % 251) as u8).collect();
        w.write_all(&data).await.unwrap();
        w.shutdown().await.unwrap();
    };
    let recv = async move {
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        got
    };
    let ((), got) =
        tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(send, recv) })
            .await
            .expect("the bulk echo completed");
    assert_eq!(got.len(), bytes, "{src}: the whole echo");
    assert!(got.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
}

fn no_closes(e: &Edge, providers: &[&str]) {
    for p in providers {
        for r in ["pressure", "idle", "lifetime"] {
            assert_eq!(closed_count(e, p, r), 0.0, "{p} {r}");
        }
    }
}

// Coordinator amendment (1): without pressure the shares never apply.
// 32 slots (no reserve; pressure at 16 shared, a provider's share 8, a
// person's 2): alice's 12 sessions on hs are 6 times her share and 1.5
// times hs's, all admitted, none delayed or closed. RED with the shares
// applied at any load: her third session is refused.
#[tokio::test(flavor = "multi_thread")]
async fn without_pressure_a_person_and_a_provider_go_past_their_shares() {
    let _one = one_at_a_time().await;
    let f = fixture(&three_devices(), 32).await;
    let mut cs = Vec::new();
    for i in 0..12 {
        let ip = if i % 2 == 0 {
            "100.64.0.7"
        } else {
            "100.64.0.8"
        };
        cs.push(pings_at(f.addr, &format!("{ip}:{}", 40000 + i)).await);
    }
    assert_eq!(f.edge.splice_slots_in_use(), 12);
    assert_eq!(f.rejected("busy"), 0.0);
    for c in &mut cs {
        tokio::time::timeout(Duration::from_secs(5), ping(c))
            .await
            .expect("never delayed");
    }
    no_closes(&f.edge, &["hs"]);
    drop(cs);
    all_returned(&f.edge).await;
}

// Security review finding 1: providers within their shares filling every
// shared slot can't lock another provider out. 96 slots: a reserve of 1
// per provider, 48 shared (pressure at 24, a provider's share 12, a
// person's 3). hs takes its reserve and 24 shared before the pressure
// starts, then tm and xp 12 each within their shares: every shared slot
// is taken. yy, holding nothing, is admitted from its reserve; its next
// session and hs's next are refused busy. RED with no reserve: yy's
// first session is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_holding_nothing_is_admitted_when_the_shared_slots_are_full() {
    let _one = one_at_a_time().await;
    let doc = multi_doc(
        &[
            ("tm", 9002, "10.50.0.0/24"),
            ("xp", 9003, "10.51.0.0/24"),
            ("yy", 9004, "10.52.0.0/24"),
        ],
        &[
            ("100.64.0.9", "hs", "bob"),
            ("10.50.0.1", "tm", "carol"),
            ("10.50.0.2", "tm", "dave"),
            ("10.50.0.3", "tm", "erin"),
            ("10.50.0.4", "tm", "frank"),
            ("10.51.0.1", "xp", "gina"),
            ("10.51.0.2", "xp", "hank"),
            ("10.51.0.3", "xp", "ivy"),
            ("10.51.0.4", "xp", "jack"),
            ("10.52.0.1", "yy", "kim"),
        ],
    );
    let (_, pn) = pin("a_provider_holding_nothing_is_admitted_when_the_shared_slots_are_full");
    let (_, pc) = pin("a_provider_past_its_reserve_with_the_shared_slots_full");
    assert_eq!(slots(&pn), slots(&pc));
    let mut f = fixture(&doc, slots(&pn)).await;
    let tm = f.serve_also("tm", 9002).await;
    let xp = f.serve_also("xp", 9003).await;
    let yy = f.serve_also("yy", 9004).await;
    let mut cs = Vec::new();
    let mut port = 40000;
    let mut next = || {
        port += 1;
        port
    };
    for _ in 0..25 {
        cs.push(pings_at(f.addr, &format!("100.64.0.7:{}", next())).await);
    }
    for (addr, net) in [(tm, "10.50.0"), (xp, "10.51.0")] {
        // The reserve (the first person's), then 3 shared per person.
        for (d, n) in [(1, 4), (2, 3), (3, 3), (4, 3)] {
            for _ in 0..n {
                cs.push(pings_at(addr, &format!("{net}.{d}:{}", next())).await);
            }
        }
    }
    assert_eq!(f.edge.splice_slots_in_use(), 51, "3 reserves + 48 shared");
    let admitted = strs(&pn["admitted"]);
    let refused = strs(&pc["refused"]);
    cs.push(pings_at(yy, &format!("{}:{}", admitted[0], next())).await);
    refused_at(yy, &format!("{}:{}", refused[0], next())).await;
    refused_at(f.addr, &format!("{}:{}", refused[1], next())).await;
    assert_eq!(rejected_count(&f.edge, "yy", "busy"), 1.0);
    assert_eq!(rejected_count(&f.edge, "hs", "busy"), 1.0);
    for c in &mut cs {
        tokio::time::timeout(Duration::from_secs(5), ping(c))
            .await
            .expect("never delayed");
    }
    no_closes(&f.edge, &["hs", "tm", "xp", "yy"]);
    drop(cs);
    all_returned(&f.edge).await;
}

// Security review finding 2: a session blocked on its writes (a client
// that never reads) holds only its own slot, paid for at admission;
// nothing is lent to it, so there is nothing for it to keep from others.
// Another session moves 1 MiB byte for byte meanwhile, a third provider's
// session is admitted, and the blocked one is never closed.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_blocked_session_holds_only_its_own_slot() {
    let _one = one_at_a_time().await;
    let doc = multi_doc(
        &[("tm", 9002, "10.50.0.0/24")],
        &[
            ("100.64.0.8", "hs", "alice"),
            ("100.64.0.9", "hs", "bob"),
            ("10.50.0.1", "tm", "carol"),
        ],
    );
    let mut f = fixture(&doc, 4).await;
    let tm = f.serve_also("tm", 9002).await;
    let a = Filler::at(f.addr, "100.64.0.7:40000").await;
    a.stalled().await;
    assert_eq!(f.edge.splice_slots_in_use(), 1);
    bulk_at(f.addr, "100.64.0.9:40001", 1 << 20).await;
    let c = pings_at(tm, "10.50.0.1:40002").await;
    slots_soon(&f.edge, 2).await; // alice's and carol's (bob's ended)
    assert!(!a.writer.is_finished(), "alice's session stays open");
    no_closes(&f.edge, &["hs", "tm"]);
    drop(c);
    a.finish().await;
    all_returned(&f.edge).await;
}

// The deny side, pinned: a session the budget has no slot for is refused
// `busy` (counted, before the dial); once a session ends its slot admits
// the next. 2 slots (pressure at 1, a provider's share 1).
#[tokio::test(flavor = "multi_thread")]
async fn a_spent_budget_refuses_busy_until_a_session_ends() {
    let _one = one_at_a_time().await;
    let doc = multi_doc(
        &[("tm", 9002, "10.50.0.0/24")],
        &[
            ("100.64.0.9", "hs", "bob"),
            ("10.50.0.1", "tm", "carol"),
            ("10.50.0.2", "tm", "dave"),
        ],
    );
    let (_, pc) = pin("a_spent_budget_refuses_busy_until_a_session_ends");
    let (_, pn) = pin("the_slot_of_an_ended_session_admits_the_next");
    let refused = strs(&pc["refused"]);
    let mut f = fixture(&doc, slots(&pc)).await;
    let tm = f.serve_also("tm", 9002).await;
    let a = pings_at(f.addr, "100.64.0.7:40000").await;
    refused_at(f.addr, &refused[0]).await;
    let c = pings_at(tm, "10.50.0.1:40002").await;
    refused_at(tm, &refused[1]).await;
    assert_eq!(rejected_count(&f.edge, "hs", "busy"), 1.0);
    assert_eq!(rejected_count(&f.edge, "tm", "busy"), 1.0);
    drop(a);
    slots_soon(&f.edge, slots(&pn) - 1).await;
    let b = pings_at(f.addr, &strs(&pn["admitted"])[0]).await;
    no_closes(&f.edge, &["hs", "tm"]);
    drop((b, c));
    all_returned(&f.edge).await;
}

// The built-in path (`handle`, a tunnel stream) takes its slot the same
// way: with the one slot held, the next built-in session is refused busy
// before the dial; the slot goes back when the session ends.
#[tokio::test(flavor = "multi_thread")]
async fn the_built_in_path_refuses_busy_without_a_slot() {
    let _one = one_at_a_time().await;
    let tr = echo_traefik().await;
    let limits = Limits {
        splice_budget: SLOT_BYTES,
        ..Limits::default()
    };
    let e = Arc::new(Edge::new(
        tr.addr,
        local(),
        fixed_doc(Some(must_doc(&doc_json("127.0.0.1", false)))),
        fixed_clock(now0()),
        limits,
    ));
    let pair = tunnel_pair();
    let client = "10.213.0.5".parse().unwrap();
    let (srv, mut first) = pair.connect().await;
    let e1 = e.clone();
    let h1 = tokio::spawn(async move { e1.handle(srv, wg::vpndoc::BUILTIN_ID, client).await });
    ping(&mut first).await;
    assert_eq!(e.splice_slots_in_use(), 1);
    let (srv, mut second) = pair.connect().await;
    e.handle(srv, wg::vpndoc::BUILTIN_ID, client).await;
    let (got, _) = read_to_close(&mut second, false).await;
    assert!(got.is_empty(), "no answer");
    assert_eq!(rejected_count(&e, "builtin", "busy"), 1.0);
    assert_eq!(accepted_count(&e, "builtin"), 1.0, "only the first");
    first.close();
    h1.await.unwrap();
    all_returned(&e).await;
}

// A budget with no slot admits nothing (every session refused busy).
#[tokio::test(flavor = "multi_thread")]
async fn a_budget_without_slots_refuses_every_session() {
    let _one = one_at_a_time().await;
    let (_, c) = pin("a_budget_without_slots_refuses_every_session");
    let f = fixture(&three_devices(), slots(&c)).await;
    for src in strs(&c["refused"]) {
        refused_at(f.addr, &src).await;
    }
    assert_eq!(f.rejected(c["rust"]["reason"].as_str().unwrap()), 1.0);
    all_returned(&f.edge).await;
}

/// The case `name` of accepted/edge_session_buffers.json (C-I1: the pin
/// is what the test replays): Go admits each, Rust refuses `cases`
/// busy with a plain close (what `refused_at` asserts).
fn pin(name: &str) -> (&'static str, serde_json::Value) {
    let (list, c) = vector_files::pin_case("accepted/edge_session_buffers", name);
    assert_eq!(c["go"]["outcome"], "admit", "{name}");
    if list == "cases" {
        assert_eq!(c["rust"]["reason"], "busy", "{name}");
        assert_eq!(c["rust"]["close"], "fin", "{name}");
    } else {
        assert_eq!(c["rust"]["outcome"], "admit", "{name}");
    }
    (list, c)
}

fn slots(c: &serde_json::Value) -> usize {
    c["slots"].as_u64().unwrap() as usize
}

fn strs(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}
