//! An idle TCP connection between two netstacks (the Hub's synchronous
//! call to an agent over the link tunnel: the request is sent, then
//! neither side sends anything until the agent answers, which can take
//! minutes, e.g. a worker restart of an app with a long stop grace).
//!
//! smoltcp aborts a socket whose timeout (`TCP_TIMEOUT`, 120 s) passes
//! without a packet from the peer, idle or not, unless keep-alive makes
//! the idle peer answer (smoltcp 0.14 `Socket::set_timeout` /
//! `set_keep_alive`). gVisor's endpoint (the Go netstack) has keep-alive
//! off and no idle timeout: an idle connection lives until either side
//! closes it. So a live idle peer must keep the connection, and a peer
//! that stopped answering must still be given up after the timeout.
//!
//! Both stacks are stepped by hand (`Net::manual`) with their clocks moved
//! forward, so minutes of idleness take milliseconds.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wg::netstack::{Net, NetConfig, TunnelStream};

const HUB: Ipv4Addr = Ipv4Addr::new(10, 214, 0, 1);
const AGENT: Ipv4Addr = Ipv4Addr::new(10, 214, 0, 2);
const PORT: u16 = 7000;

/// Two manually stepped link stacks wired back to back.
struct Pair {
    hub: Arc<Net>,
    agent: Arc<Net>,
    to_hub: Vec<Vec<u8>>,
    to_agent: Vec<Vec<u8>>,
    /// The agent's packets reach the hub (false: the agent is gone).
    agent_alive: bool,
    /// TCP payload sizes of every segment the hub sent, in order.
    hub_payloads: Vec<usize>,
}

/// The TCP payload length of an IPv4 packet (0 for anything else).
fn tcp_payload(p: &[u8]) -> usize {
    if p.len() < 40 || p[9] != 6 {
        return 0;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([p[2], p[3]]));
    let doff = usize::from(p[ihl + 12] >> 4) * 4;
    total.saturating_sub(ihl + doff)
}

impl Pair {
    fn new() -> Pair {
        Pair {
            hub: Arc::new(Net::manual(HUB, 1380, NetConfig::link(256, 8192), 1)),
            agent: Arc::new(Net::manual(AGENT, 1380, NetConfig::link(256, 8192), 2)),
            to_hub: Vec::new(),
            to_agent: Vec::new(),
            agent_alive: true,
            hub_payloads: Vec::new(),
        }
    }

    /// One poll round on each stack, carrying what each sent to the other.
    fn step(&mut self) {
        let h = self.hub.manual_step(std::mem::take(&mut self.to_hub));
        self.hub_payloads
            .extend(h.sent.iter().map(|s| tcp_payload(&s.packet)));
        self.to_agent.extend(h.sent.into_iter().map(|s| s.packet));
        let a = self.agent.manual_step(std::mem::take(&mut self.to_agent));
        if self.agent_alive {
            self.to_hub.extend(a.sent.into_iter().map(|s| s.packet));
        }
    }

    /// Steps both stacks (letting the tasks run in between) until `task`
    /// finishes; the clocks move only with real time (milliseconds).
    async fn drive<T>(&mut self, task: tokio::task::JoinHandle<T>) -> T {
        for _ in 0..2000 {
            if task.is_finished() {
                return task.await.unwrap();
            }
            self.step();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("the task did not finish");
    }

    /// Moves both clocks forward by `by` and settles what that triggers.
    async fn idle(&mut self, by: Duration) {
        self.hub.manual_advance(by);
        self.agent.manual_advance(by);
        for _ in 0..4 {
            self.step();
            tokio::task::yield_now().await;
        }
    }

    /// Hub keep-alive probes sent since `from` (smoltcp's probe: one byte
    /// at SND.NXT - 1).
    fn hub_probes(&self, from: usize) -> usize {
        self.hub_payloads[from..]
            .iter()
            .filter(|&&n| n == 1)
            .count()
    }

    /// A hub-dialled connection the agent accepted, one request read and
    /// acknowledged: nothing unacknowledged either way, so what follows
    /// is idle (not a retransmission).
    async fn connected(&mut self) -> (TunnelStream, TunnelStream) {
        let ln = Arc::new(self.agent.listen_tcp(PORT).unwrap());
        let hub = self.hub.clone();
        let dial = tokio::spawn(async move {
            hub.dial_tcp(SocketAddrV4::new(AGENT, PORT), Duration::from_secs(5))
                .await
        });
        let l = ln.clone();
        let accept = tokio::spawn(async move { l.accept().await });
        let mut h = self.drive(dial).await.expect("dial");
        let mut a = self.drive(accept).await.expect("accept");
        h.write_all(b"restart").await.unwrap();
        let echo = tokio::spawn(async move {
            let mut b = [0u8; 7];
            a.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"restart");
            a
        });
        let a = self.drive(echo).await;
        // Past smoltcp's 10 ms delayed ACK: the agent's ACK of the request
        // goes out and reaches the hub.
        self.idle(Duration::from_millis(500)).await;
        (h, a)
    }
}

/// Reads `n` bytes from `s` while the pair is stepped: the bytes, or the
/// read's error (EOF included).
async fn read_n(p: &mut Pair, mut s: TunnelStream, n: usize) -> Result<Vec<u8>, std::io::Error> {
    let t = tokio::spawn(async move {
        let mut b = vec![0u8; n];
        s.read_exact(&mut b).await.map(|_| b)
    });
    p.drive(t).await
}

// The bug: an idle call (the agent still working, nothing sent either way)
// lost its connection once smoltcp's 120 s timeout passed. With keep-alive
// both sockets probe the idle peer, it answers, and the connection holds
// well past the timeout; the late answer still arrives.
#[tokio::test]
async fn idle_connection_outlives_the_tcp_timeout() {
    let mut p = Pair::new();
    let (h, mut a) = p.connected().await;
    let from = p.hub_payloads.len();
    // Ten minutes of silence, in 5 s steps (shorter than the 15 s
    // keep-alive interval, so no probe is late).
    for _ in 0..120 {
        p.idle(Duration::from_secs(5)).await;
    }
    assert!(
        p.hub_probes(from) >= 30,
        "the hub sent {} keep-alive probes in 10 min",
        p.hub_probes(from)
    );
    let w = tokio::spawn(async move { a.write_all(b"done").await.map(|_| a) });
    let _a = p
        .drive(w)
        .await
        .expect("the agent's socket was aborted while idle");
    let got = read_n(&mut p, h, 4)
        .await
        .expect("the hub's socket was aborted while idle");
    assert_eq!(&got, b"done");
}

// A peer that stops answering is still given up: keep-alive only keeps a
// connection whose peer answers the probes, so the hub's socket ends at
// the timeout (counted from the agent's last packet), not later. Nothing
// is unacknowledged, so this is the keep-alive path (the hub probes, gets
// no answer), not the retransmission timeout.
#[tokio::test]
async fn dead_peer_is_given_up_at_the_tcp_timeout() {
    let mut p = Pair::new();
    let (h, _a) = p.connected().await;
    p.agent_alive = false;
    let from = p.hub_payloads.len();
    let read = tokio::spawn(async move {
        let mut s = h;
        let mut b = [0u8; 1];
        s.read(&mut b).await
    });
    let mut idle = Duration::ZERO;
    while !read.is_finished() {
        assert!(
            idle <= Duration::from_secs(125),
            "the dead peer's connection is still open after {idle:?}"
        );
        p.idle(Duration::from_secs(5)).await;
        idle += Duration::from_secs(5);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(
        idle >= Duration::from_secs(115),
        "given up after {idle:?}, before the timeout"
    );
    let sent = &p.hub_payloads[from..];
    assert!(
        sent.iter().all(|&n| n <= 1),
        "the hub retransmitted data, so this wasn't idle: {sent:?}"
    );
    assert!(
        p.hub_probes(from) >= 5,
        "the hub sent {} keep-alive probes before giving up",
        p.hub_probes(from)
    );
    let r = read.await.unwrap();
    assert!(
        !matches!(r, Ok(n) if n > 0),
        "the stream read data from a dead peer: {r:?}"
    );
}
