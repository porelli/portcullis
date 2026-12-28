//! internal/tunnel's netstack half (tunnel_test.go `TestTunnelRoundTrip`,
//! `TestTwoStacksIsolated`) and the smoltcp surface rules of W6 / W7: the
//! reachability surface against Go's vector (reachability_surface.json,
//! written by wg/internal/tunnel/oracle_test.go with a wireguard-go client
//! against a Go stack), the MSS, IPv6, the listening pool, half-close,
//! bulk transfer per role MTU and the D12 socket cap.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

#[path = "support/client.rs"]
mod client;
#[path = "support/vectors.rs"]
mod vector_files;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use client::{Client, Got};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use wg::netstack::{
    DialError, Net, NetConfig, TunnelListener, LINK_BUFFER_BUDGET, LINK_DIAL_BUFFER,
    LINK_TUNNEL_SOCKETS, PEOPLE_BUFFER_BUDGET, UDP_MAX_PAYLOAD,
};
use wg::tunnel::{self, Packets, PeerConfig, Stack, StackConfig};

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn sa(s: &str) -> SocketAddrV4 {
    s.parse().unwrap()
}

const KIB: usize = 1024;
const CLIENT_CAP: NetConfig = NetConfig {
    tcp_sockets: 256,
    buffer_budget: 256 * 32 * KIB,
    dial_buffer: 16 * KIB,
    per_source: None,
    rx_boost: 0,
    rx_boost_budget: 0,
};

/// A test config: `n` sockets, a budget of `n` × 32 KiB, 16 KiB dials,
/// no per-source cap.
fn cap_only(n: usize) -> NetConfig {
    NetConfig {
        tcp_sockets: n,
        buffer_budget: n * 32 * KIB,
        dial_buffer: 16 * KIB,
        per_source: None,
        rx_boost: 0,
        rx_boost_budget: 0,
    }
}

/// A stack with its netstack attached: (stack, public key, UDP endpoint).
fn stack(addr: &str, mtu: u16, cfg: NetConfig) -> (Arc<Stack>, [u8; 32], SocketAddr) {
    let key = tunnel::generate_key().unwrap();
    let public = tunnel::public_key_of(&key).unwrap();
    let s = Stack::new(StackConfig {
        private_key: key,
        listen_port: 0,
        address: ip(addr),
        mtu,
    })
    .unwrap();
    s.attach_netstack(cfg).unwrap();
    let ep = SocketAddr::from((Ipv4Addr::LOCALHOST, s.listen_port()));
    (Arc::new(s), public, ep)
}

/// A client stack's one peer: the server, at its endpoint, keepalive 1.
fn peer_with_endpoint(client: &Stack, server_pub: [u8; 32], server_ip: &str, ep: SocketAddr) {
    client
        .sync_peers(&[PeerConfig {
            public_key: server_pub,
            ip: ip(server_ip),
            endpoint: Some(ep),
            keepalive: 1,
        }])
        .unwrap();
}

fn peer(key: [u8; 32], addr: &str) -> PeerConfig {
    PeerConfig {
        public_key: key,
        ip: ip(addr),
        endpoint: None,
        keepalive: 0,
    }
}

/// An echo server on `port` (each connection copied back to itself).
fn echo(s: &Stack, port: u16) -> TunnelListener {
    s.listen_tcp(port).unwrap()
}

fn serve_echo(ln: TunnelListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(c) = ln.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(c);
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    })
}

/// Go `roundTrip`: dial, "ping", read it back, within `wait`.
async fn round_trip(s: &Stack, to: &str, wait: Duration) -> Result<(), String> {
    let job = async {
        let mut c = s.dial_tcp(sa(to), wait).await.map_err(|e| e.to_string())?;
        c.write_all(b"ping").await.map_err(|e| e.to_string())?;
        let mut b = [0u8; 4];
        c.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        if &b != b"ping" {
            return Err("echo differs".to_string());
        }
        Ok(())
    };
    match tokio::time::timeout(wait, job).await {
        Ok(r) => r,
        Err(_) => Err("timeout".to_string()),
    }
}

// TestTunnelRoundTrip.
#[tokio::test(flavor = "multi_thread")]
async fn test_tunnel_round_trip() {
    let (srv, srv_pub, srv_ep) = stack("10.77.0.1", 1280, NetConfig::people(1024));
    let (cli, cli_pub, _) = stack("10.77.0.2", 1280, CLIENT_CAP);
    srv.sync_peers(&[peer(cli_pub, "10.77.0.2")]).unwrap();
    peer_with_endpoint(&cli, srv_pub, "10.77.0.1", srv_ep);
    let _e = serve_echo(echo(&srv, 443));
    round_trip(&cli, "10.77.0.1:443", Duration::from_secs(10))
        .await
        .expect("round trip");
    let k = tunnel::key_string(&cli_pub);
    assert!(
        srv.handshakes().get(&k).is_some_and(|h| h.is_some()),
        "no handshake recorded for the client"
    );
    let st = srv.peer_stats();
    let p = &st[&k];
    assert!(p.rx > 0 && p.tx > 0 && p.handshake.is_some(), "{p:?}");
    assert_eq!(srv.public_key(), tunnel::key_string(&srv_pub));
}

// TestTwoStacksIsolated: two role stacks share no route, and a stack
// without a listener accepts nothing.
#[tokio::test(flavor = "multi_thread")]
async fn test_two_stacks_isolated() {
    let (people, people_pub, people_ep) = stack("10.213.0.1", 1280, NetConfig::people(1024));
    let (link, link_pub, link_ep) = stack("10.214.0.1", 1380, NetConfig::link(256, 8192));
    let (client, client_pub, _) = stack("10.213.0.5", 1280, CLIENT_CAP);
    let (worker, worker_pub, _) = stack("10.214.0.5", 1380, CLIENT_CAP);
    people
        .sync_peers(&[peer(client_pub, "10.213.0.5")])
        .unwrap();
    link.sync_peers(&[peer(worker_pub, "10.214.0.5")]).unwrap();
    peer_with_endpoint(&client, people_pub, "10.213.0.1", people_ep);
    peer_with_endpoint(&worker, link_pub, "10.214.0.1", link_ep);
    let _a = serve_echo(echo(&people, 443));
    let _b = serve_echo(echo(&worker, 443)); // a worker service link could dial

    let long = Duration::from_secs(10);
    round_trip(&client, "10.213.0.1:443", long)
        .await
        .expect("people baseline");
    round_trip(&link, "10.214.0.5:443", long)
        .await
        .expect("link baseline");
    let short = Duration::from_secs(2);
    assert!(
        round_trip(&people, "10.214.0.5:443", short).await.is_err(),
        "people stack reached a link peer"
    );
    assert!(
        round_trip(&people, "10.214.0.1:443", short).await.is_err(),
        "people stack reached the link stack"
    );
    assert!(
        round_trip(&client, "10.214.0.5:443", short).await.is_err(),
        "people client reached a link peer"
    );
    assert!(
        round_trip(&worker, "10.214.0.1:443", short).await.is_err(),
        "link stack accepted a connection"
    );
}

// --- raw packets on a netstack (no tunnel) ---

struct Raw {
    net: Arc<Net>,
    to_net: mpsc::Sender<Vec<u8>>,
    from_net: mpsc::Receiver<Vec<u8>>,
}

fn raw(addr: &str, mtu: u16, cfg: NetConfig) -> Raw {
    let (to_net, rx) = mpsc::channel(1024);
    let (tx, from_net) = mpsc::channel(1024);
    let net =
        Arc::new(Net::attach_packets(Packets { rx: rx.into(), tx }, ip(addr), mtu, cfg).unwrap());
    Raw {
        net,
        to_net,
        from_net,
    }
}

/// The TCP header of a packet (no IP options in what smoltcp sends).
fn th(p: &[u8]) -> &[u8] {
    &p[usize::from(p[0] & 0x0f) * 4..]
}

fn seq_of(p: &[u8]) -> u32 {
    let t = th(p);
    u32::from_be_bytes([t[4], t[5], t[6], t[7]])
}

fn sport_of(p: &[u8]) -> u16 {
    let t = th(p);
    u16::from_be_bytes([t[0], t[1]])
}

impl Raw {
    async fn send(&self, p: Vec<u8>) {
        self.to_net.send(p).await.unwrap();
    }

    async fn recv(&mut self, wait: Duration) -> Option<Vec<u8>> {
        tokio::time::timeout(wait, self.from_net.recv())
            .await
            .ok()
            .flatten()
    }

    /// Everything the netstack sends within `wait`.
    async fn drain(&mut self, wait: Duration) -> Vec<Vec<u8>> {
        let end = tokio::time::Instant::now() + wait;
        let mut out = Vec::new();
        while let Ok(Some(p)) = tokio::time::timeout_at(end, self.from_net.recv()).await {
            out.push(p);
        }
        out
    }

    /// The first packet within `wait` whose classifier key is `key` and
    /// class starts with `class` (others are skipped).
    async fn expect(&mut self, key: &str, class: &str, wait: Duration) -> Option<Vec<u8>> {
        let end = tokio::time::Instant::now() + wait;
        while let Ok(Some(p)) = tokio::time::timeout_at(end, self.from_net.recv()).await {
            let (k, c) = pk::classify(&p);
            if k == key && c.starts_with(class) {
                return Some(p);
            }
        }
        None
    }

    /// A full handshake from `src:sport` (SYN seq 1000) to the stack's
    /// `dport`: Some(the stack's next sequence number) once it answered
    /// the SYN-ACK and got the ACK.
    async fn connect(&mut self, src: Ipv4Addr, sport: u16, dport: u16) -> Option<u32> {
        let own = self.net.address();
        self.send(pk::tcp(src, own, sport, dport, pk::SYN, 1000, 0, true))
            .await;
        let sa = self
            .expect(
                &pk::tcp_key(own, dport, sport),
                "tcp SA",
                Duration::from_secs(2),
            )
            .await?;
        let next = seq_of(&sa).wrapping_add(1);
        self.send(pk::tcp(src, own, sport, dport, pk::ACK, 1001, next, false))
            .await;
        Some(next)
    }

    /// Sends one SYN from each `(src, sport)` to `dport`, then returns the
    /// distinct 4-tuples (client port) that got a SYN-ACK within `wait`
    /// and every other class seen.
    async fn syn_burst(
        &mut self,
        syns: &[(Ipv4Addr, u16)],
        dport: u16,
        wait: Duration,
    ) -> (BTreeSet<(Ipv4Addr, u16)>, Vec<String>) {
        let own = self.net.address();
        for &(src, sport) in syns {
            self.send(pk::tcp(src, own, sport, dport, pk::SYN, 1000, 0, true))
                .await;
        }
        let mut got = BTreeSet::new();
        let mut other = Vec::new();
        for p in self.drain(wait).await {
            let (_, c) = pk::classify(&p);
            if c.starts_with("tcp SA") {
                let to = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
                let t = th(&p);
                got.insert((to, u16::from_be_bytes([t[2], t[3]])));
            } else {
                other.push(c);
            }
        }
        (got, other)
    }
}

// MSS = MTU − 40 (W6), for both role MTUs.
#[tokio::test]
async fn mss_is_mtu_minus_40() {
    for (addr, mtu) in [("10.213.0.1", 1280u16), ("10.214.0.1", 1380)] {
        let mut r = raw(addr, mtu, NetConfig::people(1024));
        let _ln = r.net.listen_tcp(443).unwrap();
        let src = ip("10.213.0.5");
        r.send(pk::tcp(src, ip(addr), 40000, 443, pk::SYN, 1000, 0, true))
            .await;
        let got = r.recv(Duration::from_secs(2)).await.expect("no SYN-ACK");
        let (_, class) = pk::classify(&got);
        assert_eq!(class, format!("tcp SA mss={}", mtu - 40), "{addr}");
    }
}

// Every IPv6 packet is dropped before the interface (W6); IPv4 still answers.
#[tokio::test]
async fn ipv6_dropped() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let _u = r.net.listen_udp(53).unwrap();
    let _t = r.net.listen_tcp(443).unwrap();
    // IPv6 echo, UDP to 53 and a TCP SYN to 443, to the stack's v4-mapped
    // address and to fd00::1.
    for dst in ["fd00::1", "::ffff:10.213.0.1"] {
        let dst: std::net::Ipv6Addr = dst.parse().unwrap();
        for (next, body) in [
            (58u8, vec![128u8, 0, 0, 0, 0, 7, 0, 1]),
            (
                17,
                vec![0x9c, 0x41, 0, 53, 0, 13, 0, 0, b'p', b'r', b'o', b'b', b'e'],
            ),
            (
                6,
                pk::tcp_segment(
                    ip("10.213.0.5"),
                    ip("10.213.0.1"),
                    40000,
                    443,
                    pk::SYN,
                    1,
                    0,
                    true,
                ),
            ),
        ] {
            r.send(pk::ipv6(dst, next, &body)).await;
        }
    }
    let got = r.drain(Duration::from_millis(500)).await;
    assert!(got.is_empty(), "answered IPv6: {got:02x?}");
    r.send(pk::icmp(
        ip("10.213.0.5"),
        ip("10.213.0.1"),
        8,
        0,
        7,
        1,
        &[0; 8],
    ))
    .await;
    let got = r.recv(Duration::from_secs(2)).await.expect("no echo reply");
    assert_eq!(pk::classify(&got).1, "icmp 0/0");
}

// D12: the people cap is MaxPerProvider + 64, link's the stream caps +
// 2000; `cap` connections complete, and at the cap a SYN to an open port
// is dropped (never an RST) and a dial is refused.
#[tokio::test]
async fn socket_cap_d12() {
    assert_eq!(NetConfig::people(1024).tcp_sockets, 1088);
    assert_eq!(NetConfig::link(256, 8192).tcp_sockets, 10448);
    let cap = 40usize;
    let mut r = raw("10.213.0.1", 1280, cap_only(cap));
    let _ln = r.net.listen_tcp(443).unwrap();
    for i in 0..cap {
        let src = Ipv4Addr::new(10, 213, 0, 5 + (i / 10) as u8);
        assert!(
            r.connect(src, 30000 + i as u16, 443).await.is_some(),
            "connection {i} of {cap} not answered"
        );
    }
    // One more, from a fresh address and port: no SYN-ACK, no RST.
    let (got, other) = r
        .syn_burst(
            &[(ip("10.213.0.99"), 31000)],
            443,
            Duration::from_millis(500),
        )
        .await;
    assert!(got.is_empty(), "a SYN-ACK past the cap");
    assert!(
        other
            .iter()
            .all(|c| c == "tcp A" || c.starts_with("tcp SA")),
        "something but ACKs / retransmits at the cap: {other:?}"
    );
    // A dial at the cap is refused at once.
    let t = Instant::now();
    let e = r
        .net
        .dial_tcp(sa("10.213.0.5:9"), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(e, DialError::Refused);
    assert!(t.elapsed() < Duration::from_secs(1));
}

// Task M fix round 1, minor 2: with the governor out of room, the listen
// pool's upkeep after every packet checks the fit first and counts
// nothing (before: every packet built a socket and counted a refusal in
// wg_governor_refused_total); a SYN that finds no listening socket is an
// admission refused and is counted once.
#[tokio::test]
async fn governor_refused_counts_admissions_not_packets() {
    use wg::governor::{Config, Governor, Role, NETSTACK_SOCKET_COST};
    let per = 2 * 16 * 1024 + NETSTACK_SOCKET_COST;
    let g = Governor::with_config(Config {
        floors: [0, 2 * per, 0],
        reserves: [0; 3],
        pool: 0,
        share: 0,
    });
    let (to_net, rx) = mpsc::channel(1024);
    let (tx, mut from_net) = mpsc::channel(1024);
    let own = ip("10.213.0.1");
    let net = Net::attach_packets_governed(
        Packets { rx: rx.into(), tx },
        own,
        1280,
        NetConfig::people(1024),
        g.lease(Role::People),
    )
    .unwrap();
    let _ln = net.listen_tcp(443).unwrap();
    assert_eq!(g.used(Role::People), 2 * per, "two of the pool's eight");
    let src = ip("10.213.0.2");
    for i in 0..200u16 {
        to_net
            .send(pk::icmp(src, own, 8, 0, 7, i, b"ping"))
            .await
            .unwrap();
    }
    // Every echo answered: every packet was processed.
    let mut replies = 0;
    let end = tokio::time::Instant::now() + Duration::from_secs(5);
    while replies < 200 {
        match tokio::time::timeout_at(end, from_net.recv()).await {
            Ok(Some(p)) if pk::classify(&p).1.starts_with("icmp") => replies += 1,
            Ok(Some(_)) => {}
            _ => break,
        }
    }
    assert!(replies > 0, "no echo answered");
    assert_eq!(
        g.refused(Role::People),
        0,
        "{replies} packets counted nothing"
    );
    // Two SYNs take the two listening sockets; the third finds none and
    // its refill is refused: one admission refused.
    for sport in [40001u16, 40002, 40003] {
        to_net
            .send(pk::tcp(src, own, sport, 443, pk::SYN, 1000, 0, true))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    while from_net.try_recv().is_ok() {}
    assert_eq!(g.refused(Role::People), 1);
    assert_eq!(g.used(Role::People), 2 * per);
}

// I4: every TCP socket's buffers are charged to the role's budget. The
// people cap × 32 KiB fits its budget (the cap binds first); the link
// budget allows LINK_TUNNEL_SOCKETS dials of 8 KiB each way (user-approved
// 2026-12-23, D12), well below the link cap; at the budget a dial is
// refused at once.
#[tokio::test]
async fn buffer_budget_refuses_dials() {
    let people = NetConfig::people(1024);
    assert_eq!(people.buffer_budget, PEOPLE_BUFFER_BUDGET);
    assert!(people.tcp_sockets * 32 * KIB <= people.buffer_budget);
    let link = NetConfig::link(256, 8192);
    assert_eq!(link.buffer_budget, LINK_BUFFER_BUDGET);
    assert_eq!(link.dial_buffer, LINK_DIAL_BUFFER);
    assert_eq!(LINK_TUNNEL_SOCKETS, 3072);
    assert_eq!(
        LINK_BUFFER_BUDGET,
        LINK_TUNNEL_SOCKETS * 2 * LINK_DIAL_BUFFER
    );
    assert_eq!(LINK_BUFFER_BUDGET, 48 << 20);
    // Both budgets within W6's 128 MiB, the edge's buffers aside.
    const { assert!(PEOPLE_BUFFER_BUDGET + LINK_BUFFER_BUDGET < 128 << 20) };

    // A budget of 4 dials of 16 KiB each way, a cap far above it.
    let r = raw(
        "10.214.0.1",
        1380,
        NetConfig {
            tcp_sockets: 1000,
            buffer_budget: 4 * 32 * KIB,
            dial_buffer: 16 * KIB,
            per_source: None,
            rx_boost: 0,
            rx_boost_budget: 0,
        },
    );
    let mut held = Vec::new();
    for i in 0..4u16 {
        let n = r.net.clone();
        held.push(tokio::spawn(async move {
            n.dial_tcp(
                SocketAddrV4::new(ip("10.214.0.5"), 9000 + i),
                Duration::from_secs(5),
            )
            .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let t = Instant::now();
    let e = r
        .net
        .dial_tcp(sa("10.214.0.5:9"), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(e, DialError::Refused);
    assert!(t.elapsed() < Duration::from_secs(1));
    // The budget comes back when a dial ends.
    held.remove(0).abort();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let e = r
        .net
        .dial_tcp(sa("10.214.0.5:9"), Duration::from_millis(300))
        .await
        .unwrap_err();
    assert_eq!(
        e,
        DialError::Timeout,
        "the refunded budget was not reusable"
    );
}

// 64 concurrent connections from one client to one port all complete (the
// pool of 8 refills as SYNs take its sockets), each a working echo. One
// source holds at most 16 half-open sockets per port (I5), so SYNs past
// the 16th in flight wait for the client's retransmission: completion is
// asserted within the round trips' 10 s, not a timing.
#[tokio::test(flavor = "multi_thread")]
async fn listen_pool_absorbs_syn_burst_64() {
    let (srv, srv_pub, srv_ep) = stack("10.213.0.1", 1280, NetConfig::people(1024));
    let (cli, cli_pub, _) = stack("10.213.0.5", 1280, CLIENT_CAP);
    srv.sync_peers(&[peer(cli_pub, "10.213.0.5")]).unwrap();
    peer_with_endpoint(&cli, srv_pub, "10.213.0.1", srv_ep);
    let _e = serve_echo(echo(&srv, 443));
    round_trip(&cli, "10.213.0.1:443", Duration::from_secs(10))
        .await
        .expect("warm-up");
    let t = Instant::now();
    let mut jobs = Vec::new();
    for _ in 0..64 {
        let cli = cli.clone();
        jobs.push(tokio::spawn(async move {
            round_trip(&cli, "10.213.0.1:443", Duration::from_secs(10)).await
        }));
    }
    let mut failed = 0;
    for j in jobs {
        if j.await.unwrap().is_err() {
            failed += 1;
        }
    }
    assert_eq!(failed, 0, "{failed} of 64 failed");
    eprintln!("64 connections in {:?}", t.elapsed());
}

// The 16 SYNs one source may have half-open at once all get their SYN-ACK
// at once: no SYN waits for a retransmission there (pool refills between
// two SYNs).
#[tokio::test]
async fn listen_pool_absorbs_16_without_retransmission() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let _ln = r.net.listen_tcp(443).unwrap();
    let syns: Vec<(Ipv4Addr, u16)> = (0..16).map(|i| (ip("10.213.0.5"), 32000 + i)).collect();
    let (got, other) = r.syn_burst(&syns, 443, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 16, "{other:?}");
    assert!(other.is_empty(), "{other:?}");
}

// close_write sends a FIN (gonet's CloseWrite): the other side reads EOF
// and can still answer; then its close ends the stream.
#[tokio::test(flavor = "multi_thread")]
async fn close_write_sends_fin() {
    let (srv, srv_pub, srv_ep) = stack("10.213.0.1", 1280, NetConfig::people(1024));
    let (cli, cli_pub, _) = stack("10.213.0.5", 1280, CLIENT_CAP);
    srv.sync_peers(&[peer(cli_pub, "10.213.0.5")]).unwrap();
    peer_with_endpoint(&cli, srv_pub, "10.213.0.1", srv_ep);
    let ln = srv.listen_tcp(443).unwrap();
    let server = tokio::spawn(async move {
        let mut c = ln.accept().await.unwrap();
        assert_eq!(c.peer_addr().ip(), &ip("10.213.0.5"));
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap(); // ends at the FIN
        c.write_all(b"xyz").await.unwrap();
        c.close();
        got
    });
    let mut c = cli
        .dial_tcp(sa("10.213.0.1:443"), Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(c.peer_addr(), sa("10.213.0.1:443"));
    c.write_all(b"abc").await.unwrap();
    c.close_write();
    let mut back = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut back))
        .await
        .expect("no EOF after the server's close")
        .unwrap();
    assert_eq!(back, b"xyz");
    let got = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"abc");
}

// 1 MiB through the tunnel and back, for each role's MTU (people 1280,
// link 1380), the bytes intact.
#[tokio::test(flavor = "multi_thread")]
async fn one_mib_round_trip_each_role() {
    for (net, mtu, cfg) in [
        ("10.213.0", 1280u16, NetConfig::people(1024)),
        ("10.214.0", 1380, NetConfig::link(256, 8192)),
    ] {
        let s_ip = format!("{net}.1");
        let c_ip = format!("{net}.5");
        let (srv, srv_pub, srv_ep) = stack(&s_ip, mtu, cfg);
        let (cli, cli_pub, _) = stack(&c_ip, mtu, CLIENT_CAP);
        srv.sync_peers(&[peer(cli_pub, &c_ip)]).unwrap();
        peer_with_endpoint(&cli, srv_pub, &s_ip, srv_ep);
        let _e = serve_echo(echo(&srv, 443));
        let data: Vec<u8> = (0..(1u32 << 20)).map(|i| (i * 7 + i / 251) as u8).collect();
        let t = Instant::now();
        let c = cli
            .dial_tcp(sa(&format!("{s_ip}:443")), Duration::from_secs(10))
            .await
            .unwrap();
        let (mut r, mut w) = tokio::io::split(c);
        let out = data.clone();
        let writer = tokio::spawn(async move {
            w.write_all(&out).await.unwrap();
            w.shutdown().await.unwrap();
            w
        });
        let mut back = Vec::new();
        tokio::time::timeout(Duration::from_secs(60), r.read_to_end(&mut back))
            .await
            .expect("1 MiB round trip timed out")
            .unwrap();
        let _w = writer.await.unwrap();
        assert!(back == data, "{net}: {} bytes back, differ", back.len());
        eprintln!("{net} (MTU {mtu}): 1 MiB round trip in {:?}", t.elapsed());
    }
}

// --- fix round 1: close, fragments, half-open limits, dial errors ---

/// An accepted connection on the people stack from 10.213.0.5:`sport`
/// that sent "hello" (acknowledged by the stack): (raw, stream, stack's
/// next sequence number).
async fn accepted_with_data(sport: u16) -> (Raw, wg::netstack::TunnelStream, TunnelListener, u32) {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let ln = r.net.listen_tcp(443).unwrap();
    let (src, own) = (ip("10.213.0.5"), ip("10.213.0.1"));
    let next = r.connect(src, sport, 443).await.expect("handshake");
    let c = tokio::time::timeout(Duration::from_secs(2), ln.accept())
        .await
        .unwrap()
        .unwrap();
    r.send(pk::tcp_data(
        src,
        own,
        sport,
        443,
        pk::PSH | pk::ACK,
        1001,
        next,
        b"hello",
    ))
    .await;
    // The stack's ACK of the 5 bytes.
    let key = pk::tcp_key(own, 443, sport);
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        let p = r
            .expect(&key, "tcp A", end - Instant::now())
            .await
            .expect("no ACK of the data");
        let t = th(&p);
        if u32::from_be_bytes([t[8], t[9], t[10], t[11]]) == 1006 {
            break;
        }
    }
    (r, c, ln, next)
}

// I1: closing a stream whose received data is unread resets it (RST+ACK,
// gVisor endpoint.go:2550-2551), no FIN.
#[tokio::test]
async fn close_with_unread_data_resets() {
    let (mut r, c, _ln, _) = accepted_with_data(41000).await;
    c.close();
    let key = pk::tcp_key(ip("10.213.0.1"), 443, 41000);
    let got: Vec<String> = r
        .drain(Duration::from_millis(500))
        .await
        .iter()
        .filter(|p| pk::classify(p).0 == key)
        .map(|p| pk::classify(p).1)
        .filter(|c| c != "tcp A")
        .collect();
    assert_eq!(got, vec!["tcp RA".to_string()], "{got:?}");
}

// I1: once everything received was read, close is a FIN.
#[tokio::test]
async fn close_after_reading_sends_fin() {
    let (mut r, mut c, _ln, _) = accepted_with_data(41001).await;
    let mut b = [0u8; 5];
    c.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"hello");
    c.close();
    let key = pk::tcp_key(ip("10.213.0.1"), 443, 41001);
    let got: Vec<String> = r
        .drain(Duration::from_millis(500))
        .await
        .iter()
        .filter(|p| pk::classify(p).0 == key)
        .map(|p| pk::classify(p).1)
        .filter(|c| c != "tcp A")
        .collect();
    assert_eq!(got, vec!["tcp FA".to_string()], "{got:?}");
}

// A connection whose peer stops acknowledging is given up after smoltcp's
// 120 s without a packet: gVisor sends no RST on its retransmission
// timeout (connect.go:1076-1077, ErrTimeout), smoltcp would. The stream
// then reads a reset. (Runs ~2 min, alongside the surface tests.)
#[tokio::test]
async fn tcp_timeout_sends_no_rst() {
    let (mut r, mut c, _ln, _) = accepted_with_data(41002).await;
    let mut b = [0u8; 5];
    c.read_exact(&mut b).await.unwrap();
    c.write_all(b"never acknowledged").await.unwrap();
    let key = pk::tcp_key(ip("10.213.0.1"), 443, 41002);
    let got: Vec<String> = r
        .drain(Duration::from_secs(126))
        .await
        .iter()
        .filter(|p| pk::classify(p).0 == key)
        .map(|p| pk::classify(p).1)
        .collect();
    assert!(!got.is_empty(), "no retransmission seen");
    assert!(
        got.iter().all(|c| !c.contains('R')),
        "an RST at the timeout: {got:?}"
    );
    let e = tokio::time::timeout(Duration::from_secs(2), c.read(&mut b))
        .await
        .expect("the stream did not end at the timeout")
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
}

// I2: a 4096-byte datagram (a large EDNS answer) is reassembled inbound
// and fragmented outbound at the role's MTU; send_to refuses what the
// fragmentation buffer can't hold instead of dropping it after Ok.
#[tokio::test]
async fn udp_4096_fragmented_both_ways() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let u = r.net.listen_udp(53).unwrap();
    let (src, own) = (ip("10.213.0.5"), ip("10.213.0.1"));
    let data: Vec<u8> = (0..4096u32).map(|i| (i * 13 + 7) as u8).collect();
    let dgram = pk::udp_datagram(src, own, 40000, 53, &data);
    for f in pk::frags(src, own, 17, 0x4242, &dgram, &[1200, 2400, 3600]) {
        r.send(f).await;
    }
    let mut buf = vec![0u8; 8192];
    let (n, from) = tokio::time::timeout(Duration::from_secs(2), u.recv_from(&mut buf))
        .await
        .expect("4096-byte datagram not reassembled")
        .unwrap();
    assert_eq!(from, sa("10.213.0.5:40000"));
    assert!(buf[..n] == data[..], "{n} bytes, differ");

    u.send_to(&data, from).await.unwrap();
    let got = r.drain(Duration::from_millis(500)).await;
    assert!(got.len() >= 4, "{} packets", got.len());
    let mut whole = vec![0u8; 0];
    for p in &got {
        assert!(p.len() <= 1280, "a fragment over the MTU: {}", p.len());
        let off = usize::from(u16::from_be_bytes([p[6], p[7]]) & 0x1fff) * 8;
        let body = &p[usize::from(p[0] & 0x0f) * 4..];
        if whole.len() < off + body.len() {
            whole.resize(off + body.len(), 0);
        }
        whole[off..off + body.len()].copy_from_slice(body);
    }
    assert_eq!(whole.len(), 8 + 4096);
    assert!(whole[8..] == data[..], "the reassembled answer differs");

    let big = vec![0u8; UDP_MAX_PAYLOAD + 1];
    let e = u.send_to(&big, from).await.unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        u.send_to(&big[..UDP_MAX_PAYLOAD], from).await.unwrap(),
        UDP_MAX_PAYLOAD
    );
}

// I2: four datagrams are reassembled at once: a peer's never-completed
// fragments don't hold the only slot.
#[tokio::test]
async fn reassembly_not_held_by_one_peer() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let u = r.net.listen_udp(53).unwrap();
    let own = ip("10.213.0.1");
    // Three first fragments that never complete.
    for i in 0..3u8 {
        let src = Ipv4Addr::new(10, 213, 0, 20 + i);
        let d = pk::udp_datagram(src, own, 40000, 53, &[i; 2000]);
        r.send(pk::frags(src, own, 17, 0x5000 + u16::from(i), &d, &[1000]).remove(0))
            .await;
    }
    let src = ip("10.213.0.5");
    let d = pk::udp_datagram(src, own, 40000, 53, &[9u8; 2000]);
    for f in pk::frags(src, own, 17, 0x5100, &d, &[1000]) {
        r.send(f).await;
    }
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), u.recv_from(&mut buf))
        .await
        .expect("a complete datagram was not reassembled")
        .unwrap();
    assert_eq!(n, 2000);
    let _ = r.drain(Duration::from_millis(50)).await;
}

// I3: a TCP header split across fragments never reaches the interface: a
// first fragment without the flags, a fragment at offset 1 rewriting
// them; a first fragment holding the flags still works.
#[tokio::test]
async fn tcp_split_header_fragments_dropped() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let _ln = r.net.listen_tcp(443).unwrap();
    let (src, own) = (ip("10.213.0.5"), ip("10.213.0.1"));
    let syn = pk::tcp_segment(src, own, 40008, 443, pk::SYN, 1000, 0, true);
    for f in pk::frags(src, own, 6, 0x600, &syn, &[8]) {
        r.send(f).await;
    }
    let fin9 = pk::tcp_segment(src, own, 40008, 9, pk::FIN, 1000, 0, false);
    for f in pk::frags(src, own, 6, 0x601, &fin9, &[8]) {
        r.send(f).await;
    }
    for (port, flags, id) in [(443u16, pk::SYN, 0x602u16), (9, pk::FIN, 0x603)] {
        let ack = pk::tcp_segment(src, own, 40009, port, pk::ACK, 1000, 1, true);
        let seg = pk::tcp_segment(src, own, 40009, port, flags, 1000, 0, true);
        r.send(pk::ipv4(src, own, 6, id, 0x2000, 64, &[], &ack[..16]))
            .await;
        r.send(pk::ipv4(src, own, 6, id, 1, 64, &[], &seg[8..]))
            .await;
    }
    let got = r.drain(Duration::from_millis(500)).await;
    assert!(
        got.is_empty(),
        "answered a split header: {:?}",
        got.iter().map(|p| pk::classify(p)).collect::<Vec<_>>()
    );
    // R3: every fragmented TCP segment is dropped, a first fragment with
    // the whole header included (Go answers syn_fragments_443); the same
    // SYN unfragmented opens.
    for (cut, id) in [(16usize, 0x604u16), (24, 0x605)] {
        for f in pk::frags(
            src,
            own,
            6,
            id,
            &pk::tcp_segment(src, own, 40010, 443, pk::SYN, 1000, 0, true),
            &[cut],
        ) {
            r.send(f).await;
        }
    }
    let got = r.drain(Duration::from_millis(500)).await;
    assert!(
        got.is_empty(),
        "answered a fragmented SYN: {:?}",
        got.iter().map(|p| pk::classify(p)).collect::<Vec<_>>()
    );
    r.send(pk::tcp(src, own, 40010, 443, pk::SYN, 1000, 0, true))
        .await;
    assert!(r
        .expect(
            &pk::tcp_key(own, 443, 40010),
            "tcp SA",
            Duration::from_secs(2)
        )
        .await
        .is_some());
}

// I5: one source holds at most 16 half-open sockets on a port; another
// peer still connects while it floods.
#[tokio::test]
async fn half_open_flood_does_not_block_other_peer() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let _ln = r.net.listen_tcp(443).unwrap();
    let flood: Vec<(Ipv4Addr, u16)> = (0..200).map(|i| (ip("10.213.0.5"), 20000 + i)).collect();
    let (got, other) = r.syn_burst(&flood, 443, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 16, "{other:?}");
    assert!(other.is_empty(), "{other:?}");
    assert!(
        r.connect(ip("10.213.0.6"), 21000, 443).await.is_some(),
        "a second peer was blocked by the flood"
    );
}

// I5: a port holds at most 64 half-open sockets, whoever sends them.
#[tokio::test]
async fn half_open_per_port_64() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let _ln = r.net.listen_tcp(443).unwrap();
    let mut syns = Vec::new();
    for s in 0..6u8 {
        for i in 0..16u16 {
            syns.push((
                Ipv4Addr::new(10, 213, 0, 10 + s),
                22000 + u16::from(s) * 100 + i,
            ));
        }
    }
    let (got, other) = r.syn_burst(&syns, 443, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 64, "{other:?}");
    assert!(other.is_empty(), "{other:?}");
}

// I5: a half-open socket is forgotten after 8 s, silently (no RST): the
// source gets its slots back.
#[tokio::test]
async fn half_open_expires_silently() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let _ln = r.net.listen_tcp(443).unwrap();
    let syns: Vec<(Ipv4Addr, u16)> = (0..17).map(|i| (ip("10.213.0.5"), 23000 + i)).collect();
    let (got, _) = r.syn_burst(&syns, 443, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 16);
    // Until the expiry: only SYN-ACK retransmissions.
    let wait = r.drain(Duration::from_millis(8_000 + 1_500)).await;
    let classes: Vec<String> = wait.iter().map(|p| pk::classify(p).1).collect();
    assert!(
        classes.iter().all(|c| c.starts_with("tcp SA")),
        "something but SYN-ACK retransmissions: {classes:?}"
    );
    let (got, other) = r
        .syn_burst(
            &[(ip("10.213.0.5"), 23100)],
            443,
            Duration::from_millis(300),
        )
        .await;
    assert_eq!(got.len(), 1, "no slot back after the expiry: {other:?}");
    assert!(
        other.iter().all(|c| c.starts_with("tcp SA")),
        "an RST for an expired half-open socket: {other:?}"
    );
}

// I6: each DialError. Timeout: a silent destination, and nothing but SYNs
// sent (gVisor sends no RST for a dial it gives up on).
#[tokio::test]
async fn dial_timeout_is_silent() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let e = r
        .net
        .dial_tcp(sa("10.213.0.5:9"), Duration::from_millis(500))
        .await
        .unwrap_err();
    assert_eq!(e, DialError::Timeout);
    let classes: Vec<String> = r
        .drain(Duration::from_millis(500))
        .await
        .iter()
        .map(|p| pk::classify(p).1)
        .collect();
    assert!(!classes.is_empty());
    assert!(
        classes.iter().all(|c| c.starts_with("tcp S ")),
        "not only SYNs: {classes:?}"
    );
}

/// A dial from the people stack to 10.213.0.5:9 in a task, and its SYN.
async fn dial_and_syn(r: &mut Raw) -> (tokio::task::JoinHandle<Result<(), DialError>>, Vec<u8>) {
    let n = r.net.clone();
    let d = tokio::spawn(async move {
        n.dial_tcp(sa("10.213.0.5:9"), Duration::from_secs(10))
            .await
            .map(|_| ())
    });
    let syn = r.recv(Duration::from_secs(2)).await.expect("no SYN");
    assert!(pk::classify(&syn).1.starts_with("tcp S "));
    (d, syn)
}

// I6: Refused by an RST.
#[tokio::test]
async fn dial_refused_by_rst() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let (d, syn) = dial_and_syn(&mut r).await;
    let (peer, own) = (ip("10.213.0.5"), ip("10.213.0.1"));
    r.send(pk::tcp(
        peer,
        own,
        9,
        sport_of(&syn),
        pk::RST | pk::ACK,
        0,
        seq_of(&syn) + 1,
        false,
    ))
    .await;
    let e = tokio::time::timeout(Duration::from_secs(1), d)
        .await
        .expect("an RST did not end the dial")
        .unwrap()
        .unwrap_err();
    assert_eq!(e, DialError::Refused);
}

// I6: Refused by an ICMP destination unreachable quoting the SYN (gVisor
// endpoint.go:2964-2974), not by one whose quote has another sequence
// number, nor by fragmentation needed; nothing is sent back.
#[tokio::test]
async fn dial_refused_by_icmp_unreachable() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let (mut d, syn) = dial_and_syn(&mut r).await;
    let (peer, own) = (ip("10.213.0.5"), ip("10.213.0.1"));
    let mut forged = syn[..28].to_vec();
    let s = seq_of(&syn).wrapping_add(1).to_be_bytes();
    forged[24..28].copy_from_slice(&s);
    r.send(pk::icmp(peer, own, 3, 3, 0, 0, &forged)).await;
    r.send(pk::icmp(peer, own, 3, 4, 0, 1280, &syn[..28])).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), &mut d)
            .await
            .is_err(),
        "a forged or frag-needed ICMP ended the dial"
    );
    r.send(pk::icmp(peer, own, 3, 1, 0, 0, &syn[..28])).await;
    let e = tokio::time::timeout(Duration::from_secs(1), d)
        .await
        .expect("ICMP host unreachable did not end the dial")
        .unwrap()
        .unwrap_err();
    assert_eq!(e, DialError::Refused);
    let classes: Vec<String> = r
        .drain(Duration::from_millis(300))
        .await
        .iter()
        .map(|p| pk::classify(p).1)
        .collect();
    assert!(
        classes.iter().all(|c| c.starts_with("tcp S ")),
        "sent something for the failed dial: {classes:?}"
    );
}

// I6: Cancelled when the netstack closes during the dial.
#[tokio::test]
async fn dial_cancelled_by_close() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let (d, _) = dial_and_syn(&mut r).await;
    r.net.close();
    let e = tokio::time::timeout(Duration::from_secs(1), d)
        .await
        .expect("close did not end the dial")
        .unwrap()
        .unwrap_err();
    assert_eq!(e, DialError::Cancelled);
}

// M1: the device going away stops the netstack: waiting accepts return.
#[tokio::test]
async fn netstack_stops_when_device_goes() {
    let r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let ln = r.net.listen_tcp(443).unwrap();
    let Raw {
        net,
        to_net,
        from_net,
    } = r;
    let acc = tokio::spawn(async move { ln.accept().await.map(|_| ()) });
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(to_net);
    let e = tokio::time::timeout(Duration::from_secs(2), acc)
        .await
        .expect("accept still waiting after the device went")
        .unwrap()
        .unwrap_err();
    assert_eq!(e, wg::netstack::NetError::Closed);
    assert!(net.listen_udp(53).is_err());
    drop(from_net);
}

// M5: the ICMP error limiter (gVisor's 1000/s, burst 50) limits: 200
// datagrams to a closed port get at most the burst plus the rate over the
// time the limiter could have refilled (R9: from before the first
// datagram was sent to the last answer, so a slow, loaded run — the full
// suite in parallel — only widens the bound, never fails it). The bucket
// itself is checked exactly in iface.rs's unit test.
#[tokio::test]
async fn icmp_limiter_limits() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let (src, own) = (ip("10.213.0.5"), ip("10.213.0.1"));
    let start = Instant::now();
    for i in 0..200u16 {
        r.send(pk::udp(src, own, 30000 + i, 9, b"probe")).await;
    }
    let mut n = 0usize;
    let mut last = start;
    let end = tokio::time::Instant::now() + Duration::from_millis(500);
    while let Ok(Some(p)) = tokio::time::timeout_at(end, r.from_net.recv()).await {
        if pk::classify(&p).1 == "icmp 3/3" {
            n += 1;
            last = Instant::now();
        }
    }
    let span = last.duration_since(start).as_secs_f64();
    let allowed = 50.0 + 1000.0 * span + 1.0;
    assert!(n >= 50, "{n} answers: under the burst");
    assert!(
        n as f64 <= allowed,
        "{n} answers in {span:.4} s, at most {allowed:.1}"
    );
    if allowed < 200.0 {
        assert!(n < 200, "{n} answers in {span:.4} s: not limited");
    }
}

// --- fix round 2 ---

/// Sends `src`'s fragmented 2000-byte datagram to port 53 (`complete`:
/// both fragments, else the first only).
async fn udp_frags(r: &Raw, src: Ipv4Addr, id: u16, complete: bool) {
    let own = r.net.address();
    let d = pk::udp_datagram(src, own, 40000, 53, &[id as u8; 2000]);
    let fs = pk::frags(src, own, 17, id, &d, &[1000]);
    let n = if complete { fs.len() } else { 1 };
    for f in fs.into_iter().take(n) {
        r.send(f).await;
    }
}

async fn reassembled(u: &wg::netstack::TunnelUdp) -> Option<(usize, SocketAddrV4)> {
    let mut buf = vec![0u8; 4096];
    tokio::time::timeout(Duration::from_secs(2), u.recv_from(&mut buf))
        .await
        .ok()
        .map(|r| r.unwrap())
}

// R1: one peer flooding never-completed first fragments with new IP ids
// holds one reassembly at a time (smoltcp's 4 slots are shared): another
// peer's datagram is reassembled during the flood; the slots free after
// the 4 s timeout, and the flooder (its refused keys poisoned, fix round
// 4) gets through again 30 s after its last fragment.
#[tokio::test]
async fn reassembly_flood_one_per_source() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let u = r.net.listen_udp(53).unwrap();
    let (a, b) = (ip("10.213.0.30"), ip("10.213.0.5"));
    for id in 0x7000..0x7010u16 {
        udp_frags(&r, a, id, false).await;
    }
    // A's second datagram, complete, is refused while its first is held.
    udp_frags(&r, a, 0x7100, true).await;
    udp_frags(&r, b, 0x5100, true).await;
    let (n, from) = reassembled(&u)
        .await
        .expect("B not reassembled during A's flood");
    assert_eq!((n, from), (2000, sa("10.213.0.5:40000")));
    assert!(
        reassembled(&u).await.is_none(),
        "A's second datagram reassembled while its first was held"
    );
    // Three more sources fill the other slots; a fifth is refused.
    for i in 0..3u8 {
        udp_frags(&r, Ipv4Addr::new(10, 213, 0, 40 + i), 0x7200, false).await;
    }
    udp_frags(&r, ip("10.213.0.6"), 0x5200, true).await;
    assert!(
        reassembled(&u).await.is_none(),
        "more than 4 reassemblies held"
    );
    // After the 4 s timeout the slots are free: B is reassembled again. A
    // refused 16 keys (fix round 4, G1: each a 30 s tombstone), so its
    // timed-out first key blocks the whole source (TOMBS_PER_SOURCE), and
    // each of its fragments renews the block.
    tokio::time::sleep(Duration::from_millis(4_500)).await;
    udp_frags(&r, a, 0x7300, true).await;
    udp_frags(&r, b, 0x5300, true).await;
    let (n, from) = reassembled(&u)
        .await
        .expect("B not reassembled after the timeout");
    assert_eq!((n, from), (2000, sa("10.213.0.5:40000")));
    assert!(
        reassembled(&u).await.is_none(),
        "A reassembled with its tombstones full"
    );
    // 30 s after A's last fragment everything of A has expired.
    tokio::time::sleep(Duration::from_millis(29_000)).await;
    udp_frags(&r, a, 0x7400, true).await;
    let (n, from) = reassembled(&u)
        .await
        .expect("A not reassembled 30 s after its last fragment");
    assert_eq!((n, from), (2000, sa("10.213.0.30:40000")));
    let _ = r.drain(Duration::from_millis(50)).await;
}

// Reassembly isn't capped at the 8192-byte initial buffer (smoltcp's
// alloc buffers grow): a 12000-byte datagram is delivered whole.
#[tokio::test]
async fn reassembly_beyond_8192() {
    let r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let u = r.net.listen_udp(53).unwrap();
    let (src, own) = (ip("10.213.0.5"), ip("10.213.0.1"));
    let data: Vec<u8> = (0..12000u32).map(|i| (i * 7 + 3) as u8).collect();
    let d = pk::udp_datagram(src, own, 40000, 53, &data);
    let cuts: Vec<usize> = (1..10).map(|i| i * 1200).collect();
    for f in pk::frags(src, own, 17, 0x6100, &d, &cuts) {
        r.send(f).await;
    }
    let mut buf = vec![0u8; 16384];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), u.recv_from(&mut buf))
        .await
        .expect("12000-byte datagram not reassembled")
        .unwrap();
    assert!(buf[..n] == data[..], "{n} bytes, differ");
}

/// One fragment of `payload` (an IP payload) at `off`.
fn frag_at(src: Ipv4Addr, proto: u8, id: u16, payload: &[u8], off: usize, more: bool) -> Vec<u8> {
    let word = (off / 8) as u16 | if more { 0x2000 } else { 0 };
    pk::ipv4(src, ip("10.213.0.1"), proto, id, word, 64, &[], payload)
}

/// One datagram within 500 ms: (bytes, sender).
async fn recv_udp(u: &wg::netstack::TunnelUdp) -> Option<(Vec<u8>, SocketAddrV4)> {
    let mut buf = vec![0u8; 4096];
    let (n, from) = tokio::time::timeout(Duration::from_millis(500), u.recv_from(&mut buf))
        .await
        .ok()?
        .unwrap();
    buf.truncate(n);
    Some((buf, from))
}

fn changed(b: &[u8]) -> Vec<u8> {
    let mut c = b.to_vec();
    c[100] ^= 0xff;
    c
}

// F1: gVisor's fragment rules in front of smoltcp (reasm.rs). Each case
// from its own source (one incomplete reassembly per source):
// - a non-final fragment of 1004 bytes is dropped alone, the reassembly
//   goes on (fragmentation.go:172-175);
// - a duplicate first fragment: the first copy wins (reassembler.go:106-110),
//   bad first = nothing delivered, good first = the good bytes;
// - a changed copy contained in a received fragment is ignored;
// - an overlap, two different last fragments, and a fragment past 65536
//   are never reassembled (ErrFragmentOverlap / ErrFragmentConflict release
//   the reassembly; ipv4.go:1255-1259), nor is the key's next fragment.
#[tokio::test]
async fn fragment_validity_follows_gvisor() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let u = r.net.listen_udp(53).unwrap();
    let own = ip("10.213.0.1");
    let src = |i: u8| Ipv4Addr::new(10, 213, 0, 50 + i);
    let data: Vec<u8> = (0..1400u32).map(|i| (i * 11 + 5) as u8).collect();
    let dgram = |s: Ipv4Addr| pk::udp_datagram(s, own, 40000, 53, &data);
    let recv = || recv_udp(&u);

    // Odd size: dropped alone; the valid first fragment then completes.
    let (s, d) = (src(0), dgram(src(0)));
    r.send(frag_at(s, 17, 0x900, &d[..1004], 0, true)).await;
    r.send(frag_at(s, 17, 0x900, &d[1000..], 1000, false)).await;
    assert!(
        recv().await.is_none(),
        "reassembled with an odd-size fragment"
    );
    r.send(frag_at(s, 17, 0x900, &d[..1000], 0, true)).await;
    let (b, from) = recv().await.expect("the valid fragments not reassembled");
    assert_eq!((b, from.ip()), (data.clone(), &s));

    // Duplicate first fragment, the bad copy first: nothing (checksum).
    let (s, d) = (src(1), dgram(src(1)));
    r.send(frag_at(s, 17, 0x901, &changed(&d[..1000]), 0, true))
        .await;
    r.send(frag_at(s, 17, 0x901, &d[..1000], 0, true)).await;
    r.send(frag_at(s, 17, 0x901, &d[1000..], 1000, false)).await;
    assert!(recv().await.is_none(), "the later copy of a duplicate won");
    // The good copy first: delivered as sent.
    let (s, d) = (src(2), dgram(src(2)));
    r.send(frag_at(s, 17, 0x902, &d[..1000], 0, true)).await;
    r.send(frag_at(s, 17, 0x902, &changed(&d[..1000]), 0, true))
        .await;
    r.send(frag_at(s, 17, 0x902, &d[1000..], 1000, false)).await;
    let (b, _) = recv()
        .await
        .expect("duplicate first fragment: not reassembled");
    assert!(b == data, "the duplicate's bytes were taken");
    // A changed copy of bytes 8..504 inside the first fragment: ignored.
    let (s, d) = (src(3), dgram(src(3)));
    r.send(frag_at(s, 17, 0x903, &d[..1000], 0, true)).await;
    r.send(frag_at(s, 17, 0x903, &changed(&d[8..504]), 8, true))
        .await;
    r.send(frag_at(s, 17, 0x903, &d[1000..], 1000, false)).await;
    let (b, _) = recv().await.expect("contained copy: not reassembled");
    assert!(b == data, "the contained copy's bytes were taken");

    // Overlap: released; the key's next fragment too.
    let (s, d) = (src(4), dgram(src(4)));
    r.send(frag_at(s, 17, 0x904, &d[..1000], 0, true)).await;
    r.send(frag_at(s, 17, 0x904, &d[992..], 992, false)).await;
    r.send(frag_at(s, 17, 0x904, &d[1000..], 1000, false)).await;
    // Two different last fragments, then the first.
    let (s, d) = (src(5), dgram(src(5)));
    r.send(frag_at(s, 17, 0x905, &d[1000..], 1000, false)).await;
    r.send(frag_at(s, 17, 0x905, &d[1000..1200], 1000, false))
        .await;
    r.send(frag_at(s, 17, 0x905, &d[..1000], 0, true)).await;
    assert!(
        recv().await.is_none(),
        "an overlap or a conflict reassembled"
    );
    // Past 65536 bytes (the pinned gVisor's IPv4MaximumPayloadSize), to the
    // closed port 9: no ICMP error.
    let s = src(6);
    let big: Vec<u8> = vec![7u8; 65544 - 8];
    let d = pk::udp_datagram(s, own, 40000, 9, &big);
    let _ = r.drain(Duration::from_millis(50)).await;
    let mut off = 0;
    while off < d.len() {
        let end = (off + 1200).min(d.len());
        r.send(frag_at(s, 17, 0x906, &d[off..end], off, end < d.len()))
            .await;
        off = end;
    }
    let answers: Vec<String> = r
        .drain(Duration::from_millis(500))
        .await
        .iter()
        .map(|p| pk::classify(p).1)
        .collect();
    assert!(
        answers.is_empty(),
        "a datagram past 65536 bytes: {answers:?}"
    );
}

// F1: a reassembled payload past 65515 bytes made smoltcp panic building
// its answer (wire/ipv4.rs:594, a u16 overflow: the ICMP error to a closed
// port, the echo reply, the protocol-unreachable error), killing the
// netstack task. reasm.rs drops a fragment past 65515; 65515 itself is
// still answered, and the stack still answers afterwards.
#[tokio::test]
async fn reassembly_past_65515_never_panics() {
    let own = ip("10.213.0.1");
    let s = Ipv4Addr::new(10, 213, 1, 1);
    let probe = |proto: u8, n: usize| {
        let d = match proto {
            17 => pk::udp_datagram(s, own, 40000, 9, &vec![7u8; n - 8]),
            1 => pk::icmp(s, own, 8, 0, 7, 1, &vec![7u8; n - 8])[20..].to_vec(),
            _ => vec![7u8; n],
        };
        let mut out = Vec::new();
        let mut off = 0;
        while off < d.len() {
            let end = (off + 1200).min(d.len());
            out.push(frag_at(s, proto, 0x300, &d[off..end], off, end < d.len()));
            off = end;
        }
        out
    };
    // Go (the vector, `*_over_max` / `udp_fragment_near_max_9`): UDP to
    // port 9 answers ICMP 3/3 up to 65536 and nothing past it; an echo of
    // 65516-65536 panics the Go wg. Rust answers the same or less.
    for (proto, n, want) in [
        (17u8, 65515usize, Some("icmp 3/3")),
        (17, 65516, None),
        (17, 65536, None),
        // An echo reply past the 8192-byte fragmentation buffer is never
        // sent (netstack-udp-max-payload): these must only not panic.
        (1, 65515, None),
        (1, 65516, None),
        (1, 65536, None),
        (1, 1408, Some("icmp 0/0")),
        (99, 65515, Some("icmp 3/2")),
        (99, 65516, None),
    ] {
        // A stack per case: a refused datagram holds its reassembly slot.
        let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
        for f in probe(proto, n) {
            r.send(f).await;
        }
        let got: Vec<String> = r
            .drain(Duration::from_millis(500))
            .await
            .iter()
            .map(|p| pk::classify(p).1)
            // A reply's non-first fragments classify as "" (the 1408-byte
            // echo reply is fragmented at the 1280 MTU).
            .filter(|c| !c.is_empty())
            .collect();
        let want: Vec<String> = want.into_iter().map(String::from).collect();
        assert_eq!(got, want, "proto {proto}, {n} bytes");
        // The netstack task is still alive (an unfragmented echo).
        r.send(pk::icmp(ip("10.213.1.200"), own, 8, 0, 9, 1, b"alive"))
            .await;
        let got = r.drain(Duration::from_millis(500)).await;
        assert_eq!(
            got.len(),
            1,
            "proto {proto}, {n} bytes: the netstack stopped"
        );
    }
}

// --- fix round 4 (G1, G2): poisoned keys, IP options ---

/// The answer classes within 500 ms, non-first fragments ("") left out.
async fn classes(r: &mut Raw) -> Vec<String> {
    r.drain(Duration::from_millis(500))
        .await
        .iter()
        .map(|p| pk::classify(p).1)
        .filter(|c| !c.is_empty())
        .collect()
}

/// An IP payload of `n` bytes: UDP from `src` to the closed port 9
/// (answered ICMP 3/3 once reassembled) or an echo request (answered
/// 0/0), so a completed datagram is always seen.
fn closed_udp(src: Ipv4Addr, n: usize) -> Vec<u8> {
    let data: Vec<u8> = (0..n - 8).map(|i| (i * 7 + 1) as u8).collect();
    pk::udp_datagram(src, ip("10.213.0.1"), 40000, 9, &data)
}

fn echo_msg(src: Ipv4Addr, n: usize) -> Vec<u8> {
    let data: Vec<u8> = (0..n - 8).map(|i| (i * 5 + 3) as u8).collect();
    pk::icmp(src, ip("10.213.0.1"), 8, 0, 7, 1, &data)[20..].to_vec()
}

fn proto_answer(proto: u8) -> &'static str {
    if proto == 1 {
        "icmp 0/0"
    } else {
        "icmp 3/3"
    }
}

// G1(a): a fragment Rust refuses past its 65515 bound but gVisor holds
// (65000 + 520 = 65520 ≤ 65536) must poison its key: gVisor's hole
// [1200, 64999] is then non-final, so the last fragment [1200, 1399]
// conflicts and gVisor releases; Rust, had it dropped the fragment alone,
// would complete [0, 1399] and answer.
#[tokio::test]
async fn fragment_past_bound_poisons_key() {
    for (proto, i) in [(17u8, 0u8), (1, 1)] {
        let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
        let (s, c) = (
            Ipv4Addr::new(10, 213, 2, 10 + i),
            Ipv4Addr::new(10, 213, 2, 20 + i),
        );
        let m = |s| {
            if proto == 1 {
                echo_msg(s, 1400)
            } else {
                closed_udp(s, 1400)
            }
        };
        // Control: without the 65000 fragment the datagram is answered.
        let mc = m(c);
        r.send(frag_at(c, proto, 0xa00, &mc[..1200], 0, true)).await;
        r.send(frag_at(c, proto, 0xa00, &mc[1200..], 1200, false))
            .await;
        assert_eq!(classes(&mut r).await, [proto_answer(proto)], "control");
        let ms = m(s);
        r.send(frag_at(s, proto, 0xa01, &ms[..1200], 0, true)).await;
        r.send(frag_at(s, proto, 0xa01, &[0u8; 520], 65000, false))
            .await;
        r.send(frag_at(s, proto, 0xa01, &ms[1200..1400], 1200, false))
            .await;
        assert_eq!(classes(&mut r).await, Vec::<String>::new(), "proto {proto}");
    }
}

// G1(b): the fourth separate range (MAX_RANGES) is refused by Rust and held
// by gVisor; [40, 55] then overlaps it and gVisor releases. Rust must not
// complete with [8, 15], [24, 31] and the last fragment.
#[tokio::test]
async fn fourth_range_poisons_key() {
    for (proto, i) in [(17u8, 0u8), (1, 1)] {
        let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
        let (s, c) = (
            Ipv4Addr::new(10, 213, 2, 30 + i),
            Ipv4Addr::new(10, 213, 2, 40 + i),
        );
        let m = |s| {
            if proto == 1 {
                echo_msg(s, 1400)
            } else {
                closed_udp(s, 1400)
            }
        };
        let send = |r: &Raw, s: Ipv4Addr, id: u16, m: &[u8], ranges: &[(usize, usize)]| {
            let pkts: Vec<Vec<u8>> = ranges
                .iter()
                .map(|&(a, b)| frag_at(s, proto, id, &m[a..b], a, b < m.len()))
                .collect();
            let tx = r.to_net.clone();
            async move {
                for p in pkts {
                    tx.send(p).await.unwrap();
                }
            }
        };
        // Control: the same ranges without the fourth one are answered.
        let mc = m(c);
        send(
            &r,
            c,
            0xa10,
            &mc,
            &[
                (0, 8),
                (16, 24),
                (32, 40),
                (40, 56),
                (8, 16),
                (24, 32),
                (56, 1400),
            ],
        )
        .await;
        assert_eq!(classes(&mut r).await, [proto_answer(proto)], "control");
        let ms = m(s);
        send(
            &r,
            s,
            0xa11,
            &ms,
            &[
                (0, 8),
                (16, 24),
                (32, 40),
                (48, 56),
                (40, 56),
                (8, 16),
                (24, 32),
                (56, 1400),
            ],
        )
        .await;
        assert_eq!(classes(&mut r).await, Vec::<String>::new(), "proto {proto}");
    }
}

// G1(c): while k1 is open, k2's first fragment is refused by Rust's
// per-source limit and held by gVisor; once k1 completes, k2's [8, 1007]
// overlaps it (gVisor releases) and k2's [0, 7] and last fragment would
// complete a fresh Rust reassembly. Only k1 (the echo) is answered.
#[tokio::test]
async fn source_limit_poisons_key() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let s = Ipv4Addr::new(10, 213, 2, 50);
    let (k1, k2) = (echo_msg(s, 1400), closed_udp(s, 1400));
    r.send(frag_at(s, 1, 0xa20, &k1[..1000], 0, true)).await;
    r.send(frag_at(s, 17, 0xa21, &k2[..1000], 0, true)).await;
    r.send(frag_at(s, 1, 0xa20, &k1[1000..], 1000, false)).await;
    r.send(frag_at(s, 17, 0xa21, &k2[8..1008], 8, true)).await;
    r.send(frag_at(s, 17, 0xa21, &k2[..8], 0, true)).await;
    r.send(frag_at(s, 17, 0xa21, &k2[1008..], 1008, false))
        .await;
    assert_eq!(classes(&mut r).await, ["icmp 0/0"]);
}

// G1(d): Rust's slot times out after 4 s, gVisor's after 30 s: the timed-out
// key stays poisoned (a tombstone), so the same sequence after the pause
// (gVisor: [8, 1007] overlaps the held [0, 999] and releases) is not
// completed. A new key from the same source still is.
#[tokio::test]
async fn timed_out_key_is_tombstoned() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let s = Ipv4Addr::new(10, 213, 2, 60);
    let m = closed_udp(s, 1400);
    r.send(frag_at(s, 17, 0xa30, &m[..1000], 0, true)).await;
    tokio::time::sleep(Duration::from_millis(4_500)).await;
    r.send(frag_at(s, 17, 0xa30, &m[8..1008], 8, true)).await;
    r.send(frag_at(s, 17, 0xa30, &m[..8], 0, true)).await;
    r.send(frag_at(s, 17, 0xa30, &m[1008..], 1008, false)).await;
    assert_eq!(classes(&mut r).await, Vec::<String>::new());
    for (a, b) in [(0, 1000), (1000, 1400)] {
        r.send(frag_at(s, 17, 0xa31, &m[a..b], a, b < m.len()))
            .await;
    }
    assert_eq!(classes(&mut r).await, ["icmp 3/3"], "a new key");
}

// G2: every inbound IPv4 packet with options (IHL > 5) is dropped: valid
// options, a bad length, a bad pointer, an unknown option; echo, UDP to a
// closed port, a SYN to an open port. The same packets without options
// are answered.
#[tokio::test]
async fn ip_options_dropped() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let _l = r.net.listen_tcp(443).unwrap();
    let (s, own) = (ip("10.213.0.5"), ip("10.213.0.1"));
    let echo = pk::icmp(s, own, 8, 0, 7, 1, &[1u8; 56])[20..].to_vec();
    let udp = pk::udp_datagram(s, own, 40000, 9, b"probe");
    let syn = pk::tcp(s, own, 40001, 443, pk::SYN, 1000, 0, true)[20..].to_vec();
    for (proto, body, want) in [
        (1u8, &echo, "icmp 0/0"),
        (17, &udp, "icmp 3/3"),
        (6, &syn, "tcp SA mss=1240"),
    ] {
        r.send(pk::ipv4(s, own, proto, 1, 0, 64, &[], body)).await;
        let got = classes(&mut r).await;
        assert_eq!(got.len(), 1, "control {proto}: {got:?}");
        assert!(got[0].starts_with(want), "control {proto}: {got:?}");
        if proto == 6 {
            // Forget the half-open connection before its retries.
            r.send(pk::tcp(s, own, 40001, 443, pk::RST, 1001, 0, false))
                .await;
        }
        for opts in OPTION_VARIANTS {
            r.send(pk::ipv4(s, own, proto, 2, 0, 64, opts, body)).await;
            let got = classes(&mut r).await;
            assert!(got.is_empty(), "proto {proto}, options {opts:?}: {got:?}");
        }
    }
}

/// The options probed (also in the Go vector): NOPs + EOL, a bad length,
/// a record route with a bad pointer, an unknown option.
const OPTION_VARIANTS: [&[u8]; 4] = [
    &[1, 1, 1, 0],
    &[0x44, 1, 0, 0],
    &[7, 7, 2, 0, 0, 0, 0, 0],
    &[0x9e, 4, 0, 0],
];

// G2 + G1: a fragment with options is dropped and poisons its key, as any
// fragment Rust refuses where gVisor reassembles: gVisor holds [0, 7] (its
// options are valid), then [0, 15] overlaps it and gVisor releases; Rust
// must not complete [0, 15] with the last fragment.
#[tokio::test]
async fn fragment_with_ip_options_poisons_key() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let own = ip("10.213.0.1");
    for (proto, i) in [(17u8, 0u8), (1, 1)] {
        let s = Ipv4Addr::new(10, 213, 2, 70 + i);
        let m = if proto == 1 {
            echo_msg(s, 1400)
        } else {
            closed_udp(s, 1400)
        };
        r.send(pk::ipv4(
            s,
            own,
            proto,
            0xa40,
            0x2000,
            64,
            &[1, 1, 1, 0],
            &m[..8],
        ))
        .await;
        r.send(frag_at(s, proto, 0xa40, &m[..16], 0, true)).await;
        r.send(frag_at(s, proto, 0xa40, &m[16..], 16, false)).await;
        assert_eq!(classes(&mut r).await, Vec::<String>::new(), "proto {proto}");
    }
}

// G5: peers flooding refused keys (fragments with IP options, each a new
// IP id) fill the tombstone table, more than one peer's worth: every other
// peer's fragmented echo is still answered, and each flooder only blocks
// itself.
#[tokio::test]
async fn poison_flood_never_blocks_other_peers() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let own = ip("10.213.0.1");
    for a in 0..20u8 {
        let s = Ipv4Addr::new(10, 213, 4, 10 + a);
        for id in 0..40u16 {
            r.send(pk::ipv4(
                s,
                own,
                1,
                id,
                0x2000,
                64,
                &[1, 1, 1, 0],
                &[0u8; 8],
            ))
            .await;
        }
    }
    assert_eq!(classes(&mut r).await, Vec::<String>::new(), "the flood");
    for v in 0..3u8 {
        let s = Ipv4Addr::new(10, 213, 5, 10 + v);
        let m = echo_msg(s, 1400);
        r.send(frag_at(s, 1, 0xb00, &m[..1000], 0, true)).await;
        r.send(frag_at(s, 1, 0xb00, &m[1000..], 1000, false)).await;
        assert_eq!(classes(&mut r).await, ["icmp 0/0"], "peer {v}");
    }
    // A flooder is blocked itself: its own new key isn't reassembled.
    let s = Ipv4Addr::new(10, 213, 4, 10);
    let m = echo_msg(s, 1400);
    r.send(frag_at(s, 1, 0xb01, &m[..1000], 0, true)).await;
    r.send(frag_at(s, 1, 0xb01, &m[1000..], 1000, false)).await;
    assert_eq!(classes(&mut r).await, Vec::<String>::new(), "flooder");
}

// R2: the per-source half-open limit counts every listening port.
#[tokio::test]
async fn half_open_per_source_all_ports() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let _l1 = r.net.listen_tcp(443).unwrap();
    let _l2 = r.net.listen_tcp(80).unwrap();
    let src = ip("10.213.0.5");
    let a: Vec<(Ipv4Addr, u16)> = (0..12).map(|i| (src, 24000 + i)).collect();
    let b: Vec<(Ipv4Addr, u16)> = (0..12).map(|i| (src, 24100 + i)).collect();
    let (g1, o1) = r.syn_burst(&a, 443, Duration::from_millis(300)).await;
    let (g2, o2) = r.syn_burst(&b, 80, Duration::from_millis(300)).await;
    assert_eq!(g1.len(), 12, "{o1:?}");
    assert_eq!(g1.len() + g2.len(), 16, "{o2:?}");
    assert!(
        o2.iter().all(|c| c.starts_with("tcp SA")),
        "a refusal instead of a drop: {o2:?}"
    );
    // Another source still gets the second port.
    assert!(r.connect(ip("10.213.0.6"), 24200, 80).await.is_some());
}

/// The answer to one SYN from `src:sport` to `dport`: "syn-ack", "rst"
/// (with the RST's form checked: RST+ACK, sequence 0, acknowledging the
/// SYN) or "none" within 500 ms.
async fn probe_syn(r: &mut Raw, src: Ipv4Addr, sport: u16, dport: u16) -> &'static str {
    let own = r.net.address();
    r.send(pk::tcp(src, own, sport, dport, pk::SYN, 7000, 0, true))
        .await;
    let key = pk::tcp_key(own, dport, sport);
    let end = tokio::time::Instant::now() + Duration::from_millis(500);
    while let Ok(Some(p)) = tokio::time::timeout_at(end, r.from_net.recv()).await {
        let (k, c) = pk::classify(&p);
        if k != key {
            continue;
        }
        if c.starts_with("tcp SA") {
            return "syn-ack";
        }
        assert_eq!(c, "tcp RA", "not an RST+ACK");
        let t = th(&p);
        assert_eq!(seq_of(&p), 0, "the RST's sequence");
        assert_eq!(
            u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
            7001,
            "the RST acknowledges the SYN"
        );
        return "rst";
    }
    "none"
}

// people-per-source-cap: the pin's cases, replayed on raw netstacks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_side_people_per_source_cap_pinned() {
    use wg::goport::prom::CounterVec;
    use wg::netstack::ESTABLISHED_PER_SOURCE;
    assert_eq!(ESTABLISHED_PER_SOURCE, 256);
    assert_eq!(NetConfig::people(1024).per_source, Some(256));
    assert_eq!(NetConfig::link(256, 8192).per_source, None);
    let pin: Value =
        serde_json::from_slice(&vector_files::bytes("accepted/people_per_source_cap")).unwrap();
    assert_eq!(pin["class"], "people-per-source-cap");
    let mut n = 0;
    for list in ["cases", "not_refused"] {
        for c in pin[list].as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            let (addr, mtu, cfg) = match c["role"].as_str().unwrap() {
                "people" => ("10.213.0.1", 1280u16, NetConfig::people(1024)),
                "link" => ("10.214.0.1", 1380, NetConfig::link(256, 8192)),
                r => panic!("{name}: role {r}"),
            };
            let mut r = raw(addr, mtu, cfg);
            let refused = Arc::new(CounterVec::new("t", "t", &["reason"]));
            r.net.count_refusals_in(refused.clone());
            let ln = r.net.listen_tcp(443).unwrap();
            let own = r.net.address();
            let capped = cfg.per_source.is_some();
            let mut nexts = BTreeMap::new();
            // What each source holds against the cap (the link role
            // counts nothing).
            let mut want: BTreeMap<Ipv4Addr, usize> = BTreeMap::new();
            for h in c["held"].as_array().unwrap() {
                let src: Ipv4Addr = h["from"].as_str().unwrap().parse().unwrap();
                let count = h["count"].as_u64().unwrap() as u16;
                for i in 0..count {
                    let sport = 30000 + i;
                    let next = r
                        .connect(src, sport, 443)
                        .await
                        .unwrap_or_else(|| panic!("{name}: held connection {i} not answered"));
                    nexts.insert((src, sport), next);
                }
                *want.entry(src).or_insert(0) += if capped { usize::from(count) } else { 0 };
            }
            // `connect` returns once the last ACK is sent: wait until the
            // stack has counted every handshake.
            for (&src, &n) in &want {
                let end = Instant::now() + Duration::from_secs(3);
                while r.net.accepted_from(src) != n {
                    assert!(
                        Instant::now() < end,
                        "{name}: {src} holds {} counted, want {n}",
                        r.net.accepted_from(src)
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            let freed = c["freed"].as_u64().unwrap_or(0);
            for _ in 0..freed {
                let s = tokio::time::timeout(Duration::from_secs(2), ln.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let peer = s.peer_addr();
                let w = want.get_mut(peer.ip()).unwrap();
                *w -= 1;
                let after = *w;
                drop(s);
                let next = nexts[&(*peer.ip(), peer.port())];
                r.send(pk::tcp(
                    *peer.ip(),
                    own,
                    peer.port(),
                    443,
                    pk::RST | pk::ACK,
                    1001,
                    next,
                    false,
                ))
                .await;
                let end = Instant::now() + Duration::from_secs(3);
                while r.net.accepted_from(*peer.ip()) != after {
                    assert!(
                        Instant::now() < end,
                        "{name}: the freed socket still counted"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            let probe: Ipv4Addr = c["probe"].as_str().unwrap().parse().unwrap();
            let got = probe_syn(&mut r, probe, 40000, 443).await;
            assert_eq!(got, c["rust"].as_str().unwrap(), "{name}");
            let mut rsts = u64::from(got == "rst");
            if let Some(then) = c.get("then_rust") {
                // The probe's half-open socket counts with the accepted.
                let got = probe_syn(&mut r, probe, 40001, 443).await;
                assert_eq!(got, then.as_str().unwrap(), "{name}: then");
                rsts += u64::from(got == "rst");
            }
            assert_eq!(
                refused.value(&["per_source"]).unwrap_or(0.0),
                rsts as f64,
                "{name}: wg_netstack_refused_total{{reason=\"per_source\"}}"
            );
            // Every socket gone (the listener's close resets its queue
            // and drops the half-open probes): every count back at 0.
            drop(ln);
            for src in want.keys().copied().chain([probe]) {
                let end = Instant::now() + Duration::from_secs(3);
                while r.net.accepted_from(src) != 0 {
                    assert!(
                        Instant::now() < end,
                        "{name}: {src} still holds {} after every socket went",
                        r.net.accepted_from(src)
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            n += 1;
        }
    }
    assert_eq!(n, 5);
}

// people-per-source-cap through a real tunnel: one device at the cap gets
// its next dial refused at once (an RST, never a timeout); another device
// still connects; one connection closed and freed admits exactly one more
// (the count goes down once).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_source_cap_refuses_a_tunnel_dial_at_once() {
    let (srv, srv_pub, srv_ep) = stack("10.213.0.1", 1280, NetConfig::people(1024));
    let (cli, cli_pub, _) = stack("10.213.0.5", 1280, cap_only(600));
    let (cli2, cli2_pub, _) = stack("10.213.0.6", 1280, cap_only(16));
    srv.sync_peers(&[peer(cli_pub, "10.213.0.5"), peer(cli2_pub, "10.213.0.6")])
        .unwrap();
    peer_with_endpoint(&cli, srv_pub, "10.213.0.1", srv_ep);
    peer_with_endpoint(&cli2, srv_pub, "10.213.0.1", srv_ep);
    // The server holds every connection until its client closes it.
    let ln = srv.listen_tcp(443).unwrap();
    tokio::spawn(async move {
        while let Ok(mut c) = ln.accept().await {
            tokio::spawn(async move {
                let mut b = Vec::new();
                let _ = c.read_to_end(&mut b).await;
            });
        }
    });
    let to = sa("10.213.0.1:443");
    let mut held = Vec::new();
    for i in 0..wg::netstack::ESTABLISHED_PER_SOURCE {
        let c = cli
            .dial_tcp(to, Duration::from_secs(10))
            .await
            .unwrap_or_else(|e| panic!("dial {i}: {e}"));
        held.push(c);
    }
    let src = ip("10.213.0.5");
    // The last handshake's ACK reaches the server after the dial returns.
    let end = Instant::now() + Duration::from_secs(5);
    while srv.netstack_accepted_from(src) != 256 {
        assert!(Instant::now() < end, "{}", srv.netstack_accepted_from(src));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let t = Instant::now();
    let e = cli.dial_tcp(to, Duration::from_secs(10)).await.unwrap_err();
    assert_eq!(e, DialError::Refused);
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    // Another device isn't starved.
    let other = cli2.dial_tcp(to, Duration::from_secs(5)).await.unwrap();
    // One closed: its server socket freed, one more admitted, then the
    // cap again.
    drop(held.pop());
    let end = Instant::now() + Duration::from_secs(5);
    while srv.netstack_accepted_from(src) != 255 {
        assert!(Instant::now() < end, "the closed connection still counted");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    held.push(cli.dial_tcp(to, Duration::from_secs(5)).await.unwrap());
    let end = Instant::now() + Duration::from_secs(5);
    while srv.netstack_accepted_from(src) != 256 {
        assert!(Instant::now() < end, "{}", srv.netstack_accepted_from(src));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let e = cli.dial_tcp(to, Duration::from_secs(10)).await.unwrap_err();
    assert_eq!(e, DialError::Refused, "freed twice");
    assert_eq!(srv.netstack_accepted_from(src), 256);
    drop(other);
    drop(held);
}

// R4: no randomness, no netstack (and the stack's packets stay untaken).
#[tokio::test]
async fn no_randomness_refuses_to_start() {
    use wg::netstack::NetError;
    wg::netstack::fail_randomness(true);
    let (_to_net, rx) = mpsc::channel(8);
    let (tx, _from_net) = mpsc::channel(8);
    let packets = Packets { rx: rx.into(), tx };
    let e = Net::attach_packets(packets, ip("10.213.0.1"), 1280, cap_only(8)).unwrap_err();
    assert_eq!(e, NetError::NoRandomness);
    assert!(e.to_string().contains("no randomness"), "{e}");
    let key = tunnel::generate_key().unwrap();
    let s = Stack::new(StackConfig {
        private_key: key,
        listen_port: 0,
        address: ip("10.213.0.1"),
        mtu: 1280,
    })
    .unwrap();
    assert_eq!(s.attach_netstack(cap_only(8)), Err(NetError::NoRandomness));
    assert_eq!(s.listen_tcp(443).unwrap_err(), NetError::NotAttached);
    wg::netstack::fail_randomness(false);
    s.attach_netstack(cap_only(8)).unwrap();
    assert!(s.listen_tcp(443).is_ok());
}

// R5: closing a listener resets its unaccepted connection (RST+ACK,
// netstack-rst-on-listener-close) through the egress RST filter.
#[tokio::test]
async fn listener_close_resets_queue_through_filter() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let ln = r.net.listen_tcp(443).unwrap();
    let own = ip("10.213.0.1");
    r.connect(ip("10.213.0.5"), 42000, 443)
        .await
        .expect("handshake");
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(ln);
    let key = pk::tcp_key(own, 443, 42000);
    let got: Vec<String> = r
        .drain(Duration::from_millis(500))
        .await
        .iter()
        .filter(|p| pk::classify(p).0 == key)
        .map(|p| pk::classify(p).1)
        .collect();
    assert_eq!(got, vec!["tcp RA".to_string()], "{got:?}");
}

/// A closed stream (FIN sent) after the peer's "hello" was read: (raw,
/// the FIN's sequence number).
async fn closed_after_hello(sport: u16) -> (Raw, TunnelListener, u32) {
    let (mut r, mut c, ln, _) = accepted_with_data(sport).await;
    let mut b = [0u8; 5];
    c.read_exact(&mut b).await.unwrap();
    c.close();
    let key = pk::tcp_key(ip("10.213.0.1"), 443, sport);
    let fin = r
        .expect(&key, "tcp FA", Duration::from_secs(2))
        .await
        .expect("no FIN");
    (r, ln, seq_of(&fin))
}

fn ack_of(p: &[u8]) -> u32 {
    let t = th(p);
    u32::from_be_bytes([t[8], t[9], t[10], t[11]])
}

// R7: data past what was received, after our full close, resets the
// connection as gVisor does (rcv.go handleRcvdSegmentClosing: RST+ACK at
// RcvNxt); an old retransmission is only acknowledged.
#[tokio::test]
async fn data_after_close_resets() {
    let (src, own) = (ip("10.213.0.5"), ip("10.213.0.1"));
    let sport = 42100;
    let (mut r, _ln, fin) = closed_after_hello(sport).await;
    let key = pk::tcp_key(own, 443, sport);
    // The old "hello" again: an ACK, nothing else.
    r.send(pk::tcp_data(
        src,
        own,
        sport,
        443,
        pk::PSH | pk::ACK,
        1001,
        fin,
        b"hello",
    ))
    .await;
    let got: Vec<String> = r
        .drain(Duration::from_millis(300))
        .await
        .iter()
        .filter(|p| pk::classify(p).0 == key)
        .map(|p| pk::classify(p).1)
        .collect();
    assert!(
        got.iter().all(|c| !c.contains('R')),
        "an old retransmission reset: {got:?}"
    );
    // New data with a bad TCP checksum: ignored (smoltcp drops it).
    let mut bad = pk::tcp_data(src, own, sport, 443, pk::PSH | pk::ACK, 1006, fin, b"bad");
    bad[36] ^= 0xff;
    r.send(bad).await;
    let got: Vec<String> = r
        .drain(Duration::from_millis(300))
        .await
        .iter()
        .filter(|p| pk::classify(p).0 == key)
        .map(|p| pk::classify(p).1)
        .collect();
    assert!(got.is_empty(), "answered a bad checksum: {got:?}");
    // New data: RST+ACK at RcvNxt (1006), nothing more.
    r.send(pk::tcp_data(
        src,
        own,
        sport,
        443,
        pk::PSH | pk::ACK,
        1006,
        fin,
        b"more",
    ))
    .await;
    let got: Vec<Vec<u8>> = r
        .drain(Duration::from_millis(500))
        .await
        .into_iter()
        .filter(|p| pk::classify(p).0 == key)
        .collect();
    let classes: Vec<String> = got.iter().map(|p| pk::classify(p).1).collect();
    assert_eq!(classes, vec!["tcp RA".to_string()], "{classes:?}");
    assert_eq!(ack_of(&got[0]), 1006);
    // The connection is gone: more data gets smoltcp's closed-port RST.
    r.send(pk::tcp_data(
        src,
        own,
        sport,
        443,
        pk::PSH | pk::ACK,
        1010,
        fin + 1,
        b"x",
    ))
    .await;
    let after: Vec<String> = r
        .drain(Duration::from_millis(300))
        .await
        .iter()
        .filter(|p| pk::classify(p).0 == key)
        .map(|p| pk::classify(p).1)
        .collect();
    assert!(
        after.iter().all(|c| c.starts_with("tcp R")),
        "the reset connection answered: {after:?}"
    );
}

// R7: an out-of-window segment after the close is acknowledged, not reset
// (gVisor's acceptability check comes first).
#[tokio::test]
async fn out_of_window_after_close_is_acked() {
    let (src, own) = (ip("10.213.0.5"), ip("10.213.0.1"));
    let sport = 42101;
    let (mut r, _ln, fin) = closed_after_hello(sport).await;
    let key = pk::tcp_key(own, 443, sport);
    r.send(pk::tcp_data(
        src,
        own,
        sport,
        443,
        pk::PSH | pk::ACK,
        1006 + 1_000_000,
        fin,
        b"far",
    ))
    .await;
    let got: Vec<String> = r
        .drain(Duration::from_millis(300))
        .await
        .iter()
        .filter(|p| pk::classify(p).0 == key)
        .map(|p| pk::classify(p).1)
        .collect();
    assert!(
        got.iter().all(|c| !c.contains('R')),
        "an out-of-window segment reset: {got:?}"
    );
}

// --- the reachability surface (W6) against Go's vector ---

fn vector() -> Value {
    serde_json::from_slice(&vector_files::bytes("reachability_surface")).unwrap()
}

/// Rust answers fewer than Go here: each is a transport-class entry of
/// wg/PORTING.md ("Transport class", `reachability-*`). Role, the vector
/// section ("probes" names; a sweep's "<section>:<item>") and the reason.
const FEWER: &[(&str, &str, &str)] = &[
    // reachability-own-address-only
    (
        "*",
        "echo_broadcast",
        "only the stack's own address reaches the interface",
    ),
    (
        "*",
        "echo_all_systems",
        "only the stack's own address reaches the interface",
    ),
    // reachability-port-zero
    ("*", "syn_port0", "smoltcp drops TCP to port 0"),
    ("*", "udp_port0", "smoltcp drops UDP to port 0"),
    ("*", "syn_from_port0_443", "smoltcp drops TCP from port 0"),
    // reachability-syn-fin
    ("*", "tcp_synfin_443", "smoltcp drops SYN+FIN as malformed"),
    ("*", "tcp_synfin_9", "smoltcp drops SYN+FIN as malformed"),
    // reachability-no-ack-segment
    (
        "*",
        "tcp_fin_9",
        "a segment without SYN/ACK/RST is dropped (smoltcp's RST lacks gVisor's ACK)",
    ),
    (
        "*",
        "tcp_null_9",
        "a segment without SYN/ACK/RST is dropped",
    ),
    (
        "*",
        "tcp_xmas_9",
        "a segment without SYN/ACK/RST is dropped",
    ),
    (
        "link",
        "tcp_fin_443",
        "a segment without SYN/ACK/RST is dropped",
    ),
    (
        "link",
        "tcp_null_443",
        "a segment without SYN/ACK/RST is dropped",
    ),
    (
        "link",
        "tcp_xmas_443",
        "a segment without SYN/ACK/RST is dropped",
    ),
    // reachability-split-tcp-header (deny side, RFC 1858)
    (
        "*",
        "syn_tiny_first_fragment_443",
        "a TCP first fragment without the flags is dropped",
    ),
    (
        "*",
        "fin_tiny_first_fragment_9",
        "a TCP first fragment without the flags is dropped",
    ),
    // reachability-tcp-fragments (deny side, fix round 2 R3)
    (
        "*",
        "syn_fragments_443",
        "every fragmented TCP segment is dropped",
    ),
    (
        "*",
        "syn_fragments_9",
        "every fragmented TCP segment is dropped",
    ),
    // Fragment validity (fix round 3 F1, deny side)
    (
        "*",
        "udp_fragment_near_max_9",
        "a reassembled payload past 65515 is dropped (smoltcp panicked answering it)",
    ),
    (
        "*",
        "echo_fragment_final_conflict",
        "Go answers only on its retry (attempt 1's first fragment); Rust poisons the key",
    ),
    (
        "*",
        "udp_fragment_final_conflict_9",
        "Go answers only on its retry (attempt 1's first fragment); Rust poisons the key",
    ),
    // reachability-ip-options (deny side, fix round 4 G2)
    (
        "*",
        "echo_ip_options",
        "every packet with IP options is dropped",
    ),
    (
        "*",
        "syn_ip_options_443",
        "every packet with IP options is dropped",
    ),
    (
        "*",
        "echo_ip_options_bad_length",
        "every packet with IP options is dropped (Go: parameter problem)",
    ),
    (
        "*",
        "echo_ip_options_bad_pointer",
        "every packet with IP options is dropped (Go: parameter problem)",
    ),
    (
        "*",
        "echo_ip_options_unknown",
        "every packet with IP options is dropped",
    ),
    (
        "*",
        "udp_ip_options_9",
        "every packet with IP options is dropped",
    ),
    (
        "*",
        "echo_fragments_ip_options",
        "a fragment with IP options is dropped and poisons its key",
    ),
];

fn fewer_allowed(role: &str, what: &str) -> bool {
    FEWER
        .iter()
        .any(|(r, w, _)| (*r == role || *r == "*") && *w == what)
}

/// Go's sweeps as item → answer.
fn expand(runs: &Value) -> BTreeMap<u32, String> {
    let mut m = BTreeMap::new();
    for r in runs.as_array().unwrap() {
        let (a, b) = (r["from"].as_u64().unwrap(), r["to"].as_u64().unwrap());
        for i in a..=b {
            m.insert(i as u32, r["answer"].as_str().unwrap().to_string());
        }
    }
    m
}

struct Prober {
    client: Client,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    since: Instant,
    /// The prober's start, and when each rekey completed (s since it).
    t0: Instant,
    rekeys: Vec<f64>,
    canary_seq: u16,
    /// Answers no probe can be credited with (G3): a non-canary answer in
    /// a canary, an unmatched one after a sweep or re-probe round. Each
    /// fails the test.
    stray: Vec<String>,
}

/// The server's reassembly timeout plus a margin: a fragment probe waits
/// this long after a silent fragment probe, so the source's one
/// incomplete reassembly (`reasm`, R1) never blocks the next probe.
const REASSEMBLY_GAP: Duration = Duration::from_millis(4_500);

/// Whether a packet is an IP fragment (MF or an offset).
fn is_fragment(p: &[u8]) -> bool {
    p.len() >= 8 && u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0
}

const QUIET: Duration = Duration::from_millis(150);
const SWEEP_WAIT: Duration = Duration::from_millis(400);
const RETRY_WAIT: Duration = Duration::from_secs(1);
const SOURCE_PORT: u16 = 40000;

impl Prober {
    /// A fresh handshake when the session is a minute old (the probe runs
    /// for minutes; the server drops data on a session past 180 s).
    async fn refresh(&mut self, sink: &mut Vec<Vec<u8>>) {
        if self.since.elapsed() < Duration::from_secs(60) {
            return;
        }
        let init = self.client.initiation();
        self.client.send_raw(&init).await;
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            let Some(d) = self.client.recv_raw(Duration::from_millis(200)).await else {
                continue;
            };
            let server = self.client.server;
            match self.client.process(&d, server) {
                Got::Network(k) => {
                    self.client.send_raw(&k).await;
                    self.since = Instant::now();
                    self.rekeys.push(self.t0.elapsed().as_secs_f64());
                    return;
                }
                Got::Tunnel(p) if !p.is_empty() => sink.push(p),
                _ => {}
            }
        }
        panic!("transport lost: no rekey handshake ({})", self.diag());
    }

    /// Rekey times and what the client's receive path saw.
    fn diag(&self) -> String {
        let r: Vec<String> = self.rekeys.iter().map(|t| format!("{t:.1}")).collect();
        format!(
            "rekeys at [{}] s, client {:?}, {:.1} s in",
            r.join(", "),
            self.client.stats,
            self.t0.elapsed().as_secs_f64()
        )
    }

    /// A forced rekey, then an echo request that must be answered: the
    /// tunnel works (else the test fails as "transport lost", never as a
    /// missing answer). Nothing is pending when it runs, so any other
    /// answer it sees is recorded as stray (G3) and fails the test.
    async fn canary(&mut self) {
        self.since = Instant::now()
            .checked_sub(Duration::from_secs(61))
            .unwrap_or(self.since);
        let mut late = Vec::new();
        self.refresh(&mut late).await;
        for p in late {
            let (k, c) = pk::classify(&p);
            self.stray_answer("canary rekey", &k, &c);
        }
        self.canary_seq = self.canary_seq.wrapping_add(1);
        let (src, dst, seq) = (self.src, self.dst, self.canary_seq);
        let want = pk::icmp_type_key(dst, 8, 0xcafe, seq);
        let mine = |k: &str, c: &str| k == want && c == "icmp 0/0";
        for _ in 0..3 {
            self.send(&pk::icmp(src, dst, 8, 0, 0xcafe, seq, &[0; 8]))
                .await;
            let end = Instant::now() + RETRY_WAIT;
            loop {
                let left = end.saturating_duration_since(Instant::now());
                match self.next(left).await {
                    Some((k, c)) if mine(&k, &c) => {
                        // A second copy's late answer must not reach a batch.
                        while let Some((k, c)) = self.next(QUIET).await {
                            if !mine(&k, &c) {
                                self.stray_answer("canary", &k, &c);
                            }
                        }
                        return;
                    }
                    Some((k, c)) => self.stray_answer("canary", &k, &c),
                    None => break,
                }
            }
        }
        panic!(
            "transport lost: the canary echo went unanswered ({})",
            self.diag()
        );
    }

    /// Up to two more rounds for the sweep items Go answered and Rust left
    /// silent, each after a canary (F2: a lost transport can't pass as a
    /// missing answer). An item stays silent unless answered; whatever an
    /// item gets is judged against Go as before, so this can't hide an
    /// extra answer. Returns the items answered in a later round.
    async fn reprobe(
        &mut self,
        want: &BTreeMap<u32, String>,
        got: &mut BTreeMap<u32, String>,
        mk: &dyn Fn(u32) -> (String, Vec<u8>),
    ) -> Vec<u32> {
        let mut recovered = Vec::new();
        for _ in 0..2 {
            let items: Vec<u32> = want
                .iter()
                .filter(|(i, w)| *w != "silent" && got.get(i).is_some_and(|g| g == "silent"))
                .map(|(i, _)| *i)
                .collect();
            if items.is_empty() {
                break;
            }
            self.canary().await;
            let mut answers: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
            let mut all: BTreeMap<String, u32> = BTreeMap::new();
            for &it in &items {
                answers.insert(it, BTreeSet::new());
                all.insert(mk(it).0, it);
            }
            for chunk in items.chunks(20) {
                tokio::time::sleep(Duration::from_millis(60)).await;
                self.batch(chunk, mk, &all, &mut answers, RETRY_WAIT).await;
            }
            self.batch(&[], mk, &all, &mut answers, QUIET).await;
            for (it, a) in answers {
                if !a.is_empty() {
                    recovered.push(it);
                    got.insert(it, join(&a));
                }
            }
        }
        recovered
    }

    async fn send(&mut self, p: &[u8]) {
        self.client.send_ip(p).await;
    }

    /// Records an answer no probe is credited with (a non-first
    /// fragment, class "", is never classified, as in Go).
    fn stray_answer(&mut self, at: &str, key: &str, class: &str) {
        if !class.is_empty() {
            let t = self.t0.elapsed().as_secs_f64();
            self.stray.push(format!("{at} ({t:.1} s): {key} {class}"));
        }
    }

    /// One answer within `wait` (None after it); answers a SYN-ACK with RST.
    async fn next(&mut self, wait: Duration) -> Option<(String, String)> {
        let p = self.client.recv_ip(wait).await?;
        let (key, class) = pk::classify(&p);
        if class.starts_with("tcp SA") {
            let ihl = usize::from(p[0] & 0x0f) * 4;
            let th = &p[ihl..];
            let from = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
            let to = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
            let ack = u32::from_be_bytes([th[8], th[9], th[10], th[11]]);
            let sport = u16::from_be_bytes([th[0], th[1]]);
            let dport = u16::from_be_bytes([th[2], th[3]]);
            let rst = pk::tcp(to, from, dport, sport, pk::RST, ack, 0, false);
            self.send(&rst).await;
        }
        Some((key, class))
    }

    /// Go's sweepList.
    async fn sweep(
        &mut self,
        items: &[u32],
        batch: usize,
        gap: Duration,
        mk: &dyn Fn(u32) -> (String, Vec<u8>),
    ) -> BTreeMap<u32, String> {
        let mut answers: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
        let mut all: BTreeMap<String, u32> = BTreeMap::new();
        for &it in items {
            answers.insert(it, BTreeSet::new());
            all.insert(mk(it).0, it);
        }
        for chunk in items.chunks(batch) {
            self.batch(chunk, mk, &all, &mut answers, SWEEP_WAIT).await;
            if !gap.is_zero() {
                tokio::time::sleep(gap).await;
            }
        }
        let silent: Vec<u32> = items
            .iter()
            .copied()
            .filter(|i| answers[i].is_empty())
            .collect();
        for chunk in silent.chunks(20) {
            tokio::time::sleep(Duration::from_millis(60)).await;
            self.batch(chunk, mk, &all, &mut answers, RETRY_WAIT).await;
        }
        self.batch(&[], mk, &all, &mut answers, QUIET).await;
        answers.into_iter().map(|(k, v)| (k, join(&v))).collect()
    }

    async fn batch(
        &mut self,
        chunk: &[u32],
        mk: &dyn Fn(u32) -> (String, Vec<u8>),
        all: &BTreeMap<String, u32>,
        answers: &mut BTreeMap<u32, BTreeSet<String>>,
        wait: Duration,
    ) {
        let mut late = Vec::new();
        self.refresh(&mut late).await;
        let mut pending: BTreeSet<u32> = chunk.iter().copied().collect();
        for &it in chunk {
            let p = mk(it).1;
            self.send(&p).await;
        }
        // An unmatched answer with no batch to charge it to (the closing
        // `batch(&[], …)` of a sweep or re-probe round) is stray (G3).
        let mut lost: Vec<(String, String)> = Vec::new();
        let mut record = |key: String, class: String, pending: &mut BTreeSet<u32>| {
            if class.is_empty() {
                return;
            }
            match all.get(&key) {
                Some(it) => {
                    answers.get_mut(it).unwrap().insert(class);
                    pending.remove(it);
                }
                None if chunk.is_empty() => lost.push((key, class)),
                None => {
                    for i in chunk {
                        answers
                            .get_mut(i)
                            .unwrap()
                            .insert(format!("unmatched {class}"));
                        pending.remove(i);
                    }
                }
            }
        };
        for p in late {
            let (k, c) = pk::classify(&p);
            record(k, c, &mut pending);
        }
        let end = Instant::now() + wait;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() || (!chunk.is_empty() && pending.is_empty()) {
                break;
            }
            match self.next(left).await {
                Some((k, c)) => record(k, c, &mut pending),
                None => break,
            }
        }
        for (k, c) in lost {
            self.stray_answer("after a sweep or re-probe round", &k, &c);
        }
    }

    /// Go's single: everything one probe brings back. One attempt (Go's
    /// second, for its silent probes, would add nothing here: a late Rust
    /// answer lands in the next probe's window, or the trailing one, and
    /// fails there). `pause`: Go's pause before a packet (the vector's
    /// `pause_after` / `pause_ms`).
    async fn single(&mut self, pkts: &[Vec<u8>], pause: Option<(usize, Duration)>) -> String {
        let mut got = BTreeSet::new();
        let mut late = Vec::new();
        self.refresh(&mut late).await;
        for p in late {
            let (_, c) = pk::classify(&p);
            if !c.is_empty() {
                got.insert(c);
            }
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        for (i, p) in pkts.iter().enumerate() {
            if let Some((at, d)) = pause {
                if i == at {
                    tokio::time::sleep(d).await;
                }
            }
            self.send(p).await;
        }
        let end = Instant::now() + SWEEP_WAIT;
        loop {
            let mut left = end.saturating_duration_since(Instant::now());
            if !got.is_empty() {
                left = left.min(QUIET);
            }
            if left.is_zero() {
                break;
            }
            match self.next(left).await {
                Some((_, c)) if !c.is_empty() => {
                    got.insert(c);
                }
                Some(_) => {}
                None => break,
            }
        }
        join(&got)
    }
}

fn join(s: &BTreeSet<String>) -> String {
    if s.is_empty() {
        "silent".to_string()
    } else {
        s.iter().cloned().collect::<Vec<_>>().join(" + ")
    }
}

/// Probes the Rust stack of `role` as the Go generator probed Go's and
/// compares: an extra or different answer fails; a missing one fails
/// unless FEWER lists it.
/// One sweep section: name, items, batch, gap, and the probe maker.
type Section<'a> = (
    &'a str,
    &'a [u32],
    usize,
    Duration,
    &'a dyn Fn(u32) -> (String, Vec<u8>),
);

async fn surface(role: &str) {
    let v = vector();
    let r = &v["roles"][role];
    assert_eq!(
        v["probe_source_port"].as_u64(),
        Some(u64::from(SOURCE_PORT))
    );
    let server_ip = ip(r["server"].as_str().unwrap());
    let client_ip = ip(r["client"].as_str().unwrap());
    let mtu = r["mtu"].as_u64().unwrap() as u16;
    let cfg = if role == "people" {
        NetConfig::people(1024)
    } else {
        NetConfig::link(256, 8192)
    };
    let (srv, srv_pub, srv_ep) = stack(&server_ip.to_string(), mtu, cfg);
    let mut held_tcp = Vec::new();
    for p in r["tcp_listen"].as_array().unwrap() {
        held_tcp.push(srv.listen_tcp(p.as_u64().unwrap() as u16).unwrap());
    }
    let mut held_udp = Vec::new();
    for p in r["udp_listen"].as_array().unwrap() {
        held_udp.push(srv.listen_udp(p.as_u64().unwrap() as u16).unwrap());
    }
    let mut client = Client::new(srv_pub, srv_ep).await;
    srv.sync_peers(&[peer(client.public, &client_ip.to_string())])
        .unwrap();
    client.handshake().await;
    let mut pr = Prober {
        client,
        src: client_ip,
        dst: server_ip,
        since: Instant::now(),
        t0: Instant::now(),
        rekeys: Vec::new(),
        canary_seq: 0,
        stray: Vec::new(),
    };
    let (src, dst) = (pr.src, server_ip);

    let mut bad: Vec<String> = Vec::new();
    let mut fewer: Vec<String> = Vec::new();
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut judge = |what: String, go: &str, rust: &str| {
        if go == rust {
            return;
        }
        if rust == "silent" {
            if fewer_allowed(role, &what) {
                used.insert(what);
                return;
            }
            fewer.push(format!("{what}: Go {go:?}, Rust silent"));
            return;
        }
        bad.push(format!("{what}: Go {go:?}, Rust {rust:?}"));
    };

    let mk_tcp = move |p: u32| {
        let p = p as u16;
        (
            pk::tcp_key(dst, p, SOURCE_PORT),
            pk::tcp(src, dst, SOURCE_PORT, p, pk::SYN, 1000, 0, true),
        )
    };
    let mk_udp = move |p: u32| {
        let p = p as u16;
        (
            pk::udp_key(dst, p, SOURCE_PORT),
            pk::udp(src, dst, SOURCE_PORT, p, b"probe"),
        )
    };
    let mk_ip = move |p: u32| {
        (
            pk::ip_key(dst, p as u8),
            pk::ipv4(src, dst, p as u8, 1, 0, 64, &[], &[0; 8]),
        )
    };
    let mk_icmp = move |t: u32| {
        (
            pk::icmp_type_key(dst, t as u8, t as u16, 1),
            pk::icmp(src, dst, t as u8, 0, t as u16, 1, &[0; 8]),
        )
    };
    let ports: Vec<u32> = (1..=65535).collect();
    let protos: Vec<u32> = (0..256).filter(|p| ![1, 6, 17].contains(p)).collect();
    let types: Vec<u32> = (0..256).collect();
    let sections: [Section<'_>; 4] = [
        ("tcp_ports", &ports, 512, Duration::ZERO, &mk_tcp),
        ("udp_ports", &ports, 40, Duration::from_millis(45), &mk_udp),
        (
            "ip_protocols",
            &protos,
            40,
            Duration::from_millis(45),
            &mk_ip,
        ),
        (
            "icmp_types",
            &types,
            40,
            Duration::from_millis(45),
            &mk_icmp,
        ),
    ];
    let mut swept = Vec::new();
    for (section, items, batch, gap, mk) in sections {
        let got = pr.sweep(items, batch, gap, mk).await;
        swept.push((section, got, mk));
    }
    let mut recovered: Vec<String> = Vec::new();
    for (section, mut got, mk) in swept {
        let want = expand(&r[section]);
        assert_eq!(want.len(), got.len(), "{section} size");
        let back = pr.reprobe(&want, &mut got, mk).await;
        if !back.is_empty() {
            recovered.push(format!("{section}: {}", runs(&back)));
        }
        for (i, w) in &want {
            judge(format!("{section}:{i}"), w, &got[i]);
        }
    }
    if !recovered.is_empty() {
        eprintln!(
            "{role}: answered only when probed again: {} ({})",
            recovered.join("; "),
            pr.diag()
        );
    }
    let mut frag_silent_at: Option<Instant> = None;
    for p in r["probes"].as_array().unwrap() {
        let name = p["name"].as_str().unwrap();
        let pkts: Vec<Vec<u8>> = p["packets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| hex::decode(h.as_str().unwrap()).unwrap())
            .collect();
        let frag = pkts.iter().any(|p| is_fragment(p));
        if frag {
            // F3: an earlier silent fragment probe may still hold the
            // source's one reassembly (R1); it expires within the gap.
            if let Some(t) = frag_silent_at {
                let left = REASSEMBLY_GAP.saturating_sub(t.elapsed());
                tokio::time::sleep(left).await;
            }
        }
        let pause = p["pause_after"].as_u64().map(|i| {
            (
                i as usize,
                Duration::from_millis(p["pause_ms"].as_u64().unwrap()),
            )
        });
        let got = pr.single(&pkts, pause).await;
        if frag {
            frag_silent_at = (got == "silent").then(Instant::now);
        }
        judge(name.to_string(), p["answer"].as_str().unwrap(), &got);
    }
    // A late answer to the last probe has no next probe to fail in.
    let trailing = pr.single(&[], None).await;
    judge("trailing window".to_string(), "silent", &trailing);
    // The netstack must still answer after the single probes too (a
    // probe that killed it, as the 65520-byte UDP datagram did before
    // round 3's 65515 bound, leaves every later probe silent): fails as
    // "transport lost" here instead of a list of missing answers.
    pr.canary().await;
    // G3: an answer no probe could be credited with is a failure too.
    bad.extend(pr.stray.iter().map(|s| format!("unattributed answer: {s}")));
    drop(held_tcp);
    drop(held_udp);
    let listed: BTreeSet<String> = FEWER
        .iter()
        .filter(|(r, _, _)| *r == role || *r == "*")
        .map(|(_, w, _)| w.to_string())
        .collect();
    // Extra or different answers first: they matter most.
    assert!(
        bad.is_empty() && fewer.is_empty(),
        "{role}: {} answers differ from Go's (extra or different = FAIL):\n{}\n{} answers Rust lacks without a FEWER entry:\n{}\nby section: {}\n{}",
        bad.len(),
        bad.iter().take(40).cloned().collect::<Vec<_>>().join("\n"),
        fewer.len(),
        fewer.iter().take(40).cloned().collect::<Vec<_>>().join("\n"),
        by_section(&fewer),
        pr.diag(),
    );
    assert_eq!(
        listed, used,
        "{role}: FEWER entries that no longer apply (stale)"
    );
}

/// Sorted items as runs: "48600-49382 (783), 50000 (1)".
fn runs(items: &[u32]) -> String {
    let mut v = items.to_vec();
    v.sort_unstable();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + 1 {
            j += 1;
        }
        out.push(if i == j {
            format!("{} (1)", v[i])
        } else {
            format!("{}-{} ({})", v[i], v[j], j - i + 1)
        });
        i = j + 1;
    }
    format!("{} items: {}", v.len(), out.join(", "))
}

/// The missing sweep answers per section, as first / last / count runs.
fn by_section(fewer: &[String]) -> String {
    let mut m: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    for f in fewer {
        let name = f.split(": ").next().unwrap_or("");
        if let Some((s, i)) = name.split_once(':') {
            if let Ok(i) = i.parse::<u32>() {
                m.entry(s).or_default().push(i);
            }
        }
    }
    if m.is_empty() {
        return "none".to_string();
    }
    m.iter()
        .map(|(s, v)| format!("{s}: {}", runs(v)))
        .collect::<Vec<_>>()
        .join("; ")
}

#[tokio::test(flavor = "multi_thread")]
async fn surface_matches_go_people() {
    surface("people").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn surface_matches_go_link() {
    surface("link").await;
}

/// The window field and the window-scale option (None: absent) of a TCP
/// header.
fn window_of(t: &[u8]) -> (u16, Option<u8>) {
    let win = u16::from_be_bytes([t[14], t[15]]);
    let hl = usize::from(t[12] >> 4) * 4;
    let mut i = 20;
    let mut ws = None;
    while i < hl {
        match t[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let len = usize::from(t[i + 1]).max(2);
                if kind == 3 {
                    ws = Some(t[i + 2]);
                }
                i += len;
            }
        }
    }
    (win, ws)
}

/// A handshake from a peer offering window scaling (shift 7, as Linux)
/// and 1000 bytes it sends unread: (the SYN-ACK's window and scale, the
/// window of the data's ACK).
async fn windows_seen(r: &mut Raw, sport: u16) -> ((u16, Option<u8>), u16) {
    let own = r.net.address();
    let src = ip("10.213.0.5");
    r.send(pk::syn_wscale(src, own, sport, 443, 1000, 7)).await;
    let sa = r
        .expect(
            &pk::tcp_key(own, 443, sport),
            "tcp SA",
            Duration::from_secs(2),
        )
        .await
        .expect("no SYN-ACK");
    let syn_ack = window_of(th(&sa));
    let next = seq_of(&sa).wrapping_add(1);
    r.send(pk::tcp(src, own, sport, 443, pk::ACK, 1001, next, false))
        .await;
    r.send(pk::tcp_data(
        src,
        own,
        sport,
        443,
        pk::PSH | pk::ACK,
        1001,
        next,
        &[7u8; 1000],
    ))
    .await;
    let ack = r
        .expect(
            &pk::tcp_key(own, 443, sport),
            "tcp A",
            Duration::from_secs(2),
        )
        .await
        .expect("no ACK of the data");
    (syn_ack, window_of(th(&ack)).0)
}

// Task ARX (user ruling (c), 2026-12-25): with room, an accepted people
// socket has the large receive buffer (64 KiB − 1): its SYN-ACK
// advertises 65535 with window shift 0 to a peer that offers scaling (so
// every window it sends is unscaled, as closing.rs reads them), and with
// 1000 bytes unread its ACK still advertises 64535. Without room for the
// large buffer the socket has 16 KiB, as before.
#[tokio::test]
async fn people_rx_window_reaches_64_kib() {
    let mut r = raw("10.213.0.1", 1280, NetConfig::people(1024));
    let _ln = r.net.listen_tcp(443).unwrap();
    let (syn_ack, ack) = windows_seen(&mut r, 40000).await;
    assert_eq!(syn_ack, (65535, Some(0)), "the large RX's SYN-ACK");
    assert_eq!(ack, 65535 - 1000, "the large RX's window, unscaled");

    // A governor with room for two sockets at 16 KiB, less than one large.
    use wg::governor::{Config, Governor, Role, NETSTACK_SOCKET_COST};
    let small = 2 * 16 * KIB + NETSTACK_SOCKET_COST;
    let g = Governor::with_config(Config {
        floors: [0, 2 * small, 0],
        reserves: [0; 3],
        pool: 0,
        share: 0,
    });
    let (to_net, rx) = mpsc::channel(1024);
    let (tx, from_net) = mpsc::channel(1024);
    let net = Net::attach_packets_governed(
        Packets { rx: rx.into(), tx },
        ip("10.213.0.1"),
        1280,
        NetConfig::people(1024),
        g.lease(Role::People),
    )
    .unwrap();
    let mut r = Raw {
        net: Arc::new(net),
        to_net,
        from_net,
    };
    let _ln = r.net.listen_tcp(443).unwrap();
    assert_eq!(g.used(Role::People), 2 * small, "two 16 KiB listeners");
    let (syn_ack, ack) = windows_seen(&mut r, 40001).await;
    assert_eq!(syn_ack, (16384, Some(0)), "the 16 KiB RX's SYN-ACK");
    assert_eq!(ack, 16384 - 1000);
    assert_eq!(g.refused(Role::People), 0);
}

// Task ARX fix round 2, N1: smoltcp puts a socket reset during its
// handshake back to listening, so SYN → RST cycles would leave a port
// with its refills on top of its pool. After every upkeep a port holds at
// most `POOL` (8) idle listeners, at most `POOL_LARGE` (2) of them with
// the large RX: the surplus is removed, its charge back exactly once,
// nothing counted as a refusal.
#[tokio::test]
async fn reset_handshakes_never_pile_up_idle_listeners() {
    use wg::governor::{Governor, Role, NETSTACK_SOCKET_COST};
    let large = wg::netstack::PEOPLE_RX_LARGE + 16 * KIB + NETSTACK_SOCKET_COST;
    let small = 2 * 16 * KIB + NETSTACK_SOCKET_COST;
    // The pool at rest: 2 large listeners and 6 at 16 KiB.
    let idle = 2 * large + 6 * small;
    let g = Governor::new();
    let (to_net, rx) = mpsc::channel(1024);
    let (tx, from_net) = mpsc::channel(1024);
    let net = Net::attach_packets_governed(
        Packets { rx: rx.into(), tx },
        ip("10.213.0.1"),
        1280,
        NetConfig::people(1024),
        g.lease(Role::People),
    )
    .unwrap();
    let mut r = Raw {
        net: Arc::new(net),
        to_net,
        from_net,
    };
    let _ln = r.net.listen_tcp(443).unwrap();
    assert_eq!(g.used(Role::People), idle, "the pool at rest");
    let own = r.net.address();
    let src = ip("10.213.0.5");
    for cycle in 0..4u16 {
        // Eight handshakes at once take the whole pool; its refills
        // replace them (2 of them large again).
        let ports: Vec<u16> = (0..8).map(|k| 41000 + cycle * 16 + k).collect();
        for &sp in &ports {
            r.send(pk::syn_wscale(src, own, sp, 443, 1000, 7)).await;
            r.expect(&pk::tcp_key(own, 443, sp), "tcp SA", Duration::from_secs(2))
                .await
                .unwrap_or_else(|| panic!("cycle {cycle}: no SYN-ACK on {sp}"));
        }
        assert!(g.used(Role::People) > idle, "cycle {cycle}: refilled");
        // Each reset: back to listening, on top of the refills.
        for &sp in &ports {
            r.send(pk::tcp(src, own, sp, 443, pk::RST, 1001, 0, false))
                .await;
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while g.used(Role::People) != idle && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            g.used(Role::People),
            idle,
            "cycle {cycle}: 2 large + 6 small idle listeners, the rest given back"
        );
    }
    // The port still answers (whichever listener the SYN lands on).
    let (syn_ack, _) = windows_seen(&mut r, 42000).await;
    assert!(
        [(65535, Some(0)), (16384, Some(0))].contains(&syn_ack),
        "{syn_ack:?}"
    );
    assert_eq!(g.refused(Role::People), 0);
}

/// The Go generator's packet builders and classifier
/// (wg/internal/tunnel/oracle_test.go), byte for byte.
mod pk {
    use std::net::{Ipv4Addr, Ipv6Addr};

    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;

    /// A TCP segment with a payload, as one packet.
    #[allow(clippy::too_many_arguments)]
    pub fn tcp_data(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sp: u16,
        dp: u16,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut t = tcp_segment(src, dst, sp, dp, flags, seq, ack, false);
        t.extend_from_slice(payload);
        t[16] = 0;
        t[17] = 0;
        let c = csum(&t, pseudo(src, dst, 6, t.len()));
        t[16..18].copy_from_slice(&c.to_be_bytes());
        ipv4(src, dst, 6, 1, 0, 64, &[], &t)
    }

    /// A UDP header + payload (the IP payload), checksum set.
    pub fn udp_datagram(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let p = udp(src, dst, sp, dp, payload);
        p[20..].to_vec()
    }

    /// Go's `fragments`: an IP payload cut at the given offsets
    /// (multiples of 8), MF on all but the last.
    pub fn frags(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        proto: u8,
        id: u16,
        payload: &[u8],
        cuts: &[usize],
    ) -> Vec<Vec<u8>> {
        let mut bounds = vec![0];
        bounds.extend_from_slice(cuts);
        bounds.push(payload.len());
        let mut out = Vec::new();
        for i in 0..bounds.len() - 1 {
            let mut word = (bounds[i] / 8) as u16;
            if i + 2 < bounds.len() {
                word |= 0x2000;
            }
            out.push(ipv4(
                src,
                dst,
                proto,
                id,
                word,
                64,
                &[],
                &payload[bounds[i]..bounds[i + 1]],
            ));
        }
        out
    }

    fn csum(b: &[u8], mut sum: u32) -> u16 {
        let mut i = 0;
        while i + 1 < b.len() {
            sum += u32::from(u16::from_be_bytes([b[i], b[i + 1]]));
            i += 2;
        }
        if b.len() % 2 == 1 {
            sum += u32::from(b[b.len() - 1]) << 8;
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn pseudo(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, n: usize) -> u32 {
        let (s, d) = (src.octets(), dst.octets());
        let w = |a: u8, b: u8| u32::from(u16::from_be_bytes([a, b]));
        w(s[0], s[1]) + w(s[2], s[3]) + w(d[0], d[1]) + w(d[2], d[3]) + u32::from(proto) + n as u32
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ipv4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        proto: u8,
        id: u16,
        frag: u16,
        ttl: u8,
        opts: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let hl = 20 + opts.len();
        let mut b = vec![0u8; hl + payload.len()];
        b[0] = 0x40 | (hl / 4) as u8;
        let total = b.len() as u16;
        b[2..4].copy_from_slice(&total.to_be_bytes());
        b[4..6].copy_from_slice(&id.to_be_bytes());
        b[6..8].copy_from_slice(&frag.to_be_bytes());
        b[8] = ttl;
        b[9] = proto;
        b[12..16].copy_from_slice(&src.octets());
        b[16..20].copy_from_slice(&dst.octets());
        b[20..hl].copy_from_slice(opts);
        let c = csum(&b[..hl], 0);
        b[10..12].copy_from_slice(&c.to_be_bytes());
        b[hl..].copy_from_slice(payload);
        b
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tcp_segment(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sp: u16,
        dp: u16,
        flags: u8,
        seq: u32,
        ack: u32,
        mss: bool,
    ) -> Vec<u8> {
        let hl = if mss { 24 } else { 20 };
        let mut t = vec![0u8; hl];
        t[0..2].copy_from_slice(&sp.to_be_bytes());
        t[2..4].copy_from_slice(&dp.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = ((hl / 4) as u8) << 4;
        t[13] = flags;
        t[14..16].copy_from_slice(&65535u16.to_be_bytes());
        if mss {
            t[20..24].copy_from_slice(&[2, 4, 0x05, 0xb4]);
        }
        let c = csum(&t, pseudo(src, dst, 6, t.len()));
        t[16..18].copy_from_slice(&c.to_be_bytes());
        t
    }

    /// A SYN with the MSS and a window-scale option of `shift` (not one
    /// of the Go generator's builders: the adaptive RX's window test).
    pub fn syn_wscale(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sp: u16,
        dp: u16,
        seq: u32,
        shift: u8,
    ) -> Vec<u8> {
        let mut t = tcp_segment(src, dst, sp, dp, SYN, seq, 0, true);
        t.extend_from_slice(&[1, 3, 3, shift]);
        t[12] = ((t.len() / 4) as u8) << 4;
        t[16] = 0;
        t[17] = 0;
        let c = csum(&t, pseudo(src, dst, 6, t.len()));
        t[16..18].copy_from_slice(&c.to_be_bytes());
        ipv4(src, dst, 6, 1, 0, 64, &[], &t)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tcp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sp: u16,
        dp: u16,
        flags: u8,
        seq: u32,
        ack: u32,
        mss: bool,
    ) -> Vec<u8> {
        ipv4(
            src,
            dst,
            6,
            1,
            0,
            64,
            &[],
            &tcp_segment(src, dst, sp, dp, flags, seq, ack, mss),
        )
    }

    pub fn udp(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = vec![0u8; 8 + payload.len()];
        u[0..2].copy_from_slice(&sp.to_be_bytes());
        u[2..4].copy_from_slice(&dp.to_be_bytes());
        let n = u.len() as u16;
        u[4..6].copy_from_slice(&n.to_be_bytes());
        u[8..].copy_from_slice(payload);
        let mut c = csum(&u, pseudo(src, dst, 17, u.len()));
        if c == 0 {
            c = 0xffff;
        }
        u[6..8].copy_from_slice(&c.to_be_bytes());
        ipv4(src, dst, 17, 1, 0, 64, &[], &u)
    }

    pub fn icmp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ty: u8,
        code: u8,
        id: u16,
        seq: u16,
        data: &[u8],
    ) -> Vec<u8> {
        let mut m = vec![0u8; 8 + data.len()];
        m[0] = ty;
        m[1] = code;
        m[4..6].copy_from_slice(&id.to_be_bytes());
        m[6..8].copy_from_slice(&seq.to_be_bytes());
        m[8..].copy_from_slice(data);
        let c = csum(&m, 0);
        m[2..4].copy_from_slice(&c.to_be_bytes());
        ipv4(src, dst, 1, 1, 0, 64, &[], &m)
    }

    pub fn ipv6(dst: Ipv6Addr, next: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 40 + payload.len()];
        b[0] = 0x60;
        b[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        b[6] = next;
        b[7] = 64;
        let src: Ipv6Addr = "fd00::5".parse().unwrap();
        b[8..24].copy_from_slice(&src.octets());
        b[24..40].copy_from_slice(&dst.octets());
        b[40..].copy_from_slice(payload);
        b
    }

    pub fn tcp_key(server: Ipv4Addr, server_port: u16, client_port: u16) -> String {
        format!("tcp {server}:{server_port} {client_port}")
    }
    pub fn udp_key(server: Ipv4Addr, server_port: u16, client_port: u16) -> String {
        format!("udp {server}:{server_port} {client_port}")
    }
    pub fn ip_key(server: Ipv4Addr, proto: u8) -> String {
        format!("ip {server} {proto}")
    }
    pub fn icmp_type_key(server: Ipv4Addr, ty: u8, id: u16, seq: u16) -> String {
        if ty == 8 {
            format!("icmp {server} {id} {seq}")
        } else {
            format!("icmpt {server} {ty}")
        }
    }

    fn flags(f: u8) -> String {
        let letters = b"FSRPAUEC";
        (0..8)
            .filter(|i| f & (1 << i) != 0)
            .map(|i| letters[i] as char)
            .collect()
    }

    fn mss(th: &[u8]) -> i64 {
        let off = usize::from(th[12] >> 4) * 4;
        if off > th.len() {
            return -1;
        }
        let o = &th[20..off];
        let mut i = 0;
        while i < o.len() {
            match o[i] {
                0 => return 0,
                1 => {
                    i += 1;
                    continue;
                }
                _ => {}
            }
            if i + 1 >= o.len() || o[i + 1] < 2 {
                return -1;
            }
            if o[i] == 2 && o[i + 1] == 4 && i + 4 <= o.len() {
                return i64::from(u16::from_be_bytes([o[i + 2], o[i + 3]]));
            }
            i += usize::from(o[i + 1]);
        }
        0
    }

    fn addr(b: &[u8]) -> Ipv4Addr {
        Ipv4Addr::new(b[0], b[1], b[2], b[3])
    }

    fn be(b: &[u8]) -> u16 {
        u16::from_be_bytes([b[0], b[1]])
    }

    /// (key, class); class "" for a non-first fragment.
    pub fn classify(b: &[u8]) -> (String, String) {
        if b.is_empty() {
            return (String::new(), "short".into());
        }
        if b[0] >> 4 == 6 {
            return ("ipv6".into(), "ipv6".into());
        }
        if b[0] >> 4 != 4 || b.len() < 20 {
            return ("bad".into(), "bad".into());
        }
        let ihl = usize::from(b[0] & 0x0f) * 4;
        if ihl < 20 || b.len() < ihl {
            return ("bad".into(), "bad".into());
        }
        if be(&b[6..8]) & 0x1fff != 0 {
            return (String::new(), String::new());
        }
        let src = addr(&b[12..16]);
        let pl = &b[ihl..];
        match b[9] {
            6 => {
                if pl.len() < 20 {
                    return ("bad".into(), "tcp short".into());
                }
                let mut class = format!("tcp {}", flags(pl[13]));
                if pl[13] & 0x02 != 0 {
                    class += &format!(" mss={}", mss(pl));
                }
                (tcp_key(src, be(&pl[0..2]), be(&pl[2..4])), class)
            }
            17 => {
                if pl.len() < 8 {
                    return ("bad".into(), "udp short".into());
                }
                (udp_key(src, be(&pl[0..2]), be(&pl[2..4])), "udp".into())
            }
            1 => {
                if pl.len() < 8 {
                    return ("bad".into(), "icmp short".into());
                }
                let (ty, code) = (pl[0], pl[1]);
                let class = format!("icmp {ty}/{code}");
                if ty == 0 {
                    return (
                        format!("icmp {src} {} {}", be(&pl[4..6]), be(&pl[6..8])),
                        class,
                    );
                }
                if ty == 3 || ty == 11 || ty == 12 {
                    return (quoted(&pl[8..]), class);
                }
                (format!("icmpt {src} {ty}"), class)
            }
            p => (ip_key(src, p), format!("ip {p}")),
        }
    }

    fn quoted(q: &[u8]) -> String {
        if q.len() < 20 || q[0] >> 4 != 4 {
            return "quoted ?".into();
        }
        let ihl = usize::from(q[0] & 0x0f) * 4;
        if q.len() < ihl + 8 {
            return "quoted ?".into();
        }
        let dst = addr(&q[16..20]);
        let pl = &q[ihl..];
        match q[9] {
            6 => tcp_key(dst, be(&pl[2..4]), be(&pl[0..2])),
            17 => udp_key(dst, be(&pl[2..4]), be(&pl[0..2])),
            1 => icmp_type_key(dst, pl[0], be(&pl[4..6]), be(&pl[6..8])),
            p => ip_key(dst, p),
        }
    }
}
