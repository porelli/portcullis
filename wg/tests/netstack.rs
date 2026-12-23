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

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use client::{Client, Got};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use wg::netstack::{DialError, Net, NetConfig, TunnelListener};
use wg::tunnel::{self, Packets, PeerConfig, Stack, StackConfig};

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn sa(s: &str) -> SocketAddrV4 {
    s.parse().unwrap()
}

const CLIENT_CAP: NetConfig = NetConfig { tcp_sockets: 256 };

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
    net: Net,
    to_net: mpsc::Sender<Vec<u8>>,
    from_net: mpsc::Receiver<Vec<u8>>,
}

fn raw(addr: &str, mtu: u16, cfg: NetConfig) -> Raw {
    let (to_net, rx) = mpsc::channel(1024);
    let (tx, from_net) = mpsc::channel(1024);
    let net = Net::attach_packets(Packets { rx, tx }, ip(addr), mtu, cfg);
    Raw {
        net,
        to_net,
        from_net,
    }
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
// 2000; at the cap a SYN to an open port is dropped (never an RST) and a
// dial is refused.
#[tokio::test]
async fn socket_cap_d12() {
    assert_eq!(NetConfig::people(1024).tcp_sockets, 1088);
    assert_eq!(NetConfig::link(256, 8192).tcp_sockets, 10448);
    let cap = 20usize;
    let mut r = raw("10.213.0.1", 1280, NetConfig { tcp_sockets: cap });
    let _ln = r.net.listen_tcp(443).unwrap();
    let src = ip("10.213.0.5");
    for i in 0..(cap as u16 + 10) {
        r.send(pk::tcp(
            src,
            ip("10.213.0.1"),
            30000 + i,
            443,
            pk::SYN,
            1000,
            0,
            true,
        ))
        .await;
    }
    let got = r.drain(Duration::from_millis(800)).await;
    let classes: Vec<String> = got.iter().map(|p| pk::classify(p).1).collect();
    let synacks = classes.iter().filter(|c| c.starts_with("tcp SA")).count();
    assert_eq!(synacks, cap, "{classes:?}");
    assert!(
        classes.iter().all(|c| c.starts_with("tcp SA")),
        "something but SYN-ACKs at the cap: {classes:?}"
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

// 64 concurrent connections to one port all complete (the pool of 8
// refills as SYNs take its sockets), each a working echo.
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
    // No SYN waited for a retransmission (1 s): the pool absorbed them.
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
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

// --- the reachability surface (W6) against Go's vector ---

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/reachability_surface.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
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
    // reachability-reassembly
    (
        "*",
        "echo_fragments_3000",
        "smoltcp reassembles at most 1500 bytes",
    ),
    (
        "*",
        "echo_fragment_duplicated",
        "smoltcp drops a datagram with a duplicated fragment",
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
    since: Instant,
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
                    return;
                }
                Got::Tunnel(p) if !p.is_empty() => sink.push(p),
                _ => {}
            }
        }
        panic!("no rekey handshake");
    }

    async fn send(&mut self, p: &[u8]) {
        self.client.send_ip(p).await;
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
        let mut record = |key: String, class: String, pending: &mut BTreeSet<u32>| {
            if class.is_empty() {
                return;
            }
            match all.get(&key) {
                Some(it) => {
                    answers.get_mut(it).unwrap().insert(class);
                    pending.remove(it);
                }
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
                return;
            }
            match self.next(left).await {
                Some((k, c)) => record(k, c, &mut pending),
                None => return,
            }
        }
    }

    /// Go's single: everything one probe brings back.
    async fn single(&mut self, pkts: &[Vec<u8>]) -> String {
        let mut got = BTreeSet::new();
        for attempt in 0..2 {
            if !got.is_empty() {
                break;
            }
            let mut late = Vec::new();
            self.refresh(&mut late).await;
            tokio::time::sleep(Duration::from_millis(60)).await;
            for p in pkts {
                self.send(p).await;
            }
            let wait = if attempt == 0 { SWEEP_WAIT } else { RETRY_WAIT };
            let end = Instant::now() + wait;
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
        since: Instant::now(),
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

    let ports: Vec<u32> = (1..=65535).collect();
    let tcp = pr
        .sweep(&ports, 512, Duration::ZERO, &|p| {
            let p = p as u16;
            (
                pk::tcp_key(dst, p, SOURCE_PORT),
                pk::tcp(src, dst, SOURCE_PORT, p, pk::SYN, 1000, 0, true),
            )
        })
        .await;
    let udp = pr
        .sweep(&ports, 40, Duration::from_millis(45), &|p| {
            let p = p as u16;
            (
                pk::udp_key(dst, p, SOURCE_PORT),
                pk::udp(src, dst, SOURCE_PORT, p, b"probe"),
            )
        })
        .await;
    let protos: Vec<u32> = (0..256).filter(|p| ![1, 6, 17].contains(p)).collect();
    let ipp = pr
        .sweep(&protos, 40, Duration::from_millis(45), &|p| {
            (
                pk::ip_key(dst, p as u8),
                pk::ipv4(src, dst, p as u8, 1, 0, 64, &[], &[0; 8]),
            )
        })
        .await;
    let types: Vec<u32> = (0..256).collect();
    let icmp = pr
        .sweep(&types, 40, Duration::from_millis(45), &|t| {
            (
                pk::icmp_type_key(dst, t as u8, t as u16, 1),
                pk::icmp(src, dst, t as u8, 0, t as u16, 1, &[0; 8]),
            )
        })
        .await;
    for (section, got) in [
        ("tcp_ports", &tcp),
        ("udp_ports", &udp),
        ("ip_protocols", &ipp),
        ("icmp_types", &icmp),
    ] {
        let want = expand(&r[section]);
        assert_eq!(want.len(), got.len(), "{section} size");
        for (i, w) in &want {
            judge(format!("{section}:{i}"), w, &got[i]);
        }
    }
    for p in r["probes"].as_array().unwrap() {
        let name = p["name"].as_str().unwrap();
        let pkts: Vec<Vec<u8>> = p["packets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| hex::decode(h.as_str().unwrap()).unwrap())
            .collect();
        let got = pr.single(&pkts).await;
        judge(name.to_string(), p["answer"].as_str().unwrap(), &got);
    }
    drop(held_tcp);
    drop(held_udp);
    let listed: BTreeSet<String> = FEWER
        .iter()
        .filter(|(r, _, _)| *r == role || *r == "*")
        .map(|(_, w, _)| w.to_string())
        .collect();
    assert_eq!(
        listed, used,
        "{role}: FEWER entries that no longer apply (stale)"
    );
    assert!(
        bad.is_empty() && fewer.is_empty(),
        "{role}: {} answers differ from Go's (extra or different = FAIL):\n{}\n{} answers Rust lacks without a FEWER entry:\n{}",
        bad.len(),
        bad.iter().take(40).cloned().collect::<Vec<_>>().join("\n"),
        fewer.len(),
        fewer.iter().take(40).cloned().collect::<Vec<_>>().join("\n"),
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn surface_matches_go_people() {
    surface("people").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn surface_matches_go_link() {
    surface("link").await;
}

/// The Go generator's packet builders and classifier
/// (wg/internal/tunnel/oracle_test.go), byte for byte.
mod pk {
    use std::net::{Ipv4Addr, Ipv6Addr};

    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    const _: u8 = FIN;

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
