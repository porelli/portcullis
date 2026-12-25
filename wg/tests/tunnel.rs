//! internal/tunnel at the stack level (tunnel_test.go `TestKeys`,
//! `TestSyncPeersDiff`) and the device loop's security rules (W5): cryptokey
//! routing, peer sync, endpoint roaming, initiations, the UDP bind, peer
//! stats and key hygiene. The traffic is raw IP packets on `Stack::packets()`
//! (Task 9 puts the netstack there); the peer is the noise-crate client of
//! `support/client.rs`.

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

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use client::{ipv4_udp, ipv6_udp, Client, Got};
use wg::tunnel::{
    self, bind_pair_with, route_inbound, route_outbound, truncate_to_second, Family, HandshakeLoad,
    InboundRx, OpenError, Packets, PeerConfig, Ratelimiter, Stack, StackConfig,
    UNDER_LOAD_MESSAGES,
};

const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(800);

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn peer(key: [u8; 32], addr: &str) -> PeerConfig {
    PeerConfig {
        public_key: key,
        ip: ip(addr),
        endpoint: None,
        keepalive: 0,
    }
}

struct Server {
    stack: Stack,
    public: [u8; 32],
    endpoint: SocketAddr,
    packets: Packets,
}

fn server(addr: &str) -> Server {
    let key = tunnel::generate_key().unwrap();
    let public = tunnel::public_key_of(&key).unwrap();
    let stack = Stack::new(StackConfig {
        private_key: key,
        listen_port: 0,
        address: ip(addr),
        mtu: 1280,
    })
    .unwrap();
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, stack.listen_port()));
    let packets = stack.packets().expect("packets taken");
    Server {
        stack,
        public,
        endpoint,
        packets,
    }
}

async fn expect_packet(rx: &mut InboundRx, want: &[u8]) {
    let got = tokio::time::timeout(WAIT, rx.recv())
        .await
        .expect("no packet delivered")
        .expect("channel closed");
    assert_eq!(got, want, "delivered packet differs");
}

async fn expect_none(rx: &mut InboundRx) {
    if let Ok(Some(p)) = tokio::time::timeout(QUIET, rx.recv()).await {
        panic!("a packet was delivered: {p:02x?}");
    }
}

fn udp(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
    ipv4_udp(ip(src), ip(dst), 4000, 53, payload)
}

fn endpoint_of(s: &Stack, key: &[u8; 32]) -> Option<SocketAddr> {
    let k = tunnel::key_string(key);
    s.peers()
        .into_iter()
        .find(|p| p.public_key == k)
        .expect("peer not configured")
        .endpoint
}

// TestKeys: GenerateKey clamps, KeyString(PublicKeyOf) is 44 characters.
// Go's `New` also refuses an IPv6 address ("tunnel: address must be
// IPv4"); in Rust `StackConfig::address` is an `Ipv4Addr`, so that input
// can't be built (the refusal is the type).
#[test]
fn test_keys() {
    let k = tunnel::generate_key().unwrap();
    assert!(
        k[0] & 7 == 0 && k[31] & 128 == 0 && k[31] & 64 != 0,
        "not clamped"
    );
    let s = tunnel::key_string(&tunnel::public_key_of(&k).unwrap());
    assert_eq!(s.len(), 44, "public key {s:?}");
}

// TestSyncPeersDiff, at the stack level.
#[tokio::test(flavor = "multi_thread")]
async fn test_sync_peers_diff() {
    let mut srv = server("10.78.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    let mut b = Client::new(srv.public, srv.endpoint).await;
    let both = [peer(a.public, "10.78.0.2"), peer(b.public, "10.78.0.3")];
    srv.stack.sync_peers(&both).unwrap();
    a.handshake().await;
    b.handshake().await;
    let pa = udp("10.78.0.2", "10.78.0.1", b"a");
    let pb = udp("10.78.0.3", "10.78.0.1", b"b");
    a.send_ip(&pa).await;
    expect_packet(&mut srv.packets.rx, &pa).await;
    b.send_ip(&pb).await;
    expect_packet(&mut srv.packets.rx, &pb).await;

    let before = srv.stack.handshakes();
    let hs_a = before[&tunnel::key_string(&a.public)];
    assert!(hs_a.is_some(), "a has no handshake");
    // Drop b: a keeps its session (same handshake time), b is gone.
    srv.stack.sync_peers(&both[..1]).unwrap();
    let after = srv.stack.handshakes();
    assert!(
        !after.contains_key(&tunnel::key_string(&b.public)),
        "b still a peer"
    );
    assert_eq!(
        after[&tunnel::key_string(&a.public)],
        hs_a,
        "a's handshake changed"
    );
    a.send_ip(&pa).await;
    expect_packet(&mut srv.packets.rx, &pa).await;
    b.send_ip(&pb).await;
    expect_none(&mut srv.packets.rx).await;

    // Re-adding with a new address replaces a's allowed IP.
    srv.stack
        .sync_peers(&[peer(a.public, "10.78.0.9")])
        .unwrap();
    let ps = srv.stack.peers();
    assert_eq!(ps.len(), 1);
    assert_eq!(ps[0].ip, ip("10.78.0.9"));
    a.send_ip(&pa).await;
    expect_none(&mut srv.packets.rx).await;
    let p9 = udp("10.78.0.9", "10.78.0.1", b"nine");
    a.send_ip(&p9).await;
    expect_packet(&mut srv.packets.rx, &p9).await;
}

// receive.go:466-499: only an IPv4 packet whose source is the peer's own
// /32 reaches the netstack, trimmed to its total length.
#[tokio::test(flavor = "multi_thread")]
async fn cryptokey_routing_drops_spoofed_sources() {
    let mut srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    let b = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5"), peer(b.public, "10.213.0.6")])
        .unwrap();
    a.handshake().await;

    let mut long = udp("10.213.0.5", "10.213.0.1", b"x");
    long[2..4].copy_from_slice(&200u16.to_be_bytes()); // total length > packet
    let mut short = udp("10.213.0.5", "10.213.0.1", b"x");
    short[2..4].copy_from_slice(&19u16.to_be_bytes()); // total length < header
    let mut v5 = udp("10.213.0.5", "10.213.0.1", b"x");
    v5[0] = 0x55;
    let spoofed: Vec<Vec<u8>> = vec![
        udp("10.213.0.6", "10.213.0.1", b"another peer"),
        udp("10.213.0.1", "10.213.0.1", b"the server"),
        udp("10.99.0.1", "10.213.0.1", b"outside"),
        udp("0.0.0.0", "10.213.0.1", b"unspecified"),
        udp("10.213.0.255", "10.213.0.1", b"broadcast"),
        ipv6_udp(
            "fd00::5".parse::<Ipv6Addr>().unwrap(),
            "fd00::1".parse::<Ipv6Addr>().unwrap(),
            b"v6",
        ),
        vec![0x45, 0, 0, 10, 0, 0, 0, 0, 64, 17], // shorter than a header
        long,
        short,
        v5,
    ];
    for p in &spoofed {
        a.send_ip(p).await;
    }
    // The controls: a's own address, and one with trailing bytes past its
    // total length (delivered trimmed, as wireguard-go does).
    let own = udp("10.213.0.5", "10.213.0.1", b"own");
    a.send_ip(&own).await;
    expect_packet(&mut srv.packets.rx, &own).await;
    let mut padded = own.clone();
    padded.extend_from_slice(&[0xee; 7]);
    a.send_ip(&padded).await;
    expect_packet(&mut srv.packets.rx, &own).await;
    expect_none(&mut srv.packets.rx).await;
}

#[test]
fn routing_rules_match_wireguard_go() {
    let me = ip("10.213.0.5");
    let p = udp("10.213.0.5", "10.213.0.1", b"x");
    assert_eq!(route_inbound(&p, me), Some(&p[..]));
    let mut padded = p.clone();
    padded.push(0);
    assert_eq!(route_inbound(&padded, me), Some(&p[..]));
    assert_eq!(route_inbound(&p, ip("10.213.0.6")), None);
    assert_eq!(route_inbound(&[], me), None);
    assert_eq!(route_inbound(&p[..19], me), None);
    let v6 = ipv6_udp(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, b"x");
    assert_eq!(route_inbound(&v6, me), None);

    assert_eq!(route_outbound(&p), Some(ip("10.213.0.1")));
    assert_eq!(route_outbound(&p[..20]), Some(ip("10.213.0.1")));
    assert_eq!(route_outbound(&p[..19]), None);
    assert_eq!(route_outbound(&[]), None);
    assert_eq!(route_outbound(&v6), None);
    let mut v7 = p.clone();
    v7[0] = 0x75;
    assert_eq!(route_outbound(&v7), None);
}

// send.go:253-274: a packet goes only to the peer whose /32 is its
// destination; anything else is dropped.
#[tokio::test(flavor = "multi_thread")]
async fn outbound_without_peer_dropped() {
    let srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    a.handshake().await;
    // The server's session is confirmed once a's keepalive is in.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let tx = srv.packets.tx.clone();
    for p in [
        udp("10.213.0.1", "10.213.0.99", b"no such peer"),
        udp("10.213.0.1", "10.214.0.5", b"another subnet"),
        ipv6_udp(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, b"v6"),
        vec![],
        vec![0x45, 0, 0],
    ] {
        tx.send(p).await.unwrap();
    }
    let ctl = udp("10.213.0.1", "10.213.0.5", b"to a");
    tx.send(ctl.clone()).await.unwrap();
    let got = a.recv_ip(WAIT).await.expect("control not delivered");
    assert_eq!(
        got[..ctl.len()],
        ctl[..],
        "the first packet a gets is the control"
    );
    assert!(a.recv_ip(QUIET).await.is_none(), "a got a dropped packet");
}

// RemovePeer: a removed peer's sessions are gone at once; re-adding the
// key starts with none.
#[tokio::test(flavor = "multi_thread")]
async fn removed_peer_session_gone() {
    let mut srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    a.handshake().await;
    let p = udp("10.213.0.5", "10.213.0.1", b"x");
    a.send_ip(&p).await;
    expect_packet(&mut srv.packets.rx, &p).await;

    srv.stack.sync_peers(&[]).unwrap();
    assert!(srv.stack.handshakes().is_empty());
    a.send_ip(&p).await;
    expect_none(&mut srv.packets.rx).await;

    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    assert_eq!(srv.stack.handshakes()[&tunnel::key_string(&a.public)], None);
    a.send_ip(&p).await;
    expect_none(&mut srv.packets.rx).await;
    // Only a new handshake opens it again.
    a.handshake().await;
    a.send_ip(&p).await;
    expect_packet(&mut srv.packets.rx, &p).await;
}

// SyncPeers skips a peer equal to the one it has: its session survives.
#[tokio::test(flavor = "multi_thread")]
async fn unchanged_peer_keeps_session() {
    let mut srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    let b = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    a.handshake().await;
    let p = udp("10.213.0.5", "10.213.0.1", b"x");
    a.send_ip(&p).await;
    expect_packet(&mut srv.packets.rx, &p).await;
    let key = tunnel::key_string(&a.public);
    let hs = srv.stack.handshakes()[&key];
    let st = srv.stack.peer_stats()[&key];
    assert!(hs.is_some());

    srv.stack
        .sync_peers(&[peer(b.public, "10.213.0.6"), peer(a.public, "10.213.0.5")])
        .unwrap();
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5"), peer(b.public, "10.213.0.6")])
        .unwrap();
    assert_eq!(srv.stack.handshakes()[&key], hs);
    let st2 = srv.stack.peer_stats()[&key];
    assert_eq!((st2.rx, st2.tx), (st.rx, st.tx), "counters reset");
    a.send_ip(&p).await;
    expect_packet(&mut srv.packets.rx, &p).await;
    let back = udp("10.213.0.1", "10.213.0.5", b"back");
    srv.packets.tx.send(back.clone()).await.unwrap();
    let got = a.recv_ip(WAIT).await.expect("no packet back");
    assert_eq!(got[..back.len()], back[..]);
    assert_eq!(srv.stack.handshakes()[&key], hs, "a new handshake happened");
}

// replace_allowed_ips: a new address for the same key keeps the session;
// the old address is no longer the peer's.
#[tokio::test(flavor = "multi_thread")]
async fn address_change_keeps_session() {
    let mut srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    a.handshake().await;
    let p5 = udp("10.213.0.5", "10.213.0.1", b"5");
    a.send_ip(&p5).await;
    expect_packet(&mut srv.packets.rx, &p5).await;
    let key = tunnel::key_string(&a.public);
    let hs = srv.stack.handshakes()[&key];

    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.7")])
        .unwrap();
    assert_eq!(srv.stack.handshakes()[&key], hs);
    let p7 = udp("10.213.0.7", "10.213.0.1", b"7");
    a.send_ip(&p5).await;
    a.send_ip(&p7).await;
    expect_packet(&mut srv.packets.rx, &p7).await;
    expect_none(&mut srv.packets.rx).await;

    srv.packets
        .tx
        .send(udp("10.213.0.1", "10.213.0.5", b"old"))
        .await
        .unwrap();
    let new = udp("10.213.0.1", "10.213.0.7", b"new");
    srv.packets.tx.send(new.clone()).await.unwrap();
    let got = a.recv_ip(WAIT).await.expect("nothing to the new address");
    assert_eq!(got[..new.len()], new[..]);
    assert!(a.recv_ip(QUIET).await.is_none());
    assert_eq!(srv.stack.handshakes()[&key], hs, "a new handshake happened");
}

// SyncPeers' refusals come before any change, in Go's order and texts.
#[tokio::test(flavor = "multi_thread")]
async fn own_key_refused_before_change() {
    let srv = server("10.213.0.1");
    let a = Client::new(srv.public, srv.endpoint).await;
    let b = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    let only_a = srv.stack.peers();
    let cases: Vec<(Vec<PeerConfig>, &str)> = vec![
        (
            vec![peer(b.public, "10.213.0.6"), peer(srv.public, "10.213.0.7")],
            "tunnel: a peer has the stack's own key",
        ),
        (
            vec![
                peer(srv.public, "10.213.0.6"),
                peer(srv.public, "10.213.0.7"),
            ],
            "tunnel: a peer has the stack's own key",
        ),
        (
            vec![peer(b.public, "10.213.0.6"), peer(b.public, "10.213.0.7")],
            "tunnel: duplicate peer key or address",
        ),
        (
            vec![peer(a.public, "10.213.0.6"), peer(b.public, "10.213.0.6")],
            "tunnel: duplicate peer key or address",
        ),
        (
            // A duplicate before the own key: Go checks it first.
            vec![
                peer(b.public, "10.213.0.6"),
                peer(b.public, "10.213.0.6"),
                peer(srv.public, "10.213.0.9"),
            ],
            "tunnel: duplicate peer key or address",
        ),
    ];
    for (peers, want) in cases {
        assert_eq!(srv.stack.sync_peers(&peers), Err(want.to_string()));
        assert_eq!(srv.stack.peers(), only_a, "changed by a refused sync");
    }
}

// receive.go:374, :401, :459/:515: the endpoint follows only packets that
// authenticate (a consumed initiation or response, a decrypted data packet
// that passed the replay filter).
#[tokio::test(flavor = "multi_thread")]
async fn roam_on_authenticated_only() {
    let mut srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    let init = a.initiation();
    a.send_raw(&init).await;
    let resp = a.recv_raw(WAIT).await.expect("no response");
    let Got::Network(keepalive) = a.process(&resp, srv.endpoint) else {
        panic!("response refused");
    };
    a.send_raw(&keepalive).await;
    let p1 = udp("10.213.0.5", "10.213.0.1", b"1");
    let d1 = a.encapsulate(&p1);
    a.send_raw(&d1).await;
    expect_packet(&mut srv.packets.rx, &p1).await;
    let home = a.local();
    assert_eq!(endpoint_of(&srv.stack, &a.public), Some(home));

    let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut bad_tag = a.encapsulate(&udp("10.213.0.5", "10.213.0.1", b"2"));
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 1;
    let mut bad_mac = init.clone();
    bad_mac[120] ^= 1;
    let forged: Vec<Vec<u8>> = vec![
        vec![0xde, 0xad, 0xbe, 0xef],
        vec![4, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0],
        d1.clone(),        // a replayed data packet
        init.clone(),      // a replayed initiation
        keepalive.clone(), // a replayed keepalive
        bad_tag,
        bad_mac,
        resp.clone(), // the server's own response sent back
    ];
    for f in &forged {
        other.send_to(f, srv.endpoint).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            endpoint_of(&srv.stack, &a.public),
            Some(home),
            "endpoint moved by a forged packet {:02x?}",
            &f[..f.len().min(8)]
        );
    }
    expect_none(&mut srv.packets.rx).await;

    // An authentic packet from the new address moves it.
    let p3 = udp("10.213.0.5", "10.213.0.1", b"3");
    let d3 = a.encapsulate(&p3);
    other.send_to(&d3, srv.endpoint).await.unwrap();
    expect_packet(&mut srv.packets.rx, &p3).await;
    let there = other.local_addr().unwrap();
    assert_eq!(endpoint_of(&srv.stack, &a.public), Some(there));
    let back = udp("10.213.0.1", "10.213.0.5", b"back");
    srv.packets.tx.send(back.clone()).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(WAIT, other.recv_from(&mut buf))
        .await
        .expect("nothing sent to the new endpoint")
        .unwrap();
    match a.process(&buf[..n], srv.endpoint) {
        Got::Tunnel(p) => assert_eq!(p[..back.len()], back[..]),
        other => panic!("not the packet: {other:?}"),
    }
}

// A server peer has no endpoint until it handshakes in: nothing is ever
// sent toward it (W5). A configured endpoint does get the initiation.
#[tokio::test(flavor = "multi_thread")]
async fn no_initiation_without_endpoint() {
    let srv = server("10.213.0.1");
    let a = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    for _ in 0..5 {
        srv.packets
            .tx
            .send(udp("10.213.0.1", "10.213.0.5", b"x"))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let st = srv.stack.peer_stats()[&tunnel::key_string(&a.public)];
    assert_eq!((st.rx, st.tx), (0, 0), "something was sent: {st:?}");
    assert_eq!(endpoint_of(&srv.stack, &a.public), None);
    assert!(a.recv_raw(QUIET).await.is_none());

    // The control: the same with an endpoint sends an initiation there.
    let far = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let far_key = tunnel::public_key_of(&tunnel::generate_key().unwrap()).unwrap();
    let mut with_ep = peer(far_key, "10.213.0.8");
    with_ep.endpoint = Some(far.local_addr().unwrap());
    srv.stack.sync_peers(&[with_ep]).unwrap();
    srv.packets
        .tx
        .send(udp("10.213.0.1", "10.213.0.8", b"x"))
        .await
        .unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(WAIT, far.recv_from(&mut buf))
        .await
        .expect("no initiation toward the endpoint")
        .unwrap();
    assert_eq!((n, buf[0]), (148, 1), "not a handshake initiation");
}

fn errno(n: i32, syscall: &'static str) -> OpenError {
    OpenError {
        syscall,
        err: io::Error::from_raw_os_error(n),
    }
}

// conn/bind_std.go:159-196 (StdNetBind.Open): EAFNOSUPPORT from either
// family is tolerated, any other error refuses; with port 0 an EADDRINUSE
// on the IPv6 side retries (up to 100 times).
#[test]
fn ipv6_bind_failure_tolerated() {
    let real = |f: Family, port: u16| tunnel::open_udp(f, port);
    let mut v6_unsupported = |f: Family, port: u16| match f {
        Family::V4 => real(f, port),
        Family::V6 => Err(errno(tunnel::EAFNOSUPPORT, "socket")),
    };
    let b = bind_pair_with(0, &mut v6_unsupported).unwrap();
    assert!(b.v4.is_some() && b.v6.is_none());
    assert_ne!(b.port, 0);
    assert_eq!(b.v4.as_ref().unwrap().local_addr().unwrap().port(), b.port);

    let mut v4_unsupported = |f: Family, port: u16| match f {
        Family::V4 => Err(errno(tunnel::EAFNOSUPPORT, "socket")),
        Family::V6 => real(f, port),
    };
    match bind_pair_with(0, &mut v4_unsupported) {
        Ok(b) => assert!(b.v4.is_none() && b.v6.is_some()),
        // A host without IPv6 can't give the control.
        Err(e) => assert!(e.starts_with("listen udp6 :0: "), "{e}"),
    }

    let mut none = |_: Family, _: u16| Err(errno(tunnel::EAFNOSUPPORT, "socket"));
    let e = bind_pair_with(0, &mut none).unwrap_err();
    #[cfg(target_os = "linux")]
    assert_eq!(e, "address family not supported by protocol");
    let _ = e;

    // Any other IPv6 error refuses (EACCES = 13 on Linux and macOS).
    let mut v6_denied = |f: Family, port: u16| match f {
        Family::V4 => real(f, port),
        Family::V6 => Err(errno(13, "bind")),
    };
    let e = bind_pair_with(0, &mut v6_denied).unwrap_err();
    assert!(e.starts_with("listen udp6 :"), "{e}");
    #[cfg(target_os = "linux")]
    assert!(e.ends_with(": bind: permission denied"), "{e}");

    // Port 0: an IPv6 EADDRINUSE picks another port.
    let mut tries = 0;
    let mut busy_v6 = |f: Family, port: u16| match f {
        Family::V4 => real(f, port),
        Family::V6 if tries < 3 => {
            tries += 1;
            Err(errno(tunnel::EADDRINUSE, "bind"))
        }
        Family::V6 => Err(errno(tunnel::EAFNOSUPPORT, "socket")),
    };
    assert!(bind_pair_with(0, &mut busy_v6).unwrap().v4.is_some());
    assert_eq!(tries, 3);
    // A fixed port doesn't retry.
    let held = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let e = bind_pair_with(port, &mut |f, p| real(f, p)).unwrap_err();
    assert!(
        e.starts_with(&format!("listen udp4 :{port}: bind: ")),
        "{e}"
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        e,
        format!("listen udp4 :{port}: bind: address already in use")
    );

    // Stack::new wraps it as Go's `tunnel: up: %w`.
    let e = Stack::new(StackConfig {
        private_key: tunnel::generate_key().unwrap(),
        listen_port: port,
        address: ip("10.213.0.1"),
        mtu: 1280,
    })
    .unwrap_err();
    assert!(
        e.starts_with(&format!("tunnel: up: listen udp4 :{port}: bind: ")),
        "{e}"
    );
}

// timers.go:183 (timersHandshakeComplete): the initiator records the
// handshake when the response is in (receive.go:421), the responder when
// the first packet of the new session decrypts (receive.go:458-460). The time
// is wall time truncated to the second (every Go reader truncates it:
// people.go:162, link.go:197).
#[tokio::test(flavor = "multi_thread")]
async fn handshake_time_truncated_wall() {
    let srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    let key = tunnel::key_string(&a.public);
    let before = truncate_to_second(SystemTime::now());
    let keepalive = a.handshake_unconfirmed().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        srv.stack.handshakes()[&key],
        None,
        "recorded before confirmation"
    );
    a.send_raw(&keepalive).await;
    let t = poll_handshake(&srv.stack, &key).await;
    let after = SystemTime::now();
    assert!(
        before <= t && t <= after,
        "{t:?} not in [{before:?}, {after:?}]"
    );
    assert_eq!(t.duration_since(UNIX_EPOCH).unwrap().subsec_nanos(), 0);
    assert_eq!(srv.stack.peer_stats()[&key].handshake, Some(t));

    // The initiator side: a Stack with an endpoint and a keepalive dials.
    let ckey = tunnel::generate_key().unwrap();
    let cpub = tunnel::public_key_of(&ckey).unwrap();
    let cli = Stack::new(StackConfig {
        private_key: ckey,
        listen_port: 0,
        address: ip("10.213.0.6"),
        mtu: 1280,
    })
    .unwrap();
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5"), peer(cpub, "10.213.0.6")])
        .unwrap();
    let mut to_srv = peer(srv.public, "10.213.0.1");
    to_srv.endpoint = Some(srv.endpoint);
    to_srv.keepalive = 1;
    cli.sync_peers(&[to_srv]).unwrap();
    let t = poll_handshake(&cli, &tunnel::key_string(&srv.public)).await;
    assert_eq!(t.duration_since(UNIX_EPOCH).unwrap().subsec_nanos(), 0);
    poll_handshake(&srv.stack, &tunnel::key_string(&cpub)).await;
}

async fn poll_handshake(s: &Stack, key: &str) -> SystemTime {
    for _ in 0..100 {
        if let Some(t) = s.handshakes()[key] {
            return t;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no handshake recorded for {key}");
}

#[test]
fn truncate_is_go_truncate_second() {
    let t = UNIX_EPOCH + Duration::new(1_700_000_000, 999_999_999);
    assert_eq!(
        truncate_to_second(t),
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    );
    let t = UNIX_EPOCH + Duration::from_secs(5);
    assert_eq!(truncate_to_second(t), t);
}

// peer.go:142 (tx: every datagram sent to the peer), receive.go:377, :404,
// :463 (rx: a consumed initiation or response, and each authenticated data
// message whole, keepalives included).
#[tokio::test(flavor = "multi_thread")]
async fn peer_stats_byte_counts() {
    let mut srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    let key = tunnel::key_string(&a.public);
    a.handshake().await;
    poll_handshake(&srv.stack, &key).await;
    poll_stats(&srv.stack, &key, (148 + 32, 92)).await;
    // 28 + 5 = 33 bytes, padded to 48: 16 + 48 + 16 on the wire.
    let p = udp("10.213.0.5", "10.213.0.1", b"hello");
    a.send_ip(&p).await;
    expect_packet(&mut srv.packets.rx, &p).await;
    poll_stats(&srv.stack, &key, (148 + 32 + 80, 92)).await;
    // A dropped (spoofed) packet still counts as received (receive.go:463
    // is before the source check).
    a.send_ip(&udp("10.213.0.6", "10.213.0.1", b"hello")).await;
    expect_none(&mut srv.packets.rx).await;
    poll_stats(&srv.stack, &key, (148 + 32 + 160, 92)).await;
    let back = udp("10.213.0.1", "10.213.0.5", b"hello");
    srv.packets.tx.send(back).await.unwrap();
    a.recv_ip(WAIT).await.expect("nothing back");
    poll_stats(&srv.stack, &key, (148 + 32 + 160, 92 + 80)).await;
}

/// Waits (bounded by WAIT) until the peer's (rx, tx) is `want`, then
/// asserts it (F5: the device counts tx after `send_to`, as wireguard-go's
/// peer.go:142, so a test that reads it right after the datagram arrived
/// can be early under load; the counts are only ever added to).
async fn poll_stats(s: &Stack, key: &str, want: (u64, u64)) {
    let end = tokio::time::Instant::now() + WAIT;
    loop {
        let st = s.peer_stats()[key];
        if (st.rx, st.tx) == want || tokio::time::Instant::now() >= end {
            assert_eq!((st.rx, st.tx), want, "peer (rx, tx)");
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits (bounded by WAIT) until the peer's endpoint is `want`.
async fn poll_endpoint(s: &Stack, key: &[u8; 32], want: SocketAddr) {
    let end = tokio::time::Instant::now() + WAIT;
    loop {
        let got = endpoint_of(s, key);
        if got == Some(want) || tokio::time::Instant::now() >= end {
            assert_eq!(got, Some(want), "peer endpoint");
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// Keys never reach a Debug form or an error text.
#[tokio::test(flavor = "multi_thread")]
async fn private_key_never_in_debug_or_logs() {
    let key = tunnel::generate_key().unwrap();
    let forms = [
        tunnel::key_string(&key),
        hex::encode(*key),
        format!("{:?}", *key),
        format!("{:?}", &key[..8]),
        key[..6]
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(", "),
    ];
    let check = |what: &str, text: &str| {
        for f in &forms {
            assert!(
                !text.contains(f.as_str()),
                "{what} carries the private key: {text}"
            );
        }
    };
    let cfg = StackConfig {
        private_key: key.clone(),
        listen_port: 0,
        address: ip("10.213.0.1"),
        mtu: 1280,
    };
    check("StackConfig Debug", &format!("{cfg:?} {cfg:#?}"));
    let stack = Stack::new(cfg).unwrap();
    check("Stack Debug", &format!("{stack:?} {stack:#?}"));
    let other = tunnel::public_key_of(&tunnel::generate_key().unwrap()).unwrap();
    stack.sync_peers(&[peer(other, "10.213.0.5")]).unwrap();
    check("peers", &format!("{:?}", stack.peers()));
    check("handshakes", &format!("{:?}", stack.handshakes()));
    check("peer stats", &format!("{:?}", stack.peer_stats()));
    let own = tunnel::public_key_of(&key).unwrap();
    let e = stack.sync_peers(&[peer(own, "10.213.0.6")]).unwrap_err();
    check("sync error", &e);
    let busy = Stack::new(StackConfig {
        private_key: key.clone(),
        listen_port: stack.listen_port(),
        address: ip("10.213.0.1"),
        mtu: 1280,
    })
    .unwrap_err();
    check("bind error", &busy);
    assert_eq!(stack.public_key(), tunnel::key_string(&own));
    assert!(stack.packets().is_some() && stack.packets().is_none());
}

// noise-protocol.go:405-416: an initiation within HandshakeInitationRate
// (20 ms) of the last one consumed for the peer is dropped as a flood, even
// though it is fresh (a newer timestamp) and authentic. The same bytes
// later are accepted, so the first drop was the flood check alone.
#[tokio::test(flavor = "multi_thread")]
async fn handshake_flood_dropped() {
    let srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = vec![0u8; 2048];
    // F5: the drop needs the device to handle the second initiation within
    // 20 ms of the first, which a loaded host can't promise; so the pair
    // is tried up to 5 times, and one attempt must show the drop. A device
    // without the check answers every attempt and fails.
    let mut init2 = None;
    let mut answered = 0;
    for _ in 0..5 {
        let i1 = a.initiation();
        let i2 = a.initiation();
        a.send_raw(&i1).await;
        other.send_to(&i2, srv.endpoint).await.unwrap();
        let resp = a.recv_raw(WAIT).await.expect("no response to the first");
        assert_eq!(resp.len(), 92, "not a response: {resp:02x?}");
        let flooded = tokio::time::timeout(QUIET, other.recv_from(&mut buf))
            .await
            .is_err();
        if flooded {
            init2 = Some(i2);
            break;
        }
        answered += 1;
        // Past the window before the next pair, with fresher initiations.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let init2 = init2.unwrap_or_else(|| {
        panic!("the flooding initiation was answered in all {answered} attempts")
    });
    poll_endpoint(&srv.stack, &a.public, a.local()).await;
    assert!(a.recv_raw(Duration::from_millis(100)).await.is_none());

    // Past the 20 ms, the same (fresh) initiation is consumed.
    tokio::time::sleep(Duration::from_millis(25)).await;
    other.send_to(&init2, srv.endpoint).await.unwrap();
    let (n, _) = tokio::time::timeout(WAIT, other.recv_from(&mut buf))
        .await
        .expect("the later initiation was not answered")
        .unwrap();
    assert_eq!(n, 92);
    poll_endpoint(&srv.stack, &a.public, other.local_addr().unwrap()).await;
}

// Sockets for spread-source load: distinct loopback addresses where the
// host has them (Linux: 127.0.0.0/8), else distinct ports of 127.0.0.1.
async fn spread_sockets(n: u8) -> Vec<tokio::net::UdpSocket> {
    let mut out = Vec::new();
    for i in 0..n {
        let a = Ipv4Addr::new(127, 0, 0, 2 + i);
        let s = match tokio::net::UdpSocket::bind((a, 0)).await {
            Ok(s) => s,
            Err(_) => tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        };
        out.push(s);
    }
    out
}

// device.go:217-227 + receive.go:325-339: handshake messages from many
// sources (none over any per-source count) put the device under load;
// then an initiation without mac2 gets a cookie reply (64 bytes, type 3),
// and the retry carrying the cookie's mac2 is answered. A second after the
// load ends, no cookie is asked for.
#[tokio::test(flavor = "multi_thread")]
async fn under_load_requires_cookie() {
    let srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    // Not under load: a plain initiation is answered.
    a.handshake().await;

    let socks = spread_sockets(20).await;
    let mut junk = vec![0u8; 148];
    junk[0] = 1;
    let per = UNDER_LOAD_MESSAGES as usize / socks.len() + 2;
    for (i, s) in socks.iter().enumerate() {
        for j in 0..per {
            junk[4] = i as u8;
            junk[5] = j as u8;
            s.send_to(&junk, srv.endpoint).await.unwrap();
        }
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let init = a.initiation();
    a.send_raw(&init).await;
    let cookie = a.recv_raw(WAIT).await.expect("no cookie reply");
    assert_eq!(cookie.len(), 64, "not a cookie reply: {cookie:02x?}");
    assert_eq!(&cookie[..4], &[3, 0, 0, 0]);
    assert!(matches!(a.process(&cookie, srv.endpoint), Got::Nothing));
    let retry = a.initiation();
    a.send_raw(&retry).await;
    let resp = a.recv_raw(WAIT).await.expect("the mac2 retry got nothing");
    assert_eq!(resp.len(), 92, "not a response: {resp:02x?}");
    assert!(matches!(a.process(&resp, srv.endpoint), Got::Network(_)));

    // The load is over a second after it was last seen.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let init = a.initiation();
    a.send_raw(&init).await;
    let resp = a.recv_raw(WAIT).await.expect("no response after the load");
    assert_eq!(resp.len(), 92, "still under load: {resp:02x?}");
}

// The load signal is device-wide and Go's 1 s hold (UnderLoadAfterTime):
// 128 messages within a second set it whatever their sources, it holds for
// a second after it was last set, and a quiet second clears it.
#[test]
fn handshake_load_device_wide() {
    let t0 = Instant::now();
    let mut l = HandshakeLoad::new(t0);
    for i in 1..UNDER_LOAD_MESSAGES {
        assert!(!l.observe(t0), "under load after {i}");
    }
    assert!(l.observe(t0), "not under load at {UNDER_LOAD_MESSAGES}");
    assert!(l.observe(t0 + Duration::from_millis(999)));
    // A new window: one message, and the hold (set at 999 ms) still runs.
    assert!(l.observe(t0 + Duration::from_millis(1500)));
    assert!(!l.observe(t0 + Duration::from_millis(2000)));
    assert!(!l.observe(t0 + Duration::from_millis(2001)));
}

// wireguard-go ratelimiter_test.go TestRatelimiter, on the port: 14
// addresses, the burst of 5, refills by elapsed time (each wait + 1 ns, then
// the collector, as Go's timeSleep).
#[test]
fn test_ratelimiter() {
    let cost = Duration::from_nanos(1_000_000_000 / 20);
    let steps: Vec<(bool, Duration, &str)> = vec![
        (true, Duration::ZERO, "initial burst"),
        (true, Duration::ZERO, "initial burst"),
        (true, Duration::ZERO, "initial burst"),
        (true, Duration::ZERO, "initial burst"),
        (true, Duration::ZERO, "initial burst"),
        (false, Duration::ZERO, "after burst"),
        (true, cost, "filling tokens for single packet"),
        (false, Duration::ZERO, "not having refilled enough"),
        (true, cost * 2, "filling tokens for two packet burst"),
        (true, Duration::ZERO, "second packet in 2 packet burst"),
        (false, Duration::ZERO, "packet following 2 packet burst"),
    ];
    let ips: Vec<std::net::IpAddr> = [
        "127.0.0.1",
        "192.168.1.1",
        "172.167.2.3",
        "97.231.252.215",
        "248.97.91.167",
        "188.208.233.47",
        "104.2.183.179",
        "72.129.46.120",
        "2001:0db8:0a0b:12f0:0000:0000:0000:0001",
        "f5c2:818f:c052:655a:9860:b136:6894:25f0",
        "b2d7:15ab:48a7:b07c:a541:f144:a9fe:54fc",
        "a47b:786e:1671:a22b:d6f9:4ab0:abc7:c918",
        "ea1e:d155:7f7a:98fb:2bf5:9483:80f6:5445",
        "3f0e:54a2:f5b4:cd19:a21d:58e1:3746:84c4",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect();
    let mut rate = Ratelimiter::new();
    let mut now = Instant::now();
    for (i, (want, wait, text)) in steps.iter().enumerate() {
        now += *wait + Duration::from_nanos(1);
        rate.cleanup(now);
        for ip in &ips {
            assert_eq!(rate.allow(*ip, now), *want, "{i}: {text}: allow({ip})");
        }
    }
    assert_eq!(rate.len(), ips.len());
    // The collector: entries untouched for more than a second go.
    rate.cleanup(now + Duration::from_secs(1));
    assert_eq!(rate.len(), ips.len());
    rate.cleanup(now + Duration::from_secs(1) + Duration::from_nanos(1));
    assert!(rate.is_empty());
}

// The per-address bucket under load (receive.go:333): a source with a
// valid mac2 still gets at most the burst of 5 handshakes answered, then
// about 20 a second.
#[tokio::test(flavor = "multi_thread")]
async fn under_load_bucket_caps_a_source() {
    let srv = server("10.213.0.1");
    // Eight peers on 127.0.0.1 (one source address, one bucket); separate
    // peers so the per-peer flood check never decides.
    let mut cs = Vec::new();
    for _ in 0..8 {
        cs.push(Client::new(srv.public, srv.endpoint).await);
    }
    let cfg: Vec<PeerConfig> = cs
        .iter()
        .enumerate()
        .map(|(i, c)| peer(c.public, &format!("10.213.0.{}", 10 + i)))
        .collect();
    srv.stack.sync_peers(&cfg).unwrap();
    let socks = spread_sockets(20).await;
    let mut junk = vec![0u8; 148];
    junk[0] = 1;
    for s in &socks {
        for _ in 0..(UNDER_LOAD_MESSAGES as usize / socks.len() + 2) {
            s.send_to(&junk, srv.endpoint).await.unwrap();
        }
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Each gets its cookie (no token is spent on a missing mac2).
    for c in &mut cs {
        let init = c.initiation();
        c.send_raw(&init).await;
        let cookie = c.recv_raw(WAIT).await.expect("no cookie reply");
        assert_eq!(cookie.len(), 64, "not a cookie reply: {cookie:02x?}");
        assert!(matches!(c.process(&cookie, srv.endpoint), Got::Nothing));
    }
    // Then eight mac2-valid initiations back to back, inside the load's
    // hold: the bucket answers its burst of 5 (a token refills every 50 ms).
    let inits: Vec<Vec<u8>> = cs.iter_mut().map(|c| c.initiation()).collect();
    for (c, i) in cs.iter().zip(&inits) {
        c.send_raw(i).await;
    }
    let mut answered = 0;
    for c in &cs {
        if let Some(r) = c.recv_raw(Duration::from_millis(300)).await {
            assert_eq!(r.len(), 92, "not a response: {r:02x?}");
            answered += 1;
        }
    }
    assert!(
        (5..=6).contains(&answered),
        "{answered} of 8 mac2-valid initiations answered"
    );
}

// receive.go:129-208: the whole 4-byte type must be exact (reserved bytes
// zero) and the size exact. The noise crate reads only the first byte, and
// a transport message's header isn't authenticated, so a data packet with
// a reserved byte set would decrypt: it is dropped before, and the
// untouched packet still arrives (it wasn't consumed).
#[tokio::test(flavor = "multi_thread")]
async fn reserved_type_bytes_dropped() {
    let mut srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    a.handshake().await;
    let p = udp("10.213.0.5", "10.213.0.1", b"r");
    let d = a.encapsulate(&p);
    for b in 1..4 {
        let mut bad = d.clone();
        bad[b] = 1;
        a.send_raw(&bad).await;
    }
    expect_none(&mut srv.packets.rx).await;
    a.send_raw(&d).await;
    expect_packet(&mut srv.packets.rx, &p).await;

    // The shape check itself, every type.
    let mk = |t: [u8; 4], n: usize| {
        let mut v = vec![0u8; n];
        v[..4].copy_from_slice(&t);
        v
    };
    assert_eq!(tunnel::message_type(&mk([1, 0, 0, 0], 148)), Some(1));
    assert_eq!(tunnel::message_type(&mk([2, 0, 0, 0], 92)), Some(2));
    assert_eq!(tunnel::message_type(&mk([3, 0, 0, 0], 64)), Some(3));
    assert_eq!(tunnel::message_type(&mk([4, 0, 0, 0], 32)), Some(4));
    assert_eq!(tunnel::message_type(&mk([4, 0, 0, 0], 1500)), Some(4));
    for (t, n) in [
        ([1, 0, 0, 0], 149),
        ([1, 0, 0, 0], 147),
        ([2, 0, 0, 0], 93),
        ([3, 0, 0, 0], 65),
        ([4, 0, 0, 0], 31),
        ([1, 0, 0, 1], 148),
        ([2, 1, 0, 0], 92),
        ([3, 0, 1, 0], 64),
        ([4, 0, 0, 1], 64),
        ([5, 0, 0, 0], 64),
        ([0, 0, 0, 0], 64),
    ] {
        assert_eq!(tunnel::message_type(&mk(t, n)), None, "{t:?} {n}");
    }
    assert_eq!(tunnel::message_type(&[4, 0, 0]), None);
}

// receive.go:164: a data message on a session older than RejectAfterTime
// (180 s) is dropped, checked on the session's own start rather than on
// the noise crate's whole-second timers.
#[tokio::test(flavor = "multi_thread")]
async fn old_session_data_dropped() {
    let mut srv = server("10.213.0.1");
    let mut a = Client::new(srv.public, srv.endpoint).await;
    srv.stack
        .sync_peers(&[peer(a.public, "10.213.0.5")])
        .unwrap();
    a.handshake().await;
    let p1 = udp("10.213.0.5", "10.213.0.1", b"1");
    a.send_ip(&p1).await;
    expect_packet(&mut srv.packets.rx, &p1).await;
    srv.stack.age_sessions(Duration::from_secs(179));
    let p2 = udp("10.213.0.5", "10.213.0.1", b"2");
    a.send_ip(&p2).await;
    expect_packet(&mut srv.packets.rx, &p2).await;
    srv.stack.age_sessions(Duration::from_secs(2));
    a.send_ip(&udp("10.213.0.5", "10.213.0.1", b"3")).await;
    expect_none(&mut srv.packets.rx).await;
}

// Go's Close closes the bind: once close returns, the same UDP port can be
// bound again, both families.
#[tokio::test(flavor = "multi_thread")]
async fn close_releases_port() {
    let srv = server("10.213.0.1");
    let port = srv.stack.listen_port();
    assert!(tunnel::open_udp(Family::V4, port).is_err(), "port not held");
    srv.stack.close().await;
    tunnel::open_udp(Family::V4, port).expect("udp4 port still held after close");
    match tunnel::open_udp(Family::V6, port) {
        Ok(_) => {}
        Err(e) if e.err.raw_os_error() == Some(tunnel::EAFNOSUPPORT) => {}
        Err(e) => panic!("udp6 port still held after close: {e:?}"),
    }
}

// uapi.go:258-270: a sync with keepalive 0 writes no keepalive line, so
// the old interval stays in effect; peers() reports that one.
#[tokio::test(flavor = "multi_thread")]
async fn peers_report_keepalive_in_effect() {
    let srv = server("10.213.0.1");
    let key = tunnel::public_key_of(&tunnel::generate_key().unwrap()).unwrap();
    let mut p = peer(key, "10.213.0.5");
    p.keepalive = 25;
    srv.stack.sync_peers(&[p]).unwrap();
    assert_eq!(srv.stack.peers()[0].keepalive, 25);
    p.keepalive = 0;
    srv.stack.sync_peers(&[p]).unwrap();
    assert_eq!(
        srv.stack.peers()[0].keepalive,
        25,
        "not the interval in effect"
    );
    p.keepalive = 10;
    srv.stack.sync_peers(&[p]).unwrap();
    assert_eq!(srv.stack.peers()[0].keepalive, 10);
}

// A-I1 (final review): the device → netstack queue is bounded by bytes too
// (1024 × (MTU + 64)), not only by its 1024 packets. An authenticated peer
// flooding near-64 KiB packets while the netstack takes none queues at most
// that many bytes (the rest drop, as a full queue does); once the netstack
// takes them, the room comes back. No socket: the probe's datagram path
// (macOS loopback caps UDP datagrams at 9216 bytes).
#[tokio::test(flavor = "multi_thread")]
async fn inbound_queue_bounded_by_bytes() {
    const MTU: u16 = 1280;
    let bound = 1024 * (usize::from(MTU) + 64);
    let key = tunnel::generate_key().unwrap();
    let public = tunnel::public_key_of(&key).unwrap();
    let mut probe = tunnel::DeviceProbe::new(*key, MTU);
    let from = SocketAddr::from((Ipv4Addr::LOCALHOST, 40_000));
    let mut a = Client::new(public, from).await;
    probe.sync_peers(&[peer(a.public, "10.213.0.5")]).unwrap();
    let init = a.initiation();
    let resp = probe.incoming(&init, from);
    assert_eq!(resp.len(), 1, "no handshake response");
    let Got::Network(keepalive) = a.process(&resp[0].0, from) else {
        panic!("response not accepted");
    };
    probe.incoming(&keepalive, from);
    let big = udp("10.213.0.5", "10.213.0.1", &[0x5a; 60_000]);
    for _ in 0..200 {
        let d = a.encapsulate(&big);
        probe.incoming(&d, from);
        assert!(probe.queued_bytes() <= bound, "{}", probe.queued_bytes());
    }
    let got = probe.delivered();
    let bytes: usize = got.iter().map(Vec::len).sum();
    assert!(!got.is_empty(), "nothing delivered");
    assert!(bytes <= bound, "{bytes} bytes queued, bound {bound}");
    assert_eq!(probe.queued_bytes(), 0, "taken packets still counted");
    // The room is back once the netstack took them.
    let d = a.encapsulate(&big);
    probe.incoming(&d, from);
    assert_eq!(probe.delivered(), vec![big]);
}
