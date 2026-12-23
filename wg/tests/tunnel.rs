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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use client::{ipv4_udp, ipv6_udp, Client, Got};
use tokio::sync::mpsc;
use wg::tunnel::{
    self, bind_pair_with, route_inbound, route_outbound, truncate_to_second, Family, OpenError,
    Packets, PeerConfig, Stack, StackConfig,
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

async fn expect_packet(rx: &mut mpsc::Receiver<Vec<u8>>, want: &[u8]) {
    let got = tokio::time::timeout(WAIT, rx.recv())
        .await
        .expect("no packet delivered")
        .expect("channel closed");
    assert_eq!(got, want, "delivered packet differs");
}

async fn expect_none(rx: &mut mpsc::Receiver<Vec<u8>>) {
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
    let st = srv.stack.peer_stats()[&key];
    assert_eq!((st.rx, st.tx), (148 + 32, 92));
    // 28 + 5 = 33 bytes, padded to 48: 16 + 48 + 16 on the wire.
    let p = udp("10.213.0.5", "10.213.0.1", b"hello");
    a.send_ip(&p).await;
    expect_packet(&mut srv.packets.rx, &p).await;
    let st = srv.stack.peer_stats()[&key];
    assert_eq!((st.rx, st.tx), (148 + 32 + 80, 92));
    // A dropped (spoofed) packet still counts as received (receive.go:463
    // is before the source check).
    a.send_ip(&udp("10.213.0.6", "10.213.0.1", b"hello")).await;
    expect_none(&mut srv.packets.rx).await;
    assert_eq!(srv.stack.peer_stats()[&key].rx, 148 + 32 + 160);
    let back = udp("10.213.0.1", "10.213.0.5", b"hello");
    srv.packets.tx.send(back).await.unwrap();
    a.recv_ip(WAIT).await.expect("nothing back");
    assert_eq!(srv.stack.peer_stats()[&key].tx, 92 + 80);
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
