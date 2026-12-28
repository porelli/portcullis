//! A WireGuard client for the tunnel tests, on the same noise crate as the
//! device (`gotatun::noise::Tunn`). A cross-check only: it shares the
//! crate's protocol code with the device, so it is not an independent
//! client (the replay of Task 20 uses wireguard-go and kernel WireGuard).
//! It can also send raw or replayed datagrams from other sockets, which
//! the roaming and spoofing tests need.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;

/// What one received datagram gave.
#[derive(Debug)]
pub enum Got {
    /// A packet the client must send (a handshake response's keepalive, a
    /// cookie reply's retry, ...).
    Network(Vec<u8>),
    /// A decrypted packet (empty = a keepalive).
    Tunnel(Vec<u8>),
    /// Refused or consumed (a cookie reply).
    Nothing,
}

pub struct Client {
    pub tunn: Tunn,
    pub sock: UdpSocket,
    pub server: SocketAddr,
    pub private: [u8; 32],
    pub public: [u8; 32],
    rate_limiter: Arc<RateLimiter>,
    /// What `recv_ip` saw: datagrams refused or consumed (`Got::Nothing`,
    /// decrypt failures among them), handshake / cookie traffic answered,
    /// keepalives and packets (diagnostics for the surface tests).
    pub stats: RecvStats,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RecvStats {
    pub nothing: u64,
    pub network: u64,
    pub keepalives: u64,
    pub packets: u64,
}

impl Client {
    /// A client with a fresh key, on its own 127.0.0.1 socket, for the
    /// server key `server_pub` at `server`.
    pub async fn new(server_pub: [u8; 32], server: SocketAddr) -> Client {
        let private = *wg::tunnel::generate_key().unwrap();
        Client::with_key(private, server_pub, server).await
    }

    pub async fn with_key(private: [u8; 32], server_pub: [u8; 32], server: SocketAddr) -> Client {
        let secret = StaticSecret::from(private);
        let public = PublicKey::from(&secret);
        let rate_limiter = Arc::new(RateLimiter::new(&public, 100));
        let tunn = Tunn::new(
            secret,
            PublicKey::from(server_pub),
            None,
            None,
            IndexTable::from_os_rng(),
            rate_limiter.clone(),
        );
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        Client {
            tunn,
            sock,
            server,
            private,
            public: public.to_bytes(),
            rate_limiter,
            stats: RecvStats::default(),
        }
    }

    pub fn local(&self) -> SocketAddr {
        self.sock.local_addr().unwrap()
    }

    /// A fresh handshake initiation (forced, so a second one is made too).
    pub fn initiation(&mut self) -> Vec<u8> {
        let p = self.tunn.format_handshake_initiation(true).unwrap();
        bytes(WgKind::HandshakeInit(p))
    }

    /// Feeds one received datagram to the client's state machine.
    pub fn process(&mut self, datagram: &[u8], from: SocketAddr) -> Got {
        let kind = match self
            .rate_limiter
            .verify_packet(from, Packet::copy_from(datagram))
        {
            Ok(k) => k,
            Err(TunnResult::WriteToNetwork(p)) => return Got::Network(bytes(p)),
            Err(_) => return Got::Nothing,
        };
        match self.tunn.handle_incoming_packet(kind) {
            TunnResult::WriteToNetwork(p) => Got::Network(bytes(p)),
            TunnResult::WriteToTunnel(p) => Got::Tunnel(p.as_ref().to_vec()),
            TunnResult::Done | TunnResult::Err(_) => Got::Nothing,
        }
    }

    /// Sends raw bytes to the server from the client's socket.
    pub async fn send_raw(&self, b: &[u8]) {
        self.sock.send_to(b, self.server).await.unwrap();
    }

    /// One datagram from the server (None after `wait`).
    pub async fn recv_raw(&self, wait: Duration) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 65536];
        match tokio::time::timeout(wait, self.sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                buf.truncate(n);
                Some(buf)
            }
            _ => None,
        }
    }

    /// Initiation → response, without sending the keepalive that confirms
    /// the session to the responder. Returns that keepalive.
    pub async fn handshake_unconfirmed(&mut self) -> Vec<u8> {
        let init = self.initiation();
        self.send_raw(&init).await;
        let resp = self
            .recv_raw(Duration::from_secs(5))
            .await
            .expect("no handshake response");
        match self.process(&resp, self.server) {
            Got::Network(k) => k,
            other => panic!("handshake response not accepted: {other:?}"),
        }
    }

    /// A full handshake: initiation, response, and the confirming keepalive.
    pub async fn handshake(&mut self) {
        let keepalive = self.handshake_unconfirmed().await;
        self.send_raw(&keepalive).await;
    }

    /// Encrypts an IP packet for the server (needs a session).
    pub fn encapsulate(&mut self, ip: &[u8]) -> Vec<u8> {
        let k = self
            .tunn
            .handle_outgoing_packet(Packet::copy_from(ip), || 1420)
            .expect("no packet");
        assert!(matches!(k, WgKind::Data(_)), "no session: {k:?}");
        bytes(k)
    }

    /// Sends an IP packet through the tunnel.
    pub async fn send_ip(&mut self, ip: &[u8]) {
        let d = self.encapsulate(ip);
        self.send_raw(&d).await;
    }

    /// The next non-keepalive packet the server sends through the tunnel
    /// (answering keepalives and handshakes on the way), None after `wait`.
    pub async fn recv_ip(&mut self, wait: Duration) -> Option<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let d = self.recv_raw(left).await?;
            match self.process(&d, self.server) {
                Got::Tunnel(p) if !p.is_empty() => {
                    self.stats.packets += 1;
                    return Some(p);
                }
                Got::Tunnel(_) => self.stats.keepalives += 1,
                Got::Network(out) => {
                    self.stats.network += 1;
                    self.send_raw(&out).await;
                }
                Got::Nothing => self.stats.nothing += 1,
            }
        }
    }
}

fn bytes(k: WgKind) -> Vec<u8> {
    let p: Packet = k.into();
    p.as_ref().to_vec()
}

/// An IPv4 header checksum (RFC 791).
fn checksum(h: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in h.chunks(2) {
        let w = (u32::from(c[0]) << 8) | u32::from(*c.get(1).unwrap_or(&0));
        sum += w;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An IPv4 / UDP packet (UDP checksum 0 = none).
pub fn ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let c = checksum(&p);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    p
}

/// An IPv6 / UDP packet.
pub fn ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let plen = 8 + payload.len();
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
    p[6] = 17;
    p[7] = 64;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    p.extend_from_slice(&1000u16.to_be_bytes());
    p.extend_from_slice(&53u16.to_be_bytes());
    p.extend_from_slice(&(plen as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    p
}
