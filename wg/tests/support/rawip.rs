//! A client's IP layer on raw packets through tests/support/client.rs's
//! tunnel (included as `mod support`): what the deleted harnesses' clients
//! did per step (tests/wg_replay/kernel_wg.py's Linux sockets, the
//! wireguard-go + gVisor peer of tests/wg_diff/peer), so tests/diff_fixed.rs
//! and tests/replay_tunnel.rs drive those steps in-process: a UDP exchange,
//! a TCP connection (connect, send, half-close, read until it ends), the
//! reachability probes (TCP connects, UDP datagrams, an ICMP echo), from
//! the client's address or a spoofed one.
//!
//! The packets are built and parsed here (IPv4 / IPv6 UDP and TCP with
//! their checksums, ICMP echo, ICMP / ICMPv6 port unreachable). The
//! TCP is minimal: one connection at a time besides the probes,
//! in-order segments only, each acknowledged at once, nothing
//! retransmitted but the SYN (exchanges of a few KiB on loopback). A
//! session older than `FRESH` is renewed before the next step (the
//! server stops taking a session's data after 180 s). A step without a
//! session (the client's handshake not answered) is `RawFail::NoSession`,
//! never an empty result: its packet was never sent, so it says nothing
//! about the server's silence.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects,
    clippy::too_many_arguments
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::time::Instant;

use crate::support::{Client, Got};

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

/// The MSS a 1280-byte tunnel MTU gives (both clients' MTU).
const MSS: u16 = 1240;
/// A session is renewed before a step once it is this old.
const FRESH: Duration = Duration::from_secs(100);
/// wireguard-go's REKEY_TIMEOUT: a handshake's initiations this far apart.
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);

// --- checksums and builders ----------------------------------------------

fn sum(b: &[u8], mut s: u32) -> u32 {
    let mut i = 0;
    while i + 1 < b.len() {
        s += u32::from(u16::from_be_bytes([b[i], b[i + 1]]));
        i += 2;
    }
    if b.len() % 2 == 1 {
        s += u32::from(b[b.len() - 1]) << 8;
    }
    s
}

fn fold(mut s: u32) -> u16 {
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn pseudo4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, n: usize) -> u32 {
    sum(&src.octets(), 0) + sum(&dst.octets(), 0) + u32::from(proto) + n as u32
}

fn pseudo6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, n: usize) -> u32 {
    sum(&src.octets(), 0) + sum(&dst.octets(), 0) + u32::from(proto) + n as u32
}

fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 20];
    b[0] = 0x45;
    b[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    b[6] = 0x40; // DF, as Linux and gVisor send TCP
    b[8] = 64;
    b[9] = proto;
    b[12..16].copy_from_slice(&src.octets());
    b[16..20].copy_from_slice(&dst.octets());
    let c = fold(sum(&b, 0));
    b[10..12].copy_from_slice(&c.to_be_bytes());
    b.extend_from_slice(payload);
    b
}

/// An IPv4 / TCP segment (window 65535, the MSS option when given).
pub fn tcp4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sp: u16,
    dp: u16,
    flags: u8,
    seq: u32,
    ack: u32,
    mss: Option<u16>,
    payload: &[u8],
) -> Vec<u8> {
    let mut t = tcp_header(sp, dp, flags, seq, ack, mss);
    t.extend_from_slice(payload);
    let c = fold(sum(&t, pseudo4(src, dst, 6, t.len())));
    t[16..18].copy_from_slice(&c.to_be_bytes());
    ipv4(src, dst, 6, &t)
}

fn tcp_header(sp: u16, dp: u16, flags: u8, seq: u32, ack: u32, mss: Option<u16>) -> Vec<u8> {
    let hl = if mss.is_some() { 24 } else { 20 };
    let mut t = vec![0u8; hl];
    t[0..2].copy_from_slice(&sp.to_be_bytes());
    t[2..4].copy_from_slice(&dp.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = ((hl / 4) as u8) << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&65535u16.to_be_bytes());
    if let Some(m) = mss {
        t[20..22].copy_from_slice(&[2, 4]);
        t[22..24].copy_from_slice(&m.to_be_bytes());
    }
    t
}

fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p[6] = proto;
    p[7] = 64;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    p.extend_from_slice(payload);
    p
}

/// An IPv6 / TCP segment (window 65535, the MSS option when given).
pub fn tcp6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sp: u16,
    dp: u16,
    flags: u8,
    seq: u32,
    ack: u32,
    mss: Option<u16>,
    payload: &[u8],
) -> Vec<u8> {
    let mut t = tcp_header(sp, dp, flags, seq, ack, mss);
    t.extend_from_slice(payload);
    let c = fold(sum(&t, pseudo6(src, dst, 6, t.len())));
    t[16..18].copy_from_slice(&c.to_be_bytes());
    ipv6(src, dst, 6, &t)
}

/// A TCP segment of either family (`same_family` checked by the caller:
/// mixed addresses are no packet). The MSS option is given per family
/// (IPv6's header is 20 bytes longer).
fn tcp_seg(
    src: IpAddr,
    dst: IpAddr,
    sp: u16,
    dp: u16,
    flags: u8,
    seq: u32,
    ack: u32,
    syn: bool,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => Some(tcp4(
            s,
            d,
            sp,
            dp,
            flags,
            seq,
            ack,
            syn.then_some(MSS),
            payload,
        )),
        (IpAddr::V6(s), IpAddr::V6(d)) => Some(tcp6(
            s,
            d,
            sp,
            dp,
            flags,
            seq,
            ack,
            syn.then_some(MSS - 20),
            payload,
        )),
        _ => None,
    }
}

fn udp_header(sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = vec![0u8; 8];
    u[0..2].copy_from_slice(&sp.to_be_bytes());
    u[2..4].copy_from_slice(&dp.to_be_bytes());
    u[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(payload);
    u
}

/// An IPv4 / UDP datagram, its checksum set.
pub fn udp4(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = udp_header(sp, dp, payload);
    let mut c = fold(sum(&u, pseudo4(src, dst, 17, u.len())));
    if c == 0 {
        c = 0xffff;
    }
    u[6..8].copy_from_slice(&c.to_be_bytes());
    ipv4(src, dst, 17, &u)
}

/// An IPv6 / UDP datagram, its (mandatory) checksum set.
pub fn udp6(src: Ipv6Addr, dst: Ipv6Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = udp_header(sp, dp, payload);
    let mut c = fold(sum(&u, pseudo6(src, dst, 17, u.len())));
    if c == 0 {
        c = 0xffff;
    }
    u[6..8].copy_from_slice(&c.to_be_bytes());
    ipv6(src, dst, 17, &u)
}

/// An ICMP echo request.
pub fn icmp4_echo(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16, body: &[u8]) -> Vec<u8> {
    let mut m = vec![8u8, 0, 0, 0];
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(body);
    let c = fold(sum(&m, 0));
    m[2..4].copy_from_slice(&c.to_be_bytes());
    ipv4(src, dst, 1, &m)
}

// --- parsing ---------------------------------------------------------------

/// A received IP packet (IPv4 without fragments, IPv6 without extension
/// headers).
pub struct Ip {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub body: Vec<u8>,
}

pub fn parse(p: &[u8]) -> Option<Ip> {
    match p.first()? >> 4 {
        4 => {
            let ihl = usize::from(p[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
            let frag = u16::from_be_bytes([*p.get(6)?, *p.get(7)?]);
            if ihl < 20 || total < ihl || p.len() < total || frag & 0x3fff != 0 {
                return None;
            }
            let a = |i: usize| Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3]);
            Some(Ip {
                src: IpAddr::V4(a(12)),
                dst: IpAddr::V4(a(16)),
                proto: p[9],
                body: p[ihl..total].to_vec(),
            })
        }
        6 => {
            let plen = usize::from(u16::from_be_bytes([*p.get(4)?, *p.get(5)?]));
            if p.len() < 40 + plen {
                return None;
            }
            let a = |i: usize| {
                let mut o = [0u8; 16];
                o.copy_from_slice(&p[i..i + 16]);
                Ipv6Addr::from(o)
            };
            Some(Ip {
                src: IpAddr::V6(a(8)),
                dst: IpAddr::V6(a(24)),
                proto: p[6],
                body: p[40..40 + plen].to_vec(),
            })
        }
        _ => None,
    }
}

pub struct Tcp {
    pub sp: u16,
    pub dp: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
}

pub fn tcp_of(ip: &Ip) -> Option<Tcp> {
    let b = &ip.body;
    if ip.proto != 6 || b.len() < 20 {
        return None;
    }
    let off = usize::from(b[12] >> 4) * 4;
    if off < 20 || b.len() < off {
        return None;
    }
    let w = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    Some(Tcp {
        sp: u16::from_be_bytes([b[0], b[1]]),
        dp: u16::from_be_bytes([b[2], b[3]]),
        seq: w(4),
        ack: w(8),
        flags: b[13],
        payload: b[off..].to_vec(),
    })
}

/// A UDP datagram's (source port, destination port, payload).
pub fn udp_of(ip: &Ip) -> Option<(u16, u16, Vec<u8>)> {
    let b = &ip.body;
    if ip.proto != 17 || b.len() < 8 {
        return None;
    }
    let n = usize::from(u16::from_be_bytes([b[4], b[5]]));
    if n < 8 || b.len() < n {
        return None;
    }
    Some((
        u16::from_be_bytes([b[0], b[1]]),
        u16::from_be_bytes([b[2], b[3]]),
        b[8..n].to_vec(),
    ))
}

/// An ICMP port unreachable (IPv4 type 3 code 3, ICMPv6 type 1 code 4,
/// what a Linux socket reports as ECONNREFUSED): the quoted packet's
/// (protocol, source port, destination port).
pub fn unreachable_of(ip: &Ip) -> Option<(u8, u16, u16)> {
    let b = &ip.body;
    let inner = match ip.proto {
        1 if b.len() >= 8 && b[0] == 3 && b[1] == 3 => &b[8..],
        58 if b.len() >= 8 && b[0] == 1 && b[1] == 4 => &b[8..],
        _ => return None,
    };
    let (proto, l4) = match inner.first()? >> 4 {
        4 => (*inner.get(9)?, usize::from(inner[0] & 0x0f) * 4),
        6 => (*inner.get(6)?, 40),
        _ => return None,
    };
    let p = inner.get(l4..l4 + 4)?;
    Some((
        proto,
        u16::from_be_bytes([p[0], p[1]]),
        u16::from_be_bytes([p[2], p[3]]),
    ))
}

/// An ICMP echo reply's identifier.
pub fn echo_reply_of(ip: &Ip) -> Option<u16> {
    let b = &ip.body;
    (ip.proto == 1 && b.len() >= 8 && b[0] == 0 && b[1] == 0)
        .then(|| u16::from_be_bytes([b[4], b[5]]))
}

// --- the client ------------------------------------------------------------

/// How a TCP read ended: the peer's FIN, a reset, or the wait passed with
/// the connection open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Fin,
    Rst,
    Deadline,
}

impl End {
    /// kernel_wg.py read_end's word.
    pub fn kernel(self) -> &'static str {
        match self {
            End::Fin => "fin",
            End::Rst => "rst",
            End::Deadline => "open",
        }
    }

    /// The wg_diff peer's word (doTCP): a passed read deadline is "rst"
    /// there too (gVisor's gonet deadline error isn't
    /// os.ErrDeadlineExceeded, so it takes doTCP's reset branch).
    pub fn gvisor(self) -> &'static str {
        match self {
            End::Fin => "fin",
            End::Rst | End::Deadline => "rst",
        }
    }
}

/// The raw client's own failure, never read as the server's silence
/// (review r1 Minor 1): a deny step passes only on packets that were
/// sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RawFail {
    /// No session: the raw client's handshake wasn't answered within the
    /// wait, so the step's packet was never sent.
    NoSession,
    /// A source and a destination of different families.
    Family(IpAddr, IpAddr),
}

impl std::fmt::Display for RawFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RawFail::NoSession => f.write_str(
                "the raw client's handshake wasn't answered: the step's packet was never sent",
            ),
            RawFail::Family(s, d) => write!(f, "the raw client can't send from {s} to {d}"),
        }
    }
}

/// One TCP step's parameters (`src` and `dst` of one family).
pub struct TcpStep<'a> {
    pub src: IpAddr,
    pub sport: Option<u16>,
    pub dst: IpAddr,
    pub dport: u16,
    pub send: &'a [u8],
    pub close_write: bool,
    pub wait: Duration,
    pub idle: Duration,
    /// gVisor's idle (restarted by every read, capped by the wait), else
    /// kernel_wg.py's (from the first data on).
    pub idle_from_last: bool,
    pub connect_timeout: Duration,
}

pub struct TcpOut {
    /// "connected", "refused" or "no_answer".
    pub connect: &'static str,
    pub recv: Vec<u8>,
    pub end: End,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct UdpProbe {
    pub unreachable: Vec<u16>,
    pub reply: Vec<u16>,
    pub silent: Vec<u16>,
}

/// One `probe_tcp` sweep: its addresses, source port, initial sequence
/// number and the ports asked.
#[derive(Clone, Copy)]
struct Probe<'a> {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sp: u16,
    iss: u32,
    wanted: &'a std::collections::BTreeSet<u16>,
}

pub struct RawIp {
    pub cl: Client,
    pub ip: Ipv4Addr,
    pub ip6: Option<Ipv6Addr>,
    /// kernel_wg.py route_src: the source for a destination.
    routes: BTreeMap<Ipv4Addr, Ipv4Addr>,
    session: Option<Instant>,
    port: u16,
    iss: u32,
    echo_id: u16,
}

impl RawIp {
    pub fn new(cl: Client, ip: Ipv4Addr, ip6: Option<Ipv6Addr>) -> RawIp {
        let iss = u32::from_be_bytes(cl.public[..4].try_into().unwrap());
        RawIp {
            cl,
            ip,
            ip6,
            routes: BTreeMap::new(),
            session: None,
            port: 41000,
            iss,
            echo_id: 0x4242,
        }
    }

    /// A handshake within `wait` (initiations REKEY_TIMEOUT apart, a
    /// cookie reply's retry at once): whether the server answered; the
    /// confirming keepalive is sent.
    pub async fn handshake(&mut self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        let mut next = Instant::now();
        loop {
            let now = Instant::now();
            if now >= deadline {
                self.session = None;
                return false;
            }
            if now >= next {
                let init = self.cl.initiation();
                self.cl.send_raw(&init).await;
                next = now + REKEY_TIMEOUT;
            }
            let left = deadline.min(next).saturating_duration_since(Instant::now());
            let Some(d) = self.cl.recv_raw(left).await else {
                continue;
            };
            let kind = d.first().copied();
            match self.cl.process(&d, self.cl.server) {
                Got::Network(k) if kind == Some(2) => {
                    self.cl.send_raw(&k).await;
                    self.session = Some(Instant::now());
                    return true;
                }
                Got::Network(k) => self.cl.send_raw(&k).await,
                _ if kind == Some(3) => next = Instant::now(),
                _ => {}
            }
        }
    }

    /// The session is to be renewed before the next step (another client
    /// handshook with this key since).
    pub fn renew(&mut self) {
        self.session = None;
    }

    /// A session (a fresh handshake within `wait` when none or an old one).
    pub async fn ensure(&mut self, wait: Duration) -> bool {
        if self.session.is_some_and(|t| t.elapsed() < FRESH) {
            return true;
        }
        self.handshake(wait).await
    }

    /// `ensure`, its failure the raw client's own (`RawFail::NoSession`).
    async fn session(&mut self, wait: Duration) -> Result<(), RawFail> {
        if self.ensure(wait).await {
            Ok(())
        } else {
            Err(RawFail::NoSession)
        }
    }

    /// kernel_wg.py route_src: `dst`'s packets from `src` from now on.
    pub fn route_src(&mut self, dst: Ipv4Addr, src: Ipv4Addr) {
        self.routes.insert(dst, src);
    }

    /// The source a socket to `dst` uses: the bound one, the route's, the
    /// client's address.
    pub fn src_for(&self, dst: Ipv4Addr, bound: Option<Ipv4Addr>) -> Ipv4Addr {
        bound
            .or_else(|| self.routes.get(&dst).copied())
            .unwrap_or(self.ip)
    }

    fn next_port(&mut self) -> u16 {
        self.port = if self.port >= 60999 {
            41000
        } else {
            self.port + 1
        };
        self.port
    }

    fn next_iss(&mut self) -> u32 {
        self.iss = self.iss.wrapping_add(0x0100_0000);
        self.iss
    }

    async fn send(&mut self, p: &[u8]) {
        self.cl.send_ip(p).await;
    }

    /// The next IP packet through the tunnel before `until`.
    async fn next(&mut self, until: Instant) -> Option<Ip> {
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            let p = self.cl.recv_ip(left).await?;
            if let Some(ip) = parse(&p) {
                return Some(ip);
            }
        }
    }

    /// A packet no step is waiting for: an earlier connection's FIN is
    /// acknowledged and a SYN-ACK nobody asked for reset (what a host
    /// stack does), anything else dropped.
    async fn other(&mut self, ip: &Ip) {
        let (from, to) = (ip.src, ip.dst);
        let Some(t) = tcp_of(ip) else { return };
        if t.flags & RST != 0 {
            return;
        }
        let p = if t.flags & (SYN | ACK) == SYN | ACK {
            tcp_seg(to, from, t.dp, t.sp, RST, t.ack, 0, false, &[])
        } else if t.flags & FIN != 0 {
            let ack = t.seq.wrapping_add(t.payload.len() as u32).wrapping_add(1);
            tcp_seg(to, from, t.dp, t.sp, ACK, t.ack, ack, false, &[])
        } else {
            None
        };
        if let Some(p) = p {
            self.send(&p).await;
        }
    }

    /// A segment of the connection `o` (its families checked by `tcp`).
    fn seg(o: &TcpStep<'_>, sp: u16, flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        tcp_seg(
            o.src,
            o.dst,
            sp,
            o.dport,
            flags,
            seq,
            ack,
            flags & SYN != 0,
            payload,
        )
        .expect("tcp checked the families")
    }

    /// A UDP exchange (kernel_wg.py op_udp, the peer's doUDP): the
    /// replies until `wait` (150 ms after each), and whether a port
    /// unreachable ended it.
    pub async fn udp(
        &mut self,
        src: IpAddr,
        dst: SocketAddr,
        payload: &[u8],
        wait: Duration,
    ) -> Result<(Vec<Vec<u8>>, bool), RawFail> {
        if src.is_ipv4() != dst.is_ipv4() {
            return Err(RawFail::Family(src, dst.ip()));
        }
        self.session(wait).await?;
        let sp = self.next_port();
        let p = match (src, dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => udp4(s, d, sp, dst.port(), payload),
            (IpAddr::V6(s), IpAddr::V6(d)) => udp6(s, d, sp, dst.port(), payload),
            _ => return Err(RawFail::Family(src, dst.ip())),
        };
        self.send(&p).await;
        let mut deadline = Instant::now() + wait;
        let (mut replies, mut icmp) = (Vec::new(), false);
        while let Some(ip) = self.next(deadline).await {
            if ip.src == dst.ip() && ip.dst == src {
                if let Some((s, d, data)) = udp_of(&ip) {
                    if s == dst.port() && d == sp {
                        replies.push(data);
                        deadline = deadline.min(Instant::now() + Duration::from_millis(150));
                        continue;
                    }
                }
                if unreachable_of(&ip) == Some((17, sp, dst.port())) {
                    icmp = true;
                    break;
                }
            }
            self.other(&ip).await;
        }
        Ok((replies, icmp))
    }

    /// One TCP connection: connect (the SYN again at 1 s and 3 s, as
    /// Linux; a reset = refused, nothing within the timeout = no_answer),
    /// the bytes, the half-close when asked, the read until the peer's
    /// FIN, a reset or the wait; then closed (FIN) unless reset. IPv4 or
    /// IPv6 (`o.src` and `o.dst` of one family).
    pub async fn tcp(&mut self, o: &TcpStep<'_>) -> Result<TcpOut, RawFail> {
        let none = |how| {
            Ok(TcpOut {
                connect: how,
                recv: Vec::new(),
                end: End::Deadline,
            })
        };
        if o.src.is_ipv4() != o.dst.is_ipv4() {
            return Err(RawFail::Family(o.src, o.dst));
        }
        self.session(o.connect_timeout).await?;
        let mss = if o.dst.is_ipv4() { MSS } else { MSS - 20 };
        let sp = o.sport.unwrap_or_else(|| self.next_port());
        let ours =
            |ip: &Ip, t: &Tcp| ip.src == o.dst && ip.dst == o.src && t.sp == o.dport && t.dp == sp;
        let iss = self.next_iss();
        let syn = Self::seg(o, sp, SYN, iss, 0, &[]);
        let t0 = Instant::now();
        let give_up = t0 + o.connect_timeout;
        let mut resends = vec![t0 + Duration::from_secs(3), t0 + Duration::from_secs(1)];
        self.send(&syn).await;
        let mut rcv = loop {
            let until = resends.last().map_or(give_up, |r| give_up.min(*r));
            match self.next(until).await {
                None if Instant::now() >= give_up => return none("no_answer"),
                None => {
                    resends.pop();
                    self.send(&syn).await;
                }
                Some(ip) => match tcp_of(&ip).filter(|t| ours(&ip, t)) {
                    Some(t) if t.flags & RST != 0 => return none("refused"),
                    Some(t)
                        if t.flags & (SYN | ACK) == SYN | ACK && t.ack == iss.wrapping_add(1) =>
                    {
                        break t.seq.wrapping_add(1);
                    }
                    _ => self.other(&ip).await,
                },
            }
        };
        let mut snd = iss.wrapping_add(1);
        let p = Self::seg(o, sp, ACK, snd, rcv, &[]);
        self.send(&p).await;
        for chunk in o.send.chunks(usize::from(mss)) {
            let p = Self::seg(o, sp, PSH | ACK, snd, rcv, chunk);
            self.send(&p).await;
            snd = snd.wrapping_add(chunk.len() as u32);
        }
        let mut fin_sent = false;
        if o.close_write {
            let p = Self::seg(o, sp, FIN | ACK, snd, rcv, &[]);
            self.send(&p).await;
            snd = snd.wrapping_add(1);
            fin_sent = true;
        }
        let overall = Instant::now() + o.wait;
        let mut deadline = overall;
        let mut got = Vec::new();
        let end = loop {
            let Some(ip) = self.next(deadline).await else {
                break End::Deadline;
            };
            let Some(t) = tcp_of(&ip).filter(|t| ours(&ip, t)) else {
                self.other(&ip).await;
                continue;
            };
            if t.flags & RST != 0 {
                break End::Rst;
            }
            if t.seq != rcv {
                // A retransmission (or out of order): the cumulative ACK
                // again, the bytes not taken.
                let p = Self::seg(o, sp, ACK, snd, rcv, &[]);
                self.send(&p).await;
                continue;
            }
            if !t.payload.is_empty() {
                got.extend_from_slice(&t.payload);
                rcv = rcv.wrapping_add(t.payload.len() as u32);
                if !o.idle.is_zero() {
                    let idle = Instant::now() + o.idle;
                    deadline = if o.idle_from_last {
                        overall.min(idle)
                    } else {
                        deadline.min(idle)
                    };
                }
            }
            if t.flags & FIN != 0 {
                rcv = rcv.wrapping_add(1);
                let p = Self::seg(o, sp, ACK, snd, rcv, &[]);
                self.send(&p).await;
                break End::Fin;
            }
            if !t.payload.is_empty() {
                let p = Self::seg(o, sp, ACK, snd, rcv, &[]);
                self.send(&p).await;
            }
        };
        if end != End::Rst && !fin_sent {
            let p = Self::seg(o, sp, FIN | ACK, snd, rcv, &[]);
            self.send(&p).await;
        }
        Ok(TcpOut {
            connect: "connected",
            recv: got,
            end,
        })
    }

    /// kernel_wg.py probe_tcp: every port open (connected; then closed),
    /// refused (a reset) or silent (nothing within 2 s, the SYN again at
    /// 1 s), 512 at a time.
    ///
    /// The answers are read while the SYNs go out too (`drain_probe`):
    /// the client's UDP socket has Linux's default receive buffer
    /// (`rmem_default`, 212992 bytes: about 237 small datagrams on
    /// loopback, and `rmem_max` caps a larger SO_RCVBUF), so the resets of
    /// a 512-SYN burst left unread until the burst ends were dropped by the
    /// kernel, and a port whose reset was lost in both bursts showed as
    /// silent. kernel_wg.py's kernel WireGuard took its answers as they
    /// came.
    pub async fn probe_tcp(
        &mut self,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ports: &[u16],
    ) -> Result<(Vec<u16>, u64, u64), RawFail> {
        self.session(Duration::from_secs(5)).await?;
        let sp = self.next_port();
        let iss = self.next_iss();
        let wanted: std::collections::BTreeSet<u16> = ports.iter().copied().collect();
        let probe = Probe {
            src,
            dst,
            sp,
            iss,
            wanted: &wanted,
        };
        // true: open, false: refused.
        let mut state: BTreeMap<u16, bool> = BTreeMap::new();
        for chunk in ports.chunks(512) {
            let t0 = Instant::now();
            for &p in chunk {
                let s = tcp4(src, dst, sp, p, SYN, iss, 0, Some(MSS), &[]);
                self.send(&s).await;
                self.drain_probe(&probe, &mut state).await;
            }
            let mut resent = false;
            loop {
                if chunk.iter().all(|p| state.contains_key(p)) {
                    break;
                }
                let resend_at = t0 + Duration::from_secs(1);
                let end_at = t0 + Duration::from_secs(2);
                if !resent && Instant::now() >= resend_at {
                    let missing: Vec<u16> = chunk
                        .iter()
                        .copied()
                        .filter(|p| !state.contains_key(p))
                        .collect();
                    for p in missing {
                        let s = tcp4(src, dst, sp, p, SYN, iss, 0, Some(MSS), &[]);
                        self.send(&s).await;
                        self.drain_probe(&probe, &mut state).await;
                    }
                    resent = true;
                }
                let until = if resent { end_at } else { resend_at };
                let Some(ip) = self.next(until).await else {
                    if resent {
                        break;
                    }
                    continue;
                };
                self.probe_answer(&probe, &mut state, &ip).await;
            }
        }
        let open: Vec<u16> = state.iter().filter(|(_, o)| **o).map(|(p, _)| *p).collect();
        let refused = state.values().filter(|o| !**o).count() as u64;
        let silent = ports.len() as u64 - open.len() as u64 - refused;
        Ok((open, refused, silent))
    }

    /// `probe_tcp`'s answers already queued, read without waiting.
    async fn drain_probe(&mut self, probe: &Probe<'_>, state: &mut BTreeMap<u16, bool>) {
        while let Some(p) = self.cl.recv_ip(Duration::ZERO).await {
            if let Some(ip) = parse(&p) {
                self.probe_answer(probe, state, &ip).await;
            }
        }
    }

    /// One packet during `probe_tcp`: a reset = refused, a SYN-ACK = open
    /// (acknowledged and closed), anything else `other`.
    async fn probe_answer(&mut self, probe: &Probe<'_>, state: &mut BTreeMap<u16, bool>, ip: &Ip) {
        let Probe {
            src,
            dst,
            sp,
            iss,
            wanted,
        } = *probe;
        let t = tcp_of(ip).filter(|t| {
            ip.src == IpAddr::V4(dst)
                && ip.dst == IpAddr::V4(src)
                && t.dp == sp
                && wanted.contains(&t.sp)
                && t.ack == iss.wrapping_add(1)
        });
        match t {
            Some(t) if t.flags & RST != 0 => {
                state.entry(t.sp).or_insert(false);
            }
            Some(t) if t.flags & (SYN | ACK) == SYN | ACK => {
                state.entry(t.sp).or_insert(true);
                let (s1, r1) = (iss.wrapping_add(1), t.seq.wrapping_add(1));
                let a = tcp4(src, dst, sp, t.sp, ACK, s1, r1, None, &[]);
                self.send(&a).await;
                let f = tcp4(src, dst, sp, t.sp, FIN | ACK, s1, r1, None, &[]);
                self.send(&f).await;
            }
            _ => self.other(ip).await,
        }
    }

    /// kernel_wg.py probe_udp: per port unreachable (a port unreachable),
    /// reply or silent, a zero byte to four ports at a time, 1 s for the
    /// answers, 0.25 s between the fours.
    pub async fn probe_udp(
        &mut self,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ports: &[u16],
    ) -> Result<UdpProbe, RawFail> {
        let mut out = UdpProbe::default();
        self.session(Duration::from_secs(5)).await?;
        for chunk in ports.chunks(4) {
            let mut socks = Vec::new();
            for &p in chunk {
                let sp = self.next_port();
                let d = udp4(src, dst, sp, p, &[0]);
                self.send(&d).await;
                socks.push((p, sp));
            }
            let until = Instant::now() + Duration::from_secs(1);
            let (mut reply, mut unreach) = (Vec::new(), Vec::new());
            while let Some(ip) = self.next(until).await {
                if ip.src == IpAddr::V4(dst) && ip.dst == IpAddr::V4(src) {
                    if let Some((s, d, _)) = udp_of(&ip) {
                        if socks.contains(&(s, d)) {
                            reply.push(s);
                            continue;
                        }
                    }
                    if let Some((17, s, d)) = unreachable_of(&ip) {
                        if socks.contains(&(d, s)) {
                            unreach.push(d);
                            continue;
                        }
                    }
                }
                self.other(&ip).await;
            }
            for (p, _) in socks {
                if reply.contains(&p) {
                    out.reply.push(p);
                } else if unreach.contains(&p) {
                    out.unreachable.push(p);
                } else {
                    out.silent.push(p);
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Ok(out)
    }

    /// kernel_wg.py probe_icmp: whether an echo request is answered
    /// within `wait`.
    pub async fn echo(
        &mut self,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        wait: Duration,
    ) -> Result<bool, RawFail> {
        self.session(Duration::from_secs(5)).await?;
        self.echo_id = self.echo_id.wrapping_add(1);
        let id = self.echo_id;
        let p = icmp4_echo(src, dst, id, 1, b"wg-replay-echo");
        self.send(&p).await;
        let until = Instant::now() + wait;
        while let Some(ip) = self.next(until).await {
            if ip.src == IpAddr::V4(dst) && echo_reply_of(&ip) == Some(id) {
                return Ok(true);
            }
            self.other(&ip).await;
        }
        Ok(false)
    }
}

/// Whether a built packet's checksums verify (the builders' own test).
pub fn checksums_ok(p: &[u8]) -> bool {
    let Some(ip) = parse(p) else { return false };
    let l4 = &ip.body;
    let v4_header = match ip.src {
        IpAddr::V4(_) => fold(sum(&p[..20], 0)) == 0,
        IpAddr::V6(_) => true,
    };
    let l4_ok = match (ip.src, ip.dst, ip.proto) {
        (IpAddr::V4(s), IpAddr::V4(d), 6 | 17) => {
            fold(sum(l4, pseudo4(s, d, ip.proto, l4.len()))) == 0
        }
        (IpAddr::V6(s), IpAddr::V6(d), 6 | 17) => {
            fold(sum(l4, pseudo6(s, d, ip.proto, l4.len()))) == 0
        }
        (_, _, 1) => fold(sum(l4, 0)) == 0,
        _ => false,
    };
    v4_header && l4_ok
}
