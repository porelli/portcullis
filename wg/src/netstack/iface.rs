//! The smoltcp `Interface` of one role (W6) and what sits on either side
//! of it: the packet device between the tunnel's `Packets` and smoltcp,
//! the inbound filter (IPv4 to the role's own address only: every IPv6
//! packet and every other destination is dropped before the interface)
//! and the outbound ICMP error limiter (gVisor's, see `IcmpLimiter`).

use std::collections::VecDeque;
use std::net::Ipv4Addr;

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};

/// Packets the interface may queue toward the tunnel in one poll before
/// `transmit` reports the device exhausted (the poll loop drains them
/// after every packet it feeds in).
const TX_QUEUE: usize = 1024;

/// The device smoltcp polls: one inbound packet at a time (the poll loop
/// filters and feeds them singly, so the listening pool is refilled
/// between two SYNs) and a queue of packets to send.
pub(crate) struct Dev {
    pub(crate) rx: Option<Vec<u8>>,
    pub(crate) tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl Dev {
    pub(crate) fn new(mtu: u16) -> Dev {
        Dev {
            rx: None,
            tx: VecDeque::new(),
            mtu: usize::from(mtu),
        }
    }
}

pub(crate) struct RxTok(Vec<u8>);
pub(crate) struct TxTok<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for RxTok {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl phy::TxToken for TxTok<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl Device for Dev {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;

    fn receive(&mut self, _now: Instant) -> Option<(RxTok, TxTok<'_>)> {
        let p = self.rx.take()?;
        Some((RxTok(p), TxTok(&mut self.tx)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<TxTok<'_>> {
        if self.tx.len() < TX_QUEUE {
            Some(TxTok(&mut self.tx))
        } else {
            None
        }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// The role's interface: `Medium::Ip`, the address as a `/32`, no route,
/// no `any_ip` (smoltcp's default), checksums verified on input.
pub(crate) fn interface(dev: &mut Dev, addr: Ipv4Addr, seed: u64) -> Interface {
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = seed;
    let mut iface = Interface::new(cfg, dev, Instant::now());
    iface.update_ip_addrs(|a| {
        // One address in a fresh list: the capacity (2) can't be exceeded.
        let _ = a.push(IpCidr::new(IpAddress::Ipv4(addr), 32));
    });
    iface
}

/// A fresh socket set (grows as sockets are added).
pub(crate) fn socket_set() -> SocketSet<'static> {
    SocketSet::new(Vec::new())
}

/// The inbound filter: only a well-formed IPv4 header whose destination
/// is the role's own address reaches the interface. IPv6 (W6), the
/// subnet's other addresses, broadcast, multicast, loopback and every
/// other destination are dropped silently (smoltcp would answer an echo
/// to 255.255.255.255; gVisor's answers are the surface vector's).
pub(crate) fn admit(p: &[u8], own: Ipv4Addr) -> bool {
    let Some(&v) = p.first() else {
        return false;
    };
    if v >> 4 != 4 {
        return false;
    }
    // gVisor handles IGMP (2) and ICMPv6 (58, its icmp.NewProtocol6 is a
    // transport protocol of the stack) silently; smoltcp would answer both
    // with protocol unreachable (reachability_surface ip_protocols).
    if matches!(p.get(9), Some(2 | 58)) {
        return false;
    }
    // A TCP segment with none of SYN, ACK, RST (FIN alone, no flag, FIN +
    // PSH + URG): gVisor answers it on a closed port with RST+ACK (RFC 793
    // for a segment without ACK), smoltcp with a bare RST (it adds the ACK
    // only to a SYN's reset); on an open port both stay silent. Such a
    // segment belongs to no connection (every segment after the SYN
    // carries ACK), so it is dropped: never a different answer.
    if tcp_flags(p).is_some_and(|f| f & 0x16 == 0) {
        return false;
    }
    match p.get(16..20) {
        Some(d) => d == own.octets(),
        None => false,
    }
}

/// The TCP header of an unfragmented-or-first-fragment TCP packet.
fn tcp_header(p: &[u8]) -> Option<&[u8]> {
    let h = p.first()?;
    let ihl = usize::from(h & 0x0f).checked_mul(4)?;
    if *p.get(9)? != 6 {
        return None;
    }
    let frag = u16::from_be_bytes([*p.get(6)?, *p.get(7)?]);
    if frag & 0x1fff != 0 {
        return None;
    }
    let th = p.get(ihl..)?;
    th.get(13)?;
    Some(th)
}

fn tcp_flags(p: &[u8]) -> Option<u8> {
    tcp_header(p)?.get(13).copied()
}

/// A TCP segment that opens a connection: a first fragment carrying a TCP
/// header with SYN set and neither ACK nor RST. Returns its source
/// address and port and its destination port.
pub(crate) fn tcp_syn(p: &[u8]) -> Option<(Ipv4Addr, u16, u16)> {
    let th = tcp_header(p)?;
    let src = Ipv4Addr::new(*p.get(12)?, *p.get(13)?, *p.get(14)?, *p.get(15)?);
    let flags = *th.get(13)?;
    if flags & 0x02 == 0 || flags & 0x14 != 0 {
        return None;
    }
    let sport = u16::from_be_bytes([*th.first()?, *th.get(1)?]);
    let dport = u16::from_be_bytes([*th.get(2)?, *th.get(3)?]);
    Some((src, sport, dport))
}

/// gVisor's ICMP rate limiter (stack/icmp_rate_limit.go: a token bucket of
/// 1000 per second, burst 50, starting full; ipv4.go `allowICMPReply`
/// applies it to destination unreachable — but fragmentation needed —,
/// source quench, time exceeded and parameter problem; echo replies are
/// never limited). Applied to what smoltcp sends, so Rust never answers
/// faster than Go.
pub(crate) struct IcmpLimiter {
    tokens: f64,
    last: std::time::Instant,
}

const ICMP_LIMIT: f64 = 1000.0;
const ICMP_BURST: f64 = 50.0;

impl IcmpLimiter {
    pub(crate) fn new() -> IcmpLimiter {
        IcmpLimiter {
            tokens: ICMP_BURST,
            last: std::time::Instant::now(),
        }
    }

    /// Whether the outbound packet may go (consumes a token when limited).
    pub(crate) fn allow(&mut self, p: &[u8], now: std::time::Instant) -> bool {
        if !limited(p) {
            return true;
        }
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * ICMP_LIMIT).min(ICMP_BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// An ICMP message of a rate-limited type (first fragment only).
fn limited(p: &[u8]) -> bool {
    let (Some(h), Some(&proto)) = (p.first(), p.get(9)) else {
        return false;
    };
    if proto != 1 {
        return false;
    }
    let Some(ihl) = usize::from(h & 0x0f).checked_mul(4) else {
        return false;
    };
    let (Some(&ty), Some(&code)) = (p.get(ihl), p.get(ihl.saturating_add(1))) else {
        return false;
    };
    match ty {
        3 => code != 4,
        4 | 11 | 12 => true,
        _ => false,
    }
}
