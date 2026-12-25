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
/// no `any_ip` (smoltcp's default), checksums verified on input, the
/// reassembly timeout `REASSEMBLY_TIMEOUT` (smoltcp's default is 60 s).
/// `now` is the netstack's monotonic clock (`Inner::now`).
pub(crate) fn interface(dev: &mut Dev, addr: Ipv4Addr, seed: u64, now: Instant) -> Interface {
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = seed;
    let mut iface = Interface::new(cfg, dev, now);
    iface.set_reassembly_timeout(super::reasm::REASSEMBLY_TIMEOUT);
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

/// The inbound filter: only a well-formed IPv4 header without options
/// whose destination is the role's own address reaches the interface.
/// IPv6 (W6), the subnet's other addresses, broadcast, multicast,
/// loopback and every other destination are dropped silently (smoltcp would answer an echo
/// to 255.255.255.255; gVisor's answers are the surface vector's).
pub(crate) fn admit(p: &[u8], own: Ipv4Addr) -> bool {
    let Some(&v) = p.first() else {
        return false;
    };
    if v >> 4 != 4 {
        return false;
    }
    // IP options (IHL > 5, fix round 4 G2, deny side): gVisor checks them
    // on fragments and on local delivery (ipv4.go:1243-1253 and
    // `processIPOptions`), dropping a malformed one or answering a
    // parameter problem; smoltcp ignores them. So no packet with options
    // reaches smoltcp, fragments included (`ip_options_to`: the caller
    // poisons such a fragment's key, `reasm::Reassembly::refuse`). An IHL
    // below 5 is malformed: gVisor drops it (header/ipv4.go `IsValid`,
    // ipv4.go:665), smoltcp would too; it never reaches smoltcp.
    if v & 0x0f != 5 {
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
    // No TCP segment arrives fragmented (fix rounds 1 and 2, R3): the
    // checks above and the SYN admission (`tcp_syn`: duplicate 4-tuple,
    // half-open limits, the cap) read an unfragmented header, which is
    // what smoltcp processes. A fragmented one could split the header (a
    // first fragment without the flags, RFC 1858), rewrite it (smoltcp's
    // reassembly lets a later fragment overwrite earlier bytes) or reach a
    // socket at reassembly, after the admission ran. Every peer's TCP has
    // the stack's MSS (MTU − 40), so a legitimate segment never needs it.
    if tcp_fragment(p) {
        return false;
    }
    match p.get(16..20) {
        Some(d) => d == own.octets(),
        None => false,
    }
}

/// An IPv4 packet to `own` with IP options, which `admit` drops: when it
/// is a fragment gVisor would reassemble it, so its key must be poisoned.
pub(crate) fn ip_options_to(p: &[u8], own: Ipv4Addr) -> bool {
    p.first().is_some_and(|&v| v >> 4 == 4 && v & 0x0f > 5)
        && p.get(16..20).is_some_and(|d| d == own.octets())
}

/// A TCP packet that is a fragment (more fragments set or an offset).
fn tcp_fragment(p: &[u8]) -> bool {
    let (Some(&proto), Some(&f0), Some(&f1)) = (p.get(9), p.get(6), p.get(7)) else {
        return false;
    };
    proto == 6 && u16::from_be_bytes([f0, f1]) & 0x3fff != 0
}

/// An inbound ICMP destination unreachable (any code but 4, fragmentation
/// needed: gVisor's ipv4/icmp.go:470-500 fails a connecting endpoint on
/// all the others, tcp endpoint.go:2964-2974 / :2918) quoting a TCP
/// segment our address `own` sent: (our port, remote address, remote
/// port, quoted sequence number).
pub(crate) fn icmp_unreachable_tcp(p: &[u8], own: Ipv4Addr) -> Option<(u16, Ipv4Addr, u16, u32)> {
    let ihl = usize::from(p.first()? & 0x0f).checked_mul(4)?;
    if *p.get(9)? != 1 {
        return None;
    }
    let frag = u16::from_be_bytes([*p.get(6)?, *p.get(7)?]);
    if frag & 0x3fff != 0 {
        return None;
    }
    let m = p.get(ihl..)?;
    if *m.first()? != 3 || *m.get(1)? == 4 {
        return None;
    }
    let q = m.get(8..)?;
    let qihl = usize::from(q.first()? & 0x0f).checked_mul(4)?;
    if q.first()? >> 4 != 4 || *q.get(9)? != 6 || q.get(12..16)? != own.octets() {
        return None;
    }
    let dst = Ipv4Addr::new(*q.get(16)?, *q.get(17)?, *q.get(18)?, *q.get(19)?);
    let t = q.get(qihl..)?;
    let sport = u16::from_be_bytes([*t.first()?, *t.get(1)?]);
    let dport = u16::from_be_bytes([*t.get(2)?, *t.get(3)?]);
    let seq = u32::from_be_bytes([*t.get(4)?, *t.get(5)?, *t.get(6)?, *t.get(7)?]);
    Some((sport, dst, dport, seq))
}

/// An outbound RST: (our port, remote address, remote port).
pub(crate) fn tcp_rst(p: &[u8]) -> Option<(u16, Ipv4Addr, u16)> {
    let th = tcp_header(p)?;
    if *th.get(13)? & 0x04 == 0 {
        return None;
    }
    let dst = Ipv4Addr::new(*p.get(16)?, *p.get(17)?, *p.get(18)?, *p.get(19)?);
    let sport = u16::from_be_bytes([*th.first()?, *th.get(1)?]);
    let dport = u16::from_be_bytes([*th.get(2)?, *th.get(3)?]);
    Some((sport, dst, dport))
}

/// An outbound SYN (no ACK) of a dial: (our port, remote address, remote
/// port, its sequence number).
pub(crate) fn outbound_syn(p: &[u8]) -> Option<(u16, Ipv4Addr, u16, u32)> {
    let th = tcp_header(p)?;
    let flags = *th.get(13)?;
    if flags & 0x12 != 0x02 {
        return None;
    }
    let dst = Ipv4Addr::new(*p.get(16)?, *p.get(17)?, *p.get(18)?, *p.get(19)?);
    let sport = u16::from_be_bytes([*th.first()?, *th.get(1)?]);
    let dport = u16::from_be_bytes([*th.get(2)?, *th.get(3)?]);
    let seq = u32::from_be_bytes([*th.get(4)?, *th.get(5)?, *th.get(6)?, *th.get(7)?]);
    Some((sport, dst, dport, seq))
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

/// The RST+ACK answering an inbound SYN `p` (smoltcp's `rst_reply` for a
/// closed port: from the SYN's destination to its source, sequence 0, the
/// acknowledgment the SYN's sequence + its segment length, no window, TTL
/// 64, checksums filled). None when `p` isn't a well-formed IPv4 TCP SYN.
pub(crate) fn syn_rst(p: &[u8]) -> Option<Vec<u8>> {
    use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, TcpSeqNumber};
    let ip = Ipv4Packet::new_checked(p).ok()?;
    let syn = TcpPacket::new_checked(ip.payload()).ok()?;
    if !syn.syn() || syn.ack() || syn.rst() {
        return None;
    }
    let len = i32::try_from(syn.segment_len()).ok()?;
    let ack = TcpSeqNumber(syn.seq_number().0.wrapping_add(len));
    let (src, dst) = (ip.dst_addr(), ip.src_addr());
    let mut out = vec![0u8; 40];
    {
        let mut t = TcpPacket::new_unchecked(out.get_mut(20..)?);
        t.set_src_port(syn.dst_port());
        t.set_dst_port(syn.src_port());
        t.set_seq_number(TcpSeqNumber(0));
        t.set_ack_number(ack);
        t.set_header_len(20);
        t.set_rst(true);
        t.set_ack(true);
        t.set_window_len(0);
        t.set_urgent_at(0);
        t.fill_checksum(&IpAddress::Ipv4(src), &IpAddress::Ipv4(dst));
    }
    let mut h = Ipv4Packet::new_unchecked(&mut out[..]);
    h.set_version(4);
    h.set_header_len(20);
    h.set_total_len(40);
    h.set_hop_limit(64);
    h.set_next_header(IpProtocol::Tcp);
    h.set_src_addr(src);
    h.set_dst_addr(dst);
    h.fill_checksum();
    Some(out)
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

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;
    use std::time::Duration;

    /// An ICMP port unreachable (type 3 code 3) as smoltcp sends it.
    fn unreachable() -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[9] = 1;
        p[20] = 3;
        p[21] = 3;
        p
    }

    // A header length below 20 bytes (IHL < 5): gVisor drops it as
    // malformed (header/ipv4.go `IsValid`, ipv4.go:665), so it never
    // reaches smoltcp either; only IHL 5 passes (fuzz crash-913e2f4b).
    #[test]
    fn admit_drops_short_ihl() {
        let own = Ipv4Addr::new(10, 213, 0, 1);
        let mut p = vec![0u8; 32];
        p[0] = 0x45;
        p[3] = 32;
        p[9] = 17;
        p[16..20].copy_from_slice(&own.octets());
        assert!(admit(&p, own));
        for v in [0x40u8, 0x44, 0x46, 0x4f] {
            p[0] = v;
            assert!(!admit(&p, own), "IHL {}", v & 0x0f);
        }
    }

    // R9: the bucket on a fixed clock: the burst at once, then one per ms.
    #[test]
    fn icmp_limiter_burst_then_rate() {
        let p = unreachable();
        let mut l = IcmpLimiter::new();
        let t0 = l.last;
        let burst = (0..200).filter(|_| l.allow(&p, t0)).count();
        assert_eq!(burst, 50);
        let t1 = t0 + Duration::from_millis(10);
        let more = (0..200).filter(|_| l.allow(&p, t1)).count();
        assert_eq!(more, 10);
        let t2 = t1 + Duration::from_secs(1);
        let refilled = (0..200).filter(|_| l.allow(&p, t2)).count();
        assert_eq!(refilled, 50, "never more than the burst");
        // Echo replies and frag-needed are never limited.
        let mut echo = p.clone();
        echo[20] = 0;
        echo[21] = 0;
        assert!((0..100).all(|_| l.allow(&echo, t2)));
        let mut needed = p;
        needed[21] = 4;
        assert!((0..100).all(|_| l.allow(&needed, t2)));
    }
}
