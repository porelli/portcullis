//! Shadow branch only (never merged): classic libpcap, parsed by hand and
//! bounded, as `tcpdump -U -s 366 -w -` writes it from wg's network
//! namespace (Q3). Link types Ethernet (1), Linux cooked SLL (113) and
//! SLL2 (276); µs and ns magic, either byte order.
//!
//! Fail closed: a record longer than [`SNAPLEN`] is skipped whole
//! (counted, never parsed), a record that doesn't decode is counted
//! `malformed`, a broken stream (bad global header, a record header past
//! [`MAX_RECORD`], a cut record) ends the read. Ports 3128 / 3129 and
//! anything but IPv4 TCP are dropped after the IP / TCP header, their
//! payload never looked at.

use std::io::Read;

/// The tap's snaplen: the largest Ethernet + IPv4 + TCP headers (14 + 60 +
/// 60) plus [`PAYLOAD_CAP`].
pub const SNAPLEN: usize = 366;
/// The bytes of a connection's stream the tap ever keeps (the first 232).
pub const PAYLOAD_CAP: usize = 232;
/// A record header announcing more than this is a broken stream.
pub const MAX_RECORD: usize = 262_144;

/// LINKTYPE_ETHERNET.
pub const LINKTYPE_ETHERNET: u32 = 1;
/// LINKTYPE_LINUX_SLL.
pub const LINKTYPE_LINUX_SLL: u32 = 113;
/// LINKTYPE_LINUX_SLL2.
pub const LINKTYPE_LINUX_SLL2: u32 = 276;

/// The ports never parsed (link's CONNECT listeners).
pub const PROXY_PORTS: [u16; 2] = [3128, 3129];

/// A stream-level failure: reading stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// Not a classic pcap global header (or an unknown link type).
    BadHeader,
    /// A record header past [`MAX_RECORD`] or with orig < incl.
    BadRecord,
    /// The stream ended inside a record.
    Truncated,
    /// A read error.
    Io,
}

impl StreamError {
    pub fn as_str(self) -> &'static str {
        match self {
            StreamError::BadHeader => "bad_header",
            StreamError::BadRecord => "bad_record",
            StreamError::Truncated => "truncated",
            StreamError::Io => "io",
        }
    }
}

/// One captured record within the snaplen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Unix nanoseconds.
    pub ts_ns: i64,
    pub data: Vec<u8>,
}

/// What [`Reader::next_record`] gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    Record(Record),
    /// A record longer than [`SNAPLEN`]: skipped, never parsed.
    OverSnaplen,
    End,
    Failed(StreamError),
}

/// The classic pcap reader.
pub struct Reader<R: Read> {
    r: R,
    big_endian: bool,
    nanos: bool,
    pub linktype: u32,
}

fn read_exact_or<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<bool, StreamError> {
    // Ok(false): clean EOF before the first byte.
    let mut got = 0usize;
    while got < buf.len() {
        let Some(rest) = buf.get_mut(got..) else {
            return Err(StreamError::Truncated);
        };
        match r.read(rest) {
            Ok(0) => {
                return if got == 0 {
                    Ok(false)
                } else {
                    Err(StreamError::Truncated)
                }
            }
            Ok(n) => got = got.saturating_add(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(StreamError::Io),
        }
    }
    Ok(true)
}

fn u32_at(b: &[u8], at: usize, big: bool) -> Option<u32> {
    let s: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(if big {
        u32::from_be_bytes(s)
    } else {
        u32::from_le_bytes(s)
    })
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    let s: [u8; 2] = b.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(s))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(s))
}

impl<R: Read> Reader<R> {
    /// Reads the 24-byte global header.
    pub fn new(mut r: R) -> Result<Reader<R>, StreamError> {
        let mut h = [0u8; 24];
        match read_exact_or(&mut r, &mut h) {
            Ok(true) => {}
            Ok(false) => return Err(StreamError::BadHeader),
            Err(_) => return Err(StreamError::BadHeader),
        }
        let magic = u32_at(&h, 0, false).ok_or(StreamError::BadHeader)?;
        let (big_endian, nanos) = match magic {
            0xa1b2_c3d4 => (false, false),
            0xd4c3_b2a1 => (true, false),
            0xa1b2_3c4d => (false, true),
            0x4d3c_b2a1 => (true, true),
            _ => return Err(StreamError::BadHeader),
        };
        let linktype = u32_at(&h, 20, big_endian).ok_or(StreamError::BadHeader)? & 0x0fff_ffff;
        if ![LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2].contains(&linktype) {
            return Err(StreamError::BadHeader);
        }
        Ok(Reader {
            r,
            big_endian,
            nanos,
            linktype,
        })
    }

    /// The next record. A record over [`SNAPLEN`] is read past (in
    /// bounded chunks) and reported as [`Next::OverSnaplen`].
    pub fn next_record(&mut self) -> Next {
        let mut h = [0u8; 16];
        match read_exact_or(&mut self.r, &mut h) {
            Ok(true) => {}
            Ok(false) => return Next::End,
            Err(e) => return Next::Failed(e),
        }
        let be = self.big_endian;
        let (Some(sec), Some(frac), Some(incl), Some(orig)) = (
            u32_at(&h, 0, be),
            u32_at(&h, 4, be),
            u32_at(&h, 8, be),
            u32_at(&h, 12, be),
        ) else {
            return Next::Failed(StreamError::BadRecord);
        };
        let Ok(incl) = usize::try_from(incl) else {
            return Next::Failed(StreamError::BadRecord);
        };
        if incl > MAX_RECORD || u64::from(orig) < u64::try_from(incl).unwrap_or(u64::MAX) {
            return Next::Failed(StreamError::BadRecord);
        }
        let frac_ns = if self.nanos {
            i64::from(frac)
        } else {
            i64::from(frac).saturating_mul(1000)
        };
        if frac_ns >= 1_000_000_000 {
            return Next::Failed(StreamError::BadRecord);
        }
        let ts_ns = i64::from(sec)
            .saturating_mul(1_000_000_000)
            .saturating_add(frac_ns);
        if incl > SNAPLEN {
            // Never kept: read past it in small chunks.
            let mut left = incl;
            let mut chunk = [0u8; 512];
            while left > 0 {
                let n = left.min(chunk.len());
                let Some(c) = chunk.get_mut(..n) else {
                    return Next::Failed(StreamError::BadRecord);
                };
                match read_exact_or(&mut self.r, c) {
                    Ok(true) => {}
                    _ => return Next::Failed(StreamError::Truncated),
                }
                left = left.saturating_sub(n);
            }
            return Next::OverSnaplen;
        }
        let mut data = vec![0u8; incl];
        match read_exact_or(&mut self.r, &mut data) {
            Ok(true) => {}
            Ok(false) if incl == 0 => {}
            _ => return Next::Failed(StreamError::Truncated),
        }
        Next::Record(Record { ts_ns, data })
    }
}

/// TCP flag bits.
pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

/// A decoded IPv4 TCP segment (its payload: what was captured of it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment<'a> {
    pub src: std::net::SocketAddrV4,
    pub dst: std::net::SocketAddrV4,
    pub seq: u32,
    pub flags: u8,
    pub payload: &'a [u8],
}

/// Why a record is not a segment the tap looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drop {
    /// Headers that don't parse.
    Malformed,
    /// IPv6, ARP, …
    NotIpv4,
    /// UDP (the WireGuard ports among them).
    Udp,
    /// Another IP protocol.
    NotTcp,
    /// A fragment (the edge's segments never are).
    Fragment,
    /// Port 3128 / 3129 either way: never parsed further.
    ProxyPort,
}

impl Drop {
    pub fn as_str(self) -> &'static str {
        match self {
            Drop::Malformed => "malformed",
            Drop::NotIpv4 => "not_ipv4",
            Drop::Udp => "udp",
            Drop::NotTcp => "not_tcp",
            Drop::Fragment => "fragment",
            Drop::ProxyPort => "proxy_port",
        }
    }
}

/// The link header's length and the EtherType it carries.
fn link_layer(linktype: u32, d: &[u8]) -> Result<(usize, u16), Drop> {
    match linktype {
        LINKTYPE_ETHERNET => {
            let mut off = 12usize;
            let mut et = be16(d, off).ok_or(Drop::Malformed)?;
            // 802.1Q / 802.1ad tags (at most two).
            for _ in 0..2 {
                if et == 0x8100 || et == 0x88a8 {
                    off = off.checked_add(4).ok_or(Drop::Malformed)?;
                    et = be16(d, off).ok_or(Drop::Malformed)?;
                }
            }
            Ok((off.checked_add(2).ok_or(Drop::Malformed)?, et))
        }
        LINKTYPE_LINUX_SLL => Ok((16, be16(d, 14).ok_or(Drop::Malformed)?)),
        LINKTYPE_LINUX_SLL2 => Ok((20, be16(d, 0).ok_or(Drop::Malformed)?)),
        _ => Err(Drop::Malformed),
    }
}

/// Decodes `d` (one record of link type `linktype`) as an IPv4 TCP
/// segment. Payload bytes past the IP total length (padding) aren't
/// part of it; a capture shorter than the segment gives what was
/// captured.
pub fn decode(linktype: u32, d: &[u8]) -> Result<Segment<'_>, Drop> {
    let (l2, et) = link_layer(linktype, d)?;
    if et != 0x0800 {
        return Err(Drop::NotIpv4);
    }
    let ip = d.get(l2..).ok_or(Drop::Malformed)?;
    let vihl = *ip.first().ok_or(Drop::Malformed)?;
    if vihl >> 4 != 4 {
        return Err(Drop::Malformed);
    }
    let ihl = usize::from(vihl & 0x0f).saturating_mul(4);
    if ihl < 20 || ip.len() < ihl {
        return Err(Drop::Malformed);
    }
    let total = usize::from(be16(ip, 2).ok_or(Drop::Malformed)?);
    if total < ihl {
        return Err(Drop::Malformed);
    }
    let frag = be16(ip, 6).ok_or(Drop::Malformed)?;
    let proto = *ip.get(9).ok_or(Drop::Malformed)?;
    if proto == 17 {
        return Err(Drop::Udp);
    }
    if proto != 6 {
        return Err(Drop::NotTcp);
    }
    if frag & 0x3fff != 0 {
        return Err(Drop::Fragment);
    }
    let src_ip = std::net::Ipv4Addr::from(be32(ip, 12).ok_or(Drop::Malformed)?);
    let dst_ip = std::net::Ipv4Addr::from(be32(ip, 16).ok_or(Drop::Malformed)?);
    let tcp = ip.get(ihl..).ok_or(Drop::Malformed)?;
    let sport = be16(tcp, 0).ok_or(Drop::Malformed)?;
    let dport = be16(tcp, 2).ok_or(Drop::Malformed)?;
    if PROXY_PORTS.contains(&sport) || PROXY_PORTS.contains(&dport) {
        return Err(Drop::ProxyPort);
    }
    let seq = be32(tcp, 4).ok_or(Drop::Malformed)?;
    let off = usize::from(*tcp.get(12).ok_or(Drop::Malformed)? >> 4).saturating_mul(4);
    let flags = *tcp.get(13).ok_or(Drop::Malformed)?;
    if off < 20 || tcp.len() < off || total < ihl.saturating_add(off) {
        return Err(Drop::Malformed);
    }
    let seg_len = total.saturating_sub(ihl).saturating_sub(off);
    let captured = tcp.get(off..).ok_or(Drop::Malformed)?;
    let payload = captured
        .get(..seg_len.min(captured.len()))
        .ok_or(Drop::Malformed)?;
    Ok(Segment {
        src: std::net::SocketAddrV4::new(src_ip, sport),
        dst: std::net::SocketAddrV4::new(dst_ip, dport),
        seq,
        flags,
        payload,
    })
}
