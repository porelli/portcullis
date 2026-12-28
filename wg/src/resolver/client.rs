//! The resolver's `dns.Client{Net, Timeout}.ExchangeContext` (client.go
//! of miekg/dns v1.1.74) toward one upstream, on the host network:
//!
//! - the dial: UDP is a connected socket (its reads see only the
//!   upstream), TCP a connect within the timeout (and the context);
//! - after the dial, one deadline for the write and the reads: now + the
//!   timeout, or the context's deadline when earlier;
//! - the query bytes are `Conn.WriteMsg`'s (`write_msg_no_secret`: a
//!   trailing TSIG is taken off the query, which the caller keeps); more
//!   than 65535 bytes is "message too large";
//! - UDP reads into max(512, the query's EDNS size when ≥ 512) bytes (a
//!   longer datagram is cut), skip replies whose id differs and stop at the
//!   first read error, short read (< 12 bytes) or unpack error;
//! - TCP reads a 2-byte length and the message; a different id is
//!   `ErrId`;
//! - a reply whose last extra record is a TSIG fails verification (no
//!   secret: `ErrSecret`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{timeout_at, Instant};

use crate::goport::dns::{write_msg_no_secret, Msg};

/// `MinMsgSize`.
const MIN_MSG_SIZE: usize = 512;
/// `MaxMsgSize`.
const MAX_MSG_SIZE: usize = 65535;
/// `headerSize`.
const HEADER_SIZE: usize = 12;
/// The largest upstream UDP answer read (final review B-I2, class
/// `resolver-inflight-cap`): Go reads up to the client's EDNS size (65535),
/// held per query for the upstream's timeout.
pub const UDP_READ_CAP: usize = 4096;
/// An upstream UDP answer longer than [`UDP_READ_CAP`]: the forwarder
/// asks the same upstream over TCP, as for a truncated answer.
pub const UDP_OVER_CAP: &str = "dns: udp answer over the read cap";

/// `Client.Net`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Net {
    Udp,
    Tcp,
}

fn timeout_err() -> String {
    "i/o timeout".to_string()
}

/// The upstream's address: `netip.AddrPort` text (resolver::upstreams).
/// A zone is an interface name (its index from /sys/class/net, as Go's
/// zone cache) or a number.
fn parse_addr(addr: &str) -> Result<SocketAddr, String> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let ap = gocompat::netip::parse_addr_port(addr)?;
    let IpAddr::V6(ip) = ap.addr else {
        return Err(format!("dial: bad address {addr}"));
    };
    let zone = ap.zone.unwrap_or_default();
    let scope = match zone.parse::<u32>() {
        Ok(n) => n,
        Err(_) => std::fs::read_to_string(format!("/sys/class/net/{zone}/ifindex"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| format!("dial: no interface {zone}"))?,
    };
    Ok(SocketAddr::V6(SocketAddrV6::new(ip, ap.port, 0, scope)))
}

fn later(now: Instant, timeout: Duration, ctx: Option<Instant>) -> Instant {
    let t = now.checked_add(timeout).unwrap_or(now);
    match ctx {
        Some(c) if c < t => c,
        _ => t,
    }
}

/// One exchange (module doc). `ctx` is the caller's deadline (`None` = a
/// context without one); `timeout` is `Client.Timeout`.
pub async fn exchange(
    q: &mut Msg,
    addr: &str,
    net: Net,
    timeout: Duration,
    ctx: Option<Instant>,
) -> Result<Msg, String> {
    let sa = parse_addr(addr)?;
    if ctx.is_some_and(|c| c <= Instant::now()) {
        return Err("context deadline exceeded".to_string());
    }
    let dial_by = later(Instant::now(), timeout, ctx);
    match net {
        Net::Udp => {
            let local: SocketAddr = match sa {
                SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
                SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
            };
            let s = UdpSocket::bind(local).await.map_err(|e| e.to_string())?;
            s.connect(sa).await.map_err(|e| e.to_string())?;
            exchange_udp(q, &s, timeout, ctx).await
        }
        Net::Tcp => {
            let c = timeout_at(dial_by, TcpStream::connect(sa))
                .await
                .map_err(|_| timeout_err())?
                .map_err(|e| e.to_string())?;
            exchange_tcp(q, c, timeout, ctx).await
        }
    }
}

/// `ExchangeWithConnContext`'s UDP size: the query's EDNS size when it is
/// at least 512 (else the client's UDPSize, 0); the read buffer is that
/// size when over 512, else 512.
fn read_size(q: &Msg) -> usize {
    let size = q
        .is_edns0()
        .map(|o| usize::from(o.udp_size()))
        .filter(|s| *s >= MIN_MSG_SIZE)
        .unwrap_or(0);
    size.max(MIN_MSG_SIZE)
}

fn query_bytes(q: &mut Msg) -> Result<Vec<u8>, String> {
    let out = write_msg_no_secret(q)?;
    if out.len() > MAX_MSG_SIZE {
        return Err("dns: message too large".to_string());
    }
    Ok(out)
}

/// `Conn.ReadMsg`'s checks on the bytes read.
fn read_msg(p: &[u8]) -> Result<Msg, String> {
    if p.len() < HEADER_SIZE {
        return Err("dns: short read".to_string());
    }
    let m = Msg::unpack(p)?;
    if m.is_tsig() {
        return Err("dns: no secrets defined".to_string());
    }
    Ok(m)
}

async fn exchange_udp(
    q: &mut Msg,
    s: &UdpSocket,
    timeout: Duration,
    ctx: Option<Instant>,
) -> Result<Msg, String> {
    // B-I2: the read buffer is at most UDP_READ_CAP (+1 to see a longer
    // datagram), whatever EDNS size the client asked for; a longer answer
    // is retried over TCP (`UDP_OVER_CAP`, forward.rs).
    let want = read_size(q);
    let size = want.min(UDP_READ_CAP.saturating_add(1));
    let deadline = later(Instant::now(), timeout, ctx);
    let out = query_bytes(q)?;
    timeout_at(deadline, s.send(&out))
        .await
        .map_err(|_| timeout_err())?
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; size];
    loop {
        let n = timeout_at(deadline, s.recv(&mut buf))
            .await
            .map_err(|_| timeout_err())?
            .map_err(|e| e.to_string())?;
        if n > UDP_READ_CAP {
            return Err(UDP_OVER_CAP.to_string());
        }
        let r = read_msg(buf.get(..n).unwrap_or_default())?;
        // Replies with another id may answer an earlier query.
        if r.hdr.id == q.hdr.id {
            return Ok(r);
        }
    }
}

async fn exchange_tcp(
    q: &mut Msg,
    mut c: TcpStream,
    timeout: Duration,
    ctx: Option<Instant>,
) -> Result<Msg, String> {
    let deadline = later(Instant::now(), timeout, ctx);
    let out = query_bytes(q)?;
    let len = u16::try_from(out.len()).map_err(|_| "dns: message too large".to_string())?;
    let mut frame = Vec::with_capacity(out.len().saturating_add(2));
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&out);
    timeout_at(deadline, c.write_all(&frame))
        .await
        .map_err(|_| timeout_err())?
        .map_err(|e| e.to_string())?;
    let read = async {
        let mut l = [0u8; 2];
        c.read_exact(&mut l).await?;
        let mut p = vec![0u8; usize::from(u16::from_be_bytes(l))];
        c.read_exact(&mut p).await?;
        Ok::<_, std::io::Error>(p)
    };
    let p = timeout_at(deadline, read)
        .await
        .map_err(|_| timeout_err())?
        .map_err(|e| e.to_string())?;
    let r = read_msg(&p)?;
    if r.hdr.id != q.hdr.id {
        return Err("dns: id mismatch".to_string());
    }
    Ok(r)
}
