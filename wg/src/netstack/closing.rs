//! Data after a full close (fix round 2, R7): gVisor resets an endpoint
//! the application closed (`Close()`: reads closed too) when a segment
//! brings data past what it had received (rcv.go:358-450
//! `handleRcvdSegmentClosing`: FinWait1 / FinWait2 / Closing / LastAck,
//! `rcvClosed && RcvNxt < seq + payload` → `ErrConnectionAborted`, RST+ACK;
//! in FinWait2 of a closed endpoint also a FIN that isn't at `RcvNxt`).
//! smoltcp acknowledges such data and keeps the connection, so for every
//! socket we closed with a FIN this follows what smoltcp sent for it (the
//! last ACK number = `RcvNxt`, the window it advertised, the highest
//! sequence number sent = `SndNxt`) and, before an inbound segment reaches
//! smoltcp, makes gVisor's decision in gVisor's order:
//!
//! 1. not acceptable for the advertised window (`header.Acceptable`):
//!    smoltcp gets it (both answer with an ACK);
//! 2. Closing / LastAck and the sequence number past `RcvNxt`: dropped;
//! 3. an ACK of something not sent: smoltcp gets it (both ACK);
//! 4. data past `RcvNxt`, or (FinWait2) a FIN not at `RcvNxt`: the socket
//!    is aborted (its one RST+ACK may go out, `Inner::aborting`) and the
//!    segment dropped;
//! 5. anything else: smoltcp.
//!
//! Until smoltcp sent a packet for the closed socket (its FIN, normally in
//! the same poll) nothing is known and every segment goes to smoltcp. The
//! orphan has no reader, so nothing it acknowledges is ever delivered.
//! smoltcp advertises unscaled windows for every buffer here (its window
//! shift is `bits(receive capacity) − 16`, 0 up to 65 535 bytes and 1 from
//! 65 536: `RX_BUFFER`, the dial buffers and the people role's large RX,
//! `PEOPLE_RX_LARGE` = 64 KiB − 1, all stay at 0; a larger buffer would
//! need the shift applied to the window read here).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::State;

use super::DialKey;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// What smoltcp last sent for one closed socket.
pub(crate) struct Closing {
    pub(crate) handle: SocketHandle,
    /// (RcvNxt, advertised window, SndNxt) once a packet went out.
    seen: Option<(u32, u32, u32)>,
}

/// What to do with an inbound segment.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Feed,
    Drop,
    Abort,
}

/// A TCP segment's fields (an unfragmented IPv4 packet, checksum valid).
struct Seg {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: u32,
}

fn sum16(mut acc: u32, b: &[u8]) -> u32 {
    for w in b.chunks(2) {
        let hi = w.first().copied().unwrap_or(0);
        let lo = w.get(1).copied().unwrap_or(0);
        acc = acc.saturating_add(u32::from(u16::from_be_bytes([hi, lo])));
    }
    acc
}

fn fold(mut s: u32) -> u32 {
    while s > 0xffff {
        s = (s & 0xffff).saturating_add(s >> 16);
    }
    s
}

fn parse(p: &[u8], check: bool) -> Option<Seg> {
    if *p.get(9)? != 6 || u16::from_be_bytes([*p.get(6)?, *p.get(7)?]) & 0x3fff != 0 {
        return None;
    }
    let ihl = usize::from(p.first()? & 0x0f).checked_mul(4)?;
    let total = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
    let tcp = p.get(ihl..total)?;
    let doff = usize::from(tcp.get(12)? >> 4).checked_mul(4)?;
    if doff < 20 || doff > tcp.len() {
        return None;
    }
    let src = Ipv4Addr::new(*p.get(12)?, *p.get(13)?, *p.get(14)?, *p.get(15)?);
    let dst = Ipv4Addr::new(*p.get(16)?, *p.get(17)?, *p.get(18)?, *p.get(19)?);
    if check {
        let [l0, l1] = u16::try_from(tcp.len()).ok()?.to_be_bytes();
        let [a, b, c, d] = src.octets();
        let [e, f, g, h] = dst.octets();
        let pseudo = [a, b, c, d, e, f, g, h, 0, 6, l0, l1];
        if fold(sum16(sum16(0, &pseudo), tcp)) != 0xffff {
            return None;
        }
    }
    let u32_at = |i: usize| -> Option<u32> {
        Some(u32::from_be_bytes([
            *tcp.get(i)?,
            *tcp.get(i.checked_add(1)?)?,
            *tcp.get(i.checked_add(2)?)?,
            *tcp.get(i.checked_add(3)?)?,
        ]))
    };
    Some(Seg {
        src,
        dst,
        sport: u16::from_be_bytes([*tcp.first()?, *tcp.get(1)?]),
        dport: u16::from_be_bytes([*tcp.get(2)?, *tcp.get(3)?]),
        seq: u32_at(4)?,
        ack: u32_at(8)?,
        flags: *tcp.get(13)?,
        window: u16::from_be_bytes([*tcp.get(14)?, *tcp.get(15)?]),
        payload: u32::try_from(tcp.len().checked_sub(doff)?).ok()?,
    })
}

/// seqnum `a < b`.
fn lt(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) >= 0x8000_0000
}

fn le(a: u32, b: u32) -> bool {
    a == b || lt(a, b)
}

/// gVisor header.Acceptable for the window [nxt, nxt + wnd).
fn acceptable(seq: u32, len: u32, nxt: u32, wnd: u32) -> bool {
    let acc = nxt.wrapping_add(wnd);
    if wnd == 0 {
        return len == 0 && seq == nxt;
    }
    if len == 0 {
        // InRange(nxt, acc + 1).
        return seq.wrapping_sub(nxt) < acc.wrapping_add(1).wrapping_sub(nxt);
    }
    lt(nxt, seq.wrapping_add(len)) && le(seq, acc)
}

#[derive(Default)]
pub(crate) struct Tracker {
    by_key: BTreeMap<DialKey, Closing>,
}

impl Tracker {
    /// A socket we closed with a FIN (our port, remote address, port).
    pub(crate) fn track(&mut self, key: DialKey, handle: SocketHandle) {
        self.by_key.insert(key, Closing { handle, seen: None });
    }

    /// The socket `handle` is gone (every TCP socket leaves through
    /// `Inner::remove_tcp`, which calls this before the handle can be
    /// reused). Only closed sockets are here, so the scan is short.
    pub(crate) fn forget(&mut self, handle: SocketHandle) {
        if !self.by_key.is_empty() {
            self.by_key.retain(|_, c| c.handle != handle);
        }
    }

    /// An outbound packet: updates what its socket sent.
    pub(crate) fn sent(&mut self, p: &[u8]) {
        if self.by_key.is_empty() {
            return;
        }
        let Some(s) = parse(p, false) else {
            return;
        };
        let Some(c) = self.by_key.get_mut(&(s.sport, s.dst, s.dport)) else {
            return;
        };
        if s.flags & RST != 0 || s.flags & ACK == 0 {
            return;
        }
        let ctl = u32::from(s.flags & (SYN | FIN) != 0);
        let end = s.seq.wrapping_add(s.payload).wrapping_add(ctl);
        let snd = match c.seen {
            Some((_, _, old)) if lt(end, old) => old,
            _ => end,
        };
        c.seen = Some((s.ack, u32::from(s.window), snd));
    }

    /// gVisor's decision for an inbound segment to a closed socket in
    /// `state` (from `state_of(handle)`).
    pub(crate) fn inbound(
        &self,
        p: &[u8],
        state_of: impl Fn(SocketHandle) -> State,
    ) -> (Verdict, Option<(DialKey, SocketHandle)>) {
        if self.by_key.is_empty() {
            return (Verdict::Feed, None);
        }
        let Some(s) = parse(p, false) else {
            return (Verdict::Feed, None);
        };
        let key = (s.dport, s.src, s.sport);
        let Some(c) = self.by_key.get(&key) else {
            return (Verdict::Feed, None);
        };
        let Some((nxt, wnd, snd)) = c.seen else {
            return (Verdict::Feed, None);
        };
        // smoltcp drops a bad checksum; so is it never acted on here.
        if parse(p, true).is_none() {
            return (Verdict::Feed, None);
        }
        if s.flags & (SYN | RST) != 0 || s.flags & ACK == 0 {
            return (Verdict::Feed, None);
        }
        let state = state_of(c.handle);
        let late = matches!(state, State::Closing | State::LastAck);
        if !late && !matches!(state, State::FinWait1 | State::FinWait2) {
            return (Verdict::Feed, None);
        }
        if !acceptable(s.seq, s.payload, nxt, wnd) {
            return (Verdict::Feed, None);
        }
        if late && !le(s.seq, nxt) {
            return (Verdict::Drop, None);
        }
        if lt(snd, s.ack) {
            return (Verdict::Feed, None);
        }
        let hit = (key, c.handle);
        if lt(nxt, s.seq.wrapping_add(s.payload)) {
            return (Verdict::Abort, Some(hit));
        }
        if state == State::FinWait2 && s.flags & FIN != 0 && s.payload == 0 && s.seq != nxt {
            // logicalLen 1: an old FIN (seq + 1 <= RcvNxt) is acceptable
            // only with seq == RcvNxt for a zero-length segment, so here
            // seq is past RcvNxt.
            return (Verdict::Abort, Some(hit));
        }
        (Verdict::Feed, None)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn acceptable_matches_gvisor() {
        // Zero window: only an empty segment at nxt.
        assert!(acceptable(100, 0, 100, 0));
        assert!(!acceptable(100, 1, 100, 0));
        // Empty segments: [nxt, nxt + wnd] (Linux's +1).
        assert!(acceptable(110, 0, 100, 10));
        assert!(!acceptable(111, 0, 100, 10));
        assert!(!acceptable(99, 0, 100, 10));
        // Data overlapping the window, seq <= acc.
        assert!(acceptable(95, 10, 100, 10));
        assert!(!acceptable(90, 10, 100, 10));
        assert!(acceptable(110, 5, 100, 10));
        assert!(!acceptable(111, 5, 100, 10));
        // Wrapping.
        assert!(acceptable(u32::MAX - 2, 10, u32::MAX, 10));
    }
}
