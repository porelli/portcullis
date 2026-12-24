//! Per-source bookkeeping of IP reassembly (fix round 2, R1): smoltcp has
//! `REASSEMBLY_SLOTS` slots for the whole stack (`reassembly-buffer-count-4`),
//! so without a limit one peer's never-completed first fragments, each
//! with a new IP id, would hold every slot for the reassembly timeout and
//! no other peer's fragmented datagram would be reassembled. Before a
//! fragment reaches smoltcp this tracks every incomplete datagram (key:
//! source, protocol, IP id; the destination is always the stack's own) as
//! smoltcp does, and drops a fragment that would start a second
//! incomplete datagram for its source, or one more than the slots.
//!
//! The tracking mirrors smoltcp's (iface/fragmentation.rs, iface/interface/
//! ipv4.rs): a slot starts with its first fragment at the poll's
//! timestamp, ends when `total == the contiguous bytes from 0`, or at
//! `start + REASSEMBLY_TIMEOUT` (smoltcp frees it at the first poll past
//! that, `remove_expired`). A fragment smoltcp would refuse (bad header or
//! checksum, a non-unicast source, a total length that changes) is
//! dropped here, and so is one that would make more than `MAX_RANGES`
//! separate ranges (smoltcp's assembler keeps 4 and silently ignores a
//! range past that, which would leave its slot incomplete while ours
//! completed). Go's reassembler has no such per-source limit (deny side).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use smoltcp::time::{Duration, Instant};

/// smoltcp's reassembly slots (the `reassembly-buffer-count-4` feature).
pub(crate) const REASSEMBLY_SLOTS: usize = 4;
/// The reassembly timeout, set on the interface too.
pub(crate) const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(4);
/// Separate byte ranges one datagram may have (smoltcp's assembler: 4).
const MAX_RANGES: usize = 3;

/// (source, protocol, IP id).
type Key = (Ipv4Addr, u8, u16);

struct Entry {
    start: Instant,
    /// Received byte ranges of the IP payload, sorted, merged.
    ranges: Vec<(usize, usize)>,
    total: Option<usize>,
}

pub(crate) struct Reassembly {
    keys: BTreeMap<Key, Entry>,
}

/// The fields of a fragment's header smoltcp checks; None for a packet
/// smoltcp would refuse.
struct Frag {
    key: Key,
    offset: usize,
    end: usize,
    last: bool,
}

fn checksum_ok(h: &[u8]) -> bool {
    let mut sum = 0u32;
    for w in h.chunks(2) {
        let hi = w.first().copied().unwrap_or(0);
        let lo = w.get(1).copied().unwrap_or(0);
        sum = sum.saturating_add(u32::from(u16::from_be_bytes([hi, lo])));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff).saturating_add(sum >> 16);
    }
    sum == 0xffff
}

/// None: not a fragment. Some(None): a fragment smoltcp would refuse.
fn parse(p: &[u8]) -> Option<Option<Frag>> {
    let word = u16::from_be_bytes([*p.get(6)?, *p.get(7)?]);
    let more = word & 0x2000 != 0;
    let offset = usize::from(word & 0x1fff).saturating_mul(8);
    if !more && offset == 0 {
        return None;
    }
    let ihl = usize::from(p.first()? & 0x0f).saturating_mul(4);
    let total_len = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
    // smoltcp's check_len and Repr::parse.
    if ihl < 20 || p.len() < ihl || ihl > total_len || p.len() < total_len {
        return Some(None);
    }
    let Some(h) = p.get(..ihl) else {
        return Some(None);
    };
    if !checksum_ok(h) {
        return Some(None);
    }
    let src = Ipv4Addr::new(*p.get(12)?, *p.get(13)?, *p.get(14)?, *p.get(15)?);
    if !src.is_unspecified() && (src.is_broadcast() || src.is_multicast()) {
        return Some(None);
    }
    let proto = *p.get(9)?;
    let id = u16::from_be_bytes([*p.get(4)?, *p.get(5)?]);
    Some(Some(Frag {
        key: (src, proto, id),
        offset,
        end: offset.saturating_add(total_len.saturating_sub(ihl)),
        last: !more,
    }))
}

/// `ranges` with `[a, b)` added (sorted, overlapping or touching merged).
fn merged(ranges: &[(usize, usize)], a: usize, b: usize) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(ranges.len().saturating_add(1));
    let mut all: Vec<(usize, usize)> = ranges.to_vec();
    if b > a {
        all.push((a, b));
    }
    all.sort_unstable();
    for (s, e) in all {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

impl Reassembly {
    pub(crate) fn new() -> Reassembly {
        Reassembly {
            keys: BTreeMap::new(),
        }
    }

    /// Whether the inbound packet may reach smoltcp (always, when it isn't
    /// a fragment). `now` is the timestamp the poll gives smoltcp.
    pub(crate) fn admit(&mut self, p: &[u8], now: Instant) -> bool {
        let f = match parse(p) {
            None => return true,
            Some(None) => return false,
            Some(Some(f)) => f,
        };
        // smoltcp frees a slot once `start + timeout < now`.
        let t = i64::try_from(REASSEMBLY_TIMEOUT.total_micros()).unwrap_or(i64::MAX);
        let now_us = now.total_micros();
        self.keys
            .retain(|_, e| e.start.total_micros().saturating_add(t) >= now_us);
        let known = self.keys.contains_key(&f.key);
        if !known {
            let src = f.key.0;
            if self.keys.keys().any(|k| k.0 == src) || self.keys.len() >= REASSEMBLY_SLOTS {
                return false;
            }
        }
        let (ranges, total) = match self.keys.get(&f.key) {
            Some(e) => (e.ranges.as_slice(), e.total),
            None => (&[][..], None),
        };
        if f.last && total.is_some_and(|t| t != f.end) {
            return false;
        }
        let ranges = merged(ranges, f.offset, f.end);
        if ranges.len() > MAX_RANGES {
            return false;
        }
        let total = if f.last { Some(f.end) } else { total };
        let front = match ranges.first() {
            Some(&(0, e)) => e,
            _ => 0,
        };
        if total == Some(front) {
            // smoltcp assembles it and frees the slot.
            self.keys.remove(&f.key);
        } else {
            let start = self.keys.get(&f.key).map_or(now, |e| e.start);
            self.keys.insert(
                f.key,
                Entry {
                    start,
                    ranges,
                    total,
                },
            );
        }
        true
    }
}
