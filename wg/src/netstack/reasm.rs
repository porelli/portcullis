//! IP reassembly in front of smoltcp (fix rounds 2 and 3): gVisor's
//! fragment rules, and a per-source limit on smoltcp's shared slots.
//!
//! **Validity (round 3, F1).** smoltcp reassembles anything that fills the
//! datagram, overlapping fragments included (a later copy overwrites an
//! earlier one); gVisor refuses or ignores them. So every fragment first
//! goes through a port of gVisor's reassembler (holes, fragmentation.go /
//! reassembler.go in gvisor.dev/gvisor@v0.0.0-20250503011706-39ed1f5ac29c,
//! pkg/tcpip/network), and only a fragment gVisor would take into an empty
//! hole reaches smoltcp. Then the bytes smoltcp holds are exactly gVisor's,
//! and smoltcp completes a datagram exactly when gVisor would:
//!
//! - ipv4.go:1235-1241 a fragment without payload, and ipv4.go:1255-1259
//!   one past `header.IPv4MaximumPayloadSize` (offset + size > 65536 in
//!   this gVisor, header/ipv4.go:136): dropped, the reassembly untouched;
//!   here the bound is 65515 (`MAX_PAYLOAD`: smoltcp panics answering a
//!   larger reassembled datagram), stricter;
//! - fragmentation.go:172-175 a non-final fragment whose size isn't a
//!   multiple of 8: dropped before any reassembler, untouched;
//! - reassembler.go:76-104 a fragment that only partly fits a hole
//!   (`ErrFragmentOverlap`), a last fragment that conflicts with the
//!   known end or a hole that isn't the final one (`ErrFragmentConflict`),
//!   or one beyond the end (:157-160): fragmentation.go:201-208 releases
//!   the whole reassembly. smoltcp still holds the earlier fragments, so
//!   here the key is *poisoned* instead: it and every later fragment of
//!   it are dropped until the key expires, and smoltcp never completes it
//!   (gVisor would start a new reassembly for a later fragment of the
//!   same id: Rust reassembles fewer, never more);
//! - reassembler.go:106-110 a fragment inside a filled hole (an exact or a
//!   contained duplicate): ignored, the first copy wins; dropped here.
//!
//! **Per source (round 2, R1).** smoltcp has `REASSEMBLY_SLOTS` slots for
//! the whole stack (`reassembly-buffer-count-4`), so one peer's
//! never-completed first fragments, each with a new IP id, would hold
//! every slot for the timeout. A fragment that would start a second
//! incomplete datagram for its source (key: source, protocol, IP id; the
//! destination is always the stack's own), or one more than the slots, is
//! dropped. A key ends when its datagram completes, or at `start +
//! REASSEMBLY_TIMEOUT`, as smoltcp frees its slot (`remove_expired`: the
//! first poll past `expires_at`); a poisoned key holds its source's one
//! slot for that long too. Go has no per-source limit (deny side).
//!
//! A fragment smoltcp would refuse (iface/interface/ipv4.rs: bad header
//! or checksum, a non-unicast source) is dropped here before anything is
//! recorded. smoltcp's assembler keeps `ASSEMBLER_MAX_SEGMENT_COUNT` (4)
//! separate data ranges and silently ignores one past that, which would
//! leave its slot incomplete while ours completed; `MAX_RANGES` is one
//! below it on purpose, so a fragment that would make a fourth separate
//! range is dropped (deny side, the reassembly untouched).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use smoltcp::time::{Duration, Instant};

/// smoltcp's reassembly slots (the `reassembly-buffer-count-4` feature).
pub(crate) const REASSEMBLY_SLOTS: usize = 4;
/// The reassembly timeout, set on the interface too.
pub(crate) const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(4);
/// Separate data ranges one datagram may have: one below smoltcp's
/// assembler (`ASSEMBLER_MAX_SEGMENT_COUNT` = 4), deliberately.
const MAX_RANGES: usize = 3;
/// The largest reassembled payload: 65535 − 20, the most an IPv4 packet
/// can carry; fixed, whatever the fragments' IHL, because smoltcp emits
/// every answer with a 20-byte header (wire/ipv4.rs:590). gVisor's limit
/// is `header.IPv4MaximumPayloadSize` (65536 in the pinned version,
/// header/ipv4.go:136, checked by ipv4.go:1255), not the bound used
/// here: a reassembled payload past 65515 makes smoltcp panic building its answer
/// (wire/ipv4.rs:594 `header_len as u16 + payload_len as u16` overflows:
/// the ICMP error of a UDP datagram to a closed port, an echo reply),
/// with `overflow-checks` on in release too. So 65516–65536 is dropped
/// here (stricter than Go, which answers the UDP case and panics itself
/// on the echo one, icmp.go:451).
const MAX_PAYLOAD: usize = 65515;
/// gVisor's fragment block size (fragmentation.go `blockSize` = 8 for IPv4).
const BLOCK: usize = 8;

/// (source, protocol, IP id).
type Key = (Ipv4Addr, u8, u16);

/// A gVisor hole: an inclusive byte range of the IP payload.
#[derive(Clone, Copy)]
struct Hole {
    first: usize,
    last: usize,
    filled: bool,
    last_hole: bool,
}

struct Entry {
    start: Instant,
    holes: Vec<Hole>,
    poisoned: bool,
}

pub(crate) struct Reassembly {
    keys: BTreeMap<Key, Entry>,
}

/// The fields of a fragment's header smoltcp checks.
struct Frag {
    key: Key,
    first: usize,
    size: usize,
    more: bool,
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
    let first = usize::from(word & 0x1fff).saturating_mul(8);
    if !more && first == 0 {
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
        first,
        size: total_len.saturating_sub(ihl),
        more,
    }))
}

/// What gVisor's reassembler does with a fragment.
enum Step {
    /// Taken into an empty hole: the new holes, and whether it completes.
    Fill(Vec<Hole>, bool),
    /// Inside a filled hole: ignored.
    Duplicate,
    /// `ErrFragmentOverlap` / `ErrFragmentConflict`: the reassembly goes.
    Release,
}

/// reassembler.go `process` (:64-178) on `holes`, for [first, last].
fn process(holes: &[Hole], first: usize, last: usize, more: bool) -> Step {
    let mut out = holes.to_vec();
    let mut found = false;
    for i in 0..holes.len() {
        let Some(&h) = holes.get(i) else {
            break;
        };
        if last < h.first || h.last < first {
            continue;
        }
        if first < h.first || h.last < last {
            return Step::Release;
        }
        if !more && (!h.last_hole || (h.filled && h.last != last)) {
            return Step::Release;
        }
        found = true;
        if h.filled {
            continue;
        }
        let mut last_hole = h.last_hole;
        if first > h.first {
            out.push(Hole {
                first: h.first,
                last: first.saturating_sub(1),
                filled: false,
                last_hole: false,
            });
        }
        if last < h.last && more {
            out.push(Hole {
                first: last.saturating_add(1),
                last: h.last,
                filled: false,
                last_hole: h.last_hole,
            });
            last_hole = false;
        }
        if let Some(slot) = out.get_mut(i) {
            *slot = Hole {
                first,
                last,
                filled: true,
                last_hole,
            };
        }
        let done = out.iter().all(|h| h.filled);
        return Step::Fill(out, done);
    }
    if found {
        Step::Duplicate
    } else {
        Step::Release
    }
}

/// Separate data ranges smoltcp's assembler would hold for `holes`.
fn ranges(holes: &[Hole]) -> usize {
    let mut filled: Vec<(usize, usize)> = holes
        .iter()
        .filter(|h| h.filled)
        .map(|h| (h.first, h.last))
        .collect();
    filled.sort_unstable();
    let mut n = 0usize;
    let mut end: Option<usize> = None;
    for (a, b) in filled {
        if end.is_none_or(|e| a > e.saturating_add(1)) {
            n = n.saturating_add(1);
        }
        end = Some(b);
    }
    n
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
        // ipv4.go:1235-1259 and fragmentation.go:172-175: dropped alone.
        if f.size == 0
            || f.first.saturating_add(f.size) > MAX_PAYLOAD
            || (f.more && f.size % BLOCK != 0)
        {
            return false;
        }
        // smoltcp frees a slot once `start + timeout < now`.
        let t = i64::try_from(REASSEMBLY_TIMEOUT.total_micros()).unwrap_or(i64::MAX);
        let now_us = now.total_micros();
        self.keys
            .retain(|_, e| e.start.total_micros().saturating_add(t) >= now_us);
        if !self.keys.contains_key(&f.key) {
            let src = f.key.0;
            if self.keys.keys().any(|k| k.0 == src) || self.keys.len() >= REASSEMBLY_SLOTS {
                return false;
            }
            self.keys.insert(
                f.key,
                Entry {
                    start: now,
                    holes: vec![Hole {
                        first: 0,
                        last: usize::from(u16::MAX),
                        filled: false,
                        last_hole: true,
                    }],
                    poisoned: false,
                },
            );
        }
        let Some(e) = self.keys.get_mut(&f.key) else {
            return false;
        };
        if e.poisoned {
            return false;
        }
        let last = f.first.saturating_add(f.size).saturating_sub(1);
        match process(&e.holes, f.first, last, f.more) {
            Step::Duplicate => false,
            Step::Release => {
                e.poisoned = true;
                false
            }
            Step::Fill(holes, done) => {
                if ranges(&holes) > MAX_RANGES {
                    return false;
                }
                if done {
                    // smoltcp assembles it and frees the slot.
                    self.keys.remove(&f.key);
                } else {
                    e.holes = holes;
                }
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

    use super::*;

    fn hole() -> Vec<Hole> {
        vec![Hole {
            first: 0,
            last: 65535,
            filled: false,
            last_hole: true,
        }]
    }

    fn fill(h: &[Hole], first: usize, last: usize, more: bool) -> (Vec<Hole>, bool) {
        match process(h, first, last, more) {
            Step::Fill(h, d) => (h, d),
            Step::Duplicate => panic!("duplicate"),
            Step::Release => panic!("release"),
        }
    }

    // gVisor's reassembler_test.go shapes: in order, reversed, duplicate,
    // overlap, conflicting ends, beyond the end.
    #[test]
    fn holes_follow_gvisor() {
        let (h, d) = fill(&hole(), 0, 999, true);
        assert!(!d);
        let (_, d) = fill(&h, 1000, 1407, false);
        assert!(d, "in order completes");

        let (h, _) = fill(&hole(), 1000, 1407, false);
        let (_, d) = fill(&h, 0, 999, true);
        assert!(d, "reversed completes");

        let (h, _) = fill(&hole(), 0, 999, true);
        assert!(matches!(process(&h, 0, 999, true), Step::Duplicate));
        assert!(matches!(process(&h, 8, 503, true), Step::Duplicate));
        assert!(matches!(process(&h, 992, 1407, false), Step::Release));

        let (h, _) = fill(&hole(), 1000, 1407, false);
        assert!(matches!(process(&h, 1000, 1199, false), Step::Release));
        assert!(matches!(process(&h, 1408, 1415, true), Step::Release));
        // A last fragment inside a hole that isn't the final one.
        let (h, _) = fill(&hole(), 1000, 1407, false);
        assert!(matches!(process(&h, 0, 503, false), Step::Release));
    }

    #[test]
    fn ranges_counts_separate_data() {
        let (h, _) = fill(&hole(), 0, 7, true);
        let (h, _) = fill(&h, 16, 23, true);
        let (h, _) = fill(&h, 8, 15, true);
        assert_eq!(ranges(&h), 1);
        let (h, _) = fill(&h, 40, 47, true);
        assert_eq!(ranges(&h), 2);
    }
}
