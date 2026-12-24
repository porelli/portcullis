//! IP reassembly in front of smoltcp (fix rounds 2 to 4): gVisor's
//! fragment rules, a per-source limit on smoltcp's shared slots, and
//! poisoned keys wherever Rust refuses a fragment gVisor would keep.
//!
//! The rule this module keeps: **Rust never completes a datagram gVisor
//! doesn't** (pinned gvisor.dev/gvisor@v0.0.0-20250503011706-39ed1f5ac29c,
//! pkg/tcpip/network). For each key (source, protocol, IP id; the
//! destination is always the stack's own, as smoltcp's and gVisor's keys
//! hold it) one of two things holds at every moment:
//!
//! 1. *Equal.* The fragments passed to smoltcp are exactly those gVisor's
//!    reassembler took into an empty hole, and nothing gVisor holds for
//!    the key was refused here. Then smoltcp holds gVisor's bytes and
//!    completes exactly when gVisor does (both forget the key then).
//! 2. *Poisoned.* Every fragment of the key is dropped until at least
//!    `POISON_TTL` (30 s, gVisor's `ReassembleTimeout`, ipv4.go:48) after
//!    the last fragment of it that was refused. A gVisor reassembler lives
//!    at most 30 s from its first fragment (fragmentation.go
//!    `releaseReassemblersLocked`), so whatever gVisor still holds that
//!    Rust doesn't is gone before the key can be reassembled here again.
//!    Rust completes nothing for the key meanwhile.
//!
//! A key moves from 1 to 2 whenever this module refuses a fragment gVisor
//! would accept, never by dropping the fragment alone (fix round 4, G1);
//! a refused fragment of a poisoned key renews the poison (gVisor starts a
//! new reassembler with it). What each fragment gets:
//!
//! - equal, dropped alone (gVisor drops it before any reassembler state):
//!   no payload (ipv4.go:1235-1241); offset + size past
//!   `header.IPv4MaximumPayloadSize`, 65536 (ipv4.go:1255-1259,
//!   header/ipv4.go:136); a non-final fragment whose size isn't a
//!   multiple of 8 (fragmentation.go:172-175); a fragment inside a filled
//!   hole, an exact or contained duplicate (reassembler.go:106-110: the
//!   first copy wins). A malformed header (bad checksum or length, a
//!   non-unicast source) is refused by both before reassembly;
//! - poisoned where gVisor releases the reassembly (fragmentation.go:201-208
//!   after reassembler.go:76-104 `ErrFragmentOverlap` / `ErrFragmentConflict`
//!   or :157-160 beyond the end; stricter: gVisor would start afresh with
//!   a later fragment of the id);
//! - poisoned where gVisor keeps the fragment and Rust can't (stricter):
//!   an end in 65516–65536 (`MAX_PAYLOAD`: smoltcp panics answering a
//!   larger datagram, wire/ipv4.rs:594); a fourth separate data range
//!   (`MAX_RANGES`); a second incomplete datagram for the source or a
//!   fifth for the stack (below); a fragment with IP options, refused in
//!   `iface::admit` (G2) and recorded here (`refuse`); a slot that times
//!   out incomplete after Rust's 4 s while gVisor keeps it 30 s: its key
//!   becomes a tombstone until 30 s after the slot's end.
//!
//! Fragments `iface::admit` drops whatever they hold (TCP, IGMP / ICMPv6,
//! another destination) never reach smoltcp at all, so their keys can't
//! complete here either.
//!
//! **Per source (round 2, R1).** smoltcp has `REASSEMBLY_SLOTS` slots for
//! the whole stack (`reassembly-buffer-count-4`), so one peer's
//! never-completed first fragments, each with a new IP id, would hold
//! every slot for the timeout. A fragment that would start a second
//! incomplete datagram for its source, or one more than the slots, poisons
//! its key. An active key ends when its datagram completes, or at `start +
//! REASSEMBLY_TIMEOUT`, as smoltcp frees its slot (`remove_expired`: the
//! first poll past `expires_at`); a poisoned active key holds its source's
//! one slot for that long too (smoltcp still holds its bytes).
//!
//! **Bounded poison.** Poisoned keys without a slot are tombstones:
//! `TOMBS_PER_SOURCE` per source and `TOMBS_TOTAL` in all (with the blocked
//! sources). A key that can't get a tombstone blocks its whole source
//! instead (every fragment from it dropped, renewed by each), and when the
//! table is full, every fragment from anyone (renewed the same way): both
//! deny side. Worst case about 260 small entries per stack.
//!
//! What this can't follow: gVisor evicts reassemblies by memory across
//! all peers (fragmentation.go:217-225, `HighFragThreshold` 4 MiB down to
//! 3 MiB), which depends on other peers' traffic; the equality above is
//! for deterministic single-peer sequences.
//!
//! smoltcp's assembler keeps `ASSEMBLER_MAX_SEGMENT_COUNT` (4) separate
//! data ranges and silently ignores one past that, which would leave its
//! slot incomplete while ours completed; `MAX_RANGES` is one below it on
//! purpose.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use smoltcp::time::{Duration, Instant};

/// smoltcp's reassembly slots (the `reassembly-buffer-count-4` feature).
pub(crate) const REASSEMBLY_SLOTS: usize = 4;
/// The reassembly timeout, set on the interface too.
pub(crate) const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(4);
/// How long a poisoned key stays poisoned after its last refused fragment
/// (gVisor's `ReassembleTimeout`, ipv4.go:48), in µs.
const POISON_TTL_US: i64 = 30_000_000;
/// Tombstones one source may hold.
pub(crate) const TOMBS_PER_SOURCE: usize = 16;
/// Tombstones plus blocked sources, in all.
pub(crate) const TOMBS_TOTAL: usize = 256;
/// Separate data ranges one datagram may have: one below smoltcp's
/// assembler (`ASSEMBLER_MAX_SEGMENT_COUNT` = 4), deliberately.
const MAX_RANGES: usize = 3;
/// gVisor's `header.IPv4MaximumPayloadSize` (header/ipv4.go:136).
const GVISOR_MAX_PAYLOAD: usize = 65536;
/// The largest reassembled payload: 65535 − 20, the most an IPv4 packet
/// can carry; fixed, whatever the fragments' IHL, because smoltcp emits
/// every answer with a 20-byte header (wire/ipv4.rs:590). gVisor's limit
/// is `header.IPv4MaximumPayloadSize` (65536 in the pinned version,
/// header/ipv4.go:136, checked by ipv4.go:1255), not the bound used
/// here: a reassembled payload past 65515 makes smoltcp panic building its answer
/// (wire/ipv4.rs:594 `header_len as u16 + payload_len as u16` overflows:
/// the ICMP error of a UDP datagram to a closed port, an echo reply),
/// with `overflow-checks` on in release too. So a fragment ending in
/// 65516–65536 poisons its key here (stricter than Go, which keeps it,
/// answers the UDP case and panics itself on the echo one, icmp.go:451).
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

/// A key smoltcp holds a slot for.
struct Entry {
    /// µs on the poll clock.
    start: i64,
    holes: Vec<Hole>,
    /// Poisoned until (µs): nothing more reaches smoltcp for the key.
    poisoned: Option<i64>,
}

pub(crate) struct Reassembly {
    /// Active keys (smoltcp's slots).
    keys: BTreeMap<Key, Entry>,
    /// Poisoned keys without a slot, until (µs).
    tombs: BTreeMap<Key, i64>,
    /// Sources whose tombstones were full, until (µs).
    blocked: BTreeMap<Ipv4Addr, i64>,
    /// The table was full: every fragment is dropped until (µs).
    all_blocked: Option<i64>,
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
            tombs: BTreeMap::new(),
            blocked: BTreeMap::new(),
            all_blocked: None,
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
        let now = now.total_micros();
        self.expire(now);
        let end = f.first.saturating_add(f.size);
        // Dropped alone, as gVisor drops them before any reassembler
        // state: ipv4.go:1235-1241, :1255-1259, fragmentation.go:172-175.
        if f.size == 0 || end > GVISOR_MAX_PAYLOAD || (f.more && f.size % BLOCK != 0) {
            return false;
        }
        if self.poisoned(f.key, now) {
            return false;
        }
        // gVisor keeps it; smoltcp would panic answering the datagram.
        if end > MAX_PAYLOAD {
            self.poison(f.key, now);
            return false;
        }
        if !self.keys.contains_key(&f.key) {
            let src = f.key.0;
            if self.keys.keys().any(|k| k.0 == src) || self.keys.len() >= REASSEMBLY_SLOTS {
                self.poison(f.key, now);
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
                    poisoned: None,
                },
            );
        }
        let Some(e) = self.keys.get_mut(&f.key) else {
            return false;
        };
        let last = end.saturating_sub(1);
        match process(&e.holes, f.first, last, f.more) {
            Step::Duplicate => false,
            Step::Release => {
                self.poison(f.key, now);
                false
            }
            Step::Fill(holes, done) => {
                if ranges(&holes) > MAX_RANGES {
                    self.poison(f.key, now);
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

    /// A fragment refused before this module (`iface::admit`: IP options)
    /// that gVisor would have reassembled: its key is poisoned. Anything
    /// that isn't a well-formed fragment is ignored.
    pub(crate) fn refuse(&mut self, p: &[u8], now: Instant) {
        if let Some(Some(f)) = parse(p) {
            let now = now.total_micros();
            self.expire(now);
            self.poison(f.key, now);
        }
    }

    /// Whether the key is poisoned (a tombstone, a poisoned slot, its source
    /// or everything blocked); if so the refusal renews it.
    fn poisoned(&mut self, key: Key, now: i64) -> bool {
        let until = now.saturating_add(POISON_TTL_US);
        let renew = |u: &mut i64| *u = (*u).max(until);
        if let Some(u) = self.all_blocked.as_mut() {
            renew(u);
            return true;
        }
        if let Some(u) = self.blocked.get_mut(&key.0) {
            renew(u);
            return true;
        }
        if let Some(u) = self.tombs.get_mut(&key) {
            renew(u);
            return true;
        }
        if let Some(u) = self.keys.get_mut(&key).and_then(|e| e.poisoned.as_mut()) {
            renew(u);
            return true;
        }
        false
    }

    /// Poisons the key for `POISON_TTL` from now (a slot it holds keeps
    /// its bytes in smoltcp, never completed, until the slot expires).
    fn poison(&mut self, key: Key, now: i64) {
        let until = now.saturating_add(POISON_TTL_US);
        if let Some(e) = self.keys.get_mut(&key) {
            e.poisoned = Some(e.poisoned.map_or(until, |u| u.max(until)));
            return;
        }
        self.tomb(key, until);
    }

    /// Records a poisoned key without a slot: a tombstone, else its source
    /// blocked, else everything blocked (never forgotten early).
    fn tomb(&mut self, key: Key, until: i64) {
        let renew = |u: &mut i64| *u = (*u).max(until);
        if let Some(u) = self.all_blocked.as_mut() {
            renew(u);
            return;
        }
        if let Some(u) = self.blocked.get_mut(&key.0) {
            renew(u);
            return;
        }
        if let Some(u) = self.tombs.get_mut(&key) {
            renew(u);
            return;
        }
        let total = self.tombs.len().saturating_add(self.blocked.len());
        if total >= TOMBS_TOTAL {
            self.all_blocked = Some(until);
            return;
        }
        let own = self.tombs.keys().filter(|k| k.0 == key.0).count();
        if own >= TOMBS_PER_SOURCE {
            self.blocked.insert(key.0, until);
        } else {
            self.tombs.insert(key, until);
        }
    }

    /// Forgets what has expired: tombstones and blocks past their time,
    /// and smoltcp's slots once `start + timeout < now` (as it frees
    /// them); a slot that ends incomplete leaves a tombstone until 30 s
    /// after its end (gVisor keeps its reassembly 30 s), or longer when
    /// it was poisoned later than that.
    fn expire(&mut self, now: i64) {
        if self.all_blocked.is_some_and(|u| u < now) {
            self.all_blocked = None;
        }
        self.blocked.retain(|_, u| *u >= now);
        self.tombs.retain(|_, u| *u >= now);
        let t = i64::try_from(REASSEMBLY_TIMEOUT.total_micros()).unwrap_or(i64::MAX);
        let gone: Vec<(Key, i64)> = self
            .keys
            .iter()
            .filter(|(_, e)| e.start.saturating_add(t) < now)
            .map(|(k, e)| {
                let after = e.start.saturating_add(t).saturating_add(POISON_TTL_US);
                (*k, e.poisoned.map_or(after, |u| u.max(after)))
            })
            .collect();
        for (k, until) in gone {
            self.keys.remove(&k);
            if until >= now {
                self.tomb(k, until);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::cast_possible_truncation
    )]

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

    /// A UDP fragment from 10.213.0.<s> (`len` payload bytes at `off`).
    fn frag(s: u8, id: u16, off: usize, len: usize, more: bool) -> Vec<u8> {
        let mut b = vec![0u8; 20 + len];
        b[0] = 0x45;
        let total = u16::try_from(b.len()).unwrap();
        b[2..4].copy_from_slice(&total.to_be_bytes());
        b[4..6].copy_from_slice(&id.to_be_bytes());
        let word = u16::try_from(off / 8).unwrap() | if more { 0x2000 } else { 0 };
        b[6..8].copy_from_slice(&word.to_be_bytes());
        b[8] = 64;
        b[9] = 17;
        b[12..16].copy_from_slice(&[10, 213, 0, s]);
        b[16..20].copy_from_slice(&[10, 213, 0, 1]);
        let mut sum = 0u32;
        for w in b[..20].chunks(2) {
            sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let c = !u16::try_from(sum).unwrap();
        b[10..12].copy_from_slice(&c.to_be_bytes());
        b
    }

    fn at(s: f64) -> Instant {
        Instant::from_micros((s * 1e6) as i64)
    }

    /// `n` keys of source `s` refused (as `iface::admit` refuses IP
    /// options): `n` tombstones while there is room.
    fn refuse_keys(r: &mut Reassembly, s: u8, from: u16, n: u16, t: f64) {
        for id in from..from + n {
            r.refuse(&frag(s, id, 0, 16, true), at(t));
        }
    }

    // G1: a poisoned key stays poisoned 30 s after its last refused
    // fragment, each refusal renewing it.
    #[test]
    fn poison_lasts_30s_and_renews() {
        let mut r = Reassembly::new();
        assert!(r.admit(&frag(5, 1, 0, 1000, true), at(0.0)));
        // Overlap: released by gVisor, poisoned here.
        assert!(!r.admit(&frag(5, 1, 992, 16, false), at(0.1)));
        assert!(!r.admit(&frag(5, 1, 1000, 16, false), at(29.0)));
        // Renewed at 29 s: still poisoned at 58.9 s (and renewed again).
        assert!(!r.admit(&frag(5, 1, 0, 8, true), at(58.9)));
        assert!(r.admit(&frag(5, 1, 0, 8, true), at(89.0)), "30 s quiet");
    }

    // G1(d): a slot that times out incomplete leaves a 30 s tombstone
    // (counted from the slot's end); other keys of the source go on.
    #[test]
    fn expired_slot_becomes_tombstone() {
        let mut r = Reassembly::new();
        assert!(r.admit(&frag(5, 1, 0, 1000, true), at(0.0)));
        assert!(!r.admit(&frag(5, 1, 8, 1000, true), at(4.5)));
        assert!(r.admit(&frag(5, 2, 0, 1000, true), at(4.6)), "a new key");
        assert!(!r.admit(&frag(5, 1, 8, 1000, true), at(20.0)));
        assert!(r.admit(&frag(5, 1, 0, 8, true), at(51.0)), "expired");
    }

    // G1(c): the tombstones are bounded per source; past them the whole
    // source is blocked (renewed by each fragment), others unaffected.
    #[test]
    fn full_source_is_blocked() {
        let mut r = Reassembly::new();
        assert!(r.admit(&frag(5, 0, 0, 16, true), at(0.0)), "the slot");
        let n = u16::try_from(TOMBS_PER_SOURCE).unwrap();
        // The per-source slot limit refuses (and poisons) the new keys.
        for id in 0x100..0x100 + n {
            assert!(!r.admit(&frag(5, id, 0, 16, true), at(0.0)));
        }
        assert_eq!(r.tombs.len(), TOMBS_PER_SOURCE);
        assert!(r.blocked.is_empty());
        // One more refusal blocks the source: its open slot is dropped too.
        assert!(!r.admit(&frag(5, 0x200, 0, 16, true), at(0.1)));
        assert!(r.blocked.contains_key(&Ipv4Addr::new(10, 213, 0, 5)));
        assert!(!r.admit(&frag(5, 0, 16, 16, true), at(0.2)));
        assert!(r.admit(&frag(6, 1, 0, 16, true), at(0.3)), "another source");
        // Each fragment renews the block: past the tombstones' 34 s.
        assert!(!r.admit(&frag(5, 0x300, 0, 16, true), at(20.0)));
        assert!(!r.admit(&frag(5, 0x301, 0, 16, true), at(49.9)));
        assert!(
            r.admit(&frag(5, 0x302, 0, 16, true), at(80.0)),
            "30 s quiet"
        );
        assert!(r.tombs.len() + r.blocked.len() <= TOMBS_TOTAL);
    }

    // The table is bounded in all: when it is full, every fragment from
    // anyone is dropped until 30 s after the last one.
    #[test]
    fn full_table_blocks_everyone() {
        let mut r = Reassembly::new();
        let n = u16::try_from(TOMBS_PER_SOURCE).unwrap();
        let sources = u8::try_from(TOMBS_TOTAL / TOMBS_PER_SOURCE).unwrap();
        for s in 0..sources {
            refuse_keys(&mut r, 10 + s, 0x100, n, 0.0);
        }
        assert_eq!(r.tombs.len(), TOMBS_TOTAL);
        assert!(r.all_blocked.is_none());
        r.refuse(&frag(10, 0x400, 0, 16, true), at(1.0));
        assert!(r.all_blocked.is_some());
        assert!(!r.admit(&frag(200, 1, 0, 16, true), at(2.0)), "anyone");
        assert!(r.tombs.len() + r.blocked.len() <= TOMBS_TOTAL);
        assert!(r.admit(&frag(200, 1, 0, 16, true), at(40.0)));
    }

    // G2: a refused fragment (IP options) poisons its key.
    #[test]
    fn refuse_poisons() {
        let mut r = Reassembly::new();
        r.refuse(&frag(5, 1, 0, 8, true), at(0.0));
        assert!(!r.admit(&frag(5, 1, 0, 16, true), at(1.0)));
        assert!(r.admit(&frag(5, 2, 0, 16, true), at(1.0)));
    }
}
