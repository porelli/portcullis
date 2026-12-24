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
//! **Bounded poison, per peer (G5).** The source here is the peer: the
//! device delivers a decrypted packet only when its source is the
//! sending peer's one allowed `/32` (`routing::route_inbound`,
//! receive.go:466-499), and no two peers share an address
//! (`peers::validate`), so a peer can't vary its source. Poisoned keys
//! without a slot are tombstones: `TOMBS_PER_SOURCE` per source and
//! `TOMBS_TOTAL` in all. A key that can't get a tombstone (its source's
//! are full, or the table is) blocks its own source instead: the
//! source's tombstones fold into the block (its deadline the latest of
//! them), so a flooding peer holds at most `TOMBS_PER_SOURCE` tombstones
//! and then one block, never the table. A blocked source has every
//! fragment of a *new* key dropped, each renewing its block; its open,
//! unpoisoned slot goes on (smoltcp and gVisor hold the same fragments
//! for it). Nothing blocks everyone: a full table only means the next
//! source to need a tombstone is blocked itself, and only that source's
//! own refused fragments renew anything. Blocks are exact for
//! `BLOCKED_SOURCES` misbehaving sources (four times the link role's
//! peer limit); past that a
//! block lands in one of `BLOCK_BUCKETS` buckets by a per-stack keyed hash
//! of the source (a never-full fallback: an innocent source sharing the
//! bucket is refused new keys too, deny side; a peer can't choose its
//! source, nor learn the key). Worst case 256 tombstones, 1024 blocks and
//! 8 KiB of buckets per stack, under 48 KiB.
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
use std::hash::{BuildHasher, RandomState};
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;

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
/// Tombstones in all.
pub(crate) const TOMBS_TOTAL: usize = 256;
/// Blocked sources kept exactly (the link role has at most
/// `linkdoc::MAX_PEERS`, 250).
pub(crate) const BLOCKED_SOURCES: usize = 1024;
/// Hashed blocks past `BLOCKED_SOURCES`.
const BLOCK_BUCKETS: usize = 1024;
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
    /// Sources refused a tombstone, until (µs): new keys dropped.
    blocked: BTreeMap<Ipv4Addr, i64>,
    /// Blocks past `BLOCKED_SOURCES`, until (µs), by `bucket` (empty until
    /// first needed).
    buckets: Vec<i64>,
    /// The per-stack key of `bucket`.
    hasher: RandomState,
}

/// Every key of `src`, in `Key` order.
fn of_source(src: Ipv4Addr) -> RangeInclusive<Key> {
    (src, 0, 0)..=(src, u8::MAX, u16::MAX)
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
            buckets: Vec::new(),
            hasher: RandomState::new(),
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

    /// What the fuzz harness checks against the bounds above (test-only):
    /// (slots, the most slots one source holds, tombstones, the most
    /// tombstones one source holds, exact blocks, buckets).
    #[cfg(feature = "test-hooks")]
    pub(crate) fn counts(&self) -> [usize; 6] {
        let most = |srcs: Vec<Ipv4Addr>| {
            let mut n: BTreeMap<Ipv4Addr, usize> = BTreeMap::new();
            for s in srcs {
                let c = n.entry(s).or_insert(0);
                *c = c.saturating_add(1);
            }
            n.into_values().max().unwrap_or(0)
        };
        [
            self.keys.len(),
            most(self.keys.keys().map(|k| k.0).collect()),
            self.tombs.len(),
            most(self.tombs.keys().map(|k| k.0).collect()),
            self.blocked.len(),
            self.buckets.len(),
        ]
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

    /// Whether the key is poisoned (a poisoned slot, a tombstone, or a new
    /// key of a blocked source); if so the refusal renews it. An open slot
    /// that isn't poisoned goes on even when its source is blocked (G5):
    /// smoltcp and gVisor hold the same fragments for it.
    fn poisoned(&mut self, key: Key, now: i64) -> bool {
        let until = now.saturating_add(POISON_TTL_US);
        let renew = |u: &mut i64| *u = (*u).max(until);
        if let Some(e) = self.keys.get_mut(&key) {
            return match e.poisoned.as_mut() {
                Some(u) => {
                    renew(u);
                    true
                }
                None => false,
            };
        }
        if let Some(u) = self.block_of(key.0, now) {
            renew(u);
            return true;
        }
        if let Some(u) = self.tombs.get_mut(&key) {
            renew(u);
            return true;
        }
        false
    }

    /// The source's live block (exact, else its bucket), if any.
    fn block_of(&mut self, src: Ipv4Addr, now: i64) -> Option<&mut i64> {
        if self.blocked.contains_key(&src) {
            return self.blocked.get_mut(&src);
        }
        if self.buckets.is_empty() {
            return None;
        }
        let b = self.bucket(src);
        self.buckets.get_mut(b).filter(|u| **u >= now)
    }

    /// The source's bucket: a keyed hash, so a peer can't aim at another.
    fn bucket(&self, src: Ipv4Addr) -> usize {
        let h = self.hasher.hash_one(src);
        let n = u64::try_from(BLOCK_BUCKETS).unwrap_or(1);
        usize::try_from(h.checked_rem(n).unwrap_or(0)).unwrap_or(0)
    }

    /// Poisons the key for `POISON_TTL` from now (a slot it holds keeps
    /// its bytes in smoltcp, never completed, until the slot expires).
    fn poison(&mut self, key: Key, now: i64) {
        let until = now.saturating_add(POISON_TTL_US);
        if let Some(e) = self.keys.get_mut(&key) {
            e.poisoned = Some(e.poisoned.map_or(until, |u| u.max(until)));
            return;
        }
        self.tomb(key, until, now);
    }

    /// Records a poisoned key without a slot: a tombstone, else its own
    /// source blocked (never forgotten early, never anyone else's).
    fn tomb(&mut self, key: Key, until: i64, now: i64) {
        let renew = |u: &mut i64| *u = (*u).max(until);
        if let Some(u) = self.tombs.get_mut(&key) {
            renew(u);
            return;
        }
        if let Some(u) = self.block_of(key.0, now) {
            renew(u);
            return;
        }
        let own = self.tombs.range(of_source(key.0)).count();
        if own >= TOMBS_PER_SOURCE || self.tombs.len() >= TOMBS_TOTAL {
            self.block(key.0, until);
        } else {
            self.tombs.insert(key, until);
        }
    }

    /// Blocks the source until at least `until`, its tombstones folded in
    /// (the block lasts as long as the longest of them): exact while
    /// `BLOCKED_SOURCES` allow, else in its bucket.
    fn block(&mut self, src: Ipv4Addr, until: i64) {
        let own: Vec<Key> = self.tombs.range(of_source(src)).map(|(k, _)| *k).collect();
        let mut until = until;
        for k in own {
            if let Some(u) = self.tombs.remove(&k) {
                until = until.max(u);
            }
        }
        if let Some(u) = self.blocked.get_mut(&src) {
            *u = (*u).max(until);
            return;
        }
        if self.blocked.len() < BLOCKED_SOURCES {
            self.blocked.insert(src, until);
            return;
        }
        if self.buckets.is_empty() {
            self.buckets = vec![i64::MIN; BLOCK_BUCKETS];
        }
        let b = self.bucket(src);
        if let Some(u) = self.buckets.get_mut(b) {
            *u = (*u).max(until);
        }
    }

    /// Forgets what has expired: tombstones and blocks past their time,
    /// and smoltcp's slots once `start + timeout < now` (as it frees
    /// them); a slot that ends incomplete leaves a tombstone until 30 s
    /// after its end (gVisor keeps its reassembly 30 s), or longer when
    /// it was poisoned later than that.
    fn expire(&mut self, now: i64) {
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
                self.tomb(k, until, now);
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
        // One more refusal blocks the source, its tombstones folded into
        // the block (G5); its open, equal slot goes on.
        assert!(!r.admit(&frag(5, 0x200, 0, 16, true), at(0.1)));
        assert!(r.blocked.contains_key(&Ipv4Addr::new(10, 213, 0, 5)));
        assert!(r.tombs.is_empty(), "folded into the block");
        assert!(r.admit(&frag(5, 0, 16, 16, true), at(0.2)), "open slot");
        assert!(!r.admit(&frag(5, 0x100, 0, 16, true), at(0.2)), "new key");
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

    // G5: one peer flooding refused keys holds at most TOMBS_PER_SOURCE
    // tombstones, then one block; it never fills the table, and another
    // peer's fragmented datagrams and poisoned keys are kept as before.
    #[test]
    fn one_peer_flood_never_fills_table() {
        let mut r = Reassembly::new();
        // Never more than its share at any moment.
        for id in 0..4000u16 {
            r.refuse(&frag(5, id, 0, 16, true), at(0.0));
            assert!(r.tombs.len() <= TOMBS_PER_SOURCE, "{id}: {}", r.tombs.len());
        }
        assert_eq!(r.blocked.len(), 1);
        // Another peer: a datagram completes, a refused key is a tombstone.
        assert!(r.admit(&frag(6, 1, 0, 16, true), at(1.0)));
        assert!(r.admit(&frag(6, 1, 16, 16, false), at(1.0)), "completes");
        r.refuse(&frag(6, 2, 0, 16, true), at(1.0));
        assert!(r.tombs.contains_key(&(Ipv4Addr::new(10, 213, 0, 6), 17, 2)));
        assert!(r.admit(&frag(6, 3, 0, 16, true), at(1.0)), "a new key");
        // The flood goes on: still only the flooder's own block grows.
        refuse_keys(&mut r, 5, 4000, 4000, 2.0);
        assert!(r.admit(&frag(6, 3, 16, 16, false), at(2.0)), "completes");
        assert_eq!(r.blocked.len(), 1);
    }

    // G5: a full table blocks only the next source that needs a
    // tombstone; other sources' fragments, tracked keys included, never
    // renew anything of it, and the table empties 30 s after its last
    // refusals (injected clock).
    #[test]
    fn full_table_blocks_only_the_new_source() {
        let mut r = Reassembly::new();
        let n = u16::try_from(TOMBS_PER_SOURCE).unwrap();
        let sources = u8::try_from(TOMBS_TOTAL / TOMBS_PER_SOURCE).unwrap();
        for s in 0..sources {
            refuse_keys(&mut r, 10 + s, 0x100, n, 0.0);
        }
        assert_eq!(r.tombs.len(), TOMBS_TOTAL);
        assert!(r.blocked.is_empty());
        // A source with an open slot keeps it while the table is full.
        assert!(r.admit(&frag(201, 1, 0, 16, true), at(0.5)));
        // A new refusal from a source without tombstones: that source alone.
        r.refuse(&frag(200, 0x400, 0, 16, true), at(1.0));
        assert!(r.blocked.contains_key(&Ipv4Addr::new(10, 213, 0, 200)));
        assert_eq!(r.tombs.len(), TOMBS_TOTAL);
        assert!(!r.admit(&frag(200, 1, 0, 16, true), at(2.0)), "itself");
        assert!(r.admit(&frag(202, 1, 0, 16, true), at(2.0)), "others");
        assert!(r.admit(&frag(201, 1, 16, 16, false), at(2.0)), "tracked");
        assert!(r.admit(&frag(202, 1, 16, 16, false), at(2.0)), "completes");
        // Everyone else's fragmented traffic for 29 s renews nothing.
        for i in 0..290u16 {
            let t = 2.0 + f64::from(i) * 0.1;
            assert!(r.admit(&frag(203, 0x500 + i, 0, 16, true), at(t)));
            assert!(r.admit(&frag(203, 0x500 + i, 16, 16, false), at(t)));
        }
        // 30 s after the last refusals (200's at 2 s): everything expired.
        assert!(r.admit(&frag(10, 0x100, 0, 16, true), at(31.0)));
        assert!(r.admit(&frag(200, 2, 0, 16, true), at(32.5)), "unblocked");
        assert!(r.tombs.is_empty() && r.blocked.is_empty());
    }

    /// A source address for each `i` (a peer each, as on the device).
    fn src_n(i: u32) -> Ipv4Addr {
        Ipv4Addr::from(0x0ad5_0000 | i)
    }

    // G5: past BLOCKED_SOURCES exact blocks a block lands in its source's
    // bucket: the source is refused new keys, a source of another bucket
    // isn't, and memory stays bounded.
    #[test]
    fn blocks_past_the_exact_table_use_buckets() {
        let mut r = Reassembly::new();
        let last = u32::try_from(BLOCKED_SOURCES).unwrap() + 1;
        for i in 1..=last {
            r.block(src_n(i), POISON_TTL_US);
        }
        assert_eq!(r.blocked.len(), BLOCKED_SOURCES);
        assert_eq!(r.buckets.len(), BLOCK_BUCKETS);
        let over = src_n(last);
        assert!(
            r.poisoned((over, 17, 1), 1_000_000),
            "the overflowed source"
        );
        let mine = r.bucket(over);
        let other = (last + 1..last + 5000)
            .map(src_n)
            .find(|s| r.bucket(*s) != mine)
            .unwrap();
        assert!(!r.poisoned((other, 17, 1), 1_000_000), "another bucket");
        // The bucket expires like a block (renewed to 31 s above).
        assert!(!r.poisoned((over, 17, 1), 62_000_000));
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
