//! The splice buffers' budget (Q2, 128 MiB; PORTING.md "Edge memory").
//! Go allocates two 32 KiB splice buffers per session for its whole life,
//! without a bound. Rust gives every session two [`SPLICE_BUFFER`] (4 KiB)
//! buffers of its own, allocated lazily by the splice, and bounds them at
//! admission: a session is admitted only with a *slot* (2 × 4 KiB), taken
//! before the dial and held until the session ends ([`Slot`], RAII). An
//! admitted session never waits, yields or is closed for memory: there is
//! nothing to lend, so nothing to take back.
//!
//! **Slots.** `N` = [`EDGE_SPLICE_BUDGET`] / [`SLOT_BYTES`] (2816). Each
//! provider has a *reserve* of `R = min(PROVIDER_RESERVE, N / (2 ×
//! RESERVE_PROVIDERS))` slots (16) of its own; the other `S = N − R ×
//! RESERVE_PROVIDERS` (2048) are *shared*. A session takes from its
//! provider's reserve first, then a shared slot.
//!
//! **Pressure and shares.** Under *pressure* (at least `S / 2` shared
//! slots taken) a shared slot goes only to a session whose provider holds
//! fewer than `Cv = max(S / PROVIDER_SHARE, 1)` (512) shared slots and
//! whose person ([`PersonKey`]: the person within the provider it was
//! admitted through) fewer than `Cp = max(S / PERSON_SHARE, 1)` (128).
//! Without pressure the shares never apply. So:
//! - without pressure no session is refused (but at the hard bound `N`,
//!   reachable only with more than [`RESERVE_PROVIDERS`] providers);
//! - a provider holding fewer than `R` sessions is always admitted (with
//!   at most `RESERVE_PROVIDERS` providers holding slots, one document's
//!   worth), however the others fill the shared slots;
//! - a provider alone reaches `R + S / 2` (1040) sessions, past Go's
//!   provider cap (1024), and a person `R + Cp` (144), past Go's user cap
//!   (128): at the default caps a refusal here needs other providers'
//!   sessions too.
//!
//! A refusal is a reject `busy` (Go's label, counted), before the dial:
//! Rust refuses what Go admits only then (deny side, PORTING.md). Each
//! decision is O(1) under one lock ([`Ledger`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::splice::SPLICE_BUFFER;

const MIB: usize = 1 << 20;

/// A session's buffers: one [`SPLICE_BUFFER`] per direction (8 KiB).
pub const SLOT_BYTES: usize = 2 * SPLICE_BUFFER;

/// The edge's session buffers: 22 MiB, 2816 slots of 8 KiB. wg's budgets
/// together (PORTING.md "Edge memory"): the people netstack 40 MiB + the
/// link netstack 48 MiB + this 22 MiB = 110 MiB of the 128 MiB limit.
pub const EDGE_SPLICE_BUDGET: usize = 22 * MIB;

/// Slots each provider has of its own (at most; fewer in a small budget).
pub const PROVIDER_RESERVE: usize = 16;

/// The providers one document can hold: the 47 edge ports (9001–9047,
/// [`crate::vpndoc::EDGE_PORT_FIRST`]) and the built-in people sessions.
pub const RESERVE_PROVIDERS: usize = 48;

/// Under pressure a provider holds fewer than 1/4 of the shared slots.
pub const PROVIDER_SHARE: usize = 4;

/// Under pressure a person within one provider holds fewer than 1/16 of
/// the shared slots.
pub const PERSON_SHARE: usize = 16;

/// How often the "session refused" line may be logged again.
const REFUSED_LOG_EVERY: Duration = Duration::from_secs(60);

/// A person within its provider: (provider, person).
pub(crate) type PersonKey = (Arc<str>, Arc<str>);

/// The key of `person` reached through `provider`.
pub(crate) fn person_key(provider: &str, person: &str) -> PersonKey {
    (Arc::from(provider), Arc::from(person))
}

/// The budget's sizes (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Caps {
    /// `N`: every slot.
    pub(crate) slots: usize,
    /// `R`: each provider's own.
    pub(crate) reserve: usize,
    /// `S`: the shared ones.
    pub(crate) shared: usize,
    /// Shared slots taken from which the shares apply (`S / 2`).
    pub(crate) pressure_at: usize,
    pub(crate) per_provider: usize,
    pub(crate) per_person: usize,
}

impl Caps {
    /// The caps for `slots` slots (0: a budget that admits nothing).
    pub(crate) fn for_slots(slots: usize) -> Caps {
        let reserve = PROVIDER_RESERVE.min(slots / (2 * RESERVE_PROVIDERS));
        let shared = slots.saturating_sub(reserve.saturating_mul(RESERVE_PROVIDERS));
        Caps {
            slots,
            reserve,
            shared,
            pressure_at: shared / 2,
            per_provider: (shared / PROVIDER_SHARE).max(1),
            per_person: (shared / PERSON_SHARE).max(1),
        }
    }
}

/// Where a session's slot came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Reserve,
    Shared,
}

/// A provider's slots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Held {
    reserve: usize,
    shared: usize,
}

/// The budget's counts: a plain value, every decision a function of it.
#[derive(Debug, Clone)]
pub(crate) struct Ledger {
    caps: Caps,
    used: usize,
    shared_used: usize,
    /// Per provider (no all-zero entries).
    provider: HashMap<Arc<str>, Held>,
    /// Shared slots per person (no zero entries).
    person: HashMap<PersonKey, usize>,
}

impl Ledger {
    pub(crate) fn new(caps: Caps) -> Ledger {
        Ledger {
            caps,
            used: 0,
            shared_used: 0,
            provider: HashMap::new(),
            person: HashMap::new(),
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn used(&self) -> usize {
        self.used
    }

    fn held(&self, v: &str) -> Held {
        self.provider.get(v).copied().unwrap_or_default()
    }

    /// At least half the shared slots taken: the shares apply.
    pub(crate) fn under_pressure(&self) -> bool {
        self.shared_used >= self.caps.pressure_at
    }

    /// A slot for a session of `k`: its provider's reserve while it has
    /// one left, else a shared slot while one is free, under pressure only
    /// within both shares. Never past `N`.
    pub(crate) fn take(&mut self, k: &PersonKey) -> Option<Kind> {
        if self.used >= self.caps.slots {
            return None;
        }
        let h = self.held(&k.0);
        let kind = if h.reserve < self.caps.reserve {
            Kind::Reserve
        } else {
            if self.shared_used >= self.caps.shared {
                return None;
            }
            let person = self.person.get(k).copied().unwrap_or(0);
            if self.under_pressure()
                && (h.shared >= self.caps.per_provider || person >= self.caps.per_person)
            {
                return None;
            }
            Kind::Shared
        };
        let e = self.provider.entry(k.0.clone()).or_default();
        match kind {
            Kind::Reserve => e.reserve = e.reserve.saturating_add(1),
            Kind::Shared => {
                e.shared = e.shared.saturating_add(1);
                let n = self.person.entry(k.clone()).or_insert(0);
                *n = n.saturating_add(1);
                self.shared_used = self.shared_used.saturating_add(1);
            }
        }
        self.used = self.used.saturating_add(1);
        Some(kind)
    }

    /// A slot of `k`'s given back.
    pub(crate) fn release(&mut self, k: &PersonKey, kind: Kind) {
        if let Some(e) = self.provider.get_mut(&k.0) {
            match kind {
                Kind::Reserve => e.reserve = e.reserve.saturating_sub(1),
                Kind::Shared => e.shared = e.shared.saturating_sub(1),
            }
            if *e == Held::default() {
                self.provider.remove(&k.0);
            }
        }
        if kind == Kind::Shared {
            if let Some(n) = self.person.get_mut(k) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.person.remove(k);
                }
            }
            self.shared_used = self.shared_used.saturating_sub(1);
        }
        self.used = self.used.saturating_sub(1);
    }

    /// The per-tenant entries (0 once every slot is back).
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn entries(&self) -> usize {
        self.provider.len().saturating_add(self.person.len())
    }
}

/// Whose slot a session takes.
#[derive(Debug, Clone)]
pub(crate) struct Tenant {
    key: PersonKey,
}

impl Tenant {
    pub(crate) fn new(person: &str, provider: &str) -> Tenant {
        Tenant {
            key: person_key(provider, person),
        }
    }
}

#[derive(Debug)]
struct Inner {
    ledger: Mutex<Ledger>,
    caps: Caps,
    logged: Mutex<Option<Instant>>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One log line at the first refusal, then at most one a minute.
    fn note_refused(&self) {
        let caps = self.caps;
        let mut last = self.logged.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if last.is_some_and(|t| now.saturating_duration_since(t) < REFUSED_LOG_EVERY) {
            return;
        }
        *last = Some(now);
        drop(last);
        eprintln!(
            "wg: edge: session buffers under pressure, a session refused busy ({} sessions of 2 x {} KiB: {} per provider reserved, {} shared; under pressure a provider's share {}, a person's {})",
            caps.slots,
            SPLICE_BUFFER >> 10,
            caps.reserve,
            caps.shared,
            caps.per_provider,
            caps.per_person
        );
    }
}

/// A session's slot (RAII: given back on drop, also when its task
/// unwinds).
#[derive(Debug)]
pub(crate) struct Slot {
    inner: Arc<Inner>,
    key: PersonKey,
    kind: Kind,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.inner.lock().release(&self.key, self.kind);
    }
}

impl Slot {
    /// Taken from its provider's own reserve.
    pub(crate) fn reserved(&self) -> bool {
        self.kind == Kind::Reserve
    }
}

/// The session buffers' budget (see the module docs).
#[derive(Debug, Clone)]
pub(crate) struct Budget {
    inner: Arc<Inner>,
}

impl Budget {
    /// `bytes` of session buffers (0 = [`EDGE_SPLICE_BUDGET`]; less than
    /// one [`SLOT_BYTES`]: a budget that admits nothing).
    pub(crate) fn new(bytes: usize) -> Budget {
        let bytes = if bytes == 0 {
            EDGE_SPLICE_BUDGET
        } else {
            bytes
        };
        let caps = Caps::for_slots(bytes / SLOT_BYTES);
        Budget {
            inner: Arc::new(Inner {
                ledger: Mutex::new(Ledger::new(caps)),
                caps,
                logged: Mutex::new(None),
            }),
        }
    }

    /// A slot for a session of `t` ([`Ledger::take`]); None: refuse it.
    pub(crate) fn admit(&self, t: &Tenant) -> Option<Slot> {
        let Some(kind) = self.inner.lock().take(&t.key) else {
            self.inner.note_refused();
            return None;
        };
        Some(Slot {
            inner: self.inner.clone(),
            key: t.key.clone(),
            kind,
        })
    }

    /// The slots taken now.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn in_use(&self) -> usize {
        self.inner.lock().used()
    }

    /// The per-tenant entries (0 once every slot is back).
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn entries(&self) -> usize {
        self.inner.lock().entries()
    }

    /// The budget's sizes.
    #[cfg(test)]
    pub(crate) fn caps(&self) -> Caps {
        self.inner.caps
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    fn key(person: &str, provider: &str) -> PersonKey {
        person_key(provider, person)
    }

    /// Takes `n` slots for `k`, each granted.
    fn take_n(l: &mut Ledger, k: &PersonKey, n: usize) {
        for i in 0..n {
            assert!(l.take(k).is_some(), "{k:?}: slot {i}");
        }
    }

    #[test]
    fn the_default_budget_and_its_shares() {
        let c = Budget::new(0).caps();
        assert_eq!(c.slots, 2816);
        assert_eq!(c.reserve, 16);
        assert_eq!(c.shared, 2048);
        assert_eq!(c.pressure_at, 1024);
        assert_eq!(c.per_provider, 512);
        assert_eq!(c.per_person, 128);
        assert_eq!(c.slots * SLOT_BYTES, EDGE_SPLICE_BUDGET);
        assert_eq!(Budget::new(1).caps().slots, 0);
        // The test budgets: 96 slots keep a reserve of 1, fewer none.
        assert_eq!(Caps::for_slots(96).reserve, 1);
        assert_eq!(Caps::for_slots(95).reserve, 0);
    }

    // Coordinator amendment (1): without pressure the shares never apply.
    // One person of one provider takes far past both shares; at the
    // defaults a provider alone is refused only past Go's own provider
    // cap (1024).
    #[test]
    fn without_pressure_the_shares_never_apply() {
        let mut l = Ledger::new(Caps::for_slots(2816));
        let a = key("alice", "hs");
        take_n(&mut l, &a, 1040);
        assert!(l.under_pressure());
        assert!(l.take(&a).is_none(), "1041: under pressure, past the share");
        assert!(l.take(&key("bob", "hs")).is_none(), "hs is past its share");
        assert!(l.take(&key("carol", "tm")).is_some(), "tm is within");
    }

    #[test]
    fn under_pressure_only_within_the_shares() {
        // 32 slots: no reserve, 32 shared, pressure at 16, a provider's
        // share 8, a person's 2.
        let mut l = Ledger::new(Caps::for_slots(32));
        take_n(&mut l, &key("alice", "hs"), 12);
        take_n(&mut l, &key("bob", "tm"), 3);
        assert!(!l.under_pressure(), "15 of 32");
        take_n(&mut l, &key("bob", "tm"), 1);
        assert!(l.under_pressure());
        assert!(l.take(&key("alice", "hs")).is_none(), "hs at 12 > 8");
        assert!(l.take(&key("dave", "hs")).is_none(), "hs, whoever");
        assert!(l.take(&key("bob", "tm")).is_none(), "bob at 4 > 2");
        take_n(&mut l, &key("carol", "tm"), 2);
        assert!(l.take(&key("carol", "tm")).is_none(), "carol at her 2");
        take_n(&mut l, &key("erin", "tm"), 2);
        assert!(l.take(&key("frank", "tm")).is_none(), "tm at its 8");
        // Back under the line, the shares stop applying.
        for _ in 0..5 {
            l.release(&key("alice", "hs"), Kind::Shared);
        }
        assert!(!l.under_pressure());
        assert!(l.take(&key("alice", "hs")).is_some());
    }

    // Security review finding 1: providers at their shares filling every
    // shared slot can't lock another provider out: a provider holding
    // fewer than R sessions is always admitted, from its reserve.
    #[test]
    fn a_provider_with_nothing_is_admitted_however_the_others_fill() {
        let mut l = Ledger::new(Caps::for_slots(2816));
        let mut people = 0;
        // Four providers fill the 2048 shared slots, each within its
        // shares (its reserve first, then 128 people x 4 = its 512): the
        // review's case of providers at their shares holding every
        // shared slot.
        for v in ["p1", "p2", "p3", "p4"] {
            take_n(&mut l, &key("r", v), 16);
            for u in 0..128 {
                take_n(&mut l, &key(&format!("u{u}"), v), 4);
                people += 1;
            }
        }
        assert_eq!(people, 512);
        assert_eq!(l.shared_used, 2048, "every shared slot taken");
        assert!(l.take(&key("x", "p1")).is_none(), "p1: reserve spent, full");
        // Every other provider of the document still gets its 16.
        for v in 5..=RESERVE_PROVIDERS {
            take_n(&mut l, &key("zed", &format!("p{v}")), 16);
            assert!(l.take(&key("zed", &format!("p{v}"))).is_none());
        }
        assert_eq!(l.used(), 2816, "N: the reserves fit exactly");
    }

    // A provider's hook may name any VPN person: hs's sessions named
    // "bob" spend hs's bob, never tm's.
    #[test]
    fn a_provider_never_spends_another_providers_person() {
        let mut l = Ledger::new(Caps::for_slots(32));
        let hs_bob = key("bob", "hs");
        take_n(&mut l, &hs_bob, 2);
        take_n(&mut l, &key("alice", "hs"), 14);
        assert!(l.under_pressure());
        let tm_bob = key("bob", "tm");
        take_n(&mut l, &tm_bob, 2);
        assert!(l.take(&tm_bob).is_none(), "tm's bob at his own share");
        assert_eq!(l.person.get(&hs_bob), Some(&2));
        assert_eq!(l.person.get(&tm_bob), Some(&2));
    }

    #[test]
    fn a_budget_without_slots_admits_nothing() {
        let b = Budget::new(1);
        assert!(b.admit(&Tenant::new("alice", "hs")).is_none());
        assert_eq!(b.in_use(), 0);
        assert_eq!(b.entries(), 0);
    }

    // A slot goes back on drop, also when its task panics.
    #[test]
    fn a_slot_goes_back_on_drop_and_unwind() {
        let b = Budget::new(4 * SLOT_BYTES);
        let t = Tenant::new("alice", "hs");
        let s = b.admit(&t).unwrap();
        assert_eq!(b.in_use(), 1);
        drop(s);
        assert_eq!(b.in_use(), 0);
        let (b2, t2) = (b.clone(), t.clone());
        let r = std::thread::spawn(move || {
            let _s = b2.admit(&t2).unwrap();
            panic!("a session task's panic");
        })
        .join();
        assert!(r.is_err());
        assert_eq!(b.in_use(), 0);
        assert_eq!(b.entries(), 0);
    }

    /// A deterministic generator (splitmix64; proptest isn't in the lock).
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    /// What the seeded runs saw (to check they reach every rule), split
    /// into small budgets and the default one (2816 slots).
    #[derive(Default, Debug)]
    struct Seen {
        past_share: usize,
        refused_share: usize,
        refused_full: usize,
        reserve_when_full: usize,
        /// Default-size runs only: steps under pressure, refusals at the
        /// provider's and at the person's share, at the hard bound N.
        default_pressure: usize,
        default_refused_provider: usize,
        default_refused_person: usize,
        default_refused_hard: usize,
        /// A reserve take refused at N (more than 48 providers, M2).
        reserve_refused_hard: usize,
    }

    /// The model: one entry per slot held, with its own counts (kept
    /// apart from the ledger's).
    #[derive(Default)]
    struct Model {
        held: Vec<(PersonKey, Kind)>,
        shared: usize,
        /// Per provider: (reserve, shared).
        provider: HashMap<String, (usize, usize)>,
        person: HashMap<(String, String), usize>,
    }

    impl Model {
        fn push(&mut self, k: PersonKey, kd: Kind) {
            let p = self.provider.entry(k.0.to_string()).or_default();
            match kd {
                Kind::Reserve => p.0 += 1,
                Kind::Shared => {
                    p.1 += 1;
                    self.shared += 1;
                    *self
                        .person
                        .entry((k.0.to_string(), k.1.to_string()))
                        .or_default() += 1;
                }
            }
            self.held.push((k, kd));
        }

        fn remove(&mut self, i: usize) -> (PersonKey, Kind) {
            let (k, kd) = self.held.swap_remove(i);
            let p = self.provider.get_mut(&*k.0).unwrap();
            match kd {
                Kind::Reserve => p.0 -= 1,
                Kind::Shared => {
                    p.1 -= 1;
                    self.shared -= 1;
                    let n = self
                        .person
                        .get_mut(&(k.0.to_string(), k.1.to_string()))
                        .unwrap();
                    *n -= 1;
                    if *n == 0 {
                        self.person.remove(&(k.0.to_string(), k.1.to_string()));
                    }
                }
            }
            if *p == (0, 0) {
                self.provider.remove(&*k.0);
            }
            (k, kd)
        }

        fn of(&self, v: &str) -> (usize, usize) {
            self.provider.get(v).copied().unwrap_or_default()
        }

        fn person_of(&self, k: &PersonKey) -> usize {
            self.person
                .get(&(k.0.to_string(), k.1.to_string()))
                .copied()
                .unwrap_or(0)
        }
    }

    /// Seeded runs of admits and session ends over many tenants. The
    /// ledger's answers are never predicted; each step checks the rules
    /// of the module docs as properties of the answer against the model:
    /// (i) never more than N slots, never more than S shared;
    /// (ii) without pressure a session is refused only at N;
    /// (iii) a refusal under pressure needs N reached, or the provider's
    /// reserve spent and the shared slots full or its provider or person
    /// at its share; a reserve slot only while the provider has one left;
    /// a shared slot under pressure only within both shares;
    /// (iv) with at most RESERVE_PROVIDERS providers holding slots, a
    /// provider holding fewer than R reserve slots is always admitted;
    /// (v) a provider holds at most R + max(S / 2, Cv) slots;
    /// (vi) everything returns to zero.
    /// Takes come in waves (mostly takes, then mostly ends) so that the
    /// default budget reaches its pressure, its shares and N.
    fn simulate(
        seed: u64,
        (slots, providers, persons): (usize, usize, usize),
        steps: usize,
        seen: &mut Seen,
    ) {
        let caps = Caps::for_slots(slots);
        let full_size = slots == 2816;
        let mut l = Ledger::new(caps);
        let mut m = Model::default();
        let mut r = Rng(seed);
        // Waves: 1.5 N steps of mostly takes (past N), 0.5 N of mostly
        // ends.
        let half = (slots / 2).max(25);
        for step in 0..steps {
            let filling = step % (4 * half) < 3 * half;
            let shared_used = m.shared;
            let pressure = shared_used >= caps.pressure_at;
            if full_size && pressure {
                seen.default_pressure += 1;
            }
            let take = if filling {
                r.below(20) < 19
            } else {
                r.below(4) == 0
            };
            if take {
                // A few providers and persons take most (to reach the
                // shares), the rest spread over every provider.
                let (v, u) = if r.below(2) == 0 {
                    (r.below(2.min(providers)), r.below(2.min(persons)))
                } else {
                    (r.below(providers), r.below(persons))
                };
                let k = key(&format!("u{u}"), &format!("v{v}"));
                let (prov_reserve, prov_shared) = m.of(&k.0);
                let person_shared = m.person_of(&k);
                // Providers holding slots, this one counted.
                let holding = m.provider.len() + usize::from(!m.provider.contains_key(&*k.0));
                let at_n = m.held.len() >= caps.slots;
                let reserve_left = prov_reserve < caps.reserve;
                let got = l.take(&k);
                let at = format!("seed {seed} step {step} {k:?}");
                match got {
                    None => {
                        if !pressure {
                            assert!(at_n, "{at}: (ii) refused without pressure below N");
                        }
                        assert!(
                            at_n || (!reserve_left
                                && (shared_used >= caps.shared
                                    || prov_shared >= caps.per_provider
                                    || person_shared >= caps.per_person)),
                            "{at}: (iii) a refusal no rule allows"
                        );
                        if holding <= RESERVE_PROVIDERS {
                            assert!(!reserve_left, "{at}: (iv) the reserve refused");
                        }
                        if reserve_left {
                            seen.reserve_refused_hard += 1;
                        }
                        if at_n || shared_used >= caps.shared {
                            seen.refused_full += 1;
                        } else {
                            seen.refused_share += 1;
                        }
                        if full_size {
                            if at_n {
                                seen.default_refused_hard += 1;
                            } else if prov_shared >= caps.per_provider {
                                seen.default_refused_provider += 1;
                            } else if person_shared >= caps.per_person {
                                seen.default_refused_person += 1;
                            }
                        }
                    }
                    Some(Kind::Reserve) => {
                        assert!(reserve_left, "{at}: (iii) a reserve slot past R");
                        if shared_used >= caps.shared && caps.shared > 0 {
                            seen.reserve_when_full += 1;
                        }
                        m.push(k.clone(), Kind::Reserve);
                    }
                    Some(Kind::Shared) => {
                        assert!(!reserve_left, "{at}: shared before the reserve");
                        assert!(shared_used < caps.shared, "{at}: (i) past S");
                        if pressure {
                            assert!(
                                prov_shared < caps.per_provider && person_shared < caps.per_person,
                                "{at}: (iii) past a share under pressure"
                            );
                        } else if prov_shared >= caps.per_provider
                            || person_shared >= caps.per_person
                        {
                            seen.past_share += 1;
                        }
                        m.push(k.clone(), Kind::Shared);
                    }
                }
                // (v), for the provider that just took (the others only
                // lose slots).
                let (a, b) = m.of(&k.0);
                assert!(
                    a + b <= caps.reserve + caps.pressure_at.max(caps.per_provider),
                    "{at}: (v)"
                );
            } else if !m.held.is_empty() {
                let (k, kd) = m.remove(r.below(m.held.len()));
                l.release(&k, kd);
            }
            assert!(m.held.len() <= caps.slots, "seed {seed}: (i)");
            assert!(m.shared <= caps.shared, "seed {seed}: (i)");
            assert_eq!(l.used(), m.held.len(), "seed {seed}: the count");
        }
        while !m.held.is_empty() {
            let (k, kd) = m.remove(0);
            l.release(&k, kd);
        }
        assert_eq!(l.used(), 0, "(vi)");
        assert_eq!(l.entries(), 0, "(vi)");
    }

    const SEED: u64 = 0x5EED_2026_1224;

    #[test]
    fn the_budget_keeps_its_rules_in_seeded_runs() {
        let mut seen = Seen::default();
        // (slots, providers, persons per provider, runs, steps).
        let shapes = [
            (96, 3, 3, 10, 4_000),
            (96, 6, 2, 10, 4_000),
            (96, 60, 2, 10, 4_000),
            (200, 5, 4, 10, 4_000),
            (32, 3, 2, 10, 4_000),
            (7, 4, 2, 10, 2_000),
            (1, 2, 2, 10, 1_000),
            (2816, 2, 4, 3, 9_000),
            (2816, 48, 3, 3, 9_000),
            (2816, 60, 3, 3, 9_000),
        ];
        for (i, &(slots, providers, persons, runs, steps)) in shapes.iter().enumerate() {
            for run in 0..runs {
                let seed = SEED ^ ((i * 100 + run) as u64);
                simulate(seed, (slots, providers, persons), steps, &mut seen);
            }
        }
        eprintln!("{seen:?}");
        // Every rule was reached, the default budget's included.
        assert!(seen.past_share > 100, "past a share without pressure");
        assert!(seen.refused_share > 100, "refused at a share");
        assert!(seen.refused_full > 100, "refused with every slot taken");
        assert!(
            seen.reserve_when_full > 10,
            "a reserve with the shared full"
        );
        assert!(
            seen.default_pressure > 1000,
            "the default budget under pressure"
        );
        assert!(
            seen.default_refused_provider > 10,
            "at a provider's share (2816)"
        );
        assert!(
            seen.default_refused_person > 10,
            "at a person's share (2816)"
        );
        assert!(
            seen.default_refused_hard > 10,
            "at N (2816, > 48 providers)"
        );
        assert!(seen.reserve_refused_hard > 0, "a reserve refused at N (M2)");
    }

    // M2: with more than RESERVE_PROVIDERS providers holding slots (the
    // sessions of providers a reload removed, until their recheck closes
    // them), or a provider id reused while the old sessions hold its
    // reserve, a reserve take can be refused at the hard bound N: the
    // residual PORTING records. Pinned as such.
    #[test]
    fn past_48_providers_or_a_reused_id_a_reserve_can_be_refused() {
        let fill = |l: &mut Ledger, first: usize| {
            // Four providers fill the 2048 shared slots within their
            // shares, then the next 44 take their 16: N.
            for v in first..first + 4 {
                take_n(l, &key("r", &format!("p{v}")), 16);
                for u in 0..128 {
                    take_n(l, &key(&format!("u{u}"), &format!("p{v}")), 4);
                }
            }
            for v in first + 4..first + RESERVE_PROVIDERS {
                take_n(l, &key("zed", &format!("p{v}")), 16);
            }
        };
        let mut l = Ledger::new(Caps::for_slots(2816));
        fill(&mut l, 1);
        assert_eq!(l.used(), 2816);
        let p49 = key("new", "p49");
        assert!(l.take(&p49).is_none(), "a 49th provider holding nothing");
        l.release(&key("zed", "p48"), Kind::Reserve);
        assert_eq!(l.take(&p49), Some(Kind::Reserve), "below N again");

        // A reused id: "p0"'s old sessions hold its reserve; the
        // document's new p0 gets only shared slots, and none is left.
        let mut l = Ledger::new(Caps::for_slots(2816));
        take_n(&mut l, &key("old", "p0"), 16);
        for v in 1..=4 {
            take_n(&mut l, &key("r", &format!("p{v}")), 16);
            for u in 0..128 {
                take_n(&mut l, &key(&format!("u{u}"), &format!("p{v}")), 4);
            }
        }
        assert_eq!(l.shared_used, 2048);
        assert!(
            l.take(&key("new", "p0")).is_none(),
            "the reused id's reserve is spent"
        );
    }
}
