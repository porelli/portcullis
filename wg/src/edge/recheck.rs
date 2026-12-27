//! The re-check of an admitted session (edge.go `recheck`): the
//! admission's document rules again plus the lifetime and idle limits,
//! in Go's order, with Go's nine close labels.

use std::time::{Duration, SystemTime};

use gocompat::netip::Addr;

use super::admit::unix_ns;
use super::session::Session;
use crate::vpndoc::{Doc, BUILTIN_ID};

/// Go's close reasons (wg_edge_closed_total), in Go's `CloseReasons`
/// order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CloseReason {
    NoDoc,
    Expired,
    /// The provider's edge port or gateway changed.
    Rebound,
    /// Idle, the heaviest user's, while the provider was nearly full.
    Pressure,
    OutsideRanges,
    Stale,
    Revoked,
    Lifetime,
    Idle,
}

impl CloseReason {
    /// Go's `CloseReasons`.
    pub const ALL: [CloseReason; 9] = [
        CloseReason::NoDoc,
        CloseReason::Expired,
        CloseReason::Rebound,
        CloseReason::Pressure,
        CloseReason::OutsideRanges,
        CloseReason::Stale,
        CloseReason::Revoked,
        CloseReason::Lifetime,
        CloseReason::Idle,
    ];

    /// The label.
    pub fn as_str(self) -> &'static str {
        match self {
            CloseReason::NoDoc => "no_doc",
            CloseReason::Expired => "expired",
            CloseReason::Rebound => "rebound",
            CloseReason::Pressure => "pressure",
            CloseReason::OutsideRanges => "outside_ranges",
            CloseReason::Stale => "stale",
            CloseReason::Revoked => "revoked",
            CloseReason::Lifetime => "lifetime",
            CloseReason::Idle => "idle",
        }
    }
}

/// The re-check's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recheck {
    Keep,
    Close(CloseReason),
}

fn ns(d: Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

/// Go's `recheck(s, d, now)`.
pub fn recheck(s: &Session, d: Option<&Doc>, now: SystemTime) -> Recheck {
    let f = s.facts();
    let Some(d) = d else {
        return Recheck::Close(CloseReason::NoDoc);
    };
    if !d.valid(now) {
        return Recheck::Close(CloseReason::Expired);
    }
    let a = Addr::from4(f.client().ip().octets());
    let p = match (d.provider_by_id(f.provider()), d.provider_of(&a)) {
        (Some(p), Some(owner)) if std::ptr::eq(p, owner) => p,
        _ => return Recheck::Close(CloseReason::OutsideRanges),
    };
    if let Some(i) = f.ingress() {
        // Re-slotted to another edge port, or its gateway moved: a
        // session admitted through the old ingress can't stay open.
        if p.id == BUILTIN_ID
            || p.edge_port != i64::from(i.port)
            || p.gateway() != Some(&Addr::from4(i.gateway.octets()))
        {
            return Recheck::Close(CloseReason::Rebound);
        }
    }
    if !p.fresh(now) {
        return Recheck::Close(CloseReason::Stale);
    }
    match d.device(f.provider(), &a, now) {
        Some(dev) if dev.device_id == f.device_id() && dev.user == f.user() => {}
        _ => return Recheck::Close(CloseReason::Revoked),
    }
    let now_ns = unix_ns(now);
    if !s.max_lifetime().is_zero() && s.age_ns(now_ns) >= ns(s.max_lifetime()) {
        return Recheck::Close(CloseReason::Lifetime);
    }
    if !s.idle_timeout().is_zero() && now_ns.saturating_sub(s.last_ns()) >= ns(s.idle_timeout()) {
        return Recheck::Close(CloseReason::Idle);
    }
    Recheck::Keep
}
