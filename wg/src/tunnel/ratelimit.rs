//! Handshake load (W5, fix round 1): wireguard-go's device-wide under-load
//! state (device.go:217-227 `IsUnderLoad`) and its per-address token bucket
//! (ratelimiter/ratelimiter.go), which receive.go:325-339 applies to every
//! initiation and response while the device is under load, after a valid
//! mac2. The noise crate keeps only the mac1 / mac2 / cookie mechanics.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// constants.go:38 `UnderLoadAfterTime`: how long the device stays under
/// load once detected.
const UNDER_LOAD_AFTER: Duration = Duration::from_secs(1);
/// The device is under load from this many handshake messages
/// (initiations, responses, cookie replies, before any check) within one
/// second. wireguard-go's rule is a handshake queue of
/// `QueueHandshakeSize / 8` = 128 waiting messages (device.go:220,
/// queueconstants_default.go:16); Rust has no queue (messages are
/// handled as they arrive), so the same 128 is a rate.
pub const UNDER_LOAD_MESSAGES: u32 = 128;
/// The counting window of [`UNDER_LOAD_MESSAGES`].
const WINDOW: Duration = Duration::from_secs(1);

/// The device-wide load signal. It depends on no source address, so a flood
/// spread over many sources sets it as one from a single source does.
#[derive(Debug)]
pub struct HandshakeLoad {
    window_start: Instant,
    count: u32,
    until: Option<Instant>,
}

impl HandshakeLoad {
    pub fn new(now: Instant) -> HandshakeLoad {
        HandshakeLoad {
            window_start: now,
            count: 0,
            until: None,
        }
    }

    /// Counts one handshake message at `now` and says whether the device is
    /// under load for it (device.go:217-227: detected now, or detected less
    /// than a second ago).
    pub fn observe(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.window_start) >= WINDOW {
            self.window_start = now;
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        if self.count >= UNDER_LOAD_MESSAGES {
            self.until = now.checked_add(UNDER_LOAD_AFTER);
        }
        self.until.is_some_and(|u| u > now)
    }
}

/// ratelimiter.go:15-19.
const PACKETS_PER_SECOND: i64 = 20;
const PACKETS_BURSTABLE: i64 = 5;
const GARBAGE_COLLECT_TIME: Duration = Duration::from_secs(1);
const PACKET_COST: i64 = 1_000_000_000 / PACKETS_PER_SECOND;
const MAX_TOKENS: i64 = PACKET_COST * PACKETS_BURSTABLE;

#[derive(Debug)]
struct Entry {
    last_time: Instant,
    tokens: i64,
}

/// ratelimiter.go `Ratelimiter`: a token bucket per source address, 20
/// messages per second with a burst of 5. Entries untouched for more than a
/// second are removed by [`Ratelimiter::cleanup`] (Go's once-a-second
/// collector; the device runs it from its timer loop). An entry exists only
/// for an address that sent a handshake message with a valid mac2 while
/// the device was under load, so it holds at most the addresses that got a
/// cookie and answered with it in the last second.
#[derive(Debug, Default)]
pub struct Ratelimiter {
    table: HashMap<IpAddr, Entry>,
}

fn nanos(d: Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

impl Ratelimiter {
    pub fn new() -> Ratelimiter {
        Ratelimiter::default()
    }

    /// ratelimiter.go:99-137 `Allow`.
    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let Some(e) = self.table.get_mut(&ip) else {
            self.table.insert(
                ip,
                Entry {
                    last_time: now,
                    tokens: MAX_TOKENS.saturating_sub(PACKET_COST),
                },
            );
            return true;
        };
        let elapsed = nanos(now.saturating_duration_since(e.last_time));
        e.tokens = e.tokens.saturating_add(elapsed);
        e.last_time = now;
        if e.tokens > MAX_TOKENS {
            e.tokens = MAX_TOKENS;
        }
        if e.tokens > PACKET_COST {
            e.tokens = e.tokens.saturating_sub(PACKET_COST);
            return true;
        }
        false
    }

    /// ratelimiter.go:84-97 `cleanup`: drops the entries last used more
    /// than a second before `now`.
    pub fn cleanup(&mut self, now: Instant) {
        self.table
            .retain(|_, e| now.saturating_duration_since(e.last_time) <= GARBAGE_COLLECT_TIME);
    }

    /// The number of addresses held.
    pub fn len(&self) -> usize {
        self.table.len()
    }

    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }
}
