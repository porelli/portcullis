//! state — the invite service's memory (invite.go:104-134, :183-187):
//! invites, redemptions and authorization codes keyed by the SHA-256 of
//! their secret (Go `hashKey`: the hex of it; here the 32 bytes, an
//! internal key only), the failures per client IP, and `gc`
//! (invite.go:246).

use std::collections::HashMap;
use std::time::{Duration, SystemTime};

/// Go `invite` (invite.go:104).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub user: Vec<u8>,
    pub landing: Vec<u8>,
    pub expires: SystemTime,
    pub api_created: bool,
    pub authenticator: bool,
}

/// Go `redemption` (invite.go:112).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redemption {
    pub user: Vec<u8>,
    pub landing: Vec<u8>,
    pub expires: SystemTime,
    pub api_created: bool,
    pub authenticator: bool,
}

/// Go `authCode` (invite.go:127).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCode {
    pub api_created: bool,
    pub user: Vec<u8>,
    pub nonce: Vec<u8>,
    pub redirect_uri: Vec<u8>,
    pub challenge: Vec<u8>,
    pub expires: SystemTime,
}

/// A map key: SHA-256 of the secret.
pub type Key = [u8; 32];

/// Everything under Go's `s.mu`.
#[derive(Debug, Default)]
pub struct State {
    pub invites: HashMap<Key, Invite>,
    pub redemptions: HashMap<Key, Redemption>,
    pub codes: HashMap<Key, AuthCode>,
    /// client IP → recent failures (Go `fails`, its append order).
    pub fails: HashMap<Vec<u8>, Vec<SystemTime>>,
}

/// Go `now.After(t)`.
pub fn after(now: SystemTime, t: SystemTime) -> bool {
    now > t
}

/// Go `now.Sub(t) < time.Minute` (a t after now is a negative duration:
/// kept).
fn within_minute(now: SystemTime, t: SystemTime) -> bool {
    match now.duration_since(t) {
        Ok(d) => d < Duration::from_secs(60),
        Err(_) => true,
    }
}

impl State {
    /// Go `gc` (invite.go:246): expired entries dropped, failures older
    /// than a minute forgotten, an IP without any left removed.
    pub fn gc(&mut self, now: SystemTime) {
        self.invites.retain(|_, v| !after(now, v.expires));
        self.redemptions.retain(|_, v| !after(now, v.expires));
        self.codes.retain(|_, v| !after(now, v.expires));
        self.fails.retain(|_, ts| {
            ts.retain(|&t| within_minute(now, t));
            !ts.is_empty()
        });
    }

    /// Go `cancelAPI` (invite.go:406): every API-made invite, redemption
    /// and code of `user` dropped; how many.
    pub fn cancel_api(&mut self, user: &[u8]) -> usize {
        let before = self
            .invites
            .len()
            .saturating_add(self.redemptions.len())
            .saturating_add(self.codes.len());
        self.invites
            .retain(|_, v| !(v.user == user && v.api_created));
        self.redemptions
            .retain(|_, v| !(v.user == user && v.api_created));
        self.codes.retain(|_, v| !(v.user == user && v.api_created));
        let after = self
            .invites
            .len()
            .saturating_add(self.redemptions.len())
            .saturating_add(self.codes.len());
        before.saturating_sub(after)
    }
}
