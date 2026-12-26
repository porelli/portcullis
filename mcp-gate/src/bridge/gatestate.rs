//! gatestate.go: the gate's own request states for 2026-07-28 tools/call
//! retries (SEP-2322). A state the gate hands a client is a random token
//! naming an entry kept here: single use, bound to (person, resource,
//! tool, canonical arguments), valid for the confirmation's 10 minutes. A
//! state with the prefix that names no live, matching entry is dropped
//! with the input responses that came with it, and the call goes on as a
//! fresh one; neither ever reaches the upstream.
//!
//! - [`Kind::Confirm`]: the client is answering the gate's own URL
//!   elicitation of a confirmation (§15.6).
//! - [`Kind::Continue`]: a call that consumed its confirmation was asked
//!   for input by the companion; the entry holds the companion's own
//!   state, so the retry continues that one call without a new
//!   confirmation.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use gocompat::gotime::Time;

use crate::canon::CanonArgs;

/// `gateStatePrefix`.
pub const GATE_STATE_PREFIX: &str = "portcullis-gate:";
/// `gateStateTTL`: 10 minutes, in seconds.
pub const GATE_STATE_TTL_SECS: i64 = 600;
/// `maxGateStates`.
pub const MAX_GATE_STATES: usize = 4096;
/// `maxStatesPerUser`: live states per person.
pub const MAX_STATES_PER_USER: usize = 16;
/// `confirmInputKey`.
pub const CONFIRM_INPUT_KEY: &str = "portcullis_confirmation";

/// `stateKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Confirm,
    Continue,
}

/// `gateState`. `exp` is set by [`States::put`].
#[derive(Clone, PartialEq, Eq)]
pub struct State {
    pub kind: Kind,
    pub user: String,
    pub bind: String,
    /// Continue: the companion's request state.
    pub upstream: String,
    /// Continue: the id of the confirmation the call consumed.
    pub confirmation: String,
    exp: Time,
}

impl std::fmt::Debug for State {
    // The companion's state is the companion's: never in Debug.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("kind", &self.kind)
            .field("user", &self.user)
            .field("confirmation", &self.confirmation)
            .finish_non_exhaustive()
    }
}

impl State {
    /// A state to [`put`](States::put).
    pub fn new(kind: Kind, user: &str, bind: &str, upstream: &str, confirmation: &str) -> State {
        State {
            kind,
            user: user.to_string(),
            bind: bind.to_string(),
            upstream: upstream.to_string(),
            confirmation: confirmation.to_string(),
            exp: Time::from_unix(0, 0),
        }
    }

    /// When the state stops being live.
    pub fn exp(&self) -> Time {
        self.exp
    }
}

/// Why [`States::put`] stored nothing (Go: `false`). `Rng` is Rust's own:
/// Go's `rand.Text` is fatal on an RNG failure, this one fails closed
/// (E2) and the caller refuses as for a full store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutError {
    /// No user, the store holds 4096 live entries, or the person 16.
    Full,
    /// The OS RNG failed.
    Rng,
}

/// `stateStore`.
#[derive(Debug, Default)]
pub struct States {
    m: Mutex<HashMap<String, State>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `bindingOf`: the person, the resource, the tool and the SHA-256 of
/// the call's canonical arguments.
pub fn binding_of(user: &str, url: &str, tool: &str, args: &CanonArgs) -> String {
    format!("{user}\0{url}\0{tool}\0{}", args.sha256_hex())
}

/// `userOfBind`: the person of a binding.
pub fn user_of_bind(bind: &str) -> &str {
    bind.split('\0').next().unwrap_or_default()
}

impl States {
    pub fn new() -> States {
        States::default()
    }

    /// `put`: stores `st` and returns its token. Expired entries are swept
    /// first and never count.
    pub fn put(&self, st: State, now: Time) -> Result<String, PutError> {
        self.put_with(st, now, crate::mcpsdk::server::rand_text)
    }

    fn put_with(
        &self,
        mut st: State,
        now: Time,
        rng: impl FnOnce() -> Result<String, gocompat::rand_text::RngError>,
    ) -> Result<String, PutError> {
        if st.user.is_empty() {
            return Err(PutError::Full);
        }
        let mut m = lock(&self.m);
        let mut mine = 0usize;
        m.retain(|_, e| {
            if !now.before(e.exp) {
                return false;
            }
            if e.user == st.user {
                mine = mine.saturating_add(1);
            }
            true
        });
        if m.len() >= MAX_GATE_STATES || mine >= MAX_STATES_PER_USER {
            return Err(PutError::Full);
        }
        let tok = format!("{GATE_STATE_PREFIX}{}", rng().map_err(|_| PutError::Rng)?);
        st.exp = Time::from_unix(
            now.unix.saturating_add(GATE_STATE_TTL_SECS),
            i64::from(now.nsec),
        );
        m.insert(tok.clone(), st);
        Ok(tok)
    }

    /// `take`: removes `tok` and returns its entry if it is live and bound
    /// to `bind`. A token is removed whether it matched or not.
    pub fn take(&self, tok: &str, bind: &str, now: Time) -> Option<State> {
        let st = lock(&self.m).remove(tok)?;
        if st.bind != bind || !now.before(st.exp) {
            return None;
        }
        Some(st)
    }

    /// Live and expired entries held (tests).
    pub fn len(&self) -> usize {
        lock(&self.m).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
