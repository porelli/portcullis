//! limits.go's `window`: the times of the allowed events in the last span,
//! oldest first (only allowed events are recorded).

use super::rate::{add, sub, Duration, Nanos};

#[derive(Debug, Default, Clone)]
pub(crate) struct Window {
    times: Vec<Nanos>,
}

impl Window {
    /// `trim`: drops the events at or before `now - span`.
    fn trim(&mut self, now: Nanos, span: Duration) {
        let cut = add(now, span.wrapping_neg());
        let i = self.times.iter().take_while(|&&t| t <= cut).count();
        if i > 0 {
            self.times.drain(..i);
        }
    }

    /// `check`: whether one more event fits; if not, how long until one
    /// does (the event that has to leave the window for one more to fit).
    pub(crate) fn check(&mut self, now: Nanos, span: Duration, max: i64) -> (bool, Duration) {
        self.trim(now, span);
        let len = i64::try_from(self.times.len()).unwrap_or(i64::MAX);
        if len < max {
            return (true, 0);
        }
        // len >= max >= 1 (the limits are positive): the index is in range.
        let idx = usize::try_from(len.wrapping_sub(max)).unwrap_or(0);
        let oldest = self.times.get(idx).copied().unwrap_or(now);
        (false, sub(add(oldest, span), now))
    }

    /// `add`.
    pub(crate) fn add(&mut self, now: Nanos) {
        self.times.push(now);
    }
}
