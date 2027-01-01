//! Window maths (contract §21.11): when a settings window starts and ends
//! in the server's time zone. Pure: the caller passes `now` and the zone.
//!
//! - A window is `[start, start + minutes)` on each listed day.
//! - A `start` in a DST gap begins at the first valid instant after it
//!   (the transition: Europe/Berlin 02:30 on 2027-03-28 starts at 03:00
//!   CEST = 01:00Z). That is not jiff's `Disambiguation::Later` (which
//!   would give 03:30 CEST), so a gap is resolved by hand.
//! - A `start` in a DST repeat begins at its first occurrence
//!   (`Disambiguation::Earlier`).
//! - The end is the actual start + `minutes` × 60 s, an absolute duration.
//!
//! Every function returns `None` when the arithmetic would leave jiff's
//! range (fail closed: no window means no reboot).

use jiff::civil::Date;
use jiff::tz::{AmbiguousOffset, TimeZone};
use jiff::{SignedDuration, Timestamp};

use crate::docs::{Window, WindowNext};

/// One window instance: `[start, end)`, the status's `window_next` shape.
pub type Span2 = WindowNext;

/// How many days before the reference date the scan starts. A window lasts
/// at most 360 min, so one still open at `t` started at most a day before
/// `t`'s local date; two days leave room for any zone offset change.
const LOOKBACK_DAYS: usize = 2;

/// How many local dates the scan covers: the lookback, the reference date
/// and a full week after it, plus slack. Any window set (1–7 days a week)
/// has a start in every 7 consecutive dates.
const SCAN_DAYS: usize = 12;

/// The start instant of `w`'s window on the local `date` (whether or not
/// `date` is one of its days), with §21.11's gap and repeat rules.
#[must_use]
pub fn start_on(date: Date, w: &Window, tz: &TimeZone) -> Option<Timestamp> {
    let hour = i8::try_from(w.start.hour()).ok()?;
    let minute = i8::try_from(w.start.minute()).ok()?;
    let local = date.at(hour, minute, 0, 0);
    let amb = tz.to_ambiguous_timestamp(local);
    match amb.offset() {
        AmbiguousOffset::Unambiguous { .. } => amb.compatible().ok(),
        // The repeat: the first occurrence.
        AmbiguousOffset::Fold { .. } => amb.earlier().ok(),
        // The gap: `earlier()` reads the local time with the offset after
        // the gap, an instant before the transition; the first transition
        // after it is where the local clock jumps over `start`, the first
        // valid instant after it.
        AmbiguousOffset::Gap { .. } => {
            let before = amb.earlier().ok()?;
            tz.following(before).next().map(|t| t.timestamp())
        }
    }
}

/// The window starting on `date`, if `date` is one of `w`'s days.
fn window_on(date: Date, w: &Window, tz: &TimeZone) -> Option<Option<Span2>> {
    let wd = date.weekday();
    if !w.days.iter().any(|d| d.to_jiff() == wd) {
        return Some(None);
    }
    let start = start_on(date, w, tz)?;
    let end = start
        .checked_add(SignedDuration::from_mins(i64::from(w.minutes)))
        .ok()?;
    Some(Some(Span2 { start, end }))
}

/// `w`'s windows in time order, from a couple of days before `t`'s local
/// date to more than a week after it. `None` items mean the arithmetic
/// failed; the callers stop there.
fn windows_around(w: &Window, tz: &TimeZone, t: Timestamp) -> Vec<Option<Span2>> {
    let mut out = Vec::new();
    let mut date = tz.to_datetime(t).date();
    for _ in 0..LOOKBACK_DAYS {
        match date.yesterday() {
            Ok(d) => date = d,
            Err(_) => return vec![None],
        }
    }
    for _ in 0..SCAN_DAYS {
        match window_on(date, w, tz) {
            Some(Some(span)) => out.push(Some(span)),
            Some(None) => {}
            None => {
                out.push(None);
                return out;
            }
        }
        match date.tomorrow() {
            Ok(d) => date = d,
            Err(_) => {
                out.push(None);
                return out;
            }
        }
    }
    out
}

/// The first window in order satisfying `keep`, scanning around `t`.
fn first(w: &Window, tz: &TimeZone, t: Timestamp, keep: impl Fn(&Span2) -> bool) -> Option<Span2> {
    for span in windows_around(w, tz, t) {
        let span = span?;
        if keep(&span) {
            return Some(span);
        }
    }
    None
}

/// §21.11 `window_next`: the first window whose end is after `now` (the
/// current one while `now` is inside a window).
#[must_use]
pub fn next_window(w: &Window, tz: &TimeZone, now: Timestamp) -> Option<Span2> {
    first(w, tz, now, |s| s.end > now)
}

/// The first window that starts strictly after `t`: a `reboot_window`
/// request's window (§21.4) and a postponement's `until` (§21.12).
#[must_use]
pub fn first_starting_after(w: &Window, tz: &TimeZone, t: Timestamp) -> Option<Span2> {
    first(w, tz, t, |s| s.start > t)
}

/// The first window that starts at or after `not_before` and ends after
/// `now`: an automatic reboot's window (§21.12 "Due"). Once that window
/// has passed without a reboot, the next one.
#[must_use]
pub fn due_window(
    w: &Window,
    tz: &TimeZone,
    not_before: Timestamp,
    now: Timestamp,
) -> Option<Span2> {
    let from = not_before.max(now);
    first(w, tz, from, |s| s.start >= not_before && s.end > now)
}

/// Whether `now` is inside `span`, `[start, end)`.
#[must_use]
pub fn inside(span: &Span2, now: Timestamp) -> bool {
    span.start <= now && now < span.end
}
