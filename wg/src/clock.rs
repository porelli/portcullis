//! main.go's `clockNow` (and diffharness.go's file clock): the one time
//! source of the subcommands and, later, the roles (Task 18).
//!
//! - Production: `SystemTime::now()`.
//! - `test-hooks`: a per-thread override ([`set`]) so in-process tests pin
//!   the clock the way the Go tests and the cli oracle pin `clockNow`.
//! - `diffharness`: Go's `-tags diffharness` clock: `WG_DIFF_CLOCK_FILE`
//!   (RFC 3339 with nanoseconds, surrounding space trimmed) re-read on
//!   every call; unset, unreadable or malformed is fatal (Go's
//!   `log.Fatal`: one log line, exit 1).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gocompat::gotime::Time;

#[cfg(all(feature = "test-hooks", not(feature = "diffharness")))]
thread_local! {
    static OVERRIDE: std::cell::Cell<Option<SystemTime>> = const { std::cell::Cell::new(None) };
}

/// Pins this thread's clock (`None` = the system clock again). Test-only.
#[cfg(all(feature = "test-hooks", not(feature = "diffharness")))]
pub fn set(t: Option<SystemTime>) {
    OVERRIDE.with(|c| c.set(t));
}

/// Go `clockNow()`.
pub fn now() -> SystemTime {
    #[cfg(feature = "diffharness")]
    {
        diff_clock()
    }
    #[cfg(all(feature = "test-hooks", not(feature = "diffharness")))]
    {
        OVERRIDE.with(|c| c.get()).unwrap_or_else(SystemTime::now)
    }
    #[cfg(not(feature = "test-hooks"))]
    {
        SystemTime::now()
    }
}

/// diffharness.go `diffClock` (and its `init`'s refusal of an unset name).
#[cfg(feature = "diffharness")]
fn diff_clock() -> SystemTime {
    let Some(path) = std::env::var_os("WG_DIFF_CLOCK_FILE").filter(|p| !p.is_empty()) else {
        gocompat::log::printf("diffharness: WG_DIFF_CLOCK_FILE must be set");
        std::process::exit(1);
    };
    let b = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            gocompat::log::printf(&format!("diffharness: clock file: {e}"));
            std::process::exit(1);
        }
    };
    match gocompat::gotime::parse_rfc3339_nano(gocompat::strings::trim_space(&b)) {
        Ok(t) => to_system_time(t),
        Err(e) => {
            gocompat::log::printf(&format!(
                "diffharness: clock file {}: {e}",
                std::path::Path::new(&path).display()
            ));
            std::process::exit(1);
        }
    }
}

/// A gocompat `Time` (an instant) as a `SystemTime`, saturating at the
/// ends `SystemTime` can hold.
pub fn to_system_time(t: Time) -> SystemTime {
    let nsec = Duration::from_nanos(u64::from(t.nsec));
    if t.unix >= 0 {
        let secs = Duration::from_secs(t.unix.unsigned_abs());
        UNIX_EPOCH
            .checked_add(secs)
            .and_then(|x| x.checked_add(nsec))
            .unwrap_or(UNIX_EPOCH)
    } else {
        let secs = Duration::from_secs(t.unix.unsigned_abs());
        UNIX_EPOCH
            .checked_sub(secs)
            .and_then(|x| x.checked_add(nsec))
            .unwrap_or(UNIX_EPOCH)
    }
}

/// Go `t.Sub(u)` in nanoseconds: the exact difference, saturated to the
/// int64 range (time.go `Sub`).
// i64 seconds × 1e9 plus a nanosecond difference fits i128 many times over.
#[allow(clippy::arithmetic_side_effects)]
pub fn sub_ns(t: Time, u: Time) -> i64 {
    let d = (i128::from(t.unix) - i128::from(u.unix)) * 1_000_000_000
        + (i128::from(t.nsec) - i128::from(u.nsec));
    i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX })
}
