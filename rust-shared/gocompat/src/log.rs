//! log — Go's log.Printf formatting (UTC timestamps, newline handling).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// line formats a log line with Go's log.LstdFlags format: "2006/01/02 15:04:05 " prefix (UTC),
/// appending '\n' unless msg already ends with one.
pub fn line(t: SystemTime, msg: &str) -> String {
    let duration = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = duration.as_secs();

    // Convert Unix timestamp to civil date/time (UTC)
    let (year, month, day, hour, minute, second) = unix_to_civil(secs as i64);

    let mut result = format!(
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02} {}",
        year, month, day, hour, minute, second, msg
    );

    if !msg.ends_with('\n') {
        result.push('\n');
    }

    result
}

/// Convert Unix timestamp to civil date/time components (UTC).
#[allow(clippy::arithmetic_side_effects)]
fn unix_to_civil(unix_secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    let days = unix_secs / 86400;
    let rem_secs = unix_secs % 86400;

    let hour = (rem_secs / 3600) as u32;
    let minute = ((rem_secs % 3600) / 60) as u32;
    let second = (rem_secs % 60) as u32;

    // Convert days since epoch to civil date
    let (year, month, day) = civil_from_days(days as i32);

    (year, month, day, hour, minute, second)
}

/// Convert days since Unix epoch (1970-01-01) to civil date.
#[allow(clippy::arithmetic_side_effects)]
fn civil_from_days(days: i32) -> (i32, u32, u32) {
    // Algorithm from Howard Hinnant's date library
    let z = days + 719468; // Days since 0000-03-01
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32; // Day of era [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // Year of era [0, 399]
    let y = yoe as i32 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // Day of year [0, 365]
    let mp = (5 * doy + 2) / 153; // Month [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // Day [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // Month [1, 12]

    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}
