//! Tests for gocompat::log pinned by Go oracle vectors.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use common::{load, Mismatches};
use std::time::SystemTime;

#[test]
fn log_format_vectors() {
    let mut m = Mismatches::default();
    for (i, v) in load("log_format.json").iter().enumerate() {
        m.checked();
        let in_obj = v["in"].as_object().unwrap();
        let time_str = in_obj["time"].as_str().unwrap();
        let msg = in_obj["msg"].as_str().unwrap();
        let want = v["out"].as_str().unwrap();
        let got = gocompat::log::line(parse_rfc3339(time_str), msg);
        if got != want {
            m.add(format!(
                "#{i} time {time_str:?} msg {msg:?}: want {want:?}, got {got:?}"
            ));
        }
        // The bytes form writes the same line.
        let got_b = gocompat::log::line_bytes(parse_rfc3339(time_str), msg.as_bytes());
        if got_b != want.as_bytes() {
            m.add(format!("#{i} line_bytes: want {want:?}, got {got_b:?}"));
        }
    }
    m.finish("log_format");
}

fn parse_rfc3339(s: &str) -> SystemTime {
    // Simple RFC3339 parser for test purposes
    // Format: "2006-01-02T15:04:05Z"
    let parts: Vec<&str> = s.trim_end_matches('Z').split('T').collect();
    let date_parts: Vec<&str> = parts[0].split('-').collect();
    let time_parts: Vec<&str> = parts[1].split(':').collect();

    let year: i32 = date_parts[0].parse().unwrap();
    let month: u32 = date_parts[1].parse().unwrap();
    let day: u32 = date_parts[2].parse().unwrap();
    let hour: u32 = time_parts[0].parse().unwrap();
    let minute: u32 = time_parts[1].parse().unwrap();
    let second: u32 = time_parts[2].parse().unwrap();

    // Calculate Unix timestamp
    let days_since_epoch = days_from_civil(year, month, day);
    let secs = ((days_since_epoch as i64) * 86400)
        + ((hour as i64) * 3600)
        + ((minute as i64) * 60)
        + (second as i64);

    SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs as u64)
}

// Convert civil date to days since Unix epoch
fn days_from_civil(y: i32, m: u32, d: u32) -> i32 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i32 - 719468
}
