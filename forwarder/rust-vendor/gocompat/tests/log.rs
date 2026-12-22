//! Tests for gocompat::log pinned by Go oracle vectors.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::time::SystemTime;

#[test]
fn log_format_vectors() {
    let vectors_json = fs::read_to_string("tests/vectors/log_format.json")
        .expect("failed to read log_format.json");
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(&vectors_json).expect("failed to parse vectors");

    for (i, v) in vectors.iter().enumerate() {
        let in_obj = v["in"].as_object().unwrap();
        let time_str = in_obj["time"].as_str().unwrap();
        let msg = in_obj["msg"].as_str().unwrap();
        let expected = v["out"].as_str().unwrap();

        // Parse RFC3339 timestamp
        let time = parse_rfc3339(time_str);

        let result = gocompat::log::line(time, msg);

        assert_eq!(
            result, expected,
            "vector {}: log format mismatch for time {:?} msg {:?}",
            i, time_str, msg
        );
    }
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
