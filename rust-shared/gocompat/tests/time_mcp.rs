//! gocompat::gotime's Parse / IsZero / Format chain as mcp-gate uses it,
//! pinned by Go (vectors/time_mcp.json.gz; generator
//! `TestOracleGocompatTime` in mcp-gate/oracle_gocompat_test.go).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load_obj_gz, records, unhex, Mismatches};
use gocompat::gotime::{self, Time};

fn render(r: Result<Time, gotime::ParseError>) -> String {
    match r {
        Err(e) => format!("e:{e}"),
        Ok(t) => {
            // accesslog.Read: a from with a fraction rounds up to the next
            // second (Truncate(time.Second).Add(time.Second)).
            let rounded = t.round_up_to_second();
            format!(
                "ok:{}:{}:{}:{}:{}:{}:{}",
                t.unix,
                t.nsec,
                t.offset,
                u8::from(t.is_zero()),
                rounded.unix,
                gotime::format_rfc3339(rounded),
                gotime::format_rfc3339_nano(t)
            )
        }
    }
}

#[test]
fn time_mcp_vectors() {
    let obj = load_obj_gz("time_mcp.json.gz");
    let mut m = Mismatches::default();
    let mut zero = 0usize;
    for r in records(&obj, "records") {
        let f: Vec<&str> = r.split('\t').collect();
        assert_eq!(f.len(), 3, "record {r:?}");
        let s = unhex(f[0]);
        for (got, want, layout) in [
            (render(gotime::parse_rfc3339_nano(&s)), f[1], "RFC3339Nano"),
            (render(gotime::parse_rfc3339(&s)), f[2], "RFC3339"),
        ] {
            m.checked();
            if want.starts_with("ok:") && want.split(':').nth(4) == Some("1") {
                zero += 1;
            }
            if got != want {
                m.add(format!(
                    "Parse({layout}, {:?}): want {want:?}, got {got:?}",
                    String::from_utf8_lossy(&s)
                ));
            }
        }
    }
    assert!(zero >= 10, "only {zero} zero times");
    m.finish("time_mcp");
}

#[test]
fn is_zero_is_go_zero_time() {
    // Go's zero Time is 0001-01-01T00:00:00Z, whatever the zone.
    let z = gotime::parse_rfc3339_nano(b"0001-01-01T01:00:00+01:00").unwrap();
    assert!(z.is_zero());
    assert!(!Time::from_unix(0, 0).is_zero());
    assert!(!Time::from_unix(-62_135_596_800, 1).is_zero());
    assert!(Time::ZERO.is_zero());
    assert_eq!(Time::ZERO, Time::from_unix(-62_135_596_800, 0));
}

#[test]
fn unix_nano_and_round_up() {
    let t = Time::from_unix(1_790_000_000, 5);
    assert_eq!(t.unix_nano(), 1_790_000_000_000_000_005);
    let r = t.round_up_to_second();
    assert_eq!((r.unix, r.nsec), (1_790_000_001, 0));
    assert_eq!(r.round_up_to_second(), r);
    // Go's UnixNano wraps outside the int64 range.
    assert_eq!(
        Time::ZERO.unix_nano(),
        (-62_135_596_800i64).wrapping_mul(1_000_000_000)
    );
}
