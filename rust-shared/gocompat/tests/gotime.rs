//! gocompat::gotime pinned by Go's time package (vectors/time.json).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load_obj, records, unhex, Mismatches};
use gocompat::gotime::{self, Layout, Time};

#[test]
fn parse_duration_vectors() {
    let obj = load_obj("time.json");
    let mut m = Mismatches::default();
    for r in records(&obj, "parse_duration") {
        m.checked();
        let (s, want) = r.split_once('\t').unwrap();
        let got = match gotime::parse_duration(&unhex(s)) {
            Ok(d) => format!("+{d}"),
            Err(e) => format!("-{e}"),
        };
        if got != want {
            m.add(format!("{s}: want {want:?}, got {got:?}"));
        }
    }
    m.finish("parse_duration");
}

#[test]
fn rfc3339_vectors() {
    let obj = load_obj("time.json");
    let mut m = Mismatches::default();
    for r in records(&obj, "parse") {
        m.checked();
        let f: Vec<&str> = r.splitn(3, '\t').collect();
        let layout = match f[1] {
            "RFC3339" => Layout::Rfc3339,
            "RFC3339Nano" => Layout::Rfc3339Nano,
            other => panic!("layout {other}"),
        };
        let got = match gotime::parse(layout, &unhex(f[0])) {
            Ok(t) => format!("+{} {} {}", t.unix, t.nsec, t.offset),
            Err(e) => format!("-{e}"),
        };
        if got != f[2] {
            m.add(format!("{} {}: want {:?}, got {got:?}", f[0], f[1], f[2]));
        }
    }
    m.finish("rfc3339 parse");
}

#[test]
fn format_vectors() {
    let obj = load_obj("time.json");
    let mut m = Mismatches::default();
    for r in records(&obj, "format") {
        m.checked();
        let f: Vec<&str> = r.split('\t').collect();
        let (sec, ns) = f[0].split_once(' ').unwrap();
        let t = Time::from_unix(sec.parse().unwrap(), ns.parse().unwrap());
        let got = [
            gotime::format_rfc3339(t),
            gotime::format_rfc3339_nano(t),
            gotime::format_20060102(t),
            gotime::format_2006_01_02_15_04_mst(t),
        ];
        if got.iter().map(String::as_str).ne(f[1..].iter().copied()) {
            m.add(format!("{}: want {:?}, got {got:?}", f[0], &f[1..]));
        }
    }
    m.finish("time format");
}

/// wg's additions (G-W7), pinned by wg/gocompat_duration_oracle_test.go
/// (vectors/duration_string.json): Duration.String and Duration.Round.
#[test]
fn duration_string_vectors() {
    let obj = load_obj("duration_string.json");
    let mut m = Mismatches::default();
    for v in obj["strings"].as_array().unwrap() {
        m.checked();
        let d = v["d"].as_i64().unwrap();
        let got = gotime::duration_string(d);
        if got != v["s"].as_str().unwrap() {
            m.add(format!("String({d}): got {got:?}, want {}", v["s"]));
        }
    }
    for v in obj["rounds"].as_array().unwrap() {
        m.checked();
        let (d, mm) = (v["d"].as_i64().unwrap(), v["m"].as_i64().unwrap());
        let got = gotime::round(d, mm);
        if got != v["r"].as_i64().unwrap() {
            m.add(format!("Round({d}, {mm}): got {got}, want {}", v["r"]));
        }
    }
    m.finish("duration string");
}
