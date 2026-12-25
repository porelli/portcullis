//! gocompat::strconv's FormatFloat and Quote pinned by Go for mcp-gate
//! (vectors/strconv_float.json.gz, vectors/quote.json.gz; generator
//! `TestOracleGocompatStrconv` in mcp-gate/oracle_gocompat_test.go).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use common::{load_obj_gz, unhex, Mismatches};
use gocompat::strconv;

fn specs(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Vec<(u8, i32, u32)> {
    obj[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let f: Vec<&str> = v.as_str().unwrap().split(':').collect();
            assert_eq!(f.len(), 3, "spec {v}");
            assert_eq!(f[0].len(), 1, "spec {v}");
            (
                f[0].as_bytes()[0],
                f[1].parse().unwrap(),
                f[2].parse().unwrap(),
            )
        })
        .collect()
}

fn strs(v: &serde_json::Value) -> Vec<&str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect()
}

#[test]
fn strconv_float_vectors() {
    let obj = load_obj_gz("strconv_float.json.gz");
    let short = specs(&obj, "short_specs");
    let fixed = specs(&obj, "fixed_specs");
    let mut m = Mismatches::default();
    let mut with_fixed = 0usize;
    for c in obj["cases"].as_array().unwrap() {
        let bits = u64::from_str_radix(c["bits"].as_str().unwrap(), 16).unwrap();
        let f = f64::from_bits(bits);
        let mut run = |specs: &[(u8, i32, u32)], want: Vec<&str>| {
            assert_eq!(specs.len(), want.len(), "case {bits:016x}");
            for (&(fmt, prec, size), want) in specs.iter().zip(want) {
                m.checked();
                let got = strconv::format_float(f, fmt, prec, size);
                if got != want {
                    m.add(format!(
                        "FormatFloat({bits:016x}, '{}', {prec}, {size}): want {want:?}, got {got:?}",
                        char::from(fmt)
                    ));
                }
            }
        };
        run(&short, strs(&c["short"]));
        if let Some(fx) = c.get("fixed") {
            with_fixed += 1;
            run(&fixed, strs(fx));
        }
    }
    assert!(with_fixed > 600, "only {with_fixed} cases with fixed specs");
    m.finish("strconv_float");
}

#[test]
fn quote_vectors() {
    let obj = load_obj_gz("quote.json.gz");
    let mut m = Mismatches::default();
    // IsPrint over every rune (a Rust char is never a surrogate, which Go
    // doesn't print either).
    let ranges: Vec<(u32, u32)> = obj["print_ranges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let r = r.as_array().unwrap();
            (r[0].as_u64().unwrap() as u32, r[1].as_u64().unwrap() as u32)
        })
        .collect();
    assert!(ranges.len() > 500, "{} print ranges", ranges.len());
    for r in (0..=0x10FFFFu32).filter_map(char::from_u32) {
        m.checked();
        let want = ranges
            .iter()
            .any(|&(lo, hi)| lo <= u32::from(r) && u32::from(r) <= hi);
        if strconv::is_print(r) != want {
            m.add(format!("IsPrint(U+{:04X}): want {want}", u32::from(r)));
        }
    }
    let mut valid = 0usize;
    for c in obj["strings"].as_array().unwrap() {
        m.checked();
        let s = unhex(c["in"].as_str().unwrap());
        let want = c["q"].as_str().unwrap();
        let got = strconv::quote_bytes(&s);
        if got != want {
            m.add(format!(
                "Quote({}): want {want:?}, got {got:?}",
                c["in"].as_str().unwrap()
            ));
        }
        let is_valid = c["valid"].as_bool().unwrap();
        assert_eq!(std::str::from_utf8(&s).is_ok(), is_valid, "valid {c}");
        if let Ok(st) = std::str::from_utf8(&s) {
            valid += 1;
            m.checked();
            let got = strconv::quote(st);
            if got != want {
                m.add(format!("quote(&str {st:?}): want {want:?}, got {got:?}"));
            }
        }
    }
    assert!(valid > 1000, "only {valid} valid UTF-8 strings");
    for c in obj["runes"].as_array().unwrap() {
        m.checked();
        let r = char::from_u32(c["r"].as_u64().unwrap() as u32).unwrap();
        let want = c["q"].as_str().unwrap();
        let got = strconv::quote_rune(r);
        if got != want {
            m.add(format!(
                "QuoteRune(U+{:04X}): want {want:?}, got {got:?}",
                u32::from(r)
            ));
        }
        if strconv::is_print(r) != c["print"].as_bool().unwrap() {
            m.add(format!("IsPrint(U+{:04X}) disagrees", u32::from(r)));
        }
    }
    m.finish("quote");
}
