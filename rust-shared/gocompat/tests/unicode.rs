//! gocompat::unicode and its tables pinned by Go 1.27's unicode package
//! (vectors/unicode_tables.json): every table entry, and the behaviour of
//! every rune.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use common::{load_obj, records, Mismatches};
use gocompat::{unicode, unicode_tables as t};

fn nums(r: &str) -> Vec<i64> {
    r.split(' ').map(|x| x.parse().unwrap()).collect()
}

#[test]
fn unicode_tables_vectors() {
    let obj = load_obj("unicode_tables.json");
    let mut m = Mismatches::default();
    assert_eq!(obj["unicode_version"], "17.0.0");

    let cr = records(&obj, "case_ranges");
    assert_eq!(cr.len(), t::CASE_RANGES.len(), "CASE_RANGES length");
    for (r, e) in cr.iter().zip(t::CASE_RANGES) {
        m.checked();
        let n = nums(r);
        let d = e.2.map(|x| {
            if x == t::UPPER_LOWER {
                0x11_0000
            } else {
                i64::from(x)
            }
        });
        if n != [i64::from(e.0), i64::from(e.1), d[0], d[1], d[2]] {
            m.add(format!("case range {r}: got {e:?}"));
        }
    }
    let co = records(&obj, "case_orbit");
    assert_eq!(co.len(), t::CASE_ORBIT.len(), "CASE_ORBIT length");
    for (r, e) in co.iter().zip(t::CASE_ORBIT) {
        m.checked();
        if nums(r) != [i64::from(e.0), i64::from(e.1)] {
            m.add(format!("case orbit {r}: got {e:?}"));
        }
    }
    let af = nums(obj["ascii_fold"].as_str().unwrap());
    m.checked();
    if af != t::ASCII_FOLD.map(i64::from) {
        m.add("ascii_fold differs".into());
    }
    let ws = obj["white_space"].as_object().unwrap();
    let r16: Vec<&str> = ws["r16"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let r32: Vec<&str> = ws["r32"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(r16.len(), t::WHITE_SPACE_R16.len());
    assert_eq!(r32.len(), t::WHITE_SPACE_R32.len());
    for (r, e) in r16.iter().zip(t::WHITE_SPACE_R16) {
        m.checked();
        if nums(r) != [i64::from(e.0), i64::from(e.1), i64::from(e.2)] {
            m.add(format!("white space r16 {r}: got {e:?}"));
        }
    }
    for (r, e) in r32.iter().zip(t::WHITE_SPACE_R32) {
        m.checked();
        if nums(r) != [i64::from(e.0), i64::from(e.1), i64::from(e.2)] {
            m.add(format!("white space r32 {r}: got {e:?}"));
        }
    }
    assert_eq!(
        ws["latin_offset"].as_u64().unwrap(),
        t::WHITE_SPACE_LATIN_OFFSET as u64
    );

    // Behaviour: run-length records over every rune but the surrogates.
    let runs: Vec<Vec<i64>> = records(&obj, "behaviour").iter().map(|r| nums(r)).collect();
    let mut idx = 0usize;
    let mut checked_runes = 0u32;
    for c in (0u32..=0x10_FFFF).filter_map(char::from_u32) {
        let r = i64::from(u32::from(c));
        while idx + 1 < runs.len() && runs[idx + 1][0] <= r {
            idx += 1;
        }
        let w = &runs[idx];
        assert!(w[0] <= r, "rune {r:#x} before the first run");
        checked_runes += 1;
        m.checked();
        let got = [
            i64::from(u32::from(unicode::to_lower(c))) - r,
            i64::from(u32::from(unicode::to_upper(c))) - r,
            i64::from(u32::from(unicode::simple_fold(c))) - r,
            i64::from(unicode::is_space(c)),
            i64::from(unicode::is_control(c)),
        ];
        if got != w[1..] {
            m.add(format!("rune {r:#x}: want {:?}, got {got:?}", &w[1..]));
        }
    }
    assert_eq!(checked_runes, 0x11_0000 - 0x800);
    m.finish("unicode_tables");
}
