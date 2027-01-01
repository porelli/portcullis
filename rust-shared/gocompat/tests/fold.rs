//! gocompat::strings' case mapping pinned by Go over all of Unicode's
//! simple mappings (vectors/fold.json.gz; generator
//! `TestOracleGocompatFold` in mcp-gate/oracle_gocompat_test.go).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::HashMap;

use common::{load_obj_gz, records, unhex, Mismatches};
use gocompat::{strings, unicode};

fn field(s: &str) -> Vec<u8> {
    if s == "-" {
        Vec::new()
    } else {
        unhex(s)
    }
}

fn rune(s: &str) -> char {
    char::from_u32(u32::from_str_radix(s, 16).unwrap()).unwrap()
}

#[test]
fn fold_vectors() {
    let obj = load_obj_gz("fold.json.gz");
    let mut m = Mismatches::default();
    let mut table: HashMap<char, (char, char, char)> = HashMap::new();
    for r in records(&obj, "runes") {
        let f: Vec<&str> = r.split(' ').collect();
        assert_eq!(f.len(), 4, "record {r:?}");
        table.insert(rune(f[0]), (rune(f[1]), rune(f[2]), rune(f[3])));
    }
    assert!(table.len() > 2900, "only {} mapped runes", table.len());
    // Every rune: the table's mappings, or itself.
    for c in (0..=0x10FFFFu32).filter_map(char::from_u32) {
        let (lo, up, fo) = table.get(&c).copied().unwrap_or((c, c, c));
        m.checked();
        let got = (
            strings::to_lower_simple(c),
            unicode::to_upper(c),
            unicode::simple_fold(c),
        );
        if got != (lo, up, fo) {
            m.add(format!(
                "U+{:04X}: want lower/upper/fold {lo:?}/{up:?}/{fo:?}, got {got:?}",
                u32::from(c)
            ));
        }
        m.checked();
        let s = c.to_string();
        if strings::to_lower_str(&s) != lo.to_string() {
            m.add(format!("ToLower(U+{:04X})", u32::from(c)));
        }
    }
    let mut unequal = 0usize;
    for r in records(&obj, "pairs") {
        let f: Vec<&str> = r.split(' ').collect();
        assert_eq!(f.len(), 5, "record {r:?}");
        let (s, t) = (field(f[0]), field(f[1]));
        let (ls, lt) = (field(f[2]), field(f[3]));
        let eq = match f[4] {
            "1" => true,
            "0" => false,
            other => panic!("record {r:?}: {other}"),
        };
        if !eq {
            unequal += 1;
        }
        m.checked();
        if strings::equal_fold(&s, &t) != eq {
            m.add(format!("EqualFold({}, {}): want {eq}", f[0], f[1]));
        }
        for (x, want, name) in [(&s, &ls, f[0]), (&t, &lt, f[1])] {
            m.checked();
            if strings::to_lower(x) != *want {
                m.add(format!("ToLower({name}): want {}", hex::encode(want)));
            }
            if let Ok(xs) = std::str::from_utf8(x) {
                m.checked();
                if strings::to_lower_str(xs).as_bytes() != want.as_slice() {
                    m.add(format!("to_lower_str({xs:?}): want {}", hex::encode(want)));
                }
            }
        }
    }
    assert!(unequal > 500, "only {unequal} unequal pairs");
    m.finish("fold");
}

#[test]
fn simple_mapping_not_rust_full_mapping() {
    // Go maps rune by rune: no final sigma, no İ → i̇ expansion.
    assert_eq!(strings::to_lower_str("AΣ"), "aσ");
    assert_eq!(strings::to_lower_str("İ"), "i");
    assert_eq!(strings::to_lower_simple('Σ'), 'σ');
    assert!(strings::equal_fold("AΣ".as_bytes(), "aς".as_bytes()));
    assert!(strings::equal_fold("K".as_bytes(), "\u{212a}".as_bytes()));
    assert!(!strings::equal_fold("ß".as_bytes(), b"ss"));
}
