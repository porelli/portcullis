//! gocompat::strings pinned by Go's strings package (vectors/strings.json).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load_obj, records, unhex, unhex_list, Mismatches};
use gocompat::strings;

fn owned(v: Vec<&[u8]>) -> Vec<Vec<u8>> {
    v.into_iter().map(<[u8]>::to_vec).collect()
}

#[test]
fn strings_vectors() {
    let obj = load_obj("strings.json");
    let mut m = Mismatches::default();
    for r in records(&obj, "to_lower") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let got = strings::to_lower(&unhex(f[0]));
        if got != unhex(f[1]) {
            m.add(format!(
                "to_lower {}: want {}, got {}",
                f[0],
                f[1],
                hex::encode(&got)
            ));
        }
    }
    for r in records(&obj, "trim_space") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let s = unhex(f[0]);
        let got = strings::trim_space(&s);
        if got != unhex(f[1]).as_slice() {
            m.add(format!(
                "trim_space {}: want {}, got {}",
                f[0],
                f[1],
                hex::encode(got)
            ));
        }
    }
    for r in records(&obj, "fields") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let s = unhex(f[0]);
        if owned(strings::fields(&s)) != unhex_list(f[1]) {
            m.add(format!("fields {}: want {}", f[0], f[1]));
        }
    }
    for r in records(&obj, "fields_func_comma_space") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let s = unhex(f[0]);
        if owned(strings::fields_func(&s, |c| c == ',' || c == ' ')) != unhex_list(f[1]) {
            m.add(format!("fields_func {}: want {}", f[0], f[1]));
        }
    }
    for r in records(&obj, "equal_fold") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let got = strings::equal_fold(&unhex(f[0]), &unhex(f[1]));
        if got != (f[2] == "1") {
            m.add(format!("equal_fold {} {}: want {}", f[0], f[1], f[2]));
        }
    }
    for r in records(&obj, "cut") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let s = unhex(f[0]);
        let (b, a, found) = strings::cut(&s, &unhex(f[1]));
        if b != unhex(f[2]).as_slice() || a != unhex(f[3]).as_slice() || found != (f[4] == "1") {
            m.add(format!(
                "cut {} {}: want {} {} {}",
                f[0], f[1], f[2], f[3], f[4]
            ));
        }
    }
    for r in records(&obj, "cut_prefix") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let s = unhex(f[0]);
        let (a, found) = strings::cut_prefix(&s, &unhex(f[1]));
        if a != unhex(f[2]).as_slice() || found != (f[3] == "1") {
            m.add(format!(
                "cut_prefix {} {}: want {} {}",
                f[0], f[1], f[2], f[3]
            ));
        }
    }
    for r in records(&obj, "contains_any") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let got = strings::contains_any(&unhex(f[0]), &unhex(f[1]));
        if got != (f[2] == "1") {
            m.add(format!("contains_any {} {}: want {}", f[0], f[1], f[2]));
        }
    }
    for r in records(&obj, "split") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let s = unhex(f[0]);
        if owned(strings::split(&s, &unhex(f[1]))) != unhex_list(f[2]) {
            m.add(format!("split {} {}: want {}", f[0], f[1], f[2]));
        }
    }
    m.finish("strings");
}

/// The &str forms agree with the byte forms.
#[test]
fn str_wrappers() {
    assert_eq!(strings::to_lower_str("ADMİN"), "admin");
    assert_eq!(strings::to_lower_str("\u{212a}"), "k");
    assert_eq!(strings::trim_space_str("\u{a0} x \u{2028}"), "x");
    assert_eq!(strings::trim_space_str("\u{feff}x"), "\u{feff}x");
    assert!(strings::equal_fold("ſam".as_bytes(), b"SAM"));
}
