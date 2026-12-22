//! gocompat::subtle pinned by Go's crypto/subtle (vectors/subtle.json).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load, unhex, Mismatches};

#[test]
fn subtle_vectors() {
    let mut m = Mismatches::default();
    for v in load("subtle.json") {
        m.checked();
        let r = v.as_str().unwrap();
        let f: Vec<&str> = r.split(' ').collect();
        let got = gocompat::subtle::constant_time_compare(&unhex(f[0]), &unhex(f[1]));
        if got != (f[2] == "1") {
            m.add(format!("{r}: got {got}"));
        }
    }
    m.finish("subtle");
}
