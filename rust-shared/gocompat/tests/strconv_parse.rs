//! gocompat::strconv ParseInt / ParseUint / Atoi pinned by Go
//! (vectors/strconv.json).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load, unhex, Mismatches};
use gocompat::strconv;

#[test]
fn strconv_vectors() {
    let mut m = Mismatches::default();
    for v in load("strconv.json") {
        m.checked();
        let r = v.as_str().unwrap();
        let f: Vec<&str> = r.splitn(5, '\t').collect();
        let s = unhex(f[1]);
        let base: i64 = f[2].parse().unwrap();
        let bits: i64 = f[3].parse().unwrap();
        let got = match f[0] {
            "ParseInt" => strconv::parse_int(&s, base, bits).map(|x| x.to_string()),
            "ParseUint" => strconv::parse_uint(&s, base, bits).map(|x| x.to_string()),
            "Atoi" => strconv::atoi(&s).map(|x| x.to_string()),
            other => panic!("unknown fn {other}"),
        };
        let got = match got {
            Ok(x) => format!("+{x}"),
            Err(e) => format!("-{e}"),
        };
        if got != f[4] {
            m.add(format!(
                "{} {:?} base {base} bits {bits}: want {:?}, got {got:?}",
                f[0], f[1], f[4]
            ));
        }
    }
    m.finish("strconv");
}
