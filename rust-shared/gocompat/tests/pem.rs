//! gocompat::pem pinned by Go's encoding/pem (vectors/pem.json, enroll's
//! oracle_url_test.go `generatePEM`): Decode repeated on rest as enroll's
//! chain loop does, and EncodeToMemory.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load_obj, records, unhex, Mismatches};
use gocompat::pem::{self, Block};

fn xb(s: &str) -> Vec<u8> {
    unhex(
        s.strip_prefix('x')
            .unwrap_or_else(|| panic!("bad field {s:?}")),
    )
}

fn x(b: &[u8]) -> String {
    format!("x{}", hex::encode(b))
}

/// The oracle's pemChain record for data.
fn chain(data: &[u8]) -> String {
    let mut f: Vec<String> = Vec::new();
    let mut rest = data;
    for _ in 0..8 {
        match pem::decode(rest) {
            None => {
                f.push("N".into());
                f.push(x(rest));
                return f.join(" ");
            }
            Some((b, r)) => {
                f.push("B".into());
                f.push(x(&b.type_));
                f.push(b.headers.len().to_string());
                for (k, v) in &b.headers {
                    f.push(x(k));
                    f.push(x(v));
                }
                f.push(x(&b.bytes));
                f.push(x(r));
                rest = r;
            }
        }
    }
    f.join(" ")
}

#[test]
fn pem_vectors() {
    let obj = load_obj("pem.json");
    let mut m = Mismatches::default();
    let mut blocks = 0usize;
    for r in records(&obj, "decode") {
        m.checked();
        let (input, want) = r.split_once(' ').unwrap();
        blocks += want.matches("B ").count();
        let got = chain(&xb(input));
        if got != want {
            m.add(format!("{r}\n    got {got}"));
        }
    }
    assert!(blocks > 800, "too few decoded blocks: {blocks}");
    m.finish("pem decode");

    let mut m = Mismatches::default();
    for r in records(&obj, "encode") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let n: usize = f[1].parse().unwrap();
        let mut b = Block {
            type_: xb(f[0]),
            ..Block::default()
        };
        for i in 0..n {
            b.headers.insert(xb(f[2 + 2 * i]), xb(f[3 + 2 * i]));
        }
        b.bytes = xb(f[2 + 2 * n]);
        let want = f[3 + 2 * n];
        let got = match pem::encode_to_memory(&b) {
            None => "N".to_string(),
            Some(o) => x(&o),
        };
        if got != want {
            m.add(format!("{r}: got {got}"));
        }
    }
    m.finish("pem encode");
}
