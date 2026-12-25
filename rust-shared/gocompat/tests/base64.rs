//! gocompat::base64 pinned by Go's encoding/base64 (vectors/base64.json).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load_obj, records, unhex, Mismatches};
use gocompat::base64::{self, Encoding};

fn encodings(obj: &serde_json::Map<String, serde_json::Value>) -> Vec<Encoding> {
    let names: Vec<&str> = obj["encodings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    names
        .iter()
        .map(|n| match *n {
            "std" => Encoding::STD,
            "std_strict" => Encoding::STD.strict(),
            "url" => Encoding::URL,
            "raw_std" => Encoding::RAW_STD,
            "raw_url" => Encoding::RAW_URL,
            "raw_url_strict" => Encoding::RAW_URL.strict(),
            other => panic!("encoding {other}"),
        })
        .collect()
}

#[test]
fn base64_vectors() {
    let obj = load_obj("base64.json");
    let encs = encodings(&obj);
    assert_eq!(encs.len(), 6);
    let mut m = Mismatches::default();
    for r in records(&obj, "encode") {
        let f: Vec<&str> = r.split('\t').collect();
        assert_eq!(f.len(), 1 + encs.len(), "record {r:?}");
        let src = unhex(f[0]);
        for (e, want) in encs.iter().zip(&f[1..]) {
            m.checked();
            let got = e.encode_to_string(&src);
            if got != *want {
                m.add(format!("encode {} {e:?}: want {want:?}, got {got:?}", f[0]));
            }
        }
    }
    for r in records(&obj, "decode") {
        let f: Vec<&str> = r.split('\t').collect();
        assert_eq!(f.len(), 1 + encs.len(), "record {r:?}");
        let src = unhex(f[0]);
        for (e, want) in encs.iter().zip(&f[1..]) {
            m.checked();
            let got = match e.decode_string(&src) {
                Ok(b) => format!("+{}", hex::encode(b)),
                Err(err) => format!("-{err}"),
            };
            if got != *want {
                m.add(format!("decode {} {e:?}: want {want:?}, got {got:?}", f[0]));
            }
        }
    }
    m.finish("base64");
}

#[test]
fn named_wrappers() {
    assert_eq!(base64::std_encode(b"\xff\xfe"), "//4=");
    assert_eq!(base64::std_decode(b"//4=\r\n").unwrap(), b"\xff\xfe");
    assert_eq!(base64::url_nopad_encode(b"\xff\xfe"), "__4");
    assert_eq!(base64::raw_url_decode(b"__4").unwrap(), b"\xff\xfe");
}
