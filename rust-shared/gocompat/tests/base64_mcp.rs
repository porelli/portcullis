//! gocompat::base64 pinned by Go's encoding/base64 on the encodings
//! mcp-gate and its modules use (vectors/base64_mcp.json.gz; generator
//! `TestOracleGocompatBase64` in mcp-gate/oracle_gocompat_test.go).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load_obj_gz, records, unhex, Mismatches};
use gocompat::base64::{self, Encoding};

fn encoding(name: &str) -> Encoding {
    match name {
        "std" => Encoding::STD,
        "std_strict" => Encoding::STD.strict(),
        "url" => base64::URL_PADDED,
        "url_strict" => base64::URL_PADDED.strict(),
        "raw_std" => Encoding::RAW_STD,
        "raw_std_strict" => Encoding::RAW_STD.strict(),
        "raw_url" => base64::RAW_URL_LENIENT,
        "raw_url_strict" => base64::RAW_URL_LENIENT.strict(),
        other => panic!("encoding {other}"),
    }
}

#[test]
fn base64_mcp_vectors() {
    let obj = load_obj_gz("base64_mcp.json.gz");
    let encs: Vec<Encoding> = obj["encodings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| encoding(v.as_str().unwrap()))
        .collect();
    assert_eq!(encs.len(), 8);
    let mut m = Mismatches::default();
    let mut newline_inputs = 0usize;
    for r in records(&obj, "decode") {
        let f: Vec<&str> = r.split('\t').collect();
        assert_eq!(f.len(), 1 + encs.len(), "record {r:?}");
        let src = unhex(f[0]);
        if src.iter().any(|&c| c == b'\r' || c == b'\n') {
            newline_inputs += 1;
        }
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
    assert!(newline_inputs > 300, "only {newline_inputs} CR / LF inputs");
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
        // Basic auth's StdEncoding.EncodeToString.
        m.checked();
        if base64::std_encode(&src) != f[1] {
            m.add(format!("std_encode {}: want {:?}", f[0], f[1]));
        }
    }
    m.finish("base64_mcp");
}
