//! Tests for gocompat::netip pinned by Go oracle vectors.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::unnecessary_to_owned
)]

use std::fs;

#[test]
fn netip_addrport_vectors() {
    let vectors_json = fs::read_to_string("tests/vectors/netip_addrport.json")
        .expect("failed to read netip_addrport.json");
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(&vectors_json).expect("failed to parse vectors");

    for (i, v) in vectors.iter().enumerate() {
        let input = v["in"].as_str().unwrap();
        let ok = v["ok"].as_bool().unwrap();

        let result = gocompat::netip::parse_addr_port(input);

        if ok {
            let out_str = v["out"].as_str().unwrap();
            let expected: serde_json::Value =
                serde_json::from_str(out_str).expect("failed to parse expected output");

            let ap = result
                .as_ref()
                .unwrap_or_else(|e| panic!("vector {}: expected Ok, got Err: {}", i, e));

            assert_eq!(
                ap.to_string(),
                expected["addr"]
                    .as_str()
                    .unwrap()
                    .to_owned()
                    .split(':')
                    .next()
                    .unwrap()
                    .to_owned()
                    + ":"
                    + &expected["port"].as_u64().unwrap().to_string(),
                "vector {}: display string mismatch for input {:?}",
                i,
                input
            );

            assert_eq!(
                ap.is4(),
                expected["is4"].as_bool().unwrap(),
                "vector {}: is4 mismatch for input {:?}",
                i,
                input
            );
        } else {
            let err_msg = v["err"].as_str().unwrap();
            match result {
                Ok(_) => panic!("vector {}: expected Err, got Ok for input {:?}", i, input),
                Err(e) => assert_eq!(
                    e, err_msg,
                    "vector {}: error message mismatch for input {:?}",
                    i, input
                ),
            }
        }
    }
}
