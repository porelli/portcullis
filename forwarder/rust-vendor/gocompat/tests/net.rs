//! Tests for gocompat::net pinned by Go oracle vectors.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;

#[test]
fn split_host_port_vectors() {
    let vectors_json = fs::read_to_string("tests/vectors/net_splithostport.json")
        .expect("failed to read net_splithostport.json");
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(&vectors_json).expect("failed to parse vectors");

    for (i, v) in vectors.iter().enumerate() {
        let input = v["in"].as_str().unwrap();
        let ok = v["ok"].as_bool().unwrap();

        let result = gocompat::net::split_host_port(input);

        if ok {
            let out_str = v["out"].as_str().unwrap();
            let expected: serde_json::Value =
                serde_json::from_str(out_str).expect("failed to parse expected output");

            let (host, port) = result
                .as_ref()
                .unwrap_or_else(|e| panic!("vector {}: expected Ok, got Err: {}", i, e));

            assert_eq!(
                host,
                expected["host"].as_str().unwrap(),
                "vector {}: host mismatch for input {:?}",
                i,
                input
            );
            assert_eq!(
                port,
                expected["port"].as_str().unwrap(),
                "vector {}: port mismatch for input {:?}",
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

#[test]
fn parse_ip_vectors() {
    let vectors_json = fs::read_to_string("tests/vectors/net_parseip.json")
        .expect("failed to read net_parseip.json");
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(&vectors_json).expect("failed to parse vectors");

    for (i, v) in vectors.iter().enumerate() {
        let input = v["in"].as_str().unwrap();
        let ok = v["ok"].as_bool().unwrap();

        let result = gocompat::net::parse_ip(input);

        if ok {
            let expected = v["out"].as_str().unwrap();
            let ip = result.unwrap_or_else(|| {
                panic!(
                    "vector {}: expected Some, got None for input {:?}",
                    i, input
                )
            });

            assert_eq!(
                ip.to_string(),
                expected,
                "vector {}: IP string mismatch for input {:?}",
                i,
                input
            );
        } else {
            if result.is_some() {
                panic!(
                    "vector {}: expected None, got Some for input {:?}",
                    i, input
                );
            }
        }
    }
}

#[test]
fn parse_port_vectors() {
    let vectors_json = fs::read_to_string("tests/vectors/net_parseport.json")
        .expect("failed to read net_parseport.json");
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(&vectors_json).expect("failed to parse vectors");

    for (i, v) in vectors.iter().enumerate() {
        let input = v["in"].as_str().unwrap();
        let expected_out = v["out"].as_str().unwrap();

        let result = gocompat::net::parse_port(input);

        let result_str = match result {
            gocompat::net::Port::Number(n) => format!("Number({})", n),
            gocompat::net::Port::Invalid => "Invalid".to_string(),
            gocompat::net::Port::Service => "Service".to_string(),
        };

        assert_eq!(
            result_str, expected_out,
            "vector {}: port parse mismatch for input {:?}",
            i, input
        );
    }
}
