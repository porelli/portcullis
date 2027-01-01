//! The vector reader reads the Go oracle's stable JSON (TestStableJSON's
//! literal: sorted keys, 2-space indent, numbers as their literal text,
//! <, >, & escaped as \u003c / \u003e / \u0026, one trailing newline),
//! and fails closed on a missing file or zero vectors.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::Mismatches;

#[test]
fn stable_json_reader() {
    let text = "{\n  \"big\": 12345678901234567890,\n  \"in\": {\n    \"a\": \"\\u003cx\\u003e\",\n    \"z\": 1\n  },\n  \"ok\": true\n}\n";
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["big"].as_u64(), Some(12_345_678_901_234_567_890));
    assert_eq!(v["in"]["a"], "<x>");
    assert_eq!(v["in"]["z"], 1);
    assert_eq!(v["ok"], true);
}

#[test]
#[should_panic(expected = "read tests/vectors/no_such_file.json")]
fn missing_vector_file_fails() {
    common::load("no_such_file.json");
}

fn gz(text: &str) -> Vec<u8> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(text.as_bytes()).unwrap();
    enc.finish().unwrap()
}

#[test]
fn gz_one_member_reads() {
    assert_eq!(common::gunzip_one_member(&gz("{}\n"), "x"), "{}\n");
}

#[test]
#[should_panic(expected = "1 bytes after the gzip member")]
fn gz_trailing_byte_fails() {
    let mut b = gz("{}\n");
    b.push(0);
    common::gunzip_one_member(&b, "x");
}

#[test]
#[should_panic(expected = "bytes after the gzip member")]
fn gz_second_member_fails() {
    let mut b = gz("{}\n");
    b.extend(gz("{}\n"));
    common::gunzip_one_member(&b, "x");
}

#[test]
#[should_panic(expected = "gunzip x")]
fn gz_truncated_fails() {
    let b = gz("{\"a\": 1}\n");
    common::gunzip_one_member(&b[..b.len() - 4], "x");
}

#[test]
#[should_panic(expected = "no vectors checked")]
fn zero_vectors_fail() {
    Mismatches::default().finish("empty");
}
