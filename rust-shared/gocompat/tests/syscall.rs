//! Tests for gocompat::syscall pinned by Go oracle vectors.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic
)]

use std::fs;

#[test]
fn errno_vectors() {
    let vectors_json = fs::read_to_string("tests/vectors/syscall_errno.json")
        .expect("failed to read syscall_errno.json");
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(&vectors_json).expect("failed to parse vectors");

    for (i, v) in vectors.iter().enumerate() {
        let errno = v["in"].as_i64().unwrap() as i32;
        let expected = v["out"].as_str().unwrap();

        let result = gocompat::syscall::errno_text(errno);

        assert_eq!(
            result, expected,
            "vector {}: errno text mismatch for errno {}",
            i, errno
        );
    }
}
