//! JSON nesting depth against production Python (tests/vectors/depth.json,
//! `tests/gate_diff/oracle_depth.py` in the production image; PORTING.md
//! "JSON nesting depth"). In every context group-gate.py parses JSON in
//! (main thread, background thread, handler thread) and for every parser
//! it uses, Python's own limit is above both of this gate's limits (fail
//! closed: this gate never reads what Python's RecursionError refuses),
//! and this gate refuses at each boundary + 1.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use group_gate::pyjson::{
    nesting_depth, py_json_loads, py_json_loads_bytes_marked, py_json_loads_unique_keys, JsonError,
    DEPTH_UNSUPPORTED, MAX_DEPTH, PY_NESTING_FLOOR,
};
use group_gate::session::decode_jwt_payload;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/depth.json")).unwrap()
}

fn doc(kind: &str, n: usize) -> String {
    if kind == "array" {
        format!("{}{}", "[".repeat(n), "]".repeat(n))
    } else {
        format!("{}1{}", "{\"a\": ".repeat(n), "}".repeat(n))
    }
}

fn b64url(s: &str) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let b = s.as_bytes();
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

fn token(kind: &str, n: usize) -> String {
    format!(
        "{}.{}.",
        b64url("{\"alg\": \"none\", \"typ\": \"JWT\"}"),
        b64url(&format!("{{\"x\": {}}}", doc(kind, n - 1)))
    )
}

/// This gate reads an n-deep document with `parser` (None: refuses it as
/// too deep).
fn rust_reads(parser: &str, kind: &str, n: usize) -> bool {
    let d = doc(kind, n);
    let res = match parser {
        "json_text" => py_json_loads(&d).map(|_| ()),
        "json_pairs" => py_json_loads_unique_keys(&d).map(|_| ()),
        "json_bytes" => py_json_loads_bytes_marked(d.as_bytes()).map(|_| ()),
        "jwt" => return decode_jwt_payload(&token(kind, n)).is_ok(),
        other => panic!("{other}"),
    };
    match res {
        Ok(()) => true,
        Err(JsonError::Unsupported(w)) => {
            assert_eq!(w, DEPTH_UNSUPPORTED);
            false
        }
        Err(JsonError::Python(e)) => panic!("{parser}/{kind}/{n}: {e}"),
    }
}

#[test]
fn rust_limits_are_below_python_in_every_context() {
    let v = vectors();
    assert_eq!(v["rust_max_depth"].as_u64().unwrap() as usize, MAX_DEPTH);
    assert_eq!(
        v["rust_nesting_floor"].as_u64().unwrap() as usize,
        PY_NESTING_FLOOR
    );
    let mut rows = 0;
    for (ctx, list) in v["contexts"].as_object().unwrap() {
        for r in list.as_array().unwrap() {
            rows += 1;
            let (parser, kind) = (r["parser"].as_str().unwrap(), r["doc"].as_str().unwrap());
            let limit = r["limit"].as_u64().unwrap() as usize;
            let what = format!("{ctx}/{parser}/{kind}");
            // Fail closed: both of this gate's limits are below Python's.
            assert!(
                limit > PY_NESTING_FLOOR && PY_NESTING_FLOOR > MAX_DEPTH,
                "{what}: {limit}"
            );
            for (n, py) in r["reads"].as_object().unwrap() {
                let n: usize = n.parse().unwrap();
                let py = py.as_bool().unwrap();
                assert_eq!(py, n <= limit, "{what} {n}");
                let rust = rust_reads(parser, kind, n);
                assert_eq!(rust, n <= MAX_DEPTH, "{what} {n}");
                // Rust never reads what Python refuses.
                assert!(!rust || py, "{what} {n}");
            }
        }
    }
    assert_eq!(rows, 3 * 4 * 2);
}

#[test]
fn nesting_depth_counts_brackets_outside_strings() {
    assert_eq!(nesting_depth(b"{}"), 1);
    assert_eq!(nesting_depth(b"1"), 0);
    assert_eq!(nesting_depth(br#"{"a":"[[[[\"[[","b":[[1]]}"#), 3);
    assert_eq!(nesting_depth(doc("array", 5000).as_bytes()), 5000);
    assert_eq!(nesting_depth(doc("object", 4097).as_bytes()), 4097);
}
