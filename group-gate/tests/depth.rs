//! JSON nesting depth against production Python (tests/vectors/depth.json,
//! fixed data: written by `tests/gate_diff/oracle_depth.py` in the
//! production image, deleted in plan Task 20; PORTING.md "JSON nesting
//! depth").
//!
//! Python's own limit is host-dependent (~7000 levels), so the vectors hold
//! no exact number: the oracle refused to write them unless it was at
//! least `python_min_limit` (4096 + 1024) in every context on the machine
//! that generated them. What is checked here, per context and parser:
//!
//! - valid documents: this gate reads exactly up to `MAX_DEPTH` (127) and
//!   never reads what Python refuses;
//! - invalid documents (fix round 2, N1): up to 127 this gate's error is
//!   Python's ValueError text exactly; past 127 it refuses the text as too
//!   deep (`DEPTH_INVALID_UNSUPPORTED`), so where Python raises
//!   RecursionError (`far`) this gate never takes the ordinary
//!   "corrupt / ValueError" path;
//! - the portal (N3): past `PY_NESTING_FLOOR` `load_portal_apps` fails
//!   like Python's RecursionError, never "no apps".

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use group_gate::pages::PageError;
use group_gate::policy::load_portal_apps;
use group_gate::pyjson::{
    nesting_depth, py_json_loads, py_json_loads_bytes_marked, py_json_loads_unique_keys, JsonError,
    DEPTH_INVALID_UNSUPPORTED, DEPTH_UNSUPPORTED, MAX_DEPTH, PY_NESTING_FLOOR,
};
use group_gate::session::decode_jwt_payload;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/depth.json")).unwrap()
}

fn valid_doc(kind: &str, n: usize) -> String {
    if kind == "array" {
        format!("{}{}", "[".repeat(n), "]".repeat(n))
    } else {
        format!("{}1{}", "{\"a\": ".repeat(n), "}".repeat(n))
    }
}

/// oracle_depth.py's `invalid_doc`.
fn invalid_doc(kind: &str, shape: &str, n: usize) -> String {
    let open = if kind == "array" { "[" } else { "{\"a\": " };
    match (shape, kind) {
        ("in_object_value", _) => format!("{{\"users\": {}", open.repeat(n - 1)),
        ("truncated", _) => open.repeat(n),
        ("bad_tail", "array") => format!("{}{}}}", "[".repeat(n), "]".repeat(n - 1)),
        ("bad_tail", _) => format!("{}1{}]", open.repeat(n), "}".repeat(n - 1)),
        ("bad_token", "array") => format!("{}x{}", "[".repeat(n), "]".repeat(n)),
        ("bad_token", _) => format!("{}x{}", open.repeat(n), "}".repeat(n)),
        other => panic!("{other:?}"),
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

/// oracle_depth.py's `token`: the payload is `{"x": <text>}`.
fn token(text: &str) -> String {
    format!(
        "{}.{}.",
        b64url("{\"alg\": \"none\", \"typ\": \"JWT\"}"),
        b64url(&format!("{{\"x\": {text}}}"))
    )
}

/// What this gate does with `text` (jwt: the payload's inner value).
#[derive(Debug, PartialEq)]
enum Rust {
    Reads,
    /// Python's ValueError, with its text (jwt: no claims, PyJWT's
    /// DecodeError).
    PyError(String),
    TooDeep,
    TooDeepInvalid,
}

fn rust(parser: &str, text: &str) -> Rust {
    let res = match parser {
        "json_text" => py_json_loads(text).map(|_| ()),
        "json_pairs" => py_json_loads_unique_keys(text).map(|_| ()),
        "json_bytes" => py_json_loads_bytes_marked(text.as_bytes()).map(|_| ()),
        "jwt" => {
            return match decode_jwt_payload(&token(text)) {
                Ok(c) if c.is_empty() => Rust::PyError(String::new()),
                Ok(_) => Rust::Reads,
                // ClaimsUnreadable: why, from the payload itself.
                Err(_) => match py_json_loads(&format!("{{\"x\": {text}}}")) {
                    Err(JsonError::Unsupported(w)) if w == DEPTH_UNSUPPORTED => Rust::TooDeep,
                    Err(JsonError::Unsupported(w)) if w == DEPTH_INVALID_UNSUPPORTED => {
                        Rust::TooDeepInvalid
                    }
                    other => panic!("jwt: claims refused, payload {other:?}"),
                },
            };
        }
        other => panic!("{other}"),
    };
    match res {
        Ok(()) => Rust::Reads,
        Err(JsonError::Unsupported(w)) if w == DEPTH_UNSUPPORTED => Rust::TooDeep,
        Err(JsonError::Unsupported(w)) if w == DEPTH_INVALID_UNSUPPORTED => Rust::TooDeepInvalid,
        Err(JsonError::Unsupported(w)) => panic!("{parser}: {w}"),
        Err(JsonError::Python(e)) => Rust::PyError(e),
    }
}

fn header(v: &Value) -> (usize, usize) {
    assert_eq!(v["rust_max_depth"].as_u64().unwrap() as usize, MAX_DEPTH);
    assert_eq!(
        v["rust_nesting_floor"].as_u64().unwrap() as usize,
        PY_NESTING_FLOOR
    );
    let min = v["python_min_limit"].as_u64().unwrap() as usize;
    let far = v["far"].as_u64().unwrap() as usize;
    // Fail closed: both of this gate's limits are below the least Python
    // limit the oracle accepts on any machine.
    assert!(min > PY_NESTING_FLOOR && PY_NESTING_FLOOR > MAX_DEPTH && far > min);
    (min, far)
}

#[test]
fn valid_documents_rust_limits_are_below_python_in_every_context() {
    let v = vectors();
    let (min, far) = header(&v);
    let mut rows = 0;
    for (ctx, c) in v["contexts"].as_object().unwrap() {
        for r in c["valid"].as_array().unwrap() {
            rows += 1;
            let (parser, kind) = (r["parser"].as_str().unwrap(), r["doc"].as_str().unwrap());
            for (n, py) in r["outcomes"].as_object().unwrap() {
                let n: usize = n.parse().unwrap();
                let what = format!("{ctx}/{parser}/{kind}/{n}");
                let py = py.as_str().unwrap();
                assert_eq!(py == "reads", n < min, "{what}: {py}");
                assert_eq!(py == "recursion", n == far, "{what}: {py}");
                let text = valid_doc(kind, if parser == "jwt" { n - 1 } else { n });
                let got = rust(parser, &text);
                let want = if n <= MAX_DEPTH {
                    Rust::Reads
                } else {
                    Rust::TooDeep
                };
                assert_eq!(got, want, "{what}");
            }
        }
    }
    assert_eq!(rows, 3 * 4 * 2);
}

#[test]
fn invalid_documents_past_127_are_refused_as_too_deep() {
    let v = vectors();
    let (min, far) = header(&v);
    let (mut rows, mut recursion) = (0, 0);
    for (ctx, c) in v["contexts"].as_object().unwrap() {
        for r in c["invalid"].as_array().unwrap() {
            rows += 1;
            let (parser, kind, shape) = (
                r["parser"].as_str().unwrap(),
                r["doc"].as_str().unwrap(),
                r["shape"].as_str().unwrap(),
            );
            for (n, py) in r["outcomes"].as_object().unwrap() {
                let n: usize = n.parse().unwrap();
                let what = format!("{ctx}/{parser}/{kind}/{shape}/{n}");
                let py = py.as_str().unwrap();
                let text = invalid_doc(kind, shape, if parser == "jwt" { n - 1 } else { n });
                let got = rust(parser, &text);
                if py == "recursion" {
                    // The N1 case: Python's RecursionError, never this
                    // gate's ordinary error path.
                    recursion += 1;
                    assert_eq!(n, far, "{what}");
                    assert_eq!(got, Rust::TooDeepInvalid, "{what}");
                    continue;
                }
                assert!(n < min, "{what}: {py}");
                if n > MAX_DEPTH {
                    assert_eq!(got, Rust::TooDeepInvalid, "{what}: python {py}");
                } else if parser == "jwt" {
                    assert!(py.starts_with("decode_error: "), "{what}: {py}");
                    assert_eq!(got, Rust::PyError(String::new()), "{what}");
                } else {
                    let msg = py.strip_prefix("value_error: ").unwrap();
                    assert_eq!(got, Rust::PyError(msg.to_string()), "{what}");
                }
            }
        }
    }
    assert_eq!(rows, 3 * 4 * 2 * 4);
    assert_eq!(recursion, rows);
}

#[test]
fn portal_past_the_floor_fails_like_pythons_recursion_error() {
    let v = vectors();
    header(&v);
    let dir = std::env::temp_dir().join(format!("gg-depth-portal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("portal-apps.json");
    let head = "{\"version\": 1, \"apps\": [{\"name\": \"A\", \"urls\": [{\"url\": \"https://a.example.com/\"}]}], \"x\": ";
    let mut rows = 0;
    for r in v["portal"].as_array().unwrap() {
        rows += 1;
        let (valid, n) = (
            r["valid"].as_bool().unwrap(),
            r["depth"].as_u64().unwrap() as usize,
        );
        let py = r["outcome"].as_str().unwrap();
        let text = if valid {
            format!("{head}{}}}", valid_doc("array", n - 1))
        } else {
            format!("{head}{}", "[".repeat(n - 1))
        };
        std::fs::write(&path, &text).unwrap();
        let got = load_portal_apps(path.to_str().unwrap());
        let what = format!("valid={valid} depth={n}: python {py}");
        if n > PY_NESTING_FLOOR {
            assert_eq!(
                got.as_ref().err(),
                Some(&PageError::RecursionError),
                "{what}"
            );
            continue;
        }
        assert_ne!(py, "recursion", "{what}");
        let (apps, _) = got.unwrap();
        if valid && n <= MAX_DEPTH {
            assert_eq!(py, "apps: 1", "{what}");
            assert_eq!(apps.map(|a| a.len()), Some(1), "{what}");
        } else {
            // Python: no apps (invalid) or the apps (valid, 128..4096):
            // this gate shows none either way (stricter).
            assert!(apps.is_none(), "{what}");
        }
    }
    assert_eq!(rows, 14);
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn nesting_depth_counts_brackets_outside_strings() {
    assert_eq!(nesting_depth(b"{}"), 1);
    assert_eq!(nesting_depth(b"1"), 0);
    assert_eq!(nesting_depth(br#"{"a":"[[[[\"[[","b":[[1]]}"#), 3);
    assert_eq!(nesting_depth(valid_doc("array", 5000).as_bytes()), 5000);
    assert_eq!(nesting_depth(valid_doc("object", 4097).as_bytes()), 4097);
}
