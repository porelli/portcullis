//! impersonation.rs against the oracle's vectors
//! (tests/vectors/impersonation.json): ImpersonationTest's claims and files,
//! seeded shapes and file scenarios.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{b64decode, Scenario};
use group_gate::impersonation::{
    impersonation_claims, parse_impersonation_doc, valid_reason, valid_username, ImpDoc,
    ImpSession, Impersonation, ImpersonationLoader,
};
use group_gate::pyfmt::py_float_repr;
use group_gate::pyjson::{py_json_loads, JsonError};
use group_gate::pynum::py_float;
use serde_json::{json, Value};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/impersonation.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn t(v: &Value) -> f64 {
    py_float(s(v)).unwrap()
}

fn r(x: Option<f64>) -> Value {
    x.map_or(Value::Null, |f| Value::String(py_float_repr(f)))
}

fn rec(s: &ImpSession) -> Value {
    json!({"id": s.id, "admin": s.admin, "target": s.target, "reason": s.reason,
           "until": r(Some(s.until)), "ended": r(s.ended)})
}

fn summary(d: &ImpDoc) -> Value {
    json!({"allowed": d.allowed, "written": r(Some(d.written)),
           "sessions": d.sessions.iter().map(|(_, x)| rec(x)).collect::<Vec<_>>()})
}

#[test]
fn usernames_and_reasons() {
    let v = vectors();
    for c in v["usernames"].as_array().unwrap() {
        let got = c[0].as_str().is_some_and(valid_username);
        assert_eq!(Value::Bool(got), c[1], "{:?}", c[0]);
    }
    for c in v["reasons"].as_array().unwrap() {
        let got = c[0].as_str().is_some_and(valid_reason);
        assert_eq!(Value::Bool(got), c[1], "{:?}", c[0]);
    }
}

#[test]
fn impersonation_vectors() {
    let v = vectors();
    let mut live = 0;
    for c in v["claims"].as_array().unwrap() {
        let text = s(&c["text"]);
        let claims = match py_json_loads(text) {
            Err(JsonError::Python(m)) => {
                assert_eq!(c["json_error"], Value::String(m), "{text}");
                continue;
            }
            Err(JsonError::Unsupported(_)) => {
                assert_eq!(c["unsupported"], Value::Bool(true), "{text}");
                continue;
            }
            Ok(x) => x,
        };
        let Some(claims) = claims.as_object() else {
            // Python's non-dict branch: (False, None). decode_jwt_payload
            // only ever hands over a dict.
            assert_eq!(c["present"], Value::Bool(false), "{text}");
            assert_eq!(c["imp"], Value::Null, "{text}");
            continue;
        };
        match impersonation_claims(claims) {
            Err(_) => assert_eq!(c["raises"], "OverflowError", "{text}"),
            Ok((present, imp)) => {
                assert_eq!(Value::Bool(present), c["present"], "{text}");
                let got = imp.map_or(Value::Null, |i| {
                    live += 1;
                    json!([i.id, i.admin, py_float_repr(i.until)])
                });
                assert_eq!(got, c["imp"], "{text}");
            }
        }
    }
    assert!(live >= 2);
    let (mut ok, mut err) = (0, 0);
    for c in v["docs"].as_array().unwrap() {
        let text = s(&c["text"]);
        let doc = match py_json_loads(text) {
            Err(JsonError::Python(m)) => {
                assert_eq!(c["json_error"], Value::String(m), "{text}");
                continue;
            }
            Err(JsonError::Unsupported(_)) => {
                assert_eq!(c["unsupported"], Value::Bool(true), "{text}");
                continue;
            }
            Ok(x) => x,
        };
        match parse_impersonation_doc(&doc) {
            Ok(d) => {
                ok += 1;
                assert_eq!(summary(&d), c["result"], "{text}");
            }
            Err(e) => {
                err += 1;
                assert_eq!(Value::String(e), c["error"], "{text}");
            }
        }
    }
    assert!(ok > 200 && err > 1000, "{ok} {err}");
}

/// Rust's text where production Python logs `(RecursionError)`.
const RUST_DEPTH: &str =
    "(nesting deeper than 127 levels: json.loads accepts it, this gate does not)";

#[test]
fn impersonation_file_vectors() {
    let v = vectors();
    let mut answers = 0;
    for steps in v["scenarios"].as_array().unwrap() {
        let mut sc = Scenario::new("impersonation.json");
        let mut loader = ImpersonationLoader::new(&sc.path);
        let mut unsupported = false;
        let mut first = false;
        for step in steps.as_array().unwrap() {
            match s(&step["step"]) {
                "write" | "write_bytes" => {
                    sc.write(&b64decode(s(&step["b64"])));
                    unsupported = step["unsupported"].as_bool().unwrap();
                    first = unsupported;
                }
                "remove" => {
                    sc.remove();
                    unsupported = false;
                }
                "mkdir" => {
                    sc.mkdir();
                    unsupported = false;
                }
                "under_file" => {
                    sc.under_file();
                    unsupported = false;
                    loader = ImpersonationLoader::new(&sc.path);
                }
                "load" => {
                    let mut logs = Vec::new();
                    let got = loader.load_impersonation_file(t(&step["now"]), &mut |l| {
                        logs.push(sc.placeholder(&l))
                    });
                    if unsupported {
                        assert!(got.is_none(), "{step}");
                        assert_eq!(logs.len(), usize::from(first), "{logs:?}");
                        first = false;
                        continue;
                    }
                    assert_eq!(
                        got.map_or(Value::Null, |d| summary(&d)),
                        step["result"],
                        "{step}"
                    );
                    // Past production Python's nesting limit json.load raises
                    // RecursionError (logged by its class name); Rust refused
                    // the file already past 127 levels and says so instead.
                    let want: Vec<String> = step["logs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|l| s(l).replace("(RecursionError)", RUST_DEPTH))
                        .collect();
                    assert_eq!(logs, want, "{step}");
                }
                "live" => {
                    assert!(!unsupported);
                    for a in step["answers"].as_array().unwrap() {
                        answers += 1;
                        let imp = Impersonation {
                            id: s(&a["imp"][0]).to_string(),
                            admin: s(&a["imp"][1]).to_string(),
                            until: t(&a["imp"][2]),
                        };
                        let mut logs = Vec::new();
                        let got = loader.live_impersonation(
                            &imp,
                            s(&a["user"]),
                            t(&a["now"]),
                            &mut |l| logs.push(sc.placeholder(&l)),
                        );
                        assert_eq!(got.as_ref().map_or(Value::Null, rec), a["rec"], "{a}");
                        let want: Vec<&str> = a["logs"].as_array().unwrap().iter().map(s).collect();
                        assert_eq!(logs, want, "{a}");
                    }
                }
                other => panic!("{other}"),
            }
        }
    }
    assert!(answers > 300);
}
