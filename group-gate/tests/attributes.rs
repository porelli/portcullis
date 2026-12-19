//! attributes.rs against the oracle's vectors (tests/vectors/attributes.json):
//! GateTest's attribute documents, seeded mutations and file scenarios.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{b64decode, Scenario};
use group_gate::attributes::{
    attr_encode, parse_user_attributes, AttributesLoader, UserAttributes,
};
use group_gate::pyjson::{py_json_loads, JsonError};
use serde_json::{json, Value};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/attributes.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn headers_json(h: &[(String, String)]) -> Value {
    Value::Array(h.iter().map(|(k, v)| json!([k, v])).collect())
}

fn result_json(a: &UserAttributes) -> Value {
    json!({
        "users": a.users.iter().map(|(u, h)| json!([u, headers_json(h)])).collect::<Vec<_>>(),
        "hosts": a.hosts.iter().map(|(host, per)| {
            json!([host, per.iter().map(|(u, h)| json!([u, headers_json(h)])).collect::<Vec<_>>()])
        }).collect::<Vec<_>>(),
        "declared": a.declared.iter().map(|(host, names)| json!([host, names.iter().collect::<Vec<_>>()])).collect::<Vec<_>>(),
    })
}

#[test]
fn attr_encode_vectors() {
    let v = vectors();
    for c in v["encode"].as_array().unwrap() {
        assert_eq!(attr_encode(s(&c[0])), s(&c[1]), "{:?}", c[0]);
    }
}

#[test]
fn attributes_vectors() {
    let v = vectors();
    let path = s(&v["attr_path"]);
    let (mut ok, mut err, mut unsupported) = (0, 0, 0);
    for c in v["docs"].as_array().unwrap() {
        let text = s(&c["text"]);
        let doc = match py_json_loads(text) {
            Err(JsonError::Python(m)) => {
                assert_eq!(c["json_error"], Value::String(m), "{text}");
                continue;
            }
            Err(JsonError::Unsupported(_)) => {
                assert_eq!(c["unsupported"], Value::Bool(true), "{text}");
                unsupported += 1;
                continue;
            }
            Ok(doc) => doc,
        };
        assert_eq!(c["unsupported"], Value::Bool(false), "{text}");
        let mut logs = Vec::new();
        let got = parse_user_attributes(&doc, path, &mut |l| logs.push(l));
        match got {
            Ok(a) => {
                assert_eq!(result_json(&a), c["result"], "{text}");
                ok += 1;
            }
            Err(e) => {
                assert_eq!(c["error"], Value::String(e.to_string()), "{text}");
                err += 1;
            }
        }
        let want: Vec<&str> = c["logs"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(logs, want, "{text}");
    }
    assert!(
        ok > 800 && err > 600 && unsupported >= 4,
        "{ok} {err} {unsupported}"
    );
}

#[test]
fn attributes_files_vectors() {
    let v = vectors();
    let mut queries = 0;
    for steps in v["scenarios"].as_array().unwrap() {
        let mut sc = Scenario::new("user-attributes.json");
        let mut loader = AttributesLoader::new(&sc.path);
        let mut unsupported = false;
        // The first query after a write Rust refuses logs Rust's line.
        let mut first = false;
        for step in steps.as_array().unwrap() {
            match s(&step["step"]) {
                "write" | "write_bytes" => {
                    sc.write(&b64decode(s(&step["b64"])));
                    unsupported = step["unsupported"].as_bool().unwrap();
                    first = true;
                }
                // The file was never written.
                "missing" => {}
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
                    loader = AttributesLoader::new(&sc.path);
                }
                "query" => {
                    for a in step["answers"].as_array().unwrap() {
                        queries += 1;
                        let mut logs = Vec::new();
                        let got =
                            loader.user_attribute_headers(s(&a["user"]), s(&a["host"]), &mut |l| {
                                logs.push(sc.placeholder(&l))
                            });
                        // `raises`: production Python's handler dies on the
                        // file (RecursionError past its nesting limit, an
                        // uncaught exception: no answer, Traefik's 500);
                        // Rust refuses it (nesting past 127) and denies.
                        let raises = a.get("raises").is_some();
                        if raises {
                            assert_eq!(s(&a["raises"]), "RecursionError", "{a}");
                        }
                        if unsupported || raises {
                            // Python serves the file (or crashes on it);
                            // Rust denies (recorded difference).
                            assert!(got.is_err(), "{a}");
                            if first {
                                assert_eq!(logs.len(), 1, "{a}");
                                assert!(logs[0].starts_with("group-gate: refusing "), "{logs:?}");
                            } else {
                                assert!(logs.is_empty(), "{logs:?}");
                            }
                            first = false;
                            continue;
                        }
                        first = false;
                        assert_eq!(headers_json(&got.unwrap()), a["headers"], "{a}");
                        let want: Vec<&str> = a["logs"].as_array().unwrap().iter().map(s).collect();
                        assert_eq!(logs, want, "{a}");
                    }
                }
                other => panic!("{other}"),
            }
        }
    }
    assert!(queries > 150, "{queries}");
}
