//! policy.rs against the oracle's vectors (tests/vectors/policy.json): every
//! policy file of PolicyHostsTest / PolicyExpiringTest / SigninV6Test /
//! BrandingTest, seeded mutations of a full v7 file and malformed JSON,
//! read through `PolicyLoader` from a real file; `_parse_rfc3339`; the
//! portal file; and the reload cache (truncated file, recovery).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use base64_free::decode_b64;
use group_gate::metrics::{Gauges, Metrics};
use group_gate::policy::{
    deny_policy, load_policy_file, load_portal_apps, portal_file, validate_policy_doc,
    PolicyLoader, PolicyState, POLICY_VERSION,
};
use group_gate::policy_error::PolicyError;
use group_gate::pydatetime::parse_rfc3339;
use group_gate::pyfmt::{py_float_repr, py_repr_value};
use group_gate::pyjson::{py_json_loads, PyValue, DEPTH_INVALID_UNSUPPORTED};
use group_gate::rules::{Rule, METHOD_IDS};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// A tiny base64 decoder (no dev-dependency for it).
mod base64_free {
    pub fn decode_b64(s: &str) -> Vec<u8> {
        let val = |c: u8| -> u32 {
            match c {
                b'A'..=b'Z' => (c - b'A') as u32,
                b'a'..=b'z' => (c - b'a' + 26) as u32,
                b'0'..=b'9' => (c - b'0' + 52) as u32,
                b'+' => 62,
                b'/' => 63,
                _ => panic!("bad base64"),
            }
        };
        let bytes: Vec<u8> = s.bytes().filter(|&c| c != b'=').collect();
        let mut out = Vec::new();
        for chunk in bytes.chunks(4) {
            let mut acc = 0u32;
            for (i, &c) in chunk.iter().enumerate() {
                acc |= val(c) << (18 - 6 * i);
            }
            let n = chunk.len() * 6 / 8;
            for i in 0..n {
                out.push((acc >> (16 - 8 * i)) as u8);
            }
        }
        out
    }
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/policy.json")).unwrap()
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A fresh, empty directory under the system temp dir.
fn temp_dir() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("gg-policy-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Like the Hub: temp file + rename.
fn write_atomic(path: &std::path::Path, data: &[u8]) {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

fn rule_value(rule: &Rule) -> Value {
    match rule {
        Rule::Method(m) => json!(m.id()),
        Rule::Any(items) => {
            json!({"op": "any", "items": items.iter().map(rule_value).collect::<Vec<_>>()})
        }
        Rule::All(items) => {
            json!({"op": "all", "items": items.iter().map(rule_value).collect::<Vec<_>>()})
        }
    }
}

fn case_bytes(case: &Value) -> Option<Vec<u8>> {
    if case.get("missing").is_some() {
        return None;
    }
    Some(match case.get("text") {
        Some(t) => t.as_str().unwrap().as_bytes().to_vec(),
        None => decode_b64(case["b64"].as_str().unwrap()),
    })
}

fn policy_errors_total(metrics: &Metrics) -> String {
    let text = metrics.render(&Gauges {
        crl: None,
        revoked_file_serials: None,
    });
    text.lines()
        .find(|l| l.starts_with("group_gate_policy_load_errors_total "))
        .unwrap()
        .to_string()
}

#[test]
fn policy_vectors() {
    let v = vectors();
    let domain = v["domain"].as_str().unwrap();
    let hosts: Vec<&str> = v["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap())
        .collect();
    let queries = v["expired_queries"].as_array().unwrap();
    let dir = temp_dir();
    let path = dir.join("policy.json");
    let path_s = path.to_str().unwrap();
    let (mut ok, mut refused, mut unsupported) = (0, 0, 0);
    for (i, case) in v["cases"].as_array().unwrap().iter().enumerate() {
        match case_bytes(case) {
            Some(data) => std::fs::write(&path, data).unwrap(),
            None => {
                let _ = std::fs::remove_file(&path);
            }
        }
        let loader = PolicyLoader::new(path_s, domain);
        let state = load_policy_file(&loader);
        let what = format!(
            "case {i}: {}",
            case.get("text").map(|t| t.to_string()).unwrap_or_default()
        );
        let what: String = what.chars().take(300).collect();
        if case["unsupported"] == json!(true) {
            unsupported += 1;
            match state {
                PolicyState::Unavailable(PolicyError::JsonUnsupported { .. }) => {}
                other => panic!("{what}: want JsonUnsupported, got {other:?}"),
            }
            continue;
        }
        let want = case["load"].as_str().unwrap();
        // json.loads refuses it after nesting past 127: refused as too deep
        // (fix round 2, N1); `null` = the oracle can't place the error.
        let too_deep = |s: &PolicyState| {
            matches!(s, PolicyState::Unavailable(PolicyError::JsonUnsupported { what })
                if *what == DEPTH_INVALID_UNSUPPORTED)
        };
        if case.get("too_deep") == Some(&json!(true)) {
            refused += 1;
            assert!(too_deep(&state), "{what}: want too deep, got {state:?}");
            continue;
        }
        if case.get("too_deep") == Some(&Value::Null) && too_deep(&state) {
            refused += 1;
            continue;
        }
        if want != "ok" {
            refused += 1;
            match &state {
                PolicyState::Unavailable(e) => {
                    assert_eq!(
                        e.to_string(),
                        want.replace("<POLICY_FILE>", path_s),
                        "{what}"
                    )
                }
                PolicyState::Ready(_) => panic!("{what}: Python refuses ({want}), Rust accepted"),
            }
            continue;
        }
        ok += 1;
        let policy = match &state {
            PolicyState::Ready(p) => p.clone(),
            PolicyState::Unavailable(e) => panic!("{what}: Python accepts, Rust refused: {e}"),
        };
        let ids = |set: group_gate::rules::MethodSet| -> Value { json!(set.ids()) };
        assert_eq!(ids(policy.methods()), case["methods"], "{what}");
        assert_eq!(
            policy.default_template(),
            case["default"].as_str().unwrap(),
            "{what}"
        );
        assert_eq!(json!(policy.add_stronger()), case["add_stronger"], "{what}");
        for (user, ms) in case["people"].as_object().unwrap() {
            assert_eq!(
                ids(policy.people(user).unwrap()),
                *ms,
                "{what} people {user}"
            );
        }
        assert_eq!(policy.people("nobody-here"), None);
        assert_eq!(
            json!(policy.extra_domains()),
            case["extra_domains"],
            "{what}"
        );
        for h in &hosts {
            let kind = policy.host_kind(h).map(|k| k.as_str());
            let rule = policy.rule_for_host(h).map(rule_value);
            assert_eq!(json!([kind, rule]), case["hosts"][*h], "{what} host {h}");
        }
        match case.get("expiring_error") {
            Some(err) => {
                assert_eq!(
                    policy.expiring_entries().unwrap_err().to_string(),
                    err.as_str().unwrap(),
                    "{what}"
                );
                assert!(policy.expired_groups("bob", 0.0).is_err());
            }
            None => {
                let entries: Vec<Value> = policy
                    .expiring_entries()
                    .unwrap()
                    .iter()
                    .map(|e| json!([e.user, e.group, py_float_repr(e.at)]))
                    .collect();
                assert_eq!(json!(entries), case["expiring"], "{what}");
                for (q, want) in queries.iter().zip(case["expired"].as_array().unwrap()) {
                    let got = policy
                        .expired_groups(q[0].as_str().unwrap(), q[1].as_f64().unwrap())
                        .unwrap();
                    assert_eq!(json!(got), *want, "{what} expired {q}");
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        ok >= 200 && refused >= 900 && unsupported >= 15,
        "{ok} {refused} {unsupported}"
    );
}

#[test]
fn rfc3339_vectors() {
    let v = vectors();
    for c in v["rfc3339"].as_array().unwrap() {
        let text = c[0].as_str().unwrap();
        let got = parse_rfc3339(text);
        match &c[1] {
            Value::String(want) => assert_eq!(
                got.map(py_float_repr).as_deref(),
                Ok(want.as_str()),
                "{text:?}"
            ),
            want => assert_eq!(
                got,
                Err(want["error"].as_str().unwrap().to_string()),
                "{text:?}"
            ),
        }
    }
}

#[test]
fn portal_vectors() {
    let v = vectors();
    let dir = temp_dir();
    let path = dir.join("portal-apps.json");
    for case in v["portal"].as_array().unwrap() {
        match case.get("text") {
            Some(t) => std::fs::write(&path, t.as_str().unwrap()).unwrap(),
            None => {
                let _ = std::fs::remove_file(&path);
            }
        }
        let (apps, domains) = load_portal_apps(path.to_str().unwrap()).unwrap();
        let what = case.get("text").cloned().unwrap_or(Value::Null);
        assert_eq!(json!(domains), case["domains"], "{what}");
        if case.get("unsupported") == Some(&json!(true)) {
            // json.loads accepts it; the Rust gate shows nothing (stricter).
            assert!(apps.is_none(), "{what}");
            continue;
        }
        let got = apps.map(|a| {
            py_repr_value(&PyValue::Array(
                a.into_iter().map(PyValue::Object).collect(),
            ))
        });
        assert_eq!(json!(got), case["apps"], "{what}");
    }
    let _ = std::fs::remove_dir_all(&dir);
    for c in v["portal_file"].as_array().unwrap() {
        assert_eq!(
            portal_file(None, c[0].as_str().unwrap()),
            c[1].as_str().unwrap(),
            "{c}"
        );
    }
    assert_eq!(portal_file(Some("/x/y.json"), "/a/b.json"), "/x/y.json");
}

/// The full v7 document of the oracle (`source: full`).
fn full_text() -> String {
    let v = vectors();
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["source"] == "full")
        .unwrap()["text"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn truncated_policy_denies_then_recovers() {
    let dir = temp_dir();
    let path = dir.join("policy.json");
    let loader = PolicyLoader::new(path.to_str().unwrap(), "example.com");
    let metrics = Metrics::new();
    let full = full_text();

    // Half a valid file: unavailable, every request denied and counted.
    write_atomic(&path, &full.as_bytes()[..full.len() / 2]);
    let state = loader.load();
    let PolicyState::Unavailable(err) = &state else {
        panic!("half a file loaded");
    };
    assert!(
        err.to_string().starts_with("cannot read policy file: "),
        "{err}"
    );
    assert_eq!(
        policy_errors_total(&metrics),
        "group_gate_policy_load_errors_total 0"
    );
    let log = deny_policy(&metrics, "bob", "grafana.example.com", &err.to_string());
    assert_eq!(
        log,
        format!("DENIED user=bob host=grafana.example.com reason=malformed policy: {err}")
    );
    assert_eq!(
        policy_errors_total(&metrics),
        "group_gate_policy_load_errors_total 1"
    );
    // Not cached: the same broken file is read (and refused) again.
    assert!(matches!(loader.load(), PolicyState::Unavailable(_)));

    // The whole file: ready; unchanged (inode, mtime, size) = the cached one.
    write_atomic(&path, full.as_bytes());
    let first = match loader.load() {
        PolicyState::Ready(p) => p,
        PolicyState::Unavailable(e) => panic!("{e}"),
    };
    assert!(first.rule_for_host("grafana.example.com").is_some());
    let PolicyState::Ready(again) = loader.load() else {
        panic!()
    };
    assert!(Arc::ptr_eq(&first, &again));

    // A read failure after a good load: no fall-back to the last good file.
    write_atomic(&path, b"{\"version\": 7,");
    assert!(matches!(loader.load(), PolicyState::Unavailable(_)));
    // A valid but refused file is cached as refused.
    write_atomic(&path, br#"{"version": 6}"#);
    let PolicyState::Unavailable(e) = loader.load() else {
        panic!()
    };
    assert_eq!(
        e.to_string(),
        "policy file version 6 is not supported (only 7)"
    );
    // Gone: the Hub has not published one.
    std::fs::remove_file(&path).unwrap();
    let PolicyState::Unavailable(e) = loader.load() else {
        panic!()
    };
    assert_eq!(
        e.to_string(),
        format!(
            "no policy file ({}): the Hub has not published one",
            path.display()
        )
    );
    // Back: ready again (a new inode).
    write_atomic(&path, full.as_bytes());
    assert!(matches!(loader.load(), PolicyState::Ready(_)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn directory_and_unreadable_files() {
    let dir = temp_dir();
    let loader = PolicyLoader::new(dir.to_str().unwrap(), "example.com");
    let PolicyState::Unavailable(e) = loader.load() else {
        panic!()
    };
    assert_eq!(
        e.to_string(),
        format!(
            "cannot read policy file: [Errno 21] Is a directory: '{}'",
            dir.display()
        )
    );
    // A path through a regular file: ENOTDIR at stat, not "missing".
    let file = dir.join("f");
    std::fs::write(&file, b"{}").unwrap();
    let below = file.join("policy.json");
    let loader = PolicyLoader::new(below.to_str().unwrap(), "example.com");
    let PolicyState::Unavailable(e) = loader.load() else {
        panic!()
    };
    assert_eq!(
        e.to_string(),
        format!(
            "cannot read policy file: [Errno 20] Not a directory: '{}'",
            below.display()
        )
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn policy_comes_only_from_validation() {
    assert_eq!(POLICY_VERSION, 7);
    let doc = py_json_loads(&full_text()).unwrap();
    let policy = validate_policy_doc(&doc, "example.com").unwrap();
    assert_eq!(policy.doc(), &doc);
    assert_eq!(policy.domain(), "example.com");
    assert_eq!(policy.methods().ids().len(), 6);
    // Another domain: the `core` keys aren't its gated core hosts.
    assert!(validate_policy_doc(&doc, "example.org")
        .unwrap_err()
        .starts_with("'core' has keys that are not gated core hosts"));
    // No domain at all: no gated core host exists, `core` can't validate.
    assert!(validate_policy_doc(&doc, "").is_err());
    let _ = METHOD_IDS;
}

#[test]
fn version_messages_keep_python_numbers() {
    for (text, want) in [
        ("-0", "0"),
        (
            "1000000000000000000000000000000",
            "1000000000000000000000000000000",
        ),
        ("1e400", "inf"),
        ("7.0", "7.0"),
        ("7e0", "7.0"),
        ("-0.0", "-0.0"),
        ("true", "True"),
        ("\"7\"", "'7'"),
    ] {
        let doc = py_json_loads(&format!("{{\"version\": {text}}}")).unwrap();
        assert_eq!(
            validate_policy_doc(&doc, "example.com").unwrap_err(),
            format!("policy file version {want} is not supported (only 7)")
        );
    }
}

/// Fix round 1 (C1): serde_json's `arbitrary_precision` read an object
/// whose only key is `"$serde_json::private::Number"` as a number; here it
/// is the dict json.loads gives, so the version check refuses it.
#[test]
fn serde_magic_key_is_a_dict() {
    for key in [
        "$serde_json::private::Number",
        "$serde_json::private::\\u004eumber",
    ] {
        let doc = py_json_loads(&format!("{{\"version\": {{\"{key}\": \"7\"}}}}")).unwrap();
        assert_eq!(
            validate_policy_doc(&doc, "example.com").unwrap_err(),
            "policy file version {'$serde_json::private::Number': '7'} \
             is not supported (only 7)"
        );
    }
}

/// The crate rule: every JSON parse in src/ goes through pyjson (Python
/// `json.loads` semantics); no `serde_json::from_*` in production code.
/// Test modules (after a file's first `#[cfg(test)]`) may read vectors.
#[test]
fn no_serde_json_parse_in_src() {
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut stack = vec![PathBuf::from(src)];
    let mut checked = 0;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let prod = text.split("#[cfg(test)]").next().unwrap();
            checked += 1;
            // pyjson.rs included: it has its own scanner, no serde parse.
            for needle in ["serde_json::from_", "from_str::<", "Deserializer"] {
                assert!(
                    !prod.contains(needle),
                    "{}: `{needle}` outside a test module (parse through pyjson)",
                    path.display()
                );
            }
        }
    }
    assert!(checked >= 10, "{checked} files");
}
