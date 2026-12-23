//! rules.rs against the oracle's vectors (tests/vectors/rules.json), the
//! shared sign-in vectors (tests/signin_vectors.json, read directly), the
//! oauth2-proxy pc_method allow list, and the rule asserts of SigninV6Test /
//! SigninPart2Test (tests/test_group_gate.py).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::mem_forget
)]

use group_gate::pyfmt::py_repr_value;
use group_gate::pyjson::{py_json_loads, JsonError, PyMap, PyValue};
use group_gate::rules::{
    alternatives, amr_strings, choose_stepup, held_cert_methods, rule_satisfied, session_methods,
    validate_rule, Method, MethodSet, Rule, METHODS, METHOD_IDS, RULE_MAX_DEPTH, RULE_MAX_ITEMS,
    RULE_MAX_LEAVES, STEPUP_METHODS,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

/// A vector / `json!` value as the gate sees it (`json.loads`' value).
fn py(v: &Value) -> PyValue {
    PyValue::from_serde(v).unwrap()
}

fn validate(v: &Value, methods: MethodSet) -> Result<Rule, String> {
    validate_rule(&py(v), methods)
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/rules.json")).unwrap()
}

fn mask(v: &Value) -> MethodSet {
    let bits = v.as_u64().unwrap();
    assert!(bits < 128, "mask {bits}");
    MethodSet::from_bits(bits as u8)
}

fn set(ids: &[&str]) -> MethodSet {
    ids.iter().map(|id| Method::from_id(id).unwrap()).collect()
}

fn valid(rule: Value) -> Rule {
    validate(&rule, MethodSet::ALL).unwrap()
}

#[test]
fn tables_match_python() {
    let v = vectors();
    let ids: Vec<&str> = v["method_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(ids, METHOD_IDS);
    assert_eq!(METHODS.map(Method::id), METHOD_IDS);
    let amr = v["amr_to_method"].as_object().unwrap();
    assert_eq!(amr.len(), 7);
    for (a, id) in amr {
        assert_eq!(Method::from_amr(a).map(Method::id), id.as_str());
    }
    for (id, t) in v["tenths"].as_object().unwrap() {
        assert_eq!(
            u64::from(Method::from_id(id).unwrap().strength_tenths()),
            t.as_u64().unwrap()
        );
    }
    let stepup: BTreeSet<&str> = v["stepup_methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(stepup, STEPUP_METHODS.iter().copied().collect());
    assert_eq!(stepup.len(), STEPUP_METHODS.len());
    assert_eq!(
        v["limits"],
        json!([RULE_MAX_DEPTH, RULE_MAX_ITEMS, RULE_MAX_LEAVES])
    );
}

#[test]
fn rules_vectors() {
    let v = vectors();
    let triples: Vec<(MethodSet, Option<MethodSet>, MethodSet)> = v["evals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let set_up = if t[1].is_null() {
                None
            } else {
                Some(mask(&t[1]))
            };
            (mask(&t[0]), set_up, mask(&t[2]))
        })
        .collect();
    assert_eq!(triples.len(), 20);
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 2000, "{} cases", cases.len());
    let (mut ok, mut refused, mut evaluated) = (0, 0, 0);
    for (n, c) in cases.iter().enumerate() {
        let rule = &c["rule"];
        let got = validate(rule, MethodSet::ALL);
        let want = c["error"].as_str();
        assert_eq!(
            got.as_ref().err().map(String::as_str),
            want,
            "case {n}: {rule}"
        );
        let got_on = validate(rule, mask(&c["on"]));
        assert_eq!(
            got_on.as_ref().err().map(String::as_str),
            c["error_on"].as_str(),
            "case {n} on {}: {rule}",
            c["on"]
        );
        let Ok(r) = got else {
            refused += 1;
            continue;
        };
        ok += 1;
        let alts: Vec<u64> = alternatives(&r)
            .into_iter()
            .map(|a| u64::from(a.bits()))
            .collect();
        let want_alts: Vec<u64> = c["alternatives"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_u64().unwrap())
            .collect();
        assert_eq!(alts, want_alts, "case {n}: {rule}");
        let tokens: Vec<&str> = c["evals"].as_str().unwrap().split(' ').collect();
        assert_eq!(tokens.len(), triples.len());
        for ((have, set_up, held), token) in triples.iter().zip(tokens) {
            let (sat, pc) = token.split_once('/').unwrap();
            assert_eq!(
                rule_satisfied(&r, *have),
                sat == "1",
                "case {n} have {have:?}: {rule}"
            );
            let want_pc = if pc == "-" { None } else { Some(pc) };
            assert_eq!(
                choose_stepup(&r, *have, *set_up, *held).as_deref(),
                want_pc,
                "case {n} {have:?} {set_up:?} {held:?}: {rule}"
            );
            evaluated += 1;
        }
    }
    assert!(ok >= 800 && refused >= 800, "ok {ok} refused {refused}");
    assert!(evaluated >= 16000);
}

#[test]
fn amr_vectors() {
    let v = vectors();
    let a = &v["amr"];
    let enabled: Vec<MethodSet> = a["enabled"].as_array().unwrap().iter().map(mask).collect();
    let bound: Vec<MethodSet> = a["bound"].as_array().unwrap().iter().map(mask).collect();
    for c in a["cases"].as_array().unwrap() {
        let amr = amr_strings(&py(&c["amr"]));
        assert_eq!(held_cert_methods(&amr), mask(&c["held"]), "{}", c["amr"]);
        for (i, e) in enabled.iter().enumerate() {
            for (j, b) in bound.iter().enumerate() {
                assert_eq!(
                    session_methods(&amr, *e, *b),
                    mask(&c["session"][i][j]),
                    "{} {e:?} {b:?}",
                    c["amr"]
                );
            }
        }
    }
}

/// SigninV6Test.test_shared_vectors, reading tests/signin_vectors.json itself.
#[test]
fn signin_vectors_json() {
    let text = std::fs::read_to_string(format!("{REPO}/tests/signin_vectors.json")).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["version"], json!(1));
    let (mut evaluated, mut rejects, mut saw_inv) = (0, 0, false);
    for c in doc["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        if c.get("reject").and_then(Value::as_bool) == Some(true) {
            rejects += 1;
            assert!(validate(&c["compiled"], MethodSet::ALL).is_err(), "{name}");
            continue;
        }
        if c.get("error").is_some() {
            continue; // compiling is the Hub's
        }
        evaluated += 1;
        let on: MethodSet = c["on"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| Method::from_id(m.as_str().unwrap()).unwrap())
            .collect();
        let rule = validate(&c["compiled"], on).unwrap_or_else(|e| panic!("{name}: {e}"));
        let have_amr: Vec<String> = c["have"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        saw_inv |= have_amr.iter().any(|x| x == "inv");
        let bound = set(&["yubikey_cert", "browser_cert"]);
        let have = session_methods(&have_amr, MethodSet::ALL, bound);
        let satisfied = c["satisfied"].as_bool().unwrap();
        assert_eq!(rule_satisfied(&rule, have), satisfied, "{name}");
        let got = alternatives(&rule);
        let got_set: BTreeSet<u8> = got.iter().map(|a| a.bits()).collect();
        let want: BTreeSet<u8> = c["alternatives"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                a.as_array()
                    .unwrap()
                    .iter()
                    .map(|m| Method::from_id(m.as_str().unwrap()).unwrap())
                    .collect::<MethodSet>()
                    .bits()
            })
            .collect();
        assert_eq!(got_set, want, "{name}");
        assert_eq!(
            got.len(),
            c["alternatives"].as_array().unwrap().len(),
            "{name}: listed once each"
        );
        assert_eq!(got.iter().any(|a| a.is_subset(have)), satisfied, "{name}");
    }
    assert!(evaluated >= 30);
    assert!(rejects >= 5);
    assert!(saw_inv);
}

/// Moved from SigninV6Test.test_alpha_pc_method_allowlist.
#[test]
fn stepup_methods_match_oauth2_proxy_allowlist() {
    let text = std::fs::read_to_string(format!("{REPO}/oauth2-proxy/alpha.yaml")).unwrap();
    let section = text
        .split("loginURLParameters:")
        .nth(1)
        .unwrap()
        .split("server:")
        .next()
        .unwrap();
    assert!(!section.replace("# acr", "").contains("acr_values"));
    let doc: serde_norway::Value = serde_norway::from_str(&text).unwrap();
    let providers = doc["providers"].as_sequence().unwrap();
    assert_eq!(providers.len(), 1);
    let params = providers[0]["loginURLParameters"].as_sequence().unwrap();
    let mut names = Vec::new();
    let mut pc_method = Vec::new();
    for p in params {
        let name = p["name"].as_str().unwrap();
        assert!(p.get("default").is_none(), "{name} has a default");
        let allow: Vec<&str> = p["allow"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|a| a["value"].as_str().unwrap())
            .collect();
        match name {
            "pc_method" => pc_method = allow,
            "kc_idp_hint" => assert_eq!(allow, ["portcullis-invite"]),
            "prompt" => assert_eq!(allow, ["login"]),
            other => panic!("unexpected loginURLParameters entry {other}"),
        }
        names.push(name);
    }
    names.sort_unstable();
    assert_eq!(names, ["kc_idp_hint", "pc_method", "prompt"]);
    assert_eq!(pc_method, STEPUP_METHODS);
}

/// SigninV6Test.test_rule_shapes_fail_closed / test_validate_rule_code_only.
#[test]
fn rule_shapes_fail_closed() {
    let ok = json!({"op": "any", "items": ["security_key"]});
    let mut deep = ok.clone();
    for _ in 0..4 {
        deep = json!({"op": "all", "items": [deep]});
    }
    let nine = vec!["security_key"; 9];
    let eight = json!({"op": "any", "items": vec!["security_key"; 8]});
    for bad in [
        json!("security_key"),
        json!([]),
        json!({"op": "any"}),
        json!({"op": "any", "items": []}),
        json!({"op": "any", "items": ["security_key"], "x": 1}),
        json!({"op": "ANY", "items": ["security_key"]}),
        json!({"op": "any", "items": nine}),
        json!({"op": "any", "items": [true]}),
        json!({"op": "any", "items": ["family:passkey"]}),
        json!({"op": "any", "items": ["inv"]}),
        json!({"op": "any", "items": ["hwk"]}),
        deep.clone(),
        json!({"op": "any", "items": vec![eight.clone(); 7]}),
    ] {
        assert!(validate(&bad, MethodSet::ALL).is_err(), "{bad}");
    }
    assert_eq!(
        validate(&deep, MethodSet::ALL).unwrap_err(),
        "groups nest at most 4 levels"
    );
    valid(json!({"op": "all", "items": [{"op": "any", "items": [{"op": "all", "items": [ok]}]}]}));
    valid(json!({"op": "any", "items": vec![eight; 6]}));
    let code_only = "an authenticator code alone is a way in";
    for bad in [
        json!({"op": "any", "items": ["totp", "security_key"]}),
        json!({"op": "any", "items": ["totp"]}),
        json!({"op": "all", "items": ["totp"]}),
        json!({"op": "all", "items": [{"op": "any", "items": ["totp", "password"]},
                                      {"op": "any", "items": ["totp", "security_key"]}]}),
    ] {
        assert_eq!(validate(&bad, MethodSet::ALL).unwrap_err(), code_only);
    }
    let pt = json!({"op": "all", "items": ["password", "totp"]});
    valid(pt.clone());
    let no_totp = MethodSet::ALL.difference(set(&["totp"]));
    assert_eq!(
        validate(&pt, no_totp).unwrap_err(),
        "'totp' is not switched on"
    );
}

/// SigninV6Test.test_alternatives_order_is_the_rules and the step-up asserts.
#[test]
fn alternatives_order_and_stepup() {
    let rule = valid(json!({"op": "any", "items": ["yubikey_cert",
        {"op": "all", "items": ["security_key", "yubikey_cert"]}, "passkey_synced",
        {"op": "all", "items": ["password", "passkey_device"]}]}));
    assert_eq!(
        alternatives(&rule),
        vec![
            set(&["yubikey_cert"]),
            set(&["passkey_synced"]),
            set(&["password", "passkey_device"])
        ]
    );
    let strong = valid(json!({"op": "any", "items": ["security_key", "yubikey_cert"]}));
    let standard = valid(json!({"op": "any", "items": [
        {"op": "any", "items": ["passkey_synced", "passkey_device", "security_key"]},
        {"op": "any", "items": ["yubikey_cert"]}]}));
    let e = MethodSet::EMPTY;
    let spk = set(&["passkey_synced"]);
    let cs = |r: &Rule, have, set_up: Option<MethodSet>, held| choose_stepup(r, have, set_up, held);
    assert_eq!(
        cs(&strong, spk, Some(set(&["security_key"])), e).as_deref(),
        Some("security_key")
    );
    assert_eq!(
        cs(&strong, spk, Some(set(&["yubikey_cert"])), e).as_deref(),
        Some("yubikey_cert")
    );
    assert_eq!(cs(&strong, spk, Some(e), e), None);
    assert_eq!(cs(&strong, e, None, e).as_deref(), Some("security_key"));
    let yk_first = valid(json!({"op": "any", "items": ["yubikey_cert", "security_key"]}));
    assert_eq!(
        cs(&yk_first, e, None, set(&["yubikey_cert"])).as_deref(),
        Some("security_key")
    );
    assert_eq!(cs(&standard, e, None, e).as_deref(), Some("passkey"));
    assert_eq!(
        cs(
            &standard,
            e,
            Some(set(&["passkey_device", "security_key"])),
            e
        )
        .as_deref(),
        Some("passkey_device")
    );
    let both = valid(json!({"op": "all", "items": ["security_key", "yubikey_cert"]}));
    assert_eq!(cs(&both, e, None, e), None);
    let pt = valid(json!({"op": "all", "items": ["password", "totp"]}));
    let pw = set(&["password"]);
    assert_eq!(
        cs(&pt, pw, Some(set(&["password", "totp"])), e).as_deref(),
        Some("totp")
    );
    assert_eq!(cs(&pt, pw, Some(pw), e), None);
    assert_eq!(cs(&pt, pw, None, e).as_deref(), Some("totp"));
    let bc = valid(json!({"op": "any", "items": ["browser_cert"]}));
    assert_eq!(cs(&bc, e, None, set(&["browser_cert"])), None);
    assert_eq!(
        cs(&bc, e, None, set(&["yubikey_cert"])).as_deref(),
        Some("browser_cert")
    );
    // test_totp_amr_and_tenths / SigninPart2Test session_methods asserts.
    let amr = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(
        session_methods(&amr(&["pwd", "otp"]), MethodSet::ALL, e),
        set(&["password", "totp"])
    );
    let no_totp = MethodSet::ALL.difference(set(&["totp"]));
    assert_eq!(session_methods(&amr(&["pwd", "otp"]), no_totp, e), pw);
    let yk = set(&["yubikey_cert"]);
    assert_eq!(
        session_methods(&amr(&["mtls", "file"]), MethodSet::ALL, yk),
        yk
    );
    let br = set(&["browser_cert"]);
    assert_eq!(session_methods(&amr(&["file"]), MethodSet::ALL, br), br);
    assert_eq!(
        session_methods(&amr(&["file"]), MethodSet::ALL.difference(br), br),
        e
    );
}

/// Python-repr messages for non-string items and ops (`{x!r}`).
#[test]
fn messages_embed_python_repr() {
    let cases = [
        (
            json!({"op": 1.0, "items": ["password"]}),
            "\"op\" must be \"all\" or \"any\", not 1.0",
        ),
        (
            json!({"op": null, "items": ["password"]}),
            "\"op\" must be \"all\" or \"any\", not None",
        ),
        (
            json!({"op": {"a": [true, 1e16]}, "items": []}),
            "\"op\" must be \"all\" or \"any\", not {'a': [True, 1e+16]}",
        ),
        (
            json!({"op": "any", "items": [false]}),
            "an item must be a method id or a group, not False",
        ),
        (
            json!({"op": "any", "items": [["x", -0.0, 18446744073709551615u64]]}),
            "an item must be a method id or a group, not ['x', -0.0, 18446744073709551615]",
        ),
        (
            json!({"op": "any", "items": ["it's"]}),
            "\"it's\" is not a sign-in method id",
        ),
    ];
    for (rule, msg) in cases {
        assert_eq!(validate(&rule, MethodSet::ALL).unwrap_err(), msg);
    }
    // Duplicate keys: the last value wins (json.loads), so this one is valid.
    let dup = py_json_loads(r#"{"op": "all", "items": ["x"], "op": "any", "items": ["password"]}"#)
        .unwrap();
    assert_eq!(
        validate_rule(&dup, MethodSet::ALL),
        Ok(Rule::Any(vec![Rule::Method(Method::Password)]))
    );
    let dup_order = py_json_loads(r#"{"items": 1, "op": 2, "items": [3]}"#).unwrap();
    assert_eq!(py_repr_value(&dup_order), "{'items': [3], 'op': 2}");
}

fn nested_list(depth: usize) -> PyValue {
    let mut v = PyValue::String("x".to_string());
    for _ in 0..depth {
        v = PyValue::Array(vec![v]);
    }
    v
}

/// Hostile depth: the parser refuses past 127 levels; anything the
/// validator gets is handled without recursion on items, and groups stop
/// at depth 5.
#[test]
fn hostile_depth() {
    let deep_text = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    assert!(matches!(
        py_json_loads(&deep_text),
        Err(JsonError::Unsupported(_))
    ));
    let deep_groups = format!(
        "{}\"password\"{}",
        r#"{"op": "any", "items": ["#.repeat(10_000),
        "]}".repeat(10_000)
    );
    assert!(matches!(
        py_json_loads(&deep_groups),
        Err(JsonError::Unsupported(_))
    ));
    // 60 nested groups parse (120 levels) and stop at level 5.
    let groups60 = format!(
        "{}\"password\"{}",
        r#"{"op": "any", "items": ["#.repeat(60),
        "]}".repeat(60)
    );
    let v = py_json_loads(&groups60).unwrap();
    assert_eq!(
        validate_rule(&v, MethodSet::ALL).unwrap_err(),
        "groups nest at most 4 levels"
    );
    // An item that is a 100 000-deep list (built in memory, past any
    // parser): the message's repr is iterative.
    let item = nested_list(100_000);
    let rule = PyValue::Object(
        [
            ("op".to_string(), PyValue::String("any".to_string())),
            ("items".to_string(), PyValue::Array(vec![item])),
        ]
        .into_iter()
        .collect::<PyMap>(),
    );
    let msg = validate_rule(&rule, MethodSet::ALL).unwrap_err();
    assert!(msg.starts_with("an item must be a method id or a group, not [[["));
    assert_eq!(
        msg.len(),
        "an item must be a method id or a group, not ".len() + 200_000 + 3
    );
    // The value's derived Drop recurses; leak the hostile value instead.
    std::mem::forget(rule);
}

/// Hand-built rules (not from validate_rule) fail closed past the depth
/// limit and when a group is empty.
#[test]
fn hand_built_rules_fail_closed() {
    let mut r = Rule::Any(vec![Rule::Method(Method::Password)]);
    for _ in 0..RULE_MAX_DEPTH {
        r = Rule::All(vec![r]);
    }
    let pw = MethodSet::single(Method::Password);
    assert!(!rule_satisfied(&r, pw));
    assert!(alternatives(&r).is_empty());
    assert_eq!(
        choose_stepup(&r, MethodSet::EMPTY, None, MethodSet::EMPTY),
        None
    );
    for empty in [Rule::All(vec![]), Rule::Any(vec![])] {
        assert!(!rule_satisfied(&empty, MethodSet::ALL));
        assert!(alternatives(&empty).is_empty());
    }
    // One level less is a normal rule.
    let mut ok = Rule::Any(vec![Rule::Method(Method::Password)]);
    for _ in 1..RULE_MAX_DEPTH {
        ok = Rule::All(vec![ok]);
    }
    assert!(rule_satisfied(&ok, pw));
    assert_eq!(alternatives(&ok), vec![pw]);
}
