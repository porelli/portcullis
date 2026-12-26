#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

//! internal/signin (rule.go): the ports of rule_test.go, the Hub's shared
//! vectors (`tests/vectors/signin_vectors.json`) and the oracle
//! (`tests/vectors/oracle/signin_rule.json.gz`, oracle_signin_test.go).

mod common;

use std::collections::BTreeSet;

use gocompat::json::{DecodeOpts, Decoder, Token};
use mcp_gate::signin::{self, Methods, Rule};
use serde_json::Value;

fn rule(s: &str) -> Rule {
    Rule::parse(s.as_bytes()).unwrap_or_else(|e| panic!("{s}: {e}"))
}

fn set_of_sets<S: AsRef<str>>(a: &[Vec<S>]) -> BTreeSet<String> {
    a.iter()
        .map(|s| {
            let c: BTreeSet<&str> = s.iter().map(AsRef::as_ref).collect();
            c.into_iter().collect::<Vec<_>>().join(",")
        })
        .collect()
}

/// Each case's `compiled` member exactly as the file has it (Go's
/// `json.RawMessage`), walked with Go's Decoder; None where a case has none.
fn raw_compiled(file: &[u8]) -> Vec<Option<Vec<u8>>> {
    let mut d = Decoder::new(file, DecodeOpts::default());
    let mut out = Vec::new();
    assert_eq!(d.token().unwrap(), Token::Delim('{'));
    while d.more() {
        let Token::String(k) = d.token().unwrap() else {
            panic!("a key")
        };
        if k != "cases" {
            d.decode_raw().unwrap();
            continue;
        }
        assert_eq!(d.token().unwrap(), Token::Delim('['));
        while d.more() {
            assert_eq!(d.token().unwrap(), Token::Delim('{'));
            let mut compiled = None;
            while d.more() {
                let Token::String(k) = d.token().unwrap() else {
                    panic!("a case key")
                };
                let v = d.decode_raw().unwrap();
                if k == "compiled" {
                    compiled = Some(v);
                }
            }
            assert_eq!(d.token().unwrap(), Token::Delim('}'));
            out.push(compiled);
        }
        assert_eq!(d.token().unwrap(), Token::Delim(']'));
    }
    assert_eq!(d.token().unwrap(), Token::Delim('}'));
    out
}

/// Go's `json.Compact` on valid JSON: the whitespace outside strings dropped.
fn compact(b: &[u8]) -> Vec<u8> {
    assert!(
        gocompat::json::valid(b),
        "not JSON: {}",
        String::from_utf8_lossy(b)
    );
    let (mut out, mut in_str, mut esc) = (Vec::with_capacity(b.len()), false, false);
    for &c in b {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
        } else if !matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
            out.push(c);
            in_str = c == b'"';
        }
    }
    out
}

/// TestRuleSharedVectors: every compiled rule of the Hub's vectors
/// validates, re-encodes as the Hub wrote it, is met exactly as the
/// vector says and has its alternatives; every reject case is refused.
#[test]
fn signin_hub_vectors() {
    let f = common::load_obj("signin_vectors.json");
    let allowed: BTreeSet<&str> = [
        "name",
        "rule",
        "on",
        "compiled",
        "error",
        "have",
        "satisfied",
        "alternatives",
        "reject",
    ]
    .into();
    for k in f.keys() {
        assert!(
            ["version", "note", "cases"].contains(&k.as_str()),
            "unknown key {k}"
        );
    }
    assert_eq!(f["version"], 1);
    let cases = f["cases"].as_array().expect("cases");
    assert!(cases.len() >= 25, "{} cases", cases.len());
    let raws = raw_compiled(&std::fs::read(common::vectors().join("signin_vectors.json")).unwrap());
    assert_eq!(raws.len(), cases.len(), "raw cases");
    let (mut rejects, mut evaluated) = (0, 0);
    for (c, raw) in cases.iter().zip(&raws) {
        let o = c.as_object().expect("case");
        for k in o.keys() {
            assert!(allowed.contains(k.as_str()), "unknown case key {k}");
        }
        let name = c["name"].as_str().expect("name");
        assert_eq!(
            c.get("compiled").is_some(),
            raw.is_some(),
            "{name}: raw walk"
        );
        let compiled = raw.as_ref().map(|raw| {
            (
                Rule::parse(raw).unwrap_or_else(|e| panic!("{name}: {e}")),
                raw.clone(),
            )
        });
        if c.get("reject").and_then(Value::as_bool) == Some(true) {
            rejects += 1;
            let (r, _) = compiled.unwrap_or_else(|| panic!("{name}: reject without compiled"));
            assert!(r.validate().is_err(), "{name}: validate accepted it");
            continue;
        }
        if c.get("error")
            .and_then(Value::as_str)
            .is_some_and(|e| !e.is_empty())
        {
            continue;
        }
        let (r, raw) = compiled.unwrap_or_else(|| panic!("{name}: no compiled"));
        evaluated += 1;
        assert_eq!(r.validate(), Ok(()), "{name}");
        // It re-encodes as the Hub wrote it: the vector's own bytes,
        // both compacted (Go's bytes.Equal(compact(got), compact(want))).
        let back = r.marshal();
        assert_eq!(
            String::from_utf8(compact(&back)).unwrap(),
            String::from_utf8(compact(&raw)).unwrap(),
            "{name}: re-encoded"
        );
        let have = signin::amr_methods(&common::str_list(&c["have"]));
        assert_eq!(
            r.satisfied(&have),
            c["satisfied"].as_bool().expect("satisfied"),
            "{name}: satisfied"
        );
        let alts = r.alternatives().unwrap_or_else(|e| panic!("{name}: {e}"));
        let want: Vec<Vec<String>> = c["alternatives"]
            .as_array()
            .expect("alternatives")
            .iter()
            .map(common::str_list)
            .collect();
        assert_eq!(
            set_of_sets(&alts),
            set_of_sets(&want),
            "{name}: alternatives"
        );
        let needs = alts
            .iter()
            .all(|a| a.contains(&signin::YUBIKEY_CERT) || a.contains(&signin::BROWSER_CERT));
        assert_eq!(r.needs_certificate(), needs, "{name}: needs_certificate");
    }
    assert!(
        rejects >= 5 && evaluated >= 25,
        "{rejects} rejects, {evaluated} evaluated"
    );
    println!("signin_hub_vectors: {evaluated} evaluated, {rejects} rejects");
}

/// The oracle: every rule text's decode, marshal, validate, leaves,
/// alternatives, needs_certificate and the 128 method sets it is met by;
/// token_methods over amr × enabled; from_key → key.
#[test]
fn signin_rule_vectors() {
    let v = common::load_obj_gz("oracle/signin_rule.json.gz");
    assert_eq!(v["seed"], 1);
    assert_eq!(common::str_list(&v["methods"]), signin::METHODS.to_vec());
    let mut m = common::Mismatches::default();
    for c in v["rules"].as_array().expect("rules") {
        m.checked();
        let name = c["name"].as_str().unwrap();
        let input = common::input(&c["in"]);
        let want = &c["outcome"];
        let got = outcome(&input);
        if &got != want {
            m.add(format!(
                "{name}: {:?}: got {got}, want {want}",
                String::from_utf8_lossy(&input)
            ));
        }
    }
    for t in v["tokens"].as_array().expect("tokens") {
        m.checked();
        let amr = common::str_list(&t["amr"]);
        let en = common::str_list(&t["enabled"]);
        let got = signin::key(&signin::token_methods(&amr, &en));
        if got != t["key"].as_str().unwrap() {
            m.add(format!("token {t}: got {got:?}"));
        }
    }
    for k in v["keys"].as_array().expect("keys") {
        m.checked();
        let got = signin::key(&signin::from_key(k["in"].as_str().unwrap()));
        if got != k["key"].as_str().unwrap() {
            m.add(format!("key {k}: got {got:?}"));
        }
    }
    m.finish("signin_rule_vectors");
}

fn outcome(b: &[u8]) -> Value {
    let r = match Rule::parse(b) {
        Ok(r) => r,
        Err(e) => return serde_json::json!({ "err": e }),
    };
    let mut o = serde_json::Map::new();
    o.insert(
        "marshal".into(),
        Value::String(String::from_utf8(r.marshal()).expect("utf-8")),
    );
    o.insert(
        "validate".into(),
        Value::String(r.validate().err().unwrap_or_default()),
    );
    let mut leaves = Vec::new();
    r.leaves(&mut |l| leaves.push(Value::String(l.to_string())));
    o.insert("leaves".into(), Value::Array(leaves));
    match r.alternatives() {
        Ok(a) => {
            o.insert("alternatives".into(), serde_json::json!(a));
        }
        Err(e) => {
            o.insert("alternatives_err".into(), Value::String(e));
        }
    }
    o.insert(
        "needs_certificate".into(),
        Value::Bool(r.needs_certificate()),
    );
    let sat: String = (0u8..128)
        .map(|mask| {
            if r.satisfied(&Methods::from_mask(mask)) {
                '1'
            } else {
                '0'
            }
        })
        .collect();
    o.insert("satisfied".into(), Value::String(sat));
    Value::Object(o)
}

/// TestTokenMethodsDropCertificates (§15.2).
#[test]
fn token_methods_drop_certificates() {
    use signin::*;
    let all = [
        PASSWORD,
        PASSKEY_SYNCED,
        BROWSER_CERT,
        PASSKEY_DEVICE,
        SECURITY_KEY,
        YUBIKEY_CERT,
    ];
    let none: [&str; 0] = [];
    let cases: &[(&str, &[&str], &[&str], &str)] = &[
        ("certificate amr", &["mtls"], &all, ""),
        ("browser certificate amr", &["file"], &all, ""),
        (
            "both certificates",
            &["mtls", "file", "hwk"],
            &all,
            SECURITY_KEY,
        ),
        ("setup link", &["inv"], &all, ""),
        (
            "unknown and case",
            &["HWK", "webauthn", "OTP", "sms", ""],
            &all,
            "",
        ),
        (
            "every passkey",
            &["spk", "dpk", "hwk", "pwd"],
            &all,
            "password,passkey_synced,passkey_device,security_key",
        ),
        (
            "switched off",
            &["pwd", "spk", "hwk"],
            &[PASSKEY_DEVICE, SECURITY_KEY, YUBIKEY_CERT],
            SECURITY_KEY,
        ),
        ("nothing enabled", &["hwk"], &none, ""),
        ("no amr", &none, &all, ""),
    ];
    for (name, amr, en, want) in cases {
        assert_eq!(key(&token_methods(amr, en)), *want, "{name}");
    }
    let r = rule(
        r#"{"op":"any","items":["yubikey_cert",{"op":"all","items":["security_key","yubikey_cert"]}]}"#,
    );
    assert!(
        !r.satisfied(&token_methods(&["mtls", "hwk"], &all)),
        "a certificate rule met by an MCP token"
    );
    assert!(r.needs_certificate());
    let h = from_key("security_key,password,inv,,family:passkey");
    assert!(h.has(SECURITY_KEY) && h.has(PASSWORD) && h.mask().count_ones() == 2);
    assert_eq!(key(&h), "password,security_key");
}

/// TestTokenMethodsCountsTOTP (T22).
#[test]
fn token_methods_counts_totp() {
    use signin::*;
    let on = [PASSWORD, TOTP, SECURITY_KEY];
    assert_eq!(key(&token_methods(&["pwd", "otp"], &on)), "password,totp");
    assert_eq!(
        key(&token_methods(&["pwd", "otp"], &[PASSWORD, SECURITY_KEY])),
        "password"
    );
    let r = rule(r#"{"op":"all","items":["password","totp"]}"#);
    assert_eq!(r.validate(), Ok(()));
    assert!(r.satisfied(&token_methods(&["pwd", "otp"], &on)));
    assert!(!r.satisfied(&token_methods(&["otp"], &on)));
    assert!(!r.satisfied(&token_methods(&["pwd"], &on)));
    assert_eq!(METHODS[1], TOTP);
    assert!(known("totp"));
    assert_eq!(key(&amr_methods(&["otp"])), TOTP);
}

/// TestValidateRejectsCodeOnly (§8.1 "Rules").
#[test]
fn validate_rejects_code_only() {
    for bad in [
        r#"{"op":"any","items":["totp","security_key"]}"#,
        r#"{"op":"any","items":["totp"]}"#,
        r#"{"op":"all","items":["totp"]}"#,
        r#"{"op":"any","items":["totp",{"op":"all","items":["totp","password"]}]}"#,
        r#"{"op":"all","items":["totp",{"op":"any","items":["totp"]}]}"#,
        r#"{"op":"all","items":[{"op":"any","items":["totp","password"]},{"op":"any","items":["totp","security_key"]}]}"#,
        r#"{"op":"any","items":[{"op":"all","items":["totp"]},{"op":"all","items":["password",{"op":"any","items":["totp","security_key"]}]}]}"#,
    ] {
        assert_eq!(
            rule(bad).validate(),
            Err("an authenticator code alone is a way in".to_string()),
            "{bad}"
        );
    }
    for good in [
        r#"{"op":"all","items":["password","totp"]}"#,
        r#"{"op":"any","items":["security_key",{"op":"all","items":["password","totp"]}]}"#,
    ] {
        assert_eq!(rule(good).validate(), Ok(()), "{good}");
    }
}

/// TestMethodsFitTheSet (P30): one bit per method in a u8.
#[test]
fn methods_fit_the_set() {
    assert!(signin::METHODS.len() <= 8);
    assert_eq!(Methods::from_mask(0xff).mask(), 0x7f);
}
