//! public_guard.rs and pyre.rs against the oracle's vectors
//! (tests/vectors/public_guard.json): PhpVarNameTest, PublicGuardTest
//! (tests/test_group_gate.py) and the seeded cases.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use group_gate::paths::{py_unquote, DecodeErrors};
use group_gate::policy_error::PolicyError;
use group_gate::public_guard::{
    credential_problem, log_uri, php_var_name, public_config_for_doc, public_guard_check_doc,
    public_path_allowed, PublicConfig, PublicMatch,
};
use group_gate::pyjson::py_json_loads;
use group_gate::pyre::{compile, PyReError};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/public_guard.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn headers(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|h| (s(&h[0]).to_string(), s(&h[1]).to_string()))
        .collect()
}

#[test]
fn php_var_name_vectors() {
    let v = vectors();
    let cases = v["php_var_name"].as_array().unwrap();
    for c in cases {
        assert_eq!(php_var_name(s(&c["name"])), s(&c["out"]), "{:?}", c["name"]);
    }
    assert!(cases.len() > 1000);
}

#[test]
fn token_pattern_vectors() {
    let v = vectors();
    let probes: Vec<&str> = v["probes"].as_array().unwrap().iter().map(s).collect();
    let (mut ok, mut errs, mut unsupported) = (0, 0, 0);
    for c in v["patterns"].as_array().unwrap() {
        let p = s(&c["pattern"]);
        let label = c.get("rust_unsupported").and_then(Value::as_bool);
        let got = compile(p);
        if let Some(want) = label {
            assert_eq!(
                matches!(got, Err(PyReError::Unsupported(_))),
                want,
                "{p:?}: {got:?}"
            );
        }
        match got {
            Ok(re) => {
                ok += 1;
                let m = c["matches"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{p:?}: Rust compiles, Python: {c}"));
                for (probe, want) in probes.iter().zip(m.chars()) {
                    assert_eq!(re.fullmatch(probe), want == '1', "{p:?} on {probe:?}");
                }
            }
            Err(PyReError::Python(text)) => {
                errs += 1;
                assert_eq!(c["error"].as_str(), Some(text.as_str()), "{p:?}");
            }
            Err(PyReError::Overflow) => {
                assert_eq!(c["overflow"], Value::Bool(true), "{p:?}");
            }
            Err(PyReError::Unsupported(what)) => {
                // Deny side: allowed whatever Python does (hand-labelled
                // patterns checked above).
                if std::env::var_os("PYRE_DUMP").is_some() {
                    eprintln!("unsupported {p:?}: {what} (python: {})", c);
                }
                unsupported += 1;
            }
        }
    }
    eprintln!("patterns: {ok} compiled, {errs} Python errors, {unsupported} unsupported");
    assert!(ok > 500 && errs > 500);
}

fn cfg_json(cfg: &PublicConfig) -> Value {
    let m = |p: &PublicMatch| match p {
        PublicMatch::Prefix => "prefix",
        PublicMatch::Exact => "exact",
        PublicMatch::Static => "static",
    };
    serde_json::json!({
        "paths": cfg.paths.iter().map(|(p, k)| serde_json::json!([p, m(k)])).collect::<Vec<_>>(),
        "token_pattern": cfg.token_re.as_ref().map(|r| r.source().to_string()),
        "exts": cfg.exts,
        "headers": cfg.headers.iter().collect::<Vec<_>>(),
        "cookies": cfg.cookies.iter().collect::<Vec<_>>(),
        "query": cfg.query.iter().collect::<Vec<_>>(),
    })
}

#[test]
fn public_config_vectors() {
    let v = vectors();
    let domain = s(&v["domain"]);
    let mut n = 0;
    for c in v["configs"].as_array().unwrap() {
        let doc = py_json_loads(s(&c["doc"])).unwrap();
        for h in c["hosts"].as_array().unwrap() {
            n += 1;
            let host = s(&h["host"]);
            let got = public_config_for_doc(&doc, domain, host);
            let ctx = format!("{} @ {host:?}", s(&c["doc"]));
            if let Some(err) = h.get("error") {
                match got {
                    Err(PolicyError::Python(t)) => assert_eq!(t, s(err), "{ctx}"),
                    Err(PolicyError::TokenPattern { .. }) => {}
                    other => panic!("{ctx}: want {err}, got {other:?}"),
                }
            } else if h.get("exception").is_some() {
                assert!(got.is_err(), "{ctx}");
            } else if let Err(PolicyError::TokenPattern { .. }) = got {
                // Deny side: Python accepts the pattern, this gate refuses it.
                assert!(h["config"]["token_pattern"].is_string(), "{ctx}");
            } else {
                let got = got.unwrap_or_else(|e| panic!("{ctx}: {e}"));
                let got = got.as_ref().map(cfg_json).unwrap_or(Value::Null);
                assert_eq!(got, h["config"], "{ctx}");
            }
        }
    }
    assert!(n > 500);
}

#[test]
fn public_guard_request_vectors() {
    let v = vectors();
    let domain = s(&v["domain"]);
    let doc = py_json_loads(s(&v["guard_doc"])).unwrap();
    let mut allowed = 0;
    for c in v["requests"].as_array().unwrap() {
        let host = s(&c["host"]);
        let uri = s(&c["uri"]);
        let hs = headers(&c["headers"]);
        let ctx = format!("{host:?} {uri:?} {hs:?}");
        let reason = public_guard_check_doc(&doc, domain, host, &hs, uri);
        assert_eq!(reason.as_deref(), c["reason"].as_str(), "{ctx}");
        if reason.is_none() {
            allowed += 1;
        }
        let cfg = public_config_for_doc(&doc, domain, host).ok().flatten();
        assert_eq!(log_uri(uri, cfg.as_ref()), s(&c["log"]), "{ctx}");
        assert_eq!(log_uri(uri, None), s(&c["log_nocfg"]), "{ctx}");
        if let Some(cfg) = cfg {
            let cred = credential_problem(&cfg, &hs, uri).map(|e| e.to_string());
            assert_eq!(cred.as_deref(), c["credential"].as_str(), "{ctx}");
            if let Some(al) = c.get("allowed") {
                for pair in al.as_array().unwrap() {
                    assert_eq!(
                        public_path_allowed(&cfg, s(&pair[0])),
                        pair[1].as_bool().unwrap(),
                        "{ctx}: {}",
                        pair[0]
                    );
                }
            }
        } else {
            assert!(c.get("credential").is_none(), "{ctx}");
        }
    }
    assert!(allowed > 300, "{allowed}");
}

/// log_uri never shows a query value of 4+ characters, unless that text
/// is also in the decoded path or a parameter name (where it is logged
/// legitimately).
#[test]
fn log_uri_never_contains_query_values() {
    let v = vectors();
    let domain = s(&v["domain"]);
    let doc = py_json_loads(s(&v["guard_doc"])).unwrap();
    let mut checked = 0;
    for c in v["requests"].as_array().unwrap() {
        let uri = s(&c["uri"]);
        let Some((path, query)) = uri.split_once('?') else {
            continue;
        };
        let decoded = py_unquote(path, DecodeErrors::Replace).unwrap();
        let parts: Vec<&str> = query.split(['&', ';']).collect();
        let names: Vec<&str> = parts.iter().map(|p| p.split('=').next().unwrap()).collect();
        let cfg = public_config_for_doc(&doc, domain, s(&c["host"]))
            .ok()
            .flatten();
        // The fixed markers aside ("nc=token" logs "<token>" for a segment).
        let strip = |o: String| o.replace("<token>", "\0").replace("<name>", "\0");
        let outs = [strip(log_uri(uri, cfg.as_ref())), strip(log_uri(uri, None))];
        for part in &parts {
            let Some((_, value)) = part.split_once('=') else {
                continue;
            };
            if value.chars().count() < 4
                || decoded.contains(value)
                || names.iter().any(|n| n.contains(value))
            {
                continue;
            }
            for out in &outs {
                checked += 1;
                assert!(!out.contains(value), "{uri:?} → {out:?} shows {value:?}");
            }
        }
    }
    assert!(checked > 2000, "{checked}");
}
