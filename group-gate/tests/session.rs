//! session.rs against the oracle's vectors (tests/vectors/session.json):
//! decode_jwt_payload (PyJWT 2.15.1, `verify_signature: False`),
//! identity headers, return_path / stepup_url, the sign-out helpers and
//! log_session_id.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use group_gate::impersonation::impersonation_claims;
use group_gate::pyfmt::py_repr_value;
use group_gate::pyjson::{py_json_loads, PyValue};
use group_gate::session::{
    decode_jwt_payload, identity_headers, log_session_id, return_path, session_username,
    sign_out_url, signed_out_url, signin_page_url, signout_origins, signout_refusal, stepup_url,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/session.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn headers(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|p| (s(&p[0]).to_string(), s(&p[1]).to_string()))
        .collect()
}

fn b64(raw: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in raw.chunks(3) {
        let mut n = 0u32;
        for (i, &b) in chunk.iter().enumerate() {
            n |= u32::from(b) << (16 - 8 * i);
        }
        for i in 0..=chunk.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn token(payload: &[u8]) -> String {
    format!(
        "{}.{}.c2ln",
        b64(br#"{"alg": "RS256", "typ": "JWT"}"#),
        b64(payload)
    )
}

#[test]
fn session_vectors() {
    let v = vectors();
    let (mut ok, mut empty, mut err, mut deny_side) = (0, 0, 0, 0);
    for c in v["jwt"].as_array().unwrap() {
        let t = s(&c["token"]);
        let got = decode_jwt_payload(t);
        let header_unsupported = c["header_unsupported"].as_bool().unwrap();
        if c["python_error"].is_null() {
            if c["unsupported"].as_bool().unwrap() || header_unsupported {
                assert!(got.is_err(), "{t:?}: {got:?}");
                if !c["unsupported"].as_bool().unwrap() {
                    deny_side += 1;
                }
                err += 1;
            } else {
                let m = got.unwrap_or_else(|e| panic!("{t:?}: {e:?}"));
                assert_eq!(py_repr_value(&PyValue::Object(m)), s(&c["repr"]), "{t:?}");
                ok += 1;
            }
        } else {
            match got {
                Ok(m) => {
                    assert!(m.is_empty(), "{t:?}");
                    empty += 1;
                }
                Err(_) => {
                    // Recorded deny-side class: a header object json.loads
                    // accepts and pyjson refuses; Python failed later.
                    assert!(header_unsupported, "{t:?}");
                    deny_side += 1;
                }
            }
        }
    }
    assert!(ok > 200 && empty > 1900 && err > 20, "{ok} {empty} {err}");
    assert!(deny_side < 40, "{deny_side}");
}

#[test]
fn unreadable_claims_with_impersonation_deny() {
    // A claim set json.loads accepts and pyjson refuses never ends as
    // "no claims" (present = false): the caller gets Err and denies.
    let imp = format!(
        r#""act": {{"sub": "root"}}, "pc_imp": {{"id": "0f3c{}", "until": 1800000000}}"#,
        "a".repeat(28)
    );
    let good = format!("{{{imp}}}");
    let m = decode_jwt_payload(&token(good.as_bytes())).unwrap();
    assert!(impersonation_claims(&m).unwrap().0);
    for extra in [
        r#""n": NaN"#,
        r#""n": Infinity"#,
        r#""s": "\ud800""#,
        r#""s": "\udfff""#,
    ] {
        let t = token(format!("{{{imp}, {extra}}}").as_bytes());
        assert!(decode_jwt_payload(&t).is_err(), "{extra}");
    }
    // A raw (surrogatepass) UTF-8 surrogate in the payload bytes.
    let mut raw = format!("{{{imp}, \"s\": \"").into_bytes();
    raw.extend_from_slice(b"\xed\xa0\x80\"}");
    assert!(decode_jwt_payload(&token(&raw)).is_err());
    let deep = format!("{{{imp}, \"x\": {}{}}}", "[".repeat(130), "]".repeat(130));
    assert!(decode_jwt_payload(&token(deep.as_bytes())).is_err());
}

#[test]
fn jwt_payload_secret_never_logged() {
    let secret = "s3cr3tT0kenMaterial";
    let t = token(format!(r#"{{"n": NaN, "k": "{secret}"}}"#).as_bytes());
    let e = decode_jwt_payload(&t).unwrap_err();
    for text in [format!("{e}"), format!("{e:?}")] {
        assert!(!text.contains(secret) && !text.contains(&t[..10]), "{text}");
        assert!(!text.contains("c2ln"), "{text}");
    }
}

#[test]
fn identity_vectors() {
    let v = vectors();
    for c in v["identity"].as_array().unwrap() {
        let h = headers(&c["headers"]);
        assert_eq!(session_username(&h), s(&c["username"]), "{h:?}");
        let got = identity_headers(
            &h,
            c["groups"].as_str(),
            c["omit_tokens"].as_bool().unwrap(),
        );
        assert_eq!(got, headers(&c["identity"]), "{c}");
    }
}

#[test]
fn return_path_and_stepup_vectors() {
    let v = vectors();
    for c in v["return_path"].as_array().unwrap() {
        assert_eq!(return_path(s(&c[0]), s(&c[1])), s(&c[2]), "{c}");
    }
    let mut refused = 0;
    for c in v["stepup_url"].as_array().unwrap() {
        let got = stepup_url(
            "example.com",
            s(&c[0]),
            s(&c[1]),
            c[2].as_bool().unwrap(),
            s(&c[3]),
        );
        match &c[4] {
            Value::String(want) => assert_eq!(got.as_deref(), Ok(want.as_str()), "{c}"),
            other => {
                assert_eq!(got.unwrap_err().to_string(), s(&other["ValueError"]), "{c}");
                refused += 1;
            }
        }
    }
    assert!(refused > 100);
}

#[test]
fn signout_vectors() {
    let v = vectors();
    for c in v["urls"].as_array().unwrap() {
        let d = s(&c["domain"]);
        assert_eq!(signin_page_url(d), s(&c["signin_page_url"]));
        assert_eq!(sign_out_url(d), s(&c["sign_out_url"]));
        assert_eq!(signed_out_url(d), s(&c["signed_out_url"]));
        let want: Vec<String> = c["signout_origins"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| s(x).to_string())
            .collect();
        assert_eq!(
            signout_origins(d).into_iter().collect::<Vec<_>>(),
            want,
            "{d}"
        );
    }
    let mut allowed = 0;
    for c in v["signout_refusal"].as_array().unwrap() {
        let got = signout_refusal(s(&c[0]), s(&c[1]), &headers(&c[2]), s(&c[3]));
        assert_eq!(got.as_deref(), c[4].as_str(), "{c}");
        allowed += usize::from(got.is_none());
    }
    assert!(allowed > 10);
}

#[test]
fn log_session_id_vectors() {
    let v = vectors();
    for c in v["log_session_id"].as_array().unwrap() {
        let claims = py_json_loads(s(&c[0])).unwrap();
        let got = log_session_id(claims.as_object().unwrap(), s(&c[1]));
        assert_eq!(got, s(&c[2]), "{c}");
    }
}
