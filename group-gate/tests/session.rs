//! session.rs against the oracle's vectors (tests/vectors/session.json):
//! decode_jwt_payload (PyJWT 2.15.1, `verify_signature: False`),
//! identity headers, return_path / stepup_url, the sign-out helpers and
//! log_session_id.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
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
        let python_claims_unreadable =
            c["python_error"].is_null() && c["unsupported"].as_bool().unwrap();
        if c["rust_err"].as_bool().unwrap() {
            // Fix round 1 ruling: any header / payload JSON json.loads
            // accepts and pyjson can't hold is Err, whatever its type.
            assert!(got.is_err(), "{t:?}: {got:?}");
            err += 1;
            if !python_claims_unreadable {
                // Recorded deny-side class: Python returned {} or claims
                // this gate could hold, Rust denies.
                deny_side += 1;
            }
        } else if c["python_error"].is_null() {
            let m = got.unwrap_or_else(|e| panic!("{t:?}: {e:?}"));
            assert_eq!(py_repr_value(&PyValue::Object(m)), s(&c["repr"]), "{t:?}");
            ok += 1;
        } else {
            let m = got.unwrap_or_else(|e| panic!("{t:?}: {e:?}"));
            assert!(m.is_empty(), "{t:?}");
            empty += 1;
        }
    }
    assert!(ok > 200 && empty > 1900 && err > 500, "{ok} {empty} {err}");
    assert!(deny_side > 0, "{deny_side}");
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

/// `text` as json.loads(bytes) may receive it: (name, bytes).
fn encodings(text: &str) -> Vec<(&'static str, Vec<u8>)> {
    let u16s: Vec<u16> = text.encode_utf16().collect();
    let le16: Vec<u8> = u16s.iter().flat_map(|u| u.to_le_bytes()).collect();
    let be16: Vec<u8> = u16s.iter().flat_map(|u| u.to_be_bytes()).collect();
    let le32: Vec<u8> = text
        .chars()
        .flat_map(|c| u32::from(c).to_le_bytes())
        .collect();
    let be32: Vec<u8> = text
        .chars()
        .flat_map(|c| u32::from(c).to_be_bytes())
        .collect();
    let with = |bom: &[u8], body: &[u8]| [bom, body].concat();
    vec![
        ("utf-8", text.as_bytes().to_vec()),
        ("utf-8 bom", with(b"\xef\xbb\xbf", text.as_bytes())),
        ("utf-16-le", le16.clone()),
        ("utf-16-be", be16.clone()),
        ("utf-16 bom le", with(b"\xff\xfe", &le16)),
        ("utf-16 bom be", with(b"\xfe\xff", &be16)),
        ("utf-32-le", le32.clone()),
        ("utf-32-be", be32.clone()),
        ("utf-32 bom le", with(b"\xff\xfe\x00\x00", &le32)),
        ("utf-32 bom be", with(b"\x00\x00\xfe\xff", &be32)),
    ]
}

#[test]
fn unreadable_json_is_err_under_every_encoding() {
    // Fix round 1 (Critical): the test for "is it an object" read the raw
    // bytes, so a BOM / UTF-16 / UTF-32 / leading-whitespace document with
    // NaN next to act / pc_imp came back as Ok({}). Now any document
    // json.loads accepts and pyjson can't hold is Err.
    let imp = format!(
        r#""act": {{"sub": "admin"}}, "pc_imp": {{"id": "0f3c{}", "until": 1800000000}}"#,
        "a".repeat(28)
    );
    let hdr = b64(br#"{"alg": "RS256"}"#);
    let deep = format!("{}{}", "[".repeat(130), "]".repeat(130));
    for bad in ["NaN", "Infinity", "-Infinity", r#""\ud800""#, deep.as_str()] {
        for lead in ["", " \n\t\r"] {
            let payload = format!("{lead}{{{imp}, \"z\": {bad}}}");
            let header = format!("{lead}{{\"alg\": \"RS256\", \"z\": {bad}}}");
            let array = format!("{lead}[{bad}]");
            let good_payload = b64(format!("{{{imp}}}").as_bytes());
            for (enc, bytes) in encodings(&payload) {
                let t = format!("{hdr}.{}.c2ln", b64(&bytes));
                assert!(
                    decode_jwt_payload(&t).is_err(),
                    "payload {enc} {lead:?} {bad}"
                );
            }
            for (enc, bytes) in encodings(&header) {
                let t = format!("{}.{good_payload}.c2ln", b64(&bytes));
                assert!(
                    decode_jwt_payload(&t).is_err(),
                    "header {enc} {lead:?} {bad}"
                );
            }
            for (enc, bytes) in encodings(&array) {
                let t = format!("{hdr}.{}.c2ln", b64(&bytes));
                assert!(decode_jwt_payload(&t).is_err(), "array payload {enc} {bad}");
                let t = format!("{}.{good_payload}.c2ln", b64(&bytes));
                assert!(decode_jwt_payload(&t).is_err(), "array header {enc} {bad}");
            }
        }
    }
    // A raw UTF-8 surrogate (surrogatepass) behind a BOM.
    let mut raw = b"\xef\xbb\xbf".to_vec();
    raw.extend_from_slice(format!("{{{imp}, \"z\": \"").as_bytes());
    raw.extend_from_slice(b"\xed\xa0\x80\"}");
    assert!(decode_jwt_payload(&format!("{hdr}.{}.c2ln", b64(&raw))).is_err());
    // The same documents without the unreadable value are read.
    for (enc, bytes) in encodings(&format!(" {{{imp}}}")) {
        let m = decode_jwt_payload(&format!("{hdr}.{}.c2ln", b64(&bytes)))
            .unwrap_or_else(|e| panic!("{enc}: {e}"));
        assert!(impersonation_claims(&m).unwrap().0, "{enc}");
    }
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
