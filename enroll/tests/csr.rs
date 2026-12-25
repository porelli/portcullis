#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

//! csr.rs against Go: `validateCSR` over the hostile corpus
//! `validate_csr.json` (oracle generator `x509`, enroll's deleted oracle_x509_test.go:
//! every key × signature algorithm, broken signatures, hostile SPKIs and
//! subjects, SANs, PEM framing), and the ports of main_test.go's
//! TestValidateCSR / TestCSRKeyTypes and certapi_test.go's
//! TestSignedKeyMatchesCSR (their handler halves are Task 13 / 16's).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use enroll::csr::{
    client_leaf, issued_by, revocation_state, same_key, supported_csr_key, validate_csr,
};
use enroll::gocompat::json::{Number, Value};
use enroll::gocompat::x509::{parse_certificate, parse_csr, Cert};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::Value as J;

fn vectors() -> &'static Vec<J> {
    static V: OnceLock<Vec<J>> = OnceLock::new();
    V.get_or_init(|| {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors/validate_csr.json");
        let v: J = serde_json::from_slice(&std::fs::read(&path).expect("read validate_csr.json"))
            .expect("parse");
        v["cases"].as_array().expect("cases").clone()
    })
}

fn s<'a>(v: &'a J, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k} not a string"))
}

/// Go's validateCSR result text ("" = accepted) for every corpus case.
#[test]
fn csr_hostile_corpus_matches_go() {
    let mut bad = Vec::new();
    let mut accepted = 0;
    for c in vectors() {
        let pem = hex::decode(s(c, "pem")).expect("hex");
        let got = match validate_csr(&pem, s(c, "user"), s(c, "email")) {
            Ok(()) => String::new(),
            Err(e) => e,
        };
        if got.is_empty() {
            accepted += 1;
        }
        if got != s(c, "result") {
            bad.push(format!(
                "{}: go {:?} rust {got:?}",
                s(c, "name"),
                s(c, "result")
            ));
        }
    }
    assert!(vectors().len() > 2000 && accepted > 100, "corpus too small");
    assert!(
        bad.is_empty(),
        "{} of {} differ:\n{}",
        bad.len(),
        vectors().len(),
        bad[..bad.len().min(20)].join("\n")
    );
}

/// TestCSRKeyTypes (validateCSR half) over the corpus: the E10 set is
/// accepted with a good signature; P-224 and ML-DSA are refused as a key
/// type, broken signature or not, before the signature is judged.
#[test]
fn csr_key_types() {
    let mut by_key: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for c in vectors() {
        let name = s(c, "name");
        let Some(rest) = name
            .strip_prefix("key_")
            .or_else(|| name.strip_prefix("keybroken_"))
        else {
            continue;
        };
        let key = [
            "ecP-224",
            "ecP-256",
            "ecP-384",
            "ecP-521",
            "ed25519",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
            "rsa2048_",
        ]
        .into_iter()
        .find(|k| rest.starts_with(k));
        if let Some(k) = key {
            by_key.entry(k).or_default().push(s(c, "result").to_owned());
        }
    }
    for k in ["rsa2048_", "ecP-256", "ecP-384", "ecP-521", "ed25519"] {
        assert!(
            by_key[k].iter().any(|r| r.is_empty()),
            "{k}: never accepted"
        );
    }
    for k in ["ecP-224", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        let rs = &by_key[k];
        assert!(rs.len() >= 50, "{k}: {} cases", rs.len());
        assert!(
            rs.iter().all(|r| r == "csr key type is not supported"),
            "{k}: {rs:?}"
        );
    }
    assert!(!supported_csr_key(None));
}

// ---- a minimal DER builder for the TestValidateCSR port ----------------

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else if body.len() < 0x100 {
        out.extend([0x81, body.len() as u8]);
    } else {
        out.extend([0x82, (body.len() >> 8) as u8, body.len() as u8]);
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn oid(der_body: &[u8]) -> Vec<u8> {
    tlv(0x06, der_body)
}

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
const OID_EMAIL: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01];
const OID_EXT_REQ: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BC: &[u8] = &[0x55, 0x1d, 0x13];
const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
const OID_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// A Name of single-attribute RDNs (tag, oid, value).
fn name(attrs: &[(u8, &[u8], &str)]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = attrs
        .iter()
        .map(|(tag, o, v)| tlv(0x31, &seq(&[oid(o), tlv(*tag, v.as_bytes())])))
        .collect();
    seq(&rdns)
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).expect("key")
}

fn spki(k: &SigningKey) -> Vec<u8> {
    let point = k.verifying_key().to_sec1_point(false);
    let mut bits = vec![0u8];
    bits.extend_from_slice(point.as_bytes());
    seq(&[seq(&[oid(OID_EC), oid(OID_P256)]), tlv(0x03, &bits)])
}

/// tbs signed with ECDSA-SHA256 by `k`, wrapped as CSR or certificate.
fn signed(tbs: Vec<u8>, k: &SigningKey) -> Vec<u8> {
    let sig: Signature = k.sign(&tbs);
    let mut bits = vec![0u8];
    bits.extend_from_slice(sig.to_der().as_bytes());
    seq(&[tbs, seq(&[oid(OID_ECDSA_SHA256)]), tlv(0x03, &bits)])
}

/// SAN GeneralNames: (context tag, value).
fn san(names: &[(u8, &str)]) -> Vec<u8> {
    seq(&names
        .iter()
        .map(|(t, v)| tlv(0x80 | t, v.as_bytes()))
        .collect::<Vec<_>>())
}

fn csr_pem(subject: Vec<u8>, sans: Option<Vec<u8>>, k: &SigningKey) -> Vec<u8> {
    let attrs = match sans {
        None => Vec::new(),
        Some(v) => {
            let ext = seq(&[oid(OID_SAN), tlv(0x04, &v)]);
            seq(&[oid(OID_EXT_REQ), tlv(0x31, &seq(&[ext]))])
        }
    };
    let tbs = seq(&[tlv(0x02, &[0]), subject, spki(k), tlv(0xa0, &attrs)]);
    pem("CERTIFICATE REQUEST", &signed(tbs, k))
}

fn pem(typ: &str, der: &[u8]) -> Vec<u8> {
    let b64 = enroll::gocompat::base64::std_encode(der);
    let mut out = format!("-----BEGIN {typ}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {typ}-----\n"));
    out.into_bytes()
}

/// A self-signed v3 certificate for `k` (only its fields matter).
fn cert(cn: &str, k: &SigningKey, is_ca: bool, eku: Option<&[u8]>) -> Cert {
    let subject = name(&[(0x0c, OID_CN, cn)]);
    let mut exts = vec![seq(&[
        oid(OID_BC),
        tlv(0x01, &[0xff]),
        tlv(
            0x04,
            &seq(&if is_ca {
                vec![tlv(0x01, &[0xff])]
            } else {
                vec![]
            }),
        ),
    ])];
    if let Some(e) = eku {
        exts.push(seq(&[oid(OID_EKU), tlv(0x04, &seq(&[oid(e)]))]));
    }
    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[0x12, 0x34]),
        seq(&[oid(OID_ECDSA_SHA256)]),
        subject.clone(),
        seq(&[tlv(0x17, b"250101000000Z"), tlv(0x17, b"350101000000Z")]),
        subject,
        spki(k),
        tlv(0xa3, &seq(&exts)),
    ]);
    parse_certificate(&signed(tbs, k)).expect("parse test certificate")
}

const EMAIL: &str = "alice@example.com";

/// TestValidateCSR (main_test.go:40).
#[test]
fn validate_csr_like_go() {
    let k = key(0x11);
    let cn = |v: &str| name(&[(0x13, OID_CN, v)]);
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("cn only", csr_pem(cn("alice"), None, &k), true),
        (
            "cn+email",
            csr_pem(
                name(&[(0x13, OID_CN, "alice"), (0x16, OID_EMAIL, EMAIL)]),
                None,
                &k,
            ),
            true,
        ),
        ("wrong cn", csr_pem(cn("admin"), None, &k), false),
        (
            "extra O",
            csr_pem(
                name(&[(0x13, OID_O, "x"), (0x13, OID_CN, "alice")]),
                None,
                &k,
            ),
            false,
        ),
        (
            "dns san",
            csr_pem(cn("alice"), Some(san(&[(2, "hub.example.com")])), &k),
            false,
        ),
        (
            "other email",
            csr_pem(
                name(&[
                    (0x13, OID_CN, "alice"),
                    (0x16, OID_EMAIL, "bob@example.com"),
                ]),
                None,
                &k,
            ),
            false,
        ),
        (
            "own email san",
            csr_pem(cn("alice"), Some(san(&[(1, EMAIL)])), &k),
            true,
        ),
    ];
    for (n, pem, ok) in &cases {
        let r = validate_csr(pem, "alice", EMAIL);
        assert_eq!(r.is_ok(), *ok, "{n}: {r:?}");
    }
    assert!(
        validate_csr(b"garbage", "alice", EMAIL).is_err(),
        "garbage accepted"
    );
    // The texts, in Go's order.
    let text = |p: &[u8], e: &str| validate_csr(p, "alice", e).unwrap_err();
    assert_eq!(
        text(b"garbage", EMAIL),
        "csr is not a PEM certificate request"
    );
    assert_eq!(
        text(&cases[2].1, EMAIL),
        "csr common name does not match username"
    );
    assert_eq!(
        text(&cases[3].1, EMAIL),
        "csr subject has unexpected attribute 2.5.4.10"
    );
    assert_eq!(
        text(&cases[4].1, EMAIL),
        "csr must not contain DNS/IP/URI subject alternative names"
    );
    assert_eq!(
        text(&cases[5].1, EMAIL),
        "csr emailAddress does not match the user's email"
    );
    assert_eq!(
        text(&cases[1].1, ""),
        "csr emailAddress does not match the user's email"
    );
    assert_eq!(
        text(&cases[6].1, ""),
        "csr email SAN does not match the user's email"
    );
    // Case-insensitive email, as strings.EqualFold.
    assert!(validate_csr(&cases[1].1, "alice", "ALICE@example.COM").is_ok());
    // A broken signature.
    let mut der = parse_csr(&enroll::gocompat::pem::decode(&cases[0].1).unwrap().0.bytes)
        .unwrap()
        .raw;
    let last = der.len() - 1;
    der[last] ^= 1;
    assert_eq!(
        text(&pem("CERTIFICATE REQUEST", &der), EMAIL),
        "csr signature is invalid"
    );
    // Two CNs.
    let two = csr_pem(
        name(&[(0x13, OID_CN, "alice"), (0x13, OID_CN, "alice")]),
        None,
        &k,
    );
    assert_eq!(text(&two, EMAIL), "csr has multiple common names");
    // NEW CERTIFICATE REQUEST is the other accepted PEM type.
    let mut new = cases[0].1.clone();
    let s = String::from_utf8(new)
        .unwrap()
        .replace("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST");
    new = s.into_bytes();
    assert!(validate_csr(&new, "alice", EMAIL).is_ok());
}

/// TestSignedKeyMatchesCSR (certapi_test.go:656): `sameKey` is the check
/// the issue and renew paths make on Vault's answer (their handler halves
/// are ported with certapi, Task 16).
#[test]
fn signed_key_matches_csr() {
    let k = key(0x11);
    let other = key(0x22);
    let csr = csr_pem(name(&[(0x13, OID_CN, "alice")]), None, &k);
    assert!(same_key(
        &csr,
        &cert("alice", &k, false, Some(OID_CLIENT_AUTH))
    ));
    assert!(!same_key(
        &csr,
        &cert("alice", &other, false, Some(OID_CLIENT_AUTH))
    ));
    assert!(!same_key(b"garbage", &cert("alice", &k, false, None)));
}

/// clientLeaf (main.go:504) and issuedBy (browsercert.go:381).
#[test]
fn client_leaf_and_issued_by() {
    let k = key(0x11);
    assert!(client_leaf(&cert(
        "alice",
        &k,
        false,
        Some(OID_CLIENT_AUTH)
    )));
    assert!(!client_leaf(&cert("alice", &k, false, None)));
    assert!(!client_leaf(&cert(
        "alice",
        &k,
        true,
        Some(OID_CLIENT_AUTH)
    )));
    assert!(!client_leaf(&cert("", &k, false, Some(OID_CLIENT_AUTH))));
    assert!(!client_leaf(&cert(
        "alice",
        &k,
        false,
        Some(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])
    )));
    let ca = cert("ca", &k, true, None);
    assert!(issued_by(&ca, &ca));
    // Not a CA: CheckSignatureFrom refuses it as a parent.
    let leaf = cert("ca", &k, false, None);
    assert!(!issued_by(&leaf, &leaf));
    // Another key under the same name.
    let ca2 = cert("ca", &key(0x22), true, None);
    assert!(!issued_by(&ca, &ca2));
}

/// revocationState (main.go:522).
#[test]
fn revocation_state_like_go() {
    let num = |s: &str| Value::Number(Number::new(s).unwrap());
    assert_eq!(revocation_state(Some(&num("0"))), Ok(false));
    assert_eq!(revocation_state(Some(&num("1766000000"))), Ok(true));
    assert_eq!(
        revocation_state(Some(&num("1.5"))),
        Err("revocation_time \"1.5\" unreadable".into())
    );
    assert_eq!(
        revocation_state(Some(&num("99999999999999999999"))),
        Err("revocation_time \"99999999999999999999\" unreadable".into())
    );
    for (v, t) in [
        (None, "<nil>"),
        (Some(Value::Null), "<nil>"),
        (Some(Value::Bool(false)), "bool"),
        (Some(Value::String("0".into())), "string"),
        (Some(Value::Array(vec![])), "[]interface {}"),
        (
            Some(Value::Object(BTreeMap::new())),
            "map[string]interface {}",
        ),
    ] {
        assert_eq!(
            revocation_state(v.as_ref()),
            Err(format!("revocation_time missing or unreadable ({t})"))
        );
    }
}
