//! gocompat::ssh pinned by the Go oracle (enroll's deleted oracle_ssh_test.go,
//! `ssh_authorized_key.json`): x/crypto/ssh `ParseAuthorizedKey` over
//! every key type, RSA size and exponent, sk- keys, ML-DSA lengths,
//! certificates (Go-signed and hand-built broken ones), options,
//! comments, whitespace, line ends, bad base64, trailing data and seeded
//! mutations: the error text, or the type, comment, options, rest,
//! `MarshalAuthorizedKey`, the SHA-256 fingerprint and a certificate's
//! signed bytes. Plus the strict Ed25519 rules' small-order list, proven
//! against ed25519-dalek's own.

#![cfg(feature = "ssh")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load_obj, unhex, Mismatches};
use gocompat::ssh::{self, PublicKey};

fn hx(v: &serde_json::Value) -> Vec<u8> {
    unhex(v.as_str().expect("hex"))
}

#[test]
fn authorized_key_vectors() {
    let obj = load_obj("ssh_authorized_key.json");
    let recs = obj["records"].as_array().expect("records");
    assert!(recs.len() > 500, "{} records", recs.len());
    let mut m = Mismatches::default();
    let (mut oks, mut certs) = (0, 0);
    for r in recs {
        m.checked();
        let name = r["name"].as_str().unwrap();
        let input = hx(&r["in"]);
        let got = ssh::parse_authorized_key(&input);
        if !r["ok"].as_bool().unwrap() {
            let want = r["err"].as_str().unwrap();
            match got {
                Ok(a) => m.add(format!(
                    "{name}: want Err {want:?}, got Ok {}",
                    a.key.type_()
                )),
                Err(e) if e.0 != want => m.add(format!("{name}: want Err {want:?}, got {:?}", e.0)),
                Err(_) => {}
            }
            continue;
        }
        let a = match got {
            Ok(a) => a,
            Err(e) => {
                m.add(format!("{name}: want Ok, got Err {:?}", e.0));
                continue;
            }
        };
        oks += 1;
        let opts: Vec<Vec<u8>> = r["options"].as_array().unwrap().iter().map(hx).collect();
        let rest = r["rest"].as_str().map(unhex);
        let checks: [(&str, bool); 6] = [
            ("type", a.key.type_() == r["type"].as_str().unwrap()),
            ("comment", a.comment == hx(&r["comment"])),
            ("options", a.options == opts),
            ("rest", a.rest.map(<[u8]>::to_vec) == rest),
            (
                "marshal",
                ssh::marshal_authorized_key(&a.key) == hx(&r["marshal"]),
            ),
            (
                "fingerprint",
                ssh::fingerprint_sha256(&a.key) == r["fingerprint"].as_str().unwrap(),
            ),
        ];
        for (what, ok) in checks {
            if !ok {
                m.add(format!("{name}: {what} differs"));
            }
        }
        if let PublicKey::Cert(c) = &a.key {
            certs += 1;
            if c.bytes_for_signing() != hx(&r["signed"]) {
                m.add(format!("{name}: signed bytes differ"));
            }
            if c.serial.to_string() != r["serial"].as_str().unwrap() {
                m.add(format!("{name}: serial differs"));
            }
        } else if !r["signed"].as_str().unwrap().is_empty() {
            m.add(format!("{name}: Go parsed a certificate"));
        }
    }
    assert!(
        oks > 100 && certs > 15,
        "{oks} accepted, {certs} certificates"
    );
    m.finish("ssh authorized keys");
}

/// ED25519_SMALL_ORDER is exactly the torsion subgroup's canonical
/// encodings: eight distinct points, each canonical and each weak to
/// ed25519-dalek (the set verify_strict refuses).
#[test]
fn small_order_list_is_dalek_weak_set() {
    let mut seen = std::collections::BTreeSet::new();
    for p in ssh::ED25519_SMALL_ORDER {
        assert!(ssh::ed25519_canonical(&p), "{p:02x?} not canonical");
        let k = ssh::ed25519_dalek::VerifyingKey::from_bytes(&p).expect("decompresses");
        assert!(k.is_weak(), "{p:02x?} isn't of small order");
        assert_eq!(k.to_bytes(), p);
        seen.insert(p);
    }
    assert_eq!(seen.len(), 8);
    // A canonical point outside the list is not weak (the base point).
    let mut b = [0x66u8; 32];
    b[0] = 0x58;
    let k = ssh::ed25519_dalek::VerifyingKey::from_bytes(&b).expect("base point");
    assert!(!k.is_weak());
}
