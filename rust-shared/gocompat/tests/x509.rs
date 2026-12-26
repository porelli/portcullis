//! gocompat::x509 against Go 1.27.4 crypto/x509: the oracle vectors
//! `x509_csr.json` / `x509_cert.json` (generator `x509`,
//! enroll's deleted oracle_x509_test.go) and x509.go's signature table.
//!
//! Every summary is rebuilt from the Rust API exactly as the generator's
//! `xcsrSummary` / `xcertSummary` build it from Go's structs. The one
//! allowed difference is the recorded deny-side class: a signature by a
//! P-224 or ML-DSA key that Go verifies is refused here.

#![cfg(feature = "x509")]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use common::{load_obj, unhex, Mismatches};
use gocompat::x509::{
    check_signature, marshal_pkix_public_key, parse_certificate, parse_csr, AttrValue, Cert, Csr,
    Curve, Name, PublicKey, SignatureAlgorithm,
};
use sha2::Digest;

const UNSUPPORTED: &str = "x509: cannot verify signature: algorithm unimplemented";

fn xh(b: &[u8]) -> String {
    hex::encode(b)
}

fn xsha(b: &[u8]) -> String {
    hex::encode(&sha2::Sha256::digest(b)[..8])
}

/// big.Int.Text(16) of a magnitude.
fn text16(m: &[u8]) -> String {
    let s = hex::encode(m);
    let t = s.trim_start_matches('0');
    if t.is_empty() {
        "0".into()
    } else {
        t.into()
    }
}

fn bitlen(m: &[u8]) -> usize {
    let skip = m.iter().take_while(|b| **b == 0).count();
    let m = &m[skip..];
    match m.first() {
        None => 0,
        Some(b) => (m.len() - 1) * 8 + (8 - b.leading_zeros() as usize),
    }
}

fn key_summary(k: Option<&PublicKey>) -> String {
    let s = match k {
        None => return "nil".into(),
        Some(PublicKey::Rsa { n, e }) => format!("rsa:{}:{}:{}", bitlen(n), e, xsha(n)),
        Some(PublicKey::Ecdsa { curve, point }) => {
            format!("ecdsa:{}:{}", curve.name(), xsha(point))
        }
        Some(PublicKey::Ed25519(b)) => format!("ed25519:{}", xh(b)),
        Some(PublicKey::MlDsa { params, bytes }) => {
            format!("mldsa:{}:{}", params.name(), xsha(bytes))
        }
        Some(PublicKey::Dsa { p, q, g, y }) => format!(
            "dsa:{}:{}:{}:{}",
            text16(p),
            text16(q),
            text16(g),
            text16(y)
        ),
    };
    match marshal_pkix_public_key(k) {
        Ok(m) => format!("{s}:m={}", xsha(&m)),
        Err(_) => format!("{s}:m=err"),
    }
}

fn names(n: &Name) -> String {
    n.names
        .iter()
        .map(|a| {
            let v = match &a.value {
                AttrValue::Str(s) => format!("s{}", xh(s.as_bytes())),
                _ => "o".into(),
            };
            format!("{}={v}", a.typ)
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn strs(ss: &[String]) -> String {
    ss.iter()
        .map(|s| xh(s.as_bytes()))
        .collect::<Vec<_>>()
        .join(",")
}

fn ips(ips: &[Vec<u8>]) -> String {
    ips.iter().map(|i| xh(i)).collect::<Vec<_>>().join(",")
}

fn csr_summary(c: &Csr) -> String {
    let exts: Vec<String> = c
        .extensions
        .iter()
        .map(|e| format!("{}:{}:{}", e.id, e.critical, xh(&e.value)))
        .collect();
    [
        format!("v={}", c.version),
        format!("sa={}", c.signature_algorithm as i32),
        format!("pka={}", c.public_key_algorithm as i32),
        format!("key={}", key_summary(c.public_key.as_ref())),
        format!("raw={}", xsha(&c.raw)),
        format!("tbs={}", xsha(&c.raw_tbs)),
        format!("spki={}", xsha(&c.raw_spki)),
        format!("subj={}", xh(&c.raw_subject)),
        format!("sig={}", xsha(&c.signature)),
        format!("cn={}", xh(c.subject.common_name.as_bytes())),
        format!("names={}", names(&c.subject)),
        format!("dns={}", strs(&c.dns_names)),
        format!("email={}", strs(&c.email_addresses)),
        format!("ip={}", ips(&c.ip_addresses)),
        format!("uris={}", c.uris.len()),
        format!("exts={}", exts.join(",")),
    ]
    .join("|")
}

fn cert_summary(c: &Cert) -> String {
    let exts: Vec<String> = c
        .extensions
        .iter()
        .map(|e| format!("{}:{}:{}", e.id, e.critical, xsha(&e.value)))
        .collect();
    let join = |v: Vec<String>| v.join(",");
    [
        format!("v={}", c.version),
        format!("serial={}", text16(&c.serial)),
        format!("sa={}", c.signature_algorithm as i32),
        format!("pka={}", c.public_key_algorithm as i32),
        format!("key={}", key_summary(c.public_key.as_ref())),
        format!("raw={}", xsha(&c.raw)),
        format!("tbs={}", xsha(&c.raw_tbs)),
        format!("spki={}", xsha(&c.raw_spki)),
        format!("issuer={}", xh(&c.raw_issuer)),
        format!("subj={}", xh(&c.raw_subject)),
        format!("sig={}", xsha(&c.signature)),
        format!("cn={}", xh(c.subject.common_name.as_bytes())),
        format!("icn={}", xh(c.issuer.common_name.as_bytes())),
        format!("names={}", names(&c.subject)),
        format!("nb={}", c.not_before.unix),
        format!("na={}", c.not_after.unix),
        format!(
            "bc={}:{}:{}:{}",
            c.basic_constraints_valid, c.is_ca, c.max_path_len, c.max_path_len_zero
        ),
        format!("ku={}", c.key_usage),
        format!(
            "eku={}",
            join(c.ext_key_usage.iter().map(|e| e.to_string()).collect())
        ),
        format!(
            "ueku={}",
            join(
                c.unknown_ext_key_usage
                    .iter()
                    .map(|o| o.to_string())
                    .collect()
            )
        ),
        format!("dns={}", strs(&c.dns_names)),
        format!("email={}", strs(&c.email_addresses)),
        format!("ip={}", ips(&c.ip_addresses)),
        format!("uris={}", c.uris.len()),
        format!("exts={}", exts.join(",")),
        format!(
            "crit={}",
            join(
                c.unhandled_critical_extensions
                    .iter()
                    .map(|o| o.to_string())
                    .collect()
            )
        ),
    ]
    .join("|")
}

/// The recorded deny-side class: a key Go verifies with and this crate
/// refuses with `ErrUnsupportedAlgorithm`.
fn deny_side_key(k: Option<&PublicKey>) -> bool {
    matches!(
        k,
        Some(PublicKey::Ecdsa {
            curve: Curve::P224,
            ..
        }) | Some(PublicKey::MlDsa { .. })
    )
}

fn field<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("")
}

#[test]
fn x509_csr_vectors() {
    let obj = load_obj("x509_csr.json");
    let cases = obj["cases"].as_array().expect("cases");
    let mut m = Mismatches::default();
    let mut deny_side = 0usize;
    for c in cases {
        m.checked();
        let name = field(c, "name");
        let der = unhex(field(c, "der"));
        let got = parse_csr(&der);
        match (field(c, "parse"), &got) {
            ("ok", Ok(csr)) => {
                let s = csr_summary(csr);
                if s != field(c, "summary") {
                    m.add(format!(
                        "{name}: summary\n    go   {}\n    rust {s}",
                        field(c, "summary")
                    ));
                }
                let check = csr.check_signature();
                match (field(c, "check"), &check) {
                    ("ok", Ok(())) | ("err", Err(_)) => {}
                    ("ok", Err(e))
                        if deny_side_key(csr.public_key.as_ref()) && e == UNSUPPORTED =>
                    {
                        deny_side += 1
                    }
                    (want, got) => m.add(format!("{name}: check go {want} rust {got:?}")),
                }
            }
            ("err", Err(_)) => {}
            (want, got) => m.add(format!(
                "{name}: parse go {want} rust {:?}",
                got.as_ref().map(|_| "ok")
            )),
        }
    }
    println!("x509_csr_vectors: {deny_side} recorded deny-side cases (P-224 / ML-DSA signatures)");
    assert_eq!(deny_side, 8, "the recorded deny-side class changed size");
    m.finish("x509_csr_vectors");
}

#[test]
fn x509_cert_vectors() {
    let obj = load_obj("x509_cert.json");
    let certs = obj["certs"].as_array().expect("certs");
    let mut m = Mismatches::default();
    let mut parsed: Vec<Option<Cert>> = Vec::new();
    for c in certs {
        m.checked();
        let name = field(c, "name");
        let der = unhex(field(c, "der"));
        let want = field(c, "err");
        match parse_certificate(&der) {
            Ok(cert) => {
                if !want.is_empty() {
                    m.add(format!("{name}: go refuses {want:?}, rust parses"));
                } else {
                    let s = cert_summary(&cert);
                    if s != field(c, "summary") {
                        m.add(format!(
                            "{name}: summary\n    go   {}\n    rust {s}",
                            field(c, "summary")
                        ));
                    }
                }
                parsed.push(Some(cert));
            }
            Err(e) => {
                if e != want {
                    m.add(format!("{name}: go {want:?} rust {e:?}"));
                }
                parsed.push(None);
            }
        }
    }
    let mut deny_side = 0usize;
    for p in obj["pairs"].as_array().expect("pairs") {
        m.checked();
        let name = field(p, "name");
        let child = p["child"].as_u64().expect("child") as usize;
        let parent = p["parent"].as_u64().expect("parent") as usize;
        let (Some(Some(c)), Some(Some(pa))) = (parsed.get(child), parsed.get(parent)) else {
            m.add(format!("{name}: pair names an unparsed certificate"));
            continue;
        };
        let got = c.check_signature_from(pa);
        match (field(p, "result"), &got) {
            ("ok", Ok(())) | ("err", Err(_)) => {}
            ("ok", Err(e)) if deny_side_key(pa.public_key.as_ref()) && e == UNSUPPORTED => {
                deny_side += 1
            }
            (want, got) => m.add(format!("{name}: CheckSignatureFrom go {want} rust {got:?}")),
        }
    }
    println!("x509_cert_vectors: {deny_side} recorded deny-side pairs (P-224 / ML-DSA signatures)");
    assert_eq!(deny_side, 9, "the recorded deny-side class changed size");
    m.finish("x509_cert_vectors");
}

/// x509.go:376-404 (`signatureAlgorithmDetails`), x509.go:266 (`SignatureAlgorithm.String`)
/// and the texts of `checkSignature` (x509.go:1055-1141).
#[test]
fn signature_table_exactly_go() {
    use SignatureAlgorithm as S;
    let names = [
        (S::Unknown, "0"),
        (S::Md2WithRsa, "1"),
        (S::Md5WithRsa, "MD5-RSA"),
        (S::Sha1WithRsa, "SHA1-RSA"),
        (S::Sha256WithRsa, "SHA256-RSA"),
        (S::Sha384WithRsa, "SHA384-RSA"),
        (S::Sha512WithRsa, "SHA512-RSA"),
        (S::DsaWithSha1, "DSA-SHA1"),
        (S::DsaWithSha256, "DSA-SHA256"),
        (S::EcdsaWithSha1, "ECDSA-SHA1"),
        (S::EcdsaWithSha256, "ECDSA-SHA256"),
        (S::EcdsaWithSha384, "ECDSA-SHA384"),
        (S::EcdsaWithSha512, "ECDSA-SHA512"),
        (S::Sha256WithRsaPss, "SHA256-RSAPSS"),
        (S::Sha384WithRsaPss, "SHA384-RSAPSS"),
        (S::Sha512WithRsaPss, "SHA512-RSAPSS"),
        (S::PureEd25519, "Ed25519"),
        (S::MlDsa44, "ML-DSA-44"),
        (S::MlDsa65, "ML-DSA-65"),
        (S::MlDsa87, "ML-DSA-87"),
    ];
    for (i, (a, n)) in names.iter().enumerate() {
        assert_eq!(*a as i32, i as i32);
        assert_eq!(a.name(), *n);
    }
    let rsa = PublicKey::Rsa {
        n: vec![0xc5; 256],
        e: 65537,
    };
    let ed = PublicKey::Ed25519([0; 32]);
    let insecure = |a: S| {
        format!(
            "x509: cannot verify signature: insecure algorithm {}",
            a.name()
        )
    };
    // MD5 never; SHA-1 only for CSRs (allowSHA1).
    assert_eq!(
        check_signature(S::Md5WithRsa, b"x", b"", Some(&rsa), true),
        Err(insecure(S::Md5WithRsa))
    );
    assert_eq!(
        check_signature(S::Sha1WithRsa, b"x", b"", Some(&rsa), false),
        Err(insecure(S::Sha1WithRsa))
    );
    assert_eq!(
        check_signature(S::EcdsaWithSha1, b"x", b"", Some(&rsa), false),
        Err(insecure(S::EcdsaWithSha1))
    );
    assert_eq!(
        check_signature(S::DsaWithSha1, b"x", b"", Some(&rsa), false),
        Err(insecure(S::DsaWithSha1))
    );
    // No hash and not Ed25519 / ML-DSA: unimplemented.
    for a in [S::Unknown, S::Md2WithRsa] {
        assert_eq!(
            check_signature(a, b"x", b"", Some(&rsa), true),
            Err(UNSUPPORTED.into())
        );
    }
    // A nil key.
    assert_eq!(
        check_signature(S::Sha256WithRsa, b"x", b"", None, true),
        Err(UNSUPPORTED.into())
    );
    // Key type against the algorithm's.
    assert_eq!(
        check_signature(S::EcdsaWithSha256, b"x", b"", Some(&rsa), true),
        Err("x509: signature algorithm specifies an ECDSA public key, but have public key of type *rsa.PublicKey".into())
    );
    assert_eq!(
        check_signature(S::DsaWithSha256, b"x", b"", Some(&rsa), true),
        Err("x509: signature algorithm specifies an DSA public key, but have public key of type *rsa.PublicKey".into())
    );
    assert_eq!(
        check_signature(S::Sha256WithRsa, b"x", b"", Some(&ed), true),
        Err("x509: signature algorithm specifies an RSA public key, but have public key of type ed25519.PublicKey".into())
    );
    let ml = PublicKey::MlDsa {
        params: gocompat::x509::MlDsaParams::MlDsa44,
        bytes: vec![0; 1312],
    };
    assert_eq!(
        check_signature(S::MlDsa65, b"x", b"", Some(&ml), true),
        Err("x509: signature algorithm specifies an ML-DSA public key with ML-DSA-65 parameters, but have a public key with ML-DSA-44 parameters".into())
    );
    // The recorded deny-side class.
    assert_eq!(
        check_signature(S::MlDsa44, b"x", b"", Some(&ml), true),
        Err(UNSUPPORTED.into())
    );
    // RSA: Go's 1024-bit floor and its key checks, before any arithmetic.
    let small = PublicKey::Rsa {
        n: vec![0xc5; 64],
        e: 65537,
    };
    assert_eq!(
        check_signature(S::Sha256WithRsa, b"x", b"", Some(&small), true),
        Err("crypto/rsa: 512-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)".into())
    );
    // An empty modulus (public API only; parsing refuses n <= 0): Go's
    // BitLen is 0, so the floor refuses it; never a panic.
    let empty = PublicKey::Rsa {
        n: Vec::new(),
        e: 65537,
    };
    assert_eq!(
        check_signature(S::Sha256WithRsa, b"x", b"", Some(&empty), true),
        Err("crypto/rsa: 0-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)".into())
    );
    let even = PublicKey::Rsa {
        n: vec![0xc4; 256],
        e: 65537,
    };
    assert_eq!(
        check_signature(S::Sha256WithRsa, b"x", b"", Some(&even), true),
        Err("crypto/rsa: public modulus is even".into())
    );
    for (e, want) in [
        (1, "crypto/rsa: public exponent too small or negative"),
        (65538, "crypto/rsa: public exponent is even"),
        ((1i64 << 31) + 1, "crypto/rsa: public exponent too large"),
    ] {
        let k = PublicKey::Rsa {
            n: vec![0xc5; 256],
            e,
        };
        assert_eq!(
            check_signature(S::Sha256WithRsa, b"x", b"", Some(&k), true),
            Err(want.into())
        );
    }
    // A wrong-length signature on a valid key.
    assert_eq!(
        check_signature(S::Sha256WithRsa, b"x", b"", Some(&rsa), true),
        Err("crypto/rsa: verification error".into())
    );
}

/// The helpers mcp-gate's JWK checks use (go-jose's x5t, Ed25519 `d`, EC
/// `IsOnCurve`): RFC 8032's test 1, FIPS 180's "abc", the P-256 base point.
#[test]
fn jwk_helpers() {
    use gocompat::x509::{ed25519_public_from_seed, parse_uncompressed_ecdsa, sha1_sum, Curve};
    let seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(
        hex::encode(ed25519_public_from_seed(&seed)),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    assert_eq!(
        hex::encode(sha1_sum(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    let g = hex::decode(concat!(
        "04",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    ))
    .unwrap();
    assert!(parse_uncompressed_ecdsa(Curve::P256, &g).is_ok());
    let mut off = g.clone();
    *off.last_mut().unwrap() ^= 1;
    assert_eq!(
        parse_uncompressed_ecdsa(Curve::P256, &off),
        Err("P256 point not on curve".into())
    );
}
