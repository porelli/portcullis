//! ssh — `golang.org/x/crypto/ssh` v0.62.0's public-key parsing and
//! printing, ported line by line (feature `ssh`): `ParseAuthorizedKey`
//! (keys.go:237) with `parseAuthorizedKey` (:134), `ParsePublicKey` (:341)
//! and every key parser it dispatches to (`parseRSA`, `parseECDSA`,
//! `parseSKECDSA`, `parseED25519`, `parseSKEd25519`, mldsa.go's
//! `parseMLDSA` / `parseComposite` for the go1.27 build, certs.go's
//! `parseCert` / `parseTuples` / `parseSignatureBody`), messages.go's
//! `Unmarshal` / `parseString` / `parseInt` semantics, each `Marshal`,
//! `MarshalAuthorizedKey` (:357) and `FingerprintSHA256` (:1766), with
//! Go's error texts and branch order.
//!
//! Acceptance is x/crypto's, not the ssh-key crate's: Go's base64 skips
//! `\r` / `\n` inside a key field, RSA mpints may be negative (and are
//! re-encoded minimally), certificate options must be in strictly
//! increasing order, ML-DSA keys are length-checked only (Go's
//! `mldsa.NewPublicKey`), and a certificate's signature is never verified
//! here (Go's parse doesn't either). Curve points are checked as Go's
//! `elliptic.Unmarshal` does (uncompressed, coordinates < p, on the curve)
//! by x509's `parse_ecdsa`.

use std::collections::BTreeMap;

use crate::strconv::quote_bytes;
use crate::x509::key::Curve;

pub const KEY_ALGO_RSA: &str = "ssh-rsa";
pub const KEY_ALGO_ECDSA256: &str = "ecdsa-sha2-nistp256";
pub const KEY_ALGO_SKECDSA256: &str = "sk-ecdsa-sha2-nistp256@openssh.com";
pub const KEY_ALGO_ECDSA384: &str = "ecdsa-sha2-nistp384";
pub const KEY_ALGO_ECDSA521: &str = "ecdsa-sha2-nistp521";
pub const KEY_ALGO_ED25519: &str = "ssh-ed25519";
pub const KEY_ALGO_SKED25519: &str = "sk-ssh-ed25519@openssh.com";
pub const KEY_ALGO_MLDSA44: &str = "ssh-mldsa-44";
pub const KEY_ALGO_MLDSA65: &str = "ssh-mldsa-65";
pub const KEY_ALGO_MLDSA87: &str = "ssh-mldsa-87";
pub const KEY_ALGO_MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519";
pub const KEY_ALGO_RSASHA256: &str = "rsa-sha2-256";
pub const KEY_ALGO_RSASHA512: &str = "rsa-sha2-512";

pub const CERT_ALGO_RSAV01: &str = "ssh-rsa-cert-v01@openssh.com";
pub const CERT_ALGO_ECDSA256V01: &str = "ecdsa-sha2-nistp256-cert-v01@openssh.com";
pub const CERT_ALGO_ECDSA384V01: &str = "ecdsa-sha2-nistp384-cert-v01@openssh.com";
pub const CERT_ALGO_ECDSA521V01: &str = "ecdsa-sha2-nistp521-cert-v01@openssh.com";
pub const CERT_ALGO_SKECDSA256V01: &str = "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com";
pub const CERT_ALGO_ED25519V01: &str = "ssh-ed25519-cert-v01@openssh.com";
pub const CERT_ALGO_SKED25519V01: &str = "sk-ssh-ed25519-cert-v01@openssh.com";
pub const CERT_ALGO_MLDSA44V01GO: &str = "ssh-mldsa-44-cert-v01@golang.org";
pub const CERT_ALGO_MLDSA65V01GO: &str = "ssh-mldsa-65-cert-v01@golang.org";
pub const CERT_ALGO_MLDSA87V01GO: &str = "ssh-mldsa-87-cert-v01@golang.org";
pub const CERT_ALGO_MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519-cert";
pub const CERT_ALGO_RSASHA256V01: &str = "rsa-sha2-256-cert-v01@openssh.com";
pub const CERT_ALGO_RSASHA512V01: &str = "rsa-sha2-512-cert-v01@openssh.com";

/// `ssh.UserCert` / `ssh.HostCert` (certs.go).
pub const USER_CERT: u32 = 1;
pub const HOST_CERT: u32 = 2;
/// `ssh.CertTimeInfinity`.
pub const CERT_TIME_INFINITY: u64 = u64::MAX;

/// certs.go `certKeyAlgoNames`: certificate algorithm → its key's.
const CERT_KEY_ALGO_NAMES: [(&str, &str); 13] = [
    (CERT_ALGO_RSAV01, KEY_ALGO_RSA),
    (CERT_ALGO_RSASHA256V01, KEY_ALGO_RSASHA256),
    (CERT_ALGO_RSASHA512V01, KEY_ALGO_RSASHA512),
    (CERT_ALGO_ECDSA256V01, KEY_ALGO_ECDSA256),
    (CERT_ALGO_ECDSA384V01, KEY_ALGO_ECDSA384),
    (CERT_ALGO_ECDSA521V01, KEY_ALGO_ECDSA521),
    (CERT_ALGO_SKECDSA256V01, KEY_ALGO_SKECDSA256),
    (CERT_ALGO_ED25519V01, KEY_ALGO_ED25519),
    (CERT_ALGO_SKED25519V01, KEY_ALGO_SKED25519),
    (CERT_ALGO_MLDSA44V01GO, KEY_ALGO_MLDSA44),
    (CERT_ALGO_MLDSA65V01GO, KEY_ALGO_MLDSA65),
    (CERT_ALGO_MLDSA87V01GO, KEY_ALGO_MLDSA87),
    (CERT_ALGO_MLDSA44_ED25519, KEY_ALGO_MLDSA44_ED25519),
];

fn cert_key_algo(algo: &[u8]) -> Option<&'static str> {
    CERT_KEY_ALGO_NAMES
        .iter()
        .find(|(c, _)| c.as_bytes() == algo)
        .map(|(_, k)| *k)
}

/// certs.go `certificateAlgo`: the certificate algorithm of a key type
/// (one entry per key type has it as its value).
fn certificate_algo(key_type: &str) -> &'static str {
    CERT_KEY_ALGO_NAMES
        .iter()
        .find(|(_, k)| *k == key_type)
        .map(|(c, _)| *c)
        .unwrap_or("")
}

/// common.go `keyFormatForAlgorithm` for the names `parsePubKey` doesn't
/// handle itself (every other name it lists is parsed before).
fn key_format_for_algorithm(algo: &[u8]) -> &'static str {
    match algo {
        b"ssh-rsa" | b"rsa-sha2-256" | b"rsa-sha2-512" => KEY_ALGO_RSA,
        b"ssh-rsa-cert-v01@openssh.com"
        | b"rsa-sha2-256-cert-v01@openssh.com"
        | b"rsa-sha2-512-cert-v01@openssh.com" => CERT_ALGO_RSAV01,
        _ => "",
    }
}

/// An x/crypto parse error: its `Error()` text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

type R<T> = Result<T, Error>;

fn err(s: impl Into<String>) -> Error {
    Error(s.into())
}

/// messages.go `errShortRead`.
fn short_read() -> Error {
    err("ssh: short read")
}

/// common.go `parseError(0)` (no struct here has an `sshtype`).
fn parse_error() -> Error {
    err("ssh: parse error in message type 0")
}

/// messages.go `fieldError(t, i, "")` for a string field.
fn field_error(field: &str, type_name: &str) -> Error {
    Error(format!(
        "ssh: unmarshal error for field {field} of type {type_name}"
    ))
}

/// A big.Int as `parseInt` reads it and `marshalInt` writes it: sign and
/// magnitude (big-endian, no leading zero byte; zero is empty and not
/// negative).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mpint {
    pub neg: bool,
    pub mag: Vec<u8>,
}

fn trim_zeros(b: &[u8]) -> Vec<u8> {
    let i = b.iter().position(|&c| c != 0).unwrap_or(b.len());
    b.get(i..).unwrap_or_default().to_vec()
}

/// big-endian `b + 1` (magnitudes).
fn add_one(b: &[u8]) -> Vec<u8> {
    let mut out = b.to_vec();
    for x in out.iter_mut().rev() {
        let (v, carry) = x.overflowing_add(1);
        *x = v;
        if !carry {
            return out;
        }
    }
    let mut r = vec![1u8];
    r.extend_from_slice(&out);
    r
}

/// big-endian `b − 1`, b > 0 (magnitudes).
fn sub_one(b: &[u8]) -> Vec<u8> {
    let mut out = b.to_vec();
    for x in out.iter_mut().rev() {
        let (v, borrow) = x.overflowing_sub(1);
        *x = v;
        if !borrow {
            break;
        }
    }
    trim_zeros(&out)
}

impl Mpint {
    /// `big.Int.BitLen` (of the absolute value).
    pub fn bit_len(&self) -> usize {
        match self.mag.first() {
            None => 0,
            Some(&top) => {
                // top is a u8: leading_zeros <= 8.
                let top_bits =
                    usize::try_from(8u32.saturating_sub(top.leading_zeros())).unwrap_or(0);
                self.mag
                    .len()
                    .saturating_sub(1)
                    .saturating_mul(8)
                    .saturating_add(top_bits)
            }
        }
    }

    /// `big.Int.Int64` (the low 64 bits, two's complement for negatives).
    fn int64(&self) -> i64 {
        let mut v: u64 = 0;
        for &b in self.mag.iter().rev().take(8).rev() {
            v = (v << 8) | u64::from(b);
        }
        let v = v.cast_signed();
        if self.neg {
            v.wrapping_neg()
        } else {
            v
        }
    }

    /// messages.go `marshalInt`'s content (without the length).
    fn content(&self) -> Vec<u8> {
        if self.mag.is_empty() {
            return Vec::new();
        }
        if self.neg {
            let mut bytes = sub_one(&self.mag);
            for b in bytes.iter_mut() {
                *b ^= 0xff;
            }
            if bytes.first().is_none_or(|&b| b & 0x80 == 0) {
                let mut r = vec![0xffu8];
                r.extend_from_slice(&bytes);
                return r;
            }
            bytes
        } else {
            let mut r = Vec::with_capacity(self.mag.len().saturating_add(1));
            if self.mag.first().is_some_and(|&b| b & 0x80 != 0) {
                r.push(0);
            }
            r.extend_from_slice(&self.mag);
            r
        }
    }
}

/// messages.go `parseString`.
fn parse_string(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = input.get(..4)?;
    let n = u32::from_be_bytes([*len.first()?, *len.get(1)?, *len.get(2)?, *len.get(3)?]);
    let rest = input.get(4..)?;
    let n = usize::try_from(n).ok()?;
    if rest.len() < n {
        return None;
    }
    Some((rest.get(..n)?, rest.get(n..)?))
}

/// messages.go `parseInt`.
fn parse_int(input: &[u8]) -> Option<(Mpint, &[u8])> {
    let (contents, rest) = parse_string(input)?;
    if contents.first().is_some_and(|&b| b & 0x80 == 0x80) {
        let not: Vec<u8> = contents.iter().map(|&b| !b).collect();
        let mag = trim_zeros(&add_one(&trim_zeros(&not)));
        Some((Mpint { neg: true, mag }, rest))
    } else {
        Some((
            Mpint {
                neg: false,
                mag: trim_zeros(contents),
            },
            rest,
        ))
    }
}

fn parse_u32(input: &[u8]) -> Option<(u32, &[u8])> {
    let b = input.get(..4)?;
    Some((
        u32::from_be_bytes([*b.first()?, *b.get(1)?, *b.get(2)?, *b.get(3)?]),
        input.get(4..)?,
    ))
}

fn parse_u64(input: &[u8]) -> Option<(u64, &[u8])> {
    let b: [u8; 8] = input.get(..8)?.try_into().ok()?;
    Some((u64::from_be_bytes(b), input.get(8..)?))
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    let n = u32::try_from(s.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(s);
}

fn put_mpint(out: &mut Vec<u8>, n: &Mpint) {
    put_string(out, &n.content());
}

/// The NIST curves of `ecdsa-sha2-*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
    P521,
}

impl EcCurve {
    /// `nistID`.
    pub fn nist_id(self) -> &'static str {
        match self {
            EcCurve::P256 => "nistp256",
            EcCurve::P384 => "nistp384",
            EcCurve::P521 => "nistp521",
        }
    }

    fn x509(self) -> Curve {
        match self {
            EcCurve::P256 => Curve::P256,
            EcCurve::P384 => Curve::P384,
            EcCurve::P521 => Curve::P521,
        }
    }
}

/// `elliptic.Unmarshal(curve, data) != nil` (Go 1.27: tag 4, exact
/// length, both coordinates < p, on the curve).
fn point_ok(curve: EcCurve, data: &[u8]) -> bool {
    crate::x509::key::parse_ecdsa(curve.x509(), data).is_ok()
}

/// A Go `ssh.PublicKey` as this package's parsers return them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// `*rsaPublicKey`: `e` odd, 3 ≤ e < 2^24; `n` ≤ 16384 bits (may be
    /// negative or zero: Go doesn't refuse it).
    Rsa { e: i64, n: Mpint },
    /// `*ecdsaPublicKey`: the uncompressed point.
    Ecdsa { curve: EcCurve, point: Vec<u8> },
    /// `*skECDSAPublicKey` (P-256).
    SkEcdsa {
        point: Vec<u8>,
        application: Vec<u8>,
    },
    /// `ed25519PublicKey` (32 bytes).
    Ed25519(Vec<u8>),
    /// `*skEd25519PublicKey`.
    SkEd25519 { key: Vec<u8>, application: Vec<u8> },
    /// `*mldsaPublicKey` (`algo` its type).
    MlDsa { algo: &'static str, key: Vec<u8> },
    /// `*sshCompositePublicKey` (ssh-mldsa44-ed25519).
    Composite { key: Vec<u8> },
    /// `*Certificate`.
    Cert(Box<Certificate>),
}

/// certs.go `Signature`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub format: Vec<u8>,
    pub blob: Vec<u8>,
    pub rest: Vec<u8>,
}

/// certs.go `Certificate` (Permissions' two maps inline).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub nonce: Vec<u8>,
    pub key: PublicKey,
    pub serial: u64,
    pub cert_type: u32,
    pub key_id: Vec<u8>,
    pub valid_principals: Vec<Vec<u8>>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub critical_options: BTreeMap<Vec<u8>, Vec<u8>>,
    pub extensions: BTreeMap<Vec<u8>, Vec<u8>>,
    pub reserved: Vec<u8>,
    pub signature_key: PublicKey,
    pub signature: Signature,
}

impl PublicKey {
    /// `Type()`.
    pub fn type_(&self) -> &'static str {
        match self {
            PublicKey::Rsa { .. } => KEY_ALGO_RSA,
            PublicKey::Ecdsa { curve, .. } => match curve {
                EcCurve::P256 => KEY_ALGO_ECDSA256,
                EcCurve::P384 => KEY_ALGO_ECDSA384,
                EcCurve::P521 => KEY_ALGO_ECDSA521,
            },
            PublicKey::SkEcdsa { .. } => KEY_ALGO_SKECDSA256,
            PublicKey::Ed25519(_) => KEY_ALGO_ED25519,
            PublicKey::SkEd25519 { .. } => KEY_ALGO_SKED25519,
            PublicKey::MlDsa { algo, .. } => algo,
            PublicKey::Composite { .. } => KEY_ALGO_MLDSA44_ED25519,
            PublicKey::Cert(c) => certificate_algo(c.key.type_()),
        }
    }

    /// `Marshal()`: the wire form.
    pub fn marshal(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            PublicKey::Rsa { e, n } => {
                put_string(&mut out, KEY_ALGO_RSA.as_bytes());
                put_mpint(
                    &mut out,
                    &Mpint {
                        neg: false,
                        mag: trim_zeros(&e.to_be_bytes()),
                    },
                );
                put_mpint(&mut out, n);
            }
            PublicKey::Ecdsa { curve, point } => {
                put_string(&mut out, self.type_().as_bytes());
                put_string(&mut out, curve.nist_id().as_bytes());
                put_string(&mut out, point);
            }
            PublicKey::SkEcdsa { point, application } => {
                put_string(&mut out, KEY_ALGO_SKECDSA256.as_bytes());
                put_string(&mut out, b"nistp256");
                put_string(&mut out, point);
                put_string(&mut out, application);
            }
            PublicKey::Ed25519(k) => {
                put_string(&mut out, KEY_ALGO_ED25519.as_bytes());
                put_string(&mut out, k);
            }
            PublicKey::SkEd25519 { key, application } => {
                put_string(&mut out, KEY_ALGO_SKED25519.as_bytes());
                put_string(&mut out, key);
                put_string(&mut out, application);
            }
            PublicKey::MlDsa { algo, key } => {
                put_string(&mut out, algo.as_bytes());
                put_string(&mut out, key);
            }
            PublicKey::Composite { key } => {
                put_string(&mut out, KEY_ALGO_MLDSA44_ED25519.as_bytes());
                put_string(&mut out, key);
            }
            PublicKey::Cert(c) => return c.marshal(),
        }
        out
    }

    /// The certificate, if this is one (`pk.(*ssh.Certificate)`).
    pub fn as_cert(&self) -> Option<&Certificate> {
        match self {
            PublicKey::Cert(c) => Some(c),
            _ => None,
        }
    }
}

/// certs.go `marshalTuples`: sorted by key, an empty value as an empty
/// string (a nested empty string reads back as "" and re-encodes so).
fn marshal_tuples(t: &BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in t {
        put_string(&mut out, k);
        if v.is_empty() {
            put_string(&mut out, b"");
        } else {
            let mut inner = Vec::new();
            put_string(&mut inner, v);
            put_string(&mut out, &inner);
        }
    }
    out
}

impl Certificate {
    /// certs.go `Marshal`.
    pub fn marshal(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, self.type_().as_bytes());
        put_string(&mut out, &self.nonce);
        let key = self.key.marshal();
        let key_rest = parse_string(&key).map(|(_, r)| r).unwrap_or_default();
        out.extend_from_slice(key_rest);
        out.extend_from_slice(&self.serial.to_be_bytes());
        out.extend_from_slice(&self.cert_type.to_be_bytes());
        put_string(&mut out, &self.key_id);
        let mut principals = Vec::new();
        for p in &self.valid_principals {
            put_string(&mut principals, p);
        }
        put_string(&mut out, &principals);
        out.extend_from_slice(&self.valid_after.to_be_bytes());
        out.extend_from_slice(&self.valid_before.to_be_bytes());
        put_string(&mut out, &marshal_tuples(&self.critical_options));
        put_string(&mut out, &marshal_tuples(&self.extensions));
        put_string(&mut out, &self.reserved);
        put_string(&mut out, &self.signature_key.marshal());
        let mut sig = Vec::new();
        put_string(&mut sig, &self.signature.format);
        put_string(&mut sig, &self.signature.blob);
        sig.extend_from_slice(&self.signature.rest);
        put_string(&mut out, &sig);
        out
    }

    /// `Type()`.
    pub fn type_(&self) -> &'static str {
        certificate_algo(self.key.type_())
    }

    /// certs.go `bytesForSigning`: the wire form without its trailing
    /// signature field (Marshal with no signature, its last 4 bytes, the
    /// empty signature's length, dropped).
    pub fn bytes_for_signing(&self) -> Vec<u8> {
        let full = self.marshal();
        // The signature field is the last string: 4 bytes length + body.
        let mut sig = Vec::new();
        put_string(&mut sig, &self.signature.format);
        put_string(&mut sig, &self.signature.blob);
        sig.extend_from_slice(&self.signature.rest);
        let cut = sig.len().saturating_add(4);
        full.get(..full.len().saturating_sub(cut))
            .unwrap_or_default()
            .to_vec()
    }
}

// ---------------------------------------------------------------- parsing

/// keys.go `parseRSA`.
fn parse_rsa(input: &[u8]) -> R<(PublicKey, &[u8])> {
    if input.is_empty() {
        return Err(parse_error());
    }
    let (e, rest) = parse_int(input).ok_or_else(short_read)?;
    let (n, rest) = parse_int(rest).ok_or_else(short_read)?;
    if n.bit_len() > 16384 {
        return Err(err("ssh: rsa modulus too large"));
    }
    if e.bit_len() > 24 {
        return Err(err("ssh: exponent too large"));
    }
    let e = e.int64();
    if e < 3 || e & 1 == 0 {
        return Err(err("ssh: incorrect exponent"));
    }
    Ok((PublicKey::Rsa { e, n }, rest))
}

/// keys.go `parseECDSA`.
fn parse_ecdsa_key<'a>(input: &'a [u8], expected: &str) -> R<(PublicKey, &'a [u8])> {
    if input.is_empty() {
        return Err(parse_error());
    }
    let (curve, rest) = parse_string(input).ok_or_else(|| field_error("Curve", ""))?;
    let (key, rest) = parse_string(rest).ok_or_else(short_read)?;
    let mut actual = b"ecdsa-sha2-".to_vec();
    actual.extend_from_slice(curve);
    if expected.as_bytes() != actual.as_slice() {
        return Err(Error(format!(
            "ssh: algorithm type mismatch: expected {}, found curve {} (type {})",
            quote_bytes(expected.as_bytes()),
            quote_bytes(curve),
            quote_bytes(&actual)
        )));
    }
    let c = match curve {
        b"nistp256" => EcCurve::P256,
        b"nistp384" => EcCurve::P384,
        b"nistp521" => EcCurve::P521,
        _ => return Err(err("ssh: unsupported curve")),
    };
    if !point_ok(c, key) {
        return Err(err("ssh: invalid curve point"));
    }
    Ok((
        PublicKey::Ecdsa {
            curve: c,
            point: key.to_vec(),
        },
        rest,
    ))
}

/// keys.go `parseSKECDSA`.
fn parse_sk_ecdsa(input: &[u8]) -> R<(PublicKey, &[u8])> {
    if input.is_empty() {
        return Err(parse_error());
    }
    let (curve, rest) = parse_string(input).ok_or_else(|| field_error("Curve", ""))?;
    let (key, rest) = parse_string(rest).ok_or_else(short_read)?;
    let (app, rest) = parse_string(rest).ok_or_else(|| field_error("Application", ""))?;
    if curve != b"nistp256" {
        return Err(err("ssh: unsupported curve"));
    }
    if !point_ok(EcCurve::P256, key) {
        return Err(err("ssh: invalid curve point"));
    }
    Ok((
        PublicKey::SkEcdsa {
            point: key.to_vec(),
            application: app.to_vec(),
        },
        rest,
    ))
}

/// keys.go `parseED25519`.
fn parse_ed25519(input: &[u8]) -> R<(PublicKey, &[u8])> {
    if input.is_empty() {
        return Err(parse_error());
    }
    let (key, rest) = parse_string(input).ok_or_else(short_read)?;
    if key.len() != 32 {
        return Err(Error(format!(
            "invalid size {} for Ed25519 public key",
            key.len()
        )));
    }
    Ok((PublicKey::Ed25519(key.to_vec()), rest))
}

/// keys.go `parseSKEd25519`.
fn parse_sk_ed25519(input: &[u8]) -> R<(PublicKey, &[u8])> {
    if input.is_empty() {
        return Err(parse_error());
    }
    let (key, rest) = parse_string(input).ok_or_else(short_read)?;
    let (app, rest) = parse_string(rest).ok_or_else(|| field_error("Application", ""))?;
    if key.len() != 32 {
        return Err(Error(format!(
            "invalid size {} for Ed25519 public key",
            key.len()
        )));
    }
    Ok((
        PublicKey::SkEd25519 {
            key: key.to_vec(),
            application: app.to_vec(),
        },
        rest,
    ))
}

/// mldsa.go `parseMLDSA` (go1.27): `mldsa.NewPublicKey` checks the length.
fn parse_mldsa<'a>(input: &'a [u8], algo: &'static str) -> R<(PublicKey, &'a [u8])> {
    let (name, len) = match algo {
        KEY_ALGO_MLDSA44 => ("ML-DSA-44", 1312),
        KEY_ALGO_MLDSA65 => ("ML-DSA-65", 1952),
        _ => ("ML-DSA-87", 2592),
    };
    if input.is_empty() {
        return Err(parse_error());
    }
    let (key, rest) = parse_string(input).ok_or_else(short_read)?;
    if key.len() != len {
        return Err(Error(format!(
            "ssh: invalid {name} public key: mldsa: invalid public key length"
        )));
    }
    Ok((
        PublicKey::MlDsa {
            algo,
            key: key.to_vec(),
        },
        rest,
    ))
}

/// mldsa.go `parseComposite` / `newCompositePublicKey` (ML-DSA-44 +
/// Ed25519: 1312 + 32 bytes).
fn parse_composite(input: &[u8]) -> R<(PublicKey, &[u8])> {
    if input.is_empty() {
        return Err(parse_error());
    }
    let (key, rest) = parse_string(input).ok_or_else(short_read)?;
    if key.len() != 1312 + 32 {
        return Err(Error(format!(
            "ssh: invalid {KEY_ALGO_MLDSA44_ED25519} public key size {}",
            key.len()
        )));
    }
    Ok((PublicKey::Composite { key: key.to_vec() }, rest))
}

/// certs.go `parseTuples`.
fn parse_tuples(mut input: &[u8]) -> R<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut tups = BTreeMap::new();
    let mut last: Option<Vec<u8>> = None;
    while !input.is_empty() {
        let (key, rest) = parse_string(input).ok_or_else(short_read)?;
        if last.as_deref().is_some_and(|l| key <= l) {
            return Err(err("ssh: certificate options are not in lexical order"));
        }
        last = Some(key.to_vec());
        let (val, rest) = parse_string(rest).ok_or_else(short_read)?;
        input = rest;
        if !val.is_empty() {
            let (v, extra) = parse_string(val).ok_or_else(short_read)?;
            if !extra.is_empty() {
                return Err(err(
                    "ssh: unexpected trailing data after certificate option value",
                ));
            }
            tups.insert(key.to_vec(), v.to_vec());
        } else {
            tups.insert(key.to_vec(), Vec::new());
        }
    }
    Ok(tups)
}

/// certs.go `parseSignatureBody`.
fn parse_signature_body(input: &[u8]) -> Option<(Signature, &[u8])> {
    let (format, rest) = parse_string(input)?;
    let (blob, rest) = parse_string(rest)?;
    match format {
        b"sk-ecdsa-sha2-nistp256@openssh.com"
        | b"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
        | b"sk-ssh-ed25519@openssh.com"
        | b"sk-ssh-ed25519-cert-v01@openssh.com" => Some((
            Signature {
                format: format.to_vec(),
                blob: blob.to_vec(),
                rest: rest.to_vec(),
            },
            &[],
        )),
        _ => Some((
            Signature {
                format: format.to_vec(),
                blob: blob.to_vec(),
                rest: Vec::new(),
            },
            rest,
        )),
    }
}

/// certs.go `parseCert`.
fn parse_cert(input: &[u8], priv_algo: &'static str) -> R<Certificate> {
    let (nonce, rest) = parse_string(input).ok_or_else(short_read)?;
    let (key, rest) = parse_pub_key(rest, priv_algo.as_bytes())?;
    // Unmarshal(rest, &genericCertData)
    if rest.is_empty() {
        return Err(parse_error());
    }
    let (serial, r) = parse_u64(rest).ok_or_else(short_read)?;
    let (cert_type, r) = parse_u32(r).ok_or_else(short_read)?;
    let (key_id, r) = parse_string(r).ok_or_else(|| field_error("KeyId", "genericCertData"))?;
    let (principals, r) = parse_string(r).ok_or_else(short_read)?;
    let (valid_after, r) = parse_u64(r).ok_or_else(short_read)?;
    let (valid_before, r) = parse_u64(r).ok_or_else(short_read)?;
    let (crit, r) = parse_string(r).ok_or_else(short_read)?;
    let (exts, r) = parse_string(r).ok_or_else(short_read)?;
    let (reserved, r) = parse_string(r).ok_or_else(short_read)?;
    let (sig_key, r) = parse_string(r).ok_or_else(short_read)?;
    let (sig, r) = parse_string(r).ok_or_else(short_read)?;
    if !r.is_empty() {
        return Err(parse_error());
    }
    let mut valid_principals = Vec::new();
    let mut p = principals;
    while !p.is_empty() {
        let (one, rest) = parse_string(p).ok_or_else(short_read)?;
        valid_principals.push(one.to_vec());
        p = rest;
    }
    let critical_options = parse_tuples(crit)?;
    let extensions = parse_tuples(exts)?;
    let Some((sig_algo, _)) = parse_string(sig_key) else {
        return Err(short_read());
    };
    if cert_key_algo(sig_algo).is_some() {
        return Err(Error(format!(
            "ssh: the signature key type {} is invalid for certificates",
            quote_bytes(sig_algo)
        )));
    }
    let signature_key = parse_public_key(sig_key)?;
    let signature = match parse_signature_body(sig) {
        Some((s, [])) => s,
        _ => return Err(err("ssh: signature parse error")),
    };
    Ok(Certificate {
        nonce: nonce.to_vec(),
        key,
        serial,
        cert_type,
        key_id: key_id.to_vec(),
        valid_principals,
        valid_after,
        valid_before,
        critical_options,
        extensions,
        reserved: reserved.to_vec(),
        signature_key,
        signature,
    })
}

/// keys.go `parsePubKey`.
fn parse_pub_key<'a>(input: &'a [u8], algo: &[u8]) -> R<(PublicKey, &'a [u8])> {
    match algo {
        b"ssh-rsa" => parse_rsa(input),
        b"ecdsa-sha2-nistp256" => parse_ecdsa_key(input, KEY_ALGO_ECDSA256),
        b"ecdsa-sha2-nistp384" => parse_ecdsa_key(input, KEY_ALGO_ECDSA384),
        b"ecdsa-sha2-nistp521" => parse_ecdsa_key(input, KEY_ALGO_ECDSA521),
        b"sk-ecdsa-sha2-nistp256@openssh.com" => parse_sk_ecdsa(input),
        b"ssh-ed25519" => parse_ed25519(input),
        b"sk-ssh-ed25519@openssh.com" => parse_sk_ed25519(input),
        b"ssh-mldsa-44" => parse_mldsa(input, KEY_ALGO_MLDSA44),
        b"ssh-mldsa-65" => parse_mldsa(input, KEY_ALGO_MLDSA65),
        b"ssh-mldsa-87" => parse_mldsa(input, KEY_ALGO_MLDSA87),
        b"ssh-mldsa44-ed25519" => parse_composite(input),
        b"ssh-rsa-cert-v01@openssh.com"
        | b"ecdsa-sha2-nistp256-cert-v01@openssh.com"
        | b"ecdsa-sha2-nistp384-cert-v01@openssh.com"
        | b"ecdsa-sha2-nistp521-cert-v01@openssh.com"
        | b"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
        | b"ssh-ed25519-cert-v01@openssh.com"
        | b"sk-ssh-ed25519-cert-v01@openssh.com"
        | b"ssh-mldsa-44-cert-v01@golang.org"
        | b"ssh-mldsa-65-cert-v01@golang.org"
        | b"ssh-mldsa-87-cert-v01@golang.org"
        | b"ssh-mldsa44-ed25519-cert" => {
            let priv_algo = cert_key_algo(algo).unwrap_or("");
            let c = parse_cert(input, priv_algo)?;
            Ok((PublicKey::Cert(Box::new(c)), &[]))
        }
        _ => {
            let f = key_format_for_algorithm(algo);
            if !f.is_empty() {
                return Err(Error(format!(
                    "ssh: signature algorithm {} isn't a key format; key is malformed and should be re-encoded with type {}",
                    quote_bytes(algo),
                    quote_bytes(f.as_bytes())
                )));
            }
            Err(Error(format!(
                "ssh: unknown key algorithm: {}",
                quote_bytes(algo)
            )))
        }
    }
}

/// keys.go `ParsePublicKey`.
pub fn parse_public_key(input: &[u8]) -> R<PublicKey> {
    let (algo, rest) = parse_string(input).ok_or_else(short_read)?;
    let (k, rest) = parse_pub_key(rest, algo)?;
    if !rest.is_empty() {
        return Err(err("ssh: trailing junk in public key"));
    }
    Ok(k)
}

fn is_space_tab(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

/// keys.go `trimSpace`: `bytes.Trim(in, " \t")`.
fn trim_space(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&c| !is_space_tab(c)).unwrap_or(b.len());
    let b = b.get(start..).unwrap_or_default();
    let end = b
        .iter()
        .rposition(|&c| !is_space_tab(c))
        .map_or(0, |i| i.saturating_add(1));
    b.get(..end).unwrap_or_default()
}

fn index_space_tab(b: &[u8]) -> Option<usize> {
    b.iter().position(|&c| is_space_tab(c))
}

/// keys.go `parseAuthorizedKey`: the key and its comment.
fn parse_authorized_key_fields(input: &[u8]) -> R<(PublicKey, Vec<u8>)> {
    let input = trim_space(input);
    let i = index_space_tab(input).unwrap_or(input.len());
    let b64 = input.get(..i).unwrap_or_default();
    let key = crate::base64::std_decode(b64).map_err(|e| Error(e.to_string()))?;
    let out = parse_public_key(&key)?;
    let comment = trim_space(input.get(i..).unwrap_or_default()).to_vec();
    Ok((out, comment))
}

/// What [`parse_authorized_key`] returns on success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedKey<'a> {
    pub key: PublicKey,
    pub comment: Vec<u8>,
    pub options: Vec<Vec<u8>>,
    /// The input after the key's line (`None` = Go's nil: the line had no
    /// `\n`).
    pub rest: Option<&'a [u8]>,
}

fn mismatch(declared: &[u8], key: &PublicKey) -> Error {
    Error(format!(
        "ssh: authorized keys key type mismatch: human-readable type {}, encoded type {}",
        quote_bytes(declared),
        quote_bytes(key.type_().as_bytes())
    ))
}

/// keys.go `ParseAuthorizedKey`: the first authorized_keys line that
/// parses (blank lines, `#` lines and invalid lines skipped), its comment,
/// options and the rest of the input.
pub fn parse_authorized_key(mut input: &[u8]) -> R<AuthorizedKey<'_>> {
    let mut last_err: Option<Error> = None;
    while !input.is_empty() {
        let (mut line, rest): (&[u8], Option<&[u8]>) = match input.iter().position(|&c| c == b'\n')
        {
            Some(end) => (
                input.get(..end).unwrap_or_default(),
                Some(input.get(end.saturating_add(1)..).unwrap_or_default()),
            ),
            None => (input, None),
        };
        let next = rest.unwrap_or_default();
        // dropCR
        if let Some(l) = line.strip_suffix(b"\r") {
            line = l;
        }
        line = trim_space(line);
        if line.is_empty() || line.first() == Some(&b'#') {
            input = next;
            continue;
        }
        let Some(i) = index_space_tab(line) else {
            input = next;
            continue;
        };
        let declared = line.get(..i).unwrap_or_default();
        match parse_authorized_key_fields(line.get(i..).unwrap_or_default()) {
            Ok((key, comment)) => {
                if declared == key.type_().as_bytes() {
                    return Ok(AuthorizedKey {
                        key,
                        comment,
                        options: Vec::new(),
                        rest,
                    });
                }
                last_err = Some(mismatch(declared, &key));
            }
            // x/crypto (keys.go:274) also has `if errors.Is(err,
            // errors.ErrUnsupported) { continue }` here. It is left out: on
            // go1.27 without FIPS mode no key parser returns ErrUnsupported,
            // so it can't be reached. Revisit it on any x/crypto bump.
            Err(e) => last_err = Some(e),
        }
        // No key type recognised. Maybe there's an options field at the
        // beginning (Go's loop, its index semantics included).
        let mut in_quote = false;
        let mut candidate: Vec<Vec<u8>> = Vec::new();
        let mut option_start = 0usize;
        let mut i = 0usize;
        for (j, &b) in line.iter().enumerate() {
            i = j;
            let is_end = !in_quote && is_space_tab(b);
            if (b == b',' && !in_quote) || is_end {
                if j > option_start {
                    candidate.push(line.get(option_start..j).unwrap_or_default().to_vec());
                }
                option_start = j.saturating_add(1);
            }
            if is_end {
                break;
            }
            if b == b'"' && (j == 0 || line.get(j.wrapping_sub(1)) != Some(&b'\\')) {
                in_quote = !in_quote;
            }
        }
        while i < line.len() && line.get(i).is_some_and(|&c| is_space_tab(c)) {
            i = i.saturating_add(1);
        }
        if i == line.len() {
            // Invalid line: unmatched quote
            input = next;
            continue;
        }
        let l2 = line.get(i..).unwrap_or_default();
        let Some(k) = index_space_tab(l2) else {
            input = next;
            continue;
        };
        let declared = l2.get(..k).unwrap_or_default();
        match parse_authorized_key_fields(l2.get(k..).unwrap_or_default()) {
            Ok((key, comment)) => {
                if declared == key.type_().as_bytes() {
                    return Ok(AuthorizedKey {
                        key,
                        comment,
                        options: candidate,
                        rest,
                    });
                }
                last_err = Some(mismatch(declared, &key));
            }
            Err(e) => last_err = Some(e),
        }
        input = next;
    }
    match last_err {
        Some(e) => Err(Error(format!(
            "ssh: no key found; last parsing error for ignored line: {e}"
        ))),
        None => Err(err("ssh: no key found")),
    }
}

/// keys.go `MarshalAuthorizedKey`: `<type> <base64>\n`.
pub fn marshal_authorized_key(key: &PublicKey) -> Vec<u8> {
    let mut out = key.type_().as_bytes().to_vec();
    out.push(b' ');
    out.extend_from_slice(crate::base64::std_encode(&key.marshal()).as_bytes());
    out.push(b'\n');
    out
}

/// keys.go `FingerprintSHA256`: `SHA256:` + unpadded base64 of the wire
/// form's SHA-256.
pub fn fingerprint_sha256(key: &PublicKey) -> String {
    use sha2::Digest;
    let sum = sha2::Sha256::digest(key.marshal());
    let mut s = crate::base64::std_encode(&sum);
    while s.ends_with('=') {
        s.pop();
    }
    format!("SHA256:{s}")
}

// ---------------------------------------------------------------- signatures

/// ed25519-dalek, for the tests that sign certificates (enroll's fake
/// Vault); gocompat itself only verifies.
pub use ed25519_dalek;

/// The group order L, little-endian (a signature's S must be below it).
pub const ED25519_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// The canonical encodings of the eight points of order 1, 2, 4 and 8
/// (enroll's Go `ed25519SmallOrder`, same order).
pub const ED25519_SMALL_ORDER: [[u8; 32]; 8] = [
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [0; 32],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0x80,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
];

/// enroll's Go `ed25519Canonical`: y (the low 255 bits) below
/// p = 2^255 − 19, and no sign bit on x = 0 (y = ±1).
pub fn ed25519_canonical(b: &[u8]) -> bool {
    let Ok(mut y) = <[u8; 32]>::try_from(b) else {
        return false;
    };
    let sign = y[31] & 0x80 != 0;
    y[31] &= 0x7f;
    let high =
        y[31] == 0x7f && y[0] >= 0xed && y.get(1..31).is_some_and(|m| m.iter().all(|&c| c == 0xff));
    if high {
        return false;
    }
    !(sign && (y == ED25519_SMALL_ORDER[0] || y == ED25519_SMALL_ORDER[1]))
}

/// enroll's Go `verifyEd25519Strict`: a canonical A and R, neither of
/// small order, S below L, then ed25519-dalek's `verify_strict` (which
/// refuses all of these itself too).
pub fn verify_ed25519_strict(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sb)) = (<[u8; 32]>::try_from(public), <[u8; 64]>::try_from(sig)) else {
        return false;
    };
    let (r, s) = sb.split_at(32);
    if !ed25519_canonical(&pk) || !ed25519_canonical(r) {
        return false;
    }
    if ED25519_SMALL_ORDER
        .iter()
        .any(|p| p.as_slice() == pk.as_slice() || p.as_slice() == r)
    {
        return false;
    }
    // S < L, from the most significant byte down.
    let below = s
        .iter()
        .rev()
        .zip(ED25519_L.iter().rev())
        .find(|(a, b)| a != b)
        .is_some_and(|(a, b)| a < b);
    if !below {
        return false;
    }
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&sb))
        .is_ok()
}
