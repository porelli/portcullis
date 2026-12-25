//! Signatures: x509.go's `signatureAlgorithmDetails` (x509.go:376),
//! `getSignatureAlgorithmFromAI` (x509.go:433) and `checkSignature`
//! (x509.go:1055), with crypto/rsa's PKCS #1 v1.5 and PSS verification
//! (crypto/rsa/fips.go, fips140/rsa) written out over `rsa::BoxedUint` so its
//! checks are Go's, ECDSA on the RustCrypto curves with Go's hash
//! truncation, and Ed25519 on ed25519-dalek's non-strict verify (Go's
//! rules: canonical S, non-canonical A and R bytes as given).

use rsa::BoxedUint;
use sha2::Digest;

use super::asn1::{self, Got, Params};
use super::key::{Curve, MlDsaParams, PublicKey};
use super::{Oid, PublicKeyAlgorithm};

/// `x509.SignatureAlgorithm` (Go's int values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    Unknown = 0,
    Md2WithRsa = 1,
    Md5WithRsa = 2,
    Sha1WithRsa = 3,
    Sha256WithRsa = 4,
    Sha384WithRsa = 5,
    Sha512WithRsa = 6,
    DsaWithSha1 = 7,
    DsaWithSha256 = 8,
    EcdsaWithSha1 = 9,
    EcdsaWithSha256 = 10,
    EcdsaWithSha384 = 11,
    EcdsaWithSha512 = 12,
    Sha256WithRsaPss = 13,
    Sha384WithRsaPss = 14,
    Sha512WithRsaPss = 15,
    PureEd25519 = 16,
    MlDsa44 = 17,
    MlDsa65 = 18,
    MlDsa87 = 19,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hash {
    None,
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn size(self) -> usize {
        match self {
            Hash::None => 0,
            Hash::Md5 => 16,
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    fn sum(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut h = D::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().to_vec()
        }
        match self {
            Hash::Sha1 => run::<sha1::Sha1>(parts),
            Hash::Sha256 => run::<sha2::Sha256>(parts),
            Hash::Sha384 => run::<sha2::Sha384>(parts),
            Hash::Sha512 => run::<sha2::Sha512>(parts),
            // Never hashed: MD5 is refused before, None has no digest.
            Hash::None | Hash::Md5 => Vec::new(),
        }
    }

    /// The DigestInfo prefixes of fips140/rsa/pkcs1v15.go.
    fn pkcs1_prefix(self) -> &'static [u8] {
        match self {
            Hash::Sha1 => &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
                0x14,
            ],
            Hash::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Hash::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Hash::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
            Hash::None | Hash::Md5 => &[],
        }
    }
}

struct Details {
    algo: SignatureAlgorithm,
    name: &'static str,
    oid: &'static [u32],
    pub_key_algo: PublicKeyAlgorithm,
    hash: Hash,
    pss: bool,
}

const fn d(
    algo: SignatureAlgorithm,
    name: &'static str,
    oid: &'static [u32],
    pub_key_algo: PublicKeyAlgorithm,
    hash: Hash,
    pss: bool,
) -> Details {
    Details {
        algo,
        name,
        oid,
        pub_key_algo,
        hash,
        pss,
    }
}

const OID_RSA_PSS: &[u32] = &[1, 2, 840, 113549, 1, 1, 10];
const OID_ED25519: &[u32] = &[1, 3, 101, 112];

/// `signatureAlgorithmDetails` (x509.go:376), in Go's order.
const DETAILS: &[Details] = {
    use PublicKeyAlgorithm as K;
    use SignatureAlgorithm as S;
    &[
        d(
            S::Md5WithRsa,
            "MD5-RSA",
            &[1, 2, 840, 113549, 1, 1, 4],
            K::Rsa,
            Hash::Md5,
            false,
        ),
        d(
            S::Sha1WithRsa,
            "SHA1-RSA",
            &[1, 2, 840, 113549, 1, 1, 5],
            K::Rsa,
            Hash::Sha1,
            false,
        ),
        d(
            S::Sha1WithRsa,
            "SHA1-RSA",
            &[1, 3, 14, 3, 2, 29],
            K::Rsa,
            Hash::Sha1,
            false,
        ),
        d(
            S::Sha256WithRsa,
            "SHA256-RSA",
            &[1, 2, 840, 113549, 1, 1, 11],
            K::Rsa,
            Hash::Sha256,
            false,
        ),
        d(
            S::Sha384WithRsa,
            "SHA384-RSA",
            &[1, 2, 840, 113549, 1, 1, 12],
            K::Rsa,
            Hash::Sha384,
            false,
        ),
        d(
            S::Sha512WithRsa,
            "SHA512-RSA",
            &[1, 2, 840, 113549, 1, 1, 13],
            K::Rsa,
            Hash::Sha512,
            false,
        ),
        d(
            S::Sha256WithRsaPss,
            "SHA256-RSAPSS",
            OID_RSA_PSS,
            K::Rsa,
            Hash::Sha256,
            true,
        ),
        d(
            S::Sha384WithRsaPss,
            "SHA384-RSAPSS",
            OID_RSA_PSS,
            K::Rsa,
            Hash::Sha384,
            true,
        ),
        d(
            S::Sha512WithRsaPss,
            "SHA512-RSAPSS",
            OID_RSA_PSS,
            K::Rsa,
            Hash::Sha512,
            true,
        ),
        d(
            S::DsaWithSha1,
            "DSA-SHA1",
            &[1, 2, 840, 10040, 4, 3],
            K::Dsa,
            Hash::Sha1,
            false,
        ),
        d(
            S::DsaWithSha256,
            "DSA-SHA256",
            &[2, 16, 840, 1, 101, 3, 4, 3, 2],
            K::Dsa,
            Hash::Sha256,
            false,
        ),
        d(
            S::EcdsaWithSha1,
            "ECDSA-SHA1",
            &[1, 2, 840, 10045, 4, 1],
            K::Ecdsa,
            Hash::Sha1,
            false,
        ),
        d(
            S::EcdsaWithSha256,
            "ECDSA-SHA256",
            &[1, 2, 840, 10045, 4, 3, 2],
            K::Ecdsa,
            Hash::Sha256,
            false,
        ),
        d(
            S::EcdsaWithSha384,
            "ECDSA-SHA384",
            &[1, 2, 840, 10045, 4, 3, 3],
            K::Ecdsa,
            Hash::Sha384,
            false,
        ),
        d(
            S::EcdsaWithSha512,
            "ECDSA-SHA512",
            &[1, 2, 840, 10045, 4, 3, 4],
            K::Ecdsa,
            Hash::Sha512,
            false,
        ),
        d(
            S::PureEd25519,
            "Ed25519",
            OID_ED25519,
            K::Ed25519,
            Hash::None,
            false,
        ),
        d(
            S::MlDsa44,
            "ML-DSA-44",
            super::OID_PUBLIC_KEY_MLDSA44,
            K::MlDsa,
            Hash::None,
            false,
        ),
        d(
            S::MlDsa65,
            "ML-DSA-65",
            super::OID_PUBLIC_KEY_MLDSA65,
            K::MlDsa,
            Hash::None,
            false,
        ),
        d(
            S::MlDsa87,
            "ML-DSA-87",
            super::OID_PUBLIC_KEY_MLDSA87,
            K::MlDsa,
            Hash::None,
            false,
        ),
    ]
};

impl SignatureAlgorithm {
    fn details(self) -> Option<&'static Details> {
        DETAILS.iter().find(|x| x.algo == self)
    }

    /// `SignatureAlgorithm.String`.
    pub fn name(self) -> String {
        match self.details() {
            Some(x) => x.name.to_owned(),
            None => {
                #[allow(
                    clippy::as_conversions,
                    reason = "a fieldless enum's discriminant (Go's int value); std has no From"
                )]
                let n = self as i32;
                n.to_string()
            }
        }
    }
}

/// `pssParameters` + the checks of `getSignatureAlgorithmFromAI`.
fn pss_algorithm(params: &[u8]) -> Option<SignatureAlgorithm> {
    // pssParameters: Hash [0] explicit, MGF [1] explicit, SaltLength [2]
    // explicit, TrailerField [3] optional explicit default 1.
    let (_, inner, _) = asn1::required(params, 0, asn1::SEQ, Params::default()).ok()?;
    let ex = |tag, optional| Params {
        explicit: true,
        tag: Some(tag),
        optional,
        ..Params::default()
    };
    let (o, hash_ai, _) = asn1::required(inner, 0, asn1::SEQ, ex(0, false)).ok()?;
    let (hash_oid, hash_params) = asn1::algorithm_identifier(hash_ai).ok()?;
    let (o, mgf_ai, _) = asn1::required(inner, o, asn1::SEQ, ex(1, false)).ok()?;
    let (mgf_oid, mgf_params) = asn1::algorithm_identifier(mgf_ai).ok()?;
    let (o, salt, _) = asn1::required(inner, o, asn1::INT, ex(2, false)).ok()?;
    let salt = asn1::int64(salt).ok()?;
    let trailer = match asn1::field(inner, o, asn1::INT, ex(3, true)).ok()? {
        (_, Got::Default) => 1,
        (_, Got::Val { inner: t, .. }) => asn1::int64(t).ok()?,
    };
    let (mgf_hash_oid, mgf_hash_params) = asn1::unmarshal_algorithm_identifier(mgf_params).ok()?;
    let null_or_empty = |p: &[u8]| p.is_empty() || p == [5, 0];
    if !null_or_empty(hash_params)
        || !mgf_oid.is(&[1, 2, 840, 113549, 1, 1, 8])
        || mgf_hash_oid != hash_oid
        || !null_or_empty(mgf_hash_params)
        || trailer != 1
    {
        return None;
    }
    if hash_oid.is(&[2, 16, 840, 1, 101, 3, 4, 2, 1]) && salt == 32 {
        Some(SignatureAlgorithm::Sha256WithRsaPss)
    } else if hash_oid.is(&[2, 16, 840, 1, 101, 3, 4, 2, 2]) && salt == 48 {
        Some(SignatureAlgorithm::Sha384WithRsaPss)
    } else if hash_oid.is(&[2, 16, 840, 1, 101, 3, 4, 2, 3]) && salt == 64 {
        Some(SignatureAlgorithm::Sha512WithRsaPss)
    } else {
        None
    }
}

/// `getSignatureAlgorithmFromAI` (x509.go:433): `params` is the
/// parameters' full bytes, empty when absent.
pub(crate) fn signature_algorithm_from_ai(oid: &Oid, params: &[u8]) -> SignatureAlgorithm {
    let o = oid.0.as_slice();
    let no_params = o == OID_ED25519
        || o == super::OID_PUBLIC_KEY_MLDSA44
        || o == super::OID_PUBLIC_KEY_MLDSA65
        || o == super::OID_PUBLIC_KEY_MLDSA87;
    if no_params && !params.is_empty() {
        return SignatureAlgorithm::Unknown;
    }
    if o != OID_RSA_PSS {
        return DETAILS
            .iter()
            .find(|x| x.oid == o)
            .map_or(SignatureAlgorithm::Unknown, |x| x.algo);
    }
    pss_algorithm(params).unwrap_or(SignatureAlgorithm::Unknown)
}

const ERR_UNSUPPORTED: &str = "x509: cannot verify signature: algorithm unimplemented";
const ERR_RSA_VERIFY: &str = "crypto/rsa: verification error";

/// `crypto/rsa`'s public-key checks before a verification (fips.go:383 /
/// 137 and fips140/rsa `checkPublicKey`); returns (n, e, k).
fn rsa_key(n: &[u8], e: i64) -> Result<(BoxedUint, u32, usize), String> {
    let nn = BoxedUint::from_be_slice_vartime(n);
    let bits = bit_len(&nn);
    if bits < 1024 {
        return Err(format!(
            "crypto/rsa: {bits}-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)"
        ));
    }
    if n.last().is_none_or(|b| b & 1 == 0) {
        return Err("crypto/rsa: public modulus is even".into());
    }
    if e < 2 {
        return Err("crypto/rsa: public exponent too small or negative".into());
    }
    if e & 1 == 0 {
        return Err("crypto/rsa: public exponent is even".into());
    }
    let Ok(e32) = u32::try_from(e) else {
        return Err("crypto/rsa: public exponent too large".into());
    };
    if e32 > (1u32 << 31).saturating_sub(1) {
        return Err("crypto/rsa: public exponent too large".into());
    }
    Ok((nn, e32, bits.div_ceil(8)))
}

/// n's length in bits (Go's `BitLen`; n is public).
fn bit_len(n: &BoxedUint) -> usize {
    usize::try_from(n.bit_width_vartime()).unwrap_or(usize::MAX)
}

/// `encrypt`: sig^e mod n as k bytes; `None` when sig ≥ n. `n` is odd
/// (`rsa_key`); every operand has n's precision.
fn rsa_encrypt(n: &BoxedUint, e: u32, k: usize, sig: &[u8]) -> Option<Vec<u8>> {
    let prec = n.bits_precision();
    let m = BoxedUint::from_be_slice(sig, prec).ok()?;
    if m >= *n {
        return None;
    }
    let odd = n.as_odd_vartime()?;
    let ee = BoxedUint::from_be_slice(&e.to_be_bytes(), prec).ok()?;
    let c = m.pow_mod(&ee, odd).to_be_bytes_trimmed_vartime();
    let pad = k.checked_sub(c.len())?;
    let mut out = vec![0u8; pad];
    out.extend(c);
    Some(out)
}

/// `rsa.VerifyPKCS1v15`.
fn verify_pkcs1v15(n: &[u8], e: i64, hash: Hash, hashed: &[u8], sig: &[u8]) -> Result<(), String> {
    let (nn, e, k) = rsa_key(n, e)?;
    if sig.len() != k {
        return Err(ERR_RSA_VERIFY.into());
    }
    let em = rsa_encrypt(&nn, e, k, sig).ok_or_else(|| ERR_RSA_VERIFY.to_owned())?;
    let prefix = hash.pkcs1_prefix();
    let t_len = prefix.len().saturating_add(hashed.len());
    if k < t_len.saturating_add(11) {
        return Err(ERR_RSA_VERIFY.into());
    }
    let mut expected = vec![0u8; k];
    if let Some(b) = expected.get_mut(1) {
        *b = 1;
    }
    let ps_end = k.saturating_sub(t_len).saturating_sub(1);
    for b in expected.get_mut(2..ps_end).unwrap_or_default() {
        *b = 0xff;
    }
    let t_start = k.saturating_sub(t_len);
    let h_start = k.saturating_sub(hashed.len());
    if let Some(dst) = expected.get_mut(t_start..h_start) {
        dst.copy_from_slice(prefix);
    }
    if let Some(dst) = expected.get_mut(h_start..) {
        dst.copy_from_slice(hashed);
    }
    if em == expected {
        Ok(())
    } else {
        Err(ERR_RSA_VERIFY.into())
    }
}

/// MGF1 mask XORed into `out`.
fn mgf1_xor(out: &mut [u8], hash: Hash, seed: &[u8]) {
    let mut counter: u32 = 0;
    let mut done = 0usize;
    while done < out.len() {
        let digest = hash.sum(&[seed, &counter.to_be_bytes()]);
        for &x in &digest {
            let Some(o) = out.get_mut(done) else {
                break;
            };
            *o ^= x;
            done = done.saturating_add(1);
        }
        counter = counter.wrapping_add(1);
    }
}

/// `rsa.VerifyPSS` with `PSSSaltLengthEqualsHash` (fips140/rsa
/// pkcs1v22.go:328 and `emsaPSSVerify`).
fn verify_pss(n: &[u8], e: i64, hash: Hash, digest: &[u8], sig: &[u8]) -> Result<(), String> {
    let (nn, e, k) = rsa_key(n, e)?;
    if sig.len() != k {
        return Err(ERR_RSA_VERIFY.into());
    }
    let em_bits = bit_len(&nn).saturating_sub(1);
    let em_len = em_bits.div_ceil(8);
    let mut em = rsa_encrypt(&nn, e, k, sig).ok_or_else(|| ERR_RSA_VERIFY.to_owned())?;
    while em.len() > em_len && !em.is_empty() {
        if em.first() != Some(&0) {
            return Err(ERR_RSA_VERIFY.into());
        }
        em.remove(0);
    }
    let h_len = hash.size();
    let s_len = h_len;
    let bad = || Err(ERR_RSA_VERIFY.to_owned());
    if em.len() != em_len || digest.len() != h_len {
        return bad();
    }
    if em_len < h_len.saturating_add(s_len).saturating_add(2) {
        return bad();
    }
    if em.last() != Some(&0xbc) {
        return bad();
    }
    let db_len = em_len.saturating_sub(h_len).saturating_sub(1);
    let (db, rest) = em.split_at_mut(db_len);
    let h = rest.get(..h_len).unwrap_or_default().to_vec();
    let top_bits = u32::try_from(em_len.saturating_mul(8).saturating_sub(em_bits)).unwrap_or(8);
    let bit_mask: u8 = 0xffu8.checked_shr(top_bits).unwrap_or(0);
    if db.first().is_some_and(|b| b & !bit_mask != 0) {
        return bad();
    }
    mgf1_xor(db, hash, &h);
    if let Some(b) = db.first_mut() {
        *b &= bit_mask;
    }
    let ps_len = em_len
        .saturating_sub(h_len)
        .saturating_sub(s_len)
        .saturating_sub(2);
    if db.get(..ps_len).unwrap_or_default().iter().any(|&b| b != 0) {
        return bad();
    }
    if db.get(ps_len) != Some(&0x01) {
        return bad();
    }
    let salt = db.get(db.len().saturating_sub(s_len)..).unwrap_or_default();
    let h0 = hash.sum(&[&[0u8; 8], digest, salt]);
    if h0 == h {
        Ok(())
    } else {
        bad()
    }
}

/// `ecdsa.VerifyASN1` on P-256 / P-384 / P-521 (crypto/ecdsa
/// `parseSignature`, fips140/ecdsa `verifyGeneric` / `hashToNat`).
fn verify_ecdsa(curve: Curve, point: &[u8], hash: &[u8], sig: &[u8]) -> bool {
    use super::cbs::{self as c, Cbs};
    use signature::hazmat::PrehashVerifier;
    let mut input = Cbs(sig);
    let Some(inner) = input.read_asn1(c::SEQUENCE) else {
        return false;
    };
    if !input.empty() {
        return false;
    }
    let mut inner = Cbs(inner);
    let (Some(r), Some(s)) = (inner.read_integer_bytes(), inner.read_integer_bytes()) else {
        return false;
    };
    if !inner.empty() {
        return false;
    }
    let size = curve.element_len();
    if r.len() > size || s.len() > size {
        return false;
    }
    let mut rs = vec![0u8; size.saturating_mul(2)];
    if let Some(dst) = rs.get_mut(size.saturating_sub(r.len())..size) {
        dst.copy_from_slice(r);
    }
    if let Some(dst) = rs.get_mut(size.saturating_mul(2).saturating_sub(s.len())..) {
        dst.copy_from_slice(s);
    }
    // hashToNat: a hash shorter than the order's byte size is the integer
    // itself, a longer one its leftmost bits; ecdsa 0.17's bits2scalar
    // does the same with the hash as given (no left padding: on P-521 a
    // 66-byte input would be shifted right by 7 bits).
    let prehash = hash;
    match curve {
        Curve::P256 => {
            let (Ok(vk), Ok(sg)) = (
                p256::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p256::ecdsa::Signature::from_slice(&rs),
            ) else {
                return false;
            };
            vk.verify_prehash(prehash, &sg).is_ok()
        }
        Curve::P384 => {
            let (Ok(vk), Ok(sg)) = (
                p384::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p384::ecdsa::Signature::from_slice(&rs),
            ) else {
                return false;
            };
            vk.verify_prehash(prehash, &sg).is_ok()
        }
        Curve::P521 => {
            let (Ok(vk), Ok(sg)) = (
                p521::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p521::ecdsa::Signature::from_slice(&rs),
            ) else {
                return false;
            };
            vk.verify_prehash(prehash, &sg).is_ok()
        }
        // Recorded deny-side class: no P-224 verifier (see the module docs).
        Curve::P224 => false,
    }
}

fn mismatch(want: PublicKeyAlgorithm, key: &PublicKey) -> String {
    format!(
        "x509: signature algorithm specifies an {} public key, but have public key of type {}",
        want.name(),
        key.go_type()
    )
}

/// `checkSignature` (x509.go:1055). `key` `None` is Go's nil key.
pub fn check_signature(
    algo: SignatureAlgorithm,
    signed: &[u8],
    signature: &[u8],
    key: Option<&PublicKey>,
    allow_sha1: bool,
) -> Result<(), String> {
    let (hash, pub_key_algo, pss) = match algo.details() {
        Some(x) => (x.hash, x.pub_key_algo, x.pss),
        None => (Hash::None, PublicKeyAlgorithm::Unknown, false),
    };
    let digest = match hash {
        Hash::None => {
            if pub_key_algo != PublicKeyAlgorithm::Ed25519
                && pub_key_algo != PublicKeyAlgorithm::MlDsa
            {
                return Err(ERR_UNSUPPORTED.into());
            }
            signed.to_vec()
        }
        Hash::Md5 => {
            return Err(format!(
                "x509: cannot verify signature: insecure algorithm {}",
                algo.name()
            ))
        }
        Hash::Sha1 if !allow_sha1 => {
            return Err(format!(
                "x509: cannot verify signature: insecure algorithm {}",
                algo.name()
            ))
        }
        h => h.sum(&[signed]),
    };
    let Some(key) = key else {
        return Err(ERR_UNSUPPORTED.into());
    };
    match key {
        PublicKey::Rsa { n, e } => {
            if pub_key_algo != PublicKeyAlgorithm::Rsa {
                return Err(mismatch(pub_key_algo, key));
            }
            if pss {
                verify_pss(n, *e, hash, &digest, signature)
            } else {
                verify_pkcs1v15(n, *e, hash, &digest, signature)
            }
        }
        PublicKey::Ecdsa { curve, point } => {
            if pub_key_algo != PublicKeyAlgorithm::Ecdsa {
                return Err(mismatch(pub_key_algo, key));
            }
            if *curve == Curve::P224 {
                // Recorded deny-side class: Go verifies P-224.
                return Err(ERR_UNSUPPORTED.into());
            }
            if verify_ecdsa(*curve, point, &digest, signature) {
                Ok(())
            } else {
                Err("x509: ECDSA verification failure".into())
            }
        }
        PublicKey::Ed25519(k) => {
            if pub_key_algo != PublicKeyAlgorithm::Ed25519 {
                return Err(mismatch(pub_key_algo, key));
            }
            let ok = match (
                ed25519_dalek::VerifyingKey::from_bytes(k),
                ed25519_dalek::Signature::from_slice(signature),
            ) {
                (Ok(vk), Ok(sg)) => {
                    use ed25519_dalek::Verifier;
                    vk.verify(&digest, &sg).is_ok()
                }
                _ => false,
            };
            if ok {
                Ok(())
            } else {
                Err("x509: Ed25519 verification failure".into())
            }
        }
        PublicKey::MlDsa { params, .. } => {
            if pub_key_algo != PublicKeyAlgorithm::MlDsa {
                return Err(mismatch(pub_key_algo, key));
            }
            let want = match params {
                MlDsaParams::MlDsa44 => SignatureAlgorithm::MlDsa44,
                MlDsaParams::MlDsa65 => SignatureAlgorithm::MlDsa65,
                MlDsaParams::MlDsa87 => SignatureAlgorithm::MlDsa87,
            };
            if algo != want {
                return Err(format!(
                    "x509: signature algorithm specifies an ML-DSA public key with {} parameters, but have a public key with {} parameters",
                    algo.name(),
                    params.name()
                ));
            }
            // Recorded deny-side class: Go verifies ML-DSA.
            Err(ERR_UNSUPPORTED.into())
        }
        PublicKey::Dsa { .. } => Err(ERR_UNSUPPORTED.into()),
    }
}
