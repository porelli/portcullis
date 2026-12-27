//! pkcs12 — go-pkcs12 v0.8.0 `Modern2023.Encode` (pkcs12.go:654) of one
//! P-256 key, its certificate and the CA certificates (ruling E9): the
//! PFX built as go-pkcs12 builds it, byte for byte.
//!
//! - The structure is go-pkcs12's `encoding/asn1` output written out
//!   (`Der` below): PFX v3 → the data ContentInfo → an authenticated safe
//!   of two ContentInfos — the certificates' SafeContents encrypted
//!   (encryptedData), then the key's unencrypted (data) holding one
//!   pkcs8ShroudedKeyBag — and the MacData. The leaf's cert bag and the
//!   key bag carry the localKeyId attribute (SHA-1 of the leaf), the CA
//!   bags an empty attribute SET (Go's `[]pkcs12Attribute{}` is not nil,
//!   so `asn1:"set,optional"` writes it).
//! - Encryption (both safes): PBES2 with PBKDF2-HMAC-SHA-256, 2048
//!   iterations, a 16-byte salt, AES-256-CBC with a 16-byte IV and
//!   PKCS#7 padding (`pbkdf2` into a `Zeroizing` key, then `cbc` over
//!   `aes`; the parameters written as Go writes them: no keyLength, the
//!   PRF with NULL parameters); the password as UTF-8 (go-pkcs12 turns
//!   its BMPString back into UTF-8 for PBES2).
//! - The MAC: HMAC-SHA-256 under RFC 7292 appendix B.2's key derivation
//!   (SHA-256, ID 3, 2048 iterations, the BMPString password with its two
//!   zero bytes) over the authenticated safe, a 16-byte salt, the
//!   AlgorithmIdentifier without parameters (Go's).
//! - The random reads in go-pkcs12's order: the key bag's salt and IV,
//!   the certificates' salt and IV, the MAC salt (80 bytes).
//!
//! Proven on the Go oracle (vectors `pkcs12_tree.json`): with go-pkcs12's
//! random stream replayed (`WithRand`) the bytes are equal, and with each
//! side's own randomness the ASN.1 trees are equal with salts, IVs,
//! ciphertexts and the MAC masked.
//!
//! Every buffer that holds the key or the `.p12` is `Zeroizing` and is
//! allocated at its final size (no reallocation leaves a copy behind), and
//! so are the PBKDF2 key and the MAC key. Not wiped (as in Go, which
//! wipes none of these): the AES-256 key schedule inside `aes` and the
//! CBC state inside `cbc` (their `zeroize` features are off: turning them
//! on would add a dependency edge to Cargo.lock), and the HMAC state
//! built from the MAC key (`hmac` has no zeroizing state).

use hmac::{Hmac, KeyInit, Mac};
use p256::pkcs8::EncodePrivateKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The encode failed (a random read, the key's PKCS#8, the encryption):
/// browsercert answers Go's "encode the .p12 failed". Never carries
/// key or password material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pkcs12Error;

/// go-pkcs12's `Modern2023` (pkcs12.go:158).
const ITERATIONS: u32 = 2048;
const SALT_LEN: usize = 16;
const IV_LEN: usize = 16;

// OIDs, as DER contents (pkcs12.go:215-224, safebags.go:17-21,
// crypto.go:27-37, mac.go:65-68).
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const OID_LOCAL_KEY_ID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15];
const OID_CERT_TYPE_X509: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
const OID_SHROUDED_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
];
const OID_CERT_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03,
];
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

// ---------------------------------------------------------------- DER

/// One DER element under construction: its tag and its content's parts.
/// [`Der::bytes`] allocates the encoding once, at its final size.
enum Der<'a> {
    /// A primitive element (or raw DER when `tag` is None).
    Prim(Option<u8>, &'a [u8]),
    /// A constructed element (SEQUENCE, SET, [0] EXPLICIT …).
    Cons(u8, Vec<Der<'a>>),
}

/// DER's length octets for `n` (`encoding/asn1`'s: short form below 128,
/// else the minimal long form).
fn len_octets(n: usize) -> ([u8; 9], usize) {
    let mut out = [0u8; 9];
    if n < 0x80 {
        out[0] = u8::try_from(n).unwrap_or(0);
        return (out, 1);
    }
    let be = n.to_be_bytes();
    let skip = be.iter().take_while(|b| **b == 0).count();
    let rest = be.get(skip..).unwrap_or_default();
    out[0] = 0x80 | u8::try_from(rest.len()).unwrap_or(0);
    for (o, b) in out.iter_mut().skip(1).zip(rest) {
        *o = *b;
    }
    (out, rest.len().saturating_add(1))
}

impl<'a> Der<'a> {
    fn seq(parts: Vec<Der<'a>>) -> Der<'a> {
        Der::Cons(0x30, parts)
    }
    fn set(parts: Vec<Der<'a>>) -> Der<'a> {
        Der::Cons(0x31, parts)
    }
    /// `asn1:"tag:0,explicit"`.
    fn explicit0(inner: Der<'a>) -> Der<'a> {
        Der::Cons(0xa0, vec![inner])
    }
    fn oid(contents: &'a [u8]) -> Der<'a> {
        Der::Prim(Some(0x06), contents)
    }
    fn octets(b: &'a [u8]) -> Der<'a> {
        Der::Prim(Some(0x04), b)
    }
    /// Already-encoded DER.
    fn raw(b: &'a [u8]) -> Der<'a> {
        Der::Prim(None, b)
    }

    fn content_len(&self) -> usize {
        match self {
            Der::Prim(_, b) => b.len(),
            Der::Cons(_, parts) => parts
                .iter()
                .fold(0usize, |n, p| n.saturating_add(p.encoded_len())),
        }
    }

    fn encoded_len(&self) -> usize {
        match self {
            Der::Prim(None, b) => b.len(),
            _ => {
                let n = self.content_len();
                n.saturating_add(len_octets(n).1).saturating_add(1)
            }
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        let tag = match self {
            Der::Prim(None, b) => {
                out.extend_from_slice(b);
                return;
            }
            Der::Prim(Some(t), _) | Der::Cons(t, _) => *t,
        };
        out.push(tag);
        let (l, n) = len_octets(self.content_len());
        out.extend_from_slice(l.get(..n).unwrap_or_default());
        match self {
            Der::Prim(_, b) => out.extend_from_slice(b),
            Der::Cons(_, parts) => parts.iter().for_each(|p| p.write(out)),
        }
    }

    /// The encoding, in a `Zeroizing` buffer of exactly its size.
    fn bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.encoded_len()));
        self.write(&mut out);
        out
    }
}

/// `asn1.Marshal` of a small non-negative `int` (the version, the
/// iteration count).
fn int_contents(v: u32) -> Vec<u8> {
    let be = v.to_be_bytes();
    let skip = be
        .iter()
        .take(be.len().saturating_sub(1))
        .take_while(|b| **b == 0)
        .count();
    let mut out = be.get(skip..).unwrap_or_default().to_vec();
    if out.first().is_some_and(|b| b & 0x80 != 0) {
        out.insert(0, 0);
    }
    out
}

// ---------------------------------------------------------------- the PFX

/// A certBag SafeBag (`makeCertBag`, pkcs12.go:731): the certificate
/// as an x509Certificate CertBag, then its attribute SET.
fn cert_bag<'a>(der: &'a [u8], attrs: Vec<Der<'a>>) -> Der<'a> {
    Der::seq(vec![
        Der::oid(OID_CERT_BAG),
        Der::explicit0(Der::seq(vec![
            Der::oid(OID_CERT_TYPE_X509),
            Der::explicit0(Der::octets(der)),
        ])),
        Der::set(attrs),
    ])
}

/// A random source (Go's `enc.rand`): fills the buffer or fails.
pub type Fill<'f> = &'f mut dyn FnMut(&mut [u8]) -> Result<(), Pkcs12Error>;

fn os_fill(buf: &mut [u8]) -> Result<(), Pkcs12Error> {
    crate::rng::fill(buf).map_err(|_| Pkcs12Error)
}

/// go-pkcs12 `bmpStringZeroTerminated` (bmp-string.go:12): UCS-2
/// big-endian and two zero bytes; a rune outside the BMP is an error.
fn bmp_zero_terminated(s: &str) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    let cap = s.len().saturating_mul(2).saturating_add(2);
    let mut out = Zeroizing::new(Vec::with_capacity(cap));
    for r in s.chars() {
        let u = u32::from(r);
        // utf16.EncodeRune(r) returns U+FFFD exactly when r needs no
        // surrogate pair (or is invalid, which a Rust char never is).
        let Ok(u) = u16::try_from(u) else {
            return Err(Pkcs12Error);
        };
        out.extend_from_slice(&u.to_be_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    Ok(out)
}

/// go-pkcs12 `fillWithRepeats` (pbkdf.go:38): `v`·⌈len/v⌉ bytes of
/// repeats of `pattern` (empty for an empty pattern).
fn fill_with_repeats(pattern: &[u8], v: usize, out: &mut Vec<u8>) {
    if pattern.is_empty() {
        return;
    }
    let n = pattern.len().div_ceil(v).saturating_mul(v);
    out.extend(pattern.iter().cycle().take(n));
}

/// go-pkcs12 `pbkdf` (pbkdf.go:47) for the MAC key: RFC 7292 B.2 with
/// SHA-256 (u = 32, v = 64), ID 3 and a 32-byte output, so c = 1 and the
/// I-adjustment step (B, C) never runs: A = H^r(D ‖ S ‖ P).
fn mac_key(salt: &[u8], bmp_password: &[u8], r: u32) -> Zeroizing<[u8; 32]> {
    const V: usize = 64;
    let len = V
        .saturating_add(salt.len().div_ceil(V).saturating_mul(V))
        .saturating_add(bmp_password.len().div_ceil(V).saturating_mul(V));
    let mut input = Zeroizing::new(Vec::with_capacity(len));
    input.extend(std::iter::repeat_n(3u8, V));
    fill_with_repeats(salt, V, &mut input);
    fill_with_repeats(bmp_password, V, &mut input);
    let mut a = Zeroizing::new([0u8; 32]);
    a.copy_from_slice(&Sha256::digest(input.as_slice()));
    for _ in 1..r {
        let next = Sha256::digest(a.as_slice());
        a.copy_from_slice(&next);
    }
    a
}

/// go-pkcs12 `makePBES2Parameters` (crypto.go:272): PBES2-params with
/// PBKDF2 (the salt, the iterations, no keyLength, hmacWithSHA256 with
/// NULL parameters) and AES-256-CBC with the IV.
fn pbes2_params<'a>(salt: &'a [u8], iv: &'a [u8], iterations: &'a [u8]) -> Der<'a> {
    Der::seq(vec![
        Der::seq(vec![
            Der::oid(OID_PBKDF2),
            Der::seq(vec![
                Der::octets(salt),
                Der::Prim(Some(0x02), iterations),
                Der::seq(vec![Der::oid(OID_HMAC_SHA256), Der::raw(&[0x05, 0x00])]),
            ]),
        ]),
        Der::seq(vec![Der::oid(OID_AES256_CBC), Der::octets(iv)]),
    ])
}

/// `pbEncrypt` (crypto.go:250) with PBES2: PBKDF2-HMAC-SHA-256 (2048
/// iterations) into a `Zeroizing` 32-byte key, then AES-256-CBC with
/// PKCS#7 padding in a `Zeroizing` buffer of the final size (the bytes
/// `pkcs5`'s PBES2 makes, without its unwiped key copy).
fn pbes2_encrypt(
    salt: &[u8; SALT_LEN],
    iv: &[u8; IV_LEN],
    password: &[u8],
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    use cbc::cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, ITERATIONS, &mut key[..]);
    let pad = 16usize.saturating_sub(plaintext.len() % 16);
    let total = plaintext.len().saturating_add(pad);
    let mut buf = Zeroizing::new(Vec::with_capacity(total));
    buf.extend_from_slice(plaintext);
    buf.resize(total, 0);
    let enc = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key[..], &iv[..])
        .map_err(|_| Pkcs12Error)?;
    let n = enc
        .encrypt_padded::<Pkcs7>(&mut buf, plaintext.len())
        .map_err(|_| Pkcs12Error)?
        .len();
    if n != total {
        return Err(Pkcs12Error);
    }
    Ok(buf)
}

/// go-pkcs12 `Modern2023.Encode(key, cert, caCerts, password)` with the
/// OS CSPRNG (`crypto/rand.Reader`). `cert` and `chain` are DER.
pub fn encode_modern2023(
    key: &p256::SecretKey,
    cert: &[u8],
    chain: &[&[u8]],
    password: &str,
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    encode_modern2023_with(&mut os_fill, key, cert, chain, password)
}

/// [`encode_modern2023`] with the random source given (Go's
/// `Modern2023.WithRand(r).Encode`; the oracle replays go-pkcs12's
/// stream through it).
pub fn encode_modern2023_with(
    fill: Fill<'_>,
    key: &p256::SecretKey,
    cert: &[u8],
    chain: &[&[u8]],
    password: &str,
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    let bmp = bmp_zero_terminated(password)?;
    let iterations = int_contents(ITERATIONS);
    let fingerprint: [u8; 20] = sha1::Sha1::digest(cert).into();

    // localKeyId: SET { OCTET STRING sha1(leaf) }.
    let local_key_id = || {
        Der::seq(vec![
            Der::oid(OID_LOCAL_KEY_ID),
            Der::set(vec![Der::octets(&fingerprint)]),
        ])
    };
    // The key bag: encodePkcs8ShroudedKeyBag (safebags.go:52).
    let pkcs8 = key.to_pkcs8_der().map_err(|_| Pkcs12Error)?;
    let mut key_salt = Zeroizing::new([0u8; SALT_LEN]);
    let mut key_iv = Zeroizing::new([0u8; IV_LEN]);
    fill(&mut key_salt[..])?;
    fill(&mut key_iv[..])?;
    let key_ct = pbes2_encrypt(&key_salt, &key_iv, password.as_bytes(), pkcs8.as_bytes())?;
    drop(pkcs8);
    let shrouded = Der::seq(vec![
        Der::seq(vec![
            Der::oid(OID_PBES2),
            pbes2_params(&key_salt[..], &key_iv[..], &iterations),
        ]),
        Der::octets(&key_ct),
    ])
    .bytes();

    // The certificates' SafeContents, encrypted (makeSafeContents).
    let mut bags = vec![cert_bag(cert, vec![local_key_id()])];
    bags.extend(chain.iter().map(|c| cert_bag(c, Vec::new())));
    let cert_safe = Der::seq(bags).bytes();
    let mut cert_salt = Zeroizing::new([0u8; SALT_LEN]);
    let mut cert_iv = Zeroizing::new([0u8; IV_LEN]);
    fill(&mut cert_salt[..])?;
    fill(&mut cert_iv[..])?;
    let cert_ct = pbes2_encrypt(&cert_salt, &cert_iv, password.as_bytes(), &cert_safe)?;

    // The key's SafeContents, unencrypted.
    let key_safe = Der::seq(vec![Der::seq(vec![
        Der::oid(OID_SHROUDED_KEY_BAG),
        Der::explicit0(Der::raw(&shrouded)),
        Der::set(vec![local_key_id()]),
    ])])
    .bytes();

    let auth_safe = Der::seq(vec![
        Der::seq(vec![
            Der::oid(OID_ENCRYPTED_DATA),
            Der::explicit0(Der::seq(vec![
                Der::Prim(Some(0x02), &[0]),
                Der::seq(vec![
                    Der::oid(OID_DATA),
                    Der::seq(vec![
                        Der::oid(OID_PBES2),
                        pbes2_params(&cert_salt[..], &cert_iv[..], &iterations),
                    ]),
                    // EncryptedContent []byte `asn1:"tag:0,optional"`.
                    Der::Prim(Some(0x80), &cert_ct),
                ]),
            ])),
        ]),
        Der::seq(vec![
            Der::oid(OID_DATA),
            Der::explicit0(Der::octets(&key_safe)),
        ]),
    ])
    .bytes();

    // The MAC (computeMac, mac.go:200).
    let mut mac_salt = [0u8; SALT_LEN];
    fill(&mut mac_salt[..])?;
    let k = mac_key(&mac_salt, &bmp, ITERATIONS);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&k[..]).map_err(|_| Pkcs12Error)?;
    mac.update(&auth_safe);
    let digest = mac.finalize().into_bytes();

    let pfx = Der::seq(vec![
        Der::Prim(Some(0x02), &[3]),
        Der::seq(vec![
            Der::oid(OID_DATA),
            Der::explicit0(Der::octets(&auth_safe)),
        ]),
        Der::seq(vec![
            Der::seq(vec![
                Der::seq(vec![Der::oid(OID_SHA256)]),
                Der::octets(&digest),
            ]),
            Der::octets(&mac_salt),
            Der::Prim(Some(0x02), &iterations),
        ]),
    ]);
    Ok(pfx.bytes())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn lengths_and_ints_are_go_s() {
        assert_eq!(len_octets(0x7f).1, 1);
        let (l, n) = len_octets(0x80);
        assert_eq!(&l[..n], &[0x81, 0x80]);
        let (l, n) = len_octets(0x1234);
        assert_eq!(&l[..n], &[0x82, 0x12, 0x34]);
        assert_eq!(int_contents(0), vec![0]);
        assert_eq!(int_contents(3), vec![3]);
        assert_eq!(int_contents(2048), vec![0x08, 0x00]);
        assert_eq!(int_contents(0x80), vec![0x00, 0x80]);
    }

    #[test]
    fn bmp_is_ucs2_with_a_terminator() {
        assert_eq!(
            &bmp_zero_terminated("A-").unwrap()[..],
            &[0, 0x41, 0, 0x2d, 0, 0]
        );
        assert_eq!(&bmp_zero_terminated("").unwrap()[..], &[0, 0]);
        assert!(bmp_zero_terminated("\u{1F600}").is_err());
    }
}
