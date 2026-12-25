//! A test-side PKCS#12 reader (the `.p12` decodes, as go-pkcs12's
//! `DecodeChain` would read it): the MAC checked (RFC 7292 B.2 with
//! SHA-256, written here independently of src/pkcs12), both safes
//! decrypted with `pkcs5`'s PBES2 and the key read with p256's PKCS#8,
//! and a DER tree (`tree`) the oracle's `p12Tree` builds the same way.

use hmac::{Hmac, KeyInit, Mac};
use p256::pkcs8::DecodePrivateKey;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// One DER element: (tag, content, rest).
pub fn parse(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&l0, rest) = rest.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (len, rest) = if l0 < 0x80 {
        (l0 as usize, rest)
    } else {
        let k = (l0 & 0x7f) as usize;
        if k == 0 || k > 4 || rest.len() < k || rest[0] == 0 {
            return None;
        }
        let mut n = 0usize;
        for x in &rest[..k] {
            n = n << 8 | *x as usize;
        }
        if n < 0x80 {
            return None;
        }
        (n, &rest[k..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The elements of a constructed content.
pub fn items(mut b: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (t, c, r) = parse(b).expect("DER");
        out.push((t, c));
        b = r;
    }
    out
}

/// The oracle's `p12Tree`: `keep` = paths never descended into.
pub fn tree(b: &[u8], keep: &[String]) -> Value {
    fn node(b: &[u8], path: &str, keep: &[String]) -> (Value, usize) {
        let (tag, content, rest) = parse(b).expect("DER");
        let used = b.len() - rest.len();
        let join = |i: usize| {
            if path.is_empty() {
                i.to_string()
            } else {
                format!("{path}.{i}")
            }
        };
        let mut m = Map::new();
        m.insert("t".into(), json!(hex::encode([tag])));
        if tag & 0x20 != 0 {
            let mut kids = Vec::new();
            let mut c = content;
            while !c.is_empty() {
                let (k, n) = node(c, &join(kids.len()), keep);
                kids.push(k);
                c = &c[n..];
            }
            m.insert("c".into(), Value::Array(kids));
            return (Value::Object(m), used);
        }
        if tag == 0x04
            && !keep.iter().any(|k| k == path)
            && content.first().is_some_and(|f| f & 0x20 != 0)
        {
            if let Some((_, _, r)) = parse(content) {
                if r.is_empty() && full(content) {
                    let (inner, _) = node(content, &join(0), keep);
                    m.insert("d".into(), Value::Array(vec![inner]));
                    return (Value::Object(m), used);
                }
            }
        }
        m.insert("v".into(), json!(hex::encode(content)));
        (Value::Object(m), used)
    }
    // Go's p12Parse descends only when the whole element parses.
    fn full(b: &[u8]) -> bool {
        let Some((tag, content, rest)) = parse(b) else {
            return false;
        };
        if !rest.is_empty() {
            return false;
        }
        if tag & 0x20 != 0 {
            let mut c = content;
            while !c.is_empty() {
                let Some((_, _, r)) = parse(c) else {
                    return false;
                };
                if !full(&c[..c.len() - r.len()]) {
                    return false;
                }
                c = r;
            }
        }
        true
    }
    let (v, n) = node(b, "", keep);
    assert_eq!(n, b.len(), "trailing bytes");
    v
}

/// The oracle's `p12Mask`.
pub fn mask(tree: &mut Value, paths: &[String]) {
    for p in paths {
        let mut n = &mut *tree;
        for s in p.split('.') {
            let i: usize = s.parse().unwrap();
            let key = if n.get("c").is_some() { "c" } else { "d" };
            n = n
                .get_mut(key)
                .and_then(|k| k.get_mut(i))
                .unwrap_or_else(|| panic!("mask {p}: no such node"));
        }
        let len = n["v"]
            .as_str()
            .unwrap_or_else(|| panic!("mask {p}: not a primitive"))
            .len()
            / 2;
        *n = json!({"t": n["t"].clone(), "masked": len});
    }
}

/// What a `.p12` holds.
pub struct Decoded {
    pub key: p256::SecretKey,
    /// The key bag's PKCS#8 DER.
    pub pkcs8: Vec<u8>,
    /// Every cert bag's certificate, in order, with its localKeyId.
    pub certs: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pub key_id: Option<Vec<u8>>,
    pub mac_iterations: u32,
    /// Where the key bag's ciphertext sits in the `.p12` (start, end).
    pub key_ct: (usize, usize),
}

fn bmp(password: &str) -> Vec<u8> {
    let mut out: Vec<u8> = password
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .collect();
    out.extend_from_slice(&[0, 0]);
    out
}

fn int(b: &[u8]) -> u32 {
    b.iter().fold(0u32, |n, x| n << 8 | *x as u32)
}

/// RFC 7292 B.2, SHA-256, ID 3, 32 bytes (one block: c = 1).
fn mac_key(salt: &[u8], password: &[u8], iterations: u32) -> Vec<u8> {
    let fill = |p: &[u8]| -> Vec<u8> {
        if p.is_empty() {
            return Vec::new();
        }
        let n = p.len().div_ceil(64) * 64;
        p.iter().cycle().take(n).copied().collect()
    };
    let mut input = vec![3u8; 64];
    input.extend(fill(salt));
    input.extend(fill(password));
    let mut a = Sha256::digest(&input).to_vec();
    for _ in 1..iterations {
        a = Sha256::digest(&a).to_vec();
    }
    a
}

/// PBES2 (PBKDF2-HMAC-SHA-256, AES-256-CBC) of an AlgorithmIdentifier's
/// parameters and a ciphertext.
fn pbes2_decrypt(alg: &[u8], ct: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let a = items(parse(alg).ok_or("AlgorithmIdentifier")?.1);
    assert_eq!(
        a[0].1,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d]
    );
    let params = items(a[1].1);
    let kdf = items(params[0].1);
    let kdfp = items(kdf[1].1);
    let enc = items(params[1].1);
    let iv: [u8; 16] = enc[1].1.try_into().map_err(|_| "IV length")?;
    let p =
        pkcs5::pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(int(kdfp[1].1), kdfp[0].1, iv)
            .map_err(|e| e.to_string())?;
    p.decrypt(password, ct).map_err(|e| e.to_string())
}

/// A safe bag: its type OID, its value's DER and its localKeyId.
type Bag = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

fn bags(safe: &[u8]) -> Vec<Bag> {
    let (t, c, r) = parse(safe).unwrap();
    assert!(t == 0x30 && r.is_empty());
    items(c)
        .into_iter()
        .map(|(_, bag)| {
            let f = items(bag);
            let oid = f[0].1.to_vec();
            let value = items(f[1].1)[0];
            let value = [&[value.0][..], &der_len(value.1.len()), value.1].concat();
            let key_id = f.get(2).and_then(|(_, attrs)| {
                items(attrs).into_iter().find_map(|(_, a)| {
                    let a = items(a);
                    (a[0].1 == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15])
                        .then(|| items(a[1].1)[0].1.to_vec())
                })
            });
            (oid, value, key_id)
        })
        .collect()
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![n as u8];
    }
    let be = n.to_be_bytes();
    let s: Vec<u8> = be.iter().copied().skip_while(|b| *b == 0).collect();
    [&[0x80 | s.len() as u8][..], &s].concat()
}

/// Reads `p12` with `password`: Err when the MAC or a decryption fails.
pub fn decode(p12: &[u8], password: &str) -> Result<Decoded, String> {
    let (t, pfx, rest) = parse(p12).ok_or("not DER")?;
    if t != 0x30 || !rest.is_empty() {
        return Err("not one SEQUENCE".into());
    }
    let pfx = items(pfx);
    if pfx[0].1 != [3] {
        return Err("version".into());
    }
    let ci = items(pfx[1].1);
    let auth_safe = items(ci[1].1)[0].1;
    let mac = items(pfx[2].1);
    let digest = items(mac[0].1)[1].1;
    let iterations = int(mac[2].1);
    let k = mac_key(mac[1].1, &bmp(password), iterations);
    let mut h = <Hmac<Sha256> as KeyInit>::new_from_slice(&k).unwrap();
    h.update(auth_safe);
    h.verify_slice(digest).map_err(|_| "MAC: wrong password")?;

    let (_, safes, _) = parse(auth_safe).unwrap();
    let safes = items(safes);
    let mut certs = Vec::new();
    let mut key = None;
    let mut key_ct = (0, 0);
    for (_, ci) in safes {
        let f = items(ci);
        let content = items(f[1].1)[0].1;
        let plain = if f[0].1 == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06] {
            let ed = items(content);
            let eci = items(ed[1].1);
            let alg = [&[0x30][..], &der_len(eci[1].1.len()), eci[1].1].concat();
            pbes2_decrypt(&alg, eci[2].1, password)?
        } else {
            content.to_vec()
        };
        for (oid, value, key_id) in bags(&plain) {
            let inner = items(parse(&value).unwrap().1);
            if oid.ends_with(&[0x0c, 0x0a, 0x01, 0x03]) {
                // CertBag: SEQ { x509Certificate, [0] { OCTET cert } }.
                let cert = items(inner[1].1)[0].1.to_vec();
                certs.push((cert, key_id));
            } else if oid.ends_with(&[0x0c, 0x0a, 0x01, 0x02]) {
                let epki = inner;
                let alg = [&[0x30][..], &der_len(epki[0].1.len()), epki[0].1].concat();
                let pkcs8 = pbes2_decrypt(&alg, epki[1].1, password)?;
                let ct = epki[1].1;
                let start = p12
                    .windows(ct.len())
                    .position(|w| w == ct)
                    .ok_or("the key ciphertext isn't in the .p12")?;
                key_ct = (start, start + ct.len());
                key = Some((pkcs8, key_id));
            } else {
                return Err(format!("unknown bag {}", hex::encode(&oid)));
            }
        }
    }
    let (pkcs8, key_id) = key.ok_or("no key bag")?;
    let sk = p256::SecretKey::from_pkcs8_der(&pkcs8).map_err(|e| e.to_string())?;
    Ok(Decoded {
        key: sk,
        pkcs8,
        certs,
        key_id,
        mac_iterations: iterations,
        key_ct,
    })
}
