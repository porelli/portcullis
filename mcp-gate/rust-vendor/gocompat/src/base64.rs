//! base64 — Go's `encoding/base64` (Go 1.27.4,
//! `src/encoding/base64/base64.go`): `EncodeToString` and `DecodeString`
//! for the standard and URL alphabets, padded or raw, and `Strict()`.
//! Decoding skips CR and LF anywhere, on every encoding, strict mode
//! included (`decodeQuantum`), and an error is Go's `CorruptInputError`
//! offset. The eight encodings (four forms, each also strict) are pinned by
//! enroll's `base64` vector and mcp-gate's `base64_mcp` vector.

use std::fmt;

const STD_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// A Go `base64.Encoding`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Encoding {
    alphabet: &'static [u8; 64],
    pad: Option<u8>,
    strict: bool,
}

impl fmt::Debug for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = if self.alphabet == STD_ALPHABET {
            "std"
        } else {
            "url"
        };
        write!(
            f,
            "Encoding({name}, {}, {})",
            if self.pad.is_some() { "padded" } else { "raw" },
            if self.strict { "strict" } else { "lax" }
        )
    }
}

/// Go `base64.CorruptInputError` (base64.go:286).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorruptInputError(pub usize);

impl fmt::Display for CorruptInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "illegal base64 data at input byte {}", self.0)
    }
}

impl std::error::Error for CorruptInputError {}

impl Encoding {
    /// Go `base64.StdEncoding`.
    pub const STD: Encoding = Encoding {
        alphabet: STD_ALPHABET,
        pad: Some(b'='),
        strict: false,
    };
    /// Go `base64.URLEncoding`.
    pub const URL: Encoding = Encoding {
        alphabet: URL_ALPHABET,
        pad: Some(b'='),
        strict: false,
    };
    /// Go `base64.RawStdEncoding`.
    pub const RAW_STD: Encoding = Encoding {
        alphabet: STD_ALPHABET,
        pad: None,
        strict: false,
    };
    /// Go `base64.RawURLEncoding`.
    pub const RAW_URL: Encoding = Encoding {
        alphabet: URL_ALPHABET,
        pad: None,
        strict: false,
    };

    /// Go `Encoding.Strict()` (base64.go:117): trailing padding bits must
    /// be zero.
    pub const fn strict(self) -> Encoding {
        Encoding {
            strict: true,
            ..self
        }
    }

    fn sym(&self, v: u32) -> u8 {
        self.alphabet
            .get(usize::try_from(v & 0x3F).unwrap_or(0))
            .copied()
            .unwrap_or(b'A')
    }

    /// Go `decodeMap[c]`: the symbol's index, or None (0xff).
    fn index(&self, c: u8) -> Option<u8> {
        self.alphabet
            .iter()
            .position(|&a| a == c)
            .and_then(|i| u8::try_from(i).ok())
    }

    /// Go `Encoding.EncodeToString` (`Encode`, base64.go:147).
    pub fn encode_to_string(&self, src: &[u8]) -> String {
        let mut out = Vec::with_capacity(src.len().div_ceil(3).saturating_mul(4));
        let (chunks, remainder) = src.as_chunks::<3>();
        for &[a, b, c] in chunks {
            let val = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
            out.extend([
                self.sym(val >> 18),
                self.sym(val >> 12),
                self.sym(val >> 6),
                self.sym(val),
            ]);
        }
        match *remainder {
            [a] => {
                let val = u32::from(a) << 16;
                out.extend([self.sym(val >> 18), self.sym(val >> 12)]);
                if let Some(p) = self.pad {
                    out.extend([p, p]);
                }
            }
            [a, b] => {
                let val = (u32::from(a) << 16) | (u32::from(b) << 8);
                out.extend([self.sym(val >> 18), self.sym(val >> 12), self.sym(val >> 6)]);
                if let Some(p) = self.pad {
                    out.push(p);
                }
            }
            _ => {}
        }
        String::from_utf8(out).unwrap_or_default()
    }

    /// Go `decodeQuantum` (base64.go:294): the next quantum from src[si..]
    /// appended to dst; returns the new si.
    fn decode_quantum(
        &self,
        dst: &mut Vec<u8>,
        src: &[u8],
        mut si: usize,
    ) -> Result<usize, CorruptInputError> {
        let mut dbuf = [0u8; 4];
        let mut dlen = 4usize;
        let mut j = 0usize;
        let mut trailing_err = None;
        while j < 4 {
            if src.len() == si {
                if j == 0 {
                    return Ok(si);
                }
                if j == 1 || self.pad.is_some() {
                    return Err(CorruptInputError(si.saturating_sub(j)));
                }
                dlen = j;
                break;
            }
            let Some(&inp) = src.get(si) else {
                return Err(CorruptInputError(si));
            };
            si = si.saturating_add(1);
            if let Some(out) = self.index(inp) {
                if let Some(slot) = dbuf.get_mut(j) {
                    *slot = out;
                }
                j = j.saturating_add(1);
                continue;
            }
            if inp == b'\n' || inp == b'\r' {
                continue;
            }
            if Some(inp) != self.pad {
                return Err(CorruptInputError(si.saturating_sub(1)));
            }
            // We've reached the end and there's padding
            match j {
                0 | 1 => {
                    // incorrect padding
                    return Err(CorruptInputError(si.saturating_sub(1)));
                }
                2 => {
                    // "==" is expected, the first "=" is already consumed.
                    // skip over newlines
                    while src.get(si).is_some_and(|&c| c == b'\n' || c == b'\r') {
                        si = si.saturating_add(1);
                    }
                    if si == src.len() {
                        // not enough padding
                        return Err(CorruptInputError(src.len()));
                    }
                    if src.get(si).copied() != self.pad {
                        // incorrect padding
                        return Err(CorruptInputError(si.saturating_sub(1)));
                    }
                    si = si.saturating_add(1);
                }
                _ => {}
            }
            // skip over newlines
            while src.get(si).is_some_and(|&c| c == b'\n' || c == b'\r') {
                si = si.saturating_add(1);
            }
            if si < src.len() {
                // trailing garbage
                trailing_err = Some(CorruptInputError(si));
            }
            dlen = j;
            break;
        }

        // Convert 4x 6bit source bytes into 3 bytes
        let [d0, d1, d2, d3] = dbuf;
        let val =
            (u32::from(d0) << 18) | (u32::from(d1) << 12) | (u32::from(d2) << 6) | u32::from(d3);
        // val < 1 << 24: its low three bytes, high to low.
        let [_, b0, b1, b2] = val.to_be_bytes();
        match dlen {
            4 => dst.extend([b0, b1, b2]),
            3 => {
                if self.strict && b2 != 0 {
                    return Err(CorruptInputError(si.saturating_sub(1)));
                }
                dst.extend([b0, b1]);
            }
            2 => {
                if self.strict && (b1 != 0 || b2 != 0) {
                    return Err(CorruptInputError(si.saturating_sub(2)));
                }
                dst.push(b0);
            }
            _ => {}
        }
        match trailing_err {
            Some(e) => Err(e),
            None => Ok(si),
        }
    }

    /// Go `Encoding.DecodeString` (base64.go:420, `Decode` :489). Go also
    /// returns the bytes decoded before an error; they are not kept.
    pub fn decode_string(&self, src: &[u8]) -> Result<Vec<u8>, CorruptInputError> {
        let mut dst = Vec::with_capacity(src.len().saturating_mul(3) / 4);
        let mut si = 0usize;
        while si < src.len() {
            si = self.decode_quantum(&mut dst, src, si)?;
        }
        Ok(dst)
    }
}

/// Go `base64.RawURLEncoding` named for what go-jose and go-oidc rely on:
/// not `Strict()`, so non-zero trailing bits in the last symbol are
/// accepted (`"QR"` decodes as `"QQ"` does). `RAW_URL_LENIENT.strict()`
/// is `RawURLEncoding.Strict()` (the access-log cursor). Pinned by
/// mcp-gate's `base64_mcp` vector.
pub const RAW_URL_LENIENT: Encoding = Encoding::RAW_URL;

/// Go `base64.URLEncoding` (padded): go-sdk's pagination cursor
/// (`mcp/server.go:2508`). Pinned by mcp-gate's `base64_mcp` vector.
pub const URL_PADDED: Encoding = Encoding::URL;

/// Go `base64.StdEncoding.EncodeToString` (json's `[]byte`, the `.p12`,
/// mcp-gate's Basic auth).
pub fn std_encode(src: &[u8]) -> String {
    Encoding::STD.encode_to_string(src)
}

/// Go `base64.StdEncoding.DecodeString` (PEM bodies, SSH key blobs).
pub fn std_decode(src: &[u8]) -> Result<Vec<u8>, CorruptInputError> {
    Encoding::STD.decode_string(src)
}

/// Go `base64.RawURLEncoding.EncodeToString` (invite tokens, PKCE, JOSE).
pub fn url_nopad_encode(src: &[u8]) -> String {
    Encoding::RAW_URL.encode_to_string(src)
}

/// Go `base64.RawURLEncoding.DecodeString`.
pub fn raw_url_decode(src: &[u8]) -> Result<Vec<u8>, CorruptInputError> {
    Encoding::RAW_URL.decode_string(src)
}
