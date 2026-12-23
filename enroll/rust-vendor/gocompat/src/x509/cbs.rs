//! cbs — `golang.org/x/crypto/cryptobyte` as crypto/x509 (Go 1.27.4,
//! vendored x/crypto) reads DER with it: `String.readASN1`
//! (cryptobyte/asn1.go:755: no high tag numbers, a definite length of at
//! most four bytes, minimal), `ReadASN1Integer` into `int64` / `uint64` /
//! `*big.Int` / `[]byte` (`checkASN1Integer`, asn1.go:298), `ReadASN1Boolean`,
//! `ReadASN1BitString`, `ReadASN1ObjectIdentifier` (`readBase128Int`),
//! `ReadASN1UTCTime` / `ReadASN1GeneralizedTime` (time.Parse plus the
//! round-trip check, see [`super::asn1time`]), `PeekASN1Tag`,
//! `ReadOptionalASN1`, `SkipOptionalASN1`, `ReadOptionalASN1Integer`.

use super::asn1time;
use super::{BitString, Oid};

/// A `cryptobyte.String`: the unread input.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Cbs<'a>(pub(crate) &'a [u8]);

/// Tag bytes (cryptobyte/asn1/asn1.go).
pub(crate) const BOOLEAN: u8 = 1;
pub(crate) const INTEGER: u8 = 2;
pub(crate) const BIT_STRING: u8 = 3;
pub(crate) const OCTET_STRING: u8 = 4;
pub(crate) const NULL: u8 = 5;
pub(crate) const OBJECT_IDENTIFIER: u8 = 6;
pub(crate) const UTF8_STRING: u8 = 12;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const SET: u8 = 0x31;
pub(crate) const PRINTABLE_STRING: u8 = 19;
pub(crate) const T61_STRING: u8 = 20;
pub(crate) const IA5_STRING: u8 = 22;
pub(crate) const UTC_TIME: u8 = 23;
pub(crate) const GENERALIZED_TIME: u8 = 24;
pub(crate) const NUMERIC_STRING: u8 = 18;
pub(crate) const BMP_STRING: u8 = 30;

/// `Tag(n).ContextSpecific()` (0x80 | n).
pub(crate) const fn context(n: u8) -> u8 {
    0x80 | n
}

/// `Tag(n).ContextSpecific().Constructed()` (0xa0 | n).
pub(crate) const fn context_constructed(n: u8) -> u8 {
    0xa0 | n
}

/// `checkASN1Integer` (asn1.go:298).
pub(crate) fn check_integer(b: &[u8]) -> bool {
    match b {
        [] => false,
        [_] => true,
        [b0, b1, ..] => !((*b0 == 0 && b1 & 0x80 == 0) || (*b0 == 0xff && b1 & 0x80 == 0x80)),
    }
}

/// `asn1Signed` (asn1.go:358): at most 8 bytes, sign-extended.
fn signed(n: &[u8]) -> Option<i64> {
    if n.len() > 8 {
        return None;
    }
    let mut buf = [0u8; 8];
    let fill = if n.first().is_some_and(|b| b & 0x80 != 0) {
        0xff
    } else {
        0
    };
    buf.fill(fill);
    let start = 8usize.saturating_sub(n.len());
    buf.get_mut(start..)?.copy_from_slice(n);
    Some(i64::from_be_bytes(buf))
}

/// `asn1Unsigned` (asn1.go:381).
fn unsigned(n: &[u8]) -> Option<u64> {
    let first = *n.first()?;
    if n.len() > 9 || (n.len() == 9 && first != 0) || first & 0x80 != 0 {
        return None;
    }
    let mut out: u64 = 0;
    for &b in n {
        out = out.checked_shl(8).unwrap_or(0) | u64::from(b);
    }
    Some(out)
}

/// A non-negative or negative integer as `*big.Int` reads it: the sign and
/// the big-endian magnitude without leading zeros (empty for 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BigInt {
    pub(crate) negative: bool,
    pub(crate) magnitude: Vec<u8>,
}

impl BigInt {
    /// `Sign()`: -1, 0 or 1.
    pub(crate) fn sign(&self) -> i32 {
        if self.magnitude.is_empty() {
            0
        } else if self.negative {
            -1
        } else {
            1
        }
    }
}

fn strip_zeros(mut b: &[u8]) -> &[u8] {
    while let Some((&0, rest)) = b.split_first() {
        b = rest;
    }
    b
}

/// Two's complement big-endian bytes to sign and magnitude
/// (`readASN1BigInt`, asn1.go:315).
fn big_from_twos(b: &[u8]) -> BigInt {
    if b.first().is_some_and(|x| x & 0x80 == 0x80) {
        // -(^b + 1)
        let mut neg: Vec<u8> = b.iter().map(|x| !x).collect();
        let mut carry = true;
        for byte in neg.iter_mut().rev() {
            if !carry {
                break;
            }
            let (v, c) = byte.overflowing_add(1);
            *byte = v;
            carry = c;
        }
        if carry {
            neg.insert(0, 1);
        }
        BigInt {
            negative: true,
            magnitude: strip_zeros(&neg).to_vec(),
        }
    } else {
        BigInt {
            negative: false,
            magnitude: strip_zeros(b).to_vec(),
        }
    }
}

impl<'a> Cbs<'a> {
    pub(crate) fn empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `readASN1` (asn1.go:755): the element's tag and its contents (or
    /// the whole element when `skip_header` is false).
    fn read_asn1_inner(&mut self, skip_header: bool) -> Option<(u8, &'a [u8])> {
        let s = self.0;
        if s.len() < 2 {
            return None;
        }
        let tag = *s.first()?;
        let len_byte = *s.get(1)?;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (length, header_len): (u64, u64) = if len_byte & 0x80 == 0 {
            (u64::from(len_byte).saturating_add(2), 2)
        } else {
            let len_len = len_byte & 0x7f;
            if len_len == 0 || len_len > 4 || s.len() < usize::from(len_len).saturating_add(2) {
                return None;
            }
            let lb = s.get(2..usize::from(len_len).saturating_add(2))?;
            let mut len32: u32 = 0;
            for &b in lb {
                len32 = len32.checked_shl(8).unwrap_or(0) | u32::from(b);
            }
            if len32 < 128 {
                return None;
            }
            let shift = u32::from(len_len.saturating_sub(1)).saturating_mul(8);
            if len32.checked_shr(shift).unwrap_or(0) == 0 {
                return None;
            }
            let header_len = 2u64.saturating_add(u64::from(len_len));
            // u32 overflow of headerLen+len32 (asn1.go:810).
            let total = header_len.saturating_add(u64::from(len32));
            if total > u64::from(u32::MAX) {
                return None;
            }
            (total, header_len)
        };
        let length = usize::try_from(length).ok()?;
        if s.len() < length {
            return None;
        }
        let (elem, rest) = s.split_at(length);
        self.0 = rest;
        if skip_header {
            let h = usize::try_from(header_len).ok()?;
            Some((tag, elem.get(h..)?))
        } else {
            Some((tag, elem))
        }
    }

    /// `ReadAnyASN1`.
    pub(crate) fn read_any_asn1(&mut self) -> Option<(u8, &'a [u8])> {
        self.read_asn1_inner(true)
    }

    /// `ReadAnyASN1Element`.
    pub(crate) fn read_any_asn1_element(&mut self) -> Option<(u8, &'a [u8])> {
        self.read_asn1_inner(false)
    }

    /// `ReadASN1`: the contents of an element with exactly `tag`. On a
    /// different tag the element is consumed anyway and `None` returned,
    /// as in Go (every caller gives up then).
    pub(crate) fn read_asn1(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (t, v) = self.read_any_asn1()?;
        (t == tag).then_some(v)
    }

    /// `ReadASN1Element`.
    pub(crate) fn read_asn1_element(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (t, v) = self.read_any_asn1_element()?;
        (t == tag).then_some(v)
    }

    /// `PeekASN1Tag`.
    pub(crate) fn peek(&self, tag: u8) -> bool {
        self.0.first() == Some(&tag)
    }

    /// `ReadOptionalASN1`: `None` on failure, `Some(None)` when absent.
    pub(crate) fn read_optional(&mut self, tag: u8) -> Option<Option<&'a [u8]>> {
        if !self.peek(tag) {
            return Some(None);
        }
        self.read_asn1(tag).map(Some)
    }

    /// `SkipOptionalASN1`.
    pub(crate) fn skip_optional(&mut self, tag: u8) -> bool {
        if !self.peek(tag) {
            return true;
        }
        self.read_asn1(tag).is_some()
    }

    /// `ReadASN1Boolean`.
    pub(crate) fn read_boolean(&mut self) -> Option<bool> {
        match self.read_asn1(BOOLEAN)? {
            [0] => Some(false),
            [0xff] => Some(true),
            _ => None,
        }
    }

    /// `ReadASN1Integer(*int64)` (also `*int` on 64-bit).
    pub(crate) fn read_int64(&mut self) -> Option<i64> {
        let b = self.read_asn1(INTEGER)?;
        if !check_integer(b) {
            return None;
        }
        signed(b)
    }

    /// `ReadASN1Int64WithTag`.
    pub(crate) fn read_int64_with_tag(&mut self, tag: u8) -> Option<i64> {
        let b = self.read_asn1(tag)?;
        if !check_integer(b) {
            return None;
        }
        signed(b)
    }

    /// `ReadASN1Integer(*uint64)` (also `*uint` on 64-bit).
    pub(crate) fn read_uint64(&mut self) -> Option<u64> {
        let b = self.read_asn1(INTEGER)?;
        if !check_integer(b) {
            return None;
        }
        unsigned(b)
    }

    /// `ReadASN1Integer(*big.Int)`.
    pub(crate) fn read_big_int(&mut self) -> Option<BigInt> {
        let b = self.read_asn1(INTEGER)?;
        if !check_integer(b) {
            return None;
        }
        Some(big_from_twos(b))
    }

    /// `ReadASN1Integer(*[]byte)` (`readASN1Bytes`, asn1.go:335):
    /// non-negative, leading zeros stripped (one kept for 0).
    pub(crate) fn read_integer_bytes(&mut self) -> Option<&'a [u8]> {
        let mut b = self.read_asn1(INTEGER)?;
        if !check_integer(b) || b.first().is_some_and(|x| x & 0x80 == 0x80) {
            return None;
        }
        while b.len() > 1 && b.first() == Some(&0) {
            b = b.get(1..)?;
        }
        Some(b)
    }

    /// `ReadOptionalASN1Integer(*int, tag, 0)` (asn1.go:683): absent = 0;
    /// present = one INTEGER filling the tagged element.
    pub(crate) fn read_optional_int64(&mut self, tag: u8, default: i64) -> Option<i64> {
        match self.read_optional(tag)? {
            None => Some(default),
            Some(inner) => {
                let mut i = Cbs(inner);
                let v = i.read_int64()?;
                i.empty().then_some(v)
            }
        }
    }

    /// `ReadASN1BitString` (asn1.go:550).
    pub(crate) fn read_bit_string(&mut self) -> Option<BitString> {
        let b = self.read_asn1(BIT_STRING)?;
        let (&padding, bytes) = b.split_first()?;
        if padding > 7 {
            return None;
        }
        if bytes.is_empty() && padding != 0 {
            return None;
        }
        if let Some(&last) = bytes.last() {
            let mask = 1u8
                .checked_shl(u32::from(padding))
                .unwrap_or(0)
                .wrapping_sub(1);
            if last & mask != 0 {
                return None;
            }
        }
        let bit_length = bytes
            .len()
            .checked_mul(8)?
            .checked_sub(usize::from(padding))?;
        Some(BitString {
            bytes: bytes.to_vec(),
            bit_length,
        })
    }

    /// `readBase128Int` (asn1.go:421).
    fn read_base128(&mut self) -> Option<u32> {
        let mut ret: u32 = 0;
        let mut i: u32 = 0;
        while let Some((&b, rest)) = self.0.split_first() {
            if i == 5 {
                return None;
            }
            if ret >= 1 << (31 - 7) {
                return None;
            }
            ret = ret.checked_shl(7)?;
            self.0 = rest;
            if i == 0 && b == 0x80 {
                return None;
            }
            ret |= u32::from(b & 0x7f);
            if b & 0x80 == 0 {
                return Some(ret);
            }
            i = i.saturating_add(1);
        }
        None
    }

    /// `ReadASN1ObjectIdentifier` (asn1.go:453).
    pub(crate) fn read_oid(&mut self) -> Option<Oid> {
        let bytes = self.read_asn1(OBJECT_IDENTIFIER)?;
        if bytes.is_empty() {
            return None;
        }
        let mut b = Cbs(bytes);
        let v = b.read_base128()?;
        let mut out = Vec::with_capacity(bytes.len().saturating_add(1));
        if v < 80 {
            out.push(v / 40);
            out.push(v % 40);
        } else {
            out.push(2);
            out.push(v.saturating_sub(80));
        }
        while !b.empty() {
            out.push(b.read_base128()?);
        }
        Some(Oid(out))
    }

    /// `ReadASN1UTCTime` (asn1.go:513): the instant.
    pub(crate) fn read_utc_time(&mut self) -> Option<crate::gotime::Time> {
        let b = self.read_asn1(UTC_TIME)?;
        asn1time::utc_time(b)
    }

    /// `ReadASN1GeneralizedTime` (asn1.go:492).
    pub(crate) fn read_generalized_time(&mut self) -> Option<crate::gotime::Time> {
        let b = self.read_asn1(GENERALIZED_TIME)?;
        asn1time::generalized_time(b)
    }
}
