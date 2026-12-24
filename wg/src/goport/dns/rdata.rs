//! The field packers and unpackers of msg.go / msg_helpers.go /
//! svcb.go (miekg/dns v1.1.74): integers, character strings, hex /
//! base32 / base64, type bitmaps, APL prefixes, SVCB pairs and the
//! IPSECKEY / AMTRELAY gateway.

use super::compress::{
    ddd_to_byte, escape_byte, is_ddd, pack_domain_name, unpack_domain_name, PackMap,
};
use super::{add, derr, mul, sub, ERR_BUF};

// ------------------------------------------------------------ integers

pub(crate) fn unpack_u8(msg: &[u8], off: usize) -> Result<(u8, usize), String> {
    match msg.get(off) {
        Some(&b) => Ok((b, add(off, 1))),
        None => Err(derr("overflow unpacking uint8")),
    }
}

fn take<const N: usize>(msg: &[u8], off: usize) -> Option<[u8; N]> {
    msg.get(off..add(off, N))
        .and_then(|b| <[u8; N]>::try_from(b).ok())
}

pub(crate) fn unpack_u16(msg: &[u8], off: usize) -> Result<(u16, usize), String> {
    match take::<2>(msg, off) {
        Some(b) => Ok((u16::from_be_bytes(b), add(off, 2))),
        None => Err(derr("overflow unpacking uint16")),
    }
}

pub(crate) fn unpack_u32(msg: &[u8], off: usize) -> Result<(u32, usize), String> {
    match take::<4>(msg, off) {
        Some(b) => Ok((u32::from_be_bytes(b), add(off, 4))),
        None => Err(derr("overflow unpacking uint32")),
    }
}

pub(crate) fn unpack_u48(msg: &[u8], off: usize) -> Result<(u64, usize), String> {
    match take::<6>(msg, off) {
        Some(b) => {
            let mut w = [0u8; 8];
            if let Some(d) = w.get_mut(2..) {
                d.copy_from_slice(&b);
            }
            Ok((u64::from_be_bytes(w), add(off, 6)))
        }
        None => Err(derr("overflow unpacking uint64 as uint48")),
    }
}

pub(crate) fn unpack_u64(msg: &[u8], off: usize) -> Result<(u64, usize), String> {
    match take::<8>(msg, off) {
        Some(b) => Ok((u64::from_be_bytes(b), add(off, 8))),
        None => Err(derr("overflow unpacking uint64")),
    }
}

/// Writes `b` at `off` when it fits (the callers' `ErrBuf` checks first).
pub(crate) fn put(msg: &mut [u8], off: usize, b: &[u8]) -> bool {
    match msg.get_mut(off..add(off, b.len())) {
        Some(d) => {
            d.copy_from_slice(b);
            true
        }
        None => false,
    }
}

fn pack_int(msg: &mut [u8], off: usize, b: &[u8], what: &str) -> Result<usize, String> {
    if put(msg, off, b) {
        Ok(add(off, b.len()))
    } else {
        Err(derr(&format!("overflow packing {what}")))
    }
}

pub(crate) fn pack_u8(v: u8, msg: &mut [u8], off: usize) -> Result<usize, String> {
    pack_int(msg, off, &[v], "uint8")
}

pub(crate) fn pack_u16(v: u16, msg: &mut [u8], off: usize) -> Result<usize, String> {
    pack_int(msg, off, &v.to_be_bytes(), "uint16")
}

pub(crate) fn pack_u32(v: u32, msg: &mut [u8], off: usize) -> Result<usize, String> {
    pack_int(msg, off, &v.to_be_bytes(), "uint32")
}

pub(crate) fn pack_u48(v: u64, msg: &mut [u8], off: usize) -> Result<usize, String> {
    let b = v.to_be_bytes();
    pack_int(msg, off, b.get(2..).unwrap_or_default(), "uint64 as uint48")
}

pub(crate) fn pack_u64(v: u64, msg: &mut [u8], off: usize) -> Result<usize, String> {
    pack_int(msg, off, &v.to_be_bytes(), "uint64")
}

// ------------------------------------------------------------ addresses

pub(crate) fn unpack_a(msg: &[u8], off: usize) -> Result<(Vec<u8>, usize), String> {
    match msg.get(off..add(off, 4)) {
        Some(b) => Ok((b.to_vec(), add(off, 4))),
        None => Err(derr("overflow unpacking a")),
    }
}

pub(crate) fn unpack_aaaa(msg: &[u8], off: usize) -> Result<(Vec<u8>, usize), String> {
    match msg.get(off..add(off, 16)) {
        Some(b) => Ok((b.to_vec(), add(off, 16))),
        None => Err(derr("overflow unpacking aaaa")),
    }
}

/// Go `net.IP.To4` (nil = `None`).
pub(crate) fn to4(ip: &[u8]) -> Option<[u8; 4]> {
    match ip.len() {
        4 => <[u8; 4]>::try_from(ip).ok(),
        16 => {
            let (head, tail) = ip.split_at(12);
            if head == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                <[u8; 4]>::try_from(tail).ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

/// `packDataA`: 4 or 16 bytes (the IPv4 form written), or nothing.
pub(crate) fn pack_a(a: &[u8], msg: &mut [u8], off: usize) -> Result<usize, String> {
    match a.len() {
        4 | 16 => {
            if add(off, 4) > msg.len() {
                return Err(derr("overflow packing a"));
            }
            // A 16-byte address that isn't IPv4-mapped: To4 is nil and
            // Go's copy writes nothing.
            if let Some(v4) = to4(a) {
                put(msg, off, &v4);
            }
            Ok(add(off, 4))
        }
        0 => Ok(off),
        _ => Err(derr("overflow packing a")),
    }
}

pub(crate) fn pack_aaaa(a: &[u8], msg: &mut [u8], off: usize) -> Result<usize, String> {
    match a.len() {
        16 => {
            if !put(msg, off, a) {
                return Err(derr("overflow packing aaaa"));
            }
            Ok(add(off, 16))
        }
        0 => Ok(off),
        _ => Err(derr("overflow packing aaaa")),
    }
}

// ------------------------------------------------------------ strings

/// `unpackString`: a character string, `"` / `\` and unprintable bytes
/// escaped.
pub(crate) fn unpack_string(msg: &[u8], off: usize) -> Result<(String, usize), String> {
    let Some(&l) = msg.get(off) else {
        return Err(derr("overflow unpacking txt"));
    };
    let start = add(off, 1);
    let end = add(start, usize::from(l));
    let Some(body) = msg.get(start..end) else {
        return Err(derr("overflow unpacking txt"));
    };
    let mut s: Vec<u8> = Vec::with_capacity(body.len());
    for &b in body {
        if b == b'"' || b == b'\\' {
            s.push(b'\\');
            s.push(b);
        } else if !(b' '..=b'~').contains(&b) {
            s.extend_from_slice(&escape_byte(b));
        } else {
            s.push(b);
        }
    }
    Ok((String::from_utf8_lossy(&s).into_owned(), end))
}

/// `packTxtString`: escapes decoded, length-prefixed.
pub(crate) fn pack_txt_string(s: &[u8], msg: &mut [u8], offset: usize) -> Result<usize, String> {
    let len_off = offset;
    if offset >= msg.len() || s.len() > 256 * 4 + 1 {
        return Err(derr(ERR_BUF));
    }
    let mut offset = add(offset, 1);
    let mut i = 0usize;
    while i < s.len() {
        if msg.len() <= offset {
            return Err(derr(ERR_BUF));
        }
        let mut c = s.get(i).copied().unwrap_or(0);
        if c == b'\\' {
            i = add(i, 1);
            if i == s.len() {
                break;
            }
            let rest = s.get(i..).unwrap_or_default();
            if is_ddd(rest) {
                c = ddd_to_byte(rest);
                i = add(i, 2);
            } else {
                c = s.get(i).copied().unwrap_or(0);
            }
        }
        put(msg, offset, &[c]);
        offset = add(offset, 1);
        i = add(i, 1);
    }
    let l = sub(sub(offset, len_off), 1);
    if l > 255 {
        return Err(derr("string exceeded 255 bytes in txt"));
    }
    put(msg, len_off, &[u8::try_from(l).unwrap_or(0)]);
    Ok(offset)
}

/// `packOctetString`: escapes decoded, no length.
pub(crate) fn pack_octet_string(s: &[u8], msg: &mut [u8], offset: usize) -> Result<usize, String> {
    if offset >= msg.len() || s.len() > 256 * 4 + 1 {
        return Err(derr(ERR_BUF));
    }
    let mut offset = offset;
    let mut i = 0usize;
    while i < s.len() {
        if msg.len() <= offset {
            return Err(derr(ERR_BUF));
        }
        let mut c = s.get(i).copied().unwrap_or(0);
        if c == b'\\' {
            i = add(i, 1);
            if i == s.len() {
                break;
            }
            let rest = s.get(i..).unwrap_or_default();
            if is_ddd(rest) {
                c = ddd_to_byte(rest);
                i = add(i, 2);
            } else {
                c = s.get(i).copied().unwrap_or(0);
            }
        }
        put(msg, offset, &[c]);
        offset = add(offset, 1);
        i = add(i, 1);
    }
    Ok(offset)
}

/// `packTxt`: an empty list writes one zero byte without advancing.
pub(crate) fn pack_txt(txt: &[String], msg: &mut [u8], offset: usize) -> Result<usize, String> {
    if txt.is_empty() {
        if offset >= msg.len() {
            return Err(derr(ERR_BUF));
        }
        put(msg, offset, &[0]);
        return Ok(offset);
    }
    let mut off = offset;
    for s in txt {
        off = pack_txt_string(s.as_bytes(), msg, off)?;
    }
    Ok(off)
}

/// `unpackTxt` / `unpackStringTxt`.
pub(crate) fn unpack_txt(msg: &[u8], off: usize) -> Result<(Vec<String>, usize), String> {
    let mut ss = Vec::new();
    let mut off = off;
    while off < msg.len() {
        let (s, o) = unpack_string(msg, off)?;
        ss.push(s);
        off = o;
    }
    Ok((ss, off))
}

// ------------------------------------------------------------ encodings

const HEX: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn hex_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(mul(b.len(), 2));
    for &x in b {
        s.push(char::from(
            HEX.get(usize::from(x >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            HEX.get(usize::from(x & 15)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

fn from_hex_char(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(c.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// Go `hex.DecodeString`.
pub(crate) fn hex_decode(s: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let (pairs, rest) = s.as_chunks::<2>();
    for &[a, b] in pairs {
        let Some(hi) = from_hex_char(a) else {
            return Err(format!("encoding/hex: invalid byte: {}", go_hash_u(a)));
        };
        let Some(lo) = from_hex_char(b) else {
            return Err(format!("encoding/hex: invalid byte: {}", go_hash_u(b)));
        };
        out.push(hi << 4 | lo);
    }
    if let Some(&c) = rest.first() {
        if from_hex_char(c).is_none() {
            return Err(format!("encoding/hex: invalid byte: {}", go_hash_u(c)));
        }
        return Err("encoding/hex: odd length hex string".to_string());
    }
    Ok(out)
}

/// Go's `%#U` of a byte (a rune below 256).
fn go_hash_u(b: u8) -> String {
    let c = char::from(b);
    if c.is_ascii_graphic() || c == ' ' || (b >= 0xA1 && b != 0xAD) {
        format!("U+{b:04X} '{c}'")
    } else {
        format!("U+{b:04X}")
    }
}

const B32HEX: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";

/// `toBase32`: base32hex, no padding.
pub(crate) fn base32_encode(b: &[u8]) -> String {
    let mut out = String::new();
    for chunk in b.chunks(5) {
        let mut buf = [0u8; 5];
        if let Some(d) = buf.get_mut(..chunk.len()) {
            d.copy_from_slice(chunk);
        }
        let v = buf.iter().fold(0u64, |acc, &x| acc << 8 | u64::from(x));
        let n = match chunk.len() {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };
        for k in 0..n {
            let shift = 35u32.saturating_sub(5u32.saturating_mul(k));
            let idx = usize::try_from(v >> shift & 31).unwrap_or(0);
            out.push(char::from(B32HEX.get(idx).copied().unwrap_or(b'0')));
        }
    }
    out
}

/// `fromBase32`: a-z upper-cased, then base32hex without padding.
pub(crate) fn base32_decode(s: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for (ci, chunk) in s.chunks(8).enumerate() {
        let mut v = 0u64;
        for (k, &c) in chunk.iter().enumerate() {
            let c = c.to_ascii_uppercase();
            let Some(d) = B32HEX.iter().position(|&x| x == c) else {
                return Err(format!(
                    "illegal base32 data at input byte {}",
                    add(mul(ci, 8), k)
                ));
            };
            v = v << 5 | u64::try_from(d).unwrap_or(0);
        }
        let bits = mul(chunk.len(), 5);
        let n = match chunk.len() {
            2 => 1,
            4 => 2,
            5 => 3,
            7 => 4,
            8 => 5,
            _ => {
                return Err(format!(
                    "illegal base32 data at input byte {}",
                    add(mul(ci, 8), chunk.len())
                ))
            }
        };
        let v = v << sub(40, bits);
        for k in 0..n {
            let shift = 32u32.saturating_sub(8u32.saturating_mul(k));
            out.push(u8::try_from(v >> shift & 0xFF).unwrap_or(0));
        }
    }
    Ok(out)
}

/// `unpackStringHex` and friends: `msg[off..end]`, `what` naming the
/// overflow.
fn slice_to<'a>(msg: &'a [u8], off: usize, end: usize, what: &str) -> Result<&'a [u8], String> {
    if end > msg.len() {
        return Err(derr(&format!("overflow unpacking {what}")));
    }
    // Go's msg[off:end] with off > end panics; unreachable (end = off + n).
    msg.get(off..end)
        .ok_or_else(|| derr(&format!("overflow unpacking {what}")))
}

pub(crate) fn unpack_hex(msg: &[u8], off: usize, end: usize) -> Result<(String, usize), String> {
    Ok((hex_encode(slice_to(msg, off, end, "hex")?), end))
}

pub(crate) fn unpack_b64(msg: &[u8], off: usize, end: usize) -> Result<(String, usize), String> {
    Ok((
        gocompat::base64::std_encode(slice_to(msg, off, end, "base64")?),
        end,
    ))
}

pub(crate) fn unpack_b32(msg: &[u8], off: usize, end: usize) -> Result<(String, usize), String> {
    Ok((base32_encode(slice_to(msg, off, end, "base32")?), end))
}

pub(crate) fn unpack_any(msg: &[u8], off: usize, end: usize) -> Result<(Vec<u8>, usize), String> {
    Ok((slice_to(msg, off, end, "anything")?.to_vec(), end))
}

fn pack_bytes(b: &[u8], msg: &mut [u8], off: usize, what: &str) -> Result<usize, String> {
    if put(msg, off, b) {
        Ok(add(off, b.len()))
    } else {
        Err(derr(&format!("overflow packing {what}")))
    }
}

pub(crate) fn pack_hex(s: &str, msg: &mut [u8], off: usize) -> Result<usize, String> {
    let h = hex_decode(s.as_bytes())?;
    pack_bytes(&h, msg, off, "hex")
}

pub(crate) fn pack_b64(s: &str, msg: &mut [u8], off: usize) -> Result<usize, String> {
    let b = gocompat::base64::std_decode(s.as_bytes()).map_err(|e| e.to_string())?;
    pack_bytes(&b, msg, off, "base64")
}

pub(crate) fn pack_b32(s: &str, msg: &mut [u8], off: usize) -> Result<usize, String> {
    let b = base32_decode(s.as_bytes())?;
    pack_bytes(&b, msg, off, "base32")
}

pub(crate) fn pack_any(s: &[u8], msg: &mut [u8], off: usize) -> Result<usize, String> {
    pack_bytes(s, msg, off, "anything")
}

/// Go `base64.StdEncoding.DecodedLen`.
pub(crate) fn b64_decoded_len(n: usize) -> usize {
    mul(n / 4, 3)
}

// ------------------------------------------------------------ type bitmaps

/// `unpackDataNsec`.
pub(crate) fn unpack_nsec(msg: &[u8], off: usize) -> Result<(Vec<u16>, usize), String> {
    let mut nsec = Vec::new();
    let mut off = off;
    let mut last_window: i32 = -1;
    while off < msg.len() {
        let (Some(&w), Some(&l)) = (msg.get(off), msg.get(add(off, 1))) else {
            return Err(derr("overflow unpacking NSEC(3)"));
        };
        off = add(off, 2);
        if i32::from(w) <= last_window {
            return Err(derr("out of order NSEC(3) block in type bitmap"));
        }
        if l == 0 {
            return Err(derr("empty NSEC(3) block in type bitmap"));
        }
        if l > 32 {
            return Err(derr("NSEC(3) block too long in type bitmap"));
        }
        let Some(block) = msg.get(off..add(off, usize::from(l))) else {
            return Err(derr("overflowing NSEC(3) block in type bitmap"));
        };
        for (j, &b) in block.iter().enumerate() {
            for bit in 0u16..8 {
                if b & (0x80 >> bit) != 0 {
                    let j = u16::try_from(j).unwrap_or(0);
                    nsec.push(
                        u16::from(w)
                            .wrapping_mul(256)
                            .wrapping_add(j.wrapping_mul(8))
                            .wrapping_add(bit),
                    );
                }
            }
        }
        off = add(off, usize::from(l));
        last_window = i32::from(w);
    }
    Ok((nsec, off))
}

/// `typeBitMapLen`.
pub(crate) fn type_bitmap_len(bitmap: &[u16]) -> usize {
    let mut l = 0usize;
    let (mut last_window, mut last_length) = (0u16, 0u16);
    for &t in bitmap {
        let window = t / 256;
        let length = ((t & 0xFF) / 8).wrapping_add(1);
        if window > last_window && last_length != 0 {
            l = add(l, add(usize::from(last_length), 2));
            last_length = 0;
        }
        if window < last_window || length < last_length {
            continue;
        }
        (last_window, last_length) = (window, length);
    }
    add(l, add(usize::from(last_length), 2))
}

/// `packDataNsec`.
pub(crate) fn pack_nsec(bitmap: &[u16], msg: &mut [u8], off: usize) -> Result<usize, String> {
    if bitmap.is_empty() {
        return Ok(off);
    }
    if off > msg.len() {
        return Err(derr("overflow packing nsec"));
    }
    let max_len = type_bitmap_len(bitmap);
    let zero_end = add(off, max_len).min(msg.len());
    if let Some(z) = msg.get_mut(off..zero_end) {
        z.fill(0);
    }
    let mut off = off;
    let (mut last_window, mut last_length) = (0u16, 0u16);
    for &t in bitmap {
        let window = t / 256;
        let length = ((t & 0xFF) / 8).wrapping_add(1);
        if window > last_window && last_length != 0 {
            off = add(off, add(usize::from(last_length), 2));
            last_length = 0;
        }
        if window < last_window || length < last_length {
            return Err(derr("nsec bits out of order"));
        }
        if add(add(off, 2), usize::from(length)) > msg.len() {
            return Err(derr("overflow packing nsec"));
        }
        put(
            msg,
            off,
            &[
                u8::try_from(window).unwrap_or(0),
                u8::try_from(length).unwrap_or(0),
            ],
        );
        if let Some(b) = msg.get_mut(add(add(off, 1), usize::from(length))) {
            *b |= 0x80u8 >> (t & 7);
        }
        (last_window, last_length) = (window, length);
    }
    Ok(add(off, add(usize::from(last_length), 2)))
}

// ------------------------------------------------------------ APL

/// One APL prefix (`APLPrefix`): the address as unpacked (4 or 16 bytes,
/// not masked) and the prefix length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AplPrefix {
    pub negation: bool,
    pub ip: Vec<u8>,
    pub prefix: u8,
}

fn unpack_apl_prefix(msg: &[u8], off: usize) -> Result<(AplPrefix, usize), String> {
    let ovf = || derr("overflow unpacking APL prefix");
    let (family, off) = unpack_u16(msg, off).map_err(|_| ovf())?;
    let (prefix, off) = unpack_u8(msg, off).map_err(|_| ovf())?;
    let (nlen, off) = unpack_u8(msg, off).map_err(|_| ovf())?;
    let mut ip = match family {
        1 => vec![0u8; 4],
        2 => vec![0u8; 16],
        _ => return Err(derr("unrecognized APL address family")),
    };
    if usize::from(prefix) > mul(8, ip.len()) {
        return Err(derr("APL prefix too long"));
    }
    let afdlen = usize::from(nlen & 0x7f);
    if afdlen > ip.len() {
        return Err(derr("APL length too long"));
    }
    let Some(addr) = msg.get(off..add(off, afdlen)) else {
        return Err(derr("overflow unpacking APL address"));
    };
    if let Some(d) = ip.get_mut(..afdlen) {
        d.copy_from_slice(addr);
    }
    if afdlen > 0 && addr.last() == Some(&0) {
        return Err(derr("extra APL address bits"));
    }
    Ok((
        AplPrefix {
            negation: nlen & 0x80 != 0,
            ip,
            prefix,
        },
        add(off, afdlen),
    ))
}

pub(crate) fn unpack_apl(msg: &[u8], off: usize) -> Result<(Vec<AplPrefix>, usize), String> {
    let mut out = Vec::new();
    let mut off = off;
    while off < msg.len() {
        let (p, end) = unpack_apl_prefix(msg, off)?;
        off = end;
        out.push(p);
    }
    Ok((out, off))
}

/// Go `net.CIDRMask(ones, bits)` applied to `ip`.
pub(crate) fn mask_ip(ip: &[u8], ones: usize) -> Vec<u8> {
    ip.iter()
        .enumerate()
        .map(|(i, &b)| {
            let start = mul(i, 8);
            if ones >= add(start, 8) {
                b
            } else if ones <= start {
                0
            } else {
                let keep = u32::try_from(sub(ones, start)).unwrap_or(0);
                b & (0xFFu8.checked_shl(8u32.saturating_sub(keep)).unwrap_or(0))
            }
        })
        .collect()
}

fn pack_apl_prefix(p: &AplPrefix, msg: &mut [u8], off: usize) -> Result<usize, String> {
    let prefix = usize::from(p.prefix);
    let masked = mask_ip(&p.ip, prefix);
    let mut addr = masked
        .get(..add(prefix, 7) / 8)
        .unwrap_or_default()
        .to_vec();
    let off = match p.ip.len() {
        4 => pack_u16(1, msg, off)?,
        16 => pack_u16(2, msg, off)?,
        _ => return Err(derr("unrecognized address family")),
    };
    let off = pack_u8(p.prefix, msg, off)?;
    while addr.last() == Some(&0) {
        addr.pop();
    }
    let n = if p.negation { 0x80u8 } else { 0 };
    let adflen = u8::try_from(addr.len()).unwrap_or(0) & 0x7f;
    let off = pack_u8(n | adflen, msg, off)?;
    if !put(msg, off, &addr) {
        return Err(derr("overflow packing APL prefix"));
    }
    Ok(add(off, addr.len()))
}

pub(crate) fn pack_apl(data: &[AplPrefix], msg: &mut [u8], off: usize) -> Result<usize, String> {
    let mut off = off;
    for p in data {
        off = pack_apl_prefix(p, msg, off)?;
    }
    Ok(off)
}

// ------------------------------------------------------------ SVCB

/// One SVCB / HTTPS key=value pair (svcb.go's `SVCBKeyValue` types).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SvcbKv {
    Mandatory(Vec<u16>),
    Alpn(Vec<Vec<u8>>),
    NoDefaultAlpn,
    Port(u16),
    Ipv4Hint(Vec<[u8; 4]>),
    Ech(Vec<u8>),
    Ipv6Hint(Vec<[u8; 16]>),
    DohPath(Vec<u8>),
    Ohttp,
    Local { key: u16, data: Vec<u8> },
}

impl SvcbKv {
    pub fn key(&self) -> u16 {
        match self {
            SvcbKv::Mandatory(_) => 0,
            SvcbKv::Alpn(_) => 1,
            SvcbKv::NoDefaultAlpn => 2,
            SvcbKv::Port(_) => 3,
            SvcbKv::Ipv4Hint(_) => 4,
            SvcbKv::Ech(_) => 5,
            SvcbKv::Ipv6Hint(_) => 6,
            SvcbKv::DohPath(_) => 7,
            SvcbKv::Ohttp => 8,
            SvcbKv::Local { key, .. } => *key,
        }
    }

    /// The value's `unpack` (`makeSVCBKeyValue` + `unpack`); `Ok(None)`
    /// for the reserved key.
    fn unpack(key: u16, b: &[u8]) -> Result<Option<SvcbKv>, String> {
        let e = |s: &str| Err(s.to_string());
        Ok(Some(match key {
            0 => {
                if !b.len().is_multiple_of(2) {
                    return e("bad svcbmandatory: value length is not a multiple of 2");
                }
                SvcbKv::Mandatory(
                    b.as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_be_bytes(*c))
                        .collect(),
                )
            }
            1 => {
                let mut alpn = Vec::new();
                let mut i = 0usize;
                while i < b.len() {
                    let l = usize::from(b.get(i).copied().unwrap_or(0));
                    i = add(i, 1);
                    let Some(v) = b.get(i..add(i, l)) else {
                        return e("bad svcbalpn: alpn array overflowing");
                    };
                    alpn.push(v.to_vec());
                    i = add(i, l);
                }
                SvcbKv::Alpn(alpn)
            }
            2 => {
                if !b.is_empty() {
                    return e("bad svcbnodefaultalpn: no-default-alpn must have no value");
                }
                SvcbKv::NoDefaultAlpn
            }
            3 => match <[u8; 2]>::try_from(b) {
                Ok(p) => SvcbKv::Port(u16::from_be_bytes(p)),
                Err(_) => return e("bad svcbport: port length is not exactly 2 octets"),
            },
            4 => {
                if b.is_empty() || !b.len().is_multiple_of(4) {
                    return e(
                        "bad svcbipv4hint: ipv4 address byte array length is not a multiple of 4",
                    );
                }
                SvcbKv::Ipv4Hint(b.as_chunks::<4>().0.to_vec())
            }
            5 => SvcbKv::Ech(b.to_vec()),
            6 => {
                if b.is_empty() || !b.len().is_multiple_of(16) {
                    return e(
                        "bas svcbipv6hint: ipv6 address byte array length not a multiple of 16",
                    );
                }
                let hints = b.as_chunks::<16>().0;
                if hints.iter().any(|c| to4(c).is_some()) {
                    return e("bad svcbipv6hint: expected ipv6, got ipv4");
                }
                SvcbKv::Ipv6Hint(hints.to_vec())
            }
            7 => SvcbKv::DohPath(b.to_vec()),
            8 => {
                if !b.is_empty() {
                    return e("bad svcbotthp: svcbotthp must have no value");
                }
                SvcbKv::Ohttp
            }
            65535 => return Ok(None),
            k => SvcbKv::Local {
                key: k,
                data: b.to_vec(),
            },
        }))
    }

    /// The value's `pack`.
    fn pack(&self) -> Result<Vec<u8>, String> {
        Ok(match self {
            SvcbKv::Mandatory(codes) => {
                let mut c = codes.clone();
                c.sort_unstable();
                c.iter().flat_map(|x| x.to_be_bytes()).collect()
            }
            SvcbKv::Alpn(alpn) => {
                let mut b = Vec::new();
                for a in alpn {
                    if a.is_empty() {
                        return Err("bad svcbalpn: empty alpn-id".to_string());
                    }
                    let Ok(l) = u8::try_from(a.len()) else {
                        return Err("bad svcbalpn: alpn-id too long".to_string());
                    };
                    b.push(l);
                    b.extend_from_slice(a);
                }
                b
            }
            SvcbKv::NoDefaultAlpn | SvcbKv::Ohttp => Vec::new(),
            SvcbKv::Port(p) => p.to_be_bytes().to_vec(),
            SvcbKv::Ipv4Hint(h) => h.iter().flatten().copied().collect(),
            SvcbKv::Ipv6Hint(h) => h.iter().flatten().copied().collect(),
            SvcbKv::Ech(b) | SvcbKv::DohPath(b) | SvcbKv::Local { data: b, .. } => b.clone(),
        })
    }

    /// The value's `len`.
    pub(crate) fn len(&self) -> usize {
        match self {
            SvcbKv::Mandatory(c) => mul(2, c.len()),
            SvcbKv::Alpn(a) => a.iter().fold(0usize, |l, x| add(l, add(1, x.len()))),
            SvcbKv::NoDefaultAlpn | SvcbKv::Ohttp => 0,
            SvcbKv::Port(_) => 2,
            SvcbKv::Ipv4Hint(h) => mul(4, h.len()),
            SvcbKv::Ipv6Hint(h) => mul(16, h.len()),
            SvcbKv::Ech(b) | SvcbKv::DohPath(b) | SvcbKv::Local { data: b, .. } => b.len(),
        }
    }
}

/// `unpackDataSVCB`.
pub(crate) fn unpack_svcb(msg: &[u8], off: usize) -> Result<(Vec<SvcbKv>, usize), String> {
    let mut xs: Vec<SvcbKv> = Vec::new();
    let mut off = off;
    let ovf = || derr("overflow unpacking SVCB");
    while off < msg.len() {
        let (code, o) = unpack_u16(msg, off).map_err(|_| ovf())?;
        let (length, o) = unpack_u16(msg, o).map_err(|_| ovf())?;
        let Some(v) = msg.get(o..add(o, usize::from(length))) else {
            return Err(ovf());
        };
        let Some(e) = SvcbKv::unpack(code, v)? else {
            return Err(derr("bad SVCB key"));
        };
        if xs.last().is_some_and(|l| e.key() <= l.key()) {
            return Err(derr("SVCB keys not in strictly increasing order"));
        }
        xs.push(e);
        off = add(o, usize::from(length));
    }
    Ok((xs, off))
}

/// `packDataSVCB`: sorted by key; a repeated key is an error.
pub(crate) fn pack_svcb(pairs: &[SvcbKv], msg: &mut [u8], off: usize) -> Result<usize, String> {
    let mut sorted: Vec<&SvcbKv> = pairs.iter().collect();
    sorted.sort_by_key(|p| p.key());
    let mut prev = 65535u16;
    let mut off = off;
    let ovf = || derr("overflow packing SVCB");
    for el in sorted {
        if el.key() == prev {
            return Err(derr("repeated SVCB keys are not allowed"));
        }
        prev = el.key();
        let packed = el.pack()?;
        off = pack_u16(el.key(), msg, off).map_err(|_| ovf())?;
        off = pack_u16(u16::try_from(packed.len()).unwrap_or(0), msg, off).map_err(|_| ovf())?;
        if !put(msg, off, &packed) {
            return Err(ovf());
        }
        off = add(off, packed.len());
    }
    Ok(off)
}

// ------------------------------------------------------------ names, gateway

/// `unpackDataDomainNames`.
pub(crate) fn unpack_names(
    msg: &[u8],
    off: usize,
    end: usize,
) -> Result<(Vec<String>, usize), String> {
    if end > msg.len() {
        return Err(derr("overflow unpacking domain names"));
    }
    let mut out = Vec::new();
    let mut off = off;
    while off < end {
        let (s, o) = unpack_domain_name(msg, off)?;
        out.push(s);
        off = o;
    }
    Ok((out, off))
}

pub(crate) fn pack_names(
    names: &[String],
    msg: &mut [u8],
    off: usize,
    comp: &mut PackMap,
) -> Result<usize, String> {
    let mut off = off;
    for n in names {
        off = pack_domain_name(n, msg, off, comp, false)?;
    }
    Ok(off)
}

/// `unpackIPSECGateway` on the raw gateway type.
pub(crate) fn unpack_gateway(
    msg: &[u8],
    off: usize,
    gateway_type: u64,
) -> Result<(Vec<u8>, String, usize), String> {
    match gateway_type {
        1 => unpack_a(msg, off).map(|(a, o)| (a, String::new(), o)),
        2 => unpack_aaaa(msg, off).map(|(a, o)| (a, String::new(), o)),
        3 => unpack_domain_name(msg, off).map(|(s, o)| (Vec::new(), s, o)),
        _ => Ok((Vec::new(), String::new(), off)),
    }
}

/// `packIPSECGateway` on the raw gateway type (never compressed).
pub(crate) fn pack_gateway(
    addr: &[u8],
    host: &str,
    msg: &mut [u8],
    off: usize,
    gateway_type: u64,
    comp: &mut PackMap,
) -> Result<usize, String> {
    match gateway_type {
        1 => pack_a(addr, msg, off),
        2 => pack_aaaa(addr, msg, off),
        3 => pack_domain_name(host, msg, off, comp, false),
        _ => Ok(off),
    }
}
