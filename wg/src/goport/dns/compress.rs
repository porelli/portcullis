//! Domain names: `packDomainName`, `UnpackDomainName`, `domainNameLen`
//! and their helpers (msg.go, labels.go, defaults.go of miekg/dns
//! v1.1.74), on presentation-format names as miekg stores them.

use std::collections::{HashMap, HashSet};

use super::{add, derr, sub, ERR_BUF, ERR_FQDN, ERR_RDATA};

/// RFC 1035 2.3.4.
const MAX_WIRE_OCTETS: usize = 255;
/// `maxCompressionPointers`: (255 + 1) / 2 - 2.
const MAX_POINTERS: usize = 126;
/// `maxCompressionOffset`: 14 bits.
pub(crate) const MAX_COMPRESSION_OFFSET: usize = 16384;

/// The pack-side compression map (`compressionMap`; `None` = not valid).
pub(crate) type PackMap = Option<HashMap<Vec<u8>, u16>>;
/// The length-side map (`map[string]struct{}`; `None` = nil).
pub(crate) type LenMap = Option<HashSet<Vec<u8>>>;

pub(crate) fn is_digit(b: u8) -> bool {
    b.is_ascii_digit()
}

/// `isDDD`.
pub(crate) fn is_ddd(s: &[u8]) -> bool {
    matches!(s, [a, b, c, ..] if is_digit(*a) && is_digit(*b) && is_digit(*c))
}

/// `dddToByte`: byte arithmetic, so `\999` wraps.
pub(crate) fn ddd_to_byte(s: &[u8]) -> u8 {
    match s {
        [a, b, c, ..] => a
            .wrapping_sub(b'0')
            .wrapping_mul(100)
            .wrapping_add(b.wrapping_sub(b'0').wrapping_mul(10))
            .wrapping_add(c.wrapping_sub(b'0')),
        _ => 0,
    }
}

/// `escapeByte`: `\DDD` for an unprintable byte.
pub(crate) fn escape_byte(b: u8) -> [u8; 4] {
    [
        b'\\',
        b'0'.wrapping_add(b / 100),
        b'0'.wrapping_add(b / 10 % 10),
        b'0'.wrapping_add(b % 10),
    ]
}

/// `isDomainNameLabelSpecial`.
pub(crate) fn is_label_special(b: u8) -> bool {
    matches!(
        b,
        b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\'
    )
}

/// The start of the last rune of `s[..=j]` as Go's
/// `utf8.DecodeLastRuneInString` finds it (an invalid sequence is one
/// byte).
fn last_rune_start(s: &[u8], j: usize) -> usize {
    let end = add(j, 1);
    let lim = end.saturating_sub(4);
    let Some(&last) = s.get(j) else {
        return j;
    };
    if last < 0x80 {
        return j;
    }
    let mut start = j;
    loop {
        if start <= lim {
            break;
        }
        start = sub(start, 1);
        if s.get(start).is_some_and(|b| b & 0xC0 != 0x80) {
            break;
        }
    }
    match s.get(start..end).map(std::str::from_utf8) {
        Some(Ok(t)) if t.chars().count() == 1 => start,
        _ => j,
    }
}

/// `IsFqdn` (defaults.go): ends in an unescaped dot, the backslashes
/// before it counted back to the last non-backslash rune as Go's
/// `strings.LastIndexFunc` finds it.
pub fn is_fqdn(s: &str) -> bool {
    let b = s.as_bytes();
    let Some((&b'.', rest)) = b.split_last() else {
        return false;
    };
    if rest.last() != Some(&b'\\') {
        return true;
    }
    let i: isize = match rest.iter().rposition(|&c| c != b'\\') {
        None => -1,
        Some(j) => isize::try_from(last_rune_start(rest, j)).unwrap_or(0),
    };
    let n = isize::try_from(rest.len()).unwrap_or(0);
    n.wrapping_sub(i) % 2 != 0
}

/// `Fqdn`.
pub fn fqdn(s: &str) -> String {
    if is_fqdn(s) {
        s.to_string()
    } else {
        format!("{s}.")
    }
}

/// `UnpackDomainName`: the presentation-format name and the offset after
/// it (after the first pointer when one was followed).
pub(crate) fn unpack_domain_name(msg: &[u8], mut off: usize) -> Result<(String, usize), String> {
    let mut s: Vec<u8> = Vec::new();
    let mut off1 = 0usize;
    let mut budget = isize::try_from(MAX_WIRE_OCTETS).unwrap_or(255);
    let mut ptr = 0usize;
    loop {
        let Some(&c) = msg.get(off) else {
            return Err(derr(ERR_BUF));
        };
        off = add(off, 1);
        match c & 0xC0 {
            0x00 => {
                if c == 0 {
                    break;
                }
                let l = usize::from(c);
                let Some(label) = msg.get(off..add(off, l)) else {
                    return Err(derr(ERR_BUF));
                };
                budget = budget.wrapping_sub(isize::from(c).wrapping_add(1));
                if budget <= 0 {
                    return Err(derr("domain name exceeded 255 wire-format octets"));
                }
                for &b in label {
                    if is_label_special(b) {
                        s.push(b'\\');
                        s.push(b);
                    } else if !(b' '..=b'~').contains(&b) {
                        s.extend_from_slice(&escape_byte(b));
                    } else {
                        s.push(b);
                    }
                }
                s.push(b'.');
                off = add(off, l);
            }
            0xC0 => {
                let Some(&c1) = msg.get(off) else {
                    return Err(derr(ERR_BUF));
                };
                off = add(off, 1);
                if ptr == 0 {
                    off1 = off;
                }
                ptr = add(ptr, 1);
                if ptr > MAX_POINTERS {
                    return Err(derr("too many compression pointers"));
                }
                off = usize::from(c ^ 0xC0) << 8 | usize::from(c1);
            }
            _ => return Err(derr(ERR_RDATA)),
        }
    }
    if ptr == 0 {
        off1 = off;
    }
    if s.is_empty() {
        return Ok((".".to_string(), off1));
    }
    // Only ASCII is ever pushed.
    Ok((String::from_utf8_lossy(&s).into_owned(), off1))
}

/// `isRootLabel`.
fn is_root_label(s: &[u8], bs: Option<&[u8]>, off: usize, end: usize) -> bool {
    match bs {
        None => s.get(off..end) == Some(b"."),
        Some(b) => sub(end, off) == 1 && end > off && b.get(off) == Some(&b'.'),
    }
}

/// Go's `copy(buf[dst..dst_end], buf[src..])` inside one buffer.
fn copy_within(b: &mut [u8], dst: usize, dst_end: usize, src: usize) {
    let n = sub(dst_end, dst).min(sub(b.len(), src));
    if n > 0 && add(src, n) <= b.len() && add(dst, n) <= b.len() {
        b.copy_within(src..add(src, n), dst);
    }
}

/// `packDomainName`: `s` into `msg[off..]`; the offset after it.
pub(crate) fn pack_domain_name(
    s: &str,
    msg: &mut [u8],
    mut off: usize,
    comp: &mut PackMap,
    compress: bool,
) -> Result<usize, String> {
    let sb = s.as_bytes();
    let mut ls = sb.len();
    if ls == 0 {
        return Ok(off);
    }
    if !is_fqdn(s) {
        return Err(derr(ERR_FQDN));
    }
    let mut pointer: Option<u16> = None;
    let mut begin = 0usize;
    let mut comp_begin = 0usize;
    let mut comp_off = 0usize;
    let mut bs: Option<Vec<u8>> = None;
    let mut was_dot = false;
    let mut i = 0usize;
    while i < ls {
        let c = match &bs {
            None => sb.get(i).copied(),
            Some(b) => b.get(i).copied(),
        }
        .unwrap_or(0);
        match c {
            b'\\' => {
                if add(off, 1) > msg.len() {
                    return Err(derr(ERR_BUF));
                }
                let b = bs.get_or_insert_with(|| sb.to_vec());
                let next = add(i, 1);
                if is_ddd(b.get(next..).unwrap_or_default()) {
                    let v = ddd_to_byte(b.get(next..).unwrap_or_default());
                    if let Some(x) = b.get_mut(i) {
                        *x = v;
                    }
                    copy_within(b, next, sub(ls, 3), add(i, 4));
                    ls = sub(ls, 3);
                    comp_off = add(comp_off, 3);
                } else {
                    copy_within(b, i, sub(ls, 1), next);
                    ls = sub(ls, 1);
                    comp_off = add(comp_off, 1);
                }
                was_dot = false;
            }
            b'.' => {
                if i == 0 && sb.len() > 1 {
                    return Err(derr(ERR_RDATA));
                }
                if was_dot {
                    return Err(derr(ERR_RDATA));
                }
                was_dot = true;
                let label_len = sub(i, begin);
                if label_len >= 64 {
                    return Err(derr(ERR_RDATA));
                }
                if add(add(off, 1), label_len) > msg.len() {
                    return Err(derr(ERR_BUF));
                }
                if let Some(map) = comp.as_mut() {
                    if !is_root_label(sb, bs.as_deref(), begin, ls) {
                        let key = sb.get(comp_begin..).unwrap_or_default();
                        if let Some(&p) = map.get(key) {
                            if compress {
                                pointer = Some(p);
                                break;
                            }
                        } else if off < MAX_COMPRESSION_OFFSET {
                            map.insert(key.to_vec(), u16::try_from(off).unwrap_or(0));
                        }
                    }
                }
                let src = match &bs {
                    None => sb.get(begin..i),
                    Some(b) => b.get(begin..i),
                }
                .unwrap_or_default();
                if let Some(dst) = msg.get_mut(off) {
                    *dst = u8::try_from(label_len).unwrap_or(0);
                }
                if let Some(dst) = msg.get_mut(add(off, 1)..add(add(off, 1), src.len())) {
                    dst.copy_from_slice(src);
                }
                off = add(add(off, 1), label_len);
                begin = add(i, 1);
                comp_begin = add(begin, comp_off);
            }
            _ => was_dot = false,
        }
        i = add(i, 1);
    }

    if is_root_label(sb, bs.as_deref(), 0, ls) {
        return Ok(off);
    }
    if let Some(p) = pointer {
        let Some(dst) = msg.get_mut(off..add(off, 2)) else {
            return Err(derr(ERR_BUF));
        };
        dst.copy_from_slice(&(p ^ 0xC000).to_be_bytes());
        return Ok(add(off, 2));
    }
    if let Some(dst) = msg.get_mut(off) {
        *dst = 0;
        return Ok(add(off, 1));
    }
    Err(derr(ERR_BUF))
}

/// `NextLabel` (labels.go).
fn next_label(s: &[u8], offset: usize) -> (usize, bool) {
    if s.is_empty() {
        return (0, true);
    }
    let mut i = offset;
    while i < sub(s.len(), 1) {
        if s.get(i) != Some(&b'.') {
            i = add(i, 1);
            continue;
        }
        // The backslashes right before the dot.
        let mut j = i;
        while j > 0 && s.get(sub(j, 1)) == Some(&b'\\') {
            j = sub(j, 1);
        }
        if sub(i, j) % 2 == 1 {
            i = add(i, 1);
            continue;
        }
        return (add(i, 1), false);
    }
    (add(i, 1), true)
}

/// `escapedNameLen`.
fn escaped_name_len(s: &[u8]) -> usize {
    let mut n = s.len();
    let mut i = 0usize;
    while i < s.len() {
        if s.get(i) != Some(&b'\\') {
            i = add(i, 1);
            continue;
        }
        if is_ddd(s.get(add(i, 1)..).unwrap_or_default()) {
            n = sub(n, 3);
            i = add(i, 4);
        } else {
            n = sub(n, 1);
            i = add(i, 2);
        }
    }
    n
}

/// `compressionLenSearch`.
fn compression_len_search(c: &mut HashSet<Vec<u8>>, s: &[u8], msg_off: usize) -> Option<usize> {
    let mut off = 0usize;
    let mut end = false;
    while !end {
        let rest = s.get(off..).unwrap_or_default();
        if c.contains(rest) {
            return Some(off);
        }
        if add(msg_off, off) < MAX_COMPRESSION_OFFSET {
            c.insert(rest.to_vec());
        }
        (off, end) = next_label(s, off);
    }
    None
}

/// `domainNameLen`.
pub(crate) fn domain_name_len(s: &str, off: usize, comp: &mut LenMap, compress: bool) -> usize {
    let b = s.as_bytes();
    if b.is_empty() || b == b"." {
        return 1;
    }
    let escaped = b.contains(&b'\\');
    if let Some(c) = comp.as_mut() {
        if compress || off < MAX_COMPRESSION_OFFSET {
            if let Some(l) = compression_len_search(c, b, off) {
                if compress {
                    if escaped {
                        return add(escaped_name_len(b.get(..l).unwrap_or_default()), 2);
                    }
                    return add(l, 2);
                }
            }
        }
    }
    if escaped {
        return add(escaped_name_len(b), 1);
    }
    add(b.len(), 1)
}

/// `nextByte` (types.go): the byte at `offset` with RFC 1035 escapes
/// decoded and how many bytes it took (0 = a dangling escape).
pub(crate) fn next_byte(s: &[u8], offset: usize) -> (u8, usize) {
    let Some(&c) = s.get(offset) else {
        return (0, 0);
    };
    if c != b'\\' {
        return (c, 1);
    }
    match sub(s.len(), offset) {
        1 => return (0, 0),
        2 | 3 => {}
        _ => {
            let rest = s.get(add(offset, 1)..).unwrap_or_default();
            if is_ddd(rest) {
                return (ddd_to_byte(rest), 4);
            }
        }
    }
    (s.get(add(offset, 1)).copied().unwrap_or(0), 2)
}

/// `sprintName`.
pub(crate) fn sprint_name(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut dst: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        if b.get(i) == Some(&b'.') {
            if !dst.is_empty() {
                dst.push(b'.');
            }
            i = add(i, 1);
            continue;
        }
        let (c, n) = next_byte(b, i);
        if n == 0 {
            if dst.is_empty() {
                return b.get(..i).unwrap_or_default().to_vec();
            }
            break;
        }
        if is_label_special(c) {
            if dst.is_empty() {
                dst.extend_from_slice(b.get(..i).unwrap_or_default());
            }
            dst.push(b'\\');
            dst.push(c);
        } else if !(b' '..=b'~').contains(&c) {
            if dst.is_empty() {
                dst.extend_from_slice(b.get(..i).unwrap_or_default());
            }
            dst.extend_from_slice(&escape_byte(c));
        } else if !dst.is_empty() {
            dst.push(c);
        }
        i = add(i, n);
    }
    if dst.is_empty() {
        return b.to_vec();
    }
    dst
}
