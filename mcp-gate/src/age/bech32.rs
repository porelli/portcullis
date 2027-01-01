//! age's `internal/bech32` (v1.4.0, "a modified version of the reference
//! implementation of BIP173"): no 90-character limit, one case for the
//! whole string, the HRP returned in the input's case. Errors carry no
//! text (the gate never prints them).

use zeroize::{Zeroize, Zeroizing};

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATOR: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    let mut chk: u32 = 1;
    for v in values {
        let top = chk.wrapping_shr(25);
        chk = (chk & 0x1ff_ffff).wrapping_shl(5) ^ u32::from(v);
        for (i, g) in (0u32..).zip(GENERATOR.iter()) {
            if top.wrapping_shr(i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// ASCII lower case of one byte (the HRP is ASCII 33..=126 here).
fn lower(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        c | 0x20
    } else {
        c
    }
}

/// ASCII upper case of one byte.
fn upper(c: u8) -> u8 {
    if c.is_ascii_lowercase() {
        c & !0x20
    } else {
        c
    }
}

/// Go `hrpExpand` (on `strings.ToLower(hrp)`).
fn hrp_expand(hrp: &[u8]) -> Vec<u8> {
    let mut ret = Vec::with_capacity(hrp.len().saturating_mul(2).saturating_add(1));
    ret.extend(hrp.iter().map(|&c| lower(c).wrapping_shr(5)));
    ret.push(0);
    ret.extend(hrp.iter().map(|&c| lower(c) & 31));
    ret
}

/// Go `convertBits` (a uint32 accumulator that wraps, as Go's does).
fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Zeroizing<Vec<u8>>, ()> {
    let mut ret = Zeroizing::new(Vec::with_capacity(
        data.len()
            .saturating_mul(8)
            .saturating_div(5)
            .saturating_add(1),
    ));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = 1u32.wrapping_shl(to).wrapping_sub(1);
    let out = |acc: u32| -> Result<u8, ()> { u8::try_from(acc & maxv).map_err(|_| ()) };
    let mut result = Ok(());
    for &value in data {
        if u32::from(value).wrapping_shr(from) != 0 {
            result = Err(());
            break;
        }
        acc = acc.wrapping_shl(from) | u32::from(value);
        bits = bits.saturating_add(from);
        while bits >= to {
            bits = bits.saturating_sub(to);
            match out(acc.wrapping_shr(bits)) {
                Ok(b) => ret.push(b),
                Err(()) => result = Err(()),
            }
        }
    }
    if result.is_ok() {
        if pad {
            if bits > 0 {
                match out(acc.wrapping_shl(to.saturating_sub(bits))) {
                    Ok(b) => ret.push(b),
                    Err(()) => result = Err(()),
                }
            }
        } else if bits >= from {
            // "illegal zero padding"
            result = Err(());
        } else if acc.wrapping_shl(to.saturating_sub(bits)) & maxv != 0 {
            // "non-zero padding"
            result = Err(());
        }
    }
    acc.zeroize();
    result.map(|()| ret)
}

/// Go `Decode`: the HRP (as written) and the data bytes. Every non-ASCII
/// byte fails: Go's mixed-case test passes some, but then the HRP's 33..126
/// check or the data part's charset lookup refuses them.
pub(super) fn decode(s: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), ()> {
    if !s.is_ascii() {
        return Err(());
    }
    // strings.ToLower(s) != s && strings.ToUpper(s) != s, on ASCII.
    if s.iter().any(u8::is_ascii_lowercase) && s.iter().any(u8::is_ascii_uppercase) {
        return Err(());
    }
    let pos = s.iter().rposition(|&c| c == b'1').ok_or(())?;
    if pos < 1 || pos.checked_add(7).is_none_or(|end| end > s.len()) {
        return Err(());
    }
    let hrp = s.get(..pos).ok_or(())?;
    if hrp.iter().any(|&c| !(33..=126).contains(&c)) {
        return Err(());
    }
    let rest = s.get(pos.saturating_add(1)..).ok_or(())?;
    let mut data = Zeroizing::new(Vec::with_capacity(rest.len()));
    for &c in rest {
        let d = CHARSET.iter().position(|&x| x == lower(c)).ok_or(())?;
        data.push(u8::try_from(d).map_err(|_| ())?);
    }
    let body_len = data.len().checked_sub(6).ok_or(())?;
    if polymod(hrp_expand(hrp).into_iter().chain(data.iter().copied())) != 1 {
        return Err(());
    }
    let bytes = convert_bits(data.get(..body_len).ok_or(())?, 5, 8, false)?;
    Ok((hrp.to_vec(), bytes))
}

/// Go `Encode`: lower case, or upper case when the HRP is (both of the
/// gate's HRPs are single-case).
pub(super) fn encode(hrp: &str, data: &[u8]) -> Result<Zeroizing<String>, ()> {
    let values = convert_bits(data, 8, 5, true)?;
    let h = hrp.as_bytes();
    if h.is_empty() || h.iter().any(|&c| !(33..=126).contains(&c)) {
        return Err(());
    }
    let has_lower = h.iter().any(u8::is_ascii_lowercase);
    let has_upper = h.iter().any(u8::is_ascii_uppercase);
    if has_lower && has_upper {
        return Err(());
    }
    let hl: Vec<u8> = h.iter().map(|&c| lower(c)).collect();
    let mut checksum_in = hrp_expand(&hl);
    checksum_in.extend_from_slice(&values);
    checksum_in.extend_from_slice(&[0; 6]);
    let modv = polymod(checksum_in.iter().copied()) ^ 1;
    checksum_in.zeroize();
    let total = hl
        .len()
        .saturating_add(1)
        .saturating_add(values.len())
        .saturating_add(6);
    let mut out = Zeroizing::new(String::with_capacity(total));
    let case = |c: u8| if has_upper { upper(c) } else { c };
    for &c in &hl {
        out.push(char::from(case(c)));
    }
    out.push('1');
    for &v in values.iter() {
        let c = CHARSET.get(usize::from(v)).copied().ok_or(())?;
        out.push(char::from(case(c)));
    }
    for p in 0u32..6 {
        let shift = 5u32.saturating_mul(5u32.saturating_sub(p));
        let idx = usize::try_from(modv.wrapping_shr(shift) & 31).map_err(|_| ())?;
        let c = CHARSET.get(idx).copied().ok_or(())?;
        out.push(char::from(case(c)));
    }
    Ok(out)
}
