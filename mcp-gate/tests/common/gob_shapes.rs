//! The gocompat gob tests' builders (encoding/gob's wire by hand), for the
//! R8 shapes Go crashes or spins on: B ([`deep_value`]) and D
//! ([`map_spin`]), checked against their pins by [`fnv64a`]. Shared by
//! mcpsdk_wire.rs (the envelope) and aggregate.rs (the aggregate's route).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::indexing_slicing
)]

fn gb_u(x: u64) -> Vec<u8> {
    if x <= 0x7f {
        return vec![x as u8];
    }
    let be = x.to_be_bytes();
    let skip = be.iter().take_while(|b| **b == 0).count();
    let mut v = vec![(skip as u8).wrapping_sub(8)];
    v.extend_from_slice(&be[skip..]);
    v
}

fn gb_i(i: i64) -> Vec<u8> {
    if i < 0 {
        gb_u(((!i as u64) << 1) | 1)
    } else {
        gb_u((i as u64) << 1)
    }
}

fn gb_str(s: &str) -> Vec<u8> {
    let mut v = gb_u(s.len() as u64);
    v.extend_from_slice(s.as_bytes());
    v
}

fn gb_msg(body: &[u8]) -> Vec<u8> {
    let mut v = gb_u(body.len() as u64);
    v.extend_from_slice(body);
    v
}

fn gb_struct(fs: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev = -1;
    for (n, v) in fs {
        out.extend(gb_u((n - prev) as u64));
        out.extend_from_slice(v);
        prev = *n;
    }
    out.push(0);
    out
}

fn gb_def(id: i64, wire: Vec<u8>) -> Vec<u8> {
    let mut b = gb_i(-id);
    b.extend(wire);
    gb_msg(&b)
}

fn gb_common(name: &str, id: i64) -> Vec<u8> {
    gb_struct(&[(0, gb_str(name)), (1, gb_i(id))])
}

fn gb_def_slice(id: i64, elem: i64) -> Vec<u8> {
    gb_def(id, gb_struct(&[(1, gb_struct(&[(1, gb_i(elem))]))]))
}

fn gb_def_map(id: i64, key: i64, elem: i64) -> Vec<u8> {
    let m = gb_struct(&[(0, gb_common("M", id)), (1, gb_i(key)), (2, gb_i(elem))]);
    gb_def(id, gb_struct(&[(3, m)]))
}

fn gb_def_struct(id: i64, name: &str, fields: &[(&str, i64)]) -> Vec<u8> {
    let mut st = vec![(0, gb_common(name, id))];
    if !fields.is_empty() {
        let mut fl = gb_u(fields.len() as u64);
        for (n, fid) in fields {
            fl.extend(gb_struct(&[(0, gb_str(n)), (1, gb_i(*fid))]));
        }
        st.push((1, fl));
    }
    gb_def(id, gb_struct(&[(2, gb_struct(&st))]))
}

fn gb_val(id: i64, body: &[u8]) -> Vec<u8> {
    let mut v = gb_i(id);
    v.extend_from_slice(body);
    gb_msg(&v)
}

/// B: `k` nested values (gob_nesting_3000000.json at 3,000,000).
pub fn deep_value(k: usize) -> Vec<u8> {
    let mut body = vec![1u8];
    body.extend(std::iter::repeat_n(1u8, k - 1));
    body.extend_from_slice(&[0, 1]);
    body.extend(gb_str("deep"));
    body.push(0);
    [
        gb_def_slice(65, 65),
        gb_def_struct(64, "T", &[("X", 65), ("LastUID", 6)]),
        gb_val(64, &body),
    ]
    .concat()
}

/// D: a map claiming `k` empty pairs (gob_map_pairs_2p62.json at 2^62).
pub fn map_spin(k: u64) -> Vec<u8> {
    let mut body = vec![1u8];
    body.extend(gb_u(k));
    [
        gb_def_struct(66, "E", &[]),
        gb_def_map(65, 66, 66),
        gb_def_struct(64, "T", &[("M", 65), ("LastUID", 6)]),
        gb_val(64, &body),
    ]
    .concat()
}

pub fn fnv64a(b: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for c in b {
        h ^= u64::from(*c);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// The scope report's A / B / D shapes as a client sends them (Go's
/// padded base64url), each checked against its pin first.
pub fn attack_cursors() -> Vec<(&'static str, String)> {
    let pin = |name: &str| super::load_obj(&format!("accepted/{name}"));
    let a = pin("gob_go_panic_ign_struct_overflow.json")["cursor_b64url"]
        .as_str()
        .expect("A")
        .to_string();
    let b = deep_value(3_000_000);
    let bp = pin("gob_nesting_3000000.json");
    assert_eq!(Some(b.len() as u64), bp["gob_len"].as_u64());
    assert_eq!(Some(fnv64a(&b).as_str()), bp["gob_fnv64a"].as_str());
    let d = map_spin(1 << 62);
    let dp = pin("gob_map_pairs_2p62.json");
    assert_eq!(Some(d.len() as u64), dp["gob_len"].as_u64());
    assert_eq!(Some(fnv64a(&d).as_str()), dp["gob_fnv64a"].as_str());
    vec![
        ("A", a),
        ("B", gocompat::base64::URL_PADDED.encode_to_string(&b)),
        ("D", gocompat::base64::URL_PADDED.encode_to_string(&d)),
    ]
}
