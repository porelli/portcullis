//! gocompat::gob against go-sdk v1.9.1's pagination cursor, pinned by
//! mcp-gate's `oracle_gocompat_test.go` (TestOracleGobPageToken) as
//! `gob_page_token.json.gz` (ruling D21). Every case is the gob bytes of a
//! cursor (`in`, hex) run through the SDK's own `decodeCursor`: accepted
//! with `last_uid_hex`, or refused with the gob error's text (`error`, and
//! `error_hex` when the text isn't valid UTF-8), or a Go runtime panic
//! inside the decoder (`panic`). `encode` holds `encodeCursor`'s gob bytes
//! per uid (Review Focus 7). `generated` holds the large compile-work cases
//! as a recipe (`gen`, `k`, `m`), the bytes' length and FNV-1a 64, and Go's
//! result; [`generated`] rebuilds them as the generator's gobGenerated.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use common::{load_obj_gz, unhex, Mismatches};
use gocompat::gob::{decode_page_token, encode_page_token};

fn field<'a>(c: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    c.get(key).and_then(|v| v.as_str())
}

// The generator's gb* helpers (encoding/gob's wire format by hand).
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

/// gbStruct of (field number, bytes), numbers ascending.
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

fn gb_def_struct(id: i64, name: &str, fields: &[(String, i64)]) -> Vec<u8> {
    let mut fl = gb_u(fields.len() as u64);
    for (n, fid) in fields {
        fl.extend(gb_struct(&[(0, gb_str(n)), (1, gb_i(*fid))]));
    }
    let st = gb_struct(&[(0, gb_common(name, id)), (1, fl)]);
    gb_def(id, gb_struct(&[(2, st)]))
}

/// The generator's gobGenerated(gen, k, m).
fn generated(gen: &str, k: i64, m: i64) -> Vec<u8> {
    let mut b = Vec::new();
    let mut fl = Vec::new();
    let uid = match gen {
        "field_chain" => {
            for i in 0..k {
                let elem = if i == k - 1 { 6 } else { 66 + i };
                b.extend(gb_def_slice(65 + i, elem));
                fl.push((format!("F{i}"), 65 + i));
            }
            "budget"
        }
        "shared_chain" => {
            for j in 0..m {
                let elem = if j == m - 1 { 6 } else { 100_001 + j };
                b.extend(gb_def_slice(100_000 + j, elem));
            }
            for i in 0..k {
                let elem = if i == k - 1 { 6 } else { 200_001 + i };
                b.extend(gb_def_map(200_000 + i, 100_000, elem));
                fl.push((format!("F{i}"), 200_000 + i));
            }
            "shared"
        }
        other => panic!("unknown recipe {other}"),
    };
    fl.push(("LastUID".to_string(), 6));
    b.extend(gb_def_struct(64, "T", &fl));
    let mut val = gb_i(64);
    val.extend(gb_struct(&[(k, gb_str(uid))]));
    b.extend(gb_msg(&val));
    b
}

fn fnv64a(b: &[u8]) -> String {
    let h = b.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, x| {
        (h ^ u64::from(*x)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    format!("{h:016x}")
}

/// The generated cases of `gen`: (Go's record, the rebuilt bytes).
fn generated_cases(gen: &str) -> Vec<(serde_json::Value, Vec<u8>)> {
    let obj = load_obj_gz("gob_page_token.json.gz");
    let mut out = Vec::new();
    for c in obj["generated"].as_array().expect("generated") {
        if field(c, "gen") != Some(gen) {
            continue;
        }
        let (k, m) = (c["k"].as_i64().unwrap(), c["m"].as_i64().unwrap());
        let b = generated(gen, k, m);
        assert_eq!(
            b.len() as u64,
            c["len"].as_u64().unwrap(),
            "{gen} {k} {m}: length"
        );
        assert_eq!(
            fnv64a(&b),
            field(c, "fnv64a").unwrap(),
            "{gen} {k} {m}: bytes"
        );
        out.push((c.clone(), b));
    }
    assert!(!out.is_empty(), "no generated {gen} case");
    out
}

/// Option 2 (main session, 2026-12-25): k distinct field types over one
/// chain compile in linear work, so Go's acceptance (after 1.4 s / 4.4 s of
/// Go CPU at k = 5800 / 9999) is Rust's.
#[test]
fn gob_5800_field_chain_accepted() {
    let cases = generated_cases("field_chain");
    assert!(cases.iter().any(|(c, _)| c["k"] == 5800));
    for (c, b) in cases {
        assert_eq!(c["ok"], true, "Go accepts {c}");
        let want = unhex(field(&c, "last_uid_hex").unwrap());
        assert_eq!(decode_page_token(&b).unwrap(), want, "k={}", c["k"]);
    }
}

/// R6 (ruled by the main session 2026-12-25; deny-side: Rust refuses what
/// Go accepts): Rust refuses a cursor whose type compilation exceeds 2^24
/// steps; Go accepts after seconds of CPU (1.49 s on this one). The shape
/// stays quadratic under the memo: every field reaches a shared chain Z
/// that an earlier part of its own walk saw first.
#[test]
fn gob_budget_refused_r6() {
    for (c, b) in generated_cases("shared_chain") {
        assert_eq!(c["ok"], true, "Go accepts {c}");
        let e = decode_page_token(&b).unwrap_err();
        assert!(e.is_budget(), "{}", e.text());
        assert_eq!(e.text(), "gob: gocompat: work budget exceeded");
    }
}

/// E1: an ignored struct's field number overflowing to a negative index is
/// a Go runtime panic (it escapes Decode); Rust refuses with Go's text.
#[test]
fn gob_go_panic_rust_refuses() {
    let obj = load_obj_gz("gob_page_token.json.gz");
    let c = obj["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| field(c, "name") == Some("ign_struct_overflow_panic"))
        .expect("the panic case");
    let p = field(c, "panic").expect("Go panics");
    assert_eq!(
        p,
        "runtime error: index out of range [-9223372036854775808]"
    );
    let e = decode_page_token(&unhex(field(c, "in").unwrap())).unwrap_err();
    assert!(e.is_go_panic());
    assert_eq!(e.text(), p);
}

#[test]
fn gob_page_token_vectors() {
    let obj = load_obj_gz("gob_page_token.json.gz");
    let cases = obj["cases"].as_array().expect("cases");
    let mut m = Mismatches::default();
    let (mut ok, mut refused, mut panics) = (0, 0, 0);
    for c in cases {
        m.checked();
        let name = field(c, "name").expect("name");
        let input = unhex(field(c, "in").expect("in"));
        let got = decode_page_token(&input);
        if c.get("ok").is_some() {
            ok += 1;
            let want = unhex(field(c, "last_uid_hex").expect("last_uid_hex"));
            match got {
                Ok(uid) if uid == want => {}
                other => m.add(format!(
                    "{name}: Go accepts {:?}, Rust {other:?}",
                    String::from_utf8_lossy(&want)
                )),
            }
        } else if let Some(p) = field(c, "panic") {
            panics += 1;
            match got {
                Err(e) if e.is_go_panic() && e.text() == p => {}
                other => m.add(format!("{name}: Go panics {p:?}, Rust {other:?}")),
            }
        } else {
            refused += 1;
            let want = field(c, "error").expect("error");
            match (got, field(c, "error_hex")) {
                (Err(e), Some(h)) if !e.is_go_panic() && e.text_bytes() == unhex(h) => {}
                (Err(e), None) if !e.is_go_panic() && e.text() == want => {}
                (other, _) => m.add(format!("{name}: Go refuses {want:?}, Rust {other:?}")),
            }
        }
    }
    assert!(
        ok >= 150 && refused >= 3000 && panics >= 1,
        "corpus shape: {ok} / {refused} / {panics}"
    );
    for c in obj["encode"].as_array().expect("encode") {
        m.checked();
        let uid = String::from_utf8(unhex(field(c, "uid_hex").expect("uid_hex"))).expect("uid");
        let want = unhex(field(c, "out_hex").expect("out_hex"));
        let got = encode_page_token(&uid);
        if got != want {
            m.add(format!(
                "encode {uid:?}: Go {}, Rust {}",
                hex::encode(&want),
                hex::encode(&got)
            ));
        }
        match decode_page_token(&got) {
            Ok(u) if u == uid.as_bytes() => {}
            other => m.add(format!("round trip {uid:?}: {other:?}")),
        }
    }
    m.finish("gob_page_token");
}

/// Resource bounds: huge counts never allocate, and the explicit stacks
/// take nesting far past any thread stack.
#[test]
fn gob_bounds_fail_closed() {
    // Message lengths up to 8 GiB - 1 with nothing behind them: Go reads
    // (and for < 10 MiB allocates) first; Rust only compares lengths.
    let big = [0xfb, 0x01, 0xff, 0xff, 0xff, 0xff, 0x01];
    assert_eq!(
        decode_page_token(&big).unwrap_err().text(),
        "unexpected EOF"
    );
    let too_big = [0xfb, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    assert_eq!(
        decode_page_token(&too_big).unwrap_err().text(),
        "invalid message length"
    );
    // A self-recursive slice nested one million deep (one byte per level):
    // type 65 = []65, type 64 = struct T { X 65; LastUID string }.
    let mut s = msg(&[0xff, 0x81, 0x02, 0x02, 0xff, 0x82, 0x00, 0x00]);
    let mut t64 = vec![0x7f, 0x03, 0x01, 0x01, 0x01, b'T', 0x00, 0x01, 0x02];
    t64.extend_from_slice(&[0x01, 0x01, b'X', 0x01, 0xff, 0x82, 0x00]);
    t64.extend_from_slice(&[0x01, 0x07]);
    t64.extend_from_slice(b"LastUID");
    t64.extend_from_slice(&[0x01, 0x0c, 0x00, 0x00, 0x00]);
    s.extend(msg(&t64));
    let mut body = vec![0xff, 0x80, 0x01];
    body.extend(std::iter::repeat_n(1u8, 1_000_000));
    body.extend_from_slice(&[0, 1, 4, b'd', b'e', b'e', b'p', 0]);
    s.extend(msg(&body));
    assert_eq!(decode_page_token(&s).unwrap(), b"deep");
}

/// A gob message: its length (encodeUint) then the body.
fn msg(body: &[u8]) -> Vec<u8> {
    let n = u64::try_from(body.len()).unwrap();
    let mut v = if n <= 0x7f {
        vec![u8::try_from(n).unwrap()]
    } else {
        let be = n.to_be_bytes();
        let skip = be.iter().take_while(|b| **b == 0).count();
        let mut v = vec![u8::try_from(skip).unwrap().wrapping_sub(8)];
        v.extend_from_slice(&be[skip..]);
        v
    };
    v.extend_from_slice(body);
    v
}
