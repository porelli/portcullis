//! gocompat::gob against go-sdk v1.9.1's pagination cursor, pinned by
//! mcp-gate's `oracle_gocompat_test.go` (TestOracleGobPageToken) as
//! `gob_page_token.json.gz` (ruling D21). Every case is the gob bytes of a
//! cursor (`in`, hex) run through the SDK's own `decodeCursor`: accepted
//! with `last_uid_hex`, or refused with the gob error's text (`error`, and
//! `error_hex` when the text isn't valid UTF-8), or a Go runtime panic
//! inside the decoder (`panic`). `encode` holds `encodeCursor`'s gob bytes
//! per uid (Review Focus 7). `generated` holds the large cases (compile
//! work, compile depth across the memo, value nesting, empty map pairs) as
//! a recipe (`gen`, `k`, `m`), the bytes' length and FNV-1a 64, and Go's
//! result; [`generated`] rebuilds them as the generator's gobGenerated.
//! `gob_accepted_pins` replays mcp-gate's `tests/vectors/accepted/gob_*`.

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

/// n slices first, first+1, …, the last of `last`.
fn gb_chain(first: i64, n: i64, last: i64) -> Vec<u8> {
    let mut c = Vec::new();
    for i in 0..n {
        let elem = if i == n - 1 { last } else { first + i + 1 };
        c.extend(gb_def_slice(first + i, elem));
    }
    c
}

fn fld(name: &str, id: i64) -> (String, i64) {
    (name.to_string(), id)
}

/// The compile-depth cases' tail: T { F0 t0; F1 t1; LastUID }, LastUID.
fn gb_two(mut defs: Vec<u8>, uid: &str, t0: i64, t1: i64) -> Vec<u8> {
    defs.extend(gb_def_struct(
        64,
        "T",
        &[fld("F0", t0), fld("F1", t1), fld("LastUID", 6)],
    ));
    defs.extend(gb_val(64, &gb_struct(&[(2, gb_str(uid))])));
    defs
}

/// The generator's gobGenerated(gen, k, m).
fn generated(gen: &str, k: i64, m: i64) -> Vec<u8> {
    let cat = |parts: &[Vec<u8>]| parts.concat();
    match gen {
        "memo_root" => {
            let defs = cat(&[
                gb_chain(100_000, m, 6),
                gb_def_struct(65, "S1", &[fld("A", 100_000)]),
                gb_def_struct(66, "S2", &[fld("A", 100_000)]),
                gb_chain(200_000, k - 1, 66),
            ]);
            return gb_two(defs, "memo", 65, 200_000);
        }
        "memo_kids" => {
            let defs = cat(&[
                gb_chain(100_000, m, 6),
                gb_def_slice(67, 100_000),
                gb_def_struct(66, "S2", &[fld("A", 100_000)]),
                gb_chain(200_000, k - 1, 66),
            ]);
            return gb_two(defs, "memo", 67, 200_000);
        }
        "submin_kids" => {
            let defs = cat(&[
                gb_chain(300_000, 10, 6),
                gb_def_slice(68, 300_000),
                gb_def_map(69, 300_000, 68),
                gb_chain(200_000, k - 1, 68),
            ]);
            return gb_two(defs, "submin", 69, 200_000);
        }
        "submin_root" => {
            let defs = cat(&[
                gb_chain(300_000, 10, 6),
                gb_def_slice(68, 300_000),
                gb_def_map(69, 300_000, 68),
                gb_def_struct(66, "S2", &[fld("A", 68)]),
                gb_chain(200_000, k - 1, 66),
            ]);
            return gb_two(defs, "submin", 69, 200_000);
        }
        "deep_value" => {
            let mut body = vec![1u8];
            body.extend(std::iter::repeat_n(1u8, (k - 1) as usize));
            body.extend_from_slice(&[0, 1]);
            body.extend(gb_str("deep"));
            body.push(0);
            return cat(&[
                gb_def_slice(65, 65),
                gb_def_struct(64, "T", &[fld("X", 65), fld("LastUID", 6)]),
                gb_val(64, &body),
            ]);
        }
        "map_spin" => {
            let mut body = vec![1u8];
            body.extend(gb_u(k as u64));
            return cat(&[
                gb_def_struct(66, "E", &[]),
                gb_def_map(65, 66, 66),
                gb_def_struct(64, "T", &[fld("M", 65), fld("LastUID", 6)]),
                gb_val(64, &body),
            ]);
        }
        _ => {}
    }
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

/// Rust's answer as the vector writes Go's: ok + uid, or the error text.
fn same_as_go(c: &serde_json::Value, b: &[u8]) -> Result<(), String> {
    let got = decode_page_token(b);
    match (c.get("ok").is_some(), &got) {
        (true, Ok(uid)) if *uid == unhex(field(c, "last_uid_hex").unwrap()) => Ok(()),
        (false, Err(e))
            if !e.is_budget()
                && !e.is_go_panic()
                && Some(e.text().as_str()) == field(c, "error") =>
        {
            Ok(())
        }
        _ => Err(format!("Go {c}, Rust {got:?}")),
    }
}

/// M1: a remembered height reused across the 10000 compile-depth limit
/// (ignoreDepth is decoder-wide). The memo must give Go's answer on both
/// sides of the edge: a height remembered as a struct field's walk or
/// inside a walk, then used at depth k; and a subtree whose in-walk height
/// (2: it hits a type already seen) differs from a fresh walk's (12).
#[test]
fn gob_memo_depth_edges_match_go() {
    for gen in ["memo_root", "memo_kids", "submin_kids", "submin_root"] {
        let cases = generated_cases(gen);
        let (mut ok, mut refused) = (0, 0);
        for (c, b) in &cases {
            if c.get("ok").is_some() {
                ok += 1;
            } else {
                refused += 1;
                assert_eq!(field(c, "error"), Some("invalid nesting depth"));
            }
            same_as_go(c, b).unwrap_or_else(|e| panic!("{gen} k={}: {e}", c["k"]));
        }
        assert!(ok >= 2 && refused >= 1, "{gen}: both sides of the edge");
    }
}

/// R6 (value nesting): 10,000 nested values under one field are accepted
/// (as Go), 10,001 refused (Go accepts; it dies of a stack overflow at
/// three million levels).
#[test]
fn gob_value_nesting_edge() {
    for (c, b) in generated_cases("deep_value") {
        assert_eq!(c["ok"], true, "Go accepts {c}");
        match c["k"].as_i64().unwrap() {
            10_000 => same_as_go(&c, &b).unwrap(),
            10_001 => {
                let e = decode_page_token(&b).unwrap_err();
                assert!(e.is_budget());
                assert_eq!(e.text(), "gob: gocompat: value nesting too deep");
            }
            k => panic!("unexpected deep_value {k}"),
        }
    }
    let b = generated("deep_value", 3_000_000, 0);
    let start = std::time::Instant::now();
    let e = decode_page_token(&b).unwrap_err();
    assert!(e.is_budget());
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
}

/// R6 (empty map pairs): a count of exactly 2^24 pairs that read nothing
/// is accepted (as Go), 2^24 + 1 refused (Go accepts after 0.14 s), 2^62
/// refused at once (Go spins for ever). The pairs have a counter of their
/// own: the compile steps of the same cursor don't eat into it.
#[test]
fn gob_map_pairs_edge() {
    for (c, b) in generated_cases("map_spin") {
        assert_eq!(c["ok"], true, "Go accepts {c}");
        match c["k"].as_i64().unwrap() {
            k if k == 1 << 24 => same_as_go(&c, &b).unwrap(),
            k if k == (1 << 24) + 1 => {
                let e = decode_page_token(&b).unwrap_err();
                assert!(e.is_budget());
                assert_eq!(e.text(), "gob: gocompat: empty map pairs budget exceeded");
            }
            k => panic!("unexpected map_spin {k}"),
        }
    }
    let e = decode_page_token(&generated("map_spin", 1 << 62, 0)).unwrap_err();
    assert!(e.is_budget());
}

/// Every gob pin of mcp-gate's `tests/vectors/accepted/` (the deny-side
/// cases: Go panics, accepts at a cost or dies; Rust refuses): the cursor
/// (base64url, equal to its hex) or the recipe (length and FNV-1a 64), and
/// Rust's refusal of the pinned kind and text. A recipe the vector holds
/// must be one Go accepted.
#[test]
fn gob_accepted_pins() {
    let dir = std::path::Path::new("../../mcp-gate/tests/vectors/accepted");
    let obj = load_obj_gz("gob_page_token.json.gz");
    let gen = obj["generated"].as_array().unwrap();
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("gob_") && n.ends_with(".json"))
        .collect();
    names.sort();
    assert!(names.len() >= 6, "gob pins: {names:?}");
    for name in names {
        let text = std::fs::read_to_string(dir.join(&name)).unwrap();
        let p: serde_json::Value = serde_json::from_str(&text).unwrap();
        let b = if let Some(c) = field(&p, "cursor_b64url") {
            let b = gocompat::base64::Encoding::URL
                .decode_string(c.as_bytes())
                .unwrap();
            assert_eq!(b, unhex(field(&p, "gob_hex").unwrap()), "{name}");
            b
        } else {
            let r = &p["recipe"];
            let (g, k, m) = (
                field(r, "gen").unwrap(),
                r["k"].as_i64().unwrap(),
                r["m"].as_i64().unwrap(),
            );
            let b = generated(g, k, m);
            assert_eq!(b.len() as u64, p["gob_len"].as_u64().unwrap(), "{name}");
            assert_eq!(fnv64a(&b), field(&p, "gob_fnv64a").unwrap(), "{name}");
            if let Some(c) = gen
                .iter()
                .find(|c| field(c, "gen") == Some(g) && c["k"] == k && c["m"] == m)
            {
                assert_eq!(c["ok"], true, "{name}: the vector's Go accepts");
                assert_eq!(field(&p["go"], "outcome"), Some("accepted"), "{name}");
            }
            b
        };
        let e = decode_page_token(&b).unwrap_err();
        let rust = &p["rust"];
        assert_eq!(e.text(), field(rust, "text").unwrap(), "{name}");
        match field(rust, "kind").unwrap() {
            "go_panic" => {
                assert!(e.is_go_panic(), "{name}");
                assert_eq!(Some(e.text().as_str()), field(&p["go"], "panic"), "{name}");
            }
            "budget" => assert!(e.is_budget(), "{name}"),
            k => panic!("{name}: unknown kind {k}"),
        }
    }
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

/// Resource bounds: huge counts never allocate, and deep value nesting is
/// refused (R6) long before any stack grows.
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
    // type 65 = []65, type 64 = struct T { X 65; LastUID string }. Go
    // accepts it (474 MB of goroutine stack); Rust refuses past 10,000.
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
    assert!(decode_page_token(&s).unwrap_err().is_budget());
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
