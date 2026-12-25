//! gocompat::gob against go-sdk v1.9.1's pagination cursor, pinned by
//! mcp-gate's `oracle_gocompat_test.go` (TestOracleGobPageToken) as
//! `gob_page_token.json.gz` (ruling D21). Every case is the gob bytes of a
//! cursor (`in`, hex) run through the SDK's own `decodeCursor`: accepted
//! with `last_uid_hex`, or refused with the gob error's text (`error`, and
//! `error_hex` when the text isn't valid UTF-8), or a Go runtime panic
//! inside the decoder (`panic`). `encode` holds `encodeCursor`'s gob bytes
//! per uid (Review Focus 7).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load_obj_gz, unhex, Mismatches};
use gocompat::gob::{decode_page_token, encode_page_token};

fn field<'a>(c: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    c.get(key).and_then(|v| v.as_str())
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
