#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/canon (Task 9): canon_test.go's tests, the oracle's `canon`
//! vectors (internal/canon/oracle_canon_test.go: RFC 8785's inputs, a
//! hostile corpus, seeded documents) and the shared canon vectors (MG8),
//! with canon(canon(x)) == canon(x) for every accepted input.

mod common;

use common::{load_obj, load_obj_gz, Mismatches};
use serde_json::Value;

use mcp_gate::canon;

fn input_of(v: &Value) -> Vec<u8> {
    match (v.get("text"), v.get("hex")) {
        (Some(t), None) => t.as_str().expect("text").as_bytes().to_vec(),
        (None, Some(h)) => hex::decode(h.as_str().expect("hex")).expect("hex"),
        _ => panic!("bad input {v}"),
    }
}

fn replay(m: &mut Mismatches, cases: &[Value]) {
    for c in cases {
        m.checked();
        let input = input_of(&c["input"]);
        let want = c["canonical"].as_str();
        let got = canon::arguments(&input);
        match (&got, want) {
            (Err(_), None) => {}
            (Ok(a), Some(w)) => {
                if a.bytes() != w.as_bytes() {
                    m.add(format!(
                        "{:?}: got {:?}, want {w:?}",
                        String::from_utf8_lossy(&input),
                        String::from_utf8_lossy(a.bytes())
                    ));
                    continue;
                }
                if Some(a.sha256_hex().as_str()) != c["sha256"].as_str() {
                    m.add(format!(
                        "{:?}: sha256 {}",
                        String::from_utf8_lossy(&input),
                        a.sha256_hex()
                    ));
                }
                // Idempotent: the canonical form is its own canonical form.
                match canon::arguments(a.bytes()) {
                    Ok(b) if b == *a => {}
                    other => m.add(format!("canon(canon({w:?})) = {other:?}")),
                }
            }
            _ => m.add(format!(
                "{:?}: got {:?}, want {want:?}",
                String::from_utf8_lossy(&input),
                got.as_ref()
                    .map(|a| String::from_utf8_lossy(a.bytes()).into_owned())
            )),
        }
    }
}

#[test]
fn canon_vectors() {
    let shared = load_obj("shared/canon_vectors.json");
    let oracle = load_obj_gz("oracle/canon.json.gz");
    let mut m = Mismatches::default();
    let fixed = shared["cases"].as_array().expect("cases");
    // The shared file is the oracle's fixed part, byte for byte the same
    // cases.
    assert_eq!(fixed, oracle["fixed"].as_array().expect("fixed"));
    replay(&mut m, fixed);
    replay(&mut m, oracle["random"].as_array().expect("random"));
    m.finish("canon");
}

/// canon_test.go TestSameMeaningSameBytes.
#[test]
fn same_meaning_same_bytes() {
    let want = r#"{"a":"é","b":1,"c":[100,0.1,0,-2.5],"d":{"x":true,"y":null}}"#;
    for input in [
        r#"{"b":1,"a":"é","c":[100,0.1,0,-2.5],"d":{"y":null,"x":true}}"#,
        r#" { "d" : { "x" : true , "y" : null } , "c" : [ 1e2 , 0.10 , -0 , -2.50 ] , "b" : 1.0 , "a" : "é" } "#,
    ] {
        let got = canon::arguments(input.as_bytes()).expect(input);
        assert_eq!(got.bytes(), want.as_bytes(), "{input}");
    }
    for input in ["", "null", " null "] {
        let got = canon::arguments(input.as_bytes()).expect(input);
        assert_eq!(got.bytes(), b"{}", "{input:?}");
    }
}

/// canon_test.go TestRefusesWhatCantRoundTrip.
#[test]
fn refuses_what_cant_round_trip() {
    let long = format!(r#"{{"a":1.{}1}}"#, "0".repeat(100));
    let deep = format!(r#"{{"a":{}{}}}"#, "[".repeat(70), "]".repeat(70));
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("big integer", br#"{"a":12345678901234567890}"#.to_vec()),
        ("above safe integer", br#"{"a":9007199254740993}"#.to_vec()),
        ("2^53", br#"{"a":9007199254740992}"#.to_vec()),
        ("big negative", br#"{"a":-9007199254740992}"#.to_vec()),
        ("large float", br#"{"a":1e300}"#.to_vec()),
        (
            "precision lost",
            br#"{"a":0.30000000000000000001}"#.to_vec(),
        ),
        ("overflow", br#"{"a":1e400}"#.to_vec()),
        ("huge exponent", br#"{"a":1e-1000000}"#.to_vec()),
        ("long number", long.into_bytes()),
        ("duplicate top", br#"{"a":1,"a":2}"#.to_vec()),
        ("duplicate nested", br#"{"a":{"x":1,"x":1}}"#.to_vec()),
        ("duplicate in array", br#"{"a":[{"x":1,"x":2}]}"#.to_vec()),
        ("duplicate escaped", br#"{"a":1,"\u0061":1}"#.to_vec()),
        ("lone surrogate", br#"{"a":"\ud800"}"#.to_vec()),
        ("line separator", br#"{"a":"\u2028"}"#.to_vec()),
        ("paragraph raw", "{\"a\":\"\u{2029}\"}".as_bytes().to_vec()),
        ("invalid utf-8", b"{\"a\":\"\xff\"}".to_vec()),
        ("not an object", b"[1]".to_vec()),
        ("string", br#""x""#.to_vec()),
        ("trailing", br#"{"a":1} {}"#.to_vec()),
        ("broken", br#"{"a":"#.to_vec()),
        ("too deep", deep.into_bytes()),
    ];
    for (name, input) in cases {
        if let Ok(got) = canon::arguments(&input) {
            panic!(
                "{name}: accepted as {:?}",
                String::from_utf8_lossy(got.bytes())
            );
        }
    }
    let safe = br#"{"a":9007199254740991,"b":-9007199254740991}"#;
    assert_eq!(canon::arguments(safe).expect("safe integers").bytes(), safe);
}

/// The HTML-escape trap: JCS writes `<`, `>` and `&` as themselves, in
/// keys and values, whichever way the input spelled them (json.Marshal
/// would write `\u003c`...; the oracle's corpus holds both spellings).
#[test]
fn html_characters_unescaped() {
    for input in [
        r#"{"<>&":"<>&"}"#,
        r#"{"\u003c\u003e\u0026":"\u003c\u003e\u0026"}"#,
    ] {
        let c = canon::arguments(input.as_bytes()).unwrap();
        assert_eq!(c.bytes(), br#"{"<>&":"<>&"}"#, "{input}");
    }
}

/// Depth 64 / 65 exactly (the spec's hostile list): 65 nested containers
/// pass, 66 don't.
#[test]
fn depth_bound() {
    let nest = |n: usize| format!("{}{{}}{}", r#"{"a":"#.repeat(n), "}".repeat(n));
    assert!(canon::arguments(nest(64).as_bytes()).is_ok());
    assert!(canon::arguments(nest(65).as_bytes()).is_err());
}

/// `n` distinct keys in one object: `{"k0":0,"k1":0,…}` (plus `extra`
/// members first).
pub fn many_keys(extra: &str, n: usize) -> String {
    let mut s = String::from("{");
    s.push_str(extra);
    for i in 0..n {
        if i > 0 || !extra.is_empty() {
            s.push(',');
        }
        s.push_str(&format!("\"k{i}\":0"));
    }
    s.push('}');
    s
}

/// The duplicate-key check is linear (a set, as Go's map): 8 times the
/// distinct keys must cost well under 64 times the time (linear is ~8,
/// the old `Vec::contains` ~64; a ratio, so a slow machine does not make
/// it flaky), and one repeat at the end is still refused.
#[test]
fn duplicate_check_linear() {
    const SMALL: usize = 20_000;
    let time = |n: usize| {
        let doc = many_keys("", n);
        let t = std::time::Instant::now();
        assert!(canon::arguments(doc.as_bytes()).is_ok());
        t.elapsed()
    };
    time(SMALL); // warm up
    let small = time(SMALL).min(time(SMALL));
    let large = time(8 * SMALL);
    let ratio = large.as_secs_f64() / small.as_secs_f64().max(1e-6);
    assert!(
        ratio < 30.0,
        "{small:?} for {SMALL} keys, {large:?} for 8x: ratio {ratio:.1}"
    );
    let doc = many_keys("", SMALL);
    let dup = format!("{},\"k0\":1}}", &doc[..doc.len() - 1]);
    assert!(canon::arguments(dup.as_bytes()).is_err());
}
