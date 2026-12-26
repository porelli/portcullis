#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/confirm's digest and preview (Task 9): confirm_test.go's
//! TestArgsDigestCanonical and TestPreview, and the oracle's
//! `confirm_preview` vectors (internal/confirm/oracle_confirm_test.go).

mod common;

use common::{load_obj_gz, Mismatches};

use mcp_gate::{canon, confirm};

/// Go's `ArgsDigest(raw)`: canon, then the digest.
fn digest(s: &[u8]) -> Option<String> {
    canon::arguments(s).ok().map(|a| confirm::args_digest(&a))
}

/// Go's `Preview(raw)`: `Err(None)` = canon refused, `Err(Some)` = too long.
fn preview(s: &[u8]) -> Result<String, Option<confirm::TooLong>> {
    let a = canon::arguments(s).map_err(|_| None)?;
    confirm::preview(&a).map_err(Some)
}

#[test]
fn confirm_preview_vectors() {
    let v = load_obj_gz("oracle/confirm_preview.json.gz");
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().expect("cases") {
        m.checked();
        let input = match c["input"].as_object() {
            None => Vec::new(),
            Some(o) => match (o.get("text"), o.get("hex")) {
                (Some(t), None) => t.as_str().unwrap().as_bytes().to_vec(),
                (None, Some(h)) => hex::decode(h.as_str().unwrap()).unwrap(),
                _ => panic!("bad input"),
            },
        };
        let show = String::from_utf8_lossy(&input);
        let show = show.get(..80).unwrap_or(&show);
        let want_digest = c["digest"].as_str().map(str::to_string);
        if digest(&input) != want_digest {
            m.add(format!(
                "{show:?}: digest {:?}, want {want_digest:?}",
                digest(&input)
            ));
        }
        let too_long = c.get("too_long").and_then(|t| t.as_bool()).unwrap_or(false);
        let got = preview(&input);
        let fine = match (&got, c["preview"].as_str()) {
            (Ok(p), Some(w)) => p == w,
            (Err(Some(_)), None) => too_long,
            (Err(None), None) => !too_long,
            _ => false,
        };
        if !fine {
            m.add(format!(
                "{show:?}: preview {:?}, too_long={too_long}",
                got.map(|p| p.len())
            ));
        }
    }
    m.finish("confirm_preview");
}

/// confirm_test.go TestArgsDigestCanonical.
#[test]
fn args_digest_canonical() {
    let d = |s: &str| {
        let h = digest(s.as_bytes()).unwrap_or_else(|| panic!("{s}: refused"));
        assert!(
            h.len() == 64
                && h.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
            "{h}"
        );
        h
    };
    let a = d(r#"{"b":1,"a":"é"}"#);
    assert_eq!(a, d(r#"{"a":"é","b":1.0}"#), "canonical forms differ");
    assert_ne!(a, d(r#"{"a":"é","b":2}"#), "changed arguments, same digest");
    let empty = d("{}");
    assert_eq!(d("null"), empty);
    assert_eq!(d(""), empty);
    assert_eq!(d(" null "), empty);
    assert_eq!(
        empty,
        "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );
    assert!(digest(br#"{"a":"#).is_none(), "broken JSON digested");
}

/// confirm_test.go TestPreview.
#[test]
fn preview_whole_or_refused() {
    assert_eq!(
        preview(br#"{"b":1,"a":"x"}"#).unwrap(),
        r#"{"a":"x","b":1}"#
    );
    assert_eq!(preview(b"").unwrap(), "{}");
    let long = format!(r#"{{"a":"{}"}}"#, "é".repeat(3000));
    assert!(
        matches!(preview(long.as_bytes()), Err(Some(_))),
        "clipped preview"
    );
    assert_eq!(
        confirm::TooLong.to_string(),
        "these arguments are too long to confirm safely"
    );
}
