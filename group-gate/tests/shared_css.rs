//! The style sheets the gate's pages inline (`assets/`, `pages::PAGE_CSS`)
//! are the Hub's shared sheets byte for byte: each file's sha256 is its
//! line in `scripts/shared-css.sha256` (the Hub dist's SHA256SUMS, copied by
//! `scripts/copy-shared-css.sh`; `scripts/check-shared-css.sh` holds every
//! copy of the table, this test the gate's two from `cargo test` alone).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fmt::Write as _;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

/// The gate's copies: (path in the Hub's dist/shared, path in group-gate).
const ASSETS: &[(&str, &str)] = &[
    ("portcullis-tokens.css", "assets/portcullis-tokens.css"),
    ("portcullis-base.css", "assets/portcullis-base.css"),
];

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

/// The pin's rows: (hash, shared path).
fn pinned() -> Vec<(String, String)> {
    let path = format!("{ROOT}/../scripts/shared-css.sha256");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let mut fields = l.split_whitespace();
            let hash = fields.next().unwrap().to_string();
            let file = fields.next().unwrap_or_else(|| panic!("bad row {l:?}"));
            assert!(fields.next().is_none(), "bad row {l:?}");
            (hash, file.to_string())
        })
        .collect()
}

#[test]
fn assets_are_the_pinned_copies() {
    let pin = pinned();
    for (shared, local) in ASSETS {
        let want = pin
            .iter()
            .find(|(_, f)| f == shared)
            .map(|(h, _)| h.as_str())
            .unwrap_or_else(|| panic!("{shared} has no line in scripts/shared-css.sha256"));
        let path = format!("{ROOT}/{local}");
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(
            sha256_hex(&bytes),
            want,
            "{local} is not the pinned {shared}: run scripts/copy-shared-css.sh <Hub dist/shared>"
        );
    }
}

/// `PAGE_CSS` is the two files in order, nothing added.
#[test]
fn page_css_is_tokens_then_base() {
    let mut want = Vec::new();
    for (_, local) in ASSETS {
        want.extend(std::fs::read(format!("{ROOT}/{local}")).unwrap());
    }
    assert_eq!(group_gate::pages::PAGE_CSS.as_bytes(), want.as_slice());
}
