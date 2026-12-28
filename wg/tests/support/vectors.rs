//! The one loader of `tests/vectors` (spec D21): a vector `<name>` is
//! `<name>.json`, or `<name>.json.gz` (every vector over 1 MiB, gzipped
//! deterministically by the Go oracle frame, wg/internal/oracle, deleted
//! with the Go wg: the vectors are fixed expectations now) read back
//! decompressed. Never both: that fails. `tests/vectors_manifest.rs` proves
//! each `.gz` decompresses to the bytes committed before compression.

#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::io::Read;
use std::path::PathBuf;

/// `wg/tests/vectors`.
pub fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

/// The JSON bytes of vector `name` (a path under tests/vectors without
/// `.json`, e.g. `config` or `accepted/vpndoc_trailing_close`).
pub fn bytes(name: &str) -> Vec<u8> {
    let plain = dir().join(format!("{name}.json"));
    let gz = dir().join(format!("{name}.json.gz"));
    match (plain.exists(), gz.exists()) {
        (true, true) => panic!(
            "vector {name}: both {} and {} exist",
            plain.display(),
            gz.display()
        ),
        (false, true) => gunzip(&std::fs::read(&gz).unwrap())
            .unwrap_or_else(|e| panic!("vector {name}: {}: {e}", gz.display())),
        _ => std::fs::read(&plain)
            .unwrap_or_else(|e| panic!("vector {name}: {}: {e}", plain.display())),
    }
}

/// The case `name` of the deny-side pin `pin` (`accepted/<file>`, named
/// whole so `vectors_manifest.rs` finds it; under `cases` or
/// `not_refused`), with its list's name: the test that replays it reads
/// its inputs and answers from here, so the pin is what is tested (final
/// review C-I1).
pub fn pin_case(pin: &str, name: &str) -> (&'static str, serde_json::Value) {
    assert!(pin.starts_with("accepted/"), "{pin}: not accepted/<file>");
    let v: serde_json::Value = serde_json::from_slice(&bytes(pin)).unwrap();
    for list in ["cases", "not_refused"] {
        let found = v[list]
            .as_array()
            .unwrap_or_else(|| panic!("{pin}: no {list} list"))
            .iter()
            .find(|c| c["name"] == name);
        if let Some(c) = found {
            return (list, c.clone());
        }
    }
    panic!("{pin}: no case {name}");
}

/// One gzip member, strictly: the frame's header (mtime 0, no file name,
/// no comment, no extra field) and nothing after the member.
pub fn gunzip(gz: &[u8]) -> Result<Vec<u8>, String> {
    let mut d = flate2::read::GzDecoder::new(gz);
    let mut out = Vec::new();
    d.read_to_end(&mut out)
        .map_err(|e| format!("gunzip: {e}"))?;
    let h = d.header().ok_or("gunzip: no gzip header")?;
    if h.mtime() != 0 || h.filename().is_some() || h.comment().is_some() || h.extra().is_some() {
        return Err(
            "gunzip: header is not the oracle's (mtime 0, no name, comment or extra)".into(),
        );
    }
    if !d.into_inner().is_empty() {
        return Err("gunzip: bytes after the gzip member".into());
    }
    Ok(out)
}
