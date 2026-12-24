//! Spec D21: the vectors stay under the size budget, and compressing one
//! never changed it.
//!
//! `vectors_manifest`: every `tests/vectors/**/<name>.json.gz` has an entry
//! in `tests/vectors/MANIFEST.json` giving the sha256 and byte length of the
//! plain file it replaced (taken from the committed bytes before
//! compression), and decompresses (one strict gzip member, the oracle's
//! header) to exactly those bytes. An entry without its file, a `.gz`
//! without an entry, a `<name>.json` beside its `<name>.json.gz`, a `.gz`
//! under `accepted/` (hand-reviewed pins stay plain) and a plain vector over
//! 1 MiB (it must be gzipped) all fail.
//!
//! `vectors_budget`: `tests/vectors`, recursively, holds at most 25 MiB.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

#[path = "support/vectors.rs"]
mod vector_files;

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// D21: at most 25 MiB of vectors per crate.
const BUDGET: u64 = 25 * 1024 * 1024;

/// Controller ruling: every vector file over 1 MiB is gzipped.
const GZIP_OVER: u64 = 1024 * 1024;

/// Every file under `dir`, as (path relative to `dir` with `/`, size).
fn files(dir: &Path) -> Vec<(String, u64)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, u64)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            let ft = e.file_type().unwrap();
            if ft.is_dir() {
                walk(root, &p, out);
            } else {
                assert!(ft.is_file(), "{}: not a regular file", p.display());
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .replace('\\', "/");
                out.push((rel, e.metadata().unwrap().len()));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn vectors_manifest() {
    let dir = vector_files::dir();
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(dir.join("MANIFEST.json")).expect("tests/vectors/MANIFEST.json"),
    )
    .unwrap();
    let entries = manifest["files"]
        .as_object()
        .expect("MANIFEST.json: no \"files\" object");
    assert!(!entries.is_empty(), "MANIFEST.json: no entry");
    let all = files(&dir);
    let names: BTreeMap<&str, u64> = all.iter().map(|(n, s)| (n.as_str(), *s)).collect();
    let mut bad = Vec::new();

    for (rel, size) in &all {
        if let Some(base) = rel.strip_suffix(".json.gz") {
            if !entries.contains_key(rel.as_str()) {
                bad.push(format!("{rel}: no MANIFEST.json entry"));
            }
            if names.contains_key(format!("{base}.json").as_str()) {
                bad.push(format!("{rel}: {base}.json exists beside it"));
            }
            if rel.starts_with("accepted/") {
                bad.push(format!("{rel}: accepted/ pins stay plain JSON"));
            }
        } else if rel.ends_with(".gz") {
            bad.push(format!("{rel}: a .gz that isn't <name>.json.gz"));
        } else if rel.ends_with(".json")
            && rel != "MANIFEST.json"
            && !rel.starts_with("accepted/")
            && *size > GZIP_OVER
        {
            bad.push(format!("{rel}: {size} bytes, over 1 MiB and not gzipped"));
        }
    }

    for (rel, want) in entries {
        if !rel.ends_with(".json.gz") {
            bad.push(format!("MANIFEST.json: {rel}: not a <name>.json.gz"));
            continue;
        }
        let Ok(gz) = std::fs::read(dir.join(rel)) else {
            bad.push(format!("MANIFEST.json: {rel}: no such file"));
            continue;
        };
        let raw = match vector_files::gunzip(&gz) {
            Ok(raw) => raw,
            Err(e) => {
                bad.push(format!("{rel}: {e}"));
                continue;
            }
        };
        let (sha, len) = (hex(&Sha256::digest(&raw)), raw.len() as u64);
        if Some(sha.as_str()) != want["sha256"].as_str() || Some(len) != want["length"].as_u64() {
            bad.push(format!(
                "{rel}: decompresses to sha256 {sha}, {len} bytes; MANIFEST.json says {}, {}",
                want["sha256"], want["length"]
            ));
        }
        // The loader sees the same bytes.
        let name = rel.strip_suffix(".json.gz").unwrap();
        if vector_files::bytes(name) != raw {
            bad.push(format!("{rel}: the loader reads other bytes"));
        }
    }
    assert!(bad.is_empty(), "vectors_manifest:\n  {}", bad.join("\n  "));
}

#[test]
fn vectors_budget() {
    let all = files(&vector_files::dir());
    let total: u64 = all.iter().map(|(_, s)| s).sum();
    println!(
        "tests/vectors: {} files, {total} bytes (budget {BUDGET})",
        all.len()
    );
    assert!(
        total <= BUDGET,
        "tests/vectors holds {total} bytes, over D21's {BUDGET} (25 MiB)"
    );
}
