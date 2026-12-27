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
    clippy::string_slice,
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

/// The README rows that pin no class: the harness's and the replay's pin
/// sets (their pins name the classes).
const PIN_SETS: [&str; 2] = ["harness.json", "replay.json"];

/// The bold class names (`- **\`name\`**`) of PORTING.md's "Deny-side
/// classes" section.
fn porting_classes() -> Vec<String> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("PORTING.md");
    let text = std::fs::read_to_string(&p).unwrap();
    let start = text
        .find("\n## Deny-side classes\n")
        .expect("PORTING.md: no Deny-side classes section");
    let rest = &text[start + 1..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3);
    rest[..end]
        .lines()
        .filter_map(|l| l.strip_prefix("- **`"))
        .filter_map(|l| l.split_once("`**").map(|(c, _)| c.to_string()))
        .collect()
}

/// The README table's rows: (file, class), the class None for a row
/// whose Class cell names none (doesn't start with a backticked name
/// and a colon).
fn readme_rows() -> Vec<(String, Option<String>)> {
    let p = vector_files::dir().join("accepted/README.md");
    let text = std::fs::read_to_string(&p).unwrap();
    text.lines()
        .filter(|l| l.starts_with("| `"))
        .map(|l| {
            let cells: Vec<&str> = l.split(" | ").collect();
            let file = cells[0].trim_start_matches("| ").trim_matches('`');
            let class = cells.get(1).and_then(|c| {
                let c = c.strip_prefix('`')?;
                let (name, after) = c.split_once('`')?;
                after.starts_with(':').then(|| name.to_string())
            });
            (file.to_string(), class)
        })
        .collect()
}

/// Final review C-I1: every bold class of PORTING.md's "Deny-side
/// classes" has exactly one README row and a pin file under accepted/;
/// every README row names a class of that section (but the two pin sets)
/// and a file that exists; every accepted/*.json has a row; a pin's
/// `class` is its row's; it has a case, and every case of `cases` and
/// `not_refused` names its `test`, a function of a file that names the
/// pin as the literal `"accepted/<stem>"` (final review 2 A-M3).
#[test]
fn deny_side_classes_pinned() {
    let classes = porting_classes();
    assert!(classes.len() >= 29, "{classes:?}");
    let rows = readme_rows();
    let dir = vector_files::dir().join("accepted");
    let mut bad = Vec::new();
    for c in &classes {
        let n = rows.iter().filter(|(_, k)| k.as_deref() == Some(c)).count();
        if n != 1 {
            bad.push(format!("class {c}: {n} README rows (want 1)"));
        }
    }
    for (file, class) in &rows {
        if !dir.join(file).is_file() {
            bad.push(format!("README row {file}: no such file under accepted/"));
        }
        match class {
            Some(c) if !classes.contains(c) => bad.push(format!(
                "README row {file}: class {c} isn't bold in PORTING.md's Deny-side classes"
            )),
            None if !PIN_SETS.contains(&file.as_str()) => {
                bad.push(format!("README row {file}: no class"))
            }
            _ => {}
        }
        let Some(c) = class else { continue };
        let Ok(raw) = std::fs::read(dir.join(file)) else {
            continue;
        };
        let pin: Value = serde_json::from_slice(&raw).unwrap();
        if pin["class"].as_str() != Some(c.as_str()) {
            bad.push(format!(
                "{file}: class {} but its row says {c}",
                pin["class"]
            ));
        }
        let stem = file.strip_suffix(".json").unwrap_or(file);
        // The literal a test names the pin by (final review 2 A-M3: a
        // bare stem would match a comment).
        let lit = format!("\"accepted/{stem}\"");
        let mut n = 0;
        for list in ["cases", "not_refused"] {
            for (i, case) in pin[list].as_array().into_iter().flatten().enumerate() {
                n += 1;
                let Some(t) = case["test"].as_str() else {
                    bad.push(format!("{file}: {list}[{i}] names no test"));
                    continue;
                };
                let Some((path, func)) = t.split_once("::") else {
                    bad.push(format!("{file}: test {t} isn't <file>::<fn>"));
                    continue;
                };
                let src = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
                    .unwrap_or_default();
                if !src.contains(&format!("fn {func}(")) || !src.contains(&lit) {
                    bad.push(format!(
                        "{file}: {t} doesn't exist or its file doesn't name {lit}"
                    ));
                }
            }
        }
        if n == 0 {
            bad.push(format!("{file}: no case in cases / not_refused"));
        }
    }
    for (rel, _) in files(&dir) {
        if rel.ends_with(".json") && !rows.iter().any(|(f, _)| *f == rel) {
            bad.push(format!("accepted/{rel}: no README row"));
        }
    }
    assert!(
        bad.is_empty(),
        "deny_side_classes_pinned:\n  {}",
        bad.join("\n  ")
    );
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
