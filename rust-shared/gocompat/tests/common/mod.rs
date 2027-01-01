//! Shared helpers for the vector tests: load a vector file and collect
//! every mismatch, failing once at the end with the count and the first 20.

#![allow(dead_code, clippy::expect_used, clippy::panic)]

use std::fs;

pub fn load(name: &str) -> Vec<serde_json::Value> {
    let path = format!("tests/vectors/{name}");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

#[derive(Default)]
pub struct Mismatches {
    total: usize,
    failures: Vec<String>,
}

impl Mismatches {
    pub fn add(&mut self, msg: String) {
        self.failures.push(msg);
    }

    pub fn checked(&mut self) {
        self.total = self.total.saturating_add(1);
    }

    /// Panics once, listing the count and the first 20 failures; zero
    /// vectors checked is a failure too (fail closed).
    pub fn finish(self, what: &str) {
        assert!(self.total > 0, "{what}: no vectors checked");
        if self.failures.is_empty() {
            println!("{what}: {} vectors, all match", self.total);
            return;
        }
        let shown: Vec<&String> = self.failures.iter().take(20).collect();
        let list = shown
            .iter()
            .map(|s| format!("  {s}"))
            .collect::<Vec<_>>()
            .join("\n");
        panic!(
            "{what}: {} of {} vectors mismatch; first {}:\n{list}",
            self.failures.len(),
            self.total,
            shown.len()
        );
    }
}

/// Loads a vector file whose top level is a JSON object.
pub fn load_obj(name: &str) -> serde_json::Map<String, serde_json::Value> {
    let path = format!("tests/vectors/{name}");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    match serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {path}: {e}")) {
        serde_json::Value::Object(m) => m,
        _ => panic!("{path}: not a JSON object"),
    }
}

/// Loads a gzipped vector file (`<name>.json.gz`, ruling D21) whose top
/// level is a JSON object, read through flate2's GzDecoder.
pub fn load_obj_gz(name: &str) -> serde_json::Map<String, serde_json::Value> {
    let path = format!("tests/vectors/{name}");
    let raw = fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let text = gunzip_one_member(&raw, &path);
    match serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {path}: {e}")) {
        serde_json::Value::Object(m) => m,
        _ => panic!("{path}: not a JSON object"),
    }
}

/// Exactly one gzip member, read to its end, and nothing after it: no
/// trailing bytes, no second member (fail closed: the frame writes one).
pub fn gunzip_one_member(raw: &[u8], path: &str) -> String {
    use std::io::Read;
    let mut text = String::new();
    let mut dec = flate2::bufread::GzDecoder::new(raw);
    dec.read_to_string(&mut text)
        .unwrap_or_else(|e| panic!("gunzip {path}: {e}"));
    let rest = dec.into_inner();
    assert!(
        rest.is_empty(),
        "gunzip {path}: {} bytes after the gzip member",
        rest.len()
    );
    text
}

/// The one-line records of `key` (a non-empty list of strings).
pub fn records<'a>(obj: &'a serde_json::Map<String, serde_json::Value>, key: &str) -> Vec<&'a str> {
    let list = obj
        .get(key)
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("no list {key:?}"));
    assert!(!list.is_empty(), "list {key:?} is empty");
    list.iter()
        .map(|v| {
            v.as_str()
                .unwrap_or_else(|| panic!("{key:?}: a record is not a string"))
        })
        .collect()
}

/// Hex to bytes.
pub fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("bad hex {s:?}: {e}"))
}

/// "<n>:<hex>,<hex>" (oracle_gocompat_test.go hexList) to byte strings.
pub fn unhex_list(s: &str) -> Vec<Vec<u8>> {
    let (n, rest) = s
        .split_once(':')
        .unwrap_or_else(|| panic!("bad list {s:?}"));
    let n: usize = n
        .parse()
        .unwrap_or_else(|e| panic!("bad list count {s:?}: {e}"));
    if n == 0 {
        assert!(rest.is_empty(), "bad empty list {s:?}");
        return Vec::new();
    }
    let out: Vec<Vec<u8>> = rest.split(',').map(unhex).collect();
    assert_eq!(out.len(), n, "list count {s:?}");
    out
}
