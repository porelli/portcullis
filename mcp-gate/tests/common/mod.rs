//! Shared helpers for mcp-gate's vector tests: load a vector (gzipped
//! ones through [`load_obj_gz`], ruling D21), the generators' input
//! segments, and collect every mismatch, failing once at the end.

#![allow(dead_code, clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

pub mod gob_shapes;

pub fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

/// Loads a vector file whose top level is a JSON object.
pub fn load_obj(name: &str) -> Map<String, Value> {
    let path = vectors().join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    match serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display())) {
        Value::Object(m) => m,
        _ => panic!("{}: not a JSON object", path.display()),
    }
}

/// Loads a gzipped vector file (`<name>.json.gz`, ruling D21) whose top
/// level is a JSON object: exactly one gzip member and nothing after it.
pub fn load_obj_gz(name: &str) -> Map<String, Value> {
    let path = vectors().join(name);
    let raw = fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut text = String::new();
    let mut dec = flate2::bufread::GzDecoder::new(raw.as_slice());
    dec.read_to_string(&mut text)
        .unwrap_or_else(|e| panic!("gunzip {}: {e}", path.display()));
    let rest = dec.into_inner();
    assert!(
        rest.is_empty(),
        "gunzip {}: {} bytes after the gzip member",
        path.display(),
        rest.len()
    );
    match serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display())) {
        Value::Object(m) => m,
        _ => panic!("{}: not a JSON object", path.display()),
    }
}

/// The generators' segments (`ageSegs`): text or hex, repeated `count`
/// times.
pub fn input(segs: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    for s in segs.as_array().expect("segments") {
        let one = match (s.get("text"), s.get("hex")) {
            (Some(t), None) => t.as_str().expect("text").as_bytes().to_vec(),
            (None, Some(h)) => hex::decode(h.as_str().expect("hex")).expect("hex"),
            // {} = an empty text (the generator's omitempty): an empty file.
            (None, None)
                if s.as_object()
                    .is_some_and(|o| o.keys().all(|k| k == "count")) =>
            {
                Vec::new()
            }
            _ => panic!("bad segment {s}"),
        };
        let n = s.get("count").and_then(Value::as_u64).unwrap_or(1).max(1);
        for _ in 0..n {
            out.extend_from_slice(&one);
        }
    }
    out
}

pub fn str_list(v: &Value) -> Vec<String> {
    match v {
        Value::Null => Vec::new(),
        Value::Array(a) => a
            .iter()
            .map(|s| s.as_str().expect("a string").to_string())
            .collect(),
        _ => panic!("not a list: {v}"),
    }
}

/// A fresh directory under the target's test tmp dir, removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Scratch {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("{name}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("scratch dir");
        Scratch(d)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Write `b` to `dir/name` atomically (a temp file renamed), as the Hub.
pub fn write_file(dir: &Path, name: &str, b: &[u8]) {
    let tmp = dir.join(format!(".{name}.tmp"));
    fs::write(&tmp, b).expect("write");
    fs::rename(&tmp, dir.join(name)).expect("rename");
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
        self.total += 1;
    }

    /// Panics once, listing the count and the first 20 failures; zero
    /// vectors checked is a failure too (fail closed).
    pub fn finish(self, what: &str) {
        assert!(self.total > 0, "{what}: no vectors checked");
        if self.failures.is_empty() {
            println!("{what}: {} vectors, all match", self.total);
            return;
        }
        let list = self
            .failures
            .iter()
            .take(20)
            .map(|s| format!("  {s}"))
            .collect::<Vec<_>>()
            .join("\n");
        panic!(
            "{what}: {} of {} vectors mismatch; first 20:\n{list}",
            self.failures.len(),
            self.total
        );
    }
}
