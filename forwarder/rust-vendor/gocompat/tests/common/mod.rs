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

    /// Panics once, listing the count and the first 20 failures.
    pub fn finish(self, what: &str) {
        assert!(self.total > 0, "{what}: zero vectors checked");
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
