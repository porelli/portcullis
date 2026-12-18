//! Shared helpers of the Task 8 file tests: a base64 decoder and a scenario
//! directory that replays the oracle's write / remove / mkdir / under_file
//! steps.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

pub fn b64decode(s: &str) -> Vec<u8> {
    let val = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a' + 26),
            b'0'..=b'9' => u32::from(c - b'0' + 52),
            b'+' => 62,
            b'/' => 63,
            _ => panic!("bad base64"),
        }
    };
    let bytes: Vec<u8> = s.bytes().filter(|&c| c != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut acc = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            acc |= val(c) << (18 - 6 * i);
        }
        for i in 0..chunk.len() * 6 / 8 {
            out.push((acc >> (16 - 8 * i)) as u8);
        }
    }
    out
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A fresh directory holding the scenario's file (`path`).
pub struct Scenario {
    pub dir: String,
    pub path: String,
    name: String,
}

impl Scenario {
    pub fn new(name: &str) -> Scenario {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir: PathBuf = std::env::temp_dir().join(format!("gg-t8-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.to_str().unwrap().to_string();
        Scenario {
            path: format!("{dir}/{name}"),
            dir,
            name: name.to_string(),
        }
    }

    /// Written to a temporary name and renamed over the file (a new inode).
    pub fn write(&self, data: &[u8]) {
        let tmp = format!("{}.tmp", self.path);
        std::fs::write(&tmp, data).unwrap();
        std::fs::rename(&tmp, &self.path).unwrap();
    }

    pub fn remove(&self) {
        std::fs::remove_file(&self.path).unwrap();
    }

    pub fn mkdir(&self) {
        std::fs::create_dir(&self.path).unwrap();
    }

    /// The file's path moves below a regular file (stat: ENOTDIR).
    pub fn under_file(&mut self) {
        std::fs::write(format!("{}/file", self.dir), b"").unwrap();
        self.path = format!("{}/file/{}", self.dir, self.name);
    }

    /// A log line with the directory as `{DIR}`, as the oracle writes it.
    pub fn placeholder(&self, line: &str) -> String {
        line.replace(&self.dir, "{DIR}")
    }
}

impl Drop for Scenario {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
