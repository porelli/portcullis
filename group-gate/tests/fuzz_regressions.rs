//! The fuzz harness (fuzz/src/harness.rs) on stable: every seed of
//! `fuzz/seeds/<target>/` and every crash input kept in
//! `fuzz/regressions/<target>/` goes through its target's function on each
//! `cargo test`, so a fixed crash stays fixed without nightly or
//! cargo-fuzz (group-gate/SECURITY.md "Fuzzing").

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../fuzz/src/harness.rs"]
mod harness;

use std::path::Path;

fn inputs(kind: &str, target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join(target);
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out: Vec<(String, Vec<u8>)> = rd
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| (p.display().to_string(), std::fs::read(&p).unwrap()))
        .collect();
    out.sort();
    out
}

#[test]
fn every_target_has_seeds() {
    for (target, _) in harness::TARGETS {
        let n = inputs("seeds", target).len();
        assert!(n >= 5, "fuzz/seeds/{target}/ has {n} files");
    }
}

#[test]
fn seeds_and_regressions_pass() {
    for (target, run) in harness::TARGETS {
        for kind in ["seeds", "regressions"] {
            for (name, data) in inputs(kind, target) {
                if std::panic::catch_unwind(|| run(&data)).is_err() {
                    panic!("{name} fails its target {target}");
                }
            }
        }
    }
}

/// The decide target's policy must load: a refused one would deny every
/// request and leave the gate's real paths unfuzzed.
#[test]
fn decide_policy_is_valid() {
    let start = harness::POLICY.find('{').unwrap();
    let doc = group_gate::pyjson::py_json_load_bytes(&harness::POLICY.as_bytes()[start..]).unwrap();
    group_gate::policy::validate_policy_doc(&doc, harness::DOMAIN).unwrap();
}
