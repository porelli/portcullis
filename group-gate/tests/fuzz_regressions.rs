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

/// `cargo fuzz list` (fuzz/Cargo.toml's `[[bin]]` names) = `harness::TARGETS`,
/// each at `fuzz_targets/<name>.rs`, and every seed / regression directory
/// is a target's: a target missing from TARGETS would never be replayed
/// here, one missing from Cargo.toml never fuzzed.
#[test]
fn fuzz_bins_are_the_harness_targets() {
    let fuzz = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    let manifest = std::fs::read_to_string(fuzz.join("Cargo.toml")).unwrap();
    let mut bins: Vec<(String, String)> = Vec::new();
    let mut in_bin = false;
    let mut name = None;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
            name = None;
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim().trim_matches('"').to_string();
        match (in_bin, k.trim()) {
            (true, "name") => name = Some(v),
            (true, "path") => bins.push((name.take().expect("[[bin]] name before path"), v)),
            _ => {}
        }
    }
    let mut want: Vec<&str> = harness::TARGETS.iter().map(|(n, _)| *n).collect();
    let mut got: Vec<&str> = bins.iter().map(|(n, _)| n.as_str()).collect();
    want.sort_unstable();
    got.sort_unstable();
    assert_eq!(
        got, want,
        "fuzz/Cargo.toml [[bin]] names vs harness::TARGETS"
    );
    for (n, path) in &bins {
        assert_eq!(path, &format!("fuzz_targets/{n}.rs"), "{n}'s path");
        let src = std::fs::read_to_string(fuzz.join(path)).unwrap();
        assert!(
            src.contains("group_gate_fuzz::harness::"),
            "{path} doesn't call the harness"
        );
    }
    for kind in ["seeds", "regressions"] {
        let Ok(rd) = std::fs::read_dir(fuzz.join(kind)) else {
            continue;
        };
        for e in rd {
            let d = e.unwrap().file_name().into_string().unwrap();
            assert!(want.contains(&d.as_str()), "fuzz/{kind}/{d} is no target's");
        }
    }
}
