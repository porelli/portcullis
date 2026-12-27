//! The fuzz harness (fuzz/src/harness.rs) on stable (design "Fuzz
//! targets"): every seed of `fuzz/seeds/<target>/` and every crash input
//! kept in `fuzz/regressions/<target>/` goes through its target's function
//! on each `cargo test`, so a fixed crash stays fixed without nightly or
//! cargo-fuzz. A crash input goes to `fuzz/regressions/<target>/` together
//! with its fix; the seeds are only ever what `fuzz/make_seeds.py` writes
//! (never grown in place: libFuzzer's corpus lives in CI's scratch).
//!
//! Deep inputs (a 16 KiB fuzz input can nest about 8000 levels) are the
//! release profile's (carry 1: a debug build overflows a 2 MiB stack at
//! about 400 nested tool_result levels): every target runs on a thread of
//! `cli::THREAD_STACK_SIZE`, and CI's mcp-gate-fuzz job replays the
//! produced corpus with `--release` and debug assertions
//! (.github/ci/mcp-gate-fuzz-diff.sh).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

#[path = "../fuzz/src/harness.rs"]
mod harness;

use std::path::{Path, PathBuf};
use std::process::Command;

fn fuzz_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz")
}

fn inputs(kind: &str, target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = fuzz_dir().join(kind).join(target);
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

/// `cargo fuzz list` (fuzz/Cargo.toml's `[[bin]]` names) = `harness::TARGETS`
/// = the spec's targets, each at `fuzz_targets/<name>.rs` calling its harness
/// function, and every seed / regression directory is a target's: a target
/// missing from TARGETS would never be replayed here, one missing from
/// Cargo.toml never fuzzed.
#[test]
fn fuzz_bins_equal_targets() {
    let fuzz = fuzz_dir();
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
    // The spec's list (design "Fuzz targets"): 19 items, item 18 two
    // targets.
    let mut spec = SPEC_TARGETS.to_vec();
    spec.sort_unstable();
    assert_eq!(want, spec, "harness::TARGETS vs the spec's targets");
    for d in harness::DIFF {
        assert!(want.contains(d), "differential target {d} is no target");
    }
    for (n, path) in &bins {
        assert_eq!(path, &format!("fuzz_targets/{n}.rs"), "{n}'s path");
        let src = std::fs::read_to_string(fuzz.join(path)).unwrap();
        assert!(
            src.contains(&format!("mcp_gate_fuzz::harness::{n}(")),
            "{path} doesn't call harness::{n}"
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

/// The design's targets; the ⇄ ones are `harness::DIFF`.
const SPEC_TARGETS: [&str; 20] = [
    "jws_compact",
    "jwt_claims",
    "jwks_set",
    "gate_file",
    "creds_file",
    "age_armor_decrypt",
    "age_identity_file",
    "user_attributes",
    "signin_rule",
    "canon_arguments",
    "jsonrpc_decode",
    "gob_cursor",
    "policy_match",
    "normalize_host_target",
    "sse_client_parse",
    "upstream_messages",
    "hubapi_answers",
    "logport_query",
    "access_log_read",
    "http_request",
];

/// The spec's ⇄ targets (the Go differential, .github/ci/mcp-gate-fuzz-diff.sh).
#[test]
fn diff_targets_are_the_specs() {
    let mut got = harness::DIFF.to_vec();
    got.sort_unstable();
    let mut want = vec![
        "jws_compact",
        "jwt_claims",
        "jwks_set",
        "gate_file",
        "creds_file",
        "age_armor_decrypt",
        "age_identity_file",
        "user_attributes",
        "signin_rule",
        "canon_arguments",
        "jsonrpc_decode",
        "gob_cursor",
        "policy_match",
        "normalize_host_target",
        "hubapi_answers",
        "logport_query",
    ];
    want.sort_unstable();
    assert_eq!(got, want);
}

#[test]
fn every_target_has_seeds() {
    for (target, _) in harness::TARGETS {
        let n = inputs("seeds", target).len();
        assert!(n >= 5, "fuzz/seeds/{target}/ has {n} files");
    }
}

/// `rust-hardening.sh seeds mcp-gate`: fuzz/seeds/ is exactly what
/// fuzz/make_seeds.py writes (never grown in place).
#[test]
fn seeds_are_make_seeds_output() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = crate_dir.join("../.github/ci/rust-hardening.sh");
    let out = Command::new("bash")
        .arg(&script)
        .arg("seeds")
        .arg(crate_dir)
        .output()
        .expect("bash");
    assert!(
        out.status.success(),
        "rust-hardening.sh seeds mcp-gate failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Every seed and every kept crash input through its target: no panic, no
/// overflow, no panic inside a task the target started.
#[test]
fn regressions_replay() {
    // The targets' fixture files ($TMPDIR/mcp-gate-fuzz-<pid>) go at the end.
    let _cleanup = harness::ScratchCleanup;
    let mut n = 0usize;
    for (target, run) in harness::TARGETS {
        for kind in ["seeds", "regressions"] {
            for (name, data) in inputs(kind, target) {
                n += 1;
                if std::panic::catch_unwind(|| run(&data)).is_err() {
                    // The file's name only: an input can hold fixture
                    // tokens or keys (never printed).
                    panic!("{name} fails its target {target}");
                }
            }
        }
    }
    assert!(n >= 5 * harness::TARGETS.len(), "{n} inputs replayed");
}
