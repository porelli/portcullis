//! The fuzz harness (fuzz/src/harness.rs) on stable: every seed of
//! `fuzz/seeds/<target>/` and every crash input kept in
//! `fuzz/regressions/<target>/` goes through its target's function on each
//! `cargo test`, so a fixed crash stays fixed without nightly or
//! cargo-fuzz (wg/PORTING.md "Fuzzing").

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

#[path = "../fuzz/src/harness.rs"]
mod harness;

#[path = "support/dns_hickory.rs"]
mod dns_hickory;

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
        .filter(|p| p.is_file() && p.file_name().is_some_and(|n| n != ".gitkeep"))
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

/// The seeds together reach every deep path the harness counts: a corpus
/// that stopped at the first checks (a format change, a bad checksum, a
/// MAC that no longer verifies) would still pass every invariant.
#[test]
fn seeds_reach_every_path() {
    let _ = harness::reached();
    for (target, run) in harness::TARGETS {
        for (_, data) in inputs("seeds", target) {
            run(&data);
        }
    }
    let got = harness::reached();
    let harness::Reached {
        fragments_fed,
        udp_read,
        accepted,
        dialled,
        abort_rsts,
        responses,
        cookies,
        delivered,
        sent_data,
        dns_repacked,
        dns_truncated,
        resolver_refused,
        resolver_served,
        resolver_rewritten,
        agent_read,
        agent_merged,
        edge_headers,
        edge_admitted,
        edge_swap_refused,
        link_requests,
        link_rejected,
        link_spliced,
        link_preambles,
        people_redirects,
        people_no_host,
        people_refused,
    } = got;
    for (what, n) in [
        ("fragments_fed", fragments_fed),
        ("udp_read", udp_read),
        ("accepted", accepted),
        ("dialled", dialled),
        ("abort_rsts", abort_rsts),
        ("responses", responses),
        ("cookies", cookies),
        ("delivered", delivered),
        ("sent_data", sent_data),
        ("dns_repacked", dns_repacked),
        ("dns_truncated", dns_truncated),
        ("resolver_refused", resolver_refused),
        ("resolver_served", resolver_served),
        ("resolver_rewritten", resolver_rewritten),
        ("agent_read", agent_read),
        ("agent_merged", agent_merged),
        ("edge_headers", edge_headers),
        ("edge_admitted", edge_admitted),
        ("edge_swap_refused", edge_swap_refused),
        ("link_requests", link_requests),
        ("link_rejected", link_rejected),
        ("link_spliced", link_spliced),
        ("link_preambles", link_preambles),
        ("people_redirects", people_redirects),
        ("people_no_host", people_no_host),
        ("people_refused", people_refused),
    ] {
        assert!(n > 0, "no seed reaches {what}: {got:?}");
    }
}

/// hickory-proto parses every message `dns_codec` emits from a seed or a
/// regression (packed and truncated), except the reasons
/// `support/dns_hickory.rs` lists. Here, not in the harness: the fuzz
/// crate's lock has no hickory.
#[test]
fn dns_codec_outputs_parse_with_hickory() {
    let mut checked = 0usize;
    for kind in ["seeds", "regressions"] {
        for (name, data) in inputs(kind, "dns_codec") {
            for (m, out) in harness::dns_codec_outputs(&data) {
                if let Err(e) = dns_hickory::check(&m, &out) {
                    panic!("{name}: {e}");
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 0, "no dns_codec seed packs a message");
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
            src.contains("wg_fuzz::harness::"),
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
