//! The agent parse's peak memory on the largest bodies an agent can send
//! (4 MiB), measured: the family / series / label caps stop the parse
//! while it reads, so no body grows past a bound tied to the caps (Go
//! parses the whole body first and checks its caps after).
//!
//! The crate forbids `unsafe`, so there is no counting global allocator:
//! the measure is the process's peak resident set (`VmHWM`), reset before
//! each parse through `/proc/self/clear_refs`. Linux only (the Linux
//! suite); elsewhere the test says so and passes. A dedicated test binary
//! with one test, so no other test allocates meanwhile.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

use wg::goport::expfmt;
use wg::link::agent::{self, gather::parse_agent};

/// `VmHWM` in bytes after resetting it to the current resident set.
fn reset_peak() -> Option<u64> {
    std::fs::write("/proc/self/clear_refs", b"5").ok()?;
    peak()
}

fn peak() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kb: u64 = line
        .trim_start_matches("VmHWM:")
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()?;
    Some(kb * 1024)
}

/// Repeats `line(i)` while the body stays within the agent cap.
fn fill(prefix: &str, line: impl Fn(usize) -> String) -> Vec<u8> {
    let mut b = prefix.as_bytes().to_vec();
    let mut i = 0;
    loop {
        let l = line(i);
        if b.len() + l.len() > agent::MAX_AGENT_BODY {
            return b;
        }
        b.extend_from_slice(l.as_bytes());
        i += 1;
    }
}

/// The largest growth of the peak a capped parse may cause. Measured on
/// the Linux suite (debug, 2026-12-24): series 4.1 MiB, labelled series
/// 9.7, families 0.6, empty families 32.3 (~230k TYPE-only families,
/// kept as Go keeps them for its second-TYPE / HELP errors, then
/// dropped), summary reuse 6.0, long value 15.8, many labels ~0; the
/// uncapped series parse 336 MiB. It is the governor's parse charge
/// (`gather::AGENT_PARSE_BOUND`, final review B-I1): a parse past it would
/// use memory the scrape's charge doesn't cover.
const BOUND: u64 = agent::gather::AGENT_PARSE_BOUND as u64;

/// `series` lines of `labels` short label pairs each (two-letter names,
/// the values `v`; the first value tells the series apart).
fn dense(series: usize, labels: usize, v: &str) -> Vec<u8> {
    let name = |i: usize| {
        let a = b"abcdefghijklmnopqrstuvwxyz";
        format!("{}{}", a[i / 26] as char, a[i % 26] as char)
    };
    let mut b = String::new();
    for s in 0..series {
        let mut ls = vec![format!("{}=\"{s}\"", name(0))];
        ls.extend((1..labels).map(|i| format!("{}=\"{v}\"", name(i))));
        b.push_str(&format!("a{{{}}} 1\n", ls.join(",")));
    }
    b.into_bytes()
}

/// The densest bodies (final review 2 A-M1): what a successful parse
/// keeps is largest with the series cap and many labels per series
/// together. 19 000 × 30 and 4 700 × 128 fit a 4 MiB body but pass
/// `MAX_AGENT_LABEL_PAIRS` (they would keep ~50-70 MiB): refused, the
/// peak measured up to the refusal; the densest bodies within every cap
/// parse, their families within the bound as `families_bytes` counts
/// them. (name, body, parses)
fn dense_cases() -> Vec<(&'static str, Vec<u8>, bool)> {
    let pairs = agent::MAX_AGENT_LABEL_PAIRS;
    vec![
        ("19000 series x 30 labels", dense(19_000, 30, "v"), false),
        ("4700 series x 128 labels", dense(4_700, 128, ""), false),
        ("densest x 30 labels", dense(pairs / 30, 30, "v"), true),
        ("densest x 128 labels", dense(pairs / 128, 128, "v"), true),
        (
            "series cap x 6 labels",
            dense(
                agent::MAX_AGENT_METRICS,
                pairs / agent::MAX_AGENT_METRICS,
                "v",
            ),
            true,
        ),
    ]
}

/// The dense cases' outcomes and `families_bytes` (every platform).
fn check_dense() {
    for (name, body, ok) in dense_cases() {
        assert!(
            body.len() <= agent::MAX_AGENT_BODY,
            "{name}: {}",
            body.len()
        );
        match parse_agent(&body) {
            Ok(fams) => {
                assert!(ok, "{name}: parsed past the pair cap");
                let n = agent::gather::families_bytes(&fams);
                eprintln!("{name}: families_bytes {} KiB", n >> 10);
                assert!(
                    (n as u64) < BOUND,
                    "{name}: the families keep {n} bytes (bound {BOUND})"
                );
            }
            Err(e) => {
                assert!(!ok, "{name}: {e}");
                assert_eq!(e, expfmt::TOO_MANY_LABEL_PAIRS, "{name}");
            }
        }
    }
}

#[test]
fn capped_parse_peak_memory() {
    check_dense();
    if !std::path::Path::new("/proc/self/clear_refs").exists() {
        eprintln!("SKIP: no /proc/self/clear_refs (not Linux): peak memory not measured");
        return;
    }
    let long = "v".repeat(agent::MAX_AGENT_BODY - 64);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        // One-series lines: refused at series 20001.
        ("series", fill("", |_| "a 1\n".to_string())),
        (
            "labelled series",
            fill("", |i| format!("a{{i=\"{i}\"}} 1\n")),
        ),
        // Distinct families: refused at family 2001.
        ("families", fill("", |i| format!("a{i} 1\n"))),
        // TYPE lines without a series: Go drops them at the end, so they
        // aren't counted; what they hold is the names they declare.
        (
            "empty families",
            fill("", |i| format!("# TYPE a{i} gauge\n")),
        ),
        // Summary lines that reuse one series: one series.
        (
            "summary reuse",
            fill("# TYPE q summary\n", |_| {
                "q{k=\"1\",quantile=\"0.5\"} 1\n".to_string()
            }),
        ),
        // One label value as long as the body.
        ("long value", format!("a{{l=\"{long}\"}} 1\n").into_bytes()),
        // Many labels on one series: refused at label 129.
        ("many labels", fill("a{", |i| format!("l{i}=\"\","))),
    ];
    let mut cases = cases;
    cases.extend(dense_cases().into_iter().map(|(n, b, _)| (n, b)));
    let mut report = Vec::new();
    let mut worst = 0;
    for (name, body) in &cases {
        assert!(body.len() <= agent::MAX_AGENT_BODY);
        let base = reset_peak().expect("VmHWM reset");
        let out = parse_agent(body);
        let grew = peak().unwrap().saturating_sub(base);
        drop(out);
        report.push(format!("{name}: {} KiB", grew >> 10));
        worst = worst.max(grew);
        assert!(
            grew < BOUND,
            "{name}: peak grew {grew} bytes (bound {BOUND})"
        );
    }
    // For scale (not asserted): the uncapped parse of the series body.
    let base = reset_peak().unwrap();
    let out = expfmt::parse_text(&cases[0].1);
    let grew = peak().unwrap().saturating_sub(base);
    drop(out);
    report.push(format!("uncapped series: {} KiB", grew >> 10));
    eprintln!("peak growth per body: {}", report.join(", "));
    eprintln!("worst capped: {} KiB", worst >> 10);
}
