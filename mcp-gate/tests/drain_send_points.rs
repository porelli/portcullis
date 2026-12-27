#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]
//! Task 19 fix round 2 (I-B): a source guard for the single send
//! invariant (src/drain.rs `at`). Every upstream round trip of the gate is
//! one of the reviewed `RoundTrip` impls below, and each send point still
//! calls the invariant. A new transport, or a send point that stops
//! deciding, fails here until it is reviewed; tests/shutdown.rs holds the
//! behaviour (each of its mutations shown failing in the fix round's
//! report).

use std::path::{Path, PathBuf};

/// The reviewed `impl RoundTrip for` sites: (file, type).
const ROUND_TRIPS: &[(&str, &str)] = &[
    // The send point of the companions' requests (Commit).
    ("src/drain.rs", "DrainRt"),
    // The send point of the people requests to the Hub (Commit).
    ("src/portcullis.rs", "PeopleRt"),
    // Begin, before the identity (so before any mint), over DrainRt.
    ("src/bridge/identity.rs", "IdentityTransport"),
    // The HTTP client itself: only ever below one of the above.
    ("src/mcpsdk/streamable_client.rs", "goclient::Client"),
];

/// Each send point's call of the invariant (whitespace removed).
const SEND_POINTS: &[(&str, &str)] = &[
    ("src/drain.rs", "matchat_send(Some(&drain),req.method){"),
    (
        "src/portcullis.rs",
        "matchcrate::drain::at_send(drain.as_deref(),out.method){",
    ),
    (
        "src/bridge/identity.rs",
        "self.gate.begin_rt(req.method).await?;",
    ),
    ("src/bridge/identity.rs", "matchself.begin(){"),
    (
        "src/confirm.rs",
        "crate::drain::at_send(None,\"POST\")!=crate::drain::At::Send",
    ),
    ("src/server.rs", "d.claim(r2.ctx.clone()).send()"),
    ("src/server.rs", "d.stream(req.ctx.clone());"),
    (
        "src/bridge/serve.rs",
        "base=Arc::new(crate::drain::DrainRt{",
    ),
    ("src/bridge/serve.rs", ".with_drain(cfg.drain.clone())"),
];

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn squeeze(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn every_round_trip_is_reviewed() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rs_files(&root.join("src"), &mut files);
    let mut found = Vec::new();
    for f in files {
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let src = squeeze(&std::fs::read_to_string(&f).unwrap());
        for (i, _) in src.match_indices("RoundTripfor") {
            let rest = src.get(i + "RoundTripfor".len()..).unwrap();
            let ty: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':')
                .collect();
            found.push((rel.clone(), ty));
        }
    }
    found.sort();
    let mut want: Vec<(String, String)> = ROUND_TRIPS
        .iter()
        .map(|(f, t)| ((*f).to_string(), (*t).to_string()))
        .collect();
    want.sort();
    assert_eq!(
        found, want,
        "a RoundTrip impl outside the reviewed send points (C2: decide it with drain::at)"
    );
}

#[test]
fn every_send_point_decides() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for (f, needle) in SEND_POINTS {
        let src = squeeze(&std::fs::read_to_string(root.join(f)).unwrap());
        assert_eq!(
            src.matches(needle).count(),
            1,
            "{f}: the send point `{needle}` is gone or doubled"
        );
    }
}
