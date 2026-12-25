//! regexp_patterns_match_go: every regexp.MustCompile of enroll's
//! production Go, replayed on Go's own answers (tests/vectors/regexp.json,
//! oracle_url_test.go `generateRegexp`: every byte, generated matches and
//! their hostile mutations — newlines, NUL, invalid UTF-8, U+FFFD, fold
//! lookalikes, class edges, length edges). For each pattern the Rust
//! constant is the Go source verbatim, except filenameUnsafe (one recorded
//! `(?-u:…)` translation, gocompat::regexp); its Go source in the vector
//! must equal the one named here, so a change in the Go pattern fails.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

use enroll::gocompat::regexp::Pattern;
use enroll::{browsercert, certapi, invite, nodes, ssh};

/// (Go variable, its Go source, the Rust constant).
const PATTERNS: &[(&str, &str, &str)] = &[
    (
        "vaultDurationRe",
        browsercert::VAULT_DURATION_RE,
        browsercert::VAULT_DURATION_RE,
    ),
    (
        "filenameUnsafe",
        r"[^a-z0-9._-]+",
        browsercert::FILENAME_UNSAFE_RE,
    ),
    ("serialRe", certapi::SERIAL_RE, certapi::SERIAL_RE),
    ("usernameRe", certapi::USERNAME_RE, certapi::USERNAME_RE),
    (
        "inviteTokenRe",
        invite::INVITE_TOKEN_RE,
        invite::INVITE_TOKEN_RE,
    ),
    (
        "nodeClusterCNRe",
        nodes::NODE_CLUSTER_CN_RE,
        nodes::NODE_CLUSTER_CN_RE,
    ),
    (
        "nodeWorkerCNRe",
        nodes::NODE_WORKER_CN_RE,
        nodes::NODE_WORKER_CN_RE,
    ),
    (
        "sshHostGroupRE",
        ssh::SSH_HOST_GROUP_RE,
        ssh::SSH_HOST_GROUP_RE,
    ),
    (
        "sshPrincipalRE",
        ssh::SSH_PRINCIPAL_RE,
        ssh::SSH_PRINCIPAL_RE,
    ),
    ("sshKeyIDRE", ssh::SSH_KEY_ID_RE, ssh::SSH_KEY_ID_RE),
    ("sshHostIDRE", ssh::SSH_HOST_ID_RE, ssh::SSH_HOST_ID_RE),
    (
        "sshDNSLabelRE",
        ssh::SSH_DNS_LABEL_RE,
        ssh::SSH_DNS_LABEL_RE,
    ),
    (
        "vaultHostnameRe",
        browsercert::VAULT_HOSTNAME_RE,
        browsercert::VAULT_HOSTNAME_RE,
    ),
];

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("bad hex {s:?}: {e}"))
}

fn xb(s: &str) -> Vec<u8> {
    unhex(
        s.strip_prefix('x')
            .unwrap_or_else(|| panic!("bad field {s:?}")),
    )
}

/// "<n>:<hex>,<hex>" (the oracle's hexList).
fn unhex_list(s: &str) -> Vec<Vec<u8>> {
    let (n, rest) = s.split_once(':').unwrap();
    let n: usize = n.parse().unwrap();
    if n == 0 {
        return Vec::new();
    }
    let out: Vec<Vec<u8>> = rest.split(',').map(unhex).collect();
    assert_eq!(out.len(), n, "{s}");
    out
}

#[test]
fn regexp_patterns_match_go() {
    let text = std::fs::read_to_string("tests/vectors/regexp.json").expect("read regexp.json");
    let v: serde_json::Value = serde_json::from_str(&text).expect("parse regexp.json");
    let obj = v.as_object().expect("an object");
    assert_eq!(
        obj.len(),
        PATTERNS.len(),
        "the vector's patterns are not exactly enroll's"
    );
    let mut failures: Vec<String> = Vec::new();
    let mut total = 0usize;
    for (name, go_src, rust_src) in PATTERNS {
        let entry = obj
            .get(*name)
            .unwrap_or_else(|| panic!("no vectors for {name}"));
        assert_eq!(
            entry["go"].as_str().unwrap(),
            *go_src,
            "{name}: Go's pattern changed"
        );
        let p = Pattern::new(rust_src).unwrap();
        let recs = entry["records"].as_array().unwrap();
        assert!(recs.len() > 500, "{name}: {} records", recs.len());
        let (mut matched, mut unmatched) = (0usize, 0usize);
        for r in recs {
            total += 1;
            let r = r.as_str().unwrap();
            let f: Vec<&str> = r.split(' ').collect();
            let s = xb(f[0]);
            let want_match = f[1] == "1";
            if want_match {
                matched += 1;
            } else {
                unmatched += 1;
            }
            if p.is_match(&s) != want_match {
                failures.push(format!("{name} {r}: is_match"));
            }
            let got_sub = p
                .find_submatch(&s)
                .map(|v| v.into_iter().map(<[u8]>::to_vec).collect::<Vec<_>>());
            let want_sub = (f[2] != "-").then(|| unhex_list(f[2]));
            if got_sub != want_sub {
                failures.push(format!("{name} {r}: submatch {got_sub:?}"));
            }
            if *name == "filenameUnsafe" {
                let got = p.replace_all_literal(&s, b"-").unwrap();
                if got != xb(f[3]) {
                    failures.push(format!("{name} {r}: replace {got:?}"));
                }
            }
        }
        // Both sides of every pattern are exercised (the unanchored
        // filenameUnsafe matches nearly everything: its other side is the
        // strings wholly inside the set).
        let floor = if *name == "filenameUnsafe" { 20 } else { 100 };
        assert!(
            matched > floor && unmatched > floor,
            "{name}: {matched} matching, {unmatched} not"
        );
    }
    assert!(
        failures.is_empty(),
        "{} of {total} regexp vectors mismatch; first: {:#?}",
        failures.len(),
        &failures[..failures.len().min(20)]
    );
    println!(
        "regexp: {total} vectors over {} patterns, all match",
        PATTERNS.len()
    );
}
