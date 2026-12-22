//! The vendored parser stays in lockstep with one `cryptography` release:
//! vendor/cryptography-x509 is the crate of the release its own pin file
//! names (vendor/cryptography-x509.pin: version and sdist sha256; only this
//! test reads it, so no other file's cryptography pin can fail it — the
//! Python gate's requirements.txt was that pin until plan Task 20), and
//! asn1 / asn1_derive / pem are the versions that release's Cargo.lock
//! locks (recorded in the vendored Cargo.toml's
//! `[package.metadata.lockstep]`). Dependabot ignores asn1, asn1_derive
//! and pem (.github/dependabot.yml); all of it moves only with a re-vendor
//! (PORTING.md "Re-vendoring cryptography-x509").

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;

fn file(rel: &str) -> String {
    let path = format!("{}/{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// `key = "value"` lines of one `[section]` of a TOML file.
fn section(text: &str, name: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == format!("[{name}]");
            continue;
        }
        if !inside {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            out.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
    }
    out
}

/// The `=X` pin of `name = { version = "=X", … }` in a [dependencies] list.
fn exact_pin(text: &str, name: &str) -> String {
    let deps = section(text, "dependencies");
    let line = text
        .lines()
        .find(|l| l.trim_start().starts_with(&format!("{name} = {{")))
        .unwrap_or_else(|| panic!("no {name} in [dependencies]"));
    assert!(deps.contains_key(name), "{name}");
    let after = line.split("version = \"").nth(1).expect("a version");
    let version = after.split('"').next().unwrap();
    version
        .strip_prefix('=')
        .unwrap_or_else(|| panic!("{name} must be an exact pin, got {version}"))
        .to_string()
}

/// Every version of `name` in Cargo.lock.
fn locked(lock: &str, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut lines = lock.lines();
    while let Some(line) = lines.next() {
        if line == format!("name = \"{name}\"") {
            let v = lines.next().unwrap();
            out.push(
                v.strip_prefix("version = \"")
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap()
                    .to_string(),
            );
        }
    }
    out
}

/// The one `key<sep>value` line of the pin file (comments aside).
fn pin_value(pin: &str, key: &str) -> String {
    let values: Vec<&str> = pin
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.trim().strip_prefix(key))
        .collect();
    assert_eq!(values.len(), 1, "one {key} line in the pin file");
    values[0].to_string()
}

#[test]
fn vendored_parser_matches_its_pin() {
    let vendor = file("vendor/cryptography-x509/Cargo.toml");
    let meta = section(&vendor, "package.metadata.lockstep");
    let rel = "vendor/cryptography-x509.pin";
    let pin = file(rel);
    let pinned = pin_value(&pin, "cryptography==");
    let sdist = pin_value(&pin, "sdist-sha256=");
    assert_eq!(
        meta["cryptography"], pinned,
        "{rel} pins cryptography {pinned}, vendor/cryptography-x509 is {}: re-vendor (PORTING.md)",
        meta["cryptography"]
    );
    assert_eq!(meta["sdist-sha256"], sdist, "{rel} sdist-sha256");
    assert_eq!(sdist.len(), 64);
    assert!(sdist.bytes().all(|c| c.is_ascii_hexdigit()));
    assert!(vendor.contains(&format!("sha256 {sdist}")));
    assert!(vendor.contains(&format!("cryptography-{pinned}.tar.gz")));

    let manifest = file("Cargo.toml");
    let lock = file("Cargo.lock");
    for name in ["asn1", "pem"] {
        assert_eq!(
            exact_pin(&manifest, name),
            meta[name],
            "group-gate/Cargo.toml {name}"
        );
    }
    assert_eq!(
        exact_pin(&vendor, "asn1"),
        meta["asn1"],
        "vendor Cargo.toml asn1"
    );
    for name in ["asn1", "asn1_derive", "pem"] {
        assert_eq!(
            locked(&lock, name),
            [meta[name].clone()],
            "Cargo.lock {name}"
        );
    }
}

#[test]
fn dependabot_leaves_the_parser_pins_alone() {
    let yml = file("../.github/dependabot.yml");
    let cargo = yml
        .split("- package-ecosystem: ")
        .find(|block| block.starts_with("cargo"))
        .expect("a cargo entry");
    let ignore = cargo.split("ignore:").nth(1).expect("an ignore list");
    for name in ["asn1", "asn1_derive", "pem"] {
        assert!(
            ignore.contains(&format!("- dependency-name: \"{name}\"")),
            "dependabot's cargo entry must ignore {name}"
        );
    }
}
