#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects
)]

//! The source check behind "never the network" (`SECURITY.md`): no file in
//! `src/` names a socket API (rustix's `net` module included, also inside a
//! `use rustix::{…}` group), rustix is built without its `net` feature, and
//! no network crate is a dependency, direct (`Cargo.toml`, every dependency
//! table and form) or transitive (`Cargo.lock`). Nothing here opens a
//! socket either.

use std::fs;
use std::path::{Path, PathBuf};

/// The names a socket, or a crate that opens one, would need in `src/`.
const NEEDLES: &[&str] = &[
    "std::net",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "UnixStream",
    "UnixListener",
    "UnixDatagram",
    "rustix::net",
    "reqwest",
];

/// Crates that open sockets or speak a network protocol: none may be in
/// the dependency graph.
const NET_CRATES: &[&str] = &[
    "reqwest",
    "hyper",
    "hyper-util",
    "h2",
    "ureq",
    "curl",
    "curl-sys",
    "isahc",
    "attohttpc",
    "tokio",
    "mio",
    "socket2",
    "async-std",
    "async-io",
    "smol",
    "polling",
    "tungstenite",
    "rustls",
    "native-tls",
    "openssl",
    "openssl-sys",
];

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The identifiers of a text (runs of `[A-Za-z0-9_]`).
fn idents(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
}

/// Every `rustix::…` path up to its `;` (a whole `use` group) names no
/// `net` segment.
fn rustix_net_uses(text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("rustix::") {
        let after = &rest[i + "rustix::".len()..];
        let end = after.find(';').unwrap_or(after.len());
        let path = &after[..end];
        if idents(path).any(|t| t == "net") {
            hits.push(format!(
                "rustix::{}",
                path.split_whitespace().collect::<String>()
            ));
        }
        rest = after;
    }
    hits
}

#[test]
fn src_names_no_socket_api() {
    let src = manifest_dir().join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(files.len() > 10, "src/ not found: {}", src.display());
    let mut hits = Vec::new();
    for f in &files {
        let text = fs::read_to_string(f).unwrap();
        for (n, line) in text.lines().enumerate() {
            for needle in NEEDLES {
                if line.contains(needle) {
                    hits.push(format!("{}:{}: {needle}", f.display(), n + 1));
                }
            }
        }
        for u in rustix_net_uses(&text) {
            hits.push(format!("{}: {u}", f.display()));
        }
    }
    assert!(hits.is_empty(), "socket APIs in src/:\n{}", hits.join("\n"));
}

/// The dependency names of a `Cargo.toml`, in every table
/// (`[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`,
/// `[target.….dependencies]`) and form (`x = …`, `x.workspace = true`,
/// `x.version = …`, `[dependencies.x]`), with each one's spec text
/// (its line, or its own table's lines).
fn manifest_deps(manifest: &str) -> Vec<(String, String)> {
    let is_dep_table = |h: &str| {
        let last = h.rsplit('.').next().unwrap_or(h);
        matches!(
            last,
            "dependencies" | "dev-dependencies" | "build-dependencies"
        )
    };
    let unquote = |s: &str| s.trim().trim_matches('"').trim_matches('\'').to_owned();
    let mut deps: Vec<(String, String)> = Vec::new();
    // None: not a dependency table; Some(None): a dependency table;
    // Some(Some(i)): the table of deps[i] (`[dependencies.x]`).
    let mut table: Option<Option<usize>> = None;
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(h) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let h = h
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim();
            table = None;
            if is_dep_table(h) {
                table = Some(None);
            } else if let Some((parent, name)) = h.rsplit_once('.') {
                if is_dep_table(parent) {
                    deps.push((unquote(name), String::new()));
                    table = Some(Some(deps.len() - 1));
                }
            }
            continue;
        }
        match table {
            Some(None) => {
                let key = line.split('=').next().unwrap_or("");
                let name = key.split('.').next().unwrap_or("");
                deps.push((unquote(name), line.to_owned()));
            }
            Some(Some(i)) => {
                deps[i].1.push_str(line);
                deps[i].1.push('\n');
            }
            None => {}
        }
    }
    deps
}

#[test]
fn manifest_has_no_network_crate_or_feature() {
    let manifest = fs::read_to_string(manifest_dir().join("Cargo.toml")).unwrap();
    let deps = manifest_deps(&manifest);
    assert!(
        deps.iter().any(|(n, _)| n == "serde"),
        "the manifest's dependencies weren't found"
    );
    let rustix: Vec<&String> = deps
        .iter()
        .filter(|(n, _)| n == "rustix")
        .map(|(_, s)| s)
        .collect();
    assert!(!rustix.is_empty(), "no rustix dependency found");
    for spec in rustix {
        assert!(
            !spec.contains("\"net\""),
            "rustix with its net feature: {spec}"
        );
    }
    let bad: Vec<&String> = deps
        .iter()
        .map(|(n, _)| n)
        .filter(|n| NET_CRATES.contains(&n.as_str()))
        .collect();
    assert!(bad.is_empty(), "network crates in Cargo.toml: {bad:?}");
}

#[test]
fn lock_has_no_network_crate() {
    let lock = fs::read_to_string(manifest_dir().join("Cargo.lock")).unwrap();
    let names: Vec<String> = lock
        .lines()
        .filter_map(|l| l.trim().strip_prefix("name = "))
        .map(|v| v.trim().trim_matches('"').to_owned())
        .collect();
    assert!(
        names.iter().any(|n| n == "hostcare") && names.iter().any(|n| n == "rustix"),
        "Cargo.lock's packages weren't found"
    );
    let bad: Vec<&String> = names
        .iter()
        .filter(|n| NET_CRATES.contains(&n.as_str()))
        .collect();
    assert!(bad.is_empty(), "network crates in Cargo.lock: {bad:?}");
}

/// The detectors themselves: every form is caught, the real shapes aren't.
#[test]
fn detectors_catch_every_form() {
    assert_eq!(
        rustix_net_uses("use rustix::fs::{openat, Mode};"),
        Vec::<String>::new()
    );
    assert_eq!(
        rustix_net_uses("use rustix::{fs, io::Errno};"),
        Vec::<String>::new()
    );
    assert_eq!(rustix_net_uses("use rustix::{fs, net::socket};").len(), 1);
    assert_eq!(
        rustix_net_uses("use rustix::{\n    fs,\n    net,\n};").len(),
        1
    );
    assert_eq!(rustix_net_uses("rustix::net::socket(a, b, c)").len(), 1);

    let m = "[package]\nname = \"x\"\n\n[dependencies]\nserde = \"1\"\n\
             rustix = { version = \"1\", features = [\"fs\"] }\n\
             tokio.workspace = true\n\n[dependencies.hyper]\nversion = \"1\"\n\n\
             [target.'cfg(unix)'.dependencies]\nmio = \"1\"\n\n\
             [dev-dependencies.socket2]\nversion = \"0.5\"\n\n\
             [features]\ncurl = []\n";
    let names: Vec<String> = manifest_deps(m).into_iter().map(|(n, _)| n).collect();
    assert_eq!(
        names,
        ["serde", "rustix", "tokio", "hyper", "mio", "socket2"]
    );

    let net = "[dependencies.rustix]\nversion = \"1\"\nfeatures = [\"fs\", \"net\"]\n";
    let deps = manifest_deps(net);
    assert_eq!(deps.len(), 1);
    assert!(deps[0].1.contains("\"net\""));
    let inline = "[dependencies]\nrustix.features = [\"net\"]\n";
    let deps = manifest_deps(inline);
    assert_eq!(deps[0].0, "rustix");
    assert!(deps[0].1.contains("\"net\""));
}
