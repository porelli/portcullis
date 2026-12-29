#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! The source check behind "never the network" (`SECURITY.md`): no file in
//! `src/` names a socket API, and rustix is built without its `net`
//! feature. A hit fails the test; nothing here opens a socket either.

use std::fs;
use std::path::{Path, PathBuf};

/// The names a socket, or a crate that opens one, would need.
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

#[test]
fn src_names_no_socket_api() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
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
    }
    assert!(hits.is_empty(), "socket APIs in src/:\n{}", hits.join("\n"));
}

#[test]
fn manifest_has_no_network_crate_or_feature() {
    let manifest =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let rustix = manifest
        .lines()
        .find(|l| l.starts_with("rustix"))
        .expect("rustix dependency line");
    assert!(
        !rustix.contains("\"net\""),
        "rustix with its net feature: {rustix}"
    );
    for krate in ["reqwest", "hyper", "ureq", "tokio", "mio", "socket2"] {
        assert!(
            !manifest.lines().any(|l| l.starts_with(&format!("{krate} "))
                || l.starts_with(&format!("{krate}="))),
            "a network crate in Cargo.toml: {krate}"
        );
    }
}
