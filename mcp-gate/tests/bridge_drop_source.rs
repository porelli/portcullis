#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]
//! Fix round 4 (main's structural ruling with R2): a link's upstream
//! session leaves it in exactly ONE function, `Link::drop_session`
//! (src/bridge/upstream.rs), which resets the annotations and closes the
//! session. This source check fails when any other code in the gate
//! (outside the SDK, src/mcpsdk) takes, replaces or closes a session: a
//! new bypass must go through `drop_session` or change this test.

use std::path::{Path, PathBuf};

/// What takes, replaces or closes a link's session.
const SUSPECT: &[&str] = &[
    ".cs.take(",
    ".cs = ",
    ".cs.replace(",
    ".cs.insert(",
    ".cs.get_or_insert",
    "&mut st.cs",
    "mut self.cs",
    "cs.close()",
    "session.close()",
];

/// The one install of a fresh session (`Link::session`, after connect).
const INSTALL: &str = "st.cs = Some(cs.clone());";

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "mcpsdk") {
                continue;
            }
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The byte range of `fn <name>`'s body (its braces), if any.
fn body(src: &str, sig: &str) -> Option<(usize, usize)> {
    let at = src.find(sig)?;
    let open = at + src.get(at..)?.find('{')?;
    let mut depth = 0usize;
    for (i, c) in src.get(open..)?.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((open, open + i));
                }
            }
            _ => {}
        }
    }
    None
}

/// Every violation in `files` (name, source).
fn violations(files: &[(String, String)]) -> Vec<String> {
    let mut bad = Vec::new();
    let mut installs = 0;
    let mut have_drop = false;
    for (name, src) in files {
        let drop = body(src, "fn drop_session(");
        if name.ends_with("upstream.rs") {
            match drop {
                Some((a, b)) => {
                    have_drop = true;
                    let d = src.get(a..b).unwrap();
                    if !d.contains("ann).loaded = false") {
                        bad.push(format!(
                            "{name}: drop_session doesn't reset the annotations"
                        ));
                    }
                    if !d.contains("st.cs.take()") || !d.contains(".close().await") {
                        bad.push(format!(
                            "{name}: drop_session doesn't take and close the session"
                        ));
                    }
                }
                None => bad.push(format!("{name}: no fn drop_session")),
            }
            for sig in ["pub fn broken(", "pub async fn close("] {
                match body(src, sig) {
                    Some((a, b)) if src.get(a..b).unwrap().contains("drop_session(") => {}
                    _ => bad.push(format!("{name}: {sig} doesn't go through drop_session")),
                }
            }
        }
        let session = body(src, "pub async fn session(");
        let mut off = 0usize;
        for line in src.split_inclusive('\n') {
            let at = off;
            off += line.len();
            let code = line.split("//").next().unwrap_or("");
            // `mem::take` / `replace` / `swap` of a link's session field.
            let mem = code.contains("mem::") && code.contains(".cs");
            if !mem && !SUSPECT.iter().any(|s| code.contains(s)) {
                continue;
            }
            let inside = |r: Option<(usize, usize)>| r.is_some_and(|(a, b)| at > a && at < b);
            if name.ends_with("upstream.rs") && inside(drop) {
                continue;
            }
            if name.ends_with("upstream.rs") && inside(session) && code.trim() == INSTALL {
                installs += 1;
                continue;
            }
            bad.push(format!("{name}: {}", line.trim()));
        }
    }
    if !have_drop {
        bad.push("no Link::drop_session".to_string());
    }
    if installs != 1 {
        bad.push(format!("{installs} session installs (want exactly 1)"));
    }
    bad
}

#[test]
fn every_session_drop_goes_through_drop_session() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut paths = Vec::new();
    rs_files(&root, &mut paths);
    let files: Vec<(String, String)> = paths
        .iter()
        .map(|p| {
            (
                p.strip_prefix(&root).unwrap().display().to_string(),
                std::fs::read_to_string(p).unwrap(),
            )
        })
        .collect();
    assert!(files.iter().any(|(n, _)| n.ends_with("upstream.rs")));
    let bad = violations(&files);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The check catches a bypass (a session taken, replaced or closed
/// outside `drop_session`).
#[test]
fn the_source_check_catches_a_bypass() {
    let up = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/bridge/upstream.rs"),
    )
    .unwrap();
    let ok = vec![("bridge/upstream.rs".to_string(), up.clone())];
    assert!(violations(&ok).is_empty(), "{:#?}", violations(&ok));
    for bypass in [
        "fn sneak(&self) { let _ = lock(&self.0.st).cs.take(); }\n",
        "fn sneak(&self, cs: ClientSession) { lock(&self.0.st).cs = Some(cs); }\n",
        "async fn sneak(cs: ClientSession) { let _ = cs.close().await; }\n",
        "fn sneak(&self) { let _ = std::mem::take(&mut lock(&self.0.st).cs); }\n",
    ] {
        let files = vec![
            ("bridge/upstream.rs".to_string(), up.clone()),
            ("bridge/other.rs".to_string(), bypass.to_string()),
        ];
        assert!(!violations(&files).is_empty(), "missed {bypass}");
    }
    // drop_session without its annotation reset.
    let no_reset = up.replacen(
        "lock(&self.0.ann).loaded = false;\n        let old",
        "let old",
        1,
    );
    assert_ne!(no_reset, up);
    let files = vec![("bridge/upstream.rs".to_string(), no_reset)];
    assert!(!violations(&files).is_empty());
}
