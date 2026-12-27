#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]
//! Fix rounds 4 and 5 (main's structural ruling with R2): a link's
//! upstream session leaves it in exactly ONE function,
//! `Link::drop_session` (src/bridge/upstream.rs), which resets the
//! annotations and closes the session.
//!
//! Two guards:
//! - **The close, by type (fix round 5, m10).** clippy.toml disallows
//!   `mcp_gate::mcpsdk::client::ClientSession::close` everywhere (`cargo
//!   clippy -D warnings` in CI), whatever the variable is called. The
//!   reviewed `#[allow(clippy::disallowed_methods)]`s are exactly: the one
//!   close in `drop_session`, the SDK's own Connect error paths
//!   (`Client::connect`), and the SDK's own tests (tests/mcpsdk_client.rs).
//!   This test holds that list and the clippy.toml entry. Fix round 6
//!   (m10-r5): every other lint attribute that could silence the rule
//!   fails too — an allow or expect (plain, inner or in a `cfg_attr`) of
//!   the lint, its old name, `clippy::style`, `clippy::all` or
//!   `warnings`, alone or in a combined list — and a reviewed place takes
//!   only the plain one-lint allow.
//! - **The session field, by text.** `State` is private to upstream.rs,
//!   so only that file can touch `st.cs`. Every take / replace / insert /
//!   `take_if` / `clone_from` / `mem::` swap, a destructuring of `State`
//!   or a whole-state write outside `drop_session` fails, and exactly one
//!   install (`Link::session`) is allowed. The source is scanned without
//!   comments, string contents and whitespace, so a chain split over lines
//!   or a `//` inside a string doesn't hide anything.

use std::path::{Path, PathBuf};

/// What takes, replaces or writes a link's session (whitespace removed).
const SUSPECT: &[&str] = &[
    ".cs.take(",
    ".cs.take_if(",
    ".cs.replace(",
    ".cs.insert(",
    ".cs.get_or_insert",
    ".cs.clone_from(",
    "&mutst.cs",
    "mutself.cs",
    "*st=",
    "mem::swap(",
];

/// The one install of a fresh session (`Link::session`, after connect).
const INSTALL: &str = "st.cs=Some(cs.clone());";

/// The clippy.toml rule.
const RULE: &str = "mcp_gate::mcpsdk::client::ClientSession::close";

/// The code without comments, string / char contents or whitespace, each
/// byte with its offset in `src`.
fn strip(src: &str) -> (String, Vec<usize>) {
    let b = src.as_bytes();
    let (mut out, mut at) = (String::new(), Vec::new());
    let mut i = 0;
    let push = |out: &mut String, at: &mut Vec<usize>, c: u8, i: usize| {
        out.push(c as char);
        at.push(i);
    };
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        if c == b'/' && next == Some(b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && next == Some(b'*') {
            let mut depth = 0;
            while i < b.len() {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if c == b'r' && (next == Some(b'"') || next == Some(b'#')) && {
            let mut j = i + 1;
            while b.get(j) == Some(&b'#') {
                j += 1;
            }
            b.get(j) == Some(&b'"')
                && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
        } {
            let mut j = i + 1;
            let mut hashes = 0;
            while b[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            push(&mut out, &mut at, b'"', i);
            j += 1;
            loop {
                if j >= b.len() {
                    break;
                }
                if b[j] == b'"' && (0..hashes).all(|k| b.get(j + 1 + k) == Some(&b'#')) {
                    j += 1 + hashes;
                    break;
                }
                j += 1;
            }
            push(&mut out, &mut at, b'"', j - 1);
            i = j;
        } else if c == b'"' {
            push(&mut out, &mut at, b'"', i);
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            push(&mut out, &mut at, b'"', i);
            i += 1;
        } else if c == b'\'' {
            // A char literal ('x', '\n', '\u{..}'), else a lifetime.
            let lit = match next {
                Some(b'\\') => b
                    .get(i + 2..)
                    .and_then(|r| r.iter().position(|&x| x == b'\'')),
                Some(_) => (b.get(i + 2) == Some(&b'\'')).then_some(0),
                None => None,
            };
            match lit {
                Some(p) if next == Some(b'\\') => i += 3 + p,
                Some(_) => i += 3,
                None => {
                    push(&mut out, &mut at, c, i);
                    i += 1;
                }
            }
        } else {
            if !c.is_ascii_whitespace() {
                push(&mut out, &mut at, c, i);
            }
            i += 1;
        }
    }
    (out, at)
}

fn rs_files(dir: &Path, skip: Option<&str>, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if skip.is_some_and(|s| p.file_name().is_some_and(|n| n == s)) {
                continue;
            }
            rs_files(&p, skip, out);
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

/// Every match of `pat` in the stripped code: the original offsets.
fn find_all(code: &(String, Vec<usize>), pat: &str) -> Vec<usize> {
    code.0.match_indices(pat).map(|(i, _)| code.1[i]).collect()
}

/// Every violation of the session-field rule in `files` (name, source),
/// the gate's sources outside src/mcpsdk.
fn violations(files: &[(String, String)]) -> Vec<String> {
    let mut bad = Vec::new();
    let mut installs = 0;
    let mut have_drop = false;
    for (name, src) in files {
        let up = name.ends_with("upstream.rs");
        let drop = body(src, "fn drop_session(");
        if up {
            match drop {
                Some((a, b)) => {
                    have_drop = true;
                    let d = strip(src.get(a..b).unwrap()).0;
                    if !d.contains("ann).reset()") {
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
        let inside =
            |r: Option<(usize, usize)>, at: usize| r.is_some_and(|(a, b)| at > a && at < b);
        let code = strip(src);
        let mut hits: Vec<(usize, &str)> = Vec::new();
        for p in SUSPECT {
            hits.extend(find_all(&code, p).into_iter().map(|at| (at, *p)));
        }
        // `.cs = …` (not `==`).
        for (i, _) in code.0.match_indices(".cs=") {
            if code.0.get(i + 4..i + 5) != Some("=") {
                hits.push((code.1[i], ".cs="));
            }
        }
        // A destructuring of `State` (its definition and `Link::new`'s
        // construction aside).
        // (`State` is private to upstream.rs; other files' own `State`s
        // are theirs.)
        for (i, _) in code.0.match_indices("State{").filter(|_| up) {
            let before = code.0.get(..i).unwrap_or("");
            let word = code.1[i]
                .checked_sub(1)
                .and_then(|o| src.as_bytes().get(o))
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
            if !word && !before.ends_with("struct") && !before.ends_with("Mutex::new(") {
                hits.push((code.1[i], "State{"));
            }
        }
        // `mem::take` / `replace` of the session field or the whole state.
        for (i, _) in code.0.match_indices("mem::") {
            let stmt = code.0.get(i..).unwrap_or("");
            let stmt = stmt
                .get(..stmt.find(';').unwrap_or(stmt.len()))
                .unwrap_or("");
            let state = [".cs", "*st", "&mutst", ".0.st", "l.st"];
            if state.iter().any(|s| stmt.contains(s)) {
                hits.push((code.1[i], "mem::"));
            }
        }
        for (at, p) in hits {
            if up && inside(drop, at) {
                continue;
            }
            let install = strip(src.get(at..).unwrap_or(""))
                .0
                .starts_with(INSTALL.trim_start_matches("st"));
            if up && p == ".cs=" && inside(session, at) && install {
                installs += 1;
                continue;
            }
            let line = src.get(..at).map_or(0, |s| s.matches('\n').count()) + 1;
            bad.push(format!("{name}:{line}: {p}"));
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

/// The lints whose allow / expect would silence clippy.toml's rule:
/// the lint itself (and its old name), its group, `clippy::all`, and
/// `warnings`.
const SILENCERS: &[&str] = &[
    "clippy::disallowed_methods",
    "clippy::disallowed_method",
    "clippy::style",
    "clippy::all",
    "warnings",
];

/// The one reviewed attribute shape.
const REVIEWED_ALLOW: &str = "#[allow(clippy::disallowed_methods)]";

/// Every attribute (`#[..]`, `#![..]`, `cfg_attr` forms included) in the
/// stripped code: its offset there and its text.
fn attributes(code: &(String, Vec<usize>)) -> Vec<(usize, String)> {
    let s = code.0.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let open = if s.get(i..i + 2) == Some(b"#[") {
            Some(i + 1)
        } else if s.get(i..i + 3) == Some(b"#![") {
            Some(i + 2)
        } else {
            None
        };
        let Some(o) = open else {
            i += 1;
            continue;
        };
        let mut depth = 0usize;
        let mut end = s.len();
        for (j, c) in s.iter().enumerate().skip(o) {
            match c {
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = j + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push((i, code.0.get(i..end).unwrap_or("").to_string()));
        i = end.max(i + 1);
    }
    out
}

/// Whether an attribute's lint list (allow / expect, plain or in a
/// `cfg_attr`) names a lint in `SILENCERS`.
fn silences(attr: &str) -> bool {
    if !attr.contains("allow(") && !attr.contains("expect(") {
        return false;
    }
    attr.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
        .any(|t| SILENCERS.contains(&t))
}

/// Every attribute that can silence the close rule outside the reviewed
/// places, or in any other shape than `REVIEWED_ALLOW` (`files`: name,
/// source; src and tests).
fn allow_violations(files: &[(String, String)]) -> Vec<String> {
    let mut bad = Vec::new();
    for (name, src) in files {
        let code = strip(src);
        for (i, attr) in attributes(&code) {
            if !silences(&attr) {
                continue;
            }
            let at = code.1[i];
            let ok = attr == REVIEWED_ALLOW
                && if name.ends_with("bridge/upstream.rs") {
                    let d = body(src, "fn drop_session(");
                    d.is_some_and(|(a, b)| at > a && at < b)
                } else if name == "src/portcullis.rs" {
                    // Task 18: the People pool's one close (a People
                    // session is the Hub's, never a link's).
                    let d = body(src, "fn close_people(");
                    d.is_some_and(|(a, b)| at > a && at < b)
                } else if name.ends_with("mcpsdk/client.rs") {
                    // Directly on `Client::connect`.
                    code.0
                        .get(i..)
                        .unwrap_or("")
                        .starts_with("#[allow(clippy::disallowed_methods)]pubasyncfnconnect(")
                } else {
                    name.ends_with("mcpsdk_client.rs")
                };
            if !ok {
                let line = src.get(..at).map_or(0, |s| s.matches('\n').count()) + 1;
                bad.push(format!(
                    "{name}:{line}: an unreviewed lint attribute that silences disallowed_methods: {attr}"
                ));
            }
        }
    }
    bad
}

fn read_tree(dir: &str, skip: Option<&str>) -> Vec<(String, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut paths = Vec::new();
    rs_files(&root.join(dir), skip, &mut paths);
    paths
        .iter()
        .map(|p| {
            (
                p.strip_prefix(&root).unwrap().display().to_string(),
                std::fs::read_to_string(p).unwrap(),
            )
        })
        .collect()
}

#[test]
fn every_session_drop_goes_through_drop_session() {
    let files = read_tree("src", Some("mcpsdk"));
    assert!(files.iter().any(|(n, _)| n.ends_with("upstream.rs")));
    let bad = violations(&files);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// m10 (fix round 5): the close is guarded by type. clippy.toml disallows
/// `ClientSession::close`; its allows are exactly the reviewed ones.
#[test]
fn session_close_is_disallowed_but_in_drop_session() {
    let toml =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("clippy.toml"))
            .unwrap();
    assert!(
        toml.contains(&format!("path = \"{RULE}\"")),
        "clippy.toml lost the rule"
    );
    let mut files = read_tree("src", None);
    files.extend(read_tree("tests", None));
    let bad = allow_violations(&files);
    assert!(bad.is_empty(), "{bad:#?}");
    // Each reviewed place has its allow.
    let count = |n: &str| {
        files
            .iter()
            .filter(|(f, _)| f.ends_with(n))
            .map(|(_, s)| find_all(&strip(s), "allow(clippy::disallowed_methods)").len())
            .sum::<usize>()
    };
    assert_eq!(count("bridge/upstream.rs"), 1);
    assert_eq!(count("mcpsdk/client.rs"), 1);
    assert_eq!(count("src/portcullis.rs"), 1);
}

/// Task 18 (R15): the aggregate reaches companions through the bridge's
/// pooled links only: it never connects, builds a transport or client,
/// picks a link or holds a client session but the People one (the
/// `Portcullis` trait's `broken`).
#[test]
fn the_aggregate_opens_no_companion_session() {
    let files = read_tree("src/aggregate", None);
    assert!(files.len() >= 5, "{files:?}");
    let bad = aggregate_violations(&files);
    assert!(bad.is_empty(), "{bad:#?}");
    // Each way around it is caught, split over lines or not.
    for sneak in [
        "async fn s(c: Client) { let _ = c.connect(&ctx, &t, v).await; }",
        "async fn s(b: &Bridge) { let _ = b.upstream(ctx, u, r).await; }",
        "fn s(b: &Bridge) { let _ = b\n    .link_for(u, r); }",
        "fn s() { let _ = Transport::new(u, h, 0); }",
        "fn s() { let _ = Client :: new(i, o); }",
        "fn s(l: &Link) { Link::drop_session(l); }",
        "use crate::bridge::upstream::Link;",
    ] {
        let files = vec![("src/aggregate/route.rs".to_string(), sneak.to_string())];
        assert!(!aggregate_violations(&files).is_empty(), "missed {sneak}");
    }
}

fn aggregate_violations(files: &[(String, String)]) -> Vec<String> {
    let mut bad = Vec::new();
    for (name, src) in files {
        let code = strip(src);
        for p in [
            ".connect(",
            ".upstream(",
            "link_for(",
            "Transport",
            "Client::new",
            "Link::",
            "bridge::upstream",
        ] {
            for at in find_all(&code, p) {
                let line = src.get(..at).map_or(0, |s| s.matches('\n').count()) + 1;
                bad.push(format!("{name}:{line}: {p}"));
            }
        }
    }
    bad
}

/// The checks catch a bypass (a session taken, replaced or written
/// outside `drop_session`, or a close allowed elsewhere).
#[test]
fn the_source_check_catches_a_bypass() {
    let up = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/bridge/upstream.rs"),
    )
    .unwrap();
    let ok = vec![("src/bridge/upstream.rs".to_string(), up.clone())];
    assert!(violations(&ok).is_empty(), "{:#?}", violations(&ok));
    for bypass in [
        "fn sneak(&self) { let _ = lock(&self.0.st).cs.take(); }\n",
        "fn sneak(&self, cs: ClientSession) { lock(&self.0.st).cs = Some(cs); }\n",
        "fn sneak(&self) { let _ = std::mem::take(&mut lock(&self.0.st).cs); }\n",
        "fn sneak(&self) { let _ = lock(&self.0.st).cs.take_if(|_| true); }\n",
        "fn sneak(&self) { lock(&self.0.st).cs.clone_from(&None); }\n",
        "fn sneak(&self) { let mut st = lock(&self.0.st); let State { cs, .. } = &mut *st; cs.take(); }\n",
        "fn sneak(&self) { let mut st = lock(&self.0.st); *st = State::default(); }\n",
        "fn sneak(&self) { let _ = lock(&self.0.st)\n        .cs\n        .take(); }\n",
        "fn sneak(&self) { let u = \"http://x\"; let _ = lock(&self.0.st).cs.take(); }\n",
        "fn sneak(&self) { let _ = std::mem::replace(&mut *lock(&self.0.st), State::default()); }\n",
    ] {
        // In upstream.rs (the only file that can reach `State`).
        let files = vec![("src/bridge/upstream.rs".to_string(), format!("{up}\n{bypass}"))];
        assert!(!violations(&files).is_empty(), "missed {bypass}");
    }
    // drop_session without its annotation reset.
    let no_reset = up.replacen("lock(&self.0.ann).reset();\n        let old", "let old", 1);
    assert_ne!(no_reset, up);
    let files = vec![("src/bridge/upstream.rs".to_string(), no_reset)];
    assert!(!violations(&files).is_empty());
    // A close allowed anywhere else, in every silencing shape (fix round
    // 6, m10-r5): the lint, its group, all, warnings, a combined list, an
    // expect, an inner attribute, a cfg_attr, spaced out.
    for attr in [
        "#[allow(clippy::disallowed_methods)]",
        "#[allow(clippy::style)]",
        "#[allow(clippy::all)]",
        "#[allow(warnings)]",
        "#[allow(unused, clippy::disallowed_methods)]",
        "#[allow(clippy::needless_return, clippy::style)]",
        "#[expect(clippy::disallowed_methods)]",
        "#[expect(clippy::disallowed_methods, reason = \"x\")]",
        "#[expect(warnings)]",
        "#![allow(clippy::all)]",
        "#[cfg_attr(test, allow(clippy::disallowed_methods))]",
        "# [ allow ( clippy :: disallowed_methods ) ]",
        "#[allow(clippy::disallowed_method)]",
    ] {
        let files = vec![(
            "src/bridge/call.rs".to_string(),
            format!("{attr}\nasync fn sneak(c: ClientSession) {{ c.close().await; }}\n"),
        )];
        assert!(!allow_violations(&files).is_empty(), "missed {attr}");
    }
    // In a reviewed place, only the one reviewed shape: drop_session's
    // allow widened to a group or turned into an expect.
    for wider in [
        "#[allow(clippy::style)]",
        "#[allow(warnings, clippy::disallowed_methods)]",
        "#[expect(clippy::disallowed_methods)]",
    ] {
        let w = up.replacen(REVIEWED_ALLOW, wider, 1);
        assert_ne!(w, up);
        let files = vec![("src/bridge/upstream.rs".to_string(), w)];
        assert!(!allow_violations(&files).is_empty(), "missed {wider}");
    }
    // Lints that can't silence the rule pass anywhere.
    let files = vec![(
        "src/bridge/call.rs".to_string(),
        "#[allow(clippy::needless_return, dead_code)]\nfn f() {}\n".to_string(),
    )];
    assert!(allow_violations(&files).is_empty());
}
