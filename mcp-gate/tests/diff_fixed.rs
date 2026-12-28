//! The differential harness's export replayed (spec "4. After Go is
//! deleted: fixed-vector replay"). `tests/mcp_gate_diff/run.py --export`
//! writes the Rust side of a green run (proof bar B met against Go): per
//! scenario its inputs (the env with the harness's placeholders, the
//! arguments, the fake URLs, every file of the fixture tree) and its
//! start-up outcome, and per step the request, the answer, the SSE events,
//! the backend transcripts, the access-log lines and stderr, every secret
//! replaced by its placeholder.
//!
//! This test:
//! - skips while `tests/vectors/diff_fixed.json(.gz)` is absent (Task 25
//!   commits the last green CI run's export and sets `PINNED`);
//!   `MCP_GATE_DIFF_REQUIRE=1` makes an absent export a failure;
//! - checks the export against `PINNED` (CI run id, scenario and step
//!   counts, the file's sha256) and its format version;
//! - runs the secret scan over the whole file: no `RDSECRET` marker, no
//!   fixture token, age identity, hub secret or private-key text, no
//!   `AGE-SECRET-KEY-1` identity;
//! - replays every `exit` scenario through the real binary
//!   (`CARGO_BIN_EXE_mcp-gate`): the tree rebuilt from the export (the
//!   placeholders put back from the committed fixtures), the env resolved
//!   as run.py's `NativeNet` / `ContainerNet` did, and the exit code,
//!   every stderr line (stamp as `<ts> `, the tree's paths as the run saw
//!   them) and stdout (keygen by shape) required back exactly;
//! - checks every `serve` scenario's steps are present and well formed.
//!   The serving replay (Rust fakes answering from the recorded
//!   transcripts) is not written yet: Task 22's report lists it.
//!
//! The export is a fixed expectation: nothing regenerates it.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The committed export: one of these (the .gz preferred).
const EXPORTS: [&str; 2] = [
    "tests/vectors/diff_fixed.json.gz",
    "tests/vectors/diff_fixed.json",
];

/// (CI run id, scenario count, step count, the file's sha256): set by
/// Task 25 with the export.
const PINNED: Option<(&str, usize, usize, &str)> = None;

const EXPORT_VERSION: u64 = 1;
const EXIT_WAIT: Duration = Duration::from_secs(20);

/// The secrets a scenario writes itself (fixtures.py `SETUP_SECRETS`).
const SETUP_SECRETS: [(&str, &str); 2] = [
    ("short", "RDSECRET7-short-0123456789"),
    ("s31", "RDSECRET8-aaaaaaaaaaaaaaaaaaaaa"),
];

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixtures_dir() -> PathBuf {
    crate_dir().join("../tests/mcp_gate_diff/fixtures")
}

fn load_export() -> Option<(Vec<u8>, String)> {
    for rel in EXPORTS {
        let path = crate_dir().join(rel);
        let Ok(raw) = fs::read(&path) else { continue };
        let text = if rel.ends_with(".gz") {
            let mut dec = flate2::bufread::GzDecoder::new(raw.as_slice());
            let mut t = String::new();
            dec.read_to_string(&mut t).expect("gunzip the export");
            assert!(
                dec.into_inner().is_empty(),
                "bytes after the export's gzip member"
            );
            t
        } else {
            String::from_utf8(raw.clone()).expect("the export is UTF-8")
        };
        return Some((raw, text));
    }
    None
}

/// The committed fixtures' secrets: placeholder → literal.
fn placeholders() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let fix = fixtures_dir();
    let ak = fs::read_to_string(fix.join("age.key")).expect("fixtures age.key");
    let ident = ak.lines().last().expect("age.key line").trim().to_owned();
    m.insert("<age-identity>".to_owned(), ident);
    let hs = fs::read_to_string(fix.join("hub-secret")).expect("fixtures hub-secret");
    m.insert("<hub-secret>".to_owned(), hs.trim().to_owned());
    for (name, v) in SETUP_SECRETS {
        m.insert(format!("<setup-secret:{name}>"), v.to_owned());
    }
    let toks: Value =
        serde_json::from_str(&fs::read_to_string(fix.join("tokens.json")).expect("tokens.json"))
            .expect("tokens.json parses");
    for (name, t) in toks["tokens"].as_object().expect("tokens") {
        let tok = t["token"].as_str().expect("token").to_owned();
        m.insert(format!("<token:{name}>"), tok);
    }
    m
}

/// The literals the scan refuses anywhere in the export.
fn scan_literals() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (ph, lit) in placeholders() {
        if ph == "<age-identity>" {
            // The identity is ASCII Bech32: ASCII lower case is its lower case.
            out.push((
                "age identity (lower case)".to_owned(),
                lit.to_ascii_lowercase(),
            ));
        }
        if let Some(name) = ph.strip_prefix("<token:") {
            let sig = lit.rsplit('.').next().unwrap_or_default().to_owned();
            out.push((format!("token signature {name}"), sig));
        }
        out.push((ph, lit));
    }
    let keys: Value = serde_json::from_str(
        &fs::read_to_string(fixtures_dir().join("keys.json")).expect("keys.json"),
    )
    .expect("keys.json parses");
    for (name, k) in keys.as_object().expect("keys") {
        let pem = k["private_pem"].as_str().expect("private_pem");
        let lines: Vec<&str> = pem.lines().collect();
        let body: String = lines[1..lines.len() - 1].concat();
        out.push((
            format!("private key {name}"),
            body.chars().take(64).collect(),
        ));
    }
    out
}

fn secret_scan(text: &str) {
    assert!(
        !text.contains("RDSECRET"),
        "the export holds an RDSECRET marker"
    );
    // An identity (not keygen's `<AGE-SECRET-KEY-1 identity>` shape).
    for (i, _) in text.match_indices("AGE-SECRET-KEY-1") {
        let rest = &text.as_bytes()[i + "AGE-SECRET-KEY-1".len()..];
        let bech = rest
            .iter()
            .take_while(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
            .count();
        assert!(bech < 8, "the export holds an age identity");
    }
    for (label, lit) in scan_literals() {
        assert!(
            lit.is_empty() || !text.contains(&lit),
            "the export holds a secret: {label}"
        );
    }
}

fn unredact(s: &str, ph: &BTreeMap<String, String>) -> String {
    let mut out = s.to_owned();
    for (p, lit) in ph {
        out = out.replace(p.as_str(), lit);
    }
    assert!(
        !out.contains("<credential:") && !out.contains("<caller-secret:"),
        "a tree file holds a credential placeholder: not replayable"
    );
    out
}

fn redact(s: &str, ph: &BTreeMap<String, String>) -> String {
    let mut pairs: Vec<(&String, &String)> = ph.iter().collect();
    pairs.sort_by_key(|(_, lit)| std::cmp::Reverse(lit.len()));
    let mut out = s.to_owned();
    for (p, lit) in pairs {
        out = out.replace(lit.as_str(), p);
    }
    out
}

fn mode(f: &Map<String, Value>) -> u32 {
    u32::from_str_radix(f["mode"].as_str().expect("mode"), 8).expect("octal mode")
}

fn build_tree(root: &Path, tree: &Map<String, Value>, ph: &BTreeMap<String, String>) {
    fs::create_dir_all(root).expect("tree root");
    // Directories first (parents before children), then files, then modes.
    let mut dirs: Vec<(&String, &Map<String, Value>)> = Vec::new();
    for (rel, f) in tree {
        let f = f.as_object().expect("tree entry");
        let p = root.join(rel);
        if f.contains_key("dir") {
            fs::create_dir_all(&p).expect("tree dir");
            dirs.push((rel, f));
        } else if let Some(link) = f.get("link") {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("link parent");
            }
            std::os::unix::fs::symlink(link.as_str().expect("link"), &p).expect("symlink");
        } else {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("file parent");
            }
            let data = if let Some(t) = f.get("text") {
                unredact(t.as_str().expect("text"), ph).into_bytes()
            } else if let Some(h) = f.get("hex") {
                hex::decode(h.as_str().expect("hex")).expect("hex data")
            } else {
                panic!("{rel}: stored by sha256 only, not replayable");
            };
            fs::write(&p, data).expect("tree file");
            fs::set_permissions(&p, fs::Permissions::from_mode(mode(f))).expect("file mode");
        }
    }
    for (rel, f) in dirs.iter().rev() {
        fs::set_permissions(root.join(rel), fs::Permissions::from_mode(mode(f))).expect("dir mode");
    }
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr").to_string()
}

struct Env {
    vars: BTreeMap<String, String>,
    _busy: TcpListener,
}

/// run.py's env: NativeNet's explicit paths and URLs, or ContainerNet's
/// (the image's default paths, mapped onto this tree; `{busy}` = `:80`,
/// `{closed}` = 127.0.0.1:8081, the values that run used).
fn resolve_env(sc: &Map<String, Value>, root: &Path) -> Env {
    let container = sc["mode"] == "container";
    let busy = TcpListener::bind("127.0.0.1:0").expect("busy listener");
    let busy_addr = busy.local_addr().expect("busy addr").to_string();
    let hub_data = root.join("hub_data").display().to_string();
    let data = root.join("data").display().to_string();
    let secrets = root.join("secrets").display().to_string();
    let urls = sc["urls"].as_object().expect("urls");
    let mut v = BTreeMap::new();
    v.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());
    v.insert("HOME".to_owned(), root.display().to_string());
    v.insert("TMPDIR".to_owned(), root.display().to_string());
    v.insert("MCP_GATE_LISTEN".to_owned(), free_addr());
    v.insert("MCP_GATE_HUB_DATA".to_owned(), hub_data.clone());
    v.insert("MCP_GATE_DATA".to_owned(), data.clone());
    v.insert(
        "MCP_GATE_AGE_KEY_FILE".to_owned(),
        format!("{secrets}/age.key"),
    );
    v.insert(
        "MCP_GATE_HUB_SECRET_FILE".to_owned(),
        format!("{secrets}/hub-secret"),
    );
    v.insert(
        "MCP_GATE_JWKS_URL".to_owned(),
        urls["jwks"].as_str().expect("jwks").to_owned(),
    );
    v.insert(
        "MCP_GATE_HUB_URL".to_owned(),
        urls["hub"].as_str().expect("hub").to_owned(),
    );
    if sc["log_port"] == true {
        v.insert("MCP_GATE_LOG_LISTEN".to_owned(), free_addr());
    }
    let (b, c) = if container {
        (":80".to_owned(), "127.0.0.1:8081".to_owned())
    } else {
        (busy_addr, free_addr())
    };
    for (k, x) in sc["env"].as_object().expect("env") {
        match x.as_str() {
            None => {
                v.remove(k);
            }
            Some(s) => {
                let s = s
                    .replace("{hub_data}", &hub_data)
                    .replace("{data}", &data)
                    .replace("{secrets}", &secrets)
                    .replace("{busy}", &b)
                    .replace("{closed}", &c);
                v.insert(k.clone(), s);
            }
        }
    }
    Env {
        vars: v,
        _busy: busy,
    }
}

/// The run's view of this tree's paths.
fn path_view(s: &str, sc: &Map<String, Value>, root: &Path) -> String {
    let r = root.display().to_string();
    if sc["mode"] == "container" {
        s.replace(&format!("{r}/hub_data"), "/hub-data")
            .replace(&format!("{r}/secrets"), "/run/portcullis/mcp-gate")
            .replace(&format!("{r}/data"), "/data")
    } else {
        s.replace(&r, "<tree>")
    }
}

fn stamp(line: &str) -> String {
    // LOG_TS: `YYYY/MM/DD HH:MM:SS[.frac] `.
    let b = line.as_bytes();
    let shape = b.len() >= 20
        && b[4] == b'/'
        && b[7] == b'/'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit());
    if !shape {
        return line.to_owned();
    }
    let mut end = 19;
    if b[end] == b'.' {
        end += 1;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
    }
    if end < b.len() && b[end] == b' ' {
        format!("<ts> {}", &line[end + 1..])
    } else {
        line.to_owned()
    }
}

fn keygen_shape(text: &str) -> String {
    text.split('\n')
        .map(|ln| {
            if ln.starts_with("# created: ") && ln.len() == "# created: 2026-01-01T00:00:00Z".len()
            {
                "# created: <RFC 3339 UTC>".to_owned()
            } else if ln.starts_with("# public key: age1")
                && ln.len() == "# public key: age1".len() + 58
            {
                "# public key: <age1 recipient>".to_owned()
            } else if ln.starts_with("AGE-SECRET-KEY-1")
                && ln.len() == "AGE-SECRET-KEY-1".len() + 58
            {
                "<AGE-SECRET-KEY-1 identity>".to_owned()
            } else {
                ln.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn replay_exit(sc: &Map<String, Value>, base: &Path, ph: &BTreeMap<String, String>) {
    let name = sc["name"].as_str().expect("name");
    let root = base.join(name);
    build_tree(&root, sc["tree"].as_object().expect("tree"), ph);
    let env = resolve_env(sc, &root);
    let args: Vec<&str> = sc["args"]
        .as_array()
        .expect("args")
        .iter()
        .map(|a| a.as_str().expect("arg"))
        .collect();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-gate"))
        .args(&args)
        .env_clear()
        .envs(&env.vars)
        .current_dir(&root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start mcp-gate");
    let mut out = child.stdout.take().expect("stdout");
    let mut err = child.stderr.take().expect("stderr");
    let ro = thread::spawn(move || {
        let mut b = Vec::new();
        let _ = out.read_to_end(&mut b);
        b
    });
    let re = thread::spawn(move || {
        let mut b = Vec::new();
        let _ = err.read_to_end(&mut b);
        b
    });
    let deadline = Instant::now() + EXIT_WAIT;
    let code = loop {
        if let Some(st) = child.try_wait().expect("wait") {
            break Value::from(st.code().expect("exit code (not a signal)"));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break Value::from("running");
        }
        thread::sleep(Duration::from_millis(20));
    };
    let stdout = String::from_utf8_lossy(&ro.join().expect("stdout reader")).into_owned();
    let stderr = String::from_utf8_lossy(&re.join().expect("stderr reader")).into_owned();
    let got_err: Vec<String> = stderr
        .lines()
        .map(|l| redact(&path_view(&stamp(l), sc, &root), ph))
        .collect();
    let want = sc["startup"].as_object().expect("startup");
    let want_err: Vec<String> = want["stderr"]
        .as_array()
        .expect("stderr")
        .iter()
        .map(|l| l.as_str().expect("line").to_owned())
        .collect();
    assert_eq!(want.get("exit"), Some(&code), "{name}: exit code");
    assert_eq!(got_err, want_err, "{name}: stderr");
    if let Some(w) = want.get("stdout") {
        let got = keygen_shape(&redact(&path_view(&stdout, sc, &root), ph));
        assert_eq!(Some(got.as_str()), w.as_str(), "{name}: stdout");
    }
    drop(env);
    fs::remove_dir_all(&root).expect("remove the case's tree");
}

fn check_step(st: &Map<String, Value>) {
    for k in [
        "scenario",
        "name",
        "t",
        "answer",
        "sse",
        "transcripts",
        "files",
        "stderr",
    ] {
        assert!(st.contains_key(k), "a step without {k}: {st:?}");
    }
    let tr = st["transcripts"].as_object().expect("transcripts");
    for k in ["jwks", "hub", "companions"] {
        assert!(tr.contains_key(k), "transcripts without {k}");
    }
}

#[test]
fn replay_diff_fixed() {
    let Some((raw, text)) = load_export() else {
        assert!(
            std::env::var("MCP_GATE_DIFF_REQUIRE").as_deref() != Ok("1"),
            "MCP_GATE_DIFF_REQUIRE=1 and no tests/vectors/diff_fixed.json(.gz)"
        );
        eprintln!("diff_fixed: no export yet (Task 25 commits it); skipped");
        return;
    };
    let (run_id, n_sc, n_steps, sha) =
        PINNED.expect("an export is committed: set PINNED (run id, counts, sha256)");
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        sha,
        "the export's sha256"
    );
    secret_scan(&text);
    let doc: Value = serde_json::from_str(&text).expect("the export parses");
    assert_eq!(
        doc["version"].as_u64(),
        Some(EXPORT_VERSION),
        "export version"
    );
    assert_eq!(doc["run_id"].as_str(), Some(run_id), "the CI run id");
    let scs = doc["scenarios"].as_array().expect("scenarios");
    let steps = doc["steps"].as_array().expect("steps");
    assert_eq!(scs.len(), n_sc, "scenario count");
    assert_eq!(steps.len(), n_steps, "step count");
    assert_eq!(
        doc["counts"]["scenarios"].as_u64(),
        u64::try_from(n_sc).ok()
    );
    assert_eq!(doc["counts"]["steps"].as_u64(), u64::try_from(n_steps).ok());

    let ph = placeholders();
    let base =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("diff-fixed-{}", std::process::id()));
    let mut serve: BTreeMap<String, usize> = BTreeMap::new();
    let mut exits = 0usize;
    for sc in scs {
        let sc = sc.as_object().expect("scenario");
        match sc["expect"].as_str() {
            Some("exit") => {
                replay_exit(sc, &base, &ph);
                exits += 1;
            }
            Some("serve") => {
                serve.insert(sc["name"].as_str().expect("name").to_owned(), 0);
            }
            other => panic!("expect {other:?}"),
        }
    }
    for st in steps {
        let st = st.as_object().expect("step");
        check_step(st);
        let name = st["scenario"].as_str().expect("scenario");
        *serve
            .get_mut(name)
            .unwrap_or_else(|| panic!("a step of {name}, not a serve scenario")) += 1;
    }
    let empty: Vec<&String> = serve
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(k, _)| k)
        .collect();
    assert!(empty.is_empty(), "serve scenarios without steps: {empty:?}");
    let _ = fs::remove_dir(&base);
    eprintln!(
        "diff_fixed: run {run_id}: {exits} exit scenarios replayed, {} serve scenarios ({} steps) checked",
        serve.len(),
        steps.len()
    );
}

/// The replay's own pieces, on a local export when one is named
/// (`MCP_GATE_DIFF_LOCAL_EXPORT`, e.g. a native `run.py --group startup
/// --export` file): its exit scenarios replay through the binary. Not a
/// pinned check; it proves the replay logic before Task 25's export.
#[test]
fn replay_local_export() {
    let Ok(path) = std::env::var("MCP_GATE_DIFF_LOCAL_EXPORT") else {
        return;
    };
    let text = fs::read_to_string(&path).expect("read the local export");
    secret_scan(&text);
    let doc: Value = serde_json::from_str(&text).expect("parse");
    assert_eq!(doc["version"].as_u64(), Some(EXPORT_VERSION));
    let ph = placeholders();
    let base =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("diff-local-{}", std::process::id()));
    let mut n = 0usize;
    for sc in doc["scenarios"].as_array().expect("scenarios") {
        let sc = sc.as_object().expect("scenario");
        if sc["expect"] == "exit" {
            replay_exit(sc, &base, &ph);
            n += 1;
        }
    }
    let _ = fs::remove_dir(&base);
    eprintln!("diff_fixed: {n} exit scenarios of {path} replayed");
}

#[test]
fn stamp_and_keygen_shapes() {
    assert_eq!(stamp("2026/12/27 10:11:12 mcp-gate: x"), "<ts> mcp-gate: x");
    assert_eq!(stamp("2026/12/27 10:11:12.123456 a"), "<ts> a");
    assert_eq!(stamp("mcp-gate: x"), "mcp-gate: x");
    let k = format!(
        "# created: 2026-12-27T10:11:12Z\n# public key: age1{}\nAGE-SECRET-KEY-1{}\n",
        "q".repeat(58),
        "Q".repeat(58)
    );
    assert_eq!(
        keygen_shape(&k),
        "# created: <RFC 3339 UTC>\n# public key: <age1 recipient>\n<AGE-SECRET-KEY-1 identity>\n"
    );
}
