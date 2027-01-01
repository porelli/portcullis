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
//!   counts, the file's sha256, the skipped scenarios' names) and its
//!   format version;
//! - runs the secret scan over the whole file: no `RDSECRET` marker, no
//!   fixture token, age identity, hub secret or private-key text, no
//!   `AGE-SECRET-KEY-1` identity;
//! - replays every `exit` scenario through the real binary
//!   (`CARGO_BIN_EXE_mcp-gate`): the tree rebuilt from the export (the
//!   placeholders put back from the committed fixtures), the env resolved
//!   as run.py's `NativeNet` / `ContainerNet` did, and the exit code,
//!   every stderr line (stamp as `<ts> `, the tree's paths as the run saw
//!   them) and stdout (keygen by shape) required back exactly;
//! - replays every `serve` scenario in this process (`diff_replay`):
//!   Rust fakes answer from the recorded fake answers, matched to the
//!   recorded requests; the answers, access-log lines, stderr and every
//!   request the gate sent a fake compared byte for byte (the run's random
//!   values paired by position, `diff_replay`'s doc). A container run's
//!   process facts (uid 10005, group 10001) are recreated as this
//!   process's own (the access log's group); its paths as the run saw them
//!   (`path_view`). Not replayable: `diff_replay::SKIP_GROUPS` and the
//!   scenarios with a `replay: false` step, whose names must be exactly
//!   `PINNED`'s list (`check_skips`).
//!
//! `replay_self_consistency` proves the replay itself: a scenario recorded
//! here against scripted fakes, then replayed on a fresh gate (new
//! session ids, cursor key, fake ports) must compare equal, and a changed
//! answer must not.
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
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

mod diff_replay;

/// The committed export: one of these (the .gz preferred).
const EXPORTS: [&str; 2] = [
    "tests/vectors/diff_fixed.json.gz",
    "tests/vectors/diff_fixed.json",
];

/// (CI run id, scenario count, step count, the file's sha256, the names of
/// the serve scenarios the replay skips — `SKIP_GROUPS`, `SKIP_SCENARIOS`
/// and those with a step marked `replay: false`, sorted —): set by Task 25
/// with the export,
/// the names from the replay's own `skipped` line, reviewed. A scenario
/// that newly stops replaying fails here rather than shrinking the proof.
type Pinned = (
    &'static str,
    usize,
    usize,
    &'static str,
    &'static [&'static str],
);
const PINNED: Option<Pinned> = Some((
    "53096209121",
    99,
    546,
    "441f14d5b435c4af10bf80138bae6abefaf71942677f175a437b0705cc18bf2d",
    &[
        "aggregate_list_changed_on_stream",
        "companion_server_requests_declared",
        "companion_server_requests_none",
        "companion_streaming",
        "companion_tool_unknown_id",
        "g28_disk_full",
        "logport_paging",
        "mint_ok",
        "mint_single_flight",
        "mint_slow_write",
        "pipeline_person_in_flight",
        "pipeline_refusals",
        "sdk_aggregate_20250618",
        "sdk_aggregate_20251125",
        "sdk_aggregate_20260728",
        "sdk_companion_20250618",
        "sdk_companion_20251125",
        "sdk_companion_20260728",
        "sdk_confirm_20250618",
        "sdk_confirm_20251125",
        "sdk_confirm_20260728",
    ],
));

const EXPORT_VERSION: u64 = 2;
const EXIT_WAIT: Duration = Duration::from_secs(20);

/// One replay at a time: the gate's log output is process-wide.
static REPLAY: Mutex<()> = Mutex::new(());

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixtures_dir() -> PathBuf {
    crate_dir().join("tests/diff_harness_fixtures")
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

/// The committed fixtures' secrets and the scenarios' own: placeholder →
/// literal.
fn placeholders() -> BTreeMap<String, String> {
    diff_replay::placeholders(&fixtures_dir())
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

/// A tree file's text with its placeholders put back. A tree file never
/// holds a decrypted credential (the Hub's files hold age blobs).
fn unredact(s: &str, ph: &BTreeMap<String, String>) -> String {
    assert!(
        !s.contains("<credential:") && !s.contains("<caller-secret:"),
        "a tree file holds a credential placeholder: not replayable"
    );
    let mut out = s.to_owned();
    for (p, lit) in ph {
        out = out.replace(p.as_str(), lit);
    }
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
            } else if let Some(b) = f.get("blob") {
                diff_replay::blob(b)
            } else {
                panic!("{rel}: stored by sha256 only, not replayable");
            };
            // The gate files' expiring times: a year from now (calendar).
            fs::write(&p, diff_replay::expiring_from_now(rel, data)).expect("tree file");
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
    /// What this replay put where the run had its own value (live →
    /// recorded): a container run's `{busy}` port.
    view: Vec<(String, String)>,
    _busy: TcpListener,
}

/// run.py's env: NativeNet's explicit paths and URLs, or ContainerNet's
/// (the image's default paths, mapped onto this tree; `{busy}` = a port a
/// holder listens on — ContainerNet's `:8093` in the holder's namespace,
/// here a loopback listener shown as `:8093` —, `{closed}` =
/// 127.0.0.1:8081, the values that run used).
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
    let mut view = Vec::new();
    let (b, c) = if container {
        view.push((busy_addr.clone(), ":8093".to_owned()));
        (busy_addr, "127.0.0.1:8081".to_owned())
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
        view,
        _busy: busy,
    }
}

/// The run's view of this tree's paths (live → recorded pairs).
fn path_pairs(sc: &Map<String, Value>, root: &Path) -> Vec<(String, String)> {
    let r = root.display().to_string();
    if sc["mode"] == "container" {
        vec![
            (format!("{r}/hub_data"), "/hub-data".to_owned()),
            (
                format!("{r}/secrets"),
                "/run/portcullis/mcp-gate".to_owned(),
            ),
            (format!("{r}/data"), "/data".to_owned()),
        ]
    } else {
        vec![(r, "<tree>".to_owned())]
    }
}

fn path_view(s: &str, sc: &Map<String, Value>, root: &Path) -> String {
    let mut out = s.to_owned();
    for (a, b) in path_pairs(sc, root) {
        out = out.replace(&a, &b);
    }
    out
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

/// A container run's `serve` start-up, in this process: the access log's
/// group this process's own, as group 10001 was the container's (the
/// binary's default group isn't this host's). → (exit, stderr lines).
fn exit_in_process(env: &Env) -> (Value, Vec<String>) {
    let cap = diff_replay::Capture::default();
    gocompat::log::set_output(Some(Box::new(cap.clone())));
    let mut vars = env.vars.clone();
    vars.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());
    let code = match diff_replay::start_gate(&vars, 1) {
        Ok(live) => {
            live.stop();
            Value::from("running")
        }
        Err(e) => {
            gocompat::log::printf(&format!("mcp-gate: {e}"));
            Value::from(1)
        }
    };
    gocompat::log::set_output(None);
    // The stop's own lines aren't the start-up's: up to `listening on`.
    let mut lines = cap.lines();
    if code == "running" {
        if let Some(i) = lines
            .iter()
            .position(|l| l.contains("mcp-gate: listening on "))
        {
            lines.truncate(i + 1);
        }
    }
    (code, lines)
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
    let view = |l: &str| {
        let mut s = path_view(&stamp(l), sc, &root);
        for (a, b) in &env.view {
            s = s.replace(a, b);
        }
        // gocompat's errno texts are Linux's (the image's): on a macOS dev
        // host EADDRINUSE is errno 48, Linux's ECHRNG text (PORTING's E8
        // note; tests/main.rs `in_use`). Linux, CI's host, reads the run's.
        if !cfg!(target_os = "linux") {
            s = s.replace(
                ": bind: link number out of range",
                ": bind: address already in use",
            );
        }
        redact(&s, ph)
    };
    let want = sc["startup"].as_object().expect("startup");
    let want_err: Vec<String> = want["stderr"]
        .as_array()
        .expect("stderr")
        .iter()
        .map(|l| l.as_str().expect("line").to_owned())
        .collect();
    if sc["mode"] == "container" && args.is_empty() {
        let (code, lines) = {
            let _one = REPLAY
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            exit_in_process(&env)
        };
        let mut got: Vec<String> = lines.iter().map(|l| view(l)).collect();
        // The image's defaults where the scenario set no address.
        let sc_env = sc["env"].as_object().expect("env");
        for (k, dflt, what) in [
            ("MCP_GATE_LISTEN", ":8080", "listening on "),
            ("MCP_GATE_LOG_LISTEN", ":8092", "log port on "),
        ] {
            if let (false, Some(live)) = (sc_env.contains_key(k), env.vars.get(k)) {
                let (from, to) = (format!("{what}{live}"), format!("{what}{dflt}"));
                got = got.into_iter().map(|l| l.replace(&from, &to)).collect();
            }
        }
        assert_eq!(want.get("exit"), Some(&code), "{name}: exit code");
        assert_eq!(got, want_err, "{name}: stderr");
        drop(env);
        fs::remove_dir_all(&root).expect("remove the case's tree");
        return;
    }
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
    let got_err: Vec<String> = stderr.lines().map(view).collect();
    assert_eq!(want.get("exit"), Some(&code), "{name}: exit code");
    assert_eq!(got_err, want_err, "{name}: stderr");
    if let Some(w) = want.get("stdout") {
        let got = keygen_shape(&redact(&path_view(&stdout, sc, &root), ph));
        assert_eq!(Some(got.as_str()), w.as_str(), "{name}: stdout");
    }
    drop(env);
    fs::remove_dir_all(&root).expect("remove the case's tree");
}

// --- the serve replay ------------------------------------------------------------------------

/// What one phase of a live run gave (normalised: this run's paths, URLs
/// and listen addresses as the recorded run's, redacted; the random
/// values still this run's unless mapped).
#[derive(Debug, Default, Clone)]
struct Obs {
    got: Option<diff_replay::Got>,
    access: Vec<String>,
    stderr: Vec<String>,
}

/// A recorded phase: what the export says the run got.
struct Want<'a> {
    name: String,
    answer: Option<&'a Map<String, Value>>,
    access: Vec<String>,
    stderr: Vec<String>,
}

fn host_port(url: &str) -> String {
    url.split("://")
        .nth(1)
        .unwrap_or_default()
        .split('/')
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn url_path(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or_default();
    rest.find('/')
        .map(|i| rest[i..].to_owned())
        .unwrap_or_default()
}

fn lines_of(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|x| diff_replay::text(&diff_replay::blob(x)))
                .collect()
        })
        .unwrap_or_default()
}

/// The answer's text the random values are paired over (headers, body).
fn answer_text(status: &str, headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    let mut b = format!("{status}\n").into_bytes();
    for (k, v) in headers {
        if !diff_replay::fold_eq(k, "date") {
            b.extend_from_slice(format!("{k}: {v}\n").as_bytes());
        }
    }
    b.push(b'\n');
    b.extend_from_slice(body);
    b
}

fn want_answer(a: &Map<String, Value>) -> (String, Vec<(String, String)>, Vec<u8>, String) {
    let headers = a["headers"]
        .as_array()
        .map(|hs| {
            hs.iter()
                .map(|p| {
                    (
                        p[0].as_str().unwrap_or_default().to_owned(),
                        p[1].as_str().unwrap_or_default().to_owned(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    (
        a["status_line"].as_str().unwrap_or_default().to_owned(),
        headers,
        match want_hashed(a) {
            // Compared by its sha256 and length (`want_hashed`).
            Some(_) => Vec::new(),
            None => diff_replay::blob(a.get("body").unwrap_or(&Value::Null)),
        },
        a["end"].as_str().unwrap_or_default().to_owned(),
    )
}

/// A recorded answer body held only as its sha256 and length (the
/// aggregate caps' ~6 MiB lists): the live body is compared by those.
fn want_hashed(a: &Map<String, Value>) -> Option<(String, usize)> {
    diff_replay::hashed(a.get("body").unwrap_or(&Value::Null))
}

/// The serve replay of one scenario (`steps`: its export steps, in
/// order). → every difference (empty = equal).
/// scenarios/reloads.py `WAIT`.
const RELOAD_WAIT: Duration = Duration::from_millis(2500);

fn replay_serve(
    sc: &Map<String, Value>,
    steps: &[&Map<String, Value>],
    fakes: &diff_replay::Fakes,
    base: &Path,
    ph: &BTreeMap<String, String>,
) -> Vec<String> {
    use diff_replay::{apply, Role};
    let name = sc["name"].as_str().expect("name").to_owned();
    let root = base.join(&name);
    build_tree(&root, sc["tree"].as_object().expect("tree"), ph);
    let mut env = resolve_env(sc, &root);
    let urls = sc["urls"].as_object().expect("urls");
    let (rec_jwks, rec_hub) = (
        urls["jwks"].as_str().expect("jwks").to_owned(),
        urls["hub"].as_str().expect("hub").to_owned(),
    );
    let sc_env = sc["env"].as_object().expect("env");
    if !sc_env.contains_key("MCP_GATE_JWKS_URL") {
        env.vars.insert(
            "MCP_GATE_JWKS_URL".to_owned(),
            format!("http://127.0.0.1:{}{}", fakes.jwks, url_path(&rec_jwks)),
        );
    }
    if !sc_env.contains_key("MCP_GATE_HUB_URL") {
        env.vars.insert(
            "MCP_GATE_HUB_URL".to_owned(),
            format!("http://127.0.0.1:{}", fakes.hub),
        );
    }
    // live → recorded: the fakes' addresses, the paths, the listeners.
    let container = sc["mode"] == "container";
    let mut norm: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (
            format!("127.0.0.1:{}", fakes.jwks).into_bytes(),
            host_port(&rec_jwks).into_bytes(),
        ),
        (
            format!("127.0.0.1:{}", fakes.hub).into_bytes(),
            host_port(&rec_hub).into_bytes(),
        ),
    ];
    for (a, b) in path_pairs(sc, &root).into_iter().chain(env.view.clone()) {
        norm.push((a.into_bytes(), b.into_bytes()));
    }
    for (k, dflt, own) in [
        ("MCP_GATE_LISTEN", ":8080", "<listen>"),
        ("MCP_GATE_LOG_LISTEN", ":8092", "<log-listen>"),
    ] {
        if let (false, Some(live)) = (sc_env.contains_key(k), env.vars.get(k)) {
            let to = if container { dflt } else { own };
            norm.push((live.clone().into_bytes(), to.as_bytes().to_vec()));
        }
    }
    norm.extend(diff_replay::redaction(ph));
    let unred = diff_replay::unredaction(ph);

    // The recorded fake answers, by phase.
    let n = steps.len();
    let mut recorded = Vec::new();
    let startup = sc["startup"].as_object().expect("startup");
    for (role, rec, ans) in diff_replay::export_transcripts(&startup["transcripts"]) {
        recorded.push((role, 0, rec, ans));
    }
    for (i, st) in steps.iter().enumerate() {
        for (role, rec, ans) in diff_replay::export_transcripts(&st["transcripts"]) {
            recorded.push((role, i + 1, rec, ans));
        }
    }
    let end = sc.get("end").and_then(Value::as_object);
    if let Some(e) = end {
        for (role, rec, ans) in diff_replay::export_transcripts(&e["transcripts"]) {
            recorded.push((role, n + 1, rec, ans));
        }
    }
    fakes.reset(recorded, None);
    let mut subs = diff_replay::Subs::default();
    fakes.set_norm(norm.clone(), &subs);

    let mut wants = vec![Want {
        name: "<startup>".to_owned(),
        answer: None,
        access: lines_of(&startup["access"]),
        stderr: lines_of(&startup["stderr"]),
    }];
    let mut obs = Vec::new();
    let mut diffs = Vec::new();
    let cap = diff_replay::Capture::default();
    gocompat::log::set_output(Some(Box::new(cap.clone())));
    let data = root.join("data");
    let mut taken = (0usize, 0usize); // access lines, stderr lines
    let take = |subs: &diff_replay::Subs, taken: &mut (usize, usize)| {
        let mut pairs = norm.clone();
        pairs.extend(subs.back.iter().cloned());
        let acc = diff_replay::read_access(&data);
        let err = cap.lines();
        let a: Vec<String> = acc[taken.0.min(acc.len())..]
            .iter()
            .map(|l| diff_replay::access_line(&diff_replay::text(&apply(l.as_bytes(), &pairs))))
            .collect();
        let e: Vec<String> = err[taken.1.min(err.len())..]
            .iter()
            .map(|l| diff_replay::text(&apply(stamp(l).as_bytes(), &pairs)))
            .collect();
        *taken = (acc.len(), err.len());
        (a, e)
    };
    // run.py's `t0` (just before the gate starts): each step's `t` is
    // when it was sent, after its `before` (a reload's write and its
    // 2.5 s, a throttle's 62 s), which the export keeps only as `t`.
    let t0 = Instant::now();
    let live = match diff_replay::start_gate(&env.vars, fakes.companion) {
        Ok(l) => l,
        Err(e) => {
            gocompat::log::set_output(None);
            let _ = fs::remove_dir_all(&root);
            return vec![format!("{name}: the gate didn't start: {}", redact(&e, ph))];
        }
    };
    thread::sleep(Duration::from_millis(300));
    diff_replay::settle(&data, fakes, Duration::from_secs(4));
    let (a, e) = take(&subs, &mut taken);
    obs.push(Obs {
        got: None,
        access: a,
        stderr: e,
    });
    let phase_diffs = |phase: usize, label: &str, diffs: &mut Vec<String>| {
        let (l, r, unmatched) = fakes.phase_view(phase);
        for d in diff_replay::transcripts_differ(&l, &r) {
            diffs.push(format!("{name} {label}: {d}"));
        }
        for u in unmatched {
            diffs.push(format!("{name} {label}: no recorded answer for {u}"));
        }
    };
    phase_diffs(0, "<startup>", &mut diffs);
    for (i, st) in steps.iter().enumerate() {
        let sname = st["name"].as_str().unwrap_or("?").to_owned();
        fakes.set_phase(i + 1);
        let mut send_at = t0 + Duration::from_secs_f64(st["t"].as_f64().unwrap_or(0.0));
        if let Some(ch) = st.get("tree_changes").and_then(Value::as_object) {
            for (rel, f) in ch {
                diff_replay::write_tree_entry(&root, rel, f.as_object(), &unred);
            }
            // Every `before` that rewrites the tree waits 2.5 s after the
            // write (scenarios/reloads.py `WAIT`, aggregate.py
            // `_drop_grafana`'s step): past the gate's 1 s poll.
            send_at = send_at.max(Instant::now() + RELOAD_WAIT);
        }
        let now = Instant::now();
        if send_at > now {
            thread::sleep(send_at - now);
        }
        let meta = st.get("meta").and_then(Value::as_object);
        let secs = |k: &str, d: f64| {
            Duration::from_secs_f64(
                meta.and_then(|m| m.get(k))
                    .and_then(Value::as_f64)
                    .unwrap_or(d),
            )
        };
        let mut got = None;
        let input = diff_replay::blob(st.get("input").unwrap_or(&Value::Null));
        if !input.is_empty() {
            let raw = apply(&apply(&input, &unred), &subs.forward());
            let target = meta.and_then(|m| m.get("target")).and_then(Value::as_str);
            let addr = if target == Some("log") {
                live.log_addr.clone().unwrap_or_default()
            } else {
                live.addr.clone()
            };
            let g = diff_replay::exchange(&addr, &raw, secs("timeout", 20.0), secs("linger", 0.5));
            got = Some(g);
        }
        let w = secs("wait", 0.0);
        if !w.is_zero() {
            thread::sleep(w);
        }
        diff_replay::settle(&data, fakes, Duration::from_secs(4));
        // The run's random values: what the fakes paired, then the answer's.
        let learned = fakes.learned();
        for p in learned.back {
            if !subs.back.iter().any(|(a, _)| *a == p.0) {
                subs.back.push(p);
            }
        }
        let answer = st.get("answer").and_then(Value::as_object);
        if let (Some(g), Some(a)) = (&got, answer) {
            let (ws, wh, wb, _) = want_answer(a);
            // A hashed body pairs nothing: only the status and headers.
            let live_body: &[u8] = if want_hashed(a).is_some() {
                &[]
            } else {
                &g.body
            };
            let live_text = apply(&answer_text(&g.status_line, &g.headers, live_body), &norm);
            subs.learn(&answer_text(&ws, &wh, &wb), &live_text);
        }
        fakes.set_norm(norm.clone(), &subs);
        let (a, e) = take(&subs, &mut taken);
        obs.push(Obs {
            got,
            access: a,
            stderr: e,
        });
        wants.push(Want {
            name: sname.clone(),
            answer,
            access: lines_of(&st["files"]["access"]),
            stderr: lines_of(&st["stderr"]),
        });
        phase_diffs(i + 1, &sname, &mut diffs);
    }
    fakes.set_phase(n + 1);
    live.stop();
    diff_replay::settle(&data, fakes, Duration::from_secs(2));
    let (a, e) = take(&subs, &mut taken);
    gocompat::log::set_output(None);
    if let Some(end) = end {
        obs.push(Obs {
            got: None,
            access: a,
            stderr: e,
        });
        wants.push(Want {
            name: "<end>".to_owned(),
            answer: None,
            access: lines_of(&end["access"]),
            stderr: lines_of(&end["stderr"]),
        });
        phase_diffs(n + 1, "<end>", &mut diffs);
    }
    let mut pairs = norm.clone();
    pairs.extend(subs.back.iter().cloned());
    for (o, w) in obs.iter().zip(wants.iter()) {
        let label = format!("{name} {}", w.name);
        if let (Some(g), Some(a)) = (&o.got, w.answer) {
            let (ws, wh, wb, we) = want_answer(a);
            let gs = diff_replay::text(&apply(g.status_line.as_bytes(), &pairs));
            if gs != ws {
                diffs.push(format!("{label}: status {gs:?}, recorded {ws:?}"));
            }
            let strip = |hs: &[(String, String)], live: bool| -> Vec<(String, String)> {
                hs.iter()
                    .filter(|(k, _)| !diff_replay::fold_eq(k, "date"))
                    .map(|(k, v)| {
                        let v = if live {
                            diff_replay::text(&apply(v.as_bytes(), &pairs))
                        } else {
                            v.clone()
                        };
                        (k.clone(), v)
                    })
                    .collect()
            };
            let (gh, rh) = (strip(&g.headers, true), strip(&wh, false));
            if gh != rh {
                diffs.push(format!("{label}: headers {gh:?}, recorded {rh:?}"));
            }
            let gb = apply(&g.body, &pairs);
            if let Some((sha, len)) = want_hashed(a) {
                let got = (hex::encode(Sha256::digest(&gb)), gb.len());
                if got != (sha.clone(), len) {
                    diffs.push(format!(
                        "{label}: body differs (sha256 {}, {} bytes; recorded sha256 {sha}, {len} bytes):\n{}",
                        got.0,
                        got.1,
                        clip(&gb)
                    ));
                }
            } else if gb != wb {
                diffs.push(format!(
                    "{label}: body differs ({} bytes, recorded {}):\n{}\nrecorded:\n{}",
                    gb.len(),
                    wb.len(),
                    clip(&gb),
                    clip(&wb)
                ));
            }
            if g.end != we {
                diffs.push(format!("{label}: end {:?}, recorded {we:?}", g.end));
            }
        }
        let wa: Vec<String> = w
            .access
            .iter()
            .map(|l| diff_replay::access_line(l))
            .collect();
        if !access_equal(&o.access, &wa) {
            diffs.push(format!(
                "{label}: access lines {:?}, recorded {wa:?}",
                o.access
            ));
        }
        if o.stderr != w.stderr {
            diffs.push(format!(
                "{label}: stderr {:?}, recorded {:?}",
                o.stderr, w.stderr
            ));
        }
    }
    let _ = Role::Jwks;
    drop(env);
    let _ = fs::remove_dir_all(&root);
    diffs
}

/// A step's access lines against the recorded ones: in order, except
/// that the lines of one aggregate fan-out (a run of `"via":"aggregate"`
/// lines) interleave across upstreams as their answers come — in the
/// Go run as here —, so each upstream's lines keep their order and the
/// run's lines are the same multiset.
fn access_equal(live: &[String], rec: &[String]) -> bool {
    fn runs(ls: &[String]) -> Vec<Vec<&String>> {
        let mut out: Vec<Vec<&String>> = Vec::new();
        let mut in_agg = false;
        for l in ls {
            let agg = l.contains("\"via\":\"aggregate\"");
            if agg && in_agg {
                out.last_mut().expect("a run").push(l);
            } else {
                out.push(vec![l]);
            }
            in_agg = agg;
        }
        out
    }
    fn by_resource<'a>(run: &[&'a String]) -> BTreeMap<String, Vec<&'a String>> {
        let mut m: BTreeMap<String, Vec<&String>> = BTreeMap::new();
        for l in run {
            let r = serde_json::from_str::<Value>(l)
                .ok()
                .and_then(|v| v["resource"].as_str().map(str::to_owned))
                .unwrap_or_default();
            m.entry(r).or_default().push(l);
        }
        m
    }
    let (a, b) = (runs(live), runs(rec));
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.len() == y.len() && by_resource(x) == by_resource(y))
}

fn clip(b: &[u8]) -> String {
    let t = diff_replay::text(b);
    if t.len() <= 2048 {
        return t;
    }
    let mut end = 2048;
    while !t.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &t[..end])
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
    let (run_id, n_sc, n_steps, sha, pinned_skips) = PINNED
        .expect("an export is committed: set PINNED (run id, counts, sha256, skipped scenarios)");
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

    let (exits, served, skipped) = replay_all(&doc, "diff-fixed");
    eprintln!(
        "diff_fixed: run {run_id}: {exits} exit scenarios replayed, {served} serve scenarios ({} steps) \
         replayed, {} skipped (groups {:?}, {} by name): {skipped:?}",
        steps.len(),
        skipped.len(),
        diff_replay::SKIP_GROUPS,
        diff_replay::SKIP_SCENARIOS.len()
    );
    check_skips(&skipped, pinned_skips);
}

/// The skipped scenarios are exactly the pinned ones (sorted, no
/// duplicates), never just as many.
fn check_skips(skipped: &[String], pinned: &[&str]) {
    let mut want: Vec<&str> = pinned.to_vec();
    want.sort_unstable();
    want.dedup();
    assert_eq!(
        want.len(),
        pinned.len(),
        "PINNED's skipped names repeat one"
    );
    let have: Vec<&str> = skipped.iter().map(String::as_str).collect();
    assert_eq!(have, want, "the skipped serve scenarios aren't PINNED's");
}

/// Every `SKIP_SCENARIOS` name is a serve scenario of the committed
/// export (once), so a stale name fails.
#[test]
fn skip_scenarios_exist() {
    let mut names: Vec<&str> = diff_replay::SKIP_SCENARIOS
        .iter()
        .map(|(n, _)| *n)
        .collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(
        names.len(),
        diff_replay::SKIP_SCENARIOS.len(),
        "a SKIP_SCENARIOS name repeats"
    );
    assert!(
        diff_replay::SKIP_SCENARIOS
            .iter()
            .all(|(_, why)| !why.is_empty()),
        "a SKIP_SCENARIOS entry without its reason"
    );
    let Some((_, text)) = load_export() else {
        assert!(
            std::env::var("MCP_GATE_DIFF_REQUIRE").as_deref() != Ok("1"),
            "MCP_GATE_DIFF_REQUIRE=1 and no tests/vectors/diff_fixed.json(.gz)"
        );
        return;
    };
    let doc: Value = serde_json::from_str(&text).expect("the export parses");
    let scs = doc["scenarios"].as_array().expect("scenarios");
    for n in names {
        let sc = scs
            .iter()
            .find(|s| s["name"].as_str() == Some(n))
            .unwrap_or_else(|| panic!("SKIP_SCENARIOS names {n:?}: not in the export"));
        assert_eq!(
            sc["expect"].as_str(),
            Some("serve"),
            "SKIP_SCENARIOS names {n:?}: not a serve scenario"
        );
    }
}

/// Every `REBUILT` entry rebuilds to its sha256 and length, and a value
/// that differs in either is refused (no export needed).
#[test]
fn rebuilt_values_match_their_sha256() {
    for r in &diff_replay::REBUILT {
        let b = diff_replay::rebuild(r);
        assert_eq!(
            (hex::encode(Sha256::digest(&b)), b.len()),
            (r.sha256.to_owned(), r.len),
            "{}",
            r.what
        );
        let v = serde_json::json!({"sha256": r.sha256, "len": r.len});
        assert_eq!(diff_replay::blob(&v), b, "{}", r.what);
        assert!(diff_replay::hashed(&v).is_none(), "{}: an input", r.what);
        let short = serde_json::json!({"sha256": r.sha256, "len": r.len - 1});
        assert!(
            std::panic::catch_unwind(|| diff_replay::blob(&short)).is_err(),
            "{}: a wrong length accepted",
            r.what
        );
    }
    let out = serde_json::json!({"sha256": "00", "len": 3});
    assert_eq!(diff_replay::hashed(&out), Some(("00".to_owned(), 3)));
    assert!(std::panic::catch_unwind(|| diff_replay::blob(&out)).is_err());
}

#[test]
fn skipped_set_is_exact() {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    check_skips(&s(&["a", "b"]), &["b", "a"]);
    for (have, pinned) in [
        (s(&["a"]), &["a", "b"][..]),
        (s(&["a", "c"]), &["a", "b"][..]),
        (s(&["a", "b", "c"]), &["a", "b"][..]),
        (s(&["a", "b"]), &["a", "b", "a"][..]),
    ] {
        let r = std::panic::catch_unwind(|| check_skips(&have, pinned));
        assert!(r.is_err(), "{have:?} vs {pinned:?} passed");
    }
}

/// Every scenario of an export: the exit ones through `replay_exit`, the
/// serve ones through `replay_serve`. → (exit, serve counts, the skipped
/// serve scenarios' names, sorted).
fn replay_all(doc: &Value, tag: &str) -> (usize, usize, Vec<String>) {
    let ph = placeholders();
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{tag}-{}", std::process::id()));
    let mut by_sc: BTreeMap<String, Vec<&Map<String, Value>>> = BTreeMap::new();
    for st in doc["steps"].as_array().expect("steps") {
        let st = st.as_object().expect("step");
        check_step(st);
        by_sc
            .entry(st["scenario"].as_str().expect("scenario").to_owned())
            .or_default()
            .push(st);
    }
    let (mut exits, mut served, mut skipped) = (0usize, 0usize, Vec::new());
    let mut diffs = Vec::new();
    let fakes = diff_replay::Fakes::start();
    for sc in doc["scenarios"].as_array().expect("scenarios") {
        let sc = sc.as_object().expect("scenario");
        let name = sc["name"].as_str().expect("name");
        match sc["expect"].as_str() {
            Some("exit") => {
                replay_exit(sc, &base, &ph);
                exits += 1;
            }
            Some("serve") => {
                let steps = by_sc.remove(name).unwrap_or_default();
                assert!(!steps.is_empty(), "serve scenario {name} without steps");
                if diff_replay::SKIP_GROUPS.contains(&sc["group"].as_str().unwrap_or_default())
                    || diff_replay::skip_scenario(name).is_some()
                    || steps.iter().any(|st| !diff_replay::replayable(st))
                {
                    skipped.push(name.to_owned());
                    continue;
                }
                let _one = REPLAY
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                diffs.extend(replay_serve(sc, &steps, &fakes, &base, &ph));
                served += 1;
            }
            other => panic!("expect {other:?}"),
        }
    }
    assert!(
        by_sc.is_empty(),
        "steps of no serve scenario: {:?}",
        by_sc.keys()
    );
    let _ = fs::remove_dir_all(&base);
    assert!(
        diffs.is_empty(),
        "{} difference(s) in the serve replay; the first:\n{}",
        diffs.len(),
        diffs
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n---\n")
    );
    skipped.sort();
    (exits, served, skipped)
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
    let (exits, served, skipped) = replay_all(&doc, "diff-local");
    eprintln!(
        "diff_fixed: {path}: {exits} exit, {served} serve scenarios replayed, {} skipped: {skipped:?}",
        skipped.len()
    );
}

/// The replay proves itself (no export needed): a scenario recorded here
/// — the gate in this process against scripted fakes (a 2025-11-25
/// companion paging its tools one at a time, the fixtures' JWKS) — then
/// replayed from that recording on a fresh gate (new session ids, a new
/// cursor key, other fake ports) compares equal; the same recording with
/// one byte of an answer changed doesn't.
#[test]
fn replay_self_consistency() {
    let _one = REPLAY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let doc = record_selftest("alice");
    let text = serde_json::to_string(&doc).expect("encode");
    secret_scan(&text);
    let ph = placeholders();
    let base =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("diff-self-{}", std::process::id()));
    let sc = doc["scenarios"][0].as_object().expect("scenario").clone();
    let steps: Vec<Map<String, Value>> = doc["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .map(|s| s.as_object().expect("step").clone())
        .collect();
    let refs: Vec<&Map<String, Value>> = steps.iter().collect();
    let fakes = diff_replay::Fakes::start();
    let diffs = replay_serve(&sc, &refs, &fakes, &base, &ph);
    assert!(
        diffs.is_empty(),
        "the replay of its own recording differs:\n{}",
        diffs.join("\n---\n")
    );
    // A changed answer byte (the call's text) must differ.
    let mut bad = steps.clone();
    let last = bad.last_mut().expect("a step");
    let body = last["answer"]["body"]
        .as_str()
        .expect("body")
        .replace("ok list_issues", "ok list_issueZ");
    last["answer"]["body"] = Value::from(body);
    let refs: Vec<&Map<String, Value>> = bad.iter().collect();
    let diffs = replay_serve(&sc, &refs, &fakes, &base, &ph);
    assert!(
        diffs.iter().any(|d| d.contains("body differs")),
        "a changed answer compared equal: {diffs:?}"
    );
    // A recorded upstream request the gate doesn't send must differ.
    let mut bad = steps.clone();
    let tr = &mut bad[2]["transcripts"]["companions"];
    let first = tr
        .as_object()
        .expect("companions")
        .keys()
        .next()
        .expect("a companion")
        .clone();
    let items = tr[&first].as_array_mut().expect("items");
    let mut extra = items[0].clone();
    extra["path"] = Value::from("/mcp/never-sent");
    items.push(extra);
    let refs: Vec<&Map<String, Value>> = bad.iter().collect();
    let diffs = replay_serve(&sc, &refs, &fakes, &base, &ph);
    assert!(
        diffs.iter().any(|d| d.contains("request not sent")),
        "a recorded request the gate never sent compared equal: {diffs:?}"
    );
    let _ = fs::remove_dir_all(&base);
}

/// Calendar: bob's session recorded today, its gate file then set to
/// expire bob (and everyone) a minute ago — the calendar past the contract
/// vector's 2027-03-31, as a replay of the committed export will be —
/// replays equal: the replay's tree moves the gate files' expiring times to
/// a year from now, and nothing else in the file.
#[test]
fn replay_moves_expiring_to_a_year_from_now() {
    let _one = REPLAY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let doc = record_selftest("bob");
    let ph = placeholders();
    let rel = "hub_data/mcp-gate.json";
    let mut sc = doc["scenarios"][0].as_object().expect("scenario").clone();
    let recorded = sc["tree"][rel]["text"]
        .as_str()
        .expect("gate file")
        .to_owned();
    let past = std::time::SystemTime::now() - Duration::from_secs(60);
    let past = gocompat::gotime::format_rfc3339(gocompat::gotime::Time::from_system_time(past));
    let mut g: Value = serde_json::from_str(&recorded).expect("gate file parses");
    let mut bob = 0;
    for r in g["resources"].as_array_mut().expect("resources") {
        if let Some(m) = r.get_mut("expiring").and_then(Value::as_object_mut) {
            bob += usize::from(m.contains_key("bob"));
            for t in m.values_mut() {
                *t = Value::from(past.clone());
            }
        }
    }
    assert!(bob > 0, "the contract vector expires bob somewhere");
    let expired = serde_json::to_string_pretty(&g).expect("encode") + "\n";
    sc["tree"][rel]["text"] = Value::from(expired.clone());
    // What the replay writes: the times a year from now, every other byte
    // as recorded.
    let moved = String::from_utf8(diff_replay::expiring_from_now(
        rel,
        unredact(&expired, &ph).into_bytes(),
    ))
    .expect("utf-8");
    let soon = std::time::SystemTime::now() + Duration::from_secs(364 * 86_400);
    let soon = gocompat::gotime::format_rfc3339(gocompat::gotime::Time::from_system_time(soon));
    let mg: Value = serde_json::from_str(&moved).expect("the moved file parses");
    let at = mg["resources"]
        .as_array()
        .expect("resources")
        .iter()
        .find_map(|r| r["expiring"]["bob"].as_str())
        .expect("bob's time")
        .to_owned();
    assert!(at > soon, "bob's time {at} is a year from now");
    assert_eq!(
        moved.replace(&at, &past),
        unredact(&expired, &ph),
        "only the expiring times move"
    );
    let steps: Vec<Map<String, Value>> = doc["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .map(|s| s.as_object().expect("step").clone())
        .collect();
    let refs: Vec<&Map<String, Value>> = steps.iter().collect();
    let base =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("diff-cal-{}", std::process::id()));
    let fakes = diff_replay::Fakes::start();
    let diffs = replay_serve(&sc, &refs, &fakes, &base, &ph);
    assert!(
        diffs.is_empty(),
        "bob's replay past his recorded expiry differs:\n{}",
        diffs.join("\n---\n")
    );
    let _ = fs::remove_dir_all(&base);
}

/// The scripted companion (fake_companion.py's shape): 2025-11-25
/// stateful, two tools paged one at a time (`page-<n>` cursors).
fn script_companion(rec: &diff_replay::Rec) -> diff_replay::FakeAns {
    use diff_replay::FakeAns;
    if rec.method == "DELETE" {
        return FakeAns::Http {
            status: 204,
            reason: "No Content".to_owned(),
            headers: Vec::new(),
            body: Some(Vec::new()),
            chunks: Vec::new(),
            end: "done".to_owned(),
        };
    }
    if rec.method != "POST" {
        return FakeAns::json(405, b"");
    }
    let msg: Value = serde_json::from_slice(&rec.body).unwrap_or(Value::Null);
    let method = msg["method"].as_str().unwrap_or_default();
    let id = msg.get("id").cloned();
    let mut extra = Vec::new();
    if method == "initialize" {
        extra.push(("Mcp-Session-Id".to_owned(), "gitea-gitea-s1".to_owned()));
    }
    let Some(id) = id else {
        return FakeAns::Http {
            status: 202,
            reason: "Accepted".to_owned(),
            headers: extra,
            body: Some(Vec::new()),
            chunks: Vec::new(),
            end: "done".to_owned(),
        };
    };
    let tools = [
        serde_json::json!({"name": "list_issues", "description": "d", "inputSchema": {"type": "object"}}),
        serde_json::json!({"name": "create_issue", "description": "d", "inputSchema": {"type": "object"}}),
    ];
    let result = match method {
        "initialize" => serde_json::json!({"protocolVersion": msg["params"]["protocolVersion"],
            "capabilities": {"tools": {"listChanged": false}, "resources": {}, "prompts": {}},
            "serverInfo": {"name": "gitea/gitea", "version": "1"}}),
        "tools/list" => {
            let start: usize = msg["params"]["cursor"]
                .as_str()
                .and_then(|c| c.strip_prefix("page-"))
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            let mut r =
                serde_json::json!({"tools": tools.get(start..start + 1).unwrap_or_default()});
            if start + 1 < tools.len() {
                r["nextCursor"] = Value::from(format!("page-{}", start + 1));
            }
            r
        }
        "tools/call" => serde_json::json!({"content": [{"type": "text",
            "text": format!("ok {}", msg["params"]["name"].as_str().unwrap_or_default())}]}),
        _ => serde_json::json!({}),
    };
    let body =
        serde_json::to_vec(&serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result}))
            .expect("encode");
    let mut headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
    headers.extend(extra);
    FakeAns::Http {
        status: 200,
        reason: "OK".to_owned(),
        headers,
        body: Some(body),
        chunks: Vec::new(),
        end: "done".to_owned(),
    }
}

fn fixture_text(rel: &str) -> String {
    fs::read_to_string(fixtures_dir().join(rel)).expect("a fixture")
}

/// The self-test's recording (run.py's export shape, version 2), `user`'s
/// session on gitea.
fn record_selftest(user: &str) -> Value {
    use diff_replay::{apply, Role};
    let ph = placeholders();
    let red = diff_replay::redaction(&ph);
    let keys: Value = serde_json::from_str(&fixture_text("keys.json")).expect("keys.json");
    let jwks_doc =
        serde_json::to_vec(&serde_json::json!({"keys": [keys["r1"]["jwk"], keys["e1"]["jwk"]]}))
            .expect("encode");
    let script: diff_replay::Script =
        Arc::new(move |role: Role, rec: &diff_replay::Rec| match role {
            Role::Jwks => diff_replay::FakeAns::json(200, &jwks_doc),
            Role::Hub => diff_replay::FakeAns::json(404, b"{}"),
            Role::Companion => script_companion(rec),
        });
    let fakes = diff_replay::Fakes::start();
    fakes.reset(Vec::new(), Some(script));
    // The tree: the contract gate file and the fixtures' credentials, as
    // fixtures.Tree writes them.
    let gate: Value = serde_json::from_str(
        &fs::read_to_string(crate_dir().join("tests/vectors/contract/mcp-gate.json"))
            .expect("contract"),
    )
    .expect("contract parses");
    let creds_fx: Value =
        serde_json::from_str(&fixture_text("credentials.json")).expect("credentials.json");
    let creds = serde_json::json!({"version": 1, "credentials": creds_fx["credentials"],
                                   "caller_secrets": creds_fx["caller_secrets"]});
    let file = |t: String, mode: &str| serde_json::json!({"mode": mode, "text": diff_replay::text(&apply(t.as_bytes(), &red))});
    let tree = serde_json::json!({
        "data": {"dir": true, "mode": "755"},
        "hub_data": {"dir": true, "mode": "755"},
        "secrets": {"dir": true, "mode": "755"},
        "hub_data/mcp-gate.json": file(serde_json::to_string_pretty(&gate).expect("encode") + "\n", "644"),
        "hub_data/mcp-credentials.json": file(serde_json::to_string_pretty(&creds).expect("encode") + "\n", "644"),
        "secrets/age.key": file(fixture_text("age.key"), "644"),
        "secrets/hub-secret": file(fixture_text("hub-secret"), "644"),
    });
    let urls = serde_json::json!({
        "jwks": format!("http://127.0.0.1:{}/realms/portcullis/protocol/openid-connect/certs", fakes.jwks),
        "hub": format!("http://127.0.0.1:{}", fakes.hub)});
    let mut sc = serde_json::json!({"name": "selftest", "group": "selftest", "expect": "serve",
        "mode": "native", "env": {}, "args": [], "urls": urls, "tree": tree, "log_port": false});
    let base =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("diff-rec-{}", std::process::id()));
    let root = base.join("selftest");
    build_tree(&root, sc["tree"].as_object().expect("tree"), &ph);
    let env = resolve_env(sc.as_object().expect("sc"), &root);
    let listen = env.vars["MCP_GATE_LISTEN"].clone();
    let mut own: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (root.display().to_string().into_bytes(), b"<tree>".to_vec()),
        (listen.clone().into_bytes(), b"<listen>".to_vec()),
    ];
    own.extend(red.clone());
    let cap = diff_replay::Capture::default();
    gocompat::log::set_output(Some(Box::new(cap.clone())));
    let live =
        diff_replay::start_gate(&env.vars, fakes.companion).expect("the self-test gate starts");
    let data = root.join("data");
    thread::sleep(Duration::from_millis(300));
    diff_replay::settle(&data, &fakes, Duration::from_secs(4));
    let mut taken = (0usize, 0usize);
    let take = |taken: &mut (usize, usize)| {
        let acc = diff_replay::read_access(&data);
        let err = cap.lines();
        let a: Vec<Value> = acc[taken.0..]
            .iter()
            .map(|l| Value::from(diff_replay::text(&apply(l.as_bytes(), &own))))
            .collect();
        let e: Vec<Value> = err[taken.1..]
            .iter()
            .map(|l| Value::from(diff_replay::text(&apply(stamp(l).as_bytes(), &own))))
            .collect();
        *taken = (acc.len(), err.len());
        (a, e)
    };
    let (a, e) = take(&mut taken);
    sc["startup"] = serde_json::json!({"stderr": e, "access": a,
        "transcripts": diff_replay::to_export_transcripts(&fakes.phase_records(0), &red)});
    let tok = serde_json::from_str::<Value>(&fixture_text("tokens.json")).expect("tokens")
        ["tokens"][format!("{user}_gitea")]["token"]
        .as_str()
        .expect("token")
        .to_owned();
    let post = |body: &Value, sid: Option<&str>, version: bool| -> Vec<u8> {
        let b = serde_json::to_vec(body).expect("encode");
        let mut h = format!(
            "POST /mcp HTTP/1.1\r\nHost: gitea.example.com\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
        );
        if version {
            h.push_str("Mcp-Protocol-Version: 2025-11-25\r\n");
        }
        if let Some(s) = sid {
            h.push_str(&format!("Mcp-Session-Id: {s}\r\n"));
        }
        h.push_str(&format!("Content-Length: {}\r\n\r\n", b.len()));
        let mut out = h.into_bytes();
        out.extend_from_slice(&b);
        out
    };
    let mut steps = Vec::new();
    let mut sid = String::new();
    let mut cursor = String::new();
    let names = ["initialize", "initialized", "page1", "page2", "call"];
    for (i, sname) in names.iter().enumerate() {
        fakes.set_phase(i + 1);
        let raw = match *sname {
            "initialize" => post(
                &serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "diff", "version": "1"}}}),
                None,
                false,
            ),
            "initialized" => post(
                &serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                Some(&sid),
                true,
            ),
            "page1" => post(
                &serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                Some(&sid),
                true,
            ),
            "page2" => post(
                &serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {"cursor": cursor}}),
                Some(&sid),
                true,
            ),
            _ => post(
                &serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "list_issues", "arguments": {}}}),
                Some(&sid),
                true,
            ),
        };
        let g = diff_replay::exchange(
            &live.addr,
            &raw,
            Duration::from_secs(20),
            Duration::from_millis(500),
        );
        if *sname == "initialize" {
            sid = g
                .headers
                .iter()
                .find(|(k, _)| diff_replay::fold_eq(k, "mcp-session-id"))
                .map(|(_, v)| v.clone())
                .expect("a session id");
        }
        if *sname == "page1" {
            // An event stream (the gate's answer to a 2025-11-25 POST).
            let t = diff_replay::text(&g.body);
            let data = t
                .lines()
                .find_map(|l| l.strip_prefix("data: "))
                .unwrap_or(t.as_str());
            let v: Value = serde_json::from_str(data).unwrap_or_else(|e| {
                panic!(
                    "page1 parses ({e}): {} {:?} {}",
                    g.status_line,
                    g.headers,
                    diff_replay::text(&apply(&g.body, &own))
                )
            });
            cursor = v["result"]["nextCursor"]
                .as_str()
                .expect("a cursor")
                .to_owned();
        }
        diff_replay::settle(&data, &fakes, Duration::from_secs(4));
        let (a, e) = take(&mut taken);
        let hs: Vec<Value> = g
            .headers
            .iter()
            .map(|(k, v)| serde_json::json!([k, v]))
            .collect();
        steps.push(serde_json::json!({
            "scenario": "selftest", "name": sname, "t": 0, "meta": {"timeout": 20.0, "wait": 0.0, "linger": 0.5, "target": "main"},
            "input": diff_replay::text(&apply(&raw, &red)),
            "answer": {"status_line": g.status_line, "headers": hs, "body": diff_replay::text(&apply(&g.body, &own)),
                       "body_len": g.body.len(), "end": g.end},
            "sse": [], "transcripts": diff_replay::to_export_transcripts(&fakes.phase_records(i + 1), &red),
            "files": {"access": a}, "stderr": e}));
    }
    fakes.set_phase(names.len() + 1);
    live.stop();
    diff_replay::settle(&data, &fakes, Duration::from_secs(2));
    let (a, e) = take(&mut taken);
    gocompat::log::set_output(None);
    sc["end"] = serde_json::json!({"exit": 0, "stderr": e, "access": a,
        "transcripts": diff_replay::to_export_transcripts(&fakes.phase_records(names.len() + 1), &red)});
    drop(env);
    let _ = fs::remove_dir_all(&base);
    serde_json::json!({"version": EXPORT_VERSION, "run_id": "self", "seed": "1", "mode": "native",
        "scenarios": [sc], "steps": steps, "counts": {"scenarios": 1, "steps": names.len()}})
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
