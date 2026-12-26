#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

//! internal/config's store (store.go): the ports of config_test.go's
//! store tests, the oracle's build cases (`creds_file.json.gz` "build")
//! and the Rust-only checks (stamps follow symlinks, a refused file drops
//! the last good one and logs once, errors never echo a plaintext).

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{write_file, Scratch};
use mcp_gate::age::{self, Identity};
use mcp_gate::config::{self, store, CredKey, Store, CREDS_FILE, GATE_FILE};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

fn sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn gate_vector() -> Vec<u8> {
    fs::read(common::vectors().join("contract/mcp-gate.json")).expect("vector")
}

struct Lines(Arc<Mutex<Vec<String>>>);

impl Lines {
    fn new() -> (Lines, config::Log) {
        let l = Arc::new(Mutex::new(Vec::new()));
        let l2 = Arc::clone(&l);
        (
            Lines(l),
            Arc::new(move |s: &str| l2.lock().unwrap().push(s.to_string())),
        )
    }
    fn get(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

fn builds() -> Map<String, Value> {
    common::load_obj_gz("oracle/creds_file.json.gz")
}

fn build_case<'a>(v: &'a Map<String, Value>, name: &str) -> &'a Value {
    v["build"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["name"] == name)
        .unwrap_or_else(|| panic!("no build case {name}"))
}

fn ident(v: &Map<String, Value>, which: &str) -> Option<Identity> {
    match which {
        "gate" => {
            Some(age::parse_identities(v["gate_identity"].as_str().unwrap().as_bytes()).unwrap())
        }
        "other" => {
            Some(age::parse_identities(v["other_identity"].as_str().unwrap().as_bytes()).unwrap())
        }
        "none" => None,
        _ => panic!("identity {which}"),
    }
}

/// The case's files into `dir` (a directory where `<key>_dir` is set).
fn lay_out(dir: &Path, c: &Value) {
    for (key, name) in [
        ("gate", GATE_FILE),
        ("creds", CREDS_FILE),
        ("attrs", config::ATTRS_FILE),
    ] {
        let p = dir.join(name);
        if c[format!("{key}_dir")] == true {
            fs::create_dir(&p).unwrap();
        } else if let Some(segs) = c.get(key) {
            fs::write(&p, common::input(segs)).unwrap();
        }
    }
}

fn paths(dir: &Path) -> [PathBuf; 3] {
    [
        dir.join(GATE_FILE),
        dir.join(CREDS_FILE),
        dir.join(config::ATTRS_FILE),
    ]
}

/// build()'s outcome as the generator writes it.
fn outcome(sn: &config::Snapshot, log: Vec<String>) -> Value {
    let mut o = Map::new();
    o.insert("off".into(), json!(sn.off));
    o.insert("file".into(), json!(sn.file.is_some()));
    o.insert("attrs".into(), json!(sn.attrs.is_some()));
    if let Some(e) = &sn.err {
        o.insert("err".into(), json!(e));
    }
    if let Some(f) = &sn.file {
        o.insert("file_sha256".into(), json!(sha(&f.encode())));
    }
    let creds: Vec<Value> = sn
        .creds
        .iter()
        .map(|(k, c)| {
            json!({
                "instance": k.instance, "companion": k.companion, "user": k.user,
                "id": c.id, "minted_at": gocompat::gotime::format_rfc3339_nano(c.minted_at),
                "secret_sha256": sha(c.secret.expose().as_bytes()),
                "string": c.to_string(),
            })
        })
        .collect();
    o.insert("creds".into(), Value::Array(creds));
    let secrets: Map<String, Value> = sn
        .secrets
        .iter()
        .map(|(r, s)| (r.clone(), json!(sha(s.expose().as_bytes()))))
        .collect();
    o.insert("secrets".into(), Value::Object(secrets));
    if let Some(a) = &sn.attrs {
        let qs = [
            ("gitea.example.com", "alice"),
            ("grafana.example.com", "alice"),
            ("grafana.example.com", "bob"),
        ];
        let hs: Vec<Value> = qs
            .iter()
            .map(|(h, u)| {
                Value::Array(
                    a.headers(h, u)
                        .into_iter()
                        .map(|x| json!([x.name, x.value]))
                        .collect(),
                )
            })
            .collect();
        o.insert("headers".into(), Value::Array(hs));
    }
    o.insert("log".into(), json!(log));
    Value::Object(o)
}

/// The oracle's build cases: one store read of the three files each. Rust's
/// outcome must be one of Go's (D3: several only where Go walks a map,
/// e.g. "creds empty object" names any of the three missing fields).
#[test]
fn store_build_vectors() {
    let v = builds();
    let mut m = common::Mismatches::default();
    let mut multi = 0;
    for c in v["build"].as_array().unwrap() {
        m.checked();
        let name = c["name"].as_str().unwrap();
        let outs = c["outcomes"].as_array().expect("outcomes");
        assert!(!outs.is_empty(), "{name}: no outcome");
        if outs.len() > 1 {
            multi += 1;
        }
        let d = Scratch::new("build");
        lay_out(d.path(), c);
        let id = ident(&v, c["identity"].as_str().unwrap());
        let (lines, log) = Lines::new();
        let sn = store::build(&paths(d.path()), id.as_ref(), &log);
        let got = outcome(&sn, lines.get());
        if !outs.contains(&got) {
            m.add(format!("{name}: got {got}, want one of {outs:?}"));
        }
    }
    assert!(multi >= 1, "the D3 build case lost its outcome set");
    m.finish("store_build_vectors");
}

/// Every refused build case: the error and the log name no plaintext,
/// no ciphertext and no identity; a credential prints without its secret.
#[test]
fn creds_errors_never_echo_plaintext() {
    let v = builds();
    let mut errs = 0;
    let mut probes = 0;
    for c in v["build"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let d = Scratch::new("leak");
        lay_out(d.path(), c);
        let id = ident(&v, c["identity"].as_str().unwrap());
        let (lines, log) = Lines::new();
        let s = Store::open_with_log(d.path(), id, log).unwrap();
        let sn = s.current();
        let mut text: Vec<String> = lines.get();
        text.extend(sn.err.clone());
        text.push(format!("{sn:?}"));
        for (k, cr) in &sn.creds {
            text.push(format!("{cr} {cr:?} {k:?}"));
            let p = cr.secret.expose();
            // Every generator plaintext holds the marker but "one byte"'s.
            assert!(
                p.contains("RDSECRET6") || p == "a",
                "{name}: fixture marker"
            );
        }
        for sec in sn.secrets.values() {
            text.push(format!("{sec} {sec:?}"));
        }
        // A probe of each armored file's body. The first base64 characters
        // encode age's fixed "age-encryption.org/v1" header line, the same
        // in every file, so the probe is the first 40 characters that
        // encode body bytes only: past the header's `--- <mac>` line (the
        // 16-byte nonce and the payload, at least 32 bytes). An armor with
        // no body (the contract vector's placeholder) is skipped: it never
        // decrypts. The armor sits in a JSON string: its line breaks are
        // `\n` escapes, removed (with real newlines) on both sides.
        let creds = c.get("creds").map(common::input).unwrap_or_default();
        let creds = String::from_utf8_lossy(&creds);
        let mut cts: Vec<String> = Vec::new();
        for part in creds.split("-----BEGIN AGE ENCRYPTED FILE-----\\n").skip(1) {
            let Some((body, _)) = part.split_once("-----END AGE ENCRYPTED FILE-----") else {
                continue;
            };
            let b64 = body.replace("\\n", "");
            let Ok(bin) = gocompat::base64::std_decode(b64.as_bytes()) else {
                continue;
            };
            let Some(mac) = bin.windows(5).position(|w| w == b"\n--- ") else {
                continue;
            };
            let Some(nl) = bin[mac + 5..].iter().position(|&b| b == b'\n') else {
                continue;
            };
            let body_at = mac + 5 + nl + 1;
            if bin.len() < body_at + 32 {
                continue;
            }
            // The first base64 group holding body bytes only.
            let from = body_at.div_ceil(3) * 4;
            let probe = b64
                .get(from..from + 40)
                .unwrap_or_else(|| panic!("{name}: body too short to probe"));
            cts.push(probe.to_string());
        }
        for t in &text {
            for leak in ["RDSECRET", "AGE ENCRYPTED", "AGE-SECRET-KEY"] {
                assert!(!t.contains(leak), "{name}: {leak:?} in {t}");
            }
            let flat = t.replace("\\n", "").replace('\n', "");
            for ct in &cts {
                assert!(!flat.contains(ct.as_str()), "{name}: ciphertext in {t}");
            }
        }
        probes += cts.len();
        if sn
            .err
            .as_deref()
            .is_some_and(|e| e.starts_with("mcp-credentials.json: "))
        {
            errs += 1;
        }
    }
    // Every credentials refusal of the oracle's build cases (creds_file.json.gz).
    assert_eq!(errs, 36, "credentials refusals checked");
    assert!(probes >= 36, "{probes} ciphertext probes");
    println!("creds_errors_never_echo_plaintext: {errs} credentials refusals, {probes} ciphertext probes");
}

/// TestConfigMissingVsCorrupt (§4.2): missing = off; corrupt after good =
/// every request refused, the last good configuration dropped; good again
/// = served; enabled false = off; unreadable = an error.
#[test]
fn config_missing_vs_corrupt() {
    let d = Scratch::new("missing");
    let dir = d.path();
    let (_lines, log) = Lines::new();
    let s = Store::open_with_log(dir, None, log).unwrap();
    let sn = s.current();
    assert!(sn.off && sn.err.is_none() && sn.file.is_none());
    let good = gate_vector();
    write_file(dir, GATE_FILE, &good);
    assert!(s.poll());
    let sn = s.current();
    assert!(!sn.off && sn.err.is_none() && sn.file.is_some());
    assert!(sn.resource("gitea.example.com", "/mcp").is_some());
    write_file(dir, GATE_FILE, &good[..good.len() / 2]);
    s.poll();
    let sn = s.current();
    assert!(sn.err.is_some() && sn.file.is_none());
    assert!(sn.resource("gitea.example.com", "/mcp").is_none());
    write_file(dir, GATE_FILE, &good);
    s.poll();
    let sn = s.current();
    assert!(sn.err.is_none() && sn.file.is_some());
    let off = String::from_utf8(good.clone()).unwrap().replacen(
        r#""enabled": true"#,
        r#""enabled": false"#,
        1,
    );
    write_file(dir, GATE_FILE, off.as_bytes());
    s.poll();
    let sn = s.current();
    assert!(sn.off && sn.err.is_none());
    fs::remove_file(dir.join(GATE_FILE)).unwrap();
    fs::create_dir(dir.join(GATE_FILE)).unwrap();
    s.poll();
    assert_eq!(
        s.current().err.as_deref(),
        Some("mcp-gate.json: cannot read")
    );
}

/// TestReloadSameSizeSameSecond (G21): a rename to a file of the same
/// size and the same mtime is seen (the inode changed).
#[test]
fn reload_same_size_same_second() {
    let d = Scratch::new("samesize");
    let dir = d.path();
    let good = gate_vector();
    write_file(dir, GATE_FILE, &good);
    let s = Store::open_with_log(dir, None, Lines::new().1).unwrap();
    assert_eq!(
        s.current()
            .resource("gitea.example.com", "/mcp")
            .unwrap()
            .label,
        "Gitea"
    );
    let mtime = fs::metadata(dir.join(GATE_FILE))
        .unwrap()
        .modified()
        .unwrap();
    let other = String::from_utf8(good.clone()).unwrap().replacen(
        r#""label": "Gitea""#,
        r#""label": "Gitex""#,
        1,
    );
    assert_eq!(other.len(), good.len());
    let tmp = dir.join(".next");
    fs::write(&tmp, &other).unwrap();
    fs::File::options()
        .write(true)
        .open(&tmp)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
    fs::rename(&tmp, dir.join(GATE_FILE)).unwrap();
    assert!(s.poll());
    assert_eq!(
        s.current()
            .resource("gitea.example.com", "/mcp")
            .unwrap()
            .label,
        "Gitex"
    );
}

/// TestPollRuns: the background poll picks up a change by itself (every
/// second).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poll_runs() {
    let d = Scratch::new("pollruns");
    let dir = d.path().to_path_buf();
    let s = Arc::new(Store::open_with_log(&dir, None, Lines::new().1).unwrap());
    let task = tokio::spawn(Arc::clone(&s).run(config::POLL_INTERVAL));
    write_file(&dir, GATE_FILE, &gate_vector());
    let deadline = Instant::now() + Duration::from_secs(5);
    while s.current().file.is_none() {
        assert!(Instant::now() < deadline, "not reloaded within 5 s");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    task.abort();
}

/// TestCredentialsDecrypted, on the oracle's ciphertexts: active entries
/// decrypted, revoking ones absent, the caller secret decrypted; another
/// recipient refuses the file naming the index; a corrupt file refuses,
/// a missing one is empty.
#[test]
fn credentials_decrypted() {
    let v = builds();
    let d = Scratch::new("creds");
    let dir = d.path();
    lay_out(dir, build_case(&v, "gate and creds"));
    let s = Store::open_with_log(dir, ident(&v, "gate"), Lines::new().1).unwrap();
    let sn = s.current();
    assert_eq!(sn.err, None);
    let key = |u: &str| CredKey {
        instance: "gitea".into(),
        companion: "gitea".into(),
        user: u.into(),
    };
    let c = sn.creds.get(&key("alice")).expect("alice");
    assert_eq!(c.id, "7");
    assert!(c.secret.expose().starts_with("RDSECRET6-"));
    assert!(
        !sn.creds.contains_key(&key("carol")),
        "a revoking entry is usable"
    );
    assert!(
        sn.secrets.contains_key("grafana/grafana"),
        "caller secret not decrypted"
    );
    let shown = format!("{c} {c:?} {:?} {}", c.secret, c.secret);
    assert!(
        !shown.contains("RDSECRET"),
        "credential formatted with its secret: {shown}"
    );
    assert_eq!(shown, "{ID:7 MintedAt:2026-11-05T09:30:00Z Secret:<redacted>} config.Cred{ID:7 MintedAt:2026-11-05T09:30:00Z Secret:<redacted>} <redacted> <redacted>");

    let other = build_case(&v, "second entry other recipient");
    write_file(dir, CREDS_FILE, &common::input(&other["creds"]));
    s.poll();
    let sn = s.current();
    let msg = sn.err.clone().expect("undecryptable entry accepted");
    assert!(msg.contains("credentials[1]"), "{msg}");
    assert!(
        !msg.contains("AGE ENCRYPTED") && !msg.contains("RDSECRET"),
        "{msg}"
    );
    assert!(sn.file.is_none() && sn.creds.is_empty());

    write_file(dir, CREDS_FILE, b"{");
    s.poll();
    assert!(
        s.current().err.is_some(),
        "corrupt credentials file accepted"
    );
    fs::remove_file(dir.join(CREDS_FILE)).unwrap();
    s.poll();
    let sn = s.current();
    assert!(sn.err.is_none() && sn.file.is_some() && sn.creds.is_empty());
}

/// TestCredentialForUnknownResourceIgnored: never decrypted, never kept.
#[test]
fn credential_for_unknown_resource_ignored() {
    let v = builds();
    let d = Scratch::new("unknown");
    lay_out(d.path(), build_case(&v, "unknown resource ignored"));
    let s = Store::open_with_log(d.path(), ident(&v, "gate"), Lines::new().1).unwrap();
    let sn = s.current();
    assert_eq!(sn.err, None);
    assert_eq!(sn.creds.len(), 1);
    assert!(sn.secrets.is_empty());
}

/// TestAttributes' store part: missing or corrupt means no headers,
/// never an error.
#[test]
fn store_attributes() {
    let d = Scratch::new("attrs");
    let dir = d.path();
    write_file(dir, GATE_FILE, &gate_vector());
    write_file(dir, config::ATTRS_FILE, b"{");
    let (lines, log) = Lines::new();
    let s = Store::open_with_log(dir, None, log).unwrap();
    let sn = s.current();
    assert!(sn.err.is_none() && sn.attrs.is_none());
    assert_eq!(
        lines.get(),
        vec!["mcp-gate: ignoring user-attributes.json: malformed (no attribute headers)"]
    );
    let doc = json!({
        "version": 2,
        "fields": {"team": "Team", "cost_center": "Cost-Center"},
        "users": {"alice": {"team": ["A"], "cost_center": ["CC-1"]}},
    });
    write_file(dir, config::ATTRS_FILE, &serde_json::to_vec(&doc).unwrap());
    s.poll();
    let sn = s.current();
    assert_eq!(
        sn.attrs
            .as_ref()
            .map(|a| a.headers("gitea.example.com", "alice").len()),
        Some(2)
    );
}

/// Stamps follow symlinks (stat, never lstat): a gate file reached
/// through a symlink reloads when the file it points to is replaced,
/// although the link itself never changes.
#[test]
fn store_symlink_stamp_follows() {
    let d = Scratch::new("symlink");
    let dir = d.path().join("hub");
    let real = d.path().join("real");
    fs::create_dir(&dir).unwrap();
    fs::create_dir(&real).unwrap();
    let good = gate_vector();
    write_file(&real, GATE_FILE, &good);
    std::os::unix::fs::symlink(real.join(GATE_FILE), dir.join(GATE_FILE)).unwrap();
    let s = Store::open_with_log(&dir, None, Lines::new().1).unwrap();
    assert_eq!(
        s.current()
            .resource("gitea.example.com", "/mcp")
            .unwrap()
            .label,
        "Gitea"
    );
    let link_before = fs::symlink_metadata(dir.join(GATE_FILE)).unwrap();
    let other =
        String::from_utf8(good)
            .unwrap()
            .replacen(r#""label": "Gitea""#, r#""label": "Gitex""#, 1);
    write_file(&real, GATE_FILE, other.as_bytes());
    let link_after = fs::symlink_metadata(dir.join(GATE_FILE)).unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        (
            link_before.ino(),
            link_before.size(),
            link_before.mtime(),
            link_before.mtime_nsec()
        ),
        (
            link_after.ino(),
            link_after.size(),
            link_after.mtime(),
            link_after.mtime_nsec()
        ),
        "the link itself changed"
    );
    assert!(s.poll(), "the target's change was not seen");
    assert_eq!(
        s.current()
            .resource("gitea.example.com", "/mcp")
            .unwrap()
            .label,
        "Gitex"
    );
    // A dangling link is a missing file: off.
    fs::remove_file(real.join(GATE_FILE)).unwrap();
    assert!(s.poll());
    let sn = s.current();
    assert!(sn.off && sn.err.is_none() && sn.file.is_none());
}

/// A refused file drops the last good configuration at once and logs
/// Go's line once: polls without a change neither reload nor log again;
/// a new refusal logs again; a good file serves again with no line.
#[test]
fn err_drops_last_good_and_logs_once() {
    let d = Scratch::new("logonce");
    let dir = d.path();
    let good = gate_vector();
    write_file(dir, GATE_FILE, &good);
    let (lines, log) = Lines::new();
    let s = Store::open_with_log(dir, None, log).unwrap();
    assert!(s.current().file.is_some());
    assert!(lines.get().is_empty());
    let bad =
        String::from_utf8(good.clone())
            .unwrap()
            .replacen(r#""fanout": 4,"#, r#""fanout": 5,"#, 1);
    write_file(dir, GATE_FILE, bad.as_bytes());
    assert!(s.poll());
    let sn = s.current();
    assert!(sn.file.is_none() && sn.resource("gitea.example.com", "/mcp").is_none());
    let want = "mcp-gate: every AI resource answers 503 until this is fixed: mcp-gate.json: limits.fanout: at most 4";
    assert_eq!(
        sn.err.as_deref(),
        Some("mcp-gate.json: limits.fanout: at most 4")
    );
    assert_eq!(lines.get(), vec![want]);
    for _ in 0..5 {
        assert!(!s.poll());
    }
    assert_eq!(lines.get(), vec![want], "logged more than once");
    write_file(dir, GATE_FILE, &good[..10]);
    assert!(s.poll());
    assert_eq!(lines.get().len(), 2);
    assert_eq!(
        lines.get()[1],
        "mcp-gate: every AI resource answers 503 until this is fixed: mcp-gate.json: not valid JSON (or trailing data)"
    );
    write_file(dir, GATE_FILE, &good);
    assert!(s.poll());
    assert!(s.current().file.is_some() && s.current().err.is_none());
    assert_eq!(lines.get().len(), 2);
}

/// Open refuses a directory that is missing or isn't one, with Go's text.
#[test]
fn open_refuses_a_missing_dir() {
    let d = Scratch::new("opendir");
    let missing = d.path().join("nope");
    let e = Store::open_with_log(&missing, None, Lines::new().1).unwrap_err();
    assert_eq!(
        e,
        format!("stat {}: no such file or directory", missing.display())
    );
    write_file(d.path(), "f", b"x");
    let e = Store::open_with_log(&d.path().join("f"), None, Lines::new().1).unwrap_err();
    assert_eq!(
        e,
        format!("{}: not a directory", d.path().join("f").display())
    );
}
