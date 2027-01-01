#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/accesslog's tests (Task 10): log_test.go and read_test.go
//! ported one by one, the oracle vectors `line_encode` and `read_pages`,
//! the shared wire vector (MG8), and the reservation's release paths.

mod common;

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use gocompat::gotime::{self, Time};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use mcp_gate::accesslog::cursor::valid_gen;
use mcp_gate::accesslog::log::{WriteHook, STALL_AFTER};
use mcp_gate::accesslog::read::{seek_time, set_gen_wait_for_tests, ReadAt, SEARCH_WINDOW};
use mcp_gate::accesslog::wire::MAX_FIELD;
use mcp_gate::accesslog::{
    encode, gen_path, parse_cursor, parse_line, read, read_gen, write_gen, Cursor, Line, Log,
    LogError, Options, Page, ReadError,
};
use mcp_gate::secret::Secret;

// ------------------------------------------------------------- helpers

#[derive(Clone)]
struct Clock(Arc<Mutex<Time>>);

impl Clock {
    fn now(&self) -> Time {
        *self.0.lock().unwrap()
    }
    fn add(&self, d: Duration) {
        let mut t = self.0.lock().unwrap();
        let ns = i64::from(t.nsec) + d.as_nanos() as i64;
        *t = Time::from_unix(t.unix, ns);
    }
}

fn t0() -> Time {
    // 2026-11-05T10:16:02Z
    Time::from_unix(1_793_873_762, 0)
}

fn secs(t: Time, s: i64) -> Time {
    Time::from_unix(t.unix + s, i64::from(t.nsec))
}

fn secret(s: &str) -> Secret {
    Secret::new(Zeroizing::new(s.to_string()))
}

/// A write hook that blocks until opened (Go's `<-release`); opened on
/// drop so no blocking thread outlives a test.
#[derive(Clone, Default)]
struct Gate(Arc<(Mutex<bool>, Condvar)>);

impl Gate {
    fn wait(&self) {
        let (m, c) = &*self.0;
        let mut open = m.lock().unwrap();
        while !*open {
            open = c.wait(open).unwrap();
        }
    }
    fn open(&self) {
        let (m, c) = &*self.0;
        *m.lock().unwrap() = true;
        c.notify_all();
    }
    fn hook(&self) -> WriteHook {
        let g = self.clone();
        Arc::new(move || {
            g.wait();
            Ok(())
        })
    }
}

struct OpenOnDrop(Gate);

impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.open();
    }
}

struct Opened {
    l: Log,
    path: PathBuf,
    clock: Clock,
    _dir: common::Scratch,
}

/// log_test.go's `open`: the test clock, the group left alone (Go uses
/// its own gid; chown to it is what the file-mode test checks with its
/// hook), `<tmp>/data/access.jsonl`.
async fn open(mut o: Options) -> Opened {
    let clock = Clock(Arc::new(Mutex::new(t0())));
    if o.now.is_none() {
        let c = clock.clone();
        o.now = Some(Arc::new(move || c.now()));
    }
    if o.group == 0 {
        o.group = -1;
    }
    let dir = common::Scratch::new("accesslog");
    let path = dir.path().join("data").join("access.jsonl");
    let l = Log::open_with(&path, o).await.expect("open");
    Opened {
        l,
        path,
        clock,
        _dir: dir,
    }
}

async fn flush(l: &Log) {
    assert!(l.flush(Duration::from_secs(5)).await, "flush timed out");
}

fn read_lines(path: &Path) -> Vec<serde_json::Map<String, Value>> {
    let b = std::fs::read_to_string(path).unwrap();
    b.lines()
        .map(|l| match serde_json::from_str(l) {
            Ok(Value::Object(m)) => m,
            _ => panic!("not a JSON line: {l:?}"),
        })
        .collect()
}

fn full() -> Line {
    Line {
        time: t0(),
        user: "alice".into(),
        client: "portcullis-ai-claude".into(),
        resource: "https://gitea.example.com/mcp".into(),
        instance: "gitea".into(),
        companion: "gitea".into(),
        via: "direct".into(),
        method: "tools/call".into(),
        tool: "list_issues".into(),
        args_sha256: "ab".repeat(32),
        decision: "allow".into(),
        upstream_status: 200,
        duration_ms: 184,
        confirmation_id: String::new(),
        after: String::new(),
    }
}

async fn wait_for(mut f: impl FnMut() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition never met");
}

// ------------------------------------------------------------- vectors

fn time_of(v: &Value) -> Time {
    if v.is_null() {
        return Time::ZERO;
    }
    Time {
        unix: v["unix"].as_i64().unwrap(),
        nsec: v["nsec"].as_u64().unwrap() as u32,
        offset: v["offset"].as_i64().unwrap() as i32,
    }
}

fn line_of(v: &Value) -> Line {
    let s = |k: &str| v[k].as_str().unwrap_or_else(|| panic!("{k}")).to_string();
    Line {
        time: time_of(&v["time"]),
        user: s("user"),
        client: s("client"),
        resource: s("resource"),
        instance: s("instance"),
        companion: s("companion"),
        via: s("via"),
        method: s("method"),
        tool: s("tool"),
        args_sha256: s("args_sha256"),
        decision: s("decision"),
        upstream_status: v["upstream_status"].as_i64().unwrap(),
        duration_ms: v["duration_ms"].as_i64().unwrap(),
        confirmation_id: s("confirmation_id"),
        // Go's vectors: Go never writes `after` and its ParseLine refuses
        // one (Task 21G's key is Rust only), so no accepted line has it.
        after: String::new(),
    }
}

fn bytes_of(v: &Value) -> Vec<u8> {
    match (v.get("text"), v.get("hex")) {
        (Some(t), _) => t.as_str().unwrap().as_bytes().to_vec(),
        (None, Some(h)) => hex::decode(h.as_str().unwrap()).unwrap(),
        _ => panic!("bad bytes {v}"),
    }
}

fn check_wire(v: &serde_json::Map<String, Value>, what: &str) {
    let mut m = common::Mismatches::default();
    for (i, c) in v["encode"].as_array().expect("encode").iter().enumerate() {
        m.checked();
        let ln = line_of(&c["line"]);
        let secrets: Vec<Secret> = common::str_list(&c["secrets"])
            .iter()
            .map(|s| secret(s))
            .collect();
        let now = gotime::Time::from_unix(0, c["now_ns"].as_i64().unwrap());
        let got = encode(&ln, &secrets, now);
        let want = c["wire"].as_str().unwrap().as_bytes();
        if got != want {
            m.add(format!(
                "encode {i}: got {:?}, want {:?}",
                String::from_utf8_lossy(&got),
                String::from_utf8_lossy(want)
            ));
        }
    }
    for (i, c) in v["parse"].as_array().expect("parse").iter().enumerate() {
        m.checked();
        let input = bytes_of(&c["input"]);
        let got = parse_line(&input);
        match (got, c["ok"].as_bool().unwrap()) {
            (Ok(ln), true) => {
                let want = line_of(&c["line"]);
                if ln != want {
                    m.add(format!("parse {i}: got {ln:?}, want {want:?}"));
                }
            }
            (Err(_), false) => {}
            (g, _) => m.add(format!(
                "parse {i} {:?}: got {g:?}, want ok={}",
                String::from_utf8_lossy(&input),
                c["ok"]
            )),
        }
    }
    m.finish(what);
}

#[test]
fn line_encode_vectors() {
    check_wire(
        &common::load_obj_gz("oracle/line_encode.json.gz"),
        "line_encode",
    );
}

/// Task 21G (main's ruling): `after` is written last, after Go's keys
/// (`confirmation_id` included), only when set; a line without it is
/// byte-equal to Go's. `parse_line` reads it back only as the Hub's
/// `afterAllow` does.
#[test]
fn after_never_redacted() {
    // Task 21G fix (m-3): a credential that is a substring of "allow"
    // redacts the other fields (Go's rule) but never the constant.
    let mut ln = full();
    ln.decision = "deny:write_timeout".into();
    ln.tool = "hello".into();
    ln.after = "allow".into();
    let got = String::from_utf8(encode(&ln, &[secret("llo")], t0())).unwrap();
    assert!(got.contains("\"tool\":\"he[redacted]\""), "{got}");
    assert!(got.ends_with(",\"after\":\"allow\"}\n"), "{got}");
    assert_eq!(
        parse_line(got.trim_end().as_bytes()).unwrap().after,
        "allow"
    );
    // Anything but the constant is never written.
    ln.after = "allowllo".into();
    let got = String::from_utf8(encode(&ln, &[], t0())).unwrap();
    assert!(!got.contains("after"), "{got}");
}

#[test]
fn after_key_last_and_read_as_the_hub() {
    let mut ln = full();
    ln.decision = "deny:write_timeout".into();
    ln.confirmation_id = "c1".into();
    let plain = String::from_utf8(encode(&ln, &[], t0())).unwrap();
    assert!(!plain.contains("after"), "{plain}");
    ln.after = "allow".into();
    let got = String::from_utf8(encode(&ln, &[], t0())).unwrap();
    assert_eq!(
        got,
        plain.replacen("\"}\n", "\",\"after\":\"allow\"}\n", 1),
        "after is the last key"
    );
    assert!(
        got.ends_with(",\"confirmation_id\":\"c1\",\"after\":\"allow\"}\n"),
        "{got}"
    );
    let back = parse_line(got.trim_end().as_bytes()).unwrap();
    assert_eq!(
        back,
        Line {
            time: back.time,
            ..ln.clone()
        }
    );
    let base = plain.trim_end().trim_end_matches('}').to_string();
    let with = |after: &str| format!("{base},\"after\":{after}}}");
    assert_eq!(
        parse_line(with(r#""\u0061llow""#).as_bytes())
            .unwrap()
            .after,
        "allow"
    );
    for bad in [
        "null",
        r#""""#,
        r#""Allow""#,
        r#""deny""#,
        "1",
        "true",
        r#"["allow"]"#,
        "{}",
    ] {
        assert!(
            parse_line(with(bad).as_bytes()).is_err(),
            "after {bad} accepted"
        );
    }
    for dec in [
        "allow",
        "deny:timeout",
        "deny:write_timeout ",
        "Deny:write_timeout",
    ] {
        let l = with(r#""allow""#).replace("\"deny:write_timeout\"", &format!("{dec:?}"));
        assert!(parse_line(l.as_bytes()).is_err(), "after on {dec} accepted");
    }
}

/// MG8: the shared wire vector (plain JSON; no Hub copy yet: deferred).
#[test]
fn accesslog_wire_shared() {
    check_wire(
        &common::load_obj("shared/accesslog_wire.json"),
        "accesslog_wire",
    );
}

fn build_file(f: &Value, template: &str) -> Vec<u8> {
    let base = Time::from_unix(0, f["base_ns"].as_i64().unwrap());
    let mut b = Vec::new();
    for s in f["segs"].as_array().map(Vec::as_slice).unwrap_or_default() {
        if let Some(r) = s.get("raw") {
            b.extend(bytes_of(r));
        }
        for l in s
            .get("lines")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let t = secs(base, l[0].as_i64().unwrap());
            let ln = template
                .replacen("{T}", &gotime::format_rfc3339(t), 1)
                .replacen("{R}", &"r".repeat(l[1].as_u64().unwrap() as usize), 1);
            b.extend(ln.as_bytes());
        }
    }
    b
}

fn read_err_name(e: &ReadError) -> &'static str {
    match e {
        ReadError::CursorExpired => "expired",
        ReadError::GenUnknown => "gen_unknown",
        ReadError::Io(_) => "error",
    }
}

#[test]
fn read_pages_vectors() {
    let v = common::load_obj_gz("oracle/read_pages.json.gz");
    set_gen_wait_for_tests(Duration::from_millis(v["gen_wait_ms"].as_u64().unwrap()));
    let template = v["line_template"].as_str().unwrap();
    let mut m = common::Mismatches::default();
    for c in v["cases"].as_array().expect("cases") {
        let name = c["name"].as_str().unwrap();
        let dir = common::Scratch::new("read-pages");
        let path = dir.path().join("access.jsonl");
        let mut data = Vec::new();
        match c["kind"].as_str().unwrap() {
            "file" => {
                data = build_file(&c["file"], template);
                std::fs::write(&path, &data).unwrap();
            }
            "symlink" => {
                data = build_file(&c["file"], template);
                let other = dir.path().join("other.jsonl");
                std::fs::write(&other, &data).unwrap();
                std::os::unix::fs::symlink(&other, &path).unwrap();
            }
            "dir" => std::fs::create_dir(&path).unwrap(),
            "missing" => {}
            k => panic!("{name}: kind {k}"),
        }
        if let Some(g) = c["gen"].as_str() {
            let ino = std::fs::symlink_metadata(&path).unwrap().ino();
            std::fs::write(gen_path(&path), g.replace("{INO}", &ino.to_string())).unwrap();
        }
        let mut prev: Option<Cursor> = None;
        for (i, q) in c["queries"].as_array().unwrap().iter().enumerate() {
            m.checked();
            let want_err = q.get("err").and_then(Value::as_str).unwrap_or("");
            let cur = match q["cursor"].as_str() {
                None => None,
                Some("$next") => match prev.clone() {
                    None => {
                        if want_err != "skipped" {
                            m.add(format!("{name} q{i}: $next skipped, want {want_err:?}"));
                        }
                        continue;
                    }
                    Some(p) => Some(p),
                },
                Some(s) => Some(parse_cursor(s.as_bytes()).expect("cursor")),
            };
            let from = match q["from"].as_str() {
                None => Time::ZERO,
                Some(f) => gotime::parse_rfc3339_nano(f.as_bytes()).expect("from"),
            };
            let got = read(
                &path,
                cur.as_ref(),
                from,
                q["limit"].as_u64().unwrap() as usize,
                q["max"].as_u64().unwrap() as usize,
            );
            match got {
                Err(e) => {
                    if read_err_name(&e) != want_err {
                        m.add(format!("{name} q{i}: got {e:?}, want {want_err:?}"));
                    }
                }
                Ok(pg) => {
                    let sha = hex::encode(Sha256::digest(&pg.body));
                    let mut bad = Vec::new();
                    if !want_err.is_empty() {
                        bad.push(format!("ok, want {want_err}"));
                    }
                    // `body` is Go's string(body) through encoding/json:
                    // invalid UTF-8 reads back as U+FFFD (the bytes are
                    // held by body_len + body_sha256).
                    if let Some(b) = q.get("body").and_then(Value::as_str) {
                        if String::from_utf8_lossy(&pg.body) != b {
                            bad.push("body".to_string());
                        }
                    }
                    if pg.body.len() as u64 != q["body_len"].as_u64().unwrap()
                        || sha != q["body_sha256"].as_str().unwrap()
                    {
                        bad.push(format!("body {} bytes", pg.body.len()));
                    }
                    if pg.next.to_string() != q["next"].as_str().unwrap_or("") {
                        bad.push(format!("next {:?}", pg.next));
                    }
                    if pg.truncated != q["truncated"].as_bool().unwrap() {
                        bad.push(format!("truncated {}", pg.truncated));
                    }
                    if !bad.is_empty() {
                        m.add(format!("{name} q{i}: {}", bad.join(", ")));
                    }
                    prev = Some(pg.next);
                }
            }
        }
        if let Some(seeks) = c.get("seeks").and_then(Value::as_array) {
            let base = Time::from_unix(0, c["file"]["base_ns"].as_i64().unwrap());
            for s in seeks {
                m.checked();
                let key = secs(base, s[0].as_i64().unwrap());
                let got = seek_time(data.as_slice(), data.len() as i64, key).unwrap();
                if got != s[1].as_i64().unwrap() {
                    m.add(format!("{name} seek {}: got {got}, want {}", s[0], s[1]));
                }
            }
        }
    }
    for c in v["cursors"].as_array().expect("cursors") {
        m.checked();
        let input = bytes_of(&c["input"]);
        match (parse_cursor(&input), c.get("ok")) {
            (Ok(got), Some(w)) => {
                let want = Cursor {
                    gen: w["gen"].as_str().unwrap().to_string(),
                    off: w["off"].as_i64().unwrap(),
                    time: w["time"].as_i64().unwrap(),
                };
                if got != want {
                    m.add(format!(
                        "cursor {:?}: got {got:?}",
                        String::from_utf8_lossy(&input)
                    ));
                }
            }
            (Err(_), None) => {}
            (g, _) => m.add(format!(
                "cursor {:?}: got {g:?}",
                String::from_utf8_lossy(&input)
            )),
        }
    }
    m.finish("read_pages");
}

// ------------------------------------------------------- log_test.go ports

/// TestAccessLogLine: every §15.8 key, in the contract's order, exactly.
#[tokio::test]
async fn access_log_line() {
    let o = open(Options::default()).await;
    o.l.write(full()).await.unwrap();
    o.l.write(Line {
        time: t0(),
        method: "initialize".into(),
        decision: "deny:token".into(),
        ..Line::default()
    })
    .await
    .unwrap();
    flush(&o.l).await;
    let b = std::fs::read_to_string(&o.path).unwrap();
    let lines: Vec<&str> = b.trim_end_matches('\n').split('\n').collect();
    let want = format!(
        r#"{{"time":"2026-11-05T10:16:02Z","user":"alice","client":"portcullis-ai-claude","resource":"https://gitea.example.com/mcp","instance":"gitea","companion":"gitea","via":"direct","method":"tools/call","tool":"list_issues","args_sha256":"{}","decision":"allow","upstream_status":200,"duration_ms":184}}"#,
        "ab".repeat(32)
    );
    assert!(
        lines.len() == 2 && lines[0] == want,
        "got\n{b}\nwant\n{want}"
    );
    let m: serde_json::Map<String, Value> = serde_json::from_str(lines[1]).unwrap();
    let keys = [
        "time",
        "user",
        "client",
        "resource",
        "instance",
        "companion",
        "via",
        "method",
        "tool",
        "args_sha256",
        "decision",
        "upstream_status",
        "duration_ms",
    ];
    assert_eq!(m.len(), keys.len(), "keys {m:?}");
    for k in keys {
        assert!(m.contains_key(k), "key {k} missing");
    }
    assert_eq!(
        parse_line(lines[0].as_bytes()).unwrap(),
        full(),
        "ParseLine"
    );
    o.l.close().await;
}

/// TestFileMode (G29): the file 0640, the directory 0750, the group set
/// on both; a wider mode narrowed at open; a chown failure is an error.
/// (Go also sets umask 077 first; std has no umask: the explicit chmod
/// is what the test holds.)
#[tokio::test]
async fn file_mode() {
    use std::os::unix::fs::PermissionsExt;
    let gids = Arc::new(Mutex::new(Vec::new()));
    let g2 = Arc::clone(&gids);
    let rec: mcp_gate::accesslog::log::ChownFn = Arc::new(move |_: &Path, gid: i64| {
        g2.lock().unwrap().push(gid);
        Ok(())
    });
    let scratch = common::Scratch::new("filemode");
    let dir = scratch.path().join("d");
    let path = dir.join("access.jsonl");
    let o = Options {
        chown: Some(Arc::clone(&rec)),
        ..Options::default()
    };
    let l = Log::open_with(&path, o.clone()).await.expect("open");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o640, "file mode");
    assert_eq!(mode(&dir), 0o750, "dir mode");
    {
        let g = gids.lock().unwrap();
        assert!(
            g.len() >= 2 && g[0] == 10001 && g[1] == 10001,
            "chown groups {g:?}"
        );
    }
    l.close().await;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    let l2 = Log::open_with(&path, o).await.expect("reopen");
    assert_eq!(mode(&path), 0o640, "reopened mode");
    l2.close().await;
    let fail: mcp_gate::accesslog::log::ChownFn =
        Arc::new(|_: &Path, _: i64| Err(io::Error::from_raw_os_error(1)));
    let r = Log::open_with(
        &scratch.path().join("x.jsonl"),
        Options {
            chown: Some(fail),
            ..Options::default()
        },
    )
    .await;
    let e = r.err().expect("open succeeded without the group");
    assert!(
        e.starts_with("access log directory group 10001: chown "),
        "{e}"
    );
}

/// TestRedactThenClip.
#[tokio::test]
async fn redact_then_clip() {
    const CRED: &str = "s3cr3t-credential-RDSECRET1";
    let secrets = Arc::new(vec![secret(CRED), secret("")]);
    let o = open(Options {
        secrets: Some(Arc::new(move || Arc::clone(&secrets))),
        ..Options::default()
    })
    .await;
    let long = format!("{}{CRED}", "é".repeat(300));
    let _ =
        o.l.write(Line {
            time: t0(),
            tool: format!("x{CRED}y"),
            method: CRED.into(),
            client: long,
            decision: "allow".into(),
            ..Line::default()
        })
        .await;
    let _ =
        o.l.write(Line {
            time: t0(),
            tool: format!("{}{CRED}", "a".repeat(MAX_FIELD - 12)),
            decision: "allow".into(),
            ..Line::default()
        })
        .await;
    flush(&o.l).await;
    let b = std::fs::read_to_string(&o.path).unwrap();
    assert!(
        !b.contains(CRED) && !b.contains(&CRED[..10]),
        "a secret in the log"
    );
    for m in read_lines(&o.path) {
        for (k, v) in m {
            if let Some(s) = v.as_str() {
                assert!(s.len() <= MAX_FIELD, "{k}: {} bytes", s.len());
            }
        }
    }
    assert!(
        b.contains(r#""tool":"x[redacted]y""#),
        "redaction marker missing"
    );
    o.l.close().await;
}

fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.ino() == b.ino() && a.dev() == b.dev()
}

/// TestPrune.
#[tokio::test]
async fn prune() {
    let o = open(Options {
        retention: Duration::from_secs(90 * 24 * 3600),
        ..Options::default()
    })
    .await;
    let base = o.clock.now();
    for (i, age) in [120i64, 91, 89, 1].into_iter().enumerate() {
        let mut ln = full();
        ln.time = secs(base, -age * 24 * 3600);
        ln.duration_ms = i as i64;
        let _ = o.l.write(ln).await;
    }
    flush(&o.l).await;
    append(&o.path, "{\"time\":\"2026-11-0\n");
    let mut ln = full();
    let _ = o.l.write(ln.clone()).await;
    flush(&o.l).await;
    append(&o.path, r#"{"time":"2026-11-05T10:1"#);
    let before = std::fs::metadata(&o.path).unwrap();
    o.l.prune().await.expect("prune");
    let after = std::fs::metadata(&o.path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        after.permissions().mode() & 0o777,
        0o640,
        "mode after prune"
    );
    assert!(!same_file(&before, &after), "not rewritten (same inode)");
    let got = read_lines(&o.path);
    assert!(
        got.len() == 3 && got[0]["duration_ms"] == 2 && got[1]["duration_ms"] == 3,
        "after prune: {got:?}"
    );
    ln.decision = "rate_limited".into();
    let _ = o.l.write(ln).await;
    flush(&o.l).await;
    let got = read_lines(&o.path);
    assert!(
        got.len() == 4 && got[3]["decision"] == "rate_limited",
        "after prune + write: {got:?}"
    );
    let before = std::fs::metadata(&o.path).unwrap();
    o.l.prune().await.expect("prune");
    let after = std::fs::metadata(&o.path).unwrap();
    assert!(
        same_file(&before, &after),
        "rewritten with nothing to prune"
    );
    let n = std::fs::read_dir(o.path.parent().unwrap()).unwrap().count();
    assert_eq!(n, 1, "temp files left");
    o.l.close().await;
}

fn append(path: &Path, s: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(s.as_bytes()).unwrap();
}

/// TestUnhealthyAfterFailing.
#[tokio::test]
async fn unhealthy_after_failing() {
    let o = open(Options::default()).await;
    let fail = Arc::new(AtomicBool::new(false));
    let f2 = Arc::clone(&fail);
    o.l.set_write_hook_for_tests(Some(Arc::new(move || {
        if f2.load(Ordering::SeqCst) {
            Err("ENOSPC".to_string())
        } else {
            Ok(())
        }
    })));
    assert!(o.l.healthy(), "unhealthy at start");
    fail.store(true, Ordering::SeqCst);
    let _ = o.l.write(full()).await;
    wait_for(|| o.l.errors() > 0).await;
    assert!(o.l.healthy(), "unhealthy before 30 s");
    o.clock.add(Duration::from_secs(31));
    assert!(!o.l.healthy(), "healthy after failing for 31 s");
    fail.store(false, Ordering::SeqCst);
    wait_for(|| o.l.healthy()).await;
    flush(&o.l).await;
    assert_eq!(read_lines(&o.path).len(), 1, "the failed line was lost");
    o.l.close().await;
}

/// TestQueueFull.
#[tokio::test]
async fn queue_full() {
    let o = open(Options {
        queue_size: 4,
        ..Options::default()
    })
    .await;
    let gate = OpenOnDrop(Gate::default());
    o.l.set_write_hook_for_tests(Some(gate.0.hook()));
    let mut err = Ok(());
    for _ in 0..10 {
        err = o.l.write(full()).await;
        if err.is_err() {
            break;
        }
    }
    let start = std::time::Instant::now();
    if err.is_ok() {
        err = o.l.write(full()).await;
    }
    assert_eq!(err, Err(LogError::QueueFull), "write to a full queue");
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "Write blocked"
    );
    assert!(!o.l.healthy(), "healthy with a full queue");
    assert!(o.l.dropped() > 0, "drop not counted");
    drop(gate);
    o.l.close().await;
}

/// Task 17W fix 3 (m-2): once the writer ended after a cancelled write
/// (runtime shutdown), the log is unhealthy and refuses reservations (fail
/// closed, G28), without counting a write failure (Go's failure state is
/// a write error from the file).
#[tokio::test]
async fn writer_gone_refuses() {
    let o = open(Options::default()).await;
    assert!(o.l.healthy(), "healthy at open");
    let r = o.l.reserve();
    assert!(r.is_ok(), "a reservation at open");
    drop(r);
    o.l.writer_gone_for_tests();
    assert!(!o.l.healthy(), "healthy with no writer");
    assert_eq!(
        o.l.reserve().err(),
        Some(LogError::Unloggable),
        "a reservation with no writer"
    );
    assert_eq!(o.l.errors(), 0, "counted as a write failure");
    o.l.close().await;
}

/// Go's Write selects on the slot and its 50 ms timer: a slot that frees
/// at the deadline, before the waiting write runs again, is a drop
/// (deny side: tokio's `timeout` would poll the slot first and keep the
/// line).
#[tokio::test]
async fn write_slot_at_deadline_is_a_drop() {
    let o = open(Options {
        queue_size: 2,
        ..Options::default()
    })
    .await;
    let a = o.l.reserve().expect("slot 1");
    let b = o.l.reserve().expect("slot 2");
    tokio::time::pause();
    let w = o.l.write(full());
    tokio::pin!(w);
    let first = tokio::select! {
        biased;
        r = w.as_mut() => Some(r),
        () = std::future::ready(()) => None,
    };
    assert!(first.is_none(), "write didn't wait for a slot");
    // Past the deadline by a tick: tokio's timer wheel rounds a deadline
    // up to its next millisecond.
    tokio::time::advance(mcp_gate::accesslog::log::WRITE_WAIT + Duration::from_millis(1)).await;
    a.release();
    assert_eq!(w.await, Err(LogError::QueueFull));
    assert_eq!(o.l.dropped(), 1, "drop not counted");
    b.release();
    tokio::time::resume();
    o.l.close().await;
}

/// TestLowPriorityKeepsRoom.
#[tokio::test]
async fn low_priority_keeps_room() {
    let o = open(Options {
        queue_size: 8,
        ..Options::default()
    })
    .await;
    let gate = OpenOnDrop(Gate::default());
    o.l.set_write_hook_for_tests(Some(gate.0.hook()));
    for _ in 0..100 {
        let _ = o.l.write_low(full());
    }
    assert!(o.l.healthy(), "low-priority lines filled the queue");
    assert!(o.l.write(full()).await.is_ok(), "a normal line has no room");
    drop(gate);
    o.l.close().await;
}

/// TestConfirmationIDKey.
#[tokio::test]
async fn confirmation_id_key() {
    let o = open(Options::default()).await;
    let mut with = full();
    with.confirmation_id = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ".into();
    o.l.write(with.clone()).await.unwrap();
    o.l.write(full()).await.unwrap();
    flush(&o.l).await;
    let b = std::fs::read_to_string(&o.path).unwrap();
    let lines: Vec<&str> = b.trim_end_matches('\n').split('\n').collect();
    assert!(
        lines.len() == 2
            && lines[0].ends_with(
                r#""duration_ms":184,"confirmation_id":"ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ"}"#
            ),
        "with: {b}"
    );
    assert!(
        !lines[1].contains("confirmation_id"),
        "without: {}",
        lines[1]
    );
    assert_eq!(parse_line(lines[0].as_bytes()).unwrap(), with, "ParseLine");
    o.l.close().await;
}

/// TestReservationNeverDropped (G28, final review I2).
#[tokio::test]
async fn reservation_never_dropped() {
    let o = open(Options {
        queue_size: 8,
        ..Options::default()
    })
    .await;
    let gate = OpenOnDrop(Gate::default());
    o.l.set_write_hook_for_tests(Some(gate.0.hook()));
    let _ = o.l.write(full()).await; // the writer takes it and stalls
    wait_for(|| o.l.writing_since_for_tests() != 0).await;
    let mut res = Vec::new();
    for i in 0..3 {
        res.push(o.l.reserve().unwrap_or_else(|e| panic!("reserve {i}: {e}")));
    }
    while o.l.write(full()).await.is_ok() {}
    assert_eq!(
        o.l.reserve().err(),
        Some(LogError::QueueFull),
        "reserve with no slot"
    );
    let mut call = full();
    call.method = "tools/call".into();
    call.tool = "delete_repo".into();
    for r in res {
        r.write(call.clone());
    }
    drop(gate);
    flush(&o.l).await;
    let n = read_lines(&o.path)
        .iter()
        .filter(|l| l["tool"] == "delete_repo")
        .count();
    assert_eq!(n, 3, "reserved lines written");
    // Release gives an unused slot back (once: the reservation is gone).
    let r = o.l.reserve().unwrap();
    let before = o.l.slots_len_for_tests();
    r.release();
    assert_eq!(o.l.slots_len_for_tests(), before - 1, "slots after release");
    o.l.close().await;
}

/// TestReserveRefusedWhileWriterFailsOrStalls (G28 I2, Review Focus 6):
/// no reservation while the writer is failing at all or stuck on one
/// write for 5 s — measured on the injected clock, never a real 5 s.
#[tokio::test]
async fn reserve_refused_when_stuck() {
    let o = open(Options::default()).await;
    let fail = Arc::new(AtomicBool::new(false));
    let blocking = Arc::new(AtomicBool::new(false));
    let gate = OpenOnDrop(Gate::default());
    let (f2, b2, g2) = (Arc::clone(&fail), Arc::clone(&blocking), gate.0.clone());
    o.l.set_write_hook_for_tests(Some(Arc::new(move || {
        if b2.load(Ordering::SeqCst) {
            g2.wait();
        }
        if f2.load(Ordering::SeqCst) {
            Err("ENOSPC".to_string())
        } else {
            Ok(())
        }
    })));
    o.l.reserve().expect("healthy log").release();
    fail.store(true, Ordering::SeqCst);
    let _ = o.l.write(full()).await;
    wait_for(|| o.l.errors() > 0).await;
    assert_eq!(
        o.l.reserve().err(),
        Some(LogError::Unloggable),
        "failing writer"
    );
    fail.store(false, Ordering::SeqCst);
    wait_for(|| o.l.failing_since_for_tests() == 0).await;
    blocking.store(true, Ordering::SeqCst);
    let _ = o.l.write(full()).await;
    wait_for(|| o.l.writing_since_for_tests() != 0).await;
    o.l.reserve().expect("writer busy for 0 s").release();
    o.clock
        .add(STALL_AFTER.checked_sub(Duration::from_nanos(1)).unwrap());
    o.l.reserve().expect("writer busy just under 5 s").release();
    o.clock.add(Duration::from_nanos(1));
    assert_eq!(
        o.l.reserve().err(),
        Some(LogError::Unloggable),
        "writer stuck for 5 s"
    );
    blocking.store(false, Ordering::SeqCst);
    drop(gate);
    wait_for(|| o.l.writing_since_for_tests() == 0).await;
    o.l.reserve().expect("unstuck").release();
    o.l.close().await;
}

/// A reservation's slot comes back on every path: written, released,
/// dropped unwritten, dropped by a panic unwinding through its holder,
/// dropped with a cancelled task; never twice.
#[tokio::test]
async fn reservation_released_on_every_path() {
    let o = open(Options {
        queue_size: 8,
        ..Options::default()
    })
    .await;
    let l = Arc::new(o.l);
    assert_eq!(l.slots_len_for_tests(), 0);
    // Written: the writer takes the slot once the line is out.
    l.reserve().unwrap().write(full());
    flush(&l).await;
    assert_eq!(l.slots_len_for_tests(), 0, "written");
    // Released / dropped.
    l.reserve().unwrap().release();
    assert_eq!(l.slots_len_for_tests(), 0, "released");
    {
        let _r = l.reserve().unwrap();
        assert_eq!(l.slots_len_for_tests(), 1, "held");
    }
    assert_eq!(l.slots_len_for_tests(), 0, "dropped");
    // A panic in the holder (the forwarded call blew up).
    let l2 = Arc::clone(&l);
    let h = tokio::spawn(async move {
        let _r = l2.reserve().unwrap();
        panic!("handler panicked");
    });
    assert!(h.await.is_err());
    assert_eq!(l.slots_len_for_tests(), 0, "panic");
    // A cancelled holder (the client went away mid-call).
    let l3 = Arc::clone(&l);
    let h = tokio::spawn(async move {
        let _r = l3.reserve().unwrap();
        std::future::pending::<()>().await;
    });
    wait_for(|| l.slots_len_for_tests() == 1).await;
    h.abort();
    let _ = h.await;
    assert_eq!(l.slots_len_for_tests(), 0, "cancelled");
    // Every slot reserved then dropped: all back, a full queue works.
    let all: Vec<_> = (0..8).map(|_| l.reserve().unwrap()).collect();
    assert_eq!(l.reserve().err(), Some(LogError::QueueFull));
    drop(all);
    assert_eq!(l.slots_len_for_tests(), 0, "all back");
    assert!(l.healthy());
    l.close().await;
    let _ = std::fs::metadata(&o.path);
}

// ------------------------------------------------------ read_test.go ports

fn test_line(t: Time, res: &str) -> Vec<u8> {
    let mut b = encode(
        &Line {
            time: t,
            resource: res.into(),
            via: "direct".into(),
            method: "m".into(),
            decision: "allow".into(),
            ..Line::default()
        },
        &[],
        t,
    );
    if b.is_empty() {
        b.push(b'\n');
    }
    b
}

struct Counting<'a> {
    r: &'a [u8],
    n: AtomicI64,
}

impl ReadAt for Counting<'_> {
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        let n = self.r.read_at(buf, off)?;
        self.n.fetch_add(n as i64, Ordering::SeqCst);
        Ok(n)
    }
}

/// TestSeekTimeIsLogarithmic.
#[test]
fn seek_time_is_logarithmic() {
    let base = Time::from_unix(1_795_000_000 - 1_795_000_000 % 86400 + 36000, 0);
    let mut b = Vec::new();
    let mut starts = Vec::new();
    let mut times = Vec::new();
    for i in 0..60000i64 {
        let mut ts = secs(base, i / 20);
        if i % 97 == 5 {
            ts = secs(ts, -2);
        }
        starts.push(b.len() as i64);
        times.push(ts);
        b.extend(test_line(ts, &format!("https://r{i}.example.com/mcp")));
    }
    for sec in [0i64, 1, 777, 1500, 2999, 3000] {
        let key = secs(base, sec);
        let cr = Counting {
            r: &b,
            n: AtomicI64::new(0),
        };
        let got = seek_time(&cr, b.len() as i64, key).unwrap();
        let mut want = b.len() as i64;
        for (i, st) in starts.iter().enumerate() {
            if !times[i].before(key) && i % 97 != 5 {
                want = *st;
                break;
            }
        }
        if ((sec * 20) as usize) < starts.len() {
            assert!(got <= want, "second {sec}: offset {got}, want ≤ {want}");
        }
        if got < want {
            let rest = &b[got as usize..];
            let end = rest.iter().position(|&c| c == b'\n').unwrap();
            let ln = parse_line(&rest[..end]).unwrap();
            assert!(
                !ln.time.before(key),
                "second {sec}: starts at an earlier line"
            );
        }
        let n = cr.n.load(Ordering::SeqCst);
        assert!(
            n <= 40 * SEARCH_WINDOW,
            "second {sec}: read {n} bytes of {}",
            b.len()
        );
    }
}

fn page(path: &Path, cur: Option<&Cursor>, from: Time, limit: usize, max: usize) -> Page {
    read(path, cur, from, limit, max).expect("read")
}

/// TestReadPagesAndCursor.
#[test]
fn read_pages_and_cursor() {
    let dir = common::Scratch::new("read-pages-cursor");
    let path = dir.path().join("access.jsonl");
    let base = Time::from_unix(1_794_996_000, 0);
    let mut b = Vec::new();
    for i in 0..2500 {
        b.extend(test_line(base, &format!("r{i}")));
    }
    b.extend(test_line(secs(base, 1), "last"));
    std::fs::write(&path, &b).unwrap();
    write_gen(&path, -1).unwrap();
    let all = |first: Page, limit: usize, max: usize| {
        let mut out = first.body.clone();
        let mut flags = vec![first.truncated];
        let mut pg = first;
        while pg.truncated {
            let c = pg.next.clone();
            pg = page(&path, Some(&c), Time::ZERO, limit, max);
            out.extend(&pg.body);
            flags.push(pg.truncated);
        }
        (out, flags)
    };
    let (got, flags) = all(page(&path, None, Time::ZERO, 1000, 4 << 20), 1000, 4 << 20);
    assert!(
        got == b && flags == [true, true, false],
        "paging by limit: {flags:?}"
    );
    let (got, flags) = all(page(&path, None, base, 999, 4 << 20), 999, 4 << 20);
    assert!(
        got == b && flags == [true, true, false],
        "paging from: {flags:?}"
    );
    let ll = test_line(base, "r0").len();
    let (got, flags) = all(
        page(&path, None, Time::ZERO, 10000, 10 * ll + 5),
        10000,
        10 * ll + 5,
    );
    assert!(
        got == b && flags[0] && !flags[flags.len() - 1],
        "paging by bytes"
    );
    assert_eq!(
        page(&path, None, Time::ZERO, 10000, 10 * ll + 5).body.len(),
        10 * ll,
        "byte cut"
    );
    let end = page(&path, None, secs(base, 1), 1, 4 << 20);
    assert!(
        end.body == test_line(secs(base, 1), "last") && !end.truncated,
        "last line"
    );
    let again = page(&path, Some(&end.next), Time::ZERO, 10, 4 << 20);
    assert!(
        again.body.is_empty() && again.next == end.next && !again.truncated,
        "at the end"
    );
    let mut bad = page(&path, None, Time::ZERO, 1, 4 << 20).next;
    bad.off -= 3;
    assert_eq!(
        read(&path, Some(&bad), Time::ZERO, 1, 4 << 20).err(),
        Some(ReadError::CursorExpired),
        "mid-line cursor"
    );
}

/// TestCursorExpiresOnEveryRewrite.
#[test]
fn cursor_expires_on_every_rewrite() {
    set_gen_wait_for_tests(Duration::from_millis(30));
    let dir = common::Scratch::new("rewrite");
    let path = dir.path().join("access.jsonl");
    let base = Time::from_unix(1_794_996_000, 0);
    let mut b = Vec::new();
    for _ in 0..10 {
        b.extend(test_line(base, "r"));
    }
    std::fs::write(&path, &b).unwrap();
    write_gen(&path, -1).unwrap();
    let rd = |c: Option<&Cursor>| read(&path, c, Time::ZERO, 3, 4 << 20);
    let c1 = rd(None).unwrap().next;
    rd(Some(&c1)).expect("the same generation");
    let tmp = dir.path().join("access.jsonl.new");
    std::fs::write(&tmp, &b).unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    assert_eq!(
        rd(Some(&c1)).err(),
        Some(ReadError::GenUnknown),
        "before the generation"
    );
    write_gen(&path, -1).unwrap();
    assert_eq!(
        rd(Some(&c1)).err(),
        Some(ReadError::CursorExpired),
        "after rewrite 1"
    );
    let c2 = rd(None).unwrap().next;
    std::fs::write(&path, &b).unwrap();
    write_gen(&path, -1).unwrap();
    for c in [&c1, &c2] {
        assert_eq!(
            rd(Some(c)).err(),
            Some(ReadError::CursorExpired),
            "after rewrite 2: {c:?}"
        );
    }
    let pg = rd(None).expect("a fresh start");
    assert!(pg.next.gen != c2.gen && pg.next.gen != c1.gen && valid_gen(pg.next.gen.as_bytes()));
}

/// TestPruneRenewsTheGeneration.
#[tokio::test]
async fn prune_renews_the_generation() {
    let dir = common::Scratch::new("prune-gen");
    let path = dir.path().join("access.jsonl");
    let now = Time::from_unix(1_794_996_000, 0);
    let l = Log::open_with(
        &path,
        Options {
            group: -1,
            generation: true,
            now: Some(Arc::new(move || now)),
            ..Options::default()
        },
    )
    .await
    .unwrap();
    let g0 = read_gen(&path).expect("no generation at creation");
    let _ = l
        .write(Line {
            time: secs(now, -100 * 24 * 3600),
            resource: "old".into(),
            ..Line::default()
        })
        .await;
    let _ = l
        .write(Line {
            time: now,
            resource: "new".into(),
            ..Line::default()
        })
        .await;
    flush(&l).await;
    let pg = read(&path, None, Time::ZERO, 1, 4 << 20).unwrap();
    assert_eq!(pg.next.gen, g0, "cursor generation");
    l.prune().await.unwrap();
    let g1 = read_gen(&path).unwrap();
    assert!(
        !g1.is_empty() && g1 != g0,
        "the rewrite kept the generation"
    );
    assert_eq!(
        read(&path, Some(&pg.next), Time::ZERO, 1, 4 << 20).err(),
        Some(ReadError::CursorExpired),
        "a cursor from before the prune"
    );
    l.prune().await.unwrap();
    assert_eq!(
        read_gen(&path).unwrap(),
        g1,
        "a prune without a rewrite renewed the generation"
    );
    l.close().await;
    let off = dir.path().join("off").join("access.jsonl");
    let l2 = Log::open_with(
        &off,
        Options {
            group: -1,
            ..Options::default()
        },
    )
    .await
    .unwrap();
    l2.close().await;
    assert!(
        !gen_path(&off).exists(),
        "a generation file with Generation off"
    );
}

/// TestParseCursor.
#[test]
fn parse_cursor_strict() {
    let c = Cursor {
        gen: "0123456789abcdef0123456789abcdef".into(),
        off: 1234,
        time: 1_790_000_000,
    };
    for ok in [
        c.clone(),
        Cursor {
            off: 0,
            ..Cursor::default()
        },
    ] {
        assert_eq!(
            parse_cursor(ok.to_string().as_bytes()),
            Ok(ok.clone()),
            "round trip"
        );
    }
    let enc = |s: &str| gocompat::base64::Encoding::RAW_URL.encode_to_string(s.as_bytes());
    let g = &c.gen;
    for s in [
        String::new(),
        "***".into(),
        c.to_string() + "A",
        c.to_string() + "=",
        enc(&format!("mg2|{g}|1234")),
        enc(&format!("mg1|{g}|1|5")),
        enc("mg2|42|1|5"),
        enc(&format!("mg2|{g}|-1|5")),
        enc(&format!("mg2|{g}|01|5")),
        enc("mg2|ABCDEF0123456789ABCDEF0123456789|1|5"),
        enc(&format!("mg2|{g}|1|999999999999")),
    ] {
        assert!(parse_cursor(s.as_bytes()).is_err(), "{s:?} accepted");
    }
}
