//! The first differential harness export's recorded answers, replayed on
//! the Rust gate (plan Task 20, review of PR #181: kept next to
//! `tests/diff_fixed.rs`, never re-recorded).
//!
//! `tests/vectors/diff_fixed_answers_50886212472.json` is the export of the
//! green harness run CI 50886212472 (`tests/gate_diff/run.py --export`,
//! Python gate 3.15.2 against this gate, pass bar B), the file
//! `tests/diff_fixed.rs` replayed at commit 3b1ebc2. Its requests were proven
//! against the Python oracle, which is gone, so they can't be proven again:
//! this test is that commit's `diff_fixed.rs` unchanged but for this header,
//! the file name and the count, which is now exact. The file holds answers
//! only (no log, opened-log or secret-scan record): the newer export
//! (`tests/vectors/diff_fixed.json`, run 50896926517) carries those.
//!
//! It holds, in order, everything the harness sent to the Rust
//! gate: every gate start (its environment, paths as placeholders) and
//! stop, every fixture-file change (bytes, mtime, mode), and every request
//! (the raw bytes on the wire and the clock it was sent at): the exchanges
//! the harness compared — the Python suite's requests, the sign-in vectors,
//! the accepted classes' examples, the generated requests and raw heads of
//! every VPN mode and file phase, the mutated documents, the phase probes —
//! and the /metrics snapshots and health checks between them. For each
//! exchange it holds the Rust gate's answer and whether it was equal to
//! Python's (status, headers but the R7 framing ones, body) or a deny-side
//! difference accepted by a reviewed rule (`rule`).
//!
//! This test rebuilds the same state in order: the fixture tree, one
//! `State` per gate start (as `server::run` builds it, the CRL lists
//! fetched once from a local server with the recorded bytes), the real
//! HTTP server (`server::serve_with`, hyper, the same limits) whose decider
//! is `handler::decide` with the recorded clock. Every request goes over a
//! socket as the harness sent it, and every recorded answer must come back
//! exactly: the status, the reason phrase, every header in order (only an
//! HTTP `Date` may differ), the body. An answer whose `Content-Type` is
//! exactly `text/html; charset=utf-8` (Plan 10a Task 1, the user's rulings
//! of 2026-12-22) is compared by what it shows (`common::html_view`'s
//! projection) and its headers byte for byte but the three ruled
//! exceptions (`compare_html_headers`); status and reason stay exact. A
//! /metrics answer is compared with
//! the background counters (CRL fetch / opened-log failures) by name and
//! `crl_last_success` by presence, as the harness did, and its
//! Content-Length checked against its body.
//!
//! No recorded answer may be skipped or relaxed: a deny the harness saw
//! must stay that deny.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

mod common;

use common::html_view;
use group_gate::config::Config;
use group_gate::crl::Cas;
use group_gate::handler::{decide, State};
use group_gate::metrics::Metrics;
use group_gate::opened_log::LogSink;
use group_gate::server::{install_panic_hook, serve_with, Decider, ServerLimits};
use serde_json::Value;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/diff_fixed_answers_50886212472.json"
);

/// The harness's `send` timeout (each socket operation).
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// /metrics families the harness compared by name only (other threads move
/// them) and by presence only (a wall-clock time).
const BACKGROUND_COUNTERS: &[&str] = &[
    "group_gate_crl_fetch_failures_total",
    "group_gate_opened_log_failures_total",
];
const PRESENCE_GAUGES: &[&str] = &["group_gate_crl_last_success_timestamp_seconds"];

// ── answers as the harness read them (run.py `Answer`) ─────────────────

#[derive(Debug, Clone, PartialEq)]
enum Status {
    Code(u16),
    Closed,
    Garbage,
}

#[derive(Debug, Clone, PartialEq)]
struct Answer {
    status: Status,
    reason: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

fn split_once<'a>(hay: &'a [u8], needle: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    hay.windows(needle.len())
        .position(|w| w == needle)
        .map(|i| (&hay[..i], &hay[i + needle.len()..]))
}

/// run.py `Answer.__init__`: the final status, or `closed` (nothing came
/// back), or `garbage` (anything a strict reader can't take as one final
/// HTTP/1.x answer; the body is then the whole answer).
fn parse_answer(data: &[u8], kept_open: bool, head: bool) -> Answer {
    let garbage = || Answer {
        status: Status::Garbage,
        reason: None,
        headers: Vec::new(),
        body: data.to_vec(),
    };
    if data.is_empty() {
        return Answer {
            status: Status::Closed,
            reason: None,
            headers: Vec::new(),
            body: Vec::new(),
        };
    }
    let Some((hd, body)) = split_once(data, b"\r\n\r\n") else {
        return garbage();
    };
    let bare: Vec<u8> = latin1(hd).replace("\r\n", "").into_bytes();
    if bare.contains(&b'\n') || bare.contains(&b'\r') {
        return garbage();
    }
    let text = latin1(hd);
    let lines: Vec<&str> = text.split("\r\n").collect();
    let first: Vec<&str> = lines[0].splitn(3, ' ').collect();
    if first.len() < 2
        || !["HTTP/1.0", "HTTP/1.1"].contains(&first[0])
        || first[1].len() != 3
        || !first[1].bytes().all(|c| c.is_ascii_digit())
    {
        return garbage();
    }
    let code: u16 = first[1].parse().unwrap();
    if code < 200 || lines[1..].iter().any(|l| !l.contains(':')) {
        return garbage();
    }
    let headers: Vec<(String, String)> = lines[1..]
        .iter()
        .map(|l| {
            let (k, v) = l.split_once(':').unwrap();
            (k.to_string(), v.strip_prefix(' ').unwrap_or(v).to_string())
        })
        .collect();
    let get = |name: &str| -> Vec<&String> {
        headers
            .iter()
            .filter(|(k, _)| k.to_lowercase() == name)
            .map(|(_, v)| v)
            .collect()
    };
    let lengths = get("content-length");
    let length_ok = if !get("transfer-encoding").is_empty() || lengths.len() > 1 {
        false
    } else if let Some(v) = lengths.first() {
        let v = v.trim_matches([' ', '\t']);
        !v.is_empty()
            && v.bytes().all(|c| c.is_ascii_digit())
            && ((head && body.is_empty()) || v.parse::<usize>().ok() == Some(body.len()))
    } else {
        !kept_open
    };
    if !length_ok {
        return garbage();
    }
    Answer {
        status: Status::Code(code),
        reason: Some(first.get(2).copied().unwrap_or("").to_string()),
        headers,
        body: body.to_vec(),
    }
}

/// The recorded Rust answer (run.py `Export.mark`).
fn recorded_answer(rec: &Value, contents: &HashMap<String, Vec<u8>>) -> Answer {
    let status = match &rec["status"] {
        Value::Number(n) => Status::Code(u16::try_from(n.as_u64().unwrap()).unwrap()),
        Value::String(s) if s == "closed" => Status::Closed,
        Value::String(s) if s == "garbage" => Status::Garbage,
        other => panic!("recorded status {other}"),
    };
    Answer {
        status,
        reason: rec["reason"].as_str().map(String::from),
        headers: rec["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| (h[0].as_str().unwrap().into(), h[1].as_str().unwrap().into()))
            .collect(),
        body: contents[rec["body"].as_str().unwrap()].clone(),
    }
}

fn is_http_date(v: &str) -> bool {
    let re = regex::Regex::new(
        r"^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d\d (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d\d:\d\d:\d\d GMT$",
    )
    .unwrap();
    re.is_match(v)
}

/// The view both answers are compared in: an HTTP `Date` (and, on
/// /metrics, the Content-Length, checked against the body first) as a
/// placeholder; on /metrics the background counters by name and
/// `crl_last_success` by presence (run.py `metrics_view`).
fn view(a: &Answer, metrics: bool) -> Result<Answer, String> {
    let mut out = a.clone();
    for (k, v) in &mut out.headers {
        let kl = k.to_lowercase();
        if kl == "date" {
            if !is_http_date(v) {
                return Err(format!("Date {v:?} is not an HTTP date"));
            }
            *v = "<date>".into();
        } else if kl == "content-length" && metrics {
            if v.parse::<usize>().ok() != Some(a.body.len()) {
                return Err(format!(
                    "Content-Length {v} with a {}-byte body",
                    a.body.len()
                ));
            }
            *v = "<length>".into();
        }
    }
    if metrics && matches!(a.status, Status::Code(_)) {
        let text = String::from_utf8(a.body.clone()).map_err(|_| "/metrics not UTF-8")?;
        let lines: Vec<String> = text
            .split('\n')
            .map(|line| {
                if line.is_empty() || line.starts_with('#') {
                    return line.to_string();
                }
                let Some((name, _)) = line.rsplit_once(' ') else {
                    return line.to_string();
                };
                let fam = name.split('{').next().unwrap();
                if BACKGROUND_COUNTERS.contains(&fam) {
                    format!("{name} <background>")
                } else if PRESENCE_GAUGES.contains(&fam) {
                    format!("{name} <present>")
                } else {
                    line.to_string()
                }
            })
            .collect();
        out.body = lines.join("\n").into_bytes();
    }
    Ok(out)
}

/// What differs between a live and a recorded answer's views (empty:
/// equal). Status and reason byte-exact. A recorded HTML answer
/// (`html_view::is_html`): headers by `compare_html_headers`, the body by
/// its projection. Every other answer: headers and body byte for byte.
fn view_diff(vg: &Answer, vw: &Answer, head: bool) -> Vec<String> {
    let mut diff = Vec::new();
    if vg.status != vw.status || vg.reason != vw.reason {
        diff.push(format!(
            "status {:?} {:?}, recorded {:?} {:?}",
            vg.status, vg.reason, vw.status, vw.reason
        ));
    }
    if let Status::Code(code) = vw.status {
        if html_view::is_html(&vw.headers) {
            let live_deny = html_view::live_deny_csp();
            diff.extend(html_view::compare_html_answer(
                &vw.headers,
                &vw.body,
                &vg.headers,
                &vg.body,
                head,
                &html_view::live_style_hash(&vw.headers),
                html_view::deny_csp_for(code, &vw.headers, &vw.body, &live_deny),
            ));
            return diff;
        }
    }
    if vg.headers != vw.headers {
        diff.push(format!(
            "headers {:?}\n      recorded {:?}",
            vg.headers, vw.headers
        ));
    }
    if vg.body != vw.body {
        diff.push(format!(
            "body {} bytes {:?}…, recorded {} bytes {:?}…",
            vg.body.len(),
            latin1(&vg.body[..vg.body.len().min(200)]),
            vw.body.len(),
            latin1(&vw.body[..vw.body.len().min(200)])
        ));
    }
    diff
}

// ── the wire ───────────────────────────────────────────────────────────

/// run.py `send`: the whole answer up to the server's close (kept_open =
/// a read timed out).
fn send(addr: SocketAddr, raw: &[u8]) -> (Vec<u8>, bool) {
    let mut s = TcpStream::connect_timeout(&addr, SEND_TIMEOUT).unwrap();
    s.set_read_timeout(Some(SEND_TIMEOUT)).unwrap();
    s.set_write_timeout(Some(SEND_TIMEOUT)).unwrap();
    let _ = s.write_all(raw);
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return (out, false),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return (out, true)
            }
            Err(_) => return (out, false),
        }
    }
}

/// The request's target: (method, path before `?`), as run.py `exchange`.
fn target(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let end = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .or_else(|| raw.iter().position(|&c| c == b'\n'))
        .unwrap_or(raw.len());
    let first = &raw[..end];
    let mut parts = first.split(|&c| c == b' ');
    let method = parts.next().unwrap_or_default().to_vec();
    let path = parts
        .next()
        .map(|p| p.split(|&c| c == b'?').next().unwrap().to_vec())
        .unwrap_or_default();
    (method, path)
}

/// The fake Vault serving the recorded lists (fixtures.py `CrlServer`).
fn crl_server(lists: HashMap<String, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(1) => head.push(b[0]),
                    _ => break,
                }
            }
            let line = latin1(&head);
            let path = line.split(' ').nth(1).unwrap_or("").to_string();
            let reply = match lists.get(&path) {
                Some(body) => {
                    let mut r =
                        format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", body.len())
                            .into_bytes();
                    r.extend_from_slice(body);
                    r
                }
                None => b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
            };
            let _ = s.write_all(&reply);
        }
    });
    base
}

// ── the replay ─────────────────────────────────────────────────────────

struct Gate {
    addr: SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Gate {
    fn stop(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

struct Replay {
    dir: PathBuf,
    tree: PathBuf,
    crl_base: String,
    clock: Arc<Mutex<f64>>,
    starts: usize,
}

impl Replay {
    /// A gate start: `server::run`'s State (CRL cache first, the CA files'
    /// start-up reads), the lists fetched once at the recorded start time,
    /// then the gate port with the recorded clock.
    fn start(&mut self, ev: &Value) -> Gate {
        self.starts += 1;
        let t = ev["t"].as_f64().unwrap();
        let opened = self.dir.join("opened");
        let state = self.dir.join(format!("crl-order-{}.json", self.starts));
        let mut env: Vec<(String, String)> = ev["env"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                let v = v
                    .as_str()
                    .unwrap()
                    .replace("{STATE}", state.to_str().unwrap())
                    .replace("{CRL}", &self.crl_base)
                    .replace("{OPENED}", opened.to_str().unwrap())
                    .replace("{TREE}", self.tree.to_str().unwrap());
                (k.clone(), v)
            })
            .filter(|(k, _)| k != "GATE_OPENED_GID")
            .collect();
        env.push((
            "GATE_OPENED_GID".into(),
            rustix::process::getgid().as_raw().to_string(),
        ));
        env.push(("GATE_PORT".into(), "8080".into()));
        let names: Vec<OsString> = env.iter().map(|(k, _)| OsString::from(k)).collect();
        let get = |name: &str| {
            env.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| OsString::from(v))
        };
        let cfg = Config::from_env(&get, &names).unwrap();
        let log: LogSink = Arc::new(|_l: String| {});
        let crl = State::crl_from(&cfg, &log).unwrap();
        let st = Arc::new(State::with_crl(cfg, Metrics::new(), log.clone(), crl));
        for path in [&st.cfg.yubikey_ca_file, &st.cfg.browser_ca_file] {
            st.cas.ca_subject_cn(path, &mut |_| {});
        }
        let clock = Arc::clone(&self.clock);
        let decider: Decider =
            Arc::new(move |req, st, _now| decide(req, st, *clock.lock().unwrap()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                if let Some(cache) = st.crl.clone() {
                    let cas = Cas {
                        cas: &st.cas,
                        paths: &st.ca_paths,
                    };
                    cache.refresh(&st.metrics, &|| t, cas, &|_| {}).await;
                }
                ready_tx.send(()).unwrap();
                let l = tokio::net::TcpListener::from_std(listener).unwrap();
                tokio::select! {
                    () = serve_with(l, st, decider, ServerLimits::default()) => {}
                    _ = rx => {}
                }
            });
        });
        ready_rx.recv().unwrap();
        Gate {
            addr,
            stop: Some(tx),
            thread: Some(thread),
        }
    }

    /// A fixture file as it was (run.py `Export.scan`): an atomic replace
    /// with the recorded bytes, mtime and mode (a new inode, as Tree.write).
    fn file(&self, ev: &Value, contents: &HashMap<String, Vec<u8>>) {
        let path = self.tree.join(ev["name"].as_str().unwrap());
        let clear = |p: &Path| {
            if p.is_dir() && !p.is_symlink() {
                std::fs::remove_dir_all(p).unwrap();
            } else if std::fs::symlink_metadata(p).is_ok() {
                std::fs::remove_file(p).unwrap();
            }
        };
        match ev["kind"].as_str().unwrap() {
            "missing" => clear(&path),
            "dir" => {
                clear(&path);
                std::fs::create_dir(&path).unwrap();
            }
            "file" => {
                let tmp = path.with_extension("replay-tmp");
                std::fs::write(&tmp, &contents[ev["sha"].as_str().unwrap()]).unwrap();
                let f = std::fs::File::options().write(true).open(&tmp).unwrap();
                f.set_modified(
                    SystemTime::UNIX_EPOCH + Duration::from_nanos(ev["mtime_ns"].as_u64().unwrap()),
                )
                .unwrap();
                drop(f);
                let mode = u32::try_from(ev["mode"].as_u64().unwrap()).unwrap();
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)).unwrap();
                if path.is_dir() && !path.is_symlink() {
                    std::fs::remove_dir_all(&path).unwrap();
                }
                std::fs::rename(&tmp, &path).unwrap();
            }
            other => panic!("file kind {other}"),
        }
    }
}

fn first_line(raw: &[u8]) -> String {
    let end = raw
        .iter()
        .position(|&c| c == b'\n')
        .unwrap_or(raw.len())
        .min(160);
    latin1(&raw[..end]).trim_end().to_string()
}

#[test]
fn first_export_answers_replay() {
    install_panic_hook();
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    assert_eq!(
        doc["passed"],
        Value::Bool(true),
        "the export is not of a green run"
    );
    let contents: HashMap<String, Vec<u8>> = doc["contents"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), common::b64decode(v.as_str().unwrap())))
        .collect();
    let lists: HashMap<String, Vec<u8>> = doc["crl"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), contents[v.as_str().unwrap()].clone()))
        .collect();
    let dir = std::env::temp_dir().join(format!("gg-diff-fixed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let tree = dir.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::create_dir_all(dir.join("opened")).unwrap();
    let mut r = Replay {
        dir: dir.clone(),
        tree,
        crl_base: crl_server(lists),
        clock: Arc::new(Mutex::new(0.0)),
        starts: 0,
    };
    let mut gate: Option<Gate> = None;
    let mut problems: Vec<String> = Vec::new();
    let mut answers = 0usize;
    let mut sends = 0usize;
    let mut by_result: std::collections::BTreeMap<String, usize> = Default::default();
    let mut statuses: std::collections::BTreeMap<String, usize> = Default::default();
    for (i, ev) in doc["events"].as_array().unwrap().iter().enumerate() {
        match ev["ev"].as_str().unwrap() {
            "start" => {
                assert!(gate.is_none(), "#{i}: a start while a gate runs");
                gate = Some(r.start(ev));
            }
            "stop" => gate.take().expect("a stop with no gate").stop(),
            "file" => r.file(ev, &contents),
            "send" => {
                sends += 1;
                let g = gate.as_ref().expect("a send with no gate");
                let raw = &contents[ev["raw"].as_str().unwrap()];
                *r.clock.lock().unwrap() = ev["t"].as_f64().unwrap();
                let (data, kept_open) = send(g.addr, raw);
                let Some(ex) = ev.get("exchange") else {
                    continue;
                };
                answers += 1;
                let result = match ex["rule"].as_str() {
                    Some(rule) => format!("{} ({rule})", ex["result"].as_str().unwrap()),
                    None => ex["result"].as_str().unwrap().to_string(),
                };
                *by_result.entry(result).or_default() += 1;
                let (method, path) = target(raw);
                let metrics = path == b"/metrics";
                let got = parse_answer(&data, kept_open, method == b"HEAD");
                let want = recorded_answer(&ex["rust"], &contents);
                *statuses.entry(format!("{:?}", want.status)).or_default() += 1;
                let (vg, vw) = match (view(&got, metrics), view(&want, metrics)) {
                    (Ok(a), Ok(b)) => (a, b),
                    (a, b) => {
                        problems.push(format!("#{i}: {a:?} / recorded {b:?}"));
                        continue;
                    }
                };
                let diff = view_diff(&vg, &vw, method == b"HEAD");
                if !diff.is_empty() {
                    if let Some(d) = std::env::var_os("DIFF_FIXED_DUMP") {
                        let d = PathBuf::from(d);
                        std::fs::create_dir_all(&d).unwrap();
                        std::fs::write(d.join(format!("{i}.got")), &vg.body).unwrap();
                        std::fs::write(d.join(format!("{i}.want")), &vw.body).unwrap();
                    }
                    problems.push(format!(
                        "#{i} {} {:?} [{}] {}\n    {}",
                        ex["kind"].as_str().unwrap(),
                        ex["label"].as_str().unwrap_or(""),
                        ex["result"].as_str().unwrap(),
                        first_line(raw),
                        diff.join("\n    ")
                    ));
                }
            }
            other => panic!("event {other}"),
        }
    }
    if let Some(g) = gate.take() {
        g.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!(
        "diff_fixed_answers: {answers} recorded answers ({sends} requests, {} gate starts) from seed {}; by outcome {by_result:?}; recorded statuses {statuses:?}",
        r.starts, doc["seed"]
    );
    // Run 50886212472 exactly: a shorter or edited file fails here.
    assert_eq!(doc["seed"].as_u64(), Some(50886212472), "export seed");
    assert_eq!(answers, 7153, "recorded answers of run 50886212472");
    assert_eq!(sends, 14761, "requests of run 50886212472");
    assert_eq!(r.starts, 37, "gate starts of run 50886212472");
    assert_eq!(
        answers as u64,
        doc["counts"]["sent"].as_u64().unwrap(),
        "counts.sent"
    );
    if !problems.is_empty() {
        // Printed first: the gate's panic hook (installed above, R8) keeps a
        // panic's message out of the output.
        let msg = format!(
            "{} of {answers} recorded answers not reproduced:\n{}",
            problems.len(),
            problems
                .iter()
                .take(30)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("\n")
        );
        eprintln!("{msg}");
        panic!("{msg}");
    }
}
