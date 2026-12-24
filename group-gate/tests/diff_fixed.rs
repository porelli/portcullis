//! The differential harness's last green run, replayed on the Rust gate
//! (plan Task 20: the Python gate and its harness are gone; this test keeps
//! everything they checked on the Rust gate's side).
//!
//! `tests/vectors/diff_fixed.json` is the export of the last green run of
//! the differential harness (`tests/gate_diff/run.py --export`, Python gate
//! against this gate, pass bar B), made just before the Python side was
//! deleted. It holds, in order, everything the harness sent to the Rust
//! gate and everything that gate did:
//! - every gate start (its environment, paths as placeholders) and stop,
//!   and every fixture-file change (bytes, mtime, mode);
//! - every request (the raw bytes on the wire and the clock it was sent
//!   at) with the whole answer: the exchanges the harness compared — the
//!   Python suite's requests, the sign-in vectors, the accepted classes'
//!   examples, the generated requests and raw heads of every VPN mode and
//!   file phase, the mutated documents, the phase probes — and the /metrics
//!   snapshots (after every exchange) and /healthz checks between them;
//! - for each exchange, whether it was equal to Python's answer or a
//!   deny-side difference accepted by a reviewed rule (`rule`), and the
//!   opened-log lines the Rust gate wrote for it;
//! - every line the Rust gate printed (`line` events, per start);
//! - the strings the harness's secret scan looked for.
//!
//! This test rebuilds the same state in order: the fixture tree, one
//! `State` per gate start (`server::start_state`, as `server::run`: its
//! start-up lines included), the CRL lists fetched from a local server with
//! the recorded bytes (at the start, then again wherever the recorded log
//! shows a refresh that printed), the real HTTP server
//! (`server::serve_with`, hyper, the same limits) whose decider is
//! `handler::decide` with the recorded clock. Every request goes over a
//! socket as the harness sent it, and must reproduce, exactly:
//! - the answer: the status, the reason phrase, every header in order
//!   (only an HTTP `Date` may differ), the body. An answer whose
//!   `Content-Type` is exactly `text/html; charset=utf-8` (Plan 10a Task 1,
//!   the user's rulings of 2026-12-22) by what it shows (`common::html_view`'s
//!   projection), its headers byte for byte but the three ruled exceptions
//!   (`compare_html_headers`). A /metrics answer is
//!   compared with the CRL fetch failures by name and `crl_last_success` by
//!   presence (both follow the gate's own refresh clock); every other
//!   series, the per-request counters included, by value. Content-Length is
//!   checked against the body;
//! - the opened-log lines it wrote (the time aside): the sign-in history,
//!   none on a deny;
//! - the gate's log: per start, its request and start-up lines in order,
//!   its CRL refresh lines in order, its opened-log writer lines as a
//!   multiset;
//! - the secret scan: no marker or certificate slice in any log line,
//!   opened-log line or /metrics answer, and none in an answer but the
//!   request's own token headers echoed and its own page (run.py
//!   `scan_answer`).
//!
//! Nothing recorded may be skipped or relaxed: a deny the harness saw must
//! stay that deny, and every count must be the recorded one.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::html_view;
use group_gate::config::Config;
use group_gate::crl::{warn_crl_coverage, Cas};
use group_gate::handler::{decide, State};
use group_gate::opened_log::LogSink;
use group_gate::server::{install_panic_hook, serve_with, start_state, Decider, ServerLimits};
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::OsString;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/diff_fixed.json");

/// The harness's `send` timeout (each socket operation).
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// /metrics families compared by name only (the gate's own CRL refresh
/// clock moves it) and by presence only (a wall-clock time).
const BACKGROUND_COUNTERS: &[&str] = &["group_gate_crl_fetch_failures_total"];
const PRESENCE_GAUGES: &[&str] = &["group_gate_crl_last_success_timestamp_seconds"];

/// Log lines of the CRL refresh (its own thread in the gate: run.py
/// `BACKGROUND`'s CRL lines) and of the opened-log writer (its thread).
const REFRESH_LINES: &[&str] = &[
    r"^group-gate: CRL (loaded from|fetch from) ",
    r"^group-gate: WARNING no list in GATE_(DELTA_)?CRL_URLS",
    r"^group-gate: WARNING cannot save the CRL order state ",
    r"^group-gate: the first-read check failed",
    r"^group-gate: the CRL refresh interval",
];
const WRITER_LINES: &[&str] = &[
    r"^group-gate: opened log (write failed|prune)",
    r"^group-gate: pruned \d+ opened log",
];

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

// ── the secret scan (fixtures.py `Secrets`, run.py `scan_answer`) ──────

struct Secrets {
    prefix: String,
    marker: Regex,
    literals: Vec<String>,
}

impl Secrets {
    fn from(doc: &Value) -> Secrets {
        let prefix = doc["secrets"]["prefix"].as_str().unwrap().to_string();
        let literals: Vec<String> = doc["secrets"]["literals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect();
        assert!(!literals.is_empty(), "no certificate slices to scan for");
        Secrets {
            marker: Regex::new(&format!(r"{}\d{{4}}", regex::escape(&prefix))).unwrap(),
            prefix,
            literals,
        }
    }

    /// `find_all`: every marker (or the bare prefix) and registered literal.
    fn find_all(&self, text: &str) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self
            .marker
            .find_iter(text)
            .map(|m| m.as_str().to_string())
            .collect();
        if out.is_empty() && text.contains(&self.prefix) {
            out.insert(self.prefix.clone());
        }
        for s in &self.literals {
            if text.contains(s.as_str()) {
                out.insert(s.clone());
            }
        }
        out
    }

    fn any(&self, text: &str) -> bool {
        !self.find_all(text).is_empty()
    }

    /// `scan_answer`: a secret in the answer but the request's own token
    /// headers echoed unchanged in the head and the markers its own page
    /// (request line, X-Forwarded-Uri / -Host) carries. Some(where).
    fn leak_in_answer(&self, raw: &[u8], data: &[u8]) -> Option<String> {
        let text = latin1(data);
        if !self.any(&text) {
            return None;
        }
        let fields = header_fields(raw);
        let sent: BTreeSet<(String, String)> = fields
            .iter()
            .map(|(n, v)| (latin1(n.trim_ascii()).to_ascii_lowercase(), latin1(v)))
            .collect();
        let (hd, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let mut kept: Vec<&str> = Vec::new();
        for line in hd.split("\r\n") {
            if let Some((name, value)) = line.split_once(':') {
                let n = name.to_lowercase();
                if ECHOED.contains(&n.as_str())
                    && sent.contains(&(n.clone(), value.trim_matches([' ', '\t']).to_string()))
                {
                    continue;
                }
            }
            kept.push(line);
        }
        kept.push(body);
        let hits = self.find_all(&kept.join("\r\n"));
        if hits.is_empty() {
            return None;
        }
        let mut page = vec![latin1(&head_lines(raw)[0])];
        for (n, v) in &fields {
            let n = n.trim_ascii().to_ascii_lowercase();
            if n == b"x-forwarded-uri" || n == b"x-forwarded-host" {
                page.push(latin1(v));
            }
        }
        let own = self.find_all(&page.join("\n"));
        let leaked: Vec<&String> = hits.difference(&own).collect();
        if leaked.is_empty() {
            return None;
        }
        let at = kept[..kept.len() - 1]
            .iter()
            .find(|l| leaked.iter().any(|s| l.contains(s.as_str())))
            .map_or("the body".to_string(), |l| {
                format!("header {}", l.split(':').next().unwrap_or(""))
            });
        Some(at)
    }
}

/// The token headers group-gate echoes unchanged on an allow (run.py
/// `Harness.ECHOED`).
const ECHOED: &[&str] = &["authorization", "x-forwarded-access-token"];

fn head_of(raw: &[u8]) -> &[u8] {
    for sep in [&b"\r\n\r\n"[..], b"\n\n"] {
        if let Some(i) = raw.windows(sep.len()).position(|w| w == sep) {
            return &raw[..i];
        }
    }
    raw
}

fn head_lines(raw: &[u8]) -> Vec<Vec<u8>> {
    head_of(raw)
        .split(|&c| c == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l).to_vec())
        .collect()
}

fn header_fields(raw: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    head_lines(raw)
        .into_iter()
        .skip(1)
        .filter_map(|l| {
            let i = l.iter().position(|&c| c == b':')?;
            let v = &l[i + 1..];
            let start = v
                .iter()
                .position(|&c| c != b' ' && c != b'\t')
                .unwrap_or(v.len());
            let end = v
                .iter()
                .rposition(|&c| c != b' ' && c != b'\t')
                .map_or(start, |e| e + 1);
            Some((l[..i].to_vec(), v[start..end.max(start)].to_vec()))
        })
        .collect()
}

// ── the replay ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Request,
    Refresh,
    Writer,
}

struct Classes {
    refresh: Vec<Regex>,
    writer: Vec<Regex>,
}

impl Classes {
    fn new() -> Classes {
        let all = |v: &[&str]| v.iter().map(|p| Regex::new(p).unwrap()).collect();
        Classes {
            refresh: all(REFRESH_LINES),
            writer: all(WRITER_LINES),
        }
    }

    fn of(&self, line: &str) -> Kind {
        if self.refresh.iter().any(|r| r.is_match(line)) {
            Kind::Refresh
        } else if self.writer.iter().any(|r| r.is_match(line)) {
            Kind::Writer
        } else {
            Kind::Request
        }
    }
}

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

/// One gate start: its State, what it printed, the recorded log so far.
struct Start {
    st: Arc<State>,
    state_file: String,
    printed: Arc<Mutex<Vec<String>>>,
    refresh_printed: Vec<String>,
    pending: VecDeque<String>,
    hook_done: bool,
    refreshes: usize,
    recorded_request: Vec<String>,
    recorded_writer: Vec<String>,
    recorded_refresh: usize,
    metrics_prev: Option<Vec<String>>,
}

struct Replay {
    dir: PathBuf,
    tree: PathBuf,
    opened: PathBuf,
    crl_base: String,
    clock: Arc<Mutex<f64>>,
    starts: Vec<Start>,
    rt: tokio::runtime::Runtime,
    offsets: HashMap<String, u64>,
    classes: Classes,
    problems: Vec<String>,
}

fn opened_view(line: &str) -> String {
    let re = Regex::new(r#"^\{"time":"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ","#).unwrap();
    re.replace(line, r#"{"time":"<time>","#).into_owned()
}

impl Replay {
    /// A line as the export wrote it: the port and paths as placeholders.
    fn normalise(&self, g: usize, line: &str) -> String {
        line.replace("listening on :8080,", "listening on :{PORT},")
            .replace(&self.starts[g].state_file, "{STATE}")
            .replace(&self.crl_base, "{CRL}")
            .replace(self.opened.to_str().unwrap(), "{OPENED}")
            .replace(self.tree.to_str().unwrap(), "{TREE}")
    }

    /// A gate start: `server::start_state` (as `server::run`: the CRL cache,
    /// the start-up lines, the CA files' reads), the lists fetched at the
    /// recorded start time (the gate's first refresh), then the gate port
    /// with the recorded clock.
    fn start(&mut self, ev: &Value) -> Gate {
        let g = self.starts.len();
        assert_eq!(
            ev["g"].as_u64(),
            Some(u64::try_from(g + 1).unwrap()),
            "start ids in order"
        );
        let t = ev["t"].as_f64().unwrap();
        let state = self.dir.join(format!("crl-order-{}.json", g + 1));
        let state_file = state.to_str().unwrap().to_string();
        let mut env: Vec<(String, String)> = ev["env"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                let v = v
                    .as_str()
                    .unwrap()
                    .replace("{STATE}", &state_file)
                    .replace("{CRL}", &self.crl_base)
                    .replace("{OPENED}", self.opened.to_str().unwrap())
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
        let printed = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&printed);
        let log: LogSink = Arc::new(move |l: String| sink.lock().unwrap().push(l));
        let st = start_state(cfg, &log).unwrap_or_else(|e| panic!("start #{}: {e}", g + 1));
        self.starts.push(Start {
            st: Arc::clone(&st),
            state_file,
            printed,
            refresh_printed: Vec::new(),
            pending: VecDeque::new(),
            hook_done: false,
            refreshes: 0,
            recorded_request: Vec::new(),
            recorded_writer: Vec::new(),
            recorded_refresh: 0,
            metrics_prev: None,
        });
        self.refresh(g, t);
        let clock = Arc::clone(&self.clock);
        let decider: Decider =
            Arc::new(move |req, st, _now| decide(req, st, *clock.lock().unwrap()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let l = tokio::net::TcpListener::from_std(listener).unwrap();
                tokio::select! {
                    () = serve_with(l, st, decider, ServerLimits::default()) => {}
                    _ = rx => {}
                }
            });
        });
        Gate {
            addr,
            stop: Some(tx),
            thread: Some(thread),
        }
    }

    /// One pass of the gate's CRL refresh at `t` (`run_forever`'s body: the
    /// lists in order, the order state saved, the first-read check once
    /// every list was read); its lines wait in `pending` for the recorded
    /// ones.
    ///
    /// A copy of the production loop: `src/crl.rs:CrlCache::run_forever`
    /// (one `refresh`, then the first-read hook once `all_read()`), driven by
    /// `src/server.rs:run_crl` with the hook `server.rs` builds in
    /// `server::run` (`warn_crl_coverage`, which never fails, so the
    /// "first-read check failed" line can't come from it here). The sleep
    /// between passes is replaced by the recorded refresh lines. A change to
    /// either function (its order, its hook, its lines) must be mirrored
    /// here, or this replay tests a loop the gate no longer runs.
    fn refresh(&mut self, g: usize, t: f64) {
        let st = Arc::clone(&self.starts[g].st);
        let Some(cache) = st.crl.clone() else {
            return;
        };
        let out: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let sink = |l: String| out.lock().unwrap().push(l);
        let cas = Cas {
            cas: &st.cas,
            paths: &st.ca_paths,
        };
        self.rt
            .block_on(cache.refresh(&st.metrics, &|| t, cas, &sink));
        let s = &mut self.starts[g];
        s.refreshes += 1;
        if !s.hook_done && cache.all_read() {
            s.hook_done = true;
            warn_crl_coverage(Some(&cache), &st.cas, &st.ca_paths, &mut |l| {
                out.lock().unwrap().push(l);
            });
        }
        for l in out.into_inner().unwrap() {
            let n = self.normalise(g, &l);
            if self.classes.of(&n) != Kind::Refresh {
                self.problems.push(format!(
                    "start #{}: the CRL refresh printed {n:?}, not a refresh line",
                    g + 1
                ));
            }
            self.starts[g].refresh_printed.push(n.clone());
            self.starts[g].pending.push_back(n);
        }
    }

    /// A line the gate printed in the recorded run.
    fn line(&mut self, i: usize, ev: &Value) {
        let g = usize::try_from(ev["g"].as_u64().unwrap()).unwrap() - 1;
        assert!(
            g < self.starts.len(),
            "#{i}: a line of a start not yet made"
        );
        let text = ev["text"].as_str().unwrap().to_string();
        match self.classes.of(&text) {
            Kind::Request => self.starts[g].recorded_request.push(text),
            Kind::Writer => self.starts[g].recorded_writer.push(text),
            Kind::Refresh => {
                self.starts[g].recorded_refresh += 1;
                if self.starts[g].pending.is_empty() {
                    // The recorded gate refreshed and printed here.
                    self.refresh(g, ev["t"].as_f64().unwrap());
                }
                match self.starts[g].pending.pop_front() {
                    Some(got) if got == text => {}
                    Some(got) => self.problems.push(format!(
                        "#{i} start #{}: CRL refresh line {got:?}, recorded {text:?}",
                        g + 1
                    )),
                    None => self.problems.push(format!(
                        "#{i} start #{}: no CRL refresh line, recorded {text:?}",
                        g + 1
                    )),
                }
            }
        }
    }

    /// The opened-log lines written since the last call (whole lines),
    /// after the writer has written every line recorded so far.
    fn opened_new(&mut self, g: usize) -> Vec<String> {
        if !self.starts[g].st.opened.flush(Duration::from_secs(10)) {
            self.problems
                .push(format!("start #{}: the opened log didn't flush", g + 1));
        }
        let mut names: Vec<String> = std::fs::read_dir(&self.opened)
            .unwrap()
            .filter_map(|e| {
                let e = e.unwrap();
                e.file_type()
                    .unwrap()
                    .is_file()
                    .then(|| e.file_name().into_string().unwrap())
            })
            .collect();
        names.sort();
        let mut out = Vec::new();
        for name in names {
            let data = std::fs::read(self.opened.join(&name)).unwrap();
            let start = usize::try_from(*self.offsets.get(&name).unwrap_or(&0)).unwrap();
            let chunk = &data[start.min(data.len())..];
            let whole = chunk.iter().rposition(|&c| c == b'\n').map_or(0, |p| p + 1);
            self.offsets
                .insert(name, u64::try_from(start + whole).unwrap());
            out.extend(
                String::from_utf8_lossy(&chunk[..whole])
                    .lines()
                    .map(String::from),
            );
        }
        out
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

    /// The recorded whole answer of a send (run.py `Export.answer_record`):
    /// a /metrics body rebuilt from the start's previous one.
    fn recorded_send_answer(
        &mut self,
        g: usize,
        rec: &Value,
        contents: &HashMap<String, Vec<u8>>,
    ) -> Result<Answer, String> {
        let status = match &rec["status"] {
            Value::Number(n) => Status::Code(u16::try_from(n.as_u64().unwrap()).unwrap()),
            Value::String(s) if s == "closed" => Status::Closed,
            Value::String(s) if s == "garbage" => Status::Garbage,
            other => panic!("recorded status {other}"),
        };
        let body = if let Some(b) = rec.get("body") {
            contents[b.as_str().unwrap()].clone()
        } else if let Some(b) = rec.get("metrics_body") {
            let body = contents[b.as_str().unwrap()].clone();
            self.starts[g].metrics_prev = Some(
                String::from_utf8_lossy(&body)
                    .split('\n')
                    .map(String::from)
                    .collect(),
            );
            body
        } else {
            let Some(mut lines) = self.starts[g].metrics_prev.clone() else {
                return Err("a /metrics change with no earlier /metrics answer".into());
            };
            for c in rec["metrics_changed"].as_array().unwrap() {
                let at = usize::try_from(c[0].as_u64().unwrap()).unwrap();
                lines[at] = c[1].as_str().unwrap().to_string();
            }
            self.starts[g].metrics_prev = Some(lines.clone());
            lines.join("\n").into_bytes()
        };
        Ok(Answer {
            status,
            reason: rec["reason"].as_str().map(String::from),
            headers: rec["headers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| (h[0].as_str().unwrap().into(), h[1].as_str().unwrap().into()))
                .collect(),
            body,
        })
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

/// What differs between two answers' views (empty: equal). Status and
/// reason byte-exact. A recorded HTML answer (`html_view::is_html`):
/// headers by `compare_html_headers` (the three ruled exceptions), the body
/// by its projection. Every other answer: headers and body byte for byte.
fn answer_diff(got: &Answer, want: &Answer, metrics: bool, head: bool) -> Vec<String> {
    let (vg, vw) = match (view(got, metrics), view(want, metrics)) {
        (Ok(a), Ok(b)) => (a, b),
        (a, b) => return vec![format!("{a:?} / recorded {b:?}")],
    };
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
        let lg = latin1(&vg.body);
        let lw = latin1(&vw.body);
        let first = lg
            .split('\n')
            .zip(lw.split('\n'))
            .find(|(a, b)| a != b)
            .map(|(a, b)| format!(" (first differing line {a:?}, recorded {b:?})"))
            .unwrap_or_default();
        diff.push(format!(
            "body {} bytes {:?}…, recorded {} bytes {:?}…{first}",
            vg.body.len(),
            latin1(&vg.body[..vg.body.len().min(200)]),
            vw.body.len(),
            latin1(&vw.body[..vw.body.len().min(200)])
        ));
    }
    diff
}

fn count(doc: &Value, key: &str) -> usize {
    usize::try_from(
        doc["counts"][key]
            .as_u64()
            .unwrap_or_else(|| panic!("counts.{key}")),
    )
    .unwrap()
}

#[test]
fn harness_run_replays() {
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
    let secrets = Secrets::from(&doc);
    let dir = std::env::temp_dir().join(format!("gg-diff-fixed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let tree = dir.join("tree");
    let opened = dir.join("opened");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::create_dir_all(&opened).unwrap();
    let mut r = Replay {
        dir: dir.clone(),
        tree,
        opened,
        crl_base: crl_server(lists),
        clock: Arc::new(Mutex::new(0.0)),
        starts: Vec::new(),
        rt: tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap(),
        offsets: HashMap::new(),
        classes: Classes::new(),
        problems: Vec::new(),
    };
    let mut gate: Option<Gate> = None;
    let mut answers = 0usize;
    let mut sends = 0usize;
    let mut snapshots = 0usize;
    let mut others = 0usize;
    let mut opened_lines = 0usize;
    let mut log_lines = 0usize;
    let mut by_result: BTreeMap<String, usize> = BTreeMap::new();
    let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
    let mut scanned: Vec<String> = Vec::new();
    for (i, ev) in doc["events"].as_array().unwrap().iter().enumerate() {
        match ev["ev"].as_str().unwrap() {
            "start" => {
                assert!(gate.is_none(), "#{i}: a start while a gate runs");
                gate = Some(r.start(ev));
            }
            "stop" => {
                let g = r.starts.len() - 1;
                let got: Vec<String> = r.opened_new(g).iter().map(|l| opened_view(l)).collect();
                let want: Vec<String> = ev["opened"]
                    .as_array()
                    .expect("stop without its opened-log lines")
                    .iter()
                    .map(|l| opened_view(l.as_str().unwrap()))
                    .collect();
                opened_lines += want.len();
                if got != want {
                    r.problems.push(format!(
                        "#{i} stop of start #{}: opened-log lines {got:?}, recorded {want:?}",
                        g + 1
                    ));
                }
                scanned.extend(got);
                gate.take().expect("a stop with no gate").stop();
            }
            "file" => r.file(ev, &contents),
            "line" => {
                log_lines += 1;
                r.line(i, ev);
            }
            "send" => {
                sends += 1;
                let g = r.starts.len() - 1;
                let addr = gate.as_ref().expect("a send with no gate").addr;
                let raw = &contents[ev["raw"].as_str().unwrap()];
                *r.clock.lock().unwrap() = ev["t"].as_f64().unwrap();
                let (data, kept_open) = send(addr, raw);
                let (method, path) = target(raw);
                let metrics = path == b"/metrics";
                let got = parse_answer(&data, kept_open, method == b"HEAD");
                // The secret scan of the answer.
                if metrics {
                    if secrets.any(&latin1(&data)) {
                        r.problems
                            .push(format!("#{i}: a secret in a /metrics answer"));
                    }
                } else if let Some(at) = secrets.leak_in_answer(raw, &data) {
                    r.problems.push(format!(
                        "#{i} {}: a secret in the answer ({at})",
                        first_line(raw)
                    ));
                }
                // The whole answer, every send (snapshots and health checks too).
                let rec = ev
                    .get("answer")
                    .unwrap_or_else(|| panic!("#{i}: a send without its answer"));
                match r.recorded_send_answer(g, rec, &contents) {
                    Ok(want) => {
                        let diff = answer_diff(&got, &want, metrics, method == b"HEAD");
                        if !diff.is_empty() {
                            r.problems.push(format!(
                                "#{i} {}: answer\n    {}",
                                first_line(raw),
                                diff.join("\n    ")
                            ));
                        }
                    }
                    Err(e) => r.problems.push(format!("#{i}: {e}")),
                }
                let written: Vec<String> = r.opened_new(g).iter().map(|l| opened_view(l)).collect();
                scanned.extend(written.iter().cloned());
                let Some(ex) = ev.get("exchange") else {
                    if metrics && got.status == Status::Code(200) {
                        snapshots += 1;
                    } else {
                        others += 1;
                    }
                    if !written.is_empty() {
                        r.problems.push(format!(
                            "#{i} {}: opened-log lines {written:?}, none recorded",
                            first_line(raw)
                        ));
                    }
                    continue;
                };
                answers += 1;
                let result = match ex["rule"].as_str() {
                    Some(rule) => format!("{} ({rule})", ex["result"].as_str().unwrap()),
                    None => ex["result"].as_str().unwrap().to_string(),
                };
                *by_result.entry(result).or_default() += 1;
                let want = recorded_answer(&ex["rust"], &contents);
                *statuses.entry(format!("{:?}", want.status)).or_default() += 1;
                let label = format!(
                    "#{i} {} {:?} [{}] {}",
                    ex["kind"].as_str().unwrap(),
                    ex["label"].as_str().unwrap_or(""),
                    ex["result"].as_str().unwrap(),
                    first_line(raw)
                );
                let diff = answer_diff(&got, &want, metrics, method == b"HEAD");
                if !diff.is_empty() {
                    if let Some(d) = std::env::var_os("DIFF_FIXED_DUMP") {
                        let d = PathBuf::from(d);
                        std::fs::create_dir_all(&d).unwrap();
                        std::fs::write(d.join(format!("{i}.got")), &got.body).unwrap();
                        std::fs::write(d.join(format!("{i}.want")), &want.body).unwrap();
                    }
                    r.problems
                        .push(format!("{label}\n    {}", diff.join("\n    ")));
                }
                // The opened log: the lines it wrote, none on a deny.
                let want_opened: Vec<String> = ex["opened"]
                    .as_array()
                    .unwrap_or_else(|| panic!("#{i}: an exchange without its opened-log lines"))
                    .iter()
                    .map(|l| opened_view(l.as_str().unwrap()))
                    .collect();
                opened_lines += want_opened.len();
                let allow = matches!(want.status, Status::Code(c) if (200..300).contains(&c));
                if !allow && !written.is_empty() {
                    r.problems.push(format!(
                        "{label}\n    a deny wrote opened-log lines {written:?}"
                    ));
                }
                if written != want_opened {
                    r.problems.push(format!(
                        "{label}\n    opened-log lines {written:?}\n      recorded {want_opened:?}"
                    ));
                }
            }
            other => panic!("event {other}"),
        }
    }
    if let Some(g) = gate.take() {
        g.stop();
    }
    // Per start: the log lines.
    let (mut request_lines, mut refresh_lines, mut writer_lines, mut refreshes) = (0, 0, 0, 0);
    for g in 0..r.starts.len() {
        let printed: Vec<String> = r.starts[g]
            .printed
            .lock()
            .unwrap()
            .iter()
            .map(|l| r.normalise(g, l))
            .collect();
        let s = &r.starts[g];
        let mut got_request = Vec::new();
        let mut got_writer = Vec::new();
        for l in &printed {
            match r.classes.of(l) {
                Kind::Request => got_request.push(l.clone()),
                Kind::Writer => got_writer.push(l.clone()),
                Kind::Refresh => r.problems.push(format!(
                    "start #{}: a refresh-kind line outside the refresh: {l:?}",
                    g + 1
                )),
            }
        }
        if got_request != s.recorded_request {
            let at = got_request
                .iter()
                .zip(&s.recorded_request)
                .position(|(a, b)| a != b)
                .unwrap_or(got_request.len().min(s.recorded_request.len()));
            r.problems.push(format!(
                "start #{}: {} request / start-up lines, recorded {}; first difference at line {at}: {:?}, recorded {:?}",
                g + 1,
                got_request.len(),
                s.recorded_request.len(),
                got_request.get(at),
                s.recorded_request.get(at)
            ));
        }
        let mut gw = got_writer.clone();
        let mut rw = s.recorded_writer.clone();
        gw.sort();
        rw.sort();
        if gw != rw {
            r.problems.push(format!(
                "start #{}: opened-log writer lines {gw:?}, recorded {rw:?}",
                g + 1
            ));
        }
        if !s.pending.is_empty() {
            r.problems.push(format!(
                "start #{}: CRL refresh lines not in the recorded log: {:?}",
                g + 1,
                s.pending
            ));
        }
        request_lines += s.recorded_request.len();
        writer_lines += s.recorded_writer.len();
        refresh_lines += s.recorded_refresh;
        refreshes += s.refreshes;
        scanned.extend(printed);
        scanned.extend(s.refresh_printed.iter().cloned());
    }
    // The secret scan of the log and the opened log.
    for l in &scanned {
        if secrets.any(l) {
            r.problems.push(format!(
                "a secret in the gate's log or opened log: a line starting {:?}",
                l.chars().take(40).collect::<String>()
            ));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!(
        "diff_fixed: seed {}: {answers} recorded answers, {sends} requests ({snapshots} /metrics snapshots, {others} other checks), {} gate starts; {log_lines} log lines ({request_lines} request / start-up, {refresh_lines} CRL refresh from {refreshes} refreshes, {writer_lines} opened-log writer), {opened_lines} opened-log lines, {} lines secret-scanned; by outcome {by_result:?}; recorded statuses {statuses:?}",
        doc["seed"],
        r.starts.len(),
        scanned.len()
    );
    assert_eq!(answers, count(&doc, "sent"), "recorded answers");
    assert_eq!(r.starts.len(), count(&doc, "pairs"), "gate starts");
    // The export of CI run 50896926517 exactly (its gate-diff summary line):
    // a shorter or edited file fails here instead of replaying less.
    assert_eq!(doc["seed"].as_u64(), Some(50896926517), "export seed");
    assert_eq!(answers, 6360, "recorded answers of run 50896926517");
    assert_eq!(sends, 13141, "requests of run 50896926517");
    assert_eq!(snapshots, 6744, "/metrics snapshots of run 50896926517");
    assert_eq!(r.starts.len(), 37, "gate starts of run 50896926517");
    assert_eq!(log_lines, 5483, "log lines of run 50896926517");
    assert_eq!(opened_lines, 417, "opened-log lines of run 50896926517");
    assert_eq!(
        log_lines,
        request_lines + refresh_lines + writer_lines,
        "every recorded log line compared"
    );
    if !r.problems.is_empty() {
        // Printed first: the gate's panic hook (installed above, R8) keeps a
        // panic's message out of the output.
        let msg = format!(
            "{} problems replaying {answers} recorded answers:\n{}",
            r.problems.len(),
            r.problems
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
