//! opened_log.rs and log_server.rs against the oracle's vectors
//! (tests/vectors/opened_log.json): lines byte for byte, the LRU, failure
//! texts, parse_rfc3339 / cursors / log_query / urlsplit, the log port's raw
//! HTTP answers over real sockets, and pruning.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::b64decode;
use group_gate::log_server::{decode_cursor, encode_cursor, log_query, parse_rfc3339, LogServer};
use group_gate::metrics::Metrics;
use group_gate::opened_log::{
    log_field, Cursor, LogSink, OpenedDir, OpenedEntry, OpenedLog, OpenedLogOptions, VpnFields,
};
use group_gate::pyjson::py_json_dumps_str;
use group_gate::pyurl::urlsplit;
use group_gate::rules::{Method, MethodSet};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/opened_log.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// The oracle's NOW: 2026-11-18T10:00:00Z.
const NOW: i64 = 1_794_996_000;

/// A fresh, empty temporary directory.
pub fn tmpdir(tag: &str) -> String {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("gg-t12-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.to_str().unwrap().to_string()
}

fn gid() -> u32 {
    rustix::process::getgid().as_raw()
}

fn sink() -> (LogSink, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let l = Arc::clone(&lines);
    (Arc::new(move |s: String| l.lock().unwrap().push(s)), lines)
}

fn entry(e: &Value, now: Option<i64>) -> OpenedEntry {
    let methods: MethodSet = e["methods"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| Method::from_id(s(m)))
        .collect();
    OpenedEntry {
        user: s(&e["user"]).into(),
        session: s(&e["session"]).into(),
        host: s(&e["host"]).into(),
        app: s(&e["app"]).into(),
        methods,
        ip: s(&e["ip"]).into(),
        ua: s(&e["ua"]).into(),
        act: s(&e["act"]).into(),
        now,
        vpn: (!e["vpn"].is_null()).then(|| VpnFields {
            provider: s(&e["vpn"]["provider"]).into(),
            device: s(&e["vpn"]["device_id"]).into(),
        }),
    }
}

fn files_of(dir: &str) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().into_string().unwrap(),
                    std::fs::read(e.path()).unwrap(),
                )
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    out.sort();
    out
}

#[test]
fn constants_match_python() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(c["DAY_FILE_MAX"], group_gate::opened_log::DAY_FILE_MAX);
    assert_eq!(c["FIELD_MAX"], group_gate::opened_log::FIELD_MAX);
    assert_eq!(c["QUEUE_MAX"], group_gate::opened_log::QUEUE_MAX);
    assert_eq!(
        c["LOG_EVERY"].as_f64().unwrap(),
        group_gate::opened_log::LOG_EVERY.as_secs_f64()
    );
    assert_eq!(c["LINE_MAX"], group_gate::opened_log::LINE_MAX);
    assert_eq!(s(&c["LOG_PATH"]), group_gate::log_server::LOG_PATH);
    assert_eq!(c["LOG_ANSWER_MAX"], group_gate::log_server::LOG_ANSWER_MAX);
    assert_eq!(
        c["LOG_LIMIT_DEFAULT"],
        group_gate::log_server::LOG_LIMIT_DEFAULT
    );
    assert_eq!(c["LOG_LIMIT_MAX"], group_gate::log_server::LOG_LIMIT_MAX);
    assert_eq!(
        c["LOG_MAX_CONNECTIONS"],
        group_gate::log_server::LOG_MAX_CONNECTIONS
    );
    assert_eq!(
        c["LOG_REQUEST_DEADLINE"].as_f64().unwrap(),
        group_gate::log_server::LOG_REQUEST_DEADLINE.as_secs_f64()
    );
    assert_eq!(
        c["LogHandler.timeout"].as_f64().unwrap(),
        group_gate::log_server::LOG_SOCKET_TIMEOUT.as_secs_f64()
    );
}

#[test]
fn dumps_and_fields_match_python() {
    let v = vectors();
    for case in v["strings"].as_array().unwrap() {
        let text = s(&case["s"]);
        assert_eq!(py_json_dumps_str(text), s(&case["dumps"]), "{text:?}");
        assert_eq!(log_field(text, 256), s(&case["field"]), "{text:?}");
        assert_eq!(log_field(text, 5), s(&case["field5"]), "{text:?}");
    }
}

#[test]
fn lines_match_python_byte_for_byte() {
    let v = vectors();
    let cases = v["lines"].as_array().unwrap();
    assert!(cases.len() > 200);
    for case in cases {
        let root = tmpdir("lines");
        let dir = format!("{root}/opened");
        let (log_sink, printed) = sink();
        let log = OpenedLog::start(&dir, gid(), None, false, Metrics::new(), log_sink);
        log.record(&entry(&case["entry"], Some(case["now"].as_i64().unwrap())));
        assert!(log.flush(Duration::from_secs(5)));
        let want: Vec<(String, Vec<u8>)> = case["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| (s(&f["name"]).to_string(), b64decode(s(&f["data"]))))
            .collect();
        assert_eq!(files_of(&dir), want, "{}", case["entry"]);
        assert!(printed.lock().unwrap().is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }
}

#[test]
fn lru_matches_python() {
    let v = vectors();
    for case in v["lru"].as_array().unwrap() {
        let root = tmpdir("lru");
        let dir = format!("{root}/opened");
        let mut opts = OpenedLogOptions::new(&dir, gid());
        opts.capacity = case["capacity"].as_u64().unwrap() as usize;
        let log = OpenedLog::start_with(opts, Metrics::new(), sink().0);
        for sid in case["sessions"].as_array().unwrap() {
            log.record(&OpenedEntry {
                user: "bob".into(),
                session: s(sid).into(),
                host: "h.example.com".into(),
                app: "H".into(),
                methods: MethodSet::single(Method::SecurityKey),
                now: Some(NOW),
                ..OpenedEntry::default()
            });
            assert!(log.flush(Duration::from_secs(5)));
        }
        let text = std::fs::read_to_string(format!("{dir}/2026-11-18.jsonl")).unwrap();
        let written: Vec<String> = text
            .lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                v["session"].as_str().unwrap().to_string()
            })
            .collect();
        let want: Vec<String> = case["written"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| s(x).to_string())
            .collect();
        assert_eq!(written, want, "{case}");
        std::fs::remove_dir_all(&root).unwrap();
    }
}

#[test]
fn failure_texts_match_python() {
    let v = vectors();
    let cases = v["failures"].as_array().unwrap();
    let root = tmpdir("fail");
    std::fs::write(format!("{root}/file"), b"").unwrap();
    for case in cases {
        let (log_sink, printed) = sink();
        let metrics = Metrics::new();
        let log = match s(&case["case"]) {
            "under_file" => {
                let log = OpenedLog::start(
                    &format!("{root}/file/opened"),
                    gid(),
                    None,
                    false,
                    metrics.clone(),
                    log_sink,
                );
                for i in 0..3 {
                    log.record(&OpenedEntry {
                        user: "bob".into(),
                        session: format!("s{i}"),
                        host: "h.example.com".into(),
                        app: "H".into(),
                        now: Some(NOW),
                        ..OpenedEntry::default()
                    });
                    assert!(log.flush(Duration::from_secs(5)));
                }
                log
            }
            "day_file_max_1" => {
                let mut opts = OpenedLogOptions::new(&format!("{root}/opened"), gid());
                opts.day_file_max = 1;
                let log = OpenedLog::start_with(opts, metrics.clone(), log_sink);
                log.record(&OpenedEntry {
                    user: "bob".into(),
                    session: "z".into(),
                    host: "h.example.com".into(),
                    app: "H".into(),
                    now: Some(NOW),
                    ..OpenedEntry::default()
                });
                assert!(log.flush(Duration::from_secs(5)));
                log
            }
            other => panic!("{other}"),
        };
        let printed: Vec<String> = printed
            .lock()
            .unwrap()
            .iter()
            .map(|l| l.replace(&root, "{DIR}"))
            .collect();
        let want: Vec<String> = case["printed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| s(x).to_string())
            .collect();
        assert_eq!(printed, want);
        assert_eq!(
            log.last_error().unwrap().replace(&root, "{DIR}"),
            s(&case["last_error"])
        );
    }
    std::fs::remove_dir_all(&root).unwrap();
}

fn cursor_json(c: &Cursor) -> Value {
    serde_json::json!([c.day, c.offset, c.time, c.generation])
}

#[test]
fn rfc3339_matches_python() {
    let v = vectors();
    let cases = v["rfc3339"].as_array().unwrap();
    assert!(cases.len() > 600);
    for case in cases {
        let got = parse_rfc3339(s(&case["text"])).map(|t| t.isoformat());
        assert_eq!(got.as_deref(), case["iso"].as_str(), "{:?}", case["text"]);
    }
}

#[test]
fn cursors_match_python() {
    let v = vectors();
    for case in v["cursors"]["encode"].as_array().unwrap() {
        let c = &case["cursor"];
        let cur = Cursor {
            day: s(&c[0]).into(),
            offset: c[1].as_u64().unwrap(),
            time: c[2].as_i64().unwrap(),
            generation: s(&c[3]).into(),
        };
        assert_eq!(encode_cursor(&cur), s(&case["text"]));
    }
    for case in v["cursors"]["decode"].as_array().unwrap() {
        let got = decode_cursor(s(&case["text"]));
        match &case.get("cursor") {
            Some(c) => assert_eq!(cursor_json(&got.unwrap()), **c, "{:?}", case["text"]),
            None => assert_eq!(got.unwrap_err(), s(&case["error"]), "{:?}", case["text"]),
        }
    }
}

#[test]
fn log_query_matches_python() {
    let v = vectors();
    let cases = v["log_query"].as_array().unwrap();
    assert!(cases.len() > 700);
    for case in cases {
        let q = s(&case["query"]);
        match log_query(q) {
            Ok(got) => {
                assert!(
                    case.get("error").is_none(),
                    "{q:?}: Python refuses {:?}, Rust {got:?}",
                    case["error"]
                );
                assert_eq!(got.from_key.as_deref(), case["from_key"].as_str(), "{q:?}");
                assert_eq!(
                    got.cursor.as_ref().map(cursor_json).unwrap_or(Value::Null),
                    case["cursor"],
                    "{q:?}"
                );
                assert_eq!(got.limit as u64, case["limit"].as_u64().unwrap(), "{q:?}");
            }
            Err(e) => assert_eq!(Some(e.as_str()), case["error"].as_str(), "{q:?}"),
        }
    }
}

#[test]
fn urlsplit_path_and_query_match_python() {
    let v = vectors();
    for case in v["urlsplit"].as_array().unwrap() {
        let t = s(&case["target"]);
        match urlsplit(t) {
            Ok(p) => {
                assert!(case.get("error").is_none(), "{t:?}");
                assert_eq!(p.path, s(&case["path"]), "{t:?}");
                assert_eq!(p.query, s(&case["query"]), "{t:?}");
                assert_eq!(p.fragment, s(&case["fragment"]), "{t:?}");
            }
            Err(_) => assert!(case.get("error").is_some(), "{t:?}"),
        }
    }
}

/// The oracle's layout under `root`; the opened log's directory.
pub fn build_layout(root: &str, files: &Value) -> String {
    let d = format!("{root}/opened");
    match files.as_str() {
        Some("missing") => return d,
        Some("dir_symlink") => {
            let target = format!("{root}/elsewhere");
            std::fs::create_dir(&target).unwrap();
            std::fs::write(
                format!("{target}/2026-11-18.jsonl"),
                b"{\"time\":\"2026-11-18T10:00:00Z\",\"host\":\"secret.example.com\"}\n",
            )
            .unwrap();
            std::os::unix::fs::symlink(&target, &d).unwrap();
            return d;
        }
        Some(other) => panic!("{other}"),
        None => {}
    }
    std::fs::create_dir(&d).unwrap();
    for f in files.as_array().unwrap() {
        let name = s(&f["name"]);
        let p = format!("{d}/{name}");
        let data = b64decode(s(&f["data"]));
        match s(&f["kind"]) {
            "file" => std::fs::write(&p, &data).unwrap(),
            "dir" => std::fs::create_dir(&p).unwrap(),
            "symlink_out" => {
                let out = format!("{root}/outside-{name}");
                std::fs::write(&out, &data).unwrap();
                std::os::unix::fs::symlink(&out, &p).unwrap();
            }
            other => panic!("{other}"),
        }
    }
    d
}

fn ask(addr: SocketAddr, raw: &[u8]) -> Vec<u8> {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    if !raw.is_empty() {
        // The server may answer (and close) before reading it all.
        let _ = c.write_all(raw);
    }
    let _ = c.shutdown(Shutdown::Write);
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

/// The answer without its `Date:` line (the oracle drops `Server:` and
/// `Date:`; Rust sends no `Server`).
pub fn strip_date(resp: &[u8]) -> Vec<u8> {
    let Some(end) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return resp.to_vec();
    };
    if !resp.starts_with(b"HTTP/") {
        return resp.to_vec();
    }
    let head = &resp[..end];
    assert!(
        !head
            .split(|&b| b == b'\n')
            .any(|l| l.starts_with(b"Server: ")),
        "a Server header"
    );
    let kept: Vec<&[u8]> = head
        .split(|&b| b == b'\n')
        .filter(|l| !l.starts_with(b"Date: "))
        .collect();
    let mut out = kept.join(&b'\n');
    out.extend_from_slice(&resp[end..]);
    out
}

#[test]
fn log_port_answers_match_python() {
    let v = vectors();
    let requests: Vec<Vec<u8>> = v["http"]["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let mut raw = b64decode(s(&r[0]));
            let unit = b64decode(s(&r[1]));
            for _ in 0..r[2].as_u64().unwrap() {
                raw.extend_from_slice(&unit);
            }
            raw.extend_from_slice(&b64decode(s(&r[3])));
            raw
        })
        .collect();
    // JSON nesting (PORTING.md "JSON nesting depth"): the production
    // Python's own limit in a log port handler thread is host-dependent; the
    // oracle checks, through the real server, that it is at least
    // `python_min_limit` (> this gate's floor: fail closed) and below `far`.
    // A line between the floor and Python's limit, valid or invalid: Python
    // serves the read, this gate answers as Python does past its limit (the
    // `far` layout's 500). Up to the floor an invalid line is no record,
    // like Python's ValueError (fix round 2, N3).
    let min = v["http"]["python_min_limit"].as_u64().unwrap();
    let far = v["http"]["far"].as_u64().unwrap();
    let floor = v["http"]["rust_nesting_floor"].as_u64().unwrap();
    assert_eq!(floor, group_gate::pyjson::PY_NESTING_FLOOR as u64);
    assert!(min > floor && far > min, "{min} {floor} {far}");
    let layouts = v["http"]["layouts"].as_array().unwrap();
    let layout_named = |name: String| layouts.iter().find(|l| l["layout"] == name).unwrap();
    let (mut deep_layouts, mut past_floor) = (0, 0);
    for layout in layouts {
        let root = tmpdir("http");
        let dir = build_layout(&root, &layout["files"]);
        let (log_sink, printed) = sink();
        let server = LogServer::bind("127.0.0.1:0".parse().unwrap(), &dir, log_sink).unwrap();
        let addr = server.local_addr().unwrap();
        std::thread::spawn(move || server.serve_forever());
        let name = s(&layout["layout"]);
        let depth = ["depth_", "invalid_"].iter().find_map(|p| {
            name.strip_prefix(p)
                .map(|n| (*p, n.parse::<u64>().unwrap()))
        });
        if depth.is_some() {
            deep_layouts += 1;
        }
        let answers = match depth {
            Some((prefix, n)) if n > floor && n < far => {
                past_floor += 1;
                &layout_named(format!("{prefix}{far}"))["answers"]
            }
            _ => &layout["answers"],
        };
        for (raw, want) in requests.iter().zip(answers.as_array().unwrap()) {
            printed.lock().unwrap().clear();
            let got = strip_date(&ask(addr, raw));
            let want_bytes = b64decode(s(&want["answer"]));
            assert_eq!(
                String::from_utf8_lossy(&got),
                String::from_utf8_lossy(&want_bytes),
                "layout {} request {:?}",
                layout["layout"],
                String::from_utf8_lossy(&raw[..raw.len().min(80)])
            );
            assert_eq!(got, want_bytes);
            let want_printed: Vec<String> = want["printed"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| s(x).to_string())
                .collect();
            assert_eq!(*printed.lock().unwrap(), want_printed);
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
    // depth_{4096, 4097, far}, invalid_{127, 128, 4096, 4097, far}.
    assert_eq!((deep_layouts, past_floor), (8, 2));
}

#[test]
fn prune_matches_python() {
    let v = vectors();
    for case in v["prune"].as_array().unwrap() {
        let root = tmpdir("prune");
        let dir = build_layout(&root, &case["files"]);
        let (log_sink, printed) = sink();
        let t = &case["today"];
        let today = (
            t[0].as_i64().unwrap(),
            t[1].as_i64().unwrap(),
            t[2].as_i64().unwrap(),
        );
        let got = OpenedDir::new(&dir).prune(
            case["days"].as_u64().unwrap() as u32,
            Some(today),
            &Metrics::new(),
            &log_sink,
        );
        assert_eq!(case["error"], Value::Null);
        assert_eq!(
            got.unwrap() as u64,
            case["removed"].as_u64().unwrap(),
            "{}",
            case["layout"]
        );
        // os.path.isdir / os.listdir(path) follow a symlinked directory.
        let left: Option<Vec<String>> =
            std::fs::metadata(&dir)
                .ok()
                .filter(|m| m.is_dir())
                .map(|_| {
                    let mut l: Vec<String> = std::fs::read_dir(&dir)
                        .unwrap()
                        .map(|e| e.unwrap().file_name().into_string().unwrap())
                        .collect();
                    l.sort();
                    l
                });
        assert_eq!(
            serde_json::json!(left),
            case["left"],
            "{} {}",
            case["layout"],
            case["days"]
        );
        assert_eq!(
            printed.lock().unwrap().len() as u64,
            case["printed_lines"].as_u64().unwrap()
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
