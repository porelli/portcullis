//! Ported from tests/test_group_gate.py: `LogPortTest` (the log port,
//! cursors, paging, the 4 MiB cut, generations, the connection cap and the
//! whole-request deadline, pruning) and the opened-log cases of `GateTest`
//! (first line per (session, host), modes, the LRU's retry, a symlinked day
//! file, a hung volume, rate-limited failure logs), plus Task 12 step 2's
//! unwritable directory.
//!
//! Group 10001: the tests can't chown to it (macOS, no root), so — as the
//! Python tests do with `gid=os.getgid()` — they give the log the process's
//! own gid and assert the modes and that gid.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice,
    clippy::unchecked_time_subtraction
)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use group_gate::log_server::{decode_cursor, encode_cursor, LogServer, LogServerLimits};
use group_gate::metrics::{Gauges, Metrics};
use group_gate::opened_log::{
    prune_loop, unix_now, Cursor, LogSink, OpenedDir, OpenedEntry, OpenedLog, OpenedLogOptions,
};
use group_gate::pydatetime::civil_from_days;
use group_gate::rules::{Method, MethodSet};
use serde_json::{json, Value};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn tmpdir(tag: &str) -> String {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("gg-t12p-{tag}-{}-{n}", std::process::id()));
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

fn failures(m: &Metrics) -> u64 {
    let text = m.render(&Gauges {
        crl: None,
        revoked_file_serials: None,
    });
    text.lines()
        .find_map(|l| l.strip_prefix("group_gate_opened_log_failures_total "))
        .unwrap()
        .parse()
        .unwrap()
}

fn line(t: &str, host: &str) -> Value {
    json!({"time": t, "user": "bob", "session": "s1", "host": host, "app": "A", "methods": ["hwk"],
           "ip": "192.0.2.1", "ua": "UA", "act": ""})
}

fn write_day(dir: &str, day: &str, docs: &[Value], raw_tail: &[u8]) {
    std::fs::create_dir_all(dir).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(format!("{dir}/{day}.jsonl"))
        .unwrap();
    for d in docs {
        f.write_all(format!("{d}\n").as_bytes()).unwrap();
    }
    f.write_all(raw_tail).unwrap();
}

struct Port {
    addr: SocketAddr,
}

impl Port {
    fn start(dir: &str) -> Port {
        Port::start_with(dir, LogServerLimits::default())
    }

    fn start_with(dir: &str, limits: LogServerLimits) -> Port {
        let server =
            LogServer::bind_with("127.0.0.1:0".parse().unwrap(), dir, sink().0, limits).unwrap();
        let addr = server.local_addr().unwrap();
        std::thread::spawn(move || server.serve_forever());
        Port { addr }
    }

    /// (status, headers, body) of one request.
    fn call(&self, method: &str, path: &str) -> (u16, HashMap<String, String>, Vec<u8>) {
        let mut c = TcpStream::connect(self.addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let body = if matches!(method, "POST" | "PUT" | "PATCH") {
            "Content-Length: 2\r\n\r\n{}"
        } else {
            "\r\n"
        };
        c.write_all(format!("{method} {path} HTTP/1.0\r\n{body}").as_bytes())
            .unwrap();
        let mut raw = Vec::new();
        let _ = c.read_to_end(&mut raw);
        let end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("a head");
        let head = String::from_utf8_lossy(&raw[..end]).to_string();
        let mut lines = head.split("\r\n");
        let status: u16 = lines
            .next()
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let headers = lines
            .map(|l| {
                let (k, v) = l.split_once(": ").unwrap();
                (k.to_string(), v.to_string())
            })
            .collect();
        (status, headers, raw[end + 4..].to_vec())
    }

    fn get(&self, query: &str) -> (u16, HashMap<String, String>, Vec<u8>) {
        let path = if query.is_empty() {
            "/v1/log".to_string()
        } else {
            format!("/v1/log?{query}")
        };
        self.call("GET", &path)
    }

    /// (lines, next cursor, truncated) of one 200 answer.
    fn page(&self, query: &str) -> (Vec<Value>, String, bool) {
        let (code, h, body) = self.get(query);
        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&body));
        assert_eq!(h["Content-Type"], "application/x-ndjson");
        assert!(matches!(
            h["X-Portcullis-Truncated"].as_str(),
            "true" | "false"
        ));
        assert!(!h["X-Portcullis-Next"].is_empty());
        assert!(body.is_empty() || body.ends_with(b"\n"));
        let lines = String::from_utf8(body)
            .unwrap()
            .split('\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (
            lines,
            h["X-Portcullis-Next"].clone(),
            h["X-Portcullis-Truncated"] == "true",
        )
    }

    fn all_pages(&self, first: &str, limit: usize) -> (Vec<Value>, Vec<bool>) {
        let q = [first, &format!("limit={limit}")]
            .iter()
            .filter(|x| !x.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join("&");
        let (mut got, mut cur, mut trunc) = self.page(&q);
        let mut flags = vec![trunc];
        while trunc {
            let (lines, c, t) = self.page(&format!("cursor={cur}&limit={limit}"));
            got.extend(lines);
            cur = c;
            trunc = t;
            flags.push(t);
            assert!(flags.len() < 1000);
        }
        (got, flags)
    }
}

fn hosts(lines: &[Value]) -> Vec<String> {
    lines
        .iter()
        .map(|l| l["host"].as_str().unwrap().to_string())
        .collect()
}

fn entry(session: &str, host: &str) -> OpenedEntry {
    OpenedEntry {
        user: "bob".into(),
        session: session.into(),
        host: host.into(),
        app: "H".into(),
        ..OpenedEntry::default()
    }
}

// ── LogPortTest ───────────────────────────────────────────────────────

#[test]
fn log_endpoint_get_only() {
    let root = tmpdir("getonly");
    let dir = format!("{root}/opened");
    write_day(
        &dir,
        "2026-11-18",
        &[line("2026-11-18T10:00:00Z", "a.example.com")],
        b"",
    );
    let port = Port::start(&dir);
    assert_eq!(port.page("").0.len(), 1);
    for method in [
        "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "FOO",
    ] {
        let (code, h, _) = port.call(method, "/v1/log");
        assert_eq!(code, 405, "{method}");
        assert_eq!(h["Allow"], "GET");
    }
    assert_eq!(port.call("GET", "/v1/log/x").0, 404);
    assert_eq!(port.call("GET", "/").0, 404);
}

#[test]
fn log_endpoint_serves_the_gates_lines() {
    let root = tmpdir("serves");
    let dir = format!("{root}/opened");
    let log = OpenedLog::start(&dir, gid(), None, false, Metrics::new(), sink().0);
    for i in 0..5 {
        log.record(&OpenedEntry {
            methods: MethodSet::single(Method::SecurityKey),
            ..entry("s-bob", &format!("app{i}.example.com"))
        });
    }
    assert!(log.flush(Duration::from_secs(5)));
    let port = Port::start(&dir);
    let (lines, _, trunc) = port.page("");
    let mut h = hosts(&lines);
    h.sort();
    assert_eq!(
        h,
        (0..5)
            .map(|i| format!("app{i}.example.com"))
            .collect::<Vec<_>>()
    );
    assert!(!trunc);
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    names.sort();
    let on_disk: Vec<u8> = names
        .iter()
        .flat_map(|p| std::fs::read(p).unwrap())
        .collect();
    assert_eq!(port.get("").2, on_disk);
    let (lines, _, trunc) = port.page("limit=2");
    assert_eq!((lines.len(), trunc), (2, true));
}

#[test]
fn log_endpoint_file_order_and_from() {
    let root = tmpdir("order");
    let dir = format!("{root}/opened");
    write_day(
        &dir,
        "2026-11-17",
        &[line("2026-11-17T23:59:59Z", "d1.example.com")],
        b"",
    );
    write_day(
        &dir,
        "2026-11-18",
        &[
            line("2026-11-18T10:00:00Z", "a.example.com"),
            line("2026-11-18T10:00:02Z", "c.example.com"),
            line("2026-11-18T10:00:01Z", "b.example.com"),
        ],
        b"not json\n{\"time\":\"x\"}\n{\"time\":\"2026-11-18T11:00:00Z\",\"host\":\"torn",
    );
    std::fs::write(
        format!("{dir}/notes.txt"),
        format!("{}\n", line("2026-11-18T12:00:00Z", "n.example.com")),
    )
    .unwrap();
    std::fs::create_dir(format!("{dir}/2026-11-19.jsonl")).unwrap();
    let port = Port::start(&dir);
    let q = |query: &str| hosts(&port.page(query).0);
    assert_eq!(
        q(""),
        [
            "d1.example.com",
            "a.example.com",
            "c.example.com",
            "b.example.com"
        ]
    );
    assert_eq!(
        q("from=2026-11-18T10:00:01Z"),
        ["c.example.com", "b.example.com"]
    );
    assert_eq!(
        q("from=2026-11-18T11%3A00%3A00.5%2B01%3A00"),
        ["c.example.com", "b.example.com"]
    );
    assert_eq!(
        q("from=2026-11-18T10:00:00.0000001Z"),
        ["c.example.com", "b.example.com"]
    );
    assert_eq!(q("from=2026-11-18T10:00:00Z&limit=1"), ["a.example.com"]);
    assert!(q("from=2026-11-19T00:00:00Z").is_empty());
    assert_eq!(q("limit=10000"), q(""));
    std::fs::remove_dir_all(&dir).unwrap();
    let (lines, _, trunc) = port.page("");
    assert!(lines.is_empty() && !trunc);
}

#[test]
fn log_paging_lines_sharing_one_second() {
    let root = tmpdir("paging");
    let dir = format!("{root}/opened");
    let mut docs = vec![line("2026-11-18T09:59:59Z", "before.example.com")];
    docs.extend((0..2500).map(|i| line("2026-11-18T10:00:00Z", &format!("h{i}.example.com"))));
    docs.push(line("2026-11-18T10:00:01Z", "after.example.com"));
    write_day(&dir, "2026-11-18", &docs, b"");
    let port = Port::start(&dir);
    let (got, flags) = port.all_pages("", 1000);
    assert_eq!(hosts(&got), hosts(&docs));
    assert_eq!(flags, [true, true, false]);
    let (got, flags) = port.all_pages("from=2026-11-18T10:00:00Z", 999);
    assert_eq!(hosts(&got), hosts(&docs[1..]));
    assert_eq!(flags, [true, true, false]);
    let (lines, _, trunc) = port.page("from=2026-11-18T10:00:01Z&limit=1");
    assert_eq!((lines.len(), trunc), (1, false));
}

#[test]
fn log_paging_4_mib_cut() {
    let root = tmpdir("cut");
    let dir = format!("{root}/opened");
    let big = "x".repeat(60000);
    let docs: Vec<Value> = (0..100)
        .map(|i| {
            let mut d = line(
                &format!("2026-11-18T10:{:02}:{:02}Z", i / 60, i % 60),
                "a.example.com",
            );
            d["ua"] = json!(big);
            d
        })
        .collect();
    let mut long = line("2026-11-18T10:00:50Z", "a.example.com");
    long["ua"] = json!("y".repeat(70000));
    let mut all = docs[..50].to_vec();
    all.push(long);
    all.extend(docs[50..].iter().cloned());
    write_day(&dir, "2026-11-18", &all, b"");
    let port = Port::start(&dir);
    let (code, h, body) = port.get("limit=10000");
    assert_eq!(code, 200);
    assert!(body.len() <= 4 << 20);
    assert!(body.len() > (4 << 20) - 70000);
    assert_eq!(h["X-Portcullis-Truncated"], "true");
    let (got, flags) = port.all_pages("", 10000);
    let times = |v: &[Value]| {
        v.iter()
            .map(|l| l["time"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(times(&got), times(&docs));
    assert_eq!(flags, [true, false]);
}

#[test]
fn log_cursor_follows_new_lines_and_days() {
    let root = tmpdir("follow");
    let dir = format!("{root}/opened");
    write_day(
        &dir,
        "2026-11-18",
        &[line("2026-11-18T10:00:00Z", "a.example.com")],
        b"",
    );
    let port = Port::start(&dir);
    let (lines, cur, trunc) = port.page("");
    assert_eq!((lines.len(), trunc), (1, false));
    let (lines, cur2, trunc) = port.page(&format!("cursor={cur}"));
    assert_eq!((lines.len(), trunc, &cur2), (0, false, &cur));
    write_day(
        &dir,
        "2026-11-18",
        &[line("2026-11-18T23:59:59Z", "b.example.com")],
        b"",
    );
    write_day(
        &dir,
        "2026-11-19",
        &[line("2026-11-19T00:00:01Z", "c.example.com")],
        b"",
    );
    let (lines, cur, _) = port.page(&format!("cursor={cur}"));
    assert_eq!(hosts(&lines), ["b.example.com", "c.example.com"]);
    assert!(port.page(&format!("cursor={cur}")).0.is_empty());
    std::fs::remove_file(format!("{dir}/2026-11-19.jsonl")).unwrap();
    write_day(
        &dir,
        "2026-11-20",
        &[line("2026-11-20T08:00:00Z", "d.example.com")],
        b"",
    );
    assert_eq!(
        hosts(&port.page(&format!("cursor={cur}")).0),
        ["d.example.com"]
    );
}

#[test]
fn log_cursor_that_no_longer_holds_is_expired() {
    let root = tmpdir("expired");
    let dir = format!("{root}/opened");
    write_day(
        &dir,
        "2026-11-18",
        &[
            line("2026-11-18T10:00:00Z", "a.example.com"),
            line("2026-11-18T10:00:05Z", "b.example.com"),
            line("2026-11-18T10:00:09Z", "c.example.com"),
        ],
        b"",
    );
    let port = Port::start(&dir);
    let (_, cur, _) = port.page("limit=2");
    for docs in [
        vec![line("2026-11-18T10:00:05Z", "b.example.com")],
        vec![
            line("2026-11-18T10:00:00Z", "a-long-name.example.com"),
            line("2026-11-18T10:00:05Z", "b.example.com"),
        ],
    ] {
        std::fs::remove_file(format!("{dir}/2026-11-18.jsonl")).unwrap();
        write_day(&dir, "2026-11-18", &docs, b"");
        let (code, _, body) = port.get(&format!("cursor={cur}"));
        assert_eq!((code, body.as_slice()), (410, &b"cursor_expired\n"[..]));
    }
}

#[test]
fn log_cursor_expires_on_every_new_generation() {
    let root = tmpdir("gen");
    let dir = format!("{root}/opened");
    let now = 1_794_996_000; // 2026-11-18T10:00:00Z
    let port = Port::start(&dir);
    let make = |gen: bool| {
        let mut opts = OpenedLogOptions::new(&dir, gid());
        opts.generation = gen;
        OpenedLog::start_with(opts, Metrics::new(), sink().0)
    };
    let recs = |log: &OpenedLog| {
        for i in 0..4 {
            log.record(&OpenedEntry {
                now: Some(now),
                ..entry(&format!("s{i}"), &format!("h{i}.example.com"))
            });
        }
        assert!(log.flush(Duration::from_secs(5)));
    };
    let log = make(true);
    recs(&log);
    let gen_file = format!("{dir}/.2026-11-18.gen");
    let g1 = std::fs::read_to_string(&gen_file).unwrap();
    assert!(
        g1.len() == 32
            && g1
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    assert_eq!(
        std::fs::metadata(&gen_file).unwrap().permissions().mode() & 0o7777,
        0o640
    );
    assert_eq!(std::fs::metadata(&gen_file).unwrap().gid(), gid());
    let (_, c1, _) = port.page("limit=2");
    assert_eq!(decode_cursor(&c1).unwrap().generation, g1);
    assert_eq!(port.page(&format!("cursor={c1}")).0.len(), 2);
    let mut cursors = vec![c1];
    for _ in 0..2 {
        std::fs::remove_file(format!("{dir}/2026-11-18.jsonl")).unwrap();
        let log = make(true); // a new process: every pair logs again
        recs(&log);
        let g = std::fs::read_to_string(&gen_file).unwrap();
        assert!(!cursors
            .iter()
            .any(|c| decode_cursor(c).unwrap().generation == g));
        for c in &cursors {
            assert_eq!(port.get(&format!("cursor={c}")).0, 410);
        }
        cursors.push(port.page("limit=2").1);
    }
    write_day(
        &dir,
        "2026-11-19",
        &vec![line("2026-11-19T10:00:00Z", "a.example.com"); 3],
        b"",
    );
    let (_, cur, _) = port.page("from=2026-11-19T00:00:00Z&limit=1");
    assert_eq!(decode_cursor(&cur).unwrap().generation, "");
    assert_eq!(port.page(&format!("cursor={cur}")).0.len(), 2);
    std::fs::write(format!("{dir}/.2026-10-01.gen"), "0".repeat(32)).unwrap();
    OpenedDir::new(&dir)
        .prune(7, Some((2026, 12, 31)), &Metrics::new(), &sink().0)
        .unwrap();
    assert!(!std::path::Path::new(&gen_file).exists());
    assert!(!std::path::Path::new(&format!("{dir}/.2026-10-01.gen")).exists());
    // Without the log port no generation file is ever written.
    let plain_root = tmpdir("plain");
    let plain = format!("{plain_root}/opened");
    let mut opts = OpenedLogOptions::new(&plain, gid());
    opts.generation = false;
    let log = OpenedLog::start_with(opts, Metrics::new(), sink().0);
    log.record(&OpenedEntry {
        now: Some(now),
        ..entry("s", "h.example.com")
    });
    assert!(log.flush(Duration::from_secs(5)));
    let names: Vec<String> = std::fs::read_dir(&plain)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["2026-11-18.jsonl"]);
}

#[test]
fn log_endpoint_bad_queries() {
    let root = tmpdir("bad");
    let dir = format!("{root}/opened");
    let port = Port::start(&dir);
    let good = encode_cursor(&Cursor {
        day: "2026-11-18".into(),
        offset: 0,
        time: 0,
        generation: String::new(),
    });
    for q in [
        "limit=0",
        "limit=10001",
        "limit=-1",
        "limit=",
        "limit=00001",
        "limit=%2B5",
        "from=2026-11-18",
        "from=2026-11-18T10:00:00+01:00",
        "from=0001-01-01T00:00:00%2B23:59",
        "from=9999-12-31T23:59:59.5Z",
        "limit=1&limit=2",
        "since=2026-11-18T10:00:00Z",
        "x",
        "cursor=",
        "cursor=***",
    ] {
        assert_eq!(port.get(q).0, 400, "{q}");
    }
    assert_eq!(port.get(&format!("cursor={good}A")).0, 400);
    assert_eq!(
        port.get(&format!("cursor={good}&from=2026-11-18T10:00:00Z"))
            .0,
        400
    );
    assert_eq!(port.get(&format!("cursor={good}")).0, 200);
}

#[test]
fn log_endpoint_refuses_a_symlinked_day() {
    let root = tmpdir("symlink");
    let dir = format!("{root}/opened");
    write_day(
        &dir,
        "2026-11-18",
        &[line("2026-11-18T10:00:00Z", "a.example.com")],
        b"",
    );
    let secret = format!("{root}/secret.jsonl");
    std::fs::write(
        &secret,
        format!("{}\n", line("2026-11-19T10:00:00Z", "secret.example.com")),
    )
    .unwrap();
    std::os::unix::fs::symlink(&secret, format!("{dir}/2026-11-19.jsonl")).unwrap();
    let port = Port::start(&dir);
    let (code, _, body) = port.get("");
    assert_eq!(code, 500);
    assert!(!String::from_utf8_lossy(&body).contains("secret.example.com"));
    std::fs::remove_dir_all(&dir).unwrap();
    let target = tmpdir("target");
    std::fs::write(
        format!("{target}/2026-11-18.jsonl"),
        format!("{}\n", line("2026-11-18T10:00:00Z", "secret.example.com")),
    )
    .unwrap();
    std::os::unix::fs::symlink(&target, &dir).unwrap();
    let (code, _, body) = port.get("");
    assert_eq!(code, 500);
    assert!(!String::from_utf8_lossy(&body).contains("secret.example.com"));
}

#[test]
fn log_port_connection_cap() {
    let root = tmpdir("cap");
    let port = Port::start(&format!("{root}/opened"));
    let idle: Vec<TcpStream> = (0..4)
        .map(|_| TcpStream::connect(port.addr).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(200));
    let mut fifth = TcpStream::connect(port.addr).unwrap();
    fifth
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let _ = fifth.write_all(b"GET /v1/log HTTP/1.0\r\n\r\n");
    let mut buf = [0u8; 100];
    assert_eq!(fifth.read(&mut buf).unwrap_or(0), 0);
    drop(idle);
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if std::panic::catch_unwind(|| port.get("").0).ok() == Some(200) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(port.get("").0, 200);
}

#[test]
fn log_port_whole_request_deadline() {
    let root = tmpdir("deadline");
    let limits = LogServerLimits {
        deadline: Duration::from_secs(1),
        ..LogServerLimits::default()
    };
    let port = Port::start_with(&format!("{root}/opened"), limits);
    let mut c = TcpStream::connect(port.addr).unwrap();
    let t0 = Instant::now();
    let mut closed = false;
    let mut req = b"GET /v1/log HTTP/1.0\r\nX-A: ".to_vec();
    req.extend_from_slice(&[b'a'; 40]);
    for ch in req {
        if c.write_all(&[ch]).is_err() {
            closed = true;
            break;
        }
        c.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buf = [0u8; 100];
        match c.read(&mut buf) {
            Ok(0) => {
                closed = true;
                break;
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => {
                closed = true;
                break;
            }
        }
    }
    assert!(closed);
    assert!(t0.elapsed() < Duration::from_secs(5));
    let root2 = tmpdir("deadline2");
    assert_eq!(Port::start(&format!("{root2}/opened")).get("").0, 200);
}

/// The raw answer to `req` on an open connection, `Date` dropped, and when
/// it arrived.
fn raw_answer(c: &mut TcpStream, req: &[u8]) -> (Vec<u8>, Instant) {
    c.write_all(req).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut raw = Vec::new();
    let _ = c.read_to_end(&mut raw);
    let at = Instant::now();
    let text = String::from_utf8_lossy(&raw).to_string();
    let kept: Vec<&str> = text
        .split("\r\n")
        .filter(|l| !l.starts_with("Date: "))
        .collect();
    (kept.join("\r\n").into_bytes(), at)
}

/// Fix round 1 (review Important 1): `_LOG_READ_LOCK` is held until the
/// answer is written. A client that never reads a ~4 MB answer holds it; a
/// request made meanwhile waits for it as long as Python's
/// `acquire(timeout=deadline - now)` and is never served meanwhile; once the
/// first client is gone the next request is served. The busy answer's bytes
/// are pinned by `log_server`'s unit test `busy_answer_while_the_lock_is_held`.
#[test]
fn second_request_busy_while_first_answer_unread() {
    const BUSY: &[u8] =
        b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\n\
Content-Length: 5\r\nCache-Control: no-store\r\n\r\nbusy\n";
    let root = tmpdir("busy");
    let dir = format!("{root}/opened");
    let ua = "u".repeat(64000);
    let docs: Vec<Value> = (0..62)
        .map(|i| {
            let mut d = line(
                &format!("2026-11-18T10:{:02}:{:02}Z", i / 60, i % 60),
                "a.example.com",
            );
            d["ua"] = json!(ua);
            d
        })
        .collect();
    write_day(&dir, "2026-11-18", &docs, b"");
    let on_disk = std::fs::read(format!("{dir}/2026-11-18.jsonl")).unwrap();
    assert!(on_disk.len() > 3_900_000 && on_disk.len() < 4 << 20);
    let deadline = Duration::from_secs(3);
    let limits = LogServerLimits {
        deadline,
        ..LogServerLimits::default()
    };
    let port = Port::start_with(&dir, limits);
    let get = b"GET /v1/log HTTP/1.0\r\n\r\n";
    // B connects first, so its deadline ends before A's; idle.
    let mut b = TcpStream::connect(port.addr).unwrap();
    let b_accepted = Instant::now();
    std::thread::sleep(Duration::from_millis(200));
    // A asks for the whole file and never reads: its answer can't be
    // written, so it holds the lock until its own deadline.
    let mut a = TcpStream::connect(port.addr).unwrap();
    a.write_all(get).unwrap();
    std::thread::sleep(Duration::from_millis(1300));
    // B asks while A's answer is unread: Python's acquire(timeout=deadline -
    // now) waits until B's deadline, which is also when B's deadline timer
    // shuts B's connection down. Which of the two comes first is a race in
    // Python too (measured with group-gate.py: 5 of 6 rounds nothing, 1 the
    // busy answer), so either is Python's; served is never.
    let sent = Instant::now();
    let (answer, at) = raw_answer(&mut b, get);
    let since_accept = at.duration_since(b_accepted);
    assert!(
        answer.is_empty() || answer == BUSY,
        "while the first answer is unread, after {:?}: {:?}",
        at.duration_since(sent),
        String::from_utf8_lossy(&answer[..answer.len().min(200)])
    );
    assert!(
        since_accept >= deadline - Duration::from_millis(150)
            && since_accept < deadline + Duration::from_secs(1),
        "answered {since_accept:?} after the accept, not at its deadline"
    );
    // A gone (its own deadline frees the lock): the next request is served.
    drop(a);
    std::thread::sleep(Duration::from_millis(700));
    let (code, _, body) = port.get("");
    assert_eq!(code, 200);
    assert_eq!(body, on_disk);
}

fn day_ago(age: i64) -> String {
    let (y, m, d) = civil_from_days(unix_now().div_euclid(86400) - age).unwrap();
    format!("{y:04}-{m:02}-{d:02}")
}

fn write_days(dir: &str, ages: &[i64]) -> HashMap<i64, String> {
    let mut names = HashMap::new();
    for &age in ages {
        let day = day_ago(age);
        write_day(
            dir,
            &day,
            &[line(&format!("{day}T10:00:00Z"), "a.example.com")],
            b"",
        );
        names.insert(age, format!("{dir}/{day}.jsonl"));
    }
    names
}

fn exists(p: &str) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

#[test]
fn prune_days() {
    let root = tmpdir("prune");
    let dir = format!("{root}/opened");
    let names = write_days(&dir, &[9, 8, 7, 2, 0, -1]);
    std::fs::write(format!("{dir}/notes.txt"), b"").unwrap();
    let d = OpenedDir::new(&dir);
    let m = Metrics::new();
    assert_eq!(d.prune(7, None, &m, &sink().0), Ok(2));
    for (age, want) in [
        (9, false),
        (8, false),
        (7, true),
        (2, true),
        (0, true),
        (-1, true),
    ] {
        assert_eq!(exists(&names[&age]), want, "{age}");
    }
    assert!(exists(&format!("{dir}/notes.txt")));
    assert_eq!(d.prune(0, None, &m, &sink().0), Ok(2));
    let mut left: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path().to_str().unwrap().to_string())
        .collect();
    left.sort();
    let mut want = vec![
        names[&0].clone(),
        names[&-1].clone(),
        format!("{dir}/notes.txt"),
    ];
    want.sort();
    assert_eq!(left, want);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(d.prune(7, None, &m, &sink().0), Ok(0));
}

#[test]
fn prune_symlinks() {
    let root = tmpdir("prunesym");
    let dir = format!("{root}/opened");
    std::fs::create_dir(&dir).unwrap();
    let target = format!("{}/keep.jsonl", tmpdir("keep"));
    std::fs::write(&target, b"").unwrap();
    let old = day_ago(30);
    std::os::unix::fs::symlink(&target, format!("{dir}/{old}.jsonl")).unwrap();
    let d = OpenedDir::new(&dir);
    assert_eq!(d.prune(7, None, &Metrics::new(), &sink().0), Ok(1));
    assert!(!exists(&format!("{dir}/{old}.jsonl")));
    assert!(exists(&target));
    let elsewhere = tmpdir("elsewhere");
    std::fs::write(format!("{elsewhere}/{old}.jsonl"), b"").unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
    let m = Metrics::new();
    let (s, printed) = sink();
    assert_eq!(d.prune(7, None, &m, &s), Ok(0));
    assert!(exists(&format!("{elsewhere}/{old}.jsonl")));
    assert_eq!(failures(&m), 1);
    assert_eq!(printed.lock().unwrap().len(), 1);
    assert!(printed.lock().unwrap()[0].starts_with(&format!(
        "group-gate: opened log prune: {dir} is not a directory ("
    )));
}

fn wait_until(mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    f()
}

#[test]
fn prune_at_start_and_daily() {
    let root = tmpdir("daily");
    let dir = format!("{root}/opened");
    let names = write_days(&dir, &[10, 1]);
    let mut opts = OpenedLogOptions::new(&dir, gid());
    opts.prune_days = Some(7);
    opts.prune_every = Duration::from_millis(50);
    let (s, printed) = sink();
    let log = OpenedLog::start_with(opts, Metrics::new(), s);
    assert!(wait_until(|| !exists(&names[&10]))); // at start
    let again = write_days(&dir, &[30])[&30].clone();
    assert!(wait_until(|| !exists(&again))); // on the next round
    assert!(exists(&names[&1]));
    assert!(printed
        .lock()
        .unwrap()
        .iter()
        .any(|l| l == "group-gate: pruned 1 opened log day file(s) older than 7 days"));
    drop(log); // stops the prune thread
}

#[test]
fn prune_survives_an_unexpected_failure() {
    let root = tmpdir("flaky");
    let dir = format!("{root}/opened");
    let names = write_days(&dir, &[10]);
    let m = Metrics::new();
    let (s, printed) = sink();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let calls = Arc::new(AtomicUsize::new(0));
    let (c2, m2, s2, d2) = (
        Arc::clone(&calls),
        m.clone(),
        s.clone(),
        OpenedDir::new(&dir),
    );
    let t = std::thread::spawn(move || {
        let (m3, s3) = (m2.clone(), s2.clone());
        prune_loop(
            &mut || {
                if c2.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err("RuntimeError: boom".to_string());
                }
                d2.prune(7, None, &m3, &s3)
            },
            7,
            Duration::from_millis(50),
            &stop_rx,
            &m2,
            &s2,
        )
    });
    assert!(wait_until(|| !exists(&names[&10])));
    assert!(calls.load(Ordering::SeqCst) >= 2);
    assert!(failures(&m) >= 1);
    assert_eq!(
        printed.lock().unwrap()[0],
        "group-gate: opened log prune failed (RuntimeError: boom)"
    );
    stop_tx.send(()).unwrap();
    t.join().unwrap();
}

// ── GateTest's opened-log cases ───────────────────────────────────────

fn lines_of(dir: &str) -> Vec<(String, Value)> {
    let mut names: Vec<String> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect(),
        Err(_) => return Vec::new(),
    };
    names.sort();
    let mut out = Vec::new();
    for n in names {
        for l in std::fs::read_to_string(format!("{dir}/{n}"))
            .unwrap()
            .lines()
        {
            if !l.trim().is_empty() {
                out.push((n.clone(), serde_json::from_str(l).unwrap()));
            }
        }
    }
    out
}

#[test]
fn opened_log_first_request_per_session_host() {
    let root = tmpdir("first");
    let dir = format!("{root}/opened");
    let m = Metrics::new();
    let log = OpenedLog::start(&dir, gid(), None, false, m.clone(), sink().0);
    let ua = format!("Mozilla/5.0 \u{1}{}", "x".repeat(400));
    let e = OpenedEntry {
        user: "bob".into(),
        session: "sid-1".into(),
        host: "grafana.example.com".into(),
        app: "Grafana".into(),
        methods: [Method::SecurityKey, Method::PasskeySynced]
            .into_iter()
            .collect(),
        ip: "203.0.113.7".into(),
        ua: ua.clone(),
        ..OpenedEntry::default()
    };
    for _ in 0..3 {
        log.record(&e);
        assert!(log.seen("sid-1", "grafana.example.com"));
    }
    assert!(log.flush(Duration::from_secs(5)));
    let lines = lines_of(&dir);
    assert_eq!(lines.len(), 1);
    let (name, l) = &lines[0];
    assert_eq!(
        name,
        &format!("{}.jsonl", &l["time"].as_str().unwrap()[..10])
    );
    let keys: Vec<&String> = l.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        ["time", "user", "session", "host", "app", "methods", "ip", "ua", "act"]
    );
    assert_eq!(l["methods"], json!(["passkey_synced", "security_key"]));
    assert_eq!(
        l["ua"].as_str().unwrap(),
        &format!("Mozilla/5.0 {}", "x".repeat(400))[..256]
    );
    log.record(&OpenedEntry {
        host: "random.example.com".into(),
        app: "random.example.com".into(),
        ..e.clone()
    });
    assert!(log.flush(Duration::from_secs(5)));
    assert_eq!(lines_of(&dir).len(), 2);
    let st = std::fs::metadata(&dir).unwrap();
    assert_eq!(st.permissions().mode() & 0o7777, 0o2770);
    assert_eq!(st.gid(), gid());
    let fst = std::fs::metadata(format!("{dir}/{name}")).unwrap();
    assert_eq!(fst.permissions().mode() & 0o7777, 0o640);
    assert!(!std::fs::read_to_string(format!("{dir}/{name}"))
        .unwrap()
        .contains("eyJ"));
    // An unwritable directory: counted, not remembered (tried again).
    std::fs::write(format!("{root}/file"), b"x").unwrap();
    let bad = OpenedLog::start(
        &format!("{root}/file/opened"),
        gid(),
        None,
        false,
        m.clone(),
        sink().0,
    );
    let before = failures(&m);
    bad.record(&entry("sid-3", "grafana.example.com"));
    assert!(bad.flush(Duration::from_secs(5)));
    assert_eq!(failures(&m), before + 1);
    assert!(!bad.seen("sid-3", "grafana.example.com"));
    bad.record(&entry("sid-3", "grafana.example.com"));
    assert!(bad.flush(Duration::from_secs(5)));
    assert_eq!(failures(&m), before + 2);
}

#[test]
fn opened_log_symlinked_day_file_never_written_through() {
    let root = tmpdir("symday");
    let dir = format!("{root}/opened");
    let m = Metrics::new();
    let log = OpenedLog::start(&dir, gid(), None, false, m.clone(), sink().0);
    log.record(&entry("a", "h.example.com"));
    assert!(log.flush(Duration::from_secs(5)));
    let target = format!("{root}/target");
    std::fs::write(&target, b"").unwrap();
    std::os::unix::fs::symlink(&target, format!("{dir}/2030-01-02.jsonl")).unwrap();
    let day = 1_893_542_400; // 2030-01-02T00:00:00Z
    log.record(&OpenedEntry {
        now: Some(day),
        ..entry("s", "h.example.com")
    });
    assert!(log.flush(Duration::from_secs(5)));
    assert_eq!(std::fs::metadata(&target).unwrap().len(), 0);
    assert_eq!(failures(&m), 1);
}

#[test]
fn opened_log_never_blocks_on_a_hung_volume() {
    let root = tmpdir("hung");
    let dir = format!("{root}/opened");
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let g2 = Arc::clone(&gate);
    let mut opts = OpenedLogOptions::new(&dir, gid());
    opts.queue_max = 3;
    opts.before_write = Some(Arc::new(move || {
        let (lock, cv) = &*g2;
        let open = lock.lock().unwrap();
        let _ = cv
            .wait_timeout_while(open, Duration::from_secs(10), |open| !*open)
            .unwrap();
    }));
    let m = Metrics::new();
    let log = OpenedLog::start_with(opts, m.clone(), sink().0);
    let t0 = Instant::now();
    for i in 0..10 {
        log.record(&entry(&format!("s{i}"), "h.example.com"));
    }
    assert!(t0.elapsed() < Duration::from_secs(1));
    // One taken by the writer, three queued, six dropped (the writer may
    // not have taken the first yet: then seven).
    let dropped = failures(&m);
    assert!(dropped >= 6, "{dropped}");
    {
        let (lock, cv) = &*gate;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    assert!(log.flush(Duration::from_secs(5)));
    assert_eq!(lines_of(&dir).len() as u64, 10 - failures(&m));
}

#[test]
fn opened_log_failure_logs_are_rate_limited() {
    let root = tmpdir("rate");
    std::fs::write(format!("{root}/file"), b"").unwrap();
    let (s, printed) = sink();
    let log = OpenedLog::start(
        &format!("{root}/file/opened"),
        gid(),
        None,
        false,
        Metrics::new(),
        s,
    );
    for i in 0..20 {
        log.record(&entry(&format!("s{i}"), "h.example.com"));
        assert!(log.flush(Duration::from_secs(5)));
    }
    assert_eq!(
        printed
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("opened log write failed"))
            .count(),
        1
    );
    assert!(log.last_error().unwrap().contains("NotADirectoryError"));
    log.backdate_last_report(Duration::from_secs(61));
    printed.lock().unwrap().clear();
    log.record(&entry("late", "h.example.com"));
    assert!(log.flush(Duration::from_secs(5)));
    assert!(printed.lock().unwrap()[0].contains("20 failure(s) since the last report"));
}

/// Task 12 step 2: a directory the gate can't write (0500): `record`
/// returns at once, the failure is counted within 1 s, `flush` returns.
#[test]
fn unwritable_dir_counts_failure_without_blocking() {
    let root = tmpdir("ro");
    let parent = format!("{root}/ro");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::write(format!("{parent}/probe"), b"").is_ok() {
        eprintln!("skipped: running as root (mode 0500 doesn't stop root)");
        return;
    }
    let m = Metrics::new();
    let log = OpenedLog::start(
        &format!("{parent}/opened"),
        gid(),
        None,
        false,
        m.clone(),
        sink().0,
    );
    let t0 = Instant::now();
    log.record(&entry("s", "h.example.com"));
    assert!(t0.elapsed() < Duration::from_millis(100));
    assert!(wait_until(|| failures(&m) == 1));
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert!(log.flush(Duration::from_secs(5)));
    assert!(log
        .last_error()
        .unwrap()
        .starts_with("PermissionError: [Errno 13] Permission denied: "));
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
}
