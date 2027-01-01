#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! logport_test.go's tests (Task 10) through a real server on a loopback
//! ephemeral port, the oracle vector `log_query` (outcome sets where Go's
//! map order picks the error, D3), and the 4-connection cap.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use gocompat::gotime::{self, Time};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

use mcp_gate::accesslog::{Cursor, Line, Log, Options};
use mcp_gate::logport::{log_query, serve_listener_for_tests, LOG_ANSWER_MAX, LOG_MAX_CONNS};
use mcp_gate::secret::Secret;

// ---------------------------------------------------------------- vector

fn outcome_of(r: &Result<(Option<Cursor>, Time, i64), String>) -> Value {
    match r {
        Err(e) => serde_json::json!({ "err": e }),
        Ok((c, f, l)) => serde_json::json!({
            "cursor": c.as_ref().map(ToString::to_string),
            "from": if f.is_zero() { Value::Null } else {
                serde_json::json!({ "unix": f.unix, "nsec": f.nsec, "offset": f.offset })
            },
            "limit": l,
        }),
    }
}

#[test]
fn log_query_vectors() {
    let v = common::load_obj_gz("oracle/log_query.json.gz");
    let mut m = common::Mismatches::default();
    for c in v["cases"].as_array().expect("cases") {
        m.checked();
        let q = &c["query"];
        let input = match (q.get("text"), q.get("hex")) {
            (Some(t), _) => t.as_str().unwrap().as_bytes().to_vec(),
            (None, Some(h)) => hex::decode(h.as_str().unwrap()).unwrap(),
            _ => panic!("bad query {q}"),
        };
        let got = outcome_of(&log_query(&input));
        if !c["outcomes"].as_array().unwrap().contains(&got) {
            m.add(format!(
                "{:?}: got {got}, want one of {}",
                String::from_utf8_lossy(&input),
                c["outcomes"]
            ));
        }
    }
    m.finish("log_query");
}

// ---------------------------------------------------------------- server

struct Server {
    addr: String,
    task: tokio::task::JoinHandle<std::io::Error>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start(path: &Path, deadline: Duration) -> Server {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let task = tokio::spawn(serve_listener_for_tests(ln, path.to_path_buf(), deadline));
    Server { addr, task }
}

struct Resp {
    code: u16,
    head: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, k: &str) -> &str {
        self.head
            .iter()
            .find(|(n, _)| gocompat::strings::equal_fold(n.as_bytes(), k.as_bytes()))
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }
}

fn parse_resp(raw: &[u8], head_only: bool) -> Resp {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no header end: {:?}", String::from_utf8_lossy(raw)));
    let head = String::from_utf8_lossy(&raw[..end]).to_string();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap();
    let code = status[9..12].parse().unwrap();
    let head: Vec<(String, String)> = lines
        .map(|l| {
            let (k, v) = l.split_once(':').unwrap();
            (k.to_string(), v.trim().to_string())
        })
        .collect();
    let mut body = raw[end + 4..].to_vec();
    if head_only {
        body.clear();
    }
    let r = Resp { code, head, body };
    if r.header("Transfer-Encoding") == "chunked" {
        panic!("chunked answer");
    }
    r
}

async fn do_req(addr: &str, method: &str, target: &str) -> Resp {
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(format!("{method} {target} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), c.read_to_end(&mut raw))
        .await
        .expect("answer in time")
        .unwrap();
    parse_resp(&raw, method == "HEAD")
}

fn rfc3339(t: Time) -> String {
    gotime::format_rfc3339(t)
}

fn times(r: &Resp) -> Vec<String> {
    assert!(
        r.code == 200 && r.header("Content-Type") == "application/x-ndjson",
        "answer {} {:?}: {}",
        r.code,
        r.header("Content-Type"),
        String::from_utf8_lossy(&r.body)
    );
    String::from_utf8(r.body.clone())
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            v["time"].as_str().unwrap().to_string()
        })
        .collect()
}

fn esc(s: &str) -> String {
    s.replace('+', "%2B").replace(':', "%3A")
}

/// TestAccessLogEndpoint: the log port serves the access log's lines as
/// written, oldest first, from / limit, at most 4 MiB, GET only; nothing
/// but whole valid lines.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_log_endpoint() {
    const SECRET: &str = "s3cret-RDSECRET2";
    let dir = common::Scratch::new("logport");
    let path = dir.path().join("access.jsonl");
    let secrets = Arc::new(vec![Secret::new(Zeroizing::new(SECRET.to_string()))]);
    let l = Log::open_with(
        &path,
        Options {
            group: -1,
            generation: true,
            secrets: Some(Arc::new(move || Arc::clone(&secrets))),
            ..Options::default()
        },
    )
    .await
    .unwrap();
    let now = Time::from_system_time(SystemTime::now());
    let base = Time::from_unix(now.unix - 3600, 0);
    let at = |i: i64| Time::from_unix(base.unix + i, 0);
    for i in 0..5 {
        l.write(Line {
            time: at(i),
            user: "alice".into(),
            client: "c".into(),
            resource: "https://mcp.example.com/mcp".into(),
            via: "direct".into(),
            method: "tools/call".into(),
            tool: format!("t-{SECRET}"),
            decision: "allow".into(),
            upstream_status: 200,
            ..Line::default()
        })
        .await
        .unwrap();
    }
    assert!(l.flush(Duration::from_secs(5)).await);
    l.close().await;
    let srv = start(&path, Duration::from_secs(30)).await;
    let a = srv.addr.as_str();
    let ts = |i: i64| rfc3339(at(i));

    let disk = std::fs::read(&path).unwrap();
    let w = do_req(a, "GET", "/v1/log").await;
    assert_eq!(w.body, disk, "answer != the file");
    assert_eq!(w.header("Cache-Control"), "no-store");
    assert!(
        !String::from_utf8_lossy(&disk).contains(SECRET),
        "the log carries a secret"
    );
    let w2 = do_req(a, "GET", "/v1/log?limit=2").await;
    let got = times(&w2);
    assert!(
        got.len() == 2 && got[0] == ts(0) && w2.header("X-Portcullis-Truncated") == "true",
        "limit=2: {got:?}"
    );
    let w3 = do_req(
        a,
        "GET",
        &format!("/v1/log?cursor={}&limit=3", w2.header("X-Portcullis-Next")),
    )
    .await;
    assert_eq!(times(&w3), vec![ts(2), ts(3), ts(4)], "cursor page");
    assert_eq!(w3.header("X-Portcullis-Truncated"), "false");
    let got = times(&do_req(a, "GET", &format!("/v1/log?from={}", esc(&ts(3)))).await);
    assert!(got.len() == 2 && got[0] == ts(3), "from: {got:?}");
    // An offset form of the same instant.
    let plus = {
        let t = Time::from_unix(at(3).unix + 3600, 0);
        rfc3339(t).replace('Z', "+01:00")
    };
    let got = times(&do_req(a, "GET", &format!("/v1/log?from={}&limit=1", esc(&plus))).await);
    assert!(
        got.len() == 1 && got[0] == ts(3),
        "from with offset: {got:?}"
    );

    for m in [
        "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "FOO",
    ] {
        let w = do_req(a, m, "/v1/log").await;
        assert!(
            w.code == 405 && w.header("Allow") == "GET",
            "{m}: {}",
            w.code
        );
    }
    let both = format!(
        "cursor={}&from={}",
        Cursor {
            off: 1,
            ..Cursor::default()
        },
        esc(&ts(1))
    );
    for q in [
        "limit=0",
        "limit=10001",
        "limit=-1",
        "limit=+5",
        "limit=",
        "limit=x",
        "from=2026-11-18",
        "from=2026-11-18T10:00:00",
        "from=",
        "from=x&from=y",
        "limit=1&limit=2",
        "since=x",
        "%zz",
        "limit=01",
        "from=0001-01-01T00:00:00Z",
        "cursor=",
        "cursor=***",
        "cursor=x&cursor=y",
        both.as_str(),
    ] {
        let w = do_req(a, "GET", &format!("/v1/log?{q}")).await;
        assert_eq!(w.code, 400, "?{q}");
    }
    assert_eq!(
        do_req(a, "GET", "/v1/log?limit=10000").await.code,
        200,
        "limit=10000"
    );
    for p in ["/", "/v1/log/", "/v1/logs", "/healthz", "/v1/%6cog"] {
        assert_eq!(do_req(a, "GET", p).await.code, 404, "{p}");
    }

    // Out of order, torn, malformed and unknown-key lines: file order,
    // skipped.
    let line = |i: i64| {
        format!(
            r#"{{"args_sha256":"","client":"","companion":"","decision":"allow","duration_ms":0,"instance":"","method":"m","resource":"r","time":"{}","tool":"","upstream_status":0,"user":"","via":"direct"}}"#,
            ts(i)
        ) + "\n"
    };
    let odd = format!(
        "{}{}not json\n{{\"time\":\"{}\",\"extra\":1}}\n{}",
        line(7),
        line(6),
        ts(8),
        line(9).trim_end_matches('\n')
    );
    std::fs::write(&path, odd).unwrap();
    assert_eq!(
        times(&do_req(a, "GET", "/v1/log").await),
        vec![ts(7), ts(6)],
        "odd lines"
    );

    // At most 4 MiB, whole lines.
    let long = line(1).replacen(
        r#""resource":"r""#,
        &format!(r#""resource":"{}""#, "r".repeat(1000)),
        1,
    );
    let n = LOG_ANSWER_MAX / long.len() + 50;
    std::fs::write(&path, long.repeat(n)).unwrap();
    let w = do_req(a, "GET", "/v1/log?limit=10000").await;
    let want = (LOG_ANSWER_MAX / long.len()) * long.len();
    assert!(
        w.code == 200 && w.body.len() == want,
        "4 MiB cap: {} {}",
        w.code,
        w.body.len()
    );

    // A symlinked log is never followed; a missing one is empty.
    let other = dir.path().join("other.jsonl");
    std::fs::write(&other, line(2)).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&other, &path).unwrap();
    let w = do_req(a, "GET", "/v1/log").await;
    assert!(
        w.code == 500 && !String::from_utf8_lossy(&w.body).contains(&ts(2)),
        "symlink: {}",
        w.code
    );
    std::fs::remove_file(&path).unwrap();
    let gone = Cursor {
        gen: "0123456789abcdef0123456789abcdef".into(),
        off: 10,
        time: 0,
    };
    let w = do_req(a, "GET", &format!("/v1/log?cursor={gone}")).await;
    assert!(
        w.code == 410 && String::from_utf8_lossy(&w.body).trim() == "cursor_expired",
        "expired cursor: {}",
        w.code
    );
    let w = do_req(a, "GET", "/v1/log").await;
    assert!(
        w.code == 200
            && w.body.is_empty()
            && !w.header("X-Portcullis-Next").is_empty()
            && w.header("X-Portcullis-Truncated") == "false",
        "missing log: {}",
        w.code
    );
}

/// TestLogPortBounds (the fifth connection): with four idle connections
/// open, a fifth request isn't answered until they are cut off at their
/// deadline; a trickling client is cut off at its deadline too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifth_logport_connection_waits() {
    let dir = common::Scratch::new("logport-bounds");
    let srv = start(&dir.path().join("access.jsonl"), Duration::from_secs(1)).await;
    let mut idle = Vec::new();
    for _ in 0..LOG_MAX_CONNS {
        idle.push(TcpStream::connect(&srv.addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let start_at = Instant::now();
    let mut c = TcpStream::connect(&srv.addr).await.unwrap();
    c.write_all(b"GET /v1/log HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut b = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(10), c.read(&mut b))
        .await
        .expect("fifth answered")
        .unwrap();
    assert!(
        b[..n].starts_with(b"HTTP/1.1 200"),
        "fifth: {:?}",
        String::from_utf8_lossy(&b[..n])
    );
    let el = start_at.elapsed();
    assert!(
        el >= Duration::from_millis(700),
        "the fifth connection was served at once ({el:?}): no cap"
    );
    drop(idle);
    // A trickling client is cut off at the deadline.
    let mut tr = TcpStream::connect(&srv.addr).await.unwrap();
    let start_at = Instant::now();
    let mut cut = false;
    for ch in b"GET /v1/log HTTP/1.1\r\nHost: x\r\nX-A: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
        if tr.write_all(&[*ch]).await.is_err() {
            cut = true;
            break;
        }
        match tokio::time::timeout(Duration::from_millis(100), tr.read(&mut b)).await {
            Err(_) => {}
            Ok(Ok(0)) | Ok(Err(_)) => {
                cut = true;
                break;
            }
            Ok(Ok(_)) => {}
        }
    }
    assert!(
        cut && start_at.elapsed() <= Duration::from_secs(5),
        "trickling client not cut off (cut {cut} after {:?})",
        start_at.elapsed()
    );
}

/// TestLogSlotHeldUntilWritten: a second read waits while the first one's
/// answer is still being written (a client that doesn't read a 4 MiB
/// page holds the slot until it reads).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_slot_held_until_written() {
    let dir = common::Scratch::new("logport-slot");
    let path: PathBuf = dir.path().join("access.jsonl");
    let l = Log::open_with(
        &path,
        Options {
            group: -1,
            generation: true,
            ..Options::default()
        },
    )
    .await
    .unwrap();
    l.close().await;
    let ln = Line {
        time: Time::from_unix(1_794_996_000, 0),
        resource: "r".repeat(1000),
        via: "direct".into(),
        method: "m".into(),
        decision: "allow".into(),
        ..Line::default()
    };
    let one = mcp_gate::accesslog::encode(&ln, &[], ln.time);
    let body = one.repeat(LOG_ANSWER_MAX / one.len() + 10);
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(&body).unwrap();
    }
    let srv = start(&path, Duration::from_secs(30)).await;
    // The first client asks for a 4 MiB page and doesn't read it.
    let mut first = TcpStream::connect(&srv.addr).await.unwrap();
    first
        .write_all(b"GET /v1/log?limit=10000 HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let addr = srv.addr.clone();
    let second = tokio::spawn(async move { do_req(&addr, "GET", "/v1/log?limit=1").await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !second.is_finished(),
        "the second read ran while the first answer was being written"
    );
    let mut sink = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), first.read_to_end(&mut sink))
        .await
        .expect("first answer")
        .unwrap();
    // The production 4 MiB cap: the file holds more than LOG_ANSWER_MAX
    // in fewer lines than the limit, so the page stops at the byte cap,
    // on a line boundary, and says so.
    let first = parse_resp(&sink, false);
    assert_eq!(first.code, 200);
    assert!(
        first.body.len() <= LOG_ANSWER_MAX,
        "page {} bytes over the cap",
        first.body.len()
    );
    assert!(
        first.body.len() > LOG_ANSWER_MAX - one.len(),
        "page {} bytes: stopped short of the cap",
        first.body.len()
    );
    assert_eq!(first.body.len() % one.len(), 0, "page cut inside a line");
    assert_eq!(first.header("X-Portcullis-Truncated"), "true");
    assert_eq!(first.header("Content-Length"), first.body.len().to_string());
    let w = tokio::time::timeout(Duration::from_secs(10), second)
        .await
        .expect("the second read never ran")
        .unwrap();
    assert_eq!(w.code, 200);
}
