#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice,
    clippy::type_complexity,
    // LOG_LOCK serialises the tests that capture the process-wide log.
    clippy::await_holding_lock
)]

//! main_test.go TestHubSecretLength and main.go's start-up: the binary's
//! refusals in main.go's pinned order (each `mcp-gate: <err>` on stderr,
//! exit 1), `listening on` printed before the bind, R1–R4, the
//! healthcheck, the runtime's caps and the graceful shutdown.

mod common;

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::Scratch;
use mcp_gate::cli;
use mcp_gate::server::{self, Config, Hooks};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-gate");
/// A Hub secret of 48 characters (RDSECRET: the scans look for it).
const SECRET48: &str = "RDSECRET61-hub-secret-48-chars-0123456789abcdefg";

/// A complete, valid setup in a scratch dir.
struct Setup {
    dir: Scratch,
}

impl Setup {
    fn new(name: &str) -> Setup {
        let dir = Scratch::new(name);
        let st = Command::new(BIN)
            .args(["keygen", "--out"])
            .arg(dir.path().join("age.key"))
            .env_clear()
            .status()
            .unwrap();
        assert!(st.success(), "keygen");
        std::fs::write(dir.path().join("hub-secret"), format!("{SECRET48}\n")).unwrap();
        std::fs::create_dir(dir.path().join("hub-data")).unwrap();
        std::fs::create_dir(dir.path().join("data")).unwrap();
        Setup { dir }
    }

    fn p(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }

    /// The environment of a gate that starts.
    fn env(&self) -> Vec<(String, OsString)> {
        vec![
            ("MCP_GATE_LISTEN".into(), "127.0.0.1:0".into()),
            ("MCP_GATE_HUB_DATA".into(), self.p("hub-data").into()),
            ("MCP_GATE_DATA".into(), self.p("data").into()),
            ("MCP_GATE_AGE_KEY_FILE".into(), self.p("age.key").into()),
            (
                "MCP_GATE_HUB_SECRET_FILE".into(),
                self.p("hub-secret").into(),
            ),
            (
                "MCP_GATE_JWKS_URL".into(),
                "http://127.0.0.1:9/certs".into(),
            ),
            ("MCP_GATE_HUB_URL".into(), "http://127.0.0.1:9".into()),
        ]
    }

    fn config(&self, over: &[(&str, OsString)]) -> Config {
        let mut env = self.env();
        for (k, v) in over {
            env.retain(|(kk, _)| kk != k);
            env.push(((*k).to_string(), v.clone()));
        }
        Config::from_env(&move |k| env.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.clone()))
            .unwrap()
    }
}

/// `mcp-gate serve` with `env` (and nothing else): (exit code, stderr).
fn serve(env: &[(String, OsString)]) -> (i32, String) {
    let out = Command::new(BIN)
        .arg("serve")
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn with(env: &[(String, OsString)], k: &str, v: impl Into<OsString>) -> Vec<(String, OsString)> {
    let mut e: Vec<_> = env.iter().filter(|(kk, _)| kk != k).cloned().collect();
    e.push((k.to_string(), v.into()));
    e
}

/// The last log line's message (after Go's `2006/01/02 15:04:05 `).
fn msg(stderr: &str) -> String {
    let l = stderr.lines().last().unwrap_or_default();
    l.get(20..).unwrap_or_default().to_string()
}

/// Task 19 `startup_order_and_texts`: every refusal before the access
/// log, by the binary, in main.go's order: with two faults the earlier
/// step's text wins.
#[test]
fn startup_order_and_texts() {
    let s = Setup::new("main-order");
    let env = s.env();
    let key = s.p("age.key");
    let sec = s.p("hub-secret");
    let missing = s.p("missing");
    std::fs::write(s.p("garbage"), "hello\n").unwrap();
    std::fs::write(s.p("short"), format!("{}\n", "a".repeat(31))).unwrap();
    let cases: Vec<(&str, Vec<(String, OsString)>, String)> = vec![
        (
            "1 identity missing",
            with(&env, "MCP_GATE_AGE_KEY_FILE", &missing),
            format!("mcp-gate: age identity: open {}: no such file or directory", missing.display()),
        ),
        (
            "1 identity not one",
            with(&env, "MCP_GATE_AGE_KEY_FILE", s.p("garbage")),
            format!("mcp-gate: age identity {}: not exactly one X25519 identity", s.p("garbage").display()),
        ),
        (
            "2 hub secret missing",
            with(&env, "MCP_GATE_HUB_SECRET_FILE", &missing),
            format!("mcp-gate: hub secret: open {}: no such file or directory", missing.display()),
        ),
        (
            "2 hub secret short",
            with(&env, "MCP_GATE_HUB_SECRET_FILE", s.p("short")),
            format!("mcp-gate: hub secret {}: shorter than 32 characters", s.p("short").display()),
        ),
        (
            "3 hub URL https (R1)",
            with(&env, "MCP_GATE_HUB_URL", "https://hub:8890"),
            "mcp-gate: hubapi: MCP_GATE_HUB_URL must be http://host[:port] (https is not supported: the gate has no TLS)".to_string(),
        ),
        (
            "4 hub data missing",
            with(&env, "MCP_GATE_HUB_DATA", &missing),
            format!("mcp-gate: stat {}: no such file or directory", missing.display()),
        ),
        (
            "4 hub data a file",
            with(&env, "MCP_GATE_HUB_DATA", &sec),
            format!("mcp-gate: {}: not a directory", sec.display()),
        ),
        (
            "4b JWKS https (R1)",
            with(&env, "MCP_GATE_JWKS_URL", "HTTPS://keycloak:8080/certs"),
            "mcp-gate: MCP_GATE_JWKS_URL must be an http:// URL (https is not supported: the gate has no TLS)".to_string(),
        ),
        // Two faults: the earlier step's text.
        (
            "1 before 2",
            with(&with(&env, "MCP_GATE_AGE_KEY_FILE", &missing), "MCP_GATE_HUB_SECRET_FILE", &missing),
            format!("mcp-gate: age identity: open {}: no such file or directory", missing.display()),
        ),
        (
            "2 before 3",
            with(&with(&env, "MCP_GATE_HUB_SECRET_FILE", s.p("short")), "MCP_GATE_HUB_URL", "https://hub"),
            format!("mcp-gate: hub secret {}: shorter than 32 characters", s.p("short").display()),
        ),
        (
            "3 before 4",
            with(&with(&env, "MCP_GATE_HUB_URL", "https://hub"), "MCP_GATE_HUB_DATA", &missing),
            "mcp-gate: hubapi: MCP_GATE_HUB_URL must be http://host[:port] (https is not supported: the gate has no TLS)".to_string(),
        ),
        (
            "4 before 4b",
            with(&with(&env, "MCP_GATE_HUB_DATA", &missing), "MCP_GATE_JWKS_URL", "https://k"),
            format!("mcp-gate: stat {}: no such file or directory", missing.display()),
        ),
    ];
    let _ = key;
    for (name, env, want) in cases {
        let (code, stderr) = serve(&env);
        assert_eq!(code, 1, "{name}: {stderr}");
        assert_eq!(msg(&stderr), want, "{name}");
        assert_eq!(stderr.lines().count(), 1, "{name}: {stderr}");
        assert!(!stderr.contains(SECRET48), "{name}: the secret on stderr");
    }
}

/// main_test.go TestHubSecretLength.
#[test]
fn hub_secret_length() {
    let d = Scratch::new("main-secret");
    let p = d.path().join("s");
    std::fs::write(&p, format!("{}\n", "a".repeat(31))).unwrap();
    assert!(
        server::load_hub_secret(&p).is_err(),
        "31 characters accepted"
    );
    std::fs::write(&p, format!("{}\n", "a".repeat(48))).unwrap();
    let s = server::load_hub_secret(&p).unwrap();
    assert_eq!(s.expose().len(), 48);
}

/// The log's output, captured (one test at a time: it is global).
static LOG_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// The tests' hooks: the access log's group left alone (the production
/// group 10001 needs the gate's user).
fn hooks() -> Hooks {
    Hooks {
        log_group: Some(-1),
        ..Hooks::default()
    }
}

/// Go's text for a taken port (gocompat's errno texts are Linux's: on a
/// macOS dev host EADDRINUSE is errno 48, Linux's ECHRNG text).
fn in_use(addr: &str) -> String {
    let why = if cfg!(target_os = "linux") {
        "address already in use"
    } else {
        "link number out of range"
    };
    format!("listen tcp {addr}: bind: {why}")
}

/// Task 19 `listening_printed_before_bind`: main.go prints `listening
/// on` and then binds, so a taken port still shows the line first; the
/// log port is checked, bound and printed before it; the access log
/// (step 5) comes before both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listening_printed_before_bind() {
    let _g = LOG_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let cap = Capture::default();
    gocompat::log::set_output(Some(Box::new(cap.clone())));
    let s = Setup::new("main-bind");
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap().to_string();
    let cfg = s.config(&[("MCP_GATE_LISTEN", addr.clone().into())]);
    let e = match server::start(cfg, hooks()).await {
        Ok(_) => panic!("bound a taken port"),
        Err(e) => e.0,
    };
    assert_eq!(e, in_use(&addr));
    let log = cap.text();
    assert!(
        log.ends_with(&format!("mcp-gate: listening on {addr}\n")),
        "{log}"
    );

    // The log port: its value checked, then bound and printed, before
    // the main listener.
    cap.0.lock().unwrap().clear();
    let cfg = s.config(&[
        ("MCP_GATE_LISTEN", addr.clone().into()),
        ("MCP_GATE_LOG_LISTEN", "nope".into()),
    ]);
    let e = server::start(cfg, hooks()).await.err().unwrap().0;
    assert_eq!(e, "MCP_GATE_LOG_LISTEN must be [host]:port");
    assert!(!cap.text().contains("listening on"), "{}", cap.text());
    let cfg = s.config(&[
        ("MCP_GATE_LISTEN", "127.0.0.1:0".into()),
        ("MCP_GATE_LOG_LISTEN", addr.clone().into()),
    ]);
    let e = server::start(cfg, hooks()).await.err().unwrap().0;
    assert_eq!(e, format!("log port: {}", in_use(&addr)));
    assert!(!cap.text().contains("listening on"), "{}", cap.text());
    cap.0.lock().unwrap().clear();
    let cfg = s.config(&[
        ("MCP_GATE_LISTEN", addr.clone().into()),
        ("MCP_GATE_LOG_LISTEN", "127.0.0.1:0".into()),
    ]);
    let _ = server::start(cfg, hooks()).await.err().unwrap();
    let log = cap.text();
    let a = log
        .find("mcp-gate: log port on 127.0.0.1:0 (GET /v1/log)")
        .expect("log port line");
    let b = log.find("mcp-gate: listening on").expect("listening line");
    assert!(a < b, "{log}");

    // Step 5 before both: the access log's directory can't be made.
    std::fs::write(s.p("data-file"), "x").unwrap();
    cap.0.lock().unwrap().clear();
    let cfg = s.config(&[
        ("MCP_GATE_LISTEN", addr.clone().into()),
        ("MCP_GATE_DATA", s.p("data-file").into()),
    ]);
    let e = server::start(cfg, hooks()).await.err().unwrap().0;
    assert!(e.contains("data-file"), "{e}");
    assert!(!cap.text().contains("listening on"), "{}", cap.text());
    gocompat::log::set_output(None);
    drop(taken);
}

/// R1: an https JWKS or Hub URL refuses to start (any case of the
/// scheme).
#[test]
fn r1_https_urls_refused() {
    let s = Setup::new("main-r1");
    for (k, v, want) in [
        (
            "MCP_GATE_JWKS_URL",
            "https://keycloak:8080/certs",
            "MCP_GATE_JWKS_URL must be an http:// URL",
        ),
        (
            "MCP_GATE_JWKS_URL",
            "hTtPs://keycloak/certs",
            "MCP_GATE_JWKS_URL must be an http:// URL",
        ),
        (
            "MCP_GATE_HUB_URL",
            "https://hub:8890",
            "MCP_GATE_HUB_URL must be http://host[:port]",
        ),
        (
            "MCP_GATE_HUB_URL",
            "HTTPS://hub:8890",
            "MCP_GATE_HUB_URL must be http://host[:port]",
        ),
    ] {
        let (code, stderr) = serve(&with(&s.env(), k, v));
        assert_eq!(code, 1, "{v}: {stderr}");
        assert!(stderr.contains(want), "{v}: {stderr}");
    }
    assert!(
        server::is_https("HTTPS://x")
            && !server::is_https("http://x")
            && !server::is_https("https:/")
    );
}

/// R2: a host name in either listen value refuses to start (Go would
/// resolve it); IP literals and an empty host bind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_listen_hostname_refused() {
    for addr in ["localhost:0", "gate:8080", "example.com:0"] {
        let e = server::bind(addr).err().unwrap();
        assert_eq!(
            e,
            format!("listen tcp: address {addr}: host names are not resolved (refused)"),
            "{addr}"
        );
    }
    assert_eq!(
        server::bind("127.0.0.1:http-alt").err().unwrap(),
        "listen tcp: address 127.0.0.1:http-alt: named ports are not resolved (refused)",
        "a named port"
    );
    for addr in ["127.0.0.1:0", "[::1]:0", ":0"] {
        assert!(server::bind(addr).is_ok(), "{addr}");
    }
    let _g = LOG_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let cap = Capture::default();
    gocompat::log::set_output(Some(Box::new(cap.clone())));
    let s = Setup::new("main-r2");
    let cfg = s.config(&[("MCP_GATE_LISTEN", "localhost:0".into())]);
    let e = server::start(cfg, hooks()).await.err().unwrap().0;
    assert!(e.contains("host names are not resolved (refused)"), "{e}");
    let cfg = s.config(&[("MCP_GATE_LOG_LISTEN", "localhost:0".into())]);
    let e = server::start(cfg, hooks()).await.err().unwrap().0;
    assert_eq!(
        e,
        "log port: listen tcp: address localhost:0: host names are not resolved (refused)"
    );
    gocompat::log::set_output(None);
}

/// R3: a value that isn't UTF-8 refuses to start, naming the variable,
/// never printing the value.
#[test]
fn r3_non_utf8_env_refused_unprinted() {
    let s = Setup::new("main-r3");
    for k in server::ENV_VARS {
        let bad = OsString::from_vec(b"RDSECRET62\xff\xfe-value".to_vec());
        let (code, stderr) = serve(&with(&s.env(), k, bad));
        assert_eq!(code, 1, "{k}: {stderr}");
        assert_eq!(
            msg(&stderr),
            format!("mcp-gate: {k} is not valid UTF-8 (refused)"),
            "{k}"
        );
        assert!(!stderr.contains("RDSECRET62"), "{k}: the value printed");
    }
}

/// R4: `MCPGODEBUG` / `GODEBUG` are never read: the gate asks the
/// environment for its eight variables only, and garbage in them changes
/// nothing.
#[test]
fn r4_godebug_ignored() {
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let a2 = asked.clone();
    let env = move |k: &str| {
        a2.lock().unwrap().push(k.to_string());
        match k {
            "GODEBUG" | "MCPGODEBUG" => Some(OsString::from_vec(b"\xff".to_vec())),
            _ => None,
        }
    };
    let cfg = Config::from_env(&env).unwrap();
    assert_eq!(cfg.listen, server::DEFAULT_LISTEN);
    let got = asked.lock().unwrap().clone();
    assert_eq!(got, server::ENV_VARS.map(String::from).to_vec());
    // The binary: GODEBUG garbage doesn't change the first refusal.
    let s = Setup::new("main-r4");
    let base = with(&s.env(), "MCP_GATE_HUB_URL", "https://hub");
    let env = with(
        &with(&base, "GODEBUG", OsString::from_vec(b"\xff".to_vec())),
        "MCPGODEBUG",
        "jsonformatcheck=0,panicnil=1",
    );
    // Each line without its `2006/01/02 15:04:05 ` stamp: the two runs
    // can straddle a second (seen under parallel load).
    let unstamped = |(code, err): (i32, String)| {
        let lines: Vec<String> = err
            .lines()
            .map(|l| l.get(20..).unwrap_or(l).to_string())
            .collect();
        (code, lines)
    };
    let (got, want) = (unstamped(serve(&env)), unstamped(serve(&base)));
    assert!(!want.1.is_empty(), "no refusal printed");
    assert_eq!(got, want);
    // And nothing in the crate names them outside comments.
    for f in walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src")) {
        let t = std::fs::read_to_string(&f).unwrap();
        for (i, l) in t.lines().enumerate() {
            let code = l.split("//").next().unwrap_or_default();
            assert!(!code.contains("GODEBUG"), "{}:{}: {l}", f.display(), i + 1);
        }
    }
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
    out
}

/// Task 19 `healthcheck_follows_redirect_and_prints_4096`: Go's default
/// client follows the redirect; at most 4096 body bytes reach stdout.
#[test]
fn healthcheck_follows_redirect_and_prints_4096() {
    use std::io::{BufRead, BufReader, Read};
    let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ln.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for c in ln.incoming().take(2) {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut first = String::new();
            r.read_line(&mut first).unwrap();
            loop {
                let mut l = String::new();
                r.read_line(&mut l).unwrap();
                if l == "\r\n" || l.is_empty() {
                    break;
                }
            }
            s2.lock().unwrap().push(first.trim_end().to_string());
            if first.starts_with("GET /healthz ") {
                let _ = c.write_all(b"HTTP/1.1 302 Found\r\nLocation: /deep/ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            } else {
                let body = "h".repeat(5000);
                let _ = write!(
                    c,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
            let mut sink = Vec::new();
            let _ = c.shutdown(std::net::Shutdown::Write);
            let _ = r.read_to_end(&mut sink);
        }
    });
    let out = Command::new(BIN)
        .arg("healthcheck")
        .env_clear()
        .env("MCP_GATE_LISTEN", format!(":{port}"))
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, "h".repeat(4096).into_bytes());
    assert_eq!(
        *seen.lock().unwrap(),
        ["GET /healthz HTTP/1.1", "GET /deep/ok HTTP/1.1"]
    );
    // Nothing listening: 1.
    let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = ln.local_addr().unwrap().port();
    drop(ln);
    let st = Command::new(BIN)
        .arg("healthcheck")
        .env_clear()
        .env("MCP_GATE_LISTEN", format!("127.0.0.1:{dead}"))
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(1));
}

/// Task 19 `worker_threads_capped` (M14): min(CPUs, 8) workers, 16
/// blocking threads, the named stack size.
#[test]
fn worker_threads_capped() {
    let n = cli::worker_threads();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    assert_eq!(n, cpus.clamp(1, cli::MAX_WORKERS));
    assert!(n <= 8);
    assert_eq!(cli::MAX_WORKERS, 8);
    assert_eq!(cli::MAX_BLOCKING, 16);
    assert_eq!(cli::THREAD_STACK_SIZE, 8 << 20);
    let rt = cli::runtime().unwrap();
    assert_eq!(rt.metrics().num_workers(), n);
}

/// SIGTERM / SIGINT: the server stops accepting, the in-flight requests
/// get up to 10 s, then the gate closes (its log written).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_drains() {
    let _g = LOG_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let s = Setup::new("main-shutdown");
    let state = server::start(s.config(&[]), hooks()).await.unwrap();
    let addr = state.main.as_ref().unwrap().local_addr().unwrap();
    let (gate, srv) = server::serve(state).unwrap();
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    c.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).await.unwrap();
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(server::SHUTDOWN_GRACE, Duration::from_secs(10));
    let t = std::time::Instant::now();
    let accept_loop = srv.abort_handle();
    server::shutdown(&gate, srv).await;
    assert!(t.elapsed() < Duration::from_secs(5), "an idle gate waited");
    // The accept loop has ended, so the gate dropped its listener.
    let until = tokio::time::Instant::now() + Duration::from_secs(2);
    while !accept_loop.is_finished() {
        assert!(
            tokio::time::Instant::now() < until,
            "the accept loop still runs"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Nothing answers on the port any more, and it is refused soon. Not
    // "refused at once": on macOS socket2 sets FD_CLOEXEC after socket()
    // (no SOCK_CLOEXEC there), so a child a parallel test spawns in that
    // window (Setup's keygen, `serve`: posix_spawn) inherits the listener
    // and holds it until it exits. The kernel completes a handshake there
    // that nobody accepts, then resets it. Seen as "still accepting" in
    // ~1% of parallel runs of this binary, never alone or serial; an
    // experiment binding through server::bind while spawning 200 sleeps
    // left 5 of them holding a LISTEN socket (Task 22 report).
    let until = tokio::time::Instant::now() + Duration::from_secs(10);
    while let Ok(mut c2) = tokio::net::TcpStream::connect(addr).await {
        let _ = c2
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await;
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c2.read_to_end(&mut got)).await;
        assert!(
            got.is_empty(),
            "still serving: {:?}",
            String::from_utf8_lossy(&got)
        );
        assert!(tokio::time::Instant::now() < until, "still accepting");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Task 22 round 5 `nofile_raised_like_go` (the forwarder's
/// startup.rs precedent): Go's syscall init raises the soft
/// RLIMIT_NOFILE to the hard limit minus one (rlimit.go:30-47); the
/// binary started under a soft 1024 runs at Go's limit, its hard limit
/// unchanged. Go's init runs before every subcommand, as `nofile::raise`
/// does first in `main`, so the binary runs `healthcheck` against a
/// listener that accepts and never answers: the process is past `main`'s
/// start once it connects, and stays up (3 s timeout) while its
/// /proc/<pid>/limits is read. (`serve` would need the access log's
/// group 10001, which a CI runner doesn't have; the binary has no
/// override.) The hard limit is this host's, so the expectation is
/// computed from it (none left above 1024: skipped). Linux only (the
/// image; /proc).
#[cfg(target_os = "linux")]
#[test]
fn nofile_raised_like_go() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    fn nofile_of(pid: &str) -> (u64, u64) {
        let text = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
        let line = text
            .lines()
            .find(|l| l.starts_with("Max open files"))
            .expect("Max open files line");
        let v: Vec<u64> = line
            .trim_start_matches("Max open files")
            .split_whitespace()
            .take(2)
            .map(|x| {
                if x == "unlimited" {
                    u64::MAX
                } else {
                    x.parse().unwrap()
                }
            })
            .collect();
        (v[0], v[1])
    }
    const SOFT: u64 = 1024;
    let (_, hard) = nofile_of("self");
    let want = mcp_gate::nofile::raised((SOFT, hard));
    if want.is_none() {
        println!("nofile_raised_like_go: skipped, hard RLIMIT_NOFILE {hard}");
        return;
    }
    // Accepts the healthcheck's connection and holds it unanswered until
    // the limits are read.
    let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ln.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        if let Ok((c, _)) = ln.accept() {
            let _ = tx.send(());
            let _ = done_rx.recv_timeout(Duration::from_secs(30));
            drop(c);
        }
    });
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("ulimit -S -n {SOFT} && exec \"$0\" healthcheck"))
        .arg(BIN)
        .env_clear()
        .env("MCP_GATE_LISTEN", format!(":{port}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let reader = std::thread::spawn(move || {
        let mut seen = String::new();
        let mut line = String::new();
        while stderr.read_line(&mut line).unwrap_or(0) > 0 {
            seen.push_str(&line);
            line.clear();
        }
        seen
    });
    let up = rx.recv_timeout(Duration::from_secs(20)).is_ok();
    let got = up.then(|| nofile_of(&child.id().to_string()));
    let _ = done_tx.send(());
    let _ = child.kill();
    let _ = child.wait();
    let log = reader.join().unwrap();
    // The binary's process never connected: unblock the holder's accept.
    if !up {
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    }
    holder.join().unwrap();
    assert!(up, "the healthcheck didn't connect within 20 s: {log}");
    let got = got.unwrap();
    assert_eq!(
        Some(got),
        want,
        "RLIMIT_NOFILE (soft, hard) of mcp-gate healthcheck"
    );
    println!("nofile_raised_like_go: started at soft {SOFT}, hard {hard}: now {got:?}");
}

/// The binary's usage and the env reader `run` takes.
#[test]
fn run_usage_exit_2() {
    let env = |_: &str| None;
    let argv = |a: &[&str]| a.iter().map(OsString::from).collect::<Vec<_>>();
    assert_eq!(cli::run(&argv(&["mcp-gate", "nope"]), &env), 2);
    // R3 before anything else: serve with a non-UTF-8 value.
    let bad = |k: &str| (k == "MCP_GATE_DATA").then(|| OsString::from_vec(b"\xff".to_vec()));
    assert_eq!(cli::run(&argv(&["mcp-gate", "serve"]), &bad), 1);
}
