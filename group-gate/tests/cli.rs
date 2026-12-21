#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::Mutex;

/// healthcheck tests share the fixed port 127.0.0.1:8080.
static PORT_8080: Mutex<()> = Mutex::new(());

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_group-gate"))
        .args(args)
        .output()
        .expect("failed to execute group-gate")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn cli_unknown_subcommand_exits_2() {
    for args in [
        &["frob"][..],
        &["healthcheck", "x"],
        &["policy-version", "x"],
        &["policy-check"],
        &["policy-check", "a", "b"],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&o.stderr),
            "usage: group-gate [healthcheck|policy-version|policy-check <file>]\n",
            "{args:?}"
        );
        assert!(o.stdout.is_empty());
    }
}

#[test]
fn cli_policy_version_prints_7() {
    let o = run(&["policy-version"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), "7\n");
}

/// A fresh, unique directory under the system temp dir (left for the OS).
fn temp_dir() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("gg-cli-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn check_doc(content: &[u8]) -> Output {
    let path = temp_dir().join("policy.json");
    std::fs::write(&path, content).unwrap();
    run(&["policy-check", path.to_str().unwrap()])
}

#[test]
fn cli_policy_check_int() {
    let o = check_doc(br#"{"version": 7, "rules": {}}"#);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), "7\n");
}

#[test]
fn cli_policy_check_string() {
    let o = check_doc(br#"{"version": "seven"}"#);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), "seven\n");
}

#[test]
fn cli_policy_check_missing_key() {
    let o = check_doc(br#"{"rules": {}}"#);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), "None\n");
}

#[test]
fn cli_policy_check_missing_file() {
    let path = temp_dir().join("absent.json");
    let o = run(&["policy-check", path.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), "missing\n");
}

#[test]
fn cli_policy_check_garbage() {
    for doc in [&b"{not json"[..], b"[1, 2]", b"\"str\"", b"\xff\xfe"] {
        let o = check_doc(doc);
        assert_eq!(o.status.code(), Some(0));
        assert_eq!(stdout(&o), "unreadable\n", "{doc:?}");
    }
}

#[test]
fn cli_healthcheck_ok() {
    let _g = PORT_8080.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(listener) = TcpListener::bind("127.0.0.1:8080") else {
        eprintln!("SKIP cli_healthcheck_ok: 127.0.0.1:8080 is in use");
        return;
    };
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let n = s.read(&mut buf).unwrap();
        assert!(buf.get(..n).unwrap().starts_with(b"GET /healthz "));
        s.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nok\n")
            .unwrap();
    });
    let o = run(&["healthcheck"]);
    server.join().unwrap();
    assert_eq!(o.status.code(), Some(0));
}

#[test]
fn cli_healthcheck_down() {
    let _g = PORT_8080.lock().unwrap_or_else(|e| e.into_inner());
    // Nothing listening: refused at once.
    if TcpListener::bind("127.0.0.1:8080").is_err() {
        eprintln!("SKIP cli_healthcheck_down (refused): 127.0.0.1:8080 is in use");
    } else {
        let o = run(&["healthcheck"]);
        assert_eq!(o.status.code(), Some(1));
    }
    // Listening but answering 503: unhealthy.
    let Ok(listener) = TcpListener::bind("127.0.0.1:8080") else {
        eprintln!("SKIP cli_healthcheck_down (503): 127.0.0.1:8080 is in use");
        return;
    };
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf).unwrap();
        s.write_all(b"HTTP/1.0 503 Service Unavailable\r\n\r\n")
            .unwrap();
    });
    let o = run(&["healthcheck"]);
    server.join().unwrap();
    assert_eq!(o.status.code(), Some(1));
}
