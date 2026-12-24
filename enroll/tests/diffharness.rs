#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

//! diffharness_test.go's port: the `test-hooks` file clock (ruling E3 /
//! E3a) reaches every clock `start_state` wires and the Keycloak token
//! cache, re-read on every call; a missing or malformed file is fatal.
//! Also the seeded random stream the harness's Rust run and the replay
//! share (`enroll::rng`, test-hooks only).

mod support;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enroll::config;
use enroll::keycloak::Keycloak;
use enroll::server;
use enroll::vault_auth::test_hooks::set_clock_file;

fn serial() -> MutexGuard<'static, ()> {
    static M: Mutex<()> = Mutex::new(());
    M.lock().unwrap_or_else(|e| e.into_inner())
}

fn at(secs: i64, nanos: u32) -> SystemTime {
    if secs >= 0 {
        UNIX_EPOCH + Duration::from_secs(secs as u64) + Duration::from_nanos(u64::from(nanos))
    } else {
        UNIX_EPOCH - Duration::from_secs(secs.unsigned_abs())
            + Duration::from_nanos(u64::from(nanos))
    }
}

/// A Keycloak that answers the token endpoint (expires_in 300), the user
/// search, the user and the update; counts the token requests.
fn token_server() -> (String, Arc<AtomicUsize>) {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", ln.local_addr().unwrap());
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = n.clone();
    std::thread::spawn(move || {
        for c in ln.incoming() {
            let Ok(mut c) = c else { return };
            let n = n2.clone();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        match c.read(&mut chunk) {
                            Ok(0) | Err(_) => return,
                            Ok(k) => {
                                buf.extend_from_slice(&chunk[..k]);
                                continue;
                            }
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    let cl: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .map(|v| v.trim().parse().unwrap_or(0))
                        .unwrap_or(0);
                    while buf.len() < end + 4 + cl {
                        match c.read(&mut chunk) {
                            Ok(0) | Err(_) => return,
                            Ok(k) => buf.extend_from_slice(&chunk[..k]),
                        }
                    }
                    let first = head.lines().next().unwrap_or_default().to_string();
                    buf.drain(..end + 4 + cl);
                    let (status, body) = if first.starts_with("post /realms/") {
                        n.fetch_add(1, Ordering::SeqCst);
                        (
                            "200 OK",
                            r#"{"access_token":"tok","expires_in":300}"#.to_string(),
                        )
                    } else if first.starts_with("get /admin/realms/portcullis/users?") {
                        ("200 OK", r#"[{"id":"u1","username":"bob"}]"#.to_string())
                    } else if first.starts_with("get /admin/realms/portcullis/users/u1") {
                        (
                            "200 OK",
                            r#"{"id":"u1","username":"bob","requiredActions":["webauthn-register-passwordless"]}"#
                                .to_string(),
                        )
                    } else {
                        ("404 Not Found", String::new())
                    };
                    let r = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if c.write_all(r.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    (url, n)
}

/// TestDiffharnessClock: with the clock file named, every clock
/// `start_state` wires (the invite service, the certificate operations,
/// Vault's token cache, Keycloak's) follows the file, re-read on every
/// call; the Keycloak token cache keeps a token of expires_in 300 until
/// 15 s before it ends by the file clock.
#[test]
fn diffharness_clock() {
    let _g = serial();
    let dir = support::world::scratch("diffclock");
    let clk = dir.join("clock");
    std::fs::write(&clk, "2031-03-04T05:06:07.123456789Z\n").unwrap();
    set_clock_file(Some(clk.clone()));
    let env = support::world::test_env(&dir, "http://127.0.0.1:9", "127.0.0.1:9");
    let get = |k: &str| env.get(k).cloned();
    let (cfg, _) = config::load(&get, &config::read_file).unwrap();
    let state = server::start_state(cfg).unwrap();
    for (ts, want) in [
        (
            "2031-03-04T05:06:07.123456789Z",
            at(1_930_367_167, 123_456_789),
        ),
        (
            "2019-11-12T13:14:15.5+02:00",
            at(1_573_557_255, 500_000_000),
        ),
    ] {
        std::fs::write(&clk, format!("{ts}\n")).unwrap();
        for (name, got) in state.clock_readings() {
            assert_eq!(got, want, "{name} at {ts}");
        }
    }

    let (url, tokens) = token_server();
    let secret = dir.join("kc-secret");
    std::fs::write(&secret, "0123456789abcdef0123456789abcdef-kc\n").unwrap();
    let k =
        Keycloak::with_system_clock(url.as_bytes(), b"portcullis", b"portcullis-enroll", secret);
    let rt = support::world::runtime();
    for (ts, want) in [
        ("2031-03-04T05:00:00Z", 1), // fetched, kept until + 285 s
        ("2031-03-04T05:04:44Z", 1), // 284 s later: cached
        ("2031-03-04T05:04:45Z", 2), // 285 s: expired by the file clock
        ("2031-03-04T05:00:00Z", 2), // the file moved back: cached
    ] {
        std::fs::write(&clk, format!("{ts}\n")).unwrap();
        rt.block_on(k.require_passkey(b"bob")).unwrap();
        assert_eq!(
            tokens.load(Ordering::SeqCst),
            want,
            "token requests at {ts}"
        );
    }
    set_clock_file(None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The child of `diffharness_clock_fatal`: reads the clock named by the
/// environment (it must not return).
#[test]
fn diffharness_clock_fatal_child() {
    if std::env::var_os("ENROLL_DIFF_CLOCK_CHILD").is_none() {
        return;
    }
    let c = enroll::vault_auth::system_clock();
    let _ = c();
    std::process::exit(0);
}

/// TestDiffharnessClockFatal: a missing or malformed clock file ends the
/// process (Go's log.Fatalf text, exit 1), never a fall-back to the real
/// clock.
#[test]
fn diffharness_clock_fatal() {
    let _g = serial();
    let dir = support::world::scratch("diffclockfatal");
    let bad = dir.join("bad");
    std::fs::write(&bad, "yesterday\n").unwrap();
    let missing = dir.join("missing");
    for (name, path, want) in [
        (
            "missing",
            &missing,
            format!(
                "diffharness: clock file: open {}: no such file or directory",
                missing.display()
            ),
        ),
        (
            "malformed",
            &bad,
            format!(
                "diffharness: clock file {}: parsing time \"yesterday\" as \"2006-01-02T15:04:05.999999999Z07:00\": cannot parse \"yesterday\" as \"2006\"",
                bad.display()
            ),
        ),
    ] {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "diffharness_clock_fatal_child", "--nocapture", "--test-threads=1"])
            .env("ENROLL_DIFF_CLOCK_CHILD", "1")
            .env("ENROLL_DIFF_CLOCK_FILE", path)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{name}: {err}");
        assert!(err.contains(&want), "{name}: {err:?} lacks {want:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Without the harness mode (feature `diffharness` off: the crate's own
/// tests), test-hooks with no clock file named keeps the real clock.
#[cfg(not(feature = "diffharness"))]
#[test]
fn diffharness_off_keeps_real_clock() {
    let _g = serial();
    set_clock_file(None);
    assert!(std::env::var_os("ENROLL_DIFF_CLOCK_FILE").is_none());
    let c = enroll::vault_auth::system_clock();
    let d = c()
        .duration_since(SystemTime::now())
        .unwrap_or_else(|e| e.duration());
    assert!(d < Duration::from_secs(5));
}

/// The harness mode (feature `diffharness`, what run.py, CI and
/// diff_fixed.rs build with) refuses to run without a clock file, as Go's
/// `-tags diffharness` init does: `diffharness: ENROLL_DIFF_CLOCK_FILE must
/// be set`, exit 1, for every subcommand and an empty value alike; and a
/// clock made in-process with nothing named is the same fatal.
#[cfg(feature = "diffharness")]
#[test]
fn diffharness_mode_requires_clock_file() {
    let stamped = |err: &str| {
        let b = err.as_bytes();
        b.len() > 20
            && b[..19].iter().enumerate().all(|(i, c)| match i {
                4 | 7 => *c == b'/',
                10 => *c == b' ',
                13 | 16 => *c == b':',
                _ => c.is_ascii_digit(),
            })
            && &err[19..] == " diffharness: ENROLL_DIFF_CLOCK_FILE must be set\n"
    };
    for (args, val) in [
        (&[][..], None),
        (&[][..], Some("")),
        (&["healthcheck"][..], None),
        (&["invite", "list"][..], None),
    ] {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_enroll"));
        c.args(args).env_remove("ENROLL_DIFF_CLOCK_FILE");
        if let Some(v) = val {
            c.env("ENROLL_DIFF_CLOCK_FILE", v);
        }
        // A binary that starts serving instead must fail the test, not hang it.
        let mut child = c
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() > end {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{args:?} {val:?}: still running without a clock file");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?} {val:?}: {err}");
        assert!(stamped(&err), "{args:?} {val:?}: {err:?}");
        assert!(out.stdout.is_empty());
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "diffharness_clock_fatal_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("ENROLL_DIFF_CLOCK_CHILD", "1")
        .env_remove("ENROLL_DIFF_CLOCK_FILE")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("diffharness: ENROLL_DIFF_CLOCK_FILE must be set\n"),
        "{err:?}"
    );
}

/// The seeded stream: the same seed draws the same bytes (the invite key,
/// tokens, browser passwords and `.p12` salts all come from it); another
/// seed or none draws others.
#[test]
fn diffharness_rng_seed() {
    let _g = serial();
    let draw = || {
        let mut b = [0u8; 100];
        enroll::rng::fill(&mut b).unwrap();
        b
    };
    enroll::rng::test_hooks::seed(Some(b"seed-1"));
    let a = (draw(), draw());
    enroll::rng::test_hooks::seed(Some(b"seed-1"));
    let b = (draw(), draw());
    assert_eq!(a, b);
    assert_ne!(a.0, a.1);
    enroll::rng::test_hooks::seed(Some(b"seed-2"));
    assert_ne!(draw(), a.0);
    enroll::rng::test_hooks::seed(None);
    assert_ne!(draw(), draw());
}
