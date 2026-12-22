//! Start-up as Go's `run()` (forwarder/main.go): the two usage texts, the
//! listen errors and the start log line, pinned by the Go oracle's
//! `tests/vectors/startup.json` (forwarder/oracle_test.go `generateStartup`).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::process::{Command, Stdio};

const EDGE_TEXT: &str = "forwarder: PORTCULLIS_VPN_EDGE must be the wg edge's <ipv4>:<port> (the Hub sets it on a wired provider)\n";

/// Go `TestRefusesWithoutEdge` (main_test.go): the seven edge values
/// exit 2 naming PORTCULLIS_VPN_EDGE; a good edge with FORWARDER_LISTEN
/// `nonsense` exits 2. No socket is opened, so this runs on every host.
#[test]
fn refuses_without_edge() {
    for v in [
        "",
        "edge",
        "edge:9001",
        "172.31.254.3",
        "172.31.254.3:0",
        "[fd00::3]:9001",
        "172.31.254.3:70000",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_forwarder"))
            .env_clear()
            .env("PORTCULLIS_VPN_EDGE", v)
            .stdin(Stdio::null())
            .output()
            .expect("run forwarder");
        assert_eq!(out.status.code(), Some(2), "PORTCULLIS_VPN_EDGE={v:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("PORTCULLIS_VPN_EDGE"), "message {stderr:?}");
        assert_eq!(stderr, EDGE_TEXT, "PORTCULLIS_VPN_EDGE={v:?}");
    }
    let out = Command::new(env!("CARGO_BIN_EXE_forwarder"))
        .env_clear()
        .env("PORTCULLIS_VPN_EDGE", "172.31.254.3:9001")
        .env("FORWARDER_LISTEN", "nonsense")
        .stdin(Stdio::null())
        .output()
        .expect("run forwarder");
    assert_eq!(out.status.code(), Some(2), "bad FORWARDER_LISTEN");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "forwarder: FORWARDER_LISTEN must be [<host>]:<port>\n"
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    use std::os::unix::fs::MetadataExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use forwarder::config::{self, Startup, LISTEN_USAGE};
    use forwarder::listen;
    use serde_json::Value;

    const INUSE: &str = "${INUSE}";

    fn vectors() -> Vec<Value> {
        let text = std::fs::read_to_string("tests/vectors/startup.json").expect("read vectors");
        serde_json::from_str(&text).expect("parse vectors")
    }

    fn env_of(v: &Value, inuse: &str) -> BTreeMap<String, String> {
        v["env"]
            .as_object()
            .expect("env")
            .iter()
            .map(|(k, x)| {
                (
                    k.clone(),
                    x.as_str().expect("env value").replace(INUSE, inuse),
                )
            })
            .collect()
    }

    /// FORWARDER_ORACLE_REQUIRE=1 (CI): a skip is a failure.
    fn required() -> bool {
        std::env::var("FORWARDER_ORACLE_REQUIRE").as_deref() == Ok("1")
    }

    /// True when the vector's EACCES can't happen here (root, or the
    /// sysctl lets everyone bind `port`), so it is skipped; under
    /// FORWARDER_ORACLE_REQUIRE=1 that fails instead.
    fn skip_eacces(port: u64) -> bool {
        let skip = can_bind(port);
        assert!(
            !(skip && required()),
            "FORWARDER_ORACLE_REQUIRE=1: this user can bind port {port}, so the EACCES vectors can't be checked (run as non-root with net.ipv4.ip_unprivileged_port_start > 443)"
        );
        skip
    }

    /// True when this process could bind `port` (root, or the sysctl
    /// lets everyone).
    fn can_bind(port: u64) -> bool {
        let euid = std::fs::metadata("/proc/self").expect("/proc/self").uid();
        let start: u64 = std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(1024);
        euid == 0 || start <= port
    }

    /// What the vector says Rust does: Err(exit, stderr) or Ok(log line).
    fn want(v: &Value, inuse: &str) -> Result<String, (i32, String)> {
        if v["started"].as_bool() == Some(true) {
            return Ok(v["log"].as_str().expect("log").to_string());
        }
        let exit = i32::try_from(v["exit"].as_i64().expect("exit")).expect("exit fits");
        let stderr = v["stderr"].as_str().expect("stderr").replace(INUSE, inuse);
        Err((exit, stderr))
    }

    fn wait_timeout(child: &mut Child, limit: Duration) -> Option<i32> {
        let deadline = std::time::Instant::now()
            .checked_add(limit)
            .expect("deadline fits");
        loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                return status.code();
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn stamp_ok(prefix: &str) -> bool {
        let b = prefix.as_bytes();
        b.len() == 20
            && b.iter().enumerate().all(|(i, c)| match i {
                4 | 7 => *c == b'/',
                10 | 19 => *c == b' ',
                13 | 16 => *c == b':',
                _ => c.is_ascii_digit(),
            })
    }

    /// Runs the binary with exactly `env`; returns what it did.
    fn run_binary(
        env: &BTreeMap<String, String>,
        signal: rustix::process::Signal,
    ) -> Result<String, (i32, String)> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_forwarder"))
            .env_clear()
            .envs(env)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn forwarder");
        let mut stderr = BufReader::new(child.stderr.take().expect("stderr"));
        let (tx, rx) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut first = String::new();
            let _ = stderr.read_line(&mut first);
            let _ = tx.send(first.clone());
            let mut rest = String::new();
            let _ = stderr.read_to_string(&mut rest);
            (first, rest)
        });
        let first = rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("env {env:?}: no stderr line within 10 s"));
        // A refusal's text starts "forwarder:", the start line with its
        // log stamp's digits.
        if !first.starts_with(|c: char| c.is_ascii_digit()) {
            let code = wait_timeout(&mut child, Duration::from_secs(10))
                .unwrap_or_else(|| panic!("env {env:?}: printed {first:?} and kept running"));
            let (first, rest) = reader.join().expect("reader");
            return Err((code, first + &rest));
        }
        let pid =
            rustix::process::Pid::from_raw(i32::try_from(child.id()).expect("pid")).expect("pid");
        rustix::process::kill_process(pid, signal).expect("kill");
        let code = wait_timeout(&mut child, Duration::from_secs(10))
            .unwrap_or_else(|| panic!("env {env:?}: still serving 10 s after {signal:?}"));
        let (first, rest) = reader.join().expect("reader");
        assert_eq!(code, 0, "env {env:?}: exit after {signal:?}");
        assert_eq!(rest, "", "env {env:?}: stderr after the start line");
        let (prefix, line) = first.split_at(20.min(first.len()));
        assert!(
            stamp_ok(prefix),
            "env {env:?}: start line {first:?} has no log stamp"
        );
        Ok(line.to_string())
    }

    /// Every vector, through the binary with exactly that env: exit code
    /// and stderr byte for byte, or the start line after its 20-byte stamp
    /// and exit 0 on the vector's signal (SIGTERM unless it says SIGINT).
    #[test]
    fn startup_vectors() {
        let inuse = TcpListener::bind("127.0.0.1:0").expect("in-use port");
        let inuse_port = inuse.local_addr().expect("addr").port().to_string();
        let (mut checked, mut skipped, mut inprocess) = (0usize, 0usize, 0usize);
        let mut failures = Vec::new();
        for (i, v) in vectors().iter().enumerate() {
            if let Some(rule) = v["recorded"].as_str() {
                assert!(["F2", "F3", "D13"].contains(&rule), "#{i}: rule {rule}");
                assert!(v["go"].is_object(), "#{i}: recorded without Go's outcome");
                assert_eq!(v["exit"], 2, "#{i}: a recorded case must be a refusal");
                assert_eq!(
                    v["stderr"].as_str(),
                    Some(format!("{LISTEN_USAGE}\n").as_str())
                );
            }
            if let Some(port) = v["privileged_port"].as_u64() {
                if skip_eacces(port) {
                    skipped += 1;
                    continue;
                }
            }
            let env = env_of(v, &inuse_port);
            let expected = want(v, &inuse_port);
            let got = if env.values().any(|x| x.contains('\0')) {
                // No process environment can carry a NUL: from_env alone.
                inprocess += 1;
                match config::from_env(&|k| env.get(k).cloned()) {
                    Ok(_) => Ok("<from_env accepted>".to_string()),
                    Err(e) => Err((e.exit_code(), format!("{}\n", e.text()))),
                }
            } else {
                let signal = if v["signal"].as_str() == Some("SIGINT") {
                    rustix::process::Signal::INT
                } else {
                    rustix::process::Signal::TERM
                };
                run_binary(&env, signal)
            };
            checked += 1;
            if got != expected {
                failures.push(format!("#{i} env {env:?}: want {expected:?}, got {got:?}"));
            }
        }
        drop(inuse);
        if skipped > 0 {
            println!(
                "startup_vectors: {skipped} EACCES vectors skipped: this user can bind those ports"
            );
        }
        println!("startup_vectors: {checked} checked ({inprocess} in-process: a NUL in the env)");
        assert!(
            failures.is_empty(),
            "{} of {checked} startup vectors differ:\n{}",
            failures.len(),
            failures
                .iter()
                .take(20)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// Review Focus 4: FORWARDER_LISTEN values in-process through
    /// from_env + bind, Go's outcome or the recorded F2 / F3 / D13 refusal.
    /// The started ones come back as a listener on the address Go uses.
    #[test]
    fn listen_vectors() {
        const FOCUS: [&str; 6] = [
            ":0443",
            ":",
            "[::]:443",
            "0.0.0.0:443",
            "127.000.0.1:443",
            "[fe80::1%lo]:443",
        ];
        let inuse = TcpListener::bind("127.0.0.1:0").expect("in-use port");
        let inuse_port = inuse.local_addr().expect("addr").port().to_string();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let mut seen = Vec::new();
        let mut failures = Vec::new();
        for v in vectors() {
            let env = env_of(&v, &inuse_port);
            if env.get("PORTCULLIS_VPN_EDGE").map(String::as_str) != Some("172.31.254.3:9001") {
                continue;
            }
            // Counted before any skip: a case present in the file is seen
            // whether or not this host can check it.
            let listen = env.get("FORWARDER_LISTEN").cloned();
            seen.push(listen.clone().unwrap_or_default());
            if let Some(port) = v["privileged_port"].as_u64() {
                if skip_eacces(port) {
                    continue;
                }
            }
            let expected = want(&v, &inuse_port).map(|_| ());
            let got = rt.block_on(async {
                let cfg = config::from_env(&|k| env.get(k).cloned())?;
                listen::bind(&cfg.listen, &cfg.listen_raw).map(drop)
            });
            let got = got.map_err(|e: Startup| (e.exit_code(), format!("{}\n", e.text())));
            if got != expected {
                failures.push(format!("{listen:?}: want {expected:?}, got {got:?}"));
            }
        }
        for f in FOCUS {
            assert!(
                seen.iter().any(|s| s == f),
                "Review Focus 4 case {f:?} missing"
            );
        }
        assert!(
            failures.is_empty(),
            "listen vectors differ:\n{}",
            failures.join("\n")
        );
    }

    /// The listen socket as Go's (F1 as amended), the values Go 1.27.4's
    /// own listeners read on linux: a wildcard is one dual-stack AF_INET6
    /// socket with IPV6_V6ONLY=0 when IPv4-mapped addresses work, an IPv6
    /// literal AF_INET6, an IPv4 literal AF_INET; SO_REUSEADDR on; MPTCP
    /// when the kernel has it, else TCP.
    #[test]
    fn listen_socket_like_go() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let mptcp = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::from(262)),
        )
        .is_ok();
        for (raw, v6, v6only) in [
            (":0", true, Some(false)),
            ("0.0.0.0:0", true, Some(false)),
            ("[::]:0", true, Some(false)),
            // Go sets 0 here too. On a plain TCP socket Linux's bind of a
            // specific IPv6 address sets it (net/ipv6/af_inet6.c
            // `__inet6_bind`): Go's own TCP listener on [::1]:0 reads 1.
            // An MPTCP socket binds its first subflow (net/mptcp/protocol.c
            // `mptcp_bind` → the subflow's `inet6_bind`), and IPV6_V6ONLY
            // reads the parent's own flag (net/mptcp/sockopt.c
            // `mptcp_getsockopt_v6`), which stays at the 0 Go set.
            ("[::1]:0", true, Some(!mptcp)),
            ("127.0.0.1:0", false, None),
            ("[::ffff:127.0.0.1]:0", false, None),
        ] {
            rt.block_on(async {
                let cfg = config::from_env(&|k| match k {
                    "PORTCULLIS_VPN_EDGE" => Some("172.31.254.3:9001".to_string()),
                    "FORWARDER_LISTEN" => Some(raw.to_string()),
                    _ => None,
                })
                .expect("config");
                let ln = listen::bind(&cfg.listen, &cfg.listen_raw).expect("bind");
                let sock = socket2::SockRef::from(&ln);
                let addr = ln.local_addr().expect("local addr");
                assert_eq!(addr.is_ipv6(), v6, "{raw}: family of {addr}");
                if let Some(want) = v6only {
                    assert_eq!(sock.only_v6().expect("v6only"), want, "{raw}: IPV6_V6ONLY");
                }
                assert!(
                    sock.reuse_address().expect("reuseaddr"),
                    "{raw}: SO_REUSEADDR"
                );
                let proto = sock.protocol().expect("protocol");
                let want = if mptcp {
                    socket2::Protocol::from(262)
                } else {
                    socket2::Protocol::TCP
                };
                assert_eq!(proto, Some(want), "{raw}: protocol");
                println!("{raw}: {addr} protocol {proto:?} (MPTCP available: {mptcp})");
            });
        }
    }
}
