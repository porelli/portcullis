//! main.go `serve` / `build` and the supervisors (Task 18): serve_test.go's
//! TestServeEndToEnd, the status.json sequence of Go's real serve
//! (tests/vectors/serve_status.json, wg/serve_oracle_test.go) and D24's
//! panics.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wg::tunnel;

#[path = "support/serve.rs"]
mod support;
use support::*;
#[path = "support/vectors.rs"]
mod vector_files;

// ------------------------------------------------------------ TestServeEndToEnd

/// serve_test.go TestServeEndToEnd: a built-in device's TCP 443 through
/// the people stack reaches "Traefik" with a PROXY v2 header naming the
/// device; port 80 redirects; status.json shows the handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_end_to_end() {
    log();
    let dir = TempDir::new();
    let tr = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tr_addr = tr.local_addr().unwrap();
    let (got_tx, mut got_rx) = tokio::sync::mpsc::channel::<String>(4);
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = tr.accept().await else {
                return;
            };
            let got = got_tx.clone();
            tokio::spawn(async move {
                // PROXY v2: 12-byte signature, ver/cmd, family, length.
                let mut h = [0u8; 16];
                if c.read_exact(&mut h).await.is_err() || h[..12] != *b"\r\n\r\n\0\r\nQUIT\n" {
                    let _ = got.send("no header".to_string()).await;
                    return;
                }
                let n = u16::from_be_bytes([h[14], h[15]]) as usize;
                let mut a = vec![0u8; n];
                c.read_exact(&mut a).await.unwrap();
                let src = Ipv4Addr::new(a[0], a[1], a[2], a[3]);
                let _ = got.send(src.to_string()).await;
                let _ = c.write_all(b"ok\n").await;
            });
        }
    });

    let (srv_key, cli_key) = (new_key(), new_key());
    std::fs::write(
        dir.path("people.key"),
        format!("{}\n", tunnel::key_string(&srv_key)),
    )
    .unwrap();
    std::fs::write(
        dir.path("vpn.json"),
        e2e_doc(&pub_of(&srv_key), &pub_of(&cli_key)),
    )
    .unwrap();
    let port = free_udp();
    let mut env = base_env(&dir);
    env.insert("WG_PEOPLE".into(), "on".into());
    env.insert("WG_PORT".into(), port.to_string());
    env.insert("WG_VPN_ADDR".into(), "127.0.0.3".into());
    env.insert("WG_EDGE_ADDR".into(), "127.0.0.1".into());
    env.insert("WG_TRAEFIK".into(), tr_addr.to_string());
    let run = start(&env, hooks(None, Duration::from_millis(500)), None);

    let cli = client(cli_key, &pub_of(&srv_key), port);
    let mut c = dial(&cli, 443).await;
    c.write_all(b"hello\n").await.unwrap();
    let mut line = vec![0u8; 3];
    tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut line))
        .await
        .unwrap()
        .unwrap();
    drop(c);
    let src = tokio::time::timeout(Duration::from_secs(5), got_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (src.as_str(), line.as_slice()),
        ("10.213.0.5", &b"ok\n"[..])
    );

    let (status, loc) = redirect(&cli, "app.example.org").await;
    assert!(status.starts_with("HTTP/1.1 308 "), "{status}");
    assert_eq!(loc, "https://app.example.org/x?y=1");

    let file = dir.path("status.json");
    wait_for("status shows the handshake", 15, || {
        status_doc(&file).is_some_and(|d| {
            d.edge.ok
                && d.people.as_ref().is_some_and(|p| {
                    p.role.ok && p.peers.len() == 1 && p.peers[0].last_handshake.is_some()
                })
        })
    })
    .await;
    cli.close().await;
    run.stop().await;
    // The UDP port is free once the serve ended.
    std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap();
}

/// The status writer's first build comes before the vpn.json watcher's
/// first document (Go's order, every edge start of the fixed export;
/// flaky-tests A 65): the first status.json has no document and
/// `/metrics` no `wg_provider_stale` family until the next build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_status_build_before_the_document() {
    log();
    for round in 0..40 {
        let dir = TempDir::new();
        let (srv_key, cli_key) = (new_key(), new_key());
        std::fs::write(
            dir.path("vpn.json"),
            e2e_doc(&pub_of(&srv_key), &pub_of(&cli_key)),
        )
        .unwrap();
        let mln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mp = mln.local_addr().unwrap().port();
        let run = start(
            &base_env(&dir),
            hooks(None, Duration::from_secs(3600)),
            Some(mln),
        );
        let file = dir.path("status.json");
        wait_for("the first status.json", 10, || status_doc(&file).is_some()).await;
        wait_for("the document", 10, || run.state.doc().is_some()).await;
        let scrape = http_get(mp, "/metrics").await;
        assert!(scrape.starts_with("HTTP/1.1 200 OK\r\n"), "{scrape}");
        assert!(
            !scrape.contains("wg_provider_stale"),
            "round {round}: the first build saw the document\n{scrape}"
        );
        assert!(
            !status_doc(&file).unwrap().edge.ok,
            "round {round}: the first status.json has the document"
        );
        run.stop().await;
    }
}

// ------------------------------------------------------------ the oracle's status.json

fn expand(s: &str, vars: &[(&str, String)]) -> String {
    let mut s = s.to_string();
    for (k, v) in vars {
        s = s.replace(k, v);
    }
    s
}

/// The oracle's normalisation (serve_oracle_test.go svNormalise).
fn normalise(s: &str, people: u16, link: u16) -> String {
    let mut s = s.to_string();
    for (port, name) in [(people, "$PEOPLE_PORT"), (link, "$LINK_PORT")] {
        s = s.replace(
            &format!("\"port\":{port},"),
            &format!("\"port\":\"{name}\","),
        );
        s = s.replace(&format!(":{port}:"), &format!(":{name}:"));
    }
    s.replace(
        "link: listening on the data address failed",
        "link: listening on the control address failed",
    )
}

async fn run_case(c: serde_json::Value, t0: SystemTime, people_key: String) -> Result<(), String> {
    let name = c["name"].as_str().unwrap().to_string();
    let dir = TempDir::new();
    let (pp, lp) = (free_udp(), free_udp());
    let key = wg::vpndoc::parse_key(&people_key).unwrap();
    let vars = [
        ("$DIR", dir.0.display().to_string()),
        ("$PEOPLE_PORT", pp.to_string()),
        ("$LINK_PORT", lp.to_string()),
        ("$PEOPLE_PUB", pub_of(&key)),
    ];
    let mut held: Vec<std::net::TcpListener> = c["block"]
        .as_array()
        .map(|b| {
            b.iter()
                .map(|p| {
                    std::net::TcpListener::bind(("127.0.0.1", p.as_u64().unwrap() as u16)).unwrap()
                })
                .collect()
        })
        .unwrap_or_default();
    let _hold = c["hold_people"]
        .as_bool()
        .unwrap_or(false)
        .then(|| std::net::UdpSocket::bind(("0.0.0.0", pp)).unwrap());
    let apply = |files: &serde_json::Value| {
        let Some(files) = files.as_object() else {
            return;
        };
        for (n, v) in files {
            let p = dir.path(n);
            let v = v.as_str().unwrap();
            if v.is_empty() {
                let _ = std::fs::remove_file(&p);
            } else {
                std::fs::write(&p, expand(v, &vars)).unwrap();
            }
        }
    };
    let steps = c["steps"].as_array().unwrap();
    apply(&steps[0]["files"]);
    let env: BTreeMap<String, String> = c["env"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), expand(v.as_str().unwrap(), &vars)))
        .collect();
    let run = start(&env, hooks(Some(t0), Duration::from_millis(200)), None);
    let file = dir.path("status.json");
    let mut res = Ok(());
    for (i, s) in steps.iter().enumerate() {
        if i > 0 {
            apply(&s["files"]);
            if s["unblock"].as_bool().unwrap_or(false) {
                held.clear();
            }
        }
        let want = s["status"].as_str().unwrap();
        // The errno texts are Linux's (gocompat::syscall): another host's
        // EADDRINUSE number names another error there.
        if name == "people_port_busy" && cfg!(not(target_os = "linux")) {
            continue;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut got = String::new();
        while tokio::time::Instant::now() < deadline {
            got = std::fs::read_to_string(&file)
                .map(|b| normalise(&b, pp, lp))
                .unwrap_or_default();
            if got == want {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if got != want {
            res = Err(format!("{name} step {i}:\n got  {got}\n want {want}"));
            break;
        }
    }
    run.stop().await;
    res
}

/// Go's serve, step by step (wg/serve_oracle_test.go): status.json after
/// every step equals Go's bytes (ports normalised).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn build_matches_go_status_json() {
    log();
    let v: serde_json::Value =
        serde_json::from_slice(&vector_files::bytes("serve_status")).unwrap();
    let t0 = at(v["t0"].as_str().unwrap());
    let key = v["people_key"].as_str().unwrap().to_string();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 19, "the corpus");
    let mut tasks = Vec::new();
    for c in cases {
        tasks.push(tokio::spawn(run_case(c.clone(), t0, key.clone())));
    }
    let mut errs = Vec::new();
    for t in tasks {
        if let Err(e) = t.await.unwrap() {
            errs.push(e);
        }
    }
    assert!(errs.is_empty(), "{}", errs.join("\n"));
}

// ------------------------------------------------------------ D24

/// D24 through the wiring: the status port gets the registry (Task 17's
/// carry): a handler panic answers 500 `internal error\n`, is logged once
/// per request and counted, and the run goes on serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_in_handler_500_and_counted() {
    log();
    let dir = TempDir::new();
    let sp = free_tcp();
    let mut env = base_env(&dir);
    env.insert(
        "WG_STATUS_FILE".into(),
        dir.path(wg::statusport::PANIC_FILE_NAME)
            .display()
            .to_string(),
    );
    // The status port is Kubernetes-only: the pod's one address.
    env.insert("WG_ADDR_MODE".into(), "pod".into());
    env.insert("WG_EDGE_ADDR".into(), "127.0.0.1".into());
    env.insert("WG_STATUS_LISTEN".into(), format!("127.0.0.1:{sp}"));
    let mln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mp = mln.local_addr().unwrap().port();
    let run = start(&env, hooks(None, Duration::from_millis(200)), Some(mln));
    let line = "wg: ERROR: request handler panicked (/v1/status)";
    let before = count_lines(&log_text(), line);
    let mut first = String::new();
    for _ in 0..100 {
        first = http_get(sp, "/v1/status").await;
        if !first.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        first.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
        "{first}"
    );
    assert!(first.ends_with("\r\n\r\ninternal error\n"), "{first}");
    let second = http_get(sp, "/v1/status").await;
    assert!(second.starts_with("HTTP/1.1 500 "), "{second}");
    let scrape = http_get(mp, "/metrics").await;
    assert!(scrape.starts_with("HTTP/1.1 200 OK\r\n"), "{scrape}");
    assert!(
        scrape.contains("wg_panics_total{task=\"statusport\"} 2\n"),
        "{scrape}"
    );
    assert_eq!(count_lines(&log_text(), line) - before, 2);
    assert!(!log_text().contains("statusport test hook"));
    // Still writing status.json.
    let file = dir.path(wg::statusport::PANIC_FILE_NAME);
    let m0 = std::fs::metadata(&file).unwrap().modified().unwrap();
    wait_for("another status write", 5, || {
        std::fs::metadata(&file).unwrap().modified().unwrap() != m0
    })
    .await;
    run.stop().await;
}

/// supervise::spawn: a task that panics is logged and counted once and
/// restarted; a normal return ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_in_task_restarts() {
    log();
    let m = Arc::new(wg::metrics::Metrics::new());
    let runs = Arc::new(AtomicU32::new(0));
    let r = runs.clone();
    let h = wg::supervise::spawn("vpn_watcher", Some(m.clone()), move || {
        let r = r.clone();
        async move {
            if r.fetch_add(1, Ordering::SeqCst) < 2 {
                panic!("task test hook");
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(10), h)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        runs.load(Ordering::SeqCst),
        3,
        "two restarts, then the normal return"
    );
    let reply =
        wg::goport::prom::handler(&*m.gatherer(None), &wg::gocompat::http::Header::new(), b"");
    let scrape = String::from_utf8(reply.answer.body.as_bytes().to_vec()).unwrap();
    assert!(
        scrape.contains("wg_panics_total{task=\"vpn_watcher\"} 2\n"),
        "{scrape}"
    );
    assert!(count_lines(&log_text(), "wg: ERROR: task panicked (vpn_watcher)") >= 2);
    assert!(!log_text().contains("task test hook"));
}

/// supervise::spawn (review fix round 1): a panic in `f` itself, while it
/// builds the future, is the task's panic too: counted and restarted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_in_spawn_closure_restarts() {
    log();
    let m = Arc::new(wg::metrics::Metrics::new());
    let runs = Arc::new(AtomicU32::new(0));
    let r = runs.clone();
    let h = wg::supervise::spawn("edge_recheck", Some(m.clone()), move || {
        if r.fetch_add(1, Ordering::SeqCst) < 2 {
            panic!("closure test hook");
        }
        async {}
    });
    tokio::time::timeout(Duration::from_secs(10), h)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(runs.load(Ordering::SeqCst), 3);
    let reply =
        wg::goport::prom::handler(&*m.gatherer(None), &wg::gocompat::http::Header::new(), b"");
    let scrape = String::from_utf8(reply.answer.body.as_bytes().to_vec()).unwrap();
    assert!(
        scrape.contains("wg_panics_total{task=\"edge_recheck\"} 2\n"),
        "{scrape}"
    );
    assert!(!log_text().contains("closure test hook"));
}

/// The tests that trip a people netstack (each logs the line another
/// counts): one at a time.
static PEOPLE_TRIPS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// D24 (Task 9's carry): a panic in the people netstack restarts the
/// people role (a new stack on the same key and port, the current
/// document applied), is logged and counted as `people_netstack`, and the
/// role serves again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netstack_panic_restarts_role() {
    log();
    let _one = PEOPLE_TRIPS.lock().await;
    let dir = TempDir::new();
    let (srv_key, cli_key) = (new_key(), new_key());
    std::fs::write(
        dir.path("people.key"),
        format!("{}\n", tunnel::key_string(&srv_key)),
    )
    .unwrap();
    std::fs::write(
        dir.path("vpn.json"),
        e2e_doc(&pub_of(&srv_key), &pub_of(&cli_key)),
    )
    .unwrap();
    let port = free_udp();
    let mut env = base_env(&dir);
    env.insert("WG_PEOPLE".into(), "on".into());
    env.insert("WG_PORT".into(), port.to_string());
    let mln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mp = mln.local_addr().unwrap().port();
    let run = start(&env, hooks(None, Duration::from_millis(200)), Some(mln));
    let file = dir.path("status.json");
    let people_ok = |f: &Path| {
        status_doc(f).is_some_and(|d| d.people.is_some_and(|p| p.role.ok && p.peers.len() == 1))
    };
    wait_for("people ok", 10, || people_ok(&file)).await;
    let cli = client(cli_key, &pub_of(&srv_key), port);
    let (st, _) = redirect(&cli, "app.example.org").await;
    assert!(st.starts_with("HTTP/1.1 308 "), "{st}");

    let old = run.state.people_stack().unwrap();
    let line = "wg: ERROR: task panicked (people_netstack)";
    let before = count_lines(&log_text(), line);
    old.panic_netstack_next();
    wait_for("a new people stack", 10, || {
        run.state
            .people_stack()
            .is_some_and(|s| !Arc::ptr_eq(&s, &old))
    })
    .await;
    let new = run.state.people_stack().unwrap();
    assert_eq!(new.public_key(), old.public_key());
    assert_eq!(new.listen_port(), port);
    drop(old);
    std::fs::remove_file(&file).unwrap();
    wait_for("people ok again", 10, || people_ok(&file)).await;
    // A new client (the old one's session is the old stack's: it would
    // only handshake again after WireGuard's rekey timeout).
    cli.close().await;
    let cli = client(cli_key, &pub_of(&srv_key), port);
    let (st, loc) = redirect(&cli, "app.example.org").await;
    assert!(st.starts_with("HTTP/1.1 308 "), "{st}");
    assert_eq!(loc, "https://app.example.org/x?y=1");
    assert_eq!(count_lines(&log_text(), line) - before, 1);
    let scrape = http_get(mp, "/metrics").await;
    assert!(
        scrape.contains("wg_panics_total{task=\"people_netstack\"} 1\n"),
        "{scrape}"
    );
    cli.close().await;
    run.stop().await;
}

/// Task M: serve builds one memory governor and every role charges it —
/// the edge, the link role (its streams and its netstack) and the people
/// netstack, a rebuilt one included (the old stack's charge given back,
/// the new one's taken) — and `/metrics` shows its families with the
/// fixed `role` set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_roles_share_one_governor() {
    use wg::governor::Role;
    log();
    let _one = PEOPLE_TRIPS.lock().await;
    let dir = TempDir::new();
    let (srv_key, cli_key, link_key) = (new_key(), new_key(), new_key());
    std::fs::write(
        dir.path("people.key"),
        format!("{}\n", tunnel::key_string(&srv_key)),
    )
    .unwrap();
    std::fs::write(
        dir.path("link.key"),
        format!("{}\n", tunnel::key_string(&link_key)),
    )
    .unwrap();
    std::fs::write(
        dir.path("vpn.json"),
        e2e_doc(&pub_of(&srv_key), &pub_of(&cli_key)),
    )
    .unwrap();
    let mut env = base_env(&dir);
    for (k, v) in [
        ("WG_PEOPLE", "on".to_string()),
        ("WG_PORT", free_udp().to_string()),
        ("WG_LINK", "on".to_string()),
        ("WG_LINK_KEY", dir.path("link.key").display().to_string()),
        ("WG_LINK_FILE", dir.path("link.json").display().to_string()),
        ("WG_LINK_PORT", free_udp().to_string()),
        ("WG_LINK_CONTROL_ADDR", LINK_CONTROL.to_string()),
        ("WG_LINK_DATA_ADDR", LINK_DATA.to_string()),
    ] {
        env.insert(k.to_string(), v);
    }
    let mln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mp = mln.local_addr().unwrap().port();
    let run = start(&env, hooks(None, Duration::from_millis(200)), Some(mln));
    let file = dir.path("status.json");
    wait_for("people ok", 10, || {
        status_doc(&file).is_some_and(|d| d.people.is_some_and(|p| p.role.ok))
    })
    .await;
    let g = run.state.governor().clone();
    assert!(Arc::ptr_eq(run.state.edge().governor().unwrap(), &g));
    let link = run.state.link_role().unwrap();
    assert!(Arc::ptr_eq(link.link().unwrap().governor().unwrap(), &g));
    // The people role's listening pools are charged to the governor.
    wait_for("the people pools charged", 10, || g.used(Role::People) > 0).await;
    let people = g.used(Role::People);
    let scrape = http_get(mp, "/metrics").await;
    for r in ["link", "people", "edge"] {
        assert!(
            scrape.contains(&format!("wg_governor_refused_total{{role=\"{r}\"}} 0\n")),
            "{scrape}"
        );
        assert!(
            scrape.contains(&format!("wg_governor_bytes{{role=\"{r}\"}} ")),
            "{scrape}"
        );
    }
    // The exact line, in Go's `'g', -1` form of the same value (7 digits
    // and more with an exponent, e.g. 1.990632e+06: the people pools can
    // pass 10^6 with the adaptive RX).
    let shown = wg::goport::prom::expose::format_float(people as f64);
    if people < 1_000_000 {
        assert_eq!(shown, people.to_string());
    } else {
        assert!(shown.contains("e+"), "Go's exponent form: {shown}");
    }
    assert!(
        scrape.contains(&format!("wg_governor_bytes{{role=\"people\"}} {shown}\n")),
        "{scrape}"
    );
    assert!(scrape.contains("# TYPE wg_governor_shared_bytes gauge\nwg_governor_shared_bytes "));
    // A rebuilt people stack charges the same governor; the old one's
    // charge went back with it.
    let old = run.state.people_stack().unwrap();
    old.panic_netstack_next();
    wait_for("a new people stack", 10, || {
        run.state
            .people_stack()
            .is_some_and(|s| !Arc::ptr_eq(&s, &old))
    })
    .await;
    drop(old);
    wait_for("the new pools charged, the old ones back", 10, || {
        g.used(Role::People) == people
    })
    .await;
    run.stop().await;
}

/// Review fix round 1 (6): a people rebuild that fails (its UDP port taken
/// while the old stack closed) is retried every second, logged once for
/// the same error, and the role comes back once the port is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_rebuild_retries_quietly() {
    log();
    let _one = PEOPLE_TRIPS.lock().await;
    let dir = TempDir::new();
    let (srv_key, cli_key) = (new_key(), new_key());
    std::fs::write(
        dir.path("people.key"),
        format!("{}\n", tunnel::key_string(&srv_key)),
    )
    .unwrap();
    std::fs::write(
        dir.path("vpn.json"),
        e2e_doc(&pub_of(&srv_key), &pub_of(&cli_key)),
    )
    .unwrap();
    let port = free_udp();
    let mut env = base_env(&dir);
    env.insert("WG_PEOPLE".into(), "on".into());
    env.insert("WG_PORT".into(), port.to_string());
    let run = start(&env, hooks(None, Duration::from_millis(100)), None);
    let file = dir.path("status.json");
    wait_for("people ok", 10, || {
        status_doc(&file).is_some_and(|d| d.people.is_some_and(|p| p.role.ok))
    })
    .await;
    let old = run.state.people_stack().unwrap();
    old.panic_netstack_next();
    drop(old);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let busy = loop {
        if let Ok(s) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)) {
            break s;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the old stack kept the port"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    };
    let err = |f: &Path| {
        status_doc(f)
            .and_then(|d| d.people)
            .map(|p| p.role.error)
            .filter(|e| e.contains(&port.to_string()))
    };
    wait_for("the rebuild's error in status.json", 10, || {
        err(&file).is_some()
    })
    .await;
    let e = err(&file).unwrap();
    tokio::time::sleep(Duration::from_millis(3200)).await;
    assert_eq!(count_lines(&log_text(), &format!("wg: {e}")), 1);
    drop(busy);
    wait_for("people ok again", 10, || {
        status_doc(&file).is_some_and(|d| d.people.is_some_and(|p| p.role.ok))
    })
    .await;
    assert_eq!(run.state.people_stack().unwrap().listen_port(), port);
    run.stop().await;
}

/// Security fix (coordinator finding): a document that arrives while the
/// people role is being rebuilt reaches the rebuilt role. The hook runs
/// between the rebuild's document read and the role's install and hands
/// serve a newer document in which device d1 has a new key (the old one
/// revoked); the rebuilt role must end with the new key, never the old.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebuild_takes_the_newest_document() {
    log();
    let _one = PEOPLE_TRIPS.lock().await;
    let dir = TempDir::new();
    let (srv_key, old_cli, new_cli) = (new_key(), new_key(), new_key());
    std::fs::write(
        dir.path("people.key"),
        format!("{}\n", tunnel::key_string(&srv_key)),
    )
    .unwrap();
    std::fs::write(
        dir.path("vpn.json"),
        e2e_doc(&pub_of(&srv_key), &pub_of(&old_cli)),
    )
    .unwrap();
    let port = free_udp();
    let mut env = base_env(&dir);
    env.insert("WG_PEOPLE".into(), "on".into());
    env.insert("WG_PORT".into(), port.to_string());
    let run = start(&env, hooks(None, Duration::from_millis(200)), None);
    let peer_keys = |s: &tunnel::Stack| -> Vec<String> {
        s.peers().into_iter().map(|p| p.public_key).collect()
    };
    let old_pub = pub_of(&old_cli);
    let new_pub = pub_of(&new_cli);
    wait_for("the old device admitted", 10, || {
        run.state
            .people_stack()
            .is_some_and(|s| peer_keys(&s) == vec![old_pub.clone()])
    })
    .await;
    // The newer document, handed to serve from another thread while the
    // rebuild is between its read and its install (not written to the
    // file: the watcher must not deliver it again).
    let newer = wg::vpndoc::parse_at(
        e2e_doc(&pub_of(&srv_key), &new_pub).as_bytes(),
        SystemTime::now(),
        run.state.reserved(),
    )
    .unwrap();
    let slot = Arc::new(std::sync::Mutex::new(Some(newer)));
    let st = run.state.clone();
    run.state.set_rebuild_hook(Some(Arc::new(move || {
        let Some(d) = slot.lock().unwrap().take() else {
            return;
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let st = st.clone();
        std::thread::spawn(move || {
            st.inject_doc(Ok(d));
            let _ = tx.send(());
        });
        // on_doc waits for the people lock (held here) with the fix; it
        // would finish at once without it.
        let _ = rx.recv_timeout(Duration::from_millis(500));
    })));
    let old = run.state.people_stack().unwrap();
    old.panic_netstack_next();
    wait_for("a new people stack", 10, || {
        run.state
            .people_stack()
            .is_some_and(|s| !Arc::ptr_eq(&s, &old))
    })
    .await;
    drop(old);
    wait_for("the rebuilt role on the newest document", 5, || {
        run.state
            .people_stack()
            .is_some_and(|s| peer_keys(&s) == vec![new_pub.clone()])
    })
    .await;
    run.state.set_rebuild_hook(None);
    run.stop().await;
}

/// The tests that trip a link netstack count the same log line: one at a
/// time.
static LINK_TRIPS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The link role's twin: a panic in its netstack restarts the role on
/// the same key, port and registered metrics (`link_netstack`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_netstack_panic_restarts_role() {
    log();
    let _one = LINK_TRIPS.lock().await;
    let dir = TempDir::new();
    let lk = new_key();
    std::fs::write(
        dir.path("link.key"),
        format!("{}\n", tunnel::key_string(&lk)),
    )
    .unwrap();
    let lp = free_udp();
    let mut env = base_env(&dir);
    for (k, v) in [
        ("WG_LINK", "on".to_string()),
        ("WG_LINK_KEY", dir.path("link.key").display().to_string()),
        ("WG_LINK_FILE", dir.path("link.json").display().to_string()),
        ("WG_LINK_PORT", lp.to_string()),
        ("WG_LINK_CONTROL_ADDR", LINK_CONTROL.to_string()),
        ("WG_LINK_DATA_ADDR", LINK_DATA.to_string()),
    ] {
        env.insert(k.to_string(), v);
    }
    let mln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mp = mln.local_addr().unwrap().port();
    let run = start(&env, hooks(None, Duration::from_millis(200)), Some(mln));
    let old = run.state.link_role().unwrap();
    let line = "wg: ERROR: task panicked (link_netstack)";
    let before = count_lines(&log_text(), line);
    old.stack().unwrap().panic_netstack_next();
    wait_for("a new link role", 10, || {
        run.state
            .link_role()
            .is_some_and(|r| !Arc::ptr_eq(&r, &old))
    })
    .await;
    let new = run.state.link_role().unwrap();
    assert_eq!(new.status().public_key, old.status().public_key);
    assert_eq!(new.stack().unwrap().listen_port(), lp);
    assert_eq!(count_lines(&log_text(), line) - before, 1);
    let scrape = http_get(mp, "/metrics").await;
    assert!(
        scrape.contains("wg_panics_total{task=\"link_netstack\"} 1\n"),
        "{scrape}"
    );
    // The link's families are still there once (registered once).
    assert_eq!(
        scrape.matches("# TYPE wg_link_open_streams gauge").count(),
        1,
        "{scrape}"
    );
    run.stop().await;
}

/// I1 (review fix round 1): a link restart that fails (its UDP port taken
/// while the old role closed) is the failed role, retried every second
/// from the key in memory (link.key emptied meanwhile), logged once for
/// the same error; once the port is free the role runs again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_restart_retries_until_it_works() {
    log();
    let _one = LINK_TRIPS.lock().await;
    let dir = TempDir::new();
    let lk = new_key();
    std::fs::write(
        dir.path("link.key"),
        format!("{}\n", tunnel::key_string(&lk)),
    )
    .unwrap();
    let lp = free_udp();
    let mut env = base_env(&dir);
    for (k, v) in [
        ("WG_LINK", "on".to_string()),
        ("WG_LINK_KEY", dir.path("link.key").display().to_string()),
        ("WG_LINK_FILE", dir.path("link.json").display().to_string()),
        ("WG_LINK_PORT", lp.to_string()),
        ("WG_LINK_CONTROL_ADDR", LINK_CONTROL.to_string()),
        ("WG_LINK_DATA_ADDR", LINK_DATA.to_string()),
    ] {
        env.insert(k.to_string(), v);
    }
    let run = start(&env, hooks(None, Duration::from_millis(100)), None);
    let old = run.state.link_role().unwrap();
    let public_key = old.status().public_key;
    // A restart must not need the file.
    std::fs::write(dir.path("link.key"), "").unwrap();
    old.stack().unwrap().panic_netstack_next();
    // Take the port as soon as the old stack lets it go (the restart waits
    // a second after the close).
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let busy = loop {
        if let Ok(s) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, lp)) {
            break s;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the old stack kept the port"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    };
    let failed_now = |s: &wg::serve::State| {
        s.link_role()
            .is_some_and(|r| r.stack().is_none() && !r.status().role.error.is_empty())
    };
    wait_for("the failed restart installed", 10, || {
        failed_now(&run.state)
    })
    .await;
    let err = run.state.link_role().unwrap().status().role.error;
    assert!(err.contains(&lp.to_string()), "{err}");
    let file = dir.path("status.json");
    wait_for("status.json shows the error", 5, || {
        status_doc(&file).is_some_and(|d| d.link.is_some_and(|l| l.role.error == err))
    })
    .await;
    // Retried quietly: three more tries, still one line for this error.
    tokio::time::sleep(Duration::from_millis(3200)).await;
    assert!(failed_now(&run.state));
    assert_eq!(count_lines(&log_text(), &format!("wg: link: {err}")), 1);
    drop(busy);
    wait_for("the link role runs again", 10, || {
        run.state
            .link_role()
            .is_some_and(|r| r.stack().is_some_and(|s| s.listen_port() == lp))
    })
    .await;
    let new = run.state.link_role().unwrap();
    assert_eq!(new.status().public_key, public_key);
    wait_for("status.json without the error", 5, || {
        status_doc(&file).is_some_and(|d| d.link.is_some_and(|l| l.role.error != err))
    })
    .await;
    run.stop().await;
}

/// SIGTERM ends `wg run` with exit 0 (Go's signal.NotifyContext).
#[test]
fn sigterm_exits_zero() {
    let dir = TempDir::new();
    let env = base_env(&dir);
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_wg"))
        .arg("run")
        .env_clear()
        .envs(&env)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let file = dir.path("status.json");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !file.exists() {
        assert!(std::time::Instant::now() < deadline, "no status.json");
        std::thread::sleep(Duration::from_millis(50));
    }
    let st = std::process::Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(st.success());
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!text.contains("panicked at"), "{text}");
}

// ------------------------------------------------------------ secrets

/// No key, token or marker reaches the log, `/metrics` or status.json,
/// through every input path: malformed key files and documents holding
/// RDSECRET markers, then valid keys (their base64 never shown) with a
/// CONNECT carrying a marker bearer token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_secret_markers_anywhere() {
    log();
    let mut seen = String::new();
    // A: markers in every file.
    {
        let dir = TempDir::new();
        let mut env = base_env(&dir);
        let (pp, lp) = (free_udp(), free_udp());
        for (k, v) in [
            ("WG_PEOPLE", "on".to_string()),
            ("WG_PORT", pp.to_string()),
            ("WG_LINK", "on".to_string()),
            ("WG_LINK_KEY", dir.path("link.key").display().to_string()),
            ("WG_LINK_FILE", dir.path("link.json").display().to_string()),
            ("WG_LINK_PORT", lp.to_string()),
            ("WG_LINK_CONTROL_ADDR", LINK_CONTROL.to_string()),
            ("WG_LINK_DATA_ADDR", LINK_DATA.to_string()),
            (
                "WG_LINK_TLS_KEY",
                dir.path("link-tls.key").display().to_string(),
            ),
        ] {
            env.insert(k.to_string(), v);
        }
        std::fs::write(dir.path("people.key"), "RDSECRET-people\n").unwrap();
        std::fs::write(
            dir.path("link.key"),
            "RDSECRETAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n",
        )
        .unwrap();
        std::fs::write(dir.path("link-tls.key"), "RDSECRET-tls").unwrap();
        let mln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mp = mln.local_addr().unwrap().port();
        let run = start(&env, hooks(None, Duration::from_millis(100)), Some(mln));
        let vpn = [
            // Values only: an unknown key's NAME is in Go's error text
            // (tests/vpndoc.rs test_errors_carry_no_values).
            r#"{"version":2,"x":"RDSECRET"}"#.to_string(),
            r#"{"version":"RDSECRET"}"#.to_string(),
            e2e_doc("RDSECRETAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "RDSECRET"),
            e2e_doc(&pub_of(&new_key()), "RDSECRET-10.213.0.9").replace("alice", "RDSECRET"),
            "RDSECRET".to_string(),
        ];
        let link = [
            r#"{"x":"RDSECRET"}"#,
            r#"{"version":1,"written_at":"2026-12-23T09:00:00Z","subnet":"10.214.0.0/24","peers":[{"id":"w1","public_key":"RDSECRET","ip":"10.214.0.10","state":"ready"}],"relays":[]}"#,
            r#"{"version":1,"written_at":"2026-12-23T09:00:00Z","subnet":"10.214.0.0/24","peers":[],"relays":[{"token_sha256":"RDSECRET","instance":"gitea","server":"w1"}]}"#,
        ];
        let file = dir.path("status.json");
        for i in 0..vpn.len().max(link.len()) {
            if let Some(v) = vpn.get(i) {
                std::fs::write(dir.path("vpn.json"), v).unwrap();
            }
            if let Some(l) = link.get(i) {
                std::fs::write(dir.path("link.json"), l).unwrap();
            }
            // The link watcher polls every 2 s; status.json (written every
            // 100 ms) is sampled every 50 ms meanwhile.
            let until = tokio::time::Instant::now() + Duration::from_millis(2600);
            while tokio::time::Instant::now() < until {
                seen.push_str(&std::fs::read_to_string(&file).unwrap_or_default());
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        seen.push_str(&http_get(mp, "/metrics").await);
        run.stop().await;
    }
    // B: valid keys, a CONNECT with a marker token, and the agent's TLS
    // key loaded by a scrape (a ready peer in link.json, the agent
    // vectors' client certificate, key and CA).
    let (pk, lk) = (new_key(), new_key());
    let agent: serde_json::Value =
        serde_json::from_slice(&vector_files::bytes("agent_gather")).unwrap();
    let tls_key = agent["client_key"].as_str().unwrap().to_string();
    // The key's base64 lines (the PEM armour isn't secret).
    let tls_lines: Vec<String> = tls_key
        .lines()
        .filter(|l| !l.starts_with("-----") && l.len() >= 16)
        .map(str::to_string)
        .collect();
    assert!(!tls_lines.is_empty());
    let secrets = [tunnel::key_string(&pk), tunnel::key_string(&lk)];
    {
        let dir = TempDir::new();
        let mut env = base_env(&dir);
        let (pp, lp) = (free_udp(), free_udp());
        for (k, v) in [
            ("WG_PEOPLE", "on".to_string()),
            ("WG_PORT", pp.to_string()),
            ("WG_LINK", "on".to_string()),
            ("WG_LINK_KEY", dir.path("link.key").display().to_string()),
            ("WG_LINK_FILE", dir.path("link.json").display().to_string()),
            ("WG_LINK_PORT", lp.to_string()),
            ("WG_LINK_CONTROL_ADDR", LINK_CONTROL.to_string()),
            ("WG_LINK_DATA_ADDR", LINK_DATA.to_string()),
            (
                "WG_LINK_TLS_KEY",
                dir.path("link-tls.key").display().to_string(),
            ),
            (
                "WG_LINK_TLS_CERT",
                dir.path("link-tls.crt").display().to_string(),
            ),
            ("WG_LINK_CA", dir.path("node-ca.crt").display().to_string()),
        ] {
            env.insert(k.to_string(), v);
        }
        std::fs::write(dir.path("link-tls.key"), &tls_key).unwrap();
        std::fs::write(
            dir.path("link-tls.crt"),
            agent["client_cert"].as_str().unwrap(),
        )
        .unwrap();
        std::fs::write(dir.path("node-ca.crt"), agent["ca"].as_str().unwrap()).unwrap();
        std::fs::write(dir.path("people.key"), format!("{}\n", secrets[0])).unwrap();
        std::fs::write(dir.path("link.key"), format!("{}\n", secrets[1])).unwrap();
        std::fs::write(
            dir.path("vpn.json"),
            e2e_doc(&pub_of(&pk), &pub_of(&new_key())),
        )
        .unwrap();
        std::fs::write(
            dir.path("link.json"),
            format!(
                r#"{{"version":1,"written_at":"2026-12-23T09:00:00Z","subnet":"10.214.0.0/24","peers":[{{"id":"w1","public_key":"{}","ip":"10.214.0.10","state":"ready"}}],"relays":[{{"token_sha256":"{}","instance":"gitea","server":"w1"}}]}}"#,
                pub_of(&new_key()),
                "b".repeat(64)
            ),
        )
        .unwrap();
        let mln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mp = mln.local_addr().unwrap().port();
        let run = start(&env, hooks(None, Duration::from_millis(100)), Some(mln));
        let file = dir.path("status.json");
        wait_for("both roles read their documents", 10, || {
            status_doc(&file).is_some_and(|d| {
                d.people.is_some_and(|p| p.role.ok)
                    && d.link
                        .is_some_and(|l| l.role.error != "link.json: not read yet")
            })
        })
        .await;
        // The role's data path on a loopback listener (the configured
        // address is never loopback: this host has no portcullis-link-data).
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let data = ln.local_addr().unwrap();
        let link = run.state.link_role().unwrap().link().unwrap().clone();
        let srv = tokio::spawn(async move { link.serve_data(ln).await });
        let mut c = TcpStream::connect(data).await.unwrap();
        c.write_all(
            b"CONNECT gitea.web.relay:80 HTTP/1.1\r\nHost: gitea.web.relay:80\r\nProxy-Authorization: Bearer RDSECRET-token\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
        let answer = String::from_utf8_lossy(&out).into_owned();
        assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
        srv.abort();
        seen.push_str(&answer);
        seen.push_str(&std::fs::read_to_string(&file).unwrap_or_default());
        // The scrape loads link-tls.key and tries w1's agent (which never
        // answers: AGENT_TIMEOUT, 5 s); its scrape_ok family shows the TLS
        // configuration loaded.
        let scrape = slow_get(mp, "/metrics").await;
        assert!(
            scrape.contains("wg_link_agent_scrape_ok{server=\"w1\"} 0"),
            "{scrape}"
        );
        seen.push_str(&scrape);
        seen.push_str(&std::fs::read_to_string(&file).unwrap_or_default());
        run.stop().await;
    }
    seen.push_str(&log_text());
    assert!(!seen.contains("RDSECRET"), "a marker leaked: {seen}");
    for s in &secrets {
        assert!(!seen.contains(s.as_str()), "a private key leaked");
    }
    for l in &tls_lines {
        assert!(!seen.contains(l.as_str()), "the agent TLS key leaked");
    }
}

/// [`http_get`] with room for the agent scrape's 5 s timeout.
async fn slow_get(port: u16, path: &str) -> String {
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: wg\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), c.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}
