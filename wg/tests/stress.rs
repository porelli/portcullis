//! The supervisors under repetition (Task 18): the people role restarted
//! again and again by netstack panics keeps its key and port, leaks no
//! stack, counts every panic, and serves at the end.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use wg::tunnel;

#[path = "support/serve.rs"]
mod support;
use support::*;
#[path = "support/cgroup.rs"]
mod cgroup;

/// Task 18 step 3 (PORTING "D12", the memory fit): (a) the idle baseline
/// with all three roles running, (d) the kernel's charge per idle TCP
/// socket. Linux, cgroup v2, run by hand in the release build with the
/// test binary alone in a `--memory 128m` container (see PORTING); prints
/// `MEASURE` lines. (b) and (c) are `tests/link.rs::per_stream_overhead`
/// and `tests/edge_memory.rs::per_connection_rss`, which print the same
/// readings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, not a check (Linux, cgroup v2)"]
async fn memory_fit() {
    let first = cgroup::read().expect("cgroup v2 memory files");
    println!("MEASURE limit: {:?}", cgroup::limit());
    println!("{}", cgroup::show("process before serve", first));

    // (a) every role on: people (key, a document with a device), the
    // edge (its recheck; no gateway port in this document), link (key; its document
    // absent and its listeners failing: --network none has no
    // non-loopback address, and the stack, netstack and watcher run).
    log();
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
    let run = start(&env, hooks(None, Duration::from_millis(500)), Some(mln));
    let file = dir.path("status.json");
    wait_for("the status written", 10, || status_doc(&file).is_some()).await;
    let _ = http_get(mp, "/metrics").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let idle = cgroup::read().unwrap();
    println!("{}", cgroup::show("(a) idle, all three roles", idle));
    println!("{}", cgroup::per("(a) serve's own share", first, idle, 1));

    // (d) idle loopback TCP connections, both ends in this process: the
    // kernel's charge per socket (no data queued).
    const PAIRS: usize = 2000;
    let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap();
    let mut held = Vec::with_capacity(PAIRS * 2);
    // Warm-up pair (first-use allocations), then measure.
    held.push(std::net::TcpStream::connect(addr).unwrap());
    held.push(ln.accept().unwrap().0);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = cgroup::read().unwrap();
    for _ in 0..PAIRS {
        held.push(std::net::TcpStream::connect(addr).unwrap());
        held.push(ln.accept().unwrap().0);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = cgroup::read().unwrap();
    println!(
        "{}",
        cgroup::per("(d) one idle TCP socket", before, after, PAIRS * 2)
    );
    drop(held);
    run.stop().await;
}

/// Five netstack panics in a row: five restarts of the people role, each
/// on the same key and UDP port; every replaced stack is freed (its
/// tasks ended, nothing holds it), every panic is one log line and one
/// count, and a device still gets port 80's redirect afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_netstack_panics_restart_cleanly() {
    const ROUNDS: usize = 5;
    log();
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
    let line = "wg: ERROR: task panicked (people_netstack)";
    let before = count_lines(&log_text(), line);
    let mut gone = Vec::new();
    for _ in 0..ROUNDS {
        let old = run.state.people_stack().unwrap();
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
        gone.push(Arc::downgrade(&old));
    }
    wait_for("the replaced stacks freed", 10, || {
        gone.iter().all(|w| w.upgrade().is_none())
    })
    .await;
    assert_eq!(count_lines(&log_text(), line) - before, ROUNDS);
    std::fs::remove_file(&file).unwrap();
    wait_for("people ok at the end", 10, || people_ok(&file)).await;
    let cli = client(cli_key, &pub_of(&srv_key), port);
    let (st, loc) = redirect(&cli, "app.example.org").await;
    assert!(st.starts_with("HTTP/1.1 308 "), "{st}");
    assert_eq!(loc, "https://app.example.org/x?y=1");
    let scrape = http_get(mp, "/metrics").await;
    assert!(
        scrape.contains(&format!(
            "wg_panics_total{{task=\"people_netstack\"}} {ROUNDS}\n"
        )),
        "{scrape}"
    );
    cli.close().await;
    run.stop().await;
}
