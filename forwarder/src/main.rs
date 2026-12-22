//! The forwarder's start-up, in Go's order (main.go `run`): edge check,
//! listen default, SplitHostPort, the F2 / F3 / D13 refusals, bind, the
//! signal handlers, the start log line, serve; SIGTERM / SIGINT → exit 0.
//! Before all of it, Go's syscall init: the soft RLIMIT_NOFILE raised
//! (forwarder::nofile).

use std::io::Write;
use std::net::{IpAddr, SocketAddrV4};
use std::time::SystemTime;

use forwarder::config::{self, Startup};
use forwarder::listen;
use forwarder::serve::serve;
use tokio::signal::unix::{signal, SignalKind};

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    // Go's syscall init raises the soft open-file limit before main runs
    // (nofile.rs); here first thing, before the environment is read. The
    // runtime's own few descriptors are open already; the limit is
    // per-process, so every later socket counts against the raised one.
    forwarder::nofile::raise();
    let code = run().await;
    // Go's os.Exit(run(…)): open connections are not waited for.
    std::process::exit(code);
}

/// Prints a start-up refusal as Go's `fmt.Fprintln` / `Fprintf(…"\n")`.
fn refuse(e: &Startup) -> i32 {
    let _ = std::io::stderr().write_all(format!("{}\n", e.text()).as_bytes());
    e.exit_code()
}

async fn run() -> i32 {
    // Go's os.Getenv gives bytes; a value that isn't UTF-8 can only fail
    // the checks below (U+FFFD is no address, digit or port name).
    let get = |k: &str| std::env::var_os(k).map(|v| v.to_string_lossy().into_owned());
    let cfg = match config::from_env(&get) {
        Ok(cfg) => cfg,
        Err(e) => return refuse(&e),
    };
    // from_env admits only an Is4 edge; anything else is its refusal.
    let edge = match cfg.edge.addr {
        IpAddr::V4(v4) => SocketAddrV4::new(v4, cfg.edge.port),
        IpAddr::V6(_) => return refuse(&Startup::Usage(config::EDGE_USAGE)),
    };
    let ln = match listen::bind(&cfg.listen, &cfg.listen_raw) {
        Ok(ln) => ln,
        Err(e) => return refuse(&e),
    };
    // signal.NotifyContext(…, SIGTERM, SIGINT), after the listen, before
    // the start line. Go's can't fail; tokio's registration can.
    let (mut term, mut int) = match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(t), Ok(i)) => (t, i),
        (Err(e), _) | (_, Err(e)) => {
            let _ = writeln!(std::io::stderr(), "forwarder: signals: {e}");
            return 1;
        }
    };
    // log.Printf: one write of the LstdFlags line, UTC (F8).
    let line = gocompat::log::line(
        SystemTime::now(),
        &format!("forwarder: {} → {} (PROXY v2)", cfg.listen_raw, cfg.edge),
    );
    let _ = std::io::stderr().write_all(line.as_bytes());
    // serve until a signal; it stops accepting and closes the listener.
    // Open connections are not waited for (main's process::exit).
    serve(ln, edge, async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    })
    .await;
    0
}
