//! enroll's entry point: the argv dispatch of main.go `main`.

use std::os::unix::ffi::OsStringExt;

use enroll::cli::{self, Command};
use enroll::config;
use enroll::gocompat::log;
use enroll::server;

fn main() {
    // Go's `-tags diffharness` init, before any subcommand.
    #[cfg(feature = "diffharness")]
    enroll::vault_auth::test_hooks::start_check();
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let code = match cli::command(&args) {
        Command::Invite => {
            // Go's os.Args are bytes.
            let rest: Vec<Vec<u8>> = args
                .into_iter()
                .skip(2)
                .map(OsStringExt::into_vec)
                .collect();
            cli::run_invite(&rest, &cli::post_local)
        }
        Command::Healthcheck => cli::healthcheck(),
        Command::Serve => serve(),
    };
    std::process::exit(code);
}

fn serve() -> i32 {
    let (cfg, lines) = match config::load(&config::env_get, &config::read_file) {
        Ok(r) => r,
        Err(e) => {
            // log.Fatal's shape: one line, exit 1.
            log::printf(&e.log_line());
            return 1;
        }
    };
    // main.go: the templates parse right after the URL checks.
    if let Err(e) = server::check_templates() {
        log::printf(&e.log_line());
        return 1;
    }
    // Shadow mode (branch shadow/enroll-rust only, never merged): only
    // when ENROLL_SHADOW_UPSTREAM is set; a set but invalid value refuses
    // to start.
    if let Some(v) = std::env::var_os(enroll::shadow::ENV) {
        return enroll::shadow::main(cfg, &lines, v.as_encoded_bytes());
    }
    for l in &lines {
        log::printf(l);
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log::printf(&format!("enroll: runtime: {e}"));
            return 1;
        }
    };
    // The services, the four listeners and the start-up lines in Go's
    // order; returns only when a listener failed (log.Fatal: exit 1).
    let code = rt.block_on(server::run(cfg));
    rt.shutdown_background();
    code
}
