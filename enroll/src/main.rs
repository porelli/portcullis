//! enroll's entry point: the argv dispatch of main.go `main`.

use std::os::unix::ffi::OsStringExt;

use enroll::cli::{self, Command};
use enroll::config;
use enroll::gocompat::log;
use enroll::vault_auth::VaultAuth;

fn main() {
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
            log::printf(&format!("enroll: {e}"));
            return 1;
        }
    };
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
    // Surface Vault credential problems at start-up (non-fatal: every
    // request retries the login; main.go:574-578).
    let vault = VaultAuth::from_config(&cfg);
    log::printf_bytes(&rt.block_on(vault.startup_line()));
    for l in cfg.ready_lines() {
        log::printf(&l);
    }
    // The listeners are Task 18; until then serving fails closed.
    log::printf("enroll: serve not ported yet");
    1
}
