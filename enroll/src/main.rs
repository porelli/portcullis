//! enroll's entry point: the argv dispatch of main.go `main`.

use std::os::unix::ffi::OsStringExt;

use enroll::cli::{self, Command};
use enroll::config;
use enroll::gocompat::log;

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
    let (_cfg, lines) = match config::load(&config::env_get, &config::read_file) {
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
    // The Vault login and the listeners are Tasks 8 and 18; until then
    // serving fails closed.
    log::printf("enroll: serve not ported yet");
    1
}
