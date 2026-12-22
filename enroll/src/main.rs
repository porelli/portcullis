//! enroll's entry point: the argv dispatch of main.go `main`.

use std::io::Write;

use enroll::cli::{self, Command};

fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let code = match cli::command(&args) {
        Command::Invite => {
            // Go's os.Args are bytes; Task 7 pins non-UTF-8 argv.
            let rest: Vec<String> = args
                .iter()
                .skip(2)
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            cli::run_invite(&rest)
        }
        Command::Healthcheck => cli::healthcheck(),
        Command::Serve => {
            // The listeners are Task 18; until then serving fails closed.
            let _ = std::io::stderr().write_all(b"enroll: serve not ported yet\n");
            1
        }
    };
    std::process::exit(code);
}
