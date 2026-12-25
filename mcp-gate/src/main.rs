//! The `mcp-gate` binary: the argv dispatch of main.go `main`.

use std::io::Write;

use mcp_gate::cli::{self, Command};

fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let code = match cli::command(&args) {
        Command::Usage => {
            // A failed stderr write changes nothing: exit 2 either way.
            let _ = std::io::stderr().write_all(cli::USAGE.as_bytes());
            2
        }
        Command::Keygen { out } => cli::keygen(out.as_deref()),
        // Not ported yet: serve and healthcheck refuse, so nothing can
        // mistake this binary for a working gate.
        Command::Serve => not_ported("serve"),
        Command::Healthcheck => not_ported("healthcheck"),
    };
    std::process::exit(code);
}

fn not_ported(cmd: &str) -> i32 {
    let _ = writeln!(std::io::stderr(), "mcp-gate: {cmd}: not implemented");
    1
}
