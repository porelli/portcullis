//! The `hostcare` command (contract §21.14): `hostcare <subcommand>`, argv
//! only.

use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "usage: hostcare <version|check-host|enable|disable|run|post-boot|request|clear-hold|status> [--config PATH]";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next()) {
        (Some(cmd), None) if cmd == "version" => {
            match writeln!(std::io::stdout(), "hostcare {}", env!("CARGO_PKG_VERSION")) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        _ => {
            // Nowhere to report a failed write: the exit code says it.
            let _ = writeln!(std::io::stderr(), "{USAGE}");
            ExitCode::from(2)
        }
    }
}
