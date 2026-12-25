//! cli — the argv dispatch (main.go `main`).

use std::ffi::OsString;

/// main.go's usage line (`fmt.Fprintf(os.Stderr, …)`, then exit 2).
pub const USAGE: &str = "usage: mcp-gate [serve|keygen|healthcheck]\n";

/// What `mcp-gate <argv>` runs.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// `mcp-gate serve`, or no argument at all (Go's default `cmd`).
    Serve,
    /// `mcp-gate keygen`: print a new age X25519 identity.
    Keygen,
    /// `mcp-gate healthcheck`: GET /healthz on the listen port.
    Healthcheck,
    /// Anything else (an empty argument included): the usage line, exit 2.
    Usage,
}

/// Picks the command from the whole argv (`args[0]` is the program). Go
/// reads `os.Args[1]` only and matches it exactly; later arguments are
/// ignored.
pub fn command(args: &[OsString]) -> Command {
    match args.get(1).map(|a| a.as_encoded_bytes()) {
        None | Some(b"serve") => Command::Serve,
        Some(b"keygen") => Command::Keygen,
        Some(b"healthcheck") => Command::Healthcheck,
        Some(_) => Command::Usage,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(a: &[&str]) -> Vec<OsString> {
        std::iter::once("mcp-gate")
            .chain(a.iter().copied())
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn command_dispatch() {
        assert_eq!(command(&argv(&[])), Command::Serve);
        assert_eq!(command(&argv(&["serve"])), Command::Serve);
        assert_eq!(command(&argv(&["serve", "x"])), Command::Serve);
        assert_eq!(command(&argv(&["keygen"])), Command::Keygen);
        assert_eq!(command(&argv(&["healthcheck"])), Command::Healthcheck);
        assert_eq!(command(&argv(&[""])), Command::Usage);
        assert_eq!(command(&argv(&["Serve"])), Command::Usage);
        assert_eq!(command(&argv(&["--help"])), Command::Usage);
    }
}
