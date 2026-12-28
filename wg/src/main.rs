//! wg's entry point: main.go `main`
//! (`os.Exit(cli(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))`).
//!
//! Go's environment values are bytes; Rust's config reads `String`s. A
//! WG_* variable that isn't UTF-8 refuses the subcommands that read the
//! environment (exit 2, "wg: <name> must be valid UTF-8"): a recorded
//! deny-side class (`env-non-utf8`, PORTING.md).

use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};

fn main() {
    // diffharness.go's init: the file clock is mandatory for every command.
    #[cfg(feature = "diffharness")]
    if std::env::var_os("WG_DIFF_CLOCK_FILE").is_none_or(|p| p.is_empty()) {
        wg::gocompat::log::printf("diffharness: WG_DIFF_CLOCK_FILE must be set");
        std::process::exit(1);
    }
    // Go's os.Args are bytes.
    let args: Vec<Vec<u8>> = std::env::args_os()
        .skip(1)
        .map(OsStringExt::into_vec)
        .collect();
    let reads_env = args
        .first()
        .is_some_and(|c| wg::cli::ENV_COMMANDS.contains(&c.as_slice()));
    if reads_env {
        for (k, v) in std::env::vars_os() {
            if k.as_bytes().starts_with(b"WG_") && v.to_str().is_none() {
                let mut e = std::io::stderr();
                let _ = writeln!(e, "wg: {} must be valid UTF-8", k.to_string_lossy());
                std::process::exit(2);
            }
        }
    }
    let getenv = |k: &str| std::env::var(k).ok();
    let mut stdout = std::io::stdout();
    let code = wg::cli::run(
        &args,
        &mut std::io::stdin(),
        &mut stdout,
        &mut std::io::stderr(),
        &getenv,
    );
    // process::exit runs no destructors: flush what the line buffer holds.
    let _ = stdout.flush();
    std::process::exit(code);
}
