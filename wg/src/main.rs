//! wg's entry point: main.go `main` (`os.Exit(cli(os.Args[1:], …))`).

use std::io::Write;
use std::os::unix::ffi::OsStringExt;

fn main() {
    // Go's os.Args are bytes.
    let args: Vec<Vec<u8>> = std::env::args_os()
        .skip(1)
        .map(OsStringExt::into_vec)
        .collect();
    let mut stdout = std::io::stdout();
    let code = wg::cli::run(&args, &mut stdout, &mut std::io::stderr());
    // process::exit runs no destructors: flush what the line buffer holds.
    let _ = stdout.flush();
    std::process::exit(code);
}
