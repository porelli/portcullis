#![allow(clippy::expect_used, clippy::panic)]

//! The argv dispatch (main.go `main`): an unknown subcommand prints Go's
//! usage line to stderr and exits 2, before anything else runs.

use std::process::Command;

const USAGE: &str = "usage: mcp-gate [serve|keygen|healthcheck]\n";

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_mcp-gate"))
        .args(args)
        .env_clear()
        .output()
        .expect("run mcp-gate");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_usage_exit_2() {
    // Go: `cmd = os.Args[1]` when there is one, then an exact switch. An
    // empty argument is still a subcommand (not serve); case matters;
    // `--help` is no flag (build-and-test-mcp-gate.sh runs it); the
    // arguments after the first are never read.
    for args in [
        vec!["frob"],
        vec!["--help"],
        vec![""],
        vec!["Serve"],
        vec!["keygen2"],
        vec!["frob", "serve"],
    ] {
        let (code, stdout, stderr) = run(&args);
        assert_eq!(code, Some(2), "{args:?}: exit code");
        assert_eq!(stderr, USAGE, "{args:?}: stderr");
        assert_eq!(stdout, "", "{args:?}: stdout");
    }
}
