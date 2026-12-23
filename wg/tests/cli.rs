//! The argv dispatch of main.go `cli`: the usage text, the exit codes and
//! the stream each text goes to, through the real binary.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::{Command, Output};

/// main.go's `usage` constant, byte for byte.
const USAGE: &str = "usage: wg <command>

  run              run the service (environment WG_*)
  genkey <path>    write a new private key into <path> (0640); prints nothing
  keypair          print {\"private_key\",\"public_key\"} (for the host CLI)
  genkey-tls <path>  write a new P-256 TLS key into <path> (0640); prints nothing
  link-csr         print a CSR for CN link.control (key: WG_LINK_TLS_KEY)
  qr               read text on stdin, print a terminal QR code
  healthcheck      exit 0 while the status file is fresh
  status           print the status file
  providers        print a summary of vpn.json's providers
";

fn wg(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wg"))
        .args(args)
        .env_clear()
        .output()
        .expect("run wg")
}

fn check(out: &Output, code: i32, stdout: &str, stderr: &str) {
    assert_eq!(out.status.code(), Some(code), "exit code");
    assert_eq!(String::from_utf8_lossy(&out.stdout), stdout, "stdout");
    assert_eq!(String::from_utf8_lossy(&out.stderr), stderr, "stderr");
}

#[test]
fn cli_usage_exit_2() {
    // No command: the usage on stderr, exit 2.
    check(&wg(&[]), 2, "", USAGE);
    // An unknown command: Go's `%q` of it, then the usage, exit 2.
    check(
        &wg(&["frob"]),
        2,
        "",
        &format!("wg: unknown command \"frob\"\n{USAGE}"),
    );
    // %q is strconv.Quote: escapes, and invalid UTF-8 as \x bytes.
    check(
        &wg(&["a\"b\n"]),
        2,
        "",
        &format!("wg: unknown command \"a\\\"b\\n\"\n{USAGE}"),
    );
    // help, -h and --help: the usage on stdout, exit 0.
    for h in ["help", "-h", "--help"] {
        check(&wg(&[h]), 0, USAGE, "");
    }
    // Only the first argument names the command.
    check(&wg(&["help", "extra"]), 0, USAGE, "");
}

#[cfg(unix)]
#[test]
fn cli_unknown_command_quotes_invalid_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let out = Command::new(env!("CARGO_BIN_EXE_wg"))
        .arg(OsStr::from_bytes(b"x\xffy"))
        .env_clear()
        .output()
        .expect("run wg");
    check(
        &out,
        2,
        "",
        &format!("wg: unknown command \"x\\xffy\"\n{USAGE}"),
    );
}
