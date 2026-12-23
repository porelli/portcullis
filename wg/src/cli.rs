//! main.go `cli`: the argv dispatch and its texts (verbatim). Task 1 has
//! the dispatch skeleton: the usage, help and the unknown-command refusal.
//! The subcommands are Task 7 (`cli::run` with stdin and getenv then);
//! until each is ported it fails closed (exit 1).

use std::io::Write;

use gocompat::strconv::quote_bytes;

/// main.go's `usage` constant, byte for byte.
pub const USAGE: &str = "usage: wg <command>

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

/// The subcommands main.go's `cli` knows besides help.
const COMMANDS: [&[u8]; 9] = [
    b"genkey",
    b"genkey-tls",
    b"link-csr",
    b"keypair",
    b"qr",
    b"healthcheck",
    b"status",
    b"providers",
    b"run",
];

/// main.go `cli(args, …)`: `args` are `os.Args[1:]` as bytes; returns the
/// exit code. Write errors are ignored, as Go's `fmt.Fprint` results are.
pub fn run(args: &[Vec<u8>], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let Some((cmd, _rest)) = args.split_first() else {
        let _ = stderr.write_all(USAGE.as_bytes());
        return 2;
    };
    match cmd.as_slice() {
        b"-h" | b"--help" | b"help" => {
            let _ = stdout.write_all(USAGE.as_bytes());
            0
        }
        c if COMMANDS.contains(&c) => {
            // Not ported yet (Task 7 / 18): refuse rather than pretend.
            let _ = writeln!(stderr, "wg {}: not ported yet", String::from_utf8_lossy(c));
            1
        }
        c => {
            let _ = write!(stderr, "wg: unknown command {}\n{USAGE}", quote_bytes(c));
            2
        }
    }
}
