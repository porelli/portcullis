//! main.go `cli` with `genkey`, `providers` and link_role.go's
//! `genkeyTLS` / `linkCSR`: the argv dispatch, every subcommand and its
//! texts (verbatim), exit codes and streams. Pinned by
//! `tests/vectors/cli.json` (`cli_oracle_test.go`).
//!
//! Recorded deny-side classes (PORTING.md): `qr-too-long` (Go panics on a
//! text no version-40 code holds; Rust prints "wg qr: the text is too
//! long for a QR code" and exits 2), `linkcsr-rsa-text` (see
//! `goport::pkcs8`), `keypair-public-key` (Go's `PublicKeyOf` panic is
//! "wg keypair: deriving the public key failed", exit 1, D23). `run`
//! refuses a valid configuration until the service is ported (Task 18).

use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use gocompat::json;
use gocompat::strconv::quote_bytes;
use zeroize::Zeroizing;

use crate::goport::{csr, pkcs8, qr};
use crate::{clock, config, status, tunnel, vpndoc};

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

/// Go `maxQR`.
pub const MAX_QR: usize = 4096;

/// The subcommands that read the environment (main.rs refuses a WG_*
/// value that isn't UTF-8 before running them).
/// (Shadow branch: `shadow` / `shadow-tap` stay out: the list is pinned
/// by fixed vectors; a non-UTF-8 WG_* value reads as unset there.)
pub const ENV_COMMANDS: [&[u8]; 5] = [b"link-csr", b"healthcheck", b"status", b"providers", b"run"];

fn env_or(getenv: &dyn Fn(&str) -> Option<String>, k: &str, def: &str) -> String {
    match getenv(k) {
        Some(v) if !v.is_empty() => v,
        _ => def.to_string(),
    }
}

fn path_of(b: &[u8]) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(b))
}

/// main.go `cli(args, stdin, stdout, stderr, getenv)`: `args` are
/// `os.Args[1:]` as bytes; returns the exit code. Write errors are
/// ignored, as Go's `fmt.Fprint` results are.
pub fn run(
    args: &[Vec<u8>],
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    getenv: &dyn Fn(&str) -> Option<String>,
) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        let _ = stderr.write_all(USAGE.as_bytes());
        return 2;
    };
    let usage = |stderr: &mut dyn Write, u: &str| {
        let _ = stderr.write_all(u.as_bytes());
        2
    };
    match cmd.as_slice() {
        b"-h" | b"--help" | b"help" => {
            let _ = stdout.write_all(USAGE.as_bytes());
            0
        }
        b"genkey" => {
            let [path] = rest else {
                return usage(stderr, "usage: wg genkey <path>\n");
            };
            match genkey(path_of(path)) {
                Ok(()) => 0,
                Err(e) => {
                    let _ = writeln!(stderr, "wg genkey: {e}");
                    1
                }
            }
        }
        b"genkey-tls" => {
            let [path] = rest else {
                return usage(stderr, "usage: wg genkey-tls <path>\n");
            };
            match genkey_tls(path_of(path)) {
                Ok(()) => 0,
                Err(e) => {
                    let _ = writeln!(stderr, "wg genkey-tls: {e}");
                    1
                }
            }
        }
        b"link-csr" => {
            if !rest.is_empty() {
                return usage(stderr, "usage: wg link-csr\n");
            }
            let path = env_or(getenv, "WG_LINK_TLS_KEY", config::DEFAULT_LINK_TLS_KEY);
            match link_csr(Path::new(&path)) {
                Ok(b) => {
                    let _ = stdout.write_all(&b);
                    0
                }
                Err(e) => {
                    let _ = writeln!(stderr, "wg link-csr: {e}");
                    1
                }
            }
        }
        b"keypair" => {
            if !rest.is_empty() {
                return usage(stderr, "usage: wg keypair\n");
            }
            match keypair() {
                Ok(b) => {
                    let _ = stdout.write_all(&b);
                    0
                }
                Err(e) => {
                    let _ = writeln!(stderr, "wg keypair: {e}");
                    1
                }
            }
        }
        b"qr" => {
            if !rest.is_empty() {
                return usage(stderr, "usage: wg qr < text\n");
            }
            // The text is a device config with its private key: read into
            // one pre-sized zeroed buffer (MAX_QR + 1 detects too long),
            // never grown by reallocation.
            let mut b = Zeroizing::new(vec![0u8; MAX_QR.saturating_add(1)]);
            let mut n = 0usize;
            while let Some(room) = b.get_mut(n..).filter(|r| !r.is_empty()) {
                match stdin.read(room) {
                    Ok(0) => break,
                    Ok(m) => n = n.saturating_add(m),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        let _ = stderr.write_all(b"wg qr: stdin unreadable\n");
                        return 1;
                    }
                }
            }
            b.truncate(n);
            if b.len() > MAX_QR || b.is_empty() {
                let _ = writeln!(stderr, "wg qr: 1–{MAX_QR} bytes on stdin");
                return 2;
            }
            match qr::half_block(&b, stdout) {
                Ok(()) => 0,
                Err(qr::TooLong) => {
                    let _ = stderr.write_all(b"wg qr: the text is too long for a QR code\n");
                    2
                }
            }
        }
        c @ (b"healthcheck" | b"status") => {
            if !rest.is_empty() {
                let _ = writeln!(stderr, "usage: wg {}", String::from_utf8_lossy(c));
                return 2;
            }
            let path = env_or(getenv, "WG_STATUS_FILE", "/data/status.json");
            if c == b"status" {
                return match std::fs::read(&path) {
                    Ok(b) => {
                        let _ = stdout.write_all(&b);
                        0
                    }
                    Err(_) => {
                        let _ = stderr.write_all(b"wg status: no status file (is wg running?)\n");
                        1
                    }
                };
            }
            healthcheck(Path::new(&path), stdout)
        }
        b"providers" => {
            if !rest.is_empty() {
                return usage(stderr, "usage: wg providers\n");
            }
            providers(
                Path::new(&env_or(getenv, "WG_VPN_FILE", "/vpn-doc/vpn.json")),
                stdout,
                stderr,
            )
        }
        b"run" => {
            if !rest.is_empty() {
                return usage(stderr, "usage: wg run\n");
            }
            match config::load(getenv) {
                Err(e) => {
                    let _ = writeln!(stderr, "wg: {e}");
                    2
                }
                Ok(cfg) => serve_until_signal(cfg, stderr),
            }
        }
        // Shadow branch only (never merged; not in USAGE, Go's text).
        b"shadow" => {
            if !rest.is_empty() {
                return usage(stderr, "usage: wg shadow\n");
            }
            crate::shadow::cli_shadow(getenv, stderr)
        }
        b"shadow-tap" => {
            if !rest.is_empty() {
                return usage(stderr, "usage: wg shadow-tap < pcap\n");
            }
            crate::shadow::cli_tap(getenv, stderr)
        }
        c => {
            let _ = write!(stderr, "wg: unknown command {}\n{USAGE}", quote_bytes(c));
            2
        }
    }
}

/// Go's `run`: `signal.NotifyContext(SIGTERM, SIGINT)` + `serve`, exit 0
/// once a signal ended the run (Go's `serve` returns nil then). A runtime
/// or signal handler that can't be set up, or a serve start error, is exit
/// 1 with `wg: <error>`. A panic of the serve task itself is exit 1 with
/// `wg: ERROR: task panicked (serve)` (counted). The panic hook prints
/// nothing: every panic wg recovers is logged by its supervisor with a
/// fixed line (D24), and a panic message never reaches the log.
fn serve_until_signal(cfg: config::Config, stderr: &mut dyn Write) -> i32 {
    std::panic::set_hook(Box::new(|_| {}));
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let _ = writeln!(stderr, "wg: runtime: {e}");
            return 1;
        }
    };
    let res = rt.block_on(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).map_err(|e| format!("signal: {e}"))?;
        let mut int = signal(SignalKind::interrupt()).map_err(|e| format!("signal: {e}"))?;
        let state = crate::serve::start_state(cfg, crate::serve::Hooks::production())?;
        let metrics = state.metrics().clone();
        let shutdown = Box::pin(async move {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        });
        let h = crate::serve::serve_with(
            state,
            crate::serve::Listeners {
                shutdown,
                metrics: None,
            },
        );
        // The serve task itself panicked (D24: every task inside it is
        // supervised, so this is a bug): the fixed line, counted, exit 1.
        if h.await.is_err() {
            crate::supervise::note("serve", Some(&metrics));
            return Ok(1);
        }
        Ok::<i32, String>(0)
    });
    // Tasks still running (a connection's) end with the runtime.
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    match res {
        Ok(code) => code,
        Err(e) => {
            let _ = writeln!(stderr, "wg: {e}");
            1
        }
    }
}

/// Go's `os.OpenFile(path, O_WRONLY|O_CREATE|O_TRUNC, 0o640)` + write +
/// `f.Chmod(0o640)`: in place (a single-file bind pins the inode).
fn write_in_place(path: &Path, content: &[u8]) -> Result<(), &'static str> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o640)
        .open(path)
        .map_err(|_| "can't open the key file for writing")?;
    f.write_all(content).map_err(|_| "writing the key failed")?;
    f.set_permissions(std::fs::Permissions::from_mode(0o640))
        .map_err(|_| "setting the key file's mode failed")?;
    Ok(())
}

/// main.go `genkey(path)`.
fn genkey(path: &Path) -> Result<(), &'static str> {
    let k = tunnel::generate_key().map_err(|_| "no randomness")?;
    // Sized up front: a push that reallocates would leave the old key
    // buffer unzeroed.
    let s = Zeroizing::new(tunnel::key_string(&k));
    let mut line = Zeroizing::new(Vec::with_capacity(s.len().saturating_add(1)));
    line.extend_from_slice(s.as_bytes());
    line.push(b'\n');
    write_in_place(path, &line)
}

/// A uniform P-256 scalar from the system's random source (Go
/// `ecdsa.GenerateKey(elliptic.P256(), rand.Reader)`).
fn new_p256_key() -> Result<p256::SecretKey, &'static str> {
    for _ in 0..64 {
        let mut d = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(d.as_mut_slice()).map_err(|_| "no randomness")?;
        if let Ok(k) = p256::SecretKey::from_slice(d.as_slice()) {
            return Ok(k);
        }
    }
    Err("no randomness")
}

/// link_role.go `genkeyTLS(path)`.
fn genkey_tls(path: &Path) -> Result<(), &'static str> {
    let k = new_p256_key()?;
    let der = pkcs8::marshal_p256(&k);
    let pem = pkcs8::pem_private_key(&der);
    write_in_place(path, &pem)
}

/// link_role.go `linkCSR(path)`.
fn link_csr(path: &Path) -> Result<Vec<u8>, &'static str> {
    const NO_KEY: &str = "the TLS key file holds no PKCS#8 key (run wg genkey-tls)";
    let b = Zeroizing::new(std::fs::read(path).map_err(|_| "the TLS key file is unreadable")?);
    let Some((blk, _)) = gocompat::pem::decode(&b) else {
        return Err(NO_KEY);
    };
    let der = Zeroizing::new(blk.bytes);
    if blk.type_ != b"PRIVATE KEY" {
        return Err(NO_KEY);
    }
    match pkcs8::parse(&der) {
        pkcs8::Parsed::P256(k) => Ok(csr::link_csr(&k)),
        pkcs8::Parsed::OtherKey => Err("the TLS key isn't a P-256 key"),
        pkcs8::Parsed::Invalid => Err(NO_KEY),
    }
}

/// `wg keypair`'s stdout: `json.NewEncoder(stdout).Encode(map[string]string{…})`
/// (keys sorted; base64 needs no escaping), in a zeroed buffer.
fn keypair() -> Result<Zeroizing<Vec<u8>>, String> {
    let k = tunnel::generate_key().map_err(|_| "no randomness".to_string())?;
    let public = tunnel::public_key_of(&k).map_err(|e| e.to_string())?;
    let private = Zeroizing::new(tunnel::key_string(&k));
    let mut out = Zeroizing::new(Vec::with_capacity(124));
    out.extend_from_slice(b"{\"private_key\":\"");
    out.extend_from_slice(private.as_bytes());
    out.extend_from_slice(b"\",\"public_key\":\"");
    out.extend_from_slice(tunnel::key_string(&public).as_bytes());
    out.extend_from_slice(b"\"}\n");
    Ok(out)
}

/// `wg healthcheck`: fresh within `MaxAge` either way.
fn healthcheck(path: &Path, stdout: &mut dyn Write) -> i32 {
    let Ok(d) = status::read(path) else {
        let _ = stdout.write_all(b"unhealthy: no status file\n");
        return 1;
    };
    let now = gocompat::gotime::Time::from_system_time(clock::now());
    let age = clock::sub_ns(now, d.written);
    if age > status::MAX_AGE_NS || age < status::MAX_AGE_NS.saturating_neg() {
        let rounded = gocompat::gotime::round(age, 1_000_000_000);
        let _ = writeln!(
            stdout,
            "unhealthy: status written {} ago",
            gocompat::gotime::duration_string(rounded)
        );
        return 1;
    }
    let _ = writeln!(stdout, "ok (edge ok={})", d.edge.ok);
    0
}

gocompat::go_struct! {
    encode:
    struct Row: "main.row", "row" {
        id: String => "id",
        label: String => "label",
        ranges: Vec<String> => "ranges",
        devices: i64 => "devices",
        refreshed_at: Option<String> => "refreshed_at",
        fresh: bool => "fresh",
    }
}

gocompat::go_struct! {
    encode:
    struct Providers: "map[string]interface {}", "" {
        providers: Vec<Row> => "providers",
    }
}

/// main.go `providers(path, stdout, stderr)`: the summary (no keys).
fn providers(path: &Path, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let now = clock::now();
    let d = match vpndoc::load(path, now, &vpndoc::Reserved::default()) {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(stderr, "wg providers: {e}");
            return 1;
        }
    };
    let mut rows = Vec::new();
    for p in &d.providers {
        let n = d.devices.iter().filter(|dv| dv.provider == p.id).count();
        let refreshed_at = match p.refreshed_at.map(status::marshal_time).transpose() {
            Ok(t) => t,
            // Go's Encode fails and writes nothing; the exit stays 0.
            Err(_) => return 0,
        };
        rows.push(Row {
            id: p.id.clone(),
            label: p.label.clone(),
            ranges: p.ranges.clone(),
            devices: i64::try_from(n).unwrap_or(i64::MAX),
            refreshed_at,
            fresh: p.fresh(now),
        });
    }
    let _ = stdout.write_all(&json::encode(&Providers { providers: rows }));
    0
}
