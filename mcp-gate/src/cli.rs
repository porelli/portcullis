//! cli — the argv dispatch (main.go `main`) and `keygen`.

use std::ffi::OsString;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::age;

/// main.go's usage line (`fmt.Fprintf(os.Stderr, …)`, then exit 2).
pub const USAGE: &str = "usage: mcp-gate [serve|keygen|healthcheck]\n";

/// What `mcp-gate <argv>` runs.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// `mcp-gate serve`, or no argument at all (Go's default `cmd`).
    Serve,
    /// `mcp-gate keygen`: print a new age X25519 identity; with
    /// `--out <path>` (user ruling Q5) write it there instead.
    Keygen {
        /// `--out`'s path.
        out: Option<PathBuf>,
    },
    /// `mcp-gate healthcheck`: GET /healthz on the listen port.
    Healthcheck,
    /// Anything else (an empty argument included): the usage line, exit 2.
    Usage,
}

/// Picks the command from the whole argv (`args[0]` is the program). Go
/// reads `os.Args[1]` only and matches it exactly; later arguments are
/// ignored, except after `keygen` (Q5, Rust only): bare `keygen` prints
/// to stdout (today's callers), `keygen --out <path>` (a non-empty path
/// not starting with `-`, nothing after it) writes the file, and any
/// other argument list after `keygen` — an extra positional, `--out`
/// without a path, `--out=…`, `-out`, `--out` later in the list or as
/// the path — is the usage line, so a key meant
/// for a file never goes to stdout.
pub fn command(args: &[OsString]) -> Command {
    match args.get(1).map(|a| a.as_encoded_bytes()) {
        None | Some(b"serve") => Command::Serve,
        Some(b"keygen") => match args.get(2..).unwrap_or_default() {
            [] => Command::Keygen { out: None },
            [flag, path]
                if flag.as_encoded_bytes() == b"--out"
                    && !path.is_empty()
                    && !path.as_encoded_bytes().starts_with(b"-") =>
            {
                Command::Keygen {
                    out: Some(PathBuf::from(path)),
                }
            }
            _ => Command::Usage,
        },
        Some(b"healthcheck") => Command::Healthcheck,
        Some(_) => Command::Usage,
    }
}

/// `mcp-gate keygen [--out <path>]`: the exit code. Without `--out`, Go's
/// three lines on stdout. With it, nothing on stdout: the text goes to a
/// new 0600 file in the path's directory, fsynced, then renamed over the
/// path (refused when the path exists and isn't a regular file, a
/// symlink included). A failure prints `mcp-gate: keygen: …` (never the
/// key) and exits 1.
pub fn keygen(out: Option<&Path>) -> i32 {
    let generated = match age::keygen(SystemTime::now()) {
        Ok(g) => g,
        Err(e) => return fail(&e.to_string()),
    };
    let text = generated.text();
    match out {
        None => {
            let mut stdout = io::stdout().lock();
            match stdout
                .write_all(text.as_bytes())
                .and_then(|()| stdout.flush())
            {
                Ok(()) => 0,
                Err(e) => fail(&format!("stdout: {e}")),
            }
        }
        Some(path) => match write_atomic(path, text.as_bytes()) {
            Ok(()) => 0,
            Err(e) => fail(&format!("{}: {e}", path.display())),
        },
    }
}

fn fail(msg: &str) -> i32 {
    gocompat::log::printf(&format!("mcp-gate: keygen: {msg}"));
    1
}

/// The process's environment (main.rs passes this to [`run`]).
pub fn os_env(k: &str) -> Option<OsString> {
    std::env::var_os(k)
}

/// main.go `main`: the exit code of `mcp-gate <args>`. `env` reads the
/// environment (only [`crate::server::ENV_VARS`] are ever asked for).
pub fn run(args: &[OsString], env: &dyn Fn(&str) -> Option<OsString>) -> i32 {
    // A release build with the test hooks (only CI's release stack test
    // compiles one, lib.rs) never runs.
    if cfg!(all(feature = "test-hooks", not(debug_assertions))) {
        let _ = io::stderr().write_all(b"mcp-gate: a release build with test-hooks (refused)\n");
        return 1;
    }
    match command(args) {
        Command::Usage => {
            // A failed stderr write changes nothing: exit 2 either way.
            let _ = io::stderr().write_all(USAGE.as_bytes());
            2
        }
        Command::Keygen { out } => keygen(out.as_deref()),
        Command::Healthcheck => healthcheck(env),
        Command::Serve => serve(env),
    }
}

/// The tokio worker threads: min(CPUs, 8) (M14, under `pids_limit: 256`).
pub const MAX_WORKERS: usize = 8;
/// The blocking pool's cap (M14).
pub const MAX_BLOCKING: usize = 16;
/// Every runtime thread's stack: set explicitly, never the platform's
/// default, so the deep-input tests (tests/stack.rs, release profile)
/// prove the gate on exactly this size.
pub const THREAD_STACK_SIZE: usize = 8 << 20;

/// The worker count [`runtime`] uses.
pub fn worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, MAX_WORKERS)
}

/// The gate's runtime: [`worker_threads`] workers, [`MAX_BLOCKING`]
/// blocking threads, [`THREAD_STACK_SIZE`] stacks.
pub fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads())
        .max_blocking_threads(MAX_BLOCKING)
        .thread_stack_size(THREAD_STACK_SIZE)
        .enable_all()
        .build()
}

/// `mcp-gate serve`: start (main.go's order), serve until SIGTERM /
/// SIGINT, then the graceful shutdown. A start-up refusal prints
/// `mcp-gate: <err>` and exits 1 (Go's `log.Fatalf`).
pub fn serve(env: &dyn Fn(&str) -> Option<OsString>) -> i32 {
    let cfg = match crate::server::Config::from_env(env) {
        Ok(c) => c,
        Err(e) => return fatal(&e.0),
    };
    let rt = match runtime() {
        Ok(rt) => rt,
        Err(e) => return fatal(&format!("runtime: {e}")),
    };
    // M4: everything, start-up included, on a worker (its fixed
    // THREAD_STACK_SIZE stack), never on the main thread's.
    let code = rt.block_on(async {
        match tokio::spawn(serve_on_worker(cfg)).await {
            Ok(code) => code,
            Err(_) => fatal("the serving task failed"),
        }
    });
    // M6: what is left (supervised loops, blocking reads) gets a bounded
    // end, never an unbounded runtime drop.
    rt.shutdown_timeout(RUNTIME_DROP);
    code
}

/// How long the runtime's drop waits for the tasks left after the
/// shutdown (M6).
pub const RUNTIME_DROP: std::time::Duration = std::time::Duration::from_secs(1);

async fn serve_on_worker(cfg: crate::server::Config) -> i32 {
    let state = match crate::server::start(cfg, crate::server::Hooks::default()).await {
        Ok(s) => s,
        Err(e) => return fatal(&e.0),
    };
    let (gate, mut server) = match crate::server::serve(state) {
        Ok(v) => v,
        Err(e) => return fatal(&e.0),
    };
    tokio::select! {
        () = crate::server::signalled() => {
            crate::server::shutdown(&gate, server).await;
            0
        }
        r = &mut server => {
            // The listener failed (Go's ListenAndServe error).
            let _ = r;
            gate.close().await;
            1
        }
    }
}

fn fatal(msg: &str) -> i32 {
    gocompat::log::printf(&format!("mcp-gate: {msg}"));
    1
}

/// `healthcheck`: GET http://127.0.0.1:<port>/healthz within 3 s
/// (redirects followed, at most 10, as Go's default client); exit 0 on
/// 200 with at most 4096 body bytes on stdout, else 1.
pub fn healthcheck(env: &dyn Fn(&str) -> Option<OsString>) -> i32 {
    let listen = match env("MCP_GATE_LISTEN") {
        None => crate::server::DEFAULT_LISTEN.to_string(),
        Some(v) => match v.into_string() {
            Ok(s) if s.is_empty() => crate::server::DEFAULT_LISTEN.to_string(),
            Ok(s) => s,
            Err(_) => return 1,
        },
    };
    let Ok((_, port)) = gocompat::net::split_host_port(&listen) else {
        return 1;
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return 1,
    };
    let url = format!("http://127.0.0.1:{port}/healthz");
    match rt.block_on(health_get(&url, std::time::Duration::from_secs(3))) {
        Some(b) => {
            let mut out = io::stdout().lock();
            let _ = out.write_all(&b).and_then(|()| out.flush());
            0
        }
        None => 1,
    }
}

/// `http.Client{Timeout}.Get(url)` then `io.ReadAll(io.LimitReader(body,
/// 4096))`: the body read (an error keeps what was read) when the final
/// answer is 200, else None.
pub async fn health_get(url: &str, timeout: std::time::Duration) -> Option<Vec<u8>> {
    use gocompat::http::client::{Body, Client, ClientConfig, Request};
    let deadline = tokio::time::Instant::now().checked_add(timeout)?;
    let client = Client::new(ClientConfig {
        name: "mcp-gate",
        service: "the gate",
        ..ClientConfig::default()
    });
    let mut u = gocompat::url::parse(url.as_bytes()).ok()?;
    let mut redirects = 0usize;
    loop {
        let req = Request {
            method: "GET",
            host: Vec::new(),
            header: gocompat::http::Header::new(),
            secret_header: Vec::new(),
            body: Body::None,
            url: u.clone(),
        };
        let mut resp = client.send(req, Some(deadline)).await.ok()?;
        let loc = resp.header.get(b"Location").to_vec();
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) && !loc.is_empty() {
            // Go's redirectBehavior: a GET stays a GET; after 10, the
            // client stops ("stopped after 10 redirects").
            redirects = redirects.saturating_add(1);
            if redirects > 10 {
                return None;
            }
            let next = gocompat::url::parse(&loc).ok()?;
            u = u.resolve_reference(&next);
            continue;
        }
        if resp.status != 200 {
            return None;
        }
        let mut out = Vec::new();
        while out.len() < 4096 {
            match resp.body.next_chunk(Some(deadline)).await {
                Ok(Some(c)) => out.extend_from_slice(&c),
                _ => break,
            }
        }
        out.truncate(4096);
        return Some(out);
    }
}

/// Refuses an existing path that isn't a regular file.
fn check_target(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(io::Error::other("refusing a symlink")),
        Ok(m) if !m.file_type().is_file() => Err(io::Error::other("not a regular file")),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    write_atomic_with(path, data, |_| {})
}

/// Where `write_atomic_with`'s test hook runs: both after the temp file
/// is written and synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Before the second `check_target`.
    BeforeCheck,
    /// After it, just before the rename.
    BeforeRename,
}

fn write_atomic_with(path: &Path, data: &[u8], mut hook: impl FnMut(Step)) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("no file name"))?;
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    check_target(path)?;
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| io::Error::other("random source failed"))?;
    let mut tmp_name = OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(".tmp-");
    tmp_name.push(hex8(&suffix));
    let tmp = dir.join(tmp_name);
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        // The umask can only clear bits; set the mode exactly anyway.
        f.set_permissions(Permissions::from_mode(0o600))?;
        f.write_all(data)?;
        f.sync_all()?;
        hook(Step::BeforeCheck);
        check_target(path)?;
        hook(Step::BeforeRename);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return result;
    }
    // The rename's directory entry (best effort: the file is in place).
    if let Ok(d) = fs::File::open(&dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn hex8(b: &[u8; 8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(16);
    for &x in b {
        for nib in [x.wrapping_shr(4), x & 0x0f] {
            if let Some(&c) = HEX.get(usize::from(nib)) {
                s.push(char::from(c));
            }
        }
    }
    s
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
        assert_eq!(command(&argv(&["keygen"])), Command::Keygen { out: None });
        assert_eq!(command(&argv(&["healthcheck"])), Command::Healthcheck);
        assert_eq!(command(&argv(&[""])), Command::Usage);
        assert_eq!(command(&argv(&["Serve"])), Command::Usage);
        assert_eq!(command(&argv(&["--help"])), Command::Usage);
    }

    #[test]
    fn keygen_out_argv() {
        let out = |p: &str| Command::Keygen {
            out: Some(PathBuf::from(p)),
        };
        assert_eq!(
            command(&argv(&["keygen", "--out", "/k/key"])),
            out("/k/key")
        );
        assert_eq!(command(&argv(&["keygen", "--out", "k"])), out("k"));
        // Anything else after keygen is the usage line (Go would print the
        // key on stdout).
        for a in [
            &["keygen", "--out"][..],
            &["keygen", "--out", "--out"],
            &["keygen", "--out", "-out"],
            &["keygen", "--out", "-"],
            &["keygen", "--out", ""],
            &["keygen", "--out", "k", "x"],
            &["keygen", "--out", "k", "--out", "j"],
            &["keygen", "x"],
            &["keygen", "x", "--out", "/k/key"],
            &["keygen", "-out", "/k/key"],
            &["keygen", "--out=k"],
            &["keygen", "-out=k"],
            &["keygen", "--OUT", "k"],
            &["keygen", ""],
        ] {
            assert_eq!(command(&argv(a)), Command::Usage, "{a:?}");
        }
    }

    #[test]
    fn write_atomic_cleans_up_after_late_failure() {
        let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../tmp/mcp-gate-lane")
            .canonicalize()
            .unwrap_or_else(|_| std::env::temp_dir())
            .join(format!("cli-cleanup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).ok();
        let key = d.join("age.key");
        let listing = || {
            let mut v: Vec<String> = fs::read_dir(&d)
                .map(|r| {
                    r.filter_map(Result::ok)
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            v.sort();
            v
        };
        let temp_present = |l: &[String]| l.iter().any(|n| n.starts_with(".age.key.tmp-"));
        // 1. A directory appears at the target once the temp file is
        // written: the second check refuses, the temp file is removed.
        let mut saw_temp = false;
        let r = write_atomic_with(&key, b"RDSECRET8", |s| {
            if s == Step::BeforeCheck {
                saw_temp = temp_present(&listing());
                fs::create_dir(&key).ok();
            }
        });
        assert!(saw_temp, "the hook runs with the temp file in place");
        assert!(r.is_err());
        assert_eq!(listing(), ["age.key"], "only the directory is left");
        assert!(fs::symlink_metadata(&key).is_ok_and(|m| m.is_dir()));
        fs::remove_dir(&key).ok();
        // 2. The rename fails: a non-empty directory appears after the
        // second check passed.
        let mut saw_temp = false;
        let r = write_atomic_with(&key, b"RDSECRET8", |s| {
            if s == Step::BeforeRename {
                saw_temp = temp_present(&listing());
                fs::create_dir(&key).ok();
                fs::write(key.join("x"), b"x").ok();
            }
        });
        assert!(saw_temp);
        assert!(r.is_err());
        assert_eq!(listing(), ["age.key"], "only the directory is left");
        assert_eq!(fs::read(key.join("x")).ok().as_deref(), Some(&b"x"[..]));
        let _ = fs::remove_dir_all(&d);
        // 3. No hook interference: the file is written, no temp left.
        let d2 = d.with_extension("ok");
        let _ = fs::remove_dir_all(&d2);
        fs::create_dir_all(&d2).ok();
        let k2 = d2.join("age.key");
        assert!(write_atomic_with(&k2, b"RDSECRET8", |_| {}).is_ok());
        assert_eq!(fs::read(&k2).ok().as_deref(), Some(&b"RDSECRET8"[..]));
        assert_eq!(fs::read_dir(&d2).map(Iterator::count).ok(), Some(1));
        let _ = fs::remove_dir_all(&d2);
    }
}
