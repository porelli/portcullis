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
