//! The clean command runner (plan "Global Constraints: Commands").
//!
//! Every external command runs by absolute path with an emptied
//! environment plus [`FIXED_ENV`] (and the command's own `env_extra`,
//! static names only), stdin piped or `/dev/null`, stdout and stderr read
//! up to `out_cap` bytes each (the rest is read and discarded, so the
//! child never blocks on a full pipe; `truncated` says so), and a timeout:
//! SIGTERM to the child's process group, then SIGKILL after
//! [`KILL_GRACE`]. Threads for the pipes, no async runtime. A command line
//! is never built from a string an input file supplied: `prog` and the
//! env names are `&'static str`, arguments come from config and enums.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{kill_process_group, Pid, Signal};

/// The environment every command gets, nothing else (plus `env_extra`).
pub const FIXED_ENV: [(&str, &str); 3] = [
    ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
    ("LC_ALL", "C"),
    ("LANG", "C"),
];
/// `runuser`, the only way root runs the operator's code.
pub const RUNUSER: &str = "/usr/sbin/runuser";
/// SIGTERM → SIGKILL.
pub const KILL_GRACE: Duration = Duration::from_secs(10);
/// The default timeout of [`Cmd::new`].
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// The default per-stream output cap of [`Cmd::new`].
pub const DEFAULT_OUT_CAP: usize = 64 * 1024;
/// How often the runner polls the child.
const POLL: Duration = Duration::from_millis(10);

/// A local user name for `runuser -u` (`^[a-z_][a-z0-9_-]{0,31}$`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User(String);

impl User {
    /// `None` unless `name` is a plain user name.
    pub fn new(name: &str) -> Option<User> {
        let mut bytes = name.bytes();
        let first_ok = matches!(bytes.next(), Some(b'a'..=b'z' | b'_'));
        let rest_ok = bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
        (first_ok && rest_ok && name.len() <= 32).then(|| User(name.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One command. Build with [`Cmd::new`] and the builder methods.
#[derive(Clone, PartialEq, Eq)]
pub struct Cmd {
    /// The program, an absolute path.
    pub prog: &'static str,
    /// Its arguments.
    pub args: Vec<OsString>,
    /// Bytes for its stdin (`None`: `/dev/null`).
    pub stdin: Option<Vec<u8>>,
    /// Its timeout.
    pub timeout: Duration,
    /// The cap per output stream, in bytes.
    pub out_cap: usize,
    /// Variables added to [`FIXED_ENV`] (e.g. `DEBIAN_FRONTEND`).
    pub env_extra: Vec<(&'static str, OsString)>,
    /// Run as this user: prefixes `/usr/sbin/runuser -u <user> --`.
    pub as_user: Option<User>,
    /// The working directory (`None`: inherited). A config path, never an
    /// input file's (§21.12 runs `./portcullis` "in `<checkout>`").
    pub cwd: Option<PathBuf>,
}

impl fmt::Debug for Cmd {
    // stdin may carry a document; show its length only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cmd")
            .field("prog", &self.prog)
            .field("args", &self.args)
            .field("stdin", &self.stdin.as_ref().map(Vec::len))
            .field("timeout", &self.timeout)
            .field("out_cap", &self.out_cap)
            .field(
                "env_extra",
                &self.env_extra.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            )
            .field("as_user", &self.as_user)
            .field("cwd", &self.cwd)
            .finish()
    }
}

impl Cmd {
    /// `prog` with no arguments, stdin `/dev/null`, [`DEFAULT_TIMEOUT`],
    /// [`DEFAULT_OUT_CAP`].
    pub fn new(prog: &'static str) -> Cmd {
        Cmd {
            prog,
            args: Vec::new(),
            stdin: None,
            timeout: DEFAULT_TIMEOUT,
            out_cap: DEFAULT_OUT_CAP,
            env_extra: Vec::new(),
            as_user: None,
            cwd: None,
        }
    }

    /// Adds one argument.
    #[must_use]
    pub fn arg(mut self, a: impl AsRef<OsStr>) -> Cmd {
        self.args.push(a.as_ref().to_owned());
        self
    }

    /// Adds arguments.
    #[must_use]
    pub fn args<I, S>(mut self, args: I) -> Cmd
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|a| a.as_ref().to_owned()));
        self
    }

    /// Feeds `bytes` on stdin.
    #[must_use]
    pub fn stdin(mut self, bytes: Vec<u8>) -> Cmd {
        self.stdin = Some(bytes);
        self
    }

    /// Sets the timeout.
    #[must_use]
    pub fn timeout(mut self, t: Duration) -> Cmd {
        self.timeout = t;
        self
    }

    /// Sets the per-stream output cap.
    #[must_use]
    pub fn out_cap(mut self, cap: usize) -> Cmd {
        self.out_cap = cap;
        self
    }

    /// Adds one variable.
    #[must_use]
    pub fn env(mut self, name: &'static str, value: impl AsRef<OsStr>) -> Cmd {
        self.env_extra.push((name, value.as_ref().to_owned()));
        self
    }

    /// Runs it as `user` through `runuser`.
    #[must_use]
    pub fn as_user(mut self, user: User) -> Cmd {
        self.as_user = Some(user);
        self
    }

    /// Runs it in `dir`.
    #[must_use]
    pub fn cwd(mut self, dir: impl Into<PathBuf>) -> Cmd {
        self.cwd = Some(dir.into());
        self
    }

    /// The program and arguments actually executed: with `as_user`,
    /// `/usr/sbin/runuser -u <user> -- <prog> <args…>`. `FakeSys` keys its
    /// map on this.
    pub fn argv(&self) -> (&'static str, Vec<OsString>) {
        match &self.as_user {
            None => (self.prog, self.args.clone()),
            Some(u) => {
                let mut v: Vec<OsString> = vec![
                    "-u".into(),
                    u.as_str().into(),
                    "--".into(),
                    self.prog.into(),
                ];
                v.extend(self.args.iter().cloned());
                (RUNUSER, v)
            }
        }
    }
}

/// A finished command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// The exit code; killed by a signal: 128 + the signal.
    pub status: i32,
    /// stdout, at most `out_cap` bytes.
    pub stdout: Vec<u8>,
    /// stderr, at most `out_cap` bytes.
    pub stderr: Vec<u8>,
    /// Either stream was longer than `out_cap`.
    pub truncated: bool,
}

impl Output {
    /// Exit 0 with this stdout (for fakes and tests).
    pub fn ok(stdout: impl Into<Vec<u8>>) -> Output {
        Output {
            status: 0,
            stdout: stdout.into(),
            ..Output::default()
        }
    }

    /// This exit code with this stderr (for fakes and tests).
    pub fn failed(status: i32, stderr: impl Into<Vec<u8>>) -> Output {
        Output {
            status,
            stderr: stderr.into(),
            ..Output::default()
        }
    }

    /// Exited 0.
    pub fn success(&self) -> bool {
        self.status == 0
    }
}

/// Why a command didn't finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecError {
    /// The program doesn't exist (or, in `FakeSys`, isn't mapped).
    NotFound,
    /// It ran past its timeout and was killed.
    Timeout,
    /// It couldn't be started (not absolute, not executable, a pipe
    /// failure, …).
    Spawn,
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ExecError::NotFound => "not found",
            ExecError::Timeout => "timed out",
            ExecError::Spawn => "could not start",
        })
    }
}

impl std::error::Error for ExecError {}

/// Runs `cmd` (see the module docs).
pub fn run(cmd: &Cmd) -> Result<Output, ExecError> {
    if !cmd.prog.starts_with('/') {
        return Err(ExecError::Spawn);
    }
    let start = Instant::now();
    let deadline = start.checked_add(cmd.timeout).ok_or(ExecError::Spawn)?;
    let (prog, args) = cmd.argv();
    let mut c = Command::new(prog);
    c.args(&args).env_clear();
    for (k, v) in FIXED_ENV {
        c.env(k, v);
    }
    for (k, v) in &cmd.env_extra {
        c.env(k, v);
    }
    if let Some(d) = &cmd.cwd {
        c.current_dir(d);
    }
    c.stdin(if cmd.stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    // Its own process group: a timeout signals every process it made.
    .process_group(0);
    let mut child = c.spawn().map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => ExecError::NotFound,
        _ => ExecError::Spawn,
    })?;

    if let (Some(bytes), Some(mut w)) = (cmd.stdin.clone(), child.stdin.take()) {
        // A child that exits without reading gives EPIPE: not our failure.
        thread::spawn(move || {
            let _ = w.write_all(&bytes);
        });
    }
    let (tx, rx) = mpsc::channel::<(bool, Vec<u8>, bool)>();
    let mut readers = 0u8;
    if let Some(r) = child.stdout.take() {
        spawn_drain(r, cmd.out_cap, true, tx.clone());
        readers = 1;
    }
    if let Some(r) = child.stderr.take() {
        spawn_drain(r, cmd.out_cap, false, tx);
        readers = readers.saturating_add(1);
    }

    let status = match wait_until(&mut child, deadline) {
        Some(s) => s,
        None => {
            kill(&mut child);
            return Err(ExecError::Timeout);
        }
    };

    // The pipes close when every process holding them exits; a leftover
    // grandchild past the deadline is a timeout too.
    let mut out = Output {
        status: exit_code(status),
        ..Output::default()
    };
    for _ in 0..readers {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok((is_out, buf, trunc)) => {
                if is_out {
                    out.stdout = buf;
                } else {
                    out.stderr = buf;
                }
                out.truncated |= trunc;
            }
            Err(_) => {
                signal_group(&child, Signal::KILL);
                return Err(ExecError::Timeout);
            }
        }
    }
    Ok(out)
}

fn spawn_drain<R: Read + Send + 'static>(
    r: R,
    cap: usize,
    is_out: bool,
    tx: mpsc::Sender<(bool, Vec<u8>, bool)>,
) {
    thread::spawn(move || {
        let (buf, trunc) = drain(r, cap);
        let _ = tx.send((is_out, buf, trunc));
    });
}

/// Reads `r` to its end, keeping at most `cap` bytes.
fn drain(mut r: impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(cap.saturating_sub(buf.len()));
                if let Some(s) = chunk.get(..take) {
                    buf.extend_from_slice(s);
                }
                if take < n {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    (buf, truncated)
}

/// Waits for the child until `deadline`; `None` on a timeout.
fn wait_until(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(s)) => return Some(s),
            Ok(None) => {}
            // Can't wait on it any more: treat as hung, the caller kills.
            Err(_) => return None,
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        thread::sleep(POLL.min(deadline.saturating_duration_since(now)));
    }
}

/// SIGTERM to the group, then SIGKILL after [`KILL_GRACE`]; reaps.
fn kill(child: &mut Child) {
    signal_group(child, Signal::TERM);
    let grace = Instant::now().checked_add(KILL_GRACE);
    let exited = grace.and_then(|g| wait_until(child, g)).is_some();
    // The group may hold more than the child: SIGKILL it either way.
    signal_group(child, Signal::KILL);
    if !exited {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn signal_group(child: &Child, sig: Signal) {
    // The group id is the child's pid (process_group(0)). ESRCH (all gone)
    // is fine.
    let _ = kill_process_group(Pid::from_child(child), sig);
}

fn exit_code(s: ExitStatus) -> i32 {
    s.code()
        .or_else(|| s.signal().and_then(|n| n.checked_add(128)))
        .unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    #[test]
    fn exec_timeout_kills() {
        let t0 = Instant::now();
        let r = run(&Cmd::new("/bin/sleep")
            .arg("5")
            .timeout(Duration::from_millis(200)));
        assert_eq!(r, Err(ExecError::Timeout));
        let took = t0.elapsed();
        assert!(took < Duration::from_secs(11), "took {took:?}");
        // SIGTERM is enough for sleep: well before its 5 s.
        assert!(took < Duration::from_secs(4), "took {took:?}");
    }

    #[test]
    fn exec_timeout_sigkills_a_term_ignorer() {
        // Ignores SIGTERM: the SIGKILL after the grace ends it.
        let t0 = Instant::now();
        let r = run(&Cmd::new("/bin/sh")
            .args(["-c", "trap '' TERM; sleep 30"])
            .timeout(Duration::from_millis(200)));
        assert_eq!(r, Err(ExecError::Timeout));
        let took = t0.elapsed();
        assert!(
            took >= KILL_GRACE && took < Duration::from_secs(20),
            "took {took:?}"
        );
    }

    #[test]
    fn exec_env_is_clean() {
        let out = run(&Cmd::new("/usr/bin/env")).unwrap();
        assert_eq!(out.status, 0);
        let mut lines: Vec<String> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        lines.sort();
        assert_eq!(
            lines,
            ["LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"]
        );

        let out = run(&Cmd::new("/usr/bin/env").env("DEBIAN_FRONTEND", "noninteractive")).unwrap();
        let mut lines: Vec<String> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        lines.sort();
        assert_eq!(
            lines,
            [
                "DEBIAN_FRONTEND=noninteractive",
                "LANG=C",
                "LC_ALL=C",
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin"
            ]
        );
    }

    #[test]
    fn exec_output_capped_and_drained() {
        // 1 MiB on stdout, cap 1000: the child isn't blocked, exit 0.
        let out = run(&Cmd::new("/bin/sh")
            .args(["-c", "head -c 1048576 /dev/zero; echo err >&2"])
            .out_cap(1000)
            .timeout(Duration::from_secs(20)))
        .unwrap();
        assert_eq!(out.status, 0);
        assert_eq!(out.stdout.len(), 1000);
        assert_eq!(out.stderr, b"err\n");
        assert!(out.truncated);
    }

    #[test]
    fn exec_stdin_status_and_errors() {
        let out = run(&Cmd::new("/bin/cat").stdin(b"hello".to_vec())).unwrap();
        assert_eq!(
            (out.status, out.stdout.as_slice(), out.truncated),
            (0, &b"hello"[..], false)
        );
        let out = run(&Cmd::new("/bin/sh").args(["-c", "exit 7"])).unwrap();
        assert_eq!(out.status, 7);
        let out = run(&Cmd::new("/bin/sh").args(["-c", "kill -9 $$"])).unwrap();
        assert_eq!(out.status, 137);
        assert_eq!(
            run(&Cmd::new("/nonexistent/prog")),
            Err(ExecError::NotFound)
        );
        assert_eq!(run(&Cmd::new("sh")), Err(ExecError::Spawn));
        let out = run(&Cmd::new("/bin/pwd").cwd("/")).unwrap();
        assert_eq!(out.stdout, b"/\n");
    }

    #[test]
    fn exec_as_user_prefixes_runuser() {
        let c = Cmd::new("/usr/bin/id")
            .arg("-u")
            .as_user(User::new("pc-op").unwrap());
        let (p, a) = c.argv();
        assert_eq!(p, RUNUSER);
        assert_eq!(
            a,
            ["-u", "pc-op", "--", "/usr/bin/id", "-u"].map(OsString::from)
        );
        assert!(
            User::new("Root").is_none() && User::new("").is_none() && User::new("a b").is_none()
        );
        assert!(User::new(&"a".repeat(33)).is_none() && User::new(&"a".repeat(32)).is_some());
        // Debug never shows stdin's bytes.
        let d = format!("{:?}", Cmd::new("/bin/cat").stdin(b"s3cret".to_vec()));
        assert!(!d.contains("s3cret"));
    }
}
