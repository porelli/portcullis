//! The clean command runner (plan "Global Constraints: Commands").
//!
//! Every external command runs by absolute path with an emptied
//! environment plus [`FIXED_ENV`] (and the command's own `env_extra`,
//! static names only), stdin piped or `/dev/null`, stdout and stderr read
//! up to `out_cap` bytes each (the rest is read and discarded, so the
//! child never blocks on a full pipe; `truncated` says so), and a timeout:
//! SIGTERM to the child's process group, then SIGKILL after
//! [`KILL_GRACE`]. With [`Cmd::stop_at_cap`], a stdout past `out_cap`
//! instead ends the run: reading stops, the group gets SIGTERM, the grace,
//! SIGKILL (the same signalling rules as below), and the output so far is
//! returned truncated, with the signal's status. Threads for the pipes,
//! no async runtime. A command line is never built from a string an input
//! file supplied: `prog` is a static path or a config path
//! (`<checkout>/portcullis`), the env names are `&'static str`, arguments
//! come from config and enums.
//!
//! **Process groups and reaping.** The child leads its own process group.
//! The group is only ever signalled while the leader is unreaped (alive or
//! a zombie), so its pgid can't have been reused: the runner observes the
//! exit with `waitid(WEXITED|WNOWAIT|WNOHANG)`, which leaves the zombie in
//! place, SIGKILLs the group (whatever the command left behind: a package
//! manager's helpers), and only then reaps. [`Leader`] holds that rule in
//! the types: `signal` borrows it, `reap` consumes it.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{kill_process_group, waitid, Pid, Signal, WaitId, WaitIdOptions};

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
/// After the leader exits: how long the pipes may stay open before the
/// group is killed, then how long after the kill.
const PIPE_GRACE: Duration = Duration::from_secs(2);
const PIPE_GRACE_AFTER_KILL: Duration = Duration::from_secs(1);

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
    /// The program, an absolute path: a static one ([`Cmd::new`]) or one
    /// from config ([`Cmd::owned`]). Both runners refuse a relative one
    /// ([`ExecError::Spawn`]).
    pub prog: Cow<'static, str>,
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
    /// A stdout past `out_cap` ends the run (see the module docs) instead
    /// of being read and discarded until the command exits.
    pub stop_at_cap: bool,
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
            .field("stop_at_cap", &self.stop_at_cap)
            .finish()
    }
}

impl Cmd {
    /// `prog` with no arguments, stdin `/dev/null`, [`DEFAULT_TIMEOUT`],
    /// [`DEFAULT_OUT_CAP`].
    pub fn new(prog: &'static str) -> Cmd {
        Cmd::with_prog(Cow::Borrowed(prog))
    }

    /// Like [`Cmd::new`] for a path from config (e.g.
    /// `<checkout>/portcullis`, always run [`Cmd::as_user`]).
    pub fn owned(prog: impl Into<String>) -> Cmd {
        Cmd::with_prog(Cow::Owned(prog.into()))
    }

    fn with_prog(prog: Cow<'static, str>) -> Cmd {
        Cmd {
            prog,
            args: Vec::new(),
            stdin: None,
            timeout: DEFAULT_TIMEOUT,
            out_cap: DEFAULT_OUT_CAP,
            env_extra: Vec::new(),
            as_user: None,
            cwd: None,
            stop_at_cap: false,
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

    /// Ends the run once stdout passes `out_cap` (the output so far,
    /// truncated, is the result) instead of draining it to the end.
    #[must_use]
    pub fn stop_at_cap(mut self) -> Cmd {
        self.stop_at_cap = true;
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
    pub fn argv(&self) -> (&str, Vec<OsString>) {
        match &self.as_user {
            None => (&self.prog, self.args.clone()),
            Some(u) => {
                let mut v: Vec<OsString> = vec![
                    "-u".into(),
                    u.as_str().into(),
                    "--".into(),
                    self.prog.as_ref().into(),
                ];
                v.extend(self.args.iter().cloned());
                (RUNUSER, v)
            }
        }
    }

    /// The checks both runners make before anything runs: `prog` absolute,
    /// no `env_extra` name that [`FIXED_ENV`] already sets (it would
    /// override `PATH` or the locale), no `env_extra` name twice.
    pub fn check(&self) -> Result<(), ExecError> {
        if !self.prog.starts_with('/') {
            return Err(ExecError::Spawn);
        }
        for (i, (k, _)) in self.env_extra.iter().enumerate() {
            let fixed = FIXED_ENV.iter().any(|(f, _)| f == k);
            let twice = self
                .env_extra
                .iter()
                .skip(i.saturating_add(1))
                .any(|(o, _)| o == k);
            if fixed || twice || k.is_empty() || k.contains(['=', '\0']) {
                return Err(ExecError::Spawn);
            }
        }
        Ok(())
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
    /// stdout alone was longer than `out_cap` (what [`Cmd::stop_at_cap`]
    /// stops on; a long stderr never sets it).
    pub stdout_truncated: bool,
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
    /// failure, a refused env name, …), or its leader was lost: reaped
    /// elsewhere (`ECHILD`) or not observable, so it was never signalled.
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
    cmd.check()?;
    let deadline = Instant::now()
        .checked_add(cmd.timeout)
        .ok_or(ExecError::Spawn)?;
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
    let capped = Arc::new(AtomicBool::new(false));
    let mut readers = 0u8;
    if let Some(r) = child.stdout.take() {
        let stop = cmd.stop_at_cap.then(|| Arc::clone(&capped));
        spawn_drain(r, cmd.out_cap, true, tx.clone(), stop);
        readers = 1;
    }
    if let Some(r) = child.stderr.take() {
        spawn_drain(r, cmd.out_cap, false, tx, None);
        readers = readers.saturating_add(1);
    }
    let leader = Leader::new(child);

    match leader.exited_by(deadline, Some(&capped)) {
        Wait::Exited => {}
        // Reaped behind our back (ECHILD) or unobservable: no signal, no
        // reap, never a fake success.
        Wait::Lost => return Err(ExecError::Spawn),
        // Stop at cap: stdout stopped being read. TERM, the grace (bounded
        // by the deadline), then the normal path below, which KILLs the
        // group while the leader is unreaped and reaps it.
        Wait::Running if capped.load(Ordering::SeqCst) => {
            if !leader.signal(Signal::TERM) {
                return Err(ExecError::Spawn);
            }
            let grace = Instant::now()
                .checked_add(KILL_GRACE)
                .map_or(deadline, |g| g.min(deadline));
            if leader.exited_by(grace, None) == Wait::Lost {
                return Err(ExecError::Spawn);
            }
        }
        Wait::Running => {
            // Timed out: TERM, the grace, KILL, all while unreaped; the
            // readers are left to finish on their own once the pipes close.
            if !leader.signal(Signal::TERM) {
                return Err(ExecError::Spawn);
            }
            let grace = Instant::now().checked_add(KILL_GRACE).unwrap_or(deadline);
            if leader.exited_by(grace, None) == Wait::Lost || !leader.signal(Signal::KILL) {
                return Err(ExecError::Spawn);
            }
            let _ = leader.reap();
            return Err(ExecError::Timeout);
        }
    }

    // The leader exited (a zombie, still holding the pgid). Collect the
    // pipes; whatever it left in its group is killed before the reap.
    let mut out = Output::default();
    let mut got = 0u8;
    let mut collect = |wait: Duration, out: &mut Output| {
        let until = Instant::now().checked_add(wait);
        while got < readers {
            let left = until.map_or(Duration::ZERO, |u| {
                u.saturating_duration_since(Instant::now())
            });
            match rx.recv_timeout(left) {
                Ok((is_out, buf, trunc)) => {
                    if is_out {
                        out.stdout = buf;
                    } else {
                        out.stderr = buf;
                    }
                    out.truncated |= trunc;
                    out.stdout_truncated |= is_out && trunc;
                    got = got.saturating_add(1);
                }
                Err(_) => return false,
            }
        }
        true
    };
    let done = collect(PIPE_GRACE, &mut out);
    if !leader.signal(Signal::KILL) {
        return Err(ExecError::Spawn);
    }
    let done = done || collect(PIPE_GRACE_AFTER_KILL, &mut out);
    let status = leader.reap();
    match (done, status) {
        (true, Some(s)) => {
            out.status = exit_code(s);
            Ok(out)
        }
        // A pipe held open by a process outside the group (it called
        // setsid), or the status lost: the output is incomplete.
        _ => Err(ExecError::Timeout),
    }
}

/// The child, unreaped. The group is signalled only through
/// [`Leader::signal`], which needs the leader unreaped (alive or a
/// zombie: either way its pid, and so the pgid, can't be reused);
/// [`Leader::reap`] consumes it.
struct Leader {
    child: Child,
    pid: Pid,
}

/// What `waitid(WNOWAIT)` says about the leader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// Still running.
    Running,
    /// Exited, unreaped (a zombie: it still holds its pid and pgid).
    Exited,
    /// Not our unreaped child any more (`ECHILD`: reaped elsewhere) or not
    /// observable: never signalled, never reaped.
    Lost,
}

impl Leader {
    fn new(child: Child) -> Leader {
        let pid = Pid::from_child(&child);
        Leader { child, pid }
    }

    /// The leader's state, without reaping it (`WNOWAIT`).
    fn state(&self) -> Wait {
        let opts = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
        loop {
            return match waitid(WaitId::Pid(self.pid), opts) {
                Ok(Some(_)) => Wait::Exited,
                Ok(None) => Wait::Running,
                Err(rustix::io::Errno::INTR) => continue,
                // ECHILD: reaped by someone else, the pid (and pgid) may be
                // reused. Any other error: we can't prove it unreaped.
                // Either way it must never be signalled.
                Err(_) => Wait::Lost,
            };
        }
    }

    /// Polls until the leader has exited (left as a zombie) or is lost, or
    /// `deadline` passes or `stop` is set (`Running`).
    fn exited_by(&self, deadline: Instant, stop: Option<&AtomicBool>) -> Wait {
        loop {
            let w = self.state();
            let now = Instant::now();
            let stopped = stop.is_some_and(|s| s.load(Ordering::SeqCst));
            if w != Wait::Running || now >= deadline || stopped {
                return w;
            }
            thread::sleep(POLL.min(deadline.saturating_duration_since(now)));
        }
    }

    /// Signals the leader's whole group, only after checking (`waitid
    /// WNOWAIT`) that the leader is still unreaped, alive or a zombie: then
    /// its pid, and so the pgid, can't have been reused. False (nothing
    /// sent) when the leader is lost. ESRCH from the kill (all gone) is
    /// fine.
    fn signal(&self, sig: Signal) -> bool {
        if self.state() == Wait::Lost {
            return false;
        }
        let _ = kill_process_group(self.pid, sig);
        true
    }

    /// Reaps the leader (after a SIGKILL of the group, this returns
    /// promptly).
    fn reap(mut self) -> Option<ExitStatus> {
        self.child.wait().ok()
    }
}

fn spawn_drain<R: Read + Send + 'static>(
    r: R,
    cap: usize,
    is_out: bool,
    tx: mpsc::Sender<(bool, Vec<u8>, bool)>,
    stop: Option<Arc<AtomicBool>>,
) {
    thread::spawn(move || {
        let (buf, trunc) = drain(r, cap, stop.is_some());
        // The pipe's read end closes here (a writer then gets EPIPE).
        if trunc {
            if let Some(s) = &stop {
                s.store(true, Ordering::SeqCst);
            }
        }
        let _ = tx.send((is_out, buf, trunc));
    });
}

/// Reads `r` to its end, keeping at most `cap` bytes; with `stop`, stops
/// reading once past the cap.
fn drain(mut r: impl Read, cap: usize, stop: bool) -> (Vec<u8>, bool) {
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
                    if stop {
                        break;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    (buf, truncated)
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
        // Err(Timeout) is the kill (sleep's own end would be Ok). SIGTERM
        // is enough for sleep: the only slower way out is the SIGKILL after
        // KILL_GRACE, so that is the bound, not a guess at the scheduler.
        let t0 = Instant::now();
        let r = run(&Cmd::new("/bin/sleep")
            .arg("60")
            .timeout(Duration::from_millis(200)));
        assert_eq!(r, Err(ExecError::Timeout));
        let took = t0.elapsed();
        assert!(took < KILL_GRACE, "took {took:?}");
    }

    #[test]
    fn exec_timeout_sigkills_a_term_ignorer() {
        // Ignores SIGTERM: the SIGKILL after the grace ends it. The shell
        // sets the trap, then makes `armed`: a SIGTERM that came before the
        // trap (a slow shell start under load reaches the 200 ms timeout
        // first: 6 in 80 stressed runs) kills it before `armed` exists, and
        // that run didn't test the ignorer, so it runs again with twice
        // the timeout. A run with `armed` must have needed the SIGKILL.
        let dir = tempfile::tempdir().unwrap();
        let armed = dir.path().join("armed");
        let script = format!("trap '' TERM; : > '{}'; sleep 30", armed.display());
        let mut timeout = Duration::from_millis(200);
        for _ in 0..6 {
            let t0 = Instant::now();
            let r = run(&Cmd::new("/bin/sh")
                .args(["-c", script.as_str()])
                .timeout(timeout));
            assert_eq!(r, Err(ExecError::Timeout));
            let took = t0.elapsed();
            if !armed.exists() {
                timeout = timeout.saturating_mul(2);
                continue;
            }
            assert!(
                took >= KILL_GRACE && took < Duration::from_secs(20),
                "took {took:?}"
            );
            return;
        }
        panic!("the shell never set its TERM trap before the timeout (last {timeout:?})");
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
        assert!(out.stdout_truncated);
        // A long stderr alone: truncated, stdout whole.
        let out = run(&Cmd::new("/bin/sh")
            .args(["-c", "echo out; head -c 1048576 /dev/zero >&2"])
            .out_cap(1000)
            .stop_at_cap()
            .timeout(Duration::from_secs(20)))
        .unwrap();
        assert_eq!((out.status, out.stdout.as_slice()), (0, &b"out\n"[..]));
        assert!(out.truncated);
        assert!(!out.stdout_truncated);
    }

    #[test]
    fn exec_stop_at_cap_ends_an_endless_writer() {
        // Without the mode, an endless writer runs into the timeout.
        let endless = || {
            Cmd::new("/bin/sh")
                .args([
                    "-c",
                    "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done",
                ])
                .out_cap(100_000)
        };
        let r = run(&endless().timeout(Duration::from_millis(500)));
        assert_eq!(r, Err(ExecError::Timeout));
        // With it: the cap ends the run, the output so far is returned,
        // truncated, with the signal's status; well before the timeout.
        let t0 = Instant::now();
        let out = run(&endless().stop_at_cap().timeout(Duration::from_secs(20))).unwrap();
        assert!(out.truncated);
        assert_eq!(out.stdout.len(), 100_000);
        assert!(out.stdout.starts_with(b"xxxx"));
        assert!(out.status > 128, "{}", out.status);
        // The shell went on the cap's SIGTERM (143) or on the SIGPIPE of
        // the closed reader (141), never the SIGKILL after the grace (137);
        // KILL_GRACE bounds the time for the same reason.
        assert!(matches!(out.status, 141 | 143), "{}", out.status);
        assert!(t0.elapsed() < KILL_GRACE, "{:?}", t0.elapsed());
        // Its whole group goes too.
        let out = run(&Cmd::new("/bin/sh")
            .args([
                "-c",
                "sleep 30 >/dev/null 2>&1 & echo $!; while :; do echo yyyyyyyyyyyyyyyyyyyyyyy; done",
            ])
            .out_cap(50_000)
            .stop_at_cap()
            .timeout(Duration::from_secs(20)))
        .unwrap();
        assert!(out.truncated);
        let pid: i32 = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(gone(pid), "grandchild {pid} survived");
        // Under the cap: a normal run.
        let out = run(&Cmd::new("/bin/sh")
            .args(["-c", "echo hi; exit 3"])
            .stop_at_cap())
        .unwrap();
        assert_eq!(
            (out.status, out.stdout.as_slice(), out.truncated),
            (3, &b"hi\n"[..], false)
        );
        // A writer that also exceeds the timeout before the cap: Timeout.
        let r = run(&Cmd::new("/bin/sleep")
            .arg("5")
            .stop_at_cap()
            .timeout(Duration::from_millis(200)));
        assert_eq!(r, Err(ExecError::Timeout));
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

    /// The process is gone (or, under a PID 1 that doesn't reap, a zombie).
    fn gone(pid: i32) -> bool {
        let Some(p) = Pid::from_raw(pid) else {
            return false;
        };
        for _ in 0..200 {
            if rustix::process::test_kill_process(p).is_err() {
                return true;
            }
            #[cfg(target_os = "linux")]
            if let Ok(st) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                if st
                    .rsplit(')')
                    .next()
                    .is_some_and(|r| r.trim_start().starts_with('Z'))
                {
                    return true;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn exec_kills_what_the_leader_left_in_its_group() {
        // The leader exits at once, leaving a grandchild (detached from the
        // pipes) in its group: the group is SIGKILLed while the leader is
        // still an unreaped zombie, then the leader is reaped.
        let t0 = Instant::now();
        let out =
            run(&Cmd::new("/bin/sh").args(["-c", "sleep 30 >/dev/null 2>&1 & echo $!"])).unwrap();
        assert_eq!(out.status, 0);
        let pid: i32 = String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(gone(pid), "grandchild {pid} survived");
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    }

    #[test]
    fn exec_pipe_holder_gets_a_fixed_grace_not_a_timeout() {
        // The grandchild keeps stdout open: after the leader's exit the
        // pipes get PIPE_GRACE (not the remaining 60 s budget), then the
        // group is killed and the output is returned, not a Timeout.
        let t0 = Instant::now();
        let out = run(&Cmd::new("/bin/sh").args(["-c", "sleep 30 & echo $!"])).unwrap();
        let took = t0.elapsed();
        assert_eq!(out.status, 0);
        let pid: i32 = String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(gone(pid), "grandchild {pid} survived");
        assert!(
            took >= PIPE_GRACE && took < Duration::from_secs(6),
            "took {took:?}"
        );
    }

    #[test]
    fn exec_leader_reaped_elsewhere_is_lost_and_never_signalled() {
        // A leader reaped behind the Leader's back (a plain waitid without
        // WNOWAIT, as another waiter would): ECHILD → Lost, and signal()
        // sends nothing.
        let child = Command::new("/bin/sh")
            .args(["-c", "exit 3"])
            .process_group(0)
            .spawn()
            .unwrap();
        let leader = Leader::new(child);
        let st = waitid(WaitId::Pid(leader.pid), WaitIdOptions::EXITED).unwrap();
        assert!(st.is_some());
        let soon = Instant::now().checked_add(Duration::from_secs(1)).unwrap();
        assert_eq!(leader.exited_by(soon, None), Wait::Lost);
        assert_eq!(leader.state(), Wait::Lost);
        assert!(!leader.signal(Signal::KILL));

        // A live leader: Running, signalled; a zombie: Exited, signalled.
        let child = Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let leader = Leader::new(child);
        assert_eq!(leader.state(), Wait::Running);
        assert!(leader.signal(Signal::KILL));
        let soon = Instant::now().checked_add(Duration::from_secs(5)).unwrap();
        assert_eq!(leader.exited_by(soon, None), Wait::Exited);
        assert!(leader.signal(Signal::KILL));
        assert!(leader.reap().is_some());
    }

    #[test]
    fn exec_refuses_relative_prog_and_fixed_env_names() {
        assert_eq!(run(&Cmd::owned("bin/sh")), Err(ExecError::Spawn));
        assert_eq!(
            run(&Cmd::new("/usr/bin/env").env("PATH", "/tmp")),
            Err(ExecError::Spawn)
        );
        assert_eq!(
            run(&Cmd::new("/usr/bin/env").env("LANG", "en")),
            Err(ExecError::Spawn)
        );
        assert_eq!(
            run(&Cmd::new("/usr/bin/env").env("X", "1").env("X", "2")),
            Err(ExecError::Spawn)
        );
        assert_eq!(
            run(&Cmd::new("/usr/bin/env").env("A=B", "1")),
            Err(ExecError::Spawn)
        );
        let out = run(&Cmd::owned(String::from("/bin/echo")).arg("hi")).unwrap();
        assert_eq!(out.stdout, b"hi\n");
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
