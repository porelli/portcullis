//! A fake host for tests (`#[cfg(any(test, feature = "test-hooks"))]`).
//!
//! Commands are served from a map keyed by the executed argv
//! ([`Cmd::argv`]: with `as_user` that is `/usr/sbin/runuser -u <user> --
//! <prog> <args…>`); an unmapped command fails closed with
//! [`ExecError::NotFound`] and is still recorded; a command [`Cmd::check`]
//! refuses (a relative prog, a fixed env name) is [`ExecError::Spawn`],
//! recorded too. Every call is recorded
//! in order; the clock is settable; `reboot()` calls are counted.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};

use crate::exec::{Cmd, ExecError, Output};
use crate::sys::{FsEvent, Space, Sys};

type Key = (String, Vec<OsString>);

/// A test's command responder ([`FakeSys::respond`]): `Some` answers the
/// command, `None` leaves it to the map.
pub type Responder = Arc<dyn Fn(&Cmd) -> Option<Result<Output, ExecError>> + Send + Sync>;

/// A test's filesystem hook ([`FakeSys::on_fs`]), run at each
/// [`Sys::fs_event`] after it is logged.
pub type FsHook = Arc<dyn Fn(&FsEvent<'_>) + Send + Sync>;

/// The fake host. All setters take `&self` (interior mutability), so a
/// test can change it while code under test holds `&dyn Sys`.
#[derive(Debug)]
pub struct FakeSys {
    root: PathBuf,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    now: Timestamp,
    boot_id: Option<String>,
    euid: u32,
    uname: Option<String>,
    spaces: HashMap<PathBuf, Space>,
    devs: HashMap<PathBuf, u64>,
    commands: HashMap<Key, Result<Output, ExecError>>,
    calls: Vec<Cmd>,
    reboots: usize,
    reboot_fails: bool,
    fs_events: Vec<String>,
    sleeps: usize,
    mountinfo: Option<String>,
    hooks: Hooks,
}

/// The closures (no `Debug`).
#[derive(Default, Clone)]
struct Hooks {
    responder: Option<Responder>,
    fs: Option<FsHook>,
}

impl std::fmt::Debug for Hooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hooks")
            .field("responder", &self.responder.is_some())
            .field("fs", &self.fs.is_some())
            .finish()
    }
}

fn key(cmd: &Cmd) -> Key {
    let (p, a) = cmd.argv();
    (p.to_owned(), a)
}

/// [`FakeSys`]'s default `mountinfo`: the root mount only.
const ROOT_MOUNT: &str = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n";

impl FakeSys {
    /// A fake host rooted at `root` (a temp dir) with the clock at `now`,
    /// euid 0, boot id `00…01`, uname `6.1.0-test`, no filesystems and no
    /// commands.
    pub fn new(root: &Path, now: Timestamp) -> FakeSys {
        FakeSys {
            root: root.to_owned(),
            state: Mutex::new(State {
                now,
                boot_id: Some("0".repeat(31) + "1"),
                euid: 0,
                uname: Some("6.1.0-test".to_owned()),
                spaces: HashMap::new(),
                devs: HashMap::new(),
                commands: HashMap::new(),
                calls: Vec::new(),
                reboots: 0,
                reboot_fails: false,
                fs_events: Vec::new(),
                sleeps: 0,
                mountinfo: Some(ROOT_MOUNT.to_owned()),
                hooks: Hooks::default(),
            }),
        }
    }

    fn st(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets the clock.
    pub fn set_now(&self, t: Timestamp) {
        self.st().now = t;
    }

    /// Moves the clock (saturating at jiff's range).
    pub fn advance(&self, d: SignedDuration) {
        let mut s = self.st();
        s.now = s.now.saturating_add(d).unwrap_or(s.now);
    }

    /// Sets the boot id (`None`: `boot_id()` fails).
    pub fn set_boot_id(&self, id: Option<&str>) {
        self.st().boot_id = id.map(str::to_owned);
    }

    /// Sets what `mountinfo()` answers (`None`: it fails). The default is
    /// one line, the real root mount `/` (outside the fake root).
    pub fn set_mountinfo(&self, text: Option<String>) {
        self.st().mountinfo = text;
    }

    /// Sets the euid.
    pub fn set_euid(&self, euid: u32) {
        self.st().euid = euid;
    }

    /// Sets the kernel release (`None`: `uname_release()` fails).
    pub fn set_uname(&self, release: Option<&str>) {
        self.st().uname = release.map(str::to_owned);
    }

    /// Sets the filesystem `statvfs(path)` answers (other paths fail).
    pub fn set_space(&self, path: &Path, space: Space) {
        self.st().spaces.insert(path.to_owned(), space);
    }

    /// Sets the device id `same_filesystem` compares for `path` (paths
    /// without one are missing: `NotFound`).
    pub fn set_dev(&self, path: &Path, dev: u64) {
        self.st().devs.insert(path.to_owned(), dev);
    }

    /// Maps a command (by its executed argv, [`Cmd::argv`]) to an outcome.
    pub fn on(&self, prog: &str, args: &[&str], out: Result<Output, ExecError>) {
        let k = (prog.to_owned(), args.iter().map(OsString::from).collect());
        self.st().commands.insert(k, out);
    }

    /// Maps `cmd`'s argv to an outcome.
    pub fn on_cmd(&self, cmd: &Cmd, out: Result<Output, ExecError>) {
        self.st().commands.insert(key(cmd), out);
    }

    /// Every command run so far, in order (mapped or not).
    pub fn calls(&self) -> Vec<Cmd> {
        self.st().calls.clone()
    }

    /// The executed argv of every command run so far, as strings
    /// (`prog arg …`), for compact assertions.
    pub fn call_lines(&self) -> Vec<String> {
        self.st()
            .calls
            .iter()
            .map(|c| {
                let (p, a) = c.argv();
                let mut s = p.to_owned();
                for x in a {
                    s.push(' ');
                    s.push_str(&x.to_string_lossy());
                }
                s
            })
            .collect()
    }

    /// How many times `reboot()` was called (failed calls included).
    pub fn reboots(&self) -> usize {
        self.st().reboots
    }

    /// Makes `reboot()` fail (it is still counted).
    pub fn set_reboot_fails(&self, fails: bool) {
        self.st().reboot_fails = fails;
    }

    /// Answers commands with `f` first (a simulated package manager or
    /// systemd); what it leaves (`None`) goes to the map.
    pub fn respond(
        &self,
        f: impl Fn(&Cmd) -> Option<Result<Output, ExecError>> + Send + Sync + 'static,
    ) {
        self.st().hooks.responder = Some(Arc::new(f));
    }

    /// Runs `f` at every [`Sys::fs_event`] (after it is logged).
    pub fn on_fs(&self, f: impl Fn(&FsEvent<'_>) + Send + Sync + 'static) {
        self.st().hooks.fs = Some(Arc::new(f));
    }

    /// Every [`Sys::fs_event`] so far: `rm <path>`, `rmdir <path>`,
    /// `write <path>`, `mkdir <path>`.
    pub fn fs_events(&self) -> Vec<String> {
        self.st().fs_events.clone()
    }

    /// Forgets the logged commands and filesystem events.
    pub fn clear_log(&self) {
        let mut s = self.st();
        s.calls.clear();
        s.fs_events.clear();
    }

    /// How many times `sleep()` was called.
    pub fn sleeps(&self) -> usize {
        self.st().sleeps
    }
}

impl Sys for FakeSys {
    fn root(&self) -> &Path {
        &self.root
    }

    fn now(&self) -> Timestamp {
        self.st().now
    }

    fn boot_id(&self) -> io::Result<String> {
        self.st()
            .boot_id
            .clone()
            .ok_or_else(|| io::Error::other("no boot id"))
    }

    fn euid(&self) -> u32 {
        self.st().euid
    }

    fn run(&self, cmd: &Cmd) -> Result<Output, ExecError> {
        let responder = {
            let mut s = self.st();
            s.calls.push(cmd.clone());
            s.hooks.responder.clone()
        };
        // The real runner's checks first: a relative prog or a fixed env
        // name is Spawn, mapped or not.
        cmd.check()?;
        // Called without the lock: a responder may use the FakeSys.
        if let Some(out) = responder.and_then(|f| f(cmd)) {
            return out;
        }
        self.st()
            .commands
            .get(&key(cmd))
            .cloned()
            .unwrap_or(Err(ExecError::NotFound))
    }

    fn reboot(&self) -> io::Result<()> {
        let mut s = self.st();
        s.reboots = s.reboots.saturating_add(1);
        if s.reboot_fails {
            Err(io::Error::other("reboot failed"))
        } else {
            Ok(())
        }
    }

    fn statvfs(&self, path: &Path) -> io::Result<Space> {
        self.st()
            .spaces
            .get(path)
            .copied()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn same_filesystem(&self, a: &Path, b: &Path) -> io::Result<bool> {
        let s = self.st();
        let dev = |p: &Path| {
            s.devs
                .get(p)
                .copied()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        };
        Ok(dev(a)? == dev(b)?)
    }

    fn uname_release(&self) -> io::Result<String> {
        self.st()
            .uname
            .clone()
            .ok_or_else(|| io::Error::other("no uname"))
    }

    fn sleep(&self, d: Duration) {
        let mut s = self.st();
        s.sleeps = s.sleeps.saturating_add(1);
        let d = SignedDuration::try_from(d).unwrap_or(SignedDuration::MAX);
        s.now = s.now.saturating_add(d).unwrap_or(s.now);
    }

    fn own_ids(&self) -> (u32, u32) {
        (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        )
    }

    fn mountinfo(&self) -> io::Result<String> {
        self.st()
            .mountinfo
            .clone()
            .ok_or_else(|| io::Error::other("no mountinfo"))
    }

    fn fs_event(&self, ev: &FsEvent<'_>) {
        let hook = {
            let mut s = self.st();
            let line = match ev {
                FsEvent::Unlink(p) => format!("rm {}", p.display()),
                FsEvent::Rmdir(p) => format!("rmdir {}", p.display()),
                FsEvent::Write(p) => format!("write {}", p.display()),
                FsEvent::Mkdir(p) => format!("mkdir {}", p.display()),
            };
            s.fs_events.push(line);
            s.hooks.fs.clone()
        };
        if let Some(f) = hook {
            f(ev);
        }
    }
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
    use crate::exec::User;

    #[test]
    fn fakesys_serves_records_and_fails_closed() {
        let f = FakeSys::new(Path::new("/tmp"), "2026-12-27T00:00:00Z".parse().unwrap());
        f.on("/usr/bin/apt-get", &["update"], Ok(Output::ok("done")));
        f.on(
            "/usr/sbin/runuser",
            &["-u", "op", "--", "/srv/pc/portcullis", "backup"],
            Err(ExecError::Timeout),
        );
        assert_eq!(
            f.run(&Cmd::new("/usr/bin/apt-get").arg("update"))
                .unwrap()
                .stdout,
            b"done"
        );
        let backup = Cmd::new("/srv/pc/portcullis")
            .arg("backup")
            .as_user(User::new("op").unwrap());
        assert_eq!(f.run(&backup), Err(ExecError::Timeout));
        // Not mapped: NotFound, still recorded. Same prog, other args too.
        assert_eq!(
            f.run(&Cmd::new("/usr/bin/apt-get").arg("upgrade")),
            Err(ExecError::NotFound)
        );
        assert_eq!(
            f.call_lines(),
            [
                "/usr/bin/apt-get update",
                "/usr/sbin/runuser -u op -- /srv/pc/portcullis backup",
                "/usr/bin/apt-get upgrade"
            ]
        );
        assert_eq!(f.calls()[1].as_user.as_ref().map(User::as_str), Some("op"));
        // A relative prog is Spawn even when mapped, and still recorded.
        f.on("bin/x", &[], Ok(Output::ok("")));
        assert_eq!(f.run(&Cmd::owned("bin/x")), Err(ExecError::Spawn));
        assert_eq!(
            f.run(&Cmd::new("/bin/x").env("PATH", "/")),
            Err(ExecError::Spawn)
        );
        assert_eq!(f.calls().len(), 5);
    }

    #[test]
    fn fakesys_clock_reboot_and_host_facts() {
        let f = FakeSys::new(Path::new("/tmp"), "2026-12-27T00:00:00Z".parse().unwrap());
        f.advance(SignedDuration::from_hours(25));
        assert_eq!(f.now().to_string(), "2026-12-28T01:00:00Z");
        f.set_now("2027-01-01T00:00:00Z".parse().unwrap());
        assert_eq!(f.now().to_string(), "2027-01-01T00:00:00Z");
        assert_eq!(f.reboots(), 0);
        f.reboot().unwrap();
        f.set_reboot_fails(true);
        assert!(f.reboot().is_err());
        assert_eq!(f.reboots(), 2);
        assert_eq!(f.boot_id().unwrap().len(), 32);
        f.set_boot_id(None);
        assert!(f.boot_id().is_err());
        f.set_euid(1000);
        assert_eq!(f.euid(), 1000);
        f.set_space(
            Path::new("/"),
            Space {
                total: 100,
                avail: 5,
            },
        );
        assert_eq!(f.statvfs(Path::new("/")).unwrap().avail, 5);
        assert!(f.statvfs(Path::new("/boot")).is_err());
        f.set_dev(Path::new("/"), 1);
        assert!(f.same_filesystem(Path::new("/"), Path::new("/")).unwrap());
        assert_eq!(
            f.same_filesystem(Path::new("/boot"), Path::new("/"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        f.set_dev(Path::new("/boot"), 2);
        assert!(!f
            .same_filesystem(Path::new("/boot"), Path::new("/"))
            .unwrap());
        assert_eq!(f.uname_release().unwrap(), "6.1.0-test");
    }
}
