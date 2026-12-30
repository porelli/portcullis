//! The host seam: everything `hostcare` asks of the host that isn't a file
//! under a directory descriptor ([`crate::safefs`]). [`RealSys`] is the
//! only implementation outside tests; `FakeSys` ([`crate::fakesys`]) serves
//! the unit and integration tests.
//!
//! A release build reads no environment at all (§21.14). Under the
//! `test-hooks` feature only, [`RealSys::new`] reads `HOSTCARE_TEST_ROOT`,
//! `HOSTCARE_TEST_CLOCK_OFFSET_FILE`, `HOSTCARE_TEST_REBOOT_FILE`,
//! `HOSTCARE_TEST_EUID` and `HOSTCARE_TEST_PANIC`. With a temp root, commands run from below it
//! ([`RealSys`]'s `rooted`) and, with a clock offset file, [`Sys::sleep`]
//! moves the fake clock instead of waiting.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::Timestamp;

use crate::exec::{self, Cmd, ExecError, Output};

/// A filesystem's size, from `statvfs` (`f_frsize` × `f_blocks` /
/// `f_bavail`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Space {
    /// Total bytes.
    pub total: u64,
    /// Bytes available to an unprivileged writer.
    pub avail: u64,
}

impl Space {
    /// The free ratio (avail / total), `None` for an empty filesystem.
    pub fn free_ratio(&self) -> Option<f64> {
        if self.total == 0 {
            return None;
        }
        // u64 → f64 without `as`: through u32 halves is lossy anyway; the
        // ratio only needs ~3 digits, so go through the f64 conversion of
        // each value split at 2^32.
        Some(to_f64(self.avail) / to_f64(self.total))
    }
}

fn to_f64(v: u64) -> f64 {
    let hi = u32::try_from(v >> 32).unwrap_or(u32::MAX);
    let lo = u32::try_from(v & 0xffff_ffff).unwrap_or(u32::MAX);
    f64::from(hi) * 4_294_967_296.0 + f64::from(lo)
}

/// What `hostcare` asks of the host.
pub trait Sys {
    /// The root every path is opened from: `/`, or a temp root under
    /// `test-hooks` (`HOSTCARE_TEST_ROOT`, or a `FakeSys`).
    fn root(&self) -> &Path;
    /// The clock.
    fn now(&self) -> Timestamp;
    /// The current boot id, 32 lowercase hex (`/proc/sys/kernel/random/boot_id`
    /// without its dashes).
    fn boot_id(&self) -> io::Result<String>;
    /// The effective uid.
    fn euid(&self) -> u32;
    /// Runs one command ([`crate::exec::run`]).
    fn run(&self, cmd: &Cmd) -> Result<Output, ExecError>;
    /// Reboots the host (`/usr/bin/systemctl reboot`).
    fn reboot(&self) -> io::Result<()>;
    /// The filesystem holding `path` (an absolute host path, used as given:
    /// the caller decides whether it lives under [`Sys::root`]).
    fn statvfs(&self, path: &Path) -> io::Result<Space>;
    /// Whether two absolute host paths (used as given, symlinks followed)
    /// are on the same filesystem (`stat`'s `st_dev`); an error when either
    /// can't be stat'ed (`NotFound` when one is missing). A btrfs
    /// subvolume counts as its own filesystem: it has its own `st_dev`, and
    /// btrfs XORs the subvolume id into statvfs's `f_fsid` as well, so
    /// comparing `f_fsid` wouldn't tell it apart either.
    fn same_filesystem(&self, a: &Path, b: &Path) -> io::Result<bool>;
    /// The running kernel's release (`uname -r`).
    fn uname_release(&self) -> io::Result<String>;
    /// Waits `d` (a bounded retry's pause; a `FakeSys` moves its clock).
    fn sleep(&self, d: Duration);
    /// The owner (`uid`, `gid`) of the files and directories `hostcare`
    /// creates for itself (the state dir, `prior.json`, the drop-ins):
    /// `0:0` on a host. A `FakeSys` answers the test process's own ids so
    /// an unprivileged test can create them.
    fn own_ids(&self) -> (u32, u32) {
        (0, 0)
    }
    /// Told right before each removal or write `disable` / `enable` make
    /// through a directory descriptor (the host path). Nothing on a host;
    /// a `FakeSys` logs it and may run a test's hook (a writer adding a
    /// file).
    fn fs_event(&self, _ev: &FsEvent<'_>) {}
    /// `/proc/self/mountinfo` (the mount points as the kernel names them,
    /// octal-escaped): `disable` refuses a mount at or under what it
    /// removes.
    fn mountinfo(&self) -> io::Result<String>;
    /// Called once inside every run's guarded part: nothing on a host. A
    /// `test-hooks` build with `HOSTCARE_TEST_PANIC` set panics here, so a
    /// test can check the stopped status (§21.12).
    fn panic_point(&self) {}
    /// Fills `buf` from the OS CSPRNG ([`os_random`]; a `FakeSys` reads it
    /// too, so ids made in tests are random as on a host).
    fn random(&self, buf: &mut [u8]) -> io::Result<()> {
        os_random(buf)
    }
}

/// The OS random device (never rerooted: under `test-hooks` too).
pub const URANDOM: &str = "/dev/urandom";

/// Fills `buf` from [`URANDOM`]: opened without following a symlink and
/// read only when it is a character device; a short read is retried, an
/// end of file is an error. Never a fallback to anything weaker.
pub fn os_random(buf: &mut [u8]) -> io::Result<()> {
    use rustix::fs::{self, FileType, Mode, OFlags};
    let fd = fs::open(
        URANDOM,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if FileType::from_raw_mode(fs::fstat(&fd)?.st_mode) != FileType::CharacterDevice {
        return Err(io::Error::other(format!(
            "{URANDOM} isn't a character device"
        )));
    }
    let mut rest = buf;
    while !rest.is_empty() {
        let n = rustix::io::read(&fd, &mut *rest)?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let all = std::mem::take(&mut rest);
        rest = all.get_mut(n..).unwrap_or_default();
    }
    Ok(())
}

/// A filesystem change [`Sys::fs_event`] is told about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsEvent<'a> {
    /// A file (or symlink, never followed) is about to be unlinked.
    Unlink(&'a Path),
    /// An empty directory is about to be removed.
    Rmdir(&'a Path),
    /// A file is about to be written (atomically replaced).
    Write(&'a Path),
    /// A directory is about to be created.
    Mkdir(&'a Path),
}

/// The kernel's boot id file.
pub const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
/// The reboot command.
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// `/proc`'s `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` → 32 lowercase hex, or
/// `None` when it isn't one.
pub fn normalize_boot_id(raw: &str) -> Option<String> {
    let hex: String = raw
        .trim_end_matches('\n')
        .chars()
        .filter(|c| *c != '-')
        .collect();
    let ok = hex.len() == 32
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then_some(hex)
}

/// The real host.
#[derive(Debug)]
pub struct RealSys {
    root: PathBuf,
    #[cfg(feature = "test-hooks")]
    hooks: Hooks,
}

/// The `HOSTCARE_TEST_*` hooks (test-hooks builds only).
#[cfg(feature = "test-hooks")]
#[derive(Debug, Default)]
struct Hooks {
    clock_offset_file: Option<PathBuf>,
    reboot_file: Option<PathBuf>,
    euid: Option<u32>,
    panic: bool,
}

impl RealSys {
    /// The real host. A release build has root `/` and reads no
    /// environment. A `test-hooks` build reads the `HOSTCARE_TEST_*`
    /// variables once, here; a malformed one is an error.
    pub fn new() -> io::Result<RealSys> {
        #[cfg(feature = "test-hooks")]
        {
            Self::from_test_env()
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            Ok(RealSys {
                root: PathBuf::from("/"),
            })
        }
    }

    #[cfg(feature = "test-hooks")]
    fn from_test_env() -> io::Result<RealSys> {
        Self::from_vars(|name| std::env::var_os(name))
    }

    /// The hooks from a variable lookup (the environment in
    /// [`RealSys::new`], a map in tests). Paths must be absolute, the euid
    /// a u32.
    #[cfg(feature = "test-hooks")]
    fn from_vars(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> io::Result<RealSys> {
        let bad = |what: String| io::Error::new(io::ErrorKind::InvalidInput, what);
        let path_var = |name: &str| -> io::Result<Option<PathBuf>> {
            match get(name) {
                None => Ok(None),
                Some(v) => {
                    let p = PathBuf::from(v);
                    if p.is_absolute() {
                        Ok(Some(p))
                    } else {
                        Err(bad(format!("{name} is not absolute")))
                    }
                }
            }
        };
        let root = path_var("HOSTCARE_TEST_ROOT")?.unwrap_or_else(|| PathBuf::from("/"));
        let euid = match get("HOSTCARE_TEST_EUID") {
            None => None,
            Some(v) => Some(
                v.to_str()
                    .and_then(|v| v.parse::<u32>().ok())
                    .ok_or_else(|| bad("HOSTCARE_TEST_EUID is not a uid".to_owned()))?,
            ),
        };
        Ok(RealSys {
            root,
            hooks: Hooks {
                clock_offset_file: path_var("HOSTCARE_TEST_CLOCK_OFFSET_FILE")?,
                reboot_file: path_var("HOSTCARE_TEST_REBOOT_FILE")?,
                euid,
                panic: get("HOSTCARE_TEST_PANIC").is_some(),
            },
        })
    }

    /// The clock offset in seconds (test-hooks): the file's integer,
    /// re-read at every [`Sys::now`] so a test can move the clock between
    /// runs. A missing or malformed file is 0.
    #[cfg(feature = "test-hooks")]
    fn clock_offset(&self) -> i64 {
        self.hooks
            .clock_offset_file
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0)
    }

    /// A test root's command (test-hooks): the program (with `as_user`,
    /// `runuser`) runs from below the root, so a test's fake commands are
    /// `<root>/usr/bin/…` and `<root>/usr/sbin/runuser`; `runuser` gets
    /// the host paths as its arguments, as on a host. The working
    /// directory moves below the root too.
    #[cfg(feature = "test-hooks")]
    fn rooted(&self, cmd: &Cmd) -> Cmd {
        let (prog, args) = cmd.argv();
        let mut c = cmd.clone();
        c.prog = std::borrow::Cow::Owned(
            self.root
                .join(prog.trim_start_matches('/'))
                .to_string_lossy()
                .into_owned(),
        );
        c.args = args;
        c.as_user = None;
        c.cwd = cmd
            .cwd
            .as_ref()
            .map(|d| self.root.join(d.strip_prefix("/").unwrap_or(d)));
        c
    }

    fn boot_id_path(&self) -> PathBuf {
        // A test root may carry its own boot id file (post-boot tests flip
        // it); without one, the kernel's. A release build: the kernel's.
        #[cfg(feature = "test-hooks")]
        {
            let p = self.root.join(BOOT_ID_PATH.trim_start_matches('/'));
            if self.root != Path::new("/") && p.is_file() {
                return p;
            }
        }
        PathBuf::from(BOOT_ID_PATH)
    }
}

impl Sys for RealSys {
    fn root(&self) -> &Path {
        &self.root
    }

    fn now(&self) -> Timestamp {
        let now = Timestamp::now();
        #[cfg(feature = "test-hooks")]
        {
            let off = jiff::SignedDuration::from_secs(self.clock_offset());
            if let Ok(t) = now.checked_add(off) {
                return t;
            }
        }
        now
    }

    fn boot_id(&self) -> io::Result<String> {
        #[cfg(target_os = "linux")]
        {
            let raw = std::fs::read_to_string(self.boot_id_path())?;
            normalize_boot_id(&raw)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "boot_id is not 32 hex"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = self.boot_id_path();
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "boot_id needs Linux",
            ))
        }
    }

    fn euid(&self) -> u32 {
        #[cfg(feature = "test-hooks")]
        if let Some(e) = self.hooks.euid {
            return e;
        }
        rustix::process::geteuid().as_raw()
    }

    fn run(&self, cmd: &Cmd) -> Result<Output, ExecError> {
        #[cfg(feature = "test-hooks")]
        if self.root != Path::new("/") {
            return exec::run(&self.rooted(cmd));
        }
        exec::run(cmd)
    }

    fn reboot(&self) -> io::Result<()> {
        #[cfg(feature = "test-hooks")]
        if let Some(p) = &self.hooks.reboot_file {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)?;
            return writeln!(f, "reboot {}", crate::docs::format_time(self.now()));
        }
        let cmd = Cmd::new(SYSTEMCTL)
            .arg("reboot")
            .timeout(Duration::from_secs(60));
        match exec::run(&cmd) {
            Ok(out) if out.status == 0 => Ok(()),
            Ok(out) => Err(io::Error::other(format!(
                "systemctl reboot exited {}",
                out.status
            ))),
            Err(e) => Err(io::Error::other(format!("systemctl reboot: {e}"))),
        }
    }

    fn statvfs(&self, path: &Path) -> io::Result<Space> {
        let st = rustix::fs::statvfs(path)?;
        let total = st.f_frsize.checked_mul(st.f_blocks);
        let avail = st.f_frsize.checked_mul(st.f_bavail);
        match (total, avail) {
            (Some(total), Some(avail)) => Ok(Space { total, avail }),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "statvfs overflow",
            )),
        }
    }

    fn same_filesystem(&self, a: &Path, b: &Path) -> io::Result<bool> {
        let sa = rustix::fs::stat(a)?;
        let sb = rustix::fs::stat(b)?;
        Ok(sa.st_dev == sb.st_dev)
    }

    fn uname_release(&self) -> io::Result<String> {
        let u = rustix::system::uname();
        u.release()
            .to_str()
            .map(str::to_owned)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "uname release is not UTF-8"))
    }

    fn sleep(&self, d: Duration) {
        // test-hooks with a clock offset file: a fake wait that moves the
        // clock (post-boot's 15 min pass in an instant).
        #[cfg(feature = "test-hooks")]
        if let Some(p) = &self.hooks.clock_offset_file {
            let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
            let off = self.clock_offset().saturating_add(secs);
            if std::fs::write(p, format!("{off}\n")).is_ok() {
                return;
            }
        }
        std::thread::sleep(d);
    }

    /// `0:0`; in a test-hooks build with a temp root, the test process's
    /// own ids (so an unprivileged end-to-end test owns its state dir).
    fn own_ids(&self) -> (u32, u32) {
        #[cfg(feature = "test-hooks")]
        if self.root != Path::new("/") {
            return (
                rustix::process::geteuid().as_raw(),
                rustix::process::getegid().as_raw(),
            );
        }
        (0, 0)
    }

    #[cfg(feature = "test-hooks")]
    #[allow(clippy::panic)]
    fn panic_point(&self) {
        if self.hooks.panic {
            panic!("HOSTCARE_TEST_PANIC");
        }
    }

    fn mountinfo(&self) -> io::Result<String> {
        // procfs reports a size of 0: read to the end, capped.
        let f = std::fs::File::open("/proc/self/mountinfo")?;
        let mut buf = String::new();
        let n =
            std::io::Read::read_to_string(&mut std::io::Read::take(f, MOUNTINFO_CAP), &mut buf)?;
        if u64::try_from(n).map_or(true, |n| n >= MOUNTINFO_CAP) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "/proc/self/mountinfo is over 4 MiB",
            ));
        }
        Ok(buf)
    }
}

/// The most of `/proc/self/mountinfo` read (a host with thousands of
/// mounts stays well under it).
const MOUNTINFO_CAP: u64 = 4 << 20;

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
    fn sys_boot_id_normalized() {
        assert_eq!(
            normalize_boot_id("0123abcd-0123-4567-89ab-0123456789ab\n").as_deref(),
            Some("0123abcd0123456789ab0123456789ab")
        );
        assert_eq!(
            normalize_boot_id("0123ABCD-0123-4567-89ab-0123456789ab"),
            None
        );
        assert_eq!(normalize_boot_id("short"), None);
    }

    #[test]
    fn sys_os_random_fills_and_differs() {
        let (mut a, mut b) = ([0_u8; 32], [0_u8; 32]);
        os_random(&mut a).unwrap();
        os_random(&mut b).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0_u8; 32]);
        os_random(&mut []).unwrap();
    }

    #[test]
    fn sys_space_ratio() {
        assert_eq!(Space { total: 0, avail: 0 }.free_ratio(), None);
        let r = Space {
            total: 1 << 40,
            avail: 1 << 38,
        }
        .free_ratio()
        .unwrap();
        assert!((r - 0.25).abs() < 1e-9);
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn sys_test_hooks() {
        use std::collections::HashMap;
        use std::ffi::OsString;
        let t = tempfile::tempdir().unwrap();
        let off = t.path().join("offset");
        let reb = t.path().join("reboots");
        let boot = t.path().join("proc/sys/kernel/random");
        std::fs::create_dir_all(&boot).unwrap();
        std::fs::write(
            boot.join("boot_id"),
            "0123abcd-0123-4567-89ab-0123456789ab\n",
        )
        .unwrap();
        let vars: HashMap<&str, OsString> = HashMap::from([
            ("HOSTCARE_TEST_ROOT", t.path().into()),
            ("HOSTCARE_TEST_CLOCK_OFFSET_FILE", off.clone().into()),
            ("HOSTCARE_TEST_REBOOT_FILE", reb.clone().into()),
            ("HOSTCARE_TEST_EUID", "0".into()),
        ]);
        let s = RealSys::from_vars(|n| vars.get(n).cloned()).unwrap();
        assert_eq!(s.root(), t.path());
        assert_eq!(s.euid(), 0);
        std::fs::write(&off, "86400\n").unwrap();
        let d = s.now().duration_since(Timestamp::now());
        assert!(
            d >= jiff::SignedDuration::from_secs(86_390)
                && d <= jiff::SignedDuration::from_secs(86_400),
            "{d:?}"
        );
        s.reboot().unwrap();
        s.reboot().unwrap();
        let lines = std::fs::read_to_string(&reb).unwrap();
        assert_eq!(lines.lines().count(), 2);
        assert!(lines.starts_with("reboot "));
        #[cfg(target_os = "linux")]
        assert_eq!(s.boot_id().unwrap(), "0123abcd0123456789ab0123456789ab");

        assert!(RealSys::from_vars(|n| (n == "HOSTCARE_TEST_ROOT").then(|| "rel".into())).is_err());
        assert!(RealSys::from_vars(|n| (n == "HOSTCARE_TEST_EUID").then(|| "-1".into())).is_err());
        let plain = RealSys::from_vars(|_| None).unwrap();
        assert_eq!(plain.root(), Path::new("/"));
        assert_eq!(plain.euid(), rustix::process::geteuid().as_raw());
    }

    #[test]
    fn sys_real_uname_and_statvfs() {
        let s = RealSys::new().unwrap();
        assert!(!s.uname_release().unwrap().is_empty());
        let sp = s.statvfs(Path::new("/")).unwrap();
        assert!(sp.total > 0 && sp.avail <= sp.total);
        assert!(s.same_filesystem(Path::new("/"), Path::new("/")).unwrap());
        let missing = s
            .same_filesystem(Path::new("/"), Path::new("/nonexistent-hostcare-test"))
            .unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        #[cfg(target_os = "linux")]
        assert_eq!(s.boot_id().unwrap().len(), 32);
    }
}
