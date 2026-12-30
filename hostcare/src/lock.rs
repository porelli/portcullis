//! The run lock (contract §21.1): `/run/portcullis-hostcare.lock`, `0:0`
//! `0600`, one `hostcare` at a time (`flock(LOCK_EX|LOCK_NB)`; held →
//! exit 6, nothing changed). Every subcommand that changes anything takes
//! it first (ruling C5: `enable` and `disable` here, the run in Task 12).

use std::fmt;
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{flock, openat, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

use crate::safefs;
use crate::sys::Sys;

/// The lock's directory and name.
pub const RUN_LOCK_DIR: &str = "/run";
/// The lock file's name in [`RUN_LOCK_DIR`].
pub const RUN_LOCK_NAME: &str = "portcullis-hostcare.lock";

/// The held lock: released when dropped (the descriptor closes) or when
/// the process ends.
#[derive(Debug)]
pub struct RunLock {
    _fd: OwnedFd,
}

/// Why the lock wasn't taken.
#[derive(Debug)]
pub enum LockError {
    /// Another `hostcare` holds it (exit 6).
    Busy,
    /// It couldn't be opened (a symlink included: never followed).
    Fs(String),
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LockError::Busy => write!(
                f,
                "another hostcare holds {RUN_LOCK_DIR}/{RUN_LOCK_NAME}: nothing was changed"
            ),
            LockError::Fs(e) => write!(f, "{RUN_LOCK_DIR}/{RUN_LOCK_NAME}: {e}"),
        }
    }
}

impl std::error::Error for LockError {}

/// Takes the run lock without waiting: the file is opened (created
/// `0600` when missing) relative to `/run` with `O_NOFOLLOW`, then
/// `flock(LOCK_EX|LOCK_NB)`.
pub fn take(sys: &dyn Sys) -> Result<RunLock, LockError> {
    let dir =
        safefs::open_dir(sys, Path::new(RUN_LOCK_DIR)).map_err(|e| LockError::Fs(e.to_string()))?;
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = openat(dir.fd(), RUN_LOCK_NAME, flags, Mode::RUSR | Mode::WUSR).map_err(|e| {
        LockError::Fs(if e == Errno::LOOP {
            "a symlink (refused)".to_owned()
        } else {
            std::io::Error::from(e).to_string()
        })
    })?;
    let st =
        rustix::fs::fstat(&fd).map_err(|e| LockError::Fs(std::io::Error::from(e).to_string()))?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(LockError::Fs("not a regular file".to_owned()));
    }
    match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(RunLock { _fd: fd }),
        Err(Errno::WOULDBLOCK) => Err(LockError::Busy),
        Err(e) => Err(LockError::Fs(std::io::Error::from(e).to_string())),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::fakesys::FakeSys;

    #[test]
    fn run_lock_busy_then_free() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir(t.path().join("run")).unwrap();
        let sys = FakeSys::new(t.path(), "2026-12-28T00:00:00Z".parse().unwrap());
        let held = take(&sys).unwrap();
        assert!(matches!(take(&sys), Err(LockError::Busy)));
        drop(held);
        let again = take(&sys).unwrap();
        drop(again);
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(t.path().join("run").join(RUN_LOCK_NAME))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn run_lock_refuses_symlink() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir(t.path().join("run")).unwrap();
        std::fs::write(t.path().join("target"), "x").unwrap();
        std::os::unix::fs::symlink(
            t.path().join("target"),
            t.path().join("run").join(RUN_LOCK_NAME),
        )
        .unwrap();
        let sys = FakeSys::new(t.path(), "2026-12-28T00:00:00Z".parse().unwrap());
        assert!(matches!(take(&sys), Err(LockError::Fs(_))));
    }
}
