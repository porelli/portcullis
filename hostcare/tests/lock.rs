#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The run lock (`hostcare::lock`, contract §21.1) taken, refused while
//! held, and taken again once released; a symlink refused.
//!
//! Its own test binary on purpose: a released flock is free again only
//! once no process shares its open file description. In the lib's unit
//! tests, exec.rs's tests spawn processes in parallel threads; a child
//! spawned while the lock is held shares the description until its exec
//! closes the (close-on-exec) descriptor, so the re-take right after the
//! release answered Busy (src/lock.rs:92 before this move: 7 of 200 runs
//! under CPU load with exec's tests, 0 of 200 without them). Nothing in
//! this binary spawns a process: keep it that way.

use std::os::unix::fs::PermissionsExt;

use hostcare::fakesys::FakeSys;
use hostcare::lock::{take, LockError, RUN_LOCK_NAME};

fn sys(t: &tempfile::TempDir) -> FakeSys {
    std::fs::create_dir(t.path().join("run")).unwrap();
    FakeSys::new(t.path(), "2026-12-28T00:00:00Z".parse().unwrap())
}

#[test]
fn run_lock_busy_then_free() {
    let t = tempfile::tempdir().unwrap();
    let sys = sys(&t);
    let held = take(&sys).unwrap();
    assert!(matches!(take(&sys), Err(LockError::Busy)));
    drop(held);
    let again = take(&sys).unwrap();
    drop(again);
    let mode = std::fs::metadata(t.path().join("run").join(RUN_LOCK_NAME))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn run_lock_refuses_symlink() {
    let t = tempfile::tempdir().unwrap();
    let sys = sys(&t);
    std::fs::write(t.path().join("target"), "x").unwrap();
    std::os::unix::fs::symlink(
        t.path().join("target"),
        t.path().join("run").join(RUN_LOCK_NAME),
    )
    .unwrap();
    assert!(matches!(take(&sys), Err(LockError::Fs(_))));
}
