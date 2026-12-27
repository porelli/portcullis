//! The stat watcher the document readers share (vpndoc.go / linkdoc.go
//! `Watcher.Run` with `statStamp`): poll a path by stat (device, inode,
//! mtime, size, missing) and call back on every change. The first poll
//! always calls back; a stat error (other than a missing file) is the
//! stamp `size = -1`.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

/// Go `stamp`: what a poll compares.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stamp {
    pub dev: u64,
    pub ino: u64,
    /// `ModTime().UnixNano()` (Go's wrapping int64).
    pub mtime: i64,
    pub size: i64,
    pub missing: bool,
}

impl Stamp {
    /// Go `statStamp(path)`: `os.Stat` (symlinks followed); a missing file
    /// (ENOENT) is `missing`, any other error is returned.
    pub fn of(path: &Path) -> Result<Stamp, io::Error> {
        match std::fs::metadata(path) {
            Ok(m) => Ok(Stamp {
                dev: m.dev(),
                ino: m.ino(),
                mtime: m
                    .mtime()
                    .wrapping_mul(1_000_000_000)
                    .wrapping_add(m.mtime_nsec()),
                size: i64::try_from(m.size()).unwrap_or(i64::MAX),
                missing: false,
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Stamp {
                missing: true,
                ..Stamp::default()
            }),
            Err(e) => Err(e),
        }
    }

    /// The stamp a stat error gives (Go `stamp{size: -1}`).
    pub fn error() -> Stamp {
        Stamp {
            size: -1,
            ..Stamp::default()
        }
    }

    /// The stamp is a stat error's.
    pub fn is_error(&self) -> bool {
        *self == Stamp::error()
    }
}

/// The default poll interval (Go: `Every <= 0` = 2 s).
pub const DEFAULT_EVERY: Duration = Duration::from_secs(2);

/// Go `Watcher.Run`'s loop: stat `path` now and then every `every` (zero =
/// 2 s), and call `on_change` with the stamp on the first poll and on every
/// change. Runs until the future is dropped.
pub async fn run(path: &Path, every: Duration, mut on_change: impl FnMut(&Stamp)) {
    let every = if every.is_zero() {
        DEFAULT_EVERY
    } else {
        every
    };
    let start = tokio::time::Instant::now()
        .checked_add(every)
        .unwrap_or_else(tokio::time::Instant::now);
    // Go's Ticker drops ticks a slow callback misses.
    let mut tick = tokio::time::interval_at(start, every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last: Option<Stamp> = None;
    loop {
        let s = Stamp::of(path).unwrap_or_else(|_| Stamp::error());
        if last != Some(s) {
            last = Some(s);
            on_change(&s);
        }
        tick.tick().await;
    }
}
