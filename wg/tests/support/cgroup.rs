//! The memory measurements' reader (Task 18 step 3, PORTING "D12"): the
//! process's cgroup v2 charge (`memory.current`, `memory.stat`'s anon,
//! sock, kernel and slab) and its RSS. Meaningful only when the test
//! binary runs alone in its container (`docker run --memory 128m …`
//! starting the binary itself, not cargo): the cgroup is then this
//! process.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

/// One reading, in bytes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Mem {
    pub current: u64,
    pub anon: u64,
    pub sock: u64,
    pub kernel: u64,
    pub slab: u64,
    pub rss: u64,
}

fn stat_key(stat: &str, key: &str) -> u64 {
    stat.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.trim().parse().ok())
        .unwrap_or(0)
}

/// The reading now; `None` off Linux or without cgroup v2.
pub fn read() -> Option<Mem> {
    let current = std::fs::read_to_string("/sys/fs/cgroup/memory.current")
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let stat = std::fs::read_to_string("/sys/fs/cgroup/memory.stat").ok()?;
    // VmRSS is in kB whatever the page size (statm counts pages).
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let rss = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        * 1024;
    Some(Mem {
        current,
        anon: stat_key(&stat, "anon"),
        sock: stat_key(&stat, "sock"),
        kernel: stat_key(&stat, "kernel"),
        slab: stat_key(&stat, "slab"),
        rss,
    })
}

/// The cgroup's limit (`memory.max`), `None` when unlimited or absent.
pub fn limit() -> Option<u64> {
    std::fs::read_to_string("/sys/fs/cgroup/memory.max")
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn d(a: u64, b: u64) -> f64 {
    b as f64 - a as f64
}

/// One line: what `n` things added, per thing, each counter.
pub fn per(label: &str, before: Mem, after: Mem, n: usize) -> String {
    let n = n as f64;
    format!(
        "MEASURE {label}: per item (n={n}): current {:.0} B, anon {:.0} B, sock {:.0} B, kernel {:.0} B, slab {:.0} B, rss {:.0} B",
        d(before.current, after.current) / n,
        d(before.anon, after.anon) / n,
        d(before.sock, after.sock) / n,
        d(before.kernel, after.kernel) / n,
        d(before.slab, after.slab) / n,
        d(before.rss, after.rss) / n,
    )
}

/// One line: a reading in MiB.
pub fn show(label: &str, m: Mem) -> String {
    let mib = |b: u64| b as f64 / 1_048_576.0;
    format!(
        "MEASURE {label}: current {:.2} MiB, anon {:.2} MiB, sock {:.2} MiB, kernel {:.2} MiB, slab {:.2} MiB, rss {:.2} MiB",
        mib(m.current),
        mib(m.anon),
        mib(m.sock),
        mib(m.kernel),
        mib(m.slab),
        mib(m.rss),
    )
}
