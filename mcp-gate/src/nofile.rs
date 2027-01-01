//! nofile — Go's `syscall` package init (go1.27.4 `src/syscall/rlimit.go:30-47`):
//! the soft RLIMIT_NOFILE is raised to the hard limit minus one when
//! `lim.Max > 0 && lim.Cur < lim.Max-1`; a failed Getrlimit skips it, a
//! failed setrlimit is ignored. `adjustFileLimit` is a no-op on Linux
//! (rlimit_stub.go:10). Limits are `uint64` there, RLIM_INFINITY =
//! `0xffff_ffff_ffff_ffff` (zerrors_linux_amd64.go:778,
//! zerrors_linux_arm64.go:987). Go also keeps the original limit for the
//! processes it starts (`origRlimitNofile`, restored in exec_linux.go:644-657
//! and exec_unix.go:286-289); mcp-gate starts none, so nothing is kept.
//!
//! The forwarder's port of the same init (forwarder/src/nofile.rs), the
//! precedent. Task 22 round 5 (CI 52260487127, people_200x16): without
//! it a container's soft limit of 1024 made Rust refuse connections
//! (EMFILE: accept errors, resets) where Go, at its raised limit, held
//! 6409 descriptors.

/// One RLIMIT_NOFILE value as Go's `syscall.Rlimit` holds it:
/// `(Cur, Max)`, RLIM_INFINITY as `u64::MAX`.
pub type Limit = (u64, u64);

/// rlimit.go:32-42: the limit Go sets, or None when it leaves it alone.
pub fn raised((cur, max): Limit) -> Option<Limit> {
    let target = max.checked_sub(1)?;
    (cur < target).then_some((target, max))
}

/// Go's init, at the top of `main` before anything reads the environment
/// or the arguments (every subcommand: Go's init runs before `main`).
/// rustix's getrlimit is prlimit64(0, RLIMIT_NOFILE, NULL, &old), which
/// can't fail for the calling process (Go's `err == nil` branch).
#[cfg(target_os = "linux")]
pub fn raise() {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
    let old = getrlimit(Resource::Nofile);
    let inf = |v: Option<u64>| v.unwrap_or(u64::MAX);
    let to = |v: u64| (v != u64::MAX).then_some(v);
    if let Some((cur, max)) = raised((inf(old.current), inf(old.maximum))) {
        // setrlimit's error is ignored, as Go's (rlimit.go:45).
        let _ = setrlimit(
            Resource::Nofile,
            Rlimit {
                current: to(cur),
                maximum: to(max),
            },
        );
    }
}

/// The image is Linux only; other hosts (a developer's build) keep their limit.
#[cfg(not(target_os = "linux"))]
pub fn raise() {}

#[cfg(test)]
mod tests {
    use super::raised;

    #[test]
    fn go_rule() {
        // Cur < Max-1 → Max-1.
        assert_eq!(raised((1024, 1_048_576)), Some((1_048_575, 1_048_576)));
        assert_eq!(raised((0, 2)), Some((1, 2)));
        // Cur == Max-1, Cur == Max, Max == 0, Max == 1: left alone.
        assert_eq!(raised((1_048_575, 1_048_576)), None);
        assert_eq!(raised((4096, 4096)), None);
        assert_eq!(raised((0, 0)), None);
        assert_eq!(raised((0, 1)), None);
        // RLIM_INFINITY as Go's uint64: Max-1 = 0xffff_ffff_ffff_fffe.
        assert_eq!(
            raised((1024, u64::MAX)),
            Some((0xffff_ffff_ffff_fffe, u64::MAX))
        );
        assert_eq!(raised((u64::MAX, u64::MAX)), None);
        assert_eq!(raised((0xffff_ffff_ffff_fffe, u64::MAX)), None);
    }
}
