//! rng — the one source of random bytes (Go's `crypto/rand.Read` at every
//! site: the invite service's key and tokens, the browser certificate's
//! key and password, the `.p12`'s salts and IVs).
//!
//! Production is the OS CSPRNG (`getrandom`) and nothing else. Only the
//! `test-hooks` build (debug only, lib.rs) can replace it with a seeded
//! stream, so that the replay (`tests/diff_fixed.rs`) draws the bytes the
//! differential harness's Rust run drew (before it was deleted with the Go
//! code), in the same order: the
//! environment variable `ENROLL_DIFF_RNG_SEED` (read once, at the first
//! draw) or [`test_hooks::seed`]. The stream is SHA-256 in counter mode
//! over a key derived from the seed; it is never in a release build.

/// The random source failed (Go's `crypto/rand` would crash the process;
/// each caller maps it to its own error, D23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngFailed;

/// Fills `buf` with random bytes.
pub fn fill(buf: &mut [u8]) -> Result<(), RngFailed> {
    #[cfg(feature = "test-hooks")]
    if let Some(r) = test_hooks::fill_seeded(buf) {
        return r;
    }
    getrandom::fill(buf).map_err(|_| RngFailed)
}

/// The seeded stream (feature `test-hooks` only; never in a release build).
#[cfg(feature = "test-hooks")]
pub mod test_hooks {
    use std::sync::{Mutex, OnceLock};

    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    use super::RngFailed;

    struct Stream {
        key: Zeroizing<[u8; 32]>,
        counter: u64,
        /// Unused bytes of the last block.
        left: Zeroizing<Vec<u8>>,
    }

    impl Stream {
        fn new(seed: &[u8]) -> Stream {
            let mut h = Sha256::new();
            h.update(b"enroll diff harness rng v1\0");
            h.update(seed);
            Stream {
                key: Zeroizing::new(h.finalize().into()),
                counter: 0,
                left: Zeroizing::new(Vec::new()),
            }
        }

        fn fill(&mut self, buf: &mut [u8]) {
            for b in buf.iter_mut() {
                if self.left.is_empty() {
                    let mut h = Sha256::new();
                    h.update(&self.key[..]);
                    h.update(self.counter.to_be_bytes());
                    self.counter = self.counter.wrapping_add(1);
                    // Wiped on drop, as the key and `left` are.
                    let block: Zeroizing<[u8; 32]> = Zeroizing::new(h.finalize().into());
                    self.left = Zeroizing::new(block.iter().rev().copied().collect());
                }
                *b = self.left.pop().unwrap_or(0);
            }
        }
    }

    /// None until the first draw; then the environment's seed (or none).
    fn state() -> &'static Mutex<Option<Stream>> {
        static S: OnceLock<Mutex<Option<Stream>>> = OnceLock::new();
        S.get_or_init(|| {
            let seed = std::env::var_os("ENROLL_DIFF_RNG_SEED")
                .filter(|s| !s.is_empty())
                .map(|s| Stream::new(s.as_encoded_bytes()));
            Mutex::new(seed)
        })
    }

    /// Starts the seeded stream over `seed` (None: back to the OS CSPRNG).
    pub fn seed(seed: Option<&[u8]>) {
        let mut g = state().lock().unwrap_or_else(|e| e.into_inner());
        *g = seed.map(Stream::new);
    }

    /// The seeded draw, or None when no seed is set.
    pub(super) fn fill_seeded(buf: &mut [u8]) -> Option<Result<(), RngFailed>> {
        let mut g = state().lock().unwrap_or_else(|e| e.into_inner());
        let s = g.as_mut()?;
        s.fill(buf);
        Some(Ok(()))
    }
}
