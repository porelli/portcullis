//! promhttp's gzip writer (`gzip.NewWriter`, default level). The
//! compressed bytes are flate2's, not Go's compress/flate's (D3: only the
//! decompressed body is compared).

use std::io::Write;

use flate2::write::GzEncoder;
use flate2::Compression;

/// The gzip stream's length for `n` input bytes, at most: deflate falls
/// back to stored blocks (5 bytes per 64 KiB) when compressing would grow
/// a block, plus the 18-byte header and trailer; rounded up.
pub fn bound(n: usize) -> usize {
    n.saturating_add(n / 1024).saturating_add(1 << 10)
}

/// The whole body as one gzip stream, its output reserved at [`bound`]
/// (it never grows by doubling: what the agent gatherer's hand-off
/// charge counts on).
pub fn compress(body: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(
        Vec::with_capacity(bound(body.len())),
        Compression::default(),
    );
    // Writes into a Vec cannot fail.
    if enc.write_all(body).is_err() {
        return Vec::new();
    }
    enc.finish().unwrap_or_default()
}
