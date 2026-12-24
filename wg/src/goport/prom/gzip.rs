//! promhttp's gzip writer (`gzip.NewWriter`, default level). The
//! compressed bytes are flate2's, not Go's compress/flate's (D3: only the
//! decompressed body is compared).

use std::io::Write;

use flate2::write::GzEncoder;
use flate2::Compression;

/// The whole body as one gzip stream.
pub fn compress(body: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    // Writes into a Vec cannot fail.
    if enc.write_all(body).is_err() {
        return Vec::new();
    }
    enc.finish().unwrap_or_default()
}
