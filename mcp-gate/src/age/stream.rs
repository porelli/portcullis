//! internal/stream (age v1.4.0) `DecryptReader`, read to its end by the
//! gate's `io.ReadAll(io.LimitReader(r, max+1))`.

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};
use zeroize::Zeroizing;

use super::{err, AgeError, ErrorKind};

/// stream.go `ChunkSize`.
const CHUNK_SIZE: usize = 64 << 10;
const TAG_SIZE: usize = 16;
/// stream.go `encChunkSize`.
const ENC_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_SIZE;
const LAST_CHUNK_FLAG: u8 = 0x01;

/// stream.go `incNonce`: the 88-bit big-endian counter in bytes 0..=10.
fn inc_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut().take(11).rev() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            return;
        }
    }
}

/// The plaintext of `payload` (after the nonce) under `key`, refused once
/// it holds more than `max` bytes (Go stops reading at `max + 1`, so a
/// later fault is never seen there either).
///
/// Per chunk, as `readChunk`: a short read is the last chunk (empty only
/// when it is the first); a full-length chunk that doesn't open is retried
/// as the last; after the last, any byte left is "trailing data"; nothing
/// left before a last chunk is a truncated message.
pub(super) fn decrypt(
    key: &Zeroizing<[u8; 32]>,
    payload: &[u8],
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, AgeError> {
    let aead = ChaCha20Poly1305::new(&Key::from(**key));
    // The plaintext is never longer than the payload, nor than max plus one
    // chunk before the bound refuses: one allocation, never moved (a moved
    // Vec would leave an unzeroed copy).
    let capacity = payload.len().min(max.saturating_add(CHUNK_SIZE));
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    let mut nonce = [0u8; 12];
    let mut rest = payload;
    loop {
        if rest.is_empty() {
            // io.EOF from ReadFull: no marked chunk.
            return err(ErrorKind::Payload);
        }
        let mut last = false;
        let chunk = match rest.get(..ENC_CHUNK_SIZE) {
            Some(full) => full,
            None => {
                if nonce != [0u8; 12] && rest.len() == TAG_SIZE {
                    // "last chunk is empty"
                    return err(ErrorKind::Payload);
                }
                last = true;
                if let Some(f) = nonce.last_mut() {
                    *f = LAST_CHUNK_FLAG;
                }
                rest
            }
        };
        let Some((ct, tag)) = chunk.split_at_checked(chunk.len().saturating_sub(TAG_SIZE)) else {
            return err(ErrorKind::Payload);
        };
        let Ok(tag) = Tag::try_from(tag) else {
            return err(ErrorKind::Payload);
        };
        let start = out.len();
        let end = start.saturating_add(ct.len());
        if end > out.capacity() {
            // Unreachable by the bound above; refused rather than moved.
            return err(ErrorKind::TooLarge);
        }
        out.extend_from_slice(ct);
        let Some(buf) = out.get_mut(start..end) else {
            return err(ErrorKind::Payload);
        };
        // A failed open leaves the ciphertext in place (the tag is checked
        // first), so the retry as the last chunk sees it again.
        let mut opened = aead
            .decrypt_inout_detached(&Nonce::from(nonce), &[], buf.into(), &tag)
            .is_ok();
        if !opened && !last {
            last = true;
            if let Some(f) = nonce.last_mut() {
                *f = LAST_CHUNK_FLAG;
            }
            opened = aead
                .decrypt_inout_detached(&Nonce::from(nonce), &[], buf.into(), &tag)
                .is_ok();
        }
        if !opened {
            return err(ErrorKind::Payload);
        }
        inc_nonce(&mut nonce);
        if out.len() > max {
            return err(ErrorKind::TooLarge);
        }
        rest = rest.get(chunk.len()..).unwrap_or_default();
        if last {
            if !rest.is_empty() {
                // "trailing data after end of encrypted file"
                return err(ErrorKind::Payload);
            }
            return Ok(out);
        }
    }
}
