//! gocompat::rand_text against Go 1.27.5's `crypto/rand.Text`
//! (`src/crypto/rand/text.go`): 26 random bytes, each mapped to
//! `base32alphabet[b % 32]`.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

use gocompat::rand_text::{self, RngError};

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[test]
fn rand_text_shape() {
    assert_eq!(rand_text::LEN, 26);
    // The mapping, byte for byte: b % 32 into the RFC 4648 alphabet.
    let counting = rand_text::text(|b| {
        for (i, x) in b.iter_mut().enumerate() {
            *x = i as u8;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(counting, "ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    let high = rand_text::text(|b| {
        for (i, x) in b.iter_mut().enumerate() {
            *x = 224 + i as u8; // 224 % 32 == 0
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(high, "ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    let top = rand_text::text(|b| {
        b.fill(0xff);
        Ok(())
    })
    .unwrap();
    assert_eq!(top, "7".repeat(26));
    // Every byte value lands on its symbol.
    for v in 0..=255u8 {
        let t = rand_text::text(|b| {
            b.fill(v);
            Ok(())
        })
        .unwrap();
        let want = char::from(ALPHABET[usize::from(v % 32)]);
        assert_eq!(t, want.to_string().repeat(26), "byte {v}");
    }
    // A failing source is the caller's error, never a text (E2: 503).
    assert_eq!(rand_text::text(|_| Err(RngError)), Err(RngError));
    // Shape on a pseudo-random source: Go's ^[A-Z2-7]{26}$ (gate.go's
    // confirmIDR first branch), every symbol reached.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut seen = [false; 32];
    for _ in 0..2000 {
        let t = rand_text::text(|b| {
            for x in b.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *x = (state >> 24) as u8;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(t.len(), 26);
        for c in t.bytes() {
            let i = ALPHABET.iter().position(|&a| a == c).unwrap();
            seen[i] = true;
        }
    }
    assert!(seen.iter().all(|&s| s), "{seen:?}");
}
