//! `wg qr`: mdp/qrterminal v3's `GenerateHalfBlock(text, qr.L, w)` over
//! rsc.io/qr's `Encode` (D17: equal by meaning; this port is in fact
//! byte-identical on the oracle's inputs, `tests/cli.rs::cli_vectors`).
//!
//! rsc.io/qr picks one segment for the whole text: numeric when every byte
//! is a digit, alphanumeric when every byte is in `0-9A-Z $%*+-./:`, else
//! bytes; the smallest version (1–40) whose data capacity at level L holds
//! it; mask pattern 0 always. Too long for version 40 is an error here
//! (Go dereferences the nil code and panics: a recorded deny-side class,
//! `qr-too-long`). The codewords, the functional patterns and the mask are
//! the `qrcode` crate's (the standard's), driven with Go's choices.

use std::io::Write;

use qrcode::bits::Bits;
use qrcode::canvas::{Canvas, MaskPattern};
use qrcode::{Color, EcLevel, Version};

/// The text doesn't fit a version-40 QR code at level L.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLong;

const ALNUM: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// The segment mode rsc.io/qr's `Encode` picks.
#[derive(Clone, Copy)]
enum Mode {
    Num,
    Alpha,
    Bytes,
}

fn mode_of(text: &[u8]) -> Mode {
    if text.iter().all(u8::is_ascii_digit) {
        Mode::Num
    } else if text.iter().all(|b| ALNUM.contains(b)) {
        Mode::Alpha
    } else {
        Mode::Bytes
    }
}

/// The smallest version that holds `text` in `mode` at level L, with its
/// padded data bits.
fn encode(text: &[u8], mode: Mode) -> Option<(Version, Vec<u8>)> {
    for v in 1..=40i16 {
        let version = Version::Normal(v);
        let mut bits = Bits::new(version);
        let pushed = match mode {
            Mode::Num => bits.push_numeric_data(text),
            Mode::Alpha => bits.push_alphanumeric_data(text),
            Mode::Bytes => bits.push_byte_data(text),
        };
        if pushed.is_err() {
            continue;
        }
        if bits.push_terminator(EcLevel::L).is_ok() {
            return Some((version, bits.into_bytes()));
        }
    }
    None
}

/// The module grid (`true` = black), row-major, and its side.
pub fn modules(text: &[u8]) -> Result<(Vec<bool>, usize), TooLong> {
    let (version, data) = encode(text, mode_of(text)).ok_or(TooLong)?;
    let (data, ec) =
        qrcode::ec::construct_codewords(&data, version, EcLevel::L).map_err(|_| TooLong)?;
    let mut canvas = Canvas::new(version, EcLevel::L);
    canvas.draw_all_functional_patterns();
    canvas.draw_data(&data, &ec);
    canvas.apply_mask(MaskPattern::Checkerboard);
    let colors = canvas.into_colors();
    let size = version.width();
    let side = usize::try_from(size).map_err(|_| TooLong)?;
    Ok((colors.into_iter().map(|c| c == Color::Dark).collect(), side))
}

const WW: &str = "█";
const BB: &str = " ";
const WB: &str = "▀";
const BW: &str = "▄";
const QUIET_ZONE: usize = 4;

/// qrterminal `GenerateHalfBlock(text, qr.L, out)`: write errors are
/// ignored, as Go's are.
pub fn half_block(text: &[u8], out: &mut dyn Write) -> Result<(), TooLong> {
    let (grid, size) = modules(text)?;
    let black = |x: usize, y: usize| -> bool {
        x < size
            && y < size
            && y.checked_mul(size)
                .and_then(|r| r.checked_add(x))
                .and_then(|i| grid.get(i))
                .copied()
                .unwrap_or(false)
    };
    let wide = size.saturating_add(QUIET_ZONE.saturating_mul(2));
    let mut b = String::new();
    for _ in 0..QUIET_ZONE / 2 {
        b.push_str(&WW.repeat(wide));
        b.push('\n');
    }
    for i in (0..=size).step_by(2) {
        b.push_str(&WW.repeat(QUIET_ZONE));
        for j in 0..=size {
            let next = i.checked_add(1).is_some_and(|n| n < size && black(j, n));
            let curr = black(j, i);
            b.push_str(match (curr, next) {
                (true, true) => BB,
                (true, false) => BW,
                (false, false) => WW,
                (false, true) => WB,
            });
        }
        b.push_str(&WW.repeat(QUIET_ZONE.saturating_sub(1)));
        b.push('\n');
    }
    for _ in 0..(QUIET_ZONE / 2).saturating_sub(1) {
        b.push_str(&WW.repeat(wide));
        b.push('\n');
    }
    b.push_str(&WB.repeat(wide));
    b.push('\n');
    let _ = out.write_all(b.as_bytes());
    Ok(())
}
