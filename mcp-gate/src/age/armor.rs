//! armor/armor.go (age v1.4.0) `armoredReader`, read to its end: the
//! decoded file, or `armor.Error`.

use gocompat::base64::Encoding;
use gocompat::strings::trim_space;

use super::header::BYTES_PER_LINE;
use super::{err, AgeError, ErrorKind};

const HEADER: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
const FOOTER: &[u8] = b"-----END AGE ENCRYPTED FILE-----";
/// armor.go `maxWhitespace` (leading and trailing).
const MAX_WHITESPACE: usize = 1024;
/// format.go `ColumnsPerLine`.
const COLUMNS_PER_LINE: usize = 64;
/// bufio.NewReader's buffer: `ReadSlice('\n')` fails with ErrBufferFull
/// ("column limit exceeded") on a line that doesn't fit it with its `\n`.
const BUFIO_SIZE: usize = 4096;

/// `base64.StdEncoding.Strict()`.
const B64: Encoding = Encoding::STD.strict();

struct Lines<'a> {
    rest: &'a [u8],
}

impl<'a> Lines<'a> {
    /// armor.go `getLine`: one `\n` and then one `\r` trimmed; a line of
    /// the 4096-byte buffer without `\n` fails; at EOF the last bytes are
    /// a line, and none left is io.ErrUnexpectedEOF.
    fn get(&mut self) -> Result<&'a [u8], AgeError> {
        let window = self
            .rest
            .get(..BUFIO_SIZE.min(self.rest.len()))
            .unwrap_or_default();
        let (line, advance) = match window.iter().position(|&c| c == b'\n') {
            Some(i) => (self.rest.get(..i).unwrap_or_default(), i.saturating_add(1)),
            None if self.rest.len() >= BUFIO_SIZE => return err(ErrorKind::Armor),
            None if self.rest.is_empty() => return err(ErrorKind::Armor),
            None => (self.rest, self.rest.len()),
        };
        self.rest = self.rest.get(advance..).unwrap_or_default();
        Ok(line.strip_suffix(b"\r").unwrap_or(line))
    }

    /// armor.go `drainTrailing`: at most 1024 more bytes, all white space
    /// (Go's `bytes.TrimSpace`, Unicode), and fewer than 1024 of them.
    fn drain_trailing(&self) -> Result<(), AgeError> {
        let buf = self
            .rest
            .get(..MAX_WHITESPACE.min(self.rest.len()))
            .unwrap_or_default();
        if !trim_space(buf).is_empty() || buf.len() == MAX_WHITESPACE {
            return err(ErrorKind::Armor);
        }
        Ok(())
    }
}

/// The armored file's bytes, decoded.
pub(super) fn decode(input: &[u8]) -> Result<Vec<u8>, AgeError> {
    let mut lines = Lines { rest: input };
    let mut removed: usize = 0;
    loop {
        let line = lines.get()?;
        if trim_space(line).is_empty() {
            // Leading white-space lines: their length plus one each.
            removed = removed.saturating_add(line.len()).saturating_add(1);
            if removed > MAX_WHITESPACE {
                return err(ErrorKind::Armor);
            }
            continue;
        }
        if line != HEADER {
            return err(ErrorKind::Armor);
        }
        break;
    }
    let mut out = Vec::with_capacity(input.len().saturating_div(4).saturating_mul(3));
    loop {
        let line = lines.get()?;
        if line == FOOTER {
            lines.drain_trailing()?;
            return Ok(out);
        }
        if line.is_empty() || line.len() > COLUMNS_PER_LINE {
            return err(ErrorKind::Armor);
        }
        // Newlines base64 would skip.
        if line.iter().any(|&c| c == b'\n' || c == b'\r') {
            return err(ErrorKind::Armor);
        }
        let decoded = B64.decode_string(line).or_else(|_| err(ErrorKind::Armor))?;
        out.extend_from_slice(&decoded);
        if decoded.len() < BYTES_PER_LINE {
            if lines.get()? != FOOTER {
                return err(ErrorKind::Armor);
            }
            lines.drain_trailing()?;
            return Ok(out);
        }
    }
}
