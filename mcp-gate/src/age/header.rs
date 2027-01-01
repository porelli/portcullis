//! internal/format (age v1.4.0): the header grammar, its 2 MiB, 1024-stanza
//! and 129-argument bounds, and `MarshalWithoutMAC` for the MAC.

use gocompat::base64::Encoding;

use super::{err, AgeError, ErrorKind};

const INTRO: &[u8] = b"age-encryption.org/v1\n";
const STANZA_PREFIX: &[u8] = b"->";
const FOOTER_PREFIX: &[u8] = b"---";
/// format.go `maxHeaderBytes`.
const MAX_HEADER_BYTES: usize = 2 << 20;
/// format.go `maxRecipientStanzas`.
const MAX_STANZAS: usize = 1024;
/// format.go `maxStanzaArgs`: splitArgs refuses once it holds more.
const MAX_STANZA_ARGS: usize = 128;
/// format.go `BytesPerLine` (`ColumnsPerLine` 64 / 4 * 3).
pub(super) const BYTES_PER_LINE: usize = 48;
const COLUMNS_PER_LINE: usize = 64;

/// `base64.RawStdEncoding.Strict()`.
const B64: Encoding = Encoding::RAW_STD.strict();

/// A recipient stanza (format.go `Stanza`).
pub(super) struct Stanza {
    pub(super) typ: Vec<u8>,
    pub(super) args: Vec<Vec<u8>>,
    pub(super) body: Vec<u8>,
}

/// format.go `Header`.
pub(super) struct Header {
    pub(super) stanzas: Vec<Stanza>,
    pub(super) mac: Vec<u8>,
}

/// format.go `DecodeString`: no CR / LF (Go's decoder would skip them),
/// then RawStdEncoding.Strict().
pub(super) fn decode_b64(s: &[u8]) -> Result<Vec<u8>, AgeError> {
    if s.iter().any(|&c| c == b'\r' || c == b'\n') {
        return err(ErrorKind::Header);
    }
    B64.decode_string(s).or_else(|_| err(ErrorKind::Header))
}

/// format.go `isValidString`: non-empty, every rune in 33..=126 (an
/// invalid UTF-8 byte is RuneError, so this is byte-wise).
fn is_valid_string(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|c| (33..=126).contains(c))
}

/// format.go `splitArgs`: the line without its `\n`, cut at the first
/// space; a bad or 130th argument returns the whole line and no argument.
fn split_args(line: &[u8]) -> (&[u8], Vec<&[u8]>) {
    let l = line.strip_suffix(b"\n").unwrap_or(line);
    let Some(sp) = l.iter().position(|&c| c == b' ') else {
        return (l, Vec::new());
    };
    let prefix = l.get(..sp).unwrap_or_default();
    let rest = l.get(sp.saturating_add(1)..).unwrap_or_default();
    let mut args = Vec::new();
    for arg in rest.split(|&c| c == b' ') {
        if !is_valid_string(arg) || args.len() > MAX_STANZA_ARGS {
            return (l, Vec::new());
        }
        args.push(arg);
    }
    (prefix, args)
}

/// format.go `headerReader` over the decoded file: every byte read counts
/// toward 2 MiB.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or_default()
    }

    /// `ReadBytes('\n')` that must find the `\n` (every caller refuses
    /// EOF); over 2 MiB in all refuses.
    fn line(&mut self) -> Result<&'a [u8], AgeError> {
        let rest = self.rest();
        let end = match rest.iter().position(|&c| c == b'\n') {
            Some(i) => i.saturating_add(1),
            None => return err(ErrorKind::Header),
        };
        let total = self
            .pos
            .checked_add(end)
            .ok_or(AgeError::new(ErrorKind::Header))?;
        if total > MAX_HEADER_BYTES {
            return err(ErrorKind::Header);
        }
        let line = rest.get(..end).unwrap_or_default();
        self.pos = total;
        Ok(line)
    }

    /// `Peek(3)`.
    fn peek3(&self) -> Result<&'a [u8], AgeError> {
        if self.pos.saturating_add(3) > MAX_HEADER_BYTES {
            return err(ErrorKind::Header);
        }
        self.rest().get(..3).ok_or(AgeError::new(ErrorKind::Header))
    }

    /// format.go `ReadStanza`.
    fn stanza(&mut self) -> Result<Stanza, AgeError> {
        let line = self.line()?;
        if !line.starts_with(STANZA_PREFIX) {
            return err(ErrorKind::Header);
        }
        let (prefix, args) = split_args(line);
        let Some((typ, args)) = args.split_first() else {
            return err(ErrorKind::Header);
        };
        if prefix != STANZA_PREFIX {
            return err(ErrorKind::Header);
        }
        let mut s = Stanza {
            typ: typ.to_vec(),
            args: args.iter().map(|a| a.to_vec()).collect(),
            body: Vec::new(),
        };
        loop {
            let line = self.line()?;
            let b = decode_b64(line.strip_suffix(b"\n").unwrap_or(line))?;
            if b.len() > BYTES_PER_LINE {
                return err(ErrorKind::Header);
            }
            s.body.extend_from_slice(&b);
            if b.len() < BYTES_PER_LINE {
                // A stanza body always ends with a short line.
                return Ok(s);
            }
        }
    }
}

/// format.go `Parse`: the header and the payload after it.
pub(super) fn parse(file: &[u8]) -> Result<(Header, &[u8]), AgeError> {
    let mut r = Reader { buf: file, pos: 0 };
    if r.line()? != INTRO {
        return err(ErrorKind::Header);
    }
    let mut stanzas = Vec::new();
    let mac = loop {
        if r.peek3()? == FOOTER_PREFIX {
            let line = r.line()?;
            let (prefix, args) = split_args(line);
            let [arg] = args.as_slice() else {
                return err(ErrorKind::Header);
            };
            if prefix != FOOTER_PREFIX {
                return err(ErrorKind::Header);
            }
            let mac = decode_b64(arg)?;
            if mac.len() != 32 {
                return err(ErrorKind::Header);
            }
            break mac;
        }
        if stanzas.len() == MAX_STANZAS {
            return err(ErrorKind::Header);
        }
        stanzas.push(r.stanza()?);
    };
    if stanzas.is_empty() {
        return err(ErrorKind::Header);
    }
    Ok((Header { stanzas, mac }, r.rest()))
}

impl Header {
    /// format.go `MarshalWithoutMAC` (the parsed header re-encoded: equal
    /// to the bytes read, since the parser takes canonical forms only).
    pub(super) fn marshal_without_mac(&self) -> Vec<u8> {
        let mut w = Vec::new();
        w.extend_from_slice(INTRO);
        for s in &self.stanzas {
            w.extend_from_slice(b"-> ");
            w.extend_from_slice(&s.typ);
            for a in &s.args {
                w.push(b' ');
                w.extend_from_slice(a);
            }
            w.push(b'\n');
            let enc = B64.encode_to_string(&s.body);
            let mut rest = enc.as_bytes();
            while let Some((line, tail)) = rest.split_at_checked(COLUMNS_PER_LINE) {
                w.extend_from_slice(line);
                w.push(b'\n');
                rest = tail;
            }
            w.extend_from_slice(rest);
            w.push(b'\n');
        }
        w.extend_from_slice(FOOTER_PREFIX);
        w
    }
}
