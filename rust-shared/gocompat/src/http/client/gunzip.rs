//! compress/gzip.Reader (multistream) as net/http's gzipReader reads a
//! response body: fed the raw body as it arrives, it decompresses what it
//! holds, at most what the caller asks for, and asks for more input only
//! when it can't go on. So neither side is ever buffered whole: the
//! compressed input held is at most one gzip header (≤ 64 KiB + 1 KiB)
//! plus one read of the connection, the output at most the caller's limit
//! (Go's `io.LimitReader` over the gzipReader stops a gzip bomb the same
//! way).

use flate2::{Crc, Decompress, FlushDecompress, Status};
use zeroize::Zeroizing;

use super::{push_secret, ClientError};

/// The output of one inflate call (the size `gunzip_into` always used).
pub(super) const OUT_CHUNK: usize = 32 * 1024;

enum State {
    /// Before a member's header (or at the body's end).
    Header,
    Deflate {
        z: Box<Decompress>,
        crc: Crc,
        size: u32,
    },
    Trailer {
        crc: u32,
        size: u32,
    },
}

/// Why [`Gunzip::run`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// It needs more of the raw body.
    NeedInput,
    /// `max` bytes were written.
    Full,
    /// The body's clean end (every member's trailer checked).
    End,
}

/// The streaming gzip reader.
pub(super) struct Gunzip {
    buf: Zeroizing<Vec<u8>>,
    state: State,
    chunk: Zeroizing<Vec<u8>>,
}

/// Go's error when the input runs out mid-stream: the body's own error,
/// else `unexpected EOF`.
fn short(tail: &Option<ClientError>) -> ClientError {
    match tail {
        Some(e) => e.clone(),
        None => ClientError::text_of("unexpected EOF"),
    }
}

fn need_more(end: Option<&Option<ClientError>>) -> Result<Step, ClientError> {
    match end {
        None => Ok(Step::NeedInput),
        Some(tail) => Err(short(tail)),
    }
}

fn u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([
        b.first().copied().unwrap_or(0),
        b.get(1).copied().unwrap_or(0),
    ])
}

fn u32_le(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([
        b.get(i).copied().unwrap_or(0),
        b.get(i.saturating_add(1)).copied().unwrap_or(0),
        b.get(i.saturating_add(2)).copied().unwrap_or(0),
        b.get(i.saturating_add(3)).copied().unwrap_or(0),
    ])
}

/// `readHeader` over the bytes held: its length, `None` while more input
/// is needed, or Go's error.
fn parse_header(data: &[u8]) -> Result<Option<usize>, ClientError> {
    let Some(hdr) = data.get(..10) else {
        return Ok(None);
    };
    if hdr.first() != Some(&0x1f) || hdr.get(1) != Some(&0x8b) || hdr.get(2) != Some(&8) {
        return Err(ClientError::text_of("gzip: invalid header"));
    }
    let flg = hdr.get(3).copied().unwrap_or(0);
    let mut digest = Crc::new();
    digest.update(hdr);
    let mut pos = 10usize;
    if flg & 4 != 0 {
        let Some(x) = data.get(pos..pos.saturating_add(2)) else {
            return Ok(None);
        };
        digest.update(x);
        let xlen = usize::from(u16_le(x));
        pos = pos.saturating_add(2);
        let Some(extra) = data.get(pos..pos.saturating_add(xlen)) else {
            return Ok(None);
        };
        digest.update(extra);
        pos = pos.saturating_add(xlen);
    }
    for flag in [8u8, 16u8] {
        if flg & flag != 0 {
            // readString: at most 512 bytes with the NUL.
            let mut i = 0usize;
            loop {
                if i >= 512 {
                    return Err(ClientError::text_of("gzip: invalid header"));
                }
                let Some(&b) = data.get(pos.saturating_add(i)) else {
                    return Ok(None);
                };
                i = i.saturating_add(1);
                if b == 0 {
                    break;
                }
            }
            if let Some(s) = data.get(pos..pos.saturating_add(i)) {
                digest.update(s);
            }
            pos = pos.saturating_add(i);
        }
    }
    if flg & 2 != 0 {
        let Some(x) = data.get(pos..pos.saturating_add(2)) else {
            return Ok(None);
        };
        let have = digest.sum().to_le_bytes();
        if u16_le(x) != u16_le(&have) {
            return Err(ClientError::text_of("gzip: invalid header"));
        }
        pos = pos.saturating_add(2);
    }
    Ok(Some(pos))
}

impl Gunzip {
    pub(super) fn new() -> Gunzip {
        Gunzip {
            buf: Zeroizing::new(Vec::new()),
            state: State::Header,
            chunk: Zeroizing::new(vec![0u8; OUT_CHUNK]),
        }
    }

    /// Where the next raw read goes.
    pub(super) fn input(&mut self) -> &mut Zeroizing<Vec<u8>> {
        &mut self.buf
    }

    /// Decompresses what is held into `out`, at most `max` more bytes.
    /// `end` = the raw body ended, with its error (`None` = a clean EOF).
    /// After an error the reader is unusable (the caller keeps the error).
    pub(super) fn run(
        &mut self,
        end: Option<&Option<ClientError>>,
        out: &mut Zeroizing<Vec<u8>>,
        max: usize,
    ) -> Result<Step, ClientError> {
        let mut made_total = 0usize;
        loop {
            let next = match &mut self.state {
                State::Header => {
                    if self.buf.is_empty() {
                        // The first header's io.EOF ends the body too.
                        return match end {
                            None => Ok(Step::NeedInput),
                            Some(None) => Ok(Step::End),
                            Some(Some(e)) => Err(e.clone()),
                        };
                    }
                    let Some(n) = parse_header(&self.buf)? else {
                        return need_more(end);
                    };
                    self.buf.drain(..n);
                    State::Deflate {
                        z: Box::new(Decompress::new(false)),
                        crc: Crc::new(),
                        size: 0,
                    }
                }
                State::Deflate { z, crc, size } => {
                    let room = max.saturating_sub(made_total);
                    if room == 0 {
                        return Ok(Step::Full);
                    }
                    let cap = room.min(OUT_CHUNK);
                    let Some(chunk) = self.chunk.get_mut(..cap) else {
                        return Err(ClientError::text_of("unexpected EOF"));
                    };
                    let before_in = z.total_in();
                    let before_out = z.total_out();
                    let st = z.decompress(&self.buf, chunk, FlushDecompress::None);
                    let used = usize::try_from(z.total_in().saturating_sub(before_in)).unwrap_or(0);
                    let made =
                        usize::try_from(z.total_out().saturating_sub(before_out)).unwrap_or(0);
                    let held = self.buf.len();
                    self.buf.drain(..used.min(held));
                    let produced = chunk.get(..made).unwrap_or_default();
                    crc.update(produced);
                    *size = size.wrapping_add(u32::try_from(made).unwrap_or(u32::MAX));
                    push_secret(out, produced);
                    made_total = made_total.saturating_add(made);
                    match st {
                        Ok(Status::StreamEnd) => State::Trailer {
                            crc: crc.sum(),
                            size: *size,
                        },
                        Ok(_) => {
                            if used == 0 && made == 0 {
                                // Needs more input than is held.
                                return need_more(end);
                            }
                            continue;
                        }
                        Err(_) => {
                            return Err(ClientError::Text(
                                format!("flate: corrupt input before offset {}", z.total_in())
                                    .into_bytes(),
                            ))
                        }
                    }
                }
                State::Trailer { crc, size } => {
                    // The trailer: CRC-32 and size.
                    let Some(t) = self.buf.get(..8) else {
                        return need_more(end);
                    };
                    if u32_le(t, 0) != *crc || u32_le(t, 4) != *size {
                        return Err(ClientError::text_of("gzip: invalid checksum"));
                    }
                    self.buf.drain(..8);
                    State::Header
                }
            };
            self.state = next;
        }
    }
}

/// Decompresses `data` as Go's gzip.Reader reads a body that ends with
/// `tail` (None = a clean io.EOF), keeping in `out` what was decompressed
/// before an error (`io.ReadAll` over Go's gzip.Reader: the bytes, then
/// the error). The partial output after a corrupt stream is best-effort
/// (flate's chunking), never vector-pinned.
pub fn gunzip_into(
    data: &[u8],
    tail: Option<ClientError>,
    out: &mut Zeroizing<Vec<u8>>,
) -> Result<(), ClientError> {
    let mut g = Gunzip::new();
    push_secret(g.input(), data);
    match g.run(Some(&tail), out, usize::MAX)? {
        Step::End => Ok(()),
        // Never with the end known and no limit; fail closed.
        Step::NeedInput | Step::Full => Err(short(&tail)),
    }
}
