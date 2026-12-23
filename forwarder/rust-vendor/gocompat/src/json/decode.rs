//! Decoding: Go 1.27.4's `json.Decoder` (`encoding/json/v2_stream.go`)
//! over `jsontext.Decoder` (`jsontext/decode.go`) for the syntax, then
//! `jsonv2.Unmarshal` of the value with v1's options
//! (`DefaultOptionsV1`: AllowDuplicateNames, AllowInvalidUTF8,
//! MatchCaseInsensitiveNames + MatchCaseSensitiveDelimiter,
//! MergeWithLegacySemantics, ReportErrorsWithLegacySemantics, ...) for
//! the types, and the v1 error forms (`v2_inject.go`, `v2_decode.go`).
//!
//! The syntax pass is iterative (Go recurses): nesting is bounded by Go's
//! 10000 (`maxNestingDepth`, jsontext/state.go:53) without using the
//! stack. The read buffer follows Go's growth (`fetch`, jsontext/decode.go:175)
//! for a reader that fills every read (a `bytes.Reader`, [`Decoder::new`])
//! or for the reads a real reader returned ([`Decoder::with_reads`],
//! driven by `http::server::decode_lazily`), so the error texts that
//! quote the buffered input are Go's for that reader. Under another
//! reader's chunking Go's texts AND offsets can differ: see
//! [`DecodeError::text`].

use super::value::{GoMap, GoTime, Number, Slice, Value};
use super::wire::{self, add, NumState, WireError};
use crate::strings;
use std::collections::BTreeMap;

/// Go `maxNestingDepth` (jsontext/state.go:53).
const MAX_NESTING_DEPTH: usize = 10000;

/// The options of `json.Decoder` enroll uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecodeOpts {
    /// `Decoder.DisallowUnknownFields()`.
    pub disallow_unknown_fields: bool,
}

/// A `Decoder.Decode` error, `err.Error()` = [`DecodeError::text`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// `io.EOF`: no value before the end of the input.
    Eof,
    /// `io.ErrUnexpectedEOF`: the input ended inside a value.
    UnexpectedEof,
    /// A read error of the reader (e.g. `http.MaxBytesError`), its text.
    Io(String),
    /// `*json.SyntaxError`.
    Syntax {
        /// `SyntaxError.Error()`.
        msg: String,
        /// `SyntaxError.Offset` (in the stream).
        offset: u64,
    },
    /// `*json.UnmarshalTypeError`.
    Type {
        /// `Value`, e.g. "string", "number 1.0".
        value: String,
        /// `Type.String()`.
        go_type: String,
        /// `Offset` (Go counts it from the start of the value).
        offset: u64,
        /// `Struct`: the root type's name.
        struct_name: String,
        /// `Field`: the path, "." between tokens.
        field: String,
    },
    /// `json: unknown field "<name>"` (DisallowUnknownFields).
    UnknownField(String),
    /// The error of a type's own unmarshal method (`time.Time`'s
    /// `UnmarshalText`), returned unwrapped as v1 does
    /// (ReportErrorsWithLegacySemantics, v2/arshal_time.go:197).
    Method(String),
}

impl DecodeError {
    /// Go's `err.Error()`, as Go writes it when the input arrives through
    /// a reader that fills every read (a `bytes.Reader`).
    ///
    /// Under a reader that returns short reads (a network body), Go's
    /// errors that quote buffered input depend on where a read ended: an
    /// invalid character cut at the buffer's end is quoted truncated, and
    /// its offset is `pos + len(the truncated rune)`, so both the text and
    /// [`DecodeError::offset`] can differ from Go's for such a reader.
    /// Request-body decode texts must therefore never be logged or
    /// answered: enroll's two request-decode sites (certapi.go:237-262,
    /// invite.go:788-793) answer fixed texts, and any new caller must too.
    pub fn text(&self) -> String {
        match self {
            DecodeError::Eof => "EOF".to_string(),
            DecodeError::UnexpectedEof => "unexpected EOF".to_string(),
            DecodeError::Io(t) | DecodeError::Method(t) => t.clone(),
            DecodeError::Syntax { msg, .. } => msg.clone(),
            DecodeError::UnknownField(name) => {
                format!("json: unknown field {}", crate::strconv::quote(name))
            }
            DecodeError::Type {
                value,
                go_type,
                struct_name,
                field,
                ..
            } => {
                // UnmarshalTypeError.Error (v2_decode.go:132).
                if !struct_name.is_empty() || !field.is_empty() {
                    let last = field.rsplit('.').next().unwrap_or_default();
                    let into = if !last.is_empty() && last.bytes().all(|c| c.is_ascii_digit()) {
                        ""
                    } else {
                        "Go struct field "
                    };
                    format!("json: cannot unmarshal {value} into {into}{struct_name}.{field} of type {go_type}")
                } else {
                    format!("json: cannot unmarshal {value} into Go value of type {go_type}")
                }
            }
        }
    }

    /// `SyntaxError.Offset` / `UnmarshalTypeError.Offset`, if any.
    pub fn offset(&self) -> Option<u64> {
        match self {
            DecodeError::Syntax { offset, .. } | DecodeError::Type { offset, .. } => Some(*offset),
            _ => None,
        }
    }
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text())
    }
}

impl std::error::Error for DecodeError {}

/// A lexical error, or the reader's.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReadErr {
    Wire(WireError),
    Io,
}

impl From<WireError> for ReadErr {
    fn from(e: WireError) -> Self {
        ReadErr::Wire(e)
    }
}

/// The stream: the input the reader will give and Go's buffer bookkeeping
/// (absolute positions).
struct Stream<'a> {
    data: &'a [u8],
    /// The reader's error after `data` (`None` = `io.EOF`).
    read_err: Option<String>,
    /// End of the buffered input (`baseOffset + len(buf)`).
    fetched: usize,
    cap: usize,
    base: usize,
    prev_start: usize,
    prev_end: usize,
    /// The reader's reads as they came ([`Decoder::with_reads`]): each
    /// fetch takes the next one, in place of a read that fills.
    reads: Option<&'a [GoRead]>,
    next_read: usize,
    /// A fetch found no read left: the room Go's next `Read` gets (the
    /// decode is void; read once more and decode again).
    want: Option<usize>,
}

/// One `Read` of Go's reader as it returned: the count and the error that
/// came with it (Go's `fetch` keeps the bytes and drops the error, which
/// the reader returns again on its next read).
pub type GoRead = (usize, Option<crate::http::io::ReadError>);

impl Stream<'_> {
    fn buf(&self, pos: usize) -> &[u8] {
        self.data.get(pos..self.fetched).unwrap_or_default()
    }

    fn byte(&self, pos: usize) -> Option<u8> {
        if pos < self.fetched {
            self.data.get(pos).copied()
        } else {
            None
        }
    }

    /// Go `decoderState.fetch` (jsontext/decode.go:175) for a reader that fills
    /// every read.
    fn fetch(&mut self) -> Result<(), ReadErr> {
        if self.cap == 0 {
            self.cap = 64;
        }
        let len = self.fetched.saturating_sub(self.base);
        let prev_start = self.prev_start.saturating_sub(self.base);
        let mut grow = self.cap <= 2048 && self.cap < self.prev_end / 2;
        grow = grow || (prev_start == 0 && len >= self.cap.saturating_mul(3) / 4);
        if grow {
            self.cap = self.cap.saturating_mul(2);
        }
        self.base = self.prev_start;
        let used = self.fetched.saturating_sub(self.base);
        let room = self.cap.saturating_sub(used);
        if let Some(reads) = self.reads {
            // Read more data into the internal buffer: Go's loop, one
            // recorded read at a time.
            loop {
                if self.want.is_some() {
                    return Err(ReadErr::Io);
                }
                let Some((k, e)) = reads.get(self.next_read) else {
                    self.want = Some(room);
                    return Err(ReadErr::Io);
                };
                self.next_read = add(self.next_read, 1);
                let n = (*k)
                    .min(room)
                    .min(self.data.len().saturating_sub(self.fetched));
                if n > 0 {
                    // ignore errors if any bytes are read
                    self.fetched = add(self.fetched, n);
                    return Ok(());
                }
                match e {
                    None => {}
                    Some(crate::http::io::ReadError::Eof) => {
                        return Err(ReadErr::Wire(WireError::UnexpectedEof))
                    }
                    Some(crate::http::io::ReadError::Other(t)) => {
                        self.read_err = Some(t.clone());
                        return Err(ReadErr::Io);
                    }
                }
            }
        }
        let n = room.min(self.data.len().saturating_sub(self.fetched));
        if n > 0 {
            self.fetched = add(self.fetched, n);
            return Ok(());
        }
        match self.read_err {
            Some(_) => Err(ReadErr::Io),
            None => Err(ReadErr::Wire(WireError::UnexpectedEof)),
        }
    }

    /// Whitespace, fetching while the buffer ends (`consumeWhitespace`,
    /// jsontext/decode.go:839, after the inline `ConsumeWhitespace`).
    fn skip_ws(&mut self, mut pos: usize) -> Result<usize, (usize, ReadErr)> {
        loop {
            pos = add(pos, wire::consume_whitespace(self.buf(pos)));
            if pos == self.fetched {
                self.fetch().map_err(|e| (pos, e))?;
                continue;
            }
            return Ok(pos);
        }
    }

    fn consume_literal(&mut self, pos: usize, lit: &[u8]) -> Result<usize, (usize, ReadErr)> {
        loop {
            let (n, r) = wire::consume_literal(self.buf(pos), lit);
            match r {
                Err(WireError::UnexpectedEof) => {
                    self.fetch().map_err(|e| (add(pos, n), e))?;
                }
                Err(e) => return Err((add(pos, n), e.into())),
                Ok(()) => return Ok(add(pos, n)),
            }
        }
    }

    fn consume_string(&mut self, pos: usize) -> Result<usize, (usize, ReadErr)> {
        let mut n = 0usize;
        loop {
            let (m, r) = wire::consume_string_resumable(self.buf(pos), n);
            n = m;
            match r {
                Err(WireError::UnexpectedEof) => {
                    self.fetch().map_err(|e| (add(pos, n), e))?;
                }
                Err(e) => return Err((add(pos, n), e.into())),
                Ok(()) => return Ok(add(pos, n)),
            }
        }
    }

    fn consume_number(&mut self, pos: usize) -> Result<usize, (usize, ReadErr)> {
        let mut n = 0usize;
        let mut state = NumState::Init;
        loop {
            let (m, s, r) = wire::consume_number_resumable(self.buf(pos), n, state);
            n = m;
            state = s;
            let eof = r == Err(WireError::UnexpectedEof);
            if eof || add(pos, n) == self.fetched {
                let may_terminate = r.is_ok();
                if let Err(e) = self.fetch() {
                    if may_terminate && e == ReadErr::Wire(WireError::UnexpectedEof) {
                        return Ok(add(pos, n));
                    }
                    return Err((pos, e));
                }
                continue;
            }
            return match r {
                Ok(()) => Ok(add(pos, n)),
                Err(e) => Err((add(pos, n), e.into())),
            };
        }
    }

    /// One scalar starting at `pos` (buffered) or the opening of a
    /// container (`consumeValue`, jsontext/decode.go:857, without the recursion).
    fn consume_scalar(&mut self, pos: usize, k: u8) -> Result<usize, (usize, ReadErr)> {
        match k {
            b'n' | b'f' | b't' => {
                let lit: &[u8] = match k {
                    b'n' => b"null",
                    b'f' => b"false",
                    _ => b"true",
                };
                let n = wire::consume_exact(self.buf(pos), lit);
                if n > 0 {
                    return Ok(add(pos, n));
                }
                self.consume_literal(pos, lit)
            }
            b'"' => {
                let n = wire::consume_simple_string(self.buf(pos));
                if n > 0 {
                    return Ok(add(pos, n));
                }
                self.consume_string(pos)
            }
            _ => {
                let n = wire::consume_simple_number(self.buf(pos));
                if n == 0 || add(pos, n) == self.fetched {
                    return self.consume_number(pos);
                }
                Ok(add(pos, n))
            }
        }
    }

    /// Go `consumeValue` / `consumeObject` / `consumeArray` (jsontext/decode.go:857, 972, 1075,
    /// :767, :862) at depth 1, iterative: the end of the value at `pos`.
    fn consume_value(&mut self, mut pos: usize) -> Result<usize, (usize, ReadErr)> {
        // true = object, false = array.
        let mut stack: Vec<bool> = Vec::new();
        enum St {
            Value,
            Name,
            After,
        }
        let mut st = St::Value;
        loop {
            match st {
                St::Value => {
                    let c = self.byte(pos).unwrap_or(0);
                    match wire::kind(c) {
                        k @ (b'n' | b'f' | b't' | b'"' | b'0') => {
                            pos = self.consume_scalar(pos, k)?;
                            st = St::After;
                        }
                        open @ (b'{' | b'[') => {
                            if add(stack.len(), 1) == add(MAX_NESTING_DEPTH, 1) {
                                return Err((pos, WireError::MaxDepth.into()));
                            }
                            pos = self.skip_ws(add(pos, 1))?;
                            let close = if open == b'{' { b'}' } else { b']' };
                            if self.byte(pos) == Some(close) {
                                pos = add(pos, 1);
                                st = St::After;
                            } else {
                                stack.push(open == b'{');
                                st = if open == b'{' { St::Name } else { St::Value };
                            }
                        }
                        _ => {
                            return Err((
                                pos,
                                wire::invalid_character(self.buf(pos), "at start of value").into(),
                            ));
                        }
                    }
                }
                St::Name => {
                    pos = self.skip_ws(pos)?;
                    let n = wire::consume_simple_string(self.buf(pos));
                    pos = if n > 0 {
                        add(pos, n)
                    } else {
                        self.consume_string(pos)?
                    };
                    pos = self.skip_ws(pos)?;
                    if self.byte(pos) != Some(b':') {
                        return Err((
                            pos,
                            wire::invalid_character(
                                self.buf(pos),
                                "after object name (expecting ':')",
                            )
                            .into(),
                        ));
                    }
                    pos = self.skip_ws(add(pos, 1))?;
                    st = St::Value;
                }
                St::After => {
                    let Some(&is_obj) = stack.last() else {
                        return Ok(pos);
                    };
                    pos = self.skip_ws(pos)?;
                    let close = if is_obj { b'}' } else { b']' };
                    match self.byte(pos) {
                        Some(b',') => {
                            pos = add(pos, 1);
                            if is_obj {
                                st = St::Name;
                            } else {
                                pos = self.skip_ws(pos)?;
                                st = St::Value;
                            }
                        }
                        Some(c) if c == close => {
                            pos = add(pos, 1);
                            stack.pop();
                        }
                        _ => {
                            let where_ = if is_obj {
                                "after object value (expecting ',' or '}')"
                            } else {
                                "after array element (expecting ',' or ']')"
                            };
                            return Err((
                                pos,
                                wire::invalid_character(self.buf(pos), where_).into(),
                            ));
                        }
                    }
                }
            }
        }
    }

    /// Go `ReadValue` (jsontext/decode.go:681) at the top level: the value's span.
    fn read_value(&mut self) -> Result<(usize, usize), StreamErr> {
        // invalidatePreviousRead
        self.prev_start = self.prev_end;
        let pos = match self.skip_ws(self.prev_end) {
            Ok(p) => p,
            Err((p, e)) => {
                // io.ErrUnexpectedEOF at depth 1 = io.EOF.
                if e == ReadErr::Wire(WireError::UnexpectedEof) {
                    return Err(StreamErr::Eof);
                }
                return Err(self.wrap(e, p));
            }
        };
        let c = self.byte(pos).unwrap_or(0);
        if c == b':' || c == b',' {
            // checkDelim: no delimiter is wanted at the top level, so the
            // error is at the delimiter whatever follows it.
            return Err(self.wrap(
                wire::invalid_character(self.buf(pos), "at start of value").into(),
                pos,
            ));
        }
        match self.consume_value(pos) {
            Ok(end) => {
                self.prev_start = pos;
                self.prev_end = end;
                Ok((pos, end))
            }
            Err((p, e)) => Err(self.wrap(e, p)),
        }
    }

    /// Go `wrapSyntacticError` (jsontext/errors.go:74) with
    /// ReportErrorsWithLegacySemantics.
    fn wrap(&self, e: ReadErr, pos: usize) -> StreamErr {
        match e {
            ReadErr::Io => StreamErr::Io(self.read_err.clone().unwrap_or_default()),
            ReadErr::Wire(w) => {
                let off = match &w {
                    WireError::UnexpectedEof => pos,
                    WireError::Text(t) => add(pos, t.what.len()),
                    WireError::MaxDepth => add(pos, 1),
                };
                StreamErr::Syntax(w, off)
            }
        }
    }

    /// Go `PeekKind` (jsontext/decode.go:317) at the top level, for `More`.
    fn peek_kind(&mut self) -> Result<u8, StreamErr> {
        let pos = match self.skip_ws(self.prev_end) {
            Ok(p) => p,
            Err((p, e)) => {
                if e == ReadErr::Wire(WireError::UnexpectedEof) {
                    return Err(StreamErr::Eof);
                }
                return Err(self.wrap(e, p));
            }
        };
        let c = self.byte(pos).unwrap_or(0);
        if c == b':' || c == b',' {
            return Err(self.wrap(
                wire::invalid_character(self.buf(pos), "at start of value").into(),
                pos,
            ));
        }
        match wire::kind(c) {
            0 => Err(self.wrap(
                wire::invalid_character(self.buf(pos), "at start of value").into(),
                pos,
            )),
            k => Ok(k),
        }
    }
}

enum StreamErr {
    Eof,
    Io(String),
    Syntax(WireError, usize),
}

/// `transformSyntacticError` (v2_scanner.go:56), then `Decode`'s
/// "unexpected end of JSON input" → `io.ErrUnexpectedEOF`.
fn transform(e: StreamErr) -> DecodeError {
    match e {
        StreamErr::Eof => DecodeError::Eof,
        StreamErr::Io(t) => DecodeError::Io(t),
        StreamErr::Syntax(WireError::UnexpectedEof, _) => DecodeError::UnexpectedEof,
        StreamErr::Syntax(w, off) => {
            let msg = match w {
                WireError::Text(t) => t.text(),
                WireError::MaxDepth => "exceeded max depth".to_string(),
                WireError::UnexpectedEof => String::new(),
            };
            DecodeError::Syntax {
                msg: wire::v1_message(&msg),
                offset: u64::try_from(off).unwrap_or(u64::MAX),
            }
        }
    }
}

/// Go's `json.Decoder` (v2_stream.go) over a body: the bytes its reader
/// gives, then `io.EOF` or a read error.
pub struct Decoder<'a> {
    s: Stream<'a>,
    opts: DecodeOpts,
    err: Option<DecodeError>,
}

impl<'a> Decoder<'a> {
    /// A decoder whose reader gives `data`, then `io.EOF`.
    pub fn new(data: &'a [u8], opts: DecodeOpts) -> Decoder<'a> {
        Decoder {
            s: Stream {
                data,
                read_err: None,
                fetched: 0,
                cap: 0,
                base: 0,
                prev_start: 0,
                prev_end: 0,
                reads: None,
                next_read: 0,
                want: None,
            },
            opts,
            err: None,
        }
    }

    /// A decoder whose reader gives `data`, then fails with `err_text`
    /// (e.g. `http.MaxBytesReader` past its limit: "http: request body too
    /// large"; give it the first `limit` bytes).
    pub fn with_read_error(data: &'a [u8], opts: DecodeOpts, err_text: &str) -> Decoder<'a> {
        let mut d = Decoder::new(data, opts);
        d.s.read_err = Some(err_text.to_string());
        d
    }

    /// `Decode(&v)` into a zero `T`.
    pub fn decode_into<T: GoDecode + Default>(&mut self) -> Result<T, DecodeError> {
        let mut v = T::default();
        self.decode(&mut v)?;
        Ok(v)
    }

    /// `Decode(v)`: Go merges into `v` (MergeWithLegacySemantics).
    pub fn decode<T: GoDecode>(&mut self, v: &mut T) -> Result<(), DecodeError> {
        let (s, e) = self.read()?;
        let b = self.s.data.get(s..e).unwrap_or_default();
        unmarshal(b, v, self.opts)
    }

    /// `Decode(&json.RawMessage)`: the next value's bytes.
    pub fn decode_raw(&mut self) -> Result<Vec<u8>, DecodeError> {
        let (s, e) = self.read()?;
        Ok(self.s.data.get(s..e).unwrap_or_default().to_vec())
    }

    fn read(&mut self) -> Result<(usize, usize), DecodeError> {
        if let Some(e) = &self.err {
            return Err(e.clone());
        }
        match self.s.read_value() {
            Ok(span) => Ok(span),
            Err(e) => {
                let e = transform(e);
                self.err = Some(e.clone());
                Err(e)
            }
        }
    }

    /// A decoder whose reader returns `reads` in turn (Go's `Read`
    /// results: counts and errors; `data` = their bytes, concatenated).
    /// A fetch past the last read stops the decode: [`Decoder::wants_read`]
    /// then gives the room of Go's next `Read`, and the decode is redone
    /// with that read added. Every fetch is then the one Go made, short
    /// reads included, so where the decoder stops, the errors it returns
    /// and how much of the reader it read are Go's by construction.
    pub fn with_reads(data: &'a [u8], reads: &'a [GoRead], opts: DecodeOpts) -> Decoder<'a> {
        let mut d = Decoder::new(data, opts);
        d.s.reads = Some(reads);
        d
    }

    /// The room of the read a fetch found no recorded read for (see
    /// [`Decoder::with_reads`]); None = the decode is complete.
    pub fn wants_read(&self) -> Option<usize> {
        self.s.want
    }

    /// `More()` (v2_stream.go:270): another value follows (anything but the
    /// end of the input, `]` or `}`).
    pub fn more(&mut self) -> bool {
        match self.s.peek_kind() {
            Ok(k) => k != b']' && k != b'}',
            Err(e) => {
                if self.err.is_none() {
                    self.err = Some(transform(e));
                }
                self.err != Some(DecodeError::Eof)
            }
        }
    }
}

/// Go `json.Unmarshal(data, v)` (v2_decode.go:110: `jsonv2.Unmarshal`
/// with `DefaultOptionsV1`): under legacy semantics the whole input is
/// checked first (`CheckNextValue(last)`, v2/arshal.go:457: one value,
/// then only whitespace), so a syntax error anywhere wins over a type
/// error; an input that ends early is "unexpected end of JSON input".
/// Then the value is decoded into `v` (merging, the first type error
/// reported, the rest still decoded).
pub fn unmarshal_bytes<T: GoDecode>(data: &[u8], v: &mut T) -> Result<(), DecodeError> {
    let end_of_input = || DecodeError::Syntax {
        msg: "unexpected end of JSON input".to_string(),
        offset: u64::try_from(data.len()).unwrap_or(u64::MAX),
    };
    let mut s = Stream {
        data,
        read_err: None,
        fetched: 0,
        cap: 0,
        base: 0,
        prev_start: 0,
        prev_end: 0,
        reads: None,
        next_read: 0,
        want: None,
    };
    let (start, end) = match s.read_value() {
        Ok(span) => span,
        Err(StreamErr::Eof) | Err(StreamErr::Syntax(WireError::UnexpectedEof, _)) => {
            return Err(end_of_input())
        }
        Err(e) => return Err(transform(e)),
    };
    match s.skip_ws(end) {
        Ok(p) => {
            let w = wire::invalid_character(s.buf(p), "after top-level value");
            return Err(transform(s.wrap(ReadErr::Wire(w), p)));
        }
        Err((_, ReadErr::Wire(WireError::UnexpectedEof))) => {}
        Err((p, e)) => return Err(transform(s.wrap(e, p))),
    }
    unmarshal(
        data.get(start..end).unwrap_or_default(),
        v,
        DecodeOpts::default(),
    )
}

/// `jsonv2.Unmarshal(b, v, DefaultOptionsV1())` of one syntactically valid
/// value (what `Decode` does with the value `ReadValue` returned).
fn unmarshal<T: GoDecode>(b: &[u8], v: &mut T, opts: DecodeOpts) -> Result<(), DecodeError> {
    let mut u = Unmarshaler {
        b,
        pos: 0,
        opts,
        path: Vec::new(),
        root_name: T::go_name(),
        first: None,
    };
    v.decode_go(&mut u);
    match u.first {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// The semantic pass over one valid value: a cursor, the JSON pointer of
/// the current value, and the first error (v1 reports the first and goes
/// on: `errUnmarshal = cmp.Or(errUnmarshal, err)`).
pub struct Unmarshaler<'b> {
    b: &'b [u8],
    pos: usize,
    opts: DecodeOpts,
    path: Vec<String>,
    root_name: &'static str,
    first: Option<DecodeError>,
}

/// A token or value the cursor read: its kind (`n f t " 0 { } [ ]`) and
/// span.
#[derive(Debug, Clone, Copy)]
pub struct Tok {
    kind: u8,
    start: usize,
    end: usize,
}

impl<'b> Unmarshaler<'b> {
    fn at(&self, i: usize) -> Option<u8> {
        self.b.get(i).copied()
    }

    /// Whitespace and the one delimiter (`,` or `:`) before a token.
    fn skip_sep(&mut self) {
        self.pos = add(
            self.pos,
            wire::consume_whitespace(self.b.get(self.pos..).unwrap_or_default()),
        );
        if matches!(self.at(self.pos), Some(b',' | b':')) {
            self.pos = add(self.pos, 1);
            self.pos = add(
                self.pos,
                wire::consume_whitespace(self.b.get(self.pos..).unwrap_or_default()),
            );
        }
    }

    /// `PeekKind`.
    pub fn peek_kind(&mut self) -> u8 {
        self.skip_sep();
        wire::kind(self.at(self.pos).unwrap_or(0))
    }

    /// The end of the (valid) value at `p`: iterative.
    fn value_end(&self, p: usize) -> usize {
        let mut p = p;
        let mut depth = 0usize;
        loop {
            match self.at(p) {
                None => return p,
                Some(b'"') => {
                    p = add(p, 1);
                    while let Some(c) = self.at(p) {
                        p = add(p, 1);
                        if c == b'\\' {
                            p = add(p, 1);
                        } else if c == b'"' {
                            break;
                        }
                    }
                }
                Some(b'{' | b'[') => {
                    depth = add(depth, 1);
                    p = add(p, 1);
                    continue;
                }
                Some(b'}' | b']') => {
                    depth = depth.saturating_sub(1);
                    p = add(p, 1);
                }
                Some(c) if wire::kind(c) == 0 => {
                    // whitespace, ',' or ':' inside a container
                    p = add(p, 1);
                    continue;
                }
                Some(_) => {
                    while self.at(p).is_some_and(|c| {
                        !matches!(c, b',' | b':' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                    }) {
                        p = add(p, 1);
                    }
                }
            }
            if depth == 0 {
                return p;
            }
        }
    }

    /// `ReadValue`: a whole value.
    pub fn read_value(&mut self) -> Tok {
        self.skip_sep();
        let start = self.pos;
        let end = self.value_end(start);
        self.pos = end;
        Tok {
            kind: wire::kind(self.at(start).unwrap_or(0)),
            start,
            end,
        }
    }

    /// `ReadToken`: `{ } [ ]` alone, else a whole scalar.
    pub fn read_token(&mut self) -> Tok {
        self.skip_sep();
        let start = self.pos;
        let k = wire::kind(self.at(start).unwrap_or(0));
        if matches!(k, b'{' | b'}' | b'[' | b']') {
            self.pos = add(start, 1);
            return Tok {
                kind: k,
                start,
                end: self.pos,
            };
        }
        self.read_value()
    }

    /// `SkipValueRemainder` after a `{` / `[` token.
    fn skip_remainder(&mut self, t: Tok) {
        if matches!(t.kind, b'{' | b'[') {
            self.pos = self.value_end(t.start);
        }
    }

    fn bytes(&self, t: Tok) -> &'b [u8] {
        self.b.get(t.start..t.end).unwrap_or_default()
    }

    /// The unquoted string of a string token.
    pub fn unquote(&self, t: Tok) -> String {
        String::from_utf8(wire::unquote(self.bytes(t)))
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }

    fn note(&mut self, e: DecodeError) {
        if self.first.is_none() {
            self.first = Some(e);
        }
    }

    /// `newUnmarshalErrorAfter[WithValue]` + `transformUnmarshalError`: the
    /// value `t` can't go into `go_type`; `with_number` = a numeric
    /// strconv failure ("number <literal>").
    pub fn type_error(&mut self, t: Tok, go_type: &str, with_number: bool) {
        let value = if with_number {
            format!("number {}", String::from_utf8_lossy(self.bytes(t)))
        } else {
            match t.kind {
                b'n' => "null",
                b'"' => "string",
                b'0' => "number",
                b'f' | b't' => "bool",
                b'[' | b']' => "array",
                _ => "object",
            }
            .to_string()
        };
        let offset = if matches!(t.kind, b'{' | b'[') {
            add(t.start, 1)
        } else {
            t.end
        };
        let field = self.path.join(".");
        let struct_name = if self.path.is_empty() {
            String::new()
        } else {
            self.root_name.to_string()
        };
        self.note(DecodeError::Type {
            value,
            go_type: go_type.to_string(),
            offset: u64::try_from(offset).unwrap_or(u64::MAX),
            struct_name,
            field,
        });
    }

    /// A type's own unmarshal method failed with `text` (kept if it is the
    /// first error, unwrapped).
    pub fn method_error(&mut self, text: String) {
        self.note(DecodeError::Method(text));
    }

    /// The struct arshaler (`makeStructArshaler`, v2/arshal_default.go:1108) over the fields' JSON
    /// tags; `field(u, tag)` decodes the member into the field with that
    /// tag.
    pub fn decode_struct(
        &mut self,
        go_type: &str,
        tags: &[&'static str],
        mut field: impl FnMut(&mut Self, &'static str),
    ) {
        let t = self.read_token();
        match t.kind {
            b'n' => return,
            b'{' => {}
            _ => {
                self.type_error(t, go_type, false);
                self.skip_remainder(t);
                return;
            }
        }
        loop {
            if self.peek_kind() == b'}' {
                self.read_token();
                return;
            }
            let nt = self.read_value();
            let name = self.unquote(nt);
            let tag_name = |tag: &str| tag.split(',').next().unwrap_or_default().to_string();
            // byActualName, then the first case-insensitive match
            // (foldName + strings.EqualFold with MatchCaseSensitiveDelimiter).
            let found = tags.iter().find(|t| tag_name(t) == name).or_else(|| {
                tags.iter()
                    .find(|t| strings::equal_fold(tag_name(t).as_bytes(), name.as_bytes()))
            });
            match found {
                None => {
                    if self.opts.disallow_unknown_fields {
                        self.note(DecodeError::UnknownField(name));
                    }
                    self.read_value();
                }
                Some(&tag) => {
                    self.path.push(escape_pointer_token(&name));
                    field(self, tag);
                    self.path.pop();
                }
            }
        }
    }
}

/// A JSON pointer token: `~` → `~0`, `/` → `~1` (`appendEscapePointerName`).
fn escape_pointer_token(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

/// A Go type `encoding/json` can decode into (its v1 rules, through the
/// v2 arshalers). `go_struct!` implements it for structs.
pub trait GoDecode {
    /// `reflect.Type.String()` of the Go type, for error texts.
    fn go_type() -> String
    where
        Self: Sized;
    /// `reflect.Type.Name()` (a root struct's name in `UnmarshalTypeError`).
    fn go_name() -> &'static str
    where
        Self: Sized,
    {
        ""
    }
    /// Decode the next value into `self` (merging as Go does).
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>);
}

/// Go `string` (`makeStringArshaler`, v2/arshal_default.go:211).
impl GoDecode for String {
    fn go_type() -> String {
        "string".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let t = u.read_value();
        match t.kind {
            b'n' => {}
            b'"' => *self = u.unquote(t),
            _ => u.type_error(t, "string", false),
        }
    }
}

/// A signed Go integer of `bits` bits named `go_type`
/// (`makeIntArshaler`, v2/arshal_default.go:467): `null` keeps the value
/// (None), a number in range is the value, anything else a type error.
fn decode_signed(u: &mut Unmarshaler<'_>, go_type: &str, bits: u32) -> Option<i64> {
    let t = u.read_value();
    match t.kind {
        b'n' => None,
        b'0' => {
            let val = u.bytes(t);
            let (neg, digits) = match val.strip_prefix(b"-") {
                Some(d) => (true, d),
                None => (false, val),
            };
            let (n, ok) = wire::parse_uint(digits);
            let max_int: u64 = 1u64.checked_shl(bits.saturating_sub(1)).unwrap_or(1 << 63);
            let overflow = !ok || (neg && n > max_int) || (!neg && n > max_int.saturating_sub(1));
            if overflow {
                // ErrSyntax and ErrRange read the same in v1's text.
                u.type_error(t, go_type, true);
                return None;
            }
            let v = if neg { n.wrapping_neg() } else { n };
            Some(i64::from_ne_bytes(v.to_ne_bytes()))
        }
        _ => {
            u.type_error(t, go_type, false);
            None
        }
    }
}

/// Go `int` (64-bit; `makeIntArshaler`, v2/arshal_default.go:467).
impl GoDecode for i64 {
    fn go_type() -> String {
        "int".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        if let Some(v) = decode_signed(u, "int", 64) {
            *self = v;
        }
    }
}

/// Go `int64`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Int64(pub i64);

impl GoDecode for Int64 {
    fn go_type() -> String {
        "int64".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        if let Some(v) = decode_signed(u, "int64", 64) {
            self.0 = v;
        }
    }
}

/// Go `int32`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Int32(pub i32);

impl GoDecode for Int32 {
    fn go_type() -> String {
        "int32".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        if let Some(v) = decode_signed(u, "int32", 32) {
            self.0 = i32::try_from(v).unwrap_or(0);
        }
    }
}

/// Go `float32` (`makeFloatArshaler`, v2/arshal_default.go:688): a number
/// that rounds to ±Inf in 32 bits is a type error ("number <literal>").
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Float32(pub f32);

impl GoDecode for Float32 {
    fn go_type() -> String {
        "float32".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let t = u.read_value();
        match t.kind {
            b'n' => {}
            b'0' => {
                let v = std::str::from_utf8(u.bytes(t))
                    .ok()
                    .and_then(|s| s.parse::<f32>().ok());
                match v {
                    Some(f) if f.is_finite() => self.0 = f,
                    _ => u.type_error(t, "float32", true),
                }
            }
            _ => u.type_error(t, "float32", false),
        }
    }
}

/// Go `any` without `UseNumber` (`makeInterfaceArshaler`,
/// v2/arshal_default.go:1798): a fresh value each time, a number is a
/// float64, so one that overflows it is a type error ("number <literal>
/// ... of type float64") at its own path; the value keeps numbers as text.
#[derive(Default)]
pub struct Any(pub Value);

impl std::fmt::Debug for Any {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Any(..)")
    }
}

impl GoDecode for Any {
    fn go_type() -> String {
        "interface {}".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let t = u.read_value();
        self.0 = build_value(u, t);
        // The float64 check, without recursion: (is_array, next index).
        let mut c = Unmarshaler {
            b: u.b.get(t.start..t.end).unwrap_or_default(),
            pos: 0,
            opts: u.opts,
            path: u.path.clone(),
            root_name: u.root_name,
            first: None,
        };
        let mut stack: Vec<(bool, usize)> = Vec::new();
        loop {
            if let Some(top) = stack.last_mut() {
                let close = if top.0 { b']' } else { b'}' };
                if c.peek_kind() == close {
                    c.read_token();
                    stack.pop();
                    if stack.is_empty() {
                        break;
                    }
                    c.path.pop();
                    continue;
                }
                if top.0 {
                    c.path.push(top.1.to_string());
                    top.1 = add(top.1, 1);
                } else {
                    let nt = c.read_value();
                    let name = c.unquote(nt);
                    c.path.push(escape_pointer_token(&name));
                }
            }
            let tok = c.read_token();
            match tok.kind {
                b'{' => {
                    stack.push((false, 0));
                    continue;
                }
                b'[' => {
                    stack.push((true, 0));
                    continue;
                }
                b'0' => {
                    let finite = std::str::from_utf8(c.bytes(tok))
                        .ok()
                        .and_then(|s| s.parse::<f64>().ok())
                        .is_some_and(f64::is_finite);
                    if !finite {
                        c.type_error(tok, "float64", true);
                    }
                }
                _ => {}
            }
            if stack.is_empty() {
                break;
            }
            c.path.pop();
        }
        if let Some(e) = c.first {
            u.note(e);
        }
    }
}

/// Go `bool` (`makeBoolArshaler`, v2/arshal_default.go:126).
impl GoDecode for bool {
    fn go_type() -> String {
        "bool".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let t = u.read_token();
        match t.kind {
            b'n' => {}
            b't' => *self = true,
            b'f' => *self = false,
            _ => {
                u.type_error(t, "bool", false);
                u.skip_remainder(t);
            }
        }
    }
}

/// Go `*T` (`makePointerArshaler`, v2/arshal_default.go:1718): `null` = nil, else the pointee
/// (allocated when nil) gets the value.
impl<T: GoDecode + Default> GoDecode for Option<T> {
    fn go_type() -> String {
        format!("*{}", T::go_type())
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        if u.peek_kind() == b'n' {
            u.read_token();
            *self = None;
            return;
        }
        self.get_or_insert_with(T::default).decode_go(u);
    }
}

/// Go `[]T` (`makeSliceArshaler`, v2/arshal_default.go:1468) with v1's merge: the existing backing
/// array is reused up to its capacity and its elements are decoded into,
/// not zeroed (so `null` keeps an old element), grown as Go grows it.
impl<T: GoDecode + Default + super::value::GoElem> GoDecode for Slice<T> {
    fn go_type() -> String {
        format!("[]{}", T::go_type())
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let t = u.read_token();
        match t.kind {
            b'n' => *self = Slice::nil(),
            b'[' => {
                let mut i = 0usize;
                loop {
                    if u.peek_kind() == b']' {
                        u.read_token();
                        break;
                    }
                    self.ensure_slot(i);
                    u.path.push(i.to_string());
                    if let Some(slot) = self.slot_mut(i) {
                        slot.decode_go(u);
                    }
                    u.path.pop();
                    i = add(i, 1);
                }
                self.finish_decode(i);
            }
            _ => {
                u.type_error(t, &Self::go_type(), false);
                u.skip_remainder(t);
            }
        }
    }
}

/// Go `any` (`makeInterfaceArshaler`, v2/arshal_default.go:1798) with UseNumber: always a fresh value
/// (v1 replaces an interface's non-pointer value), numbers as their text.
impl GoDecode for Value {
    fn go_type() -> String {
        "interface {}".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let t = u.read_value();
        *self = build_value(u, t);
    }
}

/// The `any` value of one valid JSON value, without recursion.
fn build_value(u: &Unmarshaler<'_>, t: Tok) -> Value {
    enum Frame {
        Arr(Vec<Value>),
        Obj(BTreeMap<String, Value>, Option<String>),
    }
    let mut c = Unmarshaler {
        b: u.b.get(t.start..t.end).unwrap_or_default(),
        pos: 0,
        opts: u.opts,
        path: Vec::new(),
        root_name: "",
        first: None,
    };
    let mut stack: Vec<Frame> = Vec::new();
    loop {
        // In an object, read the member's name first.
        if let Some(Frame::Obj(_, key @ None)) = stack.last_mut() {
            if c.peek_kind() == b'}' {
                c.read_token();
                let Some(Frame::Obj(m, _)) = stack.pop() else {
                    return Value::Null;
                };
                if let Some(v) = place(&mut stack, Value::Object(m)) {
                    return v;
                }
                continue;
            }
            let nt = c.read_value();
            *key = Some(c.unquote(nt));
            continue;
        }
        if let Some(Frame::Arr(_)) = stack.last() {
            if c.peek_kind() == b']' {
                c.read_token();
                let Some(Frame::Arr(a)) = stack.pop() else {
                    return Value::Null;
                };
                if let Some(v) = place(&mut stack, Value::Array(a)) {
                    return v;
                }
                continue;
            }
        }
        let tok = c.read_token();
        let v = match tok.kind {
            b'{' => {
                stack.push(Frame::Obj(BTreeMap::new(), None));
                continue;
            }
            b'[' => {
                stack.push(Frame::Arr(Vec::new()));
                continue;
            }
            b'n' => Value::Null,
            b't' => Value::Bool(true),
            b'f' => Value::Bool(false),
            b'"' => Value::String(c.unquote(tok)),
            _ => Value::Number(Number::from_valid(
                String::from_utf8_lossy(c.bytes(tok)).into_owned(),
            )),
        };
        if let Some(v) = place(&mut stack, v) {
            return v;
        }
    }

    // Puts a finished value into its parent; at the top it is the result.
    fn place(stack: &mut [Frame], v: Value) -> Option<Value> {
        match stack.last_mut() {
            None => Some(v),
            Some(Frame::Arr(a)) => {
                a.push(v);
                None
            }
            Some(Frame::Obj(m, key)) => {
                // Last duplicate wins (each one decoded fresh).
                m.insert(key.take().unwrap_or_default(), v);
                None
            }
        }
    }
}

/// Go `map[string]V` (`makeMapArshaler`, v2/arshal_default.go:885) with
/// v1's merge: `null` = nil; an object into an existing map adds to it
/// (a nil map is made first); every entry is decoded into a fresh zero V
/// (MergeWithLegacySemantics), the last duplicate winning.
impl<V: GoDecode + Default> GoDecode for GoMap<V> {
    fn go_type() -> String {
        format!("map[string]{}", V::go_type())
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let t = u.read_token();
        match t.kind {
            b'n' => self.0 = None,
            b'{' => {
                let m = self.0.get_or_insert_with(BTreeMap::new);
                loop {
                    if u.peek_kind() == b'}' {
                        u.read_token();
                        break;
                    }
                    let nt = u.read_value();
                    let name = u.unquote(nt);
                    u.path.push(escape_pointer_token(&name));
                    let mut v = V::default();
                    v.decode_go(u);
                    u.path.pop();
                    m.insert(name, v);
                }
            }
            _ => {
                u.type_error(t, &Self::go_type(), false);
                u.skip_remainder(t);
            }
        }
    }
}

/// Go `time.Time` (v2/arshal_time.go:160) under v1's options: `null`
/// keeps the value (MergeWithLegacySemantics); a string is
/// `Time.UnmarshalText` = `parseStrictRFC3339` with its strict checks off
/// in Go 1.27.4 (time/format_rfc3339.go:168), i.e. `time.Parse(RFC3339)`,
/// its error unwrapped; anything else is a type error.
impl GoDecode for GoTime {
    fn go_type() -> String {
        "time.Time".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let t = u.read_value();
        match t.kind {
            b'n' => {}
            b'"' => {
                let s = wire::unquote(u.bytes(t));
                match crate::gotime::parse_rfc3339(&s) {
                    Ok(v) => self.0 = v,
                    Err(e) => u.method_error(e.to_string()),
                }
            }
            _ => u.type_error(t, "time.Time", false),
        }
    }
}

/// `[]any`'s element: an interface (two words, pointers).
impl super::value::GoElem for Any {
    const GO_SIZE: usize = 16;
    const GO_NOSCAN: bool = false;
}
