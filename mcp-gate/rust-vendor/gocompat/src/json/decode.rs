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
//! stack. [`unmarshal_bytes`] and [`valid`] hold the whole input as the
//! buffer from the start (Go's `GetBufferedDecoder`); a [`Decoder`]'s
//! read buffer follows Go's growth (`fetch`, jsontext/decode.go:175)
//! for a reader that fills every read (a `bytes.Reader`, [`Decoder::new`])
//! or for a real reader read as Go reads it, one `Read` per fetch with
//! the fetch's room ([`ReaderDecoder`]), so the error texts that quote
//! the buffered input are Go's for that reader. One stream lives for the
//! whole decode and resumes at each fetch, as Go's does: a body costs its
//! length however it is chunked. Under another
//! reader's chunking Go's texts AND offsets can differ: see
//! [`DecodeError::text`].

pub use super::jose::JoseDecoder;
pub use super::seg::SegDecoder;
use super::value::{GoMap, GoTime, Number, RawMessage, Slice, Value};
use super::wire::{self, add, NumState, WireError};
use crate::http::io::ReadError;
use crate::http::server::AsyncGoReader;
use crate::strings;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Go `maxNestingDepth` (jsontext/state.go:53).
const MAX_NESTING_DEPTH: usize = 10000;

/// The `offset` of a [`DecodeError::Syntax`] / [`DecodeError::Type`]
/// whose Go error carries no real offset (segmentio's: Go's `Offset` is
/// always 0 there); [`DecodeError::offset`] is `None` for it.
pub const NO_OFFSET: u64 = u64::MAX;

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
        /// `SyntaxError.Offset` (in the stream), or [`NO_OFFSET`].
        offset: u64,
    },
    /// `*json.UnmarshalTypeError`.
    Type {
        /// `Value`, e.g. "string", "number 1.0".
        value: String,
        /// `Type.String()`.
        go_type: String,
        /// `Offset` (Go counts it from the start of the value; go-jose
        /// from the start of the input), or [`NO_OFFSET`].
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
    /// Any other error, its text: the segmentio mode's nesting limit
    /// ("json: exceeded maximum nesting depth of 1000"), the jose16
    /// mode's "json: duplicate key '<k>' in object", a type a mode has no
    /// decode for.
    Other(String),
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
            DecodeError::Io(t) | DecodeError::Method(t) | DecodeError::Other(t) => t.clone(),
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

    /// `SyntaxError.Offset` / `UnmarshalTypeError.Offset`, if Go reports
    /// one: `None` for an `offset` of [`NO_OFFSET`] (the segmentio mode,
    /// whose errors leave Go's `Offset` 0 whatever the position).
    pub fn offset(&self) -> Option<u64> {
        match self {
            DecodeError::Syntax { offset, .. } | DecodeError::Type { offset, .. } => {
                Some(*offset).filter(|&o| o != NO_OFFSET)
            }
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

/// Where the stream's bytes come from: Go's `d.rd.Read(d.buf[len:cap])`.
trait Src: Send {
    /// Every byte read so far.
    fn data(&self) -> &[u8];
    /// One `Read` of up to `room` bytes after the first `fetched`: the
    /// count and the error that came with it.
    fn read(
        &mut self,
        fetched: usize,
        room: usize,
    ) -> impl std::future::Future<Output = (usize, Option<ReadError>)> + Send;
}

/// A `bytes.Reader`-like source over `data`: every read fills, then
/// `io.EOF` or the error `err`.
struct Mem<'a> {
    data: &'a [u8],
    err: Option<String>,
}

impl Src for Mem<'_> {
    fn data(&self) -> &[u8] {
        self.data
    }

    fn read(
        &mut self,
        fetched: usize,
        room: usize,
    ) -> impl std::future::Future<Output = (usize, Option<ReadError>)> + Send {
        let n = room.min(self.data.len().saturating_sub(fetched));
        let e = if n > 0 {
            None
        } else {
            Some(match &self.err {
                Some(t) => ReadError::Other(t.clone()),
                None => ReadError::Eof,
            })
        };
        std::future::ready((n, e))
    }
}

/// A real reader, read as Go's decoder reads it: each fetch is one `Read`
/// with exactly the fetch's room, into a buffer that keeps every byte
/// read (zeroed when dropped; it grows by doubling, so filling it costs
/// its length).
struct Reader<'r, R: ?Sized> {
    r: &'r mut R,
    buf: Zeroizing<Vec<u8>>,
    filled: usize,
}

impl<R: AsyncGoReader + ?Sized> Src for Reader<'_, R> {
    fn data(&self) -> &[u8] {
        self.buf.get(..self.filled).unwrap_or_default()
    }

    async fn read(&mut self, fetched: usize, room: usize) -> (usize, Option<ReadError>) {
        {
            let need = add(fetched, room);
            if self.buf.len() < need {
                // The old buffer is zeroed as it drops.
                let mut grown =
                    Zeroizing::new(vec![0u8; need.max(self.buf.len().saturating_mul(2))]);
                if let (Some(dst), Some(src)) =
                    (grown.get_mut(..self.filled), self.buf.get(..self.filled))
                {
                    dst.copy_from_slice(src);
                }
                self.buf = grown;
            }
            let Some(dst) = self.buf.get_mut(fetched..need) else {
                return (0, Some(ReadError::Other(String::new())));
            };
            let (n, e) = self.r.read(dst).await;
            let n = n.min(room);
            self.filled = add(fetched, n);
            (n, e)
        }
    }
}

/// The stream: the input source and Go's buffer bookkeeping (absolute
/// positions). One stream lives for the whole decode and resumes at each
/// fetch, as Go's `jsontext.Decoder` does, so a body costs its length
/// however it is chunked (`work` counts it).
struct Stream<S> {
    src: S,
    /// The reader's error after its bytes (`None` = `io.EOF`).
    read_err: Option<String>,
    /// End of the buffered input (`baseOffset + len(buf)`).
    fetched: usize,
    cap: usize,
    base: usize,
    prev_start: usize,
    prev_end: usize,
    /// Scan steps: every fetch and every scanner call counts 1 plus the
    /// bytes it read or consumed. A fast path that fails stops before the
    /// first byte the resumable scanner then consumes, so this bounds the
    /// bytes examined within a factor of two.
    work: u64,
    /// The token state machine (`Tokens`, jsontext/state.go:140): what
    /// `Token` has opened so far.
    toks: Toks,
    /// `GetBufferedDecoder(b)` (no reader): the whole input is the buffer
    /// from the start and a fetch only ends it (`fetch`, go1.27.5
    /// jsontext/decode.go:182: `d.rd == nil` → `io.ErrUnexpectedEOF`).
    buffered: bool,
}

/// One level of Go's `stateMachine` (`stateEntry`, jsontext/state.go):
/// object or array, and how many names + values / elements it has had.
#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    obj: bool,
    count: u64,
}

impl Entry {
    /// `NeedObjectName`: an object at an even count.
    fn need_name(self) -> bool {
        self.obj && self.count.is_multiple_of(2)
    }

    /// `needObjectValue` (= `needImplicitColon`): an object at an odd count.
    fn need_value(self) -> bool {
        self.obj && !self.count.is_multiple_of(2)
    }

    /// `needImplicitComma`.
    fn need_comma(self, next: u8) -> bool {
        !self.need_value() && self.count > 0 && next != b'}' && next != b']'
    }

    fn increment(&mut self) {
        self.count = self.count.saturating_add(1);
    }
}

/// Go's `stateMachine`: the open containers below `last` (the top level
/// is a virtual array, `last` when nothing is open).
#[derive(Debug, Default)]
struct Toks {
    stack: Vec<Entry>,
    last: Entry,
}

impl Toks {
    /// `Depth()`: 1 at the top level.
    fn depth(&self) -> usize {
        add(self.stack.len(), 1)
    }

    /// `needDelim` (jsontext/state.go): the delimiter wanted before `next`.
    fn need_delim(&self, next: u8) -> u8 {
        if self.last.need_value() {
            b':'
        } else if self.last.need_comma(next) && !self.stack.is_empty() {
            b','
        } else {
            0
        }
    }

    /// `wrapSyntacticError`'s text for `errMismatchDelim` (jsontext/errors.go:88).
    fn mismatch_where(&self) -> &'static str {
        if !self.stack.is_empty() && self.last.count > 0 {
            if self.last.obj {
                "after object value (expecting ',' or '}')"
            } else {
                "after array element (expecting ',' or ']')"
            }
        } else {
            "at start of value"
        }
    }
}

/// `ErrNonStringName` (jsontext/state.go).
const NON_STRING_NAME: &str = "object member name must be a string";
/// `errMissingValue` (jsontext/state.go).
const MISSING_VALUE: &str = "missing value after object name";

/// A token `read_token` read: its kind and its span.
#[derive(Debug, Clone, Copy)]
struct RawTok {
    kind: u8,
    start: usize,
    end: usize,
}

/// `json.Token` (v2_stream.go:200) without `UseNumber`: a delimiter
/// (`json.Delim`), a bool, a number (float64), a string (invalid UTF-8
/// and lone surrogates as U+FFFD) or null (nil).
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    /// `json.Delim`: one of `{` `}` `[` `]`.
    Delim(char),
    Bool(bool),
    /// A number as Go's float64.
    Number(f64),
    String(String),
    Null,
    /// A number as `json.Number` (its literal), after
    /// [`Decoder::use_number`] (v2_stream.go:243).
    JsonNumber(Number),
}

/// Poll a future that never waits (the in-memory source's) to its end;
/// None if it waited.
fn now<F: std::future::Future>(f: F) -> Option<F::Output> {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => Some(v),
        std::task::Poll::Pending => None,
    }
}

impl<'a> Stream<Mem<'a>> {
    /// `GetBufferedDecoder(data)` (`json.Unmarshal`, `json.Valid`): every
    /// byte buffered at once, so a text that quotes the buffer's tail
    /// (`invalid_escape(tail(..))`) sees the whole input, never a 64·2^k
    /// fetch's edge.
    fn buffered(data: &'a [u8]) -> Stream<Mem<'a>> {
        let mut s = Stream::new(Mem { data, err: None }, None);
        s.fetched = data.len();
        s.buffered = true;
        s
    }
}

impl<S: Src> Stream<S> {
    fn new(src: S, read_err: Option<String>) -> Stream<S> {
        Stream {
            src,
            read_err,
            fetched: 0,
            cap: 0,
            base: 0,
            prev_start: 0,
            prev_end: 0,
            work: 0,
            toks: Toks::default(),
            buffered: false,
        }
    }

    fn buf(&self, pos: usize) -> &[u8] {
        self.src.data().get(pos..self.fetched).unwrap_or_default()
    }

    fn byte(&self, pos: usize) -> Option<u8> {
        if pos < self.fetched {
            self.src.data().get(pos).copied()
        } else {
            None
        }
    }

    fn tick(&mut self, n: usize) {
        self.work = self
            .work
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX))
            .saturating_add(1);
    }

    /// Go `decoderState.fetch` (jsontext/decode.go:175): grow or keep the
    /// buffer, then read into its room until a read gives bytes.
    async fn fetch(&mut self) -> Result<(), ReadErr> {
        if self.buffered {
            self.tick(0);
            return Err(ReadErr::Wire(WireError::UnexpectedEof));
        }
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
        // Read more data into the internal buffer.
        loop {
            let (k, e) = self.src.read(self.fetched, room).await;
            let n = k.min(room);
            self.tick(n);
            if n > 0 {
                // ignore errors if any bytes are read
                self.fetched = add(self.fetched, n);
                return Ok(());
            }
            match e {
                None => {}
                Some(ReadError::Eof) => return Err(ReadErr::Wire(WireError::UnexpectedEof)),
                Some(ReadError::Other(t)) => {
                    self.read_err = Some(t);
                    return Err(ReadErr::Io);
                }
            }
        }
    }

    /// Whitespace, fetching while the buffer ends (`consumeWhitespace`,
    /// jsontext/decode.go:839, after the inline `ConsumeWhitespace`).
    async fn skip_ws(&mut self, mut pos: usize) -> Result<usize, (usize, ReadErr)> {
        loop {
            let n = wire::consume_whitespace(self.buf(pos));
            self.tick(n);
            pos = add(pos, n);
            if pos == self.fetched {
                self.fetch().await.map_err(|e| (pos, e))?;
                continue;
            }
            return Ok(pos);
        }
    }

    async fn consume_literal(&mut self, pos: usize, lit: &[u8]) -> Result<usize, (usize, ReadErr)> {
        loop {
            let (n, r) = wire::consume_literal(self.buf(pos), lit);
            self.tick(n);
            match r {
                Err(WireError::UnexpectedEof) => {
                    self.fetch().await.map_err(|e| (add(pos, n), e))?;
                }
                Err(e) => return Err((add(pos, n), e.into())),
                Ok(()) => return Ok(add(pos, n)),
            }
        }
    }

    async fn consume_string(&mut self, pos: usize) -> Result<usize, (usize, ReadErr)> {
        let mut n = 0usize;
        loop {
            let (m, r) = wire::consume_string_resumable(self.buf(pos), n);
            self.tick(m.saturating_sub(n));
            n = m;
            match r {
                Err(WireError::UnexpectedEof) => {
                    self.fetch().await.map_err(|e| (add(pos, n), e))?;
                }
                Err(e) => return Err((add(pos, n), e.into())),
                Ok(()) => return Ok(add(pos, n)),
            }
        }
    }

    async fn consume_number(&mut self, pos: usize) -> Result<usize, (usize, ReadErr)> {
        let mut n = 0usize;
        let mut state = NumState::Init;
        loop {
            let (m, s, r) = wire::consume_number_resumable(self.buf(pos), n, state);
            self.tick(m.saturating_sub(n));
            n = m;
            state = s;
            let eof = r == Err(WireError::UnexpectedEof);
            if eof || add(pos, n) == self.fetched {
                let may_terminate = r.is_ok();
                if let Err(e) = self.fetch().await {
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
    async fn consume_scalar(&mut self, pos: usize, k: u8) -> Result<usize, (usize, ReadErr)> {
        match k {
            b'n' | b'f' | b't' => {
                let lit: &[u8] = match k {
                    b'n' => b"null",
                    b'f' => b"false",
                    _ => b"true",
                };
                let n = wire::consume_exact(self.buf(pos), lit);
                self.tick(n);
                if n > 0 {
                    return Ok(add(pos, n));
                }
                self.consume_literal(pos, lit).await
            }
            b'"' => {
                let n = wire::consume_simple_string(self.buf(pos));
                self.tick(n);
                if n > 0 {
                    return Ok(add(pos, n));
                }
                self.consume_string(pos).await
            }
            _ => {
                let n = wire::consume_simple_number(self.buf(pos));
                self.tick(n);
                if n == 0 || add(pos, n) == self.fetched {
                    return self.consume_number(pos).await;
                }
                Ok(add(pos, n))
            }
        }
    }

    /// Go `consumeValue` / `consumeObject` / `consumeArray` (jsontext/decode.go:857, 972, 1075,
    /// :767, :862) at the token state's depth, iterative: the end of the
    /// value at `pos`. A `]` / `}` where a value starts is Go's
    /// `errMismatchDelim` when it closes the kind `Token` has open
    /// (`d.Tokens.Last`, whatever the value's own nesting), reported as
    /// an invalid character with the token state's text.
    async fn consume_value(&mut self, mut pos: usize) -> Result<usize, (usize, ReadErr)> {
        let base = self.toks.depth();
        let last_obj = self.toks.last.obj;
        let mismatch = self.toks.mismatch_where();
        // true = object, false = array.
        let mut stack: Vec<bool> = Vec::new();
        enum St {
            Value,
            Name,
            After,
        }
        let mut st = St::Value;
        loop {
            self.tick(0);
            match st {
                St::Value => {
                    let c = self.byte(pos).unwrap_or(0);
                    match wire::kind(c) {
                        k @ (b'n' | b'f' | b't' | b'"' | b'0') => {
                            pos = self.consume_scalar(pos, k).await?;
                            st = St::After;
                        }
                        open @ (b'{' | b'[') => {
                            if add(stack.len(), base) == add(MAX_NESTING_DEPTH, 1) {
                                return Err((pos, WireError::MaxDepth.into()));
                            }
                            pos = self.skip_ws(add(pos, 1)).await?;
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
                            let where_ = if (last_obj && c == b']') || (!last_obj && c == b'}') {
                                mismatch
                            } else {
                                "at start of value"
                            };
                            return Err((
                                pos,
                                wire::invalid_character(self.buf(pos), where_).into(),
                            ));
                        }
                    }
                }
                St::Name => {
                    pos = self.skip_ws(pos).await?;
                    let n = wire::consume_simple_string(self.buf(pos));
                    self.tick(n);
                    pos = if n > 0 {
                        add(pos, n)
                    } else {
                        self.consume_string(pos).await?
                    };
                    pos = self.skip_ws(pos).await?;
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
                    pos = self.skip_ws(add(pos, 1)).await?;
                    st = St::Value;
                }
                St::After => {
                    let Some(&is_obj) = stack.last() else {
                        return Ok(pos);
                    };
                    pos = self.skip_ws(pos).await?;
                    let close = if is_obj { b'}' } else { b']' };
                    match self.byte(pos) {
                        Some(b',') => {
                            pos = add(pos, 1);
                            if is_obj {
                                st = St::Name;
                            } else {
                                pos = self.skip_ws(pos).await?;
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

    /// The lead-in that Go's `PeekKind`, `ReadToken` and `ReadValue`
    /// share (jsontext/decode.go:317, :472, :681): invalidatePreviousRead,
    /// whitespace (its end at depth 1 is `io.EOF`), one optional `:` / `,`
    /// and `checkDelim` / `checkDelimBeforeIOError` against the token
    /// state. The next token's position and kind (0 = none). At the top
    /// level no delimiter is ever wanted, so one there is an error at the
    /// delimiter whatever follows it.
    async fn lead(&mut self) -> Result<(usize, u8), StreamErr> {
        self.prev_start = self.prev_end;
        let mut pos = match self.skip_ws(self.prev_end).await {
            Ok(p) => p,
            Err((p, e)) => {
                // io.ErrUnexpectedEOF at depth 1 = io.EOF.
                if e == ReadErr::Wire(WireError::UnexpectedEof) && self.toks.stack.is_empty() {
                    return Err(StreamErr::Eof);
                }
                return Err(self.wrap(e, p));
            }
        };
        let mut delim = 0u8;
        let c = self.byte(pos).unwrap_or(0);
        if c == b':' || c == b',' {
            delim = c;
            pos = match self.skip_ws(add(pos, 1)).await {
                Ok(p) => p,
                Err((p, e)) => {
                    // checkDelimBeforeIOError: a string could follow.
                    if self.toks.need_delim(b'"') != delim {
                        return Err(self.check_delim(b'"'));
                    }
                    return Err(self.wrap(e, p));
                }
            };
        }
        let next = wire::kind(self.byte(pos).unwrap_or(0));
        if self.toks.need_delim(next) != delim {
            return Err(self.check_delim(next));
        }
        Ok((pos, next))
    }

    /// Go `checkDelim` (jsontext/decode.go:391) when the delimiter doesn't
    /// fit: the error at the first byte after the previous token's
    /// whitespace.
    fn check_delim(&self, next: u8) -> StreamErr {
        let where_ = match self.toks.need_delim(next) {
            b':' => "after object name (expecting ':')",
            b',' if self.toks.last.obj => "after object value (expecting ',' or '}')",
            b',' => "after array element (expecting ',' or ']')",
            _ => "at start of value",
        };
        let pos = add(
            self.prev_end,
            wire::consume_whitespace(self.buf(self.prev_end)),
        );
        self.wrap(wire::invalid_character(self.buf(pos), where_).into(), pos)
    }

    /// A structural error (`ErrNonStringName`, `errMissingValue`): v1
    /// reports it one byte past `pos`.
    fn structural(msg: &'static str, pos: usize) -> StreamErr {
        StreamErr::Structural(msg, add(pos, 1))
    }

    /// Go `ReadValue` (jsontext/decode.go:681): the next value's span, in
    /// the token state (a name where `Token` wants one, a value after it,
    /// an element; one value at a time at the top level).
    async fn read_value(&mut self) -> Result<(usize, usize), StreamErr> {
        let (pos, next) = self.lead().await?;
        let end = match self.consume_value(pos).await {
            Ok(end) => end,
            Err((p, e)) => return Err(self.wrap(e, p)),
        };
        if next != b'"' && self.toks.last.need_name() {
            // appendLiteral / appendNumber / pushObject / pushArray.
            return Err(Self::structural(NON_STRING_NAME, pos));
        }
        self.toks.last.increment();
        self.prev_start = pos;
        self.prev_end = end;
        Ok((pos, end))
    }

    /// Go `ReadToken` (jsontext/decode.go:472): the next token, and the
    /// token state moved past it.
    async fn read_token(&mut self) -> Result<RawTok, StreamErr> {
        let (pos, next) = self.lead().await?;
        let (start, end) = match next {
            b'n' | b'f' | b't' | b'"' | b'0' => {
                let end = match self.consume_scalar(pos, next).await {
                    Ok(end) => end,
                    Err((p, e)) => return Err(self.wrap(e, p)),
                };
                if next != b'"' && self.toks.last.need_name() {
                    return Err(Self::structural(NON_STRING_NAME, pos));
                }
                self.toks.last.increment();
                if next == b'"' || next == b'0' {
                    self.prev_start = pos;
                } else {
                    // ReadToken keeps no buffer for null and the bools.
                    self.prev_start = end;
                }
                self.prev_end = end;
                return Ok(RawTok {
                    kind: next,
                    start: pos,
                    end,
                });
            }
            b'{' | b'[' => {
                if self.toks.last.need_name() {
                    return Err(Self::structural(NON_STRING_NAME, pos));
                }
                if self.toks.stack.len() == MAX_NESTING_DEPTH {
                    return Err(self.wrap(WireError::MaxDepth.into(), pos));
                }
                self.toks.last.increment();
                let last = self.toks.last;
                self.toks.stack.push(last);
                self.toks.last = Entry {
                    obj: next == b'{',
                    count: 0,
                };
                (pos, add(pos, 1))
            }
            b'}' | b']' => {
                let fits = if next == b'}' {
                    self.toks.last.obj
                } else {
                    !self.toks.last.obj && !self.toks.stack.is_empty()
                };
                if !fits {
                    let where_ = self.toks.mismatch_where();
                    return Err(
                        self.wrap(wire::invalid_character(self.buf(pos), where_).into(), pos)
                    );
                }
                if self.toks.last.need_value() {
                    return Err(Self::structural(MISSING_VALUE, pos));
                }
                self.toks.last = self.toks.stack.pop().unwrap_or_default();
                (pos, add(pos, 1))
            }
            _ => {
                return Err(self.wrap(
                    wire::invalid_character(self.buf(pos), "at start of value").into(),
                    pos,
                ));
            }
        };
        self.prev_start = end;
        self.prev_end = end;
        Ok(RawTok {
            kind: next,
            start,
            end,
        })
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

    /// Go `PeekKind` (jsontext/decode.go:317), for `More`: the next kind,
    /// or the error `More`'s `ReadToken` then gets (the cached peek
    /// error, or the invalid character a kind 0 is).
    async fn peek_kind(&mut self) -> Result<u8, StreamErr> {
        let (pos, next) = self.lead().await?;
        match next {
            0 => Err(self.wrap(
                wire::invalid_character(self.buf(pos), "at start of value").into(),
                pos,
            )),
            k => Ok(k),
        }
    }

    /// `Token()`'s value of a token `read_token` read (v2_stream.go:243):
    /// a number is `tok.Float()`, one out of float64's range an
    /// `UnmarshalTypeError` at `InputOffset` (the number's end).
    fn token_value(&self, t: RawTok, use_number: bool) -> Result<Token, DecodeError> {
        let b = self.src.data().get(t.start..t.end).unwrap_or_default();
        Ok(match t.kind {
            b'0' if use_number => {
                Token::JsonNumber(Number::from_valid(String::from_utf8_lossy(b).into_owned()))
            }
            b'n' => Token::Null,
            b'f' => Token::Bool(false),
            b't' => Token::Bool(true),
            b'"' => Token::String(String::from_utf8_lossy(&wire::unquote(b)).into_owned()),
            b'0' => {
                let text = String::from_utf8_lossy(b);
                match text.parse::<f64>() {
                    Ok(f) if f.is_finite() => Token::Number(f),
                    _ => {
                        return Err(DecodeError::Type {
                            value: format!("number {text}"),
                            go_type: "float64".to_string(),
                            offset: u64::try_from(t.end).unwrap_or(u64::MAX),
                            struct_name: String::new(),
                            field: String::new(),
                        })
                    }
                }
            }
            k => Token::Delim(char::from(k)),
        })
    }
}

enum StreamErr {
    Eof,
    Io(String),
    Syntax(WireError, usize),
    /// A structural error (jsontext/state.go) and its v1 offset.
    Structural(&'static str, usize),
}

/// `transformSyntacticError` (v2_scanner.go:56), then `Decode`'s
/// "unexpected end of JSON input" → `io.ErrUnexpectedEOF`.
fn transform(e: StreamErr) -> DecodeError {
    match e {
        StreamErr::Syntax(WireError::UnexpectedEof, _) => DecodeError::UnexpectedEof,
        e => transform_syntactic(e),
    }
}

/// `transformSyntacticError` (v2_scanner.go:56) alone, as `More` and
/// `Token` use it: an input that ends inside a container is the
/// `SyntaxError` "unexpected end of JSON input" there.
fn transform_syntactic(e: StreamErr) -> DecodeError {
    match e {
        StreamErr::Eof => DecodeError::Eof,
        StreamErr::Io(t) => DecodeError::Io(t),
        StreamErr::Structural(msg, off) => DecodeError::Syntax {
            msg: wire::v1_message(msg),
            offset: u64::try_from(off).unwrap_or(u64::MAX),
        },
        StreamErr::Syntax(WireError::UnexpectedEof, off) => DecodeError::Syntax {
            msg: "unexpected end of JSON input".to_string(),
            offset: u64::try_from(off).unwrap_or(u64::MAX),
        },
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

/// Go's `json.Decoder` (v2_stream.go) over a source: the stream and the
/// sticky error.
struct Core<S> {
    s: Stream<S>,
    opts: DecodeOpts,
    err: Option<DecodeError>,
    /// `Decoder.UseNumber()`.
    use_number: bool,
}

impl<S: Src> Core<S> {
    async fn read(&mut self) -> Result<(usize, usize), DecodeError> {
        if let Some(e) = &self.err {
            return Err(e.clone());
        }
        match self.s.read_value().await {
            Ok(span) => Ok(span),
            Err(e) => {
                let e = transform(e);
                self.err = Some(e.clone());
                Err(e)
            }
        }
    }

    async fn decode<T: GoDecode>(&mut self, v: &mut T) -> Result<(), DecodeError> {
        let (s, e) = self.read().await?;
        let b = self.s.src.data().get(s..e).unwrap_or_default();
        unmarshal(b, v, self.opts, self.use_number)
    }

    async fn decode_raw(&mut self) -> Result<Vec<u8>, DecodeError> {
        let (s, e) = self.read().await?;
        Ok(self.s.src.data().get(s..e).unwrap_or_default().to_vec())
    }

    /// `More()` (v2_stream.go:270): a failed peek's error becomes the
    /// sticky one (transformSyntacticError, without `Decode`'s
    /// `io.ErrUnexpectedEOF`).
    async fn more(&mut self) -> bool {
        match self.s.peek_kind().await {
            Ok(k) => k != b']' && k != b'}',
            Err(e) => {
                if self.err.is_none() {
                    self.err = Some(transform_syntactic(e));
                }
                self.err != Some(DecodeError::Eof)
            }
        }
    }

    /// `Token()` (v2_stream.go:220): the sticky error first; its own
    /// errors aren't sticky. An input that ends inside a token's
    /// container is `io.EOF` when only whitespace, `,` and `:` are left
    /// unread, else `io.ErrUnexpectedEOF`.
    async fn token(&mut self) -> Result<Token, DecodeError> {
        if let Some(e) = &self.err {
            return Err(e.clone());
        }
        match self.s.read_token().await {
            Ok(t) => self.s.token_value(t, self.use_number),
            Err(StreamErr::Syntax(WireError::UnexpectedEof, _)) => {
                let rest = self.s.buf(self.s.prev_end);
                if rest.iter().all(|c| b" \r\n\t,:".contains(c)) {
                    Err(DecodeError::Eof)
                } else {
                    Err(DecodeError::UnexpectedEof)
                }
            }
            Err(e) => Err(transform_syntactic(e)),
        }
    }
}

/// The error of a decode over memory that waited (it never does).
fn waited() -> DecodeError {
    DecodeError::Io("json: in-memory decode waited".to_string())
}

/// Go's `json.Decoder` (v2_stream.go) over a body in memory: the bytes
/// its reader gives, then `io.EOF` or a read error. Its reads fill, like
/// a `bytes.Reader`'s.
pub struct Decoder<'a> {
    c: Core<Mem<'a>>,
}

impl<'a> Decoder<'a> {
    /// A decoder whose reader gives `data`, then `io.EOF`.
    pub fn new(data: &'a [u8], opts: DecodeOpts) -> Decoder<'a> {
        Decoder {
            c: Core {
                s: Stream::new(Mem { data, err: None }, None),
                opts,
                err: None,
                use_number: false,
            },
        }
    }

    /// `UseNumber()`: [`Decoder::token`] gives numbers as
    /// [`Token::JsonNumber`], and an `any` ([`Any`]) decodes numbers as
    /// `json.Number` (no float64 range check).
    pub fn use_number(&mut self) {
        self.c.use_number = true;
    }

    /// A decoder whose reader gives `data`, then fails with `err_text`
    /// (e.g. `http.MaxBytesReader` past its limit: "http: request body too
    /// large"; give it the first `limit` bytes).
    pub fn with_read_error(data: &'a [u8], opts: DecodeOpts, err_text: &str) -> Decoder<'a> {
        let mut d = Decoder::new(data, opts);
        d.c.s.src.err = Some(err_text.to_string());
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
        now(self.c.decode(v)).unwrap_or_else(|| Err(waited()))
    }

    /// `Decode(&json.RawMessage)`: the next value's bytes.
    pub fn decode_raw(&mut self) -> Result<Vec<u8>, DecodeError> {
        now(self.c.decode_raw()).unwrap_or_else(|| Err(waited()))
    }

    /// `More()` (v2_stream.go:270): another value follows (anything but the
    /// end of the input, `]` or `}`).
    pub fn more(&mut self) -> bool {
        now(self.c.more()).unwrap_or(true)
    }

    /// `Token()` (v2_stream.go:220): the next token; delimiters are
    /// matched, `,` and `:` elided (wg's vpndoc / linkdoc `object`).
    /// `More`, `Decode` and `Token` share the token state, so a value
    /// can be decoded after a name, as Go's can.
    pub fn token(&mut self) -> Result<Token, DecodeError> {
        now(self.c.token()).unwrap_or_else(|| Err(waited()))
    }
}

/// Go's `json.NewDecoder(r)` over a real reader, read as Go's decoder
/// reads it: each fetch is one `Read` with exactly that fetch's room
/// (Go's `d.rd.Read(d.buf[len(d.buf):cap(d.buf)])`, short reads, the
/// error that comes with bytes dropped and the loop on `0, nil`), and the
/// decode resumes where it stopped, as Go's does. So the reader is never
/// read further than Go's decoder reads it (what is left in the body, its
/// count and where it stands are Go's: its `bufio.Reader`'s short reads,
/// chunked framing and `MaxBytesReader` / `LimitReader` caps included,
/// since they are the real readers'), and a body costs its length however
/// it is chunked ([`ReaderDecoder::work`]). Every buffer is zeroed when
/// dropped.
pub struct ReaderDecoder<'r, R: ?Sized> {
    c: Core<Reader<'r, R>>,
}

impl<'r, R: AsyncGoReader + ?Sized> ReaderDecoder<'r, R> {
    pub fn new(r: &'r mut R, opts: DecodeOpts) -> ReaderDecoder<'r, R> {
        ReaderDecoder {
            c: Core {
                s: Stream::new(
                    Reader {
                        r,
                        buf: Zeroizing::new(Vec::new()),
                        filled: 0,
                    },
                    None,
                ),
                opts,
                err: None,
                use_number: false,
            },
        }
    }

    /// `UseNumber()` (see [`Decoder::use_number`]).
    pub fn use_number(&mut self) {
        self.c.use_number = true;
    }

    /// `Decode(&v)` into a zero `T`.
    pub async fn decode_into<T: GoDecode + Default>(&mut self) -> Result<T, DecodeError> {
        let mut v = T::default();
        self.c.decode(&mut v).await?;
        Ok(v)
    }

    /// `Decode(v)`: Go merges into `v` (MergeWithLegacySemantics).
    pub async fn decode<T: GoDecode>(&mut self, v: &mut T) -> Result<(), DecodeError> {
        self.c.decode(v).await
    }

    /// `Decode(&json.RawMessage)`: the next value's bytes.
    pub async fn decode_raw(&mut self) -> Result<Vec<u8>, DecodeError> {
        self.c.decode_raw().await
    }

    /// `More()` (v2_stream.go:270).
    pub async fn more(&mut self) -> bool {
        self.c.more().await
    }

    /// `Token()` (v2_stream.go:220).
    pub async fn token(&mut self) -> Result<Token, DecodeError> {
        self.c.token().await
    }

    /// The scan steps so far: every fetch and scanner call counts 1 plus
    /// the bytes it read or consumed (the linearity tests' measure).
    pub fn work(&self) -> u64 {
        self.c.s.work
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
    unmarshal_bytes_with(data, v, false)
}

/// [`unmarshal_bytes`], with `UseNumber` or not.
fn unmarshal_bytes_with<T: GoDecode>(
    data: &[u8],
    v: &mut T,
    use_number: bool,
) -> Result<(), DecodeError> {
    let end_of_input = || DecodeError::Syntax {
        msg: "unexpected end of JSON input".to_string(),
        offset: u64::try_from(data.len()).unwrap_or(u64::MAX),
    };
    let mut s = Stream::buffered(data);
    let (start, end) = match now(s.read_value()).unwrap_or(Err(StreamErr::Eof)) {
        Ok(span) => span,
        Err(StreamErr::Eof) | Err(StreamErr::Syntax(WireError::UnexpectedEof, _)) => {
            return Err(end_of_input())
        }
        Err(e) => return Err(transform(e)),
    };
    let after = now(s.skip_ws(end)).unwrap_or(Err((end, ReadErr::Io)));
    match after {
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
        use_number,
    )
}

/// Go `json.Valid(data)`: `data` is exactly one JSON value and
/// whitespace (Go 1.27: `jsontext` with v1's AllowDuplicateNames and
/// AllowInvalidUTF8, so neither a repeated name nor invalid UTF-8 makes
/// it invalid).
pub fn valid(data: &[u8]) -> bool {
    let mut s = Stream::buffered(data);
    let Some(Ok((_, end))) = now(s.read_value()) else {
        return false;
    };
    matches!(
        now(s.skip_ws(end)),
        Some(Err((_, ReadErr::Wire(WireError::UnexpectedEof))))
    )
}

/// Which `Unmarshal` [`unmarshal_opts`] is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    /// Go 1.27's `encoding/json` ([`unmarshal_bytes`]).
    #[default]
    Stdlib,
    /// go-sdk v1.9.1's `internal/json.unmarshal` over segmentio/encoding
    /// v0.5.4 (`super::seg`): the first value only (trailing bytes
    /// ignored, but read by the nesting check), exact field names,
    /// segmentio's error texts.
    Segmentio,
    /// go-jose v4.1.9's `json.Unmarshal` (Go 1.6's, `super::jose`): exact
    /// field names, duplicate keys refused.
    Jose16,
}

/// The options of [`unmarshal_opts`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnmarshalOpts {
    pub mode: Mode,
    /// `UseNumber` (go-sdk's `UnmarshalUseNumber` / `Decoder.UseNumber`):
    /// an `any` ([`Any`]) gets numbers as `json.Number`. Segmentio and
    /// Stdlib only (go-jose has none: refused there).
    pub use_number: bool,
    /// The segmentio mode's nesting bound (go-sdk's `checkMaxDepth`);
    /// 0 = go-sdk's 1000. Ignored by the other modes (their own limit is
    /// 10000).
    pub max_depth: usize,
}

/// `Unmarshal(data, v)` of the mode in `opts`. Every default is
/// [`unmarshal_bytes`] (Go 1.27's `json.Unmarshal`).
///
/// A type without a decode for the mode (e.g. [`GoTime`] under segmentio
/// or jose16) fails closed with a [`DecodeError::Other`].
pub fn unmarshal_opts<T: GoDecode>(
    data: &[u8],
    v: &mut T,
    opts: UnmarshalOpts,
) -> Result<(), DecodeError> {
    match opts.mode {
        Mode::Stdlib => unmarshal_bytes_with(data, v, opts.use_number),
        Mode::Segmentio => {
            let max = if opts.max_depth == 0 {
                super::seg::DEFAULT_MAX_DEPTH
            } else {
                opts.max_depth
            };
            super::seg::unmarshal(data, v, opts.use_number, max)
        }
        Mode::Jose16 if opts.use_number => Err(DecodeError::Other(
            "gocompat: go-jose's json has no UseNumber".to_string(),
        )),
        Mode::Jose16 => super::jose::unmarshal(data, v),
    }
}

/// `jsonv2.Unmarshal(b, v, DefaultOptionsV1())` of one syntactically valid
/// value (what `Decode` does with the value `ReadValue` returned).
fn unmarshal<T: GoDecode>(
    b: &[u8],
    v: &mut T,
    opts: DecodeOpts,
    use_number: bool,
) -> Result<(), DecodeError> {
    let mut u = Unmarshaler {
        b,
        pos: 0,
        opts,
        use_number,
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
    /// `UseNumber`: an `any` gets `json.Number`s.
    use_number: bool,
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
    /// The segmentio mode's decode ([`Mode::Segmentio`]): `Err` stops
    /// it. A type without one fails closed.
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        let _ = d;
        Err(super::seg::unsupported())
    }
    /// The jose16 mode's decode ([`Mode::Jose16`]): `Err` stops it (a
    /// saved type error is kept in `d`). A type without one fails closed.
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        let _ = d;
        Err(super::jose::unsupported())
    }
}

/// Go `json.RawMessage` = `jsontext.Value` (v2/arshal_methods.go): the
/// value's exact bytes, `null` included.
impl GoDecode for RawMessage {
    fn go_type() -> String {
        "jsontext.Value".to_string()
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let t = u.read_value();
        self.0 = Some(u.bytes(t).to_vec());
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        self.0 = Some(super::seg::decode_raw(d)?);
        Ok(())
    }
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        self.0 = Some(super::jose::decode_raw(d));
        Ok(())
    }
}

/// Go `string` (`makeStringArshaler`, v2/arshal_default.go:211).
impl GoDecode for String {
    fn go_type() -> String {
        "string".to_string()
    }
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        super::seg::decode_string(self, d)
    }
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        super::jose::decode_string(self, d)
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
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        if let Some(v) = super::seg::decode_signed(d, "int", 64)? {
            *self = v;
        }
        Ok(())
    }
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        if let Some(v) = super::jose::decode_signed(d, "int", 64)? {
            *self = v;
        }
        Ok(())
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
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        if let Some(v) = super::seg::decode_signed(d, "int64", 64)? {
            self.0 = v;
        }
        Ok(())
    }
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        if let Some(v) = super::jose::decode_signed(d, "int64", 64)? {
            self.0 = v;
        }
        Ok(())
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
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        if let Some(v) = super::seg::decode_signed(d, "int32", 32)? {
            self.0 = i32::try_from(v).unwrap_or(0);
        }
        Ok(())
    }
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        if let Some(v) = super::jose::decode_signed(d, "int32", 32)? {
            self.0 = i32::try_from(v).unwrap_or(0);
        }
        Ok(())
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
///
/// Numbers keep their literal text in every mode, also where Go holds a
/// float64 (Stdlib and Segmentio without `UseNumber`, Jose16 always):
/// only the range check is Go's. So marshalling an `Any` (its
/// [`Value`]) writes the input's literals (`1.0`, `1e2`,
/// `9007199254740993`), not Go's bytes for the float64 (`1`, `100`,
/// `9007199254740992`): a caller that re-marshals such a value must
/// first rewrite each number with Go's float64 formatting
/// (`strconv.FormatFloat` / encoding/json's `AppendFloat`).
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
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        self.0 = super::seg::decode_any(d, false)?;
        Ok(())
    }
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        self.0 = super::jose::decode_any(d)?;
        Ok(())
    }
    fn decode_go(&mut self, u: &mut Unmarshaler<'_>) {
        let t = u.read_value();
        self.0 = build_value(u, t);
        if u.use_number {
            return;
        }
        // The float64 check, without recursion: (is_array, next index).
        let mut c = Unmarshaler {
            b: u.b.get(t.start..t.end).unwrap_or_default(),
            pos: 0,
            opts: u.opts,
            use_number: u.use_number,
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
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        super::seg::decode_bool(self, d)
    }
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        super::jose::decode_bool(self, d)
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
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        super::seg::decode_option(self, d)
    }
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        super::jose::decode_option(self, d)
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
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        super::seg::decode_slice(self, d)
    }
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        super::jose::decode_slice(self, d)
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
    /// segmentio's `any` with `UseNumber` (always numbers as text).
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        *self = super::seg::decode_any(d, true)?;
        Ok(())
    }
    /// go-jose has no `UseNumber`: as [`Any`] (float64-checked).
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        *self = super::jose::decode_any(d)?;
        Ok(())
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
        use_number: u.use_number,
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
    fn decode_segmentio(&mut self, d: &mut SegDecoder<'_>) -> Result<(), DecodeError> {
        super::seg::decode_map(self, d)
    }
    fn decode_jose16(&mut self, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
        super::jose::decode_map(self, d)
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
