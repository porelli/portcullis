//! Go's `encoding/gob` (Go 1.27) for one use: go-sdk v1.9.1's pagination
//! cursor (`mcp/server.go:2492-2524`). `encodeCursor` gob-encodes
//! `pageToken{LastUID string}` with a new Encoder; `decodeCursor` decodes
//! ONE value with a new Decoder into `&pageToken{}`. The cursor is client
//! input, so [`decode_page_token`] has Go's whole acceptance for that
//! target: any stream of wire-type definitions (structs, slices, arrays,
//! maps, GobEncoder kinds, recursive and mutually recursive ones,
//! definitions inside ignored interface values, a value continued in the
//! next message), every field Go skips, and Go's error texts
//! ([`GobError::text`] = `err.Error()`), pinned by mcp-gate's
//! `TestOracleGobPageToken` (`tests/vectors/gob_page_token.json.gz`).
//!
//! The decoder is a port of `decoder.go` / `decode.go`'s paths for a
//! struct target, with these representation choices (none changes an
//! answer):
//!
//! - The input is one byte slice: a message is a sub-slice, a huge length
//!   is compared, never allocated (Go allocates up to 10 MiB first).
//! - Go builds closures recursively; here the ignore compiler and the
//!   value walker run on explicit stacks, never on a thread stack. Go's
//!   own compile limit (10000 nested ignored types, "invalid nesting
//!   depth") is kept exactly.
//! - A struct's fields compile the same non-struct type again and again
//!   (Go keeps a visited set per field); after a type's first walk its
//!   height is remembered, so a repeat costs one step.
//! - Fail closed on work (mcp-gate PORTING R6, deny-side: Rust refuses
//!   what Go accepts), each refusal [`GobError::is_budget`] with a text Go
//!   never gives (`gob: gocompat: …`):
//!   - past [`WORK_BUDGET`] compile steps (ignored-type calls). Go spends
//!     ~80 ns per step, so such an input costs Go over a second;
//!   - past [`MAX_VALUE_NESTING`] nested composite values (slices, arrays,
//!     maps, structs) under one ignored field. Go recurses on its goroutine
//!     stack: it accepts a million levels (474 MB) and dies of a stack
//!     overflow at three million;
//!   - past [`WORK_BUDGET`] map pairs that read nothing. A map whose key
//!     and element are ignored structs reads nothing per pair at the end of
//!     the buffer, so Go spins through the whole count (~8 ns a pair, for
//!     ever at 2^62). Here those pairs are skipped and their number is
//!     charged at once to a counter of its own (not shared with the compile
//!     steps): a total of exactly 2^24 such pairs per cursor is accepted,
//!     one more refused. Pairs that read input are bounded by the input and
//!     not counted; a slice or array checks the buffer per element (Go
//!     too), so only maps spin.
//! - A Go runtime panic inside the decoder (an ignored struct's field
//!   number overflowing to a negative index) is an error here with Go's
//!   panic text and [`GobError::is_go_panic`]: Go's panic escapes
//!   `Decode` (go-sdk doesn't recover it).
//! - Type names in texts: ids >= 64 print as `<nil>`, as in a process that
//!   registered no gob type of its own (the gate registers `pageToken`
//!   only when it first encodes a cursor; the text is never sent anyway:
//!   go-sdk answers any cursor error with `ErrInvalidParams`).
//!
//! The decoded `LastUID` is bytes: a Go string holds any bytes, so a
//! cursor whose uid isn't UTF-8 is accepted (Go compares it bytewise).

use std::collections::{HashMap, HashSet};

use crate::utf8;

/// Compile steps (ignored-type calls), and separately map pairs that read
/// nothing, after which a decode is refused.
pub const WORK_BUDGET: u64 = 1 << 24;

/// Nested composite values under one ignored field past which a decode is
/// refused (Go's compile limit's number; no real cursor nests at all).
pub const MAX_VALUE_NESTING: usize = 10_000;

const TOO_BIG: u64 = 1 << 33; // decoder.go tooBig on 64-bit
const FIRST_USER_ID: i32 = 64;
const MAX_IGNORE_DEPTH: usize = 10_000;
const T_STRING: i32 = 6;
const T_INTERFACE: i32 = 8;
/// unsafe.Sizeof(gob.fieldType{}) on 64-bit (string + int32, padded).
const FIELD_TYPE_SIZE: u64 = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Error,
    GoPanic,
    Budget,
}

/// A refused cursor: Go's error text (bytes: it can echo invalid UTF-8
/// from the input).
///
/// The text echoes attacker-controlled bytes from the cursor (struct and
/// field names). Never log it or send it: the caller answers what Go puts
/// on the wire for any cursor error (go-sdk's `ErrInvalidParams`) and
/// nothing of this text (Task 13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GobError {
    text: Vec<u8>,
    kind: Kind,
}

impl GobError {
    fn new(text: &str) -> GobError {
        GobError {
            text: text.as_bytes().to_vec(),
            kind: Kind::Error,
        }
    }

    fn bytes(text: Vec<u8>) -> GobError {
        GobError {
            text,
            kind: Kind::Error,
        }
    }

    /// Go's `err.Error()`, each invalid UTF-8 byte as U+FFFD (Go's string
    /// range, as encoding/json writes it).
    pub fn text(&self) -> String {
        utf8::runes(&self.text).map(|(_, r)| r).collect()
    }

    /// Go's `err.Error()` byte for byte.
    pub fn text_bytes(&self) -> &[u8] {
        &self.text
    }

    /// Go panics here (a runtime error escaping `Decode`).
    pub fn is_go_panic(&self) -> bool {
        self.kind == Kind::GoPanic
    }

    /// Refused for [`WORK_BUDGET`] or [`MAX_VALUE_NESTING`] (R6): Go would
    /// still be working, or would crash.
    pub fn is_budget(&self) -> bool {
        self.kind == Kind::Budget
    }
}

impl std::fmt::Display for GobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text())
    }
}

impl std::error::Error for GobError {}

const EOF: &str = "EOF";
const UNEXPECTED_EOF: &str = "unexpected EOF";
const BAD_UINT: &str = "gob: encoded unsigned integer out of range";
const BAD_TYPE: &str = "gob: unknown type id or corrupted data";
const RANGE: &str = "gob: bad data: field numbers out of bounds";
const NESTING: &str = "invalid nesting depth";

fn errf(parts: &[&[u8]]) -> GobError {
    GobError::bytes(parts.concat())
}

fn budget(text: &str) -> GobError {
    GobError {
        text: text.as_bytes().to_vec(),
        kind: Kind::Budget,
    }
}

const BUDGET_WORK: &str = "gob: gocompat: work budget exceeded";
const BUDGET_NESTING: &str = "gob: gocompat: value nesting too deep";
const BUDGET_PAIRS: &str = "gob: gocompat: empty map pairs budget exceeded";

/// pageToken's type definition as encodeCursor sends it (id 64: go-sdk is
/// the gate's only gob user).
const PAGE_TOKEN_DEF: &[u8] =
    b"\x22\x7f\x03\x01\x01\x09pageToken\x01\xff\x80\x00\x01\x01\x01\x07LastUID\x01\x0c\x00\x00\x00";

/// encoding/gob's encodeUint.
fn put_uint(out: &mut Vec<u8>, x: u64) {
    if let Ok(b) = u8::try_from(x) {
        if b <= 0x7f {
            out.push(b);
            return;
        }
    }
    let be = x.to_be_bytes();
    let skip = be.iter().take_while(|b| **b == 0).count();
    // -bytelen as one byte: 8 - skip in 1..=8, negated.
    let n = u8::try_from(skip).unwrap_or(0).wrapping_sub(8);
    out.push(n);
    out.extend_from_slice(be.get(skip..).unwrap_or_default());
}

/// `gob.NewEncoder(&buf).Encode(pageToken{LastUID: uid})`'s bytes
/// (encodeCursor before its base64). The uid is a Go string: any bytes.
pub fn encode_page_token<U: AsRef<[u8]> + ?Sized>(uid: &U) -> Vec<u8> {
    let uid = uid.as_ref();
    let mut body = vec![0xff, 0x80]; // the value's type id, 64
    if !uid.is_empty() {
        body.push(0x01); // field 0
        put_uint(&mut body, u64::try_from(uid.len()).unwrap_or(u64::MAX));
        body.extend_from_slice(uid);
    }
    body.push(0x00);
    let mut out = PAGE_TOKEN_DEF.to_vec();
    put_uint(&mut out, u64::try_from(body.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(&body);
    out
}

/// `gob.NewDecoder(bytes.NewBuffer(data)).Decode(&pageToken{})`: the
/// decoded LastUID, or Go's error.
pub fn decode_page_token(data: &[u8]) -> Result<Vec<u8>, GobError> {
    let mut d = Dec {
        stream: data,
        buf: &[],
        wire: HashMap::new(),
        err: None,
        ignore_cache: HashSet::new(),
        heights: HashMap::new(),
        work: 0,
        pairs: 0,
    };
    let id = d.decode_type_sequence(false);
    if let Some(e) = d.err.take() {
        return Err(e);
    }
    let instrs = d.compile_top(id)?;
    let mut uid = Vec::new();
    d.run_top(&instrs, &mut uid)?;
    match d.err {
        Some(e) => Err(e),
        None => Ok(uid),
    }
}

// ---- wire types ----

#[derive(Clone, Debug, Default)]
struct StructT<'a> {
    name: &'a [u8],
    fields: Vec<(&'a [u8], i32)>,
}

#[derive(Debug, Default)]
struct WireType<'a> {
    array: Option<(i32, i64)>,
    slice: Option<i32>,
    strukt: Option<StructT<'a>>,
    map: Option<(i32, i32)>,
    encoder: bool, // GobEncoderT, BinaryMarshalerT or TextMarshalerT
}

/// The builtin struct types' fields (type.go's bootstrap ids 16-24).
fn builtin_struct(id: i32) -> Option<&'static [(&'static [u8], i32)]> {
    const NAME_ID: &[(&[u8], i32)] = &[(b"Name", 6), (b"Id", 2)];
    match id {
        16 => Some(&[
            (b"ArrayT", 17),
            (b"SliceT", 19),
            (b"StructT", 20),
            (b"MapT", 23),
            (b"GobEncoderT", 24),
            (b"BinaryMarshalerT", 24),
            (b"TextMarshalerT", 24),
        ]),
        17 => Some(&[(b"CommonType", 18), (b"Elem", 2), (b"Len", 2)]),
        18 | 21 => Some(NAME_ID),
        19 => Some(&[(b"CommonType", 18), (b"Elem", 2)]),
        20 => Some(&[(b"CommonType", 18), (b"Field", 22)]),
        23 => Some(&[(b"CommonType", 18), (b"Key", 2), (b"Elem", 2)]),
        24 => Some(&[(b"CommonType", 18)]),
        _ => None,
    }
}

/// builtinIdToType(id) != nil.
fn is_builtin(id: i32) -> bool {
    (1..=24).contains(&id)
}

/// typeId.string() in a process with no gob types of its own.
fn type_string(id: i32) -> &'static str {
    const CT: &str = "CommonType = struct { Name string; Id int; }";
    match id {
        1 => "bool",
        2 => "int",
        3 => "uint",
        4 => "float",
        5 => "bytes",
        6 => "string",
        7 => "complex",
        8 => "interface",
        9 => "_reserved7",
        10 => "_reserved6",
        11 => "_reserved5",
        12 => "_reserved4",
        13 => "_reserved3",
        14 => "_reserved2",
        15 => "_reserved1",
        16 => "wireType = struct { ArrayT arrayType = struct { CommonType CommonType = struct { Name string; Id int; }; Elem int; Len int; }; SliceT sliceType = struct { CommonType CommonType; Elem int; }; StructT structType = struct { CommonType CommonType; Field []fieldType = struct { Name string; Id int; }; }; MapT mapType = struct { CommonType CommonType; Key int; Elem int; }; GobEncoderT gobEncoderType = struct { CommonType CommonType; }; BinaryMarshalerT gobEncoderType; TextMarshalerT gobEncoderType; }",
        17 => "arrayType = struct { CommonType CommonType = struct { Name string; Id int; }; Elem int; Len int; }",
        18 => CT,
        19 => "sliceType = struct { CommonType CommonType = struct { Name string; Id int; }; Elem int; }",
        20 => "structType = struct { CommonType CommonType = struct { Name string; Id int; }; Field []fieldType = struct { Name string; Id int; }; }",
        21 => "fieldType = struct { Name string; Id int; }",
        22 => "[]fieldType = struct { Name string; Id int; }",
        23 => "mapType = struct { CommonType CommonType = struct { Name string; Id int; }; Key int; Elem int; }",
        24 => "gobEncoderType = struct { CommonType CommonType = struct { Name string; Id int; }; }",
        _ => "<nil>",
    }
}

/// int(x) of a uint64 (Go's conversion wraps).
fn int(x: u64) -> i64 {
    x.cast_signed()
}

/// decoder.go toInt.
fn to_int(x: u64) -> i64 {
    let i = int(x >> 1);
    if x & 1 != 0 {
        !i
    } else {
        i
    }
}

/// typeId(int64): Go's conversion to int32 keeps the low 32 bits.
fn type_id(x: i64) -> i32 {
    u32::try_from(x.cast_unsigned() & 0xffff_ffff)
        .unwrap_or(0)
        .cast_signed()
}

/// decodeUintReader over a byte slice (the stream or the message buffer):
/// the value (0 on error) and the error, consuming what Go's reads do.
fn uint_reader(r: &mut &[u8]) -> (u64, Option<GobError>) {
    let Some((&b, rest)) = r.split_first() else {
        return (0, Some(GobError::new(EOF)));
    };
    *r = rest;
    if b <= 0x7f {
        return (u64::from(b), None);
    }
    let n = usize::from(b.wrapping_neg());
    if n > 8 {
        return (0, Some(GobError::new(BAD_UINT)));
    }
    let Some((bytes, rest)) = r.split_at_checked(n) else {
        *r = &[];
        return (0, Some(GobError::new(UNEXPECTED_EOF)));
    };
    *r = rest;
    (be_uint(bytes), None)
}

fn be_uint(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0u64, |x, b| x.wrapping_shl(8) | u64::from(*b))
}

fn fmt_num(n: impl std::fmt::Display) -> Vec<u8> {
    n.to_string().into_bytes()
}

/// One instruction of pageToken's engine.
#[derive(Clone, Copy)]
enum Instr {
    LastUid,
    Ignore(i32),
}

/// A compile-time ignored-type call that descends (decIgnoreOpFor).
enum CFrame<'a> {
    /// Type `id`, called at depth `here`, the `entered`-th type its walk
    /// saw. `sub_max` is the deepest call below it. `sub_min` is the
    /// earliest-seen type its subtree found already seen. When that type
    /// was seen at or after `id`, the subtree is the same as a fresh walk
    /// from `id`, so its height is remembered.
    Kids {
        id: i32,
        kids: [i32; 2],
        n: usize,
        next: usize,
        here: usize,
        entered: u64,
        sub_max: usize,
        sub_min: u64,
    },
    Fields {
        name: &'a [u8],
        fields: Vec<(&'a [u8], i32)>,
        next: usize,
        open: bool,
    },
}

/// One field's walk: its visited set (decIgnoreOpFor's inProgress), the
/// depth it started at and the deepest call in it (structs as leaves).
struct Seg {
    seen: HashMap<i32, u64>,
    root: i32,
    start: usize,
    max: usize,
}

/// A runtime ignore in progress.
enum RFrame {
    Struct {
        id: i32,
        n: i64,
        fieldnum: i64,
    },
    Seq {
        elem: i32,
        i: i64,
        len: i64,
    },
    Map {
        key: i32,
        elem: i32,
        i: i64,
        n: i64,
        at_elem: bool,
    },
}

struct Dec<'a> {
    stream: &'a [u8],
    buf: &'a [u8],
    wire: HashMap<i32, WireType<'a>>,
    err: Option<GobError>, // dec.err
    ignore_cache: HashSet<i32>,
    heights: HashMap<i32, usize>,
    work: u64,
    /// Map pairs skipped because they read nothing (Go spins through them).
    pairs: u64,
}

impl<'a> Dec<'a> {
    // ---- the message layer (decoder.go) ----

    fn recv_message(&mut self) -> bool {
        let (n, e) = uint_reader(&mut self.stream);
        if let Some(e) = e {
            self.err = Some(e);
            return false;
        }
        if n >= TOO_BIG {
            self.err = Some(GobError::new("invalid message length"));
            return false;
        }
        let split = usize::try_from(n)
            .ok()
            .and_then(|n| self.stream.split_at_checked(n));
        match split {
            Some((msg, rest)) => {
                self.buf = msg;
                self.stream = rest;
                true
            }
            None => {
                self.stream = &[];
                self.err = Some(GobError::new(UNEXPECTED_EOF));
                false
            }
        }
    }

    fn next_int(&mut self) -> i64 {
        let (x, e) = uint_reader(&mut self.buf);
        if e.is_some() {
            self.err = e;
        }
        to_int(x)
    }

    fn next_uint(&mut self) {
        let (_, e) = uint_reader(&mut self.buf);
        if e.is_some() {
            self.err = e;
        }
    }

    /// decodeTypeSequence: the next value's type id, or -1 with self.err.
    fn decode_type_sequence(&mut self, is_interface: bool) -> i32 {
        let mut first = true;
        while self.err.is_none() {
            if self.buf.is_empty() && !self.recv_message() {
                if !first && self.err.as_ref().is_some_and(|e| e.text == EOF.as_bytes()) {
                    self.err = Some(GobError::new(UNEXPECTED_EOF));
                }
                break;
            }
            let id = type_id(self.next_int());
            if id >= 0 {
                return id;
            }
            self.recv_type(id.wrapping_neg());
            if self.err.is_some() {
                break;
            }
            if !self.buf.is_empty() {
                if !is_interface {
                    self.err = Some(GobError::new("extra data in buffer"));
                    break;
                }
                self.next_uint();
            }
            first = false;
        }
        -1
    }

    fn recv_type(&mut self, id: i32) {
        if id < FIRST_USER_ID || self.wire.contains_key(&id) {
            self.err = Some(GobError::new("gob: duplicate type received"));
            return;
        }
        match self.wire_type() {
            Ok(w) => {
                self.wire.insert(id, w);
            }
            Err(e) => self.err = Some(e),
        }
    }

    // ---- the value layer's primitives (decoderState) ----

    fn decode_uint(&mut self) -> Result<u64, GobError> {
        let Some((&b, rest)) = self.buf.split_first() else {
            return Err(GobError::new(EOF));
        };
        self.buf = rest;
        if b <= 0x7f {
            return Ok(u64::from(b));
        }
        let n = usize::from(b.wrapping_neg());
        if n > 8 {
            return Err(GobError::new(BAD_UINT));
        }
        let Some((bytes, rest)) = self.buf.split_at_checked(n) else {
            return Err(errf(&[
                b"gob: invalid uint data length ",
                &fmt_num(n),
                b": exceeds input size ",
                &fmt_num(self.buf.len()),
            ]));
        };
        self.buf = rest;
        Ok(be_uint(bytes))
    }

    /// getLength: a length that fits the buffer, else None.
    fn get_length(&mut self) -> Result<Option<usize>, GobError> {
        let n = int(self.decode_uint()?);
        let fits = usize::try_from(n)
            .ok()
            .filter(|n| *n <= self.buf.len() && u64::try_from(*n).is_ok_and(|n| n < TOO_BIG));
        Ok(fits)
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, rest) = self.buf.split_at_checked(n).unwrap_or((self.buf, &[]));
        self.buf = rest;
        head
    }

    /// decString.
    fn string(&mut self) -> Result<&'a [u8], GobError> {
        match self.get_length()? {
            Some(n) => Ok(self.take(n)),
            None => Err(GobError::new("gob: bad string slice length: 0")),
        }
    }

    /// decInt32 for a typeId field named `name`.
    fn type_id_field(&mut self, name: &str) -> Result<i32, GobError> {
        let v = to_int(self.decode_uint()?);
        i32::try_from(v).map_err(|_| errf(&[b"value for \"", name.as_bytes(), b"\" out of range"]))
    }

    /// decodeStruct's loop for a local struct of `n` fields: `f` decodes
    /// field `i`.
    fn fields(
        &mut self,
        n: i64,
        mut f: impl FnMut(&mut Self, usize) -> Result<(), GobError>,
    ) -> Result<(), GobError> {
        let mut fieldnum: i64 = -1;
        while !self.buf.is_empty() {
            let delta = int(self.decode_uint()?);
            if delta < 0 {
                return Err(GobError::new("gob: decode: corrupted data: negative delta"));
            }
            if delta == 0 {
                break;
            }
            if fieldnum >= n.saturating_sub(delta) {
                return Err(GobError::new(RANGE));
            }
            fieldnum = fieldnum.saturating_add(delta);
            f(self, usize::try_from(fieldnum).unwrap_or(usize::MAX))?;
        }
        Ok(())
    }

    // ---- wireType (recvType's decodeValue(tWireType, …)) ----

    fn common(&mut self) -> Result<(&'a [u8], i32), GobError> {
        let (mut name, mut id) = (&[][..], 0);
        self.fields(2, |d, i| {
            match i {
                0 => name = d.string()?,
                _ => id = d.type_id_field("Id")?,
            }
            Ok(())
        })?;
        Ok((name, id))
    }

    fn wire_type(&mut self) -> Result<WireType<'a>, GobError> {
        let mut w = WireType::default();
        self.fields(7, |d, i| {
            match i {
                0 => {
                    let (mut elem, mut len) = (0, 0);
                    d.fields(3, |d, j| {
                        match j {
                            0 => {
                                d.common()?;
                            }
                            1 => elem = d.type_id_field("Elem")?,
                            _ => len = to_int(d.decode_uint()?),
                        }
                        Ok(())
                    })?;
                    w.array = Some((elem, len));
                }
                1 => {
                    let mut elem = 0;
                    d.fields(2, |d, j| {
                        match j {
                            0 => {
                                d.common()?;
                            }
                            _ => elem = d.type_id_field("Elem")?,
                        }
                        Ok(())
                    })?;
                    w.slice = Some(elem);
                }
                2 => {
                    let mut s = StructT::default();
                    d.fields(2, |d, j| {
                        match j {
                            0 => s.name = d.common()?.0,
                            _ => s.fields = d.field_types()?,
                        }
                        Ok(())
                    })?;
                    w.strukt = Some(s);
                }
                3 => {
                    let (mut key, mut elem) = (0, 0);
                    d.fields(3, |d, j| {
                        match j {
                            0 => {
                                d.common()?;
                            }
                            1 => key = d.type_id_field("Key")?,
                            _ => elem = d.type_id_field("Elem")?,
                        }
                        Ok(())
                    })?;
                    w.map = Some((key, elem));
                }
                _ => {
                    d.fields(1, |d, _| d.common().map(|_| ()))?;
                    w.encoder = true;
                }
            }
            Ok(())
        })?;
        Ok(w)
    }

    /// decodeSlice of `Field []fieldType`.
    fn field_types(&mut self) -> Result<Vec<(&'a [u8], i32)>, GobError> {
        let u = self.decode_uint()?;
        let n = int(u);
        let bytes = u.wrapping_mul(FIELD_TYPE_SIZE);
        if n < 0 || bytes > TOO_BIG || bytes / FIELD_TYPE_SIZE != u {
            return Err(errf(&[
                b"gob: gob.fieldType slice too big: ",
                &fmt_num(u),
                b" elements of ",
                &fmt_num(FIELD_TYPE_SIZE),
                b" bytes",
            ]));
        }
        let mut out = Vec::new();
        for _ in 0..n {
            if self.buf.is_empty() {
                return Err(errf(&[
                    b"gob: decoding array or slice: length exceeds input size (",
                    &fmt_num(n),
                    b" elements)",
                ]));
            }
            let (mut name, mut id) = (&[][..], 0);
            self.fields(2, |d, j| {
                match j {
                    0 => name = d.string()?,
                    _ => id = d.type_id_field("Id")?,
                }
                Ok(())
            })?;
            out.push((name, id));
        }
        Ok(out)
    }

    // ---- compile (compileDec / decIgnoreOpFor) ----

    /// compileDec for pageToken plus decodeValue's no-fields-matched check.
    fn compile_top(&mut self, id: i32) -> Result<Vec<Instr>, GobError> {
        let (sname, fields): (&[u8], Vec<(&[u8], i32)>) = if is_builtin(id) {
            match builtin_struct(id) {
                Some(f) => (&[], f.to_vec()),
                None => return Err(mismatch()),
            }
        } else {
            match self.wire.get(&id) {
                None => return Err(GobError::new(BAD_TYPE)),
                Some(w) => match &w.strukt {
                    Some(s) => (s.name, s.fields.clone()),
                    None => return Err(mismatch()),
                },
            }
        };
        let mut instrs = Vec::with_capacity(fields.len());
        let mut matched = false;
        for (name, fid) in &fields {
            if name.is_empty() {
                return Err(errf(&[b"gob: empty name for remote field of type ", sname]));
            }
            if *name == b"LastUID" {
                if *fid != T_STRING {
                    return Err(errf(&[
                        b"gob: wrong type (string) for received field ",
                        sname,
                        b".LastUID",
                    ]));
                }
                instrs.push(Instr::LastUid);
                matched = true;
            } else {
                self.ignore_root(*fid)?;
                instrs.push(Instr::Ignore(*fid));
            }
        }
        if !matched && !fields.is_empty() && self.wire.contains_key(&id) {
            return Err(GobError::new(
                "gob: type mismatch: no fields matched compiling decoder for pageToken",
            ));
        }
        Ok(instrs)
    }

    /// decIgnoreOpFor(root) from a field of a struct at depth 0.
    fn ignore_root(&mut self, root: i32) -> Result<(), GobError> {
        if let Some(&h) = self.heights.get(&root) {
            return self.step(h);
        }
        let mut stack: Vec<CFrame<'a>> = Vec::new();
        let mut segs = vec![Seg {
            seen: HashMap::new(),
            root,
            start: 0,
            max: 0,
        }];
        let mut depth = 0usize;
        self.ign_call(root, &mut depth, &mut stack, &mut segs)?;
        while let Some(top) = stack.last_mut() {
            match top {
                CFrame::Kids {
                    id,
                    kids,
                    n,
                    next,
                    here,
                    entered,
                    sub_max,
                    sub_min,
                } => {
                    if *next < *n {
                        let kid = kids.get(*next).copied().unwrap_or(0);
                        *next = next.saturating_add(1);
                        self.ign_call(kid, &mut depth, &mut stack, &mut segs)?;
                    } else {
                        let (id, max, min) = (*id, *sub_max, *sub_min);
                        if min >= *entered {
                            let h = max.saturating_sub(here.saturating_sub(1));
                            self.heights.entry(id).or_insert(h);
                        }
                        stack.pop();
                        depth = depth.saturating_sub(1);
                        if let Some(CFrame::Kids {
                            sub_max, sub_min, ..
                        }) = stack.last_mut()
                        {
                            *sub_max = (*sub_max).max(max);
                            *sub_min = (*sub_min).min(min);
                        }
                    }
                }
                CFrame::Fields {
                    name,
                    fields,
                    next,
                    open,
                } => {
                    if *open {
                        *open = false;
                        if let Some(seg) = segs.pop() {
                            self.heights
                                .insert(seg.root, seg.max.saturating_sub(seg.start));
                        }
                    }
                    let Some(&(fname, fid)) = fields.get(*next) else {
                        stack.pop();
                        continue;
                    };
                    *next = next.saturating_add(1);
                    if fname.is_empty() {
                        return Err(errf(&[b"gob: empty name for remote field of type ", name]));
                    }
                    if let Some(&h) = self.heights.get(&fid) {
                        self.step(depth.saturating_add(h))?;
                        continue;
                    }
                    *open = true;
                    segs.push(Seg {
                        seen: HashMap::new(),
                        root: fid,
                        start: depth,
                        max: depth,
                    });
                    self.ign_call(fid, &mut depth, &mut stack, &mut segs)?;
                }
            }
        }
        if let Some(seg) = segs.pop() {
            self.heights
                .insert(seg.root, seg.max.saturating_sub(seg.start));
        }
        Ok(())
    }

    /// One counted step reaching `depth`.
    fn step(&mut self, depth: usize) -> Result<(), GobError> {
        self.work = self.work.saturating_add(1);
        if self.work > WORK_BUDGET {
            return Err(budget(BUDGET_WORK));
        }
        if depth > MAX_IGNORE_DEPTH {
            return Err(GobError::new(NESTING));
        }
        Ok(())
    }

    /// One decIgnoreOpFor call: leaves return, composites push a frame.
    fn ign_call(
        &mut self,
        id: i32,
        depth: &mut usize,
        stack: &mut Vec<CFrame<'a>>,
        segs: &mut [Seg],
    ) -> Result<(), GobError> {
        let here = depth.saturating_add(1);
        self.step(here)?;
        let Some(seg) = segs.last_mut() else {
            return Ok(());
        };
        seg.max = seg.max.max(here);
        // A leaf updates its caller (a Kids frame of this walk; a Fields
        // frame on top means this is the walk's first call).
        let hit = seg.seen.get(&id).copied();
        if hit.is_some() || (1..=7).contains(&id) {
            if let Some(CFrame::Kids {
                sub_max, sub_min, ..
            }) = stack.last_mut()
            {
                *sub_max = (*sub_max).max(here);
                *sub_min = (*sub_min).min(hit.unwrap_or(u64::MAX));
            }
            return Ok(());
        }
        let entered = u64::try_from(seg.seen.len()).unwrap_or(u64::MAX);
        seg.seen.insert(id, entered);
        let leaf = |stack: &mut Vec<CFrame<'a>>| {
            if let Some(CFrame::Kids { sub_max, .. }) = stack.last_mut() {
                *sub_max = (*sub_max).max(here);
            }
        };
        let kids_frame = |kids: [i32; 2], n: usize| CFrame::Kids {
            id,
            kids,
            n,
            next: 0,
            here,
            entered,
            sub_max: here,
            sub_min: u64::MAX,
        };
        if id == T_INTERFACE {
            leaf(stack);
            return Ok(());
        }
        let Some(w) = self.wire.get(&id) else {
            return Err(errf(&[
                b"gob: bad data: undefined type ",
                type_string(id).as_bytes(),
            ]));
        };
        let frame = if let Some((elem, _)) = w.array {
            kids_frame([elem, 0], 1)
        } else if let Some((key, elem)) = w.map {
            kids_frame([key, elem], 2)
        } else if let Some(elem) = w.slice {
            kids_frame([elem, 0], 1)
        } else if let Some(s) = &w.strukt {
            if !self.ignore_cache.insert(id) {
                leaf(stack);
                return Ok(());
            }
            let fields = CFrame::Fields {
                name: s.name,
                fields: s.fields.clone(),
                next: 0,
                open: false,
            };
            // The struct is a leaf of this walk; its fields are walks of
            // their own (above this frame).
            stack.push(kids_frame([0, 0], 0));
            *depth = here;
            stack.push(fields);
            return Ok(());
        } else if w.encoder {
            leaf(stack);
            return Ok(());
        } else {
            return Err(errf(&[
                b"gob: bad data: ignore can't handle type ",
                type_string(id).as_bytes(),
            ]));
        };
        stack.push(frame);
        *depth = here;
        Ok(())
    }

    // ---- run (decodeStruct / the ignore ops) ----

    /// decodeStruct with pageToken's engine.
    fn run_top(&mut self, instrs: &[Instr], uid: &mut Vec<u8>) -> Result<(), GobError> {
        let n = i64::try_from(instrs.len()).unwrap_or(i64::MAX);
        let mut fieldnum: i64 = -1;
        while !self.buf.is_empty() {
            let delta = int(self.decode_uint()?);
            if delta < 0 {
                return Err(GobError::new("gob: decode: corrupted data: negative delta"));
            }
            if delta == 0 {
                break;
            }
            if fieldnum >= n.saturating_sub(delta) {
                return Err(GobError::new(RANGE));
            }
            fieldnum = fieldnum.saturating_add(delta);
            let instr = usize::try_from(fieldnum)
                .ok()
                .and_then(|i| instrs.get(i))
                .copied()
                .unwrap_or(Instr::Ignore(0));
            match instr {
                Instr::LastUid => *uid = self.string()?.to_vec(),
                Instr::Ignore(id) => self.ignore_value(id)?,
            }
        }
        Ok(())
    }

    /// Skips one value of wire type `id` (a compiled ignore op).
    fn ignore_value(&mut self, id: i32) -> Result<(), GobError> {
        let mut stack: Vec<RFrame> = Vec::new();
        if let Some(f) = self.ignore_op(id)? {
            push_value(&mut stack, f)?;
        }
        while let Some(top) = stack.last_mut() {
            let next = match top {
                RFrame::Struct { id, n, fieldnum } => {
                    if self.buf.is_empty() {
                        stack.pop();
                        continue;
                    }
                    let delta = int(self.decode_uint()?);
                    if delta < 0 {
                        return Err(GobError::new(
                            "gob: ignore decode: corrupted data: negative delta",
                        ));
                    }
                    if delta == 0 {
                        stack.pop();
                        continue;
                    }
                    *fieldnum = fieldnum.wrapping_add(delta);
                    if *fieldnum >= *n {
                        return Err(GobError::new(RANGE));
                    }
                    let Ok(i) = usize::try_from(*fieldnum) else {
                        return Err(GobError {
                            text: errf(&[
                                b"runtime error: index out of range [",
                                &fmt_num(*fieldnum),
                                b"]",
                            ])
                            .text,
                            kind: Kind::GoPanic,
                        });
                    };
                    let sid = *id;
                    self.wire
                        .get(&sid)
                        .and_then(|w| w.strukt.as_ref())
                        .and_then(|s| s.fields.get(i))
                        .map(|f| f.1)
                }
                RFrame::Seq { elem, i, len } => {
                    if *i >= *len {
                        stack.pop();
                        continue;
                    }
                    if self.buf.is_empty() {
                        return Err(errf(&[
                            b"gob: decoding array or slice: length exceeds input size (",
                            &fmt_num(*len),
                            b" elements)",
                        ]));
                    }
                    *i = i.saturating_add(1);
                    Some(*elem)
                }
                RFrame::Map {
                    key,
                    elem,
                    i,
                    n,
                    at_elem,
                } => {
                    if *at_elem {
                        *at_elem = false;
                        *i = i.saturating_add(1);
                        Some(*elem)
                    } else if *i >= *n {
                        stack.pop();
                        continue;
                    } else {
                        let (k, e) = (*key, *elem);
                        if self.buf.is_empty()
                            && self.reads_nothing_at_end(k)
                            && self.reads_nothing_at_end(e)
                        {
                            // Every remaining pair reads nothing (Go spins
                            // through them): charge them all at once.
                            let left = n.saturating_sub(*i).cast_unsigned();
                            self.pairs = self.pairs.saturating_add(left);
                            if self.pairs > WORK_BUDGET {
                                return Err(budget(BUDGET_PAIRS));
                            }
                            stack.pop();
                            continue;
                        }
                        *at_elem = true;
                        Some(k)
                    }
                }
            };
            let Some(next) = next else {
                return Err(GobError::new("gob: gocompat: internal: type not compiled"));
            };
            if let Some(f) = self.ignore_op(next)? {
                push_value(&mut stack, f)?;
            }
        }
        Ok(())
    }

    /// An ignored struct (ignoreStruct) reads nothing from an empty buffer.
    fn reads_nothing_at_end(&self, id: i32) -> bool {
        self.wire.get(&id).is_some_and(|w| {
            w.array.is_none() && w.map.is_none() && w.slice.is_none() && w.strukt.is_some()
        })
    }

    /// Runs a leaf ignore op, or returns the frame of a composite one.
    fn ignore_op(&mut self, id: i32) -> Result<Option<RFrame>, GobError> {
        match id {
            1..=4 => {
                self.decode_uint()?;
                return Ok(None);
            }
            5 | 6 => {
                let Some(n) = self.get_length()? else {
                    return Err(GobError::new("gob: slice length too large"));
                };
                self.take(n);
                return Ok(None);
            }
            7 => {
                self.decode_uint()?;
                self.decode_uint()?;
                return Ok(None);
            }
            T_INTERFACE => {
                self.ignore_interface()?;
                return Ok(None);
            }
            _ => {}
        }
        let Some(w) = self.wire.get(&id) else {
            return Err(GobError::new("gob: gocompat: internal: type not compiled"));
        };
        if let Some((elem, len)) = w.array {
            if self.decode_uint()? != len.cast_unsigned() {
                return Err(GobError::new("gob: length mismatch in ignoreArray"));
            }
            return Ok(Some(RFrame::Seq { elem, i: 0, len }));
        }
        if let Some((key, elem)) = w.map {
            let n = int(self.decode_uint()?);
            return Ok(Some(RFrame::Map {
                key,
                elem,
                i: 0,
                n,
                at_elem: false,
            }));
        }
        if let Some(elem) = w.slice {
            let len = int(self.decode_uint()?);
            return Ok(Some(RFrame::Seq { elem, i: 0, len }));
        }
        if let Some(s) = &w.strukt {
            let n = i64::try_from(s.fields.len()).unwrap_or(i64::MAX);
            return Ok(Some(RFrame::Struct {
                id,
                n,
                fieldnum: -1,
            }));
        }
        if w.encoder {
            let Some(n) = self.get_length()? else {
                return Err(GobError::new(
                    "gob: GobDecoder: length too large for buffer",
                ));
            };
            self.take(n);
            return Ok(None);
        }
        Err(GobError::new("gob: gocompat: internal: type not compiled"))
    }

    /// ignoreInterface: the name, the type sequence (definitions are
    /// recorded; the buffer may be refilled from the stream), the value.
    fn ignore_interface(&mut self) -> Result<(), GobError> {
        let Some(n) = self.get_length()? else {
            return Err(GobError::new(
                "gob: bad interface encoding: name too large for buffer",
            ));
        };
        self.take(n);
        if self.decode_type_sequence(true) < 0 {
            return Err(self.err.clone().unwrap_or_else(|| GobError::new(EOF)));
        }
        let Some(n) = self.get_length()? else {
            return Err(GobError::new(
                "gob: bad interface encoding: data length too large for buffer",
            ));
        };
        self.take(n);
        Ok(())
    }
}

/// Enters one more nested value, refused past [`MAX_VALUE_NESTING`].
fn push_value(stack: &mut Vec<RFrame>, f: RFrame) -> Result<(), GobError> {
    if stack.len() >= MAX_VALUE_NESTING {
        return Err(budget(BUDGET_NESTING));
    }
    stack.push(f);
    Ok(())
}

fn mismatch() -> GobError {
    GobError::new("gob: type mismatch in decoder: want struct type mcp.pageToken; got non-struct")
}
