//! ber — go-asn1-ber v1.5.8 as go-ldap v3.4.15 reads and writes LDAP
//! messages for enroll (Task 9: a port, not a crate, because go-ldap's
//! answers depend on asn1-ber's exact acceptance rules and error texts).
//!
//! Ported: `readPacket` (ber.go:298) with `readHeader` / `readIdentifier`
//! / `readLength` (header.go, identifier.go, length.go), every universal
//! value it decodes (`ParseInt64`, booleans, strings with their UTF-8 /
//! PrintableString / IA5String checks, OBJECT IDENTIFIER, REAL
//! `ParseReal` (real.go) with Go's `strconv.ParseFloat`, GeneralizedTime
//! `ParseGeneralizedTime` (generalizedTime.go) with Go's `time.Parse` for
//! its layouts), `Packet.Bytes` / `AppendChild` (a constructed packet's
//! Data is its children re-encoded), and the encoders the requests use
//! (`encodeIdentifier`, `encodeLength`, `encodeInteger`). The values
//! print as Go's `%v` and `%T` of them (go-ldap puts both in errors).
//!
//! The reader works on bytes already received: [`read_packet`] answers
//! [`BerErr::More`] when it would read past them and the stream hasn't
//! ended, and the caller reads more and parses again from the start.
//! Parsing is deterministic, so this reaches the same packet or the same
//! error at the same byte as Go's reader on the stream.

use gocompat::strconv::{NumError, NumErrorKind};

/// `MaxPacketLengthBytes` (ber.go:24).
const MAX_PACKET_LENGTH: u64 = 2_147_483_647;
/// `MaxNestingDepth` (ber.go:28).
const MAX_NESTING_DEPTH: usize = 1000;

pub const CLASS_UNIVERSAL: u8 = 0;
pub const CLASS_APPLICATION: u8 = 64;
pub const CLASS_CONTEXT: u8 = 128;

pub const TAG_BOOLEAN: u64 = 0x01;
pub const TAG_INTEGER: u64 = 0x02;
pub const TAG_OCTET_STRING: u64 = 0x04;
pub const TAG_ENUMERATED: u64 = 0x0a;
pub const TAG_SEQUENCE: u64 = 0x10;
pub const TAG_SET: u64 = 0x11;

// ---- values

/// A Go `time.Time` as ParseGeneralizedTime makes it: the instant and its
/// zone (UTC, or a fixed offset without a name).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GoTime {
    /// Nanoseconds since 1970-01-01 UTC.
    unix_ns: i128,
    /// Seconds east of UTC; 0 = UTC ("+0000 UTC").
    offset: i32,
}

/// A packet's `Value` (an `interface{}` in Go).
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Nil,
    Bool(bool),
    Int(i64),
    /// A Go string (any bytes).
    Str(Vec<u8>),
    Float(f64),
    Time(GoTime),
    /// `[]byte` (go-ldap sets cookies so).
    Bytes(Vec<u8>),
    Int8(i8),
}

impl Value {
    /// Go `%T`.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Nil => "<nil>",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int64",
            Value::Str(_) => "string",
            Value::Float(_) => "float64",
            Value::Time(_) => "time.Time",
            Value::Bytes(_) => "[]uint8",
            Value::Int8(_) => "int8",
        }
    }

    /// Go `%v`.
    pub fn fmt_v(&self) -> Vec<u8> {
        match self {
            Value::Nil => b"<nil>".to_vec(),
            Value::Bool(b) => if *b { "true" } else { "false" }.as_bytes().to_vec(),
            Value::Int(i) => i.to_string().into_bytes(),
            Value::Str(s) => s.clone(),
            Value::Float(f) => format_float_g(*f).into_bytes(),
            Value::Time(t) => t.string().into_bytes(),
            Value::Bytes(b) => {
                let parts: Vec<String> = b.iter().map(|c| c.to_string()).collect();
                format!("[{}]", parts.join(" ")).into_bytes()
            }
            Value::Int8(i) => i.to_string().into_bytes(),
        }
    }
}

// ---- packets

/// A `*ber.Packet`.
#[derive(Debug, Clone, PartialEq)]
pub struct Packet {
    pub class: u8,
    pub constructed: bool,
    pub tag: u64,
    pub value: Value,
    /// `ByteValue` (universal primitives only).
    pub byte_value: Vec<u8>,
    /// `Data`.
    pub data: Vec<u8>,
    pub children: Vec<Packet>,
}

impl Packet {
    /// `ber.Encode(class, type, tag, nil, _)`.
    pub fn new(class: u8, constructed: bool, tag: u64) -> Packet {
        Packet {
            class,
            constructed,
            tag,
            value: Value::Nil,
            byte_value: Vec::new(),
            data: Vec::new(),
            children: Vec::new(),
        }
    }

    /// `ber.NewString`.
    pub fn string(class: u8, tag: u64, s: &[u8]) -> Packet {
        let mut p = Packet::new(class, false, tag);
        p.value = Value::Str(s.to_vec());
        p.data = s.to_vec();
        p
    }

    /// `ber.NewInteger` (universal, primitive).
    pub fn integer(tag: u64, v: i64) -> Packet {
        let mut p = Packet::new(CLASS_UNIVERSAL, false, tag);
        p.value = Value::Int(v);
        p.data = encode_integer(v);
        p
    }

    /// `ber.NewBoolean` (universal, primitive): the value as an integer.
    pub fn boolean(v: bool) -> Packet {
        let mut p = Packet::new(CLASS_UNIVERSAL, false, TAG_BOOLEAN);
        p.value = Value::Bool(v);
        p.data = encode_integer(i64::from(v));
        p
    }

    /// `Packet.Bytes` (ber.go:487).
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = encode_identifier(self.class, self.constructed, self.tag);
        out.extend_from_slice(&encode_length(self.data.len()));
        out.extend_from_slice(&self.data);
        out
    }

    /// `Packet.AppendChild` (ber.go:497).
    pub fn append_child(&mut self, child: Packet) {
        self.data.extend_from_slice(&child.bytes());
        self.children.push(child);
    }

    fn is_eoc(&self) -> bool {
        self.tag == 0
            && self.class == CLASS_UNIVERSAL
            && !self.constructed
            && self.byte_value.is_empty()
            && self.children.is_empty()
    }
}

/// `encodeIdentifier` (identifier.go:76).
fn encode_identifier(class: u8, constructed: bool, tag: u64) -> Vec<u8> {
    let first = class | if constructed { 0x20 } else { 0 };
    if tag < 0x1f {
        return vec![first | u8::try_from(tag).unwrap_or(0)];
    }
    let mut out = vec![first | 0x1f];
    // encodeHighTag: 7-bit groups, most significant first.
    let mut groups = Vec::new();
    let mut t = tag;
    while t != 0 {
        groups.push(u8::try_from(t & 0x7f).unwrap_or(0));
        t >>= 7;
    }
    let n = groups.len();
    for (i, g) in groups.iter().rev().enumerate() {
        let last = i.saturating_add(1) == n;
        out.push(if last { *g } else { g | 0x80 });
    }
    out
}

/// `encodeUnsignedInteger` (content_int.go).
fn encode_unsigned(i: u64) -> Vec<u8> {
    let b = i.to_be_bytes();
    let skip = b.iter().take(7).take_while(|&&c| c == 0).count();
    b.get(skip..).unwrap_or_default().to_vec()
}

/// `encodeLength` (length.go:66).
fn encode_length(length: usize) -> Vec<u8> {
    let lb = encode_unsigned(u64::try_from(length).unwrap_or(u64::MAX));
    if length > 127 || lb.len() > 1 {
        let mut out = vec![0x80 | u8::try_from(lb.len()).unwrap_or(0)];
        out.extend_from_slice(&lb);
        return out;
    }
    lb
}

/// `encodeInteger` (ber.go:243): minimal two's complement.
pub fn encode_integer(i: i64) -> Vec<u8> {
    let b = i.to_be_bytes();
    let mut skip = 0usize;
    while skip < 7 {
        let (Some(&c), Some(&next)) = (b.get(skip), b.get(skip.saturating_add(1))) else {
            break;
        };
        let redundant = (c == 0 && next & 0x80 == 0) || (c == 0xff && next & 0x80 != 0);
        if !redundant {
            break;
        }
        skip = skip.saturating_add(1);
    }
    b.get(skip..).unwrap_or_default().to_vec()
}

/// `ParseInt64` (ber.go:226).
pub fn parse_int64(bytes: &[u8]) -> Result<i64, String> {
    if bytes.len() > 8 {
        return Err("integer too large".to_string());
    }
    let mut ret: i64 = 0;
    for &b in bytes {
        ret = ret.wrapping_shl(8) | i64::from(b);
    }
    // Sign-extend from len*8 bits (a shift by 64 leaves 0).
    let shift = 64u32.saturating_sub(u32::try_from(bytes.len()).unwrap_or(8).saturating_mul(8));
    if shift < 64 {
        ret = ret.wrapping_shl(shift).wrapping_shr(shift);
    } else {
        ret = 0;
    }
    Ok(ret)
}

// ---- reading

/// What ends the bytes read so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// More may come.
    Open,
    /// io.EOF.
    Eof,
    /// A read error (its text).
    Err(String),
}

/// A read error of the parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BerErr {
    /// Needs at least this many bytes in total before it can go on.
    More(usize),
    /// The error text (`EOF`, `unexpected EOF`, ...).
    Text(String),
}

impl BerErr {
    fn t(s: impl Into<String>) -> BerErr {
        BerErr::Text(s.into())
    }
    pub fn text(&self) -> String {
        match self {
            BerErr::More(_) => "unexpected EOF".to_string(),
            BerErr::Text(t) => t.clone(),
        }
    }
}

struct Src<'a> {
    buf: &'a [u8],
    pos: usize,
    end: &'a End,
}

impl Src<'_> {
    /// The stream's error when out of bytes: More while it is open.
    fn out(&self, want: usize) -> BerErr {
        match self.end {
            End::Open => BerErr::More(want),
            End::Eof => BerErr::t("EOF"),
            End::Err(e) => BerErr::t(e.clone()),
        }
    }

    /// readByte: io.ReadFull of one byte.
    fn read_byte(&mut self) -> Result<u8, BerErr> {
        match self.buf.get(self.pos) {
            Some(&b) => {
                self.pos = self.pos.saturating_add(1);
                Ok(b)
            }
            None => Err(self.out(self.pos.saturating_add(1))),
        }
    }

    /// ioutil.ReadAll(io.LimitReader(r, n)); short = io.EOF.
    fn read_n(&mut self, n: usize) -> Result<Vec<u8>, BerErr> {
        let stop = self.pos.saturating_add(n);
        match self.buf.get(self.pos..stop) {
            Some(s) => {
                self.pos = stop;
                Ok(s.to_vec())
            }
            None => match self.end {
                End::Err(e) => Err(BerErr::t(e.clone())),
                _ => Err(self.out(stop)),
            },
        }
    }
}

/// `unexpectedEOF` (util.go:14).
fn unexpected_eof(e: BerErr) -> BerErr {
    match e {
        BerErr::Text(t) if t == "EOF" => BerErr::t("unexpected EOF"),
        e => e,
    }
}

const LENGTH_INDEFINITE: i64 = -1;

fn read_identifier(src: &mut Src) -> Result<(u8, bool, u64), BerErr> {
    let b = src.read_byte()?;
    let class = b & 0xc0;
    let constructed = b & 0x20 != 0;
    if b & 0x1f != 0x1f {
        return Ok((class, constructed, u64::from(b & 0x1f)));
    }
    let mut tag: u64 = 0;
    let mut tag_bytes = 0usize;
    loop {
        let c = src.read_byte().map_err(unexpected_eof)?;
        tag_bytes = tag_bytes.saturating_add(1);
        tag = tag.wrapping_shl(7) | u64::from(c & 0x7f);
        if tag_bytes == 1 && tag == 0 {
            return Err(BerErr::t("invalid first high-tag-number tag byte"));
        }
        if tag_bytes > 9 {
            return Err(BerErr::t("high-tag-number tag overflow"));
        }
        if c & 0x80 == 0 {
            break;
        }
    }
    Ok((class, constructed, tag))
}

fn read_length(src: &mut Src) -> Result<i64, BerErr> {
    let b = src.read_byte().map_err(unexpected_eof)?;
    if b == 0xff {
        return Err(BerErr::t("invalid length byte 0xff"));
    }
    if b == 0x80 {
        return Ok(LENGTH_INDEFINITE);
    }
    if b & 0x80 == 0 {
        return Ok(i64::from(b & 0x7f));
    }
    let n = b & 0x7f;
    if n > 8 {
        return Err(BerErr::t("long-form length overflow"));
    }
    let mut l: u64 = 0;
    for _ in 0..n {
        let c = src.read_byte().map_err(unexpected_eof)?;
        l = l.wrapping_shl(8) | u64::from(c);
    }
    match i64::try_from(l) {
        Ok(v) => Ok(v),
        Err(_) => Err(BerErr::t("long-form length overflow")),
    }
}

/// One element read: a primitive packet (and the bytes it took), or the
/// header of a constructed one whose children follow.
enum Item {
    Leaf(Packet, usize),
    Open(Frame),
}

/// A constructed packet being read (readPacket's loop over its children).
struct Frame {
    p: Packet,
    length: i64,
    content_read: i64,
    read: usize,
}

/// `readPacket` (ber.go:298) over a buffer that grows: Go recurses into
/// the children; this keeps the open packets on a heap stack (the
/// nesting limit is 1000, more than a task's stack holds), with the same
/// checks in the same order. A child's error reaches the caller through
/// each parent's `unexpectedEOF` (only "EOF" changes, so once is enough).
///
/// Resumable: when an element needs bytes not received yet
/// ([`BerErr::More`]) the reader keeps the packets read so far and the
/// offset of that element, and the next [`PacketReader::read`] over the
/// same buffer, grown, starts again at that element. Every byte is parsed
/// once, so a packet streamed in 4 KiB reads costs its length, not its
/// length squared; the checks, their order and the error at the stream's
/// end are those of a parse from the start (it is deterministic).
#[derive(Default)]
pub struct PacketReader {
    stack: Vec<Frame>,
    /// Where the next element starts.
    pos: usize,
}

impl PacketReader {
    pub fn new() -> PacketReader {
        PacketReader::default()
    }

    /// The packet and the bytes it took from the start of `buf` (the
    /// buffer given before, grown), or the error; after a packet or an
    /// error other than More the reader starts afresh.
    pub fn read(&mut self, buf: &[u8], end: &End) -> Result<(Packet, usize), BerErr> {
        let r = self.step(buf, end);
        if !matches!(r, Err(BerErr::More(_))) {
            *self = PacketReader::default();
        }
        r
    }

    fn step(&mut self, buf: &[u8], end: &End) -> Result<(Packet, usize), BerErr> {
        let mut src = Src {
            buf,
            pos: self.pos,
            end,
        };
        let wrap = |nested: bool, e: BerErr| if nested { unexpected_eof(e) } else { e };
        let mut child: Option<(Packet, usize)> = None;
        loop {
            if let Some((c, r)) = child.take() {
                let nested = self.stack.len() > 1;
                let Some(f) = self.stack.last_mut() else {
                    return Ok((c, r));
                };
                f.content_read = f
                    .content_read
                    .saturating_add(i64::try_from(r).unwrap_or(i64::MAX));
                f.read = f.read.saturating_add(r);
                if u64::try_from(f.content_read).unwrap_or(0) > MAX_PACKET_LENGTH {
                    return Err(wrap(
                        nested,
                        BerErr::t(format!(
                            "length {} greater than maximum {MAX_PACKET_LENGTH}",
                            f.content_read
                        )),
                    ));
                }
                if c.is_eoc() {
                    if f.length != LENGTH_INDEFINITE {
                        return Err(wrap(
                            nested,
                            BerErr::t("eoc child not allowed with definite length"),
                        ));
                    }
                    if let Some(done) = self.stack.pop() {
                        child = Some((done.p, done.read));
                    }
                    continue;
                }
                f.p.append_child(c);
            }
            if let Some(f) = self.stack.last() {
                if f.length != LENGTH_INDEFINITE {
                    if f.content_read == f.length {
                        if let Some(done) = self.stack.pop() {
                            child = Some((done.p, done.read));
                        }
                        continue;
                    }
                    if f.content_read > f.length {
                        return Err(wrap(
                            self.stack.len() > 1,
                            BerErr::t(format!(
                                "expected to read {} bytes, read {}",
                                f.length, f.content_read
                            )),
                        ));
                    }
                }
            }
            let start = src.pos;
            match read_item(&mut src, self.stack.len()) {
                Err(BerErr::More(want)) => {
                    // Resume at this element once more bytes are in.
                    self.pos = start;
                    return Err(BerErr::More(want));
                }
                Err(e) => return Err(wrap(!self.stack.is_empty(), e)),
                Ok(Item::Leaf(p, r)) => child = Some((p, r)),
                Ok(Item::Open(f)) => self.stack.push(f),
            }
        }
    }
}

/// One element at `depth`: readPacket up to its children.
fn read_item(src: &mut Src, depth: usize) -> Result<Item, BerErr> {
    if depth >= MAX_NESTING_DEPTH {
        return Err(BerErr::t(format!(
            "nesting depth {depth} exceeds maximum {MAX_NESTING_DEPTH}"
        )));
    }
    let start = src.pos;
    let (class, constructed, tag) = read_identifier(src)?;
    let length = read_length(src)?;
    if length == LENGTH_INDEFINITE && !constructed {
        return Err(BerErr::t("indefinite length used with primitive type"));
    }
    let mut read = src.pos.saturating_sub(start);
    if length != LENGTH_INDEFINITE && u64::try_from(length).unwrap_or(0) > MAX_PACKET_LENGTH {
        return Err(BerErr::t(format!(
            "length {length} greater than maximum {MAX_PACKET_LENGTH}"
        )));
    }
    let mut p = Packet::new(class, constructed, tag);
    if constructed {
        return Ok(Item::Open(Frame {
            p,
            length,
            content_read: 0,
            read,
        }));
    }
    let n = usize::try_from(length).unwrap_or(usize::MAX);
    let content = if n > 0 {
        src.read_n(n).map_err(unexpected_eof)?
    } else {
        Vec::new()
    };
    read = read.saturating_add(content.len());
    if class != CLASS_UNIVERSAL {
        p.data = content;
        return Ok(Item::Leaf(p, read));
    }
    p.data = content.clone();
    p.byte_value = content.clone();
    match tag {
        0x01 => p.value = Value::Bool(parse_int64(&content).unwrap_or(0) != 0),
        0x02 | 0x0a => p.value = Value::Int(parse_int64(&content).unwrap_or(0)),
        0x04 => p.value = Value::Str(content),
        0x06 => {
            if let Ok(oid) = parse_oid(&content) {
                p.value = Value::Str(oid_string(&oid).into_bytes());
            }
        }
        0x09 => p.value = Value::Float(parse_real(&content).map_err(BerErr::t)?),
        0x0c => {
            if std::str::from_utf8(&content).is_err() {
                return Err(BerErr::t("invalid UTF-8 string"));
            }
            p.value = Value::Str(content);
        }
        0x0d => {
            if let Ok(oid) = parse_relative_oid(&content) {
                p.value = Value::Str(oid_string(&oid).into_bytes());
            }
        }
        0x13 => {
            is_printable_string(&content).map_err(BerErr::t)?;
            p.value = Value::Str(content);
        }
        0x16 => {
            for (i, c) in gocompat::utf8::runes(&content) {
                if u32::from(c) >= 0x7f {
                    let mut e =
                        format!("invalid character for IA5String at pos {i}: ").into_bytes();
                    gocompat::utf8::append_rune(&mut e, c);
                    return Err(BerErr::t(String::from_utf8_lossy(&e).into_owned()));
                }
            }
            p.value = Value::Str(content);
        }
        0x18 => p.value = Value::Time(parse_generalized_time(&content).map_err(BerErr::t)?),
        _ => {}
    }
    Ok(Item::Leaf(p, read))
}

/// `ReadPacket` on the bytes so far: the packet and its length.
pub fn read_packet(buf: &[u8], end: &End) -> Result<(Packet, usize), BerErr> {
    PacketReader::new().read(buf, end)
}

/// `DecodePacketErr` (ber.go:290): the first packet of data.
pub fn decode_packet_err(data: &[u8]) -> Result<Packet, String> {
    read_packet(data, &End::Eof)
        .map(|(p, _)| p)
        .map_err(|e| e.text())
}

fn is_printable_string(val: &[u8]) -> Result<(), String> {
    for (i, c) in gocompat::utf8::runes(val) {
        let ok = c.is_ascii_alphanumeric()
            || matches!(
                c,
                '\'' | '(' | ')' | '+' | ',' | '-' | '.' | '=' | '/' | ':' | '?' | ' '
            );
        if !ok {
            return Err(format!("invalid character in position {i}"));
        }
    }
    Ok(())
}

// ---- object identifiers (ber.go:769)

fn oid_string(oi: &[i64]) -> String {
    let parts: Vec<String> = oi.iter().map(|v| v.to_string()).collect();
    parts.join(".")
}

fn parse_base128(bytes: &[u8], init: usize) -> Result<(i64, usize), String> {
    let mut offset = init;
    let mut ret: i64 = 0;
    let mut shifted = 0usize;
    while let Some(&b) = bytes.get(offset) {
        if shifted == 5 {
            return Err("base 128 integer too large".to_string());
        }
        ret = ret.wrapping_shl(7);
        if shifted == 0 && b == 0x80 {
            return Err("integer is not minimally encoded".to_string());
        }
        ret |= i64::from(b & 0x7f);
        offset = offset.saturating_add(1);
        if b & 0x80 == 0 {
            if ret > i64::from(i32::MAX) {
                return Err("base 128 integer too large".to_string());
            }
            return Ok((ret, offset));
        }
        shifted = shifted.saturating_add(1);
    }
    Err("truncated base 128 integer".to_string())
}

fn parse_oid(bytes: &[u8]) -> Result<Vec<i64>, String> {
    if bytes.is_empty() {
        return Err("zero length OBJECT IDENTIFIER".to_string());
    }
    let (v, mut offset) = parse_base128(bytes, 0)?;
    let mut s = if v < 80 {
        vec![v.wrapping_div(40), v.wrapping_rem(40)]
    } else {
        vec![2, v.wrapping_sub(80)]
    };
    while offset < bytes.len() {
        let (v, o) = parse_base128(bytes, offset)?;
        s.push(v);
        offset = o;
    }
    Ok(s)
}

fn parse_relative_oid(bytes: &[u8]) -> Result<Vec<i64>, String> {
    if bytes.is_empty() {
        return Err("zero length RELATIVE OBJECT IDENTIFIER".to_string());
    }
    let mut s = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let (v, o) = parse_base128(bytes, offset)?;
        s.push(v);
        offset = o;
    }
    Ok(s)
}

// ---- REAL (real.go)

/// `ParseReal` (real.go:39).
pub fn parse_real(v: &[u8]) -> Result<f64, String> {
    let Some(&first) = v.first() else {
        return Ok(0.0);
    };
    let val = if first & 0x80 == 0x80 {
        parse_binary_float(v)?
    } else if first & 0xc0 == 0x40 {
        parse_special_float(v)?
    } else {
        parse_decimal_float(v)?
    };
    if val == 0.0 && !val.is_sign_negative() {
        return Err("REAL value +0 must be encoded with zero-length value block".to_string());
    }
    Ok(val)
}

/// 2^k as Go's `math.Pow(2|8|16, y)` computes it (exactly; Inf / 0 out of
/// range).
fn pow2(k: i128) -> f64 {
    if k > 1023 {
        return f64::INFINITY;
    }
    if k < -1074 {
        return 0.0;
    }
    let k32 = i32::try_from(k).unwrap_or(0);
    if k32 >= -1022 {
        let bits = u64::try_from(k32.saturating_add(1023)).unwrap_or(0) << 52;
        return f64::from_bits(bits);
    }
    // Subnormal: 2^-1074 << (k + 1074).
    let shift = u32::try_from(k32.saturating_add(1074)).unwrap_or(0);
    f64::from_bits(1u64.checked_shl(shift).unwrap_or(0))
}

fn parse_binary_float(v: &[u8]) -> Result<f64, String> {
    let (&info, mut rest) = v.split_first().ok_or_else(|| "invalid data".to_string())?;
    let base_log2: i128 = match info & 0x30 {
        0x00 => 1,
        0x10 => 3,
        0x20 => 4,
        _ => return Err("bits 6 and 5 of information octet for REAL are equal to 11".to_string()),
    };
    let scale = u32::from((info & 0x0c) >> 2);
    let exp_len = match info & 0x03 {
        0x00 => 1usize,
        0x01 => 2,
        0x02 => 3,
        _ => {
            if rest.len() < 2 {
                return Err("invalid data".to_string());
            }
            let (&l, r) = rest
                .split_first()
                .ok_or_else(|| "invalid data".to_string())?;
            if l > 8 {
                return Err("too big value of exponent".to_string());
            }
            rest = r;
            usize::from(l)
        }
    };
    if exp_len > rest.len() {
        return Err("too big value of exponent".to_string());
    }
    let (eb, mb) = rest.split_at(exp_len);
    let exponent = parse_int64(eb)?;
    if mb.len() > 8 {
        return Err("too big value of mantissa".to_string());
    }
    let mant = parse_int64(mb)?;
    let mut mantissa = mant.checked_shl(scale).unwrap_or(0);
    if info & 0x40 == 0x40 {
        mantissa = mantissa.wrapping_neg();
    }
    // float64(mantissa) * math.Pow(base, float64(exponent)): Pow is exact
    // for these bases; a huge float64(exponent) still rounds to an
    // out-of-range power.
    let k = i128::from(exponent).saturating_mul(base_log2);
    #[allow(
        clippy::as_conversions,
        reason = "Go's float64(int64) (round to nearest): std has no From for it"
    )]
    let m = mantissa as f64;
    Ok(m * pow2(k))
}

fn parse_decimal_float(v: &[u8]) -> Result<f64, String> {
    let first = v.first().copied().unwrap_or(0);
    let body = v.get(1..).unwrap_or_default();
    let trimmed: &[u8] = {
        let skip = body.iter().take_while(|&&c| c == b' ').count();
        body.get(skip..).unwrap_or_default()
    };
    let val = match first & 0x3f {
        0x01 => {
            let i = gocompat::strconv::parse_int(trimmed, 10, 64).map_err(|e| e.to_string())?;
            #[allow(
                clippy::as_conversions,
                reason = "Go's float64(int64) (round to nearest): std has no From for it"
            )]
            let f = i as f64;
            f
        }
        0x02 | 0x03 => {
            let s: Vec<u8> = trimmed
                .iter()
                .map(|&c| if c == b',' { b'.' } else { c })
                .collect();
            parse_float(&s).map_err(|e| e.to_string())?
        }
        _ => return Err("incorrect NR form".to_string()),
    };
    if val == 0.0 && val.is_sign_negative() {
        return Err("REAL value -0 must be encoded as a special value".to_string());
    }
    Ok(val)
}

fn parse_special_float(v: &[u8]) -> Result<f64, String> {
    if v.len() != 1 {
        return Err(
            r#"encoding of "special value" must not contain exponent and mantissa"#.to_string(),
        );
    }
    match v.first() {
        Some(0x40) => Ok(f64::INFINITY),
        Some(0x41) => Ok(f64::NEG_INFINITY),
        Some(0x42) => Ok(f64::NAN),
        Some(0x43) => Ok(-0.0),
        _ => Err(r#"encoding of "special value" not from ASN.1 standard"#.to_string()),
    }
}

// ---- strconv.ParseFloat(s, 64) (internal/strconv/atof.go)

fn lower(c: u8) -> u8 {
    c | 0x20
}

/// `commonPrefixLenIgnoreCase`.
fn common_prefix_ignore_case(s: &[u8], prefix: &[u8]) -> usize {
    s.iter()
        .zip(prefix)
        .take_while(|(a, b)| lower(**a) == **b)
        .count()
}

/// `special` (atof.go:70): ±inf / infinity / nan, and the bytes used.
fn special(s: &[u8]) -> Option<(f64, usize)> {
    let &c = s.first()?;
    let (sign, nsign, rest) = match c {
        b'+' => (1.0, 1usize, s.get(1..).unwrap_or_default()),
        b'-' => (-1.0, 1, s.get(1..).unwrap_or_default()),
        b'i' | b'I' => (1.0, 0, s),
        b'n' | b'N' => {
            if common_prefix_ignore_case(s, b"nan") == 3 {
                return Some((f64::NAN, 3));
            }
            return None;
        }
        _ => return None,
    };
    let mut n = common_prefix_ignore_case(rest, b"infinity");
    if 3 < n && n < 8 {
        n = 3;
    }
    if n == 3 || n == 8 {
        return Some((sign * f64::INFINITY, nsign.saturating_add(n)));
    }
    None
}

/// `underscoreOK` (atoi.go).
fn underscore_ok(s: &[u8]) -> bool {
    let mut saw = b'^';
    let mut s = s;
    if let Some(&c) = s.first() {
        if c == b'-' || c == b'+' {
            s = s.get(1..).unwrap_or_default();
        }
    }
    let mut hex = false;
    let mut i = 0usize;
    if s.len() >= 2 && s.first() == Some(&b'0') {
        let l = lower(s.get(1).copied().unwrap_or(0));
        if l == b'b' || l == b'o' || l == b'x' {
            i = 2;
            saw = b'0';
            hex = l == b'x';
        }
    }
    while let Some(&c) = s.get(i) {
        i = i.saturating_add(1);
        if c.is_ascii_digit() || (hex && (b'a'..=b'f').contains(&lower(c))) {
            saw = b'0';
            continue;
        }
        if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
            continue;
        }
        if saw == b'_' {
            return false;
        }
        saw = b'!';
    }
    saw != b'_'
}

struct Scanned {
    mantissa: u64,
    exp: i64,
    neg: bool,
    trunc: bool,
    hex: bool,
    n: usize,
}

/// `readFloat` (atof.go:161).
fn read_float(s: &[u8]) -> Option<Scanned> {
    let mut i = 0usize;
    let mut underscores = false;
    let mut neg = false;
    match s.first() {
        None => return None,
        Some(b'+') => i = 1,
        Some(b'-') => {
            i = 1;
            neg = true;
        }
        _ => {}
    }
    let mut base: u64 = 10;
    let mut max_mant_digits = 19usize;
    let mut exp_char = b'e';
    let mut hex = false;
    if i.saturating_add(2) < s.len()
        && s.get(i) == Some(&b'0')
        && lower(s.get(i.saturating_add(1)).copied().unwrap_or(0)) == b'x'
    {
        base = 16;
        max_mant_digits = 16;
        i = i.saturating_add(2);
        exp_char = b'p';
        hex = true;
    }
    let mut sawdot = false;
    let mut sawdigits = false;
    let mut nd: i64 = 0;
    let mut nd_mant = 0usize;
    let mut dp: i64 = 0;
    let mut mantissa: u64 = 0;
    let mut trunc = false;
    while let Some(&c) = s.get(i) {
        if c == b'_' {
            underscores = true;
        } else if c == b'.' {
            if sawdot {
                break;
            }
            sawdot = true;
            dp = nd;
        } else if c.is_ascii_digit() {
            sawdigits = true;
            if c == b'0' && nd == 0 {
                dp = dp.saturating_sub(1);
            } else {
                nd = nd.saturating_add(1);
                if nd_mant < max_mant_digits {
                    mantissa = mantissa
                        .wrapping_mul(base)
                        .wrapping_add(u64::from(c.wrapping_sub(b'0')));
                    nd_mant = nd_mant.saturating_add(1);
                } else if c != b'0' {
                    trunc = true;
                }
            }
        } else if base == 16 && (b'a'..=b'f').contains(&lower(c)) {
            sawdigits = true;
            nd = nd.saturating_add(1);
            if nd_mant < max_mant_digits {
                mantissa = mantissa
                    .wrapping_mul(16)
                    .wrapping_add(u64::from(lower(c).wrapping_sub(b'a')).wrapping_add(10));
                nd_mant = nd_mant.saturating_add(1);
            } else {
                trunc = true;
            }
        } else {
            break;
        }
        i = i.saturating_add(1);
    }
    if !sawdigits {
        return None;
    }
    if !sawdot {
        dp = nd;
    }
    let mut nd_mant_i = i64::try_from(nd_mant).unwrap_or(0);
    if base == 16 {
        dp = dp.saturating_mul(4);
        nd_mant_i = nd_mant_i.saturating_mul(4);
    }
    if s.get(i).map(|&c| lower(c)) == Some(exp_char) {
        i = i.saturating_add(1);
        if i >= s.len() {
            return None;
        }
        let mut esign: i64 = 1;
        match s.get(i) {
            Some(b'+') => i = i.saturating_add(1),
            Some(b'-') => {
                i = i.saturating_add(1);
                esign = -1;
            }
            _ => {}
        }
        if !s.get(i).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        let mut e: i64 = 0;
        while let Some(&c) = s.get(i) {
            if c == b'_' {
                underscores = true;
            } else if c.is_ascii_digit() {
                if e < 10000 {
                    e = e
                        .saturating_mul(10)
                        .saturating_add(i64::from(c.wrapping_sub(b'0')));
                }
            } else {
                break;
            }
            i = i.saturating_add(1);
        }
        dp = dp.saturating_add(e.saturating_mul(esign));
    } else if base == 16 {
        return None;
    }
    let exp = if mantissa != 0 {
        dp.saturating_sub(nd_mant_i)
    } else {
        0
    };
    if underscores && !underscore_ok(s.get(..i).unwrap_or_default()) {
        return None;
    }
    Some(Scanned {
        mantissa,
        exp,
        neg,
        trunc,
        hex,
        n: i,
    })
}

/// `atofHex` (atof.go:479) for float64: the value and whether it overflowed.
fn atof_hex(mut mantissa: u64, mut exp: i64, neg: bool, trunc: bool) -> (f64, bool) {
    const MANTBITS: u32 = 52;
    const BIAS: i64 = -1023;
    let max_exp: i64 = (1i64 << 11).saturating_add(BIAS).saturating_sub(2);
    let min_exp: i64 = BIAS.saturating_add(1);
    exp = exp.saturating_add(i64::from(MANTBITS));
    while mantissa != 0 && mantissa >> (MANTBITS + 2) == 0 {
        mantissa <<= 1;
        exp = exp.saturating_sub(1);
    }
    if trunc {
        mantissa |= 1;
    }
    while mantissa >> (1 + MANTBITS + 2) != 0 {
        mantissa = (mantissa >> 1) | (mantissa & 1);
        exp = exp.saturating_add(1);
    }
    while mantissa > 1 && exp < min_exp.saturating_sub(2) {
        mantissa = (mantissa >> 1) | (mantissa & 1);
        exp = exp.saturating_add(1);
    }
    let mut round = mantissa & 3;
    mantissa >>= 2;
    round |= mantissa & 1;
    exp = exp.saturating_add(2);
    if round == 3 {
        mantissa = mantissa.saturating_add(1);
        if mantissa == 1 << (1 + MANTBITS) {
            mantissa >>= 1;
            exp = exp.saturating_add(1);
        }
    }
    if mantissa >> MANTBITS == 0 {
        exp = BIAS;
    }
    let mut ovf = false;
    if exp > max_exp {
        mantissa = 1 << MANTBITS;
        exp = max_exp.saturating_add(1);
        ovf = true;
    }
    let mut bits = mantissa & ((1u64 << MANTBITS) - 1);
    let e = u64::try_from(exp.saturating_sub(BIAS) & ((1 << 11) - 1)).unwrap_or(0);
    bits |= e << MANTBITS;
    if neg {
        bits |= 1 << 63;
    }
    (f64::from_bits(bits), ovf)
}

/// Go `strconv.ParseFloat(s, 64)`; the error is Go's `*NumError`.
pub fn parse_float(s: &[u8]) -> Result<f64, NumError> {
    let err = |kind| NumError {
        func: "ParseFloat",
        num: s.to_vec(),
        kind,
    };
    if let Some((v, n)) = special(s) {
        if n != s.len() {
            return Err(err(NumErrorKind::Syntax));
        }
        return Ok(v);
    }
    let Some(sc) = read_float(s) else {
        return Err(err(NumErrorKind::Syntax));
    };
    if sc.n != s.len() {
        return Err(err(NumErrorKind::Syntax));
    }
    if sc.hex {
        let (v, ovf) = atof_hex(sc.mantissa, sc.exp, sc.neg, sc.trunc);
        if ovf {
            return Err(err(NumErrorKind::Range));
        }
        return Ok(v);
    }
    // A decimal: Go rounds correctly, as Rust's parser does; the syntax was
    // checked above, so only the digits (underscores dropped) go to it.
    let clean: String = s
        .iter()
        .filter(|&&c| c != b'_')
        .map(|&c| char::from(c))
        .collect();
    let v: f64 = clean.parse().map_err(|_| err(NumErrorKind::Syntax))?;
    if v.is_infinite() {
        return Err(err(NumErrorKind::Range));
    }
    Ok(v)
}

/// Go `strconv.FormatFloat(f, 'g', -1, 64)` (fmt's `%v` of a float64).
pub fn format_float_g(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    let neg = f.is_sign_negative();
    let sign = if neg { "-" } else { "" };
    if f == 0.0 {
        return format!("{sign}0");
    }
    // The shortest digits and decimal exponent (Rust's `{:e}` is shortest
    // round-trip, as Go's).
    let e = format!("{:e}", f.abs());
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let exp: i64 = exp.parse().unwrap_or(0);
    let nd = i64::try_from(digits.len()).unwrap_or(0);
    if !(-4..6).contains(&exp) {
        let (first, rest) = digits.split_at(1.min(digits.len()));
        let mut out = format!("{sign}{first}");
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        let es = if exp < 0 { '-' } else { '+' };
        let ea = exp.unsigned_abs();
        out.push_str(&format!("e{es}{ea:02}"));
        return out;
    }
    let dp = exp.saturating_add(1);
    let mut out = String::from(sign);
    if dp <= 0 {
        out.push_str("0.");
        for _ in 0..dp.unsigned_abs() {
            out.push('0');
        }
        out.push_str(&digits);
        return out;
    }
    let dpu = usize::try_from(dp).unwrap_or(0);
    if dp >= nd {
        out.push_str(&digits);
        for _ in 0..dp.saturating_sub(nd) {
            out.push('0');
        }
        return out;
    }
    let (int, frac) = digits.split_at(dpu.min(digits.len()));
    out.push_str(int);
    out.push('.');
    out.push_str(frac);
    out
}

// ---- GeneralizedTime (generalizedTime.go, time.Parse)

const NS_PER_SEC: i128 = 1_000_000_000;

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y.saturating_sub(1) } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m.saturating_add(9)).rem_euclid(12);
    let doy = (153i64.saturating_mul(mp).saturating_add(2))
        .wrapping_div(5)
        .saturating_add(d)
        .saturating_sub(1);
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe.wrapping_div(4))
        .saturating_sub(yoe.wrapping_div(100))
        .saturating_add(doy);
    era.saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468)
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe
        .saturating_sub(doe.wrapping_div(1460))
        .saturating_add(doe.wrapping_div(36524))
        .saturating_sub(doe.wrapping_div(146_096)))
    .wrapping_div(365);
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe.wrapping_div(4))
            .saturating_sub(yoe.wrapping_div(100)),
    );
    let mp = (doy.saturating_mul(5).saturating_add(2)).wrapping_div(153);
    let d = doy
        .saturating_sub((mp.saturating_mul(153).saturating_add(2)).wrapping_div(5))
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    (if m <= 2 { y.saturating_add(1) } else { y }, m, d)
}

fn is_leap(y: i64) -> bool {
    y.rem_euclid(4) == 0 && (y.rem_euclid(100) != 0 || y.rem_euclid(400) == 0)
}

fn days_in(m: i64, y: i64) -> i64 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Go `appendInt(b, x, width)` (format.go).
fn append_int(out: &mut String, x: i64, width: usize) {
    if x < 0 {
        out.push('-');
    }
    let s = x.unsigned_abs().to_string();
    for _ in s.len()..width {
        out.push('0');
    }
    out.push_str(&s);
}

impl GoTime {
    /// Go `Time.String`: "2006-01-02 15:04:05.999999999 -0700 MST".
    pub fn string(&self) -> String {
        let local = self
            .unix_ns
            .saturating_add(i128::from(self.offset).saturating_mul(NS_PER_SEC));
        let secs = local.div_euclid(NS_PER_SEC);
        let nsec = i64::try_from(local.rem_euclid(NS_PER_SEC)).unwrap_or(0);
        let days = i64::try_from(secs.div_euclid(86_400)).unwrap_or(0);
        let sod = i64::try_from(secs.rem_euclid(86_400)).unwrap_or(0);
        let (y, m, d) = civil_from_days(days);
        let mut out = String::new();
        append_int(&mut out, y, 4);
        out.push('-');
        append_int(&mut out, m, 2);
        out.push('-');
        append_int(&mut out, d, 2);
        out.push(' ');
        append_int(&mut out, sod.wrapping_div(3600), 2);
        out.push(':');
        append_int(&mut out, sod.wrapping_rem(3600).wrapping_div(60), 2);
        out.push(':');
        append_int(&mut out, sod.wrapping_rem(60), 2);
        if nsec != 0 {
            let f = format!("{nsec:09}");
            out.push('.');
            out.push_str(f.trim_end_matches('0'));
        }
        out.push(' ');
        let mut zone = self.offset.wrapping_div(60);
        let mut num = String::new();
        if zone < 0 {
            num.push('-');
            zone = zone.wrapping_neg();
        } else {
            num.push('+');
        }
        append_int(&mut num, i64::from(zone.wrapping_div(60)), 2);
        append_int(&mut num, i64::from(zone.wrapping_rem(60)), 2);
        out.push_str(&num);
        out.push(' ');
        if self.offset == 0 {
            out.push_str("UTC");
        } else {
            out.push_str(&num);
        }
        out
    }

    fn add(self, d: i64) -> GoTime {
        GoTime {
            unix_ns: self.unix_ns.saturating_add(i128::from(d)),
            offset: self.offset,
        }
    }
}

/// A layout element of the GeneralizedTime layouts.
#[derive(Clone, Copy, PartialEq)]
enum Elem {
    Year,
    Month,
    Day,
    Hour,
    Minute,
    Second,
    /// "Z0700"
    Tz,
    /// The literal "Z".
    LitZ,
}

impl Elem {
    fn text(self) -> &'static str {
        match self {
            Elem::Year => "2006",
            Elem::Month => "01",
            Elem::Day => "02",
            Elem::Hour => "15",
            Elem::Minute => "04",
            Elem::Second => "05",
            Elem::Tz => "Z0700",
            Elem::LitZ => "Z",
        }
    }
}

fn is_digit(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(u8::is_ascii_digit)
}

/// `getnum` (format.go:926).
fn getnum(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    let d0 = i64::from(s.first().copied()?.wrapping_sub(b'0'));
    if !is_digit(s, 0) {
        return None;
    }
    if !is_digit(s, 1) {
        if fixed {
            return None;
        }
        return Some((d0, s.get(1..).unwrap_or_default()));
    }
    let d1 = i64::from(s.get(1).copied().unwrap_or(b'0').wrapping_sub(b'0'));
    Some((
        d0.saturating_mul(10).saturating_add(d1),
        s.get(2..).unwrap_or_default(),
    ))
}

/// Go `time.Parse(layout, value)` for the layouts ParseGeneralizedTime
/// builds (UTC default; this host's Local zone is UTC).
fn time_parse(elems: &[Elem], value: &[u8]) -> Result<GoTime, String> {
    let layout: String = elems.iter().map(|e| e.text()).collect();
    let q = gocompat::gotime::quote;
    let cannot = |elem: &str, val: &[u8]| {
        format!(
            "parsing time {} as {}: cannot parse {} as {}",
            q(value),
            q(layout.as_bytes()),
            q(val),
            q(elem.as_bytes())
        )
    };
    let range = |what: &str| format!("parsing time {}: {what} out of range", q(value));
    let (mut year, mut month, mut day) = (0i64, 1i64, 1i64);
    let (mut hour, mut min, mut sec, mut nsec) = (0i64, 0i64, 0i64, 0i64);
    let mut zone: Option<i32> = None;
    let mut v = value;
    for &e in elems {
        let hold = v;
        let bad = || cannot(e.text(), hold);
        match e {
            Elem::LitZ => {
                if v.first() != Some(&b'Z') {
                    return Err(cannot("Z", v));
                }
                v = v.get(1..).unwrap_or_default();
            }
            Elem::Year => {
                if v.len() < 4 || !is_digit(v, 0) {
                    return Err(bad());
                }
                let p = v.get(..4).unwrap_or_default();
                v = v.get(4..).unwrap_or_default();
                // atoi: an optional sign, then only digits.
                if !p.iter().all(u8::is_ascii_digit) {
                    return Err(bad());
                }
                year = p.iter().fold(0i64, |a, &c| {
                    a.saturating_mul(10)
                        .saturating_add(i64::from(c.wrapping_sub(b'0')))
                });
            }
            Elem::Month | Elem::Day | Elem::Hour | Elem::Minute | Elem::Second => {
                let fixed = e != Elem::Hour;
                let Some((n, rest)) = getnum(v, fixed) else {
                    return Err(bad());
                };
                v = rest;
                match e {
                    Elem::Month => {
                        month = n;
                        if n <= 0 || 12 < n {
                            return Err(range("month"));
                        }
                    }
                    Elem::Day => day = n,
                    Elem::Hour => {
                        hour = n;
                        if 24 <= n {
                            return Err(range("hour"));
                        }
                    }
                    Elem::Minute => {
                        min = n;
                        if 60 <= n {
                            return Err(range("minute"));
                        }
                    }
                    _ => {
                        sec = n;
                        if 60 <= n {
                            return Err(range("second"));
                        }
                        // A fractional second the layout doesn't have.
                        if v.len() >= 2 && matches!(v.first(), Some(b'.' | b',')) && is_digit(v, 1)
                        {
                            // The layout goes on with Z / Z0700, never a
                            // fraction element: the digits are read here.
                            let mut n = 2usize;
                            while is_digit(v, n) {
                                n = n.saturating_add(1);
                            }
                            let nb = n.min(10);
                            let digits = v.get(1..nb).unwrap_or_default();
                            let mut ns = digits.iter().fold(0i64, |a, &c| {
                                a.saturating_mul(10)
                                    .saturating_add(i64::from(c.wrapping_sub(b'0')))
                            });
                            for _ in nb..10 {
                                ns = ns.saturating_mul(10);
                            }
                            nsec = ns;
                            v = v.get(n..).unwrap_or_default();
                        }
                    }
                }
            }
            Elem::Tz => {
                if v.first() == Some(&b'Z') {
                    v = v.get(1..).unwrap_or_default();
                    zone = Some(0);
                    continue;
                }
                if v.len() < 5 {
                    return Err(bad());
                }
                let sign = v.first().copied().unwrap_or(0);
                let hh = v.get(1..3).unwrap_or_default();
                let mm = v.get(3..5).unwrap_or_default();
                v = v.get(5..).unwrap_or_default();
                // Go range-checks before it looks at a getnum error.
                let h = getnum(hh, true);
                let m = h.and_then(|_| getnum(mm, true));
                let hr = h.map_or(0, |x| x.0);
                let mn = m.map_or(0, |x| x.0);
                let mut what = "";
                if hr > 24 {
                    what = "time zone offset hour";
                }
                if mn > 60 {
                    what = "time zone offset minute";
                }
                if !what.is_empty() {
                    return Err(range(what));
                }
                if h.is_none() || m.is_none() {
                    return Err(bad());
                }
                let off = hr.saturating_mul(60).saturating_add(mn).saturating_mul(60);
                let off = match sign {
                    b'+' => off,
                    b'-' => off.saturating_neg(),
                    _ => return Err(bad()),
                };
                zone = Some(i32::try_from(off).unwrap_or(0));
            }
        }
    }
    if !v.is_empty() {
        return Err(format!("parsing time {}: extra text: {}", q(value), q(v)));
    }
    if day < 1 || day > days_in(month, year) {
        return Err(format!("parsing time {}: day out of range", q(value)));
    }
    let days = days_from_civil(year, month, day);
    let secs = i128::from(days)
        .saturating_mul(86_400)
        .saturating_add(i128::from(
            hour.saturating_mul(3600)
                .saturating_add(min.saturating_mul(60))
                .saturating_add(sec),
        ));
    let off = zone.unwrap_or(0);
    let unix_ns = secs
        .saturating_sub(i128::from(off))
        .saturating_mul(NS_PER_SEC)
        .saturating_add(i128::from(nsec));
    Ok(GoTime {
        unix_ns,
        offset: off,
    })
}

/// Go's float64 → int64 conversion on amd64 (CVTTSD2SQ): out of range or
/// NaN is MinInt64.
fn f64_to_i64_amd64(f: f64) -> i64 {
    const LIM: f64 = 9_223_372_036_854_775_808.0;
    if f.is_nan() || f >= LIM || f < -LIM {
        return i64::MIN;
    }
    #[allow(
        clippy::as_conversions,
        reason = "f is finite and inside i64's range (checked above): `as` truncates toward zero like CVTTSD2SQ"
    )]
    let i = f as i64;
    i
}

/// `ParseGeneralizedTime` (generalizedTime.go:20).
pub fn parse_generalized_time(v: &[u8]) -> Result<GoTime, String> {
    const INVALID: &str = "invalid time format";
    let mut s = v.to_vec();
    let Some(mut tz) = s.iter().position(|c| matches!(c, b'Z' | b'+' | b'-')) else {
        return Err(INVALID.to_string());
    };
    let mut fract: i64 = 0;
    let dot = s.iter().position(|c| matches!(c, b'.' | b','));
    let mut elems: Vec<Elem> = match dot {
        None => match tz {
            10 => vec![Elem::Year, Elem::Month, Elem::Day, Elem::Hour],
            12 => vec![Elem::Year, Elem::Month, Elem::Day, Elem::Hour, Elem::Minute],
            14 => vec![
                Elem::Year,
                Elem::Month,
                Elem::Day,
                Elem::Hour,
                Elem::Minute,
                Elem::Second,
            ],
            _ => return Err(INVALID.to_string()),
        },
        Some(d @ (10 | 12)) => {
            if tz < d {
                return Err(INVALID.to_string());
            }
            if let Some(c) = s.get_mut(d) {
                *c = b'.';
            }
            let part = s.get(d..tz).unwrap_or_default().to_vec();
            let f = parse_float(&part).map_err(|e| format!("failed to parse float: {e}"))?;
            let mut ns = s.get(..d).unwrap_or_default().to_vec();
            ns.extend_from_slice(s.get(tz..).unwrap_or_default());
            s = ns;
            tz = d;
            if d == 10 {
                fract = f64_to_i64_amd64(f * 3_600_000_000_000.0);
                vec![Elem::Year, Elem::Month, Elem::Day, Elem::Hour]
            } else {
                fract = f64_to_i64_amd64(f * 60_000_000_000.0);
                vec![Elem::Year, Elem::Month, Elem::Day, Elem::Hour, Elem::Minute]
            }
        }
        Some(14) => {
            if tz < 14 {
                return Err(INVALID.to_string());
            }
            if let Some(c) = s.get_mut(14) {
                *c = b'.';
            }
            vec![
                Elem::Year,
                Elem::Month,
                Elem::Day,
                Elem::Hour,
                Elem::Minute,
                Elem::Second,
            ]
        }
        Some(_) => return Err(INVALID.to_string()),
    };
    let l = s.len();
    match l.saturating_sub(tz) {
        1 => {
            if s.last() != Some(&b'Z') {
                return Err(INVALID.to_string());
            }
            elems.push(Elem::LitZ);
        }
        3 => {
            elems.push(Elem::Tz);
            s.extend_from_slice(b"00");
        }
        5 => elems.push(Elem::Tz),
        _ => return Err(INVALID.to_string()),
    }
    let t = time_parse(&elems, &s).map_err(|e| format!("{INVALID}: {e}"))?;
    Ok(t.add(fract))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 2 MiB SEQUENCE of small strings, nested two deep (an LDAP entry's
    /// attribute values), as bytes.
    fn big_packet() -> Vec<u8> {
        let mut set = Packet::new(CLASS_UNIVERSAL, true, 0x11);
        for i in 0..220_000u32 {
            set.append_child(Packet::string(
                CLASS_UNIVERSAL,
                0x04,
                format!("{i:08}").as_bytes(),
            ));
        }
        let mut seq = Packet::new(CLASS_UNIVERSAL, true, 0x10);
        seq.append_child(set);
        seq.bytes()
    }

    /// I1 (Task 9b): a packet streamed in 4 KiB pieces is parsed once,
    /// not once per piece from its start (1 MiB took 9.2 s that way): the
    /// same packet and length as one parse, every piece but the last
    /// answering More, fast.
    #[test]
    fn streamed_packet_is_linear() -> Result<(), String> {
        let b = big_packet();
        assert!(b.len() > 2 << 20, "{} bytes", b.len());
        let whole = read_packet(&b, &End::Eof).map_err(|e| e.text())?;
        let t = std::time::Instant::now();
        let mut r = PacketReader::new();
        let mut got = None;
        let mut mores = 0usize;
        for n in (4096..b.len()).step_by(4096).chain([b.len()]) {
            match r.read(b.get(..n).unwrap_or_default(), &End::Open) {
                Ok(x) => {
                    got = Some(x);
                    break;
                }
                Err(BerErr::More(_)) => mores = mores.saturating_add(1),
                Err(e) => return Err(e.text()),
            }
        }
        let el = t.elapsed();
        let (p, n) = got.ok_or("no packet")?;
        assert_eq!(n, whole.1);
        assert_eq!(p.bytes(), whole.0.bytes());
        assert_eq!(mores, b.len().div_ceil(4096).saturating_sub(1));
        assert!(
            el < std::time::Duration::from_secs(3),
            "streamed parse took {el:?}"
        );
        Ok(())
    }

    /// The error at the stream's end after resumed reads is a fresh
    /// parse's: cut inside the 2 MiB packet, then EOF.
    #[test]
    fn resumed_parse_ends_as_a_fresh_one() {
        let b = big_packet();
        for cut in [5usize, 4096, 1 << 20, b.len().saturating_sub(1)] {
            let part = b.get(..cut).unwrap_or_default();
            let fresh = read_packet(part, &End::Eof)
                .map(|_| ())
                .map_err(|e| e.text());
            let mut r = PacketReader::new();
            let mut n = 4096.min(cut);
            loop {
                match r.read(part.get(..n).unwrap_or_default(), &End::Open) {
                    Err(BerErr::More(_)) if n < cut => n = n.saturating_add(4096).min(cut),
                    _ => break,
                }
            }
            let resumed = r.read(part, &End::Eof).map(|_| ()).map_err(|e| e.text());
            assert_eq!(resumed, fresh, "cut {cut}");
        }
    }

    #[test]
    fn encodes_like_go() {
        assert_eq!(encode_integer(0), vec![0]);
        assert_eq!(encode_integer(127), vec![0x7f]);
        assert_eq!(encode_integer(128), vec![0, 0x80]);
        assert_eq!(encode_integer(-1), vec![0xff]);
        assert_eq!(encode_integer(-129), vec![0xff, 0x7f]);
        assert_eq!(encode_length(200), vec![0x81, 200]);
        assert_eq!(encode_identifier(64, true, 260), vec![0x7f, 0x82, 0x04]);
    }

    #[test]
    fn floats_print_as_go() {
        assert_eq!(format_float_g(1.5), "1.5");
        assert_eq!(format_float_g(1e6), "1e+06");
        assert_eq!(format_float_g(123456.0), "123456");
        assert_eq!(format_float_g(0.0001), "0.0001");
        assert_eq!(format_float_g(0.00001), "1e-05");
        assert_eq!(format_float_g(1.5e300), "1.5e+300");
    }
}
