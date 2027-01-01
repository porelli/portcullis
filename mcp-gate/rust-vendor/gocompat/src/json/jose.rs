//! The jose16 mode: go-jose v4.1.9's `json` package, Go 1.6's
//! `encoding/json` forked (decode.go, scanner.go) with exact
//! (case-sensitive) field names and duplicate keys refused
//! (`json: duplicate key '<k>' in object`), as go-jose decodes JWKs, JWS
//! headers and claims.
//!
//! [`unmarshal`] is its `Unmarshal`: the Go 1.6 scanner over the whole
//! input first (`checkValid`: its error texts, nesting limit 10000 "exceeded
//! max depth"), then the typed decode. Go 1.6 keeps the first type error
//! and decodes on (`saveError`), but some mismatches stop it (`d.error`):
//! a number into a string, bool, struct, slice or map, and a duplicate
//! key; a stopping error wins over a saved one. A type error never names
//! a field ("json: cannot unmarshal <what> into Go value of type <T>").
//! Numbers into `any` are float64 (no `UseNumber`). Error offsets are
//! go-jose's: a syntax error's is the bytes the scanner read, a type
//! error's `d.off` (a literal's end, or just past `{` / `[`).

use super::decode::{DecodeError, GoDecode};
use super::seg::{go_unquote, parse_value};
use super::value::{GoMap, Number, Slice, Value};
use super::wire::add;
use std::collections::{BTreeMap, BTreeSet};

/// Go 1.6 `maxNestingDepth` (scanner.go).
const MAX_NESTING_DEPTH: usize = 10000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    BeginValueOrEmpty,
    BeginValue,
    BeginStringOrEmpty,
    BeginString,
    EndValue,
    EndTop,
    InString,
    InStringEsc,
    EscU(u8),
    Neg,
    One,
    Zero,
    Dot,
    Dot0,
    E,
    ESign,
    E0,
    Lit(&'static [u8], usize, &'static str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ps {
    ObjectKey,
    ObjectValue,
    ArrayValue,
}

/// Go 1.6's `quoteChar`.
fn quote_char(c: u8) -> String {
    match c {
        b'\'' => "'\\''".to_string(),
        b'"' => "'\"'".to_string(),
        c => {
            let q = crate::strconv::quote(&char::from(c).to_string());
            let inner = q
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or_default();
            format!("'{inner}'")
        }
    }
}

struct Scanner {
    step: St,
    stack: Vec<Ps>,
    end_top: bool,
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

fn err(c: u8, context: &str) -> String {
    format!("invalid character {} {context}", quote_char(c))
}

impl Scanner {
    fn push(&mut self, c: u8, ps: Ps) -> Result<(), String> {
        self.stack.push(ps);
        if self.stack.len() <= MAX_NESTING_DEPTH {
            Ok(())
        } else {
            Err(err(c, "exceeded max depth"))
        }
    }

    fn pop(&mut self) {
        self.stack.pop();
        if self.stack.is_empty() {
            self.step = St::EndTop;
            self.end_top = true;
        } else {
            self.step = St::EndValue;
        }
    }

    fn begin_value(&mut self, c: u8) -> Result<(), String> {
        if is_space(c) {
            return Ok(());
        }
        match c {
            b'{' => {
                self.step = St::BeginStringOrEmpty;
                self.push(c, Ps::ObjectKey)
            }
            b'[' => {
                self.step = St::BeginValueOrEmpty;
                self.push(c, Ps::ArrayValue)
            }
            b'"' => {
                self.step = St::InString;
                Ok(())
            }
            b'-' => {
                self.step = St::Neg;
                Ok(())
            }
            b'0' => {
                self.step = St::Zero;
                Ok(())
            }
            b't' => {
                self.step = St::Lit(b"rue", 0, "true");
                Ok(())
            }
            b'f' => {
                self.step = St::Lit(b"alse", 0, "false");
                Ok(())
            }
            b'n' => {
                self.step = St::Lit(b"ull", 0, "null");
                Ok(())
            }
            b'1'..=b'9' => {
                self.step = St::One;
                Ok(())
            }
            _ => Err(err(c, "looking for beginning of value")),
        }
    }

    fn end_value(&mut self, c: u8) -> Result<(), String> {
        let Some(&ps) = self.stack.last() else {
            self.step = St::EndTop;
            self.end_top = true;
            return self.end_top_step(c);
        };
        if is_space(c) {
            self.step = St::EndValue;
            return Ok(());
        }
        match ps {
            Ps::ObjectKey => {
                if c == b':' {
                    self.set_top(Ps::ObjectValue);
                    self.step = St::BeginValue;
                    return Ok(());
                }
                Err(err(c, "after object key"))
            }
            Ps::ObjectValue => {
                if c == b',' {
                    self.set_top(Ps::ObjectKey);
                    self.step = St::BeginString;
                    return Ok(());
                }
                if c == b'}' {
                    self.pop();
                    return Ok(());
                }
                Err(err(c, "after object key:value pair"))
            }
            Ps::ArrayValue => {
                if c == b',' {
                    self.step = St::BeginValue;
                    return Ok(());
                }
                if c == b']' {
                    self.pop();
                    return Ok(());
                }
                Err(err(c, "after array element"))
            }
        }
    }

    fn set_top(&mut self, ps: Ps) {
        if let Some(t) = self.stack.last_mut() {
            *t = ps;
        }
    }

    fn end_top_step(&mut self, c: u8) -> Result<(), String> {
        if is_space(c) {
            Ok(())
        } else {
            Err(err(c, "after top-level value"))
        }
    }

    fn step(&mut self, c: u8) -> Result<(), String> {
        let hex = c.is_ascii_hexdigit();
        match self.step {
            St::BeginValueOrEmpty => {
                if is_space(c) {
                    return Ok(());
                }
                if c == b']' {
                    return self.end_value(c);
                }
                self.begin_value(c)
            }
            St::BeginValue => self.begin_value(c),
            St::BeginStringOrEmpty => {
                if is_space(c) {
                    return Ok(());
                }
                if c == b'}' {
                    self.set_top(Ps::ObjectValue);
                    return self.end_value(c);
                }
                self.begin_string(c)
            }
            St::BeginString => self.begin_string(c),
            St::EndValue => self.end_value(c),
            St::EndTop => self.end_top_step(c),
            St::InString => {
                if c == b'"' {
                    self.step = St::EndValue;
                } else if c == b'\\' {
                    self.step = St::InStringEsc;
                } else if c < 0x20 {
                    return Err(err(c, "in string literal"));
                }
                Ok(())
            }
            St::InStringEsc => match c {
                b'b' | b'f' | b'n' | b'r' | b't' | b'\\' | b'/' | b'"' => {
                    self.step = St::InString;
                    Ok(())
                }
                b'u' => {
                    self.step = St::EscU(0);
                    Ok(())
                }
                _ => Err(err(c, "in string escape code")),
            },
            St::EscU(n) => {
                if !hex {
                    return Err(err(c, "in \\u hexadecimal character escape"));
                }
                self.step = if n >= 3 {
                    St::InString
                } else {
                    St::EscU(n.saturating_add(1))
                };
                Ok(())
            }
            St::Neg => match c {
                b'0' => {
                    self.step = St::Zero;
                    Ok(())
                }
                b'1'..=b'9' => {
                    self.step = St::One;
                    Ok(())
                }
                _ => Err(err(c, "in numeric literal")),
            },
            St::One => {
                if c.is_ascii_digit() {
                    return Ok(());
                }
                self.zero(c)
            }
            St::Zero => self.zero(c),
            St::Dot => {
                if c.is_ascii_digit() {
                    self.step = St::Dot0;
                    return Ok(());
                }
                Err(err(c, "after decimal point in numeric literal"))
            }
            St::Dot0 => {
                if c.is_ascii_digit() {
                    return Ok(());
                }
                if c == b'e' || c == b'E' {
                    self.step = St::E;
                    return Ok(());
                }
                self.end_value(c)
            }
            St::E => {
                if c == b'+' || c == b'-' {
                    self.step = St::ESign;
                    return Ok(());
                }
                self.e_sign(c)
            }
            St::ESign => self.e_sign(c),
            St::E0 => {
                if c.is_ascii_digit() {
                    return Ok(());
                }
                self.end_value(c)
            }
            St::Lit(rest, i, name) => {
                let want = rest.get(i).copied().unwrap_or(0);
                if c != want {
                    let ctx = format!("in literal {name} (expecting '{}')", char::from(want));
                    return Err(err(c, &ctx));
                }
                let next = add(i, 1);
                self.step = if next >= rest.len() {
                    St::EndValue
                } else {
                    St::Lit(rest, next, name)
                };
                Ok(())
            }
        }
    }

    fn begin_string(&mut self, c: u8) -> Result<(), String> {
        if is_space(c) {
            return Ok(());
        }
        if c == b'"' {
            self.step = St::InString;
            return Ok(());
        }
        Err(err(c, "looking for beginning of object key string"))
    }

    fn zero(&mut self, c: u8) -> Result<(), String> {
        if c == b'.' {
            self.step = St::Dot;
            return Ok(());
        }
        if c == b'e' || c == b'E' {
            self.step = St::E;
            return Ok(());
        }
        self.end_value(c)
    }

    fn e_sign(&mut self, c: u8) -> Result<(), String> {
        if c.is_ascii_digit() {
            self.step = St::E0;
            return Ok(());
        }
        Err(err(c, "in exponent of numeric literal"))
    }
}

/// Go 1.6's `checkValid` (scanner.go): the whole input is one JSON value
/// and whitespace.
pub(crate) fn check_valid(data: &[u8]) -> Result<(), DecodeError> {
    let mut s = Scanner {
        step: St::BeginValue,
        stack: Vec::new(),
        end_top: false,
    };
    let mut n: u64 = 0;
    for &c in data {
        n = n.saturating_add(1);
        if let Err(msg) = s.step(c) {
            return Err(DecodeError::Syntax {
                msg: super::seg::go_lossy(msg.as_bytes()),
                offset: n,
            });
        }
    }
    if s.end_top {
        return Ok(());
    }
    if let Err(msg) = s.step(b' ') {
        return Err(DecodeError::Syntax { msg, offset: n });
    }
    if s.end_top {
        return Ok(());
    }
    Err(DecodeError::Syntax {
        msg: "unexpected end of JSON input".to_string(),
        offset: n,
    })
}

/// go-jose's `json.Unmarshal(data, v)`.
pub(crate) fn unmarshal<T: GoDecode>(data: &[u8], v: &mut T) -> Result<(), DecodeError> {
    check_valid(data)?;
    let mut d = JoseDecoder {
        b: data,
        pos: 0,
        saved: None,
    };
    v.decode_jose16(&mut d)?;
    match d.saved {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// The typed decode of go-jose's `decodeState` over a valid input: a
/// cursor and the saved (first) error. A `decode_*` returns `Err` for an
/// error that stops the decode.
pub struct JoseDecoder<'b> {
    b: &'b [u8],
    pos: usize,
    saved: Option<DecodeError>,
}

/// An `UnmarshalTypeError` (no field in Go 1.6) at `d.off`: a literal's
/// end, or just past an object's / array's opening delimiter.
fn type_err(what: &str, go_type: &str, off: usize) -> DecodeError {
    DecodeError::Type {
        value: what.to_string(),
        go_type: go_type.to_string(),
        offset: u64::try_from(off).unwrap_or(u64::MAX),
        struct_name: String::new(),
        field: String::new(),
    }
}

fn dup(key: &str) -> DecodeError {
    DecodeError::Other(format!("json: duplicate key '{key}' in object"))
}

impl<'b> JoseDecoder<'b> {
    fn skip_ws(&mut self) {
        while self.b.get(self.pos).copied().is_some_and(is_space) {
            self.pos = add(self.pos, 1);
        }
    }

    /// The next value's first byte (whitespace and one `,` / `:` skipped).
    fn peek(&mut self) -> u8 {
        self.skip_ws();
        if matches!(self.b.get(self.pos), Some(b',' | b':')) {
            self.pos = add(self.pos, 1);
            self.skip_ws();
        }
        self.b.get(self.pos).copied().unwrap_or(0)
    }

    fn save(&mut self, e: DecodeError) {
        if self.saved.is_none() {
            self.saved = Some(e);
        }
    }

    /// The next value's bytes (consumed).
    fn item(&mut self) -> &'b [u8] {
        self.peek();
        let start = self.pos;
        let end = parse_value(self.b, start).unwrap_or(self.b.len());
        self.pos = end;
        self.b.get(start..end).unwrap_or_default()
    }

    /// A value of the wrong kind for `go_type`: a number stops the
    /// decode, anything else is saved and skipped (`null` is no error).
    fn mismatch(&mut self, go_type: &str) -> Result<(), DecodeError> {
        let (what, literal) = match self.peek() {
            b'n' => {
                self.item();
                return Ok(());
            }
            b'"' => ("string", true),
            b't' | b'f' => ("bool", true),
            b'{' => ("object", false),
            b'[' => ("array", false),
            _ => {
                self.item();
                return Err(type_err("number", go_type, self.pos));
            }
        };
        let open = add(self.pos, 1);
        self.item();
        let off = if literal { self.pos } else { open };
        self.save(type_err(what, go_type, off));
        Ok(())
    }

    /// The members of the object here: each key (refused when repeated),
    /// then `member` decodes its value.
    fn members(
        &mut self,
        mut member: impl FnMut(&mut Self, String) -> Result<(), DecodeError>,
    ) -> Result<(), DecodeError> {
        self.peek();
        self.pos = add(self.pos, 1);
        let mut keys: BTreeSet<String> = BTreeSet::new();
        loop {
            if self.peek() == b'}' {
                self.pos = add(self.pos, 1);
                return Ok(());
            }
            let key = go_unquote(self.item());
            if !keys.insert(key.clone()) {
                return Err(dup(&key));
            }
            member(self, key)?;
        }
    }

    /// `object()` into a struct of `go_type` with these JSON tags: names
    /// match exactly, unknown ones are skipped.
    pub fn decode_struct(
        &mut self,
        go_type: &str,
        tags: &[&'static str],
        mut field: impl FnMut(&mut Self, &'static str) -> Result<(), DecodeError>,
    ) -> Result<(), DecodeError> {
        if self.peek() != b'{' {
            return self.mismatch(go_type);
        }
        self.members(|d, key| {
            let tag = tags
                .iter()
                .copied()
                .find(|t| t.split(',').next().unwrap_or_default() == key);
            match tag {
                Some(tag) => field(d, tag),
                None => {
                    d.item();
                    Ok(())
                }
            }
        })
    }

    /// An empty interface's value, iterative: numbers float64 (one out
    /// of range saved, the value nil), duplicate keys refused.
    fn any(&mut self) -> Result<Value, DecodeError> {
        enum F {
            Obj(BTreeMap<String, Value>, String, BTreeSet<String>),
            Arr(Vec<Value>),
        }
        let mut stack: Vec<F> = Vec::new();
        loop {
            let c = self.peek();
            let mut v = match c {
                b'{' => {
                    self.pos = add(self.pos, 1);
                    stack.push(F::Obj(BTreeMap::new(), String::new(), BTreeSet::new()));
                    None
                }
                b'[' => {
                    self.pos = add(self.pos, 1);
                    stack.push(F::Arr(Vec::new()));
                    None
                }
                b'n' => {
                    self.item();
                    Some(Value::Null)
                }
                b't' => {
                    self.item();
                    Some(Value::Bool(true))
                }
                b'f' => {
                    self.item();
                    Some(Value::Bool(false))
                }
                b'"' => Some(Value::String(go_unquote(self.item()))),
                _ => {
                    let text = self.item();
                    Some(self.number(text))
                }
            };
            loop {
                if let Some(val) = v.take() {
                    match stack.last_mut() {
                        None => return Ok(val),
                        Some(F::Arr(a)) => a.push(val),
                        Some(F::Obj(m, k, _)) => {
                            m.insert(std::mem::take(k), val);
                        }
                    }
                }
                let c = self.peek();
                match stack.last_mut() {
                    None => return Ok(Value::Null),
                    Some(F::Obj(m, k, keys)) => {
                        if c == b'}' {
                            self.pos = add(self.pos, 1);
                            let m = std::mem::take(m);
                            stack.pop();
                            v = Some(Value::Object(m));
                            continue;
                        }
                        let key = go_unquote(self.item());
                        if !keys.insert(key.clone()) {
                            return Err(dup(&key));
                        }
                        *k = key;
                        break;
                    }
                    Some(F::Arr(a)) => {
                        if c == b']' {
                            self.pos = add(self.pos, 1);
                            let a = std::mem::take(a);
                            stack.pop();
                            v = Some(Value::Array(a));
                            continue;
                        }
                        break;
                    }
                }
            }
        }
    }

    /// `convertNumber` (float64): the literal, or nil with the error
    /// saved.
    fn number(&mut self, text: &[u8]) -> Value {
        let s = String::from_utf8_lossy(text).into_owned();
        if s.parse::<f64>().ok().is_some_and(f64::is_finite) {
            return Value::Number(Number::from_valid(s));
        }
        let off = self.pos;
        self.save(type_err(&format!("number {s}"), "float64", off));
        Value::Null
    }
}

pub(crate) fn decode_string(s: &mut String, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
    if d.peek() == b'"' {
        *s = go_unquote(d.item());
        return Ok(());
    }
    d.mismatch("string")
}

/// A signed integer of `bits` bits: `None` keeps the value.
pub(crate) fn decode_signed(
    d: &mut JoseDecoder<'_>,
    go_type: &str,
    bits: u32,
) -> Result<Option<i64>, DecodeError> {
    let c = d.peek();
    if c != b'-' && !c.is_ascii_digit() {
        d.mismatch(go_type)?;
        return Ok(None);
    }
    let text = d.item();
    let n = crate::strconv::parse_int(text, 10, 64)
        .ok()
        .filter(|&n| bits >= 64 || i32::try_from(n).is_ok());
    if n.is_none() {
        let off = d.pos;
        d.save(type_err(
            &format!("number {}", String::from_utf8_lossy(text)),
            go_type,
            off,
        ));
    }
    Ok(n)
}

pub(crate) fn decode_bool(b: &mut bool, d: &mut JoseDecoder<'_>) -> Result<(), DecodeError> {
    match d.peek() {
        b't' => {
            d.item();
            *b = true;
            Ok(())
        }
        b'f' => {
            d.item();
            *b = false;
            Ok(())
        }
        _ => d.mismatch("bool"),
    }
}

/// `json.RawMessage`'s `UnmarshalJSON`: the value's bytes.
pub(crate) fn decode_raw(d: &mut JoseDecoder<'_>) -> Vec<u8> {
    d.item().to_vec()
}

pub(crate) fn decode_any(d: &mut JoseDecoder<'_>) -> Result<Value, DecodeError> {
    d.any()
}

/// `indirect` for `*T`: `null` = nil, anything else into the pointee
/// (allocated first, even when the value then doesn't fit).
pub(crate) fn decode_option<T: GoDecode + Default>(
    o: &mut Option<T>,
    d: &mut JoseDecoder<'_>,
) -> Result<(), DecodeError> {
    if d.peek() == b'n' {
        d.item();
        *o = None;
        return Ok(());
    }
    o.get_or_insert_with(T::default).decode_jose16(d)
}

/// `array()` into `[]T`: `null` = nil, the elements decoded into the
/// existing ones and new zero ones, none = a non-nil empty slice.
pub(crate) fn decode_slice<T: GoDecode + Default>(
    s: &mut Slice<T>,
    d: &mut JoseDecoder<'_>,
) -> Result<(), DecodeError> {
    let typ = format!("[]{}", T::go_type());
    match d.peek() {
        b'n' => {
            d.item();
            *s = Slice::nil();
            Ok(())
        }
        b'[' => {
            d.pos = add(d.pos, 1);
            let mut i = 0usize;
            loop {
                if d.peek() == b']' {
                    d.pos = add(d.pos, 1);
                    s.jose_finish(i);
                    return Ok(());
                }
                s.jose_slot(i);
                if let Some(slot) = s.slot_mut(i) {
                    slot.decode_jose16(d)?;
                }
                i = add(i, 1);
            }
        }
        _ => d.mismatch(&typ),
    }
}

/// `object()` into `map[string]V`: `null` = nil, a nil map made, each
/// value a fresh `V`.
pub(crate) fn decode_map<V: GoDecode + Default>(
    m: &mut GoMap<V>,
    d: &mut JoseDecoder<'_>,
) -> Result<(), DecodeError> {
    let typ = <GoMap<V> as GoDecode>::go_type();
    match d.peek() {
        b'n' => {
            d.item();
            m.0 = None;
            Ok(())
        }
        b'{' => {
            let mut map = m.0.take().unwrap_or_default();
            let r = d.members(|d, key| {
                let mut v = V::default();
                v.decode_jose16(d)?;
                map.insert(key, v);
                Ok(())
            });
            m.0 = Some(map);
            r
        }
        _ => d.mismatch(&typ),
    }
}

/// The error of a type the jose16 mode has no decode for.
pub(crate) fn unsupported() -> DecodeError {
    DecodeError::Other("gocompat: this Go type has no jose16 decode".to_string())
}
