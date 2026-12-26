//! Encoding: Go 1.27.4's `json.Marshal` and `Encoder.Encode`
//! (`encoding/json/v2_encode.go`, `v2_stream.go`) with v1's options:
//! HTML-safe strings (`<`, `>`, `&`, U+2028, U+2029 escaped; EscapeForHTML
//! and EscapeForJS are both on, enroll never calls SetEscapeHTML), invalid
//! UTF-8 in a Go string as U+FFFD per byte (a [`RawMessage`]'s bytes are
//! written as they are, invalid UTF-8 included: v1's PreserveRawStrings
//! and AllowInvalidUTF8), structs in field order with `omitempty`
//! (OmitEmptyWithLegacySemantics), maps by sorted key, nil slices / maps
//! / pointers as `null`, `[]byte` as standard base64; `Encode` adds "\n".

use super::value::{GoMap, Number, RawMessage, Slice, Value};
use std::collections::BTreeMap;
use zeroize::Zeroize;

#[cfg(test)]
thread_local! {
    /// Test hook: how often [`Encoder::grow`] reallocated.
    static GROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The output under construction.
#[derive(Debug, Default)]
pub struct Encoder {
    buf: Vec<u8>,
    /// `Encoder.SetEscapeHTML(false)`: `<`, `>`, `&` written as they are
    /// (U+2028 / U+2029 stay escaped: EscapeForJS is on either way).
    /// `false` (the default) = Go's default, HTML-safe.
    no_html: bool,
}

/// A Go value `encoding/json` can encode. `go_struct!` implements it for
/// structs.
pub trait GoEncode {
    /// Append the value's JSON.
    fn encode_go(&self, e: &mut Encoder);
    /// Go's legacy `isLegacyEmpty` (v2/arshal_default.go:1449), for
    /// `omitempty`.
    fn is_empty_go(&self) -> bool {
        false
    }
}

/// `json.Marshal(v)`.
pub fn marshal<T: GoEncode + ?Sized>(v: &T) -> Vec<u8> {
    let mut e = Encoder::default();
    v.encode_go(&mut e);
    e.buf
}

/// `json.MarshalIndent(v, prefix, indent)` (v2_encode.go:213): Marshal,
/// then `appendIndent` (v2_indent.go:91, `jsontext.AppendFormat` with
/// Multiline): one member or element per line, each line after the first
/// starting with `prefix` and `indent` once per depth, `"name": value`,
/// empty objects and arrays as `{}` / `[]`. Go accepts any characters in
/// `prefix` / `indent` and so does this.
pub fn marshal_indent<T: GoEncode + ?Sized>(v: &T, prefix: &str, indent: &str) -> Vec<u8> {
    let src = marshal(v);
    let mut out: Vec<u8> = Vec::with_capacity(src.len().saturating_mul(2));
    let mut depth = 0usize;
    let newline = |out: &mut Vec<u8>, depth: usize| {
        out.push(b'\n');
        out.extend_from_slice(prefix.as_bytes());
        for _ in 0..depth {
            out.extend_from_slice(indent.as_bytes());
        }
    };
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0usize;
    while let Some(&c) = src.get(i) {
        i = i.saturating_add(1);
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
            continue;
        }
        match c {
            b'"' => {
                in_string = true;
                out.push(c);
            }
            b'{' | b'[' => {
                let close = if c == b'{' { b'}' } else { b']' };
                out.push(c);
                if src.get(i) == Some(&close) {
                    out.push(close);
                    i = i.saturating_add(1);
                } else {
                    depth = depth.saturating_add(1);
                    newline(&mut out, depth);
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                out.push(c);
            }
            b',' => {
                out.push(c);
                newline(&mut out, depth);
            }
            b':' => out.extend_from_slice(b": "),
            c => out.push(c),
        }
    }
    out
}

/// `json.NewEncoder(w).Encode(v)`: Marshal plus "\n".
pub fn encode<T: GoEncode + ?Sized>(v: &T) -> Vec<u8> {
    let mut b = marshal(v);
    b.push(b'\n');
    b
}

/// An `Encoder` with `SetEscapeHTML(false)`, `Encode(v)`, the trailing
/// "\n" trimmed (go-sdk's `jsonMarshal`, `internal/jsonrpc2/messages.go`):
/// `<`, `>`, `&` unescaped in strings and in raw values, U+2028 / U+2029
/// still escaped. A [`GoEncode`] whose Go type has a `MarshalJSON` built
/// on `json.Marshal` writes through [`Encoder::marshal_nested`], so its
/// subtree stays HTML-escaped as in Go.
pub fn marshal_no_html<T: GoEncode + ?Sized>(v: &T) -> Vec<u8> {
    let mut e = Encoder {
        buf: Vec::new(),
        no_html: true,
    };
    v.encode_go(&mut e);
    e.buf
}

impl Encoder {
    /// A Go string (any bytes).
    pub fn string(&mut self, s: &[u8]) {
        // Quoting grows a byte to at most 6 (`\u00XX`), plus the quotes.
        self.grow(s.len().saturating_mul(6).saturating_add(2));
        super::wire::append_quote(&mut self.buf, s, !self.no_html);
    }

    /// A value whose Go `MarshalJSON` returns `json.Marshal(...)`: its
    /// bytes are always HTML-escaped, and the outer encoder (escaping or
    /// not) keeps them as they are.
    pub fn marshal_nested<T: GoEncode + ?Sized>(&mut self, v: &T) {
        let outer = self.no_html;
        self.no_html = false;
        v.encode_go(self);
        self.no_html = outer;
    }

    /// A pre-encoded value written as it is (the caller holds Go's exact
    /// bytes, e.g. a nested `MarshalJSON`'s output).
    pub fn raw_bytes(&mut self, b: &[u8]) {
        self.raw(b);
    }

    /// One struct member's key and colon (the comma before it unless
    /// `first`), for a hand-written struct encoder.
    pub fn key(&mut self, first: &mut bool, name: &str) {
        self.member(first, name);
    }

    /// Raw bytes.
    fn raw(&mut self, b: &[u8]) {
        self.grow(b.len());
        self.buf.extend_from_slice(b);
    }

    /// One byte.
    fn byte(&mut self, b: u8) {
        self.grow(1);
        self.buf.push(b);
    }

    /// Makes room for `n` more bytes. The only way the buffer grows: the
    /// old allocation is zeroed before it is freed, so marshalling a
    /// secret (an AppRole secret_id) leaves no copy behind.
    fn grow(&mut self, n: usize) {
        let need = self.buf.len().saturating_add(n);
        if need <= self.buf.capacity() {
            return;
        }
        let cap = need.max(self.buf.capacity().saturating_mul(2)).max(64);
        let mut grown = Vec::with_capacity(cap);
        grown.extend_from_slice(&self.buf);
        let mut old = std::mem::replace(&mut self.buf, grown);
        old.zeroize();
        #[cfg(test)]
        GROWS.with(|g| g.set(g.get().saturating_add(1)));
    }

    /// `null`.
    pub fn null(&mut self) {
        self.raw(b"null");
    }

    /// Starts a struct or map.
    pub fn begin_object(&mut self) {
        self.byte(b'{');
    }

    /// Ends a struct or map.
    pub fn end_object(&mut self) {
        self.byte(b'}');
    }

    /// One struct field with its JSON tag ("name" or "name,omitempty");
    /// `first` tracks the comma.
    pub fn field<T: GoEncode + ?Sized>(&mut self, first: &mut bool, tag: &str, v: &T) {
        let mut parts = tag.split(',');
        let name = parts.next().unwrap_or_default();
        if parts.any(|o| o == "omitempty") && v.is_empty_go() {
            return;
        }
        self.member(first, name);
        v.encode_go(self);
    }

    fn member(&mut self, first: &mut bool, name: &str) {
        if !*first {
            self.byte(b',');
        }
        *first = false;
        self.string(name.as_bytes());
        self.byte(b':');
    }
}

impl GoEncode for str {
    fn encode_go(&self, e: &mut Encoder) {
        e.string(self.as_bytes());
    }
    fn is_empty_go(&self) -> bool {
        self.is_empty()
    }
}

impl GoEncode for String {
    fn encode_go(&self, e: &mut Encoder) {
        e.string(self.as_bytes());
    }
    fn is_empty_go(&self) -> bool {
        self.is_empty()
    }
}

/// A Go string that may hold invalid UTF-8.
#[derive(Debug, Clone, Copy)]
pub struct GoStr<'a>(pub &'a [u8]);

impl GoEncode for GoStr<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        e.string(self.0);
    }
    fn is_empty_go(&self) -> bool {
        self.0.is_empty()
    }
}

/// An owned Go string that may hold invalid UTF-8.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoString(pub Vec<u8>);

impl GoEncode for GoString {
    fn encode_go(&self, e: &mut Encoder) {
        e.string(&self.0);
    }
    fn is_empty_go(&self) -> bool {
        self.0.is_empty()
    }
}

impl<T: GoEncode + ?Sized> GoEncode for &T {
    fn encode_go(&self, e: &mut Encoder) {
        (**self).encode_go(e);
    }
    fn is_empty_go(&self) -> bool {
        (**self).is_empty_go()
    }
}

/// Go `int`.
impl GoEncode for i64 {
    fn encode_go(&self, e: &mut Encoder) {
        e.raw(self.to_string().as_bytes());
    }
    fn is_empty_go(&self) -> bool {
        *self == 0
    }
}

/// `jsonwire.AppendFloat(dst, f, 64)`: encoding/json's text for a Go
/// `float64` ('f' shortest, 'e' below 1e-6 or from 1e21, `e-07` cleaned
/// to `e-7`). Non-finite values have no JSON text (Go's Marshal fails);
/// the caller never holds one (every float64 here was parsed from JSON).
pub fn format_float64(f: f64) -> String {
    let abs = f.abs();
    let fmt = if abs != 0.0 && !(1e-6..1e21).contains(&abs) {
        b'e'
    } else {
        b'f'
    };
    let mut s = crate::strconv::format_float(f, fmt, -1, 64);
    if fmt == b'e' {
        let b = s.as_bytes();
        let n = b.len();
        if n >= 4
            && b.get(n.wrapping_sub(4)) == Some(&b'e')
            && b.get(n.wrapping_sub(3)) == Some(&b'-')
            && b.get(n.wrapping_sub(2)) == Some(&b'0')
        {
            s.remove(n.wrapping_sub(2));
        }
    }
    s
}

/// Go `float64`.
impl GoEncode for f64 {
    fn encode_go(&self, e: &mut Encoder) {
        e.raw(format_float64(*self).as_bytes());
    }
    fn is_empty_go(&self) -> bool {
        *self == 0.0
    }
}

impl GoEncode for bool {
    fn encode_go(&self, e: &mut Encoder) {
        e.raw(if *self { b"true" } else { b"false" });
    }
    fn is_empty_go(&self) -> bool {
        !*self
    }
}

/// `json.Number`: its literal.
impl GoEncode for Number {
    fn encode_go(&self, e: &mut Encoder) {
        e.raw(self.as_str().as_bytes());
    }
    fn is_empty_go(&self) -> bool {
        self.as_str().is_empty()
    }
}

/// A Go pointer: nil = `null`.
impl<T: GoEncode> GoEncode for Option<T> {
    fn encode_go(&self, e: &mut Encoder) {
        match self {
            None => e.null(),
            Some(v) => v.encode_go(e),
        }
    }
    fn is_empty_go(&self) -> bool {
        self.is_none()
    }
}

/// A Go slice: nil = `null`.
impl<T: GoEncode> GoEncode for Slice<T> {
    fn encode_go(&self, e: &mut Encoder) {
        if self.is_nil() {
            e.null();
            return;
        }
        encode_list(e, self.as_slice());
    }
    fn is_empty_go(&self) -> bool {
        self.is_empty()
    }
}

/// A non-nil Go slice.
impl<T: GoEncode> GoEncode for Vec<T> {
    fn encode_go(&self, e: &mut Encoder) {
        encode_list(e, self);
    }
    fn is_empty_go(&self) -> bool {
        self.is_empty()
    }
}

fn encode_list<T: GoEncode>(e: &mut Encoder, xs: &[T]) {
    e.byte(b'[');
    for (i, x) in xs.iter().enumerate() {
        if i > 0 {
            e.byte(b',');
        }
        x.encode_go(e);
    }
    e.byte(b']');
}

/// A non-nil `map[string]V`: keys sorted by bytes (Deterministic).
impl<V: GoEncode> GoEncode for BTreeMap<String, V> {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        for (k, v) in self {
            e.member(&mut first, k);
            v.encode_go(e);
        }
        e.end_object();
    }
    fn is_empty_go(&self) -> bool {
        self.is_empty()
    }
}

/// Go `map[string]V`: nil = `null`.
impl<V: GoEncode> GoEncode for GoMap<V> {
    fn encode_go(&self, e: &mut Encoder) {
        match &self.0 {
            None => e.null(),
            Some(m) => m.encode_go(e),
        }
    }
    fn is_empty_go(&self) -> bool {
        self.is_empty()
    }
}

/// Go `json.RawMessage` (`jsontext.Value`, written by `WriteValue` under
/// v1's flags: PreserveRawStrings + EscapeForHTML + EscapeForJS +
/// AllowInvalidUTF8): whitespace outside strings dropped, `<` `>` `&`
/// U+2028 U+2029 in strings escaped, the rest verbatim (invalid UTF-8
/// inside a string included: Go writes it unchanged, pinned by
/// json_stdlib_mcp's `msg_marshal`); nil = `null`. The bytes must be one
/// syntactically valid JSON value (as every decode leaves them): Go's
/// Marshal fails on a syntax error in them (or an empty non-nil value),
/// which this doesn't check.
impl GoEncode for RawMessage {
    fn encode_go(&self, e: &mut Encoder) {
        let Some(raw) = &self.0 else {
            e.null();
            return;
        };
        e.grow(raw.len().saturating_mul(6));
        let mut in_string = false;
        let mut escaped = false;
        let mut i = 0usize;
        while let Some(&c) = raw.get(i) {
            i = i.saturating_add(1);
            if !in_string {
                if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                    continue;
                }
                if c == b'"' {
                    in_string = true;
                }
                e.buf.push(c);
                continue;
            }
            if escaped {
                escaped = false;
                e.buf.push(c);
                continue;
            }
            match c {
                b'\\' => {
                    escaped = true;
                    e.buf.push(c);
                }
                b'"' => {
                    in_string = false;
                    e.buf.push(c);
                }
                b'<' | b'>' | b'&' if e.no_html => e.buf.push(c),
                b'<' => e.buf.extend_from_slice(b"\\u003c"),
                b'>' => e.buf.extend_from_slice(b"\\u003e"),
                b'&' => e.buf.extend_from_slice(b"\\u0026"),
                0xe2 if raw.get(i) == Some(&0x80)
                    && matches!(raw.get(i.saturating_add(1)), Some(0xa8 | 0xa9)) =>
                {
                    let last = raw.get(i.saturating_add(1)).copied().unwrap_or(0);
                    e.buf
                        .extend_from_slice(if last == 0xa8 { b"\\u2028" } else { b"\\u2029" });
                    i = i.saturating_add(2);
                }
                c => e.buf.push(c),
            }
        }
    }
    fn is_empty_go(&self) -> bool {
        self.bytes().is_empty()
    }
}

/// Go `[]byte`: standard base64 in a string, nil = `null`
/// (FormatBytesWithLegacySemantics).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bytes(pub Option<Vec<u8>>);

impl GoEncode for Bytes {
    fn encode_go(&self, e: &mut Encoder) {
        match &self.0 {
            None => e.null(),
            Some(b) => e.string(crate::base64::std_encode(b).as_bytes()),
        }
    }
    fn is_empty_go(&self) -> bool {
        self.0.as_ref().is_none_or(|b| b.is_empty())
    }
}

/// Go `any`, without recursion.
impl GoEncode for Value {
    fn encode_go(&self, e: &mut Encoder) {
        enum Frame<'a> {
            Arr(std::slice::Iter<'a, Value>, bool),
            Obj(std::collections::btree_map::Iter<'a, String, Value>, bool),
        }
        let mut stack: Vec<Frame<'_>> = Vec::new();
        let mut next: Option<&Value> = Some(self);
        loop {
            if let Some(v) = next.take() {
                match v {
                    Value::Null => e.null(),
                    Value::Bool(b) => b.encode_go(e),
                    Value::Number(n) => n.encode_go(e),
                    Value::String(s) => e.string(s.as_bytes()),
                    Value::Array(a) => {
                        e.byte(b'[');
                        stack.push(Frame::Arr(a.iter(), true));
                    }
                    Value::Object(m) => {
                        e.begin_object();
                        stack.push(Frame::Obj(m.iter(), true));
                    }
                }
            }
            match stack.last_mut() {
                None => return,
                Some(Frame::Arr(it, first)) => match it.next() {
                    Some(v) => {
                        if !*first {
                            e.byte(b',');
                        }
                        *first = false;
                        next = Some(v);
                    }
                    None => {
                        e.byte(b']');
                        stack.pop();
                    }
                },
                Some(Frame::Obj(it, first)) => match it.next() {
                    Some((k, v)) => {
                        e.member(first, k);
                        next = Some(v);
                    }
                    None => {
                        e.end_object();
                        stack.pop();
                    }
                },
            }
        }
    }
    fn is_empty_go(&self) -> bool {
        self.is_null()
    }
}

impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&String::from_utf8_lossy(&marshal(self)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Nested(String);
    impl GoEncode for Nested {
        fn encode_go(&self, e: &mut Encoder) {
            e.marshal_nested(&self.0);
        }
    }

    /// SetEscapeHTML(false): `<>&` literal in strings and raw values,
    /// U+2028 still escaped; a nested json.Marshal keeps its escapes.
    #[test]
    fn no_html_mode() {
        let s = "a<b>&\u{2028}".to_string();
        assert_eq!(marshal_no_html(&s), b"\"a<b>&\\u2028\"");
        assert_eq!(marshal(&s), b"\"a\\u003cb\\u003e\\u0026\\u2028\"");
        let raw = RawMessage(Some(b"{ \"k\": \"<\\u003c\" }".to_vec()));
        assert_eq!(marshal_no_html(&raw), b"{\"k\":\"<\\u003c\"}");
        assert_eq!(marshal(&raw), b"{\"k\":\"\\u003c\\u003c\"}");
        let v = vec![Nested("<".into())];
        assert_eq!(marshal_no_html(&v), b"[\"\\u003c\"]");
    }

    #[test]
    fn float64_text() {
        for (f, want) in [
            (0.0, "0"),
            (-0.0, "-0"),
            (1.0, "1"),
            (100.0, "100"),
            (0.5, "0.5"),
            (1e-7, "1e-7"),
            (1e21, "1e+21"),
            (1e20, "100000000000000000000"),
            (9007199254740993.0, "9007199254740992"),
            (1.5e-300, "1.5e-300"),
        ] {
            assert_eq!(format_float64(f), want, "{f}");
        }
    }

    /// Every reallocation goes through `grow` (which zeroes the old
    /// buffer): the buffer's final capacity is the one `grow` chose, so
    /// Vec never reallocated on its own.
    #[test]
    fn marshal_grows_only_through_the_zeroing_path() {
        let secret = vec![b'<'; 10_000];
        GROWS.with(|g| g.set(0));
        let mut e = Encoder::default();
        let mut first = true;
        e.begin_object();
        e.field(&mut first, "secret_id", &GoStr(&secret));
        e.end_object();
        let grows = GROWS.with(std::cell::Cell::get);
        assert!(grows >= 1, "{grows}");
        let cap = e.buf.capacity();
        let len = e.buf.len();
        assert!(len <= cap && len > 60_000, "{len} {cap}");
        // The quoted string was reserved in one step: 6 × 10000 + 2 fits.
        assert!(cap >= 60_002 + 14, "{cap}");
    }
}
