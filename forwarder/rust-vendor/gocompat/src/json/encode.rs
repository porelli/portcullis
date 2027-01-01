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
        // Exactly the quoted length (a large string isn't reserved six
        // times over), so append_quote never reallocates on its own; a
        // byte more for the delimiter after it.
        self.grow(super::wire::quote_len(s, !self.no_html).saturating_add(1));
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

    /// A borrowed `json.RawMessage`'s bytes, written as [`RawMessage`]
    /// writes them (its `encode_go` is this): no copy of the value is
    /// made first, and the buffer grows once by the exact output size.
    pub fn raw_value(&mut self, raw: &[u8]) {
        let n = compact_raw(raw, self.no_html, None);
        // A byte more: the value's closing delimiter rarely needs a grow.
        self.grow(n.saturating_add(1));
        compact_raw(raw, self.no_html, Some(&mut self.buf));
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
        // Go's `nextslicecap` (runtime/slice.go:326): double below 256,
        // then 1.25x plus 192 — a large value written once is not
        // followed by a doubling for its closing byte.
        let old = self.buf.capacity();
        let next = if old < 256 {
            old.saturating_mul(2)
        } else {
            old.saturating_add(old.saturating_add(3 * 256) / 4)
        };
        let cap = need.max(next).max(64);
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
        e.raw_value(raw);
    }
    fn is_empty_go(&self) -> bool {
        self.bytes().is_empty()
    }
}

/// [`RawMessage`]'s output for `raw`: appended to `out` when given; the
/// output's length either way (the first pass sizes the buffer). Inside a
/// string the bytes up to the next one the loop looks at
/// ([`super::wire::RawHtml`] / [`super::wire::RawNoHtml`]) are copied in
/// one step.
fn compact_raw(raw: &[u8], no_html: bool, mut out: Option<&mut Vec<u8>>) -> usize {
    use super::wire::{plain_run, RawHtml, RawNoHtml};
    let mut n = 0usize;
    let mut put = |b: &[u8]| {
        n = n.saturating_add(b.len());
        if let Some(o) = out.as_mut() {
            o.extend_from_slice(b);
        }
    };
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0usize;
    loop {
        if in_string && !escaped {
            let r = if no_html {
                plain_run::<RawNoHtml>(raw, i)
            } else {
                plain_run::<RawHtml>(raw, i)
            };
            if r > i {
                put(raw.get(i..r).unwrap_or_default());
                i = r;
            }
        }
        let Some(&c) = raw.get(i) else {
            break;
        };
        i = i.saturating_add(1);
        if !in_string {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                continue;
            }
            if c == b'"' {
                in_string = true;
            }
            put(&[c]);
            continue;
        }
        if escaped {
            escaped = false;
            put(&[c]);
            continue;
        }
        match c {
            b'\\' => {
                escaped = true;
                put(&[c]);
            }
            b'"' => {
                in_string = false;
                put(&[c]);
            }
            b'<' | b'>' | b'&' if no_html => put(&[c]),
            b'<' => put(b"\\u003c"),
            b'>' => put(b"\\u003e"),
            b'&' => put(b"\\u0026"),
            0xe2 if raw.get(i) == Some(&0x80)
                && matches!(raw.get(i.saturating_add(1)), Some(0xa8 | 0xa9)) =>
            {
                let last = raw.get(i.saturating_add(1)).copied().unwrap_or(0);
                put(if last == 0xa8 { b"\\u2028" } else { b"\\u2029" });
                i = i.saturating_add(2);
            }
            c => put(&[c]),
        }
    }
    n
}

/// [`compact_raw`] byte by byte, as it was before
/// [`super::wire::plain_run`]: the oracle of the equivalence tests.
#[cfg(test)]
fn compact_raw_bytewise(raw: &[u8], no_html: bool, mut out: Option<&mut Vec<u8>>) -> usize {
    let mut n = 0usize;
    let mut put = |b: &[u8]| {
        n = n.saturating_add(b.len());
        if let Some(o) = out.as_mut() {
            o.extend_from_slice(b);
        }
    };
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
            put(&[c]);
            continue;
        }
        if escaped {
            escaped = false;
            put(&[c]);
            continue;
        }
        match c {
            b'\\' => {
                escaped = true;
                put(&[c]);
            }
            b'"' => {
                in_string = false;
                put(&[c]);
            }
            b'<' | b'>' | b'&' if no_html => put(&[c]),
            b'<' => put(b"\\u003c"),
            b'>' => put(b"\\u003e"),
            b'&' => put(b"\\u0026"),
            0xe2 if raw.get(i) == Some(&0x80)
                && matches!(raw.get(i.saturating_add(1)), Some(0xa8 | 0xa9)) =>
            {
                let last = raw.get(i.saturating_add(1)).copied().unwrap_or(0);
                put(if last == 0xa8 { b"\\u2028" } else { b"\\u2029" });
                i = i.saturating_add(2);
            }
            c => put(&[c]),
        }
    }
    n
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

    /// mcp-gate Task 22 round 5: a string and a raw value grow the buffer
    /// once by their exact output length (and a byte for the delimiter),
    /// never six times the input; the bytes are unchanged.
    #[test]
    fn exact_reservations() {
        let strings: [&[u8]; 6] = [
            b"plain",
            b"<a & b>",
            b"q\"\\\n\r\t\x08\x0c\x01\x7f",
            "\u{2028}x\u{2029}\u{e9}\u{FFFD}".as_bytes(),
            &[0xff, b'a', 0xe2, 0x80],
            &[0xe2, 0x80, 0xa8],
        ];
        for html in [true, false] {
            for s in strings {
                let mut want = Vec::new();
                super::super::wire::append_quote(&mut want, s, html);
                assert_eq!(
                    super::super::wire::quote_len(s, html),
                    want.len(),
                    "{s:?} {html}"
                );
                let mut e = Encoder {
                    buf: Vec::new(),
                    no_html: !html,
                };
                e.string(s);
                assert_eq!(e.buf, want, "{s:?} {html}");
                assert!(e.buf.capacity() <= want.len().max(63) + 1, "{s:?}");
            }
        }
        let raws: [(&[u8], &str, &str); 4] = [
            (
                b" { \"k\" : \"<&>\" , \"a\":[1, 2] } ",
                r#"{"k":"\u003c\u0026\u003e","a":[1,2]}"#,
                r#"{"k":"<&>","a":[1,2]}"#,
            ),
            (
                "\"\u{2028}x\u{2029}\"".as_bytes(),
                r#""\u2028x\u2029""#,
                r#""\u2028x\u2029""#,
            ),
            (br#""a\"<b""#, r#""a\"\u003cb""#, r#""a\"<b""#),
            (b"null", "null", "null"),
        ];
        for (raw, with_html, without) in raws {
            for (no_html, want) in [(false, with_html), (true, without)] {
                let mut e = Encoder {
                    buf: Vec::new(),
                    no_html,
                };
                e.raw_value(raw);
                assert_eq!(String::from_utf8_lossy(&e.buf), want);
                assert_eq!(compact_raw(raw, no_html, None), want.len());
                assert!(e.buf.capacity() <= want.len().max(63) + 1, "{want}");
                let mut r = Encoder {
                    buf: Vec::new(),
                    no_html,
                };
                RawMessage(Some(raw.to_vec())).encode_go(&mut r);
                assert_eq!(r.buf, e.buf);
            }
        }
    }

    /// `compact_raw` = its byte-by-byte original (bytes and length, both
    /// modes) on every equivalence input: as it is (any bytes: in and out
    /// of strings), as a string's contents, and inside an array.
    #[test]
    fn compact_raw_matches_bytewise() {
        super::super::wire::equiv::inputs(|s| {
            let mut quoted = b"\"".to_vec();
            quoted.extend_from_slice(s);
            quoted.push(b'"');
            let mut arr = b" [ 1 , \"".to_vec();
            arr.extend_from_slice(s);
            arr.extend_from_slice(b"\" , \"<\" ] ");
            for raw in [s, &quoted[..], &arr[..]] {
                for no_html in [false, true] {
                    let mut want = Vec::new();
                    let wn = compact_raw_bytewise(raw, no_html, Some(&mut want));
                    let mut got = Vec::new();
                    let gn = compact_raw(raw, no_html, Some(&mut got));
                    assert_eq!(got, want, "{raw:?} {no_html}");
                    assert_eq!(gn, wn, "{raw:?} {no_html}");
                    assert_eq!(compact_raw(raw, no_html, None), wn, "{raw:?}");
                }
            }
        });
    }
}
