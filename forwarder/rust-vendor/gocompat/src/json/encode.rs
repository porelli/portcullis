//! Encoding: Go 1.27.4's `json.Marshal` and `Encoder.Encode`
//! (`encoding/json/v2_encode.go`, `v2_stream.go`) with v1's options:
//! HTML-safe strings (`<`, `>`, `&`, U+2028, U+2029 escaped; EscapeForHTML
//! and EscapeForJS are both on, enroll never calls SetEscapeHTML), invalid
//! UTF-8 as U+FFFD per byte, structs in field order with `omitempty`
//! (OmitEmptyWithLegacySemantics), maps by sorted key, nil slices / maps
//! / pointers as `null`, `[]byte` as standard base64; `Encode` adds "\n".

use super::value::{GoMap, Number, Slice, Value};
use std::collections::BTreeMap;

/// The output under construction.
#[derive(Debug, Default)]
pub struct Encoder {
    buf: Vec<u8>,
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

/// `json.NewEncoder(w).Encode(v)`: Marshal plus "\n".
pub fn encode<T: GoEncode + ?Sized>(v: &T) -> Vec<u8> {
    let mut b = marshal(v);
    b.push(b'\n');
    b
}

impl Encoder {
    /// A Go string (any bytes).
    pub fn string(&mut self, s: &[u8]) {
        super::wire::append_quote(&mut self.buf, s);
    }

    /// `null`.
    pub fn null(&mut self) {
        self.buf.extend_from_slice(b"null");
    }

    /// Starts a struct or map.
    pub fn begin_object(&mut self) {
        self.buf.push(b'{');
    }

    /// Ends a struct or map.
    pub fn end_object(&mut self) {
        self.buf.push(b'}');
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
            self.buf.push(b',');
        }
        *first = false;
        self.string(name.as_bytes());
        self.buf.push(b':');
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
        e.buf.extend_from_slice(self.to_string().as_bytes());
    }
    fn is_empty_go(&self) -> bool {
        *self == 0
    }
}

impl GoEncode for bool {
    fn encode_go(&self, e: &mut Encoder) {
        e.buf
            .extend_from_slice(if *self { b"true" } else { b"false" });
    }
    fn is_empty_go(&self) -> bool {
        !*self
    }
}

/// `json.Number`: its literal.
impl GoEncode for Number {
    fn encode_go(&self, e: &mut Encoder) {
        e.buf.extend_from_slice(self.as_str().as_bytes());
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
    e.buf.push(b'[');
    for (i, x) in xs.iter().enumerate() {
        if i > 0 {
            e.buf.push(b',');
        }
        x.encode_go(e);
    }
    e.buf.push(b']');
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
                        e.buf.push(b'[');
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
                            e.buf.push(b',');
                        }
                        *first = false;
                        next = Some(v);
                    }
                    None => {
                        e.buf.push(b']');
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
