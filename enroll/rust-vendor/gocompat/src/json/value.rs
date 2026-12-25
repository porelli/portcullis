//! The Go values the decoder and encoder work with that Rust has no exact
//! twin for: `any` ([`Value`], numbers as their literal text, Go's
//! `UseNumber`), `json.Number` ([`Number`]) and a Go slice ([`Slice`]:
//! nil versus empty, and the backing array v1 decodes into).

use super::wire::{self, add};
use std::collections::BTreeMap;

/// A JSON number literal (`json.Number`), always valid JSON number syntax.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Number(String);

impl Number {
    /// `s` if it is exactly one JSON number.
    pub fn new(s: &str) -> Option<Number> {
        let b = s.as_bytes();
        let (n, _, r) = wire::consume_number_resumable(b, 0, wire::NumState::Init);
        if r.is_ok() && n == b.len() && n > 0 {
            Some(Number(s.to_string()))
        } else {
            None
        }
    }

    pub(crate) fn from_valid(s: String) -> Number {
        Number(s)
    }

    /// The number of an `int64`.
    pub fn from_i64(v: i64) -> Number {
        Number(v.to_string())
    }

    /// The literal.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Go `Number.Int64` (`strconv.ParseInt(s, 10, 64)`).
    pub fn int64(&self) -> Result<i64, crate::strconv::NumError> {
        crate::strconv::parse_int(self.0.as_bytes(), 10, 64)
    }
}

/// Go's `any` as `encoding/json` decodes it with `UseNumber`: nil, bool,
/// `json.Number`, string, `[]any`, `map[string]any` (keys sorted, as Go
/// encodes them).
///
/// Dropping, encoding and building are iterative, so a value nested 10000
/// deep (Go's limit) never exhausts the stack.
#[derive(Default)]
pub enum Value {
    /// `nil`.
    #[default]
    Null,
    /// `bool`.
    Bool(bool),
    /// `json.Number`: the literal text, in every decode mode, also where
    /// Go holds a float64 (no `UseNumber`, or go-jose). Encoding writes
    /// that text, which for a Go float64 isn't Go's bytes: see
    /// [`crate::json::Any`].
    Number(Number),
    /// `string` (valid UTF-8: the decoder replaces invalid bytes).
    String(String),
    /// `[]any`.
    Array(Vec<Value>),
    /// `map[string]any`.
    Object(BTreeMap<String, Value>),
}

impl Drop for Value {
    fn drop(&mut self) {
        let mut stack: Vec<Value> = Vec::new();
        take_children(self, &mut stack);
        while let Some(mut v) = stack.pop() {
            take_children(&mut v, &mut stack);
            // v drops here with its containers empty: no recursion.
        }
    }
}

fn take_children(v: &mut Value, stack: &mut Vec<Value>) {
    match v {
        Value::Array(a) => stack.append(a),
        Value::Object(m) => stack.extend(std::mem::take(m).into_values()),
        _ => {}
    }
}

impl Value {
    /// The member `key` of an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(m) => m.get(key),
            _ => None,
        }
    }

    /// The string, if this is one.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// The number, if this is one.
    pub fn as_number(&self) -> Option<&Number> {
        match self {
            Value::Number(n) => Some(n),
            _ => None,
        }
    }

    /// Whether this is `nil`.
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}

/// An element type of [`Slice`]: its Go size and whether it holds no
/// pointers, for Go's slice growth.
pub trait GoElem {
    /// `unsafe.Sizeof` of the Go element type.
    const GO_SIZE: usize;
    /// `!et.Pointers()`.
    const GO_NOSCAN: bool;
}

impl GoElem for String {
    const GO_SIZE: usize = 16;
    const GO_NOSCAN: bool = false;
}

/// A Go pointer `*T` as a slice element.
impl<T> GoElem for Option<T> {
    const GO_SIZE: usize = 8;
    const GO_NOSCAN: bool = false;
}

/// Go `map[string]V`: nil (`None`) or a map. Keys sort bytewise, as Go
/// encodes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoMap<V>(pub Option<BTreeMap<String, V>>);

impl<V> Default for GoMap<V> {
    fn default() -> Self {
        GoMap(None)
    }
}

impl<V> GoMap<V> {
    /// `len(m)`.
    pub fn len(&self) -> usize {
        self.0.as_ref().map_or(0, BTreeMap::len)
    }

    /// `len(m) == 0`.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `m[key]` (present or not).
    pub fn get(&self, key: &str) -> Option<&V> {
        self.0.as_ref().and_then(|m| m.get(key))
    }
}

/// Go `time.Time` as `encoding/json` decodes it; the default is Go's zero
/// time (January 1, year 1, 00:00:00 UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoTime(pub crate::gotime::Time);

/// Unix seconds of Go's zero `time.Time`.
pub const GO_ZERO_TIME_UNIX: i64 = -62_135_596_800;

impl Default for GoTime {
    fn default() -> Self {
        GoTime(crate::gotime::Time {
            unix: GO_ZERO_TIME_UNIX,
            nsec: 0,
            offset: 0,
        })
    }
}

impl GoTime {
    /// `t.IsZero()`.
    pub fn is_zero(&self) -> bool {
        self.0.unix == GO_ZERO_TIME_UNIX && self.0.nsec == 0
    }
}

/// Go `json.RawMessage` (in Go 1.27 the alias `jsontext.Value`): nil
/// (`None`) or a value's bytes as they came in. Every mode decodes the
/// value's exact bytes (`null` included); a `*RawMessage` (`Option`) is
/// nil for `null`. `json.Marshal` writes it compacted (whitespace
/// outside strings dropped, `<` `>` `&` U+2028 U+2029 escaped in its
/// strings, everything else verbatim, invalid UTF-8 included:
/// AllowInvalidUTF8 + PreserveRawStrings), nil as `null`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawMessage(pub Option<Vec<u8>>);

/// `[]json.RawMessage`'s element (a slice header).
impl GoElem for RawMessage {
    const GO_SIZE: usize = 24;
    const GO_NOSCAN: bool = false;
}

impl RawMessage {
    /// The bytes (empty when nil).
    pub fn bytes(&self) -> &[u8] {
        self.0.as_deref().unwrap_or_default()
    }
}

/// A Go slice: nil or not, and (for decoding) the whole backing array Go
/// keeps, of which the first `len` elements are the slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slice<T> {
    buf: Vec<T>,
    len: usize,
    nil: bool,
}

impl<T> Default for Slice<T> {
    fn default() -> Self {
        Slice::nil()
    }
}

impl<T> Slice<T> {
    /// A nil slice.
    pub fn nil() -> Slice<T> {
        Slice {
            buf: Vec::new(),
            len: 0,
            nil: true,
        }
    }

    /// A non-nil slice of `v` (capacity = length).
    pub fn from_vec(v: Vec<T>) -> Slice<T> {
        Slice {
            len: v.len(),
            buf: v,
            nil: false,
        }
    }

    /// Whether the slice is nil.
    pub fn is_nil(&self) -> bool {
        self.nil
    }

    /// The elements.
    pub fn as_slice(&self) -> &[T] {
        self.buf.get(..self.len).unwrap_or_default()
    }

    /// `len(s)`.
    pub fn len(&self) -> usize {
        self.len
    }

    /// `len(s) == 0`.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The elements, owned.
    pub fn into_vec(mut self) -> Vec<T> {
        self.buf.truncate(self.len);
        self.buf
    }

    pub(crate) fn slot_mut(&mut self, i: usize) -> Option<&mut T> {
        self.buf.get_mut(i)
    }

    /// The decoder's end: `i` elements read (none = Go's empty, non-nil
    /// slice with a new zero-capacity array).
    pub(crate) fn finish_decode(&mut self, i: usize) {
        self.nil = false;
        if i == 0 {
            self.buf = Vec::new();
        }
        self.len = i;
    }
}

impl<T: Default> Slice<T> {
    /// segmentio's `decodeSlice`: slot `i` exists in the backing array
    /// (at `i == cap` a new array of 10, then twice the capacity, the old
    /// elements copied, the rest zero).
    pub(crate) fn seg_slot(&mut self, i: usize) {
        if i < self.buf.len() {
            return;
        }
        let cap = if self.buf.is_empty() {
            10
        } else {
            self.buf.len().saturating_mul(2)
        };
        self.buf.resize_with(cap.max(add(i, 1)), T::default);
    }

    /// segmentio's end of an array of `n` elements: the backing array
    /// kept, never nil.
    pub(crate) fn seg_finish(&mut self, n: usize) {
        self.nil = false;
        self.len = n;
    }

    /// Go 1.6's `array()`: slot `i` exists (at `i == cap` a new array of
    /// `cap + cap/2`, at least 4) and is inside the length.
    pub(crate) fn jose_slot(&mut self, i: usize) {
        if i >= self.buf.len() {
            let c = self.buf.len();
            let cap = add(c, c / 2).max(4).max(add(i, 1));
            self.buf.resize_with(cap, T::default);
        }
        if i >= self.len {
            self.len = add(i, 1);
        }
    }

    /// Go 1.6's end of an array of `i` elements: the length cut to `i`,
    /// none = a new empty slice.
    pub(crate) fn jose_finish(&mut self, i: usize) {
        self.nil = false;
        if i == 0 {
            self.buf = Vec::new();
        }
        self.len = self.len.min(i);
        if i == 0 {
            self.len = 0;
        }
    }
}

impl<T: Default + GoElem> Slice<T> {
    /// Slot `i` exists in the backing array: at `i == cap` Go's
    /// `reflect.Value.Grow(1)` (the new capacity zeroed).
    pub(crate) fn ensure_slot(&mut self, i: usize) {
        if i < self.buf.len() {
            return;
        }
        let new_cap = grow_cap(self.buf.len(), T::GO_SIZE, T::GO_NOSCAN);
        self.buf.resize_with(new_cap.max(add(i, 1)), T::default);
    }
}

/// Go 1.27's `runtime.growslice` capacity for appending one element at
/// `len == cap == old_cap` (`nextslicecap`, slice.go:326, then
/// `roundupsize`, msize.go:16, with the size classes of
/// `internal/runtime/gc/sizeclasses.go` on a 64-bit platform).
pub fn grow_cap(old_cap: usize, size: usize, noscan: bool) -> usize {
    let new_len = add(old_cap, 1);
    let mut newcap = old_cap;
    let doublecap = newcap.saturating_mul(2);
    if new_len > doublecap {
        newcap = new_len;
    } else if old_cap < 256 {
        newcap = doublecap;
    } else {
        while newcap < new_len {
            newcap = add(newcap, add(newcap, 3 * 256) / 4);
        }
    }
    roundupsize(newcap.saturating_mul(size), noscan)
        .checked_div(size)
        .unwrap_or(newcap)
}

const SIZE_CLASSES: [usize; 68] = [
    0, 8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256, 288, 320,
    352, 384, 416, 448, 480, 512, 576, 640, 704, 768, 896, 1024, 1152, 1280, 1408, 1536, 1792,
    2048, 2304, 2688, 3072, 3200, 3456, 4096, 4864, 5376, 6144, 6528, 6784, 6912, 8192, 9472, 9728,
    10240, 10880, 12288, 13568, 14336, 16384, 18432, 19072, 20480, 21760, 24576, 27264, 28672,
    32768,
];

/// Go `roundupsize` (runtime/msize.go:16): `MaxSmallSize` 32768,
/// `MallocHeaderSize` 8, `MinSizeForMallocHeader` 512, pages of 8192.
fn roundupsize(size: usize, noscan: bool) -> usize {
    const MAX_SMALL: usize = 32768;
    const HEADER: usize = 8;
    const MIN_FOR_HEADER: usize = 512;
    const PAGE: usize = 8192;
    let mut req = size;
    if req <= MAX_SMALL - HEADER {
        if !noscan && req > MIN_FOR_HEADER {
            req = add(req, HEADER);
        }
        let class = SIZE_CLASSES
            .iter()
            .copied()
            .find(|&c| c >= req)
            .unwrap_or(MAX_SMALL);
        return class.saturating_sub(req.saturating_sub(size));
    }
    match req.checked_add(PAGE - 1) {
        Some(r) => r & !(PAGE - 1),
        None => size,
    }
}
