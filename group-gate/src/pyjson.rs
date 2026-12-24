//! Reading JSON the way group-gate.py does: `open(path)` in text mode
//! (strict UTF-8, universal newlines) then `json.load(f)` (CPython's C
//! scanner, `_json.c`), with Python's exact error texts, into `PyValue`:
//! the Python value `json.loads` returns (None, bool, int, float, str,
//! list, dict).
//!
//! **Crate rule: every JSON parse in `src/` goes through this module**
//! (`py_json_loads` / `py_json_load_bytes`); no serde_json parse function
//! (`from_str`, `from_slice`, `from_reader`, `from_value`) in production
//! code (test `no_serde_json_parse_in_src` in tests/policy.rs). serde_json is
//! built without any feature that gives keys or values a special meaning
//! (`arbitrary_precision`, `raw_value`): its `arbitrary_precision` reads
//! an object whose only key is `"$serde_json::private::Number"` as a
//! number, which json.loads reads as a dict (fix round 1).
//!
//! The parser is one iterative scanner (an explicit stack, no recursion)
//! that mirrors CPython's decoder for acceptance and messages and builds
//! the value as it goes:
//!
//! - a document `json.loads` refuses → `JsonError::Python(str(e))`, the
//!   `JSONDecodeError` / `ValueError` text (`Expecting value: line 1
//!   column 1 (char 0)`, the 4300-digit int limit, the UTF-8 BOM) — unless
//!   the scan nested deeper than `MAX_DEPTH` before the error: then
//!   `JsonError::Unsupported(DEPTH_INVALID_UNSUPPORTED)` (Python may raise
//!   RecursionError there instead; `scan`, fix round 2 N1);
//! - a document `json.loads` accepts but this gate refuses →
//!   `JsonError::Unsupported` (controller ruling 2): `NaN` / `Infinity` /
//!   `-Infinity`, a lone surrogate escape (`"\ud800"`: a Rust `String`
//!   can't hold it), nesting deeper than `MAX_DEPTH` (the value's derived
//!   `Drop` / `Clone` recurse). Every caller treats that as unreadable
//!   (fail closed; Python would have accepted the document — PORTING.md).
//!
//! Numbers keep Python's value: an int is its repr (`-0` → `0`, big ints in
//! full), a float is `float(text)` (Rust's correctly rounded parse: `1e400`
//! → inf, `1e-400` → 0.0).

use std::collections::BTreeMap;

/// Deepest nesting accepted (also the limit serde_json had).
pub const MAX_DEPTH: usize = 127;
/// `JsonError::Unsupported`'s text for nesting past `MAX_DEPTH`. CPython
/// 3.15.2 in the production image raises RecursionError only past ~7015
/// levels (handler threads; PORTING.md "JSON nesting depth"), so this
/// limit is below Python's in every context (fail closed).
pub const DEPTH_UNSUPPORTED: &str = "nesting deeper than 127 levels";
/// `JsonError::Unsupported`'s text for a text json.loads refuses after
/// nesting past `MAX_DEPTH` (fix round 2, N1; see `scan`): Python's
/// outcome there depends on its own, host-dependent limit (ValueError
/// below it, RecursionError above), so this gate refuses it either way.
pub const DEPTH_INVALID_UNSUPPORTED: &str =
    "nesting deeper than 127 levels before a JSON syntax error";

/// What a log line or a policy error says after an `Unsupported` text: how
/// Python's json.loads treats that document.
pub fn refusal_note(what: &str) -> &'static str {
    if what == DEPTH_INVALID_UNSUPPORTED {
        "json.loads refuses it too, past its own depth limit with RecursionError"
    } else {
        "json.loads accepts it, this gate does not"
    }
}
/// Below Python's effective nesting limit in every context, with margin.
/// That limit depends on the host's C stack (CPython 3.15.2's stack
/// protection): ~7000 levels in the production image (e.g. 7015 in a
/// ThreadingHTTPServer handler on one host, 7032 / 7048 in the main
/// thread on two others), so the oracle (`oracle.py --check`, deleted in
/// plan Task 20) asserted it was at least `PY_MIN_LIMIT` (this + 1024) on
/// the machine it ran on rather than an exact number (PORTING.md "JSON
/// nesting depth"). Where this gate passes
/// on a document it can't hold (the log port serves the line's bytes, the
/// portal shows no apps) it fails past this depth instead, so it never
/// serves what Python's RecursionError refuses.
pub const PY_NESTING_FLOOR: usize = 4096;

/// The deepest `[` / `{` nesting of a JSON text `json.loads` accepted
/// (strings skipped, escapes included).
pub fn nesting_depth(text: &[u8]) -> usize {
    let (mut depth, mut max, mut in_str, mut esc) = (0usize, 0usize, false, false);
    for &b in text {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => {
                depth = depth.saturating_add(1);
                max = max.max(depth);
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}
/// `sys.get_int_max_str_digits()`'s default.
pub const INT_MAX_STR_DIGITS: usize = 4300;

/// The Python value `json.loads` returns. Variant names follow
/// serde_json's `Value` (so `PyValue::String` is a `str`, `Array` a
/// `list`, `Object` a `dict`).
#[derive(Debug, Clone, PartialEq)]
pub enum PyValue {
    Null,
    Bool(bool),
    /// A Python int, as its repr: canonical decimal digits (JSON `-0` = `0`).
    Int(String),
    Float(f64),
    String(String),
    Array(Vec<PyValue>),
    Object(PyMap),
}

/// A Python dict from `json.loads`: keys in insertion order; a duplicate
/// key keeps its first position and takes the last value.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PyMap {
    entries: Vec<(String, PyValue)>,
    index: BTreeMap<String, usize>,
}

type PyMapIter<'a> = std::iter::Map<
    std::slice::Iter<'a, (String, PyValue)>,
    fn(&'a (String, PyValue)) -> (&'a String, &'a PyValue),
>;

fn entry_ref(e: &(String, PyValue)) -> (&String, &PyValue) {
    (&e.0, &e.1)
}

impl PyMap {
    pub fn new() -> PyMap {
        PyMap::default()
    }

    /// `d[key] = value`.
    pub fn insert(&mut self, key: String, value: PyValue) {
        match self.index.get(&key).and_then(|&i| self.entries.get_mut(i)) {
            Some(entry) => entry.1 = value,
            None => {
                self.index.insert(key.clone(), self.entries.len());
                self.entries.push((key, value));
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<&PyValue> {
        self.index
            .get(key)
            .and_then(|&i| self.entries.get(i))
            .map(|e| &e.1)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.index.contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// (key, value) in dict order.
    pub fn iter(&self) -> PyMapIter<'_> {
        let f: fn(&'_ (String, PyValue)) -> (&'_ String, &'_ PyValue) = entry_ref;
        self.entries.iter().map(f)
    }

    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.entries.iter().map(|e| &e.0)
    }
}

impl<'a> IntoIterator for &'a PyMap {
    type Item = (&'a String, &'a PyValue);
    type IntoIter = PyMapIter<'a>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl FromIterator<(String, PyValue)> for PyMap {
    fn from_iter<I: IntoIterator<Item = (String, PyValue)>>(iter: I) -> PyMap {
        let mut m = PyMap::new();
        for (k, v) in iter {
            m.insert(k, v);
        }
        m
    }
}

impl PyValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            PyValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&PyMap> {
        match self {
            PyValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<PyValue>> {
        match self {
            PyValue::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            PyValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, PyValue::Null)
    }

    /// `d.get(key)` on a dict; None for anything else.
    pub fn get(&self, key: &str) -> Option<&PyValue> {
        self.as_object().and_then(|m| m.get(key))
    }

    /// Test support: the `PyValue` of an in-memory serde_json value (a
    /// `json!` literal, a vector file). Production values come from
    /// `py_json_loads` only. None past `MAX_DEPTH` levels.
    pub fn from_serde(v: &serde_json::Value) -> Option<PyValue> {
        from_serde_at(v, 1)
    }
}

fn from_serde_at(v: &serde_json::Value, depth: usize) -> Option<PyValue> {
    use serde_json::Value;
    let deeper = depth.checked_add(1)?;
    Some(match v {
        Value::Null => PyValue::Null,
        Value::Bool(b) => PyValue::Bool(*b),
        Value::Number(n) if n.is_f64() => PyValue::Float(n.as_f64()?),
        Value::Number(n) => PyValue::Int(n.to_string()),
        Value::String(s) => PyValue::String(s.clone()),
        Value::Array(_) | Value::Object(_) if depth > MAX_DEPTH => return None,
        Value::Array(a) => PyValue::Array(
            a.iter()
                .map(|x| from_serde_at(x, deeper))
                .collect::<Option<_>>()?,
        ),
        Value::Object(m) => PyValue::Object(
            m.iter()
                .map(|(k, x)| Some((k.clone(), from_serde_at(x, deeper)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

/// Why a JSON text could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    /// Python refuses it too: `str(e)` of its exception, exactly.
    Python(String),
    /// Python accepts it; this gate refuses it (fail closed).
    Unsupported(&'static str),
}

/// `bytes.decode("utf-8")` (strict): the text, or `str(UnicodeDecodeError)`.
/// Python's TextIOWrapper decodes a whole-file `read()` in one call, so
/// positions are byte offsets in the file.
pub fn py_decode_utf8(bytes: &[u8]) -> Result<String, String> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Ok(text.to_string()),
        Err(e) => {
            let start = e.valid_up_to();
            let (len, reason) = match e.error_len() {
                Some(n) => {
                    let lead = bytes.get(start).copied().unwrap_or_default();
                    let bad_lead = (0x80..=0xc1).contains(&lead) || lead >= 0xf5;
                    let reason = if n == 1 && bad_lead {
                        "invalid start byte"
                    } else {
                        "invalid continuation byte"
                    };
                    (n, reason)
                }
                None => (bytes.len().saturating_sub(start), "unexpected end of data"),
            };
            if len <= 1 {
                let b = bytes.get(start).copied().unwrap_or_default();
                Err(format!(
                    "'utf-8' codec can't decode byte 0x{b:02x} in position {start}: {reason}"
                ))
            } else {
                let end = start.saturating_add(len).saturating_sub(1);
                Err(format!(
                    "'utf-8' codec can't decode bytes in position {start}-{end}: {reason}"
                ))
            }
        }
    }
}

/// Text mode's universal newlines: `\r\n` and a lone `\r` become `\n`.
pub fn py_translate_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// `json.dumps(s, ensure_ascii=False)` for a `str` (`_json`'s
/// `c_encode_basestring`): `"` and `\` backslash-escaped, `\n` `\r` `\t`
/// `\b` `\f` by name, every other code point below U+0020 as `\u00XX`
/// (lowercase hex), everything else as is. The only JSON serialiser of
/// `src/` besides serde_json's test-side use (the opened log's lines).
pub fn py_json_dumps_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// What a successful scan saw that this gate refuses.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Seen {
    constant: bool,
    lone_surrogate: bool,
    max_depth: usize,
}

/// `JSONDecodeError(msg, doc, pos)`'s text.
fn decode_error(s: &[char], msg: &str, pos: usize) -> String {
    let before = s.get(..pos).unwrap_or(s);
    let lineno = before
        .iter()
        .filter(|&&c| c == '\n')
        .count()
        .saturating_add(1);
    let colno = match before.iter().rposition(|&c| c == '\n') {
        Some(nl) => pos.saturating_sub(nl),
        None => pos.saturating_add(1),
    };
    format!("{msg}: line {lineno} column {colno} (char {pos})")
}

fn at(s: &[char], i: usize) -> Option<char> {
    s.get(i).copied()
}

fn is_ws(c: Option<char>) -> bool {
    matches!(c, Some(' ' | '\t' | '\n' | '\r'))
}

fn skip_ws(s: &[char], mut i: usize) -> usize {
    while is_ws(at(s, i)) {
        i = i.saturating_add(1);
    }
    i
}

fn is_digit(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_digit())
}

/// `s[i..]` starts with `word` (the C scanner's `idx + n - 1 < length`).
fn has_word(s: &[char], i: usize, word: &str) -> bool {
    let n = word.chars().count();
    i.checked_add(n).is_some_and(|end| end <= s.len())
        && word
            .chars()
            .enumerate()
            .all(|(k, w)| at(s, i.saturating_add(k)) == Some(w))
}

fn hex4(s: &[char], i: usize) -> Option<u32> {
    let mut v: u32 = 0;
    for k in 0..4 {
        let d = at(s, i.saturating_add(k))?.to_digit(16)?;
        v = v.checked_mul(16)?.checked_add(d)?;
    }
    Some(v)
}

/// `scanstring_unicode(pystr, end, strict=1)`: `end` is the index after
/// the opening quote; returns the decoded string and the index after the
/// closing quote. A lone surrogate is noted (and kept as U+FFFD).
fn scan_string(s: &[char], end: usize, seen: &mut Seen) -> Result<(String, usize), String> {
    let len = s.len();
    let begin = end.saturating_sub(1);
    let unterminated = || decode_error(s, "Unterminated string starting at", begin);
    let mut out = String::new();
    let mut end = end;
    loop {
        let mut next = end;
        let mut found = None;
        while next < len {
            let d = at(s, next).unwrap_or_default();
            if d == '"' || d == '\\' {
                found = Some(d);
                break;
            }
            if u32::from(d) <= 0x1f {
                return Err(decode_error(s, "Invalid control character at", next));
            }
            out.push(d);
            next = next.saturating_add(1);
        }
        match found {
            None => return Err(unterminated()),
            Some('"') => return Ok((out, next.saturating_add(1))),
            Some(_) => {}
        }
        // A backslash at `next`.
        next = next.saturating_add(1);
        if next >= len {
            return Err(unterminated());
        }
        let c = at(s, next).unwrap_or_default();
        if c != 'u' {
            end = next.saturating_add(1);
            let decoded = match c {
                '"' => '"',
                '\\' => '\\',
                '/' => '/',
                'b' => '\u{8}',
                'f' => '\u{c}',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                _ => return Err(decode_error(s, "Invalid \\escape", end.saturating_sub(2))),
            };
            out.push(decoded);
            continue;
        }
        let u_pos = next;
        next = next.saturating_add(1);
        end = next.saturating_add(4);
        if end > len {
            return Err(decode_error(s, "Invalid \\uXXXX escape", u_pos));
        }
        let Some(mut u) = hex4(s, next) else {
            return Err(decode_error(s, "Invalid \\uXXXX escape", u_pos));
        };
        if (0xd800..=0xdbff).contains(&u)
            && end.saturating_add(6) < len
            && at(s, end) == Some('\\')
            && at(s, end.saturating_add(1)) == Some('u')
        {
            let Some(u2) = hex4(s, end.saturating_add(2)) else {
                return Err(decode_error(
                    s,
                    "Invalid \\uXXXX escape",
                    end.saturating_add(1),
                ));
            };
            if (0xdc00..=0xdfff).contains(&u2) {
                let hi = u.saturating_sub(0xd800);
                let lo = u2.saturating_sub(0xdc00);
                u = hi
                    .checked_shl(10)
                    .map(|h| h | lo)
                    .and_then(|v| v.checked_add(0x10000))
                    .unwrap_or(0xfffd);
                end = end.saturating_add(6);
            }
        }
        match char::from_u32(u) {
            Some(ch) => out.push(ch),
            None => {
                seen.lone_surrogate = true;
                out.push('\u{fffd}');
            }
        }
    }
}

/// `_match_number_unicode`: Err(None) = StopIteration at `start`.
fn scan_number(s: &[char], start: usize) -> Result<(PyValue, usize), Option<String>> {
    let len = s.len();
    let end_idx = len.saturating_sub(1);
    let mut idx = start;
    let negative = at(s, idx) == Some('-');
    if negative {
        idx = idx.saturating_add(1);
        if idx > end_idx || len == 0 {
            return Err(None);
        }
    }
    match at(s, idx) {
        Some('1'..='9') => {
            idx = idx.saturating_add(1);
            while idx <= end_idx && is_digit(at(s, idx)) {
                idx = idx.saturating_add(1);
            }
        }
        Some('0') => idx = idx.saturating_add(1),
        _ => return Err(None),
    }
    let mut is_float = false;
    if idx < end_idx && at(s, idx) == Some('.') && is_digit(at(s, idx.saturating_add(1))) {
        is_float = true;
        idx = idx.saturating_add(2);
        while idx <= end_idx && is_digit(at(s, idx)) {
            idx = idx.saturating_add(1);
        }
    }
    if idx < end_idx && matches!(at(s, idx), Some('e' | 'E')) {
        let e_start = idx;
        idx = idx.saturating_add(1);
        if idx < end_idx && matches!(at(s, idx), Some('-' | '+')) {
            idx = idx.saturating_add(1);
        }
        while idx <= end_idx && is_digit(at(s, idx)) {
            idx = idx.saturating_add(1);
        }
        if is_digit(at(s, idx.saturating_sub(1))) {
            is_float = true;
        } else {
            idx = e_start;
        }
    }
    let text: String = s.get(start..idx).unwrap_or_default().iter().collect();
    if is_float {
        // float(text): every JSON float text parses; correctly rounded.
        let f = text.parse::<f64>().map_err(|_| None)?;
        return Ok((PyValue::Float(f), idx));
    }
    let digits = idx
        .saturating_sub(start)
        .saturating_sub(usize::from(negative));
    if digits > INT_MAX_STR_DIGITS {
        return Err(Some(format!(
            "Exceeds the limit ({INT_MAX_STR_DIGITS} digits) for integer string conversion: \
             value has {digits} digits; use sys.set_int_max_str_digits() to increase the limit"
        )));
    }
    let text = if text == "-0" { "0".to_string() } else { text };
    Ok((PyValue::Int(text), idx))
}

/// An open container within `MAX_DEPTH`.
struct Frame {
    object: bool,
    items: Vec<PyValue>,
    map: PyMap,
    key: Option<String>,
    /// The first key seen twice in this object (unique-keys mode).
    dup: Option<String>,
}

/// The open containers. Past `MAX_DEPTH` only each container's kind is
/// kept (one byte; the document is refused anyway), so no deep value is
/// built and a 100000-deep file costs little memory.
#[derive(Default)]
struct Stack {
    frames: Vec<Frame>,
    deep: Vec<bool>,
}

impl Stack {
    fn depth(&self) -> usize {
        self.frames.len().saturating_add(self.deep.len())
    }

    /// The innermost container is an object (None: no container open).
    fn top_object(&self) -> Option<bool> {
        match self.deep.last() {
            Some(&object) => Some(object),
            None => self.frames.last().map(|f| f.object),
        }
    }

    fn open(&mut self, object: bool) {
        if !self.deep.is_empty() || self.frames.len() >= MAX_DEPTH {
            self.deep.push(object);
        } else {
            self.frames.push(Frame {
                object,
                items: Vec::new(),
                map: PyMap::new(),
                key: None,
                dup: None,
            });
        }
    }

    fn set_key(&mut self, key: String) {
        if self.deep.is_empty() {
            if let Some(frame) = self.frames.last_mut() {
                frame.key = Some(key);
            }
        }
    }

    fn add(&mut self, v: PyValue) {
        if !self.deep.is_empty() {
            return;
        }
        if let Some(frame) = self.frames.last_mut() {
            if frame.object {
                let key = frame.key.take().unwrap_or_default();
                if frame.dup.is_none() && frame.map.contains_key(&key) {
                    frame.dup = Some(key.clone());
                }
                frame.map.insert(key, v);
            } else {
                frame.items.push(v);
            }
        }
    }

    /// Close the innermost container: its value. With `unique`, an object
    /// that holds a key twice is `object_pairs_hook`'s `ValueError`
    /// (`duplicate key 'k'`, the first key seen again), raised as the
    /// object closes — after every error inside it, before any later one.
    fn close_checked(&mut self, unique: bool) -> Result<PyValue, String> {
        if unique && self.deep.is_empty() {
            if let Some(Frame { dup: Some(k), .. }) = self.frames.last() {
                return Err(format!("duplicate key {}", crate::pyfmt::py_repr_str(k)));
            }
        }
        Ok(self.close())
    }

    /// Close the innermost container: its value.
    fn close(&mut self) -> PyValue {
        if self.deep.pop().is_some() {
            return PyValue::Null;
        }
        match self.frames.pop() {
            Some(f) if f.object => PyValue::Object(f.map),
            Some(f) => PyValue::Array(f.items),
            None => PyValue::Null,
        }
    }
}

/// After `{` (and whitespace) or `,`: a key, `:` and whitespace; returns
/// the key and where the value starts.
fn scan_key(s: &[char], idx: usize, seen: &mut Seen) -> Result<(String, usize), String> {
    if at(s, idx) != Some('"') {
        return Err(decode_error(
            s,
            "Expecting property name enclosed in double quotes",
            idx,
        ));
    }
    let (key, idx) = scan_string(s, idx.saturating_add(1), seen)?;
    let idx = skip_ws(s, idx);
    if at(s, idx) != Some(':') {
        return Err(decode_error(s, "Expecting ':' delimiter", idx));
    }
    Ok((key, skip_ws(s, idx.saturating_add(1))))
}

/// `json.loads(text)`: the value, or why it fails as a `JsonError`.
///
/// A text that fails after nesting deeper than `MAX_DEPTH` is
/// `Unsupported(DEPTH_INVALID_UNSUPPORTED)`, never Python's syntax text
/// (fix round 2, N1): CPython's scanner recurses on every `[` / `{`, so
/// past its own limit (~7000 levels, host-dependent) it raises
/// RecursionError on the way down, before it reaches the syntax error, and
/// several of group-gate.py's loaders catch only ValueError. Refusing every
/// such text keeps this gate equal or stricter: up to `MAX_DEPTH` the error
/// is Python's ValueError exactly (the same prefix was scanned), past it
/// this gate refuses whatever Python does (ValueError below its limit,
/// RecursionError above).
fn scan(s: &[char], unique: bool) -> Result<(PyValue, Seen), (JsonError, usize)> {
    let mut seen = Seen::default();
    match scan_inner(s, unique, &mut seen) {
        Ok(v) => Ok((v, seen)),
        Err(_) if seen.max_depth > MAX_DEPTH => Err((
            JsonError::Unsupported(DEPTH_INVALID_UNSUPPORTED),
            seen.max_depth,
        )),
        Err(msg) => Err((JsonError::Python(msg), seen.max_depth)),
    }
}

fn scan_inner(s: &[char], unique: bool, seen: &mut Seen) -> Result<PyValue, String> {
    if at(s, 0) == Some('\u{feff}') {
        return Err(decode_error(
            s,
            "Unexpected UTF-8 BOM (decode using utf-8-sig)",
            0,
        ));
    }
    let len = s.len();
    let mut stack = Stack::default();
    let mut idx = skip_ws(s, 0);
    'value: loop {
        // scan_once at idx: a complete value, or open a container.
        let expecting = |i: usize| decode_error(s, "Expecting value", i);
        let mut value = match at(s, idx) {
            None => return Err(expecting(idx)),
            Some('"') => {
                let (text, next) = scan_string(s, idx.saturating_add(1), seen)?;
                idx = next;
                PyValue::String(text)
            }
            Some(open @ ('{' | '[')) => {
                let object = open == '{';
                let close = if object { '}' } else { ']' };
                idx = skip_ws(s, idx.saturating_add(1));
                stack.open(object);
                seen.max_depth = seen.max_depth.max(stack.depth());
                if at(s, idx) == Some(close) {
                    idx = idx.saturating_add(1);
                    stack.close_checked(unique)?
                } else {
                    if object {
                        let (key, next) = scan_key(s, idx, seen)?;
                        stack.set_key(key);
                        idx = next;
                    }
                    continue 'value;
                }
            }
            Some(c) => {
                let word = match c {
                    'n' => Some(("null", PyValue::Null)),
                    't' => Some(("true", PyValue::Bool(true))),
                    'f' => Some(("false", PyValue::Bool(false))),
                    'N' => Some(("NaN", PyValue::Float(f64::NAN))),
                    'I' => Some(("Infinity", PyValue::Float(f64::INFINITY))),
                    '-' => Some(("-Infinity", PyValue::Float(f64::NEG_INFINITY))),
                    _ => None,
                };
                match word.filter(|(w, _)| has_word(s, idx, w)) {
                    Some((w, v)) => {
                        if matches!(c, 'N' | 'I' | '-') {
                            seen.constant = true;
                        }
                        idx = idx.saturating_add(w.len());
                        v
                    }
                    None => match scan_number(s, idx) {
                        Ok((v, next)) => {
                            idx = next;
                            v
                        }
                        Err(None) => return Err(expecting(idx)),
                        Err(Some(msg)) => return Err(msg),
                    },
                }
            }
        };
        // After a value: attach it, close containers or move on.
        loop {
            let Some(object) = stack.top_object() else {
                idx = skip_ws(s, idx);
                if idx != len {
                    return Err(decode_error(s, "Extra data", idx));
                }
                return Ok(value);
            };
            stack.add(value);
            let (close, trailing) = if object {
                ('}', "Illegal trailing comma before end of object")
            } else {
                (']', "Illegal trailing comma before end of array")
            };
            idx = skip_ws(s, idx);
            if at(s, idx) == Some(close) {
                idx = idx.saturating_add(1);
                value = stack.close_checked(unique)?;
                continue;
            }
            if at(s, idx) != Some(',') {
                return Err(decode_error(s, "Expecting ',' delimiter", idx));
            }
            let comma = idx;
            idx = skip_ws(s, idx.saturating_add(1));
            if at(s, idx) == Some(close) {
                return Err(decode_error(s, trailing, comma));
            }
            if object {
                let (key, next) = scan_key(s, idx, seen)?;
                idx = next;
                stack.set_key(key);
            }
            continue 'value;
        }
    }
}

/// `json.loads(text)` for a `str`.
pub fn py_json_loads(text: &str) -> Result<PyValue, JsonError> {
    loads(text, false)
}

/// `json.loads(text)` for a `str`, `NaN` / `Infinity` / `-Infinity` kept
/// as floats (for a reader that checks `math.isfinite` itself: the CRL
/// order state). A lone surrogate escape and deep nesting are still
/// `Unsupported`.
pub fn py_json_loads_with_constants(text: &str) -> Result<PyValue, JsonError> {
    let chars: Vec<char> = text.chars().collect();
    let (value, seen) = scan(&chars, false).map_err(|(e, _)| e)?;
    if seen.lone_surrogate {
        return Err(JsonError::Unsupported("a lone surrogate escape"));
    }
    if seen.max_depth > MAX_DEPTH {
        return Err(JsonError::Unsupported(DEPTH_UNSUPPORTED));
    }
    Ok(value)
}

/// `json.loads(text, object_pairs_hook=h)` where `h` raises
/// `ValueError(f"duplicate key {k!r}")` on a key seen twice in one object
/// (group-gate.py's `_vpn_pairs`); the hook's error is `JsonError::Python`.
pub fn py_json_loads_unique_keys(text: &str) -> Result<PyValue, JsonError> {
    loads(text, true)
}

/// `py_json_load_bytes` with `py_json_loads_unique_keys`.
pub fn py_json_load_bytes_unique_keys(bytes: &[u8]) -> Result<PyValue, JsonError> {
    let text = py_decode_utf8(bytes).map_err(JsonError::Python)?;
    py_json_loads_unique_keys(&py_translate_newlines(&text))
}

fn loads(text: &str, unique: bool) -> Result<PyValue, JsonError> {
    loads_depth(text, unique).0
}

/// `loads`, and the deepest nesting the scan reached (where it failed, for
/// a text json.loads refuses).
fn loads_depth(text: &str, unique: bool) -> (Result<PyValue, JsonError>, usize) {
    let chars: Vec<char> = text.chars().collect();
    let (value, seen) = match scan(&chars, unique) {
        Ok(r) => r,
        Err((e, depth)) => return (Err(e), depth),
    };
    let depth = seen.max_depth;
    // json.loads accepted the text; refuse what this gate doesn't serve.
    if seen.constant {
        return (Err(JsonError::Unsupported("NaN or Infinity")), depth);
    }
    if seen.lone_surrogate {
        return (
            Err(JsonError::Unsupported("a lone surrogate escape")),
            depth,
        );
    }
    if depth > MAX_DEPTH {
        return (Err(JsonError::Unsupported(DEPTH_UNSUPPORTED)), depth);
    }
    (Ok(value), depth)
}

/// `loads`, but a value whose lone surrogate escapes became U+FFFD is
/// kept, with the flag saying so (NaN / Infinity and deep nesting are
/// still Unsupported); and the deepest nesting reached.
fn loads_marked(text: &str, unique: bool) -> (Result<(PyValue, bool), JsonError>, usize) {
    let chars: Vec<char> = text.chars().collect();
    let (value, seen) = match scan(&chars, unique) {
        Ok(r) => r,
        Err((e, depth)) => return (Err(e), depth),
    };
    let depth = seen.max_depth;
    // json.loads accepted the text; refuse what this gate doesn't serve.
    if seen.constant {
        return (Err(JsonError::Unsupported("NaN or Infinity")), depth);
    }
    if depth > MAX_DEPTH {
        return (Err(JsonError::Unsupported(DEPTH_UNSUPPORTED)), depth);
    }
    (Ok((value, seen.lone_surrogate)), depth)
}

/// `json.load(open(path))` minus the open: the file's bytes decoded as
/// strict UTF-8 with universal newlines, then `json.loads`. A decode
/// error is `str(UnicodeDecodeError)` (a `ValueError`, like
/// `JSONDecodeError`).
pub fn py_json_load_bytes(bytes: &[u8]) -> Result<PyValue, JsonError> {
    py_json_load_bytes_depth(bytes).0
}

/// `py_json_load_bytes`, and the deepest nesting the scan reached (0 for a
/// decode error): a reader whose Python twin lets RecursionError through
/// (`load_portal_apps`) compares it with `PY_NESTING_FLOOR`.
pub fn py_json_load_bytes_depth(bytes: &[u8]) -> (Result<PyValue, JsonError>, usize) {
    match py_decode_utf8(bytes) {
        Ok(text) => loads_depth(&py_translate_newlines(&text), false),
        Err(e) => (Err(JsonError::Python(e)), 0),
    }
}

/// What `json.loads(b)` for `bytes` read (see `py_json_loads_bytes_marked`).
#[derive(Debug, Clone, PartialEq)]
pub struct BytesValue {
    /// The value, every surrogate code point of the decoded text replaced
    /// by U+FFFD (so exact only when `surrogates` is false).
    pub value: PyValue,
    /// The decoded text held a surrogate code point (`surrogatepass`):
    /// Python's value has a lone surrogate in some `str`.
    pub surrogates: bool,
}

/// `json.loads(b)` for `bytes` (json/__init__.py): `detect_encoding(b)`
/// (UTF-32 / UTF-16 BOM, UTF-8 BOM → utf-8-sig, else by the zero bytes
/// among the first four, else UTF-8), `b.decode(enc, 'surrogatepass')`,
/// then the decoder WITHOUT the str path's BOM check. A decode error is
/// `JsonError::Python` (a `UnicodeDecodeError` is a `ValueError`; the
/// text isn't Python's). Surrogate code points the codec lets through can't
/// be in a Rust `String`: each becomes U+FFFD, which the scanner treats
/// exactly like any other non-structural character (inside a string a
/// literal, outside one an error), so acceptance and the value's shape are
/// Python's; `surrogates` says the value isn't exact.
pub fn py_json_loads_bytes_marked(bytes: &[u8]) -> Result<BytesValue, JsonError> {
    py_json_loads_bytes_marked_depth(bytes).0
}

/// `py_json_loads_bytes_marked`, and the deepest nesting the scan reached
/// (0 for a decode error): the log port compares it with
/// `PY_NESTING_FLOOR` (its `_lines` lets RecursionError through).
pub fn py_json_loads_bytes_marked_depth(bytes: &[u8]) -> (Result<BytesValue, JsonError>, usize) {
    let Ok((text, raw_surrogates)) = py_detect_decode(bytes) else {
        return (
            Err(JsonError::Python(
                "bytes not decodable in the detected encoding".to_string(),
            )),
            0,
        );
    };
    let (res, depth) = loads_marked(&text, false);
    (
        res.map(|(value, escaped_surrogates)| BytesValue {
            value,
            surrogates: raw_surrogates || escaped_surrogates,
        }),
        depth,
    )
}

/// `json.loads(b)` for `bytes`: a value holding a lone surrogate is
/// `JsonError::Unsupported` (Python accepts it).
pub fn py_json_loads_bytes(bytes: &[u8]) -> Result<PyValue, JsonError> {
    let v = py_json_loads_bytes_marked(bytes)?;
    if v.surrogates {
        return Err(JsonError::Unsupported("a lone surrogate"));
    }
    Ok(v.value)
}

const PLACEHOLDER: char = '\u{fffd}';

/// `b.decode(json.detect_encoding(b), 'surrogatepass')`: (text with
/// surrogates as U+FFFD, any surrogate seen) or Err = UnicodeDecodeError.
fn py_detect_decode(b: &[u8]) -> Result<(String, bool), ()> {
    let at = |i: usize| b.get(i).copied().unwrap_or_default();
    if b.starts_with(b"\x00\x00\xfe\xff") {
        return decode_utf32(b.get(4..).unwrap_or_default(), true);
    }
    if b.starts_with(b"\xff\xfe\x00\x00") {
        return decode_utf32(b.get(4..).unwrap_or_default(), false);
    }
    if b.starts_with(b"\xfe\xff") {
        return decode_utf16(b.get(2..).unwrap_or_default(), true);
    }
    if b.starts_with(b"\xff\xfe") {
        return decode_utf16(b.get(2..).unwrap_or_default(), false);
    }
    if let Some(rest) = b.strip_prefix(b"\xef\xbb\xbf") {
        return decode_utf8_surrogatepass(rest);
    }
    if b.len() >= 4 {
        if at(0) == 0 {
            return if at(1) != 0 {
                decode_utf16(b, true)
            } else {
                decode_utf32(b, true)
            };
        }
        if at(1) == 0 {
            return if at(2) != 0 || at(3) != 0 {
                decode_utf16(b, false)
            } else {
                decode_utf32(b, false)
            };
        }
    } else if b.len() == 2 {
        if at(0) == 0 {
            return decode_utf16(b, true);
        }
        if at(1) == 0 {
            return decode_utf16(b, false);
        }
    }
    decode_utf8_surrogatepass(b)
}

/// UTF-8 with `surrogatepass`: strict UTF-8 plus the three-byte encodings
/// of U+D800–U+DFFF (`ED A0..BF 80..BF`), CPython's handler's one test.
fn decode_utf8_surrogatepass(mut b: &[u8]) -> Result<(String, bool), ()> {
    let mut out = String::with_capacity(b.len());
    let mut surrogates = false;
    loop {
        match std::str::from_utf8(b) {
            Ok(s) => {
                out.push_str(s);
                return Ok((out, surrogates));
            }
            Err(e) => {
                let (good, rest) = b.split_at(e.valid_up_to());
                out.push_str(std::str::from_utf8(good).map_err(|_| ())?);
                match rest {
                    [0xed, b1, b2, tail @ ..]
                        if (0xa0..=0xbf).contains(b1) && (0x80..=0xbf).contains(b2) =>
                    {
                        out.push(PLACEHOLDER);
                        surrogates = true;
                        b = tail;
                    }
                    _ => return Err(()),
                }
            }
        }
    }
}

/// UTF-16 (BE / LE) with `surrogatepass`: an odd byte count is an error;
/// a lone surrogate passes.
fn decode_utf16(b: &[u8], be: bool) -> Result<(String, bool), ()> {
    let (pairs, odd) = b.as_chunks::<2>();
    if !odd.is_empty() {
        return Err(());
    }
    let units = pairs.iter().map(|&a| {
        if be {
            u16::from_be_bytes(a)
        } else {
            u16::from_le_bytes(a)
        }
    });
    let mut out = String::with_capacity(b.len());
    let mut surrogates = false;
    for r in char::decode_utf16(units) {
        match r {
            Ok(c) => out.push(c),
            Err(_) => {
                out.push(PLACEHOLDER);
                surrogates = true;
            }
        }
    }
    Ok((out, surrogates))
}

/// UTF-32 (BE / LE) with `surrogatepass`: a length not a multiple of 4 or
/// a unit past U+10FFFF is an error; a surrogate unit passes.
fn decode_utf32(b: &[u8], be: bool) -> Result<(String, bool), ()> {
    let (quads, rest) = b.as_chunks::<4>();
    if !rest.is_empty() {
        return Err(());
    }
    let mut out = String::with_capacity(b.len());
    let mut surrogates = false;
    for &a in quads {
        let u = if be {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        };
        if (0xd800..=0xdfff).contains(&u) {
            out.push(PLACEHOLDER);
            surrogates = true;
        } else {
            out.push(char::from_u32(u).ok_or(())?);
        }
    }
    Ok((out, surrogates))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )]
    use super::*;
    use crate::pyfmt::py_repr_value;

    fn err(text: &str) -> String {
        match py_json_loads(text) {
            Err(JsonError::Python(m)) => m,
            other => panic!("{text:?}: {other:?}"),
        }
    }

    #[test]
    fn python_messages() {
        assert_eq!(err(""), "Expecting value: line 1 column 1 (char 0)");
        assert_eq!(
            err("{\"a\":1,}"),
            "Illegal trailing comma before end of object: line 1 column 7 (char 6)"
        );
        assert_eq!(
            err("\"\\ud800\\u12\""),
            "Invalid \\uXXXX escape: line 1 column 9 (char 8)"
        );
        assert_eq!(
            err("{\"a\":1}\n\nx"),
            "Extra data: line 3 column 1 (char 9)"
        );
    }

    #[test]
    fn unsupported() {
        for t in ["NaN", "[-Infinity]", "\"\\udc00\"", "\"\\ud800x\""] {
            assert!(
                matches!(py_json_loads(t), Err(JsonError::Unsupported(_))),
                "{t}"
            );
        }
        let deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
        assert!(matches!(
            py_json_loads(&deep),
            Err(JsonError::Unsupported(_))
        ));
        let ok = format!("{}{}", "[".repeat(127), "]".repeat(127));
        assert!(py_json_loads(&ok).is_ok());
        // A million levels: no stack overflow (nothing deep is built).
        let huge = format!("{}{}", "[".repeat(1_000_000), "]".repeat(1_000_000));
        assert!(matches!(
            py_json_loads(&huge),
            Err(JsonError::Unsupported(_))
        ));
        // Invalid after nesting past MAX_DEPTH: refused as too deep, never
        // Python's ValueError text (fix round 2, N1: Python's RecursionError
        // comes first past its own limit).
        let open = "[".repeat(1_000_000);
        assert_eq!(
            py_json_loads(&open),
            Err(JsonError::Unsupported(DEPTH_INVALID_UNSUPPORTED))
        );
        for (n, deep) in [(127, false), (128, true)] {
            for t in [
                "[".repeat(n),
                format!("{}x{}", "[".repeat(n), "]".repeat(n)),
                format!("{}{}}}", "[".repeat(n), "]".repeat(n - 1)),
                format!("{{\"users\": {}", "[".repeat(n - 1)),
            ] {
                let got = py_json_loads(&t);
                if deep {
                    assert_eq!(got, Err(JsonError::Unsupported(DEPTH_INVALID_UNSUPPORTED)));
                } else {
                    assert!(matches!(got, Err(JsonError::Python(_))), "{n}");
                }
            }
        }
    }

    #[test]
    fn values_are_pythons() {
        let v = py_json_loads(
            r#"[1e400, -0, -0.0, 123456789012345678901234567890, "\u00e9\ud83d\ude00\n", {"a": 1, "b": 2, "a": 3}, 1e-400, 7e0]"#,
        )
        .unwrap();
        assert_eq!(
            py_repr_value(&v),
            "[inf, 0, -0.0, 123456789012345678901234567890, 'é😀\\n', {'a': 3, 'b': 2}, 0.0, 7.0]"
        );
        // serde_json's arbitrary_precision key is an ordinary dict here.
        for text in [
            r#"{"$serde_json::private::Number": "7"}"#,
            r#"{"$serde_json::private::\u004eumber": "7"}"#,
        ] {
            let v = py_json_loads(text).unwrap();
            assert_eq!(py_repr_value(&v), "{'$serde_json::private::Number': '7'}");
        }
    }
}
