//! Reading a JSON file the way group-gate.py does: `open(path)` in text
//! mode (strict UTF-8, universal newlines) then `json.load(f)` (CPython's
//! C scanner, `_json.c`), with Python's exact error texts.
//!
//! serde_json builds the value; an iterative scanner that mirrors
//! CPython's decoder runs first and decides acceptance and the message:
//!
//! - a document `json.loads` refuses → `JsonError::Python(str(e))`, the
//!   `JSONDecodeError` / `ValueError` text (`Expecting value: line 1
//!   column 1 (char 0)`, the 4300-digit int limit, the UTF-8 BOM);
//! - a document `json.loads` accepts but serde_json can't hold →
//!   `JsonError::Unsupported`: `NaN` / `Infinity` / `-Infinity`, a lone
//!   surrogate escape (`"\ud800"`), nesting deeper than serde_json's 127
//!   levels. Every caller treats that as unreadable (fail closed; Python
//!   would have accepted the document — PORTING.md).
//!
//! No recursion: the scanner keeps an explicit stack.

use serde_json::Value;

/// serde_json's parser refuses documents nested deeper than this.
pub const SERDE_MAX_DEPTH: usize = 127;
/// `sys.get_int_max_str_digits()`'s default.
pub const INT_MAX_STR_DIGITS: usize = 4300;

/// Why a JSON text could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    /// Python refuses it too: `str(e)` of its exception, exactly.
    Python(String),
    /// Python accepts it; Rust can't represent it (refused, fail closed).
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

/// What a successful scan saw that serde_json can't hold.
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

/// `s[i..]` starts with `word` and the C scanner's length test
/// (`idx + len(word) - 1 < length`) holds.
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
/// the opening quote; returns the index after the closing quote.
fn scan_string(s: &[char], end: usize, seen: &mut Seen) -> Result<usize, String> {
    let len = s.len();
    let begin = end.saturating_sub(1);
    let unterminated = || decode_error(s, "Unterminated string starting at", begin);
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
            if (d as u32) <= 0x1f {
                return Err(decode_error(s, "Invalid control character at", next));
            }
            next = next.saturating_add(1);
        }
        match found {
            None => return Err(unterminated()),
            Some('"') => return Ok(next.saturating_add(1)),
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
            if !matches!(c, '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't') {
                return Err(decode_error(s, "Invalid \\escape", end.saturating_sub(2)));
            }
            continue;
        }
        let u_pos = next;
        next = next.saturating_add(1);
        end = next.saturating_add(4);
        if end > len {
            return Err(decode_error(s, "Invalid \\uXXXX escape", u_pos));
        }
        let Some(u) = hex4(s, next) else {
            return Err(decode_error(s, "Invalid \\uXXXX escape", u_pos));
        };
        let mut lone = (0xd800..=0xdfff).contains(&u);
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
                lone = false;
                end = end.saturating_add(6);
            }
        }
        if lone {
            seen.lone_surrogate = true;
        }
    }
}

/// `_match_number_unicode`: Err(None) = StopIteration at `start`.
fn scan_number(s: &[char], start: usize) -> Result<usize, Option<String>> {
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
    if !is_float {
        let digits = idx
            .saturating_sub(start)
            .saturating_sub(usize::from(negative));
        if digits > INT_MAX_STR_DIGITS {
            return Err(Some(format!(
                "Exceeds the limit ({INT_MAX_STR_DIGITS} digits) for integer string conversion: \
                 value has {digits} digits; use sys.set_int_max_str_digits() to increase the limit"
            )));
        }
    }
    Ok(idx)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Frame {
    Array,
    Object,
}

/// After `{` (and whitespace) or `,`: a key, `:` and whitespace; returns
/// where the value starts.
fn scan_key(s: &[char], idx: usize, seen: &mut Seen) -> Result<usize, String> {
    if at(s, idx) != Some('"') {
        return Err(decode_error(
            s,
            "Expecting property name enclosed in double quotes",
            idx,
        ));
    }
    let idx = skip_ws(s, scan_string(s, idx.saturating_add(1), seen)?);
    if at(s, idx) != Some(':') {
        return Err(decode_error(s, "Expecting ':' delimiter", idx));
    }
    Ok(skip_ws(s, idx.saturating_add(1)))
}

/// `json.loads(text)`'s acceptance and error message, without building
/// the value.
fn scan(s: &[char]) -> Result<Seen, String> {
    let mut seen = Seen::default();
    if at(s, 0) == Some('\u{feff}') {
        return Err(decode_error(
            s,
            "Unexpected UTF-8 BOM (decode using utf-8-sig)",
            0,
        ));
    }
    let len = s.len();
    let mut stack: Vec<Frame> = Vec::new();
    let mut idx = skip_ws(s, 0);
    'value: loop {
        // scan_once at idx.
        let expecting = |i: usize| decode_error(s, "Expecting value", i);
        match at(s, idx) {
            None => return Err(expecting(idx)),
            Some('"') => idx = scan_string(s, idx.saturating_add(1), &mut seen)?,
            Some('{') => {
                idx = skip_ws(s, idx.saturating_add(1));
                if at(s, idx) == Some('}') {
                    idx = idx.saturating_add(1);
                } else {
                    stack.push(Frame::Object);
                    seen.max_depth = seen.max_depth.max(stack.len());
                    idx = scan_key(s, idx, &mut seen)?;
                    continue 'value;
                }
            }
            Some('[') => {
                idx = skip_ws(s, idx.saturating_add(1));
                if at(s, idx) == Some(']') {
                    idx = idx.saturating_add(1);
                } else {
                    stack.push(Frame::Array);
                    seen.max_depth = seen.max_depth.max(stack.len());
                    continue 'value;
                }
            }
            Some(c) => {
                let word = match c {
                    'n' => Some("null"),
                    't' => Some("true"),
                    'f' => Some("false"),
                    'N' => Some("NaN"),
                    'I' => Some("Infinity"),
                    '-' => Some("-Infinity"),
                    _ => None,
                };
                match word.filter(|w| has_word(s, idx, w)) {
                    Some(w) => {
                        if matches!(c, 'N' | 'I' | '-') {
                            seen.constant = true;
                        }
                        idx = idx.saturating_add(w.len());
                    }
                    None => match scan_number(s, idx) {
                        Ok(next) => idx = next,
                        Err(None) => return Err(expecting(idx)),
                        Err(Some(msg)) => return Err(msg),
                    },
                }
            }
        }
        // After a value: close containers or move to the next item.
        loop {
            let Some(&frame) = stack.last() else {
                idx = skip_ws(s, idx);
                if idx != len {
                    return Err(decode_error(s, "Extra data", idx));
                }
                return Ok(seen);
            };
            let (close, trailing) = match frame {
                Frame::Array => (']', "Illegal trailing comma before end of array"),
                Frame::Object => ('}', "Illegal trailing comma before end of object"),
            };
            idx = skip_ws(s, idx);
            if at(s, idx) == Some(close) {
                stack.pop();
                idx = idx.saturating_add(1);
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
            if frame == Frame::Object {
                idx = scan_key(s, idx, &mut seen)?;
            }
            continue 'value;
        }
    }
}

/// `json.loads(text)` for a `str`.
pub fn py_json_loads(text: &str) -> Result<Value, JsonError> {
    let chars: Vec<char> = text.chars().collect();
    let seen = scan(&chars).map_err(JsonError::Python)?;
    if seen.constant {
        return Err(JsonError::Unsupported("NaN or Infinity"));
    }
    if seen.lone_surrogate {
        return Err(JsonError::Unsupported("a lone surrogate escape"));
    }
    if seen.max_depth > SERDE_MAX_DEPTH {
        return Err(JsonError::Unsupported("nesting deeper than 127 levels"));
    }
    serde_json::from_str(text).map_err(|_| JsonError::Unsupported("serde_json refused it"))
}

/// `json.load(open(path))` minus the open: the file's bytes decoded as
/// strict UTF-8 with universal newlines, then `json.loads`. A decode
/// error is `str(UnicodeDecodeError)` (a `ValueError`, like
/// `JSONDecodeError`).
pub fn py_json_load_bytes(bytes: &[u8]) -> Result<Value, JsonError> {
    let text = py_decode_utf8(bytes).map_err(JsonError::Python)?;
    py_json_loads(&py_translate_newlines(&text))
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
        // A million levels: no stack overflow.
        let huge = "[".repeat(1_000_000);
        assert!(matches!(py_json_loads(&huge), Err(JsonError::Python(_))));
    }

    #[test]
    fn numbers_keep_their_text() {
        let v = py_json_loads("[1e400, -0, 123456789012345678901234567890]").unwrap();
        assert_eq!(
            crate::pyfmt::py_repr_value(&v),
            "[inf, 0, 123456789012345678901234567890]"
        );
    }
}
