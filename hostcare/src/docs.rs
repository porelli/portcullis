//! Contract §21's documents and their strict decoding (§21.1 "Reading any
//! §21 document", the check order of `testdata/contract/README.md`).
//!
//! Every document goes through [`decode`]: the size cap on the bytes, an
//! own strict parse (valid UTF-8, no lone-surrogate escape, duplicates kept
//! so they can be refused, number literals kept so `1.0` / `1e3` are never
//! integers and `1e999` is a value fault, not a parse fault), the key
//! passes over the whole tree (unknown in a closed object, duplicate
//! anywhere, missing, null), `v`, `crit` (§21.18), the typed decode in
//! struct order, the value and cross-field checks ([`Doc::validate`]) and
//! the clock checks ([`Doc::clock`]). The Hub's reader (`internal/hostcare`)
//! follows the same order; both are held to the shared vectors.
//!
//! §21.18 (compatibility within a major): a key this reader doesn't know is
//! ignored, except in a closed object (config's `operator`) or when the
//! document's top-level `crit` names it (`unknown_critical`). A decision
//! enum refuses a value it doesn't know; an informational one keeps it raw
//! ([`Open`]).
//!
//! The document types are only ever built from bytes by [`decode`]: they
//! derive `Serialize` (the status is written, settings may be), not
//! `Deserialize`. The settings content types ([`SettingsContent`],
//! [`StoredSettings`], …) also derive `Deserialize`, for `state.json`.
//!
//! The shared contract enums (ruling C4) live here, named after the
//! contract: carrier, runtime, reboot reasons, postpone reasons, check ids,
//! request kinds and states, freshness, …

use std::fmt;

use jiff::civil::{Date, DateTime};
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// §21.1's integer bound, 2^53 − 1.
pub const MAX_SAFE: u64 = 9_007_199_254_740_991;
/// §21.5's `ops` bound.
pub const MAX_OPS: usize = 256;
/// The parser's nesting bound; §21 documents nest 4 deep.
const MAX_DEPTH: usize = 32;
/// §21.1 clock checks: up to 5 min ahead (both bounds inclusive).
const FUTURE_SKEW: SignedDuration = SignedDuration::from_mins(5);
/// §21.1 clock checks: a running-ops `written_at` (and §21.7's `at`) up to
/// 10 min old.
const STALE_AFTER: SignedDuration = SignedDuration::from_mins(10);
/// The exact time shape of §21.1.
const TIME_FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";

// ---- errors -----------------------------------------------------------------

/// A §21 reader refusal. [`DocError::id`] is the contract's reader id (the
/// vectors' `why`). It carries no document bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DocError {
    /// Invalid UTF-8, or a lone-surrogate `\u` escape (`bad_utf8`).
    BadUtf8,
    /// `unknown_key`, at any depth.
    UnknownKey,
    /// `duplicate_key`, at any depth.
    DuplicateKey,
    /// `missing_key`, at any depth.
    MissingKey,
    /// `null_key`: a null where the contract allows none.
    NullKey,
    /// A non-whitespace byte after the document's value (`trailing_data`).
    TrailingData,
    /// Over the document's cap, trailing whitespace counted (`too_large`).
    TooLarge,
    /// `v` isn't `1`, or a status `version` fault (`bad_version`).
    BadVersion,
    /// A malformed time (`bad_time`); never a clock check.
    BadTime,
    /// A request's `at` or a running-ops `written_at` more than 5 min ahead.
    Future,
    /// A running-ops `written_at` more than 10 min old.
    Stale,
    /// Not JSON, or not a JSON object (`bad_json`: the contract has no id
    /// for a syntax fault; the Hub's reader uses the same one).
    Syntax,
    /// A value fault: the full id, `bad_<leaf key>` or the document's own
    /// (`bad_grace`, `duplicate_day`, `too_many_ops`, `bad_check_set`,
    /// `seq_not_newer`, …).
    Field(&'static str),
}

impl DocError {
    /// The contract's reader id.
    #[must_use]
    pub fn id(&self) -> &'static str {
        match self {
            DocError::BadUtf8 => "bad_utf8",
            DocError::UnknownKey => "unknown_key",
            DocError::DuplicateKey => "duplicate_key",
            DocError::MissingKey => "missing_key",
            DocError::NullKey => "null_key",
            DocError::TrailingData => "trailing_data",
            DocError::TooLarge => "too_large",
            DocError::BadVersion => "bad_version",
            DocError::BadTime => "bad_time",
            DocError::Future => "future",
            DocError::Stale => "stale",
            DocError::Syntax => "bad_json",
            DocError::Field(id) => id,
        }
    }
}

impl fmt::Display for DocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl std::error::Error for DocError {}

// ---- the parsed tree ----------------------------------------------------------

/// A parsed JSON value. Objects keep their keys in document order,
/// duplicates included; a number keeps its literal.
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    /// `null`.
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// A number, as written.
    Num(String),
    /// A string, escapes decoded.
    Str(String),
    /// An array.
    Arr(Vec<Node>),
    /// An object, in document order.
    Obj(Vec<(String, Node)>),
}

impl Node {
    /// The first value of `key` in an object, or `None`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Node> {
        match self {
            Node::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Node::Null)
    }
}

/// Steps 1–2 after the cap: valid UTF-8, the parse, JSON whitespace only
/// after the value.
fn parse_doc(bytes: &[u8]) -> Result<Node, DocError> {
    if std::str::from_utf8(bytes).is_err() {
        return Err(DocError::BadUtf8);
    }
    let mut p = Parser { b: bytes, i: 0 };
    let node = p.value(0)?;
    p.ws();
    if p.i < p.b.len() {
        return Err(DocError::TrailingData);
    }
    Ok(node)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn bump(&mut self) {
        self.i = self.i.saturating_add(1);
    }

    fn expect(&mut self, c: u8) -> Result<(), DocError> {
        if self.peek() == Some(c) {
            self.bump();
            Ok(())
        } else {
            Err(DocError::Syntax)
        }
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.bump();
        }
    }

    fn value(&mut self, depth: usize) -> Result<Node, DocError> {
        if depth > MAX_DEPTH {
            return Err(DocError::Syntax);
        }
        self.ws();
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Node::Str),
            Some(b't') => self.word(b"true", Node::Bool(true)),
            Some(b'f') => self.word(b"false", Node::Bool(false)),
            Some(b'n') => self.word(b"null", Node::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(DocError::Syntax),
        }
    }

    fn word(&mut self, word: &[u8], node: Node) -> Result<Node, DocError> {
        let end = self.i.checked_add(word.len()).ok_or(DocError::Syntax)?;
        if self.b.get(self.i..end) == Some(word) {
            self.i = end;
            Ok(node)
        } else {
            Err(DocError::Syntax)
        }
    }

    fn object(&mut self, depth: usize) -> Result<Node, DocError> {
        let inner = depth.checked_add(1).ok_or(DocError::Syntax)?;
        self.expect(b'{')?;
        let mut entries = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(Node::Obj(entries));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(DocError::Syntax);
            }
            let key = self.string()?;
            self.ws();
            self.expect(b':')?;
            let value = self.value(inner)?;
            entries.push((key, value));
            self.ws();
            match self.peek() {
                Some(b',') => self.bump(),
                Some(b'}') => {
                    self.bump();
                    return Ok(Node::Obj(entries));
                }
                _ => return Err(DocError::Syntax),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Node, DocError> {
        let inner = depth.checked_add(1).ok_or(DocError::Syntax)?;
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(Node::Arr(items));
        }
        loop {
            items.push(self.value(inner)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.bump(),
                Some(b']') => {
                    self.bump();
                    return Ok(Node::Arr(items));
                }
                _ => return Err(DocError::Syntax),
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, DocError> {
        let end = self.i.checked_add(4).ok_or(DocError::Syntax)?;
        let digits = self.b.get(self.i..end).ok_or(DocError::Syntax)?;
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(DocError::Syntax);
        }
        let text = std::str::from_utf8(digits).map_err(|_| DocError::Syntax)?;
        let unit = u16::from_str_radix(text, 16).map_err(|_| DocError::Syntax)?;
        self.i = end;
        Ok(unit)
    }

    /// A `\u` escape (after the `u`): a BMP character, or a high surrogate
    /// followed by `\u` and a low one. Anything else is `bad_utf8`.
    fn unicode_escape(&mut self, out: &mut String) -> Result<(), DocError> {
        let first = self.hex4()?;
        let units: Vec<u16> = match first {
            0xD800..=0xDBFF => {
                let end = self.i.checked_add(2).ok_or(DocError::BadUtf8)?;
                if self.b.get(self.i..end) != Some(b"\\u".as_slice()) {
                    return Err(DocError::BadUtf8);
                }
                self.i = end;
                let second = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&second) {
                    return Err(DocError::BadUtf8);
                }
                vec![first, second]
            }
            0xDC00..=0xDFFF => return Err(DocError::BadUtf8),
            _ => vec![first],
        };
        for c in char::decode_utf16(units) {
            out.push(c.map_err(|_| DocError::BadUtf8)?);
        }
        Ok(())
    }

    fn string(&mut self) -> Result<String, DocError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let start = self.i;
            while matches!(self.peek(), Some(c) if c != b'"' && c != b'\\' && c >= 0x20) {
                self.bump();
            }
            let run = self.b.get(start..self.i).ok_or(DocError::Syntax)?;
            out.push_str(std::str::from_utf8(run).map_err(|_| DocError::BadUtf8)?);
            match self.peek() {
                Some(b'"') => {
                    self.bump();
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.bump();
                    let esc = self.peek().ok_or(DocError::Syntax)?;
                    self.bump();
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => self.unicode_escape(&mut out)?,
                        _ => return Err(DocError::Syntax),
                    }
                }
                // End of input, or a raw control character.
                _ => return Err(DocError::Syntax),
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.bump();
        }
        self.i.saturating_sub(start)
    }

    fn number(&mut self) -> Result<Node, DocError> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.bump();
        }
        match self.peek() {
            Some(b'0') => self.bump(),
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(DocError::Syntax),
        }
        if self.peek() == Some(b'.') {
            self.bump();
            if self.digits() == 0 {
                return Err(DocError::Syntax);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            if self.digits() == 0 {
                return Err(DocError::Syntax);
            }
        }
        let lit = self.b.get(start..self.i).ok_or(DocError::Syntax)?;
        let lit = std::str::from_utf8(lit).map_err(|_| DocError::Syntax)?;
        Ok(Node::Num(lit.to_owned()))
    }
}

// ---- key passes and the typed decode ---------------------------------------

/// One key pass of step 3, run over the whole tree before the next.
/// Duplicates aren't a pass over the layout: [`has_duplicate`] checks every
/// object of the parsed tree, ignored values included (§21.18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pass {
    /// `unknown_key`, in a closed object only (§21.18 rule 3).
    Unknown,
    /// `missing_key`.
    Missing,
    /// `null_key`.
    Null,
}

/// A type's key layout, for the key passes. Leaves have none.
pub trait Shaped {
    /// Whether the key may be `null` (only `Option`).
    const NULLABLE: bool = false;

    /// Runs `pass` over `n` and below. A value of the wrong JSON type is
    /// left to the typed decode.
    fn check_keys(_n: &Node, _pass: Pass) -> Result<(), DocError> {
        Ok(())
    }

    /// Whether this reader knows the key `path` (a `crit` name split at
    /// its dots) below a value of this type: a leaf knows only the empty
    /// path, a list or an optional value its element's.
    fn knows(path: &[&str]) -> bool {
        path.is_empty()
    }
}

/// Whether any object in the tree holds a key twice (`duplicate_key`, at
/// any depth: also inside the values of ignored keys, where the readers'
/// parsers could otherwise disagree).
#[must_use]
pub fn has_duplicate(n: &Node) -> bool {
    match n {
        Node::Obj(entries) => {
            entries
                .iter()
                .enumerate()
                .any(|(i, (k, _))| entries.iter().take(i).any(|(earlier, _)| earlier == k))
                || entries.iter().any(|(_, v)| has_duplicate(v))
        }
        Node::Arr(items) => items.iter().any(has_duplicate),
        _ => false,
    }
}

/// §21.18's `crit` entry limit.
pub const MAX_CRIT: usize = 32;

/// A `crit` name: 1–8 keys joined by `.`, each `^[a-z][a-z0-9_]{0,63}$`.
fn crit_name(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() <= 8
        && parts.iter().all(|p| {
            pattern(
                p,
                |c| c.is_ascii_lowercase(),
                |c| is_lower_digit(c) || c == b'_',
                0,
                63,
            )
        })
}

/// §21.18's `crit` check (step 4a, after `v`): absent is fine; else a list
/// of 1–32 distinct names (`bad_crit`), each naming a key this reader knows
/// (`unknown_critical`).
fn check_crit<T: Shaped>(root: &Node) -> Result<(), DocError> {
    let Some(crit) = root.get("crit") else {
        return Ok(());
    };
    let bad = DocError::Field("bad_crit");
    let Node::Arr(items) = crit else {
        return Err(bad);
    };
    if items.is_empty() || items.len() > MAX_CRIT {
        return Err(bad);
    }
    let mut names: Vec<&str> = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Node::Str(s) if crit_name(s) && !names.contains(&s.as_str()) => names.push(s),
            _ => return Err(bad),
        }
    }
    for name in names {
        let path: Vec<&str> = name.split('.').collect();
        if !T::knows(&path) {
            return Err(DocError::Field("unknown_critical"));
        }
    }
    Ok(())
}

/// The typed decode of step 5: `id` is this value's fault id (the key's
/// `bad_<key>`, or the document's own id for it; an array's elements get
/// the array's).
pub trait FromNode: Sized {
    /// Decodes `n`, or fails with `id` (a time always with `bad_time`).
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError>;
}

/// The checks of one object for `pass`; `keys` are its `(name, nullable)`.
/// An unknown key is a fault only in a `closed` object (§21.18 rule 3);
/// elsewhere it is ignored (rule 2).
fn check_object(n: &Node, pass: Pass, keys: &[(&str, bool)], closed: bool) -> Result<(), DocError> {
    let Node::Obj(entries) = n else {
        return Ok(());
    };
    let fault = match pass {
        Pass::Unknown => (closed
            && entries
                .iter()
                .any(|(k, _)| !keys.iter().any(|(name, _)| name == k)))
        .then_some(DocError::UnknownKey),
        Pass::Missing => keys
            .iter()
            .any(|(name, _)| n.get(name).is_none())
            .then_some(DocError::MissingKey),
        Pass::Null => keys
            .iter()
            .any(|(name, nullable)| !nullable && n.get(name).is_some_and(Node::is_null))
            .then_some(DocError::NullKey),
    };
    fault.map_or(Ok(()), Err)
}

impl<T: Shaped> Shaped for Option<T> {
    const NULLABLE: bool = true;

    fn check_keys(n: &Node, pass: Pass) -> Result<(), DocError> {
        if n.is_null() {
            Ok(())
        } else {
            T::check_keys(n, pass)
        }
    }

    fn knows(path: &[&str]) -> bool {
        T::knows(path)
    }
}

impl<T: FromNode> FromNode for Option<T> {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        if n.is_null() {
            Ok(None)
        } else {
            T::from_node(n, id).map(Some)
        }
    }
}

impl<T: Shaped> Shaped for Vec<T> {
    fn check_keys(n: &Node, pass: Pass) -> Result<(), DocError> {
        if let Node::Arr(items) = n {
            for item in items {
                T::check_keys(item, pass)?;
            }
        }
        Ok(())
    }

    fn knows(path: &[&str]) -> bool {
        T::knows(path)
    }
}

impl<T: FromNode> FromNode for Vec<T> {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        match n {
            Node::Arr(items) => items.iter().map(|item| T::from_node(item, id)).collect(),
            _ => Err(DocError::Field(id)),
        }
    }
}

/// §21.1's integer rule: digits only (no sign, fraction or exponent),
/// 0 … 2^53 − 1.
fn int(n: &Node, id: &'static str) -> Result<u64, DocError> {
    match n {
        Node::Num(lit) if !lit.is_empty() && lit.bytes().all(|c| c.is_ascii_digit()) => lit
            .parse::<u64>()
            .ok()
            .filter(|v| *v <= MAX_SAFE)
            .ok_or(DocError::Field(id)),
        _ => Err(DocError::Field(id)),
    }
}

impl Shaped for u64 {}
impl FromNode for u64 {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        int(n, id)
    }
}

impl Shaped for u32 {}
impl FromNode for u32 {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        u32::try_from(int(n, id)?).map_err(|_| DocError::Field(id))
    }
}

impl Shaped for u16 {}
impl FromNode for u16 {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        u16::try_from(int(n, id)?).map_err(|_| DocError::Field(id))
    }
}

impl Shaped for bool {}
impl FromNode for bool {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        match n {
            Node::Bool(b) => Ok(*b),
            _ => Err(DocError::Field(id)),
        }
    }
}

impl Shaped for String {}
impl FromNode for String {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        match n {
            Node::Str(s) => Ok(s.clone()),
            _ => Err(DocError::Field(id)),
        }
    }
}

/// §21.1 "Numbers": a finite JSON number (a fraction or an exponent is
/// fine).
impl Shaped for f64 {}
impl FromNode for f64 {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        match n {
            Node::Num(lit) => lit
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite())
                .ok_or(DocError::Field(id)),
            _ => Err(DocError::Field(id)),
        }
    }
}

impl Shaped for Timestamp {}
impl FromNode for Timestamp {
    fn from_node(n: &Node, _id: &'static str) -> Result<Self, DocError> {
        match n {
            Node::Str(s) => parse_time(s).ok_or(DocError::BadTime),
            _ => Err(DocError::BadTime),
        }
    }
}

impl Shaped for Date {}
impl FromNode for Date {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        match n {
            Node::Str(s) => parse_date(s).ok_or(DocError::Field(id)),
            _ => Err(DocError::Field(id)),
        }
    }
}

/// A document's `"v": 1`. It is checked (step 4) before any value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct V1;

impl Shaped for V1 {}
impl FromNode for V1 {
    fn from_node(n: &Node, _id: &'static str) -> Result<Self, DocError> {
        match n {
            Node::Num(lit) if lit == "1" => Ok(V1),
            _ => Err(DocError::BadVersion),
        }
    }
}

impl Serialize for V1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(1)
    }
}

impl<'de> Deserialize<'de> for V1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match u8::deserialize(d)? {
            1 => Ok(V1),
            _ => Err(D::Error::custom("bad_version")),
        }
    }
}

/// A field's fault id: `bad_<key>`, or the one given.
macro_rules! field_id {
    ($f:ident) => {
        concat!("bad_", stringify!($f))
    };
    ($f:ident, $id:literal) => {
        $id
    };
}

/// A §21 object: the struct (keys = field names, in contract order), its
/// key layout and its typed decode. `field: Type => "id"` overrides the
/// fault id. A leading `closed;` makes it a closed object (§21.18 rule 3:
/// an unknown key in it is `unknown_key`); every other object ignores
/// unknown keys.
macro_rules! doc_struct {
    (
        closed;
        $(#[$m:meta])*
        pub struct $name:ident {
            $( $(#[$fm:meta])* $f:ident : $t:ty $(=> $id:literal)? ),* $(,)?
        }
    ) => {
        doc_struct! { @impl true; $(#[$m])* pub struct $name { $( $(#[$fm])* $f : $t $(=> $id)? ),* } }
    };
    (
        $(#[$m:meta])*
        pub struct $name:ident {
            $( $(#[$fm:meta])* $f:ident : $t:ty $(=> $id:literal)? ),* $(,)?
        }
    ) => {
        doc_struct! { @impl false; $(#[$m])* pub struct $name { $( $(#[$fm])* $f : $t $(=> $id)? ),* } }
    };
    (
        @impl $closed:literal;
        $(#[$m:meta])*
        pub struct $name:ident {
            $( $(#[$fm:meta])* $f:ident : $t:ty $(=> $id:literal)? ),* $(,)?
        }
    ) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Serialize)]
        pub struct $name {
            $( $(#[$fm])* pub $f: $t, )*
        }

        impl Shaped for $name {
            fn check_keys(n: &Node, pass: Pass) -> Result<(), DocError> {
                const KEYS: &[(&str, bool)] = &[ $( (stringify!($f), <$t as Shaped>::NULLABLE) ),* ];
                check_object(n, pass, KEYS, $closed)?;
                $(
                    if let Some(v) = n.get(stringify!($f)) {
                        if !v.is_null() {
                            <$t as Shaped>::check_keys(v, pass)?;
                        }
                    }
                )*
                Ok(())
            }

            fn knows(path: &[&str]) -> bool {
                let Some((key, rest)) = path.split_first() else {
                    return true;
                };
                $(
                    if *key == stringify!($f) {
                        return <$t as Shaped>::knows(rest);
                    }
                )*
                false
            }
        }

        impl FromNode for $name {
            fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
                if !matches!(n, Node::Obj(_)) {
                    return Err(DocError::Field(id));
                }
                Ok(Self {
                    $(
                        $f: <$t as FromNode>::from_node(
                            n.get(stringify!($f)).ok_or(DocError::MissingKey)?,
                            field_id!($f $(, $id)?),
                        )?,
                    )*
                })
            }
        }
    };
}

/// A contract string enum: its values in contract order (`Ord` follows
/// it), `as_str` / `parse`, serde as the string, the typed decode with the
/// field's id.
macro_rules! str_enum {
    (
        $(#[$m:meta])*
        pub enum $name:ident { $( $(#[$vm:meta])* $v:ident = $s:literal ),+ $(,)? }
    ) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $( $(#[$vm])* $v ),+ }

        impl $name {
            /// Every value, in contract order.
            pub const ALL: &'static [$name] = &[ $( $name::$v ),+ ];

            /// The contract's string.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self { $( $name::$v => $s ),+ }
            }

            /// The value for the contract's string, exactly.
            #[must_use]
            pub fn parse(s: &str) -> Option<Self> {
                match s { $( $s => Some($name::$v), )+ _ => None }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl Shaped for $name {}

        impl ContractEnum for $name {
            fn as_str(self) -> &'static str {
                $name::as_str(self)
            }

            fn parse(s: &str) -> Option<Self> {
                $name::parse(s)
            }
        }

        impl FromNode for $name {
            fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
                match n {
                    Node::Str(s) => Self::parse(s).ok_or(DocError::Field(id)),
                    _ => Err(DocError::Field(id)),
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                Self::parse(&s).ok_or_else(|| D::Error::custom(concat!("bad ", stringify!($name))))
            }
        }
    };
}

/// A contract string enum (every [`str_enum!`] type).
pub trait ContractEnum: Copy + Sized {
    /// The contract's string.
    fn as_str(self) -> &'static str;
    /// The value for the contract's string, exactly.
    fn parse(s: &str) -> Option<Self>;
}

/// §21.18's shape for a value an informational enum doesn't know:
/// `^[a-z][a-z0-9_-]{0,63}$`. Anything else stays the field's fault.
#[must_use]
pub fn enum_token(s: &str) -> bool {
    pattern(
        s,
        |c| c.is_ascii_lowercase(),
        |c| is_lower_digit(c) || c == b'_' || c == b'-',
        0,
        63,
    )
}

/// An informational enum field (§21.18 rule 4): a value this reader knows,
/// or one a newer writer added, kept raw and shown as unknown, never as a
/// good value. Decision fields (a request's `kind`, the settings' `mode`
/// and `updates`, a maintenance `state`, the status's `carrier` and
/// `reboot.last.result`) stay plain enums and refuse what they don't know.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Open<T> {
    /// A value of the contract this reader implements.
    Known(T),
    /// An [`enum_token`] this reader doesn't know.
    Unknown(String),
}

impl<T: ContractEnum> Open<T> {
    /// The value as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Open::Known(v) => v.as_str(),
            Open::Unknown(s) => s,
        }
    }

    /// The known value, if it is one.
    #[must_use]
    pub fn known(&self) -> Option<T> {
        match self {
            Open::Known(v) => Some(*v),
            Open::Unknown(_) => None,
        }
    }
}

impl<T> From<T> for Open<T> {
    fn from(v: T) -> Self {
        Open::Known(v)
    }
}

impl<T: PartialEq> PartialEq<T> for Open<T> {
    fn eq(&self, other: &T) -> bool {
        matches!(self, Open::Known(v) if v == other)
    }
}

impl<T: ContractEnum> fmt::Display for Open<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<T> Shaped for Open<T> {}

impl<T: ContractEnum> FromNode for Open<T> {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        match n {
            Node::Str(s) => match T::parse(s) {
                Some(v) => Ok(Open::Known(v)),
                None if enum_token(s) => Ok(Open::Unknown(s.clone())),
                None => Err(DocError::Field(id)),
            },
            _ => Err(DocError::Field(id)),
        }
    }
}

impl<T: ContractEnum> Serialize for Open<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

// ---- times ------------------------------------------------------------------

/// §21.1's time rule: exactly `YYYY-MM-DDTHH:MM:SSZ` (uppercase `T` and
/// `Z`, no fraction or offset, seconds 00–59, a valid calendar date).
#[must_use]
pub fn parse_time(s: &str) -> Option<Timestamp> {
    let b = s.as_bytes();
    if b.len() != 20 {
        return None;
    }
    let shape = b.iter().enumerate().all(|(i, c)| match i {
        4 | 7 => *c == b'-',
        10 => *c == b'T',
        13 | 16 => *c == b':',
        19 => *c == b'Z',
        _ => c.is_ascii_digit(),
    });
    if !shape {
        return None;
    }
    let year: i16 = s.get(0..4)?.parse().ok()?;
    let part = |r: std::ops::Range<usize>| -> Option<i8> { s.get(r)?.parse().ok() };
    let dt = DateTime::new(
        year,
        part(5..7)?,
        part(8..10)?,
        part(11..13)?,
        part(14..16)?,
        part(17..19)?,
        0,
    )
    .ok()?;
    TimeZone::UTC.to_timestamp(dt).ok()
}

/// §21.1's date rule (`os.eol_date`): exactly `YYYY-MM-DD`, a valid
/// calendar date.
#[must_use]
pub fn parse_date(s: &str) -> Option<Date> {
    let b = s.as_bytes();
    if b.len() != 10 {
        return None;
    }
    let shape = b.iter().enumerate().all(|(i, c)| match i {
        4 | 7 => *c == b'-',
        _ => c.is_ascii_digit(),
    });
    if !shape {
        return None;
    }
    let year: i16 = s.get(0..4)?.parse().ok()?;
    let month: i8 = s.get(5..7)?.parse().ok()?;
    let day: i8 = s.get(8..10)?.parse().ok()?;
    Date::new(year, month, day).ok()
}

/// A time as §21 writes it (UTC, whole seconds; a fraction is dropped).
#[must_use]
pub fn format_time(t: Timestamp) -> String {
    t.strftime(TIME_FORMAT).to_string()
}

fn ser_time<S: Serializer>(t: &Timestamp, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(&t.strftime(TIME_FORMAT))
}

// Serde's `serialize_with` passes `&Option<T>`.
#[allow(clippy::ref_option)]
fn ser_opt_time<S: Serializer>(t: &Option<Timestamp>, s: S) -> Result<S::Ok, S::Error> {
    match t {
        Some(t) => ser_time(t, s),
        None => s.serialize_none(),
    }
}

#[allow(clippy::ref_option)]
fn ser_opt_date<S: Serializer>(d: &Option<Date>, s: S) -> Result<S::Ok, S::Error> {
    match d {
        Some(d) => s.collect_str(&d.strftime("%Y-%m-%d")),
        None => s.serialize_none(),
    }
}

/// `t` more than 5 min after `now` (fail closed on overflow).
fn ahead(t: Timestamp, now: Timestamp) -> bool {
    now.checked_add(FUTURE_SKEW).map_or(true, |limit| t > limit)
}

/// `t` more than 10 min before `now` (fail closed on overflow).
fn behind(t: Timestamp, now: Timestamp) -> bool {
    now.checked_sub(STALE_AFTER).map_or(true, |limit| t < limit)
}

// ---- string rules -------------------------------------------------------------

/// A "≤ n" bound: Unicode scalar values (§21.1).
fn chars_le(s: &str, n: usize) -> bool {
    s.chars().count() <= n
}

/// ≤ n bytes of printable ASCII (0x20–0x7E).
fn printable(s: &str, n: usize) -> bool {
    s.len() <= n && s.bytes().all(|c| (0x20..=0x7e).contains(&c))
}

/// Exactly `len` lowercase hex digits.
fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// `first` then `min..=max` more characters of `rest`, by bytes.
fn pattern(s: &str, first: fn(u8) -> bool, rest: fn(u8) -> bool, min: usize, max: usize) -> bool {
    let mut b = s.bytes();
    match b.next() {
        Some(c) if first(c) => {}
        _ => return false,
    }
    let tail = s.len().saturating_sub(1);
    (min..=max).contains(&tail) && b.all(rest)
}

fn is_lower_digit(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

/// `^[a-z_][a-z0-9_-]{0,31}$` (an operator user, `cli:<user>`).
fn unix_user(s: &str) -> bool {
    pattern(
        s,
        |c| c.is_ascii_lowercase() || c == b'_',
        |c| is_lower_digit(c) || c == b'_' || c == b'-',
        0,
        31,
    )
}

/// §21.3 `actor`: ≤ 64 bytes, `^[a-z0-9._-]+$` or `^cli:<user>$`.
#[must_use]
pub fn valid_actor(s: &str) -> bool {
    if s.len() > 64 {
        return false;
    }
    if let Some(user) = s.strip_prefix("cli:") {
        return unix_user(user);
    }
    !s.is_empty()
        && s.bytes()
            .all(|c| is_lower_digit(c) || matches!(c, b'.' | b'_' | b'-'))
}

/// §21.2's `server` rule for the carrier.
fn valid_server(carrier: Carrier, server: &str) -> bool {
    match carrier {
        Carrier::Primary => server == "primary",
        // ^[a-z][a-z0-9-]{0,30}$, no trailing -, never primary.
        Carrier::Worker => {
            pattern(
                server,
                |c| c.is_ascii_lowercase(),
                |c| is_lower_digit(c) || c == b'-',
                0,
                30,
            ) && !server.ends_with('-')
                && server != "primary"
        }
        // ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$
        Carrier::Kubernetes => {
            pattern(
                server,
                is_lower_digit,
                |c| is_lower_digit(c) || c == b'-',
                0,
                62,
            ) && server.bytes().last().is_some_and(is_lower_digit)
        }
    }
}

/// `^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`, ≤ 32.
fn valid_version(s: &str) -> bool {
    if s.len() > 32 {
        return false;
    }
    let (core, pre) = match s.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (s, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    let core_ok = parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()));
    let pre_ok = pre.is_none_or(|p| {
        !p.is_empty()
            && p.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
    });
    core_ok && pre_ok
}

/// An absolute, clean path (no `//`, `.` or `..` component, no trailing
/// `/`, no control character), ≤ 256 bytes.
fn clean_abs_path(s: &str) -> bool {
    if s.len() > 256 || !s.starts_with('/') || s.chars().any(char::is_control) {
        return false;
    }
    if s == "/" {
        return true;
    }
    s.split('/')
        .skip(1)
        .all(|c| !c.is_empty() && c != "." && c != "..")
}

// ---- the shared contract enums ------------------------------------------------

str_enum! {
    /// §21 `carrier`.
    pub enum Carrier { Primary = "primary", Worker = "worker", Kubernetes = "kubernetes" }
}

str_enum! {
    /// §21.2 `runtime`.
    pub enum Runtime { Docker = "docker", Podman = "podman", Kubernetes = "kubernetes" }
}

str_enum! {
    /// §21.3 `mode`.
    pub enum Mode {
        /// Reboot in the window.
        A = "A",
        /// Never on its own, remind.
        B = "B",
        /// Remind, then reboot in the first window after the grace period.
        C = "C",
    }
}

str_enum! {
    /// §21.3 `updates`.
    pub enum Updates { Security = "security", All = "all" }
}

str_enum! {
    /// §21.3 `window.days`, Monday first (the host sorts them so).
    pub enum Weekday {
        Mon = "mon", Tue = "tue", Wed = "wed", Thu = "thu", Fri = "fri", Sat = "sat", Sun = "sun",
    }
}

impl Weekday {
    /// The same day in jiff.
    #[must_use]
    pub fn to_jiff(self) -> jiff::civil::Weekday {
        match self {
            Weekday::Mon => jiff::civil::Weekday::Monday,
            Weekday::Tue => jiff::civil::Weekday::Tuesday,
            Weekday::Wed => jiff::civil::Weekday::Wednesday,
            Weekday::Thu => jiff::civil::Weekday::Thursday,
            Weekday::Fri => jiff::civil::Weekday::Friday,
            Weekday::Sat => jiff::civil::Weekday::Saturday,
            Weekday::Sun => jiff::civil::Weekday::Sunday,
        }
    }
}

str_enum! {
    /// §21.4 `kind` (and a status's `reboot.request.kind`).
    pub enum RequestKind { RebootNow = "reboot_now", RebootWindow = "reboot_window" }
}

str_enum! {
    /// §21.6 `reboot.request.state`.
    pub enum RequestState { Accepted = "accepted", Done = "done", Refused = "refused", Expired = "expired" }
}

str_enum! {
    /// §21.6 `settings.source` (a stored settings record's is never `none`).
    pub enum SettingsSource { Hub = "hub", Cli = "cli", Nodeadm = "nodeadm", None = "none" }
}

str_enum! {
    /// §21.3 / §21.6 `settings.refused.why`.
    pub enum RefusedWhy {
        Invalid = "invalid", SeqNotNewer = "seq_not_newer", Unreadable = "unreadable",
        Owner = "owner", TooLarge = "too_large",
    }
}

str_enum! {
    /// §21.6 `os.family`.
    pub enum OsFamily { Debian = "debian", Ubuntu = "ubuntu", Fedora = "fedora", Rhel = "rhel" }
}

str_enum! {
    /// §21.6 `os.eol_state`.
    pub enum EolState { Supported = "supported", Soon = "soon", Past = "past", Unknown = "unknown" }
}

str_enum! {
    /// §21.6 `updates.tool`.
    pub enum UpdatesTool { UnattendedUpgrades = "unattended-upgrades", DnfAutomatic = "dnf-automatic" }
}

str_enum! {
    /// §21.6 `updates.auto_last_result`.
    pub enum AutoResult { Ok = "ok", Failed = "failed", Unknown = "unknown" }
}

str_enum! {
    /// §21.6 `reboot.reasons`, in the contract's order.
    pub enum RebootReason {
        Kernel = "kernel", RebootRequiredFile = "reboot_required_file",
        NeedsRestarting = "needs_restarting", Services = "services",
        RuntimePackages = "runtime_packages",
    }
}

str_enum! {
    /// §21.6 `reboot.scheduled.kind`.
    pub enum ScheduledKind { Auto = "auto", Requested = "requested" }
}

str_enum! {
    /// §21.6 `reboot.postponed.reason`.
    pub enum PostponeReason {
        OperationRunning = "operation_running", OpsFileStale = "ops_file_stale",
        CliLockHeld = "cli_lock_held", NodeadmBusy = "nodeadm_busy",
        BackupFailed = "backup_failed", WindowEnded = "window_ended",
        MaintenanceRefused = "maintenance_refused", RateLimited = "rate_limited",
        RuntimeInstallFailed = "runtime_install_failed", Hold = "hold",
        RebootMissed = "reboot_missed", ContainerListFailed = "container_list_failed",
    }
}

str_enum! {
    /// §21.6 `reboot.last.by`.
    pub enum LastBy { Hostcare = "hostcare", Other = "other" }
}

str_enum! {
    /// §21.6 `reboot.last.result`.
    pub enum LastResult { Pending = "pending", Healthy = "healthy", Unhealthy = "unhealthy" }
}

str_enum! {
    /// §21.6 `checks[].severity` and `kernel.groups[].severity`.
    pub enum Severity { Ok = "ok", Note = "note", Warning = "warning", Critical = "critical" }
}

str_enum! {
    /// §21.6 `checks[].id`: exactly these, each once, in this order.
    pub enum CheckId {
        Run = "run", DiskRoot = "disk_root", DiskData = "disk_data", BootSpace = "boot_space",
        TimeSync = "time_sync", FailedUnits = "failed_units", OsEol = "os_eol",
        RebootPending = "reboot_pending", UpdatesTool = "updates_tool",
    }
}

str_enum! {
    /// §21.6 `kernel.groups[].category`.
    pub enum KernelCategory {
        IoError = "io_error", FsReadonly = "fs_readonly", OomKill = "oom_kill",
        MachineCheck = "machine_check", Segfault = "segfault",
    }
}

str_enum! {
    /// §21.6 `fixes[].id`.
    pub enum FixId { OldKernels = "old_kernels", PackageCache = "package_cache" }
}

str_enum! {
    /// §21.6 `fixes[].result`.
    pub enum FixResult { Ok = "ok", Failed = "failed", Skipped = "skipped" }
}

str_enum! {
    /// §21.6 `maintenance.state`.
    pub enum MaintenanceState { None = "none", Wanted = "wanted", Granted = "granted", Refused = "refused" }
}

str_enum! {
    /// §21.7 `state` (the maintenance file nodeagent writes).
    pub enum MaintenanceGrant { Granted = "granted", Refused = "refused" }
}

/// A §21.1 clock check's outcome for a running-ops document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Within 10 min old and 5 min ahead, both inclusive.
    Fresh,
    /// More than 10 min old.
    Stale,
    /// More than 5 min ahead.
    Future,
}

/// §21.3 `window.start`: `HH:MM`, 00:00–23:59.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HhMm {
    hour: u8,
    minute: u8,
}

impl HhMm {
    /// `hour:minute`, or `None` outside 00:00–23:59.
    #[must_use]
    pub fn new(hour: u8, minute: u8) -> Option<Self> {
        (hour <= 23 && minute <= 59).then_some(HhMm { hour, minute })
    }

    /// Exactly `HH:MM`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        let shape = b.len() == 5
            && b.iter().enumerate().all(|(i, c)| {
                if i == 2 {
                    *c == b':'
                } else {
                    c.is_ascii_digit()
                }
            });
        if !shape {
            return None;
        }
        HhMm::new(s.get(0..2)?.parse().ok()?, s.get(3..5)?.parse().ok()?)
    }

    /// The hour, 0–23.
    #[must_use]
    pub fn hour(self) -> u8 {
        self.hour
    }

    /// The minute, 0–59.
    #[must_use]
    pub fn minute(self) -> u8 {
        self.minute
    }
}

impl fmt::Display for HhMm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

impl Shaped for HhMm {}
impl FromNode for HhMm {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        match n {
            Node::Str(s) => HhMm::parse(s).ok_or(DocError::Field(id)),
            _ => Err(DocError::Field(id)),
        }
    }
}

impl Serialize for HhMm {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HhMm {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        HhMm::parse(&s).ok_or_else(|| D::Error::custom("bad_start"))
    }
}

// ---- the documents --------------------------------------------------------------

/// A §21 document [`decode`] reads.
pub trait Doc: Shaped + FromNode {
    /// The size cap in bytes, trailing whitespace counted.
    const CAP: usize;

    /// Checks on the parsed tree that come before the typed decode (§21.5:
    /// the ops count before its entries).
    fn pre(_root: &Node) -> Result<(), DocError> {
        Ok(())
    }

    /// The value checks the types don't carry, then the cross-field checks.
    fn validate(&self) -> Result<(), DocError>;

    /// The clock checks at the reader's `now`.
    fn clock(&self, _now: Timestamp) -> Result<(), DocError> {
        Ok(())
    }
}

/// Reads a §21 document strictly, in the vectors README's check order,
/// with the clock checks at `now`.
pub fn decode<T: Doc>(bytes: &[u8], now: Timestamp) -> Result<T, DocError> {
    if bytes.len() > T::CAP {
        return Err(DocError::TooLarge);
    }
    let root = parse_doc(bytes)?;
    if !matches!(root, Node::Obj(_)) {
        return Err(DocError::Syntax);
    }
    T::check_keys(&root, Pass::Unknown)?;
    if has_duplicate(&root) {
        return Err(DocError::DuplicateKey);
    }
    for pass in [Pass::Missing, Pass::Null] {
        T::check_keys(&root, pass)?;
    }
    match root.get("v") {
        Some(Node::Num(lit)) if lit == "1" => {}
        _ => return Err(DocError::BadVersion),
    }
    check_crit::<T>(&root)?;
    T::pre(&root)?;
    let doc = T::from_node(&root, "bad_json")?;
    doc.validate()?;
    doc.clock(now)?;
    Ok(doc)
}

doc_struct! {
    closed;
    /// §21.2's `operator`: a closed object (§21.18 rule 3), since a key in
    /// it could change whom root runs `./portcullis` as.
    pub struct Operator {
        user: String,
        uid: u32,
        gid: u32,
        home: String,
        runtime_dir: Option<String>,
    }
}

doc_struct! {
    /// §21.2 `config.json` (installer → hostcare), 8 KiB.
    pub struct Config {
        v: V1,
        carrier: Carrier,
        server: String,
        holds_core: bool,
        in_dir: String,
        out_dir: String,
        textfile_dir: Option<String>,
        writer_uid: u32,
        operator: Option<Operator>,
        checkout: Option<String>,
        lock_file: Option<String>,
        runtime: Runtime,
    }
}

impl Config {
    /// Whether this server runs `./portcullis` (and so has an operator and
    /// a checkout): `holds_core`, or a worker (FR1).
    #[must_use]
    pub fn runs_cli(&self) -> bool {
        self.holds_core || self.carrier == Carrier::Worker
    }
}

impl Doc for Config {
    const CAP: usize = 8192;

    fn validate(&self) -> Result<(), DocError> {
        let f = DocError::Field;
        if !valid_server(self.carrier, &self.server) {
            return Err(f("bad_server"));
        }
        let holds_ok = match self.carrier {
            Carrier::Primary => self.holds_core,
            Carrier::Worker => !self.holds_core,
            Carrier::Kubernetes => true,
        };
        if !holds_ok {
            return Err(f("bad_holds_core"));
        }
        if !clean_abs_path(&self.in_dir) {
            return Err(f("bad_in_dir"));
        }
        if !clean_abs_path(&self.out_dir) {
            return Err(f("bad_out_dir"));
        }
        let textfile_ok = match (self.carrier, &self.textfile_dir) {
            (Carrier::Primary, Some(dir)) => clean_abs_path(dir),
            (Carrier::Primary, None) => false,
            (_, dir) => dir.is_none(),
        };
        if !textfile_ok {
            return Err(f("bad_textfile_dir"));
        }
        // kubernetes: 0 (nodeagent). primary / worker: `ct_host_id 10001` /
        // `ct_host_id 10008`, the HOST uid: 10001 / 10008 on Docker, a subuid
        // under rootless Podman. Never root there; read_input's owner check
        // enforces the real owner.
        let writer_ok = match self.carrier {
            Carrier::Kubernetes => self.writer_uid == 0,
            Carrier::Primary | Carrier::Worker => self.writer_uid >= 1,
        };
        if !writer_ok {
            return Err(f("bad_writer_uid"));
        }
        match (&self.operator, self.runs_cli()) {
            (Some(op), true) => op.check(self.runtime)?,
            (None, false) => {}
            _ => return Err(f("bad_operator")),
        }
        match (&self.checkout, self.runs_cli()) {
            (Some(dir), true) if clean_abs_path(dir) => {}
            (None, false) => {}
            _ => return Err(f("bad_checkout")),
        }
        let lock_ok = match (&self.checkout, &self.lock_file) {
            (Some(dir), Some(lock)) => {
                let want = if dir == "/" {
                    "/.portcullis.lock".to_owned()
                } else {
                    format!("{dir}/.portcullis.lock")
                };
                *lock == want
            }
            (None, None) => true,
            _ => false,
        };
        if !lock_ok {
            return Err(f("bad_lock_file"));
        }
        if (self.carrier == Carrier::Kubernetes) != (self.runtime == Runtime::Kubernetes) {
            return Err(f("bad_runtime"));
        }
        Ok(())
    }
}

impl Operator {
    fn check(&self, runtime: Runtime) -> Result<(), DocError> {
        let f = DocError::Field;
        if !unix_user(&self.user) {
            return Err(f("bad_user"));
        }
        if self.uid < 1 {
            return Err(f("bad_uid"));
        }
        if self.gid < 1 {
            return Err(f("bad_gid"));
        }
        if !clean_abs_path(&self.home) {
            return Err(f("bad_home"));
        }
        // null except under rootless Podman.
        let runtime_dir_ok = match &self.runtime_dir {
            None => true,
            Some(dir) => runtime == Runtime::Podman && clean_abs_path(dir),
        };
        if !runtime_dir_ok {
            return Err(f("bad_runtime_dir"));
        }
        Ok(())
    }
}

doc_struct! {
    /// §21.3 `window`.
    #[derive(Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Window {
        days: Vec<Weekday>,
        start: HhMm,
        minutes: u16,
    }
}

doc_struct! {
    /// §21.3's settings content (`mode`, `window`, `grace_days`, `updates`):
    /// what a settings document applies, a status's `settings.effective`.
    #[derive(Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SettingsContent {
        mode: Mode,
        window: Window,
        grace_days: u16 => "bad_grace",
        updates: Updates,
    }
}

impl SettingsContent {
    /// §21.3's defaults (the CLI's `enable` without options; what the
    /// Hub's form starts from): mode `C`, `["sun"]` `03:00` `120`, grace
    /// `14`, updates `security`.
    #[must_use]
    pub fn defaults() -> SettingsContent {
        SettingsContent {
            mode: Mode::C,
            window: Window {
                days: vec![Weekday::Sun],
                start: HhMm { hour: 3, minute: 0 },
                minutes: 120,
            },
            grace_days: 14,
            updates: Updates::Security,
        }
    }

    /// The content as the host stores it: `window.days` sorted.
    #[must_use]
    pub fn normalized(&self) -> SettingsContent {
        let mut c = self.clone();
        c.window.days.sort_unstable();
        c
    }

    /// §21.3's value rules and ids: days' length and values (`bad_days`)
    /// before uniqueness (`duplicate_day`).
    pub fn check(&self) -> Result<(), DocError> {
        let f = DocError::Field;
        let days = &self.window.days;
        if days.is_empty() || days.len() > 7 {
            return Err(f("bad_days"));
        }
        if days
            .iter()
            .enumerate()
            .any(|(i, d)| days.iter().take(i).any(|e| e == d))
        {
            return Err(f("duplicate_day"));
        }
        if !(60..=360).contains(&self.window.minutes) {
            return Err(f("bad_minutes"));
        }
        if !(1..=90).contains(&self.grace_days) {
            return Err(f("bad_grace"));
        }
        Ok(())
    }
}

doc_struct! {
    /// §21.3 settings (writer → hostcare), 4 KiB.
    pub struct Settings {
        v: V1,
        seq: u64,
        mode: Mode,
        window: Window,
        grace_days: u16 => "bad_grace",
        updates: Updates,
        #[serde(serialize_with = "ser_time")]
        written_at: Timestamp,
        actor: String,
    }
}

impl Settings {
    /// The content (§21.3 "Content"), days sorted.
    #[must_use]
    pub fn content(&self) -> SettingsContent {
        SettingsContent {
            mode: self.mode,
            window: self.window.clone(),
            grace_days: self.grace_days,
            updates: self.updates,
        }
        .normalized()
    }
}

impl Doc for Settings {
    const CAP: usize = 4096;

    fn validate(&self) -> Result<(), DocError> {
        if self.seq < 1 {
            return Err(DocError::Field("bad_seq"));
        }
        self.content().check()?;
        if !valid_actor(&self.actor) {
            return Err(DocError::Field("bad_actor"));
        }
        Ok(())
    }
}

/// The settings as last applied (§21.8: with their source and seq), which
/// [`settings_apply`] compares a new document against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredSettings {
    /// The applied document's `seq`.
    pub seq: u64,
    /// Where it came from.
    pub source: SettingsSource,
    /// Its content, days sorted.
    pub content: SettingsContent,
}

/// [`settings_apply`]'s outcome for a valid settings document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apply {
    /// A newer `seq` (or nothing stored yet): it becomes the last good
    /// settings.
    New,
    /// `seq` ≤ the stored one with the same content: accepted silently,
    /// nothing changes, nothing is refused.
    Same,
}

/// §21.3's host-side sequence rule (step 8 of the check order). An `Err`
/// is `seq_not_newer`: `seq` ≤ the stored one with other content.
pub fn settings_apply(last: Option<&StoredSettings>, s: &Settings) -> Result<Apply, DocError> {
    match last {
        None => Ok(Apply::New),
        Some(l) if s.seq > l.seq => Ok(Apply::New),
        Some(l) if l.content.normalized() == s.content() => Ok(Apply::Same),
        Some(_) => Err(DocError::Field("seq_not_newer")),
    }
}

doc_struct! {
    /// §21.4 reboot request (writer → hostcare), 1 KiB.
    pub struct Request {
        v: V1,
        id: String,
        kind: RequestKind,
        #[serde(serialize_with = "ser_time")]
        at: Timestamp,
        actor: String,
    }
}

impl Doc for Request {
    const CAP: usize = 1024;

    fn validate(&self) -> Result<(), DocError> {
        if !lower_hex(&self.id, 16) {
            return Err(DocError::Field("bad_id"));
        }
        if !valid_actor(&self.actor) {
            return Err(DocError::Field("bad_actor"));
        }
        Ok(())
    }

    fn clock(&self, now: Timestamp) -> Result<(), DocError> {
        if ahead(self.at, now) {
            return Err(DocError::Future);
        }
        Ok(())
    }
}

doc_struct! {
    /// One running operation of [`RunningOps`].
    pub struct Op {
        op_id: String,
        op: String,
        key: String,
        #[serde(serialize_with = "ser_time")]
        started_at: Timestamp,
    }
}

doc_struct! {
    /// §21.5 running operations (writer → hostcare), 64 KiB.
    pub struct RunningOps {
        v: V1,
        #[serde(serialize_with = "ser_time")]
        written_at: Timestamp,
        ops: Vec<Op>,
    }
}

impl RunningOps {
    /// §21.1's clock check of `written_at` at `now`, both bounds inclusive.
    #[must_use]
    pub fn is_fresh(&self, now: Timestamp) -> Freshness {
        if ahead(self.written_at, now) {
            Freshness::Future
        } else if behind(self.written_at, now) {
            Freshness::Stale
        } else {
            Freshness::Fresh
        }
    }
}

impl Doc for RunningOps {
    const CAP: usize = 65_536;

    fn pre(root: &Node) -> Result<(), DocError> {
        match root.get("ops") {
            Some(Node::Arr(ops)) if ops.len() > MAX_OPS => Err(DocError::Field("too_many_ops")),
            _ => Ok(()),
        }
    }

    fn validate(&self) -> Result<(), DocError> {
        let f = DocError::Field;
        if self.ops.len() > MAX_OPS {
            return Err(f("too_many_ops"));
        }
        for op in &self.ops {
            if !lower_hex(&op.op_id, 16) {
                return Err(f("bad_op_id"));
            }
            // ^[a-z][a-z0-9_]{0,31}$
            if !pattern(
                &op.op,
                |c| c.is_ascii_lowercase(),
                |c| is_lower_digit(c) || c == b'_',
                0,
                31,
            ) {
                return Err(f("bad_op"));
            }
            // Readers check only 1–128 bytes of printable ASCII without spaces.
            if op.key.is_empty()
                || op.key.len() > 128
                || !op.key.bytes().all(|c| (0x21..=0x7e).contains(&c))
            {
                return Err(f("bad_key"));
            }
        }
        Ok(())
    }

    fn clock(&self, now: Timestamp) -> Result<(), DocError> {
        match self.is_fresh(now) {
            Freshness::Fresh => Ok(()),
            Freshness::Stale => Err(DocError::Stale),
            Freshness::Future => Err(DocError::Future),
        }
    }
}

doc_struct! {
    /// §21.7 maintenance file (kubernetes only, nodeagent → hostcare), 1 KiB.
    pub struct Maintenance {
        v: V1,
        state: MaintenanceGrant,
        #[serde(serialize_with = "ser_opt_time")]
        until: Option<Timestamp>,
        why: Option<String>,
        #[serde(serialize_with = "ser_time")]
        at: Timestamp,
        solo: bool,
    }
}

impl Doc for Maintenance {
    const CAP: usize = 1024;

    fn validate(&self) -> Result<(), DocError> {
        let f = DocError::Field;
        let granted = self.state == MaintenanceGrant::Granted;
        if self.until.is_some() != granted {
            return Err(f("bad_until"));
        }
        let why_ok = match &self.why {
            None => granted,
            Some(why) => !granted && chars_le(why, 200),
        };
        if !why_ok {
            return Err(f("bad_why"));
        }
        Ok(())
    }

    /// A file older than 10 min is ignored (§21.7); one more than 5 min
    /// ahead too (fail closed: no grant).
    fn clock(&self, now: Timestamp) -> Result<(), DocError> {
        if ahead(self.at, now) {
            Err(DocError::Future)
        } else if behind(self.at, now) {
            Err(DocError::Stale)
        } else {
            Ok(())
        }
    }
}

// ---- the status ----------------------------------------------------------------

doc_struct! {
    /// A status's `os`.
    pub struct StatusOs {
        id: String,
        version_id: String,
        pretty_name: String,
        family: Open<OsFamily>,
        #[serde(serialize_with = "ser_opt_date")]
        eol_date: Option<Date>,
        eol_state: Open<EolState>,
        next_step: Option<String>,
    }
}

doc_struct! {
    /// A status's `settings.refused`.
    pub struct Refused {
        seq: Option<u64>,
        why: Open<RefusedWhy>,
    }
}

doc_struct! {
    /// A status's `settings`.
    pub struct StatusSettings {
        source: Open<SettingsSource>,
        seq: Option<u64>,
        effective: Option<SettingsContent>,
        refused: Option<Refused>,
    }
}

doc_struct! {
    /// A held runtime package (`updates.held[]`).
    pub struct Held {
        name: String,
        candidate: String,
    }
}

doc_struct! {
    /// A status's `updates`.
    pub struct StatusUpdates {
        tool: Open<UpdatesTool>,
        security_pending: u64,
        other_pending: u64,
        held: Vec<Held>,
        #[serde(serialize_with = "ser_opt_time")]
        checked_at: Option<Timestamp>,
        #[serde(serialize_with = "ser_opt_time")]
        auto_last_run_at: Option<Timestamp>,
        auto_last_result: Open<AutoResult>,
    }
}

doc_struct! {
    /// `reboot.window_next`.
    pub struct WindowNext {
        #[serde(serialize_with = "ser_time")]
        start: Timestamp,
        #[serde(serialize_with = "ser_time")]
        end: Timestamp,
    }
}

doc_struct! {
    /// `reboot.scheduled`.
    pub struct Scheduled {
        #[serde(serialize_with = "ser_time")]
        at: Timestamp,
        kind: Open<ScheduledKind>,
        #[serde(serialize_with = "ser_opt_time")]
        announced_at: Option<Timestamp>,
        sign_in_down: bool,
    }
}

doc_struct! {
    /// `reboot.postponed`.
    pub struct Postponed {
        #[serde(serialize_with = "ser_time")]
        at: Timestamp,
        #[serde(serialize_with = "ser_opt_time")]
        until: Option<Timestamp>,
        reason: Open<PostponeReason>,
        text: String,
    }
}

doc_struct! {
    /// `reboot.hold`: the boot-loop hold.
    pub struct Hold {
        #[serde(serialize_with = "ser_time")]
        since: Timestamp,
        why: String,
    }
}

doc_struct! {
    /// `reboot.last`.
    pub struct LastReboot {
        #[serde(serialize_with = "ser_time")]
        at: Timestamp,
        by: Open<LastBy>,
        result: LastResult,
        detail: String,
    }
}

doc_struct! {
    /// `reboot.request`.
    pub struct RequestRef {
        id: String,
        kind: Open<RequestKind>,
        state: Open<RequestState>,
        text: String,
    }
}

doc_struct! {
    /// A status's `reboot`.
    pub struct StatusReboot {
        required: bool,
        #[serde(serialize_with = "ser_opt_time")]
        since: Option<Timestamp>,
        reasons: Vec<Open<RebootReason>>,
        running_kernel: Option<String>,
        newest_kernel: Option<String>,
        services: Vec<String>,
        window_next: Option<WindowNext>,
        scheduled: Option<Scheduled>,
        postponed: Option<Postponed>,
        hold: Option<Hold>,
        last: Option<LastReboot>,
        request: Option<RequestRef>,
    }
}

doc_struct! {
    /// One `checks[]` entry.
    pub struct Check {
        id: Open<CheckId> => "bad_check_set",
        severity: Open<Severity>,
        text: String,
        value: Option<f64>,
    }
}

doc_struct! {
    /// One `kernel.groups[]` entry.
    pub struct KernelGroup {
        id: String,
        category: Open<KernelCategory>,
        subject: String,
        container_id: Option<String>,
        severity: Open<Severity>,
        count: u64,
        #[serde(serialize_with = "ser_time")]
        first_at: Timestamp,
        #[serde(serialize_with = "ser_time")]
        last_at: Timestamp,
        sample: String,
    }
}

doc_struct! {
    /// A status's `kernel`.
    pub struct Kernel {
        groups: Vec<KernelGroup>,
        dropped: u64,
        #[serde(serialize_with = "ser_time")]
        since: Timestamp,
    }
}

doc_struct! {
    /// One `fixes[]` entry.
    pub struct Fix {
        id: Open<FixId>,
        #[serde(serialize_with = "ser_time")]
        at: Timestamp,
        result: Open<FixResult>,
        detail: Option<String>,
        freed_bytes: Option<u64>,
    }
}

doc_struct! {
    /// A status's `maintenance` (kubernetes only).
    pub struct StatusMaintenance {
        state: MaintenanceState,
        #[serde(serialize_with = "ser_opt_time")]
        until: Option<Timestamp>,
        why: Option<String>,
    }
}

doc_struct! {
    /// §21.6 status (hostcare → readers), 64 KiB, written compactly.
    pub struct Status {
        v: V1,
        server: String,
        carrier: Carrier,
        #[serde(serialize_with = "ser_time")]
        written_at: Timestamp,
        version: String => "bad_version",
        tz: String,
        boot_id: String,
        uptime_seconds: u64,
        os: StatusOs,
        settings: StatusSettings,
        updates: StatusUpdates,
        reboot: StatusReboot,
        checks: Vec<Check> => "bad_check_set",
        kernel: Kernel,
        fixes: Vec<Fix>,
        maintenance: Option<StatusMaintenance>,
    }
}

impl Status {
    /// The status as written: validated, compact, at most 64 KiB
    /// (`too_large` otherwise).
    pub fn to_bytes(&self) -> Result<Vec<u8>, DocError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| DocError::Syntax)?;
        if bytes.len() > Self::CAP {
            return Err(DocError::TooLarge);
        }
        Ok(bytes)
    }
}

/// A kernel `sample`: ≤ 200 characters of printable ASCII plus `…`.
fn valid_sample(s: &str) -> bool {
    chars_le(s, 200) && s.chars().all(|c| (' '..='~').contains(&c) || c == '…')
}

impl StatusOs {
    fn check(&self) -> Result<(), DocError> {
        let f = DocError::Field;
        let os_id = |c: u8| is_lower_digit(c) || matches!(c, b'.' | b'_' | b'-');
        if !(1..=32).contains(&self.id.len()) || !self.id.bytes().all(os_id) {
            return Err(f("bad_id"));
        }
        let ver = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-');
        if !(1..=32).contains(&self.version_id.len()) || !self.version_id.bytes().all(ver) {
            return Err(f("bad_version_id"));
        }
        if !printable(&self.pretty_name, 128) {
            return Err(f("bad_pretty_name"));
        }
        if self.next_step.as_deref().is_some_and(|s| !chars_le(s, 200)) {
            return Err(f("bad_next_step"));
        }
        Ok(())
    }
}

impl StatusSettings {
    fn check(&self) -> Result<(), DocError> {
        if let Some(e) = &self.effective {
            e.check()?;
        }
        Ok(())
    }
}

impl StatusUpdates {
    fn check(&self) -> Result<(), DocError> {
        let f = DocError::Field;
        if self.held.len() > 32 {
            return Err(f("bad_held"));
        }
        for h in &self.held {
            if !chars_le(&h.name, 64) {
                return Err(f("bad_name"));
            }
            if !chars_le(&h.candidate, 128) {
                return Err(f("bad_candidate"));
            }
        }
        Ok(())
    }
}

impl StatusReboot {
    fn check(&self) -> Result<(), DocError> {
        let f = DocError::Field;
        // No value twice; the known ones a subset in the contract's order,
        // the unknown ones (§21.18) anywhere.
        let known: Vec<RebootReason> = self.reasons.iter().filter_map(Open::known).collect();
        if has_twice(&self.reasons) || known.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
            return Err(f("bad_reasons"));
        }
        if self
            .running_kernel
            .as_deref()
            .is_some_and(|k| !printable(k, 128))
        {
            return Err(f("bad_running_kernel"));
        }
        if self
            .newest_kernel
            .as_deref()
            .is_some_and(|k| !printable(k, 128))
        {
            return Err(f("bad_newest_kernel"));
        }
        if self.services.len() > 16 || self.services.iter().any(|s| !chars_le(s, 128)) {
            return Err(f("bad_services"));
        }
        if self
            .postponed
            .as_ref()
            .is_some_and(|p| !chars_le(&p.text, 200))
        {
            return Err(f("bad_text"));
        }
        if self.hold.as_ref().is_some_and(|h| !chars_le(&h.why, 200)) {
            return Err(f("bad_why"));
        }
        if self
            .last
            .as_ref()
            .is_some_and(|l| !chars_le(&l.detail, 200))
        {
            return Err(f("bad_detail"));
        }
        if let Some(q) = &self.request {
            if !lower_hex(&q.id, 16) {
                return Err(f("bad_id"));
            }
            if !chars_le(&q.text, 200) {
                return Err(f("bad_text"));
            }
        }
        Ok(())
    }
}

impl Kernel {
    fn check(&self) -> Result<(), DocError> {
        let f = DocError::Field;
        if self.groups.len() > 50 {
            return Err(f("bad_groups"));
        }
        for g in &self.groups {
            if !lower_hex(&g.id, 16) {
                return Err(f("bad_id"));
            }
            if !chars_le(&g.subject, 64) {
                return Err(f("bad_subject"));
            }
            if g.container_id.as_deref().is_some_and(|c| !lower_hex(c, 64)) {
                return Err(f("bad_container_id"));
            }
            if !valid_sample(&g.sample) {
                return Err(f("bad_sample"));
            }
        }
        Ok(())
    }
}

impl Doc for Status {
    const CAP: usize = 65_536;

    fn validate(&self) -> Result<(), DocError> {
        let f = DocError::Field;
        if !valid_server(self.carrier, &self.server) {
            return Err(f("bad_server"));
        }
        if !valid_version(&self.version) {
            return Err(DocError::BadVersion);
        }
        let tz = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'+' | b'/' | b'-');
        if !(1..=64).contains(&self.tz.len()) || !self.tz.bytes().all(tz) {
            return Err(f("bad_tz"));
        }
        if !lower_hex(&self.boot_id, 32) {
            return Err(f("bad_boot_id"));
        }
        self.os.check()?;
        self.settings.check()?;
        self.updates.check()?;
        self.reboot.check()?;
        // §21.18: the required checks are present, each id once; a check
        // this reader doesn't know is shown, in any place.
        let ids: Vec<&Open<CheckId>> = self.checks.iter().map(|c| &c.id).collect();
        if has_twice(&ids)
            || CheckId::ALL
                .iter()
                .any(|want| !ids.iter().any(|id| **id == *want))
        {
            return Err(f("bad_check_set"));
        }
        if self.checks.iter().any(|c| !chars_le(&c.text, 200)) {
            return Err(f("bad_text"));
        }
        self.kernel.check()?;
        for (i, fix) in self.fixes.iter().enumerate() {
            if self.fixes.iter().take(i).any(|e| e.id == fix.id) {
                return Err(f("bad_fixes"));
            }
            if fix.detail.as_deref().is_some_and(|d| !chars_le(d, 200)) {
                return Err(f("bad_detail"));
            }
        }
        if let Some(m) = &self.maintenance {
            if m.why.as_deref().is_some_and(|w| !chars_le(w, 200)) {
                return Err(f("bad_why"));
            }
        }
        // The two cross-field checks (step 6).
        if self.os.next_step.is_none() != (self.os.eol_state == EolState::Supported) {
            return Err(f("bad_next_step"));
        }
        if self.maintenance.is_some() != (self.carrier == Carrier::Kubernetes) {
            return Err(f("bad_maintenance"));
        }
        Ok(())
    }
}

// ---- prior.json ------------------------------------------------------------------

/// §21.9 `prior.json`'s size cap (the format is fixed by the contract; the
/// cap is the host's: a few drop-ins of at most [`PRIOR_FILE_CAP`] each).
pub const PRIOR_CAP: usize = 1024 * 1024;
/// §21.9 `content_b64`: at most 64 KiB decoded.
pub const PRIOR_FILE_CAP: usize = 64 * 1024;

/// The words of `systemctl is-enabled` a record may hold (§21.9 "and so
/// on"): the ones `disable` knows how to put back.
pub const PRIOR_ENABLED_WORDS: &[&str] = &[
    "enabled",
    "disabled",
    "masked",
    "static",
    "indirect",
    "generated",
    "not-found",
];

/// A recorded file's state before `enable` (§21.9 `files[]` with `existed`
/// true).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileBefore {
    /// Its permission bits (`st_mode & 0o777`; a file with a setuid,
    /// setgid or sticky bit is never recorded).
    pub mode: u32,
    /// Its owner.
    pub uid: u32,
    /// Its group.
    pub gid: u32,
    /// Its bytes (`content_b64` decoded), at most [`PRIOR_FILE_CAP`];
    /// `sha256` is their digest.
    pub content: Vec<u8>,
}

/// §21.9 `files[]`: a path and what was there (`None`: nothing,
/// `"existed": false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorFile {
    /// The absolute host path.
    pub path: String,
    /// The file that was there.
    pub before: Option<FileBefore>,
}

/// The lowercase hex sha256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            use fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
}

const PRIOR_FILE_GONE: &[(&str, bool)] = &[("path", false), ("existed", false)];
const PRIOR_FILE_KEYS: &[(&str, bool)] = &[
    ("path", false),
    ("existed", false),
    ("mode", false),
    ("uid", false),
    ("gid", false),
    ("sha256", false),
    ("content_b64", false),
];

impl Shaped for PriorFile {
    fn check_keys(n: &Node, pass: Pass) -> Result<(), DocError> {
        // `existed: false` has only `path` and `existed`: the other shape's
        // keys are contract keys in the wrong place, refused as unknown
        // (§21.18 rule 2 ignores only keys this reader doesn't know).
        let gone = matches!(n.get("existed"), Some(Node::Bool(false)));
        let keys = if gone {
            PRIOR_FILE_GONE
        } else {
            PRIOR_FILE_KEYS
        };
        if pass == Pass::Unknown && gone {
            if let Node::Obj(entries) = n {
                let misplaced = entries.iter().any(|(k, _)| {
                    !PRIOR_FILE_GONE.iter().any(|(g, _)| g == k)
                        && PRIOR_FILE_KEYS.iter().any(|(p, _)| p == k)
                });
                if misplaced {
                    return Err(DocError::UnknownKey);
                }
            }
        }
        check_object(n, pass, keys, false)
    }

    fn knows(path: &[&str]) -> bool {
        match path {
            [] => true,
            [key] => PRIOR_FILE_KEYS.iter().any(|(k, _)| k == key),
            _ => false,
        }
    }
}

impl FromNode for PriorFile {
    fn from_node(n: &Node, id: &'static str) -> Result<Self, DocError> {
        use base64::Engine as _;
        if !matches!(n, Node::Obj(_)) {
            return Err(DocError::Field(id));
        }
        let get = |k: &str| n.get(k).ok_or(DocError::MissingKey);
        let path = String::from_node(get("path")?, "bad_path")?;
        if !bool::from_node(get("existed")?, "bad_existed")? {
            return Ok(PriorFile { path, before: None });
        }
        let mode = u32::from_node(get("mode")?, "bad_mode")?;
        let uid = u32::from_node(get("uid")?, "bad_uid")?;
        let gid = u32::from_node(get("gid")?, "bad_gid")?;
        let sha256 = String::from_node(get("sha256")?, "bad_sha256")?;
        let b64 = String::from_node(get("content_b64")?, "bad_content_b64")?;
        let content = base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| DocError::Field("bad_content_b64"))?;
        if content.len() > PRIOR_FILE_CAP {
            return Err(DocError::Field("bad_content_b64"));
        }
        if !lower_hex(&sha256, 64) || sha256 != sha256_hex(&content) {
            return Err(DocError::Field("bad_sha256"));
        }
        Ok(PriorFile {
            path,
            before: Some(FileBefore {
                mode,
                uid,
                gid,
                content,
            }),
        })
    }
}

impl Serialize for PriorFile {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use base64::Engine as _;
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("path", &self.path)?;
        m.serialize_entry("existed", &self.before.is_some())?;
        if let Some(b) = &self.before {
            m.serialize_entry("mode", &b.mode)?;
            m.serialize_entry("uid", &b.uid)?;
            m.serialize_entry("gid", &b.gid)?;
            m.serialize_entry("sha256", &sha256_hex(&b.content))?;
            m.serialize_entry(
                "content_b64",
                &base64::engine::general_purpose::STANDARD.encode(&b.content),
            )?;
        }
        m.end()
    }
}

doc_struct! {
    /// §21.9 `units[]`: `systemctl is-enabled`'s word and whether it was
    /// active.
    pub struct PriorUnit {
        name: String,
        enabled: String,
        active: bool,
    }
}

doc_struct! {
    /// §21.9 `prior.json` (enable → disable), [`PRIOR_CAP`].
    pub struct Prior {
        v: V1,
        #[serde(serialize_with = "ser_time")]
        taken_at: Timestamp,
        family: OsFamily,
        files: Vec<PriorFile>,
        units: Vec<PriorUnit>,
        packages_installed: Vec<String>,
    }
}

impl Prior {
    /// The document's bytes (compact JSON).
    pub fn to_bytes(&self) -> Result<Vec<u8>, DocError> {
        let bytes = serde_json::to_vec(self).map_err(|_| DocError::Syntax)?;
        if bytes.len() > PRIOR_CAP {
            return Err(DocError::TooLarge);
        }
        Ok(bytes)
    }
}

/// The `path` of the first `files[]` entry of a `prior.json` that fails on
/// its own (its keys, its values or its path), for the fix-by-hand
/// message; `None` when the entries are fine (or the document doesn't
/// parse). A path that isn't printable ASCII of at most 256 bytes is shown
/// as `files[<n>]`.
#[must_use]
pub fn prior_fault_file(bytes: &[u8]) -> Option<String> {
    let root = parse_doc(bytes).ok()?;
    let Some(Node::Arr(files)) = root.get("files") else {
        return None;
    };
    for (i, f) in files.iter().enumerate() {
        let keys_bad = has_duplicate(f)
            || [Pass::Unknown, Pass::Missing, Pass::Null]
                .iter()
                .any(|p| PriorFile::check_keys(f, *p).is_err());
        let value_bad = match PriorFile::from_node(f, "bad_files") {
            Ok(pf) => {
                !clean_abs_path(&pf.path) || pf.before.as_ref().is_some_and(|b| b.mode > 0o777)
            }
            Err(_) => true,
        };
        if keys_bad || value_bad {
            return Some(match f.get("path") {
                Some(Node::Str(p)) if p.len() <= 256 && printable(p, 256) => p.clone(),
                _ => format!("files[{i}]"),
            });
        }
    }
    None
}

/// A systemd unit name: `[A-Za-z0-9:_.@\\-]`, 1–128.
fn unit_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'.' | b'@' | b'\\' | b'-')
        })
}

/// A package name (§21.6 `held[].name`'s rule).
fn package_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

/// Whether a list holds a value twice.
fn has_twice<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(i, a)| items.iter().take(i).any(|b| b == a))
}

impl Doc for Prior {
    const CAP: usize = PRIOR_CAP;

    fn validate(&self) -> Result<(), DocError> {
        let f = DocError::Field;
        for file in &self.files {
            if !clean_abs_path(&file.path) || file.path == "/" {
                return Err(f("bad_path"));
            }
            if file.before.as_ref().is_some_and(|b| b.mode > 0o777) {
                return Err(f("bad_mode"));
            }
        }
        let paths: Vec<&str> = self.files.iter().map(|x| x.path.as_str()).collect();
        if has_twice(&paths) {
            return Err(f("bad_path"));
        }
        for u in &self.units {
            if !unit_name(&u.name) {
                return Err(f("bad_name"));
            }
            if !PRIOR_ENABLED_WORDS.contains(&u.enabled.as_str()) {
                return Err(f("bad_enabled"));
            }
        }
        let names: Vec<&str> = self.units.iter().map(|u| u.name.as_str()).collect();
        if has_twice(&names) {
            return Err(f("bad_name"));
        }
        if self.packages_installed.iter().any(|p| !package_name(p))
            || has_twice(&self.packages_installed)
        {
            return Err(f("bad_packages_installed"));
        }
        Ok(())
    }
}

// ---- kernel samples ------------------------------------------------------------

/// A kernel log line as a status `sample` (§21.6): every character outside
/// printable ASCII becomes `?`, every hex run of 8+ digits (with its `0x`
/// / `0X`) becomes `…`, at most 200 characters.
#[must_use]
pub fn redact_sample(line: &str) -> String {
    /// Writes the pending hex run; `prefixed`: the output ends with a `0x`
    /// / `0X` of its own (a lone `0` then the `x`), dropped with the run.
    fn flush(out: &mut String, run: &mut String, prefixed: bool) {
        if run.len() >= 8 {
            if prefixed {
                out.truncate(out.len().saturating_sub(2));
            }
            out.push('…');
        } else {
            out.push_str(run);
        }
        run.clear();
    }
    let mut out = String::new();
    let mut run = String::new();
    let mut prefixed = false;
    for c in line.chars() {
        let c = if (' '..='~').contains(&c) { c } else { '?' };
        if c.is_ascii_hexdigit() {
            run.push(c);
        } else {
            let lone_zero = run == "0";
            flush(&mut out, &mut run, prefixed);
            out.push(c);
            prefixed = lone_zero && (c == 'x' || c == 'X');
        }
    }
    flush(&mut out, &mut run, prefixed);
    out.chars().take(200).collect()
}
