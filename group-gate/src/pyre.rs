//! `re.compile(token_pattern)` and `fullmatch` for `public_paths`'
//! `token_pattern` (group-gate.py `public_config_for`), CPython 3.15.2 (the
//! production image; the vectors are generated there).
//!
//! A port of `re/_parser.py` for a subset of Python's syntax, with its
//! error texts and positions (`re.error`: `"<msg> at position N"`, plus
//! `" (line L, column C)"` when the pattern holds a newline). The parsed
//! pattern is re-emitted in Rust `regex` syntax (every literal as
//! `\x{..}`, so no Rust-only syntax such as `[a&&b]` or `[a--b]` can
//! change its meaning) and compiled anchored, `\A(?:…)\z`.
//!
//! Subset: literals, `.`, `^`, `$`, `\A` `\z` `\Z` `\b` `\B`, `\d` `\D` `\s`
//! `\S` `\w` `\W`, the `\a \f \n \r \t \v \\ \xhh \uhhhh \Uhhhhhhhh` and
//! octal escapes, escaped punctuation, character classes (ranges,
//! negation, `]` first), groups `(…)` `(?:…)`, comments `(?#…)`, `|`,
//! the quantifiers `? * + {m} {m,} {,n} {m,n} {,}` and their lazy forms.
//! Everything else Python accepts — inline flags, named groups,
//! backreferences, lookarounds, conditionals, atomic groups, possessive
//! quantifiers, `\N{…}`, lone surrogates, a repeat of something that can
//! match the empty string, more than `MAX_NEST` nested groups, a pattern
//! too big for the size limit — is `PyReError::Unsupported`: the guard
//! then denies the host (stricter than Python, never more permissive).
//!
//! Matching is only ever asked of strings of `[A-Za-z0-9._~-]` (the guard
//! checks `_TOKEN_CHARS_RE` first, `log_uri` checks `_LOG_SEG_RE` first).
//! `\d \D \s \S \w \W` are emitted as their ASCII classes and `\b \B` as
//! ASCII word boundaries (Python's Unicode categories restricted to ASCII;
//! the Unicode classes would also blow Rust's size limit on `\w{1,64}`),
//! and as no such string holds `\n`, Python's `$` (end, or before a final
//! `\n`) is `\z`: exact on every ASCII string without `\n`, which is all
//! `fullmatch` answers for. Lazy and greedy quantifiers accept the same
//! strings under `fullmatch`, so the lazy marker is dropped.

use regex::{Regex, RegexBuilder};
use std::fmt::Write as _;

/// `_sre.MAXREPEAT` (CPython 3.15.2, 64-bit).
pub const MAXREPEAT: u64 = 4_294_967_295;
/// Deepest group nesting this port parses (Python has no limit short of
/// its recursion limit); deeper → `Unsupported`.
pub const MAX_NEST: usize = 32;
/// The compiled-program size limit (bytes) for the Rust regex.
const SIZE_LIMIT: usize = 1 << 20;

/// Why `compile` refused a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PyReError {
    /// `re.error` (`re.PatternError`): its exact `str(e)`.
    Python(String),
    /// Python raises `OverflowError("the repetition number is too large")`
    /// (not an `re.error`: `public_config_for` does not catch it, the
    /// request's handler dies). Rust denies instead.
    Overflow,
    /// Outside this port's subset (Python may accept it): Rust denies.
    Unsupported(&'static str),
}

/// A compiled `token_pattern`.
#[derive(Debug, Clone)]
pub struct PyPattern {
    source: String,
    regex: Regex,
}

impl PyPattern {
    /// The pattern text as written in the policy file.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// `pattern.fullmatch(s) is not None`, for an ASCII string with no
    /// `\n` (every caller passes `[A-Za-z0-9._~-]` only; any other string
    /// answers `false`, which no caller reaches).
    pub fn fullmatch(&self, s: &str) -> bool {
        s.is_ascii() && !s.contains('\n') && self.regex.is_match(s)
    }
}

/// `re.compile(pattern)` (no flags).
pub fn compile(pattern: &str) -> Result<PyPattern, PyReError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut src = Source {
        chars: &chars,
        index: 0,
        next: None,
        groups: 1,
        open: Vec::new(),
        unsupported: None,
    };
    src.advance()?;
    let alt = src.parse_sub(0)?;
    if src.next.is_some() {
        return Err(src.error("unbalanced parenthesis", 0));
    }
    if let Some(what) = src.unsupported {
        return Err(PyReError::Unsupported(what));
    }
    let mut body = String::new();
    emit_alt(&alt, &mut body)?;
    let regex = RegexBuilder::new(&format!("\\A(?:{body})\\z"))
        .size_limit(SIZE_LIMIT)
        .dfa_size_limit(SIZE_LIMIT)
        .build()
        .map_err(|_| PyReError::Unsupported("too large for this gate"))?;
    Ok(PyPattern {
        source: pattern.to_string(),
        regex,
    })
}

// ── Tokenizer ────────────────────────────────────────────────────────

/// One `Tokenizer` token: a character, or `\` and the next character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Char(char),
    Esc(char),
}

impl Tok {
    fn len(self) -> usize {
        match self {
            Tok::Char(_) => 1,
            Tok::Esc(_) => 2,
        }
    }

    fn text(self) -> String {
        match self {
            Tok::Char(c) => c.to_string(),
            Tok::Esc(c) => format!("\\{c}"),
        }
    }

    fn is_char(self, want: char) -> bool {
        self == Tok::Char(want)
    }
}

fn is_digit(t: Option<Tok>) -> bool {
    matches!(t, Some(Tok::Char(c)) if c.is_ascii_digit())
}

fn is_octdigit(t: Option<Tok>) -> bool {
    matches!(t, Some(Tok::Char('0'..='7')))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    Begin,
    End,
    BeginString,
    EndString,
    Boundary,
    NonBoundary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cat {
    Digit,
    NotDigit,
    Space,
    NotSpace,
    Word,
    NotWord,
}

impl Cat {
    fn from_letter(c: char) -> Option<Cat> {
        Some(match c {
            'd' => Cat::Digit,
            'D' => Cat::NotDigit,
            's' => Cat::Space,
            'S' => Cat::NotSpace,
            'w' => Cat::Word,
            'W' => Cat::NotWord,
            _ => return None,
        })
    }

    /// The class's ASCII part (Python's Unicode categories on ASCII: `\d`
    /// = 0-9, `\w` = alnum + `_`, `\s` = `str.isspace()`, which includes
    /// \x1c-\x1f), as items for inside a Rust class.
    fn ascii_items(self) -> &'static str {
        match self {
            Cat::Digit | Cat::NotDigit => "0-9",
            Cat::Space | Cat::NotSpace => "\\x{9}-\\x{D}\\x{1C}-\\x{20}",
            Cat::Word | Cat::NotWord => "0-9A-Za-z_",
        }
    }

    fn negated(self) -> bool {
        matches!(self, Cat::NotDigit | Cat::NotSpace | Cat::NotWord)
    }

    /// A standalone Rust class for the category, exact on ASCII strings.
    fn rust(self) -> String {
        let neg = if self.negated() { "^" } else { "" };
        format!("[{neg}{}]", self.ascii_items())
    }
}

/// `ESCAPES` (the `\b` entry applies inside a class only).
fn simple_escape(c: char) -> Option<u32> {
    Some(match c {
        'a' => 7,
        'b' => 8,
        'f' => 12,
        'n' => 10,
        'r' => 13,
        't' => 9,
        'v' => 11,
        '\\' => 92,
        _ => return None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Code {
    Lit(u32),
    Cat(Cat),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Lit(u32),
    Range(u32, u32),
    Cat(Cat),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Lit(u32),
    Any,
    Class {
        negate: bool,
        items: Vec<Item>,
    },
    Cat(Cat),
    At(At),
    Group(Vec<Vec<Node>>),
    /// A backreference (flagged unsupported; parsing goes on so that
    /// Python's later errors still win).
    Backref,
    Repeat {
        min: u64,
        max: Option<u64>,
        item: Box<Node>,
    },
}

struct Source<'a> {
    chars: &'a [char],
    index: usize,
    next: Option<Tok>,
    /// `state.groups` (1 + groups opened so far).
    groups: u64,
    /// Groups opened and not yet closed.
    open: Vec<u64>,
    unsupported: Option<&'static str>,
}

const SPECIAL_CHARS: &str = ".\\[{()*+?^$|";

impl Source<'_> {
    fn flag(&mut self, what: &'static str) {
        if self.unsupported.is_none() {
            self.unsupported = Some(what);
        }
    }

    /// `Tokenizer.__next`.
    fn advance(&mut self) -> Result<(), PyReError> {
        let i = self.index;
        match self.chars.get(i) {
            None => {
                self.next = None;
                Ok(())
            }
            Some('\\') => {
                let Some(&c) = i.checked_add(1).and_then(|j| self.chars.get(j)) else {
                    let pos = self.chars.len().saturating_sub(1);
                    return Err(self.error_at("bad escape (end of pattern)", pos));
                };
                self.index = i.saturating_add(2);
                self.next = Some(Tok::Esc(c));
                Ok(())
            }
            Some(&c) => {
                self.index = i.saturating_add(1);
                self.next = Some(Tok::Char(c));
                Ok(())
            }
        }
    }

    fn get(&mut self) -> Result<Option<Tok>, PyReError> {
        let this = self.next;
        self.advance()?;
        Ok(this)
    }

    fn matches(&mut self, c: char) -> Result<bool, PyReError> {
        if self.next == Some(Tok::Char(c)) {
            self.advance()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn tell(&self) -> usize {
        self.index.saturating_sub(self.next.map_or(0, |t| t.len()))
    }

    fn seek(&mut self, index: usize) -> Result<(), PyReError> {
        self.index = index;
        self.advance()
    }

    /// `getwhile(n, charset)` over single-character tokens.
    fn getwhile(&mut self, n: usize, ok: fn(char) -> bool) -> Result<String, PyReError> {
        let mut out = String::new();
        for _ in 0..n {
            match self.next {
                Some(Tok::Char(c)) if ok(c) => {
                    out.push(c);
                    self.advance()?;
                }
                _ => break,
            }
        }
        Ok(out)
    }

    /// `source.error(msg, offset)`.
    fn error(&self, msg: &str, offset: usize) -> PyReError {
        match self.tell().checked_sub(offset) {
            Some(pos) => self.error_at(msg, pos),
            None => PyReError::Unsupported("error position"),
        }
    }

    /// `re.error(msg, pattern, pos)`'s `str()`.
    fn error_at(&self, msg: &str, pos: usize) -> PyReError {
        let mut text = format!("{msg} at position {pos}");
        if self.chars.contains(&'\n') {
            let before = self.chars.get(..pos).unwrap_or(self.chars);
            let lineno = before
                .iter()
                .filter(|&&c| c == '\n')
                .count()
                .saturating_add(1);
            let colno = match before.iter().rposition(|&c| c == '\n') {
                Some(nl) => pos.saturating_sub(nl),
                None => pos.saturating_add(1),
            };
            let _ = write!(text, " (line {lineno}, column {colno})");
        }
        PyReError::Python(text)
    }

    /// The `\x`, `\u`, `\U` escapes (same in and out of a class).
    fn hex_escape(&mut self, c: char) -> Result<u32, PyReError> {
        let want = match c {
            'x' => 2,
            'u' => 4,
            _ => 8,
        };
        let digits = self.getwhile(want, |d| d.is_ascii_hexdigit())?;
        let escape = format!("\\{c}{digits}");
        if digits.len() != want {
            return Err(self.error(
                &format!("incomplete escape {escape}"),
                escape.chars().count(),
            ));
        }
        let value = u32::from_str_radix(&digits, 16)
            .map_err(|_| self.error(&format!("bad escape {escape}"), escape.chars().count()))?;
        if c == 'U' && value > 0x10_FFFF {
            return Err(self.error(&format!("bad escape {escape}"), escape.chars().count()));
        }
        Ok(value)
    }

    /// `_class_escape(source, escape)`.
    fn class_escape(&mut self, c: char) -> Result<Code, PyReError> {
        if let Some(v) = simple_escape(c) {
            return Ok(Code::Lit(v));
        }
        if let Some(cat) = Cat::from_letter(c) {
            return Ok(Code::Cat(cat));
        }
        match c {
            'x' | 'u' | 'U' => Ok(Code::Lit(self.hex_escape(c)?)),
            'N' => Err(PyReError::Unsupported("\\N{...} escape")),
            '0'..='7' => {
                let more = self.getwhile(2, |d| ('0'..='7').contains(&d))?;
                let escape = format!("\\{c}{more}");
                let digits = format!("{c}{more}");
                let value = u32::from_str_radix(&digits, 8)
                    .map_err(|_| PyReError::Unsupported("octal escape"))?;
                if value > 0o377 {
                    return Err(self.error(
                        &format!("octal escape value {escape} outside of range 0-0o377"),
                        escape.chars().count(),
                    ));
                }
                Ok(Code::Lit(value))
            }
            _ if c.is_ascii_alphanumeric() => Err(self.error(&format!("bad escape \\{c}"), 2)),
            _ => Ok(Code::Lit(u32::from(c))),
        }
    }

    /// `_escape(source, escape, state)`.
    fn escape(&mut self, c: char) -> Result<Node, PyReError> {
        let at = match c {
            'A' => Some(At::BeginString),
            'b' => Some(At::Boundary),
            'B' => Some(At::NonBoundary),
            'z' | 'Z' => Some(At::EndString),
            _ => None,
        };
        if let Some(at) = at {
            return Ok(Node::At(at));
        }
        if let Some(cat) = Cat::from_letter(c) {
            return Ok(Node::Cat(cat));
        }
        if let Some(v) = simple_escape(c) {
            return Ok(Node::Lit(v));
        }
        match c {
            'x' | 'u' | 'U' => Ok(Node::Lit(self.hex_escape(c)?)),
            'N' => Err(PyReError::Unsupported("\\N{...} escape")),
            '0' => {
                let more = self.getwhile(2, |d| ('0'..='7').contains(&d))?;
                let value = u32::from_str_radix(&format!("0{more}"), 8)
                    .map_err(|_| PyReError::Unsupported("octal escape"))?;
                Ok(Node::Lit(value))
            }
            '1'..='9' => {
                let mut escape = format!("\\{c}");
                if is_digit(self.next) {
                    let Some(Tok::Char(d)) = self.get()? else {
                        return Err(PyReError::Unsupported("escape"));
                    };
                    escape.push(d);
                    let first_oct = ('0'..='7').contains(&c);
                    let second_oct = ('0'..='7').contains(&d);
                    if first_oct && second_oct && is_octdigit(self.next) {
                        let Some(Tok::Char(e)) = self.get()? else {
                            return Err(PyReError::Unsupported("escape"));
                        };
                        escape.push(e);
                        let value = u32::from_str_radix(escape.get(1..).unwrap_or(""), 8)
                            .map_err(|_| PyReError::Unsupported("octal escape"))?;
                        if value > 0o377 {
                            return Err(self.error(
                                &format!("octal escape value {escape} outside of range 0-0o377"),
                                escape.chars().count(),
                            ));
                        }
                        return Ok(Node::Lit(value));
                    }
                }
                let digits = escape.get(1..).unwrap_or("");
                let group: u64 = digits
                    .parse()
                    .map_err(|_| PyReError::Unsupported("group reference"))?;
                let len = escape.chars().count();
                if group < self.groups {
                    if self.open.contains(&group) {
                        return Err(self.error("cannot refer to an open group", len));
                    }
                    self.flag("backreference");
                    return Ok(Node::Backref);
                }
                Err(self.error(
                    &format!("invalid group reference {group}"),
                    len.saturating_sub(1),
                ))
            }
            _ if c.is_ascii_alphabetic() => Err(self.error(&format!("bad escape \\{c}"), 2)),
            _ => Ok(Node::Lit(u32::from(c))),
        }
    }

    /// `_parse_sub`: an alternation.
    fn parse_sub(&mut self, nested: usize) -> Result<Vec<Vec<Node>>, PyReError> {
        if nested > MAX_NEST.saturating_mul(2) {
            return Err(PyReError::Unsupported("groups nested too deeply"));
        }
        let mut items = Vec::new();
        loop {
            items.push(self.parse(nested.saturating_add(1))?);
            if !self.matches('|')? {
                break;
            }
        }
        Ok(items)
    }

    /// `_parse`: one branch.
    fn parse(&mut self, nested: usize) -> Result<Vec<Node>, PyReError> {
        let mut sub: Vec<Node> = Vec::new();
        while let Some(this) = self.next {
            if this.is_char('|') || this.is_char(')') {
                break;
            }
            self.get()?;
            let c = match this {
                Tok::Esc(c) => {
                    let node = self.escape(c)?;
                    sub.push(node);
                    continue;
                }
                Tok::Char(c) => c,
            };
            if !SPECIAL_CHARS.contains(c) {
                sub.push(Node::Lit(u32::from(c)));
            } else if c == '[' {
                let node = self.parse_class()?;
                sub.push(node);
            } else if matches!(c, '?' | '*' | '+' | '{') {
                self.parse_repeat(c, &mut sub)?;
            } else if c == '.' {
                sub.push(Node::Any);
            } else if c == '(' {
                if let Some(node) = self.parse_group(nested)? {
                    sub.push(node);
                }
            } else if c == '^' {
                sub.push(Node::At(At::Begin));
            } else if c == '$' {
                sub.push(Node::At(At::End));
            } else {
                return Err(PyReError::Unsupported("special character"));
            }
        }
        Ok(sub)
    }

    fn parse_class(&mut self) -> Result<Node, PyReError> {
        let here = self.tell().saturating_sub(1);
        let negate = self.matches('^')?;
        let mut set: Vec<Item> = Vec::new();
        loop {
            let this = self.get()?;
            let this = match this {
                None => {
                    let off = self.tell().saturating_sub(here);
                    return Err(self.error("unterminated character set", off));
                }
                Some(t) => t,
            };
            let code1 = match this {
                Tok::Char(']') if !set.is_empty() => break,
                Tok::Esc(c) => self.class_escape(c)?,
                Tok::Char(c) => Code::Lit(u32::from(c)),
            };
            if self.matches('-')? {
                let that = self.get()?;
                let that = match that {
                    None => {
                        let off = self.tell().saturating_sub(here);
                        return Err(self.error("unterminated character set", off));
                    }
                    Some(t) => t,
                };
                if that.is_char(']') {
                    set.push(item(code1));
                    set.push(Item::Lit(u32::from('-')));
                    break;
                }
                let code2 = match that {
                    Tok::Esc(c) => self.class_escape(c)?,
                    Tok::Char(c) => Code::Lit(u32::from(c)),
                };
                let msg = format!("bad character range {}-{}", this.text(), that.text());
                let off = this.len().saturating_add(1).saturating_add(that.len());
                match (code1, code2) {
                    (Code::Lit(lo), Code::Lit(hi)) if hi >= lo => set.push(Item::Range(lo, hi)),
                    _ => return Err(self.error(&msg, off)),
                }
            } else {
                set.push(item(code1));
            }
        }
        Ok(Node::Class { negate, items: set })
    }

    fn parse_repeat(&mut self, this: char, sub: &mut Vec<Node>) -> Result<(), PyReError> {
        let here = self.tell();
        let (min, max) = match this {
            '?' => (0, Some(1)),
            '*' => (0, None),
            '+' => (1, None),
            _ => {
                if self.next == Some(Tok::Char('}')) {
                    sub.push(Node::Lit(u32::from('{')));
                    return Ok(());
                }
                let lo = self.getwhile(usize::MAX, |d| d.is_ascii_digit())?;
                let hi = if self.matches(',')? {
                    self.getwhile(usize::MAX, |d| d.is_ascii_digit())?
                } else {
                    lo.clone()
                };
                if !self.matches('}')? {
                    sub.push(Node::Lit(u32::from('{')));
                    self.seek(here)?;
                    return Ok(());
                }
                let mut min = 0;
                let mut max = None;
                if !lo.is_empty() {
                    min = repeat_number(&lo)?;
                }
                if !hi.is_empty() {
                    let m = repeat_number(&hi)?;
                    if m < min {
                        let off = self.tell().saturating_sub(here);
                        return Err(self.error("min repeat greater than max repeat", off));
                    }
                    max = Some(m);
                }
                (min, max)
            }
        };
        let off = self.tell().saturating_sub(here).saturating_add(1);
        match sub.last() {
            None | Some(Node::At(_)) => return Err(self.error("nothing to repeat", off)),
            Some(Node::Repeat { .. }) => return Err(self.error("multiple repeat", off)),
            Some(_) => {}
        }
        if !self.matches('?')? && self.matches('+')? {
            self.flag("possessive quantifier");
        }
        let Some(last) = sub.pop() else {
            return Err(PyReError::Unsupported("repeat"));
        };
        sub.push(Node::Repeat {
            min,
            max,
            item: Box::new(last),
        });
        Ok(())
    }

    /// `(`: `None` for a comment (nothing appended).
    fn parse_group(&mut self, nested: usize) -> Result<Option<Node>, PyReError> {
        let start = self.tell().saturating_sub(1);
        let mut capture = true;
        if self.matches('?')? {
            let ch = self.get()?;
            match ch {
                None => return Err(self.error("unexpected end of pattern", 0)),
                Some(Tok::Char(':')) => capture = false,
                Some(Tok::Char('#')) => {
                    loop {
                        if self.next.is_none() {
                            let off = self.tell().saturating_sub(start);
                            return Err(self.error("missing ), unterminated comment", off));
                        }
                        if self.get()? == Some(Tok::Char(')')) {
                            break;
                        }
                    }
                    return Ok(None);
                }
                Some(Tok::Char('P' | '=' | '!' | '<' | '(' | '>')) => {
                    return Err(PyReError::Unsupported("group extension"))
                }
                Some(Tok::Char('i' | 'L' | 'm' | 's' | 'x' | 'a' | 'u' | '-')) => {
                    return Err(PyReError::Unsupported("inline flags"))
                }
                Some(t) => {
                    return Err(self.error(
                        &format!("unknown extension ?{}", t.text()),
                        t.len().saturating_add(1),
                    ))
                }
            }
        }
        if nested > MAX_NEST.saturating_mul(2) {
            return Err(PyReError::Unsupported("groups nested too deeply"));
        }
        let gid = if capture {
            let g = self.groups;
            self.groups = g.saturating_add(1);
            self.open.push(g);
            Some(g)
        } else {
            None
        };
        let p = self.parse_sub(nested.saturating_add(1))?;
        if !self.matches(')')? {
            let off = self.tell().saturating_sub(start);
            return Err(self.error("missing ), unterminated subpattern", off));
        }
        if let Some(g) = gid {
            self.open.retain(|&o| o != g);
        }
        Ok(Some(Node::Group(p)))
    }
}

fn item(code: Code) -> Item {
    match code {
        Code::Lit(v) => Item::Lit(v),
        Code::Cat(c) => Item::Cat(c),
    }
}

/// `int(digits)` for a `{m,n}` bound; `>= MAXREPEAT` → `OverflowError`.
fn repeat_number(digits: &str) -> Result<u64, PyReError> {
    let trimmed = digits.trim_start_matches('0');
    if trimmed.len() > 10 {
        return Err(PyReError::Overflow);
    }
    let n: u64 = if trimmed.is_empty() {
        0
    } else {
        trimmed.parse().map_err(|_| PyReError::Overflow)?
    };
    if n >= MAXREPEAT {
        return Err(PyReError::Overflow);
    }
    Ok(n)
}

// ── Emission (Rust regex syntax) ─────────────────────────────────────

fn nullable_alt(alt: &[Vec<Node>]) -> bool {
    alt.iter().any(|seq| seq.iter().all(nullable))
}

fn nullable(node: &Node) -> bool {
    match node {
        Node::Lit(_) | Node::Any | Node::Class { .. } | Node::Cat(_) => false,
        Node::At(_) | Node::Backref => true,
        Node::Group(alt) => nullable_alt(alt),
        Node::Repeat { min, item, .. } => *min == 0 || nullable(item),
    }
}

fn scalar(v: u32, out: &mut String) -> Result<(), PyReError> {
    if char::from_u32(v).is_none() {
        return Err(PyReError::Unsupported("lone surrogate"));
    }
    let _ = write!(out, "\\x{{{v:X}}}");
    Ok(())
}

fn emit_alt(alt: &[Vec<Node>], out: &mut String) -> Result<(), PyReError> {
    for (i, seq) in alt.iter().enumerate() {
        if i > 0 {
            out.push('|');
        }
        for node in seq {
            emit(node, out)?;
        }
    }
    Ok(())
}

fn emit(node: &Node, out: &mut String) -> Result<(), PyReError> {
    match node {
        Node::Lit(v) => scalar(*v, out)?,
        Node::Any => out.push_str("[^\\n]"),
        Node::Cat(c) => out.push_str(&c.rust()),
        Node::At(at) => out.push_str(match at {
            At::Begin | At::BeginString => "\\A",
            At::End | At::EndString => "\\z",
            At::Boundary => "(?-u:\\b)",
            At::NonBoundary => "(?-u:\\B)",
        }),
        Node::Class { negate, items } => {
            out.push('[');
            if *negate {
                out.push('^');
            }
            for it in items {
                match it {
                    Item::Lit(v) => scalar(*v, out)?,
                    Item::Range(lo, hi) => {
                        scalar(*lo, out)?;
                        out.push('-');
                        scalar(*hi, out)?;
                    }
                    Item::Cat(c) => out.push_str(&c.rust()),
                }
            }
            out.push(']');
        }
        Node::Group(alt) => {
            out.push_str("(?:");
            emit_alt(alt, out)?;
            out.push(')');
        }
        Node::Backref => return Err(PyReError::Unsupported("backreference")),
        Node::Repeat { min, max, item } => {
            if nullable(item) {
                return Err(PyReError::Unsupported(
                    "a repeat of something that can match the empty string",
                ));
            }
            out.push_str("(?:");
            emit(item, out)?;
            out.push(')');
            match max {
                Some(m) => {
                    let _ = write!(out, "{{{min},{m}}}");
                }
                None => {
                    let _ = write!(out, "{{{min},}}");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    fn err(p: &str) -> String {
        match compile(p) {
            Err(PyReError::Python(t)) => t,
            other => panic!("{p:?}: {other:?}"),
        }
    }

    #[test]
    fn python_errors() {
        assert_eq!(err("^[a$"), "unterminated character set at position 1");
        assert_eq!(err("^a**$"), "multiple repeat at position 3");
        assert_eq!(err("\\"), "bad escape (end of pattern) at position 0");
        assert_eq!(
            err("^a\n(b$"),
            "missing ), unterminated subpattern at position 3 (line 2, column 1)"
        );
        assert_eq!(err("^(a)\\2$"), "invalid group reference 2 at position 5");
    }

    #[test]
    fn subset_matches() {
        let p = compile("^[A-Za-z0-9-]{1,32}$").unwrap();
        assert!(p.fullmatch("AbC123"));
        assert!(!p.fullmatch("a.b"));
        assert!(!p.fullmatch(&"a".repeat(33)));
        // Rust-only class syntax is literal in Python, and stays literal.
        let p = compile("^[a&&b]$").unwrap();
        assert!(p.fullmatch("&"));
        assert!(!p.fullmatch("ab"));
        assert_eq!(
            compile("^a{99999999999}$").unwrap_err(),
            PyReError::Overflow
        );
        assert!(matches!(compile("^(?i)a$"), Err(PyReError::Unsupported(_))));
        assert!(matches!(compile("^(a*)*$"), Err(PyReError::Unsupported(_))));
    }
}
