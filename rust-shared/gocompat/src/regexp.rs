//! regexp — Go `regexp` (RE2) matching for fixed patterns, on the `regex`
//! crate's `bytes::Regex`.
//!
//! The two engines agree only pattern by pattern, so a [`Pattern`] is built
//! from a `&'static str` alone (never from input), and every pattern a
//! component uses has a test that replays Go's own answers on it (enroll:
//! `enroll/tests/regexp.rs`, `regexp_patterns_match_go`). The rules those
//! tests rely on:
//!
//! - flags are both engines' defaults, set explicitly here: no `(?i)`, no
//!   `(?m)` (`^` / `$` are the start / end of the text, `$` never matches
//!   before a final `\n`), no `(?s)`, no `(?U)`, no `(?x)`;
//! - Go reads the text as UTF-8 runes, an invalid byte as U+FFFD of width
//!   1; in Unicode mode `regex::bytes` never matches an invalid byte with a
//!   class or `.`. The two agree when the pattern's classes are ASCII-only
//!   and positive (U+FFFD is in none of them, so neither matches there). A
//!   negated class must be written with `(?-u:…)` so it matches each byte
//!   that is not in the (ASCII) set, which matches the same runs Go's
//!   rune-level negated class matches (a multi-byte rune is a run of bytes
//!   >= 0x80, none in the set);
//! - both are leftmost-first (Perl) for submatches.

use regex::bytes::{Regex, RegexBuilder};

/// A compiled pattern; `new` takes only a `&'static str`.
#[derive(Debug, Clone)]
pub struct Pattern {
    re: Regex,
}

impl Pattern {
    /// Compiles `pattern` with Go's default flags (see the module doc).
    pub fn new(pattern: &'static str) -> Result<Pattern, String> {
        let re = RegexBuilder::new(pattern)
            .unicode(true)
            .case_insensitive(false)
            .multi_line(false)
            .dot_matches_new_line(false)
            .crlf(false)
            .swap_greed(false)
            .ignore_whitespace(false)
            .octal(false)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Pattern { re })
    }

    /// Go `Regexp.MatchString`.
    pub fn is_match(&self, s: &[u8]) -> bool {
        self.re.is_match(s)
    }

    /// Go `Regexp.FindStringSubmatch`: `None` without a match, else the
    /// whole match then each group (an unmatched group is empty, as Go's
    /// `""`).
    pub fn find_submatch<'a>(&self, s: &'a [u8]) -> Option<Vec<&'a [u8]>> {
        let caps = self.re.captures(s)?;
        Some(
            caps.iter()
                .map(|m| m.map(|m| m.as_bytes()).unwrap_or_default())
                .collect(),
        )
    }

    /// Go `Regexp.ReplaceAllString(s, repl)` for a `repl` without `$`
    /// (Go would expand it; `None` then, never a guess). Only for patterns
    /// that never match the empty string (Go and the crate differ on where
    /// an empty match may follow another).
    pub fn replace_all_literal(&self, s: &[u8], repl: &'static [u8]) -> Option<Vec<u8>> {
        if repl.contains(&b'$') {
            return None;
        }
        Some(
            self.re
                .replace_all(s, regex::bytes::NoExpand(repl))
                .into_owned(),
        )
    }
}
