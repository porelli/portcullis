//! run.py's `Binder` (D3 binding) for tests/diff_fixed.rs: the same
//! placeholders in the same order, with run.py's regular expressions
//! written out by hand (no regex crate): PEM blocks, the random JSON
//! fields, invite tokens, query values, dash-form serials and captures;
//! and for proxy scenarios (`vault_times`) Vault's own times
//! (`${VTIME<n>}` with their offsets), SSH certificates and keys, the
//! proxy-only JSON fields, colon-hex serials, UUIDs and the key hashes
//! of certificate and SSH certificate shapes (`${KEYH<n>}`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::http::py_space;

fn clen(s: &str) -> usize {
    s.chars().count()
}

/// Python's `\w` (str patterns): alphanumeric or `_`.
fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `\b` at char index `i` of `s`.
fn boundary(s: &[char], i: usize) -> bool {
    let before = i > 0 && word(s[i - 1]);
    let after = i < s.len() && word(s[i]);
    before != after
}

fn starts(s: &[char], at: usize, lit: &str) -> bool {
    let l: Vec<char> = lit.chars().collect();
    at + l.len() <= s.len() && s[at..at + l.len()] == l[..]
}

fn b64c(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '+' || c == '/'
}

fn sha8(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .take(4)
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// run.py `JSON_RANDOM` (Some(None) = known, never bound).
fn json_random(name: &str) -> Option<Option<&'static str>> {
    Some(Some(match name {
        "client_token" => "VTOKEN",
        "accessor" | "secret_id_accessor" => "ACCESSOR",
        "entity_id" => "ENTITY",
        "request_id" => "REQID",
        "lease_id" => "LEASE",
        "token" => "TOKEN",
        "code" => "CODE",
        "password" => "PASSWORD",
        "access_token" => "ATOKEN",
        "id_token" => "IDTOKEN",
        "refresh_token" => "RTOKEN",
        "p12" | "pkcs12" => "P12",
        "nonce" => "NONCE",
        "state" => "STATE",
        "private_key" => "KEY",
        "serial_number" | "serial" => "SERIAL",
        "kid" => "KID",
        "x" => "JWKX",
        "y" => "JWKY",
        "url" => return Some(None),
        _ => return None,
    }))
}

/// run.py `PROXY_RANDOM` (`issuer_name`: known, never bound).
fn proxy_random(name: &str) -> Option<&'static str> {
    match name {
        "authority_key_id" | "subject_key_id" => Some("KEYID"),
        "issuer_id" | "key_id" => Some("VID"),
        "public_key" => Some("PUBKEY"),
        "signed_key" => Some("SSHCERT"),
        _ => None,
    }
}

const UNIX_TIME_FIELDS: [&str; 10] = [
    "expiration",
    "revocation_time",
    "issue_time",
    "expire_time",
    "creation_time",
    "last_renewal_time",
    "not_after",
    "not_before",
    "valid_after",
    "valid_before",
];

// ── fixtures.py's DER and OpenSSH readers (only what the shapes bind) ──

/// `der_read`: (tag, content start, end); None where Python raises.
fn der_read(b: &[u8], at: usize) -> Option<(u8, usize, usize)> {
    let tag = *b.get(at)?;
    let mut at = at + 1;
    if tag & 0x1f == 0x1f {
        while b.get(at)? & 0x80 != 0 {
            at += 1;
        }
        at += 1;
    }
    let mut n = usize::from(*b.get(at)?);
    at += 1;
    if n & 0x80 != 0 {
        let k = n & 0x7f;
        n = b[at.min(b.len())..(at + k).min(b.len())]
            .iter()
            .try_fold(0usize, |a, x| {
                a.checked_mul(256)?.checked_add(usize::from(*x))
            })?;
        at += k;
    }
    Some((tag, at, at.checked_add(n)?))
}

fn der_children(b: &[u8], start: usize, end: usize) -> Option<Vec<(u8, usize, usize)>> {
    let mut out = Vec::new();
    let mut at = start;
    while at < end {
        let t = der_read(b, at)?;
        at = t.2;
        out.push(t);
    }
    Some(out)
}

/// `cert_summary(der)["key_sha8"]`: the sha256 (8 hex) of the subject
/// key's BIT STRING contents. None where cert_summary gives the unparsed
/// shape (no key hash: nothing to bind).
fn cert_key_sha8(der: &[u8]) -> Option<String> {
    let (_, s, e) = der_read(der, 0)?;
    let top = der_children(der, s, e)?;
    if top.len() < 3 {
        return None;
    }
    let tbs = top[0];
    let f = der_children(der, tbs.1, tbs.2)?;
    let i = usize::from(f.first()?.0 == 0xa0);
    let spki_t = f.get(i + 5)?;
    let spki = der_children(der, spki_t.1, spki_t.2)?;
    let key = spki.get(1)?;
    Some(sha8(der.get(key.1..key.2)?))
}

/// Python `base64.b64decode` (non-strict: binascii.a2b_base64's loop).
fn b64decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut quad, mut pads, mut left) = (0u8, 0u8, 0u32);
    for c in s.chars() {
        if !c.is_ascii() {
            return None;
        }
        if c == '=' {
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    return Some(out);
                }
            }
            continue;
        }
        if !b64c(c) {
            continue;
        }
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' => 62,
            _ => 63,
        };
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = v;
            }
            1 => {
                quad = 2;
                out.push(((left << 2) | (v >> 4)) as u8);
                left = v & 0x0f;
            }
            2 => {
                quad = 3;
                out.push(((left << 4) | (v >> 2)) as u8);
                left = v & 0x03;
            }
            _ => {
                quad = 0;
                out.push(((left << 6) | v) as u8);
                left = 0;
            }
        }
    }
    (quad == 0).then_some(out)
}

/// `_ssh_str`: struct.error (None) only when 4 length bytes are missing.
fn ssh_str(b: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let l = b.get(at..at + 4)?;
    let n = u32::from_be_bytes([l[0], l[1], l[2], l[3]]) as usize;
    let s = (at + 4).min(b.len());
    let e = (at + 4).saturating_add(n).min(b.len());
    Some((&b[s..e], at + 4 + n))
}

/// `ssh_cert_summary(line)[0]["signer_sha8"]` (None = the unparsed shape).
fn ssh_signer_sha8(line: &str) -> Option<String> {
    let parts: Vec<&str> = line.trim_matches(py_space).split(' ').collect();
    let b = b64decode(parts.get(1)?)?;
    let (typ, at) = ssh_str(&b, 0)?;
    let (_, mut at) = ssh_str(&b, at)?;
    let t = std::str::from_utf8(typ).ok()?;
    let nkey = match t {
        "ecdsa-sha2-nistp256-cert-v01@openssh.com"
        | "ecdsa-sha2-nistp384-cert-v01@openssh.com"
        | "ecdsa-sha2-nistp521-cert-v01@openssh.com"
        | "ssh-rsa-cert-v01@openssh.com" => 2,
        _ => 1,
    };
    for _ in 0..nkey {
        at = ssh_str(&b, at)?.1;
    }
    b.get(at..at + 12)?;
    at += 12;
    let (_, at) = ssh_str(&b, at)?;
    let (princ, at) = ssh_str(&b, at)?;
    b.get(at..at + 16)?;
    let at = at + 16;
    let (_, at) = ssh_str(&b, at)?;
    let (_, at) = ssh_str(&b, at)?;
    let (_, at) = ssh_str(&b, at)?;
    let (signer, _) = ssh_str(&b, at)?;
    let mut p = 0;
    while p < princ.len() {
        p = ssh_str(princ, p)?.1;
    }
    Some(sha8(signer))
}

// ── times ──────────────────────────────────────────────────────────────

/// calendar.timegm of (y, m, d, h, mi, s): days of (y, m, 1) + d - 1.
pub fn timegm(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> i64 {
    assert!((1..=12).contains(&mo) && y >= 1, "date({y}, {mo}, 1)");
    let (yy, mm) = if mo <= 2 {
        (y - 1, mo + 9)
    } else {
        (y, mo - 3)
    };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * mm + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468 + d - 1;
    ((days * 24 + h) * 60 + mi) * 60 + s
}

fn num(s: &[char], a: usize, b: usize) -> i64 {
    s[a..b].iter().collect::<String>().parse().unwrap()
}

/// RFC3339_RE at `i` (after `\b`): its end.
fn rfc3339_at(s: &[char], i: usize) -> Option<usize> {
    let d = |k: usize| s.get(i + k).is_some_and(char::is_ascii_digit);
    let c = |k: usize, ch: char| s.get(i + k) == Some(&ch);
    let ok = (0..4).all(d)
        && c(4, '-')
        && d(5)
        && d(6)
        && c(7, '-')
        && d(8)
        && d(9)
        && c(10, 'T')
        && d(11)
        && d(12)
        && c(13, ':')
        && d(14)
        && d(15)
        && c(16, ':')
        && d(17)
        && d(18);
    if !ok {
        return None;
    }
    let mut j = i + 19;
    if s.get(j) == Some(&'.') && s.get(j + 1).is_some_and(char::is_ascii_digit) {
        let mut k = j + 1;
        while s.get(k).is_some_and(char::is_ascii_digit) {
            k += 1;
        }
        j = k;
    }
    match s.get(j) {
        Some('Z') => Some(j + 1),
        Some('+' | '-') => {
            let z = |k: usize| s.get(j + k).is_some_and(char::is_ascii_digit);
            (z(1) && z(2) && s.get(j + 3) == Some(&':') && z(4) && z(5)).then_some(j + 6)
        }
        _ => None,
    }
}

/// fixtures.py `parse_rfc3339` of an RFC3339_RE match (Python's float
/// operations in their order).
fn parse_rfc3339(m: &[char]) -> f64 {
    let t = timegm(
        num(m, 0, 4),
        num(m, 5, 7),
        num(m, 8, 10),
        num(m, 11, 13),
        num(m, 14, 16),
        num(m, 17, 19),
    );
    let mut j = 19;
    let mut sec = t as f64;
    let mut int = true;
    if m[j] == '.' {
        let mut k = j + 1;
        while m[k].is_ascii_digit() {
            k += 1;
        }
        let frac: f64 = format!("0{}", m[j..k].iter().collect::<String>())
            .parse()
            .unwrap();
        sec += frac;
        int = false;
        j = k;
    }
    if m[j] != 'Z' {
        let sign = if m[j] == '+' { 1 } else { -1 };
        let off = sign * (num(m, j + 1, j + 3) * 3600 + num(m, j + 4, j + 6) * 60);
        if int {
            return (t - off) as f64;
        }
        sec -= off as f64;
    }
    sec
}

/// UNIX_TIME_RE at `i` (a `"`): (start, end) of its digits.
fn unix_time_at(s: &[char], i: usize) -> Option<(usize, usize)> {
    if s[i] != '"' {
        return None;
    }
    let name = UNIX_TIME_FIELDS
        .iter()
        .find(|n| starts(s, i + 1, n) && s.get(i + 1 + n.len()) == Some(&'"'))?;
    let mut j = i + 2 + name.len();
    while s.get(j).copied().is_some_and(py_space) {
        j += 1;
    }
    if s.get(j) != Some(&':') {
        return None;
    }
    j += 1;
    while s.get(j).copied().is_some_and(py_space) {
        j += 1;
    }
    let a = j;
    while s.get(j).is_some_and(char::is_ascii_digit) {
        j += 1;
    }
    (j - a >= 9 && boundary(s, j)).then_some((a, j))
}

/// Python `round(x, 3)` (correctly rounded, as Rust's `{:.3}`).
fn round3(x: f64) -> f64 {
    format!("{x:.3}").parse().unwrap()
}

// ── the matchers ──────────────────────────────────────────────────────

/// PEM_RE's matches: (start, end, label) in s (chars).
fn pem_matches(s: &[char]) -> Vec<(usize, usize, String)> {
    let begin: Vec<char> = "-----BEGIN ".chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + begin.len() <= s.len() {
        if s[i..i + begin.len()] != begin[..] {
            i += 1;
            continue;
        }
        let mut j = i + begin.len();
        let ls = j;
        while j < s.len() && (s[j].is_ascii_uppercase() || s[j].is_ascii_digit() || s[j] == ' ') {
            j += 1;
        }
        let label: String = s[ls..j].iter().collect();
        let dashes = |at: usize| at + 5 <= s.len() && s[at..at + 5].iter().all(|c| *c == '-');
        if label.is_empty() || !dashes(j) {
            i += 1;
            continue;
        }
        j += 5;
        let mut tokens = 0;
        loop {
            if j + 1 < s.len() && s[j] == '\\' && (s[j + 1] == 'n' || s[j + 1] == 'r') {
                j += 2;
            } else if j < s.len()
                && (s[j] == '\r'
                    || s[j] == '\n'
                    || s[j].is_ascii_alphanumeric()
                    || s[j] == '+'
                    || s[j] == '/'
                    || s[j] == '=')
            {
                j += 1;
            } else {
                break;
            }
            tokens += 1;
        }
        let end: Vec<char> = format!("-----END {label}-----").chars().collect();
        if tokens > 0 && j + end.len() <= s.len() && s[j..j + end.len()] == end[..] {
            out.push((i, j + end.len(), label));
            i = j + end.len();
        } else {
            i += 1;
        }
    }
    out
}

/// `AAAA[A-Za-z0-9+/]+=*` at `k` (the AAAA): its end.
fn ssh_blob_at(s: &[char], k: usize) -> Option<usize> {
    if !starts(s, k, "AAAA") {
        return None;
    }
    let mut m = k + 4;
    while m < s.len() && b64c(s[m]) {
        m += 1;
    }
    if m == k + 4 {
        return None;
    }
    while m < s.len() && s[m] == '=' {
        m += 1;
    }
    Some(m)
}

/// SSH_CERT_RE's matches (`\b[a-z0-9-]+-cert-v01@openssh\.com AAAA…`).
fn ssh_cert_matches(s: &[char]) -> Vec<(usize, usize)> {
    let cls = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if cls(s[i]) && boundary(s, i) && word(s[i]) {
            let mut j = i;
            while j < s.len() && cls(s[j]) {
                j += 1;
            }
            let run: String = s[i..j].iter().collect();
            if j - i > 9 && run.ends_with("-cert-v01") && starts(s, j, "@openssh.com ") {
                if let Some(m) = ssh_blob_at(s, j + 13) {
                    out.push((i, m));
                    i = m;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// SSH_KEY_RE's matches (`\b(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp…|sk-…) AAAA…`).
fn ssh_key_matches(s: &[char]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if boundary(s, i) && word(s[i]) {
            let mut ends: Vec<usize> = [
                "ssh-ed25519",
                "ssh-rsa",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
            ]
            .iter()
            .filter(|l| starts(s, i, l))
            .map(|l| i + l.len())
            .collect();
            if starts(s, i, "sk-") {
                let c2 =
                    |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "@.-".contains(c);
                let mut j = i + 3;
                while j < s.len() && c2(s[j]) {
                    j += 1;
                }
                if j > i + 3 {
                    ends.push(j);
                }
            }
            if let Some(m) = ends.into_iter().find_map(|e| {
                (s.get(e) == Some(&' '))
                    .then(|| ssh_blob_at(s, e + 1))
                    .flatten()
            }) {
                out.push((i, m));
                i = m;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// COLON_HEX_RE's matches (`\b[0-9a-f]{2}(?::[0-9a-f]{2}){7,}\b`).
fn colon_hex_matches(s: &[char]) -> Vec<String> {
    let hx = |c: Option<&char>| c.is_some_and(|c| c.is_ascii_digit() || ('a'..='f').contains(c));
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if boundary(s, i) && hx(s.get(i)) && hx(s.get(i + 1)) {
            let mut reps = 0;
            while s.get(i + 2 + 3 * reps) == Some(&':')
                && hx(s.get(i + 3 + 3 * reps))
                && hx(s.get(i + 4 + 3 * reps))
            {
                reps += 1;
            }
            if let Some(r) = (7..=reps).rev().find(|r| boundary(s, i + 2 + 3 * r)) {
                let e = i + 2 + 3 * r;
                out.push(s[i..e].iter().collect());
                i = e;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// UUID_RE's matches.
fn uuid_matches(s: &[char]) -> Vec<String> {
    let hx = |c: Option<&char>| c.is_some_and(|c| c.is_ascii_digit() || ('a'..='f').contains(c));
    let mut out = Vec::new();
    let mut i = 0;
    while i + 36 <= s.len() {
        let ok = boundary(s, i)
            && (0..36).all(|k| match k {
                8 | 13 | 18 | 23 => s[i + k] == '-',
                _ => hx(s.get(i + k)),
            })
            && boundary(s, i + 36);
        if ok {
            out.push(s[i..i + 36].iter().collect());
            i += 36;
        } else {
            i += 1;
        }
    }
    out
}

/// JSON_FIELD_RE's finditer: (name, value) pairs.
pub fn json_fields(s: &[char]) -> Vec<(String, String)> {
    json_field_spans(s)
        .into_iter()
        .map(|(n, v, _, _)| (n, v))
        .collect()
}

/// JSON_FIELD_RE's finditer: (name, value, value start, value end), the
/// value's span in chars (group 2's start / end).
fn json_field_spans(s: &[char]) -> Vec<(String, String, usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    'outer: while i < s.len() {
        if s[i] != '"' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        if j < s.len() && (s[j].is_ascii_alphabetic() || s[j] == '_') {
            j += 1;
            while j < s.len() && (s[j].is_ascii_alphanumeric() || s[j] == '_') {
                j += 1;
            }
        }
        if j == i + 1 || j >= s.len() || s[j] != '"' {
            i += 1;
            continue;
        }
        let name: String = s[i + 1..j].iter().collect();
        j += 1;
        while j < s.len() && py_space(s[j]) {
            j += 1;
        }
        if j >= s.len() || s[j] != ':' {
            i += 1;
            continue;
        }
        j += 1;
        while j < s.len() && py_space(s[j]) {
            j += 1;
        }
        if j >= s.len() || s[j] != '"' {
            i += 1;
            continue;
        }
        j += 1;
        let vs = j;
        loop {
            if j >= s.len() {
                i += 1;
                continue 'outer;
            }
            match s[j] {
                '"' => break,
                '\\' => {
                    if j + 1 < s.len() && s[j + 1] != '\n' {
                        j += 2;
                    } else {
                        i += 1;
                        continue 'outer;
                    }
                }
                _ => j += 1,
            }
        }
        out.push((name, s[vs..j].iter().collect(), vs, j));
        i = j + 1;
    }
    out
}

/// INVITE_RE's finditer: the tokens.
fn invites(s: &[char]) -> Vec<String> {
    let pre: Vec<char> = "/invite/".chars().collect();
    let auth: Vec<char> = "authorize".chars().collect();
    let tok = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mut out = Vec::new();
    let mut i = 0;
    while i + pre.len() <= s.len() {
        if s[i..i + pre.len()] != pre[..] {
            i += 1;
            continue;
        }
        let k = i + pre.len();
        let is_auth = k + auth.len() <= s.len()
            && s[k..k + auth.len()] == auth[..]
            && s.get(k + auth.len()).is_none_or(|c| !word(*c));
        let mut j = k;
        while j < s.len() && tok(s[j]) {
            j += 1;
        }
        if !is_auth && j - k >= 20 {
            out.push(s[k..j].iter().collect());
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// QUERY_RE's finditer: (name, value).
fn queries(s: &[char]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if s[i] != '?' && s[i] != '&' {
            i += 1;
            continue;
        }
        let mut hit = None;
        for name in ["code", "state", "token", "session_state"] {
            let n: Vec<char> = format!("{name}=").chars().collect();
            if i + 1 + n.len() <= s.len() && s[i + 1..i + 1 + n.len()] == n[..] {
                let vs = i + 1 + n.len();
                let mut j = vs;
                while j < s.len()
                    && !matches!(s[j], '&' | '"' | '\'' | '<' | '>')
                    && !py_space(s[j])
                {
                    j += 1;
                }
                if j > vs {
                    hit = Some((name.to_string(), s[vs..j].iter().collect::<String>(), j));
                }
                break;
            }
        }
        match hit {
            Some((n, v, j)) => {
                out.push((n, v));
                i = j;
            }
            None => i += 1,
        }
    }
    out
}

/// PLACEHOLDER_RE's body: `[A-Z_]+[0-9]*(?:_DASH)?`.
pub fn placeholder_name(p: &str) -> bool {
    let basic = |p: &str| {
        let n = p.trim_end_matches(|c: char| c.is_ascii_digit());
        !n.is_empty() && n.chars().all(|c| c.is_ascii_uppercase() || c == '_')
    };
    basic(p) || p.strip_suffix("_DASH").is_some_and(basic)
}

/// `${...}` occurrences replaced where `f` gives a value.
pub fn replace_ph(s: &str, f: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find("${") {
        out.push_str(&rest[..a]);
        let after = &rest[a + 2..];
        match after.find('}') {
            Some(b) => match f(&after[..b]) {
                Some(v) => {
                    out.push_str(&v);
                    rest = &after[b + 1..];
                }
                None => {
                    out.push_str("${");
                    rest = after;
                }
            },
            None => {
                out.push_str(&rest[a..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

// ── the binder ─────────────────────────────────────────────────────────

pub struct Binder {
    /// run.py `map` (value -> placeholder), in dict insertion order.
    pub order: Vec<(String, String)>,
    map: HashMap<String, String>,
    pub rev: HashMap<String, String>,
    n: HashMap<String, usize>,
    /// run.py `order`: the placeholders of `bind`, in order.
    bound: Vec<String>,
    caps: BTreeMap<String, String>,
    /// The shapes made since the last `take_shapes` (their placeholders).
    new_shapes: BTreeSet<String>,
    /// The opaque placeholders' stand-ins (fed by the replay Vault).
    pub opaque: BTreeMap<String, String>,
    clock: f64,
    pub vault_times: bool,
    vtimes: Vec<Value>,
    fix: &'static [(&'static str, &'static str)],
}

impl Binder {
    /// `Binder(fixed, clock, vault_times)`; `fix` is run.py's FIX table.
    pub fn new(
        fixed: &[(String, String)],
        clock: f64,
        vault_times: bool,
        fix: &'static [(&'static str, &'static str)],
    ) -> Binder {
        let mut b = Binder {
            order: Vec::new(),
            map: HashMap::new(),
            rev: HashMap::new(),
            n: HashMap::new(),
            bound: Vec::new(),
            caps: BTreeMap::new(),
            new_shapes: BTreeSet::new(),
            opaque: BTreeMap::new(),
            clock,
            vault_times,
            vtimes: Vec::new(),
            fix,
        };
        for (name, value) in fixed {
            if clen(value) >= 8 {
                b.set(value.clone(), format!("${{{name}}}"));
                b.rev.insert(format!("${{{name}}}"), value.clone());
            }
        }
        b
    }

    /// `map[value] = ph` (a dict keeps the first insertion's position).
    fn set(&mut self, value: String, ph: String) {
        if let Some(e) = self.order.iter_mut().find(|(v, _)| *v == value) {
            e.1.clone_from(&ph);
        } else {
            self.order.push((value.clone(), ph.clone()));
        }
        self.map.insert(value, ph);
    }

    pub fn bind(&mut self, kind: &str, value: &str) -> String {
        if value.is_empty() {
            return value.to_string();
        }
        if let Some(ph) = self.map.get(value) {
            return ph.clone();
        }
        let n = self.n.entry(kind.to_string()).or_insert(0);
        *n += 1;
        let ph = format!("${{{kind}{n}}}");
        self.set(value.to_string(), ph.clone());
        self.rev.insert(ph.clone(), value.to_string());
        self.bound.push(ph.clone());
        if kind == "SERIAL" && value.contains(':') {
            // Vault's URIs name a serial in its dash form (cert/1a-2b-...).
            let dash = value.replace(':', "-");
            let dph = format!("{}_DASH}}", &ph[..ph.len() - 1]);
            if !self.map.contains_key(&dash) {
                self.set(dash.clone(), dph.clone());
            }
            self.rev.entry(dph).or_insert(dash);
        }
        ph
    }

    fn pem_sub(&mut self, s: &str) -> String {
        let cs: Vec<char> = s.chars().collect();
        let mut out = String::new();
        let mut at = 0;
        for (a, b, label) in pem_matches(&cs) {
            out.extend(&cs[at..a]);
            let whole: String = cs[a..b].iter().collect();
            let norm = whole.replace("\\n", "\n").replace("\\r", "\r");
            if let Some(known) = self.map.get(&norm) {
                out.push_str(&known.clone());
            } else {
                let kind = match label.as_str() {
                    "CERTIFICATE" => "CERT",
                    "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => "CSR",
                    l if l.contains("PRIVATE KEY") => "KEY",
                    _ => "PEM",
                };
                let ph = self.bind(kind, &norm);
                if kind == "CERT" && self.vault_times {
                    // The body (m.group(2)) between the BEGIN and END lines.
                    let head = format!("-----BEGIN {label}-----");
                    let tail = format!("-----END {label}-----");
                    let body: String = whole[head.len()..whole.len() - tail.len()]
                        .replace("\\n", "")
                        .replace("\\r", "")
                        .chars()
                        .filter(|c| b64c(*c) || *c == '=')
                        .collect();
                    if let Some(k) = b64decode(&body).and_then(|der| cert_key_sha8(&der)) {
                        self.bind("KEYH", &k);
                    }
                }
                self.new_shapes.insert(ph.clone());
                out.push_str(&ph);
            }
            at = b;
        }
        out.extend(&cs[at..]);
        out
    }

    /// `SSH_CERT_RE.sub(self._ssh_cert, s)` then the SSH keys by order.
    fn ssh_sub(&mut self, s: &str) -> String {
        let mut s = s.to_string();
        if s.contains("-cert-v01@openssh.com AAAA") {
            let cs: Vec<char> = s.chars().collect();
            let mut out = String::new();
            let mut at = 0;
            for (a, b) in ssh_cert_matches(&cs) {
                out.extend(&cs[at..a]);
                let m: String = cs[a..b].iter().collect();
                if let Some(known) = self.map.get(&m) {
                    out.push_str(&known.clone());
                } else {
                    let ph = self.bind("SSHCERT", &m);
                    if let Some(k) = ssh_signer_sha8(&m) {
                        self.bind("KEYH", &k);
                    }
                    self.new_shapes.insert(ph.clone());
                    out.push_str(&ph);
                }
                at = b;
            }
            out.extend(&cs[at..]);
            s = out;
        }
        if s.contains(" AAAA") {
            let cs: Vec<char> = s.chars().collect();
            let mut out = String::new();
            let mut at = 0;
            for (a, b) in ssh_key_matches(&cs) {
                out.extend(&cs[at..a]);
                let m: String = cs[a..b].iter().collect();
                out.push_str(&self.bind("SSHKEY", &m));
                at = b;
            }
            out.extend(&cs[at..]);
            s = out;
        }
        s
    }

    /// `_times`: Vault's own times as ${VTIME<n>} (one pass in text order).
    fn times(&mut self, s: &str) -> String {
        let cs: Vec<char> = s.chars().collect();
        let mut hits: Vec<(usize, usize, f64)> = Vec::new();
        let mut i = 0;
        while i < cs.len() {
            if cs[i].is_ascii_digit() && boundary(&cs, i) {
                if let Some(e) = rfc3339_at(&cs, i) {
                    hits.push((i, e, parse_rfc3339(&cs[i..e])));
                    i = e;
                    continue;
                }
            }
            i += 1;
        }
        i = 0;
        while i < cs.len() {
            if let Some((a, e)) = unix_time_at(&cs, i) {
                let t: f64 = cs[a..e].iter().collect::<String>().parse().unwrap();
                hits.push((a, e, t));
                i = e;
                continue;
            }
            i += 1;
        }
        hits.sort_by_key(|x| (x.0, x.1));
        let mut out = String::new();
        let mut at = 0;
        for (a, b, sec) in hits {
            if a < at {
                continue;
            }
            out.extend(&cs[at..a]);
            let n = self.n.entry("VTIME".into()).or_insert(0);
            *n += 1;
            let ph = format!("${{VTIME{n}}}");
            self.vtimes.push(json!([ph, round3(sec - self.clock)]));
            out.push_str(&ph);
            at = b;
        }
        out.extend(&cs[at..]);
        out
    }

    /// `Binder._id_tokens`: every "id_token" JSON field's value bound per
    /// occurrence, never by value (a new `${IDTOKEN<n>}` each time, kept
    /// out of the value map): Rust's RFC 6979 ES256 gives an identical
    /// id_token for identical claims in the same second, Go's hedged nonce
    /// doesn't, so a token's identity across steps is never compared.
    fn id_tokens(&mut self, s: &str) -> String {
        let cs: Vec<char> = s.chars().collect();
        let mut out = String::new();
        let mut at = 0;
        for (name, value, a, b) in json_field_spans(&cs) {
            if name != "id_token" || value.is_empty() || value.starts_with("${") {
                continue;
            }
            let n = self.n.entry("IDTOKEN".into()).or_insert(0);
            *n += 1;
            let ph = format!("${{IDTOKEN{n}}}");
            self.rev.insert(ph.clone(), value);
            self.bound.push(ph.clone());
            out.extend(&cs[at..a]);
            out.push_str(&ph);
            at = b;
        }
        if at == 0 {
            return s.to_string();
        }
        out.extend(&cs[at..]);
        out
    }

    /// `Binder.text`.
    pub fn text(&mut self, s: &str) -> String {
        if s.is_empty() {
            return String::new();
        }
        let s = self.id_tokens(s);
        let mut s = self.pem_sub(&s);
        if self.vault_times {
            s = self.ssh_sub(&s);
            s = self.times(&s);
        }
        let cs: Vec<char> = s.chars().collect();
        let fields = json_fields(&cs);
        for (name, value) in &fields {
            if let Some(Some(kind)) = json_random(name) {
                if !value.is_empty() && !value.starts_with("${") {
                    self.bind(kind, value);
                }
            }
        }
        if self.vault_times {
            for (name, value) in &fields {
                if let Some(kind) = proxy_random(name) {
                    if !value.is_empty() && !value.starts_with("${") {
                        self.bind(kind, value);
                    }
                }
            }
            for v in colon_hex_matches(&cs) {
                self.bind("SERIAL", &v);
            }
            for v in uuid_matches(&cs) {
                self.bind("UUID", &v);
            }
        }
        for t in invites(&cs) {
            self.bind("INVITE", &t);
        }
        for (n, v) in queries(&cs) {
            if !v.starts_with("${") {
                self.bind(&n.to_uppercase(), &v);
            }
        }
        let mut vals: Vec<(String, String)> = self.order.clone();
        vals.sort_by_key(|(v, _)| std::cmp::Reverse(clen(v)));
        for (value, ph) in vals {
            if clen(&value) >= 8 {
                if s.contains(value.as_str()) {
                    s = s.replace(&value, &ph);
                }
            } else {
                s = s.replace(&format!("\"{value}\""), &format!("\"{ph}\""));
            }
        }
        s
    }

    /// `Binder.header`.
    pub fn header(&mut self, k: &str, v: &str) -> String {
        if k.to_lowercase() == "date" {
            return "<date>".into();
        }
        if let Some(ph) = self.map.get(v) {
            return ph.clone();
        }
        if k.to_lowercase() == "set-cookie" {
            let (name, rest) = v.split_once('=').unwrap_or((v, ""));
            let (val, sep, attrs) = match rest.split_once(';') {
                Some((a, b)) => (a.to_string(), ";", b),
                None => (rest.to_string(), "", ""),
            };
            let val = if !val.is_empty() && !val.starts_with("${") {
                self.bind("COOKIE", &val)
            } else {
                val
            };
            return self.text(&format!("{name}={val}{sep}{attrs}"));
        }
        self.text(v)
    }

    /// `Binder.sub`: ${FIX:NAME}, then ${CAP:name}, then this side's placeholders.
    pub fn sub(&self, template: &str) -> String {
        let fixed = replace_ph(template, |ph| {
            let n = ph.strip_prefix("FIX:")?;
            if n.is_empty() || !n.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
                return None;
            }
            Some(
                self.fix
                    .iter()
                    .find(|(k, _)| *k == n)
                    .map(|(_, v)| v.to_string())
                    .unwrap_or_else(|| panic!("unknown fixture {n}")),
            )
        });
        let capped = replace_ph(&fixed, |ph| {
            let n = ph.strip_prefix("CAP:")?;
            if n.is_empty()
                || !n
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            {
                return None;
            }
            Some(
                self.caps
                    .get(n)
                    .cloned()
                    .unwrap_or_else(|| panic!("nothing captured as {n}")),
            )
        });
        replace_ph(&capped, |ph| {
            placeholder_name(ph).then(|| {
                self.rev
                    .get(&format!("${{{ph}}}"))
                    .cloned()
                    .unwrap_or_else(|| panic!("unbound placeholder ${{{ph}}}"))
            })
        })
    }

    /// The `bind` order's length (run.py `len(binder.order)`).
    pub fn since(&self) -> usize {
        self.bound.len()
    }

    /// `Binder.capture(since, specs)`: {as: placeholder} (None = empty).
    pub fn capture(&mut self, since: usize, specs: &Value) -> Option<Value> {
        let mut got = serde_json::Map::new();
        for c in specs.as_array().into_iter().flatten() {
            let as_ = c["as"].as_str().unwrap().to_string();
            if c.get("once").and_then(Value::as_bool).unwrap_or(false)
                && self.caps.contains_key(&as_)
            {
                continue;
            }
            let kind = c["kind"].as_str().unwrap();
            let hit = self.bound[since..].iter().find(|ph| {
                ph.strip_prefix("${")
                    .and_then(|p| p.strip_prefix(kind))
                    .and_then(|p| p.strip_suffix('}'))
                    .is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
            });
            if let Some(ph) = hit {
                self.caps.insert(as_.clone(), ph.clone());
                got.insert(as_, json!(ph));
            }
        }
        (!got.is_empty()).then_some(Value::Object(got))
    }

    pub fn take_shapes(&mut self) -> BTreeSet<String> {
        std::mem::take(&mut self.new_shapes)
    }

    pub fn take_vtimes(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.vtimes)
    }
}
