//! gocompat::json::Decoder's `token` / `more` / `decode_raw` (G-W3),
//! pinned by Go 1.27.4's encoding/json v1 Decoder over a bytes.Reader
//! (wg/gocompat_json_oracle_test.go, vectors/json_token.json): the
//! vpn.json / link.json documents and their mutations plus edge cases,
//! each run through wg's `object()` walk, a Token-until-error walk and a
//! seeded mix of calls, every result (tokens, More, the decoded value's
//! span, error kinds, texts and offsets) Go's.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load_obj, unhex, Mismatches};
use gocompat::json::{DecodeError, DecodeOpts, Decoder, Token};

fn err_rec(e: &DecodeError) -> String {
    match e {
        DecodeError::Eof => "e:EOF".to_string(),
        DecodeError::UnexpectedEof => "e:UEOF".to_string(),
        DecodeError::Syntax { msg, offset } => format!("e:syntax|{msg}|{offset}"),
        DecodeError::Type { offset, .. } => format!("e:type|{}|{offset}", e.text()),
        _ => format!("e:other|{}", e.text()),
    }
}

fn tok_rec(r: &Result<Token, DecodeError>) -> String {
    match r {
        Err(e) => err_rec(e),
        Ok(Token::Delim(c)) => format!("d{c}"),
        Ok(Token::String(s)) => format!("s{}", hex::encode(s.as_bytes())),
        Ok(Token::Number(f)) => format!("n{:x}", f.to_bits()),
        Ok(Token::Bool(b)) => format!("b{}", u8::from(*b)),
        Ok(Token::Null) => "z".to_string(),
        Ok(Token::JsonNumber(n)) => format!("N{}", n.as_str()),
    }
}

fn more_rec(d: &mut Decoder<'_>) -> String {
    if d.more() { "M1" } else { "M0" }.to_string()
}

/// Go records a decoded value as "r<end>-<len>" (its span in the input):
/// the same record when the value is those bytes of `input`.
fn decode_rec(d: &mut Decoder<'_>, input: &[u8], want: Option<&str>) -> String {
    match d.decode_raw() {
        Err(e) => err_rec(&e),
        Ok(v) => {
            if let Some(w) = want.and_then(|w| w.strip_prefix('r')) {
                if let Some((end, len)) = w.split_once('-') {
                    let (end, len): (usize, usize) = (end.parse().unwrap(), len.parse().unwrap());
                    if len == v.len() && end <= input.len() && input[end - len..end] == v[..] {
                        return format!("r{w}");
                    }
                }
            }
            format!("r?{}", hex::encode(&v))
        }
    }
}

fn new(input: &[u8]) -> Decoder<'_> {
    Decoder::new(input, DecodeOpts::default())
}

/// wg's `object(raw, path)` (internal/vpndoc/vpndoc.go:632).
fn object(input: &[u8], want: &[&str]) -> Vec<String> {
    let mut d = new(input);
    let first = d.token();
    let mut out = vec![tok_rec(&first)];
    if first != Ok(Token::Delim('{')) {
        return out;
    }
    for _ in 0..100_000 {
        if d.more() {
            out.push("M1".to_string());
        } else {
            out.push("M0".to_string());
            break;
        }
        let t = d.token();
        out.push(tok_rec(&t));
        if t.is_err() {
            return out;
        }
        let r = decode_rec(&mut d, input, want.get(out.len()).copied());
        let failed = r.starts_with("e:");
        out.push(r);
        if failed {
            return out;
        }
    }
    out.push(tok_rec(&d.token()));
    out
}

fn tokens(input: &[u8], want: &[&str]) -> Vec<String> {
    let mut d = new(input);
    let mut out = Vec::new();
    for _ in 0..20_000 {
        let t = d.token();
        out.push(tok_rec(&t));
        if t.is_err() {
            break;
        }
    }
    out.push(tok_rec(&d.token()));
    out.push(more_rec(&mut d));
    out.push(decode_rec(&mut d, input, want.get(out.len()).copied()));
    out.push(tok_rec(&d.token()));
    out
}

fn mixed(input: &[u8], ops: &str, want: &[&str]) -> Vec<String> {
    let mut d = new(input);
    let mut out = Vec::new();
    for op in ops.chars() {
        let r = match op {
            'T' => tok_rec(&d.token()),
            'M' => more_rec(&mut d),
            _ => decode_rec(&mut d, input, want.get(out.len()).copied()),
        };
        out.push(r);
    }
    out
}

fn strs(v: &serde_json::Value) -> Vec<&str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect()
}

fn first_diff(got: &[String], want: &[&str]) -> String {
    let i = got
        .iter()
        .zip(want)
        .position(|(g, w)| g != w)
        .unwrap_or(got.len().min(want.len()));
    format!(
        "at {i} (of {} / {}): got {:?}, want {:?}",
        got.len(),
        want.len(),
        got.get(i),
        want.get(i)
    )
}

#[test]
fn json_token_vectors() {
    let obj = load_obj("json_token.json");
    let cases = obj["cases"].as_array().unwrap();
    let mut m = Mismatches::default();
    for (n, c) in cases.iter().enumerate() {
        let input = unhex(c["in"].as_str().unwrap());
        let shown = String::from_utf8_lossy(&input[..input.len().min(60)]).into_owned();
        let runs: [(&str, Vec<&str>); 3] = [
            ("object", strs(&c["object"])),
            ("tokens", strs(&c["tokens"])),
            ("mixed", strs(&c["mixed"])),
        ];
        for (what, want) in runs {
            m.checked();
            let got = match what {
                "object" => object(&input, &want),
                "tokens" => tokens(&input, &want),
                _ => mixed(&input, c["ops"].as_str().unwrap(), &want),
            };
            if got != want {
                m.add(format!(
                    "case {n} {what} {shown:?}: {}",
                    first_diff(&got, &want)
                ));
            }
        }
    }
    m.finish("json_token");
}
