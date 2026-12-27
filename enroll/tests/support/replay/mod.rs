//! The replay fakes of tests/diff_fixed.rs (Vault, LDAP, Keycloak) and the
//! few Python behaviours they share with the deleted tests/enroll_diff/ (latin-1
//! text, `json.dumps`, `urllib.parse.parse_qsl`).

pub mod binder;
pub mod http;
pub mod keycloak;
pub mod ldap;
pub mod vault;

use serde_json::Value;

/// Python `bytes.decode("latin-1")`.
pub fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

/// Python `str.encode("latin-1")` (every char of a latin-1 decode fits).
pub fn latin1_bytes(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| u8::try_from(u32::from(c)).expect("a latin-1 character"))
        .collect()
}

/// A JSON string as Python's `json.dumps` writes it (ensure_ascii).
pub fn py_json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            // ESCAPE_ASCII: everything outside ' '..='~'.
            c if (c as u32) < 0x20 || (c as u32) >= 0x7f => {
                let mut b = [0u16; 2];
                for u in c.encode_utf16(&mut b) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Python `repr(float)` (shortest round-trip digits; fixed notation for
/// decimal exponents -4..16, else `d.ddde+XX`).
pub fn py_float_repr(f: f64) -> String {
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    // Rust's `{:e}`: the shortest round-trip digits, "d.ddde<exp>".
    let e = format!("{f:e}");
    let (mant, exp) = e.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    let neg = mant.starts_with('-');
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let sign = if neg { "-" } else { "" };
    if (-4..16).contains(&exp) {
        let n = digits.len() as i32;
        let body = if exp < 0 {
            format!("0.{}{digits}", "0".repeat((-exp - 1) as usize))
        } else if exp + 1 >= n {
            format!("{digits}{}.0", "0".repeat((exp + 1 - n) as usize))
        } else {
            let (a, b) = digits.split_at((exp + 1) as usize);
            format!("{a}.{b}")
        };
        return format!("{sign}{body}");
    }
    let m = if digits.len() == 1 {
        digits
    } else {
        format!("{}.{}", &digits[..1], &digits[1..])
    };
    let es = if exp < 0 { "-" } else { "+" };
    format!("{sign}{m}e{es}{:02}", exp.abs())
}

fn py_json(v: &Value, item: &str, kv: &str) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => if *b { "true" } else { "false" }.into(),
        Value::Number(n) => match n.as_f64().filter(|_| n.is_f64()) {
            Some(f) => py_float_repr(f),
            None => n.to_string(),
        },
        Value::String(s) => py_json_str(s),
        Value::Array(a) => format!(
            "[{}]",
            a.iter()
                .map(|x| py_json(x, item, kv))
                .collect::<Vec<_>>()
                .join(item)
        ),
        // serde_json's map is sorted (no preserve_order): sort_keys=True.
        Value::Object(m) => format!(
            "{{{}}}",
            m.iter()
                .map(|(k, x)| format!("{}{kv}{}", py_json_str(k), py_json(x, item, kv)))
                .collect::<Vec<_>>()
                .join(item)
        ),
    }
}

/// `json.dumps(v, sort_keys=True)` (separators ", " / ": ").
pub fn py_json_sorted(v: &Value) -> String {
    py_json(v, ", ", ": ")
}

/// `json.dumps(v, separators=(",", ":"))` of a map-free value or a sorted map.
pub fn py_json_compact(v: &Value) -> String {
    py_json(v, ",", ":")
}

/// `urllib.parse.unquote_plus` (utf-8, errors="replace").
pub fn unquote_plus(s: &str) -> String {
    let s = s.replace('+', " ");
    let mut out = String::new();
    let mut run: Vec<u8> = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    let flush = |run: &mut Vec<u8>, out: &mut String| {
        out.push_str(&String::from_utf8_lossy(run));
        run.clear();
    };
    while i < chars.len() {
        let c = chars[i];
        if !c.is_ascii() {
            flush(&mut run, &mut out);
            out.push(c);
            i += 1;
            continue;
        }
        if c == '%' && i + 2 < chars.len() {
            let h: String = chars[i + 1..=i + 2].iter().collect();
            if h.chars().all(|x| x.is_ascii_hexdigit()) {
                run.push(u8::from_str_radix(&h, 16).expect("hex"));
                i += 3;
                continue;
            }
        }
        run.push(c as u8);
        i += 1;
    }
    flush(&mut run, &mut out);
    out
}

/// `urllib.parse.parse_qsl(s, keep_blank_values=True)`.
pub fn parse_qsl(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (unquote_plus(k), unquote_plus(v))
        })
        .collect()
}
