//! `/usr/local/bin/group-gate` (ruling R11): no argument = serve the gate;
//! `healthcheck` (R2), `policy-version`, `policy-check <file>` (R12);
//! anything else exits 2 with the usage on stderr.

use group_gate::policy::POLICY_VERSION;
use group_gate::pyfmt::py_repr_value;
use group_gate::pyjson::{py_json_load_bytes, PyValue};
use std::env;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process;
use std::time::{Duration, Instant};

const USAGE: &str = "usage: group-gate [healthcheck|policy-version|policy-check <file>]";

fn main() {
    let args: Vec<String> = env::args().collect();
    let code = match args.get(1).map(String::as_str) {
        None => group_gate::server::run(),
        Some("healthcheck") if args.len() == 2 => healthcheck(),
        Some("policy-version") if args.len() == 2 => {
            println!("{POLICY_VERSION}");
            0
        }
        Some("policy-check") if args.len() == 3 => {
            println!("{}", policy_check(args.get(2).map_or("", String::as_str)));
            0
        }
        Some(_) => {
            eprintln!("{USAGE}");
            2
        }
    };
    process::exit(code);
}

/// R2: GET http://127.0.0.1:8080/healthz within 3 s; 0 on a 200, else 1.
fn healthcheck() -> i32 {
    let start = Instant::now();
    let Some(deadline) = start.checked_add(Duration::from_secs(3)) else {
        return 1;
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    let left = || {
        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1))
    };
    let Ok(mut s) = TcpStream::connect_timeout(&addr, left()) else {
        return 1;
    };
    if s.set_write_timeout(Some(left())).is_err()
        || s.write_all(
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n",
        )
        .is_err()
    {
        return 1;
    }
    let mut head = Vec::new();
    let mut buf = [0u8; 256];
    while !head.windows(2).any(|w| w == b"\r\n") {
        if Instant::now() >= deadline || s.set_read_timeout(Some(left())).is_err() {
            return 1;
        }
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return 1,
            Ok(n) => head.extend_from_slice(buf.get(..n).unwrap_or_default()),
        }
        if head.len() > 4096 {
            return 1;
        }
    }
    let line = String::from_utf8_lossy(&head);
    let mut parts = line.split(' ');
    match (parts.next(), parts.next()) {
        (Some(v), Some("200")) if v.starts_with("HTTP/") => 0,
        _ => 1,
    }
}

/// R12: what status.sh's snippet prints for `path`:
/// `print(json.load(open(path)).get("version"))`, `missing` for
/// FileNotFoundError, `unreadable` for any other exception.
fn policy_check(path: &str) -> String {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return "missing".to_string(),
        Err(_) => return "unreadable".to_string(),
    };
    // A document Python reads but this gate can't hold (NaN, …) is
    // "unreadable" too (stricter: status.sh then names the problem).
    let Ok(doc) = py_json_load_bytes(&bytes) else {
        return "unreadable".to_string();
    };
    let PyValue::Object(map) = &doc else {
        // `.get` on a list / str / number: AttributeError.
        return "unreadable".to_string();
    };
    match map.get("version") {
        None => "None".to_string(),
        Some(PyValue::String(s)) => s.clone(),
        Some(v) => py_repr_value(v),
    }
}
