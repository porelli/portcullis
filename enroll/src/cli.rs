//! cli — the argv dispatch (main.go `main`), `enroll invite …`
//! (invite.go `runInviteCommand`, `inviteCommandBody`) and
//! `enroll healthcheck` (D11).
//!
//! Arguments are bytes, as Go's `os.Args` are (the request body encodes
//! them with Go's JSON rules, invalid UTF-8 as U+FFFD per byte).

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use gocompat::json::{Encoder, GoEncode, GoStr};
use zeroize::Zeroizing;

/// invite.go `runInviteCommand`'s own usage line.
pub const INVITE_USAGE: &str = "usage: enroll invite <user> [-ttl 24h] [-landing https://...]";

/// The loopback invite listener (invite.go `inviteLocalAddr`).
pub const INVITE_LOCAL_ADDR: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 8446);

/// The public listener's default address for the healthcheck (D11).
pub const HEALTHCHECK_ADDR: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 8443);

/// What `enroll <argv>` runs.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// `enroll invite …` (Go: `len(os.Args) > 1 && os.Args[1] == "invite"`).
    Invite,
    /// `enroll healthcheck` (D11: replaces the image's `wget`).
    Healthcheck,
    /// Anything else, no arguments included: Go starts the server and
    /// ignores the arguments.
    Serve,
}

/// Picks the command from the whole argv (`args[0]` is the program).
pub fn command(args: &[OsString]) -> Command {
    match args.get(1).map(|a| a.as_encoded_bytes()) {
        Some(b"invite") => Command::Invite,
        Some(b"healthcheck") => Command::Healthcheck,
        _ => Command::Serve,
    }
}

/// The invite command's parsed argv.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InviteArgs {
    pub user: Vec<u8>,
    pub ttl: Vec<u8>,
    pub landing: Vec<u8>,
}

/// flag.FlagSet("invite", ContinueOnError)'s defaultUsage: "Usage of
/// invite:" and PrintDefaults (flags sorted by name; a string flag's
/// default "" is its zero value, so no "(default …)" suffix).
const FLAG_USAGE: &str = "Usage of invite:\n  -landing string\n    \thttps URL to land on after the passkey registration (default https://<domain>/)\n  -ttl string\n    \tlifetime (Go duration, default 72h, max 168h)\n";

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// `fs.Parse(args)` for the two string flags `-ttl` and `-landing`
/// (flag.go `parseOne`). Returns the arguments left after the flags, or
/// the text to print and exit 2.
fn parse_flags<'a>(
    mut args: &'a [Vec<u8>],
    out: &mut InviteArgs,
) -> Result<&'a [Vec<u8>], Vec<u8>> {
    // failf: the message, then the usage.
    let fail = |msg: Vec<u8>| cat(&[&msg, b"\n", FLAG_USAGE.as_bytes()]);
    loop {
        let Some((s, rest)) = args.split_first() else {
            return Ok(args);
        };
        // A non-flag ("", "-", "x…") stops parsing; it stays an argument.
        let Some(after_dash) = s.strip_prefix(b"-").filter(|a| !a.is_empty()) else {
            return Ok(args);
        };
        let name = match after_dash.strip_prefix(b"-") {
            // "--" ends the flags and is consumed.
            Some([]) => return Ok(rest),
            Some(n) => n,
            None => after_dash,
        };
        if name.is_empty() || name.starts_with(b"-") || name.starts_with(b"=") {
            return Err(fail(cat(&[b"bad flag syntax: ", s])));
        }
        args = rest;
        let (name, inline) = match name.iter().position(|&c| c == b'=') {
            Some(i) => (
                name.get(..i).unwrap_or_default(),
                Some(name.get(i.saturating_add(1)..).unwrap_or_default()),
            ),
            None => (name, None),
        };
        let slot = match name {
            b"ttl" => &mut out.ttl,
            b"landing" => &mut out.landing,
            // flag.ErrHelp: the usage alone; runInviteCommand exits 2.
            b"help" | b"h" => return Err(FLAG_USAGE.as_bytes().to_vec()),
            _ => return Err(fail(cat(&[b"flag provided but not defined: -", name]))),
        };
        let value = match inline {
            Some(v) => v.to_vec(),
            None => match args.split_first() {
                Some((v, rest)) => {
                    args = rest;
                    v.clone()
                }
                None => return Err(fail(cat(&[b"flag needs an argument: -", name]))),
            },
        };
        // stringValue.Set never fails; a repeated flag keeps the last value.
        *slot = value;
    }
}

/// runInviteCommand's argv checks: the user before or after the flags,
/// exactly one user. `Err(text)`: print it to stderr and exit 2.
pub fn parse_invite_args(args: &[Vec<u8>]) -> Result<InviteArgs, Vec<u8>> {
    let mut out = InviteArgs::default();
    let mut args = args;
    // Accept the user before or after the flags.
    if let Some((first, rest)) = args.split_first() {
        if !first.starts_with(b"-") {
            out.user = first.clone();
            args = rest;
        }
    }
    let rest = parse_flags(args, &mut out)?;
    match rest {
        [only] if out.user.is_empty() => out.user = only.clone(),
        [] if !out.user.is_empty() => {}
        _ => return Err(format!("{INVITE_USAGE}\n").into_bytes()),
    }
    Ok(out)
}

/// invite.go `inviteRequest` as the CLI fills it: never `authenticator`.
struct InviteBody<'a> {
    user: &'a [u8],
    ttl: &'a [u8],
    landing: &'a [u8],
}

impl GoEncode for InviteBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let mut first = true;
        e.begin_object();
        e.field(&mut first, "username", &GoStr(self.user));
        e.field(&mut first, "ttl,omitempty", &GoStr(self.ttl));
        e.field(&mut first, "landing,omitempty", &GoStr(self.landing));
        e.end_object();
    }
}

/// invite.go `inviteCommandBody`: the CLI's POST /internal/invites body.
pub fn invite_command_body(user: &[u8], ttl: &[u8], landing: &[u8]) -> Vec<u8> {
    gocompat::json::marshal(&InviteBody { user, ttl, landing })
}

/// What posts the body to the loopback listener: its status and body, or
/// an error whose text is Go's `http.Post` error.
pub type Post<'a> = &'a dyn Fn(&[u8]) -> io::Result<(u16, Zeroizing<Vec<u8>>)>;

/// `enroll invite …` with its output on `stdout` / `stderr` (write errors
/// are ignored, as Go's fmt.Fprint* and os.Stdout.Write ignore them).
pub fn run_invite_io(
    args: &[Vec<u8>],
    post: Post<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let a = match parse_invite_args(args) {
        Ok(a) => a,
        Err(text) => {
            let _ = stderr.write_all(&text);
            return 2;
        }
    };
    let body = invite_command_body(&a.user, &a.ttl, &a.landing);
    let (status, out) = match post(&body) {
        Ok(r) => r,
        Err(e) => {
            let _ = stderr
                .write_all(format!("enroll is not running in this container: {e}\n").as_bytes());
            return 1;
        }
    };
    if status != 201 {
        let _ = stderr.write_all(&cat(&[b"invite refused: ", &out]));
        return 1;
    }
    let _ = stdout.write_all(&out);
    let _ = stdout.flush();
    0
}

/// `enroll invite …` (the process's stdout / stderr, the loopback
/// listener).
pub fn run_invite(args: &[Vec<u8>], post: Post<'_>) -> i32 {
    run_invite_io(
        args,
        post,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}

/// Appends to a secret buffer without leaving a copy behind: a full
/// buffer moves into a new one and the old is zeroed.
fn push_secret(buf: &mut Zeroizing<Vec<u8>>, data: &[u8]) {
    let need = buf.len().saturating_add(data.len());
    if need > buf.capacity() {
        let mut grown = Zeroizing::new(Vec::with_capacity(
            need.max(buf.capacity().saturating_mul(2)),
        ));
        grown.extend_from_slice(buf);
        *buf = grown;
    }
    buf.extend_from_slice(data);
}

/// A minimal HTTP/1.1 response reader over the connection.
struct Resp<'a> {
    s: &'a mut TcpStream,
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
    eof: bool,
}

impl Resp<'_> {
    fn fill(&mut self) -> io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        let mut chunk = Zeroizing::new([0u8; 8192]);
        let n = loop {
            match self.s.read(chunk.as_mut_slice()) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        if n == 0 {
            self.eof = true;
            return Ok(false);
        }
        push_secret(&mut self.buf, chunk.get(..n).unwrap_or_default());
        Ok(true)
    }

    fn rest(&self) -> &[u8] {
        self.buf.get(self.pos..).unwrap_or_default()
    }

    /// One line without its CRLF / LF; None at EOF before a newline.
    fn line(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(i) = self.rest().iter().position(|&c| c == b'\n') {
                let mut l = self.rest().get(..i).unwrap_or_default().to_vec();
                if l.last() == Some(&b'\r') {
                    l.pop();
                }
                self.pos = self.pos.saturating_add(i).saturating_add(1);
                return Ok(Some(l));
            }
            if self.rest().len() > 10 << 20 {
                return Err(io::Error::other(
                    "net/http: server response headers exceeded 10485760 bytes; aborted",
                ));
            }
            if !self.fill()? {
                return Ok(None);
            }
        }
    }

    /// Up to n more body bytes (fewer at EOF).
    fn take(&mut self, n: usize, out: &mut Zeroizing<Vec<u8>>) -> io::Result<bool> {
        while self.rest().len() < n {
            if !self.fill()? {
                break;
            }
        }
        let k = n.min(self.rest().len());
        push_secret(out, self.rest().get(..k).unwrap_or_default());
        self.pos = self.pos.saturating_add(k);
        Ok(k == n)
    }
}

/// Go's `http.Post(url, "application/json", body)` on DefaultClient to
/// `addr` (connect within 30 s, no other timeout), then `io.ReadAll` of
/// the body with its error ignored. Errors carry Go's texts for the
/// connection failures (`Post "<url>": dial tcp <addr>: connect: <errno>`).
pub fn post_to(addr: SocketAddr, body: &[u8]) -> io::Result<(u16, Zeroizing<Vec<u8>>)> {
    let url = format!("http://{addr}/internal/invites");
    let wrap = |inner: String| io::Error::other(format!("Post \"{url}\": {inner}"));
    let mut s = match TcpStream::connect_timeout(&addr, Duration::from_secs(30)) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
            return Err(wrap(format!("dial tcp {addr}: i/o timeout")))
        }
        Err(e) => {
            let text = e
                .raw_os_error()
                .map(gocompat::syscall::errno_text)
                .unwrap_or_else(|| e.to_string());
            return Err(wrap(format!("dial tcp {addr}: connect: {text}")));
        }
    };
    // Go's transport: Host, User-Agent, Content-Length, the headers, then
    // Accept-Encoding.
    let mut req = format!(
        "POST /internal/invites HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: {}\r\nContent-Type: application/json\r\nAccept-Encoding: gzip\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    if let Err(e) = s.write_all(&req) {
        let text = e
            .raw_os_error()
            .map(gocompat::syscall::errno_text)
            .unwrap_or_else(|| e.to_string());
        return Err(wrap(format!("write: {text}")));
    }
    let mut r = Resp {
        s: &mut s,
        buf: Zeroizing::new(Vec::new()),
        pos: 0,
        eof: false,
    };
    let io_text = |e: io::Error| {
        e.raw_os_error()
            .map(gocompat::syscall::errno_text)
            .unwrap_or_else(|| e.to_string())
    };
    // The status line, skipping 1xx answers (Go's transport does).
    let (status, header) = loop {
        let Some(line) = r.line().map_err(|e| wrap(io_text(e)))? else {
            return Err(wrap("EOF".to_string()));
        };
        let malformed = || {
            wrap(format!(
                "net/http: HTTP/1.x transport connection broken: malformed HTTP response {}",
                gocompat::strconv::quote_bytes(&line)
            ))
        };
        let mut parts = line.splitn(3, |&c| c == b' ');
        let proto = parts.next().unwrap_or_default();
        let code = parts.next().unwrap_or_default();
        if !proto.starts_with(b"HTTP/") || code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
            return Err(malformed());
        }
        let status = std::str::from_utf8(code)
            .ok()
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or_else(malformed)?;
        let mut header: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        loop {
            let Some(h) = r.line().map_err(|e| wrap(io_text(e)))? else {
                return Err(wrap("unexpected EOF".to_string()));
            };
            if h.is_empty() {
                break;
            }
            if let Some(i) = h.iter().position(|&c| c == b':') {
                let k = h.get(..i).unwrap_or_default().to_ascii_lowercase();
                let v =
                    gocompat::strings::trim_space(h.get(i.saturating_add(1)..).unwrap_or_default())
                        .to_vec();
                header.push((k, v));
            }
        }
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        break (status, header);
    };
    let get = |k: &[u8]| {
        header
            .iter()
            .find(|(hk, _)| hk == k)
            .map(|(_, v)| v.as_slice())
    };
    let mut out = Zeroizing::new(Vec::new());
    // Go's transport decompresses only `Content-Encoding: gzip` (any case,
    // a body present); every other encoding is read raw, as Go does.
    let has_body = !(status == 204 || status == 304 || (100..200).contains(&status))
        && get(b"content-length") != Some(b"0".as_slice());
    let gzip =
        has_body && get(b"content-encoding").is_some_and(|v| v.eq_ignore_ascii_case(b"gzip"));
    if status == 204 || status == 304 || (100..200).contains(&status) {
        return Ok((status, out));
    }
    let chunked = get(b"transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case(b"chunked"));
    if chunked {
        // ReadAll's error is ignored: a broken chunk ends the body there.
        while let Ok(Some(size_line)) = r.line() {
            let size_text = size_line
                .split(|&c| c == b';')
                .next()
                .map(gocompat::strings::trim_space)
                .unwrap_or_default();
            let Some(size) = std::str::from_utf8(size_text)
                .ok()
                .and_then(|t| usize::from_str_radix(t, 16).ok())
            else {
                break;
            };
            if size == 0 {
                break;
            }
            if !matches!(r.take(size, &mut out), Ok(true)) {
                break;
            }
            if !matches!(r.line(), Ok(Some(_))) {
                break;
            }
        }
    } else if let Some(n) = get(b"content-length")
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        let _ = r.take(n, &mut out);
    } else {
        while let Ok(true) = r.fill() {}
        push_secret(&mut out, r.rest());
    }
    if gzip {
        // The transport's gzip reader over the body read above (gocompat's
        // HTTP client's port of it); ReadAll keeps what it decompressed and
        // its error is ignored, as for a plain body.
        let mut plain = Zeroizing::new(Vec::new());
        let _ = gocompat::http::client::gunzip_into(&out, None, &mut plain);
        return Ok((status, plain));
    }
    Ok((status, out))
}

/// The production poster: the loopback listener 127.0.0.1:8446.
pub fn post_local(body: &[u8]) -> io::Result<(u16, Zeroizing<Vec<u8>>)> {
    post_to(INVITE_LOCAL_ADDR, body)
}

/// `GET http://<addr>/healthz` within `limit`: 0 when it answers 200,
/// else 1. Prints nothing.
pub fn healthcheck_at(addr: SocketAddr, limit: Duration) -> i32 {
    let Some(deadline) = Instant::now().checked_add(limit) else {
        return 1;
    };
    let left = || {
        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1))
    };
    let Ok(mut s) = TcpStream::connect_timeout(&addr, left()) else {
        return 1;
    };
    let req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if s.set_write_timeout(Some(left())).is_err() || s.write_all(req.as_bytes()).is_err() {
        return 1;
    }
    let mut head = Vec::new();
    let mut buf = [0u8; 256];
    while !head.contains(&b'\n') {
        if Instant::now() >= deadline || s.set_read_timeout(Some(left())).is_err() {
            return 1;
        }
        match s.read(&mut buf) {
            // A signal (a child exiting, say) is not the server's answer.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(0) | Err(_) => return 1,
            Ok(n) => head.extend_from_slice(buf.get(..n).unwrap_or_default()),
        }
        if head.len() > 4096 {
            return 1;
        }
    }
    let mut parts = head.split(|&c| c == b' ');
    match (parts.next(), parts.next()) {
        (Some(v), Some(b"200")) if v.starts_with(b"HTTP/") => 0,
        _ => 1,
    }
}

/// `enroll healthcheck` (D11): GET http://127.0.0.1:8443/healthz, 3 s.
pub fn healthcheck() -> i32 {
    healthcheck_at(HEALTHCHECK_ADDR, Duration::from_secs(3))
}

#[cfg(test)]
mod tests {
    use super::{command, Command};
    use std::ffi::OsString;

    fn argv(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    /// main.go: only os.Args[1] == "invite" is the CLI; D11 adds
    /// "healthcheck"; anything else (nothing, other words, case, a flag)
    /// serves.
    #[test]
    fn command_dispatch() {
        let cases: &[(&[&str], Command)] = &[
            (&["enroll"], Command::Serve),
            (&[], Command::Serve),
            (&["enroll", "invite"], Command::Invite),
            (
                &["enroll", "invite", "alice", "-ttl", "1h"],
                Command::Invite,
            ),
            (&["enroll", "healthcheck"], Command::Healthcheck),
            (&["enroll", "healthcheck", "x"], Command::Healthcheck),
            (&["enroll", "Invite"], Command::Serve),
            (&["enroll", "invite "], Command::Serve),
            (&["enroll", "-invite"], Command::Serve),
            (&["enroll", "serve"], Command::Serve),
            (&["enroll", ""], Command::Serve),
            (&["enroll", "x", "invite"], Command::Serve),
            (&["invite"], Command::Serve),
        ];
        for (a, want) in cases {
            assert_eq!(&command(&argv(a)), want, "{a:?}");
        }
    }
}
