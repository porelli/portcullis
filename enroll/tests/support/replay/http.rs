//! The replay fakes' HTTP/1.1 server: a port of the (deleted) tests/enroll_diff/
//! fixtures.py `HttpFake` (one thread per connection, the request parsed
//! as `_serve` does, every exchange recorded in order).

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::latin1;

/// One request as `RawRequest` holds it (head decoded as latin-1).
#[derive(Debug, Clone)]
pub struct RawReq {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawReq {
    /// `RawRequest.header`: the first one, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// What a handler answers (`handle`'s tuple or dict).
pub struct Out {
    pub raw: Vec<u8>,
    pub close: bool,
    pub delay: f64,
    pub fault: Option<String>,
    /// `{"hang": True}`: recorded at once, never answered, the connection
    /// held until the client closes it (or 60 s).
    pub hang: bool,
}

/// One recorded exchange (`HttpFake.log`'s entry).
#[derive(Debug, Clone)]
pub struct Entry {
    pub conn: usize,
    pub req: RawReq,
    pub resp: Vec<u8>,
    pub close: bool,
    pub fault: Option<String>,
}

pub type Handler = Arc<dyn Fn(&RawReq) -> Out + Send + Sync>;

pub struct HttpFake {
    pub log: Arc<Mutex<Vec<Entry>>>,
    stop: Arc<AtomicBool>,
    port: u16,
    accept: Option<thread::JoinHandle<()>>,
}

/// Python `str.isspace` (what `strip()` and `\s` take).
pub fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `HttpFake.render`.
pub fn render(status: u16, reason: &str, headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    let mut h = format!("HTTP/1.1 {status} {reason}\r\n");
    let have_cl = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    for (k, v) in headers {
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    if !have_cl && status != 204 && status != 304 {
        h.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    let mut out: Vec<u8> = h.chars().map(|c| c as u32 as u8).collect();
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Reads more into `buf`; false at EOF or an error (`_serve` returns).
fn more(c: &mut TcpStream, buf: &mut Vec<u8>) -> bool {
    let mut b = [0u8; 65536];
    match c.read(&mut b) {
        Ok(0) | Err(_) => false,
        Ok(n) => {
            buf.extend_from_slice(&b[..n]);
            true
        }
    }
}

fn serve(mut c: TcpStream, n: usize, h: Handler, log: Arc<Mutex<Vec<Entry>>>) {
    let _ = c.set_read_timeout(Some(Duration::from_secs(120)));
    let mut buf = Vec::new();
    loop {
        while find(&buf, b"\r\n\r\n").is_none() {
            if !more(&mut c, &mut buf) {
                return;
            }
        }
        let end = find(&buf, b"\r\n\r\n").unwrap();
        let head = latin1(&buf[..end]);
        buf.drain(..end + 4);
        let lines: Vec<&str> = head.split("\r\n").collect();
        let parts: Vec<&str> = lines[0].split(' ').collect();
        let method = parts[0].to_string();
        let target = parts.get(1).copied().unwrap_or("").to_string();
        let mut headers = Vec::new();
        for l in &lines[1..] {
            let (k, v) = l.split_once(':').unwrap_or((l, ""));
            headers.push((k.to_string(), v.trim_matches(py_space).to_string()));
        }
        // Python's dict: the last header of a name wins.
        let low = |name: &str| {
            headers
                .iter()
                .rev()
                .find(|(k, _)| k.to_lowercase() == name)
                .map(|(_, v)| v.clone())
        };
        let mut body = Vec::new();
        if low("transfer-encoding").is_some_and(|v| v.to_lowercase() == "chunked") {
            loop {
                while find(&buf, b"\r\n").is_none() {
                    if !more(&mut c, &mut buf) {
                        return;
                    }
                }
                let e = find(&buf, b"\r\n").unwrap();
                let size = latin1(buf[..e].split(|b| *b == b';').next().unwrap());
                let Ok(k) = usize::from_str_radix(size.trim_matches(py_space), 16) else {
                    return;
                };
                buf.drain(..e + 2);
                while buf.len() < k + 2 {
                    if !more(&mut c, &mut buf) {
                        return;
                    }
                }
                body.extend_from_slice(&buf[..k]);
                buf.drain(..k + 2);
                if k == 0 {
                    break;
                }
            }
        } else {
            let cl = low("content-length").unwrap_or_default();
            let cl = if cl.is_empty() {
                0
            } else {
                match cl.trim_matches(py_space).parse::<usize>() {
                    Ok(n) => n,
                    Err(_) => return,
                }
            };
            while buf.len() < cl {
                if !more(&mut c, &mut buf) {
                    return;
                }
            }
            body = buf.drain(..cl).collect();
        }
        let req = RawReq {
            method,
            target,
            headers: headers.clone(),
            body,
        };
        let out = h(&req);
        if out.hang {
            log.lock().unwrap().push(Entry {
                conn: n,
                req,
                resp: Vec::new(),
                close: true,
                fault: out.fault,
            });
            let _ = c.set_read_timeout(Some(Duration::from_secs(60)));
            let mut b = [0u8; 65536];
            while matches!(c.read(&mut b), Ok(k) if k > 0) {}
            return;
        }
        if out.delay > 0.0 {
            thread::sleep(Duration::from_secs_f64(out.delay));
        }
        log.lock().unwrap().push(Entry {
            conn: n,
            req,
            resp: out.raw.clone(),
            close: out.close,
            fault: out.fault,
        });
        if !out.raw.is_empty() && c.write_all(&out.raw).is_err() {
            return;
        }
        let conn_close = low("connection").is_some_and(|v| v.to_lowercase() == "close");
        if out.close || conn_close {
            let _ = c.shutdown(Shutdown::Both);
            return;
        }
    }
}

impl HttpFake {
    pub fn start(port: u16, h: Handler) -> HttpFake {
        let l = TcpListener::bind(("127.0.0.1", port)).expect("bind a replay fake's port");
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (log2, stop2) = (log.clone(), stop.clone());
        let accept = thread::spawn(move || {
            let mut n = 0usize;
            for c in l.incoming() {
                if stop2.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(c) = c else { continue };
                n += 1;
                let (h, log) = (h.clone(), log2.clone());
                thread::spawn(move || serve(c, n, h, log));
            }
        });
        HttpFake {
            log,
            stop,
            port,
            accept: Some(accept),
        }
    }

    pub fn len(&self) -> usize {
        self.log.lock().unwrap().len()
    }

    pub fn take(&self) -> Vec<Entry> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }

    /// Waits until `n` exchanges are recorded (false at the deadline).
    pub fn wait(&self, n: usize, deadline: Instant) -> bool {
        while self.len() < n {
            if Instant::now() > deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        true
    }
}

impl Drop for HttpFake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(a) = self.accept.take() {
            let _ = a.join();
        }
    }
}
