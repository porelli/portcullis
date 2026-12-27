//! The recording loopback server of oracle_vault_test.go (`vtServer`):
//! it reads each request's head up to the blank line and its
//! Content-Length body, records both (host:port and port scrubbed back
//! to `$HOSTPORT` / `$PORT`), and writes the next canned answer, shared
//! by every connection in order: its segments after their delays, then
//! the connection closed or kept. Only 127.0.0.1.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

/// One canned answer: (delay, bytes) segments, then close or keep.
#[derive(Clone, Debug)]
pub struct Answer {
    pub segs: Vec<(u64, Vec<u8>)>,
    pub close: bool,
}

impl Answer {
    /// From the vector's `{"segments":[{"delay_ms","data"}],"close"}`.
    pub fn from_json(v: &Value) -> Answer {
        let segs = v["segments"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|s| {
                        (
                            s["delay_ms"].as_u64().unwrap_or(0),
                            hex::decode(s["data"].as_str().unwrap_or("")).unwrap_or_default(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        Answer {
            segs,
            close: v["close"].as_bool().unwrap_or(false),
        }
    }
}

/// A request as it reached the socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recorded {
    pub head: Vec<u8>,
    pub body: Vec<u8>,
}

#[derive(Default)]
struct State {
    answers: Vec<Answer>,
    next: usize,
    reqs: Vec<Recorded>,
    conns: usize,
    problems: Vec<String>,
}

pub struct FakeVault {
    pub hostport: String,
    pub port: String,
    state: Arc<Mutex<State>>,
    stop: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

fn replace(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() {
        return hay.to_vec();
    }
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

impl FakeVault {
    pub async fn start(answers: Vec<Answer>) -> FakeVault {
        let ln = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let hostport = ln.local_addr().expect("addr").to_string();
        let port = hostport.rsplit(':').next().unwrap_or_default().to_string();
        let state = Arc::new(Mutex::new(State {
            answers,
            ..State::default()
        }));
        let stop = Arc::new(Notify::new());
        let st = state.clone();
        let sp = stop.clone();
        let hp = hostport.clone();
        let pt = port.clone();
        let task = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = sp.notified() => break,
                    r = ln.accept() => {
                        let Ok((c, _)) = r else { break };
                        st.lock().unwrap().conns += 1;
                        let st2 = st.clone();
                        let hp2 = hp.clone();
                        let pt2 = pt.clone();
                        conns.spawn(async move { serve(c, st2, hp2, pt2).await });
                    }
                }
            }
            // Close every connection from this side.
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });
        FakeVault {
            hostport,
            port,
            state,
            stop,
            task,
        }
    }

    /// Scrubs host:port, then ":<port>", back to the placeholders.
    pub fn scrub(&self, b: &[u8]) -> Vec<u8> {
        scrub(b, &self.hostport, &self.port)
    }

    /// Stops the server; returns (requests, connections, problems, answers used).
    pub async fn finish(self, settle: Duration) -> (Vec<Recorded>, usize, Vec<String>, usize) {
        tokio::time::sleep(settle).await;
        self.stop.notify_one();
        let _ = self.task.await;
        let st = self.state.lock().unwrap();
        (st.reqs.clone(), st.conns, st.problems.clone(), st.next)
    }
}

fn scrub(b: &[u8], hostport: &str, port: &str) -> Vec<u8> {
    let b = replace(b, hostport.as_bytes(), b"$HOSTPORT");
    replace(&b, format!(":{port}").as_bytes(), b":$PORT")
}

async fn serve(mut c: TcpStream, st: Arc<Mutex<State>>, hostport: String, port: String) {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        // The head, byte by byte up to the blank line.
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let mut chunk = [0u8; 4096];
            match c.read(&mut chunk).await {
                Ok(0) | Err(_) => {
                    if !buf.is_empty() {
                        st.lock()
                            .unwrap()
                            .problems
                            .push(format!("a request head cut short: {buf:?}"));
                    }
                    return;
                }
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        let head: Vec<u8> = buf.drain(..head_end).collect();
        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        if text.contains("\r\ntransfer-encoding:") {
            st.lock()
                .unwrap()
                .problems
                .push(format!("a chunked request: {head:?}"));
            return;
        }
        let cl = text
            .split("\r\n")
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while buf.len() < cl {
            let mut chunk = [0u8; 4096];
            match c.read(&mut chunk).await {
                Ok(0) | Err(_) => {
                    st.lock()
                        .unwrap()
                        .problems
                        .push("a request body cut short".to_string());
                    return;
                }
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let body: Vec<u8> = buf.drain(..cl).collect();
        let answer = {
            let mut s = st.lock().unwrap();
            s.reqs.push(Recorded {
                head: scrub(&head, &hostport, &port),
                body,
            });
            let a = s.answers.get(s.next).cloned();
            if a.is_some() {
                s.next += 1;
            } else {
                s.problems
                    .push(format!("a request with no answer left: {head:?}"));
            }
            a
        };
        let Some(a) = answer else { return };
        for (delay, data) in &a.segs {
            tokio::time::sleep(Duration::from_millis(*delay)).await;
            let d = replace(data, b"$HOSTPORT", hostport.as_bytes());
            let d = replace(&d, b"$PORT", port.as_bytes());
            if c.write_all(&d).await.is_err() {
                return;
            }
        }
        if a.close {
            return;
        }
    }
}
