//! The gate port (`ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler)`)
//! and group-gate.py's `__main__` block.
//!
//! Ruling R6 (stricter than Python's server, which has no limits): at most
//! 1024 connections at once (one more is closed at once), 10 s to read a
//! request head, a 64 KiB head, 100 header lines, HTTP/1.1 only (no h2);
//! a request body is never read (the connection closes after the answer).
//! Every request is decided by `handler::decide` on a blocking thread
//! under `catch_unwind` (R8: a panic is a 500, never an allow).

use crate::config::Config;
use crate::crl::{warn_crl_coverage, CrlCache};
use crate::decision::{
    internal_log_line, latin1_encode, Decision, GateRequest, INTERNAL_BODY, INTERNAL_CONTENT_TYPE,
};
use crate::handler::{decide, endpoint_for, gate_path, State};
use crate::hosts::load_static_map;
use crate::log_server::{LogServer, LOG_PATH};
use crate::metrics::Metrics;
use crate::opened_log::{stdout_log, LogSink};
use crate::pyfmt::py_repr_opt;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue, CONNECTION, CONTENT_TYPE};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::cell::Cell;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Once};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// R6's limits.
pub const MAX_CONNECTIONS: usize = 1024;
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_HEAD_BYTES: usize = 64 * 1024;
pub const MAX_HEADERS: usize = 100;

/// What answers one request (`decide`; tests swap in a panicking one).
pub type Decider = Arc<dyn Fn(&GateRequest, &State, f64) -> Decision + Send + Sync>;

thread_local! {
    static IN_HANDLER: Cell<bool> = const { Cell::new(false) };
}

/// The panic hook: silent inside a request handler (R8 logs its own line,
/// never the message: it may hold input), the location only elsewhere.
pub fn install_panic_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            if IN_HANDLER.with(Cell::get) {
                return;
            }
            let at = info
                .location()
                .map(|l| format!("{}:{}", l.file(), l.line()))
                .unwrap_or_default();
            eprintln!("group-gate: ERROR: a thread panicked at {at}");
        }));
    });
}

fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// One request: `decider` under `catch_unwind`; a panic or an
/// `Internal` decision counts `group_gate_panics_total` and logs R8's line.
pub fn answer(req: &GateRequest, st: &State, now: f64, decider: &Decider) -> Decision {
    IN_HANDLER.with(|f| f.set(true));
    let got = catch_unwind(AssertUnwindSafe(|| decider(req, st, now)));
    IN_HANDLER.with(|f| f.set(false));
    let d = got.unwrap_or_else(|_| Decision::Internal {
        endpoint: gate_path(&req.path).map_or("gate", |p| endpoint_for(&p)),
    });
    if let Decision::Internal { endpoint } = &d {
        st.metrics.inc("group_gate_panics_total", &[]);
        (st.log)(format!("group-gate: {}", internal_log_line(endpoint)));
    }
    d
}

fn status(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

/// The HTTP answer for a decision (the server adds Date and the length).
pub fn to_response(d: Decision) -> Response<Full<Bytes>> {
    let (code, headers, body): (u16, Vec<(String, String)>, Vec<u8>) = match d {
        Decision::Allow { headers } => (200, headers, Vec::new()),
        Decision::Page {
            status,
            headers,
            body,
        } => (status, headers, body.into_bytes()),
        Decision::Plain {
            status,
            content_type,
            body,
        } => (
            status,
            vec![("Content-Type".to_string(), content_type)],
            body,
        ),
        Decision::Internal { .. } => (
            500,
            vec![(
                "Content-Type".to_string(),
                INTERNAL_CONTENT_TYPE.to_string(),
            )],
            INTERNAL_BODY.as_bytes().to_vec(),
        ),
    };
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status(code);
    let map = resp.headers_mut();
    for (k, v) in headers {
        let name = HeaderName::from_bytes(k.as_bytes());
        let value = latin1_encode(&v).and_then(|b| HeaderValue::from_bytes(&b).ok());
        match (name, value) {
            (Ok(n), Some(v)) => {
                map.append(n, v);
            }
            // A header line hyper can't carry (a CR / LF in it): Python
            // would send it broken; never send a partial answer.
            _ => return internal_response(),
        }
    }
    resp
}

fn internal_response() -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from_static(INTERNAL_BODY.as_bytes())));
    *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static(INTERNAL_CONTENT_TYPE),
    );
    resp
}

/// The request as `http.server` hands it over: method, raw target, every
/// header line (value bytes untouched, duplicates kept, in order).
fn gate_request(req: &Request<Incoming>) -> GateRequest {
    let path = req.uri().path_and_query().map_or_else(
        || req.uri().to_string(),
        |p| {
            if req.uri().scheme().is_some() {
                req.uri().to_string()
            } else {
                p.as_str().to_string()
            }
        },
    );
    GateRequest {
        method: req.method().as_str().to_string(),
        path,
        headers: req
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec()))
            .collect(),
    }
}

fn has_body(req: &Request<Incoming>) -> bool {
    use hyper::body::Body;
    req.body().size_hint().upper() != Some(0)
}

/// Serve the gate port on `listener` until the process ends.
pub async fn serve(listener: TcpListener, st: Arc<State>, decider: Decider) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        // One more than the cap: closed at once.
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let st = Arc::clone(&st);
        let decider = Arc::clone(&decider);
        tokio::spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                let st = Arc::clone(&st);
                let decider = Arc::clone(&decider);
                async move {
                    let close = has_body(&req);
                    let greq = gate_request(&req);
                    drop(req);
                    let now = unix_now();
                    let d = tokio::task::spawn_blocking(move || answer(&greq, &st, now, &decider))
                        .await
                        .unwrap_or(Decision::Internal { endpoint: "gate" });
                    let mut resp = to_response(d);
                    if close {
                        resp.headers_mut()
                            .insert(CONNECTION, HeaderValue::from_static("close"));
                    }
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                // Python writes the names as given ("Content-Type"); the
                // case never matters to a client.
                .title_case_headers(true)
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                // The head (request line + headers) ≤ 64 KiB: 431 past it.
                .max_header_size(MAX_HEAD_BYTES)
                .max_buf_size(MAX_HEAD_BYTES)
                .max_headers(MAX_HEADERS)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

/// Python's `f"{x:g}"` for a finite float.
pub fn py_format_g(x: f64) -> String {
    if x == 0.0 {
        return if x.is_sign_negative() { "-0" } else { "0" }.to_string();
    }
    let sci = format!("{x:.5e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let strip = |s: &str| -> String {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s.to_string()
        }
    };
    if (-4..6).contains(&exp) {
        let decimals = usize::try_from(5_i32.saturating_sub(exp)).unwrap_or(0);
        strip(&format!("{x:.decimals$}"))
    } else {
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{}e{sign}{:02}", strip(mantissa), exp.unsigned_abs())
    }
}

/// `__main__`: the start-up checks and prints, the CRL refresh, pruning,
/// the log port, then the gate port. Returns the exit code when it stops.
pub fn run() -> i32 {
    install_panic_hook();
    let cfg = match Config::from_process_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let log = stdout_log();
    let print = |s: String| (log)(s);
    print(format!(
        "group-gate: listening on :{}, policy_file={}, map_file={}, domain={}",
        cfg.listen_port, cfg.policy_file, cfg.map_file, cfg.domain
    ));
    let mut map_lines = Vec::new();
    let map = match load_static_map(&cfg.map_file, Some(&cfg.gate_map), &mut |l| {
        map_lines.push(l)
    }) {
        Ok(m) => m,
        Err(e) => {
            // Python dies with a traceback here: refuse to start.
            eprintln!("group-gate: {e} — refusing to start");
            return 1;
        }
    };
    for l in map_lines {
        print(l);
    }
    print(format!(
        "group-gate: static group mappings: {}",
        map.py_repr()
    ));
    let none = |v: &[String]| {
        if v.is_empty() {
            "(none)".to_string()
        } else {
            v.join(" ")
        }
    };
    print(format!(
        "group-gate: revocation: file={} crls={} deltas={} refresh={}s",
        cfg.revoked_file,
        none(&cfg.crl_urls),
        none(&cfg.delta_crl_urls),
        py_format_g(cfg.crl_refresh_seconds)
    ));
    if cfg.crl_urls.is_empty() || cfg.delta_crl_urls.is_empty() {
        print(
            "group-gate: WARNING GATE_CRL_URLS / GATE_DELTA_CRL_URLS unset: no certificate counts \
             as a sign-in method"
                .to_string(),
        );
    }
    let metrics = Metrics::new();
    let st = Arc::new(State::new(cfg, metrics, log.clone()));
    let cfg = &st.cfg;
    let mut lines = Vec::new();
    let yk = st
        .cas
        .ca_subject_cn(&cfg.yubikey_ca_file, &mut |l| lines.push(l));
    let br = st
        .cas
        .ca_subject_cn(&cfg.browser_ca_file, &mut |l| lines.push(l));
    for l in lines {
        print(l);
    }
    print(format!(
        "group-gate: certificate kinds (from {}): yubikey CA={} ({}), browser CA={} ({}); opened log={}",
        crate::certs::CERT_PEM_HEADER,
        cfg.yubikey_ca_file,
        py_repr_opt(yk.as_deref()),
        cfg.browser_ca_file,
        py_repr_opt(br.as_deref()),
        cfg.opened_dir
    ));
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("group-gate: can't start the runtime ({e}) — refusing to start");
            return 1;
        }
    };
    if let Some(cache) = st.crl.clone() {
        let st2 = Arc::clone(&st);
        // Its own thread and runtime (Python: the crl-refresh thread).
        let _ = std::thread::Builder::new()
            .name("crl-refresh".into())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    (st2.log)("group-gate: ERROR: the CRL refresh can't start".to_string());
                    return;
                };
                let log = st2.log.clone();
                let hook_state = Arc::clone(&st2);
                let hook: Box<dyn FnOnce() -> Result<(), String> + Send> = Box::new(move || {
                    let s = &hook_state;
                    let mut out = |l: String| (s.log)(l);
                    warn_crl_coverage(s.crl.as_deref(), &s.cas, &s.ca_paths, &mut out);
                    Ok(())
                });
                rt.block_on(run_crl(&cache, &st2.metrics, log, hook));
            });
    }
    if let Some(days) = cfg.opened_prune_days_number() {
        print(format!(
            "group-gate: pruning the opened log to {days} days (daily)"
        ));
    }
    if let Some(port) = cfg.log_port_number() {
        let addr = SocketAddr::from(([0, 0, 0, 0], port));
        match LogServer::serve(addr, &cfg.opened_dir, log.clone()) {
            Ok(_) => print(format!("group-gate: log port :{port} (GET {LOG_PATH})")),
            Err(e) => {
                eprintln!("group-gate: log port :{port}: {e} — refusing to start");
                return 1;
            }
        }
    }
    let addr = SocketAddr::from(([0, 0, 0, 0], cfg.listen_port));
    let decider: Decider = Arc::new(decide);
    rt.block_on(async move {
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                serve(listener, st, decider).await;
                0
            }
            Err(e) => {
                eprintln!("group-gate: can't listen on {addr}: {e} — refusing to start");
                1
            }
        }
    })
}

async fn run_crl(
    cache: &CrlCache,
    metrics: &Metrics,
    log: LogSink,
    hook: Box<dyn FnOnce() -> Result<(), String> + Send>,
) {
    let sink = move |l: String| (log)(l);
    cache
        .run_forever(metrics, &unix_now, &sink, Some(hook))
        .await;
}

#[cfg(test)]
mod tests {
    use super::py_format_g;

    #[test]
    fn format_g_matches_python() {
        for (x, want) in [
            (60.0, "60"),
            (0.5, "0.5"),
            (1.0, "1"),
            (123456.0, "123456"),
            (1234567.0, "1.23457e+06"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (2.5e-7, "2.5e-07"),
            (1e100, "1e+100"),
            (999999.5, "1e+06"),
            (1.23456789, "1.23457"),
        ] {
            assert_eq!(py_format_g(x), want, "{x}");
        }
    }
}
