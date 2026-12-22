//! The differential harness's export replayed (design "After Go is
//! deleted: fixed-vector replay"): `tests/forwarder_diff/run.py --export`
//! writes every case it ran with the inputs in order (env, steps) and what
//! the Rust forwarder did; this test starts the real binary
//! (`CARGO_BIN_EXE_forwarder`) per case with the recorded env, drives the
//! recorded steps with its own fake edge and clients (every socket on
//! loopback) and requires every recorded item back exactly: exit code,
//! stderr lines (the log stamp checked and replaced by `${STAMP}`), stdout,
//! the edge's accepted connections, and per connection the connect result,
//! the edge's bytes (the PROXY header's two ports zeroed after checking
//! they are this run's client and listen ports), the client's bytes, how
//! each end saw the close and the close class. Secret scan: no `RDSECRET`
//! marker on the forwarder's stderr or stdout.
//!
//! The step language and the classes are run.py's (its `run_side`); the
//! two must stay one definition (tests/forwarder_diff/README.md).
//!
//! `tests/vectors/diff_fixed.json` is the export of the last green CI run
//! of the harness against Go (plan Task 8 commits it and pins its run id,
//! case and step counts in `PINNED`). Until then `replay_diff_fixed` is
//! ignored and `diff_fixed_json_absent_while_ignored` makes sure it can't
//! stay ignored once the file exists. A local export replays with
//! `FORWARDER_DIFF_FIXED=<file> cargo test --test diff_fixed -- --ignored`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;

/// The committed export.
const EXPORT: &str = "tests/vectors/diff_fixed.json";

/// The committed export's (CI run id, case count, step count, the file's
/// sha256 in lowercase hex): set with the file (plan Task 8). `None` = no
/// export committed yet; a `None` digest = the file's bytes aren't pinned.
const PINNED: Option<(&str, usize, usize, Option<&str>)> = None;

/// While the export is absent, `replay_diff_fixed` is ignored; once it is
/// committed the ignore must go and `PINNED` must name it.
#[test]
fn diff_fixed_json_absent_while_ignored() {
    assert!(
        !Path::new(EXPORT).exists(),
        "{EXPORT} exists: remove #[ignore] from replay_diff_fixed, set PINNED to its run id, counts and sha256, and delete this test"
    );
    assert!(PINNED.is_none(), "PINNED is set but {EXPORT} is absent");
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "tests/vectors/diff_fixed.json is absent until the harness's CI export is committed (plan Task 8); a local export: FORWARDER_DIFF_FIXED=<file> cargo test --test diff_fixed -- --ignored"]
fn replay_diff_fixed() {
    linux::replay();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::os::unix::fs::MetadataExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use socket2::{Domain, SockRef, Socket, Type};

    use super::{EXPORT, PINNED};

    const SIGV2: [u8; 12] = [
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
    ];
    const IO_TIMEOUT: Duration = Duration::from_secs(10);
    const START_TIMEOUT: Duration = Duration::from_secs(10);
    const STAMP: &str = "${STAMP} ";
    const EXPORT_VERSION: u64 = 1;

    fn required() -> bool {
        std::env::var("FORWARDER_ORACLE_REQUIRE").as_deref() == Ok("1")
    }

    fn after(d: Duration) -> Instant {
        Instant::now().checked_add(d).expect("deadline")
    }

    fn left(deadline: Instant) -> Option<Duration> {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i.checked_add(2).unwrap()], 16).expect("hex"))
            .collect()
    }

    // --- the forwarder process ------------------------------------------

    struct Proc {
        child: Child,
        err: Arc<Mutex<Vec<u8>>>,
        out: Arc<Mutex<Vec<u8>>>,
        readers: Vec<thread::JoinHandle<()>>,
    }

    fn reader<R: Read + Send + 'static>(
        mut r: R,
        buf: Arc<Mutex<Vec<u8>>>,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let mut b = [0u8; 65536];
            loop {
                match r.read(&mut b) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.lock().unwrap().extend_from_slice(&b[..n]),
                }
            }
        })
    }

    /// The child never outlives its case: an error path that drops the
    /// `Proc` before `finish` kills and reaps it.
    impl Drop for Proc {
        fn drop(&mut self) {
            if matches!(self.child.try_wait(), Ok(None)) {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }

    impl Proc {
        fn start(env: &BTreeMap<String, String>) -> Proc {
            let mut child = Command::new(env!("CARGO_BIN_EXE_forwarder"))
                .env_clear()
                .envs(env)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn forwarder");
            let err = Arc::new(Mutex::new(Vec::new()));
            let out = Arc::new(Mutex::new(Vec::new()));
            let readers = vec![
                reader(child.stderr.take().expect("stderr"), err.clone()),
                reader(child.stdout.take().expect("stdout"), out.clone()),
            ];
            Proc {
                child,
                err,
                out,
                readers,
            }
        }

        /// "started" (a whole stderr line starting with its log stamp; a
        /// refusal's text starts "forwarder:" and is never signalled),
        /// "exited" or "hung".
        fn wait_start(&mut self) -> &'static str {
            let deadline = after(START_TIMEOUT);
            while left(deadline).is_some() {
                {
                    let err = self.err.lock().unwrap();
                    if err.contains(&b'\n') && err.first().is_some_and(u8::is_ascii_digit) {
                        return "started";
                    }
                }
                if self.child.try_wait().expect("try_wait").is_some() {
                    return "exited";
                }
                thread::sleep(Duration::from_millis(2));
            }
            "hung"
        }

        fn stop(&mut self, sig: rustix::process::Signal) -> Result<(), String> {
            if self.child.try_wait().expect("try_wait").is_none() {
                let pid = rustix::process::Pid::from_raw(i32::try_from(self.child.id()).unwrap())
                    .expect("pid");
                rustix::process::kill_process(pid, sig).expect("kill");
            }
            let deadline = after(START_TIMEOUT);
            while left(deadline).is_some() {
                if self.child.try_wait().expect("try_wait").is_some() {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(2));
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
            Err(format!("still running 10 s after {sig:?}"))
        }

        /// (exit code, stderr, stdout) once the process ended.
        fn finish(mut self) -> (Option<i32>, Vec<u8>, Vec<u8>) {
            if self.child.try_wait().expect("try_wait").is_none() {
                let _ = self.child.kill();
            }
            let status = self.child.wait().expect("wait");
            for r in self.readers.drain(..) {
                r.join().expect("reader");
            }
            let code = status.code().or_else(|| {
                use std::os::unix::process::ExitStatusExt;
                status.signal().map(|s| s.checked_neg().unwrap())
            });
            let err = self.err.lock().unwrap().clone();
            let out = self.out.lock().unwrap().clone();
            (code, err, out)
        }
    }

    /// Seconds since the epoch of a `YYYY/MM/DD HH:MM:SS ` stamp (UTC).
    fn stamp_epoch(p: &[u8]) -> Option<i64> {
        let ok = p.len() == 20
            && p.iter().enumerate().all(|(i, c)| match i {
                4 | 7 => *c == b'/',
                10 | 19 => *c == b' ',
                13 | 16 => *c == b':',
                _ => c.is_ascii_digit(),
            });
        if !ok {
            return None;
        }
        let num = |a: usize, b: usize| -> Option<i64> {
            std::str::from_utf8(&p[a..b]).ok()?.parse().ok()
        };
        let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
        let (hh, mm, ss) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
            return None;
        }
        // days_from_civil (Howard Hinnant), checked.
        let y = if m <= 2 { y.checked_sub(1)? } else { y };
        let era = y.div_euclid(400);
        let yoe = y.checked_sub(era.checked_mul(400)?)?;
        let mp = if m > 2 {
            m.checked_sub(3)?
        } else {
            m.checked_add(9)?
        };
        let doy = 153i64
            .checked_mul(mp)?
            .checked_add(2)?
            .checked_div(5)?
            .checked_add(d)?
            .checked_sub(1)?;
        let doe = yoe
            .checked_mul(365)?
            .checked_add(yoe.checked_div(4)?)?
            .checked_sub(yoe.checked_div(100)?)?
            .checked_add(doy)?;
        let days = era
            .checked_mul(146_097)?
            .checked_add(doe)?
            .checked_sub(719_468)?;
        days.checked_mul(86_400)?
            .checked_add(hh.checked_mul(3600)?)?
            .checked_add(mm.checked_mul(60)?)?
            .checked_add(ss)
    }

    /// run.py `norm_stderr`.
    fn norm_stderr(raw: &[u8], subs: &[(String, String)]) -> Vec<String> {
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_secs(),
        )
        .expect("now");
        raw.split_inclusive(|b| *b == b'\n')
            .map(|line| {
                let mut line = match String::from_utf8(line.to_vec()) {
                    Ok(s) => s,
                    Err(_) => return "<stderr line not UTF-8>".to_string(),
                };
                if let Some(head) = line.as_bytes().get(..20) {
                    if head.iter().take(4).all(u8::is_ascii_digit) {
                        if let Some(t) = stamp_epoch(head) {
                            let good = now
                                .checked_sub(t)
                                .is_some_and(|d| (-120..=120).contains(&d));
                            line = format!(
                                "{}{}",
                                if good { STAMP } else { "${BADSTAMP} " },
                                &line[20..]
                            );
                        }
                    }
                }
                for (real, templ) in subs {
                    line = line.replace(real.as_str(), templ);
                }
                line
            })
            .collect()
    }

    // --- sockets ----------------------------------------------------------

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum End {
        Eof,
        Reset,
        Open,
    }

    impl End {
        fn name(self) -> &'static str {
            match self {
                End::Eof => "eof",
                End::Reset => "reset",
                End::Open => "open",
            }
        }
    }

    /// run.py `recv_until`.
    fn recv_until(
        s: &mut TcpStream,
        want: Option<usize>,
        deadline: Instant,
    ) -> Result<(Vec<u8>, Option<End>), String> {
        let mut data = Vec::new();
        let mut buf = vec![0u8; 65536];
        while want.is_none_or(|w| data.len() < w) {
            let Some(l) = left(deadline) else {
                return Ok((data, Some(End::Open)));
            };
            s.set_read_timeout(Some(l)).map_err(|e| e.to_string())?;
            let cap = want.map_or(buf.len(), |w| w.saturating_sub(data.len()).min(buf.len()));
            match s.read(&mut buf[..cap]) {
                Ok(0) => return Ok((data, Some(End::Eof))),
                Ok(n) => data.extend_from_slice(&buf[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Ok((data, Some(End::Open)))
                }
                Err(e) if e.kind() == ErrorKind::ConnectionReset => {
                    return Ok((data, Some(End::Reset)))
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("recv: {e}")),
            }
        }
        Ok((data, None))
    }

    fn linger0_close(s: TcpStream) {
        let _ = SockRef::from(&s).set_linger(Some(Duration::ZERO));
        drop(s);
    }

    fn src_port_at(head: &[u8]) -> Option<(usize, usize)> {
        if head.len() < 16 || head[..12] != SIGV2 {
            return None;
        }
        let ln = usize::from(u16::from_be_bytes([head[14], head[15]]));
        if head.len() < ln.checked_add(16)? {
            return None;
        }
        match (head[13], ln) {
            (0x11, l) if l >= 12 => Some((24, 26)),
            (0x21, l) if l >= 36 => Some((48, 50)),
            _ => None,
        }
    }

    fn port_at(b: &[u8], at: usize) -> u16 {
        u16::from_be_bytes([b[at], b[at.checked_add(1).unwrap()]])
    }

    /// run.py `normalise_edge`.
    fn normalise_edge(b: &[u8], client: u16, listen: u16) -> Option<Vec<u8>> {
        let (sp, dp) = src_port_at(b)?;
        if port_at(b, sp) != client || port_at(b, dp) != listen {
            return None;
        }
        let mut out = b.to_vec();
        for at in [sp, dp] {
            out[at] = 0;
            out[at.checked_add(1)?] = 0;
        }
        Some(out)
    }

    #[derive(Default)]
    struct Conn {
        family: u8,
        connect: Option<&'static str>,
        client: Option<TcpStream>,
        client_port: u16,
        t0: Option<Instant>,
        client_bytes: Vec<u8>,
        client_close: Option<End>,
        t_client_end: Option<Instant>,
        sends: Vec<thread::JoinHandle<()>>,
        edge: Option<TcpStream>,
        edge_bytes: Vec<u8>,
        edge_close: Option<End>,
        t_edge_end: Option<Instant>,
    }

    struct Edge {
        ln: Option<TcpListener>,
        filler: Option<TcpStream>,
        filler_port: u16,
        port: u16,
        pending: Vec<(TcpStream, Vec<u8>, u16)>,
        accepts: usize,
        down: Option<Socket>,
    }

    impl Edge {
        fn new(mode: &str) -> Edge {
            let s = Socket::new(Domain::IPV4, Type::STREAM, None).expect("edge socket");
            let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
            s.bind(&any.into()).expect("edge bind");
            let port = s
                .local_addr()
                .expect("edge addr")
                .as_socket()
                .expect("inet")
                .port();
            let mut e = Edge {
                ln: None,
                filler: None,
                filler_port: 0,
                port,
                pending: Vec::new(),
                accepts: 0,
                down: None,
            };
            if mode == "down" {
                // run.py's: bound, never listening (a connect is refused),
                // held until the case ends (the listen port can't be it).
                e.down = Some(s);
                return e;
            }
            s.listen(if mode == "full" { 0 } else { 1024 })
                .expect("edge listen");
            let ln = TcpListener::from(s);
            ln.set_nonblocking(true).expect("nonblocking");
            e.ln = Some(ln);
            if mode == "full" {
                let f = TcpStream::connect_timeout(
                    &SocketAddr::from(([127, 0, 0, 1], port)),
                    Duration::from_secs(5),
                )
                .expect("filler");
                e.filler_port = f.local_addr().expect("filler addr").port();
                e.filler = Some(f);
            }
            e
        }

        fn raw_accept(&mut self, deadline: Instant) -> Result<Option<(TcpStream, u16)>, String> {
            let ln = self.ln.as_ref().ok_or("edge: no listener")?;
            loop {
                match ln.accept() {
                    Ok((c, peer)) => {
                        c.set_nonblocking(false).map_err(|e| e.to_string())?;
                        return Ok(Some((c, peer.port())));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        if left(deadline).is_none() {
                            return Ok(None);
                        }
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => return Err(format!("edge accept: {e}")),
                }
            }
        }

        /// run.py `Edge._accept`: the filler is closed and skipped.
        fn accept(&mut self, deadline: Instant) -> Result<Option<TcpStream>, String> {
            loop {
                let Some((c, port)) = self.raw_accept(deadline)? else {
                    return Ok(None);
                };
                if self.filler.is_some() && port == self.filler_port {
                    drop(c);
                    self.filler = None;
                    continue;
                }
                self.accepts = self.accepts.checked_add(1).unwrap();
                return Ok(Some(c));
            }
        }

        fn free(&mut self) -> Result<(), String> {
            if self.filler.is_none() {
                return Err("edge_free: no filler".into());
            }
            let Some((c, port)) = self.raw_accept(after(IO_TIMEOUT))? else {
                return Err("edge_free: the filler was not accepted".into());
            };
            if port != self.filler_port {
                return Err(
                    "edge_free: the first connection in the queue is not the filler".into(),
                );
            }
            drop(c);
            self.filler = None;
            Ok(())
        }

        fn accept_for(&mut self, client_port: u16) -> Result<(TcpStream, Vec<u8>), String> {
            if let Some(k) = self.pending.iter().position(|p| p.2 == client_port) {
                let (s, head, _) = self.pending.remove(k);
                return Ok((s, head));
            }
            let deadline = after(IO_TIMEOUT);
            loop {
                let Some(mut s) = self.accept(deadline)? else {
                    return Err("edge_accept: no connection for the client within 10 s".into());
                };
                let (mut head, end) = recv_until(&mut s, Some(16), deadline)?;
                if end.is_some() || head[..12] != SIGV2 {
                    return Err("edge_accept: no PROXY v2 signature".into());
                }
                let n = usize::from(u16::from_be_bytes([head[14], head[15]]));
                let (rest, end) = recv_until(&mut s, Some(n), deadline)?;
                head.extend_from_slice(&rest);
                if end.is_some() {
                    return Err("edge_accept: the PROXY header was cut short".into());
                }
                let (sp, _) = src_port_at(&head)
                    .ok_or("edge_accept: a PROXY header that is not TCPv4 / TCPv6")?;
                let port = port_at(&head, sp);
                if port == client_port {
                    return Ok((s, head));
                }
                self.pending.push((s, head, port));
            }
        }

        fn drain(&mut self, ms: u64) -> Result<(), String> {
            let deadline = after(Duration::from_millis(ms));
            while self.accept(deadline)?.is_some() {}
            Ok(())
        }
    }

    fn free_port(ipv6: bool) -> u16 {
        let (domain, addr): (Domain, SocketAddr) = if ipv6 {
            (Domain::IPV6, "[::]:0".parse().unwrap())
        } else {
            (Domain::IPV4, "127.0.0.1:0".parse().unwrap())
        };
        let s = Socket::new(domain, Type::STREAM, None).expect("socket");
        if ipv6 {
            s.set_only_v6(false).expect("v6only");
        }
        s.bind(&addr.into()).expect("bind");
        s.local_addr()
            .expect("addr")
            .as_socket()
            .expect("inet")
            .port()
    }

    fn have_ipv6() -> bool {
        std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
    }

    fn can_bind(port: u64) -> bool {
        let euid = std::fs::metadata("/proc/self").expect("/proc/self").uid();
        let start: u64 = std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(1024);
        euid == 0 || start <= port
    }

    // --- one case ---------------------------------------------------------

    /// What the Rust forwarder did in one case, in the export's shape.
    fn run_case(case: &Value, ipv6: bool) -> Result<Value, String> {
        let mut tokens: BTreeMap<&str, String> = BTreeMap::new();
        let mut conns: BTreeMap<u64, Conn> = BTreeMap::new();
        let mut edge: Option<Edge> = None;
        let mut proc: Option<Proc> = None;
        let mut inuse: Option<TcpListener> = None;
        let env_t: BTreeMap<String, String> = case["env"]
            .as_object()
            .expect("env")
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().expect("env value").to_string()))
            .collect();
        let sub = |v: &str, tokens: &BTreeMap<&str, String>| {
            tokens
                .iter()
                .fold(v.to_string(), |acc, (k, x)| acc.replace(k, x))
        };
        let mut steps_run = || -> Result<(), String> {
            for st in case["steps"].as_array().expect("steps") {
                let o = st["op"].as_str().expect("op");
                let ci = st["conn"].as_u64();
                match o {
                    "inuse" => {
                        let l = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
                        tokens.insert("${INUSE}", l.local_addr().unwrap().port().to_string());
                        inuse = Some(l);
                    }
                    "edge" => {
                        let e = Edge::new(st["mode"].as_str().expect("mode"));
                        tokens.insert("${EDGE}", e.port.to_string());
                        edge = Some(e);
                    }
                    "start" => {
                        if env_t.values().any(|v| v.contains("${PORT}")) {
                            tokens.insert("${PORT}", free_port(ipv6).to_string());
                        }
                        let env: BTreeMap<String, String> = env_t
                            .iter()
                            .map(|(k, v)| (k.clone(), sub(v, &tokens)))
                            .collect();
                        let mut p = Proc::start(&env);
                        let state = p.wait_start();
                        proc = Some(p);
                        if state == "hung" {
                            return Err("neither started nor exited within 10 s".into());
                        }
                        if st["require_started"].as_bool() == Some(true) && state != "started" {
                            return Err("exited at start-up".into());
                        }
                    }
                    "stop" => {
                        let sig = match st["signal"].as_str() {
                            Some("SIGINT") => rustix::process::Signal::INT,
                            Some("SIGTERM") => rustix::process::Signal::TERM,
                            s => return Err(format!("unknown signal {s:?}")),
                        };
                        proc.as_mut().ok_or("stop: not started")?.stop(sig)?;
                    }
                    "connect" => {
                        let c = conns.entry(ci.expect("conn")).or_default();
                        let port: u16 = tokens["${PORT}"].parse().unwrap();
                        connect(c, st["family"].as_u64() == Some(6), port)?;
                    }
                    "sleep" => thread::sleep(Duration::from_millis(st["ms"].as_u64().expect("ms"))),
                    "edge_free" => edge.as_mut().ok_or("edge_free: no edge")?.free()?,
                    "edge_drain" => edge
                        .as_mut()
                        .ok_or("edge_drain: no edge")?
                        .drain(st["ms"].as_u64().expect("ms"))?,
                    _ if o.starts_with("client_") => {
                        client_op(conns.entry(ci.expect("conn")).or_default(), o, st)?
                    }
                    _ if o.starts_with("edge_") => edge_op(
                        edge.as_mut().ok_or("no edge")?,
                        conns.entry(ci.expect("conn")).or_default(),
                        o,
                        st,
                    )?,
                    _ => return Err(format!("unknown step {o:?}")),
                }
            }
            Ok(())
        };
        let outcome = steps_run();
        for c in conns.values_mut() {
            for t in c.sends.drain(..) {
                let _ = t.join();
            }
            c.client = None;
            c.edge = None;
        }
        let edge_accepts = edge.as_ref().map_or(0, |e| e.accepts);
        drop(edge);
        drop(inuse);
        outcome?;
        let (exit, err, out) = proc.ok_or("never started")?.finish();
        if err.windows(8).any(|w| w == b"RDSECRET") || out.windows(8).any(|w| w == b"RDSECRET") {
            return Err("secret scan: a payload marker on stderr / stdout".into());
        }
        let mut subs: Vec<(String, String)> = env_t
            .values()
            .filter_map(|v| {
                let real = sub(v, &tokens);
                (real != *v).then(|| (real, v.clone()))
            })
            .collect();
        subs.sort_by_key(|(r, _)| std::cmp::Reverse(r.len()));
        let listen_port: u16 = tokens.get("${PORT}").map_or(0, |p| p.parse().unwrap());
        let cs: Vec<&Conn> = conns.values().collect();
        let col = |f: &dyn Fn(&Conn) -> Value| Value::Array(cs.iter().map(|c| f(c)).collect());
        Ok(serde_json::json!({
            "exit": exit,
            "stderr_lines": norm_stderr(&err, &subs),
            "stdout_hex": hex(&out),
            "edge_accepts": edge_accepts,
            "connect": col(&|c| c.connect.map_or(Value::Null, |s| s.into())),
            "edge_bytes_hex": col(&|c| {
                if c.connect == Some("ok") && !c.edge_bytes.is_empty() {
                    normalise_edge(&c.edge_bytes, c.client_port, listen_port)
                        .map_or("unnormalisable".into(), |n| hex(&n).into())
                } else {
                    "".into()
                }
            }),
            "client_bytes_hex": col(&|c| hex(&c.client_bytes).into()),
            "client_close": col(&|c| c.client_close.map_or(Value::Null, |e| e.name().into())),
            "edge_close": col(&|c| c.edge_close.map_or(Value::Null, |e| e.name().into())),
            "close_class": col(&|c| close_class(c).map_or(Value::Null, Value::from)),
        }))
    }

    fn connect(c: &mut Conn, v6: bool, port: u16) -> Result<(), String> {
        let (domain, lo): (Domain, SocketAddr) = if v6 {
            (Domain::IPV6, "[::1]:0".parse().unwrap())
        } else {
            (Domain::IPV4, "127.0.0.1:0".parse().unwrap())
        };
        let s = Socket::new(domain, Type::STREAM, None).map_err(|e| e.to_string())?;
        s.bind(&lo.into()).map_err(|e| e.to_string())?;
        c.family = if v6 { 6 } else { 4 };
        c.client_port = s.local_addr().unwrap().as_socket().unwrap().port();
        let to = SocketAddr::new(lo.ip(), port);
        match s.connect_timeout(&to.into(), IO_TIMEOUT) {
            Ok(()) => {
                c.connect = Some("ok");
                c.client = Some(TcpStream::from(s));
                c.t0 = Some(Instant::now());
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                c.connect = Some("refused");
                Ok(())
            }
            Err(e) => Err(format!("connect: {e}")),
        }
    }

    fn client_op(c: &mut Conn, o: &str, st: &Value) -> Result<(), String> {
        let name = o.to_string();
        let s = c
            .client
            .as_mut()
            .ok_or_else(|| format!("{name}: no connection"))?;
        match o {
            "client_send" => {
                let data = unhex(st["hex"].as_str().expect("hex"));
                let mut w = s.try_clone().map_err(|e| e.to_string())?;
                let _ = w.set_write_timeout(Some(Duration::from_secs(60)));
                if st["wait"].as_bool() == Some(false) {
                    c.sends.push(thread::spawn(move || {
                        let _ = w.write_all(&data);
                    }));
                } else {
                    let _ = w.write_all(&data);
                }
            }
            "client_wait" => {
                for t in c.sends.drain(..) {
                    t.join().map_err(|_| "client_wait: send thread panicked")?;
                }
            }
            "client_shutdown" => {
                let _ = s.shutdown(Shutdown::Write);
            }
            "client_reset" => linger0_close(c.client.take().unwrap()),
            "client_close" => drop(c.client.take()),
            "client_read" | "client_read_end" => {
                let want = (o == "client_read")
                    .then(|| usize::try_from(st["n"].as_u64().expect("n")).expect("n fits"));
                let (data, end) = recv_until(s, want, after(IO_TIMEOUT))?;
                c.client_bytes.extend_from_slice(&data);
                if let (Some(end), None) = (end, c.client_close) {
                    c.client_close = Some(end);
                    if end != End::Open {
                        c.t_client_end = Some(Instant::now());
                    }
                }
            }
            _ => return Err(format!("unknown step {o:?}")),
        }
        Ok(())
    }

    fn edge_op(edge: &mut Edge, c: &mut Conn, o: &str, st: &Value) -> Result<(), String> {
        if o == "edge_accept" {
            if c.connect != Some("ok") {
                return Err("edge_accept: the client is not connected".into());
            }
            let (s, head) = edge.accept_for(c.client_port)?;
            c.edge = Some(s);
            c.edge_bytes.extend_from_slice(&head);
            return Ok(());
        }
        let s = c
            .edge
            .as_mut()
            .ok_or_else(|| format!("{o}: no connection"))?;
        match o {
            "edge_send" => {
                let _ = s.set_write_timeout(Some(Duration::from_secs(60)));
                s.write_all(&unhex(st["hex"].as_str().expect("hex")))
                    .map_err(|e| format!("edge_send: {e}"))?;
            }
            "edge_shutdown" => {
                let _ = s.shutdown(Shutdown::Write);
                c.t_edge_end = c.t_edge_end.or(Some(Instant::now()));
            }
            "edge_reset" => {
                linger0_close(c.edge.take().unwrap());
                c.t_edge_end = c.t_edge_end.or(Some(Instant::now()));
            }
            "edge_close" => {
                drop(c.edge.take());
                c.t_edge_end = c.t_edge_end.or(Some(Instant::now()));
            }
            "edge_read" | "edge_read_end" => {
                let want = (o == "edge_read")
                    .then(|| usize::try_from(st["n"].as_u64().expect("n")).expect("n fits"));
                let (data, end) = recv_until(s, want, after(IO_TIMEOUT))?;
                c.edge_bytes.extend_from_slice(&data);
                if let (Some(end), None) = (end, c.edge_close) {
                    c.edge_close = Some(end);
                }
            }
            _ => return Err(format!("unknown step {o:?}")),
        }
        Ok(())
    }

    /// run.py `close_class`.
    fn close_class(c: &Conn) -> Option<String> {
        let end = c.t_client_end?;
        if let Some(e) = c.t_edge_end.filter(|e| end >= *e) {
            // Seen within 1 s of the edge's end; a later close is no class.
            let gap = end.duration_since(e);
            return Some(if gap < Duration::from_secs(1) {
                "after_edge".into()
            } else {
                format!("unclassified ({gap:?} after the edge)")
            });
        }
        let d = end.duration_since(c.t0?);
        Some(if d < Duration::from_secs(1) {
            "immediate".into()
        } else if d >= Duration::from_millis(4500) && d <= Duration::from_secs(6) {
            "5s".into()
        } else {
            format!("unclassified ({d:?})")
        })
    }

    // --- the replay -------------------------------------------------------

    const COMPARED: [&str; 10] = [
        "exit",
        "stderr_lines",
        "stdout_hex",
        "edge_accepts",
        "connect",
        "edge_bytes_hex",
        "client_bytes_hex",
        "client_close",
        "edge_close",
        "close_class",
    ];

    fn check(case: &Value, ipv6: bool) -> Result<bool, String> {
        if case["needs_ipv6"].as_bool() == Some(true) && !ipv6 {
            return Ok(false);
        }
        if let Some(p) = case["privileged_port"].as_u64() {
            if can_bind(p) {
                return Ok(false);
            }
        }
        let got = run_case(case, ipv6)?;
        let want = &case["rust"];
        for k in COMPARED {
            if got[k] != want[k] {
                // Bytes as length + sha256: payloads never reach the output.
                let short = |v: &Value| {
                    let digest = |x: &Value| -> Value {
                        let b = unhex(x.as_str().unwrap_or_default());
                        let sum: String = hex(&Sha256::digest(&b)).chars().take(16).collect();
                        format!("{} bytes sha256:{sum}", b.len()).into()
                    };
                    let v = match (k.ends_with("_hex"), v) {
                        (true, Value::Array(a)) => Value::Array(a.iter().map(digest).collect()),
                        (true, x) => digest(x),
                        (false, x) => x.clone(),
                    };
                    let s = v.to_string();
                    if s.len() > 300 {
                        format!("{}… ({} chars)", &s[..s.floor_char_boundary(300)], s.len())
                    } else {
                        s
                    }
                };
                return Err(format!(
                    "{k}: got {}, recorded {}",
                    short(&got[k]),
                    short(&want[k])
                ));
            }
        }
        Ok(true)
    }

    pub fn replay() {
        // FORWARDER_DIFF_FIXED replays a local export and skips PINNED: for
        // local runs only. CI must never set it (GitHub Actions sets CI=true;
        // .github/ci/forwarder-diff.sh greps the workflows for it too).
        let path = match std::env::var("FORWARDER_DIFF_FIXED") {
            Ok(p) => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "FORWARDER_DIFF_FIXED is set under CI: the override is for local runs only"
                );
                p
            }
            Err(_) => EXPORT.to_string(),
        };
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        assert!(
            !text.contains("RDSECRET"),
            "secret scan: {path} carries a payload marker"
        );
        let export: Value = serde_json::from_str(&text).expect("parse export");
        assert_eq!(
            export["version"].as_u64(),
            Some(EXPORT_VERSION),
            "export version"
        );
        let cases = export["cases"].as_array().expect("cases");
        let steps: usize = cases
            .iter()
            .map(|c| c["steps"].as_array().map_or(0, Vec::len))
            .fold(0, |a, n| a.checked_add(n).unwrap());
        let run_id = export["run_id"].as_str().expect("run_id");
        println!(
            "replaying {path}: run {run_id}, seed {}, {} cases, {steps} steps",
            export["seed"],
            cases.len()
        );
        assert!(!cases.is_empty(), "zero cases");
        assert_eq!(
            export["counts"]["cases"].as_u64(),
            u64::try_from(cases.len()).ok()
        );
        assert_eq!(
            export["counts"]["steps"].as_u64(),
            u64::try_from(steps).ok()
        );
        if path == EXPORT {
            let (id, n, s, sum) = PINNED.expect("PINNED must name the committed export");
            assert_eq!(
                (run_id, cases.len(), steps),
                (id, n, s),
                "the committed export"
            );
            if let Some(sum) = sum {
                assert_eq!(
                    hex(&Sha256::digest(text.as_bytes())),
                    sum,
                    "sha256 of the committed export"
                );
            }
        }
        let ipv6 = have_ipv6();
        let failures = Mutex::new(Vec::new());
        let skipped = AtomicUsize::new(0);
        let record = |name: &str, r: Result<bool, String>| match r {
            Ok(true) => {}
            Ok(false) => {
                skipped.fetch_add(1, Ordering::SeqCst);
            }
            Err(e) => failures.lock().unwrap().push(format!("{name}: {e}")),
        };
        // Every case is replayed: start-up ones in parallel, socket ones
        // one by one; any other kind fails.
        for c in cases {
            assert!(
                c["kind"] == "startup" || c["kind"] == "socket",
                "{}: unknown kind {}",
                c["name"],
                c["kind"]
            );
        }
        let startup: Vec<&Value> = cases.iter().filter(|c| c["kind"] == "startup").collect();
        let socket: Vec<&Value> = cases.iter().filter(|c| c["kind"] == "socket").collect();
        assert_eq!(
            startup.len().checked_add(socket.len()),
            Some(cases.len()),
            "start-up + socket cases"
        );
        let next = AtomicUsize::new(0);
        thread::scope(|sc| {
            for _ in 0..8 {
                sc.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(c) = startup.get(i) else { return };
                    record(c["name"].as_str().unwrap(), check(c, ipv6));
                });
            }
        });
        for c in socket {
            record(c["name"].as_str().unwrap(), check(c, ipv6));
        }
        let skipped = skipped.load(Ordering::SeqCst);
        if skipped > 0 {
            println!("{skipped} cases skipped: no IPv6 loopback, or this user can bind their privileged port");
            assert!(
                !required(),
                "FORWARDER_ORACLE_REQUIRE=1: {skipped} cases could not run on this host"
            );
        }
        let failures = failures.into_inner().unwrap();
        assert!(
            failures.is_empty(),
            "{} of {} cases differ from the export:\n{}",
            failures.len(),
            cases.len(),
            failures
                .iter()
                .take(20)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
        println!(
            "replayed {} cases ({} skipped): every recorded item back",
            cases.len(),
            skipped
        );
    }
}
