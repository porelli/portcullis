//! link_role.go: the link role's start (`startLink`), its key
//! (`loadLinkKey`), its status (`linkRole.status`) and the CONNECT
//! listeners' retry loop (`listen`).
//!
//! The role is its own tunnel stack on 10.214.0.1 (port `WG_LINK_PORT`,
//! MTU 1380) with its netstack (D12: `NetConfig::link`), the link.json
//! watcher (every 2 s), the two CONNECT listeners on wg's portcullis-link /
//! portcullis-link-data addresses (host sockets, never in the netstack)
//! and the agent metrics gatherer.
//!
//! Rust differences:
//!
//! - The watcher's callback stores the live document and queues the
//!   reload on one ordered channel, which one task applies in order (Go
//!   calls `Reload` from the watcher's goroutine): every document is
//!   applied, never only the latest, so a revoking document can't be
//!   skipped.
//! - D3: with both listeners failing, the status names the first by name
//!   (`control` before `data`); Go's map order picks either.
//! - Shutdown ([`LinkRole::close`]): the tasks are aborted (the accept
//!   loops end; connections still reading a request head end at their
//!   10 s header timeout, where Go's `srv.Close` closes them at once),
//!   then `close_all`, then the stack is closed.

use std::collections::BTreeMap;
use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::link::agent::{AgentGatherer, AGENT_TIMEOUT};
use crate::link::{Link, MTU};
use crate::linkdoc::{self, Doc};
use crate::metrics::Metrics;
use crate::netstack::NetConfig;
use crate::status::{self, Role};
use crate::tunnel::{Stack, StackConfig};

/// How long a failed listen waits before the next try (Go: 2 s).
pub const LISTEN_RETRY: Duration = Duration::from_secs(2);
/// The watcher's poll (Go: 2 s).
pub const WATCH_EVERY: Duration = Duration::from_secs(2);

/// The role's settings (main.go's `config` link fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkConfig {
    pub key: PathBuf,
    pub file: PathBuf,
    pub port: u16,
    pub control: SocketAddrV4,
    pub data: SocketAddrV4,
    pub tls_key: PathBuf,
    pub tls_cert: PathBuf,
    pub ca_file: PathBuf,
}

impl LinkConfig {
    /// The link settings of `cfg` (None while `WG_LINK=off`).
    pub fn of(cfg: &Config) -> Option<LinkConfig> {
        if !cfg.link {
            return None;
        }
        Some(LinkConfig {
            key: PathBuf::from(&cfg.link_key),
            file: PathBuf::from(&cfg.link_file),
            port: cfg.link_port,
            control: cfg.link_control?,
            data: cfg.link_data?,
            tls_key: PathBuf::from(&cfg.link_tls_key),
            tls_cert: PathBuf::from(&cfg.link_tls_cert),
            ca_file: PathBuf::from(&cfg.link_ca_file),
        })
    }
}

/// Go `loadLinkKey`: the role's WireGuard key; an empty file is an error
/// here (`WG_LINK=on` without `./portcullis link init`).
pub fn load_link_key(path: &std::path::Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let b = Zeroizing::new(
        std::fs::read(path).map_err(|_| "link: the key file is unreadable".to_string())?,
    );
    let s = gocompat::strings::trim_space(&b);
    if s.is_empty() {
        return Err("link: no key (run ./portcullis link init)".to_string());
    }
    std::str::from_utf8(s)
        .ok()
        .and_then(|s| crate::vpndoc::parse_key(s).ok())
        .map(Zeroizing::new)
        .ok_or_else(|| "link: the key file holds no WireGuard key".to_string())
}

#[derive(Default)]
struct RoleState {
    start_err: String,
    doc_err: String,
    /// listener name → its error (the status names the smallest, D3).
    ln_err: BTreeMap<&'static str, String>,
}

struct RoleInner {
    link: Option<Link>,
    stack: Option<Arc<Stack>>,
    gatherer: Option<Arc<AgentGatherer>>,
    public_key: String,
    port: i64,
    st: Mutex<RoleState>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl RoleInner {
    fn lock(&self) -> MutexGuard<'_, RoleState> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_ln_err(&self, which: &'static str, msg: Option<String>) {
        let mut st = self.lock();
        match msg {
            None => {
                st.ln_err.remove(which);
            }
            Some(m) => {
                st.ln_err.insert(which, m);
            }
        }
    }
}

/// Go `*linkRole`: the running link role (dropping it stops its tasks).
pub struct LinkRole {
    inner: Arc<RoleInner>,
}

impl std::fmt::Debug for LinkRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkRole")
            .field("public_key", &self.inner.public_key)
            .field("port", &self.inner.port)
            .finish_non_exhaustive()
    }
}

/// Go `startLink`: None while the role is off. Must run inside a tokio
/// runtime.
pub fn start(cfg: &Config, metrics: &Arc<Metrics>) -> Option<LinkRole> {
    let lc = LinkConfig::of(cfg)?;
    Some(start_with(&lc, metrics))
}

fn failed(msg: String) -> LinkRole {
    LinkRole {
        inner: Arc::new(RoleInner {
            link: None,
            stack: None,
            gatherer: None,
            public_key: String::new(),
            port: 0,
            st: Mutex::new(RoleState {
                start_err: msg,
                ..RoleState::default()
            }),
            tasks: Mutex::new(Vec::new()),
        }),
    }
}

/// [`start`] with the link settings.
pub fn start_with(cfg: &LinkConfig, metrics: &Arc<Metrics>) -> LinkRole {
    let key = match load_link_key(&cfg.key) {
        Ok(k) => k,
        Err(e) => {
            gocompat::log::printf(&format!("wg: {e}"));
            return failed(e);
        }
    };
    let stack = Stack::new(StackConfig {
        private_key: key,
        listen_port: cfg.port,
        address: std::net::Ipv4Addr::new(10, 214, 0, 1),
        mtu: MTU,
    })
    .and_then(|s| {
        let l = crate::link::Limits::default();
        s.attach_netstack(NetConfig::link(l.max_control_streams, l.max_data_streams))
            .map_err(|e| format!("link: {e}"))?;
        Ok(s)
    });
    let stack = match stack {
        Ok(s) => Arc::new(s),
        Err(e) => {
            gocompat::log::printf(&format!("wg: link: {e}"));
            return failed(e);
        }
    };
    let live: Arc<Mutex<Option<Arc<Doc>>>> = Arc::new(Mutex::new(None));
    let source = {
        let live = live.clone();
        Arc::new(move || live.lock().unwrap_or_else(PoisonError::into_inner).clone())
    };
    let link = Link::new(stack.clone(), source);
    link.count_panics_in(metrics.clone());
    if let Err(e) = metrics.register_link(link.metrics(), link.peer_collector()) {
        gocompat::log::printf(&format!("wg: link: metrics: {e}"));
    }
    let gatherer = Arc::new(AgentGatherer {
        link: Arc::new(link.clone()),
        cert_file: cfg.tls_cert.clone(),
        key_file: cfg.tls_key.clone(),
        ca_file: cfg.ca_file.clone(),
        timeout: AGENT_TIMEOUT,
    });
    let inner = Arc::new(RoleInner {
        link: Some(link.clone()),
        stack: Some(stack.clone()),
        gatherer: Some(gatherer),
        public_key: stack.public_key(),
        port: i64::from(cfg.port),
        st: Mutex::new(RoleState {
            doc_err: "link.json: not read yet".to_string(),
            ..RoleState::default()
        }),
        tasks: Mutex::new(Vec::new()),
    });
    // The watcher stores the live document and queues its reload; one
    // task applies the reloads in order.
    let (tx, mut rx) = mpsc::unbounded_channel::<Option<Arc<Doc>>>();
    let reloader = {
        let link = link.clone();
        tokio::spawn(async move {
            while let Some(d) = rx.recv().await {
                link.reload(d);
            }
        })
    };
    let watcher = {
        let w = linkdoc::Watcher {
            path: cfg.file.clone(),
            every: WATCH_EVERY,
        };
        let role = inner.clone();
        tokio::spawn(async move {
            w.run(|r| {
                let d = match r {
                    Ok(d) => Some(Arc::new(d)),
                    Err(e) => {
                        gocompat::log::printf(&format!("wg: {e}: the link role has no peers"));
                        role.lock().doc_err = e;
                        None
                    }
                };
                if d.is_some() {
                    role.lock().doc_err.clear();
                }
                *live.lock().unwrap_or_else(PoisonError::into_inner) = d.clone();
                let _ = tx.send(d);
            })
            .await;
        })
    };
    let control = tokio::spawn(listen(inner.clone(), "control", cfg.control));
    let data = tokio::spawn(listen(inner.clone(), "data", cfg.data));
    inner
        .tasks
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend([reloader, watcher, control, data]);
    LinkRole { inner }
}

/// Go `linkRole.listen`: listen on `addr`, serve until accepting fails,
/// retry every 2 s; a failed listen is the status' error until a listen
/// works.
async fn listen(role: Arc<RoleInner>, which: &'static str, addr: SocketAddrV4) {
    let Some(link) = role.link.clone() else {
        return;
    };
    loop {
        match TcpListener::bind(addr).await {
            Ok(ln) => {
                role.set_ln_err(which, None);
                let e = match which {
                    "control" => link.serve_control(ln).await,
                    _ => link.serve_data(ln).await,
                };
                gocompat::log::printf(&format!("wg: link {which}: {e}"));
            }
            Err(_) => role.set_ln_err(
                which,
                Some(format!("link: listening on the {which} address failed")),
            ),
        }
        tokio::time::sleep(LISTEN_RETRY).await;
    }
}

impl LinkRole {
    /// Go `linkRole.status`: the start error, else the document's, else
    /// the link's, else a listener's; then the applied peers (none after a
    /// start error).
    pub fn status(&self) -> status::Link {
        let st = self.inner.lock();
        let mut out = status::Link {
            role: Role::default(),
            public_key: self.inner.public_key.clone(),
            port: self.inner.port,
            peers: Vec::new(),
        };
        let fail = |e: &str| Role {
            ok: false,
            error: e.to_string(),
        };
        if !st.start_err.is_empty() {
            out.role = fail(&st.start_err);
            return out;
        }
        let Some(link) = &self.inner.link else {
            return out;
        };
        out.role = if !st.doc_err.is_empty() {
            fail(&st.doc_err)
        } else {
            match link.status() {
                (false, msg) => fail(&msg),
                (true, _) => match st.ln_err.values().next() {
                    Some(m) => fail(m),
                    None => Role {
                        ok: true,
                        error: String::new(),
                    },
                },
            }
        };
        drop(st);
        out.peers = link.peers();
        out
    }

    /// The link (None after a start error).
    pub fn link(&self) -> Option<&Link> {
        self.inner.link.as_ref()
    }

    /// The agent metrics gatherer (main.go's `prometheus.Gatherers{reg,
    /// lr.gatherer}`; None after a start error).
    pub fn gatherer(&self) -> Option<Arc<dyn crate::goport::prom::Gatherer>> {
        self.inner
            .gatherer
            .clone()
            .map(|g| -> Arc<dyn crate::goport::prom::Gatherer> { g })
    }

    /// The role's end (Go: the context's cancel): the tasks stop, every
    /// stream ends, the stack closes.
    pub async fn close(&self) {
        let tasks = std::mem::take(
            &mut *self
                .inner
                .tasks
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }
        if let Some(l) = &self.inner.link {
            l.close_all();
        }
        if let Some(s) = &self.inner.stack {
            s.close().await;
        }
    }
}

impl Drop for LinkRole {
    fn drop(&mut self) {
        for t in self
            .inner
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            t.abort();
        }
        // The spliced streams run in their connections' own tasks: end
        // them too, so none outlives the role (Go: the context's cancel).
        if let Some(l) = &self.inner.link {
            l.close_all();
        }
    }
}
