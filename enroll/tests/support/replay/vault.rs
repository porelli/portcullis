//! The replay fake Vault: answers each request with the next recorded
//! answer of the export (`vault_raw`: the bytes the harness's Vault front
//! sent, opaque values as placeholders), on 127.0.0.1:VAULT_PORT. The
//! placeholders become stand-ins of the recorded length; diff_fixed.rs
//! checks every request against the recorded transcript.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use super::http::{Handler, HttpFake, Out};

/// One recorded answer to give.
#[derive(Debug, Clone)]
pub struct Planned {
    pub raw: Vec<u8>,
    pub close: bool,
    pub delay: f64,
    pub fault: Option<String>,
}

pub struct ReplayVault {
    pub http: HttpFake,
    plan: Arc<Mutex<VecDeque<Planned>>>,
}

/// The stand-in for an opaque placeholder: lowercase hex of
/// sha256("enroll replay stand-in" ph), repeated to `len` characters.
pub fn stand_in(ph: &str, len: usize) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest([b"enroll replay stand-in ".as_slice(), ph.as_bytes()].concat());
    let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
    hex.chars().cycle().take(len).collect()
}

/// `text` with every `${KIND<n>}` of `opaque` replaced by its stand-in.
pub fn fill(text: &str, opaque: &BTreeMap<String, String>) -> String {
    let mut out = text.to_string();
    for (ph, v) in opaque {
        out = out.replace(ph.as_str(), v);
    }
    out
}

impl ReplayVault {
    pub fn start(port: u16) -> ReplayVault {
        let plan: Arc<Mutex<VecDeque<Planned>>> = Arc::new(Mutex::new(VecDeque::new()));
        let p = plan.clone();
        let h: Handler = Arc::new(move |_req| match p.lock().unwrap().pop_front() {
            Some(a) => Out {
                hang: a.fault.as_deref() == Some("hang"),
                raw: a.raw,
                close: a.close,
                delay: a.delay,
                fault: a.fault,
            },
            // More requests than recorded: answer nothing, close, and the
            // transcript comparison names it.
            None => Out {
                raw: Vec::new(),
                close: true,
                delay: 0.0,
                fault: Some("replay: no recorded answer left".into()),
                hang: false,
            },
        });
        ReplayVault {
            http: HttpFake::start(port, h),
            plan,
        }
    }

    /// Queues a step's recorded answers (in order).
    pub fn push(&self, answers: Vec<Planned>) {
        self.plan.lock().unwrap().extend(answers);
    }

    /// Recorded answers not asked for (must be none after a step).
    pub fn left(&self) -> usize {
        self.plan.lock().unwrap().len()
    }
}
