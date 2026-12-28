//! hostcare — keeps a Portcullis server's host patched (contract §21): a
//! one-shot binary a systemd timer runs as root. Never a daemon, never the
//! network.

#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is only allowed in debug builds");

pub mod adapter;
pub mod apt;
pub mod checks;
pub mod cli;
pub mod decide;
pub mod distro;
pub mod dnf;
pub mod docs;
pub mod eol;
pub mod exec;
#[cfg(any(test, feature = "test-hooks"))]
pub mod fakesys;
pub mod kernel;
pub mod lock;
pub mod metrics;
pub mod mounts;
pub mod operator;
pub mod prior;
pub mod run;
pub mod runner;
pub mod safefs;
pub mod state;
pub mod sys;
pub mod window;
