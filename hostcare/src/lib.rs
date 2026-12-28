//! hostcare — keeps a Portcullis server's host patched (contract §21): a
//! one-shot binary a systemd timer runs as root. Never a daemon, never the
//! network.

#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is only allowed in debug builds");

pub mod decide;
pub mod docs;
pub mod window;
