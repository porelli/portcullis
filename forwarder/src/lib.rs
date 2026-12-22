//! forwarder — Portcullis' PROXY v2 forwarder for VPN apps.

#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is only allowed in debug builds");
