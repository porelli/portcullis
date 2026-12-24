#![no_main]
//! `group_gate_fuzz::harness::client_cert` (seeds: `fuzz/seeds/client_cert/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| group_gate_fuzz::harness::client_cert(data));
