#![no_main]
//! `group_gate_fuzz::harness::http_response` (seeds: `fuzz/seeds/http_response/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| group_gate_fuzz::harness::http_response(data));
