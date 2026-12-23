#![no_main]
//! `group_gate_fuzz::harness::decide_request` (seeds: `fuzz/seeds/decide/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| group_gate_fuzz::harness::decide_request(data));
