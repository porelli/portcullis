#![no_main]
//! `wg_fuzz::harness::agent_body` (seeds: `fuzz/seeds/agent_body/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| wg_fuzz::harness::agent_body(data));
