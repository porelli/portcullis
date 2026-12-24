#![no_main]
//! `wg_fuzz::harness::tunnel_inbound` (seeds: `fuzz/seeds/tunnel_inbound/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| wg_fuzz::harness::tunnel_inbound(data));
