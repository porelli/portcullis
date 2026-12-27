#![no_main]
//! `wg_fuzz::harness::edge_inbound` (seeds: `fuzz/seeds/edge_inbound/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| wg_fuzz::harness::edge_inbound(data));
