# group-gate Python to Rust Port

This document tracks the porting progress from the Python implementation to Rust.

| Python | Rust | Tests |
|--------|------|-------|
| `Metrics` class (lines 2236-2299) | `src/metrics.rs` | `metrics::tests` (10 tests), oracle-based `metrics_text_matches_python` |
