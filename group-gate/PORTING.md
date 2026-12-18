# group-gate Python to Rust Port

This document tracks the porting progress from the Python implementation to Rust.

| Python | Rust | Tests |
|--------|------|-------|
| `Metrics` class (lines 2236-2299) | `src/metrics.rs` | `metrics::tests` (10 tests), oracle-based `metrics_text_matches_python` |
| `py_float_repr` | `src/pyfmt.rs` `py_float_repr` | oracle-based (25+ cases, 500+ property tests) |
| Python `str.isprintable()` | `src/pyprintable.rs` | Generated from Python 3.15.3 (742 ranges) |
| Python `repr(str)` | `src/pyfmt.rs` `py_repr_str`, `py_repr_list`, `py_repr_opt` | oracle-based `test_py_repr_str_from_oracle` (3000+ cases), `test_py_repr_list_from_oracle` |
| Environment reads (lines 226-310) | `src/config.rs` `Config::from_env` | `config::tests` (3 tests), oracle-based `startup_matches_oracle` (22 cases) |
| `startup_problem()` (lines 4802-4816) | `src/config.rs` `startup_problem` | Same oracle coverage, R9 enforcement (https:// CRL URLs) |
| `valid_hostname()` (lines 263-264) | `src/config.rs` `valid_hostname`, `valid_label` | Unit tests + oracle coverage |
| `vpn_mode_from_env()` (lines 2139-2151) | `src/config.rs` (in `from_env`) | Oracle coverage (all VPN mode cases) |
| `_reserved_nets()` (lines 1746-1753) | `src/config.rs` `is_valid_ipv4_network` | Unit tests + oracle coverage (GATE_CORE_SUBNETS validation) |

## Notes

- Lone surrogates (U+D800–U+DFFF) cannot occur in a Rust `str`, so `py_repr_str` does not handle them. Python's repr would escape them as `\udXXX`.
