# group-gate Python to Rust Port

This document tracks the porting progress from the Python implementation to Rust.

| Python | Rust | Tests |
|--------|------|-------|
| `Metrics` class (lines 2236-2299) | `src/metrics.rs` | `metrics::tests` (10 tests), oracle-based `metrics_text_matches_python` |
| `py_float_repr` | `src/pyfmt.rs` `py_float_repr` | oracle-based (25+ cases, 500+ property tests) |
| `str.isprintable()` | `src/pyprintable.rs` (generated: `oracle.py pyprintable`) | `oracle.py --check` byte for byte; `pyprintable::tests` |
| `repr(str)` / `repr(list)` | `src/pyfmt.rs` `py_repr_str`, `py_repr_list`, `py_repr_opt` | `test_py_repr_str_from_oracle` (3000+ cases), `test_py_repr_list_from_oracle` (hostile items) |
| `str.isspace()` / `str.strip()` / `str.split()` | `src/pyunicode.rs` `py_isspace`, `py_strip`, `py_split` (table generated: `oracle.py pyunicode_tables`) | `pyunicode::tests::strip_split_lower_match_python` (`pyunicode.json`) |
| `str.lower()` (incl. final sigma) | `src/pyunicode.rs` `py_lower` | same test; Rust's `to_lowercase` (Unicode 18) differs from Python 3.15.3 (Unicode 17) on 20 code points |
| `int(str)` / `float(str)` | `src/pynum.rs` `py_int`, `py_float` | `pynum::tests::int_and_float_match_python` (`pynum.json`, 3000+ cases) |
| `ipaddress.IPv4Network(text, strict=False)` | `src/pyipaddress.rs` `IPv4Network::parse_non_strict` | `pyipaddress::tests::matches_python_ipaddress` (`ipv4.json`, 3000+ cases) |
| Module-level env reads (lines 226-310) | `src/config.rs` `Config::from_env` | `tests/config.rs` `startup_matches_oracle` (`startup.json`, every Config field) |
| `_reserved_nets()` (1746) → `VPN_RESERVED` | `Config::vpn_reserved` | same |
| `vpn_mode_from_env()` (2139) | `Config::vpn_mode`, `vpn_public_enrol` | same |
| `startup_problem()` (4802) | `config::startup_problem` → `ConfigError::Startup` | same |
| `valid_hostname()` / `LABEL_RE` | `config::valid_hostname`, `valid_label` | `config::tests::hostnames` + domain vectors |

## Error type

`Config::from_env(get: &dyn Fn(&str) -> Option<OsString>) -> Result<Config, ConfigError>`,
`ConfigError::{Import(ImportError), Startup(StartupProblem)}`:

- `ImportError(text)`: printed as is. Python's import-time `SystemExit` texts
  (`group-gate: GATE_CORE_SUBNETS entry '…' is not an IPv4 network — refusing to start`,
  `group-gate: GATE_VPN_MODE must be apps, admin or server`,
  `group-gate: GATE_VPN_PUBLIC_ENROL must be true or false`) and the Rust-only refusals below.
- `StartupProblem(text)`: `startup_problem()`'s exact text; printed
  `group-gate: <text> — refusing to start` (`ConfigError`'s `Display`).

Order = Python's: `GATE_PORT`, `GATE_OPENED_GID`, `GATE_CRL_REFRESH_SECONDS`,
`_reserved_nets`, `vpn_mode_from_env`, `startup_problem()`. Rust-only refusals run
after all of them, so whenever Python refuses, Rust refuses with Python's text
(combined-failure vectors in `startup.json`).

## Start-up differences (Rust refuses, the outcome is never more permissive)

1. **R9: CRL URLs other than `http://`** (`GATE_CRL_URLS` or `GATE_DELTA_CRL_URLS`):
   Python accepts any scheme; Rust refuses `ERROR: GATE_CRL_URLS: only http:// URLs are supported`
   (the same text for the delta list). Case-sensitive: `HTTP://` is refused too (fails closed).
   In `startup.json` (`crl_urls_https`, `crl_urls_upper_http`, `delta_crl_urls_https`, `crl_urls_ftp`).
2. **I3: a value that isn't UTF-8** in any variable config reads: Python decodes it with
   surrogateescape (lone surrogates U+DC80–U+DCFF in the `str`, which `repr()` shows as
   `\udcff`); Rust refuses `ERROR: <NAME>: value is not valid UTF-8` when it reads the
   variable (read order). Test `non_utf8_value_refuses_to_start` (JSON can't carry it, so no vector).
3. **I5: malformed numbers** (`GATE_PORT`, `GATE_OPENED_GID`, `GATE_CRL_REFRESH_SECONDS`):
   Python dies at import with a `ValueError` traceback; Rust refuses
   `ERROR: <NAME>: <repr of the value> is not a valid number`. Same outcome (no start),
   different text (tracebacks aren't comparable). Accepted text is exactly `int()` /
   `float()`'s (whitespace kinds, underscores, signs, non-ASCII digits, inf/nan words,
   the 4300-digit limit) — `pynum.json`.
4. **I5: pathological values Python accepts — PROVISIONAL, awaiting the controller's ruling**:
   - `GATE_PORT` outside 1–65535 → `ERROR: GATE_PORT: '<v>' must be a port number from 1 to 65535`.
     Python: 0 binds a random port; others raise `OverflowError: bind(): port must be 0-65535.`
     after the start-up lines are printed (the gate dies).
   - `GATE_OPENED_GID` outside 0–4294967294 → `ERROR: GATE_OPENED_GID: '<v>' must be a group id from 0 to 4294967294`.
     Python: -1 / 4294967295 = chown's "leave the group" (opened files keep the gate's
     group, so the Hub can't read them); < -1 or > 2^32-1 raise `OverflowError` in
     `os.chown` on every write (each counted as an opened-log failure, requests unaffected).
   - `GATE_CRL_REFRESH_SECONDS` NaN, ±inf, or ≤ 0 (incl. `-0`, `1e-400`) →
     `ERROR: GATE_CRL_REFRESH_SECONDS: '<v>' must be a positive finite number of seconds`.
     Python: `CrlCache` uses `max(v, 1.0)`: ≤ 0 → 1 s refreshes; NaN stays NaN →
     `time.sleep` ValueError kills the refresh thread after the first pass (lists go stale,
     certificates stop counting after the 1 h grace); inf likewise (OverflowError).
     Not refused (Python-equal, later tasks' concern): 0 < v < 1 (clamped to 1 s by CrlCache)
     and finite v > ~9.22e9 (sleep's OverflowError, the same as inf).

## Notes for later tasks

- `Config::crl_refresh_seconds` is Python's raw value; the CRL task must clamp with `max(v, 1.0)`.
- `Config::log_port` / `opened_prune_days` keep the stripped text (log lines print it, e.g. `08091`);
  `log_port_number()` / `opened_prune_days_number()` give `int()`.
- Env reads outside lines 226–345 (`GATE_MAP`, `GATE_PORTAL_FILE`, `GATE_ATTRIBUTES_FILE`,
  `GATE_VPN_FILE`, `GATE_IMPERSONATION_FILE`) belong to their tasks.
- Lone surrogates can appear in Python strings (surrogateescape) but never in a Rust `str`;
  config refuses non-UTF-8 values, so `py_repr_str` never needs them.

## Oracle outputs

`/tmp/gg-venv/bin/python tests/gate_diff/oracle.py [name …]` regenerates
(`metrics`, `py_repr`, `startup`, `pynum`, `ipv4`, `pyunicode`, `pyprintable`,
`pyunicode_tables`; none = all); `oracle.py --check` compares every one byte for byte.
