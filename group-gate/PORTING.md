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
| `HOSTNAME_RE` / `valid_hostname()` (259–264) | `hosts::valid_hostname` (`regex` `^…$`; the lookahead `(?=.{1,253}\Z)` = 1–253 code points; explicit no-`\n` check, Python uses `fullmatch`) | `tests/hosts.rs` `hosts_vectors` (`hosts.json`, 524 strings); `config::tests::hostnames` |
| `LABEL_RE` (260) | `hosts::valid_label` | `static_map_vectors` (not-a-label entries) |
| `_PORT_RE` / `normalize_host()` (3420–3430) | `hosts::normalize_host` → `String` (Python returns a str for every input; callers still check `valid_hostname`) | `hosts_vectors`, `host_normalisation` |
| `CORE_SUBDOMAINS`, `CORE_DEFAULT_GROUP`, `core_hosts()` (278–288) | `hosts::CORE_SUBDOMAINS`, `CORE_DEFAULT_GROUP`, `core_hosts(domain)` | `hosts_vectors` (9 domains), `core_hosts_from_map`, `domain_required` |
| `GATED_CORE_SUBDOMAINS`, `gated_core_hosts()` (342–350) | `hosts::GATED_CORE_SUBDOMAINS`, `gated_core_hosts(domain)` | same |
| `ANY_SIGNED_IN` (290), `DENY_GROUP` (307) | `hosts::ANY_SIGNED_IN`, `DENY_GROUP` (= `RESERVED_GROUP`) | `constants_and_deny_users` |
| `DENY_USERS` (310), `user.lower() in DENY_USERS` | `Config::deny_users` (Task 2), `hosts::is_deny_user` | `startup_matches_oracle`, `constants_and_deny_users` |
| `PolicyError` (353) | `policy_error::PolicyError::{Python(text), MapUnreadable{path, reason}}` | below |
| `load_static_map()` (357–381) | `hosts::load_static_map(path, env_map, log) -> Result<StaticMap, PolicyError>`; `StaticMap` keeps dict order (first position, last value) and `py_repr()` for the start-up line | `static_map_vectors` (35 map.conf / GATE_MAP variants), `shipped_static_map_repr`, `unreadable_map_is_an_error` |
| `build_group_map()` (384–415) | `hosts::build_group_map(domain, map_file, env_map, policy_doc, log) -> Result<BTreeMap, PolicyError>` (re-reads map.conf per call, like Python) | `group_map_vectors` (38 cases), `core_hosts_from_map`, `domain_required` |
| `os.environ.get("GATE_MAP", "")` (in `load_static_map`) | `Config::gate_map` | `startup_matches_oracle` (`gate_map_set`), `non_utf8_value_refuses_to_start` |
| `METHOD_IDS`, `AMR_TO_METHOD`, `METHOD_TENTHS`, `PASSKEY_KINDS` (318–327) | `rules::Method` (`id`, `from_id`, `from_amr`, `amr`, `strength_tenths`), `METHODS`, `METHOD_IDS`, `PASSKEY_KINDS`; sets of ids → `MethodSet(u8)` (bit n = `METHOD_IDS[n]`) | `tests/rules.rs` `tables_match_python` (`rules.json`), `rules::tests::tables` |
| `STEPUP_METHODS` (330) | `rules::STEPUP_METHODS: &[&str]` (alpha.yaml's order; Python's is a frozenset) | `stepup_methods_match_oauth2_proxy_allowlist` (reads `oauth2-proxy/alpha.yaml` with `serde_norway`; moved from `test_alpha_pc_method_allowlist`) |
| `RULE_MAX_DEPTH` / `_ITEMS` / `_LEAVES` (332–334) | `rules::RULE_MAX_*` | `tables_match_python` |
| `_rule_leaves`, `validate_rule(node, methods)` (418–461) | `rules::validate_rule(&Value, MethodSet) -> Result<Rule, String>` (Python's message, the same check first; `{x!r}` via `pyfmt::py_repr_value`) | `rules_vectors` (2196 rules × all-on + one other `on` set), `rule_shapes_fail_closed`, `messages_embed_python_repr`, `hostile_depth` |
| `CODE_ONLY` (465) | `rules::CODE_ONLY` | `rules_vectors` (460 code-only refusals) |
| `rule_satisfied` (467) | `rules::rule_satisfied(&Rule, MethodSet)` | `rules_vectors` (20 evals per valid rule), `signin_vectors_json` |
| `_RANK`, `_minimal`, `_alternative_masks`, `alternatives` (475–508) | `rules::alternatives(&Rule) -> Vec<MethodSet>` (same masks, same order) | `rules_vectors` (exact order), `alternatives_order_and_stepup`, `signin_vectors_json` |
| `CERT_METHODS`, `CERT_AMR` (511–512) | `rules::CERT_METHODS`, `Method::amr` | `amr_vectors` |
| `session_methods(amr, enabled, bound)` (515) | `rules::session_methods(&[String], MethodSet, MethodSet)`; `rules::amr_strings(&Value)` = `amr if isinstance(amr, list) else []` with non-strings dropped | `amr_vectors` (16 amr values incl. non-lists × 6 enabled × 4 bound), `signin_vectors_json` |
| `held_cert_methods(amr)` (529) | `rules::held_cert_methods(&[String]) -> MethodSet` | `amr_vectors` |
| `choose_stepup(node, have, set_up, held)` (535) | `rules::choose_stepup(&Rule, MethodSet, Option<MethodSet>, MethodSet) -> Option<String>` | `rules_vectors`, `alternatives_order_and_stepup` |
| `repr()` of a `json.loads` value | `pyfmt::py_repr_value(&Value)` (iterative) | `messages_embed_python_repr`, `rules_vectors`, `hostile_depth` |

### hosts / map.conf notes (Task 3)

- Regexes: every class in `HOSTNAME_RE`, `LABEL_RE`, `_PORT_RE` is an ASCII range and no flag is set, so Python's
  Unicode-aware `re` and Rust's `regex` accept the same strings (`hosts.json` has non-ASCII digits `٤٤٣` / `４４３` /
  `²`, Kelvin sign, `İ`, `ß`, fullwidth letters, Unicode spaces). Case-folding happens before matching via
  `py_lower` (the Kelvin sign lowers to ASCII `k` and then matches, as in Python).
- map.conf is read like Python 3.15's text-mode `open()` (UTF-8 mode is the default since 3.15): strict UTF-8, no BOM
  stripping, universal newlines (`\r\n`, lone `\r`); `\x85` / `\u2028` / `\x0b` do not end a line.
- Difference (deny-side, accepted class like R8): a map.conf that is a file but unreadable / not UTF-8 makes Python
  raise an uncaught `OSError` / `UnicodeDecodeError` (request: connection closed, no answer; start-up: traceback,
  exit 1). Rust returns `PolicyError::MapUnreadable` — the request denies through the policy-error path, start-up
  refuses. Its text `cannot read map file '<path>': <reason>` is Rust-only. Never more permissive: Python never
  answers such a request either.
- Difference (start-up, stricter): a non-UTF-8 `GATE_MAP`. Python starts; a surrogate-bearing key is skipped (logged)
  and a surrogate-bearing group never matches (deny). Rust refuses to start (`ERROR: GATE_MAP: value is not valid
  UTF-8`, after every Python check) — stricter, availability only.
- `serde_json` is now a normal dependency with `preserve_order`: policy-file objects iterate in document order with a
  duplicate key keeping its first position and last value, as Python's `dict` from `json.loads` — the order of
  `build_group_map`'s log lines (vector `shipped_duplicate_keys`).
- `preserve_order` is crate-wide: any serde_json output of a `Map` follows insertion order (like Python's
  `json.dumps` without `sort_keys`). Later tasks that emit JSON must sort explicitly where Python sorts.
- Log lines go to the `log` sink in Python's order (map.conf's lines after the whole input was read, then the
  policy file's); the server task wires the sink to stdout.

### rules notes (Task 4)

- Seam: `validate_rule` takes the switched-on methods as a `MethodSet` (Python: a set of strings; only a method id's
  membership is ever asked, after `it in METHOD_IDS`). `session_methods` / `held_cert_methods` take the amr claim's
  strings (`amr_strings` does Python's non-list / non-string handling); `bound` (Task 9's `cert_method()`) and
  `set_up` (Task 5's `people` entry) are plain `MethodSet`s.
- `Rule` comes from `validate_rule` only in the gate. The evaluators still bound their own recursion and fail closed
  on hand-built rules Python never sees: a group deeper than `RULE_MAX_DEPTH` or an empty group is never met and has
  no alternative (Python: `all([])` is True). `validate_group` recurses only into dicts, at most 5 frames (a dict at
  level 5 is refused before its items are read); `py_repr_value` is iterative (a 100 000-deep list item is fine).
  serde_json's parser refuses input nested past 128 levels (test `hostile_depth`; Python's `json.loads` raises
  `RecursionError` only at ~1000 — Task 5's loader concern: Python's `_read_policy_doc` doesn't catch it).
- Numbers in `{x!r}` messages follow serde_json's reading (no `arbitrary_precision`): a JSON integer outside the
  i64 / u64 range and the literal `-0` become f64 in Rust, so `"op": 1e30`-style messages print `1e+30` where Python
  prints the integer's digits (`-0` → `-0.0` vs `0`). Message-only, both refuse; not in the vectors. NaN / Infinity
  and lone surrogates (accepted by `json.loads`) are refused by serde_json at parse time (Task 5).
- Vectors: `oracle.py rules` (`tests/gate_diff/oracle_rules.py`, seed 4004): every literal rule in
  `SigninV6Test` / `SigninPart2Test` (found with `ast`) + the computed ones + `tests/signin_vectors.json`'s `rule` /
  `compiled` + 2000 generated trees (depth ≤ 5, items ≤ 9; 1054 valid, 1142 refused across all messages).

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
(`metrics`, `py_repr`, `startup`, `pynum`, `ipv4`, `pyunicode`, `hosts`, `rules`, `pyprintable`,
`pyunicode_tables`; none = all); `oracle.py --check` compares every one byte for byte.
