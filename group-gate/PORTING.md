# group-gate Python to Rust Port

This document tracks the porting progress from the Python implementation to Rust.

**The Python gate is gone (plan Task 20).** The follow-up PR deleted the Python gate kept as the oracle
(`tests/gate_diff/python/`), its unit tests (`tests/test_group_gate.py`) and everything that only ran or checked
it: `tests/gate_diff/oracle.py` + `oracle_*.py`, `pyjson_depth.py`, `record_requests.py`, `record_policy_docs.py`,
`check_porting_tests.py`, and the differential harness (`run.py`, `fixtures.py`, `generators.py`, `scenarios.py`,
`test_harness.py`, `accepted/`), with CI's `gate-diff` job and the Python gate's venv / Dependabot entries.
Every mention of them below is history. What they proved stays pinned in Rust:
- the vectors in `tests/vectors/` (and the generated tables `src/pyprintable.rs`, `src/pyunicode_tables.rs`) are
  fixed expectations now: nothing regenerates them, a change to one is a reviewed behaviour change;
- `tests/replay.rs` still replays every request the Python suite sent (`tests/vectors/requests.json`);
- `tests/diff_fixed.rs` replays the last green differential harness run (`tests/vectors/diff_fixed.json`, exported
  by `run.py --export` in CI's `gate-diff` job against the frozen 3.15.2 oracle just before the deletion): every
  request the harness sent to the Rust gate, in order, with its clock and the fixture files as they were, through
  the real server (`server::start_state` + `serve_with`), and everything the harness checked on the Rust side must
  come back exactly:
  - every answer, the exchanges' and the /metrics snapshots' and health checks' between them (status, reason,
    headers in order but `Date`, body; /metrics with the CRL fetch failures by name and `crl_last_success` by
    presence — both follow the gate's own refresh clock — every other series, the per-request counters included,
    by value). That covers the equal answers and the deny-side differences the reviewed classes accepted (`rule`
    in the file);
  - the opened-log lines each exchange wrote (time aside), none on a deny;
  - the gate's log per start: start-up and request lines in order, the CRL refresh's lines in order (a refresh is
    replayed wherever the recorded log shows one that printed), the opened-log writer's as a multiset;
  - the secret scan (run.py's): no marker or certificate slice in a log line, an opened-log line or a /metrics
    answer, none in an answer but the request's own echoed token headers and page;
  - the counts: exactly the recorded answers (`counts.sent`) and gate starts (`counts.pairs`), and the export
    itself pinned as literals: CI run 50896926517 (its seed), 6360 answers, 13141 requests (6744 /metrics
    snapshots), 37 gate starts, 5483 log lines, 417 opened-log lines.
  What it does not keep is the comparison itself (the Python side is gone): the answers and lines are the Rust
  gate's recorded ones, which the harness had proved equal to Python's or accepted.
- `tests/diff_fixed_answers.rs` replays the first export too (`tests/vectors/diff_fixed_answers_50886212472.json`,
  CI run 50886212472: 7153 answers in 14761 requests, 37 gate starts), answers only (it records no log, opened log
  or secret scan): it is `tests/diff_fixed.rs` as it was at commit 3b1ebc2, unchanged but for its header, file name,
  exact counts, its lint allow list (`clippy::as_conversions`, added with the hardening lints: `SECURITY.md`) and,
  since the plan-10a restyle, the HTML comparison (`view_diff`: a recorded HTML answer by its `tests/common/html_view.rs`
  projection, every other answer byte for byte). Its requests were proven against the 3.15.2 oracle and can't be proven again, so it is kept
  beside the newer export, never replaced.
- Python's `ARCH_SVG` / `GATE_SVG` and test `test_arch_and_gate_are_the_theme_copies`: dropped in plan-10 restyle (the pages draw the art from the shared sheet).
- The pages are restyled (plan 10a): one `pages::PAGE_CSS` (the Hub's shared sheets in `assets/`, pinned by `scripts/shared-css.sha256`) replaces `PORTAL_CSS` / `SIGNIN_CSS` / `SIGNED_OUT_CSS` below, every CSP hashes it, and the replays compare HTML answers by projection (`tests/common/html_view.rs`: what a page shows, the CSP by its recorded bytes with the style hash swapped).
- The vendored parser's cryptography release has its own pin, `vendor/cryptography-x509.pin` (version + sdist
  sha256), read only by `tests/lockstep.rs`: the e2e venvs' cryptography (`tests/e2e/requirements-signin.txt`)
  moves with Dependabot on its own and can't fail group-gate.
- Known reduction (accepted): `test_signin_unavailable_page`'s last check compared `SIGNIN_UNAVAILABLE_TEXT` with
  the Keycloak extension's `portcullisDirectoryUnavailable` (`../portcullis-keycloak/…/messages_en.properties`)
  only when that sibling checkout existed — on a developer's machine, never in CI. Nothing compares the two now;
  this side's page (and so its text) is pinned byte for byte by `tests/pages.rs` (`pages.json`
  `signin_unavailable`), and a change to the extension's message must be copied here by hand.

**Hardening (the stage after the port).** Supply chain (cargo-deny, the repo's `deny.toml`), the security lints
(`[lints]` = `.github/ci/rust-lints.toml`: no panics, unchecked indexing / str slicing, overflow or `as` casts,
`unsafe_code` forbidden), cargo-fuzz targets for every attacker-facing parser (`fuzz/`, CI job `gate-fuzz`, seeds and
crash regressions replayed by `tests/fuzz_regressions.rs`) and the container checks are in `SECURITY.md`. The lint
fixes changed no behaviour: every vector, `tests/diff_fixed.rs` and `tests/diff_fixed_answers.rs` pass unchanged.

| Python | Rust | Tests |
|--------|------|-------|
| `Metrics` class (lines 2258-2321) | `src/metrics.rs` | `metrics::tests` (10 tests), oracle-based `metrics_text_matches_python` |
| `py_float_repr` | `src/pyfmt.rs` `py_float_repr` | oracle-based (25+ cases, 500+ property tests) |
| `str.isprintable()` | `src/pyprintable.rs` (generated by the deleted `oracle.py pyprintable`; fixed data now) | `pyprintable::tests` (`oracle.py --check` held it byte for byte until plan Task 20) |
| `repr(str)` / `repr(list)` | `src/pyfmt.rs` `py_repr_str`, `py_repr_list`, `py_repr_opt` | `test_py_repr_str_from_oracle` (3000+ cases), `test_py_repr_list_from_oracle` (hostile items) |
| `str.isspace()` / `str.strip()` / `str.split()` | `src/pyunicode.rs` `py_isspace`, `py_strip`, `py_split` (table generated: `oracle.py pyunicode_tables`) | `pyunicode::tests::strip_split_lower_match_python` (`pyunicode.json`) |
| `str.lower()` (incl. final sigma) | `src/pyunicode.rs` `py_lower` | same test; Rust's `to_lowercase` (Unicode 18) differs from Python 3.15.2 (Unicode 17) on 20 code points |
| `int(str)` / `float(str)` | `src/pynum.rs` `py_int`, `py_float` | `pynum::tests::int_and_float_match_python` (`pynum.json`, 3000+ cases) |
| `ipaddress.IPv4Network(text, strict=False)` | `src/pyipaddress.rs` `IPv4Network::parse_non_strict` | `pyipaddress::tests::matches_python_ipaddress` (`ipv4.json`, 3000+ cases) |
| Module-level env reads (lines 226-310) | `src/config.rs` `Config::from_env` | `tests/config.rs` `startup_matches_oracle` (`startup.json`, every Config field) |
| `_reserved_nets()` (1768) → `VPN_RESERVED` | `Config::vpn_reserved` | same |
| `vpn_mode_from_env()` (2161) | `Config::vpn_mode`, `vpn_public_enrol` | same |
| `startup_problem()` (4824) | `config::startup_problem` → `ConfigError::Startup` | same |
| `HOSTNAME_RE` / `valid_hostname()` (259–264) | `hosts::valid_hostname` (`regex` `^…$`; the lookahead `(?=.{1,253}\Z)` = 1–253 code points; explicit no-`\n` check, Python uses `fullmatch`) | `tests/hosts.rs` `hosts_vectors` (`hosts.json`, 524 strings); `config::tests::hostnames` |
| `LABEL_RE` (260) | `hosts::valid_label` | `static_map_vectors` (not-a-label entries) |
| `_PORT_RE` / `normalize_host()` (3442–3452) | `hosts::normalize_host` → `String` (Python returns a str for every input; callers still check `valid_hostname`) | `hosts_vectors`, `host_normalisation` |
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
| `repr()` of a `json.loads` value | `pyfmt::py_repr_value(&PyValue)` (iterative); `PyValue::Int` prints its repr, `Float` `py_float_repr` | `messages_embed_python_repr`, `rules_vectors`, `hostile_depth`, `version_messages_keep_python_numbers` |
| `POLICY_VERSION`, `PUBLIC_GUARD_VERSION`, `HOST_MAPS`, `POLICY_REQUIRED_KEYS`, `POLICY_OPTIONAL_KEYS` (296–304) | `policy::` same names | `policy_vectors` |
| `TEMPLATE_ID_RE` (335) | `policy::TEMPLATE_ID_RE` (anchored) | `policy_vectors` (mutated template ids) |
| `validate_policy_doc(doc)` (567–653) | `policy::validate_policy_doc(&Value, domain) -> Result<Policy, String>` (the only constructor of `Policy`; same checks, same order, same text) | `policy_vectors` (3294 files: 235 accepted, 3059 refused), `policy_comes_only_from_validation`, `version_messages_keep_python_numbers` |
| `VPN_POLICY_KEYS`, `VPN_DEVICES_FILE`, `VPN_VIA_MAX`, `VPN_PROVIDER_ID_RE` (1787–1791), `validate_vpn_section(v)` (1799) | `policy::` constants, private `validate_vpn_section` | `policy_vectors` (92 `'vpn': …` refusals) |
| `_POLICY_CACHE`, `_read_policy_doc()` (563, 656) | `policy::PolicyLoader` (private `read`, cache keyed on inode / mtime s+ns / size, behind a `Mutex`) | `truncated_policy_denies_then_recovers`, `directory_and_unreadable_files` |
| `load_policy_file()` (988) | `PolicyLoader::load() -> PolicyState` (`Ready(Arc<Policy>)` / `Unavailable(PolicyError)`), free fn `policy::load_policy_file(&PolicyLoader)` | `policy_vectors` (every case through a real file), `truncated_policy_denies_then_recovers` |
| `json.load(open(path))` (text mode, `_json` C scanner) | `pyjson::py_json_load_bytes` / `py_json_loads` (iterative scanner = CPython's acceptance + `JSONDecodeError` / `ValueError` text; it builds `pyjson::PyValue` itself, no serde_json parse), `py_decode_utf8` (`UnicodeDecodeError` text), `py_translate_newlines` | `policy_vectors` (2640 JSON texts: truncations, edits, 2000 short fuzz texts, BOM, bad UTF-8, CRLF, the 4300-digit limit, serde_json's magic number key), `serde_magic_key_is_a_dict`, `no_serde_json_parse_in_src`, `pyjson::tests` |
| `str(OSError)` | private `policy::py_os_error` (`[Errno N] strerror: 'path'`) | `directory_and_unreadable_files` |
| `extra_domains(doc)` (1007) | `Policy::extra_domains()` | `policy_vectors` |
| `host_kind(host, extra)` (1012) | `policy::host_kind(domain, host, &[String]) -> Option<HostKind>`, `Policy::host_kind(host)` | `policy_vectors` (22 hosts per accepted file) |
| `_RFC3339_RE`, `_parse_rfc3339(value)` (1034–1046) | `pydatetime::parse_rfc3339(&str) -> Result<f64, String>` (hand-written matcher with Python's `\d` = `str.isdecimal`, then `fromisoformat`'s checks in CPython 3.15's order and text, `.timestamp()` correctly rounded) | `rfc3339_vectors` (460), `pydatetime::tests` |
| `_EXPIRING_CACHE`, `expiring_entries(doc)` (1035, 1049) | `Policy::expiring_entries() -> Result<&[ExpiringEntry], PolicyError>` (computed once per validated document; an error stays per request, like Python) | `policy_vectors` (54 accepted files with a bad `expiring`) |
| `expired_groups(doc, username, now)` (1077) | `Policy::expired_groups(username, now: f64) -> Result<BTreeSet<String>, PolicyError>` | `policy_vectors` (25 queries per file) |
| `rule_for_host(doc, host)` (3470) | `Policy::rule_for_host(host) -> Option<&Rule>` | `policy_vectors` |
| `PORTAL_FILE` default (684) | `policy::portal_file(env, policy_file)` (`posixpath.dirname` + `join`) | `portal_vectors` |
| `load_portal_apps()` (687) | `policy::load_portal_apps(path) -> (Option<Vec<Map>>, Vec<String>)` | `portal_vectors` (30 documents) |
| `_deny_policy()`'s counter and log text (3969) | `policy::deny_policy(&Metrics, user, host, reason) -> String` (the `log` `_deny` prints after `group-gate: `; the HTTP part is the server task's) | `truncated_policy_denies_then_recovers` |
| `urllib.parse.unquote(s, errors=…)` (CPython 3.15.2) | `paths::py_unquote(&str, DecodeErrors::{Strict, Replace})` (no `%` → unchanged; ASCII runs unquoted to bytes and decoded on their own, non-ASCII passes through; invalid `%` escapes literal; `Replace` = `String::from_utf8_lossy`) | `paths_vectors` (`utf8` group: 1662 paths, 622 with U+FFFD), `unquote_details` |
| `_normalize_prefix` (1251) | `paths::normalize_prefix` | `path_rules_vectors`, `unquote_details` |
| `path_rules_for(doc, host)` (1256) | `paths::path_rules_for(&Policy, host, log) -> Result<Vec<(String, String)>, PolicyError>` (same checks, order and text; the core-host line to `log`) | `path_rules_vectors` (392 documents, 388 valid, 3104 host queries: 209 errors, 378 log lines), `malformed_rules_and_core_hosts` |
| `PathError` (1290) | `paths::PathError` (9 variants, `Display` = Python's `str(e)`) | `paths_vectors` (every message) |
| `_PCT_RE`, `_ENCODED_SEPARATOR_RE`, the absolute-form regex, `re.sub(r";[^/]*", …)` | private `has_pct_escape`, `has_encoded_separator`, `absolute_form_path` (`.` excludes only `\n`), `strip_params` | `paths_vectors` |
| `_resolve_dot_segments` (1297) | `paths::resolve_dot_segments` | `paths_vectors`, `unquote_details` |
| `normalize_path_candidates(raw_uri)` (1316) | `paths::normalize_path_candidates(&str) -> Result<Vec<String>, PathError>` (missing header = `""`) | `paths_vectors` (10002 paths), `normalisation`, `group_required_and_bypass_attempts`, `hash_denied_on_path_rules`, `pr164_refusals_and_cut_candidates` |
| `SIGNIN_EXACT`, `SIGNIN_IMPERSONATION_EXACT`, `SIGNIN_PREFIXES` (1393–1399), `signin_path(host, raw_path, impersonated)` (1402) | `paths::` same constants, `signin_path(domain, host, raw_path, impersonated)` (`DOMAIN_OK` = `valid_hostname(domain)`) | `paths_vectors` (both `impersonated` values per path; 1000 generated Sign-in paths; the contract §4 new-UI flips, "New-UI Sign-in paths" below), `signin_needs_the_people_host_and_a_domain`, `new_ui_*` |
| `_prefix_matches`, `required_path_groups(rules, candidates)` (1427–1447) | private `prefix_matches`, `paths::required_path_groups(&[(String, String)], &[String])` (`str.lower()` = `py_lower`; longest = code-point length, first on a tie) | `paths_vectors` (3 rule sets per normalised path), `prefix_segment_boundary_and_longest_wins` |
| `PUBLIC_MATCHES`, `PUBLIC_KEYS`, `ALWAYS_CREDENTIAL_HEADERS`, `_PUBLIC_TOKEN` (1460–1464) | `public_guard::` same names (`PublicMatch` enum for a path's `match`) | `public_config_vectors` |
| `_TOKEN_CHARS_RE`, `_PUBLIC_PATH_RE`, `_NAME_RE`, `_HEADER_NAME_RE`, `_EXT_RE`, `_LOG_SEG_RE` (1465–1469, 1691) | private character checks `token_chars`, `public_path_re`, `name_re`, `header_name_re`, `ext_re`, `log_seg` | `public_config_vectors`, `public_guard_request_vectors` |
| `PublicConfig` (1472) | `public_guard::PublicConfig` (`paths: Vec<(String, PublicMatch)>`, `token_re: Option<PyPattern>`, `exts`, `headers` / `cookies` / `query: BTreeSet<String>`) | `public_config_vectors` |
| `_str_list`, `public_config_for(doc, host)` (1482–1547) | private `str_list`; `public_config_for(&Policy, host)`, `public_config_for_doc(&PyValue, domain, host) -> Result<Option<PublicConfig>, PolicyError>` (same checks, order, text) | `public_config_vectors` (87 documents × 9 hosts: 157 errors) |
| `re.compile(token_pattern)`, `.fullmatch` | `pyre::compile(&str) -> Result<PyPattern, PyReError>`, `PyPattern::fullmatch` (subset of `re/_parser.py`, see notes) | `token_pattern_vectors` (3132 patterns: 1124 compile in Python, 2003 `re.error`, 5 `OverflowError`; 28 hand-labelled Rust-unsupported), `pyre::tests` |
| `php_var_name(name)` (1550) | `public_guard::php_var_name(&str) -> String` | `php_var_name_vectors` (1694 names: PhpVarNameTest + every mangled spelling + 1500 seeded), `php_mangling_suite` |
| `CredentialError` (1578) | `public_guard::CredentialError` (`Header`, `Cookie`, `Query`, `NotUtf8`, `Control`; `Display` = Python's text) | `public_guard_request_vectors` |
| `_name_candidates(raw, url_decoded)` (1582) | private `name_candidates` (`unquote_to_bytes` ported on bytes; `url_decoded` is unused in Python too) | same |
| `credential_problem(cfg, headers, raw_uri)` (1602) | `public_guard::credential_problem(&PublicConfig, &[(String, String)], &str) -> Option<CredentialError>` | `public_guard_request_vectors` (1524 requests with a config) |
| `_static_ok`, `public_path_allowed(cfg, path)` (1628–1664) | private `static_ok`; `public_guard::public_path_allowed(&PublicConfig, &str)` | same (every candidate of every request) |
| `public_guard_check(doc, host, headers, raw_uri)` (1667) | `public_guard::public_guard_check(&Policy, …)`, `public_guard_check_doc(&PyValue, domain, …) -> Option<String>` | `public_guard_request_vectors` (4137 requests: 876 allowed, 511 credential denials) |
| `log_uri(raw_uri, cfg)` (1694) | `public_guard::log_uri(&str, Option<&PublicConfig>) -> String` | `public_guard_request_vectors` (with and without the config), `log_uri_never_contains_query_values` |
| `re.error` / `OverflowError` from `token_pattern` | `PolicyError::Python` (Python's text) / Rust-only `PolicyError::TokenPattern` | `public_config_vectors` |
| `ATTRIBUTES_FILE` (1087) | `Config::attributes_file` (`policy::sibling_file(GATE_ATTRIBUTES_FILE, policy_file, "user-attributes.json")`) | `startup_matches_oracle` (`attributes_default_*`, `task8_files_set`) |
| `ATTR_HEADER_PREFIX`, `ATTR_VALUE_MAX`, `_ATTR_FIELD_RE`, `_ATTR_HEADER_RE`, `_ATTR_CTRL_RE` (1089–1096) | `attributes::` constants, private character checks | `attributes_vectors` |
| `AttributesError` (1101) | `attributes::AttributesError(String)` (`Display` = `str(e)`) | `attributes_vectors` (701 refusals) |
| `attr_encode(value)` (1105) | `attributes::attr_encode` | `attr_encode_vectors` (212 values) |
| `_attr_clean` (1111) | private `attr_clean` (log line to the sink) | `attributes_vectors` |
| `parse_user_attributes(doc)` (1122) | `attributes::parse_user_attributes(&PyValue, path, log) -> Result<UserAttributes, AttributesError>` (`users` / `hosts` / `declared` as `PyDict`s: Python's dict order) | `attributes_vectors` (1621 documents: 911 parsed, 701 refused, 5 unsupported, 4 JSON errors) |
| `_ATTR_CACHE`, `user_attribute_headers(username, host)` (1097, 1215) | `attributes::AttributesLoader::user_attribute_headers(username, host, log) -> Result<Vec<(String, String)>, AttributesUnreadable>` | `attributes_files_vectors` (18 scenarios) |
| Python `dict` keyed by `str` | `pydict::PyDict<V>` (insertion order, `d[k] = v` keeps the position, `setdefault`) | `pydict::tests::dict_semantics` |
| `VPN_FILE` (1747) | `Config::vpn_file` | `startup_matches_oracle` |
| `VPN_*_PATH`, `VPN_DOC_VERSION`, `VPN_BUILTIN`, `VPN_SOURCES`, `VPN_EDGE_PORTS`, `VPN_MAX_STALE_SPAN`, `VPN_*_TEXT`, `CORE_HOST_CLASSES` (1755–1796), `VPN_MAX_VALID_AHEAD`, `VPN_MAX_CLOCK_SKEW` (1902) | `vpn::` constants, `VpnSource`, `CoreClass` | `vpn_vectors`, `core_class_vectors` |
| `_vpn_pairs` (1837) | `pyjson::py_json_loads_unique_keys` / `py_json_load_bytes_unique_keys` (`duplicate key 'k'` raised as the object closes, as the hook) | `vpn_vectors` (duplicate keys at every depth) |
| `_vpn_keys`, `_vpn_str`, `_vpn_time`, `_vpn_v4`, `_vpn_net`, `_vpn_key_ok` (1847–1896) | private `vpn_keys`, `vpn_str`, `vpn_time`, `vpn_v4`, `vpn_net`, `vpn_key_ok` (ints / bools as IPv4Address / IPv4Network(int) as Python) | `vpn_vectors`, `vpn::tests::wireguard_keys` |
| `ipaddress.IPv4Network(text, strict=True)`, `IPv4Network(int)`, `.broadcast_address`, `.overlaps`, `IPv4Address(text)`, `str(IPv4Address)` | `IPv4Network::parse_strict`, `from_int`, `broadcast_address`, `overlaps`, `pyipaddress::parse_ipv4_address`, `ipv4_to_string` | `vpn_vectors`, `client_address_vectors` |
| `parse_vpn_doc(doc, now)` (1906) | `vpn::parse_vpn_doc(&PyValue, now: f64, reserved: &[IPv4Network]) -> Result<VpnDoc, String>` (`reserved` = `Config::vpn_reserved`) | `vpn_vectors` (2712 documents: 340 parsed, 2368 refused, 4 unsupported; 27123 lookups), `vpn_json_vectors_shared` (`tests/vpn_json_vectors.json`, read only) |
| `vpn_doc_valid`, `vpn_provider_fresh`, `vpn_provider_of`, `_vpn_device_state`, `vpn_device` (2038–2127) | `vpn::` same names (`_vpn_device_state` private `device_state`) | `vpn_vectors` lookups, `vpn_binding_vectors` |
| `_VPN_CACHE`, `load_vpn_file(now)` (2044–2076) | `vpn::VpnLoader::load_vpn_file(now, reserved, log) -> Option<Arc<VpnDoc>>` | `vpn_file_vectors` (23 scenarios) |
| `client_address(headers)` (2130) | `vpn::client_address(&[(String, String)]) -> Option<u32>` (first header whose name `str.lower()`s to `x-forwarded-for`, as `HTTPMessage.get`) | `client_address_vectors` (28) |
| `core_class(host, raw_uri)` (2142) | `vpn::core_class(domain, host, Option<&str>) -> Option<CoreClass>` | `core_class_vectors` (308) |
| `vpn_mode_from_env(env)` (2161) | `vpn::vpn_mode_from_env`, `vpn_mode_value`, `public_enrol_value` (Config uses the last two) | `vpn_mode_vectors`, `startup_matches_oracle` |
| `_VPN_MODE_WARNED`, `_policy_mode`, `_vpn_required`, `vpn_binding`, `vpn_check` (2184–2250) | `vpn::VpnGate` (`new(domain, mode, public_enrol)`, `vpn_required`, `vpn_binding(…, vpn_path: bool, log) -> VpnBinding`, `vpn_check`) | `vpn_binding_vectors` (3000 calls: 4 policies × 6 modes × 5 documents) |
| `IMPERSONATION_FILE`, `IMPERSONATION_STALE`, `IMPERSONATION_HEADERS`, `IMPERSONATION_VERSION`, `IMP_ID_RE`, `_IMP_REASON_BAD_RE` (2330–2340) | `Config::impersonation_file`, `impersonation::` constants, private `valid_imp_id`, `reason_bad` | `impersonation_vectors` |
| `Impersonation` (2348) | `impersonation::Impersonation { id, admin, until: f64 }` | same |
| `valid_username`, `valid_reason` (2355–2363) (`CERT_USER_RE` 3302) | `impersonation::valid_username`, `valid_reason` (character checks, code-point lengths) | `usernames_and_reasons` (426 + 489) |
| `impersonation_claims(claims)` (2366) | `impersonation::impersonation_claims(&PyMap) -> Result<(bool, Option<Impersonation>), ClaimsOverflow>` (the map `session::decode_jwt_payload` returns; Python's non-dict branch has no caller, the vectors' non-dict texts are checked as (False, None)) | `impersonation_vectors` (358 claim sets: incl. 3 `OverflowError`) |
| `parse_impersonation_doc(doc)` (2388) | `impersonation::parse_impersonation_doc(&PyValue) -> Result<ImpDoc, String>` | `impersonation_vectors` (1537 documents: 274 parsed, 1259 refused) |
| `_IMP_CACHE`, `load_impersonation_file(now)`, `live_impersonation(imp, username, now)` (2426–2488) | `impersonation::ImpersonationLoader::{load_impersonation_file, live_impersonation}` (`now: f64`, `log`) | `impersonation_file_vectors` (21 scenarios, 300+ live answers) |
| pyca/cryptography 51.0.1: `load_der_x509_certificate`, `load_pem_x509_certificate`, `load_der/pem_x509_crl`, `Certificate.serial_number` / `.subject` / `.extensions` / `.not_valid_*_utc`, `x509.Name` equality, `verify_directly_issued_by` | `src/x509.rs` on `vendor/cryptography-x509` (cryptography's own Rust parser, unchanged, `asn1` =0.25.1, `pem` =4.0.0); the binding's checks ported (version, names, every extension `cert.extensions` builds); signatures with `ring` | `certs_ca_files` (81 CA files), `certs_vectors_leaves` (100 leaves × 13 configs), `certs_vectors_mutations` (1567 leaf + 1428 CRL mutations), `certs_vectors_crls` (50) |
| `RevocationError` (3007) | `certs::RevocationError(String)` (the exact `str(e)`) | `certs_vectors_revoked_files` |
| `parse_hex_serial` (3011), `format_serial` (3241) | `certs::parse_hex_serial(&str) -> Option<BigInt>`, `format_serial(&BigInt)` (`pynum::py_int_hex` = `int(t, 16)`) | `certs_vectors_hex_serials` (445 + 110), `crl::parse_hex_serial_cases`, `format_serial_roundtrip` |
| `load_revoked_file(path)` (3026) | `certs::RevokedFile::{new(path), load() -> Result<Arc<HashSet<BigInt>>, RevocationError>}` (stat-keyed cache; UTF-8 text mode: TextIOWrapper's 8192-byte chunks for the decode error's position, universal newlines) | `certs_vectors_revoked_files` (30 incl. chunk-boundary errors), `crl::revoked_file_missing_and_reload` |
| `parse_crl_serials`, `load_crl`, `parse_crl` (3050–3074) | `x509::parse_crl(&[u8]) -> Result<CrlInfo, PyExc>` (`serials`, `next_update`, `this_update`, `issuer: Result<PyName, PyExc>`, the DER; `extensions()` = `_crl_content`'s CRL Number / Delta CRL Indicator, `signature_by(&Cert) -> CrlSignature::{Valid, Invalid, Unsupported}` with ring) | `certs_vectors_crls`, `crl::parse_crl_serials_variants`, `parse_crl_next_update` |
| `verify_crl(crl, delta)`, `_key_id(ca)`, `_check_order`, `CrlSource.refresh(cache)` / `_issuer_ok`, `CrlCache.ready_for(ca)`, `_load_state` / `_state_doc` / `_save_state` (PR #165, 3138–3530) | `crl::verify_crl`, `x509::crl_key_id(&Cert) -> Option<[u8; 32]>`, `CrlCache::{with_state_file, ready_for(Option<&Cert>, now), state_doc, save_state}` (`accept`, `check_order`, `full_number`, `load_state` / `read_state` / `write_state` private); `SourceState::{issuer, issuer_text, number, this_update, ca_key}` | `crl_refresh::crl_refresh_scenarios` (35 scenarios of `certs.json` `crl_refresh`, 27 compared exactly, 8 deny side), `crl_verify_mutations` (596 mutated signed CRLs), `crl::redirect_refused`, `stale_crl_is_not_ready` |
| `CrlSource`, `CrlCache` (3076–3187) | `crl::CrlCache` (`new(urls, interval, delta_urls)` — deltas first, interval `max(v, 1.0)` —, `from_config`, `ready(now)`, `serials()`, `last_success()`, `next_update()`, `all_read()`, `apply(index, fetched, now, cas, metrics, log)`, async `refresh(metrics, now, cas, log)`, async `run_forever(…, cas, …, on_first_read)`; `cas` = `crl::Cas { cas, paths }`, the CA files lists are checked against), `crl::fetch` / `fetch_with` / `fetch_using(…, &Resolver)` (hyper HTTP/1.1, connect like `socket.create_connection`, 5 s per socket operation, 60 s in all, 16 MiB, urllib's request headers, no redirect: every 3xx is `HTTPError` as `_CRL_OPENER`; `FetchError::{Shared, RustOnly}`, `http_client_chunked`; `CrlCache::with_resolver` for tests); http.client's reading of the same bytes: `pyhttp::{py_head, py_body, http_client_read, PyStep, PyHead, PyRead}` | `crl::union_of_full_and_delta`, `delta_failure_keeps_last_good_delta_and_reports_staleness`, `never_fetched_delta_means_never_fresh`, `crl_lists_union_and_order`, `garbage_keeps_the_last_good_list`, `stale_crl_is_not_ready`, `crl_coverage_checked_once_after_first_read`, `crl_first_read_failure_logged`, `crl_body_cap`, `crl_slow_server_does_not_block_requests`, `redirect_refused`, `answers_http_client_accepts_never_keep_an_older_list`, `timeouts_are_per_socket_operation`, `the_whole_fetch_is_capped`, `connect_is_like_create_connection`, `userinfo_urls_never_load`, `request_headers_are_urllibs`, `informational_answers_other_than_100_are_shared`, `transfer_encoding_other_than_chunked_is_rust_only`, `python_finished_and_hyper_failed_is_rust_only`, `raw_heads_read_like_http_client`, `run_forever_with_an_infinite_interval_ends`; `http_client::answers_urllib_refuses_never_load`, `http_client_read_matches_python` (`http_client.json`, 121 vectors served to urllib (`_CRL_OPENER`) by `oracle_http.py`: 97 one-hop answers and 24 3xx answers, each with a `/next` hop that is never fetched; 8 of them kept open), `reads_cut_short_are_undecided`, `hyper_refuses_a_bare_cr_in_a_head`; `certs_vectors_bound`; `lockstep::*` |
| `revoked_serials()`, `crl_ready(method)` (PR #165: per CA) | `certs::Revocation { cas, paths, revoked_file, crl: Option<&CrlCache> }::{revoked_serials, crl_ready(method, now, log), crl_cas}` | `certs_vectors_bound`, `tests/replay.rs` |
| `crl_coverage_problems(cache)`, `warn_crl_coverage()` (3205–3236) | `crl::crl_coverage_problems(Option<&CrlCache>, &CaFiles, &CaPaths, log) -> Vec<String>`, `warn_crl_coverage` | `certs_vectors_coverage` (10 scenarios) |
| `_SERIAL_RE`, `cert_serials_from_info` (3238–3257) | `certs::cert_serials_from_info(&str) -> Result<Vec<BigInt>, Crash>` (`\d` = Unicode Nd; > 4300 digits = Python's `ValueError`, uncaught) | `certs_vectors_info` (126), `crl::cert_serials_from_info_cases` |
| `_SUBJECT_RE`, `_decode_cert_info`, `leaf_cert_cn` (3259–3292) | `certs::decode_cert_info`, `leaf_cert_cn(&str) -> Option<String>` | `certs_vectors_info`, `crl::leaf_cert_cn_cases` |
| `CERT_PEM_HEADER`, `CERT_INFO_HEADER`, `CERT_PEM_MAX`, `_B64_RE`, `forwarded_leaf(raw)` (3298–3324) | `certs::` constants, `forwarded_leaf_raw(&str) -> Result<Option<Cert>, Crash>`, `forwarded_leaf(headers)` (first header whose `str.lower()`ed name matches) | `certs_vectors_headers` (43), `certs_vectors_leaves` |
| `_CA_CACHE`, `ca_certificate(path)`, `ca_subject_cn(path)` (3326–3371) | `certs::CaFiles::{ca_certificate, ca_subject_cn}` (`(path, log)`; stat-keyed cache, one log line per file version) | `certs_ca_files` |
| `leaf_method(leaf)`, `cert_method(cert_pem)` (3373–3402) | `certs::leaf_method(Option<&Cert>, &CaFiles, &CaPaths, log) -> Option<Method>`, `cert_method(raw, …) -> Result<Option<Method>, Crash>` | `certs_vectors_leaves`, `certs_vectors_mutations` |
| `leaf_user(leaf)` (3404) | `certs::leaf_user(Option<&Cert>) -> Result<Option<String>, Crash>` | `certs_vectors_leaves` |
| `bound_cert_method(leaf, username)` (3419) | `certs::bound_cert_method(Option<&Cert>, &str, now: f64, &Revocation, log) -> Result<Option<Method>, Crash>` | `certs_vectors_bound` (3024: 7 revocation states × users × clocks × 2 configs), `crl_slow_server_does_not_block_requests` |
| `/metrics` CRL and revoked-file gauges | `crl::gauges(Option<&CrlCache>, &RevokedFile) -> metrics::Gauges` (unreadable file → `None` → `-1`) | `crl::crl_freshness_gauges`, `revoked_file_gauge` |
| `decode_jwt_payload(token)` (3455) = PyJWT 2.15.1 `jwt.decode(token, options={"verify_signature": False})` | `session::decode_jwt_payload(&str) -> Result<PyMap, ClaimsUnreadable>` (PyJWS `_load` / `_decode_base64url_segment` / `_validate_headers` / `decode_complete` and PyJWT `_decode_payload` ported step by step; own base64url, no crate) | `session_vectors` (3047 tokens: JwtClaimsTest's, hand-made PyJWT edge cases, 688 unreadable documents × encodings, 2000 seeded mutations), `unreadable_json_is_err_under_every_encoding`, `unreadable_claims_with_impersonation_deny`, `jwt_payload_secret_never_logged` |
| `json.loads(bytes)` (`detect_encoding`, `decode(enc, 'surrogatepass')`) | `pyjson::py_json_loads_bytes_marked` (surrogates kept as U+FFFD + a flag), `py_json_loads_bytes` (flag → Unsupported) | `session_vectors` (UTF-8 / -sig / UTF-16 / UTF-32 payloads, raw and escaped surrogates) |
| `log_session_id(claims, user)` (2992) | `session::log_session_id(&PyMap, &str) -> String` | `log_session_id_vectors` (114) |
| `USERNAME_HEADER`, `session_username`, `TOKEN_HEADERS`, `identity_headers` (3880–3930) | `session::` same names; `identity_headers(&[(String, String)], Option<&str>, bool) -> Vec<(String, String)>` (dict order) | `identity_vectors` (1352: HTTPMessage lists, duplicates, case, latin-1 whitespace) |
| `RETURN_PATH_MAX`, `return_path(raw_uri, method)` (3492) | `session::RETURN_PATH_MAX`, `return_path(&str, &str) -> &str` | `return_path_and_stepup_vectors` (5224) |
| `stepup_url(host, method, extra, path)` (3512) | `session::stepup_url(domain, host, method, extra, path) -> Result<String, NotStepupMethod>` (`urlencode` = `quote_plus` of UTF-8 bytes; `Display` = the ValueError text) | same (2080 incl. 520 refused methods) |
| `SIGNOUT_PATH` … `signout_refusal` (814–885), `signin_page_url` (3586) | `session::` same names (`signout_origins` → `BTreeSet<String>`, `header_values` = `get_all`) | `signout_vectors` (6 domains, 4480 refusal cases) |
| `html.escape(s, quote=True)` (= `html.escape(s)`) | `pages::html_escape` | `pages_escape_hostile_input` (`pages.json` corpus: `<script>`, quotes, `&`, RTL / bidi, emoji, 4 KiB) |
| `MARK_SVG`, `FAVICON_SVG`, `FAVICON_LINK`, `MARK_HTML`; `PORTAL_CSS` (723–787), `SIGNED_OUT_CSS` (3786–3827), `SIGNIN_CSS` (3558) replaced by one `PAGE_CSS` (one style hash in every CSP) and `ARCH_SVG`, `GATE_SVG`, `_svg_url` dropped in plan-10 restyle | `pages::` same names (`FAVICON_LINK` / `MARK_HTML` `LazyLock<String>` where Python computes them), `pages::PAGE_CSS` (the Hub's shared sheets, `page_style_hash()`), own `b64encode` | `constants_and_csp_match_python` (the favicon link, the mark's paths, `form_action`), `one_style_hash_for_every_page`, `csp_form_actions_unchanged` |
| `_form_action`, `PORTAL_CSP` (790–800), `SIGNIN_CSP`, `SIGNOUT_CSP` (3567–3572), `SIGNED_OUT_CSP` (3829) | `pages::form_action(domain)`, `portal_csp(domain)`, `signin_csp()`, `signout_csp(domain)`, `signed_out_csp()` (sha256 via `ring::digest` over the same bytes the pages inline) | same, 5 domains (3 invalid: `form-action 'none'`) |
| `urllib.parse.urlsplit` (`.scheme`, `.netloc`, `.username`, `.hostname`, its ValueErrors) | `pyurl::urlsplit(&str) -> Result<SplitUrl, UrlValueError>`, `SplitUrl::{username, hostname}`, `NFKC_NETLOC` | `urlsplit_ipv6_and_nfkc_match_python` (701 URLs, 78 ValueErrors; the NFKC table vs `unicodedata` 17.0.0) |
| `ipaddress.IPv6Address(text)` (validity only) | `pyipaddress::is_ipv6_address` | same (46 texts) |
| `SAFE_URL_AUTHORITY_RE`, `_safe_url(u, domains)` (719–758, PR #166) | `pages::safe_url(Option<&PyValue>, domain, &[String]) -> String` (`DOMAIN` = `domain`; Python's order: `\` / C0 / DEL / `py_isspace` → `urlsplit` ValueError = "" → scheme `https` → private `safe_authority` = the regex's fullmatch + port ≤ 65535 → `valid_hostname` of the ASCII-lowercased host → domain match; never raises) | `safe_url_matches_python` (8525 calls: 1705 per domain = 251 URLs × 3 `domains` lists, 475 `SAFE_URL_HOSTILE` × 2, 2 non-strings), `safe_url_refused_chars_match_python` (every code point after a kept URL, whole range), the five `safe_url_*` SafeUrlTest ports; differential fuzz 2,782,208 URLs (PR #166's 1,086,682-URL corpus + Task 11 review's + 400k random authorities), 0 mismatches |
| `impersonation_stop_url`, `render_banner(rec, now, domain)` (2491–2512) | `pages::impersonation_stop_url`, `render_banner(&ImpSession, now, domain) -> String` | `pages_show_the_same` (banner: 14 records × 14 clocks, minutes up to a 299-digit int) |
| `render_vpn_page(text)` (2253) | `pages::render_vpn_page(text, domain) -> String` | `pages_show_the_same`, `deny_and_vpn_show_the_same` |
| `signout_form`, `render_site_bar`, `render_portal` (890–985) | `pages::signout_form(domain, label, el_id, cls)`, `render_site_bar(user, domain, admin, impersonated, current)`, `render_portal(user, &BTreeSet<String>, Option<&[PyMap]>, domain, &[String], banner, impersonated) -> Result<String, PageError>` | `pages_show_the_same`, `portal_and_site_bar_show_the_same` (portal: 386 on example.com + 96 on the other domains: BrandingTest / SignOutTest / ImpersonationTest inputs, 140 seeded documents with every JSON type in every field; 5 Python exceptions, all TypeError — the 39 ValueErrors before PR #166 now render) |
| `METHOD_WORDS`, `_canonical`, `_methods_html` (3553–3583) | `pages::method_words(&str) -> Option<&str>`, `methods_html(&[Method], bold)` (`MethodSet` iterates in canonical order) | `pages_show_the_same` (byte compare) |
| `app_name(host)` (3592) | `pages::app_name(Option<&[PyMap]>, host) -> Result<String, PageError>` (the caller passes `load_portal_apps`'s apps) | `app_name_matches_python` (49 portal files × 12 hosts through `policy::load_portal_apps`, 24 TypeErrors) |
| `_signin_page`, `render_stepup_page`, `CERTIFICATE_PAGE`, `render_certificate_page`, `render_needs_page`, `render_ended_page`, `render_signout_page` (3611–3783) | private `signin_page`; `pages::render_stepup_page(…) -> Result<String, PageError>`, `render_certificate_page(…) -> Result<…>` (KeyError for a method without words), `render_needs_page(app, MethodSet, &Rule, Option<MethodSet>, add_stronger, domain, Option<&ImpSession>, now) -> String`, `render_ended_page`, `render_signout_page` | `pages_show_the_same` (needs: SigninPart2Test / ImpersonationTest rules + seeded rules, sessions, set-up sets; stepup / certificate over every method and bogus ones) |
| `SIGNIN_UNAVAILABLE_*`, `render_signin_unavailable_page`, `render_signed_out_page` (3842–3877) | `pages::` same names | `pages_show_the_same` |
| `_deny`'s body (3945) | `pages::render_deny_page(title, body_html, banner, domain, reason)` | `pages_show_the_same`, `deny_and_vpn_show_the_same` |
| `_log_field(value, limit)` (2518) | `opened_log::log_field(&str, limit)` | `dumps_and_fields_match_python` |
| `OpenedLog` constants, `__init__` (2524–2576) | `opened_log::{DAY_FILE_MAX, FIELD_MAX, QUEUE_MAX, LOG_EVERY}`, `OpenedLog::start(dir, gid, prune_days, generation, metrics, log)` / `start_with(OpenedLogOptions, …)` | `constants_match_python` |
| `seen`, `record` (2577, 2674) | `OpenedLog::seen`, `record(&OpenedEntry)` (line built by `entry_line`; LRU `Lru`) | `lines_match_python_byte_for_byte` (206 entries), `lru_matches_python`, `opened_log_first_request_per_session_host` |
| `_failed`, `_ensure_dir`, `_write`, `_run`, `flush` (2583–2673), `_write_gen` (2827) | `Shared::{failed, ensure_dir, write, write_gen, run}`, `OpenedLog::flush(timeout) -> bool`, `last_error()` | `failure_texts_match_python`, `opened_log_never_blocks_on_a_hung_volume`, `opened_log_failure_logs_are_rate_limited`, `unwritable_dir_counts_failure_without_blocking`, `opened_log_symlinked_day_file_never_written_through` |
| `read(from_key, cursor, limit, max_bytes)` (2865) | `OpenedDir::read(…) -> Result<(Vec<u8>, Cursor, bool), ReadError>` | `log_port_answers_match_python` (9 layouts × the request list), `log_paging_*`, `log_cursor_*` |
| `prune`, `prune_forever` (2928, 2974) | `OpenedDir::prune(days, today, metrics, log)`, `opened_log::prune_loop` (prune thread `opened-prune`, stops when the `OpenedLog` drops) | `prune_matches_python`, `prune_days`, `prune_symlinks`, `prune_at_start_and_daily`, `prune_survives_an_unexpected_failure` |
| `CursorExpired`, `parse_rfc3339`, `encode_cursor`, `decode_cursor`, `log_query` (4602–4708) | `opened_log::ReadError::Expired`, `log_server::{parse_rfc3339 -> Option<AwareTime>, encode_cursor, decode_cursor, log_query -> Result<LogQuery, String>}` | `rfc3339_matches_python` (~650), `cursors_match_python`, `log_query_matches_python` (~800) |
| `LogServer`, `LogHandler` (4709–4820, http.server's `BaseHTTPRequestHandler` parsing / `send_error`) | `log_server::LogServer::{bind, bind_with(LogServerLimits), serve, serve_forever}` | `log_port_answers_match_python` (byte compare, `Date` stripped), `log_endpoint_*`, `log_port_connection_cap`, `log_port_whole_request_deadline` |
| `urlsplit(...).path` / `.query` / `.fragment` | `pyurl::SplitUrl::{path, query, fragment}` | `urlsplit_path_and_query_match_python` |
| `json.dumps(str)` (the line's strings, `ensure_ascii=False`) | `pyjson::py_json_dumps_str` | `dumps_and_fields_match_python` |
| `datetime` date arithmetic / `strftime` / `email.utils.formatdate(usegmt=True)` | `pydatetime::{valid_date, civil_from_days, utc_fields, utc_iso_seconds, http_date}` | through the line / answer vectors |
| `PORTAL_FILE` (`GATE_PORTAL_FILE`, default beside `POLICY_FILE`) | `Config::portal_file` | `startup_matches_oracle` (`portal_file_set`, `portal_file_empty`) |
| `Handler` module state (the loaders, `CRL`, `OPENED`, the CSPs computed once at import) | `handler::State::new(cfg, metrics, log)`, `State::render_metrics` | `tests/handler.rs` (all) |
| `Handler.do_GET` (routing ~4349–4400), `_gate`, `_load_request_policy` | `handler::decide(req, st, now) -> Decision`, `Handler::{do_get, gate, load_request_policy}` | `tests/handler.rs`; differential `/tmp`-run of 6698 requests (see notes) |
| `_deny`, `_allow`, `_deny_policy`, `_signin_answer`, `_impersonation`, `_app_name`, `_signin_check`, `_vpn_answer`, `_vpn_gate`, `_page`, `_signout_guard`, `_vpn_required_page`, `_record_opened`, `_request_cert_serials`, `_cert_ok`, `_portal`, `_public_links_reason`, `_public_guard` | `Handler::` the same names without `_` (one fn each) | `tests/handler.rs` |
| `BaseHTTPRequestHandler.send_error(501)` for non-GET methods | `decision::unsupported_method_body`, `decide` (HEAD: no body) | `unsupported_method_body_matches_python`, `unsupported_methods_get_501` |
| `self.headers` (latin-1 decoded, `.get` = first copy) | `decision::{GateRequest, latin1_decode, latin1_encode}` | `latin1_round_trip`, `non_utf8_username_denies`, `duplicate_username_header_denies` |
| `ThreadingHTTPServer` + `__main__` start-up prints | `server::{serve, run, answer, to_response, py_format_g}` (hyper http1, R6 limits, R8 panic answer) | `tests/server.rs`, `format_g_matches_python` |
| status.sh / Dockerfile snippets (healthcheck, policy version, policy check) | `main.rs` `healthcheck`, `policy-version`, `policy-check` (R11 / R12) | `tests/cli.rs` |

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
  `pyjson` refuses input nested deeper than 127 levels (test `hostile_depth`); the policy loader's handling is in
  the Task 5 notes.
- Numbers in `{x!r}` messages: rules and policies are `pyjson::PyValue`s (Task 5 fix round 1), whose numbers are
  Python's: `Int` = the int's repr (big ints in full, `-0` → `0`), `Float` = `float(text)` printed by `py_float_repr`
  (`1e400` → `inf`). Python's text exactly (policy vectors' mutations, `version_messages_keep_python_numbers`).
- Vectors: `oracle.py rules` (`tests/gate_diff/oracle_rules.py`, seed 4004): every literal rule in
  `SigninV6Test` / `SigninPart2Test` (found with `ast`) + the computed ones + `tests/signin_vectors.json`'s `rule` /
  `compiled` + 2000 generated trees (depth ≤ 5, items ≤ 9; 1054 valid, 1142 refused across all messages).

### policy notes (Task 5)

- Structure (controller ruling 4): `Policy`'s fields are private, it derives only `Debug` (no `Default` / `Clone`),
  and `validate_policy_doc` is its only constructor. `PolicyState::Ready` holds an `Arc<Policy>`, so the only way to
  a `&Policy` on the request path is a validated document. `PolicyState::Unavailable` carries a `PolicyError`
  (not the brief's `&'static str`): Python's reasons hold the policy path and validation text, which the deny log
  prints verbatim.
- Reload (ruling 3), exactly `_read_policy_doc`: `stat` (ENOENT = no file; any other error = `cannot read policy
  file: [Errno …] …: '<path>'`), the cache hit on (inode, mtime ns, size), else open + read + parse + validate. Only a
  file that parsed is cached (valid or refused); a read / parse failure is not cached and there is **no fall-back to
  the last good file** — every request re-reads and denies until the file parses again (`truncated_policy_denies_
  then_recovers`). A file that is JSON `null` reads as "no policy file" (`load_policy_file`'s `doc is None`), as in
  Python. The counter `group_gate_policy_load_errors_total` is counted per denied request, as Python's `_deny_policy`
  does (not per load): `deny_policy()`.
- JSON (ruling 2): `pyjson` runs an iterative scanner with CPython 3.15 `_json`'s grammar and error texts first
  (`Expecting value: line 1 column 1 (char 0)`, `Invalid \uXXXX escape`, the trailing-comma texts, `Unexpected UTF-8
  BOM …`, the int 4300-digit `ValueError`, `'utf-8' codec can't decode …` with Python's byte positions, line/column
  on the newline-translated text), building the value as it goes (`PyValue` / `PyMap`: a dict keeps a key's first
  position and its last value). 2640 JSON texts in the vectors, all equal.
- **Crate rule: every JSON parse in the crate goes through `pyjson`** (Python `json.loads` semantics); no serde_json
  parse function (`from_str`, `from_slice`, `from_reader`, `from_value`) outside test modules — test
  `no_serde_json_parse_in_src` (tests/policy.rs) reads every `src/*.rs` up to its first `#[cfg(test)]` and fails on
  `serde_json::from_`, `from_str::<` or `Deserializer`. serde_json stays a dependency for test vectors and output,
  with no feature that gives keys or values a special meaning (`arbitrary_precision`, `raw_value`): Task 5 first
  used `arbitrary_precision`, which reads an object whose only key is `"$serde_json::private::Number"` (also
  `\u`-escaped) as a number — `{"version": {"$serde_json::private::Number": "7"}}` loaded as Ready where Python
  refuses it (review C1, fixed in round 1). Vectors: the magic-key object (plain and escaped, values `"7"`, `"1"`,
  `"x"`, `7`) as `version` (alone and in a valid file), a `groups` value (Python serves the file), a template item,
  a method, a person's method, `add_stronger`, plus portal `version` / app / `domains` items — 58 policy files, 4
  portal files, all as Python (a dict).
- Difference (stricter, availability only): files `json.loads` accepts but this gate refuses →
  `PolicyError::JsonUnsupported` (every request denied, log reason `cannot read policy file: <what> (json.loads
  accepts it, this gate does not)`):
  - `NaN`, `Infinity`, `-Infinity` anywhere. Python: loaded as float nan / ±inf; in a validated place the file is
    refused (`policy file version nan …`), in an unvalidated one (a `groups` value, …) Python serves the file.
  - a lone surrogate escape (`"\ud800"`, `"\udc00"`, a high surrogate not followed by a low one). Python: a `str`
    with a lone surrogate; served if it sits in an unvalidated value (it can never equal a header-derived group).
  - nesting deeper than 127 (`pyjson::MAX_DEPTH`: the value's derived `Drop` / `Clone` recurse; past it the
    scanner keeps one byte per open container and builds nothing). Python: accepted up to its C stack (~10⁵–10⁶ levels on the
    16 MB main thread here; less on a request thread), beyond that `RecursionError: Stack overflow … while
    decoding a JSON array` — not caught by `_read_policy_doc`, so the handler dies and the connection closes (deny).
  - Vectors: 36 such files; 7 are files Python serves (`groups` holding `NaN`, `-Infinity`, `"\udc00"`, `"\ud800x"`,
    130-deep lists / 127-deep objects), 29 are files Python refuses with its own message (Rust: the Rust text).
  No Python path found where these inputs make Python allow more than its intent: every such value lands either in
  a check that refuses it or in a value no check reads.
- `1e400`, `-0`, ints of ≤ 4300 digits are accepted by both and read as Python's values (`PyValue::Int` /
  `Float`). Fix round 1 changed no earlier accept/refuse decision: every earlier vector and `oracle.py --check`
  output is unchanged (policy.json only gained the magic-key cases).
- Portal file: the same reader; any `JsonError` (incl. Unsupported) = (None, []) — the portal shows "not available"
  where Python would list the apps of a NaN / surrogate / deep document (stricter, display only; 2 vectors).
- `expiring`: validated lazily like Python (a bad entry denies the requests that read it, not the file), computed once
  per validated document. `_parse_rfc3339`: `\d` is `str.isdecimal()` (so `٢٠٣٠-…` passes the regex and fails in
  `fromisoformat` with `Invalid isoformat string: '…'`); `fromisoformat`'s order: syntax, tz hour / minute, the
  hour-24 roll-over (only for a valid month and day), year, month, day, hour, minute, second. `.timestamp()` =
  micros / 10⁶ correctly rounded (Python's int true division). Python raises no `OverflowError` for year 1 / 9999
  with any offset (the timedelta is fine), so neither does Rust.
- OS error texts: `[Errno N] <strerror>: '<path>'` from Rust's `io::Error` text minus ` (os error N)`. strerror comes
  from the platform's libc: the static musl binary and Python's glibc image agree on the common ones (ENOENT is no
  file; EACCES, EISDIR, ENOTDIR) but may word rare ones differently (ELOOP, ENAMETOOLONG). Log text only.
- Seams: `validate_policy_doc` / `PolicyLoader::new` take the main domain (`Config::domain`) and the path
  (`Config::policy_file`); `portal_file(env, policy_file)` takes `GATE_PORTAL_FILE`'s value (the env read is the
  server task's); `expired_groups` takes `now` (Python's default `time.time()` is the caller's); `people()` takes
  `username.lower()` from the caller. The VPN binding / public guard / path groups read `Policy::doc()` (later tasks).

### paths notes (Task 6)

- Exact port, no behaviour difference. Order as Python: `#` anywhere in the URI → `?` split → absolute form /
  `"/" + path` → ONE strict decode (`unquote(errors="strict")`) → encoded `/` `\` NUL check → `#` check → control
  check (`< 0x20` or 0x7F) → up to 3 more `unquote` rounds (errors='replace') while `%XX` remains → control check
  (`< 0x20` only) → still `%XX` → `#` / DEL / more `?` than `once` → more U+FFFD than `once` (#164) →
  `[once, full]` + backslash forms + `;`-stripped forms + each form holding `?` / `#` cut before the first of
  them (#164) → dot segments resolved, de-duplicated.
- UTF-8: CPython's decoder and `String::from_utf8_lossy` both substitute maximal subparts; proved byte for byte by
  the `utf8` vectors (truncated, overlong `c0 ae` / `c0 af` / `e0 80 ae` / `f0 80 80 ae`, surrogates `ed a0 80`,
  above U+10FFFF `f4 90…`, `f5`–`ff`, 400 random sequences; each strict, double-encoded for the replace decode, and
  split by a non-ASCII character). A strict failure in any ASCII run = `PathError::NotUtf8`.
- Inputs: Python sees X-Forwarded-Uri as latin-1 characters (http.server); the functions take any `&str`, and the
  vectors cover latin-1 characters (raw UTF-8 bytes of `．`, U+2215 as latin-1), fullwidth `．` `／`, `∕`, and
  non-latin-1 text. Fullwidth / look-alike dots and slashes are ordinary characters (no NFKC), as in Python.
- Lengths: Python has no limit here; vectors include 70 000-character paths, 20 000 `..` segments, 50 000 `/`.
  Everything is iterative (no recursion).
- Seams: `signin_path` takes the main domain (`Config::domain`); `path_rules_for` takes the validated `&Policy`
  (Python's `policy_doc` is always `load_policy_file()`'s validated dict) and a `log` sink for its `print`.
- Decode depth and `#` / `?` / DEL after the repeated decode: fixed upstream in #164, ported. A path still
  percent-encoded after the last round (5× encoded) is `PathError::StillEncoded`; a `#`, DEL or extra `?` that only
  the repeated decoding produced is `DelimiterRepeated`; new U+FFFD from it is `NotUtf8Repeated` (texts verbatim);
  each form also yields its cut at the first `?` / `#`. Vectors: group `pr164` (every literal of #164's tests,
  mixed-case escapes, then 2000 seeded paths, own seed 164), plus the earlier groups regenerated.

### New-UI Sign-in paths (contract §4, cutover requirement)

- **Class: allow-side by contract ruling, not a port difference.** Contract §4 "Sign-in paths of the new UI" (plan 11
  Task 2) adds the Hub's Next.js Sign-in and Stop pages to the Sign-in paths, on `people.<main domain>` only, with
  `signin_path`'s signature, normalising and every-candidate rule unchanged: `SIGNIN_NEW_UI_EXACT` (`/signin/`,
  `/signin/index.txt`, `/signin/__next._tree.txt`, `/signin/__next.signin.__PAGE__.txt`, `/theme-init.js`,
  `/freshauth-callback.js`, `/api/session`), `/_next/static/` in `SIGNIN_PREFIXES` (strictly under it, like the
  others), and, only on a live impersonation, four more `SIGNIN_IMPERSONATION_EXACT` entries (`/impersonation/stop/`,
  `/impersonation/stop/index.txt`, `/impersonation/stop/__next._tree.txt`,
  `/impersonation/stop/__next.impersonation.stop.__PAGE__.txt`). `SIGNIN_EXACT` and `/static/` stay: `/signin` and
  `/impersonation/stop` are the Hub's `308`s to the new pages, and both serve a rollback to the old Hub image (their
  removal is a parked post-release deny-side follow-up).
- **The fixed vectors stay byte-identical.** `tests/vectors/paths.json` was recorded before the ruling; `paths_vectors`
  pins its sha256 and expects the new answer for exactly the raws in `tests/vectors/signin_new_ui_flips.json`
  (hand-written from the replay's differences, never generated; each raw must be in `paths.json` with its recorded
  pair as `was`, and every flip is allow-side, `false` → `true`), the recorded answer for every other path. Six flips,
  all of the `signin` pair `[plain, impersonated]`: `/signin/`, `/signin/.` and `/signin/%2e/` `[false, false]` →
  `[true, true]`; `/impersonation/stop/`, `/impersonation/stop//` and `/impersonation/stop////` `[false, false]` →
  `[false, true]` (duplicate slashes and dot segments normalise to the new exact paths). No other of the 10002 cases'
  answers changed.
- **The request replays are unchanged**: `tests/replay.rs` (`requests.json`), `tests/diff_fixed.rs` and
  `tests/diff_fixed_answers.rs` pass with no listed difference (no recorded request is a `people.<d>` request to a new
  path with a session that misses the `people` template).
- **Why it's safe** (contract §4): the added files are the static export, the same bytes for every person (no data),
  and `/api/session` returns only the caller's own runtime values; every action still goes through the
  `/api/me/signin*` and impersonation routes under their own rules. With the old Hub the new paths are `404`s.
- Tests: `tests/paths.rs` `new_ui_signin_paths_exact_after_normalising` (the 7 exact paths, `/_next/static/…`, `/./signin/`,
  queries cut; `/signin%2F` refused), `new_ui_signin_paths_refused` (other pages and payloads, the prefix alone,
  `/_next/data/`, traversal and encoded separators under `/_next/static/`, look-alikes; every new path on `hub.<d>` and
  the apex), `new_ui_imp_signin_paths` (the Stop paths only when impersonated).

### public guard notes (Task 7)

- Interface (Task 14): headers are `&[(String, String)]` in arrival order with duplicates, each name / value the
  latin-1 decoding of its bytes, as `http.client.HTTPMessage` holds them; `headers.keys()` = every name,
  `get_all("Cookie")` = values whose name `str.lower()`s to `cookie`. Python's header parser only takes names of
  `\x21`–`\x7e` minus `:`; the Rust functions accept any `&str` and still apply `str.strip()` / `str.lower()`
  (`py_strip` / `py_lower`) to names as Python does.
- Case folding: header names use `str.lower()` (Unicode); cookie and query names are bytes in Python, so
  `.lower()` / `.strip()` are ASCII-only (`to_ascii_lowercase`, ASCII-whitespace trim). The Kelvin sign, long s,
  `İ`, fullwidth letters stay distinct from their ASCII look-alikes, as in Python (and in PHP, which is byte-based).
- `php_var_name` takes `&str` (Python: bytes). Every caller's bytes are UTF-8 (config names are ASCII by
  `_NAME_RE`; request names are refused unless both raw and decoded forms are UTF-8), and the mangling only rewrites
  ASCII bytes, so the result is the same.
- Difference (deny side): `token_pattern` goes through `pyre`, a port of CPython 3.15.2's `re/_parser.py` for a
  subset (literals, classes, `.`, anchors, `\d\D\s\S\w\W\b\B`, the hex / octal / simple escapes, `(…)`, `(?:…)`,
  `(?#…)`, `|`, greedy and lazy quantifiers incl. `{,n}` / `{,}`), with Python's `re.error` texts and positions
  (incl. `(line L, column C)`), re-emitted in Rust syntax with every literal as `\x{..}` (so Rust-only class syntax
  `[a&&b]`, `[a--b]`, `[[a]` keeps Python's literal meaning). Anything else Python accepts — inline flags, named
  groups, backreferences, lookarounds, conditionals, atomic groups, possessive quantifiers, `\N{…}`, lone
  surrogates, a repeat of something that can match the empty string, > 32 nested groups, patterns past a 1 MiB
  compiled size (`a{0,100000}`, `a{1073741823}`) — is `PolicyError::TokenPattern` (Rust-only text
  `public_paths['<h>'].token_pattern: <what> (not supported by this gate)`): the host's public requests deny where
  Python would answer. A repeat count ≥ `MAXREPEAT` (4294967295) makes Python raise `OverflowError`, which
  `public_config_for` doesn't catch (the request dies, no answer); Rust denies with the same Rust-only text. An
  invalid pattern outside the subset (e.g. a bad `(?P…`) also gets the Rust-only text instead of Python's.
  Matching is exact for ASCII strings without `\n` — the only strings the guard (`_TOKEN_CHARS_RE` first) and
  `log_uri` (`_LOG_SEG_RE` first) ever match: categories are emitted as their ASCII classes (Python's `\s` on ASCII
  includes `\x1c`–`\x1f`), `\b` as the ASCII boundary, `$` as `\z`, lazy quantifiers as greedy (same `fullmatch`
  language). Proved over 3132 patterns × 898 probes (`token_pattern_vectors`).
- Everything else is an exact port: `_PUBLIC_PATH_RE` / `_NAME_RE` / `_HEADER_NAME_RE` / `_EXT_RE` /
  `_TOKEN_CHARS_RE` / `_LOG_SEG_RE` and `_static_ok`'s two regexes are ASCII classes with `fullmatch`, written as
  character checks (the file regex's extension = the text after the last `.`, as its backtracking finds).
- Seams: `public_config_for(&Policy, host)` / `public_guard_check(&Policy, …)` and the `_doc` twins on any parsed
  document + domain (`DOMAIN`, for `core_hosts()`); a document that isn't an object answers like a missing
  `version` (Python: `AttributeError`, unreachable from a validated policy). `log_uri(raw_uri, Option<&PublicConfig>)`.
- Not a Python bug, a limit of forward-auth (recorded, not ported differently): the guard never sees a request
  body, so a credential sent as a POST form field passes it.

### attributes / VPN / impersonation notes (Task 8)

- Clock: every function that reads the clock takes `now: f64` (`vpn_binding`, `vpn_device`, `load_vpn_file`,
  `load_impersonation_file`, `live_impersonation`). Python's `load_vpn_file` ignores its `now` and calls
  `parse_vpn_doc` with `time.time()`; the oracle patches `time` so both see the same `now`. Floats are compared as
  Python does (`not now < until`, `min(a, b)` = `b if b < a else a`, NaN never `<`); the only ints (`version`,
  `edge_port`) are compared as their exact decimal text, never through a float.
- Env reads moved here: `GATE_ATTRIBUTES_FILE` (default `user-attributes.json` next to `GATE_POLICY_FILE`,
  `policy::sibling_file`, the generalised `portal_file`), `GATE_VPN_FILE` (`/vpn-doc/vpn.json`),
  `GATE_IMPERSONATION_FILE` (`/hub-data/impersonation.json`), read in Python's module order (after `GATE_DENY_USERS`,
  and after `GATE_VPN_PUBLIC_ENROL`); a non-UTF-8 value refuses (`ERROR: <NAME>: value is not valid UTF-8`).
- JSON: pyjson only. `_vpn_pairs` is `py_json_loads_unique_keys`: the hook runs as each object closes, so a
  duplicate key is reported after the errors inside that object and before any later one (Python's order).
- Loaders' texts are Python's: `can't be read (<OSError class>)` (stat or open; `policy::py_os_error_name` maps
  `io::ErrorKind`; opening a directory = `IsADirectoryError`), `is invalid (<str(e)[:160] code points>)`, the stale
  line `was written more than 300 s ago …` once per stamp (cleared when the file changes), the VPN mode WARNING
  once per disagreement per `VpnGate`. The production Python (3.15.2) raises `RecursionError` past ~7015 levels
  (see "JSON nesting depth"): vpn.json / impersonation.json then log `is invalid (RecursionError): …` (the vectors'
  100 000-deep files), where this gate logs its own `is invalid (nesting deeper than 127 levels: …)` line (the
  same outcome: no document; the test maps the one text to the other). The Mac venv (3.15.3) read 100 000 levels,
  which is why the earlier vectors had no such branch.
- Difference (deny side, the pyjson class of Task 5): a file `json.loads` accepts but pyjson refuses (NaN /
  Infinity, a lone surrogate escape, nesting past 127):
  - `user-attributes.json`: `AttributesUnreadable` — the caller must deny the request (Python serves the file's
    headers, or none when a value holds a lone surrogate). Logged once per file version:
    `group-gate: refusing <path>: <what> (json.loads accepts it, this gate does not): requests that would get
    attribute headers are denied` (Rust-only). Python never denies on this file; Rust denying instead of sending
    different identity headers is the fail-closed choice. 5 documents + scenario writes.
  - `vpn.json`: `is invalid (<what>: json.loads accepts it, this gate does not)` → None → every VPN-only request
    denied. Python refuses NaN / deep values with its own text anyway; a lone surrogate in a `label` / `name` /
    `device_id` Python would load (4 vectors). Rust-only text.
  - `impersonation.json`: the same Rust-only text → no impersonation counts (Python: a lone surrogate in
    `reason` would load; everything else it refuses too).
  - Vectors: for such inputs the oracle keeps only `python_outcome` (result / error / none): their values can hold
    lone surrogates, which a strict JSON reader of the vectors refuses.
- Difference (`impersonation_claims`): an int `until` beyond a float's range makes Python raise `OverflowError`
  (`math.isfinite`), uncaught: the handler dies and the connection closes (deny). Rust returns `Err(ClaimsOverflow)`;
  the server task maps it to the R8 class (500, deny). 3 vectors.
- Python behaviours ported as they are (recorded, review): `impersonation.json` whose `written` is in the future is
  never stale (a Hub clock ahead keeps the file live past 300 s); a NaN / -inf `now` makes the stale check false
  (unreachable: `now` is the system clock); `vpn.json` addresses may be JSON ints / booleans (`IPv4Address(5)` is
  `0.0.0.5`), as Python; `valid_until` / `refreshed_at` are bounded by the clock but `expires` is not.

### certificates / revocation / CRLs notes (Task 9)

- Parsing: `vendor/cryptography-x509` is pyca/cryptography 51.0.1's `cryptography-x509` crate, copied unchanged
  (provenance in its `Cargo.toml`), on the same `asn1` / `pem` versions as cryptography's `Cargo.lock`, so DER / PEM
  acceptance is cryptography's own. `src/x509.rs` ports what the pyo3 binding and Python do after the parse: version
  (v1 / v3 else `InvalidVersion`; CRL v2 or none), inner = outer signature algorithm, `Name` construction (string
  tags, BitString only for x500UniqueIdentifier, empty RDN / duplicate attribute errors, `Name ==` as RDN sets), every
  extension `cert.extensions` builds with its constructor checks (CA files only: a leaf's extensions and key are never
  parsed, as Python), `ca` must be true, exactly one non-empty CN. Each function names its source.
- Interface changes from the brief (fail closed): `forwarded_leaf`, `cert_method`, `leaf_user`, `bound_cert_method`
  and `cert_serials_from_info` return `Result<_, Crash>` wherever Python raises out of the handler — a v2 / v4 leaf
  (`InvalidVersion` from `forwarded_leaf`), a BitString CN (`TypeError` in `leaf_user`), a year-0 validity
  (`ValueError` reading `not_valid_before_utc`), an Info serial past 4300 digits. The server task must answer those as
  Python's handler does on an exception (never an allow). `parse_crl` returns `Result<CrlInfo, PyExc>` (the
  exception's class and a Rust-written message), not `RevocationError`.
- **Deny-side differences (proof bar B; `DENY_SIDE` in `tests/certs.rs` fails when one stops differing):** `ring`
  verifies fewer signature algorithms than OpenSSL. A leaf counts only when signed with ECDSA P-256 / P-384 ×
  SHA-256 / SHA-384 (uncompressed CA point), RSA 2048–8192 PKCS#1 v1.5 SHA-256/384/512 or RSA-PSS SHA-256/384/512
  with MGF1 of the same hash and salt = hash length. Python also counts (vectors): ECDSA-SHA224 and ECDSA-SHA512 on
  P-256, RSA-SHA224, PSS with salt 0, P-384 with SHA-512, P-521, secp256k1, Ed25519, RSA-1024 (and, untested:
  Ed448, DSA, other curves and PSS parameters). Vault issues P-256 / RSA ≥ 2048 with SHA-256, so real certificates
  are unaffected. A CA file whose certificate carries an extension whose Python object isn't ported (SCT list, MS
  certificate template, Admissions, private key usage period) can't be used here (its kind never counts).
- CRL fetch (`crl::fetch`, fix round 1 + the controller's "Ruling (CRL fetch …)"): as `_CRL_OPENER` (PR #165,
  Task 9b: the redirect following of Task 9 is gone), every non-2xx answer — every 3xx included — is a Shared
  `HTTPError: HTTP Error <code>: <reason>` read from the head alone (the body is never read, the Location never
  fetched); 16 MiB read and that prefix parsed, 5 s per socket operation (connect, each read, each write:
  `TimeoutIo`). urllib's `HTTPRedirectHandler` text for a refused scheme (`… - Redirection to url '…' is not
  allowed`) isn't reproduced: P5 compares the parenthesised error. Fix round 2:
  - Connect = `socket.create_connection`: the name is resolved (`Resolver`, tokio's `lookup_host`; no timeout of
    its own, only the 60 s cap), then each address in order gets its own 5 s connect; the last error is kept and,
    when every address fails, returned as Shared (`URLError: <urlopen error …>`; an empty list = `getaddrinfo
    returns an empty list`).
  - Request headers = urllib's: `Accept-Encoding: identity`, `Host: host[:port]`, `User-Agent: Python-urllib/3.15`
    (`URLLIB_USER_AGENT`), `Connection: close`.
  - A URL whose authority holds `@` never loads: http.client passes `user:pw@host` to
    getaddrinfo, which fails. Rust ports `_get_hostport` (`InvalidURL: nonnumeric port: '…'`) and resolves the whole
    `…@host` with the resolver: an error is Shared `URLError: <urlopen error <resolver's text>>` (platform-dependent,
    e.g. `[Errno 8] nodename nor servname provided, or not known` on macOS, `[Errno -2] Name or service not known`
    on glibc; P5 compares `(<error>)`), a name that resolves anyway is RustOnly. A port outside 0–65535 or negative
    (round 3) goes to getaddrinfo too, so the name's refusal comes first, as in Python (`URLError … [Errno 8] …`
    for `user@127.0.0.1:70000` and `:-1`); should it resolve, Shared `URLError: <urlopen error the port is outside
    0-65535>`. Either way the cache is never ready from that source. An authority with `%` is RustOnly (`a
    percent-encoded host`).
  - Interim answers: http.client skips only 100 (at most 100 of them); hyper skips every 1xx
    (`hyper::ext::on_informational` sees them). A 1xx other than 100 is http.client's final status (urllib's
    HTTPError), the 100th 100 is its `got more than 100 interim responses`: both fail, so Shared (round 3; round 2
    had RustOnly).
  - Transfer-Encoding: http.client reads chunked only when the FIRST TE header's value (leading whitespace
    stripped, trailing kept, folded lines joined) `.lower() == "chunked"`; hyper trims and accepts lists. Since
    round 3 this is one case of the re-read below: the bodies differ (http.client keeps the chunk framing), so
    RustOnly; `gzip` alone and two `chunked` headers read the same body and load.
- **http.client's reading, checked (fix round 3).** `TimeoutIo` keeps every byte read (up to `CAPTURE_MAX` =
  16 MiB + 4 MiB) and whether the stream ended; `pyhttp` ports `HTTPResponse.begin()` and `read(amt)` over those
  bytes (with feedparser's compat32 header parse: lines cut at `\r\n` / `\r` / `\n`, `headerRE`, a non-header
  line ends the headers, `From ` lines skipped, a first-line continuation dropped, values `lstrip(' \t\r\n')` /
  `rstrip('\r\n')`, `get` = the first of that name). Its outcome is `Done`, `Fails(<Python's text>)` or `Unknown`
  (the bytes end before http.client would stop and the stream's end wasn't seen, or the capture overflowed).
  `crl::agree` puts it against hyper's, at the head and at the 2xx body (`read(16 MiB)`):
  - both fail → **Shared**, with http.client's text (urllib fails the same; the last good list is kept);
  - http.client fails, hyper read it → **RustOnly** (never loads);
  - undecided → hyper's error as classified, else RustOnly;
  - http.client reads it → hyper's answer when the two agree (same final status; for a 2xx, the same body bytes),
    else RustOnly — **a hyper error there is always RustOnly** (fix round 4), whatever its kind: urllib got
    through that step (at a body: loaded the list), so a socket timeout / reset on hyper's side never keeps the
    last good list. Seen: hyper frames the body otherwise (`Content-Length` + `Transfer-Encoding: identity`, or
    `chunked` then `gzip` headers: hyper reads to EOF, http.client by length / chunks) and waits on a kept-open
    connection until its socket timeout.

  Head refusals (deny side, recorded): when hyper refuses a head http.client accepts, the fetch ends RustOnly at
  the head, and the body is never judged — also where http.client would only fail later, in the body (a
  Shared outcome for urllib: it keeps the last good list). Rust is then not ready where Python stays ready on
  its older list: stricter, never looser.

  A 3xx (Task 9b) is decided at its head: http.client and hyper both read the status, so it is Shared
  `HTTPError` whatever its body or framing (a head hyper refuses stays RustOnly, as above). The reason in
  HTTPError texts is the server's (http.client's `reason.strip()`).

  The audit of every way http.client / urllib refuse (or read differently) a GET answer, Python 3.15.2 (the
  production image: `int(length)` and `int(line, 16)` with int()'s whole grammar — sign, `0x`, `_`, Unicode
  whitespace, the 4300-digit limit; see "Python version"); "both"
  = Shared, "Rust" = RustOnly. Each row has a vector in `tests/vectors/http_client.json` (name in brackets)
  served to urllib by `oracle_http.py` and to `fetch_with` by `answers_urllib_refuses_never_load`; ⚑ = the
  allow-side rows (urllib fails or reads another body, hyper at 54be4c89 loaded), red there first:

  | Condition (http.client) | Python | hyper | Rust now |
  |---|---|---|---|
  | status line > 65536 bytes with its end (`_MAXLINE`) [status_line_65537] ⚑ | LineTooLong | reads | Rust |
  | no byte before EOF [status_empty] | RemoteDisconnected | error | both |
  | line before the status line [status_leading_crlf] ⚑ | BadStatusLine | skips it | Rust |
  | version not `HTTP/` [status_not_http], `HTTP/2.0` [status_http2] | BadStatusLine / UnknownProtocol | error | both |
  | `HTTP/1.5`, `HTTP/0.9`, `+200`, `2_00`, two spaces, tabs [status_http15 …] | reads | error | Rust |
  | status < 100 or > 999 [status_099, status_1000] | BadStatusLine | error | both |
  | EOF inside the status line / head [status_eof_mid_*] | reads (empty body) | error | Rust |
  | non-2xx [status_404], every 3xx (Task 9b) [redirect_*] | HTTPError | — | both |
  | 1xx other than 100 [interim_103, interim_101] | HTTPError | skips / 101 final | both |
  | 100 interim heads [interim_100_x100] | got more than 100 interim responses | skips | both |
  | a 100 head's line > 65536 [interim_100_long_header] ⚑ | LineTooLong | reads | Rust |
  | a 100 head over 100 lines [interim_100_101_headers] | got more than 100 headers | error | both |
  | header line > 65536 [header_line_65537, header_line_70000] ⚑ | LineTooLong | reads (head < ~400 KiB) | Rust |
  | over 100 header lines [headers_101] | got more than 100 headers | error | both |
  | head over hyper's ~400 KiB [head_600k] | reads | error | Rust |
  | obs-fold, a name with a space, a non-header line, bare CR, NUL, empty name [header_*] | reads | error | Rust |
  | Content-Length short then EOF [cl_short] | reads the short body | error | Rust |
  | Content-Length not `[0-9]+` after `strip(' \t')` (`4, 4`, `+4`, `-1`, `0x4`, empty) [cl_*] ⚑ (`4, 4`) | reads to EOF | `4, 4` = 4 bytes; others error | Rust |
  | two Content-Length, first counts [cl_two_differ] | first | error | Rust |
  | Content-Length beyond u64 [cl_huge] | reads | error | Rust |
  | TE not exactly `chunked` (first header) [te_*] | raw bytes to EOF | decodes / error | Rust (undecided: hyper stops at the last chunk); `gzip` alone loads |
  | chunk size not `[0-9a-fA-F]+` after `;` cut and `rstrip()` (leading space, `0x`, `+`, `_`, empty) [chunk_*] | IncompleteRead | error | both |
  | chunk size `\x0b` / `\x0c` after it [chunk_trailing_vt] | reads | error | Rust |
  | chunk-size line > 65536 [chunk_size_line_65537] ⚑ | LineTooLong | reads (leading zeros) | Rust |
  | chunk extension > 16 KiB [chunk_ext_70000] | LineTooLong past 65536 | error at 16 KiB | Rust (undecided) |
  | LF-only chunk framing [chunk_lf_only] | IncompleteRead (the 2-byte toss eats `\n0`) | error | both |
  | 2 bytes after a chunk not CRLF [chunk_data_end_not_crlf] | reads (never checked) | error | Rust |
  | chunk short / no last chunk [chunk_short_data, chunk_no_last] | IncompleteRead | error | both |
  | size beyond u64 [chunk_huge_size] | IncompleteRead | error at the overflow | Rust (undecided) |
  | EOF instead of the trailer's end [chunk_last_no_trailer_end] | reads | error | Rust |
  | trailer line > 65536 [chunk_trailer_65537] | LineTooLong | error | Rust (hyper's trailer limit first) |
  | over 100 trailer lines [chunk_trailers_101] | got more than 100 trailers | error | both |
  | non-header trailer line [chunk_trailer_garbage] | reads | error | Rust |
  | framing after the 16 MiB read [chunk_16mib_then_garbage, chunk_over_16mib_split] | not read | not read | loads (same) |
  | a 3xx, whatever its body, framing, Location or connection [redirect_*, keep_open_redirect_*] (Task 9b; Task 9 followed them) | HTTPError | head read | both |
  | connection kept open (no close), framed alike [keep_open_status_ok, keep_open_te_chunked] | reads | reads | loads (same) |
  | kept open, `Content-Length` + `TE: identity` [keep_open_cl_te_identity] ⚑⁴ | reads by length | waits for EOF, times out | Rust |
  | kept open, `TE: chunked` then `TE: gzip` [keep_open_te_chunked_te_gzip] ⚑⁴ | decodes chunks (first header) | waits for EOF, times out | Rust |
  | kept open, no length [keep_open_cl_none] | TimeoutError | times out | both |

  ⚑⁴ = allow-side at 92f04f8d (Shared there: the last good list kept and still ready), red there first. The
  `keep_open` vectors are served without the half-close (`oracle_http.py`'s `_serve(keep_open=True)`).

  Not reachable from a GET answer: `ResponseNotReady`, `ImproperConnectionState`, HEAD handling; email's body
  parse of what follows a non-header line (compat32 only records defects, never raises, and http.client reads
  only the headers). Bounds of the port (deny side): an answer needing more than `CAPTURE_MAX` captured bytes to
  judge (e.g. 16 MiB of tiny chunks) is undecided, so RustOnly.

  Memory: worst case ≈ 50–70 MiB per fetch — the capture (up to 20 MiB, its `Vec` doubling to a 32 MiB
  allocation), hyper's body copy (up to 16 MiB) and `py_body`'s copy of the same body (16 MiB), plus hyper's
  buffers. Fetches run one after another (`refresh` loops the sources in order), so that is the peak, under
  group-gate's `mem_limit: 128m`. Real Vault CRLs are KBs.
- Every failure is classified (`FetchError`):
  - `Shared` — urllib fails too: connect errors (refused, unreachable, no such host, the 5 s connect timeout), a
    socket timeout / reset / abort / broken pipe where http.client hasn't finished that step either, every 3xx,
    a body that isn't a CRL or that `verify_crl` / `_check_order` refuses (`CrlRefused: …`, Task 9b), and every
    "both" row above. Python's behaviour: the last good list is kept (it stops counting an hour past its
    nextUpdate).
  - `RustOnly` — urllib would have read a list, or reads the answer differently: the "Rust" rows above, any other
    socket error kind, a URL hyper can't use, the 60 s cap on the whole fetch (urllib has none, ruling (c)), and a
    list Python accepts that this gate can't verify or hold (Task 9b deny-side classes below). The source is
    marked (`SourceState::rust_only_failure`): `ready` and every CA's `ready_for` are false — no certificate of
    either CA counts — until that list is read again (its serials still revoke; a later
    shared failure doesn't clear it); logged `group-gate: CRL fetch from <url> failed (<error>) where Python's
    urllib would have read it; no certificate counts until it is read again (<n> serials kept)` (Rust-only line).
    Deny-side class (proof bar B).
  - Remaining difference: a trickle never 5 s without a byte that takes over 60 s in all — urllib reads it, Rust
    stops at 60 s (Rust-only: not ready).
  - Proxies: Config refuses to start with `http_proxy` / `https_proxy` / `all_proxy` in any case set non-empty
    (ruling (a), start-up difference 5); `no_proxy` is irrelevant then.
- `run_forever`: an interval `Duration` can't hold (inf; Config refuses it, NaN is clamped to 1 s by `max`) logs
  `group-gate: the CRL refresh interval <v> can't be slept; the revocation lists stop refreshing` and ends the loop
  (Python: `time.sleep` raises and the thread dies) — the lists then go stale and stop counting.
- Logs: CA-file and CRL-fetch lines are Python's with the exception detail written by Rust (P5:
  `can't be used (<Type>: <msg>)` and `failed (<Type>: <msg>)` compare as `(<error>)`; the class is Python's where
  the vectors check it); the CRL-loaded, coverage WARNING and first-read lines are verbatim. Python's
  `CryptographyDeprecationWarning` (a non-positive serial) and `UserWarning` (a CN of 0 or > 64 characters) stderr
  lines are not reproduced (warnings, not log lines; no secret either way). No log line carries a certificate or CRL
  byte.
- **Re-vendoring cryptography-x509** (when the parser should follow a newer cryptography release, by hand: its pin
  `vendor/cryptography-x509.pin` is read only by `tests/lockstep.rs` — the Python gate's requirements.txt until
  plan Task 20 — so no Dependabot bump moves it; Dependabot's cargo entry ignores `asn1`, `asn1_derive`, `pem`):
  1. Download the new release's sdist from PyPI into an empty directory, check its sha256 against PyPI's, and unpack
     it there (never build or run anything in it).
  2. `diff -r <sdist>/src/rust/cryptography-x509 group-gate/vendor/cryptography-x509` to review upstream's changes;
     replace `src/` and the LICENSE files with the new ones (only `Cargo.toml` is ours).
  3. `vendor/cryptography-x509.pin`: the release and its sdist sha256. In the vendored `Cargo.toml`: the sdist URL / sha256 comment, `[package.metadata.lockstep]` (`cryptography`,
     `sdist-sha256`, and the `asn1` / `asn1_derive` / `pem` versions from the sdist's `Cargo.lock`), `version`,
     the `asn1` pin; in `group-gate/Cargo.toml` the `asn1` / `pem` pins; `cargo update -p asn1 -p pem --precise …`.
  4. `cargo test --locked`: every vector (fixed since plan Task 20 deleted `oracle.py`: a vector that changes is a
     behaviour change to review, never regenerated) and the lockstep test green; review `src/x509.rs` against the
     binding's changes (`src/rust/src/x509/`).
- `RevocationError` texts are exact: `cannot stat <path>: <str(OSError)>`, `cannot read <path>: …` (OSError via
  `policy::py_os_error`, `UnicodeDecodeError` with TextIOWrapper's chunk-relative position).
- Python behaviours ported as they are (review): a leaf's extensions are never parsed (a duplicate extension in a
  leaf still counts); a PrintableString vs UTF8String issuer differs for `verify_directly_issued_by` but `Name ==`
  says the two CAs are the same subject (both CAs then refused); explicit DER defaults (PSS salt 20, MGF-SHA1)
  fail to parse everywhere, as in cryptography.

### CRL authenticity / order / per-CA readiness notes (Task 9b, PR #165)

- Ported 1:1 (`crl::CrlCache::accept` = `CrlSource.refresh`'s steps in order: `load_crl`, `_crl_content`,
  `verify_crl` — the kind first (`not a delta CRL (no Delta CRL Indicator)` / `a delta CRL where a full CRL is
  expected`), then each configured CA whose subject is the issuer and whose key verifies (`signature doesn't verify
  with the CA '<issuer>'` / `issuer '<issuer>' is not a configured CA`) —, `_key_id`, the CRL Number, thisUpdate,
  `_check_order` (`issuer … is not this list's CA …`, `no CRL number after CRL number N`, `older CRL number a < b`,
  `older thisUpdate than the last accepted CRL`), the duplicate check (`the CA '…' already has a <kind> list at
  another URL`) and the delta's base against the full lists of the same CA key; then the state is saved). Every
  refusal is a failed fetch (`CrlRefused: <reason>`, Shared: the last good list is kept) logged with the fetch
  failure line verbatim. Signatures: ring + the vendored cryptography-x509, on the TBS bytes as written.
- **Readiness is per CA** (`CrlCache::ready_for(ca, now)`, `Revocation::crl_ready(method, …)` = `crl_ready(method)`):
  it reaches both places Python uses it — `certs::bound_cert_method` (a certificate counts only while its own CA
  is ready) and the handler's PRESENT-CERTIFICATE `crl_ready=` log (`handler.rs`). Nothing else read the old global
  readiness: `CrlCache::ready(now)` stays a diagnostic (tests), the gauges read `last_success` / `next_update` /
  `serials` as before.
- **Order state file** (`GATE_CRL_STATE_FILE`, default `/data/crl-order.json`, `Config::crl_state_file`; "" = in
  memory): read at start (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` with rustix, 1 MiB, UTF-8, `pyjson` with Python's
  `NaN` / `Infinity` constants; version `1`, `1.0` or `true`; Python's exception texts in the one WARNING `the CRL
  order state <path> is unreadable or corrupt (<Type>: <e>); starting fresh`, a directory's `[Errno 21] Is a
  directory: <fd>` with this process's fd), written after every refresh that changed it as `json.dumps(…,
  sort_keys=True)` byte for byte (`json_ascii`, `py_float_repr`; `<path>.tmp` 0640, fchmod, fsync, rename; a
  failure's WARNING `cannot save the CRL order state <path> (<err>); a restart won't know the lists' order` once per
  distinct error). `server::run` reads it before `listening on`; a state this gate can't use is a start refusal
  (start-up difference 6).
- Deny-side classes (proof bar B; each a `deny_side` scenario of `certs.json` `crl_refresh`, where the replay checks
  only that Rust never counts a CA Python doesn't, and that Rust does differ):
  1. Signatures ring doesn't verify but cryptography does: P-521, Ed25519 (and Ed448, DSA, other curves), ECDSA
     P-256 / P-384 with SHA-224 / SHA-512 / SHA3, RSA-PSS with salt ≠ hash length or an MGF1 hash ≠ the hash, RSA
     outside 2048–8192 bits or with an exponent outside 3 ≤ e < 2^33, RSA SHA-224 / SHA3
     [`ed25519_ca`, `p521_ca`, `ecdsa_sha512_signature`, `pss_salt_not_hash_length`, `pss_mgf_hash_differs`]:
     `CrlSignature::Unsupported` → RustOnly. Vault signs with P-256 / RSA ≥ 2048 and SHA-256: real lists verify.
     Both refuse alike (compared exactly): RSA SHA-1 (`cryptography` 51 has no SHA-1 signatures:
     `rsa_sha1_signature`) and PSS with explicitly encoded default parameters (a parse error in both:
     `pss_default_params_encoded`).
  2. A CRL with an extension this port doesn't parse as Python does (Issuing Distribution Point:
     `issuing_distribution_point`) → `PyExc` kind `Unsupported` → RustOnly.
  3. A CRL Number over 4300 decimal digits (`crl_number_over_4300_digits`): Python accepts it, then
     `_state_doc`'s `json.dumps` raises and its refresh thread dies (no list refreshes again); Rust refuses that list
     (RustOnly).
  4. Any RustOnly failure makes NO CA ready (`ready_for` is false while any list has `rust_only_failure`), not only
     the list's own CA: stricter than needed, never looser.
  5. A state file Python reads that Rust can't hold — a lone surrogate in a string (`state_file_lone_surrogate`),
     and the documents that crash Python at import (`KeyError: 'number'` for a matched entry without `number`,
     `OverflowError` for an int `this_update` beyond a float: `state_file_crashes_python`): Rust refuses to start;
     nesting deeper than `pyjson`'s 127 levels: one WARNING and a fresh order (start-up difference 6).
  6. A configured CA whose key this gate doesn't read for CRLs (`crl_key_id` None): never ready, and a list it would
     sign is RustOnly.
- Redirects: Task 9's redirect following is removed (`fetch_following`, `join_redirect`, `RedirectTarget`); a 3xx
  is Shared `HTTPError: HTTP Error <code>: <reason>`. urllib's refused-scheme text is longer (`… - Redirection to url
  '<url>' is not allowed`, `redirect_scheme_not_allowed`): P5.
- Tests: `tests/crl_refresh.rs` replays every scenario step (CA files, state files, new, refresh with the
  oracle's answers, ready, coverage) and the 596 mutations; `tests/common/mod.rs` `ready_cache` gives the handler,
  certs and replay tests per-CA-ready caches; `tests/replay.rs` rebuilds each recorded cache from
  `ready_yubikey` / `ready_browser` (recorded quietly, without warming the gate's CA cache) and reads the suite's
  `ReadyCrl` stub's `ready_for(None) = True` as the real cache's False (`stub_ready`, log lines only).

### session / identity headers / step-up notes (Task 10)

- What PyJWT 2.15.1 still refuses with `verify_signature: False` (each → `{}`; the module doc of `src/session.rs`
  lists them in order): fewer than two `.` (more fall into the payload segment, which then fails the alphabet); per
  segment more than two trailing `=`, any `=` with a length not a multiple of 4, a character outside
  `[A-Za-z0-9_-]` (`+`, `/`, whitespace, non-ASCII: the token is `str.encode("utf-8")`ed), a length 1 mod 4, stray
  trailing bits (decode + re-encode must give the same text); a header that isn't a JSON object (json.loads of the
  bytes), a non-str `kid`, a `crit` that isn't a non-empty list of `"b64"` with `b64` present, `b64: false` (always
  refused on this path: non-empty payload segment, or `crit` without `b64`, or no `detached_payload`); a payload that
  isn't a JSON object. `alg` is never read (missing, `none`, null, any value pass) and no claim is validated
  (`exp` / `nbf` / `iat` / `aud` / `iss` / `sub` / `jti` checks are all off with `verify_signature` off). Every
  exception of that path is a `PyJWTError` (none escapes to the handler).
- `json.loads(bytes)`: encoding by `detect_encoding` (a UTF-16 / UTF-32 payload with or without BOM is read; a UTF-8
  BOM is skipped; no str-path BOM check), `surrogatepass` (UTF-8 `ED A0..BF xx`, UTF-16 lone units, UTF-32 surrogate
  units pass into the str). Rust replaces each surrogate (raw or `\uXXXX`-escaped) by U+FFFD and flags it: the scanner
  treats U+FFFD like any other non-structural character, so acceptance and shape are Python's.
- Rule (fix round 1 ruling): whenever the header or the payload JSON is one json.loads accepts and this gate can't
  hold — NaN / Infinity, a lone surrogate (raw `surrogatepass` bytes or a `\uXXXX` escape), nesting past 127 —
  the answer is `Err(ClaimsUnreadable)`, whatever its top-level type and its encoding (UTF-8 with or without BOM,
  UTF-16 / UTF-32 LE / BE with or without BOM, leading whitespace). Nothing is decided from the raw bytes (fix round
  1: a "starts with `{`" test on the raw bytes turned BOM / UTF-16 / UTF-32 / whitespace-led documents with NaN next
  to `act` / `pc_imp` into `Ok({})` — an impersonated token served as the plain user). The header is read when
  PyJWT reads it (after the dot and base64 checks); the payload only once the header, segments, `kid` / `crit` /
  `b64` passed, like PyJWT. **The server task must deny on Err** (both callers: `_impersonation_state` and the
  claims read for `amr` / `preferred_username` / `sid`), recorded Rust-only.
- Difference (deny side, the pyjson class): where Python returns claims this gate can't hold, Rust's Err is the only
  safe answer (253 vectors). Recorded deny-side classes where Rust is Err and Python is not: (a) a non-object
  header / payload holding such a value (Python `{}`: "must be a json object"); (b) an unreadable header whose token
  Python refuses later (`kid` / `crit` / `b64`, a bad payload / crypto segment: Python `{}`) or serves (only the
  header unreadable: Python claims this gate could hold); (c) the value sits only in an overwritten duplicate key
  (`{"z": NaN, "z": 1}`: Python's dict never holds it; pyjson's scan sees it). 509 of 3047 vectors (the oracle's
  `rust_err` flag computes all of it over every pair, duplicates included); differential fuzz of two more seeds ×
  40 000 mutations (82 094 tokens): 0 allow-side, 0 other differences, 1823 deny-side.
  `unreadable_json_is_err_under_every_encoding` (NaN, ±Infinity, `\ud800`, depth 130 × ten encodings × leading
  whitespace, header and payload, objects next to valid `act` / `pc_imp` and arrays; a raw surrogate behind a BOM)
  and `unreadable_claims_with_impersonation_deny`. The production Python (3.15.2) raises `RecursionError` past 7015
  levels in a handler thread, which PyJWT turns into DecodeError (→ `{}`, no claims); a 64 KiB header block (R6)
  holds such a token, so that branch is reachable there. This gate refuses past 127 (`ClaimsUnreadable`, deny)
  both below and above Python's limit (`tests/depth.rs`, "JSON nesting depth").
- `ClaimsUnreadable` carries no token text (`jwt_payload_secret_never_logged`).
- `stepup_url` takes `domain` (Python's `DOMAIN` global); `return_path` / `stepup_url` paths are the latin-1 str
  Python sees; `quote_plus` encodes UTF-8 bytes like `urlencode`.
- Headers: `session_username` / `identity_headers` / `signout_refusal` read the list documented in
  `public_guard.rs` (`get` = first match by `str.lower()`ed name, `get_all` = all); values are returned unchanged
  (latin-1 chars), `strip()` / `lower()` are `py_strip` / `py_lower`.

### pages notes (Task 11)

- Every `render_*` returns the `str` Python builds; the handler sends `page.encode()` = the String's UTF-8 bytes
  (no surrogate can be in a Rust `str`; Python's pages hold none either: every input is a header's latin-1 str, a
  constant, or a pyjson-held value). `pages.json` stores the bytes (base64); since the plan-10a restyle
  `pages_show_the_same` compares them by projection (`tests/common/html_view.rs`: what a page shows), printing the
  first difference in what the page shows.
- One escaper: `html.escape(v, quote=True)`; Python's `html.escape(text)` defaults to `quote=True`, so every escape
  site is the same function (hrefs included: no `urllib.parse.quote` anywhere in the pages; no script blocks, no
  JSON in pages). Unescaped interpolations are exactly Python's: constants, `{k}` / `{t}` of the fixed nav and
  admin lists, `banner` (render_banner's HTML), `body_html` of `_deny`, the page's own sub-parts.
- The CSPs hash the style bytes with sha256 (`ring::digest`); the sheets are byte copies (Rust literals; each
  compared with Python's in the test, and the CSP strings too, per domain).
- Python `str(v)` of a portal field (`label`, `description`, `note`, `name` / `id` may be any JSON value) =
  `py_repr_value` for non-strings (ints printed from pyjson's canonical text, floats `py_float_repr`); `x or default`
  uses Python truthiness (`0`, `0.0`, `""`, `[]`, `{}`, `false`, `null` are falsy). `icon[:4]` = the first 4 code
  points.
- Python exceptions the pages raise → `Err(PageError::{KeyError, TypeError})`; the server task answers
  them as it answers a handler exception (R8: 500): `render_portal` (a truthy number / `true` as `urls` →
  TypeError), `app_name` (the same TypeError), `render_stepup_page` / `render_certificate_page` (KeyError for a
  method without words). urlsplit's ValueError is caught by `_safe_url` (since PR #166: the link is dropped, the
  portal renders) and by `app_name`, as in Python; `PageError::ValueError` is gone.
- `render_needs_page` takes `now` (Python reads `time.time()` for the impersonated form's banner); the oracle pins
  `time.time` to the vectors' clock.
- `render_banner` takes the validated `ImpSession` (typed fields; Python's checks on `None` / non-str / bool
  `until` are unreachable from it, its name / reason checks are kept). Minutes = `max(1, ceil((until - now) / 60))`
  printed as Python's int, exactly (big ints via `num_bigint`). Difference (deny side, unreachable): a non-finite
  `until` / `now` (Python: `math.ceil` raises → handler exception) returns `""`, which the caller denies.
- `urlsplit` (CPython 3.15.2) ported for what the pages read. `_checknetloc`'s NFKC test is reduced to a 19-code-point
  table: with `@ : # ?` removed, NFKC of a netloc contains `/ ? # @ :` exactly when one of its characters' NFKC
  forms does (composition never produces or absorbs those ASCII characters), and `unicodedata.normalize` of each
  character is pinned by `pages.json` (`nfkc_netloc_chars`, Unicode 17.0.0). A Python whose `unicodedata` changed
  regenerated the table (`oracle.py --check` failed first; both deleted in plan Task 20: the table is fixed data). Bracketed hosts: IPvFuture `v<hex>.<any>` or an IPv6
  address (`pyipaddress::is_ipv6_address`, CPython's `_ip_int_from_string` checks; an IPv4 address in brackets is a
  ValueError). `.hostname` lowercases with `py_lower`; `app_name` lowers it again, as Python does (`_safe_url` reads
  `.netloc` instead since PR #166; its kept hosts are ASCII, so the NFKC table no longer decides a kept link —
  `urlsplit` still runs first there, as in Python).
- Seams for the server task: `render_portal(…, DOMAIN, …)` (its `_safe_url` uses `DOMAIN` = the `domain` argument,
  `DOMAIN_OK` = `valid_hostname(domain)`), `app_name(load_portal_apps(path).0.as_deref(), host)`; the CSP header
  values come from `portal_csp(Config::domain)` / `signin_csp()` / `signout_csp(Config::domain)` /
  `signed_out_csp()` (Python computes them once at import; compute once at start-up too).
- Inherited difference (Task 5, not new): a portal file holding something pyjson refuses (a lone surrogate escape,
  NaN / Infinity) gives `apps` None in Rust ("The app list is not available yet.", `app_name` = the host) where
  Python loads it and then may fail encoding the page (a lone surrogate) or print `nan` / `inf`. Display only: no
  access decision reads the portal file.

### opened log / log port notes (Task 12)

- Threads: one std writer thread `opened-log` on `mpsc::sync_channel(QUEUE_MAX = 1000)` — one line in flight
  plus 1000 waiting, the same as Python's `queue.Queue(1000)` + its writer — and `record` only `try_send`s.
  Full queue = the line dropped and counted (`group_gate_opened_log_failures_total`), as Python's `put_nowait`
  `queue.Full`. Under normal load the written entries are exactly Python's. Python starts its writer lazily
  on the first record; Rust starts it in `start` (no observable difference).
- Dedup = Python's: key (the cleaned session, the lowercased cut host); an LRU of 10000 (`move_to_end` on a hit,
  insert keeps an existing key's place); a queued key is pending and isn't queued again; remembered only after
  its line is written (a failed write is retried on a later request). No reset at midnight (a pair seen on day 1
  isn't logged again on day 2), nothing kept across a restart (a new process logs every pair again).
- `flush(timeout)` waits on a condvar for the count of unfinished entries (incremented before `try_send`).
- Lines: byte-equal to `json.dumps(ensure_ascii=False, separators=(",", ":"))` in Python's field order; the
  `_log_field` cuts in code points. Lone surrogates can't reach `record` (Rust `str`; Task 10's ruling).
- Writes: `O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC` 0640, one write; the dir mkdir 2770 +
  lstat + lchown + chmod; generation files `.<day>.gen` (32 lowercase hex) only with `generation` (the log
  port on), as Python's `generation=` argument. Reads and prunes go through the directory's fd
  (`rustix` openat / statat / unlinkat — new dependency, safe wrappers, no `unsafe`; features `fs` + `std` only,
  the tests' `getgid` takes `process` from a dev-dependency entry).
- Error texts are Python's `OSError` str (`policy::py_os_error_name` / `py_os_error`). Rust-only texts: a
  panicking writer / prune counts as `RuntimeError: the opened log writer panicked` / `opened log prune
  failed (RuntimeError: prune panicked)` (Python has no panic; its unexpected exceptions print their own text).
  The prune "is not a directory" line for a symlinked directory approximates the errno text (vectors were made on
  macOS; errno-sensitive texts aren't pinned). `os.listdir(dfd)`'s OSError names the descriptor as an int
  (`PermissionError: [Errno 13] Permission denied: 3`, printed by `prune_forever`'s "opened log prune failed"
  line); Rust prints the same format with its own descriptor number. The number is the process's and differs
  between the two, so a harness comparing these lines must replace the trailing `: <digits>` with a placeholder
  (none pins one today: a listdir failure on an fd that opened as a directory needs an I/O error).
- EINTR: every single `os.write` / `os.read` (the line, the generation token, the gen file read, the cursor's
  one-byte check) is retried on EINTR (PEP 475, `retry_eintr`); the log port's `sendall` likewise.
- Serving lines: acceptance uses pyjson (`json.loads` equivalent) and Python's LINE_HEAD_RE / `_unix`; a line
  whose time `_unix` can't read answers 500 as Python's ValueError does.
- HTTP: http.server's HTTP/1.0 behaviour byte for byte (status line, `Date`, headers, HTTP/0.9 body-only,
  HEAD without a body, `send_error`'s HTML for 400 / 414 / 431 / 505, 405 + `Allow: GET` for every other method,
  urlsplit ValueError = connection closed without an answer, 4 connections then close, 30 s whole-request
  deadline, 10 s socket timeout, the read lock with a timeout → 503 `busy`). **One difference: no `Server`
  header** (ruling R7); the vectors strip `Server` / `Date` and the tests assert Rust sends no `Server`.
- The read lock (`_LOG_READ_LOCK`) is held from the read until the answer is written (fix round 1): `do_get`
  hands its guard to `connection`, which drops it after `send_all`. So at most one answer (≤ 4 MiB) is in
  memory, and a second GET waits `deadline − now` for it as Python's `acquire(timeout=…)` does.
  `send_all` = `sendall` with the socket timeout bounding the whole call (CPython ≥ 3.5); Python sends the
  headers and the body in two sendalls, each with its own 10 s, Rust both in one — a slow reader can hold the
  lock up to 10 s less in Rust; both are bounded by the 30 s deadline. When a waiting GET's deadline comes, its
  lock timeout and its deadline timer's shutdown fall on the same instant: in Python as in Rust either the
  busy 503 or nothing reaches the client (measured with group-gate.py: 5 of 6 rounds nothing). Tests:
  `second_request_busy_while_first_answer_unread` (never served while the first answer is unread, answered at
  its deadline, served once the first client is gone) and the unit test `busy_answer_while_the_lock_is_held`
  (the busy answer's exact bytes; the guard handed out).
- Python's `fromisoformat` quirks kept: hour 24 rolls over to the next day, `$` matches before a final `\n`,
  `\d` takes Unicode digits where fromisoformat then refuses them. Year 0: refused, except `0000-12-31T24:00:00`
  (any offset, any fraction), which CPython checks only after the roll and so accepts as 0001-01-01T00:00:00
  (fix round 1; `log_query` then refuses an offset that puts the UTC time in year 0, as Python's `astimezone`
  OverflowError does). In `opened_log.json`'s rfc3339 and log_query cases.
- Tests: the process's own gid stands in for 10001 (as Python's tests pass `gid=os.getgid()`); the mode / gid
  assertions use it. `unwritable_dir_counts_failure_without_blocking` skips as root.
- `OpenedLog::start` takes `generation` and a `LogSink` (log line printer, `stdout_log()` in production) beyond
  the brief's `(dir, gid, prune_days, metrics)`: Python's constructor has `generation`, and the tests capture the
  printed lines.
- Seams for the server task (Task 14): `_record_opened` (`log_session_id` from `session`, `seen` before building
  the entry, `app_name` from `pages`), the start-up prints for the log port / pruning, and `LogServer::serve` on
  `Config::log_port_number()` with `OpenedLog`'s `generation = true` then.

### server / handler / Decision notes (Task 14)

- `Decision` = `Allow { headers }`, `Page { status, headers, body }` (every deny / step-up / static page: Python
  never sends 3xx, so no `Redirect` variant), `Plain { status, content_type, body }` (healthz, metrics, 501) and
  `Internal { endpoint }` (a path Python answers with an exception: `Raised` = Crash, PageError, ClaimsOverflow,
  NotStepupMethod, urlsplit ValueError, a header value above U+00FF on the way out). `Internal` is answered as
  R8: 500 `internal error\n` text/plain; charset=utf-8, `group_gate_panics_total` +1, the log line
  `group-gate: ERROR: request handler panicked (<endpoint>)` — never the panic or error text. A real panic in
  `decide` (caught by `catch_unwind`, the panic hook silent on handler threads) is answered the same way. Never
  an allow.
- Deny-side classes (Rust denies where Python wouldn't decide the same way):
  - **Duplicate `X-Auth-Request-Preferred-Username`** — Python's `self.headers.get` takes the first copy and
    ALLOWS (probe: 200, `X-Forwarded-User` = the first). Rust denies 403 reason `unauthenticated`, log
    `DENIED host=<host> reason=more than one X-Auth-Request-Preferred-Username` (in `do_get` after the
    no-username check, in `portal` after the empty-user check). **User ruling: keep the deny.** Vector: two
    headers `bob`, `alice` on `/` and `/portal` → 403 (test `duplicate_username_header_denies`).
  - **A username that isn't UTF-8** (its bytes on the wire, e.g. `b"b\xe9b"`) — Python decodes it as latin-1
    (`béb`) and allows with the rules for that name, echoing the same bytes. Rust denies 403 reason
    `unauthenticated`, log `DENIED host=<host> reason=X-Auth-Request-Preferred-Username is not UTF-8` (same
    place as the duplicate check). **User ruling.** A UTF-8 non-ASCII name is still Python's latin-1 text
    (`b"b\xc3\xa9b"` → `bÃ©b`, allowed). Test `non_utf8_username_denies`.
  - `claims_unreadable` (an access token whose JSON Rust can't hold, Task 10): 403 reason `claims_unreadable`,
    log `... reason=access token claims unreadable`.
  - `attributes_unreadable` in `allow` (Task 8's `Err(AttributesUnreadable)`): deny reason
    `attributes_unreadable`, log `... reason=user attributes unreadable (every signed-in request is denied)`.
- `needs-stronger` / set-up log lines print Python's sets in a canonical sorted order (`{'a', 'b'}`, `set()`):
  Python's set order is hash order (random per process), so the differential harness must compare them as sets.
- `DOMAIN_OK` branches are dropped: `Config` refuses to start without a valid domain.
- Server limits (R6), pinned by `r6_limits_are_the_rulings`:
  - 1024 connections; one more is closed at once without an answer (`r6_connection_cap`, run with a cap of 4).
  - A request head must arrive within 10 s (`r6_header_read_timeout`, the real 10 s).
  - Head ≤ 64 KiB (`max_header_size` + `max_buf_size`), ≤ 100 headers.
  - Title-case answer header names. Request bodies are never read.
  - One request per connection (keep-alive off, like Python's HTTP/1.0 server).
  - Known cost of the cap (Python's server has none): while 1024 idle connections are held, `/healthz`, and so
    the R2 healthcheck, is refused until the head deadline frees them (≤ 10 s).
- Request headers reach `decide` as Python's `http.client` reads them (review Important 2):
  - Names as written on the wire, so `reason=credential header Authorization` and `x-API-key` log byte for byte.
  - Values with the leading spaces / tabs dropped and the trailing ones kept, in wire order.
  - How: hyper lowercases names and trims values, so `server::HeadTee` keeps the connection's first bytes, and
    `raw_header_lines` reads the head hyper accepted.
  - What hyper parsed must be what that head holds (same names, same count). Anything else is answered as R8
    (500, counted, logged), never decided on other headers.
  - Tests: `header_names_and_values_as_written`, `credential_header_logged_as_written`,
    `raw_header_lines_check_against_hyper`.
- Framing differences from Python's HTTP/1.0 server (the harness must ignore them):
  - the HTTP/1.1 status line;
  - `Content-Length` always sent;
  - no `Server` header (R7);
  - the 501 reason phrase.
- Deny-side classes of the server (from the review's differential run of 32,780 requests). In each, Python
  serves the request and Rust (hyper) answers 400 or closes, so none is an allow:
  - a folded header line (obs-fold);
  - `Name : value` (space before the colon);
  - NUL / DEL / other control bytes in a header value;
  - a double space or a latin-1 byte in the request line, or a method that isn't a token;
  - HTTP/0.9 and HTTP/2.0 request lines;
  - origin-less targets (`GET auth/vpn`, `GET *`).
  
  Over 100 headers or an oversized head is 431 on both sides.
- Deny-side windows of JSON nesting (details: "JSON nesting depth"; Python's limit is ~7000, host-dependent):
  a document nested 128..Python's limit, valid or invalid, is refused by `pyjson` (policy / attributes / token
  denied, vpn.json / impersonation.json none) where Python reads it or, invalid, takes its ValueError path (the
  attributes' "ignoring corrupt" allow); the log port fails a read 500 on a line nested 4097..Python's limit; the
  portal shows no apps for a valid portal-apps.json nested 128..4096 and fails its page / the needs-stronger page /
  the opened record on one nested 4097..Python's limit. Past Python's limit both fail every one of these.
- R8 also covers the two places no decider runs: a raw head that doesn't match, and a lost blocking task
  (review Minor 2). Both use the same counter and line.
- `_record_opened`'s failure line is Python's `({type(e).__name__}: {e})`. `pages::app_name_failure` gives
  `TypeError: '<int|bool|float>' object is not iterable` (review Minor 3; test
  `opened_log_app_name_failure_logged_like_python`).
- Start-up (`server::run`) prints Python's lines in Python's order (listening, the static map `repr`, revocation
  with the refresh as `:g`, the CRL WARNING, the certificate kinds, the pruning line); the CRL refresh runs on its
  own thread with `warn_crl_coverage` as the first-read hook; the log port's `LogServer` starts when
  `GATE_LOG_PORT` is set.
- Subcommands: `healthcheck` (GET 127.0.0.1:8080/healthz, 3 s, exit 0 on 200 else 1), `policy-version` (`7`),
  `policy-check <file>` (R12: the version as `print` shows it, `None`, `missing`, `unreadable`; a document pyjson
  can't hold is `unreadable`); anything else: the usage on stderr, exit 2.
- Differential check (scratch, not in CI): 6698 requests through the Python gate and the Rust binary (hosts /
  users / amr / groups / URIs, portal, `/auth/vpn`, the public guard incl. `/vpn`, the sign-out guard, static
  pages, certificate headers incl. the fixture leaves, garbage and a revoked file, impersonation claim shapes):
  0 differences in status, headers (minus the framing ones above) and bodies; 7214 log lines identical. Not
  covered there: CRL-ready certificate binding over the wire (covered by the RevocationGateTest ports and
  `yubikey_cert_needs_bound_cert` in `tests/handler.rs`), VPN-only hosts with a vpn.json and a live
  impersonation (both in the completion round's run below and in `tests/replay.rs`).
- **The Python suite, replayed** (`tests/replay.rs`, completion round). `tests/gate_diff/record_requests.py`
  runs all of `tests/test_group_gate.py` with `Handler.do_GET` wrapped. It writes `tests/vectors/requests.json`
  (~8 MB; not deterministic, so regenerate it and never byte-compare it).
  - What is recorded for every request (3149 of them, from 587 tests including inherited runs):
    - the request, and `time.time()` as the clock;
    - every file the gate reads (content, and an identity digest of path / inode / mtime / size), the CRL
      cache state, the core VPN mode, and the test's clears of `_IMP_CACHE` / `_VPN_MODE_WARNED`;
    - Python's answer: status, headers, body sha256, the lines printed on the request's thread, and the
      counter deltas.
  - What is recorded besides requests:
    - The lines a test's own direct gate call printed (`event: print`). The replay warms the same cache:
      impersonation file, CA file, VPN-mode warning.
    - Requests made while the test had `DOMAIN_OK` patched off (2). Rust refuses to start with that domain,
      so the replay skips them.
  - The replay rebuilds that state on one `State`, in order. Files are rewritten only when their identity
    changes, and a chmod is made in place. It compares, exactly:
    - status, headers (minus `Date` / `Server` / `Connection` / `Content-Length`), body sha256;
    - log lines (paths as `{policy}` …; Python's hash-ordered set literals sorted; the opened log's writer
      lines excluded);
    - counter deltas (the opened-log and CRL-fetch failure counters excluded: other threads move them);
    - the gauge lines on `/metrics`.
  - Result: 0 differences. A mutation check (one status, log line, counter, body and header changed in the
    vectors) makes it fail on exactly those five requests.
  - Rust-only refusals (`ALLOWED`): none needed, because the suite sends no duplicate or non-UTF-8 username.
  - Two Python tests have environment-dependent failures and are tolerated by the recorder:
    `test_log_port_connection_cap` (macOS resets the fifth connection) and `test_signin_unavailable_page` (it
    compares with a sibling keycloak checkout). Their gate requests are still recorded.

## Error type

`Config::from_env(get: &dyn Fn(&str) -> Option<OsString>, names: &[OsString]) -> Result<Config, ConfigError>`
(`names` = every variable name in the environment, for the proxy check; `from_process_env` passes `vars_os()`'s),
`ConfigError::{Import(ImportError), Startup(StartupProblem)}`:

- `ImportError(text)`: printed as is. Python's import-time `SystemExit` texts
  (`group-gate: GATE_CORE_SUBNETS entry '…' is not an IPv4 network — refusing to start`,
  `group-gate: GATE_VPN_MODE must be apps, admin or server`,
  `group-gate: GATE_VPN_PUBLIC_ENROL must be true or false`) and the Rust-only refusals below.
- `StartupProblem(text)`: `startup_problem()`'s exact text; printed
  `group-gate: <text> — refusing to start` (`ConfigError`'s `Display`).

Order = Python's: `GATE_PORT`, `GATE_OPENED_GID`, `GATE_CRL_REFRESH_SECONDS`,
`_reserved_nets`, `vpn_mode_from_env`, `startup_problem()`. The Rust-only refusals of values read (start-up
differences 1, 4 and 5 below) run after all of them, so whenever Python refuses an environment whose values are
all UTF-8, Rust refuses with Python's text (combined-failure vectors in `startup.json`). Two refusals don't follow
that order: a value that isn't UTF-8 (difference 2) is refused when its variable is read, so it can come before a
Python refusal of a later variable (both refuse to start; the text differs), and the CRL order state (difference 6)
is read after every variable check, when the CRL cache is built.

## Start-up differences (Rust refuses, or starts with a fresh CRL order where Python dies; item 6)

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
4. **I5: pathological values Python accepts — Rust-only refusal (ruling)**:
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
5. **Proxy variables** (ruling (a), Task 9 fix rounds 1–2): any variable whose name `getproxies_environment`
   reads as the `http`, `https` or `all` proxy — `len > 5`, `name[-6] == "_"`, `name[-5:].lower() == "proxy"`,
   `name[:-6].lower()` the scheme (`config::proxy_scheme`), so any case: `Http_Proxy`, `hTTPS_pROXY` — set non-empty
   (checked for presence only: never decoded or printed, a proxy URL can carry a password) → `ERROR: <NAME>: is set,
   but group-gate fetches its CRLs without a proxy (Python's urllib would use it): unset it`, after every other
   check. Python sends its CRL fetches through the proxy. Tests `proxy_environment_refused`,
   `proxy_names_in_any_case_refused`.
6. **The CRL order state file** (`GATE_CRL_STATE_FILE`, Task 9b): a document Python reads but this gate can't
   hold (a lone surrogate in a string) or one that kills Python at import (`KeyError: 'number'` for a matched
   entry without it, `OverflowError` for an int `this_update` beyond a float) →
   `group-gate: the CRL order state <path> can't be used (<why>) — refusing to start` on stderr, exit 1, before
   `listening on`. Every other unreadable / corrupt state is Python's one WARNING and a fresh start. Scenarios
   `state_file_lone_surrogate`, `state_file_crashes_python` (`certs.json` `crl_refresh`).
   Nesting past 127 levels (`pyjson::MAX_DEPTH`) is not a refusal (integration review M5): one WARNING
   `group-gate: WARNING the CRL order state <path> is unreadable or corrupt (nesting deeper than 127 levels[ before
   a JSON syntax error]); starting fresh` and a fresh order, as Python's for a document of the wrong shape. Where
   Python would still have loaded the order (a valid entry with a deep extra value) or died at import
   (`RecursionError` past its own stack), this gate starts with a fresh order instead: accepted, the file is the
   gate's own, a restore drops it anyway, and refusing to start would take every sign-in down. Test
   `state_file_nested_past_127_levels_warns_and_starts_fresh` (`tests/crl_refresh.rs`).

## Notes for later tasks

- `Config::crl_refresh_seconds` is Python's raw value; `CrlCache::new` clamps it with `max(v, 1.0)` (Task 9).
- Task 9 seams for the server task: one `CaFiles` (paths `GATE_YUBIKEY_CA_FILE` / `GATE_BROWSER_CA_FILE` as
  `CaPaths`), one `RevokedFile` (`GATE_REVOKED_FILE`) and `CrlCache::from_config` (None without lists); `run_forever`
  on its own tokio task with `warn_crl_coverage` as `on_first_read`; requests build a `Revocation` and only read.
  Handler `_request_cert_serials` / `_cert_ok` (4236–4252) and the revocation block of `do_GET` are not ported here;
  every `Err(Crash)` must be answered as Python's handler answers an exception, `Err(RevocationError)` as Python's
  `except RevocationError` (fail closed).
- `Config::log_port` / `opened_prune_days` keep the stripped text (log lines print it, e.g. `08091`);
  `log_port_number()` / `opened_prune_days_number()` give `int()`.
- Env reads outside lines 226–345 (`GATE_MAP`, `GATE_PORTAL_FILE`) belong to their tasks;
  `GATE_ATTRIBUTES_FILE`, `GATE_VPN_FILE`, `GATE_IMPERSONATION_FILE` are in `Config` (Task 8).
- Task 8 seams for the server task: `AttributesLoader` / `VpnLoader` / `ImpersonationLoader` are built once from
  `Config`'s paths; `Err(AttributesUnreadable)` and `Err(ClaimsOverflow)` must deny; `VpnGate` is built from
  `Config::domain`, `vpn_mode`, `vpn_public_enrol`; `load_vpn_file` takes `Config::vpn_reserved`.
- Task 10 seams for the server task: `decode_jwt_payload(header(headers, "X-Forwarded-Access-Token"))`;
  `Err(ClaimsUnreadable)` must DENY the request (never treated as `{}`); `impersonation_claims` takes its `PyMap`;
  `stepup_url(Config::domain, …)`; no username (`session_username` = "") denies as Python does.
- Lone surrogates can appear in Python strings (surrogateescape) but never in a Rust `str`;
  config refuses non-UTF-8 values, so `py_repr_str` never needs them.

## Python version

(History: the oracle and its image were deleted in plan Task 20; the vectors stay fitted to 3.15.2.)

The authority is the interpreter the port was fitted to: the Python gate's production FROM at the time,
kept frozen in the oracle's `tests/gate_diff/python/Dockerfile`
(`python:3.15.2-alpine3.24@sha256:0f9552bb…`, musl; Dependabot ignores it there), never a developer venv (Task 15
fix round 1, C1). Every
vector in `tests/vectors/` and the generated tables (`src/pyprintable.rs`, `src/pyunicode_tables.rs`) are generated
in that image, and until plan Task 20 CI ran `oracle.py --check` and `tests/test_group_gate.py` in it (the `gate-diff`
job, `.github/ci/unit-tests-group-gate.sh`; all deleted). What the move from the 3.15.3 venv changed, each fixed here:
- **`http.client`'s integer grammar** (CRL fetches): 3.15.2 reads `Content-Length` with a plain `int()` and a chunk
  size with `int(line, 16)` — signs, `0x` / `0X`, underscores, Unicode whitespace around the digits (via
  `str.strip` after latin-1), the 4300-digit limit (underscores excluded). A negative length is ignored (read to the
  close); a chunk size of exactly −1 reads to the end and fails `IncompleteRead` with everything read, any other
  negative one fails `ValueError: read length must be non-negative or -1`. `pyhttp::content_length` /
  `chunk_size` (on `pynum::py_int` / `py_int_hex`); `http_client.json` gained the `cl_*` / `chunk_*` cases.
- **`datetime.fromisoformat` hour 24** (`parse_rfc3339`, the log port's `since` / `until`): 3.15.2 rolls
  `T24:00:00` over for day 0 to the month's last day (months 1–12; the minute / second / fraction check inside that
  branch), so `2026-03-00T24:00:00Z` is `2026-03-01T00:00:00Z`; then the date must be valid.
  `pydatetime::fromisoformat` and `log_server`'s copy (fitted on 8960 generated cases; `opened_log.json`'s day-0
  RFC texts).
- **ELOOP's text** differs between musl and macOS (`[Errno 40] Symbolic link loop` / `[Errno 62] Too many levels of
  symbolic links`): `tests/crl_refresh.rs` puts the host's text in place of the vectors' before comparing (the gate
  prints the OS text, as Python does on each host).
- **`RecursionError`** past ~7015 nesting levels on the gate's handler threads (the venv's limit was another): see
  "JSON nesting depth".
- **mtime granularity** in the request recorder: the replayed fixture tree writes a same-sized file with a new
  content in place when only its sha changed (`tests/replay.rs`), as the recorder's coarse mtimes saw it.

### Accepted difference: main's Python gate on CPython 3.15.3 (controller ruling)

Main's Python gate ran CPython 3.15.3 since #171 (its base image bump), after the port, every vector, the
differential proof and the shadow run (server at 80b2900) were done on 3.15.2. The oracle stayed frozen at 3.15.2
(`tests/gate_diff/python/Dockerfile`, a Dependabot `ignore` for that directory's `python`) until plan Task 20
deleted it; pyhelper (no gate behaviour) follows Dependabot on its own. Against today's main:
- **`http.client`'s stricter Content-Length / chunk-size grammar** in 3.15.3 refuses some CRL responses from Vault
  that the Rust gate (3.15.2's grammar, above) reads: a sign, underscores, `0x`, Unicode whitespace around the
  digits. This is **allow-side against today's main**: where 3.15.3 fails the fetch, that CA isn't ready and its
  certificates are denied; Rust reads the same response, so the CA can be ready and they count. Accepted
  (controller ruling): the source is core's own Vault on an internal network, the list still counts only once
  issued and signed by its CA and not older than the last accepted one, so Rust reads only lists 3.15.2 read.
  Cost if wrong: a malformed-but-parseable CRL response from Vault is read instead of counted as a failed fetch.
- The log port's `since` / `until` day-0 hour-24 case (`2026-03-00T24:00:00Z`): 3.15.3 refuses it, this gate
  reads it as 3.15.2 did (the next day's start). It bounds which opened-log lines the Hub's history query reads
  back and decides no request.
- The deeper JSON 3.15.3 reads (the 100 000-deep vectors): deny side for Rust, which refuses past 127 levels.

## JSON nesting depth

CPython's JSON scanner recurses on every `[` / `{`; past some depth it raises `RecursionError` on the way down —
for a valid document and for an invalid one alike, before it reaches the syntax error. Where depends on the
context's C stack (CPython 3.15.2's stack protection; the main thread, a plain thread, a `ThreadingHTTPServer`
handler thread) and on the host: about 7000 levels in the production image (handler 7015 on one host; the main
thread 7032 on a GitHub runner and 7048 on another host, same image), so it is never a vector.
`tests/gate_diff/oracle_depth.py` (deleted in plan Task 20) measured it on the machine it ran on and failed (so
`oracle.py --check` failed) unless every context's and parser's limit was at least `python_min_limit` = `PY_NESTING_FLOOR` + 1024 = 5120 and
below `far` = 30000. `tests/vectors/depth.json` then holds only machine-independent outcomes: per context, parser
(text, `object_pairs_hook`, bytes, the JWT path) and kind, at 126 / 127 / 128, 4095 / 4096 / 4097 and 30000, for
valid documents, invalid ones (truncated, a wrong closer at the end, a bad token at the bottom, truncated inside an
object value `{"users": [[[…`), and the portal loader (fix round 2, CI-2 / N1 / N3). `tests/depth.rs` checks them.
- `pyjson` (every document, every token, the CRL state): a valid document is refused past `MAX_DEPTH` = 127
  (`DEPTH_UNSUPPORTED`). A text `json.loads` refuses is refused as too deep (`DEPTH_INVALID_UNSUPPORTED`, "nesting
  deeper than 127 levels before a JSON syntax error") whenever the scan nested past 127 before its error, never
  with Python's syntax text: past Python's limit Python's error is RecursionError, which several loaders don't
  catch (fix round 2, N1 — before it, a truncated 8000-deep `user-attributes.json` gave Rust's "ignoring
  corrupt" 200 with identity headers where Python's handler failed). Up to 127 the error text is Python's exactly
  (the same prefix was scanned). So: below 128 both read / both give the same ValueError; 128 up to Python's
  limit Python reads (valid) or raises ValueError (invalid) and Rust refuses (deny side, the pyjson class); past it
  Python raises RecursionError and Rust refuses. The log and error texts say which (`pyjson::refusal_note`: "json.loads
  accepts it, this gate does not" / "json.loads refuses it too, past its own depth limit with RecursionError").
- Per site, what Python's RecursionError does and Rust's equal-or-stricter answer: the policy file (`load_policy_file`
  catches OSError / ValueError only: the request fails) → Rust's policy error, every request denied; attributes
  (`user_attribute_headers` catches OSError / ValueError / AttributesError only: the request fails) → Rust denies
  `user attributes unreadable` — also where Python's ValueError path would let the request through without attribute
  headers (invalid, 128..limit: deny side, the pyjson-document class); vpn.json / impersonation.json (Python catches
  any exception: no document) → Rust's `is invalid (… : <note>)` line, every VPN-only request denied / no
  impersonation; the access token (PyJWT turns RecursionError into DecodeError: `{}` claims) → `ClaimsUnreadable`
  (deny); the CRL order state (`_load_state` doesn't catch it: the start fails) → Rust warns once and starts
  with a fresh order ("Start-up differences" 6).
- The portal file (`load_portal_apps` catches OSError / ValueError only, fix round 2, N3): past Python's limit its
  RecursionError fails the portal page and the needs-stronger page (the handler's exception: R8's 500) and the
  opened record (`opened log failed (RecursionError: …)`, the failure counter). Rust: a scan nested deeper than
  `PY_NESTING_FLOOR` (4096), valid or not, is `PageError::RecursionError` at the same three sites; up to 4096 a file
  `pyjson` refuses shows no apps. Recorded deny-side windows (no access decision depends on the portal file): valid,
  128..4096: Python lists the apps, Rust none; valid, 4097..Python's limit: Rust fails the page (500) and skips the
  opened record where Python serves and records; past the limit both fail, but Python's failure line carries its
  host-dependent text (`Stack overflow (used 992 kB) while decoding a JSON array from a unicode string`) and Rust's
  says `maximum recursion depth exceeded`.
- The log port (opened-log lines; `_lines` catches only ValueError): for a valid record line only "json.loads accepts
  it" matters (the line is served as its bytes), so a line `pyjson` can't hold is still served, as Python serves it,
  up to `PY_NESTING_FLOOR` (4096) levels; an invalid one is no record (Python's ValueError) up to 4096. A scan that
  nests deeper than 4096 — valid or invalid (N3) — fails the query 500 (`RecursionError`), as Python's does past
  its limit. Between 4097 and Python's limit Rust answers 500 where Python serves the read (deny side: the Hub's
  sign-in history shows an error, nothing is let in). Vectors: `opened_log.json` layouts `depth_{4096, 4097, 30000}`
  and `invalid_{127, 128, 4096, 4097, 30000}` (`python_min_limit`, `far`, `rust_nesting_floor`; a layout past the
  floor must give the 30000 layout's answers).

## Oracle outputs

(History: `oracle.py` and its modules were deleted in plan Task 20; the outputs below are fixed vectors now.)

Generated in the production image only (the "Python version" section): with the checkout at `/w`,
`docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/w" -w /w <Dockerfile's FROM> sh -c 'python3 -m venv /tmp/v &&
/tmp/v/bin/pip install --require-hashes --only-binary=:all: -r group-gate/requirements.txt &&
/tmp/v/bin/python tests/gate_diff/oracle.py [name …]'` regenerates
(`metrics`, `py_repr`, `startup`, `pynum`, `ipv4`, `pyunicode`, `hosts`, `rules`, `policy`, `paths`, `public_guard`,
`attributes`, `vpn`, `impersonation`, `certs`, `http_client`, `session`, `pages`, `opened_log`, `depth`, `pki:<name>`,
`pyprintable`, `pyunicode_tables`; none = all); `oracle.py --check` compares every one byte for byte. `paths`
(`tests/gate_diff/oracle_paths.py`, seed 6006): PathGroupsTest / PathFragmentTest's literal paths, 171 hostile
paths, 10 long ones, 1662 UTF-8 byte-sequence paths, 5000 seeded paths from the brief's alphabet (+ overlong / fullwidth
/ U+2215 / mixed `%2e%2E` pieces) and 1000 seeded Sign-in paths (7888 in all) → candidates or PathError, the
groups three rule sets require, `signin_path` both ways; and 392 policy documents' `path_rules_for` over 8 hosts. `policy`
(`tests/gate_diff/oracle_policy.py`, seed 5005) runs `record_policy_docs.py` in a subprocess: it runs the Python
suite's PolicyHostsTest, PolicyExpiringTest, SigninV6Test and BrandingTest (164 tests with the inherited GateTest
ones) and records every policy file `write_policy` left and every portal document (it fails if a test fails).
`public_guard` (`tests/gate_diff/oracle_public_guard.py`, seed 7007): `php_var_name` over PhpVarNameTest's names, every
mangled / encoded / look-alike spelling of credential-looking names (`pass.word`, `pass word`, `pass[word`,
`PASSWORD`, `api_key` / `api.key`, `token[]`, …) and 1500 seeded names; `re.compile` + `fullmatch` over 132
hand-picked and 3000 seeded patterns against 898 probes; `public_config_for` over 87 documents × 9 hosts; and 4137
requests (PublicGuardTest's, then seeded: credential names in query, cookie and header positions with `&` / `;` /
`,` separators, `+`, duplicates, empty names, malformed `%`, published and unpublished paths) →
`public_guard_check`, `credential_problem`, `public_path_allowed` per candidate, `log_uri` with and without the config.
`attributes` (`oracle_attributes.py`, seed 8008), `vpn` (`oracle_vpn.py`, seed 9009, `now` fixed at
2025-11-13T12:00:00Z per document plus edge clocks incl. NaN / ±inf) and `impersonation` (`oracle_impersonation.py`):
the Python suite's documents plus seeded mutations → parse results / errors, lookups, and file scenarios (write,
remove, mkdir, a path under a file) with every log line (`{DIR}` for the temp directory).
`certs` (`oracle_certs.py`, deterministic: fixed EC scalars, seeded RSA primes, deterministic ECDSA, PSS with a
fixed salt; DER built by hand so malformed shapes are possible): 81 CA files (with their log lines), 13 CA
configurations, 100 leaves (parse / serial / validity / `leaf_user` / `leaf_method` per config / `bound_cert_method`),
3024 binding cases over 7 revocation states, 43 header encodings, 126 Info headers, 445 + 110 hex serials, 30
revoked files, 50 CRLs, 10 coverage scenarios, 1567 leaf and 1428 CRL byte mutations; and `crl_refresh` (Task 9b):
Python's real `CrlCache` with a fake `_CRL_OPENER` (an answer per URL: a body, or an `HTTPError` status) and a
frozen clock, 35 step-by-step scenarios (the 21 CrlVerifyTest tests by name plus signature / key kinds, the state
file's crash and surrogate cases, IDP, a 4400-digit CRL Number, equal numbers with other content), 596 mutated
signed CRLs, the signed lists the Rust unit tests serve (`signed`), and a `bodies` table (sha256 → bytes). 3.6 MB.
`pki:<name>`: 13 PEM fixtures in `tests/fixtures/pki/` (public certificates and CRLs only; `.gitignore` lets them
in; `crl-full.pem` / `crl-delta.pem` are signed by the YubiKey fixture CA since Task 9b).
`session` (`oracle_session.py`, seed 1111): 3047 tokens through `decode_jwt_payload` and PyJWT itself (exception
class, `header_unsupported`, `payload_unsupported`, `rust_err`, `unsupported`, else `repr(claims)`), 1352 identity-header cases, 5224 `return_path`
and 2080 `stepup_url` calls, the URL helpers for 6 domains, 4480 `signout_refusal` cases, 114 `log_session_id`.
`pages` (`oracle_pages.py`, seed 1112): per module loaded with PORTCULLIS_DOMAIN `example.com`, `a-b.example.org`,
`""`, `bad_domain`, `<b>"x'&.com` — the constants and CSPs, `_safe_url` over 251 URLs × 3 `domains` lists and PR
#166's 475 `SAFE_URL_HOSTILE` URLs × 2, the code points `_safe_url` refuses (`safe_url_refused_chars`), and every
page (example.com in full, a seeded 24 of each list on the others) as UTF-8 bytes (base64) or the exception class;
plus `html.escape` / `_svg_url` (dropped in plan-10 restyle) over the hostile corpus, 701 `urlsplit`s, 46 IPv6 texts, the NFKC netloc table and
49 portal files × 12 hosts through `app_name`. 14.9 MB.
`opened_log` (`oracle_opened_log.py`, seed 1212, clock 2026-11-18T10:00:00.123456Z): the constants, `_log_field` /
`json.dumps` strings, 6 hand-made + 200 seeded entries' lines, LRU scenarios, failure texts (`{DIR}`), ~650
`parse_rfc3339`, cursor encode / decode, ~800 `log_query`, urlsplit path / query, the LogHandler's raw answers
(`Server` / `Date` stripped) and printed lines for every request spec over 9 directory layouts, and prune
scenarios. ~1.07 MB.

## Python test mapping

Every `def test_` in `tests/test_group_gate.py` (one row per name; the suite and `check_porting_tests.py`, which
held this table complete in CI, were deleted in plan Task 20 with every row ported). A row is `ported` when:

- a Rust test with the same assertions exists, or
- an oracle suite holds the test's inputs, or
- `tests/replay.rs` replays every request the test sent to the Python gate through `decide()` and gets the
  same answer, log lines and counter deltas (`tests/vectors/requests.json`, see the Task 14 notes).

A name inherited by several classes counts the requests of every class that ran it.
279 Python tests: 279 ported, 0 pending.

| Python test | Class | Rust | Status |
|-------------|-------|------|--------|
| `test_hub_case_and_port_variants_denied_for_non_admin` | GateTest | `tests/handler.rs` `hub_case_and_port_variants_denied_for_non_admin`; `tests/replay.rs` (119 requests) | ported |
| `test_hub_allowed_for_admin` | GateTest | `tests/handler.rs` `hub_allowed_for_admin`; `tests/replay.rs` (17 requests) | ported |
| `test_foreign_or_nested_host_denied` | GateTest | `tests/handler.rs` `foreign_or_nested_host_denied`; `tests/replay.rs` (306 requests) | ported |
| `test_group_exact_match_comma_split` | GateTest | `tests/handler.rs` `group_exact_match_comma_split`; `tests/replay.rs` (51 requests) | ported |
| `test_unmapped_allows_authenticated` | GateTest | `tests/handler.rs` `unmapped_allows_authenticated`; `tests/replay.rs` (17 requests) | ported |
| `test_no_username_fails_closed_everywhere` | GateTest | `tests/handler.rs` `no_username_fails_closed_everywhere`; `tests/replay.rs` (136 requests) | ported |
| `test_policy_groups_merge_but_cannot_override_core` | GateTest | `tests/handler.rs` `policy_groups_merge_but_cannot_override_core`; `tests/replay.rs` (51 requests) | ported |
| `test_metrics_subdomain_is_core_admin_only` | GateTest | `tests/handler.rs` `metrics_subdomain_is_core_admin_only`; `tests/replay.rs` (51 requests) | ported |
| `test_policy_file_without_groups_ok` | GateTest | `tests/handler.rs` `policy_file_without_groups_ok`; `tests/replay.rs` (17 requests) | ported |
| `test_malformed_policy_fails_closed` | GateTest | `tests/handler.rs` `malformed_policy_fails_closed`; `tests/replay.rs` (119 requests) | ported |
| `test_hub_default_standard` | GateTest | `tests/handler.rs` `hub_default_standard`; `tests/replay.rs` (136 requests) | ported |
| `test_hub_service_account_is_denied` | GateTest | `tests/handler.rs` `hub_service_account_is_denied`; `tests/replay.rs` (85 requests) | ported |
| `test_portal_filters_and_escapes` | GateTest | `tests/handler.rs` `portal_filters_and_escapes`; `tests/replay.rs` (136 requests) | ported |
| `test_portal_entry_without_url` | GateTest | `tests/handler.rs` `portal_entry_without_url`; `tests/replay.rs` (34 requests) | ported |
| `test_portal_entry_without_url_or_note` | GateTest | `tests/handler.rs` `portal_entry_without_url_or_note`; `tests/replay.rs` (17 requests) | ported |
| `test_portal_strict_csp_allows_only_its_inline_style` | GateTest | `tests/handler.rs` `portal_strict_csp_allows_only_its_inline_style`; `tests/replay.rs` (17 requests) | ported |
| `test_allow_forwards_username_not_email_or_sub` | GateTest | `tests/handler.rs` `allow_forwards_username_not_email_or_sub`; `tests/replay.rs` (17 requests) | ported |
| `test_email_or_sub_alone_is_no_identity` | GateTest | `tests/handler.rs` `email_or_sub_alone_is_no_identity`; `tests/replay.rs` (34 requests) | ported |
| `test_identity_headers_mapping` | GateTest | `tests/handler.rs` `identity_headers_mapping` | ported |
| `test_deny_sentinel_group_denies_everyone` | GateTest | `tests/handler.rs` `deny_sentinel_group_denies_everyone`; `tests/replay.rs` (85 requests) | ported |
| `test_deny_sentinel_cannot_be_satisfied_by_membership` | GateTest | `tests/handler.rs` `deny_sentinel_cannot_be_satisfied_by_membership`; `tests/replay.rs` (34 requests) | ported |
| `test_user_claiming_deny_group_is_denied_everywhere` | GateTest | `tests/handler.rs` `user_claiming_deny_group_is_denied_everywhere`; `tests/replay.rs` (85 requests) | ported |
| `test_deny_sentinel_in_path_groups` | GateTest | `tests/handler.rs` `deny_sentinel_in_path_groups`; `tests/replay.rs` (34 requests) | ported |
| `test_policy_version` | GateTest | `tests/handler.rs` `policy_version`; `tests/replay.rs` (391 requests) | ported |
| `test_healthz` | GateTest | `tests/handler.rs` `healthz`; `tests/replay.rs` (17 requests) | ported |
| `test_no_authenticated_endpoint` | GateTest | `tests/handler.rs` `no_authenticated_endpoint`; `tests/replay.rs` (136 requests) | ported |
| `test_policy_host_keys` | PolicyHostsTest | `tests/replay.rs` (12 requests) | ported |
| `test_host_normalisation` | PolicyHostsTest | `tests/hosts.rs` `host_normalisation`; `tests/replay.rs` (38 requests) | ported |
| `test_core_hosts_from_map` | PolicyHostsTest | `tests/hosts.rs` `core_hosts_from_map`; `tests/replay.rs` (7 requests) | ported |
| `test_v4_refused` | PolicyHostsTest | `tests/replay.rs` (6 requests) | ported |
| `test_extra_domains_malformed_denies` | PolicyHostsTest | `tests/replay.rs` (14 requests) | ported |
| `test_stepup_url_on_extra_domain` | PolicyHostsTest | `tests/replay.rs` (3 requests) | ported |
| `test_attribute_headers_on_extra_domain_host` | PolicyHostsTest | `tests/replay.rs` (3 requests) | ported |
| `test_public_guard_on_extra_domain_host` | PolicyHostsTest | `tests/replay.rs` (3 requests) | ported |
| `test_portal_lists_enrolled_domains_only` | PolicyHostsTest | `tests/replay.rs` (2 requests) | ported |
| `test_domain_required` | PolicyHostsTest | `tests/hosts.rs` `domain_required` | ported |
| `test_v6_only` | SigninV6Test | `tests/replay.rs` (12 requests) | ported |
| `test_unknown_leaf_denies` | SigninV6Test | `tests/replay.rs` (1 request) | ported |
| `test_rule_shapes_fail_closed` | SigninV6Test | `tests/rules.rs` `rule_shapes_fail_closed`; `tests/replay.rs` (32 requests) | ported |
| `test_shared_vectors` | SigninV6Test | `tests/rules.rs` `signin_vectors_json` (the shared vectors) | ported |
| `test_alternatives_order_is_the_rules` | SigninV6Test | `tests/rules.rs` `alternatives_order_and_stepup` | ported |
| `test_switched_off_method_amr_ignored` | SigninV6Test | `tests/handler.rs` `switched_off_method_amr_ignored`; `tests/replay.rs` (2 requests) | ported |
| `test_leaf_outside_methods_denies` | SigninV6Test | `tests/replay.rs` (1 request) | ported |
| `test_inv_session_meets_nothing` | SigninV6Test | `tests/replay.rs` (11 requests) | ported |
| `test_yubikey_cert_needs_bound_cert` | SigninV6Test | `tests/handler.rs` `yubikey_cert_needs_bound_cert`; `tests/replay.rs` (3 requests) | ported |
| `test_core_host_uses_core_map` | SigninV6Test | `tests/handler.rs` `core_host_uses_core_map`; `tests/replay.rs` (10 requests) | ported |
| `test_membership_checks_run_before_the_template` | SigninV6Test | `tests/handler.rs` `membership_checks_run_before_the_template`; `tests/replay.rs` (3 requests) | ported |
| `test_request_metric_names_each_page` | SigninV6Test | `tests/handler.rs` `request_metric_names_each_page`; `tests/replay.rs` (3 requests) | ported |
| `test_portal_uses_its_core_template` | SigninV6Test | `tests/handler.rs` `portal_uses_its_core_template`; `tests/replay.rs` (2 requests) | ported |
| `test_stepup_returns_to_page` | SigninV6Test | `tests/handler.rs` `stepup_returns_to_page`; `tests/replay.rs` (2 requests) | ported |
| `test_stepup_return_rejects_offhost_paths` | SigninV6Test | `tests/replay.rs` (22 requests) | ported |
| `test_stepup_one_method` | SigninV6Test | `tests/handler.rs` `stepup_one_method`; `tests/replay.rs` (1 request) | ported |
| `test_people_and_add_stronger_never_decide_access` | SigninV6Test | `tests/handler.rs` `people_and_add_stronger_never_decide_access`; `tests/replay.rs` (12 requests) | ported |
| `test_needs_page_escapes` | SigninV6Test | `tests/replay.rs` (2 requests) | ported |
| `test_needs_page_matches_the_extension` | SigninV6Test | `tests/pages.rs` `pages_show_the_same`, `constants_and_csp_match_python` | ported |
| `test_alpha_pc_method_allowlist` | SigninV6Test | `tests/rules.rs` `stepup_methods_match_oauth2_proxy_allowlist` | ported |
| `test_totp_amr_and_tenths` | SigninV6Test | `tests/rules.rs` `tables_match_python`, `amr_vectors` | ported |
| `test_validate_rule_code_only` | SigninV6Test | `tests/replay.rs` (9 requests) | ported |
| `test_stepup_totp` | SigninV6Test | `tests/replay.rs` (1 request) | ported |
| `test_needs_page_authenticator_link` | SigninV6Test | `tests/pages.rs` `pages_show_the_same` (oracle `pages`: SigninPart2Test's rules / set-up sets) | ported |
| `test_normalisation` | PathGroupsTest | `tests/paths.rs` `normalisation` | ported |
| `test_prefix_segment_boundary_and_longest_wins` | PathGroupsTest | `tests/paths.rs` `prefix_segment_boundary_and_longest_wins` | ported |
| `test_group_required_in_addition_to_subdomain_group` | PathGroupsTest | `tests/replay.rs` (8 requests) | ported |
| `test_bypass_attempts_denied` | PathGroupsTest | `tests/replay.rs` (19 requests) | ported |
| `test_missing_uri_is_root` | PathGroupsTest | `tests/replay.rs` (1 request) | ported |
| `test_malformed_rules_fail_closed` | PathGroupsTest | `tests/replay.rs` (7 requests) | ported |
| `test_key_that_is_not_a_valid_hostname_denies` | PathGroupsTest | `tests/replay.rs` (40 requests) | ported |
| `test_core_subdomains_ignore_hub_path_rules` | PathGroupsTest | `tests/replay.rs` (1 request) | ported |
| `test_still_encoded_after_repeated_decoding_refused` | PathGroupsTest | `tests/replay.rs` (2 requests) | ported |
| `test_four_times_encoded_dots_still_resolved` | PathGroupsTest | `tests/replay.rs` (2 requests) | ported |
| `test_delimiter_or_del_from_repeated_decoding_refused` | PathGroupsTest | `tests/replay.rs` (14 requests) | ported |
| `test_normal_query_and_encoded_question_mark_unaffected` | PathGroupsTest | `tests/replay.rs` (4 requests) | ported |
| `test_once_encoded_question_mark_cut_candidate` | PathGroupsTest | `tests/replay.rs` (18 requests) | ported |
| `test_cut_candidate_keeps_signin_and_vpn_paths` | PathGroupsTest | `tests/python_unit.rs` `cut_candidate_keeps_signin_and_vpn_paths`; `tests/python_unit.rs` `cut_candidate_keeps_signin_and_vpn_paths` | ported |
| `test_invalid_utf8_from_repeated_decoding_refused` | PathGroupsTest | `tests/replay.rs` (3 requests) | ported |
| `test_mangling` | PhpVarNameTest | `tests/public_guard.rs` `php_var_name_vectors` (oracle `public_guard`) | ported |
| `test_ordinary_urls_kept_unchanged` | SafeUrlTest | `tests/pages.rs` `safe_url_ordinary_urls_kept_unchanged`; `safe_url_matches_python` (oracle `pages`, `SAFE_URL_HOSTILE`) | ported |
| `test_backslash_refused` | SafeUrlTest | `tests/pages.rs` `safe_url_backslash_refused`; `safe_url_matches_python` | ported |
| `test_controls_and_whitespace_refused` | SafeUrlTest | `tests/pages.rs` `safe_url_controls_and_whitespace_refused`; `safe_url_refused_chars_match_python` (whole code-point range) | ported |
| `test_non_ascii_and_encoded_hosts_refused` | SafeUrlTest | `tests/pages.rs` `safe_url_non_ascii_and_encoded_hosts_refused`; `safe_url_matches_python` | ported |
| `test_authority_tricks_refused` | SafeUrlTest | `tests/pages.rs` `safe_url_authority_tricks_refused`; `safe_url_matches_python` | ported |
| `test_allowed` | PublicGuardTest | `tests/replay.rs` (14 requests) | ported |
| `test_path_outside` | PublicGuardTest | `tests/replay.rs` (21 requests) | ported |
| `test_credential_headers` | PublicGuardTest | `tests/replay.rs` (6 requests) | ported |
| `test_credential_cookies` | PublicGuardTest | `tests/replay.rs` (22 requests) | ported |
| `test_credential_query` | PublicGuardTest | `tests/replay.rs` (18 requests) | ported |
| `test_fail_closed` | PublicGuardTest | `tests/replay.rs` (22 requests) | ported |
| `test_fragment_and_encoded_hash` | PublicGuardTest | `tests/replay.rs` (8 requests) | ported |
| `test_logs_hide_tokens_values_and_credentials` | PublicGuardTest | `tests/replay.rs` (5 requests) | ported |
| `test_no_identity_headers_returned` | PublicGuardTest | `tests/replay.rs` (1 request) | ported |
| `test_policy_v4_and_older_refused` | PolicyExpiringTest | `tests/replay.rs` (11 requests) | ported |
| `test_expired_membership_stripped` | PolicyExpiringTest | `tests/replay.rs` (7 requests) | ported |
| `test_token_headers_echoed_unless_membership_expired` | PolicyExpiringTest | `tests/replay.rs` (5 requests) | ported |
| `test_not_yet_expired_kept` | PolicyExpiringTest | `tests/replay.rs` (1 request) | ported |
| `test_malformed_expiring_fails_closed` | PolicyExpiringTest | `tests/replay.rs` (9 requests) | ported |
| `test_star_any_signed_in` | PolicyExpiringTest | `tests/replay.rs` (6 requests) | ported |
| `test_star_ignored_in_policy_file` | PolicyExpiringTest | `tests/replay.rs` (4 requests) | ported |
| `test_attribute_headers` | PolicyExpiringTest | `tests/replay.rs` (7 requests) | ported |
| `test_invalid_attribute_field_skipped_not_file` | PolicyExpiringTest | `tests/replay.rs` (1 request) | ported |
| `test_attribute_field_or_header_with_trailing_newline_skipped` | PolicyExpiringTest | `tests/replay.rs` (1 request) | ported |
| `test_rfc3339_rejects_trailing_newline` | PolicyExpiringTest | `tests/policy.rs` `rfc3339_vectors` (oracle `policy`) | ported |
| `test_attribute_headers_missing_or_corrupt_file_never_denies` | PolicyExpiringTest | `tests/replay.rs` (9 requests) | ported |
| `test_no_attribute_headers_on_public_guard` | PolicyExpiringTest | `tests/replay.rs` (2 requests) | ported |
| `test_attributes_v2_host_headers` | PolicyExpiringTest | `tests/replay.rs` (3 requests) | ported |
| `test_host_header_only_on_its_host` | PolicyExpiringTest | `tests/replay.rs` (2 requests) | ported |
| `test_attributes_v1_refused` | PolicyExpiringTest | `tests/replay.rs` (3 requests) | ported |
| `test_host_header_replaces_field_header` | PolicyExpiringTest | `tests/replay.rs` (2 requests) | ported |
| `test_host_header_replaces_field_header_for_everybody_on_the_host` | PolicyExpiringTest | `tests/replay.rs` (8 requests) | ported |
| `test_host_header_invalid_name_skipped` | PolicyExpiringTest | `tests/replay.rs` (1 request) | ported |
| `test_host_header_value_limits` | PolicyExpiringTest | `tests/replay.rs` (2 requests) | ported |
| `test_host_keys_normalised` | PolicyExpiringTest | `tests/replay.rs` (2 requests) | ported |
| `test_host_headers_malformed_file_means_none` | PolicyExpiringTest | `tests/replay.rs` (7 requests) | ported |
| `test_hash_denied_on_path_rules` | PathFragmentTest | `tests/paths.rs` `hash_denied_on_path_rules`; `tests/replay.rs` (4 requests) | ported |
| `test_parse_hex_serial` | RevocationUnitTest | `tests/crl.rs` `parse_hex_serial_cases` | ported |
| `test_format_serial_roundtrip` | RevocationUnitTest | `tests/crl.rs` `format_serial_roundtrip` | ported |
| `test_cert_serials_from_info` | RevocationUnitTest | `tests/crl.rs` `cert_serials_from_info_cases` | ported |
| `test_parse_crl_serials_variants` | RevocationUnitTest | `tests/crl.rs` `parse_crl_serials_variants` | ported |
| `test_parse_real_openssl_crl` | RevocationUnitTest | `tests/crl.rs` `parse_crl_serials_variants`, `parse_crl_next_update` (fixtures in `tests/fixtures/pki`) | ported |
| `test_revoked_file_missing_and_reload` | RevocationUnitTest | `tests/crl.rs` `revoked_file_missing_and_reload` | ported |
| `test_mtls_token_without_cert_asks_for_the_certificate` | MtlsBindingTest | `tests/replay.rs` (1 request) | ported |
| `test_mtls_token_with_matching_cert` | MtlsBindingTest | `tests/replay.rs` (1 request) | ported |
| `test_mtls_token_with_foreign_user_cert` | MtlsBindingTest | `tests/replay.rs` (4 requests) | ported |
| `test_mtls_binding_uses_the_session_username` | MtlsBindingTest | `tests/replay.rs` (3 requests) | ported |
| `test_mtls_token_with_revoked_cert` | MtlsBindingTest | `tests/replay.rs` (1 request) | ported |
| `test_cert_info_without_serial_does_not_satisfy_binding` | MtlsBindingTest | `tests/replay.rs` (1 request) | ported |
| `test_any_rule_met_by_another_method_needs_no_cert` | MtlsBindingTest | `tests/replay.rs` (4 requests) | ported |
| `test_all_rule_with_the_certificate_always_needs_it` | MtlsBindingTest | `tests/replay.rs` (4 requests) | ported |
| `test_rule_without_the_certificate_unaffected` | MtlsBindingTest | `tests/replay.rs` (1 request) | ported |
| `test_yubikey_cert_switched_off_never_counts` | MtlsBindingTest | `tests/replay.rs` (1 request) | ported |
| `test_leaf_cert_cn` | MtlsBindingTest | `tests/crl.rs` `leaf_cert_cn_cases` | ported |
| `test_no_cert_unaffected_by_revocations` | RevocationGateTest | `tests/handler.rs` `no_cert_unaffected_by_revocations`; `tests/replay.rs` (1 request) | ported |
| `test_revoked_serial_from_file_denied` | RevocationGateTest | `tests/handler.rs` `revoked_serial_from_file_denied`; `tests/replay.rs` (5 requests) | ported |
| `test_unreadable_revocation_file_fails_closed_for_cert_requests` | RevocationGateTest | `tests/handler.rs` `unreadable_revocation_file_fails_closed_for_cert_requests`; `tests/replay.rs` (2 requests) | ported |
| `test_cert_info_without_serial_is_not_blocked` | RevocationGateTest | `tests/handler.rs` `cert_info_without_serial_is_not_blocked`; `tests/replay.rs` (1 request) | ported |
| `test_revoked_serial_from_crl_denied` | RevocationGateTest | `tests/handler.rs` `revoked_serial_from_crl_denied`; `tests/replay.rs` (3 requests) | ported |
| `test_union_of_full_and_delta` | DeltaCrlTest | `tests/crl.rs` `union_of_full_and_delta`; `tests/replay.rs` (4 requests) | ported |
| `test_delta_failure_keeps_last_good_delta_and_reports_staleness` | DeltaCrlTest | `tests/crl.rs` `delta_failure_keeps_last_good_delta_and_reports_staleness` | ported |
| `test_never_fetched_delta_means_never_fresh` | DeltaCrlTest | `tests/crl.rs` `never_fetched_delta_means_never_fresh` | ported |
| `test_vault_like_lists_accepted` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`), `crl_verify_mutations` | ported |
| `test_forged_signature_refused` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_unknown_issuer_refused` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_older_crl_number_refused_equal_and_newer_accepted` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_older_this_update_refused_without_numbers` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_redirect_refused` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`); `tests/crl.rs` `redirect_refused` (a real socket); `http_client.rs` (24 3xx vectors) | ported |
| `test_empty_or_missing_ca_file_refuses_its_lists` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_list_kind_must_match` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_list_keeps_its_issuer` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_new_ca_key_starts_a_new_baseline` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_mount_swap_at_first_fetch_only_denies` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_duplicate_issuer_first_fetch_refused` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_leaf_of_a_ca_without_lists_doesnt_count` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_stale_list_of_one_ca_leaves_the_other` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`); `tests/crl.rs` `stale_crl_is_not_ready` | ported |
| `test_delta_newer_than_the_full_list_keeps_the_old_delta` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_delta_base_checked_against_full_lists_of_the_same_ca_key` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_order_kept_across_a_restart` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_order_state_written_only_after_a_list_is_accepted` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_unreadable_or_corrupt_state_starts_fresh_with_one_warning` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_state_write_failure_logged_once_lists_still_count` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_vault_shaped_rsa_lists` | CrlVerifyTest | `tests/crl_refresh.rs` `crl_refresh_scenarios` (its scenario in `certs.json` `crl_refresh`) | ported |
| `test_counters_by_result_and_reason` | MetricsTest | `tests/replay.rs` (6 requests) | ported |
| `test_revoked_cert_reason_and_unreadable_file_gauge` | MetricsTest | `tests/replay.rs` (3 requests) | ported |
| `test_metrics_endpoint_needs_no_auth_headers_and_is_not_a_decision` | MetricsTest | `tests/replay.rs` (1 request) | ported |
| `test_crl_freshness_gauges` | MetricsTest | `tests/crl.rs` `crl_freshness_gauges`; `tests/replay.rs` (2 requests) | ported |
| `test_parse_crl_next_update` | MetricsTest | `tests/crl.rs` `parse_crl_next_update` | ported |
| `test_forwarded_leaf_traefik_format` | SigninPart2Test | `tests/certs.rs` `certs_vectors_headers` (oracle `certs`: 43 header encodings) | ported |
| `test_ca_subject_cn` | SigninPart2Test | `tests/certs.rs` `certs_ca_files` (oracle `certs`: `ca_subject_cn` of 81 CA files) | ported |
| `test_cert_method` | SigninPart2Test | `tests/replay.rs` (2 requests) | ported |
| `test_crafted_cn_never_fakes_the_issuer` | SigninPart2Test | `tests/replay.rs` (6 requests) | ported |
| `test_cn_must_be_the_username_exactly` | SigninPart2Test | `tests/replay.rs` (11 requests) | ported |
| `test_browser_leaf_never_binds_yubikey` | SigninPart2Test | `tests/replay.rs` (2 requests) | ported |
| `test_yubikey_leaf_binds_only_yubikey` | SigninPart2Test | `tests/replay.rs` (3 requests) | ported |
| `test_browser_cert_binds_with_file` | SigninPart2Test | `tests/replay.rs` (6 requests) | ported |
| `test_equal_or_missing_ca_files_count_nothing` | SigninPart2Test | `tests/replay.rs` (9 requests) | ported |
| `test_step_up_never_asks_held_cert_method` | SigninPart2Test | `tests/replay.rs` (2 requests) | ported |
| `test_revoked_browser_cert_denied_by_pki_file_crl` | SigninPart2Test | `tests/replay.rs` (9 requests) | ported |
| `test_crl_lists_union` | SigninPart2Test | `tests/replay.rs` (11 requests) | ported |
| `test_crl_never_read_counts_no_certificate` | SigninPart2Test | `tests/replay.rs` (3 requests) | ported |
| `test_no_crl_list_counts_no_certificate` | SigninPart2Test | `tests/replay.rs` (2 requests) | ported |
| `test_stale_crl_counts_no_certificate` | SigninPart2Test | `tests/replay.rs` (2 requests) | ported |
| `test_crl_coverage_warning` | SigninPart2Test | `tests/certs.rs` `certs_vectors_coverage` (oracle `certs`: `crl_coverage_problems` scenarios) | ported |
| `test_crl_coverage_checked_once_after_first_read` | SigninPart2Test | `tests/crl.rs` `crl_coverage_checked_once_after_first_read` | ported |
| `test_old_crl_variables_refuse_to_start` | SigninPart2Test | `tests/config.rs` `startup_matches_oracle` (oracle `startup`: GATE_CRL_URL / GATE_DELTA_CRL_URL) | ported |
| `test_crl_env_lists` | SigninPart2Test | `tests/config.rs` `startup_matches_oracle` (the lists), `tests/crl.rs` `crl_lists_union_and_order` (sources order) | ported |
| `test_signin_paths_exact_after_normalising` | SigninPart2Test | `tests/paths.rs` `paths_vectors` (oracle `paths`: the Sign-in paths both ways) | ported |
| `test_signin_paths_any_switched_on_method` | SigninPart2Test | `tests/replay.rs` (19 requests) | ported |
| `test_enroll_not_gated_but_reserved` | SigninPart2Test | `tests/replay.rs` (1 request) | ported |
| `test_opened_log_first_request_per_session_host` | SigninPart2Test | `tests/log_port.rs` `opened_log_first_request_per_session_host`; `tests/replay.rs` (9 requests) | ported |
| `test_opened_log_lru_and_bounds` | SigninPart2Test | `tests/opened_log.rs` `lru_matches_python`, `lines_match_python_byte_for_byte`, `failure_texts_match_python` | ported |
| `test_opened_log_never_blocks_on_a_hung_volume` | SigninPart2Test | `tests/log_port.rs` `opened_log_never_blocks_on_a_hung_volume` | ported |
| `test_opened_log_failure_logs_are_rate_limited` | SigninPart2Test | `tests/log_port.rs` `opened_log_failure_logs_are_rate_limited` | ported |
| `test_pages_link_to_signin_page` | SigninPart2Test | `tests/replay.rs` (1 request) | ported |
| `test_no_enroll_links` | SigninPart2Test | `tests/pages.rs` `pages_show_the_same`, `portal_and_site_bar_show_the_same` (oracle `pages`: `render_portal`, BrandingTest's inputs) | ported |
| `test_imp_claims_parse` | ImpersonationTest | `tests/impersonation.rs` `impersonation_vectors` (oracle `impersonation`) | ported |
| `test_imp_malformed_claims_denied` | ImpersonationTest | `tests/replay.rs` (5 requests) | ported |
| `test_imp_live_allows_with_headers` | ImpersonationTest | `tests/replay.rs` (2 requests) | ported |
| `test_imp_ended_denied_at_once` | ImpersonationTest | `tests/replay.rs` (11 requests) | ported |
| `test_imp_ended_logged_before_the_403` | ImpersonationTest | `tests/replay.rs` (1 request) | ported |
| `test_imp_portal_path` | ImpersonationTest | `tests/replay.rs` (6 requests) | ported |
| `test_imp_ended_field_validated` | ImpersonationTest | `tests/replay.rs` (10 requests) | ported |
| `test_imp_file_shape_validated` | ImpersonationTest | `tests/replay.rs` (51 requests) | ported |
| `test_imp_file_cached_and_failure_logged_once` | ImpersonationTest | `tests/impersonation.rs` `impersonation_file_vectors` (file scenarios with every log line) | ported |
| `test_imp_file_too_deep_cached_and_logged_once` | ImpersonationTest | `tests/replay.rs` (2 requests) | ported |
| `test_imp_needs_page_without_missing_methods` | ImpersonationTest | `tests/pages.rs` `pages_show_the_same` (oracle `pages`: ImpersonationTest's inputs) | ported |
| `test_imp_claims_from_access_token_only` | ImpersonationTest | `tests/replay.rs` (2 requests) | ported |
| `test_imp_until_claim_wins` | ImpersonationTest | `tests/replay.rs` (2 requests) | ported |
| `test_imp_stale_file_denies` | ImpersonationTest | `tests/replay.rs` (10 requests) | ported |
| `test_imp_admin_or_person_mismatch` | ImpersonationTest | `tests/replay.rs` (5 requests) | ported |
| `test_imp_cert_binds_admin_only` | ImpersonationTest | `tests/replay.rs` (6 requests) | ported |
| `test_imp_never_steps_up` | ImpersonationTest | `tests/replay.rs` (2 requests) | ported |
| `test_imp_signin_paths` | ImpersonationTest | `tests/replay.rs` (13 requests) | ported |
| `test_banner_reason_escaped` | ImpersonationTest | `tests/replay.rs` (2 requests) | ported |
| `test_banner_names_validated` | ImpersonationTest | `tests/replay.rs` (2 requests) | ported |
| `test_imp_opened_log_act` | ImpersonationTest | `tests/replay.rs` (2 requests) | ported |
| `test_client_sent_imp_headers_ignored` | ImpersonationTest | `tests/replay.rs` (1 request) | ported |
| `test_crl_first_read_failure_logged` | ImpersonationTest | `tests/crl.rs` `crl_first_read_failure_logged` | ported |
| `test_bytes_pinned` | BrandingTest | `tests/pages.rs` `constants_and_csp_match_python` (byte-equal to Python's pinned constants) | ported |
| `test_every_page_has_mark_and_favicon` | BrandingTest | `tests/replay.rs` (1 request) | ported |
| `test_csp_allows_data_images` | BrandingTest | `tests/pages.rs` `constants_and_csp_match_python` (the CSPs / CSS byte-equal) | ported |
| `test_no_external_loads` | BrandingTest | `tests/replay.rs` (1 request) | ported |
| `test_each_core_page_form_allowed` | SignOutTest | `tests/replay.rs` (8 requests) | ported |
| `test_get_shows_the_confirmation` | SignOutTest | `tests/replay.rs` (4 requests) | ported |
| `test_refused` | SignOutTest | `tests/replay.rs` (27 requests) | ported |
| `test_refusal_unit` | SignOutTest | `tests/session.rs` `signout_vectors` (oracle `session`: `signout_refusal` over header lists, duplicates included) | ported |
| `test_signed_out_page` | SignOutTest | `tests/replay.rs` (1 request) | ported |
| `test_signin_unavailable_page` | SignOutTest | `tests/replay.rs` (1 request); its optional Keycloak-message check is not ported (local only; see the top of this file) | ported |
| `test_arch_and_gate_are_the_theme_copies` | SignOutTest | the pages draw the art from the shared sheet | dropped (plan-10 restyle) |
| `test_portal_site_bar` | SignOutTest | `tests/pages.rs` `pages_show_the_same`, `portal_and_site_bar_show_the_same` (oracle `pages`: `render_site_bar` / `render_portal`) | ported |
| `test_claims_without_verification` | JwtClaimsTest | `tests/session.rs` `session_vectors` (oracle `session`) | ported |
| `test_malformed_gives_no_claims` | JwtClaimsTest | `tests/session.rs` `session_vectors`, `unreadable_json_is_err_under_every_encoding` (Rust: Err, denied) | ported |
| `test_vectors_vpn_json` | VpnTest | `tests/vpn.rs` `vpn_json_vectors_shared` | ported |
| `test_parse_refusals` | VpnTest | `tests/vpn.rs` `vpn_vectors` (oracle `vpn`: VpnTest's refusal cases) | ported |
| `test_policy_v6_denies` | VpnTest | `tests/replay.rs` (1 request) | ported |
| `test_vpn_unknown_key_denies` | VpnTest | `tests/replay.rs` (16 requests) | ported |
| `test_devices_file_other_denies` | VpnTest | `tests/replay.rs` (4 requests) | ported |
| `test_outside_ranges` | VpnTest | `tests/replay.rs` (6 requests) | ported |
| `test_stale_provider` | VpnTest | `tests/replay.rs` (3 requests) | ported |
| `test_via_mismatch` | VpnTest | `tests/replay.rs` (3 requests) | ported |
| `test_via_empty_means_no_provider` | VpnTest | `tests/replay.rs` (3 requests) | ported |
| `test_valid_until` | VpnTest | `tests/replay.rs` (3 requests) | ported |
| `test_unknown_device` | VpnTest | `tests/replay.rs` (2 requests) | ported |
| `test_expired` | VpnTest | `tests/replay.rs` (1 request) | ported |
| `test_other_owner` | VpnTest | `tests/replay.rs` (1 request) | ported |
| `test_disabled_owner` | VpnTest | `tests/replay.rs` (2 requests) | ported |
| `test_no_doc_denies_every_vpn_request` | VpnTest | `tests/replay.rs` (5 requests) | ported |
| `test_another_providers_address_never_counts` | VpnTest | `tests/replay.rs` (1 request) | ported |
| `test_expired_device_denied_by_clock` | VpnTest | `tests/vpn.rs` `vpn_vectors`, `vpn_binding_vectors` (oracle `vpn`: VpnTest's documents, edge clocks) | ported |
| `test_reasons` | VpnTest | `tests/vpn.rs` `vpn_binding_vectors` (oracle `vpn`) | ported |
| `test_last_xff_wins` | VpnTest | `tests/replay.rs` (1 request) | ported |
| `test_internet_app_via_vpn_needs_no_binding` | VpnTest | `tests/replay.rs` (3 requests) | ported |
| `test_admin_only` | VpnTest | `tests/replay.rs` (8 requests) | ported |
| `test_server_mode` | VpnTest | `tests/replay.rs` (15 requests) | ported |
| `test_env_mode_is_authoritative` | VpnTest | `tests/replay.rs` (5 requests) | ported |
| `test_env_mode_parsing` | VpnTest | `tests/vpn.rs` `vpn_mode_vectors` (oracle `vpn`) | ported |
| `test_normal_path_never_satisfies_a_binding` | VpnTest | `tests/replay.rs` (14 requests) | ported |
| `test_reserved_ranges_refused` | VpnTest | `tests/vpn.rs` `vpn_vectors` (oracle `vpn`, reserved ranges) | ported |
| `test_core_hosts_never_vpn_host_keys` | VpnTest | `tests/python_unit.rs` `core_hosts_never_vpn_host_keys`; `tests/python_unit.rs` `core_hosts_never_vpn_host_keys` | ported |
| `test_public_guard_vpn_steps_1_2` | VpnTest | `tests/replay.rs` (7 requests) | ported |
| `test_public_guard_websecure_public_paths_on_a_vpn_host` | VpnTest | `tests/replay.rs` (17 requests) | ported |
| `test_vpn_required_page` | VpnTest | `tests/replay.rs` (1 request) | ported |
| `test_reason_pages_hide_owner` | VpnTest | `tests/replay.rs` (1 request) | ported |
| `test_metrics_reasons` | VpnTest | `tests/replay.rs` (1 request) | ported |
| `test_opened_log_via_fields` | VpnTest | `tests/replay.rs` (2 requests) | ported |
| `test_log_endpoint_get_only` | LogPortTest | `tests/log_port.rs` `log_endpoint_get_only`; `tests/replay.rs` (1 request) | ported |
| `test_log_endpoint_serves_the_gates_lines` | LogPortTest | `tests/log_port.rs` `log_endpoint_serves_the_gates_lines`; `tests/replay.rs` (5 requests) | ported |
| `test_log_endpoint_file_order_and_from` | LogPortTest | `tests/log_port.rs` `log_endpoint_file_order_and_from` | ported |
| `test_log_paging_lines_sharing_one_second` | LogPortTest | `tests/log_port.rs` `log_paging_lines_sharing_one_second` | ported |
| `test_log_paging_4_mib_cut` | LogPortTest | `tests/log_port.rs` `log_paging_4_mib_cut` | ported |
| `test_log_cursor_follows_new_lines_and_days` | LogPortTest | `tests/log_port.rs` `log_cursor_follows_new_lines_and_days` | ported |
| `test_log_cursor_that_no_longer_holds_is_expired` | LogPortTest | `tests/log_port.rs` `log_cursor_that_no_longer_holds_is_expired` | ported |
| `test_log_cursor_expires_on_every_new_generation` | LogPortTest | `tests/log_port.rs` `log_cursor_expires_on_every_new_generation` | ported |
| `test_log_endpoint_bad_queries` | LogPortTest | `tests/log_port.rs` `log_endpoint_bad_queries` | ported |
| `test_log_endpoint_refuses_a_symlinked_day` | LogPortTest | `tests/log_port.rs` `log_endpoint_refuses_a_symlinked_day` | ported |
| `test_log_port_connection_cap` | LogPortTest | `tests/log_port.rs` `log_port_connection_cap` | ported |
| `test_log_port_whole_request_deadline` | LogPortTest | `tests/log_port.rs` `log_port_whole_request_deadline` | ported |
| `test_prune_days` | LogPortTest | `tests/log_port.rs` `prune_days` | ported |
| `test_prune_symlinks` | LogPortTest | `tests/log_port.rs` `prune_symlinks` | ported |
| `test_prune_at_start_and_daily` | LogPortTest | `tests/log_port.rs` `prune_at_start_and_daily` | ported |
| `test_prune_survives_an_unexpected_failure` | LogPortTest | `tests/log_port.rs` `prune_survives_an_unexpected_failure` | ported |
| `test_startup_refuses_bad_values` | LogPortTest | `tests/config.rs` `startup_matches_oracle` (oracle `startup`) | ported |
