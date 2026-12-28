# Accepted deny-side classes

Each file here pins one deny-side class of `PORTING.md` "Deny-side
classes": inputs where Rust refuses although Go accepts (or refuses with
another text). The Rust tests compare every oracle case with Go's answer
and allow a difference only for the cases pinned here, with exactly the
answers pinned here. These files are written by hand, never by the oracle
(`oracleNonVectors` in `wg/oracle_test.go`). The Go wg, its oracle and both
harnesses are gone (PORTING.md, Task 24): every pin here is frozen, and the
harnesses' mentions below are history.

| File | Class | Tests |
|------|-------|-------|
| `linkdoc_trailing_close.json` | `linkdoc-trailing-close`: a link.json document followed by `}` or `]` → "link.json: trailing data" | `tests/linkdoc.rs` (`linkdoc_parse_vectors`, `deny_side_trailing_close_pinned`) |
| `vpndoc_trailing_close.json` | `vpndoc-trailing-close`: a vpn.json document followed by `}` or `]` → "vpn.json: trailing data" | `tests/vpndoc.rs` (`vpndoc_parse_vectors`, `vpndoc_lookup_vectors`, `deny_side_classes_pinned`) |
| `vpndoc_duplicate_key_bytes.json` | `vpndoc-duplicate-key-bytes`: two built-in peers whose keys decode to the same 32 bytes → "vpn.json: builtin.peers[<i>].public_key: duplicate key"; its `people_apply` section pins the 8 people_apply.json steps (5 cases) where the people role on the daemon's path differs from Go's Role (Rust not ok with the parser's text and no peer; Go's SyncPeers text, or ok with the peer once one of the pair expired) | `tests/vpndoc.rs` (same tests), `tests/people.rs` (`apply_failure_texts_verbatim`) |
| `cli_qr_too_long.json` | `qr-too-long`: `wg qr` input no QR code holds → "wg qr: the text is too long for a QR code", exit 2 (Go panics, exit 2) | `tests/cli.rs` (`cli_vectors`) |
| `linkcsr_rsa_text.json` | `linkcsr-rsa-text`: an rsaEncryption PKCS#8 envelope with a PKCS#1 key Go refuses → "the TLS key isn't a P-256 key" (Go: "… holds no PKCS#8 key …"), exit 1 both | `tests/cli.rs` (`linkcsr_key_vectors`) |
| `env_non_utf8.json` | `env-non-utf8`: a non-UTF-8 WG_* value with an env-reading subcommand → "wg: <name> must be valid UTF-8", exit 2 (Go uses the bytes; recorded outcomes per case) | `tests/cli.rs` (`env_non_utf8_pinned`) |
| `expfmt_help_not_utf8.json` | `expfmt-help-not-utf8`: a text with a non-UTF-8 HELP → "expfmt: a HELP text is not UTF-8" (Go keeps the bytes) | `tests/agent.rs` (`expfmt_parse_vectors`) |
| `agent_body_help_not_utf8.json` | `agent-body-help-not-utf8`: an agent body with a non-UTF-8 HELP → that agent's scrape refused, scrape_ok 0 (Go re-exposes the bytes) | `tests/agent.rs` (`agent_forgery_vectors`) |
| `agent_body_http_head_1mib.json` | `agent-http-head-1mib`: an agent response head over 1 MiB → scrape refused (Go: 10 MiB) | `tests/agent.rs` (`agent_gather_vectors`) |
| `agent_body_content_encoding.json` | `agent-content-encoding`: an agent answer with a Content-Encoding other than identity → that agent's scrape refused, scrape_ok 0 (Go decodes gzip, passes others as text) | `tests/agent.rs` (`agent_gather_vectors`, `content_encoding_refused`) |
| `agent_tls_leaf_in_pool.json` | `agent-tls-leaf-in-pool`: the server's own leaf in the CA file → handshake fails (Go: ok) | `tests/agent.rs` (`agent_tls_vectors`) |
| `agent_tls_eku_any.json` | `agent-tls-eku-any`: a server path whose only EKU is any → handshake fails (Go: ok) | `tests/agent.rs` (`agent_tls_vectors`) |
| `agent_tls_leaf_is_ca.json` | `agent-tls-leaf-is-ca`: a CA certificate as the server leaf → fails (Go: ok) | `tests/agent.rs` (`agent_tls_vectors`) |
| `agent_tls_chain_extra.json` | `agent-tls-chain-extra`: a sent certificate off the verified path → fails (Go: ok) | `tests/agent.rs` (`agent_tls_vectors`) |
| `agent_tls_algorithms.json` | `agent-tls-algorithms`: P-521, RSA < 2048, ECDSA-SHA512 → fails, or no config for such a root (Go: ok) | `tests/agent.rs` (`agent_tls_vectors`) |
| `agent_tls_kx_groups.json` | `agent-tls-kx-groups`: a server with only P-521 or ML-KEM key exchange → fails (Go: ok) | `tests/agent.rs` (`agent_tls_vectors`) |
| `agent_tls_name_constraints.json` | `agent-tls-name-constraints`: a CA with nameConstraints → no config (Go: ok or fail by the name) | `tests/agent.rs` (`agent_tls_vectors`) |
| `agent_tls_client_key.json` | `agent-tls-client-key`: an RSA or P-521 link client key → no config (Go: ok) | `tests/agent.rs` (`agent_tls_vectors`) |
| `edge_header_stage_cap.json` | `edge-header-stage-cap`: a gateway connection past Go's provider cap when the header stage (waiting for a header permit or holding one) has no place for it (2048 places, a reserve of 16 per edge provider) → reject `busy`, RST, at once, nothing to Traefik (Go reads its header and admits it); `not_refused`: the boundary, admitted as Go's | `tests/edge_headers.rs` (`deny_side_header_stage_cap_pinned`) |
| `edge_user_cap_per_provider.json` | `edge-user-cap-per-provider`: a connection past every Go check, Go's user cap included, when its user already holds this provider's share of that cap (`max(user / 2, min(client, user))`, 64 at the defaults) → reject `busy`, a plain close (FIN), nothing to Traefik (Go admits it); `not_refused`: the boundary, Go's `TestEdgeUserCap` shape among them, admitted as Go's | `tests/edge_user_cap.rs` (`deny_side_user_cap_per_provider_pinned`) |
| `process_memory_budget.json` | `process-memory-budget`: an admission (edge header stage / permit / session, link CONNECT, people or link netstack socket) while the process-wide governor has no room for its charge → its role's own refusal (`busy` RST / `busy` FIN, 502 `dial`, `DialError::Refused`), counted in `wg_governor_refused_total{role}` (Go admits and is OOM-killed at 128 MiB); `not_refused`: each role alone at every one of its bounds | `tests/governor.rs` (`the_pin_holds_the_governor_constants`, `deny_side_process_memory_budget_pinned`), `tests/link.rs` (`governor_charges_each_stream_and_refuses_as_dial`) |
| `edge_stale_ingress.json` | `edge-stale-ingress`: a document replaced between the PROXY header and `forward` that re-slots the provider or moves its gateway → reject `wrong_port` / `wrong_gateway`, FIN, nothing to Traefik (Go admits on the old ingress) | `tests/edge.rs` (`edge_admission_vectors`, `stale_ingress_refused_after_header`) |
| `keypair_public_key.json` | `keypair-public-key`: a private key whose X25519 public key is all zero → "wg keypair: deriving the public key failed", exit 1 (Go panics); no key reaches it (X25519 clamps), so no refused case; `not_refused`: extreme scalars derive Go's keys | `tests/cli.rs` (`deny_side_keypair_public_key_pinned`) |
| `agent_parser_panic.json` | `agent-body-parser-panic`: an agent body Go's text parser panics on (the Go process dies) → that agent's scrape refused, scrape_ok 0 | `tests/agent.rs` (`parser_panic_body_refused`; `expfmt_parse_vectors` requires PANIC exactly where Go panics) |
| `agent_labels_128.json` | `agent-labels-128`: an agent series with more than 128 label pairs → `expfmt::TOO_MANY_LABELS`, that agent's scrape refused (Go: no cap); `not_refused`: 128 pairs | `tests/agent.rs` (`agent_label_cap_128`) |
| `edge_session_buffers.json` | `edge-session-buffers`: a session past every Go check when the session buffer budget has no slot for it → reject `busy`, FIN, nothing to Traefik (Go admits); `not_refused`: a provider's reserve, a freed slot | `tests/edge_budget.rs` (`a_budget_without_slots_refuses_every_session`, `a_spent_budget_refuses_busy_until_a_session_ends`, `a_provider_holding_nothing_is_admitted_when_the_shared_slots_are_full`) |
| `edge_header_pool.json` | `edge-header-pool`: a gateway connection with no header permit by its header deadline → reject `slow_header`, RST, nothing to Traefik (Go reads its header and admits it); `not_refused`: a provider's header reserve, a freed permit | `tests/edge_headers.rs` (`a_header_flood_never_passes_the_pool`, `a_permit_wait_ends_slow_header_at_the_timeout`, `a_provider_holding_nothing_gets_its_header_reserve`, `a_freed_permit_admits_the_waiter`) |
| `agent_scrape_memory.json` | `agent-scrape-memory`: an agent scrape whose governor charge (256 KiB TLS state before the dial, 4 MiB body after the handshake, 48 MiB parse before the parse, the merge and the hand-off from the exact encoded length until `/metrics` is encoded; role link) is refused → that agent's scrape_ok 0, no dial / no body read; a refused merge fails the largest agents until the others fit (a busy pool); two workers stalling after the handshake hold both places → the others 0 at the deadline; a legal 4 MiB body fits an idle pool (Go scrapes uncharged, all at once) | `tests/agent.rs` (`deny_side_agent_scrape_memory_pinned`, `scrape_charges_held_and_refunded_on_every_path`, `agent_charge_held_until_encoded`, `joined_gathers_hold_their_own_charge`, `max_legal_body_scraped_with_an_idle_pool`, `merge_refusal_fails_only_the_largest`) |
| `agent_label_pairs.json` | `agent-label-pairs`: an agent body whose series hold more than 131072 label pairs together → `expfmt::TOO_MANY_LABEL_PAIRS`, that agent's scrape refused (Go: no cap); `not_refused`: 131072 or fewer | `tests/agent.rs` (`agent_label_pair_cap`) |
| `resolver_inflight_cap.json` | `resolver-inflight-cap`: a people-resolver UDP query past 256 in flight or 32 from its source → dropped, no answer (Go answers); an upstream UDP answer over 4096 bytes → asked again over TCP (SERVFAIL without TCP; Go reads it) | `tests/resolver.rs` (`deny_side_resolver_inflight_cap_pinned`, `inflight_places_back_on_every_path`, `upstream_udp_answer_over_4096_retried_over_tcp`) |
| `people_per_source_cap.json` | `people-per-source-cap`: a SYN to an open people-netstack port from a tunnel source that holds 256 accepted TCP sockets (with its half-open ones; all ports, until freed) → RST+ACK at once ("connection refused"), counted in `wg_netstack_refused_total{reason="per_source"}` (Go: SYN-ACK, no per-source bound); `not_refused`: at 256, a second source, one freed admits exactly one, the link role uncapped | `tests/netstack.rs` (`deny_side_people_per_source_cap_pinned`, `per_source_cap_refuses_a_tunnel_dial_at_once`) |
| `people_redirect_target.json` | `people-redirect-target`: a people :80 request whose target's RequestURI doesn't start with exactly one `/` (opaque `http:a@b` / `mailto:a@b` / `http:opaque`, `*`, `//…`) → 400 `no host` (Go: 308 with the target's bytes in the Location's authority, or a `//` path) | `tests/people.rs` (`redirect_vectors`) |
| `harness.json` | the differential harness's pins (`tests/wg_diff/run.py`): per scenario and step, the deny-side class (one of the rows above, bold in PORTING.md's Deny-side classes), the components that may differ and the pinned Rust (and Go) answer; plus `go_normalisations` (recorded differences that are no allow or deny: `device-log-lines`, `agent-content-encoding`'s request header) | the deleted CI `wg-diff` (`run.py`; `tests/wg_diff/test_harness.py` checked the file loads); its run's export is `tests/diff_fixed.rs`'s |
| `replay.json` | the protocol replay's pins (`tests/wg_replay/run.py`): per case and step, a transport class (bold in PORTING.md's "Transport class": `netstack-tcp-timestamps`), the components and the fields that may differ; Rust allowing what Go denies is CRITICAL and never pinned | the deleted CI `wg-replay` (`run.py`; `tests/wg_replay/test_replay.py` checked the file loads); `tests/replay_tunnel.rs` checks its export's classes against it |

## The differential harness's pins (`harness.json`)

`run.py` (CI job `wg-diff`) compares the Go and the Rust wg step by step.
A step where Rust refuses what Go admits fails the run unless a pin here
names its scenario and step (regular expressions, matched whole), a class
written in bold in PORTING.md's "Deny-side classes" section and named by
a row of the table above (its Class column), lists every component that
differs and matches the pinned `rust` answer (and `go`, when given; an
`outcome` pin compares the keys it lists). A pinned step where Rust
allows fails (`pin_turned_allow`), and so does a pin no full run uses
(`stale_pin`). No pin accepts a CRITICAL (Rust allowing what Go denies,
or keeping open a connection Go closed): it is checked first. A new
difference is never pinned by regenerating: add the class to PORTING.md
and its row here first, then its pin by hand.
