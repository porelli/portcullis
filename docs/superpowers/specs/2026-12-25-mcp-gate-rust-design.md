# mcp-gate in Rust — design

Status: approved by the user (2026-12-25, "yes to all"; the rulings are
recorded under "User rulings (2026-12-25)" at the end). This is stage 3 of the Go/Python →
Rust security rewrite. Stage 1 (group-gate) has shipped. Stage 2 (enroll,
the wg service and the forwarder) follows
`docs/superpowers/specs/2026-12-22-rust-stage2-design.md`. The forwarder
and enroll are on main; wg is on `feat/rust-wg`. After this stage comes the
hardening pass on all the Rust code (fuzzing campaigns, cargo-audit/deny,
clippy, container checks).

This design reuses the stage 2 rules unchanged wherever it says "as stage
2": the shared conventions, `gocompat`, the oracle (D7), the harness shape,
the fixed-vector replay, D3 (non-deterministic outputs), D4 (allow and deny)
and D21 (vector budget). `enroll/PORTING.md` and `wg/PORTING.md` (on
`feat/rust-wg`) record the lessons. Its own rulings are numbered **M1–M26**
so they don't clash with stage 2's D numbers.

## Why

mcp-gate is the only path from an AI client to a person's apps. It:

- checks a Keycloak access token for exactly one resource;
- checks that the person is in that resource's population *right now*;
- injects the person's app credential (decrypted from the Hub's age
  ciphertexts) or their identity headers plus the caller secret;
- applies tool policy and confirmations;
- writes the AI access log.

A bug here means "an AI client acts as another person", "a credential
leaks" or "a destructive call runs without the person's confirmation".

The gate today is 10.2k Go lines (main + its internal packages) with 160
top-level tests (11 more `t.Run` sites), in 9.5k test lines. It also depends on 18k lines of the official
MCP Go SDK (`go-sdk` v1.9.1: `mcp` 16.3k, `internal/jsonrpc2` 1.3k, `auth`
1.1k). The gate uses that SDK as both server (facing the person) and client
(facing each companion).

Go is memory-safe already, so the gain is the same as in stage 2:

- types that make "allowed" and "identity injected" impossible to build
  without passing every check;
- exhaustive matching;
- no nil-pointer panics, no data races;
- linear-time regexes;
- one auditable dependency tree with one toolchain across the security
  components.

## Goals

- A Rust `mcp-gate` whose externally visible behaviour is **identical** to
  the Go one. That covers:
  - the same listeners, routes and subcommands;
  - the same inputs: requests, the Hub's three files, the age key, the Hub
    secret, env;
  - the same outputs: status, headers, bodies, SSE event sequences,
    access-log lines, `.gen` files, log-port answers, stderr lines;
  - the same backend traffic: JWKS fetches, Hub `/internal/*` calls, Hub
    `/mcp/*` forwards, and companion upstream requests byte for byte, with
    identity headers and canonical arguments.
- Equality is **proven** with proof bar B (one recorded deny-side class,
  listed in `mcp-gate/PORTING.md` and pinned as vectors), then shown on
  real traffic by a short shadow run on the test server.
- Cut over, then delete the Go code, with no back-compat and no dual mode.

## Non-goals

- No contract, Hub, gate-file, credentials-file, access-log or log-port
  format change. The only exceptions are the recorded ones below.
- No new features, and no protocol versions beyond the three the gate
  speaks today (`2025-06-18`, `2025-11-25`, `2026-07-28`).
- **No crypto posture change.** The gate keeps accepting exactly RS256 and
  ES256 Keycloak tokens. The P-384 / ES384 move comes after the port (user
  ruling 2026-12-22) and is a follow-up (see "Follow-ups").
- No performance target beyond the floor in "Memory, CPU and performance".

## Anti-goals (failure even if it "works")

- Any input that Go refuses and Rust accepts. This covers:
  - a token, client, audience, scope, population, sign-in rule, `Origin`
    or protocol version that Go refuses;
  - a tool call that Go refuses by policy, by mode or for lack of a
    confirmation;
  - an upstream request Go wouldn't send, or one carrying other headers or
    other argument bytes;
  - a Hub call Go wouldn't make;
  - an elicitation, sampling or roots request Go wouldn't pass on;
  - a config, credentials or age file that Go refuses.

  The reverse (Go accepts, Rust refuses) is a failure too, just not a
  security failure. Every case either way goes to the user (M3).
- Start-up or file loading that is more permissive on malformed env, files
  or keys.
- A request, an SSE stream, an upstream answer or a Hub answer that can
  crash or hang the process. One crash cuts AI access for everyone.
- Secrets anywhere they don't belong: argv, logs, the access log, errors,
  diff reports, shadow output or CI output. The secrets are:
  - bearer tokens;
  - decrypted app credentials and caller secrets;
  - the Hub secret;
  - the age identity;
  - tool arguments and results (they may hold personal data, so they are
    treated as secrets).

## Constraints

- **The specification** is:
  - the contract (`portcullis-docs` `docs/guides/integration-contracts.md`):
    §15 intro, §15.1–§15.10, §4.1 (`user-attributes.json`), §4.2 (polling),
    §8.1 (methods, amr table, rules, impersonation) and §20.10 (the log
    port);
  - the operator pages `docs/operations/ai.md` and
    `docs/guides/connect-your-ai.md`;
  - the Go doc comments.

  **The code wins** when they disagree (as stage 2's D16). For example, the
  §15 intro says "a Go service … the official MCP Go SDK". That text
  changes, the behaviour doesn't.
- **The Go gate is frozen.** No fixes go into Go. The only Go files added are
  test files: the oracle, the `oracle_*_test.go` files, as stage 2's D7.
  A porting issue is fixed only in Rust, as a recorded deny-side case. Any
  case where Rust would allow what Go denies goes to the user (M3).
- **Same image and runtime:**
  - image name `portcullis-mcp-gate` (core-built, `scripts/gen-images-yaml.py`
    CORE_BUILT);
  - uid/gid 10005 with `group_add ["10001"]`;
  - `/data` 10005:10001 0750, re-asserted at start (the gate refuses to
    start otherwise);
  - read-only root filesystem, tmpfs `/tmp`, port 8080;
  - `HEALTHCHECK mcp-gate healthcheck` and `ENTRYPOINT ["mcp-gate"]` at
    `/usr/local/bin/mcp-gate`, with `ENV PATH=/usr/local/bin` so
    `docker run … keygen` and `rt_exec` keep working;
  - the log port `MCP_GATE_LOG_LISTEN` (`:8092` in HA).

  Compose (`docker-compose.yml` service `mcp-gate`), the chart
  (`charts/portcullis/templates/mcp-gate.yaml`, `portcullis.haGate`) and
  `scripts/lib/mcpgate.sh` keep working. The only edits are dropping
  `GOMEMLIMIT` and the in-container shell uses listed under "Image and
  hardening checks".
- **Memory:**
  - compose `mem_limit: 1g` and the chart's `"memory" "1Gi"` limit stay;
  - `pids_limit: 256` stays, so tokio's thread pools are capped (M14);
  - the chart's `memoryPeakMi.mcp-gate` (10.7 today) is re-measured by the
    values.yaml method and updated in the cut-over PR;
  - the request (peak × 1.25, rounded up to 16 Mi) must still fit.
- Fail closed everywhere. Never weaken access control.
- **Reproducible builds,** as stage 2 (shared conventions): same toolchain
  file, same lints, same Dockerfile shape. The `build-and-test` "upgrade"
  step needs it: it fails if mcp-gate is recreated while its image content
  is unchanged.
- **Dependabot** (`.github/dependabot.yml`; start from the file as wg's
  merge leaves it, since `feat/rust-wg` rewrites it):
  - add `/mcp-gate` and `/mcp-gate/fuzz` to the `cargo` entry, the fuzz one
    with `allow: dependency-type: all` like group-gate's, and add the crate
    to `rust-hardening.sh locks`;
  - **`/mcp-gate` stays in the shared docker entry.** The Rust Dockerfile's
    rust builder moves in the `builders` group, for the one-rust-builder
    check;
  - drop `/mcp-gate` from the `gomod` entry (group `go`) only in the
    deletion commit;
  - `tests/e2e/mcpclient` stays Go and keeps its `gomod` line: it is the
    independent MCP client in the loop, like `tests/e2e/vpn-client` for wg.

  **The freeze needs a PR on main.** Dependabot reads its config only from
  main, and auto-merge merges green gomod patch bumps. So a small PR on main
  at the start of the work adds an `ignore` for every dependency of
  `/mcp-gate`'s gomod directory. A feature-branch edit would change
  nothing.
- **Never named in this repo:** the private repo, the AWS profile or the
  account id.

## Approach (chosen)

This is the same choice the user made for group-gate and stage 2:

1. An **exact port proven by comparison** with the Go binary: ported tests,
   Go-oracle vectors, a live differential harness, then fixed-vector
   replay after Go is deleted.
2. A short **shadow run** on the test server: passive first (Phase A),
   then a canary (Phase B).

The rejected alternative is the same as before. Porting and redesigning at
once (for example a typed gate file, or dropping the per-person SDK servers)
would make a behaviour difference impossible to tell apart from the
redesign.

**The one hard question is the MCP SDK layer** (ruling M1, question Q1).
The gate's visible bytes are mostly go-sdk's:
- initialize results, JSON-RPC error codes and texts, session ids;
- Streamable HTTP status codes and headers, SSE framing and event ids;
- pagination cursors;
- the client's initialize, `notifications/initialized`, the GET stream,
  reconnects and DELETE.

The official Rust SDK (`rmcp`) makes different choices at every one of
those points. Equality with it could only be an interop-style equality
like wg's tunnel (stage 2 D2), with a large recorded class on allow paths.
That conflicts with proof bar B, which compares allowed answers byte for
byte. So the design ports **the reachable subset of go-sdk v1.9.1 by
hand**, as crate-local modules, the same way stage 2 ported miekg/dns and
expfmt.

## What mcp-gate does today (behaviour inventory)

This inventory is the minimum the ported tests, vectors and harness must
pin. The builder extends it from the code (D16). Each item is "preserve
exactly" unless it is marked as a recorded difference.

### Process, subcommands, env

- `mcp-gate [serve]` (no argument means serve), `keygen` and `healthcheck`.
  Anything else prints `usage: mcp-gate [serve|keygen|healthcheck]` to
  stderr and exits 2 (CI greps it).
- **`keygen`** prints three lines:
  - `# created: <RFC 3339 UTC>`;
  - `# public key: age1…`;
  - `AGE-SECRET-KEY-1…`.

  `scripts/lib/mcpgate.sh` greps `^AGE-SECRET-KEY-1` and
  `^# public key: age1[0-9a-z]+$`. It runs offline in the image.
- **`healthcheck`:**
  - GET `http://127.0.0.1:<port of MCP_GATE_LISTEN>/healthz` with a 3 s
    timeout;
  - exit 0 on 200, and print up to 4096 bytes of the body to stdout (that
    goes into Docker's health log, which `scripts/lib/status.sh`
    `_st_mcp_refusing` reads);
  - exit 1 otherwise;
  - Go's default client follows redirects, and a listen value of `:`
    (empty port) dials port 80 (`main.go:91-109`). Both are ported as is.
- **Env:**

  | Variable | Default |
  |---|---|
  | `MCP_GATE_LISTEN` | `:8080` |
  | `MCP_GATE_HUB_DATA` | `/hub-data` |
  | `MCP_GATE_DATA` | `/data` |
  | `MCP_GATE_AGE_KEY_FILE` | `/run/portcullis/mcp-gate/age.key` |
  | `MCP_GATE_HUB_SECRET_FILE` | `/run/portcullis/mcp-gate/hub-secret` |
  | `MCP_GATE_JWKS_URL` | Keycloak's internal certs URL |
  | `MCP_GATE_HUB_URL` | `http://hub:8890` |
  | `MCP_GATE_LOG_LISTEN` | unset = off; it must be `[host]:port` |

  An empty value means the default.

  go-sdk also reads `MCPGODEBUG`, and Go reads `GODEBUG`. Neither is set
  anywhere (M18).
- **Start-up refusals:** each is `mcp-gate: <error>` on stderr through
  `log.Fatalf`, exit 1.
  - **the age identity:**
    - unreadable;
    - not exactly one identity (`age identity <path>: not exactly one X25519 identity`);
    - not X25519;
  - **the Hub secret:** unreadable, or under 32 characters after
    `TrimSpace`;
  - **the Hub URL:** not `http(s)://host[:port]`, or a secret with
    characters outside 0x21–0x7e (`portcullis.New`, `hubapi.New`);
  - **the Hub data dir:** missing, or not a directory;
  - **the access log:** the directory and file can't be made 0750 / 0640
    with group 10001;
  - **the log port:** a bad value, or a listen failure;
  - **the main listener:** a bind failure.

  **The order is pinned** (stderr is compared):
  1. the identity;
  2. the Hub secret;
  3. `hubapi.New`;
  4. `config.Open`;
  5. the access log (mkdir, chmod);
  6. `portcullis.New`;
  7. the store, bridge and aggregate goroutines start;
  8. only then is the log-port value checked (`main.go:181`);
  9. `listening on` is printed **before** the bind (`main.go:205`), so a
     bind failure prints it and then exits 1.
- **Lifecycle:**
  - SIGTERM and SIGINT give a 10 s graceful shutdown;
  - at start the gate logs `mcp-gate: listening on <addr>` (CI greps it)
    and, with the port on, `mcp-gate: log port on <addr> (GET /v1/log)`.

### Listeners

- **The main listener** (`newServer`):
  - `ReadHeaderTimeout` 10 s, `ReadTimeout` 60 s, `IdleTimeout` 120 s;
  - `MaxHeaderBytes` 64 KiB (plus Go's 4096 of slack);
  - no `WriteTimeout`, because SSE streams last up to the upstream timeout;
  - HTTP/1.1 only, the same as Go (the gate never speaks h2c);
  - each allowed body gets an extra 30 s read deadline (`bodyReadTimeout`).
- **The log port** (`logport.go`):
  - at most 4 connections; `Accept` waits for a slot;
  - each connection is clamped to 30 s from its accept;
  - keep-alives off;
  - `ReadHeaderTimeout` 10 s, `ReadTimeout` 10 s, `WriteTimeout` 30 s;
  - `MaxHeaderBytes` 16 KiB;
  - one read at a time, held until its answer is written.

### Routes and the request pipeline (main listener, `newHandler`)

The checks run in this order. Every refusal names the access-log decision
it writes (§15.8). "Low" means low priority: `WriteLow` (at most 50/s, and
never the half of the queue kept for admitted lines).

1. **Request target** (`authz.Target`): it must be origin-form `/…`, not
   `//…`, with no escapes (`RawPath` empty, `EscapedPath == Path`, the raw
   path equal to the decoded one). Otherwise:
   - `400 bad request target` (`http.Error` text and headers);
   - no access-log line.
2. **`/healthz` from loopback** (an IP that `net.ParseIP(host).IsLoopback`
   accepts):
   - `200 ok\n`;
   - while the snapshot has `Err`, a second line:
     `refusing every AI request (503): <err>\n`;
   - no log line.

   `/healthz` from another address falls through to the resource lookup
   (404).
3. **`/.well-known/oauth-protected-resource…` prefix** (`meta.Handler`):
   - every answer has `Cache-Control: no-store` and
     `X-Content-Type-Options: nosniff`;
   - a method other than GET/HEAD: `405` with `Allow: GET, HEAD`;
   - off, unusable or `Err`: `503 AI support is off on this Portcullis`;
   - a bad target: 400;
   - a bare prefix or an unknown resource: `404 page not found`;
   - otherwise `200 application/json`, `json.Marshal` of
     `{resource, authorization_servers: [issuer], scopes_supported: [scope], bearer_methods_supported: ["header"], resource_name: "<label> on Portcullis"}`,
     with Go's HTML escaping and no trailing newline;
   - no access-log line.
4. **`authz.Check`** (`ri.d`), in this order:
   - bad target: 400 `bad_target`;
   - snapshot `Err`: 503 `config`, "AI support is unavailable: the gate's
     configuration can't be read";
   - off, no file, or `enabled:false`: 503 `off`, `OffMessage`;
   - no resource for (`NormalizeHost(Host)`, exact path): 404
     `no_resource` "not found";
   - **401s** carry `WWW-Authenticate: Bearer resource_metadata="<meta>", scope="<scope>"`,
     message "sign in required". In order:
     - `no_token`: exactly one `Authorization`, scheme case-folded
       `Bearer`, split on the first space, and a non-empty token;
     - `bad_token` for:
       - a token over 16 KiB, or one that isn't compact JWS;
       - a pinned issuer that differs;
       - go-oidc `Verify` failing (RS256/ES256 only, the issuer exact, the
         key set's `VerifySignature`);
       - claims that don't decode;
     - `typ` ≠ `Bearer`;
     - `expired`: `exp` missing, or not after now − 60 s;
     - `not_yet_valid`: `nbf` or `iat` after now + 60 s;
     - `client`: `azp` ∉ the resource's `clients`;
     - `audience`: `aud` lacks the URL, or holds another http(s) value
       (case-folded prefix).
   - **The username:**
     - `preferred_username` must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`;
     - it is lowercased, then `ValidUsername` is checked again;
     - otherwise the user is `""`.
   - **403s** (no challenge except for the scope). In order:
     - `scope` (Fields-split): `WWW-Authenticate: Bearer error="insufficient_scope", scope="…", resource_metadata="…"`,
       "insufficient scope";
     - `impersonated`: an `act` or `pc_imp` key present, any value
       including null, "a session as someone else can't use AI tools";
     - `population`: an empty user, not a member, or at or past
       `expiring`; "not allowed";
     - `sign_in`: `rule.Satisfied(TokenMethods(amr, methods))` false,
       "`<label>` needs a stronger sign-in than this connection has";
     - `origin`: checked only when an `Origin` is present (`authz.go:281`;
       no header passes). One `Origin` header is taken as is; several
       count as `null`. A present value must be in `allowed_origins`.

   Every refusal goes through `http.Error(w, message, status)`, plus
   `WWW-Authenticate` when one is set, and the stderr line
   `mcp-gate: <M> <host><path %q> <status> deny:<reason> user=%q client=%q`.
   Its access-log line is low priority, with decision `deny:<reason>`.
5. **The in-flight caps**, POST only (`limits.InFlight`):
   - the charge is `Content-Length` when it is between 0 and the maximum,
     else the maximum, times 3 (minimum 64 KiB);
   - more than 6 POSTs from one person: `429` "too many requests in flight;
     try again later", decision `rate_limited`;
   - no room in the 512 MiB budget within 2 s: `503` "the gate is busy; try
     again later", decision `deny:busy`;
   - both carry `Retry-After: 1`.
6. **The body:**
   - the read is limited to max + 1 (8 MiB + 1);
   - a timeout: `408 request body too slow`, `deny:body_timeout`;
   - another read error: `400 cannot read the request`, `deny:protocol`;
   - over the maximum: `413 request too large`, `deny:too_large`;
   - then the charge shrinks to the real size.
7. **`authz.CheckProtocol`:**
   - **the version:**
     - one `MCP-Protocol-Version` header at most, and it must be supported;
     - every message except `initialize` needs the header, responses and
       notifications included;
     - for `initialize`, the body's `protocolVersion` must be supported
       and equal the header if one is set;
     - an empty body needs a header;
   - `_meta.protocolVersion`, when present, equals the effective version.
     The check is skipped when params aren't an object;
   - **on 2026-07-28:** exactly one `Mcp-Method` equal to the method, and,
     for `tools/call`, `prompts/get` and `resources/read` only, exactly one
     `Mcp-Name` equal to the tool or prompt name or the resource URI;
   - **the JSON dialects:** `Name`, `InitializeVersion` and the `_meta`
     check decode with **stdlib** encoding/json (case-insensitive, last
     duplicate wins), while the SDK later decodes the same bytes with
     segmentio (exact keys). See M9 and Q6 for what that lets through;
   - **refusals:** each is HTTP 400 with the body
     `{"jsonrpc":"2.0","id":null,"error":{"code":<n>,"message":<Go %q>}}`
     and decision `deny:protocol`. The codes are:
     - −32700: not a JSON-RPC message;
     - the SDK's unsupported-version code;
     - −32020: a header mismatch.

   The message is Go's `%q` quoting, not JSON escaping; this is pinned by
   vectors.
8. **`parseCall`:**
   - SDK decode (segmentio JSON, case-sensitive);
   - for `tools/call`, `CallParams` refuses keys that repeat after case
     folding, and keys that fold to an SDK field name but are spelled
     differently. The refusal is 400, code −32600, "tools/call params must
     be one object with distinct keys", `deny:protocol`.
9. **G28 reservation**, `tools/call` only:
   - the log is unhealthy or no slot is free: `503 AI activity can't be
     logged right now`, `deny:unloggable`;
   - a slot is never left unused: it is released on every path.
10. **The limits** (`limits.Allow(user, resource, toolCall)`):
    - **the windows:**
      - per person and resource: a 60 s window plus a `x/time/rate`
        bucket for the burst;
      - per person, across resources: a 60 s window;
      - per person and resource, `tools/call` only: a 60 s window;
    - a refusal consumes nothing;
    - over a limit: `429 too many requests; try again later` with
      `Retry-After` = ceil(wait s), at least 1, decision `rate_limited`.
11. **Dispatch by kind.** The checked body is put back on the request.
    - **companion** → `bridge.ServeResource`, **aggregate** →
      `aggregate.ServeHTTP`:
      - the gate sets `X-Portcullis-Gate-Request` to a fresh `rand.Text()`,
        replacing any client copy;
      - one access-log line per upstream call comes from the events;
      - when no event wrote a line, `fallbackDecision(status)` gives it
        (`gate.go:356-376`):
        - 0 → `deny:client_gone`, 2xx → `allow`;
        - 400 → `deny:protocol`, 403 → `deny:population`,
          404 → `deny:session`, 405 → `deny:method`,
          413 → `deny:too_large`, 503 → `deny:off`;
        - else `deny:refused`.

        The line goes into the reserved slot if there is one, else a normal
        write for `allow` and a low-priority one otherwise
        (`gate.go:378-388`).
    - **portcullis_admin / portcullis_people** → `portcullis.Hub.Serve`:
      - the gate header is removed (`main.go:400`), so the request id never
        reaches the Hub;
      - `tools/call` arguments that `canon.Arguments` refuses get 400, code
        −32602, the text "arguments Portcullis can't check (they must be
        one JSON object without repeated keys, with numbers that keep their
        exact value)", `deny:bad_arguments`;
      - one line, with `upstream_status` = the Hub's status, and decision
        `deny:upstream` when nothing answered and the gate wrote 502.
    - **a kind nothing serves:** `503 MCP forwarding is not available in
      this build`, `deny:unavailable`, and a log line.

**Access-log line fields:**
- `method` passes only `^[a-z]+(/[A-Za-z_]+){0,3}$` (≤ 64 characters), else
  `[invalid]`;
- `tool` is `ValidToolName` or `[invalid]`, on `tools/call` only;
- `args_sha256` is set on `tools/call` only, when the arguments
  canonicalise;
- `confirmation_id` passes only the §15.6 id shape;
- every string is redacted (the gate's known secrets → `[redacted]`), then
  clipped to 512 bytes on a UTF-8 boundary;
- the key order is the contract's (`wire` struct).

### Companions (`internal/bridge`, contract §15.5)

**Sessions and handlers:**
- One go-sdk `Server` per (person, resource URL). Its `Implementation` is
  `{Name: "portcullis-mcp-gate", Title: "<label> on Portcullis", Version: "1"}`.
  Its capabilities are tools, resources and prompts. It supports exactly
  the gate's three versions.
- **The handlers:**
  - each server gets a stateful `StreamableHTTPHandler` with
    `SessionTimeout` 10 min and `MaxRequestBodyBytes` 8 MiB, local-host
    protection off;
  - the handler is wrapped in `auth.RequireBearerToken`, whose verifier
    takes the identity authz put in the context: `UserID` =
    `user\0url`, `Extra.client` = `azp`;
  - a request whose `Mcp-Protocol-Version` is lexically ≥ `2026-07-28` goes
    to one shared **stateless** handler instead. CheckProtocol has already
    refused unsupported values, so only `2026-07-28` reaches it.
- **Session ids** are per handler, so another person's id answers 404.
- **Sessions per key:** at most 16 live downstream sessions per key; a new
  initialize evicts the oldest.
- `Set-Cookie` is dropped from every answer (`noCookie`).
- **The re-check in `ServeResource`:**
  - not allowed: `403 forbidden`;
  - snapshot unusable: `503 AI support is off on this Portcullis`;
  - not a companion any more: `503 MCP forwarding is not available for
    this resource`;
  - not a member: `403 forbidden`.

**Middleware and forwarding:**
- `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`,
  `resources/read`, `prompts/list` and `prompts/get` are forwarded.
  `completion/complete`, `resources/subscribe` and `resources/unsubscribe`
  get −32601 "not supported through Portcullis". The rest reach the SDK
  itself: `initialize`, `ping`, `server/discover`, notifications.
- **`forward`** emits one Event per request. Its checks run in this order:
  - **the binding:** the session's `TokenInfo.UserID` must equal the route's
    binding, else `deny:token` −32602 "not allowed";
  - **the resource:** the current snapshot's resource must be a companion,
    and `aggregate:true` through the aggregate, else `deny:off` −32603;
  - **the client:** the resource's own `clients`, else `deny:client`;
  - **the population:** else `deny:population`;
  - the link: its own for a session, the pooled one for sessionless or
    aggregate requests;
  - **`tools/call`, the arguments:**
    - more than 8 input responses: `too_many_inputs`;
    - an input response that isn't an elicitation result: `sampling`;
    - `canon.Arguments` refuses them: `bad_arguments`;
  - **`tools/call`, the policy:** `CallDecision` (`never`, `read_only`,
    `bad_tool`);
  - the upstream session (identity first);
  - `dispatch` under the upstream timeout.
- **`dispatch`:**
  - **requests and results are rebuilt from fixed field lists,** so the
    transcripts depend on these lists:
    - `resources/read` forwards only `URI`, `prompts/get` only `Name` and
      `Arguments`, and the lists only `Cursor`;
    - results drop `_meta` and every field not listed;
    - the port copies the lists exactly;
  - **an upstream without a capability:**
    - lists answer empty;
    - `tools/call`, `resources/read` and `prompts/get` get −32601 "`<label>`
      doesn't offer this";
  - `tools/list` goes through `FilterTools` and records annotations;
  - a `read` or `get` that needs input is refused, "… asked for input
    here, which Portcullis doesn't pass on".
- **`callTool`:**
  - **the gate's own `portcullis-gate:` states** (10 min, single use, at
    most 4096 overall and 16 per person):
    - `stateConfirm` takes the elicitation answer, and no answer counts as
      `cancel`;
    - `stateContinue` continues the companion's state without a second
      confirmation;
  - **annotations:** destructive ones are sticky, at most 10,000 names per
    link (the cap refuses every call); a template warning is logged once
    per (URL, folded name);
  - **the confirmation:** `Confirm.Before`, then `deliverConfirmation` by
    version and the client's capability (input_required, or
    elicitation/create with a 60 s wait, or the text);
  - **the call itself:** at most 10 input rounds, at most 8 requests per
    round;
    - sampling or roots refuse the call (`deny:sampling` / `deny:roots`,
      as isError);
    - URL elicitations are allowed only to the resource's hosts and
      `people.<d>`;
    - a sessionless client gets `input_required` back;
    - an older session is asked through `ss.Elicit` (60 s, else decline);
    - "asked for input too many times" ends it.
- **`failure`** words the errors:
  - **an `IdentityError`:**
    - `rate_limited`, the one decision with no `deny:` prefix;
    - shown as isError on `tools/call` when `Tool` is set, else −32603;
  - too large: `deny:too_large` "result too large";
  - a timeout: `deny:timeout` "`<label>` took too long to answer";
  - **an upstream JSON-RPC error:** passed on with its code and with its
    message clipped to 1024 bytes; its `data` is dropped. **This is
    allow-side.** The event keeps `Decision = "allow"` and
    `upstream_status` 200 (`bridge.go` `failure`, the `errors.As(err, &re)`
    branch), so it is compared exactly and never falls under the deny-side
    class. Too-large and timeout answers also keep `upstream_status` 200;
  - **anything else:** `deny:upstream`, `upstream_status` 502 if a session
    existed, the stderr line `mcp-gate: <method> <url %q> user=%q: upstream
    error: <err>`, and "`<label>` is unavailable right now".
- **`Reconcile` / `Run`:**
  - they run every 1 s on a snapshot change and every minute regardless;
  - they close leavers' links and sessions, links whose fingerprint
    changed (upstream, identity fields or version), and idle pooled links
    (10 min).

**Upstream links** (`upstream.go`):
- **The client:** an SDK client `{Name: "portcullis-mcp-gate", Version: "1"}`.
  - **Its capabilities:** only `elicitation.form` and `elicitation.url`.
  - **Its options:** multi-round-trip off; `ToolListChanged` resets the
    annotations; a receiving middleware refuses sampling and roots with
    −32601 "declined by Portcullis", and logs the event.
- **The transport:** `StreamableClientTransport` to the upstream URL, with
  `MaxEventSize` = max result + 1 MiB, never a redirect. It speaks the
  newest common version.
- **Elicitations:** an in-band one from a 2025-x companion goes to the
  newest in-flight downstream request on that link (60 s wait); otherwise
  it is declined.

**Identity** (`identity.go`):
- **The transport:**
  - it re-reads the resource and the membership on every request, else
    `off`, `config_changed` or `population`;
  - the URL must be exactly the upstream one, else "refused: not this
    resource's upstream";
  - **the headers it keeps:** only the allowlist `Content-Type`, `Accept`,
    `Mcp-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Session-Id`,
    `Last-Event-Id`, plus `Mcp-Param-*`;
  - it then adds the identity headers, `User-Agent: portcullis-mcp-gate`
    and an empty `Host` override;
  - it strips `Set-Cookie` and `Set-Cookie2` from the answer;
  - **result bounds:** 16 MiB in total for JSON, 16 MiB per SSE event;
    either ends with "result too large".
  - A DELETE after the person left reuses the last identity (memory only),
    or isn't sent.
- **app_token:**
  - **the header value:** `format` with `{credential}` replaced, or
    `basic_user` with `{username}` replaced, giving
    `Basic base64(u:secret)`;
  - a `:` in the user is refused;
  - **without a credential**, one mint runs per (resource, user)
    (singleflight, ≤ 20 s), then the file is polled every 250 ms;
  - **the mint outcomes:** `no_account`, `mint_failed`, `population`,
    `rate_limited`, `mint_pending` or `hub_unavailable`, each with its
    text.
- **identity_headers:** `X-Forwarded-User`; `X-Forwarded-Email` and
  `X-Auth-Request-Groups` from `people`; the attribute headers of
  `user-attributes.json` v2; and last the caller-secret header, which wins.

**Policy** (`policy.go`):
- `ValidToolName` `^[A-Za-z0-9_.\-/]{1,128}$`;
- case-folded `*` globs, and `tool:method` (the arguments' `method`);
- the order: never, then read_only, then confirm or the destructive
  annotation;
- `FilterTools` hides invalid names and `never` tools, and `writes` tools on
  read_only.

### The aggregate (`internal/aggregate`, §15.9)

- **The server:** one go-sdk server per (person, `signin.Key(methods)`,
  azp), with a real feature registry, at most 16 sessions per key. Its
  `instructions` are the fixed first line plus "`<label>` is unavailable
  right now" lines.
- **Eligibility:** companions with `aggregate:true` (app_token and
  identity_headers ones only), plus the people resource.
  `resources/templates/list` always answers empty. Each is admitted only if the upstream's own clients,
  population, `expiring` and rule allow; never delegate tools, never admin
  tools.
- **Names:**
  - `ToolName` = `<instance>__<tool>`, `portcullis__<tool>` for people
    tools;
  - more than 64 characters: 55 characters + `_` + 8 hex of sha256;
  - any collision (literal, shortened or case-folded) drops both;
  - names are never parsed back.
- **Lists:**
  - **fan-out:** at most min(fanout, 4) upstreams at once, within 30 s;
  - **bounds:** 100 pages and 1000 items per upstream and kind; 4 MiB per
    upstream and 8 MiB in total;
  - **caching:** 60 s, dropped per snapshot and at the earliest
    `expiring`;
  - registry changes send `list_changed`, after the SDK's 10 ms debounce;
  - the SDK's own pagination cursors are **gob**-encoded page tokens,
    decoded from client input.
- **Calls:**
  - the name is looked up in the person's table, else `deny:unknown`;
  - the per-upstream checks run again; their texts are `denyText`;
  - per-upstream limits are answered in-band, as `rate_limited`;
  - companions go through `bridge.Forward` (`via: aggregate`);
  - people tools go through `portcullis.Hub.People`: an SDK client to
    `/mcp/people` with no elicitation capability.
- **`Reconcile`** prunes leavers' names at once.

### The Portcullis resources (`internal/portcullis`, §15.7, §15.10)

- **The proxy:** a raw HTTP reverse proxy to `MCP_GATE_HUB_URL` + `/mcp/admin`
  or `/mcp/people`, never a URL from the file. No SDK is involved.
- **Request headers:**
  - from the client, only `Content-Type`, `Accept`, `Mcp-Protocol-Version`,
    `Mcp-Method`, `Mcp-Name`, `Mcp-Session-Id`;
  - the gate sets `X-Portcullis-MCP-Secret`, `X-Forwarded-User`,
    `X-Portcullis-AI-Client` and `X-Portcullis-AI-Resource`.
- **Answer headers:** only `Content-Type`, `Mcp-Session-Id`,
  `Mcp-Protocol-Version`, `Cache-Control`.
- **Bounds:** no redirects, no `Set-Cookie`, ≤ 16 MiB, ≤ 120 s; streamed
  through. A Hub answer of unknown length is cut at 16 MiB after its 2xx
  has gone out, and logged as allow (`copyBounded`).
- `People`: pooled SDK client sessions per (user, client, resource), idle
  for 10 min.

### Hub internal API client (`internal/hubapi`, §15.7)

- **The routes:** `POST /internal/credentials`, `POST /internal/confirmations`
  and `POST /internal/confirmations/consume`, each with
  `X-Portcullis-MCP-Secret`.
- **The answers:** strict JSON, at most 64 KiB, a 25 s default deadline, no
  redirects, no proxy.
- **Fail closed:** every unlisted status or body, a transport error, a
  timeout, a redirect, a 401 or a 5xx (other than mint's 502 `mint_failed`)
  is `ErrUnavailable`.
- **The previews:** `confirm.ArgsDigest` (sha256 of the canonical bytes)
  and `Preview` (the whole canonical JSON, at most 4 KiB, else
  "these arguments are too long to confirm safely", `deny:too_long`).

### Configuration store (`internal/config`)

- **Polling:** the store stats `mcp-gate.json`, `mcp-credentials.json` and
  `user-attributes.json` every 1 s by (dev, inode, size, mtime ns). Any
  change rebuilds one immutable snapshot.
- **The files:**
  - **`mcp-gate.json`:** missing means off;
  - **strict decode** (`checkShape` + `validate`, every rule of the file):
    a non-UTF-8 or invalid file, trailing data, a duplicate key, a missing
    field, a null or an unknown key refuses it (erratum 2026-12-25: Go
    replaces invalid UTF-8 in strings and keys with U+FFFD, it doesn't
    refuse; Rust follows);
  - **`mcp-credentials.json`** (`store.go` `loadCreds`, `decrypt`):
    - only active entries whose (instance, companion) is a companion in
      `mcp-gate.json` are age-decrypted (armored);
    - caller secrets are decrypted only for identity_headers companions;
    - decrypting more would refuse files Go accepts;
    - a plaintext that is empty, has control characters or isn't UTF-8 is
      refused. `credentials[i]` gets the long operator text and
      `caller_secrets[i]` a short one;
    - a plaintext over 64 KiB is "cannot decrypt";
  - **`user-attributes.json`:** group-gate's v2 rules. A bad file means no
    headers, never a deny. It logs one of `build()`'s two stderr lines.
  - **The stamp** uses `os.Stat`, which follows symlinks (the Kubernetes
    projected `..data` links). Rust uses `metadata()`, never
    `symlink_metadata()`.
- **Failures:** any refusal becomes `Snapshot.Err`, every request answers
  503, the last good config is dropped, and stderr logs
  `mcp-gate: every AI resource answers 503 until this is fixed: <err>`.
- **The shared vectors** are byte copies of the Hub's, and CI compares
  them:
  - `internal/config/testdata/mcp-gate.json` and `mcp-credentials.json`
    (the contract §15.4 bytes);
  - `internal/signin/testdata/signin_vectors.json`.

### Access log and log port (`internal/accesslog`, `logport.go`)

- **The file:**
  - `access.jsonl` 0640 and the directory 0750, group 10001;
  - a 4096-line queue with one writer that retries a failed line;
  - `Write` waits at most 50 ms;
  - `Healthy` is false after 30 s of failures or with the queue full;
  - `Reserve` is refused while the writer is failing, or stuck for 5 s on
    one line;
  - lines older than 90 days are pruned by an atomic rewrite;
  - `access.jsonl.gen` holds a random 32-hex token per creation or
    rewrite (with the log port only).
- **`GET /v1/log`:**
  - **the query:** `cursor` or `from` (RFC 3339 nano, not zero), `limit`
    1–10000 (canonical decimal, default 1000); errors in Go's texts. The
    map iteration picks which error text an input with several faults
    gets (D3, M8);
  - **the answer:** at most 4 MiB, `application/x-ndjson`, with
    `X-Portcullis-Next` and `X-Portcullis-Truncated`;
  - **refusals:** `410 cursor_expired`, `503 busy`,
    `500 the access log can't be read`, `404` for another path or a raw
    path, `405` with `Allow: GET`;
  - every answer carries `Cache-Control: no-store`.

### Outbound connections, total

| Target | When | Bounds |
|---|---|---|
| Keycloak JWKS | when a kid is unknown or the set is stale (throttle 60 s, or 5 s before the first success; 10 min max age) | single flight; 10 s; ≤ 1 MiB; no redirect, no proxy; a 5 s dial |
| the Hub, `/internal/*` | mint, create, consume | ≤ 64 KiB; 25 s |
| the Hub, `/mcp/*` | the Portcullis resources; the aggregate's people tools | 16 MiB / 120 s |
| companions `http://portcullis-mcp-<i>--<c>:<port><path>` | forwarded MCP | 16 MiB / 120 s; a 5 s dial; no compression; no proxy |

Nothing else.

**Name resolution:**
- **On Docker,** `keycloak` and `hub` come from `extra_hosts` (the hosts
  file), and companions from Docker DNS.
- **On Kubernetes,** everything goes through cluster DNS
  (`charts/portcullis/templates/mcp-gate.yaml`):
  - the JWKS at `keycloak-internal:8081`;
  - the Hub at `hub.<ns>.svc.cluster.local`;
  - companions through `dnsConfig.searches`.
- **Go's resolver** is the pure-Go one: the hosts file first, then
  search/ndots, A + AAAA, and the address fallback order.

The ruling is M25.

## Rust architecture

### Crate layout (`mcp-gate/`, in place, beside Go until the deletion commit)

The crate holds:
- `Cargo.toml`, a committed `Cargo.lock`, `rust-toolchain.toml` (the shared
  channel);
- `rust-vendor/gocompat/` (the byte copy);
- `src/`, `tests/`, `tests/vectors/`, `fuzz/`;
- `PORTING.md`, `Dockerfile` and `.dockerignore`.

The Go files stay until the last commit. The `.dockerignore` keeps the Go
sources out of the Rust build context. `Go.Dockerfile`, with its own
`Go.Dockerfile.dockerignore`, builds the Go image for the harness (wg's
pattern). Without that file, the Rust `.dockerignore` would break the Go
build.

The modules mirror the Go packages, so a reviewer can read them side by
side:

| Rust module | Go | Notes |
|---|---|---|
| `main.rs`, `cli` | `main.go` | subcommands, env, start-up refusals, signals |
| `server` | `newServer`, `newHandler`, `gate.go` | the pipeline as one function per stage; the dispatch |
| `authz` (`target`, `check`, `protocol`) | `internal/authz` | `Decision` is an enum; `Allowed` can only be built by `check` |
| `jose` | go-oidc v3.22.0 `Verify` + go-jose v4.1.9 `ParseSigned` / `JSONWebKeySet` + `keyset.go` | hand port of the acceptance sets (M5) |
| `config` (`file`, `creds`, `attrs`, `shape`, `store`) | `internal/config` | `checkShape` over `gocompat::json`'s token walker |
| `age` | filippo.io/age v1.4.0, X25519 decrypt, armor, bech32, keygen | hand port (M6) |
| `signin` | `internal/signin` | the same vectors as the Hub |
| `meta` | `internal/meta` | |
| `canon` | `internal/canon` (gowebpki/jcs v1.0.2) | hand port (M7) |
| `confirm` | `internal/confirm` | |
| `limits` (`window`, `rate`, `inflight`) | `internal/limits` + x/time/rate v0.16.0 | `rate` is an exact port of `Limiter` (float tokens, reservations) |
| `accesslog` (`log`, `read`, `cursor`) | `internal/accesslog` | |
| `logport` | `logport.go` | the bounded listener over `gocompat::http` |
| `hubapi` | `internal/hubapi` | |
| `portcullis` | `internal/portcullis` | streaming reverse proxy |
| `bridge` (`serve`, `forward`, `identity`, `upstream`, `policy`, `gatestate`) | `internal/bridge` | |
| `aggregate` (`serve`, `names`, `refresh`, `route`) | `internal/aggregate` | |
| `mcpsdk` (`jsonrpc`, `protocol`, `server`, `client`, `streamable_server`, `streamable_client`, `sse`, `auth`, `cursor`, `features`) | go-sdk v1.9.1 (the reachable subset) + `internal/mcpsdk` | M1 |
| `singleflight` | x/sync v0.25.0 `singleflight` | `DoChan` semantics |

**Types that carry the checks:**
- `authz::check` returns `Decision::Allowed(Admitted)`. The fields of
  `Admitted` are private and set only after every check has passed.
- `bridge::serve` and `aggregate::serve` take an `Admitted`, never raw
  headers.
- `identity::Headers` can only be built by `identity::compute` from the
  current snapshot.
- `CanonArgs` (the canonical bytes) can only come from `canon::arguments`.
  The upstream `tools/call` builder, the hash, the confirmation and the
  access log all take `&CanonArgs`, so "no parser differential" is a type
  rule.
- `Reservation` is a must-use guard that writes or releases on drop.

**Concurrency.** tokio multi-thread. Go's goroutines map to tasks. The
shared maps are behind `std::sync::Mutex`, held only for short
non-blocking critical sections, never across an await:
- the bridge's `entries`, `pooled`, `sessions`, `owners` and `order`;
- the aggregate's entries;
- the gate states;
- the limiter;
- the pending request ids.

**The snapshot** is an `ArcSwap`-like pointer. The design uses
`std::sync::RwLock<Arc<Snapshot>>` to avoid a new crate; the builder may
measure it.

### `mcpsdk`: the go-sdk v1.9.1 subset (ruling M1)

Ported line by line, only what the gate reaches:

- **`jsonrpc`:**
  - message decode with go-sdk's `internal/json`: segmentio/encoding
    v0.5.4 with `DontMatchCaseInsensitiveStructFields`, `UseNumber` where
    the SDK uses it, max depth 1000 (M9);
  - id forms; encode with encoding/json (HTML escaping).
- **`protocol`:**
  - the param and result types the gate touches, field order and
    `omitempty` as Go;
  - the `_meta` handling;
  - `InputRequired` / `NeedsInput` / `InputRequests` (SEP-2322);
  - `ElicitParams` modes.
- **`server`:**
  - `Server`, `ServerSession`, the receiving middleware chain;
  - initialize and version negotiation, `initialized`, `ping`,
    `server/discover`;
  - `subscriptions/listen` (2026-07-28);
  - the feature registry (tools, prompts, resources) for the aggregate:
    sorted listing, pagination with gob cursors (`encodeCursor` /
    `decodeCursor`), the 10 ms `list_changed` debounce;
  - `AddTool`'s refusals, which the aggregate's `add()` turns into
    `false`;
  - `ss.Elicit`;
  - the server's default discarding logger.
- **`streamable_server`:**
  - stateful sessions (`rand.Text` ids, `SessionTimeout`, 404 for an
    unknown id, `DELETE`);
  - the stateless mode;
  - the POST answers as JSON or SSE, by Go's rules;
  - the standalone GET stream;
  - `MaxRequestBodyBytes`;
  - `DisableLocalhostProtection`;
  - the session ↔ `TokenInfo.UserID` binding;
  - the status codes and texts;
  - the event ids and the default event store behaviour.
- **`streamable_client` / `client`:**
  - Connect: initialize with the pinned version, then `initialized`;
  - POST and SSE parsing (`MaxEventSize`), the standalone GET stream,
    reconnects with `Last-Event-ID` and go-sdk's retry count and backoff;
  - DELETE on close;
  - the elicitation handler, `ToolListChanged`, the receiving middleware;
  - multi-round-trip off.
- **`auth`:** `RequireBearerToken` (the 401 / 403 answers and headers it
  writes, the expiry check).

**Not ported**, because the gate never reaches it:
- stdio and command transports, the legacy SSE transport;
- `oauthex`, typed `AddTool` with schema inference;
- logging and completion handlers;
- the server-side MRTR helpers beyond what the bridge calls.

`PORTING.md` lists each go-sdk function ported, with its file and line, and
each one left out, with the reason it is unreachable. A CI check walks the
Go call graph (`go tool callgraph` or a vendored `gopls` query, the
builder's choice) from the gate's `internal/mcpsdk` and fails on a
reachable function missing from the table, while Go exists.

### `gocompat` additions (canonical in `rust-shared/gocompat/`, byte-copied as stage 2)

- **`http` server streaming.** Go's `ResponseWriter` semantics for
  `Flush`: chunked framing once flushed before `Content-Length` is known,
  and the header snapshot at the first write. Also
  `ResponseController.SetReadDeadline` and the request's
  `Context().Done()` on client disconnect. enroll and wg never stream, so
  this is new code, each piece with Go-oracle vectors.
- **`http` client** (moved from `enroll/src/goclient.rs` into gocompat, so
  enroll and mcp-gate share one copy):
  - `http.Transport` with `Proxy: nil`, the dial timeout,
    `DisableCompression`, `MaxIdleConns` / `IdleConnTimeout` pooling and
    `ResponseHeaderTimeout`;
  - `CheckRedirect = ErrUseLastResponse`;
  - streaming response bodies (SSE), the request write order (Host,
    User-Agent, then sorted headers), and Go's `Content-Length` /
    `Transfer-Encoding` choices;
  - **Go's refusal of invalid outgoing header names and values.** Identity
    values come from emails, groups, attributes and `format` strings in the
    Hub's files. The client must refuse exactly what Go refuses, or Rust
    risks header injection. This is pinned by oracle vectors;
  - name resolution by M25.

  enroll's transcripts must stay identical after the move (its
  `diff_fixed.rs` proves it).
- **`json`:**
  - a `segmentio` decode mode for go-sdk paths (M9). It decodes only the
    first value and accepts trailing bytes
    (`go-sdk/internal/json/json.go:73-84`);
  - a `jose16` mode: go-jose's fork of Go 1.6 encoding/json, which is
    case-sensitive and refuses duplicate keys (JWKs, JWS headers; M9);
  - `Decoder.Token` / `More` walking for `checkShape` and
    `uniqueFoldedKeys` (it exists for vpndoc; extended);
  - `json.Valid`; `RawMessage` semantics; `MarshalIndent`;
  - `UnmarshalTypeError.Field` text.
- **`gob`:** only the decoder and encoder subset reachable for
  `pageToken{LastUID string}`, with Go's acceptance (wire type definitions
  included). A gob input Go accepts that Rust refuses is not in class B,
  so it goes to the user (M3). The fuzz differential below runs on it while
  Go exists.
- **`strconv`:** `FormatFloat('g' / 'e' / 'f', -1)` shortest, for JCS
  numbers and Go's number output; `Quote` (`%q` in the protocol errors and
  config error texts).
- **`base64`:**
  - Go's non-strict `RawURLEncoding` (go-jose / go-oidc accept non-zero
    trailing bits);
  - padded `URLEncoding` for the SDK cursor (`go-sdk/mcp/server.go:2508`);
  - every Go decoder's skipping of `\r` and `\n`;
  - `StdEncoding` encode for Basic auth.

  `decodeCursor`'s error text echoes the cursor back; that is pinned too.
- **`strings`:** Go's rune-by-rune simple case mapping (`ToLower`,
  `EqualFold`), used at every fold site (M26).
- **`time`:** RFC 3339 nano parse and format (it exists), and `rand.Text`
  (26 base32 characters from 16 random bytes).

### Secrets in memory

- The age identity, the Hub secret, decrypted credentials and caller
  secrets, bearer tokens and the identity header values live in
  `Zeroizing` buffers. `Debug` and `Display` print `<redacted>`, like Go's
  `Cred.String`.
- Redaction works as in Go: every access-log string field is redacted
  against the snapshot's secrets, then clipped.
- A test (as the CI grep `eyJ|AGE-SECRET-KEY|_oauth2_proxy` on the gate's
  log) fails on any marker in stderr.

## Library choices and the crate table

**The principle is stage 2's D5:** mature crates for primitives (crypto,
transport), and Go-semantics ports wherever the acceptance set decides
access or the bytes are compared.

**Reused crates** (already approved and in use in core). Each one's
pinned version follows the crate that already uses it:
- `tokio`, `socket2`, `zeroize`, `getrandom`, `regex`;
- `p256` + `ecdsa` (ES256);
- `rsa` 0.10 (RS256 verify only, as in gocompat's x509 feature; it is
  outside RUSTSEC-2023-0071's range anyway);
- `sha2` 0.11, `hmac` 0.13;
- `x25519-dalek` 3 (wg's version; age's X25519);
- `flate2` (dev-only, the vector compression of D21);
- `serde_json` (dev-only, tests), `gocompat`.

**Genuinely new crates (need approval, question Q2).** The versions are the
expected release line; the builder pins the exact `=x.y.z` on the same
RustCrypto generation as sha2 0.11 / hmac 0.13 when the user approves. They
are not resolved against crates.io here.

| Crate | Expected version | Licence | Why | Alternatives |
|---|---|---|---|---|
| `chacha20poly1305` | 0.11 (aead 0.6 generation; pulls `chacha20`, `poly1305`, `aead`, `cipher`) | Apache-2.0 OR MIT | age uses ChaCha20-Poly1305 to wrap the file key in each X25519 stanza and for the 64 KiB payload chunks (STREAM). Credentials can't be decrypted without it | (a) the `age` crate (rage), which brings a large tree (i18n-embed, fluent, rust-embed, …) and its own acceptance choices (armor, header grammar, error mapping), so a port is still needed for exactness; (b) ring's `CHACHA20_POLY1305` (ring is approved for group-gate), whose AEAD API fits age's STREAM nonces, a reasonable fallback if the user prefers no new crate; (c) hand-rolled: rejected (never hand-roll an AEAD) |
| `hkdf` | 0.13 (matches hmac 0.13) | Apache-2.0 OR MIT | age derives the stanza wrap key and the payload key with HKDF-SHA256 | about 20 lines over the approved `hmac`; acceptable, but the house rule prefers the maintained crate |

**Considered and rejected** (no approval asked):
- **`rmcp`** (the official Rust MCP SDK): it makes different wire choices
  at every point the harness compares (M1), and its 2026-07-28 / SEP-2322
  / SEP-2575 support isn't known to match go-sdk's. It also brings a large
  tree (schemars, …).
- **`jsonwebtoken`, `josekit`, `biscuit`:** their acceptance differs from
  go-jose + go-oidc (header handling, base64 strictness, JWK parsing,
  x5c). `jsonwebtoken` verifies RSA through ring, which refuses keys over
  8192 bits, where Go has no such ceiling.
- **`age`:** see the table.
- **`bech32`:** filippo.io/age's own bech32 has no 90-character limit and
  its own case rules. About 150 lines are ported instead.
- **`governor`:** GCRA, not x/time/rate's token arithmetic.
- **`serde_jcs`, `json-canon`, `ryu-js`:** number formatting and refusals
  differ from gowebpki/jcs + `canon.go`'s checks.
- **`hyper`:** the house pattern is gocompat's Go-semantics server and
  client (enroll, wg).
- **`arc-swap`:** not needed (std `RwLock`).
- **`rustls`:** mcp-gate uses no TLS (M17).

**No TLS, no CA bundle.** Every target in the shipped configs is `http://`
on internal networks. An `https://` JWKS or Hub URL is refused at start
(M17, Q3).

## Allow and deny for mcp-gate (as stage 2's D4)

**An allow is any of these.** Equality is required on every allow, with no
accepted class:
- a request sent to a companion, to the Hub's `/mcp/*` or `/internal/*`,
  or a JWKS fetch (the fetch's timing compared by class, see the harness);
- any downstream answer that carries upstream or Hub content, a session id
  or a metadata document: lists, results, resources, prompts, the
  initialize result, a `list_changed`, an `input_required` result, an
  `elicitation/create` the gate sends down;
- an access-log line with `allow` or `confirm:<id>`, the `confirmation_id`
  and `args_sha256` on any line, and the `upstream_status`;
- a state change: a session, link or gate state created or consumed, a
  limiter or in-flight charge, a mint or confirmation flight, a reservation
  used;
- a config snapshot accepted (with the derived resource index, credentials
  key set and attribute headers), or a `keygen` identity.

**A difference is in the accepted deny-side class only when all of these
hold:**
1. Both sides refuse (an HTTP 4xx/5xx, a JSON-RPC error, a gate-made
   isError result, a closed connection). Or Go fails (a recovered panic, a
   process crash, a dropped connection) and Rust refuses.
2. Only these differ: the HTTP status, the body or message text, the
   JSON-RPC code, or the access-log decision's reason label (`deny:<x>`
   vs `deny:<y>`, never `allow` vs `deny`). Everything else is identical:
   upstream, Hub and JWKS transcripts; limiter, in-flight and reservation
   accounting; the number of access-log lines and their other fields;
   state changes.
3. The case is listed in the PR and in `PORTING.md` (input, both answers,
   why Rust's is right) and pinned under `tests/vectors/accepted/`. The
   harness fails on a new case in the class, and on a pinned case whose
   Rust answer becomes an allow.

**Non-deterministic Go outputs** follow D3: Rust's output must be a member
of the set Go can produce, and Rust picks deterministically. The list for
this gate:
- session ids, gate states, request ids, `.gen` tokens, keygen keys;
- SSE event ids where they embed random stream ids;
- error texts picked by map iteration (`logQuery`, the limits positivity
  loop, `checkShape`'s missing-field loop);
- the order of access-log and stderr lines written by concurrent upstream
  calls of one aggregate request (compared as a multiset per request);
- the close order in `drop`.

## Proof of equality

As stage 2, in four layers.

### 1. Ported unit tests

- Every one of the 160 Go `func Test…` and every `t.Run` subtest maps to a
  Rust test in `PORTING.md`. A CI script (`porting-go-tests.sh mcp-gate`)
  fails on any unmapped name while Go exists.
- The Go fakes become Rust fakes: the fake Hub, the fake companions, the
  JWKS server.
- The shared vector files move with the gate:
  - `mcp-gate/tests/vectors/contract/mcp-gate.json`,
    `mcp-credentials.json`;
  - `mcp-gate/tests/vectors/signin_vectors.json`.

  Their byte-compare step against the Hub follows them.
- **The Hub keeps rule-for-rule copies of gate code** that this port
  deletes:
  - `internal/aigate/strict.go` and `validate.go`;
  - `internal/mcpsdk/canon.go`.

  Confirmation digests and previews need the two canon implementations to
  be equal, and CI byte-compares only three vector files today. So the
  port adds shared **canon vectors** and the **access-log wire-form
  vectors** to that compare, through a Hub PR (the same branch name) that
  adds the Hub side and repoints its "see mcp-gate" comments.
- **The `-race` equivalents** (stress tests):
  - 64 concurrent first calls of one (resource, user) give exactly one mint;
  - one gate state taken by 32 retries gives exactly one continue;
  - 17 concurrent initializes keep at most 16 sessions;
  - the in-flight budget under concurrent admits;
  - a JWKS refresh racing unknown kids gives exactly one fetch;
  - `Reconcile` racing an in-flight call: the left person's call is
    refused at the transport.

### 2. Go oracle vectors (pure functions)

In-package `oracle_test.go` files run only with `MCP_GATE_ORACLE_OUT`
(stage 2's D7). They call the unexported Go functions with injected clocks
and write `mcp-gate/tests/vectors/oracle/*.json`. CI runs them in
`--check` mode while Go exists. Generated cases use a seeded RNG
(`MCP_GATE_DIFF_SEED`, with the CI run id printed), plus hostile corpora:

- **JOSE:**
  - compact JWS with every header shape: `alg` none / HS* / RS256 / ES256
    / unknown, `kid` missing or empty, `crit`, `b64`, `jwk`, duplicate
    keys, case variants;
  - base64 padding and trailing bits;
  - payloads with every claim typed wrong, null, duplicated or
    case-folded;
  - `aud` as a string, a list or mixed; `exp`, `nbf`, `iat` as floats,
    huge values, negatives, strings;
  - `act` / `pc_imp` as null, false or `{}`;
  - `amr` shapes;
  - signatures: wrong length, high-S, r or s zero or ≥ n;
  - RSA moduli from 1024 to 16384 bits;
  - RSA exponents: 1, 2, 3, even values, 65537, 2^31 − 1, 2^31, values up
    to 2^33 − 1, and huge. Go's crypto/rsa refuses E outside
    [2, 2^31 − 1], while `rsa` 0.10 and ring accept up to 2^33 − 1. M5
    pins Go's bound explicitly;
  - go-oidc's distributed-claims refusals (`_claim_names` /
    `_claim_sources`, `oidc/verify.go:212-221`).
- **JWKS:**
  - every kty; `use` / `alg` / `key_ops`;
  - EC coordinates of the wrong length or off the curve;
  - `x5c` / `x5t` / `x5t#S256` matching and mismatching (go-jose parses
    x5c with `crypto/x509`, through `gocompat::x509`);
  - a set where one key is bad (Go refuses the whole set);
  - private keys in the set;
  - the 1 MiB bound.
- **The keyset state machine:** throttle, staleness and replacement
  sequences under an injected clock, compared as fetch / no-fetch / verify
  transcripts.
- **Config:**
  - every key of both files dropped, typed wrong, nulled, case-folded or
    duplicated;
  - every validation rule ± 1 (sorted / unique, hostnames, URLs, the
    upstream regex, ports, the forbidden headers and clients, the required
    core hosts, kinds, fixed limits, fanout 4 / 5, rule depth and leaves);
  - the `UnmarshalTypeError` field texts.
- **age:**
  - the C2SP age testkit (CCTV) vectors (BSD-3-Clause, vendored as data
    with their licence);
  - armor variants (line lengths, CRLF, whitespace, trailing data);
  - identities file grammar (comments, blank lines, uppercase / lowercase
    bech32, several identities);
  - low-order X25519 shares;
  - scrypt stanzas;
  - the 64 KiB plaintext bound.
- **canon:** the RFC 8785 test vectors plus a hostile corpus:
  - numbers around 2^53, every exponent form, `-0`, precision traps;
  - duplicate keys at depth, depth 64 / 65;
  - U+2028 / U+2029 and every escape;
  - invalid UTF-8;
  - number text longer than 40 bytes, exponent ± 350.
- **Protocol:** CheckProtocol, `parseCall` / `CallParams`, `Name` and
  `InitializeVersion` over the same JSON mutations, through the segmentio
  decode mode.
- **Policy and names:**
  - `Match`, `FilterTools`, `CallDecision` with annotation sets;
  - `ToolName` and table collisions;
  - `urlElicitationAllowed`; `NormalizeHost`, `Target`;
  - `signin` (also the Hub's vectors) and the attribute headers.
- **Limits:** event sequences against `Allow` / `AllowMint` /
  confirmations under an injected clock, `Retry-After`, and x/time/rate's
  `Limiter` (tokens, `ReserveN`, cancel).
- **Access log:**
  - line encode, redact and clip;
  - `ParseLine`, `Read` pages and cursors (`ParseCursor`, generations,
    torn lines, the 64 KiB line bound, the binary-search window);
  - `logQuery`.
- **go-sdk pure parts:**
  - JSON-RPC decode;
  - gob `pageToken` decode over a fuzzed corpus (Go accept / refuse is
    the oracle);
  - the `AddTool` refusals (which schemas `add()` turns into false);
  - the initialize result encode;
  - the SSE writer and parser framings.

### 3. The live differential harness (`tests/mcp_gate_diff/`)

This is a stdlib-Python driver, like the earlier ones. It runs the Go
binary (built from `Go.Dockerfile`) and the Rust binary **one after the
other** on the same scripted scenario, against the same fixture tree and
the same scripted fakes.

The Go side is the stock production build: Go is frozen, and the gate has
direct `time.Now` calls that no build tag can replace without editing it.
So:
- clock-dependent behaviour is proven by the oracle with injected clocks;
- the harness keeps every clock-sensitive margin wide (token lifetimes,
  `expiring`, windows; sequences reset between scenarios);
- the clock classes it does compare (the JWKS 5 s / 60 s throttle, the
  in-flight 2 s wait, idle expiry) are compared as timing classes with
  tolerance bands, never exact boundaries.

The Rust side gets no hooks beyond `test-hooks` timeouts, which match Go's
`var` overrides (`bodyReadTimeout`, `logDeadline`).

**Fixtures.**
- A hub_data tree: the contract vectors plus generated gate files, every
  kind, all three versions, both identity modes, policies and limits.
- `mcp-credentials.json` encrypted to a fixture age key by Go's `age`
  (committed bytes).
- `user-attributes.json`; the fixture age key and a Hub secret.
- JWT corpora signed by a Go generator with fixture RSA and EC keys
  (stdlib Python can't sign). These are committed as vectors with their
  keys, never regenerated.

**Fakes.** All of them are Python stdlib, scripted and recording. They are
independent of both SDKs.
- **A fake Keycloak JWKS.** It scripts sets per step (rotation, removal,
  bad sets, 5xx, slow, a redirect) and records every fetch.
- **Fake companions:** one HTTP server per upstream alias, mapped by the
  harness's `extra_hosts` / resolver.
  - They speak Streamable HTTP for each version: JSON or SSE answers,
    session ids, the GET stream, DELETE.
  - They script tools, resources, prompts, pagination and annotations
    (`destructiveHint`).
  - They script elicitations (form, URL to allowed and refused hosts),
    sampling and roots requests, `input_required` rounds, `list_changed`.
  - They script faults: oversized JSON and SSE events, a slow answer past
    120 s (with the timeout lowered through `limits` where the file
    allows, else the harness waits), malformed SSE and JSON-RPC, unknown
    response ids, `Set-Cookie`, redirects, connection resets.
  - Each fake records the exact request bytes: method, path, header names
    and values, body.
- **A fake Hub** (`:8890`):
  - `/internal/credentials`, `/internal/confirmations` and `/consume`
    with scripted answers: every listed status, unlisted ones,
    `Set-Cookie`, redirects, timeouts, oversized bodies;
  - `/mcp/admin` and `/mcp/people` as raw scripted MCP;
  - a mint answer can rewrite `mcp-credentials.json` in the fixture tree
    after a scripted delay, as the Hub does;
  - it records everything.

**Clients.**
- Raw HTTP from the driver (`http.client` plus a socket mode for malformed
  requests). It sends exact bytes and reads SSE streams event by event.
- `tests/e2e/mcpclient` (Go, go-sdk, the independent real-SDK client) for
  whole flows, in every protocol version:
  - login-free (the token from the corpus);
  - initialize → list → call;
  - URL elicitation;
  - `input_required` continuation;
  - the aggregate.

**Scenarios.** At least the e2e-ai flows plus every refusal of the
pipeline:
- every 400 / 401 / 403 / 404 / 405 / 408 / 413 / 429 / 503 above;
- protocol mismatches per version;
- session hijack (person B with person A's session id);
- 17 sessions; leaver mid-session (Reconcile);
- fingerprint changes; mint flows (each outcome, the 20 s wait,
  concurrency);
- confirmation flows (consume / create / pending / declined / too many /
  too long / Hub down; elicitation by version; continuation; gate state
  replay, expiry and mismatch);
- the aggregate (eligibility per rule / population / clients, collisions,
  caps, an upstream down, caching and invalidation, `list_changed`,
  per-upstream limits);
- the Portcullis proxy (header allow lists both ways, bounds);
- G28 (a writer failing or stuck: the harness fills `/data`'s quota or
  makes the file read-only between steps);
- the in-flight caps; config reloads (each file refused, then fixed);
- the log port (paging, `410`, `503` while pruning, the 4-connection
  bound);
- start-up refusals (each env and file case, exit code and stderr).

**What is compared:**
- **Every answer:** the status line and reason, the headers (all, in
  order, except `Date`), the body bytes.
- **SSE answers** (M12) are compared as **event sequences**, not as TCP
  chunks:
  - each event's `id`, `event`, `data` and `retry` fields, in order;
  - random ids masked by shape and mapped consistently per side (D3);
  - the stream's end class: closed by the server after the response,
    open until idle or timeout, or reset.
- **Streaming itself:** the fake companion releases upstream events one at
  a time. The harness requires that downstream event k arrives before
  event k + 1 is released, which proves the gate forwards and flushes
  rather than buffering. Server-initiated requests (`elicitation/create`)
  must appear on the stream Go uses (the POST's SSE stream or the GET
  stream) in the same position relative to the response.
- **Every backend transcript:** JWKS, Hub, each companion, byte for byte
  (sorted-header order as Go writes it), the identity headers included.
  The transcripts are kept in the harness's temp dir, never in reports.
- **Files:** `access.jsonl` (times normalised; `duration_ms` compared as
  a class, 0 / < 1 s / ≥ 1 s), `.gen` by shape, modes and groups.
- **Stderr lines,** with Go's `log` timestamp prefix normalised.
- **Exit codes and stdout** of the subcommands.

The harness classifies each difference by the deny-side rule above. The
**secret scan** works as in stage 2: every token, credential, caller
secret, Hub secret, age key and argument value in the fixtures embeds
`RDSECRET<n>`, and the run fails if a marker appears anywhere it must not:
- either side's stderr, the access log, the report, the CI output;
- any upstream transcript beyond the identity header that legitimately
  carries it.

**CI.** A `mcp-gate-diff` job (a matrix by scenario group, each ≤ 10
minutes; then a merge job, as `enroll-diff`), while Go exists.

### 4. After Go is deleted: fixed-vector replay

As stage 2:
- The PR's second-to-last commit exports the last green harness run into
  `tests/vectors/diff_fixed.json(.gz)`. The export holds the inputs in
  order with timing marks, every answer and SSE event sequence, the
  backend transcripts, the files and the log lines.
- `tests/diff_fixed.rs` replays it through the real server (real sockets),
  with Rust test fakes that answer from the recorded fake answers by
  matching the recorded requests, and requires every recorded item back,
  with the secret scan. It pins the counts as literals, with the CI run id
  named.
- The oracle vectors stay and are replayed by unit tests.
- **The vectors are fixed:** a change is a reviewed behaviour change, and
  every Go-proven export is kept forever.
- **Size:** ≤ 25 MiB, so the 16 MiB-result scenarios store a generator
  seed plus sha256, not the bytes (D21).

`tests/e2e/mcpclient` and `e2e-ai` keep an independent MCP implementation
in the loop forever.

### What e2e already covers

- **e2e-ai** covers:
  - the whole OAuth path with Keycloak (RFC 9728, PKCE, `resource`);
  - `gitea_as_alice`;
  - audience separation, token crossing;
  - destructive confirmations through the Hub;
  - aggregate lists and calls;
  - companion confirmation with canonical args;
  - URL elicitation on 2026-07-28 and 2025-11-25;
  - leavers, isolation, AI off.
- **build-and-test "Test the MCP gate"** covers the container shape, the
  secrets, the health line, the JWKS reach, the 503 without a sign-in, the
  backup and restore of the key and the log.

Both run unchanged against the Rust image, and must be green on the PR.
**The gaps** are mostly refusals and faults: hostile tokens and JWKS, file
refusals, every pipeline status, upstream and Hub faults, the caps,
G28, the log port bounds, session hijack, sampling and roots, gob cursors.
They are unit, oracle and harness territory.

## Expected deny-side classes (pre-registered)

Each becomes a numbered entry in `PORTING.md` "Deny-side classes" with its
pinned vectors. The builder adds what the harness finds. Nothing here
changes an allow.

- **E1 Handler panics.**
  - **Go:** `net/http` recovers a handler panic and aborts the
    connection, so the client gets no answer. A panic in a background
    goroutine crashes the process.
  - **Rust:**
    - it answers `500 internal error\n` with the stderr line
      `ERROR: request handler panicked (<route>)`;
    - it writes **no** access-log line, as Go writes none, except a
      reserved `tools/call` slot. Go would lose that slot with the
      process, so Rust fills it with `deny:internal` (the class's one
      line-count exception, pinned);
    - it supervises background tasks (restart, with the same line);
    - a poisoned `Mutex` (a panic while it was held) is read with
      `PoisonError::into_inner` only for the read-only metadata path.
      Every other path answers 503 fail-closed, because `unwrap` and
      `expect` are denied;
    - the gate has no `/metrics`, so the panic count is log-only (M15).
- **E2 RNG failure.** Go 1.24+ `crypto/rand` is fatal. In Rust, `rand.Text`
  callers answer 503 (session create, gate state, request id) and `keygen`
  exits 1.
- **E3 Upstream protocol faults.** These are malformed SSE, a JSON-RPC
  answer with an unknown id, a non-JSON body with a JSON content type, or
  an event over `MaxEventSize`, where go-sdk's client errors differently
  or waits for the 120 s timeout. Both sides refuse. Only the reason label
  (`deny:upstream` vs `deny:timeout` vs `deny:too_large`) and the
  person's text may differ. The upstream transcript up to the fault must
  match.
- **E4 Hub faults** that hubapi's strict decoder and Rust's decoder refuse
  at different points (for example a body that is cut, then times out).
  Both are `hub_unavailable`. Only the timing class differs, never the
  decision.
- **E5 Client disconnects mid-request.** Go's `deny:client_gone` versus
  Rust detecting the disconnect earlier or later, around the upstream
  call. Equal transcripts are required up to the cancel. A call already
  sent upstream must be logged identically.
- **E6 Connection-level limits, stricter than Go** (as stage 2's D12; never
  compared by the harness). Rust caps the main listener at 8192 concurrent
  connections, a number far above any real load; Go has no cap. Below the
  cap, behaviour is Go's.
- **E7 go-sdk SSE writer timing.** Go may coalesce two events into one
  write. Event-sequence comparison (M12) makes that invisible, so it is
  recorded only if it ever shows.
- **E8 Name-resolution error texts.** On a failed lookup, Go's resolver
  and musl `getaddrinfo` word the `upstream error: <err>` stderr line
  differently. The decision, the transcript and the access-log line are
  identical (M25).

**Reviewed exceptions (Go allows, Rust refuses).** These need a user
ruling (question Q3), as with enroll's precedent. Each is unreachable in
shipped configs:
- **R1:** an `https://` `MCP_GATE_JWKS_URL` or `MCP_GATE_HUB_URL` is
  refused at start (M17), and so is a `MCP_GATE_HUB_URL` whose host holds
  a non-ASCII byte, raw or %-escaped (Go's url.Parse unescapes it; Task 11
  fix round 1).
- **R2:** a host name, rather than an IP or empty host, in
  `MCP_GATE_LISTEN` or `MCP_GATE_LOG_LISTEN` is refused at start (Go would
  resolve it).
- **R3:** a non-UTF-8 env value is refused at start, with the value never
  printed.
- **R4:** `MCPGODEBUG` and `GODEBUG` are ignored. Go would change go-sdk or
  runtime behaviour on them.
- **R5 (proposed in Q6):** a request whose checked fields hold a
  case-folded decoy key is refused 400 `deny:protocol`. The checked fields
  are `protocolVersion` in initialize, `_meta` / `protocolVersion`, and
  `name` / `uri` under `Mcp-Name`. Here Go's stdlib check and the SDK's
  segmentio decode would read different values.

## Memory, CPU and performance proof

**What is measured.** The harness's `perf` scenario group runs both images
in the same container shape (`mem_limit: 1g`, `pids_limit: 256`, read-only)
on the CI runner, and on the dev builder for the PORTING table. It reads
the cgroup `memory.peak` and `memory.current` and per-request CPU
(`cpu.stat`):

| Scenario | Measured |
|---|---|
| idle, 30 s after start | RSS |
| metadata GET; 401 without a token; a 403 by population | CPU per request, p50/p99 |
| RS256 and ES256 verify on an allowed `tools/list` through a companion (fake upstream answering at once) | CPU per request, p99, throughput at 16 / 64 concurrent |
| `tools/call` with an 8 MiB request body; a 16 MiB JSON result; a 16 MiB SSE event; 100 × 64 KiB SSE events | peak RSS, time to first event |
| 6 × 8 MiB POSTs from one person; then the 512 MiB budget filled by many people (budget refusal at 2 s) | peak RSS (must stay well under 1 GiB), the 503 timing |
| the aggregate with 20 upstreams × 1000 tools (the 8 MiB total) and 4-way fan-out | refresh time, peak RSS |
| 200 people × 16 sessions × 2 companions open (idle SSE GET streams) | RSS, file descriptors, threads |

**The floor.** A miss is raised to the user before merge, never tuned away
silently:
- **memory:** Rust's peak RSS is at most Go's in every row, and below
  800 MiB in the budget row;
- **CPU per request:** at most 2× Go's on every path, p99 at most 2× Go's;
- **streaming:** time to first SSE event at most Go's + 5 ms.

RSA-2048 verify through `rsa` 0.10 is the one place Rust may be slower
than Go's assembly. It is measured first (it runs on every request). If it
misses, the fallback is ring's RSA verify for keys of 2048–8192 bits, with
`rsa` only above 8192. That needs the vectors to prove both give Go's
answer.

**Memory request.** The cut-over PR re-measures the values.yaml way: the
test server's `docker stats` under the shadow canary's load, and the k3d
`kubectl top` working set. It sets `memoryPeakMi.mcp-gate` to the higher
figure, so `portcullis.memRequest` follows (today 10.7 → 16 Mi). Compose's
`GOMEMLIMIT=900MiB` and the chart's env entry are dropped, with
`tests/k8s_parity.py` following.

**Body accounting stays Go's.** Rust may hold each body once instead of
three times, but `limits.InFlight` still charges 3× its size (minimum
64 KiB), so the 429 / 503 admission is identical (an allow-side behaviour).

## Panics and hangs

- **Lints:** the stage 2 clippy denies (`unwrap`, `expect`, `panic`,
  indexing, arithmetic side effects, `todo`, `unimplemented`);
  `unsafe_code = "forbid"`; `overflow-checks`; `panic = "unwind"`.
- **Every request** of the main listener and the log port runs under
  `catch_unwind` (E1).
- **Every long-lived task is supervised:** the store poll, `bridge::run`,
  `aggregate::run`, the access-log writer and pruner, the JWKS flight, the
  mint flights, per-link SSE readers, session idle timers. A panic in a
  per-link reader closes that link, a deny for its next call.
- **Bounded everything,** with Go's bounds ported:
  - the header and body caps and the read timeouts;
  - 16 MiB results and 16 MiB per SSE event (`MaxEventSize` = result +
    1 MiB);
  - 120 s upstream; the JWKS 1 MiB / 10 s; Hub answers 64 KiB / 25 s;
  - the 64 MiB file cap, 64 KiB secrets;
  - canon depth 64; go-sdk JSON depth 1000; Go's JSON nesting 10000 for
    the gate's own decodes;
  - list pages, items and bytes; 16 sessions per key; 4096 gate states, 16
    per person; 10,000 destructive names; 8 input requests, 10 rounds; the
    4096-line queue.
- **Threads:** the tokio worker count is capped at min(CPUs, 8) and
  `max_blocking_threads` at 16, so `pids_limit: 256` can't be hit (Go uses
  about 10–20 OS threads). File I/O on the access log runs on the
  blocking pool.

## Fuzz targets (`mcp-gate/fuzz/`, cargo-fuzz)

Pure parse functions over `&[u8]` are fuzz-ready from day one. The
campaigns run in the hardening stage; the CI job runs each target for a
short smoke time. While Go exists, the targets marked ⇄ also run as a
**differential** against the Go oracle on the corpus (Go accept / refuse
and output bytes), the same way stage 2 cross-checked its ports.

1. `jws_compact` ⇄: compact parse, header decode, alg / kid selection,
   with fixed keys.
2. `jwt_claims` ⇄: the claims decode (go-oidc + the gate's struct, Go
   JSON semantics).
3. `jwks_set` ⇄: the set decode including `x5c` (gocompat::x509).
4. `gate_file` ⇄: `mcp-gate.json` checkShape + validate.
5. `creds_file` ⇄: `mcp-credentials.json`.
6. `age_armor_decrypt` ⇄: armor + header + STREAM with a fixed identity.
7. `age_identity_file` ⇄: identity parsing and bech32.
8. `user_attributes` ⇄.
9. `signin_rule` ⇄: rule JSON + Validate.
10. `canon_arguments` ⇄: JCS (also checks idempotence:
    canon(canon(x)) = canon(x)).
11. `jsonrpc_decode` ⇄: segmentio-mode decode, `CheckProtocol` with
    fuzzed headers, `CallParams`.
12. `gob_cursor` ⇄: the aggregate's page token (client-controlled input).
13. `policy_match` ⇄: globs and `tool:method`, with property checks.
14. `normalize_host_target` ⇄.
15. `sse_client_parse`: the go-sdk client's SSE reader plus `sseLimit`,
    over attacker-controlled upstream bytes.
16. `upstream_messages`: tools / resources / prompts lists, results,
    `input_required` and elicitation requests from a hostile companion,
    into `FilterTools`, annotations, screening and the name table.
17. `hubapi_answers` ⇄: each answer decoder.
18. `logport_query` ⇄ and `access_log_read`: query, cursor, a torn or
    hostile `access.jsonl`.
19. `http_request`: gocompat's server request parser (shared with enroll).

## Image and hardening checks

- **Dockerfile:**
  - group-gate's shape: the pinned rust builder by digest,
    `--platform=$BUILDPLATFORM` cross-compile to musl, a
    dependencies-first layer keyed on `Cargo.lock`, `FROM scratch`;
  - `/usr/local/bin/mcp-gate`, `ENV PATH=/usr/local/bin`,
    `USER 10005:10005`, `EXPOSE 8080`;
  - the same `HEALTHCHECK` and `ENTRYPOINT`;
  - `/data` is copied as an empty directory with `--chown=10005:10001
    --chmod=0750` (the gate still re-asserts it at start), with a check
    like `gate-image-data.sh` on BuildKit and buildah;
  - `VOLUME /data` stays, as in the Go Dockerfile.
- **No shell, no busybox, no CA bundle.** The Go image's `apk add
  ca-certificates` goes (M17).
- **In-container shell uses that must move.**
  - **`_kube_keygen`** (`scripts/lib/kube.sh:677-695`) runs
    `sh -c "umask 077; … keygen > /k/key.tmp && mv … && exec sleep 600"`
    in the gate's image, and later `sh -c '… cat /k/key'`. It is shared
    with domains, which stays Go. A scratch image breaks it on Kubernetes
    and HA. The proposal needs a user ruling, because it is a CLI addition
    (Q5):
    - `mcp-gate keygen --out <path>` writes the file atomically, 0600,
      from an init container;
    - a pinned helper container (`portcullis-pyhelper`) idles in the same
      pod and serves the `cat`;
    - domains keeps the current path;
    - `tests/test_shell_libs.sh` follows.
  - **`.github/ci/build-and-test-mcp-gate.sh`:**
    - `id -G` → the `Groups:` line of `/proc/<State.Pid>/status` on the
      runner. That checks the process's effective groups, not just the
      configuration;
  - `cat /etc/hosts`, `wget …/certs` and `nslookup <other>` → a pinned
    curl/busybox container in the gate's network namespace
    (`--network container:<cid>`). The builder confirms the hosts-file
    view matches: Docker shares the netns, and the `extra_hosts` pins are
    checked through `docker inspect .HostConfig.ExtraHosts` if the helper
    doesn't see them;
  - `sh -c 'touch /x'` → `docker inspect .HostConfig.ReadonlyRootfs` plus
    the helper container's write attempt through `--volumes-from`.

  The builder greps for the rest: `exec … mcp-gate` running anything but
  the binary, across `.github/ci`, `scripts` and `tests`.
- **Compose, the chart, the CLI:**
  - unchanged apart from `GOMEMLIMIT`;
  - `scripts/lib/mcpgate.sh`'s `keygen` through the image stays (offline,
    stdout only, never argv);
  - `_kube_keygen` changes for mcp-gate as in Q5.
- **CI:**
  - a `mcp-gate-rust` job in the `gate-rust` shape (fmt, clippy `-D
    warnings`, test `--locked`, image build, the data-dir check, the fuzz
    smoke), plus `mcp-gate-diff` while Go exists;
  - the "one golang builder" check keeps domains, mailctl and mail-fake
    (`.github/ci/unit-tests-images-pinned.sh`);
  - both names go into `jobs-input`, and into the toolchain-equality and
    gocompat-copy checks;
  - `mcp-gate` leaves `GO_DFS`, the Go cache key, the unit-tests Go steps
    and the "one golang builder digest" check, which keeps domains (wg is
    already Rust by then: see "Cut-over");
  - CLAUDE.md, and the docs PR: the contract §15 intro, `hardening.md`
    (scratch image, no CA bundle, the healthcheck unchanged, E6's cap),
    `testing.md` (the jobs, the vectors, the accepted cases), `ai.md`
    (`GOMEMLIMIT` gone).

## Shadow run (test server, after the harness is green)

This works as stage 2: temporary code on `shadow/mcp-gate-rust` (the
feature branch + one commit, never merged), and a
`docker-compose.shadow.yml` that exists on the test server only.

**Diff records** hold only the route kind, the resource URL, the method, a
valid tool name or `[invalid]`, both decisions and statuses, the
differing field names, and sha256 of differing values. They never hold
tokens, credentials, caller secrets, the Hub secret, arguments or results.

### Phase A: passive (the default; ~1 week of normal use)

Go stays authoritative and in the path. The Rust shadow binds only its own
port, sends nothing to any backend except the JWKS, writes nothing, and is
built with a `shadow` feature that compiles out the Hub client, the
upstream transports, the access-log writer and minting.

1. **Documents.** The shadow reads `hub_data` and `age.key` read-only (Q4)
   and, on every stamp change, compares its snapshot outcome with Go's:
   - off, or `Err` with its text;
   - the resource index, the credentials key set and the attribute
     headers, by sha256.

   Go's outcome comes from Go's stderr (the `every AI resource answers
   503` line), which a test-server script follows with `docker compose
   logs -f mcp-gate`.
2. **Mirrored requests.**
   - **The mirror:**
     - On the test server only, the three MCP routers' `service` points to
       a Traefik `mirroring` service: main = `mcp-gate@docker`, mirror =
       the shadow at 100 %, `maxBodySize` 8 MiB + 1.
     - Mirroring services can't be declared in Docker labels, so it lives
       in a test-server-only `traefik/dynamic/` file, removed afterwards.
     - Mirroring buffers request bodies, which shifts Go's body-timeout
       timing. `deny:body_timeout` lines are counted as inconclusive.
     - Requests over `maxBodySize` aren't mirrored, and their lines are
       inconclusive too, never diffs.
   - **Where the shadow runs:** in **mcp-gate's own network namespace**
     (`network_mode: container:mcp-gate`, its own port `:8081`), so no
     network gains a member and `network_check` / `status` stay clean. It
     reaches the JWKS at the pinned Keycloak IP.
   - **What it does per request:**
     - it runs the whole front pipeline in dry mode: target, metadata,
       authz with its own JWKS cache, the in-flight caps, the body checks,
       CheckProtocol, parseCall, its own limiter on the same request
       stream, and the canon check of the Portcullis kinds;
     - for companions it adds the policy decisions that need no upstream:
       canon, `never` / `read_only` / `bad_tool`;
     - it answers the mirror at once (204), and predicts Go's access-log
       line.
   - **The comparison:** a reader follows Go's `access.jsonl` (the
     `mcp_gate_data` volume, read-only) and matches each prediction to a
     Go line by (user, client, resource, method, tool, args_sha256)
     within ±2 s, in order.
     - An unmatched line, or a line with another decision, is a diff.
     - Decisions that need upstream or Hub state Rust didn't compute
       (`allow` after forwarding, `confirm:<id>`, mint outcomes) are
       compared on "refused before forwarding" versus "forwarded" only.
     - The rest is inconclusive and counted separately: an ambiguous
       match, a JWKS refresh in flight, an in-flight 2 s race,
       `unloggable` (Go's writer health is invisible to the shadow).
3. **Metadata replay.** For `GET /.well-known/oauth-protected-resource…`
   (no auth, idempotent), the shadow re-sends the request to Go on
   `127.0.0.1:8080` in the shared netns and compares the answer bytes with
   its own.

### Phase B: canary (≥ 3 days)

The branch's Rust image runs as `mcp-gate` on the test server. Each day:
- `./portcullis status` must be clean (no `mcp_gate.refusing`);
- a real AI client session (Claude Code against `mcp.<d>/mcp` and one
  companion) must work;
- a scripted `tests/e2e/mcpclient` run with a test person's token (the
  same `login` as e2e-ai, token in a 0600 temp file, never logged) covers
  list, call, one confirmation and the aggregate;
- the Hub's AI tab must show the lines.

Rollback is the Go image tag kept locally, then `compose up -d mcp-gate`.

**Cut over** at zero Phase A differences outside the accepted class, and
a clean canary. The shadow service, the mirror config and the compose
override are removed from the test server afterwards.

## Cut-over and Go deletion

**One PR** (`feat/rust-mcp-gate`), as stage 2's D9, doing the cut-over and
the deletion:
- the Rust crate; the gocompat additions (enroll's goclient move included,
  with enroll's `diff_fixed.rs` green);
- the Dockerfile; the compose and chart edits; CI; Dependabot;
  CLAUDE.md;
- the docs PR on the same branch name;
- the PR body: the PORTING link, the accepted-case list, the reviewed
  exceptions with the user's ruling, the shadow tally and the performance
  table.

Its last two commits are:
1. `mcp-gate: export the diff harness's last green run`;
2. `mcp-gate: delete the Go code`. It removes:
   - `*.go`, `go.mod`, `go.sum`, `internal/`, the oracle files,
     `Go.Dockerfile`;
   - the harness's Go side and the `mcp-gate-diff` jobs;
   - the unit-tests Go steps and the Go cache key entries;
   - `/mcp-gate` from the gomod entry, and the freeze's `ignore` rules (the
     docker entry keeps `/mcp-gate` for the rust builder;
     `tests/e2e/mcpclient` stays in gomod);
   - the `porting-go-tests.sh mcp-gate` call.

Merge after CI is green on that final commit (auto-merge OK per the
standing ruling, after review).

**Preconditions:**
- wg's port has merged. wg's Go Dockerfile pins "mcp-gate's builder/alpine
  digests", and the golang-builder uniformity check spans both.
- No Dependabot `gomod` bump of `/mcp-gate` merges during the port:
  - Go is frozen at go-sdk v1.9.1, age v1.4.0, go-oidc v3.22.0, go-jose
    v4.1.9, jcs v1.0.2, x/time v0.16.0, x/sync v0.25.0;
  - the open `dependabot/go_modules/mcp-gate/…` branch is closed, and a
    small PR **on main** adds the `ignore` rules (see "Constraints").
    Dependabot reads only main's config, and auto-merge would merge green
    patch bumps otherwise;
  - `tests/e2e/mcpclient` shares the `go` group with the gate, so the
    `ignore` names only `/mcp-gate`'s dependencies by directory (if
    Dependabot can't scope them that way, mcpclient freezes too, until the
    cut-over).

**After the merge:**
- deploy to the test server (`./portcullis upgrade`, `ACME_STAGING=true`);
- `status` must be clean;
- one AI client session, a confirmation, an aggregate list, and the Hub's
  AI tab.

## Risks

- **The SDK port's size (high).** About 6–9k lines of go-sdk are
  reachable. That is more than the gate itself, and the subtlest part: the
  session state machine, the streams, reconnection and the 2026-07-28
  stateless and MRTR paths.

  *Mitigation:*
  - the reachability table with the call-graph check;
  - oracle vectors for the pure parts;
  - the event-sequence harness;
  - mcpclient as the independent client;
  - the port staged first in the plan, so its size shows early.
- **The JSON dialects (high).** Two Go decoders are in play: encoding/json
  (case-insensitive, last duplicate wins) and segmentio
  (case-sensitive, its own quirks). The gate's security argument for
  `tools/call` rests on their differences being closed off
  (`uniqueFoldedKeys`).

  *Mitigation:* `gocompat::json`'s two modes, each oracle-pinned, and the
  `jsonrpc_decode` differential fuzzer.
- **The gob cursor (medium).** The page-token decoding is attacker input
  with Go's full gob acceptance. A Go-accept / Rust-refuse case can't be
  class B. If the builder can't reach Go's set exactly on the corpus, it
  goes to the user. The likely ruling is "Rust refuses, Go unchanged", as
  enroll's Keycloak exception.
- **JOSE acceptance (medium).** go-jose and go-oidc have many small rules:
  x5c parsing, the base64 trailing bits, `crit`, the RSA size and exponent
  bounds, high-S signatures.

  *Mitigation:* the hostile corpus and a differential fuzzer, plus ruling
  M5: the JWKS takes the stricter path only when Go refuses too.
- **Timing-dependent behaviour (medium).** The JWKS throttle, the
  in-flight wait, idle timers, the `list_changed` debounce and SSE flush
  timing. The harness can't use a frozen Go clock.

  *Mitigation:* the oracle with injected clocks, timing classes with bands
  in the harness, and E5 / E7.
- **RSA verify CPU (low-medium):** measured first, with a fallback (see
  "Memory, CPU and performance").
- **The harness fakes drifting from real companions (medium).**
  *Mitigation:* e2e-ai runs real Gitea, Grafana and the Hub, and the canary
  runs real clients.
- **The Hub contract moving during the port (low).** The shared vectors'
  byte-compare step catches it. The Hub's side isn't frozen, so a Hub
  change mid-port means a port change too.
- **The shadow mirror sees bearer tokens (accepted on the test server
  only, Q4).** The shadow runs in the gate's own netns with the same trust,
  logs nothing but diff records, and is removed afterwards.

## Rulings (settled while writing; the designer's calls)

- **M1 The SDK layer** is a hand port of go-sdk v1.9.1's reachable subset,
  in the crate's `mcpsdk` module, with the reachability table and its CI
  check. `rmcp` is rejected (see the crate table). The user confirms this
  in Q1, because it sets the size of the work.
- **M2 Proof bar B** with mcp-gate's allow definition (above). Side effects
  count as allow. The deny-side class needs identical side effects, and
  the access-log reason label is the only log field that may differ.
- **M3 Escalation.** Any case where Rust would allow what Go denies is
  never fixed silently: it goes to the user. Any case where Go allows and
  Rust refuses is a reviewed exception that needs a user ruling before the
  merge (R1–R4 are pre-registered, Q3).
- **M4 Go is frozen.** Only `oracle_*_test.go` files are added. The
  harness runs the stock Go binary. Security-looking Go behaviour found
  while porting is raised to the user, and ported as is unless the user
  rules otherwise.
  - **Found in review:** the stdlib/segmentio parser differentials of the
    checks before the SDK (Q6, R5).
  - **Not security bugs:**
    - `Mcp-Protocol-Version >= "2026-07-28"` is a lexical comparison. That
      is safe, because CheckProtocol has already refused unsupported
      values.
    - Map-order error texts are D3.
- **M5 JOSE.** This is a port of go-oidc `Verify` (issuer, algs, payload
  decode into its struct, `SkipClientIDCheck` / `SkipExpiryCheck`) and
  go-jose `ParseSigned` / `JSONWebKeySet` / `JSONWebKey` acceptance, plus
  `keyset.go` as is:
  - **the JSON:** the set container decodes with stdlib
    (`keyset.go:208`), each JWK and JWS header with `jose16`, the claims
    with stdlib;
  - **RSA:** at least 2048 bits for RS256; `rsa` with
    `new_with_max_size` set to Go's effective bound, which the oracle
    determines. E is checked against Go's [2, 2^31 − 1] **before** any
    crate sees the key;
  - **EC:** P-256 only for ES256;
  - signatures as Go verifies them, high-S included.
- **M6 age.** This is a hand port of filippo.io/age v1.4.0's X25519
  identity decrypt path:
  - the armor reader and the header grammar and MAC;
  - the X25519 stanza with the HKDF wrap and the all-zero shared-secret
    refusal;
  - the STREAM payload over `chacha20poly1305` and `hkdf` (Q2);
  - the bech32 identities;
  - `keygen`'s output bytes (D3 for the key).

  The gate's errors stay flattened ("cannot decrypt"), so error-class
  equality is enough. The proof is the C2SP testkit vectors plus the
  oracle corpus.
- **M7 canon** is a hand port of gowebpki/jcs v1.0.2 with `canon.go`'s
  refusals, on `gocompat::strconv`'s shortest float formatting.
- **M8 Map-order texts are D3:** Rust reports the first fault in key order
  for `logQuery`, the limits loop and `checkShape`'s missing fields. That
  is a member of Go's set.
- **M9 Three JSON modes in gocompat:**
  - **`stdlib`** (encoding/json) is for the gate's own decodes:
    - the claims, hubapi, `CallParams`, the config typed decode, the
      keyset container;
    - `mcpsdk.Name` (`sdk.go:52-67`), `InitializeVersion` (`sdk.go:149`);
    - the `_meta` check (`authz/protocol.go:75-85`);
    - the `InputRequired` round trip (`internal/mcpsdk/bridge.go:140-160`);
  - **`segmentio`** (go-sdk's `internal/json`: exact keys, first value
    only, trailing bytes accepted) is for everything the SDK decodes;
  - **`jose16`** (go-jose's Go 1.6 fork: case-sensitive, duplicates
    refused) is for JWKs and JWS headers.

  Each call site in `PORTING.md` names its mode, and the oracle pins each
  mode on the same mutation corpus.
- **M10 The pipeline's order and texts are pinned verbatim,** including
  Go's `%q` in the JSON-RPC protocol errors, `http.Error`'s
  `text/plain; charset=utf-8` + `nosniff` + trailing `\n`, and the stderr
  lines (`scripts/lib/status.sh` and CI grep some of them).
- **M11 The gate request id** is carried out of band (a typed value),
  never as a header. A client copy of `X-Portcullis-Gate-Request` is
  stripped, as Go overwrites it. It never reaches any upstream or the Hub
  (Go deletes it on the Hub path, `main.go:400`). Identical transcripts
  and one explicit test prove it.
- **M12 SSE equality** means the same event sequence and end class, with
  ids masked by D3, and proven streaming (event k before k + 1 is
  released). TCP chunking isn't compared.
- **M13 No clock hooks in Go: a stated deviation from D7.** D7 allowed a
  `diffharness` build-tag clock, and wg uses one. The gate calls
  `time.Now` directly in about a dozen packages, and the go-sdk timers
  too, so a tag-switched clock would mean editing frozen production code.
  Clock-sensitive behaviour is proven instead by the oracle with injected
  clocks, and by timing classes in the harness.
- **M14 Threads:** tokio capped (min(CPUs, 8) workers, 16 blocking) under
  `pids_limit: 256`.
- **M15 No new metric:** the gate has no `/metrics`. Panics are log lines
  only (as enroll).
- **M16 The body accounting stays 3×,** whatever Rust really uses, so the
  admission is identical.
- **M17 No TLS stack.** `https://` JWKS or Hub URLs are refused at start
  (R1, Q3). The image has no CA bundle.
- **M18 Env:** only the documented variables are read. `MCPGODEBUG` and
  `GODEBUG` are ignored (R4). Non-UTF-8 values are refused (R3), and host
  names in the listen values too (R2).
- **M19 One PR,** cut-over plus deletion, after wg merges (stage 2 D9's
  shape).
- **M20 The shadow** is a Phase A passive mirror plus documents, then a
  Phase B canary (Q4).
- **M21 Vectors** follow D21: ≤ 25 MiB, kept forever, never regenerated.
- **M22 Healthcheck:** unchanged (the subcommand exists already).
- **M23 enroll's goclient moves into gocompat,** and gains streaming and
  pooling. enroll's fixed vectors prove the move changed nothing.
- **M24 The memory limit stays 1 GiB,** `GOMEMLIMIT` goes, and
  `memoryPeakMi` is re-measured.
- **M25 Name resolution** follows enroll's precedent:
  - `tokio::net::lookup_host`, which is musl `getaddrinfo`, reads
    `/etc/hosts` and `resolv.conf` with search/ndots;
  - the first address is dialled in Go's order (IPv4 first on these
    networks);
  - the error texts are class E8;
  - e2e-k3s `mcp_companion` and the HA jobs prove the Kubernetes path.
- **M26 Case folding** only through `gocompat::strings` (Go's simple
  rune-by-rune mapping). A clippy `disallowed-methods` entry bans
  `str::to_lowercase`, `to_uppercase` and `eq_ignore_ascii_case` misuse in
  the crate. Example: Go folds `AΣ` to `aσ`, Rust's `to_lowercase` to
  `aς`. With Rust's folding, `{"aσ":…,"AΣ":…}` would pass
  `uniqueFoldedKeys`, where Go refuses it. The fold sites are:
  - `uniqueFoldedKeys`;
  - the policy `fold`;
  - the depth-0 duplicate check in `inspectArgs`;
  - the aggregate's collisions.

## Follow-ups (after the cut-over, not part of the port)

- **ES384 / P-384** (user ruling 2026-12-22, CNSA posture): accept ES384
  tokens and P-384 JWKs, as contract §15.2 and Keycloak realm key changes
  together with the Hub's crypto page. `p384` is already approved
  (gocompat).
- Hardening stage: fuzz campaigns on the targets above, cargo-deny and
  cargo-audit over the crate, container checks.
- Any recorded deny-side or reviewed-exception case that the user wants to
  become a deliberate behaviour change of both sides.

## Left to the builder

- **Exact pins:** the crate pins (within the approved set), the base image
  digests, and the call-graph tool for the reachability check.
- **Internal structure:** module boundaries inside the layout above, and
  which gocompat pieces live in the crate.
- **The harness:** framework details, scenario scripts, case counts (each
  diff job ≤ 10 min), and the timing bands.
- **Performance:** whether the ring RSA fallback is needed (by
  measurement).
- **The plan:** written after this design is approved, with a Review Focus
  list. Start with:
  - session hijack across persons;
  - the `uniqueFoldedKeys` / segmentio differential;
  - canon bytes = forwarded bytes = hashed bytes;
  - the identity header allowlist;
  - a leaver mid-stream;
  - G28 under a stuck writer;
  - gob cursors;
  - the JWKS replacement after rotation;
  - a mint singleflight under cancel;
  - gate-state replay.

## Open questions for the user

**Q1 The MCP SDK layer:** a hand port of go-sdk v1.9.1's reachable subset
(about 6–9k lines on top of the gate's ~10k), or `rmcp` with a wg-style
interop equality for the session layer?

*Recommendation:* the hand port (M1). The session layer carries access
decisions:
- per-person session binding;
- in-band elicitation routing;
- input_required continuation.

Its bytes are what the person's client sees on every allowed request, and
proof bar B compares those exactly. `rmcp` would leave a large recorded
class on allow paths, plus a new dependency tree.

**Q2 New crates: `chacha20poly1305` and `hkdf`** (RustCrypto, Apache-2.0 OR
MIT) for decrypting the age credentials?

*Recommendation:* approve both. The alternatives are ring's
ChaCha20-Poly1305 (approved for group-gate already, a fine fallback) or
the much heavier `age` crate. Either way the age format itself is
hand-ported for Go's exact acceptance.

**Q3 Start-up strictness (R1–R4):** should Rust refuse to start on an
`https://` JWKS or Hub URL, a host name in a listen address, or a
non-UTF-8 env value, and ignore `MCPGODEBUG` / `GODEBUG`? Go accepts all
of these. None is reachable in compose or the chart.

*Recommendation:* yes, the same ruling as enroll's (2026-12-22): fail
closed toward configurations we don't ship, and no TLS stack or CA bundle
in the image.

**Q4 The shadow's access:** may the Phase A shadow, for about a week on
the test server only, do the following?
- receive a Traefik mirror of every MCP request (bearer tokens included);
- read `age.key`, `hub_data` and Go's access log read-only;
- share mcp-gate's network namespace.

Phase B then runs the Rust image live for at least 3 days with daily
checks.

*Recommendation:* yes. It is the only way to compare decisions on real
traffic without Rust touching any backend. The shadow runs with the gate's
own trust, writes nothing, records only hashes, and is removed after.
Without it, Phase A shrinks to the document comparison, and the canary
carries the rest.

**Q5 Kubernetes keygen:** today `_kube_keygen` runs `sh` in the gate's
image, which a scratch image can't do. May mcp-gate gain
`keygen --out <path>` (atomic, 0600), run from an init container, with a
pinned helper container in the same pod serving the read?

*Recommendation:* yes. It is a CLI-internal change: the operator command
is unchanged, and the key never touches argv, logs or `kubectl logs`.
domains keeps its current path.

**Q6 Parser differentials before the SDK** (found in review). Go's
pre-SDK checks decode with stdlib JSON (case-insensitive, last duplicate
wins), and the SDK with segmentio (exact keys). So:
- `{"protocolVersion":"bogus","PROTOCOLVERSION":"2025-06-18"}` passes
  CheckProtocol, but the SDK reads `bogus`;
- a `_META` decoy skips the `_meta` check;
- `{"name":"x","NAME":"y"}` with `Mcp-Name: y` passes on `prompts/get` /
  `resources/read`, but the SDK forwards `x`.

`tools/call` is already protected by `uniqueFoldedKeys`. Should Rust port
these as is, or refuse them (R5, 400 `deny:protocol`, a reviewed
exception)?

*Recommendation:* refuse them in Rust (R5). Only a crafted client sends
case-folded decoy keys, and refusing removes a header/body mismatch on
the routing headers. It is deny-only: nothing Go refuses becomes allowed.
The harness pins each case under `tests/vectors/accepted/`.

## User rulings (2026-12-25)

The user approved the design and answered every open question with "yes to
all" (2026-12-25). Recorded verbatim as approved:

- **Q1:** hand-port the reachable subset of go-sdk v1.9.1. No rmcp.
- **Q2:** crates `chacha20poly1305` 0.11 and `hkdf` 0.13 are approved. If
  either version can't be resolved, fall back to ring's AEAD.
- **Q3:** startup strictness R1–R4 as recommended (same as enroll).
- **Q4:** shadow Phase A on the test server may get the Traefik mirror,
  including bearer tokens, plus age.key, hub_data and the access log
  read-only, and may share the gate's netns. This lasts about a week and is
  removed afterwards.
- **Q5:** add `mcp-gate keygen --out <path>`, run from an init container,
  with a pinned helper serving the read.
- **Q6:** Rust refuses requests with case-insensitive decoy keys (R5,
  deny-only reviewed exception).

The user also pre-authorised execution: the implementation plan is
self-reviewed and executed without waiting for a plan review.
