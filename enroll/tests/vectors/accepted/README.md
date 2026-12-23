# Accepted deny-side cases of the enroll port

The files here are **hand-pinned and reviewed, not oracle-checked**. The Go
oracle never writes them, and nothing regenerates them. Each entry names a
recorded deny-side class of `enroll/PORTING.md` (proof bar B, design D4):
Go and Rust both refuse (or Go fails and Rust refuses), the side effects
are identical, and only the answer's status, body, page, label or log text
differs. A pin can never accept an allow (an answer below 400 or any Vault,
LDAP or Keycloak call). A new difference is never pinned here by whoever
finds it: it goes to the controller first.

| File | Read by | What it pins |
|---|---|---|
| `keycloak_transcript.json` | `tests/keycloak.rs` | the Keycloak client's recorded cases, the five `go_allows: true` exceptions included |
| `ldap_transcript.json` | `tests/ldap.rs` | `dir_url_4` / `dir_url_5` (D13) |
| `vault_transcript.json` | `tests/vault.rs` | `redirect_userinfo_then_403` |
| `harness.json` | `tests/enroll_diff/run.py --accepted` | the live differential harness's pins |

## harness.json

The format is run.py's: `{"pins": [{id, class, scenario, step, may_differ,
go, rust, why}]}`.

- `scenario` and `step` are anchored regexes.
- `may_differ` is a subset of {status, body, headers, framing, end, logs,
  shapes, exit, extra}. A transcript can never be listed.
- `go` / `rust` give each side's answer ({status, body, end, framing,
  logs}). Rust's status must be named and must be a refusal (≥ 400).
- run.py refuses a malformed pin before anything runs. It never honours a
  pin on an allow-side step. `test_harness.py` (`PinsUnitTest`) checks that
  every pin of this file is anchored, names Rust's refusal, and fails on
  allow-side steps (an answer below 400 on either side, or a refusal with
  a side effect).

**`harness.json` holds no pin today.** None of the listed classes can reach
the harness at request level: the corpus (`tests/enroll_diff/scenarios.py`)
and the seeded generators (`tests/enroll_diff/generators.py`) never reach
one. A dead pin would only hide a later difference, so each class is
recorded below with the reason instead. If a run ever shows one of these
classes at a step, its pin goes here, as narrow as the step allows, once
the controller has reviewed it.

## The classes, and why each isn't a harness pin

### 1. Task 6b: Go's HTTP/1 server and the listeners' shell

- **A handler panic.** Go closes the connection with no answer. Rust
  answers 500 `internal error\n`, then `Connection: close`, and logs
  `ERROR: request handler panicked (<route>)` without the panic's message.
  - Why Rust's answer is right: the client gets an answer instead of a
    dropped connection, the operator gets a log line, and nothing of the
    panic's message (which may carry request data) is shown.
  - Not request-level in the harness: no request makes a Go handler panic.
    Neither the corpus nor the generators' hostile bodies, names, queries,
    cookies, forms and CrossOriginProtection mixes reach one. A Go panic on
    a request would itself be a finding for the controller, not a pin.
- **A status outside 100-999.** Go panics in `WriteHeader`. Rust closes
  with no answer and logs without Go's stack.
  - Why Rust's answer is right: the same refusal, without a crash trace.
  - Unreachable: every status enroll writes is a constant within range.
- **The escaped panic** (FIN instead of RST, no 256 KiB drain). This
  follows a panic, so it is unreachable for the same reason as the handler
  panic.
- **A host name or a named port in a listen address** (`LISTEN_ADDR`,
  `INVITE_OIDC_ADDR`). Rust refuses it at start-up and never resolves it.
  - Why Rust's answer is right: a listener bound wherever DNS says at
    start-up is a misconfiguration, and refusing it is fail-closed.
  - Not request-level: it is a start-up difference. Every harness scenario
    uses the shipped numeric addresses.
- **D12** (at most 1024 connections per listener, 60 s idle keep-alive).
  This is recorded and never compared. The harness uses one connection per
  step, and no step idles for 60 s.

### 2. Keycloak's `go_allows` exceptions

The cases are `token_redirect_302`, `token_redirect_307`,
`token_set_cookie`, `put_set_cookie` and `token_47`, under the user ruling
"Rust refuses, Go unchanged".

- Why Rust's answer is right: a Keycloak that redirects the token request,
  sets cookies on the service account's calls, or answers token_47's shape
  isn't enroll's internal Keycloak. Rust fails closed toward the IdP.
- They stay client-level, in `keycloak_transcript.json` (exactly those
  five, nothing broader), and are replayed by `tests/keycloak.rs`. The
  harness's fake Keycloak (`tests/enroll_diff/fake_keycloak.py`) never
  answers those shapes, so no harness step can show them.

### 3. `ldap_transcript` `dir_url_4` / `dir_url_5` and `vault_transcript`'s `redirect_userinfo_then_403`

- `dir_url_4` / `dir_url_5`: an `ldaps://` or `cldap://` `LLDAP_URL`. Rust
  refuses the scheme before dialing (D13: only the documented
  configuration is read, and the shipped URL is `ldap://lldap:3890`).
- `redirect_userinfo_then_403`: a Vault redirect whose URL carries a
  password. Rust's error text leaves that password out, while Go's quotes
  the URL with it.
- Not reachable here: they are client-level configurations or answers. The
  harness always configures `ldap://127.0.0.1:13890` and an `http://` Vault,
  and its fake Vault never redirects. `tests/ldap.rs` and `tests/vault.rs`
  replay them.

### 4. P-224 / ML-DSA signature verification is unimplemented in Rust

Rust refuses with `x509: cannot verify signature: algorithm unimplemented`
where Go verifies.

- Why Rust's answer is right: it refuses, never accepts. Neither key is in
  ruling E10's set.
- Unreachable:
  - On the CSR path, `supportedCSRKey` refuses both key types before the
    signature, in Go and Rust alike (ruling A). The generators send these
    CSRs through the real issue, renew and node-sign endpoints
    (`gen.csr`), and both sides answer the same refusal.
  - The CA path (`issuedBy`) needs a P-224 or ML-DSA CA key, but the CAs
    are RSA-2048 (`pki_int`, `pki_file`, the root) and P-256 (`pki_node`).

### 5. Browser certificates: a deadline already past at the lock; an RNG failure (D23)

- **The deadline at the lock.** When the deadline has already passed and
  the lock is free, Go's `select` picks at random, while Rust always takes
  the refusing branch. Rust is right because the pick is fail-closed and
  deterministic.
  - Not reachable: the harness runs its steps one at a time, so no request
    waits 15 s on the lock.
  - `tests/stress.rs` covers the lock under its deadline.
- **An RNG failure** gives 500 / 503 where Go panics. Rust is right
  because the client gets an answer and no partial secret.
  - Not reachable: no scenario can make the system RNG fail.

### 6. Task 18's (a)-(f)

These cover the start-up order of the listeners and the login line, a
failing RNG at start, an unparsable template, a refused mux pattern, an
accept error or a listener panic, and host-name listen addresses.

- They are recorded start-up differences, not request-level, so they are
  never pinned here.
- The harness's `start` pseudo-step is allow-side (the AppRole login), and
  every scenario starts both binaries the same way. None of (a)-(f) can
  show there.

### 7. The Keycloak token cache capped at 24 h

This difference is resource-side only. Rust fetches a new service-account
token after 24 h, even when Keycloak's `expires_in` is longer.

- It would show only as an extra Keycloak token request: a transcript
  difference, which is a side effect, so it can never be pinned by design.
- It would also need a token lifetime above 24 h and a clock advance past
  it. The fake Keycloak's `expires_in` is 300 s, so no scenario builds one.
- Rust's Keycloak client tests cover it.

## Changed in Go and Rust together: must show no difference

These rulings changed both sides, so they are ordinary harness steps, and
any difference fails the run:

- the İ landing refusal;
- the grammar 403;
- the SSH lifetime;
- the TTL wrap;
- the SSH CA signature;
- the Vault-answer checks;
- the node leaf shape.

The corpus reaches every one of them, and `gen.users` adds folded user
names and folded landing hosts.
