# group-gate in Rust — design

Status: draft for review (2026-12-17). First of four Rust ports; the others
(enroll, the wg edge + forwarder, mcp-gate) get their own designs after this
one ships, then a hardening pass (fuzzing, cargo-audit/deny, clippy, container
checks) targets the new Rust code.

## Why

The user's goal is protection from attackers: a bug must not be exploitable.
group-gate is the single place where a bug means "an attacker gets in": every
request to every app and every gated core host passes its forwardAuth check.
Today it is 4.8k lines of dense, dynamically typed Python (`group-gate/group-gate.py`)
with 221 unit tests (`tests/test_group_gate.py`, 5k lines) that call the Python
functions directly. Rust gives: types that make "allowed" impossible to build
without passing every check, exhaustive matching over decisions and policy
shapes, no unhandled errors, no data races, linear-time regexes (no ReDoS on
Hub-supplied patterns), and a much smaller dependency surface (no CPython,
cffi, OpenSSL wheel).

## Goals

- A Rust group-gate whose externally visible behaviour is **identical** to
  the Python one: same endpoints, same inputs (headers, files, env), same
  outputs (status, response headers, page bytes), same background work (CRL
  refresh, opened log, pruning, log port), same metrics names.
- Equality is **proven**, not claimed: a differential harness compares the
  two on the same inputs, in CI, with zero differences outside one recorded deny-side class (Proof, pass bar); then a
  shadow run on the test server compares them on real traffic.
- Cut over, then delete the Python gate (no back-compat, no dual mode kept).

## Non-goals

- No policy-format, contract or Hub change. (A later "simplify the policy the
  Hub sends" step is possible once Rust is proven equal; not part of this.)
- No new features, no page redesign (the UI unification project may restyle
  the gate's pages later, on the Rust code).
- No performance targets (it will be faster; not a goal).

## Anti-goals (failure even if it "works")

- Any input the Python gate denies that the Rust gate allows. Differences in
  the other direction are bugs too, but this one is a security failure.
- More permissive start-up or loading on malformed files/env (every
  fail-closed rule in the module docstring stays fail-closed).
- A request that can crash or hang the process (DoS for every app).
- Secrets (tokens, cookies, certificate contents) in logs, metrics, diff
  reports or CI output — including the shadow-mode diff log.

## Constraints

- Contract: `portcullis-docs/docs/guides/integration-contracts.md` §4, §4.1,
  §5, §16, §20.10 and the gate's docstring are the specification. Where the
  Python code and the contract disagree, stop and raise it — don't silently
  pick one.
- Same image name (`portcullis-group-gate`, core-built, `scripts/gen-images-yaml.py`
  CORE_BUILT), same uid/gid 10003, `/data` 10003:10001 0750, read-only root
  FS, tmpfs /tmp, port 8080, `/healthz`, the optional `GATE_LOG_PORT`
  listener. Compose and the Helm chart (`charts/portcullis/templates/group-gate.yaml`)
  keep working unchanged apart from the image contents.
- Fail closed everywhere; never weaken access control.
- Builds reproducibly from pinned inputs: a pinned Rust builder image by
  digest, `Cargo.lock` committed, `cargo build --locked`, a static (musl)
  binary in a minimal final image (no shell needed by the gate itself).
- Dependabot: add a `cargo` entry for `/group-gate`; drop the `pip`
  `/group-gate` entry when the Python gate is deleted.

## Approach (chosen)

Considered:

1. **Exact port proven by comparison** — chosen.
2. Port plus redesign (Hub pre-compiles a simpler typed policy): cleaner end
   state, but it changes the Hub contract at the same time, so a behaviour
   difference couldn't be told apart from the redesign. Rejected for now.
3. Exact port plus a shadow run on real traffic — taken **on top of 1**, for
   the test server only, before cut-over.

The user chose 1 with a short shadow run from 3.

## Design

### Crate layout (`group-gate/`, replacing the Python files)

One binary crate with modules mirroring the Python sections, so a reviewer
can read them side by side:

- `config` — env parsing (every `GATE_*` variable, defaults, start refusals
  such as the old `GATE_CRL_URL` names and a missing/invalid
  `PORTCULLIS_DOMAIN`).
- `policy` — the policy file (v7 today: check `POLICY_VERSION`), its
  validation, compiled rules (`validate_rule`, `rule_satisfied`,
  `alternatives`, `choose_stepup`), `map.conf`, `expiring`, `extra_domains`,
  host kinds. Types: a parsed `Policy` exists only if every validation rule
  passed; the request path takes a `&Policy` or a `PolicyUnavailable` that
  can only produce a deny.
- `paths` — `normalize_path_candidates`, dot segments, encoded separators,
  sign-in paths, path-group matching.
- `public_guard` — `public_paths` config, PHP variable-name normalisation,
  credential detection, static extensions, `log_uri`.
- `certs` — forwarded leaf parsing, CA kind by issuer + signature, CN and
  validity checks, revoked-serials file, CRL fetch/parse/freshness/delta.
- `session` — the access-token claims (decoded, signature NOT verified, as
  today: oauth2-proxy verified it), amr → methods, the username checks.
- `attributes` — `user-attributes.json` v2 and the attribute headers.
- `vpn` — `vpn.json` v2, reserved nets, edge ports, device maps, staleness.
- `pages` — portal, step-up, needs-stronger, present-certificate,
  vpn-required, sign-in-unavailable, sign-out confirmation, signed-out; the
  same HTML bytes and CSP hashes as Python.
- `opened_log` — the per-day JSONL, dedup per (session, host), pruning, the
  log-port reader.
- `metrics` — the same Prometheus names and labels.
- `server` — routing for `/`, `/public-guard`, `/portal`, `/signout-guard`,
  `/signed-out`, `/vpn-required`, the VPN twins, `/healthz`, `/metrics`.

The decision is one enum (`Allow { headers }`, `Deny403 { page }`,
`StepUp { url, page }`, …) produced by one function per endpoint; the HTTP
layer only serialises it.

### Libraries (builder may substitute equivalents; record why)

tokio + hyper 1 (server, and the CRL client), serde/serde_json (with
`deny_unknown_fields` where Python rejects unknown keys), regex (RE2
semantics — the Hub validates `token_pattern` with Go's RE2, so the dialects
match; patterns Python's `re` accepts but RE2 doesn't must be checked
against what the Hub can emit), x509-parser + a signature verifier
(ring/aws-lc-rs) for certificates and CRLs, base64, time or jiff (RFC 3339),
ipnet, prometheus-client. No OpenSSL.

### Panics and hangs

- `clippy` denies `unwrap`, `expect`, `panic`, indexing/slicing and
  arithmetic overflow in non-test code; `overflow-checks = true` in release.
- Each request runs under `catch_unwind` as a backstop: a panic becomes a
  deny (403 / 500 per what Traefik treats as deny), is counted in metrics,
  and never kills the process.
- Bounded everything: header sizes, body size (forwardAuth sends none),
  connection count and timeouts at least as strict as Python's.

### The Python image's other job

`scripts/lib/backup.sh`, `scripts/lib/lldap_convert.sh` and
`scripts/lib/status.sh` run `python3 -c` helpers (SQLite online backup, the
LLDAP dump, a status JSON read) inside the group-gate image. They move to a
small locally built `portcullis-pyhelper` image (same pinned python base,
no pip packages, uid set per call as today, no `/data` mountpoint —
keep the `BACKUP_PY_MOUNT` lesson). Added to CORE_BUILT and images.yaml.
The gate image then contains only the Rust binary.

Other things that lean on the Python gate and must be moved, not broken:
CI unit-tests builds a venv from `group-gate/requirements.txt`; e2e-signin's
venv installs `cryptography` from it; `tests/test_group_gate.py` pins
oauth2-proxy's `loginURLParameters` allow list equal to `STEPUP_METHODS`
(that check moves to a Rust test or a CI script); the Kubernetes chart
(`group-gate.yaml`, `tests/k8s_parity.py`) and `cert revoke|sync`'s pod
annotation bump; CLAUDE.md and the docs repo's hardening/testing pages.

### Proof of equality

1. **Ported unit tests.** Every one of the 221 tests becomes a Rust test of
   the same behaviour (same inputs, same expected outputs). A table in the
   PR maps each Python test to its Rust test; none dropped silently.
2. **Differential harness** (`tests/gate_diff/`, runs in CI on every change
   to `group-gate/`). It starts both gates against the same fixture tree
   (map.conf, policy, attributes, vpn.json, CA files, revoked file, a local
   fake Vault serving CRLs) and sends identical requests, comparing status,
   every response header Traefik forwards, and body bytes. Inputs:
   - the scenarios from `test_group_gate.py` expressed as HTTP requests,
     plus `tests/signin_vectors.json`;
   - generated requests (property-based): hosts with ports/dots/case,
     paths with every encoding, dot segment and separator trick, token
     claims and amr mixes, certificate headers (good, wrong CA, revoked,
     expired, wrong CN, garbage), credential headers/cookies/queries;
   - generated policy/attribute/vpn documents, valid and malformed, to
     compare load outcomes.
   **Pass bar (user ruling 2026-12-18, option B):** zero differences,
   except one recorded class. A difference is accepted only when ALL hold:
   (1) both deny, or Python fails (unhandled exception / 500) and Rust
   denies; (2) only the status code or the deny page differs; (3) each case
   is listed in the PR (input, both answers, why Rust's is right) and
   pinned as a fixed vector (`tests/gate_diff/accepted/`), so the harness
   fails on any new case in that class and on a pinned case whose Rust
   answer turns into an allow. Never accepted: Python deny / Rust allow;
   Python allow / Rust deny; any response-header difference on an allow
   (identity, groups, attributes, impersonation); any log-line difference
   on an allow. A stricter Rust that changes an allow is a separate,
   deliberate change after cut-over, not part of the port.
3. **Shadow run on the test server.** A temporary build of the Rust gate
   with `GATE_SHADOW_UPSTREAM=http://group-gate-py:8080` sits in front of
   the Python gate: it computes its own decision, forwards the request to
   Python, **returns Python's answer**, and logs any difference. Diff
   records hold only the endpoint, host, a redacted path (`log_uri`),
   status/headers names and hashes of values — never tokens, cookies or
   certificates. It writes no opened log (Python does). Run for about a
   week of normal use; cut over at zero differences outside the pass bar's recorded class. The shadow
   code and the second service exist only on that branch/test server and
   are removed before merge.

### Cut-over and removal

One core PR: the Rust gate, the pyhelper image, compose/chart/Dependabot
changes, CI (cargo build/test/clippy, the diff harness), docs. The harness
keeps the Python gate in the test tree only until the PR merges, then the
Python gate and the harness's Python side are deleted in a follow-up PR (the
harness's generators stay as Rust property tests against fixed expectations).

## Rulings (settled while writing; marked as the designer's calls)

- **The code is the specification, not the docstring.** "Identical" means
  identical to what `group-gate.py` does today (e.g. `POLICY_VERSION = 7`,
  though the docstring still says v6). A docstring/contract statement the
  code contradicts is noted in the PR and the docs fixed; behaviour follows
  the code. Only a case where the code looks like a security bug is raised
  to the user before porting it. (Designer's call.)
- **CRL signatures stay unverified**, as in Python (`parse_crl`: a CRL can
  only ADD denials). Verifying them is a separate hardening change after
  the cut-over, not part of the port. So the signature verifier is needed
  only for the leaf-against-CA check. (Designer's call.)
- **Log lines are ported verbatim** (same text, same level words), because
  `scripts/lib/status.sh` (`'is not supported (only'`),
  `.github/ci/build-and-test-hub.sh` (`gg_count`),
  `build-and-test-vpn-service.sh` and `tests/e2e/e2e_vpn.py` grep them. The
  harness compares log lines too, normalised for timestamps, and fails on
  any token, cookie or certificate text in either side's logs.
  (Designer's call.)
- **The Python helpers' new home is a published image, plus gate
  subcommands.**
  - `portcullis-pyhelper` becomes a compose service with `profiles: [tools]`
    (like dns-tool), so `gen-images-yaml.py` picks it up. `images.yml`
    builds and publishes it like the other core-built images, which makes
    it available on Kubernetes (`lldap_convert.sh`'s helper pod) and on
    Docker/Podman.
  - `status.sh`'s two gate dependencies move into the Rust binary:
    - `group-gate policy-version` prints `POLICY_VERSION`, replacing the
      `sed` over the source.
    - `group-gate policy-check <file>` prints the summary today's
      `python3 -c` computes, run with `rt_exec` in the live container as
      now.

  (Designer's call.)

## Left to the builder

- Exact crate versions and the final base image (scratch vs distroless
  static), as long as the image is pinned by digest.
- Module boundaries inside the layout above.
- The harness's language and framework (Rust or Python driving two
  processes), and how many generated cases per CI run (enough to finish in a
  few minutes).
- How to stage the work into PRs before the cut-over PR, if useful.
