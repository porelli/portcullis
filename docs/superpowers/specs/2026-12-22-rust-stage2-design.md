# Rust stage 2: enroll, the wg service and the forwarder — design

Status: approved (2026-12-22); the user's answers to Q1–Q3 are at the end. This is the second stage of the
Go/Python → Rust security rewrite. Stage 1, group-gate, has shipped (core
#175, then #181 deleted the Python gate). The order after this stage is
mcp-gate, then a hardening pass on the new Rust code (fuzzing,
cargo-audit/deny, clippy, container checks).

It follows the group-gate design
(`docs/superpowers/specs/2026-12-17-group-gate-rust-design.md`), its plan
(`docs/superpowers/plans/2026-12-18-group-gate-rust.md`) and the lessons in
`group-gate/PORTING.md`. Where this doc says "as group-gate", it means that
design's rule unchanged.

## Why

The goal is protection from attackers, so that a bug can't be exploited.
These three components hold most of the attack surface that group-gate does
not:

- **enroll** (3.8k Go lines, 3.9k test lines) mints identity. It:
  - creates the setup links (a link hands over an account);
  - runs an OIDC provider that Keycloak trusts (the `portcullis-invite` IdP);
  - signs YubiKey, browser, node (pki_node) and SSH user/host certificates
    through Vault;
  - revokes certificates.

  A bug here means "an attacker gets an account or a certificate".
- **wg** (4.8k + 3.9k) is the internet-exposed service:
  - two public UDP WireGuard ports (people 51820, link 51821);
  - the edge, the only PROXY v2 client Traefik's `vpnsecure` trusts, which
    decides which client address Traefik believes;
  - the people resolver;
  - the link role's CONNECT proxy for worker servers. Workers are untrusted
    peers.

  A bug here means "a forged VPN identity", "a worker reaching another's
  streams" or "a crash that takes the VPN down".
- **forwarder** (0.1k) is published to templates. It writes the PROXY
  header that the edge then checks.

Go is already memory-safe. The gain is the same as for group-gate:
- types that make "admitted" or "signed" impossible to build without passing
  every check;
- exhaustive matching;
- no unhandled errors or nil-pointer panics;
- no data races (Go's race detector only samples);
- linear-time regexes;
- a smaller, auditable dependency tree with one toolchain across the
  security components.

## Goals

- Rust `enroll`, `wg` and `forwarder` whose externally visible behaviour
  is **identical** to the Go ones. That covers:
  - the same listeners, routes and subcommands;
  - the same inputs: requests, files, env;
  - the same outputs: status, headers, bodies, files, metrics and log lines;
  - the same backend traffic to Vault, LLDAP and Keycloak;
  - the same wire behaviour at every protocol boundary we define (PROXY v2,
    CONNECT, DNS, WireGuard reachability).
- Equality is **proven** per component (see "Proof of equality"), with
  proof bar B. Then:
  - a shadow run on the test server where a shadow is possible;
  - fixed-vector replay tests that keep the proof after Go is deleted.
- Cut over, then delete the Go code. There is no back-compat and no dual
  mode.

## Non-goals

- No contract, Hub, policy, `vpn.json` / `link.json` format or CLI change.
  The only exceptions are the recorded ones below: healthcheck subcommands,
  stricter connection limits, one panic counter, and the doc text that says
  "Go".
- No new features and no page redesign. The UI unification project may
  restyle enroll's invite page later, on the Rust code.
- No performance target, but there is a regression floor for the tunnel
  (ruling D2).

## Anti-goals (failure even if it "works")

- Any input that Go refuses and Rust accepts. This covers:
  - a setup link, code or token honoured;
  - a certificate signed or a role written;
  - a PROXY source believed or a connection admitted;
  - a CONNECT opened or a WireGuard packet delivered.

  The reverse direction (Go accepts, Rust refuses) is a failure too. It is
  just not a security failure.
- Start-up or document loading that is more permissive on malformed env,
  `vpn.json`, `link.json` or key files.
- A request, packet or document that can crash or hang a process. For wg,
  one crash is a VPN outage for every person and worker.
- Secrets in argv, logs, the audit, errors, metrics, diff reports, shadow
  logs or CI output. Secrets here include:
  - tokens, cookies and codes;
  - the client and API secrets and bearers;
  - the Vault token and the role-id / secret-id;
  - the LDAP bind password;
  - private keys, `.p12` files and their passwords;
  - CSRs and certificates;
  - relay bearers;
  - WireGuard private keys.

## Constraints

- **The specification** is:
  - the contract (`portcullis-docs` `docs/guides/integration-contracts.md`):
    §4 (`vpn.json`), §8 "Invite links" and §8.1 (browser certificates,
    authenticator codes), §9.4, §16, §16.1, §17 (incl. §17.2, §17.5),
    §18.7, §18.8 and §20.10;
  - the Go doc comments.

  The code wins when they disagree (ruling D16). For example, §16 says "one
  Go binary on wireguard-go and the gVisor netstack"; that text changes, the
  behaviour does not.
- **Same image names and runtime:**
  - names `portcullis-enroll`, `portcullis-wg`, `ghcr.io/porelli/portcullis-forwarder`,
    with enroll and wg in `scripts/gen-images-yaml.py` CORE_BUILT and the
    forwarder in `forwarder.yml` / `release.yml`;
  - uids 10002 (enroll), 10006 (wg) and 65534 (forwarder);
  - wg's `/data` is 10006:10001 2750 (setgid);
  - read-only root filesystems;
  - the same ports and the same binary paths: `/wg`, `/forwarder`,
    `/usr/local/bin/enroll` (`enroll` on PATH for `rt_exec enroll -- enroll invite`).
  - Compose and the chart (`charts/portcullis/templates/enroll.yaml`,
    `wg.yaml`, `netpol-wg-edge.yaml`) keep working with no change beyond the
    healthchecks.
- Fail closed everywhere. Never weaken access control.
- **Reproducible builds:** toolchain, lints and image build as group-gate
  (details in "Shared conventions").
- Dependabot: `cargo` entries for `/enroll`, `/wg` and `/forwarder`. Each
  `gomod` entry is dropped with its component's Go code. `tests/e2e/vpn-client`
  stays Go: it is a test client and the independent WireGuard implementation
  in the loop.
- Never name in this repo: the private repo, the AWS profile or the account
  id.

## Approach (chosen)

This is the same choice the user made for group-gate ("go with
suggestion"):

1. An **exact port proven by comparison** against the Go binaries.
2. A short **shadow run** on the test server, where the component allows one.

The rejected alternative is the same as before. Porting and redesigning at
once (for example a typed `vpn.json` reader shared with group-gate, or a
cleaner Vault client) would make a behaviour difference impossible to tell
apart from the redesign.

One part cannot be an "exact port": wg's WireGuard data plane and TCP/IP
stack. Today these are wireguard-go plus the gVisor netstack. No Rust code
can be byte-identical to them, because the handshakes are ephemeral and
random and the two TCP stacks make different choices. Ruling D2 defines
equality for that layer as an interop and reachability replay, and records
the class of transport differences that may exist. Everything above the
tunnel is ported exactly:
- the edge, `vpn.json` / `link.json`, the CONNECT proxy, the resolver logic,
  `status.json`, the metrics and the subcommands.

## Shared conventions (all three crates)

- **Layout.** Each component's directory becomes a Rust crate in place:
  `enroll/`, `wg/`, `forwarder/`, as `group-gate/` did. Each crate has:
  - `Cargo.toml`, a committed `Cargo.lock` and `rust-toolchain.toml`;
  - `src/`, `tests/` and `tests/vectors/`;
  - `PORTING.md`;
  - `Dockerfile` and `.dockerignore`.

  The build context stays the component directory, so `images.yml`,
  `forwarder.yml`, `release.yml`, compose `build:` and Podman/buildah
  builds keep working.
- **Toolchain.** `rust-toolchain.toml` sets the same channel as
  `group-gate/rust-toolchain.toml` (1.100.1 today). A CI check fails when any
  two crates' `rust-toolchain.toml` differ. The builder image is pinned by
  digest, the same image as group-gate's Dockerfile (`rust:<ver>-alpine<ver>@sha256:…`).
- **Lints and profile.** The same as group-gate's `Cargo.toml`:
  - `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`,
    `arithmetic_side_effects`, `todo` and `unimplemented` are denied;
  - `unsafe_code = "forbid"` in our crates;
  - `overflow-checks = true` and `panic = "unwind"` in release;
  - test-only hooks go behind a `test-hooks` feature that release builds
    refuse.
- **Image.** Group-gate's Dockerfile shape:
  - `--platform=$BUILDPLATFORM` cross-compile to musl (never QEMU);
  - a dependencies-first layer keyed on `Cargo.lock`;
  - a `FROM scratch` final image with a static binary only.

  There is no shell, `wget`, `ca-certificates` or busybox. None of the three
  needs a system CA bundle:
  - enroll talks plain HTTP/LDAP on internal networks;
  - wg's one TLS client uses the node CA file only.

  `ENV PATH=/usr/local/bin` goes into the enroll image so `enroll invite`
  resolves under Docker and Podman.
- **CI.** One job per crate, `enroll-rust`, `wg-rust` and `forwarder-rust`,
  with the exact shape of `gate-rust`:
  - builder-switchable `runs-on`;
  - the toolchain read from `rust-toolchain.toml`, never an unpinned
    rustup-init;
  - a guarded cargo cache;
  - `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`,
    `cargo test --locked`;
  - the image build;
  - a data-dir check (wg: `/data` 10006:10001 2750, like `gate-image-data.sh`).

  Each job name goes into `jobs-input`'s known names. While a component's
  Go code exists it also has a diff job: `enroll-diff`, `wg-diff` and
  `forwarder-diff`.
- **`gocompat`** (ruling D6) is the shared Rust crate that reproduces Go
  standard-library and dependency semantics. It plays the part that
  group-gate's `py*` modules played. Its canonical source is `rust-shared/gocompat/`.
  It is byte-copied into each crate's `rust-vendor/gocompat/` (not `vendor/`: a
  `vendor/` directory next to a `go.mod` switches Go to `-mod=vendor`), so build contexts
  stay per-component. A CI step ("gocompat copies match") fails on any
  difference, the same convention as `enroll/testdata/ssh_vectors.json`.
  mcp-gate (Go, stage 3) will reuse it.
- **PORTING.md** per crate has the same table shape as group-gate's
  (`| Go | Rust | Tests |`), plus a Go-test mapping:
  - every `func Test…` and every `t.Run` subtest maps to a Rust test;
  - a CI script lists the Go test names and fails on any name not in the
    table, while Go exists;
  - the table is frozen when Go is deleted.

  The Go counts today are enroll 60 top-level tests, wg 75 and forwarder 4.

## Library choices

**Principle (ruling D5).** Use mature crates for cryptography, transport
and codecs whose choices are not an access decision. Use a **Go-semantics
port** (in `gocompat` or the crate) wherever the *acceptance set* of an input
decides access, or the bytes of an output are compared. This applies to:

- JSON shapes;
- the PROXY header;
- CSR and certificate parsing;
- HTTP routing and refusals;
- DNS truncation;
- agent metrics.

This is the same trade-off group-gate made when it vendored pyca's parser:
the crate gives the primitives and the port gives Go's exact yes/no. Every
port is pinned by Go-oracle vectors and is a fuzz target in the hardening
stage.

| Need | Choice |
|---|---|
| async, sockets, timers | tokio |
| HTTP/1.1 server and client | hyper 1 + hyper-util (HTTP/1.1 only; Go's servers here never speak h2c), with a `gocompat::http` answer layer (below) |
| JSON | serde_json for output and tests. Decoding of request bodies and documents goes through `gocompat::json`, because Go's decoder rules differ from serde's (below) |
| LDAP | `ldap3` (simple bind, search; filters and DNs escaped as go-ldap does) |
| Vault, Keycloak | no SDK: typed calls over the hyper client. The *observable* behaviour of `hashicorp/vault/api` and gocloak/resty is ported: LIST → GET `?list=true`, 404 read → no secret, `ResponseError` status, go-retryablehttp's retry policy (count, statuses, waits), timeouts, request bodies with sorted keys |
| X.509, CSR, PEM | RustCrypto `der` / `x509-cert` / `pem-rfc7468` for structure, plus `gocompat::x509` checks to reach Go's acceptance set. Signature verification covers exactly Go's `checkSignature` table, with `allowSHA1 = true` for CSRs as Go has it, and Go's RSA size floor (1024 bits; Go has no ceiling). (enroll Task 12: the structure is parsed by gocompat's own ports of encoding/asn1 and cryptobyte, not `x509-cert`, whose acceptance differs from Go's; see enroll/PORTING.md.) Use aws-lc-rs or ring where they cover the table and RustCrypto (`p256`, `p384`, `rsa`, `ed25519-dalek`) for the rest. `rsa` is verify-only; record that RUSTSEC-2023-0071 concerns private-key ops, before the audit stage flags it |
| ECDSA P-256 keys, CSRs, JWS ES256 | `p256` + `ecdsa` (signing for browser keys, the id_token and the link CSR) |
| PKCS#12 Modern2023 | built with `der` + `pkcs5` (PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC) + `hmac`/`sha2`, mirroring go-pkcs12's Modern2023 structure. `p12-keystore` is allowed if the structure diff matches |
| JOSE | hand-rolled compact JWS + JWKS over `p256` and `base64`, with go-jose's header and JWKS member order |
| SSH | `ssh-key` (RustCrypto) for keys, OpenSSH certificates and SHA-256 fingerprints, plus `gocompat::ssh` for x/crypto/ssh's `ParseAuthorizedKey` acceptance (options, comments, `rest`) and its exact `MarshalAuthorizedKey` text |
| WireGuard | a boringtun-family `noise` layer: ruling D1 |
| userspace TCP/IP | `smoltcp`: ruling D1 |
| X25519 | `x25519-dalek` (key clamping kept as Go writes it) |
| TLS client (agent metrics) | `rustls` (TLS 1.3 only, presents the node mTLS certificate, roots = the node CA file alone) + webpki verification. Its outcome must equal Go's verify on the corpus (ruling D20) |
| PROXY v2 | `gocompat::proxyproto`: go-proxyproto v0.16's reader acceptance (v1 and v2, commands, families, TLV bounds, byte-at-a-time read through the buffered reader) and its exact writer bytes. `ppp` only as a fuzzing cross-check |
| DNS | `gocompat::dns`: a hand port of the miekg/dns codec subset the resolver uses (ruling D19). `hickory-proto` only as a dev-dependency cross-check that every emitted message parses |
| Prometheus | a hand-written exposition writer that reproduces promhttp's output for the Accept headers Prometheus sends, and `gocompat::expfmt` (the text parser with UTF-8 validation) for agent metrics (ruling D20) |
| QR | `qrcode` (ruling D17) |
| secrets in memory | `zeroize` / `secrecy` for keys, `.p12`, passwords, tokens and bearers (Go's `clear()` calls become `Zeroizing`) |

### `gocompat` contents (each with Go-oracle vectors)

- **`json` decoding** (`encoding/json` as enroll and wg use it):
  - field names match case-insensitively, a duplicate key means the last
    one wins, and `DisallowUnknownFields` applies;
  - invalid UTF-8 inside strings becomes U+FFFD, and `null` into a string
    or int leaves the zero value;
  - an int field refuses `1.0`, `1e2` and out-of-range values;
  - the Decoder reads the first value: `More()` or a second `Decode`
    detects trailing data, and the `io.LimitReader(4096)` truncation becomes
    a 400 where `MaxBytesReader` gives a 413;
  - `json.RawMessage` / `Token` walking feeds vpndoc's and linkdoc's
    `checkShape`.
- **`json` encoding:**
  - HTML escaping (`<`, `>`, `&`, U+2028, U+2029);
  - sorted map keys and struct field order, `omitempty`;
  - `[]byte` as standard base64 (the `.p12`);
  - `Encoder`'s trailing `\n`;
  - `time.Time` as RFC 3339 nano.
- **`netip`:**
  - `ParseAddr`, `ParseAddrPort`, `ParsePrefix`, `Masked`, `Is4`, `Unmap`,
    `Next`;
  - zones and the `String()` forms;
  - leading-zero rules;
  - `net.SplitHostPort`.
- **`time` and `strconv`:**
  - `ParseDuration` (the full grammar, overflow included);
  - RFC 3339 parse and format, and the layout `2006-01-02 15:04 MST`
    (which prints `UTC`);
  - `strconv.Atoi` / `ParseInt` (`+5`, leading zeros).
- **`strings`, `unicode`, `base64`:**
  - `TrimSpace` (Unicode White_Space), `EqualFold` (Go's simple folding:
    `ſ` ~ `s`, `K` (U+212A) ~ `k`), `ToLower`, `Fields`, `FieldsFunc`, `Cut`
    and `unicode.IsControl`. The tables are generated once from Go by the
    oracle and are fixed data afterwards (group-gate's `py_lower` lesson:
    Rust's Unicode version differs from Go's);
  - `base64.StdEncoding.Strict()`, which skips CR and LF even in strict
    mode, and the URL alphabet.
- **`regexp`:**
  - Rust `regex::bytes` with a written check per pattern that Go's
    semantics hold: `$` = end of text, character classes over runes;
  - an invalid UTF-8 byte (Go reads it as U+FFFD) never matches an ASCII
    class.
- **`url`:**
  - `ParseQuery` (`;` refusal, first value wins);
  - `Values.Encode` (sorted, `QueryEscape` with `+`);
  - `url.Parse` for `validLanding`.
- **`http` (Go `net/http` answers):**
  - ServeMux 1.22 patterns: method + `{wildcard}`; HEAD served by GET;
    specificity (`/invite/authorize` before `/invite/{token}`); path
    cleaning with a 301 redirect; escaped segments (`%2F` inside a
    wildcard); 404 `404 page not found\n`; 405 with `Allow`;
  - `http.Error` (body + `\n`, `text/plain; charset=utf-8`,
    `X-Content-Type-Options: nosniff`);
  - `http.Redirect` (a body only for GET/HEAD);
  - `SetCookie` and `Cookie` parsing, `BasicAuth`;
  - `ParseForm` (urlencoded body, 10 MiB cap), `MaxBytesReader` → 413;
  - canonical header names and `Values`;
  - `CrossOriginProtection` (Go 1.25: `Sec-Fetch-Site`, then `Origin` vs
    `Host`, with its 403 texts);
  - `ReadHeaderTimeout`, and `MaxHeaderBytes` (Go adds 4096 of slack) →
    431.
- **`html/template` escaping** in text context: `"` → `&#34;`, `'` → `&#39;`,
  `+` → `&#43;`, NUL → U+FFFD.
- **`log.Printf`'s line format** (`2006/01/02 15:04:05 msg`) to stderr.
- **`crypto/subtle.ConstantTimeCompare`**, including its length
  short-circuit, which is ported as is.
- **`encoding/pem` `Decode`** (garbage before `BEGIN`, headers, `rest`).
- **`x509`:** the acceptance rules that `x509-cert` doesn't share with Go:
  - string types, negative serials, extension criticality;
  - duplicate extensions, the SAN parse, `ExtKeyUsage`.

## WireGuard: the decision (ruling D1)

**Kernel WireGuard interface (`wireguard` netlink / wg-quick): rejected.**
It needs `NET_ADMIN`, a kernel module and a network device in the
container. That breaks contract §16 ("no capabilities, no TUN device, no
kernel module"), rootless Podman and Kubernetes pod mode. It would also
move the people subnet into the container's routing table, where the
separation of the three roles becomes a firewall problem. Today it is
structural, with one stack per role and no forwarding code.

**Keep wireguard-go + gVisor netstack: rejected.** These are Go libraries.
Keeping them means keeping a Go process. A Go sidecar would also need a new
IPC protocol between the Rust edge/link code and the tunnel:
- the people stack hands its TCP 443 connections to the edge in-process,
  together with the tunnel source address;
- the link role dials *into* the netstack.

That carries connections plus a trusted source address, which is new attack
surface with no Rust benefit.

**`defguard_wireguard_rs`: rejected.** It manages interfaces (kernel via
netlink, or a userspace implementation through a TUN device). It is a
control-plane library, so it has the same capability and TUN requirements as
the kernel option.

**Chosen: a boringtun-family `noise` layer + `smoltcp`, with no TUN.**
- Only the crate's protocol state machine is used: `Tunn` handles the
  handshake, cookies and the rate limiter, encapsulate/decapsulate and
  timers. We use none of its device, TUN or UAPI modules.
- Our code owns the loop, the parts wireguard-go's device did: one UDP
  socket per role (v4 and v6, as wireguard-go's default bind), peer
  lookup, cryptokey routing, endpoint roaming and peer stats.
- Decrypted IP packets go to one `smoltcp` interface per role. This is
  onetun's proven architecture.

**Crate choice** (left to the builder, with these criteria):
- a release in the last 12 months;
- in production at a VPN vendor;
- fuzzing in its CI or a published audit;
- the `noise` layer usable without the device module.

The candidates are boringtun (Cloudflare) and its maintained forks (for
example Mullvad's GotaTun and NordSecurity's NepTUN). Record the choice and
the evidence in `wg/PORTING.md`.

**Code we write that wireguard-go wrote for us** (security-critical; each
item gets its own tests and is a hardening-stage fuzz target):
- **cryptokey routing:**
  - a decrypted packet whose source isn't the peer's single allowed `/32`
    is dropped;
  - an outgoing packet goes only to the peer whose allowed IP is its
    destination, and is dropped otherwise;
- **peer sync** with `SyncPeers`' semantics:
  - removed peers lose their sessions at once;
  - unchanged peers keep them;
  - an address change keeps the key's session (wireguard-go's
    `replace_allowed_ips`);
  - duplicates and the stack's own key are refused before any change;
- **endpoint roaming** on authenticated packets only, and handshake
  initiation never toward a peer with no endpoint;
- **peer stats** for `status.json` / metrics: the last handshake as wall
  time, truncated to the second, and rx/tx bytes.

**smoltcp configuration** that must equal the netstack's observable surface
(checked by the replay, ruling D2):
- one IPv4 address per role (`10.213.0.1` / `10.214.0.1`, `/32`, no
  `any_ip`), and every IPv6 packet dropped;
- MTU 1280 (people) and 1380 (link), so MSS = MTU − 40;
- listeners only on the role's ports:
  - people: TCP 443 and 80, TCP and UDP 53;
  - link: none;
- RST for a SYN to a closed port, ICMP port unreachable for UDP and ICMP
  echo replies, each only where gVisor answers the same way;
- a pool of pre-created listening sockets per port, so concurrent SYNs
  behave like a backlog.

**Memory** matters because smoltcp buffers are allocated per socket and
compose has `mem_limit: 128m` (ruling D2, answer Q2).

## Component designs and behaviour inventories

The inventory below is the minimum the ported tests, vectors and harness
must pin. The builder extends it from the code (D16). Per the brief, each
item is "preserve exactly" unless it is marked as a recorded difference.

### forwarder (`forwarder/`, one binary, no library modules beyond gocompat)

The crate has `config` (env), `listen`, `forward` (dial + header) and
`splice`.

**Start:**
- `PORTCULLIS_VPN_EDGE` must parse as Go's `netip.ParseAddrPort`, with an
  IPv4 address and a port other than 0. Otherwise the binary prints the
  exact stderr line and exits 2.
- `FORWARDER_LISTEN` defaults to `:443` and must pass `SplitHostPort`,
  otherwise exit 2.
- A listen error exits 1, with `forwarder: listen <addr>: <err>`.
  The `<err>` text is Go's, mapped from the errno.
- The start log line is `forwarder: <listen> → <edge> (PROXY v2)`.
- SIGTERM and SIGINT exit 0 after the listener closes.

**Per connection:**
- dial the edge over tcp4 with a 5 s timeout; on failure close the client;
- write the PROXY v2 header from (peer address, local address) with
  go-proxyproto's exact bytes:
  - TCPv4 when both addresses are IPv4, TCPv6 otherwise;
  - an IPv4-mapped peer as Go's `net` presents it;
  - no TLVs;
- then splice: copy both ways; when a source ends, `CloseWrite` the
  destination; close both when both directions have ended (half-close
  semantics, `TestHalfCloseSplice`).

**Accept errors** sleep 50 ms and continue.

**Recorded differences:**
- D13: a host name in `FORWARDER_LISTEN` refuses to start (exit 2). Go
  would resolve it. No template sets it.
- D12: a cap of 4096 concurrent connections. Go has none. The cap is above
  the edge's per-provider 1024, so the edge still binds first. A connection
  over the cap is accepted and closed at once.

### enroll (`enroll/`)

**Modules** mirror the Go files, so a reviewer can read them side by side:

| Module | Go source and contents |
|---|---|
| `config` | `loadConfig`, every env default |
| `vault_auth` | `vaultAuth`: AppRole login, re-reading the role-id / secret-id files on every login, the 5 min refresh margin, the 403 retry-once, never `VAULT_TOKEN` |
| `vault` | the typed client (above) |
| `ldap` | `getUser`, `userGroups`, `existingUser` |
| `keycloak` | the token cache 15 s before expiry, `RequirePasskey` / `RequireTotp`, the exact-username search, `PUT {id, requiredActions}` |
| `invite` | the state machine, rate limit, pages, OIDC token/JWKS, the invite API |
| `certapi` | the action decoding, `actionUser`, `withDeadline`, `actionFailed`, `clipText` |
| `browsercert` | `issueBrowserCert`, the password, `.p12`, filename, chain, lock |
| `self` | `checkRenewal`, `lookupIssued`, `vaultSerial` |
| `nodes` | `checkNodeRequest`, sign/revoke, the bearers |
| `ssh` | the grammars, `checkRole`, `sshRoleWrite` / `Read`, sign checks, the CA view |
| `csr` | `validateCSR`, `clientLeaf`, `revocationState`, `issuedBy`, `sameKey` |
| `pages` | `invite.html` rendered byte-identically |
| `server` | the four listeners and their routing |
| `cli` | `enroll invite …`, plus `enroll healthcheck` (D11) |

**Decision type.** Every handler returns one `Answer` enum (status,
headers, body; the zeroised secret-carrying variants for `.p12` and
password). The HTTP layer only serialises it. A signing operation is
reachable only with a value of type `Authorized<Bearer>` plus a validated
request type. The validated type is built only by the Go-order checks
(`actionUser` → body checks → existence), so the order of refusals is
preserved by construction.

**Inventory:**

1. **Listeners:**
   - `LISTEN_ADDR` (`:8443`) is public: `GET /healthz` → `ok\n`, and
     `/invite/*` wrapped in `CrossOriginProtection`;
   - `INVITE_OIDC_ADDR` (`:8445`): `POST /oidc/token`, `GET /oidc/jwks`;
   - `:8444` (Hub bearer): the whole internal API;
   - `127.0.0.1:8446` (loopback, no secret): `POST /internal/invites` only;
   - every listener has `ReadHeaderTimeout` 10 s and nothing else (D12
     adds the recorded limits);
   - a listener failing to bind kills the process (`log.Fatal`) with Go's
     text.
2. **Start-up:**
   - an unreadable secret file or one under 32 characters disables that
     feature with Go's WARNING line; the process still starts;
   - the nodeadm secret is silent if the file is absent and warns otherwise;
   - the Vault login is tried at start, non-fatal, with its OK or WARNING
     line;
   - the template parse is fatal.
3. **Setup links** (`invite.go`):
   - tokens are 256 bits (`randomToken(32)`, base64url without padding),
     stored as sha256 hex, single use;
   - expiry: TTL 72 h by default, 7 d maximum, `ttl` in Go
     `ParseDuration` grammar, ≤ 0 → default;
   - a new invite revokes the user's older ones (count logged);
   - `admin` only from loopback;
   - `portcullis-hub` and `portcullis-readiness-none` refused (`EqualFold`);
   - API invites re-check protected groups at create, redeem, authorize
     and token, cancelling that user's API invites, redemptions and codes;
   - group lookup failure → `errGroupCheck` (503 / the directory page);
   - `authenticator` refused from loopback, and 503 when TOTP isn't wired;
   - `validLanding`: https, no userinfo, no port, host = domain or a
     subdomain.
4. **Public pages:**
   - GET show does not burn the token;
   - POST redeem, in order: Keycloak passkey action, then TOTP, then
     consume, then the cookie (`portcullis_invite`, `Path=/invite/`,
     `Max-Age=600`, Secure, HttpOnly, Lax);
   - redeem redirects 303 to `https://auth.<d>/oauth2/start?kc_idp_hint=…&prompt=login&rd=…`
     (sorted query);
   - authorize checks `client_id=keycloak`, the exact `redirect_uri`,
     `response_type=code`, a non-empty `state`, `S256` and a non-empty
     challenge;
   - the cookie is consumed and cleared (`Max-Age=0`);
   - a code (60 s) is bound to the user, nonce, redirect and challenge,
     with a 302 back;
   - every page and redirect carries `Cache-Control: no-store`,
     `Referrer-Policy: no-referrer` and `X-Robots-Tag: noindex`.
5. **Rate limit and logging:**
   - 20 failures per minute per client IP (the last `X-Forwarded-For`
     element of the *first* header line, else RemoteAddr) → 429 with Go's
     text;
   - every `INVITE …` log line is verbatim, never with a token, cookie,
     code or link.
6. **OIDC token** (`/oidc/token`):
   - client auth is Basic or the form (constant-time compare);
   - errors are `invalid_request`, `invalid_client`,
     `unsupported_grant_type` and `invalid_grant`, all
     `application/json` + `no-store`, with an `Encoder` newline;
   - the PKCE S256 compare is constant time;
   - the id_token is ES256 with header `{"alg","kid","typ":"JWT"}` and
     claims `iss=https://enroll.<d>/invite`, `sub` = `preferred_username` =
     user, `aud=keycloak`, `iat`, `exp` (+5 min), `auth_time`, and `nonce`
     if set;
   - the answer also carries a random `access_token`, `token_type`
     `Bearer` and `expires_in` 60.
7. **JWKS:**
   - one P-256 key per process start;
   - `kid` = `randomToken(9)`;
   - go-jose's member order and `use: sig`, `alg: ES256`.
8. **Invite API:**
   - the body is strict, at most 4096 bytes through a LimitReader, so an
     overlong body is a 400;
   - status mapping: 409 protected, 404 no user, 503 group check or TOTP
     unavailable, 400 otherwise;
   - 201 with `{"expires_at","url"}` (sorted keys);
   - the Hub's bearer is checked with `CutPrefix("Bearer ")` and a constant
     time compare, then 401 with the logged line (method, path, remote).
9. **Certificates:**
   - `GET /internal/certificates`: both mounts in order (pki_int, then
     pki_file), only client leaves (`clientLeaf`);
   - CN lowercased with Go's `ToLower`, serial lowercased, RFC 3339 UTC;
   - fail closed on any unreadable serial or revocation state (503 with
     Go's text);
   - a 15 s deadline whatever the listing is doing.
10. **Certificate actions:**
    - bodies ≤ 64 KiB, strict, trailing data → 400, too large → 413;
    - `actionUser` gives 409 for protected names (`admin`, `portcullis-hub`,
      any `portcullis-*`, after `ToLower` + `TrimSpace`), then 400 unless
      `^[a-z0-9][a-z0-9._-]{0,63}$`;
    - `withDeadline` is 15 s: after it the answer is 503 "did not answer in
      time", and a late result is discarded and zeroised;
    - error texts are clipped to 200 runes with control characters
      dropped;
    - 201 bodies are zeroised after writing.
11. **Browser certificates:**
    - the checks run in order: `days` against `CERT_TTL` (Vault duration
      grammar) and `max_days`, then `max_active` (0 → 3, 1–20), then the
      process-wide one-slot lock (it honours the deadline), then the user
      exists, then the active pki_file count with that CN (409);
    - an ECDSA P-256 key and CSR are made here;
    - `pki_file/sign/browser-cert` is called with `common_name` = user, a
      ttl of `<days×24>h` and no SANs;
    - the answer is checked: one cert, CN = user, the same key, the chain
      [issuing CA, self-signed root];
    - the password is Crockford base32, 20 characters in 4 groups (rejection-free
      because 256 mod 32 = 0);
    - the `.p12` is Modern2023;
    - the filename is `<user>-browser-certificate-YYYYMMDD.p12`.
12. **YubiKey issue and renew:**
    - `validateCSR`: CN exactly the user; only CN (once) and emailAddress =
      the directory email (`EqualFold`); no DNS, IP or URI SANs; email SANs
      only the directory email;
    - renewal: one PEM block and nothing after it; issuer DN = the pki_int
      CA subject *and* the signature verifies; CN; valid now; DER equal to
      Vault's stored bytes; not revoked; the CSR's SPKI equal to the
      certificate's;
    - `signOn` checks CN and key; the ttl is `CERT_TTL`.
13. **Revoke:**
    - the serial must match `^[0-9a-f]{2}(:[0-9a-f]{2}){0,63}$`, else 404;
    - lookup on pki_int, then pki_file;
    - 404 for another CN or a non-client leaf;
    - already revoked → 204 with no second revoke;
    - after a revoke, rotate the CRL (a failure is only logged).
14. **Nodes:**
    - two bearers; the nodeadm bearer is ignored when it equals the API
      bearer;
    - the role/bearer matrix is enforced before Vault;
    - CN grammars, with `primary` reserved;
    - the CSR must be one P-256 request, subject exactly the CN, no SAN of
      any kind (including the raw extension check);
    - node-nodeadm gets `alt_names` = `nodeadm.portcullis-nodeadm.svc` and
      `exclude_cn_from_sans`;
    - the answer is checked: issued by the pki_node CA, and the SAN rules;
    - revoke is idempotent before role checks, needs a chain to pki_node,
      and nodeadm may only revoke its own three CNs.
15. **SSH:**
    - the grammars are byte-identical to the shared `testdata/ssh_vectors.json`
      (the Rust tests read the same file; CI's byte-copy check stays);
    - `checkRole`: ≤ 4096 principals, ≤ 16 canonical CIDRs, TTL rounded up
      to the hour and ≤ 12 h;
    - the role write sends only strings plus the documented maps;
    - the read-back is normalised and refused unless it is a user CA role;
    - user sign: own-account principals only, 300–43200 s, the four
      extension sets, key id `pc:<user>:<hg>:<16 hex>`;
    - host sign: ed25519 only, ≤ 64 DNS/IP names, `cert_type=host`, key id
      `pc-host:<id>`;
    - `checkSignedCert`: type, key, key id, principals as a sorted set,
      extensions, critical options, and lifetime ≤ asked + 60 s;
    - the CA view lists problems and fails only when Vault is unreachable;
    - the role body cap is 512 KiB;
    - the log lines carry fingerprints, never keys.
16. **CLI** (`enroll invite <user> [-ttl] [-landing]`):
    - the user may come before or after the flags (Go `flag` rules for
      `-x`, `--x` and `-x=v`);
    - it posts to the loopback listener and never sends `authenticator`;
    - it prints the body and exits 0, or `invite refused: …` and exit 1,
      or usage and exit 2.
17. **Secrets:** none in a log, error or answer except the one-time 201s.
    The LDAP bind password stays an env var as today (`LLDAP_BIND_PASSWORD`).
    Moving it to a file is a parked follow-up, not part of the port
    (Non-goals).

### wg (`wg/`)

**Modules** mirror the Go packages:

| Module | Contents |
|---|---|
| `cli` | `run`, `genkey`, `genkey-tls`, `link-csr`, `keypair`, `qr`, `healthcheck`, `status`, `providers`, help; usage errors exit 2; `/wg` path |
| `config` | `loadConfig`, `edgeLimits`, `linkConfig`: every refusal text |
| `vpndoc` | `vpn.json` v2 (below) |
| `linkdoc` | `link.json` v1 |
| `watch` | the stat-stamp watcher: dev, ino, mtime ns, size, missing; the first poll always calls back; an error stamp counts as unreadable |
| `edge` | admission, caps, pressure, sessions, recheck, splice |
| `edge_listeners` | one listener per wired provider, re-bound on change |
| `tunnel` | D1: noise + routing + peers + stats per role |
| `netstack` | the smoltcp glue |
| `people` | role, `LoadKey`, apply, Serve: 443 → edge, 80 → 308, 53 |
| `resolver` | `Rewriter`, `Forwarder`, `ServerAddrs`, `Upstreams` |
| `link` | CONNECT control/data, streams, caps, drain, reload |
| `agent_metrics` | `AgentGatherer` |
| `status` | `status.json` v1 write/read, `CheckDir` |
| `statusport` | §20.10 |
| `metrics` | the registry and exposition |

The decision types:
- the edge's admission returns `Admit { session facts }` or
  `Reject(Reason)`, where `Reason` is an enum of exactly the ten Go labels;
- recheck returns `Keep` or `Close(CloseReason)` (the nine labels);
- a connection reaches Traefik only through `Admit`.

**Inventory:**

1. **Config:**
   - every env variable, default and refusal string in `loadConfig` and
     its helpers;
   - `WG_ADDR_MODE` docker/pod address rules, `WG_STATUS_LISTEN` (pod only,
     = `WG_VPN_ADDR`), `WG_LINK=on` refused in pod mode;
   - `WG_METRICS` resolution: retry ×30 every 2 s; exactly one IPv4
     address; never loopback or the VPN/edge addresses under docker; must
     be a local address; otherwise "metrics off" with Go's text;
   - `WG_CORE_SUBNETS` masked and added to the reserved ranges.
2. **`vpn.json`** (vpndoc):
   - the 64 MiB cap and the `checkShape` walk:
     - unknown and duplicate keys, case-exact;
     - `null` allowed only for pointer fields;
     - times must be RFC 3339 by Go's parser;
     - `version` required at the root;
   - then the Go decode (D5 json rules) and trailing data;
   - then every `validate` rule and message, in the same order:
     - builtin subnet `/8`–`/30`, peers;
     - providers: ids, 1–8 ranges, reserved overlaps (172.16/12,
       192.168/16, 10.214.0.0/24 and the core subnets), cross-provider
       overlaps;
     - source and id pairing, the builtin constraints, edge ports
       9001–9047 unique;
     - hook `refreshed_at` / `stale_after` within 30 min, static carries
       neither, gateway IPv4;
     - devices: IPv4, unique, a known provider, inside its ranges,
       non-empty `user` / `device_id`;
   - the clock bounds (`valid_until` ≤ now + 65 min, `refreshed_at` ≤
     now + 2 min);
   - `Valid`, `Fresh`, `Device` (with the builtin peer check) and
     `BuiltinPeers`;
   - errors name JSON paths, never values.
3. **`link.json`** (linkdoc):
   - the 1 MiB cap;
   - the strict walk (every key required, every `null` refused);
   - `written_at` must be UTC;
   - the fixed subnet `10.214.0.0/24`;
   - ≤ 250 peers and ≤ 4096 relays;
   - id grammar, `primary` reserved;
   - non-zero strict-base64 keys, unique;
   - canonical IPv4 in `.10`–`.250`, unique;
   - state enrolling or ready;
   - relays: 64 lowercase hex characters, unique, an instance id grammar
     ≤ 64, the server a ready peer.
4. **Edge admission**, in order and with these exact labels:
   - relieve, then the provider cap (`busy`), then no doc (`no_doc`);
   - unknown, builtin or wrong-port provider (`wrong_port`);
   - TCP peer ≠ `gateway_ip` (`wrong_gateway`);
   - PROXY header within 5 s through a buffered reader, with the reader
     carrying its buffered bytes into the splice:
     - a timeout → `slow_header`;
     - any other read error, v1, LOCAL or unspecified → `no_header`;
     - a TCPv6 header → `outside_ranges`;
   - the document re-read after the header;
   - `valid_until` (`expired`);
   - ranges and provider owner (`outside_ranges`), freshness (`stale`),
     device (`not_in_map`);
   - client cap, then user cap (`busy`);
   - the dial to Traefik from `WG_EDGE_ADDR` with a 5 s timeout. A dial
     failure closes the connection *uncounted*, as in Go;
   - the PROXY v2 header (client address, Traefik address) with
     go-proxyproto's exact bytes;
   - rejects use `SO_LINGER 0` (RST);
   - builtin connections skip the port, gateway and header steps.
5. **Sessions:**
   - recheck on every reload and every 2 s, in Go's order: `no_doc`,
     `expired`, `outside_ranges`, `rebound`, `stale`, `revoked`,
     `lifetime` (12 h), `idle` (1 h);
   - pressure eviction above 90 % of the provider cap: the heaviest user's
     sessions idle for ≥ 2 min, with the alphabetical tie-break, counted
     before the close;
   - the splice uses 32 KiB buffers, records activity on every read, and
     half-closes, with a full close where the destination can't half-close.
6. **People:**
   - an empty key file means off, unreadable means error;
   - apply on every document and every 1 s tick;
   - failure states and texts verbatim (server key mismatch, subnet
     mismatch, `valid_until`);
   - peers are the unexpired builtin peers;
   - TCP 80 answers 308 to `https://<host><RequestURI>`, and 400 `no host`
     for an empty host or one containing `/\@ ` (Go's http server parse
     and timeouts: 10 s header, 30 s idle);
   - TCP 443 goes to `edge.Handle` with the tunnel source.
7. **Resolver:**
   - `Upstreams` grammar;
   - `ServerAddrs`: A then AAAA through the upstreams; refresh every 300 s,
     or every 10 s while empty; the last answer kept on failure;
   - `Forwarder`: one question only (else FORMERR), UDP then TCP when TC
     is set, the next upstream on SERVFAIL, REFUSED or error, a 3 s
     timeout per exchange and a 10 s budget per query;
   - `Rewrite` for in-scope names only:
     - AD cleared, RRSIGs dropped in every section;
     - A pointing at the server → the tunnel address, in the answer
       section only;
     - such AAAA records removed;
     - dedup by the miekg `String()` key;
   - UDP answers truncated to max(512, EDNS size) by miekg's `Truncate`;
   - miekg's server behaviour: the default accept function (FORMERR,
     NOTIMP), TCP length framing, read and idle timeouts, the TCP query cap.
8. **Link:**
   - control: CONNECT only (else 405); `<ipv4>:7443` with a peer address
     (else 403 target);
   - live and applied documents must agree on id and key (`unknown_peer`);
   - data: exactly one `Proxy-Authorization` line `Bearer <tok>` with no
     space or tab (`no_bearer`); target `<inst>.<svc>.relay:<port>` with
     canonical port digits;
   - the sha256 of the token is looked up in both documents and must be
     identical (`unknown_token`), then `other_instance`, then
     `server_not_ready`;
   - caps: global 256/8192 and per peer 32/1024 (`busy` 503);
   - dial into the tunnel within 10 s (`dial` 502, `revoked` 403);
   - the data preamble is JSON + `\n` with a 10 s write deadline;
   - then `HTTP/1.1 200 Connection established\r\n\r\n`, with the bytes
     buffered after the request forwarded;
   - drain: when one side ends, the other gets 5 s;
   - Reload closes the streams it no longer allows and counts them;
   - rejections send `Connection: close` and `http.Error`;
   - headers ≤ 16 KiB, read-header 10 s, server errors not logged.
9. **Agent metrics:**
   - only while live == applied (the *same* document value, not an equal
     one);
   - ready peers only;
   - certificate and key files re-read on every gather; missing or invalid
     files mean no scrape;
   - TLS 1.3, server name `<id>.node.portcullis.internal`, 5 s, no
     redirects, a 4 MiB body cap;
   - ≤ 2000 families and ≤ 20000 series;
   - only `portcullis_agent_*` families pass;
   - a series with a forged `server` label is dropped;
   - relabel `server=<id>` with sorted labels;
   - a type conflict between families drops the later family;
   - `wg_link_agent_scrape_ok{server}`.
10. **`status.json`:**
    - written at once, then every 10 s;
    - temp file + rename, 0640, group from the setgid directory;
    - the `CheckDir` warning;
    - field order, `null`s and empty lists as in Go (`peers: []`);
    - times truncated to the second;
    - `edge` / `people` / `link` role errors verbatim, including the
      listener-error retry inside `build`;
    - healthcheck: fresh within ±30 s, `ok (edge ok=<bool>)` on stdout.
11. **Status port:**
    - GET `/v1/status` only; 405 with `Allow: GET`; 404 for another path,
      an escaped path or any query;
    - 503 when there is no file yet, 500 when it is unreadable;
    - `O_NOFOLLOW`, a regular file, ≤ 4 MiB;
    - at most 4 connections, each ending 30 s after accept;
    - no keep-alive; header limits 5/10/30 s and 16 KiB.
12. **Metrics:**
    - the families: `wg_edge_rejected_total`, `wg_edge_accepted_total`,
      `wg_edge_closed_total`, `wg_provider_stale`, `wg_role_up`,
      `wg_people_peers`, `wg_mode_restricted`,
      `wg_link_connect_rejected_total`, `wg_link_streams_closed_total`,
      `wg_link_peer_handshake_age_seconds` (`+Inf` when there was no
      handshake), `wg_link_peer_rx_bytes_total`,
      `wg_link_peer_tx_bytes_total`, `wg_link_open_streams`,
      `wg_link_peer_ready`, `wg_link_agent_scrape_ok`, and the relabelled
      agent families;
    - `wg_provider_stale` is reset every build;
    - a private registry, so there are no `go_*` or process series. That is
      correct for Rust too: we emit none;
    - the one new series is `wg_panics_total{task}` (D24).
13. **Subcommands:**
    - `genkey` / `genkey-tls` write in place (`O_TRUNC`, no rename: the
      bind pins the inode), mode 0640, never print;
    - `genkey-tls` writes Go's PKCS#8 bytes for P-256 (the
      `ECPrivateKey` holds the public key and no inner OID);
    - `link-csr` writes CN `link.control` with no SANs;
    - `keypair` prints `{"private_key","public_key"}\n`;
    - `qr` reads 1–4096 bytes (D17);
    - `providers` prints the summary JSON;
    - every usage and error text is verbatim.
14. **Logs:** `wg: …` lines are verbatim (D14).

## Allow and deny, per component (ruling D4)

Proof bar B needs "allow" and "deny" for each component. An **allow** is any
outcome below. Equality is required with **no** accepted class, including
headers and log lines:

| Component | What counts as an allow |
|---|---|
| enroll | any answer with status < 400, or any side effect: a backend call (Vault, LDAP, Keycloak), or a change of in-memory state (invites, redemptions, codes, rate-limit counters, the browser-certificate lock) |
| wg edge | a connection forwarded to Traefik (a PROXY header sent) |
| link | a 200 CONNECT or a dial into the tunnel |
| people / link tunnel | a peer configured, a handshake answered, or a flow delivered |
| documents | a `vpn.json` / `link.json` accepted (with the derived maps) |
| resolver | every answer: it decides no access, so it must match exactly, apart from the class below |
| forwarder | every byte it forwards |

A difference is in the **accepted deny-side class** only when *all* of these
hold:

1. Both sides deny, or Go fails (a recovered panic, a dropped connection) and
   Rust denies.
2. Only the status, the body, the page or the rejection or close reason
   label differs. Side effects (state changes, backend transcript, metric
   increments other than that one label) are identical.
3. The case is listed in the PR (input, both answers, why Rust's is right)
   and pinned as a fixed vector under `tests/vectors/accepted/`. The harness
   fails on a new case in the class and on a pinned case whose Rust answer
   becomes an allow.

For the resolver, the accepted class is narrower: a malformed query that
both refuse (FORMERR, NOTIMP or no answer).

**Non-deterministic Go outputs (ruling D3).** Some Go outputs are not
deterministic:
- random tokens, keys, ECDSA signatures, salts and IVs;
- map iteration order: `status.json` `people.peers`, the error that
  `edgeListeners.err()` or the link `lnErr` picks;
- timestamps.

For these, equality means **Rust's output is a member of the set Go can
produce**. It has the same shape and grammar, it verifies or decodes to the
same content, and any order is one of Go's possible orders. Rust picks
deterministically: lists sorted by key, the smallest key's error. The
harness compares such fields by shape and by their effect on later steps
(a Go token used on Go, a Rust token on Rust), never by value.

## Proof of equality

The method has the same four layers as group-gate, adapted for Go.

### 1. Ported unit tests

Every Go test and subtest becomes a Rust test of the same behaviour. The
mapping lives in PORTING.md and CI checks it (see "Shared conventions").
Each port reuses:
- the Go fakes' behaviour as Rust fakes;
- the shared vector files: `enroll/testdata/ssh_vectors.json`, and
  `tests/vpn_json_vectors.json` where it describes `vpn.json` cases.

  Careful with the second file: it pins *group-gate's* Python-semantics
  reader. wg's reader follows Go. Wherever the two readers already
  disagree, record it in `wg/PORTING.md` and raise it (it is a pre-existing
  cross-reader difference, not part of this port).

`TestLiveSSHVault` becomes an env-gated Rust test run by the same CI step
against the pinned dev Vault.

### 2. Go oracle vectors (pure functions)

- Per Go package, an `oracle_test.go`, run only when `<COMP>_ORACLE_OUT` is
  set. It calls the *unexported* Go functions (same package) and writes
  JSON vectors into `<crate>/tests/vectors/`.
- CI runs the oracle in `--check` mode while Go exists, so a vector can't
  drift from Go.
- Generated cases use a seeded RNG (`<COMP>_DIFF_SEED`, the CI run id
  printed), plus hostile corpora:
  - **enroll:**
    - CSRs and certificates: every key type and size, signature algorithm,
      string type, duplicate or odd attributes and extensions, truncated
      or BER-ish DER, PEM framing;
    - usernames under Unicode folding;
    - every grammar (ssh, nodes, serial, duration, landing URL);
    - JSON bodies with case-folded keys, duplicates, nulls, numbers,
      invalid UTF-8;
    - `ParseDuration`, query strings, cookies, form bodies;
    - `html/template` escaping;
  - **wg:**
    - `vpn.json` / `link.json` mutations (each key dropped, typed wrong,
      nulled, case-folded, duplicated; bounds ± 1; overlaps; clock bounds
      around `now`);
    - PROXY headers (v1, v2, every command and family, TLV lengths,
      truncation at every byte);
    - DNS messages (upstream answers with every RR type the codec knows,
      unknown types, compression pointers and loops, sizes around 512 and
      the EDNS size, truncation);
    - expfmt text (every grammar rule, UTF-8 names, escapes, HELP/TYPE
      conflicts, NaN/Inf, timestamps, the caps);
    - CONNECT targets and `Proxy-Authorization` variants;
    - key-file contents;
  - **gocompat:** every function in its table.

### 3. The live differential harness (`tests/<comp>_diff/`, one CI job per component)

The harness is a stdlib-Python driver, as group-gate's `run.py` was. It
starts the Go binary and the Rust binary against the same fixture tree and
the same backends, sends identical inputs, and compares:
- every answer: status, reason, headers except `Date`, body;
- every backend exchange: the transcripts of method, path, query, body and
  auth-header presence, recorded by the fakes;
- every file the binary writes;
- `/metrics`;
- every log line, with the Go timestamp prefix normalised.

It classifies each difference by D4. It also runs a secret scan: every
secret in the fixtures and generators embeds a marker `RDSECRET<n>`, and
the run fails if a marker appears in either side's logs, metrics, files,
the report or the CI output.

The Go side is built with a `diffharness` build tag. That tag adds only a
clock source read from a harness-controlled file (the `now` hooks already
exist in `Config`, `inviteService`, `vaultAuth` and the edge) and
deterministic upstream addresses. The production Go build is untouched.
The Rust side gets the same hooks behind the `test-hooks` feature.

- **enroll** runs against:
  - a **real Vault** (the pinned compose image, dev mode, initialised like
    `./portcullis vault init` + `pki setup` + `ssh_setup`, the real
    `vault/policies/enroll.hcl`). This gives policy fidelity: what Vault
    refuses, it refuses for both;
  - a **fault-injecting fake Vault** for 403 re-login, 5xx with the retry
    policy, slow answers past the 15 s deadline, malformed or hostile
    answers (wrong CN, other key, missing `revocation_time`, odd
    `ca_chain`, a certificate with extra SANs);
  - a **recording fake LDAP** server (BER transcript, case-insensitive
    `uid` match like LLDAP, a group membership flipping between steps);
  - a **recording fake Keycloak**.

  The two binaries run one after the other on the same scenario with the
  same clock, and Vault is reset between runs, so serial numbers etc.
  compare by shape (D3). Each whole flow is driven from the outside with
  that side's own random values:
  - invite → show → redeem → authorize → token;
  - cert issue → list → revoke;
  - node sign → revoke;
  - SSH role → sign.

  The harness also checks the `.p12` structure: the ASN.1 tree equals Go's
  with salts, IVs, ciphertexts and MACs masked, and it decodes in
  go-pkcs12 and OpenSSL 3 to the same key, certificate and chain. It checks
  the id_token (header and claims bytes equal, the signature verifies with
  that side's JWKS) and the JWKS member layout.
- **forwarder:** a fake edge records the exact bytes received. The cases
  cover:
  - IPv4 and IPv6 peers;
  - half-closes in each direction;
  - an edge that is down or slow;
  - start-up env cases.
- **wg** runs in a network namespace (a docker network in CI) with:
  - the real addresses: the VPN `.3`, the edge `.67`, a fake Traefik at
    `.66:8443` that records PROXY headers and payload bytes, gateways at
    `.16+` and a non-gateway source;
  - a fake upstream DNS server that scripts answers by query;
  - fake agents (TLS on the worker tunnel addresses).

  The binaries run one after the other on the same scripted scenario,
  because the ports can't be shared. The scenario is a timed sequence of
  `vpn.json` / `link.json` writes, connections, headers, bytes, clock
  steps and metrics snapshots. It compares connection outcome transcripts:
  - forwarded with this header, or closed (RST or FIN);
  - the reason via the metric delta;
  - close timing classes (immediate, within the 2 s recheck, at 5 s);
  - recheck closes, caps and pressure eviction;
  - CONNECT answers and preambles;
  - DNS answers, *byte for byte* (D19);
  - `status.json` and `/metrics`.

### 4. Protocol replay for the tunnel (wg only, ruling D2)

WireGuard can't be byte-replayed: its handshakes are ephemeral and carry
TAI64N timestamps. Equality for the tunnel layer is an **interop and
reachability replay**: the same scripted client scenarios run against the
Go wg and the Rust wg, and their observable outcomes must be equal.

The clients are independent implementations:
- `tests/e2e/vpn-client` (wireguard-go netstack) with `--get`, `--dns` and
  `--probe <ip> --ports`;
- the kernel `wireguard` module on the CI runner (the runner has root; the
  service under test still has none);
- a Rust client built on the same noise crate, only to cross-check (not
  counted as independent).

| Case | What is compared |
|---|---|
| handshake | answered for a configured key; silence for an unknown key, a removed peer or an expired peer |
| allowed-IP spoofing | a client sending from another source address, inside or outside the subnet: never delivered |
| reachability surface | every TCP and UDP port 1–65535 on `.1`, other addresses in the subnet, IPv6, ICMP echo: open, RST, ICMP unreachable or silent, as the Go netstack answers |
| peer sync | an unchanged peer keeps its session across a `vpn.json` reload; a removed peer's next packet is dropped and its open connection is closed by the edge recheck; an address change keeps the session |
| roaming | a client changing its source port keeps working |
| MTU / MSS | the SYN-ACK's MSS; a 1 MiB download and upload over each role are byte-correct |
| DNS over the tunnel | through the resolver, same answers |
| HTTP 80 | the 308 bytes |
| 443 handoff | the PROXY header Traefik receives carries the tunnel source |
| link | a worker key dials in; control and data CONNECTs reach the fake agent through the tunnel; a revoke drops the handshake and cuts the streams |
| load | a handshake flood from unauthenticated keys: no crash; cookie replies under load. **Recorded transport class:** the under-load threshold and the rate limiter differ between wireguard-go and the crate. Rust must never deliver a packet Go drops |

**Transport-class rule.** A difference in TCP or IP mechanics is recorded
in `wg/PORTING.md` with a pinned vector. Examples: window sizes, SACK or
timestamp options, retransmit timing, backlog behaviour under SYN bursts,
DoS thresholds. Such a difference is acceptable only if it **opens nothing**
(the reachability surface is equal or smaller) and **delivers nothing Go
drops**. An open port, an answered address or a delivered spoofed packet
that Go wouldn't have is never accepted.

**Performance floor:**
- bulk TCP throughput over the people tunnel on the CI runner of at least
  50 % of Go's;
- p99 latency of 100 small requests at most 2× Go's;
- RSS at 1024 open edge connections under `mem_limit: 128m`.

A miss is raised to the user before merge (Q2). It is not tuned silently
into weaker limits.

### After Go is deleted: fixed-vector replay (as group-gate)

- In each component's PR, the diff job of the last green run before the
  deletion commit exports everything it sent and everything the *Rust*
  side did into `tests/vectors/diff_fixed.json`. That is the inputs in
  order with their clock, answers, transcripts, files, metrics and log
  lines.
- `tests/diff_fixed.rs` replays the export through the real server
  (`server::start_state` + `serve_with`, real sockets, recorded clock) and
  requires every recorded item back exactly, with the secret scan. It pins
  the counts as literals, with the CI run id named.
- wg's protocol replay becomes `tests/replay_tunnel.rs`, which drives the
  recorded scenarios against the Rust wg with `tests/e2e/vpn-client` and
  checks the recorded Go outcomes. vpn-client stays, so an independent
  implementation stays in the loop.
- The vectors are **fixed expectations**: nothing regenerates them, and a
  change to one is a reviewed behaviour change. Every export that was
  proven against Go is kept forever beside later ones, never replaced
  (group-gate's `diff_fixed_answers` lesson).
- **Size budget (D21):** ≤ 25 MiB of vectors per crate, compressed with a
  dev-only `flate2` if needed. group-gate's 101 MB is the counter-example.

## Shadow run (test server, after the harness is green)

As group-gate: temporary code on a `shadow/<comp>-rust` branch (the feature
branch + one commit, never merged) and a `docker-compose.shadow.yml` that
exists on the test server only. Diff records hold only:
- the endpoint or port and a redacted path;
- both statuses or outcomes;
- differing header names;
- sha256 of differing values and bodies.

They never hold tokens, cookies, codes, bearers, keys, CSRs, certificates or
PROXY payload. Each shadow runs about a week of normal use, and the
component is cut over at zero differences outside D4's class.

- **enroll:**
  - Rust runs as `enroll` (the service name the Hub, Keycloak and Traefik
    use) in **shadow mode**, and Go runs as `enroll-go`. Rust forwards
    every request to Go and **returns Go's answer** byte for byte.
  - Rust also computes its own answer:
    - **Read-only endpoints run for real:** `GET /internal/certificates`,
      `GET /internal/ssh-ca`, `GET /internal/ssh-roles`, `GET /oidc/jwks`
      (shape only), the invite show, and `/healthz`. Reads use the same
      AppRole, LDAP reads and the Keycloak token endpoint, but nothing that
      writes.
    - **Mutating endpoints run validate-only:** every pre-backend check
      (bearer, decode, `actionUser`, grammars, CSR checks, LDAP reads),
      compared with Go's refusals. Rust never calls a mutating backend
      path (Vault sign, revoke, write, delete or rotate; Keycloak update).
  - **Adopting Go's random values and outcomes** keeps the invite state
    machine comparable. Rust learns the token from Go's 201 `url`, the
    cookie from `Set-Cookie` and the code from `Location`. It takes Go's
    expiries and treats Go's Keycloak outcome (303 vs 503) as its own. It
    then compares every later step: show, redeem, authorize, token,
    rate-limit 429s, and protected-group cancels.
  - **Excluded:** the loopback CLI listener. Go's `127.0.0.1:8446` is
    unreachable from another container, so `./portcullis invite` runs
    against `enroll-go` during the shadow; the harness and e2e cover it.
  - Rust writes no state anywhere and logs only `SHADOW-DIFF` lines plus
    its own verbatim lines with a `shadow:` prefix.
- **wg:** two parts, because UDP ports and edge ports can't be shared and
  the tunnel is encrypted.
  1. **Passive shadow.** Go stays authoritative. A Rust `wg-shadow`
     container binds no port. It:
     - reads `vpn.json` and `link.json` read-only and compares parse
       outcomes (accept or refuse, and the text) for every version the Hub
       publishes;
     - compares the `edge` / `people` / `link` role parts of Go's
       `status.json` (read-only `wg_data`) with its own computed status;
     - compares Go's metric families with its own predictions, scraping
       Go's `/metrics` on `portcullis-metrics-wg`.

     For edge decisions it consumes an in-memory packet tap (question Q3):
     - a temporary container in wg's network namespace with `CAP_NET_RAW`,
       read-only and with no other network;
     - a BPF filter on `tcp and (dst portrange 9001-9047 or (dst host <edge traefik ip> and dst port 8443))`
       and a snaplen of headers + 232 bytes;
     - never port 3128/3129 and never the WireGuard UDP ports;
     - nothing written to disk.

     From each edge connection's TCP peer, port and PROXY header it
     computes its own admission and compares it with what Go did: forwarded
     to Traefik with which header, or closed.
  2. **Canary** for the tunnel layer. The branch's Rust wg runs live on the
     test server for ≥ 3 days, with:
     - the people VPN used from at least one real device, and the link role
       with a worker if one is joined (Q1);
     - `./portcullis status` clean, and handshakes, DNS and app access
       checked daily;
     - rollback = the Go image tag kept locally, `compose up -d wg`.
- **forwarder:** no shadow (ruling D10). It has no decision and no state,
  and no template or instance uses it today. The harness and the byte
  replay are the whole proof.

## Cut-over and Go removal (ruling D9)

**One PR per component, in the order forwarder → enroll → wg.** Each PR
does the cut-over *and* the Go removal. This differs from group-gate's
two-PR shape.

- **Per component** rather than one PR: the three are independent images
  with independent consumers (templates, Hub/Keycloak, gateways/workers),
  and each shadow is separate. One PR would hold a 15k-line review and
  three shadows hostage to the slowest (wg).
- **Forwarder first:** it is the smallest. It lands the conventions:
  - `rust-shared/gocompat` and its copy check;
  - the toolchain-equality check, the CI job shape;
  - the Go-oracle and harness pattern and the release and cosign path.

  Enroll second, because it brings most of `gocompat`. wg last, because it
  carries the D1 risk.
- **Removal in the same PR:** group-gate needed a follow-up PR only to
  export the fixed vectors from a green harness run and then delete. Here
  the PR's last two commits do that on the branch:
  1. `<comp>: export the diff harness's last green run`;
  2. `<comp>: delete the Go code`.

  The second removes the Go sources and tests, the oracle `_test.go`
  files, the harness's Go side and the Go-only CI pieces:
  - the `GO_DFS` list, the Go cache key and the per-component
    `go vet` / `go test`;
  - the Dependabot `gomod` entry.

  The PR is merged after CI is green on that final commit. That saves a
  full review and CI cycle without weakening the proof, because the
  vectors are the same either way. Rollback after merge is a revert, which
  brings the Go code back. The user asked to speed up the port when they
  retired Python early.
- **Each PR also carries:**
  - Dockerfile, compose, chart and CI changes;
  - for the forwarder, `forwarder.yml` / `release.yml` (multi-arch cross
    build as group-gate's, cosign unchanged);
  - the healthcheck changes (D11), with every place that runs a shell
    command inside these images moved (list in "Container hardening");
  - CLAUDE.md;
  - a docs PR (same branch name) covering:
    - the contract text that says Go: §16's first paragraph,
      "wireguard-go and the gVisor netstack" → the D1 stack;
    - `hardening.md`: scratch images, the healthcheck subcommands, D12's
      limits;
    - `testing.md`: the new jobs, the vectors and the accepted cases;
    - `monitoring.md`: `wg_panics_total`.
  - The PR body has the PORTING link, the accepted-case list, every
    recorded start-up and transport difference, the shadow tally and the
    performance numbers.
- **After each merge:** deploy to the test server (`./portcullis upgrade`)
  and check that `status` is clean. Then:
  - forwarder: `:edge` republished;
  - enroll: a setup link, a certificate list and an SSH sign through the
    Hub;
  - wg: the people VPN and the edge through a provider, and the link if a
    worker exists.

## Panics and hangs

- **Lints:** the same clippy denies as group-gate, and `unsafe_code`
  forbidden in our crates.
- **Request handlers:** every request handler (enroll's four listeners, the
  status port, link CONNECT, the people HTTP 80 server) runs under
  `catch_unwind`:
  - an HTTP request gets 500 `internal error\n`, plus the log line
    `ERROR: request handler panicked (<route>)`, never the panic message;
  - wg also counts `wg_panics_total{task}`;
  - the process keeps serving.
- **Long-lived tasks:** for these (the edge per connection, the session
  splices, the recheck loop, the watchers, the people apply tick, the
  resolver, `ServerAddrs`, `status.Run`, the netstack poll loop, the UDP
  receive loop, `AgentGatherer`):
  - a panicking task is restarted by a supervisor with the same log line
    and counter;
  - a panic in the per-connection path closes that connection, which is a
    deny;
  - a panic in the netstack or UDP loop restarts that role's stack, which
    the status file shows.
- **Go-panic sites that become errors:**
  - `randomToken`'s and `newBrowserPassword`'s RNG failure → 500/503;
  - `PublicKeyOf` → an error.

  Both are recorded as deny-side (D23).
- **Bounded everything:**
  - Go's existing bounds, ported: the body and header caps, the deadlines
    (5 s header, 5/10 s dials, 15 s Vault ops, 3 s/10 s DNS, 5 s agent
    scrape, 30 s status connections), 32 KiB splice buffers, the document
    size caps, and the document parse depth;
  - Go's JSON has a nesting limit (10000). Rust's `gocompat::json` gets
    the same limit, with a vector at the limit;
  - **D12, stricter than Go**, connection-level and never compared by the
    harness:
    - enroll: 1024 concurrent connections per listener and a 60 s idle
      keep-alive timeout. Go has neither: an idle connection waits
      forever;
    - forwarder: 4096;
    - the smoltcp socket pool per role: bounded by the edge caps.
- **Concurrency invariants** get stress tests, the equivalent of Go's
  `-race` suite:
  - a single-use token redeemed by 64 concurrent POSTs → exactly one 303;
  - caps under concurrent accept;
  - Reload racing CONNECTs, with no stream surviving a revoke;
  - the browser-certificate lock under the deadline.

## Container hardening

- **Images:**
  - `FROM scratch` with a static musl binary, a non-root `USER` (10002,
    10006, 65534) and a read-only root filesystem (compose: `read_only`,
    `cap_drop: ALL`, `no-new-privileges`, unchanged);
  - wg's `/data` is copied with `--chown=10006:10001 --chmod=2750`. The
    builder must check that the setgid bit survives on BuildKit and
    buildah; a check like `gate-image-data.sh` guards it;
  - the forwarder keeps `cap_add: NET_BIND_SERVICE` from the templates for
    `:443`.
- **Healthchecks (D11):**
  - `enroll healthcheck` (GET `http://127.0.0.1:8443/healthz`, 3 s, exit 0
    on 200) replaces `wget` in compose and in `charts/portcullis/templates/enroll.yaml`,
    with `tests/k8s_parity.py` following;
  - wg keeps `/wg healthcheck`.
- **Every place that assumes a shell or busybox in these images moves.**
  The ones found so far:
  - `.github/ci/build-and-test-sign-flows-setup-links-invite.sh:195`
    (`exec enroll wget … /oidc/jwks`): a pinned curl container on the
    `portcullis` network;
  - `.github/ci/build-and-test-vpn-service.sh:24` (`exec wg sh -c 'id; stat'`):
    `docker inspect`, plus a `--volumes-from` stat in the pinned alpine;
  - `.github/ci/e2e-podman-vpn-service-on-rootless-podman.sh:19`
    (`exec wg id -u`): `docker inspect`.

  The builder greps for the rest: `exec … (enroll|wg|forwarder)` running
  anything but the binary.
- **No secret on argv:**
  - the WireGuard keys reach the noise layer in memory (Go used in-memory
    UAPI);
  - `keypair` output stays on stdout only for the CLI's shell variables, as
    today;
  - Vault, Keycloak and LDAP credentials are read from files or env as
    today and live in `Zeroizing` buffers.
- **The hardening stage** after mcp-gate adds cargo-deny / cargo-audit,
  fuzz targets (every `gocompat` parser, PROXY, DNS, expfmt, vpndoc,
  linkdoc, CSR and x509, the noise packet entry), and container checks.
  This design leaves the code fuzz-ready: pure parse functions over
  `&[u8]`.

## What e2e already covers (and the gaps the harness must fill)

- **enroll:**
  - **Covered:**
    - setup links end to end with a virtual passkey through Keycloak's IdP
      and enroll's OIDC (`tests/e2e/e2e_invite.py`, `.github/ci/build-and-test-sign-flows-setup-links-invite.sh`:
      the CLI link form, the API bearer, JWKS `ES256`, the IdP config,
      single use, IdP unusable without a link);
    - authenticator invites (`e2e_totp.py`);
    - YubiKey and browser certificates through the Hub
      (`e2e-signin-users-groups-templates-instances-certificates.sh`,
      `e2e_signin.py`);
    - SSH roles, user and host certificates and the CA view (`e2e_ssh.py`,
      `e2e-ssh-stack.sh`);
    - node certificates (`e2e_servers.py`, `e2e-servers-setup.sh`);
    - nodeadm's bearer roles (HA k3d phases);
    - the live Vault policy test (`TestLiveSSHVault`).
  - **Gaps (mostly refusals):**
    - protected-group re-checks at each step after a promotion;
    - the rate limit;
    - cross-origin POST;
    - every 4xx text and status;
    - Vault faults and deadlines;
    - the `.p12` structure;
    - hostile CSRs and presented certificates;
    - the nodeadm/API bearer matrix;
    - SSH answer checks against a lying Vault.

    These are unit and harness territory.
- **wg:**
  - **Covered:** `e2e_vpn.py` is rich:
    - websecure vs vpnsecure, the builtin device;
    - DNS rewrite (A → `10.213.0.1`, AAAA NODATA, no AD);
    - a tailnet through headscale;
    - `gateway_claims_builtin` (`outside_ranges`), `gateway_wrong_source`
      (`wrong_gateway`), `gateway_wrong_port`;
    - `valid_until_expired` closing open connections;
    - revoke closing open connections within 5 s;
    - node deleted, gateway stopped, identity hook broken, wg stopped,
      server mode.

    Also covered:
    - container shape and the link init (`build-and-test-vpn-service.sh`);
    - rootless Podman (`e2e-podman-vpn-service-on-rootless-podman.sh`);
    - the link role with real workers (`e2e_servers.py`): relayed streams,
      revoke cutting a stream within 10 s, a rogue worker, wg stopped
      failing closed;
    - Kubernetes pod mode (k3s jobs, `tests/k8s_hardening.py`'s status
      port).
  - **Gaps:**
    - caps and pressure eviction;
    - lifetime and idle closes;
    - `slow_header` / `no_header` variants;
    - PROXY parse edge cases;
    - every `vpn.json` / `link.json` refusal;
    - DNS truncation and TCP fallback;
    - agent-metrics forgery and caps;
    - the status port's bounds;
    - the reachability surface and spoofed sources;
    - peer-sync session survival.

    These are harness, replay and unit territory.
- **forwarder:**
  - **Covered:** nothing in e2e; no template uses it (unit tests only).
  - **Gap:** the harness covers bytes and half-close. If cheap, the
    builder adds one CI step to e2e-vpn that runs the forwarder image in a
    test container's namespace in front of the real edge for a static
    provider.

All existing e2e jobs must be green on each PR. They run against the Rust
images unchanged. That is the end-to-end proof that Hub, Keycloak, Traefik,
gateways and workers can't tell the difference.

## Rulings (settled while writing; the designer's calls)

- **D1 WireGuard stack:** a boringtun-family `noise` layer plus `smoltcp`,
  with no TUN, no capability and no kernel module. Rejected: the kernel
  interface, keeping wireguard-go, and `defguard_wireguard_rs` (reasons
  above). The fork is picked by the stated criteria, recorded in PORTING.
- **D2 The tunnel layer is a reimplementation, not a port.** Its equality
  is the interop and reachability replay, with a recorded transport class
  that may never open or deliver more than Go, and a performance and
  memory floor. A miss goes to the user.
- **D3 Non-deterministic outputs:** Rust's output must be a member of Go's
  possible outputs, and Rust picks deterministically (sorted).
- **D4 Allow and deny defined per component** (table above). Side effects
  count as allow. The deny-side class needs identical side effects.
- **D5 Libraries for primitives, Go-semantics ports for acceptance sets
  and compared bytes** (list above).
- **D6 `gocompat`:** canonical source in `rust-shared/gocompat/`,
  byte-copied into each crate's `vendor/`, with a CI check. Build contexts
  stay per-component, so Docker, Podman, buildah and `images.yml` are
  unchanged.
- **D7 The Go oracle** is in-package `oracle_test.go` files (env-gated,
  with `--check` in CI). The harness's Go build adds only a `diffharness`
  build-tag clock. Production Go is never edited.
- **D8 enroll's harness backends:** a real Vault with the real policy,
  plus fault-injecting fakes, a recording fake LDAP and a recording fake
  Keycloak.
- **D9 One PR per component** (forwarder → enroll → wg), each doing the
  cut-over and the Go removal in its last two commits.
- **D10 Shadow per component:**
  - enroll: a tee shadow that adopts Go's random values and backend
    outcomes, runs read-only endpoints for real and never makes a mutating
    backend call, and excludes the loopback listener;
  - wg: a passive document/status/tap shadow, then a ≥ 3 day canary;
  - forwarder: none.
- **D11 Healthchecks:** `enroll healthcheck` replaces `wget`. Binary paths
  and uids are unchanged. `ENV PATH=/usr/local/bin` goes into the enroll
  image.
- **D12 Stricter connection limits** (enroll 1024 per listener plus a 60 s
  idle timeout; forwarder 4096) are recorded and never compared. No
  limit changes behaviour below Go's own bounds.
- **D13 Start-up strictness:**
  - a host name in `FORWARDER_LISTEN` refuses to start;
  - an enroll env value that Go uses as a string and that is not valid UTF-8
    refuses to start (`<KEY> is not valid UTF-8`, the value never printed;
    unreachable: compose, the engines' JSON and Kubernetes carry UTF-8 only).
    The bind password and `INVITE_PROTECTED_GROUPS` stay bytes, as Go has them;
  - enroll reads only its documented env. `VAULT_*` beyond `VAULT_ADDR` and
    the AppRole files (Go's vault/api would read `VAULT_NAMESPACE` and
    others) is ignored and recorded;
  - enroll reads only its documented configuration's schemes (user ruling
    2026-12-22): an `ldaps://` or `cldap://` `LLDAP_URL` and an `https://` or
    `unix://` `VAULT_ADDR` are refused (Go would dial TLS / UDP / a socket).
    Unreachable in shipped configs: compose and the chart set
    `ldap://lldap:3890` and `http://vault:8200` on internal networks
    (recorded: `accepted/ldap_transcript.json` `dir_url_4` / `_5`, enroll
    PORTING);
  - `WG_METRICS` keeps its host name lookup: the `wg-metrics` alias needs
    it.
- **D14 Log lines verbatim**, with Go's `log` timestamp format and the same
  texts. Nothing greps enroll's or wg's lines today, but the pass bar
  compares log lines on an allow, as for group-gate.
- **D15 The Vault client and Keycloak client** are typed HTTP calls that
  reproduce `vault/api`'s and gocloak's observable requests and retry
  policy exactly, proven by the transcripts. There is no SDK.
- **D16 The code is the specification,** not the doc comments or the
  contract. Mismatches are noted in the PR and the docs are fixed. Only a
  path that looks like a security bug is raised to the user before porting.
  None was found while writing this design. One was found while porting
  (Task 9 review): enroll's protected-group check failed open for LLDAP
  usernames holding DN-special characters; the user ruled a fix in Go and
  Rust together (2026-12-22, option A + B; CHANGELOG "Security", enroll
  PORTING), a behaviour change of both, not a recorded difference.
- **D17 `wg qr`:** the output is equal by meaning, not bytes. It must
  decode to the same text at error-correction level L, with the same
  half-block rendering and quiet zone. QR mask and segment choices are
  encoder internals that the operator's terminal and phone can't observe.
- **D18 `status.json` peer order** is sorted by public key. That is one
  of Go's possible orders (D3).
- **D19 DNS:** a hand port of miekg/dns's codec subset, proven
  byte-identical. Truncation outcomes depend on miekg's exact packed
  lengths and compression choices, so a different codec would change which
  records a client gets.
- **D20 Agent metrics:**
  - a hand port of expfmt's text parser (the agent is untrusted, and its
    acceptance set decides what reaches Prometheus);
  - promhttp's exact exposition for the Accept headers Prometheus sends,
    content negotiation and gzip included;
  - rustls/webpki verification must give Go's outcome on the corpus. A
    difference where Rust is stricter is a recorded deny-side case, and
    any looser one is a failure.
- **D21 Vectors:** ≤ 25 MiB per crate. Every Go-proven export is kept
  forever. Vectors are never regenerated to make a change pass.
- **D22 CI:** jobs `enroll-rust`, `wg-rust`, `forwarder-rust` (plus
  `*-diff` while Go exists), the `gate-rust` shape, and one check that every
  `rust-toolchain.toml` is identical.
- **D23 Go's panic sites** (RNG failure, `PublicKeyOf`) become recorded
  deny-side errors.
- **D24 One new metric**, `wg_panics_total{task}`, following
  `group_gate_panics_total`. enroll has no metrics endpoint and gets none:
  its panics are log lines only.

## Reviewed exceptions

Go allows that Rust answers with a refusal. Proof bar B accepts none of
these by default, so each needs a user ruling, recorded here and pinned
in the component's `tests/vectors/accepted/` with `go_allows: true`.

- **enroll's Keycloak client** (user ruling 2026-12-22, "Rust refuses, Go
  unchanged"): a redirect net/http would follow (`token_redirect_302` /
  `_307`; on a 307 Go re-sends the client secret to the new location), an
  answer that sets a cookie (`token_set_cookie`, `put_set_cookie`; resty's
  cookie jar) and an XML token answer encoding/xml would decode
  (`token_47`). Unreachable: enroll's Keycloak is the core one on the
  internal network, and its token and admin REST endpoints send none of
  these. Fail-closed toward the IdP: the invite isn't redeemed, nothing
  more is sent than Go sent. Go's client stays unchanged.

## Left to the builder

- Exact crate versions, the noise-crate fork (by D1's criteria) and the
  final base-image digests (pinned).
- Module boundaries inside the layouts above, and which `gocompat` pieces
  live in the crate instead of the shared crate.
- The harness framework details, the generated-case counts per run (each
  diff job ≤ 10 min) and the scenario scripts.
- Whether `p12-keystore` or a hand-built PFX passes the structure diff, and
  whether aws-lc-rs, ring or RustCrypto verifies each CSR signature
  algorithm (Go's table must be covered exactly).
- The smoltcp buffer sizes and the listening-socket pool size, within the
  memory floor.
- How to stage commits inside each PR before its two final commits.
- The plan: one per component, written after this design is approved.
  Each plan carries a Review Focus list like group-gate's. Start with:
  - **enroll:** concurrent redeem of one token; the protected-group flip
    between authorize and token; `EqualFold` names; a CSR that Go refuses
    and `x509-cert` accepts; Vault answering a different key or CN; the
    deadline racing a successful browser-certificate issue (the `.p12` is
    zeroised and the count is consistent).
  - **wg:** a PROXY header split across segments at every byte; a
    `vpn.json` replaced mid-admission; the pressure tie-break; spoofed
    sources inside the tunnel; a forged agent `server` label; DNS
    truncation at the size boundary.

## The user's answers (2026-12-22)

- **Q1 (canary scope):** CI interop (e2e-vpn, e2e-podman-vpn, e2e-servers
  and the protocol replay, with independent WireGuard clients including
  kernel WireGuard) plus our own scripted VPN-client check on the test
  server during the ≥ 3 day canary.
- **Q2 (memory):** keep `mem_limit: 128m` first, with smaller buffers. Raise
  it to 256 MiB only if bulk throughput over the people tunnel falls below
  half of Go's.
- **Q3 (packet tap):** allowed for the wg passive shadow run only: the
  temporary `CAP_NET_RAW` container in wg's network namespace, BPF-filtered
  to the edge traffic, headers + 232 bytes, nothing on disk, removed after
  the shadow.
