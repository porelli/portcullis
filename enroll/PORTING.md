# enroll — Go to Rust port

This document tracks the port of the Go `enroll/` component to Rust (plan `docs/superpowers/plans/2026-12-22-rust-enroll.md`; the Go code is the spec, D16). The Rust crate lives beside the Go code until the cut-over (Task 20) and the deletion (Task 23).

## Go → Rust mapping

| Go | Rust | Tests |
|----|------|-------|
| `main` (main.go): argv dispatch — `os.Args[1] == "invite"` → `runInviteCommand`, else serve | `src/main.rs` `main`, `cli::command` | `tests/cli.rs::cli_usage_exit_2` |
| `enroll healthcheck` (D11, new: replaces the image's `wget`) | `cli::command` → `cli::healthcheck` (stub until Task 7) | TODO (Task 7: `healthcheck_ok_and_down`) |
| `runInviteCommand` (invite.go): the user before / after the flags, `flag.FlagSet("invite", ContinueOnError)` (`-ttl`, `-landing`), the usage line, exit 2 | `cli::parse_invite_args`, `cli::run_invite` (the POST is Task 7) | `tests/cli.rs::cli_usage_exit_2` (texts from Go 1.27.4's own output); TODO (Task 7: `cli_invite_vectors`) |
| `loadConfig`, `envOr`, `readSecretFile`, `readInviteSecret`, `protectedGroupSet` (main.go, invite.go) | `config` | TODO (Task 7) |
| `vaultAuth` (vault_auth.go), vault/api v1.23.0 | `vault_auth`, `vault` | TODO (Task 8) |
| `getUser`, `userGroups`, `existingUser` (main.go), go-ldap v3.4.15 | `ldap` | TODO (Task 9) |
| keycloak.go (gocloak v14.0.4) | `keycloak` | TODO (Task 9) |
| invite.go: state machine, rate limit, OIDC token / JWKS, the invite API | `invite` | TODO (Task 10) |
| `web/invite.html` (html/template) | `pages` | TODO (Task 11) |
| `validateCSR`, `clientLeaf`, `revocationState`, `issuedBy`, `sameKey` | `csr`, `gocompat::x509` | TODO (Task 12) |
| certapi.go: action decoding, `actionUser`, `withDeadline`, `actionFailed`, `clipText` | `certapi` | TODO (Task 13) |
| self.go: `checkRenewal`, `lookupIssued`, `vaultSerial` | `self_renew` | TODO (Task 14) |
| browsercert.go (go-pkcs12 v0.8.0 `Modern2023`) | `browsercert` | TODO (Task 15) |
| nodes.go | `nodes` | TODO (Task 16) |
| ssh.go | `ssh`, `gocompat::ssh` | TODO (Task 17) |
| net/http answers, `CrossOriginProtection`, the four listeners (main.go `main`, `publicMux`) | `answer`, `server`, `gocompat::http` | TODO (Tasks 6, 18) |

## Go test → Rust test mapping

All 60 `func Test…` of `enroll/*_test.go` and Task 2's three oracle / diffharness tests (no `t.Run` subtests today, ruling E2). The Rust cell names the task that ports it until it is ported.

| Go test | Rust test |
|---------|-----------|
| `TestBrowserCertP12Decodes` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserCertPasswordShape` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserCertTTLCeiling` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserCertMaxActive` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserCertMaxActiveConcurrent` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserCertSecretsNeverLogged` | TODO (Task 15; `browsercert_test.go`) |
| `TestParseVaultDuration` | TODO (Task 15; `browsercert_test.go`) |
| `TestBrowserFilename` | TODO (Task 15; `browsercert_test.go`) |
| `TestCertAPINeedsBearer` | TODO (Task 13; `certapi_test.go`) |
| `TestCertAPIStrictBodies` | TODO (Task 13; `certapi_test.go`) |
| `TestCertAPIUnwired503` | TODO (Task 13; `certapi_test.go`) |
| `TestCertAPIStatuses` | TODO (Task 13; `certapi_test.go`) |
| `TestCertAPIDeadline` | TODO (Task 13; `certapi_test.go`) |
| `TestCertAPIProtectedNames` | TODO (Task 13; `certapi_test.go`) |
| `TestRenewRefusesBrowserLeaf` | TODO (Task 14; `certapi_test.go`) |
| `TestRenewUsesPresentedCert` | TODO (Task 14; `certapi_test.go`) |
| `TestYubiKeyIssueValidatesCSR` | TODO (Task 14; `certapi_test.go`) |
| `TestRenewChecksPresented` | TODO (Task 14; `certapi_test.go`) |
| `TestRevokeFindsMountAndOwner` | TODO (Task 14; `certapi_test.go`) |
| `TestCertificatesBothMountsKinds` | TODO (Task 13; `certapi_test.go`) |
| `TestPublicMuxOnlyInvite` | TODO (Task 18; `certapi_test.go`) |
| `TestCertAPIUserGrammar` | TODO (Task 13; `certapi_test.go`) |
| `TestSignedKeyMatchesCSR` | TODO (Task 12; `certapi_test.go`) |
| `TestRenewRefusalNoEcho` | TODO (Task 14; `certapi_test.go`) |
| `TestInviteAPIAuthAndProtectedAccounts` | TODO (Task 10; `invite_test.go`) |
| `TestInviteFullFlow` | TODO (Task 10; `invite_test.go`) |
| `TestInviteExpiryAndLanding` | TODO (Task 10; `invite_test.go`) |
| `TestInviteKeycloakDownKeepsTheLink` | TODO (Task 10; `invite_test.go`) |
| `TestInviteAPIRefusesAdministrators` | TODO (Task 10; `invite_test.go`) |
| `TestProtectedGroupsFromTheMap` | TODO (Task 10; `invite_test.go`) |
| `TestInviteAPIRecheckAfterPromotion` | TODO (Task 10; `invite_test.go`) |
| `TestCreateAuthenticatorStrictBody` | TODO (Task 10; `invite_test.go`) |
| `TestRedeemAddsTotpAfterPasskey` | TODO (Task 10; `invite_test.go`) |
| `TestCLINeverAuthenticator` | TODO (Task 7; `invite_test.go`) |
| `TestKeycloakRequirePasskey` | TODO (Task 9; `keycloak_test.go`) |
| `TestKeycloakBadSecret` | TODO (Task 9; `keycloak_test.go`) |
| `TestKeycloakRequireTotp` | TODO (Task 9; `keycloak_test.go`) |
| `TestValidateCSR` | TODO (Task 12; `main_test.go`) |
| `TestInternalCertificatesNeedsBearer` | TODO (Task 13; `main_test.go`) |
| `TestInternalCertificatesLists` | TODO (Task 13; `main_test.go`) |
| `TestInternalCertificatesDeadline` | TODO (Task 13; `main_test.go`) |
| `TestNodeSignRoleAndCN` | TODO (Task 16; `nodes_test.go`) |
| `TestNodeRevoke` | TODO (Task 16; `nodes_test.go`) |
| `TestNodeadmBearer` | TODO (Task 16; `nodes_test.go`) |
| `TestVaultSerial` | TODO (Task 14; `self_test.go`) |
| `TestLiveSSHVault` | TODO (Task None; `ssh_live_test.go`) |
| `TestSSHVectors` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHRoutesNeedBearer` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHRoleBodyChecks` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHSignRefusals` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHRoleStringEncoding` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHUserSignChecksVaultsAnswer` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHHostSignCertType` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHCAProblems` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHSignLogsNoKey` | TODO (Task 17; `ssh_test.go`) |
| `TestSSHRoleMaxPrincipalsFits` | TODO (Task 17; `ssh_test.go`) |
| `TestVaultAuthCachesTokenAndRelogsBeforeExpiry` | TODO (Task 8; `vault_auth_test.go`) |
| `TestVaultAuthRetriesOnForbidden` | TODO (Task 8; `vault_auth_test.go`) |
| `TestVaultAuthNoCredentialsNoFallback` | TODO (Task 8; `vault_auth_test.go`) |
| `TestVaultClientIgnoresEnvToken` | TODO (Task 8; `vault_auth_test.go`) |
| `TestStableJSON` | TODO (Task 3; the Rust vector reader reads the oracle's stable JSON, `oracle_test.go`) |
| `TestDiffharnessClock` | TODO (Task 19; the `test-hooks` file clock reaches every clock hook, `diffharness_test.go`) |
| `TestDiffharnessClockFatal` | TODO (Task 19; a missing or malformed `test-hooks` clock file is fatal, `diffharness_test.go`) |

`.github/ci/porting-go-tests.sh enroll` checks this table (every Go test has a row with a non-empty Rust cell).

## Rulings

- **`enroll <anything else>` serves, as Go.** main.go dispatches on `os.Args[1] == "invite"` only and starts the server for any other argv, so `enroll frob` is not a usage error; the Rust dispatch keeps that (`cli::command` → `Command::Serve`). The only usage texts are `runInviteCommand`'s (`usage: enroll invite <user> [-ttl 24h] [-landing https://...]`) and Go `flag`'s; `cli_usage_exit_2` pins them. `enroll healthcheck` is D11's recorded addition (Go would serve).
- **Image (Task 1).** `enroll/Dockerfile.rust`: group-gate / forwarder's cross-compiling shape, `FROM scratch`, `/usr/local/bin/enroll` alone, `ENV PATH=/usr/local/bin`, `USER 10002:10002`, `EXPOSE 8443`, `ENTRYPOINT ["enroll"]`, no `HEALTHCHECK` (compose and the chart carry it, Task 20); `.github/ci/enroll-image.sh` checks it (CI `enroll-rust`). Its ignore file is `enroll/Dockerfile.rust.dockerignore`, not `.dockerignore`: `enroll/` is still the Go image's context, which copies `*.go`, `go.mod` and `go.sum`.
