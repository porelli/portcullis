# Plan 10c: enroll's invite pages in the shared style, with enroll's first CSP — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restyle enroll's setup-link pages as the Plan 10 mockups draw them:
- the landing, with its 2 or 3 numbered steps;
- the 404, 403 and 503 refusals, and the 429, which now renders through the template.

The shared files are served from `/invite/_assets/`. Every invite HTML answer gets enroll's first `Content-Security-Policy`, and its `form-action` allows `'self'` and `https://auth.<domain>`, because Chrome checks `form-action` on the POST's redirect chain into Keycloak. This plan also lays core's shared-CSS plumbing, which 10a and 10b reuse.

**Repo:** core (`porelli/portcullis`), one PR. **Merge gate:** the full invite e2e, in Chromium (link → passkey registration → step-up → landing, `e2e_invite.py` unchanged in what it proves) and in WebKit (the form-action redirect chain, Task 5), both green in CI's `e2e` job. Also:
- enroll's unit tests: Go `go vet ./... && go test -race ./... && gofmt -l .` in `enroll/`, or, on the Rust path, `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --locked`;
- `scripts/check-shared-css.sh` green;
- the page matrix at 390 and 1440, in dark and light.

**Depends on 10.0:** the shared files, the fonts bundle and the owner scripts, copied from 10.0's head. This PR records that commit.

**Ships in the cutover release.** The PR waits for cutover day and then merges in the fixed order: docs (content notes only) → portcullis-keycloak (10b) → Hub (10.0, cutover) → core: **10c first**, then 10b's core PR, then 10a last. Before merging, check that `scripts/shared-css.sha256` equals the Hub's `ui/packages/tokens/shared.sha256` at main.

**Which enroll: Go or Rust.** Decide once, when 10c starts, from core `origin/main`:

```bash
git -C <core worktree> ls-tree --name-only origin/main enroll/ | grep -qx 'enroll/invite.go' && echo go || echo rust
```

- **`go`** (the Rust port, `feat/rust-enroll`, hasn't cut over): restyle the Go enroll (`enroll/web/invite.html`, `invite.go`, `main.go`).
  - Then tell the controller that the port must re-baseline on the restyled page: its Task 11 `pages.json` oracle is regenerated from the restyled Go, and its asset route and CSP follow this plan. That is the spec's "the port's baseline is then this page".
- **`rust`** (Go deleted): restyle the Rust enroll (`enroll/src/pages.rs`, `invite.rs`, `server.rs`, `enroll/web/`).
  - Enroll's recorded replay (`enroll/tests/diff_fixed.rs` over `tests/vectors/diff_fixed.json`) pins the old invite page bytes. The user ruled on 2026-12-22 (ruling 5 in 10.0's Global Constraints) that it may compare HTML pages the same way as the gate, with the same three header exceptions (ruling 4) and the recorded file untouched. Task 3a below does this before any page changes.
- If the answer changes during 10c (the Rust cut-over merges first), finish on the implementation that is on main at merge time, and port the finished tasks.

The tasks below name the Go files. On the Rust path, the same interfaces live in the files named in brackets.

**Architecture:**
- `enroll/web/` gains the copies `portcullis-tokens.css`, `portcullis-base.css` and `fonts/…` (the whole bundle), embedded as today (`//go:embed web/*` embeds the `fonts` folder recursively) [Rust: `include_bytes!`].
- `GET /invite/_assets/{name...}` serves only the names in a fixed allowlist, with fixed content types. It never touches the rate limiter or the token store.
- `inviteService.page` sets the CSP on every HTML answer. The 429 refusals call `page` too.
- The template gets `ErrorTone` (`danger` | `warn`), `Retry` (bool) and `Authenticator` (bool).

**Tech Stack:** Go 1.x `net/http` and `html/template` [Rust: the port's `gocompat` mux and its escapers]. Playwright for Python, as `tests/e2e/` uses today; WebKit added to CI's `e2e` job. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-21-nextjs-ui-design.md`, Hub repo: "Surfaces" (the enroll row), and "Calls settled after the builder check" ("enroll is restyled in whichever implementation is live…"). Also read:
- **Mockups** (approved 2026-12-22): `.superpowers/brainstorm/plan10-restyle/content/` (workspace root):
  - `notes.md`: "CSP impact" (the enroll row and "Enroll's form-action"), and "Ambiguities and my picks" 4 and 5;
  - `enroll.html`: every frame;
  - the source `gen/enroll.py`, whose words are the copy.
- **10.0's plan** (`2026-12-22-restyle-shared.md`): the scripts, the pin and the markup patterns.
- **Core main:** `enroll/web/invite.html`, `enroll/invite.go` (`page`, `refuseProtected`, `gone`, `handleShow`, `handleRedeem`, `handleAuthorize`, `register`), `enroll/main.go` (`render`, `webFS`), `enroll/invite_test.go`, `tests/e2e/e2e_invite.py`, and `.github/workflows/ci.yml` job `e2e`.
- **On the Rust path:** `wt-rust-enroll`'s `docs/superpowers/plans/2026-12-22-rust-enroll.md`, Task 11 (`pages.rs`) and the server's route table.

## Global Constraints

10.0's Global Constraints apply unchanged: the rulings, fail closed, a CSP only ever stricter, secrets, copy, `prefers-color-scheme`, browser checks, byte-for-byte copies, no back-compat, and the repo rules. In addition:

- **Read core on `origin/main`**, and work in a fresh core worktree.
- **The token never leaves the request line.** Not in a log, the page body, an asset URL, a `Referer`, a screenshot file name, a trace or CI output.
  - The page keeps `<meta name="referrer" content="no-referrer">`, and its assets are fetched with no `Referer`.
  - The e2e writes no trace or HAR, and prints no link.
- **Invite behaviour is unchanged.** Every status, cookie (`Path=/invite/`, `Secure`, `HttpOnly`, `SameSite=Lax`), redirect, rate-limit count and single-use rule stays. The 429's status stays 429; only its body becomes the page.
- **Enroll pages stay script-free**, as today.
- **After Go changes,** run `go vet ./... && go test -race ./... && gofmt -l .` in `enroll/`.

## Review Focus

1. **The form-action redirect chain.** The POST `/invite/<token>` answers 303 to `https://auth.<domain>/oauth2/start?…`. From there the chain runs through Keycloak (`auth.<domain>`), the `portcullis-invite` broker at `enroll.<domain>/invite/authorize` (`'self'`) and back to Keycloak's passkey registration page. Under the new CSP, no browser blocks a hop. Pinned in Task 5 (Chromium end to end; WebKit to the registration page).
2. **Asset paths that try to escape.** `/invite/_assets/../invite.html`, `%2e%2e/`, `//etc/passwd`, `fonts/../../main.go`, an unknown name, a name differing only in case, and a trailing `/`. Each answers 404 with no file outside the allowlist served. None counts as a failed token attempt (`s.fail` isn't called), so a styled 429 page can't lock the person out of its own stylesheet. Pinned in Task 2.
3. **A rate-limited person.** While `limited(ip)` is true, `/invite/<token>` answers 429 with the styled page and the CSP, and its assets still load (200). Pinned in Tasks 2–3.
4. **No token in the asset requests.** In e2e, every request to `/invite/_assets/` has no `referer` header, and its URL has no token. Pinned in Task 5.
5. **A domain that isn't a hostname** (bad config). The CSP's `form-action` is `'self'` only: fail closed, never a value with `;` or a space from the config. Pinned in Task 3.

---

### Task 1: Core's shared-CSS plumbing, and the e2e page helper (10a and 10b reuse both)

**Files:**
- Create: `scripts/check-shared-css.sh` and `scripts/copy-shared-css.sh` (byte copies from 10.0's `dist/shared/`), `scripts/shared-css.sha256` (a copy of 10.0's `shared.sha256`), `scripts/shared-css.copies` (this task: the two script rows only), `tests/e2e/pagecheck.py`.
- Modify: `.gitattributes` (`scripts/check-shared-css.sh -text`, `scripts/copy-shared-css.sh -text`), `.github/workflows/ci.yml` job `unit-tests` (a step `Shared CSS copies: bash scripts/check-shared-css.sh`).

**Interfaces:**
- Produces `tests/e2e/pagecheck.py`:

```python
VIEWPORTS = [(390, 844), (1440, 900)]
SCHEMES = ["dark", "light"]
def matrix(pw, engines=("chromium", "webkit"), **ctx_args):
    """Yield (engine, (w, h), scheme, context) for every combination; contexts get
    viewport, color_scheme and ctx_args (ignore_https_errors from E2E_IGNORE_HTTPS_ERRORS).
    Never starts tracing or HAR recording."""
def check_page(page, name: str, *, gate: bool = False, shoot: bool = True) -> None:
    """Assert, raising AssertionError with a short reason (never the page HTML):
    no horizontal scroll (documentElement.scrollWidth <= innerWidth);
    at width <= 640 every visible a.pc-btn, button, input:not([type=hidden]), .pc-nav a,
    .pc-option is >= 44 px tall; no console error and no 'Content Security Policy' message
    since the page was opened (a listener check_page installs on first use);
    with gate=True: no <script> element and no element with a style attribute.
    shoot=True: full-page screenshot to $E2E_ARTIFACTS/pages/<name>-<engine>-<w>-<scheme>.png.
    shoot=False is for pages that show a secret (Keycloak's authenticator-app setup)."""
```

- [ ] **Step 1: Write the failing check.** Run `bash scripts/check-shared-css.sh` on the branch before the copies exist. Expected: FAIL (`scripts/check-shared-css.sh is missing`).
- [ ] **Step 2:** Copy the scripts and the pin from 10.0's `dist/shared/`. Write the two `shared-css.copies` rows. Add the CI step.
- [ ] **Step 3:** Write `pagecheck.py`, and run `python3 -m py_compile tests/e2e/pagecheck.py`.
- [ ] **Step 4:** Run `bash scripts/check-shared-css.sh`. Expected: `check-shared-css: ok (2 copies)`.
- [ ] **Step 5: Commit** `ci: core's shared-CSS copy check and the e2e page helper (Plan 10)`. Keep it a standalone commit: 10a and 10b cherry-pick it if this PR isn't merged when they start.

### Task 2: The shared files under `/invite/_assets/`

**Files:**
- Create: copies under `enroll/web/`: `portcullis-tokens.css`, `portcullis-base.css`, `fonts/portcullis-fonts.css`, the two `.woff2` files and the two licence files. They come from `scripts/copy-shared-css.sh <10.0 dist/shared>` after adding a `shared-css.copies` row per file (for example `portcullis-base.css enroll/web/portcullis-base.css`).
- Create: `enroll/assets.go` [Rust: `enroll/src/assets.rs`], `enroll/assets_test.go` [`enroll/tests/assets.rs`].
- Modify: `enroll/invite.go` `register` (one route) [Rust: `server.rs`'s public route table], `.gitattributes` (`enroll/web/** -text`).

**Interfaces:**
- Produces:

```go
// The only files /invite/_assets/ serves: name → content type.
var inviteAssets = map[string]string{
	"portcullis-tokens.css":                        "text/css; charset=utf-8",
	"portcullis-base.css":                          "text/css; charset=utf-8",
	"fonts/portcullis-fonts.css":                   "text/css; charset=utf-8",
	"fonts/inter-latin-wght-normal.woff2":          "font/woff2",
	"fonts/jetbrains-mono-latin-wght-normal.woff2": "font/woff2",
}
// GET /invite/_assets/{name...}: 200 with the embedded bytes of web/<name> for a name in
// inviteAssets (exact match), Cache-Control "public, max-age=3600",
// X-Content-Type-Options "nosniff"; anything else 404 "not found\n" (text/plain).
// Never calls s.limited, s.fail, peek or consume.
func (s *inviteService) handleAsset(w http.ResponseWriter, r *http.Request)
```

- Registered as `public.HandleFunc("GET /invite/_assets/{name...}", s.handleAsset)`. It has more segments than `GET /invite/{token}`, so the two don't conflict. The licence files are in the bundle but aren't served (no page links them).

- [ ] **Step 1: Write the failing tests** (`assets_test.go`):
  - `TestInviteAssetsServed`: each allowlisted name → 200, its content type, and bytes equal to the file under `web/`;
  - `TestInviteAssetsRefused`: `../invite.html`, `%2e%2e/invite.html`, `fonts/../../main.go`, `PORTCULLIS-BASE.CSS`, `portcullis-base.css/`, `nope.css`, `fonts/LICENSE-Inter.txt` and an empty name → 404;
  - `TestInviteAssetsIgnoreTheLimiter`: with the IP limited, an asset is 200, and 50 refused asset requests leave `limited(ip)` false.
- [ ] **Step 2:** Run `cd enroll && go test -run 'InviteAssets' ./...`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run `go vet ./... && go test -race ./... && gofmt -l . && cd .. && bash scripts/check-shared-css.sh`. Expected: PASS, with the check at 9 copies.
- [ ] **Step 5: Commit** `feat(enroll): serve the shared CSS and fonts at /invite/_assets/`.

### Task 3a (Rust path only): enroll's replay compares HTML pages by what they show (tests only)

Skip this task on the Go path: Go enroll has no recorded replay.

**Files:**
- Create: `enroll/tests/support/html_view.rs`, a port of 10a's `group-gate/tests/common/html_view.rs`. It is the same `Projection`, `project` and `compare_html_headers` with the same tests, minus the gate's `OLD_STYLE_HASHES` (enroll has no style hash). `BRAND` is `.pc-brand`, and `NEW_IDS` is `invite-retry`.
- Modify: `enroll/tests/diff_fixed.rs` (its answer view), `enroll/Cargo.toml` (`[dev-dependencies] scraper`, the version 10a pins).

**Interfaces:**
- **The user's rulings 4 and 5 of 2026-12-22, applied to enroll.** For answers with `Content-Type: text/html; charset=utf-8`, the body is compared by `project`. Headers stay byte-exact, in Go's sorted order, except:
  1. **`Content-Length`** equals the live body's length.
  2. **The CSP.** The gate's style-hash swap has no enroll case. Enroll's analogue of "denials gain exactly the sign-in CSP" is that a recorded HTML answer without `Content-Security-Policy` gains exactly `Content-Security-Policy: inviteCSP(domain)`, at the place Go's sorted header order puts it. Nothing else may be added, removed or reordered.
- Every other answer stays byte-exact, as do every status, cookie, `Location` and count. The vector file is never edited.
- **The 429 answers.** Making the 429 the styled page also changes its `Content-Type` and adds `noStore`'s three headers. None of the three exceptions covers that.
  - Before Task 3, count the export's 429 answers (`jq` over the recorded statuses).
  - If there are none, Task 3's 429 change goes ahead.
  - If there are any, keep the 429 as today's plain text on the Rust path, and report it to the controller as a difference from the mockup. Don't widen the comparison.

- [ ] **Step 1: Write the failing tests:** 10a's `html_view` cases, ported, plus `enroll_page_gains_only_the_invite_csp` and `enroll_csp_elsewhere_or_twice_fails`.
- [ ] **Step 2:** Run `cargo test --locked --test html_view`. Expected: FAIL.
- [ ] **Step 3: Implement**, and switch `diff_fixed.rs` to the view.
- [ ] **Step 4:** Run `cargo test --locked`. Expected: PASS on today's pages, with the replay's counts unchanged.
- [ ] **Step 5: Commit** `test(enroll): replay compares HTML pages by what they show; three header exceptions (rulings 2026-12-22)`.

### Task 3: Enroll's first CSP, and the 429 through the template

**Files:**
- Modify: `enroll/invite.go`:
  - `page`, which sets the CSP and fills `ErrorTone` and `Retry`;
  - the three 429 sites in `handleShow`, `handleRedeem` and `handleAuthorize`, which call a new `s.tooMany(w)`;
  - `refuseProtected` and `gone`, which pass their tone.

  [Rust: `invite.rs`, `pages.rs`.]
- Test: `enroll/invite_test.go` [`enroll/tests/invite.rs`].

**Interfaces:**
- Produces:

```go
// default-src 'none'; style-src 'self'; font-src 'self'; img-src data:;
// form-action 'self' https://auth.<domain>; base-uri 'none'; frame-ancestors 'none'
// form-action is 'self' only when domain isn't a valid hostname (the gate's valid_hostname rule:
// lowercase LDH labels, dots, at most 253 characters).
func inviteCSP(domain string) string
// 429 "too many attempts, try again in a minute" as the page: ErrorTone warn, Retry true.
func (s *inviteService) tooMany(w http.ResponseWriter)
```

- **Tones and Try again**, per refusal (the template reads `ErrorTone`):

  | Refusal | Status | `ErrorTone` | `Retry` |
  |---|---|---|---|
  | `gone` | 404 | `danger` | false |
  | `refuseProtected`, now an administrator account | 403 | `danger` | false |
  | `refuseProtected`, the directory is unreachable | 503 | `warn` | true |
  | `handleRedeem`, the sign-in service is unreachable | 503 | `warn` | true |
  | `tooMany` | 429 | `warn` | true |

- Every HTML answer gets `Content-Security-Policy: inviteCSP(s.domain)`, and keeps today's `Cache-Control`, `Referrer-Policy` and `X-Robots-Tag`. The JSON, OIDC and asset answers get no CSP.

- [ ] **Step 1: Write the failing tests** (`invite_test.go`):
  - `TestInvitePagesCarryTheCSP`: GET show (200), an unknown token (404), an administrator's API link at redeem (403), the directory or Keycloak down (503) and a limited IP (429) each have exactly `inviteCSP("example.org")`, and the expected status and body text;
  - `TestInviteCSPFailsClosed`: `inviteCSP("a;b")`, `inviteCSP("")` and `inviteCSP("A B")` have `form-action 'self';`;
  - `TestTooManyIsThePage`: the 429 body contains `<!DOCTYPE html>`, "too many attempts, try again in a minute" and `id="invite-retry"`;
  - `TestNonHTMLAnswersHaveNoCSP`: `/oidc/token`, `/oidc/jwks`, `/internal/invites` and an asset have no CSP.
- [ ] **Step 2:** Run `go test -run 'InvitePagesCarryTheCSP|InviteCSPFailsClosed|TooManyIsThePage|NonHTMLAnswersHaveNoCSP' ./...`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run `go vet ./... && go test -race ./... && gofmt -l .`. Expected: PASS. The existing invite tests (`TestInviteFullFlow` and the others) are unchanged and green.
- [ ] **Step 5: Commit** `feat(enroll): a CSP on every invite page (form-action self + auth); 429 through the template`.

### Task 4: The template restyled, with the steps

**Files:**
- Modify: `enroll/web/invite.html` [Rust: the same file, plus `pages.rs`'s hand port of the new template actions], `enroll/invite.go` `handleShow` (passes `"Authenticator": inv.Authenticator`).
- Test: `enroll/invite_test.go`.

**Interfaces:**
- **The page** (`gen/enroll.py`'s `ep`, `landing` and `err`):
  - `<head>` keeps charset, viewport and `referrer` `no-referrer`. It sets `<meta name="color-scheme" content="dark light">`, keeps the title "Portcullis - Set up your passkey", and links `/invite/_assets/portcullis-tokens.css`, `/invite/_assets/portcullis-base.css` and `/invite/_assets/fonts/portcullis-fonts.css`. No `<style>`, no `style=`, no script.
  - `<body class="pc-page">` > slim bar (`header.pc-top > span.pc-brand`: the mark as inline SVG with the `pc-mark-arch` / `pc-mark-bars` classes, then `{{.Domain}}`) > `main.pc-main` > `section.pc-card`.
- **The landing:**
  - `h1.pc-title` "Set up your passkey";
  - today's greeting paragraph, with the user in `strong.pc-mono`;
  - `ol.pc-steps`: "Register your key" (`li.cur`), then "Add an authenticator app" only `{{if .Authenticator}}`, then "You're signed in", with the descriptions as drawn and the numbers 1–2 or 1–3;
  - today's expiry paragraph as `p.pc-sub`, with the expiry in `span.pc-mono`;
  - `<form method="post">` > `div.pc-actions` > `button.pc-btn.pc-btn--primary#invite-continue[type=submit][autofocus]` "Register my key", with the fingerprint icon.
- **An error:**
  - `h1.pc-title` "Setup link not usable";
  - `div.pc-alert.pc-alert--{{.ErrorTone}}` with `role="alert"` for danger and `role="status"` for warn, an icon, and `<p>{{.Error}}</p>`;
  - with `{{if .Retry}}`, `div.pc-actions > a.pc-btn#invite-retry[href=""]` "Try again". `href=""` re-GETs the same URL, and the page never writes the token.
- `ErrorTone` is only ever `danger` or `warn`, set in Go. An empty or unknown value renders `warn`.

- [ ] **Step 1: Write the failing tests** (`invite_test.go`):
  - `TestInviteLandingSteps`: an invite without an authenticator → exactly two `<li` in `ol.pc-steps`; with one → three, and "Add an authenticator app" is present;
  - `TestInvitePageKeepsHooks`: `id="invite-continue"`, `autofocus`, `method="post"` and no `action` attribute (the same URL), as today;
  - `TestInvitePageNoInlineStyleOrScript`: no `<style`, `style=` or `<script` on any page;
  - `TestInvitePageEscapes`: a username with `<b>"'&` is escaped in the greeting, and nowhere else is it raw.
- [ ] **Step 2:** Run `go test -run 'InviteLandingSteps|InvitePageKeepsHooks|InvitePageNoInlineStyleOrScript|InvitePageEscapes' ./...`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run `go vet ./... && go test -race ./... && gofmt -l .`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(enroll): invite pages in the shared style; the steps the link starts`.

### Task 5: The full invite e2e in Chromium and WebKit, and the page matrix (the merge gate)

**Files:**
- Modify: `tests/e2e/e2e_invite.py`. Add `--engine chromium|webkit` (default chromium) and `--pages` (the matrix).
- Modify: `.github/workflows/ci.yml` job `e2e`. Install WebKit next to Chromium (`playwright install-deps chromium webkit`, `playwright install chromium webkit`); 10a's Task 7 makes the same change, so whichever lands second keeps one copy. Then:
  - run today's `e2e_invite.py` calls unchanged (Chromium, full flow);
  - add one `e2e_invite.py "$(./portcullis invite e2e-webkit --json | jq -r .url)" https://portcullis.local/ --engine webkit` (a throwaway user the job creates, as it does `e2e-spare`);
  - add one `--pages` run on a fresh link.

**Interfaces:**
- Consumes `pagecheck.matrix` and `check_page` (Task 1).
- **WebKit has no CDP virtual authenticator**, so `--engine webkit` proves the chain and stops:
  - it opens the link and checks the page;
  - it clicks `#invite-continue`;
  - it waits for Keycloak's passkey registration page (`#registerWebAuthn` visible, URL on `https://auth.<domain>/`);
  - it asserts no console message containing `Content Security Policy` or `form-action` from the first page on;
  - it exits 0.

  The link is then used. The job doesn't reuse it.
- **`--pages`** opens the landing in every matrix context, using `page.goto` only, which never POSTs or uses the link up. It calls `check_page(page, "invite-landing")`, then checks an unknown-token URL (`/invite/` + 43 `x`) as `invite-404`.
- **Every run** records request URLs and headers in memory only. It asserts that every `/invite/_assets/` request has no `referer`, is 200, and has a URL without the token.

- [ ] **Step 1: Write the failing checks** (the new code paths in `e2e_invite.py`).
- [ ] **Step 2:** Run against a local core stack (`.github/ci/local/`) built from this branch. Expected: PASS for Chromium's full flow, WebKit's chain and the matrix. On a branch without Task 3's `form-action`, the Chromium run must FAIL at the redirect: check this once by hand with `inviteCSP` returning `form-action 'self'`, then revert.
- [ ] **Step 3:** Push, and watch CI with your own background watcher. Expected: `unit-tests`, the enroll job and `e2e` green; the matrix screenshots for 2 engines × 2 sizes × 2 schemes in the artifacts; no token in any log line (`grep` the job log for `/invite/` followed by 43 base64url characters: no match).
- [ ] **Step 4: Commit** `test(e2e): the invite in Chromium (full) and WebKit (form-action chain), and the invite page matrix`.

---

## Done when

- Tasks 1–5 are in one reviewed core PR, CI is green, and the Task 5 runs pass.
- On the Go path, the controller has been told that the Rust port's `pages.json` must be regenerated from the restyled page.
- The PR merges first in the core step on cutover day.

## Not in this plan

- Keycloak's pages in the setup flow (10b).
- A styled 404 for unknown `/invite/_assets/` names (plain text by design).
