# Plan 10a: group-gate pages in the shared style (Rust gate) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restyle every page the Rust group-gate renders (step-up, needs-stronger, present-certificate, ended, sign-out confirm, signed-out, signin-unavailable, portal, VPN only, Access Denied) with the shared CSS, as the Plan 10 mockups draw them:
- one inline `<style>`, which is the shared tokens + base;
- one CSP style hash instead of three;
- Access Denied pages become full documents with a CSP;
- the portal gets the new site bar; every other page gets the slim brand bar.

First, the replay tests switch to comparing HTML bodies by what they show, exactly as the user ruled on 2026-12-22 (rulings 1 and 4 in 10.0's Global Constraints). Every word, id, link, form, status, redirect, cookie and allow/deny decision stays proven against the recordings.

**Repo:** core (`porelli/portcullis`), one PR. **Merge gate:**
- `cargo test --locked` in `group-gate/` green. That includes `diff_fixed_answers` (7153 answers), `diff_fixed`, `replay`, `pages` and `handler`, with the projection, against the untouched vector files.
- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` clean.
- `scripts/check-shared-css.sh` green.
- Core CI's `e2e` and `e2e-signin` jobs green, including the new gate page matrix (Task 7) in Chromium and WebKit at 390 and 1440, in dark and light.

**Depends on 10.0** (the shared files and the owner scripts, copied from 10.0's head) **and on 10c's Task 1** (core's `scripts/shared-css.{sha256,copies}`, `check-shared-css.sh` in CI, and `tests/e2e/pagecheck.py`). If 10c hasn't merged when 10a starts, cherry-pick 10c's Task 1 commit first; it drops out on rebase.

**Ships in the cutover release.** The PR waits for cutover day and then merges in the fixed order: docs (this plan's docs note) → portcullis-keycloak (10b) → Hub (10.0, cutover) → core: 10c → 10b's core PR → **10a, last**. The spec makes the gate restyle the last item before cutover. Before merging, check that `scripts/shared-css.sha256` equals the Hub's `ui/packages/tokens/shared.sha256` at main.

**Architecture:**
- **`group-gate/assets/`** holds byte copies of `portcullis-tokens.css` and `portcullis-base.css`.
  - `pages.rs` builds `PAGE_CSS` from them with `include_str!`, tokens first.
  - Every page inlines `<style>{PAGE_CSS}</style>`.
  - The CSP constants hash `PAGE_CSS` once. Their `form-action` values are unchanged, page by page.
- **Gate pages load no web font (ruling 3).** `--pc-font-sans` names `Inter Variable`, which is declared nowhere on these pages, so the system font is used.
- **Markup** follows the mockups' patterns (`gen/b10.py`: `gpage`, `slim_bar`, `site_bar`, `banner`, `card`, `alert`, `actions`).
  - Icons are inline `<svg aria-hidden="true">` copies of lucide icons, from a new `icons.rs`.
  - The mark becomes themable: its paths get `class="pc-mark-arch"` / `class="pc-mark-bars"`.
- **The replay comparison** (`tests/common/html_view.rs`) applies only to answers with `Content-Type: text/html; charset=utf-8`.
  - Their bodies are compared by a projection: visible text, ids, links, forms, `autofocus`, `data-*` and `aria-current`.
  - Their headers are compared byte for byte, apart from the three exceptions the user allowed on 2026-12-22 (ruling 4), listed in Task 1.
  - Every other answer stays byte-exact as today: `/metrics`, plain text, the 501 `text/html;charset=utf-8` error bodies, `closed`, `garbage`.

**Tech Stack:** Rust (the gate crate). One new **dev-dependency**, `scraper` (html5ever), pinned in `Cargo.lock` and used only by tests. The normal build gains no dependency.

**Spec:** `docs/superpowers/specs/2026-12-21-nextjs-ui-design.md`, Hub repo: "Surfaces" (the group-gate row) and "Calls settled after the builder check". The latter says the gate is restyled only in the Rust gate, is never re-baselined, and is the last item before cutover. Also read:
- **Mockups** (approved 2026-12-22): `.superpowers/brainstorm/plan10-restyle/content/` (workspace root):
  - `notes.md`: "Design choices to check" 1–5 and 8–9, "CSP impact", "Ambiguities and my picks" 1, 2, 3, 6, 10 and 11;
  - `gate.html`: every frame;
  - the markup source `gen/gate.py` and `gen/b10.py`. Their words, ids and structure are the target.
- **10.0's plan** (`2026-12-22-restyle-shared.md`): its markup patterns and its Global Constraints.
- **Core main:**
  - `group-gate/src/pages.rs`, `handler.rs` (`deny`, `vpn_answer`, `signin_answer`, `page`) and `vpn.rs`;
  - `tests/diff_fixed_answers.rs`, `tests/diff_fixed.rs`, `tests/replay.rs`, `tests/pages.rs` and `tests/handler.rs`;
  - `PORTING.md`.

## Global Constraints

10.0's Global Constraints apply unchanged: the three rulings, fail closed, a CSP only ever stricter, secrets, copy, `prefers-color-scheme`, script-free gate pages, browser checks, byte-for-byte copies, no back-compat, and the repo rules. In addition:

- **Read core on `origin/main`** (`git -C … show origin/main:<path>`). Work in a fresh worktree of core main, never in `/Volumes/workspace/portcullis/portcullis`.
- **The vector files are never edited:** `tests/vectors/*.json`, `diff_fixed_answers_50886212472.json` above all. The counts asserted in `diff_fixed_answers.rs` (7153 / 14761 / 37) and `diff_fixed.rs` stay. No recorded answer may be skipped. A deny stays that deny.
- **Every value on a page is still escaped** with `html_escape`. The restyle adds no interpolation site for request data. New text is constant.
- **No `style=` attribute** in any rendered page. The mockups' `style="display:contents"` on the sign-out form becomes 10.0's `.pc-inline-form`.
- After Rust changes, run `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --locked` in `group-gate/`.

## Review Focus

1. **Hostile values on every page.** A user, host, app name, reason, method or URL carrying `<script>`, quotes, `&`, U+202E, or a 2 KiB string. The output is escaped as today, and no new element (brand bar, banner, tile, alert) prints a value unescaped. Pinned in Tasks 3–5: the projection equality over `pages.json`'s `escape` cases, and `pages_escape_hostile_input`, kept.
2. **HEAD requests to an HTML page.** The answer has no body, and its `Content-Length` is the length of the GET body. The replay accepts only a decimal `Content-Length` with an empty body, and the status and every other header stay byte-exact. Pinned in Task 1 (`head_html_answer_view`).
3. **A denial while impersonating.** The banner is on the Access Denied page, the page has the sign-in CSP (`form-action 'none'`), and Stop is a plain link, so the stricter CSP blocks nothing. Pinned in Task 5.
4. **Bigger answers through forward-auth.** A deny answer grows from about 1.5 KB to about 20 KB, and Traefik forwards it. In e2e, the page arrives whole: it parses, has the `</html>` end, and its `Content-Length` matches. Pinned in Task 7.
5. **A 390 px portal** with no apps, "The app list is not available yet", one tile with several links, and the impersonated site bar. None of them scrolls sideways, and every link is at least 44 px tall. Pinned in Task 7.

---

### Task 1: The replay compares HTML pages by what they show (tests only, gate unchanged)

**Files:**
- Create: `group-gate/tests/common/html_view.rs` (pulled in with `#[path]` / `mod` from `tests/common/mod.rs`), `group-gate/tests/html_view.rs` (the view's own tests).
- Create: `group-gate/tests/vectors/requests_html_projections.json`. This is a derived index, not a recording; see Step 3.
- Modify: `group-gate/tests/diff_fixed_answers.rs` and `diff_fixed.rs` (`view()`), `replay.rs` (the body comparison), `pages.rs` (`check_page`, `constants_and_csp_match_python`), `Cargo.toml` (`[dev-dependencies] scraper`).

**Interfaces:**
- Produces (in `tests/common/html_view.rs`):

```rust
/// What an HTML page shows. Two pages with equal projections show the same words,
/// ids, links and forms.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Projection {
    /// Visible text runs of <body>, in order, each whitespace-collapsed and trimmed,
    /// empty runs dropped. Skipped: <head>, <style>, <script>, <svg> subtrees and BRAND.
    pub text: Vec<String>,
    /// Every `id` in document order, minus the ids in NEW_IDS.
    pub ids: Vec<String>,
    /// `href` of every <a> in <body>, in order (BRAND skipped), and of <link rel=icon>.
    pub links: Vec<String>,
    /// Per <form>: (action, method, enctype), then per control (<input>, <button>,
    /// <select>, <textarea>): (tag, type, name, value, id).
    pub forms: Vec<FormView>,
    /// Ids of elements with `autofocus`.
    pub autofocus: Vec<String>,
    /// Every `data-*` and `aria-current` attribute: (element id or tag, name, value), in order.
    pub hooks: Vec<(String, String, String)>,
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FormView {
    pub action: String,
    pub method: String,
    pub enctype: String,
    pub controls: Vec<(String, String, String, String, String)>,
}
/// The restyle's brand: new `.pc-brand`, old portal `main.container > header > h1`.
pub const BRAND: &[&str] = &[".pc-brand", "main.container > header > h1"];
/// Ids the restyle adds (gate.html: the nav).
pub const NEW_IDS: &[&str] = &["site-nav"];
pub fn project(html: &[u8]) -> Result<Projection, String>; // Err: not UTF-8

/// The three hashes today's CSP constants carry (pages.json `constants`).
pub const OLD_STYLE_HASHES: [&str; 3] = [
    "sha256-Q+hDgI0nsmJIdMNPA7vgKcx0K+8dUAlKUI9HJmpo3jU=", // PORTAL_CSS
    "sha256-oaSX0z6F8PTg0/BrXTk8EMyOOFkwSqjXEgwgNBtCnyw=", // SIGNIN_CSS (signin, signout)
    "sha256-w1RD8Ho0qGVCLnY6lUkESIFUzFfoWp8mWzH5yuXPPV8=", // SIGNED_OUT_CSS
];
/// The headers of a recorded and a live text/html answer, compared by the rules below.
/// Ok = equal; Err = the first difference, worded.
pub fn compare_html_headers(
    recorded: &[(String, String)], got: &[(String, String)],
    got_body_len: usize, head: bool, new_style_hash: &str, deny_csp: &str,
) -> Result<(), String>;
```

- **The header rules** are the user's ruling 4 of 2026-12-22, exactly; no other difference is allowed. Every header is compared byte for byte, in order (`Date` placeholdered as today), except:
  1. **`Content-Length`** sits at the same position, and its value is the live body's length. On a HEAD answer, it is any decimal with an empty body.
  2. **`Content-Security-Policy`.** The recorded value contains exactly one `style-src 'sha256-…'` source, and that hash is in `OLD_STYLE_HASHES`. The live value equals the recorded value with that one source replaced by `'<new_style_hash>'`. Every other byte (`form-action` included) is equal.
  3. **A recorded deny answer** is status 403, with a body that starts with `<link rel="icon"` and no `Content-Security-Policy`. Its live headers are the recorded headers with exactly `Content-Security-Policy: <deny_csp>` inserted right after `Content-Type`. Nothing else may be added, removed or reordered.

  Before Task 2, `new_style_hash` is a per-page argument equal to the recorded hash, and `deny_csp` is unused: the rules then reduce to byte equality.
- **The comparison in each replay:**
  - `status`, `reason`, cookies and `Location` are byte-exact;
  - for `text/html; charset=utf-8` answers: `compare_html_headers` and `project(got) == project(recorded)`;
  - every other answer: today's comparison, unchanged.
- **`replay.rs`.** 2504 of its HTML records hold only `body_sha` (Python's bytes, which equal the Rust gate's today). For them it compares `project(got)` with `requests_html_projections.json[body_sha]`. Records that have a `body` are projected directly. An HTML record whose sha isn't in the index fails the test.
- **`pages.rs`.**
  - `check_page` compares `project(got)` with `project(b64decode(want.page))`.
  - The fragment cases (`banner`, `signout_form`, `site_bar`) compare projections of the fragment wrapped in `<body>…</body>`.
  - `constants_and_csp_match_python` compares each CSP by rule 2.

- [ ] **Step 1: Write the failing tests** (`tests/html_view.rs`, on small literal pages):
  - `projection_ignores_classes_tags_and_style`: `<p class=a>Hi <b>x</b></p>` and `<div class=b>Hi <strong>x</strong></div>` project equal;
  - `projection_sees_a_text_change`;
  - `projection_sees_an_id_change`;
  - `projection_sees_an_href_change`;
  - `projection_sees_form_action_method_enctype` (each changed alone);
  - `projection_sees_input_name_type_value`;
  - `projection_sees_autofocus_moving`;
  - `projection_sees_data_and_aria_current`;
  - `projection_skips_brand_and_svg`: a `.pc-brand` link with text and an `<svg><title>` don't count;
  - `projection_allows_only_new_ids`: `id="site-nav"` added is equal; `id="other"` added is not;
  - `csp_only_the_style_hash_may_change`;
  - `csp_form_action_change_fails`;
  - `csp_unknown_old_hash_fails`;
  - `deny_gains_exactly_the_csp`;
  - `deny_csp_elsewhere_or_twice_fails`;
  - `deny_with_other_new_header_fails`;
  - `content_length_must_match_the_body`;
  - `head_html_answer_view`;
  - `non_html_answers_stay_bytes`: a 501 `text/html;charset=utf-8` body differing by one byte fails.
- [ ] **Step 2:** Run `cd group-gate && cargo test --locked --test html_view`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `html_view.rs`, then build the index for `replay.rs`.
  - Add an `#[ignore]` test `write_html_projection_index` to `replay.rs`. It replays every record and writes `{body_sha: Projection}` for each `text/html` answer, **only when** `sha256(got) == rec.body_sha`; if any HTML sha differs, it writes nothing and fails. After Task 3 changes the pages, it can therefore never write again.
  - Run it once (`cargo test --locked --test replay -- --ignored write_html_projection_index`) and commit its output. The output is derived from bytes proven equal to the recording. The recorded file is untouched.
- [ ] **Step 4:** Run `cargo test --locked`. Expected: PASS, with today's pages:
  - `diff_fixed_answers` reports 7153 answers;
  - `diff_fixed` and `replay` give the same counts as before;
  - the index has an entry for every HTML sha in `requests.json` (the test asserts the count of distinct HTML shas).
- [ ] **Step 5: Commit** `test(gate): replay compares HTML pages by what they show; headers byte-exact but the three ruled exceptions (rulings 2026-12-22)`. On its Rust path, 10c ports this module's `Projection` and header rules to enroll's replay (ruling 5).

### Task 2: The shared sheet inline, one style hash for every page

**Files:**
- Create: `group-gate/assets/portcullis-tokens.css` and `group-gate/assets/portcullis-base.css`, copied by `scripts/copy-shared-css.sh <10.0 dist/shared>` after adding these rows to `scripts/shared-css.copies`:
  - `portcullis-tokens.css group-gate/assets/portcullis-tokens.css`
  - `portcullis-base.css group-gate/assets/portcullis-base.css`
- Create: `group-gate/tests/shared_css.rs`.
- Modify: `group-gate/src/pages.rs`. Delete `PORTAL_CSS`, `SIGNIN_CSS` and `SIGNED_OUT_CSS`, and add `PAGE_CSS`. `portal_csp`, `signin_csp`, `signout_csp` and `signed_out_csp` keep their names and `form-action`s, and all hash `PAGE_CSS`.
- Modify: `group-gate/Dockerfile` (`COPY assets/ assets/` before `COPY src/ src/`), `.gitattributes` (`group-gate/assets/* -text`), `group-gate/PORTING.md` (one line: the pages are restyled, and the replay compares them by projection).

**Interfaces:**
- Produces: `pub const PAGE_CSS: &str = concat!(include_str!("../assets/portcullis-tokens.css"), include_str!("../assets/portcullis-base.css"));` and `pub fn page_style_hash() -> String` (`sha256_b64(PAGE_CSS)`, computed once in a `LazyLock`). The handler's `State` CSP fields are unchanged in name and use.
- In the replays, `new_style_hash` = `page_style_hash()` and `deny_csp` = `signin_csp()` from here on.

- [ ] **Step 1: Write the failing tests.**
  - `tests/shared_css.rs`, `assets_are_the_pinned_copies`: the sha256 of each `assets/` file equals its line in `../scripts/shared-css.sha256`.
  - `pages.rs`, `one_style_hash_for_every_page`: every `render_*` output in the vectors contains exactly one `<style>` element, its text is `PAGE_CSS`, and its hash is in `portal_csp`, `signin_csp`, `signout_csp` and `signed_out_csp`.
  - `csp_form_actions_unchanged`: for each vector domain, each CSP equals the recorded constant under rule 2.
- [ ] **Step 2:** Run `cargo test --locked --test shared_css --test pages`. Expected: FAIL.
- [ ] **Step 3: Implement** `PAGE_CSS` and the CSP constants. Each page's `<style>` now holds `PAGE_CSS`; Task 3 changes the markup.
- [ ] **Step 4:** Run `cargo test --locked && ../scripts/check-shared-css.sh` from `group-gate/`. Expected: PASS.

  Each page's text, ids and links are unchanged at this point, so the replays pass with rule 2. The old classes have no style yet, which is fine until Task 3.
- [ ] **Step 5: Commit** `feat(gate): inline the shared tokens + base sheet; one CSP style hash for every page`.

### Task 3: Sign-in pages, banner, slim brand bar, mark and icons

**Files:**
- Create: `group-gate/src/icons.rs`, holding `pub const` inline SVG strings for the icons `gate.py` uses (`login`, `logout`, `fingerprint`, `key`, `cert`, `usb`, `alert`, `info`, `xc`, `ban`, `link`, `user`, `wifi`, `eye`, `ext`, `boxes`, `hourglass`, `shield`, `server`, `users`). Each is `class="ic" aria-hidden="true"`, `fill="none" stroke="currentColor"`, with the paths from `gen/sprite.svg` / `b10.py`. The file header names lucide (ISC) and its licence.
- Modify: `group-gate/src/pages.rs`:
  - `MARK_SVG` gets `class="pc-mark-arch"` / `class="pc-mark-bars"` paths and loses its fill attributes; `MARK_HTML` stays `aria-hidden`;
  - new private helpers;
  - `render_banner`, `signin_page`, `render_stepup_page`, `render_certificate_page`, `render_needs_page`, `render_ended_page`, `render_signout_page`, `render_signed_out_page` and `render_signin_unavailable_page`;
  - `signout_form`'s classes.
- Test: `group-gate/tests/pages.rs`, and unit tests in `pages.rs`.

**Interfaces:**
- Produces (private to `pages.rs`):

```rust
/// <!doctype html><html lang="en"><head> charset, viewport,
/// <meta name="color-scheme" content="dark light">, <title>, FAVICON_LINK,
/// <style>PAGE_CSS</style></head><body class="pc-page{ pc-art-on if art}">
/// [art divs] {banner}{bar}<main class="pc-main{ pc-main--wide}">{main}</main></body></html>
fn document(title: &str, banner: &str, bar: &str, main: &str, wide: bool, art: bool) -> String;
/// <header class="pc-top"><span class="pc-brand">{MARK_HTML}{e(domain)}</span></header>
fn slim_bar(domain: &str) -> String;
/// <section class="pc-card"><h1 class="pc-title">{e(title)}</h1>{body}</section>
fn card(title: &str, body: &str) -> String;
#[derive(Clone, Copy)] enum Tone { Info, Warn, Danger }
/// <div class="pc-alert pc-alert--{tone}" role="{alert if Danger else status}">{icon}<div>{body}</div></div>
fn alert(tone: Tone, icon: &str, body_html: &str) -> String;
fn actions(items: &[String]) -> String; // <div class="pc-actions">…</div>
```

- **`signin_page(title, body, banner)`** takes a `domain` argument for the slim bar, and keeps its title and body words.
- **The banner** becomes `gen/b10.py`'s `banner()`:
  - `div.pc-imp#pc-imp-banner[role=alert]`, the eye icon, then `<span class="sp">` with today's sentence. The two names stay plain escaped text, as today: the mockup's `<b>` is dropped, so the text runs match.
  - `a#pc-imp-stop.pc-btn.pc-btn--sm`.
- **Buttons:**
  - step-up Continue is `a.pc-btn.pc-btn--primary#stepup-continue[autofocus]` with the login icon;
  - the set-up links and Sign-in methods on needs-stronger are `pc-btn` (the first primary, Sign-in methods `--ghost`);
  - ended's Sign out is `a.pc-btn--primary#pc-imp-sign-out`;
  - sign-out confirm is the form (`signout_form(domain, "Sign out", "pc-sign-out", "pc-btn pc-btn--primary")`, `form.pc-inline-form`) plus `a.pc-btn.pc-btn--ghost` Cancel;
  - signed-out has `a.pc-btn--primary#pc-sign-in-again`, the art divs and `body.pc-art-on`.
- **Lists.** The needs-stronger ways in and the certificate ask are `ul.pc-list`, with an icon per `li` as `gate.py` assigns them. The "— you don't have …" notes stay `span.pc-sub`.
- **Refusals.** The sign-out refusal is a warn alert. The signin-unavailable text is a warn alert inside `#pc-signin-unavailable`, and that page moves from `main#…` to a `div#…` inside the card, keeping the id.
- `.pc-inline-form` is 10.0's rule (`40-actions.css`): the gate never adds CSS of its own.
- Every id, word and link stays (Task 1's projection proves it).

- [ ] **Step 1: Write the failing tests** (`tests/pages.rs`):
  - `pages_show_the_same`, which replaces `pages_byte_identical`: every vector case of `stepup`, `needs`, `certificate`, `ended`, `signout`, `signed_out`, `signin_unavailable` and `banner` has an equal projection;
  - `every_page_is_a_full_document`: each starts with `<!doctype html><html lang="en">`, has a viewport meta, `color-scheme` `dark light`, a non-empty `<title>`, one `<style>` and a `header.pc-top`;
  - `gate_pages_are_script_free`: over every rendered vector page (this task's and Tasks 4–5's, as they land), no `<script`, no attribute named `on…`, no `javascript:`, and no `style=`;
  - `uses_the_new_classes_only`: no `pn-link`, `pn-current`, `pn-bar`, `portcullis-sub`, `class="btn"`, `container` or `muted` in any page.
- [ ] **Step 2:** Run `cargo test --locked --test pages`. Expected: FAIL.
- [ ] **Step 3: Implement** the helpers and the nine functions as drawn.
- [ ] **Step 4:** Run `cargo test --locked`. Expected: PASS. The replays are green with the projection, and their counts are unchanged.
- [ ] **Step 5: Commit** `feat(gate): sign-in pages, banner and slim brand bar in the shared style`.

### Task 4: The portal and its site bar

**Files:**
- Modify: `group-gate/src/pages.rs` (`render_site_bar`, `portal_card`, `plain_list`, `render_portal`).
- Test: `group-gate/tests/pages.rs`.

**Interfaces:**
- **The site bar** is `gen/b10.py`'s `site_bar()`:
  - `header.pc-top` > `a.pc-brand[href=https://<domain>/]` (mark + domain);
  - then `nav.pc-nav#site-nav[aria-label="Portcullis sites"]`, whose links keep `data-site`, their `href`s and `aria-current="page"`, with no class;
  - then `div.pc-who` > `span.pc-who-l` "Signed in as <b class=…>user</b>" (today's `<strong>` becomes `<b>`, and the text is equal) and Sign out.
  - Sign out keeps `#pn-sign-out`. It is the POST form, or the Stop link when impersonated, with `pc-btn pc-btn--sm` and the logout icon.
- **The portal:**
  - the page uses `document(…, wide = true)`, with `div.pc-head > h1` "Apps";
  - the tiles are `ul.pc-tiles > li.pc-tile` (emoji, name, description, the links as `p.links` or "No web page.");
  - the two states are `div.pc-empty` with an icon;
  - Administration and Your account are `section.pc-card` > `h2.pc-h2` > `ul.pc-links`, with an icon and the `ext` icon.
- The old `<header><h1>{mark}{domain}</h1></header>` goes, and the domain is now the brand's text. `BRAND` in Task 1 makes the two equal.

- [ ] **Step 1: Write the failing tests** (`tests/pages.rs`):
  - `portal_and_site_bar_show_the_same`: every `portal` and `site_bar` vector case has an equal projection;
  - `site_bar_marks_the_current_site`: exactly one `a[aria-current=page]` in `#site-nav`, and it is the `current` one;
  - `impersonated_bar_has_no_form`: with `impersonated`, `#pn-sign-out` is an `<a>` to `impersonation_stop_url`, and the bar has no `<form>`;
  - `hub_link_only_for_admins`.
- [ ] **Step 2:** Run `cargo test --locked --test pages`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run `cargo test --locked`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(gate): the portal and its site bar in the shared style`.

### Task 5: Access Denied and VPN only become full pages with a CSP

**Files:**
- Modify: `group-gate/src/pages.rs` (`render_deny_page`, `render_vpn_page`), `group-gate/src/handler.rs` (`deny` adds the CSP header and passes the tone and the domain; `vpn_answer` passes the domain), `group-gate/src/vpn.rs` only where it calls `render_vpn_page`.
- Test: `group-gate/tests/pages.rs`, `group-gate/tests/handler.rs`.

**Interfaces:**
- Produces:

```rust
/// Full document: title "Access Denied · {domain}", slim bar, banner, card("Access Denied",
/// alert(tone, icon, body_html)). body_html is the caller's HTML (constants + escaped values), unchanged.
pub fn render_deny_page(title: &str, body_html: &str, banner: &str, domain: &str, reason: &str) -> String;
/// Full document: card("VPN only", alert(Info for VPN_REQUIRED_TEXT, else Warn, wifi icon, <p>{e(text)}</p>)).
pub fn render_vpn_page(text: &str, domain: &str) -> String;
/// The deny reason label (handler.rs metric reason) → tone and icon. Unknown → Warn, "alert".
pub fn deny_tone(reason: &str) -> (Tone, &'static str);
```

  Make `Tone` `pub` for this.
- **`deny_tone`'s table**, from the metric reasons in `handler.rs`:

  | Reasons | Tone | Icon |
  |---|---|---|
  | `group`, `path_group`, `reserved_group` | Danger | `ban` |
  | `revoked_cert` | Danger | `xc` |
  | `public_guard` | Warn | `link` |
  | `unauthenticated`, `no_user`, `service_account`, `claims_unreadable` | Warn | `user` |
  | everything else (`policy_error`, `attributes_unreadable`, `app_unavailable`, `host`, `path_invalid`, `revocation_unavailable`, …) | Warn | `alert` |

- **`handler.rs` `deny()`.** Its headers become `[Content-Type, Content-Security-Policy: self.st.signin_csp, …extra]`. The status (403), the body text, the log line and the counters are unchanged. The "Access Denied" title stays a constant (the sentence-case pass is parked).

- [ ] **Step 1: Write the failing tests.**
  - `tests/pages.rs`:
    - `deny_and_vpn_show_the_same`: every `deny` and `vpn` vector case has an equal projection;
    - `deny_is_a_full_document`;
    - `deny_tone_table` (each row above, plus `"nonsense"` → Warn);
    - `deny_keeps_the_banner_first`: with a banner, `#pc-imp-banner` comes before `header.pc-top`.
  - `tests/handler.rs`:
    - `every_deny_carries_the_signin_csp`: for one request per reason label, the 403 has exactly one `Content-Security-Policy` equal to `signin_csp()`, right after `Content-Type`;
    - `deny_while_impersonated_has_banner_and_csp`.
- [ ] **Step 2:** Run `cargo test --locked --test pages --test handler`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run `cargo test --locked`. Expected: PASS. In particular, `diff_fixed_answers` passes all 3633 recorded deny answers under rule 3, and the 1484 + 65 + 156 + 312 + 28 other HTML answers under rules 1–2.
- [ ] **Step 5: Commit** `feat(gate): Access Denied and VPN only as full pages; every deny gets the sign-in CSP`.

### Task 6: Delete the old art copies; the docs note

**Files:**
- Modify: `group-gate/src/pages.rs` (delete `ARCH_SVG`, `GATE_SVG` and `svg_url`, if Task 3 left them unused), `group-gate/tests/pages.rs` (delete `arch_and_gate_are_the_theme_copies` and the `svg_url` cases; keep `pages_escape_hostile_input`'s other cases).
- Delete, if `git grep -n "portcullis-arch.svg\|portcullis-gate.svg"` finds no other reader once 10b is in: `keycloak/themes/portcullis/login/resources/img/portcullis-arch.svg` and `portcullis-gate.svg` (literal absolute paths, one `rm` per call). 10b keeps them until here, because this test reads them.
- Docs PR (portcullis-docs, merged in the docs step on cutover day): `docs/operations/hardening.md`. In the group-gate pages paragraph (next to the Signed out page line, about line 1850), add that Access Denied and VPN only pages carry the sign-in CSP (`form-action 'none'`), and that every gate page has one style hash.

- [ ] **Step 1:** `git grep` for every name this task deletes. Expected: only the definitions and the test.
- [ ] **Step 2:** Delete them. Run `cargo test --locked && cargo clippy --all-targets -- -D warnings`. Expected: PASS, with no dead-code warning.
- [ ] **Step 3: Commit** `refactor(gate): drop the old art constants and their copy test` (core), and `docs(hardening): gate denial pages carry the sign-in CSP` (docs).

### Task 7: Core e2e: new selectors and the gate page matrix

**Files:**
- Modify: `tests/e2e/e2e_signin.py`. About line 2901, `.pn-bar` becomes `header.pc-top`, and `form.pn-signout[method=post][enctype='text/plain'] #pn-sign-out` becomes `header.pc-top form[method=post][enctype='text/plain'] #pn-sign-out`. Also any other gate selector `git grep -n "pn-\|portcullis-sub\|\.muted\|\.grid" tests/e2e` finds on gate pages. The people app's `#site-nav #pn-sign-out` is the Hub's and stays.
- Create: `tests/e2e/e2e_gate_pages.py`, using `tests/e2e/pagecheck.py` (10c Task 1).
- Modify: `.github/workflows/ci.yml`, job `e2e`. Install WebKit next to Chromium (`playwright install-deps chromium webkit`, `playwright install chromium webkit`). After the login and invite steps, run `e2e_gate_pages.py`.

**Interfaces:**
- Consumes `pagecheck.py` (10c Task 1):
  - `matrix(pw) -> Iterator[(browser_name, context)]` over {chromium, webkit} × {390×844, 1440×900} × {dark, light};
  - `check_page(page, name, *, gate: bool)`: no sideways scroll; 44 px targets on phone; no console or CSP errors; with `gate=True`, no `script` element and no `style` attribute; a screenshot `e2e-artifacts/pages/<name>-<browser>-<w>-<scheme>.png`.
- **The pages:**
  - the portal as the admin and as a person;
  - step-up (an app whose template needs a passkey, signed in with a password);
  - needs-stronger;
  - Access Denied (an `echo` app needing a group the person lacks);
  - the sign-out confirm (a cross-site GET of `/oauth2/sign_out`, as `e2e_signin.py` does);
  - the signed-out page.

  It uses the e2e users the job already creates. VPN only is checked in `e2e-vpn` by the existing VPN cases, with `check_page(…, gate=True)` added at their VPN-only assertions.
- No trace, HAR or HTML dump is written, and no cookie or token is printed.

- [ ] **Step 1: Write the failing checks** in `e2e_gate_pages.py`:
  - for each page above × the matrix: `check_page(…, gate=True)`;
  - plus, on Access Denied: the answer's `content-security-policy` header equals the sign-in CSP; the body ends with `</html>`; `len(body) == int(content-length)`; the text "Access Denied" and the required group in a `code` element are present.
- [ ] **Step 2:** Run the job's steps locally against a core stack (`.github/ci/local/` or the CI job). Expected: FAIL before Tasks 3–5, PASS after.
- [ ] **Step 3:** Update the selectors in `e2e_signin.py`, and add the VPN-only `check_page` calls in `e2e_vpn.py`.
- [ ] **Step 4:** Push the branch, and watch CI with your own background watcher. Expected: `gate-rust`, `unit-tests`, `e2e`, `e2e-signin` and `e2e-vpn` all green; screenshots in the `e2e` artifacts for 2 engines × 2 sizes × 2 schemes.
- [ ] **Step 5: Commit** `test(e2e): gate page matrix in Chromium and WebKit; selectors follow the restyle`.

---

## Done when

- Tasks 1–7 are in one reviewed core PR (plus Task 6's docs PR), and CI is green.
- The replay counts are unchanged (7153 / 14761 / 37 in `diff_fixed_answers`). `git diff origin/main -- group-gate/tests/vectors/` shows only the new `requests_html_projections.json`.
- The PR merges last on cutover day, after 10c and 10b's core PR, with `scripts/shared-css.sha256` equal to the Hub's pin.

## Not in this plan

- Sentence case for "Access Denied" (parked).
- A web font on gate pages (ruling 3: system font).
- The full site bar on pages other than the portal (ruling 3: slim brand bar only).
- Script-only banner states (ending, stopping, failed, unreadable): the gate has no script.
