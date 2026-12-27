# Plan 10b: the Keycloak login theme and the extension's pages in the shared style — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restyle every Keycloak login page and every page of the Portcullis extension with the shared CSS, as the Plan 10 mockups draw them.
- PatternFly's CSS is dropped (ruling 2). The core theme overrides keycloak.v2's layout (`template.ftl`) and macro templates (`field.ftl`, `buttons.ftl`).
- The stock messages are reworded to sentence case and "sign in".
- The impersonation banner moves to the top of the page.
- The gate art (arch and bars, with the drop / still / rise animations) stays.
- Every form field, hidden input, id and action is kept.

**Two repos, two PRs:**

| PR | Repo | What | Merge gate |
|---|---|---|---|
| **10b-ext** | portcullis-keycloak | the extension's FTLs (classes, the banner macro), their tests | `./gradlew build` green (unit + FTL tests); the repo's smoke workflow (`.github/smoke/run.sh`, stock keycloak.v2 theme) green; the `edge` image published |
| **10b-core** | core | the theme: copies, `theme.properties`, overrides, `portcullis.css`, messages; the e2e page matrix | core CI's `unit-tests`, `e2e` and `e2e-signin` green (password, authenticator code, passkey, x509, invite, impersonation, Let through), plus the Keycloak page matrix in Chromium and WebKit at 390 and 1440, in dark and light |

**Depends on 10.0:** the shared files and the fonts bundle, copied from 10.0's head. **10b-core also depends on 10c's Task 1** (core's `scripts/shared-css.*`, CI's copy check, `tests/e2e/pagecheck.py`). Cherry-pick that commit if 10c isn't merged yet.

**Ships in the cutover release.** Both PRs wait for cutover day and then merge in the fixed order:
1. docs (content notes only; no theme change);
2. portcullis-keycloak: **10b-ext**, then wait for its `edge` image;
3. Hub (10.0, cutover);
4. core: 10c → **10b-core** → 10a.

Between steps 2 and 4, the extension pages still show their banner in the form (the fallback below), so no page loses it. Before merging 10b-core, check that `scripts/shared-css.sha256` equals the Hub's `ui/packages/tokens/shared.sha256` at main.

**Architecture:**
- **Theme (core `keycloak/themes/portcullis/login/`).** `parent=keycloak.v2` stays.
  - `theme.properties`:
    - empties `stylesCommon` (the parent's PatternFly sheets);
    - sets `styles=css/portcullis-tokens.css css/portcullis-base.css fonts/portcullis-fonts.css css/portcullis.css`;
    - sets `darkMode=false` (the parent's script that adds PF's dark class);
    - maps every `kc*Class` to the `pc-*` classes.
  - `template.ftl`, `field.ftl` and `buttons.ftl` are overrides: copies of Keycloak 26.8.1's keycloak.v2 files, with only markup and classes changed.
  - `portcullis.css` keeps the art animation, which moves to the `.pc-arch` / `.pc-gate` divs `template.ftl` renders, plus the few aliases for PF classes left in stock templates.
  - The theme has no `@font-face` of its own: the fonts bundle has it.
- **The banner.** The extension gains `templates/portcullis-banner.ftl` with `<#macro banner>`: today's banner, in 10.0's `pc-imp` markup, with the same ids.
  - Core's `template.ftl` renders `<@pcb.banner/>` at the top of `<body>` whenever `impersonation??`, and sets `<#global portcullisBannerShown = true>`.
  - The extension's pages render the banner in their form only when `!(portcullisBannerShown!false)`. Under the stock theme (the extension's smoke) and before 10b-core merges, the banner therefore stays where it is today. Under the new theme, it shows once, at the top.

**Tech Stack:** FreeMarker 2.3.32, as Keycloak 26.8.1 renders it; JUnit 5 for the extension's FTL tests (the existing `NeedsStrongerTemplateTest.render` harness); Python Playwright in core e2e. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-21-nextjs-ui-design.md`, Hub repo: "Surfaces" (the Keycloak row: `portcullis.css` becomes tokens + base, the FTL markup follows the shared patterns, `keycloak.v2` stays the parent) and "Calls settled after the builder check" (the order). Also read:
- **Mockups** (approved 2026-12-22): `.superpowers/brainstorm/plan10-restyle/content/` (workspace root):
  - `notes.md`: "Keycloak: how the theme changes" in full, with its list of kept fields and ids and its "Keycloak message overrides" table; "Design choices" 2, 4, 6 and 7; "Ambiguities" 7, 8 and 9;
  - `keycloak.html`: every frame;
  - the markup source `gen/keycloak.py` (`kc`, `fld`, `login`, `select_auth`, `webauthn`, `otp`, `wa_register`, `config_totp` and the extension pages). Its inline `style=` attributes are mockup-only and become theme CSS.
- **10.0's plan** (`2026-12-22-restyle-shared.md`): the markup patterns, the classes and the fonts bundle.
- **Core main:** `keycloak/themes/portcullis/login/` (`theme.properties`, `portcullis.css`, `messages/messages_en.properties`, `login-config-totp.ftl`, `webauthn-register.ftl`, `resources/js/*`), and `tests/e2e/e2e_signin.py`, `e2e_login.py`, `e2e_totp.py`, `e2e_invite.py`.
- **portcullis-keycloak main:** `src/main/resources/theme-resources/templates/*.ftl`, `messages/messages_en.properties`, `src/test/java/eu/portcullis/signin/{NeedsStronger,Impersonating}TemplateTest.java`, `ImpersonationNoticeTest.java`, `LetThroughTest.java`, and `.github/smoke/signin.py`.
- **Keycloak 26.8.1** `themes/keycloak.v2/login/`: `template.ftl`, `field.ftl`, `buttons.ftl`, `theme.properties`, `select-authenticator.ftl`, `login-otp.ftl`. Take them from the `keycloak-themes-26.8.1.jar` in the Keycloak image the stack pins (`docker run --rm --entrypoint cat … ` or `unzip -p`). Never fetch them from an unpinned URL.

## Global Constraints

10.0's Global Constraints apply unchanged: the rulings, fail closed, a CSP only ever stricter, secrets, copy, `prefers-color-scheme`, browser checks, byte-for-byte copies, no back-compat, and the repo rules. In addition:

- **Keycloak's headers are unchanged** (the realm's `frame-src 'self'; frame-ancestors 'self'; object-src 'none'`). The theme adds no inline `<style>`, no `style=` attribute and no inline script. Tightening `style-src` is parked.
- **Every hook is kept, on the equivalent element:**
  - every id, name and action in notes.md's list;
  - those the e2e uses: `#kc-error-message`, `.kc-feedback-text`, `#kc-accept`, `#kc-try-again`, `#kc-header-wrapper`, `#kc-totp-secret-key`, `#kc-totp-secret-qr-code`, `#try-another-way`;
  - every `portcullis-*` id of the extension pages.

  `portcullis-sub` stays as a second class on the needs-stronger notes, because that FTL's words match the gate's.
- **Overrides stay in sync with Keycloak.** Each overridden FTL starts with the header today's overrides use: `<#-- Copy of Keycloak 26.8.1 themes/keycloak.v2/login/<file> (Apache-2.0). The Portcullis changes: … -->`. It names its changes, and changes nothing but markup, classes and the banner include.
- **`portcullis-gate.js` and `portcullis-let-through.js` are unchanged.** So are `webauthnRegister.js`, and every `<script>` include and `<#nested>` call of the stock `template.ftl`.
- **Secrets.** The authenticator-app setup page (`login-config-totp.ftl`) shows the secret and its QR code. It is never screenshotted and never dumped as HTML: `check_page(…, shoot=False)`, as `e2e_totp.py` already rules. No trace or HAR.
- **English only.** The message overrides go in `messages_en.properties`. Other locales keep Keycloak's words.
- **Core e2e runs Chromium for the flows**, because they need the CDP virtual authenticator. WebKit runs the page matrix, rendering and asserting without completing a passkey.

## Review Focus

1. **A page with an error and a page after the first of a sign-in.** The gate art stays down and still: `portcullis-gate.js`'s `html.pc-gate-still`, and the error selector, which now matches `.pc-alert--danger`, `#input-error` and `.kc-feedback-text`. The Let through page rises and stays up; under reduced motion everything is down and still. Pinned in Tasks 3 and 6.
2. **The impersonation banner exactly once.** Under the new theme, `#portcullis-impersonation-banner` occurs once per page, is the first child of `<body>` (before `main#kc-container`), and keeps its Stop link. Under the stock theme (the extension's smoke) it is in the form, as today. Pinned in Tasks 1, 3 and 6.
3. **Hidden inputs a stock template renders through a PF-classed macro** (`#webauth`'s six, `#register`'s seven, `selectedCredentialId`, `credentialId`). Each is still in the DOM with its name and id, inside its form. A passkey sign-in and a registration still post them. Pinned in Task 6 (Chromium flows, plus a DOM check per page).
4. **A long username and long realm messages at 390 px** (a 64-character username in `#kc-attempted-username`; the "Invalid username or password." alert; the try-another-way list with four options). Nothing scrolls sideways, and every option row is at least 44 px. Pinned in Task 6.
5. **No PatternFly left.** No request for `/vendor/patternfly` and no stylesheet but the theme's four. Any `pf-v5-` class a stock template still renders is aliased in `portcullis.css`, or that template is overridden. Pinned in Tasks 2 and 6.

---

### Task 1 (10b-ext): The banner macro and the extension pages' markup

**Files:**
- Create: `src/main/resources/theme-resources/templates/portcullis-banner.ftl`.
- Modify: `src/main/resources/theme-resources/templates/portcullis-needs-stronger.ftl`, `portcullis-impersonating.ftl`, `portcullis-impersonation-notice.ftl`, `portcullis-let-through.ftl`, `portcullis-totp-refused.ftl`.
- Test: `src/test/java/eu/portcullis/signin/NeedsStrongerTemplateTest.java` (the `render` harness gains an overload taking a stub `template.ftl`), `ImpersonatingTemplateTest.java`, `ImpersonationNoticeTest.java`, `LetThroughTest.java`, a new `BannerTemplateTest.java`.

**Interfaces:**
- Produces `portcullis-banner.ftl`:

```ftl
<#-- The impersonation banner (contract §8.1, D43): the theme's template.ftl shows it at the top of
     every page; an extension page shows it in its form only when the layout didn't. -->
<#macro banner>
  <#if impersonation??>
    <div id="portcullis-impersonation-banner" class="pc-imp portcullis-banner" role="alert">
      <svg class="ic" aria-hidden="true" …eye…></svg>
      <span class="sp">${msg("portcullisImpersonationBanner", impersonation.person, impersonation.admin, impersonation.reason, impersonation.minutesLeft?c)}</span>
      <#if impersonation.stopUrl??><a id="portcullis-impersonation-stop-banner" class="pc-btn pc-btn--sm" href="${impersonation.stopUrl}">${msg("portcullisImpersonationStop")}</a></#if>
    </div>
  </#if>
</#macro>
```

- **Each extension page:**
  - `<#import "portcullis-banner.ftl" as pcb>`;
  - in its form section, `<#if !(portcullisBannerShown!false)><@pcb.banner/></#if>` replaces today's inline banner;
  - its words, ids, links and forms are as today.
- **Markup** (`gen/keycloak.py`'s extension frames):
  - lists become `ul.pc-list` with an icon per item;
  - each button row becomes `div.pc-actions`, with the first link `${properties.kcButtonPrimaryClass}` and the others `kcButtonDefaultClass` (Sign-in methods ghost);
  - "or ask your admin" stays `span.pc-sub portcullis-sub`;
  - notice lines become `ul.pc-list.portcullis-notice-lines > li.portcullis-notice-line`;
  - Let through becomes `p.pc-let#portcullis-let-through-text` with the tick (its classes kept as second classes);
  - the `<noscript>` Continue is unchanged.
- All values stay auto-escaped. None uses `?no_esc`.

- [ ] **Step 1: Write the failing tests.**
  - `BannerTemplateTest`:
    - `bannerWhenImpersonating`: with the `impersonation` attribute, the macro renders both ids and the escaped reason (`<b>"'&` → escaped);
    - `nothingWithoutImpersonation`.
  - In each existing template test:
    - `bannerInFormUnderAStockLayout`: today's stub `template.ftl` → the banner ids appear once, inside `<main>`;
    - `noBannerInFormWhenTheLayoutShowedIt`: a stub layout that runs `<#global portcullisBannerShown=true>` before `<#nested "form">` → no banner ids inside `<main>`;
    - `keepsEveryHook`: the page's `portcullis-*` ids, `data-mode` / `data-generic`, form ids and `action="${url.loginAction}"`.
- [ ] **Step 2:** Run `./gradlew test --tests '*TemplateTest' --tests '*NoticeTest' --tests '*LetThroughTest'`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run `./gradlew build`. Expected: PASS. Run `.github/smoke/run.sh` (stock theme), or push and watch the smoke workflow. Expected: green, with its banner checks ("You are signed in as alice (by root)") passing unchanged.
- [ ] **Step 5: Commit** `feat(theme): the impersonation banner as a macro the theme can show at the top; extension pages in the shared markup`. Open the PR and record 10.0's head commit in its description.

### Task 2 (10b-core): The shared files in the theme; `theme.properties` without PatternFly

**Files:**
- Create the copies under `keycloak/themes/portcullis/login/resources/`: `css/portcullis-tokens.css`, `css/portcullis-base.css` and `fonts/` (the whole bundle). Add a `scripts/shared-css.copies` row per file, then run `scripts/copy-shared-css.sh <10.0 dist/shared>`.
- Modify: `keycloak/themes/portcullis/login/theme.properties`, `.gitattributes` (`keycloak/themes/portcullis/login/resources/css/portcullis-*.css -text`, `keycloak/themes/portcullis/login/resources/fonts/* -text`).
- Create: `tests/test_keycloak_theme.py` (stdlib `unittest`; reads files only), and its step in `.github/workflows/ci.yml` job `unit-tests` (`python3 -m unittest tests/test_keycloak_theme.py`).

**Interfaces:**
- **`theme.properties` adds:**

```properties
stylesCommon=
styles=css/portcullis-tokens.css css/portcullis-base.css fonts/portcullis-fonts.css css/portcullis.css
darkMode=false
kcButtonClass=pc-btn
kcButtonPrimaryClass=pc-btn pc-btn--primary
kcButtonSecondaryClass=pc-btn
kcButtonDefaultClass=pc-btn
kcButtonBlockClass=pc-btn--block
kcFormGroupClass=pc-field
kcLabelClass=pc-label
kcInputClass=pc-input
kcInputErrorMessageClass=pc-ferr
kcInputHelperTextClass=pc-hint
kcFormClass=
kcAlertClass=pc-alert
```

- **Every other `kc*Class` with a `pf-` value** in keycloak.v2 26.8.1's `theme.properties` is remapped to the `pc-*` class drawn for it, or set empty. Today's keys (`scripts`, `webauthn-registration-init-label`, the `portcullisTotp*` keys) stay. The header comment is rewritten to say what the theme is now.

- [ ] **Step 1: Write the failing tests** (`tests/test_keycloak_theme.py`):
  - `test_no_patternfly_values`: no value in `theme.properties` contains `pf-`, and `stylesCommon` is present and empty;
  - `test_styles_are_the_shared_sheets`: `styles` is exactly the four paths above, and each file exists;
  - `test_class_map`: each key above has its value;
  - `test_every_parent_class_key_covered`: the list of keycloak.v2 26.8.1 `kc*Class` keys with `pf-` values (committed as `PARENT_PF_KEYS` in the test, copied from the jar, with its version in a comment) are all present in `theme.properties`.
- [ ] **Step 2:** Run `python3 -m unittest tests/test_keycloak_theme.py`. Expected: FAIL.
- [ ] **Step 3: Implement** the copies and `theme.properties`.
- [ ] **Step 4:** Run `python3 -m unittest tests/test_keycloak_theme.py && bash scripts/check-shared-css.sh`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(keycloak-theme): the shared sheets and fonts; drop PatternFly's CSS; class map`.

### Task 3 (10b-core): `template.ftl`, `field.ftl` and `buttons.ftl` overrides; `portcullis.css`

**Files:**
- Create: `keycloak/themes/portcullis/login/template.ftl`, `field.ftl`, `buttons.ftl`. Also `select-authenticator.ftl` and `login-otp.ftl`, only if Step 4's DOM checks show that their PF data-list markup can't be covered by aliases.
- Modify: `keycloak/themes/portcullis/login/resources/css/portcullis.css`.
- Delete, if `git grep -n "portcullis-mark.svg"` finds no other reader: `keycloak/themes/portcullis/login/resources/img/portcullis-mark.svg`. The mark becomes inline SVG in `template.ftl`. `portcullis-arch.svg` and `portcullis-gate.svg` stay, because 10a's pages test reads them until 10a deletes them.
- Test: `tests/test_keycloak_theme.py`.

**Interfaces:**
- **`template.ftl`** is keycloak.v2 26.8.1's file. It keeps:
  - its macro signature `registrationLayout(bodyClass="" displayInfo=false displayMessage=true displayRequiredFields=false)`;
  - every `<#nested>` section ("header", "form", "info", "socialProviders", "show-username");
  - every script include (`properties.scripts`, the module scripts, the session-polling script);
  - the message display logic, `auth.showUsername()`, `#kc-attempted-username`, `#reset-login`, and the try-another-way form (`#kc-select-try-another-way-form`, hidden `tryAnotherWay`, `#try-another-way`);
  - the locale and `displayRequiredFields` blocks.
- **Its markup** is notes.md's pattern:
  - `body#keycloak-bg.pc-page[data-page-id="login-${pageId}"]`;
  - `div.pc-arch[aria-hidden]` + `div.pc-gate[aria-hidden]` (with `.up` when `pageId == "portcullis-let-through.ftl"`);
  - `<#import "portcullis-banner.ftl" as pcb><@pcb.banner/><#global portcullisBannerShown = impersonation??>`;
  - `main.pc-main#kc-container` > `div.pc-brandline#kc-header` (inline mark SVG + `span#kc-header-wrapper` with the realm's display name) > `section.pc-card#kc-content` > `h1.pc-title#kc-page-title`;
  - `div.pc-who-line#kc-username` (`#kc-attempted-username`, `a#reset-login`);
  - the messages as `div.pc-alert.pc-alert--{success|warn|danger|info}` with `#input-error` / `.kc-feedback-text` kept where the stock template has them;
  - `div#kc-content-wrapper`, then the try-another-way form with `#try-another-way` as `pc-btn pc-btn--ghost`.
- **`field.ftl` and `buttons.ftl`** keep their macro names and parameters. They render 10.0's `pc-field` / `pc-label` / `pc-input` / `pc-pw` / `pc-ferr` / `pc-req` / `pc-check`, and `pc-btn` + `pc-actions`. The password toggle stays a `button[data-password-toggle][aria-controls]`. Every `name`, `id`, `value`, `aria-invalid`, `autocomplete` and `autofocus` the stock macro writes is written the same.
- **`portcullis.css`**:
  - `#keycloak-bg::before/::after` become `.pc-gate` / `.pc-arch` (the geometry is base's);
  - the `pc-gate-drop` / `pc-gate-rise` keyframes and their timing are as today;
  - the still rule: `.pc-gate-still #keycloak-bg:not([data-page-id="login-portcullis-let-through"]) .pc-gate`, plus `#keycloak-bg:not([data-page-id="login-portcullis-let-through"]):has(.pc-alert--danger, #input-error, .kc-feedback-text) .pc-gate { animation: none }`;
  - the Let through rise, and the reduced-motion rules, are as today;
  - `.pc-option` and `.pc-steps` spacing that keycloak.py drew inline;
  - an alias block for any `pf-v5-c-…` class still rendered by a stock template (Task 6 lists them);
  - no `@font-face`, and no `url()` but `data:`.

- [ ] **Step 1: Write the failing tests** (`tests/test_keycloak_theme.py`):
  - `test_overrides_carry_the_sync_header`: each overridden `.ftl` starts with `<#-- Copy of Keycloak 26.8.1 themes/keycloak.v2/login/`;
  - `test_template_keeps_its_contract`: `template.ftl` contains the six `<#nested "…">` calls, `properties.scripts`, `#kc-attempted-username`, `reset-login`, `kc-select-try-another-way-form`, `name="tryAnotherWay"`, `id="try-another-way"`, `kc-page-title`, `kc-content-wrapper`, `kc-header-wrapper`, `@pcb.banner` and `data-page-id`;
  - `test_no_inline_style_or_script`: no `style=` and no `<style` in any theme `.ftl`, and no `<script>` that the stock file doesn't have (compared by count against the 26.8.1 copy kept as a test fixture `tests/fixtures/keycloak-v2-26.8.1/template.ftl`);
  - `test_css_has_no_external_urls`: `portcullis.css` has no `url(` other than `data:`, and no `@import`.
- [ ] **Step 2:** Run `python3 -m unittest tests/test_keycloak_theme.py`. Expected: FAIL.
- [ ] **Step 3: Implement** from the jar's files.
- [ ] **Step 4:** Bring up a local core stack with this branch's theme. Open the login, select-authenticator, OTP and passkey pages. Check the DOM for PF classes that render without a rule (a `pf-v5-` class on a visible element). Alias each in `portcullis.css`, or override `select-authenticator.ftl` / `login-otp.ftl` (with the sync header, as drawn: `ul.pc-options > li > button.pc-option[name=authenticationExecution]`, and `fieldset.pc-choices` of `label.pc-choice` radios named `selectedCredentialId`).
- [ ] **Step 5:** Run `python3 -m unittest tests/test_keycloak_theme.py`. Expected: PASS.
- [ ] **Step 6: Commit** `feat(keycloak-theme): layout and macro overrides in the shared markup; the gate art on .pc-arch/.pc-gate`.

### Task 4 (10b-core): Message overrides

**Files:**
- Modify: `keycloak/themes/portcullis/login/messages/messages_en.properties`.
- Test: `tests/test_keycloak_theme.py`.

**Interfaces:**
- **The overrides** (notes.md "Keycloak message overrides"; the mockup's frames are the exact words where the table says "as drawn"):

  | Key | Text |
  |---|---|
  | `doLogIn` | `Sign in` |
  | `loginChooseAuthenticator` | `Select a sign-in method` |
  | `doTryAnotherWay` | `Try another way` |
  | `restartLoginTooltip` | `Restart sign-in` |
  | `webauthn-login-title` | `Sign in with a passkey` |
  | `webauthn-doAuthenticate` | `Sign in with a passkey` |
  | `loginTotpTitle` | `Set up an authenticator app` |
  | `loginTotpStep2` | `Scan this barcode with the app` |
  | `loginTotpStep3` | `Enter the code the app shows` |
  | `errorTitle` | `Something went wrong` |
  | `pageExpiredTitle` | `This page has expired` |
  | `pageExpiredMsg1` | `Restart sign-in` |
  | `pageExpiredMsg2` | `Continue` |
  | `logoutConfirmTitle` | `Sign out` |
  | `doLogout` | `Sign out` |
  | `backToApplication` | `Back to the app` |
  | the key `Messages.WEBAUTHN_REGISTER_TITLE` names (26.8.1: `webauthn-registration-title`; confirm in the jar's `Messages` class) | `Register a passkey` |

  Take the exact wording of the two `pageExpiredMsg*` keys, and of the TOTP step and link texts, from keycloak.html's frames. Keycloak's stock values are "To restart the login process" / "To continue the login process"; their `#loginRestartLink` / `#loginContinueLink` stay. The existing keys (`webauthn-registration-init-label`, `portcullisTotp*`) stay as they are.

- [ ] **Step 1: Write the failing test** `test_message_overrides`: each key above has exactly its value, and no value contains "log in", "Log in", "login" or "Login" (keys may).
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** Run `python3 -m unittest tests/test_keycloak_theme.py`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(keycloak-theme): sentence case and "sign in" for Keycloak's stock words`.

### Task 5 (10b-core): The flows still pass, with selectors updated

**Files:**
- Modify only where a selector depended on a PF class or on where the banner sat:
  - `tests/e2e/e2e_signin.py`: the impersonation banner check (line ~2602) also asserts the banner is `body > #portcullis-impersonation-banner`;
  - `tests/e2e/e2e_login.py` (`#kc-header-wrapper`);
  - `e2e_totp.py`, `e2e_invite.py` (`#kc-try-again`), and any `pf-v5-` or `.pf-` selector `git grep -n "pf-v5\|\.pf-" tests/e2e` finds.

- [ ] **Step 1:** `git grep -n "pf-v5\|\.pf-\|login-pf" tests/e2e .github/ci`. List each hit in the PR description, with its replacement.
- [ ] **Step 2:** Update them. Run the `e2e` and `e2e-signin` jobs (push, and watch with your own background watcher). Expected: green. This covers password, authenticator code, passkey, x509 (`e2e_login.py`), invite (`e2e_invite.py`), impersonation and Let through (`e2e_signin.py`).
- [ ] **Step 3: Commit** `test(e2e): Keycloak selectors follow the restyle`.

### Task 6 (10b-core): The Keycloak page matrix (Chromium and WebKit, 390 and 1440, dark and light)

**Files:**
- Create: `tests/e2e/e2e_keycloak_pages.py`, using `tests/e2e/pagecheck.py`.
- Modify: `.github/workflows/ci.yml` job `e2e-signin` (WebKit installed next to Chromium; run the script after `e2e_signin.py`).

**Interfaces:**
- Consumes `pagecheck.matrix` and `check_page` (10c Task 1).
- **The pages**, reached with the users and apps the job already sets up:

  | Page | `pageId` | Screenshot |
  |---|---|---|
  | login | `login.ftl` | yes |
  | login after a wrong password | `login.ftl` | yes |
  | try another way | `select-authenticator.ftl` | yes |
  | authenticator code | `login-otp.ftl` | yes |
  | passkey sign-in | `webauthn-authenticate.ftl` | yes |
  | an error | `error.ftl`: an authorize URL with a bad `redirect_uri` | yes |
  | page expired | `login-page-expired.ftl`: Back after a completed step | yes |
  | sign-out confirm | `logout-confirm.ftl` | yes |
  | needs-stronger | `portcullis-needs-stronger.ftl`: the extension's template page | yes |
  | authenticator-app setup | `login-config-totp.ftl` | **no**: `shoot=False`, DOM asserts only |

- **Per page and context:**
  - `check_page(page, name, shoot=…)`;
  - the page's kept ids from notes.md's list are present, and its hidden inputs have their names;
  - `document.styleSheets` hrefs end with exactly the four theme sheets;
  - no request URL contains `patternfly`;
  - no visible element has a `pf-v5-` class without an alias (the script prints the class names it finds, never the HTML);
  - `.pc-gate` has `animation-name` `none` on the error page and `pc-gate-drop` on a first login.

- [ ] **Step 1: Write the script** with those assertions.
- [ ] **Step 2:** Run it locally against the branch's stack, in both engines. Expected: FAIL first on any page still unstyled, then PASS once Tasks 2–4 are in.
- [ ] **Step 3:** Push, and watch CI with your own background watcher. Expected: `e2e-signin` green, and screenshots for 9 pages × 2 engines × 2 sizes × 2 schemes in the artifacts, with none of the setup page.
- [ ] **Step 4: Commit** `test(e2e): Keycloak page matrix in Chromium and WebKit, two sizes and both schemes`.

---

## Done when

- 10b-ext is reviewed, green with its smoke, and merged in the portcullis-keycloak step on cutover day; its `edge` image is published.
- 10b-core is reviewed, green, and merged in the core step after 10c and before 10a.
- Both PR descriptions name the 10.0 head they copied from. Each overridden FTL names Keycloak 26.8.1. A Keycloak upgrade re-syncs them, as it does today's two overrides.

## Not in this plan

- Tightening Keycloak's `style-src` (parked).
- Locales other than English.
- The account console's theme (not a login page).
