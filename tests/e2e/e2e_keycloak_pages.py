#!/usr/bin/env python3
"""End-to-end: the Keycloak page matrix (plan 10b, Task 6): every login page
the portcullis theme draws, in Chromium and WebKit, at 390 and 1440 px, in
dark and light (tests/e2e/pagecheck.py's matrix and check_page).

Runs in CI inside the `e2e-signin` job (.github/ci/e2e-keycloak-pages.sh),
after e2e_signin.py and e2e_totp.py, on the same stack. It sets up what it
needs itself:

  password, totp, add_stronger  switched on for the run (add_stronger lets a
                password session open Keycloak's authenticator-app setup:
                no passkey is ever completed, so WebKit reaches every page)
  KCP           a person with a 64-character username (the long-name case
                at 390 px), a Hub-generated password (masked, in memory
                only) and one authenticator app, set up once in Chromium
                through Keycloak's setup page (its secret masked, in memory)

Per context (engine x size x scheme; three tabs):
  A (cold)  passkey        webauthn-authenticate.ftl (the first page: the gate drops)
            try-another-way  select-authenticator.ftl
            login          login.ftl (Password chosen)
            wrong-password login.ftl after a wrong password
            page-expired   login-page-expired.ftl: Back and a resubmit of the
                           passkey page's form (a used session_code, an
                           execution that isn't the current one)
  B         error          error.ftl: an authorize URL with a bad redirect_uri
                           (served with 400: check_page(expect_status=400))
  C         (KCP's password sign-in on people.<d>/signin, then a new tab)
            authenticator-code  login-otp.ftl (the step-up pc_method=totp: the
                           first page of its sign-in, the gate drops)
            needs-stronger portcullis-needs-stronger.ftl (oidc-strong)
            sign-out-confirm  logout-confirm.ftl
            totp-setup     login-config-totp.ftl (kc_action=CONFIGURE_TOTP,
                           never saved): check_page(shoot=False), DOM only

Each page: check_page (sideways scroll, 44 px targets at 390, console / CSP;
a screenshot under $E2E_ARTIFACTS/signin-screens/pages/, never of the
setup page), then the DOM: data-page-id, the page's kept ids and form
names (notes.md's list), every hidden input named, document.styleSheets =
exactly the theme's four sheets, no request for patternfly, no visible
pf-v5- class without an alias rule, and the gate (.pc-gate's
animation-name: pc-gate-drop on the first page, none on every later page
and on the error page).

Output: page ids, element ids, class names and counts only: never page
HTML or text, never a URL's query. No trace, no HAR. Environment: as
e2e_signin.py (E2E_IGNORE_HTTPS_ERRORS=1 for WebKit, which doesn't read
Chromium's NSS trust store).
"""
from __future__ import annotations

import os
import sys
import time
import traceback
import urllib.parse

from playwright.sync_api import Error as PWError
from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e_signin as s  # noqa: E402  (the stack's helpers: check, hub, kc, …)
import e2e_totp as t  # noqa: E402  (HIDE_SECRET, configure, type_password, code_now, aia_url)
import pagecheck  # noqa: E402
from e2e_signin import (AUTH, DOMAIN, OIDC_STRONG, PEOPLE, REALM, TIMEOUT_MS, check, hub, hub_ok, kc,  # noqa: E402
                        kc_user_id, mask, needs, state, until)

# Screenshots go where the job's always() upload already takes them.
os.environ["E2E_ARTIFACTS"] = os.path.join(s.ART, "signin-screens")

KCP = "kc-pages-a-sixty-four-character-username-that-wraps-at-390-px-ok"
assert len(KCP) == 64
THEME_SHEETS = ["css/portcullis-tokens.css", "css/portcullis-base.css", "fonts/portcullis-fonts.css", "css/portcullis.css"]
SECRET: dict = {}  # "password", "totp": in memory only, masked as soon as known

# page name -> (pageId, ids that must be there, {form anchor: names inside that form})
PAGES = {
    "passkey": ("webauthn-authenticate.ftl", ["#webauth", "#authenticateWebAuthnButton", "#try-another-way"],
                {"#webauth": ["clientDataJSON", "authenticatorData", "signature", "credentialId", "userHandle", "error"],
                 "#kc-select-try-another-way-form": ["tryAnotherWay"]}),
    "try-another-way": ("select-authenticator.ftl", ["#kc-select-credential-form"],
                        {"#kc-select-credential-form": ["authenticationExecution"]}),
    "login": ("login.ftl", ["#kc-form-login", "#username", "#password", "#kc-login"],
              {"#kc-form-login": ["username", "password", "credentialId"]}),
    "wrong-password": ("login.ftl", ["#kc-form-login", "#username", "#password", "#kc-login"],
                       {"#kc-form-login": ["username", "password", "credentialId"]}),
    "page-expired": ("login-page-expired.ftl", ["#loginRestartLink", "#loginContinueLink"], {}),
    "error": ("error.ftl", ["#kc-error-message"], {}),
    "authenticator-code": ("login-otp.ftl", ["#kc-otp-login-form", "#otp", "#kc-login", "#kc-attempted-username",
                                             "#reset-login"],
                           {"#kc-otp-login-form": ["otp", "selectedCredentialId"]}),
    "needs-stronger": ("portcullis-needs-stronger.ftl", ["#needs-stronger"], {}),
    "sign-out-confirm": ("logout-confirm.ftl", ["#kc-logout"], {"#kc-logout": ["session_code"]}),
    # (no #kc-attempted-username: an application-initiated action shows none, stock as here)
    "totp-setup": ("login-config-totp.ftl", ["#kc-totp-settings-form", "#saveTOTPBtn", "#cancelTOTPBtn"],
                   {"#kc-totp-settings-form": ["totp", "totpSecret", "userLabel", "logout-sessions"]}),
}

# What the page shows, read in the page: names, ids, class names and counts only.
PROBE = r"""(a) => {
  const out = {};
  out.pageId = document.body ? document.body.getAttribute('data-page-id') : null;
  out.missingIds = a.ids.filter((sel) => !document.querySelector(sel));
  out.missingNames = [];
  for (const [anchor, names] of Object.entries(a.forms)) {
    const el = document.querySelector(anchor);
    const form = el ? (el.tagName === 'FORM' ? el : el.closest('form')) : null;
    if (!form) { out.missingNames.push(anchor + ' (no form)'); continue; }
    for (const n of names) if (!form.querySelector('[name="' + n + '"]')) out.missingNames.push(anchor + ' ' + n);
  }
  out.namelessHidden = [...document.querySelectorAll('input[type=hidden]')].filter((i) => !i.name)
    .map((i) => i.id || '(no id)');
  out.sheets = [...document.styleSheets].map((x) => x.href).filter(Boolean).map((h) => new URL(h).pathname);
  const aliased = new Set();
  let unreadable = 0;
  const walk = (rules) => {
    for (const r of rules) {
      if (r.selectorText) for (const m of r.selectorText.matchAll(/\.(pf-v5-[\w-]+)/g)) aliased.add(m[1]);
      if (r.cssRules) walk(r.cssRules);
    }
  };
  for (const x of document.styleSheets) { try { walk(x.cssRules); } catch (e) { unreadable++; } }
  out.unreadable = unreadable;
  const pf = new Set(), bare = new Set();
  for (const el of document.querySelectorAll('[class]')) {
    const cls = [...el.classList].filter((c) => c.startsWith('pf-v5-'));
    if (!cls.length) continue;
    const cs = getComputedStyle(el);
    if (!el.getClientRects().length || cs.visibility === 'hidden' || cs.display === 'none') continue;
    for (const c of cls) { pf.add(c); if (!aliased.has(c)) bare.add(c); }
  }
  out.pf = [...pf].sort();
  out.bare = [...bare].sort();
  const g = document.querySelector('.pc-gate');
  out.gate = g ? getComputedStyle(g).animationName : null;
  return out;
}"""


def clean(text: str) -> str:
    """A failure message without setup links, query strings or userinfo."""
    return pagecheck.scrub(s.redact(text))


def hub_put(path: str, body) -> None:
    """A switch through the Hub's admin API: 200 / 201, or 204 (add-stronger
    answers without a body; e2e_signin.hub_ok takes 200 / 201 only)."""
    code, out = hub("PUT", path, body)
    assert code in (200, 201, 204), f"PUT {path}: HTTP {code} {str(out)[:400]}"


def where(page: Page) -> str:
    """The page's data-page-id (never its text or URL query)."""
    try:
        return page.evaluate("() => document.body ? document.body.getAttribute('data-page-id') : null") or "(none)"
    except PWError:
        return "(unreadable)"


def visible(page: Page, sel: str) -> bool:
    loc = page.locator(sel)
    return loc.count() > 0 and loc.first.is_visible()


def new_page(ctx) -> Page:
    """A tab (its own sessionStorage: the gate drops on its first page)
    recording every request for patternfly (the path only)."""
    page = ctx.new_page()
    reqs: list = []
    page.on("request", lambda r: reqs.append(urllib.parse.urlsplit(r.url).path) if "patternfly" in r.url.lower() else None)
    setattr(page, "_kcp_patternfly", reqs)
    return page


def page_check(page: Page, combo: str, name: str, gate: str, problems: list, *, shoot: bool = True,
               expect_status: int | None = None) -> None:
    """check_page, then the DOM checks; every problem is appended (as text
    with names, ids and counts only) and printed; the page's console and
    request records start again for the next page."""
    pid, ids, forms = PAGES[name]
    engine, w, scheme = combo.split()
    found: list = []
    try:
        pagecheck.check_page(page, f"kc-{name}", shoot=shoot, expect_status=expect_status)
    except Exception as e:  # noqa: BLE001
        # check_page's messages hold names, classes and counts (scrubbed;
        # for shoot=False never a console message's text).
        found.append(clean(str(e)) if isinstance(e, AssertionError) else f"check_page: {type(e).__name__}")
        if shoot:  # the failing state, for the artifact (never the setup page)
            try:
                d = os.path.join(os.environ["E2E_ARTIFACTS"], "pages")
                os.makedirs(d, exist_ok=True)
                page.screenshot(path=os.path.join(d, f"kc-{name}-{engine}-{w}-{scheme}-fail.png"), full_page=True)
            except PWError:
                pass
    try:
        got = page.evaluate(PROBE, {"ids": ids, "forms": forms})
    except PWError as e:
        got = None
        found.append(f"DOM probe: {type(e).__name__}")
    if got is not None:
        want_id = "login-" + pid.removesuffix(".ftl")  # template.ftl's data-page-id: the file without .ftl
        if got["pageId"] != want_id:
            found.append(f"data-page-id {got['pageId']!r}, want {want_id!r}")
        if got["missingIds"]:
            found.append(f"missing ids {got['missingIds']}")
        if got["missingNames"]:
            found.append(f"missing form names {got['missingNames']}")
        if got["namelessHidden"]:
            found.append(f"hidden inputs without a name: {got['namelessHidden']}")
        sheets = got["sheets"]
        if len(sheets) != len(THEME_SHEETS) or not all(
                p.endswith("/login/portcullis/" + want) for p, want in zip(sheets, THEME_SHEETS)):
            found.append(f"stylesheets {[p.split('/login/', 1)[-1] for p in sheets]}, want {THEME_SHEETS} "
                         "(login/portcullis/)")
        if got["unreadable"]:
            found.append(f"{got['unreadable']} stylesheet(s) without readable rules")
        if got["bare"]:
            found.append(f"visible pf-v5- classes without an alias: {got['bare']}")
        if got["gate"] != gate:
            found.append(f".pc-gate animation-name {got['gate']!r}, want {gate!r}")
        if got["pf"]:
            print(f"  {name} {combo}: visible pf-v5- classes {got['pf']}", flush=True)
    pf_reqs = getattr(page, "_kcp_patternfly", [])
    if pf_reqs:
        found.append(f"requests for patternfly: {sorted(set(pf_reqs))[:5]}")
    getattr(page, "_console_errors", []).clear()
    getattr(page, "_console_sources", []).clear()
    pf_reqs.clear()
    if found:
        for f in found:
            problems.append(f"{name}: {f}")
        print(f"  FAIL {name} {combo}: {'; '.join(found)}", flush=True)
    else:
        print(f"  ok {name} {combo}" + ("" if shoot else " (no screenshot: a secret)"), flush=True)


def leave_kc(page: Page, seconds: int = 30) -> None:
    """Wait until the browser left Keycloak's pages (a code went to the client)."""
    until("off Keycloak's pages", lambda: not page.url.startswith(REALM + "/"), seconds, every=0.5)


def reset_failures() -> None:
    uid = kc_user_id(KCP)
    if uid:
        kc(f"/attack-detection/brute-force/users/{uid}", "DELETE")


def tab_a(ctx, combo: str, problems: list) -> None:
    """Cold: the passkey page, try another way, the password form, a wrong
    password, then the passkey step's URL again (page expired)."""
    page = new_page(ctx)
    try:
        t.goto(page, PEOPLE + "/signin")
        s.kc_page(page)
        page.wait_for_selector("#authenticateWebAuthnButton, #try-another-way, #password", state="visible")
        action = page.locator("#webauth").get_attribute("action") if page.locator("#webauth").count() else None
        page_check(page, combo, "passkey", "pc-gate-drop", problems)
        assert visible(page, "#try-another-way"), f"no try-another-way on {where(page)}"
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#try-another-way")
        page_check(page, combo, "try-another-way", "none", problems)
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.get_by_text("Password", exact=True).first.click()
        page.wait_for_selector("#password", state="visible")
        page_check(page, combo, "login", "none", problems)
        page.fill("#username", KCP)
        page.fill("#password", "not-" + os.urandom(6).hex())
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.click("#kc-login")
        reset_failures()
        page.wait_for_selector("#password", state="visible")
        assert page.locator("#input-error, .pc-alert--danger, .kc-feedback-text").count(), \
            f"no error shown after a wrong password ({where(page)})"
        page_check(page, combo, "wrong-password", "none", problems)
        # Back and a resubmit of the passkey page's form: its action's
        # session_code was used up by the try-another-way post and its
        # execution isn't the current one, so Keycloak answers page expired
        # (SessionCodeChecks). The URL stays in the page, never printed.
        assert action, "no #webauth action on the passkey page"
        stale = urllib.parse.urljoin(page.url, action)
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.evaluate("""(a) => { const f = document.createElement('form'); f.method = 'post'; f.action = a;
                document.body.appendChild(f); f.submit(); }""", stale)
        page.wait_for_selector("#loginRestartLink, #kc-page-title")
        page_check(page, combo, "page-expired", "none", problems)
    finally:
        page.close()


def tab_b(ctx, combo: str, problems: list) -> None:
    """Keycloak's error page: a known client, a redirect_uri it doesn't allow."""
    page = new_page(ctx)
    try:
        t.goto(page, s.authorize_url("portcullis-fresh-auth", "https://unknown.invalid/cb"))
        page.wait_for_selector("#kc-error-message, #kc-page-title")
        # Keycloak serves error.ftl with 400: the browser notes that status of
        # the page's own document in the console (expected); nothing else is.
        page_check(page, combo, "error", "none", problems, expect_status=400)
    finally:
        page.close()


def tab_c(ctx, combo: str, problems: list) -> None:
    """KCP's password session: the code step-up, needs-stronger, the
    sign-out confirmation, the authenticator-app setup (never saved)."""
    page = new_page(ctx)
    code_done = False
    try:
        t.goto(page, PEOPLE + "/signin")
        s.kc_page(page)
        t.type_password(page, KCP, SECRET["password"])
        until("off Keycloak or a code asked",
              lambda: not page.url.startswith(REALM + "/") or visible(page, "#otp"), 30, every=0.5)
        if visible(page, "#otp"):  # a code asked right after the password: that's the page
            print(f"  note {combo}: the code was asked with the password sign-in", flush=True)
            page_check(page, combo, "authenticator-code", "none", problems)  # the sign-in's third page
            t.type_code(page, t.code_now(SECRET["totp"]))
            code_done = True
        leave_kc(page)
    finally:
        page.close()
    # The rest in a new tab of the same browser (the session's cookies): no
    # people.<d> page lives in it, so the console holds Keycloak's pages only;
    # its first page is the first of its sign-in (the gate drops), the rest
    # are later ones (portcullis-gate.js keeps it still).
    page = new_page(ctx)
    gates = iter(["pc-gate-drop"])

    def gate() -> str:
        return next(gates, "none")
    try:
        if not code_done:
            t.goto(page, f"{AUTH}/oauth2/start?" + urllib.parse.urlencode({"pc_method": "totp", "rd": PEOPLE + "/signin"}))
            s.kc_page(page)
            page.wait_for_selector("#otp", state="visible")
            page_check(page, combo, "authenticator-code", gate(), problems)
        t.goto(page, s.authorize_url("oidc-strong", OIDC_STRONG + "/cb"))
        s.kc_page(page)
        page.wait_for_selector("#needs-stronger")
        ids = page.evaluate("() => [...document.querySelectorAll('[id^=portcullis-]')].map((e) => e.id).sort()")
        print(f"  needs-stronger {combo}: portcullis ids {ids}", flush=True)
        page_check(page, combo, "needs-stronger", gate(), problems)
        t.goto(page, f"{REALM}/protocol/openid-connect/logout")
        page.wait_for_selector("#kc-logout")
        page_check(page, combo, "sign-out-confirm", gate(), problems)
        # The setup page shows a secret: hidden by HIDE_SECRET, never shot,
        # never read here, never saved (the form is left as it is).
        t.goto(page, t.aia_url("CONFIGURE_TOTP"))
        t.type_password(page, KCP, SECRET["password"])
        page.wait_for_selector("#kc-totp-settings-form, #otp", state="attached")
        if visible(page, "#otp"):
            t.type_code(page, t.code_now(SECRET["totp"]))
            page.wait_for_selector("#kc-totp-settings-form", state="attached")
        # "Sign out other devices" as stock renders it (keycloak.v2 26.8.1's
        # password-commons: field.checkbox value=false): there, not checked.
        box = page.evaluate("""() => { const b = document.querySelector('#kc-totp-settings-form input[name="logout-sessions"]');
            return b ? {type: b.type, checked: b.checked} : null; }""")
        if box != {"type": "checkbox", "checked": False}:
            problems.append(f"totp-setup: the sign-out box {box}, want an unchecked checkbox (stock)")
            print(f"  FAIL totp-setup {combo}: the sign-out box {box}", flush=True)
        page_check(page, combo, "totp-setup", gate(), problems, shoot=False)
    finally:
        page.close()


def main(pw) -> int:
    restore: dict = {}

    def setup():
        view = hub_ok("GET", "/api/signin")
        restore["methods"] = {m["id"]: m["on"] for m in view["methods"]}
        restore["add_stronger"] = view.get("add_stronger", False)
        for m in ("password", "totp"):
            hub_put(f"/api/signin/methods/{m}", {"on": True})
        hub_put("/api/signin/add-stronger", {"on": True})
        until("password, totp and add_stronger in signin-keycloak.json",
              lambda: {"password", "totp"} <= set(s.published()["methods"]) and s.published().get("add_stronger") is True,
              60)
        code, out = hub("POST", "/api/directory/users", {"username": KCP, "email": f"{KCP}@{DOMAIN}",
                                                          "display_name": "Keycloak pages"})
        assert code in (200, 201, 409), f"create the person: HTTP {code} {str(out)[:200]}"
        out = hub_ok("POST", f"/api/directory/users/{KCP}/password", {"generate": True})
        SECRET["password"] = out["password"]
        mask(SECRET["password"])
        uid = kc_user_id(KCP)
        if uid:  # a rerun on a kept stack: no authenticator left from before
            for c in t.otp_ids(KCP):
                kc(f"/users/{uid}/credentials/{c['id']}", "DELETE")
        # One authenticator app (login-otp.ftl needs one), through Keycloak's
        # setup page in Chromium: the secret masked, kept in memory only.
        browser = pw.chromium.launch()
        try:
            ctx = browser.new_context()
            ctx.set_default_timeout(TIMEOUT_MS)
            ctx.add_init_script(t.HIDE_SECRET)
            page = ctx.new_page()
            t.goto(page, t.aia_url("CONFIGURE_TOTP"))
            t.type_password(page, KCP, SECRET["password"])
            page.wait_for_selector("#kc-totp-settings-form", state="attached")
            _, SECRET["totp"] = t.configure(page)
        finally:
            browser.close()
        assert len(t.otp_ids(KCP)) == 1, f"{len(t.otp_ids(KCP))} authenticator apps, want 1"
        reset_failures()
        state["kcp_ready"] = True
    check(f"setup: password, totp and add_stronger on; {KCP[:8]}… (64 characters) with a password and one "
          "authenticator app", setup)

    def one_context(engine: str, w: int, scheme: str, ctx) -> None:
        needs("kcp_ready")
        combo = f"{engine} {w} {scheme}"
        ctx.set_default_timeout(TIMEOUT_MS)
        ctx.add_init_script(t.HIDE_SECRET)
        problems: list = []
        for tab in (tab_a, tab_b, tab_c):
            try:
                tab(ctx, combo, problems)
            except Exception as e:  # noqa: BLE001  (the next tab still runs)
                problems.append(f"{tab.__name__}: stuck: {clean(f'{type(e).__name__}: {e}')[:400]}")
                print(f"  FAIL {tab.__name__} {combo}: {problems[-1]}", flush=True)
                print(clean(traceback.format_exc()), flush=True)
        reset_failures()
        assert not problems, f"{len(problems)} problem(s): " + " | ".join(problems)

    try:
        for engine, (w, _h), scheme, ctx in pagecheck.matrix(pw):
            check(f"kc_pages: {engine} {w} {scheme}: the ten Keycloak pages (nine shot, the setup page DOM only)",
                  lambda: one_context(engine, w, scheme, ctx))
    except Exception as e:  # noqa: BLE001  (a browser that doesn't start: finally still runs)
        s.results.append(("kc_pages: the matrix", False, clean(f"{type(e).__name__}: {e}")))
        print(clean(f"FAIL: kc_pages: the matrix: {type(e).__name__}: {e}"), flush=True)

    def finally_():
        problems = []
        uid = kc_user_id(KCP)
        for c in t.otp_ids(KCP) if uid else []:
            try:
                kc(f"/users/{uid}/credentials/{c['id']}", "DELETE")
            except Exception as e:  # noqa: BLE001
                problems.append(f"authenticator: {e}")
        m = restore.get("methods") or {}
        for k in ("password", "totp"):
            if k in m:
                try:
                    hub_put(f"/api/signin/methods/{k}", {"on": m[k]})
                except Exception as e:  # noqa: BLE001
                    problems.append(f"{k} back: {e}")
        if "add_stronger" in restore:
            try:
                hub_put("/api/signin/add-stronger", {"on": bool(restore["add_stronger"])})
            except Exception as e:  # noqa: BLE001
                problems.append(f"add_stronger back: {e}")
        assert not problems, problems
    check("finally: the authenticator removed; password, totp and add_stronger back", finally_)

    results = s.results
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write("### Keycloak page matrix (e2e_keycloak_pages)\n\n")
            for name, ok, _ in results:
                head = ":".join(name.split(":")[:2]) if name.startswith("kc_pages") else name.split(":")[0]
                f.write(f"- {'✅' if ok else '❌'} {head}\n")
    for name, _, err in failed:
        print(f"  FAIL {name}: {err}")
    return 1 if failed else 0


if __name__ == "__main__":
    started = time.time()
    with sync_playwright() as pw_:
        code_ = main(pw_)
    print(f"({time.time() - started:.0f} s)")
    sys.exit(code_)
