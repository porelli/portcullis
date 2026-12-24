#!/usr/bin/env python3
"""End-to-end: the gate page matrix (plan 10a, Task 7): every group-gate page
the `e2e` job can reach, in Chromium and WebKit, at 390 and 1440 px, in dark
and light (tests/e2e/pagecheck.py's matrix and check_page, gate=True: no
script element, no style attribute).

Runs in CI inside the `e2e` job (.github/ci/e2e-gate-pages.sh), after
e2e_login.py and the re-invite step, on the same stack (no Hub, no
passwords, no templates). Its own setup, in Chromium (the CDP virtual
authenticator; WebKit has none):

  admin        a new setup link (`./portcullis invite admin --to portal`),
               the key, the step-up, the portal
  E2E_USER     (e2e, users_e2e only) the same
  Access Denied  e2e's session on app.<d>/admin (path group admin_e2e), read
               once with the context's request API: the Content-Security-
               Policy header = group-gate's sign-in CSP, the body ends with
               </html>, its length = Content-Length, "Access Denied" and
               the group in a code element

Each session's cookies stay in memory (storage_state, never written or
printed) and are put into every matrix context in turn (clear_cookies +
add_cookies). Per context (engine x size x scheme), one new page each:

  portal-person     the portal as e2e (no Hub link)
  step-up           mtls.<d> (any[yubikey_cert]) for e2e's passkey session:
                    the step-up page (403, #stepup-continue pc_method=yubikey_cert)
  access-denied     app.<d>/admin for e2e (403, Required group admin_e2e)
  portal-admin      the portal as admin (the Hub link)
  sign-out-confirm  a cross-site GET of auth.<d>/oauth2/sign_out with admin's
                    session (405, #pc-sign-out-confirm; it ends nothing)
  signed-out        https://<d>/signed-out without a session (200, #pc-signed-out)

Pages that need the Hub (needs-stronger, a password sign-in) are checked by
e2e_signin.py at its existing assertions; VPN only by e2e_vpn.py.

Output: page names, ids, counts and URL paths only: never page HTML or
text, never a URL's query, never a cookie or a setup link (masked, and
redacted from failure messages). No trace, no HAR, no HTML dump (e2e_login's
shot() is switched off here). Screenshots: $E2E_ARTIFACTS/pages/.
Environment: E2E_DOMAIN, E2E_USER, E2E_ARTIFACTS, E2E_IGNORE_HTTPS_ERRORS=1
(the WebKit contexts only: WebKit doesn't read Chromium's NSS trust store;
Chromium's contexts always verify), NODE_EXTRA_CA_CERTS.
"""
from __future__ import annotations

import base64
import hashlib
import os
import sys
import time
import traceback
import urllib.parse

from playwright.sync_api import Error as PWError
from playwright.sync_api import Page, sync_playwright

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e_login as base  # noqa: E402  (Authenticator, setup_link_signin, mint_setup_link)
import pagecheck  # noqa: E402
import scenarios  # noqa: E402  (E2E_SCENARIOS: single-scenario reruns)

# passkey_flow's screenshots write each page's HTML next to them: none here.
base.shot = lambda page, name: None

DOMAIN = base.DOMAIN
PORTAL, APP, MTLS, AUTH = base.PORTAL, base.APP, base.MTLS, base.AUTH
PERSON = os.environ.get("E2E_USER", "e2e")
DENIED_PATH, DENIED_GROUP = "/admin", "admin_e2e"  # e2e-users-groups-setup-links-policy.sh's path_groups
TIMEOUT_MS = base.TIMEOUT_MS
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "group-gate", "assets")

results: list[tuple[str, bool, str]] = []
SESSIONS: dict = {}  # who -> the context's cookies (in memory only)


def signin_csp() -> str:
    """group-gate's sign-in CSP: group-gate/src/pages.rs `signin_csp()`,
    whose one style source is the sha256 (standard base64) of PAGE_CSS =
    assets/portcullis-tokens.css + assets/portcullis-base.css (include_str!,
    concatenated): the same bytes read from the checkout the image was
    built from."""
    css = b""
    for f in ("portcullis-tokens.css", "portcullis-base.css"):
        with open(os.path.join(ASSETS, f), "rb") as fh:
            css += fh.read()
    h = base64.b64encode(hashlib.sha256(css).digest()).decode()
    return (f"default-src 'none'; style-src 'sha256-{h}'; img-src data:; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none'")


def clean(text: str) -> str:
    """A failure message without setup links, query strings or userinfo."""
    return pagecheck.scrub(text)


def check(name: str, fn) -> None:
    if scenarios.skip(name):  # E2E_SCENARIOS (tests/e2e/scenarios.py)
        return
    try:
        fn()
        results.append((name, True, ""))
        print(f"PASS: {name}", flush=True)
    except Exception as e:  # noqa: BLE001
        results.append((name, False, clean(f"{type(e).__name__}: {e}")[:600]))
        print(clean(f"FAIL: {name}: {e}")[:600], flush=True)
        print(clean(traceback.format_exc()), flush=True)


def needs(*who: str) -> None:
    missing = [w for w in who if w not in SESSIONS]
    assert not missing, f"needs the session of {', '.join(missing)} (setup failed)"


def where(page: Page) -> str:
    """The page's URL without its query (never printed with one)."""
    return clean(page.url)


def sign_in(browser, who: str) -> None:
    """who's new setup link in Chromium: the key, the step-up, the portal;
    then the session's cookies kept in memory."""
    ctx = browser.new_context()
    ctx.set_default_timeout(TIMEOUT_MS)
    ctx.on("page", lambda p: p.on("dialog", lambda d: d.accept(d.default_value)))
    try:
        page = ctx.new_page()
        base.Authenticator(page)
        base.setup_link_signin(page, base.mint_setup_link(who, "portal"), who=who,
                               mint=lambda: base.mint_setup_link(who, "portal"),
                               until=PORTAL, label=f"pages-{who}", expect_stepups=1)
        SESSIONS[who] = ctx.storage_state()["cookies"]
        if who == PERSON:  # after the session is kept: a failure here fails setup, not the matrix
            denied_facts(ctx)
    finally:
        ctx.close()


def denied_facts(ctx) -> None:
    """Access Denied as the gate answers it (the request API: the raw
    headers and bytes, no decoding)."""
    r = ctx.request.get(APP + DENIED_PATH, max_redirects=0, headers={"Accept-Encoding": "identity"})
    assert r.status == 403, f"app.<d>{DENIED_PATH} for {PERSON}: HTTP {r.status}"
    h = r.headers
    want = signin_csp()
    assert h.get("content-security-policy") == want, \
        f"Access Denied CSP {h.get('content-security-policy')!r}, want the sign-in CSP {want!r}"
    body = r.body()
    assert body.endswith(b"</html>"), f"Access Denied body ends with {body[-40:]!r}"
    assert "content-length" in h, "Access Denied has no Content-Length"
    assert len(body) == int(h["content-length"]), f"body {len(body)} bytes, Content-Length {h['content-length']}"
    text = body.decode("utf-8")
    assert "Access Denied" in text, "no \"Access Denied\" on the page"
    assert f"<code>{DENIED_GROUP}</code>" in text, f"no <code>{DENIED_GROUP}</code> on the page"


def as_who(ctx, who: str | None) -> None:
    ctx.clear_cookies()
    if who:
        ctx.add_cookies(SESSIONS[who])


def one(ctx, problems: list, name: str, open_, want_status: int, facts) -> None:
    """A new page: open_(page) → the response; its status, then
    check_page(gate=True), then facts(page) → a list of problems."""
    page = ctx.new_page()
    try:
        resp = open_(page)
        status = resp.status if resp else 0
        found = []
        if status != want_status:
            found.append(f"HTTP {status} at {where(page)}, want {want_status}")
        else:
            try:
                pagecheck.check_page(page, f"gate-{name}", gate=True,
                                     expect_status=None if want_status == 200 else want_status)
            except AssertionError as e:
                found.append(clean(str(e)))
            found += facts(page)
        for f in found:
            problems.append(f"{name}: {f}")
        print(f"  {'FAIL' if found else 'ok'} {name}" + (f": {'; '.join(found)}" if found else ""), flush=True)
    except PWError as e:
        problems.append(f"{name}: {clean(f'{type(e).__name__}: {e}')[:300]}")
    finally:
        page.close()


def goto(url: str):
    return lambda page: page.goto(url, wait_until="domcontentloaded")


def portal_facts(who: str, admin: bool):
    def facts(page: Page) -> list:
        out = []
        if page.title() != f"Apps · {DOMAIN}":
            out.append(f"title {page.title()!r}")
        b = page.locator("header.pc-top .pc-who b")
        if b.count() != 1 or b.inner_text() != who:
            out.append(f"site bar user: {b.count()} <b>, want {who!r}")
        if page.locator("header.pc-top form[method=post][enctype='text/plain'] #pn-sign-out").count() != 1:
            out.append("no POST Sign out in the site bar")
        hub = page.locator("header.pc-top a[data-site=hub]").count()
        if hub != (1 if admin else 0):
            out.append(f"{hub} Hub link(s) in the site bar")
        return out
    return facts


def stepup_facts(page: Page) -> list:
    c = page.locator("#stepup-continue")
    if c.count() != 1:
        return [f"{c.count()} #stepup-continue"]
    if "pc_method=yubikey_cert" not in (c.get_attribute("href") or ""):
        return ["#stepup-continue doesn't ask for pc_method=yubikey_cert"]
    return []


def denied_page_facts(page: Page) -> list:
    out = []
    if "Access Denied" not in page.inner_text("body"):
        out.append("no \"Access Denied\"")
    codes = [t.strip() for t in page.locator("code").all_inner_texts()]
    if DENIED_GROUP not in codes:
        out.append(f"code elements {codes}, want {DENIED_GROUP!r}")
    return out


def has(sel: str):
    return lambda page: [] if page.locator(sel).count() == 1 else [f"{page.locator(sel).count()} {sel}"]


def cross_site_signout(page: Page):
    """A link on another site (about:blank) to the endpoint: a cross-site
    GET, as e2e_signin.py's site_bar_sign_out makes it."""
    page.set_content(f'<a id="x" href="{AUTH}/oauth2/sign_out?rd={urllib.parse.quote(PORTAL)}">x</a>')
    with page.expect_navigation(wait_until="domcontentloaded") as nav:
        page.click("#x")
    return nav.value


def one_context(ctx) -> None:
    needs("admin", PERSON)
    ctx.set_default_timeout(TIMEOUT_MS)
    problems: list = []
    as_who(ctx, PERSON)
    one(ctx, problems, "portal-person", goto(PORTAL), 200, portal_facts(PERSON, admin=False))
    one(ctx, problems, "step-up", goto(MTLS + "/"), 403, stepup_facts)
    one(ctx, problems, "access-denied", goto(APP + DENIED_PATH), 403, denied_page_facts)
    as_who(ctx, "admin")
    one(ctx, problems, "portal-admin", goto(PORTAL), 200, portal_facts("admin", admin=True))
    one(ctx, problems, "sign-out-confirm", cross_site_signout, 405, has("#pc-sign-out-confirm"))
    as_who(ctx, None)
    one(ctx, problems, "signed-out", goto(PORTAL + "signed-out"), 200, has("#pc-signed-out"))
    assert not problems, f"{len(problems)} problem(s): " + " | ".join(problems)


def main(pw) -> int:
    def setup():
        browser = pw.chromium.launch(args=["--disable-features=WebAuthenticationConditionalUI"])
        errors = []
        try:
            for who in ("admin", PERSON):
                try:  # the other person still signs in
                    sign_in(browser, who)
                except Exception as e:  # noqa: BLE001
                    errors.append(f"{who}: {type(e).__name__}: {e}")
        finally:
            browser.close()
        assert not errors, " | ".join(errors)
    check(f"setup: admin and {PERSON} signed in from new setup links (Chromium); Access Denied's CSP, "
          "length and body", setup)

    # Chromium verifies certificates (it trusts core's CA through the job's
    # NSS database); only WebKit, which doesn't read it, may ignore
    # certificate errors, and only with E2E_IGNORE_HTTPS_ERRORS=1. The
    # explicit ignore_https_errors overrides matrix's environment default.
    webkit_ignore = os.environ.get("E2E_IGNORE_HTTPS_ERRORS") == "1"
    for engines, ignore in ((("chromium",), False), (("webkit",), webkit_ignore)):
        try:
            for engine, (w, _h), scheme, ctx in pagecheck.matrix(pw, engines=engines,
                                                                  ignore_https_errors=ignore):
                check(f"gate_pages: {engine} {w} {scheme}: the six gate pages",
                      lambda: one_context(ctx))
        except Exception as e:  # noqa: BLE001  (a browser that doesn't start)
            results.append((f"gate_pages: the {engines[0]} matrix", False,
                            clean(f"{type(e).__name__}: {e}")))
            print(clean(f"FAIL: gate_pages: the {engines[0]} matrix: {type(e).__name__}: {e}"),
                  flush=True)

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write("### Gate page matrix (e2e_gate_pages)\n\n")
            for name, ok, _ in results:
                f.write(f"- {'✅' if ok else '❌'} {':'.join(name.split(':')[:2])}\n")
    for name, _, err in failed:
        print(f"  FAIL {name}: {err}")
    return 1 if failed else 0


if __name__ == "__main__":
    started = time.time()
    with sync_playwright() as pw_:
        code_ = main(pw_)
    print(f"({time.time() - started:.0f} s)")
    sys.exit(code_)
