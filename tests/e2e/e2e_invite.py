#!/usr/bin/env python3
"""Setup-link check against any running Portcullis (CI or a live server).

  python3 tests/e2e/e2e_invite.py <setup-link> <landing-url> [--reinvite-cmd CMD [--replaced]] [--expect-amr AMR]
  python3 tests/e2e/e2e_invite.py <setup-link> <landing-url> --engine webkit
  python3 tests/e2e/e2e_invite.py <setup-link> <landing-url> --pages

Get the link on the server with `./portcullis invite <user> --to <hub|portal|URL>`
(use a throwaway user: the link registers a NEW passkey for it). With a
Playwright Chromium and a CDP virtual authenticator (the default,
`--engine chromium`) it proves, and exits 1 otherwise:

  1. the link page names the user; one click → passkey registration →
     group-gate's step-up page (a setup-link session, amr inv, meets no
     sign-in template, contract §5) → Continue → one touch of the new key →
     the landing URL, with no password field and no needs-stronger page;
  2. the token oauth2-proxy holds has a passkey method in its amr (spk, dpk
     or hwk, whichever kind Keycloak classified the key as);
  3. the link is single use;
  4. a second login in a fresh browser with the same key is ONE passkey
     assertion, no password, straight to the landing URL;
  5. the identity provider cannot be used without a redeemed link
     (/oauth2/start?kc_idp_hint=portcullis-invite ends on enroll's error page);
  6. with --reinvite-cmd (a command printing `portcullis invite <same user>
     --json`, run AFTER the first link was used, e.g.
     "ssh host ./portcullis/portcullis invite u --json"): the lost-key
     recovery — a second link registers a NEW authenticator for the same
     user and lands; then the new key signs in with one touch, and the first
     key still does too — or, with --replaced (the command used
     --replace-keys), no longer does.

`--engine webkit` (WebKit has no CDP virtual authenticator) proves the
form-action redirect chain and stops: the link page passes check_page, one
click on #invite-continue reaches Keycloak's passkey registration page
(#registerWebAuthn, on https://auth.<domain>/), and no console message from
the first page on mentions "Content Security Policy" or "form-action". The
link is then used up: don't reuse it.

`--pages` (plan 10c): the invite page matrix (tests/e2e/pagecheck.py), in
Chromium and WebKit at 390 and 1440 px, dark and light: the link's landing
(page.goto only, never a POST, so the link stays unused) as invite-landing,
and an unknown token (/invite/ + 43 x, a 404) as invite-404. The Chromium
contexts always verify certificates; the WebKit ones ignore certificate
errors only with E2E_IGNORE_HTTPS_ERRORS=1 (as e2e_gate_pages.py does).
Then 60 /invite/_assets/ GETs back to back (twelve of each file) must all
answer 200, in under 4 s: the files are on the general rate limit, not rate-limit-auth.

Every run records each request's URL and headers in memory only (no trace,
no HAR) and asserts that every /invite/_assets/ request carries no Referer,
answers 200 and has no token in its URL. Nothing it prints carries the
link's token (every line goes through pagecheck.scrub, and a line, a
captured console message or a failure that still carries it fails the run).

Requirements: pip install -r tests/e2e/requirements.txt && playwright install chromium webkit
Set E2E_IGNORE_HTTPS_ERRORS=1 for ACME staging / an untrusted CA.
"""
from __future__ import annotations

import base64
import json
import os
import re
import sys
import time
import traceback
from urllib.parse import urlsplit

from playwright.sync_api import Error as PWError
from playwright.sync_api import Page, sync_playwright

import shlex
import subprocess

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pagecheck  # noqa: E402  (matrix, check_page, scrub)

LINK, LANDING = sys.argv[1], sys.argv[2]
_opts = sys.argv[3:]
REINVITE = shlex.split(_opts[_opts.index("--reinvite-cmd") + 1]) if "--reinvite-cmd" in _opts else None
REPLACED = "--replaced" in _opts
# --expect-amr <amr> (CI: hwk, its fixture makes the virtual key a security
# key): the token's passkey methods must be exactly that one. Without it (a
# live server, any authenticator) any passkey method will do.
EXPECT_AMR = _opts[_opts.index("--expect-amr") + 1] if "--expect-amr" in _opts else None
ENGINE = _opts[_opts.index("--engine") + 1] if "--engine" in _opts else "chromium"
PAGES = "--pages" in _opts
CLICKS: list[str] = []  # every selector drive() clicked, in order
IGNORE_HTTPS = os.environ.get("E2E_IGNORE_HTTPS_ERRORS") == "1"
failures: list[str] = []

# The link is never printed: a malformed argument is refused without it.
_link = urlsplit(LINK)
_m = re.fullmatch(r"/invite/([A-Za-z0-9_-]+)", _link.path)
if _link.scheme != "https" or not _link.hostname or "." not in _link.hostname or not _m:
    print("FAIL: the first argument is not a setup link (https://enroll.<domain>/invite/<token>)", flush=True)
    sys.exit(2)
if ENGINE not in ("chromium", "webkit"):
    print(f"FAIL: --engine {ENGINE!r}: chromium or webkit", flush=True)
    sys.exit(2)
SECRETS: list[str] = [_m.group(1)]  # every setup-link token this run holds
DOMAIN = _link.hostname.split(".", 1)[1]
AUTH = f"https://auth.{DOMAIN}"
ENROLL = f"{_link.scheme}://{_link.netloc}"
UNKNOWN = f"{ENROLL}/invite/{'x' * 43}"  # a token-shaped name no link has


def leaks(text: str) -> bool:
    return any(s and s in text for s in SECRETS)


def say(text: str) -> None:
    """Print one line, scrubbed; a line that still carries a token is
    redacted and fails the run."""
    text = pagecheck.scrub(text)
    if leaks(text):
        for s in SECRETS:
            text = text.replace(s, "<token>")
        failures.append("an output line carried a setup-link token")
    print(text, flush=True)


def expect(ok: bool, what: str) -> None:
    say(("PASS: " if ok else "FAIL: ") + what)
    if not ok:
        failures.append(pagecheck.scrub(what))


class Recorder:
    """A context's requests (URLs and headers, in memory only) and its
    pages' console messages (raw text, in memory only, never printed)."""

    def __init__(self, ctx) -> None:
        self.requests: list = []
        self.checked = 0
        self.console: list[str] = []
        # The URL of the page each console message came from (same index).
        self.console_from: list[str] = []
        ctx.on("request", self.requests.append)
        ctx.on("page", self.watch)

    def watch(self, page: Page) -> None:
        if getattr(page, "_e2e_invite_watched", False):
            return
        setattr(page, "_e2e_invite_watched", True)
        page.on("console", lambda m: self.note(page, m.text))
        page.on("pageerror", lambda e: self.note(page, str(e)))

    def note(self, page: Page, text: str) -> None:
        self.console.append(text)
        self.console_from.append(page.url)

    def assets(self, label: str, want_css: bool = True) -> None:
        """Every /invite/_assets/ request since the last call: no Referer
        (except font files from the font stylesheet per R12), 200, no token in
        its URL. want_css: the three stylesheets were among them (the page
        loaded its styles at all)."""
        new, self.checked = self.requests[self.checked:], len(self.requests)
        problems, names = [], set()
        for r in new:
            u = urlsplit(r.url)
            if u.hostname != _link.hostname or not u.path.startswith("/invite/_assets/"):
                continue
            name = "<a token-bearing URL>" if leaks(r.url) else u.path[len("/invite/_assets/"):]
            names.add(name)
            if leaks(r.url):
                problems.append(f"{name}: the URL carries the token")
            try:
                referer = r.all_headers().get("referer", "")
                if referer:
                    # R12: font files (fonts/*.woff2) may carry a Referer only if it
                    # equals exactly the font stylesheet URL; every other asset must
                    # have no Referer.
                    is_font = name.startswith("fonts/") and name.endswith(".woff2")
                    allowed_font_referer = f"https://enroll.{DOMAIN}/invite/_assets/fonts/portcullis-fonts.css"
                    if is_font and referer == allowed_font_referer:
                        pass  # allowed
                    elif is_font:
                        if "/invite/" in referer and not referer.startswith(allowed_font_referer):
                            problems.append(f"{name}: sent a Referer (page URL, not the font stylesheet)")
                        else:
                            problems.append(f"{name}: sent a Referer (not the font stylesheet)")
                    else:
                        problems.append(f"{name}: sent a Referer")
            except PWError:
                problems.append(f"{name}: its headers can't be read")
            # Fail closed: a response that can't be read or never came (a
            # request a navigation cut short included) is not a 200. The
            # checks run while the page that made the requests is current.
            try:
                resp = r.response()
            except PWError:
                problems.append(f"{name}: its response can't be read, want 200")
                continue
            if resp is None:
                problems.append(f"{name}: no response (failed or cut short), want 200")
            elif resp.status != 200:
                problems.append(f"{name}: HTTP {resp.status}, want 200")
        if want_css:
            for css in ("portcullis-tokens.css", "portcullis-base.css", "fonts/portcullis-fonts.css"):
                if css not in names:
                    problems.append(f"{css} not requested")
        expect(not problems, f"{label}: {len(names)} /invite/_assets/ file(s), all 200, no token in a URL, "
               f"no Referer (fonts may carry the stylesheet Referer per R12)"
               + (f" ({'; '.join(problems)})" if problems else ""))

    def no_token_in_console(self, label: str) -> None:
        expect(not any(leaks(t) for t in self.console), f"{label}: no console message carries the token")


def browser_page(pw, creds=None):
    b = pw.chromium.launch(args=["--disable-features=WebAuthenticationConditionalUI"])
    ctx = b.new_context(ignore_https_errors=IGNORE_HTTPS)
    ctx.set_default_timeout(30_000)
    rec = Recorder(ctx)
    page = ctx.new_page()
    rec.watch(page)
    # Like a user pressing OK: keep the default (a stock Keycloak theme
    # asks for the passkey label; Portcullis' theme does not ask at all).
    page.on("dialog", lambda d: d.accept(d.default_value))
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable", {"enableUI": False})
    aid = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "usb", "hasResidentKey": True, "hasUserVerification": True,
        "isUserVerified": True, "automaticPresenceSimulation": True}})["authenticatorId"]
    counts = {"registered": 0, "asserted": 0}
    cdp.on("WebAuthn.credentialAdded", lambda _e: counts.__setitem__("registered", counts["registered"] + 1))
    cdp.on("WebAuthn.credentialAsserted", lambda _e: counts.__setitem__("asserted", counts["asserted"] + 1))
    # A copied credential must never go back in its signature counter.
    for c in creds or []:
        cdp.send("WebAuthn.addCredential", {"authenticatorId": aid, "credential": dict(c, signCount=c.get("signCount", 0) + int(time.time()) - 1_700_000_000)})
    return b, page, cdp, aid, counts, rec


def one_touch_login(pw, creds, label: str, expect_ok: bool = True) -> None:
    b, page, _cdp, _aid, counts, _rec = browser_page(pw, creds)
    page.goto(LANDING, wait_until="domcontentloaded")
    reached, prompts = drive(page)
    if expect_ok:
        expect(reached and prompts == 0 and counts == {"registered": 0, "asserted": 1},
               f"{label}: one passkey touch ({counts})")
    else:
        expect(not reached and prompts == 0, f"{label}: refused (reached={reached})")
    b.close()


def drive(page: Page) -> tuple[bool, int]:
    """Click through until LANDING (group-gate's step-up page included);
    returns (reached, password prompts seen). A needs-stronger page fails."""
    deadline = time.time() + 90
    while time.time() < deadline:
        page.wait_for_load_state("networkidle")
        pw = page.locator("input[type=password]")
        if pw.count() and pw.first.is_visible():
            say(f"      password field at {page.url.split('?')[0]}")
            return False, 1
        if page.locator("#needs-stronger, #present-certificate").count():
            say(f"      group-gate refused at {page.url.split('?')[0]}: {page.locator('body').inner_text()[:200]!r}")
            return False, 0
        if page.url.startswith(LANDING) and not page.locator("#stepup-continue").count():
            return True, 0
        for sel in ("#invite-continue", "#registerWebAuthn", "#authenticateWebAuthnButton", "#stepup-continue"):
            if page.locator(sel).is_visible():
                # Each click is one user action: wait until it has left the
                # page (up to 15 s) before looking again, so a slow form
                # submit is never answered with a second click (a second
                # passkey assertion the person didn't make).
                url = page.url
                say(f"      click {sel} at {url.split('?')[0]}")
                CLICKS.append(sel)
                page.click(sel)
                try:
                    page.wait_for_url(lambda u, url=url: u != url, timeout=15_000)
                except PWError:
                    pass
                page.wait_for_timeout(500)
                break
        else:
            if page.locator("#kc-try-again, .error").count():
                say(f"      error page at {page.url.split('?')[0]}: {page.locator('body').inner_text()[:200]!r}")
                return False, 0
            page.wait_for_timeout(500)
    return False, 0


def token_claims(page: Page) -> dict:
    r = page.request.get(f"{AUTH}/oauth2/auth")
    t = r.headers.get("x-auth-request-access-token", "")
    if not t:
        return {}
    p = t.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def full_flow(pw) -> None:
    """Chromium, the whole setup (points 1–6 above)."""
    b, page, cdp, aid, counts, rec = browser_page(pw)
    page.goto(LINK, wait_until="domcontentloaded")
    expect("Set up your passkey" in page.content(), "the setup link shows the setup page")
    page.wait_for_load_state("networkidle")
    rec.assets("the setup page")
    reached, prompts = drive(page)
    expect(reached and prompts == 0, f"setup link → passkey registration → {LANDING}, no password")
    expect(counts == {"registered": 1, "asserted": 1}, f"one registration, one step-up touch ({counts})")
    c = token_claims(page)
    passkey_amr = {"spk", "dpk", "hwk"} & set(c.get("amr") or [])
    if EXPECT_AMR:
        expect(passkey_amr == {EXPECT_AMR}, f"token amr's passkey method is exactly {EXPECT_AMR}: {c.get('amr')}")
    else:
        expect(bool(passkey_amr), f"token amr has a passkey method: {c.get('amr')}")
    creds = cdp.send("WebAuthn.getCredentials", {"authenticatorId": aid})["credentials"]
    resp = page.goto(LINK, wait_until="domcontentloaded")
    expect(bool(resp) and resp.status == 404, "the link works once")
    page.wait_for_load_state("networkidle")
    rec.assets("the used link's page", want_css=False)
    rec.no_token_in_console("the setup")
    b.close()

    one_touch_login(pw, creds, "second login in a fresh browser")

    b, page, cdp, aid, counts, rec = browser_page(pw)
    page.goto(f"{AUTH}/oauth2/start?rd={LANDING}&kc_idp_hint=portcullis-invite&prompt=login", wait_until="domcontentloaded")
    page.wait_for_load_state("networkidle")
    expect(page.url.startswith(f"https://enroll.{DOMAIN}/invite/") and "invalid, expired or already used" in page.content(),
           "the invite identity provider refuses a browser without a redeemed link")
    rec.assets("the identity provider's refusal", want_css=False)
    b.close()

    if REINVITE:
        out = subprocess.run(REINVITE, check=True, capture_output=True, text=True).stdout
        link2 = json.loads(out.strip().splitlines()[-1])["url"]
        SECRETS.append(urlsplit(link2).path.rsplit("/", 1)[-1])
        b, page, cdp, aid, counts, rec = browser_page(pw)  # a NEW authenticator
        page.goto(link2, wait_until="domcontentloaded")
        page.wait_for_load_state("networkidle")
        rec.assets("the second setup page")
        CLICKS.clear()
        reached, prompts = drive(page)
        # One step-up and one passkey click: the person acted once.
        expect(CLICKS.count("#stepup-continue") == 1 and CLICKS.count("#authenticateWebAuthnButton") == 1,
               f"re-invite: one step-up click and one passkey click ({CLICKS})")
        # One touch either way. With a spare key the account holds two
        # passkeys, so Keycloak's step-up lists both in allowCredentials and
        # Chromium first probes the list silently (a user-presence-free
        # assertion per entry, which CDP also reports as credentialAsserted;
        # measured: own only = 1 event, own + another = 2). With
        # --replace-keys the old key is gone: one entry, one event.
        want = {"registered": 1, "asserted": 1 if REPLACED else 2}
        expect(reached and prompts == 0 and counts == want,
               f"re-invite (recovery): a second key registers, steps up and lands ({counts}, want {want})")
        rec.no_token_in_console("the re-invite")
        creds2 = cdp.send("WebAuthn.getCredentials", {"authenticatorId": aid})["credentials"]
        b.close()
        one_touch_login(pw, creds2, "the new key")
        if REPLACED:
            one_touch_login(pw, creds, "the replaced first key", expect_ok=False)
        else:
            one_touch_login(pw, creds, "the first key still works (spare key)")


def webkit_chain(pw) -> None:
    """WebKit, no virtual authenticator: the link page, one click, and the
    form-action redirect chain to Keycloak's passkey registration."""
    b = pw.webkit.launch()
    try:
        ctx = b.new_context(ignore_https_errors=IGNORE_HTTPS)
        ctx.set_default_timeout(30_000)
        rec = Recorder(ctx)
        page = ctx.new_page()
        rec.watch(page)
        resp = page.goto(LINK, wait_until="domcontentloaded")
        expect(bool(resp) and resp.status == 200 and page.locator("#invite-continue").count() == 1,
               "webkit: the setup link shows the setup page (200, #invite-continue)")
        # The page is script-free: its stylesheets and the fonts it uses
        # hold the load event, so "load" covers every asset the check
        # reads (no networkidle: a flake risk in WebKit).
        page.locator("#invite-continue").wait_for(state="visible")
        page.wait_for_load_state("load")
        try:
            # R15: no screenshot here. Playwright's screenshot injects a
            # stylesheet, which WebKit refuses under the page's style-src and
            # logs: that message would fail the console check below. The
            # --pages matrix takes the screenshots (its console check runs
            # before them, in a fresh context per page).
            pagecheck.check_page(page, "invite-chain", gate=True, shoot=False)
            expect(True, "webkit: the setup page passes check_page")
        except AssertionError as e:
            expect(False, f"webkit: the setup page: {e}")
        rec.assets("webkit: the setup page")
        say(f"      click #invite-continue at {page.url}")
        page.click("#invite-continue")
        try:
            page.locator("#registerWebAuthn").wait_for(state="visible", timeout=30_000)
            reached = True
        except PWError:
            reached = False
        expect(reached and page.url.startswith(f"{AUTH}/"),
               f"webkit: #invite-continue → Keycloak's passkey registration on {AUTH}/ "
               f"(at {page.url.split('?')[0]})")
        csp = [(t, u) for t, u in zip(rec.console, rec.console_from)
               if "Content Security Policy" in t or "form-action" in t]
        if csp:
            # Show each matching console message (scrubbed, truncated) and the
            # page URL it came from, so the run tells us which page/directive.
            details = []
            for msg, url in csp:
                scrubbed_msg = pagecheck.scrub(msg)
                truncated = scrubbed_msg if len(scrubbed_msg) <= 300 else scrubbed_msg[:300] + "..."
                details.append(f"  {truncated} (from {pagecheck.scrub(url.split('?')[0])})")
            details_text = "\n".join(details)
            expect(False, f"webkit: no console message about the Content Security Policy or form-action ({len(csp)}):\n{details_text}")
        else:
            expect(True, "webkit: no console message about the Content Security Policy or form-action")
        rec.no_token_in_console("webkit")
    finally:
        b.close()


def pages(pw) -> None:
    """The invite page matrix: the landing (GET only) and an unknown token."""
    def one(ctx, rec: Recorder, label: str, name: str, url: str, want: int, facts) -> None:
        # No pacing (R16 lifted): /invite/_assets/ is on the general rate
        # limit (router enroll-invite-assets, rate-limit@file 50/s burst 100),
        # so only the page itself counts against enroll-invite's
        # rate-limit-auth (10/s, burst 20): one request per page, and each
        # page here (load, checks, screenshot) takes far longer than 100 ms.
        # rec.assets fails on any asset answer but 200, a 429 included.
        page = ctx.new_page()
        try:
            resp = page.goto(url, wait_until="domcontentloaded")
            status = resp.status if resp else 0
            page.wait_for_load_state("load")  # script-free: CSS + used fonts hold it (as webkit_chain)
            problems = [] if status == want else [f"HTTP {status}, want {want}"]
            try:
                pagecheck.check_page(page, name, gate=True, expect_status=None if want == 200 else want)
            except AssertionError as e:
                problems.append(str(e))
            problems += facts(page)
            expect(not problems, f"{label} {name}" + (f": {'; '.join(problems)}" if problems else ""))
            rec.assets(f"{label} {name}")
        except PWError as e:
            expect(False, f"{label} {name}: {type(e).__name__}: {str(e)[:300]}")
        finally:
            page.close()

    def landing_facts(page: Page) -> list:
        out = []
        for sel in ("#invite-continue", "ol.pc-steps"):
            if page.locator(sel).count() != 1:
                out.append(f"{page.locator(sel).count()} {sel}")
        if "Set up your passkey" not in page.content():
            out.append("no \"Set up your passkey\"")
        return out

    def unknown_facts(page: Page) -> list:
        out = []
        if page.locator("div.pc-alert").count() < 1:
            out.append("no div.pc-alert")
        if page.locator("#invite-retry, #invite-continue").count():
            out.append("a #invite-retry or #invite-continue on the 404")
        return out

    for engines, ignore in ((("chromium",), False), (("webkit",), IGNORE_HTTPS)):
        try:
            for engine, (w, h), scheme, ctx in pagecheck.matrix(pw, engines=engines, ignore_https_errors=ignore):
                label = f"pages: {engine} {w} {scheme}:"
                # Each page in a fresh context (an empty cache: the assets
                # answer max-age=3600, so a second page in one context could
                # take its CSS from the memory cache without a request), so
                # each page proves its own asset loads. The first uses the
                # matrix's context, the 404 one made the same way.
                for i, (name, url, want, facts) in enumerate((
                        ("invite-landing", LINK, 200, landing_facts),
                        ("invite-404", UNKNOWN, 404, unknown_facts))):
                    c = ctx if i == 0 else ctx.browser.new_context(
                        viewport={"width": w, "height": h}, color_scheme=scheme, ignore_https_errors=ignore)
                    try:
                        c.set_default_timeout(30_000)
                        rec = Recorder(c)
                        one(c, rec, label, name, url, want, facts)
                        rec.no_token_in_console(f"pages: {engine} {w} {scheme} {name}")
                    finally:
                        if c is not ctx:
                            c.close()
        except PWError as e:  # a browser that doesn't start
            expect(False, f"pages: the {engines[0]} matrix: {type(e).__name__}: {str(e)[:300]}")
    asset_burst(pw)


# enroll/src/assets.rs ASSETS, read from the checkout (k8s_parity.py holds
# the routers to the same list).
_ASSETS_RS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "enroll", "src", "assets.rs")
with open(_ASSETS_RS) as _f:
    ASSET_NAMES = tuple(re.findall(r'name: "([^"]+)"', _f.read()))


def asset_burst(pw) -> None:
    """The asset files are on the general rate limit (enroll-invite-assets,
    rate-limit@file 50/s burst 100), not enroll-invite's rate-limit-auth
    (burst 20, 10/s): 60 back-to-back GETs, twelve of each file, all
    answer 200; and they take under 4 s, so the same burst through
    rate-limit-auth would have run out (20 + 10/s × 4 s = 60). Only asset paths: no
    page request, so enroll's own per-address limiter is never touched."""
    b = pw.chromium.launch()
    try:
        req = b.new_context().request
        expect(len(ASSET_NAMES) == 5, f"asset burst: enroll/src/assets.rs lists {len(ASSET_NAMES)} files, want 5")
        t0 = time.monotonic()
        got = [req.get(f"{ENROLL}/invite/_assets/{n}", max_redirects=0).status for _ in range(12) for n in ASSET_NAMES]
        took = time.monotonic() - t0
        bad = [s for s in got if s != 200]
        expect(not bad, f"asset burst: {len(got)} /invite/_assets/ GETs in a row, all 200 (the general rate limit)"
               + (f" ({len(bad)} answered {sorted(set(bad))})" if bad else ""))
        expect(took < 4.0, f"asset burst: {len(got)} GETs in {took:.1f} s, under 4 s (else the burst proves nothing)")
    except PWError as e:
        expect(False, f"asset burst: {type(e).__name__}: {str(e)[:300]}")
    finally:
        b.close()


try:
    with sync_playwright() as pw_:
        if PAGES:
            pages(pw_)
        elif ENGINE == "webkit":
            webkit_chain(pw_)
        else:
            full_flow(pw_)
except Exception as e:  # noqa: BLE001  (scrubbed: a Playwright error names the URL)
    for line in traceback.format_exc().splitlines():
        say(line)
    expect(False, f"{type(e).__name__}: {str(e).splitlines()[0][:300] if str(e) else ''}")

summary = f"\n{'OK' if not failures else 'FAILED: ' + ', '.join(failures)}"
if leaks(summary):
    summary = "\nFAILED: (the failure list carried a setup-link token; redacted)"
    failures.append("token")
print(summary)
sys.exit(1 if failures else 0)
