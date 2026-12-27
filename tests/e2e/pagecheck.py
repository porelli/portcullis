#!/usr/bin/env python3
"""Page quality checks for e2e tests: responsive layout, accessibility, CSP.

Provides matrix() (a context generator for every engine x viewport x scheme)
and check_page() (layout / accessibility / CSP / gate-mode static assertions).
"""
from __future__ import annotations

import os
import re
import weakref
from typing import Iterator

from playwright.sync_api import Browser, BrowserContext, Page

VIEWPORTS = [(390, 844), (1440, 900)]
SCHEMES = ["dark", "light"]


def scrub(text: str) -> str:
    """Scrub one-time tokens and secrets from browser console/error messages.

    Removes:
      - Userinfo from absolute URLs (https://u:pw@host/path → https://host/path)
      - Query strings and fragments from absolute URLs (https://host/path?x#y → https://host/path)
      - Query strings and fragments from relative URLs (/path?x#y → /path)
      - Query strings with no leading / (?k=v → empty)
      - Path segments after /invite/ or %2Finvite%2F (/invite/<token> → /invite/<redacted>)

    Returns the scrubbed text.
    """
    # Remove userinfo from absolute URLs
    text = re.sub(r'(https?://)([^@\s]+@)([^\s]+)', r'\1\3', text)
    # Remove query strings and fragments from absolute URLs
    text = re.sub(r'(https?://[^\s?#]+)[?#]\S*', r'\1', text)
    # Remove query strings and fragments from relative URLs
    text = re.sub(r'(/[^\s?#]*)[?#]\S*', r'\1', text)
    # Remove bare query strings (no leading /)
    text = re.sub(r'(?<!\S)\?[^\s]+', '', text)
    # Redact tokens in /invite/ paths (case-insensitive, including percent-encoded)
    text = re.sub(r'(?i)(invite)(/|%2F)[^\s/]+', r'\1\2<redacted>', text)
    return text


def matrix(pw, engines=("chromium", "webkit"), **ctx_args):
    """Yield (engine, (w, h), scheme, context) for every combination.

    pw: sync Playwright instance (from sync_playwright()).
    engines: tuple of browser type names to test.
    ctx_args: passed to browser.new_context() (e.g., extra_http_headers).

    Contexts get viewport=(w, h), color_scheme=scheme, and ignore_https_errors
    from E2E_IGNORE_HTTPS_ERRORS=1. Never starts tracing or HAR recording.

    Usage:
        with sync_playwright() as pw:
            for engine, (w, h), scheme, ctx in matrix(pw):
                page = ctx.new_page()
                # ... test with page
                page.close()
    """
    ignore_https = os.environ.get("E2E_IGNORE_HTTPS_ERRORS") == "1"

    # A launch or context error propagates: a matrix that silently yields
    # nothing would pass every check vacuously.
    for engine_name in engines:
        browser = getattr(pw, engine_name).launch()
        try:
            for w, h in VIEWPORTS:
                for scheme in SCHEMES:
                    # Defaults first; explicit ctx_args override them.
                    context_kwargs = {
                        "viewport": {"width": w, "height": h},
                        "color_scheme": scheme,
                        "ignore_https_errors": ignore_https,
                    }
                    context_kwargs.update(ctx_args)
                    context = browser.new_context(**context_kwargs)
                    # Every page opened from this context listens from creation.
                    context.on("page", _install_console_listener)
                    try:
                        yield engine_name, (w, h), scheme, context
                    finally:
                        context.close()
        finally:
            browser.close()


def _own_status_message(text: str, source: str | None, own_url: str, status: int) -> bool:
    """Whether a recorded console message is the browser's note that the
    page's own document answered `status` ("Failed to load resource: the
    server responded with a status of <status> …" with that message's URL
    = the page's URL; both scrubbed, so no query or fragment)."""
    return (bool(source) and source == own_url
            and re.match(rf"Failed to load resource: the server responded with a status of {status}\b", text) is not None)


def check_page(page: Page, name: str, *, gate: bool = False, shoot: bool = True,
               expect_status: int | None = None) -> None:
    """Assert page quality: responsive, accessible, CSP-compliant, optionally static.

    Raises AssertionError with a short reason (never page HTML or query strings):
      - No horizontal scroll (documentElement.scrollWidth <= innerWidth)
      - At width <= 640: every visible a.pc-btn, button, input:not([type=hidden]),
        .pc-nav a, .pc-option is >= 44 px tall (bounding box height)
      - No console error and no message containing 'Content Security Policy' since
        the page was opened (matrix's contexts attach the listener at page creation;
        other pages get it on their first check_page call)
      - gate=True: no <script> element and no element with a style attribute

    shoot=True: full-page screenshot to E2E_ARTIFACTS/pages/<name>-<engine>-<w>-<scheme>.png
    shoot=False: for pages showing secrets (e.g., Keycloak authenticator setup)

    expect_status: the page's own document answers this status (e.g. 400 for
    Keycloak's error page): the browser's console note "Failed to load
    resource: … status of <expect_status>" is ignored when its URL (the
    message's location) is the page's own URL; any other message, another
    status or another URL still fails. A message without a URL is kept.

    name: filename stem (no extension, no slashes)
    """
    # Validate name
    if not re.fullmatch(r"[a-z0-9-]+", name):
        raise AssertionError(f"Invalid name: {name!r} (must be [a-z0-9-]+)")

    # Install console/CSP listener (idempotent)
    _install_console_listener(page)

    # Check 1: No horizontal scroll
    scroll_width = page.evaluate("window.innerWidth")
    doc_scroll_width = page.evaluate("document.documentElement.scrollWidth")
    if doc_scroll_width > scroll_width:
        raise AssertionError(
            f"{name}: horizontal scroll detected "
            f"(documentElement.scrollWidth {doc_scroll_width} > innerWidth {scroll_width})"
        )

    # Check 2: 44px minimum touch target height for interactive elements (mobile only)
    viewport = page.viewport_size
    if viewport and viewport["width"] <= 640:
        selectors = [
            "a.pc-btn",
            "button",
            "input:not([type=hidden])",
            ".pc-nav a",
            ".pc-option",
        ]
        for selector in selectors:
            elements = page.locator(selector).all()
            for i, el in enumerate(elements):
                box = el.bounding_box()
                # Only check visible elements (box exists and has non-zero size)
                if box and box["width"] > 0 and box["height"] > 0:
                    if box["height"] < 44:
                        # Get tag/class info for the error message
                        tag = el.evaluate("el => el.tagName.toLowerCase()")
                        class_attr = el.get_attribute("class") or ""
                        raise AssertionError(
                            f"{name}: {selector}[{i}] (<{tag} class='{class_attr}'>) "
                            f"is {box['height']:.1f}px tall, need >= 44px"
                        )

    # Check 3: No console errors or CSP violations
    console_errors = getattr(page, "_console_errors", [])
    if console_errors and expect_status is not None:
        sources = getattr(page, "_console_sources", [])
        if len(sources) == len(console_errors):  # else nothing is known about the URLs: keep all
            own = scrub(getattr(page, "url", "") or "")
            console_errors = [e for e, src in zip(console_errors, sources)
                              if not _own_status_message(e, src, own, expect_status)]
    if console_errors:
        if not shoot:
            # For pages with secrets, report only category + count, never text
            csp_count = sum(1 for e in console_errors if "Content Security Policy" in e)
            if csp_count > 0:
                raise AssertionError(f"{name}: CSP violation ({csp_count} message(s))")
            else:
                raise AssertionError(f"{name}: console error or page error ({len(console_errors)} message(s))")
        else:
            # Report first error only, truncate if too long
            first = console_errors[0]
            msg = first[:200] + "..." if len(first) > 200 else first
            raise AssertionError(f"{name}: console error or CSP violation: {msg}")

    # Check 4 (gate mode): no script elements, no style attributes
    if gate:
        script_count = page.locator("script").count()
        if script_count > 0:
            raise AssertionError(f"{name}: gate mode forbids <script> ({script_count} found)")

        styled = page.locator("[style]").first
        if styled.count() > 0:
            tag = styled.evaluate("el => el.tagName.toLowerCase()")
            raise AssertionError(f"{name}: gate mode forbids style attributes (found on <{tag}>)")

    # Screenshot
    if shoot:
        artifacts_dir = os.environ.get("E2E_ARTIFACTS", "e2e-artifacts")

        # Handle None viewport_size or browser gracefully
        if viewport is None:
            raise AssertionError(f"{name}: page.viewport_size is None")
        if page.context.browser is None:
            raise AssertionError(f"{name}: page.context.browser is None")

        engine = page.context.browser.browser_type.name
        w, h = viewport["width"], viewport["height"]
        scheme = page.evaluate("window.matchMedia('(prefers-color-scheme: dark)').matches") and "dark" or "light"
        filename = f"{name}-{engine}-{w}-{scheme}.png"
        pages_dir = os.path.join(artifacts_dir, "pages")
        os.makedirs(pages_dir, exist_ok=True)
        page.screenshot(path=os.path.join(pages_dir, filename), full_page=True)


def _install_console_listener(page: Page) -> None:
    """Install console and pageerror listeners on a page (idempotent)."""
    # Return early if already installed
    if hasattr(page, "_console_errors"):
        return

    errors: list[str] = []
    # Each message's URL (its location, scrubbed; None when unknown), at the
    # same index: check_page's expect_status compares it with the page's.
    sources: list = []
    setattr(page, "_console_errors", errors)
    setattr(page, "_console_sources", sources)

    def on_console(msg):
        # Record error-level messages and any message mentioning CSP (scrubbed)
        text = msg.text
        if msg.type == "error" or "Content Security Policy" in text:
            errors.append(scrub(text))
            try:
                url = (getattr(msg, "location", None) or {}).get("url") or None
            except Exception:  # noqa: BLE001  (a location that can't be read: unknown)
                url = None
            sources.append(scrub(url) if url else None)

    def on_pageerror(err):
        errors.append(scrub(str(err)))
        sources.append(None)

    page.on("console", on_console)
    page.on("pageerror", on_pageerror)
