#!/usr/bin/env python3
"""Unit tests for tests/e2e/pagecheck.py: URL and token scrubbing."""
import sys
import types
import unittest

# Stub playwright.sync_api before importing pagecheck
pw_module = types.ModuleType("playwright.sync_api")
pw_module.Browser = object
pw_module.BrowserContext = object
pw_module.Page = object
sys.modules["playwright.sync_api"] = pw_module

# Now import pagecheck
sys.path.insert(0, "tests/e2e")
import pagecheck


class FakePage:
    """Minimal fake Page for testing check_page error reporting."""

    def __init__(self, errors=None, shoot_value=True):
        self._console_errors = errors or []
        self._shoot = shoot_value
        self.context = FakeContext()
        self.viewport_size = {"width": 1440, "height": 900}
        self._handlers = {}

    def on(self, event, handler):
        """Register event handler (doesn't fire, just stores)."""
        if event not in self._handlers:
            self._handlers[event] = []
        self._handlers[event].append(handler)

    def evaluate(self, script):
        if "innerWidth" in script:
            return 1440
        if "scrollWidth" in script:
            return 1440
        if "dark" in script:
            return False
        return None

    def locator(self, selector):
        return FakeLocator()

    def screenshot(self, path, full_page=False):
        pass


class FakeContext:
    def __init__(self):
        self.browser = FakeBrowser()


class FakeBrowser:
    def __init__(self):
        self.browser_type = FakeBrowserType()


class FakeBrowserType:
    name = "chromium"


class FakeLocator:
    def all(self):
        return []

    def count(self):
        return 0


class TestPagecheckScrub(unittest.TestCase):
    """Test scrub() removes tokens and secrets from URLs."""

    def test_absolute_url_query_string(self):
        """Query strings are stripped from absolute URLs."""
        text = "Failed to load https://example.com/page?token=secret123"
        scrubbed = pagecheck.scrub(text)
        self.assertEqual(scrubbed, "Failed to load https://example.com/page")
        self.assertNotIn("token", scrubbed)
        self.assertNotIn("secret123", scrubbed)

    def test_absolute_url_fragment(self):
        """Fragments are stripped from absolute URLs."""
        text = "Error at https://example.com/page#token=secret456"
        scrubbed = pagecheck.scrub(text)
        self.assertEqual(scrubbed, "Error at https://example.com/page")
        self.assertNotIn("token", scrubbed)
        self.assertNotIn("secret456", scrubbed)

    def test_relative_url_query_string(self):
        """Query strings are stripped from relative URLs."""
        text = "Navigation to /auth/callback?code=xyz789&state=abc"
        scrubbed = pagecheck.scrub(text)
        self.assertIn("/auth/callback", scrubbed)
        self.assertNotIn("code=", scrubbed)
        self.assertNotIn("xyz789", scrubbed)
        self.assertNotIn("state=", scrubbed)

    def test_invite_path_redacted(self):
        """Path segments after /invite/ are redacted."""
        text = "Loading /invite/abc123def456"
        scrubbed = pagecheck.scrub(text)
        self.assertEqual(scrubbed, "Loading /invite/<redacted>")
        self.assertNotIn("abc123def456", scrubbed)

    def test_multiple_urls(self):
        """Multiple URLs in one message are all scrubbed."""
        text = "Error: https://example.com/a?x=1 and /invite/token123 and /path?y=2"
        scrubbed = pagecheck.scrub(text)
        self.assertIn("https://example.com/a", scrubbed)
        self.assertIn("/invite/<redacted>", scrubbed)
        self.assertIn("/path", scrubbed)
        self.assertNotIn("x=1", scrubbed)
        self.assertNotIn("token123", scrubbed)
        self.assertNotIn("y=2", scrubbed)

    def test_combined_query_and_fragment(self):
        """Both query and fragment are stripped."""
        text = "Failed https://example.com/page?a=b#fragment"
        scrubbed = pagecheck.scrub(text)
        self.assertEqual(scrubbed, "Failed https://example.com/page")


class TestCheckPageShootFalse(unittest.TestCase):
    """Test check_page with shoot=False reports only category + count."""

    def test_shoot_false_csp_violation(self):
        """shoot=False reports CSP violation count, not text."""
        # Errors are scrubbed by the listener before being stored
        errors = [pagecheck.scrub("Content Security Policy violation at /invite/secret123")]
        page = FakePage(errors=errors)
        pagecheck._pages_with_listeners.add(page)

        with self.assertRaises(AssertionError) as cm:
            pagecheck.check_page(page, "test", shoot=False)

        msg = str(cm.exception)
        self.assertIn("CSP violation", msg)
        self.assertIn("1 message", msg)
        self.assertNotIn("/invite/secret123", msg)
        self.assertNotIn("secret123", msg)

    def test_shoot_false_console_error(self):
        """shoot=False reports console error count, not text."""
        # Errors are scrubbed by the listener before being stored
        errors = [pagecheck.scrub("Error loading https://example.com/api?token=xyz789")]
        page = FakePage(errors=errors)
        pagecheck._pages_with_listeners.add(page)

        with self.assertRaises(AssertionError) as cm:
            pagecheck.check_page(page, "test", shoot=False)

        msg = str(cm.exception)
        self.assertIn("console error or page error", msg)
        self.assertIn("1 message", msg)
        self.assertNotIn("token=xyz789", msg)
        self.assertNotIn("xyz789", msg)
        self.assertNotIn("https://", msg)

    def test_shoot_true_includes_scrubbed_text(self):
        """shoot=True includes the scrubbed error text."""
        # Errors are scrubbed by the listener before being stored
        errors = [pagecheck.scrub("Error at /invite/token123")]
        page = FakePage(errors=errors)
        pagecheck._pages_with_listeners.add(page)

        with self.assertRaises(AssertionError) as cm:
            pagecheck.check_page(page, "test", shoot=True)

        msg = str(cm.exception)
        self.assertIn("/invite/<redacted>", msg)
        self.assertNotIn("token123", msg)


class TestMatrixInstallsListener(unittest.TestCase):
    """Test matrix() installs listener at page creation."""

    def test_listener_installed_at_page_creation(self):
        """matrix() registers 'page' handler so errors before check_page are caught."""
        # Fake playwright and browser that records the "page" handler
        class FakeBrowserType:
            name = "chromium"

            def launch(self):
                return FakeBrowser()

        class FakeBrowser:
            browser_type = FakeBrowserType()

            def new_context(self, **kwargs):
                return FakeContextWithHandler()

            def close(self):
                pass

        class FakeContextWithHandler:
            def __init__(self):
                self.browser = FakeBrowser()
                self.page_handlers = []

            def on(self, event, handler):
                if event == "page":
                    self.page_handlers.append(handler)

            def close(self):
                pass

        class FakePW:
            chromium = FakeBrowserType()

        # Run matrix and collect contexts
        pw = FakePW()
        contexts_seen = []
        for engine, (w, h), scheme, ctx in pagecheck.matrix(pw, engines=("chromium",)):
            contexts_seen.append(ctx)
            break  # Just test the first one

        # Assert the "page" handler was registered
        self.assertEqual(len(contexts_seen), 1)
        ctx = contexts_seen[0]
        self.assertEqual(len(ctx.page_handlers), 1)
        self.assertIs(ctx.page_handlers[0], pagecheck._install_console_listener)

    def test_error_before_check_page_is_captured(self):
        """Errors emitted during page load (before check_page) are captured and scrubbed."""
        # Create a page and simulate the listener being installed at creation
        page = FakePage()
        pagecheck._install_console_listener(page)

        # Simulate a console error happening during page load (before check_page is called).
        # The listener scrubs before storing, so we simulate that by manually scrubbing.
        # In reality, the listener's on_console/on_pageerror would call scrub().
        page._console_errors.append(pagecheck.scrub("CSP violation at /invite/secret"))

        # Now check_page should see the scrubbed error
        pagecheck._pages_with_listeners.add(page)
        with self.assertRaises(AssertionError) as cm:
            pagecheck.check_page(page, "test", shoot=True)

        msg = str(cm.exception)
        self.assertIn("CSP violation", msg)
        self.assertIn("/invite/<redacted>", msg)
        self.assertNotIn("secret", msg)


if __name__ == "__main__":
    unittest.main()
