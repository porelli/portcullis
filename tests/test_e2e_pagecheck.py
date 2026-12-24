#!/usr/bin/env python3
"""Unit tests for tests/e2e/pagecheck.py: URL and token scrubbing."""
import os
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
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "e2e"))
import pagecheck  # noqa: E402


class FakePage:
    """Minimal fake Page for testing check_page error reporting."""

    def __init__(self, errors=None, shoot_value=True):
        self._shoot = shoot_value
        self.context = FakeContext()
        self.viewport_size = {"width": 1440, "height": 900}
        self._handlers = {}
        # Only set _console_errors if explicitly provided
        if errors is not None:
            self._console_errors = errors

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


class FakeMsg:
    """Fake console message."""
    def __init__(self, text, msg_type="error"):
        self.text = text
        self.type = msg_type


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
        self.assertIn("/invite/<redacted>", scrubbed)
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

    def test_userinfo_stripped(self):
        """Userinfo is stripped from absolute URLs."""
        text = "Error at https://user:password@example.com/path"
        scrubbed = pagecheck.scrub(text)
        self.assertEqual(scrubbed, "Error at https://example.com/path")
        self.assertNotIn("user", scrubbed)
        self.assertNotIn("password", scrubbed)

    def test_bare_query_string(self):
        """Bare query strings with no leading / are removed."""
        text = "Navigation failed ?token=abc123"
        scrubbed = pagecheck.scrub(text)
        self.assertEqual(scrubbed, "Navigation failed ")
        self.assertNotIn("token", scrubbed)
        self.assertNotIn("abc123", scrubbed)

    def test_percent_encoded_invite(self):
        """Percent-encoded invite paths are redacted (case-insensitive)."""
        text = "Loading INVITE%2Ftoken123 and invite%2Fsecret456"
        scrubbed = pagecheck.scrub(text)
        self.assertIn("INVITE%2F<redacted>", scrubbed)
        self.assertIn("invite%2F<redacted>", scrubbed)
        self.assertNotIn("token123", scrubbed)
        self.assertNotIn("secret456", scrubbed)


class TestCheckPageShootFalse(unittest.TestCase):
    """Test check_page with shoot=False reports only category + count."""

    def test_shoot_false_csp_violation(self):
        """shoot=False reports CSP violation count, not text."""
        # Errors are scrubbed by the listener before being stored
        errors = [pagecheck.scrub("Content Security Policy violation at /invite/secret123")]
        page = FakePage(errors=errors)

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
        """Errors emitted during page load (before check_page) are captured."""
        # Create a fake context that will call the handler on a page
        page = FakePage()

        # Invoke the handler that matrix() registered
        pagecheck._install_console_listener(page)

        # Fire the stored console handler with a fake message
        fake_msg = FakeMsg("CSP violation at /invite/secret", "error")
        self.assertIn("console", page._handlers)
        for handler in page._handlers["console"]:
            handler(fake_msg)

        # Now call check_page without touching the errors list
        with self.assertRaises(AssertionError) as cm:
            pagecheck.check_page(page, "test", shoot=True)

        msg = str(cm.exception)
        self.assertIn("CSP violation", msg)
        self.assertIn("/invite/<redacted>", msg)
        self.assertNotIn("secret", msg)

        # Assert exactly one console handler is registered
        self.assertEqual(len(page._handlers["console"]), 1)

    def test_listener_is_idempotent(self):
        """Calling _install_console_listener twice doesn't wipe messages."""
        page = FakePage()

        # First install
        pagecheck._install_console_listener(page)
        fake_msg = FakeMsg("Error at /invite/token1", "error")
        for handler in page._handlers["console"]:
            handler(fake_msg)

        # Verify message was recorded
        self.assertEqual(len(page._console_errors), 1)
        first_error = page._console_errors[0]

        # Second install (should be a no-op)
        pagecheck._install_console_listener(page)

        # Add another message
        fake_msg2 = FakeMsg("Error at /invite/token2", "error")
        for handler in page._handlers["console"]:
            handler(fake_msg2)

        # Verify both messages are present and the first wasn't wiped
        self.assertEqual(len(page._console_errors), 2)
        self.assertEqual(page._console_errors[0], first_error)


class LocatedMsg:
    """A console message with a location (as Playwright gives one)."""
    def __init__(self, text, url, msg_type="error"):
        self.text = text
        self.type = msg_type
        self.location = {"url": url, "lineNumber": 0, "columnNumber": 0}


class TestExpectStatus(unittest.TestCase):
    """check_page(expect_status=N) ignores only the page's own document's status note."""

    OWN = "https://auth.example.test/realms/r/protocol/openid-connect/auth?client_id=c&state=s3cr3t"
    NOTE400 = "Failed to load resource: the server responded with a status of 400 (Bad Request)"

    def page_with(self, *msgs):
        page = FakePage()
        page.url = self.OWN
        pagecheck._install_console_listener(page)
        for m in msgs:
            for handler in page._handlers["console"]:
                handler(m)
        return page

    def test_own_status_ignored(self):
        page = self.page_with(LocatedMsg(self.NOTE400, self.OWN))
        pagecheck.check_page(page, "test", shoot=False, expect_status=400)

    def test_own_status_ignored_whatever_the_query(self):
        page = self.page_with(LocatedMsg(self.NOTE400, self.OWN.split("?")[0] + "?other=1#f"))
        pagecheck.check_page(page, "test", shoot=False, expect_status=400)

    def test_without_expect_status_it_fails(self):
        page = self.page_with(LocatedMsg(self.NOTE400, self.OWN))
        with self.assertRaises(AssertionError):
            pagecheck.check_page(page, "test", shoot=False)

    def test_another_url_still_fails(self):
        page = self.page_with(LocatedMsg(self.NOTE400, "https://auth.example.test/realms/r/other?x=s3cr3t"))
        with self.assertRaises(AssertionError) as cm:
            pagecheck.check_page(page, "test", shoot=True, expect_status=400)
        self.assertIn("status of 400", str(cm.exception))
        self.assertNotIn("s3cr3t", str(cm.exception))

    def test_another_status_still_fails(self):
        note403 = "Failed to load resource: the server responded with a status of 403 (Forbidden)"
        page = self.page_with(LocatedMsg(note403, self.OWN))
        with self.assertRaises(AssertionError) as cm:
            pagecheck.check_page(page, "test", shoot=False, expect_status=400)
        self.assertIn("1 message", str(cm.exception))
        self.assertNotIn("403", str(cm.exception))  # shoot=False: category and count only

    def test_status_prefix_is_not_a_match(self):
        page = self.page_with(LocatedMsg(self.NOTE400.replace("400", "4001"), self.OWN))
        with self.assertRaises(AssertionError):
            pagecheck.check_page(page, "test", shoot=False, expect_status=400)

    def test_message_without_url_kept(self):
        page = self.page_with(FakeMsg(self.NOTE400))
        with self.assertRaises(AssertionError):
            pagecheck.check_page(page, "test", shoot=False, expect_status=400)

    def test_other_errors_kept_next_to_the_own_status(self):
        page = self.page_with(LocatedMsg(self.NOTE400, self.OWN),
                              LocatedMsg("Uncaught TypeError at /invite/tok3n", self.OWN))
        with self.assertRaises(AssertionError) as cm:
            pagecheck.check_page(page, "test", shoot=True, expect_status=400)
        self.assertIn("TypeError", str(cm.exception))
        self.assertNotIn("tok3n", str(cm.exception))


class TestMatrixClosesContexts(unittest.TestCase):
    """Test matrix() closes contexts and browsers as it goes."""

    def test_contexts_closed_after_yield(self):
        """Each context is closed right after its yield."""
        all_browsers = []

        class FakeBrowserType:
            name = "chromium"

            def launch(self):
                browser = FakeBrowser()
                all_browsers.append(browser)
                return browser

        class FakeBrowser:
            browser_type = FakeBrowserType()

            def __init__(self):
                self.closed = False
                self.contexts_created = []

            def new_context(self, **kwargs):
                ctx = FakeContextWithClose(self)
                self.contexts_created.append(ctx)
                return ctx

            def close(self):
                self.closed = True

        class FakeContextWithClose:
            def __init__(self, browser):
                self.browser = browser
                self.closed = False

            def on(self, event, handler):
                pass

            def close(self):
                self.closed = True

        class FakePW:
            chromium = FakeBrowserType()

        pw = FakePW()
        contexts = []

        # Iterate through all contexts
        for engine, (w, h), scheme, ctx in pagecheck.matrix(pw, engines=("chromium",)):
            contexts.append(ctx)

        # All contexts should be closed after iteration completes
        for ctx in contexts:
            self.assertTrue(ctx.closed, "Context should be closed after yield")

        # All browsers should be closed
        for browser in all_browsers:
            self.assertTrue(browser.closed, "Browser should be closed after engine loop")


if __name__ == "__main__":
    unittest.main()
