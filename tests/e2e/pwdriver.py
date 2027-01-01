"""Playwright's driver and Chromium, restarted once per check after the
driver's node aborts in the client-certificate proxy (flaky-tests row 59).

The bug is upstream: microsoft/playwright#44866. When the server side of
an established HTTP/2 tunnel through a `client_certificates` context
errors (a connection reset), the proxy answers with its own 503 page: it
starts a second HTTP/2 server session on the browser's live TLS socket.
Two writers on one socket trip node's assertions and the driver aborts
(`Assertion failed: is_write_in_progress()` in
`Http2Session::OnStreamAfterWrite`, or `!current_write_` in
`TLSWrap::DoWrite`). Every context dies with it (TargetClosedError,
"Playwright connection closed"). Fixed on Playwright's main by #44880,
in no release yet (1.66.1 still has it): drop this module once the
pinned Playwright carries #44880.

The HTTP/2 + client-certificate path is what a real browser does, so it
stays. The driver's stderr goes through a pipe here (still copied to
ours) so the crash is told apart by its exact assertion, not by
TargetClosedError alone: run() retries a check once, after a fresh
driver and browser, only on that signature, with a loud warning.
"""
from __future__ import annotations

import os
import sys
import threading
from typing import Callable

from playwright.sync_api import Browser, Playwright, sync_playwright

ISSUE = "https://github.com/microsoft/playwright/issues/44866"
# node's assertion text, both of #44866's forms (file, function, condition).
SIGNATURES = (
    ("node_http2.cc", "Http2Session::OnStreamAfterWrite", "Assertion failed: is_write_in_progress()"),
    ("crypto_tls.cc", "TLSWrap::DoWrite", "Assertion failed: !current_write_"),
)
_TAIL = 64 * 1024

_current: "Driver | None" = None


def signature(stderr: str) -> str | None:
    """The #44866 assertion line the driver's stderr holds, if any."""
    for parts in SIGNATURES:
        if all(p in stderr for p in parts):
            return next(ln.strip(" #\t") for ln in stderr.splitlines() if parts[2] in ln)
    return None


class Driver:
    """sync_playwright() + one browser from launch(pw). browser is replaced
    by restart(): look it up at each use, don't keep it."""

    def __init__(self, launch: Callable[[Playwright], Browser]):
        self._launch = launch
        self._start()

    def __enter__(self) -> "Driver":
        global _current
        _current = self
        return self

    def __exit__(self, *exc) -> None:
        global _current
        _current = None
        self._stop()

    def _start(self) -> None:
        r, w = os.pipe()
        self._tail = bytearray()
        self._eof = threading.Event()
        threading.Thread(target=self._copy, args=(r,), name="pw-driver-stderr", daemon=True).start()
        # Playwright hands the driver sys.stderr's descriptor: the pipe's,
        # for the spawn only.
        saved, sys.stderr = sys.stderr, open(w, "w", closefd=True)
        try:
            self._pw = sync_playwright().start()
        finally:
            pipe, sys.stderr = sys.stderr, saved
            pipe.close()
        self.browser = self._launch(self._pw)

    def _copy(self, r: int) -> None:
        with open(r, "rb", buffering=0) as f:
            while chunk := f.read(65536):
                self._tail += chunk
                del self._tail[:-_TAIL]
                while chunk:
                    try:
                        chunk = chunk[os.write(2, chunk):]
                    except OSError:
                        break
        self._eof.set()

    def _stop(self) -> None:
        try:
            self.browser.close()
        except Exception:  # noqa: BLE001  (a dead driver)
            pass
        try:
            self._pw.stop()
        except Exception:  # noqa: BLE001
            pass

    def crash(self, e: BaseException) -> str | None:
        """#44866's assertion when the driver died of it (e is how the
        check saw that: a closed target or connection)."""
        if "closed" not in str(e):
            return None
        self._eof.wait(10)  # the driver (and its browser) gone: the pipe ends
        return signature(self._tail.decode(errors="replace"))

    def restart(self, name: str, sig: str) -> None:
        print(f"::warning title=Playwright driver crash ({ISSUE})::{name}: {sig}; a fresh driver and browser, "
              "the check runs once more", flush=True)
        print(f"PLAYWRIGHT DRIVER CRASH in {name}: {sig} ({ISSUE}, the client-certificate proxy's HTTP/2 bug); "
              "restarting the driver and the browser, running the check once more", flush=True)
        self._stop()
        self._start()


def run(name: str, fn: Callable[[], object]) -> None:
    """fn(); once more with a fresh driver and browser when the driver
    died of #44866 during it. Any other failure raises as it is."""
    try:
        fn()
        return
    except Exception as e:  # noqa: BLE001
        d = _current
        sig = d.crash(e) if d else None
        if not sig:
            raise
        d.restart(name, sig)
    fn()
