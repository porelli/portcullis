#!/usr/bin/env python3
"""Unit tests for tests/e2e/e2e_mailcheck.py (e2e_mail's pure helpers:
no stack, no network, no Playwright) and tests/e2e/netsettle.py (the
runner's network quiet, with a fake clock and interface reader).

Run: python3 tests/test_e2e_mailcheck.py (or python3 -m pytest -q tests/)
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "e2e"))
import e2e_mailcheck as mc  # noqa: E402
import netsettle  # noqa: E402  (e2e_mail / e2e_vpn / e2e_totp: the runner's network quiet)

DAY = "2026-11-19"
CHANGED = f"the mail server changed on {DAY}: create a new mail password"


class PWError(Exception):
    """Stands in for playwright's Error (a plain Exception subclass)."""


ABORT = PWError("Page.goto: net::ERR_NETWORK_CHANGED at https://auth.ci.example.org/...")


class NetworkRetries(unittest.TestCase):
    def run_with(self, outcomes, tries=4):
        calls, notes, sleeps = [], [], []

        def attempt(n):
            calls.append(n)
            got = outcomes[n - 1]
            if isinstance(got, BaseException):
                raise got
            return got

        out = mc.network_retries(attempt, notes.append, "switch", tries=tries, wait=3, sleep=sleeps.append)
        return out, calls, notes, sleeps

    def test_first_attempt(self):
        out, calls, notes, sleeps = self.run_with(["ok"])
        self.assertEqual((out, calls, notes, sleeps), ("ok", [1], [], []))

    def test_goto_abort_then_ok(self):
        # Run 44449741582: page.goto itself raised ERR_NETWORK_CHANGED.
        out, calls, notes, sleeps = self.run_with([ABORT, ABORT, "ok"])
        self.assertEqual(out, "ok")
        self.assertEqual(calls, [1, 2, 3])
        self.assertEqual(len(notes), 2)
        self.assertIn("attempt 1", notes[0])
        self.assertEqual(sleeps, [3, 3])

    def test_chrome_error_page_then_ok(self):
        stuck = AssertionError("switch: no fresh-auth code (stuck at chrome-error://chromewebdata/)")
        out, calls, _, _ = self.run_with([stuck, "ok"])
        self.assertEqual((out, calls), ("ok", [1, 2]))

    def test_other_failure_not_retried(self):
        for e in (AssertionError("switch: no fresh-auth code (stuck at https://auth.ci.example.org/x)"),
                  PWError("Timeout 30000ms exceeded"), ValueError("bad")):
            with self.assertRaises(type(e)):
                self.run_with([e, "ok"])

    def test_bounded(self):
        with self.assertRaises(PWError):
            self.run_with([ABORT] * 4)
        with self.assertRaises(PWError):
            self.run_with([ABORT, ABORT], tries=2)


class FakePage:
    """page.goto / page.reload: each call takes the next outcome (an
    exception raised, or a URL the page ends on)."""

    def __init__(self, outcomes):
        self.outcomes, self.calls, self.url = list(outcomes), [], "about:blank"

    def _nav(self, kind, target):
        self.calls.append((kind, target))
        o = self.outcomes.pop(0)
        if isinstance(o, BaseException):
            raise o
        self.url = o
        return "resp:" + o

    def goto(self, url, wait_until=None):
        assert wait_until == "domcontentloaded"
        return self._nav("goto", url)

    def reload(self, wait_until=None):
        assert wait_until == "domcontentloaded"
        return self._nav("reload", None)


class Navigate(unittest.TestCase):
    URL = "https://people.ci.example.org/signin"

    def test_run_44584349925_goto_abort(self):
        # 11: Page.goto: net::ERR_NETWORK_CHANGED at .../signin, on a plain navigation.
        page, notes, sleeps = FakePage([PWError("Page.goto: net::ERR_NETWORK_CHANGED at " + self.URL), self.URL]), [], []
        self.assertEqual(mc.navigate(page, notes.append, "signin", self.URL, sleep=sleeps.append), "resp:" + self.URL)
        self.assertEqual(page.calls, [("goto", self.URL)] * 2)
        self.assertEqual((len(notes), sleeps), (1, [3.0]))

    def test_chrome_error_page_is_an_abort(self):
        page = FakePage(["chrome-error://chromewebdata/", self.URL])
        mc.navigate(page, lambda _: None, "signin", self.URL, sleep=lambda _: None)
        self.assertEqual(len(page.calls), 2)

    def test_reload(self):
        page = FakePage([PWError("net::ERR_NETWORK_CHANGED"), self.URL])
        mc.navigate(page, lambda _: None, "signin (reload)", sleep=lambda _: None)
        self.assertEqual(page.calls, [("reload", None)] * 2)

    def test_bounded_and_other_errors(self):
        page = FakePage([PWError("net::ERR_NETWORK_CHANGED")] * 4)
        with self.assertRaises(PWError):
            mc.navigate(page, lambda _: None, "x", self.URL, sleep=lambda _: None)
        self.assertEqual(len(page.calls), 4)
        page = FakePage([PWError("net::ERR_CONNECTION_REFUSED"), self.URL])
        with self.assertRaises(PWError):
            mc.navigate(page, lambda _: None, "x", self.URL, sleep=lambda _: None)
        self.assertEqual(len(page.calls), 1)


def row(label, status="voided", reason=CHANGED):
    r = {"id": "m" + label, "label": label, "status": status}
    if reason is not None:
        r["voided_reason"] = reason
    return r


class SwitchVoided(unittest.TestCase):
    def test_all_voided_by_the_switch(self):
        rows = [row("e2e switch"), row("e2e alice")]
        self.assertIsNone(mc.switch_voided_problem(rows, {DAY}, must=("e2e switch",)))

    def test_run_44449741582_rows(self):
        # The Hub's real answer then: status voided + the switch's reason.
        rows = [row(f"e2e extra {i}") for i in range(3)] + [row("e2e alice")]
        self.assertIsNone(mc.switch_voided_problem(rows, {DAY}))

    def test_refusals(self):
        cases = {
            "no rows": ([], ()),
            "status 'active'": ([row("a"), row("b", status="active", reason=None)], ()),
            "status 'provider_changed'": ([row("a", status="provider_changed")], ()),
            "reason 'reset by a restore'": ([row("a", reason="reset by a restore")], ()),
            "reason None": ([row("a", reason=None)], ()),
            "voided on 2026-11-18": ([row("a", reason=CHANGED.replace(DAY, "2026-11-18"))], ()),
            "no row for ['e2e switch']": ([row("a")], ("e2e switch",)),
        }
        for want, (rows, must) in cases.items():
            got = mc.switch_voided_problem(rows, {DAY}, must=must)
            self.assertIsNotNone(got, want)
            self.assertIn(want, got)

    def test_job_161355728112_midnight(self):
        # Rows made at 23:57 and voided before midnight by an earlier
        # switch; this switch (and its own row) after midnight.
        prev, day = "2026-12-27", "2026-12-28"
        older = [dict(row(f"e2e extra {i}", reason=CHANGED.replace(DAY, prev)), created_at=f"{prev}T23:57:2{i}Z") for i in range(3)]
        own = dict(row("e2e switch", reason=CHANGED.replace(DAY, day)), created_at=f"{day}T00:00:42Z")
        self.assertIsNone(mc.switch_voided_problem([own] + older, {day}, must=("e2e switch",)))
        # The switch's own row must carry this switch's day.
        own_prev = dict(own, voided_reason=CHANGED.replace(DAY, prev))
        self.assertIn("'e2e switch': voided on 2026-12-27", mc.switch_voided_problem([own_prev] + older, {day}, must=("e2e switch",)))
        # Never a day before the row existed, after the window, or without a creation time.
        for bad in (dict(older[0], created_at=f"{day}T00:00:01Z"), dict(older[0], voided_reason=CHANGED.replace(DAY, "2026-12-29")),
                    {k: v for k, v in older[0].items() if k != "created_at"}):
            self.assertIsNotNone(mc.switch_voided_problem([own, bad], {day}, must=("e2e switch",)), bad)

    def test_reason_must_match_whole(self):
        self.assertIsNotNone(mc.switch_voided_problem([row("a", reason=CHANGED + " (and more)")], {DAY}))


class ConfirmRemoval(unittest.TestCase):
    def test_phrase(self):
        self.assertEqual(mc.confirm_phrase('type "remove 2 mailboxes" to confirm'), "remove 2 mailboxes")
        # Inside a JSON error body (json.dumps of the Hub's answer).
        self.assertEqual(mc.confirm_phrase('{"error": "type \\"remove 2 mailboxes\\" to confirm"}'), "remove 2 mailboxes")
        for t in ("", "forbidden", 'type "" to confirm', None):
            self.assertIsNone(mc.confirm_phrase(t), t)

    def test_removal_phrase(self):
        self.assertEqual(mc.removal_phrase(1), "remove 1 mailbox")
        self.assertEqual(mc.removal_phrase(2), "remove 2 mailboxes")
        self.assertEqual(mc.removal_phrase(12), "remove 12 mailboxes")
        # The Hub's 400 names it and confirm_phrase reads it back.
        self.assertEqual(mc.confirm_phrase('type "%s" to confirm' % mc.removal_phrase(1)), "remove 1 mailbox")

    def test_pending_uuids(self):
        v = {"accounts": [{"username": "bob", "uuid": "u2"}, {"username": "alice", "uuid": "u1"}], "confirmed": False}
        self.assertEqual(mc.pending_uuids(v), ["u1", "u2"])
        for bad in (None, {}, {"accounts": []}, {"accounts": [{"uuid": ""}]},
                    {"accounts": [{"uuid": "u1"}], "confirmed": True}):
            with self.assertRaises(AssertionError):
                mc.pending_uuids(bad)


def status(problem, **hub):
    h = {"wired": True, "reachable": True, "void_owed": None, "held": None, "generation": 7, "applied_generation": 7}
    h.update(hub)
    return {"enabled": True, "hub": h, "problem": problem}


class MailStatus(unittest.TestCase):
    def test_rc1_problem_checks_are_read(self):
        # Run 44577708246: rc 1, a valid document (the PTR check a Problem).
        import json
        j = mc.mail_status_view(1, json.dumps(status(True)))
        self.assertIsNone(mc.sync_problem(j))
        self.assertIsNone(mc.sync_problem(mc.mail_status_view(0, json.dumps(status(False)))))

    def test_failed_reads(self):
        import json
        for rc, out in ((2, json.dumps(status(False))), (127, ""), (1, ""), (0, "not json"), (0, "[]"),
                        (0, json.dumps({"hub": None})), (0, json.dumps(status(True))), (1, json.dumps(status(False)))):
            with self.assertRaises(AssertionError, msg=(rc, out)):
                mc.mail_status_view(rc, out)

    def test_not_converged(self):
        cases = {"applied generation 6 of 7": status(True, applied_generation=6),
                 "applied generation None": status(True, applied_generation=None),
                 "no generation sent": status(True, generation=None),
                 "reachable is False": status(True, reachable=False),
                 "wired is False": status(True, wired=False),
                 "void_owed": status(True, void_owed={"reason": "wire"}),
                 "held": status(True, held={"reason": "x"}),
                 "the Hub didn't answer": {"hub": None, "problem": True}}
        for want, st in cases.items():
            got = mc.sync_problem(st)
            self.assertIsNotNone(got, want)
            self.assertIn(want, got)


class AdminViewFlow(unittest.TestCase):
    """admin_view_problems: the admin view's whole flow as the browser saw
    it (method, status, URL), every step answered, no 421 / 403 anywhere."""

    H = "https://mail-admin.ci.example.org"

    def good(self):
        h = self.H
        return [("GET", 200, "https://mail.ci.example.org/"), ("GET", 404, "https://mail.ci.example.org/"),
                ("GET", 200, "https://hub.ci.example.org/"), ("POST", 200, "https://hub.ci.example.org/api/mail/admin-view"),
                ("GET", 200, h + "/portcullis/open"), ("GET", 200, h + "/portcullis/open.js"),
                ("POST", 302, h + "/portcullis/open"), ("GET", 200, h + "/admin/"),
                ("GET", 200, h + "/api/discover/anyone%40x"), ("GET", 302, h + "/login?response_type=code&state=s"),
                ("GET", 200, h + "/admin/oauth/callback?code=c&state=s"), ("POST", 200, h + "/auth/token"),
                ("GET", 200, h + "/jmap/session"), ("POST", 200, h + "/jmap")]

    def test_whole_flow(self):
        self.assertEqual(mc.admin_view_problems(self.good()), [])

    def test_jmap_with_a_trailing_slash(self):
        seen = [(m, s, u + "/" if u.endswith("/jmap") else u) for m, s, u in self.good()]
        self.assertEqual(mc.admin_view_problems(seen), [])

    def test_a_421_or_403_anywhere(self):
        for status, url in ((421, "https://hub.ci.example.org/"), (403, self.H + "/jmap"), (421, self.H + "/portcullis/open")):
            got = mc.admin_view_problems(self.good() + [("GET", status, url)])
            self.assertTrue(any(str(status) in p and url.split("?")[0] in p for p in got), (status, got))

    def test_query_strings_never_in_the_problems(self):
        got = mc.admin_view_problems([("GET", 421, self.H + "/login?code=secret-code&state=s")])
        self.assertFalse(any("secret-code" in p for p in got), got)

    def test_each_step_missing(self):
        from urllib.parse import urlsplit
        for method, prefix in mc.ADMIN_VIEW_STEPS:
            seen = [x for x in self.good() if not (x[0] == method and urlsplit(x[2]).path.startswith(prefix))]
            got = mc.admin_view_problems(seen)
            self.assertTrue(any(prefix in p for p in got), (prefix, got))

    def test_a_failed_step(self):
        seen = [(m, 400 if u.endswith("/auth/token") else s, u) for m, s, u in self.good()]
        self.assertTrue(any("/auth/token" in p for p in mc.admin_view_problems(seen)))


class NetworkSettled(unittest.TestCase):
    """netsettle.network_settled on a fake clock: each sleep(1) advances
    it one second and reads the next interface snapshot."""

    def run_with(self, snapshots, **kw):
        t = [0.0]
        it = iter(snapshots)
        last = [None]

        def read():
            last[0] = next(it, last[0])
            return last[0]

        def sleep(s):
            t[0] += s
        return netsettle.network_settled(read=read, clock=lambda: t[0], sleep=sleep, **kw), t[0]

    def test_quiet_at_once(self):
        ok, waited = self.run_with(["a"], quiet=5)
        self.assertTrue(ok)
        self.assertEqual(waited, 5)

    def test_a_change_restarts_the_quiet_time(self):
        # 0: a, 1: a, 2: b (a veth), 3: b, ...: quiet 5 s after second 2.
        ok, waited = self.run_with(["a", "a", "b"], quiet=5)
        self.assertTrue(ok)
        self.assertEqual(waited, 7)

    def test_never_quiet_strict_raises(self):
        with self.assertRaises(AssertionError) as cm:
            self.run_with([str(i) for i in range(100)], quiet=5, limit=20, what="the switch")
        self.assertIn("the switch", str(cm.exception))

    def test_never_quiet_lenient_warns(self):
        ok, waited = self.run_with([str(i) for i in range(100)], quiet=5, limit=20, strict=False)
        self.assertFalse(ok)
        self.assertEqual(waited, 20)

    def test_interfaces_reads_links_and_addresses(self):
        rows = {"link": ["3: vethab@if2: <BROADCAST,UP,LOWER_UP> mtu 1500 qdisc noqueue"],
                "addr": ["3: vethab    inet6 fe80::1/64 scope link"]}
        orig = netsettle._ip
        netsettle._ip = lambda kind: rows[kind]
        try:
            self.assertEqual(netsettle.interfaces(),
                             "vethab inet6 fe80::1/64\nvethab@if2: <BROADCAST,UP,LOWER_UP>")
            netsettle._ip = lambda kind: None
            self.assertEqual(netsettle.interfaces(), "")
        finally:
            netsettle._ip = orig


if __name__ == "__main__":
    unittest.main()
