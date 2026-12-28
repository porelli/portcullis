"""The fake Hub's internal listener (:8890, spec "Fakes"): mints
(/internal/credentials), confirmations (/internal/confirmations and
/consume) with scripted answers — every listed status, unlisted ones,
Set-Cookie, redirects, slow answers, oversized bodies — and /mcp/admin,
/mcp/people as scripted MCP (fake_companion's server). A mint can rewrite
mcp-credentials.json in the fixture tree after a delay, as the Hub does.
Everything is recorded (fakehttp)."""

import json
import threading
import time

from fake_companion import Companion
from fakehttp import RESET, Answer, Fake

CT = [("Content-Type", "application/json")]

# A confirmation id: 26 base32 characters (hubapi validConfirmID), fixed.
CONFIRM_ID = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def j(status, v, extra=()):
    return Answer(status, CT + list(extra), json.dumps(v, separators=(",", ":")).encode())


class FakeHub(Fake):
    name = "hub"

    def __init__(self):
        self.admin = Companion("hub/admin")
        self.people = Companion("hub/people")
        self.reset()

    def reset(self):
        self.admin.reset()
        self.people.reset()
        self.mint = {"kind": "ok"}
        self.create = {"kind": "ok"}
        self.consume = {"kind": "none"}
        self.on_mint = None  # callable(rec): writes the minted entry (run.py)

    def name_for(self, host):
        return "hub"

    def answer(self, rec):
        path = rec["path"].split("?")[0]
        if path == "/mcp/admin":
            return self.admin.answer(rec)
        if path == "/mcp/people":
            return self.people.answer(rec)
        if rec["method"] != "POST":
            return Answer(405, [("Content-Type", "text/plain")], b"method not allowed\n")
        if path == "/internal/credentials":
            return self.scripted(self.mint, rec, ok=lambda: j(200, {"id": "9"}))
        if path == "/internal/confirmations":
            return self.scripted(self.create, rec, ok=lambda: j(201, {
                "id": CONFIRM_ID, "url": "https://people.example.com/confirm/" + CONFIRM_ID,
                "expires_at": "2100-01-01T00:00:00Z"}))
        if path == "/internal/confirmations/consume":
            return self.scripted(self.consume, rec, ok=lambda: j(200, {"id": CONFIRM_ID}))
        return Answer(404, [("Content-Type", "text/plain")], b"404 page not found\n")

    def scripted(self, s, rec, ok):
        kind = s.get("kind", "ok")
        if s.get("delay"):
            time.sleep(s["delay"])
        if kind == "ok":
            if self.on_mint is not None and rec["path"].startswith("/internal/credentials"):
                after = s.get("write_after", 0.0)
                if after:
                    threading.Timer(after, self.on_mint, (rec,)).start()
                else:
                    self.on_mint(rec)
            return ok()
        if kind == "status":  # any status with an optional JSON body
            body = s.get("body")
            extra = s.get("headers", [])
            if body is None:
                return Answer(s["status"], [("Content-Type", "text/plain")] + extra, b"")
            return j(s["status"], body, extra)
        if kind == "none":  # consume: nothing confirmed
            return Answer(404, [("Content-Type", "text/plain")], b"not found\n")
        if kind == "pending":
            return j(409, {"state": "pending"})
        if kind == "declined":
            return j(409, {"state": "declined"})
        if kind == "no_account":
            return j(409, {"code": "no_account", "app_url": "https://gitea.example.com"})
        if kind == "too_many":
            return j(429, {"code": "too_many"})
        if kind == "mint_failed":
            return j(502, {"code": "mint_failed"})
        if kind == "redirect":
            return Answer(302, [("Location", "http://hub:8890/elsewhere")], b"")
        if kind == "cookie":
            a = ok()
            a.headers.append(("Set-Cookie", "hub=1; Path=/"))
            return a
        if kind == "oversize":  # past the 64 KiB answer cap
            return j(200, {"id": "9", "pad": "x" * (70 << 10)})
        if kind == "reset":
            return RESET
        raise ValueError(kind)
