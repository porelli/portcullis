"""The fake Keycloak JWKS (spec "Fakes"): the published set is scripted
per step (rotation, removal, bad sets, 5xx, slow, a redirect, oversize);
every fetch is recorded by fakehttp's recorder."""

import json
import time

from fakehttp import Answer, Fake

JWKS_PATH = "/realms/portcullis/protocol/openid-connect/certs"


class FakeJWKS(Fake):
    name = "jwks"

    def __init__(self, keys):
        self.keys = keys  # kid -> public JWK (fixtures.keys())
        self.reset()

    def reset(self):
        self.mode = "ok"
        self.kids = ["r1", "e1"]
        self.delay = 0.0

    def script(self, mode="ok", kids=None, delay=0.0):
        self.mode = mode
        if kids is not None:
            self.kids = list(kids)
        self.delay = delay

    def document(self):
        return json.dumps({"keys": [self.keys[k] for k in self.kids]}, sort_keys=True).encode()

    def answer(self, rec):
        if self.delay:
            time.sleep(self.delay)
        if rec["path"].split("?")[0] != JWKS_PATH:
            return Answer(404, [("Content-Type", "text/plain")], b"not found")
        ct = [("Content-Type", "application/json")]
        m = self.mode
        if m == "ok":
            return Answer(200, ct, self.document())
        if m == "5xx":
            return Answer(503, [("Content-Type", "text/plain")], b"unavailable")
        if m == "redirect":
            return Answer(302, [("Location", "http://keycloak:8080/elsewhere")], b"")
        if m == "not_json":
            return Answer(200, ct, b"<html>")
        if m == "empty":
            return Answer(200, ct, b'{"keys":[]}')
        if m == "oversize":  # past the 1 MiB read cap
            pad = json.dumps({"keys": [self.keys[k] for k in self.kids], "pad": "x" * (1 << 20)}).encode()
            return Answer(200, ct, pad)
        raise ValueError(m)
