"""The harness's recording fake Keycloak (stdlib only) on 127.0.0.1:KC_PORT.

What enroll's keycloak.go calls (gocloak over resty): the client
credentials token (POST /realms/portcullis/protocol/openid-connect/token),
the exact user search (GET /admin/realms/portcullis/users?exact=true&
username=<u>), the user (GET /admin/realms/portcullis/users/<id>) and the
required-actions PUT. The realm's users are a dict a scenario changes
between steps; a mode makes it fail so both binaries see the same
failure:

- "ok": the realm as set;
- "token_401" / "token_500": the token endpoint refuses;
- "users_500" / "put_500": the search / the PUT fails;
- "totp_500": a PUT adding CONFIGURE_TOTP fails (the passkey's works:
  invite_flow's totp_down);
- "null_user": the search answers [null] (Go's recovered panic class);
- "down": every connection is closed at once.

The reviewed Go-allows / Rust-refuses exceptions (a redirect, a
Set-Cookie, an XML token: accepted/keycloak_transcript.json, user ruling
"Rust refuses, Go unchanged") are never sent here: they are client-level
cases pinned by that file, so a live difference on them is never
accepted by the harness.

The token endpoint checks the client's credentials as Keycloak does:
Basic auth (`portcullis-enroll:<secret>`, gocloak's form) when given, else
a form client_secret; anything but the fixture secret (KC_SECRET) is
Keycloak's 401 invalid-client answer. The admin calls need exactly the
issued token.

Recorded per request: method, target, the Authorization scheme only
(Basic / Bearer / none: never the credentials), whether each credential
was the expected one (client_secret_ok, basic_auth_ok: None when not
sent; auth_ok: the Bearer was exactly the issued token or the Basic auth
the client's), the content type and the body (a form body's
client_secret replaced by its presence; the PUT's JSON as is: it holds
the id and the actions only).
"""
import base64
import binascii
import json
import threading
import urllib.parse

from fixtures import HttpFake, KC_PORT, KC_SECRET, KC_TOKEN

REALM = "/admin/realms/portcullis/users"
TOKEN = "/realms/portcullis/protocol/openid-connect/token"
CLIENT_ID = "portcullis-enroll"
# Keycloak 26's answer to a wrong or missing client credential.
BAD_CLIENT = {"error": "unauthorized_client", "error_description": "Invalid client or Invalid client credentials"}


def credentials(req):
    """(basic_auth_ok, client_secret_ok): whether the Basic auth / the form
    client_secret was the client's fixture credential; None when not sent."""
    auth = req.header("Authorization")
    basic = None
    if auth is not None and auth.split(" ", 1)[0] == "Basic":
        try:
            raw = base64.b64decode(auth.split(" ", 1)[1] if " " in auth else "", validate=True).decode("latin-1")
        except (binascii.Error, ValueError):
            raw = None
        if raw is not None and ":" in raw:
            cid, _, sec = raw.partition(":")
            basic = urllib.parse.unquote_plus(cid) == CLIENT_ID and urllib.parse.unquote_plus(sec) == KC_SECRET
        else:
            basic = False
    form = None
    ct = req.header("Content-Type")
    if ct and ct.startswith("application/x-www-form-urlencoded"):
        got = [v for k, v in urllib.parse.parse_qsl(req.body.decode("latin-1"), keep_blank_values=True)
               if k == "client_secret"]
        if got:
            form = len(got) == 1 and got[0] == KC_SECRET
    return basic, form


def default_users():
    return {
        "alice": {"id": "11111111-aaaa-4aaa-8aaa-000000000001", "requiredActions": []},
        "bob": {"id": "11111111-aaaa-4aaa-8aaa-000000000002", "requiredActions": []},
        "admin": {"id": "11111111-aaaa-4aaa-8aaa-000000000003", "requiredActions": []},
        "carl": {"id": "11111111-aaaa-4aaa-8aaa-000000000004", "requiredActions": []},
    }


class FakeKeycloak(HttpFake):
    def __init__(self, port=KC_PORT):
        super().__init__(port)
        self.klock = threading.Lock()
        self.users = default_users()
        self.mode = "ok"
        self.expires_in = 300

    def configure(self, mode="ok", users=None, expires_in=300, keep_users=False):
        """keep_users: a step's reconfiguration (the mode only): the users'
        required actions so far stay."""
        with self.klock:
            self.mode = mode
            if not keep_users:
                self.users = json.loads(json.dumps(users)) if users is not None else default_users()
            self.expires_in = expires_in

    @staticmethod
    def _json(status, obj, reason="OK"):
        return status, reason, [("Content-Type", "application/json")], json.dumps(obj, separators=(",", ":"))

    def handle(self, req):
        with self.klock:
            mode = self.mode
        if mode == "down":
            return {"raw": b"", "close": True}
        path, _, q = req.target.partition("?")
        if req.method == "POST" and path == TOKEN:
            basic, form = credentials(req)
            if not (basic if basic is not None else form):
                return self._json(401, BAD_CLIENT, "Unauthorized")
            if mode == "token_401":
                return self._json(401, {"error": "unauthorized_client"}, "Unauthorized")
            if mode == "token_500":
                return self._json(500, {"error": "server"}, "Internal Server Error")
            return self._json(200, {"access_token": KC_TOKEN, "expires_in": self.expires_in, "token_type": "Bearer"})
        if req.header("Authorization") != "Bearer " + KC_TOKEN:
            return self._json(401, {"error": "HTTP 401 Unauthorized"}, "Unauthorized")
        if req.method == "GET" and path == REALM:
            if mode == "users_500":
                return self._json(500, {"error": "boom"}, "Internal Server Error")
            if mode == "null_user":
                return 200, "OK", [("Content-Type", "application/json")], "[null]"
            params = urllib.parse.parse_qs(q, keep_blank_values=True)
            name = (params.get("username") or [""])[0]
            with self.klock:
                u = self.users.get(name)
            if u is None:
                return self._json(200, [])
            return self._json(200, [{"id": u["id"], "username": name, "enabled": True}])
        if path.startswith(REALM + "/"):
            uid = path[len(REALM) + 1:]
            with self.klock:
                hit = [(n, u) for n, u in self.users.items() if u["id"] == uid]
            if not hit:
                return self._json(404, {"error": "User not found"}, "Not Found")
            name, u = hit[0]
            if req.method == "GET":
                return self._json(200, {"id": uid, "username": name, "enabled": True,
                                        "requiredActions": list(u["requiredActions"])})
            if req.method == "PUT":
                if mode == "put_500":
                    return self._json(500, {"error": "boom"}, "Internal Server Error")
                try:
                    body = json.loads(req.body or b"{}")
                except ValueError:
                    return self._json(400, {"error": "bad json"}, "Bad Request")
                if mode == "totp_500" and "CONFIGURE_TOTP" in (body.get("requiredActions") or []):
                    return self._json(500, {"error": "boom"}, "Internal Server Error")
                with self.klock:
                    u["requiredActions"] = list(body.get("requiredActions") or [])
                return 204, "No Content", [], b""
        return self._json(404, {"error": "not found"}, "Not Found")


def record(entry):
    """A transcript item of one recorded request (no credential values)."""
    req = entry["req"]
    auth = req.header("Authorization")
    scheme = auth.split(" ", 1)[0] if auth else None
    body = req.body
    ct = req.header("Content-Type")
    if ct and ct.startswith("application/x-www-form-urlencoded"):
        pairs = urllib.parse.parse_qsl(body.decode("latin-1"), keep_blank_values=True)
        body = "&".join("%s=%s" % (k, "<present>" if k == "client_secret" else v) for k, v in pairs)
    else:
        body = body.decode("utf-8", "replace")
    basic, form = credentials(req)
    return {"conn": entry["conn"], "method": req.method, "target": req.target, "auth": scheme,
            "auth_ok": auth == "Bearer " + KC_TOKEN or basic is True,
            "basic_auth_ok": basic, "client_secret_ok": form,
            "headers": [k for k, _ in req.headers], "content_type": ct, "body": body,
            "status": entry["resp"].split(b" ", 2)[1].decode() if entry["resp"] else None}
