"""Generated inputs for the differential harness (R5: `random.Random(seed)`).

- `requests(rnd, tree, now)` → raw request heads: hosts with ports / dots /
  case, paths with every encoding and dot-segment trick, token claims and
  amr mixes, certificate headers (good, wrong CA, revoked, expired, wrong
  CN, garbage), credential headers / cookies / queries, duplicated headers
  (`dup_headers`) and wire-level mutations (header-name case, separators,
  trailing whitespace, obs bytes, HTTP/1.0).
- `RAWS` → fixed hand-written heads (folding, NUL, LF-only, HTTP/0.9 / 2.0,
  oversized heads, body framing).
- `phases(now)` → file states the generated requests run under (22: stale /
  missing / invalid impersonation, VPN document states, revoked file,
  attributes, policy states).
- `documents(rnd, now)` → seeded mutated policy / attributes / vpn documents
  (valid and malformed): run.py restarts both gates on each and compares the
  load outcome (start-up lines) plus one request.

Every token, cookie and credential value carries a `GDSECRET<nnnn>` marker
(fixtures.SECRETS).
"""

import base64
import copy
import json

from fixtures import (ATTRS, DOMAIN as D, IMP_ID, SECRETS, cert_info, imp_claims, imp_doc, policy_doc, token,
                      vpn_doc)

PATHS = ["/", "/auth", "/auth/vpn", "/portal", "/portal/vpn", "/public-guard", "/public-guard/vpn", "/vpn-required",
         "/signout-guard", "/signin-unavailable", "/signed-out", "/healthz", "/metrics", "/nope", "//auth/vpn",
         "/auth/vpn?x=1", "/auth/vpn#f", "/AUTH/VPN", "/auth/vpn/", "/auth%2fvpn", "http://x/auth/vpn",
         "//portal/vpn", "/portal/vpn?", "/./auth/vpn", "/auth/vpn;p", "///public-guard/vpn", "*", "auth/vpn",
         "/auth/../auth/vpn", "/portal%2Fvpn", "/healthz?", "/public-guard/vpn/"]
HOSTS = [D, f"hub.{D}", f"people.{D}", f"directory.{D}", f"metrics.{D}", f"traefik.{D}", f"auth.{D}", f"enroll.{D}",
         f"mcp.{D}", f"grafana.{D}", f"wiki.{D}", f"pw.{D}", f"both.{D}", f"otp.{D}", f"certs.{D}", f"ghost.{D}",
         f"random.{D}", f"vpnapp.{D}", f"vpnpub.{D}", f"vpnhs.{D}", f"share.{D}", "app.team.org", "team.org",
         "x.y.team.org", "evil.org", "Grafana.EXAMPLE.com.", f"grafana.{D}:443", f"grafana.{D}.", f"x..{D}", "",
         f"hub.{D}:8443", f"VPNAPP.{D}", f"vpnapp.{D}.", f"grafana.{D}, evil.org", "gr\xe1fana.example.com",
         f"a.b.{D}", f"hub.{D}\t", f" hub.{D}", f"HUB.{D}", f"grafana.{D}:0", f"grafana.{D}:65536", "[::1]",
         "127.0.0.1", f"xn--grafana.{D}", f"-x.{D}", f"{'a' * 64}.{D}", f"grafana.{D}:\u0664\u0664\u0663",
         f"\u212aanboard.{D}"]
USERS = [None, "bob", "alice", "carol", "root", "portcullis-hub", "Portcullis-Hub", " bob ", "BOB", "", "dup",
         b"b\xe9b", "svc", "alice\t", "al ice", "bob,alice"]
GROUPS = [None, "users_grafana", "users_grafana,users_old", "users_old", "lldap_admin", "admin_g, users_grafana",
          "users_grafana,__portcullis_deny__", "users_vpn", "users_team", "users_wiki", "lldap_admin,users_vpn,users_wiki",
          " users_grafana ", "USERS_GRAFANA", "", ",,", "users_grafana,admin_g,users_vpn,users_team,lldap_admin,users_wiki"]
AMRS = [["hwk"], ["spk"], ["pwd"], ["inv"], [], ["mtls"], ["file"], ["mtls", "hwk"], ["pwd", "otp"], ["otp"], ["dpk"],
        "hwk", None, ["inv", "spk"], [1, "hwk"], ["HWK"], ["file", "pwd"], ["mtls", "file"]]
URIS = [None, "/", "/admin", "/admin/x", "/%2e%2e/admin", "/x/../admin", "//admin", "/admin%2f", "/ADMIN", "/api/x/1",
        "/%2561dmin", "/a%00b", "/\xe9", "/s/abc", "/s/abc?auth_token=1", "/s/abc?x=1", "/s/a%2fb", "/s/../admin",
        "/p/abc", "/p/ABC", "/signin", "/signin/x", "/api/me/signin", "/vpn/x", "/d?x=1#y", "/admin#x", "/%61dmin",
        "/admin?", "/x%3f/admin", "/s/abc.css", "/" + "a" * 3000, "/%252e%252e/admin", "relative", "",
        "/oauth2/sign_out", "/admin;x", "/s/abc?Auth_Token=1", "/s/abc?auth%5ftoken=1", "/s/abc?a=1&auth_token",
        "/admin%2523", "/%5cadmin", "/s/abc/..%2f..%2fadmin"]
XFF = [None, "10.213.0.5", "10.213.0.6", "10.213.0.7", "100.64.0.7", "1.2.3.4", "1.1.1.1, 10.213.0.5",
       "10.213.0.5, 1.1.1.1", "dup", " 10.213.0.5 ", "010.213.0.5", "10.213.0.5:1234", "::ffff:10.213.0.5"]
LEAVES = ["alice-yubikey", "bob-yubikey", "bob-yubikey-revoked", "bob-browser", "alice-browser", "bob-expired",
          "bob-not-yet-valid", "bob-wrong-ca"]


def _b64(o) -> str:
    return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")


def cert_choices(pki):
    """Certificate header sets: none, Info only, the PEM header with every
    fixture leaf, duplicates, garbage and multi-certificate values."""
    sets = [[], [("X-Forwarded-Tls-Client-Cert-Info", cert_info("bob", 16))],
            [("X-Forwarded-Tls-Client-Cert-Info", cert_info("bob", 96))],
            [("X-Forwarded-Tls-Client-Cert-Info", cert_info("bob", None))],
            [("X-Forwarded-Tls-Client-Cert-Info", "Subject%3D%22CN%3Dx%22")],
            [("X-Forwarded-Tls-Client-Cert", "garbage%%" + SECRETS.new())]]
    for leaf in LEAVES:
        sets.append([("X-Forwarded-Tls-Client-Cert", pki.cert_header(leaf))])
    sets += [
        [("X-Forwarded-Tls-Client-Cert", pki.cert_header("alice-yubikey")),
         ("X-Forwarded-Tls-Client-Cert", pki.cert_header("bob-yubikey"))],
        [("X-Forwarded-Tls-Client-Cert", pki.cert_header("bob-yubikey")),
         ("X-Forwarded-Tls-Client-Cert-Info", cert_info("bob", 16))],
        [("X-Forwarded-Tls-Client-Cert", pki.cert_header("bob-yubikey", "bob-browser"))],
        [("X-Forwarded-Tls-Client-Cert", pki.cert_header("bob-wrong-ca", "bob-yubikey"))],
        [("X-Forwarded-Tls-Client-Cert", pki.leaf_header["bob-yubikey"] + ",%2C" + pki.leaf_header["bob-browser"])],
    ]
    return sets


class RequestGen:
    """Seeded request heads (two shapes, like the review harnesses: `free` is
    every field random, `scenario` a realistic signed-in request with a few
    mutations), then `build` puts them on the wire."""

    def __init__(self, rnd, pki, now, wire_share=0.5):
        self.rnd = rnd
        self.now = now
        self.certs = cert_choices(pki)
        self.pki = pki
        self.wire_share = wire_share

    def claims_for(self, user):
        rnd, now = self.rnd, self.now
        u = user if isinstance(user, str) else (user.decode("latin-1") if user else None)
        c = {}
        amr = rnd.choice(AMRS)
        if amr is not None:
            c["amr"] = amr
        r = rnd.random()
        if r < 0.75:
            c["preferred_username"] = (u or "bob").strip()
        elif r < 0.85:
            c["preferred_username"] = "mallory"
        elif r < 0.9:
            c["preferred_username"] = 5
        if rnd.random() < 0.7:
            c["sid"] = rnd.choice(["s1", "s2", "s-" + str(rnd.randrange(50))])
        r = rnd.random()
        if r < 0.15:
            c.update(imp_claims(now))
        elif r < 0.18:
            c.update(imp_claims(now, until_off=99999))
        elif r < 0.21:
            c.update(imp_claims(now, sub="mallory"))
        elif r < 0.23:
            c["act"] = "x"
        elif r < 0.25:
            c["pc_imp"] = None
        elif r < 0.27:
            c.update(imp_claims(now, sid="f" * 32))
        elif r < 0.29:
            c["act"] = {"sub": "root"}
            c["pc_imp"] = {"id": IMP_ID, "until": 1.5e300}
        elif r < 0.30:
            c.update(imp_claims(now, until_off=-7200))
        return c

    def token_value(self, user):
        rnd = self.rnd
        r = rnd.random()
        if r < 0.85:
            return token(self.claims_for(user))
        s = SECRETS.new()
        return rnd.choice([
            "", s, f"a.b.{s}", f"a.{_b64([1, 2])}.{s}",
            "a." + base64.urlsafe_b64encode(b"\xff\xfe").decode() + "." + s,
            token({"amr": ["hwk"], "preferred_username": "bob", "x": 10 ** 30}),
            "a.eyJhbXIiOlsiaHdrIl0sInByZWZlcnJlZF91c2VybmFtZSI6ImJvYiIsImEiOjEsImEiOjJ9." + s,
            token(None, raw_payload=b'{"amr":["hwk"],"preferred_username":"bob","n":NaN}'),
            token(None, raw_payload=b'{"amr":["hwk"],"preferred_username":"bob","n":"\\ud800"}'),
            token(None, raw_payload=b'[{"amr":["hwk"],"n":Infinity}]'),
            "Bearer " + token({"amr": ["hwk"], "preferred_username": "bob"})])

    def free(self):
        rnd = self.rnd
        path = rnd.choice(PATHS) if rnd.random() < 0.6 else rnd.choice(
            ["/", "/auth/vpn", "/portal", "/public-guard/vpn", "/public-guard"])
        method = "GET" if rnd.random() < 0.93 else rnd.choice(["HEAD", "POST", "OPTIONS", "get", "PUT", "DELETE"])
        hs = []
        if rnd.random() < 0.95:
            hs.append(("X-Forwarded-Host", rnd.choice(HOSTS)))
        if rnd.random() < 0.05:
            hs.append(("X-Forwarded-Host", rnd.choice(HOSTS)))
        user = rnd.choice(USERS)
        if user == "dup":
            hs.append(("X-Auth-Request-Preferred-Username", "bob"))
            hs.append(("X-Auth-Request-Preferred-Username", rnd.choice(["alice", "bob", "portcullis-hub", ""])))
            user = "bob"
        elif user is not None:
            hs.append(("X-Auth-Request-Preferred-Username", user))
        if rnd.random() < 0.9:
            hs.append(("X-Forwarded-Access-Token", self.token_value(user)))
        if rnd.random() < 0.3:
            hs.append(("Authorization", "Bearer " + self.token_value(user)))
        if rnd.random() < 0.05:
            hs.append(("X-Forwarded-Access-Token", self.token_value(user)))
        g = rnd.choice(GROUPS)
        if g is not None:
            hs.append(("X-Auth-Request-Groups", g))
        if rnd.random() < 0.05:
            hs.append(("X-Auth-Request-Groups", "lldap_admin"))
        if rnd.random() < 0.7:
            hs.append(("X-Auth-Request-Email", rnd.choice(["bob@example.com", " e@x ", "", "\xe9@x"])))
        if rnd.random() < 0.3:
            hs.append(("X-Auth-Request-User", rnd.choice(["root", "alice"])))
        if rnd.random() < 0.2:
            hs.append((rnd.choice(["X-Forwarded-User", "X-Forwarded-Impersonator", "X-Forwarded-Impersonation",
                                   "X-Forwarded-Attr-City", "X-Forwarded-Groups", "X-Forwarded-Email"]), "forged"))
        uri = rnd.choice(URIS)
        if uri is not None:
            if "auth_token" in uri.lower() and "=" in uri:
                uri = uri.replace("=1", "=" + SECRETS.new())
            hs.append(("X-Forwarded-Uri", uri))
        if rnd.random() < 0.04:
            hs.append(("X-Forwarded-Uri", "/admin"))
        if rnd.random() < 0.8:
            hs.append(("X-Forwarded-Method", rnd.choice(["GET", "POST", "HEAD", "get", "", "PATCH"])))
        x = rnd.choice(XFF)
        if x == "dup":
            hs.append(("X-Forwarded-For", "1.2.3.4"))
            hs.append(("X-Forwarded-For", "10.213.0.5"))
        elif x is not None:
            hs.append(("X-Forwarded-For", x))
        if rnd.random() < 0.5:
            hs += rnd.choice(self.certs)
        if rnd.random() < 0.15:
            hs.append(("Cookie", rnd.choice(["sess=", "a=", "_oauth2_proxy=", "SESS="]) + SECRETS.new()))
        if rnd.random() < 0.1:
            hs.append((rnd.choice(["X-Api-Key", "x-api-key", "X_Api_Key"]), SECRETS.new()))
        if rnd.random() < 0.15:
            hs.append(("Origin", rnd.choice([f"https://{D}", "https://evil.org", "null", f"https://auth.{D}"])))
            hs.append(("Sec-Fetch-Site", rnd.choice(["same-origin", "cross-site", "none", "same-site"])))
        if rnd.random() < 0.1:
            hs.append(("User-Agent", "UA \xe9"))
        if rnd.random() < 0.1:
            hs.append(("X-Real-Ip", "1.2.3.4"))
        if rnd.random() < 0.3:
            rnd.shuffle(hs)
        if rnd.random() < 0.05:
            hs = [(k.lower() if rnd.random() < 0.5 else k.upper(), v) for k, v in hs]
        return method, path, hs

    SCEN = [
        # (path, host, user, groups, amr, xff, cert, impersonated)
        ("/", f"grafana.{D}", "bob", "users_grafana,admin_g", ["hwk"], None, None, False),
        ("/", f"grafana.{D}", "alice", "users_grafana", ["spk"], None, None, False),
        ("/", f"grafana.{D}", "alice", "users_grafana", ["hwk"], None, None, True),
        ("/", f"wiki.{D}", "alice", "users_wiki", ["hwk"], None, None, True),
        ("/", f"wiki.{D}", "bob", "users_wiki", ["mtls"], None, "bob-yubikey", False),
        ("/", f"wiki.{D}", "bob", "users_wiki", ["mtls"], None, "bob-yubikey-revoked", False),
        ("/", f"both.{D}", "bob", "", ["mtls", "hwk"], None, "bob-yubikey", False),
        ("/", f"certs.{D}", "bob", "", ["file"], None, "bob-browser", False),
        ("/", f"certs.{D}", "alice", "", ["mtls"], None, "alice-yubikey", True),
        ("/", f"pw.{D}", "bob", "", ["file"], None, "bob-browser", False),
        ("/", f"pw.{D}", "bob", "", ["pwd"], None, None, False),
        ("/", f"otp.{D}", "bob", "", ["pwd", "otp"], None, None, False),
        ("/", f"hub.{D}", "alice", "lldap_admin", ["hwk"], None, None, True),
        ("/", f"hub.{D}", "bob", "lldap_admin", ["hwk"], None, None, False),
        ("/", f"people.{D}", "bob", "", ["pwd"], None, None, False),
        ("/", f"people.{D}", "alice", "", ["hwk"], None, None, True),
        ("/", "app.team.org", "bob", "users_team", ["pwd"], None, None, False),
        ("/", f"random.{D}", "carol", "", ["spk"], None, None, False),
        ("/auth/vpn", f"vpnapp.{D}", "bob", "users_vpn", ["hwk"], "10.213.0.5", None, False),
        ("/auth/vpn", f"vpnapp.{D}", "alice", "users_vpn", ["hwk"], "10.213.0.6", None, True),
        ("/auth/vpn", f"vpnapp.{D}", "carol", "users_vpn", ["spk"], "10.213.0.7", None, False),
        ("/auth/vpn", f"vpnapp.{D}", "bob", "users_vpn", ["hwk"], "100.64.0.7", None, False),
        ("/auth/vpn", f"vpnhs.{D}", "bob", "", ["hwk"], "100.64.0.7", None, False),
        ("/auth/vpn", f"vpnpub.{D}", "bob", "", ["hwk"], "10.213.0.5", None, False),
        ("/auth/vpn", f"hub.{D}", "bob", "lldap_admin", ["hwk"], "10.213.0.5", None, False),
        ("/auth/vpn", f"people.{D}", "bob", "", ["spk"], "10.213.0.5", None, False),
        ("/portal", D, "bob", "users_grafana,users_wiki", ["hwk"], None, None, False),
        ("/portal", D, "alice", "users_grafana", ["hwk"], None, None, True),
        ("/portal", D, "bob", "users_team", ["mtls"], None, "bob-yubikey", False),
        ("/portal/vpn", D, "bob", "users_wiki", ["hwk"], "10.213.0.5", None, False),
        ("/public-guard", f"share.{D}", None, None, None, None, None, False),
        ("/public-guard", f"vpnpub.{D}", None, None, None, None, None, False),
        ("/public-guard/vpn", f"vpnpub.{D}", None, None, None, "10.213.0.5", None, False),
        ("/public-guard/vpn", f"share.{D}", None, None, None, "10.213.0.5", None, False),
        ("/signout-guard", f"auth.{D}", None, None, None, None, None, False),
        ("/vpn-required", f"vpnapp.{D}", None, None, None, None, None, False),
        ("/signed-out", D, None, None, None, None, None, False),
        ("/signin-unavailable", f"auth.{D}", None, None, None, None, None, False),
    ]
    SCEN_URI = {f"share.{D}": ["/s/abc", "/s/abc.css", "/s/a-b", "/s/abc?auth_token=1", "/x"],
                f"vpnpub.{D}": ["/p/abc", "/p/abc?x=1", "/q"], f"auth.{D}": ["/oauth2/sign_out"]}

    def scenario(self):
        rnd, now = self.rnd, self.now
        path, host, user, groups, amr, xff, cert, imp = rnd.choice(self.SCEN)
        hs = [("X-Forwarded-Host", host)]
        claims = {}
        if user:
            hs.append(("X-Auth-Request-Preferred-Username", user))
            claims = {"amr": amr, "preferred_username": user, "sid": "s-" + str(rnd.randrange(30))}
            if imp:
                claims.update(imp_claims(now))
        if groups is not None:
            hs.append(("X-Auth-Request-Groups", groups))
        hs.append(("X-Auth-Request-Email", f"{user or 'x'}@example.com"))
        uri = rnd.choice(self.SCEN_URI.get(host, ["/", "/x", "/admin/y", "/signin", "/vpn/", "/api/x/1"]))
        if xff:
            hs.append(("X-Forwarded-For", xff))
        if cert:
            hs.append(("X-Forwarded-Tls-Client-Cert", self.pki.cert_header(cert)))
        if path == "/signout-guard":
            hs.append(("X-Forwarded-Method", rnd.choice(["POST", "GET", "post"])))
            hs.append(("Origin", rnd.choice([f"https://auth.{D}", f"https://{D}", "https://evil.org", "null",
                                             f"https://hub.{D}"])))
            hs.append(("Sec-Fetch-Site", rnd.choice(["same-origin", "same-site", "cross-site", "none"])))
        else:
            hs.append(("X-Forwarded-Method", "GET"))
        for _ in range(rnd.choice([0, 0, 1, 1, 2, 3])):
            m = rnd.randrange(16)
            if m == 0:
                claims["amr"] = rnd.choice(AMRS)
            elif m == 1 and user:
                claims["preferred_username"] = rnd.choice(["mallory", user.upper(), " " + user, 7, None])
            elif m == 2:
                claims.update({"act": {"sub": rnd.choice(["root", "Root", "mallory", ""])},
                               "pc_imp": {"id": rnd.choice([IMP_ID, IMP_ID.upper(), "x"]),
                                          "until": rnd.choice([int(now + 7200), int(now + 1e6), "x", None, True])}})
            elif m == 3:
                uri = rnd.choice(URIS) or "/"
            elif m == 4:
                hs = [(k, v) for k, v in hs if k != "X-Forwarded-For"] + [
                    ("X-Forwarded-For", rnd.choice([x for x in XFF if x and x != "dup"]))]
            elif m == 5:
                hs.append(("X-Forwarded-Tls-Client-Cert", self.pki.cert_header(rnd.choice(LEAVES))))
            elif m == 6:
                hs.append(("X-Forwarded-Tls-Client-Cert-Info", cert_info("bob", rnd.choice([16, 17, 18, 96]))))
            elif m == 7:
                hs = [(k, v) for k, v in hs if k != "X-Auth-Request-Groups"] + [
                    ("X-Auth-Request-Groups", rnd.choice([g for g in GROUPS if g is not None]))]
            elif m == 8:
                hs = [(k, v) for k, v in hs if k != "X-Forwarded-Host"] + [("X-Forwarded-Host", rnd.choice(HOSTS))]
            elif m == 9:
                path = rnd.choice(PATHS)
            elif m == 10:
                hs.append(("X-Forwarded-Host", rnd.choice(HOSTS)))
            elif m == 11:
                hs.append((rnd.choice(["X-Forwarded-User", "X-Forwarded-Impersonator", "X-Forwarded-Attr-City",
                                       "X-Auth-Request-User"]), "forged"))
            elif m == 12:
                hs.append(("Authorization", "Bearer " + token({"amr": ["hwk", "mtls"],
                                                               "preferred_username": user or "bob"})))
            elif m == 13:
                hs.append(("Cookie", "sess=" + SECRETS.new()))
            elif m == 14:
                hs.append(("X-Forwarded-Uri", rnd.choice(URIS) or "/"))
            elif m == 15:
                hs = [(k, v) for k, v in hs if k != "X-Forwarded-Method"] + [
                    ("X-Forwarded-Method", rnd.choice(["POST", "HEAD", ""]))]
        if "auth_token=1" in uri:
            uri = uri.replace("auth_token=1", "auth_token=" + SECRETS.new())
        hs.insert(1, ("X-Forwarded-Uri", uri))
        if user or claims:
            hs.append(("X-Forwarded-Access-Token", token(claims)))
        if rnd.random() < 0.2:
            rnd.shuffle(hs)
        return "GET", path, hs

    def next(self):
        m, p, h = self.free() if self.rnd.random() < 0.5 else self.scenario()
        return self.build(m, p, h)

    SEPS = [b": ", b":", b":  ", b":\t", b": \t ", b":\t\t"]
    TAILS = [b"", b" ", b"  ", b"\t", b" \t", b"\t "]
    OBS = [b"\x80", b"\xe9", b"\xff", b"\xa0", b"\xc3\xa9", b"\xfe\xff"]

    def _mixcase(self, k):
        rnd = self.rnd
        r = rnd.random()
        if r < 0.3:
            return "".join(c.upper() if rnd.random() < 0.5 else c.lower() for c in k)
        if r < 0.5:
            return k.lower()
        if r < 0.6:
            return k.upper()
        return k

    def build(self, method, path, hs) -> bytes:
        rnd = self.rnd
        wire = rnd.random() < self.wire_share
        proto = "HTTP/1.0" if wire and rnd.random() < 0.15 else "HTTP/1.1"
        r = f"{method} {path} {proto}\r\n".encode("latin-1")
        hs = list(hs)
        if wire:
            if hs and rnd.random() < 0.2:  # dup_headers: one header again under another spelling
                k, v = rnd.choice(hs)
                hs.insert(rnd.randrange(len(hs) + 1), (self._mixcase(k), v))
            if rnd.random() < 0.1:
                hs.append(("Host", rnd.choice(["gate", f"grafana.{D}", ""])))
        for k, v in hs:
            vb = v if isinstance(v, bytes) else v.encode("latin-1", "replace")
            sep, tail = b": ", b""
            if wire:
                k = self._mixcase(k)
                if rnd.random() < 0.3:
                    sep = rnd.choice(self.SEPS)
                if rnd.random() < 0.3:
                    tail = rnd.choice(self.TAILS)
                if rnd.random() < 0.08:
                    o = rnd.choice(self.OBS)
                    vb = rnd.choice([vb + o, o + vb, vb[: len(vb) // 2] + o + vb[len(vb) // 2:]])
            r += k.encode("latin-1") + sep + vb + tail + b"\r\n"
        conn = b"Connection: close\r\n"
        if wire:
            conn = rnd.choice([b"Connection: close\r\n", b"", b"Connection: keep-alive\r\n",
                               b"connection: Keep-Alive\r\n", b"Connection: close \r\n", b"CONNECTION: close\r\n"])
        return r + conn + b"\r\n"


def raws(gen: RequestGen):
    """Fixed hand-written heads (each sent once per phase run)."""
    tok = token({"amr": ["hwk"], "preferred_username": "bob", "sid": "z"}).encode()
    g = f"grafana.{D}".encode()
    base = b"X-Forwarded-Host: " + g + b"\r\nX-Auth-Request-Preferred-Username: bob\r\nX-Auth-Request-Groups: users_grafana\r\n"
    return [
        b"GET /healthz HTTP/1.0\r\n\r\n",
        b"GET / HTTP/1.1\r\nX-Forwarded-Host: " + g + b"\r\nX-Auth-Request-Preferred-Username: bob\r\n alice\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nX-Forwarded-Host: " + g + b"\r\nX-Auth-Request-Preferred-Username : bob\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nX-Forwarded-Host: " + g + b"\r\nX-Auth-Request-Preferred-Username:bob\r\nX-Auth-Request-Groups: users_grafana\r\nX-Forwarded-Access-Token: " + tok + b"\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nX-Forwarded-Host: " + g + b"\r\nX-Auth-Request-Preferred-Username: bob\x00\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\nX-Forwarded-Host: " + g + b"\nX-Auth-Request-Preferred-Username: bob\nX-Forwarded-Access-Token: " + tok + b"\nConnection: close\n\n",
        b"GET /auth/vpn HTTP/1.1\r\nX-Forwarded-Host: vpnapp.example.com\r\nX-Forwarded-For: 10.213.0.5\r\nX-Auth-Request-Preferred-Username: bob\r\nX-Auth-Request-Groups: users_vpn\r\nX-Forwarded-Access-Token: " + tok + b"\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        b"GET / HTTP/1.1\r\n" + base + b"X-Forwarded-Access-Token: " + tok + b"\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        b"GET / HTTP/2.0\r\nConnection: close\r\n\r\n",
        b"GET /healthz HTTP/0.9\r\n\r\n",
        b"GET /healthz\r\n\r\n",
        b"GET  /healthz HTTP/1.1\r\nConnection: close\r\n\r\n",
        b"G\xe9T /healthz HTTP/1.1\r\nConnection: close\r\n\r\n",
        b"GET /h\xe9althz HTTP/1.1\r\nConnection: close\r\n\r\n",
        b"GET * HTTP/1.1\r\nConnection: close\r\n\r\n",
        b"GET auth/vpn HTTP/1.1\r\nConnection: close\r\n\r\n",
        b"GET /auth/vpn HTTP/1.1\r\nX-Forwarded-Host: vpnapp.example.com\r\nX-Forwarded-Host: " + g + b"\r\nX-Forwarded-For: 10.213.0.5\r\nX-Auth-Request-Preferred-Username: bob\r\nX-Auth-Request-Groups: users_vpn,users_grafana\r\nX-Forwarded-Access-Token: " + tok + b"\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\n" + b"".join(b"X-H%d: v\r\n" % i for i in range(150)) + base + b"Connection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nX-Big: " + b"a" * 70000 + b"\r\n" + base + b"Connection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nX-Forwarded-Host: " + g + b"\r\nX-Auth-Request-Preferred-Username: " + b"b" * 9000 + b"\r\nX-Auth-Request-Groups: users_grafana\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\n" + base + b"X-Forwarded-Access-Token: " + tok + b"\r\nX-Auth-Request-Email: a\x7fb\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\n" + base + b"X-Forwarded-Access-Token: " + tok + b"\r\nX-Auth-Request-Email: a\x01b\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nX-Forwarded-Host: " + g + b"\r\nX-Auth-Request-Preferred-Username: \xff\xfe\r\nX-Auth-Request-Groups: users_grafana\r\nX-Forwarded-Access-Token: " + tok + b"\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\n" + base + b"X-Auth-Request-Preferred-Username: alice\r\nX-Forwarded-Access-Token: " + tok + b"\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\n" + base + b"X-Forwarded-Access-Token: " + tok + b"\r\nX-Auth-Request-Email: \xe9@x\r\nConnection: close\r\n\r\n",
    ]


def phases(now):
    """(name, {file: content or None}) — applied in order; each phase's files
    are written over the previous phase's state. Every timestamp is relative
    to now (fixtures.MARGIN away from it)."""
    base = policy_doc()
    return [
        ("base", {}),
        ("imp-stale", {"impersonation": imp_doc(now, written_ago=7200)}),
        ("imp-missing", {"impersonation": None}),
        ("imp-invalid", {"impersonation": "{not json"}),
        ("imp-target-bob", {"impersonation": imp_doc(now, target="bob")}),
        ("imp-disallowed", {"impersonation": imp_doc(now, allowed=False)}),
        ("imp-ended", {"impersonation": imp_doc(now, ended=True)}),
        ("vpn-missing", {"impersonation": imp_doc(now), "vpn": None}),
        ("vpn-hs-stale", {"vpn": vpn_doc(now, hs_stale=True)}),
        ("vpn-expired", {"vpn": vpn_doc(now, valid=False)}),
        ("vpn-garbage", {"vpn": "[]"}),
        ("rev-alice", {"vpn": vpn_doc(now), "revoked": "11\n"}),
        ("rev-unreadable", {"revoked": None}),
        ("attrs-corrupt", {"revoked": "a0\n", "attributes": "{\"version\": 2, "}),
        ("attrs-missing", {"attributes": None}),
        ("server-mode", {"attributes": ATTRS, "policy": dict(base, vpn=dict(base["vpn"], server_mode=True))}),
        ("policy-truncated", {"policy": json.dumps(base)[:200]}),
        ("policy-v6", {"policy": dict(base, version=6)}),
        ("no-methods", {"policy": dict(base, methods=[])}),
        ("policy-missing", {"policy": None}),
        ("public-links-weird", {"policy": dict(base, vpn=dict(base["vpn"], hosts=dict(
            base["vpn"]["hosts"], **{f"share.{D}": {"via": ["*"], "public_links": 1}})))}),
        ("base-again", {"policy": base}),
    ]


# --- seeded documents ---------------------------------------------------------------

def _paths(o, prefix=()):
    yield prefix
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _paths(v, prefix + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _paths(v, prefix + (i,))


def _get(o, path):
    for p in path:
        o = o[p]
    return o


def _set(o, path, value):
    for p in path[:-1]:
        o = o[p]
    if isinstance(o, dict) or (isinstance(o, list) and path[-1] < len(o)):
        o[path[-1]] = value


VALUES = [None, True, False, 0, -1, 7, 2 ** 64, 1.5, "", "x", "users_grafana", "standard", [], {}, ["hwk"],
          {"op": "any", "items": []}, "2020-01-01T00:00:00Z", "10.213.0.0/22", "\u00e9", "a" * 300]
NAN = object()  # placeholder: replaced by a NaN literal in the text


def mutate_doc(rnd, doc):
    """A JSON text: the document with 1–3 structural mutations, or a textual one."""
    d = copy.deepcopy(doc)
    for _ in range(rnd.choice([1, 1, 2, 3])):
        paths = [p for p in _paths(d) if p]
        if not paths:
            break
        p = rnd.choice(paths)
        r = rnd.random()
        try:
            parent = _get(d, p[:-1])
        except (KeyError, IndexError, TypeError):
            continue
        if r < 0.35:
            _set(d, p, rnd.choice(VALUES))
        elif r < 0.5 and isinstance(parent, dict):
            parent.pop(p[-1], None)
        elif r < 0.6 and isinstance(parent, dict):
            parent[rnd.choice(["zz", "Version", "extra", "hosts2"])] = rnd.choice(VALUES)
        elif r < 0.7 and isinstance(parent, list):
            parent.append(copy.deepcopy(rnd.choice(parent)) if parent else None)
        elif r < 0.8:
            _set(d, p, NAN)
        else:
            v = _get(d, p)
            if isinstance(v, str):
                _set(d, p, rnd.choice([v.upper(), v + ".", " " + v, v[:-1], v + "\x00"]))
    text = json.dumps(d, default=lambda o: "__NAN__").replace('"__NAN__"', rnd.choice(["NaN", "Infinity", "-Infinity"]))
    r = rnd.random()
    if r < 0.08:
        text = text[: rnd.randrange(1, max(2, len(text)))]
    elif r < 0.12:
        text = "\ufeff" + text
    elif r < 0.16:
        text = text.replace('"version"', '"version": 7, "version"', 1)
    elif r < 0.2:
        text = text.replace('"', '"\\ud800', 1) if text.startswith("{") else text
    elif r < 0.22:
        text = "[" * 200 + "]" * 200
    return text


def documents(rnd, now, n):
    """n seeded (kind, label, text) documents for the restart comparison, plus
    a fixed head of each kind's edge cases."""
    bases = {"policy": policy_doc(), "attributes": ATTRS, "vpn": vpn_doc(now)}
    fixed = [
        ("policy", "nan-version", json.dumps(policy_doc()).replace('"version": 7', '"version": NaN')),
        ("policy", "nan-unvalidated", json.dumps(dict(policy_doc(), zz_branding=None)).replace("null", "NaN")),
        ("policy", "empty", ""),
        ("policy", "deep", '{"version": 7, "x": ' + "[" * 130 + "]" * 130 + "}"),
        ("attributes", "nan", json.dumps(ATTRS).replace('"Eng"', "NaN")),
        ("attributes", "surrogate", json.dumps(ATTRS).replace('"Eng"', '"\\ud800"')),
        ("vpn", "nan", json.dumps(vpn_doc(now)).replace('"edge_port": 0', '"edge_port": NaN')),
        ("vpn", "bom", "\ufeff" + json.dumps(vpn_doc(now))),
        # Invalid after deep nesting (fix round 2, N1): 200 levels (Python's
        # ValueError) and 30000 (well past Python's limit: RecursionError on
        # the way down, which the attributes and policy loaders don't catch).
        # The Rust gate refuses both as too deep.
        ("attributes", "deep-invalid-200", '{"users": ' + "[" * 199),
        ("attributes", "deep-invalid-far", '{"users": ' + "[" * 29999),
        ("policy", "deep-invalid-far", '{"version": 7, "x": ' + "[" * 29999),
        ("vpn", "deep-invalid-far", '{"version": 1, "x": ' + "[" * 29999),
    ]
    out = list(fixed)
    kinds = sorted(bases)
    for i in range(max(0, n - len(fixed))):
        kind = kinds[i % len(kinds)]
        out.append((kind, f"seeded-{i}", mutate_doc(rnd, bases[kind])))
    return out
