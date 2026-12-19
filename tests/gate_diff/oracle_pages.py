"""Task 11 oracle generator: every HTML page group-gate.py renders
(pages.json).

`generate_pages_vectors()` records, per module loaded with a
PORTCULLIS_DOMAIN (valid ones, an empty one and HTML-hostile invalid
ones: `DOMAIN_OK` false, `form_action` 'none'):

- the constants: FAVICON_LINK, MARK_HTML, the three style sheets and the
  four CSP header values (their sha256 hashes over the style bytes);
- `html.escape` and `_svg_url` over a hostile corpus (`<script>`,
  quotes of both kinds, `&`, RTL / bidi controls, emoji, 4 KiB names);
- `urllib.parse.urlsplit(u)`'s `scheme`, `username`, `hostname` (or the
  ValueError) and `_safe_url(u, domains)` over hand-made and SEEDED URLs
  (brackets, IPv6 / IPvFuture, userinfo, NFKC-hostile netlocs, case,
  C0 / tab / newline clean-up) and PR #166's hostile classes
  (SAFE_URL_HOSTILE); `ipaddress.ip_address` (IPv6) validity; the code
  points whose NFKC holds one of `/?#@:`; every code point `_safe_url`
  refuses anywhere in a URL (`safe_url_refused_chars`);
- `signout_form`, `render_site_bar`, `render_portal` (BrandingTest /
  SignOutTest / ImpersonationTest inputs plus SEEDED portal documents
  with every JSON value type in every field), `render_banner`,
  `render_stepup_page`, `render_certificate_page`, `render_needs_page`
  (SigninPart2Test's rules and SEEDED rules / sessions / set-up sets,
  normal and impersonated), `render_ended_page`, `render_signout_page`,
  `render_signin_unavailable_page`, `render_signed_out_page`,
  `render_vpn_page`, `_methods_html`, `app_name` (from a portal file);
  the `_deny` body;
- each page as its UTF-8 bytes (the handler writes `page.encode()`),
  base64, or the exception's class name when Python raises.

Deterministic (fixed seed), so `oracle.py --check` compares byte for byte.
"""

import base64
import hashlib
import html
import importlib.util
import ipaddress
import json
import os
import random
import tempfile
import types
import unicodedata
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
GATE_PATH = REPO_ROOT / "tests" / "gate_diff" / "python" / "group-gate.py"
SEED = 1112
SAMPLE = 24

MAIN = "example.com"
DOMAINS = [MAIN, "a-b.example.org", "", "bad_domain", '<b>"x\'&.com']

IMP_ID = "0f3c" + "a" * 28
NOW = 1800000000.0

HOSTILE = [
    "", "x", "alice", "<script>alert(1)</script>", "\"quoted\"", "'single'", "a & b", "&amp;", "<>&\"'",
    "\u202eevil\u202c", "\u05e9\u05dc\u05d5\u05dd", "\u0627\u0644\u0639\u0631\u0628\u064a\u0629",
    "\U0001f600 \U0001f3f3\ufe0f\u200d\U0001f308",
    "caf\u00e9", "\u00e9\u0301", "\u0000\u0001\u001f\u007f", "line\nbreak\r\ttab", "\u2028\u2029", "\ufeff",
    "N" * 4096, ("<\"'&>" * 820)[:4096], "\U0010ffff", "javascript:alert(1)", "{x} {{y}}", "%s %d %%",
    "\\backslash\\", "&#x27;", "]]>", "<!--", "</style><script>",
]


def _load(domain):
    saved = os.environ.copy()
    try:
        os.environ["PORTCULLIS_DOMAIN"] = domain
        os.environ.pop("GATE_MAP", None)
        spec = importlib.util.spec_from_file_location("group_gate_pages", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


def b64(page: bytes) -> str:
    return base64.b64encode(page).decode()


def _page(fn):
    """{"b64": bytes} or {"error": exception class}; str results encoded
    like the handler encodes them."""
    try:
        out = fn()
    except Exception as e:  # noqa: BLE001
        return {"error": type(e).__name__}
    if isinstance(out, str):
        return {"str": out}
    return {"b64": b64(out)}


# ── URLs ─────────────────────────────────────────────────────────────

URLS = [
    "https://wiki.example.com/", "HTTPS://Wiki.EXAMPLE.com/x", "https://user@wiki.example.com/",
    "https://@wiki.example.com/", "https://:pw@wiki.example.com/", "https://user:pw@wiki.example.com/",
    "http://wiki.example.com/", "https://evil.com/", "https://example.com.evil.com/", "https://example.com",
    "https://EXAMPLE.COM", "https://xexample.com/", "https://[::1]/", "https://[::1", "https://a]b/",
    "https://\uff45xample.com/", "https://wiki.example.com\uff1a443/", "https://\u2100.example.com/",
    "https://wiki.example.com:443/", "https://wiki.example.com:x/", "javascript:alert(1)",
    "https://wiki.example.com/\"><script>alert(1)</script>", " https://wiki.example.com/",
    "\x00\x1f https://wiki.example.com/", "\thttps://wi\nki.exa\rmple.com/", "https://wiki.example.com/ ",
    "https://[v1.x]/", "https://[V1a.x]/", "https://[v.x]/", "https://[vg.x]/", "https://[1.2.3.4]/",
    "https://[fe80::1%eth0]/", "https://[fe80::1%]/", "https://[FE80::1%EtH0]/", "https://[::ffff:1.2.3.4]/",
    "https://[::ffff:1.2.3]/", "https://[1:2:3:4:5:6:7:8]/", "https://[1:2:3:4:5:6:7:8:9]/",
    "https://[1::2::3]/", "https://[:1:2:3:4:5:6:7]/", "https://[1:2:3:4:5:6:7:]/", "https://[::]/",
    "https://[12345::]/", "https://[g::]/", "https://x[::1]/", "https://[::1]x/", "https://[::1]:443/",
    "https://u@[::1]:443/", "https://[a]@wiki.example.com/", "https://[a]@vwiki.example.com/",
    "https://x.team-b.test/", "https://grafana.example.com:8443/", "https://WIKI.EXAMPLE.COM./",
    "https://\u00df.example.com/", "https://\u0130.example.com/", "https://\u212a.example.com/",
    "https://wiki.example.com?q=1", "https://wiki.example.com#frag", "https://wiki.example.com\\x/",
    "//wiki.example.com/", "https:wiki.example.com", "https:/wiki.example.com", "https:///wiki.example.com",
    "1https://wiki.example.com/", "h+t.p-s://wiki.example.com/", "ht%tps://wiki.example.com/",
    "\u00e9https://wiki.example.com/", "https://wiki.example.com\u2047/", "https://wiki.\ufe55example.com/",
    "https://wiki.example.com@evil.com/", "https://evil.com@wiki.example.com/", "https://a@b@wiki.example.com/",
    "https://wiki.example.com%2f/", "https://xn--bcher-kva.example.com/", "https://b\u00fccher.example.com/",
    "https://wiki.example.com:/", "https://a.b.c.d.e.example.com/", "https://-x.example.com/",
    "https://", "https:", "", "https://%/", "https://\u2048.example.com/", "https://[\uff1a:1]/",
    "https://\u2a74.example.com/", "https://wiki.example.com\ufe13x/", "https://w%40iki.example.com/",
    "https://wiki.example.com\u00a0/", "https://WIKI.\u0130XAMPLE.COM/", "https://[::1%25eth0]/",
    "https://[::1%a%b]/", "https://[0:0:0:0:0:0:1.2.3.4]/", "https://[::1.2.3.4.5]/",
    "https://[::01.2.3.4]/", "https://[::256.2.3.4]/", "https://[0000:0000::]/", "https://[00000::]/",
    "https://[" + "1:" * 22 + "1]/", "https://[1::]/", "https://[::1:]/", "https://[1:]/",
]

IPV6 = ["::1", "::", "1::", "::1:", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:9", "1::2::3", ":1:2:3:4:5:6:7",
        "1:2:3:4:5:6:7:", "fe80::1%eth0", "fe80::1%", "fe80::1%a%b", "::ffff:1.2.3.4", "::ffff:1.2.3",
        "::ffff:01.2.3.4", "::ffff:256.1.1.1", "1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "12345::",
        "g::", "::G", "ABCD::ef01", "1.2.3.4", "", ":", ":::", "1:2", "1:2:3", "::1/64",
        "0:0:0:0:0:0:0:0", "0000:0000:0000:0000:0000:0000:0000:0000", "00000::", "\u0661::",
        "1:" * 22 + "1", "1:" * 7 + ":", "::%x", "a::b%x/y", "::\u00e9", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8",
        "1::3:4:5:6:7:8", "1:2:3:4::5:6:7:8", "%x", "::ffff:1.2.3.4%z", "::1.2.3.4.5", "1:2:3:4:5:6:7:8%"]


# PR #166's classes (SafeUrlTest's inputs plus each class at each place):
# backslash, tab / CR / LF, C0 controls and DEL, Unicode spaces, full-width
# dots / slash / backslash / at, percent-encoded authority bytes,
# brackets, userinfo, empty / signed / long / > 65535 ports, `_` in a
# label, empty labels, trailing dot, ordinary URLs (kept unchanged).
_SPACES = [chr(c) for c in range(0x20)] + ["\x7f", " ", "\u00a0", "\u0085", "\u1680", "\u2000", "\u200a",
                                         "\u2028", "\u2029", "\u202f", "\u205f", "\u3000", "\u180e", "\u200b",
                                         "\ufeff", "\u00ad"]
SAFE_URL_HOSTILE = [
    "https://wiki.example.com/", "https://example.com", "https://example.com/",
    "https://WIKI.Example.COM/Path?q=1#frag", "HTTPS://wiki.example.com/",
    "https://a.b.example.com:8443/x/%2e%2e/y?next=https://evil.org/#@evil.org",
    "https://wiki.example.com:443/", "https://wiki.example.com:65535/", "https://wiki.example.com:0/",
    "https://wiki.example.com:00443/", "https://wiki.example.com:000000/", "https://wiki.example.com:65536/",
    "https://wiki.example.com:99999/", "https://wiki.example.com:123456/", "https://wiki.example.com:+443/",
    "https://wiki.example.com:-1/", "https://wiki.example.com::443/", "https://wiki.example.com:/",
    "https://wiki.example.com:443:443/", "https://wiki.example.com:\u0664\u0664\u0663/",
    "https://wiki.example.com:\uff14\uff14\uff13/", "https://xn--e1afmkfd.example.com/",
    "https://app.team-b.test/", "https://team-b.test/x", "https://x.a-b.example.org/",
    "https://evil.example\\.example.com/", "https://evil.org\\.example.com/", "https://wiki.example.com\\@evil.org/",
    "https://wiki.example.com/\\evil.org", "https:\\\\wiki.example.com/", "https:/\\wiki.example.com/",
    "https://wiki.example\uff0ecom/", "https://wiki\u3002example.com/", "https://wiki\uff61example.com/",
    "https://evil.org\uff3c.example.com/", "https://evil.org\uff0f.example.com/",
    "https://evil.org\uff20wiki.example.com/", "https://\uff57iki.example.com/", "https://wiki.exampl\u00e9.com/",
    "https://wi\u00adki.example.com/", "https://wi\u200bki.example.com/", "https://wi\u200dki.example.com/",
    "https://evil.org%5C.example.com/", "https://evil.org%5c.example.com/", "https://evil.org%2F.example.com/",
    "https://evil%2Eorg.example.com/", "https://wiki.example%2Ecom/", "https://evil.org%40wiki.example.com/",
    "https://wiki.example.com%3A443/", "https://%77iki.example.com/", "https://evil.org%252F.example.com/",
    "https://wiki.example.com/%5C%2F%40", "https://user@wiki.example.com/", "https://user:pw@wiki.example.com/",
    "https://@wiki.example.com/", "https://:@wiki.example.com/", "https://example.com@evil.org/",
    "https://[::1]/", "https://[::1].example.com/", "https://x[::1].example.com/", "https://wiki.example.com]/",
    "https://wiki.example.com[/", "https://[wiki.example.com]/", "https://wiki.example.com./",
    "https://wiki..example.com/", "https://.wiki.example.com/", "https://_wiki.example.com/",
    "https://wi_ki.example.com/", "https://-wiki.example.com/", "https://wiki-.example.com/",
    "https://" + "a" * 63 + ".example.com/", "https://" + "a" * 64 + ".example.com/",
    "https://" + ("a" * 60 + ".") * 5 + "example.com/", "https://example.com.evil.org/", "https://evilexample.com/",
    "https:wiki.example.com/", "https:/wiki.example.com/", "https:///wiki.example.com/", "//wiki.example.com/",
    "http://wiki.example.com/", "javascript:alert(1)//wiki.example.com/", "https://evil.org#@wiki.example.com/",
    "https://evil.org?@wiki.example.com/", "https://evil.org/.example.com", "https://", "https://:443/",
    "https://1.2.3.4/", "https://127.0.0.1.example.com/", "https://WIKI.\u0130XAMPLE.COM/",
    "https://wiki.\u212aexample.com/", "https://wiki.example.com\u2047/",
] + [u for c in _SPACES for u in (
    f"https://evil.org{c}.example.com/", f"https://wiki.example.com{c}/", f"{c}https://wiki.example.com/",
    f"https://wiki.example.com/{c}", f"https:/{c}/wiki.example.com/", f"https://wiki.example.com/x{c}",
    f"ht{c}tps://wiki.example.com/", f"https://wiki.example.com:4{c}43/")]

# The URL every refused-character probe starts from (a kept one).
SAFE_URL_PROBE = "https://wiki.example.com/"


def _safe_url_refused_chars(gg):
    """Every code point c (surrogates aside) for which `_safe_url` drops
    SAFE_URL_PROBE + c on the main domain: `\\`, C0, DEL, str.isspace()."""
    return [c for c in range(0x110000) if not 0xD800 <= c < 0xE000
            and gg._safe_url(SAFE_URL_PROBE + chr(c)) == ""]


def _rand_url(rng):
    hosts = ["wiki.example.com", "example.com", "EXAMPLE.com", "x.a-b.example.org", "evil.com",
             "x.team-b.test", "[::1]", "[v1.x]", "\uff45x.example.com", "\u2100", "w\u0131ki.example.com",
             "", "a@b", ":", "[", "]", "%", "\u00e9.example.com", "x.bad_domain"]
    schemes = ["https", "HTTPS", "http", "", "ftp", "h-t", "1x"]
    parts = [rng.choice(schemes), rng.choice([":", "://", ":/", "//", ""]),
             rng.choice(["", "u@", "@", "u:p@", "[a]@"]), rng.choice(hosts),
             rng.choice(["", ":443", ":", ":x", "\uff1a1"]), rng.choice(["", "/", "/p?q#f", "?x", "#y", "\\"])]
    u = "".join(parts)
    if rng.random() < 0.2:
        i = rng.randrange(len(u) + 1)
        u = u[:i] + rng.choice(["\t", "\n", "\r", " ", "\x00", "\u3000", "\ufe56", "\uff0f", "@", "[", "]"]) + u[i:]
    return u


def _urlsplit_case(u):
    try:
        p = urllib.parse.urlsplit(u)
    except ValueError:
        return [u, None]
    return [u, {"scheme": p.scheme, "netloc": p.netloc, "username": p.username, "hostname": p.hostname}]


def _ipv6_ok(text):
    try:
        ipaddress.IPv6Address(text)
        return True
    except ValueError:
        return False


def _nfkc_chars():
    return [c for c in range(0x80, 0x110000) if not 0xD800 <= c < 0xE000
            and any(x in unicodedata.normalize("NFKC", chr(c)) for x in "/?#@:")]


# ── portal documents ─────────────────────────────────────────────────

def _rand_value(rng, strings):
    return rng.choice([None, True, False, 0, -0, 5, 1.5, 0.0, 1e300, 10 ** 30, "", [], {}, [1, "a"],
                       {"k": "v"}, rng.choice(strings), rng.choice(strings), rng.choice(strings)])


def _rand_app(rng, urls):
    strings = HOSTILE[:20] + ["users_wiki", "lldap_admin", "__portcullis_deny__", "Wiki", "\U0001f4da\U0001f4d6x"]
    a = {}
    for key in ("id", "name", "description", "note", "icon", "access_group"):
        r = rng.random()
        if r < 0.3:
            continue
        if key == "access_group" and r < 0.7:
            a[key] = rng.choice(["", "users_wiki", "lldap_admin", "__portcullis_deny__", "other", None])
        else:
            a[key] = _rand_value(rng, strings)
    r = rng.random()
    if r < 0.1:
        pass
    elif r < 0.2:
        a["urls"] = rng.choice([[], "abc", 5, True, 0, None, {"url": "https://wiki.example.com/"}, 1.5, ""])
    else:
        a["urls"] = []
        for _ in range(rng.randrange(4)):
            if rng.random() < 0.1:
                a["urls"].append(rng.choice(["https://wiki.example.com/", 5, None, []]))
                continue
            u = {}
            if rng.random() < 0.9:
                u["url"] = rng.choice(urls) if rng.random() < 0.8 else _rand_value(rng, strings)
            if rng.random() < 0.7:
                u["label"] = _rand_value(rng, strings)
            a["urls"].append(u)
    return a


BRANDING_APPS = [
    {"id": "wiki", "name": "Wiki", "description": "Docs", "icon": "\U0001f4da",
     "urls": [{"label": "Open", "url": "https://wiki.example.com/"}], "access_group": "users_wiki"},
    {"id": "open", "name": "Open app", "urls": [{"label": "Go", "url": "https://open.example.com/"},
                                                {"label": "Bad", "url": "https://evil.com/"}]},
    {"id": "secret", "name": "Secret", "urls": [{"label": "S", "url": "https://secret.example.com/"}],
     "access_group": "__portcullis_deny__"},
    {"id": "samba", "name": "Samba", "urls": [], "note": "No web page: file sharing over SMB",
     "access_group": "users_samba"},
    {"id": "test", "name": "Test", "urls": [], "note": "<script>alert(1)</script>", "access_group": ""},
    {"id": "scans", "name": "Scans", "urls": [], "access_group": "users_scans"},
    {"id": "ext", "name": "Ext", "urls": [{"label": "b", "url": "https://grafana.team-b.test/"}]},
    {"id": "h", "name": "<b>\"x'&", "description": "<i>&amp;</i>", "icon": "<scr>ipt",
     "urls": [{"label": "<l>", "url": "https://wiki.example.com/?a=1&b=\"2\""}]},
]


def _portal_cases(gg, domain, rng):
    out = []
    groups_sets = [[], ["users_wiki"], ["lldap_admin"], ["users_wiki", "users_samba", "users_scans"],
                   ["lldap_admin", "users_wiki", "__portcullis_deny__"], ["<b>"]]
    banner = gg.render_banner({"id": IMP_ID, "admin": "root", "target": "alice", "reason": "checking quota",
                               "until": NOW + 600, "ended": None}, NOW, domain)
    fixed = [(None, []), ([], []), (BRANDING_APPS, ["team-b.test"]), (BRANDING_APPS, [])]
    for apps, doms in fixed:
        for user in ["bob", "alice", '<b>"x', "\u202eroot", "N" * 4096]:
            for groups in groups_sets:
                for b, imp in (("", False), (banner, True), ("<div>raw</div>", False)):
                    if rng.random() < 0.6 and not (apps is None or apps == []):
                        continue
                    out.append(_portal_case(gg, user, groups, apps, domain, doms, b, imp))
    urls = URLS + [_rand_url(rng) for _ in range(40)]
    for _ in range(140):
        apps = [_rand_app(rng, urls) for _ in range(rng.randrange(1, 6))]
        groups = rng.choice(groups_sets)
        doms = rng.choice([[], ["team-b.test"], ["a-b.example.org", "team-b.test"]])
        out.append(_portal_case(gg, rng.choice(["bob", "alice"]), groups, apps, domain, doms, "",
                                rng.random() < 0.2))
    return out


def _portal_case(gg, user, groups, apps, domain, doms, banner, imp):
    text = json.dumps(apps)
    value = json.loads(text)
    return {"user": user, "groups": groups, "apps": text, "domain": domain, "domains": doms, "banner": banner,
            "impersonated": imp,
            "page": _page(lambda: gg.render_portal(user, set(groups), value, domain, doms, banner=banner,
                                                   impersonated=imp))}


# ── sign-in pages ────────────────────────────────────────────────────

RULES = [
    {"op": "any", "items": ["security_key", "yubikey_cert"]},
    {"op": "any", "items": ["passkey_synced"]},
    {"op": "all", "items": ["yubikey_cert", "security_key"]},
    {"op": "all", "items": ["passkey_synced", "totp"]},
    {"op": "all", "items": ["password", "totp"]},
    {"op": "any", "items": ["password", {"op": "all", "items": ["passkey_device", "security_key"]}]},
    {"op": "all", "items": ["passkey_device", "security_key"]},
    {"op": "any", "items": ["browser_cert", "yubikey_cert", "passkey_device"]},
    {"op": "any", "items": [{"op": "all", "items": ["password", "browser_cert"]},
                            {"op": "all", "items": ["totp", "passkey_synced"]}, "security_key"]},
    {"op": "all", "items": ["password", {"op": "any", "items": ["totp", "security_key", "yubikey_cert"]}]},
    {"op": "any", "items": ["password"]},
]

METHODS = ["password", "totp", "passkey_synced", "browser_cert", "passkey_device", "security_key", "yubikey_cert"]


def _rand_set(rng):
    return sorted(m for m in METHODS if rng.random() < 0.3)


def _rand_rule(rng, depth=1):
    items = []
    for _ in range(rng.randrange(1, 4)):
        if depth < 3 and rng.random() < 0.3:
            items.append(_rand_rule(rng, depth + 1))
        else:
            items.append(rng.choice(METHODS))
    return {"op": rng.choice(["any", "all"]), "items": items}


def _imp_rec(admin="root", target="alice", reason="checking quota", until=NOW + 25 * 60 + 30):
    return {"id": IMP_ID, "admin": admin, "target": target, "reason": reason, "until": until, "ended": None}


def _with_now(gg, fn):
    saved = gg.time
    gg.time = types.SimpleNamespace(time=lambda: NOW)
    try:
        return fn()
    finally:
        gg.time = saved


def _rule_ok(gg, node):
    return gg.validate_rule(node, set(METHODS)) is None


def _needs_cases(gg, domain, rng):
    out = []
    apps = ["App", "Grafana", "<script>x</script>", "\"'&", "\u202eA", "N" * 4096]
    fixed = [
        ("Grafana", ["password"], RULES[0], ["password"], False),
        ("Grafana", ["password"], RULES[0], ["password"], True),
        ("App", [], RULES[5], [], True),
        ("App", ["security_key", "passkey_synced"], RULES[2], ["security_key"], False),
        ("App", [], RULES[5], None, True),
        ("App", ["passkey_synced"], RULES[3], ["passkey_synced"], False),
        ("App", ["passkey_synced"], RULES[3], ["passkey_synced", "totp"], False),
        ("App", ["passkey_synced"], RULES[3], ["passkey_synced"], True),
        ("App", [], RULES[6], [], True),
        ("App", ["security_key", "yubikey_cert"], RULES[0], None, False),
        ("App", ["passkey_synced"], RULES[0], None, False),
    ]
    cases = list(fixed)
    for _ in range(160):
        node = rng.choice(RULES) if rng.random() < 0.4 else _rand_rule(rng)
        if not _rule_ok(gg, node):
            continue
        set_up = None if rng.random() < 0.3 else _rand_set(rng)
        cases.append((rng.choice(apps), _rand_set(rng), node, set_up, rng.random() < 0.5))
    for app, have, node, set_up, add in cases:
        imp = None
        r = rng.random()
        if r < 0.25:
            imp = rng.choice([_imp_rec(), _imp_rec(admin="<b>", target='"x'), _imp_rec(reason="no"),
                              _imp_rec(until=NOW - 5), _imp_rec(until=NOW + 61)])
        out.append({
            "app": app, "have": have, "node": json.dumps(node), "set_up": set_up, "add_stronger": add,
            "domain": domain, "impersonated": imp, "now": NOW,
            "page": _page(lambda: _with_now(gg, lambda: gg.render_needs_page(
                app, set(have), node, None if set_up is None else set(set_up), add, domain, impersonated=imp))),
        })
    return out


def _banner_cases(gg, domain):
    out = []
    recs = [_imp_rec(), _imp_rec(reason="<script>alert(1)</script> & \u201cq\u201d"),
            _imp_rec(admin="Root"), _imp_rec(admin="<b>"), _imp_rec(target="al ice"), _imp_rec(target=""),
            _imp_rec(reason="no"), _imp_rec(reason="x" * 200), _imp_rec(reason="x" * 201),
            _imp_rec(reason="ok\u202e!"), _imp_rec(reason="emoji \U0001f600 ok"), _imp_rec(admin="a" * 64),
            _imp_rec(admin="a" * 65), _imp_rec(target="a.b_c-d")]
    offsets = [1, -5, 61, 1800, 0, 60, 59.999, 60.001, -1e9, 1e12, 1e300, 0.5, 25 * 60 + 30, -60]
    for rec in recs:
        for off in offsets:
            r = dict(rec, until=NOW + off)
            out.append({"rec": r, "now": NOW, "domain": domain, "html": gg.render_banner(r, NOW, domain)})
    return out


def _simple_cases(gg, domain, rng):
    out = {"stepup": [], "certificate": [], "ended": [], "signout": [], "signin_unavailable": [],
           "signed_out": [], "vpn": [], "methods_html": [], "site_bar": [], "signout_form": [], "deny": []}
    banner = gg.render_banner(_imp_rec(), NOW, domain)
    for app in ["App", "<script>x</script>", "\"'&", "\u202eA", "N" * 4096, "\U0001f600"]:
        for method in METHODS + ["passkey", "bogus", ""]:
            for url in ["https://auth.example.com/x", 'https://auth.example.com/oauth2/start?pc_method=x&rd="><b>']:
                for b in ("", banner):
                    for after in (False, True):
                        if rng.random() < 0.75 and app != "App":
                            continue
                        out["stepup"].append({"app": app, "method": method, "url": url, "banner": b,
                                              "after_setup": after,
                                              "page": _page(lambda: gg.render_stepup_page(app, method, url, banner=b,
                                                                                          after_setup=after))})
        for method in ["yubikey_cert", "browser_cert", "password", "bogus"]:
            for b in ("", banner):
                out["certificate"].append({"app": app, "method": method, "banner": b,
                                           "page": _page(lambda: gg.render_certificate_page(app, method, banner=b))})
    for person in HOSTILE:
        out["ended"].append({"person": person, "domain": domain,
                             "page": _page(lambda: gg.render_ended_page(person, domain))})
    for refused in (False, True):
        out["signout"].append({"domain": domain, "refused": refused,
                               "page": _page(lambda: gg.render_signout_page(domain, refused=refused))})
    out["signin_unavailable"].append({"domain": domain,
                                      "page": _page(lambda: gg.render_signin_unavailable_page(domain))})
    out["signed_out"].append({"domain": domain, "page": _page(lambda: gg.render_signed_out_page(domain))})
    for text in [gg.VPN_REQUIRED_TEXT, gg.VPN_NOT_YOURS_TEXT, gg.VPN_STALE_TEXT] + HOSTILE:
        out["vpn"].append({"text": text, "page": _page(lambda: gg.render_vpn_page(text))})
    for _ in range(60):
        ms = [m for m in METHODS if rng.random() < 0.4]
        for bold in (False, True):
            out["methods_html"].append({"methods": ms, "bold": bold, "html": gg._methods_html(ms, bold=bold)})
    for user in HOSTILE[:12] + ["N" * 4096]:
        for admin in (False, True):
            for imp in (False, True):
                for current in ("portal", "hub", "people", "signin", "other"):
                    if rng.random() < 0.5 and user != "alice":
                        continue
                    out["site_bar"].append({"user": user, "domain": domain, "admin": admin, "impersonated": imp,
                                            "current": current,
                                            "html": gg.render_site_bar(user, domain, admin, imp, current=current)})
    for label, el, cls in [("Sign out", "pn-sign-out", "pn-signout-btn"), ("<b>", '"id', "a'b&c"),
                           ("\u202e", "\U0001f600", ""), ("N" * 4096, "x", "btn")]:
        out["signout_form"].append({"domain": domain, "label": label, "id": el, "cls": cls,
                                    "html": gg.signout_form(domain, label=label, el_id=el, cls=cls)})
    for title in HOSTILE[:14]:
        for body in ["<p>Not signed in.</p>", "<p>raw & <b>html</b></p>"]:
            for b in ("", banner):
                page = f"{gg.FAVICON_LINK}{b}<h1>{gg.MARK_HTML}{html.escape(title)}</h1>{body}".encode()
                out["deny"].append({"title": title, "body": body, "banner": b, "page": {"b64": b64(page)}})
    return out


def _app_name_cases(gg, rng):
    docs = [
        None, "not json", json.dumps({"version": 2, "apps": []}),
        json.dumps({"version": 1, "apps": BRANDING_APPS}),
        json.dumps({"version": 1, "apps": [{"name": "W1", "urls": [{"url": "https://WIKI.example.com/"}]},
                                           {"name": "W2", "urls": [{"url": "https://wiki.example.com/"}]}]}),
        json.dumps({"version": 1, "apps": [{"name": "  ", "urls": [{"url": "https://wiki.example.com/"}]},
                                           {"name": 5, "urls": [{"url": "https://wiki.example.com/"}]},
                                           {"name": "Later", "urls": [{"url": "https://wiki.example.com/"}]}]}),
        json.dumps({"version": 1, "apps": [{"name": "Bad", "urls": [{"url": "https://[::1/"}]},
                                           {"name": "V6", "urls": [{"url": "https://[::1]/"}]},
                                           {"name": "Good", "urls": [{"url": "https://wiki.example.com/"}]}]}),
        json.dumps({"version": 1, "apps": [{"name": "Crash", "urls": 5},
                                           {"name": "Good", "urls": [{"url": "https://wiki.example.com/"}]}]}),
        json.dumps({"version": 1, "apps": [{"name": "Str", "urls": "abc"},
                                           {"name": "Good", "urls": [{"url": "https://wiki.example.com/"}]}]}),
    ]
    urls = URLS + [_rand_url(rng) for _ in range(30)]
    for _ in range(40):
        apps = [_rand_app(rng, urls) for _ in range(rng.randrange(1, 5))]
        docs.append(json.dumps({"version": 1, "apps": apps}))
    hosts = ["wiki.example.com", "WIKI.example.com", "open.example.com", "grafana.team-b.test", "::1", "", "evil.com",
             "\u00df.example.com", "ss.example.com", "x.team-b.test", "example.com", "w\u0131ki.example.com"]
    out = []
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "portal-apps.json")
        saved = gg.PORTAL_FILE
        gg.PORTAL_FILE = path
        try:
            for doc in docs:
                if doc is None:
                    if os.path.exists(path):
                        os.unlink(path)
                else:
                    with open(path, "w") as f:
                        f.write(doc)
                for host in hosts:
                    out.append({"doc": doc, "host": host, "name": _page(lambda: gg.app_name(host))})
        finally:
            gg.PORTAL_FILE = saved
    return out


def _constants(gg):
    return {
        "favicon_link": gg.FAVICON_LINK, "mark_html": gg.MARK_HTML, "portal_css": gg.PORTAL_CSS,
        "signin_css": gg.SIGNIN_CSS, "signed_out_css": gg.SIGNED_OUT_CSS,
        "portal_csp": gg.PORTAL_CSP, "signin_csp": gg.SIGNIN_CSP, "signout_csp": gg.SIGNOUT_CSP,
        "signed_out_csp": gg.SIGNED_OUT_CSP, "form_action": gg._form_action(gg.DOMAIN),
        "arch_url": gg._svg_url(gg.ARCH_SVG), "gate_url": gg._svg_url(gg.GATE_SVG),
        "style_sha256": {name: base64.b64encode(hashlib.sha256(getattr(gg, name).encode()).digest()).decode()
                         for name in ("PORTAL_CSS", "SIGNIN_CSS", "SIGNED_OUT_CSS")},
    }


def generate_pages_vectors():
    rng = random.Random(SEED)
    per_domain = []
    for domain in DOMAINS:
        gg = _load(domain)
        entry = {"env_domain": domain, "domain": gg.DOMAIN, "constants": _constants(gg),
                 "safe_url": [], "banner": _banner_cases(gg, gg.DOMAIN),
                 "needs": _needs_cases(gg, gg.DOMAIN, rng), "portal": _portal_cases(gg, gg.DOMAIN, rng)}
        for u in URLS + [_rand_url(rng) for _ in range(150)]:
            for doms in ([], ["team-b.test"], ["a-b.example.org"]):
                entry["safe_url"].append({"url": u, "domains": doms, "out": _page(lambda: gg._safe_url(u, doms))})
        for u in SAFE_URL_HOSTILE:
            for doms in ([], ["team-b.test"]):
                entry["safe_url"].append({"url": u, "domains": doms, "out": _page(lambda: gg._safe_url(u, doms))})
        entry["safe_url"].append({"url": 5, "domains": [], "out": _page(lambda: gg._safe_url(5, []))})
        entry["safe_url"].append({"url": None, "domains": [], "out": _page(lambda: gg._safe_url(None, []))})
        entry.update(_simple_cases(gg, gg.DOMAIN, rng))
        if domain == MAIN:
            entry["app_name"] = _app_name_cases(gg, rng)
        else:
            # The other domains: a seeded sample of each page list (size).
            for key in ("portal", "needs", "stepup", "certificate", "ended", "site_bar", "deny", "banner",
                        "methods_html"):
                keep = sorted(rng.sample(range(len(entry[key])), min(SAMPLE, len(entry[key]))))
                entry[key] = [entry[key][i] for i in keep]
        per_domain.append(entry)
    gg = _load(MAIN)
    return {
        "escape": [[s, html.escape(s, quote=True)] for s in HOSTILE],
        "svg_url": [[s, gg._svg_url(s)] for s in HOSTILE + [gg.ARCH_SVG, gg.GATE_SVG, gg.MARK_SVG, gg.FAVICON_SVG]],
        "urlsplit": [_urlsplit_case(u) for u in URLS + [_rand_url(rng) for _ in range(600)]],
        "ipv6": [[t, _ipv6_ok(t)] for t in IPV6],
        "nfkc_netloc_chars": _nfkc_chars(),
        "safe_url_probe": SAFE_URL_PROBE,
        "safe_url_refused_chars": _safe_url_refused_chars(gg),
        "unidata_version": unicodedata.unidata_version,
        "domains": per_domain,
    }
