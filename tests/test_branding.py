#!/usr/bin/env python3
"""The branding in the Keycloak login theme: the favicon is a byte copy of
the branding source (sha256 pinned) and template.ftl draws the Raised-gate
mark inline (the branding source's paths, its colours from the shared
tokens). The gate (mockup gate-styles-v2 option A): the arch and the
portcullis art reuse the logo's shapes (portcullis-base.css's data: copies,
drawn on div.pc-arch / div.pc-gate), the stylesheet holds the drop /
rise / still rules, and the theme's script is listed.
Stdlib only: `python3 tests/test_branding.py`."""

import base64
import hashlib
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LOGIN = os.path.join(HERE, "..", "keycloak", "themes", "portcullis", "login")

PINNED = {
    os.path.join("resources", "img", "favicon.ico"):
        "d709cb96a8d612fc471fa02914d674f03972146a1680db98f97f93e46bcea7a1",  # favicon.ico
}

# concept-1-mark-dark.svg's two paths (the bars, the arch)
MARK_BARS = "M5 11h22v2H5z M5 17h22v2H5z M9 7h2v14l-1 2.5-1-2.5z M15 4h2v17l-1 2.5-1-2.5z M21 7h2v14l-1 2.5-1-2.5z"
MARK_ARCH = "M2 30V16a14 14 0 0 1 28 0v14h-3V16a11 11 0 0 0-22 0v14z"


def read(rel, mode="r"):
    with open(os.path.join(LOGIN, rel), mode) as f:
        return f.read()


class ThemeBrandingTest(unittest.TestCase):
    def test_copies_pinned(self):
        for rel, want in PINNED.items():
            with self.subTest(file=rel):
                self.assertEqual(hashlib.sha256(read(rel, "rb")).hexdigest(), want)

    def test_theme_properties_styles(self):
        lines = read("theme.properties").splitlines()
        self.assertIn("styles=css/portcullis-tokens.css css/portcullis-base.css fonts/portcullis-fonts.css css/portcullis.css", lines)

    def test_template_draws_the_mark(self):
        t = read("template.ftl")
        self.assertIn(f'<path class="pc-mark-bars" d="{MARK_BARS}"/>', t)
        self.assertIn(f'<path class="pc-mark-arch" d="{MARK_ARCH}"/>', t)
        self.assertFalse(os.path.exists(os.path.join(LOGIN, "resources", "img", "portcullis-mark.svg")))


class GateTest(unittest.TestCase):
    def test_theme_properties_scripts(self):
        self.assertIn("scripts=js/portcullis-gate.js", read("theme.properties").splitlines())
        self.assertTrue(os.path.isfile(os.path.join(LOGIN, "resources", "js", "portcullis-gate.js")))

    def test_reload_replays_the_drop(self):
        js = read(os.path.join("resources", "js", "portcullis-gate.js"))
        self.assertIn('getEntriesByType("navigation")', js)
        self.assertIn('nav.type === "reload"', js)
        self.assertIn("if (!reload && now - last >= 0 && now - last < WINDOW_MS)", js)

    def test_art_reuses_the_logo(self):
        # The art is portcullis-base.css's data: copies (dark and light): the
        # arch is the 32 x 34 drawing; the gate's bars sit in the top 34 units
        # of a 32 x 68 one, 34 empty below, so every offset (-4 down, -38 up)
        # stays within one image height (Chromium paints a no-repeat SVG
        # background past it as if it wrapped).
        css = read(os.path.join("resources", "css", "portcullis-base.css"))
        svgs = [base64.b64decode(b).decode() for b in re.findall(r'data:image/svg\+xml;base64,([A-Za-z0-9+/=]+)', css)]
        arches = [s for s in svgs if 'viewBox="0 0 32 34"' in s]
        gates = [s for s in svgs if 'viewBox="0 0 32 68"' in s]
        self.assertTrue(arches and gates, "portcullis-base.css has no arch / gate data: copies")
        # The logo's colours: stone #e8edf5, brass #e3ac52 (the gate at 60%).
        self.assertTrue(any('fill="#e8edf5"' in s for s in arches))
        self.assertTrue(any('fill="#e3ac52" opacity=".6"' in s for s in gates))
        for svg in svgs:
            self.assertNotIn("<script", svg)
        # The logo's arch (a 14-radius outer, 12 inner here) run to the foot.
        for arch in arches:
            self.assertIn("a14 14 0 0 1 28 0", arch)
            self.assertIn("a12 12 0 0 0-24 0", arch)
        # The old img/ copies are gone (group-gate's copy test was their last reader).
        for name in ("portcullis-arch.svg", "portcullis-gate.svg"):
            self.assertFalse(os.path.exists(os.path.join(LOGIN, "resources", "img", name)))

    def test_template_renders_the_art(self):
        t = read("template.ftl")
        self.assertIn('<div class="pc-arch" aria-hidden="true"></div>', t)
        self.assertIn('<div class="pc-gate<#if pageId?remove_ending(".ftl") == "portcullis-let-through"> up</#if>" aria-hidden="true"></div>', t)

    def test_stylesheet_moves_the_gate(self):
        css = read(os.path.join("resources", "css", "portcullis.css"))
        for want in ("@keyframes pc-gate-drop", "@keyframes pc-gate-rise", ".pc-gate{animation:pc-gate-drop 460ms .15s both}",
                     'data-page-id="login-portcullis-let-through"', "animation:pc-gate-rise 560ms cubic-bezier(.2,.7,.3,1)",
                     ":has(.pc-alert--danger, #input-error, .kc-feedback-text) .pc-gate", ":has(#kc-error-message) .pc-gate",
                     "@media (prefers-reduced-motion:reduce)"):
            with self.subTest(rule=want):
                self.assertIn(want, css)
        # The Let through page rests UP (not only the animation's fill) and
        # the still / error rules never apply to it; reduced motion: down.
        self.assertIn('#keycloak-bg[data-page-id="login-portcullis-let-through"] .pc-gate{background-position-y:calc(-38 * var(--pc-u));animation:pc-gate-rise', css)
        self.assertIn('.pc-gate-still #keycloak-bg:not([data-page-id="login-portcullis-let-through"]) .pc-gate', css)
        self.assertIn('#keycloak-bg:not([data-page-id="login-portcullis-let-through"]):has(', css)
        self.assertIn('#keycloak-bg[data-page-id="login-portcullis-let-through"] .pc-gate{animation:none;background-position-y:calc(-4 * var(--pc-u))}', css)
        # The drop's overshoot: 0.8 units past down (-4) at 82% of its progress.
        self.assertIn("96.09%{background-position-y:calc(-3.2 * var(--pc-u))", css)


if __name__ == "__main__":
    unittest.main(verbosity=2)
