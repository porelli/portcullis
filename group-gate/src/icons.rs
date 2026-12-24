//! The inline icons the gate's pages draw (plan 10a, `gate.html`): each a
//! constant `<svg class="ic" aria-hidden="true">`, stroked in
//! `currentColor`, sized and coloured by `PAGE_CSS`'s `.ic` rules. Nothing
//! is interpolated into them.
//!
//! The drawings are Lucide's (https://lucide.dev), taken from the plan 10
//! mockups' sprite (`gen/sprite.svg`, `common.py`, `b10.py`); `CERT` and
//! `USB` are the mockups' own drawings in Lucide's style. Lucide is under
//! the ISC License:
//!
//! ISC License
//!
//! Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as
//! part of Feather (MIT). All other copyright (c) for Lucide are held by
//! Lucide Contributors 2022.
//!
//! Permission to use, copy, modify, and/or distribute this software for any
//! purpose with or without fee is hereby granted, provided that the above
//! copyright notice and this permission notice appear in all copies.
//!
//! THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
//! WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
//! MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
//! ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
//! WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
//! ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
//! OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

/// Sign in (Lucide `log-in`).
pub const LOGIN: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><path d="m10 17 5-5-5-5"/><path d="M15 12H3"/></svg>"#;

/// Sign out (Lucide `log-out`).
pub const LOGOUT: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/></svg>"#;

/// A passkey (Lucide `fingerprint`).
pub const FINGERPRINT: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/></svg>"#;

/// A password or a code (Lucide `key-round`).
pub const KEY: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5"/></svg>"#;

/// A certificate (the mockups' drawing: a page with a seal).
pub const CERT: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><circle cx="11" cy="15" r="2.5"/><path d="m12.5 17 1 4-2.5-1.2L8.5 21l1-4"/></svg>"#;

/// A security key / YubiKey (the mockups' drawing: a USB key).
pub const USB: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="7" y="2" width="10" height="9" rx="1"/><path d="M5 11h14v6a5 5 0 0 1-5 5h-4a5 5 0 0 1-5-5z"/><path d="M10 5h1"/><path d="M13 5h1"/></svg>"#;

/// A warning (Lucide `triangle-alert`).
pub const ALERT: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>"#;

/// Information (Lucide `info`).
pub const INFO: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>"#;

/// Refused (Lucide `circle-x`).
pub const XC: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/></svg>"#;

/// Not allowed (Lucide `ban`).
pub const BAN: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/></svg>"#;

/// A link (Lucide `link`).
pub const LINK: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>"#;

/// A person (Lucide `user`).
pub const USER: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>"#;

/// The VPN (Lucide `wifi`).
pub const WIFI: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M12 20h.01"/><path d="M2 8.82a15 15 0 0 1 20 0"/><path d="M5 12.859a10 10 0 0 1 14 0"/><path d="M8.5 16.429a5 5 0 0 1 7 0"/></svg>"#;

/// Signed in as someone else (Lucide `eye`).
pub const EYE: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.88 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.88 0"/><circle cx="12" cy="12" r="3"/></svg>"#;

/// Opens another site (Lucide `external-link`).
pub const EXT: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>"#;

/// No apps (Lucide `box`).
pub const BOXES: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/><path d="m3.3 7 8.7 5 8.7-5"/><path d="M12 22V12"/></svg>"#;

/// Not available yet (Lucide `hourglass`).
pub const HOURGLASS: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M5 22h14"/><path d="M5 2h14"/><path d="M17 22v-4.17a2 2 0 0 0-.59-1.42L12 12l-4.41 4.41A2 2 0 0 0 7 17.83V22"/><path d="M7 2v4.17a2 2 0 0 0 .59 1.42L12 12l4.41-4.41A2 2 0 0 0 17 6.17V2"/></svg>"#;

/// Administration (Lucide `shield-alert`).
pub const SHIELD: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>"#;

/// A server (Lucide `server`).
pub const SERVER: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6 6h.01"/><path d="M6 18h.01"/></svg>"#;

/// People (Lucide `users`).
pub const USERS: &str = r#"<svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>"#;

/// Every icon, by its mockup name (tests).
pub const ALL: [(&str, &str); 20] = [
    ("login", LOGIN),
    ("logout", LOGOUT),
    ("fingerprint", FINGERPRINT),
    ("key", KEY),
    ("cert", CERT),
    ("usb", USB),
    ("alert", ALERT),
    ("info", INFO),
    ("xc", XC),
    ("ban", BAN),
    ("link", LINK),
    ("user", USER),
    ("wifi", WIFI),
    ("eye", EYE),
    ("ext", EXT),
    ("boxes", BOXES),
    ("hourglass", HOURGLASS),
    ("shield", SHIELD),
    ("server", SERVER),
    ("users", USERS),
];
