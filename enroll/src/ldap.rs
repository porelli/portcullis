//! ldap — `getUser`, `userGroups`, `existingUser` (main.go:141, :186,
//! browsercert.go:163) over a port of go-ldap v3.4.15 as they drive it
//! (ruling E6, Task 9). go-ldap's answers are pinned by the Go oracle's
//! ldap_transcript vectors, so this ports it instead of using a crate:
//!
//! - `DialURL` / `parseLDAPURL` / `DialContext.dial` (conn.go): ldap
//!   (tcp, port 389), ldapi (a unix socket: the host, else the path,
//!   else /var/run/slapd/ldapi), "unknown scheme '<s>'"; every dial error
//!   as `LDAP Result Code 200 "Network Error"`; the Dialer's 60 s timeout.
//! - The connection (conn.go): message ids from 1, no request timeout,
//!   `Close` sends no unbind. go-ldap's reader goroutine reads every
//!   packet, adds its descriptions (`addLDAPDescriptions`, ldap.go, which
//!   rewrites paging / Behera control values in place) and hands it to
//!   the request with its message id; others are dropped. With one
//!   request at a time this is a loop over the packets received; a read
//!   error ends the connection with "unable to read LDAP response
//!   packet: <err>", and a later request gets "ldap: connection closed".
//! - `Bind` (bind.go: the empty password refused, the controls decoded,
//!   `GetLDAPError`), `Search` (search.go: entries, referrals, the
//!   done's `parseLDAPResult` and controls; other operations ignored),
//!   `DecodeControl` (control.go, every control it knows), the packet
//!   helpers' errors (packet.go), `EscapeFilter` / `EscapeDN` (ldap.go).
//!   enroll's filters are `(attr=<EscapeFilter(v)>)`, which go-ldap's
//!   `CompileFilter` always turns into an equality match on `v` itself.
//!
//! Not ported (refused, deny-side): `ldaps://` (TLS) and `cldap://`
//! (UDP); the deployment uses ldap://lldap:3890.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use gocompat::strconv::quote_bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::ber::{self, End, Packet, Value};
use crate::config::SecretBytes;

/// go-ldap's `DefaultTimeout` (conn.go:130).
const DIAL_TIMEOUT: Duration = Duration::from_secs(60);
/// Go net.Dialer's default keep-alive idle time.
const KEEPALIVE: Duration = Duration::from_secs(15);
/// The read size (Go's bufio.Reader default).
const READ_SIZE: usize = 4096;

const ERROR_NETWORK: u16 = 200;
const ERROR_EMPTY_PASSWORD: u16 = 206;
const ERROR_MALFORMED: u16 = 207;

/// Go `errNoUser` (main.go).
pub const ERR_NO_USER: &[u8] = b"no such LLDAP user";

/// An LLDAP user (main.go `User`): Go strings, so bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct User {
    pub username: Vec<u8>,
    pub email: Vec<u8>,
    pub first_name: Vec<u8>,
    pub last_name: Vec<u8>,
    pub dn: Vec<u8>,
}

/// An error of the LDAP reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LdapError {
    /// `fmt.Errorf("%w: %s", errNoUser, username)`: errors.Is(errNoUser).
    NoUser(Vec<u8>),
    /// Any other error: Go's err.Error().
    Other(Vec<u8>),
}

impl LdapError {
    /// Go's err.Error().
    pub fn text(&self) -> Vec<u8> {
        match self {
            LdapError::NoUser(u) => {
                let mut t = ERR_NO_USER.to_vec();
                t.extend_from_slice(b": ");
                t.extend_from_slice(u);
                t
            }
            LdapError::Other(t) => t.clone(),
        }
    }

    /// errors.Is(err, errNoUser).
    pub fn is_no_user(&self) -> bool {
        matches!(self, LdapError::NoUser(_))
    }
}

/// existingUser's refusal (browsercert.go:163).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExistingError {
    /// `refuse(404, errNoUser)`: an `*opError` with status 404.
    NotFound,
    /// `fmt.Errorf("ldap lookup: %w", err)`.
    Lookup(Vec<u8>),
}

impl ExistingError {
    /// Go's err.Error().
    pub fn text(&self) -> Vec<u8> {
        match self {
            ExistingError::NotFound => ERR_NO_USER.to_vec(),
            ExistingError::Lookup(t) => {
                let mut out = b"ldap lookup: ".to_vec();
                out.extend_from_slice(t);
                out
            }
        }
    }

    /// The `*opError` status (0 = not an opError).
    pub fn status(&self) -> u16 {
        match self {
            ExistingError::NotFound => 404,
            ExistingError::Lookup(_) => 0,
        }
    }
}

/// A boxed future of the lookup traits.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The LLDAP reads the invite service and the certificate API use (the
/// Go code's `lookupUser` / `userGroups` func fields; tests fake them).
pub trait UserLookup: Send + Sync {
    /// Go `getUser` (`Config.findUser`).
    fn lookup_user<'a>(&'a self, username: &'a [u8]) -> BoxFut<'a, Result<User, LdapError>>;
    /// Go `userGroups`.
    fn user_groups<'a>(&'a self, username: &'a [u8])
        -> BoxFut<'a, Result<Vec<Vec<u8>>, LdapError>>;
}

/// Go `existingUser` (browsercert.go:163): the user named exactly `user`,
/// 404 when there is none, any other failure "ldap lookup: ...".
pub async fn existing_user(lookup: &dyn UserLookup, user: &[u8]) -> Result<User, ExistingError> {
    match lookup.lookup_user(user).await {
        Err(LdapError::NoUser(_)) => Err(ExistingError::NotFound),
        Err(LdapError::Other(t)) => Err(ExistingError::Lookup(t)),
        Ok(u) if u.username != user => Err(ExistingError::NotFound),
        Ok(u) => Ok(u),
    }
}

/// LLDAP as enroll's Config holds it (LLDAP_URL, _BASE_DN, _BIND_DN,
/// _BIND_PASSWORD). Each read opens its own connection, as Go's.
pub struct Directory {
    url: String,
    base_dn: Vec<u8>,
    bind_dn: Vec<u8>,
    bind_password: SecretBytes,
}

impl Directory {
    pub fn new(url: &str, base_dn: &[u8], bind_dn: &[u8], bind_password: SecretBytes) -> Directory {
        Directory {
            url: url.to_string(),
            base_dn: base_dn.to_vec(),
            bind_dn: bind_dn.to_vec(),
            bind_password,
        }
    }

    /// Go `ldapConn` (main.go:141).
    async fn connect(&self) -> Result<Conn, LdapError> {
        let mut c = dial_url(&self.url)
            .await
            .map_err(|e| LdapError::Other(prefixed(b"ldap dial: ", &e)))?;
        if let Err(e) = c.bind(&self.bind_dn, self.bind_password.expose()).await {
            return Err(LdapError::Other(prefixed(b"ldap bind: ", &e)));
        }
        Ok(c)
    }

    /// Go `getUser` (main.go:155).
    pub async fn get_user(&self, username: &[u8]) -> Result<User, LdapError> {
        let mut c = self.connect().await?;
        let mut base = b"ou=people,".to_vec();
        base.extend_from_slice(&self.base_dn);
        let entries = c
            .search(
                &base,
                1,
                b"uid",
                username,
                &[b"uid", b"mail", b"givenName", b"sn"],
            )
            .await
            .map_err(LdapError::Other)?;
        let Some(e) = entries.first() else {
            return Err(LdapError::NoUser(username.to_vec()));
        };
        Ok(User {
            username: e.attr(b"uid"),
            email: e.attr(b"mail"),
            first_name: e.attr(b"givenName"),
            last_name: e.attr(b"sn"),
            dn: e.dn.clone(),
        })
    }

    /// Go `userGroups` (main.go:186): the user's groups from two sources
    /// on one connection, the cn of each group whose member is the user's
    /// DN and the memberOf values of the user's own entry (the exact-uid
    /// search), merged in that order without repeats. LLDAP v0.6.4's
    /// member search answers no groups for a uid holding a DN-special
    /// character, so memberOf is what vouches for those (Task 9b, the
    /// protected-group fail-open). Fails closed: a failed search, more
    /// than one entry, an entry without memberOf or a value of another
    /// shape is an error; no entry = no groups.
    pub async fn user_groups(&self, username: &[u8]) -> Result<Vec<Vec<u8>>, LdapError> {
        let mut c = self.connect().await?;
        let mut dn = b"uid=".to_vec();
        dn.extend_from_slice(&escape_dn(username));
        dn.extend_from_slice(b",ou=people,");
        dn.extend_from_slice(&self.base_dn);
        let mut base = b"ou=groups,".to_vec();
        base.extend_from_slice(&self.base_dn);
        let entries = c
            .search(&base, 0, b"member", &dn, &[b"cn"])
            .await
            .map_err(LdapError::Other)?;
        let mut groups: Vec<Vec<u8>> = entries.iter().map(|e| e.attr(b"cn")).collect();
        let mut people = b"ou=people,".to_vec();
        people.extend_from_slice(&self.base_dn);
        let own = c
            .search(&people, 1, b"uid", username, &[b"memberOf"])
            .await
            .map_err(LdapError::Other)?;
        let entry = match own.as_slice() {
            [] => return Ok(groups),
            [e] => e,
            _ => return Err(LdapError::Other(ERR_MEMBER_OF_ENTRIES.to_vec())),
        };
        let mut found = false;
        for (name, values) in &entry.attrs {
            if !gocompat::strings::equal_fold(name, b"memberOf") {
                continue;
            }
            found = true;
            for v in values {
                let Some(g) = member_of_group(v, &self.base_dn) else {
                    return Err(LdapError::Other(ERR_MEMBER_OF_VALUE.to_vec()));
                };
                if !groups.iter().any(|x| x.as_slice() == g) {
                    groups.push(g.to_vec());
                }
            }
        }
        if !found {
            return Err(LdapError::Other(ERR_NO_MEMBER_OF.to_vec()));
        }
        Ok(groups)
    }
}

/// Go `errMemberOfEntries`.
const ERR_MEMBER_OF_ENTRIES: &[u8] = b"ldap: more than one entry for the user (memberOf)";
/// Go `errNoMemberOf`.
const ERR_NO_MEMBER_OF: &[u8] = b"ldap: the user's entry has no memberOf attribute";
/// Go `errMemberOfValue`.
const ERR_MEMBER_OF_VALUE: &[u8] = b"ldap: a memberOf value is not cn=<group>,ou=groups,<base>";

/// Go `memberOfGroup`: the name in `cn=<name>,ou=groups,<base>` (LLDAP
/// writes it unescaped; "cn=" and the suffix compared with Go's
/// EqualFold over the same byte lengths), else None.
fn member_of_group<'a>(v: &'a [u8], base: &[u8]) -> Option<&'a [u8]> {
    const PREFIX: &[u8] = b"cn=";
    let mut suffix = b",ou=groups,".to_vec();
    suffix.extend_from_slice(base);
    if v.len() <= PREFIX.len().saturating_add(suffix.len()) {
        return None;
    }
    let end = v.len().checked_sub(suffix.len())?;
    let (head, tail) = (v.get(..PREFIX.len())?, v.get(end..)?);
    if !gocompat::strings::equal_fold(head, PREFIX) || !gocompat::strings::equal_fold(tail, &suffix)
    {
        return None;
    }
    v.get(PREFIX.len()..end)
}

impl UserLookup for Directory {
    fn lookup_user<'a>(&'a self, username: &'a [u8]) -> BoxFut<'a, Result<User, LdapError>> {
        Box::pin(self.get_user(username))
    }
    fn user_groups<'a>(
        &'a self,
        username: &'a [u8],
    ) -> BoxFut<'a, Result<Vec<Vec<u8>>, LdapError>> {
        Box::pin(Directory::user_groups(self, username))
    }
}

fn prefixed(p: &[u8], e: &[u8]) -> Vec<u8> {
    let mut out = p.to_vec();
    out.extend_from_slice(e);
    out
}

// ---- escaping (ldap.go)

/// Go `EscapeFilter` (ldap.go:454).
pub fn escape_filter(s: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(s.len());
    for &c in s {
        if c > 0x7f || c == b'(' || c == b')' || c == b'\\' || c == b'*' || c == 0 {
            out.push(b'\\');
            out.push(HEX.get(usize::from(c >> 4)).copied().unwrap_or(b'0'));
            out.push(HEX.get(usize::from(c & 0xf)).copied().unwrap_or(b'0'));
        } else {
            out.push(c);
        }
    }
    out
}

/// Go `EscapeDN` (ldap.go:484), over Go's runes (an invalid byte is
/// written back as U+FFFD).
pub fn escape_dn(dn: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dn.len());
    let last = dn.len().saturating_sub(1);
    for (i, r) in gocompat::utf8::runes(dn) {
        if (i == 0 || i == last) && r == ' ' {
            out.extend_from_slice(b"\\ ");
            continue;
        }
        if i == 0 && r == '#' {
            out.extend_from_slice(b"\\#");
            continue;
        }
        match r {
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                out.push(b'\\');
                gocompat::utf8::append_rune(&mut out, r);
            }
            '\0' => out.extend_from_slice(b"\\00"),
            _ => gocompat::utf8::append_rune(&mut out, r),
        }
    }
    out
}

// ---- errors (error.go, packet.go)

/// `LDAPResultCodeMap` (error.go).
fn result_code_name(code: u16) -> &'static str {
    match code {
        0 => "Success",
        1 => "Operations Error",
        2 => "Protocol Error",
        3 => "Time Limit Exceeded",
        4 => "Size Limit Exceeded",
        5 => "Compare False",
        6 => "Compare True",
        7 => "Auth Method Not Supported",
        8 => "Strong Auth Required",
        10 => "Referral",
        11 => "Admin Limit Exceeded",
        12 => "Unavailable Critical Extension",
        13 => "Confidentiality Required",
        14 => "Sasl Bind In Progress",
        16 => "No Such Attribute",
        17 => "Undefined Attribute Type",
        18 => "Inappropriate Matching",
        19 => "Constraint Violation",
        20 => "Attribute Or Value Exists",
        21 => "Invalid Attribute Syntax",
        32 => "No Such Object",
        33 => "Alias Problem",
        34 => "Invalid DN Syntax",
        35 => "Is Leaf",
        36 => "Alias Dereferencing Problem",
        48 => "Inappropriate Authentication",
        49 => "Invalid Credentials",
        50 => "Insufficient Access Rights",
        51 => "Busy",
        52 => "Unavailable",
        53 => "Unwilling To Perform",
        54 => "Loop Detect",
        60 => "Sort Control Missing",
        61 => "Result Offset Range Error",
        64 => "Naming Violation",
        65 => "Object Class Violation",
        66 => "Not Allowed On Non Leaf",
        67 => "Not Allowed On RDN",
        68 => "Entry Already Exists",
        69 => "Object Class Mods Prohibited",
        70 => "Results Too Large",
        71 => "Affects Multiple DSAs",
        76 => "Failed because of a problem related to the virtual list view",
        80 => "Other",
        81 => "Cannot establish a connection",
        82 => "An error occurred",
        83 => "LDAP encountered an error while encoding",
        84 => "LDAP encountered an error while decoding",
        85 => "LDAP timeout while waiting for a response from the server",
        86 => "The auth method requested in a bind request is unknown",
        87 => "An error occurred while encoding the given search filter",
        88 => "The user canceled the operation",
        89 => "An invalid parameter was specified",
        90 => "Out of memory error",
        91 => "A connection to the server could not be established",
        92 => "An attempt has been made to use a feature not supported LDAP",
        93 => "The controls required to perform the requested operation were not found",
        94 => "No results were returned from the server",
        95 => "There are more results in the chain of results",
        96 => "A loop has been detected. For example when following referrals",
        97 => "The referral hop limit has been exceeded",
        100 => "Invalid Response",
        101 => "Ambiguous Response",
        112 => "Tls Not Supported",
        113 => "Intermediate Response",
        114 => "Unknown Type",
        118 => "Operation was canceled",
        119 => "Server has no knowledge of the operation requested for cancellation",
        120 => "Too late to cancel the outstanding operation",
        121 => "The identified operation does not support cancellation or the cancel operation cannot be performed",
        122 => "An assertion control given in the LDAP operation evaluated to false causing the operation to not be performed",
        123 => "Authorization Denied",
        4096 => "Refresh Required",
        200 => "Network Error",
        201 => "Filter Compile Error",
        202 => "Filter Decompile Error",
        203 => "Debugging Error",
        204 => "Unexpected Message",
        205 => "Unexpected Response",
        206 => "Empty password not allowed by the client",
        207 => "Malformed Packet",
        _ => "",
    }
}

/// `(*Error).Error()`: `LDAP Result Code %d %q: %s`.
fn ldap_error(code: u16, inner: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "LDAP Result Code {code} {}: ",
        quote_bytes(result_code_name(code).as_bytes())
    )
    .into_bytes();
    out.extend_from_slice(inner);
    out
}

/// `malformedf` (packet.go).
fn malformed(msg: &str) -> Vec<u8> {
    ldap_error(
        ERROR_MALFORMED,
        format!("ldap: malformed packet: {msg}").as_bytes(),
    )
}

/// `fmt.Errorf("<prefix>%w", err)` and friends.
fn wrap(prefix: &str, e: &[u8]) -> Vec<u8> {
    prefixed(prefix.as_bytes(), e)
}

type R<T> = Result<T, Vec<u8>>;

fn child(p: &Packet, i: usize) -> R<&Packet> {
    p.children.get(i).ok_or_else(|| {
        malformed(&format!(
            "child index {i} out of range, packet has {} children",
            p.children.len()
        ))
    })
}

fn child_mut(p: &mut Packet, i: usize) -> R<&mut Packet> {
    let n = p.children.len();
    p.children.get_mut(i).ok_or_else(|| {
        malformed(&format!(
            "child index {i} out of range, packet has {n} children"
        ))
    })
}

/// `packetChildCount` (packet.go), max < 0 = no limit.
fn child_count(p: Option<&Packet>, min: usize, max: Option<usize>, what: &str) -> R<()> {
    let Some(p) = p else {
        return Err(malformed(&format!("{what} is missing")));
    };
    let n = p.children.len();
    if max == Some(min) && n != min {
        return Err(malformed(&format!(
            "{what}: expected {min} children, got {n}"
        )));
    }
    if n < min {
        return Err(malformed(&format!(
            "{what}: expected {min} or more children, got {n}"
        )));
    }
    if let Some(m) = max {
        if n > m {
            return Err(malformed(&format!(
                "{what}: expected at most {m} children, got {n}"
            )));
        }
    }
    Ok(())
}

fn string_of(p: &Packet) -> R<Vec<u8>> {
    match &p.value {
        Value::Str(s) => Ok(s.clone()),
        v => Err(malformed(&format!(
            "expected string value, got {}",
            v.type_name()
        ))),
    }
}

fn int64_of(p: &Packet) -> R<i64> {
    match p.value {
        Value::Int(i) => Ok(i),
        ref v => Err(malformed(&format!(
            "expected integer value, got {}",
            v.type_name()
        ))),
    }
}

fn result_code_of(p: &Packet) -> R<u16> {
    let c = int64_of(p)?;
    u16::try_from(c).map_err(|_| malformed(&format!("result code {c} out of range")))
}

fn bool_of(p: &Packet) -> R<bool> {
    match p.value {
        Value::Bool(b) => Ok(b),
        ref v => Err(malformed(&format!(
            "expected boolean value, got {}",
            v.type_name()
        ))),
    }
}

/// `GetLDAPError` (error.go): None = success.
fn get_ldap_error(p: &Packet) -> Option<Vec<u8>> {
    let invalid = || Some(ldap_error(ERROR_NETWORK, b"invalid packet format"));
    if p.children.len() < 2 {
        return invalid();
    }
    let Some(response) = p.children.get(1) else {
        return Some(ldap_error(205, b"empty response in packet"));
    };
    if !(response.class == ber::CLASS_APPLICATION && response.constructed)
        || response.children.len() < 3
    {
        return invalid();
    }
    // Unreachable after the length check; None here would mean success,
    // so it is the invalid-packet error instead (fail closed).
    let Some(rc) = response.children.first() else {
        return invalid();
    };
    let t = rc.tag & 0xff;
    if t != ber::TAG_INTEGER && t != ber::TAG_ENUMERATED {
        return invalid();
    }
    let Ok(code) = result_code_of(rc) else {
        return Some(ldap_error(ERROR_NETWORK, b"invalid result code in packet"));
    };
    if code == 0 {
        return None;
    }
    let (Some(matched), Some(msg)) = (response.children.get(1), response.children.get(2)) else {
        return invalid();
    };
    if matched.tag & 0xff == ber::TAG_OCTET_STRING && msg.tag & 0xff == ber::TAG_OCTET_STRING {
        if string_of(matched).is_err() {
            return Some(ldap_error(ERROR_NETWORK, b"invalid matchedDN in packet"));
        }
        return Some(ldap_error(code, &msg.value.fmt_v()));
    }
    invalid()
}

// ---- addLDAPDescriptions (ldap.go): what it changes in the packet

fn add_descriptions(p: &mut Packet) {
    let _ = descriptions(p);
}

fn descriptions(p: &mut Packet) -> R<()> {
    child(p, 0)?;
    let app = child(p, 1)?.tag & 0xff;
    match app {
        // Requests: their controls.
        0 | 2 | 3 | 6 | 8 | 10 | 12 | 14 | 16 | 23 => request_descriptions(p),
        1 | 5 => response_descriptions(p),
        4 => {
            let op = child(p, 1)?;
            child(op, 0)?;
            let attrs = child(op, 1)?;
            for a in &attrs.children {
                child(a, 0)?;
                child(a, 1)?;
            }
            control_descriptions_at(p)
        }
        _ => Ok(()),
    }
}

fn control_descriptions_at(p: &mut Packet) -> R<()> {
    match p.children.get_mut(2) {
        Some(c) => control_descriptions(c),
        None => Ok(()),
    }
}

fn request_descriptions(p: &mut Packet) -> R<()> {
    child(p, 0)?;
    child(p, 1)?;
    control_descriptions_at(p)
}

fn response_descriptions(p: &mut Packet) -> R<()> {
    let op = child(p, 1)?;
    child(op, 0)?;
    child(op, 1)?;
    child(op, 2)?;
    control_descriptions_at(p)
}

/// Decodes `value`'s Data in place (go-ldap: Truncate, Value = nil, the
/// decoded packet appended), when it still has a Value.
fn unpack_value(value: &mut Packet) -> R<()> {
    if value.value != Value::Nil {
        let decoded = ber::decode_packet_err(&value.data)
            .map_err(|e| wrap("failed to decode data bytes: ", e.as_bytes()))?;
        value.data.clear();
        value.value = Value::Nil;
        value.append_child(decoded);
    }
    Ok(())
}

/// The index of a control's value child (`case 2` / `case 3`).
fn control_value_index(c: &Packet) -> Option<usize> {
    match c.children.len() {
        3 => Some(2),
        2 => {
            let second = c.children.get(1)?;
            if second.class == ber::CLASS_UNIVERSAL && second.tag == ber::TAG_BOOLEAN {
                None
            } else {
                Some(1)
            }
        }
        _ => None,
    }
}

fn control_descriptions(controls: &mut Packet) -> R<()> {
    for c in controls.children.iter_mut() {
        child_count(Some(c), 1, Some(3), "control packet")?;
        let ctype = string_of(child(c, 0)?)?;
        let Some(vi) = control_value_index(c) else {
            continue;
        };
        let value = child_mut(c, vi)?;
        if ctype == CT_PAGING {
            if value.value != Value::Nil {
                let mut decoded = ber::decode_packet_err(&value.data)
                    .map_err(|e| wrap("failed to decode data bytes: ", e.as_bytes()))?;
                value.data.clear();
                value.value = Value::Nil;
                let cookie = child_mut(&mut decoded, 1)?;
                cookie.value = Value::Bytes(cookie.data.clone());
                value.append_child(decoded);
            }
            let real = child(value, 0)?;
            child(real, 0)?;
            child(real, 1)?;
        } else if ctype == CT_BEHERA {
            if value.value != Value::Nil {
                let decoded = ber::decode_packet_err(&value.data)
                    .map_err(|e| wrap("failed to decode data bytes: ", e.as_bytes()))?;
                value.data.clear();
                value.value = Value::Nil;
                value.append_child(decoded);
            }
            let seq = child_mut(value, 0)?;
            for ch in seq.children.iter_mut() {
                match ch.tag {
                    0 => {
                        let w = child_mut(ch, 0)?;
                        let val = ber::parse_int64(&w.data)
                            .map_err(|e| wrap("failed to decode data bytes: ", e.as_bytes()))?;
                        if w.tag == 0 || w.tag == 1 {
                            w.value = Value::Int(val);
                        }
                    }
                    1 => {
                        let b = match ch.data.as_slice() {
                            [b] if *b <= 8 => *b,
                            _ => {
                                return Err(malformed("invalid PasswordPolicyResponse enum value"))
                            }
                        };
                        ch.value = Value::Int8(i8::try_from(b).unwrap_or(0));
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

// ---- DecodeControl (control.go)

const CT_PAGING: &[u8] = b"1.2.840.113556.1.4.319";
const CT_BEHERA: &[u8] = b"1.3.6.1.4.1.42.2.27.8.5.1";
const CT_VCHU_MUST_CHANGE: &[u8] = b"2.16.840.1.113730.3.4.4";
const CT_VCHU_WARNING: &[u8] = b"2.16.840.1.113730.3.4.5";
const CT_MANAGE_DSA_IT: &[u8] = b"2.16.840.1.113730.3.4.2";
const CT_SUBTREE_DELETE: &[u8] = b"1.2.840.113556.1.4.805";
const CT_SORTING: &[u8] = b"1.2.840.113556.1.4.473";
const CT_SORTING_RESULT: &[u8] = b"1.2.840.113556.1.4.474";
const CT_DIRSYNC: &[u8] = b"1.2.840.113556.1.4.841";
const CT_MS_NOTIFICATION: &[u8] = b"1.2.840.113556.1.4.528";
const CT_MS_SHOW_DELETED: &[u8] = b"1.2.840.113556.1.4.417";
const CT_MS_SERVER_LINK_TTL: &[u8] = b"1.2.840.113556.1.4.2309";
const CT_SYNC_STATE: &[u8] = b"1.3.6.1.4.1.4203.1.9.1.2";
const CT_SYNC_DONE: &[u8] = b"1.3.6.1.4.1.4203.1.9.1.3";
const CT_SYNC_INFO: &[u8] = b"1.3.6.1.4.1.4203.1.9.1.4";

/// `ControlServerSideSortingCodes`.
const SORT_CODES: [i64; 11] = [0, 1, 2, 8, 11, 16, 18, 50, 51, 53, 80];

fn uuid_check(b: &[u8]) -> R<()> {
    if b.len() != 16 {
        return Err(format!(
            "failed to decode uuid: invalid UUID (got {} bytes)",
            b.len()
        )
        .into_bytes());
    }
    Ok(())
}

fn decode_value_children(value: &Packet) -> R<Packet> {
    ber::decode_packet_err(&value.data)
        .map_err(|e| wrap("failed to decode data bytes: ", e.as_bytes()))
}

/// `DecodeControl` (control.go:551): only whether it fails, and how.
fn decode_control(packet: &mut Packet) -> R<()> {
    child_count(Some(packet), 1, Some(3), "control")?;
    let tchild = child(packet, 0)?;
    let ctype = if tchild.value != Value::Nil {
        let t = tchild.value.type_name();
        string_of(tchild).map_err(|e| wrap(&format!("control type is not a string: {t}: "), &e))?
    } else {
        tchild.data.clone()
    };
    let n = packet.children.len();
    let mut vi: Option<usize> = None;
    if n == 3 {
        let crit = child(packet, 1)?;
        let t = crit.value.type_name();
        bool_of(crit).map_err(|e| wrap(&format!("criticality is not a bool: {t}: "), &e))?;
        vi = Some(2);
    } else if n == 2 {
        let second = child(packet, 1)?;
        if second.class == ber::CLASS_UNIVERSAL && second.tag == ber::TAG_BOOLEAN {
            let t = second.value.type_name();
            bool_of(second).map_err(|e| wrap(&format!("criticality is not a bool: {t}: "), &e))?;
        } else {
            vi = Some(1);
        }
    }
    let ct = ctype.as_slice();
    let mut value: Option<&mut Packet> = match vi {
        Some(i) => packet.children.get_mut(i),
        None => None,
    };
    if ct == CT_PAGING {
        let Some(v) = value.as_deref_mut() else {
            return Err(malformed("paging control value is missing"));
        };
        unpack_value(v)?;
        let first = child(v, 0)?;
        let size = child(first, 0)?;
        child(first, 1)?;
        let t = size.value.type_name();
        int64_of(size).map_err(|e| wrap(&format!("paging size is not an integer: {t}: "), &e))?;
        return Ok(());
    }
    if ct == CT_BEHERA {
        let Some(v) = value.as_deref_mut() else {
            return Err(
                b"invalid value for Control Type ControlTypeBeheraPasswordPolicy: <nil>".to_vec(),
            );
        };
        unpack_value(v)?;
        let seq = child(v, 0)?;
        for ch in &seq.children {
            match ch.tag {
                0 => {
                    let w = child(ch, 0)?;
                    ber::parse_int64(&w.data)
                        .map_err(|e| wrap("failed to decode data bytes: ", e.as_bytes()))?;
                }
                1 => match ch.data.as_slice() {
                    [b] if *b <= 8 => {}
                    _ => return Err(malformed("invalid PasswordPolicyResponse enum value")),
                },
                _ => {}
            }
        }
        return Ok(());
    }
    if ct == CT_VCHU_WARNING {
        let Some(v) = value.as_deref() else {
            return Err(
                b"invalid value for Control Type ControlTypeVChuPasswordWarning: <nil>".to_vec(),
            );
        };
        gocompat::strconv::parse_int(&v.data, 10, 64)
            .map_err(|e| wrap("failed to parse value as int: ", e.to_string().as_bytes()))?;
        return Ok(());
    }
    if ct == CT_SORTING {
        let Some(v) = value.as_deref() else {
            return Err(malformed("server side sorting control value is missing"));
        };
        let val = ber::decode_packet_err(&v.data)
            .map_err(|e| wrap("decode packet err: ", e.as_bytes()))?;
        child_count(Some(&val), 1, None, "sort key list")
            .map_err(|e| wrap("no sequence value in packet: ", &e))?;
        for (i, seq) in val.children.iter().enumerate() {
            child_count(Some(seq), 1, Some(3), "sort key sequence")
                .map_err(|e| wrap(&format!("attributeType is missing from sequence {i}: "), &e))?;
            let mut attr: Vec<u8> = Vec::new();
            for c in &seq.children {
                if c.class == ber::CLASS_UNIVERSAL && c.tag == ber::TAG_OCTET_STRING {
                    if let Ok(s) = string_of(c) {
                        attr = s;
                    }
                }
            }
            if attr.is_empty() {
                return Err(format!("attributeType is missing from sequence {i}").into_bytes());
            }
        }
        return Ok(());
    }
    if ct == CT_SORTING_RESULT {
        let Some(v) = value.as_deref() else {
            return Ok(());
        };
        if v.children.is_empty() {
            return Ok(());
        }
        let data = &child(v, 0)?.data;
        let code = ber::parse_int64(data).map_err(String::into_bytes)?;
        if !SORT_CODES.contains(&code) {
            return Err(format!("unknown return code : {code}").into_bytes());
        }
        return Ok(());
    }
    if ct == CT_DIRSYNC {
        let Some(v) = value.as_deref_mut() else {
            return Err(malformed("dirSync control value is missing"));
        };
        unpack_value(v)?;
        let pre = "invalid number of children in dirSync control: ";
        let c = child(v, 0).map_err(|e| wrap(pre, &e))?;
        child_count(Some(c), 3, Some(3), "dirSync control value").map_err(|e| wrap(pre, &e))?;
        int64_of(child(c, 0)?)?;
        int64_of(child(c, 1)?)?;
        return Ok(());
    }
    if ct == CT_SYNC_STATE {
        let Some(v) = value.as_deref() else {
            return Err(malformed("sync state control value is missing"));
        };
        let pkt = decode_value_children(v)?;
        int64_of(child(&pkt, 0)?)?;
        let u = child(&pkt, 1).map_err(|e| wrap("failed to decode uuid: ", &e))?;
        uuid_check(&u.byte_value)?;
        return Ok(());
    }
    if ct == CT_SYNC_DONE {
        let Some(v) = value.as_deref() else {
            return Err(malformed("sync done control value is missing"));
        };
        decode_value_children(v)?;
        return Ok(());
    }
    if ct == CT_SYNC_INFO {
        let Some(v) = value.as_deref() else {
            return Err(malformed("sync info control value is missing"));
        };
        let pkt = decode_value_children(v)?;
        match pkt.tag {
            0..=2 => {}
            3 => {
                // parseSyncMembers: the last SET child.
                if let Some(set) = pkt.children.iter().rev().find(|c| c.tag == ber::TAG_SET) {
                    for c in &set.children {
                        uuid_check(&c.byte_value)?;
                    }
                }
            }
            t => return Err(format!("unknown sync info value: {t}").into_bytes()),
        }
        return Ok(());
    }
    // ManageDsaIT, VChu must-change, the Microsoft ones, subtree delete
    // and every other type (ControlString): nothing can fail.
    let _ = (
        CT_MANAGE_DSA_IT,
        CT_VCHU_MUST_CHANGE,
        CT_MS_NOTIFICATION,
        CT_MS_SHOW_DELETED,
        CT_MS_SERVER_LINK_TTL,
        CT_SUBTREE_DELETE,
    );
    Ok(())
}

/// The controls at the envelope's child 2, each through DecodeControl.
fn decode_controls(p: &mut Packet) -> R<()> {
    if let Some(controls) = p.children.get_mut(2) {
        for c in controls.children.iter_mut() {
            decode_control(c).map_err(|e| wrap("failed to decode child control: ", &e))?;
        }
    }
    Ok(())
}

// ---- search results

/// An entry (`*ldap.Entry`).
pub struct Entry {
    pub dn: Vec<u8>,
    /// (name, values) in order.
    pub attrs: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
}

impl Entry {
    /// `GetAttributeValue`: the first value of the first attribute named
    /// exactly `name`, else "".
    pub fn attr(&self, name: &[u8]) -> Vec<u8> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.first().cloned())
            .unwrap_or_default()
    }
}

/// `unpackAttributes` (search.go).
/// An entry's attributes: (name, values) in order.
type Attrs = Vec<(Vec<u8>, Vec<Vec<u8>>)>;

fn unpack_attributes(children: &[Packet]) -> R<Attrs> {
    let mut out = Vec::with_capacity(children.len());
    for c in children {
        let name_child = child(c, 0).map_err(|e| wrap("ldap: malformed attribute: ", &e))?;
        let values_child = child(c, 1).map_err(|e| wrap("ldap: malformed attribute: ", &e))?;
        let name = string_of(name_child).map_err(|e| {
            wrap(
                &format!(
                    "ldap: malformed attribute: type is not a string: {}: ",
                    name_child.value.type_name()
                ),
                &e,
            )
        })?;
        let mut values = Vec::with_capacity(values_child.children.len());
        for v in &values_child.children {
            let s = string_of(v).map_err(|e| {
                let mut t = b"ldap: malformed attribute ".to_vec();
                t.extend_from_slice(quote_bytes(&name).as_bytes());
                t.extend_from_slice(
                    format!(": value is not a string: {}: ", v.value.type_name()).as_bytes(),
                );
                t.extend_from_slice(&e);
                t
            })?;
            values.push(s);
        }
        out.push((name, values));
    }
    Ok(out)
}

/// `parseLDAPResult` (error.go).
fn parse_ldap_result(p: &Packet) -> R<()> {
    let response = child(p, 1)?;
    child_count(Some(response), 3, Some(4), "LDAP Result")?;
    result_code_of(child(response, 0)?)?;
    string_of(child(response, 1)?)?;
    string_of(child(response, 2)?)?;
    Ok(())
}

// ---- the connection

enum Stream {
    Tcp(tokio::net::TcpStream),
    Unix(tokio::net::UnixStream),
}

struct Conn {
    s: Stream,
    /// "tcp" / "unix", local and peer address texts (net.OpError).
    net: &'static str,
    local: String,
    peer: String,
    buf: Vec<u8>,
    /// The socket reads' buffer (one, not one per read: a read costs what
    /// it received).
    chunk: Vec<u8>,
    /// Where the unread bytes of `buf` start.
    start: usize,
    end: End,
    /// The packet being read, resumed as bytes arrive (linear in its size).
    reader: ber::PacketReader,
    /// The reader's closeErr once it stopped (the connection closes).
    closed: Option<Vec<u8>>,
    next_id: i64,
}

fn os_text(e: &std::io::Error) -> String {
    e.raw_os_error()
        .map(gocompat::syscall::errno_text)
        .unwrap_or_else(|| e.to_string())
}

/// `DialURL` (conn.go): the error is the one DialURL returns.
async fn dial_url(addr: &str) -> R<Conn> {
    let net_err = |e: &[u8]| ldap_error(ERROR_NETWORK, e);
    let (scheme, host, path) = if let Some(rest) = addr.strip_prefix("ldapi://") {
        let (h, p) = match rest.find('/') {
            Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i..).unwrap_or("")),
            None => (rest, ""),
        };
        let decoded = gocompat::url::path_unescape(h.as_bytes()).map_err(|e| {
            net_err(format!("ldapi: invalid host {}: {e}", gocompat::strconv::quote(h)).as_bytes())
        })?;
        (b"ldapi".to_vec(), decoded, p.as_bytes().to_vec())
    } else {
        let u = gocompat::url::parse(addr.as_bytes()).map_err(|e| net_err(e.as_bytes()))?;
        (u.scheme.clone(), u.host.clone(), u.path.clone())
    };
    if scheme == b"ldapi" {
        let mut p = if host.is_empty() { path } else { host };
        if p.is_empty() || p == b"/" {
            p = b"/var/run/slapd/ldapi".to_vec();
        }
        let ps = String::from_utf8_lossy(&p).into_owned();
        let fut = tokio::net::UnixStream::connect(&ps);
        let s = match tokio::time::timeout(DIAL_TIMEOUT, fut).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return Err(net_err(
                    format!("dial unix {ps}: connect: {}", os_text(&e)).as_bytes(),
                ))
            }
            Err(_) => return Err(net_err(format!("dial unix {ps}: i/o timeout").as_bytes())),
        };
        let local = s
            .local_addr()
            .ok()
            .and_then(|a| a.as_pathname().map(|p| p.to_string_lossy().into_owned()))
            .unwrap_or_default();
        return Ok(Conn::new(Stream::Unix(s), "unix", local, ps));
    }
    let hs = String::from_utf8_lossy(&host).into_owned();
    let (h, mut port) = match gocompat::net::split_host_port(&hs) {
        Ok((h, p)) => (h, p),
        Err(_) => (hs.clone(), String::new()),
    };
    match scheme.as_slice() {
        b"ldap" => {}
        b"ldaps" | b"cldap" => {
            return Err(net_err(
                format!(
                    "enroll: {}:// LLDAP addresses are not supported",
                    String::from_utf8_lossy(&scheme)
                )
                .as_bytes(),
            ))
        }
        s => {
            return Err(net_err(
                format!("unknown scheme '{}'", String::from_utf8_lossy(s)).as_bytes(),
            ))
        }
    }
    if port.is_empty() {
        port = "389".to_string();
    }
    let key = if h.contains(':') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    };
    let s = gocompat::http::client::dial_tcp(
        h.as_bytes(),
        port.as_bytes(),
        key.as_bytes(),
        None,
        DIAL_TIMEOUT,
        KEEPALIVE,
    )
    .await
    .map_err(|e| match e {
        gocompat::http::client::ClientError::Text(t) => net_err(&t),
        gocompat::http::client::ClientError::Deadline => net_err(b"context deadline exceeded"),
    })?;
    let at = |a: std::io::Result<std::net::SocketAddr>| {
        a.map(|a| gocompat::net::tcp_addr_string(Some(a.ip()), a.port()))
            .unwrap_or_default()
    };
    let local = at(s.local_addr());
    let peer = at(s.peer_addr());
    Ok(Conn::new(Stream::Tcp(s), "tcp", local, peer))
}

/// `SEQUENCE { INTEGER id, op }`.
fn envelope(id: i64, op: Packet) -> Packet {
    let mut p = Packet::new(ber::CLASS_UNIVERSAL, true, ber::TAG_SEQUENCE);
    p.append_child(Packet::integer(ber::TAG_INTEGER, id));
    p.append_child(op);
    p
}

/// A TLV header for `len` content bytes (a one-byte identifier).
fn header(id: u8, len: usize) -> Vec<u8> {
    let mut out = vec![id];
    out.extend_from_slice(&length_bytes(len));
    out
}

/// asn1-ber `encodeLength` (length.go): short form up to 127, else 0x80
/// | the count of big-endian bytes, then those bytes.
fn length_bytes(len: usize) -> Vec<u8> {
    let n = u64::try_from(len).unwrap_or(u64::MAX);
    let b = n.to_be_bytes();
    let skip = b.iter().take(7).take_while(|&&c| c == 0).count();
    let lb = b.get(skip..).unwrap_or_default();
    if len > 127 || lb.len() > 1 {
        let mut out = vec![0x80 | u8::try_from(lb.len()).unwrap_or(0)];
        out.extend_from_slice(lb);
        return out;
    }
    lb.to_vec()
}

/// The simple bind request (bind.go `SimpleBindRequest.appendTo`), built
/// in a zeroizing buffer: it holds the password.
fn bind_request(id: i64, dn: &[u8], password: &[u8]) -> Zeroizing<Vec<u8>> {
    let version = Packet::integer(ber::TAG_INTEGER, 3).bytes();
    let name = Packet::string(ber::CLASS_UNIVERSAL, ber::TAG_OCTET_STRING, dn).bytes();
    let mut pw: Zeroizing<Vec<u8>> = Zeroizing::new(header(0x80, password.len()));
    gocompat::http::client::push_secret(&mut pw, password);
    let op_len = version
        .len()
        .saturating_add(name.len())
        .saturating_add(pw.len());
    let mut op: Zeroizing<Vec<u8>> = Zeroizing::new(header(0x60, op_len));
    gocompat::http::client::push_secret(&mut op, &version);
    gocompat::http::client::push_secret(&mut op, &name);
    gocompat::http::client::push_secret(&mut op, &pw);
    let idb = Packet::integer(ber::TAG_INTEGER, id).bytes();
    let mut out: Zeroizing<Vec<u8>> =
        Zeroizing::new(header(0x30, idb.len().saturating_add(op.len())));
    gocompat::http::client::push_secret(&mut out, &idb);
    gocompat::http::client::push_secret(&mut out, &op);
    out
}

/// The search request (search.go `SearchRequest.appendTo`) with enroll's
/// filter `(attr=EscapeFilter(value))`: go-ldap's CompileFilter makes an
/// equalityMatch of attr and the unescaped value, which is `value`.
fn search_request(
    id: i64,
    base: &[u8],
    size_limit: i64,
    attr: &[u8],
    value: &[u8],
    attrs: &[&[u8]],
) -> Vec<u8> {
    let mut op = Packet::new(ber::CLASS_APPLICATION, true, 3);
    op.append_child(Packet::string(
        ber::CLASS_UNIVERSAL,
        ber::TAG_OCTET_STRING,
        base,
    ));
    op.append_child(Packet::integer(ber::TAG_ENUMERATED, 1)); // ScopeSingleLevel
    op.append_child(Packet::integer(ber::TAG_ENUMERATED, 0)); // NeverDerefAliases
    op.append_child(Packet::integer(ber::TAG_INTEGER, size_limit));
    op.append_child(Packet::integer(ber::TAG_INTEGER, 0));
    op.append_child(Packet::boolean(false));
    let mut f = Packet::new(ber::CLASS_CONTEXT, true, 3);
    f.append_child(Packet::string(
        ber::CLASS_UNIVERSAL,
        ber::TAG_OCTET_STRING,
        attr,
    ));
    let escaped = escape_filter(value);
    f.append_child(Packet::string(
        ber::CLASS_UNIVERSAL,
        ber::TAG_OCTET_STRING,
        &unescape_filter_value(&escaped),
    ));
    op.append_child(f);
    let mut ap = Packet::new(ber::CLASS_UNIVERSAL, true, ber::TAG_SEQUENCE);
    for a in attrs {
        ap.append_child(Packet::string(
            ber::CLASS_UNIVERSAL,
            ber::TAG_OCTET_STRING,
            a,
        ));
    }
    op.append_child(ap);
    envelope(id, op).bytes()
}

/// `decodeEscapedSymbols` (filter.go) on an EscapeFilter output (ASCII,
/// each `\` followed by two lowercase hex digits).
fn unescape_filter_value(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while let Some(&c) = s.get(i) {
        if c == b'\\' {
            let hex = s
                .get(i.saturating_add(1)..i.saturating_add(3))
                .unwrap_or_default();
            let v = std::str::from_utf8(hex)
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .unwrap_or(0);
            out.push(v);
            i = i.saturating_add(3);
        } else {
            out.push(c);
            i = i.saturating_add(1);
        }
    }
    out
}

impl Conn {
    fn new(s: Stream, net: &'static str, local: String, peer: String) -> Conn {
        Conn {
            s,
            net,
            local,
            peer,
            buf: Vec::new(),
            chunk: vec![0u8; READ_SIZE],
            start: 0,
            end: End::Open,
            reader: ber::PacketReader::new(),
            closed: None,
            next_id: 1,
        }
    }

    fn op_text(&self, op: &str, e: &std::io::Error) -> String {
        format!(
            "{op} {} {}->{}: {op}: {}",
            self.net,
            self.local,
            self.peer,
            os_text(e)
        )
    }

    /// `sendMessage`: refused once the reader stopped; a write error is
    /// the request's answer.
    async fn send(&mut self, bytes: &[u8]) -> R<i64> {
        if self.closed.is_some() {
            return Err(ldap_error(ERROR_NETWORK, b"ldap: connection closed"));
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let res = match &mut self.s {
            Stream::Tcp(s) => s.write_all(bytes).await,
            Stream::Unix(s) => s.write_all(bytes).await,
        };
        if let Err(e) = res {
            return Err(
                format!("unable to send request: {}", self.op_text("write", &e)).into_bytes(),
            );
        }
        Ok(id)
    }

    /// One more read from the socket into the buffer.
    async fn fill(&mut self) {
        let res = match &mut self.s {
            Stream::Tcp(s) => s.read(&mut self.chunk).await,
            Stream::Unix(s) => s.read(&mut self.chunk).await,
        };
        match res {
            Ok(0) => self.end = End::Eof,
            Ok(n) => self
                .buf
                .extend_from_slice(self.chunk.get(..n).unwrap_or_default()),
            Err(e) => self.end = End::Err(self.op_text("read", &e)),
        }
    }

    /// The next packet the reader hands to request `id` (the others are
    /// dropped as go-ldap's processMessages does).
    async fn response(&mut self, id: i64) -> R<Packet> {
        loop {
            if let Some(e) = &self.closed {
                return Err(e.clone());
            }
            let unread = self.buf.get(self.start..).unwrap_or_default();
            let mut p = match self.reader.read(unread, &self.end) {
                Ok((p, n)) => {
                    // Between packets (the reader starts afresh): the
                    // bytes read are dropped once they are half the
                    // buffer, so dropping costs what was read.
                    self.start = self.start.saturating_add(n).min(self.buf.len());
                    if self.start.saturating_mul(2) >= self.buf.len() {
                        self.buf.drain(..self.start);
                        self.start = 0;
                    }
                    p
                }
                Err(ber::BerErr::More(want)) => {
                    while self.buf.len().saturating_sub(self.start) < want && self.end == End::Open
                    {
                        self.fill().await;
                    }
                    continue;
                }
                Err(e) => {
                    let t =
                        format!("unable to read LDAP response packet: {}", e.text()).into_bytes();
                    self.closed = Some(t.clone());
                    return Err(t);
                }
            };
            add_descriptions(&mut p);
            let Ok(mid) = child(&p, 0).and_then(int64_of) else {
                continue;
            };
            if mid == id {
                return Ok(p);
            }
        }
    }

    /// `Bind` (bind.go).
    async fn bind(&mut self, dn: &[u8], password: &[u8]) -> R<()> {
        if password.is_empty() {
            return Err(ldap_error(
                ERROR_EMPTY_PASSWORD,
                b"ldap: empty password not allowed by the client",
            ));
        }
        let req = bind_request(self.next_id, dn, password);
        let id = self.send(&req).await?;
        drop(req);
        let mut p = self.response(id).await?;
        decode_controls(&mut p)?;
        match get_ldap_error(&p) {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// `Search` (search.go) with enroll's request shape.
    async fn search(
        &mut self,
        base: &[u8],
        size_limit: i64,
        attr: &[u8],
        value: &[u8],
        attrs: &[&[u8]],
    ) -> R<Vec<Entry>> {
        let req = search_request(self.next_id, base, size_limit, attr, value, attrs);
        let id = self.send(&req).await?;
        let mut entries = Vec::new();
        loop {
            let mut p = self.response(id).await?;
            let op = child(&p, 1)?;
            match op.tag {
                4 => {
                    let attrs_child = child(op, 1)?;
                    let attrs = unpack_attributes(&attrs_child.children)?;
                    let dn = string_of(child(op, 0)?)?;
                    entries.push(Entry { dn, attrs });
                }
                5 => {
                    parse_ldap_result(&p).map_err(|e| {
                        ldap_error(ERROR_NETWORK, &wrap("malformed SearchResultDone: ", &e))
                    })?;
                    if let Some(e) = get_ldap_error(&p) {
                        return Err(e);
                    }
                    decode_controls(&mut p)?;
                    return Ok(entries);
                }
                19 => {
                    string_of(child(op, 0)?)?;
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_as_go() {
        assert_eq!(
            escape_filter(b"a*(b)\\\x00\xc3\xa9"),
            b"a\\2a\\28b\\29\\5c\\00\\c3\\a9".to_vec()
        );
        assert_eq!(escape_dn(b" #a,b= "), b"\\ #a\\,b=\\ ".to_vec());
        assert_eq!(escape_dn(b"#x"), b"\\#x".to_vec());
        assert_eq!(escape_dn(b"a\xffb"), b"a\xef\xbf\xbdb".to_vec());
        assert_eq!(
            unescape_filter_value(&escape_filter(b"x)(\x00\xff")),
            b"x)(\x00\xff".to_vec()
        );
    }
}
