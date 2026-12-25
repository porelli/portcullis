//! mux — Go 1.27.4's `ServeMux` (the 1.22 pattern router), ported from
//! net/http/pattern.go, routing_tree.go and server.go (`findHandler`,
//! `matchOrRedirect`, `exactMatch`, `matchingMethods`, `ServeHTTP`).
//!
//! A [`Mux`] maps patterns to route ids of the caller's choosing; [`Mux::route`]
//! gives the match (route, pattern, wildcard values) or the answer Go's mux
//! writes itself: the 307 redirects (a trailing slash added, or the cleaned
//! path), 405 with `Allow`, 404, and 400 for `*`.
//!
//! Differences from Go, all at registration (enroll's patterns are fixed
//! literals, and every one is in the vectors):
//! - a wildcard name is ASCII only (`[A-Za-z_][A-Za-z0-9_]*`): Go's
//!   `unicode.IsLetter` / `IsDigit` also admit other scripts, which Rust
//!   refuses with Go's "bad wildcard name" error;
//! - a conflict is refused with `pattern "a" conflicts with pattern "b"`,
//!   without Go's registration locations and explanation.

use std::collections::BTreeSet;

use super::{error, path_clean, redirect, Answer, Header};
use crate::strconv::quote;
use crate::url::{path_unescape, url_from_escaped, Url};

/// Go `segment` (pattern.go:61).
#[derive(Debug, Clone)]
struct Segment {
    /// literal or wildcard name or "/" for "/{$}".
    s: Vec<u8>,
    wild: bool,
    /// "..." wildcard
    multi: bool,
}

/// Go `pattern` (pattern.go:19).
#[derive(Debug, Clone)]
struct Pattern {
    str: String,
    method: Vec<u8>,
    host: Vec<u8>,
    segments: Vec<Segment>,
}

impl Pattern {
    fn last_multi(&self) -> bool {
        self.segments.last().is_some_and(|s| s.multi)
    }

    fn last_named(&self) -> bool {
        self.segments.last().is_some_and(|s| !s.s.is_empty())
    }
}

/// Go `validMethod` (request.go:854): non-empty, every rune a token rune.
fn valid_method(method: &[u8]) -> bool {
    super::is_token(method)
}

/// Go `isValidWildcardName` (pattern.go:186), ASCII only (module doc).
fn is_valid_wildcard_name(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    s.bytes()
        .enumerate()
        .all(|(i, c)| c.is_ascii_alphabetic() || c == b'_' || (i != 0 && c.is_ascii_digit()))
}

/// Go `pathUnescape` (pattern.go:199): the unescaped path, or the input on
/// an error.
fn path_unescape_or_keep(path: &[u8]) -> Vec<u8> {
    path_unescape(path).unwrap_or_else(|_| path.to_vec())
}

/// Go `cleanPath` (server.go:2669).
pub fn clean_path(p: &[u8]) -> Vec<u8> {
    if p.is_empty() {
        return b"/".to_vec();
    }
    let mut p = p.to_vec();
    if p.first() != Some(&b'/') {
        p.insert(0, b'/');
    }
    let mut np = path_clean(&p);
    // path.Clean removes trailing slash except for root;
    // put the trailing slash back if necessary.
    if p.last() == Some(&b'/') && np != b"/" {
        np.push(b'/');
    }
    np
}

/// Go `stripHostPort` (server.go:2691): `h` without a trailing `:<port>`,
/// unchanged when it has none or `net.SplitHostPort` refuses it. The
/// bytes go through `net::split_host_port` one char per byte (only its
/// ASCII delimiters matter), so a non-UTF-8 host is handled as Go does.
pub fn strip_host_port(h: &[u8]) -> Vec<u8> {
    if !h.contains(&b':') {
        return h.to_vec();
    }
    let latin: String = h.iter().map(|&b| char::from(b)).collect();
    match crate::net::split_host_port(&latin) {
        Ok((host, _)) => host
            .chars()
            .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
            .collect(),
        Err(_) => h.to_vec(),
    }
}

/// Go `parsePattern` (pattern.go:84); the error is Go's text without the
/// `parsing %q: ` that `registerErr` adds.
fn parse_pattern(s: &str) -> Result<Pattern, String> {
    let mut off = 0usize;
    parse_pattern_at(s, &mut off).map_err(|e| format!("at offset {off}: {e}"))
}

fn parse_pattern_at(s: &str, off: &mut usize) -> Result<Pattern, String> {
    if s.is_empty() {
        return Err("empty pattern".to_string());
    }
    let b = s.as_bytes();
    let (method, mut rest, found) = match b.iter().position(|&c| c == b' ' || c == b'\t') {
        Some(i) => {
            let tail = b.get(i.saturating_add(1)..).unwrap_or_default();
            let start = tail
                .iter()
                .position(|&c| c != b' ' && c != b'\t')
                .unwrap_or(tail.len());
            (
                b.get(..i).unwrap_or_default(),
                tail.get(start..).unwrap_or_default(),
                true,
            )
        }
        None => (<&[u8]>::default(), b, false),
    };
    if !method.is_empty() && !valid_method(method) {
        return Err(format!(
            "invalid method {}",
            quote(std::str::from_utf8(method).unwrap_or_default())
        ));
    }
    if found {
        *off = method.len().saturating_add(1);
    }
    let Some(i) = rest.iter().position(|&c| c == b'/') else {
        return Err("host/path missing /".to_string());
    };
    let host = rest.get(..i).unwrap_or_default();
    rest = rest.get(i..).unwrap_or_default();
    if let Some(j) = host.iter().position(|&c| c == b'{') {
        *off = off.saturating_add(j);
        return Err("host contains '{' (missing initial '/'?)".to_string());
    }
    // At this point, rest is the path.
    *off = off.saturating_add(i);

    // An unclean path with a method that is not CONNECT can never match,
    // because paths are cleaned before matching.
    if !method.is_empty() && method != b"CONNECT" && rest != clean_path(rest).as_slice() {
        return Err("non-CONNECT pattern with unclean path can never match".to_string());
    }

    let mut p = Pattern {
        str: s.to_string(),
        method: method.to_vec(),
        host: host.to_vec(),
        segments: Vec::new(),
    };
    let mut seen_names: BTreeSet<&[u8]> = BTreeSet::new();
    while !rest.is_empty() {
        // Invariant: rest[0] == '/'.
        rest = rest.get(1..).unwrap_or_default();
        *off = b.len().saturating_sub(rest.len());
        if rest.is_empty() {
            // Trailing slash.
            p.segments.push(Segment {
                s: Vec::new(),
                wild: true,
                multi: true,
            });
            break;
        }
        let i = rest.iter().position(|&c| c == b'/').unwrap_or(rest.len());
        let seg = rest.get(..i).unwrap_or_default();
        rest = rest.get(i..).unwrap_or_default();
        match seg.iter().position(|&c| c == b'{') {
            None => {
                // Literal.
                p.segments.push(Segment {
                    s: path_unescape_or_keep(seg),
                    wild: false,
                    multi: false,
                });
            }
            Some(i) => {
                // Wildcard.
                if i != 0 {
                    return Err("bad wildcard segment (must start with '{')".to_string());
                }
                if seg.last() != Some(&b'}') {
                    return Err("bad wildcard segment (must end with '}')".to_string());
                }
                let name = seg.get(1..seg.len().saturating_sub(1)).unwrap_or_default();
                if name == b"$" {
                    if !rest.is_empty() {
                        return Err("{$} not at end".to_string());
                    }
                    p.segments.push(Segment {
                        s: b"/".to_vec(),
                        wild: false,
                        multi: false,
                    });
                    break;
                }
                let (name, multi) = match name.strip_suffix(b"...") {
                    Some(n) => (n, true),
                    None => (name, false),
                };
                if multi && !rest.is_empty() {
                    return Err("{...} wildcard not at end".to_string());
                }
                if name.is_empty() {
                    return Err("empty wildcard".to_string());
                }
                let name_str = std::str::from_utf8(name).unwrap_or_default();
                if !is_valid_wildcard_name(name_str) {
                    return Err(format!("bad wildcard name {}", quote(name_str)));
                }
                if !seen_names.insert(name) {
                    return Err(format!("duplicate wildcard name {}", quote(name_str)));
                }
                p.segments.push(Segment {
                    s: name.to_vec(),
                    wild: true,
                    multi,
                });
            }
        }
    }
    Ok(p)
}

/// Go `relationship` (pattern.go:209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rel {
    Equivalent,
    MoreGeneral,
    MoreSpecific,
    Disjoint,
    Overlaps,
}

/// Go `inverseRelationship` (pattern.go:386).
fn inverse(r: Rel) -> Rel {
    match r {
        Rel::MoreSpecific => Rel::MoreGeneral,
        Rel::MoreGeneral => Rel::MoreSpecific,
        r => r,
    }
}

/// Go `combineRelationships` (pattern.go:359).
fn combine(r1: Rel, r2: Rel) -> Rel {
    match r1 {
        Rel::Equivalent => r2,
        Rel::Disjoint => Rel::Disjoint,
        Rel::Overlaps => {
            if r2 == Rel::Disjoint {
                Rel::Disjoint
            } else {
                Rel::Overlaps
            }
        }
        Rel::MoreGeneral | Rel::MoreSpecific => {
            if r2 == Rel::Equivalent {
                r1
            } else if r2 == inverse(r1) {
                Rel::Overlaps
            } else {
                r2
            }
        }
    }
}

/// Go `compareSegments` (pattern.go:318).
fn compare_segments(s1: &Segment, s2: &Segment) -> Rel {
    if s1.multi && s2.multi {
        return Rel::Equivalent;
    }
    if s1.multi {
        return Rel::MoreGeneral;
    }
    if s2.multi {
        return Rel::MoreSpecific;
    }
    if s1.wild && s2.wild {
        return Rel::Equivalent;
    }
    if s1.wild {
        if s2.s == b"/" {
            // A single wildcard doesn't match a trailing slash.
            return Rel::Disjoint;
        }
        return Rel::MoreGeneral;
    }
    if s2.wild {
        if s1.s == b"/" {
            return Rel::Disjoint;
        }
        return Rel::MoreSpecific;
    }
    // Both literals.
    if s1.s == s2.s {
        return Rel::Equivalent;
    }
    Rel::Disjoint
}

/// Go `comparePaths` (pattern.go:283).
fn compare_paths(p1: &Pattern, p2: &Pattern) -> Rel {
    // Optimization: if a path pattern doesn't end in a multi ("...")
    // wildcard, then it can only match paths with the same number of
    // segments.
    if p1.segments.len() != p2.segments.len() && !p1.last_multi() && !p2.last_multi() {
        return Rel::Disjoint;
    }
    // Consider corresponding segments in the two path patterns.
    let mut rel = Rel::Equivalent;
    for (s1, s2) in p1.segments.iter().zip(p2.segments.iter()) {
        rel = combine(rel, compare_segments(s1, s2));
        if rel == Rel::Disjoint {
            return rel;
        }
    }
    let (n1, n2) = (p1.segments.len(), p2.segments.len());
    if n1 == n2 {
        return rel;
    }
    if n1 < n2 && p1.last_multi() {
        return combine(rel, Rel::MoreGeneral);
    }
    if n2 < n1 && p2.last_multi() {
        return combine(rel, Rel::MoreSpecific);
    }
    Rel::Disjoint
}

/// Go `compareMethods` (pattern.go:260).
fn compare_methods(p1: &Pattern, p2: &Pattern) -> Rel {
    if p1.method == p2.method {
        return Rel::Equivalent;
    }
    if p1.method.is_empty() {
        return Rel::MoreGeneral;
    }
    if p2.method.is_empty() {
        return Rel::MoreSpecific;
    }
    if p1.method == b"GET" && p2.method == b"HEAD" {
        return Rel::MoreGeneral;
    }
    if p2.method == b"GET" && p1.method == b"HEAD" {
        return Rel::MoreSpecific;
    }
    Rel::Disjoint
}

/// Go `conflictsWith` (pattern.go:232).
fn conflicts_with(p1: &Pattern, p2: &Pattern) -> bool {
    if p1.host != p2.host {
        return false;
    }
    let mrel = compare_methods(p1, p2);
    if mrel == Rel::Disjoint {
        return false;
    }
    let rel = combine(mrel, compare_paths(p1, p2));
    rel == Rel::Equivalent || rel == Rel::Overlaps
}

/// Go `routingNode` (routing_tree.go:27): `leaf` is the index of its
/// pattern in [`Mux`]'s list.
#[derive(Debug, Default)]
struct Node {
    leaf: Option<usize>,
    children: Vec<(Vec<u8>, Node)>,
    multi_child: Option<Box<Node>>,
    empty_child: Option<Box<Node>>,
}

impl Node {
    /// Go `addChild` (routing_tree.go:88).
    fn add_child(&mut self, key: &[u8]) -> &mut Node {
        if key.is_empty() {
            return self.empty_child.get_or_insert_with(Box::default);
        }
        let pos = match self.children.iter().position(|(k, _)| k == key) {
            Some(p) => p,
            None => {
                self.children.push((key.to_vec(), Node::default()));
                self.children.len().saturating_sub(1)
            }
        };
        // pos is in range: found or just pushed.
        match self.children.get_mut(pos) {
            Some((_, c)) => c,
            None => self.empty_child.get_or_insert_with(Box::default),
        }
    }

    /// Go `findChild` (routing_tree.go:105).
    fn find_child(&self, key: &[u8]) -> Option<&Node> {
        if key.is_empty() {
            return self.empty_child.as_deref();
        }
        self.children.iter().find(|(k, _)| k == key).map(|(_, c)| c)
    }

    /// Go `set` (routing_tree.go:78).
    fn set(&mut self, idx: usize) -> Result<(), String> {
        if self.leaf.is_some() {
            return Err("non-nil leaf fields".to_string());
        }
        self.leaf = Some(idx);
        Ok(())
    }

    /// Go `addSegments` (routing_tree.go:56).
    fn add_segments(&mut self, segs: &[Segment], idx: usize) -> Result<(), String> {
        let Some((seg, rest)) = segs.split_first() else {
            return self.set(idx);
        };
        if seg.multi {
            if !rest.is_empty() {
                return Err("multi wildcard not last".to_string());
            }
            let mut c = Node::default();
            c.set(idx)?;
            self.multi_child = Some(Box::new(c));
            Ok(())
        } else if seg.wild {
            self.add_child(b"").add_segments(rest, idx)
        } else {
            self.add_child(&seg.s).add_segments(rest, idx)
        }
    }

    /// Go `matchMethodAndPath` (routing_tree.go:132).
    fn match_method_and_path(
        &self,
        pats: &[Pattern],
        method: &[u8],
        path: &[u8],
    ) -> Option<(usize, Vec<Vec<u8>>)> {
        if let Some(r) = self
            .find_child(method)
            .and_then(|c| c.match_path(pats, path, Vec::new()))
        {
            return Some(r);
        }
        if method == b"HEAD" {
            // GET matches HEAD too.
            if let Some(r) = self
                .find_child(b"GET")
                .and_then(|c| c.match_path(pats, path, Vec::new()))
            {
                return Some(r);
            }
        }
        // No exact match; try patterns with no method.
        self.empty_child
            .as_deref()
            .and_then(|c| c.match_path(pats, path, Vec::new()))
    }

    /// Go `matchPath` (routing_tree.go:154). The recursion follows the
    /// tree, so its depth is bounded by the longest pattern.
    fn match_path(
        &self,
        pats: &[Pattern],
        path: &[u8],
        matches: Vec<Vec<u8>>,
    ) -> Option<(usize, Vec<Vec<u8>>)> {
        // If path is empty, then we are done.
        if path.is_empty() {
            return self.leaf.map(|l| (l, matches));
        }
        // Get the first segment of path.
        let (seg, rest) = first_segment(path);
        // First try matching against patterns that have a literal for
        // this position.
        if let Some(r) = self
            .find_child(&seg)
            .and_then(|c| c.match_path(pats, rest, matches.clone()))
        {
            return Some(r);
        }
        // If matching a literal fails, try again with patterns that have
        // a single wildcard (represented by an empty string in the child
        // mapping). Again, a trailing slash is not a wildcard match.
        if seg != b"/" {
            if let Some(c) = self.empty_child.as_deref() {
                let mut m = matches.clone();
                m.push(seg);
                if let Some(r) = c.match_path(pats, rest, m) {
                    return Some(r);
                }
            }
        }
        // Lastly, match the pattern (there can be at most one) that has a
        // multi wildcard in this position to the rest of the path.
        if let Some(c) = self.multi_child.as_deref() {
            let leaf = c.leaf?;
            let mut matches = matches;
            // Don't record a match for a nameless wildcard (which arises
            // from a trailing slash in the pattern).
            if pats.get(leaf).is_some_and(Pattern::last_named) {
                // remove initial slash
                matches.push(path_unescape_or_keep(path.get(1..).unwrap_or_default()));
            }
            return Some((leaf, matches));
        }
        None
    }

    /// Go `matchingMethodsPath` (routing_tree.go:229).
    fn matching_methods_path(&self, pats: &[Pattern], path: &[u8], set: &mut BTreeSet<Vec<u8>>) {
        for (method, c) in &self.children {
            if c.match_path(pats, path, Vec::new()).is_some() {
                set.insert(method.clone());
            }
        }
    }
}

/// Go `firstSegment` (routing_tree.go:205): the first segment of `path`
/// unescaped, and the rest; "/" for a trailing slash.
fn first_segment(path: &[u8]) -> (Vec<u8>, &[u8]) {
    if path == b"/" {
        return (b"/".to_vec(), &[]);
    }
    let path = path.get(1..).unwrap_or_default(); // drop initial slash
    let i = path.iter().position(|&c| c == b'/').unwrap_or(path.len());
    (
        path_unescape_or_keep(path.get(..i).unwrap_or_default()),
        path.get(i..).unwrap_or_default(),
    )
}

/// A request a [`Mux`] matched: the caller's route id, the pattern and
/// the named wildcards' values (Go `Request.PathValue`).
#[derive(Debug, Clone)]
pub struct Matched<'a, R> {
    pub route: R,
    pub pattern: &'a str,
    pub values: Vec<(String, Vec<u8>)>,
}

impl<R> Matched<'_, R> {
    /// Go `Request.PathValue` (request.go:1495): the value of the named
    /// wildcard, empty when the pattern has none of that name.
    pub fn path_value(&self, name: &str) -> &[u8] {
        self.values
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
            .unwrap_or_default()
    }
}

/// [`Mux::route`]'s outcome: a match, or the answer Go's mux writes.
#[derive(Debug)]
pub enum Routed<'a, R> {
    Match(Matched<'a, R>),
    Answer(Answer),
}

/// Go `ServeMux` (server.go:2651) with route ids `R` as handlers.
#[derive(Debug, Default)]
pub struct Mux<R> {
    patterns: Vec<Pattern>,
    routes: Vec<R>,
    tree: Node,
}

impl<R: Copy> Mux<R> {
    pub fn new() -> Self {
        Mux {
            patterns: Vec::new(),
            routes: Vec::new(),
            tree: Node::default(),
        }
    }

    /// Go `ServeMux.Handle` → `registerErr` (server.go:2985): the error is
    /// Go's panic text (a conflict's is shorter: module doc).
    pub fn handle(&mut self, pattern: &str, route: R) -> Result<(), String> {
        if pattern.is_empty() {
            return Err("http: invalid pattern".to_string());
        }
        let pat = parse_pattern(pattern).map_err(|e| format!("parsing {}: {e}", quote(pattern)))?;
        if let Some(p2) = self.patterns.iter().find(|p2| conflicts_with(&pat, p2)) {
            return Err(format!(
                "pattern {} conflicts with pattern {}",
                quote(&pat.str),
                quote(&p2.str)
            ));
        }
        let idx = self.patterns.len();
        // Go `addPattern` (routing_tree.go:44).
        let (host, method, segments) = (pat.host.clone(), pat.method.clone(), pat.segments.clone());
        self.tree
            .add_child(&host)
            .add_child(&method)
            .add_segments(&segments, idx)?;
        self.patterns.push(pat);
        self.routes.push(route);
        Ok(())
    }

    /// Go `routingNode.match` (routing_tree.go:117).
    fn tree_match(&self, host: &[u8], method: &[u8], path: &[u8]) -> Option<(usize, Vec<Vec<u8>>)> {
        // If a pattern has a host, then it takes precedence over all
        // patterns without a host.
        if !host.is_empty() {
            if let Some(r) = self
                .tree
                .find_child(host)
                .and_then(|n| n.match_method_and_path(&self.patterns, method, path))
            {
                return Some(r);
            }
        }
        self.tree
            .empty_child
            .as_deref()
            .and_then(|n| n.match_method_and_path(&self.patterns, method, path))
    }

    /// Go `exactMatch` (server.go:2871).
    fn exact_match(&self, n: Option<usize>, path: &[u8]) -> bool {
        let Some(p) = n.and_then(|i| self.patterns.get(i)) else {
            return false;
        };
        // If there is no multi, the match is exact.
        if !p.last_multi() {
            return true;
        }
        // If the path doesn't end in a trailing slash, then the multi
        // match is non-empty.
        if path.last().is_some_and(|&c| c != b'/') {
            return false;
        }
        p.segments.len() == path.iter().filter(|&&c| c == b'/').count()
    }

    /// Go `matchOrRedirect` (server.go:2797): the match, and the URL to
    /// redirect to when only `path` + "/" matches exactly (`raw_query`
    /// `None`: no trailing-slash redirect).
    #[allow(clippy::type_complexity)]
    fn match_or_redirect(
        &self,
        host: &[u8],
        method: &[u8],
        path: &[u8],
        raw_query: Option<&[u8]>,
    ) -> (Option<(usize, Vec<Vec<u8>>)>, Option<Url>) {
        let n = self.tree_match(host, method, path);
        if let Some(q) = raw_query {
            if !self.exact_match(n.as_ref().map(|m| m.0), path)
                && !path.ends_with(b"/")
                && !path.is_empty()
            {
                // If there is an exact match with a trailing slash, then
                // redirect.
                let mut path = path.to_vec();
                path.push(b'/');
                let n2 = self.tree_match(host, method, &path);
                if self.exact_match(n2.as_ref().map(|m| m.0), &path) {
                    return (n2, Some(url_from_escaped(&path, q)));
                }
            }
        }
        (n, None)
    }

    /// Go `ServeMux.matchingMethods` (server.go:2897) with
    /// `routingNode.matchingMethods` (routing_tree.go:219): sorted.
    fn matching_methods(&self, host: &[u8], path: &[u8]) -> Vec<Vec<u8>> {
        let mut ms = BTreeSet::new();
        let one = |path: &[u8], ms: &mut BTreeSet<Vec<u8>>| {
            if !host.is_empty() {
                if let Some(n) = self.tree.find_child(host) {
                    n.matching_methods_path(&self.patterns, path, ms);
                }
            }
            if let Some(n) = self.tree.empty_child.as_deref() {
                n.matching_methods_path(&self.patterns, path, ms);
            }
            if ms.contains(b"GET".as_slice()) {
                ms.insert(b"HEAD".to_vec());
            }
        };
        one(path, &mut ms);
        // matchOrRedirect will try appending a trailing slash if there is
        // no match.
        if !path.ends_with(b"/") {
            let mut p = path.to_vec();
            p.push(b'/');
            one(&p, &mut ms);
        }
        ms.into_iter().collect()
    }

    /// Go's 307 to `u` (`RedirectHandler(u.String(), 307)`, served for the
    /// request's method and URL).
    fn redirect_to(method: &[u8], req_url: &Url, u: &Url) -> Answer {
        match u.path_query_string() {
            Some(s) => redirect(Header::new(), method, req_url, &s, 307),
            // urlFromEscaped's URL has no scheme or host: not reached.
            None => super::not_found(),
        }
    }

    fn matched(&self, idx: usize, matches: Vec<Vec<u8>>) -> Option<Matched<'_, R>> {
        let p = self.patterns.get(idx)?;
        let route = *self.routes.get(idx)?;
        let names = p
            .segments
            .iter()
            .filter(|s| s.wild && !s.s.is_empty())
            .map(|s| String::from_utf8_lossy(&s.s).into_owned());
        Some(Matched {
            route,
            pattern: &p.str,
            values: names.zip(matches).collect(),
        })
    }

    /// Go `ServeMux.ServeHTTP` (server.go:2913) → `findHandler`
    /// (server.go:2735) for a request with `method`, its request target
    /// `request_uri` and parsed `url` (`http.ReadRequest`'s `URL`), its
    /// `host` (`Request.Host`) and whether its protocol is HTTP/1.1 or
    /// later.
    pub fn route(
        &self,
        method: &[u8],
        request_uri: &[u8],
        url: &Url,
        host: &[u8],
        proto_at_least_11: bool,
    ) -> Routed<'_, R> {
        if request_uri == b"*" {
            let mut header = Header::new();
            if proto_at_least_11 {
                header.set(b"Connection", b"close");
            }
            return Routed::Answer(Answer {
                status: 400,
                header,
                body: super::Body::default(),
            });
        }
        let mut lookup_host = url.host.clone();
        let escaped_path = url.escaped_path();
        let mut path = escaped_path.clone();
        // CONNECT requests are not canonicalized.
        let n = if method == b"CONNECT" {
            // If r.URL.Path is /tree and its handler is not registered,
            // the /tree -> /tree/ redirect applies to CONNECT requests
            // but the path canonicalization does not.
            let (_, u) = self.match_or_redirect(&lookup_host, method, &path, Some(&url.raw_query));
            if let Some(u) = u {
                return Routed::Answer(Self::redirect_to(method, url, &u));
            }
            // Redo the match, this time with r.Host instead of
            // r.URL.Host. Pass a nil URL to skip the trailing-slash
            // redirect logic.
            self.match_or_redirect(host, method, &path, None).0
        } else {
            // All other requests have any port stripped and path cleaned
            // before passing to mux.handler.
            lookup_host = strip_host_port(host);
            path = clean_path(&path);
            // If the given path is /tree and its handler is not
            // registered, redirect for /tree/.
            let (n1, u) = self.match_or_redirect(&lookup_host, method, &path, Some(&url.raw_query));
            if let Some(u) = u {
                return Routed::Answer(Self::redirect_to(method, url, &u));
            }
            if path != escaped_path {
                // Redirect to cleaned path.
                let u = url_from_escaped(&path, &url.raw_query);
                return Routed::Answer(Self::redirect_to(method, url, &u));
            }
            n1
        };
        match n {
            Some((idx, matches)) => match self.matched(idx, matches) {
                Some(m) => Routed::Match(m),
                None => Routed::Answer(super::not_found()),
            },
            None => {
                // We didn't find a match with the request method. To
                // distinguish between Not Found and Method Not Allowed,
                // see if there is another pattern that matches except for
                // the method.
                let allowed = self.matching_methods(&lookup_host, &path);
                if allowed.is_empty() {
                    return Routed::Answer(super::not_found());
                }
                let mut header = Header::new();
                header.set(b"Allow", &allowed.join(b", ".as_slice()));
                Routed::Answer(error(header, super::status_text(405).as_bytes(), 405))
            }
        }
    }
}
