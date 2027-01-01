//! names.go: the aggregate's names (§15.9, G24). A name is
//! `<instance>__<tool>`; one longer than 64 bytes becomes its first 55
//! bytes, `_` and the first 8 hex digits of sha256(the full name). Go cuts
//! bytes, so a prompt name with a multi-byte rune at byte 55 gives a name
//! that isn't UTF-8: the table here is Go's, in bytes
//! ([`tool_name`], [`build_table`]). The refresh registers such a prompt
//! under its bytes, listed with encoding/json's U+FFFD per invalid byte
//! (`Server::add_prompt_as`), and keeps it in the byte-keyed prompt
//! table, where no client name can reach it: Go's `deny:unknown` (PORTING,
//! the aggregate row: "cut prompt names"; oracle vector
//! `aggregate_prompts.json`).

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

/// `maxNameLen`: longer names are shortened (§15.9).
pub const MAX_NAME_LEN: usize = 64;

/// `PortcullisPrefix`: the people tools' prefix (§15.9). No instance id
/// has "portcullis" as a segment or contains "_" (§3), so no companion
/// prefix can be confused with it or with another companion's.
pub const PORTCULLIS_PREFIX: &str = "portcullis";

/// `hex8`: the first 8 hex digits of sha256(s).
fn hex8(s: &[u8]) -> String {
    let sum = Sha256::digest(s);
    sum.iter()
        .take(4)
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

/// `ToolName`: the aggregate's name of an upstream's tool or prompt, as
/// Go's bytes. Names are only ever looked up in a table, never parsed.
pub fn tool_name(instance: &str, tool: &str) -> Vec<u8> {
    let mut n = Vec::with_capacity(instance.len().saturating_add(tool.len()).saturating_add(2));
    n.extend_from_slice(instance.as_bytes());
    n.extend_from_slice(b"__");
    n.extend_from_slice(tool.as_bytes());
    if n.len() <= MAX_NAME_LEN {
        return n;
    }
    let mut out = n.get(..55).unwrap_or_default().to_vec();
    out.push(b'_');
    out.extend_from_slice(hex8(&n).as_bytes());
    out
}

/// `Item`: one upstream name going into a table: the upstream's prefix
/// (instance id or "portcullis"), its resource URL and its own name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub prefix: String,
    pub url: String,
    pub name: String,
}

/// `Target`: where an aggregate name goes: the upstream resource's URL
/// and the name its server knows.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Target {
    pub url: String,
    pub name: String,
}

/// `Table` as Go builds it: aggregate names (bytes) → targets.
pub type ByteTable = BTreeMap<Vec<u8>, Target>;

/// `BuildTable`: names every item. Items whose names collide —
/// literally, after shortening, or after case folding
/// (`strings.ToLower`, Go's) — are all dropped and returned in `dropped`
/// (the names as they would have been, sorted); an item twice from one
/// upstream counts as a collision too.
pub fn build_table(items: &[Item]) -> (ByteTable, Vec<Vec<u8>>) {
    let mut by_key: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    let full: Vec<Vec<u8>> = items
        .iter()
        .map(|it| tool_name(&it.prefix, &it.name))
        .collect();
    for (i, f) in full.iter().enumerate() {
        by_key
            .entry(gocompat::strings::to_lower(f))
            .or_default()
            .push(i);
    }
    let mut t = ByteTable::new();
    let mut dropped = Vec::new();
    for idx in by_key.values() {
        if let [one] = idx.as_slice() {
            if let (Some(it), Some(name)) = (items.get(*one), full.get(*one)) {
                t.insert(
                    name.clone(),
                    Target {
                        url: it.url.clone(),
                        name: it.name.clone(),
                    },
                );
            }
            continue;
        }
        for i in idx {
            if let Some(name) = full.get(*i) {
                dropped.push(name.clone());
            }
        }
    }
    dropped.sort();
    (t, dropped)
}

/// `warnDropped`'s line for colliding names (once per refresh that finds
/// them); None when nothing was dropped. Go writes the names as they
/// are. E10: a name is a companion's string, so only one in the tool-name
/// alphabet (`[A-Za-z0-9_./-]`, at most 256 bytes: every tool name, which
/// the bridge's filter checked) is written as Go writes it; any other
/// (a prompt's name, a resource's URI) is clipped and quoted
/// (`protocol::quote_clipped`).
pub fn warn_dropped(kind: &str, dropped: &[Vec<u8>]) -> Option<String> {
    if dropped.is_empty() {
        return None;
    }
    let names: Vec<String> = dropped
        .iter()
        .map(|d| {
            let plain = d.len() <= 256
                && d.iter()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'/'));
            let s = String::from_utf8_lossy(d).into_owned();
            if plain {
                s
            } else {
                crate::mcpsdk::protocol::quote_clipped(&s)
            }
        })
        .collect();
    Some(format!(
        "mcp-gate: template warning: aggregate {kind} names collide and are dropped: {}",
        names.join(", ")
    ))
}
