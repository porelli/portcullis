//! go-sdk v1.9.1's `featureSet` (mcp/features.go) and the server's list
//! pagination (`paginateList`, `encodeCursor` / `decodeCursor`,
//! server.go:2500-2600).
//!
//! The set is keyed by the feature's unique id (a tool's or prompt's
//! name, a resource's URI, a template's URI template) and walked in Go's
//! `slices.Sorted` order: byte order, which a `BTreeMap<Vec<u8>, _>`
//! keeps. `above(uid)` starts after `uid` (Go's `BinarySearch`, `+1` when
//! found), so a cursor naming a removed feature resumes at the next one.
//!
//! The cursor seam (ruling R8, Tasks 17 / 18): the server encodes a
//! `nextCursor` in [`encode_next_cursor`] only and decodes a client's
//! cursor in [`decode_client_cursor`] only. Both are go-sdk's gob page
//! token through [`super::cursor`] (Task 13's bounded decoder); the
//! gate's HMAC envelope wraps these two functions and nothing else.

use std::collections::BTreeMap;
use std::ops::Bound;

use super::cursor;

/// `featureSet[T]`.
#[derive(Debug)]
pub struct FeatureSet<T> {
    features: BTreeMap<Vec<u8>, T>,
}

impl<T> Default for FeatureSet<T> {
    fn default() -> Self {
        FeatureSet {
            features: BTreeMap::new(),
        }
    }
}

impl<T> FeatureSet<T> {
    /// `add` (a feature with an existing id replaces it). The id is a Go
    /// string: any bytes.
    pub fn add<U: AsRef<[u8]> + ?Sized>(&mut self, uid: &U, f: T) {
        self.features.insert(uid.as_ref().to_vec(), f);
    }

    /// `remove`: whether anything was removed.
    pub fn remove<S: AsRef<str>>(&mut self, uids: &[S]) -> bool {
        let ids: Vec<&[u8]> = uids.iter().map(|u| u.as_ref().as_bytes()).collect();
        self.remove_bytes(&ids)
    }

    /// `remove` of ids given as bytes (a Go string: any bytes).
    pub fn remove_bytes<S: AsRef<[u8]>>(&mut self, uids: &[S]) -> bool {
        let mut changed = false;
        for uid in uids {
            if self.features.remove(uid.as_ref()).is_some() {
                changed = true;
            }
        }
        changed
    }

    /// `get`.
    pub fn get(&self, uid: &str) -> Option<&T> {
        self.features.get(uid.as_bytes())
    }

    /// `len`.
    pub fn len(&self) -> usize {
        self.features.len()
    }

    /// `len() == 0`.
    pub fn is_empty(&self) -> bool {
        self.features.is_empty()
    }

    /// `all`: every feature in id order, with its id.
    pub fn all(&self) -> impl Iterator<Item = (&[u8], &T)> {
        self.features.iter().map(|(k, v)| (k.as_slice(), v))
    }

    /// `above(uid)`: the features after `uid` in id order.
    pub fn above<'s>(&'s self, uid: &[u8]) -> impl Iterator<Item = (&'s [u8], &'s T)> {
        self.features
            .range::<[u8], _>((Bound::Excluded(uid), Bound::Unbounded))
            .map(|(k, v)| (k.as_slice(), v))
    }
}

/// `encodeCursor(uid)`: the one place the server makes a `nextCursor`
/// (the R8 seam).
pub fn encode_next_cursor(uid: &[u8]) -> String {
    cursor::encode(uid)
}

/// `decodeCursor(cursor)`'s `LastUID`: the one place the server reads a
/// client's cursor (the R8 seam). Any failure is go-sdk's bare
/// `jsonrpc2.ErrInvalidParams`, which the caller answers.
pub fn decode_client_cursor(c: &str) -> Result<Vec<u8>, cursor::CursorError> {
    cursor::decode(c)
}

/// The cursor was refused: `paginateList` returns `ErrInvalidParams`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadCursor;

/// One page: the features and the next cursor (empty = none).
#[derive(Debug)]
pub struct Page<'s, T> {
    pub items: Vec<&'s T>,
    pub next_cursor: String,
}

/// `paginateList(fs, pageSize, params, …)`: `cursor` is the params'
/// `cursor` (`""` or absent = from the start).
pub fn paginate<'s, T>(
    fs: &'s FeatureSet<T>,
    page_size: usize,
    cursor: &str,
) -> Result<Page<'s, T>, BadCursor> {
    let mut seq: Box<dyn Iterator<Item = (&'s [u8], &'s T)> + 's> = if cursor.is_empty() {
        Box::new(fs.all())
    } else {
        let uid = decode_client_cursor(cursor).map_err(|_| BadCursor)?;
        Box::new(fs.above(&uid).collect::<Vec<_>>().into_iter())
    };
    let mut items = Vec::new();
    let mut last: &[u8] = &[];
    let mut more = false;
    for (uid, f) in seq.by_ref() {
        if items.len() == page_size {
            more = true;
            break;
        }
        items.push(f);
        last = uid;
    }
    // `count == pageSize+1`: a feature past the page exists. The id's
    // bytes as they are (Go's string: [`Server::add_prompt_as`] may add
    // one that isn't UTF-8).
    let next_cursor = if more {
        encode_next_cursor(last)
    } else {
        String::new()
    };
    Ok(Page { items, next_cursor })
}
