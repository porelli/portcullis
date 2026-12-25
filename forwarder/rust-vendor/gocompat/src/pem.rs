//! pem — Go 1.27.4 `encoding/pem`, ported line by line from
//! `$(GOTOOLCHAIN=go1.27.4 go env GOROOT)/src/encoding/pem/pem.go`:
//! `Decode` (leading garbage skipped, headers, the END line check, the
//! non-strict standard base64 body, `rest`) and `EncodeToMemory`. enroll
//! decodes certificates and CSRs (browsercert.go:330, :351, :366;
//! certapi.go:141, :167; main.go:367, :440; nodes.go:123; self.go:65,
//! :104) and encodes certificates and a CSR (browsercert.go:225;
//! certapi.go:132; nodes.go:182, :185).

use std::collections::BTreeMap;

use crate::base64::Encoding;
use crate::strings::trim_space;

/// Go `pem.Block`; `headers` sorted (Go's is a map; Decode keeps the last
/// value of a repeated key).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Block {
    pub type_: Vec<u8>,
    pub headers: BTreeMap<Vec<u8>, Vec<u8>>,
    pub bytes: Vec<u8>,
}

const PEM_START: &[u8] = b"\n-----BEGIN ";
const PEM_END: &[u8] = b"\n-----END ";
const PEM_END_OF_LINE: &[u8] = b"-----";

/// Go `getLine` (pem.go:40): the line without its `\n` / `\r\n` and
/// trailing spaces and tabs, the rest, and the bytes consumed.
fn get_line(data: &[u8]) -> (&[u8], &[u8], usize) {
    let (mut i, j) = match data.iter().position(|&c| c == b'\n') {
        None => (data.len(), data.len()),
        Some(i) => (i, i.saturating_add(1)),
    };
    if j > i && i > 0 && data.get(i.saturating_sub(1)) == Some(&b'\r') {
        i = i.saturating_sub(1);
    }
    let mut line = data.get(..i).unwrap_or_default();
    while let Some((&last, head)) = line.split_last() {
        if last != b' ' && last != b'\t' {
            break;
        }
        line = head;
    }
    (line, data.get(j..).unwrap_or_default(), j)
}

/// Go `removeSpacesAndTabs` (pem.go:60).
fn remove_spaces_and_tabs(data: &[u8]) -> Vec<u8> {
    data.iter()
        .copied()
        .filter(|&b| b != b' ' && b != b'\t')
        .collect()
}

fn index(s: &[u8], sep: &[u8]) -> Option<usize> {
    s.windows(sep.len()).position(|w| w == sep)
}

fn last_index(s: &[u8], sep: &[u8]) -> Option<usize> {
    s.windows(sep.len()).rposition(|w| w == sep)
}

fn to_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// `s[i:]` for Go's int index; None where Go would panic (never, for the
/// indices Decode computes).
fn from(s: &[u8], i: i64) -> Option<&[u8]> {
    s.get(usize::try_from(i).ok()?..)
}

/// Go `pem.Decode` (pem.go:89): the first PEM block and the rest after
/// it, or `None` (Go's `nil, data`).
pub fn decode(data: &[u8]) -> Option<(Block, &[u8])> {
    let mut rest = data;

    let mut end_trailer_index: i64 = 0;
    loop {
        if end_trailer_index < 0 || end_trailer_index > to_i64(rest.len()) {
            return None;
        }
        rest = from(rest, end_trailer_index)?;

        let end = index(rest, PEM_END)?;
        let mut end_index = to_i64(end);
        end_trailer_index = end_index.saturating_add(to_i64(PEM_END.len()));
        let start_tag = PEM_START.get(1..).unwrap_or_default();
        let begin_index = match last_index(rest.get(..end).unwrap_or_default(), start_tag) {
            None => continue,
            Some(b) => b,
        };
        if begin_index > 0 && rest.get(begin_index.saturating_sub(1)) != Some(&b'\n') {
            continue;
        }
        let skip = begin_index.saturating_add(start_tag.len());
        rest = rest.get(skip..).unwrap_or_default();
        end_index = end_index.saturating_sub(to_i64(skip));
        end_trailer_index = end_trailer_index.saturating_sub(to_i64(skip));

        let (type_line, r, consumed) = get_line(rest);
        rest = r;
        end_index = end_index.saturating_sub(to_i64(consumed));
        end_trailer_index = end_trailer_index.saturating_sub(to_i64(consumed));
        let Some(type_line) = type_line.strip_suffix(PEM_END_OF_LINE) else {
            continue;
        };

        let mut p = Block {
            type_: type_line.to_vec(),
            headers: BTreeMap::new(),
            bytes: Vec::new(),
        };

        loop {
            // This loop terminates because getLine's second result is
            // always smaller than its argument.
            if rest.is_empty() {
                return None;
            }
            let (line, next, consumed) = get_line(rest);

            let Some(colon) = line.iter().position(|&c| c == b':') else {
                break;
            };
            let key = trim_space(line.get(..colon).unwrap_or_default());
            let val = trim_space(line.get(colon.saturating_add(1)..).unwrap_or_default());
            p.headers.insert(key.to_vec(), val.to_vec());
            rest = next;
            end_index = end_index.saturating_sub(to_i64(consumed));
            end_trailer_index = end_trailer_index.saturating_sub(to_i64(consumed));
        }

        // If there were headers, there must be a newline between the
        // headers and the END line, so endIndex has changed.
        if !p.headers.is_empty() && end_index < 0 {
            continue;
        }

        // After the "-----" of the ending line, there should be the same
        // type and then a final five dashes.
        let end_trailer = from(rest, end_trailer_index)?;
        let end_trailer_len = type_line.len().saturating_add(PEM_END_OF_LINE.len());
        if end_trailer.len() < end_trailer_len {
            continue;
        }

        let (end_trailer, rest_of_end_line) = end_trailer.split_at(end_trailer_len);
        if !end_trailer.starts_with(type_line) || !end_trailer.ends_with(PEM_END_OF_LINE) {
            continue;
        }

        // The line must end with only whitespace.
        if !get_line(rest_of_end_line).0.is_empty() {
            continue;
        }

        if end_index > 0 {
            let body = rest
                .get(..usize::try_from(end_index).unwrap_or(usize::MAX))
                .unwrap_or_default();
            let base64_data = remove_spaces_and_tabs(body);
            match Encoding::STD.decode_string(&base64_data) {
                Ok(b) => p.bytes = b,
                Err(_) => continue,
            }
        }

        // the -1 is because we might have only one newline.
        let after = from(
            rest,
            end_index
                .saturating_add(to_i64(PEM_END.len()))
                .saturating_sub(1),
        )?;
        let (_, rest, _) = get_line(after);
        return Some((p, rest));
    }
}

/// Go `pem.EncodeToMemory` (pem.go:329, `Encode` :255): `None` (Go's nil)
/// when a header key holds a colon.
pub fn encode_to_memory(b: &Block) -> Option<Vec<u8>> {
    if b.headers.keys().any(|k| k.contains(&b':')) {
        return None;
    }
    let mut out = Vec::new();
    out.extend_from_slice(PEM_START.get(1..).unwrap_or_default());
    out.extend_from_slice(&b.type_);
    out.extend_from_slice(b"-----\n");

    if !b.headers.is_empty() {
        const PROC_TYPE: &[u8] = b"Proc-Type";
        let mut write_header = |k: &[u8], v: &[u8]| {
            out.extend_from_slice(k);
            out.extend_from_slice(b": ");
            out.extend_from_slice(v);
            out.push(b'\n');
        };
        // The Proc-Type header must be written first (RFC 1421 §4.6.1.1).
        if let Some(v) = b.headers.get(PROC_TYPE) {
            write_header(PROC_TYPE, v);
        }
        for (k, v) in &b.headers {
            if k.as_slice() != PROC_TYPE {
                write_header(k, v);
            }
        }
        out.push(b'\n');
    }

    // lineBreaker (pem.go:210): 64-character lines, each ended by "\n".
    let b64 = Encoding::STD.encode_to_string(&b.bytes);
    for line in b64.as_bytes().chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }

    out.extend_from_slice(PEM_END.get(1..).unwrap_or_default());
    out.extend_from_slice(&b.type_);
    out.extend_from_slice(b"-----\n");
    Some(out)
}
