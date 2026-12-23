//! Go 1.27.4's `net/textproto` reader (net/textproto/reader.go) on the
//! connection's bufio reader: `readLineSlice` (:60), `readContinuedLineSlice`
//! (:136, obs-fold), `skipSpace` (:191), `readMIMEHeader` (:523) with
//! `upcomingHeaderKeys`' buffer load (:630), `mustHaveFieldNameColon`
//! (:619) and `validHeaderValueByte` (:733).

use zeroize::Zeroizing;

use super::conn_io::{zeroizing_extend, ConnIo, Err};
use crate::http::{canonical_mime_header_key_checked, Header};
use crate::strconv::quote_bytes;

/// Go `isASCIILetter` (textproto.go:152).
fn is_ascii_letter(b: u8) -> bool {
    let b = b | 0x20; // make lower case
    b.is_ascii_lowercase()
}

/// Go `trim` (reader.go:108): leading and trailing spaces and tabs.
fn trim(s: &[u8]) -> &[u8] {
    let ws = |c: &u8| *c == b' ' || *c == b'\t';
    let start = s.iter().position(|c| !ws(c)).unwrap_or(s.len());
    let s = s.get(start..).unwrap_or_default();
    let end = s
        .iter()
        .rposition(|c| !ws(c))
        .map_or(0, |i| i.saturating_add(1));
    s.get(..end).unwrap_or_default()
}

/// Go `validHeaderValueByte` (reader.go:733): VCHAR, SP, HTAB and every
/// byte ≥ 0x80 (obs-text); not the other CTLs or DEL.
pub(crate) fn valid_header_value_byte(c: u8) -> bool {
    c >= 0x80 || c == b'\t' || (0x20..0x7f).contains(&c)
}

/// `ProtocolError(fmt.Sprintf(format, %q of line))`.
fn protocol_error(what: &str, line: &[u8]) -> Err {
    Err::Text(format!("{what}: {}", quote_bytes(line)))
}

fn len_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl ConnIo {
    /// Go `Reader.readLineSlice` (reader.go:60); `lim` < 0 = no limit.
    /// The line is in zeroizing memory (it can hold a token or a secret).
    pub(crate) async fn read_line_slice(&mut self, lim: i64) -> Result<Zeroizing<Vec<u8>>, Err> {
        let mut line: Option<Zeroizing<Vec<u8>>> = None;
        loop {
            let (l, more, err) = self.read_line().await;
            if let Some(e) = err {
                return Err(e);
            }
            // Avoid unlimited growth of the line.
            let have = line.as_ref().map_or(0, |l| l.len());
            if lim >= 0 && len_i64(have).saturating_add(len_i64(l.len())) > lim {
                return Err(Err::MessageTooLarge);
            }
            // If the line is a single fragment, return it.
            if line.is_none() && !more {
                return Ok(l);
            }
            // Go's append(nil, empty...) stays nil.
            if line.is_some() || !l.is_empty() {
                zeroizing_extend(line.get_or_insert_with(Zeroizing::default), &l);
            }
            if !more {
                break;
            }
        }
        Ok(line.unwrap_or_default())
    }

    /// Go `Reader.readContinuedLineSlice` (reader.go:136) with
    /// `mustHaveFieldNameColon` as `validateFirstLine` when `colon`.
    pub(crate) async fn read_continued_line_slice(
        &mut self,
        lim: i64,
        colon: bool,
    ) -> Result<Zeroizing<Vec<u8>>, Err> {
        // Read the first line.
        let line = self.read_line_slice(lim).await?;
        if line.is_empty() {
            // blank line - no continuation
            return Ok(line);
        }
        if colon && !line.contains(&b':') {
            return Err(protocol_error(
                "malformed MIME header: missing colon",
                &line,
            ));
        }

        // Optimistically assume that we have started to buffer the next
        // line and it starts with an ASCII letter (the next header key),
        // or a blank line, so we can avoid copying that buffered data
        // around in memory and skipping over non-existent whitespace.
        if self.buffered() > 1 {
            let (k, _) = self.peek(2).await;
            let peek = self.window(k);
            let first = peek.first().copied();
            if first.is_some_and(|c| is_ascii_letter(c) || c == b'\n') || peek == b"\r\n" {
                return Ok(Zeroizing::new(trim(&line).to_vec()));
            }
        }

        // ReadByte or the next readLineSlice will flush the read buffer;
        // copy the slice into buf.
        let mut buf = Zeroizing::new(trim(&line).to_vec());
        let mut lim = if lim < 0 { i64::MAX } else { lim };
        lim = lim.saturating_sub(len_i64(buf.len()));

        // Read continuation lines.
        while self.skip_space().await > 0 {
            zeroizing_extend(&mut buf, b" ");
            if len_i64(buf.len()) >= lim {
                return Err(Err::MessageTooLarge);
            }
            let line = self
                .read_line_slice(lim.saturating_sub(len_i64(buf.len())))
                .await?;
            zeroizing_extend(&mut buf, trim(&line));
        }
        Ok(buf)
    }

    /// Go `Reader.skipSpace` (reader.go:191).
    async fn skip_space(&mut self) -> usize {
        let mut n = 0usize;
        loop {
            let Ok(c) = self.read_byte().await else {
                // Bufio will keep err until next read.
                break;
            };
            if c != b' ' && c != b'\t' {
                self.unread_byte();
                break;
            }
            n = n.saturating_add(1);
        }
        n
    }

    /// Go `readMIMEHeader` (reader.go:523). On an error the partial map
    /// is dropped (every caller here discards it).
    pub(crate) async fn read_mime_header(
        &mut self,
        mut max_memory: i64,
        mut max_headers: i64,
    ) -> Result<Header, Err> {
        // Avoid lots of small slice allocations later by allocating one
        // large one ahead of time which we'll cut up into smaller
        // slices. If this isn't big enough later, we allocate small ones.
        if max_memory < 0 {
            return Err(Err::MessageTooLarge);
        }
        // upcomingHeaderKeys: `r.R.Peek(1) // force a buffer load if empty`.
        let _ = self.peek(1).await;

        let mut m = Header::new();

        // The first line cannot start with a leading space.
        let (k, err) = self.peek(1).await;
        if err.is_none() && k == 1 && matches!(self.window(1).first(), Some(b' ' | b'\t')) {
            const ERROR_LIMIT: i64 = 80; // arbitrary limit on how much of the line we'll quote
            let line = self.read_line_slice(ERROR_LIMIT).await?;
            return Err(protocol_error("malformed MIME header initial line", &line));
        }

        loop {
            let kv = self.read_continued_line_slice(max_memory, true).await?;
            if kv.is_empty() {
                return Ok(m);
            }

            // Key ends at first colon.
            let Some(i) = kv.iter().position(|&c| c == b':') else {
                return Err(protocol_error("malformed MIME header line", &kv));
            };
            let k = kv.get(..i).unwrap_or_default();
            let v = kv.get(i.saturating_add(1)..).unwrap_or_default();
            let (key, ok) = canonical_mime_header_key_checked(k);
            if !ok {
                return Err(protocol_error("malformed MIME header line", &kv));
            }
            if !v.iter().all(|&c| valid_header_value_byte(c)) {
                return Err(protocol_error("malformed MIME header line", &kv));
            }

            max_headers = max_headers.saturating_sub(1);
            if max_headers < 0 {
                return Err(Err::MessageTooLarge);
            }

            // Skip initial spaces in value.
            let start = v
                .iter()
                .position(|&c| c != b' ' && c != b'\t')
                .unwrap_or(v.len());
            let value = v.get(start..).unwrap_or_default().to_vec();

            if !m.contains_raw(&key) {
                // The first header for this key: Go's map entry
                // overhead (mapEntryOverhead = 200).
                max_memory = max_memory
                    .saturating_sub(len_i64(key.len()))
                    .saturating_sub(200);
            }
            max_memory = max_memory.saturating_sub(len_i64(value.len()));
            if max_memory < 0 {
                return Err(Err::MessageTooLarge);
            }
            m.add_raw(key, value);
        }
    }
}
