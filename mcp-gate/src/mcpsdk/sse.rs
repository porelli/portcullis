//! go-sdk v1.9.1's server-sent events (`mcp/event.go`): [`write_event`] is
//! `writeEvent`'s framing (the flush is the caller's), [`Parser`] is
//! `scanEventsLimited` + `readEventLine` as a push parser, and the
//! streamable transports' event ids (`formatEventID` / `parseEventID`,
//! streamable.go:1972-1995).
//!
//! The parser keeps Go's rules byte for byte: a line ends at `\n` only;
//! every trailing `\r` / `\n` of a line is trimmed; a line without `:` is
//! a field with an empty value; one leading space is dropped from a value;
//! `event`, `id`, `retry`, `data` are the only fields (data lines joined
//! with `\n`); a blank line ends an event, an event with no field set is
//! skipped; at the end of input an unterminated line still counts and
//! the pending event is yielded. The size cap counts every byte read for
//! the event, its line endings and its terminating blank line included:
//! a line that takes the event past the cap is
//! `malformed event: SSE event exceeded <cap> bytes without terminating`,
//! and the stream ends there. Go finds an over-cap line only at its
//! 4 KiB read-buffer boundaries, this parser as soon as the bytes arrive:
//! the same refusal, possibly sooner (E3; never a different answer). An
//! error is terminal, as Go's iterator stops.

use gocompat::strconv;

/// `DefaultMaxEventSize` (16 MiB).
pub const DEFAULT_MAX_EVENT_SIZE: usize = 16 << 20;

/// The gate's upstream cap (upstream.go:109): the max result + 1 MiB.
pub const fn max_event_size(max_result: usize) -> usize {
    max_result.saturating_add(1 << 20)
}

/// A server-sent event (`Event`); Go strings hold any bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Event {
    /// The `event` field.
    pub name: Vec<u8>,
    /// The `id` field.
    pub id: Vec<u8>,
    /// The `data` field (lines joined with `\n`).
    pub data: Vec<u8>,
    /// The `retry` field.
    pub retry: Vec<u8>,
}

impl Event {
    /// `Empty`.
    pub fn is_empty(&self) -> bool {
        self.name.is_empty() && self.id.is_empty() && self.data.is_empty() && self.retry.is_empty()
    }
}

/// `writeEvent`'s bytes: `event:`, `id:`, `retry:` when set, then
/// `data: <data>\n\n`.
pub fn write_event(out: &mut Vec<u8>, e: &Event) {
    for (k, v) in [
        (&b"event: "[..], &e.name),
        (&b"id: "[..], &e.id),
        (&b"retry: "[..], &e.retry),
    ] {
        if !v.is_empty() {
            out.extend_from_slice(k);
            out.extend_from_slice(v);
            out.push(b'\n');
        }
    }
    out.reserve(e.data.len().saturating_add(8));
    out.extend_from_slice(b"data: ");
    out.extend_from_slice(&e.data);
    out.extend_from_slice(b"\n\n");
}

/// Why the stream ended badly (terminal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseError {
    /// `errMalformedEvent`: an event past the cap.
    TooLarge(usize),
}

impl SseError {
    /// Go's text.
    pub fn text(&self) -> String {
        match self {
            SseError::TooLarge(n) => {
                format!("malformed event: SSE event exceeded {n} bytes without terminating")
            }
        }
    }

    /// `errors.Is(err, errMalformedEvent)`.
    pub fn is_malformed(&self) -> bool {
        true
    }
}

impl std::fmt::Display for SseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text())
    }
}

impl std::error::Error for SseError {}

/// The largest line buffer a [`Parser`] keeps between lines.
pub const LINE_KEEP_MAX: usize = 256 << 10;

/// `scanEventsLimited` over bytes pushed as they arrive.
#[derive(Debug)]
pub struct Parser {
    /// `maxEventSize`; 0 = no cap (Go's non-positive cap).
    max: usize,
    /// The current line so far (no `\n` yet).
    line: Vec<u8>,
    evt: Event,
    /// Data lines so far (`dataBuf`; `None` = no data field yet).
    data: Option<Vec<u8>>,
    /// Bytes read for the current event.
    event_bytes: usize,
    done: bool,
}

impl Parser {
    /// A parser with the per-event cap `max_event` (0 = none).
    pub fn new(max_event: usize) -> Parser {
        Parser {
            max: max_event,
            line: Vec::new(),
            evt: Event::default(),
            data: None,
            event_bytes: 0,
            done: false,
        }
    }

    /// The stream ended (by an error or its end).
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// The bytes left for the event (`budget`), `None` = no cap.
    fn budget(&self) -> Option<usize> {
        (self.max > 0).then(|| self.max.saturating_sub(self.event_bytes))
    }

    fn over(&self, n: usize) -> bool {
        self.budget().is_some_and(|b| n > b)
    }

    fn fail(&mut self, out: &mut Vec<Result<Event, SseError>>) {
        self.done = true;
        self.line = Vec::new();
        out.push(Err(SseError::TooLarge(self.max)));
    }

    /// The next bytes of the body: every event and error they complete.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Result<Event, SseError>> {
        let mut out = Vec::new();
        let mut rest = chunk;
        while !self.done && !rest.is_empty() {
            match rest.iter().position(|b| *b == b'\n') {
                Some(i) => {
                    let (head, tail) = rest.split_at(i.saturating_add(1));
                    rest = tail;
                    if self.over(self.line.len().saturating_add(head.len())) {
                        self.fail(&mut out);
                        break;
                    }
                    if self.line.is_empty() {
                        // The whole line is in this chunk: no copy.
                        self.process(head, false, &mut out);
                    } else {
                        let mut line = std::mem::take(&mut self.line);
                        line.extend_from_slice(head);
                        self.process(&line, false, &mut out);
                        self.keep_line_buffer(line);
                    }
                }
                None => {
                    if self.over(self.line.len().saturating_add(rest.len())) {
                        self.fail(&mut out);
                        break;
                    }
                    self.line.extend_from_slice(rest);
                    rest = &[];
                }
            }
        }
        out
    }

    /// The end of the body (`io.EOF`): the last line and event.
    pub fn finish(&mut self) -> Vec<Result<Event, SseError>> {
        let mut out = Vec::new();
        if self.done {
            return out;
        }
        let line = std::mem::take(&mut self.line);
        if self.over(line.len()) {
            self.fail(&mut out);
            return out;
        }
        self.process(&line, true, &mut out);
        self.done = true;
        out
    }

    /// The line buffer goes back emptied with its capacity, up to
    /// [`LINE_KEEP_MAX`]: a stream of large events (perf sse_100x64k: 100
    /// lines of 64 KiB) then grows it once, not once per line (each line
    /// a fresh 4 KiB → 128 KiB series of reallocations, which musl's
    /// allocator maps and unmaps every time). A larger one is freed, so a
    /// long-lived stream never keeps a one-off big event's buffer. Not
    /// zeroed: it never was (the old buffer went back to the allocator
    /// as it was).
    fn keep_line_buffer(&mut self, mut line: Vec<u8>) {
        if line.capacity() <= LINE_KEEP_MAX {
            line.clear();
            self.line = line;
        }
    }

    fn yield_event(&mut self, out: &mut Vec<Result<Event, SseError>>) {
        if let Some(d) = self.data.take() {
            self.evt.data = d;
        }
        if self.evt.is_empty() {
            return;
        }
        out.push(Ok(std::mem::take(&mut self.evt)));
    }

    fn process(&mut self, line: &[u8], eof: bool, out: &mut Vec<Result<Event, SseError>>) {
        self.event_bytes = self.event_bytes.saturating_add(line.len());
        let mut line = line;
        while let Some((&(b'\r' | b'\n'), rest)) = line.split_last() {
            line = rest;
        }
        if line.is_empty() {
            self.yield_event(out);
            self.event_bytes = 0;
            if eof {
                self.done = true;
            }
            return;
        }
        let (field, value) = match line.iter().position(|b| *b == b':') {
            Some(i) => {
                let (f, v) = line.split_at(i);
                let v = v.get(1..).unwrap_or_default();
                (f, v.strip_prefix(b" ").unwrap_or(v))
            }
            None => (line, &[][..]),
        };
        match field {
            b"event" => self.evt.name = value.to_vec(),
            b"id" => self.evt.id = value.to_vec(),
            b"retry" => self.evt.retry = value.to_vec(),
            b"data" => match &mut self.data {
                None => self.data = Some(value.to_vec()),
                Some(d) => {
                    d.push(b'\n');
                    d.extend_from_slice(value);
                }
            },
            _ => {}
        }
        if eof {
            self.yield_event(out);
            self.done = true;
        }
    }
}

/// `formatEventID`: `<streamID>_<idx>`.
pub fn format_event_id(stream_id: &str, idx: u64) -> String {
    format!("{stream_id}_{idx}")
}

/// `parseEventID`: exactly one `_`, a non-negative decimal index
/// (`strconv.Atoi`: a sign allowed, `-0` too).
pub fn parse_event_id(event_id: &str) -> Option<(String, u64)> {
    let mut parts = event_id.split('_');
    let (sid, idx) = (parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let n = strconv::atoi(idx.as_bytes()).ok()?;
    let n = u64::try_from(n).ok()?;
    Some((sid.to_string(), n))
}
