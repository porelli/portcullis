//! client_model's messages in protobuf-go's encodings (v1.36.12):
//!
//! - [`marshal_family`]: the binary wire format, fields in field-number
//!   order (protobuf-go's coder order), every set proto2 optional written
//!   even when zero, proto3 `Timestamp` fields only when non-zero;
//! - [`text_family`]: `prototext.Format` (multiline, indent two spaces,
//!   a trailing newline) and `dto.MetricFamily.String()` (compact: one
//!   line, no trailing newline), fields in declaration order. protobuf-go
//!   adds a random extra space at some separators (internal/detrand, per
//!   binary): this encoder never does (D3: compared with runs of spaces
//!   collapsed).

use super::expose::format_float;
use super::{Family, Metric, MetricType, Value};

fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(u8::try_from(v & 0x7f).unwrap_or(0) | 0x80);
        v >>= 7;
    }
    out.push(u8::try_from(v).unwrap_or(0));
}

fn tag(out: &mut Vec<u8>, field: u64, wire: u64) {
    varint(out, (field << 3) | wire);
}

fn put_bytes(out: &mut Vec<u8>, field: u64, b: &[u8]) {
    tag(out, field, 2);
    varint(out, u64::try_from(b.len()).unwrap_or(0));
    out.extend_from_slice(b);
}

fn put_double(out: &mut Vec<u8>, field: u64, v: f64) {
    tag(out, field, 1);
    out.extend_from_slice(&v.to_bits().to_le_bytes());
}

fn put_varint(out: &mut Vec<u8>, field: u64, v: u64) {
    tag(out, field, 0);
    varint(out, v);
}

/// int64 / int32 / enum: two's complement as a varint.
fn put_int(out: &mut Vec<u8>, field: u64, v: i64) {
    put_varint(out, field, u64::from_ne_bytes(v.to_ne_bytes()));
}

fn put_opt_double(out: &mut Vec<u8>, field: u64, v: Option<f64>) {
    if let Some(v) = v {
        put_double(out, field, v);
    }
}

fn marshal_metric(m: &Metric) -> Vec<u8> {
    let mut out = Vec::new();
    for l in &m.label {
        let mut lp = Vec::new();
        put_bytes(&mut lp, 1, l.name.as_bytes());
        put_bytes(&mut lp, 2, l.value.as_bytes());
        put_bytes(&mut out, 1, &lp);
    }
    let mut ts_after = true;
    match &m.value {
        Value::Gauge { value } => {
            let mut g = Vec::new();
            put_opt_double(&mut g, 1, *value);
            put_bytes(&mut out, 2, &g);
        }
        Value::Counter { value, created } => {
            let mut c = Vec::new();
            put_opt_double(&mut c, 1, *value);
            if let Some(ts) = created {
                let mut t = Vec::new();
                if ts.seconds != 0 {
                    put_int(&mut t, 1, ts.seconds);
                }
                if ts.nanos != 0 {
                    put_int(&mut t, 2, i64::from(ts.nanos));
                }
                put_bytes(&mut c, 3, &t);
            }
            put_bytes(&mut out, 3, &c);
        }
        Value::Summary {
            sample_count,
            sample_sum,
            quantile,
        } => {
            let mut s = Vec::new();
            if let Some(n) = sample_count {
                put_varint(&mut s, 1, *n);
            }
            put_opt_double(&mut s, 2, *sample_sum);
            for q in quantile {
                let mut qb = Vec::new();
                put_opt_double(&mut qb, 1, q.quantile);
                put_opt_double(&mut qb, 2, q.value);
                put_bytes(&mut s, 3, &qb);
            }
            put_bytes(&mut out, 4, &s);
        }
        Value::Untyped { value } => {
            let mut u = Vec::new();
            put_opt_double(&mut u, 1, *value);
            put_bytes(&mut out, 5, &u);
        }
        Value::Histogram {
            sample_count,
            sample_count_float,
            sample_sum,
            bucket,
        } => {
            // timestamp_ms (6) comes before histogram (7).
            ts_after = false;
            if let Some(ts) = m.timestamp_ms {
                put_int(&mut out, 6, ts);
            }
            // Fields by number: sample_count 1, sample_sum 2, bucket 3,
            // sample_count_float 4; a bucket's cumulative_count 1,
            // upper_bound 2, cumulative_count_float 4.
            let mut h = Vec::new();
            if let Some(n) = sample_count {
                put_varint(&mut h, 1, *n);
            }
            put_opt_double(&mut h, 2, *sample_sum);
            for b in bucket {
                let mut bb = Vec::new();
                if let Some(n) = b.cumulative_count {
                    put_varint(&mut bb, 1, n);
                }
                put_opt_double(&mut bb, 2, b.upper_bound);
                put_opt_double(&mut bb, 4, b.cumulative_count_float);
                put_bytes(&mut h, 3, &bb);
            }
            put_opt_double(&mut h, 4, *sample_count_float);
            put_bytes(&mut out, 7, &h);
        }
    }
    if ts_after {
        if let Some(ts) = m.timestamp_ms {
            put_int(&mut out, 6, ts);
        }
    }
    out
}

/// `proto.Marshal(mf)`.
pub fn marshal_family(mf: &Family) -> Vec<u8> {
    let mut out = Vec::new();
    marshal_family_into(mf, &mut out);
    out
}

/// [`marshal_family`] appended to `out` (one metric's message built at a
/// time, never the family's).
fn marshal_family_into(mf: &Family, out: &mut Vec<u8>) {
    put_bytes(out, 1, mf.name.as_bytes());
    if let Some(h) = &mf.help {
        put_bytes(out, 2, h.as_bytes());
    }
    put_varint(out, 3, mf.typ.number());
    for m in &mf.metric {
        put_bytes(out, 4, &marshal_metric(m));
    }
}

/// The message's exact length ([`marshal_family`]'s), without building
/// it.
fn marshal_family_len(mf: &Family) -> usize {
    let head = delimited_head_len(&mf.name, mf.help.as_deref(), mf.typ).saturating_sub(10);
    mf.metric
        .iter()
        .map(delimited_metric_len)
        .fold(head, usize::saturating_add)
}

/// `protodelim.MarshalTo`'s two writes: the varint length, the message.
pub fn delimited(mf: &Family) -> (Vec<u8>, Vec<u8>) {
    let msg = marshal_family(mf);
    let mut size = Vec::new();
    varint(&mut size, u64::try_from(msg.len()).unwrap_or(0));
    (size, msg)
}

/// [`delimited`]'s two writes appended to `out`, the message streamed
/// after its length (counted first): the two writes' sizes.
pub(super) fn delimited_into(mf: &Family, out: &mut Vec<u8>) -> (usize, usize) {
    let start = out.len();
    varint(out, usize_u64(marshal_family_len(mf)));
    let size = out.len().saturating_sub(start);
    marshal_family_into(mf, out);
    (size, out.len().saturating_sub(start).saturating_sub(size))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    None,
    Name,
    Scalar,
    Open,
    Close,
}

/// Where an encoder's bytes go: a buffer, or a [`Count`] of them (the
/// encoded length without the body).
pub(super) trait Bytes {
    fn push(&mut self, b: u8);
    fn extend_from_slice(&mut self, s: &[u8]);
}

impl Bytes for Vec<u8> {
    fn push(&mut self, b: u8) {
        Vec::push(self, b);
    }

    fn extend_from_slice(&mut self, s: &[u8]) {
        Vec::extend_from_slice(self, s);
    }
}

/// The bytes an encoder wrote, counted only.
#[derive(Default)]
pub(super) struct Count(pub(super) usize);

impl Bytes for Count {
    fn push(&mut self, _: u8) {
        self.0 = self.0.saturating_add(1);
    }

    fn extend_from_slice(&mut self, s: &[u8]) {
        self.0 = self.0.saturating_add(s.len());
    }
}

/// protobuf-go's internal/encoding/text `Encoder` (without detrand).
struct TextEnc<O: Bytes = Vec<u8>> {
    out: O,
    indent: &'static str,
    indents: String,
    last: Last,
}

impl<O: Bytes> TextEnc<O> {
    fn prepare(&mut self, next: Last) {
        let last = self.last;
        self.last = next;
        if self.indent.is_empty() {
            if matches!(last, Last::Scalar | Last::Close) && next == Last::Name {
                self.out.push(b' ');
            }
            return;
        }
        if last == Last::Name {
            self.out.push(b' ');
        } else if last == Last::Open && next != Last::Close {
            self.indents.push_str(self.indent);
            self.out.push(b'\n');
            self.out.extend_from_slice(self.indents.as_bytes());
        } else if matches!(last, Last::Scalar | Last::Close) {
            if next == Last::Close {
                let keep = self.indents.len().saturating_sub(self.indent.len());
                self.indents.truncate(keep);
            }
            self.out.push(b'\n');
            self.out.extend_from_slice(self.indents.as_bytes());
        }
    }

    fn name(&mut self, s: &str) {
        self.prepare(Last::Name);
        self.out.extend_from_slice(s.as_bytes());
        self.out.push(b':');
    }

    fn open(&mut self) {
        self.prepare(Last::Open);
        self.out.push(b'{');
    }

    fn close(&mut self) {
        self.prepare(Last::Close);
        self.out.push(b'}');
    }

    fn literal(&mut self, s: &str) {
        self.prepare(Last::Scalar);
        self.out.extend_from_slice(s.as_bytes());
    }

    fn string(&mut self, s: &str) {
        self.prepare(Last::Scalar);
        append_string(&mut self.out, s);
    }

    fn double(&mut self, v: f64) {
        let s = if v.is_nan() {
            "nan".to_string()
        } else if v == f64::INFINITY {
            "inf".to_string()
        } else if v == f64::NEG_INFINITY {
            "-inf".to_string()
        } else {
            format_float(v)
        };
        self.literal(&s);
    }

    fn field_str(&mut self, n: &str, v: &str) {
        self.name(n);
        self.string(v);
    }

    fn field_double(&mut self, n: &str, v: Option<f64>) {
        if let Some(v) = v {
            self.name(n);
            self.double(v);
        }
    }

    fn field_u64(&mut self, n: &str, v: Option<u64>) {
        if let Some(v) = v {
            self.name(n);
            self.literal(&v.to_string());
        }
    }

    fn message(&mut self, n: &str, body: impl FnOnce(&mut TextEnc<O>)) {
        self.name(n);
        self.open();
        body(self);
        self.close();
    }
}

/// Go `"00"[1+(bits.Len32(r)-1)/4:]` + hex: the escape's digits.
fn hex_pad(out: &mut impl Bytes, r: u32, width: usize) {
    let h = format!("{r:x}");
    let bits = 32usize.saturating_sub(usize::try_from(r.leading_zeros()).unwrap_or(32));
    // Go's (Len-1)/4 truncates toward zero: Len 0 → 0.
    let skip = 1usize.saturating_add(bits.saturating_sub(1) / 4);
    for _ in skip..width {
        out.push(b'0');
    }
    out.extend_from_slice(h.as_bytes());
}

/// protobuf-go `appendString(out, in, outputASCII=false)` for a valid
/// UTF-8 string.
fn append_string(out: &mut impl Bytes, s: &str) {
    out.push(b'"');
    for c in s.chars() {
        let r = u32::from(c);
        if r < 0x20 || c == '"' || c == '\\' || r == 0x7f {
            out.push(b'\\');
            match c {
                '"' | '\\' => out.push(u8::try_from(r).unwrap_or(b'?')),
                '\n' => out.push(b'n'),
                '\r' => out.push(b'r'),
                '\t' => out.push(b't'),
                _ => {
                    out.push(b'x');
                    hex_pad(out, r, 2);
                }
            }
        } else if (0x80..=0x9f).contains(&r) {
            out.push(b'\\');
            out.push(b'u');
            hex_pad(out, r, 4);
        } else {
            let mut b = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
        }
    }
    out.push(b'"');
}

fn text_metric<O: Bytes>(e: &mut TextEnc<O>, m: &Metric) {
    for l in &m.label {
        e.message("label", |e| {
            e.field_str("name", &l.name);
            e.field_str("value", &l.value);
        });
    }
    match &m.value {
        Value::Gauge { value } => e.message("gauge", |e| e.field_double("value", *value)),
        Value::Counter { value, created } => e.message("counter", |e| {
            e.field_double("value", *value);
            if let Some(ts) = created {
                e.message("created_timestamp", |e| {
                    if ts.seconds != 0 {
                        e.name("seconds");
                        e.literal(&ts.seconds.to_string());
                    }
                    if ts.nanos != 0 {
                        e.name("nanos");
                        e.literal(&ts.nanos.to_string());
                    }
                });
            }
        }),
        Value::Summary {
            sample_count,
            sample_sum,
            quantile,
        } => e.message("summary", |e| {
            e.field_u64("sample_count", *sample_count);
            e.field_double("sample_sum", *sample_sum);
            for q in quantile {
                e.message("quantile", |e| {
                    e.field_double("quantile", q.quantile);
                    e.field_double("value", q.value);
                });
            }
        }),
        Value::Untyped { value } => e.message("untyped", |e| e.field_double("value", *value)),
        Value::Histogram {
            sample_count,
            sample_count_float,
            sample_sum,
            bucket,
        } => e.message("histogram", |e| {
            // Declaration order.
            e.field_u64("sample_count", *sample_count);
            e.field_double("sample_count_float", *sample_count_float);
            e.field_double("sample_sum", *sample_sum);
            for b in bucket {
                e.message("bucket", |e| {
                    e.field_u64("cumulative_count", b.cumulative_count);
                    e.field_double("cumulative_count_float", b.cumulative_count_float);
                    e.field_double("upper_bound", b.upper_bound);
                });
            }
        }),
    }
    if let Some(ts) = m.timestamp_ms {
        e.name("timestamp_ms");
        e.literal(&ts.to_string());
    }
}

fn type_name(t: MetricType) -> &'static str {
    t.name()
}

fn finish(e: TextEnc) -> Vec<u8> {
    let mut out = e.out;
    if !e.indent.is_empty() && !out.is_empty() {
        out.push(b'\n');
    }
    out
}

/// `prototext.Format(mf)` (multiline) or `mf.String()` (compact).
pub fn text_family(mf: &Family, multiline: bool) -> Vec<u8> {
    let mut out = Vec::new();
    text_family_into(mf, multiline, &mut out);
    out
}

impl<B: Bytes> Bytes for &mut B {
    fn push(&mut self, b: u8) {
        (**self).push(b);
    }

    fn extend_from_slice(&mut self, s: &[u8]) {
        (**self).extend_from_slice(s);
    }
}

/// [`text_family`] appended to `out` as it is made (never a copy of the
/// family's text).
pub(super) fn text_family_into(mf: &Family, multiline: bool, out: &mut impl Bytes) {
    let mut e = TextEnc {
        out,
        indent: if multiline { "  " } else { "" },
        indents: String::new(),
        last: Last::None,
    };
    e.field_str("name", &mf.name);
    if let Some(h) = &mf.help {
        e.field_str("help", h);
    }
    e.name("type");
    e.literal(type_name(mf.typ));
    for m in &mf.metric {
        e.message("metric", |e| text_metric(e, m));
    }
    // `finish`: the multiline form's newline (the name was written, so
    // the text isn't empty).
    if multiline {
        e.out.push(b'\n');
    }
}

/// `dto.Metric.String()` (compact; in Go's error texts).
pub fn text_metric_compact(m: &Metric) -> String {
    let mut e = TextEnc {
        out: Vec::new(),
        indent: "",
        indents: String::new(),
        last: Last::None,
    };
    text_metric(&mut e, m);
    String::from_utf8_lossy(&finish(e)).into_owned()
}

/// A varint's bytes.
fn varint_len(mut v: u64) -> usize {
    let mut n = 1usize;
    while v >= 0x80 {
        v >>= 7;
        n = n.saturating_add(1);
    }
    n
}

fn usize_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// [`put_bytes`]'s bytes for a field of `n` bytes.
fn bytes_len(field: u64, n: usize) -> usize {
    varint_len((field << 3) | 2)
        .saturating_add(varint_len(usize_u64(n)))
        .saturating_add(n)
}

fn varint_field_len(field: u64, v: u64) -> usize {
    varint_len(field << 3).saturating_add(varint_len(v))
}

fn int_len(field: u64, v: i64) -> usize {
    varint_field_len(field, u64::from_ne_bytes(v.to_ne_bytes()))
}

fn opt_double_len(field: u64, v: Option<f64>) -> usize {
    v.map_or(0, |_| varint_len((field << 3) | 1).saturating_add(8))
}

/// `marshal_metric(m).len()`, without building it.
fn metric_len(m: &Metric) -> usize {
    let mut n = 0usize;
    let mut add = |x: usize| n = n.saturating_add(x);
    for l in &m.label {
        add(bytes_len(
            1,
            bytes_len(1, l.name.len()).saturating_add(bytes_len(2, l.value.len())),
        ));
    }
    let mut ts_after = true;
    match &m.value {
        Value::Gauge { value } => add(bytes_len(2, opt_double_len(1, *value))),
        Value::Counter { value, created } => {
            let mut c = opt_double_len(1, *value);
            if let Some(ts) = created {
                let mut t = 0usize;
                if ts.seconds != 0 {
                    t = t.saturating_add(int_len(1, ts.seconds));
                }
                if ts.nanos != 0 {
                    t = t.saturating_add(int_len(2, i64::from(ts.nanos)));
                }
                c = c.saturating_add(bytes_len(3, t));
            }
            add(bytes_len(3, c));
        }
        Value::Summary {
            sample_count,
            sample_sum,
            quantile,
        } => {
            let mut s = sample_count.map_or(0, |c| varint_field_len(1, c));
            s = s.saturating_add(opt_double_len(2, *sample_sum));
            for q in quantile {
                s = s.saturating_add(bytes_len(
                    3,
                    opt_double_len(1, q.quantile).saturating_add(opt_double_len(2, q.value)),
                ));
            }
            add(bytes_len(4, s));
        }
        Value::Untyped { value } => add(bytes_len(5, opt_double_len(1, *value))),
        Value::Histogram {
            sample_count,
            sample_count_float,
            sample_sum,
            bucket,
        } => {
            ts_after = false;
            if let Some(ts) = m.timestamp_ms {
                add(int_len(6, ts));
            }
            let mut h = sample_count.map_or(0, |c| varint_field_len(1, c));
            h = h.saturating_add(opt_double_len(2, *sample_sum));
            for b in bucket {
                let bb = b
                    .cumulative_count
                    .map_or(0, |c| varint_field_len(1, c))
                    .saturating_add(opt_double_len(2, b.upper_bound))
                    .saturating_add(opt_double_len(4, b.cumulative_count_float));
                h = h.saturating_add(bytes_len(3, bb));
            }
            h = h.saturating_add(opt_double_len(4, *sample_count_float));
            add(bytes_len(7, h));
        }
    }
    if ts_after {
        if let Some(ts) = m.timestamp_ms {
            add(int_len(6, ts));
        }
    }
    n
}

/// [`delimited`]'s bytes for a family named `name` (its escaped name),
/// without its metrics: the message's own fields and its length prefix
/// at its longest (10 bytes).
pub(super) fn delimited_head_len(name: &str, help: Option<&str>, typ: MetricType) -> usize {
    bytes_len(1, name.len())
        .saturating_add(help.map_or(0, |h| bytes_len(2, h.len())))
        .saturating_add(varint_field_len(3, typ.number()))
        .saturating_add(10)
}

/// One metric's bytes in [`delimited`]'s message.
pub(super) fn delimited_metric_len(m: &Metric) -> usize {
    bytes_len(4, metric_len(m))
}

fn count_enc(multiline: bool, last: Last) -> TextEnc<Count> {
    TextEnc {
        out: Count::default(),
        indent: if multiline { "  " } else { "" },
        indents: String::new(),
        last,
    }
}

/// [`text_family`]'s bytes for a family named `name`, without its
/// metrics (the multiline form's final newline included).
pub(super) fn text_head_len(
    name: &str,
    help: Option<&str>,
    typ: MetricType,
    multiline: bool,
) -> usize {
    let mut e = count_enc(multiline, Last::None);
    e.field_str("name", name);
    if let Some(h) = help {
        e.field_str("help", h);
    }
    e.name("type");
    e.literal(type_name(typ));
    let n = e.out.0;
    if multiline {
        n.saturating_add(1)
    } else {
        n
    }
}

/// One metric's bytes in [`text_family`]: each `metric` message starts
/// after a scalar (the type) or a closed message (the metric before),
/// at the top level, which separate it the same way.
pub(super) fn text_metric_len(m: &Metric, multiline: bool) -> usize {
    let mut e = count_enc(multiline, Last::Scalar);
    e.message("metric", |e| text_metric(e, m));
    e.out.0
}
