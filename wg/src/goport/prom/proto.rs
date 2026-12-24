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
    put_bytes(&mut out, 1, mf.name.as_bytes());
    if let Some(h) = &mf.help {
        put_bytes(&mut out, 2, h.as_bytes());
    }
    put_varint(&mut out, 3, mf.typ.number());
    for m in &mf.metric {
        put_bytes(&mut out, 4, &marshal_metric(m));
    }
    out
}

/// `protodelim.MarshalTo`'s two writes: the varint length, the message.
pub fn delimited(mf: &Family) -> (Vec<u8>, Vec<u8>) {
    let msg = marshal_family(mf);
    let mut size = Vec::new();
    varint(&mut size, u64::try_from(msg.len()).unwrap_or(0));
    (size, msg)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    None,
    Name,
    Scalar,
    Open,
    Close,
}

/// protobuf-go's internal/encoding/text `Encoder` (without detrand).
struct TextEnc {
    out: Vec<u8>,
    indent: &'static str,
    indents: String,
    last: Last,
}

impl TextEnc {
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

    fn message(&mut self, n: &str, body: impl FnOnce(&mut TextEnc)) {
        self.name(n);
        self.open();
        body(self);
        self.close();
    }
}

/// Go `"00"[1+(bits.Len32(r)-1)/4:]` + hex: the escape's digits.
fn hex_pad(out: &mut Vec<u8>, r: u32, width: usize) {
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
fn append_string(out: &mut Vec<u8>, s: &str) {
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

fn text_metric(e: &mut TextEnc, m: &Metric) {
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
    let mut e = TextEnc {
        out: Vec::new(),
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
    finish(e)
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
