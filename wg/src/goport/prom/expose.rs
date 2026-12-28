//! expfmt v0.74.0's encoders as `expfmt.NewEncoder(w, format)` runs them
//! for promhttp: `model.EscapeMetricFamily` first, then
//! `MetricFamilyToText` (text_create.go) for `text/plain`, protodelim /
//! prototext / compact text for the protobuf formats ([`super::proto`]).
//!
//! The response writer is no `enhancedWriter`, so Go writes each text
//! family through a pooled `bufio.Writer` of 4096 bytes, flushed at the
//! family's end: [`Sink::writes`] records the `Write` calls the response
//! writer sees, which follow bufio's rules (a write larger than the free
//! space goes straight through when the buffer is empty, else fills it and
//! flushes) applied to the very sequence of `WriteString` / `WriteByte` /
//! `Write` calls Go makes, `strings.Replacer`'s segments included.

use std::borrow::Cow;

use super::negotiate::{self, Escaping, FormatType};
use super::proto::Count;
use super::{proto, Family, LabelPair, Metric, MetricType, Value};

/// What the handler wrote: the body and each `Write` call's size.
#[derive(Debug, Default)]
pub struct Sink {
    pub body: Vec<u8>,
    pub writes: Vec<usize>,
}

impl Sink {
    fn write(&mut self, p: &[u8]) {
        if p.is_empty() {
            return;
        }
        self.body.extend_from_slice(p);
        self.writes.push(p.len());
    }
}

const BUF: usize = 4096;

/// Go `bufio.Writer` (size 4096) over the sink.
struct BufW<'a> {
    sink: &'a mut Sink,
    buf: Vec<u8>,
}

/// The text encoder's writer: [`BufW`], or a [`Count`] of the bytes
/// (the encoded length without the body).
trait TextW {
    fn write(&mut self, p: &[u8]);
    fn write_byte(&mut self, c: u8);
    fn write_str(&mut self, s: &str) {
        self.write(s.as_bytes());
    }
}

impl TextW for Count {
    fn write(&mut self, p: &[u8]) {
        self.0 = self.0.saturating_add(p.len());
    }

    fn write_byte(&mut self, _: u8) {
        self.0 = self.0.saturating_add(1);
    }
}

impl TextW for BufW<'_> {
    fn write(&mut self, p: &[u8]) {
        BufW::write(self, p);
    }

    fn write_byte(&mut self, c: u8) {
        BufW::write_byte(self, c);
    }
}

impl BufW<'_> {
    fn flush(&mut self) {
        let b = std::mem::take(&mut self.buf);
        self.sink.write(&b);
    }

    /// `Write` / `WriteString` (the sink is a StringWriter: same rules).
    fn write(&mut self, mut p: &[u8]) {
        while p.len() > BUF.saturating_sub(self.buf.len()) {
            if self.buf.is_empty() {
                self.sink.write(p);
                return;
            }
            let n = BUF.saturating_sub(self.buf.len()).min(p.len());
            let (head, rest) = p.split_at(n);
            self.buf.extend_from_slice(head);
            self.flush();
            p = rest;
        }
        self.buf.extend_from_slice(p);
    }

    fn write_byte(&mut self, c: u8) {
        if self.buf.len() >= BUF {
            self.flush();
        }
        self.buf.push(c);
    }
}

/// Go `strconv.FormatFloat(v, 'g', -1, 64)`: the shortest digits that
/// round-trip, `%e` when the exponent is < -4 or >= 6 (fmtEFG's
/// `shortest` rule), "NaN" / "+Inf" / "-Inf".
pub fn format_float(v: f64) -> String {
    if v.is_nan() {
        return "NaN".to_string();
    }
    if v.is_infinite() {
        return if v > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    let mut out = String::new();
    if v.is_sign_negative() {
        out.push('-');
    }
    if v == 0.0 {
        out.push('0');
        return out;
    }
    // Rust's `{:e}` prints the shortest round-trip digits: d[.ddd]e<exp>.
    let e = format!("{:e}", v.abs());
    let (mant, exp) = e.split_once('e').unwrap_or((e.as_str(), "0"));
    let exp: i64 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let nd = i64::try_from(digits.len()).unwrap_or(1);
    if !(-4..6).contains(&exp) {
        let (first, rest) = digits.split_at(1.min(digits.len()));
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        let a = exp.unsigned_abs();
        if a < 10 {
            out.push('0');
        }
        out.push_str(&a.to_string());
        return out;
    }
    let dp = exp.saturating_add(1);
    if dp <= 0 {
        out.push_str("0.");
        for _ in 0..dp.saturating_neg() {
            out.push('0');
        }
        out.push_str(&digits);
    } else if dp >= nd {
        out.push_str(&digits);
        for _ in 0..dp.saturating_sub(nd) {
            out.push('0');
        }
    } else {
        let (int, frac) = digits.split_at(usize::try_from(dp).unwrap_or(0));
        out.push_str(int);
        out.push('.');
        out.push_str(frac);
    }
    out
}

/// Go `float64(u)`.
#[allow(clippy::as_conversions, clippy::cast_precision_loss)]
pub(crate) fn u64_to_f64(u: u64) -> f64 {
    u as f64
}

/// model `isValidLegacyRune(b, i)` (i: the rune's byte offset).
fn legacy_rune(c: char, i: usize) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == ':' || (c.is_ascii_digit() && i > 0)
}

/// `model.LegacyValidation.IsValidMetricName` / `IsValidLegacyMetricName`.
pub fn legacy_metric_name(n: &str) -> bool {
    !n.is_empty() && n.char_indices().all(|(i, c)| legacy_rune(c, i))
}

/// `model.EscapeName(name, scheme)`.
pub fn escape_name(name: &str, scheme: Escaping) -> String {
    if name.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    match scheme {
        Escaping::None => return name.to_string(),
        Escaping::Underscores => {
            if legacy_metric_name(name) {
                return name.to_string();
            }
            for (i, c) in name.char_indices() {
                out.push(if legacy_rune(c, i) { c } else { '_' });
            }
        }
        Escaping::Dots => {
            for (i, c) in name.char_indices() {
                if c == '_' {
                    out.push_str("__");
                } else if c == '.' {
                    out.push_str("_dot_");
                } else if legacy_rune(c, i) {
                    out.push(c);
                } else {
                    out.push_str("__");
                }
            }
        }
        Escaping::Values => {
            if legacy_metric_name(name) {
                return name.to_string();
            }
            out.push_str("U__");
            for (i, c) in name.char_indices() {
                if c == '_' {
                    out.push_str("__");
                } else if legacy_rune(c, i) {
                    out.push(c);
                } else {
                    out.push('_');
                    out.push_str(&format!("{:x}", u32::from(c)));
                    out.push('_');
                }
            }
        }
    }
    out
}

const NAME_LABEL: &str = "__name__";

/// model `metricNeedsEscaping`: an escaping can change its labels.
pub fn metric_needs_escaping(m: &Metric) -> bool {
    m.label.iter().any(|l| {
        (l.name == NAME_LABEL && !legacy_metric_name(&l.value)) || !legacy_metric_name(&l.name)
    })
}

/// `model.EscapeMetricFamily(v, scheme)`.
pub fn escape_family(v: &Family, scheme: Escaping) -> Family {
    if scheme == Escaping::None {
        return v.clone();
    }
    Family {
        name: esc_name(&v.name, scheme).into_owned(),
        help: v.help.clone(),
        typ: v.typ,
        metric: v
            .metric
            .iter()
            .map(|m| esc_metric(m, scheme).into_owned())
            .collect(),
    }
}

/// [`escape_family`]'s name.
fn esc_name(name: &str, scheme: Escaping) -> Cow<'_, str> {
    if scheme == Escaping::None || legacy_metric_name(name) {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(escape_name(name, scheme))
    }
}

/// [`escape_family`]'s metric.
fn esc_metric(m: &Metric, scheme: Escaping) -> Cow<'_, Metric> {
    if scheme == Escaping::None || !metric_needs_escaping(m) {
        return Cow::Borrowed(m);
    }
    let label = m
        .label
        .iter()
        .map(|l| {
            if l.name == NAME_LABEL {
                if legacy_metric_name(&l.value) {
                    return l.clone();
                }
                return LabelPair {
                    name: NAME_LABEL.to_string(),
                    value: escape_name(&l.value, scheme),
                };
            }
            if legacy_metric_name(&l.name) {
                return l.clone();
            }
            LabelPair {
                name: escape_name(&l.name, scheme),
                value: l.value.clone(),
            }
        })
        .collect();
    Cow::Owned(Metric {
        label,
        value: m.value.clone(),
        timestamp_ms: m.timestamp_ms,
    })
}

/// A body's bytes in each format [`encode`] writes: text (OpenMetrics'
/// fallback too), protodelim, prototext, compact text.
pub type Lens = [usize; 4];

const SCHEMES: [Escaping; 4] = [
    Escaping::None,
    Escaping::Underscores,
    Escaping::Dots,
    Escaping::Values,
];

fn lens_max(a: &mut Lens, b: Lens) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = (*x).max(y);
    }
}

/// The family's own part in format `k` (a [`Lens`] index).
fn head_len(k: usize, name: &str, mf: &Family) -> usize {
    let help = mf.help.as_deref();
    match k {
        0 => {
            let mut text = Count::default();
            text_head(&mut text, name, help, mf.typ);
            text.0
        }
        1 => proto::delimited_head_len(name, help, mf.typ),
        // `encode`'s newline after the prototext.
        k => proto::text_head_len(name, help, mf.typ, k == 2).saturating_add(1),
    }
}

/// One metric's part in format `k`.
fn metric_len(k: usize, name: &str, typ: MetricType, m: &Metric) -> usize {
    match k {
        0 => {
            let mut text = Count::default();
            // A wrong value type writes nothing and stops the family:
            // counted as written (more, never less).
            let _ = text_series(&mut text, name, typ, m);
            text.0
        }
        1 => proto::delimited_metric_len(m),
        k => proto::text_metric_len(m, k == 2),
    }
}

fn head_lens(name: &str, mf: &Family) -> Lens {
    [0, 1, 2, 3].map(|k| head_len(k, name, mf))
}

fn metric_lens(name: &str, typ: MetricType, m: &Metric) -> Lens {
    [0, 1, 2, 3].map(|k| metric_len(k, name, typ, m))
}

/// The [`Lens`] index of `format`.
fn lens_index(format: &str) -> usize {
    match negotiate::format_type(format) {
        FormatType::ProtoDelim => 1,
        FormatType::ProtoText => 2,
        FormatType::ProtoCompact => 3,
        _ => 0,
    }
}

/// The bytes [`encode`] writes for `mf` in `format` (its escaping
/// included), counted without building them: what `/metrics` reserves
/// for its body, so that it never grows by doubling (exact but for
/// protodelim's length prefix, counted at 10 bytes, and a text family
/// stopped by a wrong value type).
pub fn encoded_len(format: &str, mf: &Family) -> usize {
    let k = lens_index(format);
    if k == 0 && (mf.metric.is_empty() || mf.name.is_empty()) {
        return 0;
    }
    let scheme = negotiate::escaping(format);
    let name = esc_name(&mf.name, scheme);
    mf.metric.iter().fold(head_len(k, &name, mf), |n, m| {
        n.saturating_add(metric_len(k, &name, mf.typ, &esc_metric(m, scheme)))
    })
}

/// The write sizes [`encode`] records for `len` bytes of `families`
/// families, at most: the text's one per 4096-byte buffer flushed or
/// larger write passed through, one per family's last flush; protodelim's
/// two per family, prototext's one.
pub fn writes_bound(len: usize, families: usize) -> usize {
    (len / BUF)
        .saturating_add(families.saturating_mul(2))
        .saturating_add(1)
}

/// Whether an escaping changes `mf` (`encode` then works on an escaped
/// copy; else on the family itself).
pub fn family_needs_escaping(mf: &Family) -> bool {
    !legacy_metric_name(&mf.name) || mf.metric.iter().any(metric_needs_escaping)
}

/// [`escape_family`] as `encode` needs it: the family itself when no
/// escaping changes it.
fn escaped(mf: &Family, scheme: Escaping) -> Cow<'_, Family> {
    if scheme == Escaping::None || !family_needs_escaping(mf) {
        Cow::Borrowed(mf)
    } else {
        Cow::Owned(escape_family(mf, scheme))
    }
}

/// What [`encode`] writes for `mf` in each format, the most over the
/// escapings a request can ask for, counted from the very writes it
/// makes without building the body: the family's own part (its HELP and
/// TYPE, its framing; protodelim's length prefix at its longest) is
/// returned, each metric's part given to `per` with its index. The
/// family's bytes are its part plus its metrics' parts (each at most:
/// a family whose metric has the wrong type stops there).
///
/// Allocation: no body; a legacy-named family's metrics are counted in
/// place, any other's one escaped metric copy at a time.
pub fn encoded_lens(mf: &Family, mut per: impl FnMut(usize, Lens)) -> Lens {
    let legacy = legacy_metric_name(&mf.name);
    let all: &[Escaping] = &SCHEMES;
    let one: &[Escaping] = SCHEMES.get(..1).unwrap_or_default();
    let mut head = [0usize; 4];
    for &s in if legacy { one } else { all } {
        lens_max(&mut head, head_lens(&esc_name(&mf.name, s), mf));
    }
    for (i, m) in mf.metric.iter().enumerate() {
        let schemes = if legacy && !metric_needs_escaping(m) {
            one
        } else {
            all
        };
        let mut l = [0usize; 4];
        for &s in schemes {
            lens_max(
                &mut l,
                metric_lens(&esc_name(&mf.name, s), mf.typ, &esc_metric(m, s)),
            );
        }
        per(i, l);
    }
    head
}

/// `strings.Replacer.WriteString` for the text format's escapers
/// (`\` → `\\`, newline → `\n`, and with `quoted` `"` → `\"`): the
/// unchanged runs and each replacement are separate writes.
fn write_escaped(w: &mut impl TextW, v: &str, quoted: bool) {
    let b = v.as_bytes();
    let mut last = 0usize;
    for (i, &c) in b.iter().enumerate() {
        let rep: &[u8] = match c {
            b'\\' => b"\\\\",
            b'\n' => b"\\n",
            b'"' if quoted => b"\\\"",
            _ => continue,
        };
        if last != i {
            w.write(b.get(last..i).unwrap_or_default());
        }
        last = i.saturating_add(1);
        w.write(rep);
    }
    if last != b.len() {
        w.write(b.get(last..).unwrap_or_default());
    }
}

/// text_create.go `writeName`.
fn write_name(w: &mut impl TextW, name: &str) {
    if legacy_metric_name(name) {
        w.write_str(name);
        return;
    }
    w.write_byte(b'"');
    write_escaped(w, name, true);
    w.write_byte(b'"');
}

/// text_create.go `writeFloat`.
fn write_float(w: &mut impl TextW, f: f64) {
    if f == 1.0 {
        w.write_byte(b'1');
    } else if f == 0.0 {
        w.write_byte(b'0');
    } else if f == -1.0 {
        w.write_str("-1");
    } else {
        w.write_str(&format_float(f));
    }
}

/// text_create.go `writeNameAndLabelPairs`.
fn write_name_and_labels(
    w: &mut impl TextW,
    name: &str,
    labels: &[LabelPair],
    extra: Option<(&str, f64)>,
) {
    let mut sep = b'{';
    let mut inside = false;
    if !name.is_empty() {
        if !legacy_metric_name(name) {
            inside = true;
            w.write_byte(sep);
            sep = b',';
        }
        write_name(w, name);
    }
    if labels.is_empty() && extra.is_none() {
        if inside {
            w.write_byte(b'}');
        }
        return;
    }
    for lp in labels {
        w.write_byte(sep);
        write_name(w, &lp.name);
        w.write_str("=\"");
        write_escaped(w, &lp.value, true);
        w.write_byte(b'"');
        sep = b',';
    }
    if let Some((n, v)) = extra {
        w.write_byte(sep);
        w.write_str(n);
        w.write_str("=\"");
        write_float(w, v);
        w.write_byte(b'"');
    }
    w.write_byte(b'}');
}

/// text_create.go `writeSample`.
fn write_sample(
    w: &mut impl TextW,
    name: &str,
    suffix: &str,
    m: &Metric,
    extra: Option<(&str, f64)>,
    value: f64,
) {
    write_name_and_labels(w, &format!("{name}{suffix}"), &m.label, extra);
    w.write_byte(b' ');
    write_float(w, value);
    if let Some(ts) = m.timestamp_ms {
        w.write_byte(b' ');
        w.write_str(&ts.to_string());
    }
    w.write_byte(b'\n');
}

/// `MetricFamilyToText`'s body after its fail-fast checks.
fn text_body(w: &mut impl TextW, mf: &Family) -> Result<(), String> {
    text_head(w, &mf.name, mf.help.as_deref(), mf.typ);
    for m in &mf.metric {
        text_series(w, &mf.name, mf.typ, m)?;
    }
    Ok(())
}

/// The family's HELP and TYPE lines.
fn text_head(w: &mut impl TextW, name: &str, help: Option<&str>, typ: MetricType) {
    if let Some(help) = help {
        w.write_str("# HELP ");
        write_name(w, name);
        w.write_byte(b' ');
        write_escaped(w, help, false);
        w.write_byte(b'\n');
    }
    w.write_str("# TYPE ");
    write_name(w, name);
    w.write_str(match typ {
        MetricType::Counter => " counter\n",
        MetricType::Gauge => " gauge\n",
        MetricType::Summary => " summary\n",
        MetricType::Untyped => " untyped\n",
        // The classic text format has no gauge histogram: Go renders it as
        // a histogram.
        MetricType::Histogram | MetricType::GaugeHistogram => " histogram\n",
    });
}

/// One metric's sample lines (an error: its value isn't the family's
/// type, nothing written).
fn text_series(w: &mut impl TextW, name: &str, typ: MetricType, m: &Metric) -> Result<(), String> {
    let wrong = || {
        Err(format!(
            "expected {} in metric {name} {}",
            match typ {
                MetricType::Counter => "counter",
                MetricType::Gauge => "gauge",
                MetricType::Untyped => "untyped",
                MetricType::Summary => "summary",
                MetricType::Histogram | MetricType::GaugeHistogram => "histogram",
            },
            proto::text_metric_compact(m)
        ))
    };
    match (typ, &m.value) {
        (MetricType::Counter, Value::Counter { value, .. })
        | (MetricType::Gauge, Value::Gauge { value })
        | (MetricType::Untyped, Value::Untyped { value }) => {
            write_sample(w, name, "", m, None, value.unwrap_or(0.0));
        }
        (
            MetricType::Summary,
            Value::Summary {
                sample_count,
                sample_sum,
                quantile,
            },
        ) => {
            for q in quantile {
                write_sample(
                    w,
                    name,
                    "",
                    m,
                    Some(("quantile", q.quantile.unwrap_or(0.0))),
                    q.value.unwrap_or(0.0),
                );
            }
            write_sample(w, name, "_sum", m, None, sample_sum.unwrap_or(0.0));
            write_sample(
                w,
                name,
                "_count",
                m,
                None,
                u64_to_f64(sample_count.unwrap_or(0)),
            );
        }
        (
            MetricType::Histogram | MetricType::GaugeHistogram,
            Value::Histogram {
                sample_count,
                sample_count_float,
                sample_sum,
                bucket,
            },
        ) => {
            let mut inf_seen = false;
            for b in bucket {
                let ub = b.upper_bound.unwrap_or(0.0);
                // GetCumulativeCountFloat(), the integer count when 0.
                let mut v = b.cumulative_count_float.unwrap_or(0.0);
                if v == 0.0 {
                    v = u64_to_f64(b.cumulative_count.unwrap_or(0));
                }
                write_sample(w, name, "_bucket", m, Some(("le", ub)), v);
                if ub == f64::INFINITY {
                    inf_seen = true;
                }
            }
            let mut count = sample_count_float.unwrap_or(0.0);
            if count == 0.0 {
                count = u64_to_f64(sample_count.unwrap_or(0));
            }
            if !inf_seen {
                write_sample(w, name, "_bucket", m, Some(("le", f64::INFINITY)), count);
            }
            write_sample(w, name, "_sum", m, None, sample_sum.unwrap_or(0.0));
            write_sample(w, name, "_count", m, None, count);
        }
        _ => return wrong(),
    }
    Ok(())
}

/// `MetricFamilyToText(w, mf)`: the family through its own bufio.Writer,
/// flushed at the end (also after an error, as Go's deferred Flush).
pub fn metric_family_to_text(mf: &Family, sink: &mut Sink) -> Result<(), String> {
    if mf.metric.is_empty() {
        return Err(format!(
            "MetricFamily has no metrics: {}",
            String::from_utf8_lossy(&proto::text_family(mf, false))
        ));
    }
    if mf.name.is_empty() {
        return Err(format!(
            "MetricFamily has no name: {}",
            String::from_utf8_lossy(&proto::text_family(mf, false))
        ));
    }
    let mut w = BufW {
        sink,
        buf: Vec::with_capacity(BUF),
    };
    let r = text_body(&mut w, mf);
    w.flush();
    r
}

/// The encoder `expfmt.NewEncoder(w, format)` returns, for one family.
pub fn encode(format: &str, mf: &Family, sink: &mut Sink) -> Result<(), String> {
    let esc = escaped(mf, negotiate::escaping(format));
    match negotiate::format_type(format) {
        // Both protobuf forms stream into the body (the family's message
        // is never built apart: re-review I1's hand-off bound), recording
        // the very writes Go makes: the length and the message, the line.
        FormatType::ProtoDelim => {
            let (size, msg) = proto::delimited_into(&esc, &mut sink.body);
            sink.writes
                .extend([size, msg].into_iter().filter(|n| *n > 0));
            Ok(())
        }
        FormatType::ProtoText | FormatType::ProtoCompact => {
            let multiline = negotiate::format_type(format) == FormatType::ProtoText;
            let start = sink.body.len();
            proto::text_family_into(&esc, multiline, &mut sink.body);
            sink.body.push(b'\n');
            sink.writes.push(sink.body.len().saturating_sub(start));
            Ok(())
        }
        // Negotiation yields only the five accepted formats: anything else
        // is text (Go would panic on an unknown format).
        _ => metric_family_to_text(&esc, sink),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_float_is_go_g() {
        for (v, want) in [
            (1234567.0, "1.234567e+06"),
            (123456.0, "123456"),
            (1e6, "1e+06"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (0.000123, "0.000123"),
            (-3.75e-05, "-3.75e-05"),
            (2.5, "2.5"),
            (5e-324, "5e-324"),
            (1e100, "1e+100"),
            (f64::MAX, "1.7976931348623157e+308"),
            (0.30000000000000004, "0.30000000000000004"),
            (-0.0, "-0"),
            (9.007199254740993e15, "9.007199254740992e+15"),
            (100.0, "100"),
        ] {
            assert_eq!(format_float(v), want, "{v}");
        }
    }

    fn lens_fixtures() -> Vec<Family> {
        use super::super::{Bucket, Quantile, Timestamp};
        let lp = |n: &str, v: &str| LabelPair {
            name: n.to_string(),
            value: v.to_string(),
        };
        let m = |label: Vec<LabelPair>, value: Value, ts: Option<i64>| Metric {
            label,
            value,
            timestamp_ms: ts,
        };
        let fam = |name: &str, help: Option<&str>, typ, metric| Family {
            name: name.to_string(),
            help: help.map(str::to_string),
            typ,
            metric,
        };
        vec![
            fam(
                "a_counter",
                Some("with \\ and \n and \"q\""),
                MetricType::Counter,
                vec![
                    m(
                        vec![lp("server", "w1"), lp("x", "v\"\n\\é\u{85}\u{1}")],
                        Value::Counter {
                            value: Some(1.5e-7),
                            created: Some(Timestamp {
                                seconds: 1_700_000_000,
                                nanos: 5,
                            }),
                        },
                        Some(-3),
                    ),
                    m(
                        vec![],
                        Value::Counter {
                            value: None,
                            created: None,
                        },
                        None,
                    ),
                ],
            ),
            fam(
                "g",
                None,
                MetricType::Gauge,
                vec![m(
                    vec![lp("a", "")],
                    Value::Gauge { value: Some(1.0) },
                    Some(1_700_000_000_000),
                )],
            ),
            fam(
                "u",
                Some(""),
                MetricType::Untyped,
                vec![m(
                    vec![lp("b", "c")],
                    Value::Untyped {
                        value: Some(f64::NAN),
                    },
                    None,
                )],
            ),
            fam(
                "s",
                None,
                MetricType::Summary,
                vec![m(
                    vec![lp("q", "1")],
                    Value::Summary {
                        sample_count: Some(300),
                        sample_sum: Some(-2.0),
                        quantile: vec![
                            Quantile {
                                quantile: Some(0.5),
                                value: Some(f64::INFINITY),
                            },
                            Quantile {
                                quantile: None,
                                value: None,
                            },
                        ],
                    },
                    None,
                )],
            ),
            fam(
                "h",
                Some("histo"),
                MetricType::Histogram,
                vec![
                    m(
                        vec![lp("l", "x")],
                        Value::Histogram {
                            sample_count: Some(1 << 40),
                            sample_count_float: None,
                            sample_sum: Some(3.0),
                            bucket: vec![Bucket {
                                cumulative_count: Some(7),
                                cumulative_count_float: None,
                                upper_bound: Some(0.25),
                            }],
                        },
                        Some(9),
                    ),
                    // Only a count: the text format adds +Inf, _sum, _count.
                    m(
                        vec![lp("l", "y")],
                        Value::Histogram {
                            sample_count: Some(1),
                            sample_count_float: Some(2.0),
                            sample_sum: None,
                            bucket: vec![],
                        },
                        None,
                    ),
                ],
            ),
            // Names and labels the escapings change.
            fam(
                "a.b_c",
                Some("utf"),
                MetricType::Gauge,
                vec![m(
                    vec![lp("x.y", "1"), lp("__name__", "n.é")],
                    Value::Gauge { value: Some(2.0) },
                    None,
                )],
            ),
            fam(
                "legacy",
                None,
                MetricType::Gauge,
                vec![
                    m(vec![lp("ü", "1")], Value::Gauge { value: Some(2.0) }, None),
                    // The wrong type: the text stops here.
                    m(vec![], Value::Untyped { value: None }, None),
                ],
            ),
        ]
    }

    /// `encoded_lens` against `encode` for every format and escaping:
    /// never less; for the families no escaping changes, exact for text
    /// and prototext, protodelim within its length prefix's slack.
    #[test]
    #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
    fn encoded_lens_bound_encode() {
        use negotiate::{FMT_PROTO_COMPACT, FMT_PROTO_DELIM, FMT_PROTO_TEXT, FMT_TEXT};
        for mf in lens_fixtures() {
            let mut total = encoded_lens(&mf, |_, _| {});
            encoded_lens(&mf, |_, l| {
                for (t, x) in total.iter_mut().zip(l) {
                    *t += x;
                }
            });
            let mut max = [0usize; 4];
            for (k, f) in [FMT_TEXT, FMT_PROTO_DELIM, FMT_PROTO_TEXT, FMT_PROTO_COMPACT]
                .iter()
                .enumerate()
            {
                for e in ["allow-utf-8", "underscores", "dots", "values"] {
                    let fe = format!("{f}; escaping={e}");
                    let mut s = Sink::default();
                    let _ = encode(&fe, &mf, &mut s);
                    max[k] = max[k].max(s.body.len());
                    // What /metrics reserves: exact, but for the length
                    // prefix's slack and the wrong-type family's text.
                    let want = encoded_len(&fe, &mf);
                    let got = s.body.len();
                    if k == 1 {
                        assert!(want >= got && want - got <= 9, "{fe} {}", mf.name);
                    } else if mf.name == "legacy" && k == 0 {
                        assert!(want >= got, "{fe} {}", mf.name);
                    } else {
                        assert_eq!(want, got, "{fe} {}", mf.name);
                    }
                }
            }
            let name = &mf.name;
            assert!(
                total.iter().zip(max).all(|(t, m)| *t >= m),
                "{name}: {total:?} < {max:?}"
            );
            // An escaped family's parts may each be another escaping's
            // longest: more than any one body, never less.
            if name == "legacy" || name == "a.b_c" {
                continue;
            }
            assert_eq!(total[0], max[0], "{name} text");
            assert!(total[1] - max[1] <= 10, "{name} delim");
            assert_eq!(total[2], max[2], "{name} prototext");
            assert_eq!(total[3], max[3], "{name} compact");
        }
    }

    /// The streamed protobuf forms write what the built ones did, in the
    /// same writes.
    #[test]
    fn protobuf_streamed_as_built() {
        use negotiate::{FMT_PROTO_COMPACT, FMT_PROTO_DELIM, FMT_PROTO_TEXT};
        for mf in lens_fixtures() {
            let (size, msg) = proto::delimited(&mf);
            let mut s = Sink::default();
            let r = encode(
                &format!("{FMT_PROTO_DELIM}; escaping=allow-utf-8"),
                &mf,
                &mut s,
            );
            assert!(r.is_ok(), "{r:?}");
            assert_eq!(s.body, [size.clone(), msg.clone()].concat(), "{}", mf.name);
            assert_eq!(s.writes, [size.len(), msg.len()], "{}", mf.name);
            for (f, multiline) in [(FMT_PROTO_TEXT, true), (FMT_PROTO_COMPACT, false)] {
                let mut line = proto::text_family(&mf, multiline);
                line.push(b'\n');
                let mut s = Sink::default();
                let r = encode(&format!("{f}; escaping=allow-utf-8"), &mf, &mut s);
                assert!(r.is_ok(), "{r:?}");
                assert_eq!(s.body, line, "{}", mf.name);
                assert_eq!(s.writes, [line.len()], "{}", mf.name);
            }
        }
    }

    #[test]
    fn bufio_write_sizes() {
        let mut s = Sink::default();
        {
            let mut w = BufW {
                sink: &mut s,
                buf: Vec::new(),
            };
            w.write(&[b'a'; 4000]);
            w.write(&[b'b'; 200]);
            w.write(&[b'c'; 5000]);
            w.flush();
        }
        // 4000 + 96 flushed; 104 buffered + 3992 flushed; 1008 left.
        assert_eq!(s.writes, [4096, 4096, 1008]);
    }
}
