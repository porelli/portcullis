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

use super::negotiate::{self, Escaping, FormatType};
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

    fn write_str(&mut self, s: &str) {
        self.write(s.as_bytes());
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

fn metric_needs_escaping(m: &Metric) -> bool {
    m.label.iter().any(|l| {
        (l.name == NAME_LABEL && !legacy_metric_name(&l.value)) || !legacy_metric_name(&l.name)
    })
}

/// `model.EscapeMetricFamily(v, scheme)`.
pub fn escape_family(v: &Family, scheme: Escaping) -> Family {
    if scheme == Escaping::None {
        return v.clone();
    }
    let name = if legacy_metric_name(&v.name) {
        v.name.clone()
    } else {
        escape_name(&v.name, scheme)
    };
    let metric = v
        .metric
        .iter()
        .map(|m| {
            if !metric_needs_escaping(m) {
                return m.clone();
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
            Metric {
                label,
                value: m.value.clone(),
                timestamp_ms: m.timestamp_ms,
            }
        })
        .collect();
    Family {
        name,
        help: v.help.clone(),
        typ: v.typ,
        metric,
    }
}

/// `strings.Replacer.WriteString` for the text format's escapers
/// (`\` → `\\`, newline → `\n`, and with `quoted` `"` → `\"`): the
/// unchanged runs and each replacement are separate writes.
fn write_escaped(w: &mut BufW<'_>, v: &str, quoted: bool) {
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
fn write_name(w: &mut BufW<'_>, name: &str) {
    if legacy_metric_name(name) {
        w.write_str(name);
        return;
    }
    w.write_byte(b'"');
    write_escaped(w, name, true);
    w.write_byte(b'"');
}

/// text_create.go `writeFloat`.
fn write_float(w: &mut BufW<'_>, f: f64) {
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
    w: &mut BufW<'_>,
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
    w: &mut BufW<'_>,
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
fn text_body(w: &mut BufW<'_>, mf: &Family) -> Result<(), String> {
    let name = mf.name.as_str();
    if let Some(help) = &mf.help {
        w.write_str("# HELP ");
        write_name(w, name);
        w.write_byte(b' ');
        write_escaped(w, help, false);
        w.write_byte(b'\n');
    }
    w.write_str("# TYPE ");
    write_name(w, name);
    w.write_str(match mf.typ {
        MetricType::Counter => " counter\n",
        MetricType::Gauge => " gauge\n",
        MetricType::Summary => " summary\n",
        MetricType::Untyped => " untyped\n",
        // The classic text format has no gauge histogram: Go renders it as
        // a histogram.
        MetricType::Histogram | MetricType::GaugeHistogram => " histogram\n",
    });
    for m in &mf.metric {
        let wrong = || {
            Err(format!(
                "expected {} in metric {name} {}",
                match mf.typ {
                    MetricType::Counter => "counter",
                    MetricType::Gauge => "gauge",
                    MetricType::Untyped => "untyped",
                    MetricType::Summary => "summary",
                    MetricType::Histogram | MetricType::GaugeHistogram => "histogram",
                },
                proto::text_metric_compact(m)
            ))
        };
        match (mf.typ, &m.value) {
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
    let esc = escape_family(mf, negotiate::escaping(format));
    match negotiate::format_type(format) {
        FormatType::ProtoDelim => {
            let (size, msg) = proto::delimited(&esc);
            sink.write(&size);
            sink.write(&msg);
            Ok(())
        }
        FormatType::ProtoText | FormatType::ProtoCompact => {
            let multiline = negotiate::format_type(format) == FormatType::ProtoText;
            let mut line = proto::text_family(&esc, multiline);
            line.push(b'\n');
            sink.write(&line);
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
