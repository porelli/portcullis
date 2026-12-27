//! common v0.74.0's `expfmt.TextParser` with `model.UTF8Validation`
//! (text_parse.go): `NewTextParser(model.UTF8Validation).
//! TextToMetricFamilies` as the agent scrape runs it on an agent's body
//! (vector `expfmt_parse.json`).
//!
//! The state machine is Go's, state for state, with its quirks kept:
//! `currentMF`, `currentLabels` and `currentLabelPairs` carry over from
//! one line to the next (a `{"name",…}` line starts with the previous
//! line's family), a nil family reads as COUNTER (`GetType()`), Go's
//! `ReadByte` leaves 0 in `currentByte` at the end of the input, summary
//! and histogram series are keyed by `model.LabelsToSignature` (FNV-1a),
//! and every error text is Go's.
//!
//! Where Go has no answer, Rust refuses (deny-side classes, wg/PORTING.md):
//! - Go panics (a nil map write in `startLabelValue`: a summary or
//!   histogram family named inside braces after a line that never reset
//!   `currentLabels`): [`PANIC`]. In the agent scrape Go's panic kills the
//!   whole process from the scrape goroutine; Rust fails that scrape.
//! - a HELP text that isn't UTF-8 (Go keeps the raw bytes; a Rust `String`
//!   can't hold them): [`HELP_NOT_UTF8`].
//!
//! Recorded difference (no vector holds it, GOARCH-dependent in Go): a
//! summary or histogram count converted with `uint64(f)` follows amd64
//! (`go_f64_to_u64`); arm64 saturates instead. Only NaN, ±Inf, f ≤ -1 and
//! f ≥ 2^64 differ.

use std::collections::{BTreeMap, HashMap, HashSet};

use gocompat::strconv::{parse_int, quote_bytes, quote_rune};

use super::prom::{Bucket, Family, LabelPair, Metric, MetricType, Quantile, Value};

/// The error of an input Go's parser panics on.
pub const PANIC: &str = "expfmt: Go's text parser panics on this input (nil map write)";
/// The error of an input whose HELP text isn't UTF-8.
pub const HELP_NOT_UTF8: &str = "expfmt: a HELP text is not UTF-8";

/// Go's `math.NaN()` (`Float64frombits(0x7FF8000000000001)`): its bits
/// reach the protobuf encoding.
pub fn go_nan() -> f64 {
    f64::from_bits(0x7FF8_0000_0000_0001)
}

/// `strconv.ParseFloat(s, 64)`: the value, or None for Go's syntax and
/// range errors (an overflow to ±Inf is an error, an underflow isn't).
pub fn go_parse_float(s: &[u8]) -> Option<f64> {
    if let Some((v, n)) = special(s) {
        return (n == s.len()).then_some(v);
    }
    // Go's readFloat for base 10 (a 0x mantissa needs a 'p' exponent,
    // refused by expfmt's parseFloat before; underscores need a base
    // prefix): sign, digits, '.', e/E exponent. Rust's grammar over this
    // alphabet is the same.
    if s.is_empty() || !s.iter().all(|c| b"0123456789+-.eE".contains(c)) {
        return None;
    }
    let v: f64 = std::str::from_utf8(s).ok()?.parse().ok()?;
    (!v.is_infinite()).then_some(v)
}

/// strconv `special`: (value, bytes consumed).
fn special(s: &[u8]) -> Option<(f64, usize)> {
    let first = *s.first()?;
    let (neg, nsign, rest) = match first {
        b'+' => (false, 1usize, s.get(1..).unwrap_or_default()),
        b'-' => (true, 1, s.get(1..).unwrap_or_default()),
        b'i' | b'I' => (false, 0, s),
        b'n' | b'N' => {
            return (common_prefix_ignore_case(s, b"nan") == 3).then(|| (go_nan(), 3));
        }
        _ => return None,
    };
    // A sign falls through to the infinity case (never NaN).
    let mut n = common_prefix_ignore_case(rest, b"infinity");
    if 3 < n && n < 8 {
        n = 3;
    }
    if n == 3 || n == 8 {
        let v = if neg {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
        return Some((v, nsign.saturating_add(n)));
    }
    None
}

fn common_prefix_ignore_case(s: &[u8], prefix: &[u8]) -> usize {
    s.iter()
        .zip(prefix)
        .take_while(|(a, b)| a.to_ascii_lowercase() == **b)
        .count()
}

/// expfmt `parseFloat`: "pP_" refused, then ParseFloat.
fn parse_float(s: &[u8]) -> Option<f64> {
    if s.iter().any(|c| matches!(c, b'p' | b'P' | b'_')) {
        return None;
    }
    go_parse_float(s)
}

/// Go `uint64(f)` as compiled for amd64 (ssagen `floatToUint`, ConvertHash
/// off): below 2^63 CVTTSD2SI, else CVTTSD2SI(f - 2^63) | 1<<63; an
/// out-of-range CVTTSD2SI is 0x8000000000000000.
pub fn go_f64_to_u64(x: f64) -> u64 {
    const CUTOFF: f64 = 9_223_372_036_854_775_808.0;
    if x < CUTOFF {
        i64_bits(cvttsd2si(x))
    } else {
        i64_bits(cvttsd2si(x - CUTOFF)) | (1u64 << 63)
    }
}

#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "the conversion is the instruction's, out-of-range handled first"
)]
fn cvttsd2si(x: f64) -> i64 {
    const LIMIT: f64 = 9_223_372_036_854_775_808.0;
    if x.is_nan() || x >= LIMIT || x < -LIMIT {
        i64::MIN
    } else {
        x as i64
    }
}

fn i64_bits(v: i64) -> u64 {
    u64::from_ne_bytes(v.to_ne_bytes())
}

#[allow(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "Go's float64(uint64), round to nearest"
)]
fn u64_to_f64(u: u64) -> f64 {
    u as f64
}

/// `model.LabelsToSignature` (FNV-1a over the sorted names, 0xFF after
/// each name and value).
fn labels_to_signature(labels: &BTreeMap<String, String>) -> u64 {
    const OFFSET: u64 = 14_695_981_039_346_656_037;
    const PRIME: u64 = 1_099_511_628_211;
    let mut h = OFFSET;
    let mut add = |b: u8| {
        h ^= u64::from(b);
        h = h.wrapping_mul(PRIME);
    };
    for (n, v) in labels {
        n.bytes().for_each(&mut add);
        add(0xFF);
        v.bytes().for_each(&mut add);
        add(0xFF);
    }
    h
}

#[derive(Default)]
struct Summary {
    count: Option<u64>,
    sum: Option<f64>,
    quantile: Vec<Quantile>,
}

#[derive(Default)]
struct Histogram {
    count: Option<u64>,
    count_float: Option<f64>,
    sum: Option<f64>,
    bucket: Vec<Bucket>,
}

/// A `*dto.Metric` under construction (Go may set any value message).
#[derive(Default)]
struct MetricB {
    label: Vec<LabelPair>,
    counter: Option<f64>,
    gauge: Option<f64>,
    untyped: Option<f64>,
    summary: Option<Summary>,
    histogram: Option<Histogram>,
    timestamp_ms: Option<i64>,
}

struct FamB {
    name: String,
    help: Option<Vec<u8>>,
    typ: Option<MetricType>,
    metric: Vec<usize>,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    StartOfLine,
    StartComment,
    ReadingMetricName,
    ReadingLabels,
    StartLabelName,
    StartLabelValue,
    ReadingValue,
    StartTimestamp,
    ReadingHelp,
    ReadingType,
}

enum Fail {
    Eof,
    Parse(String),
    Panic,
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    err: Option<Fail>,
    line_count: u64,
    current_byte: u8,
    token: Vec<u8>,
    fams: Vec<FamB>,
    by_name: HashMap<String, usize>,
    metrics: Vec<MetricB>,
    current_mf: Option<usize>,
    current_metric: Option<usize>,
    /// (name, value, whether it was appended to current_label_pairs).
    current_label_pair: Option<(String, String, bool)>,
    current_label_pairs: Option<Vec<LabelPair>>,
    /// The names in `current_label_pairs`, kept with it so the duplicate
    /// check is linear (Go rebuilds a map over every pair at each label:
    /// quadratic). Every reset of the pairs empties them, so a length that
    /// differs from the pairs' means the set is stale.
    label_names: HashSet<String>,
    limits: Limits,
    /// Families with a series so far (Go keeps only those) and series.
    n_families: usize,
    n_series: usize,
    /// Label pairs of the series so far.
    n_pairs: usize,
    current_labels: Option<BTreeMap<String, String>>,
    summaries: HashMap<u64, usize>,
    current_quantile: f64,
    histograms: HashMap<u64, usize>,
    current_bucket: f64,
    is_summary_count: bool,
    is_summary_sum: bool,
    is_histogram_count: bool,
    is_histogram_sum: bool,
    inside_braces: bool,
    inside_braces_present: bool,
}

/// Bounds checked while parsing (the agent scrape's caps). Go checks the
/// family and series caps only after the whole parse and has no label
/// cap.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Families holding a series (Go drops the empty ones).
    pub families: usize,
    /// Series in all (a summary / histogram line that reuses a series'
    /// labels isn't a new one).
    pub series: usize,
    /// Label pairs of one series (`quantile` / `le` not counted).
    pub labels: usize,
    /// Label pairs of all the series together (counted when a series is
    /// new: a summary / histogram line reusing a series adds none).
    pub pairs: usize,
}

impl Limits {
    pub const NONE: Limits = Limits {
        families: usize::MAX,
        series: usize::MAX,
        labels: usize::MAX,
        pairs: usize::MAX,
    };
}

/// The error past [`Limits::families`] or [`Limits::series`].
pub const TOO_MANY_METRICS: &str = "expfmt: too many metrics";
/// The error past [`Limits::labels`].
pub const TOO_MANY_LABELS: &str = "expfmt: too many labels on one series";
/// The error past [`Limits::pairs`].
pub const TOO_MANY_LABEL_PAIRS: &str = "expfmt: too many label pairs";

/// `TextToMetricFamilies` on `input`: the families by name, or Go's error
/// text (`text format parsing error in line N: …`), [`PANIC`] or
/// [`HELP_NOT_UTF8`].
pub fn parse_text(input: &[u8]) -> Result<BTreeMap<String, Family>, String> {
    parse_text_limited(input, Limits::NONE)
}

/// [`parse_text`] that fails as soon as a [`Limits`] bound is passed
/// ([`TOO_MANY_METRICS`], [`TOO_MANY_LABELS`], [`TOO_MANY_LABEL_PAIRS`]).
/// Within the family and
/// series bounds the answer is `parse_text`'s; past them Go's scrape
/// refuses too (its counts only grow), so only the refusal comes sooner.
pub fn parse_text_limited(
    input: &[u8],
    limits: Limits,
) -> Result<BTreeMap<String, Family>, String> {
    let mut p = Parser {
        input,
        pos: 0,
        err: None,
        line_count: 0,
        current_byte: 0,
        token: Vec::new(),
        fams: Vec::new(),
        by_name: HashMap::new(),
        metrics: Vec::new(),
        current_mf: None,
        current_metric: None,
        current_label_pair: None,
        current_label_pairs: None,
        label_names: HashSet::new(),
        limits,
        n_families: 0,
        n_series: 0,
        n_pairs: 0,
        current_labels: None,
        summaries: HashMap::new(),
        current_quantile: f64::NAN,
        histograms: HashMap::new(),
        current_bucket: f64::NAN,
        is_summary_count: false,
        is_summary_sum: false,
        is_histogram_count: false,
        is_histogram_sum: false,
        inside_braces: false,
        inside_braces_present: false,
    };
    let mut next = Some(State::StartOfLine);
    while let Some(s) = next {
        next = p.step(s);
        if matches!(p.err, Some(Fail::Panic)) {
            return Err(PANIC.to_string());
        }
    }
    if matches!(p.err, Some(Fail::Eof)) {
        p.parse_error("unexpected end of input stream".to_string());
    }
    if let Some(e) = p.err.take() {
        return Err(match e {
            Fail::Parse(m) => m,
            Fail::Panic => PANIC.to_string(),
            Fail::Eof => "unexpected EOF".to_string(),
        });
    }
    let hist: Vec<usize> = p.histograms.values().copied().collect();
    for i in hist {
        if let Some(h) = p.metrics.get_mut(i).and_then(|m| m.histogram.as_mut()) {
            normalize_histogram(h);
        }
    }
    let mut out = BTreeMap::new();
    let mut metrics: Vec<Option<MetricB>> = p.metrics.into_iter().map(Some).collect();
    for f in p.fams {
        if f.metric.is_empty() {
            continue;
        }
        let help = match f.help {
            None => None,
            Some(h) => Some(String::from_utf8(h).map_err(|_| HELP_NOT_UTF8.to_string())?),
        };
        let mut ms = Vec::with_capacity(f.metric.len());
        for i in &f.metric {
            // A metric sits in one family's list once: Go appends a fresh
            // metric, or reuses a summary's / histogram's without appending.
            let m = metrics
                .get_mut(*i)
                .and_then(Option::take)
                .ok_or_else(|| "expfmt: a metric listed twice".to_string())?;
            ms.push(finish_metric(m)?);
        }
        out.insert(
            f.name.clone(),
            Family {
                name: f.name,
                help,
                typ: f.typ.unwrap_or(MetricType::Untyped),
                metric: ms,
            },
        );
    }
    Ok(out)
}

/// The metric's one value message (Go sets exactly one on every metric a
/// family lists).
fn finish_metric(m: MetricB) -> Result<Metric, String> {
    let value = if let Some(v) = m.counter {
        Value::Counter {
            value: Some(v),
            created: None,
        }
    } else if let Some(v) = m.gauge {
        Value::Gauge { value: Some(v) }
    } else if let Some(v) = m.untyped {
        Value::Untyped { value: Some(v) }
    } else if let Some(s) = m.summary {
        Value::Summary {
            sample_count: s.count,
            sample_sum: s.sum,
            quantile: s.quantile,
        }
    } else if let Some(h) = m.histogram {
        Value::Histogram {
            sample_count: h.count,
            sample_count_float: h.count_float,
            sample_sum: h.sum,
            bucket: h.bucket,
        }
    } else {
        return Err("expfmt: a metric without a value".to_string());
    };
    Ok(Metric {
        label: m.label,
        value,
        timestamp_ms: m.timestamp_ms,
    })
}

/// `normalizeHistogram`.
fn normalize_histogram(h: &mut Histogram) {
    let any_floats = h.count_float.unwrap_or(0.0) != 0.0
        || h.bucket
            .iter()
            .any(|b| b.cumulative_count_float.unwrap_or(0.0) != 0.0);
    if !any_floats {
        return;
    }
    if h.count_float.unwrap_or(0.0) == 0.0 {
        h.count_float = Some(u64_to_f64(h.count.unwrap_or(0)));
        h.count = None;
    }
    for b in &mut h.bucket {
        if b.cumulative_count_float.unwrap_or(0.0) == 0.0 {
            b.cumulative_count_float = Some(u64_to_f64(b.cumulative_count.unwrap_or(0)));
            b.cumulative_count = None;
        }
    }
}

fn is_blank_or_tab(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn is_valid_label_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'"'
}

/// Go's `quoted && utf8.ValidString(string(b))` holds for every byte
/// (`string(b)` is the rune U+00XX).
fn is_valid_label_name_continuation(b: u8, quoted: bool) -> bool {
    is_valid_label_name_start(b) || b.is_ascii_digit() || quoted
}

fn is_valid_metric_name_start(b: u8) -> bool {
    is_valid_label_name_start(b) || b == b':'
}

fn is_valid_metric_name_continuation(b: u8, quoted: bool) -> bool {
    is_valid_label_name_continuation(b, quoted) || b == b':'
}

fn is_count(n: &str) -> bool {
    n.len() > 6 && n.ends_with("_count")
}

fn is_sum(n: &str) -> bool {
    n.len() > 4 && n.ends_with("_sum")
}

fn is_bucket(n: &str) -> bool {
    n.len() > 7 && n.ends_with("_bucket")
}

fn summary_metric_name(n: &str) -> &str {
    if is_count(n) {
        n.strip_suffix("_count").unwrap_or(n)
    } else if is_sum(n) {
        n.strip_suffix("_sum").unwrap_or(n)
    } else {
        n
    }
}

fn histogram_metric_name(n: &str) -> &str {
    if is_count(n) {
        n.strip_suffix("_count").unwrap_or(n)
    } else if is_sum(n) {
        n.strip_suffix("_sum").unwrap_or(n)
    } else if is_bucket(n) {
        n.strip_suffix("_bucket").unwrap_or(n)
    } else {
        n
    }
}

/// `%c` of a byte: the rune U+00XX.
fn byte_char(b: u8) -> char {
    char::from(b)
}

/// `%q` of a byte: `strconv.QuoteRune(rune(b))`.
fn quote_byte(b: u8) -> String {
    quote_rune(char::from(b))
}

/// `strings.ToUpper` as far as `dto.MetricType_value`'s keys can tell:
/// Go maps rune by rune with `unicode.ToUpper` (U+0131 → I, U+017F → S;
/// invalid UTF-8 → U+FFFD).
fn go_to_upper(s: &[u8]) -> String {
    let mut out = String::with_capacity(s.len());
    for (_, r) in gocompat::utf8::runes(s) {
        out.push(gocompat::unicode::to_upper(r));
    }
    out
}

/// `dto.MetricType_value[t]` plus "GAUGEHISTOGRAM".
fn metric_type_from(t: &str) -> Option<MetricType> {
    Some(match t {
        "COUNTER" => MetricType::Counter,
        "GAUGE" => MetricType::Gauge,
        "SUMMARY" => MetricType::Summary,
        "UNTYPED" => MetricType::Untyped,
        "HISTOGRAM" => MetricType::Histogram,
        "GAUGE_HISTOGRAM" | "GAUGEHISTOGRAM" => MetricType::GaugeHistogram,
        _ => return None,
    })
}

impl Parser<'_> {
    fn read_byte(&mut self) {
        match self.input.get(self.pos) {
            Some(&b) => {
                self.current_byte = b;
                self.pos = self.pos.saturating_add(1);
                self.err = None;
            }
            None => {
                self.current_byte = 0;
                self.err = Some(Fail::Eof);
            }
        }
    }

    fn parse_error(&mut self, msg: String) {
        self.err = Some(Fail::Parse(format!(
            "text format parsing error in line {}: {msg}",
            self.line_count
        )));
    }

    fn failed(&self) -> bool {
        self.err.is_some()
    }

    fn mf(&self) -> Option<&FamB> {
        self.current_mf.and_then(|i| self.fams.get(i))
    }

    fn mf_mut(&mut self) -> Option<&mut FamB> {
        self.current_mf.and_then(|i| self.fams.get_mut(i))
    }

    /// `p.currentMF.GetType()`: COUNTER for a nil family or type.
    fn mf_type(&self) -> MetricType {
        self.mf().and_then(|f| f.typ).unwrap_or(MetricType::Counter)
    }

    /// `p.currentMF.GetName()`.
    fn mf_name(&self) -> String {
        self.mf().map(|f| f.name.clone()).unwrap_or_default()
    }

    fn metric_mut(&mut self) -> Option<&mut MetricB> {
        self.current_metric.and_then(|i| self.metrics.get_mut(i))
    }

    /// `p.currentMF.Metric = append(p.currentMF.Metric, p.currentMetric)`,
    /// counted against the limits: false (and the error set) past one.
    fn push_series(&mut self, cm: usize) -> bool {
        let Some(f) = self.current_mf.and_then(|i| self.fams.get_mut(i)) else {
            return true;
        };
        if f.metric.is_empty() {
            self.n_families = self.n_families.saturating_add(1);
        }
        f.metric.push(cm);
        self.n_series = self.n_series.saturating_add(1);
        if self.n_families > self.limits.families || self.n_series > self.limits.series {
            self.err = Some(Fail::Parse(TOO_MANY_METRICS.to_string()));
            return false;
        }
        let pairs = self.metrics.get(cm).map_or(0, |m| m.label.len());
        self.n_pairs = self.n_pairs.saturating_add(pairs);
        if self.n_pairs > self.limits.pairs {
            self.err = Some(Fail::Parse(TOO_MANY_LABEL_PAIRS.to_string()));
            return false;
        }
        true
    }

    fn new_metric(&mut self) {
        self.metrics.push(MetricB::default());
        self.current_metric = Some(self.metrics.len().saturating_sub(1));
    }

    fn step(&mut self, s: State) -> Option<State> {
        match s {
            State::StartOfLine => self.start_of_line(),
            State::StartComment => self.start_comment(),
            State::ReadingMetricName => self.reading_metric_name(),
            State::ReadingLabels => self.reading_labels(),
            State::StartLabelName => self.start_label_name(),
            State::StartLabelValue => self.start_label_value(),
            State::ReadingValue => self.reading_value(),
            State::StartTimestamp => self.start_timestamp(),
            State::ReadingHelp => self.reading_help(),
            State::ReadingType => self.reading_type(),
        }
    }

    fn start_of_line(&mut self) -> Option<State> {
        self.line_count = self.line_count.saturating_add(1);
        self.current_metric = None;
        self.inside_braces = false;
        self.inside_braces_present = false;
        self.skip_blank_tab();
        if self.failed() {
            if matches!(self.err, Some(Fail::Eof)) {
                self.err = None;
            }
            return None;
        }
        match self.current_byte {
            b'#' => Some(State::StartComment),
            b'\n' => Some(State::StartOfLine),
            b'{' => {
                self.inside_braces = true;
                Some(State::ReadingLabels)
            }
            _ => Some(State::ReadingMetricName),
        }
    }

    fn start_comment(&mut self) -> Option<State> {
        self.skip_blank_tab();
        if self.failed() {
            return None;
        }
        if self.current_byte == b'\n' {
            return Some(State::StartOfLine);
        }
        self.read_token_until_whitespace();
        if self.failed() {
            return None;
        }
        if self.current_byte == b'\n' {
            return Some(State::StartOfLine);
        }
        let keyword = self.token.clone();
        if keyword != b"HELP" && keyword != b"TYPE" {
            while self.current_byte != b'\n' {
                self.read_byte();
                if self.failed() {
                    return None;
                }
            }
            return Some(State::StartOfLine);
        }
        self.skip_blank_tab();
        if self.failed() {
            return None;
        }
        self.read_token_as_metric_name();
        if self.failed() {
            return None;
        }
        if self.current_byte == b'\n' {
            return Some(State::StartOfLine);
        }
        if !is_blank_or_tab(self.current_byte) {
            self.parse_error("invalid metric name in comment".to_string());
            return None;
        }
        self.set_or_create_current_mf();
        if self.failed() {
            return None;
        }
        self.skip_blank_tab();
        if self.failed() {
            return None;
        }
        if self.current_byte == b'\n' {
            return Some(State::StartOfLine);
        }
        if keyword == b"HELP" {
            Some(State::ReadingHelp)
        } else {
            Some(State::ReadingType)
        }
    }

    fn reading_metric_name(&mut self) -> Option<State> {
        self.read_token_as_metric_name();
        if self.failed() {
            return None;
        }
        if self.token.is_empty() {
            self.parse_error("invalid metric name".to_string());
            return None;
        }
        self.set_or_create_current_mf();
        if self.failed() {
            return None;
        }
        if let Some(f) = self.mf_mut() {
            if f.typ.is_none() {
                f.typ = Some(MetricType::Untyped);
            }
        }
        self.new_metric();
        self.skip_blank_tab_if_current_blank_tab();
        if self.failed() {
            return None;
        }
        Some(State::ReadingLabels)
    }

    fn reading_labels(&mut self) -> Option<State> {
        if matches!(
            self.mf_type(),
            MetricType::Summary | MetricType::Histogram | MetricType::GaugeHistogram
        ) {
            let mut l = BTreeMap::new();
            l.insert("__name__".to_string(), self.mf_name());
            self.current_labels = Some(l);
            self.current_quantile = f64::NAN;
            self.current_bucket = f64::NAN;
        }
        if self.current_byte != b'{' {
            return Some(State::ReadingValue);
        }
        Some(State::StartLabelName)
    }

    fn start_label_name(&mut self) -> Option<State> {
        self.skip_blank_tab();
        if self.failed() {
            return None;
        }
        if self.current_byte == b'}' {
            if self.current_metric.is_none() {
                self.parse_error("invalid metric name".to_string());
                self.current_label_pairs = None;
                return None;
            }
            let pairs = self.current_label_pairs.take().unwrap_or_default();
            if let Some(m) = self.metric_mut() {
                m.label.extend(pairs);
            }
            self.skip_blank_tab();
            if self.failed() {
                return None;
            }
            return Some(State::ReadingValue);
        }
        self.read_token_as_label_name();
        if self.failed() {
            return None;
        }
        if self.token.is_empty() {
            let msg = format!(
                "invalid label name for metric {}",
                quote_bytes(self.mf_name().as_bytes())
            );
            self.parse_error(msg);
            return None;
        }
        self.skip_blank_tab_if_current_blank_tab();
        if self.failed() {
            return None;
        }
        if self.current_byte != b'=' {
            if self.inside_braces {
                if self.inside_braces_present {
                    let msg = format!(
                        "multiple metric names for metric {}",
                        quote_bytes(self.mf_name().as_bytes())
                    );
                    self.parse_error(msg);
                    return None;
                }
                match self.current_byte {
                    b',' => {
                        self.set_or_create_current_mf();
                        if self.failed() {
                            return None;
                        }
                        if let Some(f) = self.mf_mut() {
                            if f.typ.is_none() {
                                f.typ = Some(MetricType::Untyped);
                            }
                        }
                        self.new_metric();
                        self.inside_braces_present = true;
                        return Some(State::StartLabelName);
                    }
                    b'}' => {
                        self.set_or_create_current_mf();
                        if self.failed() {
                            self.current_label_pairs = None;
                            return None;
                        }
                        if let Some(f) = self.mf_mut() {
                            if f.typ.is_none() {
                                f.typ = Some(MetricType::Untyped);
                            }
                        }
                        self.new_metric();
                        let pairs = self.current_label_pairs.take().unwrap_or_default();
                        if let Some(m) = self.metric_mut() {
                            m.label.extend(pairs);
                        }
                        self.skip_blank_tab();
                        if self.failed() {
                            return None;
                        }
                        return Some(State::ReadingValue);
                    }
                    b => {
                        let msg = format!("unexpected end of metric name {}", quote_byte(b));
                        self.parse_error(msg);
                        return None;
                    }
                }
            }
            let msg = format!(
                "expected '=' after label name, found {}",
                quote_byte(self.current_byte)
            );
            self.parse_error(msg);
            self.current_label_pairs = None;
            return None;
        }
        // Names reaching here are Go strings of any bytes; the checks
        // below refuse every one that isn't UTF-8.
        let name_bytes = self.token.clone();
        if name_bytes == b"__name__" {
            self.parse_error("label name \"__name__\" is reserved".to_string());
            self.current_label_pairs = None;
            return None;
        }
        let name = match String::from_utf8(name_bytes) {
            Ok(n) if !n.is_empty() => n,
            Ok(_) | Err(_) => {
                let msg = format!("invalid label name {}", quote_bytes(&self.token));
                self.parse_error(msg);
                self.current_label_pairs = None;
                return None;
            }
        };
        let typ = self.mf_type();
        let appended = (typ != MetricType::Summary || name != "quantile")
            && (!matches!(typ, MetricType::Histogram | MetricType::GaugeHistogram) || name != "le");
        // Go appends, then looks for a name twice among all the pairs; only
        // the appended name can repeat one (an earlier repeat stopped the
        // parse), so one set lookup is the same check.
        let mut dup = false;
        if appended {
            let pairs = self.current_label_pairs.get_or_insert_with(Vec::new);
            if self.label_names.len() != pairs.len() {
                self.label_names = pairs.iter().map(|l| l.name.clone()).collect();
            }
            if pairs.len() >= self.limits.labels {
                self.err = Some(Fail::Parse(TOO_MANY_LABELS.to_string()));
                return None;
            }
            dup = !self.label_names.insert(name.clone());
            pairs.push(LabelPair {
                name: name.clone(),
                value: String::new(),
            });
        }
        self.current_label_pair = Some((name, String::new(), appended));
        if dup {
            let msg = format!(
                "duplicate label names for metric {}",
                quote_bytes(self.mf_name().as_bytes())
            );
            self.parse_error(msg);
            self.current_label_pairs = None;
            return None;
        }
        Some(State::StartLabelValue)
    }

    fn start_label_value(&mut self) -> Option<State> {
        self.skip_blank_tab();
        if self.failed() {
            return None;
        }
        if self.current_byte != b'"' {
            let msg = format!(
                "expected '\"' at start of label value, found {}",
                quote_byte(self.current_byte)
            );
            self.parse_error(msg);
            return None;
        }
        self.read_token_as_label_value();
        if self.failed() {
            return None;
        }
        let value = match String::from_utf8(self.token.clone()) {
            Ok(v) => v,
            Err(_) => {
                let msg = format!("invalid label value {}", quote_bytes(&self.token));
                self.parse_error(msg);
                return None;
            }
        };
        let (name, appended) = match &self.current_label_pair {
            Some((n, _, a)) => (n.clone(), *a),
            None => (String::new(), false),
        };
        if let Some(p) = self.current_label_pair.as_mut() {
            p.1 = value.clone();
        }
        if appended {
            if let Some(last) = self.current_label_pairs.as_mut().and_then(|v| v.last_mut()) {
                last.value = value.clone();
            }
        }
        let typ = self.mf_type();
        if typ == MetricType::Summary {
            if name == "quantile" {
                match parse_float(value.as_bytes()) {
                    Some(q) => self.current_quantile = q,
                    None => {
                        let msg = format!(
                            "expected float as value for 'quantile' label, got {}",
                            quote_bytes(value.as_bytes())
                        );
                        self.parse_error(msg);
                        self.current_label_pairs = None;
                        return None;
                    }
                }
            } else {
                match self.current_labels.as_mut() {
                    Some(l) => {
                        l.insert(name.clone(), value.clone());
                    }
                    None => {
                        self.err = Some(Fail::Panic);
                        return None;
                    }
                }
            }
        }
        if matches!(typ, MetricType::Histogram | MetricType::GaugeHistogram) {
            if name == "le" {
                match parse_float(value.as_bytes()) {
                    Some(b) => self.current_bucket = b,
                    None => {
                        let msg = format!(
                            "expected float as value for 'le' label, got {}",
                            quote_bytes(value.as_bytes())
                        );
                        self.parse_error(msg);
                        return None;
                    }
                }
            } else {
                match self.current_labels.as_mut() {
                    Some(l) => {
                        l.insert(name, value.clone());
                    }
                    None => {
                        self.err = Some(Fail::Panic);
                        return None;
                    }
                }
            }
        }
        self.skip_blank_tab();
        if self.failed() {
            return None;
        }
        match self.current_byte {
            b',' => Some(State::StartLabelName),
            b'}' => {
                if self.current_metric.is_none() {
                    self.parse_error("invalid metric name".to_string());
                    return None;
                }
                let pairs = self.current_label_pairs.take().unwrap_or_default();
                if let Some(m) = self.metric_mut() {
                    m.label.extend(pairs);
                }
                self.skip_blank_tab();
                if self.failed() {
                    return None;
                }
                Some(State::ReadingValue)
            }
            _ => {
                let msg = format!(
                    "unexpected end of label value {}",
                    quote_bytes(value.as_bytes())
                );
                self.parse_error(msg);
                self.current_label_pairs = None;
                None
            }
        }
    }

    fn reading_value(&mut self) -> Option<State> {
        let typ = self.mf_type();
        match typ {
            MetricType::Summary | MetricType::Histogram | MetricType::GaugeHistogram => {
                let sig =
                    labels_to_signature(self.current_labels.as_ref().unwrap_or(&BTreeMap::new()));
                let map = if typ == MetricType::Summary {
                    &mut self.summaries
                } else {
                    &mut self.histograms
                };
                if let Some(&i) = map.get(&sig) {
                    // The line's fresh metric is dropped (Go leaves it to
                    // the GC): it is the last one made and nothing lists it.
                    if self
                        .current_metric
                        .is_some_and(|cm| cm != i && cm.checked_add(1) == Some(self.metrics.len()))
                    {
                        self.metrics.pop();
                    }
                    self.current_metric = Some(i);
                } else {
                    // currentMetric is set on every path into readingValue.
                    let Some(cm) = self.current_metric else {
                        self.err = Some(Fail::Panic);
                        return None;
                    };
                    map.insert(sig, cm);
                    if !self.push_series(cm) {
                        return None;
                    }
                }
            }
            _ => {
                let Some(cm) = self.current_metric else {
                    self.err = Some(Fail::Panic);
                    return None;
                };
                if !self.push_series(cm) {
                    return None;
                }
            }
        }
        self.read_token_until_whitespace();
        if self.failed() {
            return None;
        }
        let Some(value) = parse_float(&self.token) else {
            let msg = format!("expected float as value, got {}", quote_bytes(&self.token));
            self.parse_error(msg);
            return None;
        };
        let (is_sc, is_ss, is_hc, is_hs) = (
            self.is_summary_count,
            self.is_summary_sum,
            self.is_histogram_count,
            self.is_histogram_sum,
        );
        let (quantile, bucket) = (self.current_quantile, self.current_bucket);
        let mf_name = self.mf_name();
        let mut fail = None;
        if let Some(m) = self.metric_mut() {
            match typ {
                MetricType::Counter => m.counter = Some(value),
                MetricType::Gauge => m.gauge = Some(value),
                MetricType::Untyped => m.untyped = Some(value),
                MetricType::Summary => {
                    let s = m.summary.get_or_insert_with(Summary::default);
                    if is_sc {
                        s.count = Some(go_f64_to_u64(value));
                    } else if is_ss {
                        s.sum = Some(value);
                    } else if !quantile.is_nan() {
                        s.quantile.push(Quantile {
                            quantile: Some(quantile),
                            value: Some(value),
                        });
                    }
                }
                MetricType::Histogram | MetricType::GaugeHistogram => {
                    let h = m.histogram.get_or_insert_with(Histogram::default);
                    if is_hc {
                        let u = go_f64_to_u64(value);
                        if value == u64_to_f64(u) {
                            h.count = Some(u);
                        } else if value < 0.0 {
                            fail = Some(format!(
                                "negative count for histogram {}",
                                quote_bytes(mf_name.as_bytes())
                            ));
                        } else {
                            h.count_float = Some(value);
                        }
                    } else if is_hs {
                        h.sum = Some(value);
                    } else if !bucket.is_nan() {
                        let u = go_f64_to_u64(value);
                        let mut b = Bucket {
                            cumulative_count: None,
                            cumulative_count_float: None,
                            upper_bound: Some(bucket),
                        };
                        if value == u64_to_f64(u) {
                            b.cumulative_count = Some(u);
                            h.bucket.push(b);
                        } else if value < 0.0 {
                            fail = Some(format!(
                                "negative bucket population for histogram {}",
                                quote_bytes(mf_name.as_bytes())
                            ));
                        } else {
                            b.cumulative_count_float = Some(value);
                            h.bucket.push(b);
                        }
                    }
                }
            }
        }
        if let Some(msg) = fail {
            self.parse_error(msg);
            return None;
        }
        if self.current_byte == b'\n' {
            return Some(State::StartOfLine);
        }
        Some(State::StartTimestamp)
    }

    fn start_timestamp(&mut self) -> Option<State> {
        self.skip_blank_tab();
        if self.failed() {
            return None;
        }
        self.read_token_until_whitespace();
        if self.failed() {
            return None;
        }
        let Ok(ts) = parse_int(&self.token, 10, 64) else {
            let msg = format!(
                "expected integer as timestamp, got {}",
                quote_bytes(&self.token)
            );
            self.parse_error(msg);
            return None;
        };
        if let Some(m) = self.metric_mut() {
            m.timestamp_ms = Some(ts);
        }
        self.read_token_until_newline(false);
        if self.failed() {
            return None;
        }
        if !self.token.is_empty() {
            let msg = format!(
                "spurious string after timestamp: {}",
                quote_bytes(&self.token)
            );
            self.parse_error(msg);
            return None;
        }
        Some(State::StartOfLine)
    }

    fn reading_help(&mut self) -> Option<State> {
        if self.mf().is_some_and(|f| f.help.is_some()) {
            let msg = format!(
                "second HELP line for metric name {}",
                quote_bytes(self.mf_name().as_bytes())
            );
            self.parse_error(msg);
            return None;
        }
        self.read_token_until_newline(true);
        if self.failed() {
            return None;
        }
        let help = self.token.clone();
        if let Some(f) = self.mf_mut() {
            f.help = Some(help);
        }
        Some(State::StartOfLine)
    }

    fn reading_type(&mut self) -> Option<State> {
        if self.mf().is_some_and(|f| f.typ.is_some()) {
            let msg = format!(
                "second TYPE line for metric name {}, or TYPE reported after samples",
                quote_bytes(self.mf_name().as_bytes())
            );
            self.parse_error(msg);
            return None;
        }
        self.read_token_until_newline(false);
        if self.failed() {
            return None;
        }
        let Some(t) = metric_type_from(&go_to_upper(&self.token)) else {
            let msg = format!("unknown metric type {}", quote_bytes(&self.token));
            self.parse_error(msg);
            return None;
        };
        if let Some(f) = self.mf_mut() {
            f.typ = Some(t);
        }
        Some(State::StartOfLine)
    }

    fn skip_blank_tab(&mut self) {
        loop {
            self.read_byte();
            if self.failed() || !is_blank_or_tab(self.current_byte) {
                return;
            }
        }
    }

    fn skip_blank_tab_if_current_blank_tab(&mut self) {
        if is_blank_or_tab(self.current_byte) {
            self.skip_blank_tab();
        }
    }

    fn read_token_until_whitespace(&mut self) {
        self.token.clear();
        while !self.failed() && !is_blank_or_tab(self.current_byte) && self.current_byte != b'\n' {
            self.token.push(self.current_byte);
            self.read_byte();
        }
    }

    fn read_token_until_newline(&mut self, recognize_escape: bool) {
        self.token.clear();
        let mut escaped = false;
        while !self.failed() {
            if recognize_escape && escaped {
                match self.current_byte {
                    b'\\' => self.token.push(b'\\'),
                    b'n' => self.token.push(b'\n'),
                    b'"' => self.token.push(b'"'),
                    b => {
                        let msg = format!("invalid escape sequence '\\{}'", byte_char(b));
                        self.parse_error(msg);
                        return;
                    }
                }
                escaped = false;
            } else {
                match self.current_byte {
                    b'\n' => return,
                    b'\\' => escaped = true,
                    b => self.token.push(b),
                }
            }
            self.read_byte();
        }
    }

    /// readTokenAsMetricName / readTokenAsLabelName (`label`: '=' ends an
    /// unquoted name instead of ' ', no ':').
    fn read_token_as_name(&mut self, label: bool) {
        self.token.clear();
        let mut quoted = false;
        let mut escaped = false;
        let start = if label {
            is_valid_label_name_start(self.current_byte)
        } else {
            is_valid_metric_name_start(self.current_byte)
        };
        if !start {
            return;
        }
        while !self.failed() {
            if escaped {
                match self.current_byte {
                    b'\\' => self.token.push(b'\\'),
                    b'n' => self.token.push(b'\n'),
                    b'"' => self.token.push(b'"'),
                    b => {
                        let msg = format!("invalid escape sequence '\\{}'", byte_char(b));
                        self.parse_error(msg);
                        return;
                    }
                }
                escaped = false;
            } else {
                match self.current_byte {
                    b'"' => {
                        quoted = !quoted;
                        if !quoted {
                            self.read_byte();
                            return;
                        }
                    }
                    b'\n' => {
                        let what = if label { "label" } else { "metric" };
                        let msg = format!(
                            "{what} name {} contains unescaped new-line",
                            quote_bytes(&self.token)
                        );
                        self.parse_error(msg);
                        return;
                    }
                    b'\\' => escaped = true,
                    b => self.token.push(b),
                }
            }
            self.read_byte();
            let (cont, stop) = if label {
                (
                    is_valid_label_name_continuation(self.current_byte, quoted),
                    b'=',
                )
            } else {
                (
                    is_valid_metric_name_continuation(self.current_byte, quoted),
                    b' ',
                )
            };
            if !cont || (!quoted && self.current_byte == stop) {
                return;
            }
        }
    }

    fn read_token_as_metric_name(&mut self) {
        self.read_token_as_name(false);
    }

    fn read_token_as_label_name(&mut self) {
        self.read_token_as_name(true);
    }

    fn read_token_as_label_value(&mut self) {
        self.token.clear();
        let mut escaped = false;
        loop {
            self.read_byte();
            if self.failed() {
                return;
            }
            if escaped {
                match self.current_byte {
                    b'"' | b'\\' => self.token.push(self.current_byte),
                    b'n' => self.token.push(b'\n'),
                    b => {
                        let msg = format!("invalid escape sequence '\\{}'", byte_char(b));
                        self.parse_error(msg);
                        self.current_label_pairs = None;
                        return;
                    }
                }
                escaped = false;
                continue;
            }
            match self.current_byte {
                b'"' => return,
                b'\n' => {
                    let msg = format!(
                        "label value {} contains unescaped new-line",
                        quote_bytes(&self.token)
                    );
                    self.parse_error(msg);
                    return;
                }
                b'\\' => escaped = true,
                b => self.token.push(b),
            }
        }
    }

    fn set_or_create_current_mf(&mut self) {
        self.is_summary_count = false;
        self.is_summary_sum = false;
        self.is_histogram_count = false;
        self.is_histogram_sum = false;
        let name = match String::from_utf8(self.token.clone()) {
            Ok(n) if !n.is_empty() => n,
            Ok(_) | Err(_) => {
                let msg = format!("invalid metric name {}", quote_bytes(&self.token));
                self.parse_error(msg);
                return;
            }
        };
        if let Some(&i) = self.by_name.get(&name) {
            self.current_mf = Some(i);
            return;
        }
        let sname = summary_metric_name(&name);
        self.current_mf = self.by_name.get(sname).copied();
        if self.mf_type_set() == Some(MetricType::Summary) {
            if is_count(&name) {
                self.is_summary_count = true;
            }
            if is_sum(&name) {
                self.is_summary_sum = true;
            }
            return;
        }
        let hname = histogram_metric_name(&name);
        self.current_mf = self.by_name.get(hname).copied();
        if matches!(
            self.mf_type_set(),
            Some(MetricType::Histogram | MetricType::GaugeHistogram)
        ) {
            if is_count(&name) {
                self.is_histogram_count = true;
            }
            if is_sum(&name) {
                self.is_histogram_sum = true;
            }
            return;
        }
        self.fams.push(FamB {
            name: name.clone(),
            help: None,
            typ: None,
            metric: Vec::new(),
        });
        let i = self.fams.len().saturating_sub(1);
        self.by_name.insert(name, i);
        self.current_mf = Some(i);
    }

    /// `p.currentMF.GetType()` compared where Go compares it with a
    /// non-zero type: None stands for a nil family or type.
    fn mf_type_set(&self) -> Option<MetricType> {
        self.mf().map(|f| f.typ.unwrap_or(MetricType::Counter))
    }
}
