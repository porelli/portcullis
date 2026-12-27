//! client_golang v1.25.0's registry.go, counter.go, gauge.go, vec.go and
//! value.go for what wg uses:
//!
//! - [`Registry`]: `Register` (registry.go:271, its checks and error
//!   texts in Go's order) and `Gather` with `processMetric`,
//!   `checkSuffixCollisions` and `checkMetricConsistency`, then
//!   `NormalizeMetricFamilies` (Go's unstable `sort.Sort` with
//!   `MetricSorter`, [`super::sort`]). Go collects the collectors
//!   concurrently, in no fixed order; here they run in registration order
//!   (the same families for consistent collectors; with conflicting ones
//!   Go's answer itself varies).
//! - `safeCollect`: a panicking collector is recovered into Go's two
//!   errors (the recovered error and the invalid metric it sends). Go's
//!   text names the collector's type, the panic value and a stack trace;
//!   here the text is `prometheus collector panic recovered` alone (a
//!   recorded difference: no panic message ever leaves wg, D24).
//! - [`CounterVec`] / [`GaugeVec`] / [`Gauge`] / [`ConstMetric`]: Go's
//!   values (a counter's integer and float accumulators, a gauge's bits),
//!   `WithLabelValues`, `Reset`, `MakeLabelPairs`' sorted labels. Go
//!   panics on a wrong label count or a negative counter add (programming
//!   errors); here those calls change nothing.
//! - [`Gatherers`]: the merge with `[from Gatherer #i] ` prefixes.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use gocompat::strconv::quote;

use super::desc::{check_label_name, Desc};
use super::proto::text_metric_compact;
use super::sort;
use super::{Family, LabelPair, Metric, MetricType, Timestamp, Value};

/// What a gather returns: the families and every error (Go's
/// `MultiError` flattened; one error is Go's single error).
#[derive(Debug, Clone, Default)]
pub struct Gathered {
    pub families: Vec<Family>,
    pub errors: Vec<String>,
    /// What must live until the families are encoded (the agent scrape's
    /// governor charges, final review 2 A-I1): dropped with this value.
    pub hold: Hold,
}

/// Values a [`Gathered`] keeps alive (no Go counterpart: Go charges no
/// memory). A merge ([`Gatherers`]) keeps every part's.
#[derive(Clone, Default)]
pub struct Hold(Vec<Arc<dyn std::any::Any + Send + Sync>>);

impl Hold {
    /// Keeps `v` alive.
    pub fn new(v: Arc<dyn std::any::Any + Send + Sync>) -> Hold {
        Hold(vec![v])
    }

    /// Keeps `other`'s values too.
    pub fn append(&mut self, mut other: Hold) {
        self.0.append(&mut other.0);
    }

    /// Nothing kept.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Hold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Hold").field(&self.0.len()).finish()
    }
}

/// `prometheus.Gatherer`.
pub trait Gatherer: Send + Sync {
    fn gather(&self) -> Gathered;
}

/// `prometheus.Collector`: `Describe` sends descriptors, `Collect`
/// metrics.
pub trait Collector: Send + Sync {
    fn describe(&self) -> Vec<Arc<Desc>>;
    fn collect(&self, out: &mut Vec<ConstMetric>);
}

/// `prometheus.ValueType` for const metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueType {
    Counter,
    Gauge,
    Untyped,
}

/// A collected `prometheus.Metric`: its descriptor and its `Write`.
#[derive(Debug, Clone)]
pub struct ConstMetric {
    pub desc: Arc<Desc>,
    pub metric: Metric,
}

/// Go `validateLabelValues(vals, n)`'s count check (a `&str` is UTF-8).
fn check_cardinality(vals: &[&str], n: usize) -> Result<(), String> {
    if vals.len() != n {
        let quoted: Vec<String> = vals.iter().map(|v| quote(v)).collect();
        return Err(format!(
            "inconsistent label cardinality: expected {n} label values but got {} in []string{{{}}}",
            vals.len(),
            quoted.join(", ")
        ));
    }
    Ok(())
}

/// Go `MakeLabelPairs(desc, values)`: sorted by name (`sort.Sort`).
fn make_label_pairs(desc: &Desc, values: &[&str]) -> Vec<LabelPair> {
    let mut out: Vec<LabelPair> = desc
        .labels
        .iter()
        .zip(values)
        .map(|(n, v)| LabelPair {
            name: n.clone(),
            value: (*v).to_string(),
        })
        .collect();
    sort::sort(&mut out, |a, b| a.name < b.name);
    out
}

impl ConstMetric {
    /// `prometheus.NewConstMetric(desc, valueType, value, labelValues...)`.
    pub fn new(
        desc: &Arc<Desc>,
        typ: ValueType,
        value: f64,
        labels: &[&str],
    ) -> Result<ConstMetric, String> {
        if let Some(e) = &desc.err {
            return Err(e.clone());
        }
        check_cardinality(labels, desc.labels.len())?;
        let value = match typ {
            ValueType::Counter => Value::Counter {
                value: Some(value),
                created: None,
            },
            ValueType::Gauge => Value::Gauge { value: Some(value) },
            ValueType::Untyped => Value::Untyped { value: Some(value) },
        };
        Ok(ConstMetric {
            desc: desc.clone(),
            metric: Metric {
                label: make_label_pairs(desc, labels),
                value,
                timestamp_ms: None,
            },
        })
    }
}

/// A poisoned lock is still the data (a panic elsewhere must not stop
/// the metrics).
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Go `counter`: `valInt` for whole adds, `valBits` for the rest.
#[derive(Debug)]
struct CounterValue {
    int: u64,
    float: f64,
    created: Timestamp,
}

/// Go counter.Add's `ival := uint64(v); if float64(ival) == v`: whole
/// values in [0, 2^64) take the integer path. An out-of-range v (NaN,
/// +Inf, >= 2^64) is amd64's 0x8000000000000000, which never equals it:
/// the float path (arm64 saturates instead, so Go there adds u64::MAX for
/// exactly 2^64; the float path is amd64's, wg's production target).
#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn whole(v: f64) -> Option<u64> {
    if !(0.0..18_446_744_073_709_551_616.0).contains(&v) {
        return None;
    }
    let i = v as u64;
    (i as f64 == v).then_some(i)
}

#[allow(clippy::as_conversions, clippy::cast_precision_loss)]
fn u64_to_f64(u: u64) -> f64 {
    u as f64
}

fn now_timestamp() -> Timestamp {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    Timestamp {
        seconds: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        nanos: i32::try_from(d.subsec_nanos()).unwrap_or(0),
    }
}

/// `prometheus.CounterVec`.
#[derive(Debug)]
pub struct CounterVec {
    desc: Arc<Desc>,
    children: Mutex<BTreeMap<Vec<String>, CounterValue>>,
}

impl CounterVec {
    /// `prometheus.NewCounterVec(CounterOpts{Name, Help}, labels)`.
    pub fn new(name: &str, help: &str, labels: &[&str]) -> CounterVec {
        CounterVec {
            desc: Desc::new(name, help, labels),
            children: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn desc(&self) -> &Arc<Desc> {
        &self.desc
    }

    /// `WithLabelValues(labels...).Inc()`.
    pub fn inc(&self, labels: &[&str]) {
        self.with(labels, |c| c.int = c.int.wrapping_add(1));
    }

    /// `WithLabelValues(labels...).Add(v)`.
    pub fn add(&self, labels: &[&str], v: f64) {
        if v < 0.0 {
            // Go: panic("counter cannot decrease in value").
            return;
        }
        self.with(labels, |c| match whole(v) {
            Some(i) => c.int = c.int.wrapping_add(i),
            None => c.float += v,
        });
    }

    /// The child's value (`Write`'s `fval + float64(ival)`).
    pub fn value(&self, labels: &[&str]) -> Option<f64> {
        let key: Vec<String> = labels.iter().map(|s| (*s).to_string()).collect();
        lock(&self.children)
            .get(&key)
            .map(|c| c.float + u64_to_f64(c.int))
    }

    fn with(&self, labels: &[&str], f: impl FnOnce(&mut CounterValue)) {
        if self.desc.err.is_some() || check_cardinality(labels, self.desc.labels.len()).is_err() {
            return;
        }
        let key: Vec<String> = labels.iter().map(|s| (*s).to_string()).collect();
        let mut children = lock(&self.children);
        let c = children.entry(key).or_insert_with(|| CounterValue {
            int: 0,
            float: 0.0,
            created: now_timestamp(),
        });
        f(c);
    }
}

impl Collector for CounterVec {
    fn describe(&self) -> Vec<Arc<Desc>> {
        vec![self.desc.clone()]
    }

    fn collect(&self, out: &mut Vec<ConstMetric>) {
        for (k, c) in lock(&self.children).iter() {
            let l: Vec<&str> = k.iter().map(String::as_str).collect();
            out.push(ConstMetric {
                desc: self.desc.clone(),
                metric: Metric {
                    label: make_label_pairs(&self.desc, &l),
                    value: Value::Counter {
                        value: Some(c.float + u64_to_f64(c.int)),
                        created: Some(c.created),
                    },
                    timestamp_ms: None,
                },
            });
        }
    }
}

/// `prometheus.GaugeVec`.
#[derive(Debug)]
pub struct GaugeVec {
    desc: Arc<Desc>,
    children: Mutex<BTreeMap<Vec<String>, f64>>,
}

impl GaugeVec {
    /// `prometheus.NewGaugeVec(GaugeOpts{Name, Help}, labels)`.
    pub fn new(name: &str, help: &str, labels: &[&str]) -> GaugeVec {
        GaugeVec {
            desc: Desc::new(name, help, labels),
            children: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn desc(&self) -> &Arc<Desc> {
        &self.desc
    }

    /// `WithLabelValues(labels...).Set(v)`.
    pub fn set(&self, labels: &[&str], v: f64) {
        if self.desc.err.is_some() || check_cardinality(labels, self.desc.labels.len()).is_err() {
            return;
        }
        let key: Vec<String> = labels.iter().map(|s| (*s).to_string()).collect();
        lock(&self.children).insert(key, v);
    }

    /// `Reset()`: every child deleted.
    pub fn reset(&self) {
        lock(&self.children).clear();
    }

    /// The child's value.
    pub fn value(&self, labels: &[&str]) -> Option<f64> {
        let key: Vec<String> = labels.iter().map(|s| (*s).to_string()).collect();
        lock(&self.children).get(&key).copied()
    }
}

impl Collector for GaugeVec {
    fn describe(&self) -> Vec<Arc<Desc>> {
        vec![self.desc.clone()]
    }

    fn collect(&self, out: &mut Vec<ConstMetric>) {
        for (k, v) in lock(&self.children).iter() {
            let l: Vec<&str> = k.iter().map(String::as_str).collect();
            out.push(ConstMetric {
                desc: self.desc.clone(),
                metric: Metric {
                    label: make_label_pairs(&self.desc, &l),
                    value: Value::Gauge { value: Some(*v) },
                    timestamp_ms: None,
                },
            });
        }
    }
}

/// `prometheus.Gauge` (no labels: always collected).
#[derive(Debug)]
pub struct Gauge {
    desc: Arc<Desc>,
    value: Mutex<f64>,
}

impl Gauge {
    /// `prometheus.NewGauge(GaugeOpts{Name, Help})`.
    pub fn new(name: &str, help: &str) -> Gauge {
        Gauge {
            desc: Desc::new(name, help, &[]),
            value: Mutex::new(0.0),
        }
    }

    pub fn set(&self, v: f64) {
        *lock(&self.value) = v;
    }

    pub fn get(&self) -> f64 {
        *lock(&self.value)
    }
}

impl Collector for Gauge {
    fn describe(&self) -> Vec<Arc<Desc>> {
        vec![self.desc.clone()]
    }

    fn collect(&self, out: &mut Vec<ConstMetric>) {
        out.push(ConstMetric {
            desc: self.desc.clone(),
            metric: Metric {
                label: Vec::new(),
                value: Value::Gauge {
                    value: Some(self.get()),
                },
                timestamp_ms: None,
            },
        });
    }
}

/// Go's `MultiError.Error()` / a single error's text.
pub fn multi_error_text(errors: &[String]) -> String {
    match errors {
        [] => String::new(),
        [one] => one.clone(),
        many => {
            let mut s = format!("{} error(s) occurred:", many.len());
            for e in many {
                s.push_str("\n* ");
                s.push_str(e);
            }
            s
        }
    }
}

#[derive(Default)]
struct RegState {
    /// `collectorsByID`, in registration order (the id: the set of the
    /// collector's descriptor ids, which Go XORs).
    collectors: Vec<(BTreeSet<String>, Arc<dyn Collector>)>,
    unchecked: Vec<Arc<dyn Collector>>,
    desc_ids: BTreeSet<String>,
    dims_by_name: BTreeMap<String, (String, Vec<String>)>,
}

/// `prometheus.NewRegistry()` (pedantic checks off).
#[derive(Default)]
pub struct Registry {
    state: Mutex<RegState>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry").finish_non_exhaustive()
    }
}

impl Registry {
    pub fn new() -> Registry {
        Registry::default()
    }

    /// `Register(c)`: Go's checks and texts.
    pub fn register(&self, c: Arc<dyn Collector>) -> Result<(), String> {
        let descs = c.describe();
        let mut st = lock(&self.state);
        let mut new_ids: BTreeSet<String> = BTreeSet::new();
        let mut new_dims: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
        let mut duplicate: Option<String> = None;
        for d in &descs {
            if let Some(e) = &d.err {
                return Err(format!("descriptor {d} is invalid: {e}"));
            }
            if st.desc_ids.contains(d.id()) {
                duplicate = Some(format!(
                    "descriptor {d} already exists with the same fully-qualified name and const label values"
                ));
            }
            new_ids.insert(d.id().to_string());
            let dims = d.dims();
            if let Some(old) = st.dims_by_name.get(&d.fq_name) {
                if *old != dims {
                    return Err(format!(
                        "a previously registered descriptor with the same fully-qualified name as {d} has different label names or a different help string"
                    ));
                }
                continue;
            }
            if let Some(old) = new_dims.get(&d.fq_name) {
                if *old != dims {
                    return Err(format!(
                        "descriptors reported by collector have inconsistent label names or help strings for the same fully-qualified name, offender is {d}"
                    ));
                }
                continue;
            }
            new_dims.insert(d.fq_name.clone(), dims);
        }
        if new_ids.is_empty() {
            st.unchecked.push(c);
            return Ok(());
        }
        if st.collectors.iter().any(|(id, _)| *id == new_ids) {
            return Err("duplicate metrics collector registration attempted".to_string());
        }
        if let Some(e) = duplicate {
            return Err(e);
        }
        st.desc_ids.extend(new_ids.iter().cloned());
        st.dims_by_name.extend(new_dims);
        st.collectors.push((new_ids, c));
        Ok(())
    }
}

/// The text Go's `%s` gives a `*dto.Metric` (compact prototext).
fn m_text(m: &Metric) -> String {
    text_metric_compact(m)
}

/// Go `checkSuffixCollisions(mf, mfs)`.
fn check_suffix_collisions(
    name: &str,
    typ: MetricType,
    mfs: &BTreeMap<String, Family>,
) -> Result<(), String> {
    let stem = name
        .strip_suffix("_count")
        .or_else(|| name.strip_suffix("_sum"))
        .or_else(|| name.strip_suffix("_bucket"))
        .unwrap_or("");
    if !stem.is_empty() {
        if let Some(existing) = mfs.get(stem) {
            match existing.typ {
                MetricType::Summary if !name.ends_with("_bucket") => {
                    return Err(format!(
                        "collected metric named {} collides with previously collected summary named {}",
                        quote(name),
                        quote(stem)
                    ));
                }
                MetricType::Histogram => {
                    return Err(format!(
                        "collected metric named {} collides with previously collected histogram named {}",
                        quote(name),
                        quote(stem)
                    ));
                }
                _ => {}
            }
        }
    }
    if matches!(typ, MetricType::Summary | MetricType::Histogram) {
        for suffix in ["_count", "_sum"] {
            let other = format!("{name}{suffix}");
            if mfs.contains_key(&other) {
                return Err(format!(
                    "collected histogram or summary named {} collides with previously collected metric named {}",
                    quote(name),
                    quote(&other)
                ));
            }
        }
    }
    if typ == MetricType::Histogram {
        let other = format!("{name}_bucket");
        if mfs.contains_key(&other) {
            return Err(format!(
                "collected histogram named {} collides with previously collected metric named {}",
                quote(name),
                quote(&other)
            ));
        }
    }
    Ok(())
}

/// The identity Go's `checkMetricConsistency` hashes.
type MetricKey = (String, Vec<(String, String)>, Option<i64>);

/// Go `checkMetricConsistency(mf, m, hashes)`: may sort `m`'s labels.
fn check_metric_consistency(
    name: &str,
    typ: MetricType,
    m: &mut Metric,
    hashes: &mut BTreeSet<MetricKey>,
) -> Result<(), String> {
    // Go checks the five classic types only: a GAUGE_HISTOGRAM family's
    // metrics pass whatever they hold.
    if typ != MetricType::GaugeHistogram && m.value.metric_type() != typ {
        return Err(format!(
            "collected metric {} {{ {}}} is not a {}",
            quote(name),
            m_text(m),
            typ.name()
        ));
    }
    let mut prev = "";
    for lp in &m.label {
        let n = lp.name.as_str();
        if n == prev {
            return Err(format!(
                "collected metric {} {{ {}}} has two or more labels with the same name: {n}",
                quote(name),
                m_text(m)
            ));
        }
        if !check_label_name(n) {
            return Err(format!(
                "collected metric {} {{ {}}} has a label with an invalid name: {n}",
                quote(name),
                m_text(m)
            ));
        }
        if matches!(m.value, Value::Summary { .. }) && n == "quantile" {
            return Err(format!(
                "collected metric {} {{ {}}} must not have an explicit \"quantile\" label",
                quote(name),
                m_text(m)
            ));
        }
        prev = n;
    }
    let less = |a: &LabelPair, b: &LabelPair| a.name < b.name;
    if !sort::is_sorted(&m.label, less) {
        sort::sort(&mut m.label, less);
    }
    let key: MetricKey = (
        name.to_string(),
        m.label
            .iter()
            .map(|l| (l.name.clone(), l.value.clone()))
            .collect(),
        m.timestamp_ms,
    );
    if hashes.contains(&key) {
        return Err(format!(
            "collected metric {} {{ {}}} was collected before with the same name and label values",
            quote(name),
            m_text(m)
        ));
    }
    hashes.insert(key);
    Ok(())
}

fn type_word(t: MetricType) -> &'static str {
    match t {
        MetricType::Counter => "should be a Counter",
        MetricType::Gauge => "should be a Gauge",
        MetricType::Summary => "should be a Summary",
        MetricType::Untyped => "should be Untyped",
        // A collector's metric never makes GAUGE_HISTOGRAM (only the text
        // parser does): processMetric's histogram case.
        MetricType::Histogram | MetricType::GaugeHistogram => "should be a Histogram",
    }
}

/// Go `processMetric` (no pedantic checks).
fn process_metric(
    cm: ConstMetric,
    mfs: &mut BTreeMap<String, Family>,
    hashes: &mut BTreeSet<MetricKey>,
) -> Result<(), String> {
    let desc = cm.desc;
    if let Some(e) = &desc.err {
        return Err(e.clone());
    }
    let mut m = cm.metric;
    let typ = match mfs.get(&desc.fq_name) {
        Some(f) => {
            if f.help.as_deref().unwrap_or("") != desc.help {
                return Err(format!(
                    "collected metric {} {} has help {} but should have {}",
                    desc.fq_name,
                    m_text(&m),
                    quote(&desc.help),
                    quote(f.help.as_deref().unwrap_or(""))
                ));
            }
            if m.value.metric_type() != f.typ {
                return Err(format!(
                    "collected metric {} {} {}",
                    desc.fq_name,
                    m_text(&m),
                    type_word(f.typ)
                ));
            }
            f.typ
        }
        None => {
            let typ = m.value.metric_type();
            check_suffix_collisions(&desc.fq_name, typ, mfs)?;
            mfs.insert(
                desc.fq_name.clone(),
                Family {
                    name: desc.fq_name.clone(),
                    help: Some(desc.help.clone()),
                    typ,
                    metric: Vec::new(),
                },
            );
            typ
        }
    };
    check_metric_consistency(&desc.fq_name, typ, &mut m, hashes)?;
    if let Some(f) = mfs.get_mut(&desc.fq_name) {
        f.metric.push(m);
    }
    Ok(())
}

/// Go `MetricSorter.Less`.
fn metric_less(a: &Metric, b: &Metric) -> bool {
    if a.label.len() != b.label.len() {
        return a.label.len() < b.label.len();
    }
    for (la, lb) in a.label.iter().zip(&b.label) {
        if la.value != lb.value {
            return la.value < lb.value;
        }
    }
    match (a.timestamp_ms, b.timestamp_ms) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(x), Some(y)) => x < y,
    }
}

/// Go `internal.NormalizeMetricFamilies`.
fn normalize(mfs: BTreeMap<String, Family>) -> Vec<Family> {
    mfs.into_values()
        .filter_map(|mut f| {
            sort::sort(&mut f.metric, metric_less);
            (!f.metric.is_empty()).then_some(f)
        })
        .collect()
}

/// Go `safeCollect`: a panic is recovered into Go's two errors.
fn safe_collect(c: &dyn Collector, out: &mut Vec<ConstMetric>, errors: &mut Vec<String>) {
    let mut got = Vec::new();
    let r = catch_unwind(AssertUnwindSafe(|| c.collect(&mut got)));
    out.append(&mut got);
    if r.is_err() {
        let e = "prometheus collector panic recovered".to_string();
        errors.push(e.clone());
        // NewInvalidMetric(NewInvalidDesc(err), err): processMetric
        // returns desc.err.
        errors.push(e);
    }
}

impl Gatherer for Registry {
    fn gather(&self) -> Gathered {
        let collectors: Vec<Arc<dyn Collector>> = {
            let st = lock(&self.state);
            st.collectors
                .iter()
                .map(|(_, c)| c.clone())
                .chain(st.unchecked.iter().cloned())
                .collect()
        };
        let mut errors = Vec::new();
        let mut mfs: BTreeMap<String, Family> = BTreeMap::new();
        let mut hashes = BTreeSet::new();
        for c in collectors {
            let mut ms = Vec::new();
            let mut panics = Vec::new();
            safe_collect(&*c, &mut ms, &mut panics);
            for cm in ms {
                if let Err(e) = process_metric(cm, &mut mfs, &mut hashes) {
                    errors.push(e);
                }
            }
            errors.append(&mut panics);
        }
        Gathered {
            families: normalize(mfs),
            errors,
            hold: Hold::default(),
        }
    }
}

/// `prometheus.Gatherers`.
pub struct Gatherers(pub Vec<Arc<dyn Gatherer>>);

impl Gatherer for Gatherers {
    fn gather(&self) -> Gathered {
        let mut errors = Vec::new();
        let mut mfs: BTreeMap<String, Family> = BTreeMap::new();
        let mut hashes = BTreeSet::new();
        // Every part's hold lives until the merged families are encoded.
        let mut hold = Hold::default();
        for (i, g) in self.0.iter().enumerate() {
            let got = g.gather();
            hold.append(got.hold);
            let n = i.saturating_add(1);
            for e in got.errors {
                errors.push(format!("[from Gatherer #{n}] {e}"));
            }
            for mf in got.families {
                let typ = match mfs.get(&mf.name) {
                    Some(existing) => {
                        let (eh, nh) = (
                            existing.help.as_deref().unwrap_or(""),
                            mf.help.as_deref().unwrap_or(""),
                        );
                        if eh != nh {
                            errors.push(format!(
                                "gathered metric family {} has help {} but should have {}",
                                mf.name,
                                quote(nh),
                                quote(eh)
                            ));
                            continue;
                        }
                        if existing.typ != mf.typ {
                            errors.push(format!(
                                "gathered metric family {} has type {} but should have {}",
                                mf.name,
                                mf.typ.name(),
                                existing.typ.name()
                            ));
                            continue;
                        }
                        existing.typ
                    }
                    None => {
                        if let Err(e) = check_suffix_collisions(&mf.name, mf.typ, &mfs) {
                            errors.push(e);
                            continue;
                        }
                        mfs.insert(
                            mf.name.clone(),
                            Family {
                                name: mf.name.clone(),
                                help: mf.help.clone(),
                                typ: mf.typ,
                                metric: Vec::new(),
                            },
                        );
                        mf.typ
                    }
                };
                for mut m in mf.metric {
                    if let Err(e) = check_metric_consistency(&mf.name, typ, &mut m, &mut hashes) {
                        errors.push(e);
                        continue;
                    }
                    if let Some(f) = mfs.get_mut(&mf.name) {
                        f.metric.push(m);
                    }
                }
            }
        }
        Gathered {
            families: normalize(mfs),
            errors,
            hold,
        }
    }
}
