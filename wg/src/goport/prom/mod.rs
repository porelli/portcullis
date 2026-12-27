//! client_golang v1.25.0's registry and promhttp's `HandlerFor`, with
//! common v0.74.0's expfmt encoders (W9, D20): what wg's `GET /metrics`
//! serves, byte for byte (vector `prom_expose.json`).
//!
//! - [`Family`] / [`Metric`] are client_model's `dto.MetricFamily` /
//!   `dto.Metric`, restricted to what wg's collectors and the agents' text
//!   exposition can hold (no exemplars, no native histograms; the text
//!   parser's GAUGE_HISTOGRAM and float histogram counts are there); every
//!   proto2 optional that changes an encoding is an `Option`.
//! - [`registry`]: `Registry` (`Register`'s checks, `Gather` with
//!   `processMetric`), `CounterVec` / `GaugeVec` / `Gauge`, const metrics,
//!   `Gatherers` (merge + consistency checks), Go's error texts.
//! - [`negotiate`]: `expfmt.NegotiateAccept` over goautoneg (Go's unstable
//!   `sort.Sort` included, [`sort`]) and gddo's `NegotiateContentEncoding`.
//! - [`expose`]: `MetricFamilyToText` with `EscapeMetricFamily`, and the
//!   write sizes of its per-family `bufio.Writer`; [`proto`]: the
//!   delimited protobuf, prototext and compact-text encoders.
//! - [`gzip`]: the gzip writer (flate2; D3: only the decompressed body is
//!   Go's).
//! - [`handler`]: promhttp's handler with `ErrorHandling:
//!   ContinueOnError`, `DisableCompression` false (identity, gzip: wg links
//!   no zstd), no OpenMetrics, no in-flight limit, no timeout.

pub mod desc;
pub mod expose;
pub mod gzip;
pub mod negotiate;
pub mod proto;
pub mod registry;
pub(crate) mod sort;

pub use desc::Desc;
pub use registry::{
    Collector, ConstMetric, CounterVec, Gathered, Gatherer, Gatherers, Gauge, GaugeVec, Hold,
    Registry, ValueType,
};

use gocompat::http::server::Reply;
use gocompat::http::{Answer, Body, Header};

/// `dto.MetricType` (the six the text parser makes: an agent's
/// `# TYPE x gauge_histogram` is GAUGE_HISTOGRAM).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MetricType {
    Counter,
    Gauge,
    Summary,
    Untyped,
    Histogram,
    GaugeHistogram,
}

impl MetricType {
    /// The enum's protobuf name (`MetricType.String()`).
    pub fn name(self) -> &'static str {
        match self {
            MetricType::Counter => "COUNTER",
            MetricType::Gauge => "GAUGE",
            MetricType::Summary => "SUMMARY",
            MetricType::Untyped => "UNTYPED",
            MetricType::Histogram => "HISTOGRAM",
            MetricType::GaugeHistogram => "GAUGE_HISTOGRAM",
        }
    }

    /// The enum's number.
    pub fn number(self) -> u64 {
        match self {
            MetricType::Counter => 0,
            MetricType::Gauge => 1,
            MetricType::Summary => 2,
            MetricType::Untyped => 3,
            MetricType::Histogram => 4,
            MetricType::GaugeHistogram => 5,
        }
    }
}

/// `dto.LabelPair`.
#[derive(Debug, Clone, PartialEq)]
pub struct LabelPair {
    pub name: String,
    pub value: String,
}

/// `timestamppb.Timestamp` (a counter's creation time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp {
    pub seconds: i64,
    pub nanos: i32,
}

/// `dto.Quantile`.
#[derive(Debug, Clone, PartialEq)]
pub struct Quantile {
    pub quantile: Option<f64>,
    pub value: Option<f64>,
}

/// `dto.Bucket` (classic buckets only; the float count is the text
/// parser's for a non-integer bucket line).
#[derive(Debug, Clone, PartialEq)]
pub struct Bucket {
    pub cumulative_count: Option<u64>,
    pub cumulative_count_float: Option<f64>,
    pub upper_bound: Option<f64>,
}

/// The one value message a `dto.Metric` carries.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Counter {
        value: Option<f64>,
        created: Option<Timestamp>,
    },
    Gauge {
        value: Option<f64>,
    },
    Untyped {
        value: Option<f64>,
    },
    Summary {
        sample_count: Option<u64>,
        sample_sum: Option<f64>,
        quantile: Vec<Quantile>,
    },
    Histogram {
        sample_count: Option<u64>,
        sample_count_float: Option<f64>,
        sample_sum: Option<f64>,
        bucket: Vec<Bucket>,
    },
}

impl Value {
    /// The family type a metric of this value makes (processMetric); a
    /// histogram value is also a GAUGE_HISTOGRAM family's.
    pub fn metric_type(&self) -> MetricType {
        match self {
            Value::Counter { .. } => MetricType::Counter,
            Value::Gauge { .. } => MetricType::Gauge,
            Value::Untyped { .. } => MetricType::Untyped,
            Value::Summary { .. } => MetricType::Summary,
            Value::Histogram { .. } => MetricType::Histogram,
        }
    }
}

/// `dto.Metric`.
#[derive(Debug, Clone, PartialEq)]
pub struct Metric {
    pub label: Vec<LabelPair>,
    pub value: Value,
    pub timestamp_ms: Option<i64>,
}

/// `dto.MetricFamily` (`Name` always set, no `Unit`).
#[derive(Debug, Clone, PartialEq)]
pub struct Family {
    pub name: String,
    pub help: Option<String>,
    pub typ: MetricType,
    pub metric: Vec<Metric>,
}

/// promhttp `HandlerFor(g, HandlerOpts{ErrorHandling: ContinueOnError})`
/// (http.go `HandlerForTransactional`) for one request: its header (Accept
/// is `Header.Get`'s first value, Accept-Encoding every value) and its raw
/// query (`URL.Query()["name[]"]` filters the families). The reply's
/// `writes` are the handler's `Write` sizes for an identity body (one per
/// family flush, Go's `bufio.Writer` of 4096); a gzip body is one write
/// (its compressed bytes are flate2's, D3).
pub fn handler(g: &dyn Gatherer, header: &Header, raw_query: &[u8]) -> Reply {
    let got = g.gather();
    if !got.errors.is_empty() && got.families.is_empty() {
        // httpError: Content-Encoding deleted, http.Error.
        let msg = format!(
            "An error has occurred while serving metrics:\n\n{}",
            registry::multi_error_text(&got.errors)
        );
        return Reply::from(gocompat::http::error(Header::new(), msg.as_bytes(), 500));
    }
    let format = negotiate::negotiate(header.get(b"Accept"));
    let mut h = Header::new();
    h.add(b"Vary", b"Accept");
    h.add(b"Vary", b"Accept-Encoding");
    h.set(b"Content-Type", format.as_bytes());
    let gz = negotiate::content_encoding(header.values(b"Accept-Encoding"), &["identity", "gzip"])
        == "gzip";
    if gz {
        h.set(b"Content-Encoding", b"gzip");
    }
    let query = gocompat::url::parse_query(raw_query).0;
    let filter: Option<&Vec<Vec<u8>>> = query.get(b"name[]".as_slice()).filter(|v| !v.is_empty());
    let wanted = |mf: &&Family| {
        filter.is_none_or(|names| names.iter().any(|n| n.as_slice() == mf.name.as_bytes()))
    };
    // The body and its write sizes reserved at their exact length (the
    // count builds nothing): they never grow by doubling, which is what
    // the agent gatherer's hand-off charge counts on.
    let (len, n) = got
        .families
        .iter()
        .filter(wanted)
        .fold((0usize, 0usize), |(len, n), mf| {
            (
                len.saturating_add(expose::encoded_len(&format, mf)),
                n.saturating_add(1),
            )
        });
    let mut sink = expose::Sink {
        body: Vec::with_capacity(len),
        writes: Vec::with_capacity(expose::writes_bound(len, n)),
    };
    for mf in got.families.iter().filter(wanted) {
        // ContinueOnError: an encoding error goes on with the next family.
        let _ = expose::encode(&format, mf, &mut sink);
    }
    let (body, writes) = if gz {
        (gzip::compress(&sink.body), None)
    } else {
        (sink.body, Some(sink.writes))
    };
    // The families and their hold (the agent scrape's charges) go only
    // now that the body is encoded.
    drop(got);
    Reply {
        answer: Answer {
            status: 0,
            header: h,
            body: Body::Plain(body),
        },
        writes,
        // Go's promhttp has no such switch: the writes go through Go's
        // 2048-byte bufio.Writer as Go's server frames them.
        whole_body: false,
    }
}
