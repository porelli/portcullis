//! Thread-safe metrics registry for Prometheus text format.
//!
//! This module provides a simple counter registry that produces Prometheus-compatible
//! text output, matching the Python implementation byte-for-byte.

use crate::pyfmt::py_float_repr;
use num_traits::ToPrimitive;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// CRL-related gauge values.
#[derive(Debug, Clone)]
pub struct CrlGauges {
    /// Unix timestamp of the last successful CRL fetch.
    pub last_success: f64,
    /// Unix timestamp of the earliest nextUpdate (0 if None).
    pub next_update: f64,
    /// Number of revoked serials in the cached CRLs.
    pub revoked_serials: usize,
}

/// Gauge values supplied by the caller for rendering.
#[derive(Debug, Clone)]
pub struct Gauges {
    /// CRL cache gauges (None when no CRL cache exists).
    pub crl: Option<CrlGauges>,
    /// Number of serials in the revoked-serials file (None when unreadable).
    pub revoked_file_serials: Option<usize>,
}

/// Thread-safe metrics registry.
///
/// Tracks counters with labels and renders them in Prometheus text format.
/// All operations are concurrency-safe and use checked arithmetic.
#[derive(Clone)]
pub struct Metrics {
    inner: Arc<MetricsInner>,
}

struct MetricsInner {
    values: Mutex<HashMap<MetricKey, u64>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MetricKey {
    name: String,
    labels: Vec<(String, String)>,
}

impl Metrics {
    /// Create a new metrics registry.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(MetricsInner {
                values: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Increment a counter by 1.
    ///
    /// Labels are automatically sorted for consistent key generation.
    /// Uses saturating arithmetic to never panic on overflow.
    pub fn inc(&self, name: &str, labels: &[(&str, &str)]) {
        let mut sorted_labels: Vec<(String, String)> = labels
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        sorted_labels.sort_unstable();

        let key = MetricKey {
            name: name.to_string(),
            labels: sorted_labels,
        };

        let mut values = self.inner.values.lock().unwrap_or_else(|e| e.into_inner());
        let entry = values.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    /// Render metrics in Prometheus text format.
    ///
    /// Output matches Python byte-for-byte, including:
    /// - HELP and TYPE lines for each metric family
    /// - Sorted labels within each metric
    /// - Proper escaping of backslashes and quotes in label values
    /// - Zero-default counters (even with no samples)
    /// - Rust-only `group_gate_panics_total` counter (after counters, before gauges)
    /// - Python gauge families at the end
    pub fn render(&self, gauges: &Gauges) -> String {
        let values = self
            .inner
            .values
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let mut lines = Vec::new();

        // Define the six Python metric families in order
        let families = [
            (
                "group_gate_requests_total",
                "counter",
                "Forward-auth decisions by endpoint (gate|public_guard|portal|signout_guard|signed_out|signin_unavailable) and result (allow|deny|stepup|needs_stronger|present_certificate).",
            ),
            (
                "group_gate_denials_total",
                "counter",
                "Denied requests by reason.",
            ),
            (
                "group_gate_stepups_total",
                "counter",
                "Sign-in pages (403) by reason: stepup, present_certificate, needs_stronger.",
            ),
            (
                "group_gate_policy_load_errors_total",
                "counter",
                "Requests denied because the Hub policy file or a policy in it is invalid.",
            ),
            (
                "group_gate_crl_fetch_failures_total",
                "counter",
                "Failed CRL fetches (the last good CRL is kept).",
            ),
            (
                "group_gate_opened_log_failures_total",
                "counter",
                "Opened-log lines that couldn't be written (the request is still answered).",
            ),
        ];

        // Zero-default families: these print even without samples
        let zero_defaults = [
            "group_gate_policy_load_errors_total",
            "group_gate_crl_fetch_failures_total",
            "group_gate_opened_log_failures_total",
        ];

        for (name, mtype, help_text) in families {
            lines.push(format!("# HELP {} {}", name, help_text));
            lines.push(format!("# TYPE {} {}", name, mtype));

            // Collect all series for this family
            let mut series: Vec<(&Vec<(String, String)>, u64)> = values
                .iter()
                .filter(|(k, _)| k.name == name)
                .map(|(k, v)| (&k.labels, *v))
                .collect();

            // Sort by labels (already sorted within each key, so sort by the tuple)
            series.sort_by(|a, b| a.0.cmp(b.0));

            // If no series and this is a zero-default counter, add a zero sample
            if series.is_empty() && zero_defaults.contains(&name) {
                lines.push(format!("{} 0", name));
            } else {
                for (labels, value) in series {
                    lines.push(format_metric(name, labels, value));
                }
            }
        }

        // Rust-only metric: group_gate_panics_total
        lines.push(
            "# HELP group_gate_panics_total Request handlers that panicked (answered 500)."
                .to_string(),
        );
        lines.push("# TYPE group_gate_panics_total counter".to_string());

        // Check if we have any panic counts
        let panic_series: Vec<(&Vec<(String, String)>, u64)> = values
            .iter()
            .filter(|(k, _)| k.name == "group_gate_panics_total")
            .map(|(k, v)| (&k.labels, *v))
            .collect();

        if panic_series.is_empty() {
            lines.push("group_gate_panics_total 0".to_string());
        } else {
            let mut sorted_panics = panic_series;
            sorted_panics.sort_by(|a, b| a.0.cmp(b.0));
            for (labels, value) in sorted_panics {
                lines.push(format_metric("group_gate_panics_total", labels, value));
            }
        }

        // Python gauge families
        // group_gate_crl_enabled (always present)
        lines.push(
            "# HELP group_gate_crl_enabled 1 if revocation is also checked against Vault's CRL."
                .to_string(),
        );
        lines.push("# TYPE group_gate_crl_enabled gauge".to_string());
        let crl_enabled = if gauges.crl.is_some() { 1.0 } else { 0.0 };
        lines.push(format!(
            "group_gate_crl_enabled {}",
            format_gauge_value(crl_enabled)
        ));

        // CRL-specific gauges (only when CRL cache exists)
        if let Some(ref crl) = gauges.crl {
            lines.push(
                "# HELP group_gate_crl_last_success_timestamp_seconds Unix time of the last successful CRL fetch, oldest of full and delta CRL (0 = never)."
                    .to_string(),
            );
            lines.push("# TYPE group_gate_crl_last_success_timestamp_seconds gauge".to_string());
            lines.push(format!(
                "group_gate_crl_last_success_timestamp_seconds {}",
                format_gauge_value(crl.last_success)
            ));

            lines.push(
                "# HELP group_gate_crl_next_update_timestamp_seconds Earliest nextUpdate of the cached full / delta CRL (0 = unknown)."
                    .to_string(),
            );
            lines.push("# TYPE group_gate_crl_next_update_timestamp_seconds gauge".to_string());
            lines.push(format!(
                "group_gate_crl_next_update_timestamp_seconds {}",
                format_gauge_value(crl.next_update)
            ));

            lines.push(
                "# HELP group_gate_crl_revoked_serials Revoked serials in the cached CRLs (full + delta, deduplicated)."
                    .to_string(),
            );
            lines.push("# TYPE group_gate_crl_revoked_serials gauge".to_string());
            lines.push(format!(
                "group_gate_crl_revoked_serials {}",
                format_gauge_value(count_f64(crl.revoked_serials))
            ));
        }

        // group_gate_revoked_file_serials (always present, -1 when unreadable)
        lines.push(
            "# HELP group_gate_revoked_file_serials Serials in the revoked-serials file (-1 = unreadable: cert requests are denied)."
                .to_string(),
        );
        lines.push("# TYPE group_gate_revoked_file_serials gauge".to_string());
        let file_serials = gauges.revoked_file_serials.map_or(-1.0, count_f64);
        lines.push(format!(
            "group_gate_revoked_file_serials {}",
            format_gauge_value(file_serials)
        ));

        lines.join("\n") + "\n"
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Format a single metric line with proper label escaping.
fn format_metric(name: &str, labels: &[(String, String)], value: u64) -> String {
    if labels.is_empty() {
        format!("{} {}", name, value)
    } else {
        let label_str = labels
            .iter()
            .map(|(k, v)| {
                let escaped = escape_label_value(v);
                format!("{}=\"{}\"", k, escaped)
            })
            .collect::<Vec<_>>()
            .join(",");
        format!("{}{{{}}} {}", name, label_str, value)
    }
}

/// Format a gauge value using Python's repr() style.
///
/// Python's _fmt method converts to float, then uses int() if the value is an integer,
/// otherwise repr(float). This matches that behavior.
fn format_gauge_value(value: f64) -> String {
    // If it's an integer in range, format as int
    if value.is_finite() && value == value.trunc() && value.abs() < 1e15 {
        // In range by the check above: to_i64 is exact (and -0.0 is 0).
        if let Some(n) = value.to_i64() {
            return n.to_string();
        }
    }
    // Otherwise use Python's float repr
    py_float_repr(value)
}

/// A count as a gauge's float (`float(n)`): exact below 2**53, rounded to
/// nearest above, as Python's int-to-float.
fn count_f64(n: usize) -> f64 {
    n.to_f64().unwrap_or(f64::NAN)
}

/// Escape backslashes and quotes in label values per Prometheus format.
fn escape_label_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Helper to create test gauges with typical values.
    fn test_gauges() -> Gauges {
        Gauges {
            crl: None,
            revoked_file_serials: Some(0),
        }
    }

    #[test]
    fn test_new_metrics() {
        let m = Metrics::new();
        let output = m.render(&test_gauges());
        // Should contain all families with zero defaults
        assert!(output.contains("group_gate_policy_load_errors_total 0"));
        assert!(output.contains("group_gate_panics_total 0"));
    }

    #[test]
    fn test_inc_basic() {
        let m = Metrics::new();
        m.inc(
            "group_gate_requests_total",
            &[("endpoint", "gate"), ("result", "allow")],
        );
        let output = m.render(&test_gauges());
        assert!(output.contains("group_gate_requests_total{endpoint=\"gate\",result=\"allow\"} 1"));
    }

    #[test]
    fn test_inc_multiple_times() {
        let m = Metrics::new();
        m.inc("group_gate_denials_total", &[("reason", "group")]);
        m.inc("group_gate_denials_total", &[("reason", "group")]);
        m.inc("group_gate_denials_total", &[("reason", "group")]);
        let output = m.render(&test_gauges());
        assert!(output.contains("group_gate_denials_total{reason=\"group\"} 3"));
    }

    #[test]
    fn test_label_order_normalization() {
        let m = Metrics::new();
        // Add with different label orders - should be normalized
        m.inc(
            "group_gate_requests_total",
            &[("result", "stepup"), ("endpoint", "gate")],
        );
        m.inc(
            "group_gate_requests_total",
            &[("endpoint", "gate"), ("result", "stepup")],
        );
        let output = m.render(&test_gauges());
        // Both should increment the same counter
        assert!(output.contains("group_gate_requests_total{endpoint=\"gate\",result=\"stepup\"} 2"));
    }

    #[test]
    fn test_label_value_escaping() {
        let m = Metrics::new();
        m.inc("group_gate_denials_total", &[("reason", "quote\"test")]);
        m.inc("group_gate_denials_total", &[("reason", "backslash\\test")]);
        m.inc("group_gate_denials_total", &[("reason", "both\\\"test")]);
        let output = m.render(&test_gauges());
        assert!(output.contains("reason=\"quote\\\"test\""));
        assert!(output.contains("reason=\"backslash\\\\test\""));
        assert!(output.contains("reason=\"both\\\\\\\"test\""));
    }

    #[test]
    fn test_zero_default_families() {
        let m = Metrics::new();
        // Don't increment these, they should still appear
        let output = m.render(&test_gauges());
        assert!(output.contains("group_gate_policy_load_errors_total 0"));
        assert!(output.contains("group_gate_crl_fetch_failures_total 0"));
        assert!(output.contains("group_gate_opened_log_failures_total 0"));
    }

    #[test]
    fn test_panics_total_rust_only() {
        let m = Metrics::new();
        let output = m.render(&test_gauges());
        // Should have its own HELP/TYPE lines
        assert!(output.contains(
            "# HELP group_gate_panics_total Request handlers that panicked (answered 500)."
        ));
        assert!(output.contains("# TYPE group_gate_panics_total counter"));
        assert!(output.contains("group_gate_panics_total 0"));
    }

    #[test]
    fn metrics_text_matches_python() {
        // Load the oracle vector (new structure with metrics, metrics_no_crl, etc.)
        let vectors_json = include_str!("../tests/vectors/metrics.json");
        let vectors: serde_json::Value =
            serde_json::from_str(vectors_json).expect("Failed to parse metrics.json");

        let metrics_vec = &vectors["metrics"];
        let script = metrics_vec["script"]
            .as_array()
            .expect("script should be array");
        let expected_output = metrics_vec["output"]
            .as_str()
            .expect("output should be string");

        // Extract gauges from vector
        let gauges_obj = &metrics_vec["gauges"];
        let crl_obj = gauges_obj["crl"].as_object();
        let gauges = Gauges {
            crl: crl_obj.map(|crl| CrlGauges {
                last_success: crl["last_success"].as_f64().expect("last_success"),
                next_update: crl["next_update"].as_f64().expect("next_update"),
                revoked_serials: crl["revoked_serials"]
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .expect("revoked_serials"),
            }),
            revoked_file_serials: gauges_obj["revoked_file_serials"]
                .as_u64()
                .map(|n| usize::try_from(n).expect("revoked_file_serials")),
        };

        // Create metrics and replay the script
        let m = Metrics::new();
        for step in script {
            let name = step["name"].as_str().expect("name should be string");
            let labels_obj = step["labels"].as_object().expect("labels should be object");

            // Convert labels to Vec<(&str, &str)>
            let labels: Vec<(String, String)> = labels_obj
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.as_str()
                            .expect("label value should be string")
                            .to_string(),
                    )
                })
                .collect();

            let label_refs: Vec<(&str, &str)> = labels
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();

            m.inc(name, &label_refs);
        }

        // Get the actual output
        let actual = m.render(&gauges);

        // Strip the Rust-only group_gate_panics_total family from actual
        // The Python output now includes gauges, so we keep those for comparison
        let actual_lines: Vec<&str> = actual.lines().collect();
        let mut actual_without_panics = Vec::new();
        let mut skip = false;
        for line in actual_lines {
            if line.starts_with("# HELP group_gate_panics_total") {
                skip = true;
            }
            if !skip {
                actual_without_panics.push(line);
            }
            if skip && line.starts_with("group_gate_panics_total") {
                skip = false; // Done skipping after the counter line
            }
        }
        let actual_without_panics = actual_without_panics.join("\n") + "\n";

        // Compare byte-for-byte with Python output (which includes gauges)
        assert_eq!(
            actual_without_panics, expected_output,
            "Rust metrics output should match Python byte-for-byte"
        );
    }

    #[test]
    fn test_panics_total_format() {
        let m = Metrics::new();
        let output = m.render(&test_gauges());

        // Find the panics_total section
        let lines: Vec<&str> = output.lines().collect();
        let mut found_help = false;
        let mut found_type = false;
        let mut found_zero = false;

        for line in lines {
            if line
                == "# HELP group_gate_panics_total Request handlers that panicked (answered 500)."
            {
                found_help = true;
            } else if line == "# TYPE group_gate_panics_total counter" {
                found_type = true;
            } else if line == "group_gate_panics_total 0" {
                found_zero = true;
            }
        }

        assert!(
            found_help,
            "Should have HELP line for group_gate_panics_total"
        );
        assert!(
            found_type,
            "Should have TYPE line for group_gate_panics_total"
        );
        assert!(
            found_zero,
            "Should have zero sample for group_gate_panics_total"
        );
    }

    #[test]
    fn test_concurrency_safety() {
        use std::sync::Arc;
        use std::thread;

        let m = Arc::new(Metrics::new());
        let mut handles = vec![];

        // Spawn multiple threads incrementing the same counter
        for _ in 0..10 {
            let m_clone = Arc::clone(&m);
            let handle = thread::spawn(move || {
                for _ in 0..100 {
                    m_clone.inc(
                        "group_gate_requests_total",
                        &[("endpoint", "gate"), ("result", "allow")],
                    );
                }
            });
            handles.push(handle);
        }

        for handle in handles {
            handle.join().unwrap();
        }

        let output = m.render(&test_gauges());
        // Should have exactly 1000 increments
        assert!(
            output.contains("group_gate_requests_total{endpoint=\"gate\",result=\"allow\"} 1000")
        );
    }
}
