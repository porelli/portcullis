//! client_golang's `Desc` (desc.go `NewDesc`), for wg's descriptors: no
//! const labels, no unit, no label constraints. Go hashes the identity
//! (`id` = fqName and the const label values) and the dimensions
//! (`dimHash` = help, unit and the sorted label names) with xxhash; here
//! they are compared as the values they hash, which only drops Go's
//! (astronomically unlikely) hash collisions.

use std::sync::Arc;

use gocompat::strconv::quote;

/// `prometheus.Desc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desc {
    pub fq_name: String,
    pub help: String,
    /// The variable label names, in the caller's order.
    pub labels: Vec<String>,
    /// `Desc.err`: an invalid descriptor (Go's text).
    pub err: Option<String>,
}

/// client_golang `checkLabelName`: UTF-8 validation (any non-empty
/// string: a `&str` is valid UTF-8) and not the reserved `__` prefix.
pub fn check_label_name(l: &str) -> bool {
    !l.is_empty() && !l.starts_with("__")
}

impl Desc {
    /// `prometheus.NewDesc(fqName, help, variableLabels, nil)`.
    pub fn new(fq_name: &str, help: &str, labels: &[&str]) -> Arc<Desc> {
        let mut d = Desc {
            fq_name: fq_name.to_string(),
            help: help.to_string(),
            labels: labels.iter().map(|s| (*s).to_string()).collect(),
            err: None,
        };
        if fq_name.is_empty() {
            d.err = Some(format!("{} is not a valid metric name", quote(fq_name)));
            return Arc::new(d);
        }
        for l in labels {
            if !check_label_name(l) {
                d.err = Some(format!(
                    "{} is not a valid label name for metric {}",
                    quote(l),
                    quote(fq_name)
                ));
                return Arc::new(d);
            }
        }
        let mut seen: Vec<&str> = labels.to_vec();
        seen.sort_unstable();
        seen.dedup();
        if seen.len() != labels.len() {
            d.err = Some(format!(
                "duplicate label names in constant and variable labels for metric {}",
                quote(fq_name)
            ));
        }
        Arc::new(d)
    }

    /// The identity Go's `id` hashes (no const labels: the name alone).
    pub fn id(&self) -> &str {
        &self.fq_name
    }

    /// What Go's `dimHash` hashes: the help, the (empty) unit and the
    /// sorted `$`-prefixed label names.
    pub fn dims(&self) -> (String, Vec<String>) {
        let mut names: Vec<String> = self.labels.iter().map(|l| format!("${l}")).collect();
        names.sort();
        (self.help.clone(), names)
    }
}

impl std::fmt::Display for Desc {
    /// `Desc.String()`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Desc{{fqName: {}, help: {}, unit: \"\", constLabels: {{}}, variableLabels: {{{}}}}}",
            quote(&self.fq_name),
            quote(&self.help),
            self.labels.join(",")
        )
    }
}
