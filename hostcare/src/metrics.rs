//! The `portcullis_host_*` metrics (contract §21.10), rendered from the
//! status document. `hostcare` writes them only on a primary, to
//! `<textfile_dir>/host.prom`, with `server="primary"`; the worker agent
//! and nodeadm render the same families from the status themselves. All
//! renderers equal the shared goldens `testdata/contract/metrics/v1/metrics_golden.prom`
//! and `metrics_golden_none.prom` (without the `server` label).
//!
//! Rendering rules (§21.10): the families in the table's order, each with
//! `# HELP` / `# TYPE gauge` lines; a family with no samples is left out;
//! labels sorted by name; samples sorted by their label values taken in
//! label-name order (bytewise); every value a decimal integer; the text
//! ends with exactly one newline.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use jiff::tz::TimeZone;

use crate::docs::{CheckId, Open, Severity, Status};

/// One sample: its labels (any order; sorted when rendered) and value.
struct Sample {
    labels: Vec<(&'static str, String)>,
    value: i64,
}

/// One family: name, help text, samples.
struct Family {
    name: &'static str,
    help: &'static str,
    samples: Vec<Sample>,
}

fn one(value: i64) -> Vec<Sample> {
    vec![Sample {
        labels: Vec::new(),
        value,
    }]
}

fn labelled(labels: Vec<(&'static str, String)>, value: i64) -> Sample {
    Sample { labels, value }
}

fn flag(b: bool) -> i64 {
    i64::from(u8::from(b))
}

/// A count as a sample value (counts are ≤ 2^53 − 1 by the contract).
fn count(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn usize_count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// A severity's sample. One this reader doesn't know (§21.18) is never
/// shown as ok: it counts as a warning.
fn severity_value(s: &Open<Severity>) -> i64 {
    match s.known() {
        Some(Severity::Ok) => 0,
        Some(Severity::Note) => 1,
        Some(Severity::Warning) | None => 2,
        Some(Severity::Critical) => 3,
    }
}

/// A Prometheus label value, escaped (`\`, `"`, newline).
fn escape(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn families(s: &Status) -> Vec<Family> {
    let r = &s.reboot;
    let run_ok = s
        .checks
        .iter()
        .any(|c| c.id == CheckId::Run && c.severity == Severity::Ok);
    let mut kernel: BTreeMap<(String, String), i64> = BTreeMap::new();
    for g in &s.kernel.groups {
        let t = g.last_at.as_second();
        let key = (
            g.category.as_str().to_owned(),
            g.severity.as_str().to_owned(),
        );
        let e = kernel.entry(key).or_insert(t);
        *e = (*e).max(t);
    }
    let eol = s.os.eol_date.and_then(|d| {
        TimeZone::UTC
            .to_timestamp(d.to_datetime(jiff::civil::Time::midnight()))
            .ok()
            .map(|t| t.as_second())
    });
    let effective = s.settings.effective.as_ref();
    vec![
        Family {
            name: "portcullis_host_info",
            help: "Host care on this server: carrier, OS and hostcare version.",
            samples: vec![labelled(
                vec![
                    ("carrier", s.carrier.as_str().to_owned()),
                    ("os", format!("{} {}", s.os.id, s.os.version_id)),
                    ("version", s.version.clone()),
                ],
                1,
            )],
        },
        Family {
            name: "portcullis_host_status_timestamp_seconds",
            help: "When hostcare wrote the status.",
            samples: one(s.written_at.as_second()),
        },
        Family {
            name: "portcullis_host_run_ok",
            help: "1 when hostcare's last run finished.",
            samples: one(flag(run_ok)),
        },
        Family {
            name: "portcullis_host_updates_pending",
            help: "Pending package updates by kind (security, other, held).",
            samples: vec![
                labelled(
                    vec![("kind", "security".to_owned())],
                    count(s.updates.security_pending),
                ),
                labelled(
                    vec![("kind", "other".to_owned())],
                    count(s.updates.other_pending),
                ),
                labelled(
                    vec![("kind", "held".to_owned())],
                    usize_count(s.updates.held.len()),
                ),
            ],
        },
        Family {
            name: "portcullis_host_reboot_required",
            help: "1 when the host needs a reboot.",
            samples: one(flag(r.required)),
        },
        Family {
            name: "portcullis_host_reboot_required_since_timestamp_seconds",
            help: "Since when the host needs a reboot.",
            samples: r
                .since
                .filter(|_| r.required)
                .map(|t| one(t.as_second()))
                .unwrap_or_default(),
        },
        Family {
            name: "portcullis_host_reboot_mode",
            help: "The reboot mode in effect (A, B or C).",
            samples: effective
                .map(|e| vec![labelled(vec![("mode", e.mode.as_str().to_owned())], 1)])
                .unwrap_or_default(),
        },
        Family {
            name: "portcullis_host_reboot_grace_seconds",
            help:
                "The grace period: a pending reboot is due after it (mode C) or overdue (mode B).",
            samples: effective
                .map(|e| one(i64::from(e.grace_days).saturating_mul(86_400)))
                .unwrap_or_default(),
        },
        Family {
            name: "portcullis_host_reboot_scheduled_timestamp_seconds",
            help: "When the scheduled reboot starts, by kind.",
            samples: r
                .scheduled
                .as_ref()
                .map(|sc| {
                    vec![labelled(
                        vec![("kind", sc.kind.as_str().to_owned())],
                        sc.at.as_second(),
                    )]
                })
                .unwrap_or_default(),
        },
        Family {
            name: "portcullis_host_reboot_postponed",
            help: "1 while the reboot is postponed, by reason.",
            samples: r
                .postponed
                .as_ref()
                .map(|p| vec![labelled(vec![("reason", p.reason.as_str().to_owned())], 1)])
                .unwrap_or_default(),
        },
        Family {
            name: "portcullis_host_reboot_hold",
            help: "1 while a boot-loop hold stops automatic reboots.",
            samples: one(flag(r.hold.is_some())),
        },
        Family {
            name: "portcullis_host_check_severity",
            help: "Each host check's severity: 0 ok, 1 note, 2 warning, 3 critical.",
            samples: s
                .checks
                .iter()
                .map(|c| {
                    labelled(
                        vec![("check", c.id.as_str().to_owned())],
                        severity_value(&c.severity),
                    )
                })
                .collect(),
        },
        Family {
            name: "portcullis_host_kernel_error_last_timestamp_seconds",
            help: "The newest kernel error by category and severity.",
            samples: kernel
                .into_iter()
                .map(|((cat, sev), t)| labelled(vec![("category", cat), ("severity", sev)], t))
                .collect(),
        },
        Family {
            name: "portcullis_host_os_eol_timestamp_seconds",
            help: "The OS release's end of life.",
            samples: eol.map(one).unwrap_or_default(),
        },
    ]
}

/// §21.10's text for `s`. With `with_server_label`, every sample carries
/// `server="<s.server>"` in label-name order (hostcare's `host.prom` on a
/// primary: `server="primary"`); without it, the bytes equal the goldens.
#[must_use]
pub fn render_metrics(s: &Status, with_server_label: bool) -> String {
    let mut out = String::new();
    for f in families(s) {
        if f.samples.is_empty() {
            continue;
        }
        let mut lines: Vec<(Vec<String>, String)> = f
            .samples
            .into_iter()
            .map(|mut sm| {
                if with_server_label {
                    sm.labels.push(("server", s.server.clone()));
                }
                sm.labels.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                let key: Vec<String> = sm.labels.iter().map(|(_, v)| v.clone()).collect();
                let labels = sm
                    .labels
                    .iter()
                    .map(|(k, v)| format!("{k}=\"{}\"", escape(v)))
                    .collect::<Vec<_>>()
                    .join(",");
                let line = if labels.is_empty() {
                    format!("{} {}", f.name, sm.value)
                } else {
                    format!("{}{{{labels}}} {}", f.name, sm.value)
                };
                (key, line)
            })
            .collect();
        lines.sort_by(|a, b| {
            a.0.iter()
                .map(String::as_bytes)
                .cmp(b.0.iter().map(String::as_bytes))
        });
        let _ = writeln!(out, "# HELP {} {}", f.name, f.help);
        let _ = writeln!(out, "# TYPE {} gauge", f.name);
        for (_, line) in lines {
            let _ = writeln!(out, "{line}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use crate::docs::{decode, parse_time, Check};

    fn status_case(name: &str) -> Status {
        let path = format!(
            "{}/testdata/contract/status/v1/status_vectors.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let root: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let case = root["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("no case {name}"));
        let bytes = serde_json::to_vec(&case["doc"]).unwrap();
        decode::<Status>(&bytes, parse_time("2026-04-20T09:00:12Z").unwrap()).unwrap()
    }

    fn golden(file: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/testdata/contract/metrics/v1/{file}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    /// Every sample line carries `server="primary"` in label-name order,
    /// and removing that pair gives the golden back.
    fn check_server_label(s: &Status, want: &str) {
        let with = render_metrics(s, true);
        let mut stripped = String::new();
        for line in with.lines() {
            if line.starts_with('#') {
                stripped.push_str(line);
            } else {
                assert!(line.contains("server=\"primary\""), "{line}");
                let (name_labels, _) = line.split_once(' ').unwrap();
                if let Some((_, labels)) = name_labels.split_once('{') {
                    let names: Vec<&str> = labels
                        .trim_end_matches('}')
                        .split(',')
                        .map(|kv| kv.split_once('=').unwrap().0)
                        .collect();
                    let mut sorted = names.clone();
                    sorted.sort_unstable();
                    assert_eq!(names, sorted, "{line}");
                }
                let l = line
                    .replace("{server=\"primary\"}", "")
                    .replace(",server=\"primary\"", "")
                    .replace("server=\"primary\",", "");
                stripped.push_str(&l);
            }
            stripped.push('\n');
        }
        assert_eq!(stripped, want);
        assert!(with.ends_with('\n') && !with.ends_with("\n\n"));
    }

    #[test]
    fn metrics_match_contract_golden() {
        let s = status_case("full: primary, every nullable field set but maintenance");
        let want = golden("metrics_golden.prom");
        assert_eq!(render_metrics(&s, false), want);
        check_server_label(&s, &want);
    }

    #[test]
    fn metrics_match_contract_golden_none() {
        let s = status_case("settings source none (never any valid settings)");
        let want = golden("metrics_golden_none.prom");
        assert_eq!(render_metrics(&s, false), want);
        check_server_label(&s, &want);
    }

    /// §21.18: a newer writer's values are rendered raw, and a severity this
    /// reader doesn't know counts as a warning, never as ok.
    #[test]
    fn metrics_render_unknown_values() {
        let mut s = status_case("full: primary, every nullable field set but maintenance");
        fn open<T>(v: &str) -> Open<T> {
            Open::Unknown(v.to_owned())
        }
        s.checks[1].severity = open("info");
        s.checks.push(Check {
            id: open("raid"),
            severity: Open::Known(Severity::Ok),
            text: "ok".to_owned(),
            value: None,
        });
        s.kernel.groups[0].category = open("gpu_error");
        s.kernel.groups[0].severity = open("fatal");
        let out = render_metrics(&s, false);
        assert!(
            out.contains("portcullis_host_check_severity{check=\"disk_root\"} 2\n"),
            "{out}"
        );
        assert!(
            out.contains("portcullis_host_check_severity{check=\"raid\"} 0\n"),
            "{out}"
        );
        assert!(
            out.contains("category=\"gpu_error\",severity=\"fatal\"}"),
            "{out}"
        );
    }

    #[test]
    fn metrics_label_values_escaped() {
        assert_eq!(escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
