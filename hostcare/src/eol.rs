//! The shipped end-of-life table (contract §21.6 `os.eol_date`, check
//! `os_eol`). Offline: the dates are compiled in, one row per supported
//! release, each with the page it came from. A release past its date stays
//! in the table and reports `past`; only a release with no row is refused
//! (`distro.rs`). Refresh the rows at each release.

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};

use crate::distro::Distro;
pub use crate::docs::EolState;
use crate::docs::{parse_date, OsFamily};

/// `soon` when at most this long is left (90 days).
const SOON: SignedDuration = SignedDuration::from_hours(2160);

/// One supported release.
#[derive(Debug, Clone, Copy)]
pub struct Release {
    pub family: OsFamily,
    /// `VERSION_ID`; for the RHEL family its major number.
    pub version: &'static str,
    /// The last day it gets security updates, `YYYY-MM-DD`.
    pub eol: &'static str,
    /// §21.6 `os.next_step` once it is no longer `supported`.
    pub next_step: &'static str,
}

const fn row(
    family: OsFamily,
    version: &'static str,
    eol: &'static str,
    next_step: &'static str,
) -> Release {
    Release {
        family,
        version,
        eol,
        next_step,
    }
}

/// The table, grouped by family in the order the supported list prints.
pub const TABLE: &[Release] = &[
    // Debian: the end of LTS (its updates come through the same security
    // archive).
    // https://wiki.debian.org/LTS
    row(
        OsFamily::Debian,
        "12",
        "2028-06-30",
        "Upgrade to Debian 13 (not done by host care)",
    ),
    // https://wiki.debian.org/LTS
    row(
        OsFamily::Debian,
        "13",
        "2030-06-30",
        "Upgrade to Debian 14 (not done by host care)",
    ),
    // Ubuntu: the end of standard support.
    // https://documentation.ubuntu.com/release-notes/24.04/ ("until 31 May 2029")
    row(
        OsFamily::Ubuntu,
        "24.04",
        "2029-05-31",
        "Upgrade to Ubuntu 26.04 (not done by host care)",
    ),
    // The pages give the month (May 2031: https://ubuntu.com/about/release-cycle);
    // the day is Ubuntu's distro-info-data:
    // https://salsa.debian.org/debian/distro-info-data/-/raw/main/ubuntu.csv
    row(
        OsFamily::Ubuntu,
        "26.04",
        "2031-05-29",
        "Upgrade to Ubuntu 28.04 (not done by host care)",
    ),
    // Fedora: the two current releases, with the EOL dates Fedora's release
    // system (Bodhi) publishes.
    // https://bodhi.fedoraproject.org/releases/F44
    row(
        OsFamily::Fedora,
        "44",
        "2027-06-02",
        "Upgrade to Fedora 45 (not done by host care)",
    ),
    // https://bodhi.fedoraproject.org/releases/F45
    row(
        OsFamily::Fedora,
        "45",
        "2027-12-08",
        "Upgrade to Fedora 46 (not done by host care)",
    ),
    // RHEL, AlmaLinux, Rocky Linux: the end of RHEL's Maintenance Support.
    // https://access.redhat.com/product-life-cycles/api/v1/products?name=Red+Hat+Enterprise+Linux
    row(
        OsFamily::Rhel,
        "9",
        "2032-05-31",
        "Upgrade to RHEL, AlmaLinux or Rocky Linux 10 (not done by host care)",
    ),
    // https://access.redhat.com/product-life-cycles/api/v1/products?name=Red+Hat+Enterprise+Linux
    row(
        OsFamily::Rhel,
        "10",
        "2035-05-31",
        "Upgrade to RHEL, AlmaLinux or Rocky Linux 11 (not done by host care)",
    ),
];

/// A release's end of life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EolEntry {
    pub date: Date,
    pub next_step: &'static str,
}

/// The table's row for a family and a row version.
#[must_use]
pub fn lookup(family: OsFamily, version: &str) -> Option<&'static Release> {
    TABLE
        .iter()
        .find(|r| r.family == family && r.version == version)
}

/// The host's end of life; `None` (state `unknown`) when it has no row.
#[must_use]
pub fn eol(d: &Distro) -> Option<EolEntry> {
    let r = lookup(d.family, row_version(d.family, &d.version_id))?;
    Some(EolEntry {
        date: parse_date(r.eol)?,
        next_step: r.next_step,
    })
}

/// The `version` column for a `VERSION_ID`: the RHEL family's rows are by
/// major number (`9.5` is `9`, when the minor is all digits; otherwise the
/// whole string, which has no row).
#[must_use]
pub fn row_version(family: OsFamily, version_id: &str) -> &str {
    let digits = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
    match (family, version_id.split_once('.')) {
        (OsFamily::Rhel, Some((major, minor))) if digits(minor) => major,
        _ => version_id,
    }
}

/// `past` after the date (UTC), `soon` with 90 days or less left.
#[must_use]
pub fn eol_state(e: EolEntry, now: Timestamp) -> EolState {
    let today = TimeZone::UTC.to_datetime(now).date();
    if today > e.date {
        EolState::Past
    } else if today.duration_until(e.date) <= SOON {
        EolState::Soon
    } else {
        EolState::Supported
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// The day the dates were read from their pages.
    const CHECKED: &str = "2026-12-28";

    fn at(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn entry(date: &str) -> EolEntry {
        EolEntry {
            date: parse_date(date).unwrap(),
            next_step: "x",
        }
    }

    #[test]
    fn eol_soon_at_89_days() {
        // 2027-06-02 minus 89 days is 2027-03-05.
        let e = entry("2027-06-02");
        assert_eq!(eol_state(e, at("2027-03-05T12:00:00Z")), EolState::Soon);
    }

    #[test]
    fn eol_state_boundaries() {
        let e = entry("2027-06-02");
        // 91 days left, then 90.
        assert_eq!(
            eol_state(e, at("2027-03-03T23:59:59Z")),
            EolState::Supported
        );
        assert_eq!(eol_state(e, at("2027-03-04T00:00:00Z")), EolState::Soon);
        // The date itself is still served.
        assert_eq!(eol_state(e, at("2027-06-02T23:59:59Z")), EolState::Soon);
        assert_eq!(eol_state(e, at("2027-06-03T00:00:00Z")), EolState::Past);
    }

    #[test]
    fn table_has_two_fedora_current() {
        let checked = at(&format!("{CHECKED}T00:00:00Z"));
        let current: Vec<&str> = TABLE
            .iter()
            .filter(|r| r.family == OsFamily::Fedora)
            .filter(|r| eol_state(entry(r.eol), checked) != EolState::Past)
            .map(|r| r.version)
            .collect();
        assert_eq!(current, ["44", "45"]);
    }

    #[test]
    fn table_dates_parse() {
        assert_eq!(TABLE.len(), 8);
        for r in TABLE {
            assert!(parse_date(r.eol).is_some(), "{} {}", r.family, r.version);
            assert!(!r.next_step.is_empty() && r.next_step.chars().count() <= 200);
            // One row per release.
            let rows = TABLE
                .iter()
                .filter(|o| o.family == r.family && o.version == r.version);
            assert_eq!(rows.count(), 1);
        }
    }

    /// A reminder, on the real clock, to refresh the table: Fedora goes
    /// stale first (a new release has no row, so `enable` refuses it). The
    /// two newest Fedora rows are the current ones.
    #[test]
    fn table_newest_eol_in_future() {
        let mut fedora: Vec<&Release> = TABLE
            .iter()
            .filter(|r| r.family == OsFamily::Fedora)
            .collect();
        fedora.sort_by_key(|r| std::cmp::Reverse(r.version.parse::<u32>().ok()));
        let today = TimeZone::UTC.to_datetime(Timestamp::now()).date();
        for r in fedora.iter().take(2) {
            assert!(
                parse_date(r.eol).is_some_and(|d| d >= today),
                "refresh hostcare/src/eol.rs: Fedora {n} reached end of life on {date}; \
                 add the next release and move {n} to past",
                n = r.version,
                date = r.eol,
            );
        }
    }
}
