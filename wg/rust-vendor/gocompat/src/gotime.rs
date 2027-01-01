//! gotime — Go's `time` (Go 1.27.4) as enroll uses it: `ParseDuration`
//! (`src/time/format.go:1634`), `Parse` with `RFC3339` / `RFC3339Nano`
//! (the fast path `parseRFC3339`, `format_rfc3339.go:90`, then the general
//! `parse`, `format.go:1051`, for what the fast path refuses) and `Format`
//! in UTC with the layouts enroll formats (`RFC3339`, `RFC3339Nano`,
//! `"20060102"`, `"2006-01-02 15:04 MST"`), over the whole int64 second
//! range with Go's wrapping arithmetic (`time.go`); and `IsZero` (mcp-gate's
//! log port, pinned with its parse / round-up / format chain by the
//! `time_mcp` vector).

use std::fmt;

const SECONDS_PER_DAY: u64 = 86_400;
const MARCH_THRU_DECEMBER: u32 = 31 + 30 + 31 + 30 + 31 + 31 + 30 + 31 + 30 + 31;
/// Go `absoluteYears` (time.go:550).
const ABSOLUTE_YEARS: u64 = 292_277_022_400;
/// Go `absoluteToUnix` (time.go:563), evaluated by Go 1.27.4.
const ABSOLUTE_TO_UNIX: i64 = -9_223_372_028_741_760_000;
/// Go `unixToAbsolute` (time.go:564), evaluated by Go 1.27.4.
const UNIX_TO_ABSOLUTE: i64 = 9_223_372_028_741_760_000;
/// Go's zero `Time` (0001-01-01T00:00:00Z) in Unix seconds:
/// `-unixToInternal` (Go 1.27.5 time.go:560).
const ZERO_TIME_UNIX: i64 = -62_135_596_800;

/// A Go `time.Time` reduced to what enroll reads: the instant (Unix
/// seconds and nanoseconds) and the zone offset `Zone()` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Time {
    /// Seconds since 1970-01-01 UTC.
    pub unix: i64,
    /// Nanoseconds within the second, 0..=999_999_999.
    pub nsec: u32,
    /// The zone offset in seconds east of UTC (0 for `Z`).
    pub offset: i32,
}

impl Time {
    /// Go `time.Unix(sec, nsec)` (time.go:1655) in UTC; nsec outside
    /// [0, 1e9) is normalised into sec.
    pub fn from_unix(sec: i64, nsec: i64) -> Time {
        let (mut sec, mut nsec) = (sec, nsec);
        if !(0..1_000_000_000).contains(&nsec) {
            let n = nsec.wrapping_div(1_000_000_000);
            sec = sec.wrapping_add(n);
            nsec = nsec.wrapping_sub(n.wrapping_mul(1_000_000_000));
            if nsec < 0 {
                nsec = nsec.wrapping_add(1_000_000_000);
                sec = sec.wrapping_sub(1);
            }
        }
        Time {
            unix: sec,
            nsec: u32::try_from(nsec).unwrap_or(0),
            offset: 0,
        }
    }

    /// A `SystemTime` as a UTC `Time` (before the epoch included).
    pub fn from_system_time(t: std::time::SystemTime) -> Time {
        match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => Time::from_unix(
                i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                i64::from(d.subsec_nanos()),
            ),
            Err(e) => {
                let d = e.duration();
                Time::from_unix(
                    0i64.saturating_sub_unsigned(d.as_secs()),
                    0i64.saturating_sub(i64::from(d.subsec_nanos())),
                )
            }
        }
    }

    /// Go `t.IsZero()` (Go 1.27.5 time.go:262): the instant is January 1, year 1,
    /// 00:00:00 UTC, whatever the zone (mcp-gate's log port refuses such a
    /// `from`). Pinned by mcp-gate's `time_mcp` vector.
    pub fn is_zero(self) -> bool {
        self.unix == ZERO_TIME_UNIX && self.nsec == 0
    }

    /// Go's zero `Time` (`time.Time{}`, 0001-01-01T00:00:00Z).
    pub const ZERO: Time = Time {
        unix: ZERO_TIME_UNIX,
        nsec: 0,
        offset: 0,
    };

    /// Go `t.UnixNano()` (time.go:1250): Unix seconds × 1e9 + the
    /// nanoseconds, wrapping outside the int64 range as Go's does.
    pub fn unix_nano(self) -> i64 {
        self.unix
            .wrapping_mul(1_000_000_000)
            .wrapping_add(i64::from(self.nsec))
    }

    /// mcp-gate's accesslog.Read rounding of a `from` up to the next whole
    /// second: `if t.Nanosecond() != 0 { t = t.Truncate(time.Second).
    /// Add(time.Second) }` (read.go:226). `Truncate(time.Second)` clears
    /// the nanoseconds (Go's zero time is a whole second, so the absolute
    /// rounding is the Unix one), `Add` moves one second on; the zone stays.
    /// Pinned by mcp-gate's `time_mcp` vector.
    pub fn round_up_to_second(self) -> Time {
        if self.nsec == 0 {
            return self;
        }
        Time {
            unix: self.unix.wrapping_add(1),
            nsec: 0,
            offset: self.offset,
        }
    }

    /// Go `t.Before(u)` on the instants.
    pub fn before(self, u: Time) -> bool {
        (self.unix, self.nsec) < (u.unix, u.nsec)
    }

    /// Go `t.After(u)` on the instants.
    pub fn after(self, u: Time) -> bool {
        (self.unix, self.nsec) > (u.unix, u.nsec)
    }
}

// ------------------------------------------------------------ calendar

/// The absolute seconds of t in UTC (`locabs`, time.go:789).
fn abs_utc(t: Time) -> u64 {
    t.unix.wrapping_add(UNIX_TO_ABSOLUTE).cast_unsigned()
}

/// Go's uint32(x) of a uint64: the low 32 bits.
fn low32(x: u64) -> u32 {
    let [a, b, c, d, ..] = x.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

/// Go `absDays.split` (time.go:643): (century, cyear, ayday).
fn split_days(days: u64) -> (u64, u32, u32) {
    let d = days.wrapping_mul(4).wrapping_add(3);
    let century = d / 146_097;
    let cd = u32::try_from(d % 146_097).unwrap_or(0) | 3;
    let prod = 2_939_745u64.wrapping_mul(u64::from(cd));
    let hi = u32::try_from(prod >> 32).unwrap_or(0);
    let lo = low32(prod);
    (century, hi, lo / 2_939_745 / 4)
}

/// Go `absDays.date` (time.go:747): (year, month, day).
fn date(days: u64) -> (i64, i64, i64) {
    let (century, cyear, ayday) = split_days(days);
    // absYday.split (time.go:681)
    let d = 2141u32.wrapping_mul(ayday).wrapping_add(197_913);
    let amonth = i64::from(d >> 16);
    let mday = 1i64.wrapping_add(i64::from((d & 0xFFFF) / 2141));
    let jan_feb = i64::from(ayday >= MARCH_THRU_DECEMBER);
    let year = (century
        .wrapping_mul(100)
        .wrapping_sub(ABSOLUTE_YEARS)
        .cast_signed())
    .wrapping_add(i64::from(cyear))
    .wrapping_add(jan_feb);
    let month = amonth.wrapping_sub(jan_feb.wrapping_mul(12));
    (year, month, mday)
}

/// Go `absSeconds.clock` (time.go:875).
fn clock(abs: u64) -> (u64, u64, u64) {
    let sec = abs % SECONDS_PER_DAY;
    (sec / 3600, sec % 3600 / 60, sec % 60)
}

/// Go `isLeap` (time.go:1686).
fn is_leap(year: i64) -> bool {
    let mask = if year.wrapping_rem(25) != 0 { 3 } else { 0xf };
    year & mask == 0
}

/// Go `daysIn` (time.go:1289).
pub(crate) fn days_in(m: i64, year: i64) -> i64 {
    if m == 2 {
        return if is_leap(year) { 29 } else { 28 };
    }
    30i64.wrapping_add(m.wrapping_add(m >> 3) & 1)
}

/// Go `dateToAbsDays` (time.go:599).
fn date_to_abs_days(year: i64, month: i64, day: i64) -> u64 {
    let mut amonth = low32(month.cast_unsigned());
    let jan_feb: u32 = u32::from(amonth < 3);
    amonth = amonth.wrapping_add(jan_feb.wrapping_mul(12));
    let y = year
        .cast_unsigned()
        .wrapping_sub(u64::from(jan_feb))
        .wrapping_add(ABSOLUTE_YEARS);
    let ayday = 979u32.wrapping_mul(amonth).wrapping_sub(2919) >> 5;
    let century = y / 100;
    let cyear = low32(y % 100);
    let cday = 1461u32.wrapping_mul(cyear) / 4;
    let centurydays = 146_097u64.wrapping_mul(century) / 4;
    centurydays.wrapping_add(
        (i64::from(cday.wrapping_add(ayday)))
            .wrapping_add(day)
            .wrapping_sub(1)
            .cast_unsigned(),
    )
}

/// Go `Date(year, month, day, hour, min, sec, nsec, UTC)` (time.go:1734)
/// for in-range fields (all the parser produces): the Unix seconds.
pub(crate) fn date_unix(year: i64, month: i64, day: i64, hour: i64, min: i64, sec: i64) -> i64 {
    (date_to_abs_days(year, month, day).cast_signed())
        .wrapping_mul(86_400)
        .wrapping_add(
            hour.wrapping_mul(3600)
                .wrapping_add(min.wrapping_mul(60))
                .wrapping_add(sec),
        )
        .wrapping_add(ABSOLUTE_TO_UNIX)
}

// ------------------------------------------------------------ format

/// Go `appendInt` (format.go:418).
fn append_int(b: &mut String, x: i64, width: usize) {
    if x < 0 {
        b.push('-');
    }
    let digits = x.unsigned_abs().to_string();
    for _ in digits.len()..width {
        b.push('0');
    }
    b.push_str(&digits);
}

/// Go `appendNano` with `stdFracSecond9`, 9 digits (format.go:512).
fn append_nano9(b: &mut String, nanosec: u32) {
    if nanosec == 0 {
        return;
    }
    let mut s = format!(".{nanosec:09}");
    while s.ends_with('0') {
        s.pop();
    }
    if s != "." {
        b.push_str(&s);
    }
}

fn ymd(t: Time) -> (i64, i64, i64) {
    date(abs_utc(t) / SECONDS_PER_DAY)
}

/// Go `appendFormatRFC3339` (format_rfc3339.go:19) in UTC.
fn rfc3339(t: Time, nanos: bool) -> String {
    let (year, month, day) = ymd(t);
    let (hour, min, sec) = clock(abs_utc(t));
    let mut b = String::with_capacity(35);
    append_int(&mut b, year, 4);
    b.push('-');
    append_int(&mut b, month, 2);
    b.push('-');
    append_int(&mut b, day, 2);
    b.push('T');
    for (i, v) in [hour, min, sec].into_iter().enumerate() {
        if i > 0 {
            b.push(':');
        }
        append_int(&mut b, i64::try_from(v).unwrap_or(0), 2);
    }
    if nanos {
        append_nano9(&mut b, t.nsec);
    }
    b.push('Z');
    b
}

/// Go `t.UTC().Format(time.RFC3339)`.
pub fn format_rfc3339(t: Time) -> String {
    rfc3339(t, false)
}

/// Go `t.UTC().Format(time.RFC3339Nano)`.
pub fn format_rfc3339_nano(t: Time) -> String {
    rfc3339(t, true)
}

/// Go `t.UTC().Format("20060102")` (`appendFormat`, format.go:667).
pub fn format_20060102(t: Time) -> String {
    let (year, month, day) = ymd(t);
    let mut b = String::with_capacity(8);
    append_int(&mut b, year, 4);
    append_int(&mut b, month, 2);
    append_int(&mut b, day, 2);
    b
}

/// Go `t.UTC().Format("2006-01-02 15:04 MST")`: the zone name of UTC is
/// `UTC`.
pub fn format_2006_01_02_15_04_mst(t: Time) -> String {
    let (year, month, day) = ymd(t);
    let (hour, min, _) = clock(abs_utc(t));
    let mut b = String::with_capacity(20);
    append_int(&mut b, year, 4);
    b.push('-');
    append_int(&mut b, month, 2);
    b.push('-');
    append_int(&mut b, day, 2);
    b.push(' ');
    append_int(&mut b, i64::try_from(hour).unwrap_or(0), 2);
    b.push(':');
    append_int(&mut b, i64::try_from(min).unwrap_or(0), 2);
    b.push_str(" UTC");
    b
}

// ------------------------------------------------------------ quote

/// Go `time.quote` (format.go:865): non-ASCII and control bytes as `\xNN`
/// (a valid U+FFFD's three bytes too), `"` and `\` backslashed.
pub fn quote(s: &[u8]) -> String {
    let mut buf = String::with_capacity(s.len().saturating_add(2));
    buf.push('"');
    for (i, c) in crate::utf8::runes(s) {
        if u32::from(c) >= 0x80 || u32::from(c) < 0x20 {
            let width = if c == crate::utf8::RUNE_ERROR {
                if i.checked_add(2).is_some_and(|e| e < s.len())
                    && s.get(i..i.saturating_add(3)) == Some(b"\xef\xbf\xbd".as_slice())
                {
                    3
                } else {
                    1
                }
            } else {
                c.len_utf8()
            };
            for b in s.get(i..i.saturating_add(width)).unwrap_or_default() {
                buf.push_str(&format!("\\x{b:02x}"));
            }
        } else {
            if c == '"' || c == '\\' {
                buf.push('\\');
            }
            buf.push(c);
        }
    }
    buf.push('"');
    buf
}

// ------------------------------------------------------------ duration

/// Go `parseDurationError` (format.go:1608): `time: <message> <quote(value)>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurationError {
    message: String,
    value: Vec<u8>,
}

impl fmt::Display for DurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "time: {} {}", self.message, quote(&self.value))
    }
}

impl std::error::Error for DurationError {}

const BIT63: u64 = 1 << 63;

/// Go `leadingInt` (format.go:1557).
fn leading_int(s: &[u8]) -> Option<(u64, &[u8])> {
    let mut x: u64 = 0;
    let mut i = 0usize;
    for &c in s {
        if !c.is_ascii_digit() {
            break;
        }
        if x > BIT63 / 10 {
            // overflow
            return None;
        }
        x = x
            .wrapping_mul(10)
            .wrapping_add(u64::from(c.wrapping_sub(b'0')));
        if x > BIT63 {
            // overflow
            return None;
        }
        i = i.saturating_add(1);
    }
    Some((x, s.get(i..).unwrap_or_default()))
}

/// Go `leadingFraction` (format.go:1580).
fn leading_fraction(s: &[u8]) -> (u64, f64, &[u8]) {
    let mut i = 0usize;
    let mut scale = 1f64;
    let mut overflow = false;
    let mut x: u64 = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            break;
        }
        i = i.saturating_add(1);
        if overflow {
            continue;
        }
        if x > (BIT63 - 1) / 10 {
            // It's possible for overflow to give a positive number, so take care.
            overflow = true;
            continue;
        }
        let y = x
            .wrapping_mul(10)
            .wrapping_add(u64::from(c.wrapping_sub(b'0')));
        if y > BIT63 {
            overflow = true;
            continue;
        }
        x = y;
        scale *= 10.0;
    }
    (x, scale, s.get(i..).unwrap_or_default())
}

/// Go `unitMap` (format.go:1618).
fn unit(u: &[u8]) -> Option<u64> {
    const MICRO_SIGN: &[u8] = "µs".as_bytes(); // U+00B5 = micro symbol
    const MU: &[u8] = "μs".as_bytes(); // U+03BC = Greek letter mu
    Some(match u {
        b"ns" => 1,
        b"us" | MICRO_SIGN | MU => 1_000,
        b"ms" => 1_000_000,
        b"s" => 1_000_000_000,
        b"m" => 60_000_000_000,
        b"h" => 3_600_000_000_000,
        _ => return None,
    })
}

/// Go `time.ParseDuration` (format.go:1634): the duration in nanoseconds.
pub fn parse_duration(orig: &[u8]) -> Result<i64, DurationError> {
    let err = |message: &str| DurationError {
        message: message.to_owned(),
        value: orig.to_vec(),
    };
    // [-+]?([0-9]*(\.[0-9]*)?[a-z]+)+
    let mut s = orig;
    let mut d: u64 = 0;
    let mut neg = false;
    // Consume [-+]?
    if let Some(&c) = s.first() {
        if c == b'-' || c == b'+' {
            neg = c == b'-';
            s = s.get(1..).unwrap_or_default();
        }
    }
    // Special case: if all that is left is "0", this is zero.
    if s == b"0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(err("invalid duration"));
    }
    while let Some(&c0) = s.first() {
        // The next character must be [0-9.]
        if !(c0 == b'.' || c0.is_ascii_digit()) {
            return Err(err("invalid duration"));
        }
        // Consume [0-9]*
        let pl = s.len();
        let Some((mut v, rest)) = leading_int(s) else {
            return Err(err("invalid duration"));
        };
        s = rest;
        let pre = pl != s.len(); // whether we consumed anything before a period

        // Consume (\.[0-9]*)?
        let mut post = false;
        let (mut f, mut scale) = (0u64, 1f64);
        if s.first() == Some(&b'.') {
            s = s.get(1..).unwrap_or_default();
            let pl = s.len();
            let (ff, sc, rest) = leading_fraction(s);
            (f, scale, s) = (ff, sc, rest);
            post = pl != s.len();
        }
        if !pre && !post {
            // no digits (e.g. ".s" or "-.s")
            return Err(err("invalid duration"));
        }

        // Consume unit.
        let i = s
            .iter()
            .position(|&c| c == b'.' || c.is_ascii_digit())
            .unwrap_or(s.len());
        if i == 0 {
            return Err(err("missing unit in duration"));
        }
        let (u, rest) = s.split_at(i);
        s = rest;
        let Some(unit) = unit(u) else {
            return Err(err(&format!("unknown unit {} in duration", quote(u))));
        };
        if v > BIT63.checked_div(unit).unwrap_or(0) {
            // overflow
            return Err(err("invalid duration"));
        }
        v = v.wrapping_mul(unit);
        if f > 0 {
            // float64 is needed to be nanosecond accurate for fractions of hours.
            // v >= 0 && (f*unit/scale) <= 3.6e+12 (ns/h, h is the largest unit)
            // Go's float64(f) / float64(unit) (round to nearest) and uint64(…)
            // (truncation toward zero; in range per the bound above): `as`
            // is exactly those conversions, and std has no other u64 <-> f64.
            #[allow(
                clippy::as_conversions,
                reason = "Go's float64(uint64) and uint64(float64): std has no From for them"
            )]
            let frac = (f as f64 * (unit as f64 / scale)) as u64;
            v = v.wrapping_add(frac);
            if v > BIT63 {
                // overflow
                return Err(err("invalid duration"));
            }
        }
        // Go's uint64 addition wraps (2^63 + 2^63 = 0).
        d = d.wrapping_add(v);
        if d > BIT63 {
            return Err(err("invalid duration"));
        }
    }
    if neg {
        return Ok(d.cast_signed().wrapping_neg());
    }
    if d > BIT63 - 1 {
        return Err(err("invalid duration"));
    }
    Ok(d.cast_signed())
}

// ------------------------------------------------------------ parse

/// The two layouts enroll parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// `time.RFC3339` = `2006-01-02T15:04:05Z07:00`
    Rfc3339,
    /// `time.RFC3339Nano` = `2006-01-02T15:04:05.999999999Z07:00`
    Rfc3339Nano,
}

impl Layout {
    fn text(self) -> &'static str {
        match self {
            Layout::Rfc3339 => "2006-01-02T15:04:05Z07:00",
            Layout::Rfc3339Nano => "2006-01-02T15:04:05.999999999Z07:00",
        }
    }

    /// The layout's `nextStdChunk` sequence (format.go:203): (prefix, std,
    /// the std's own text).
    fn chunks(self) -> &'static [(&'static str, Std, &'static str)] {
        const RFC: &[(&str, Std, &str)] = &[
            ("", Std::LongYear, "2006"),
            ("-", Std::ZeroMonth, "01"),
            ("-", Std::ZeroDay, "02"),
            ("T", Std::Hour, "15"),
            (":", Std::ZeroMinute, "04"),
            (":", Std::ZeroSecond, "05"),
            ("", Std::Iso8601ColonTz, "Z07:00"),
            ("", Std::End, ""),
        ];
        const NANO: &[(&str, Std, &str)] = &[
            ("", Std::LongYear, "2006"),
            ("-", Std::ZeroMonth, "01"),
            ("-", Std::ZeroDay, "02"),
            ("T", Std::Hour, "15"),
            (":", Std::ZeroMinute, "04"),
            (":", Std::ZeroSecond, "05"),
            ("", Std::FracSecond9, ".999999999"),
            ("", Std::Iso8601ColonTz, "Z07:00"),
            ("", Std::End, ""),
        ];
        match self {
            Layout::Rfc3339 => RFC,
            Layout::Rfc3339Nano => NANO,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Std {
    End,
    LongYear,
    ZeroMonth,
    ZeroDay,
    Hour,
    ZeroMinute,
    ZeroSecond,
    FracSecond9,
    Iso8601ColonTz,
}

/// Go `fmtFrac` (time.go:1034): the fraction of v/10**prec into the
/// front of `out` (built backwards), trailing zeros and a bare "." left
/// out; v/10**prec.
fn fmt_frac(out: &mut Vec<u8>, mut v: u64, prec: u32) -> u64 {
    let mut print = false;
    for _ in 0..prec {
        let digit = v % 10;
        print = print || digit != 0;
        if print {
            out.push(b'0'.saturating_add(u8::try_from(digit).unwrap_or(0)));
        }
        v /= 10;
    }
    if print {
        out.push(b'.');
    }
    v
}

/// Go `fmtInt` (time.go:1056), backwards.
fn fmt_int(out: &mut Vec<u8>, mut v: u64) {
    if v == 0 {
        out.push(b'0');
    }
    while v > 0 {
        out.push(b'0'.saturating_add(u8::try_from(v % 10).unwrap_or(0)));
        v /= 10;
    }
}

/// Go `time.Duration.String` (time.go:947, `format` :957) of `d`
/// nanoseconds: "72h3m0.5s", "1.5ms", "2µs", "0s".
pub fn duration_string(d: i64) -> String {
    // Built backwards, then reversed ("µ" pushed as its bytes reversed).
    let mut out: Vec<u8> = Vec::with_capacity(32);
    let mut u = d.unsigned_abs();
    if u == 0 {
        return "0s".to_string();
    }
    if u < 1_000_000_000 {
        // Special case: if duration is smaller than a second,
        // use smaller units, like 1.2ms
        out.push(b's');
        let prec = if u < 1_000 {
            // print nanoseconds
            out.push(b'n');
            0
        } else if u < 1_000_000 {
            // print microseconds: U+00B5 'µ' micro sign == 0xC2 0xB5
            out.extend_from_slice(&[0xb5, 0xc2]);
            3
        } else {
            // print milliseconds
            out.push(b'm');
            6
        };
        u = fmt_frac(&mut out, u, prec);
        fmt_int(&mut out, u);
    } else {
        out.push(b's');
        u = fmt_frac(&mut out, u, 9);
        // u is now integer seconds
        fmt_int(&mut out, u % 60);
        u /= 60;
        // u is now integer minutes
        if u > 0 {
            out.push(b'm');
            fmt_int(&mut out, u % 60);
            u /= 60;
            // u is now integer hours
            // Stop at hours because days can be different lengths.
            if u > 0 {
                out.push(b'h');
                fmt_int(&mut out, u);
            }
        }
    }
    if d < 0 {
        out.push(b'-');
    }
    out.reverse();
    String::from_utf8_lossy(&out).into_owned()
}

/// Go `lessThanHalf` (time.go:1121), on the uint64 values (wrapping).
fn less_than_half(x: i64, y: i64) -> bool {
    let (x, y) = (x.cast_unsigned(), y.cast_unsigned());
    x.wrapping_add(x) < y
}

/// Go `time.Duration.Round` (time.go:1131): `d` rounded to the nearest
/// multiple of `m` (halfway away from zero); `m` ≤ 0 gives `d`, an
/// overflow the minimum / maximum duration.
pub fn round(d: i64, m: i64) -> i64 {
    if m <= 0 {
        return d;
    }
    // m > 0, so the remainder never overflows (checked_rem is None only
    // for m = 0 or MIN % -1).
    let mut r = d.checked_rem(m).unwrap_or(0);
    if d < 0 {
        r = r.wrapping_neg();
        if less_than_half(r, m) {
            return d.wrapping_add(r);
        }
        let d1 = d.wrapping_sub(m).wrapping_add(r);
        if d1 < d {
            return d1;
        }
        return i64::MIN; // overflow
    }
    if less_than_half(r, m) {
        return d.wrapping_sub(r);
    }
    let d1 = d.wrapping_add(m).wrapping_sub(r);
    if d1 > d {
        return d1;
    }
    i64::MAX // overflow
}

/// Go `time.ParseError` (format.go:841).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    layout: &'static str,
    value: Vec<u8>,
    layout_elem: &'static str,
    value_elem: Vec<u8>,
    message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            return write!(
                f,
                "parsing time {} as {}: cannot parse {} as {}",
                quote(&self.value),
                quote(self.layout.as_bytes()),
                quote(&self.value_elem),
                quote(self.layout_elem.as_bytes())
            );
        }
        write!(f, "parsing time {}{}", quote(&self.value), self.message)
    }
}

impl std::error::Error for ParseError {}

fn is_digit(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(u8::is_ascii_digit)
}

fn digit(s: &[u8], i: usize) -> i64 {
    i64::from(s.get(i).copied().unwrap_or(b'0').wrapping_sub(b'0'))
}

/// Go `parseNanoseconds` (format.go:1529) for a value whose bytes 1..n
/// are digits (both callers check): the nanoseconds.
fn parse_nanoseconds(value: &[u8], nbytes: usize) -> i64 {
    let nbytes = nbytes.min(10);
    let mut ns: i64 = 0;
    for i in 1..nbytes {
        ns = ns.wrapping_mul(10).wrapping_add(digit(value, i));
    }
    // Scale by the number of missing digits in the format, maximum length 10.
    for _ in nbytes..10 {
        ns = ns.wrapping_mul(10);
    }
    ns
}

/// Go `parseRFC3339` (format_rfc3339.go:90): None where Go returns false.
fn parse_rfc3339_fast(s: &[u8]) -> Option<Time> {
    // parseUint parses s as an unsigned decimal integer and verifies that
    // it is within some range; if it is invalid or out-of-range, ok is
    // false and the min value is returned.
    let ok = std::cell::Cell::new(true);
    let parse_uint = |s: &[u8], min: i64, max: i64| -> i64 {
        let mut x: i64 = 0;
        for &c in s {
            if !c.is_ascii_digit() {
                ok.set(false);
                return min;
            }
            x = x
                .wrapping_mul(10)
                .wrapping_add(i64::from(c.wrapping_sub(b'0')));
        }
        if x < min || max < x {
            ok.set(false);
            return min;
        }
        x
    };
    // Parse the date and time.
    if s.len() < 19 {
        return None;
    }
    let g = |a: usize, b: usize| s.get(a..b).unwrap_or_default();
    let year = parse_uint(g(0, 4), 0, 9999);
    let month = parse_uint(g(5, 7), 1, 12);
    let day = parse_uint(g(8, 10), 1, days_in(month, year));
    let hour = parse_uint(g(11, 13), 0, 23);
    let min = parse_uint(g(14, 16), 0, 59);
    let sec = parse_uint(g(17, 19), 0, 59);
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    if !ok.get()
        || !(at(4) == b'-' && at(7) == b'-' && at(10) == b'T' && at(13) == b':' && at(16) == b':')
    {
        return None;
    }
    let mut s = s.get(19..).unwrap_or_default();

    // Parse the fractional second.
    let mut nsec = 0;
    if s.len() >= 2 && s.first() == Some(&b'.') && is_digit(s, 1) {
        let mut n = 2usize;
        while is_digit(s, n) {
            n = n.saturating_add(1);
        }
        nsec = parse_nanoseconds(s, n);
        s = s.get(n..).unwrap_or_default();
    }

    // Parse the time zone.
    let mut unix = date_unix(year, month, day, hour, min, sec);
    let mut offset = 0i64;
    if s != b"Z" {
        if s.len() != 6 {
            return None;
        }
        let hr = parse_uint(s.get(1..3).unwrap_or_default(), 0, 23);
        let mm = parse_uint(s.get(4..6).unwrap_or_default(), 0, 59);
        let s0 = s.first().copied().unwrap_or(0);
        if !ok.get() || !((s0 == b'-' || s0 == b'+') && s.get(3) == Some(&b':')) {
            return None;
        }
        offset = hr.wrapping_mul(60).wrapping_add(mm).wrapping_mul(60);
        if s0 == b'-' {
            offset = offset.wrapping_neg();
        }
        unix = unix.wrapping_sub(offset);
    }
    Some(Time {
        unix,
        nsec: u32::try_from(nsec).unwrap_or(0),
        offset: i32::try_from(offset).unwrap_or(0),
    })
}

/// Go `getnum` (format.go:926): (value, rest), None for errBad.
fn getnum(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    if !is_digit(s, 0) {
        return None;
    }
    if !is_digit(s, 1) {
        if fixed {
            return None;
        }
        return Some((digit(s, 0), s.get(1..).unwrap_or_default()));
    }
    Some((
        digit(s, 0).wrapping_mul(10).wrapping_add(digit(s, 1)),
        s.get(2..).unwrap_or_default(),
    ))
}

/// Go `atoi` (format.go:471) on a 4-byte year starting with a digit.
fn atoi4(p: &[u8]) -> Option<i64> {
    let (q, rem) = leading_int(p)?;
    if !rem.is_empty() {
        return None;
    }
    i64::try_from(q).ok()
}

/// Go's general `parse(layout, value, UTC, Local)` (format.go:1051) for the
/// two RFC 3339 layouts.
fn parse_general(layout: Layout, avalue: &[u8]) -> Result<Time, ParseError> {
    let alayout = layout.text();
    let perr = |layout_elem: &'static str, value_elem: &[u8], message: String| ParseError {
        layout: alayout,
        value: avalue.to_vec(),
        layout_elem,
        value_elem: value_elem.to_vec(),
        message,
    };
    let (mut year, mut month, mut day) = (0i64, -1i64, -1i64);
    let (mut hour, mut min, mut sec, mut nsec) = (0i64, 0i64, 0i64, 0i64);
    let mut utc_zone = false;
    let mut zone_offset: i64 = -1;

    let chunks = layout.chunks();
    let mut value = avalue;
    for (ci, &(prefix, std, stdstr)) in chunks.iter().enumerate() {
        // skip(value, prefix): no spaces in these prefixes.
        match value.strip_prefix(prefix.as_bytes()) {
            Some(rest) => value = rest,
            None => return Err(perr(prefix, value, String::new())),
        }
        if std == Std::End {
            if !value.is_empty() {
                let msg = format!(": extra text: {}", quote(value));
                return Err(perr("", value, msg));
            }
            break;
        }
        let hold = value;
        let mut range_err: &str = "";
        let mut bad = false;
        match std {
            Std::End => {}
            Std::LongYear => {
                if value.len() < 4 || !is_digit(value, 0) {
                    bad = true;
                } else {
                    let (p, rest) = value.split_at(4);
                    value = rest;
                    match atoi4(p) {
                        Some(y) => year = y,
                        None => bad = true,
                    }
                }
            }
            Std::ZeroMonth | Std::ZeroDay | Std::Hour | Std::ZeroMinute => {
                match getnum(value, std != Std::Hour) {
                    Some((n, rest)) => {
                        value = rest;
                        match std {
                            Std::ZeroMonth => {
                                month = n;
                                if month <= 0 || 12 < month {
                                    range_err = "month";
                                }
                            }
                            Std::ZeroDay => day = n,
                            Std::Hour => {
                                hour = n;
                                if !(0..24).contains(&hour) {
                                    range_err = "hour";
                                }
                            }
                            _ => {
                                min = n;
                                if !(0..60).contains(&min) {
                                    range_err = "minute";
                                }
                            }
                        }
                    }
                    None => {
                        bad = true;
                        if std == Std::ZeroMonth {
                            month = 0;
                        }
                    }
                }
            }
            Std::ZeroSecond => match getnum(value, true) {
                None => bad = true,
                Some((n, rest)) => {
                    value = rest;
                    sec = n;
                    if !(0..60).contains(&sec) {
                        range_err = "second";
                    } else if value.len() >= 2
                        && matches!(value.first(), Some(b'.' | b','))
                        && is_digit(value, 1)
                    {
                        // A fractional second in the value: the layout's
                        // next chunk parses it if it is one, else here.
                        let next = chunks.get(ci.saturating_add(1)).map_or(Std::End, |c| c.1);
                        if next != Std::FracSecond9 {
                            let mut n = 2usize;
                            while is_digit(value, n) {
                                n = n.saturating_add(1);
                            }
                            nsec = parse_nanoseconds(value, n);
                            value = value.get(n..).unwrap_or_default();
                        }
                    }
                }
            },
            Std::FracSecond9 => {
                if value.len() >= 2
                    && matches!(value.first(), Some(b'.' | b','))
                    && is_digit(value, 1)
                {
                    // Take any number of digits, even more than asked for,
                    // because it is what the stdSecond case would do.
                    let mut i = 0usize;
                    while is_digit(value, i.saturating_add(1)) {
                        i = i.saturating_add(1);
                    }
                    nsec = parse_nanoseconds(value, i.saturating_add(1));
                    value = value.get(i.saturating_add(1)..).unwrap_or_default();
                }
            }
            Std::Iso8601ColonTz => {
                if value.first() == Some(&b'Z') {
                    value = value.get(1..).unwrap_or_default();
                    utc_zone = true;
                } else if value.len() < 6 || value.get(3) != Some(&b':') {
                    bad = true;
                } else {
                    let sign = value.first().copied().unwrap_or(0);
                    let hh = value.get(1..3).unwrap_or_default();
                    let mm_s = value.get(4..6).unwrap_or_default();
                    value = value.get(6..).unwrap_or_default();
                    let (mut hr, mut mm) = (0i64, 0i64);
                    match getnum(hh, true) {
                        None => bad = true,
                        Some((h, _)) => {
                            hr = h;
                            match getnum(mm_s, true) {
                                None => bad = true,
                                Some((m, _)) => mm = m,
                            }
                        }
                    }
                    // The range test use > rather than >=, as some people
                    // do write offsets of 24 hours or 60 minutes.
                    if hr > 24 {
                        range_err = "time zone offset hour";
                    }
                    if mm > 60 {
                        range_err = "time zone offset minute";
                    }
                    zone_offset = hr.wrapping_mul(60).wrapping_add(mm).wrapping_mul(60);
                    match sign {
                        b'+' => {}
                        b'-' => zone_offset = zone_offset.wrapping_neg(),
                        _ => bad = true,
                    }
                }
            }
        }
        if !range_err.is_empty() {
            return Err(perr(stdstr, value, format!(": {range_err} out of range")));
        }
        if bad {
            return Err(perr(stdstr, hold, String::new()));
        }
    }
    if month < 0 {
        month = 1;
    }
    if day < 0 {
        day = 1;
    }
    // Validate the day of the month.
    if day < 1 || day > days_in(month, year) {
        return Err(perr("", value, ": day out of range".to_owned()));
    }
    let mut unix = date_unix(year, month, day, hour, min, sec);
    let mut offset = 0;
    if !utc_zone && zone_offset != -1 {
        unix = unix.wrapping_sub(zone_offset);
        offset = zone_offset;
    }
    Ok(Time {
        unix,
        nsec: u32::try_from(nsec).unwrap_or(0),
        offset: i32::try_from(offset).unwrap_or(0),
    })
}

/// Go `time.Parse(layout, value)` (format.go:1026) for `RFC3339` /
/// `RFC3339Nano`: the fast path, else the general parser. The location Go
/// picks (Local when its offset matches, else a fixed zone) is not kept;
/// `offset` is what `Zone()` reports either way.
pub fn parse(layout: Layout, value: &[u8]) -> Result<Time, ParseError> {
    if let Some(t) = parse_rfc3339_fast(value) {
        return Ok(t);
    }
    parse_general(layout, value)
}

/// Go `time.Parse(time.RFC3339, value)`.
pub fn parse_rfc3339(value: &[u8]) -> Result<Time, ParseError> {
    parse(Layout::Rfc3339, value)
}

/// Go `time.Parse(time.RFC3339Nano, value)`.
pub fn parse_rfc3339_nano(value: &[u8]) -> Result<Time, ParseError> {
    parse(Layout::Rfc3339Nano, value)
}
