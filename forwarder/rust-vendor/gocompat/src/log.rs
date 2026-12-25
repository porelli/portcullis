//! log — Go's log.Printf formatting (UTC timestamps, newline handling).

use std::io::Write;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type Output = Box<dyn Write + Send>;

/// The standard logger's writer (Go `log.SetOutput`); None = stderr.
static OUTPUT: Mutex<Option<Output>> = Mutex::new(None);

/// Go `log.SetOutput(w)`: every later [`printf`] goes to `w`; None puts
/// stderr back.
pub fn set_output(w: Option<Output>) {
    if let Ok(mut o) = OUTPUT.lock() {
        *o = w;
    }
}

/// Go `log.Printf` / `log.Print` with the standard flags: one write of
/// [`line`] at the current time (write errors are ignored, as Go's are).
pub fn printf(msg: &str) {
    let l = line(SystemTime::now(), msg);
    let mut guard = match OUTPUT.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    match guard.as_mut() {
        Some(w) => {
            let _ = w.write_all(l.as_bytes());
            let _ = w.flush();
        }
        None => {
            let _ = std::io::stderr().write_all(l.as_bytes());
        }
    }
}

/// [`printf`] for a message that is Go bytes (a Go string may hold
/// invalid UTF-8; Go's log writes it as is).
pub fn printf_bytes(msg: &[u8]) {
    let l = line_bytes(SystemTime::now(), msg);
    let mut guard = match OUTPUT.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    match guard.as_mut() {
        Some(w) => {
            let _ = w.write_all(&l);
            let _ = w.flush();
        }
        None => {
            let _ = std::io::stderr().write_all(&l);
        }
    }
}

/// [`line`] over bytes.
pub fn line_bytes(t: SystemTime, msg: &[u8]) -> Vec<u8> {
    let mut out = line(t, "").into_bytes();
    // line(t, "") is the prefix and '\n'.
    out.pop();
    out.extend_from_slice(msg);
    if msg.last() != Some(&b'\n') {
        out.push(b'\n');
    }
    out
}

/// Go `t.UTC().Format(http.TimeFormat)` ("Mon, 02 Jan 2006 15:04:05 GMT").
pub fn http_date(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let days = secs.checked_div(86_400).unwrap_or(0);
    let rem = secs.checked_rem(86_400).unwrap_or(0);
    let hour = rem.checked_div(3_600).unwrap_or(0);
    let minute = rem
        .checked_rem(3_600)
        .and_then(|r| r.checked_div(60))
        .unwrap_or(0);
    let second = rem.checked_rem(60).unwrap_or(0);
    let (year, month, day) = civil_from_days(i64::try_from(days).unwrap_or(i64::MAX));
    // 1970-01-01 was a Thursday.
    const WDAY: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let wd = days
        .checked_rem(7)
        .and_then(|i| WDAY.get(usize::try_from(i).ok()?))
        .copied()
        .unwrap_or("Thu");
    let mn = usize::try_from(month)
        .ok()
        .and_then(|m| m.checked_sub(1))
        .and_then(|i| MON.get(i))
        .copied()
        .unwrap_or("Jan");
    format!("{wd}, {day:02} {mn} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

/// line formats a log line with Go's log.LstdFlags format: "2006/01/02 15:04:05 " prefix (UTC),
/// appending '\n' unless msg already ends with one.
pub fn line(t: SystemTime, msg: &str) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let days = secs.checked_div(86_400).unwrap_or(0);
    let rem = secs.checked_rem(86_400).unwrap_or(0);
    let hour = rem.checked_div(3_600).unwrap_or(0);
    let minute = rem
        .checked_rem(3_600)
        .and_then(|r| r.checked_div(60))
        .unwrap_or(0);
    let second = rem.checked_rem(60).unwrap_or(0);
    let (year, month, day) = civil_from_days(i64::try_from(days).unwrap_or(i64::MAX));

    let mut result =
        format!("{year:04}/{month:02}/{day:02} {hour:02}:{minute:02}:{second:02} {msg}");
    if !msg.ends_with('\n') {
        result.push('\n');
    }
    result
}

/// Days since 1970-01-01 → (year, month, day), Howard Hinnant's
/// `civil_from_days` (days >= 0 here, so every step stays in range; the
/// checked operations only keep the lints honest).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let civil = || -> Option<(i64, i64, i64)> {
        let z = days.checked_add(719_468)?; // days since 0000-03-01
        let era = z.checked_div(146_097)?;
        let doe = z.checked_sub(era.checked_mul(146_097)?)?; // [0, 146096]
        let yoe = doe
            .checked_sub(doe.checked_div(1_460)?)?
            .checked_add(doe.checked_div(36_524)?)?
            .checked_sub(doe.checked_div(146_096)?)?
            .checked_div(365)?; // [0, 399]
        let y = yoe.checked_add(era.checked_mul(400)?)?;
        let doy = doe.checked_sub(
            yoe.checked_mul(365)?
                .checked_add(yoe.checked_div(4)?)?
                .checked_sub(yoe.checked_div(100)?)?,
        )?; // [0, 365]
        let mp = doy.checked_mul(5)?.checked_add(2)?.checked_div(153)?; // [0, 11]
        let d = doy
            .checked_sub(mp.checked_mul(153)?.checked_add(2)?.checked_div(5)?)?
            .checked_add(1)?; // [1, 31]
        let m = if mp < 10 {
            mp.checked_add(3)?
        } else {
            mp.checked_sub(9)?
        }; // [1, 12]
        let year = if m <= 2 { y.checked_add(1)? } else { y };
        Some((year, m, d))
    };
    civil().unwrap_or((1970, 1, 1))
}
