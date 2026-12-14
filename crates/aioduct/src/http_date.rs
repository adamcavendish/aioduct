use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(not(target_arch = "wasm32"))]
use http::HeaderValue;

pub(crate) fn parse_http_date(input: &str) -> Option<SystemTime> {
    let now = system_time_to_unix_secs(SystemTime::now());
    let seconds = parse_strict_http_date_at(input.trim_matches([' ', '\t']), now)?.unix_secs;
    let offset = Duration::from_secs(seconds.unsigned_abs());
    if seconds < 0 {
        UNIX_EPOCH.checked_sub(offset)
    } else {
        UNIX_EPOCH.checked_add(offset)
    }
}

pub(crate) fn system_time_to_unix_secs(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

fn is_leap_year(year: i64) -> bool {
    year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0)
}

fn days_in_month(year: i64, month: u8) -> Option<u8> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Days since Unix epoch (`1970-01-01`) for a Gregorian civil date.
fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Gregorian `(year, month, day)` from days since Unix epoch (`1970-01-01`).
fn civil_from_days(days_since_epoch: i64) -> (i64, u8, u8) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u8, d as u8)
}

fn civil_from_unix_secs(unix_secs: i64) -> (i64, u8, u8, u8, u8, u8) {
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = (rem / 3600) as u8;
    let min = ((rem % 3600) / 60) as u8;
    let sec = (rem % 60) as u8;
    (year, month, day, hour, min, sec)
}

fn parse_2digit(bytes: &[u8]) -> Option<u8> {
    if bytes.len() != 2 || !bytes[0].is_ascii_digit() || !bytes[1].is_ascii_digit() {
        return None;
    }
    Some((bytes[0] - b'0') * 10 + (bytes[1] - b'0'))
}

fn parse_4digit(bytes: &[u8]) -> Option<i64> {
    if bytes.len() != 4 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut val = 0i64;
    for &b in bytes {
        val = val * 10 + i64::from(b - b'0');
    }
    Some(val)
}

fn is_day_name(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        b"Mon" | b"Tue" | b"Wed" | b"Thu" | b"Fri" | b"Sat" | b"Sun"
    )
}

fn is_day_name_long(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        b"Monday" | b"Tuesday" | b"Wednesday" | b"Thursday" | b"Friday" | b"Saturday" | b"Sunday"
    )
}

fn parse_month(bytes: &[u8]) -> Option<u8> {
    match bytes {
        b"Jan" => Some(1),
        b"Feb" => Some(2),
        b"Mar" => Some(3),
        b"Apr" => Some(4),
        b"May" => Some(5),
        b"Jun" => Some(6),
        b"Jul" => Some(7),
        b"Aug" => Some(8),
        b"Sep" => Some(9),
        b"Oct" => Some(10),
        b"Nov" => Some(11),
        b"Dec" => Some(12),
        _ => None,
    }
}

fn parse_time_of_day(bytes: &[u8]) -> Option<(u8, u8, u8)> {
    if bytes.len() != 8 || bytes[2] != b':' || bytes[5] != b':' {
        return None;
    }
    let hour = parse_2digit(&bytes[0..2])?;
    let min = parse_2digit(&bytes[3..5])?;
    let sec = parse_2digit(&bytes[6..8])?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    Some((hour, min, sec))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ParsedHttpDate {
    pub(crate) unix_secs: i64,
    year: i64,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
}

impl ParsedHttpDate {
    /// Format this date as an RFC 9110 §5.6.7 `IMF-fixdate` header value.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn format_imf_fixdate(self) -> Option<HeaderValue> {
        const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        if !(0..=9999).contains(&self.year) {
            return None;
        }
        let dow = (days_from_civil(self.year, self.month, self.day) + 4).rem_euclid(7) as usize;
        let month_name = *MONTHS.get(usize::from(self.month.checked_sub(1)?))?;
        let formatted = format!(
            "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
            WEEKDAYS[dow], self.day, month_name, self.year, self.hour, self.min, self.sec
        );
        HeaderValue::from_str(&formatted).ok()
    }
}

pub(crate) fn assemble_http_date(
    year: i64,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
) -> Option<ParsedHttpDate> {
    if !(0..=9999).contains(&year) {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let unix_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec))?;
    Some(ParsedHttpDate {
        unix_secs,
        year,
        month,
        day,
        hour,
        min,
        sec,
    })
}

/// Parse an HTTP-date strictly according to RFC 9110 §5.6.7 (`IMF-fixdate`,
/// `rfc850-date` with 50-year sliding window, or `asctime-date`).
///
/// Strict validation also guarantees the RFC 9110 §13.1.5 `If-Range` rule that
/// no valid HTTP-date contains a `DQUOTE` in its first three characters.
pub(crate) fn parse_strict_http_date_at(s: &str, now_secs: i64) -> Option<ParsedHttpDate> {
    let b = s.as_bytes();

    // IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT` (29 bytes).
    if b.len() == 29
        && is_day_name(&b[0..3])
        && &b[3..5] == b", "
        && b[7] == b' '
        && b[11] == b' '
        && b[16] == b' '
        && &b[25..29] == b" GMT"
    {
        let day = parse_2digit(&b[5..7])?;
        let month = parse_month(&b[8..11])?;
        let year = parse_4digit(&b[12..16])?;
        let (hour, min, sec) = parse_time_of_day(&b[17..25])?;
        return assemble_http_date(year, month, day, hour, min, sec);
    }

    // asctime-date: `Sun Nov  6 08:49:37 1994` (24 bytes).
    if b.len() == 24
        && is_day_name(&b[0..3])
        && b[3] == b' '
        && b[7] == b' '
        && b[10] == b' '
        && b[19] == b' '
    {
        let month = parse_month(&b[4..7])?;
        let day = if b[8] == b' ' {
            if !b[9].is_ascii_digit() {
                return None;
            }
            b[9] - b'0'
        } else {
            parse_2digit(&b[8..10])?
        };
        let (hour, min, sec) = parse_time_of_day(&b[11..19])?;
        let year = parse_4digit(&b[20..24])?;
        return assemble_http_date(year, month, day, hour, min, sec);
    }

    // rfc850-date: `Sunday, 06-Nov-94 08:49:37 GMT`.
    let comma = b.iter().position(|&ch| ch == b',')?;
    if !is_day_name_long(&b[..comma]) || b.get(comma + 1) != Some(&b' ') {
        return None;
    }
    let rest = &b[comma + 2..];
    if rest.len() != 22
        || rest[2] != b'-'
        || rest[6] != b'-'
        || rest[9] != b' '
        || &rest[18..22] != b" GMT"
    {
        return None;
    }
    let day = parse_2digit(&rest[0..2])?;
    let month = parse_month(&rest[3..6])?;
    let yy = parse_2digit(&rest[7..9])?;
    let (hour, min, sec) = parse_time_of_day(&rest[10..18])?;

    // RFC 9110 §5.6.7: interpret a two-digit year appearing more than 50 years
    // in the future as the most recent year in the past with the same last two
    // digits.
    let (now_year, now_month, now_day, now_hour, now_min, now_sec) = civil_from_unix_secs(now_secs);
    let cutoff = (
        now_year + 50,
        now_month,
        now_day,
        now_hour,
        now_min,
        now_sec,
    );
    let mut year = (now_year.div_euclid(100)) * 100 + i64::from(yy);
    if (year, month, day, hour, min, sec) > cutoff {
        year -= 100;
    } else if (year + 100, month, day, hour, min, sec) <= cutoff {
        year += 100;
    }

    assemble_http_date(year, month, day, hour, min, sec)
}
