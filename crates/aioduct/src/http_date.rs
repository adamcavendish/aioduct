#![forbid(unsafe_code)]

#[cfg(any(test, feature = "__fuzz"))]
use std::time::SystemTime;

#[cfg(not(target_arch = "wasm32"))]
use http::HeaderValue;

use crate::core::time::UnixTime;

/// Parse an HTTP-date (RFC 9110 §5.6.7) using an explicit UTC reference time
/// `now` for the RFC 850 50-year sliding window.
pub(crate) fn parse_http_date_unix_at(input: &str, now: UnixTime) -> Option<UnixTime> {
    let seconds =
        parse_strict_http_date_at(input.trim_matches([' ', '\t']), now.seconds())?.unix_secs;
    Some(UnixTime::from_secs(seconds))
}

#[cfg(any(test, feature = "__fuzz"))]
fn parse_http_date_at(input: &str, now: UnixTime) -> Option<SystemTime> {
    parse_http_date_unix_at(input, now)?.to_system_time()
}

#[cfg(any(test, feature = "__fuzz"))]
pub(crate) fn parse_http_date(input: &str) -> Option<SystemTime> {
    parse_http_date_at(
        input,
        UnixTime::from_system_time_saturating(SystemTime::now()),
    )
}

#[cfg(test)]
fn system_time_to_unix_secs(time: SystemTime) -> i64 {
    system_time_to_unix_secs_and_nanos(time).0
}

/// Convert `SystemTime` into floor Unix seconds plus non-negative subsecond
/// nanoseconds in `0..1_000_000_000` (so `time == secs + nanos / 1e9`),
/// saturating cleanly at `i64::MIN` / `i64::MAX`.
#[cfg(any(test, feature = "__fuzz"))]
fn system_time_to_unix_secs_and_nanos(time: SystemTime) -> (i64, u32) {
    UnixTime::from_system_time_saturating(time).parts()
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
    //= references/rfc/rfc9110.txt#section-5.6.7
    //# HTTP-date is case sensitive.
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
    //= references/rfc/rfc9110.txt#section-5.6.7
    //# time-of-day  = hour ":" minute ":" second
    //#              ; 00:00:00 - 23:59:60 (leap second)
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
        //= references/rfc/rfc9110.txt#section-5.6.7
        //# When a sender generates a field
        //# that contains one or more timestamps defined as HTTP-date, the sender
        //# MUST generate those timestamps in the IMF-fixdate format.
        //= references/rfc/rfc9110.txt#section-5.6.7
        //# A sender MUST NOT generate additional whitespace in an HTTP-date
        //# beyond that specifically included as SP in the grammar.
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

    //= references/rfc/rfc9110.txt#section-5.6.7
    //# A recipient that parses a timestamp value in an HTTP field MUST
    //# accept all three HTTP-date formats.
    //= references/rfc/rfc9110.txt#section-5.6.7
    //# An HTTP-date value represents time as an instance of Coordinated
    //# Universal Time (UTC).  The first two formats indicate UTC by the
    //# three-letter abbreviation for Greenwich Mean Time, "GMT", a
    //# predecessor of the UTC name; values in the asctime format are assumed
    //# to be in UTC.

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

    //= references/rfc/rfc9110.txt#section-5.6.7
    //# Recipients of a timestamp value in rfc850-date format, which uses a
    //# two-digit year, MUST interpret a timestamp that appears to be more
    //# than 50 years in the future as representing the most recent year in
    //# the past that had the same last two digits.
    let (now_year, now_month, now_day, now_hour, now_min, now_sec) = civil_from_unix_secs(now_secs);
    let cutoff = (
        now_year.checked_add(50)?,
        now_month,
        now_day,
        now_hour,
        now_min,
        now_sec,
    );
    let mut year = now_year
        .div_euclid(100)
        .checked_mul(100)?
        .checked_add(i64::from(yy))?;
    if (year, month, day, hour, min, sec) > cutoff {
        year = year.checked_sub(100)?;
    } else if (year.checked_add(100)?, month, day, hour, min, sec) <= cutoff {
        year = year.checked_add(100)?;
    }

    assemble_http_date(year, month, day, hour, min, sec)
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::time::SystemTime;

    #[cfg(not(target_arch = "wasm32"))]
    use http::HeaderValue;

    use super::ParsedHttpDate;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ParsedDate {
        pub unix_secs: i64,
        pub year: i64,
        pub month: u8,
        pub day: u8,
        pub hour: u8,
        pub min: u8,
        pub sec: u8,
    }

    impl From<ParsedHttpDate> for ParsedDate {
        fn from(value: ParsedHttpDate) -> Self {
            Self {
                unix_secs: value.unix_secs,
                year: value.year,
                month: value.month,
                day: value.day,
                hour: value.hour,
                min: value.min,
                sec: value.sec,
            }
        }
    }

    pub fn parse_http_date(input: &str) -> Option<SystemTime> {
        super::parse_http_date(input)
    }

    pub fn parse_strict_http_date_at(input: &str, now_secs: i64) -> Option<ParsedDate> {
        super::parse_strict_http_date_at(input, now_secs).map(ParsedDate::from)
    }

    pub fn assemble_http_date(
        year: i64,
        month: u8,
        day: u8,
        hour: u8,
        min: u8,
        sec: u8,
    ) -> Option<ParsedDate> {
        super::assemble_http_date(year, month, day, hour, min, sec).map(ParsedDate::from)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn format_imf_fixdate(date: ParsedDate) -> Option<HeaderValue> {
        let parsed = super::assemble_http_date(
            date.year, date.month, date.day, date.hour, date.min, date.sec,
        )?;
        parsed.format_imf_fixdate()
    }

    pub fn system_time_to_unix_secs_and_nanos(time: SystemTime) -> (i64, u32) {
        super::system_time_to_unix_secs_and_nanos(time)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    //= references/rfc/rfc9110.txt#section-5.6.7
    //= type=test
    //# A recipient that parses a timestamp value in an HTTP field MUST
    //# accept all three HTTP-date formats.
    //= references/rfc/rfc9110.txt#section-5.6.7
    //= type=test
    //# An HTTP-date value represents time as an instance of Coordinated
    //# Universal Time (UTC).  The first two formats indicate UTC by the
    //# three-letter abbreviation for Greenwich Mean Time, "GMT", a
    //# predecessor of the UTC name; values in the asctime format are assumed
    //# to be in UTC.
    #[test]
    fn parses_all_three_rfc9110_formats_to_identical_timestamp() {
        let now = assemble_http_date(2026, 6, 15, 0, 0, 0).unwrap().unix_secs;
        let expected = assemble_http_date(1994, 11, 6, 8, 49, 37).unwrap();

        assert_eq!(
            parse_strict_http_date_at("Sun, 06 Nov 1994 08:49:37 GMT", now),
            Some(expected)
        );
        assert_eq!(
            parse_strict_http_date_at("Sunday, 06-Nov-94 08:49:37 GMT", now),
            Some(expected)
        );
        assert_eq!(
            parse_strict_http_date_at("Sun Nov  6 08:49:37 1994", now),
            Some(expected)
        );
        // asctime also permits 2DIGIT day (including zero-padded or two-digit day).
        assert_eq!(
            parse_strict_http_date_at("Sun Nov 06 08:49:37 1994", now),
            Some(expected)
        );
        assert_eq!(
            parse_strict_http_date_at("Wed Oct 21 07:28:00 2015", now),
            assemble_http_date(2015, 10, 21, 7, 28, 0)
        );
    }

    //= references/rfc/rfc9110.txt#section-5.6.7
    //= type=test
    //# Recipients of a timestamp value in rfc850-date format, which uses a
    //# two-digit year, MUST interpret a timestamp that appears to be more
    //# than 50 years in the future as representing the most recent year in
    //# the past that had the same last two digits.
    #[test]
    fn rfc850_fifty_year_sliding_window_exact_boundaries() {
        // Exactly 50 years in future stays in future; +1 second wraps 100 years back.
        let now_2026 = assemble_http_date(2026, 12, 11, 12, 30, 45)
            .unwrap()
            .unix_secs;
        assert_eq!(
            parse_strict_http_date_at("Friday, 11-Dec-76 12:30:45 GMT", now_2026),
            assemble_http_date(2076, 12, 11, 12, 30, 45)
        );
        assert_eq!(
            parse_strict_http_date_at("Saturday, 11-Dec-76 12:30:46 GMT", now_2026),
            assemble_http_date(1976, 12, 11, 12, 30, 46)
        );

        // Century roll-forward near end of century (2095 -> 2105, not 2005).
        let now_2095 = assemble_http_date(2095, 6, 1, 0, 0, 0).unwrap().unix_secs;
        assert_eq!(
            parse_strict_http_date_at("Thursday, 01-Jan-05 00:00:00 GMT", now_2095),
            assemble_http_date(2105, 1, 1, 0, 0, 0)
        );
        // 50 years + 1 second forward across century wraps back to 2045.
        assert_eq!(
            parse_strict_http_date_at("Tuesday, 01-Jun-45 00:00:00 GMT", now_2095),
            assemble_http_date(2145, 6, 1, 0, 0, 0)
        );
        assert_eq!(
            parse_strict_http_date_at("Thursday, 01-Jun-45 00:00:01 GMT", now_2095),
            assemble_http_date(2045, 6, 1, 0, 0, 1)
        );

        // Century roll-backward near start of century (2005 -> 1999, not 2099).
        let now_2005 = assemble_http_date(2005, 6, 1, 0, 0, 0).unwrap().unix_secs;
        assert_eq!(
            parse_strict_http_date_at("Friday, 31-Dec-99 23:59:59 GMT", now_2005),
            assemble_http_date(1999, 12, 31, 23, 59, 59)
        );

        // Leap day resolved across century boundary: 2050-03-01 resolves `00` to 2100 (non-leap -> None).
        let now_2050 = assemble_http_date(2050, 3, 1, 0, 0, 0).unwrap().unix_secs;
        assert_eq!(
            parse_strict_http_date_at("Monday, 29-Feb-00 00:00:00 GMT", now_2050),
            None
        );
        // 2049-01-01 resolves `00` to 2000 (leap -> valid).
        let now_2049 = assemble_http_date(2049, 1, 1, 0, 0, 0).unwrap().unix_secs;
        assert_eq!(
            parse_strict_http_date_at("Tuesday, 29-Feb-00 00:00:00 GMT", now_2049),
            assemble_http_date(2000, 2, 29, 0, 0, 0)
        );
    }

    #[test]
    fn calendar_leap_years_and_days_per_month() {
        let now = assemble_http_date(2026, 1, 1, 0, 0, 0).unwrap().unix_secs;

        // Divisible by 400 -> leap (2000, 2400, 0000)
        assert!(parse_strict_http_date_at("Tue, 29 Feb 2000 00:00:00 GMT", now).is_some());
        assert!(parse_strict_http_date_at("Tue, 29 Feb 2400 00:00:00 GMT", now).is_some());
        assert!(parse_strict_http_date_at("Tue, 29 Feb 0000 00:00:00 GMT", now).is_some());

        // Divisible by 4 but not 100 -> leap (2020, 2024)
        assert!(parse_strict_http_date_at("Sat, 29 Feb 2020 00:00:00 GMT", now).is_some());
        assert!(parse_strict_http_date_at("Thu, 29 Feb 2024 00:00:00 GMT", now).is_some());

        // Century not divisible by 400 -> NOT leap (1900, 2100)
        assert_eq!(
            parse_strict_http_date_at("Thu, 29 Feb 1900 00:00:00 GMT", now),
            None
        );
        assert_eq!(
            parse_strict_http_date_at("Mon, 29 Feb 2100 00:00:00 GMT", now),
            None
        );
        assert!(parse_strict_http_date_at("Wed, 28 Feb 1900 23:59:59 GMT", now).is_some());

        // Non-leap years
        assert_eq!(
            parse_strict_http_date_at("Fri, 29 Feb 2023 00:00:00 GMT", now),
            None
        );
        // Feb 30 never valid even in leap years
        assert_eq!(
            parse_strict_http_date_at("Wed, 30 Feb 2000 00:00:00 GMT", now),
            None
        );

        // Exact month lengths (30 vs 31 days)
        for (month, max_day) in [
            ("Jan", 31),
            ("Feb", 28),
            ("Mar", 31),
            ("Apr", 30),
            ("May", 31),
            ("Jun", 30),
            ("Jul", 31),
            ("Aug", 31),
            ("Sep", 30),
            ("Oct", 31),
            ("Nov", 30),
            ("Dec", 31),
        ] {
            let valid = format!("Mon, {max_day:02} {month} 2023 00:00:00 GMT");
            assert!(
                parse_strict_http_date_at(&valid, now).is_some(),
                "{valid} must be valid"
            );
            let invalid = format!("Mon, {:02} {month} 2023 00:00:00 GMT", max_day + 1);
            assert_eq!(
                parse_strict_http_date_at(&invalid, now),
                None,
                "{invalid} must be rejected"
            );
        }

        // Day 00 / space-0 rejected across all formats
        assert_eq!(
            parse_strict_http_date_at("Mon, 00 Jan 2023 00:00:00 GMT", now),
            None
        );
        assert_eq!(
            parse_strict_http_date_at("Monday, 00-Jan-23 00:00:00 GMT", now),
            None
        );
        assert_eq!(
            parse_strict_http_date_at("Mon Jan  0 00:00:00 2023", now),
            None
        );
        assert_eq!(
            parse_strict_http_date_at("Mon Jan 00 00:00:00 2023", now),
            None
        );
    }

    //= references/rfc/rfc9110.txt#section-5.6.7
    //= type=test
    //# time-of-day  = hour ":" minute ":" second
    //#              ; 00:00:00 - 23:59:60 (leap second)
    #[test]
    fn time_of_day_bounds_and_rfc9110_leap_second() {
        let now = assemble_http_date(2026, 1, 1, 0, 0, 0).unwrap().unix_secs;

        // Valid boundaries: 00:00:00, 23:59:59, and 23:59:60 (leap second per RFC 9110 §5.6.7)
        assert!(parse_strict_http_date_at("Thu, 01 Jan 1970 00:00:00 GMT", now).is_some());
        assert!(parse_strict_http_date_at("Thu, 31 Dec 2016 23:59:59 GMT", now).is_some());
        let leap_sec = parse_strict_http_date_at("Sat, 31 Dec 2016 23:59:60 GMT", now).unwrap();
        let next_sec = parse_strict_http_date_at("Sun, 01 Jan 2017 00:00:00 GMT", now).unwrap();
        assert_eq!(leap_sec.unix_secs, next_sec.unix_secs);

        // Out-of-range hour / minute / second
        for bad in [
            "Thu, 01 Jan 1970 24:00:00 GMT",
            "Thu, 01 Jan 1970 25:00:00 GMT",
            "Thu, 01 Jan 1970 00:60:00 GMT",
            "Thu, 01 Jan 1970 00:00:61 GMT",
            "Thu, 01 Jan 1970 99:99:99 GMT",
            "Thursday, 01-Jan-70 24:00:00 GMT",
            "Thu Jan  1 23:60:00 1970",
            "Thu Jan  1 23:59:61 1970",
        ] {
            assert_eq!(
                parse_strict_http_date_at(bad, now),
                None,
                "{bad} must be rejected"
            );
        }
    }

    //= references/rfc/rfc9110.txt#section-5.6.7
    //= type=test
    //# HTTP-date is case sensitive.
    #[test]
    fn case_sensitivity_weekday_names_and_grammar_strictness() {
        let now = assemble_http_date(2026, 1, 1, 0, 0, 0).unwrap().unix_secs;

        // All 7 valid short and long day names
        for (short, long) in [
            ("Mon", "Monday"),
            ("Tue", "Tuesday"),
            ("Wed", "Wednesday"),
            ("Thu", "Thursday"),
            ("Fri", "Friday"),
            ("Sat", "Saturday"),
            ("Sun", "Sunday"),
        ] {
            let imf = format!("{short}, 06 Nov 1994 08:49:37 GMT");
            let rfc850 = format!("{long}, 06-Nov-94 08:49:37 GMT");
            let asctime = format!("{short} Nov  6 08:49:37 1994");
            assert!(parse_strict_http_date_at(&imf, now).is_some());
            assert!(parse_strict_http_date_at(&rfc850, now).is_some());
            assert!(parse_strict_http_date_at(&asctime, now).is_some());
        }

        // RFC 9110 §5.6.7: HTTP-date is strictly case sensitive and fixed format.
        for bad in [
            // Case mismatches
            "sun, 06 Nov 1994 08:49:37 GMT",
            "SUN, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 nov 1994 08:49:37 GMT",
            "Sun, 06 NOV 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 gmt",
            "sunday, 06-Nov-94 08:49:37 GMT",
            "Sunday, 06-nov-94 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 gmt",
            "sun Nov  6 08:49:37 1994",
            "Sun nov  6 08:49:37 1994",
            // Wrong weekday form per format
            "Sunday, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06-Nov-94 08:49:37 GMT",
            "Sunday Nov  6 08:49:37 1994",
            // Non-GMT timezone
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 06 Nov 1994 08:49:37 +0000",
            "Sunday, 06-Nov-94 08:49:37 UTC",
            // Bad spacing / separators / single-digit fields
            "Sun,  6 Nov 1994 08:49:37 GMT",
            "Sun, 6 Nov 1994 08:49:37 GMT",
            "Sun Nov 6 08:49:37 1994",
            "Sun Nov   6 08:49:37 1994",
            "Sun Nov 6  08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37 GMT ",
            " Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday,, 06-Nov-94 08:49:37 GMT",
            "Sunday,",
            "",
        ] {
            assert_eq!(
                parse_strict_http_date_at(bad, now),
                None,
                "malformed date {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn non_ascii_utf8_and_extreme_values_never_panic() {
        let now = assemble_http_date(2026, 1, 1, 0, 0, 0).unwrap().unix_secs;

        // Craft multi-byte UTF-8 inputs whose byte lengths match 24, 29, and 30+
        // bytes so every format branch's byte-slice logic is exercised safely.
        let utf8_24 = "é".repeat(12); // 24 bytes
        let utf8_29 = format!("{}a", "🎉".repeat(7)); // 29 bytes
        let utf8_comma = format!("Sunday, {}", "日本語".repeat(3));
        let utf8_partial = "Sun, 06 Növ 1994 08:49:37 GMT";
        let utf8_asctime = "Sun Növ  6 08:49:37 1994";

        for input in [
            utf8_24.as_str(),
            utf8_29.as_str(),
            utf8_comma.as_str(),
            utf8_partial,
            utf8_asctime,
            "🎉, 06 Nov 1994 08:49:37 GMT",
            "Sun, ٠٦ Nov 1994 08:49:37 GMT",
            "\r\nSun, 06 Nov 1994 08:49:37 GMT\r\n",
            "\u{00A0}Sun, 06 Nov 1994 08:49:37 GMT",
        ] {
            assert_eq!(parse_strict_http_date_at(input, now), None);
            assert_eq!(parse_http_date(input), None);
        }

        // Extreme now_secs must never overflow or panic in rfc850 window math.
        for extreme_now in [i64::MIN, i64::MIN + 1, -1, 0, i64::MAX - 1, i64::MAX] {
            let _ = parse_strict_http_date_at("Sunday, 06-Nov-94 08:49:37 GMT", extreme_now);
        }

        // Extreme valid years (0000 and 9999) round-trip through civil_from_unix_secs.
        for (y, m, d, h, min, s) in [
            (0, 1, 1, 0, 0, 0),
            (1969, 12, 31, 23, 59, 59),
            (1970, 1, 1, 0, 0, 0),
            (9999, 12, 31, 23, 59, 59),
        ] {
            let parsed = assemble_http_date(y, m, d, h, min, s).unwrap();
            assert_eq!(civil_from_unix_secs(parsed.unix_secs), (y, m, d, h, min, s));
        }

        // Subsecond pre-epoch SystemTime floors cleanly instead of rounding toward zero.
        if let Some(pre_half) = UNIX_EPOCH.checked_sub(Duration::from_millis(500)) {
            assert_eq!(
                system_time_to_unix_secs_and_nanos(pre_half),
                (-1, 500_000_000)
            );
            assert_eq!(system_time_to_unix_secs(pre_half), -1);
        }
        if let Some(pre_exact) = UNIX_EPOCH.checked_sub(Duration::from_secs(2)) {
            assert_eq!(system_time_to_unix_secs_and_nanos(pre_exact), (-2, 0));
            assert_eq!(system_time_to_unix_secs(pre_exact), -2);
        }
        assert_eq!(
            system_time_to_unix_secs_and_nanos(UNIX_EPOCH + Duration::from_millis(250)),
            (0, 250_000_000)
        );
    }

    #[test]
    fn parse_http_date_trims_only_ows() {
        assert!(parse_http_date(" \t Sun, 06 Nov 1994 08:49:37 GMT \t ").is_some());
        assert!(parse_http_date("\x0bSun, 06 Nov 1994 08:49:37 GMT").is_none());
        assert!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT\x0c").is_none());
        assert!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT\r\n").is_none());
    }

    //= references/rfc/rfc9110.txt#section-5.6.7
    //= type=test
    //# When a sender generates a field
    //# that contains one or more timestamps defined as HTTP-date, the sender
    //# MUST generate those timestamps in the IMF-fixdate format.
    //= references/rfc/rfc9110.txt#section-5.6.7
    //= type=test
    //# A sender MUST NOT generate additional whitespace in an HTTP-date
    //# beyond that specifically included as SP in the grammar.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn format_imf_fixdate_computes_exact_weekday() {
        let d = assemble_http_date(1994, 11, 6, 8, 49, 37).unwrap();
        let formatted = d.format_imf_fixdate().unwrap();
        assert_eq!(
            formatted,
            HeaderValue::from_static("Sun, 06 Nov 1994 08:49:37 GMT")
        );
        assert_eq!(formatted.as_bytes().len(), 29);
        let epoch = assemble_http_date(1970, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(
            epoch.format_imf_fixdate().unwrap(),
            HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT")
        );
    }

    #[test]
    fn parse_http_date_unix_at_obeys_explicit_reference_time_and_preserves_min_plus_1ns() {
        let pivot = UnixTime::from_secs(
            assemble_http_date(2026, 12, 11, 12, 30, 45)
                .unwrap()
                .unix_secs,
        );
        let pivot_plus_1s = pivot.checked_add(Duration::from_secs(1)).unwrap();

        let d_2076 =
            parse_http_date_unix_at(" \tFriday, 11-Dec-76 12:30:45 GMT\t ", pivot).unwrap();
        assert_eq!(
            d_2076,
            UnixTime::from_secs(
                assemble_http_date(2076, 12, 11, 12, 30, 45)
                    .unwrap()
                    .unix_secs
            )
        );
        let d_1976 = parse_http_date_unix_at("Saturday, 11-Dec-76 12:30:46 GMT", pivot).unwrap();
        assert_eq!(
            d_1976,
            UnixTime::from_secs(
                assemble_http_date(1976, 12, 11, 12, 30, 46)
                    .unwrap()
                    .unix_secs
            )
        );
        // Advancing the explicit wall clock by 1s shifts the cutoff so 12:30:46 resolves to 2076.
        let shifted =
            parse_http_date_unix_at("Saturday, 11-Dec-76 12:30:46 GMT", pivot_plus_1s).unwrap();
        assert_eq!(
            shifted,
            UnixTime::from_secs(
                assemble_http_date(2076, 12, 11, 12, 30, 46)
                    .unwrap()
                    .unix_secs
            )
        );

        // `system_time_to_unix_secs_and_nanos` preserves `(i64::MIN, 1)` on hosts that
        // can represent that instant without truncating the subsecond nanosecond to 0.
        if let Some(min_plus_1ns) =
            UnixTime::from_parts(i64::MIN, 1).and_then(UnixTime::to_system_time)
        {
            assert_eq!(
                system_time_to_unix_secs_and_nanos(min_plus_1ns),
                (i64::MIN, 1)
            );
        }
    }
}
