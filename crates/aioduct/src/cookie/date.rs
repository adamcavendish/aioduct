use std::time::{Duration, SystemTime};

use crate::http_date::assemble_http_date;

/// Parse a cookie date per RFC 6265 §5.1.1.
pub(super) fn parse_cookie_date(s: &str) -> Option<SystemTime> {
    let mut time: Option<(u8, u8, u8)> = None;
    let mut day: Option<u8> = None;
    let mut month: Option<u8> = None;
    let mut year: Option<u64> = None;

    for token in s
        .as_bytes()
        .split(|&b| is_date_delimiter(b))
        .filter(|tok| !tok.is_empty())
    {
        if time.is_none()
            && let Some(hms) = parse_time_token(token)
        {
            time = Some(hms);
            continue;
        }
        if day.is_none()
            && let Some(d) = parse_day_token(token)
        {
            day = Some(d);
            continue;
        }
        if month.is_none()
            && let Some(m) = parse_month_token(token)
        {
            month = Some(m);
            continue;
        }
        if year.is_none()
            && let Some(y) = parse_year_token(token)
        {
            year = Some(y);
        }
    }

    let (hour, min, sec) = time?;
    let day = day?;
    let month = month?;
    let mut year = year?;

    //= references/rfc/rfc6265.txt#section-5.1.1
    //# 3.  If the year-value is greater than or equal to 70 and less than or
    //#     equal to 99, increment the year-value by 1900.
    //#
    //# 4.  If the year-value is greater than or equal to 0 and less than or
    //#     equal to 69, increment the year-value by 2000.
    if (70..=99).contains(&year) {
        year += 1900;
    } else if year <= 69 {
        year += 2000;
    }

    //= references/rfc/rfc6265.txt#section-5.1.1
    //# 5.  Abort these steps and fail to parse the cookie-date if:
    //#
    //#     *  at least one of the found-day-of-month, found-month, found-
    //#        year, or found-time flags is not set,
    //#
    //#     *  the day-of-month-value is less than 1 or greater than 31,
    //#
    //#     *  the year-value is less than 1601,
    //#
    //#     *  the hour-value is greater than 23,
    //#
    //#     *  the minute-value is greater than 59, or
    //#
    //#     *  the second-value is greater than 59.
    if !(1..=31).contains(&day) || year < 1601 || hour > 23 || min > 59 || sec > 59 {
        return None;
    }

    compute_unix_time(
        year,
        u64::from(month),
        u64::from(day),
        u64::from(hour),
        u64::from(min),
        u64::from(sec),
    )
}

/// RFC 6265 §5.1.1 delimiter octets:
/// `delimiter = %x09 / %x20-2F / %x3B-40 / %x5B-60 / %x7B-7E`.
fn is_date_delimiter(b: u8) -> bool {
    b == 0x09
        || (0x20..=0x2F).contains(&b)
        || (0x3B..=0x40).contains(&b)
        || (0x5B..=0x60).contains(&b)
        || (0x7B..=0x7E).contains(&b)
}

fn take_1_or_2_digits(bytes: &[u8]) -> Option<(u8, &[u8])> {
    let &first = bytes.first()?;
    if !first.is_ascii_digit() {
        return None;
    }
    let d0 = first - b'0';
    if let Some(&second) = bytes.get(1)
        && second.is_ascii_digit()
    {
        Some((d0 * 10 + (second - b'0'), &bytes[2..]))
    } else {
        Some((d0, &bytes[1..]))
    }
}

/// `time = 1*2DIGIT ":" 1*2DIGIT ":" 1*2DIGIT [ non-digit *OCTET ]`
fn parse_time_token(token: &[u8]) -> Option<(u8, u8, u8)> {
    let (hour, rest) = take_1_or_2_digits(token)?;
    let rest = rest.strip_prefix(b":")?;
    let (min, rest) = take_1_or_2_digits(rest)?;
    let rest = rest.strip_prefix(b":")?;
    let (sec, rest) = take_1_or_2_digits(rest)?;
    if rest.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some((hour, min, sec))
}

/// `day-of-month = 1*2DIGIT [ non-digit *OCTET ]`
fn parse_day_token(token: &[u8]) -> Option<u8> {
    let (day, rest) = take_1_or_2_digits(token)?;
    if rest.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some(day)
}

/// `month = ( "jan" / ... / "dec" ) *OCTET` (ASCII case-insensitive).
fn parse_month_token(token: &[u8]) -> Option<u8> {
    let prefix = token.get(..3)?;
    if prefix.eq_ignore_ascii_case(b"jan") {
        Some(1)
    } else if prefix.eq_ignore_ascii_case(b"feb") {
        Some(2)
    } else if prefix.eq_ignore_ascii_case(b"mar") {
        Some(3)
    } else if prefix.eq_ignore_ascii_case(b"apr") {
        Some(4)
    } else if prefix.eq_ignore_ascii_case(b"may") {
        Some(5)
    } else if prefix.eq_ignore_ascii_case(b"jun") {
        Some(6)
    } else if prefix.eq_ignore_ascii_case(b"jul") {
        Some(7)
    } else if prefix.eq_ignore_ascii_case(b"aug") {
        Some(8)
    } else if prefix.eq_ignore_ascii_case(b"sep") {
        Some(9)
    } else if prefix.eq_ignore_ascii_case(b"oct") {
        Some(10)
    } else if prefix.eq_ignore_ascii_case(b"nov") {
        Some(11)
    } else if prefix.eq_ignore_ascii_case(b"dec") {
        Some(12)
    } else {
        None
    }
}

/// `year = 2*4DIGIT [ non-digit *OCTET ]`
fn parse_year_token(token: &[u8]) -> Option<u64> {
    let digits_len = token.iter().take_while(|b| b.is_ascii_digit()).count();
    if !(2..=4).contains(&digits_len) {
        return None;
    }
    let mut year = 0u64;
    for &b in &token[..digits_len] {
        year = year * 10 + u64::from(b - b'0');
    }
    Some(year)
}

pub(super) fn compute_unix_time(
    year: u64,
    month: u64,
    day: u64,
    hour: u64,
    min: u64,
    sec: u64,
) -> Option<SystemTime> {
    // Cookie dates use the RFC 6265 two-digit year rules and exclude leap seconds.
    if year < 1601 || sec > 59 {
        return None;
    }
    let date = assemble_http_date(
        year.try_into().ok()?,
        month.try_into().ok()?,
        day.try_into().ok()?,
        hour.try_into().ok()?,
        min.try_into().ok()?,
        sec.try_into().ok()?,
    )?;
    let clamped_secs = u64::try_from(date.unix_secs.max(0)).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(clamped_secs))
}
