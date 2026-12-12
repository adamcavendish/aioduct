use std::str;
use std::time::{SystemTime, UNIX_EPOCH};

use http::header::{DATE, ETAG, HeaderName, LAST_MODIFIED};
use http::{HeaderMap, HeaderValue};

use crate::error::AioductError;

// Without evidence of a shared clock, use the conservative skew allowance
// discussed in RFC 9110 Appendix B.4. Section 8.8.2.2 leaves the margin to
// the client and requires more than the one-second minimum alone.
const LAST_MODIFIED_SKEW_MARGIN_SECS: i64 = 60;

/// Strong-validator policy governing parallel range assembly and `If-Range`
/// preconditions (RFC 9110 §§8.8.1, 13.1.5, 15.3.7.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Validator {
    /// Require a strong validator before combining multiple partial responses
    /// (default, RFC 9110 §15.3.7.3).
    ///
    /// Prefers a strong `ETag` (RFC 9110 §8.8.3). Only when no `ETag` header is
    /// present at all, accepts `Last-Modified` if the probe also includes a
    /// `Date` header at least 60 seconds after `Last-Modified`. This is
    /// aioduct's conservative clock-skew margin (RFC 9110 §8.8.2.2 and
    /// Appendix B.4). If a weak (`W/"..."`) or malformed `ETag` is
    /// present, `Last-Modified` is not used. When no qualifying strong
    /// validator is available, the download falls back to a single `GET`.
    #[default]
    Strong,
    /// Require a strong `ETag` only (RFC 9110 §§8.8.3, 13.1.5).
    ///
    /// Never uses `Last-Modified`. Falls back to a single `GET` when the probe
    /// does not provide a strong `ETag`.
    StrongEtag,
    /// Disable validator checks and `If-Range` preconditions.
    ///
    /// Opt-in escape hatch for trusted or immutable origins that omit strong
    /// validators. Combining partial responses without a strong validator
    /// cannot detect mid-download representation changes (RFC 9110 §15.3.7.3).
    None,
}

/// Selected validator extracted from the initial probe response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SelectedValidator {
    /// Strong `ETag` (RFC 9110 §8.8.3), sent in `If-Range` and required to
    /// match byte-for-byte on every `206` part (RFC 9110 §§8.8.3.2, 15.3.7).
    StrongEtag(HeaderValue),
    /// Strong `Last-Modified` validator (RFC 9110 §§5.6.7, 8.8.2.2, 13.1.5):
    /// always formatted as `IMF-fixdate` when generated in `If-Range`, and
    /// checked whenever `Last-Modified` is echoed on a `206` part.
    StrongLastModified { header: HeaderValue, unix_secs: i64 },
    /// Unvalidated assembly (`Validator::None`): no `If-Range` header is sent
    /// and per-part validators are not enforced.
    Unvalidated,
}

#[derive(Debug, PartialEq, Eq)]
enum EtagPresence {
    Absent,
    Strong(HeaderValue),
    PresentUnusable(String),
}

fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |idx| idx + 1);
    &bytes[start..end]
}

fn is_valid_etagc(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80
}

/// Inspect `ETag` headers per RFC 9110 §§5.3 and 8.8.3.
///
/// A strong entity-tag has the exact syntax `DQUOTE *etagc DQUOTE` (no `W/`
/// weakness indicator) and appears at most once in the header section.
fn parse_etag_presence(headers: &HeaderMap) -> EtagPresence {
    let mut values = headers.get_all(ETAG).iter();
    let Some(first) = values.next() else {
        return EtagPresence::Absent;
    };
    if values.next().is_some() {
        return EtagPresence::PresentUnusable("<multiple ETag headers>".to_owned());
    }

    let trimmed = trim_ows(first.as_bytes());
    if trimmed.len() >= 2
        && trimmed[0] == b'"'
        && trimmed[trimmed.len() - 1] == b'"'
        && trimmed[1..trimmed.len() - 1]
            .iter()
            .all(|&b| is_valid_etagc(b))
        && let Ok(val) = HeaderValue::from_bytes(trimmed)
    {
        return EtagPresence::Strong(val);
    }

    EtagPresence::PresentUnusable(String::from_utf8_lossy(trimmed).into_owned())
}

fn single_trimmed_header(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = value.to_str().ok()?;
    let trimmed = raw.trim_matches([' ', '\t']);
    (!trimmed.is_empty()).then_some(trimmed)
}

fn system_time_to_unix_secs(time: SystemTime) -> i64 {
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
struct ParsedHttpDate {
    unix_secs: i64,
    year: i64,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
}

impl ParsedHttpDate {
    /// Format this date as an RFC 9110 §5.6.7 `IMF-fixdate` header value.
    fn format_imf_fixdate(self) -> Option<HeaderValue> {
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

fn assemble_http_date(
    year: i64,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
) -> Option<ParsedHttpDate> {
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
fn parse_strict_http_date_at(s: &str, now_secs: i64) -> Option<ParsedHttpDate> {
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

/// Extract a strong `Last-Modified` validator per RFC 9110 §§5.6.7, 8.8.2.2,
/// and 13.1.5.
///
/// Requires a single syntactically valid HTTP-date `Last-Modified` header and a
/// single syntactically valid HTTP-date `Date` header such that
/// `Date - Last-Modified >= 60s`. Always formats the outgoing `If-Range` header
/// in canonical `IMF-fixdate` form (RFC 9110 §5.6.7).
fn extract_strong_last_modified(headers: &HeaderMap) -> Option<(HeaderValue, i64)> {
    let raw_lm = single_trimmed_header(headers, LAST_MODIFIED)?;
    let raw_date = single_trimmed_header(headers, DATE)?;

    let now_secs = system_time_to_unix_secs(SystemTime::now());
    let lm = parse_strict_http_date_at(raw_lm, now_secs)?;
    let date = parse_strict_http_date_at(raw_date, now_secs)?;

    if date.unix_secs.checked_sub(lm.unix_secs)? < LAST_MODIFIED_SKEW_MARGIN_SECS {
        return None;
    }

    Some((lm.format_imf_fixdate()?, lm.unix_secs))
}

/// Select the validator for subsequent ranged requests from probe headers
/// according to `policy` (RFC 9110 §§8.8.2.2, 8.8.3, 13.1.5, 15.3.7.3).
///
/// Returns `None` when the policy requires a strong validator and the probe
/// response does not provide a qualifying one (caller must fall back to a
/// single `GET` instead of combining unvalidated parts).
pub(super) fn extract_validator(
    headers: &HeaderMap,
    policy: Validator,
) -> Option<SelectedValidator> {
    match policy {
        Validator::None => Some(SelectedValidator::Unvalidated),
        Validator::StrongEtag => match parse_etag_presence(headers) {
            EtagPresence::Strong(etag) => Some(SelectedValidator::StrongEtag(etag)),
            EtagPresence::Absent | EtagPresence::PresentUnusable(_) => None,
        },
        Validator::Strong => match parse_etag_presence(headers) {
            EtagPresence::Strong(etag) => Some(SelectedValidator::StrongEtag(etag)),
            // RFC 9110 §13.1.5: MUST NOT use an HTTP-date when an ETag (even
            // weak) is present for the representation.
            EtagPresence::PresentUnusable(_) => None,
            EtagPresence::Absent => {
                extract_strong_last_modified(headers).map(|(header, unix_secs)| {
                    SelectedValidator::StrongLastModified { header, unix_secs }
                })
            }
        },
    }
}

impl SelectedValidator {
    /// Whether subsequent ranged `GET` requests carry an `If-Range` header.
    pub(super) fn sends_if_range(&self) -> bool {
        !matches!(self, Self::Unvalidated)
    }

    /// Return the `If-Range` header value to send on subsequent ranged `GET`
    /// requests, or `None` when unvalidated.
    pub(super) fn if_range_header(&self) -> Option<HeaderValue> {
        match self {
            Self::StrongEtag(val) | Self::StrongLastModified { header: val, .. } => {
                Some(val.clone())
            }
            Self::Unvalidated => None,
        }
    }

    /// Verify that a `206 Partial Content` part response still matches the
    /// selected strong validator (RFC 9110 §§8.8.3.2, 13.1.5, 15.3.7, 15.3.7.3).
    pub(super) fn validate_part_headers(&self, headers: &HeaderMap) -> Result<(), AioductError> {
        match self {
            Self::Unvalidated => Ok(()),
            Self::StrongEtag(expected) => match parse_etag_presence(headers) {
                EtagPresence::Strong(actual) if actual.as_bytes() == expected.as_bytes() => Ok(()),
                EtagPresence::Strong(actual) => Err(AioductError::ValidatorMismatch {
                    expected: String::from_utf8_lossy(expected.as_bytes()).into_owned(),
                    actual: Some(String::from_utf8_lossy(actual.as_bytes()).into_owned()),
                }),
                EtagPresence::PresentUnusable(actual) => Err(AioductError::ValidatorMismatch {
                    expected: String::from_utf8_lossy(expected.as_bytes()).into_owned(),
                    actual: Some(actual),
                }),
                EtagPresence::Absent => Err(AioductError::ValidatorMismatch {
                    expected: String::from_utf8_lossy(expected.as_bytes()).into_owned(),
                    actual: None,
                }),
            },
            Self::StrongLastModified {
                header: expected,
                unix_secs,
            } => {
                // Per RFC 9110 §15.3.7, a server generating a 206 in response
                // to If-Range SHOULD NOT repeat representation headers beyond
                // Date/Cache-Control/ETag/Expires/Content-Location/Vary, so an
                // omitted Last-Modified is legal. When present, it must match
                // the selected validator timestamp (RFC 9110 §§5.6.7, 13.1.5).
                let mut values = headers.get_all(LAST_MODIFIED).iter();
                let Some(first) = values.next() else {
                    return Ok(());
                };
                if values.next().is_some() {
                    return Err(AioductError::ValidatorMismatch {
                        expected: String::from_utf8_lossy(expected.as_bytes()).into_owned(),
                        actual: Some("<multiple Last-Modified headers>".to_owned()),
                    });
                }
                let trimmed = trim_ows(first.as_bytes());
                if trimmed == expected.as_bytes() {
                    return Ok(());
                }
                let now_secs = system_time_to_unix_secs(SystemTime::now());
                if let Ok(raw) = str::from_utf8(trimmed)
                    && let Some(parsed) = parse_strict_http_date_at(raw, now_secs)
                    && parsed.unix_secs == *unix_secs
                {
                    return Ok(());
                }
                Err(AioductError::ValidatorMismatch {
                    expected: String::from_utf8_lossy(expected.as_bytes()).into_owned(),
                    actual: Some(String::from_utf8_lossy(trimmed).into_owned()),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strong_etag_parsed_and_trimmed() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static(" \t\"v1-abc\"\t "));
        assert_eq!(
            extract_validator(&headers, Validator::Strong),
            Some(SelectedValidator::StrongEtag(HeaderValue::from_static(
                "\"v1-abc\""
            )))
        );
        assert_eq!(
            extract_validator(&headers, Validator::StrongEtag),
            Some(SelectedValidator::StrongEtag(HeaderValue::from_static(
                "\"v1-abc\""
            )))
        );
    }

    #[test]
    fn empty_strong_etag_is_valid_per_rfc9110() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("\"\""));
        assert_eq!(
            extract_validator(&headers, Validator::StrongEtag),
            Some(SelectedValidator::StrongEtag(HeaderValue::from_static(
                "\"\""
            )))
        );
    }

    #[test]
    fn weak_etag_blocks_last_modified_fallback() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("W/\"v1\""));
        headers.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        headers.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:29:05 GMT"),
        );

        assert_eq!(extract_validator(&headers, Validator::Strong), None);
        assert_eq!(extract_validator(&headers, Validator::StrongEtag), None);
        assert_eq!(
            extract_validator(&headers, Validator::None),
            Some(SelectedValidator::Unvalidated)
        );
    }

    #[test]
    fn malformed_or_duplicate_etag_rejected_and_blocks_last_modified() {
        for bad in ["unquoted", "w/\"lower\"", "\"has space\"", "\"bad\"quote\""] {
            let mut headers = HeaderMap::new();
            headers.insert(ETAG, HeaderValue::from_static(bad));
            headers.insert(
                LAST_MODIFIED,
                HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
            );
            headers.insert(
                DATE,
                HeaderValue::from_static("Wed, 21 Oct 2015 07:29:05 GMT"),
            );
            assert_eq!(
                extract_validator(&headers, Validator::Strong),
                None,
                "bad ETag `{bad}` must not qualify"
            );
        }

        let mut dup = HeaderMap::new();
        dup.append(ETAG, HeaderValue::from_static("\"a\""));
        dup.append(ETAG, HeaderValue::from_static("\"a\""));
        dup.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        dup.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:29:05 GMT"),
        );
        assert_eq!(extract_validator(&dup, Validator::Strong), None);
    }

    #[test]
    fn strong_last_modified_requires_a_clock_skew_margin() {
        let mut strong = HeaderMap::new();
        strong.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        for date in [
            "Wed, 21 Oct 2015 07:28:01 GMT",
            "Wed, 21 Oct 2015 07:28:59 GMT",
        ] {
            strong.insert(DATE, HeaderValue::from_static(date));
            assert_eq!(extract_validator(&strong, Validator::Strong), None);
        }
        strong.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
        );
        assert_eq!(
            extract_validator(&strong, Validator::Strong),
            Some(SelectedValidator::StrongLastModified {
                header: HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
                unix_secs: 1_445_412_480,
            })
        );
        assert_eq!(extract_validator(&strong, Validator::StrongEtag), None);

        // Equal Date == Last-Modified is weak (RFC 9110 §8.8.2.2).
        let mut equal = HeaderMap::new();
        equal.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        equal.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert_eq!(extract_validator(&equal, Validator::Strong), None);

        // Date earlier than Last-Modified is weak.
        let mut earlier = HeaderMap::new();
        earlier.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:05 GMT"),
        );
        earlier.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert_eq!(extract_validator(&earlier, Validator::Strong), None);

        // Missing Date makes Last-Modified weak.
        let mut no_date = HeaderMap::new();
        no_date.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert_eq!(extract_validator(&no_date, Validator::Strong), None);
    }

    #[test]
    fn validate_part_headers_enforces_strong_etag_and_last_modified() {
        let etag_val = SelectedValidator::StrongEtag(HeaderValue::from_static("\"v1\""));

        let mut matching = HeaderMap::new();
        matching.insert(ETAG, HeaderValue::from_static("\"v1\""));
        assert!(etag_val.validate_part_headers(&matching).is_ok());

        let mut changed = HeaderMap::new();
        changed.insert(ETAG, HeaderValue::from_static("\"v2\""));
        let err = etag_val.validate_part_headers(&changed).unwrap_err();
        assert!(matches!(
            err,
            AioductError::ValidatorMismatch {
                ref expected,
                actual: Some(ref actual),
            } if expected == "\"v1\"" && actual == "\"v2\""
        ));

        let mut weak = HeaderMap::new();
        weak.insert(ETAG, HeaderValue::from_static("W/\"v1\""));
        assert!(
            etag_val
                .validate_part_headers(&weak)
                .unwrap_err()
                .is_validator_mismatch()
        );

        let missing = HeaderMap::new();
        let err = etag_val.validate_part_headers(&missing).unwrap_err();
        assert!(matches!(
            err,
            AioductError::ValidatorMismatch {
                ref expected,
                actual: None,
            } if expected == "\"v1\""
        ));

        let lm_val = SelectedValidator::StrongLastModified {
            header: HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
            unix_secs: 1_445_412_480,
        };
        // Omitted Last-Modified on 206 to If-Range is allowed (RFC 9110 §15.3.7).
        assert!(lm_val.validate_part_headers(&HeaderMap::new()).is_ok());

        let mut same_lm = HeaderMap::new();
        same_lm.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert!(lm_val.validate_part_headers(&same_lm).is_ok());

        let mut changed_lm = HeaderMap::new();
        changed_lm.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
        );
        assert!(
            lm_val
                .validate_part_headers(&changed_lm)
                .unwrap_err()
                .is_validator_mismatch()
        );
    }

    #[test]
    fn strict_http_date_parses_all_three_rfc9110_formats_and_sliding_window() {
        // 2026-12-11T00:00:00Z
        let now_2026 = assemble_http_date(2026, 12, 11, 0, 0, 0).unwrap().unix_secs;

        // IMF-fixdate (Wed, 21 Oct 2015 07:28:00 GMT == 1445412480).
        assert_eq!(
            parse_strict_http_date_at("Wed, 21 Oct 2015 07:28:00 GMT", now_2026)
                .map(|d| d.unix_secs),
            Some(1_445_412_480)
        );

        // asctime-date with 1-digit (SP DIGIT) and 2-digit day.
        assert_eq!(
            parse_strict_http_date_at("Sun Nov  6 08:49:37 1994", now_2026),
            assemble_http_date(1994, 11, 6, 8, 49, 37)
        );
        assert_eq!(
            parse_strict_http_date_at("Wed Oct 21 07:28:00 2015", now_2026).map(|d| d.unix_secs),
            Some(1_445_412_480)
        );

        // rfc850-date with RFC 9110 §5.6.7 50-year sliding window.
        assert_eq!(
            parse_strict_http_date_at("Sunday, 06-Nov-94 08:49:37 GMT", now_2026),
            assemble_http_date(1994, 11, 6, 8, 49, 37)
        );
        // Exactly 50 years in future stays in 2076; 1 second past wraps to 1976.
        assert_eq!(
            parse_strict_http_date_at("Friday, 11-Dec-76 00:00:00 GMT", now_2026),
            assemble_http_date(2076, 12, 11, 0, 0, 0)
        );
        assert_eq!(
            parse_strict_http_date_at("Saturday, 11-Dec-76 00:00:01 GMT", now_2026),
            assemble_http_date(1976, 12, 11, 0, 0, 1)
        );
        // Century wrap forward near 2095: `05` resolves to 2105 (10y future, not 90y past).
        let now_2095 = assemble_http_date(2095, 6, 1, 0, 0, 0).unwrap().unix_secs;
        assert_eq!(
            parse_strict_http_date_at("Thursday, 01-Jan-05 00:00:00 GMT", now_2095),
            assemble_http_date(2105, 1, 1, 0, 0, 0)
        );

        // Pre-1970 dates preserve exact ordering without UNIX_EPOCH clamping.
        let dec_1969 = parse_strict_http_date_at("Wed, 31 Dec 1969 23:59:59 GMT", now_2026)
            .unwrap()
            .unix_secs;
        let jan_1970 = parse_strict_http_date_at("Thu, 01 Jan 1970 00:00:00 GMT", now_2026)
            .unwrap()
            .unix_secs;
        assert_eq!(jan_1970 - dec_1969, 1);

        // RFC 9110 §5.6.7: outgoing If-Range generated from obs-date uses IMF-fixdate.
        for obs in ["Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994"] {
            let mut headers = HeaderMap::new();
            headers.insert(LAST_MODIFIED, HeaderValue::from_static(obs));
            headers.insert(
                DATE,
                HeaderValue::from_static("Sun, 06 Nov 1994 08:50:40 GMT"),
            );
            let selected = extract_validator(&headers, Validator::Strong).unwrap();
            assert_eq!(
                selected.if_range_header(),
                Some(HeaderValue::from_static("Sun, 06 Nov 1994 08:49:37 GMT"))
            );
            // Echoed obs-date or IMF-fixdate both validate on 206; changed date fails.
            let mut echo_obs = HeaderMap::new();
            echo_obs.insert(LAST_MODIFIED, HeaderValue::from_static(obs));
            assert!(selected.validate_part_headers(&echo_obs).is_ok());

            let mut echo_imf = HeaderMap::new();
            echo_imf.insert(
                LAST_MODIFIED,
                HeaderValue::from_static("Sun, 06 Nov 1994 08:49:37 GMT"),
            );
            assert!(selected.validate_part_headers(&echo_imf).is_ok());
        }
    }

    #[test]
    fn strict_http_date_rejects_malformed_and_quoted_last_modified_values() {
        let now = assemble_http_date(2026, 12, 11, 0, 0, 0).unwrap().unix_secs;
        for bad in [
            // Leading DQUOTE would be misparsed as an ETag in If-Range (RFC 9110 §13.1.5).
            "\"v1\" 21 Oct 2015 07:28:00 GMT",
            "\"Wed, 21 Oct 2015 07:28:00 GMT\"",
            // Invalid or wrong-case weekday / month / zone.
            "Foo, 21 Oct 2015 07:28:00 GMT",
            "wed, 21 Oct 2015 07:28:00 GMT",
            "Wed, 21 oct 2015 07:28:00 GMT",
            "Wed, 21 Oct 2015 07:28:00 UTC",
            // Extra whitespace, missing comma, single-digit fields.
            "Wed,  21 Oct 2015 07:28:00 GMT",
            "Wed 21 Oct 2015 07:28:00 GMT",
            "Wed, 1 Oct 2015 07:28:00 GMT",
            "Wed, 21 Oct 2015 7:28:00 GMT",
            // Invalid calendar dates / times.
            "Wed, 29 Feb 2015 07:28:00 GMT",
            "Wed, 31 Feb 2016 07:28:00 GMT",
            "Wed, 00 Oct 2015 07:28:00 GMT",
            "Wed, 21 Oct 2015 24:00:00 GMT",
            // Malformed rfc850 / asctime.
            "Wed, 21-Oct-15 07:28:00 GMT",
            "Sunday, 21-Oct-2015 07:28:00 GMT",
            "Sun Nov 6 08:49:37 1994",
            "Sun Nov  0 08:49:37 1994",
        ] {
            assert_eq!(
                parse_strict_http_date_at(bad, now),
                None,
                "malformed HTTP-date `{bad}` must be rejected"
            );

            let mut headers = HeaderMap::new();
            headers.insert(LAST_MODIFIED, HeaderValue::from_str(bad).unwrap());
            headers.insert(
                DATE,
                HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
            );
            assert_eq!(
                extract_validator(&headers, Validator::Strong),
                None,
                "malformed Last-Modified `{bad}` must not qualify for If-Range"
            );
        }
    }
}
