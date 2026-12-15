#![no_main]

use std::time::{Duration, UNIX_EPOCH};

use aioduct::__fuzz::http_date::{
    ParsedDate, assemble_http_date, format_imf_fixdate, parse_http_date, parse_strict_http_date_at,
    system_time_to_unix_secs_and_nanos,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;

const SHORT_DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const LONG_DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_http_date(data);
    fuzz_structured_http_date(data);
});

fn fuzz_raw_http_date(data: &[u8]) {
    let fuzzer_now = if data.len() >= 8 {
        i64::from_le_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ])
    } else {
        1_780_000_000
    };

    if let Ok(text) = std::str::from_utf8(data) {
        exercise_raw_str(text, fuzzer_now);
        if data.len() > 8
            && let Ok(tail) = std::str::from_utf8(&data[8..])
        {
            exercise_raw_str(tail, fuzzer_now);
        }
    }

    let lossy = String::from_utf8_lossy(data);
    exercise_raw_str(&lossy, fuzzer_now);
}

fn exercise_raw_str(text: &str, fuzzer_now: i64) {
    let _ = parse_http_date(text);

    for now_secs in [0i64, -1, 1_780_000_000, i64::MIN, i64::MAX, fuzzer_now] {
        if let Some(parsed) = parse_strict_http_date_at(text, now_secs) {
            verify_parsed_date(text, parsed);
        }
    }

    // Non-OWS whitespace must always be rejected by parse_http_date.
    let trimmed = text.trim_matches([' ', '\t']);
    if !trimmed.is_empty() && parse_strict_http_date_at(trimmed, 1_780_000_000).is_some() {
        for bad_pad in ["\r", "\n", "\x0b", "\x0c"] {
            assert!(
                parse_http_date(&format!("{bad_pad}{trimmed}")).is_none(),
                "non-OWS leading pad accepted: {bad_pad:?} + {trimmed:?}"
            );
            assert!(
                parse_http_date(&format!("{trimmed}{bad_pad}")).is_none(),
                "non-OWS trailing pad accepted: {trimmed:?} + {bad_pad:?}"
            );
        }
    }
}

fn verify_parsed_date(raw: &str, parsed: ParsedDate) {
    assert!(
        (0..=9999).contains(&parsed.year),
        "parsed year out of range: {parsed:?}"
    );
    assert!(
        (1..=12).contains(&parsed.month),
        "parsed month out of range: {parsed:?}"
    );
    assert!(
        (1..=31).contains(&parsed.day),
        "parsed day out of range: {parsed:?}"
    );
    assert!(parsed.hour <= 23, "parsed hour out of range: {parsed:?}");
    assert!(parsed.min <= 59, "parsed min out of range: {parsed:?}");
    assert!(parsed.sec <= 60, "parsed sec out of range: {parsed:?}");

    // RFC 9110 §13.1.5 If-Range invariant: no valid HTTP-date has DQUOTE in first 3 bytes.
    assert!(
        !raw.as_bytes().iter().take(3).any(|&b| b == b'"'),
        "valid HTTP-date contained DQUOTE in first 3 bytes: {raw:?}"
    );

    assert_eq!(
        assemble_http_date(
            parsed.year,
            parsed.month,
            parsed.day,
            parsed.hour,
            parsed.min,
            parsed.sec,
        ),
        Some(parsed),
        "assemble_http_date disagreed with parsed date: {parsed:?}"
    );

    let formatted = format_imf_fixdate(parsed).expect("valid ParsedDate must format");
    let formatted_str = formatted.to_str().expect("IMF-fixdate must be ASCII");
    assert_eq!(formatted_str.len(), 29);
    assert!(formatted_str.ends_with(" GMT"));

    // IMF-fixdate has a 4-digit year so it must parse identically regardless of `now_secs`.
    let reparsed_epoch = parse_strict_http_date_at(formatted_str, 0);
    let reparsed_future = parse_strict_http_date_at(formatted_str, 4_000_000_000);
    assert_eq!(reparsed_epoch, Some(parsed));
    assert_eq!(reparsed_future, Some(parsed));
}

fn fuzz_structured_http_date(data: &[u8]) {
    let mut u = Unstructured::new(data);

    let Ok(year) = u.int_in_range(0i64..=9999) else {
        return;
    };
    let Ok(month) = u.int_in_range(1u8..=12) else {
        return;
    };
    let Ok(day) = u.int_in_range(0u8..=32) else {
        return;
    };
    let Ok(hour) = u.int_in_range(0u8..=25) else {
        return;
    };
    let Ok(min) = u.int_in_range(0u8..=61) else {
        return;
    };
    let Ok(sec) = u.int_in_range(0u8..=62) else {
        return;
    };
    let Ok(day_idx) = u.int_in_range(0usize..=6) else {
        return;
    };
    let Ok(now_year) = u.int_in_range(1900i64..=2200) else {
        return;
    };
    let Ok(now_month) = u.int_in_range(1u8..=12) else {
        return;
    };
    let Ok(now_day) = u.int_in_range(1u8..=28) else {
        return;
    };
    let Ok(now_hour) = u.int_in_range(0u8..=23) else {
        return;
    };
    let Ok(now_min) = u.int_in_range(0u8..=59) else {
        return;
    };
    let Ok(now_sec) = u.int_in_range(0u8..=59) else {
        return;
    };

    let now_date = assemble_http_date(now_year, now_month, now_day, now_hour, now_min, now_sec)
        .expect("valid now date");
    let now_secs = now_date.unix_secs;

    let expected_valid = is_valid_calendar(year, month, day, hour, min, sec);
    let month_name = MONTHS[usize::from(month - 1)];
    let short_day = SHORT_DAYS[day_idx];
    let long_day = LONG_DAYS[day_idx];

    let imf =
        format!("{short_day}, {day:02} {month_name} {year:04} {hour:02}:{min:02}:{sec:02} GMT");
    let asctime_space =
        format!("{short_day} {month_name} {day:2} {hour:02}:{min:02}:{sec:02} {year:04}");
    let asctime_zero =
        format!("{short_day} {month_name} {day:02} {hour:02}:{min:02}:{sec:02} {year:04}");

    let parsed_imf = parse_strict_http_date_at(&imf, now_secs);
    let parsed_asc_space = parse_strict_http_date_at(&asctime_space, now_secs);
    let parsed_asc_zero = parse_strict_http_date_at(&asctime_zero, now_secs);

    assert_eq!(
        parsed_imf.is_some(),
        expected_valid,
        "IMF validity mismatch for {imf}"
    );
    assert_eq!(
        parsed_imf, parsed_asc_space,
        "asctime space mismatch for {asctime_space}"
    );
    assert_eq!(
        parsed_imf, parsed_asc_zero,
        "asctime zero mismatch for {asctime_zero}"
    );

    if let Some(parsed) = parsed_imf {
        verify_parsed_date(&imf, parsed);

        // Leap second (sec == 60) must land 1 second after sec == 59 of the same minute.
        if sec == 60 {
            let prev = assemble_http_date(year, month, day, hour, min, 59).expect("sec 59 valid");
            assert_eq!(parsed.unix_secs, prev.unix_secs + 1);
        }

        // Case sensitivity: lowercasing month or GMT must fail.
        let lower_gmt =
            format!("{short_day}, {day:02} {month_name} {year:04} {hour:02}:{min:02}:{sec:02} gmt");
        assert!(parse_strict_http_date_at(&lower_gmt, now_secs).is_none());
        let utc =
            format!("{short_day}, {day:02} {month_name} {year:04} {hour:02}:{min:02}:{sec:02} UTC");
        assert!(parse_strict_http_date_at(&utc, now_secs).is_none());

        // OWS trimming round-trip through parse_http_date and SystemTime conversion.
        let padded = format!(" \t{imf}\t ");
        let expected_sys = if parsed.unix_secs < 0 {
            UNIX_EPOCH.checked_sub(Duration::from_secs(parsed.unix_secs.unsigned_abs()))
        } else {
            UNIX_EPOCH.checked_add(Duration::from_secs(parsed.unix_secs.unsigned_abs()))
        };
        assert_eq!(parse_http_date(&padded), expected_sys);
        if let Some(sys) = expected_sys {
            assert_eq!(
                system_time_to_unix_secs_and_nanos(sys),
                (parsed.unix_secs, 0)
            );
            // Verify pre-epoch subsecond flooring when subtracting 250ms stays representable.
            if let Some(sub) = sys.checked_sub(Duration::from_millis(250)) {
                assert_eq!(
                    system_time_to_unix_secs_and_nanos(sub),
                    (parsed.unix_secs - 1, 750_000_000)
                );
            }
        }
    }

    // RFC 850 50-year sliding window check.
    let yy = (year % 100) as u8;
    let rfc850 =
        format!("{long_day}, {day:02}-{month_name}-{yy:02} {hour:02}:{min:02}:{sec:02} GMT");
    let parsed_850 = parse_strict_http_date_at(&rfc850, now_secs);

    let cutoff = (
        now_year + 50,
        now_month,
        now_day,
        now_hour,
        now_min,
        now_sec,
    );
    let mut expected_850_year = (now_year / 100) * 100 + i64::from(yy);
    if (expected_850_year, month, day, hour, min, sec) > cutoff {
        expected_850_year -= 100;
    } else if (expected_850_year + 100, month, day, hour, min, sec) <= cutoff {
        expected_850_year += 100;
    }
    let expected_850 = if is_valid_calendar(expected_850_year, month, day, hour, min, sec) {
        assemble_http_date(expected_850_year, month, day, hour, min, sec)
    } else {
        None
    };
    assert_eq!(
        parsed_850, expected_850,
        "rfc850 sliding window mismatch for {rfc850} at now=({now_year}-{now_month}-{now_day} {now_hour}:{now_min}:{now_sec})"
    );
    if let Some(resolved) = parsed_850 {
        let tup = (
            resolved.year,
            resolved.month,
            resolved.day,
            resolved.hour,
            resolved.min,
            resolved.sec,
        );
        assert!(tup <= cutoff, "rfc850 resolved >50 years in future");
        assert!(
            (
                resolved.year + 100,
                resolved.month,
                resolved.day,
                resolved.hour,
                resolved.min,
                resolved.sec,
            ) > cutoff,
            "rfc850 resolved too far in past"
        );
    }
}

fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn is_valid_calendar(year: i64, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> bool {
    if !(0..=9999).contains(&year) || hour > 23 || min > 59 || sec > 60 {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day >= 1 && day <= max_day
}
