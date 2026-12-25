#![no_main]

use std::cell::Cell;
use std::time::{Duration, UNIX_EPOCH};

use aioduct::__fuzz::http_date::{assemble_http_date, format_imf_fixdate};
use aioduct::__fuzz::retry_after::{
    FuzzRetryAfterKind, parse_retry_after, parse_retry_after_at, parse_retry_after_kind_with,
};
use arbitrary::Unstructured;
use http::HeaderMap;
use http::header::{HeaderValue, RETRY_AFTER};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_retry_after(data);
    fuzz_structured_retry_after(data);
});

fn fuzz_raw_retry_after(data: &[u8]) {
    let fixed_now = UNIX_EPOCH + Duration::from_secs(1_780_000_000);
    let subsec_now = UNIX_EPOCH + Duration::new(1_780_000_000, 350_000_000);

    let mut single = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_bytes(data) {
        single.append(RETRY_AFTER, value);
    }
    let _ = parse_retry_after(&single);
    let _ = parse_retry_after_at(&single, UNIX_EPOCH);
    let _ = parse_retry_after_at(&single, fixed_now);
    let _ = parse_retry_after_at(&single, subsec_now);
    if let Some(pre_epoch) = UNIX_EPOCH.checked_sub(Duration::new(120, 400_000_000)) {
        let _ = parse_retry_after_at(&single, pre_epoch);
    }

    // Duplicate Retry-After headers must always be rejected (RFC 9110 §5.3 / §10.2.3).
    let mut multi = HeaderMap::new();
    for line in data.split(|&b| b == b'\n').take(8) {
        if let Ok(value) = HeaderValue::from_bytes(line) {
            multi.append(RETRY_AFTER, value);
        }
    }
    if multi.get_all(RETRY_AFTER).iter().count() > 1 {
        let multi_wall_calls = Cell::new(0usize);
        assert_eq!(
            parse_retry_after_kind_with(&multi, || {
                multi_wall_calls.set(multi_wall_calls.get() + 1);
                fixed_now
            }),
            None,
            "duplicate Retry-After headers must return None"
        );
        assert_eq!(
            multi_wall_calls.get(),
            0,
            "duplicate Retry-After headers must not sample wall clock"
        );
        assert_eq!(
            parse_retry_after_at(&multi, fixed_now),
            None,
            "duplicate Retry-After headers must return None"
        );
    }

    // Non-UTF-8 bytes in Retry-After must return None without sampling wall time.
    let mut non_utf8 = HeaderMap::new();
    non_utf8.insert(
        RETRY_AFTER,
        HeaderValue::from_bytes(b"\x80\xff").expect("valid obs-text HeaderValue"),
    );
    assert_eq!(parse_retry_after_at(&non_utf8, fixed_now), None);
    let wall_calls = Cell::new(0usize);
    assert_eq!(
        parse_retry_after_kind_with(&non_utf8, || {
            wall_calls.set(wall_calls.get() + 1);
            fixed_now
        }),
        None
    );
    assert_eq!(wall_calls.get(), 0);
}

fn fuzz_structured_retry_after(data: &[u8]) {
    let mut u = Unstructured::new(data);

    let Ok(now_secs) = u.int_in_range(100_000u64..=3_000_000_000) else {
        return;
    };
    let Ok(now_nanos) = u.int_in_range(0u32..=999_999_999) else {
        return;
    };
    let now = UNIX_EPOCH + Duration::new(now_secs, now_nanos);

    let Ok(ows_left_len) = u.int_in_range(0usize..=4) else {
        return;
    };
    let Ok(ows_right_len) = u.int_in_range(0usize..=4) else {
        return;
    };
    let Ok(ows_left) = gen_ows(&mut u, ows_left_len) else {
        return;
    };
    let Ok(ows_right) = gen_ows(&mut u, ows_right_len) else {
        return;
    };

    let Ok(mode) = u.int_in_range(0u8..=2) else {
        return;
    };

    match mode {
        0 => {
            // delay-seconds: normal u64, leading zeros, or overflowing digits.
            let Ok(kind) = u.int_in_range(0u8..=2) else {
                return;
            };
            let (digits, expected_secs) = match kind {
                0 => {
                    let Ok(secs) = u.arbitrary::<u64>() else {
                        return;
                    };
                    let Ok(leading_zeros) = u.int_in_range(0usize..=4) else {
                        return;
                    };
                    (format!("{}{secs}", "0".repeat(leading_zeros)), secs)
                }
                1 => (u64::MAX.to_string(), u64::MAX),
                _ => {
                    let Ok(extra) = u.int_in_range(21usize..=40) else {
                        return;
                    };
                    ("9".repeat(extra), u64::MAX)
                }
            };

            let raw = format!("{ows_left}{digits}{ows_right}");
            let headers = single_header(&raw);
            let wall_calls = Cell::new(0usize);
            assert_eq!(
                parse_retry_after_kind_with(&headers, || {
                    wall_calls.set(wall_calls.get() + 1);
                    now
                }),
                Some(FuzzRetryAfterKind::DelaySeconds(Duration::from_secs(
                    expected_secs
                ))),
                "delay-seconds kind mismatch for {raw:?}"
            );
            assert_eq!(
                wall_calls.get(),
                0,
                "delay-seconds must never sample wall clock"
            );
            assert_eq!(
                parse_retry_after_at(&headers, now),
                Some(Duration::from_secs(expected_secs)),
                "delay-seconds mismatch for {raw:?}"
            );

            // Adding a duplicate header must reject the entire field without sampling wall time.
            let mut dup = headers.clone();
            dup.append(
                RETRY_AFTER,
                HeaderValue::from_str(&raw).expect("valid header"),
            );
            assert_eq!(
                parse_retry_after_kind_with(&dup, || {
                    wall_calls.set(wall_calls.get() + 1);
                    now
                }),
                None
            );
            assert_eq!(wall_calls.get(), 0);
            assert_eq!(parse_retry_after_at(&dup, now), None);

            // Signs and comma lists must be rejected.
            for bad in [
                format!("+{digits}"),
                format!("-{digits}"),
                format!("{digits}, {digits}"),
                format!("{digits}s"),
            ] {
                assert_eq!(
                    parse_retry_after_at(&single_header(&bad), now),
                    None,
                    "malformed delay-seconds accepted: {bad:?}"
                );
            }
        }
        1 => {
            // HTTP-date: future, exact-now, or past timestamp with subsecond `now`.
            let Ok(delta) = u.int_in_range(-86_400i64..=86_400 * 365) else {
                return;
            };
            let target_secs = i64::try_from(now_secs).unwrap_or(0) + delta;
            let (year, month, day, hour, min, sec) = civil_from_unix_secs(target_secs);
            let Some(date) = assemble_http_date(year, month, day, hour, min, sec) else {
                return;
            };
            let imf = format_imf_fixdate(date).expect("valid IMF-fixdate");
            let imf_str = imf.to_str().expect("ASCII");
            let padded = format!("{ows_left}{imf_str}{ows_right}");

            let expected = if target_secs <= i64::try_from(now_secs).unwrap_or(0) {
                Duration::ZERO
            } else {
                let diff = target_secs.abs_diff(i64::try_from(now_secs).unwrap_or(0));
                if now_nanos == 0 {
                    Duration::from_secs(diff)
                } else {
                    Duration::new(diff - 1, 1_000_000_000 - now_nanos)
                }
            };

            let headers = single_header(&padded);
            let wall_calls = Cell::new(0usize);
            assert_eq!(
                parse_retry_after_kind_with(&headers, || {
                    wall_calls.set(wall_calls.get() + 1);
                    now
                }),
                Some(FuzzRetryAfterKind::HttpDateDelay(expected)),
                "HTTP-date kind mismatch for {padded:?} at now=({now_secs}, {now_nanos})"
            );
            assert_eq!(
                wall_calls.get(),
                1,
                "HTTP-date must sample wall clock exactly once"
            );
            assert_eq!(
                parse_retry_after_at(&headers, now),
                Some(expected),
                "HTTP-date Retry-After mismatch for {padded:?} at now=({now_secs}, {now_nanos})"
            );

            // Duplicate date headers must return None without sampling wall time.
            let mut dup = headers;
            dup.append(RETRY_AFTER, imf);
            wall_calls.set(0);
            assert_eq!(
                parse_retry_after_kind_with(&dup, || {
                    wall_calls.set(wall_calls.get() + 1);
                    now
                }),
                None
            );
            assert_eq!(wall_calls.get(), 0);
            assert_eq!(parse_retry_after_at(&dup, now), None);
        }
        _ => {
            // Empty / OWS-only header must return None without sampling wall time.
            let blank = format!("{ows_left}{ows_right}");
            let blank_headers = single_header(&blank);
            let wall_calls = Cell::new(0usize);
            assert_eq!(
                parse_retry_after_kind_with(&blank_headers, || {
                    wall_calls.set(wall_calls.get() + 1);
                    now
                }),
                None
            );
            assert_eq!(wall_calls.get(), 0);
            assert_eq!(parse_retry_after_at(&blank_headers, now), None);

            // Pre-epoch `now` with epoch Retry-After date must compute exact positive delay.
            if let Some(pre_now) = UNIX_EPOCH.checked_sub(Duration::new(60, now_nanos)) {
                let headers = single_header("Thu, 01 Jan 1970 00:00:00 GMT");
                let expected = if now_nanos == 0 {
                    Duration::from_secs(60)
                } else {
                    Duration::new(60, now_nanos)
                };
                assert_eq!(parse_retry_after_at(&headers, pre_now), Some(expected));
            }
        }
    }
}

fn single_header(val: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        RETRY_AFTER,
        HeaderValue::from_str(val).expect("valid ASCII header value"),
    );
    headers
}

fn gen_ows(u: &mut Unstructured<'_>, len: usize) -> arbitrary::Result<String> {
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        out.push(if u.arbitrary::<bool>()? { ' ' } else { '\t' });
    }
    Ok(out)
}

fn civil_from_unix_secs(unix_secs: i64) -> (i64, u8, u8, u8, u8, u8) {
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    let hour = (rem / 3600) as u8;
    let min = ((rem % 3600) / 60) as u8;
    let sec = (rem % 60) as u8;
    (year, m as u8, d as u8, hour, min, sec)
}
