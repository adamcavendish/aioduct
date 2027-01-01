use aioduct::__fuzz::chunk_download::{
    DownloadConfig, ExpectedChunkRange, HeadProbe, OmittedEncodingPolicy, PartSizing,
    SelectedValidator, accept_ranges_supports_bytes, classify_head_probe, extract_validator,
    finish_head_probe, plan_ranges, reconcile_part_encodings, trim_ows, validate_part_headers,
    validate_probe_get_headers,
};
use aioduct::__fuzz::content_range::is_multipart_byteranges;
use aioduct::__fuzz::decompress::parse_content_encodings;
use aioduct::__fuzz::message_framing::parse_content_length;
use aioduct::chunk_download::{Probe, Validator};
use aioduct::error::AioductError;
use http::header::{CONTENT_RANGE, DATE, ETAG, LAST_MODIFIED};
use http::{HeaderMap, HeaderValue, StatusCode, Uri};

use crate::runtime::*;
use crate::types::*;

// ── 1. Validator invariants (chunk_download/validator.rs) ────────────────────

pub(crate) fn check_validator_invariants(
    probe_headers: &HeaderMap,
    part_headers: &HeaderMap,
    lm_unix_secs: u64,
    date_delta_secs: i16,
) {
    let strong = extract_validator(probe_headers, Validator::Strong, FUZZ_WALL_TIME);
    let strong_etag = extract_validator(probe_headers, Validator::StrongEtag, FUZZ_WALL_TIME);
    let unvalidated = extract_validator(probe_headers, Validator::None, FUZZ_WALL_TIME);

    // Validator::None always yields Unvalidated, sends no If-Range, and accepts any part headers.
    assert_eq!(unvalidated, Some(SelectedValidator::Unvalidated));
    if let Some(ref val) = unvalidated {
        assert!(!val.sends_if_range());
        assert!(val.if_range_header().is_none());
        assert!(
            val.validate_part_headers(part_headers, FUZZ_WALL_TIME)
                .is_ok()
        );
    }

    // Validator::StrongEtag never returns StrongLastModified or Unvalidated.
    assert!(
        !matches!(
            strong_etag,
            Some(SelectedValidator::StrongLastModified(_) | SelectedValidator::Unvalidated)
        ),
        "Validator::StrongEtag returned non-etag validator: {strong_etag:?}"
    );

    let etag_count = probe_headers.get_all(ETAG).iter().count();

    match &strong {
        Some(SelectedValidator::StrongEtag(val)) => {
            assert_eq!(etag_count, 1);
            assert_eq!(strong_etag, strong);
            let bytes = val.as_bytes();
            assert!(bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"');
            assert!(
                bytes[1..bytes.len() - 1]
                    .iter()
                    .all(|&b| is_valid_etagc_oracle(b))
            );
            assert!(
                strong
                    .as_ref()
                    .is_some_and(SelectedValidator::sends_if_range)
            );
            assert_eq!(
                strong.as_ref().and_then(SelectedValidator::if_range_header),
                Some(val.clone())
            );

            // Exact match (including OWS) must succeed.
            let mut exact = HeaderMap::new();
            exact.insert(ETAG, val.clone());
            assert!(
                strong
                    .as_ref()
                    .is_some_and(|v| v.validate_part_headers(&exact, FUZZ_WALL_TIME).is_ok())
            );

            // Missing ETag must fail with ValidatorMismatch.
            let empty_res = strong
                .as_ref()
                .map(|v| v.validate_part_headers(&HeaderMap::new(), FUZZ_WALL_TIME));
            assert!(matches!(empty_res, Some(Err(ref e)) if e.is_validator_mismatch()));

            // Weak version of the same opaque-tag must fail with ValidatorMismatch.
            let mut weak_bytes = Vec::with_capacity(bytes.len() + 2);
            weak_bytes.extend_from_slice(b"W/");
            weak_bytes.extend_from_slice(bytes);
            if let Ok(weak_hv) = HeaderValue::from_bytes(&weak_bytes) {
                let mut weak_map = HeaderMap::new();
                weak_map.insert(ETAG, weak_hv);
                let weak_res = strong
                    .as_ref()
                    .map(|v| v.validate_part_headers(&weak_map, FUZZ_WALL_TIME));
                assert!(matches!(weak_res, Some(Err(ref e)) if e.is_validator_mismatch()));
            }

            // Duplicate ETag must fail with ValidatorMismatch.
            let mut dup = HeaderMap::new();
            dup.append(ETAG, val.clone());
            dup.append(ETAG, val.clone());
            let dup_res = strong
                .as_ref()
                .map(|v| v.validate_part_headers(&dup, FUZZ_WALL_TIME));
            assert!(matches!(dup_res, Some(Err(ref e)) if e.is_validator_mismatch()));
        }
        Some(SelectedValidator::StrongLastModified(val)) => {
            // RFC 9110 §13.1.5: Last-Modified must NEVER be chosen when any ETag header exists.
            assert_eq!(
                etag_count, 0,
                "StrongLastModified selected despite ETag presence: {probe_headers:?}"
            );
            assert!(strong_etag.is_none());
            assert!(!val.as_bytes().starts_with(b"\"") && !val.as_bytes().starts_with(b"W/"));
            assert!(
                strong
                    .as_ref()
                    .is_some_and(SelectedValidator::sends_if_range)
            );
            assert_eq!(
                strong.as_ref().and_then(SelectedValidator::if_range_header),
                Some(val.clone())
            );

            // Omitted Last-Modified on 206 is allowed (RFC 9110 §15.3.7).
            assert!(strong.as_ref().is_some_and(|v| {
                v.validate_part_headers(&HeaderMap::new(), FUZZ_WALL_TIME)
                    .is_ok()
            }));

            // Matching Last-Modified is allowed.
            let mut same = HeaderMap::new();
            same.insert(LAST_MODIFIED, val.clone());
            assert!(
                strong
                    .as_ref()
                    .is_some_and(|v| v.validate_part_headers(&same, FUZZ_WALL_TIME).is_ok())
            );

            // Unexpected ETag (strong, weak, or malformed) must fail.
            for bad_etag in ["\"v1\"", "W/\"v1\"", "not-an-etag"] {
                let mut with_etag = same.clone();
                with_etag.insert(ETAG, HeaderValue::from_static(bad_etag));
                let res = strong
                    .as_ref()
                    .map(|v| v.validate_part_headers(&with_etag, FUZZ_WALL_TIME));
                assert!(matches!(res, Some(Err(ref e)) if e.is_validator_mismatch()));
            }

            // Duplicate Last-Modified must fail.
            let mut dup = same;
            dup.append(LAST_MODIFIED, val.clone());
            let dup_res = strong
                .as_ref()
                .map(|v| v.validate_part_headers(&dup, FUZZ_WALL_TIME));
            assert!(matches!(dup_res, Some(Err(ref e)) if e.is_validator_mismatch()));
        }
        Some(SelectedValidator::Unvalidated) => {
            assert!(
                !matches!(strong, Some(SelectedValidator::Unvalidated)),
                "Validator::Strong must never return Unvalidated"
            );
        }
        None => {
            assert!(strong_etag.is_none());
        }
    }

    // Exercise validate_part_headers on fuzzed part_headers and verify postconditions.
    if let Some(ref sel) = strong {
        let res = sel.validate_part_headers(part_headers, FUZZ_WALL_TIME);
        if res.is_ok() {
            match sel {
                SelectedValidator::StrongEtag(exp) => {
                    let etags: Vec<_> = part_headers.get_all(ETAG).iter().collect();
                    assert_eq!(etags.len(), 1);
                    assert_eq!(trim_ows(etags[0].as_bytes()), exp.as_bytes());
                }
                SelectedValidator::StrongLastModified(_) => {
                    assert_eq!(part_headers.get_all(ETAG).iter().count(), 0);
                    assert!(part_headers.get_all(LAST_MODIFIED).iter().count() <= 1);
                }
                SelectedValidator::Unvalidated => {}
            }
        } else if let Err(ref err) = res {
            assert!(err.is_validator_mismatch());
        }
    }

    // Also exercise fixed StrongEtag and StrongLastModified validators against fuzzed part_headers.
    let fixed_etag = SelectedValidator::StrongEtag(HeaderValue::from_static(STRONG_ETAG_V1));
    if fixed_etag
        .validate_part_headers(part_headers, FUZZ_WALL_TIME)
        .is_ok()
    {
        let etags: Vec<_> = part_headers.get_all(ETAG).iter().collect();
        assert_eq!(etags.len(), 1);
        assert_eq!(trim_ows(etags[0].as_bytes()), STRONG_ETAG_V1.as_bytes());
    }
    let fixed_lm = SelectedValidator::StrongLastModified(HeaderValue::from_static(STRONG_LM_DATE));
    if fixed_lm
        .validate_part_headers(part_headers, FUZZ_WALL_TIME)
        .is_ok()
    {
        assert_eq!(part_headers.get_all(ETAG).iter().count(), 0);
        assert!(part_headers.get_all(LAST_MODIFIED).iter().count() <= 1);
    }

    // Structured 60-second clock-skew margin oracle (RFC 9110 §8.8.2.2 + Appendix B.4).
    let clamped_lm = lm_unix_secs % 4_102_444_800; // 1970..2100
    let delta = i64::from(date_delta_secs).clamp(-120, 300);
    if let Some(date_secs) = clamped_lm.checked_add_signed(delta)
        && date_secs < 4_102_444_800
        && let (Some(lm_hv), Some(date_hv)) = (
            unix_secs_to_imf_fixdate(clamped_lm),
            unix_secs_to_imf_fixdate(date_secs),
        )
    {
        let mut h = HeaderMap::new();
        h.insert(LAST_MODIFIED, lm_hv.clone());
        h.insert(DATE, date_hv);

        assert!(extract_validator(&h, Validator::StrongEtag, FUZZ_WALL_TIME).is_none());
        let got = extract_validator(&h, Validator::Strong, FUZZ_WALL_TIME);
        if delta >= 60 {
            assert_eq!(got, Some(SelectedValidator::StrongLastModified(lm_hv)));
        } else {
            assert_eq!(got, None);
        }

        // Weak ETag alongside qualifying Date/Last-Modified must still block fallback.
        h.insert(ETAG, HeaderValue::from_static("W/\"weak\""));
        assert_eq!(
            extract_validator(&h, Validator::Strong, FUZZ_WALL_TIME),
            None
        );
    }
}

// ── 2. Planning, HEAD probe, and 206 header validation (chunk_download/mod.rs)

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_planning_and_header_invariants(
    small_total: u64,
    huge_total: u64,
    sizing: FuzzPartSizing,
    concurrency: Option<usize>,
    head_status: u16,
    head_headers: &HeaderMap,
    head_trailing_body: &[u8],
    validator_policy: FuzzValidator,
    max_bytes: Option<u64>,
    probe_get_headers: &HeaderMap,
    probe_end: u64,
    part_headers: &HeaderMap,
    range_start: u64,
    range_end: u64,
    range_total: u64,
) {
    // 2a. DownloadConfig validation and probe_get_end invariants.
    let cfg = DownloadConfig {
        probe: Probe::Get,
        sizing: sizing.into(),
        concurrency,
        max_bytes,
        validator: validator_policy.into(),
        retry: None,
        no_decompression: false,
    };
    let expect_zero = matches!(
        cfg.sizing,
        PartSizing::Chunks(0) | PartSizing::ChunkBytes(0)
    ) || cfg.concurrency == Some(0);
    match cfg.validate() {
        Ok(()) => {
            assert!(!expect_zero);
            let p_end = cfg.probe_get_end();
            match cfg.sizing {
                PartSizing::Chunks(_) => assert_eq!(p_end, 0),
                PartSizing::ChunkBytes(sz) => match max_bytes {
                    Some(0) => assert_eq!(p_end, 0),
                    Some(limit) => assert_eq!(p_end, (sz - 1).min(limit - 1)),
                    None => assert_eq!(p_end, sz - 1),
                },
            }
        }
        Err(err) => {
            assert!(expect_zero);
            assert!(matches!(err, AioductError::ZeroLimit { .. }));
        }
    }

    // 2b. ExpectedChunkRange::new invariants.
    match ExpectedChunkRange::new(range_start, range_end, range_total) {
        Ok(r) => {
            assert!(range_start <= range_end && range_end < range_total);
            assert_eq!(r.start(), range_start);
            assert_eq!(r.end(), range_end);
            assert_eq!(r.total(), range_total);
            assert_eq!(r.len(), (range_end - range_start) + 1);
            let hv = r.range_header_value();
            assert!(hv.is_ok());
            if let Ok(hv) = hv {
                assert!(hv.as_bytes().starts_with(b"bytes="));
            }
        }
        Err(_) => {
            assert!(range_start > range_end || range_end >= range_total);
        }
    }

    // 2c. plan_ranges exact partition coverage on bounded totals.
    let safe_sizing = match sizing {
        FuzzPartSizing::Chunks(n) => PartSizing::Chunks(n.clamp(1, 32)),
        FuzzPartSizing::ChunkBytes(sz) => PartSizing::ChunkBytes(sz.clamp(1, 512)),
    };
    let bounded_total = small_total % 2049;
    let mut iter = plan_ranges(bounded_total, safe_sizing);
    let initial_rem = iter.remaining();
    let mut ranges = Vec::new();
    while let Some(r) = iter.next() {
        ranges.push(r);
        assert_eq!(
            iter.remaining(),
            initial_rem.saturating_sub(ranges.len() as u64)
        );
    }
    assert_eq!(iter.remaining(), 0);
    if bounded_total == 0 {
        assert!(ranges.is_empty());
    } else {
        assert!(!ranges.is_empty());
        assert_eq!(ranges[0].start(), 0);
        assert_eq!(ranges[ranges.len() - 1].end(), bounded_total - 1);
        let mut sum: u64 = 0;
        for (idx, r) in ranges.iter().enumerate() {
            assert!(r.start() <= r.end() && r.end() < bounded_total);
            assert_eq!(r.total(), bounded_total);
            assert_eq!(r.len(), (r.end() - r.start()) + 1);
            if idx > 0 {
                assert_eq!(
                    ranges[idx - 1].end() + 1,
                    r.start(),
                    "plan_ranges gap or overlap"
                );
            }
            sum += r.len();
        }
        assert_eq!(sum, bounded_total);
        match safe_sizing {
            PartSizing::Chunks(n) => {
                assert_eq!(ranges.len() as u64, (n as u64).min(bounded_total));
            }
            PartSizing::ChunkBytes(sz) => {
                assert_eq!(ranges.len() as u64, bounded_total.div_ceil(sz));
                for r in &ranges {
                    assert!(r.len() <= sz);
                }
            }
        }
    }

    // 2d. Lazy non-overflowing prefix check on huge totals (including u64::MAX).
    let huge_sizing = match sizing {
        FuzzPartSizing::Chunks(n) => PartSizing::Chunks(n.clamp(1, 64)),
        FuzzPartSizing::ChunkBytes(sz) => PartSizing::ChunkBytes(sz.max(1)),
    };
    let mut prev_end: Option<u64> = None;
    for r in plan_ranges(huge_total, huge_sizing).take(8) {
        assert!(r.start() <= r.end() && r.end() < huge_total);
        assert_eq!(r.total(), huge_total);
        assert!(r.len() >= 1);
        if let Some(pe) = prev_end {
            assert_eq!(pe + 1, r.start());
        } else {
            assert_eq!(r.start(), 0);
        }
        prev_end = Some(r.end());
    }

    // 2e. classify_head_probe and finish_head_probe invariants.
    let status = StatusCode::from_u16(head_status).unwrap_or(StatusCode::OK);
    let policy: Validator = validator_policy.into();
    let classified = classify_head_probe(status, head_headers, policy, max_bytes, FUZZ_WALL_TIME);

    match &classified {
        Ok(HeadProbe::Ranged {
            total_size,
            validator,
            ..
        }) => {
            assert!(matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ));
            assert!(*total_size > 0);
            assert!(max_bytes.is_none_or(|limit| *total_size <= limit));
            assert!(accept_ranges_supports_bytes(head_headers));
            assert_eq!(
                extract_validator(head_headers, policy, FUZZ_WALL_TIME).as_ref(),
                Some(validator)
            );
        }
        Ok(HeadProbe::FallbackGet) => {}
        Err(err) => {
            assert!(matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ));
            assert!(err.is_download_too_large());
            if let AioductError::DownloadTooLarge {
                limit_bytes,
                actual_bytes: Some(actual),
            } = err
            {
                assert!(actual > limit_bytes);
            }
        }
    }

    if let Ok(head_resp) = build_response(
        PRIMARY_URL,
        status,
        head_headers.clone(),
        FuzzBody::from_slice(head_trailing_body, 2, false),
    ) {
        let finished = block_on_cooperative(finish_head_probe(
            head_resp,
            policy,
            max_bytes,
            FUZZ_WALL_TIME,
        ));
        assert!(finished.is_some());
        if let Some(fin_res) = finished {
            match (&classified, &fin_res) {
                (Ok(a), Ok(b)) => assert_eq!(a, b),
                (Err(a), Err(b)) => {
                    assert_eq!(a.is_download_too_large(), b.is_download_too_large())
                }
                _ => {
                    assert!(
                        classified.is_ok() == fin_res.is_ok(),
                        "finish_head_probe disagreed with classify_head_probe"
                    );
                }
            }
        }
    }

    // 2f. validate_probe_get_headers invariants.
    if let Ok(parsed) = validate_probe_get_headers(probe_get_headers, probe_end) {
        assert!(!is_multipart_byteranges(probe_get_headers));
        assert_eq!(probe_get_headers.get_all(CONTENT_RANGE).iter().count(), 1);
        assert_eq!(parsed.first, 0);
        assert!(parsed.last <= probe_end);
        assert_eq!(parsed.len, (parsed.last - parsed.first) + 1);
        assert!(parsed.complete_length.is_none_or(|t| parsed.last < t));
        if let Ok(Some(cl)) = parse_content_length(probe_get_headers, "probe") {
            assert_eq!(cl, parsed.len);
        }
    }

    // 2g. validate_part_headers invariants.
    let safe_total = range_total.max(1);
    let safe_start = range_start % safe_total;
    let safe_end = (safe_start + (range_end % (safe_total - safe_start))).min(safe_total - 1);
    if let Ok(expected) = ExpectedChunkRange::new(safe_start, safe_end, safe_total) {
        let sel = extract_validator(head_headers, policy, FUZZ_WALL_TIME).unwrap_or_else(|| {
            SelectedValidator::StrongEtag(HeaderValue::from_static(STRONG_ETAG_V1))
        });
        if let Ok(validated) = validate_part_headers(part_headers, expected, &sel, FUZZ_WALL_TIME) {
            assert!(!is_multipart_byteranges(part_headers));
            assert_eq!(part_headers.get_all(CONTENT_RANGE).iter().count(), 1);
            assert!(
                sel.validate_part_headers(part_headers, FUZZ_WALL_TIME)
                    .is_ok()
            );
            assert!(expected.start() <= validated.last && validated.last <= expected.end());
            assert_eq!(validated.len, (validated.last - expected.start()) + 1);
            if let Ok(Some(cl)) = parse_content_length(part_headers, "chunk") {
                assert_eq!(cl, validated.len);
            }
        }
    }

    // 2h. reconcile_part_encodings invariants under both policies.
    let probe_enc = parse_content_encodings(head_headers);
    let part_enc = parse_content_encodings(part_headers);
    let uri = Uri::from_static(PRIMARY_URL);
    let mut agreed_inherit = (!probe_enc.is_empty()).then(|| probe_enc.clone());
    let inherit_res = reconcile_part_encodings(
        &mut agreed_inherit,
        part_enc.clone(),
        OmittedEncodingPolicy::InheritProbe,
        &uri,
    );
    if !probe_enc.is_empty() && part_enc.is_empty() {
        assert!(inherit_res.is_ok());
        assert_eq!(agreed_inherit.as_deref(), Some(probe_enc.as_slice()));
    } else if !probe_enc.is_empty() && probe_enc != part_enc {
        assert!(inherit_res.is_err());
    }
    let mut agreed_explicit = (!probe_enc.is_empty()).then(|| probe_enc.clone());
    let explicit_res = reconcile_part_encodings(
        &mut agreed_explicit,
        part_enc.clone(),
        OmittedEncodingPolicy::RequireExplicit,
        &uri,
    );
    if !probe_enc.is_empty() && part_enc.is_empty() {
        assert!(explicit_res.is_err());
    } else if !probe_enc.is_empty() && probe_enc == part_enc {
        assert!(explicit_res.is_ok());
    }
    // Exercise agreed == None adoption path and subsequent mismatch detection.
    let mut agreed_none = None;
    assert!(
        reconcile_part_encodings(
            &mut agreed_none,
            part_enc.clone(),
            OmittedEncodingPolicy::RequireExplicit,
            &uri,
        )
        .is_ok()
    );
    assert_eq!(agreed_none.as_deref(), Some(part_enc.as_slice()));
    let mismatch_enc = if part_enc.is_empty() {
        vec!["gzip".to_owned()]
    } else {
        vec!["x-mismatch".to_owned()]
    };
    assert!(
        reconcile_part_encodings(
            &mut agreed_none,
            mismatch_enc,
            OmittedEncodingPolicy::RequireExplicit,
            &uri,
        )
        .is_err()
    );

    // 2i. DownloadConfig edge errors (Chunks(0), ChunkBytes(0), concurrency: Some(0), max_bytes: Some(0)).
    for bad_cfg in [
        DownloadConfig {
            sizing: PartSizing::Chunks(0),
            ..DownloadConfig::default()
        },
        DownloadConfig {
            sizing: PartSizing::ChunkBytes(0),
            ..DownloadConfig::default()
        },
        DownloadConfig {
            concurrency: Some(0),
            ..DownloadConfig::default()
        },
    ] {
        assert!(matches!(
            bad_cfg.validate(),
            Err(AioductError::ZeroLimit { .. })
        ));
    }
    let zero_max = DownloadConfig {
        probe: Probe::Get,
        sizing: PartSizing::ChunkBytes(16),
        max_bytes: Some(0),
        ..DownloadConfig::default()
    };
    assert!(zero_max.validate().is_ok());
    assert_eq!(zero_max.probe_get_end(), 0);
}
