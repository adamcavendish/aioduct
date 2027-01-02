use super::*;
use http::header::HeaderValue;
use std::time::SystemTime;

fn headers_with_cookies(cookies: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for c in cookies {
        headers.append(SET_COOKIE, HeaderValue::from_str(c).unwrap());
    }
    headers
}

#[test]
fn store_and_apply_roundtrip() {
    let jar = CookieJar::new();
    let headers = headers_with_cookies(&["foo=bar"]);
    jar.store_from_response("example.com", "/", &headers);

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert_eq!(req_headers.get(COOKIE).unwrap(), "foo=bar");
}

#[test]
fn multiple_cookies_joined() {
    let jar = CookieJar::new();
    let headers = headers_with_cookies(&["a=1", "b=2"]);
    jar.store_from_response("example.com", "/", &headers);

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    let cookie_str = req_headers.get(COOKIE).unwrap().to_str().unwrap();
    assert!(cookie_str.contains("a=1"));
    assert!(cookie_str.contains("b=2"));
    assert!(cookie_str.contains("; "));
}

#[test]
fn cookie_update_overwrites_existing() {
    let jar = CookieJar::new();
    jar.store_from_response("example.com", "/", &headers_with_cookies(&["k=old"]));
    jar.store_from_response("example.com", "/", &headers_with_cookies(&["k=new"]));

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert_eq!(req_headers.get(COOKIE).unwrap(), "k=new");
}

//= references/rfc/rfc6265.txt#section-5.4
//= type=test
//# 1.  Let cookie-list be the set of cookies from the cookie store that
//#     meets all of the following requirements:
//#
//#     *  Either:
//#
//#           The cookie's host-only-flag is true and the canonicalized
//#           request-host is identical to the cookie's domain.
//#
//#        Or:
//#
//#           The cookie's host-only-flag is false and the canonicalized
//#           request-host domain-matches the cookie's domain.
//#
//#     *  The request-uri's path path-matches the cookie's path.
//#
//#     *  If the cookie's secure-only-flag is true, then the request-
//#        uri's scheme must denote a "secure" protocol (as defined by
//#        the user agent).
#[test]
fn secure_cookie_excluded_on_insecure() {
    let jar = CookieJar::new();
    let headers = headers_with_cookies(&["s=secret; Secure"]);
    jar.store_from_response("example.com", "/", &headers);

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert!(req_headers.get(COOKIE).is_none());
}

#[test]
fn secure_cookie_included_on_secure() {
    let jar = CookieJar::new();
    let headers = headers_with_cookies(&["s=secret; Secure"]);
    jar.store_from_response("example.com", "/", &headers);

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", true, "/", None, &mut req_headers);
    assert_eq!(req_headers.get(COOKIE).unwrap(), "s=secret");
}

#[test]
fn clear_empties_jar() {
    let jar = CookieJar::new();
    jar.store_from_response("example.com", "/", &headers_with_cookies(&["x=y"]));
    jar.clear();

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert!(req_headers.get(COOKIE).is_none());
}

//= references/rfc/rfc6265.txt#section-5.2
//= type=test
//# 2.  If the name-value-pair string lacks a %x3D ("=") character,
//#     ignore the set-cookie-string entirely.
//#
//# 3.  The (possibly empty) name string consists of the characters up
//#     to, but not including, the first %x3D ("=") character, and the
//#     (possibly empty) value string consists of the characters after
//#     the first %x3D ("=") character.
//#
//# 4.  Remove any leading or trailing WSP characters from the name
//#     string and the value string.
//#
//# 5.  If the name string is empty, ignore the set-cookie-string
//#     entirely.
#[test]
fn empty_name_ignored() {
    let jar = CookieJar::new();
    let headers = headers_with_cookies(&["=value"]);
    jar.store_from_response("example.com", "/", &headers);

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert!(req_headers.get(COOKIE).is_none());
}

#[test]
fn domain_attribute_with_leading_dot_stripped() {
    let cookie = parse_set_cookie("a=b; Domain=.foo.com", "sub.foo.com", "/");
    let c = cookie.unwrap();
    assert_eq!(c.domain.as_deref(), Some("foo.com"));
}

#[test]
fn domain_defaults_to_request_domain() {
    let cookie = parse_set_cookie("a=b", "request.com", "/");
    let c = cookie.unwrap();
    assert_eq!(c.domain.as_deref(), Some("request.com"));
}

#[test]
fn host_only_cookie_not_sent_to_subdomain() {
    let jar = CookieJar::new();
    jar.store_from_response("example.com", "/", &headers_with_cookies(&["hostonly=1"]));

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("sub.example.com", false, "/", None, &mut req_headers);

    assert!(
        req_headers.get(COOKIE).is_none(),
        "cookie without Domain must be scoped to the exact origin host",
    );
}

#[test]
fn domain_attribute_cookie_sent_to_subdomain() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["domain=1; Domain=example.com"]),
    );

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("sub.example.com", false, "/", None, &mut req_headers);

    assert_eq!(req_headers.get(COOKIE).unwrap(), "domain=1");
}

//= references/rfc/rfc6265.txt#section-5.2.6
//= type=test
//# If the attribute-name case-insensitively matches the string
//# "HttpOnly", the user agent MUST append an attribute to the cookie-
//# attribute-list with an attribute-name of HttpOnly and an empty
//# attribute-value.
#[test]
fn httponly_attribute_parsed() {
    let cookie = parse_set_cookie("a=b; HttpOnly", "example.com", "/");
    assert!(cookie.unwrap().http_only);
}

#[test]
fn path_attribute_parsed() {
    let cookie = parse_set_cookie("a=b; Path=/api", "example.com", "/");
    assert_eq!(cookie.unwrap().path, "/api");
}

#[test]
fn no_equals_returns_none() {
    assert!(parse_set_cookie("invalid", "example.com", "/").is_none());
}

#[test]
fn different_domain_does_not_apply() {
    let jar = CookieJar::new();
    jar.store_from_response("a.com", "/", &headers_with_cookies(&["x=1"]));

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("b.com", false, "/", None, &mut req_headers);
    assert!(req_headers.get(COOKIE).is_none());
}

#[test]
fn clone_shares_state() {
    let jar = CookieJar::new();
    let jar2 = jar.clone();
    jar.store_from_response("example.com", "/", &headers_with_cookies(&["x=1"]));

    let mut req_headers = HeaderMap::new();
    jar2.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert_eq!(req_headers.get(COOKIE).unwrap(), "x=1");
}

#[test]
fn max_age_zero_removes_cookie() {
    let jar = CookieJar::new();
    jar.store_from_response("example.com", "/", &headers_with_cookies(&["k=v"]));
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["k=v; Max-Age=0"]),
    );

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert!(req_headers.get(COOKIE).is_none());
}

#[test]
fn max_age_zero_not_stored() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["k=v; Max-Age=0"]),
    );

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert!(req_headers.get(COOKIE).is_none());
}

#[test]
fn path_scoping() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["k=v; Path=/api"]),
    );

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert!(req_headers.get(COOKIE).is_none());

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/api", None, &mut req_headers);
    assert_eq!(req_headers.get(COOKIE).unwrap(), "k=v");

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/api/sub", None, &mut req_headers);
    assert_eq!(req_headers.get(COOKIE).unwrap(), "k=v");
}

#[test]
fn domain_matching_exact() {
    assert!(domain_matches("example.com", "example.com"));
}

#[test]
fn domain_matching_subdomain() {
    assert!(domain_matches("sub.example.com", "example.com"));
}

#[test]
fn domain_matching_no_partial() {
    assert!(!domain_matches("notexample.com", "example.com"));
}

#[test]
fn domain_matching_different() {
    assert!(!domain_matches("other.com", "example.com"));
}

#[test]
fn subdomain_cookie_applied() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["k=v; Domain=example.com"]),
    );

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("sub.example.com", false, "/", None, &mut req_headers);
    assert_eq!(req_headers.get(COOKIE).unwrap(), "k=v");
}

#[test]
fn samesite_strict_parsed() {
    let cookie = parse_set_cookie("a=b; SameSite=Strict", "example.com", "/");
    assert_eq!(cookie.unwrap().same_site, Some(SameSite::Strict));
}

#[test]
fn samesite_lax_parsed() {
    let cookie = parse_set_cookie("a=b; SameSite=Lax", "example.com", "/");
    assert_eq!(cookie.unwrap().same_site, Some(SameSite::Lax));
}

#[test]
fn samesite_none_parsed() {
    let cookie = parse_set_cookie("a=b; SameSite=None; Secure", "example.com", "/");
    let c = cookie.unwrap();
    assert_eq!(c.same_site, Some(SameSite::None));
    assert!(c.secure);
}

#[test]
fn samesite_unknown_value_ignored() {
    let cookie = parse_set_cookie("a=b; SameSite=Invalid", "example.com", "/");
    assert_eq!(cookie.unwrap().same_site, None);
}

#[test]
fn host_prefix_valid() {
    let cookie = parse_set_cookie("__Host-id=123; Secure; Path=/", "example.com", "/");
    let c = cookie.unwrap();
    assert_eq!(c.name, "__Host-id");
    assert!(c.secure);
    assert_eq!(c.path, "/");
}

#[test]
fn host_prefix_rejected_without_secure() {
    let cookie = parse_set_cookie("__Host-id=123; Path=/", "example.com", "/");
    assert!(cookie.is_none());
}

#[test]
fn host_prefix_rejected_without_root_path() {
    let cookie = parse_set_cookie("__Host-id=123; Secure; Path=/api", "example.com", "/");
    assert!(cookie.is_none());
}

#[test]
fn host_prefix_rejected_with_domain() {
    let cookie = parse_set_cookie(
        "__Host-id=123; Secure; Path=/; Domain=other.com",
        "example.com",
        "/",
    );
    assert!(cookie.is_none());
}

#[test]
fn secure_prefix_valid() {
    let cookie = parse_set_cookie("__Secure-token=abc; Secure", "example.com", "/");
    assert!(cookie.is_some());
}

#[test]
fn secure_prefix_rejected_without_secure() {
    let cookie = parse_set_cookie("__Secure-token=abc", "example.com", "/");
    assert!(cookie.is_none());
}

#[test]
fn expires_past_marks_expired() {
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Wed, 01 Jan 2020 00:00:00 GMT",
        "example.com",
        "/",
    );
    assert!(cookie.is_some());
    assert!(cookie.unwrap().expired);
}

#[test]
fn expires_future_not_expired() {
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Wed, 01 Jan 2099 00:00:00 GMT",
        "example.com",
        "/",
    );
    assert!(cookie.is_some());
    assert!(!cookie.unwrap().expired);
}

#[test]
fn max_age_positive_not_expired() {
    let cookie = parse_set_cookie("sid=abc; Max-Age=3600", "example.com", "/");
    assert!(cookie.is_some());
    assert!(!cookie.unwrap().expired);
}

#[test]
fn max_age_negative_expired() {
    let cookie = parse_set_cookie("sid=abc; Max-Age=-1", "example.com", "/");
    assert!(cookie.is_some());
    assert!(cookie.unwrap().expired);
}

#[test]
fn cookie_jar_debug() {
    let jar = CookieJar::new();
    let dbg = format!("{jar:?}");
    assert!(dbg.contains("CookieJar"));
}

#[test]
fn cookie_jar_cookies_returns_all() {
    let jar = CookieJar::new();
    let mut headers = HeaderMap::new();
    headers.append(SET_COOKIE, "a=1".parse().unwrap());
    headers.append(SET_COOKIE, "b=2".parse().unwrap());
    jar.store_from_response("example.com", "/", &headers);
    let cookies = jar.cookies();
    assert_eq!(cookies.len(), 2);
}

#[test]
fn apply_to_request_adds_cookie_header() {
    let jar = CookieJar::new();
    let mut headers = HeaderMap::new();
    headers.append(SET_COOKIE, "token=xyz".parse().unwrap());
    jar.store_from_response("example.com", "/", &headers);

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    let cookie = req_headers.get("cookie").unwrap().to_str().unwrap();
    assert!(cookie.contains("token=xyz"));
}

#[test]
fn apply_to_request_no_match_no_header() {
    let jar = CookieJar::new();
    let mut headers = HeaderMap::new();
    headers.append(SET_COOKIE, "token=xyz".parse().unwrap());
    jar.store_from_response("example.com", "/", &headers);

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("other.com", false, "/", None, &mut req_headers);
    assert!(req_headers.get("cookie").is_none());
}

#[test]
fn secure_cookie_not_sent_on_http() {
    let jar = CookieJar::new();
    let mut headers = HeaderMap::new();
    headers.append(SET_COOKIE, "s=1; Secure".parse().unwrap());
    jar.store_from_response("example.com", "/", &headers);

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert!(req_headers.get("cookie").is_none());
}

#[test]
fn secure_cookie_sent_on_https() {
    let jar = CookieJar::new();
    let mut headers = HeaderMap::new();
    headers.append(SET_COOKIE, "s=1; Secure".parse().unwrap());
    jar.store_from_response("example.com", "/", &headers);

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", true, "/", None, &mut req_headers);
    assert!(req_headers.get("cookie").is_some());
}

#[test]
fn cookie_accessors() {
    let cookie = parse_set_cookie(
        "name=value; Domain=example.com; Path=/api; Secure; HttpOnly; SameSite=Strict",
        "example.com",
        "/",
    )
    .unwrap();
    assert_eq!(cookie.name(), "name");
    assert_eq!(cookie.value(), "value");
    assert_eq!(cookie.domain(), Some("example.com"));
    assert_eq!(cookie.path(), "/api");
    assert!(cookie.secure());
    assert!(cookie.http_only());
    assert_eq!(cookie.same_site(), Some(&SameSite::Strict));
}

#[test]
fn expires_november() {
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Sun, 06 Nov 2099 08:49:37 GMT",
        "example.com",
        "/",
    );
    assert!(cookie.is_some());
    assert!(!cookie.unwrap().expired);
}

#[test]
fn expires_december() {
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Mon, 25 Dec 2099 12:00:00 GMT",
        "example.com",
        "/",
    );
    assert!(cookie.is_some());
    assert!(!cookie.unwrap().expired);
}

#[test]
fn expires_invalid_month() {
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Wed, 21 Xyz 2025 07:28:00 GMT",
        "example.com",
        "/",
    );
    let c = cookie.unwrap();
    assert!(!c.expired);
}

#[test]
fn expires_bad_time_format() {
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Wed, 21 Oct 2025 07:28 GMT",
        "example.com",
        "/",
    );
    let c = cookie.unwrap();
    assert!(!c.expired);
}

#[test]
fn expires_leap_year_after_february() {
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Fri, 01 Mar 2096 00:00:00 GMT",
        "example.com",
        "/",
    );
    assert!(cookie.is_some());
    assert!(!cookie.unwrap().expired);
}

#[test]
fn expired_cookie_removes_existing() {
    let jar = CookieJar::new();
    jar.store_from_response("example.com", "/", &headers_with_cookies(&["k=v"]));
    let cookies = jar.cookies();
    assert_eq!(cookies.len(), 1);

    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["k=v; Expires=Wed, 01 Jan 2020 00:00:00 GMT"]),
    );
    let cookies = jar.cookies();
    assert_eq!(cookies.len(), 0);
}

#[test]
fn parse_http_date_all_months() {
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    for m in &months {
        let date = format!("Mon, 15 {m} 2099 10:30:00 GMT");
        let cookie = parse_set_cookie(&format!("sid=abc; Expires={date}"), "example.com", "/");
        assert!(cookie.is_some(), "cookie with month {m} should parse");
        assert!(
            !cookie.unwrap().expired,
            "future date with month {m} should not be expired"
        );
    }
}

#[test]
fn rfc850_date_format_expired() {
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Sunday, 06-Nov-94 08:49:37 GMT",
        "example.com",
        "/",
    );
    assert!(cookie.is_some());
    assert!(cookie.unwrap().expired, "1994 date should be expired");
}

#[test]
fn rfc850_date_format_future_two_digit_year() {
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Monday, 01-Jan-69 00:00:00 GMT",
        "example.com",
        "/",
    );
    let c = cookie.unwrap();
    assert!(
        !c.expired,
        "two-digit year < 70 should be interpreted as 2069"
    );
}

#[test]
fn asctime_date_format_expired() {
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Sun Nov  6 08:49:37 1994",
        "example.com",
        "/",
    );
    assert!(cookie.is_some());
    assert!(
        cookie.unwrap().expired,
        "1994 asctime date should be expired"
    );
}

#[test]
fn asctime_date_format_future() {
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Thu Jan  1 00:00:00 2099",
        "example.com",
        "/",
    );
    let c = cookie.unwrap();
    assert!(!c.expired, "2099 asctime date should not be expired");
}

#[test]
fn apply_to_request_merges_with_existing_cookie_header() {
    let jar = CookieJar::new();
    jar.store_from_response("example.com", "/", &headers_with_cookies(&["k=v"]));

    let mut req_headers = HeaderMap::new();
    req_headers.insert(COOKIE, "existing=cookie".parse().unwrap());
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    let cookie = req_headers.get(COOKIE).unwrap().to_str().unwrap();
    assert!(
        cookie.contains("existing=cookie"),
        "should preserve existing cookie"
    );
    assert!(cookie.contains("k=v"), "should add jar cookie");
}

#[test]
fn compute_unix_time_pre_1970_preserves_negative_timestamp() {
    let dec_31_1969 = compute_unix_time(1969, 12, 31, 23, 59, 59);
    assert_eq!(dec_31_1969, Some(UnixTime::from_secs(-1)));

    let jan_01_1601 = compute_unix_time(1601, 1, 1, 0, 0, 0);
    assert_eq!(jan_01_1601, Some(UnixTime::from_secs(-11_644_473_600)));
}

#[test]
fn compute_unix_time_epoch_exactly() {
    let result = compute_unix_time(1970, 1, 1, 0, 0, 0).unwrap();
    assert_eq!(result, UnixTime::UNIX_EPOCH);
}

#[test]
fn compute_unix_time_invalid_month_13_returns_none() {
    // month=13 means m=12 which is >= 12, should return None (line 377)
    let result = compute_unix_time(2025, 13, 1, 0, 0, 0);
    assert_eq!(result, None, "month 13 should return None");
}

#[test]
fn compute_unix_time_invalid_month_99_returns_none() {
    // month=99 means m=98 which is >= 12, should return None
    let result = compute_unix_time(2025, 99, 1, 0, 0, 0);
    assert_eq!(result, None, "month 99 should return None");
}

/// BUG(#67): compute_unix_time panics on month=0 due to unchecked subtraction.
/// month=0 causes `month - 1` to underflow. Should return None instead.
#[test]
fn compute_unix_time_month_zero_returns_none() {
    assert_eq!(compute_unix_time(2025, 0, 1, 0, 0, 0), None);
}

#[test]
fn parse_rfc850_missing_date_parts() {
    // "Sunday, 06-Nov 08:49:37 GMT" lacks a year token.
    assert!(parse_cookie_date("Sunday, 06-Nov 08:49:37 GMT").is_none());
}

#[test]
fn parse_rfc850_two_digit_year_below_70() {
    // Two-digit year < 70 gets 2000 added (RFC 6265 §5.1.1 Step 4).
    let result = parse_cookie_date("Monday, 15-Jan-25 10:30:00 GMT");
    assert!(result.is_some(), "rfc850 with 2-digit year 25 should parse");
    let t = result.unwrap();
    assert!(t > UnixTime::UNIX_EPOCH);
}

#[test]
fn parse_rfc850_two_digit_year_exactly_69() {
    // Year 69 < 70, so gets 2000 added -> 2069-03-01T00:00:00Z.
    let result = parse_cookie_date("Wednesday, 01-Mar-69 00:00:00 GMT");
    assert_eq!(result, Some(UnixTime::from_secs(3_129_321_600)));
}

#[test]
fn parse_rfc850_two_digit_year_70_gets_1900() {
    // Year 70 >= 70 and < 100, so gets 1900 added -> 1970.
    let result = parse_cookie_date("Thursday, 01-Jan-70 00:00:01 GMT");
    assert!(result.is_some());
    let t = result.unwrap();
    assert_eq!(t, UnixTime::from_secs(1));
}

#[test]
fn parse_asctime_valid_format() {
    // Standard asctime format: "Wdy Mon DD HH:MM:SS YYYY" -> 2099-01-01T00:00:00Z.
    let result = parse_cookie_date("Thu Jan  1 00:00:00 2099");
    assert_eq!(result, Some(UnixTime::from_secs(4_070_908_800)));
}

#[test]
fn parse_asctime_past_date() {
    // 2020-01-01T00:00:00Z.
    let result = parse_cookie_date("Wed Jan  1 00:00:00 2020");
    assert_eq!(result, Some(UnixTime::from_secs(1_577_836_800)));
}

#[test]
fn expires_rfc850_two_digit_year_below_70_not_expired() {
    // This exercises the full path through parse_set_cookie -> parse_http_date -> parse_rfc850
    // with a two-digit year < 70 (interpreted as 2000+year)
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Wednesday, 01-Mar-69 00:00:00 GMT",
        "example.com",
        "/",
    );
    let c = cookie.unwrap();
    assert!(
        !c.expired,
        "year 69 should be interpreted as 2069 (not expired)"
    );
}

#[test]
fn domain_matches_subdomain_not_at_dot_boundary() {
    // "fooexample.com" should NOT match "example.com"
    // because the character before "example.com" is not a dot
    assert!(!domain_matches("fooexample.com", "example.com"));
}

#[test]
fn host_only_cookie_exact_match_applies() {
    // A cookie without Domain attribute (host_only=true) should match exact domain
    let jar = CookieJar::new();
    jar.store_from_response("exact.example.com", "/", &headers_with_cookies(&["h=1"]));

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("exact.example.com", false, "/", None, &mut req_headers);
    assert_eq!(req_headers.get(COOKIE).unwrap(), "h=1");
}

#[test]
fn domain_cookie_does_not_apply_to_unrelated() {
    // A cookie with Domain=example.com should NOT match totally-different.com
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["k=v; Domain=example.com"]),
    );

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("totally-different.com", false, "/", None, &mut req_headers);
    assert!(req_headers.get(COOKIE).is_none());
}

#[test]
fn cookies_accessor_returns_cloned_cookies() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["name=value; Secure; HttpOnly; Path=/api"]),
    );
    let cookies = jar.cookies();
    assert_eq!(cookies.len(), 1);
    let c = &cookies[0];
    assert_eq!(c.name(), "name");
    assert_eq!(c.value(), "value");
    assert!(c.secure());
    assert!(c.http_only());
    assert_eq!(c.path(), "/api");
}

#[test]
fn clear_on_empty_jar_is_noop() {
    let jar = CookieJar::new();
    jar.clear();
    assert!(jar.cookies().is_empty());
}

#[test]
fn parse_rfc850_invalid_format() {
    assert!(parse_cookie_date("not a date").is_none());
    // RFC 6265 §5.1.1 ignores trailing timezone tokens and treats cookie-dates as UTC.
    assert!(parse_cookie_date("Sunday, 06-Nov-94 08:49:37 EST").is_some());
    assert!(parse_cookie_date("Sunday, 06-Nov 08:49:37 GMT").is_none());
}

#[test]
fn parse_asctime_invalid_format() {
    assert!(parse_cookie_date("not a date").is_none());
    assert!(parse_cookie_date("Sun Nov").is_none());
}

//= references/rfc/rfc6265.txt#section-5.1.4
//= type=test
//# A request-path path-matches a given cookie-path if at least one of
//# the following conditions holds:
//#
//# o  The cookie-path and the request-path are identical.
//#
//# o  The cookie-path is a prefix of the request-path, and the last
//#    character of the cookie-path is %x2F ("/").
//#
//# o  The cookie-path is a prefix of the request-path, and the first
//#    character of the request-path that is not included in the cookie-
//#    path is a %x2F ("/") character.
#[test]
fn path_matches_trailing_slash() {
    assert!(path_matches("/api/v1", "/api/"));
    assert!(!path_matches("/api-v2", "/api/"));
}

#[test]
fn path_matches_exact_with_subpath() {
    assert!(path_matches("/foo/bar", "/foo"));
    assert!(!path_matches("/foobar", "/foo"));
}

//= references/rfc/rfc6265.txt#section-5.1.4
//= type=test
//# 2.  If the uri-path is empty or if the first character of the uri-
//#     path is not a %x2F ("/") character, output %x2F ("/") and skip
//#     the remaining steps.
//#
//# 3.  If the uri-path contains no more than one %x2F ("/") character,
//#     output %x2F ("/") and skip the remaining step.
//#
//# 4.  Output the characters of the uri-path from the first character up
//#     to, but not including, the right-most %x2F ("/").
#[test]
fn default_cookie_path_rfc6265() {
    assert_eq!(default_cookie_path("/api/v1/users"), "/api/v1");
    assert_eq!(default_cookie_path("/api"), "/");
    assert_eq!(default_cookie_path("/"), "/");
    assert_eq!(default_cookie_path(""), "/");
    assert_eq!(default_cookie_path("relative"), "/");
    assert_eq!(default_cookie_path("/a/b/c"), "/a/b");
}

#[test]
fn cookie_without_path_gets_default_path() {
    let cookie = parse_set_cookie("a=b", "example.com", "/api/v1/users").unwrap();
    assert_eq!(cookie.path, "/api/v1");
}

#[test]
fn cookie_with_explicit_path_preserved() {
    let cookie = parse_set_cookie("a=b; Path=/custom", "example.com", "/api/v1/users").unwrap();
    assert_eq!(cookie.path, "/custom");
}

//= references/rfc/rfc6265.txt#section-5.3
//= type=test
//# 6.   If the domain-attribute is non-empty:
//#
//#         If the canonicalized request-host does not domain-match the
//#         domain-attribute:
//#
//#            Ignore the cookie entirely and abort these steps.
//#
//#         Otherwise:
//#
//#            Set the cookie's host-only-flag to false.
//#
//#            Set the cookie's domain to the domain-attribute.
//#
//#      Otherwise:
//#
//#         Set the cookie's host-only-flag to true.
//#
//#         Set the cookie's domain to the canonicalized request-host.
#[test]
fn domain_mismatch_rejects_cookie() {
    assert!(parse_set_cookie("a=b; Domain=evil.com", "example.com", "/").is_none());
}

#[test]
fn domain_match_parent_accepts_cookie() {
    let cookie = parse_set_cookie("a=b; Domain=example.com", "sub.example.com", "/").unwrap();
    assert_eq!(cookie.domain.as_deref(), Some("example.com"));
}

#[test]
fn domain_match_exact_accepts_cookie() {
    let cookie = parse_set_cookie("a=b; Domain=example.com", "example.com", "/").unwrap();
    assert_eq!(cookie.domain.as_deref(), Some("example.com"));
}

#[test]
fn domain_mismatch_not_stored_in_jar() {
    let jar = CookieJar::new();
    let headers = headers_with_cookies(&["a=b; Domain=evil.com"]);
    jar.store_from_response("example.com", "/", &headers);
    assert!(jar.cookies().is_empty());
}

/// BUG(#139): SameSite=Strict cookies must not be sent on cross-site requests.
#[test]
fn samesite_strict_not_sent_cross_site() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["session=abc; SameSite=Strict"]),
    );

    // Same-site request: cookie should be sent
    let mut req_headers = HeaderMap::new();
    jar.apply_to_request(
        "example.com",
        false,
        "/",
        Some("example.com"),
        &mut req_headers,
    );
    assert_eq!(req_headers.get(COOKIE).unwrap(), "session=abc");

    // Cross-site request: cookie must NOT be sent
    let mut req_headers = HeaderMap::new();
    jar.apply_to_request(
        "example.com",
        false,
        "/",
        Some("other.com"),
        &mut req_headers,
    );
    assert!(
        req_headers.get(COOKIE).is_none(),
        "SameSite=Strict cookie must not be sent on cross-site request"
    );
}

/// BUG(#139): SameSite=Lax cookies must not be sent on cross-site non-GET requests.
/// For an HTTP client, we treat all cross-site requests as "unsafe" (not top-level nav).
#[test]
fn samesite_lax_not_sent_cross_site() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["token=xyz; SameSite=Lax"]),
    );

    // Same-site: cookie should be sent
    let mut req_headers = HeaderMap::new();
    jar.apply_to_request(
        "example.com",
        false,
        "/",
        Some("example.com"),
        &mut req_headers,
    );
    assert_eq!(req_headers.get(COOKIE).unwrap(), "token=xyz");

    // Cross-site: Lax cookies not sent (HTTP client has no concept of top-level navigation)
    let mut req_headers = HeaderMap::new();
    jar.apply_to_request(
        "example.com",
        false,
        "/",
        Some("other.com"),
        &mut req_headers,
    );
    assert!(
        req_headers.get(COOKIE).is_none(),
        "SameSite=Lax cookie must not be sent on cross-site request"
    );
}

/// BUG(#139): SameSite=None cookies are always sent, even cross-site.
#[test]
fn samesite_none_sent_cross_site() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["tracking=123; SameSite=None; Secure"]),
    );

    // Cross-site but SameSite=None: cookie should still be sent
    let mut req_headers = HeaderMap::new();
    jar.apply_to_request(
        "example.com",
        true,
        "/",
        Some("other.com"),
        &mut req_headers,
    );
    assert_eq!(req_headers.get(COOKIE).unwrap(), "tracking=123");
}

/// BUG(#139): Cookies without SameSite attribute default to Lax behavior.
#[test]
fn samesite_default_lax_cross_site() {
    let jar = CookieJar::new();
    jar.store_from_response("example.com", "/", &headers_with_cookies(&["legacy=old"]));

    // Same-site: sent
    let mut req_headers = HeaderMap::new();
    jar.apply_to_request(
        "example.com",
        false,
        "/",
        Some("example.com"),
        &mut req_headers,
    );
    assert_eq!(req_headers.get(COOKIE).unwrap(), "legacy=old");

    // Cross-site: default-Lax means not sent
    let mut req_headers = HeaderMap::new();
    jar.apply_to_request(
        "example.com",
        false,
        "/",
        Some("other.com"),
        &mut req_headers,
    );
    assert!(
        req_headers.get(COOKIE).is_none(),
        "Cookie without SameSite should default to Lax (not sent cross-site)"
    );
}

/// When site_for_cookies is None, SameSite is not enforced (backward compat).
#[test]
fn samesite_not_enforced_when_no_site_for_cookies() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["session=abc; SameSite=Strict"]),
    );

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert_eq!(
        req_headers.get(COOKIE).unwrap(),
        "session=abc",
        "When site_for_cookies is None, SameSite should not be enforced"
    );
}

/// BUG(#139): Subdomain of same registrable domain counts as same-site.
#[test]
fn samesite_subdomain_is_same_site() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["session=abc; SameSite=Strict; Domain=example.com"]),
    );

    // Request from sub.example.com to example.com — same site
    let mut req_headers = HeaderMap::new();
    jar.apply_to_request(
        "api.example.com",
        false,
        "/",
        Some("www.example.com"),
        &mut req_headers,
    );
    assert_eq!(
        req_headers.get(COOKIE).unwrap(),
        "session=abc",
        "Subdomains of same registrable domain should be same-site"
    );
}

/// BUG(#152): Cookie set from different subdomains with same Domain attribute
/// should be deduplicated, not stored twice.
#[test]
fn cross_subdomain_cookie_deduplication() {
    let jar = CookieJar::new();
    // Set session=old from api.example.com with Domain=example.com
    let headers = headers_with_cookies(&["session=old; Domain=example.com"]);
    jar.store_from_response("api.example.com", "/", &headers);

    // Set session=new from www.example.com with Domain=example.com
    // This should UPDATE the existing cookie, not create a duplicate
    let headers = headers_with_cookies(&["session=new; Domain=example.com"]);
    jar.store_from_response("www.example.com", "/", &headers);

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    let cookie_str = req_headers.get(COOKIE).unwrap().to_str().unwrap();
    assert_eq!(
        cookie_str, "session=new",
        "cookie should be deduplicated: got '{cookie_str}' (expected only session=new)"
    );
}

//= references/rfc/rfc6265.txt#section-5.3
//= type=test
//# 3.   If the cookie-attribute-list contains an attribute with an
//#      attribute-name of "Max-Age":
//#
//#         Set the cookie's persistent-flag to true.
//#
//#         Set the cookie's expiry-time to attribute-value of the last
//#         attribute in the cookie-attribute-list with an attribute-name
//#         of "Max-Age".
//#
//#      Otherwise, if the cookie-attribute-list contains an attribute
//#      with an attribute-name of "Expires" (and does not contain an
//#      attribute with an attribute-name of "Max-Age"):
//#
//#         Set the cookie's persistent-flag to true.
//#
//#         Set the cookie's expiry-time to attribute-value of the last
//#         attribute in the cookie-attribute-list with an attribute-name
//#         of "Expires".
#[test]
fn cookie_lifetime_uses_last_valid_max_age_before_expires() {
    for attrs in [
        "Expires=Wed, 01 Jan 2020 00:00:00 GMT; Max-Age=3600",
        "Max-Age=3600; Expires=Wed, 01 Jan 2020 00:00:00 GMT",
        "Max-Age=0; Max-Age=3600; Max-Age=invalid",
        "Max-Age=9223372036854775807",
        "Expires=Wed, 01 Jan 2020 00:00:00 GMT; Expires=Wed, 01 Jan 2099 00:00:00 GMT",
    ] {
        let cookie = parse_set_cookie(&format!("k=v; {attrs}"), "example.com", "/").unwrap();
        assert!(!cookie.expired, "{attrs}");
        assert!(
            cookie.expires_at.unwrap() > UnixTime::from_system_time_saturating(SystemTime::now())
        );
    }
}

#[test]
fn cookie_invalid_calendar_fields_are_ignored() {
    for date in [
        "Sun, 00 Mar 2020 00:00:00 GMT",
        "Sun, 31 Feb 2020 00:00:00 GMT",
        "Sun, 01 Jan 18446744073709551615 00:00:00 GMT",
    ] {
        let cookie = parse_set_cookie(&format!("k=v; Expires={date}"), "example.com", "/").unwrap();
        assert!(!cookie.expired && cookie.expires_at.is_none(), "{date}");
    }
}

//= references/rfc/rfc6265.txt#section-5.2.4
//= type=test
//# If the attribute-value is empty or if the first character of the
//# attribute-value is not %x2F ("/"):
//#
//#    Let cookie-path be the default-path.
//#
//# Otherwise:
//#
//#    Let cookie-path be the attribute-value.
#[test]
fn invalid_paths_use_request_directory_but_cannot_satisfy_host_prefix() {
    for suffix in ["", "; Path=", "; Path=relative"] {
        let cookie =
            parse_set_cookie(&format!("id=abc{suffix}"), "example.com", "/api/item").unwrap();
        assert_eq!(cookie.path(), "/api");
        assert!(
            parse_set_cookie(
                &format!("__Host-id=abc; Secure{suffix}"),
                "example.com",
                "/"
            )
            .is_none()
        );
    }
}

// ── RFC 6265 / 6265bis Audit Regression Tests ────────────────────────────

//= references/rfc/rfc6265.txt#section-5.2.5
//= type=test
//# If the attribute-name case-insensitively matches the string "Secure",
//# the user agent MUST append an attribute to the cookie-attribute-list
//# with an attribute-name of Secure and an empty attribute-value.
#[test]
fn attributes_allow_wsp_around_equals_and_flag_values() {
    let cookie = parse_set_cookie(
        "  \tsid\t = \tval=1\t ; Domain = EXAMPLE.COM ; Path = /api ; Max-Age = 3600 ; SameSite = Strict ; Secure = true ; HttpOnly = 1 ",
        "sub.example.com",
        "/",
    )
    .expect("valid cookie with WSP around '=' and values on flag attributes");
    assert_eq!(cookie.name(), "sid");
    assert_eq!(cookie.value(), "val=1");
    assert_eq!(cookie.domain(), Some("example.com"));
    assert_eq!(cookie.path(), "/api");
    assert!(cookie.secure());
    assert!(cookie.http_only());
    assert_eq!(cookie.same_site(), Some(&SameSite::Strict));
    assert!(!cookie.expired);
}

#[test]
fn ctl_characters_in_set_cookie_rejected() {
    for raw in [
        "a=b\r\nInjected: 1",
        "a\x00=b",
        "a=b\x7f",
        "a=b\x0b",
        "a=b\x0c",
        "a=b; Path=/\x01",
    ] {
        assert!(
            parse_set_cookie(raw, "example.com", "/").is_none(),
            "CTL input should be rejected: {raw:?}"
        );
    }
}

//= references/rfc/rfc6265.txt#section-5.1.3
//= type=test
//# A string domain-matches a given domain string if at least one of the
//# following conditions hold:
//#
//# o  The domain string and the string are identical.  (Note that both
//#    the domain string and the string will have been canonicalized to
//#    lower case at this point.)
//#
//# o  All of the following conditions hold:
//#
//#    *  The domain string is a suffix of the string.
//#
//#    *  The last character of the string that is not included in the
//#       domain string is a %x2E (".") character.
//#
//#    *  The string is a host name (i.e., not an IP address).
#[test]
fn ip_literals_do_not_suffix_match_domain() {
    assert!(domain_matches("127.0.0.1", "127.0.0.1"));
    assert!(!domain_matches("127.0.0.1", "0.0.1"));
    assert!(!domain_matches("127.0.0.1", "1"));
    assert!(domain_matches("[::1]", "[::1]"));
    assert!(!domain_matches("[::ffff:192.0.2.1]", "0.2.1]"));
    assert!(!domain_matches("::ffff:192.0.2.1", "0.2.1"));
    assert!(parse_set_cookie("a=1; Domain=0.0.1", "127.0.0.1", "/").is_none());
}

//= references/rfc/rfc6265.txt#section-5.2.3
//= type=test
//# If the attribute-value is empty, the behavior is undefined.  However,
//# the user agent SHOULD ignore the cookie-av entirely.
//#
//# If the first character of the attribute-value string is %x2E ("."):
//#
//#    Let cookie-domain be the attribute-value without the leading %x2E
//#    (".") character.
//#
//# Otherwise:
//#
//#    Let cookie-domain be the entire attribute-value.
//#
//# Convert the cookie-domain to lower case.
#[test]
fn domain_attribute_empty_leading_dots_trailing_dot_and_last_wins() {
    // Empty Domain= is ignored per RFC 6265 §5.2.3 (remains host-only).
    let c = parse_set_cookie("a=1; Domain=", "example.com", "/").expect("empty Domain ignored");
    assert!(c.host_only);
    assert_eq!(c.domain(), Some("example.com"));

    // Empty cookie_domain never matches a trailing-dot host.
    assert!(!domain_matches("example.com.", ""));
    assert!(!domain_matches("", ""));

    // At most ONE leading dot is stripped per RFC 6265 §5.2.3.
    assert!(parse_set_cookie("a=1; Domain=..example.com", "sub.example.com", "/").is_none());

    // Trailing dot in Domain does not match non-trailing-dot host.
    assert!(parse_set_cookie("a=1; Domain=example.com.", "example.com", "/").is_none());
    assert!(parse_set_cookie("a=1; Domain=example.com.", "sub.example.com", "/").is_none());

    // Last valid Domain attribute wins per RFC 6265 §5.3 Step 4.
    let c = parse_set_cookie(
        "a=1; Domain=evil.com; Domain=example.com",
        "sub.example.com",
        "/",
    )
    .expect("last Domain attribute should win");
    assert_eq!(c.domain(), Some("example.com"));
    assert!(!c.host_only);

    // Later empty Domain= is ignored, keeping prior valid Domain.
    let c = parse_set_cookie("a=1; Domain=example.com; Domain=", "sub.example.com", "/")
        .expect("empty Domain should be ignored");
    assert_eq!(c.domain(), Some("example.com"));
    assert!(!c.host_only);
}

#[test]
fn host_only_and_jar_domains_are_case_insensitive() {
    let jar = CookieJar::new();
    jar.store_from_response("EXAMPLE.COM", "/", &headers_with_cookies(&["sid=1"]));

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    assert_eq!(req_headers.get(COOKIE).unwrap(), "sid=1");

    // Updating and expiring with different host casing must hit the same entry.
    jar.store_from_response("example.com", "/", &headers_with_cookies(&["sid=2"]));
    assert_eq!(jar.cookies().len(), 1);
    assert_eq!(jar.cookies()[0].value(), "2");

    jar.store_from_response(
        "ExAmPlE.CoM",
        "/",
        &headers_with_cookies(&["sid=; Max-Age=0"]),
    );
    assert!(jar.cookies().is_empty());
}

#[test]
fn is_same_site_treats_distinct_ip_addresses_as_cross_site() {
    assert!(is_same_site("127.0.0.1", "127.0.0.1"));
    assert!(!is_same_site("127.0.0.1", "10.0.0.1"));
    assert!(!is_same_site("192.168.1.1", "10.20.1.1"));
}

#[test]
fn path_default_and_match_strip_query_and_fragment() {
    assert_eq!(default_cookie_path("/api/items?next=/a/b"), "/api");
    assert_eq!(default_cookie_path("/api?next=/a/b"), "/");
    assert!(path_matches("/api?foo=1", "/api"));
    assert!(path_matches("/api#section", "/api"));
}

//= references/rfc/rfc6265.txt#section-5.1.1
//= type=test
//# 3.  If the year-value is greater than or equal to 70 and less than or
//#     equal to 99, increment the year-value by 1900.
//#
//# 4.  If the year-value is greater than or equal to 0 and less than or
//#     equal to 69, increment the year-value by 2000.
//= references/rfc/rfc6265.txt#section-5.1.1
//= type=test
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
#[test]
fn cookie_date_rfc6265_flexible_formats_and_strict_bounds() {
    // RFC 6265 §5.1.1 valid flexible formats (past dates -> expired).
    for past in [
        "01 Jan 2020 00:00:00 GMT",
        "Wed, 01-jan-2020 00:00:00 GMT",
        "Wed, 01 January 2020 00:00:00 UTC",
        "Sun, 06 Nov 94 08:49:37 GMT",
        "Sun Nov 6 8:49:37 94",
        "Wed,01/Jan/2020 00:00:00",
        "Sunday, 06-Nov-94 08:49:37 EST",
        "01-Jan-1601 00:00:00",
    ] {
        let cookie = parse_set_cookie(&format!("k=v; Expires={past}"), "example.com", "/")
            .unwrap_or_else(|| panic!("cookie should parse for {past}"));
        assert!(
            cookie.expired,
            "past RFC 6265 date must expire cookie: {past}"
        );
    }

    // Two-digit years 0..=69 -> 2000..=2069 (future for 69).
    let future_69 =
        parse_set_cookie("k=v; Expires=01 Jan 69 00:00:00", "example.com", "/").unwrap();
    assert!(!future_69.expired);
    assert!(future_69.expires_at.is_some());

    // Invalid RFC 6265 dates must be ignored (neither expired nor persistent).
    for invalid in [
        "Sun, 31 Dec 1600 23:59:59 GMT",
        "Sun, 01 Jan 0100 00:00:00 GMT",
        "Sun, 006 Nov 2020 00:00:00 GMT",
        "Sun, 06 Nov 2020 008:49:37 GMT",
        "Sun, 06 Nov 2020 08:49:371 GMT",
        "Sun, 06 Nov 2020 08:49:60 GMT",
        "Sun, 06 Nov 2020 25:00:00 12:00:00 GMT",
        "Sun, 00 06 Nov 2020 08:49:37 GMT",
    ] {
        let cookie =
            parse_set_cookie(&format!("k=v; Expires={invalid}"), "example.com", "/").unwrap();
        assert!(
            !cookie.expired && cookie.expires_at.is_none(),
            "invalid cookie-date must be ignored: {invalid}"
        );
    }
}

#[test]
fn cookie_prefixes_are_case_insensitive_and_host_rejects_same_domain() {
    assert!(parse_set_cookie("__secure-tok=1", "example.com", "/").is_none());
    assert!(parse_set_cookie("__SECURE-tok=1", "example.com", "/").is_none());
    assert!(parse_set_cookie("__secure-tok=1; Secure", "example.com", "/").is_some());

    assert!(parse_set_cookie("__host-id=1; Path=/", "example.com", "/").is_none());
    assert!(parse_set_cookie("__HOST-id=1; Secure; Path=/api", "example.com", "/").is_none());
    assert!(
        parse_set_cookie(
            "__Host-id=1; Secure; Path=/; Domain=example.com",
            "example.com",
            "/"
        )
        .is_none()
    );
    assert!(parse_set_cookie("__host-id=1; Secure; Path=/", "example.com", "/").is_some());
}

#[test]
fn samesite_none_requires_secure_attribute() {
    assert!(parse_set_cookie("a=1; SameSite=None", "example.com", "/").is_none());
    assert!(parse_set_cookie("a=1; SameSite=none", "example.com", "/").is_none());
    assert!(parse_set_cookie("a=1; SameSite=None; Secure", "example.com", "/").is_some());
}

//= references/rfc/rfc6265.txt#section-5.3
//= type=test
//# 3.  Update the creation-time of the newly created cookie to
//#     match the creation-time of the old-cookie.
//#
//# 4.  Remove the old-cookie from the cookie store.
//= references/rfc/rfc6265.txt#section-5.4
//= type=test
//# 2.  The user agent SHOULD sort the cookie-list in the following
//#     order:
//#
//#     *  Cookies with longer paths are listed before cookies with
//#        shorter paths.
//#
//#     *  Among cookies that have equal-length path fields, cookies with
//#        earlier creation-times are listed before cookies with later
//#        creation-times.
//= references/rfc/rfc6265.txt#section-5.4
//= type=test
//# 4.  Serialize the cookie-list into a cookie-string by processing each
//#     cookie in the cookie-list in order:
//#
//#     1.  Output the cookie's name, the %x3D ("=") character, and the
//#         cookie's value.
//#
//#     2.  If there is an unprocessed cookie in the cookie-list, output
//#         the characters %x3B and %x20 ("; ").
#[test]
fn cookie_header_orders_longer_path_then_creation_time() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&[
            "first=1; Path=/",
            "deep=2; Path=/a/b",
            "second=3; Path=/",
            "mid=4; Path=/a",
        ]),
    );
    // Updating `first` must preserve its original creation time (before `second`).
    jar.store_from_response(
        "example.com",
        "/",
        &headers_with_cookies(&["first=updated; Path=/"]),
    );

    let mut req_headers = HeaderMap::new();
    jar.apply_to_request("example.com", false, "/a/b/c", None, &mut req_headers);
    assert_eq!(
        req_headers.get(COOKIE).unwrap(),
        "deep=2; mid=4; first=updated; second=3"
    );
}

#[test]
fn parse_set_cookie_panic_free_on_arbitrary_utf8() {
    for raw in [
        "",
        ";;;",
        "=",
        "=;",
        "a=b; \u{0130}ath=/",
        "a=b; \u{212a}xpires=01 Jan 2020 00:00:00",
        "€€€=1; Secure; Path=/",
        "__Host-€=1; Secure; Path=/",
        "a=b; Domain=.; Path=.; Max-Age=-; Expires=:::",
    ] {
        let _ = parse_set_cookie(raw, "example.com", "/");
    }
}

//= references/rfc/rfc6265.txt#section-5.2.2
//= type=test
//# If the first character of the attribute-value is not a DIGIT or a "-"
//# character, ignore the cookie-av.
//#
//# If the remainder of attribute-value contains a non-DIGIT character,
//# ignore the cookie-av.
//#
//# Let delta-seconds be the attribute-value converted to an integer.
//#
//# If delta-seconds is less than or equal to zero (0), let expiry-time
//# be the earliest representable date and time.  Otherwise, let the
//# expiry-time be the current date and time plus delta-seconds seconds.
#[test]
fn max_age_rfc6265_edge_cases() {
    // Leading '+', bare '-', double '-', non-digits must be ignored.
    for ignored in ["+10", "-", "--1", "10s", "10.5", ""] {
        let c = parse_set_cookie(&format!("k=v; Max-Age={ignored}"), "example.com", "/").unwrap();
        assert!(
            !c.expired && c.expires_at.is_none(),
            "Max-Age={ignored} must be ignored"
        );
    }

    // Zero, negative zero, and huge negative values expire immediately.
    for expired_val in ["0", "-0", "-1", "-999999999999999999999999999999"] {
        let c =
            parse_set_cookie(&format!("k=v; Max-Age={expired_val}"), "example.com", "/").unwrap();
        assert!(c.expired, "Max-Age={expired_val} must expire immediately");
    }

    // Overflowing positive Max-Age is clamped to a future representable date.
    let c = parse_set_cookie(
        "k=v; Max-Age=999999999999999999999999999999",
        "example.com",
        "/",
    )
    .unwrap();
    assert!(!c.expired);
    assert!(c.expires_at.unwrap() > UnixTime::from_system_time_saturating(SystemTime::now()));
}

#[test]
fn single_dot_domain_attribute_yields_host_only_cookie() {
    let c = parse_set_cookie("a=1; Domain=example.com; Domain=.", "sub.example.com", "/")
        .expect("Domain=. produces empty cookie-domain -> host-only per RFC 6265 §5.3 Step 6");
    assert!(c.host_only);
    assert_eq!(c.domain(), Some("sub.example.com"));
}

//= references/rfc/rfc6265.txt#section-5.4
//= type=test
//# When the user agent generates an HTTP request, the user agent MUST
//# NOT attach more than one Cookie header field.
#[test]
fn apply_to_request_merges_multiple_manual_cookie_headers_and_skips_empty() {
    let jar = CookieJar::new();
    jar.store_from_response("example.com", "/", &headers_with_cookies(&["jar=1"]));

    let mut req_headers = HeaderMap::new();
    req_headers.append(COOKIE, HeaderValue::from_static(""));
    req_headers.append(COOKIE, HeaderValue::from_static("m1=a"));
    req_headers.append(COOKIE, HeaderValue::from_static("m2=b"));

    jar.apply_to_request("example.com", false, "/", None, &mut req_headers);
    let all: Vec<&str> = req_headers
        .get_all(COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(all, vec!["m1=a; m2=b; jar=1"]);
}

//= references/rfc/rfc6265.txt#section-5.3
//= type=test
//# The user agent MUST evict all expired cookies from the cookie store
//# if, at any time, an expired cookie exists in the cookie store.
#[test]
fn jar_evicts_expired_cookies_on_read() {
    let jar = CookieJar::new();
    {
        let mut inner = jar.inner.lock().unwrap();
        inner.by_domain.insert(
            "example.com".to_owned(),
            vec![Cookie {
                name: "stale".to_owned(),
                value: "1".to_owned(),
                domain: Some("example.com".to_owned()),
                path: "/".to_owned(),
                secure: false,
                http_only: false,
                same_site: None,
                expired: false,
                expires_at: Some(UnixTime::UNIX_EPOCH),
                host_only: true,
                creation_order: 1,
            }],
        );
    }
    assert!(jar.cookies().is_empty());
    let inner = jar.inner.lock().unwrap();
    assert!(inner.by_domain.is_empty());
}

#[test]
fn cookie_jar_at_obeys_explicit_wall_clock_without_ambient_time() {
    let jar = CookieJar::new();
    // 2025-01-01T00:00:00Z
    let t0 = UnixTime::from_secs(1_735_689_600);
    let headers = headers_with_cookies(&[
        "short=1; Max-Age=60; Path=/",
        "dated=2; Expires=Wed, 01 Jan 2025 00:02:00 GMT; Path=/",
        "forever=3; Max-Age=999999999999999999999999999999; Path=/",
    ]);
    jar.store_from_response_at("example.com", "/", &headers, t0);

    let t59 = t0.checked_add(std::time::Duration::from_secs(59)).unwrap();
    assert_eq!(jar.cookies_at(t59).len(), 3);

    // At +60s `short` expires (`exp <= now`) while `dated` and `forever` stay live.
    let t60 = t0.checked_add(std::time::Duration::from_secs(60)).unwrap();
    let mut req_headers = HeaderMap::new();
    let applied = jar
        .apply_to_request_tracking_at("example.com", false, "/", None, &mut req_headers, t60)
        .expect("dated and forever cookies should apply");
    let cookie_str = applied.to_str().unwrap();
    assert!(!cookie_str.contains("short=1"), "{cookie_str}");
    assert!(cookie_str.contains("dated=2"), "{cookie_str}");
    assert!(cookie_str.contains("forever=3"), "{cookie_str}");

    // Backward wall-clock jump does not resurrect already-evicted `short`.
    assert_eq!(jar.cookies_at(t0).len(), 2);

    // At +120s `dated` expires while overflow-clamped `forever` remains valid
    // at `UnixTime::MAX`.
    let t120 = t0.checked_add(std::time::Duration::from_secs(120)).unwrap();
    let remaining = jar.cookies_at(t120);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].name(), "forever");
    assert_eq!(remaining[0].expires_at, Some(UnixTime::MAX));
}

#[test]
fn pre_1970_expires_preserves_ordering_and_max_age_is_monotonic() {
    // 1. Pre-1970 Expires preserves its exact negative timestamp so pre-1970
    //    clocks compare accurately instead of collapsing all 1601..=1969 dates
    //    to Unix epoch 0.
    assert_eq!(
        parse_cookie_date("Wed, 31 Dec 1969 23:59:59 GMT"),
        Some(UnixTime::from_secs(-1))
    );
    assert_eq!(
        parse_cookie_date("Tue, 30 Dec 1969 23:59:59 GMT"),
        Some(UnixTime::from_secs(-86_401))
    );

    let pre_1970 = parse_set_cookie_at(
        "old=1; Expires=Wed, 31 Dec 1969 23:59:59 GMT",
        "example.com",
        "/",
        UnixTime::from_secs(10),
    )
    .expect("pre-1970 Expires should parse");
    assert_eq!(pre_1970.expires_at, None);
    assert!(pre_1970.expired);

    let pre_1970_still_future = parse_set_cookie_at(
        "old=1; Expires=Wed, 31 Dec 1969 23:59:59 GMT",
        "example.com",
        "/",
        UnixTime::from_secs(-100),
    )
    .expect("pre-1970 Expires with earlier pre-1970 clock should parse");
    assert_eq!(
        pre_1970_still_future.expires_at,
        Some(UnixTime::from_secs(-1))
    );
    assert!(!pre_1970_still_future.expired);

    let pre_1970_already_past = parse_set_cookie_at(
        "old=1; Expires=Tue, 30 Dec 1969 23:59:59 GMT",
        "example.com",
        "/",
        UnixTime::from_secs(-10),
    )
    .expect("earlier pre-1970 Expires should parse");
    assert_eq!(pre_1970_already_past.expires_at, None);
    assert!(pre_1970_already_past.expired);

    // 2. Max-Age expiry grows monotonically across large values without an
    //    artificial 9999-12-31 ceiling or non-monotonic i64/u64 jump.
    let now = UnixTime::from_secs(1_700_000_000);
    let m_500b = parse_set_cookie_at("a=1; Max-Age=500000000000", "example.com", "/", now)
        .unwrap()
        .expires_at
        .unwrap();
    let m_9e18 = parse_set_cookie_at("b=1; Max-Age=9000000000000000000", "example.com", "/", now)
        .unwrap()
        .expires_at
        .unwrap();
    let m_i64_max = parse_set_cookie_at(
        &format!("c=1; Max-Age={}", i64::MAX),
        "example.com",
        "/",
        now,
    )
    .unwrap()
    .expires_at
    .unwrap();
    let m_u64_max = parse_set_cookie_at(
        &format!("d=1; Max-Age={}", u64::MAX),
        "example.com",
        "/",
        now,
    )
    .unwrap()
    .expires_at
    .unwrap();
    let m_huge = parse_set_cookie_at(
        "e=1; Max-Age=999999999999999999999999999999",
        "example.com",
        "/",
        now,
    )
    .unwrap()
    .expires_at
    .unwrap();
    assert_eq!(m_500b, UnixTime::from_secs(1_700_000_000 + 500_000_000_000));
    assert!(m_500b < m_9e18);
    assert!(m_9e18 < m_i64_max);
    assert_eq!(m_i64_max, UnixTime::MAX);
    assert_eq!(m_u64_max, UnixTime::MAX);
    assert_eq!(m_huge, UnixTime::MAX);

    // 3. Large Max-Age stays valid even if `now` is past year 9999.
    let far_future = UnixTime::from_secs(253_402_300_800); // 10000-01-01T00:00:00Z
    let far_cookie = parse_set_cookie_at(
        "future=1; Max-Age=999999999999999999999999",
        "example.com",
        "/",
        far_future,
    )
    .unwrap();
    assert_eq!(far_cookie.expires_at, Some(UnixTime::MAX));
    assert!(!far_cookie.expired);

    // 4. Max-Age <= 0 expires immediately even when `now` is before 1970
    //    (RFC 6265 §5.2.2: earliest representable date).
    let pre_epoch_now = UnixTime::from_secs(-1000);
    for header in [
        "z=1; Max-Age=0",
        "z=1; Max-Age=-1",
        "z=1; Max-Age=-9999999999999999999999",
    ] {
        let expired = parse_set_cookie_at(header, "example.com", "/", pre_epoch_now).unwrap();
        assert_eq!(expired.expires_at, None, "{header}");
        assert!(expired.expired, "{header}");
    }
}

//= references/rfc/rfc6265.txt#section-5.3
//= type=test
//# 5.   If the user agent is configured to reject "public suffixes" and
//#      the domain-attribute is a public suffix:
//#
//#         If the domain-attribute is identical to the canonicalized
//#         request-host:
//#
//#            Let the domain-attribute be the empty string.
//#
//#         Otherwise:
//#
//#            Ignore the cookie entirely and abort these steps.
#[test]
fn public_suffix_icann_and_single_label_domains_rejected() {
    let rejected_cases = [
        ("evil.com", "sid=1; Domain=com"),
        ("evil.com", "sid=1; Domain=COM"),
        ("evil.com", "sid=1; Domain=.com"),
        ("evil.com", "sid=1; Domain=com."),
        ("evil.org", "sid=1; Domain=org"),
        ("evil.co.uk", "sid=1; Domain=co.uk"),
        ("evil.co.uk", "sid=1; Domain=CO.UK"),
        ("evil.co.uk", "sid=1; Domain=.co.uk"),
        ("evil.co.uk", "sid=1; Domain=.CO.UK"),
        ("evil.co.uk", "sid=1; Domain=co.uk."),
        ("evil.co.uk", "sid=1; Domain=co.uk.."),
        ("evil.co.uk.", "sid=1; Domain=co.uk."),
        ("evil.co.uk..", "sid=1; Domain=co.uk.."),
        ("evil.com.au", "sid=1; Domain=com.au"),
        ("sub.internal", "sid=1; Domain=internal"),
        ("sub.localhost", "sid=1; Domain=localhost"),
        ("sub.corp", "sid=1; Domain=corp"),
        ("sub.example.com", "sid=1; Domain=example.com; Domain=com"),
        ("sub.example.com", "sid=1; Domain=com; Domain="),
    ];

    for (host, header) in rejected_cases {
        assert!(
            parse_set_cookie(header, host, "/").is_none(),
            "public-suffix supercookie must be rejected for host={host:?}, header={header:?}"
        );
    }

    // End-to-end jar check: sibling domains under the same TLD/PSL never receive supercookies.
    let jar = CookieJar::new();
    jar.store_from_response("evil.com", "/", &headers_with_cookies(&["a=1; Domain=com"]));
    jar.store_from_response(
        "evil.co.uk",
        "/",
        &headers_with_cookies(&["b=2; Domain=CO.UK", "c=3; Domain=.co.uk"]),
    );
    assert!(jar.cookies().is_empty());

    let mut bank_com = HeaderMap::new();
    jar.apply_to_request("bank.com", true, "/", None, &mut bank_com);
    assert!(bank_com.get(COOKIE).is_none());

    let mut bank_co_uk = HeaderMap::new();
    jar.apply_to_request("bank.co.uk", true, "/", None, &mut bank_co_uk);
    assert!(bank_co_uk.get(COOKIE).is_none());

    // RFC 6265 §5.3 Step 4: last valid Domain attribute wins before Step 5 runs.
    let valid_last = parse_set_cookie(
        "sid=1; Domain=com; Domain=example.com",
        "sub.example.com",
        "/",
    )
    .expect("last non-public-suffix Domain attribute should be accepted");
    assert_eq!(valid_last.domain(), Some("example.com"));
    assert!(!valid_last.host_only);

    // Non-public-suffix two-label domain under an unlisted TLD remains allowed.
    let internal = parse_set_cookie("sid=1; Domain=app.internal", "api.app.internal", "/")
        .expect("registrable domain under unlisted TLD should be allowed");
    assert_eq!(internal.domain(), Some("app.internal"));
    assert!(!internal.host_only);
}

#[test]
fn public_suffix_private_wildcard_exception_and_idn_rules() {
    // Private PSL entries must reject supercookies from tenant subdomains.
    for (host, domain_attr) in [
        ("evil.github.io", "github.io"),
        ("evil.github.io", "GITHUB.IO"),
        ("evil.s3.amazonaws.com", "s3.amazonaws.com"),
        ("evil.cloudfront.net", "cloudfront.net"),
        ("evil.githubusercontent.com", "githubusercontent.com"),
    ] {
        let header = format!("sid=1; Domain={domain_attr}");
        assert!(
            parse_set_cookie(&header, host, "/").is_none(),
            "private PSL supercookie must be rejected: host={host:?}, domain={domain_attr:?}"
        );
    }

    // Tenant registrable domains under a private PSL entry remain valid.
    let tenant = parse_set_cookie("sid=1; Domain=myapp.github.io", "docs.myapp.github.io", "/")
        .expect("registrable tenant domain under private PSL should be accepted");
    assert_eq!(tenant.domain(), Some("myapp.github.io"));
    assert!(!tenant.host_only);

    // Wildcard PSL rules (`*.ck`, `*.kawasaki.jp`) reject matching suffixes,
    // while exception rules (`!www.ck`, `!city.kawasaki.jp`) remain registrable.
    assert!(is_public_suffix("foo.ck"));
    assert!(parse_set_cookie("sid=1; Domain=foo.ck", "bar.foo.ck", "/").is_none());
    let wildcard_registrable = parse_set_cookie("sid=1; Domain=bar.foo.ck", "sub.bar.foo.ck", "/")
        .expect("registrable domain under wildcard PSL rule should be accepted");
    assert_eq!(wildcard_registrable.domain(), Some("bar.foo.ck"));
    assert!(!wildcard_registrable.host_only);

    assert!(!is_public_suffix("www.ck"));
    let ck_exception = parse_set_cookie("sid=1; Domain=www.ck", "sub.www.ck", "/")
        .expect("PSL exception `!www.ck` must be registrable");
    assert_eq!(ck_exception.domain(), Some("www.ck"));
    assert!(!ck_exception.host_only);

    assert!(is_public_suffix("foo.kawasaki.jp"));
    assert!(
        parse_set_cookie("sid=1; Domain=foo.kawasaki.jp", "bar.foo.kawasaki.jp", "/").is_none()
    );
    assert!(!is_public_suffix("city.kawasaki.jp"));
    let jp_exception = parse_set_cookie(
        "sid=1; Domain=city.kawasaki.jp",
        "sub.city.kawasaki.jp",
        "/",
    )
    .expect("PSL exception `!city.kawasaki.jp` must be registrable");
    assert_eq!(jp_exception.domain(), Some("city.kawasaki.jp"));
    assert!(!jp_exception.host_only);

    // IDN public suffixes (both Punycode and Unicode, including mixed case and ideographic dots).
    for (host, domain_attr) in [
        ("evil.xn--90ae", "xn--90ae"),
        ("evil.xn--90ae", "XN--90AE"),
        ("evil.xn--90ae", "xn--90ae."),
        ("evil.бг", "бг"),
        ("evil.бг", "БГ"),
        ("evil.vermögensberater", "VERMÖGENSBERATER"),
        ("evil.co.uk", "co\u{3002}uk"),
    ] {
        let header = format!("sid=1; Domain={domain_attr}");
        assert!(
            parse_set_cookie(&header, host, "/").is_none(),
            "IDN public suffix must be rejected: host={host:?}, domain={domain_attr:?}"
        );
    }

    let idn_registrable = parse_set_cookie(
        "sid=1; Domain=example.xn--90ae",
        "sub.example.xn--90ae",
        "/",
    )
    .expect("registrable Punycode domain under IDN TLD should be accepted");
    assert_eq!(idn_registrable.domain(), Some("example.xn--90ae"));
    assert!(!idn_registrable.host_only);

    // Empty / malformed inputs do not panic or report as public suffixes.
    assert!(!is_public_suffix(""));
    assert!(!is_public_suffix("."));
    assert!(!is_public_suffix(".com"));
    assert!(!is_public_suffix("a..com"));
    assert!(!is_public_suffix("127.0.0.1"));
    assert!(!is_public_suffix("[::1]"));
}

//= references/rfc/rfc6265.txt#section-5.3
//= type=test
//# 5.   If the user agent is configured to reject "public suffixes" and
//#      the domain-attribute is a public suffix:
//#
//#         If the domain-attribute is identical to the canonicalized
//#         request-host:
//#
//#            Let the domain-attribute be the empty string.
//#
//#         Otherwise:
//#
//#            Ignore the cookie entirely and abort these steps.
#[test]
fn public_suffix_exact_match_downgrades_to_host_only_and_rejects_host_prefix() {
    for (host, domain_attr, sibling) in [
        ("localhost", "localhost", "sub.localhost"),
        ("co.uk", "CO.UK", "bank.co.uk"),
        ("co.uk.", "co.uk.", "bank.co.uk."),
        ("github.io", "github.io", "victim.github.io"),
        ("foo.ck", "foo.ck", "bar.foo.ck"),
    ] {
        let header = format!("sid=1; Domain={domain_attr}");
        let cookie = parse_set_cookie(&header, host, "/")
            .unwrap_or_else(|| panic!("exact public-suffix host {host} should downgrade"));
        assert!(
            cookie.host_only,
            "exact public-suffix Domain on {host} must become host-only"
        );
        assert_eq!(cookie.domain(), Some(host));

        let jar = CookieJar::new();
        jar.store_from_response(host, "/", &headers_with_cookies(&[&header]));

        let mut own_req = HeaderMap::new();
        jar.apply_to_request(host, false, "/", None, &mut own_req);
        assert_eq!(own_req.get(COOKIE).unwrap(), "sid=1");

        let mut sibling_req = HeaderMap::new();
        jar.apply_to_request(sibling, false, "/", None, &mut sibling_req);
        assert!(
            sibling_req.get(COOKIE).is_none(),
            "host-only cookie on {host} must never be sent to {sibling}"
        );
    }

    // Trailing-dot mismatch on a public suffix is rejected rather than downgraded.
    assert!(parse_set_cookie("sid=1; Domain=co.uk.", "co.uk", "/").is_none());
    assert!(parse_set_cookie("sid=1; Domain=co.uk", "co.uk.", "/").is_none());

    // `__Host-` must reject any explicit `Domain` attribute (including empty
    // `Domain=` or bare `Domain`) even when Step 5 or IP isolation would
    // otherwise downgrade the cookie to host-only.
    for (host, domain_part) in [
        ("localhost", "Domain=localhost"),
        ("co.uk", "Domain=co.uk"),
        ("127.0.0.1", "Domain=127.0.0.1"),
        ("[::1]", "Domain=[::1]"),
        ("example.com", "Domain=."),
        ("example.com", "Domain="),
        ("example.com", "Domain"),
    ] {
        let header = format!("__Host-id=1; Secure; Path=/; {domain_part}");
        assert!(
            parse_set_cookie(&header, host, "/").is_none(),
            "__Host- cookie must reject explicit {domain_part:?} on {host:?}"
        );
    }
    assert!(parse_set_cookie("__Host-id=1; Secure; Path=/", "localhost", "/").is_some());
    assert!(parse_set_cookie("__Host-id=1; Secure; Path=/", "127.0.0.1", "/").is_some());
}

#[test]
fn ip_literal_domain_attribute_is_host_only_and_isolated_from_hostname_suffix() {
    // Exact IPv4 Domain= attribute must remain host-only and never match `evil.127.0.0.1`.
    let v4 = parse_set_cookie("sid=v4; Domain=127.0.0.1", "127.0.0.1", "/")
        .expect("exact IPv4 Domain should parse as host-only");
    assert!(v4.host_only);
    assert_eq!(v4.domain(), Some("127.0.0.1"));

    let jar = CookieJar::new();
    jar.store_from_response(
        "127.0.0.1",
        "/",
        &headers_with_cookies(&["sid=v4; Domain=127.0.0.1"]),
    );

    let mut exact_req = HeaderMap::new();
    jar.apply_to_request("127.0.0.1", false, "/", None, &mut exact_req);
    assert_eq!(exact_req.get(COOKIE).unwrap(), "sid=v4");

    let mut spoofed_req = HeaderMap::new();
    jar.apply_to_request("evil.127.0.0.1", false, "/", None, &mut spoofed_req);
    assert!(
        spoofed_req.get(COOKIE).is_none(),
        "IP-origin cookie must never leak to non-IP hostname suffix evil.127.0.0.1"
    );

    // Direct `domain_matches` guard on `cookie_domain` as well as `request_domain`.
    assert!(!domain_matches("evil.127.0.0.1", "127.0.0.1"));
    assert!(!domain_matches("evil.[::1]", "[::1]"));
    assert!(!domain_matches("evil.127.1", "127.1"));
    assert!(parse_set_cookie("sid=bad; Domain=127.0.0.1", "evil.127.0.0.1", "/").is_none());

    // Exact IPv6 Domain= attribute (including case-insensitive hex) must also be host-only.
    let v6 = parse_set_cookie("sid=v6; Domain=[::1]", "[::1]", "/")
        .expect("exact IPv6 Domain should parse as host-only");
    assert!(v6.host_only);
    assert_eq!(v6.domain(), Some("[::1]"));

    let v6_upper = parse_set_cookie("sid=v6u; Domain=[2001:DB8::1]", "[2001:db8::1]", "/")
        .expect("case-insensitive IPv6 Domain should parse as host-only");
    assert!(v6_upper.host_only);
    assert_eq!(v6_upper.domain(), Some("[2001:db8::1]"));

    // Unbracketed IPv6 Domain does not match bracketed IPv6 request-host.
    assert!(parse_set_cookie("sid=bad; Domain=::1", "[::1]", "/").is_none());

    // Shorthand, hex, integer, fullwidth IPv4, and IPv6 zone-ID detection.
    assert!(is_ip_address("127.1"));
    assert!(is_ip_address("0x7f000001"));
    assert!(is_ip_address("2130706433"));
    assert!(is_ip_address(
        "\u{ff11}\u{ff12}\u{ff17}.\u{ff10}.\u{ff10}.\u{ff11}"
    ));
    assert!(is_ip_address("[fe80::1%25en0]"));
    assert!(!is_ip_address("127.0.0.1%zone"));
    assert!(!is_ip_address("evil.127.0.0.1"));
}

#[test]
fn is_same_site_uses_public_suffix_list() {
    // ICANN multi-label public suffixes.
    assert!(!is_same_site("a.co.uk", "b.co.uk"));
    assert!(!is_same_site("a.CO.UK", "b.co.uk"));
    assert!(is_same_site("x.a.co.uk", "y.a.co.uk"));
    assert!(is_same_site("x.a.CO.UK", "y.a.co.uk"));
    assert!(is_same_site("a.co.uk", "sub.a.co.uk"));

    // Private public suffixes.
    assert!(!is_same_site("alice.github.io", "bob.github.io"));
    assert!(is_same_site("docs.alice.github.io", "alice.github.io"));
    assert!(!is_same_site("a.cloudfront.net", "b.cloudfront.net"));

    // Wildcard & exception PSL rules.
    assert!(!is_same_site("a.foo.ck", "b.foo.ck"));
    assert!(is_same_site("x.a.foo.ck", "y.a.foo.ck"));
    assert!(is_same_site("a.www.ck", "b.www.ck"));

    // Bare public suffixes and single-label hosts are only same-site with themselves.
    assert!(is_same_site("localhost", "localhost"));
    assert!(!is_same_site("localhost", "sub.localhost"));
    assert!(!is_same_site("a.localhost", "b.localhost"));
    assert!(is_same_site("co.uk", "co.uk"));
    assert!(!is_same_site("co.uk", "a.co.uk"));

    // Trailing-dot FQDNs stay isolated from non-trailing-dot hosts.
    assert!(!is_same_site("a.co.uk.", "b.co.uk."));
    assert!(is_same_site("x.a.co.uk.", "y.a.co.uk."));
    assert!(!is_same_site("a.co.uk.", "a.co.uk"));

    // IDN Unicode / Punycode consistency and IP/empty isolation.
    assert!(!is_same_site("a.бг", "b.бг"));
    assert!(is_same_site("x.a.бг", "y.a.xn--90ae"));
    assert!(!is_same_site("127.0.0.1", "evil.127.0.0.1"));
    assert!(is_same_site("[::1]", "[::1]"));
    assert!(!is_same_site("", ""));

    // End-to-end SameSite enforcement through CookieJar across multi-label & private PSLs.
    let jar = CookieJar::new();
    jar.store_from_response(
        "a.co.uk",
        "/",
        &headers_with_cookies(&["uk_strict=1; SameSite=Strict; Domain=a.co.uk"]),
    );
    jar.store_from_response(
        "alice.github.io",
        "/",
        &headers_with_cookies(&["gh_lax=2; SameSite=Lax; Domain=alice.github.io"]),
    );

    let mut cross_uk = HeaderMap::new();
    jar.apply_to_request("a.co.uk", true, "/", Some("b.co.uk"), &mut cross_uk);
    assert!(cross_uk.get(COOKIE).is_none());

    let mut same_uk = HeaderMap::new();
    jar.apply_to_request("sub.a.co.uk", true, "/", Some("a.co.uk"), &mut same_uk);
    assert_eq!(same_uk.get(COOKIE).unwrap(), "uk_strict=1");

    let mut cross_gh = HeaderMap::new();
    jar.apply_to_request(
        "alice.github.io",
        true,
        "/",
        Some("bob.github.io"),
        &mut cross_gh,
    );
    assert!(cross_gh.get(COOKIE).is_none());

    let mut same_gh = HeaderMap::new();
    jar.apply_to_request(
        "docs.alice.github.io",
        true,
        "/",
        Some("alice.github.io"),
        &mut same_gh,
    );
    assert_eq!(same_gh.get(COOKIE).unwrap(), "gh_lax=2");
}

#[test]
fn percent_encoded_hosts_cannot_bypass_ip_or_psl_isolation() {
    // Percent-encoded IP literals must be recognized as IPs and canonicalized.
    for ip_encoded in [
        "127.0.0.%31",
        "0.%31",
        "127.%31",
        "%30x7f000001",
        "127.0.0.1%2e",
    ] {
        assert!(
            is_ip_address(ip_encoded),
            "percent-encoded IP must be detected: {ip_encoded:?}"
        );
    }

    // Partial percent-encoded IP suffix must be rejected.
    assert!(parse_set_cookie("sid=1; Domain=0.%31", "127.0.0.%31", "/").is_none());
    assert!(!domain_matches("evil.127.0.0.%31", "127.0.0.%31"));
    assert!(!is_same_site("127.0.0.%31", "10.0.0.%31"));

    // Exact percent-encoded IPv4 Domain= downgrades to canonical host-only `127.0.0.1`.
    let exact_pct = parse_set_cookie("sid=1; Domain=127.0.0.%31", "127.0.0.%31", "/")
        .expect("exact percent-encoded IPv4 should normalize to host-only");
    assert!(exact_pct.host_only);
    assert_eq!(exact_pct.domain(), Some("127.0.0.1"));

    let ip_jar = CookieJar::new();
    ip_jar.store_from_response(
        "127.0.0.%31",
        "/",
        &headers_with_cookies(&["sid=1; Domain=127.0.0.%31"]),
    );
    let mut spoofed = HeaderMap::new();
    ip_jar.apply_to_request("evil.127.0.0.%31", false, "/", None, &mut spoofed);
    assert!(spoofed.get(COOKIE).is_none());
    let mut spoofed_plain = HeaderMap::new();
    ip_jar.apply_to_request("evil.127.0.0.1", false, "/", None, &mut spoofed_plain);
    assert!(spoofed_plain.get(COOKIE).is_none());

    // Percent-encoded public suffixes must be rejected and treated as cross-site.
    for (host, domain_attr) in [
        ("evil.co.%75k", "co.%75k"),
        ("evil.%63o.uk", "%63o.uk"),
        ("evil.github.%69o", "github.%69o"),
        ("bar.foo.%63k", "foo.%63k"),
        ("evil.co.uk.", "co.uk%2e"),
        ("evil.example.com", "%2eexample.com"),
    ] {
        let header = format!("sid=1; Domain={domain_attr}");
        assert!(
            parse_set_cookie(&header, host, "/").is_none(),
            "percent-encoded domain bypass must be rejected: host={host:?}, domain={domain_attr:?}"
        );
    }
    assert!(is_public_suffix("co.%75k"));
    assert!(is_public_suffix("%63o.uk"));
    assert!(is_public_suffix("github.%69o"));
    assert!(is_public_suffix("foo.%63k"));
    assert!(is_public_suffix("co.uk%2e"));
    assert!(!is_same_site("a.co.%75k", "b.co.%75k"));
    assert!(!is_same_site("a.%63o.uk", "b.%63o.uk"));
    assert!(!is_same_site("alice.github.%69o", "bob.github.%69o"));
}

#[test]
fn host_canonicalization_aligns_idna_ipv6_shorthand_ipv4_and_edge_cases() {
    // RFC 6265 §5.1.2: Unicode and Punycode representations canonicalize identically
    // across Step 5 downgrade, Step 6 domain matching, Step 11 dedup, and §5.4 lookup.
    for (host, domain_attr, expected) in [
        ("бг", "xn--90ae", "xn--90ae"),
        ("xn--90ae", "бг", "xn--90ae"),
        ("бг", "БГ", "xn--90ae"),
        ("co.uk", "co\u{3002}uk", "co.uk"),
    ] {
        let c = parse_set_cookie(&format!("sid=1; Domain={domain_attr}"), host, "/")
            .unwrap_or_else(|| {
                panic!("canonical public-suffix match should downgrade: host={host:?}, domain={domain_attr:?}")
            });
        assert!(c.host_only);
        assert_eq!(c.domain(), Some(expected));
    }

    let sub_idn = parse_set_cookie("sid=1; Domain=example.xn--90ae", "sub.example.бг", "/")
        .expect("Unicode subdomain must domain-match Punycode parent");
    assert!(!sub_idn.host_only);
    assert_eq!(sub_idn.domain(), Some("example.xn--90ae"));

    let idn_jar = CookieJar::new();
    idn_jar.store_from_response("example.бг", "/", &headers_with_cookies(&["k=v1"]));
    idn_jar.store_from_response("EXAMPLE.БГ", "/", &headers_with_cookies(&["k=v2"]));
    assert_eq!(
        idn_jar.cookies().len(),
        1,
        "IDN case variants must deduplicate"
    );
    let mut puny_req = HeaderMap::new();
    idn_jar.apply_to_request(
        "example.xn--90ae",
        false,
        "/",
        Some("example.бг"),
        &mut puny_req,
    );
    assert_eq!(puny_req.get(COOKIE).unwrap(), "k=v2");

    // Non-canonical IPv6 and shorthand IPv4 canonicalize consistently across same-origin redirects.
    assert!(is_same_site("[2001:0db8::1]", "[2001:db8::1]"));
    assert!(is_same_site("127.1", "127.0.0.1"));

    let ip_jar = CookieJar::new();
    ip_jar.store_from_response(
        "[2001:0db8::1]",
        "/",
        &headers_with_cookies(&["v6=ok; SameSite=Strict"]),
    );
    let mut v6_req = HeaderMap::new();
    ip_jar.apply_to_request(
        "[2001:db8::1]",
        false,
        "/",
        Some("[2001:0db8::1]"),
        &mut v6_req,
    );
    assert_eq!(v6_req.get(COOKIE).unwrap(), "v6=ok");

    ip_jar.store_from_response(
        "127.1",
        "/",
        &headers_with_cookies(&["v4=ok; SameSite=Strict"]),
    );
    let mut v4_req = HeaderMap::new();
    ip_jar.apply_to_request("127.0.0.1", false, "/", Some("127.1"), &mut v4_req);
    assert_eq!(v4_req.get(COOKIE).unwrap(), "v4=ok");

    // Bracketed IPv6 with trailing dot outside brackets is isolated as an IP literal.
    assert!(is_ip_address("[::ffff:127.0.0.1]."));
    assert!(!domain_matches(
        "evil.[::ffff:127.0.0.1].",
        "[::ffff:127.0.0.1]."
    ));
    let v6_dot = parse_set_cookie(
        "sid=1; Domain=[::ffff:127.0.0.1].",
        "[::ffff:127.0.0.1].",
        "/",
    )
    .expect("exact bracketed IPv6 with trailing dot should downgrade to host-only");
    assert!(v6_dot.host_only);

    // Invalid-IDNA BiDi label paired with an ideographic dot still matches wildcard PSL.
    assert!(is_public_suffix("\u{0627}a.kawasaki\u{3002}jp"));
}
