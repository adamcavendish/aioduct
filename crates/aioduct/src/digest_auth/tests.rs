use super::*;

fn parse_auth_header(header: &HeaderValue) -> HashMap<String, String> {
    let text = std::str::from_utf8(header.as_bytes()).expect("Authorization must be valid UTF-8");
    let challenges = parse_challenges(text).expect("Authorization must parse as RFC 9110 syntax");
    assert_eq!(challenges.len(), 1, "expected a single Digest credential");
    assert_eq!(challenges[0].scheme, "digest");
    assert!(
        !challenges[0].has_duplicate_param,
        "Authorization must not repeat parameter names: {text}"
    );
    challenges[0].params.clone()
}

#[test]
fn md5_rfc1321_test_vectors() {
    assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(md5_hex("a"), "0cc175b9c0f1b6a831c399e269772661");
    assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        md5_hex("message digest"),
        "f96b697d7cb7938d525a2f31aaf161d0"
    );
}

#[test]
fn md5_long_input() {
    let input = "a".repeat(100);
    let hash = md5_hex(&input);
    assert_eq!(hash.len(), 32);
    assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn parse_challenges_basic() {
    let challenges =
        parse_challenges(r#"Digest realm="test", nonce="abc123", qop="auth", opaque="xyz""#)
            .unwrap();
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].scheme, "digest");
    assert_eq!(challenges[0].params.get("realm").unwrap(), "test");
    assert_eq!(challenges[0].params.get("nonce").unwrap(), "abc123");
    assert_eq!(challenges[0].params.get("qop").unwrap(), "auth");
    assert_eq!(challenges[0].params.get("opaque").unwrap(), "xyz");
}

#[test]
fn digest_response_generation() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    let uri: Uri = "http://example.com/dir/index.html".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="testrealm@host.com", nonce="dcd98b", qop="auth""#,
        ),
    );

    let value = auth.authorize(&Method::GET, &uri, &headers);
    assert!(value.is_some());
    let v = value.unwrap().to_str().unwrap().to_string();
    assert!(v.starts_with("Digest "));
    assert!(v.contains("username=\"user\""));
    assert!(v.contains("realm=\"testrealm@host.com\""));
    assert!(v.contains("qop=auth"));
}

//= references/rfc/rfc7616.txt#section-3.3
//= type=test
//# A string of data, specified by the server, that SHOULD be returned
//# by the client unchanged in the Authorization header field of
//# subsequent requests with URIs in the same protection space.
#[test]
fn rfc7616_section_3_9_1_sha256_and_md5_test_vectors() {
    let auth = DigestAuth::new("Mufasa".into(), "Circle of Life".into());
    let uri: Uri = "http://www.example.org/dir/index.html".parse().unwrap();
    let cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
    let nc = "00000001";

    // SHA-256 test vector from RFC 7616 §3.9.1
    let mut sha256_headers = HeaderMap::new();
    sha256_headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm=SHA-256, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#,
        ),
    );
    let sha256_challenge = auth.prepare(&sha256_headers).unwrap();
    let sha256_auth = auth
        .authorization_value(&Method::GET, &uri, &sha256_challenge, nc, cnonce)
        .unwrap();
    let sha256_str = sha256_auth.to_str().unwrap();
    assert!(sha256_str.contains("algorithm=SHA-256"));
    assert!(sha256_str.contains("qop=auth"));
    assert!(sha256_str.contains("nc=00000001"));
    let sha256_params = parse_auth_header(&sha256_auth);
    assert_eq!(sha256_params.get("username").unwrap(), "Mufasa");
    assert_eq!(sha256_params.get("realm").unwrap(), "http-auth@example.org");
    assert_eq!(sha256_params.get("uri").unwrap(), "/dir/index.html");
    assert_eq!(
        sha256_params.get("opaque").unwrap(),
        "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"
    );
    assert_eq!(
        sha256_params.get("response").unwrap(),
        "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"
    );

    // MD5 test vector from RFC 7616 §3.9.1
    let mut md5_headers = HeaderMap::new();
    md5_headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm=MD5, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#,
        ),
    );
    let md5_challenge = auth.prepare(&md5_headers).unwrap();
    let md5_auth = auth
        .authorization_value(&Method::GET, &uri, &md5_challenge, nc, cnonce)
        .unwrap();
    let md5_str = md5_auth.to_str().unwrap();
    assert!(md5_str.contains("algorithm=MD5"));
    let md5_params = parse_auth_header(&md5_auth);
    assert_eq!(
        md5_params.get("response").unwrap(),
        "8ca523f5e9506fed4657c9700eebdbec"
    );

    // When both §3.9.1 WWW-Authenticate headers are present, SHA-256 is selected.
    let mut both_headers = HeaderMap::new();
    both_headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm=SHA-256, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#,
        ),
    );
    both_headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm=MD5, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#,
        ),
    );
    let chosen = auth.prepare(&both_headers).unwrap();
    assert_eq!(chosen.algorithm, DigestAlgorithm::Sha256);
}

#[test]
fn authorization_preflight_does_not_consume_a_nonce_count() {
    let auth = DigestAuth::new("user".into(), std::any::type_name::<DigestAuth>().into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="test", nonce="nonce", qop="auth""#),
    );
    let challenge = auth.prepare(&headers).unwrap();

    assert!(auth.can_authorize_prepared(&Method::GET, &uri, &challenge));
    let first = auth
        .authorize_prepared(&Method::GET, &uri, &challenge)
        .unwrap();
    let second = auth
        .authorize_prepared(&Method::GET, &uri, &challenge)
        .unwrap();

    assert!(first.to_str().unwrap().contains("nc=00000001"));
    assert!(second.to_str().unwrap().contains("nc=00000002"));
}

#[test]
fn needs_retry_401_with_header() {
    let auth = DigestAuth::new("u".into(), "p".into());
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Digest realm=\"r\""),
    );
    assert!(auth.needs_retry(StatusCode::UNAUTHORIZED, &headers));
}

#[test]
fn needs_retry_401_without_header() {
    let auth = DigestAuth::new("u".into(), "p".into());
    assert!(!auth.needs_retry(StatusCode::UNAUTHORIZED, &HeaderMap::new()));
}

#[test]
fn needs_retry_200_with_header() {
    let auth = DigestAuth::new("u".into(), "p".into());
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Digest realm=\"r\""),
    );
    assert!(!auth.needs_retry(StatusCode::OK, &headers));
}

#[test]
fn needs_retry_200_without_header() {
    let auth = DigestAuth::new("u".into(), "p".into());
    assert!(!auth.needs_retry(StatusCode::OK, &HeaderMap::new()));
}

#[test]
fn authorize_no_www_authenticate() {
    let auth = DigestAuth::new("u".into(), "p".into());
    let uri: Uri = "http://example.com/".parse().unwrap();
    assert!(
        auth.authorize(&Method::GET, &uri, &HeaderMap::new())
            .is_none()
    );
}

#[test]
fn authorize_non_digest_challenge() {
    let auth = DigestAuth::new("u".into(), "p".into());
    let uri: Uri = "http://example.com/".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"test\""),
    );
    assert!(auth.authorize(&Method::GET, &uri, &headers).is_none());
}

#[test]
fn authorize_missing_realm() {
    let auth = DigestAuth::new("u".into(), "p".into());
    let uri: Uri = "http://example.com/".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Digest nonce=\"abc\""),
    );
    assert!(auth.authorize(&Method::GET, &uri, &headers).is_none());
}

#[test]
fn authorize_missing_nonce() {
    let auth = DigestAuth::new("u".into(), "p".into());
    let uri: Uri = "http://example.com/".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Digest realm=\"test\""),
    );
    assert!(auth.authorize(&Method::GET, &uri, &headers).is_none());
}

#[test]
fn authorize_without_qop() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="test", nonce="abc""#),
    );
    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let v = value.to_str().unwrap().to_string();
    assert!(v.starts_with("Digest "));
    assert!(!v.contains("qop="));
    assert!(!v.contains("cnonce="));
    assert!(!v.contains("nc="));
}

#[test]
fn authorize_without_opaque() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="test", nonce="abc", qop="auth""#),
    );
    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let v = value.to_str().unwrap().to_string();
    assert!(!v.contains("opaque="));
}

#[test]
fn authorize_with_non_md5_algorithm() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="test", nonce="abc", algorithm=SHA-256"#),
    );
    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let v = value.to_str().unwrap().to_string();
    assert!(v.contains("algorithm=SHA-256"));
}

#[test]
fn authorize_uri_without_path() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    let uri: Uri = "http://example.com".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="test", nonce="abc""#),
    );
    let value = auth.authorize(&Method::GET, &uri, &headers);
    assert!(value.is_some());
}

//= references/rfc/rfc7616.txt#section-3.4
//= type=test
//# The nc value is the
//# hexadecimal count of the number of requests (including the current
//# request) that the client has sent with the nonce value in this
//# request.  For example, in the first request sent in response to a
//# given nonce value, the client sends "nc=00000001".
#[test]
fn authorize_nonce_count_increments() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="test", nonce="abc", qop="auth""#),
    );
    let v1 = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let v2 = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let s1 = v1.to_str().unwrap().to_string();
    let s2 = v2.to_str().unwrap().to_string();
    assert!(s1.contains("nc=00000001"));
    assert!(s2.contains("nc=00000002"));
}

#[test]
fn preparing_a_challenge_does_not_reserve_a_nonce_count() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="test", nonce="prepared", qop="auth""#),
    );

    let _first = auth.prepare(&headers).unwrap();
    let second = auth.prepare(&headers).unwrap();
    let value = auth
        .authorize_prepared(&Method::GET, &uri, &second)
        .unwrap();

    assert!(value.to_str().unwrap().contains("nc=00000001"));
}

#[test]
fn parse_challenges_empty_and_whitespace() {
    assert!(parse_challenges("").unwrap().is_empty());
    assert!(parse_challenges("   \t  ").unwrap().is_empty());
    assert!(parse_challenges(", ,  , ").unwrap().is_empty());
}

#[test]
fn parse_challenges_bare_scheme_only() {
    let challenges = parse_challenges("Negotiate").unwrap();
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].scheme, "negotiate");
    assert!(challenges[0].params.is_empty());
}

#[test]
fn parse_challenges_rejects_unterminated_quote() {
    assert!(parse_challenges(r#"Digest realm="unterminated"#).is_none());
    assert!(parse_challenges(r#"Digest realm="abc\"#).is_none());

    let auth = DigestAuth::new("u".into(), "p".into());
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="unterminated, nonce="abc""#),
    );
    assert!(auth.prepare(&headers).is_none());
}

#[test]
fn parse_challenges_unquoted_values() {
    let challenges = parse_challenges("Digest realm=test, nonce=abc123, qop=auth").unwrap();
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].params.get("realm").unwrap(), "test");
    assert_eq!(challenges[0].params.get("nonce").unwrap(), "abc123");
    assert_eq!(challenges[0].params.get("qop").unwrap(), "auth");
}

#[test]
fn debug_redacts_password() {
    let auth = DigestAuth::new("myuser".into(), "secret".into());
    let dbg = format!("{auth:?}");
    assert!(dbg.contains("myuser"));
    assert!(dbg.contains("[redacted]"));
    assert!(!dbg.contains("secret"));
}

#[test]
fn sess_algorithm_uses_double_hash() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="test", nonce="abc", qop="auth", algorithm=SHA-256-sess"#,
        ),
    );
    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let v = value.to_str().unwrap().to_string();
    assert!(v.contains("algorithm=SHA-256-sess"));

    let params = parse_auth_header(&value);
    let cnonce = params.get("cnonce").unwrap();
    let nc = params.get("nc").unwrap();
    let response = params.get("response").unwrap();

    let ha1_inner = sha256_hex("user:test:pass");
    let ha1 = sha256_hex(&format!("{ha1_inner}:abc:{cnonce}"));
    let ha2 = sha256_hex("GET:/path");
    let expected = sha256_hex(&format!("{ha1}:abc:{nc}:{cnonce}:auth:{ha2}"));
    assert_eq!(response, &expected);
}

#[test]
fn md5_sess_algorithm_uses_double_hash() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="test", nonce="abc", qop="auth", algorithm=MD5-sess"#,
        ),
    );
    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let v = value.to_str().unwrap();
    assert!(v.contains("algorithm=MD5-sess"));

    let params = parse_auth_header(&value);
    let cnonce = params.get("cnonce").unwrap();
    let nc = params.get("nc").unwrap();
    let response = params.get("response").unwrap();

    let ha1_inner = md5_hex("user:test:pass");
    let ha1 = md5_hex(&format!("{ha1_inner}:abc:{cnonce}"));
    let ha2 = md5_hex("GET:/path");
    let expected = md5_hex(&format!("{ha1}:abc:{nc}:{cnonce}:auth:{ha2}"));
    assert_eq!(response, &expected);
}

#[test]
fn sess_algorithm_without_qop_is_rejected() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    for alg in ["MD5-sess", "SHA-256-sess"] {
        let mut headers = HeaderMap::new();
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_str(&format!(
                r#"Digest realm="test", nonce="abc", algorithm={alg}"#
            ))
            .unwrap(),
        );
        assert!(
            auth.prepare(&headers).is_none(),
            "{alg} without qop must be rejected because cnonce cannot be sent"
        );
    }
}

#[test]
fn nonce_count_is_per_nonce() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut h1 = HeaderMap::new();
    h1.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="test", nonce="aaa", qop="auth""#),
    );
    let mut h2 = HeaderMap::new();
    h2.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="test", nonce="bbb", qop="auth""#),
    );
    let v1 = auth.authorize(&Method::GET, &uri, &h1).unwrap();
    assert!(v1.to_str().unwrap().contains("nc=00000001"));
    let v2 = auth.authorize(&Method::GET, &uri, &h2).unwrap();
    assert!(v2.to_str().unwrap().contains("nc=00000001"));
    let v3 = auth.authorize(&Method::GET, &uri, &h1).unwrap();
    assert!(v3.to_str().unwrap().contains("nc=00000002"));
}

#[test]
fn nonce_eviction_preserves_active_nonces() {
    let auth = DigestAuth::new("user".into(), "pass".into());
    let uri: Uri = "http://example.com/path".parse().unwrap();

    let mut hot = HeaderMap::new();
    hot.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="r", nonce="hot", qop="auth""#),
    );
    for _ in 0..5 {
        auth.authorize(&Method::GET, &uri, &hot);
    }

    for i in 0..65 {
        let nonce_val = format!(r#"Digest realm="r", nonce="n{i}", qop="auth""#);
        let mut h = HeaderMap::new();
        h.insert(WWW_AUTHENTICATE, HeaderValue::from_str(&nonce_val).unwrap());
        auth.authorize(&Method::GET, &uri, &h);
    }

    let v = auth.authorize(&Method::GET, &uri, &hot).unwrap();
    let s = v.to_str().unwrap().to_string();
    assert!(
        s.contains("nc=00000006"),
        "hot nonce count should be 6, got: {s}"
    );
}

#[test]
fn authorize_escapes_username_with_quotes() {
    let auth = DigestAuth::new("user\"name".into(), "pass".into());
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="test", nonce="abc""#),
    );
    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let v = value.to_str().unwrap().to_string();
    assert!(v.contains(r#"username="user\"name""#));
    let parsed = parse_auth_header(&value);
    assert_eq!(parsed.get("username").unwrap(), "user\"name");
}

#[test]
fn authorize_escapes_backslash_in_username() {
    let auth = DigestAuth::new("user\\name".into(), "pass".into());
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="test", nonce="abc""#),
    );
    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let v = value.to_str().unwrap().to_string();
    assert!(v.contains(r#"username="user\\name""#));
    let parsed = parse_auth_header(&value);
    assert_eq!(parsed.get("username").unwrap(), "user\\name");
}

// ── Multiple WWW-Authenticate Headers & Multiple Challenges (RFC 9110 §11.6.1) ──

#[test]
fn multiple_www_authenticate_headers_basic_before_digest() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Basic realm="basic-realm""#),
    );
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="digest-realm", nonce="n1", qop="auth""#),
    );

    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let params = parse_auth_header(&value);
    assert_eq!(params.get("realm").unwrap(), "digest-realm");
    assert_eq!(params.get("nonce").unwrap(), "n1");
}

#[test]
fn single_header_comma_separated_challenges_basic_then_digest() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Basic realm="a", Digest realm="b", nonce="n2", qop="auth""#),
    );

    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let params = parse_auth_header(&value);
    assert_eq!(params.get("realm").unwrap(), "b");
    assert_eq!(params.get("nonce").unwrap(), "n2");
}

#[test]
fn single_header_rfc9110_newauth_and_quoted_digest_spoof_ignored() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Basic realm="simple, Digest realm=\"fake\", nonce=\"fake\"", Newauth realm="apps", type=1, title="Login to \"apps\"", Digest realm="real", nonce="real-nonce", qop="auth""#,
        ),
    );

    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let params = parse_auth_header(&value);
    assert_eq!(params.get("realm").unwrap(), "real");
    assert_eq!(params.get("nonce").unwrap(), "real-nonce");
}

#[test]
fn single_header_bare_and_token68_challenges_before_and_after_digest() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Bearer, Negotiate YII+abc/def==, Custom dG9rZW4=, Other token68noeq, Digest realm="target", nonce="n99", qop="auth", Basic realm="after", Negotiate =="invalid-ignored-no"#,
        ),
    );
    // The trailing `Negotiate =="invalid-ignored-no"` is malformed so the whole header
    // line is rejected rather than partially trusted.
    assert!(auth.prepare(&headers).is_none());

    // Valid token68 + bare challenges before and after Digest succeed.
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Bearer, Negotiate YII+abc/def==, Custom dG9rZW4=, Other token68noeq, Digest realm="target", nonce="n99", qop="auth", Basic realm="after", Negotiate"#,
        ),
    );
    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let params = parse_auth_header(&value);
    assert_eq!(params.get("realm").unwrap(), "target");
    assert_eq!(params.get("nonce").unwrap(), "n99");
}

#[test]
fn digest_followed_by_basic_does_not_overwrite_digest_realm() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="digest-only", nonce="n1", qop="auth", Basic realm="basic-overwrite""#,
        ),
    );

    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let params = parse_auth_header(&value);
    assert_eq!(params.get("realm").unwrap(), "digest-only");
    assert_eq!(params.get("nonce").unwrap(), "n1");
}

// ── Multiple Digest Challenges & Algorithm/QoP Negotiation (RFC 7616 §3.3 / §3.7) ──

//= references/rfc/rfc7616.txt#section-3.7
//= type=test
//# When the client receives the first challenge, it SHOULD use the first
//# challenge it supports, unless a local policy dictates otherwise.
#[test]
fn prefers_sha256_over_md5_even_when_md5_appears_first() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();

    // Separate header lines: MD5 first, SHA-256 second.
    let mut multi_line = HeaderMap::new();
    multi_line.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="r", nonce="md5-n", algorithm=MD5, qop="auth""#),
    );
    multi_line.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="r", nonce="sha-n", algorithm=SHA-256, qop="auth""#,
        ),
    );
    let v1 = auth.authorize(&Method::GET, &uri, &multi_line).unwrap();
    let p1 = parse_auth_header(&v1);
    assert_eq!(p1.get("algorithm").unwrap(), "SHA-256");
    assert_eq!(p1.get("nonce").unwrap(), "sha-n");
    assert_eq!(p1.get("response").unwrap().len(), 64);

    // Single header line: MD5 first, SHA-256 second.
    let mut single_line = HeaderMap::new();
    single_line.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="r", nonce="md5-n", algorithm=MD5, qop="auth", Digest realm="r", nonce="sha-n", algorithm=SHA-256, qop="auth""#,
        ),
    );
    let v2 = auth.authorize(&Method::GET, &uri, &single_line).unwrap();
    let p2 = parse_auth_header(&v2);
    assert_eq!(p2.get("algorithm").unwrap(), "SHA-256");
    assert_eq!(p2.get("nonce").unwrap(), "sha-n");
}

//= references/rfc/rfc7616.txt#section-3.3
//= type=test
//# If this is not present, it is assumed to be
//# "MD5".  If the algorithm is not understood, the challenge SHOULD
//# be ignored (and a different one used, if there is more than one).
#[test]
fn skips_unsupported_algorithm_and_selects_supported_digest_challenge() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="r", nonce="n-sha512", algorithm=SHA-512-256, qop="auth""#,
        ),
    );
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="r", nonce="n-unknown", algorithm=AKAv2-MD5, qop="auth""#,
        ),
    );
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="r", nonce="n-sha256", algorithm=SHA-256, qop="auth""#,
        ),
    );

    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let params = parse_auth_header(&value);
    assert_eq!(params.get("algorithm").unwrap(), "SHA-256");
    assert_eq!(params.get("nonce").unwrap(), "n-sha256");
}

//= references/rfc/rfc7616.txt#section-3.3
//= type=test
//# If this is not present, it is assumed to be
//# "MD5".  If the algorithm is not understood, the challenge SHOULD
//# be ignored (and a different one used, if there is more than one).
#[test]
fn rejects_unknown_or_unsupported_algorithm_instead_of_hashing_with_md5() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    for alg in [
        "SHA-512-256",
        "SHA-512-256-sess",
        "SHA-1",
        "BLAKE2b",
        "UNKNOWN",
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_str(&format!(
                r#"Digest realm="r", nonce="n", algorithm={alg}, qop="auth""#
            ))
            .unwrap(),
        );
        assert!(
            auth.prepare(&headers).is_none(),
            "unsupported algorithm {alg} must be rejected"
        );
    }
}

#[test]
fn skips_unsupported_qop_and_selects_supported_digest_challenge() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="r", nonce="n-int", algorithm=SHA-256, qop="auth-int""#,
        ),
    );
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="r", nonce="n-auth", algorithm=MD5, qop="auth""#),
    );

    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let params = parse_auth_header(&value);
    assert_eq!(params.get("algorithm").unwrap(), "MD5");
    assert_eq!(params.get("nonce").unwrap(), "n-auth");
    assert_eq!(params.get("qop").unwrap(), "auth");
}

//= references/rfc/rfc7616.txt#section-3.7
//= type=test
//# When the client receives the first challenge, it SHOULD use the first
//# challenge it supports, unless a local policy dictates otherwise.
#[test]
fn preserves_server_order_among_equal_strength_challenges() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let mut headers = HeaderMap::new();
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="first", nonce="n1", algorithm=SHA-256-sess, qop="auth""#,
        ),
    );
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="second", nonce="n2", algorithm=SHA-256, qop="auth""#,
        ),
    );

    let prepared = auth.prepare(&headers).unwrap();
    assert_eq!(prepared.realm, "first");
    assert_eq!(prepared.algorithm, DigestAlgorithm::Sha256Sess);
}

#[test]
fn prefers_qop_auth_over_legacy_no_qop_within_same_algorithm() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let mut headers = HeaderMap::new();
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="legacy", nonce="n1""#),
    );
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="modern", nonce="n2", qop="auth""#),
    );

    let prepared = auth.prepare(&headers).unwrap();
    assert_eq!(prepared.realm, "modern");
    assert_eq!(prepared.qop, DigestQop::Auth);
}

// ── QoP Handling (RFC 7616 §3.3 / §3.4) ──

//= references/rfc/rfc7616.txt#section-3.3
//= type=test
//# It is a
//# quoted string of one or more tokens indicating the "quality of
//# protection" values supported by the server.  The value "auth"
//# indicates authentication; the value "auth-int" indicates
//# authentication with integrity protection.  See the descriptions
//# below for calculating the response parameter value for the
//# application of this choice.  Unrecognized options MUST be ignored.
//= references/rfc/rfc7616.txt#section-3.4
//= type=test
//# Indicates what "quality of protection" the client has applied to
//# the message.  Its value MUST be one of the alternatives the server
//# indicated it supports in the WWW-Authenticate header field.  These
//# values affect the computation of the response.  Note that this is
//# a single token, not a quoted list of alternatives as in WWW-
//# Authenticate.
#[test]
fn qop_selects_auth_from_token_list_and_unquoted_token() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();

    for challenge in [
        r#"Digest realm="r", nonce="n", qop="auth, auth-int""#,
        r#"Digest realm="r", nonce="n", qop="auth-int, auth""#,
        r#"Digest realm="r", nonce="n", qop=" , auth-int , , AUTH , custom ""#,
        r#"Digest realm="r", nonce="n", qop=auth"#,
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(WWW_AUTHENTICATE, HeaderValue::from_str(challenge).unwrap());
        let value = auth
            .authorize(&Method::GET, &uri, &headers)
            .unwrap_or_else(|| panic!("expected valid auth for {challenge}"));
        let text = value.to_str().unwrap();
        assert!(
            text.contains(", qop=auth, nc="),
            "unexpected header: {text}"
        );
    }
}

//= references/rfc/rfc7616.txt#section-3.4
//= type=test
//# Indicates what "quality of protection" the client has applied to
//# the message.  Its value MUST be one of the alternatives the server
//# indicated it supports in the WWW-Authenticate header field.  These
//# values affect the computation of the response.  Note that this is
//# a single token, not a quoted list of alternatives as in WWW-
//# Authenticate.
#[test]
fn qop_rejects_unsupported_qop_without_downgrading() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    for challenge in [
        r#"Digest realm="r", nonce="n", qop="auth-int""#,
        r#"Digest realm="r", nonce="n", qop=auth-int"#,
        r#"Digest realm="r", nonce="n", qop="""#,
        r#"Digest realm="r", nonce="n", qop=" , ""#,
        r#"Digest realm="r", nonce="n", qop="auth-conf, custom""#,
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(WWW_AUTHENTICATE, HeaderValue::from_str(challenge).unwrap());
        assert!(
            auth.prepare(&headers).is_none(),
            "unsupported qop must be rejected: {challenge}"
        );
    }
}

// ── Whitespace, Case-Insensitivity, BWS, and Empty List Elements (RFC 9110) ──

#[test]
fn accepts_case_insensitive_scheme_params_rws_ows_bws_and_empty_elements() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            " , \t DiGeSt \t  , REALM \t= \"r\" , , NoNcE = \t \"n\" , ALGORITHM = \"sha-256\" , QOP = auth , ",
        ),
    );

    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let text = value.to_str().unwrap();
    assert!(text.contains("algorithm=SHA-256"));
    assert!(text.contains("qop=auth"));
    let params = parse_auth_header(&value);
    assert_eq!(params.get("realm").unwrap(), "r");
    assert_eq!(params.get("nonce").unwrap(), "n");
}

#[test]
fn rejects_invalid_scheme_whitespace_and_syntax() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    for bad in [
        r#"Digestrealm="r", nonce="n""#,
        r#"Digest=foo"#,
        r#"Digest"realm"="r", nonce="n""#,
        r#"Digest, realm="r", nonce="n""#,
        r#"Digest realm="r"junk, nonce="n""#,
        r#"Digest realm=a b, nonce="n""#,
        r#"Digest realm=, nonce="n""#,
        r#"Digest realm="r", nonce="n" Basic realm="x""#,
        r#"Digest realm="r", realm="r2", nonce="n""#,
        r#"Digest realm="r", REALM="r2", nonce="n""#,
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(WWW_AUTHENTICATE, HeaderValue::from_str(bad).unwrap());
        assert!(
            auth.prepare(&headers).is_none(),
            "malformed challenge must be rejected: {bad}"
        );
    }
}

// ── Quoted-Pair Unescaping & Round-Tripping (RFC 9110 §5.6.4, RFC 7616 §3.4.5) ──

#[test]
fn quoted_pair_unescapes_for_hash_and_re_escapes_in_authorization() {
    let auth = DigestAuth::new(r#"u"s\r"#.into(), "p:w".into());
    let uri: Uri = "http://example.com/a/b".parse().unwrap();
    let mut headers = HeaderMap::new();
    // realm unescapes to: a"b\c\
    // nonce unescapes to: n"1\2
    // opaque unescapes to: op"q\\z -> op"q\z
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="a\"b\\c\\", nonce="n\"1\\2", opaque="op\"q\\z", qop="auth", algorithm=SHA-256"#,
        ),
    );

    let challenge = auth.prepare(&headers).unwrap();
    assert_eq!(challenge.realm, r#"a"b\c\"#);
    assert_eq!(challenge.nonce, r#"n"1\2"#);
    assert_eq!(challenge.opaque.as_deref(), Some(r#"op"q\z"#));

    let value = auth
        .authorization_value(&Method::GET, &uri, &challenge, "00000001", "deadbeef")
        .unwrap();
    let text = value.to_str().unwrap();
    assert!(text.contains(r#"realm="a\"b\\c\\""#), "got: {text}");
    assert!(text.contains(r#"nonce="n\"1\\2""#), "got: {text}");
    assert!(text.contains(r#"opaque="op\"q\\z""#), "got: {text}");

    let parsed = parse_auth_header(&value);
    assert_eq!(parsed.get("username").unwrap(), r#"u"s\r"#);
    assert_eq!(parsed.get("realm").unwrap(), r#"a"b\c\"#);
    assert_eq!(parsed.get("nonce").unwrap(), r#"n"1\2"#);
    assert_eq!(parsed.get("opaque").unwrap(), r#"op"q\z"#);

    // Verify RFC 7616 §3.4.5: H(A1) uses unq(username), unq(realm), unq(nonce).
    let ha1 = sha256_hex(r#"u"s\r:a"b\c\:p:w"#);
    let ha2 = sha256_hex("GET:/a/b");
    let expected = sha256_hex(&format!(r#"{ha1}:n"1\2:00000001:deadbeef:auth:{ha2}"#));
    assert_eq!(parsed.get("response").unwrap(), &expected);
}

// ── userhash, charset, stale, and RFC 7616 §3.9.2 username* ──

//= references/rfc/rfc7616.txt#section-3.4.4
//= type=test
//# If the client supports the userhash parameter, and the userhash
//# parameter value in the WWW-Authentication header field is set to
//# "true", then the client MUST calculate a hash of the username after
//# any other hash calculation and include the userhash parameter with
//# the value of "true" in the Authorization header field.
#[test]
fn userhash_hashes_username_after_a1_and_emits_userhash_true() {
    let auth = DigestAuth::new("Jäsøn Doe".into(), "Secret, or not?".into());
    let uri: Uri = "http://api.example.org/doe.json".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="api@example.org", qop="auth", algorithm=SHA-256, nonce="n1", charset=UTF-8, userhash=true, stale=true"#,
        ),
    );

    let challenge = auth.prepare(&headers).unwrap();
    assert!(challenge.userhash);
    assert!(challenge.stale);

    let value = auth
        .authorization_value(&Method::GET, &uri, &challenge, "00000001", "cnonce123")
        .unwrap();
    let text = value.to_str().unwrap();
    assert!(text.contains("userhash=true"), "got: {text}");
    assert!(
        !text.contains("stale="),
        "stale must never be echoed: {text}"
    );
    assert!(
        !text.contains("username*="),
        "must not emit both username and username*"
    );

    let params = parse_auth_header(&value);
    let expected_userhash = sha256_hex("Jäsøn Doe:api@example.org");
    assert_eq!(params.get("username").unwrap(), &expected_userhash);

    // A1 MUST use the raw unhashed username per RFC 7616 §3.4.4.
    let ha1 = sha256_hex("Jäsøn Doe:api@example.org:Secret, or not?");
    let ha2 = sha256_hex("GET:/doe.json");
    let expected_resp = sha256_hex(&format!("{ha1}:n1:00000001:cnonce123:auth:{ha2}"));
    assert_eq!(params.get("response").unwrap(), &expected_resp);
}

//= references/rfc/rfc7616.txt#section-3.4
//= type=test
//# If the username contains characters not allowed inside
//# the ABNF quoted-string production, the username* parameter can be
//# used.  Sending both username and username* in the same header
//# option MUST be treated as an error.
#[test]
fn non_ascii_username_without_userhash_uses_rfc5987_username_star() {
    let auth = DigestAuth::new("Jäsøn Doe".into(), "Secret, or not?".into());
    let uri: Uri = "http://api.example.org/doe.json".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="api@example.org", qop="auth", algorithm=SHA-256, nonce="n1", charset=UTF-8, userhash=false"#,
        ),
    );

    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let text = value.to_str().unwrap();
    // Exact RFC 7616 §3.9.2 encoding of "Jäsøn Doe"
    assert!(
        text.contains("username*=UTF-8''J%C3%A4s%C3%B8n%20Doe"),
        "expected RFC 5987 username*, got: {text}"
    );
    assert!(
        !text.contains("username="),
        "RFC 7616 §3.4 forbids sending both username and username*: {text}"
    );
    assert!(!text.contains("userhash="));
}

//= references/rfc/rfc7616.txt#section-4
//= type=test
//# The only allowed value is "UTF-8", to be matched case-insensitively
//# (see Section 2.3 in [RFC2978]).
#[test]
fn charset_accepts_utf8_case_insensitively_and_rejects_other_charsets() {
    let auth = DigestAuth::new("alice".into(), "secret".into());

    for valid in [
        r#"Digest realm="r", nonce="n", charset=UTF-8"#,
        r#"Digest realm="r", nonce="n", charset="utf-8""#,
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(WWW_AUTHENTICATE, HeaderValue::from_str(valid).unwrap());
        assert!(auth.prepare(&headers).is_some(), "should accept {valid}");
    }

    for invalid in [
        r#"Digest realm="r", nonce="n", charset=ISO-8859-1"#,
        r#"Digest realm="r", nonce="n", charset="latin1""#,
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(WWW_AUTHENTICATE, HeaderValue::from_str(invalid).unwrap());
        assert!(auth.prepare(&headers).is_none(), "should reject {invalid}");
    }

    // Skips unsupported charset to pick a valid subsequent challenge.
    let mut headers = HeaderMap::new();
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="bad", nonce="n1", charset=ISO-8859-1"#),
    );
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="good", nonce="n2", charset=UTF-8"#),
    );
    let prepared = auth.prepare(&headers).unwrap();
    assert_eq!(prepared.realm, "good");
}

// ── Injection Resistance, UTF-8 Safety, and Adversarial Inputs ──

#[test]
fn rejects_control_characters_in_username_even_with_userhash() {
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="r", nonce="n", qop="auth", algorithm=SHA-256, userhash=true"#,
        ),
    );
    let mut plain_headers = HeaderMap::new();
    plain_headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="r", nonce="n", qop="auth""#),
    );

    for bad_user in [
        "alice\r\nX-Injected: 1",
        "alice\n",
        "alice\0",
        "alice\x7f",
        "alice\x01",
    ] {
        let auth = DigestAuth::new(bad_user.into(), "pass".into());
        assert!(auth.authorize(&Method::GET, &uri, &headers).is_none());
        assert!(auth.authorize(&Method::GET, &uri, &plain_headers).is_none());
    }
}

#[test]
fn parser_rejects_control_characters_in_quoted_strings_and_escapes() {
    assert!(parse_challenges("Digest realm=\"a\r\nb\", nonce=\"n\"").is_none());
    assert!(parse_challenges("Digest realm=\"a\\\nb\", nonce=\"n\"").is_none());
    assert!(parse_challenges("Digest realm=\"a\0b\", nonce=\"n\"").is_none());
    assert!(parse_challenges("Digest realm=\"a\\\x7fb\", nonce=\"n\"").is_none());
}

#[test]
fn handles_utf8_and_invalid_utf8_headers_without_panicking() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();

    // Non-UTF-8 bytes in first header are skipped, valid Digest in second header succeeds.
    let mut headers = HeaderMap::new();
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_bytes(b"Basic realm=\"\xff\xfe\"").unwrap(),
    );
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="ok", nonce="n1", qop="auth""#),
    );
    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let params = parse_auth_header(&value);
    assert_eq!(params.get("realm").unwrap(), "ok");

    // Multi-byte UTF-8 inside Basic and Digest quoted strings + escaped UTF-8 char.
    let mut utf8_headers = HeaderMap::new();
    utf8_headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_bytes(
            "Basic realm=\"日本語, \\\"引用\\\"\", Digest realm=\"caf\\é\", nonce=\"n2\", qop=\"auth\""
                .as_bytes(),
        )
        .unwrap(),
    );
    let prepared = auth.prepare(&utf8_headers).unwrap();
    assert_eq!(prepared.realm, "café");
    let value = auth
        .authorize_prepared(&Method::GET, &uri, &prepared)
        .unwrap();
    let params = parse_auth_header(&value);
    assert_eq!(params.get("realm").unwrap(), "café");

    // Adversarial UTF-8 fuzz-like strings must never panic.
    let adversarial = [
        "🦀",
        "Digest 🦀=\"x\"",
        "Digest realm=\"🦀\\",
        "Digest realm=\"🦀\\\"\", nonce=\"🔥\"",
        "\"\"\"\"\"\"\"",
        "==========",
        ",,,,,,,,,,",
        "Digest \t\t\t realm=\"é\"=,",
        "Basic realm=\"é, Digest realm=\"x",
    ];
    for input in adversarial {
        let _ = parse_challenges(input);
    }
}

#[test]
fn malformed_first_header_does_not_block_valid_second_header() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="broken"#),
    );
    headers.append(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="valid", nonce="n1", qop="auth""#),
    );

    let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
    let params = parse_auth_header(&value);
    assert_eq!(params.get("realm").unwrap(), "valid");
}

#[test]
fn nonce_count_overflow_returns_none_instead_of_replaying() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "http://example.com/resource".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Digest realm="r", nonce="exhausted", qop="auth""#),
    );
    let challenge = auth.prepare(&headers).unwrap();
    let key = NonceCountKey {
        origin: Origin::from_uri(&uri).unwrap(),
        realm: "r".into(),
        nonce: "exhausted".into(),
    };
    auth.nonce_counts.lock().unwrap().insert(key, u32::MAX);

    assert!(
        auth.authorize_prepared(&Method::GET, &uri, &challenge)
            .is_none()
    );
}

//= references/rfc/rfc7616.txt#section-3.3
//= type=test
//# If this is not present, it is assumed to be
//# "MD5".  If the algorithm is not understood, the challenge SHOULD
//# be ignored (and a different one used, if there is more than one).
#[test]
fn default_algorithm_assumes_md5_when_omitted() {
    let auth = DigestAuth::new("Mufasa".into(), "Circle of Life".into());
    let uri: Uri = "http://www.example.org/dir/index.html".parse().unwrap();
    let cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
    let nc = "00000001";
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="http-auth@example.org", qop="auth, auth-int", nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS""#,
        ),
    );

    let challenge = auth.prepare(&headers).unwrap();
    assert_eq!(challenge.algorithm, DigestAlgorithm::Md5);
    assert!(!challenge.algorithm_specified);

    let value = auth
        .authorization_value(&Method::GET, &uri, &challenge, nc, cnonce)
        .unwrap();
    let text = value.to_str().unwrap();
    assert!(!text.contains("algorithm="));
    let params = parse_auth_header(&value);
    assert_eq!(
        params.get("response").unwrap(),
        "8ca523f5e9506fed4657c9700eebdbec"
    );
}

//= references/rfc/rfc7616.txt#section-3.4
//= type=test
//# For historical reasons, a sender MUST only generate the quoted string
//# syntax for the following parameters: username, realm, nonce, uri,
//# response, cnonce, and opaque.
//= references/rfc/rfc7616.txt#section-3.4
//= type=test
//# For historical reasons, a sender MUST NOT generate the quoted string
//# syntax for the following parameters: algorithm, qop, and nc.
#[test]
fn authorization_parameter_quoting_follows_rfc7616_section_3_4() {
    let auth = DigestAuth::new("Mufasa".into(), "Circle of Life".into());
    let uri: Uri = "http://www.example.org/dir/index.html".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Digest realm="http-auth@example.org", qop="auth", algorithm=SHA-256, nonce="n1", opaque="op1""#,
        ),
    );

    let challenge = auth.prepare(&headers).unwrap();
    let value = auth
        .authorization_value(&Method::GET, &uri, &challenge, "00000001", "cn1")
        .unwrap();
    let text = value.to_str().unwrap();

    // Parameters that MUST use quoted-string syntax.
    assert!(text.contains(r#"username="Mufasa""#), "got: {text}");
    assert!(
        text.contains(r#"realm="http-auth@example.org""#),
        "got: {text}"
    );
    assert!(text.contains(r#"nonce="n1""#), "got: {text}");
    assert!(text.contains(r#"uri="/dir/index.html""#), "got: {text}");
    assert!(text.contains(r#"cnonce="cn1""#), "got: {text}");
    assert!(text.contains(r#"opaque="op1""#), "got: {text}");
    let params = parse_auth_header(&value);
    let response = params.get("response").unwrap();
    assert!(
        text.contains(&format!(r#"response="{response}""#)),
        "got: {text}"
    );

    // Parameters that MUST NOT use quoted-string syntax.
    assert!(text.contains(", qop=auth,"), "got: {text}");
    assert!(text.contains(", nc=00000001,"), "got: {text}");
    assert!(text.ends_with(", algorithm=SHA-256"), "got: {text}");
    assert!(!text.contains(r#"qop=""#), "got: {text}");
    assert!(!text.contains(r#"nc=""#), "got: {text}");
    assert!(!text.contains(r#"algorithm=""#), "got: {text}");
}

fn www_auth_header(value: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(WWW_AUTHENTICATE, HeaderValue::from_static(value));
    headers
}

#[test]
fn authorize_prepared_with_cnonce_is_deterministic_and_hex_formatted() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri = Uri::from_static("http://example.org/private");
    let headers = www_auth_header(r#"Digest realm="r", nonce="n1", qop="auth", algorithm=SHA-256"#);
    let prepared = auth.prepare(&headers).unwrap();

    let cnonce_bytes = 0x0123_4567_89ab_cdef_u64.to_le_bytes();
    let value = auth
        .authorize_prepared_with_cnonce(&Method::GET, &uri, &prepared, cnonce_bytes)
        .unwrap();
    let params = parse_auth_header(&value);
    assert_eq!(
        params.get("cnonce").map(String::as_str),
        Some("0123456789abcdef")
    );
    assert_eq!(params.get("nc").map(String::as_str), Some("00000001"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn authorize_prepared_with_entropy_fails_closed_without_advancing_nc_and_skips_qop_none() {
    fn always_fail(_dest: &mut [u8]) -> Result<(), crate::error::AioductError> {
        Err(crate::error::AioductError::Entropy {
            os_code: Some(38),
            message: "injected entropy failure".to_owned(),
        })
    }
    fn fixed_bytes(dest: &mut [u8]) -> Result<(), crate::error::AioductError> {
        for (i, slot) in dest.iter_mut().enumerate() {
            *slot = (i as u8) + 1;
        }
        Ok(())
    }

    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri = Uri::from_static("http://example.org/private");

    // 1. qop=auth fails closed on OS entropy failure and does not increment `nc`.
    let qop_headers =
        www_auth_header(r#"Digest realm="r", nonce="n1", qop="auth", algorithm=SHA-256"#);
    let qop_prepared = auth.prepare(&qop_headers).unwrap();
    let err = auth
        .authorize_prepared_with_entropy(&Method::GET, &uri, &qop_prepared, always_fail)
        .unwrap_err();
    assert_eq!(
        err,
        crate::error::AioductError::Entropy {
            os_code: Some(38),
            message: "injected entropy failure".to_owned(),
        }
    );

    let ok_val = auth
        .authorize_prepared_with_entropy(&Method::GET, &uri, &qop_prepared, fixed_bytes)
        .unwrap()
        .unwrap();
    let params = parse_auth_header(&ok_val);
    assert_eq!(params.get("nc").map(String::as_str), Some("00000001"));
    assert_eq!(
        params.get("cnonce").map(String::as_str),
        Some("0807060504030201")
    );

    // 2. Legacy RFC 2617 (qop=None) sends no cnonce and never samples entropy.
    let legacy_headers = www_auth_header(r#"Digest realm="r", nonce="n2""#);
    let legacy_prepared = auth.prepare(&legacy_headers).unwrap();
    let legacy_val = auth
        .authorize_prepared_with_entropy(&Method::GET, &uri, &legacy_prepared, always_fail)
        .unwrap()
        .unwrap();
    assert!(!legacy_val.to_str().unwrap().contains("cnonce="));
}

#[test]
fn nonce_counts_are_scoped_by_origin_realm_and_nonce() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let api_headers = www_auth_header(
        r#"Digest realm="api", nonce="shared-nonce", qop="auth", algorithm=SHA-256"#,
    );
    let admin_headers = www_auth_header(
        r#"Digest realm="admin", nonce="shared-nonce", qop="auth", algorithm=SHA-256"#,
    );
    let api_challenge = auth.prepare(&api_headers).unwrap();
    let admin_challenge = auth.prepare(&admin_headers).unwrap();

    // Distinct origins (host, scheme, port) and distinct realms start at nc=00000001
    // independently even when reusing the same server nonce.
    for (uri_str, challenge) in [
        ("https://a.example/one", &api_challenge),
        ("https://b.example/one", &api_challenge),
        ("http://a.example/one", &api_challenge),
        ("https://a.example:8443/one", &api_challenge),
        ("https://a.example/one", &admin_challenge),
    ] {
        let uri: Uri = uri_str.parse().unwrap();
        let value = auth
            .authorize_prepared(&Method::GET, &uri, challenge)
            .unwrap();
        let params = parse_auth_header(&value);
        assert_eq!(
            params.get("nc").map(String::as_str),
            Some("00000001"),
            "expected independent nc=00000001 for {uri_str} realm={}",
            challenge.realm
        );
    }

    // RFC 6454 equivalent origin (case + explicit default port) shares the counter.
    let equivalent_uri: Uri = "https://A.EXAMPLE:443/two".parse().unwrap();
    let next = auth
        .authorize_prepared(&Method::GET, &equivalent_uri, &api_challenge)
        .unwrap();
    assert_eq!(
        parse_auth_header(&next).get("nc").map(String::as_str),
        Some("00000002")
    );

    // Equivalent IPv6 literal origins share their counter too.
    let v6_expanded: Uri = "https://[2001:0DB8::1]:443/a".parse().unwrap();
    let v6_compressed: Uri = "https://[2001:db8::1]/b".parse().unwrap();
    let v6_first = auth
        .authorize_prepared(&Method::GET, &v6_expanded, &api_challenge)
        .unwrap();
    let v6_second = auth
        .authorize_prepared(&Method::GET, &v6_compressed, &api_challenge)
        .unwrap();
    assert_eq!(
        parse_auth_header(&v6_first).get("nc").map(String::as_str),
        Some("00000001")
    );
    assert_eq!(
        parse_auth_header(&v6_second).get("nc").map(String::as_str),
        Some("00000002")
    );

    // Originless relative URIs fail closed without sampling entropy.
    let relative_uri: Uri = "/protected".parse().unwrap();
    assert!(!auth.can_authorize_prepared(&Method::GET, &relative_uri, &api_challenge));
    assert!(
        auth.authorize_prepared(&Method::GET, &relative_uri, &api_challenge)
            .is_none()
    );
    #[cfg(not(target_arch = "wasm32"))]
    {
        fn panic_if_called(_dest: &mut [u8]) -> Result<(), crate::error::AioductError> {
            panic!("entropy must not be sampled when URI lacks a valid origin");
        }
        assert!(
            auth.authorize_prepared_with_entropy(
                &Method::GET,
                &relative_uri,
                &api_challenge,
                panic_if_called,
            )
            .unwrap()
            .is_none()
        );
    }
}

#[test]
fn full_nonce_table_never_self_evicts_existing_low_count_nonce() {
    let auth = DigestAuth::new("alice".into(), "secret".into());
    let uri: Uri = "https://example.com/resource".parse().unwrap();

    // Fill the table to its exact cap with distinct nc=1 entries.
    for i in 0..MAX_TRACKED_NONCES {
        let mut headers = HeaderMap::new();
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_str(&format!(
                r#"Digest realm="r", nonce="n-{i}", qop="auth", algorithm=SHA-256"#
            ))
            .unwrap(),
        );
        let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
        assert_eq!(
            parse_auth_header(&value).get("nc").map(String::as_str),
            Some("00000001")
        );
    }
    assert_eq!(auth.nonce_counts.lock().unwrap().len(), MAX_TRACKED_NONCES);

    // Reusing every already-present nc=1 entry must advance it to nc=2 rather
    // than self-evicting it and replaying nc=1, while keeping the table bounded.
    for i in 0..MAX_TRACKED_NONCES {
        let mut headers = HeaderMap::new();
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_str(&format!(
                r#"Digest realm="r", nonce="n-{i}", qop="auth", algorithm=SHA-256"#
            ))
            .unwrap(),
        );
        let value = auth.authorize(&Method::GET, &uri, &headers).unwrap();
        assert_eq!(
            parse_auth_header(&value).get("nc").map(String::as_str),
            Some("00000002"),
            "existing nonce n-{i} must not self-evict when table is full"
        );
    }
    assert_eq!(auth.nonce_counts.lock().unwrap().len(), MAX_TRACKED_NONCES);
}

#[test]
fn quoted_opaque_containing_forbidden_param_names_parses_cleanly() {
    let challenge = concat!(
        "Digest realm=\"http-auth@example.org\", ",
        "qop=\"auth, auth-int\", ",
        "algorithm=MD5, ",
        "nonce=\"7ypf/xcCAzFZH4GiTo0v\", ",
        "opaque=\"FQhe/qaU925kf#nfnzjCev0cipy7QMkPqMe, stale=true, qop=\\\"auth\\\", nc=\\\"00000001\\\", algorithm=\\\"MD5\\\"\""
    );
    let parsed = parse_challenges(challenge).expect("quoted opaque challenge must parse");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].scheme, "digest");
    assert!(!parsed[0].has_duplicate_param);

    let auth = DigestAuth::new("alice".to_owned(), "secret".to_owned());
    let headers = www_auth_header(challenge);
    let prepared = auth.prepare(&headers).expect("challenge must prepare");
    assert_eq!(prepared.realm, "http-auth@example.org");
    assert_eq!(prepared.nonce, "7ypf/xcCAzFZH4GiTo0v");
    assert_eq!(prepared.algorithm, DigestAlgorithm::Md5);
    assert_eq!(prepared.qop, DigestQop::Auth);
    assert!(!prepared.stale);
    assert!(
        prepared
            .opaque
            .as_deref()
            .is_some_and(|o| o.contains("stale=true, qop=\"auth\""))
    );
}
