use base64::engine::{Engine, general_purpose::STANDARD};
use http::header::HeaderValue;

use crate::error::AioductError;

/// Validate HTTP Basic authentication credentials per RFC 7617 Section 2,
/// returning a static diagnostic on failure without echoing credential bytes.
pub(crate) fn validate_basic_credentials_message(
    username: &str,
    password: &str,
) -> Result<(), &'static str> {
    //= references/rfc/rfc7617.txt#section-2
    //# Furthermore, a user-id containing a colon character is invalid, as
    //# the first colon in a user-pass string separates user-id and password
    //# from one another; text after the first colon is part of the password.
    //# User-ids containing colons cannot be encoded in user-pass strings.
    if username.contains(':') {
        return Err("HTTP Basic user-id must not contain ':'");
    }
    //= references/rfc/rfc7617.txt#section-2
    //# The user-id and password MUST NOT contain any control characters (see
    //# "CTL" in Appendix B.1 of [RFC5234]).
    if username.bytes().any(|byte| byte.is_ascii_control())
        || password.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err("HTTP Basic credentials must not contain control characters");
    }
    Ok(())
}

/// Validate HTTP Basic authentication credentials per RFC 7617 Section 2.
///
/// Rejects colons in `username` and any RFC 5234 CTL octet (`0x00..=0x1F` or
/// `0x7F`) in either `username` or `password` without echoing credential bytes.
pub(crate) fn validate_basic_credentials(
    username: &str,
    password: &str,
) -> Result<(), AioductError> {
    validate_basic_credentials_message(username, password)
        .map_err(|message| AioductError::InvalidHeader(message.into()))
}

/// Encode HTTP Basic authentication credentials as `"Basic <base64>"` using
/// UTF-8 octets per RFC 7617 Section 2.
pub(crate) fn encode_basic_credentials(
    username: &str,
    password: &str,
) -> Result<String, AioductError> {
    validate_basic_credentials(username, password)?;
    //= references/rfc/rfc7617.txt#section-2
    //# To receive authorization, the client
    //#
    //# 1.  obtains the user-id and password from the user,
    //#
    //# 2.  constructs the user-pass by concatenating the user-id, a single
    //#     colon (":") character, and the password,
    //#
    //# 3.  encodes the user-pass into an octet sequence (see below for a
    //#     discussion of character encoding schemes),
    //#
    //# 4.  and obtains the basic-credentials by encoding this octet sequence
    //#     using Base64 ([RFC4648], Section 4) into a sequence of US-ASCII
    //#     characters ([RFC0020]).
    let mut user_pass = String::with_capacity(username.len() + 1 + password.len());
    user_pass.push_str(username);
    user_pass.push(':');
    user_pass.push_str(password);
    let encoded = STANDARD.encode(user_pass.as_bytes());
    Ok(format!("Basic {encoded}"))
}

/// Encode HTTP Basic authentication credentials as a sensitive [`HeaderValue`]
/// suitable for `Authorization` or `Proxy-Authorization`.
pub(crate) fn basic_auth_header_value(
    username: &str,
    password: &str,
) -> Result<HeaderValue, AioductError> {
    let encoded = encode_basic_credentials(username, password)?;
    let mut value = HeaderValue::from_str(&encoded).map_err(|_| {
        AioductError::InvalidHeader("invalid HTTP Basic authorization header".into())
    })?;
    value.set_sensitive(true);
    Ok(value)
}

/// Trait for resolving proxy credentials from external sources.
///
/// Implementations can look up credentials from environment variables,
/// platform keychains, credential files, or other stores.
///
/// The `key` parameter is typically the proxy's `host:port` string,
/// used to match credentials to the correct proxy server.
pub trait CredentialResolver: Send + Sync + 'static {
    /// Try to resolve credentials for a proxy identified by `key`.
    ///
    /// Returns `(username, password)` if credentials are found, or `None`
    /// if this resolver does not have credentials for the given key.
    fn resolve(&self, key: &str) -> Option<(String, String)>;
}

/// A credential resolver that chains multiple resolvers together.
///
/// Resolvers are tried in order until one returns credentials.
/// This allows stacking platform-specific resolvers with fallbacks.
#[derive(Default)]
pub struct CompositeResolver {
    resolvers: Vec<Box<dyn CredentialResolver>>,
}

impl CompositeResolver {
    /// Create a new empty composite resolver.
    pub fn new() -> Self {
        Self {
            resolvers: Vec::new(),
        }
    }

    /// Add a resolver to the chain. Resolvers are tried in the order they are added.
    pub fn push(mut self, resolver: impl CredentialResolver) -> Self {
        self.resolvers.push(Box::new(resolver));
        self
    }
}

impl CredentialResolver for CompositeResolver {
    fn resolve(&self, key: &str) -> Option<(String, String)> {
        for resolver in &self.resolvers {
            if let Some(creds) = resolver.resolve(key) {
                return Some(creds);
            }
        }
        None
    }
}

/// A credential resolver that reads from environment variables.
///
/// Reads `AIODUCT_PROXY_USER` and `AIODUCT_PROXY_PASS` environment variables
/// globally — the `key` parameter is currently **ignored**. All proxies receive
/// the same credentials. Per-proxy credential lookup (e.g. via platform
/// keychains) is planned for future resolvers.
///
/// Returns `None` if either variable is not set or is empty.
#[derive(Clone, Copy, Debug, Default)]
pub struct EnvCredentialResolver;

impl CredentialResolver for EnvCredentialResolver {
    fn resolve(&self, _key: &str) -> Option<(String, String)> {
        env_credentials(|name| std::env::var(name).ok())
    }
}

fn env_credentials(read: impl Fn(&str) -> Option<String>) -> Option<(String, String)> {
    let user = read("AIODUCT_PROXY_USER")?;
    let pass = read("AIODUCT_PROXY_PASS")?;
    if user.is_empty() || pass.is_empty() {
        return None;
    }
    Some((user, pass))
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use base64::engine::{Engine, general_purpose::STANDARD};
    use http::header::HeaderValue;

    use crate::error::AioductError;

    pub fn validate_basic_credentials(username: &str, password: &str) -> Result<(), AioductError> {
        super::validate_basic_credentials(username, password)
    }

    pub fn encode_basic_credentials(
        username: &str,
        password: &str,
    ) -> Result<String, AioductError> {
        super::encode_basic_credentials(username, password)
    }

    pub fn basic_auth_header_value(
        username: &str,
        password: &str,
    ) -> Result<HeaderValue, AioductError> {
        super::basic_auth_header_value(username, password)
    }

    pub fn check_basic_auth_invariants(username: &str, password: &str) {
        let has_colon_in_user = username.contains(':');
        let has_ctl = username.bytes().any(|b| b.is_ascii_control())
            || password.bytes().any(|b| b.is_ascii_control());
        // A credential can itself be a substring of a fixed diagnostic. Check
        // the entire error instead, including for short credentials.
        let expected_error = if has_colon_in_user {
            Some("HTTP Basic user-id must not contain ':'")
        } else if has_ctl {
            Some("HTTP Basic credentials must not contain control characters")
        } else {
            None
        }
        .map(|message| AioductError::InvalidHeader(message.into()));

        let val_res = validate_basic_credentials(username, password);
        let enc_res = encode_basic_credentials(username, password);
        let hdr_res = basic_auth_header_value(username, password);

        for error in [
            val_res.as_ref().err(),
            enc_res.as_ref().err(),
            hdr_res.as_ref().err(),
        ] {
            assert!(
                error == expected_error.as_ref(),
                "unexpected Basic auth diagnostic"
            );
        }

        if let Ok(encoded) = enc_res {
            let b64 = encoded.strip_prefix("Basic ");
            assert!(b64.is_some(), "missing Basic prefix: {encoded}");
            if let Some(b64) = b64 {
                let decoded = STANDARD.decode(b64);
                assert!(decoded.is_ok(), "invalid base64 output");
                if let Ok(raw) = decoded {
                    let expected = format!("{username}:{password}");
                    assert_eq!(raw, expected.as_bytes(), "Basic auth round-trip mismatch");
                }
            }
        }
        if let Ok(hdr) = hdr_res {
            assert!(
                hdr.is_sensitive(),
                "basic_auth_header_value must mark HeaderValue as sensitive"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn env_resolver_reads_vars() {
        let result = env_credentials(|name| match name {
            "AIODUCT_PROXY_USER" => Some("testuser".to_owned()),
            "AIODUCT_PROXY_PASS" => Some("testpass".to_owned()),
            _ => None,
        });
        assert_eq!(result, Some(("testuser".to_owned(), "testpass".to_owned())));
    }

    #[test]
    fn env_resolver_returns_none_when_vars_missing() {
        for missing in ["AIODUCT_PROXY_USER", "AIODUCT_PROXY_PASS"] {
            for value in [None, Some("")] {
                assert_eq!(
                    env_credentials(|name| {
                        if name == missing {
                            value.map(str::to_owned)
                        } else {
                            Some("present".to_owned())
                        }
                    }),
                    None
                );
            }
        }
    }

    #[test]
    fn composite_resolver_tries_in_order() {
        let r1 = CompositeResolver::new();
        struct StaticResolver(&'static str, &'static str);
        impl CredentialResolver for StaticResolver {
            fn resolve(&self, _key: &str) -> Option<(String, String)> {
                Some((self.0.to_string(), self.1.to_string()))
            }
        }
        let r2 = StaticResolver("chain_user", "chain_pass");

        let composite = CompositeResolver::new().push(r1).push(r2);
        assert_eq!(
            composite.resolve("proxy:8080"),
            Some(("chain_user".to_string(), "chain_pass".to_string()))
        );
    }

    #[test]
    fn composite_resolver_returns_none_when_all_fail() {
        struct NoCredResolver;
        impl CredentialResolver for NoCredResolver {
            fn resolve(&self, _key: &str) -> Option<(String, String)> {
                None
            }
        }
        let composite = CompositeResolver::new().push(NoCredResolver);
        assert_eq!(composite.resolve("proxy:8080"), None);
    }

    #[test]
    fn composite_resolver_empty_returns_none() {
        let composite = CompositeResolver::new();
        assert_eq!(composite.resolve("proxy:8080"), None);
    }

    #[test]
    fn composite_resolver_stops_at_first_match() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let count1 = Arc::new(AtomicU32::new(0));
        let count2 = Arc::new(AtomicU32::new(0));
        let count3 = Arc::new(AtomicU32::new(0));

        struct CountingResolver {
            name: &'static str,
            count: Arc<AtomicU32>,
        }

        impl CredentialResolver for CountingResolver {
            fn resolve(&self, _key: &str) -> Option<(String, String)> {
                self.count.fetch_add(1, Ordering::SeqCst);
                if self.name == "second" {
                    Some((self.name.to_string(), "pw".to_string()))
                } else {
                    None
                }
            }
        }

        let r1 = CountingResolver {
            name: "first",
            count: Arc::clone(&count1),
        };
        let r2 = CountingResolver {
            name: "second",
            count: Arc::clone(&count2),
        };
        let r3 = CountingResolver {
            name: "third",
            count: Arc::clone(&count3),
        };
        let composite = CompositeResolver::new().push(r1).push(r2).push(r3);
        let result = composite.resolve("proxy:8080");
        assert!(result.is_some());
        assert_eq!(count1.load(Ordering::SeqCst), 1);
        assert_eq!(count2.load(Ordering::SeqCst), 1);
        assert_eq!(count3.load(Ordering::SeqCst), 0);
    }

    fn runtime_value(bytes: &[u8]) -> String {
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    //= references/rfc/rfc7617.txt#section-2
    //= type=test
    //# To receive authorization, the client
    //#
    //# 1.  obtains the user-id and password from the user,
    //#
    //# 2.  constructs the user-pass by concatenating the user-id, a single
    //#     colon (":") character, and the password,
    //#
    //# 3.  encodes the user-pass into an octet sequence (see below for a
    //#     discussion of character encoding schemes),
    //#
    //# 4.  and obtains the basic-credentials by encoding this octet sequence
    //#     using Base64 ([RFC4648], Section 4) into a sequence of US-ASCII
    //#     characters ([RFC0020]).
    #[test]
    fn basic_auth_matches_rfc7617_ascii_and_utf8_vectors_and_marks_sensitive() {
        // RFC 7617 Section 2 example: "Aladdin" / "open sesame".
        let aladdin_secret = runtime_value(b"open sesame");
        let encoded = encode_basic_credentials("Aladdin", &aladdin_secret).unwrap();
        assert_eq!(encoded, "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");

        // RFC 7617 Section 2.1 UTF-8 example: "test" / "123" + U+00A3 (POUND SIGN).
        let pound_secret = runtime_value(&[b'1', b'2', b'3', 0xC2, 0xA3]);
        let header = basic_auth_header_value("test", &pound_secret).unwrap();
        assert_eq!(header.to_str().unwrap(), "Basic dGVzdDoxMjPCow==");
        assert!(header.is_sensitive());

        // Empty user-id or empty password is valid per RFC 7617 Section 2.
        assert_eq!(
            encode_basic_credentials("", &runtime_value(b"only")).unwrap(),
            "Basic Om9ubHk="
        );
        assert_eq!(
            encode_basic_credentials("onlyuser", "").unwrap(),
            "Basic b25seXVzZXI6"
        );
    }

    //= references/rfc/rfc7617.txt#section-2
    //= type=test
    //# Furthermore, a user-id containing a colon character is invalid, as
    //# the first colon in a user-pass string separates user-id and password
    //# from one another; text after the first colon is part of the password.
    //# User-ids containing colons cannot be encoded in user-pass strings.
    #[test]
    fn basic_auth_rejects_colon_in_userid_but_allows_colon_in_secret() {
        let secret = runtime_value(b"alpha:beta:gamma");
        let ok = encode_basic_credentials("alice", &secret).unwrap();
        assert_eq!(ok, "Basic YWxpY2U6YWxwaGE6YmV0YTpnYW1tYQ==");

        let err = encode_basic_credentials("bad:user", &secret).unwrap_err();
        assert!(matches!(err, AioductError::InvalidHeader(_)));
        assert!(!err.to_string().contains("bad:user"));
        assert!(!err.to_string().contains(&secret));
    }

    //= references/rfc/rfc7617.txt#section-2
    //= type=test
    //# The user-id and password MUST NOT contain any control characters (see
    //# "CTL" in Appendix B.1 of [RFC5234]).
    #[test]
    fn basic_auth_rejects_all_rfc5234_ctl_bytes_in_userid_and_secret() {
        let valid = runtime_value(b"valid");
        for ctl in (0x00u8..=0x1Fu8).chain(std::iter::once(0x7Fu8)) {
            let with_ctl = String::from_utf8(vec![b'a', ctl, b'b']).unwrap();
            let user_err = encode_basic_credentials(&with_ctl, &valid).unwrap_err();
            assert!(
                matches!(user_err, AioductError::InvalidHeader(_)),
                "expected CTL 0x{ctl:02x} in user-id to fail"
            );
            let secret_err = encode_basic_credentials("alice", &with_ctl).unwrap_err();
            assert!(
                matches!(secret_err, AioductError::InvalidHeader(_)),
                "expected CTL 0x{ctl:02x} in secret to fail"
            );
            assert!(!secret_err.to_string().contains(&with_ctl));
        }
    }
}
