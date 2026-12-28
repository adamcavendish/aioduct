//! RFC 9204 Appendix A QPACK static table (indices `0..=98`) and O(1) encoder
//! lookup helpers.

/// Number of entries in the RFC 9204 Appendix A QPACK static table.
pub(crate) const STATIC_TABLE_LEN: usize = 99;

/// Complete RFC 9204 Appendix A QPACK static table `(name, value)`.
pub(crate) const STATIC_TABLE: [(&[u8], &[u8]); STATIC_TABLE_LEN] = [
    (b":authority", b""),                                    // 0
    (b":path", b"/"),                                        // 1
    (b"age", b"0"),                                          // 2
    (b"content-disposition", b""),                           // 3
    (b"content-length", b"0"),                               // 4
    (b"cookie", b""),                                        // 5
    (b"date", b""),                                          // 6
    (b"etag", b""),                                          // 7
    (b"if-modified-since", b""),                             // 8
    (b"if-none-match", b""),                                 // 9
    (b"last-modified", b""),                                 // 10
    (b"link", b""),                                          // 11
    (b"location", b""),                                      // 12
    (b"referer", b""),                                       // 13
    (b"set-cookie", b""),                                    // 14
    (b":method", b"CONNECT"),                                // 15
    (b":method", b"DELETE"),                                 // 16
    (b":method", b"GET"),                                    // 17
    (b":method", b"HEAD"),                                   // 18
    (b":method", b"OPTIONS"),                                // 19
    (b":method", b"POST"),                                   // 20
    (b":method", b"PUT"),                                    // 21
    (b":scheme", b"http"),                                   // 22
    (b":scheme", b"https"),                                  // 23
    (b":status", b"103"),                                    // 24
    (b":status", b"200"),                                    // 25
    (b":status", b"304"),                                    // 26
    (b":status", b"404"),                                    // 27
    (b":status", b"503"),                                    // 28
    (b"accept", b"*/*"),                                     // 29
    (b"accept", b"application/dns-message"),                 // 30
    (b"accept-encoding", b"gzip, deflate, br"),              // 31
    (b"accept-ranges", b"bytes"),                            // 32
    (b"access-control-allow-headers", b"cache-control"),     // 33
    (b"access-control-allow-headers", b"content-type"),      // 34
    (b"access-control-allow-origin", b"*"),                  // 35
    (b"cache-control", b"max-age=0"),                        // 36
    (b"cache-control", b"max-age=2592000"),                  // 37
    (b"cache-control", b"max-age=604800"),                   // 38
    (b"cache-control", b"no-cache"),                         // 39
    (b"cache-control", b"no-store"),                         // 40
    (b"cache-control", b"public, max-age=31536000"),         // 41
    (b"content-encoding", b"br"),                            // 42
    (b"content-encoding", b"gzip"),                          // 43
    (b"content-type", b"application/dns-message"),           // 44
    (b"content-type", b"application/javascript"),            // 45
    (b"content-type", b"application/json"),                  // 46
    (b"content-type", b"application/x-www-form-urlencoded"), // 47
    (b"content-type", b"image/gif"),                         // 48
    (b"content-type", b"image/jpeg"),                        // 49
    (b"content-type", b"image/png"),                         // 50
    (b"content-type", b"text/css"),                          // 51
    (b"content-type", b"text/html; charset=utf-8"),          // 52
    (b"content-type", b"text/plain"),                        // 53
    (b"content-type", b"text/plain;charset=utf-8"),          // 54
    (b"range", b"bytes=0-"),                                 // 55
    (b"strict-transport-security", b"max-age=31536000"),     // 56
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains",
    ), // 57
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ), // 58
    (b"vary", b"accept-encoding"),                           // 59
    (b"vary", b"origin"),                                    // 60
    (b"x-content-type-options", b"nosniff"),                 // 61
    (b"x-xss-protection", b"1; mode=block"),                 // 62
    (b":status", b"100"),                                    // 63
    (b":status", b"204"),                                    // 64
    (b":status", b"206"),                                    // 65
    (b":status", b"302"),                                    // 66
    (b":status", b"400"),                                    // 67
    (b":status", b"403"),                                    // 68
    (b":status", b"421"),                                    // 69
    (b":status", b"425"),                                    // 70
    (b":status", b"500"),                                    // 71
    (b"accept-language", b""),                               // 72
    (b"access-control-allow-credentials", b"FALSE"),         // 73
    (b"access-control-allow-credentials", b"TRUE"),          // 74
    (b"access-control-allow-headers", b"*"),                 // 75
    (b"access-control-allow-methods", b"get"),               // 76
    (b"access-control-allow-methods", b"get, post, options"), // 77
    (b"access-control-allow-methods", b"options"),           // 78
    (b"access-control-expose-headers", b"content-length"),   // 79
    (b"access-control-request-headers", b"content-type"),    // 80
    (b"access-control-request-method", b"get"),              // 81
    (b"access-control-request-method", b"post"),             // 82
    (b"alt-svc", b"clear"),                                  // 83
    (b"authorization", b""),                                 // 84
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ), // 85
    (b"early-data", b"1"),                                   // 86
    (b"expect-ct", b""),                                     // 87
    (b"forwarded", b""),                                     // 88
    (b"if-range", b""),                                      // 89
    (b"origin", b""),                                        // 90
    (b"purpose", b"prefetch"),                               // 91
    (b"server", b""),                                        // 92
    (b"timing-allow-origin", b"*"),                          // 93
    (b"upgrade-insecure-requests", b"1"),                    // 94
    (b"user-agent", b""),                                    // 95
    (b"x-forwarded-for", b""),                               // 96
    (b"x-frame-options", b"deny"),                           // 97
    (b"x-frame-options", b"sameorigin"),                     // 98
];

/// Result of looking up a `(name, value)` pair in the QPACK static table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StaticMatch {
    /// Both name and value match entry at `index`.
    Exact(u8),
    /// Only the field name matches entry at `index`.
    NameOnly(u8),
    /// Field name is not present in the static table.
    None,
}

/// Look up a lowercase ASCII field `(name, value)` in the RFC 9204 static table.
///
/// Dispatches directly on name length and exact byte slices for O(1) encoding
/// with zero heap allocation.
#[inline]
pub(crate) fn lookup(name: &[u8], value: &[u8]) -> StaticMatch {
    match name {
        b":authority" => match value {
            b"" => StaticMatch::Exact(0),
            _ => StaticMatch::NameOnly(0),
        },
        b":path" => match value {
            b"/" => StaticMatch::Exact(1),
            _ => StaticMatch::NameOnly(1),
        },
        b":method" => match value {
            b"CONNECT" => StaticMatch::Exact(15),
            b"DELETE" => StaticMatch::Exact(16),
            b"GET" => StaticMatch::Exact(17),
            b"HEAD" => StaticMatch::Exact(18),
            b"OPTIONS" => StaticMatch::Exact(19),
            b"POST" => StaticMatch::Exact(20),
            b"PUT" => StaticMatch::Exact(21),
            _ => StaticMatch::NameOnly(15),
        },
        b":scheme" => match value {
            b"http" => StaticMatch::Exact(22),
            b"https" => StaticMatch::Exact(23),
            _ => StaticMatch::NameOnly(22),
        },
        b":status" => match value {
            b"103" => StaticMatch::Exact(24),
            b"200" => StaticMatch::Exact(25),
            b"304" => StaticMatch::Exact(26),
            b"404" => StaticMatch::Exact(27),
            b"503" => StaticMatch::Exact(28),
            b"100" => StaticMatch::Exact(63),
            b"204" => StaticMatch::Exact(64),
            b"206" => StaticMatch::Exact(65),
            b"302" => StaticMatch::Exact(66),
            b"400" => StaticMatch::Exact(67),
            b"403" => StaticMatch::Exact(68),
            b"421" => StaticMatch::Exact(69),
            b"425" => StaticMatch::Exact(70),
            b"500" => StaticMatch::Exact(71),
            _ => StaticMatch::NameOnly(24),
        },
        b"age" => exact_or_name(2, b"0", value),
        b"content-disposition" => exact_or_name(3, b"", value),
        b"content-length" => exact_or_name(4, b"0", value),
        b"cookie" => exact_or_name(5, b"", value),
        b"date" => exact_or_name(6, b"", value),
        b"etag" => exact_or_name(7, b"", value),
        b"if-modified-since" => exact_or_name(8, b"", value),
        b"if-none-match" => exact_or_name(9, b"", value),
        b"last-modified" => exact_or_name(10, b"", value),
        b"link" => exact_or_name(11, b"", value),
        b"location" => exact_or_name(12, b"", value),
        b"referer" => exact_or_name(13, b"", value),
        b"set-cookie" => exact_or_name(14, b"", value),
        b"accept" => match value {
            b"*/*" => StaticMatch::Exact(29),
            b"application/dns-message" => StaticMatch::Exact(30),
            _ => StaticMatch::NameOnly(29),
        },
        b"accept-encoding" => exact_or_name(31, b"gzip, deflate, br", value),
        b"accept-ranges" => exact_or_name(32, b"bytes", value),
        b"access-control-allow-headers" => match value {
            b"cache-control" => StaticMatch::Exact(33),
            b"content-type" => StaticMatch::Exact(34),
            b"*" => StaticMatch::Exact(75),
            _ => StaticMatch::NameOnly(33),
        },
        b"access-control-allow-origin" => exact_or_name(35, b"*", value),
        b"cache-control" => match value {
            b"max-age=0" => StaticMatch::Exact(36),
            b"max-age=2592000" => StaticMatch::Exact(37),
            b"max-age=604800" => StaticMatch::Exact(38),
            b"no-cache" => StaticMatch::Exact(39),
            b"no-store" => StaticMatch::Exact(40),
            b"public, max-age=31536000" => StaticMatch::Exact(41),
            _ => StaticMatch::NameOnly(36),
        },
        b"content-encoding" => match value {
            b"br" => StaticMatch::Exact(42),
            b"gzip" => StaticMatch::Exact(43),
            _ => StaticMatch::NameOnly(42),
        },
        b"content-type" => match value {
            b"application/dns-message" => StaticMatch::Exact(44),
            b"application/javascript" => StaticMatch::Exact(45),
            b"application/json" => StaticMatch::Exact(46),
            b"application/x-www-form-urlencoded" => StaticMatch::Exact(47),
            b"image/gif" => StaticMatch::Exact(48),
            b"image/jpeg" => StaticMatch::Exact(49),
            b"image/png" => StaticMatch::Exact(50),
            b"text/css" => StaticMatch::Exact(51),
            b"text/html; charset=utf-8" => StaticMatch::Exact(52),
            b"text/plain" => StaticMatch::Exact(53),
            b"text/plain;charset=utf-8" => StaticMatch::Exact(54),
            _ => StaticMatch::NameOnly(44),
        },
        b"range" => exact_or_name(55, b"bytes=0-", value),
        b"strict-transport-security" => match value {
            b"max-age=31536000" => StaticMatch::Exact(56),
            b"max-age=31536000; includesubdomains" => StaticMatch::Exact(57),
            b"max-age=31536000; includesubdomains; preload" => StaticMatch::Exact(58),
            _ => StaticMatch::NameOnly(56),
        },
        b"vary" => match value {
            b"accept-encoding" => StaticMatch::Exact(59),
            b"origin" => StaticMatch::Exact(60),
            _ => StaticMatch::NameOnly(59),
        },
        b"x-content-type-options" => exact_or_name(61, b"nosniff", value),
        b"x-xss-protection" => exact_or_name(62, b"1; mode=block", value),
        b"accept-language" => exact_or_name(72, b"", value),
        b"access-control-allow-credentials" => match value {
            b"FALSE" => StaticMatch::Exact(73),
            b"TRUE" => StaticMatch::Exact(74),
            _ => StaticMatch::NameOnly(73),
        },
        b"access-control-allow-methods" => match value {
            b"get" => StaticMatch::Exact(76),
            b"get, post, options" => StaticMatch::Exact(77),
            b"options" => StaticMatch::Exact(78),
            _ => StaticMatch::NameOnly(76),
        },
        b"access-control-expose-headers" => exact_or_name(79, b"content-length", value),
        b"access-control-request-headers" => exact_or_name(80, b"content-type", value),
        b"access-control-request-method" => match value {
            b"get" => StaticMatch::Exact(81),
            b"post" => StaticMatch::Exact(82),
            _ => StaticMatch::NameOnly(81),
        },
        b"alt-svc" => exact_or_name(83, b"clear", value),
        b"authorization" => exact_or_name(84, b"", value),
        b"content-security-policy" => exact_or_name(
            85,
            b"script-src 'none'; object-src 'none'; base-uri 'none'",
            value,
        ),
        b"early-data" => exact_or_name(86, b"1", value),
        b"expect-ct" => exact_or_name(87, b"", value),
        b"forwarded" => exact_or_name(88, b"", value),
        b"if-range" => exact_or_name(89, b"", value),
        b"origin" => exact_or_name(90, b"", value),
        b"purpose" => exact_or_name(91, b"prefetch", value),
        b"server" => exact_or_name(92, b"", value),
        b"timing-allow-origin" => exact_or_name(93, b"*", value),
        b"upgrade-insecure-requests" => exact_or_name(94, b"1", value),
        b"user-agent" => exact_or_name(95, b"", value),
        b"x-forwarded-for" => exact_or_name(96, b"", value),
        b"x-frame-options" => match value {
            b"deny" => StaticMatch::Exact(97),
            b"sameorigin" => StaticMatch::Exact(98),
            _ => StaticMatch::NameOnly(97),
        },
        _ => StaticMatch::None,
    }
}

#[inline]
fn exact_or_name(index: u8, expected: &[u8], value: &[u8]) -> StaticMatch {
    if value == expected {
        StaticMatch::Exact(index)
    } else {
        StaticMatch::NameOnly(index)
    }
}
