//! RFC 7541 Appendix A static table definition (indices 1..=61).

/// Number of entries in the HPACK static table (RFC 7541 Appendix A).
pub(super) const STATIC_TABLE_LEN: usize = 61;

//= references/rfc/rfc7541.txt#section-2.3.1
//# The static table consists of a predefined static list of header
//# fields.  Its entries are defined in Appendix A.
const STATIC_TABLE: [(&[u8], &[u8]); STATIC_TABLE_LEN] = [
    (b":authority", b""),                   // 1
    (b":method", b"GET"),                   // 2
    (b":method", b"POST"),                  // 3
    (b":path", b"/"),                       // 4
    (b":path", b"/index.html"),             // 5
    (b":scheme", b"http"),                  // 6
    (b":scheme", b"https"),                 // 7
    (b":status", b"200"),                   // 8
    (b":status", b"204"),                   // 9
    (b":status", b"206"),                   // 10
    (b":status", b"304"),                   // 11
    (b":status", b"400"),                   // 12
    (b":status", b"404"),                   // 13
    (b":status", b"500"),                   // 14
    (b"accept-charset", b""),               // 15
    (b"accept-encoding", b"gzip, deflate"), // 16
    (b"accept-language", b""),              // 17
    (b"accept-ranges", b""),                // 18
    (b"accept", b""),                       // 19
    (b"access-control-allow-origin", b""),  // 20
    (b"age", b""),                          // 21
    (b"allow", b""),                        // 22
    (b"authorization", b""),                // 23
    (b"cache-control", b""),                // 24
    (b"content-disposition", b""),          // 25
    (b"content-encoding", b""),             // 26
    (b"content-language", b""),             // 27
    (b"content-length", b""),               // 28
    (b"content-location", b""),             // 29
    (b"content-range", b""),                // 30
    (b"content-type", b""),                 // 31
    (b"cookie", b""),                       // 32
    (b"date", b""),                         // 33
    (b"etag", b""),                         // 34
    (b"expect", b""),                       // 35
    (b"expires", b""),                      // 36
    (b"from", b""),                         // 37
    (b"host", b""),                         // 38
    (b"if-match", b""),                     // 39
    (b"if-modified-since", b""),            // 40
    (b"if-none-match", b""),                // 41
    (b"if-range", b""),                     // 42
    (b"if-unmodified-since", b""),          // 43
    (b"last-modified", b""),                // 44
    (b"link", b""),                         // 45
    (b"location", b""),                     // 46
    (b"max-forwards", b""),                 // 47
    (b"proxy-authenticate", b""),           // 48
    (b"proxy-authorization", b""),          // 49
    (b"range", b""),                        // 50
    (b"referer", b""),                      // 51
    (b"refresh", b""),                      // 52
    (b"retry-after", b""),                  // 53
    (b"server", b""),                       // 54
    (b"set-cookie", b""),                   // 55
    (b"strict-transport-security", b""),    // 56
    (b"transfer-encoding", b""),            // 57
    (b"user-agent", b""),                   // 58
    (b"vary", b""),                         // 59
    (b"via", b""),                          // 60
    (b"www-authenticate", b""),             // 61
];

/// Look up a 1-based HPACK static table entry (`1..=61`).
#[inline]
pub(super) fn get(index: usize) -> Option<(&'static [u8], &'static [u8])> {
    if index == 0 || index > STATIC_TABLE_LEN {
        return None;
    }
    Some(STATIC_TABLE[index - 1])
}

/// Result of searching the static table for an outgoing header field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StaticMatch {
    /// Exact `(name, value)` match at 1-based index.
    Exact(usize),
    /// Name-only match at 1-based index.
    NameOnly(usize),
}

#[inline]
fn match_empty_value(index: usize, value: &[u8]) -> StaticMatch {
    if value.is_empty() {
        StaticMatch::Exact(index)
    } else {
        StaticMatch::NameOnly(index)
    }
}

/// Search the static table for an exact `(name, value)` match or first name match.
#[inline]
pub(super) fn find(name: &[u8], value: &[u8]) -> Option<StaticMatch> {
    match name {
        b":authority" => Some(match_empty_value(1, value)),
        b":method" => Some(match value {
            b"GET" => StaticMatch::Exact(2),
            b"POST" => StaticMatch::Exact(3),
            _ => StaticMatch::NameOnly(2),
        }),
        b":path" => Some(match value {
            b"/" => StaticMatch::Exact(4),
            b"/index.html" => StaticMatch::Exact(5),
            _ => StaticMatch::NameOnly(4),
        }),
        b":scheme" => Some(match value {
            b"http" => StaticMatch::Exact(6),
            b"https" => StaticMatch::Exact(7),
            _ => StaticMatch::NameOnly(6),
        }),
        b":status" => Some(match value {
            b"200" => StaticMatch::Exact(8),
            b"204" => StaticMatch::Exact(9),
            b"206" => StaticMatch::Exact(10),
            b"304" => StaticMatch::Exact(11),
            b"400" => StaticMatch::Exact(12),
            b"404" => StaticMatch::Exact(13),
            b"500" => StaticMatch::Exact(14),
            _ => StaticMatch::NameOnly(8),
        }),
        b"accept-charset" => Some(match_empty_value(15, value)),
        b"accept-encoding" => Some(if value == b"gzip, deflate" {
            StaticMatch::Exact(16)
        } else {
            StaticMatch::NameOnly(16)
        }),
        b"accept-language" => Some(match_empty_value(17, value)),
        b"accept-ranges" => Some(match_empty_value(18, value)),
        b"accept" => Some(match_empty_value(19, value)),
        b"access-control-allow-origin" => Some(match_empty_value(20, value)),
        b"age" => Some(match_empty_value(21, value)),
        b"allow" => Some(match_empty_value(22, value)),
        b"authorization" => Some(match_empty_value(23, value)),
        b"cache-control" => Some(match_empty_value(24, value)),
        b"content-disposition" => Some(match_empty_value(25, value)),
        b"content-encoding" => Some(match_empty_value(26, value)),
        b"content-language" => Some(match_empty_value(27, value)),
        b"content-length" => Some(match_empty_value(28, value)),
        b"content-location" => Some(match_empty_value(29, value)),
        b"content-range" => Some(match_empty_value(30, value)),
        b"content-type" => Some(match_empty_value(31, value)),
        b"cookie" => Some(match_empty_value(32, value)),
        b"date" => Some(match_empty_value(33, value)),
        b"etag" => Some(match_empty_value(34, value)),
        b"expect" => Some(match_empty_value(35, value)),
        b"expires" => Some(match_empty_value(36, value)),
        b"from" => Some(match_empty_value(37, value)),
        b"host" => Some(match_empty_value(38, value)),
        b"if-match" => Some(match_empty_value(39, value)),
        b"if-modified-since" => Some(match_empty_value(40, value)),
        b"if-none-match" => Some(match_empty_value(41, value)),
        b"if-range" => Some(match_empty_value(42, value)),
        b"if-unmodified-since" => Some(match_empty_value(43, value)),
        b"last-modified" => Some(match_empty_value(44, value)),
        b"link" => Some(match_empty_value(45, value)),
        b"location" => Some(match_empty_value(46, value)),
        b"max-forwards" => Some(match_empty_value(47, value)),
        b"proxy-authenticate" => Some(match_empty_value(48, value)),
        b"proxy-authorization" => Some(match_empty_value(49, value)),
        b"range" => Some(match_empty_value(50, value)),
        b"referer" => Some(match_empty_value(51, value)),
        b"refresh" => Some(match_empty_value(52, value)),
        b"retry-after" => Some(match_empty_value(53, value)),
        b"server" => Some(match_empty_value(54, value)),
        b"set-cookie" => Some(match_empty_value(55, value)),
        b"strict-transport-security" => Some(match_empty_value(56, value)),
        b"transfer-encoding" => Some(match_empty_value(57, value)),
        b"user-agent" => Some(match_empty_value(58, value)),
        b"vary" => Some(match_empty_value(59, value)),
        b"via" => Some(match_empty_value(60, value)),
        b"www-authenticate" => Some(match_empty_value(61, value)),
        _ => None,
    }
}

/// Return the first 1-based static table index matching `name`, ignoring value.
#[inline]
pub(super) fn find_name(name: &[u8]) -> Option<usize> {
    // Passing a constant empty value lets LLVM constant-fold every value check
    // away while sharing a single static-table dispatch table with `find`.
    find(name, b"").map(|matched| match matched {
        StaticMatch::Exact(idx) | StaticMatch::NameOnly(idx) => idx,
    })
}
