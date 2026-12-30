//! Pure synchronous, zero-I/O RFC 6724 destination address selection and
//! `gai.conf(5)` policy table parser.
//!
//! Strictly `#![forbid(unsafe_code)]`, deterministic, Miri-safe, and portable
//! across all targets including `wasm32-wasip2`. Kernel route probing
//! (`Source(D)`) is separated from this pure algorithm and supplied by the
//! runtime DNS driver via [`crate::dns::machine::lookup::LookupAction::ProbeRoutes`].

#![forbid(unsafe_code)]

use std::cmp::{Ordering, Reverse};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use crate::AioductError;

/// Maximum number of entries accepted in any individual policy table
/// (`precedence`, `label`, or `scopev4`) so untrusted `gai.conf` inputs remain
/// bounded in memory and lookup time.
pub(crate) const MAX_POLICY_RULES: usize = 1024;

/// Maximum valid 4-bit RFC 4291 §2.7 / RFC 6724 §3.1 scope value (`0x0..=0xF`).
pub(crate) const MAX_SCOPE_VALUE: u8 = 0x0F;

/// RFC 6724 §2.1 default `::/0` precedence sentinel (also used by glibc
/// `gai.conf(5)` when a custom precedence table omits `::/0`).
const DEFAULT_UNMATCHED_PRECEDENCE: u32 = 40;

/// RFC 6724 §2.1 default `::/0` label sentinel (also used by glibc
/// `gai.conf(5)` when a custom label table omits `::/0`).
const DEFAULT_UNMATCHED_LABEL: u32 = 1;

/// RFC 4291 §2.7 / RFC 6724 §3.1 address scope values.
pub(crate) mod scope {
    /// Interface-local multicast scope (`0x1`).
    pub(crate) const INTERFACE_LOCAL: u8 = 0x01;
    /// Link-local scope (`0x2`, including IPv6 `::1` / `fe80::/10` and IPv4 `127/8` / `169.254/16`).
    pub(crate) const LINK_LOCAL: u8 = 0x02;
    /// Admin-local multicast scope (`0x4`).
    pub(crate) const ADMIN_LOCAL: u8 = 0x04;
    /// Site-local scope (`0x5`, including deprecated IPv6 `fec0::/10`).
    pub(crate) const SITE_LOCAL: u8 = 0x05;
    /// Organization-local multicast scope (`0x8`).
    pub(crate) const ORG_LOCAL: u8 = 0x08;
    /// Global scope (`0xE`, including IPv6 ULA `fc00::/7` and non-link-local IPv4).
    pub(crate) const GLOBAL: u8 = 0x0E;
}

/// Canonical masked IPv6 prefix (`prefix_len <= 128`, host bits always zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Ipv6Prefix {
    network: u128,
    prefix_len: u8,
}

impl Ipv6Prefix {
    const fn from_ipv6_masked(ip: Ipv6Addr, prefix_len: u8) -> Self {
        let mask = ipv6_prefix_mask(prefix_len);
        Self {
            network: u128::from_be_bytes(ip.octets()) & mask,
            prefix_len,
        }
    }

    fn from_ip(ip: IpAddr, prefix_len: u8) -> Result<Self, AioductError> {
        match ip {
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(AioductError::InvalidConfig {
                        field: "prefix_len",
                        message: format!(
                            "IPv6 prefix length {prefix_len} exceeds maximum 128 (RFC 6724 §2.1)"
                        ),
                    });
                }
                Ok(Self::from_ipv6_masked(v6, prefix_len))
            }
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(AioductError::InvalidConfig {
                        field: "prefix_len",
                        message: format!(
                            "IPv4 prefix length {prefix_len} exceeds maximum 32 (RFC 6724 §3.2)"
                        ),
                    });
                }
                //= references/rfc/rfc6724.txt#section-3.2
                //# The destination address selection algorithm operates on both IPv6 and
                //# IPv4 addresses.  For this purpose, IPv4 addresses MUST be represented
                //# as IPv4-mapped addresses [RFC4291].
                Ok(Self::from_ipv6_masked(v4.to_ipv6_mapped(), 96 + prefix_len))
            }
        }
    }

    #[inline]
    const fn matches(self, ip: Ipv6Addr) -> bool {
        (u128::from_be_bytes(ip.octets()) & ipv6_prefix_mask(self.prefix_len)) == self.network
    }

    #[inline]
    const fn canonical_sort_key(self) -> (Reverse<u8>, u128) {
        (Reverse(self.prefix_len), self.network)
    }
}

/// Canonical masked IPv4 prefix (`prefix_len <= 32`, host bits always zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Ipv4Prefix {
    network: u32,
    prefix_len: u8,
}

impl Ipv4Prefix {
    const fn from_ipv4_masked(ip: Ipv4Addr, prefix_len: u8) -> Self {
        let mask = ipv4_prefix_mask(prefix_len);
        Self {
            network: u32::from_be_bytes(ip.octets()) & mask,
            prefix_len,
        }
    }

    fn new(ip: Ipv4Addr, prefix_len: u8) -> Result<Self, AioductError> {
        if prefix_len > 32 {
            return Err(AioductError::InvalidConfig {
                field: "prefix_len",
                message: format!(
                    "IPv4 prefix length {prefix_len} exceeds maximum 32 (RFC 6724 §3.2)"
                ),
            });
        }
        Ok(Self::from_ipv4_masked(ip, prefix_len))
    }

    #[inline]
    const fn matches(self, ip: Ipv4Addr) -> bool {
        (u32::from_be_bytes(ip.octets()) & ipv4_prefix_mask(self.prefix_len)) == self.network
    }

    #[inline]
    const fn canonical_sort_key(self) -> (Reverse<u8>, u32) {
        (Reverse(self.prefix_len), self.network)
    }
}

#[inline]
const fn ipv6_prefix_mask(prefix_len: u8) -> u128 {
    match prefix_len {
        0 => 0,
        128.. => u128::MAX,
        len => u128::MAX << (128 - len),
    }
}

#[inline]
const fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    match prefix_len {
        0 => 0,
        32.. => u32::MAX,
        len => u32::MAX << (32 - len),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PrefixU32Rule {
    prefix: Ipv6Prefix,
    value: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ScopeV4Rule {
    prefix: Ipv4Prefix,
    scope: u8,
}

/// RFC 6724 §2.1 address selection policy table and optional `gai.conf(5)`
/// IPv4 scope overrides.
///
/// Controls how [`DnsResolver`](super::DnsResolver) orders candidate
/// destination addresses during RFC 6724 §6 destination address selection.
///
/// Entries are kept in canonical longest-prefix-first order so semantically
/// identical policies compare equal and hash identically regardless of
/// insertion or file order.
///
/// Use [`AddressSelectionPolicy::default`] for the standard RFC 6724 §2.1
/// table, [`AddressSelectionPolicy::parse_gai_conf`] to parse glibc
/// `gai.conf(5)` text, or [`Self::with_rule`], [`Self::with_precedence`],
/// [`Self::with_label`], and [`Self::with_ipv4_scope`] to customize individual
/// entries programmatically.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AddressSelectionPolicy {
    precedence: Vec<PrefixU32Rule>,
    label: Vec<PrefixU32Rule>,
    scopev4: Vec<ScopeV4Rule>,
}

impl Default for AddressSelectionPolicy {
    fn default() -> Self {
        Self::rfc6724_default()
    }
}

fn canonicalize_u32_rules(rules: &mut [PrefixU32Rule]) {
    rules.sort_unstable_by_key(|rule| rule.prefix.canonical_sort_key());
}

fn canonicalize_scopev4_rules(rules: &mut [ScopeV4Rule]) {
    rules.sort_unstable_by_key(|rule| rule.prefix.canonical_sort_key());
}

fn default_precedence_rules() -> Vec<PrefixU32Rule> {
    //= references/rfc/rfc6724.txt#section-2.1
    //# If an implementation is not configurable or has not been configured,
    //# then it SHOULD operate according to the algorithms specified here in
    //# conjunction with the following default policy table:
    //#
    //#    Prefix        Precedence Label
    //#    ::1/128               50     0
    //#    ::/0                  40     1
    //#    ::ffff:0:0/96         35     4
    //#    2002::/16             30     2
    //#    2001::/32              5     5
    //#    fc00::/7               3    13
    //#    ::/96                  1     3
    //#    fec0::/10              1    11
    //#    3ffe::/16              1    12
    let mut rules = vec![
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::LOCALHOST, 128),
            value: 50,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::UNSPECIFIED, 0),
            value: 40,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
            value: 35,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
            value: 30,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
            value: 5,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
            value: 3,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::UNSPECIFIED, 96),
            value: 1,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
            value: 1,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0x3ffe, 0, 0, 0, 0, 0, 0, 0), 16),
            value: 1,
        },
    ];
    canonicalize_u32_rules(&mut rules);
    rules
}

fn default_label_rules() -> Vec<PrefixU32Rule> {
    let mut rules = vec![
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::LOCALHOST, 128),
            value: 0,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::UNSPECIFIED, 0),
            value: 1,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
            value: 4,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
            value: 2,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
            value: 5,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
            value: 13,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::UNSPECIFIED, 96),
            value: 3,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
            value: 11,
        },
        PrefixU32Rule {
            prefix: Ipv6Prefix::from_ipv6_masked(Ipv6Addr::new(0x3ffe, 0, 0, 0, 0, 0, 0, 0), 16),
            value: 12,
        },
    ];
    canonicalize_u32_rules(&mut rules);
    rules
}

fn default_scopev4_rules() -> Vec<ScopeV4Rule> {
    //= references/rfc/rfc6724.txt#section-3.2
    //# IPv4 addresses are assigned scopes as follows.  IPv4 auto-
    //# configuration addresses [RFC3927], which have the prefix 169.254/16,
    //# are assigned link-local scope.  IPv4 loopback addresses (Section
    //# 4.2.2.11 of [RFC1812]), which have the prefix 127/8, are assigned
    //# link-local scope (analogously to the treatment of the IPv6 loopback
    //# address (Section 4 of [RFC4007])).  Other IPv4 addresses (including
    //# IPv4 private addresses [RFC1918] and Shared Address Space addresses
    //# [RFC6598]) are assigned global scope.
    let mut rules = vec![
        ScopeV4Rule {
            prefix: Ipv4Prefix::from_ipv4_masked(Ipv4Addr::new(169, 254, 0, 0), 16),
            scope: scope::LINK_LOCAL,
        },
        ScopeV4Rule {
            prefix: Ipv4Prefix::from_ipv4_masked(Ipv4Addr::new(127, 0, 0, 0), 8),
            scope: scope::LINK_LOCAL,
        },
        ScopeV4Rule {
            prefix: Ipv4Prefix::from_ipv4_masked(Ipv4Addr::UNSPECIFIED, 0),
            scope: scope::GLOBAL,
        },
    ];
    canonicalize_scopev4_rules(&mut rules);
    rules
}

fn upsert_u32_rule(
    rules: &mut Vec<PrefixU32Rule>,
    prefix: Ipv6Prefix,
    value: u32,
) -> Result<(), AioductError> {
    let key = prefix.canonical_sort_key();
    match rules.binary_search_by_key(&key, |rule| rule.prefix.canonical_sort_key()) {
        Ok(idx) => {
            rules[idx].value = value;
            Ok(())
        }
        Err(idx) => {
            if rules.len() >= MAX_POLICY_RULES {
                return Err(AioductError::InvalidConfig {
                    field: "address_selection_policy",
                    message: format!("policy table exceeds maximum of {MAX_POLICY_RULES} rules"),
                });
            }
            rules.insert(idx, PrefixU32Rule { prefix, value });
            Ok(())
        }
    }
}

fn upsert_scopev4_rule(
    rules: &mut Vec<ScopeV4Rule>,
    prefix: Ipv4Prefix,
    scope_val: u8,
) -> Result<(), AioductError> {
    let key = prefix.canonical_sort_key();
    match rules.binary_search_by_key(&key, |rule| rule.prefix.canonical_sort_key()) {
        Ok(idx) => {
            rules[idx].scope = scope_val;
            Ok(())
        }
        Err(idx) => {
            if rules.len() >= MAX_POLICY_RULES {
                return Err(AioductError::InvalidConfig {
                    field: "address_selection_policy",
                    message: format!(
                        "IPv4 scope table exceeds maximum of {MAX_POLICY_RULES} rules"
                    ),
                });
            }
            rules.insert(
                idx,
                ScopeV4Rule {
                    prefix,
                    scope: scope_val,
                },
            );
            Ok(())
        }
    }
}

/// Parsed glibc `gai.conf(5)` policy table alongside its `reload` directive
/// (`false` by default per `gai.conf(5)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedGaiConf {
    pub(crate) policy: AddressSelectionPolicy,
    pub(crate) reload: bool,
}

impl AddressSelectionPolicy {
    /// Construct the standard RFC 6724 §2.1 default address selection policy
    /// table and RFC 6724 §3.2 IPv4 scope mapping.
    #[must_use]
    pub fn rfc6724_default() -> Self {
        Self {
            precedence: default_precedence_rules(),
            label: default_label_rules(),
            scopev4: default_scopev4_rules(),
        }
    }

    /// Parse a glibc `gai.conf(5)` configuration file into an
    /// [`AddressSelectionPolicy`].
    ///
    /// Follows `gai.conf(5)` replacement and fallback semantics:
    /// - Comments starting with `#` and blank lines are ignored.
    /// - Prefix masks may omit `/len` (defaulting to `/128` for IPv6 and `/32`
    ///   for IPv4, matching glibc `gai.conf(5)`).
    /// - If at least one valid `precedence <prefix>[/<len>] <value>` line is
    ///   present, the parsed precedence entries replace the RFC 6724 §2.1
    ///   default precedence table, with a `::/0 -> 40` fallback sentinel when
    ///   `::/0` is omitted; otherwise the defaults are retained.
    /// - If at least one valid `label <prefix>[/<len>] <value>` line is
    ///   present, the parsed label entries replace the default label table,
    ///   with a `::/0 -> 1` fallback sentinel when `::/0` is omitted; otherwise
    ///   the defaults are retained.
    /// - If at least one valid `scopev4 <prefix>[/<len>] <value>` line is
    ///   present (accepting either IPv4 CIDR `a.b.c.d[/0..=32]` or IPv4-mapped
    ///   IPv6 CIDR `::ffff:a.b.c.d[/96..=128]`), the parsed IPv4 scope entries
    ///   replace the default RFC 6724 §3.2 IPv4 scopes, with a `0.0.0.0/0 -> 14`
    ///   (global) fallback sentinel when `0.0.0.0/0` is omitted; otherwise the
    ///   defaults are retained.
    /// - Malformed or unrecognized directives are ignored without panicking,
    ///   and each table is capped at 1,024 distinct prefix entries.
    #[must_use]
    pub fn parse_gai_conf(input: &str) -> Self {
        Self::parse_gai_conf_detailed(input).policy
    }

    /// Parse `gai.conf(5)` text and also return the effective `reload` flag
    /// (`false` by default per `gai.conf(5)`).
    pub(crate) fn parse_gai_conf_detailed(input: &str) -> ParsedGaiConf {
        let mut custom_precedence: Vec<PrefixU32Rule> = Vec::new();
        let mut custom_label: Vec<PrefixU32Rule> = Vec::new();
        let mut custom_scopev4: Vec<ScopeV4Rule> = Vec::new();
        let mut reload = false;

        let default_v6_prefix = Ipv6Prefix::from_ipv6_masked(Ipv6Addr::UNSPECIFIED, 0);
        let default_v4_prefix = Ipv4Prefix::from_ipv4_masked(Ipv4Addr::UNSPECIFIED, 0);

        let text = input.strip_prefix('\u{feff}').unwrap_or(input);
        for raw_line in text.lines() {
            let line = match raw_line.find('#') {
                Some(idx) => &raw_line[..idx],
                None => raw_line,
            };
            let mut parts = line.split_ascii_whitespace();
            let Some(keyword) = parts.next() else {
                continue;
            };
            match keyword {
                "precedence" => {
                    let (Some(cidr), Some(val_str), None) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        continue;
                    };
                    if let (Some(prefix), Some(value)) =
                        (parse_gai_prefix(cidr), parse_strict_u32(val_str))
                    {
                        // Reserve 1 slot for the mandatory `::/0` fallback
                        // sentinel until an explicit `::/0` rule is seen so
                        // 1,024-entry files can never drop the catch-all row.
                        let can_insert = prefix == default_v6_prefix
                            || custom_precedence.len() + 1 < MAX_POLICY_RULES
                            || custom_precedence
                                .iter()
                                .any(|r| r.prefix == prefix || r.prefix == default_v6_prefix);
                        if can_insert {
                            let _ = upsert_u32_rule(&mut custom_precedence, prefix, value);
                        }
                    }
                }
                "label" => {
                    let (Some(cidr), Some(val_str), None) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        continue;
                    };
                    if let (Some(prefix), Some(value)) =
                        (parse_gai_prefix(cidr), parse_strict_u32(val_str))
                    {
                        let can_insert = prefix == default_v6_prefix
                            || custom_label.len() + 1 < MAX_POLICY_RULES
                            || custom_label
                                .iter()
                                .any(|r| r.prefix == prefix || r.prefix == default_v6_prefix);
                        if can_insert {
                            let _ = upsert_u32_rule(&mut custom_label, prefix, value);
                        }
                    }
                }
                "scopev4" => {
                    let (Some(cidr), Some(val_str), None) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        continue;
                    };
                    if let (Some(prefix), Some(value)) =
                        (parse_gai_scopev4_prefix(cidr), parse_strict_u32(val_str))
                        && value <= u32::from(MAX_SCOPE_VALUE)
                    {
                        let can_insert = prefix == default_v4_prefix
                            || custom_scopev4.len() + 1 < MAX_POLICY_RULES
                            || custom_scopev4
                                .iter()
                                .any(|r| r.prefix == prefix || r.prefix == default_v4_prefix);
                        if can_insert {
                            let _ = upsert_scopev4_rule(&mut custom_scopev4, prefix, value as u8);
                        }
                    }
                }
                "reload" => {
                    let (Some(val), None) = (parts.next(), parts.next()) else {
                        continue;
                    };
                    if val.eq_ignore_ascii_case("yes") {
                        reload = true;
                    } else if val.eq_ignore_ascii_case("no") {
                        reload = false;
                    }
                }
                _ => {}
            }
        }

        // Match glibc `gaiconf_init`: when a custom table omits the `/0`
        // catch-all row, install the RFC 6724 §2.1 / §3.2 default sentinel so
        // lowering a single prefix cannot invert all unmatched prefixes and
        // unmatched labels cannot collide with `::1/128` (`label 0`).
        if !custom_precedence.is_empty()
            && !custom_precedence
                .iter()
                .any(|rule| rule.prefix == default_v6_prefix)
        {
            let _ = upsert_u32_rule(
                &mut custom_precedence,
                default_v6_prefix,
                DEFAULT_UNMATCHED_PRECEDENCE,
            );
        }
        if !custom_label.is_empty()
            && !custom_label
                .iter()
                .any(|rule| rule.prefix == default_v6_prefix)
        {
            let _ = upsert_u32_rule(
                &mut custom_label,
                default_v6_prefix,
                DEFAULT_UNMATCHED_LABEL,
            );
        }
        if !custom_scopev4.is_empty()
            && !custom_scopev4
                .iter()
                .any(|rule| rule.prefix == default_v4_prefix)
        {
            let _ = upsert_scopev4_rule(&mut custom_scopev4, default_v4_prefix, scope::GLOBAL);
        }

        let policy = Self {
            precedence: if custom_precedence.is_empty() {
                default_precedence_rules()
            } else {
                custom_precedence
            },
            label: if custom_label.is_empty() {
                default_label_rules()
            } else {
                custom_label
            },
            scopev4: if custom_scopev4.is_empty() {
                default_scopev4_rules()
            } else {
                custom_scopev4
            },
        };

        ParsedGaiConf { policy, reload }
    }

    /// Add or replace both the precedence and label entries for
    /// `prefix/prefix_len`.
    ///
    /// IPv4 prefixes (`a.b.c.d/len`, `len <= 32`) are automatically mapped to
    /// their IPv4-mapped IPv6 prefix (`::ffff:a.b.c.d/(96 + len)`) per
    /// RFC 6724 §3.2.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidConfig`] if `prefix_len` exceeds the
    /// address family's bit width (`32` for IPv4, `128` for IPv6) or if adding
    /// a new distinct prefix exceeds the 1,024-rule table cap.
    pub fn with_rule(
        mut self,
        prefix: IpAddr,
        prefix_len: u8,
        precedence: u32,
        label: u32,
    ) -> Result<Self, AioductError> {
        let parsed = Ipv6Prefix::from_ip(prefix, prefix_len)?;
        // Validate capacity on both tables before mutating either.
        let key = parsed.canonical_sort_key();
        if self
            .precedence
            .binary_search_by_key(&key, |r| r.prefix.canonical_sort_key())
            .is_err()
            && self.precedence.len() >= MAX_POLICY_RULES
        {
            return Err(AioductError::InvalidConfig {
                field: "address_selection_policy",
                message: format!("policy table exceeds maximum of {MAX_POLICY_RULES} rules"),
            });
        }
        if self
            .label
            .binary_search_by_key(&key, |r| r.prefix.canonical_sort_key())
            .is_err()
            && self.label.len() >= MAX_POLICY_RULES
        {
            return Err(AioductError::InvalidConfig {
                field: "address_selection_policy",
                message: format!("policy table exceeds maximum of {MAX_POLICY_RULES} rules"),
            });
        }
        upsert_u32_rule(&mut self.precedence, parsed, precedence)?;
        upsert_u32_rule(&mut self.label, parsed, label)?;
        Ok(self)
    }

    /// Add or replace a precedence entry for `prefix/prefix_len`.
    ///
    /// IPv4 prefixes (`a.b.c.d/len`, `len <= 32`) are automatically mapped to
    /// `::ffff:a.b.c.d/(96 + len)` per RFC 6724 §3.2. For example, passing
    /// `Ipv4Addr::UNSPECIFIED` with `prefix_len = 0` and `precedence = 100`
    /// overrides `::ffff:0:0/96` to prefer IPv4 over IPv6 (RFC 6724 §10.3).
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidConfig`] if `prefix_len` is out of range
    /// or the table exceeds 1,024 distinct prefixes.
    pub fn with_precedence(
        mut self,
        prefix: IpAddr,
        prefix_len: u8,
        precedence: u32,
    ) -> Result<Self, AioductError> {
        let parsed = Ipv6Prefix::from_ip(prefix, prefix_len)?;
        upsert_u32_rule(&mut self.precedence, parsed, precedence)?;
        Ok(self)
    }

    /// Add or replace a label entry for `prefix/prefix_len`.
    ///
    /// IPv4 prefixes (`a.b.c.d/len`, `len <= 32`) are automatically mapped to
    /// `::ffff:a.b.c.d/(96 + len)` per RFC 6724 §3.2.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidConfig`] if `prefix_len` is out of range
    /// or the table exceeds 1,024 distinct prefixes.
    pub fn with_label(
        mut self,
        prefix: IpAddr,
        prefix_len: u8,
        label: u32,
    ) -> Result<Self, AioductError> {
        let parsed = Ipv6Prefix::from_ip(prefix, prefix_len)?;
        upsert_u32_rule(&mut self.label, parsed, label)?;
        Ok(self)
    }

    /// Add or replace an IPv4 address scope override (`0..=15`) for
    /// `prefix/prefix_len`.
    ///
    /// Applies to both native [`IpAddr::V4`] addresses and IPv4-mapped IPv6
    /// addresses (`::ffff:a.b.c.d`), matching glibc `gai.conf(5)` `scopev4`.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::InvalidConfig`] if `prefix_len > 32`,
    /// `scope_value > 15`, or the IPv4 scope table exceeds 1,024 distinct
    /// prefixes.
    pub fn with_ipv4_scope(
        mut self,
        prefix: Ipv4Addr,
        prefix_len: u8,
        scope_value: u8,
    ) -> Result<Self, AioductError> {
        if scope_value > MAX_SCOPE_VALUE {
            return Err(AioductError::InvalidConfig {
                field: "scope",
                message: format!(
                    "RFC 4291 / RFC 6724 scope value {scope_value} exceeds maximum {MAX_SCOPE_VALUE}"
                ),
            });
        }
        let parsed = Ipv4Prefix::new(prefix, prefix_len)?;
        upsert_scopev4_rule(&mut self.scopev4, parsed, scope_value)?;
        Ok(self)
    }

    /// Look up `Precedence(ip)` using longest-matching-prefix lookup
    /// (RFC 6724 §2.1, representing IPv4 addresses as IPv4-mapped IPv6
    /// addresses per §3.2).
    pub fn precedence(&self, ip: IpAddr) -> u32 {
        lookup_u32_longest(&self.precedence, to_policy_ipv6(ip))
            .unwrap_or(DEFAULT_UNMATCHED_PRECEDENCE)
    }

    /// Look up `Label(ip)` using longest-matching-prefix lookup (RFC 6724
    /// §2.1, representing IPv4 addresses as IPv4-mapped IPv6 addresses per §3.2).
    pub fn label(&self, ip: IpAddr) -> u32 {
        lookup_u32_longest(&self.label, to_policy_ipv6(ip)).unwrap_or(DEFAULT_UNMATCHED_LABEL)
    }

    /// Return `Scope(ip)` as a 4-bit RFC 4291 §2.7 / RFC 6724 §§3.1–3.4 scope
    /// value.
    ///
    /// Both native IPv4 addresses and IPv4-mapped IPv6 addresses
    /// (`::ffff:a.b.c.d`) consult the IPv4 scope table (defaulting `169.254/16`
    /// and `127/8` to link-local `0x2` and all other IPv4 addresses to global
    /// `0xE`, matching RFC 6724 §3.2 and glibc `gai.conf(5)` `scopev4`).
    pub fn scope(&self, ip: IpAddr) -> u8 {
        match ip {
            IpAddr::V4(v4) => lookup_scopev4_longest(&self.scopev4, v4).unwrap_or(scope::GLOBAL),
            IpAddr::V6(v6) => {
                // RFC 6724 §3.2 & glibc `gai.conf(5)` `scopev4` take precedence
                // over §3.3's broad "IPv4-mapped MUST be global" wording so
                // `::ffff:169.254/112` and `::ffff:127/104` keep link-local
                // scope consistent with native IPv4 representations, while all
                // other IPv4-mapped addresses default to global scope (`0xE`).
                //= references/rfc/rfc6724.txt#section-3.3
                //# IPv4-compatible addresses [RFC4291], IPv4-mapped [RFC4291], IPv4-
                //# converted [RFC6145], IPv4-translatable [RFC6145], and 6to4 addresses
                //# [RFC3056] contain an embedded IPv4 address.  For the purposes of this
                //# document, these addresses MUST be treated as having global scope.
                if let Some(v4) = v6.to_ipv4_mapped() {
                    lookup_scopev4_longest(&self.scopev4, v4).unwrap_or(scope::GLOBAL)
                } else {
                    ipv6_scope(v6)
                }
            }
        }
    }
}

#[inline]
const fn to_policy_ipv6(ip: IpAddr) -> Ipv6Addr {
    //= references/rfc/rfc6724.txt#section-6
    //# The algorithm sorts together both IPv6 and IPv4 addresses.  To find
    //# the attributes of an IPv4 address in the policy table, the IPv4
    //# address MUST be represented as an IPv4-mapped address.
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// Rules are canonically sorted by descending `prefix_len`, so the first
/// matching rule is guaranteed to be the longest matching prefix.
fn lookup_u32_longest(rules: &[PrefixU32Rule], ip: Ipv6Addr) -> Option<u32> {
    rules
        .iter()
        .find(|rule| rule.prefix.matches(ip))
        .map(|rule| rule.value)
}

/// Rules are canonically sorted by descending `prefix_len`, so the first
/// matching rule is guaranteed to be the longest matching prefix.
fn lookup_scopev4_longest(rules: &[ScopeV4Rule], ip: Ipv4Addr) -> Option<u8> {
    rules
        .iter()
        .find(|rule| rule.prefix.matches(ip))
        .map(|rule| rule.scope)
}

const fn ipv6_scope(ip: Ipv6Addr) -> u8 {
    let octets = ip.octets();
    let seg0 = u16::from_be_bytes([octets[0], octets[1]]);

    // RFC 6724 §3.4: IPv6 loopback (`::1`) has link-local scope.
    if ip.is_loopback() {
        //= references/rfc/rfc6724.txt#section-3.4
        //# The loopback address MUST be treated as having link-local scope
        //# (Section 4 of [RFC4007]) and "preferred" (in the RFC 4862 sense)
        //# configuration status.
        return scope::LINK_LOCAL;
    }

    // RFC 4291 §2.7 / RFC 6724 §3.1: multicast addresses carry a 4-bit scope
    // field in the low nibble of the second octet.
    if octets[0] == 0xff {
        return octets[1] & 0x0f;
    }

    // RFC 6724 §3.1: unicast link-local (`fe80::/10`).
    if (seg0 & 0xffc0) == 0xfe80 {
        return scope::LINK_LOCAL;
    }

    // RFC 6724 §3.1: deprecated unicast site-local (`fec0::/10`).
    if (seg0 & 0xffc0) == 0xfec0 {
        return scope::SITE_LOCAL;
    }

    // RFC 6724 §§3.1, 3.3, 3.4: global unicast, ULA (`fc00::/7`), embedded
    // IPv4 IPv6 formats (IPv4-compatible, IPv4-converted, IPv4-translatable,
    // 6to4; IPv4-mapped is dispatched via `scope()` above so §3.2 `scopev4`
    // governs `::ffff:169.254/112` and `::ffff:127/104`), NSAP, and undefined
    // format prefixes all have global scope.
    //= references/rfc/rfc6724.txt#section-3.4
    //# NSAP addresses and other addresses with as-yet-undefined format
    //# prefixes MUST be treated as having global scope and "preferred" (in
    //# the RFC 4862) configuration status.
    scope::GLOBAL
}

/// Returns `true` if RFC 6724 §§3.2–3.4 mandates that `ip` always be treated
/// as having "preferred" (non-deprecated) RFC 4862 configuration status.
const fn must_treat_as_preferred(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => {
            //= references/rfc/rfc6724.txt#section-3.2
            //# IPv4 addresses MUST be treated as having "preferred" (in the RFC 4862
            //# sense) configuration status.
            true
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let seg0 = u16::from_be_bytes([octets[0], octets[1]]);
            // RFC 4862 SLAAC/address-deprecation applies only to defined unicast
            // address ranges (`2000::/3` global unicast incl. 6to4/Teredo,
            // `fc00::/7` ULA, `fe80::/10` link-local, `fec0::/10` site-local)
            // and multicast (`ff00::/8`, which is excluded from sources by §4).
            // All other IPv6 prefixes — including `::1`, `::/96` IPv4-compatible,
            // `::ffff:0:0/96` IPv4-mapped, `64:ff9b::/96` IPv4-converted, NSAP
            // (`0200::/7`), and as-yet-undefined format prefixes — MUST be
            // treated as "preferred" per RFC 6724 §§3.3–3.4.
            //= references/rfc/rfc6724.txt#section-3.3
            //# IPv4-compatible, IPv4-mapped, and IPv4-converted addresses MUST be
            //# treated as having "preferred" (in the RFC 4862 sense) configuration
            //# status.
            //= references/rfc/rfc6724.txt#section-3.4
            //# The loopback address MUST be treated as having link-local scope
            //# (Section 4 of [RFC4007]) and "preferred" (in the RFC 4862 sense)
            //# configuration status.
            //= references/rfc/rfc6724.txt#section-3.4
            //# NSAP addresses and other addresses with as-yet-undefined format
            //# prefixes MUST be treated as having global scope and "preferred" (in
            //# the RFC 4862) configuration status.
            let is_global_unicast = (octets[0] & 0xe0) == 0x20;
            let is_ula = (octets[0] & 0xfe) == 0xfc;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_site_local = (seg0 & 0xffc0) == 0xfec0;
            let is_multicast = octets[0] == 0xff;
            !(is_global_unicast || is_ula || is_link_local || is_site_local || is_multicast)
        }
    }
}

fn parse_strict_u32(raw: &str) -> Option<u32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u32>().ok()
}

fn parse_strict_u8(raw: &str) -> Option<u8> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u8>().ok()
}

fn parse_gai_prefix(cidr: &str) -> Option<Ipv6Prefix> {
    match cidr.split_once('/') {
        Some((addr_str, len_str)) => {
            let prefix_len = parse_strict_u8(len_str)?;
            let ip = addr_str.parse::<IpAddr>().ok()?;
            Ipv6Prefix::from_ip(ip, prefix_len).ok()
        }
        None => {
            let ip = cidr.parse::<IpAddr>().ok()?;
            let default_len = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ipv6Prefix::from_ip(ip, default_len).ok()
        }
    }
}

fn parse_gai_scopev4_prefix(cidr: &str) -> Option<Ipv4Prefix> {
    let (addr_str, explicit_len) = match cidr.split_once('/') {
        Some((addr_str, len_str)) => (addr_str, Some(parse_strict_u8(len_str)?)),
        None => (cidr, None),
    };
    match addr_str.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Ipv4Prefix::new(v4, explicit_len.unwrap_or(32)).ok(),
        IpAddr::V6(v6) => {
            let prefix_len = explicit_len.unwrap_or(128);
            if !(96..=128).contains(&prefix_len) {
                return None;
            }
            let v4 = v6.to_ipv4_mapped()?;
            Ipv4Prefix::new(v4, prefix_len - 96).ok()
        }
    }
}

/// Mobile IPv6 address classification for RFC 6724 §3.5 and §6 Rule 4.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) enum SourceMobility {
    /// Simultaneously a home address and a care-of address ("at home").
    HomeAndCareOf,
    /// Home address only.
    Home,
    /// Ordinary non-mobile address (default).
    #[default]
    Standard,
    /// Care-of address only.
    CareOf,
}

impl SourceMobility {
    const fn is_home_and_care_of(self) -> bool {
        matches!(self, Self::HomeAndCareOf)
    }
}

/// Kernel-selected or synthetic source address metadata (`Source(D)`) for one
/// destination address during RFC 6724 §6 destination address selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SourceAddressInfo {
    /// Selected source IP address (`Source(D)`).
    pub(crate) addr: IpAddr,
    /// Optional prefix length of `addr` for RFC 6724 §2.2 `CommonPrefixLen`.
    /// When `None`, defaults to `/128` for `::1`, `/64` for other native IPv6
    /// unicast addresses, `/8` for IPv4 `127/8`, `/16` for IPv4 `169.254/16`,
    /// `/24` for other IPv4 addresses, and `96 + ipv4_default` for IPv4-mapped
    /// IPv6 addresses (`::ffff:a.b.c.d`).
    pub(crate) prefix_len: Option<u8>,
    /// Whether the source address is RFC 4862 deprecated (Rule 3).
    /// Forced to `false` for IPv4 and RFC 6724 §§3.3–3.4 preferred formats.
    pub(crate) deprecated: bool,
    /// Optional Mobile IPv6 classification (Rule 4).
    pub(crate) mobility: SourceMobility,
    /// Whether the route traverses an encapsulating transition mechanism
    /// such as 6rd, ISATAP, or a configured tunnel (Rule 7).
    pub(crate) encapsulated: bool,
}

impl SourceAddressInfo {
    /// Construct standard non-deprecated, native source-address metadata from
    /// a probed local IP address.
    pub(crate) const fn from_ip(addr: IpAddr) -> Self {
        Self {
            addr,
            prefix_len: None,
            deprecated: false,
            mobility: SourceMobility::Standard,
            encapsulated: false,
        }
    }
}

/// Three-way address family bucket separating native IPv4 (`0..=32` CPL),
/// IPv4-mapped IPv6 (`96..=128` CPL), and native IPv6 (`0..=64` CPL) for
/// Rule 9 prefix comparisons and §4 candidate source validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddrFamilyBucket {
    NativeV4,
    MappedV4,
    NativeV6,
}

#[inline]
const fn family_bucket(ip: IpAddr) -> AddrFamilyBucket {
    match ip {
        IpAddr::V4(_) => AddrFamilyBucket::NativeV4,
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => AddrFamilyBucket::MappedV4,
        IpAddr::V6(_) => AddrFamilyBucket::NativeV6,
    }
}

#[inline]
const fn is_unspecified_canonical(ip: IpAddr) -> bool {
    ip.to_canonical().is_unspecified()
}

#[inline]
const fn is_multicast_canonical(ip: IpAddr) -> bool {
    ip.to_canonical().is_multicast()
}

/// Normalize a destination socket address for kernel UDP `connect()` route
/// probing.
///
/// Returns `None` for unspecified addresses (`0.0.0.0`, `::`, `::ffff:0.0.0.0`)
/// to prevent platform-divergent Unix routing to loopback, maps port `0` to
/// non-zero port `53`, preserves IPv6 `flowinfo` and `scope_id` for native IPv6
/// destinations, and probes IPv4-mapped IPv6 targets over native IPv4 so
/// dual-stack socket options never reject the probe.
pub(crate) fn normalize_probe_target(destination: SocketAddr) -> Option<SocketAddr> {
    if is_unspecified_canonical(destination.ip()) {
        return None;
    }
    let port = if destination.port() == 0 {
        53
    } else {
        destination.port()
    };
    match destination {
        SocketAddr::V4(sa4) => Some(SocketAddr::new(IpAddr::V4(*sa4.ip()), port)),
        SocketAddr::V6(sa6) => match sa6.ip().to_ipv4_mapped() {
            Some(v4) => Some(SocketAddr::new(IpAddr::V4(v4), port)),
            None => Some(SocketAddr::V6(SocketAddrV6::new(
                *sa6.ip(),
                port,
                sa6.flowinfo(),
                sa6.scope_id(),
            ))),
        },
    }
}

/// Validate a kernel-probed local socket address against RFC 6724 §4 candidate
/// source rules and project it back into `original_dest`'s address family.
pub(crate) fn source_info_from_probed_local(
    original_dest: IpAddr,
    probed_local: IpAddr,
) -> Option<SourceAddressInfo> {
    //= references/rfc/rfc6724.txt#section-4
    //# In any case, multicast addresses and the unspecified address MUST NOT
    //# be included in a candidate set.
    if is_unspecified_canonical(original_dest)
        || is_unspecified_canonical(probed_local)
        || is_multicast_canonical(probed_local)
    {
        return None;
    }
    let mapped = match (family_bucket(original_dest), probed_local) {
        (AddrFamilyBucket::NativeV4, IpAddr::V4(src)) => IpAddr::V4(src),
        (AddrFamilyBucket::MappedV4, IpAddr::V4(src)) => IpAddr::V6(src.to_ipv6_mapped()),
        (AddrFamilyBucket::MappedV4, IpAddr::V6(src)) if src.to_ipv4_mapped().is_some() => {
            IpAddr::V6(src)
        }
        (AddrFamilyBucket::NativeV6, IpAddr::V6(src)) if src.to_ipv4_mapped().is_none() => {
            IpAddr::V6(src)
        }
        _ => return None,
    };
    Some(SourceAddressInfo::from_ip(mapped))
}

fn sanitize_source(info: Option<SourceAddressInfo>, dest: IpAddr) -> Option<SourceAddressInfo> {
    if is_unspecified_canonical(dest) {
        return None;
    }
    let info = info?;
    if is_unspecified_canonical(info.addr) || is_multicast_canonical(info.addr) {
        return None;
    }
    if family_bucket(info.addr) != family_bucket(dest) {
        return None;
    }
    Some(info)
}

const fn default_ipv4_prefix_len(ip: Ipv4Addr) -> u8 {
    if ip.is_loopback() {
        8
    } else if ip.is_link_local() {
        16
    } else {
        24
    }
}

/// Compute `CommonPrefixLen(source, dest)` per RFC 6724 §2.2, bounded by the
/// source address's prefix length (excluding the interface ID).
pub(crate) fn common_prefix_len(source: IpAddr, dest: IpAddr, source_prefix_len: Option<u8>) -> u8 {
    match (source, dest) {
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let cap = match (source_prefix_len, s.to_ipv4_mapped()) {
                (Some(len), _) => len.min(128),
                (None, Some(s4)) => 96 + default_ipv4_prefix_len(s4),
                (None, None) if s.is_loopback() => 128,
                (None, None) => 64,
            };
            let common = (u128::from_be_bytes(s.octets()) ^ u128::from_be_bytes(d.octets()))
                .leading_zeros() as u8;
            common.min(cap)
        }
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let cap = match source_prefix_len {
                Some(len) => len.min(32),
                None => default_ipv4_prefix_len(s),
            };
            let common = (u32::from_be_bytes(s.octets()) ^ u32::from_be_bytes(d.octets()))
                .leading_zeros() as u8;
            common.min(cap)
        }
        _ => 0,
    }
}

/// Strictly total-ordered key capturing RFC 6724 §6 Rules 1–3 and Rule 4a
/// (`HomeAndCareOf` beats all non-`HomeAndCareOf`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rules1To4aKey {
    /// Rule 1: `false` when `Source(D)` is defined, `true` when undefined.
    unreachable: bool,
    /// Rule 2: `false` when `Scope(D) == Scope(Source(D))`, `true` otherwise.
    scope_mismatch: bool,
    /// Rule 3: `false` when `Source(D)` is preferred, `true` when deprecated.
    deprecated_source: bool,
    /// Rule 4a: `false` when `HomeAndCareOf`, `true` otherwise.
    not_home_and_care_of: bool,
}

/// Strictly total-ordered key capturing RFC 6724 §6 Rules 5–8.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rules5To8Key {
    /// Rule 5: `false` when `Label(Source(D)) == Label(D)`, `true` otherwise.
    label_mismatch: bool,
    /// Rule 6: higher `Precedence(D)` sorts first.
    inv_precedence: Reverse<u32>,
    /// Rule 7: `false` when native transport, `true` when encapsulated.
    encapsulated: bool,
    /// Rule 8: smaller `Scope(D)` sorts first.
    dest_scope: u8,
}

#[derive(Clone, Copy, Debug)]
struct SortEntry {
    addr: SocketAddr,
    orig_idx: usize,
    family: AddrFamilyBucket,
    rules_1_to_4a: Rules1To4aKey,
    mobility: SourceMobility,
    rules_5_to_8: Rules5To8Key,
    common_prefix_len: u8,
}

/// Sort a contiguous run of entries that share identical Rules 1–8 (including
/// any active Rule 4b rank) by RFC 6724 §6 Rule 9 (`CommonPrefixLen`) within
/// each address-family bucket and Rule 10 (`orig_idx`).
fn apply_rule_9_and_10(run: &mut [SortEntry]) {
    if run.len() <= 1 {
        return;
    }
    let first_family = run[0].family;
    if run.iter().all(|entry| entry.family == first_family) {
        run.sort_by_key(|entry| (Reverse(entry.common_prefix_len), entry.orig_idx));
        return;
    }

    // Slot-preserving per-family sorting guarantees strict cycle-free ordering
    // when a custom policy assigns identical precedence across different
    // address families.
    for bucket in [
        AddrFamilyBucket::NativeV6,
        AddrFamilyBucket::NativeV4,
        AddrFamilyBucket::MappedV4,
    ] {
        let mut slots = Vec::new();
        let mut items = Vec::new();
        for (slot, &entry) in run.iter().enumerate() {
            if entry.family == bucket {
                slots.push(slot);
                items.push(entry);
            }
        }
        if items.len() > 1 {
            items.sort_by_key(|entry| (Reverse(entry.common_prefix_len), entry.orig_idx));
            for (slot, entry) in slots.into_iter().zip(items) {
                run[slot] = entry;
            }
        }
    }
}

/// Sort a slice that is already tied on Rules 1–4 by Rules 5–8, per-family
/// Rule 9 (`CommonPrefixLen`), and stable Rule 10 (`orig_idx`).
fn sort_rules_5_to_10(entries: &mut [SortEntry]) {
    if entries.len() <= 1 {
        return;
    }
    entries.sort_by_key(|entry| (entry.rules_5_to_8, entry.orig_idx));
    let mut sub_start = 0;
    while sub_start < entries.len() {
        let sub_key = entries[sub_start].rules_5_to_8;
        let mut sub_end = sub_start + 1;
        while sub_end < entries.len() && entries[sub_end].rules_5_to_8 == sub_key {
            sub_end += 1;
        }
        apply_rule_9_and_10(&mut entries[sub_start..sub_end]);
        sub_start = sub_end;
    }
}

/// Pairwise tie-breaker between two Rule 4-compatible entries (e.g., `Home` vs
/// `Standard`, or `Standard` vs `CareOf`) using RFC 6724 §6 Rules 5–10.
fn cmp_rule_4b_merge(a: &SortEntry, b: &SortEntry) -> Ordering {
    a.rules_5_to_8
        .cmp(&b.rules_5_to_8)
        .then_with(|| {
            if a.family == b.family {
                b.common_prefix_len.cmp(&a.common_prefix_len)
            } else {
                Ordering::Equal
            }
        })
        .then_with(|| a.orig_idx.cmp(&b.orig_idx))
}

/// Sort destination socket addresses in place according to RFC 6724 §6 Rules
/// 1 through 10 using `policy` and per-destination source metadata `sources`.
///
/// Uses staged total-order keyed sorting (Rules 1–4a, exact acyclic 3-way
/// `Home`/`Standard`/`CareOf` merge for Rule 4b when both `Home` and `CareOf`
/// coexist in a run, Rules 5–8, and per-family Rule 9 `CommonPrefixLen` with
/// stable Rule 10 original-order preservation) so mixed address families and
/// custom equal-precedence policies are O(n log n), strictly idempotent, and
/// can never trigger non-transitivity panics in Rust's `slice::sort_by`.
pub(crate) fn sort_destinations(
    addrs: &mut [SocketAddr],
    policy: &AddressSelectionPolicy,
    mut sources: impl FnMut(usize, SocketAddr) -> Option<SourceAddressInfo>,
) {
    if addrs.len() <= 1 {
        return;
    }

    //= references/rfc/rfc6724.txt#section-6
    //# The pair-wise comparison of destination addresses consists of ten
    //# rules, which MUST be applied in order.  If a rule determines a
    //# result, then the remaining rules are not relevant and MUST be
    //# ignored.  Subsequent rules act as tiebreakers for earlier rules.
    let mut entries: Vec<SortEntry> = addrs
        .iter()
        .enumerate()
        .map(|(orig_idx, &addr)| {
            let dest_ip = addr.ip();
            let dest_scope = policy.scope(dest_ip);
            let dest_label = policy.label(dest_ip);
            let dest_precedence = policy.precedence(dest_ip);
            let source = sanitize_source(sources(orig_idx, addr), dest_ip);

            let (
                unreachable,
                scope_mismatch,
                deprecated_source,
                mobility,
                label_mismatch,
                encapsulated,
                cpl,
            ) = match source {
                Some(src) => {
                    let src_scope = policy.scope(src.addr);
                    let src_label = policy.label(src.addr);
                    let deprecated = src.deprecated && !must_treat_as_preferred(src.addr);
                    let cpl = common_prefix_len(src.addr, dest_ip, src.prefix_len);
                    (
                        false,
                        dest_scope != src_scope,
                        deprecated,
                        src.mobility,
                        src_label != dest_label,
                        src.encapsulated,
                        cpl,
                    )
                }
                None => (true, true, false, SourceMobility::Standard, true, false, 0),
            };

            SortEntry {
                addr,
                orig_idx,
                family: family_bucket(dest_ip),
                rules_1_to_4a: Rules1To4aKey {
                    unreachable,
                    scope_mismatch,
                    deprecated_source,
                    not_home_and_care_of: !mobility.is_home_and_care_of(),
                },
                mobility,
                rules_5_to_8: Rules5To8Key {
                    label_mismatch,
                    inv_precedence: Reverse(dest_precedence),
                    encapsulated,
                    dest_scope,
                },
                common_prefix_len: cpl,
            }
        })
        .collect();

    // Pass 1: total order over RFC 6724 §6 Rules 1–3 and Rule 4a.
    entries.sort_by_key(|entry| (entry.rules_1_to_4a, entry.orig_idx));

    // Pass 2: within each Rules 1–4a tied run, apply Rule 4b (`Home` > `CareOf`
    // while `Standard` compares with both `Home` and `CareOf` via Rules 5–10),
    // then Rules 5–8, per-family Rule 9, and stable Rule 10.
    let mut r14_start = 0;
    while r14_start < entries.len() {
        let r14_key = entries[r14_start].rules_1_to_4a;
        let mut r14_end = r14_start + 1;
        while r14_end < entries.len() && entries[r14_end].rules_1_to_4a == r14_key {
            r14_end += 1;
        }
        let r14_run = &mut entries[r14_start..r14_end];
        if r14_run.len() > 1 {
            let has_home = r14_run
                .iter()
                .any(|entry| entry.mobility == SourceMobility::Home);
            let has_care_of = r14_run
                .iter()
                .any(|entry| entry.mobility == SourceMobility::CareOf);

            if has_home && has_care_of {
                // Exact acyclic 3-way merge: sort `homes`, `standards`, and
                // `care_ofs` independently by Rules 5–10; while `homes` is
                // non-empty, `care_ofs` is blocked (Rule 4b: Home > CareOf)
                // and `homes` merges against `standards` by Rules 5–10; once
                // all `homes` are emitted, remaining `standards` merge against
                // `care_ofs` by Rules 5–10. Provably O(n log n), cycle-free,
                // and idempotent.
                let mut homes = Vec::new();
                let mut standards = Vec::new();
                let mut care_ofs = Vec::new();
                for &entry in r14_run.iter() {
                    match entry.mobility {
                        SourceMobility::Home | SourceMobility::HomeAndCareOf => homes.push(entry),
                        SourceMobility::Standard => standards.push(entry),
                        SourceMobility::CareOf => care_ofs.push(entry),
                    }
                }
                sort_rules_5_to_10(&mut homes);
                sort_rules_5_to_10(&mut standards);
                sort_rules_5_to_10(&mut care_ofs);

                let (mut hi, mut si, mut ci, mut out_idx) = (0usize, 0usize, 0usize, 0usize);
                while hi < homes.len() {
                    let take_standard = si < standards.len()
                        && cmp_rule_4b_merge(&standards[si], &homes[hi]) == Ordering::Less;
                    if take_standard {
                        r14_run[out_idx] = standards[si];
                        si += 1;
                    } else {
                        r14_run[out_idx] = homes[hi];
                        hi += 1;
                    }
                    out_idx += 1;
                }
                while si < standards.len() && ci < care_ofs.len() {
                    if cmp_rule_4b_merge(&standards[si], &care_ofs[ci]) != Ordering::Greater {
                        r14_run[out_idx] = standards[si];
                        si += 1;
                    } else {
                        r14_run[out_idx] = care_ofs[ci];
                        ci += 1;
                    }
                    out_idx += 1;
                }
                while si < standards.len() {
                    r14_run[out_idx] = standards[si];
                    si += 1;
                    out_idx += 1;
                }
                while ci < care_ofs.len() {
                    r14_run[out_idx] = care_ofs[ci];
                    ci += 1;
                    out_idx += 1;
                }
            } else {
                sort_rules_5_to_10(r14_run);
            }
        }
        r14_start = r14_end;
    }

    for (dst, entry) in addrs.iter_mut().zip(entries) {
        *dst = entry.addr;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    use super::*;

    fn sa(s: &str) -> SocketAddr {
        let ip: IpAddr = s.parse().unwrap();
        SocketAddr::new(ip, 443)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn hash_of(value: &impl Hash) -> u64 {
        let mut h = DefaultHasher::new();
        value.hash(&mut h);
        h.finish()
    }

    fn sort_with(
        addrs: &[&str],
        policy: &AddressSelectionPolicy,
        map: impl Fn(IpAddr) -> Option<SourceAddressInfo>,
    ) -> Vec<IpAddr> {
        let mut list: Vec<SocketAddr> = addrs.iter().map(|s| sa(s)).collect();
        sort_destinations(&mut list, policy, |_, dst| map(dst.ip()));
        list.into_iter().map(|s| s.ip()).collect()
    }

    #[test]
    fn default_policy_table_matches_rfc6724_section_2_1() {
        //= references/rfc/rfc6724.txt#section-2.1
        //= type=test
        //# If an implementation is not configurable or has not been configured,
        //# then it SHOULD operate according to the algorithms specified here in
        //# conjunction with the following default policy table:
        //#
        //#    Prefix        Precedence Label
        //#    ::1/128               50     0
        //#    ::/0                  40     1
        //#    ::ffff:0:0/96         35     4
        //#    2002::/16             30     2
        //#    2001::/32              5     5
        //#    fc00::/7               3    13
        //#    ::/96                  1     3
        //#    fec0::/10              1    11
        //#    3ffe::/16              1    12
        //= references/rfc/rfc6724.txt#section-3.2
        //= type=test
        //# The destination address selection algorithm operates on both IPv6 and
        //# IPv4 addresses.  For this purpose, IPv4 addresses MUST be represented
        //# as IPv4-mapped addresses [RFC4291].
        //= references/rfc/rfc6724.txt#section-6
        //= type=test
        //# The algorithm sorts together both IPv6 and IPv4 addresses.  To find
        //# the attributes of an IPv4 address in the policy table, the IPv4
        //# address MUST be represented as an IPv4-mapped address.
        let p = AddressSelectionPolicy::rfc6724_default();
        assert_eq!((p.precedence(ip("::1")), p.label(ip("::1"))), (50, 0));
        assert_eq!(
            (p.precedence(ip("2001:db8::1")), p.label(ip("2001:db8::1"))),
            (40, 1)
        );
        assert_eq!(
            (
                p.precedence(ip("198.51.100.1")),
                p.label(ip("198.51.100.1"))
            ),
            (35, 4)
        );
        assert_eq!(
            (
                p.precedence(ip("::ffff:198.51.100.1")),
                p.label(ip("::ffff:198.51.100.1"))
            ),
            (35, 4)
        );
        assert_eq!(
            (
                p.precedence(ip("2002:c633:6401::1")),
                p.label(ip("2002:c633:6401::1"))
            ),
            (30, 2)
        );
        assert_eq!(
            (
                p.precedence(ip("2001:0:4136:e378::1")),
                p.label(ip("2001:0:4136:e378::1"))
            ),
            (5, 5)
        );
        assert_eq!(
            (
                p.precedence(ip("fd11:1111:1111::1")),
                p.label(ip("fd11:1111:1111::1"))
            ),
            (3, 13)
        );
        assert_eq!(
            (p.precedence(ip("::192.0.2.1")), p.label(ip("::192.0.2.1"))),
            (1, 3)
        );
        assert_eq!(
            (p.precedence(ip("fec0::1")), p.label(ip("fec0::1"))),
            (1, 11)
        );
        assert_eq!(
            (p.precedence(ip("3ffe::1")), p.label(ip("3ffe::1"))),
            (1, 12)
        );
    }

    #[test]
    fn address_scopes_match_rfc6724_sections_3_1_through_3_4() {
        //= references/rfc/rfc6724.txt#section-3.2
        //= type=test
        //# IPv4 addresses are assigned scopes as follows.  IPv4 auto-
        //# configuration addresses [RFC3927], which have the prefix 169.254/16,
        //# are assigned link-local scope.  IPv4 loopback addresses (Section
        //# 4.2.2.11 of [RFC1812]), which have the prefix 127/8, are assigned
        //# link-local scope (analogously to the treatment of the IPv6 loopback
        //# address (Section 4 of [RFC4007])).  Other IPv4 addresses (including
        //# IPv4 private addresses [RFC1918] and Shared Address Space addresses
        //# [RFC6598]) are assigned global scope.
        //= references/rfc/rfc6724.txt#section-3.3
        //= type=test
        //# IPv4-compatible addresses [RFC4291], IPv4-mapped [RFC4291], IPv4-
        //# converted [RFC6145], IPv4-translatable [RFC6145], and 6to4 addresses
        //# [RFC3056] contain an embedded IPv4 address.  For the purposes of this
        //# document, these addresses MUST be treated as having global scope.
        //= references/rfc/rfc6724.txt#section-3.4
        //= type=test
        //# The loopback address MUST be treated as having link-local scope
        //# (Section 4 of [RFC4007]) and "preferred" (in the RFC 4862 sense)
        //# configuration status.
        //= references/rfc/rfc6724.txt#section-3.4
        //= type=test
        //# NSAP addresses and other addresses with as-yet-undefined format
        //# prefixes MUST be treated as having global scope and "preferred" (in
        //# the RFC 4862) configuration status.
        let p = AddressSelectionPolicy::default();
        assert_eq!(p.scope(ip("169.254.13.78")), scope::LINK_LOCAL);
        assert_eq!(p.scope(ip("127.0.0.1")), scope::LINK_LOCAL);
        assert_eq!(p.scope(ip("127.255.255.254")), scope::LINK_LOCAL);
        assert_eq!(p.scope(ip("10.1.2.3")), scope::GLOBAL);
        assert_eq!(p.scope(ip("100.64.0.1")), scope::GLOBAL);
        assert_eq!(p.scope(ip("198.51.100.1")), scope::GLOBAL);

        // IPv4-mapped IPv6 follows scopev4 consistently with IPv4 (global for public/RFC1918,
        // link-local for 169.254/16 and 127/8).
        assert_eq!(p.scope(ip("::ffff:192.0.2.1")), scope::GLOBAL);
        assert_eq!(p.scope(ip("::ffff:169.254.13.78")), scope::LINK_LOCAL);
        assert_eq!(p.scope(ip("::ffff:127.0.0.1")), scope::LINK_LOCAL);

        assert_eq!(p.scope(ip("::1")), scope::LINK_LOCAL);
        assert_eq!(p.scope(ip("fe80::1")), scope::LINK_LOCAL);
        assert_eq!(p.scope(ip("fec0::1")), scope::SITE_LOCAL);
        assert_eq!(p.scope(ip("fd11:1111:1111::1")), scope::GLOBAL);
        assert_eq!(p.scope(ip("2001:db8::1")), scope::GLOBAL);
        assert_eq!(p.scope(ip("::192.0.2.1")), scope::GLOBAL);
        assert_eq!(p.scope(ip("64:ff9b::192.0.2.1")), scope::GLOBAL);
        assert_eq!(p.scope(ip("2002:c633:6401::1")), scope::GLOBAL);
        assert_eq!(p.scope(ip("0200::1")), scope::GLOBAL);
        assert_eq!(p.scope(ip("ff01::1")), scope::INTERFACE_LOCAL);
        assert_eq!(p.scope(ip("ff02::fb")), scope::LINK_LOCAL);
        assert_eq!(p.scope(ip("ff04::1")), scope::ADMIN_LOCAL);
        assert_eq!(p.scope(ip("ff05::1")), scope::SITE_LOCAL);
        assert_eq!(p.scope(ip("ff08::1")), scope::ORG_LOCAL);
        assert_eq!(p.scope(ip("ff0e::1")), scope::GLOBAL);
    }

    #[test]
    fn rfc6724_section_10_2_default_destination_examples() {
        //= references/rfc/rfc6724.txt#section-6
        //= type=test
        //# The pair-wise comparison of destination addresses consists of ten
        //# rules, which MUST be applied in order.  If a rule determines a
        //# result, then the remaining rules are not relevant and MUST be
        //# ignored.  Subsequent rules act as tiebreakers for earlier rules.
        let p = AddressSelectionPolicy::default();

        // Example 1: prefer matching scope (global v6 + global v6 beats global v4 + 169.254 link-local)
        let r1 = sort_with(&["198.51.100.121", "2001:db8:1::1"], &p, |d| match d {
            IpAddr::V6(_) => Some(SourceAddressInfo::from_ip(ip("2001:db8:1::2"))),
            IpAddr::V4(_) => Some(SourceAddressInfo::from_ip(ip("169.254.13.78"))),
        });
        assert_eq!(r1, vec![ip("2001:db8:1::1"), ip("198.51.100.121")]);

        // Example 2: prefer matching scope (global v4 + global v4 beats global v6 + fe80 link-local)
        let r2 = sort_with(&["2001:db8:1::1", "198.51.100.121"], &p, |d| match d {
            IpAddr::V6(_) => Some(SourceAddressInfo::from_ip(ip("fe80::1"))),
            IpAddr::V4(_) => Some(SourceAddressInfo::from_ip(ip("198.51.100.117"))),
        });
        assert_eq!(r2, vec![ip("198.51.100.121"), ip("2001:db8:1::1")]);

        // Example 3: prefer higher precedence (native v6 prec 40 beats v4 prec 35)
        let r3 = sort_with(&["10.1.2.3", "2001:db8:1::1"], &p, |d| match d {
            IpAddr::V6(_) => Some(SourceAddressInfo::from_ip(ip("2001:db8:1::2"))),
            IpAddr::V4(_) => Some(SourceAddressInfo::from_ip(ip("10.1.2.4"))),
        });
        assert_eq!(r3, vec![ip("2001:db8:1::1"), ip("10.1.2.3")]);

        // Example 4: prefer smaller scope (fe80 link-local beats 2001:db8 global)
        let r4 = sort_with(&["2001:db8:1::1", "fe80::1"], &p, |d| {
            if d == ip("fe80::1") {
                Some(SourceAddressInfo::from_ip(ip("fe80::2")))
            } else {
                Some(SourceAddressInfo::from_ip(ip("2001:db8:1::2")))
            }
        });
        assert_eq!(r4, vec![ip("fe80::1"), ip("2001:db8:1::1")]);

        // Example 5: prefer home address (Rule 4 beats Rule 8 smaller scope)
        let r5 = sort_with(&["fe80::1", "2001:db8:1::1"], &p, |d| {
            if d == ip("fe80::1") {
                Some(SourceAddressInfo {
                    mobility: SourceMobility::CareOf,
                    ..SourceAddressInfo::from_ip(ip("fe80::2"))
                })
            } else {
                Some(SourceAddressInfo {
                    mobility: SourceMobility::Home,
                    ..SourceAddressInfo::from_ip(ip("2001:db8:3::1"))
                })
            }
        });
        assert_eq!(r5, vec![ip("2001:db8:1::1"), ip("fe80::1")]);

        // Example 6: avoid deprecated addresses (Rule 3 beats Rule 8 smaller scope)
        let r6 = sort_with(&["fe80::1", "2001:db8:1::1"], &p, |d| {
            if d == ip("fe80::1") {
                Some(SourceAddressInfo {
                    deprecated: true,
                    ..SourceAddressInfo::from_ip(ip("fe80::2"))
                })
            } else {
                Some(SourceAddressInfo::from_ip(ip("2001:db8:1::2")))
            }
        });
        assert_eq!(r6, vec![ip("2001:db8:1::1"), ip("fe80::1")]);

        // Example 7: longest matching prefix (Rule 9)
        let r7 = sort_with(&["2001:db8:3ffe::1", "2001:db8:1::1"], &p, |d| {
            if d == ip("2001:db8:1::1") {
                Some(SourceAddressInfo::from_ip(ip("2001:db8:1::2")))
            } else {
                Some(SourceAddressInfo::from_ip(ip("2001:db8:3f44::2")))
            }
        });
        assert_eq!(r7, vec![ip("2001:db8:1::1"), ip("2001:db8:3ffe::1")]);

        // Example 8: prefer matching label (6to4 src + 6to4 dst beats 6to4 src + native v6 dst)
        let r8 = sort_with(&["2001:db8:1::1", "2002:c633:6401::1"], &p, |_| {
            Some(SourceAddressInfo::from_ip(ip("2002:c633:6401::2")))
        });
        assert_eq!(r8, vec![ip("2002:c633:6401::1"), ip("2001:db8:1::1")]);

        // Example 9: native v6 prec 40 beats 6to4 prec 30 when both have matching-label sources
        let r9 = sort_with(&["2002:c633:6401::1", "2001:db8:1::1"], &p, |d| {
            if d == ip("2002:c633:6401::1") {
                Some(SourceAddressInfo::from_ip(ip("2002:c633:6401::2")))
            } else {
                Some(SourceAddressInfo::from_ip(ip("2001:db8:1::2")))
            }
        });
        assert_eq!(r9, vec![ip("2001:db8:1::1"), ip("2002:c633:6401::1")]);
    }

    #[test]
    fn rfc6724_section_10_3_to_10_7_custom_policy_examples() {
        // §10.3 Prefer IPv4 over IPv6 by raising ::ffff:0:0/96 precedence to 100.
        let prefer_v4 = AddressSelectionPolicy::default()
            .with_precedence(Ipv4Addr::UNSPECIFIED.into(), 0, 100)
            .unwrap();
        let res = sort_with(&["2001:db8::1", "10.1.2.3"], &prefer_v4, |d| match d {
            IpAddr::V6(_) => Some(SourceAddressInfo::from_ip(ip("2001:db8::2"))),
            IpAddr::V4(_) => Some(SourceAddressInfo::from_ip(ip("10.1.2.4"))),
        });
        assert_eq!(res, vec![ip("10.1.2.3"), ip("2001:db8::1")]);

        // §10.3 matching scope still overrides higher IPv4 precedence when v4 source is 169.254/16.
        let res_scope = sort_with(
            &["198.51.100.121", "2001:db8::1"],
            &prefer_v4,
            |d| match d {
                IpAddr::V6(_) => Some(SourceAddressInfo::from_ip(ip("2001:db8::2"))),
                IpAddr::V4(_) => Some(SourceAddressInfo::from_ip(ip("169.254.13.78"))),
            },
        );
        assert_eq!(res_scope, vec![ip("2001:db8::1"), ip("198.51.100.121")]);

        // §10.4 Prefer global over link-local by setting fe80::/10 prec 33, label 1.
        let prefer_global = AddressSelectionPolicy::default()
            .with_rule(ip("fe80::"), 10, 33, 1)
            .unwrap();
        let res_global = sort_with(&["fe80::1", "2001:db8::1"], &prefer_global, |d| {
            if d == ip("fe80::1") {
                Some(SourceAddressInfo::from_ip(ip("fe80::2")))
            } else {
                Some(SourceAddressInfo::from_ip(ip("2001:db8::2")))
            }
        });
        assert_eq!(res_global, vec![ip("2001:db8::1"), ip("fe80::1")]);

        // §10.5 Multi-homed ISP policy table.
        let multihomed = AddressSelectionPolicy::default()
            .with_rule(ip("2001:db8:1aaa::"), 48, 43, 6)
            .unwrap()
            .with_rule(ip("2001:db8:1bbb::"), 48, 43, 6)
            .unwrap();
        let res_mh = sort_with(
            &["2001:db8:70bb::b", "2001:db8:1bbb::b"],
            &multihomed,
            |d| {
                if d == ip("2001:db8:1bbb::b") {
                    Some(SourceAddressInfo::from_ip(ip("2001:db8:1aaa::a")))
                } else {
                    Some(SourceAddressInfo::from_ip(ip("2001:db8:70aa::a")))
                }
            },
        );
        assert_eq!(res_mh, vec![ip("2001:db8:1bbb::b"), ip("2001:db8:70bb::b")]);

        // §10.6 Site-local ULA preference over global.
        let ula_policy = AddressSelectionPolicy::default()
            .with_rule(ip("fd11:1111:1111::"), 48, 45, 14)
            .unwrap();
        let res_ula = sort_with(
            &["2001:db8:2::2", "fd11:1111:1111:2::2"],
            &ula_policy,
            |d| {
                if d == ip("fd11:1111:1111:2::2") {
                    Some(SourceAddressInfo::from_ip(ip("fd11:1111:1111:1::1")))
                } else {
                    Some(SourceAddressInfo::from_ip(ip("2001:db8:1::1")))
                }
            },
        );
        assert_eq!(
            res_ula,
            vec![ip("fd11:1111:1111:2::2"), ip("2001:db8:2::2")]
        );

        // §10.7 Site-specific 6to4 prefix preferred over NATed IPv4.
        let sixtofour = AddressSelectionPolicy::default()
            .with_rule(ip("2002:c633:6401::"), 48, 45, 14)
            .unwrap();
        let res_6to4 = sort_with(
            &["203.0.113.1", "2002:c633:6401:2::2"],
            &sixtofour,
            |d| match d {
                IpAddr::V6(_) => Some(SourceAddressInfo::from_ip(ip("2002:c633:6401:1::1"))),
                IpAddr::V4(_) => Some(SourceAddressInfo::from_ip(ip("10.1.2.3"))),
            },
        );
        assert_eq!(res_6to4, vec![ip("2002:c633:6401:2::2"), ip("203.0.113.1")]);
    }

    #[test]
    fn rule_1_rule_4_rule_7_rule_10_and_preferred_status_invariants() {
        let p = AddressSelectionPolicy::default();

        // Rule 1: reachable IPv4 beats unreachable IPv6 despite IPv6 having higher precedence.
        let r1 = sort_with(&["2001:db8::1", "198.51.100.1"], &p, |d| match d {
            IpAddr::V6(_) => None,
            IpAddr::V4(_) => Some(SourceAddressInfo::from_ip(ip("198.51.100.2"))),
        });
        assert_eq!(r1, vec![ip("198.51.100.1"), ip("2001:db8::1")]);

        // Rule 1 tie-breaking: when both destinations are unreachable, Rules 6 & 8 still apply.
        let r1_tie = sort_with(
            &["fd11::1", "198.51.100.1", "2001:db8::1", "fe80::1"],
            &p,
            |_| None,
        );
        assert_eq!(
            r1_tie,
            vec![
                ip("fe80::1"),
                ip("2001:db8::1"),
                ip("198.51.100.1"),
                ip("fd11::1"),
            ]
        );

        // Rule 4a: HomeAndCareOf beats Home and Standard.
        let r4a = sort_with(&["2001:db8:1::1", "2001:db8:2::1"], &p, |d| {
            if d == ip("2001:db8:2::1") {
                Some(SourceAddressInfo {
                    mobility: SourceMobility::HomeAndCareOf,
                    ..SourceAddressInfo::from_ip(ip("2001:db8:2::2"))
                })
            } else {
                Some(SourceAddressInfo {
                    mobility: SourceMobility::Home,
                    ..SourceAddressInfo::from_ip(ip("2001:db8:1::2"))
                })
            }
        });
        assert_eq!(r4a, vec![ip("2001:db8:2::1"), ip("2001:db8:1::1")]);

        // Rule 4b: Standard ties with CareOf so native IPv6 (prec 40) beats IPv4 (prec 35).
        let r4_std_care = sort_with(&["198.51.100.1", "2001:db8::1"], &p, |d| match d {
            IpAddr::V6(_) => Some(SourceAddressInfo {
                mobility: SourceMobility::CareOf,
                ..SourceAddressInfo::from_ip(ip("2001:db8::2"))
            }),
            IpAddr::V4(_) => Some(SourceAddressInfo::from_ip(ip("198.51.100.2"))),
        });
        assert_eq!(r4_std_care, vec![ip("2001:db8::1"), ip("198.51.100.1")]);

        // Rule 4b: Standard ties with Home so global IPv6 (prec 40) beats ULA Home (prec 3).
        let r4_std_home = sort_with(&["fd11::1", "2001:db8::1"], &p, |d| {
            if d == ip("fd11::1") {
                Some(SourceAddressInfo {
                    mobility: SourceMobility::Home,
                    ..SourceAddressInfo::from_ip(ip("fd11::2"))
                })
            } else {
                Some(SourceAddressInfo::from_ip(ip("2001:db8::2")))
            }
        });
        assert_eq!(r4_std_home, vec![ip("2001:db8::1"), ip("fd11::1")]);

        // Rule 4b 3-way acyclic orderings: Standard must compare with BOTH Home
        // and CareOf via Rules 5–10 even when Home and CareOf both appear in the run.
        // 1. Dual-stack Mobile IPv6: Home v6 (prec 40) > CareOf v6 (prec 40) > Standard v4 (prec 35).
        let r4_dual_stack = sort_with(
            &["198.51.100.1", "2001:db8:2::1", "2001:db8:1::1"],
            &p,
            |d| {
                if d == ip("2001:db8:1::1") {
                    Some(SourceAddressInfo {
                        mobility: SourceMobility::Home,
                        ..SourceAddressInfo::from_ip(ip("2001:db8:1::2"))
                    })
                } else if d == ip("2001:db8:2::1") {
                    Some(SourceAddressInfo {
                        mobility: SourceMobility::CareOf,
                        ..SourceAddressInfo::from_ip(ip("2001:db8:2::2"))
                    })
                } else {
                    Some(SourceAddressInfo::from_ip(ip("198.51.100.2")))
                }
            },
        );
        assert_eq!(
            r4_dual_stack,
            vec![ip("2001:db8:1::1"), ip("2001:db8:2::1"), ip("198.51.100.1")]
        );

        // 2. ULA Home (prec 3) vs Global Standard (prec 40) vs mismatched-label CareOf (prec 40):
        //    Global Standard beats both; ULA Home beats CareOf by Rule 4 -> [Standard, Home, CareOf].
        let r4_ula_std_careof =
            sort_with(&["fd11::1", "2001:db8:2::1", "2001:db8:1::1"], &p, |d| {
                if d == ip("fd11::1") {
                    Some(SourceAddressInfo {
                        mobility: SourceMobility::Home,
                        ..SourceAddressInfo::from_ip(ip("fd11::2"))
                    })
                } else if d == ip("2001:db8:2::1") {
                    Some(SourceAddressInfo {
                        mobility: SourceMobility::CareOf,
                        ..SourceAddressInfo::from_ip(ip("fd22::2")) // mismatched label
                    })
                } else {
                    Some(SourceAddressInfo::from_ip(ip("2001:db8:1::2")))
                }
            });
        assert_eq!(
            r4_ula_std_careof,
            vec![ip("2001:db8:1::1"), ip("fd11::1"), ip("2001:db8:2::1")]
        );

        // 3. Same-family Rule 9 CPL across Standard/Home/CareOf:
        //    Standard (CPL 64) > Home (CPL 32) > CareOf (CPL 16), and strictly idempotent.
        let r4_cpl_src = |d: IpAddr| {
            if d == ip("2001:db8:1::1") {
                Some(SourceAddressInfo::from_ip(ip("2001:db8:1::2"))) // CPL 64, Standard
            } else if d == ip("2001:db8:2::1") {
                Some(SourceAddressInfo {
                    mobility: SourceMobility::Home,
                    ..SourceAddressInfo::from_ip(ip("2001:db8:99::2")) // CPL 32, Home
                })
            } else {
                Some(SourceAddressInfo {
                    mobility: SourceMobility::CareOf,
                    ..SourceAddressInfo::from_ip(ip("2001:1234::2")) // CPL 16, CareOf
                })
            }
        };
        let r4_cpl = sort_with(
            &["2001:db8:3::1", "2001:db8:2::1", "2001:db8:1::1"],
            &p,
            r4_cpl_src,
        );
        assert_eq!(
            r4_cpl,
            vec![
                ip("2001:db8:1::1"),
                ip("2001:db8:2::1"),
                ip("2001:db8:3::1")
            ]
        );
        let mut r4_cpl_sa: Vec<SocketAddr> =
            r4_cpl.iter().map(|&i| SocketAddr::new(i, 443)).collect();
        let r4_cpl_before = r4_cpl_sa.clone();
        sort_destinations(&mut r4_cpl_sa, &p, |_, d| r4_cpl_src(d.ip()));
        assert_eq!(r4_cpl_sa, r4_cpl_before);

        // 4. Rule 4b tail cases: Standard beating CareOf then trailing Standard after CareOf
        //    drains, plus single-element/empty sort_destinations fast paths.
        let r4_std_tail = sort_with(
            &["198.51.100.1", "2001:db8:2::1", "2001:db8:1::1", "10.0.0.1"],
            &p,
            |d| {
                if d == ip("2001:db8:1::1") {
                    Some(SourceAddressInfo {
                        mobility: SourceMobility::Home,
                        ..SourceAddressInfo::from_ip(ip("2001:db8:1::2"))
                    })
                } else if d == ip("2001:db8:2::1") {
                    Some(SourceAddressInfo {
                        mobility: SourceMobility::CareOf,
                        ..SourceAddressInfo::from_ip(ip("2001:db8:2::2"))
                    })
                } else if d == ip("198.51.100.1") {
                    Some(SourceAddressInfo::from_ip(ip("198.51.100.2")))
                } else {
                    Some(SourceAddressInfo::from_ip(ip("10.0.0.2")))
                }
            },
        );
        assert_eq!(
            r4_std_tail,
            vec![
                ip("2001:db8:1::1"),
                ip("2001:db8:2::1"),
                ip("198.51.100.1"),
                ip("10.0.0.1"),
            ]
        );
        let mut one = vec![sa("2001:db8::1")];
        sort_destinations(&mut one, &p, |_, _| None);
        assert_eq!(one, vec![sa("2001:db8::1")]);

        // Rule 7: native transport beats encapsulated transition transport.
        let r7 = sort_with(&["2001:db8:1::1", "2001:db8:2::1"], &p, |d| {
            if d == ip("2001:db8:1::1") {
                Some(SourceAddressInfo {
                    encapsulated: true,
                    ..SourceAddressInfo::from_ip(ip("2001:db8:1::2"))
                })
            } else {
                Some(SourceAddressInfo::from_ip(ip("2001:db8:2::2")))
            }
        });
        assert_eq!(r7, vec![ip("2001:db8:2::1"), ip("2001:db8:1::1")]);

        // §§3.2–3.4: IPv4, ::1, IPv4-compatible, IPv4-mapped, IPv4-converted,
        // and NSAP/undefined prefixes are ALWAYS treated as preferred even if
        // `deprecated: true` is supplied, while 2000::/3 (incl. 6to4) & fe80::/10
        // can be deprecated.
        //= references/rfc/rfc6724.txt#section-3.2
        //= type=test
        //# IPv4 addresses MUST be treated as having "preferred" (in the RFC 4862
        //# sense) configuration status.
        //= references/rfc/rfc6724.txt#section-3.3
        //= type=test
        //# IPv4-compatible, IPv4-mapped, and IPv4-converted addresses MUST be
        //# treated as having "preferred" (in the RFC 4862 sense) configuration
        //# status.
        //= references/rfc/rfc6724.txt#section-3.4
        //= type=test
        //# The loopback address MUST be treated as having link-local scope
        //# (Section 4 of [RFC4007]) and "preferred" (in the RFC 4862 sense)
        //# configuration status.
        //= references/rfc/rfc6724.txt#section-3.4
        //= type=test
        //# NSAP addresses and other addresses with as-yet-undefined format
        //# prefixes MUST be treated as having global scope and "preferred" (in
        //# the RFC 4862) configuration status.
        assert!(must_treat_as_preferred(ip("198.51.100.1")));
        assert!(must_treat_as_preferred(ip("::1")));
        assert!(must_treat_as_preferred(ip("::192.0.2.1")));
        assert!(must_treat_as_preferred(ip("::ffff:192.0.2.1")));
        assert!(must_treat_as_preferred(ip("64:ff9b::192.0.2.1")));
        assert!(must_treat_as_preferred(ip("0200::1")));
        assert!(!must_treat_as_preferred(ip("2001:db8::1")));
        assert!(!must_treat_as_preferred(ip("2002:c633:6401::1")));
        assert!(!must_treat_as_preferred(ip("fd11::1")));
        assert!(!must_treat_as_preferred(ip("fe80::1")));
        assert!(!must_treat_as_preferred(ip("fec0::1")));

        let r3_v4 = sort_with(&["198.51.100.1", "2001:db8::1"], &p, |d| match d {
            IpAddr::V4(_) => Some(SourceAddressInfo {
                deprecated: true,
                ..SourceAddressInfo::from_ip(ip("198.51.100.2"))
            }),
            IpAddr::V6(_) => Some(SourceAddressInfo {
                deprecated: true,
                ..SourceAddressInfo::from_ip(ip("2001:db8::2"))
            }),
        });
        assert_eq!(r3_v4, vec![ip("198.51.100.1"), ip("2001:db8::1")]);

        // Rule 10 & Appendix B #1: same-/64 IPv6 peers tie on CPL (capped at 64)
        // and preserve original DNS round-robin order.
        let r10 = sort_with(
            &["2001:db8:1::b", "2001:db8:1::a", "2001:db8:1::2"],
            &p,
            |_| Some(SourceAddressInfo::from_ip(ip("2001:db8:1::2"))),
        );
        assert_eq!(
            r10,
            vec![
                ip("2001:db8:1::b"),
                ip("2001:db8:1::a"),
                ip("2001:db8:1::2")
            ]
        );
    }

    #[test]
    fn ipv4_mapped_common_prefix_len_and_mixed_family_rule_9_are_cycle_free() {
        // IPv4-mapped IPv6 CPL must distinguish embedded IPv4 prefixes (96 + 24 = 120)
        // rather than clamping all mapped addresses to 64.
        assert_eq!(
            common_prefix_len(ip("::ffff:198.51.100.2"), ip("::ffff:198.51.100.1"), None),
            120
        );
        assert_eq!(
            common_prefix_len(ip("::ffff:198.51.100.2"), ip("::ffff:203.0.113.1"), None),
            100
        );
        assert_eq!(
            common_prefix_len(ip("::ffff:198.51.100.2"), ip("::ffff:10.0.0.1"), None),
            96
        );
        assert_eq!(common_prefix_len(ip("127.0.0.1"), ip("127.0.0.2"), None), 8);
        assert_eq!(
            common_prefix_len(ip("169.254.1.2"), ip("169.254.1.9"), None),
            16
        );
        assert_eq!(
            common_prefix_len(ip("198.51.100.2"), ip("198.51.100.9"), Some(16)),
            16
        );
        assert_eq!(
            common_prefix_len(ip("198.51.100.2"), ip("2001:db8::1"), None),
            0
        );
        assert_eq!(
            common_prefix_len(ip("2001:db8:1::2"), ip("2001:db8:1::1"), Some(48)),
            48
        );
        assert_eq!(common_prefix_len(ip("::1"), ip("::1"), None), 128);

        // Custom policy giving native IPv6 and IPv4 (and ::ffff:0:0/96) identical precedence (40).
        // A naive pairwise comparator applying Rule 9 only to same-family pairs creates a cycle,
        // and bucketing ::ffff: into NativeV6 would let ::ffff:203.0.113.1 beat 2001:db8:1::1!
        let equal_prec = AddressSelectionPolicy::default()
            .with_precedence(Ipv4Addr::UNSPECIFIED.into(), 0, 40)
            .unwrap();
        let res = sort_with(
            &[
                "2001:db8:9::1",
                "198.51.100.1",
                "::ffff:203.0.113.1",
                "2001:db8:1::1",
                "::ffff:198.51.100.1",
            ],
            &equal_prec,
            |d| match d {
                IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
                    Some(SourceAddressInfo::from_ip(ip("::ffff:198.51.100.2")))
                }
                IpAddr::V6(_) => Some(SourceAddressInfo::from_ip(ip("2001:db8:1::2"))),
                IpAddr::V4(_) => Some(SourceAddressInfo::from_ip(ip("198.51.100.2"))),
            },
        );
        // NativeV6 slots [0, 3] sort 2001:db8:1::1 before 2001:db8:9::1;
        // MappedV4 slots [2, 4] sort ::ffff:198.51.100.1 before ::ffff:203.0.113.1;
        // NativeV4 slot [1] remains cycle-free and stable.
        assert_eq!(
            res,
            vec![
                ip("2001:db8:1::1"),
                ip("198.51.100.1"),
                ip("::ffff:198.51.100.1"),
                ip("2001:db8:9::1"),
                ip("::ffff:203.0.113.1"),
            ]
        );
    }

    #[test]
    fn parse_gai_conf_honors_table_replacement_sentinels_bare_hosts_and_reload() {
        // 1. Omitting `::/0` keeps RFC 6724 §2.1 sentinels (`precedence 40`, `label 1`)
        //    so lowering a prefix does not invert unmatched native IPv6 or collide with `::1`.
        let demote_v4 = AddressSelectionPolicy::parse_gai_conf_detailed(
            "precedence ::ffff:0:0/96 10\nlabel ::1 0\nlabel 2001:db8:1::/48 6\nreload yes\n",
        );
        assert!(demote_v4.reload);
        assert_eq!(demote_v4.policy.precedence(ip("198.51.100.1")), 10);
        assert_eq!(demote_v4.policy.precedence(ip("2001:db8::1")), 40);
        assert_eq!(demote_v4.policy.label(ip("::1")), 0);
        assert_eq!(demote_v4.policy.label(ip("2001:db8:1::1")), 6);
        assert_eq!(demote_v4.policy.label(ip("2001:db8:2::1")), 1);

        // 2. Full gai.conf features: BOM, inline comments, bare hosts, scopev4, invalid lines, reload no.
        let conf = "\u{feff}\
# Standard header
precedence ::1       50
precedence ::/0          40
precedence ::ffff:0:0/96 100 # inline comment: prefer IPv4
scopev4 ::ffff:10.0.0.0/104 5
scopev4 169.254.0.0/16 2
scopev4 192.0.2.1 4
reload yes
reload no
reload invalid
invalid_directive foo bar
precedence not-a-cidr 99
precedence ::1/ 99
precedence ::/129 99
label ::1/128 not-a-number
";
        let parsed = AddressSelectionPolicy::parse_gai_conf_detailed(conf);
        assert!(!parsed.reload);
        let policy = parsed.policy;
        assert_eq!(policy.precedence(ip("::1")), 50);
        assert_eq!(policy.precedence(ip("198.51.100.1")), 100);
        assert_eq!(policy.precedence(ip("2001:db8::1")), 40);
        // Label had no valid entries -> RFC 6724 §2.1 default labels retained.
        assert_eq!(policy.label(ip("::1")), 0);
        assert_eq!(policy.label(ip("198.51.100.1")), 4);
        assert_eq!(policy.label(ip("fc00::1")), 13);
        // scopev4 was replaced (10/8 -> 5, 169.254/16 -> 2, 192.0.2.1/32 -> 4, others -> 14).
        assert_eq!(policy.scope(ip("10.1.2.3")), scope::SITE_LOCAL);
        assert_eq!(policy.scope(ip("::ffff:10.1.2.3")), scope::SITE_LOCAL);
        assert_eq!(policy.scope(ip("169.254.1.1")), scope::LINK_LOCAL);
        assert_eq!(policy.scope(ip("192.0.2.1")), scope::ADMIN_LOCAL);
        assert_eq!(policy.scope(ip("127.0.0.1")), scope::GLOBAL);
    }

    #[test]
    fn policy_equality_and_hashing_are_insertion_order_independent() {
        let a = AddressSelectionPolicy::default()
            .with_precedence(ip("2001:db8:1::1"), 48, 45)
            .unwrap()
            .with_precedence(ip("2001:db8:2::2"), 48, 46)
            .unwrap()
            .with_ipv4_scope(Ipv4Addr::new(10, 0, 0, 1), 8, 5)
            .unwrap()
            .with_ipv4_scope(Ipv4Addr::new(172, 16, 0, 1), 12, 5)
            .unwrap();
        let b = AddressSelectionPolicy::default()
            .with_precedence(ip("2001:db8:2::99"), 48, 46)
            .unwrap()
            .with_precedence(ip("2001:db8:1::ff"), 48, 45)
            .unwrap()
            .with_ipv4_scope(Ipv4Addr::new(172, 16, 9, 9), 12, 5)
            .unwrap()
            .with_ipv4_scope(Ipv4Addr::new(10, 9, 9, 9), 8, 5)
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(hash_of(&a), hash_of(&b));

        let g1 = AddressSelectionPolicy::parse_gai_conf(
            "precedence ::ffff:0:0/96 100\nprecedence ::1/128 50\n",
        );
        let g2 = AddressSelectionPolicy::parse_gai_conf(
            "precedence ::1/128 50\nprecedence ::/0 40\nprecedence ::ffff:0:0/96 100\n",
        );
        assert_eq!(g1, g2);
        assert_eq!(hash_of(&g1), hash_of(&g2));
    }

    #[test]
    fn probe_normalization_and_rfc6724_section_4_source_sanitization() {
        //= references/rfc/rfc6724.txt#section-4
        //= type=test
        //# In any case, multicast addresses and the unspecified address MUST NOT
        //# be included in a candidate set.
        assert_eq!(
            normalize_probe_target(SocketAddr::new(ip("0.0.0.0"), 443)),
            None
        );
        assert_eq!(normalize_probe_target(SocketAddr::new(ip("::"), 443)), None);
        assert_eq!(
            normalize_probe_target(SocketAddr::new(ip("::ffff:0.0.0.0"), 443)),
            None
        );
        assert_eq!(
            normalize_probe_target(SocketAddr::new(ip("198.51.100.1"), 0)),
            Some(SocketAddr::new(ip("198.51.100.1"), 53))
        );
        assert_eq!(
            normalize_probe_target(SocketAddr::new(ip("::ffff:198.51.100.1"), 8080)),
            Some(SocketAddr::new(ip("198.51.100.1"), 8080))
        );
        // Preserve IPv6 scope_id and flowinfo.
        let scoped = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 0, 7, 42));
        assert_eq!(
            normalize_probe_target(scoped),
            Some(SocketAddr::V6(SocketAddrV6::new(
                "fe80::1".parse().unwrap(),
                53,
                7,
                42
            )))
        );

        // Reject unspecified, multicast (including IPv4-mapped), and mapped-vs-native mismatches.
        assert_eq!(
            source_info_from_probed_local(ip("198.51.100.1"), ip("0.0.0.0")),
            None
        );
        assert_eq!(
            source_info_from_probed_local(ip("::ffff:198.51.100.1"), ip("::ffff:0.0.0.0")),
            None
        );
        assert_eq!(
            source_info_from_probed_local(ip("::ffff:198.51.100.1"), ip("::ffff:224.0.0.1")),
            None
        );
        assert_eq!(
            source_info_from_probed_local(ip("::ffff:0.0.0.0"), ip("198.51.100.2")),
            None
        );
        assert_eq!(
            source_info_from_probed_local(ip("2001:db8::1"), ip("::ffff:198.51.100.2")),
            None
        );
        assert_eq!(
            source_info_from_probed_local(ip("::ffff:198.51.100.1"), ip("2001:db8::2")),
            None
        );
        assert_eq!(
            source_info_from_probed_local(ip("2001:db8::1"), ip("ff02::1")),
            None
        );
        assert_eq!(
            source_info_from_probed_local(ip("::ffff:198.51.100.1"), ip("198.51.100.2")),
            Some(SourceAddressInfo::from_ip(ip("::ffff:198.51.100.2")))
        );
        assert_eq!(
            source_info_from_probed_local(ip("::ffff:198.51.100.1"), ip("::ffff:198.51.100.2")),
            Some(SourceAddressInfo::from_ip(ip("::ffff:198.51.100.2")))
        );
        assert_eq!(
            sanitize_source(
                Some(SourceAddressInfo::from_ip(ip("198.51.100.2"))),
                ip("0.0.0.0")
            ),
            None
        );
        assert_eq!(
            sanitize_source(
                Some(SourceAddressInfo::from_ip(ip("::ffff:198.51.100.2"))),
                ip("2001:db8::1")
            ),
            None
        );
        assert_eq!(
            sanitize_source(
                Some(SourceAddressInfo::from_ip(ip("::ffff:224.0.0.1"))),
                ip("::ffff:198.51.100.1")
            ),
            None
        );
    }

    #[test]
    fn policy_validation_rejects_out_of_range_and_enforces_atomic_rule_cap() {
        let p = AddressSelectionPolicy::default();
        assert!(matches!(
            p.clone().with_precedence(ip("192.0.2.1"), 33, 50),
            Err(AioductError::InvalidConfig {
                field: "prefix_len",
                ..
            })
        ));
        assert!(matches!(
            p.clone().with_label(ip("2001:db8::1"), 129, 5),
            Err(AioductError::InvalidConfig {
                field: "prefix_len",
                ..
            })
        ));
        assert!(matches!(
            p.clone().with_ipv4_scope(Ipv4Addr::new(10, 0, 0, 0), 33, 2),
            Err(AioductError::InvalidConfig {
                field: "prefix_len",
                ..
            })
        ));
        assert!(matches!(
            p.clone().with_ipv4_scope(Ipv4Addr::new(10, 0, 0, 0), 8, 16),
            Err(AioductError::InvalidConfig { field: "scope", .. })
        ));

        // Fill precedence table to MAX_POLICY_RULES while leaving room in label table,
        // then verify `with_rule` fails atomically without mutating label table,
        // and updating an existing prefix at capacity still succeeds.
        // Build the bulk entries in O(N log N) and canonicalize once so full-cap
        // verification stays fast even under Miri.
        let fill_u32_table_to_cap = |rules: &mut Vec<PrefixU32Rule>, value: u32| {
            let mut idx = 1u32;
            while rules.len() < MAX_POLICY_RULES {
                let addr =
                    Ipv6Addr::new(0x2001, 0x0db8, (idx >> 16) as u16, idx as u16, 0, 0, 0, 0);
                rules.push(PrefixU32Rule {
                    prefix: Ipv6Prefix::from_ipv6_masked(addr, 64),
                    value,
                });
                idx += 1;
            }
            canonicalize_u32_rules(rules);
            assert_eq!(rules.len(), MAX_POLICY_RULES);
        };
        let mut full = AddressSelectionPolicy::default();
        fill_u32_table_to_cap(&mut full.precedence, 42);
        let overflow_prefix = ip("2001:db8:ffff:ffff::");
        let label_len_before = full.label.len();
        assert!(matches!(
            full.clone().with_rule(overflow_prefix, 64, 42, 99),
            Err(AioductError::InvalidConfig {
                field: "address_selection_policy",
                ..
            })
        ));
        assert_eq!(full.label.len(), label_len_before);
        // Updating an already-present prefix (`::1/128`) succeeds even at capacity.
        let updated = full.with_precedence(ip("::1"), 128, 77).unwrap();
        assert_eq!(updated.precedence(ip("::1")), 77);

        // `parse_gai_conf` with >= 1,024 distinct non-`/0` entries reserves 1 slot
        // for the mandatory `::/0` fallback sentinel so `with_precedence(::/0, ...)`
        // always succeeds instead of hitting the table cap. Parsing 1,030+ IPv6
        // text lines is pure stdlib string parsing and takes >100s under Miri, so
        // keep the full 1,030-line text stress check on native runs.
        if !cfg!(miri) {
            let mut big_gai = String::new();
            for i in 1..=1030u32 {
                big_gai.push_str(&format!(
                    "precedence 2001:db8:{:x}:{:x}::/64 55\n",
                    (i >> 8) & 0xff,
                    i & 0xff
                ));
            }
            let parsed_big = AddressSelectionPolicy::parse_gai_conf(&big_gai);
            assert_eq!(parsed_big.precedence.len(), MAX_POLICY_RULES);
            assert_eq!(
                parsed_big.precedence(ip("2001:db9::1")),
                DEFAULT_UNMATCHED_PRECEDENCE
            );
            let override_catchall = parsed_big
                .with_precedence(Ipv6Addr::UNSPECIFIED.into(), 0, 50)
                .expect("mandatory ::/0 sentinel must be present and updatable at capacity");
            assert_eq!(override_catchall.precedence(ip("2001:db9::1")), 50);
        }

        // Exercise `with_label` / `with_ipv4_scope` table caps, `with_rule` label-cap
        // atomicity, `scopev4` in-place replacement, and malformed `gai.conf` directives.
        let mut full_labels = AddressSelectionPolicy::default();
        fill_u32_table_to_cap(&mut full_labels.label, 7);
        let prec_len_before = full_labels.precedence.len();
        assert!(matches!(
            full_labels
                .clone()
                .with_label(ip("2001:db8:eeee:ffff::"), 64, 9),
            Err(AioductError::InvalidConfig {
                field: "address_selection_policy",
                ..
            })
        ));
        assert!(matches!(
            full_labels
                .clone()
                .with_rule(ip("2001:db8:eeee:ffff::"), 64, 42, 9),
            Err(AioductError::InvalidConfig {
                field: "address_selection_policy",
                ..
            })
        ));
        assert_eq!(full_labels.precedence.len(), prec_len_before);

        let mut full_scopev4 = AddressSelectionPolicy::default()
            .with_ipv4_scope(Ipv4Addr::new(10, 0, 0, 0), 8, scope::SITE_LOCAL)
            .unwrap()
            .with_ipv4_scope(Ipv4Addr::new(10, 0, 0, 0), 8, scope::ORG_LOCAL)
            .unwrap();
        assert_eq!(full_scopev4.scope(ip("10.1.2.3")), scope::ORG_LOCAL);
        let mut sidx = 1u32;
        while full_scopev4.scopev4.len() < MAX_POLICY_RULES {
            let v4 = Ipv4Addr::new(10, ((sidx >> 8) & 0xff) as u8, (sidx & 0xff) as u8, 0);
            full_scopev4.scopev4.push(ScopeV4Rule {
                prefix: Ipv4Prefix::from_ipv4_masked(v4, 24),
                scope: scope::SITE_LOCAL,
            });
            sidx += 1;
        }
        canonicalize_scopev4_rules(&mut full_scopev4.scopev4);
        assert_eq!(full_scopev4.scopev4.len(), MAX_POLICY_RULES);
        assert!(matches!(
            full_scopev4.with_ipv4_scope(Ipv4Addr::new(198, 51, 100, 0), 24, scope::LINK_LOCAL),
            Err(AioductError::InvalidConfig {
                field: "address_selection_policy",
                ..
            })
        ));

        // Malformed directives (wrong arity, non-numeric, invalid scopev4 IPv6 prefix < 96,
        // non-mapped IPv6 in scopev4, invalid reload) are safely ignored, while 1,024+
        // label & scopev4 lines still reserve their `/0` catch-all sentinels.
        let mut big_labels_scopes = String::from(
            "precedence\nprecedence ::1\nprecedence ::1/ 10\nprecedence ::1/128 10 extra\n\
             label\nlabel ::1\nlabel ::1/128 abc\nlabel ::1/128 1 extra\n\
             scopev4\nscopev4 10.0.0.0/8\nscopev4 ::ffff:10.0.0.0/64 2\nscopev4 2001:db8::/32 2\n\
             scopev4 10.0.0.0/8 99\nscopev4 10.0.0.0/8 2 extra\n\
             reload\nreload yes extra\nreload maybe\nunknown foo bar\n",
        );
        let gai_line_count = if cfg!(miri) { 8u32 } else { 1030u32 };
        for i in 1..=gai_line_count {
            big_labels_scopes.push_str(&format!(
                "label 2001:db8:{:x}:{:x}::/64 9\nscopev4 10.{}.{}.0/24 5\n",
                (i >> 8) & 0xff,
                i & 0xff,
                (i >> 8) & 0xff,
                i & 0xff
            ));
        }
        let parsed_big_ls = AddressSelectionPolicy::parse_gai_conf_detailed(&big_labels_scopes);
        assert!(!parsed_big_ls.reload);
        if cfg!(miri) {
            assert_eq!(parsed_big_ls.policy.label.len(), 9);
            assert_eq!(parsed_big_ls.policy.scopev4.len(), 9);
        } else {
            assert_eq!(parsed_big_ls.policy.label.len(), MAX_POLICY_RULES);
            assert_eq!(parsed_big_ls.policy.scopev4.len(), MAX_POLICY_RULES);
        }
        assert_eq!(
            parsed_big_ls.policy.label(ip("2001:db9::1")),
            DEFAULT_UNMATCHED_LABEL
        );
        assert_eq!(
            parsed_big_ls.policy.scope(ip("198.51.100.1")),
            scope::GLOBAL
        );
    }
}
