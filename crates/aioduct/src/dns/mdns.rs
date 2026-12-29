//! Pure Sans-IO Multicast DNS (RFC 6762) domain routing predicates,
//! local-link source-address validation, NSEC negative-response inspection, and
//! protocol constants.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero-I/O, deterministic, Miri-safe, and
//! portable across all targets including `wasm32-wasip2`.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use super::wire::{DnsClass, Message, Name, NsecRecord, Rdata, Record, RecordType};

/// IANA-assigned Multicast DNS UDP port (RFC 6762 §22).
//= references/rfc/rfc6762.txt#section-22
//# IANA has allocated the UDP port 5353 for the Multicast DNS protocol
//# described in this document [SN].
pub(crate) const DEFAULT_MDNS_PORT: u16 = 5353;

/// IANA-assigned IPv4 link-local Multicast DNS address (`224.0.0.251:5353`,
/// RFC 6762 §22).
//= references/rfc/rfc6762.txt#section-22
//# IANA has allocated the IPv4 link-local multicast address 224.0.0.251
//# for the use described in this document [MC4].
pub(crate) const MDNS_IPV4_ADDR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(
    Ipv4Addr::new(224, 0, 0, 251),
    DEFAULT_MDNS_PORT,
));

/// IANA-assigned IPv6 link-local Multicast DNS address (`[ff02::fb]:5353`,
/// RFC 6762 §22).
//= references/rfc/rfc6762.txt#section-22
//# IANA has allocated the IPv6 multicast address set FF0X::FB (where "X"
//# indicates any hexadecimal digit from '1' to 'F') for the use
//# described in this document [MC6].  Only address FF02::FB (link-local
//# scope) is currently in use by deployed software, but it is possible
//# that in the future implementers may experiment with Multicast DNS
//# using larger-scoped addresses, such as FF05::FB (site-local scope)
//# [RFC4291].
#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub(crate) const MDNS_IPV6_ADDR: SocketAddr = SocketAddr::V6(std::net::SocketAddrV6::new(
    Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 0x00FB),
    DEFAULT_MDNS_PORT,
    0,
    0,
));

/// Default per-attempt timeout for one-shot Multicast DNS queries (`1s`).
///
/// Paired with [`DEFAULT_MDNS_MAX_ATTEMPTS`] (`2`), this honors the RFC 6762
/// §5.2 `>= 1s` retransmission floor and yields a 2-second overall query window
/// matching RFC 6762 §5.1 ("two or three seconds").
pub(crate) const DEFAULT_MDNS_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);

/// Maximum query attempts per one-shot Multicast DNS exchange (`2`).
pub(crate) const DEFAULT_MDNS_MAX_ATTEMPTS: u8 = 2;

/// Upper bound on cached positive TTLs derived from one-shot (legacy unicast)
/// Multicast DNS responses (`10s`, RFC 6762 §6.7).
///
/// One-shot clients do not maintain a continuous port-5353 multicast listener
/// for cache-flush or goodbye (TTL=0) invalidations, so clamping positive TTLs
/// client-side prevents stale records even when a non-compliant responder
/// emits an uncapped TTL.
//= references/rfc/rfc6762.txt#section-6.7
//= type=implication
//= reason=one-shot queriers defensively cap received mDNS TTLs at 10 seconds to match RFC 6762 section 6.7 legacy unicast coherency bounds
//# The resource record TTL given in a legacy unicast response SHOULD NOT
//# be greater than ten seconds, even if the true TTL of the Multicast
//# DNS resource record is higher.
pub(crate) const MAX_MDNS_CACHE_TTL_SECS: u32 = 10;

/// Maximum Multicast DNS UDP datagram receive buffer capacity in octets
/// (RFC 6762 §17).
//= references/rfc/rfc6762.txt#section-17
//# Even when fragmentation is used, a Multicast DNS packet, including IP
//# and UDP headers, MUST NOT exceed 9000 bytes.
#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub(crate) const MDNS_MAX_RECV_BUF_LEN: usize = 9000;

/// IPv4 TTL and IPv6 hop limit applied to outbound Multicast DNS packets
/// (RFC 6762 §11).
///
/// `224.0.0.251` and `ff02::fb` are inherently link-local and never forwarded
/// by compliant routers; using `255` maintains compatibility with legacy
/// implementations that verify `IP TTL == 255` to confirm local-link origin.
#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub(crate) const MDNS_IP_TTL: u32 = 255;

/// Upper bound on distinct multicast egress interfaces targeted per one-shot
/// mDNS query so hosts with many virtual bridges cannot amplify fan-out
/// unboundedly.
pub(crate) const MAX_MDNS_INTERFACES: usize = 64;

/// Return `true` if `name` is `local.` or any subdomain thereof (`*.local.`),
/// matching ASCII case-insensitively on wire labels (RFC 6762 §3).
pub(crate) fn is_dot_local(name: &Name) -> bool {
    name.labels()
        .last()
        .is_some_and(|label| label.eq_ignore_ascii_case(b"local"))
}

/// Return `true` if `name` falls within any IANA-reserved RFC 6762 link-local
/// Multicast DNS domain (RFC 6762 §§3, 4, 22):
/// - `.local.`
/// - `254.169.in-addr.arpa.`
/// - `8.e.f.ip6.arpa.`, `9.e.f.ip6.arpa.`, `a.e.f.ip6.arpa.`, `b.e.f.ip6.arpa.`
pub(crate) fn is_mdns_name(name: &Name) -> bool {
    if is_dot_local(name) {
        return true;
    }

    let label_count = name.label_count();
    if label_count >= 4 && suffix_matches(name, label_count, &[b"254", b"169", b"in-addr", b"arpa"])
    {
        return true;
    }
    //= references/rfc/rfc6762.txt#section-4
    //# Likewise, any DNS query for a name within the reverse mapping domains
    //# for IPv6 link-local addresses ("8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.",
    //# "a.e.f.ip6.arpa.", and "b.e.f.ip6.arpa.") MUST be sent to the mDNS
    //# IPv6 link-local multicast address FF02::FB or the mDNS IPv4 link-local
    //# multicast address 224.0.0.251.
    if label_count >= 5 {
        let mut tail = name.labels().skip(label_count - 5);
        if let (Some(l0), Some(l1), Some(l2), Some(l3), Some(l4)) = (
            tail.next(),
            tail.next(),
            tail.next(),
            tail.next(),
            tail.next(),
        ) {
            let nibble_ok = matches!(l0, b"8" | b"9" | b"a" | b"A" | b"b" | b"B");
            if nibble_ok
                && l1.eq_ignore_ascii_case(b"e")
                && l2.eq_ignore_ascii_case(b"f")
                && l3.eq_ignore_ascii_case(b"ip6")
                && l4.eq_ignore_ascii_case(b"arpa")
            {
                return true;
            }
        }
    }
    false
}

fn suffix_matches(name: &Name, label_count: usize, suffix: &[&[u8]]) -> bool {
    if label_count < suffix.len() {
        return false;
    }
    name.labels()
        .skip(label_count - suffix.len())
        .zip(suffix.iter())
        .all(|(actual, expected)| actual.eq_ignore_ascii_case(expected))
}

/// Extract the IPv6 `scope_id` from `addr`, returning `0` for IPv4 addresses.
pub(crate) const fn socket_addr_scope_id(addr: SocketAddr) -> u32 {
    match addr {
        SocketAddr::V6(v6) => v6.scope_id(),
        SocketAddr::V4(_) => 0,
    }
}

/// Return `true` if `ip` is an IPv6 unicast link-local address (`fe80::/10`,
/// RFC 4291 §2.5.6).
pub(crate) const fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xFFC0) == 0xFE80
}

/// Convert a contiguous IPv4 subnet mask (for example `255.255.255.0`) into its
/// prefix length (`1..=32`), returning `None` for all-zero or non-contiguous
/// masks.
pub(crate) const fn contiguous_v4_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from_be_bytes(mask.octets());
    let ones = bits.leading_ones();
    if ones == 0 {
        return None;
    }
    let expected = if ones >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - ones)
    };
    if bits == expected {
        Some(ones as u8)
    } else {
        None
    }
}

/// Convert a contiguous IPv6 subnet mask into its prefix length (`1..=128`),
/// returning `None` for all-zero or non-contiguous masks.
pub(crate) const fn contiguous_v6_prefix_len(mask: Ipv6Addr) -> Option<u8> {
    let bits = u128::from_be_bytes(mask.octets());
    let ones = bits.leading_ones();
    if ones == 0 {
        return None;
    }
    let expected = if ones >= 128 {
        u128::MAX
    } else {
        !0u128 << (128 - ones)
    };
    if bits == expected {
        Some(ones as u8)
    } else {
        None
    }
}

/// Return `true` if `source` lies on the IPv4 subnet `(network, prefix_len)`
/// using the RFC 6762 §11 bitwise `(I & M) == (P & M)` test.
///
/// Rejects invalid prefix lengths (`0` or `> 32`) so a malformed `/0` mask can
/// never widen local-link acceptance to the entire internet.
pub(crate) const fn ipv4_in_subnet(source: Ipv4Addr, network: Ipv4Addr, prefix_len: u8) -> bool {
    if prefix_len == 0 || prefix_len > 32 {
        return false;
    }
    let mask = if prefix_len == 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix_len)
    };
    let s = u32::from_be_bytes(source.octets());
    let n = u32::from_be_bytes(network.octets());
    (s & mask) == (n & mask)
}

/// Return `true` if `source` matches the on-link IPv6 prefix
/// `(prefix, prefix_len)` in its top `prefix_len` bits (RFC 6762 §11).
///
/// Rejects invalid prefix lengths (`0` or `> 128`).
pub(crate) const fn ipv6_in_prefix(source: Ipv6Addr, prefix: Ipv6Addr, prefix_len: u8) -> bool {
    if prefix_len == 0 || prefix_len > 128 {
        return false;
    }
    let mask = if prefix_len == 128 {
        u128::MAX
    } else {
        !0u128 << (128 - prefix_len)
    };
    let s = u128::from_be_bytes(source.octets());
    let p = u128::from_be_bytes(prefix.octets());
    (s & mask) == (p & mask)
}

/// Source-address validation mode for inbound Multicast DNS responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MdnsSourceScope {
    /// Production link-local multicast queries (`224.0.0.251:5353` /
    /// `[ff02::fb]:5353`): accept only local-link peers per RFC 6762 §11.
    LocalLink,
    /// Deterministic loopback test peer: accept only loopback senders.
    Loopback,
}

/// Active non-loopback multicast-capable IPv4 interface address and subnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Ipv4Subnet {
    pub(crate) addr: Ipv4Addr,
    pub(crate) prefix_len: u8,
    /// Platform IPv4 interface index used to deduplicate multi-IP egress sends.
    pub(crate) if_index: u32,
    /// Corresponding IPv6 interface index (`sin6_scope_id`) on the same
    /// physical/logical adapter (`0` if IPv6 is disabled on this adapter).
    ///
    /// Equals `if_index` on Unix; populated from `Ipv6IfIndex` (distinct from
    /// IPv4 `IfIndex`) on Windows so IPv4 mDNS replies carrying `fe80::` `AAAA`
    /// records never stamp an IPv4 index into an IPv6 zone ID.
    pub(crate) ipv6_scope_id: u32,
}

/// Active non-loopback multicast-capable IPv6 interface address and on-link
/// prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Ipv6Prefix {
    pub(crate) addr: Ipv6Addr,
    pub(crate) prefix_len: u8,
    pub(crate) if_index: u32,
}

/// Point-in-time snapshot of active multicast-capable local interfaces and
/// on-link subnets used for RFC 6762 §14 multi-interface egress and RFC 6762
/// §11 unicast-response source-address validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct MdnsInterfaceSnapshot {
    pub(crate) ipv4: Vec<Ipv4Subnet>,
    pub(crate) ipv6: Vec<Ipv6Prefix>,
}

impl MdnsInterfaceSnapshot {
    /// Return deduplicated IPv4 interface addresses for `IP_MULTICAST_IF`
    /// transmission (capped at [`MAX_MDNS_INTERFACES`]).
    ///
    /// When an interface holds both a `169.254.0.0/16` link-local IPv4 address
    /// and a routable LAN address on the same `if_index`, prefers the
    /// non-link-local address so RFC 6762 §11 responders on the LAN subnet can
    /// reply cleanly via legacy unicast instead of falling back to port-5353
    /// multicast.
    #[cfg(any(test, all(feature = "dns", not(target_arch = "wasm32"))))]
    pub(crate) fn ipv4_egress_addrs(&self) -> Vec<Ipv4Addr> {
        let mut out: Vec<Ipv4Addr> = Vec::new();
        let mut slot_if_indices: Vec<u32> = Vec::new();
        for sub in &self.ipv4 {
            if sub.addr.is_unspecified() || sub.addr.is_loopback() || sub.addr.is_multicast() {
                continue;
            }
            // Send once per physical/logical interface when `if_index != 0` to
            // avoid duplicate multicast frames on multi-IP interfaces, while
            // upgrading an earlier `169.254/16` entry to a non-link-local LAN
            // address on the same interface when available.
            if sub.if_index != 0 {
                if let Some(pos) = slot_if_indices.iter().position(|&idx| idx == sub.if_index) {
                    if out[pos].is_link_local() && !sub.addr.is_link_local() {
                        out[pos] = sub.addr;
                    }
                    continue;
                }
            } else if out.contains(&sub.addr) {
                continue;
            }
            if out.len() >= MAX_MDNS_INTERFACES {
                continue;
            }
            out.push(sub.addr);
            slot_if_indices.push(sub.if_index);
        }
        out
    }

    /// Return deduplicated non-zero IPv6 interface indices for
    /// `IPV6_MULTICAST_IF` transmission (capped at [`MAX_MDNS_INTERFACES`]).
    #[cfg(any(test, all(feature = "dns", not(target_arch = "wasm32"))))]
    pub(crate) fn ipv6_egress_if_indices(&self) -> Vec<u32> {
        let mut out = Vec::new();
        for prefix in &self.ipv6 {
            if prefix.if_index == 0 || out.contains(&prefix.if_index) {
                continue;
            }
            out.push(prefix.if_index);
            if out.len() >= MAX_MDNS_INTERFACES {
                break;
            }
        }
        out
    }

    /// Verify whether unicast response sender `source` originates from the
    /// local link per RFC 6762 §11.
    ///
    /// - Always rejects unspecified (`0.0.0.0`, `::`) and multicast addresses.
    /// - Under [`MdnsSourceScope::Loopback`], accepts loopback senders
    ///   (`127.0.0.0/8`, `::1`) only.
    /// - Under [`MdnsSourceScope::LocalLink`]:
    ///   - IPv4 senders MUST match `(I & M) == (P & M)` against at least one
    ///     configured local interface subnet in [`Self::ipv4`].
    ///   - IPv6 senders require at least one active multicast-capable IPv6
    ///     interface in [`Self::ipv6`] and MUST either lie in `fe80::/10` or
    ///     match an on-link IPv6 prefix in [`Self::ipv6`]. When `source`
    ///     carries a non-zero kernel `scope_id`, that `scope_id` MUST match an
    ///     allowed [`Ipv6Prefix::if_index`] (fail-closed; entries with
    ///     `if_index == 0` never match a non-zero `scope_id`).
    pub(crate) fn is_source_on_local_link(
        &self,
        source: SocketAddr,
        scope: MdnsSourceScope,
    ) -> bool {
        //= references/rfc/rfc6762.txt#section-11
        //# A host sending Multicast DNS queries to a link-local destination
        //# address (including the 224.0.0.251 and FF02::FB link-local multicast
        //# addresses) MUST only accept responses to that query that originate
        //# from the local link, and silently discard any other response packets.
        let ip = source.ip();
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        if scope == MdnsSourceScope::Loopback {
            return ip.is_loopback();
        }
        match source {
            SocketAddr::V4(v4) => {
                let addr = *v4.ip();
                if addr.is_loopback() {
                    return false;
                }
                self.ipv4
                    .iter()
                    .any(|sub| ipv4_in_subnet(addr, sub.addr, sub.prefix_len))
            }
            SocketAddr::V6(v6) => {
                let addr = *v6.ip();
                if addr.is_loopback() || addr.to_ipv4_mapped().is_some() || self.ipv6.is_empty() {
                    return false;
                }
                let scope_id = v6.scope_id();
                if is_ipv6_link_local(addr) {
                    return if scope_id != 0 {
                        self.ipv6.iter().any(|p| p.if_index == scope_id)
                    } else {
                        true
                    };
                }
                self.ipv6.iter().any(|prefix| {
                    ipv6_in_prefix(addr, prefix.addr, prefix.prefix_len)
                        && (scope_id == 0 || prefix.if_index == scope_id)
                })
            }
        }
    }

    /// Infer an unambiguous interface `scope_id` for IPv6 link-local (`fe80::`)
    /// `AAAA` records carried in an mDNS response from `source`.
    ///
    /// - When `source` is an IPv6 address with a non-zero kernel `scope_id`,
    ///   returns it only if it matches an allowed [`Ipv6Prefix::if_index`] in
    ///   [`Self::ipv6`] (fail-closed).
    /// - When `source` is an unscoped IPv6 link-local address (`fe80::/10` with
    ///   `scope_id == 0`), returns a non-zero interface index only when every
    ///   entry in [`Self::ipv6`] shares the same single non-zero `if_index`.
    /// - Otherwise (e.g. a dual-stack responder answering `AAAA fe80::...`
    ///   over IPv4, or an IPv6 responder replying from its global/ULA address
    ///   per RFC 6762 §6.2), checks whether `source.ip()` matches a **unique**
    ///   non-zero interface index in [`Self::ipv4`] or [`Self::ipv6`]. Returns
    ///   `0` if no interface matches or if multiple interfaces share an
    ///   overlapping subnet (ambiguous).
    pub(crate) fn infer_scope_id(&self, source: SocketAddr) -> u32 {
        match source {
            SocketAddr::V6(v6) if v6.scope_id() != 0 => {
                let scope_id = v6.scope_id();
                if self.ipv6.iter().any(|p| p.if_index == scope_id) {
                    scope_id
                } else {
                    0
                }
            }
            SocketAddr::V4(v4) => {
                let mut found: Option<u32> = None;
                for sub in &self.ipv4 {
                    if !ipv4_in_subnet(*v4.ip(), sub.addr, sub.prefix_len) {
                        continue;
                    }
                    // If ANY matching adapter lacks a valid IPv6 scope ID,
                    // we cannot unambiguously stamp another adapter's zone ID.
                    if sub.ipv6_scope_id == 0 {
                        return 0;
                    }
                    match found {
                        None => found = Some(sub.ipv6_scope_id),
                        Some(existing) if existing == sub.ipv6_scope_id => {}
                        Some(_) => return 0,
                    }
                }
                found.unwrap_or(0)
            }
            SocketAddr::V6(v6) if is_ipv6_link_local(*v6.ip()) => {
                // `fe80::/10` is link-local on every active IPv6 interface
                // regardless of stored prefix length (`/64` vs `/128`), so an
                // unscoped `fe80::` sender is unambiguous only when the
                // snapshot contains a single non-zero IPv6 interface index.
                let mut found: Option<u32> = None;
                for prefix in &self.ipv6 {
                    if prefix.if_index == 0 {
                        return 0;
                    }
                    match found {
                        None => found = Some(prefix.if_index),
                        Some(existing) if existing == prefix.if_index => {}
                        Some(_) => return 0,
                    }
                }
                found.unwrap_or(0)
            }
            SocketAddr::V6(v6) => {
                let mut found: Option<u32> = None;
                for prefix in &self.ipv6 {
                    if !ipv6_in_prefix(*v6.ip(), prefix.addr, prefix.prefix_len) {
                        continue;
                    }
                    if prefix.if_index == 0 {
                        return 0;
                    }
                    match found {
                        None => found = Some(prefix.if_index),
                        Some(existing) if existing == prefix.if_index => {}
                        Some(_) => return 0,
                    }
                }
                found.unwrap_or(0)
            }
        }
    }
}

/// DNS message sections scanned for synthesized RFC 6762 §6.1 `NSEC` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NsecSections {
    /// Answer and Authority sections only (RFC 6762 §6.1 negative proofs).
    AnswerAndAuthority,
    /// Answer, Authority, and Additional sections (RFC 6762 §6.1 / §6.2
    /// contradiction checks).
    All,
}

/// Iterate over valid RFC 6762 §6.1 synthesized Multicast DNS `NSEC` records
/// at `(owner, IN)` in `message` (ignoring conventional DNSSEC `NSEC` records
/// whose `NSEC` bit is set and malformed bitmaps containing only RFC 4034
/// §4.1.2 / RFC 6895 §3.1 pseudo-types).
fn synthesized_mdns_nsec_records<'a>(
    message: &'a Message,
    owner: &'a Name,
    sections: NsecSections,
) -> impl Iterator<Item = (&'a Record, &'a NsecRecord)> {
    let additionals: &[Record] = match sections {
        NsecSections::AnswerAndAuthority => &[],
        NsecSections::All => &message.additionals,
    };
    message
        .answers
        .iter()
        .chain(message.authorities.iter())
        .chain(additionals.iter())
        .filter_map(move |record| {
            if record.class != DnsClass::In || !record.name.eq_ignore_ascii_case(owner) {
                return None;
            }
            let Rdata::Nsec(nsec) = &record.rdata else {
                return None;
            };
            if !nsec.has_any_non_pseudo_type() || nsec.contains_type(RecordType::Nsec) {
                return None;
            }
            Some((record, nsec))
        })
}

/// Inspect `message` for a valid RFC 6762 §6.1 synthesized Multicast DNS
/// `NSEC` negative assertion proving that `qname` has neither `qtype` nor
/// `CNAME` in class `IN`, returning the clamped negative-cache TTL in seconds
/// (`<= MAX_MDNS_CACHE_TTL_SECS`) when proven.
///
/// Checks both Answer and Authority sections (compliant mDNS responders place
/// NSEC negative assertions in Answer, while some implementations place them
/// in Authority). Enforces RFC 6762 §6.1's distinguishing rule that
/// synthesized mDNS NSEC records MUST NOT have the `NSEC` bit itself set in
/// the Type Bit Map.
pub(crate) fn mdns_nsec_negative_proof_ttl(
    message: &Message,
    qname: &Name,
    qtype: RecordType,
) -> Option<u32> {
    if qtype == RecordType::Any {
        return None;
    }

    //= references/rfc/rfc6762.txt#section-6.1
    //# To help differentiate these synthesized NSEC records (generated
    //# programmatically on-the-fly) from conventional Unicast DNS NSEC
    //# records (which actually exist in a signed DNS zone), the synthesized
    //# Multicast DNS NSEC records MUST NOT have the NSEC bit set in the Type
    //# Bit Map, whereas conventional Unicast DNS NSEC records do have the
    //# NSEC bit set.
    let mut min_ttl: Option<u32> = None;
    for (record, nsec) in
        synthesized_mdns_nsec_records(message, qname, NsecSections::AnswerAndAuthority)
    {
        // RFC 4034 §4.1.2 forbids emitting empty window blocks and RFC 6762
        // §6.1 requires responders with RR types > 255 to use full multi-window
        // NSEC bitmaps, so absence from `nsec` proves non-existence for all
        // RR types including > 255. If ANY synthesized NSEC for `(qname, IN)`
        // asserts `qtype` or `CNAME` exists, reject the contradictory packet.
        if nsec.contains_type(qtype) || nsec.contains_type(RecordType::Cname) {
            return None;
        }
        let clamped = record.ttl().min(MAX_MDNS_CACHE_TTL_SECS);
        min_ttl = Some(min_ttl.map_or(clamped, |prev| prev.min(clamped)));
    }
    min_ttl
}

/// Return `true` if `message` carries a valid RFC 6762 §6.1 synthesized
/// Multicast DNS `NSEC` negative assertion proving that `qname` has neither
/// `qtype` nor `CNAME` in class `IN`.
pub(crate) fn has_mdns_nsec_negative_proof(
    message: &Message,
    qname: &Name,
    qtype: RecordType,
) -> bool {
    mdns_nsec_negative_proof_ttl(message, qname, qtype).is_some()
}

/// Return `true` if `message` carries an RFC 6762 §6.1 / §6.2 synthesized
/// Multicast DNS `NSEC` record at `(owner, IN)` (in Answer, Authority, or
/// Additional sections) that contradicts a positive `answered_type` record at
/// `owner` by omitting `answered_type` from its Type Bit Map.
pub(crate) fn mdns_nsec_contradicts_answer(
    message: &Message,
    owner: &Name,
    answered_type: RecordType,
) -> bool {
    if matches!(
        answered_type,
        RecordType::Any | RecordType::Nsec | RecordType::Opt
    ) {
        return false;
    }
    synthesized_mdns_nsec_records(message, owner, NsecSections::All)
        .any(|(_, nsec)| !nsec.contains_type(answered_type))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::dns::wire::Header;

    #[test]
    fn mdns_domain_predicates_match_exact_rfc6762_special_use_zones() {
        //= references/rfc/rfc6762.txt#section-3
        //= type=test
        //# Any DNS query for a name ending with ".local." MUST be sent to the
        //# mDNS IPv4 link-local multicast address 224.0.0.251 (or its IPv6
        //# equivalent FF02::FB).
        //
        //= references/rfc/rfc6762.txt#section-4
        //= type=test
        //# Any DNS query for a name ending with "254.169.in-addr.arpa." MUST
        //# be sent to the mDNS IPv4 link-local multicast address 224.0.0.251
        //# or the mDNS IPv6 multicast address FF02::FB.
        //
        //= references/rfc/rfc6762.txt#section-4
        //= type=test
        //# Likewise, any DNS query for a name within the reverse mapping domains
        //# for IPv6 link-local addresses ("8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.",
        //# "a.e.f.ip6.arpa.", and "b.e.f.ip6.arpa.") MUST be sent to the mDNS
        //# IPv6 link-local multicast address FF02::FB or the mDNS IPv4 link-local
        //# multicast address 224.0.0.251.
        for name in [
            "local.",
            "printer.local.",
            "PRINTER.LOCAL.",
            "_http._tcp.local.",
            "sub.svc.cluster.local.",
            "254.169.in-addr.arpa.",
            "10.1.254.169.IN-ADDR.ARPA.",
            "8.e.f.ip6.arpa.",
            "9.e.f.ip6.arpa.",
            "a.e.f.ip6.arpa.",
            "b.e.f.ip6.arpa.",
            "1.0.0.0.B.E.F.IP6.ARPA.",
        ] {
            let parsed = Name::from_ascii(name).unwrap();
            assert!(is_mdns_name(&parsed), "expected mDNS domain: {name}");
        }

        for name in [
            ".",
            "example.com.",
            "notlocal.",
            "local.example.com.",
            "localhost.",
            "1.168.192.in-addr.arpa.",
            "253.169.in-addr.arpa.",
            "c.e.f.ip6.arpa.",
            "7.e.f.ip6.arpa.",
            "8.d.f.ip6.arpa.",
            "e.f.ip6.arpa.",
        ] {
            let parsed = Name::from_ascii(name).unwrap();
            assert!(!is_mdns_name(&parsed), "unexpected mDNS domain: {name}");
        }
    }

    #[test]
    fn contiguous_mask_prefix_lengths_validate_strictly() {
        assert_eq!(
            contiguous_v4_prefix_len(Ipv4Addr::new(255, 255, 255, 0)),
            Some(24)
        );
        assert_eq!(
            contiguous_v4_prefix_len(Ipv4Addr::new(255, 255, 0, 0)),
            Some(16)
        );
        assert_eq!(
            contiguous_v4_prefix_len(Ipv4Addr::new(255, 255, 255, 255)),
            Some(32)
        );
        assert_eq!(contiguous_v4_prefix_len(Ipv4Addr::new(0, 0, 0, 0)), None);
        assert_eq!(
            contiguous_v4_prefix_len(Ipv4Addr::new(255, 0, 255, 0)),
            None
        );

        assert_eq!(
            contiguous_v6_prefix_len("ffff:ffff:ffff:ffff::".parse().unwrap()),
            Some(64)
        );
        assert_eq!(
            contiguous_v6_prefix_len("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()),
            Some(128)
        );
        assert_eq!(contiguous_v6_prefix_len(Ipv6Addr::UNSPECIFIED), None);
        assert_eq!(
            contiguous_v6_prefix_len("ffff:0:ffff::".parse().unwrap()),
            None
        );
    }

    #[test]
    fn local_link_source_check_enforces_rfc6762_section_11() {
        //= references/rfc/rfc6762.txt#section-11
        //= type=test
        //# A host sending Multicast DNS queries to a link-local destination
        //# address (including the 224.0.0.251 and FF02::FB link-local multicast
        //# addresses) MUST only accept responses to that query that originate
        //# from the local link, and silently discard any other response packets.
        let snapshot = MdnsInterfaceSnapshot {
            ipv4: vec![
                Ipv4Subnet {
                    addr: Ipv4Addr::new(192, 168, 1, 10),
                    prefix_len: 24,
                    if_index: 2,
                    ipv6_scope_id: 22,
                },
                Ipv4Subnet {
                    addr: Ipv4Addr::new(10, 0, 5, 1),
                    prefix_len: 16,
                    if_index: 3,
                    ipv6_scope_id: 0, // IPv6 disabled on this adapter
                },
            ],
            ipv6: vec![Ipv6Prefix {
                addr: "2001:db8:abcd::1".parse().unwrap(),
                prefix_len: 64,
                if_index: 22,
            }],
        };

        // On-link IPv4 and IPv6 sources accepted (including `fe80::` on allowed
        // `if_index == 22` or unspecified kernel `scope_id == 0`).
        let v4_addr = |ip: Ipv4Addr| SocketAddr::new(IpAddr::V4(ip), 5353);
        let v6_addr = |ip: &str, scope: u32| {
            SocketAddr::V6(std::net::SocketAddrV6::new(
                ip.parse().unwrap(),
                5353,
                0,
                scope,
            ))
        };
        assert!(snapshot.is_source_on_local_link(
            v4_addr(Ipv4Addr::new(192, 168, 1, 99)),
            MdnsSourceScope::LocalLink
        ));
        assert!(snapshot.is_source_on_local_link(
            v4_addr(Ipv4Addr::new(10, 0, 99, 7)),
            MdnsSourceScope::LocalLink
        ));
        assert!(
            snapshot.is_source_on_local_link(v6_addr("fe80::1234", 22), MdnsSourceScope::LocalLink)
        );
        assert!(
            snapshot.is_source_on_local_link(v6_addr("fe80::1234", 0), MdnsSourceScope::LocalLink)
        );
        assert!(
            snapshot.is_source_on_local_link(
                v6_addr("2001:db8:abcd::99", 0),
                MdnsSourceScope::LocalLink
            )
        );

        // Link-local `fe80::` arriving on an excluded VPN/tunnel `scope_id`
        // (12 != 22), or when no active multicast IPv6 interface exists, MUST
        // be rejected (RFC 6762 §11).
        assert!(
            !snapshot.is_source_on_local_link(
                v6_addr("fe80::dead:beef", 12),
                MdnsSourceScope::LocalLink
            )
        );
        let v4_only_snapshot = MdnsInterfaceSnapshot {
            ipv4: snapshot.ipv4.clone(),
            ipv6: Vec::new(),
        };
        assert!(
            !v4_only_snapshot
                .is_source_on_local_link(v6_addr("fe80::1234", 0), MdnsSourceScope::LocalLink)
        );

        // Off-link, unspecified, multicast, loopback, and IPv4-mapped sources rejected.
        assert!(!snapshot.is_source_on_local_link(
            v4_addr(Ipv4Addr::new(192, 168, 2, 1)),
            MdnsSourceScope::LocalLink
        ));
        assert!(!snapshot.is_source_on_local_link(
            v4_addr(Ipv4Addr::new(8, 8, 8, 8)),
            MdnsSourceScope::LocalLink
        ));
        assert!(
            !snapshot.is_source_on_local_link(
                v4_addr(Ipv4Addr::UNSPECIFIED),
                MdnsSourceScope::LocalLink
            )
        );
        assert!(
            !snapshot
                .is_source_on_local_link(v4_addr(Ipv4Addr::LOCALHOST), MdnsSourceScope::LocalLink)
        );
        assert!(!snapshot.is_source_on_local_link(
            v4_addr(Ipv4Addr::new(224, 0, 0, 251)),
            MdnsSourceScope::LocalLink
        ));
        assert!(
            !snapshot.is_source_on_local_link(
                v6_addr("2001:db8:beef::1", 0),
                MdnsSourceScope::LocalLink
            )
        );
        assert!(!snapshot.is_source_on_local_link(v6_addr("::1", 0), MdnsSourceScope::LocalLink));
        assert!(!snapshot.is_source_on_local_link(
            v6_addr("::ffff:192.168.1.99", 0),
            MdnsSourceScope::LocalLink
        ));

        // Scope ID inference returns `scope_id` only for allowed interfaces,
        // resolves unambiguous IPv4 & global IPv6 subnets, and returns 0 on
        // excluded or ambiguous multi-interface subnet overlaps.
        assert_eq!(snapshot.infer_scope_id(v6_addr("fe80::1", 22)), 22);
        assert_eq!(snapshot.infer_scope_id(v6_addr("fe80::1", 9)), 0);
        // Unscoped `fe80::` infers the unique IPv6 interface index when only
        // one non-zero interface exists.
        assert_eq!(snapshot.infer_scope_id(v6_addr("fe80::1", 0)), 22);
        // Zero `if_index` entries MUST fail closed for non-zero incoming
        // `scope_id` in both `is_source_on_local_link` and `infer_scope_id`.
        let zero_idx_v6 = MdnsInterfaceSnapshot {
            ipv4: Vec::new(),
            ipv6: vec![
                Ipv6Prefix {
                    addr: "fe80::1".parse().unwrap(),
                    prefix_len: 64,
                    if_index: 0,
                },
                Ipv6Prefix {
                    addr: "2001:db8:abcd::1".parse().unwrap(),
                    prefix_len: 64,
                    if_index: 0,
                },
            ],
        };
        assert!(
            !zero_idx_v6
                .is_source_on_local_link(v6_addr("fe80::1234", 12), MdnsSourceScope::LocalLink)
        );
        assert!(
            !zero_idx_v6.is_source_on_local_link(
                v6_addr("2001:db8:abcd::99", 12),
                MdnsSourceScope::LocalLink
            )
        );
        assert_eq!(zero_idx_v6.infer_scope_id(v6_addr("fe80::1234", 12)), 0);
        assert_eq!(zero_idx_v6.infer_scope_id(v6_addr("fe80::1234", 0)), 0);
        // Multi-interface unscoped `fe80::` MUST return 0 even when one
        // interface has a `/64` prefix and another has a `/128` prefix.
        let multi_v6 = MdnsInterfaceSnapshot {
            ipv4: Vec::new(),
            ipv6: vec![
                Ipv6Prefix {
                    addr: "fe80::1".parse().unwrap(),
                    prefix_len: 64,
                    if_index: 22,
                },
                Ipv6Prefix {
                    addr: "fe80::2".parse().unwrap(),
                    prefix_len: 128,
                    if_index: 33,
                },
            ],
        };
        assert_eq!(multi_v6.infer_scope_id(v6_addr("fe80::99", 0)), 0);
        assert_eq!(
            snapshot.infer_scope_id("192.168.1.99:5353".parse().unwrap()),
            22
        );
        // Adapter with `ipv6_scope_id == 0` must NOT stamp IPv4 `if_index` (3)
        // into an IPv6 zone ID.
        assert_eq!(
            snapshot.infer_scope_id("10.0.5.99:5353".parse().unwrap()),
            0
        );
        assert_eq!(
            snapshot.infer_scope_id("[2001:db8:abcd::99]:5353".parse().unwrap()),
            22
        );
        assert_eq!(snapshot.infer_scope_id("8.8.8.8:5353".parse().unwrap()), 0);
        let mut ambiguous = snapshot.clone();
        ambiguous.ipv4.push(Ipv4Subnet {
            addr: Ipv4Addr::new(192, 168, 1, 20),
            prefix_len: 24,
            if_index: 5,
            ipv6_scope_id: 55,
        });
        assert_eq!(
            ambiguous.infer_scope_id("192.168.1.99:5353".parse().unwrap()),
            0
        );
        // Overlapping adapter with `ipv6_scope_id == 0` must also force 0
        // instead of stamping the sibling adapter's zone ID.
        let mut ambiguous_zero = snapshot.clone();
        ambiguous_zero.ipv4.push(Ipv4Subnet {
            addr: Ipv4Addr::new(192, 168, 1, 30),
            prefix_len: 24,
            if_index: 6,
            ipv6_scope_id: 0,
        });
        assert_eq!(
            ambiguous_zero.infer_scope_id("192.168.1.99:5353".parse().unwrap()),
            0
        );

        // Malformed /0 prefix never widens acceptance.
        let bad = MdnsInterfaceSnapshot {
            ipv4: vec![Ipv4Subnet {
                addr: Ipv4Addr::new(192, 168, 1, 10),
                prefix_len: 0,
                if_index: 2,
                ipv6_scope_id: 2,
            }],
            ipv6: vec![Ipv6Prefix {
                addr: "2001:db8::1".parse().unwrap(),
                prefix_len: 0,
                if_index: 2,
            }],
        };
        assert!(!bad.is_source_on_local_link(
            v4_addr(Ipv4Addr::new(8, 8, 8, 8)),
            MdnsSourceScope::LocalLink
        ));
        assert!(
            !bad.is_source_on_local_link(
                v6_addr("2001:db8:9999::1", 0),
                MdnsSourceScope::LocalLink
            )
        );

        // Loopback test target accepts loopback only.
        assert!(
            snapshot
                .is_source_on_local_link(v4_addr(Ipv4Addr::LOCALHOST), MdnsSourceScope::Loopback)
        );
        assert!(snapshot.is_source_on_local_link(v6_addr("::1", 0), MdnsSourceScope::Loopback));
        assert!(!snapshot.is_source_on_local_link(
            v4_addr(Ipv4Addr::new(192, 168, 1, 99)),
            MdnsSourceScope::Loopback
        ));
    }

    #[test]
    fn egress_helpers_deduplicate_interfaces_and_respect_cap() {
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        // When an interface lists `169.254/16` before a routable LAN IPv4
        // address on the same `if_index`, prefer the non-link-local address.
        ipv4.push(Ipv4Subnet {
            addr: Ipv4Addr::new(169, 254, 12, 34),
            prefix_len: 16,
            if_index: 2,
            ipv6_scope_id: 2,
        });
        ipv4.push(Ipv4Subnet {
            addr: Ipv4Addr::new(192, 168, 1, 10),
            prefix_len: 24,
            if_index: 2,
            ipv6_scope_id: 2,
        });
        ipv4.push(Ipv4Subnet {
            addr: Ipv4Addr::new(192, 168, 1, 11),
            prefix_len: 24,
            if_index: 2,
            ipv6_scope_id: 2,
        });
        for i in 0..80u32 {
            ipv4.push(Ipv4Subnet {
                addr: Ipv4Addr::new(10, 0, (i / 255) as u8, (i % 255 + 1) as u8),
                prefix_len: 24,
                if_index: i + 10,
                ipv6_scope_id: i + 10,
            });
            ipv6.push(Ipv6Prefix {
                addr: "fe80::1".parse().unwrap(),
                prefix_len: 64,
                if_index: i + 10,
            });
        }
        // Zero if_index on IPv6 must be ignored.
        ipv6.push(Ipv6Prefix {
            addr: "fe80::2".parse().unwrap(),
            prefix_len: 64,
            if_index: 0,
        });
        let snapshot = MdnsInterfaceSnapshot { ipv4, ipv6 };
        let v4_addrs = snapshot.ipv4_egress_addrs();
        assert_eq!(v4_addrs.len(), MAX_MDNS_INTERFACES);
        assert_eq!(v4_addrs[0], Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(v4_addrs[1], Ipv4Addr::new(10, 0, 0, 1));
        let v6_indices = snapshot.ipv6_egress_if_indices();
        assert_eq!(v6_indices.len(), MAX_MDNS_INTERFACES);
        assert!(!v6_indices.contains(&0));
    }

    #[test]
    fn mdns_nsec_negative_proof_validates_rfc6762_section_6_1() {
        //= references/rfc/rfc6762.txt#section-6.1
        //= type=test
        //# To help differentiate these synthesized NSEC records (generated
        //# programmatically on-the-fly) from conventional Unicast DNS NSEC
        //# records (which actually exist in a signed DNS zone), the synthesized
        //# Multicast DNS NSEC records MUST NOT have the NSEC bit set in the Type
        //# Bit Map, whereas conventional Unicast DNS NSEC records do have the
        //# NSEC bit set.
        let name = Name::from_ascii("printer.local.").unwrap();
        let make_msg = |types: &[RecordType]| Message {
            header: Header::new_query(1),
            questions: Vec::new(),
            answers: vec![Record::new(
                name.clone(),
                DnsClass::In,
                10,
                Rdata::Nsec(NsecRecord::from_types(name.clone(), types)),
            )],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        };

        // Synthesized mDNS NSEC asserting only A exists proves AAAA and >255 RR
        // types are absent (clamping TTL to <= MAX_MDNS_CACHE_TTL_SECS).
        let only_a = make_msg(&[RecordType::A]);
        assert_eq!(
            mdns_nsec_negative_proof_ttl(&only_a, &name, RecordType::Aaaa),
            Some(10)
        );
        assert_eq!(
            mdns_nsec_negative_proof_ttl(&only_a, &name, RecordType::Unknown(257)),
            Some(10)
        );
        assert!(!has_mdns_nsec_negative_proof(&only_a, &name, RecordType::A));

        // If CNAME exists, NSEC does not prove absence of AAAA (must follow CNAME).
        let with_cname = make_msg(&[RecordType::Cname]);
        assert!(!has_mdns_nsec_negative_proof(
            &with_cname,
            &name,
            RecordType::Aaaa
        ));

        // Conventional DNSSEC NSEC (with NSEC bit set) MUST NOT count as synthesized mDNS proof.
        let dnssec_nsec = make_msg(&[RecordType::A, RecordType::Nsec]);
        assert!(!has_mdns_nsec_negative_proof(
            &dnssec_nsec,
            &name,
            RecordType::Aaaa
        ));

        // RFC 6762 §6.1: unexpected Next Domain Name value MUST NOT cause rejection.
        let unexpected_next = Message {
            header: Header::new_query(1),
            questions: Vec::new(),
            answers: vec![Record::new(
                name.clone(),
                DnsClass::In,
                10,
                Rdata::Nsec(NsecRecord::from_types(
                    Name::from_ascii("other.local.").unwrap(),
                    &[RecordType::A],
                )),
            )],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        };
        assert_eq!(
            mdns_nsec_negative_proof_ttl(&unexpected_next, &name, RecordType::Aaaa),
            Some(10)
        );

        // Contradictory multiple synthesized NSEC records for the same owner
        // (one omitting AAAA, one asserting AAAA or CNAME) MUST be rejected.
        let contradictory = Message {
            header: Header::new_query(1),
            questions: Vec::new(),
            answers: vec![
                Record::new(
                    name.clone(),
                    DnsClass::In,
                    10,
                    Rdata::Nsec(NsecRecord::from_types(name.clone(), &[RecordType::A])),
                ),
                Record::new(
                    name.clone(),
                    DnsClass::In,
                    10,
                    Rdata::Nsec(NsecRecord::from_types(name.clone(), &[RecordType::Aaaa])),
                ),
            ],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        };
        assert_eq!(
            mdns_nsec_negative_proof_ttl(&contradictory, &name, RecordType::Aaaa),
            None
        );

        // `mdns_nsec_contradicts_answer` checks exact positive answered RR types
        // and never queries pseudo-types (`ANY`, `OPT`) or `NSEC` itself.
        let nsec_a_only = Message {
            header: Header::new_query(1),
            questions: Vec::new(),
            answers: vec![Record::new(
                name.clone(),
                DnsClass::In,
                10,
                Rdata::Nsec(NsecRecord::from_types(name.clone(), &[RecordType::A])),
            )],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        };
        assert!(!mdns_nsec_contradicts_answer(
            &nsec_a_only,
            &name,
            RecordType::A
        ));
        assert!(mdns_nsec_contradicts_answer(
            &nsec_a_only,
            &name,
            RecordType::Aaaa
        ));
        assert!(mdns_nsec_contradicts_answer(
            &nsec_a_only,
            &name,
            RecordType::Cname
        ));
        assert!(!mdns_nsec_contradicts_answer(
            &nsec_a_only,
            &name,
            RecordType::Any
        ));
        assert!(!mdns_nsec_contradicts_answer(
            &nsec_a_only,
            &name,
            RecordType::Nsec
        ));
        assert!(!mdns_nsec_contradicts_answer(
            &nsec_a_only,
            &name,
            RecordType::Opt
        ));
        let dnssec_nsec = Message {
            header: Header::new_query(1),
            questions: Vec::new(),
            answers: vec![Record::new(
                name.clone(),
                DnsClass::In,
                10,
                Rdata::Nsec(NsecRecord::from_types(
                    name.clone(),
                    &[RecordType::A, RecordType::Nsec],
                )),
            )],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        };
        assert!(!mdns_nsec_contradicts_answer(
            &dnssec_nsec,
            &name,
            RecordType::Aaaa
        ));
        // RFC 4034 §4.1.2 / RFC 6895 §3.1: pseudo-type-only bitmaps (`OPT=41`,
        // Meta-TYPE/QTYPE `128..=255`, `TYPE0`, `TYPE65535`) are not valid
        // synthesized NSEC negative proofs.
        let pseudo_only = Message {
            header: Header::new_query(1),
            questions: Vec::new(),
            answers: vec![Record::new(
                name.clone(),
                DnsClass::In,
                10,
                Rdata::Nsec(NsecRecord::from_types(
                    name.clone(),
                    &[
                        RecordType::Opt,
                        RecordType::Any,
                        RecordType::Unknown(0),
                        RecordType::Unknown(250),
                        RecordType::Unknown(252),
                        RecordType::Unknown(65535),
                    ],
                )),
            )],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        };
        assert_eq!(
            mdns_nsec_negative_proof_ttl(&pseudo_only, &name, RecordType::A),
            None
        );
        assert!(!mdns_nsec_contradicts_answer(
            &pseudo_only,
            &name,
            RecordType::A
        ));
        // RFC 6762 §6.2: Additional-section synthesized NSEC contradicting an
        // answer RR type is detected.
        let additional_contradiction = Message {
            header: Header::new_query(1),
            questions: Vec::new(),
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: vec![Record::new(
                name.clone(),
                DnsClass::In,
                10,
                Rdata::Nsec(NsecRecord::from_types(name.clone(), &[RecordType::Aaaa])),
            )],
            edns: None,
        };
        assert!(mdns_nsec_contradicts_answer(
            &additional_contradiction,
            &name,
            RecordType::A
        ));

        // Verify IANA constants and RFC 6762 §17 / §22 bounds.
        //= references/rfc/rfc6762.txt#section-22
        //= type=test
        //# IANA has allocated the UDP port 5353 for the Multicast DNS protocol
        //# described in this document [SN].
        //
        //= references/rfc/rfc6762.txt#section-22
        //= type=test
        //# IANA has allocated the IPv4 link-local multicast address 224.0.0.251
        //# for the use described in this document [MC4].
        assert_eq!(DEFAULT_MDNS_PORT, 5353);
        assert_eq!(MDNS_IPV4_ADDR, "224.0.0.251:5353".parse().unwrap());
        #[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
        {
            //= references/rfc/rfc6762.txt#section-17
            //= type=test
            //# Even when fragmentation is used, a Multicast DNS packet, including IP
            //# and UDP headers, MUST NOT exceed 9000 bytes.
            //
            //= references/rfc/rfc6762.txt#section-22
            //= type=test
            //# IANA has allocated the IPv6 multicast address set FF0X::FB (where "X"
            //# indicates any hexadecimal digit from '1' to 'F') for the use
            //# described in this document [MC6].  Only address FF02::FB (link-local
            //# scope) is currently in use by deployed software, but it is possible
            //# that in the future implementers may experiment with Multicast DNS
            //# using larger-scoped addresses, such as FF05::FB (site-local scope)
            //# [RFC4291].
            assert_eq!(MDNS_MAX_RECV_BUF_LEN, 9000);
            assert_eq!(MDNS_IPV6_ADDR, "[ff02::fb]:5353".parse().unwrap());
            assert_eq!(MDNS_IP_TTL, 255);
        }
    }
}
