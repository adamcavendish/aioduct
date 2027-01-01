//! Runtime-agnostic DNS resolver and configuration types.
//!
//! Available on native targets when the `dns` Cargo feature is enabled. The
//! resolver executes UDP, TCP, optional Multicast DNS (RFC 6762, opt-in via
//! [`MdnsPolicy::Rfc6762`]), optional client-side DNSSEC validation (with the
//! `dnssec` feature, opt-in via `DnssecPolicy::Validate` and
//! `DnssecTrustAnchor`), and (with the `dot` / `doh` / `doq` / `doh3`
//! features) DNS-over-TLS, DNS-over-HTTPS, DNS-over-QUIC, and DNS-over-HTTP/3
//! queries natively on `tokio`, `smol`, `compio`, and blocking clients without
//! pulling in Tokio when another runtime is selected.

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod addr_select;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod cache;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod config;
#[cfg(any(
    feature = "dnssec",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod dnssec;
#[cfg(any(
    feature = "doh3",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
pub(crate) mod doh3_proto;
#[cfg(any(
    feature = "doh",
    feature = "doh3",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
pub(crate) mod doh_response;
#[cfg(any(
    feature = "doq",
    feature = "__fuzz",
    all(test, not(target_arch = "wasm32"))
))]
pub(crate) mod doq_proto;
#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub(crate) mod driver;
pub(crate) mod error;
pub(crate) mod hosts;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod machine;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod mdns;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod proto;
#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub(crate) mod resolver;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod servers;
pub(crate) mod system_conf;
pub(crate) mod wire;

#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub use addr_select::AddressSelectionPolicy;
#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub use config::{DnsConfig, DomainRoute, LookupSource, MdnsPolicy, NameServer};
#[cfg(all(feature = "dnssec", not(target_arch = "wasm32")))]
pub use config::{DnssecPolicy, DnssecTrustAnchor};
pub use error::{
    DnsEncryptedProtocol, DnsError, DnsFramingKind, DnsHttpKind, DnsQuicKind,
    DnsRdataLengthExpectation, DnsResponseMismatchKind, DnsSection, DnsTlsKind, DnsWireKind,
    DnssecValidationKind,
};
#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub use resolver::{DnsResolver, DnsResolverBuilder};
