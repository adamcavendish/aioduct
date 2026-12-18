//! Sans-IO proxy establishment policy, state machine, and unified async driver.

mod driver;
mod machine;
mod policy;

pub(super) use driver::{ProxyMode, configure_proxy_socket};
#[cfg(feature = "__fuzz")]
pub(crate) use machine::fuzz_harness as proxy_connect_fuzz_harness;
#[cfg(test)]
pub(super) use machine::{
    ProxyConnectAction, ProxyConnectCandidates, ProxyConnectComplete, ProxyConnectEvent,
    ProxyConnectMachine, ProxyConnectMode, ProxyDialTarget, ProxyNegotiationError,
    TlsBackendAvailability,
};
#[cfg(test)]
pub(super) use policy::{ProxyNegotiation, ProxyOriginProtocol};
