//! Sans-IO proxy establishment policy, state machine, and unified async driver.

mod driver;
mod handshake;
mod machine;
mod policy;

pub(super) use driver::{ProxyMode, configure_proxy_socket};
#[cfg(all(test, feature = "tokio"))]
pub(super) use handshake::PrefixedIo;
#[cfg(test)]
pub(super) use handshake::do_connect_handshake;
#[cfg(feature = "__fuzz")]
pub(crate) use handshake::fuzz_harness as proxy_handshake_fuzz_harness;
#[cfg(feature = "__fuzz")]
pub(crate) use machine::fuzz_harness as proxy_connect_fuzz_harness;
#[cfg(test)]
pub(super) use machine::{
    ProxyConnectAction, ProxyConnectCandidates, ProxyConnectComplete, ProxyConnectEvent,
    ProxyConnectMachine, ProxyConnectMode, ProxyDialTarget, TlsBackendAvailability,
};
#[cfg(test)]
pub(super) use policy::{ProxyNegotiation, ProxyOriginProtocol};
