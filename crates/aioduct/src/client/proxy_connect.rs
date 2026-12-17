//! Sans-IO proxy establishment policy, state machine, and unified async driver.

mod driver;
mod machine;
mod policy;

pub(super) use driver::configure_proxy_socket;
#[cfg(test)]
pub(super) use machine::{
    ProxyConnectAction, ProxyConnectCandidates, ProxyConnectComplete, ProxyConnectEvent,
    ProxyConnectMachine, ProxyConnectMode, ProxyDialTarget, ProxyNegotiationError,
};
#[cfg(test)]
pub(super) use policy::{ProxyNegotiation, ProxyOriginProtocol};
