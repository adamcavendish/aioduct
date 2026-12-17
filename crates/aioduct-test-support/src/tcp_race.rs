//! Script the transport outcomes of a two-address race on any native runtime.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use aioduct::runtime::TransportLifetime;

/// What the first dial observes before the second candidate connects.
#[derive(Clone, Copy)]
pub enum FirstDial {
    /// Stay pending until another candidate wins.
    Pending,
    /// Fail immediately, without waiting for cancellation.
    Refused,
    /// Send an h2c probe to an H1 server, then refuse the H1 redial.
    RejectH2c(SocketAddr),
}

/// Assign roles by invocation order because the pool randomizes the first address.
#[derive(Clone)]
pub struct DialScript {
    first: FirstDial,
    gate: Option<SocketAddr>,
    healthy: SocketAddr,
    attempts: Arc<Mutex<Vec<SocketAddr>>>,
}

impl DialScript {
    /// Refuse or stall the first dial and optionally gate the second dial.
    /// For h2c, reject the probe and refuse its same-address H1 redial.
    /// Any subsequent dial goes directly to the healthy server.
    pub fn new(first: FirstDial, gate: Option<SocketAddr>, healthy: SocketAddr) -> Self {
        Self {
            first,
            gate,
            healthy,
            attempts: Arc::default(),
        }
    }

    /// Capture the original endpoint addresses in connector invocation order.
    pub fn attempts(&self) -> Vec<SocketAddr> {
        self.attempts.lock().unwrap().clone()
    }

    /// Finish a simulated failure or pass the lifetime to the real TCP connector.
    pub async fn route(
        &self,
        addr: SocketAddr,
        mut lifetime: TransportLifetime,
    ) -> io::Result<(SocketAddr, TransportLifetime)> {
        let number = {
            let mut attempts = self.attempts.lock().unwrap();
            attempts.push(addr);
            attempts.len()
        };
        match number {
            1 => {
                let kind = match self.first {
                    FirstDial::Pending => {
                        lifetime.close_requested().await;
                        io::ErrorKind::Interrupted
                    }
                    FirstDial::Refused => io::ErrorKind::ConnectionRefused,
                    FirstDial::RejectH2c(peer) => return Ok((peer, lifetime)),
                };
                lifetime.finish(Ok(()));
                Err(kind.into())
            }
            2 if matches!(self.first, FirstDial::RejectH2c(_)) => {
                lifetime.finish(Ok(()));
                Err(io::ErrorKind::ConnectionRefused.into())
            }
            2 => Ok((self.gate.unwrap_or(self.healthy), lifetime)),
            _ => Ok((self.healthy, lifetime)),
        }
    }
}
