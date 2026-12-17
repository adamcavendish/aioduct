//! TCP candidate dispatch for both execution modes. Keep the runtime's
//! spawning and connector bounds at the I/O boundary.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};

use http::Uri;

use super::{ConnectionDeadline, HttpEngine};
use crate::AioductError;
#[cfg(feature = "tower")]
use crate::connector::ConnectInfo;
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    ConnectAttemptObserver, ConnectionObservationOwner, EstablishmentReceiver,
    LocalConnectionObservationOwner, TransportKind,
};
use crate::pool::{
    ActiveReservation, BalancedDial, Candidate, DialCandidates, DialObservation, PooledConnection,
};
use crate::runtime::transport::{DialTicket, connect_local, connect_send};
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll};

pub(crate) trait TcpMode<R, C>: ExecutionMode {
    type Stream: crate::runtime::SocketConfig;
    type Observation: ConnectAttemptObserver + EstablishmentReceiver;

    fn spawn_disposal(observe: DialObservation<PooledConnection<Self::BoxBody>>);

    fn connect(
        connector: &C,
        addr: SocketAddr,
        local: Option<IpAddr>,
        ticket: DialTicket,
    ) -> impl Future<Output = io::Result<Self::Stream>>;

    #[cfg(feature = "tower")]
    fn connect_layered(
        slot: &Self::TowerConnectorSlot,
        info: ConnectInfo,
    ) -> impl Future<Output = io::Result<Self::Stream>>;
}

impl<R: RuntimePoll, C: ConnectorSend> TcpMode<R, C> for SendMode {
    type Stream = C::Stream;
    type Observation = ConnectionObservationOwner;

    fn spawn_disposal(observe: DialObservation<PooledConnection<Self::BoxBody>>) {
        R::spawn_send(observe.run());
    }

    fn connect(
        connector: &C,
        addr: SocketAddr,
        local: Option<IpAddr>,
        ticket: DialTicket,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        connect_send::<R, C>(connector, addr, local, ticket)
    }

    #[cfg(feature = "tower")]
    fn connect_layered(
        slot: &Self::TowerConnectorSlot,
        info: ConnectInfo,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        slot.get::<C>().connect(info)
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone> TcpMode<R, C> for LocalMode {
    type Stream = C::Stream;
    type Observation = LocalConnectionObservationOwner;

    fn spawn_disposal(observe: DialObservation<PooledConnection<Self::BoxBody>>) {
        R::spawn_local(observe.run());
    }

    fn connect(
        connector: &C,
        addr: SocketAddr,
        local: Option<IpAddr>,
        ticket: DialTicket,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        connect_local::<R, C>(connector, addr, local, ticket)
    }

    #[cfg(feature = "tower")]
    fn connect_layered(
        slot: &Self::TowerConnectorSlot,
        info: ConnectInfo,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        slot.get::<C>().connect(info)
    }
}

impl<R: RuntimeCompletion, C, O, M: ExecutionMode> HttpEngine<R, C, O, M> {
    /// Every direct candidate uses the configured layer. Proxy hops keep
    /// their own connector and must not expose the target URI to the layer.
    pub(super) async fn dial_candidates(
        &self,
        dials: &DialCandidates<PooledConnection<M::BoxBody>>,
        addrs: &[SocketAddr],
        direct_uri: Option<&Uri>,
        observation: Option<&M::Observation>,
    ) -> Result<
        (
            (M::Stream, Candidate<PooledConnection<M::BoxBody>>),
            SocketAddr,
        ),
        AioductError,
    >
    where
        M: TcpMode<R, C>,
    {
        let local = self.core.local_address;
        crate::happy_eyeballs::race::<R, _, _, _, _>(
            addrs,
            TransportKind::Tcp,
            observation,
            || async {
                let (candidate, ticket, observe) = dials.start::<R>().await?;
                M::spawn_disposal(observe);
                Ok((candidate, ticket))
            },
            |(candidate, ticket), addr, started| async move {
                let ticket = ticket.with_start(started);
                let stream = if let Some(uri) = direct_uri {
                    self.dial_tcp(uri, addr, local, ticket)
                        .await
                        .map_err(|error| AioductError::Io(error).with_remote_addr(addr))?
                } else {
                    M::connect(&self.connector, addr, local, ticket).await?
                };
                Ok((stream, candidate))
            },
        )
        .await
    }

    pub(crate) async fn dial_balanced(
        &self,
        dials: &mut DialCandidates<PooledConnection<M::BoxBody>>,
        active: &mut ActiveReservation<M::BoxBody>,
        deadline: ConnectionDeadline,
        uri: &Uri,
        observation: Option<&M::Observation>,
    ) -> Result<BalancedDial<M::BoxBody, M::Stream>, AioductError>
    where
        M: TcpMode<R, C>,
    {
        dials
            .race::<R, _, _>(
                active,
                deadline,
                observation,
                M::spawn_disposal,
                |addr, ticket| self.dial_tcp(uri, addr, self.core.local_address, ticket),
                #[cfg(test)]
                |_, _, _| {},
            )
            .await
    }

    pub(crate) async fn dial_tcp(
        &self,
        _uri: &Uri,
        addr: SocketAddr,
        local: Option<IpAddr>,
        ticket: DialTicket,
    ) -> io::Result<M::Stream>
    where
        M: TcpMode<R, C>,
    {
        #[cfg(feature = "tower")]
        if let Some(slot) = &self.tower_connector {
            return M::connect_layered(slot, ConnectInfo::new(_uri.clone(), addr, local, ticket))
                .await;
        }
        M::connect(&self.connector, addr, local, ticket).await
    }
}
