//! One invocation and one disposal authority per physical dial candidate.

#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::io;
use std::sync::Arc;

use futures_channel::oneshot;
use parking_lot::Mutex;

use crate::error::is_retryable_endpoint_io;
use crate::happy_eyeballs::AttemptStart;

type Finish = oneshot::Sender<io::Result<()>>;
struct Invocation {
    finish: Finish,
    returned: oneshot::Sender<()>,
}

/// Ownership of the transport resources created by one connector invocation.
///
/// Move this token with the socket or the cleanup operation, including on
/// connect errors. Dropping it unfinished leaves disposal unconfirmed.
#[must_use]
pub struct TransportLifetime {
    observed: bool,
    control: TransportControl,
    finish: Finish,
}

impl TransportLifetime {
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn quic_started(&self) {
        self.control.gate.lock().feedback = DialFeedback::Direct;
    }

    /// Socket creation and bind can yield before connect. Leave the clock
    /// revocable until the native operation is ready to start.
    #[cfg(any(test, feature = "smol", feature = "compio"))]
    pub(super) fn defer_start(&self) -> TransportControl {
        if self.observed {
            let cancelled = {
                let mut gate = self.control.gate.lock();
                gate.preparing = true;
                gate.closing
                    .then(|| std::mem::replace(&mut gate.started, AttemptStart::unobserved()))
            };
            drop(cancelled);
        }
        self.control.clone()
    }

    /// Wait for a sticky, best-effort request to close this candidate.
    /// The connector remains responsible for its native operations during cancellation.
    pub async fn close_requested(&mut self) {
        self.control.closed(Listener::Connector).await;
    }

    #[cfg(feature = "compio")]
    pub(crate) fn close_on_drop(&self) -> DialGuard {
        self.control.close_on_drop()
    }

    /// Confirm that all native resources and operations have been disposed,
    /// or report the cleanup error if disposal could not be confirmed.
    /// A connection error can have a successful disposal receipt.
    pub fn finish(self, disposal: io::Result<()>) {
        let _ = self.finish.send(disposal);
    }
}

#[derive(Clone)]
pub(crate) struct TransportControl {
    gate: Arc<Mutex<Gate>>,
}

struct Gate {
    // Taking this sender linearizes invocation against pre-dial revocation.
    unused: Option<Invocation>,
    invoked: bool,
    started: AttemptStart,
    preparing: bool,
    // Layers and UDP socket factories may return transport-shaped errors
    // without a failed peer attempt.
    feedback: DialFeedback,
    closing: bool,
    connector: Option<oneshot::Sender<()>>,
    handoff: Option<oneshot::Sender<()>>,
}

enum DialFeedback {
    Direct,
    #[cfg(any(feature = "tower", all(feature = "http3", feature = "rustls")))]
    LocalSetup,
    ConnectorFailed(io::ErrorKind),
}

enum Listener {
    Connector,
    Handoff,
}

impl TransportControl {
    #[cfg(any(feature = "tower", all(feature = "http3", feature = "rustls")))]
    pub(crate) fn expect_local_setup(&self) {
        self.gate.lock().feedback = DialFeedback::LocalSetup;
    }

    pub(crate) fn in_local_setup(&self) -> bool {
        match self.gate.lock().feedback {
            DialFeedback::Direct => false,
            DialFeedback::ConnectorFailed(_) => false,
            #[cfg(any(feature = "tower", all(feature = "http3", feature = "rustls")))]
            DialFeedback::LocalSetup => true,
        }
    }

    pub(crate) fn was_invoked(&self) -> bool {
        self.gate.lock().invoked
    }

    pub(crate) fn tcp_failure(&self, direct: Option<io::ErrorKind>) -> Option<io::ErrorKind> {
        match self.gate.lock().feedback {
            DialFeedback::Direct => direct,
            #[cfg(any(feature = "tower", all(feature = "http3", feature = "rustls")))]
            DialFeedback::LocalSetup => None,
            DialFeedback::ConnectorFailed(kind) => Some(kind),
        }
    }

    fn connector_start(&self) -> AttemptStart {
        let mut gate = self.gate.lock();
        if gate.preparing {
            AttemptStart::unobserved()
        } else {
            std::mem::replace(&mut gate.started, AttemptStart::unobserved())
        }
    }

    #[cfg(any(test, feature = "smol", feature = "compio"))]
    pub(super) fn begin_connect(&self) -> io::Result<AttemptStart> {
        let mut gate = self.gate.lock();
        if gate.closing {
            return Err(revoked());
        }
        Ok(std::mem::replace(
            &mut gate.started,
            AttemptStart::unobserved(),
        ))
    }

    pub(crate) fn close(&self) {
        let (unused, cancelled_start, connector, handoff) = {
            let mut gate = self.gate.lock();
            gate.closing = true;
            let unused = gate.unused.take();
            let cancelled_start = (unused.is_some() || gate.preparing)
                .then(|| std::mem::replace(&mut gate.started, AttemptStart::unobserved()));
            (
                unused,
                cancelled_start,
                gate.connector.take(),
                gate.handoff.take(),
            )
        };
        drop(cancelled_start);
        if let Some(unused) = unused {
            let _ = unused.returned.send(());
            let _ = unused.finish.send(Ok(()));
        }
        for waiter in [connector, handoff].into_iter().flatten() {
            let _ = waiter.send(());
        }
    }

    async fn closed(&self, listener: Listener) {
        let (sender, receiver) = oneshot::channel();
        let previous = {
            let mut gate = self.gate.lock();
            if gate.closing {
                return;
            }
            match listener {
                Listener::Connector => gate.connector.replace(sender),
                Listener::Handoff => gate.handoff.replace(sender),
            }
        };
        drop(previous);
        let _ = receiver.await;
    }

    pub(crate) fn close_on_drop(&self) -> DialGuard {
        DialGuard(Some(self.clone()))
    }
}

pub(crate) struct DialGuard(Option<TransportControl>);

impl DialGuard {
    pub(crate) fn claim(mut self) -> io::Result<()> {
        if let Some(control) = &self.0 {
            let gate = control.gate.lock();
            if gate.closing {
                return Err(revoked());
            }
            if gate.unused.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "connector layer returned a stream without invoking its candidate",
                ));
            }
        }
        self.0.take();
        Ok(())
    }
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        if let Some(control) = self.0.take() {
            control.close();
        }
    }
}

pub struct DialTicket {
    control: TransportControl,
    armed: bool,
}

pub struct DisposalReceipt {
    disposal: oneshot::Receiver<io::Result<()>>,
    returned: oneshot::Receiver<()>,
}

impl DisposalReceipt {
    pub async fn disposed(self) -> io::Result<()> {
        self.disposal
            .await
            .map_err(|_| io::Error::other("connector lost its disposal authority"))??;
        self.returned
            .await
            .map_err(|_| io::Error::other("connector task stopped before returning"))
    }
}

impl DialTicket {
    pub fn new() -> (Self, DisposalReceipt) {
        let (finish, disposal) = oneshot::channel();
        let (returned_tx, returned) = oneshot::channel();
        let control = TransportControl {
            gate: Arc::new(Mutex::new(Gate {
                started: AttemptStart::unobserved(),
                preparing: false,
                feedback: DialFeedback::Direct,
                invoked: false,
                unused: Some(Invocation {
                    finish,
                    returned: returned_tx,
                }),
                closing: false,
                connector: None,
                handoff: None,
            })),
        };
        (
            Self {
                control,
                armed: true,
            },
            DisposalReceipt { disposal, returned },
        )
    }

    pub fn with_start(self, started: AttemptStart) -> Self {
        // Revocation drops the notification even if middleware retains the
        // ticket. Once invoked, only the supervisor knows when TCP starts.
        if started.is_observed() {
            let mut gate = self.control.gate.lock();
            if gate.unused.is_some() {
                gate.started = started;
            }
        }
        self
    }

    pub(crate) fn control(&self) -> &TransportControl {
        &self.control
    }

    pub(crate) fn start(mut self) -> io::Result<(TransportLifetime, oneshot::Sender<()>)> {
        let (invocation, observed) = {
            let mut gate = self.control.gate.lock();
            let invocation = gate.unused.take().ok_or_else(revoked)?;
            gate.invoked = true;
            (invocation, gate.started.is_observed())
        };
        self.armed = false;
        let lifetime = TransportLifetime {
            observed,
            control: self.control.clone(),
            finish: invocation.finish,
        };
        Ok((lifetime, invocation.returned))
    }
}

impl Drop for DialTicket {
    fn drop(&mut self) {
        if self.armed {
            self.control.close();
        }
    }
}

fn revoked() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "transport dial was cancelled")
}

#[cfg(test)]
pub(crate) fn test_lifetime() -> TransportLifetime {
    let (lifetime, returned) = DialTicket::new().0.start().unwrap();
    let _ = returned.send(());
    lifetime
}

// The task owns both a pending connector future and an unclaimed successful
// stream. The receiving future only holds a weak offer until it claims it.
fn supervise<S, F: Future<Output = io::Result<S>>>(
    ticket: DialTicket,
    connect: impl FnOnce(TransportLifetime) -> F,
) -> (
    impl Future<Output = ()>,
    impl Future<Output = io::Result<S>>,
) {
    let control = ticket.control().clone();
    let guard = control.close_on_drop();
    let (publish, receive) = oneshot::channel();
    let (claim, claimed) = oneshot::channel();
    let run = async move {
        let result = match ticket.start() {
            Ok((lifetime, returned)) => {
                // Custom connectors expose only the outer future. After its
                // first poll, use that boundary unless the native connector
                // took responsibility for timing a more precise operation.
                let result = if lifetime.observed {
                    AttemptStart::observe_with(|| control.connector_start(), connect(lifetime))
                        .await
                } else {
                    connect(lifetime).await
                };
                if let Err(error) = &result
                    && is_retryable_endpoint_io(error)
                {
                    let mut gate = control.gate.lock();
                    if !gate.closing {
                        gate.feedback = DialFeedback::ConnectorFailed(error.kind());
                    }
                }
                let _ = returned.send(());
                result
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(stream) => {
                let offer = Arc::new(Mutex::new(Some(stream)));
                if publish.send(Ok(Arc::downgrade(&offer))).is_ok() {
                    crate::timeout::race_deadline(claimed, control.closed(Listener::Handoff)).await;
                }
            }
            Err(error) => {
                let _ = publish.send(Err(error));
            }
        }
    };
    let wait = async move {
        let offer = receive
            .await
            .map_err(|_| io::Error::other("TCP dial task stopped"))??;
        let stream = offer
            .upgrade()
            .and_then(|offer| offer.lock().take())
            .ok_or_else(revoked)?;
        guard.claim()?;
        let _ = claim.send(());
        Ok(stream)
    };
    (run, wait)
}

#[cfg(all(unix, any(feature = "tokio", feature = "smol")))]
pub(crate) enum UnixTransport {
    #[cfg(feature = "tokio")]
    Tokio(super::tcp_transport::TcpTransport<super::tokio_rt::TokioIo<tokio::net::UnixStream>>),
    #[cfg(feature = "smol")]
    Smol(super::tcp_transport::TcpTransport<super::smol_rt::SmolIo<smol::net::unix::UnixStream>>),
}

#[cfg(all(unix, any(feature = "tokio", feature = "smol")))]
pub(crate) async fn connect_unix<R: super::RuntimePoll>(
    ticket: DialTicket,
    path: std::path::PathBuf,
) -> Result<UnixTransport, crate::AioductError> {
    async fn connect<S>(
        mut lifetime: TransportLifetime,
        dial: impl Future<Output = io::Result<S>>,
    ) -> io::Result<super::tcp_transport::TcpTransport<S>> {
        let result = crate::timeout::race_deadline(dial, lifetime.close_requested())
            .await
            .unwrap_or_else(|| Err(io::ErrorKind::Interrupted.into()));
        super::tcp_transport::TcpTransport::connected(result, lifetime)
    }

    // The caller may be polling a smol client inside Tokio. Select the I/O
    // adapter where the dial is polled and its socket is registered.
    let (run, wait) = supervise(ticket, move |lifetime| async move {
        #[cfg(feature = "tokio")]
        if tokio::runtime::Handle::try_current().is_ok() {
            return connect(lifetime, async {
                tokio::net::UnixStream::connect(path)
                    .await
                    .map(super::tokio_rt::TokioIo::new)
            })
            .await
            .map(UnixTransport::Tokio);
        }
        #[cfg(feature = "smol")]
        {
            connect(lifetime, async {
                smol::net::unix::UnixStream::connect(path)
                    .await
                    .map(super::smol_rt::SmolIo::new)
            })
            .await
            .map(UnixTransport::Smol)
        }
        #[cfg(not(feature = "smol"))]
        {
            lifetime.finish(Ok(()));
            Err(io::ErrorKind::Unsupported.into())
        }
    });
    R::spawn_send(run);
    wait.await.map_err(|error| {
        #[cfg(not(feature = "smol"))]
        if error.kind() == io::ErrorKind::Unsupported && error.raw_os_error().is_none() {
            return crate::AioductError::Unsupported(
                "Unix socket support requires a Tokio runtime or the smol feature".into(),
            );
        }
        error.into()
    })
}

pub async fn connect_send<R: super::RuntimePoll, C: super::ConnectorSend>(
    connector: &C,
    addr: std::net::SocketAddr,
    local: Option<std::net::IpAddr>,
    ticket: DialTicket,
) -> io::Result<C::Stream> {
    let connector = connector.clone();
    let (task, wait) = supervise(ticket, move |lifetime| async move {
        match local {
            Some(local) => connector.connect_bound(addr, local, lifetime).await,
            None => connector.connect(addr, lifetime).await,
        }
    });
    R::spawn_send(task);
    wait.await
}

pub(crate) async fn connect_local<R: super::RuntimeLocal, C: super::ConnectorLocal + Clone>(
    connector: &C,
    addr: std::net::SocketAddr,
    local: Option<std::net::IpAddr>,
    ticket: DialTicket,
) -> io::Result<C::Stream> {
    let connector = connector.clone();
    let (task, wait) = supervise(ticket, move |lifetime| async move {
        match local {
            Some(local) => connector.connect_bound(addr, local, lifetime).await,
            None => connector.connect(addr, lifetime).await,
        }
    });
    R::spawn_local(task);
    wait.await
}

#[cfg(test)]
mod tests;
