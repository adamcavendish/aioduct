#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::sync::Arc;

use crate::{
    AioductError,
    body::BodyObserver,
    observer::{
        ChannelDetachReason, ChannelHandoffInfo, ChannelHandoffMode, ChannelIoEvent,
        ChannelIoOperation, ConnectionAssociation, Interest, ResponseChannelHandoffEvent,
    },
};

#[derive(Clone)]
enum Protocol {
    Upgrade(http::HeaderValue),
    Extended(crate::http2::Protocol),
}

/// Only actual accepted handoffs carry this private dispatch-owned metadata.
#[derive(Clone)]
pub struct HandoffMetadata {
    connection: Option<ConnectionAssociation>,
    mode: ChannelHandoffMode,
    protocol: Option<Protocol>,
    status: http::StatusCode,
}

pub struct HandoffRequest {
    method: http::Method,
    protocol: Option<crate::http2::Protocol>,
    upgrade_offered: bool,
    association_requested: bool,
}

impl HandoffRequest {
    pub fn capture<B>(request: &http::Request<B>) -> Option<Self> {
        let interest = request
            .extensions()
            .get::<crate::observer::RequestAttemptCounter>()?
            .interest();
        if !interest.intersects(Interest::RESPONSE_CHANNEL_HANDOFF | Interest::CHANNEL_LIFECYCLE) {
            return None;
        }
        //= references/rfc/rfc9110.txt#section-7.8
        //# A sender of Upgrade MUST also send an "Upgrade" connection option in
        //# the Connection header field (Section 7.6.1) to inform intermediaries
        //# not to forward this field.
        let upgrade_offered = request.headers().contains_key(http::header::UPGRADE)
            && request
                .headers()
                .get_all(http::header::CONNECTION)
                .iter()
                .any(|value| {
                    value.to_str().is_ok_and(|value| {
                        value
                            .split(',')
                            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
                    })
                });
        Some(Self {
            method: request.method().clone(),
            protocol: request
                .extensions()
                .get::<crate::http2::Protocol>()
                .cloned(),
            upgrade_offered,
            association_requested: interest.contains(Interest::RESPONSE_CHANNEL_HANDOFF),
        })
    }
}

impl HandoffMetadata {
    pub fn selected(
        request: &HandoffRequest,
        version: http::Version,
        status: http::StatusCode,
        headers: &http::HeaderMap,
        connection: impl FnOnce() -> ConnectionAssociation,
    ) -> Option<Self> {
        let (mode, protocol) = match version {
            //= references/rfc/rfc9110.txt#section-7.8
            //# The "Upgrade" header field is intended to provide a simple mechanism
            //# for transitioning from HTTP/1.1 to some other protocol on the same
            //# connection.
            http::Version::HTTP_11
                if request.upgrade_offered && status == http::StatusCode::SWITCHING_PROTOCOLS =>
            {
                (
                    ChannelHandoffMode::Http1Upgrade,
                    headers
                        .get(http::header::UPGRADE)
                        .cloned()
                        .map(Protocol::Upgrade),
                )
            }
            http::Version::HTTP_10 | http::Version::HTTP_11
                if request.method == http::Method::CONNECT && status.is_success() =>
            {
                (ChannelHandoffMode::Http1Connect, None)
            }
            http::Version::HTTP_2
                if request.method == http::Method::CONNECT && status.is_success() =>
            {
                match request.protocol.as_ref() {
                    Some(protocol) => (
                        ChannelHandoffMode::Http2ExtendedConnect,
                        Some(Protocol::Extended(protocol.clone())),
                    ),
                    None => (ChannelHandoffMode::Http2Connect, None),
                }
            }
            http::Version::HTTP_3
                if request.method == http::Method::CONNECT && status.is_success() =>
            {
                match request.protocol.as_ref() {
                    Some(protocol) => (
                        ChannelHandoffMode::Http3ExtendedConnect,
                        Some(Protocol::Extended(protocol.clone())),
                    ),
                    None => (ChannelHandoffMode::Http3Connect, None),
                }
            }
            _ => return None,
        };
        Some(Self {
            connection: request.association_requested.then(connection),
            mode,
            protocol,
            status,
        })
    }

    fn info(&self) -> ChannelHandoffInfo<'_> {
        ChannelHandoffInfo {
            mode: self.mode,
            status: self.status,
            protocol: self.protocol.as_ref().and_then(|protocol| match protocol {
                Protocol::Upgrade(value) => value.to_str().ok(),
                Protocol::Extended(value) => Some(value.as_str()),
            }),
        }
    }
}

/// A started handoff has its own cancellation responsibility, not a channel guard.
pub struct Handoff {
    receiver: Option<Arc<dyn BodyObserver>>,
    metadata: HandoffMetadata,
    waiting: bool,
}

impl Handoff {
    pub fn resolved(&mut self) {
        self.waiting = false;
    }

    pub(super) fn start(receiver: Arc<dyn BodyObserver>, metadata: HandoffMetadata) -> Self {
        let mut handoff = Self {
            receiver: Some(receiver),
            metadata,
            waiting: false,
        };
        if let Some(receiver) = &handoff.receiver
            && receiver
                .sse_interest()
                .contains(Interest::RESPONSE_CHANNEL_HANDOFF)
        {
            receiver.on_response_channel_handoff(
                &ResponseChannelHandoffEvent::ChannelHandoffStarted {
                    info: handoff.metadata.info(),
                    at: receiver.timing_precision().now(),
                },
            );
        }
        handoff.waiting = true;
        handoff
    }

    pub fn failed(&mut self, error: &AioductError) {
        self.waiting = false;
        if let Some(receiver) = &self.receiver
            && receiver
                .sse_interest()
                .contains(Interest::RESPONSE_CHANNEL_HANDOFF)
        {
            receiver.on_response_channel_handoff(
                &ResponseChannelHandoffEvent::ChannelHandoffFailed {
                    info: self.metadata.info(),
                    error,
                    at: receiver.timing_precision().now(),
                },
            );
        }
    }

    pub fn succeeded(mut self) -> Option<Box<Channel>> {
        self.waiting = false;
        let receiver = self.receiver.take()?;
        if receiver
            .sse_interest()
            .contains(Interest::RESPONSE_CHANNEL_HANDOFF)
            && let Some(connection) = self.metadata.connection
        {
            receiver.on_response_channel_handoff(
                &ResponseChannelHandoffEvent::ResponseChannelHandoff {
                    info: self.metadata.info(),
                    connection,
                    at: receiver.timing_precision().now(),
                },
            );
        }
        receiver
            .sse_interest()
            .contains(Interest::CHANNEL_LIFECYCLE)
            .then(|| Box::new(Channel::new(receiver)))
    }
}

impl Drop for Handoff {
    fn drop(&mut self) {
        if std::mem::replace(&mut self.waiting, false)
            && let Some(receiver) = &self.receiver
            && receiver
                .sse_interest()
                .contains(Interest::RESPONSE_CHANNEL_HANDOFF)
        {
            receiver.on_response_channel_handoff(
                &ResponseChannelHandoffEvent::ChannelHandoffCancelled {
                    info: self.metadata.info(),
                    at: receiver.timing_precision().now(),
                },
            );
        }
    }
}

pub struct Channel {
    receiver: Arc<dyn BodyObserver>,
    // Allocated only when byte collection is selected, not on lifecycle-only paths.
    bytes: Option<Box<(u64, u64)>>,
    read_eof: bool,
    write_shutdown: bool,
    detached: bool,
}

impl Channel {
    fn new(receiver: Arc<dyn BodyObserver>) -> Self {
        let bytes = receiver
            .sse_interest()
            .contains(Interest::CHANNEL_BYTES)
            .then(|| Box::new((0, 0)));
        Self {
            receiver,
            bytes,
            read_eof: false,
            write_shutdown: false,
            detached: false,
        }
    }

    #[cfg(any(test, all(feature = "__fuzz", not(target_arch = "wasm32"))))]
    pub(super) fn new_for_test(receiver: &Arc<dyn BodyObserver>) -> Self {
        Self::new(Arc::clone(receiver))
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub fn set_bytes_for_fuzz(&mut self, read: u64, write: u64) {
        if let Some(bytes) = &mut self.bytes {
            *bytes.as_mut() = (read, write);
        }
    }

    fn read_bytes(&self) -> Option<u64> {
        self.bytes.as_ref().map(|bytes| bytes.0)
    }

    fn write_bytes(&self) -> Option<u64> {
        self.bytes.as_ref().map(|bytes| bytes.1)
    }

    pub fn read(&mut self, status: crate::io::ReadStatus) {
        if self.detached || self.read_eof {
            return;
        }
        match status {
            crate::io::ReadStatus::Bytes(delivered) => {
                if let Some(bytes) = &mut self.bytes {
                    bytes.0 = bytes.0.saturating_add(delivered as u64);
                }
            }
            crate::io::ReadStatus::Eof => {
                self.read_eof = true;
                self.receiver.on_channel_io(&ChannelIoEvent::ReadEof {
                    read_bytes_so_far: self.read_bytes(),
                });
            }
        }
    }

    pub fn written(&mut self, accepted: usize) {
        if !self.detached
            && !self.write_shutdown
            && let Some(bytes) = &mut self.bytes
        {
            bytes.1 = bytes.1.saturating_add(accepted as u64);
        }
    }

    pub fn shutdown(&mut self) {
        if !self.detached && !std::mem::replace(&mut self.write_shutdown, true) {
            self.receiver.on_channel_io(&ChannelIoEvent::WriteShutdown {
                write_bytes_so_far: self.write_bytes(),
            });
        }
    }

    fn error(&self, operation: ChannelIoOperation, error: &AioductError) {
        let direction_ended = match operation {
            ChannelIoOperation::Read => self.read_eof,
            ChannelIoOperation::Write
            | ChannelIoOperation::Flush
            | ChannelIoOperation::Shutdown => self.write_shutdown,
        };
        if !self.detached && !direction_ended {
            self.receiver.on_channel_io(&ChannelIoEvent::IoError {
                operation,
                error,
                read_bytes_so_far: self.read_bytes(),
                write_bytes_so_far: self.write_bytes(),
            });
        }
    }

    pub fn detach(&mut self, reason: ChannelDetachReason) {
        if std::mem::replace(&mut self.detached, true) || (self.read_eof && self.write_shutdown) {
            return;
        }
        self.receiver.on_channel_io(&ChannelIoEvent::Detached {
            reason,
            read_eof: self.read_eof,
            write_shutdown: self.write_shutdown,
            read_bytes_so_far: self.read_bytes(),
            write_bytes_so_far: self.write_bytes(),
        });
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.detach(ChannelDetachReason::Dropped);
    }
}

/// Preserve the original io::Error allocation while reporting it as aioduct::AioductError.
pub fn io_error<T>(
    channel: &Option<Box<Channel>>,
    operation: ChannelIoOperation,
    error: std::io::Error,
) -> std::io::Result<T> {
    if let Some(channel) = channel {
        let observed = AioductError::from_io_ref(&error);
        channel.error(operation, &observed);
    }
    Err(error)
}

#[cfg(test)]
mod tests;
